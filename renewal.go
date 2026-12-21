package s7commplus

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// DefaultSessionKeyRenewal is how often a V1 SessionKey session renews its key, as
// s7commplus does by default (TIA Portal renews every 30 minutes).
const DefaultSessionKeyRenewal = 25 * time.Minute

// refusedRenewals are the S7-1500 peers that refused a renewal: later sessions to them in
// this process send none (s7commplus SessionCore._renewal_refused).
var refusedRenewals sync.Map

// renewsSessionKey says whether a session of this key family renews its key: S7-1200
// (family 01) and S7-1500 (family 00) accept the SecurityKey write to address 1830 on an
// established session; PLCSIM (family 03) resets the connection (s7commplus
// _renews_session_key).
func renewsSessionKey(family sessionkey.Family) bool {
	return family == sessionkey.FamilyS71200 || family == sessionkey.FamilyS71500
}

// RenewSessionKey renews the key of a V1 SessionKey session while the old one is
// active: it reads a challenge (address 303, the generic layout for every family, as
// s7commplus _renewal_challenge_payload does) and writes a new SecurityKey to address
// 1830. A refused renewal closes the session.
func (c *Client) RenewSessionKey() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.renewLocked()
}

func (c *Client) renewLocked() error {
	if c.closed || c.conn == nil {
		return connectionError("not connected")
	}
	if c.s.sessionKey == nil {
		return connectionError("renewal needs a V1 SessionKey session")
	}
	if !renewsSessionKey(c.s.family) {
		// PLCSIM Advanced resets the connection on a new key (s7commplus#83).
		return connectionError("S7-PLCSIM (key family 03) does not accept a session key renewal")
	}
	r, err := c.exchangeLocked(FunctionGetVarSubstreamed,
		buildGetVarSubstreamedPayload(c.s.id, IDServerSessionRequest, false), 4, c.opts.RequestTimeout)
	if err != nil {
		return fmt.Errorf("renewal challenge: %w", err)
	}
	challenge, err := DecodeLegitimationChallenge(r.body)
	if err != nil {
		return fmt.Errorf("renewal challenge: %w", err)
	}
	if len(challenge) != 20 {
		return protocolError("renewal challenge of %d bytes, expected 20", len(challenge))
	}
	var blob, newKey []byte
	if c.opts.TestKey2 != nil {
		blob, newKey, err = sessionkey.AuthenticateWithKey2(challenge, c.s.publicKey, c.s.family, c.opts.TestKey2, rand.Reader)
	} else {
		blob, newKey, err = sessionkey.Authenticate(challenge, c.s.publicKey, c.s.family, rand.Reader)
	}
	if err != nil {
		return err
	}
	payload := buildSetVariablePayload(c.s.id, IDSessionSetupLegitimation, encodeSecurityKey(c.s.publicKey, c.s.family, blob, newKey))
	r, err = c.exchangeLocked(FunctionSetVariable, payload, 4, c.opts.RequestTimeout)
	refused := err == errGenericErrorReply
	if err == nil {
		rv, decodeErr := returnValueOf(r.body)
		refused = decodeErr != nil || rv&0x8000 != 0
	} else if !refused {
		return err
	}
	if refused {
		if c.s.family == sessionkey.FamilyS71500 {
			refusedRenewals.Store(c.peer, true)
		}
		c.closeTransport()
		return connectionError("the controller did not accept the renewed SessionKey; connection closed")
	}
	c.s.sessionKey = newKey
	return nil
}

// scheduleRenewal arms the timer of the next automatic renewal, when the session renews.
func (c *Client) scheduleRenewal() {
	interval := c.opts.SessionKeyRenewal
	if interval < 0 || c.s.sessionKey == nil || !renewsSessionKey(c.s.family) {
		return
	}
	if interval == 0 {
		interval = DefaultSessionKeyRenewal
	}
	if _, refused := refusedRenewals.Load(c.peer); refused {
		return
	}
	c.renewTimer = time.AfterFunc(interval, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed {
			return
		}
		if err := c.renewLocked(); err != nil {
			// Whatever failed, no later renewal is scheduled: close the session so that
			// callers see it end rather than keep a session whose key no longer renews.
			c.renewErr = err
			if c.conn != nil {
				c.closeTransport()
			}
			return
		}
		c.scheduleRenewal()
	})
}

// RenewalError is the error of the last automatic SessionKey renewal that failed, which
// closed the session, or nil.
func (c *Client) RenewalError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.renewErr
}
