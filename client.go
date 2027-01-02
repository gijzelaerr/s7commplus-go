package s7commplus

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/gijzelaerr/s7commplus-go/vlq"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// Options configure a Client. The zero value is usable: every zero field takes its
// default.
type Options struct {
	// Timeout bounds each step of the session setup: the TCP and ISO connect, the TLS
	// handshake, and the wait for each setup reply. Default 5 s. A CPU 1211C FW V4.7 with
	// TLS and a login takes about 6 s for the whole setup, each step well within 5 s.
	Timeout time.Duration
	// RequestTimeout bounds the wait for each reply once the session is set up.
	// Default: Timeout.
	RequestTimeout time.Duration
	// ExploreTimeout bounds the wait for the reply to an EXPLORE, whose answer can be
	// large. Default 30 s.
	ExploreTimeout time.Duration
	// Limits split multi-item reads and writes over several requests. Default
	// DefaultLimits; set a field to -1 to turn that limit off.
	Limits Limits
	// MaxParallel is how many requests of one ReadMulti (or read by several names) may be
	// on their way at once. Zero means DefaultMaxParallel; 1 waits for each reply before
	// the next request, as writes always do.
	MaxParallel int
	// ExploreHeader says whether EXPLORE replies carry an ExploreId before their objects,
	// as a controller's do and the s7commplus emulator's do not. Nil detects it from the
	// reply.
	ExploreHeader *bool
	// SessionRole is the ServerSession.Role to ask the PLC for. Zero sends none. 2 is what
	// an HMI sends; 1 is what TIA Portal sends, and with it an S7-1200 was reported to
	// refuse the client while TIA Portal is online.
	SessionRole uint32
	// Password legitimates the session after its setup: a V1 SessionKey session with its
	// password exchange, a TLS session with the legacy or the new exchange, whichever the
	// firmware expects (Authenticate). Empty: none.
	Password string
	// Username is the user name of the new TLS legitimation (user management); the legacy
	// exchange has no field for it.
	Username string

	// TLS runs the session inside TLS, after InitSSL (S7CommPlus V2 and V3 PLCs). The
	// PLC certificate must be checked one way or another: TLSRootCAs, TLSCertFingerprint
	// (SHA-256 of the certificate, the way to accept a self-signed PLC certificate), or
	// both, or TLSInsecureSkipVerify, which accepts any certificate.
	TLS                   bool
	TLSRootCAs            *x509.CertPool
	TLSCertFingerprint    []byte
	TLSInsecureSkipVerify bool
	// TLSCertificates are the client certificates offered to the PLC.
	TLSCertificates []tls.Certificate
	// Emulator says the peer is the s7commplus emulator, whose SessionKey replies place
	// their IntegrityIds differently from a controller of the same key family
	// (s7commplus-lean responseIntegrity) and whose EXPLORE replies have no ExploreId.
	Emulator bool
	// AutoReconnect: a read that finds the connection dropped reconnects and runs once
	// more (see SetAutoReconnect). Writes are never retried.
	AutoReconnect bool
	// AutoReconnectMinInterval is the least time between two automatic reconnects, so
	// that a PLC that drops every session is not flooded. Default 1 s.
	AutoReconnectMinInterval time.Duration
	// TagCheckInterval bounds how old the kept tag names may be. The client reads the
	// data-block list and the type information once and resolves names from them. Before a
	// read by name it compares the named blocks with the PLC program if that was last done
	// longer ago than this, or on an earlier session; before a write by name it always does. Zero means
	// DefaultTagCheckInterval; a negative value turns the comparisons off, for reads and
	// writes, so that only RefreshTagCatalog notices a new program.
	TagCheckInterval time.Duration
	// SessionKeyRenewal is how often a V1 SessionKey session of an S7-1200 or S7-1500
	// renews its key; zero means DefaultSessionKeyRenewal, a negative value turns the
	// renewal off (the PLC then ends the session when the key expires).
	SessionKeyRenewal time.Duration
	// SessionKeyFingerprint names the public key ("FF:HHHHHHHHHHHHHHHH") for a V1
	// SessionKey session with a PLC that advertises only its key family, or no key at all
	// (an S7-1500 on FW V1.8). Empty: Dial tries each bundled key of the family, one
	// session per candidate, until the PLC accepts one. A key id the PLC advertises in
	// full wins over this.
	SessionKeyFingerprint string
	// TestKey2 replaces the random key2 of the SessionKey blob, so that the session key
	// matches one an emulator was configured with. Never set it against a PLC.
	TestKey2 []byte
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = o.Timeout
	}
	if o.ExploreTimeout <= 0 {
		o.ExploreTimeout = 30 * time.Second
	}
	if o.AutoReconnectMinInterval <= 0 {
		o.AutoReconnectMinInterval = time.Second
	}
	if o.TagCheckInterval == 0 {
		o.TagCheckInterval = DefaultTagCheckInterval
	}
	if o.Limits == (Limits{}) {
		o.Limits = DefaultLimits
	}
	if o.MaxParallel <= 0 {
		o.MaxParallel = DefaultMaxParallel
	}
	if o.Emulator && o.ExploreHeader == nil {
		no := false
		o.ExploreHeader = &no
	}
	if o.Limits.MaxItems < 0 {
		o.Limits.MaxItems = 0
	}
	if o.Limits.MaxRequestBytes < 0 {
		o.Limits.MaxRequestBytes = 0
	}
	return o
}

// maxQueuedNotifications bounds the notifications kept while waiting for replies.
const maxQueuedNotifications = 256

// Client is an S7CommPlus session with a PLC. Its methods are safe for concurrent use;
// requests are sent one at a time.
//
// A transport, protocol or integrity failure, or a timeout, closes the session: the
// stream can no longer be trusted. A PLC error for a request or an item (ErrPLC) leaves
// it open.
type Client struct {
	mu              sync.Mutex
	opts            Options
	conn            *isoConn
	stream          *pduStream
	s               session
	protectionLevel *uint32
	notifications   [][]byte
	closed          bool
	lastHeader      ResponseHeader

	tls             *tls.Conn
	cotp            *cotpConn
	tlsState        tls.ConnectionState
	peerFingerprint []byte
	// omsSecret keys the new TLS legitimation; it rolls after each answer sent.
	omsSecret []byte
	// Legitimation is what the password legitimation of a TLS session did at Dial, if
	// it ran.
	legitimation *LegitimationReport

	// peer is the address dialled, for remembering PLCs that refuse renewals.
	peer string
	// probedKey is the bundled public key a probe found the PLC accepts, for reconnects.
	probedKey string
	// probeFamily is the key family to probe after a setup that found none to use;
	// awaitingKeySetup says a SessionSetup with a SecurityKey was sent and not accepted.
	probeFamily      string
	awaitingKeySetup bool
	renewTimer       *time.Timer
	renewErr         error

	// reconnectMu serializes automatic reconnects; generation counts reconnects.
	reconnectMu       sync.Mutex
	generation        uint64
	lastAutoReconnect time.Time
	autoReconnect     bool
	// tags has its own lock, taken before mu.
	tags tagCatalog
	// userClosed: Close was called, so nothing reconnects automatically.
	userClosed bool

	subscriptions        map[uint32]*subscriptionState
	pendingRestore       []pendingSubscription
	alarmSubscriptions   map[uint32]bool
	blockWatches         map[uint32]blockWatch
	subscriptionCounter  byte
	subscriptionRelation uint32
}

// Dial connects to the PLC at address (host:port; the S7CommPlus port is 102) and sets
// up a plain S7CommPlus session.
func Dial(ctx context.Context, address string, opts *Options) (*Client, error) {
	var o Options
	if opts != nil {
		o = *opts
	}
	c := &Client{opts: o.withDefaults(), peer: address, autoReconnect: o.AutoReconnect}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.open(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// open dials the PLC and sets up the session on a client whose session state is fresh.
// A V1 SessionKey PLC that names only its key family, or no key (an S7-1500 on FW V1.8,
// family 00), gets each bundled key of the family in turn, one session per candidate,
// as s7commplus Client probes them; the accepted key is kept for reconnects.
func (c *Client) open(ctx context.Context) error {
	err := c.openOnce(ctx, c.keyCandidate())
	if err == nil {
		return nil
	}
	tried := map[string]bool{}
	if c.opts.SessionKeyFingerprint == "" && c.probedKey != "" && c.awaitingKeySetup {
		// The key that worked before is refused now: probe the rest of its family.
		tried[c.probedKey] = true
		c.probeFamily = c.probedKey[:2]
		c.probedKey = ""
	}
	if c.probeFamily == "" || c.opts.SessionKeyFingerprint != "" {
		return err
	}
	family, _ := strconv.ParseUint(c.probeFamily, 16, 8)
	candidates := sessionkey.Fingerprints(sessionkey.Family(family))
	rejected := 0
	for _, candidate := range candidates {
		if tried[candidate] {
			continue
		}
		c.resetSessionState()
		err = c.openOnce(ctx, candidate)
		if err == nil {
			c.probedKey = candidate
			return nil
		}
		if !c.awaitingKeySetup {
			return err
		}
		rejected++
		if ctx.Err() != nil {
			return err
		}
	}
	if rejected == 0 {
		return err
	}
	return fmt.Errorf("%w: the PLC refused all %d bundled public keys of key family %02X (last: %w)", ErrConnection, rejected, family, err)
}

// keyCandidate is the public key to offer a PLC that does not name its key in full.
func (c *Client) keyCandidate() string {
	if c.opts.SessionKeyFingerprint != "" {
		return c.opts.SessionKeyFingerprint
	}
	return c.probedKey
}

// resetSessionState clears what a failed connection attempt left, before the next one.
func (c *Client) resetSessionState() {
	c.s = session{}
	c.protectionLevel, c.notifications, c.lastHeader = nil, nil, ResponseHeader{}
}

// openOnce dials the PLC and sets up one session, offering candidate as the public key
// when the PLC does not name its key in full.
func (c *Client) openOnce(ctx context.Context, candidate string) error {
	c.probeFamily, c.awaitingKeySetup = "", false
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	conn, err := dialISO(ctx, c.peer, c.opts.Timeout)
	if err != nil {
		c.closed = true
		return err
	}
	c.conn, c.closed = conn, false
	c.stream = &pduStream{source: conn}
	if c.opts.TLS {
		host, _, err := net.SplitHostPort(c.peer)
		if err != nil {
			host = c.peer
		}
		if err := c.startTLS(host); err != nil {
			c.closeTransport()
			return err
		}
	}
	if err := c.setup(candidate); err != nil {
		c.closeTransport()
		return err
	}
	c.scheduleRenewal()
	return nil
}

// Reconnect closes the session, if it is still open, and sets up a new one with the
// options of Dial; a password legitimates it again. Data subscriptions that were live
// are kept for Resubscribe; alarm subscriptions must be created again, and queued
// notifications are dropped. A failed attempt can be repeated.
func (c *Client) Reconnect(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.deleteSessionLocked()
	}
	c.closeTransport()
	for id, state := range c.subscriptions {
		c.pendingRestore = append(c.pendingRestore, pendingSubscription{id, state})
	}
	sort.Slice(c.pendingRestore, func(i, j int) bool { return c.pendingRestore[i].oldID < c.pendingRestore[j].oldID })
	c.s = session{}
	c.protectionLevel, c.notifications, c.lastHeader = nil, nil, ResponseHeader{}
	c.tls, c.cotp, c.tlsState, c.peerFingerprint, c.omsSecret, c.legitimation = nil, nil, tls.ConnectionState{}, nil, nil, nil
	c.renewErr = nil
	c.subscriptions, c.alarmSubscriptions, c.subscriptionCounter, c.subscriptionRelation = nil, nil, 0, 0
	c.blockWatches = nil
	c.generation++
	c.userClosed = false
	return c.open(ctx)
}

// DialHostPort is Dial with a host and a port.
func DialHostPort(ctx context.Context, host string, port int, opts *Options) (*Client, error) {
	return Dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)), opts)
}

// setup runs CreateObject, the SessionSetup that echoes the ServerSessionVersion (with
// the SecurityKey of a V1 SessionKey session when the PLC asks for one), the SessionKey
// activation and password legitimation, and reads the protection level, as s7commplus
// S7CommPlusConnection.connect does without TLS.
func (c *Client) setup(candidate string) error {
	p := c.s.encodeCreateObject(c.opts.SessionRole)
	if err := c.sendFrame(p.frame); err != nil {
		return err
	}
	version, payload, err := c.awaitReply(p, c.stepDeadline())
	if err != nil {
		return err
	}
	if err := c.s.applyCreateObjectReply(version, payload); err != nil {
		return err
	}
	if c.s.tls {
		// Data requests over TLS are V2 frames, whatever the CreateObject reply's version.
		c.s.version = VersionV2
	} else if c.s.version >= VersionV2 {
		return connectionError("PLC reports S7CommPlus V%d, which needs TLS: connect with Options.TLS", c.s.version)
	}
	var securityKey, sessionKey []byte
	if !c.s.tls && c.s.challenge != nil {
		fingerprint, err := c.chooseKey(candidate)
		if err != nil {
			return err
		}
		publicKey, family, err := sessionkey.PublicKey(fingerprint)
		if err != nil {
			return errNoSessionKey(err.Error())
		}
		var blob []byte
		blob, sessionKey, err = c.sessionKeyBlob(c.s.challenge, publicKey, family)
		if err != nil {
			return errNoSessionKey(err.Error())
		}
		securityKey = encodeSecurityKey(publicKey, family, blob, sessionKey)
		c.s.family, c.s.publicKey, c.s.keyFingerprint = family, publicKey, fingerprint
	}
	setup := c.s.encodeSessionSetup(securityKey)
	c.awaitingKeySetup = securityKey != nil
	if err := c.sendFrame(setup.frame); err != nil {
		return err
	}
	_, reply, err := c.awaitReply(setup, c.stepDeadline())
	if err != nil {
		return err
	}
	rv, err := returnValueOf(reply)
	if err != nil {
		return err
	}
	if rv != 0 {
		what := "S7CommPlus session setup"
		if sessionKey != nil {
			what = "SessionKey setup"
		}
		return fmt.Errorf("%w: %s was rejected by the PLC (return value %s)", ErrConnection, what, ShowCode(rv))
	}
	c.awaitingKeySetup = false
	if sessionKey != nil {
		c.s.sessionKey = sessionKey
		c.s.withIntegrity = true
		if err := c.activateAndLegitimate(); err != nil {
			return err
		}
	}
	if c.s.tls {
		// V2 IntegrityIds, both counters from 0.
		c.s.withIntegrity = true
		c.s.integrityRead, c.s.integrityWrite = 0, 0
	}
	if err := c.readProtectionLevel(); err != nil {
		return err
	}
	if c.s.tls && c.opts.Password != "" {
		report, err := c.authenticateLocked(c.opts.Password, c.opts.Username)
		if err != nil {
			return err
		}
		c.legitimation = report
	}
	return nil
}

// stepDeadline is the deadline of one step of the session setup, from now.
func (c *Client) stepDeadline() time.Time {
	return time.Now().Add(c.opts.Timeout)
}

// readProtectionLevel reads the session's effective protection level. A PLC that does
// not report one is still usable: the level is then unknown.
func (c *Client) readProtectionLevel() error {
	c.protectionLevel = nil
	levelPayload := buildGetVarSubstreamedPayload(c.s.id, IDEffectiveProtectionLevel, c.s.fixedQualifier())
	r, err := c.exchangeLocked(FunctionGetVarSubstreamed, levelPayload, 4, c.opts.RequestTimeout)
	if err != nil {
		if errors.Is(err, ErrPLC) {
			return nil
		}
		return err
	}
	if level, err := DecodeProtectionLevel(r.body); err == nil {
		c.protectionLevel = &level
	}
	return nil
}

// sessionPreLegitimized is the CreateObject result of a session that needs no password.
const sessionPreLegitimized = 17

// activateAndLegitimate runs the steps after an accepted SessionKey setup: the
// address-323 activation (only on an S7-1500: an S7-1200 and PLCSIM reset the next
// CreateObject after it, s7commplus _sends_session_activation),
// the password legitimation when there is a password and the session is not already
// legitimized, and the S7-1200's IntegrityId skip (s7commplus
// _skip_integrity_ids_after_legitimation).
func (c *Client) activateAndLegitimate() error {
	family := c.s.family
	if family == sessionkey.FamilyS71500 {
		sequence := c.s.sequence
		r, err := c.exchangeLocked(FunctionSetVariable, buildActivationPayload(c.s.id, sequence), 3, c.opts.RequestTimeout)
		if err != nil && !errors.Is(err, errGenericErrorReply) {
			return err
		}
		if err == nil && r.header.Function != FunctionError && family == sessionkey.FamilyS71500 {
			// The PLC expects the next write IntegrityId to follow the activation's key
			// qualifier, its sequence number (TIA Portal activates with 4, writes with 5).
			c.s.integrityWrite = uint32(sequence) + 1
		}
	}
	legitimated := c.opts.Password != "" && int16(uint16(c.s.createReturnValue)) != sessionPreLegitimized
	if legitimated {
		payload, tail := buildChallengeReadPayload(family, c.s.id, c.s.sequence)
		r, err := c.exchangeLocked(FunctionGetVarSubstreamed, payload, tail, c.opts.RequestTimeout)
		if err != nil {
			return err
		}
		challenge, err := DecodeLegitimationChallenge(r.body)
		if err != nil {
			return fmt.Errorf("legitimation challenge: %w", err)
		}
		if len(challenge) != 20 {
			return protocolError("legitimation challenge has %d bytes, not 20", len(challenge))
		}
		blob, err := sessionkey.SolveLegitimation(challenge, c.s.publicKey, family, c.s.sessionKey, c.opts.Password, rand.Reader)
		if err != nil {
			return err
		}
		r, err = c.exchangeLocked(FunctionSetVarSubstreamed, buildLegitimationPayload(c.s.id, blob), 4, c.opts.RequestTimeout)
		if err != nil {
			return err
		}
		if err := checkLegitimationReply(r.body, r.raw); err != nil {
			return err
		}
	}
	if family == sessionkey.FamilyS71200 {
		c.s.integrityRead++
		if !legitimated {
			c.s.integrityWrite++
		}
	}
	return nil
}

// awaitReplyHeader is awaitReply with the reply's header.
func (c *Client) awaitReplyHeader(p pending, deadline time.Time) (ResponseHeader, []byte, error) {
	_, payload, err := c.awaitReply(p, deadline)
	return c.lastHeader, payload, err
}

// awaitReply waits for the reply to p and returns its frame version and payload:
// SystemEvents are checked and skipped, notifications queued and stale replies to
// earlier requests skipped.
func (c *Client) awaitReply(p pending, deadline time.Time) (byte, []byte, error) {
	events, stale := 0, 0
	for {
		version, message, err := c.stream.next(deadline, c.fragments())
		if err != nil {
			return 0, nil, err
		}
		if version == VersionSystemEvent {
			if err := checkSystemEvent(message); err != nil {
				return 0, nil, err
			}
			if events++; events > maxSystemEventsPerReply {
				return 0, nil, protocolError("too many SystemEvents while waiting for a reply")
			}
			continue
		}
		switch classifyIncoming(message, p.sequence) {
		case incomingNotification:
			if len(c.notifications) < maxQueuedNotifications {
				c.notifications = append(c.notifications, message)
			}
			continue
		case incomingStale:
			if stale++; stale > maxStaleRepliesPerWait {
				return 0, nil, protocolError("too many stale replies while waiting for sequence %d", p.sequence)
			}
			continue
		case incomingUnexpected:
			return 0, nil, protocolError("unexpected opcode 0x%02X while waiting for a reply", message[0])
		}
		h, payload, err := c.s.checkReply(p, message)
		if err != nil {
			return 0, nil, err
		}
		c.lastHeader = h
		return version, payload, nil
	}
}

// fragments returns the function that unwraps the fragments of one reply: a SessionKey
// session's are V3 frames whose HMACs are checked; a V3 frame of a session without a
// SessionKey still starts with the integrity envelope, which nothing verifies.
func (c *Client) fragments() func(version byte, data []byte) ([]byte, error) {
	if c.s.sessionKey != nil {
		verifier := newFragmentVerifier(c.s.sessionKey, c.s.family)
		return func(version byte, data []byte) ([]byte, error) {
			if version != VersionV3 {
				return nil, integrityError("SessionKey reply used unauthenticated frame version V%d", version)
			}
			return verifier.verify(data)
		}
	}
	return plainFragment
}

// plainFragment is the application data of a fragment without a session key: after the
// integrity envelope of a V3 frame, which nothing verifies.
func plainFragment(version byte, data []byte) ([]byte, error) {
	if version == VersionV3 && len(data) > 0 {
		n := int(data[0])
		if len(data) <= 1+n {
			return nil, protocolError("truncated S7CommPlus V3 integrity envelope")
		}
		return data[1+n:], nil
	}
	return data, nil
}

// What a reply wait does with a message (s7commplus SessionCore._sort_incoming).
const (
	incomingReply = iota
	incomingNotification
	incomingStale
	incomingUnexpected
)

// classifyIncoming sorts a message that arrives while waiting for the reply with sequence
// number expected: a notification is queued, a response to one of the 32767 requests
// before it is stale, any other response (or a message shorter than a response header)
// is the reply, and any other opcode is unexpected.
func classifyIncoming(message []byte, expected uint16) int {
	if len(message) < 10 {
		return incomingReply
	}
	switch message[0] {
	case OpcodeNotification:
		return incomingNotification
	case OpcodeResponse, OpcodeResponse2:
		seq := binary.BigEndian.Uint16(message[7:])
		if d := expected - seq; d != 0 && d < 0x8000 {
			return incomingStale
		}
		return incomingReply
	}
	return incomingUnexpected
}

// reply is a checked reply: its header, its body without the IntegrityId, its payload as
// received, and where its IntegrityId was.
type reply struct {
	header    ResponseHeader
	body, raw []byte
	integrity replyIntegrity
}

// errGenericErrorReply is a request answered with the generic error function.
var errGenericErrorReply = errorf(ErrPLC, "PLC answered with the generic error function")

// exchangeLocked sends one request and returns its checked reply. A failure other than
// a PLC error closes the session.
func (c *Client) exchangeLocked(function uint16, payload []byte, tail int, timeout time.Duration) (reply, error) {
	if c.closed || c.conn == nil {
		return reply{}, connectionError("not connected")
	}
	p := c.s.encodeRequest(function, payload, tail)
	if err := c.sendRequest(p); err != nil {
		return reply{}, err
	}
	return c.receiveReply(p, timeout)
}

func (c *Client) sendRequest(p pending) error {
	if err := c.sendFrame(p.frame); err != nil {
		c.closeTransport()
		return err
	}
	c.s.requestSent(p)
	return nil
}

// receiveReply returns the checked reply to p.
func (c *Client) receiveReply(p pending, timeout time.Duration) (reply, error) {
	h, raw, err := c.awaitReplyHeader(p, time.Now().Add(timeout))
	if err != nil {
		c.closeTransport()
		return reply{}, err
	}
	r := reply{header: h, body: raw, raw: raw}
	if h.Function == FunctionError {
		return r, errGenericErrorReply
	}
	if c.s.usesIntegrityID() {
		var fill int
		if c.s.sessionKey != nil {
			r.integrity, fill = responseIntegrity(c.opts.Emulator, c.s.family, p.function)
		} else {
			r.integrity, fill = tlsResponseIntegrity(p.function)
		}
		if r.body, err = stripIntegrity(r.integrity, fill, raw); err != nil {
			c.closeTransport()
			return reply{}, err
		}
	}
	return r, nil
}

func (c *Client) exchange(function uint16, payload []byte, tail int) (reply, error) {
	timeout := c.opts.RequestTimeout
	if function == FunctionExplore {
		timeout = c.opts.ExploreTimeout
	}
	return c.exchangeLocked(function, payload, tail, timeout)
}

// exchangeReads sends read requests, up to Options.MaxParallel of them before the first
// reply, and hands each reply to handle in order. A PLC answers requests in the order it
// got them. After a refusal, or an error of handle, no more are sent, but the replies on
// their way are read, so that the session stays usable.
func (c *Client) exchangeReads(function uint16, payloads [][]byte, tail int, handle func(i int, r reply) error) error {
	if c.closed || c.conn == nil {
		return connectionError("not connected")
	}
	var waiting []pending
	var failure error
	for next, done := 0, 0; ; done++ {
		for failure == nil && next < len(payloads) && len(waiting) < c.opts.MaxParallel {
			p := c.s.encodeRequest(function, payloads[next], tail)
			if err := c.sendRequest(p); err != nil {
				return err
			}
			waiting = append(waiting, p)
			next++
		}
		if len(waiting) == 0 {
			return failure
		}
		r, err := c.receiveReply(waiting[0], c.opts.RequestTimeout)
		waiting = waiting[1:]
		if err == nil && failure == nil {
			err = handle(done, r)
		}
		if c.closed {
			if failure != nil {
				return failure
			}
			return err
		}
		if failure == nil {
			failure = err
		}
	}
}

func (c *Client) closeTransport() {
	if c.renewTimer != nil {
		c.renewTimer.Stop()
		c.renewTimer = nil
	}
	c.tls = nil
	if c.conn != nil {
		_ = c.conn.close()
		c.conn = nil
	}
	c.closed = true
}

// Close ends the session with a DeleteObject (best effort) and closes the connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.userClosed = true
	if c.conn == nil {
		c.closed = true
		return nil
	}
	c.deleteSessionLocked()
	c.closeTransport()
	return nil
}

// deleteSessionLocked ends the session with a DeleteObject, best effort.
func (c *Client) deleteSessionLocked() {
	c.conn.shuttingDown = true
	_ = c.sendFrame(c.s.encodeDeleteSession())
}

// ProtocolVersion is the session's frame version (1, 2 or 3).
func (c *Client) ProtocolVersion() byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.version
}

// SessionID is the session id the PLC assigned.
func (c *Client) SessionID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.id
}

// ProtectionLevel is the session's effective protection level, if the PLC reported one:
// 0 no protection, 1 full access, 2 read access, 3 HMI access, 4 no access.
func (c *Client) ProtectionLevel() (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.protectionLevel == nil {
		return 0, false
	}
	return *c.protectionLevel, true
}

// Notifications returns and forgets the notification messages received while waiting
// for replies.
func (c *Client) Notifications() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.notifications
	c.notifications = nil
	return out
}

// ReadMulti reads several addresses. A batch over the limits is split over several
// requests, sent in order and up to Options.MaxParallel at once. Each result holds the
// value or the PLC's error for the item; the returned error is for the requests themselves.
func (c *Client) ReadMulti(addresses []Address) (results []ItemResult, err error) {
	err = c.autoRetry(func() error { results, err = c.readMulti(addresses); return err })
	return results, err
}

func (c *Client) readMulti(addresses []Address) ([]ItemResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fixed := c.s.fixedQualifier()
	ranges, payloads, err := planRequests(len(addresses), c.opts.Limits, c.s.requestFrameOverhead(),
		func(start, end int) []byte { return buildReadPayload(addresses[start:end], fixed) })
	if err != nil {
		return nil, err
	}
	out := make([]ItemResult, 0, len(addresses))
	err = c.exchangeReads(FunctionGetMultiVariables, payloads, 4, func(i int, rep reply) error {
		decoded, err := decodeReadReply(rep.body)
		if err != nil {
			c.closeTransport()
			return fmt.Errorf("read reply: %w", err)
		}
		count := ranges[i][1] - ranges[i][0]
		results, err := decoded.results(count, "GetMultiVariables")
		var rv *ReturnValueError
		if errors.As(err, &rv) {
			// A request refused as a whole fails each of its items.
			results = make([]ItemResult, count)
			for j := range results {
				results[j].Err = err
			}
		} else if err != nil {
			return err
		}
		for j, address := range addresses[ranges[i][0]:ranges[i][1]] {
			if results[j].Err == nil {
				if err := address.checkSize(results[j].Value); err != nil {
					results[j] = ItemResult{Err: err}
				}
			}
		}
		out = append(out, results...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Read reads one address.
func (c *Client) Read(address Address) (v Value, err error) {
	err = c.autoRetry(func() error { v, err = c.read(address); return err })
	return v, err
}

func (c *Client) read(address Address) (Value, error) {
	results, err := c.readMulti([]Address{address})
	if err != nil {
		return Value{}, err
	}
	return results[0].Value, results[0].Err
}

// ReadDB reads size bytes at start of data block db.
func (c *Client) ReadDB(db uint16, start, size uint32) ([]byte, error) {
	var v Value
	err := c.autoRetry(func() (err error) { v, err = c.read(DBAddress(db, start, size)); return err })
	if err != nil {
		return nil, err
	}
	return v.Bytes(), nil
}

// ReadArea reads size bytes at start of a controller area (AreaInputs, AreaOutputs,
// AreaMarkers).
func (c *Client) ReadArea(area, start, size uint32) ([]byte, error) {
	var v Value
	err := c.autoRetry(func() (err error) { v, err = c.read(AreaAddress(area, start, size)); return err })
	if err != nil {
		return nil, err
	}
	return v.Bytes(), nil
}

// WriteError reports the items of a write the PLC refused, numbered from 0 in the
// order they were given, with the PLC's error code.
type WriteError struct {
	Refused map[int]uint64
}

func (e *WriteError) Error() string {
	return fmt.Sprintf("s7commplus: PLC refused %d of the written items", len(e.Refused))
}

// Is makes a WriteError match ErrPLC.
func (e *WriteError) Is(target error) bool { return target == ErrPLC }

// WriteMulti writes several items. A batch over the limits is split over several
// requests, sent in order, so it is not atomic: the PLC writes every item it does not
// refuse. Refused items are reported, after the last request, as a *WriteError.
func (c *Client) WriteMulti(items []WriteItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fixed := c.s.fixedQualifier()
	ranges, payloads, err := planRequests(len(items), c.opts.Limits, c.s.requestFrameOverhead(),
		func(start, end int) []byte { return buildWritePayload(items[start:end], fixed) })
	if err != nil {
		return err
	}
	refused := map[int]uint64{}
	for i, r := range ranges {
		rep, err := c.exchange(FunctionSetMultiVariables, payloads[i], 4)
		if err != nil {
			return err
		}
		errs, err := decodeWriteReply(rep.body, r[1]-r[0], rep.integrity == integrityAfterBody)
		if err != nil {
			c.closeTransport()
			return fmt.Errorf("write reply: %w", err)
		}
		for item, code := range errs {
			refused[r[0]+item-1] = code
		}
	}
	if len(refused) > 0 {
		return &WriteError{Refused: refused}
	}
	return nil
}

// Write writes one value.
func (c *Client) Write(address Address, value Value) error {
	return singleWrite(c.WriteMulti([]WriteItem{{Address: address, Value: value}}))
}

func singleWrite(err error) error {
	var we *WriteError
	if errors.As(err, &we) {
		return &ReturnValueError{Operation: "write", Code: we.Refused[0]}
	}
	return err
}

// WriteDB writes data at start of data block db, as a BLOB.
func (c *Client) WriteDB(db uint16, start uint32, data []byte) error {
	return c.Write(DBAddress(db, start, uint32(len(data))), BlobValue(data))
}

// WriteArea writes data at start of a controller area, as a BLOB.
func (c *Client) WriteArea(area, start uint32, data []byte) error {
	return c.Write(AreaAddress(area, start, uint32(len(data))), BlobValue(data))
}

// Explore asks for an object's tree (with the given attributes; none: all) and returns
// the items of the reply's trees.
func (c *Client) Explore(object uint32, attributes []uint32) ([]Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionExplore, buildExplorePayload(object, attributes), 5)
	if err != nil {
		return nil, err
	}
	return exploreItems(r.body, c.opts.ExploreHeader, c.s.usesIntegrityID())
}

// exploreItems decodes the trees of an EXPLORE reply. A controller follows the return
// value with the ExploreId (and in a SessionKey session the IntegrityId) before the
// objects; the s7commplus emulator starts the objects right away. With header nil the
// layout is detected: objects start with 0xA1.
func exploreItems(payload []byte, header *bool, integrityID bool) ([]Item, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return nil, fmt.Errorf("EXPLORE reply: %w", err)
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: "EXPLORE", Code: rv}
	}
	hasHeader := c.remaining() > 0 && c.data[c.offset] != ElementStartOfObject
	if header != nil {
		hasHeader = *header
	}
	if hasHeader {
		if _, err := c.u32(); err != nil {
			return nil, fmt.Errorf("EXPLORE id: %w", err)
		}
		if integrityID {
			if _, err := c.vu32(); err != nil {
				return nil, fmt.Errorf("EXPLORE IntegrityId: %w", err)
			}
		}
	}
	items, n, err := decodeTrees(c.rest())
	if err != nil {
		return nil, fmt.Errorf("EXPLORE tree: %w", err)
	}
	// A controller ends its objects with zero bytes, or with an IntegrityId and zero
	// bytes. Other bytes after them, such as the rest of an object a damaged byte closed
	// early, are refused rather than ignored (s7commplus-lean exploreItems).
	if hasHeader && !zeroTrailer(c.rest()[n:]) {
		return nil, protocolError("EXPLORE reply: bytes after its objects")
	}
	return items, nil
}

// zeroTrailer reports whether rest is only zero bytes, or a VLQ and zero bytes.
func zeroTrailer(rest []byte) bool {
	zeros := func(b []byte) bool {
		for _, x := range b {
			if x != 0 {
				return false
			}
		}
		return true
	}
	if zeros(rest) {
		return true
	}
	_, n, err := vlq.DecodeUint32(rest)
	return err == nil && zeros(rest[n:])
}

// DataBlock is a data block of the PLC program.
type DataBlock struct {
	RelationID uint32
	Name       string
	Number     uint32
}

// ListDataBlocks lists the data blocks of the PLC program, by EXPLORE of thePLCProgram.
func (c *Client) ListDataBlocks() ([]DataBlock, error) {
	items, err := c.Explore(IDNativeThePLCProgram, []uint32{IDObjectVariableTypeName, IDBlockBlockNumber})
	if err != nil {
		return nil, err
	}
	return collectDataBlocks(items), nil
}

// collectDataBlocks takes each data-block object (class 2574, or 4600 for a technology
// object's DB) with its own name and
// number attributes: an instance data block holds nested objects with names of their
// own (s7commplus-lean collectDataBlocks).
func collectDataBlocks(items []Item) []DataBlock {
	var out []DataBlock
	depth, level := 0, -1
	var cur DataBlock
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			depth++
			if level < 0 && isDataBlockClass(it.ClassID) {
				level = depth
				cur = DataBlock{RelationID: it.RelationID}
			}
		case ItemObjectEnd:
			if depth == level {
				out = append(out, cur)
				level = -1
			}
			depth--
		case ItemAttribute:
			if depth != level || it.Value.Kind != KindScalar {
				continue
			}
			switch {
			case it.ID == IDObjectVariableTypeName && it.Value.Datatype == TypeWString:
				cur.Name = decodeObjectName(it.Value.Raw)
			case it.ID == IDBlockBlockNumber && (it.Value.Datatype == TypeUDInt || it.Value.Datatype == TypeUInt):
				n, _ := it.Value.Uint()
				cur.Number = uint32(n)
			}
		}
	}
	return out
}

// decodeObjectName reads an object name (ObjectVariableTypeName), such as a block name, as
// s7commplus decode_object_name does: UTF-16BE when it holds a zero byte (the emulator),
// else UTF-8 (an S7-1214C sends "Fußboden" as 46 75 C3 9F ..., gijzelaerr/s7commplus-python#325),
// or one character per byte when it is not valid UTF-8; without trailing NULs.
func decodeObjectName(b []byte) string {
	var s string
	switch {
	case bytes.IndexByte(b, 0) >= 0:
		s = utf16BEReplace(b)
	case utf8.Valid(b):
		s = string(b)
	default:
		runes := make([]rune, len(b))
		for i, x := range b {
			runes[i] = rune(x)
		}
		s = string(runes)
	}
	return strings.TrimRight(s, "\x00")
}

// utf16BEReplace is Python's bytes.decode("utf-16-be", errors="replace"): a lone surrogate
// is U+FFFD, and so is a byte left over, together with a high surrogate just before it.
func utf16BEReplace(b []byte) string {
	isHigh := func(u uint16) bool { return 0xD800 <= u && u < 0xDC00 }
	isLow := func(u uint16) bool { return 0xDC00 <= u && u < 0xE000 }
	odd := len(b)%2 == 1
	units := make([]uint16, len(b)/2)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	var out []rune
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case isHigh(u) && i+1 < len(units) && isLow(units[i+1]):
			out = append(out, utf16.DecodeRune(rune(u), rune(units[i+1])))
			i++
		case isHigh(u) && i+1 == len(units):
			out = append(out, utf8.RuneError)
			odd = false
		case isHigh(u) || isLow(u):
			out = append(out, utf8.RuneError)
		default:
			out = append(out, rune(u))
		}
	}
	if odd {
		out = append(out, utf8.RuneError)
	}
	return string(out)
}

// s71500OrderNumber matches an S7-1500 order number in a ServerSessionVersion device
// string: "6ES7 51x-" or the SIPLUS "6AG1 51x-" (s7commplus _S7_1500_ORDER_NUMBER).
var s71500OrderNumber = regexp.MustCompile(`(?:^|;)\s*(?:6ES7|6AG1) 51\d-`)

// sessionKeyBlob builds the SecurityKey blob for a challenge and the key that signs the
// session's frames: the one derived from the blob's key, or that key itself when
// blobKeySigns is set.
func (c *Client) sessionKeyBlob(challenge, publicKey []byte, family sessionkey.Family) (blob, sessionKey []byte, err error) {
	switch {
	case c.s.blobKeySigns:
		return sessionkey.AuthenticateBlobKey(challenge, publicKey, family, c.opts.TestKey2, rand.Reader)
	case c.opts.TestKey2 != nil:
		return sessionkey.AuthenticateWithKey2(challenge, publicKey, family, c.opts.TestKey2, rand.Reader)
	}
	return sessionkey.Authenticate(challenge, publicKey, family, rand.Reader)
}

// chooseKey picks the public key for a V1 SessionKey session: the key id the PLC
// advertised, else the candidate (Options.SessionKeyFingerprint or a probed key), which
// must belong to the advertised family. A PLC that names only its family, or an S7-1500
// that names none (a CPU 1512SP F-1 PN on FW V1.8.4 accepts the bundled family-00 key
// TIA Portal V21 sends, capture of 2026-11-30) or S7-1200 that names none (a CPU 1215C on
// FW V4.0, which also needs blobKeySigns), without a candidate sets probeFamily.
func (c *Client) chooseKey(candidate string) (string, error) {
	advertised := c.s.fingerprint
	c.s.blobKeySigns = false
	if isKeyID(advertised) {
		return advertised, nil
	}
	if advertised == "" {
		device, _ := SessionVersionString(c.s.serverSessionVersion)
		switch {
		case s71500OrderNumber.MatchString(device):
			advertised = "00"
		case s71200OrderNumber.MatchString(device):
			advertised = "01"
			c.s.blobKeySigns = true
		}
	}
	switch {
	case advertised != "" && candidate != "":
		if len(candidate) < 2 || !strings.EqualFold(candidate[:2], advertised) {
			return "", fmt.Errorf("%w: the SessionKey fingerprint %s does not belong to the PLC's key family %s",
				ErrConnection, candidate, advertised)
		}
		return candidate, nil
	case candidate != "":
		return candidate, nil
	case advertised != "":
		c.probeFamily = strings.ToUpper(advertised)
		family, _ := strconv.ParseUint(advertised, 16, 8)
		return "", errNoSessionKey(fmt.Sprintf("the PLC names only its key family %s; set Options.SessionKeyFingerprint to one of %s",
			c.probeFamily, strings.Join(sessionkey.Fingerprints(sessionkey.Family(family)), ", ")))
	}
	return "", errNoSessionKey("the PLC sends a challenge but names no public key; set Options.SessionKeyFingerprint")
}
