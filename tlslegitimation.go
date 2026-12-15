package s7commplus

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Ids of the TLS password legitimation (s7commplus protocol.py LegitimationId, Ids).
const (
	idServerSessionResponse     = 304
	idLegitimationPayloadStruct = 40400
	idLegitimationPayloadType   = 40401
	idLegitimationPayloadUser   = 40402
	idLegitimationPayloadPass   = 40403
)

// tlsResponseIntegrity says where a reply over TLS (V2 frames with IntegrityIds, no
// SessionKey) carries its IntegrityId: read and write replies after the body and before
// four zero bytes (lean-s7commplus TlsClient.readExchange and writeExchange, from a CPU
// 1511-1 PN FW V2.9.9 and the s7commplus emulator), every other reply after a body that
// starts with the return value; an EXPLORE reply's id follows its ExploreId.
func tlsResponseIntegrity(function uint16) (replyIntegrity, int) {
	if function == FunctionGetMultiVariables || function == FunctionSetMultiVariables {
		return integrityTrailing, 4
	}
	return integrityAfterBody, 0
}

// LegacyLegitimationResponse is the legacy legitimation answer: the SHA-1 of the
// password XORed with the 20-byte challenge (s7commplus build_legacy_response).
func LegacyLegitimationResponse(password string, challenge []byte) ([]byte, error) {
	if len(challenge) != 20 {
		return nil, protocolError("unexpected legacy legitimation challenge length: %d", len(challenge))
	}
	digest := sha1.Sum([]byte(password))
	out := make([]byte, 20)
	for i := range out {
		out[i] = digest[i] ^ challenge[i]
	}
	return out, nil
}

// legitimationPlaintext is the struct the new legitimation encrypts: the exchange type,
// the user name and the password, each credential a BLOB with root id 0. Without a user
// name the password travels as its SHA-1 (type legacy), with one as UTF-8 (type new)
// (s7commplus _build_legitimation_payload).
func legitimationPlaintext(password, username string) []byte {
	kind, secret := uint32(1), []byte(nil)
	if username != "" {
		kind, secret = 2, []byte(password)
	} else {
		digest := sha1.Sum([]byte(password))
		secret = digest[:]
	}
	out := binary.BigEndian.AppendUint32([]byte{0, TypeStruct}, idLegitimationPayloadStruct)
	out = vlq.AppendUint32(out, idLegitimationPayloadType)
	out = vlq.AppendUint32(append(out, 0, TypeUDInt), kind)
	out = vlq.AppendUint32(out, idLegitimationPayloadUser)
	out = appendBytes(append(out, 0, TypeBlob, 0), []byte(username))
	out = vlq.AppendUint32(out, idLegitimationPayloadPass)
	out = appendBytes(append(out, 0, TypeBlob, 0), secret)
	return append(out, 0)
}

// NewLegitimationResponse is the new legitimation answer: the credentials struct,
// PKCS#7-padded and AES-256-CBC encrypted under SHA-256 of the OMS secret, with the
// challenge's first 16 bytes as the IV (s7commplus build_new_response).
func NewLegitimationResponse(password, username string, challenge, omsSecret []byte) ([]byte, error) {
	if len(challenge) < aes.BlockSize {
		return nil, protocolError("legitimation challenge has %d bytes, fewer than 16", len(challenge))
	}
	key := sha256.Sum256(omsSecret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	plain := legitimationPlaintext(password, username)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, challenge[:aes.BlockSize]).CryptBlocks(out, plain)
	return out, nil
}

// buildLegacyLegitimationPayload is the SetVariable of address 304 that sends a legacy
// answer as a USINT array.
func buildLegacyLegitimationPayload(session uint32, response []byte) []byte {
	value := appendBytes([]byte{0x10, TypeUSInt}, response)
	return buildSetVariablePayload(session, idServerSessionResponse, value)
}

// buildNewLegitimationPayload is the SetVariable of address 1846 that sends a new answer
// as a BLOB.
func buildNewLegitimationPayload(session uint32, response []byte) []byte {
	value := appendBytes([]byte{0x00, TypeBlob, 0x00}, response)
	return buildSetVariablePayload(session, idLegitimate, value)
}

// checkTLSLegitimationReply refuses a rejected TLS legitimation (s7commplus
// _check_legitimation_response): a delegitimated code, or access denied from the
// security subsystem (0x80008318FFFFFF9C, how a CPU 1211C FW V4.7 refuses a wrong
// password), is a wrong password; any other return value with the sign bit of its
// 16-bit code is a refusal.
func checkTLSLegitimationReply(payload []byte) error {
	if len(payload) == 0 {
		return connectionError("SetVariable response is empty")
	}
	rv, _, err := vlq.DecodeUint64(payload)
	if err != nil {
		return protocolError("malformed SetVariable response: %v", err)
	}
	source := (rv >> 32) & 0xff
	generic := (rv >> 40) & 0x7f
	var code int64
	if source != 0 {
		code = int64(int32(uint32(rv)))
	} else {
		code = int64(int16(uint16(rv)))
	}
	if code == serviceSessionDelegitimated || code == serviceSessionDelegitimatedLegacy ||
		source == errorSourceSecurity && generic == genericAccessDenied {
		return errorf(ErrAuthentication, "legitimation rejected by the PLC (wrong password): return value %s", ShowCode(rv))
	}
	if rv&0x8000 != 0 {
		return connectionError("legitimation rejected by the PLC: return value %s", ShowCode(rv))
	}
	return nil
}

const (
	errorSourceSecurity = 24 // s7commplus ErrorSource.SECU
	genericAccessDenied = 3  // s7commplus GenericError.ACCESS_DENIED
)

// LegitimationReport is what a TLS password legitimation did: the exchange, and the
// protection level before and after it.
type LegitimationReport struct {
	Mode          LegitimationMode
	Before, After uint32
}

// Legitimation is what the password legitimation at Dial did, or nil when none ran (no
// password, the PLC grants full access, or the session is not a TLS session).
func (c *Client) Legitimation() *LegitimationReport {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.legitimation
}

// LegitimationMode is the legitimation exchange the PLC's firmware expects, from the
// device string of its ServerSessionVersion (LegitimationNone when it has none or the
// firmware does not support legitimation).
func (c *Client) LegitimationMode() LegitimationMode {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.legitimationMode()
}

func (c *Client) legitimationMode() LegitimationMode {
	if text, ok := SessionVersionString(c.s.serverSessionVersion); ok {
		return DecideLegitimationMode(text)
	}
	return LegitimationNone
}

// Authenticate legitimates a TLS session with password, and username in the new
// exchange (user management), in the exchange the firmware expects, as s7commplus
// authenticate() does. It returns nil when there was nothing to do: the PLC already
// grants full access, or the password is empty. A refused password fails with
// ErrAuthentication; a PLC that cannot be legitimated (no TLS, no protection level,
// firmware without legitimation, a user name for the legacy exchange) with
// ErrConnection.
func (c *Client) Authenticate(password, username string) (*LegitimationReport, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authenticateLocked(password, username)
}

func (c *Client) authenticateLocked(password, username string) (*LegitimationReport, error) {
	if c.closed || c.conn == nil {
		return nil, connectionError("not connected")
	}
	if !c.s.tls {
		return nil, connectionError("legitimation requires TLS: connect with Options.TLS")
	}
	if c.protectionLevel == nil {
		return nil, connectionError("PLC does not report a protection level, so legitimation cannot be verified")
	}
	before := *c.protectionLevel
	if before <= 1 || password == "" {
		return nil, nil
	}
	mode := c.legitimationMode()
	switch mode {
	case LegitimationNone:
		return nil, connectionError("PLC firmware version does not support legitimation")
	case LegitimationLegacy:
		if username != "" {
			return nil, connectionError("PLC firmware supports only the legacy legitimation, which has no user name; " +
				"log in with the access-level password and no username")
		}
	case LegitimationNew:
		if c.omsSecret == nil {
			return nil, connectionError("new legitimation requires the TLS OMS exporter secret, which only a TLS 1.3 session has")
		}
	}
	r, err := c.exchangeLocked(FunctionGetVarSubstreamed,
		buildGetVarSubstreamedPayload(c.s.id, IDServerSessionRequest, false), 4, c.opts.RequestTimeout)
	if err != nil {
		return nil, fmt.Errorf("legitimation challenge: %w", err)
	}
	challenge, err := DecodeLegitimationChallenge(r.body)
	if err != nil {
		return nil, fmt.Errorf("legitimation challenge: %w", err)
	}
	var payload []byte
	if mode == LegitimationLegacy {
		answer, err := LegacyLegitimationResponse(password, challenge)
		if err != nil {
			return nil, err
		}
		payload = buildLegacyLegitimationPayload(c.s.id, answer)
	} else {
		answer, err := NewLegitimationResponse(password, username, challenge, c.omsSecret)
		if err != nil {
			return nil, err
		}
		payload = buildNewLegitimationPayload(c.s.id, answer)
	}
	r, err = c.exchangeLocked(FunctionSetVariable, payload, 4, c.opts.RequestTimeout)
	if mode == LegitimationNew {
		// The PLC rolls the key after every answer, accepted or not.
		next := sha256.Sum256(c.omsSecret)
		c.omsSecret = next[:]
	}
	if err != nil {
		if err == errGenericErrorReply {
			return nil, connectionError("legitimation answered with the generic error function")
		}
		return nil, err
	}
	if err := checkTLSLegitimationReply(r.body); err != nil {
		return nil, err
	}
	if err := c.readProtectionLevel(); err != nil {
		return nil, err
	}
	if c.protectionLevel == nil {
		return nil, connectionError("legitimation outcome is unverifiable: the PLC stopped reporting its protection level")
	}
	after := *c.protectionLevel
	if after >= before {
		return nil, errorf(ErrAuthentication,
			"legitimation failed, protection level unchanged at %d: the password was refused (wrong password)", after)
	}
	return &LegitimationReport{Mode: mode, Before: before, After: after}, nil
}
