package s7commplus

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// session is the state of an S7CommPlus session and the I/O-free steps of its request
// path, as s7commplus SessionCore keeps them: request numbering and framing, the
// IntegrityId counters and the checks of a reply.
type session struct {
	id       uint32
	sequence uint16
	// version is the frame version of data requests: the version of the CreateObject
	// reply, V2 over TLS.
	version byte
	tls     bool
	// sessionKey is set once a V1 SessionKey setup is accepted: requests are then V3
	// frames with an HMAC-SHA256 under its first 24 bytes.
	sessionKey     []byte
	withIntegrity  bool
	integrityRead  uint32
	integrityWrite uint32

	// family and publicKey are the SessionKey's key family and the PLC public key.
	family    sessionkey.Family
	publicKey []byte
	// blobKeySigns says that the key inside the SecurityKey blob signs the V3 frames,
	// not the one derived from it: on an S7-1200 that names no public key. A CPU 1215C
	// (6ES7 215-1HG40-0XB0) on FW V4.0 resets the connection on the derived key
	// (gijzelaerr/s7commplus-python#335); the only CPU seen to do so.
	blobKeySigns bool

	createReturnValue    uint64
	subscriptionID       uint32
	serverSessionVersion []byte
	// fingerprint is the public key the PLC advertised: a full key id "FF:HHHHHHHHHHHHHHHH",
	// only its key family "FF", or empty.
	fingerprint string
	// keyFingerprint is the public key the session's SecurityKey used.
	keyFingerprint string
	challenge      []byte
	role, roles    *uint32
}

// pending is a request that encodeRequest framed, for sending and checking its reply.
type pending struct {
	function uint16
	sequence uint16
	frame    []byte
	// counter is the IntegrityId counter the request used: 0 none, 1 read, 2 write.
	counter int
}

func (s *session) nextSequence() uint16 {
	seq := s.sequence
	s.sequence++
	return seq
}

func (s *session) usesIntegrityID() bool {
	return s.withIntegrity && (s.version >= VersionV2 || s.sessionKey != nil)
}

// fixedQualifier says how read and write requests write their KeyQualifier: as a fixed
// word in a V1 session, as a VLQ in a V2 or SessionKey session.
func (s *session) fixedQualifier() bool {
	return s.version == VersionV1 && s.sessionKey == nil
}

// frameRequest wraps a request in its frame: V3 with the HMAC envelope in a SessionKey
// session, the session's version otherwise.
func frameRequest(request []byte, version byte, sessionKey []byte) []byte {
	if sessionKey != nil {
		mac := hmac.New(sha256.New, sessionKey[:24])
		mac.Write(request)
		data := append([]byte{0x20}, mac.Sum(nil)...)
		return encodeFrame(VersionV3, append(data, request...))
	}
	return encodeFrame(version, request)
}

// encodeRequest numbers and frames a request. With IntegrityId tracking the IntegrityId
// goes before the payload's last integrityTail bytes (its fill).
func (s *session) encodeRequest(function uint16, payload []byte, integrityTail int) pending {
	flags := byte(0x36)
	if s.sessionKey != nil || flags34Function(function) {
		flags = 0x34
	}
	return s.encodeRequestFlags(function, payload, integrityTail, flags)
}

// encodeRequestFlags is encodeRequest with the transport flags given.
func (s *session) encodeRequestFlags(function uint16, payload []byte, integrityTail int, flags byte) pending {
	seq := s.nextSequence()
	request := encodeRequestHeader(function, seq, s.id, flags)
	p := pending{function: function, sequence: seq}
	if s.usesIntegrityID() {
		var id uint32
		if readFunction(function) {
			id, p.counter = s.integrityRead, 1
		} else {
			id, p.counter = s.integrityWrite, 2
		}
		if len(payload) >= integrityTail {
			request = append(request, payload[:len(payload)-integrityTail]...)
			request = vlq.AppendUint32(request, id)
			request = append(request, payload[len(payload)-integrityTail:]...)
		} else {
			request = vlq.AppendUint32(request, id)
			request = append(request, payload...)
		}
	} else {
		request = append(request, payload...)
	}
	p.frame = frameRequest(request, s.version, s.sessionKey)
	return p
}

// requestSent advances the IntegrityId counter the request used.
func (s *session) requestSent(p pending) {
	switch p.counter {
	case 1:
		s.integrityRead++
	case 2:
		s.integrityWrite++
	}
}

// requestFrameOverhead is how many bytes a request frame adds to its payload: the frame
// header and trailer, the request header, and in a session with IntegrityIds the
// IntegrityId (at most five bytes), in a SessionKey session also the HMAC envelope.
func (s *session) requestFrameOverhead() int {
	overhead := 4 + 14 + 4
	if s.usesIntegrityID() {
		overhead += 5
	}
	if s.sessionKey != nil {
		overhead += 33
	}
	return overhead
}

// checkReply checks that a reply message answers p and returns its header and payload.
func (s *session) checkReply(p pending, message []byte) (ResponseHeader, []byte, error) {
	h, err := decodeResponseHeader(message)
	if err != nil {
		return h, nil, err
	}
	if h.Function != p.function && h.Function != FunctionError {
		return h, nil, protocolError("reply function 0x%04X does not answer function 0x%04X", h.Function, p.function)
	}
	if h.Sequence != p.sequence {
		return h, nil, protocolError("reply sequence %d does not answer sequence %d", h.Sequence, p.sequence)
	}
	payload := message[10:]
	return h, payload, nil
}

// encodeCreateObject frames the CreateObject that opens a session: a NullServerSession
// with the TIA-Portal-style client identification s7commplus sends (V1-initial S7-1200
// firmware returns its ServerSessionVersion only for that, gijzelaerr/python-snap7#712).
// role is the ServerSession.Role to ask for; 0 sends none.
func (s *session) encodeCreateObject(role uint32) pending {
	seq := s.nextSequence()
	r := encodeRequestHeader(FunctionCreateObject, seq, IDObjectNullServerSession, 0x36)
	r = binary.BigEndian.AppendUint32(r, IDObjectServerSessionContain)
	r = append(r, 0x00, TypeUDInt)
	r = vlq.AppendUint32(r, 0)
	r = append(r, 0, 0, 0, 0)
	r = append(r, ElementStartOfObject)
	r = binary.BigEndian.AppendUint32(r, IDGetNewRIDOnServer)
	r = vlq.AppendUint32(r, IDClassServerSession)
	r = vlq.AppendUint32(r, 0)
	r = vlq.AppendUint32(r, 0)
	wstring := func(id uint32, text string) {
		r = append(r, ElementAttribute)
		r = vlq.AppendUint32(r, id)
		r = append(r, 0x00, TypeWString)
		r = appendBytes(r, []byte(text))
	}
	const client = "s7commplus"
	wstring(233, client)
	wstring(289, "1:::6.0::"+client)
	wstring(296, client)
	wstring(297, "")
	wstring(298, client)
	if role != 0 {
		r = append(r, ElementAttribute)
		r = vlq.AppendUint32(r, IDServerSessionRole)
		r = append(r, 0x00, TypeUDInt)
		r = vlq.AppendUint32(r, role)
	}
	r = append(r, ElementAttribute)
	r = vlq.AppendUint32(r, IDServerSessionClientRID)
	r = append(r, 0x00, TypeRID, 0x80, 0xc3, 0xc9, 0x01)
	wstring(301, "")
	r = append(r, ElementStartOfObject)
	r = binary.BigEndian.AppendUint32(r, IDGetNewRIDOnServer)
	r = vlq.AppendUint32(r, IDClassSubscriptions)
	r = vlq.AppendUint32(r, 0)
	r = vlq.AppendUint32(r, 0)
	wstring(233, "SubscriptionContainer")
	r = append(r, ElementTerminatingObject, ElementTerminatingObject, 0, 0, 0, 0)
	return pending{function: FunctionCreateObject, sequence: seq, frame: encodeFrame(VersionV1, r)}
}

// applyCreateObjectReply takes the session id, the protocol version and the session
// attributes from the CreateObject reply (s7commplus-lean decodeCreateObjectReply).
func (s *session) applyCreateObjectReply(version byte, payload []byte) error {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return fmt.Errorf("CreateObject reply: %w", err)
	}
	s.createReturnValue = rv
	count, err := c.u8()
	if err != nil {
		return fmt.Errorf("CreateObject reply: %w", err)
	}
	if count == 0 {
		if rv != 0 {
			return &ReturnValueError{Operation: "CreateObject", Code: rv}
		}
		return protocolError("CreateObject reply carries no object id")
	}
	ids := make([]uint32, count)
	for i := range ids {
		if ids[i], err = c.vu32(); err != nil {
			return fmt.Errorf("CreateObject reply: %w", err)
		}
	}
	// Only the sign bit of the low 16 bits marks a refusal: a CPU 1512SP F-1 PN FW V2.6
	// answers a usable CreateObject with 0x4000800000000011.
	if rv&0x8000 != 0 {
		return &ReturnValueError{Operation: "CreateObject", Code: rv}
	}
	items, err := decodeTree(c)
	if err != nil {
		return fmt.Errorf("CreateObject reply: %w", err)
	}
	ssv, ok := attributeBytes(IDServerSessionVersion, items, payload)
	if !ok {
		return protocolError("CreateObject reply has no ServerSessionVersion; S7CommPlus session setup cannot continue")
	}
	s.id = ids[0]
	if len(ids) > 1 {
		s.subscriptionID = ids[1]
	}
	s.version = version
	s.serverSessionVersion = append([]byte(nil), ssv...)
	for _, it := range items {
		if it.Kind != ItemAttribute || it.Value.Kind == KindSparse {
			continue
		}
		switch {
		case it.ID == IDObjectVariableTypeName && s.fingerprint == "":
			// A full key id, or only the key family, as older PLCs advertise it
			// (s7commplus parse_family_identifier).
			if text, ok := it.Value.Text(); ok && utf8.ValidString(text) && (isKeyID(text) || isKeyFamily(text)) {
				s.fingerprint = text
			}
		case it.ID == IDServerSessionRequest && s.challenge == nil && it.Value.Kind == KindArray && it.Value.Datatype == TypeUSInt:
			s.challenge = append([]byte(nil), it.Value.Raw...)
		case (it.ID == IDServerSessionRole || it.ID == IDServerSessionRoles) && it.Value.Kind == KindScalar && it.Value.Datatype == TypeUDInt:
			v, _ := it.Value.Uint()
			v32 := uint32(v)
			if it.ID == IDServerSessionRole {
				s.role = &v32
			} else {
				s.roles = &v32
			}
		}
	}
	return nil
}

// stripPaomString empties the PAOM device string (element 319) of a ServerSessionVersion
// before it is echoed: real PLCs reject the echo with it, and TIA Portal strips it too
// (s7commplus _strip_paom_string_in_session_version).
func stripPaomString(ssv []byte) []byte {
	needle := []byte{0x82, 0x3f, 0x00, TypeWString}
	for i := 0; i+len(needle) <= len(ssv); i++ {
		if string(ssv[i:i+len(needle)]) != string(needle) {
			continue
		}
		after := i + len(needle)
		length, n, err := vlq.DecodeUint32(ssv[after:])
		if err != nil || uint64(after+n)+uint64(length) > uint64(len(ssv)) {
			return ssv
		}
		out := append([]byte(nil), ssv[:after]...)
		out = append(out, 0x00)
		return append(out, ssv[after+n+int(length):]...)
	}
	return ssv
}

// encodeSessionSetup frames the SetMultiVariables that echoes the ServerSessionVersion,
// and in a V1 SessionKey setup writes the SecurityKey to address 1830 as well. It is
// always a V2 frame with transport flags 0x34 and no IntegrityId.
func (s *session) encodeSessionSetup(securityKey []byte) pending {
	seq := s.nextSequence()
	r := encodeRequestHeader(FunctionSetMultiVariables, seq, s.id, 0x34)
	r = binary.BigEndian.AppendUint32(r, s.id)
	if securityKey != nil {
		r = vlq.AppendUint32(r, 2)
		r = vlq.AppendUint32(r, 2)
		r = vlq.AppendUint32(r, IDSessionSetupLegitimation)
		r = vlq.AppendUint32(r, IDServerSessionVersion)
		r = vlq.AppendUint32(r, 1)
		r = append(r, securityKey...)
		r = vlq.AppendUint32(r, 2)
	} else {
		r = vlq.AppendUint32(r, 1)
		r = vlq.AppendUint32(r, 1)
		r = vlq.AppendUint32(r, IDServerSessionVersion)
		r = vlq.AppendUint32(r, 1)
	}
	echo := s.serverSessionVersion
	if securityKey != nil && s.family == sessionkey.FamilyPlcsim {
		// PLCSIM refuses the later legitimation unless the echo carries the S7-1500
		// values of elements 315-318.
		echo = patchPlcsimServerSessionVersion(echo)
	}
	r = append(r, stripPaomString(echo)...)
	r = append(r, 0x00)
	// TIA Portal sends the V2 qualifier with blobKeySigns; that CPU is only tested with it.
	r = encodeObjectQualifier(r, 0, s.version == VersionV1 && !(securityKey != nil && s.blobKeySigns))
	r = append(r, 0, 0, 0, 0)
	return pending{function: FunctionSetMultiVariables, sequence: seq, frame: encodeFrame(VersionV2, r)}
}

// encodeInitSSL frames the InitSSL request that announces TLS.
func (s *session) encodeInitSSL() pending {
	seq := s.nextSequence()
	r := encodeRequestHeader(FunctionInitSSL, seq, 0, 0x30)
	r = append(r, 0, 0, 0, 0)
	return pending{function: FunctionInitSSL, sequence: seq, frame: encodeFrame(VersionV1, r)}
}

// encodeDeleteSession frames the DeleteObject that ends the session.
func (s *session) encodeDeleteSession() []byte {
	seq := s.nextSequence()
	r := encodeRequestHeader(FunctionDeleteObject, seq, s.id, 0x34)
	r = append(r, 0, 0, 0, 0)
	return encodeFrame(s.version, r)
}

// isKeyID says whether text is a full public key id "FF:HHHHHHHHHHHHHHHH".
func isKeyID(text string) bool {
	return utf8.RuneCountInString(text) == 19 && []rune(text)[2] == ':'
}

// isKeyFamily says whether text names only a key family: two hex digits.
func isKeyFamily(text string) bool {
	if len(text) != 2 {
		return false
	}
	_, err := strconv.ParseUint(text, 16, 8)
	return err == nil
}
