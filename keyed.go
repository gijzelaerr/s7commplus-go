package s7commplus

import (
	"encoding/binary"
	"fmt"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Ids of the V1 SessionKey session (s7commplus protocol.py).
const (
	idSessionActivation    = 323
	idLegitimate           = 1846
	idStructSecurityKey    = 1800
	idSecurityKeyID        = 1825
	sessionActivationValue = 5
)

// replyIntegrity says where a SessionKey session's reply carries its IntegrityId
// (s7commplus-lean ResponseIntegrity).
type replyIntegrity int

const (
	integrityNone replyIntegrity = iota
	integrityLeading
	// integrityTrailing: after the body, then fill zero bytes.
	integrityTrailing
	// integrityAfterBody: after the body, which starts with the return value; the body
	// decoders ignore what follows them.
	integrityAfterBody
)

// responseIntegrity is s7commplus-lean responseIntegrity: where a controller, or the
// s7commplus emulator, puts a keyed reply's IntegrityId. PLCSIM puts it after the body of
// every reply (s7commplus _integrity_id_follows_body).
func responseIntegrity(emulator bool, family sessionkey.Family, function uint16) (replyIntegrity, int) {
	s71200 := family == sessionkey.FamilyS71200
	s71500 := family == sessionkey.FamilyS71500
	if function == FunctionSetVarSubstreamed {
		// The return value comes first, as in checkLegitimationReply.
		return integrityAfterBody, 0
	}
	if emulator {
		switch {
		case function == FunctionGetMultiVariables && s71500:
			return integrityTrailing, 4
		case function == FunctionGetMultiVariables:
			return integrityTrailing, 0
		case function == FunctionExplore:
			return integrityAfterBody, 0
		case s71200 && function == FunctionSetMultiVariables:
			return integrityTrailing, 4
		case (s71200 || s71500) && (function == FunctionSetVariable || function == FunctionGetVarSubstreamed ||
			function == FunctionCreateObject || s71500 && function == FunctionSetMultiVariables):
			return integrityAfterBody, 0
		}
		return integrityLeading, 0
	}
	switch {
	case family == sessionkey.FamilyPlcsim:
		return integrityAfterBody, 0
	case function == FunctionGetMultiVariables:
		return integrityTrailing, 4
	case function == FunctionExplore:
		return integrityAfterBody, 0
	case s71200 && (function == FunctionCreateObject || function == FunctionSetMultiVariables ||
		function == FunctionSetVariable || function == FunctionGetVarSubstreamed):
		return integrityAfterBody, 0
	case s71500 && (function == FunctionSetMultiVariables || function == FunctionSetVariable ||
		function == FunctionCreateObject || function == FunctionDeleteObject || function == FunctionGetVarSubstreamed):
		return integrityAfterBody, 0
	}
	return integrityLeading, 0
}

// stripIntegrity returns a keyed reply's body without its IntegrityId.
func stripIntegrity(kind replyIntegrity, fill int, payload []byte) ([]byte, error) {
	switch kind {
	case integrityLeading:
		_, n, err := vlq.DecodeUint32(payload)
		if err != nil {
			return nil, &DecodeError{Offset: 0, Reason: "reply IntegrityId: " + err.Error()}
		}
		return payload[n:], nil
	case integrityTrailing:
		end := len(payload) - fill
		if end < 1 {
			return nil, protocolError("reply too short for its IntegrityId")
		}
		for _, b := range payload[end:] {
			if b != 0 {
				return nil, protocolError("reply IntegrityId fill is not zero")
			}
		}
		// The id is its last byte (high bit clear) and up to four continuation bytes.
		start := end - 1
		if payload[start]&0x80 != 0 {
			return nil, protocolError("reply does not end with an IntegrityId")
		}
		for start > 0 && end-start < 5 && payload[start-1]&0x80 != 0 {
			start--
		}
		return payload[:start], nil
	}
	return payload, nil
}

// encodeSecurityKey is the SecurityKey struct (1800) of the V1 SessionKey setup that wraps
// the blob (s7commplus _encode_security_key_struct).
func encodeSecurityKey(publicKey []byte, family sessionkey.Family, blob, sessionKey []byte) []byte {
	udint := func(out []byte, v uint32) []byte { return vlq.AppendUint32(append(out, 0, TypeUDInt), v) }
	structBegin := func(out []byte, id uint32) []byte {
		return binary.BigEndian.AppendUint32(append(out, 0, TypeStruct), id)
	}
	descriptor := func(out []byte, id [8]byte, flags uint32) []byte {
		out = structBegin(out, idSecurityKeyID)
		out = vlq.AppendUint32(out, 1826)
		out = vlq.AppendUint64(append(out, 0, TypeULInt), binary.LittleEndian.Uint64(id[:]))
		out = udint(vlq.AppendUint32(out, 1827), flags)
		out = udint(vlq.AppendUint32(out, 1828), 0)
		return append(out, 0)
	}
	out := structBegin(nil, idStructSecurityKey)
	out = udint(vlq.AppendUint32(out, 1801), 0)
	out = append(vlq.AppendUint32(out, 1802), 0, TypeUSInt, 0)
	out = descriptor(vlq.AppendUint32(out, 1803), sessionkey.KeyID(publicKey), uint32(family)<<8|0x010)
	out = descriptor(vlq.AppendUint32(out, 1804), sessionkey.KeyID(sessionKey), uint32(family)<<8|0x001|0x10000)
	out = vlq.AppendUint32(out, 1805)
	out = appendBytes(append(out, 0, TypeBlob, 0), blob)
	return append(out, 0)
}

// buildActivationPayload is the SetVariable of USINT 5 to address 323 that activates a V1
// SessionKey session; its KeyQualifier is the request's sequence number and the
// IntegrityId goes before the last three bytes.
func buildActivationPayload(session uint32, sequence uint16) []byte {
	out := binary.BigEndian.AppendUint32(nil, session)
	out = vlq.AppendUint32(out, 1)
	out = vlq.AppendUint32(out, idSessionActivation)
	out = vlq.AppendUint32(append(out, 0, TypeUSInt), sessionActivationValue)
	out = encodeObjectQualifier(out, uint32(sequence), true)
	return append(out, 0, 0, 0)
}

// buildChallengeReadPayload reads the legitimation challenge (address 303) in the
// family's layout; it returns the payload and its IntegrityId tail.
func buildChallengeReadPayload(family sessionkey.Family, session uint32, sequence uint16) ([]byte, int) {
	if family == sessionkey.FamilyS71200 {
		out := binary.BigEndian.AppendUint32(nil, session)
		out = append(out, 0x20, TypeUDInt)
		out = vlq.AppendUint32(out, 1)
		out = vlq.AppendUint32(out, IDServerSessionRequest)
		out = encodeObjectQualifier(out, uint32(sequence), true)
		out = vlq.AppendUint32(out, 1)
		return append(out, 0, 0, 0), 3
	}
	return buildGetVarSubstreamedPayload(session, IDServerSessionRequest, false), 4
}

// buildLegitimationPayload is the SetVarSubstreamed writing the legitimation blob to
// address 1846; the IntegrityId goes before the last four bytes.
func buildLegitimationPayload(session uint32, blob []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, session)
	out = append(out, 0x20, 0x04, 0x01)
	out = vlq.AppendUint32(out, idLegitimate)
	out = encodeObjectQualifier(out, 1, true)
	out = appendBytes(append(out, 0, TypeBlob, 0), blob)
	return append(out, 0, 0, 0, 0)
}

// Service results of a legitimation (s7commplus ServiceResult).
const (
	serviceSessionDelegitimated       = 22
	serviceSessionDelegitimatedLegacy = -118
	genericSessionDelegitimated       = 25
)

// checkLegitimationReply refuses a rejected legitimation, as s7commplus
// _check_v1_legitimation_response does: body is the reply without its leading IntegrityId
// and raw the reply as received, since a PLC may send the return value first.
func checkLegitimationReply(body, raw []byte) error {
	rejected := func(code int64) bool {
		return code == serviceSessionDelegitimated || code == serviceSessionDelegitimatedLegacy
	}
	for _, candidate := range [][]byte{raw, body} {
		if len(candidate) == 0 {
			continue
		}
		rv, _, err := vlq.DecodeUint64(candidate)
		if err != nil {
			continue
		}
		source := (rv >> 32) & 0xff
		code := int64(int16(uint16(rv)))
		if source == 0 && (rv>>40)&0x7f == genericSessionDelegitimated && rejected(code) {
			return errorf(ErrAuthentication, "PLC rejected the password (return value %s)", ShowCode(rv))
		}
		if int64(rv) < 0 {
			if rejected(code) {
				return errorf(ErrAuthentication, "PLC rejected the password (return value %s)", ShowCode(rv))
			}
			return errorf(ErrConnection, "PLC rejected the legitimation (return value %s)", ShowCode(rv))
		}
	}
	if len(body) > 0 {
		if rv, _, err := vlq.DecodeUint64(body); err == nil && rejected(int64(rv)) {
			return errorf(ErrAuthentication, "PLC rejected the password (return value %s)", ShowCode(rv))
		}
	}
	return nil
}

// errNoSessionKey explains a session the PLC protects with a SessionKey that cannot be
// set up.
func errNoSessionKey(reason string) error {
	return fmt.Errorf("%w: the PLC needs a V1 SessionKey session: %s", ErrConnection, reason)
}
