package s7commplus

import (
	"encoding/binary"
	"time"
)

// chunkSource delivers the bytes of the S7CommPlus stream in the pieces the transport
// received them: COTP data units, or TLS plaintext.
type chunkSource interface {
	receive(deadline time.Time) ([]byte, error)
}

// pduStream reads S7CommPlus PDUs from a chunkSource. A PDU is 0x72, a version byte, a
// big-endian length and that many bytes. A reply larger than the PLC's frame size comes
// as several such fragments, and only the last is followed by the trailer 0x72, the
// version and a zero word (s7commplus SessionCore._reassemble).
type pduStream struct {
	source chunkSource
	buf    []byte
}

const (
	maxReassembledBytes     = 16 * 1024 * 1024
	maxReassembledFragments = 4096
	maxSystemEventsPerReply = 16
	maxStaleRepliesPerWait  = 16
)

func (s *pduStream) fill(n int, deadline time.Time) error {
	for len(s.buf) < n {
		chunk, err := s.source.receive(deadline)
		if err != nil {
			return err
		}
		s.buf = append(s.buf, chunk...)
	}
	return nil
}

func (s *pduStream) drop(n int) { s.buf = s.buf[n:] }

func isTrailer(b []byte, version byte) bool {
	return len(b) >= 4 && b[0] == ProtocolID && b[1] == version && b[2] == 0 && b[3] == 0
}

// next reads one message: a SystemEvent (version 0xFE) with its payload, or a reply or
// notification reassembled from its fragments. fragment checks and unwraps each fragment's
// data (the V3 integrity envelope); it is called in order.
func (s *pduStream) next(deadline time.Time, fragment func(version byte, data []byte) ([]byte, error)) (byte, []byte, error) {
	if err := s.fill(4, deadline); err != nil {
		return 0, nil, err
	}
	if s.buf[0] != ProtocolID {
		return 0, nil, connectionError("expected an S7CommPlus header (0x72), got 0x%02X", s.buf[0])
	}
	version := s.buf[1]
	if version == VersionSystemEvent {
		event, err := s.systemEvent(deadline)
		return VersionSystemEvent, event, err
	}
	var data []byte
	fragments := 0
	events := 0
	for {
		if err := s.fill(4, deadline); err != nil {
			return 0, nil, err
		}
		if s.buf[0] != ProtocolID {
			return 0, nil, connectionError("expected an S7CommPlus fragment header (0x72), got 0x%02X", s.buf[0])
		}
		if s.buf[1] == VersionSystemEvent {
			// PLCs interleave SystemEvents between the fragments of a large reply.
			event, err := s.systemEvent(deadline)
			if err != nil {
				return 0, nil, err
			}
			if err := checkSystemEvent(event); err != nil {
				return 0, nil, err
			}
			if events++; events > maxSystemEventsPerReply {
				return 0, nil, protocolError("too many SystemEvents during reply reassembly")
			}
			continue
		}
		if s.buf[1] != version {
			return 0, nil, protocolError("reply changed fragment version from %d to %d", version, s.buf[1])
		}
		length := int(binary.BigEndian.Uint16(s.buf[2:]))
		if length == 0 {
			s.drop(4) // a standalone trailer
			break
		}
		if err := s.fill(4+length, deadline); err != nil {
			return 0, nil, err
		}
		piece, err := fragment(version, append([]byte(nil), s.buf[4:4+length]...))
		if err != nil {
			return 0, nil, err
		}
		s.drop(4 + length)
		data = append(data, piece...)
		if fragments++; fragments > maxReassembledFragments || len(data) > maxReassembledBytes {
			return 0, nil, connectionError("reassembled reply exceeds %d fragments or %d bytes", maxReassembledFragments, maxReassembledBytes)
		}
		if err := s.fill(4, deadline); err != nil {
			return 0, nil, err
		}
		if isTrailer(s.buf, version) {
			s.drop(4)
			break
		}
	}
	return version, data, nil
}

// systemEvent reads a SystemEvent PDU at the head of the buffer, and its trailer when the
// bytes already received hold one.
func (s *pduStream) systemEvent(deadline time.Time) ([]byte, error) {
	length := int(binary.BigEndian.Uint16(s.buf[2:]))
	if err := s.fill(4+length, deadline); err != nil {
		return nil, err
	}
	event := append([]byte(nil), s.buf[4:4+length]...)
	s.drop(4 + length)
	if isTrailer(s.buf, VersionSystemEvent) {
		s.drop(4)
	}
	return event, nil
}

const systemEventReturnValueID = 40305

// systemEventReturnValue returns the return value of a SystemEvent, if it carries one,
// as s7commplus _system_event_return_value reads it.
func systemEventReturnValue(payload []byte) (int64, bool, error) {
	if len(payload) < 16 {
		return 0, false, protocolError("malformed SystemEvent % x", payload)
	}
	if len(payload) == 16 || len(payload) < 20 || binary.BigEndian.Uint32(payload[16:]) != TypeStruct {
		return 0, false, nil // informational, such as LOGOUT
	}
	if len(payload) < 24 {
		return 0, false, protocolError("malformed SystemEvent struct % x", payload)
	}
	sizes := map[byte]int{TypeBool: 1, TypeUSInt: 1, TypeUInt: 2, TypeUDInt: 4, TypeULInt: 8, TypeSInt: 1, TypeInt: 2,
		TypeDInt: 4, TypeLInt: 8, TypeByte: 1, TypeWord: 2, TypeDWord: 4, TypeLWord: 8, TypeReal: 4, TypeLReal: 8,
		TypeTimestamp: 8, TypeTimespan: 8, TypeRID: 4, TypeAID: 4}
	offset := 24
	for offset+4 <= len(payload) {
		member := binary.BigEndian.Uint32(payload[offset:])
		offset += 4
		if member == 0 {
			break
		}
		if offset+4 > len(payload) {
			return 0, false, protocolError("malformed SystemEvent member % x", payload)
		}
		flags, datatype := payload[offset+1], payload[offset+3]
		offset += 4
		if flags != 0 {
			return 0, false, protocolError("unsupported SystemEvent member flags 0x%02X", flags)
		}
		size, ok := sizes[datatype]
		if !ok || offset+size > len(payload) {
			return 0, false, protocolError("unsupported or truncated SystemEvent datatype 0x%02X", datatype)
		}
		if member == systemEventReturnValueID {
			if datatype != TypeLInt {
				return 0, false, protocolError("malformed SystemEvent return value")
			}
			return int64(binary.BigEndian.Uint64(payload[offset:])), true, nil
		}
		offset += size
	}
	return 0, false, protocolError("SystemEvent struct has no return value")
}

// checkSystemEvent fails for a fatal or malformed SystemEvent.
func checkSystemEvent(payload []byte) error {
	rv, ok, err := systemEventReturnValue(payload)
	if err != nil {
		return err
	}
	if ok && rv < 0 {
		return protocolError("fatal SystemEvent, return value %d", rv)
	}
	return nil
}
