package s7commplus

import (
	"encoding/binary"
	"fmt"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// encodeFrame wraps data in an S7CommPlus frame: 0x72, the version, the big-endian
// length, the data and the trailer 0x72, the version and a zero word.
func encodeFrame(version byte, data []byte) []byte {
	out := make([]byte, 0, len(data)+8)
	out = append(out, ProtocolID, version)
	out = binary.BigEndian.AppendUint16(out, uint16(len(data)))
	out = append(out, data...)
	return append(out, ProtocolID, version, 0, 0)
}

// encodeRequestHeader is the 14-byte request header: opcode 0x31, a reserved word, the
// function code, a reserved word, the sequence number, the session id and the transport
// flags.
func encodeRequestHeader(function, sequence uint16, session uint32, transportFlags byte) []byte {
	out := []byte{OpcodeRequest, 0, 0}
	out = binary.BigEndian.AppendUint16(out, function)
	out = append(out, 0, 0)
	out = binary.BigEndian.AppendUint16(out, sequence)
	out = binary.BigEndian.AppendUint32(out, session)
	return append(out, transportFlags)
}

// ResponseHeader is the 10-byte header of a reply.
type ResponseHeader struct {
	Opcode         byte
	Function       uint16
	Sequence       uint16
	TransportFlags byte
}

func decodeResponseHeader(data []byte) (ResponseHeader, error) {
	if len(data) < 10 {
		return ResponseHeader{}, protocolError("response too short (%d bytes)", len(data))
	}
	h := ResponseHeader{
		Opcode:         data[0],
		Function:       binary.BigEndian.Uint16(data[3:]),
		Sequence:       binary.BigEndian.Uint16(data[7:]),
		TransportFlags: data[9],
	}
	if h.Opcode != OpcodeResponse && h.Opcode != OpcodeResponse2 {
		return h, protocolError("unexpected response opcode 0x%02X", h.Opcode)
	}
	return h, nil
}

// encodeObjectQualifier is the ObjectQualifier of read and write requests. A V1 session
// writes the KeyQualifier as a fixed word, later versions as a VLQ and a zero byte.
func encodeObjectQualifier(out []byte, keyQualifier uint32, fixed bool) []byte {
	out = binary.BigEndian.AppendUint32(out, IDObjectQualifier)
	out = vlq.AppendUint32(out, IDParentRID)
	out = append(out, 0x00, TypeRID, 0, 0, 0, 0)
	out = vlq.AppendUint32(out, IDCompositionAID)
	out = append(out, 0x00, TypeAID)
	out = vlq.AppendUint32(out, 0)
	out = vlq.AppendUint32(out, IDKeyQualifier)
	out = append(out, 0x00, TypeUDInt)
	if fixed {
		return binary.BigEndian.AppendUint32(out, keyQualifier)
	}
	out = vlq.AppendUint32(out, keyQualifier)
	return append(out, 0x00)
}

// Address is a variable's address: its access area, its LID path and a symbol CRC
// (0: no layout check). A data block's area is 0x8A0E0000 plus its number; I, Q and M
// are 80, 81 and 82. An absolute range is the path [3, start, size].
type Address struct {
	Area      uint32
	LIDs      []uint32
	SymbolCRC uint32

	// sized marks an address from DBAddress or AreaAddress: its value must have LIDs[2] bytes.
	sized bool
}

// DBAddress is the address of size bytes at start in data block db.
func DBAddress(db uint16, start, size uint32) Address {
	return Address{Area: IDDBAccessAreaBase + uint32(db), LIDs: []uint32{LIDClassicBlob, start, size}, sized: true}
}

// AreaAddress is the address of size bytes at start in a controller area (I, Q, M).
func AreaAddress(area, start, size uint32) Address {
	return Address{Area: area, LIDs: []uint32{LIDClassicBlob, start, size}, sized: true}
}

// checkSize refuses a value that is not the size a byte range asked for.
func (a Address) checkSize(v Value) error {
	if n := len(v.Bytes()); a.sized && uint64(n) != uint64(a.LIDs[2]) {
		return protocolError("the PLC returned %d bytes for a read of %d", n, a.LIDs[2])
	}
	return nil
}

func (a Address) subArea() uint32 {
	if a.Area >= IDDBAccessAreaBase {
		return IDDBValueActual
	}
	return IDControllerAreaValueActual
}

func (a Address) fieldCount() int { return 4 + len(a.LIDs) }

func (a Address) appendTo(out []byte) []byte {
	out = vlq.AppendUint32(out, a.SymbolCRC)
	out = vlq.AppendUint32(out, a.Area)
	out = vlq.AppendUint32(out, uint32(len(a.LIDs)+1))
	out = vlq.AppendUint32(out, a.subArea())
	for _, lid := range a.LIDs {
		out = vlq.AppendUint32(out, lid)
	}
	return out
}

func appendAddresses(out []byte, addresses []Address) []byte {
	fields := 0
	for _, a := range addresses {
		fields += a.fieldCount()
	}
	out = append(out, 0, 0, 0, 0)
	out = vlq.AppendUint32(out, uint32(len(addresses)))
	out = vlq.AppendUint32(out, uint32(fields))
	for _, a := range addresses {
		out = a.appendTo(out)
	}
	return out
}

// buildReadPayload is a GetMultiVariables payload (s7commplus _build_read_payload and
// _build_multi_symbolic_read_payload).
func buildReadPayload(addresses []Address, fixedQualifier bool) []byte {
	out := appendAddresses(nil, addresses)
	out = encodeObjectQualifier(out, 0, fixedQualifier)
	return append(out, 0, 0, 0, 0)
}

// WriteItem is one variable to write: its address and value.
type WriteItem struct {
	Address Address
	Value   Value
}

// buildWritePayload is a SetMultiVariables payload (s7commplus _build_write_payload).
func buildWritePayload(items []WriteItem, fixedQualifier bool) []byte {
	addresses := make([]Address, len(items))
	for i, it := range items {
		addresses[i] = it.Address
	}
	out := appendAddresses(nil, addresses)
	for i, it := range items {
		out = vlq.AppendUint32(out, uint32(i+1))
		out = it.Value.AppendEncoded(out)
	}
	out = append(out, 0x00)
	out = encodeObjectQualifier(out, 0, fixedQualifier)
	return append(out, 0, 0, 0, 0)
}

// buildExplorePayload is an EXPLORE of an object asking for attributes (s7commplus
// _build_explore_request); the IntegrityId goes before the last five bytes.
func buildExplorePayload(exploreID uint32, attributes []uint32) []byte {
	out := binary.BigEndian.AppendUint32(nil, exploreID)
	out = vlq.AppendUint32(out, 0) // ExploreRequestId
	out = append(out, 1, 1, 0, 0)  // ChildsRecursive, a flag, Parents, no filters
	out = vlq.AppendUint32(out, uint32(len(attributes)))
	for _, a := range attributes {
		out = vlq.AppendUint32(out, a)
	}
	return append(out, 0, 0, 0, 0, 0)
}

// buildGetVarSubstreamedPayload reads one attribute of an object (s7commplus
// _build_get_var_substreamed_payload); the IntegrityId goes before the last four bytes.
func buildGetVarSubstreamedPayload(object, address uint32, fixedQualifier bool) []byte {
	return buildGetVarSubstreamedPath(object, []uint32{address}, fixedQualifier)
}

// buildGetVarSubstreamedPath is buildGetVarSubstreamedPayload for an address that goes on
// below the variable, as TIA Portal reads the values of a data block.
func buildGetVarSubstreamedPath(object uint32, address []uint32, fixedQualifier bool) []byte {
	out := appendUDIntArray(binary.BigEndian.AppendUint32(nil, object), 0x20, address)
	out = encodeObjectQualifier(out, 0, fixedQualifier)
	out = append(out, 0, 1)
	return append(out, 0, 0, 0, 0)
}

// buildSetVarSubstreamedPayload writes an encoded value to such an address (s7commplus
// _build_set_var_substreamed_payload); the IntegrityId goes before the last four bytes.
func buildSetVarSubstreamedPayload(object uint32, address []uint32, value []byte) []byte {
	out := appendUDIntArray(binary.BigEndian.AppendUint32(nil, object), 0x20, address)
	out = encodeObjectQualifier(out, 0, false)
	out = append(append(out, 0, 1), value...)
	return append(out, 0, 0, 0, 0)
}

// buildSetVariablePayload writes one attribute of an object (s7commplus
// _build_set_variable_payload); the IntegrityId goes before the last four bytes.
func buildSetVariablePayload(object, address uint32, value []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, object)
	out = vlq.AppendUint32(out, 1)
	out = vlq.AppendUint32(out, address)
	out = append(out, value...)
	out = encodeObjectQualifier(out, 0, false)
	out = append(out, 0x00)
	return append(out, 0, 0, 0, 0)
}

// ItemResult is the outcome of one item of a multi-item read: a value, or the PLC's
// error for the item.
type ItemResult struct {
	Value Value
	Err   error
}

// readReply is a decoded GetMultiVariables reply (s7commplus-lean decodeReadReply).
type readReply struct {
	returnValue uint64
	values      map[uint32]Value
	valueOrder  []uint32
	errors      map[uint32]uint64
}

func decodeReadReply(payload []byte) (readReply, error) {
	c := newCursor(payload)
	r := readReply{values: map[uint32]Value{}, errors: map[uint32]uint64{}}
	var err error
	if r.returnValue, err = c.vu64(); err != nil {
		return r, err
	}
	for {
		item, err := c.vu32()
		if err != nil {
			return r, err
		}
		if item == 0 {
			break
		}
		v, err := decodeValue(c)
		if err != nil {
			return r, err
		}
		if _, dup := r.values[item]; dup {
			return r, protocolError("read reply names item %d twice", item)
		}
		r.values[item] = v
		r.valueOrder = append(r.valueOrder, item)
	}
	for {
		item, err := c.vu32()
		if err != nil {
			return r, err
		}
		if item == 0 {
			break
		}
		code, err := c.vu64()
		if err != nil {
			return r, err
		}
		if _, dup := r.errors[item]; dup {
			return r, protocolError("read reply names item %d twice in its error list", item)
		}
		r.errors[item] = code
	}
	return r, nil
}

// results matches a reply to count items, as s7commplus _parse_read_items does: each item
// is answered once, with a value or an error; an empty value next to an error (how an
// S7-1500 answers a missing DB, gijzelaerr/s7commplus-python#130) is the error. A reply with a
// non-zero return value whose lists name no failed item refuses the request as a whole.
func (r readReply) results(count int, operation string) ([]ItemResult, error) {
	if r.returnValue != 0 && len(r.errors) == 0 {
		return nil, &ReturnValueError{Operation: operation, Code: r.returnValue}
	}
	for item := range r.values {
		if item > uint32(count) {
			return nil, protocolError("read reply names item %d of %d", item, count)
		}
		if _, failed := r.errors[item]; failed && len(r.values[item].Bytes()) != 0 {
			return nil, protocolError("read reply gives item %d a value and an error", item)
		}
	}
	for item := range r.errors {
		if item > uint32(count) {
			return nil, protocolError("read reply names item %d of %d", item, count)
		}
	}
	out := make([]ItemResult, count)
	for i := 1; i <= count; i++ {
		item := uint32(i)
		if code, failed := r.errors[item]; failed {
			out[i-1] = ItemResult{Err: &ReturnValueError{Operation: fmt.Sprintf("item %d", i), Code: code}}
		} else if v, ok := r.values[item]; ok {
			out[i-1] = ItemResult{Value: v}
		} else {
			return nil, protocolError("read reply does not answer item %d of %d", i, count)
		}
	}
	return out, nil
}

// serviceExecutedWithPartialError is the code of a SetMultiVariables reply that lists
// the items it refused (gijzelaerr/s7commplus-python#193).
const serviceExecutedWithPartialError = 19

// decodeWriteReply returns the PLC's error for each refused item, numbered from 1, as
// s7commplus _write_errors_or_refusal reads a SetMultiVariables reply: a request refused
// as a whole refuses each of its count items with the request's return value.
//
// With afterBody (a SessionKey reply that carries its IntegrityId after the body) a
// return value of 0 ends the reply: what follows is the IntegrityId.
func decodeWriteReply(payload []byte, count int, afterBody bool) (map[int]uint64, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return nil, err
	}
	errors := map[int]uint64{}
	listErr := func() error {
		for {
			item, err := c.vu32()
			if err != nil {
				return err
			}
			if item == 0 {
				return nil
			}
			code, err := c.vu64()
			if err != nil {
				return err
			}
			if item > uint32(count) {
				return protocolError("write reply names item %d of %d", item, count)
			}
			if _, dup := errors[int(item)]; dup {
				return protocolError("write reply names item %d twice", item)
			}
			errors[int(item)] = code
		}
	}
	if rv == 0 {
		if c.remaining() == 0 || afterBody {
			return errors, nil
		}
		return errors, listErr()
	}
	source := (rv >> 32) & 0xff
	if source == 0 && int16(uint16(rv)) == serviceExecutedWithPartialError {
		if err := listErr(); err == nil && len(errors) > 0 {
			return errors, nil
		}
	}
	errors = map[int]uint64{}
	for i := 1; i <= count; i++ {
		errors[i] = rv
	}
	return errors, nil
}

// returnValueOf reads a reply's leading return value.
func returnValueOf(payload []byte) (uint64, error) {
	rv, _, err := vlq.DecodeUint64(payload)
	if err != nil {
		return 0, &DecodeError{Offset: 0, Reason: "return value: " + err.Error()}
	}
	return rv, nil
}
