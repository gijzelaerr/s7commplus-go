package s7commplus

import "encoding/binary"

// The vartype (0xAB) and varname (0xAC) lists of a type object, as lean-s7commplus
// TypeInfo.lean reads them: blocked lists, each block a big-endian 16-bit byte length
// and its elements, ended by a block of length 0. The first block of a vartype list
// starts with a four-byte FirstId. An element must end exactly at its block's end, and a
// name must be followed by a zero byte.

// offsetInfoSizes is the byte size of each POffsetInfoType (s7commplus parse_offset_info).
var offsetInfoSizes = [16]int{104, 4, 12, 20, 68, 32, 48, 96, 4, 12, 20, 68, 32, 48, 96, 40}

// VartypeElement is one member of a type object.
type VartypeElement struct {
	Header     []byte // 12 bytes
	OffsetInfo []byte
}

// LID is the member's LID.
func (e VartypeElement) LID() uint32 { return binary.LittleEndian.Uint32(e.Header[0:]) }

// SymbolCRC is the member's symbol CRC.
func (e VartypeElement) SymbolCRC() uint32 { return binary.LittleEndian.Uint32(e.Header[4:]) }

// SoftDatatype is the member's software datatype.
func (e VartypeElement) SoftDatatype() byte { return e.Header[8] }

// AttributeFlags are the member's attribute flags.
func (e VartypeElement) AttributeFlags() uint16 { return binary.BigEndian.Uint16(e.Header[9:]) }

// BitOffsetFlags are the member's bit-offset flags.
func (e VartypeElement) BitOffsetFlags() byte { return e.Header[11] }

// Kind is the POffsetInfoType selector: bits 12-15 of the attribute flags.
func (e VartypeElement) Kind() int { return int(e.Header[9] >> 4) }

func decodeVartypeElement(c *cursor) (VartypeElement, error) {
	header, err := c.bytes(12)
	if err != nil {
		return VartypeElement{}, err
	}
	info, err := c.bytes(offsetInfoSizes[header[9]>>4])
	return VartypeElement{Header: header, OffsetInfo: info}, err
}

func decodeVarname(c *cursor) ([]byte, error) {
	length, err := c.u8()
	if err != nil {
		return nil, err
	}
	name, err := c.bytes(int(length))
	if err != nil {
		return nil, err
	}
	zero, err := c.u8()
	if err != nil {
		return nil, err
	}
	if zero != 0 {
		return nil, &DecodeError{Offset: c.offset - 1, Reason: "name not followed by a zero byte"}
	}
	return name, nil
}

func decodeBlocked[T any](c *cursor, prefix int, element func(*cursor) (T, error)) ([]T, error) {
	var out []T
	first := true
	for {
		length, err := c.u16()
		if err != nil {
			return nil, err
		}
		if length == 0 {
			return out, nil
		}
		body, err := c.bytes(int(length))
		if err != nil {
			return nil, err
		}
		inner := newCursor(body)
		if first {
			if len(body) < prefix {
				return nil, c.fail("list block shorter than its prefix")
			}
			inner.offset = prefix
			first = false
		}
		for inner.remaining() > 0 {
			e, err := element(inner)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
	}
}

func decodeVartypeList(c *cursor) ([]VartypeElement, error) {
	return decodeBlocked(c, 4, decodeVartypeElement)
}

func decodeVarnameList(c *cursor) ([][]byte, error) {
	return decodeBlocked(c, 0, decodeVarname)
}

// DecodeVartypeList decodes a vartype list (after its 0xAB tag) and returns its elements
// with the bytes read.
func DecodeVartypeList(data []byte) ([]VartypeElement, int, error) {
	c := newCursor(data)
	list, err := decodeVartypeList(c)
	return list, c.offset, err
}

// DecodeVarnameList decodes a varname list (after its 0xAC tag) and returns its names
// with the bytes read.
func DecodeVarnameList(data []byte) ([][]byte, int, error) {
	c := newCursor(data)
	list, err := decodeVarnameList(c)
	return list, c.offset, err
}
