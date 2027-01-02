package s7commplus

import (
	"encoding/binary"
	"fmt"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// The decoders here accept what s7commplus-lean's PValue.lean and Tree.lean accept: scalar
// PValues (flags 0x00, or 0x80 as a CPU 1512SP F-1 PN FW V1.8.4 sends), fixed-size arrays
// of fixed-width elements and arrays of BLOBs (flags 0x10, or 0x90), and sparse arrays of
// BLOBs or WSTRINGs (flags 0x40). Arrays of VLQ elements and packed structs are refused
// until their wire format is pinned (gijzelaerr/s7commplus-python#147 and #150).

// ValueKind says how a Value is laid out.
type ValueKind int

const (
	// KindScalar is one PValue.
	KindScalar ValueKind = iota
	// KindArray is a fixed-size array of fixed-width elements.
	KindArray
	// KindBlobArray is an array of BLOBs.
	KindBlobArray
	// KindSparse is a sparse array of BLOBs or WSTRINGs keyed by a nonzero number.
	KindSparse
)

// Value is a decoded attribute or variable value.
type Value struct {
	Kind     ValueKind
	Datatype byte
	// Raw holds the value's bytes as s7commplus decode_pvalue_to_bytes returns them:
	// fixed-width scalars big-endian in their width, VLQ scalars widened to 4 or 8 bytes,
	// a BLOB's or WSTRING's data, an array's elements. Blob arrays and sparse arrays
	// keep their elements in Elements and Entries.
	Raw []byte
	// A BLOB's root id, and for a type-safe BLOB (root id 2 or more) its eight-byte
	// header and flags.
	BlobRoot   uint32
	BlobHeader uint64
	BlobFlags  uint32
	Elements   []Value
	Entries    []SparseEntry
}

// SparseEntry is one element of a sparse array.
type SparseEntry struct {
	Key   uint32
	Value Value
}

// Bytes returns the value's bytes as s7commplus decode_pvalue_to_bytes returns them;
// the elements of a BLOB array or sparse array are joined in order.
func (v Value) Bytes() []byte {
	switch v.Kind {
	case KindBlobArray:
		var out []byte
		for _, e := range v.Elements {
			out = append(out, e.Raw...)
		}
		return out
	case KindSparse:
		var out []byte
		for _, e := range v.Entries {
			out = append(out, e.Value.Raw...)
		}
		return out
	}
	return v.Raw
}

// Uint returns an unsigned scalar's value.
func (v Value) Uint() (uint64, bool) {
	if v.Kind != KindScalar {
		return 0, false
	}
	switch v.Datatype {
	case TypeBool, TypeUSInt, TypeByte, TypeUInt, TypeWord, TypeUDInt, TypeDWord, TypeRID, TypeAID,
		TypeULInt, TypeLWord, TypeTimestamp:
		var out uint64
		for _, b := range v.Raw {
			out = out<<8 | uint64(b)
		}
		return out, true
	}
	return 0, false
}

// Text returns a WSTRING's bytes as a string.
func (v Value) Text() (string, bool) {
	if v.Kind != KindScalar || v.Datatype != TypeWString {
		return "", false
	}
	return string(v.Raw), true
}

// BlobValue is a plain BLOB scalar (root id 0).
func BlobValue(data []byte) Value {
	return Value{Kind: KindScalar, Datatype: TypeBlob, Raw: data}
}

// ScalarValue is a scalar of a datatype from its big-endian bytes, as s7commplus
// encode_pvalue_typed takes them: fixed-width types in their width (VLQ types too: UDINT,
// AID and DINT in four bytes, ULINT, LINT and TIMESPAN in eight), BLOB and WSTRING any
// length.
func ScalarValue(datatype byte, raw []byte) (Value, error) {
	size, ok := scalarWidth(datatype)
	if ok && len(raw) != size {
		return Value{}, fmt.Errorf("s7commplus: datatype 0x%02X needs %d bytes, got %d", datatype, size, len(raw))
	}
	if !ok && datatype != TypeBlob && datatype != TypeWString {
		return Value{}, fmt.Errorf("s7commplus: unsupported datatype 0x%02X", datatype)
	}
	return Value{Kind: KindScalar, Datatype: datatype, Raw: raw}, nil
}

// ArrayValue is a fixed-size array of fixed-width elements, as s7commplus
// encode_pvalue_array takes it.
func ArrayValue(element byte, data []byte) (Value, error) {
	size := arrayElementSize(element)
	if size == 0 {
		return Value{}, fmt.Errorf("s7commplus: arrays of datatype 0x%02X are not supported", element)
	}
	if len(data)%size != 0 {
		return Value{}, fmt.Errorf("s7commplus: array data must be a multiple of %d bytes, got %d", size, len(data))
	}
	return Value{Kind: KindArray, Datatype: element, Raw: data}, nil
}

func scalarWidth(datatype byte) (int, bool) {
	switch datatype {
	case TypeNull:
		return 0, true
	case TypeBool, TypeUSInt, TypeByte, TypeSInt:
		return 1, true
	case TypeUInt, TypeWord, TypeInt:
		return 2, true
	case TypeUDInt, TypeDWord, TypeDInt, TypeReal, TypeRID, TypeAID:
		return 4, true
	case TypeULInt, TypeLWord, TypeLInt, TypeLReal, TypeTimestamp, TypeTimespan:
		return 8, true
	}
	return 0, false
}

// arrayElementSize is the element size of the array datatypes s7commplus-lean accepts,
// or 0.
func arrayElementSize(datatype byte) int {
	switch datatype {
	case TypeBool, TypeUSInt, TypeByte, TypeSInt:
		return 1
	case TypeUInt, TypeWord, TypeInt:
		return 2
	case TypeReal, TypeRID:
		return 4
	case TypeLReal, TypeTimestamp:
		return 8
	}
	return 0
}

func appendBytes(out, data []byte) []byte {
	out = vlq.AppendUint32(out, uint32(len(data)))
	return append(out, data...)
}

// appendBody appends a scalar's value bytes after its flags and datatype.
func (v Value) appendBody(out []byte) []byte {
	raw := v.Raw
	switch v.Datatype {
	case TypeNull:
		return out
	case TypeUDInt, TypeAID:
		return vlq.AppendUint32(out, binary.BigEndian.Uint32(raw))
	case TypeULInt:
		return vlq.AppendUint64(out, binary.BigEndian.Uint64(raw))
	case TypeDInt:
		return vlq.AppendInt32(out, int32(binary.BigEndian.Uint32(raw)))
	case TypeLInt, TypeTimespan:
		return vlq.AppendInt64(out, int64(binary.BigEndian.Uint64(raw)))
	case TypeBlob:
		out = vlq.AppendUint32(out, v.BlobRoot)
		if v.BlobRoot > 1 {
			out = binary.BigEndian.AppendUint64(out, v.BlobHeader)
			out = vlq.AppendUint32(out, v.BlobFlags)
		}
		return appendBytes(out, raw)
	case TypeWString:
		return appendBytes(out, raw)
	}
	return append(out, raw...)
}

// Encode returns the value's wire form.
func (v Value) Encode() []byte { return v.AppendEncoded(nil) }

// AppendEncoded appends the value's wire form.
func (v Value) AppendEncoded(out []byte) []byte {
	switch v.Kind {
	case KindArray:
		out = append(out, 0x10, v.Datatype)
		out = vlq.AppendUint32(out, uint32(len(v.Raw)/arrayElementSize(v.Datatype)))
		return append(out, v.Raw...)
	case KindBlobArray:
		out = append(out, 0x10, TypeBlob)
		out = vlq.AppendUint32(out, uint32(len(v.Elements)))
		for _, e := range v.Elements {
			out = e.appendBody(out)
		}
		return out
	case KindSparse:
		out = append(out, 0x40, v.Datatype)
		for _, e := range v.Entries {
			out = vlq.AppendUint32(out, e.Key)
			out = e.Value.appendBody(out)
		}
		return vlq.AppendUint32(out, 0)
	}
	out = append(out, 0x00, v.Datatype)
	return v.appendBody(out)
}

func validTypedBlobFlags(flags uint32) bool { return flags == 0x02 || flags == 0x03 || flags == 0x83 }

func decodeBlobBody(c *cursor) (Value, error) {
	v := Value{Kind: KindScalar, Datatype: TypeBlob}
	root, err := c.vu32()
	if err != nil {
		return v, err
	}
	v.BlobRoot = root
	if root > 1 {
		if v.BlobHeader, err = c.u64(); err != nil {
			return v, err
		}
		if v.BlobFlags, err = c.vu32(); err != nil {
			return v, err
		}
		if !validTypedBlobFlags(v.BlobFlags) {
			return v, c.fail(fmt.Sprintf("unsupported type-safe BLOB flags %d", v.BlobFlags))
		}
	}
	v.Raw, err = decodeBytes(c)
	return v, err
}

func decodeBytes(c *cursor) ([]byte, error) {
	length, err := c.vu32()
	if err != nil {
		return nil, err
	}
	if uint64(length) > uint64(c.remaining()) {
		return nil, c.fail("length runs past the end")
	}
	return c.bytes(int(length))
}

// decodePValueBody reads a scalar's value bytes after its datatype byte.
func decodePValueBody(datatype byte, c *cursor) (Value, error) {
	v := Value{Kind: KindScalar, Datatype: datatype}
	var err error
	switch datatype {
	case TypeNull:
		v.Raw = []byte{}
	case TypeBool, TypeUSInt, TypeByte, TypeSInt, TypeUInt, TypeWord, TypeInt, TypeDWord, TypeReal, TypeRID,
		TypeLWord, TypeLReal, TypeTimestamp:
		width, _ := scalarWidth(datatype)
		v.Raw, err = c.bytes(width)
	case TypeUDInt, TypeAID:
		var x uint32
		x, err = c.vu32()
		v.Raw = be32(x)
	case TypeULInt:
		var x uint64
		x, err = c.vu64()
		v.Raw = be64(x)
	case TypeDInt:
		var x int32
		x, err = c.vi32()
		v.Raw = be32(uint32(x))
	case TypeLInt, TypeTimespan:
		var x int64
		x, err = c.vi64()
		v.Raw = be64(uint64(x))
	case TypeBlob:
		return decodeBlobBody(c)
	case TypeWString:
		v.Raw, err = decodeBytes(c)
	default:
		return v, c.fail(fmt.Sprintf("unsupported PValue datatype %d", datatype))
	}
	return v, err
}

// DecodePValue decodes a scalar PValue and returns it with the bytes read.
func DecodePValue(data []byte) (Value, int, error) {
	c := newCursor(data)
	v, err := decodePValue(c)
	return v, c.offset, err
}

func decodePValue(c *cursor) (Value, error) {
	flags, err := c.u8()
	if err != nil {
		return Value{}, err
	}
	if flags != 0x00 && flags != 0x80 {
		return Value{}, &DecodeError{Offset: c.offset - 1, Reason: fmt.Sprintf("unsupported PValue flags %d", flags)}
	}
	datatype, err := c.u8()
	if err != nil {
		return Value{}, err
	}
	return decodePValueBody(datatype, c)
}

// DecodeValue decodes a scalar, an array, a BLOB array or a sparse array and returns it
// with the bytes read.
func DecodeValue(data []byte) (Value, int, error) {
	c := newCursor(data)
	v, err := decodeValue(c)
	return v, c.offset, err
}

func decodeValue(c *cursor) (Value, error) {
	flags, err := c.peek()
	if err != nil {
		return Value{}, err
	}
	switch flags {
	case 0x10, 0x20, 0x90: // 0x20 is an address array: an S7-1500 sends its project languages so
		c.offset++
		datatype, err := c.u8()
		if err != nil {
			return Value{}, err
		}
		count, err := c.vu32()
		if err != nil {
			return Value{}, err
		}
		if datatype == TypeBlob {
			v := Value{Kind: KindBlobArray, Datatype: TypeBlob}
			for i := uint32(0); i < count; i++ {
				// every element takes at least two bytes, so a count beyond the input fails here
				e, err := decodeBlobBody(c)
				if err != nil {
					return Value{}, err
				}
				v.Elements = append(v.Elements, e)
			}
			return v, nil
		}
		size := arrayElementSize(datatype)
		if size == 0 {
			return Value{}, c.fail(fmt.Sprintf("unsupported array element datatype %d", datatype))
		}
		if uint64(count)*uint64(size) > uint64(c.remaining()) {
			return Value{}, c.fail("array runs past the end")
		}
		raw, err := c.bytes(int(count) * size)
		return Value{Kind: KindArray, Datatype: datatype, Raw: raw}, err
	case 0x40:
		c.offset++
		datatype, err := c.u8()
		if err != nil {
			return Value{}, err
		}
		if datatype != TypeBlob && datatype != TypeWString {
			return Value{}, &DecodeError{Offset: c.offset - 1, Reason: fmt.Sprintf("unsupported sparse array datatype %d", datatype)}
		}
		v := Value{Kind: KindSparse, Datatype: datatype}
		for {
			key, err := c.vu32()
			if err != nil {
				return Value{}, err
			}
			if key == 0 {
				return v, nil
			}
			e, err := decodePValueBody(datatype, c)
			if err != nil {
				return Value{}, err
			}
			v.Entries = append(v.Entries, SparseEntry{Key: key, Value: e})
		}
	}
	return decodePValue(c)
}
