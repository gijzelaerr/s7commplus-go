// Package vlq decodes the variable-length quantities of S7CommPlus.
//
// The rules follow s7commplus-lean (LeanS7CommPlus/Vlq.lean, VlqSigned.lean): seven-bit
// groups, most significant first, the high bit marking a continuation. 32-bit values take
// at most five groups. 64-bit values take at most eight groups and then, when all eight
// continue, a ninth byte carrying eight bits. Signed values are the two's-complement
// pattern over the groups read, or over 64 bits for the nine-byte form.
package vlq

import "errors"

var (
	// ErrTruncated means the input ends inside the value.
	ErrTruncated = errors.New("vlq: input ends inside the value")
	// ErrTooLong means the value has more groups than its type allows.
	ErrTooLong = errors.New("vlq: more groups than the type allows")
	// ErrRange means the value does not fit its type.
	ErrRange = errors.New("vlq: value does not fit the type")
)

func readGroups(data []byte, limit int) (uint64, int, error) {
	var accumulator uint64
	for index := 0; index < limit; index++ {
		if index >= len(data) {
			return 0, 0, ErrTruncated
		}
		b := data[index]
		accumulator = accumulator*128 + uint64(b&0x7f)
		if b < 0x80 {
			return accumulator, index + 1, nil
		}
	}
	return 0, 0, ErrTooLong
}

func readGroupsThenByte(data []byte) (uint64, int, error) {
	var accumulator uint64
	for index := 0; index < 8; index++ {
		if index >= len(data) {
			return 0, 0, ErrTruncated
		}
		b := data[index]
		accumulator = accumulator*128 + uint64(b&0x7f)
		if b < 0x80 {
			return accumulator, index + 1, nil
		}
	}
	if len(data) < 9 {
		return 0, 0, ErrTruncated
	}
	// accumulator < 2^56 here, so this cannot overflow.
	return accumulator*256 + uint64(data[8]), 9, nil
}

// DecodeUint32 decodes an unsigned 32-bit VLQ and returns it with the bytes read.
func DecodeUint32(data []byte) (uint32, int, error) {
	raw, n, err := readGroups(data, 5)
	if err != nil {
		return 0, 0, err
	}
	if raw > 0xffffffff {
		return 0, 0, ErrRange
	}
	return uint32(raw), n, nil
}

// DecodeUint64 decodes an unsigned 64-bit VLQ and returns it with the bytes read.
func DecodeUint64(data []byte) (uint64, int, error) {
	return readGroupsThenByte(data)
}

// DecodeInt32 decodes a signed 32-bit VLQ and returns it with the bytes read.
func DecodeInt32(data []byte) (int32, int, error) {
	raw, n, err := readGroups(data, 5)
	if err != nil {
		return 0, 0, err
	}
	width := int64(1) << (7 * n) // at most 2^35
	value := int64(raw)
	if 2*value >= width {
		value -= width
	}
	if value < -(1<<31) || value >= 1<<31 {
		return 0, 0, ErrRange
	}
	return int32(value), n, nil
}

// DecodeInt64 decodes a signed 64-bit VLQ and returns it with the bytes read.
func DecodeInt64(data []byte) (int64, int, error) {
	raw, n, err := readGroupsThenByte(data)
	if err != nil {
		return 0, 0, err
	}
	if n == 9 {
		return int64(raw), n, nil // the 64-bit pattern itself
	}
	width := int64(1) << (7 * n) // at most 2^56
	value := int64(raw)
	if 2*value >= width {
		value -= width
	}
	return value, n, nil
}
