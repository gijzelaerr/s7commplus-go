package vlq

import "math/bits"

// The encoders write the shortest form, as s7commplus (vlq.py) and s7commplus-lean
// (Vlq.encodeUInt32 and the others) do: the fewest seven-bit groups that hold the value,
// and for 64-bit values that need more than eight groups the nine-byte form, whose last
// byte carries eight bits.

func appendGroups(out []byte, value uint64, groups int) []byte {
	for index := groups - 1; index > 0; index-- {
		out = append(out, byte(value>>(7*uint(index)))&0x7f|0x80)
	}
	return append(out, byte(value)&0x7f)
}

func appendNineBytes(out []byte, value uint64) []byte {
	high := value >> 8
	for index := 7; index >= 0; index-- {
		out = append(out, byte(high>>(7*uint(index)))&0x7f|0x80)
	}
	return append(out, byte(value))
}

func unsignedGroups(value uint64) int {
	length := bits.Len64(value)
	if length == 0 {
		return 1
	}
	return (length + 6) / 7
}

func signedGroups(value int64) int {
	magnitude := uint64(value)
	if value < 0 {
		magnitude = ^magnitude
	}
	return bits.Len64(magnitude)/7 + 1
}

// AppendUint32 appends the VLQ of an unsigned 32-bit value.
func AppendUint32(out []byte, value uint32) []byte {
	return appendGroups(out, uint64(value), unsignedGroups(uint64(value)))
}

// AppendUint64 appends the VLQ of an unsigned 64-bit value.
func AppendUint64(out []byte, value uint64) []byte {
	if groups := unsignedGroups(value); groups <= 8 {
		return appendGroups(out, value, groups)
	}
	return appendNineBytes(out, value)
}

// AppendInt32 appends the VLQ of a signed 32-bit value.
func AppendInt32(out []byte, value int32) []byte {
	return appendGroups(out, uint64(int64(value)), signedGroups(int64(value)))
}

// AppendInt64 appends the VLQ of a signed 64-bit value.
func AppendInt64(out []byte, value int64) []byte {
	if groups := signedGroups(value); groups <= 8 {
		return appendGroups(out, uint64(value), groups)
	}
	return appendNineBytes(out, uint64(value))
}

// Uint32 returns the VLQ of an unsigned 32-bit value.
func Uint32(value uint32) []byte { return AppendUint32(nil, value) }

// Uint64 returns the VLQ of an unsigned 64-bit value.
func Uint64(value uint64) []byte { return AppendUint64(nil, value) }

// Int32 returns the VLQ of a signed 32-bit value.
func Int32(value int32) []byte { return AppendInt32(nil, value) }

// Int64 returns the VLQ of a signed 64-bit value.
func Int64(value int64) []byte { return AppendInt64(nil, value) }
