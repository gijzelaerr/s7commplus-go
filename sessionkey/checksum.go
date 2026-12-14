package sessionkey

// u128 is a 128-bit value read little-endian from 16 bytes: bit i is the coefficient of
// x^i in the checksum field.
type u128 struct{ lo, hi uint64 }

func u128From(b []byte) u128 { return u128{le64(b[0:8]), le64(b[8:16])} }

func (v u128) bytes() [16]byte {
	var out [16]byte
	putLE64(out[0:8], v.lo)
	putLE64(out[8:16], v.hi)
	return out
}

func (v u128) xor(o u128) u128 { return u128{v.lo ^ o.lo, v.hi ^ o.hi} }

// gfMultiply is a * b in GF(2)[x] modulo x^128 + x^32 + x^15 + x^2 + 1, the field of the
// blob's GHASH-style checksum (s7commplus v1_session_key/real_plc/checksum.py). It is not
// AES-GCM's field or bit order.
func gfMultiply(a, b u128) u128 {
	var p u128
	for b.lo|b.hi != 0 {
		if b.lo&1 != 0 {
			p = p.xor(a)
		}
		b = u128{b.lo>>1 | b.hi<<63, b.hi >> 1}
		carry := a.hi >> 63
		a = u128{a.lo << 1, a.hi<<1 | a.lo>>63}
		if carry != 0 {
			a.lo ^= 1<<32 | 1<<15 | 1<<2 | 1
		}
	}
	return p
}

// advanceCounter multiplies the little-endian counter by x in GCM's bit-reflected field
// (HarpoS7's BigIntOperations.RotateLeft31).
func advanceCounter(v u128) u128 {
	odd := v.lo & 1
	v = u128{v.lo>>1 | v.hi<<63, v.hi >> 1}
	if odd != 0 {
		v.hi ^= 0xE1 << 56
	}
	return v
}
