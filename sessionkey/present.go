package sessionkey

import "math/bits"

// The PRESENT-80 variant behind the real-PLC seed and keys (s7commplus
// v1_session_key/real_plc/present.py): HarpoS7's Monolith9 is PRESENT-80 on a
// byte-reversed little-endian block, and Monolith10 lays out its round keys with three
// fixed deviations from the standard schedule.

// key80 is an 80-bit PRESENT key register: hi holds bits 64..79.
type key80 struct {
	hi uint16
	lo uint64
}

func (k key80) xor(o key80) key80 { return key80{k.hi ^ o.hi, k.lo ^ o.lo} }

// shr16 is the register shifted right by 16: its top 64 bits, the round key.
func (k key80) top64() uint64 { return uint64(k.hi)<<48 | k.lo>>16 }

var (
	presentKeyOffset    = key80{0x87CA, 0x995217BA31853DCE}
	firstRoundKeyOffset = uint64(0x0000081000000000)
	presentSbox         = [16]byte{0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2}
	spTables            [8][256]uint64
)

func init() {
	pBit := func(bit int) int {
		if bit == 63 {
			return 63
		}
		return 16 * bit % 63
	}
	for b := 0; b < 8; b++ {
		for v := 0; v < 256; v++ {
			s := uint64(presentSbox[v>>4])<<4 | uint64(presentSbox[v&15])
			var out uint64
			for bit := 0; bit < 8; bit++ {
				out |= ((s >> bit) & 1) << pBit(8*b+bit)
			}
			spTables[b][v] = out
		}
	}
}

// update is the PRESENT-80 key-register update: rotate left 61, S-box the top nibble,
// add the round counter.
func (k key80) update(counter uint64) key80 {
	// rotate the 80-bit value left by 61 = right by 19
	lo := k.lo>>19 | uint64(k.hi)<<45 | k.lo<<61
	hi := uint16(k.lo >> 3)
	hi = uint16(presentSbox[hi>>12])<<12 | hi&0x0fff
	return key80{hi, lo ^ counter<<15}
}

// roundKeys are the 32 round keys Monolith10 lays out: round key 0 from the key itself,
// the rest of the schedule on key ^ presentKeyOffset, and bit 6 flipped after the
// second update.
func roundKeys(key key80) [32]uint64 {
	var keys [32]uint64
	keys[0] = key.top64() ^ firstRoundKeyOffset
	register := key.xor(presentKeyOffset).update(1)
	for counter := 1; counter < 32; counter++ {
		keys[counter] = register.top64()
		register = register.update(uint64(counter + 1))
		if counter == 1 {
			register.lo ^= 0x40
		}
	}
	return keys
}

func presentRounds(state uint64, keys *[32]uint64) uint64 {
	for _, rk := range keys[:31] {
		state ^= rk
		state = spTables[0][state&0xff] | spTables[1][state>>8&0xff] | spTables[2][state>>16&0xff] |
			spTables[3][state>>24&0xff] | spTables[4][state>>32&0xff] | spTables[5][state>>40&0xff] |
			spTables[6][state>>48&0xff] | spTables[7][state>>56]
	}
	return state ^ keys[31]
}

// presentEncrypt is Monolith9.
func presentEncrypt(block uint64, key key80) uint64 {
	keys := roundKeys(key)
	return bits.ReverseBytes64(presentRounds(bits.ReverseBytes64(block), &keys))
}

// keyHalves are the key registers of the low and high 80 bits of a 160-bit
// little-endian value, each read as big-endian bytes.
func keyHalves(v *[20]byte) (low, high key80) {
	reg := func(b []byte) key80 {
		return key80{uint16(b[0])<<8 | uint16(b[1]),
			uint64(b[2])<<56 | uint64(b[3])<<48 | uint64(b[4])<<40 | uint64(b[5])<<32 |
				uint64(b[6])<<24 | uint64(b[7])<<16 | uint64(b[8])<<8 | uint64(b[9])}
	}
	return reg(v[0:10]), reg(v[10:20])
}

// encryptBlocks concatenates three encryptions into a 160-bit little-endian value.
func encryptBlocks(blocks [3]uint64, keys [3]key80) [20]byte {
	var buf [24]byte
	for i := range blocks {
		putLE64(buf[8*i:], presentEncrypt(blocks[i], keys[i]))
	}
	var out [20]byte
	copy(out[:], buf[:20])
	return out
}

func putLE64(b []byte, v uint64) {
	for i := 0; i < 8; i++ {
		b[i] = byte(v >> (8 * i))
	}
}

func le64(b []byte) uint64 {
	var v uint64
	for i := 7; i >= 0; i-- {
		v = v<<8 | uint64(b[i])
	}
	return v
}
