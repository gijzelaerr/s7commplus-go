package s7commplus

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math/bits"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// fragmentVerifier authenticates the V3 fragments of one reply of a SessionKey session,
// as s7commplus _fragment_hmac.FragmentHMACVerifier does. The first fragment carries a
// plain HMAC-SHA256 under the session key. Controllers disagree on how later fragments
// continue, so the second fragment picks the dialect for the rest of the reply:
// independent HMACs per fragment (accepted from an S7-1200 only), real firmware's state-resume chain (both SHA-256 states
// of the HMAC finalized and then continued; Rogue7, section 3.1), or PLCSIM's feed-forward
// chain HMAC(key, previous digest || fragment).
type fragmentVerifier struct {
	key                    []byte
	inner, outer           [32]byte
	innerCount, outerCount uint64
	last                   []byte
	started                bool
	acceptIndependent      bool
	mode                   int // 0 undecided, 1 independent, 2 state-resume, 3 feed-forward
}

func newFragmentVerifier(sessionKey []byte, family sessionkey.Family) *fragmentVerifier {
	return &fragmentVerifier{key: sessionKey[:24], innerCount: 64, outerCount: 64,
		acceptIndependent: family == sessionkey.FamilyS71200}
}

func (v *fragmentVerifier) mac(parts ...[]byte) []byte {
	m := hmac.New(sha256.New, v.key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// verify checks one fragment's data (the 0x20 length byte, the digest and the
// application data) and returns the application data.
func (v *fragmentVerifier) verify(protected []byte) ([]byte, error) {
	if len(protected) < 33 || protected[0] != 32 {
		return nil, integrityError("invalid V3 HMAC prefix")
	}
	received, data := protected[1:33], protected[33:]
	if !v.started {
		independent := v.mac(data)
		if !hmac.Equal(received, independent) {
			return nil, integrityError("reply integrity check failed")
		}
		var ipad [64]byte
		copy(ipad[:], v.key)
		for i := range ipad {
			ipad[i] ^= 0x36
		}
		v.inner = sha256.Sum256(append(ipad[:], data...))
		copy(v.outer[:], independent)
		v.innerCount += uint64(len(data))
		v.outerCount += 32
		v.last = received
		v.started = true
		return data, nil
	}
	switch v.mode {
	case 1:
		if !hmac.Equal(received, v.mac(data)) {
			return nil, integrityError("reply continuation integrity check failed")
		}
	case 3:
		if !hmac.Equal(received, v.mac(v.last, data)) {
			return nil, integrityError("reply continuation integrity check failed")
		}
	default:
		innerCount := v.innerCount + uint64(len(data))
		outerCount := v.outerCount + 32
		inner := continueSHA256(v.inner, data, innerCount)
		outer := continueSHA256(v.outer, inner[:], outerCount)
		switch {
		case v.mode == 2 && !hmac.Equal(received, outer[:]):
			return nil, integrityError("reply continuation integrity check failed")
		case v.mode == 2:
		case v.acceptIndependent && hmac.Equal(received, v.mac(data)):
			v.mode = 1
		case hmac.Equal(received, outer[:]):
			v.mode = 2
		case hmac.Equal(received, v.mac(v.last, data)):
			v.mode = 3
		default:
			return nil, integrityError("reply continuation integrity check failed")
		}
		if v.mode == 2 {
			v.inner, v.outer = inner, outer
			v.innerCount, v.outerCount = innerCount, outerCount
		}
	}
	v.last = received
	return data, nil
}

var sha256K = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

// continueSHA256 resumes a finalized SHA-256 state with data and finalizes again: the
// padding follows len(data), the length field counts total bytes (FIPS 180-4, 6.2).
func continueSHA256(digest [32]byte, data []byte, total uint64) [32]byte {
	var h [8]uint32
	for i := range h {
		h[i] = binary.BigEndian.Uint32(digest[4*i:])
	}
	raw := append(append([]byte(nil), data...), 0x80)
	raw = append(raw, make([]byte, (55-len(data)%64+64)%64)...)
	raw = binary.BigEndian.AppendUint64(raw, total*8)
	var w [64]uint32
	for off := 0; off < len(raw); off += 64 {
		for j := 0; j < 16; j++ {
			w[j] = binary.BigEndian.Uint32(raw[off+4*j:])
		}
		for j := 16; j < 64; j++ {
			s0 := bits.RotateLeft32(w[j-15], -7) ^ bits.RotateLeft32(w[j-15], -18) ^ w[j-15]>>3
			s1 := bits.RotateLeft32(w[j-2], -17) ^ bits.RotateLeft32(w[j-2], -19) ^ w[j-2]>>10
			w[j] = w[j-16] + s0 + w[j-7] + s1
		}
		a, b, c, d, e, f, g, z := h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
		for j := 0; j < 64; j++ {
			t1 := z + (bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)) + (e&f ^ ^e&g) + sha256K[j] + w[j]
			t2 := (bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)) + (a&b ^ a&c ^ b&c)
			a, b, c, d, e, f, g, z = t1+t2, a, b, c, d+t1, e, f, g
		}
		h[0] += a
		h[1] += b
		h[2] += c
		h[3] += d
		h[4] += e
		h[5] += f
		h[6] += g
		h[7] += z
	}
	var out [32]byte
	for i := range h {
		binary.BigEndian.PutUint32(out[4*i:], h[i])
	}
	return out
}
