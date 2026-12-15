package sessionkey

import "math/big"

// The elliptic curve behind HarpoS7's SeedTransform (s7commplus
// v1_session_key/real_plc/curve.py): y^2 = x^3 - x + B over GF(2^160 - 47), walked
// with an x-only Montgomery ladder. SeedTransform is an ECDH: the ephemeral x(k*G) goes
// into the blob and the shared x(k*public key) masks the pre-seed.

var (
	curveP, _     = new(big.Int).SetString("ffffffffffffffffffffffffffffffffffffffd1", 16)
	curveB, _     = new(big.Int).SetString("FDEC56A0F1A148A7CA6F04463A24F5F56C3F3A4F", 16)
	generatorX, _ = new(big.Int).SetString("7D2ED8E2846E58D74A7A613285471707A39D0C8E", 16)
	scalarMask, _ = new(big.Int).SetString("F8E62E8673B79CA477A1D36333B1C0DE6C706448", 16)
	bigTwo        = big.NewInt(2)
	bigFour       = big.NewInt(4)
	bigEight      = big.NewInt(8)
)

type projective struct{ x, z *big.Int }

func mod(v *big.Int) *big.Int { return v.Mod(v, curveP) }

func mul(vs ...*big.Int) *big.Int {
	out := big.NewInt(1)
	for _, v := range vs {
		out.Mul(out, v)
	}
	return out
}

// double with A = -1.
func double(p projective) projective {
	xx := mod(mul(p.x, p.x))
	zz := mod(mul(p.z, p.z))
	t := new(big.Int).Add(xx, zz) // xx - A*zz
	t.Mul(t, t)
	t.Sub(t, mul(bigEight, curveB, p.x, p.z, zz))
	// 4z(x*xx + A*x*zz + B*z*zz)
	u := mul(p.x, xx)
	u.Sub(u, mul(p.x, zz))
	u.Add(u, mul(curveB, p.z, zz))
	u = mul(bigFour, p.z, u)
	return projective{mod(t), mod(u)}
}

// add is x(P1 + P2) from x(P1), x(P2) and the affine x(P1 - P2).
func add(p1, p2 projective, difference *big.Int) projective {
	cross := new(big.Int).Sub(mul(p1.x, p2.z), mul(p2.x, p1.z))
	cross2 := mul(cross, cross)
	s := new(big.Int).Add(mul(p1.x, p2.z), mul(p2.x, p1.z))
	t := new(big.Int).Sub(mul(p1.x, p2.x), mul(p1.z, p2.z)) // x1x2 + A z1z2
	x := mul(bigTwo, s, t)
	zz := mul(p1.z, p2.z)
	x.Add(x, mul(bigFour, curveB, zz, zz))
	x.Sub(x, mul(difference, cross2))
	return projective{mod(x), mod(cross2)}
}

// xMultiply is the affine x(scalar * Q) for the point Q with x-coordinate x, or 0 for
// the point at infinity.
func xMultiply(scalar, x *big.Int) *big.Int {
	xm := new(big.Int).Mod(x, curveP)
	low := projective{big.NewInt(1), big.NewInt(0)}
	high := projective{new(big.Int).Set(xm), big.NewInt(1)}
	for bit := scalar.BitLen() - 1; bit >= 0; bit-- {
		total := add(low, high, xm)
		if scalar.Bit(bit) == 1 {
			low, high = total, double(high)
		} else {
			low, high = double(low), total
		}
	}
	if low.z.Sign() == 0 {
		return new(big.Int)
	}
	inv := new(big.Int).ModInverse(low.z, curveP)
	return mod(mul(low.x, inv))
}

// ladderScalar is the scalar the ladder walks for 20 random bytes.
func ladderScalar(prng []byte) *big.Int {
	return new(big.Int).Xor(leInt(prng[:20]), scalarMask)
}

func leInt(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

func leBytes20(v *big.Int) [20]byte {
	var out [20]byte
	b := v.Bytes()
	for i := 0; i < len(b) && i < 20; i++ {
		out[i] = b[len(b)-1-i]
	}
	return out
}
