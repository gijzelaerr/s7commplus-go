package sessionkey

import (
	"io"
	"math/big"
)

// The encrypted seed and the blob's three keys (s7commplus v1_session_key/real_plc/seed.py):
// HarpoS7's PreSeed, Seed, Transform13 and KeyDerivation transforms are PRESENT-80 and
// an ECDH on the curve in curve.go.

const seedLength = 0x3C

var (
	preSeedKey         = key80{0xA98D, 0xE7C5164AD032538F}
	keyPlaintexts      = [6]uint64{0xEFFCB975BC8864FD, 0x20B6407AF0433F14, 0x610806EFE0358644, 0xFF78C6D5C660CEDC, 0xC5E88FDB01AF4AE1, 0x2AE2BA517C0D93F6}
	seedMaskPlaintexts = [3]uint64{0xF5EA1E69CBDF8EF1, 0xF4C52FEBC1C01D1A, 0xADF3602156A724DE}
)

// preSeed is key1's three blocks encrypted under preSeedKey.
func preSeed(key1 []byte) [20]byte {
	return encryptBlocks([3]uint64{le64(key1[0:]), le64(key1[8:]), le64(key1[16:])}, [3]key80{preSeedKey, preSeedKey, preSeedKey})
}

// seedMask is Transform13: the fixed blocks under the low, low and high 80 bits of the
// shared secret.
func seedMask(shared [20]byte) [20]byte {
	low, high := keyHalves(&shared)
	return encryptBlocks(seedMaskPlaintexts, [3]key80{low, low, high})
}

// writeSeed writes the 60-byte seed field: the masked pre-seed, the ephemeral x and 20
// blinding bytes. It reads 20 blinding bytes, then 20 bytes per scalar it tries.
func writeSeed(dst []byte, publicKey []byte, pre [20]byte, random io.Reader) error {
	blinding := make([]byte, 20)
	if _, err := io.ReadFull(random, blinding); err != nil {
		return err
	}
	var scalar *big.Int
	ephemeral := new(big.Int)
	for ephemeral.Sign() == 0 {
		prng := make([]byte, 20)
		if _, err := io.ReadFull(random, prng); err != nil {
			return err
		}
		scalar = ladderScalar(prng)
		ephemeral = xMultiply(scalar, generatorX)
	}
	shared := leBytes20(xMultiply(scalar, leInt(publicKey[:20])))
	mask := seedMask(shared)
	for i := 0; i < 20; i++ {
		dst[i] = pre[i] ^ mask[i]
	}
	e := leBytes20(ephemeral)
	copy(dst[20:40], e[:])
	copy(dst[40:60], blinding)
	return nil
}

// blobKeys are the challenge key, the checksum key and the checksum's hash key.
type blobKeys struct {
	challengeKey, checksumKey [16]byte
	hashKey                   u128
}

// deriveKeys is KeyDerivationTransform: three blocks under the pre-seed's low 80 bits,
// three under its high 80 bits.
func deriveKeys(pre [20]byte) blobKeys {
	low, high := keyHalves(&pre)
	var derived [48]byte
	for i, block := range keyPlaintexts {
		key := low
		if i >= 3 {
			key = high
		}
		putLE64(derived[8*i:], presentEncrypt(block, key))
	}
	var k blobKeys
	copy(k.challengeKey[:], derived[0:16])
	copy(k.checksumKey[:], derived[16:32])
	k.hashKey = u128From(derived[32:48])
	return k
}
