package sessionkey

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
)

// authenticator builds the encrypted part of a SessionKey or legitimation blob
// (HarpoS7's Family0 RealPlcAuthenticator, via s7commplus real_plc/authenticator.py):
// AES-ECB of a counter masks the challenge and key2, the counter advances by a
// multiplication by x, and a GHASH-style checksum over the ciphertext is encrypted
// under a second key.
type authenticator struct {
	key1, key2     []byte
	iv             u128
	keys           blobKeys
	checksum       u128
	encryptedBytes uint64
}

// newAuthenticator draws, from random and in this order, key2 (when nil), key1 (when
// nil) and the IV, as the Python and C# implementations do.
func newAuthenticator(key1, key2 []byte, random io.Reader) (*authenticator, error) {
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := io.ReadFull(random, b)
		return b, err
	}
	a := &authenticator{key1: key1, key2: key2}
	var err error
	if a.key2 == nil {
		if a.key2, err = read(24); err != nil {
			return nil, err
		}
	}
	if a.key1 == nil {
		if a.key1, err = read(24); err != nil {
			return nil, err
		}
	}
	iv, err := read(16)
	if err != nil {
		return nil, err
	}
	a.iv = u128From(iv)
	return a, nil
}

func (a *authenticator) writeSeed(dst []byte, publicKey []byte, random io.Reader) (int, error) {
	pre := preSeed(a.key1)
	if err := writeSeed(dst, publicKey, pre, random); err != nil {
		return 0, err
	}
	a.keys = deriveKeys(pre)
	a.checksum = gfMultiply(a.iv, a.keys.hashKey)
	return seedLength, nil
}

func (a *authenticator) ecb(key [16]byte, in [16]byte) [16]byte {
	block, _ := aes.NewCipher(key[:])
	var out [16]byte
	block.Encrypt(out[:], in[:])
	return out
}

func (a *authenticator) encryptBlock(dst, plain []byte) {
	mask := a.ecb(a.keys.challengeKey, a.iv.bytes())
	var ct [16]byte
	for i := range ct {
		ct[i] = mask[i] ^ plain[i]
	}
	copy(dst, ct[:])
	a.encryptedBytes += 16
	a.iv = advanceCounter(a.iv)
	a.checksum = gfMultiply(a.checksum.xor(u128From(ct[:])), a.keys.hashKey)
}

// encryptFullBlocks writes the IV, the challenge's bytes 2..17 and key2's full blocks.
func (a *authenticator) encryptFullBlocks(dst []byte, challenge []byte) int {
	iv := a.iv.bytes()
	copy(dst, iv[:])
	offset := 16
	a.encryptBlock(dst[offset:], challenge[2:18])
	offset += 16
	for i := 0; i+16 <= len(a.key2); i += 16 {
		a.encryptBlock(dst[offset:], a.key2[i:i+16])
		offset += 16
	}
	return offset
}

func (a *authenticator) leftover() int { return len(a.key2) % 16 }

// encryptFinalBlock writes key2's last partial block and the encrypted checksum.
func (a *authenticator) encryptFinalBlock(dst []byte) int {
	n := a.leftover()
	start := len(a.key2) - n
	mask := a.ecb(a.keys.challengeKey, a.iv.bytes())
	var padded [16]byte
	for i := 0; i < n; i++ {
		padded[i] = mask[i] ^ a.key2[start+i]
	}
	copy(dst, padded[:n])
	a.encryptedBytes += uint64(n)
	a.checksum = gfMultiply(a.checksum.xor(u128From(padded[:])), a.keys.hashKey)
	final := gfMultiply(a.checksum.xor(u128{0, a.encryptedBytes << 32}), a.keys.hashKey)
	enc := a.ecb(a.keys.checksumKey, final.bytes())
	copy(dst[n:], enc[:])
	return n + 16
}

// Family is a public-key family a PLC advertises.
type Family byte

// The key families: HarpoS7's Family 0 algorithm serves both real-PLC families;
// S7-PLCSIM's family 03 has its own P-256 blob (PlcsimBlob).
const (
	FamilyS71500 Family = 0x00
	FamilyS71200 Family = 0x01
	FamilyPlcsim Family = 0x03
)

const (
	blobLength     = 180
	metadataLength = 48
)

// KeyID is the 8-byte id of a key: SHA-256 of its first 24 bytes and "DERIVE".
func KeyID(key []byte) [8]byte {
	h := sha256.Sum256(append(append([]byte(nil), key[:24]...), "DERIVE"...))
	var out [8]byte
	copy(out[:], h[:8])
	return out
}

func writeMetadata(blob, publicKey, symmetricKey []byte, family Family) {
	binary.LittleEndian.PutUint32(blob[0:], 0xFEE1DEAD)
	binary.LittleEndian.PutUint32(blob[4:], blobLength)
	binary.LittleEndian.PutUint32(blob[8:], 1)
	binary.LittleEndian.PutUint32(blob[12:], 1)
	id := KeyID(symmetricKey)
	copy(blob[16:24], id[:])
	binary.LittleEndian.PutUint32(blob[24:], uint32(family)<<8|0x001)
	binary.LittleEndian.PutUint32(blob[28:], 0)
	id = KeyID(publicKey)
	copy(blob[32:40], id[:])
	binary.LittleEndian.PutUint32(blob[40:], uint32(family)<<8|0x010)
	binary.LittleEndian.PutUint32(blob[44:], 0)
}

// Authenticate builds the 180-byte SecurityKeyEncryptedKey blob for a 20-byte challenge
// and a 40-byte family 00 or 01 public key, and derives the 24-byte session key. It
// reads key2, key1, the IV and the seed's entropy from random (crypto/rand.Reader in
// use; fixed bytes in tests). For PLCSIM (family 03, a 64-byte public key) it builds the
// 216-byte blob of PlcsimBlob, reading key1, key2, the IV and the seed's scalar.
func Authenticate(challenge, publicKey []byte, family Family, random io.Reader) (blob, sessionKey []byte, err error) {
	return authenticate(challenge, publicKey, family, nil, random)
}

func authenticate(challenge, publicKey []byte, family Family, key2 []byte, random io.Reader) ([]byte, []byte, error) {
	if family == FamilyPlcsim {
		return authenticatePlcsim(challenge, publicKey, key2, random)
	}
	blob, key2, err := realPlcBlob(challenge, publicKey, family, key2, random)
	if err != nil {
		return nil, nil, err
	}
	return blob, DeriveSessionKey(key2, challenge), nil
}

// realPlcBlob builds the blob of a family 00 or 01 key and returns the key2 it carries.
func realPlcBlob(challenge, publicKey []byte, family Family, key2 []byte, random io.Reader) ([]byte, []byte, error) {
	if family != FamilyS71500 && family != FamilyS71200 {
		return nil, nil, fmt.Errorf("sessionkey: key family %02X is not supported", byte(family))
	}
	if len(challenge) < 20 || len(publicKey) < 40 {
		return nil, nil, fmt.Errorf("sessionkey: challenge (%d bytes) or public key (%d bytes) too short", len(challenge), len(publicKey))
	}
	a, err := newAuthenticator(nil, key2, random)
	if err != nil {
		return nil, nil, err
	}
	blob := make([]byte, blobLength)
	writeMetadata(blob, publicKey, a.key2, family)
	offset := metadataLength
	n, err := a.writeSeed(blob[offset:], publicKey, random)
	if err != nil {
		return nil, nil, err
	}
	offset += n
	offset += a.encryptFullBlocks(blob[offset:], challenge)
	a.encryptFinalBlock(blob[offset:])
	return blob, a.key2[:24], nil
}

// AuthenticateWithKey2 is Authenticate with a given key2 instead of a random one, for
// tests against an emulator that knows the session key. With PLCSIM it fixes key1, the
// draw its session key derives from.
func AuthenticateWithKey2(challenge, publicKey []byte, family Family, key2 []byte, random io.Reader) ([]byte, []byte, error) {
	if len(key2) != 24 {
		return nil, nil, fmt.Errorf("sessionkey: key2 must be 24 bytes")
	}
	return authenticate(challenge, publicKey, family, key2, random)
}

// AuthenticateBlobKey is Authenticate for a PLC that verifies frames with the key inside
// the blob: the session key it returns is key2 itself. A CPU 1215C on FW V4.0 does. key2
// is drawn from random when nil.
func AuthenticateBlobKey(challenge, publicKey []byte, family Family, key2 []byte, random io.Reader) (blob, sessionKey []byte, err error) {
	if key2 != nil && len(key2) != 24 {
		return nil, nil, fmt.Errorf("sessionkey: key2 must be 24 bytes")
	}
	return realPlcBlob(challenge, publicKey, family, key2, random)
}

// DeriveSessionKey is HMAC-SHA256(key2[:24], Fingerprint(challenge) || challenge[2:18])[:24].
func DeriveSessionKey(key2, challenge []byte) []byte {
	fp := Fingerprint(challenge)
	mac := hmac.New(sha256.New, key2[:24])
	mac.Write(fp[:])
	mac.Write(challenge[2:18])
	return mac.Sum(nil)[:24]
}
