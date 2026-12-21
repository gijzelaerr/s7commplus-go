package sessionkey

import (
	"crypto/aes"
	"crypto/ecdh"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

// The V1 SessionKey handshake for S7-PLCSIM (key family 03): the 216-byte SecurityKey
// blob and the 284-byte answer to the password legitimation challenge.
//
// PLCSIM's keys are NIST P-256 points. The blob carries an ECIES seed (an ephemeral
// point and a challenge key sealed under the ECDH secret) and the challenge and key1
// sealed with HarpoS7's AES-GCM variant, whose counter wraps in its last three bytes.
//
// Ported from s7commplus v1_session_key/plcsim/, aes_gcm.py, ghash.py and
// legitimation.solve_legitimate_challenge_plcsim, which port bonk-dev/HarpoS7 (MIT,
// Copyright © 2024 bonk; see LICENSE-HarpoS7), and checked against the s7commplus-lean
// corpus kinds gcm24, plcsimblob and plcsimlegit.

const (
	// PlcsimPublicKeyLength is the length of a family 03 public key: the big-endian x and y
	// of a P-256 point.
	PlcsimPublicKeyLength = 64
	// PlcsimBlobLength is the length of the PLCSIM SessionKey blob.
	PlcsimBlobLength = 216
	// PlcsimLegitimationLength is the length of the PLCSIM legitimation answer.
	PlcsimLegitimationLength = 284

	plcsimSeedLength     = 96
	plcsimSymmetricFlags = 0x301
	plcsimPublicFlags    = 0x310
)

// ErrPlcsimKey reports a public key that is not a P-256 point or a scalar outside 1..n-1.
var ErrPlcsimKey = errors.New("sessionkey: PLCSIM public key or scalar is invalid")

// gcmMultiply is GCM's multiplication in GF(2^128), blocks read big-endian.
func gcmMultiply(a, b [16]byte) [16]byte {
	ah, al := binary.BigEndian.Uint64(a[:8]), binary.BigEndian.Uint64(a[8:])
	vh, vl := binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
	var ph, pl uint64
	for i := 0; i < 128; i++ {
		var bit uint64
		if i < 64 {
			bit = ah >> (63 - i) & 1
		} else {
			bit = al >> (127 - i) & 1
		}
		if bit == 1 {
			ph ^= vh
			pl ^= vl
		}
		lsb := vl & 1
		vl = vl>>1 | vh<<63
		vh >>= 1
		if lsb == 1 {
			vh ^= 0xE1 << 56
		}
	}
	var out [16]byte
	binary.BigEndian.PutUint64(out[:8], ph)
	binary.BigEndian.PutUint64(out[8:], pl)
	return out
}

func lengthBlock(n int) [16]byte {
	var b [16]byte
	binary.BigEndian.PutUint64(b[8:], uint64(8*n))
	return b
}

func xorInto(dst *[16]byte, src []byte) {
	for i := range src {
		dst[i] ^= src[i]
	}
}

// Gcm24Encrypt seals plaintext with HarpoS7's AES-GCM under a 16-byte key and an IV of
// whole 16-byte blocks: GHASH over the IV gives the pre-counter block, the counter
// increments only its last three bytes, and there is no associated data. It returns the
// ciphertext and the 16-byte tag.
func Gcm24Encrypt(key, iv, plaintext []byte) (sealed []byte, tag [16]byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, tag, err
	}
	if len(key) != 16 {
		return nil, tag, errors.New("sessionkey: AES-GCM key must be 16 bytes")
	}
	encrypt := func(in [16]byte) [16]byte {
		var out [16]byte
		block.Encrypt(out[:], in[:])
		return out
	}
	h := encrypt([16]byte{})
	fold := func(g [16]byte, data []byte) [16]byte {
		xorInto(&g, data)
		return gcmMultiply(g, h)
	}
	var j0 [16]byte
	for i := 0; i+16 <= len(iv); i += 16 {
		j0 = fold(j0, iv[i:i+16])
	}
	ivLength := lengthBlock(len(iv))
	j0 = fold(j0, ivLength[:])

	counter := j0
	sealed = make([]byte, len(plaintext))
	var ghash [16]byte
	for i := 0; i < len(plaintext); i += 16 {
		low := (uint32(counter[13])<<16 | uint32(counter[14])<<8 | uint32(counter[15])) + 1
		counter[13], counter[14], counter[15] = byte(low>>16), byte(low>>8), byte(low)
		stream := encrypt(counter)
		end := min(i+16, len(plaintext))
		for j := i; j < end; j++ {
			sealed[j] = plaintext[j] ^ stream[j-i]
		}
		ghash = fold(ghash, sealed[i:end])
	}
	length := lengthBlock(len(sealed))
	ghash = fold(ghash, length[:])
	mask := encrypt(j0)
	xorInto(&ghash, mask[:])
	return sealed, ghash, nil
}

// DeriveChallengeEncryptionKey is SHA-256 of the first 24 key bytes and 01 02 .. 0F 00,
// cut to the 16-byte AES key that seals the challenge.
func DeriveChallengeEncryptionKey(key []byte) []byte {
	h := sha256.New()
	h.Write(key[:24])
	h.Write([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0})
	return h.Sum(nil)[:16]
}

// plcsimSeed is the 96-byte ECIES seed that carries challengeKey to the holder of
// publicKey, with the ephemeral scalar given big-endian.
func plcsimSeed(publicKey, challengeKey, scalar []byte) ([]byte, error) {
	if len(publicKey) != PlcsimPublicKeyLength || len(scalar) != 32 {
		return nil, ErrPlcsimKey
	}
	curve := ecdh.P256()
	peer, err := curve.NewPublicKey(append([]byte{4}, publicKey...))
	if err != nil {
		return nil, ErrPlcsimKey
	}
	private, err := curve.NewPrivateKey(scalar)
	if err != nil {
		return nil, ErrPlcsimKey
	}
	shared, err := private.ECDH(peer)
	if err != nil {
		return nil, ErrPlcsimKey
	}
	ephemeral := private.PublicKey().Bytes()[1:]
	digest := func(counter byte) []byte {
		h := sha256.New()
		h.Write(shared[:32])
		h.Write(ephemeral)
		h.Write([]byte{counter})
		return h.Sum(nil)
	}
	sealed, tag, err := Gcm24Encrypt(digest(0)[:16], digest(32)[:16], challengeKey)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 0, plcsimSeedLength)
	seed = append(seed, ephemeral...)
	seed = append(seed, sealed...)
	return append(seed, tag[:]...), nil
}

// PlcsimBlob builds the 216-byte PLCSIM SecurityKey blob and the 24-byte session key
// from the simulator's 64-byte public key, its challenge (at least 18 bytes) and the
// draws: key1 and key2 (24 bytes each), the IV (16) and the seed's ephemeral P-256
// scalar (32, big-endian, in 1..n-1).
func PlcsimBlob(publicKey, challenge, key1, key2, iv, scalar []byte) (blob, sessionKey []byte, err error) {
	if len(challenge) < 18 || len(key1) != 24 || len(key2) != 24 || len(iv) != 16 {
		return nil, nil, errors.New("sessionkey: PLCSIM blob input has the wrong size")
	}
	challengeKey := DeriveChallengeEncryptionKey(key2)
	seed, err := plcsimSeed(publicKey, challengeKey, scalar)
	if err != nil {
		return nil, nil, err
	}
	blob = make([]byte, metadataLength, PlcsimBlobLength)
	binary.LittleEndian.PutUint32(blob[0:], 0xFEE1DEAD)
	binary.LittleEndian.PutUint32(blob[4:], PlcsimBlobLength)
	binary.LittleEndian.PutUint32(blob[8:], 1)
	binary.LittleEndian.PutUint32(blob[12:], 1)
	id := KeyID(key1)
	copy(blob[16:24], id[:])
	binary.LittleEndian.PutUint32(blob[24:], plcsimSymmetricFlags)
	id = KeyID(publicKey)
	copy(blob[32:40], id[:])
	binary.LittleEndian.PutUint32(blob[40:], plcsimPublicFlags)
	blob = append(blob, seed...)
	blob = append(blob, iv...)
	sealed, tag, err := Gcm24Encrypt(challengeKey, iv, append(append([]byte(nil), challenge[2:18]...), key1...))
	if err != nil {
		return nil, nil, err
	}
	blob = append(blob, sealed...)
	blob = append(blob, tag[:]...)
	return blob, DeriveSessionKey(key1, challenge), nil
}

// PlcsimLegitimation builds the 284-byte answer to a PLCSIM password legitimation
// challenge (at least 20 bytes): the same ECIES seed as the handshake, carrying a key
// derived from the 24-byte session key, then SHA-1 of the password and the challenge
// sealed with AES-GCM under the IV (16 bytes), in fragments.
func PlcsimLegitimation(publicKey, challenge, sessionKey []byte, password string, iv, scalar []byte) ([]byte, error) {
	if len(challenge) < 20 || len(sessionKey) < 24 || len(iv) != 16 {
		return nil, errors.New("sessionkey: PLCSIM legitimation input has the wrong size")
	}
	symmetricKey := DeriveLegitimationChallengeKey(sessionKey)
	challengeKey := DeriveChallengeEncryptionKey(symmetricKey)
	seed, err := plcsimSeed(publicKey, challengeKey, scalar)
	if err != nil {
		return nil, err
	}
	blob := make([]byte, beefSeedMetadataLen, PlcsimLegitimationLength)
	binary.LittleEndian.PutUint32(blob[0:], deadbeef)
	binary.LittleEndian.PutUint32(blob[4:], beefSeedMetadataLen+plcsimSeedLength)
	binary.LittleEndian.PutUint32(blob[8:], 1)
	binary.LittleEndian.PutUint32(blob[12:], 2)
	blob[0x15] = 0x04
	id := KeyID(publicKey)
	copy(blob[0x1C:], id[:])
	binary.LittleEndian.PutUint32(blob[0x24:], plcsimPublicFlags)
	id = KeyID(symmetricKey)
	copy(blob[0x2C:], id[:])
	binary.LittleEndian.PutUint32(blob[0x34:], plcsimSymmetricFlags)
	binary.LittleEndian.PutUint32(blob[0x3C:], plcsimSeedLength)
	blob = append(blob, seed...)

	passwordHash := sha1.Sum([]byte(password))
	plain := make([]byte, 16, 56)
	plain = append(plain, passwordHash[:]...)
	plain = append(plain, challenge[:20]...)
	sealed, tag, err := Gcm24Encrypt(challengeKey, iv, plain)
	if err != nil {
		return nil, err
	}
	fragment := func(index, length uint32) {
		var header [beefFragmentMetadataLen]byte
		writeFragmentMetadata(header[:], index, length)
		blob = append(blob, header[:]...)
	}
	fragment(0, 0x40)
	blob = append(blob, iv...)
	blob = append(blob, sealed[:48]...)
	fragment(1, 0x18)
	blob = append(blob, sealed[48:56]...)
	blob = append(blob, tag[:]...)
	fragment(2, 0)
	return blob, nil
}

// readScalar draws the seed's ephemeral P-256 scalar: 32 random big-endian bytes,
// drawn again until they lie in 1..n-1 (s7commplus draws secrets.randbelow(n-1)+1).
func readScalar(random io.Reader) ([]byte, error) {
	for range 64 {
		scalar := make([]byte, 32)
		if _, err := io.ReadFull(random, scalar); err != nil {
			return nil, err
		}
		if _, err := ecdh.P256().NewPrivateKey(scalar); err == nil {
			return scalar, nil
		}
	}
	return nil, errors.New("sessionkey: no valid P-256 scalar in 64 draws")
}

// authenticatePlcsim draws key1 (unless given), key2, the IV and the scalar, in
// HarpoS7's order, and builds the PLCSIM blob.
func authenticatePlcsim(challenge, publicKey, key1 []byte, random io.Reader) ([]byte, []byte, error) {
	draws := make([]byte, 24+24+16)
	if _, err := io.ReadFull(random, draws); err != nil {
		return nil, nil, err
	}
	if key1 == nil {
		key1 = draws[:24]
	} else if len(key1) != 24 {
		return nil, nil, errors.New("sessionkey: key1 must be 24 bytes")
	}
	scalar, err := readScalar(random)
	if err != nil {
		return nil, nil, err
	}
	return PlcsimBlob(publicKey, challenge, key1, draws[24:48], draws[48:64], scalar)
}

// solvePlcsimLegitimation draws the IV and the scalar and builds the PLCSIM answer.
func solvePlcsimLegitimation(challenge, publicKey, sessionKey []byte, password string, random io.Reader) ([]byte, error) {
	iv := make([]byte, 16)
	if _, err := io.ReadFull(random, iv); err != nil {
		return nil, err
	}
	scalar, err := readScalar(random)
	if err != nil {
		return nil, err
	}
	return PlcsimLegitimation(publicKey, challenge, sessionKey, password, iv, scalar)
}
