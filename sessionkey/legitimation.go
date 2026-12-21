package sessionkey

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"io"
)

const (
	deadbeef                  = 0xDEADBEEF
	beefFragmentMetadataLen   = 12
	beefSeedMetadataLen       = 0x40
	legitimationBlobLength    = blobLength + 68
	legitimationSymmetricFlag = 0x1
)

// DeriveLegitimationChallengeKey is SHA-256(sessionKey[:24] || "MISTRUST")[4:28].
func DeriveLegitimationChallengeKey(sessionKey []byte) []byte {
	h := sha256.Sum256(append(append([]byte(nil), sessionKey[:24]...), "MISTRUST"...))
	return append([]byte(nil), h[4:28]...)
}

func writeFragmentMetadata(b []byte, index, length uint32) {
	binary.LittleEndian.PutUint32(b[0:], deadbeef)
	binary.LittleEndian.PutUint32(b[4:], index)
	binary.LittleEndian.PutUint32(b[8:], length)
}

// SolveLegitimation builds the 248-byte blob that answers a V1 legitimation challenge
// (the 20 bytes read from address 303 after the SessionKey setup) for a real PLC: a
// second authenticator run keyed by the session key, with SHA-1 of the password and the
// challenge as key2 (HarpoS7's LegitimateScheme).
// For PLCSIM (family 03) it builds the 284-byte answer of PlcsimLegitimation, reading the
// IV and the seed's scalar from random.
func SolveLegitimation(challenge, publicKey []byte, family Family, sessionKey []byte, password string, random io.Reader) ([]byte, error) {
	if family == FamilyPlcsim {
		return solvePlcsimLegitimation(challenge, publicKey, sessionKey, password, random)
	}
	passwordHash := sha1.Sum([]byte(password))
	challengeKey := DeriveLegitimationChallengeKey(sessionKey)
	key2 := append(passwordHash[:], challenge[:20]...)
	blob := make([]byte, legitimationBlobLength)

	binary.LittleEndian.PutUint32(blob[0:], deadbeef)
	binary.LittleEndian.PutUint32(blob[4:], beefSeedMetadataLen+seedLength)
	binary.LittleEndian.PutUint32(blob[8:], 1)
	binary.LittleEndian.PutUint32(blob[12:], 2)
	blob[0x15] = 0x04
	id := KeyID(publicKey)
	copy(blob[0x1C:], id[:])
	binary.LittleEndian.PutUint32(blob[0x24:], uint32(family)<<8|0x010)
	id = KeyID(challengeKey)
	copy(blob[0x2C:], id[:])
	binary.LittleEndian.PutUint32(blob[0x34:], legitimationSymmetricFlag)
	binary.LittleEndian.PutUint32(blob[0x3C:], seedLength)

	a, err := newAuthenticator(challengeKey, key2, random)
	if err != nil {
		return nil, err
	}
	offset := beefSeedMetadataLen
	n, err := a.writeSeed(blob[offset:], publicKey, random)
	if err != nil {
		return nil, err
	}
	offset += n
	writeFragmentMetadata(blob[offset:], 0, 0x10+0x30)
	offset += beefFragmentMetadataLen
	offset += a.encryptFullBlocks(blob[offset:], make([]byte, 20))
	writeFragmentMetadata(blob[offset:], 1, uint32(a.leftover()+16))
	offset += beefFragmentMetadataLen
	offset += a.encryptFinalBlock(blob[offset:])
	writeFragmentMetadata(blob[offset:], 2, 0)
	return blob, nil
}
