// Package sessionkey implements the S7CommPlus V1 SessionKey handshake and the V1 password
// legitimation for real S7-1200 and S7-1500 PLCs (key families 01 and 00) and S7-PLCSIM (03).
//
// It is a Go port of the s7commplus v1_session_key package, a port of the
// legacy-challenge half of bonk-dev/HarpoS7 (MIT), itself a clean-room
// re-implementation of the algorithm in Siemens' OMSp_core_managed.dll. See
// LICENSE-HarpoS7. S7-PLCSIM's family 03 has its own blob (PlcsimBlob).
package sessionkey

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// PublicKey returns the public key and family for the fingerprint a PLC advertises in
// its CreateObject reply ("FF:HHHHHHHHHHHHHHHH").
func PublicKey(fingerprint string) ([]byte, Family, error) {
	if len(fingerprint) != 19 || fingerprint[2] != ':' {
		return nil, 0, fmt.Errorf("sessionkey: invalid fingerprint %q", fingerprint)
	}
	family, err := strconv.ParseUint(fingerprint[:2], 16, 8)
	if err != nil {
		return nil, 0, fmt.Errorf("sessionkey: invalid family in fingerprint %q", fingerprint)
	}
	if Family(family) != FamilyS71500 && Family(family) != FamilyS71200 && Family(family) != FamilyPlcsim {
		return nil, 0, fmt.Errorf("sessionkey: unsupported key family %02X in fingerprint %q", family, fingerprint)
	}
	key, ok := publicKeys[strings.ToUpper(fingerprint)]
	if !ok {
		return nil, 0, fmt.Errorf("sessionkey: no public key for fingerprint %q", fingerprint)
	}
	b, _ := hex.DecodeString(key)
	return b, Family(family), nil
}

// Fingerprints returns the bundled public keys of a key family, sorted: the candidates to
// try when a PLC names only its family, or no key at all (s7commplus
// fingerprints_for_family).
func Fingerprints(family Family) []string {
	prefix := fmt.Sprintf("%02X:", byte(family))
	var out []string
	for fingerprint := range publicKeys {
		if strings.HasPrefix(fingerprint, prefix) {
			out = append(out, fingerprint)
		}
	}
	sort.Strings(out)
	return out
}
