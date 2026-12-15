package sessionkey

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"testing"
)

// The answers s7commplus records from the retired HarpoS7 ports
// (tests/fixtures/family0/reference_vectors.json).
type vectors struct {
	Fingerprint []struct{ Challenge, Fingerprint string }
	PreSeed     []struct {
		Key1    string `json:"key1"`
		PreSeed string `json:"pre_seed"`
	} `json:"pre_seed"`
	KeyDerivation []struct {
		PreSeed string `json:"pre_seed"`
		Derived string
	} `json:"key_derivation"`
	SeedMask []struct {
		SharedX  string `json:"shared_x"`
		SeedMask string `json:"seed_mask"`
	} `json:"seed_mask"`
	Ladder    []struct{ Source, Prng2, X string } `json:"transform7_ladder"`
	WriteSeed []struct {
		PublicKey string `json:"public_key"`
		PreSeed   string `json:"pre_seed"`
		Entropy   []string
		Seed      string
	} `json:"write_seed"`
	Authentication []struct {
		Family, Fingerprint, Challenge string
		Entropy                        []string
		Blob                           string
		SessionKey                     string `json:"session_key"`
	}
}

func load(t *testing.T) vectors {
	raw, err := os.ReadFile("testdata/reference_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// int160 reads a lowercase hex integer as 20 little-endian bytes.
func int160(t *testing.T, s string) [20]byte {
	b := unhex(t, fmt20(s))
	var out [20]byte
	for i := range out {
		out[i] = b[19-i]
	}
	return out
}

func fmt20(s string) string {
	for len(s) < 40 {
		s = "0" + s
	}
	return s
}

func replay(t *testing.T, entropy []string) io.Reader {
	var all []byte
	for _, e := range entropy {
		all = append(all, unhex(t, e)...)
	}
	return bytes.NewReader(all)
}

func TestVectors(t *testing.T) {
	v := load(t)
	for _, c := range v.Fingerprint {
		got := Fingerprint(unhex(t, c.Challenge))
		if hex.EncodeToString(got[:]) != c.Fingerprint {
			t.Errorf("fingerprint %s: %x, want %s", c.Challenge, got, c.Fingerprint)
		}
	}
	for _, c := range v.PreSeed {
		if got, want := preSeed(unhex(t, c.Key1)), int160(t, c.PreSeed); got != want {
			t.Errorf("pre_seed %s: %x, want %x", c.Key1, got, want)
		}
	}
	for _, c := range v.KeyDerivation {
		k := deriveKeys(int160(t, c.PreSeed))
		h := k.hashKey.bytes()
		got := hex.EncodeToString(append(append(k.challengeKey[:], k.checksumKey[:]...), h[:]...))
		if got != c.Derived {
			t.Errorf("key_derivation %s: %s, want %s", c.PreSeed, got, c.Derived)
		}
	}
	for _, c := range v.SeedMask {
		if got, want := seedMask(int160(t, c.SharedX)), int160(t, c.SeedMask); got != want {
			t.Errorf("seed_mask %s: %x, want %x", c.SharedX, got, want)
		}
	}
	for _, c := range v.Ladder {
		got := leBytes20(xMultiply(ladderScalar(unhex(t, c.Prng2)), leInt(unhex(t, c.Source)[:20])))
		if got != int160(t, c.X) {
			t.Errorf("ladder %s: %x, want %s", c.Prng2, got, c.X)
		}
	}
	for _, c := range v.WriteSeed {
		dst := make([]byte, seedLength)
		if err := writeSeed(dst, unhex(t, c.PublicKey), int160(t, c.PreSeed), replay(t, c.Entropy)); err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(dst) != c.Seed {
			t.Errorf("write_seed: %x, want %s", dst, c.Seed)
		}
	}
	if len(v.Authentication) == 0 || len(v.Fingerprint) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range v.Authentication {
		key, family, err := PublicKey(c.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		blob, sk, err := Authenticate(unhex(t, c.Challenge), key, family, replay(t, c.Entropy))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(blob) != c.Blob || hex.EncodeToString(sk) != c.SessionKey {
			t.Errorf("authentication %s %s:\n%x %x\nwant\n%s %s", c.Family, c.Challenge, blob, sk, c.Blob, c.SessionKey)
		}
	}
}

func TestLegitimationMatchesPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/legitimation.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Fingerprint, Password, Challenge, Blob string
		SessionKey                             string `json:"session_key"`
		Entropy                                []string
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		key, family, err := PublicKey(c.Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := SolveLegitimation(unhex(t, c.Challenge), key, family, unhex(t, c.SessionKey), c.Password, replay(t, c.Entropy))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(blob) != c.Blob {
			t.Errorf("%s: %x\nwant %s", c.Fingerprint, blob, c.Blob)
		}
	}
	if len(cases) != 3 {
		t.Errorf("%d cases", len(cases))
	}
}
