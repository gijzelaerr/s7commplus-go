package s7commplus

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

func TestContinueSHA256MatchesPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/sha256_continue.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Digest, Data, Out string
		Total             uint64
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var d [32]byte
		copy(d[:], mustHex(t, c.Digest))
		got := continueSHA256(d, mustHex(t, c.Data), c.Total)
		if hex.EncodeToString(got[:]) != c.Out {
			t.Errorf("%d bytes: %x, want %s", len(c.Data)/2, got, c.Out)
		}
	}
}

func protect(digest, data []byte) []byte { return append(append([]byte{32}, digest...), data...) }

func TestFragmentVerifierDialects(t *testing.T) {
	key := []byte("0123456789abcdefghijklmn")
	mac := func(parts ...[]byte) []byte {
		m := hmac.New(sha256.New, key)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	a, b, c := []byte("first fragment"), []byte("second"), []byte("third one")
	// independent, from an S7-1200
	v := newFragmentVerifier(key, sessionkey.FamilyS71200)
	for _, d := range [][]byte{a, b, c} {
		if _, err := v.verify(protect(mac(d), d)); err != nil {
			t.Fatal(err)
		}
	}
	// and refused from the others
	for _, family := range []sessionkey.Family{sessionkey.FamilyS71500, sessionkey.FamilyPlcsim} {
		v = newFragmentVerifier(key, family)
		if _, err := v.verify(protect(mac(a), a)); err != nil {
			t.Fatal(err)
		}
		if _, err := v.verify(protect(mac(b), b)); !errors.Is(err, ErrIntegrity) {
			t.Errorf("family %d: got %v", family, err)
		}
	}
	// feed-forward
	v = newFragmentVerifier(key, sessionkey.FamilyPlcsim)
	d1 := mac(a)
	d2 := mac(d1, b)
	d3 := mac(d2, c)
	for i, p := range [][]byte{protect(d1, a), protect(d2, b), protect(d3, c)} {
		if _, err := v.verify(p); err != nil {
			t.Fatalf("fragment %d: %v", i, err)
		}
	}
	// a wrong digest fails
	v = newFragmentVerifier(key, sessionkey.FamilyS71500)
	if _, err := v.verify(protect(mac(b), a)); !errors.Is(err, ErrIntegrity) {
		t.Errorf("got %v", err)
	}
	if _, err := v.verify([]byte{32, 1, 2}); !errors.Is(err, ErrIntegrity) {
		t.Errorf("got %v", err)
	}
}
