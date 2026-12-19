package s7commplus

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// Regression tests for the bugs the s7commplus-lean corpus kinds beyond the first twelve
// found; the corpus itself (CORPUS_KINDS) checks every case in CI.

func TestInflateEmptyCodeLengthCodeIsTruncated(t *testing.T) {
	// A dynamic block whose code-length code is empty: zlib reads every length as zero,
	// one bit each, and runs out of input (corpus inflate-018-mutated-16). compress/flate
	// called it corrupt.
	_, truncated, err := inflateRaw([]byte{0x1d, 0x04, 0x00, 0x00, 0x01}, nil)
	if err != nil || !truncated {
		t.Fatalf("got truncated=%v err=%v, want truncated", truncated, err)
	}
}

func TestInflateStoredBlockWithDictionary(t *testing.T) {
	// zlib.compressobj(wbits=-15, zdict=b"hello world ") of b"hello world hello".
	out, truncated, err := inflateRaw([]byte{0xcb, 0x40, 0x67, 0x03, 0x00}, []byte("hello world "))
	if err != nil || truncated || string(out) != "hello world hello" {
		t.Fatalf("got %q truncated=%v err=%v", out, truncated, err)
	}
}

func TestObjectNamesAreUTF8First(t *testing.T) {
	// gijzelaerr/s7commplus-python#325: an S7-1214C sends block names as UTF-8.
	if got := decodeObjectName([]byte("Fu\xc3\x9fboden")); got != "Fußboden" {
		t.Fatalf("UTF-8 name: %q", got)
	}
	if got := decodeObjectName([]byte{0x00, 0x41, 0x00, 0x42}); got != "AB" {
		t.Fatalf("UTF-16BE name: %q", got)
	}
	if got := decodeObjectName([]byte{0xe9}); got != "é" {
		t.Fatalf("Latin-1 name: %q", got)
	}
}

func TestDeviceStringStripsPythonWhitespace(t *testing.T) {
	// Python's str.strip also removes 0x1c to 0x1f.
	if !isPythonSpace(0x1c) || !isPythonSpace(' ') || isPythonSpace('A') {
		t.Fatal("isPythonSpace")
	}
}

func TestXMLRefusesWhatLeanRefuses(t *testing.T) {
	for _, text := range []string{
		"<a><!)-- x --></a>",
		"<a><!SCDATA[x]]></a>",
		"<p:a/>",
		"<a><!-- \x01 --></a>",
	} {
		if _, err := parseXML(text); err == nil {
			t.Errorf("parseXML(%q) accepted", text)
		}
	}
	if _, err := parseXML("<?xml version=\"1.0\"?><a b=\"1\">x</a>"); err != nil {
		t.Fatal(err)
	}
}

func TestPlcsimEchoRewritesElements315To318(t *testing.T) {
	// A struct (id 1) with UDInt 314 = 1, UDInt 315 = 5 and BLOB 317 of 2 bytes.
	raw := []byte{0x00, TypeStruct, 0, 0, 0, 1,
		0x82, 0x3a, 0x00, TypeUDInt, 0x01,
		0x82, 0x3b, 0x00, TypeUDInt, 0x05,
		0x82, 0x3d, 0x00, TypeBlob, 0x02, 0xaa, 0xbb,
		0x00}
	want := []byte{0x00, TypeStruct, 0, 0, 0, 1,
		0x82, 0x3a, 0x00, TypeUDInt, 0x01,
		0x82, 0x3b, 0x00, TypeUDInt, 0x84, 0x00,
		0x82, 0x3d, 0x00, TypeBlob, 0x84, 0x81, 0x82, 0x40,
		0x00}
	if got := patchPlcsimServerSessionVersion(raw); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestGcm24KnownAnswer(t *testing.T) {
	// Corpus case gcm24-001-truncated-43: key, IV and an 11-byte plaintext.
	in, _ := hex.DecodeString("20823cfde6f1c26b30f90ec7dd01e4887534a20f0b0d04c36ed80e71e0fd77b070eb940bd5335f973daad8")
	sealed, tag, err := sessionkey.Gcm24Encrypt(in[:16], in[16:32], in[32:])
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(sealed) + "/" + hex.EncodeToString(tag[:]); got != "10387194eb2a6ec422e009/772d55dfcf724a3ab4f135827971cd6d" {
		t.Fatalf("got %s", got)
	}
}
