package s7commplus

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// paomVersion is a ServerSessionVersion struct with the PAOM device string device.
func paomVersion(device string) []byte {
	out := []byte{0x82, 0x3f, 0x00, TypeWString, byte(len(device))}
	return append(out, device...)
}

func TestChooseKey(t *testing.T) {
	cases := []struct {
		name, advertised, device, candidate string
		want, probe, errPart                string
		blobKey                             bool
	}{
		{name: "full key id wins", advertised: "01:BD426B091F08731A", candidate: "01:A95850575DF7B3DE", want: "01:BD426B091F08731A"},
		{name: "family with candidate", advertised: "01", candidate: "01:A95850575DF7B3DE", want: "01:A95850575DF7B3DE"},
		{name: "family with lower-case candidate", advertised: "0a", candidate: "0A:00", want: "0A:00"},
		{name: "family without candidate", advertised: "01", probe: "01", errPart: "names only its key family 01"},
		{name: "family, candidate of another family", advertised: "01", candidate: "00:0448ACCBD5A0BFD2", errPart: "does not belong"},
		{name: "S7-1500 without key id", device: "1;6ES7 512-1SK01-0AB0 ;V1.8", probe: "00", errPart: "family 00"},
		{name: "SIPLUS S7-1500 without key id", device: "1;6AG1 511-1AK02-2AB0 ;V2.9", probe: "00", errPart: "family 00"},
		{name: "S7-1500 with candidate", device: "1;6ES7 512-1SK01-0AB0 ;V1.8", candidate: "00:181B7B0847D11694", want: "00:181B7B0847D11694"},
		{name: "S7-1200 without key id", device: "1;6ES7 215-1HG40-0XB0 ;V4.0", probe: "01", errPart: "family 01", blobKey: true},
		{name: "S7-1200 with candidate", device: "1;6ES7 215-1HG40-0XB0 ;V4.0", candidate: "01:BD426B091F08731A", want: "01:BD426B091F08731A", blobKey: true},
		{name: "S7-1200 with key id", advertised: "01:BD426B091F08731A", device: "1;6ES7 215-1AG40-0XB0 ;V4.2", want: "01:BD426B091F08731A"},
		{name: "other device without key id", device: "1;6ES7 SIM-01200-VPLC ;V4.2", errPart: "names no public key"},
		{name: "no key, candidate", candidate: "01:BD426B091F08731A", want: "01:BD426B091F08731A"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Client{}
			c.s.fingerprint = tc.advertised
			if tc.device != "" {
				c.s.serverSessionVersion = paomVersion(tc.device)
			}
			got, err := c.chooseKey(tc.candidate)
			if tc.errPart != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errPart) || !errors.Is(err, ErrConnection) {
					t.Fatalf("err = %v, want one with %q", err, tc.errPart)
				}
			} else if err != nil || got != tc.want {
				t.Fatalf("got %q, %v, want %q", got, err, tc.want)
			}
			if c.s.blobKeySigns != tc.blobKey {
				t.Fatalf("blobKeySigns = %v, want %v", c.s.blobKeySigns, tc.blobKey)
			}
			if c.probeFamily != tc.probe {
				t.Fatalf("probeFamily = %q, want %q", c.probeFamily, tc.probe)
			}
		})
	}
}

func TestFingerprints(t *testing.T) {
	got := sessionkey.Fingerprints(sessionkey.FamilyS71200)
	want := []string{"01:A95850575DF7B3DE", "01:AC9BE476CB324E65", "01:BD426B091F08731A"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("family 01: %v", got)
	}
	s71500 := sessionkey.Fingerprints(sessionkey.FamilyS71500)
	if len(s71500) != 13 || s71500[0] != "00:0448ACCBD5A0BFD2" {
		t.Fatalf("family 00: %v", s71500)
	}
	for _, fingerprint := range s71500 {
		if _, _, err := sessionkey.PublicKey(fingerprint); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCreateObjectFamilyOnlyFingerprint(t *testing.T) {
	for _, text := range []string{"01", "00", "0A"} {
		if !isKeyFamily(text) || isKeyID(text) {
			t.Fatalf("%q", text)
		}
	}
	for _, text := range []string{"", "1", "0x", "001", "01:"} {
		if isKeyFamily(text) {
			t.Fatalf("%q is no key family", text)
		}
	}
}

// TestSessionKeyTypeInfoReadLayout pins browse's LID=1 type-info read in a V1 SessionKey
// session to the frame the Python client sent a CPU 1500 on FW V1.8 in the lab
// (2026-12-15): the V2 ObjectQualifier layout, then the IntegrityId before the four-byte
// fill, 99 bytes in all. The PLC resets the connection on the 101-byte V1 layout.
func TestSessionKeyTypeInfoReadLayout(t *testing.T) {
	s := session{id: 0x3a3, sequence: 5, version: VersionV1, sessionKey: make([]byte, 32), withIntegrity: true, integrityRead: 2}
	payload := buildReadPayload([]Address{{Area: 0x8A0E0001, LIDs: []uint32{1}}}, s.fixedQualifier())
	p := s.encodeRequest(FunctionGetMultiVariables, payload, 4)
	const lab = "310000054c00000005000003a3340000000001050088d0b8800102937601000004e88969001200000000896a001300896b00040000020000000072030000"
	// The frame header and the HMAC envelope (0x20 and 32 bytes) come first.
	if len(p.frame) != 99 || hex.EncodeToString(p.frame[37:]) != lab {
		t.Fatalf("%d bytes: %x", len(p.frame), p.frame)
	}
}
