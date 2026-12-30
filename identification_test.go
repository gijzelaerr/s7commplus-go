package s7commplus

import (
	"bytes"
	"testing"
)

func imRecord(blockType uint16, body []byte) []byte {
	out := []byte{byte(blockType >> 8), byte(blockType), byte((len(body) + 2) >> 8), byte(len(body) + 2), 1, 0}
	return append(out, body...)
}

func TestIMRecords(t *testing.T) {
	im0 := []byte{0x00, 0x2a}
	im0 = append(im0, []byte("6ES7 211-1AE40-0XB0 ")...)
	im0 = append(im0, []byte("S V-ABC12345    ")...)
	im0 = append(im0, 0, 14, 'V', 4, 5, 2)
	im0 = append(im0, bytes.Repeat([]byte{0}, 10)...)
	var id Identification
	if err := decodeIMRecord(&id, IDIM0Data, imRecord(im0BlockType, im0)); err != nil {
		t.Fatal(err)
	}
	if *id.OrderNumber != "6ES7 211-1AE40-0XB0" || *id.SerialNumber != "S V-ABC12345" || *id.HardwareRevision != 14 || *id.Firmware != "V4.5.2" {
		t.Errorf("I&M0 decodes as %q %q %d %q", *id.OrderNumber, *id.SerialNumber, *id.HardwareRevision, *id.Firmware)
	}
	if err := decodeIMRecord(&id, IDIM0Data, imRecord(im0BlockType, im0[:40])); err == nil {
		t.Error("a short I&M0 record is accepted")
	}
	if err := decodeIMRecord(&id, IDIM0Data, imRecord(im1BlockType, im0)); err == nil {
		t.Error("an I&M1 block is accepted as I&M0")
	}
	bad := append([]byte(nil), im0...)
	bad[40] = 'X'
	if err := decodeIMRecord(&id, IDIM0Data, imRecord(im0BlockType, bad)); err == nil {
		t.Error("an unknown firmware prefix is accepted")
	}
	date := []byte("2026-11-26 11:28")
	if err := decodeIMRecord(&id, IDIM2Data, imRecord(im2BlockType, date)); err != nil || *id.InstallationDate != "2026-11-26 11:28" {
		t.Errorf("I&M2: %v", err)
	}
}

// A CPU 1214C (firmware V4.7.3) with no project loaded answers the I&M1 to I&M3 reads with
// these replies (gijzelaerr/s7commplus-python#352).
func TestEmptyIMRecords(t *testing.T) {
	replies := map[uint32][]byte{
		IDIM1Data: {0, 0, 0, TypeBlob, 0, 0, 0x09, 0, 0, 0, 0},
		IDIM2Data: {0, 0, 0, TypeBlob, 0, 0, 0x0b, 0, 0, 0, 0},
		IDIM3Data: {0, 0, 0, TypeBlob, 0, 0, 0x0d, 0, 0, 0, 0},
	}
	for address, reply := range replies {
		v, err := variableReply(reply, "read")
		if err != nil || v.Datatype != TypeBlob || len(v.Raw) != 0 {
			t.Fatalf("record %d: got %v, %v", address, v, err)
		}
		var id Identification
		if err := decodeIMRecord(&id, address, v.Raw); err != nil || id != (Identification{}) {
			t.Errorf("empty record %d: got %+v, %v", address, id, err)
		}
		if err := decodeIMRecord(&id, address, []byte{0}); err == nil {
			t.Errorf("a record %d of one byte is accepted", address)
		}
	}
	var id Identification
	if err := decodeIMRecord(&id, IDIM0Data, nil); err == nil {
		t.Error("an empty I&M0 record is accepted")
	}
}

func TestVariableReply(t *testing.T) {
	// ReturnValue 0, a zero marker, then a WString "PLC_1".
	v, err := variableReply([]byte{0x00, 0x00, 0x00, TypeWString, 5, 'P', 'L', 'C', '_', '1'}, "read")
	if err != nil || string(v.Raw) != "PLC_1" {
		t.Fatalf("got %q, %v", v.Raw, err)
	}
	if _, err := variableReply([]byte{0x00}, "read"); err == nil {
		t.Error("a reply without a value is accepted")
	}
	if _, err := variableReply([]byte{0x80, 0x80, 0x03}, "read"); err == nil {
		t.Error("a refused read is accepted")
	}
}
