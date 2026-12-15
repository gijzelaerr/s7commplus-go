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
