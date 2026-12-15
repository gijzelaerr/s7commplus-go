package s7commplus

import "testing"

func TestSessionOMSVersion(t *testing.T) {
	// struct 314: SystemOMS 0x0140 (VLQ 82 40), the PAOM string, ProjectOMS 0, terminator.
	raw := []byte{0x00, TypeStruct, 0, 0, 1, 0x3A,
		0x82, 0x3B, 0x00, TypeUDInt, 0x82, 0x40,
		0x82, 0x3F, 0x00, TypeWString, 3, '1', ';', 'x',
		0x82, 0x3C, 0x00, TypeUDInt, 0x00,
		0x00}
	v, ok := sessionOMSVersion(raw)
	if !ok || v.System != 0x140 || v.Project == nil || *v.Project != 0 {
		t.Fatalf("got %+v %v", v, ok)
	}
	// Without ProjectOMS, and stopped by an element it cannot size.
	v, ok = sessionOMSVersion([]byte{0x00, TypeStruct, 0, 0, 1, 0x3A, 0x82, 0x3B, 0x00, TypeUDInt, 0x40,
		0x05, 0x00, TypeReal, 0, 0, 0, 0, 0x82, 0x3C, 0x00, TypeUDInt, 0x01})
	if !ok || v.System != 0x40 || v.Project != nil {
		t.Fatalf("got %+v %v", v, ok)
	}
	if _, ok := sessionOMSVersion([]byte{0x00, TypeUDInt, 0x01}); ok {
		t.Fatal("a bare UDINT has no OMS version")
	}
}
