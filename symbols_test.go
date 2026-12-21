package s7commplus

import (
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

// typeInfoReply is the reply body to an EXPLORE of the type-information container, cut to
// the type object 0x92000029 of DB_AllTypes_Std, DB41 of a CPU 1512C-1 PN FW V2.9 (s7commplus
// tests/fixtures/s7_1500_db_alltypes_std.py, MIT), without the ExploreId and IntegrityId,
// as s7commplus-lean tls/integration.py serves it.
const typeInfoReply = "" +
	"00a10000021984163000a38169001500a192000029837f2000a38169001500a38308000c80000003a38314000400a384" +
	"110005b0e8edbbdab3d1f328a38b5e00048750a38b5f000801a384630017000006068c07000487508c080004008c0900" +
	"040400a3831a00058cba9cf4cac3aeff94a3831c000b0001a3831d000400ab00e4020000800900000068c1e394018ac0" +
	"08000000000a000000d169765c028ac008010001000b000000d93d2358048ac008020002000c00000046ab9685068ac0" +
	"08040004000d00000060857f06338ac008080008000e00000044df7225378ac008100010000f000000ec587902348ac0" +
	"0811001100100000002ec4b4f9058ac00812001200110000002b26282e358ac00814001400120000005e5d919d078ac0" +
	"08160016001300000028963b63368ac0081a001a0014000000144de9a0328ac0081e001e0015000000bccae287318ac0" +
	"082600260016000000be81ecf4088ac0082e002e0000dc170000009fe1d70f308ac00832003200180000001af788b30c" +
	"8ac0083a003a00190000006cf6c90f0b8ac0083c003c001a0000000671078e408ac008400040001b0000000576cab909" +
	"8ac008480048001c000000dfee0d540a8ac0084a004a001d0000003658c2d2418ac0084e004e001e0000008374681e0e" +
	"8ac008560056001f000000bac33a9a428ac0085e005e0020000000551c6b1143cac00800000000660000006600000043" +
	"000002102938315c37393118133a31000000002100000057e8303d038ac00872007200220000001418c3443d8ac00874" +
	"00740000cc23000000475a42fa139ac008fe00000176000000760000002400000097c38741139ac0080a000c00760100" +
	"007601000025000000ee96fde43e9ac008fe000001820100008201000026000000ac79cd5f3e9ac0080a000c00820300" +
	"0082030000270000004d0ccab811cac008000000009a0300009a0300002900019200093a310000000000000000000000" +
	"00280000007350b4f001aac008000000009e0300009e030000000000000a00000029000000e75b747d05aac008000000" +
	"00a0030000a0030000feffffff0500000000d02a0000001960e9b305bac00800000000aa030000aa0300000000000006" +
	"000000000000000000000000000000000000000000000000000000030000000200000000000000000000000000000000" +
	"0000002b00000003cff60b13aac00808000a00b6030000b603000000000000020000002c0000002ded992201bac00800" +
	"000000ca030000ca030000000000000f0000000000000000000000000000000000000000000000000000000500000003" +
	"000000000000000000000000000000000000002d000000467bef0b058ac008ce03ce030000ac011e0576426f6f6c0005" +
	"7642797465000576576f726400067644576f72640006764c576f726400057653496e740006765553496e74000476496e" +
	"7400057655496e7400057644496e740006765544496e740005764c496e74000676554c496e740005765265616c000676" +
	"4c5265616c000776533554696d6500057654696d650006764c54696d6500057644617465000476546f640005764c546f" +
	"6400037644740004764c647400047644746c000576436861720006765743686172000776537472696e67000976537472" +
	"696e67313000087657537472696e67000a7657537472696e673130000776537472756374000561426f6f6c000461496e" +
	"74000661496e743264000761537472696e67000761426f6f6c326400086141667465723264000000a2a200000000"

func TestSymbolsOfCapturedTypeInfo(t *testing.T) {
	raw, err := hex.DecodeString(typeInfoReply)
	if err != nil {
		t.Fatal(err)
	}
	no := false
	items, err := exploreItems(raw, &no, false)
	if err != nil {
		t.Fatal(err)
	}
	types := collectTypeObjects(items)
	if len(types) != 1 || types[0].RelationID != 0x92000029 {
		t.Fatalf("type objects: %+v", types)
	}
	var lines []string
	for _, leaf := range Leaves(types, 0x92000029) {
		lines = append(lines, fmt.Sprintf("DB41%s %s %d", leaf.Name, AccessSequence(0x8A0E0029, leaf.LIDs), leaf.SoftDatatype))
	}
	all := strings.Join(lines, "\n")
	for _, want := range []string{"DB41.aBool[1] 8A0E0029.28.1 ", "DB41.aAfter2d 8A0E0029.2D ", "DB41.vBool 8A0E0029.9 1"} {
		if !strings.Contains(all, want) {
			t.Errorf("no leaf %q in\n%s", want, all)
		}
	}
	for name, want := range map[string]string{"aBool[3]": "28.3", "aAfter2d": "2D", "vInt": "10"} {
		lids, err := ResolveName(types, 0x92000029, name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := AccessSequence(0, lids)[2:]; got != want {
			t.Errorf("%s: LIDs %s, want %s", name, got, want)
		}
	}
	for _, name := range []string{"aBool", "aBool[99]", "nothing", "vInt[1]", "vInt.x", "a[1"} {
		if _, err := ResolveName(types, 0x92000029, name); err == nil {
			t.Errorf("%s resolved", name)
		}
	}
}

func TestAccessIDs(t *testing.T) {
	dims := []dimension{{0, 3}, {1, 2}}
	// BOOL rows pad to 8: element [2,1] (positions 1, 1) is 1 + 8*1.
	if got := accessID(true, dims, []int{1, 1}); got != 9 {
		t.Errorf("padded: %d", got)
	}
	if got := accessID(false, dims, []int{1, 1}); got != 4 {
		t.Errorf("unpadded: %d", got)
	}
	if got := elementLabel(dims, []int{1, 1}); got != "[2,1]" {
		t.Errorf("label %s", got)
	}
	if p := allPositions(dims, 6); len(p) != 6 || p[1][0] != 1 || p[3][1] != 1 {
		t.Errorf("positions %v", p)
	}
}

func TestSymbolsListProcessAreasAfterTheDataBlocks(t *testing.T) {
	raw, err := hex.DecodeString(typeInfoReply)
	if err != nil {
		t.Fatal(err)
	}
	no := false
	items, err := exploreItems(raw, &no, false)
	if err != nil {
		t.Fatal(err)
	}
	types := collectTypeObjects(items)
	// The same members, standing in for the type object of the marker area
	markers := types[0]
	markers.RelationID = 0x90030000
	types = append(types, markers)
	symbols := symbolsOf([]symbolRoot{{"DB41", 0x8A0E0029, 0x92000029}}, types)
	var lines []string
	for _, s := range symbols {
		lines = append(lines, fmt.Sprintf("%s %s %d", s.Name, AccessSequence(s.Area, s.LIDs), s.SoftDatatype))
	}
	half := len(lines) / 2
	if len(lines) == 0 || len(lines)%2 != 0 || !strings.HasPrefix(lines[0], "DB41.") || !strings.HasPrefix(lines[half], "MArea.") {
		t.Fatalf("symbols:\n%s", strings.Join(lines, "\n"))
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "\nMArea.vBool 52.9 1\n") {
		t.Errorf("no marker tag in\n%s", all)
	}
}

func TestProcessAreasMatchS7commplus(t *testing.T) {
	// s7commplus typeinfo.PROCESS_AREAS
	want := []ProcessArea{
		{"IArea", 80, 0x90010000}, {"QArea", 81, 0x90020000}, {"MArea", 82, 0x90030000},
		{"S7Timers", 84, 0x90050000}, {"S7Counters", 83, 0x90060000},
	}
	if fmt.Sprint(ProcessAreas) != fmt.Sprint(want) {
		t.Errorf("%v", ProcessAreas)
	}
	for _, a := range want {
		if processAreaNames[a.Area] != a.Name {
			t.Errorf("comments name area %d %q, browse %q", a.Area, processAreaNames[a.Area], a.Name)
		}
	}
	if a, ok := processArea("MArea"); !ok || a.Area != AreaMarkers {
		t.Errorf("MArea: %v %v", a, ok)
	}
	if _, ok := processArea("DB1"); ok {
		t.Error("DB1 is a process area")
	}
}

func TestBrowsedTypesMatchS7commplus(t *testing.T) {
	// s7commplus typeinfo.SUPPORTED_SOFTDATATYPES
	want := map[byte]bool{}
	for _, c := range []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 19, 20, 22, 40, 48, 49, 50, 51, 52, 53, 54, 55,
		61, 62, 64, 65, 66, 128, 129, 130, 134, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156,
		160, 161, 162, 163, 164, 168, 169, 170, 171, 173, 174, 175, 192, 193, 195, 196, 197, 200, 201, 208, 209, 210} {
		want[c] = true
	}
	for c := 0; c < 256; c++ {
		if IsBrowsedType(byte(c)) != want[byte(c)] {
			t.Errorf("type %d: %v", c, IsBrowsedType(byte(c)))
		}
	}
}

func TestSymbolsLeaveOutAMultiFBMember(t *testing.T) {
	// A technology object's DB holds a MultiFB (21) member, as the SpeedAxis of a CPU 1512SP
	// F-1 PN FW V4.1.6 does (lab, 2026-12-21): s7commplus browse() does not list it.
	raw, _ := hex.DecodeString(typeInfoReply)
	no := false
	items, err := exploreItems(raw, &no, false)
	if err != nil {
		t.Fatal(err)
	}
	types := collectTypeObjects(items)
	db := types[0]
	first := db.Vartypes[0]
	header := append([]byte(nil), first.Header...)
	header[0], header[1], header[2], header[3] = 0x63, 0, 0, 0 // LID 0x63
	header[8] = 21
	db.Vartypes = append(append([]VartypeElement(nil), db.Vartypes...), VartypeElement{header, first.OffsetInfo})
	db.Varnames = append(append([][]byte(nil), db.Varnames...), []byte("axis"))
	types[0] = db
	found := false
	for _, l := range Leaves(types, 0x92000029) {
		found = found || l.Name == ".axis"
	}
	if !found {
		t.Fatal("the test member is not a leaf")
	}
	for _, s := range symbolsOf([]symbolRoot{{"DB41", 0x8A0E0029, 0x92000029}}, types) {
		if s.Name == "DB41.axis" || !IsBrowsedType(s.SoftDatatype) {
			t.Errorf("%s of type %d listed", s.Name, s.SoftDatatype)
		}
	}
}
