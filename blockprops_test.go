package s7commplus

import "testing"

func TestDataBlockKind(t *testing.T) {
	n := func(v uint64) *uint64 { return &v }
	r := func(v uint32) *uint32 { return &v }
	cases := []struct {
		p    BlockProperties
		want string
	}{
		{BlockProperties{ClassID: 2574, Number: n(7), TypeInfoRID: r(0x92000007)}, "global"},
		{BlockProperties{ClassID: 2574, Number: n(8), TypeInfoRID: r(0x92000007)}, "unknown"},
		{BlockProperties{ClassID: 2574, TypeInfoRID: r(0x93000001)}, "instance"},
		{BlockProperties{ClassID: 2574, TypeInfoRID: r(0x91FD0001)}, "udt"},
		{BlockProperties{ClassID: 2574, TypeInfoRID: r(0x02050087)}, "instance"},
		// The SpeedAxis of a CPU 1512SP F-1 PN FW V4.1.6: DB 333, ClassId 4600 (lab, 2026-12-17)
		{BlockProperties{ClassID: 4600, Number: n(333), TypeInfoRID: r(0x02040035)}, "technology_object"},
		{BlockProperties{ClassID: 2574}, "unknown"},
		{BlockProperties{ClassID: 2574, HasIdentES: true}, ""},
		{BlockProperties{ClassID: 2578}, ""},
	}
	for i, tc := range cases {
		if got := tc.p.DataBlockKind(); got != tc.want {
			t.Errorf("case %d: %q, want %q", i, got, tc.want)
		}
	}
}

func TestBlockOwnAttributes(t *testing.T) {
	u := func(v uint64) Value {
		return Value{Kind: KindScalar, Datatype: TypeUDInt, Raw: []byte{0, 0, 0, byte(v)}}
	}
	items := []Item{
		{Kind: ItemObjectStart, RelationID: 1},
		{Kind: ItemObjectEnd},
		{Kind: ItemObjectStart, RelationID: 0x8A0E0007, ClassID: 2574},
		{Kind: ItemObjectStart, RelationID: 9},
		{Kind: ItemAttribute, ID: IDBlockBlockNumber, Value: u(99)},
		{Kind: ItemObjectEnd},
		{Kind: ItemAttributeStruct, ID: 5},
		{Kind: ItemAttribute, ID: IDBlockBlockNumber, Value: u(98)},
		{Kind: ItemStructEnd},
		{Kind: ItemAttribute, ID: IDBlockBlockNumber, Value: u(7)},
		{Kind: ItemAttribute, ID: IDBlockBlockNumber, Value: u(6)},
		{Kind: ItemObjectEnd},
	}
	p, err := DecodeBlockProperties(0x8A0E0007, items)
	if err != nil || p.BlockType() != "DB" || p.Number == nil || *p.Number != 7 {
		t.Fatalf("%+v %v", p, err)
	}
	if _, err := DecodeBlockProperties(5, items); err == nil {
		t.Error("a missing object decoded")
	}
}

func TestTechnologyObjectIsADataBlock(t *testing.T) {
	if got := (BlockProperties{ClassID: IDTechnologyObjectClass}).BlockType(); got != "DB" {
		t.Errorf("block type %q", got)
	}
	doc, _ := parseXML(`<IdentES><DatablockType type="IDBofFBT" oftype="FBT" /></IdentES>`)
	d := blockDetails(BlockProperties{ClassID: IDTechnologyObjectClass}, doc)
	if d.DataBlockKind != "technology_object" || d.DataBlockType == nil || *d.DataBlockType != "IDBofFBT" {
		t.Errorf("%+v", d)
	}
	o := ProgramObject{RelationID: 0x8A0E014D, ClassID: IDTechnologyObjectClass}
	if n, ok := o.Number(); !o.IsDataBlock() || !ok || n != 333 {
		t.Errorf("%+v is not DB 333", o)
	}
	if (ProgramObject{RelationID: 0x02040035, ClassID: IDTechnologyObjectClass}).IsDataBlock() {
		t.Error("a technology object outside the DB area is a data block")
	}
	name := Value{Kind: KindScalar, Datatype: TypeWString, Raw: []byte("SpeedAxis_1")}
	number := Value{Kind: KindScalar, Datatype: TypeUInt, Raw: []byte{0x01, 0x4D}}
	items := []Item{
		{Kind: ItemObjectStart, RelationID: IDNativeThePLCProgram},
		{Kind: ItemObjectStart, RelationID: 0x8A0E014D, ClassID: IDTechnologyObjectClass},
		{Kind: ItemAttribute, ID: IDObjectVariableTypeName, Value: name},
		{Kind: ItemAttribute, ID: IDBlockBlockNumber, Value: number},
		{Kind: ItemObjectEnd},
		{Kind: ItemObjectEnd},
	}
	if got := collectDataBlocks(items); len(got) != 1 || got[0] != (DataBlock{0x8A0E014D, "SpeedAxis_1", 333}) {
		t.Errorf("data blocks %+v", got)
	}
}
