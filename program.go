package s7commplus

import "fmt"

// Attribute ids of a block object that ProgramObjects reads when the controller sends
// them (s7commplus protocol.Ids).
const (
	IDBlockKnowhowProtected = 2524
	IDBlockUnlinked         = 2527
)

// IDDBClassRelationArea is the high half of a data block's RelationId (0x8A0E0001 is DB1).
const IDDBClassRelationArea = 0x8A0E

// ProgramObject is an object of the PLC program tree: a block, a UDT or an object that
// contains them.
type ProgramObject struct {
	RelationID uint32
	ClassID    uint32
	// Name is the ObjectVariableTypeName, "" when the object carries none.
	Name string
	// Language is the block language code, nil when the reply carries none.
	Language *uint32
	// KnowhowProtected: the reply carries Block.KnowhowProtected.
	KnowhowProtected bool
	// Unlinked is Block.Unlinked, false when the reply does not carry it.
	Unlinked bool
	// BlockNumber is Block.BlockNumber as the controller sent it, nil for objects that
	// are not blocks.
	BlockNumber *uint32
}

// IsDataBlock reports whether the object is a data block: class DB and a RelationId in
// the data block area.
func (o ProgramObject) IsDataBlock() bool {
	return o.ClassID == IDDBClass && o.RelationID>>16 == IDDBClassRelationArea
}

// Number is the block number: BlockNumber when the controller sent it, else for a data
// block the low 16 bits of its RelationId. ok is false for objects that are not blocks.
func (o ProgramObject) Number() (uint32, bool) {
	if o.BlockNumber != nil {
		return *o.BlockNumber, true
	}
	if o.IsDataBlock() {
		return o.RelationID & 0xFFFF, true
	}
	return 0, false
}

// LanguageName is the conventional name of the block language, "" when unknown to the
// reply.
func (o ProgramObject) LanguageName() string {
	if o.Language == nil {
		return ""
	}
	return BlockLanguageName(*o.Language)
}

var blockLanguages = map[uint32]string{
	0: "UNDEF", 1: "STL", 2: "LAD", 3: "FBD", 4: "SCL", 5: "DB", 6: "GRAPH", 7: "SDB", 8: "CPU_DB",
	17: "CPU_SDB", 21: "C_FOR_S7", 22: "HIGRAPH", 23: "CFC", 24: "SFC", 29: "S7_PDIAG", 31: "RSE",
	32: "F_STL", 33: "F_LAD", 34: "F_FBD", 35: "F_DB", 36: "F_CALL", 37: "TECHNO_DB", 38: "F_LAD_LIB",
	39: "F_FDB_LIB", 41: "CLASSIC_ENCRYPTION", 50: "FCP", 100: "LAD_IEC", 101: "FBD_IEC", 102: "FLD",
	201: "MOTION_DB", 300: "GRAPH_ACTIONS", 301: "GRAPH_SEQUENCE", 303: "GRAPH_ADDINFOS", 310: "GRAPH_PLUS",
	400: "MC7PLUS",
}

// BlockLanguageName names a block language code as s7commplus does: "language N" for a
// code it does not know.
func BlockLanguageName(code uint32) string {
	if name, ok := blockLanguages[code]; ok {
		return name
	}
	return fmt.Sprintf("language %d", code)
}

// ProgramObjects lists every object of the PLC program, children before their parent,
// with one EXPLORE of the program asking for each object's name and block number.
func (c *Client) ProgramObjects() ([]ProgramObject, error) {
	items, err := c.Explore(IDNativeThePLCProgram, []uint32{IDObjectVariableTypeName, IDBlockBlockNumber})
	if err != nil {
		return nil, err
	}
	return collectProgramObjects(items), nil
}

// collectProgramObjects lists each object when it closes, with the attributes it holds
// itself (not those of the objects inside it).
func collectProgramObjects(items []Item) []ProgramObject {
	var out, stack []ProgramObject
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			stack = append(stack, ProgramObject{RelationID: it.RelationID, ClassID: it.ClassID})
		case ItemObjectEnd:
			if len(stack) > 0 {
				out = append(out, stack[len(stack)-1])
				stack = stack[:len(stack)-1]
			}
		case ItemAttribute, ItemAttributeStruct:
			if len(stack) == 0 {
				continue
			}
			applyProgramAttribute(&stack[len(stack)-1], it)
		}
	}
	return out
}

func applyProgramAttribute(o *ProgramObject, it Item) {
	v := it.Value
	if it.Kind == ItemAttributeStruct {
		// KnowhowProtected's value is a struct whose presence alone is the signal.
		if it.ID == IDBlockKnowhowProtected {
			o.KnowhowProtected = true
		}
		return
	}
	switch it.ID {
	case IDObjectVariableTypeName:
		if v.Kind == KindScalar {
			o.Name = trimNul(decodeName(v.Raw))
		}
	case IDBlockLanguage:
		// A fixed-width USINT or UINT, never a VLQ.
		if v.Kind == KindScalar && len(v.Raw) >= 1 && v.Datatype == TypeUSInt {
			n := uint32(v.Raw[0])
			o.Language = &n
		} else if v.Kind == KindScalar && len(v.Raw) >= 2 && (v.Datatype == TypeUInt || v.Datatype == TypeWord) {
			n := uint32(v.Raw[0])<<8 | uint32(v.Raw[1])
			o.Language = &n
		}
	case IDBlockKnowhowProtected:
		o.KnowhowProtected = true
	case IDBlockUnlinked:
		if len(v.Raw) > 0 {
			o.Unlinked = v.Raw[0] != 0
		}
	case IDBlockBlockNumber:
		if v.Kind == KindScalar && (v.Datatype == TypeUInt || v.Datatype == TypeUDInt) {
			if n, ok := v.Uint(); ok {
				m := uint32(n)
				o.BlockNumber = &m
			}
		}
	}
}

func trimNul(s string) string {
	for len(s) > 0 && s[len(s)-1] == 0 {
		s = s[:len(s)-1]
	}
	return s
}
