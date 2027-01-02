package s7commplus

import (
	"bytes"
	"fmt"
)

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
	// ClassFlags are the flags of the object's class, as the controller sent them.
	ClassFlags uint32
}

// failsafeClassFlag marks the blocks of a safety program (s7commplus block_properties.py).
const failsafeClassFlag = 0x40000000

// IsFailsafe reports whether the object is a failsafe block.
func (o ProgramObject) IsFailsafe() bool { return o.ClassFlags&failsafeClassFlag != 0 }

// BlockType is "DB", "FB", "FC", "OB", "SFB" or "SFC", or "" for an object that is none.
func (o ProgramObject) BlockType() string { return blockTypeOf(o.ClassID, o.RelationID) }

// blockTypeOf names the type of a block: a system function block or function has the class
// of an FB or FC and a relation id in an area of its own.
func blockTypeOf(classID, relationID uint32) string {
	switch classID {
	case IDDBClass, IDTechnologyObjectClass:
		return "DB"
	case IDFBClass:
		if relationID>>16 == 0x8A20 {
			return "SFB"
		}
		return "FB"
	case IDFCClass:
		if relationID>>16 == 0x8A21 {
			return "SFC"
		}
		return "FC"
	case 2640, 2647, 4637, 4639: // cyclic interrupt, program cycle, MC_Servo and MC_Interpolator
		return "OB"
	}
	return ""
}

// FindBlock returns the relation id of a block of the type "DB", "FB", "FC", "OB", "SFB" or
// "SFC" among the objects of a program, by its name, or by its number when name is "". A
// system block is also found as an FB or FC when no other block has the name or number.
func FindBlock(objects []ProgramObject, blockType, name string, number uint32) (uint32, error) {
	return findBlock(objects, blockType, name, number, name != "")
}

func findBlock(objects []ProgramObject, blockType, name string, number uint32, byName bool) (uint32, error) {
	what := fmt.Sprintf("named %q", name)
	if !byName {
		if number == 0 || number > 0xffff {
			return 0, fmt.Errorf("s7commplus: %s number %d is not 1 to 65535", blockType, number)
		}
		what = fmt.Sprintf("numbered %d", number)
	}
	switch blockType {
	case "DB":
		if !byName {
			return IDDBAccessAreaBase | number, nil
		}
		for _, o := range objects {
			if o.IsDataBlock() && o.Name == name {
				return o.RelationID, nil
			}
		}
		return 0, fmt.Errorf("s7commplus: no DB %s", what)
	case "FB", "FC", "OB", "SFB", "SFC":
	default:
		return 0, fmt.Errorf("s7commplus: block type %q is not DB, FB, FC, OB, SFB or SFC", blockType)
	}
	for _, wanted := range []string{blockType, "S" + blockType} {
		for _, o := range objects {
			if o.BlockType() == wanted && (byName && o.Name == name || !byName && o.BlockNumber != nil && *o.BlockNumber == number) {
				return o.RelationID, nil
			}
		}
	}
	return 0, fmt.Errorf("s7commplus: no %s %s", blockType, what)
}

// FindBlock looks a block up in the PLC's program (see the function FindBlock); its
// relation id is what BlockProperties takes.
func (c *Client) FindBlock(blockType, name string, number uint32) (uint32, error) {
	var objects []ProgramObject
	if blockType != "DB" || name != "" {
		var err error
		if objects, err = c.ProgramObjects(); err != nil {
			return 0, err
		}
	}
	return FindBlock(objects, blockType, name, number)
}

// IsDataBlock reports whether the object is a data block: class DB, or the class of a
// technology object's DB, and a RelationId in the data block area.
func (o ProgramObject) IsDataBlock() bool {
	return isDataBlockClass(o.ClassID) && o.RelationID>>16 == IDDBClassRelationArea
}

// isDataBlockClass reports whether a ClassId is that of a data block: a DB, or a technology
// object's DB (s7commplus ProgramObject.is_datablock).
func isDataBlockClass(classID uint32) bool {
	return classID == IDDBClass || classID == IDTechnologyObjectClass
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
// itself (not those of the objects inside it), as s7commplus _parse_program_objects and
// s7commplus-lean programObjects read them. A struct attribute's value is the bytes of its
// members.
func collectProgramObjects(items []Item) []ProgramObject {
	var out, stack []ProgramObject
	structID, structDepth := uint32(0), 0
	var structBytes []byte
	apply := func(id uint32, array bool, datatype byte, raw []byte) {
		if len(stack) > 0 {
			applyProgramAttribute(&stack[len(stack)-1], id, array, datatype, raw)
		}
	}
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			stack = append(stack, ProgramObject{RelationID: it.RelationID, ClassID: it.ClassID, ClassFlags: it.ClassFlags})
		case ItemObjectEnd:
			if len(stack) > 0 {
				out = append(out, stack[len(stack)-1])
				stack = stack[:len(stack)-1]
			}
		case ItemAttribute:
			apply(it.ID, it.Value.Kind == KindArray || it.Value.Kind == KindBlobArray, it.Value.Datatype, it.Value.Bytes())
		case ItemAttributeStruct:
			structID, structDepth, structBytes = it.ID, 1, nil
		case ItemMemberStruct:
			if structDepth > 0 {
				structDepth++
			}
		case ItemMember:
			if structDepth > 0 {
				structBytes = append(structBytes, it.Value.Bytes()...)
			}
		case ItemStructEnd:
			if structDepth == 1 {
				apply(structID, false, TypeStruct, structBytes)
			}
			if structDepth > 0 {
				structDepth--
			}
		}
	}
	return out
}

// knowhowIntegers are the datatypes whose Block.KnowhowProtected value counts by being
// zero or not; any other value marks the block by being there.
var knowhowIntegers = []byte{TypeUSInt, TypeUInt, TypeUDInt, TypeByte, TypeWord, TypeDWord}

func applyProgramAttribute(o *ProgramObject, id uint32, array bool, datatype byte, raw []byte) {
	bigEndian := func(b []byte) uint32 {
		var n uint32
		for _, x := range b {
			n = n<<8 | uint32(x)
		}
		return n
	}
	switch id {
	case IDObjectVariableTypeName:
		o.Name = decodeObjectName(raw)
	case IDBlockLanguage:
		// A fixed-width USINT or UINT, never a VLQ.
		if !array && len(raw) >= 1 && datatype == TypeUSInt {
			n := bigEndian(raw[:1])
			o.Language = &n
		} else if !array && len(raw) >= 2 && (datatype == TypeUInt || datatype == TypeWord) {
			n := bigEndian(raw[:2])
			o.Language = &n
		}
	case IDBlockKnowhowProtected:
		if !array && bytes.IndexByte(knowhowIntegers, datatype) >= 0 {
			o.KnowhowProtected = len(bytes.Trim(raw, "\x00")) > 0
		} else {
			o.KnowhowProtected = true
		}
	case IDBlockUnlinked:
		if len(raw) > 0 {
			o.Unlinked = raw[0] != 0
		}
	case IDBlockBlockNumber:
		if len(raw) > 0 && !array && (datatype == TypeUInt || datatype == TypeUDInt) {
			n := bigEndian(raw)
			o.BlockNumber = &n
		}
	}
}
