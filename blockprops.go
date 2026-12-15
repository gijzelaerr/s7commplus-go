package s7commplus

import "fmt"

// Block properties: what TIA Portal shows for a block, read from the reply to an EXPLORE
// of the block's own relation id that asks for BlockPropertyAttributes, as s7commplus
// block_properties.parse_block_properties and s7commplus-lean BlockProperties.lean read
// them. The block is the first object in the reply with that relation id. Only its own
// attributes count, not those of the objects and structs inside it, and of an attribute
// sent twice the first one counts. An attribute of another form counts as absent.

// Attribute ids of block properties (s7commplus Ids).
const (
	IDBlockIdentES           = 2449
	IDBlockWorkMemory        = 2451
	IDBlockCodeModified      = 2453
	IDBlockLoadMemory        = 2454
	IDBlockLanguage          = 2523
	IDBlockDataModified      = 2529
	IDBlockInterfaceModified = 2543
	IDBlockLastLoaded        = 8067
	IDObjectESTitle          = 4287
	IDObjectESComment        = 4288
	IDDBTypeInfoRID          = 7833
)

// BlockPropertyAttributes are the attributes the EXPLORE asks for, in the order
// s7commplus BLOCK_PROPERTY_ATTRIBUTES lists them.
var BlockPropertyAttributes = []uint32{
	IDObjectVariableTypeName, IDBlockBlockNumber, IDBlockLanguage, IDBlockLoadMemory,
	IDBlockWorkMemory, IDBlockCodeModified, IDBlockInterfaceModified, IDBlockDataModified,
	IDBlockLastLoaded, IDObjectESTitle, IDObjectESComment, IDBlockIdentES, IDDBTypeInfoRID,
}

// Text is a text of a block in one language, keyed by its LCID.
type Text struct {
	LCID uint32
	Text []byte // UTF-8
}

// BlockProperties are a block's properties; a property the PLC did not send (in the
// expected form) is nil.
type BlockProperties struct {
	ClassID                uint32
	Name                   []byte // UTF-8
	Number, Language       *uint64
	LoadMemory, WorkMemory *uint64
	CodeModified           *uint64 // nanoseconds since 1970
	InterfaceModified      *uint64
	DataModified           *uint64
	LastLoaded             *uint64
	Title, Comment         []Text
	TypeInfoRID            *uint32
	HasIdentES             bool
}

// BlockType is DB, FB, FC or OB from the block's ClassId (s7commplus _BLOCK_TYPES), or ""
// for a ClassId not seen for a block.
func (p BlockProperties) BlockType() string {
	switch p.ClassID {
	case 2574:
		return "DB"
	case 2578:
		return "FB"
	case 2579:
		return "FC"
	case 2640, 2647:
		return "OB"
	}
	return ""
}

// DataBlockKind is the kind of a data block without an IdentES document, from its type
// info (s7commplus _datablock_kind): "global" for a type info 0x9200 plus its own
// number, "instance" in 0x9300, "udt" in 0x91FD or 0x91FF, else "unknown". It is "" for
// other blocks and for a data block with an IdentES document, whose zlib-compressed XML
// decides its kind and is not read here.
func (p BlockProperties) DataBlockKind() string {
	if p.BlockType() != "DB" || p.HasIdentES {
		return ""
	}
	if p.TypeInfoRID == nil {
		return "unknown"
	}
	rid := *p.TypeInfoRID
	switch {
	case rid>>16 == 0x9200 && p.Number != nil && *p.Number == uint64(rid&0xffff):
		return "global"
	case rid>>16 == 0x9300:
		return "instance"
	case rid>>16 == 0x91FD || rid>>16 == 0x91FF:
		return "udt"
	}
	return "unknown"
}

type attribute struct {
	id    uint32
	value Value
}

// objectAttributes returns the ClassId and own attributes of the first object
// relationID in the tree.
func objectAttributes(relationID uint32, items []Item) (uint32, []attribute, bool) {
	for i, it := range items {
		if it.Kind != ItemObjectStart || it.RelationID != relationID {
			continue
		}
		var out []attribute
		depth := 0
		for _, in := range items[i+1:] {
			switch in.Kind {
			case ItemObjectEnd:
				if depth == 0 {
					return it.ClassID, out, true
				}
				depth--
			case ItemObjectStart, ItemAttributeStruct, ItemMemberStruct:
				depth++
			case ItemStructEnd:
				if depth > 0 {
					depth--
				}
			case ItemAttribute:
				if depth == 0 {
					out = append(out, attribute{in.ID, in.Value})
				}
			}
		}
		return it.ClassID, out, true
	}
	return 0, nil, false
}

func scalarOf(attrs []attribute, id uint32, types ...byte) (Value, bool) {
	for _, a := range attrs {
		if a.id != id {
			continue
		}
		if a.value.Kind != KindScalar {
			return Value{}, false
		}
		for _, t := range types {
			if a.value.Datatype == t {
				return a.value, true
			}
		}
		return Value{}, false
	}
	return Value{}, false
}

func uintOf(attrs []attribute, id uint32, types ...byte) *uint64 {
	v, ok := scalarOf(attrs, id, types...)
	if !ok {
		return nil
	}
	n, ok := v.Uint()
	if !ok {
		return nil
	}
	return &n
}

func textsOf(attrs []attribute, id uint32) []Text {
	for _, a := range attrs {
		if a.id != id {
			continue
		}
		if a.value.Kind != KindSparse || a.value.Datatype != TypeWString {
			return nil
		}
		var out []Text
		for _, e := range a.value.Entries {
			if e.Value.Datatype == TypeWString && len(e.Value.Raw) > 0 {
				out = append(out, Text{LCID: e.Key - 1, Text: e.Value.Raw})
			}
		}
		return out
	}
	return nil
}

// DecodeBlockProperties returns the properties of the block relationID in a decoded
// EXPLORE reply.
func DecodeBlockProperties(relationID uint32, items []Item) (BlockProperties, error) {
	classID, attrs, ok := objectAttributes(relationID, items)
	if !ok {
		return BlockProperties{}, fmt.Errorf("%w: EXPLORE reply holds no object %d", ErrProtocol, relationID)
	}
	p := BlockProperties{ClassID: classID}
	if v, ok := scalarOf(attrs, IDObjectVariableTypeName, TypeWString); ok {
		p.Name = v.Raw
	}
	unsigned := []byte{TypeUSInt, TypeUInt, TypeUDInt, TypeULInt}
	p.Number = uintOf(attrs, IDBlockBlockNumber, unsigned...)
	p.Language = uintOf(attrs, IDBlockLanguage, unsigned...)
	p.LoadMemory = uintOf(attrs, IDBlockLoadMemory, unsigned...)
	p.WorkMemory = uintOf(attrs, IDBlockWorkMemory, unsigned...)
	p.CodeModified = uintOf(attrs, IDBlockCodeModified, TypeULInt, TypeTimestamp)
	p.InterfaceModified = uintOf(attrs, IDBlockInterfaceModified, TypeULInt, TypeTimestamp)
	p.DataModified = uintOf(attrs, IDBlockDataModified, TypeULInt, TypeTimestamp)
	p.LastLoaded = uintOf(attrs, IDBlockLastLoaded, TypeULInt, TypeTimestamp)
	p.Title = textsOf(attrs, IDObjectESTitle)
	p.Comment = textsOf(attrs, IDObjectESComment)
	if rid := uintOf(attrs, IDDBTypeInfoRID, TypeRID); rid != nil {
		r := uint32(*rid)
		p.TypeInfoRID = &r
	}
	_, p.HasIdentES = scalarOf(attrs, IDBlockIdentES, TypeBlob)
	return p, nil
}

// BlockProperties reads the properties of the block relationID (a data block's is
// 0x8A0E0000 plus its number), by EXPLORE of it with BlockPropertyAttributes, as
// s7commplus block_properties() does.
func (c *Client) BlockProperties(relationID uint32) (BlockProperties, error) {
	items, err := c.Explore(relationID, BlockPropertyAttributes)
	if err != nil {
		return BlockProperties{}, err
	}
	return DecodeBlockProperties(relationID, items)
}
