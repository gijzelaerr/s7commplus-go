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
	RelationID, ClassID    uint32
	ClassFlags             uint32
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
	// IdentES is the BLOB of attribute 2449, which Details reads.
	IdentES []byte
}

// BlockType is "DB", "FB", "FC", "OB", "SFB" or "SFC", or "" for a ClassId not seen for a
// block.
func (p BlockProperties) BlockType() string { return blockTypeOf(p.ClassID, p.RelationID) }

// IsFailsafe reports whether this is a failsafe block.
func (p BlockProperties) IsFailsafe() bool { return p.ClassFlags&failsafeClassFlag != 0 }

// DataBlockKind is the kind of a data block without an IdentES document, from its type
// info (s7commplus _datablock_kind): "global" for a type info 0x9200 plus its own
// number, "instance" in 0x9300 or 0x0205 (instance DBs of system FBs, such as the F-runtime's),
// "udt" in 0x91FD or 0x91FF, "technology_object" in 0x0204, else "unknown". It is "" for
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
	case rid>>16 == 0x9300 || rid>>16 == 0x0205:
		return "instance"
	case rid>>16 == 0x91FD || rid>>16 == 0x91FF:
		return "udt"
	case rid>>16 == 0x0204: // a SpeedAxis, the only technology object seen
		return "technology_object"
	}
	return "unknown"
}

type attribute struct {
	id    uint32
	value Value
}

// objectAttributes returns the start and own attributes of the first object relationID in
// the tree.
func objectAttributes(relationID uint32, items []Item) (Item, []attribute, bool) {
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
					return it, out, true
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
		return it, out, true
	}
	return Item{}, nil, false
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
	block, attrs, ok := objectAttributes(relationID, items)
	if !ok {
		return BlockProperties{}, fmt.Errorf("%w: EXPLORE reply holds no object %d", ErrProtocol, relationID)
	}
	p := BlockProperties{RelationID: relationID, ClassID: block.ClassID, ClassFlags: block.ClassFlags}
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
	if v, ok := scalarOf(attrs, IDBlockIdentES, TypeBlob); ok {
		p.HasIdentES, p.IdentES = true, v.Raw
	}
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

// BlockDetails is what a block's IdentES document (attribute 2449) adds to its properties,
// as s7commplus parse_block_properties reads it: the author, family, user-defined ID and
// version of its HeaderData element and, for a data block, the kind its DatablockType
// element names and the FB or UDT it copies. A value the document does not hold is nil.
type BlockDetails struct {
	Author, Family, UserDefinedID, Version *string
	// DataBlockType is the type attribute of a data block's DatablockType, as sent.
	DataBlockType *string
	// DataBlockKind is "global", "instance", "udt", "technology_object" or "unknown" for a data block, "" for
	// other blocks. Without a DatablockType type, the type info decides.
	DataBlockKind string
	// TypeName and TypeNumber name the FB of an instance DB or the UDT of a typed DB.
	TypeName   *string
	TypeNumber *int64
}

// Details reads the block's IdentES document, the first IdentES preset-dictionary stream
// of attribute 2449 decompressed with dicts; a block without one, or with one that is not
// well-formed, has only the details its properties give.
func (p BlockProperties) Details(dicts ZlibDictionaries) BlockDetails {
	var root *xmlNode
	for _, s := range PresetStreams(p.IdentES, dicts) {
		if s.Kind == "IdentES" {
			root, _ = parseXML(s.Text)
			break
		}
	}
	return blockDetails(p, root)
}

func blockDetails(p BlockProperties, root *xmlNode) BlockDetails {
	element := func(tag string) *xmlNode {
		if root == nil {
			return nil
		}
		for _, n := range root.iter(tag, nil) {
			if n != root {
				return n
			}
		}
		return nil
	}
	attr := func(n *xmlNode, name string) *string {
		if n == nil {
			return nil
		}
		if v, ok := n.get(name); ok {
			return &v
		}
		return nil
	}
	header := element("HeaderData")
	d := BlockDetails{Author: attr(header, "Author"), Family: attr(header, "Family"),
		UserDefinedID: attr(header, "Name"), Version: attr(header, "Version")}
	if p.BlockType() != "DB" {
		return d
	}
	datablock := element("DatablockType")
	d.DataBlockType = attr(datablock, "type")
	if d.DataBlockType == nil {
		withoutDocument := p
		withoutDocument.HasIdentES = false
		d.DataBlockKind = withoutDocument.DataBlockKind()
	} else {
		ofType := attr(datablock, "oftype")
		switch t := *d.DataBlockType; {
		case t == "SharedDB":
			d.DataBlockKind = "global"
		case t == "IDBofFB" && ofType != nil && *ofType == "FB":
			d.DataBlockKind = "instance"
		case t == "DBOfType" && ofType != nil && *ofType == "UDT":
			d.DataBlockKind = "udt"
		case t == "IDBofFBT" && ofType != nil && *ofType == "FBT":
			d.DataBlockKind = "technology_object"
		default:
			d.DataBlockKind = "unknown"
		}
	}
	if d.DataBlockKind == "instance" || d.DataBlockKind == "udt" {
		d.TypeName = attr(datablock, "ofname")
		if n := attr(datablock, "ofnumber"); n != nil {
			if v, err := pyInt(*n, 10); err == nil {
				d.TypeNumber = &v
			}
		}
	}
	return d
}
