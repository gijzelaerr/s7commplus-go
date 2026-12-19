package s7commplus

import "fmt"

// The object tree, as s7commplus-lean Tree.lean reads it: a flat sequence of items with a
// stack of open objects and structs.
//
//	A1 relation id (big-endian), class id, class flags, attribute id (VLQs) and, when the
//	   attribute id is not 0, its flags: start of an object
//	A2: end of an object
//	A3 attribute id and a value: an attribute (a struct value opens a struct)
//	A4 relation id (VLQ) and a big-endian target: a relation
//	AB, AC: the vartype and varname lists of a type object
//	inside a struct: a nonzero key and a value, or 0x00 to close it

// ItemKind says what a tree Item is.
type ItemKind int

const (
	ItemObjectStart     ItemKind = iota // a StartOfObject (A1)
	ItemObjectEnd                       // a TerminatingObject (A2)
	ItemAttribute                       // an attribute and its value
	ItemAttributeStruct                 // an attribute whose value is a struct
	ItemRelation                        // a relation to another object
	ItemVartypes                        // a type object's vartype list
	ItemVarnames                        // a type object's varname list
	ItemMember                          // a struct member and its value
	ItemMemberStruct                    // a struct member that is a struct
	ItemStructEnd                       // the end of a struct
)

// Item is one element of an object tree.
type Item struct {
	Kind ItemKind
	// ObjectStart: the relation id, class id, class flags, attribute id and its flags.
	RelationID, ClassID, ClassFlags, AttributeID, AttributeFlags uint32
	// Attribute, AttributeStruct, Relation, Member, MemberStruct: the attribute id, the
	// relation id or the member key.
	ID uint32
	// Relation: the target. AttributeStruct, MemberStruct: the struct id.
	Target uint32
	Value  Value
	// Vartypes and Varnames.
	Vartypes []VartypeElement
	Varnames [][]byte
	// valueStart and end are offsets into the decoded input: where an attribute's or
	// member's value starts and where the item ends.
	valueStart, end int
}

const (
	frameObject = iota
	frameStruct
)

// decodeSlot reads the value after an attribute id or member key: a struct header
// (flags 0x00, datatype 0x17, a big-endian struct id) opens a struct.
func decodeSlot(c *cursor) (structID uint32, isStruct bool, value Value, err error) {
	if c.remaining() >= 2 && c.data[c.offset] == 0x00 && c.data[c.offset+1] == TypeStruct {
		c.offset += 2
		structID, err = c.u32()
		return structID, true, Value{}, err
	}
	value, err = decodeValue(c)
	return 0, false, value, err
}

func decodeItem(top int, c *cursor) (Item, error) {
	it, err := decodeItemAt(top, c)
	it.end = c.offset
	return it, err
}

func decodeItemAt(top int, c *cursor) (Item, error) {
	if top == frameStruct {
		first, err := c.peek()
		if err != nil {
			return Item{}, err
		}
		if first == 0x00 {
			c.offset++
			return Item{Kind: ItemStructEnd}, nil
		}
		key, err := c.vu32()
		if err != nil {
			return Item{}, err
		}
		if key == 0 {
			return Item{}, c.fail("struct member key 0")
		}
		start := c.offset
		structID, isStruct, value, err := decodeSlot(c)
		if err != nil {
			return Item{}, err
		}
		if isStruct {
			return Item{Kind: ItemMemberStruct, ID: key, Target: structID, valueStart: start}, nil
		}
		return Item{Kind: ItemMember, ID: key, Value: value, valueStart: start}, nil
	}
	tag, err := c.u8()
	if err != nil {
		return Item{}, err
	}
	switch tag {
	case ElementStartOfObject:
		var it Item
		it.Kind = ItemObjectStart
		if it.RelationID, err = c.u32(); err != nil {
			return it, err
		}
		if it.ClassID, err = c.vu32(); err != nil {
			return it, err
		}
		if it.ClassFlags, err = c.vu32(); err != nil {
			return it, err
		}
		if it.AttributeID, err = c.vu32(); err != nil {
			return it, err
		}
		if it.AttributeID != 0 {
			it.AttributeFlags, err = c.vu32()
		}
		return it, err
	case ElementTerminatingObject:
		return Item{Kind: ItemObjectEnd}, nil
	case ElementAttribute:
		id, err := c.vu32()
		if err != nil {
			return Item{}, err
		}
		start := c.offset
		structID, isStruct, value, err := decodeSlot(c)
		if err != nil {
			return Item{}, err
		}
		if isStruct {
			return Item{Kind: ItemAttributeStruct, ID: id, Target: structID, valueStart: start}, nil
		}
		return Item{Kind: ItemAttribute, ID: id, Value: value, valueStart: start}, nil
	case ElementRelation:
		id, err := c.vu32()
		if err != nil {
			return Item{}, err
		}
		target, err := c.u32()
		return Item{Kind: ItemRelation, ID: id, Target: target}, err
	case ElementVartypeList:
		list, err := decodeVartypeList(c)
		return Item{Kind: ItemVartypes, Vartypes: list}, err
	case ElementVarnameList:
		list, err := decodeVarnameList(c)
		return Item{Kind: ItemVarnames, Varnames: list}, err
	}
	return Item{}, &DecodeError{Offset: c.offset - 1, Reason: fmt.Sprintf("unsupported object element %d", tag)}
}

// step is the stack after an item, or false when the item cannot follow.
func step(stack []int, it Item) ([]int, bool) {
	if len(stack) == 0 {
		if it.Kind == ItemObjectStart {
			return []int{frameObject}, true
		}
		return nil, false
	}
	top := stack[len(stack)-1]
	if top == frameObject {
		switch it.Kind {
		case ItemObjectStart:
			return append(stack, frameObject), true
		case ItemObjectEnd:
			return stack[:len(stack)-1], true
		case ItemAttribute, ItemRelation, ItemVartypes, ItemVarnames:
			return stack, true
		case ItemAttributeStruct:
			return append(stack, frameStruct), true
		}
		return nil, false
	}
	switch it.Kind {
	case ItemMember:
		return stack, true
	case ItemMemberStruct:
		return append(stack, frameStruct), true
	case ItemStructEnd:
		return stack[:len(stack)-1], true
	}
	return nil, false
}

// decodeTree reads one complete object tree, from its A1 to the A2 that closes it.
func decodeTree(c *cursor) ([]Item, error) {
	var items []Item
	stack := []int{}
	for {
		top := frameObject
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		it, err := decodeItem(top, c)
		if err != nil {
			return nil, err
		}
		next, ok := step(stack, it)
		if !ok {
			return nil, c.fail("object tree element out of place")
		}
		items = append(items, it)
		if len(next) == 0 {
			return items, nil
		}
		stack = next
	}
}

// DecodeTrees reads object trees back to back, as long as the next byte starts one (A1);
// it does not read what follows them, such as a reply's IntegrityId and fill.
func DecodeTrees(data []byte) ([]Item, error) {
	items, _, err := decodeTrees(data)
	return items, err
}

// decodeTrees is DecodeTrees that also returns the offset after the trees.
func decodeTrees(data []byte) ([]Item, int, error) {
	c := newCursor(data)
	var items []Item
	for c.remaining() > 0 && c.data[c.offset] == ElementStartOfObject {
		tree, err := decodeTree(c)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, tree...)
	}
	return items, c.offset, nil
}

// attributeBytes returns the wire bytes of the last value of attribute id in items
// decoded from data: a value's own bytes, or a struct's from its header to its
// terminator. The emulator sends ServerSessionVersion twice; like s7commplus, the last
// one counts.
func attributeBytes(id uint32, items []Item, data []byte) ([]byte, bool) {
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		if it.ID != id {
			continue
		}
		switch it.Kind {
		case ItemAttribute:
			return data[it.valueStart:it.end], true
		case ItemAttributeStruct:
			depth := 1
			for j := i + 1; j < len(items); j++ {
				switch items[j].Kind {
				case ItemMemberStruct:
					depth++
				case ItemStructEnd:
					depth--
					if depth == 0 {
						return data[it.valueStart:items[j].end], true
					}
				}
			}
			return nil, false
		}
	}
	return nil, false
}
