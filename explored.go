package s7commplus

import (
	"errors"
	"sort"
)

// object is an object of an EXPLORE reply with its own attributes and the objects in it.
type object struct {
	relationID, classID uint32
	attrs               map[uint32]alarmAttribute
	children            []*object
}

// objectTree builds the objects of decoded trees. It follows the nesting step checked.
func objectTree(items []Item) []*object {
	var roots, open []*object
	structs := 0
	var current uint32
	for _, it := range items {
		if it.Kind == ItemObjectStart {
			o := &object{relationID: it.RelationID, classID: it.ClassID, attrs: map[uint32]alarmAttribute{}}
			if len(open) == 0 {
				roots = append(roots, o)
			} else {
				parent := open[len(open)-1]
				parent.children = append(parent.children, o)
			}
			open = append(open, o)
			continue
		}
		if len(open) == 0 {
			break
		}
		top := open[len(open)-1]
		switch it.Kind {
		case ItemObjectEnd:
			open = open[:len(open)-1]
		case ItemAttribute:
			v := it.Value
			top.attrs[it.ID] = alarmAttribute{value: &v}
		case ItemAttributeStruct:
			current, structs = it.ID, 1
			top.attrs[it.ID] = alarmAttribute{}
		case ItemMember, ItemMemberStruct:
			if structs == 1 {
				m := alarmMember{key: it.ID}
				if it.Kind == ItemMember {
					v := it.Value
					m.value = &v
				}
				a := top.attrs[current]
				a.members = append(a.members, m)
				top.attrs[current] = a
			}
			if it.Kind == ItemMemberStruct {
				structs++
			}
		case ItemStructEnd:
			structs--
		}
	}
	return roots
}

// walk lists the object and everything in it, each object before its children.
func (o *object) walk() []*object {
	out := []*object{o}
	for _, c := range o.children {
		out = append(out, c.walk()...)
	}
	return out
}

// exploredObject finds an object by its relation id in the items of an EXPLORE reply.
func exploredObject(items []Item, relationID uint32) (*object, error) {
	for _, root := range objectTree(items) {
		for _, o := range root.walk() {
			if o.relationID == relationID {
				return o, nil
			}
		}
	}
	return nil, protocolError("EXPLORE reply holds no object 0x%08X", relationID)
}

// blob is a BLOB attribute; ok is false without one.
func (o *object) blob(id uint32) ([]byte, bool) {
	if v := o.attrs[id].value; v != nil && isBlob(*v) {
		return v.Raw, true
	}
	return nil, false
}

// firstBlob is a BLOB attribute, or the first BLOB of a sparse array that holds something.
func (o *object) firstBlob(id uint32) []byte {
	if b, ok := o.blob(id); ok {
		return b
	}
	for _, e := range sparseBlobs(o.attrs[id].value) {
		if len(e.Value.Raw) > 0 {
			return e.Value.Raw
		}
	}
	return []byte{}
}

// sparseBlobs are the BLOBs of a sparse array by key; of a repeated key the last one counts.
func sparseBlobs(v *Value) []SparseEntry {
	if v == nil || v.Kind != KindSparse {
		return nil
	}
	last := map[uint32]Value{}
	for _, e := range v.Entries {
		last[e.Key] = e.Value
	}
	out := make([]SparseEntry, 0, len(last))
	for k, e := range last {
		if isBlob(e) {
			out = append(out, SparseEntry{Key: k, Value: e})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// uint is an unsigned or positive integer attribute; nil without one.
func (o *object) uint(id uint32) *uint64 {
	v := o.attrs[id].value
	if v == nil || v.Datatype == TypeBool {
		return nil
	}
	n, ok := PythonInt(*v)
	if !ok || !n.IsUint64() {
		return nil
	}
	u := n.Uint64()
	return &u
}

// bool is a Bool attribute; nil without one.
func (o *object) bool(id uint32) *bool {
	v := o.attrs[id].value
	if v == nil || v.Kind != KindScalar || v.Datatype != TypeBool || len(v.Raw) != 1 {
		return nil
	}
	b := v.Raw[0] != 0
	return &b
}

// text is a WString attribute; "" without one.
func (o *object) text(id uint32) string {
	if v := o.attrs[id].value; v != nil && v.Kind == KindScalar && v.Datatype == TypeWString {
		return pythonUTF8(v.Raw)
	}
	return ""
}

// exploreIfFound is Explore, or ok false when the PLC has no such object and it is optional.
func (c *Client) exploreIfFound(object uint32, attributes []uint32, optional bool) (items []Item, ok bool, err error) {
	items, err = c.Explore(object, attributes)
	var rv *ReturnValueError
	if optional && errors.As(err, &rv) && isServiceResult(rv.Code, serviceObjectNotFound) {
		return nil, false, nil
	}
	return items, err == nil, err
}

// Service results in a return value (s7commplus ServiceResult).
const (
	serviceObjectNotFound    = -12
	serviceServiceNotAllowed = -107
)

// isServiceResult reports whether a return value's code is a service result of no subsystem.
func isServiceResult(code uint64, result int16) bool {
	return (code>>32)&0xff == 0 && int16(uint16(code)) == result
}
