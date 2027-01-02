package s7commplus

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Tag names to LID paths, as s7commplus-lean Symbols.lean and s7commplus typeinfo
// build_tree and build_flat_list resolve them. A symbolic read addresses a variable by
// its access area and a path of LIDs. The type information gives, for each type
// object, its members' LIDs, names and offset-info selectors; a data block's LID 1 holds
// the relation id of the type object that describes it.
//
//   - a member contributes its LID;
//   - a struct member (offset-info selectors 5, 12, 15 and 0) continues in the type
//     object its offset info names;
//   - an array element (selectors 3, 10, 4, 11 and, for arrays of structs, 6, 13, 7, 14)
//     contributes its access id: the element's position, counted from 0 with the first
//     dimension fastest; rows of a multi-dimensional BOOL array start on a multiple of 8;
//   - an element of an array of structs contributes its access id and 1, then continues
//     in the struct's type object.

// TypeObject is a type object of the type-information container: its relation id (the
// type-info id a data block's LID 1 holds) and its members, in the order of its vartype
// and varname lists.
type TypeObject struct {
	RelationID uint32
	Vartypes   []VartypeElement
	Varnames   [][]byte
}

// collectTypeObjects returns every object of the trees that carries a vartype list, in
// the order the objects close.
func collectTypeObjects(items []Item) []TypeObject {
	var stack, done []TypeObject
	for _, it := range items {
		top := len(stack) - 1
		switch it.Kind {
		case ItemObjectStart:
			stack = append(stack, TypeObject{RelationID: it.RelationID})
		case ItemVartypes:
			if top >= 0 {
				stack[top].Vartypes = it.Vartypes
			}
		case ItemVarnames:
			if top >= 0 {
				stack[top].Varnames = it.Varnames
			}
		case ItemObjectEnd:
			if top >= 0 {
				if len(stack[top].Vartypes) > 0 {
					done = append(done, stack[top])
				}
				stack = stack[:top]
			}
		}
	}
	return done
}

// NameText is a name as text: UTF-8, or, when it is not UTF-8, each byte above 0x7F
// shown as U+FFFD (s7commplus-lean nameText).
func NameText(name []byte) string {
	if utf8.Valid(name) {
		return string(name)
	}
	var b strings.Builder
	for _, c := range name {
		if c < 0x80 {
			b.WriteByte(c)
		} else {
			b.WriteRune(utf8.RuneError)
		}
	}
	return b.String()
}

type member struct {
	element VartypeElement
	name    string
}

// members pairs a type object's vartypes with its names; a member without a name is "".
func (t TypeObject) members() []member {
	out := make([]member, len(t.Vartypes))
	for i, e := range t.Vartypes {
		out[i].element = e
		if i < len(t.Varnames) {
			out[i].name = NameText(t.Varnames[i])
		}
	}
	return out
}

type dimension struct {
	lower int64
	count int
}

type shapeKind int

const (
	shapeScalar shapeKind = iota
	shapeStruct
	shapeArray
	shapeUnsupported
)

// shape is what a member is, as its offset-info selector says.
type shape struct {
	kind       shapeKind
	typeID     uint32 // struct: its type object
	dimensions []dimension
	total      int
	// elementType is the element type object of an array of structs.
	elementType *uint32
	selector    int
}

func le32(b []byte, i int) uint32 {
	if i+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[i:])
}

func leInt32(b []byte, i int) int64 { return int64(int32(le32(b, i))) }

// multiDimensions are the dimensions in use of a multi-dimensional array: six lower
// bounds from byte 20 and six counts from byte 44, of which the nonzero ones count.
func multiDimensions(info []byte) []dimension {
	all := make([]dimension, 6)
	used := 0
	for axis := range all {
		all[axis] = dimension{leInt32(info, 20+4*axis), int(le32(info, 44+4*axis))}
		if all[axis].count > 0 {
			used++
		}
	}
	return all[:used]
}

func shapeOf(e VartypeElement) shape {
	info := e.OffsetInfo
	one := []dimension{{leInt32(info, 12), int(le32(info, 16))}}
	total := int(le32(info, 16))
	elem := func(at int) *uint32 { v := le32(info, at); return &v }
	switch k := e.Kind(); k {
	case 1, 8, 2, 9:
		return shape{kind: shapeScalar}
	case 3, 10:
		return shape{kind: shapeArray, dimensions: one, total: total}
	case 4, 11:
		return shape{kind: shapeArray, dimensions: multiDimensions(info), total: total}
	case 5, 12, 15, 0:
		return shape{kind: shapeStruct, typeID: le32(info, 12)}
	case 6, 13:
		return shape{kind: shapeArray, dimensions: one, total: total, elementType: elem(28)}
	case 7, 14:
		return shape{kind: shapeArray, dimensions: multiDimensions(info), total: total, elementType: elem(76)}
	default:
		return shape{kind: shapeUnsupported, selector: k}
	}
}

// IsBrowsedType reports whether Symbols lists a leaf of this software datatype as a
// readable tag (s7commplus typeinfo.SUPPORTED_SOFTDATATYPES). Containers and markers, such
// as a MultiFB (21) member that a technology object's DB holds, and leaves such as TIMER,
// COUNTER or a BLOCK_* type are left out.
func IsBrowsedType(softDatatype byte) bool {
	switch c := softDatatype; {
	case c >= 1 && c <= 14 && c != 13, c == 19, c == 20, c == 22, c == 40, c >= 48 && c <= 55,
		c == 61, c == 62, c >= 64 && c <= 66, c >= 128 && c <= 130, c == 134, c >= 144 && c <= 156,
		c >= 160 && c <= 164, c >= 168 && c <= 171, c >= 173 && c <= 175, c == 192, c == 193,
		c >= 195 && c <= 197, c == 200, c == 201, c >= 208 && c <= 210:
		return true
	}
	return false
}

// isBoolType: BOOL and BBOOL, whose multi-dimensional rows are padded to 8.
func isBoolType(softDatatype byte) bool { return softDatatype == 1 || softDatatype == 40 }

func rowWidth(padded bool, dims []dimension) int {
	switch {
	case len(dims) >= 2:
		count := dims[0].count
		if padded && count%8 != 0 {
			return (count + 7) / 8 * 8
		}
		return count
	case len(dims) == 1:
		return dims[0].count
	}
	return 0
}

// accessID is the access id of the element at positions (each counted from 0, first
// dimension first): the first dimension fastest, rows rowWidth apart.
func accessID(padded bool, dims []dimension, positions []int) int {
	if len(dims) == 0 || len(positions) == 0 {
		return 0
	}
	value, stride := 0, 1
	for i := 1; i < len(dims) && i < len(positions); i++ {
		value += positions[i] * stride
		stride *= dims[i].count
	}
	return positions[0] + rowWidth(padded, dims)*value
}

func findType(types []TypeObject, id uint32) (TypeObject, bool) {
	for _, t := range types {
		if t.RelationID == id {
			return t, true
		}
	}
	return TypeObject{}, false
}

type nameStep struct {
	name    string
	indices []int64
}

// parseName splits A.B[1].C[2,3] into steps. A step may be empty: s7commplus names a
// member without a name "", so its tags read Alarm..Id.
func parseName(text string) ([]nameStep, bool) {
	var steps []nameStep
	for _, part := range strings.Split(text, ".") {
		pieces := strings.Split(part, "[")
		switch len(pieces) {
		case 1:
			steps = append(steps, nameStep{name: part})
		case 2:
			rest := pieces[1]
			if !strings.HasSuffix(rest, "]") {
				return nil, false
			}
			step := nameStep{name: pieces[0]}
			for _, index := range strings.Split(rest[:len(rest)-1], ",") {
				index = strings.TrimSpace(index)
				if strings.HasPrefix(index, "+") {
					return nil, false
				}
				n, err := strconv.ParseInt(index, 10, 64)
				if err != nil {
					return nil, false
				}
				step.indices = append(step.indices, n)
			}
			steps = append(steps, step)
		default:
			return nil, false
		}
	}
	return steps, true
}

// positionsOf places indices, written last dimension first as s7commplus labels them,
// in dims.
func positionsOf(dims []dimension, indices []int64) ([]int, bool) {
	if len(indices) != len(dims) {
		return nil, false
	}
	out := make([]int, len(dims))
	for i, d := range dims {
		p := indices[len(indices)-1-i] - d.lower
		if p < 0 || p >= int64(d.count) {
			return nil, false
		}
		out[i] = int(p)
	}
	return out, true
}

func resolveSteps(types []TypeObject, fuel int, typeID uint32, steps []nameStep) ([]uint32, error) {
	if fuel == 0 {
		return nil, fmt.Errorf("tag name nests too deep")
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("empty tag name")
	}
	t, ok := findType(types, typeID)
	if !ok {
		return nil, fmt.Errorf("no type object %d", typeID)
	}
	st, rest := steps[0], steps[1:]
	var element VartypeElement
	found := false
	for _, m := range t.members() {
		if m.name == st.name {
			element, found = m.element, true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no member %s", st.name)
	}
	continueIn := func(head []uint32, next uint32) ([]uint32, error) {
		if len(rest) == 0 {
			if _, ok := findType(types, next); ok {
				return nil, fmt.Errorf("%s is a struct", st.name)
			}
			return head, nil
		}
		tail, err := resolveSteps(types, fuel-1, next, rest)
		if err != nil {
			return nil, err
		}
		return append(head, tail...), nil
	}
	sh := shapeOf(element)
	switch {
	case sh.kind == shapeUnsupported:
		return nil, fmt.Errorf("%s has offset-info selector %d", st.name, sh.selector)
	case sh.kind == shapeScalar && len(st.indices) == 0:
		if len(rest) != 0 {
			return nil, fmt.Errorf("%s has no members", st.name)
		}
		return []uint32{element.LID()}, nil
	case sh.kind == shapeStruct && len(st.indices) == 0:
		return continueIn([]uint32{element.LID()}, sh.typeID)
	case sh.kind == shapeArray && len(st.indices) > 0:
		places, ok := positionsOf(sh.dimensions, st.indices)
		if !ok {
			return nil, fmt.Errorf("index out of range for %s", st.name)
		}
		padded := len(sh.dimensions) > 1 && isBoolType(element.SoftDatatype())
		id := uint32(accessID(padded, sh.dimensions, places))
		if sh.elementType == nil {
			if len(rest) != 0 {
				return nil, fmt.Errorf("%s has no members", st.name)
			}
			return []uint32{element.LID(), id}, nil
		}
		return continueIn([]uint32{element.LID(), id, 1}, *sh.elementType)
	case sh.kind == shapeArray:
		return nil, fmt.Errorf("%s is an array: give an index", st.name)
	}
	return nil, fmt.Errorf("%s is not an array", st.name)
}

// ResolveName returns the LIDs of a tag inside the data block (or other area) whose type
// object is typeID, from the type information.
func ResolveName(types []TypeObject, typeID uint32, name string) ([]uint32, error) {
	steps, ok := parseName(name)
	if !ok {
		return nil, fmt.Errorf("cannot parse tag name %s", name)
	}
	return resolveSteps(types, len(steps)+1, typeID, steps)
}

// Leaf is a leaf of a data block's symbol tree: its name below the block, its LIDs and
// its software datatype.
type Leaf struct {
	Name         string
	LIDs         []uint32
	SoftDatatype byte
	// StringLength is the declared length of a STRING or WSTRING (0: unknown).
	StringLength int
	// Declared are the flags of the block's own member that holds the leaf.
	Declared DeclaredFlags
}

// DeclaredFlags are the flags of a member's declaration, which say what TIA Portal's block
// editor shows for it. For a leaf inside a struct, UDT, array or FB instance they are those
// of the block's own member, whatever the flags in the reusable type say.
type DeclaredFlags struct {
	Attributes uint16 // VartypeElement.AttributeFlags
	BitOffset  byte   // VartypeElement.BitOffsetFlags
}

// Retain: the value is kept when the CPU loses power.
func (f DeclaredFlags) Retain() bool { return f.BitOffset&0x80 != 0 }

// Accessible: "Accessible from HMI/OPC UA/Web API".
func (f DeclaredFlags) Accessible() bool { return f.Attributes&0x200 != 0 }

// Writable: "Writable from HMI/OPC UA/Web API". The PLC does not refuse a write without it.
func (f DeclaredFlags) Writable() bool { return f.Attributes&0x600 == 0x200 }

// Visible: "Visible in HMI engineering".
func (f DeclaredFlags) Visible() bool { return f.Attributes&0xA00 == 0xA00 }

// stringLength is the declared length a member's offset info gives (s7commplus
// OffsetInfo.unspecified1): the struct-member String form (2) sends its two u16 fields
// swapped, and the plain form (1, 8) has none.
func stringLength(e VartypeElement) int {
	info := e.OffsetInfo
	at := 0
	switch e.Kind() {
	case 1, 8:
		return 0
	case 2:
		at = 2
	}
	if at+2 > len(info) {
		return 0
	}
	return int(binary.LittleEndian.Uint16(info[at:]))
}

// elementLabel is the label of an array element: the indices, last dimension first.
func elementLabel(dims []dimension, places []int) string {
	parts := make([]string, len(dims))
	for i, d := range dims {
		parts[len(dims)-1-i] = strconv.FormatInt(d.lower+int64(places[i]), 10)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// allPositions is every element position of an array, the first dimension fastest,
// at most limit of them.
func allPositions(dims []dimension, limit int) [][]int {
	if len(dims) == 0 {
		return [][]int{{}}
	}
	var out [][]int
	for _, rest := range allPositions(dims[1:], -1) {
		for i := 0; i < dims[0].count; i++ {
			if limit >= 0 && len(out) >= limit {
				return out
			}
			out = append(out, append([]int{i}, rest...))
		}
	}
	return out
}

func with(lids []uint32, more ...uint32) []uint32 {
	return append(append([]uint32(nil), lids...), more...)
}

func leavesOf(types []TypeObject, fuel int, typeID uint32, prefix string, lidPrefix []uint32, declared *DeclaredFlags) []Leaf {
	if fuel == 0 {
		return nil
	}
	t, ok := findType(types, typeID)
	if !ok {
		return nil
	}
	var out []Leaf
	for _, m := range t.members() {
		e := m.element
		flags := DeclaredFlags{e.AttributeFlags(), e.BitOffsetFlags()}
		if declared != nil {
			flags = *declared
		}
		path := prefix + "." + m.name
		lids := with(lidPrefix, e.LID())
		into := func(next uint32, name string, lids []uint32) []Leaf {
			if _, ok := findType(types, next); ok {
				return leavesOf(types, fuel-1, next, name, lids, &flags)
			}
			return []Leaf{{name, lids, e.SoftDatatype(), stringLength(e), flags}}
		}
		sh := shapeOf(e)
		switch sh.kind {
		case shapeScalar, shapeUnsupported:
			out = append(out, Leaf{path, lids, e.SoftDatatype(), stringLength(e), flags})
		case shapeStruct:
			out = append(out, into(sh.typeID, path, lids)...)
		case shapeArray:
			places := allPositions(sh.dimensions, sh.total)
			if len(places) == 0 {
				out = append(out, Leaf{path, lids, e.SoftDatatype(), stringLength(e), flags})
				continue
			}
			padded := len(sh.dimensions) > 1 && isBoolType(e.SoftDatatype())
			for _, place := range places {
				label := path + elementLabel(sh.dimensions, place)
				id := uint32(accessID(padded, sh.dimensions, place))
				if sh.elementType == nil {
					out = append(out, Leaf{label, with(lids, id), e.SoftDatatype(), stringLength(e), flags})
				} else {
					out = append(out, into(*sh.elementType, label, with(lids, id, 1))...)
				}
			}
		}
	}
	return out
}

// Leaves returns every leaf of a data block whose type object is typeID, in s7commplus's
// order; names start with ".".
func Leaves(types []TypeObject, typeID uint32) []Leaf {
	return leavesOf(types, len(types)+1, typeID, "", nil, nil)
}

// AccessSequence is an access area and LIDs as s7commplus browse() writes them: in
// upper-case hex, dotted.
func AccessSequence(area uint32, lids []uint32) string {
	parts := []string{strings.ToUpper(strconv.FormatUint(uint64(area), 16))}
	for _, l := range lids {
		parts = append(parts, strings.ToUpper(strconv.FormatUint(uint64(l), 16)))
	}
	return strings.Join(parts, ".")
}
