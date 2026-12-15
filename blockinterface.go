package s7commplus

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The kinds of the preset dictionaries the interface and comment documents use.
const (
	kindDebugInfoIntfDesc = "DebugInfo IntfDesc"
	kindIntfDesc          = "IntfDesc"
	kindLineComments      = "LineComm"
	kindTagComments       = "TagLineComm"
	kindTagInterface      = "IntfDescTag"
)

// The interface kinds, most preferred first: DebugInfo IntfDesc carries the optimized
// (symbolic-access) interface, IntfDesc the standard one.
var interfaceKinds = []string{kindDebugInfoIntfDesc, kindIntfDesc}

var (
	// A quoted UDT or FB name a member type is, bare or as an array's element type.
	typeBlockPattern = regexp.MustCompile(`^(?:Array\[.*\] of )?"([^"]+)"$`)
	// The bounds of an array type, up to its element type.
	arrayPrefixPattern = regexp.MustCompile(`^Array\[[^\]]*\] of `)
	// One segment of a LineComm path: a member id and, for an element, its indexes.
	idPathSegmentPattern = regexp.MustCompile(`^(\d{1,10})(\[-?\d{1,10}(?:,-?\d{1,10})*\])?$`)
)

// ErrBlockInterface is wrapped by the errors for a block's interface or comment document
// that is not well-formed XML.
var ErrBlockInterface = errors.New("malformed block document")

// InterfaceMember is a variable of a block interface (s7commplus block_interface.Member).
type InterfaceMember struct {
	Name string
	// DataType is the readable type: a SoftDataType name or the type the XML gives.
	DataType string
	LID      int64
	// Offset is the standard (non-optimized) byte offset.
	Offset int64
	RID    int64
	// Section is Input, Output, InOut, Static, Temp, Constant or Return for a code
	// block, "" in a DB or UDT.
	Section string
	Fields  []*InterfaceMember
	// ID is the interface id, unique among siblings; 0 when the XML has none.
	ID int64
	// ReferencedType is the type a SubPartIndex references without embedding it.
	ReferencedType string
}

// ElementType is the type of the member, or of each element of an array member,
// without bounds or quotes.
func (m *InterfaceMember) ElementType() string {
	t := m.DataType
	if loc := arrayPrefixPattern.FindStringIndex(t); loc != nil {
		t = t[loc[1]:]
	}
	return strings.Trim(t, `"`)
}

// TypedBlock is the UDT, FB or library type the member (or each element) is declared
// with: ReferencedType, or the quoted type name.
func (m *InterfaceMember) TypedBlock() (string, bool) {
	if m.ReferencedType != "" {
		return m.ReferencedType, true
	}
	if sub := typeBlockPattern.FindStringSubmatch(m.DataType); sub != nil {
		return sub[1], true
	}
	return "", false
}

// BlockInterface is a parsed BlockInterface document (s7commplus BlockInterface).
type BlockInterface struct {
	Members []*InterfaceMember
	// Source names the block whose interface a DB copies: the FB of an instance DB or the
	// UDT of a DB declared of a UDT; "" for a block's own interface.
	Source string
	// References are the other types the interface names, sorted.
	References []string
	// Kind is the kind of Source's part: BlockSource or DataTypeSource.
	Kind string
}

// ParseBlockInterface parses a decompressed BlockInterface document, expanding at most
// maxMembers members and maxDepth levels of nested parts.
func ParseBlockInterface(text string, maxMembers, maxDepth int) (BlockInterface, error) {
	root, err := parseXML(text)
	if err != nil {
		return BlockInterface{}, fmt.Errorf("%w: block interface XML is not well-formed: %v", ErrBlockInterface, err)
	}
	refs := map[string]bool{}
	for _, part := range root.iter("Part", nil) {
		refs[part.getDefault("Block", "")] = true
	}
	for _, ext := range root.iter("ExternalType", nil) {
		refs[ext.getDefault("Name", "")] = true
	}
	for _, m := range root.iter("Member", nil) {
		if sub := typeBlockPattern.FindStringSubmatch(m.getDefault("Type", "")); sub != nil {
			refs[sub[1]] = true
		}
	}
	primary := root.find("Part")
	if primary != nil {
		delete(refs, primary.getDefault("Block", ""))
	}
	delete(refs, "")
	var source, kind string
	if primary != nil && primary.getDefault("Kind", "") == "Values" {
		// A DB declared of another type embeds it below its Values part; a part of
		// another kind (a system type's reference) is not a source.
		primary = primary.find("SubParts/Part")
		if primary != nil {
			source = primary.getDefault("Block", "")
			if source != "" {
				partKind := primary.getDefault("Kind", "")
				if partKind == "BlockSource" || partKind == "DataTypeSource" {
					kind = partKind
					delete(refs, source)
				} else {
					source = ""
				}
			}
		}
	}
	bi := BlockInterface{Source: source, Kind: kind}
	if primary != nil {
		limits := &expansionLimits{maxMembers: maxMembers, maxDepth: maxDepth}
		bi.Members, err = parseSourcePart(primary, "", map[*xmlNode]bool{}, limits)
		if err != nil {
			return BlockInterface{}, err
		}
	}
	for r := range refs {
		bi.References = append(bi.References, r)
	}
	sort.Strings(bi.References)
	return bi, nil
}

// parseTagInterface reads the IntfDescTag documents of a process area: each tag is a
// member whose id is its LID.
func parseTagInterface(texts []string) (BlockInterface, error) {
	var tags []*InterfaceMember
	refs := map[string]bool{}
	for _, text := range texts {
		root, err := parseXML(text)
		if err != nil {
			return BlockInterface{}, fmt.Errorf("%w: tag interface XML is not well-formed: %v", ErrBlockInterface, err)
		}
		for _, ident := range root.iter("Ident", nil) {
			name := ident.getDefault("Name", "")
			lid := ident.getDefault("LID", "")
			if name == "" || !isDecimal(lid) {
				continue
			}
			n := pyIntSaturating(lid)
			tag := &InterfaceMember{Name: name, LID: n, ID: n}
			if udt := ident.find("UserDataType"); udt != nil && udt.text != "" {
				tag.DataType = `"` + udt.text + `"`
				refs[tag.ElementType()] = true
			}
			tags = append(tags, tag)
		}
	}
	bi := BlockInterface{Members: tags}
	for r := range refs {
		bi.References = append(bi.References, r)
	}
	sort.Strings(bi.References)
	return bi, nil
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// pyIntSaturating reads a decimal number that is known to be digits; one too large for
// an int64 becomes math.MinInt64, which matches no id.
func pyIntSaturating(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return math.MinInt64
	}
	return n
}

// pyInt reads a number as Python's int() does (surrounding whitespace, a sign); a
// number out of int64 range becomes math.MinInt64.
func pyInt(s string, base int) (int64, error) {
	t := strings.TrimSpace(s)
	neg := false
	if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "+") {
		neg = t[0] == '-'
		t = t[1:]
	}
	if base == 16 && (strings.HasPrefix(t, "0x") || strings.HasPrefix(t, "0X")) {
		t = t[2:]
	}
	if t == "" || strings.ContainsAny(t, "+-") {
		return 0, fmt.Errorf("invalid literal for int() with base %d: %q", base, s)
	}
	n, err := strconv.ParseUint(t, base, 64)
	if err != nil {
		var ne *strconv.NumError
		if errors.As(err, &ne) && errors.Is(ne.Err, strconv.ErrRange) {
			return math.MinInt64, nil
		}
		return 0, fmt.Errorf("invalid literal for int() with base %d: %q", base, s)
	}
	if n > math.MaxInt64 {
		return math.MinInt64, nil
	}
	if neg {
		return -int64(n), nil
	}
	return int64(n), nil
}

type expansionLimits struct {
	maxMembers, maxDepth, used int
}

func (l *expansionLimits) takeMember() error {
	if l.used == l.maxMembers {
		return fmt.Errorf("block interface expands to more than %d members", l.maxMembers)
	}
	l.used++
	return nil
}

func (l *expansionLimits) checkDepth(path map[*xmlNode]bool) error {
	if len(path) >= l.maxDepth {
		return fmt.Errorf("block interface nests deeper than %d levels", l.maxDepth)
	}
	return nil
}

func withNode(seen map[*xmlNode]bool, n *xmlNode) map[*xmlNode]bool {
	out := make(map[*xmlNode]bool, len(seen)+1)
	for k := range seen {
		out[k] = true
	}
	out[n] = true
	return out
}

func memberType(m, target *xmlNode) string {
	if explicit := m.getDefault("Type", ""); explicit != "" {
		return explicit
	}
	if target != nil && target.getDefault("Kind", "") == "Structure" {
		return "Struct"
	}
	ridText := m.getDefault("RID", "0")
	if ridText == "" {
		ridText = "0"
	}
	rid, err := pyInt(ridText, 16)
	if err != nil {
		return ""
	}
	if rid&0xFFFF0000 == 0x02000000 {
		if name, ok := softDataTypeNames[rid&0xFFFF]; ok {
			return name
		}
		return fmt.Sprintf("SoftType#%d", rid&0xFFFF)
	}
	return fmt.Sprintf("0x%08X", rid)
}

func parseSourcePart(part *xmlNode, section string, seen map[*xmlNode]bool, limits *expansionLimits) ([]*InterfaceMember, error) {
	var subparts []*xmlNode
	if sub := part.find("SubParts"); sub != nil {
		subparts = sub.children
	}
	members, err := buildMembers(part.findAll("Payload/Root"), section, subparts, seen, limits)
	if err != nil {
		return nil, err
	}
	read := map[*xmlNode]bool{}
	for _, header := range part.findAll("Payload/Root/Member") {
		if _, ok := header.get("RID"); ok {
			continue
		}
		more, err := buildMembers([]*xmlNode{header}, header.getDefault("Name", ""), subparts, seen, limits)
		if err != nil {
			return nil, err
		}
		members = append(members, more...)
		target, err := subpart(header, subparts, seen)
		if err != nil {
			return nil, err
		}
		kind := ""
		if target != nil {
			kind = target.getDefault("Kind", "")
		}
		if target != nil && !read[target] && strings.HasSuffix(kind, "Section") {
			read[target] = true
			more, err := buildMembers(target.findAll("Payload/Member"), strings.TrimSuffix(kind, "Section"), subparts, seen, limits)
			if err != nil {
				return nil, err
			}
			members = append(members, more...)
		}
	}
	for _, sp := range subparts {
		kind := sp.getDefault("Kind", "")
		if !read[sp] && strings.HasSuffix(kind, "Section") {
			more, err := buildMembers(sp.findAll("Payload/Member"), strings.TrimSuffix(kind, "Section"), subparts, seen, limits)
			if err != nil {
				return nil, err
			}
			members = append(members, more...)
		}
	}
	return members, nil
}

func buildMembers(containers []*xmlNode, section string, subparts []*xmlNode, seen map[*xmlNode]bool,
	limits *expansionLimits) ([]*InterfaceMember, error) {
	var out []*InterfaceMember
	for _, c := range containers {
		for _, m := range c.children {
			if m.tag != "Member" {
				continue
			}
			if _, ok := m.get("RID"); !ok {
				continue
			}
			member, err := buildMember(m, section, subparts, seen, limits)
			if err != nil {
				return nil, err
			}
			out = append(out, member)
		}
	}
	return out, nil
}

func buildMember(m *xmlNode, section string, subparts []*xmlNode, seen map[*xmlNode]bool, limits *expansionLimits) (*InterfaceMember, error) {
	if err := limits.takeMember(); err != nil {
		return nil, err
	}
	target, err := subpart(m, subparts, seen)
	if err != nil {
		return nil, err
	}
	member := &InterfaceMember{Name: m.getDefault("Name", ""), DataType: memberType(m, target), Section: section}
	if member.LID, err = pyInt(m.getDefault("LID", "0"), 10); err != nil {
		return nil, err
	}
	if member.Offset, err = pyInt(m.getDefault("StdO", "0"), 10); err != nil {
		return nil, err
	}
	rid := m.getDefault("RID", "0")
	if rid == "" {
		rid = "0"
	}
	if member.RID, err = pyInt(rid, 16); err != nil {
		return nil, err
	}
	if member.Fields, err = memberFields(target, section, subparts, seen, limits); err != nil {
		return nil, err
	}
	if member.ID, err = pyInt(m.getDefault("ID", "0"), 10); err != nil {
		return nil, err
	}
	if target != nil && target.getDefault("Kind", "") == "" {
		member.ReferencedType = target.getDefault("Block", "")
	}
	return member, nil
}

func subpart(m *xmlNode, subparts []*xmlNode, seen map[*xmlNode]bool) (*xmlNode, error) {
	idx, err := pyInt(m.getDefault("SubPartIndex", "-1"), 10)
	if err != nil {
		return nil, err
	}
	if idx < 0 || idx >= int64(len(subparts)) || seen[subparts[idx]] {
		return nil, nil
	}
	return subparts[idx], nil
}

func memberFields(target *xmlNode, section string, subparts []*xmlNode, seen map[*xmlNode]bool, limits *expansionLimits) ([]*InterfaceMember, error) {
	if target == nil {
		return nil, nil
	}
	if err := limits.checkDepth(seen); err != nil {
		return nil, err
	}
	kind := target.getDefault("Kind", "")
	if strings.HasSuffix(kind, "Source") {
		return parseSourcePart(target, section, withNode(seen, target), limits)
	}
	if kind == "Structure" {
		return buildMembers(target.findAll("Payload/Member"), section, subparts, withNode(seen, target), limits)
	}
	return nil, nil
}

// ResolveIDPath turns a LineComm id path ("60:51[2]") into the dotted member names it
// refers to; types holds the members of types the interface does not embed. ok is false
// when a segment is malformed or names no member.
func ResolveIDPath(members []*InterfaceMember, idPath string, types map[string][]*InterfaceMember) (string, bool) {
	return resolveIDPath(members, idPath, types, firstWithID)
}

func firstWithID(members []*InterfaceMember, id int64) *InterfaceMember {
	for _, m := range members {
		if m.ID == id {
			return m
		}
	}
	return nil
}

// idIndex finds a member by id, indexing each member list once; the first member with
// an id wins.
type idIndex map[*InterfaceMember]map[int64]*InterfaceMember

func (x idIndex) find(members []*InterfaceMember, id int64) *InterfaceMember {
	if len(members) == 0 {
		return nil
	}
	index, ok := x[members[0]]
	if !ok {
		index = map[int64]*InterfaceMember{}
		for _, m := range members {
			if _, seen := index[m.ID]; !seen {
				index[m.ID] = m
			}
		}
		x[members[0]] = index
	}
	return index[id]
}

func resolveIDPath(members []*InterfaceMember, idPath string, types map[string][]*InterfaceMember,
	find func([]*InterfaceMember, int64) *InterfaceMember) (string, bool) {
	var names []string
	for _, segment := range strings.Split(idPath, ":") {
		sub := idPathSegmentPattern.FindStringSubmatch(segment)
		if sub == nil {
			return "", false
		}
		id, _ := strconv.ParseInt(sub[1], 10, 64)
		if id == 0 {
			return "", false
		}
		entry := find(members, id)
		if entry == nil {
			return "", false
		}
		prefix := arrayPrefixPattern.FindString(entry.DataType)
		dimensions := 0
		if prefix != "" {
			dimensions = strings.Count(prefix, ",") + 1
		}
		index := sub[2]
		if index != "" && strings.Count(index, ",")+1 != dimensions {
			return "", false
		}
		names = append(names, entry.Name+index)
		if len(entry.Fields) > 0 || entry.DataType[len(prefix):] == "Struct" {
			members = entry.Fields
		} else {
			name := entry.ReferencedType
			if name == "" {
				name = entry.ElementType()
			}
			members = types[name]
		}
	}
	return strings.Join(names, "."), true
}

var softDataTypeNames = map[int64]string{
	0: "Void", 1: "Bool", 2: "Byte", 3: "Char", 4: "Word", 5: "Int",
	6: "DWord", 7: "DInt", 8: "Real", 9: "Date", 10: "TimeOfDay", 11: "Time",
	12: "S5Time", 13: "S5Count", 14: "DateAndTime", 15: "InternetTime", 16: "Array", 17: "Struct",
	18: "EndStruct", 19: "String", 20: "Pointer", 21: "MultiFB", 22: "Any", 23: "BlockFB",
	24: "BlockFC", 25: "BlockDB", 26: "BlockSDB", 28: "Counter", 29: "Timer", 30: "IEC_COUNTER",
	31: "IEC_TIMER", 37: "BlockUDT", 40: "BBool", 48: "LReal", 49: "ULInt", 50: "LInt",
	51: "LWord", 52: "USInt", 53: "UInt", 54: "UDInt", 55: "SInt", 61: "WChar",
	62: "WString", 63: "Variant", 64: "LTime", 65: "LTimeOfDay", 66: "LDT", 67: "DTL",
	68: "IEC_LTIMER", 69: "IEC_SCOUNTER", 70: "IEC_DCOUNTER", 71: "IEC_LCOUNTER", 72: "IEC_UCOUNTER", 73: "IEC_USCOUNTER",
	74: "IEC_UDCOUNTER", 75: "IEC_ULCOUNTER", 96: "Remote", 97: "ErrorStruct", 98: "NREF", 101: "CREF",
	128: "AOM_IDENT", 129: "EVENT_ANY", 130: "EVENT_ATT", 134: "EVENT_HWINT", 144: "HW_ANY", 145: "HW_IOSYSTEM",
	146: "HW_DPMASTER", 147: "HW_DEVICE", 148: "HW_DPSLAVE", 149: "HW_IO", 150: "HW_MODULE", 151: "HW_SUBMODULE",
	152: "HW_HSC", 153: "HW_PWM", 154: "HW_PTO", 155: "HW_INTERFACE", 156: "HW_IEPORT", 160: "OB_ANY",
	161: "OB_DELAY", 162: "OB_TOD", 163: "OB_CYCLIC", 164: "OB_ATT", 168: "CONN_ANY", 169: "CONN_PRG",
	170: "CONN_OUC", 171: "CONN_R_ID", 173: "PORT", 174: "RTM", 175: "PIP", 192: "OB_PCYCLE",
	193: "OB_HWINT", 195: "OB_DIAG", 196: "OB_TIMEERROR", 197: "OB_STARTUP", 200: "OPC_UA_LocalizedTextEncodingMask", 201: "OPC_UA_ByteStringActualLength",
	208: "DB_ANY", 209: "DB_WWW", 210: "DB_DYN",
}
