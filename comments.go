package s7commplus

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Attribute ids of the interface and comment documents of a block.
const (
	IDDataInterfaceInterfaceDescription = 2544
	IDDataInterfaceLineComments         = 2546
	IDFBClass                           = 2578
	IDFCClass                           = 2579
	IDUDTClass                          = 3932
)

// CommentAttributes are the attributes GetComments explores the program with: each
// object's name, interface and comments.
var CommentAttributes = []uint32{IDObjectVariableTypeName, IDDataInterfaceInterfaceDescription, IDDataInterfaceLineComments}

// The name browse() gives the tags of each process area, by the area's RelationId.
var processAreaNames = map[uint32]string{80: "IArea", 81: "QArea", 82: "MArea", 84: "S7Timers", 83: "S7Counters"}

// CommentText is a comment in one language, e.g. {"en-US", "Motor speed"}.
type CommentText struct {
	Language string
	Text     string
}

// texts is an ordered {language: text} map; a language set again keeps its place.
type texts []CommentText

func (t texts) with(more texts) texts {
	out := append(texts(nil), t...)
	for _, m := range more {
		found := false
		for i := range out {
			if out[i].Language == m.Language {
				out[i].Text = m.Text
				found = true
				break
			}
		}
		if !found {
			out = append(out, m)
		}
	}
	return out
}

// commentMap is an ordered {name: texts} map.
type commentMap struct {
	names []string
	byKey map[string]texts
}

func newCommentMap() *commentMap { return &commentMap{byKey: map[string]texts{}} }

func (m *commentMap) set(name string, t texts) {
	if _, ok := m.byKey[name]; !ok {
		m.names = append(m.names, name)
	}
	m.byKey[name] = t
}

type blockComments struct {
	iface BlockInterface
	// lineComments are the LineComm texts by id path; a process area's TagLineComm
	// texts by LID.
	lineComments *commentMap
}

func blockCommentsFor(streams []PresetStream) (blockComments, error) {
	iface := BlockInterface{}
	for _, kind := range interfaceKinds {
		found := false
		for _, s := range streams {
			if s.Kind == kind {
				var err error
				if iface, err = ParseBlockInterface(s.Text, 250_000, 64); err != nil {
					return blockComments{}, err
				}
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	comments, err := parseComments(streams, kindLineComments, "Path")
	if err != nil {
		return blockComments{}, err
	}
	return blockComments{iface: iface, lineComments: comments}, nil
}

func areaCommentsFor(streams []PresetStream) (blockComments, error) {
	var docs []string
	for _, s := range streams {
		if s.Kind == kindTagInterface {
			docs = append(docs, s.Text)
		}
	}
	tags, err := parseTagInterface(docs)
	if err != nil {
		return blockComments{}, err
	}
	comments, err := parseComments(streams, kindTagComments, "RefID")
	if err != nil {
		return blockComments{}, err
	}
	return blockComments{iface: tags, lineComments: comments}, nil
}

// parseComments reads {key: {language: text}} from the Comment entries of the documents
// of kind; an entry without key, or a DictEntry without text, is skipped.
func parseComments(streams []PresetStream, kind, key string) (*commentMap, error) {
	var docs []*xmlNode
	for _, s := range streams {
		if s.Kind != kind {
			continue
		}
		root, err := parseXML(s.Text)
		if err != nil {
			return nil, fmt.Errorf("%w: %s document is not well-formed XML: %v", ErrBlockInterface, kind, err)
		}
		docs = append(docs, root)
	}
	return lineCommentsOf(docs, key), nil
}

// lineCommentsOf reads {key: {language: text}} from the Comment entries of docs, in order.
func lineCommentsOf(docs []*xmlNode, key string) *commentMap {
	out := newCommentMap()
	for _, root := range docs {
		for _, comment := range root.iter("Comment", nil) {
			value, ok := comment.get(key)
			if !ok {
				continue
			}
			var t texts
			for _, entry := range comment.iter("DictEntry", nil) {
				if entry.hasText {
					t = t.with(texts{{entry.getDefault("Language", ""), entry.text}})
				}
			}
			if len(t) > 0 {
				out.set(value, out.byKey[value].with(t))
			}
		}
	}
	return out
}

// CommentCollector gathers the names, interfaces and comments of blocks and process
// areas from EXPLORE replies, and resolves the comments onto the variable names browse
// gives (s7commplus CommentCollector). It does no I/O.
type CommentCollector struct {
	dicts     ZlibDictionaries
	roots     []string
	rootSeen  map[string]bool
	blocks    map[string]blockComments
	areaOrder []uint32
	areas     map[uint32]blockComments
	// Skipped lists the objects whose interface or comment document is corrupt.
	Skipped []error
}

// NewCommentCollector makes a collector that decompresses documents with dicts.
func NewCommentCollector(dicts ZlibDictionaries) *CommentCollector {
	return &CommentCollector{dicts: dicts, rootSeen: map[string]bool{}, blocks: map[string]blockComments{},
		areas: map[uint32]blockComments{}}
}

type exploreObject struct {
	rid, classID uint32
	attributes   map[uint32][]byte
	children     []*exploreObject
}

// exploreObjects builds the object trees of decoded items.
func exploreObjects(items []Item) []*exploreObject {
	var top, stack []*exploreObject
	depth := 0
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			o := &exploreObject{rid: it.RelationID, classID: it.ClassID, attributes: map[uint32][]byte{}}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.children = append(parent.children, o)
			} else {
				top = append(top, o)
			}
			stack = append(stack, o)
		case ItemObjectEnd:
			stack = stack[:len(stack)-1]
		case ItemAttribute:
			if depth == 0 && len(stack) > 0 {
				stack[len(stack)-1].attributes[it.ID] = it.Value.Bytes()
			}
		case ItemAttributeStruct, ItemMemberStruct:
			depth++
		case ItemStructEnd:
			depth--
		}
	}
	return top
}

// commentCandidate is an object Add takes: a process area, or a data block, FB or UDT
// with a name.
type commentCandidate struct {
	rid, classID uint32
	name         string
	// area: a process area, whatever its class. root: a data block, which Resolve
	// starts from.
	area, root bool
	// documents are the bytes of CommentAttributes, empty for one the object lacks.
	documents [][]byte
}

// commentCandidates lists the objects Add takes from decoded items, breadth first.
func commentCandidates(items []Item) []commentCandidate {
	var out []commentCandidate
	objects := exploreObjects(items)
	for len(objects) > 0 {
		obj := objects[0]
		objects = append(objects[1:], obj.children...)
		name := decodeObjectName(obj.attributes[IDObjectVariableTypeName])
		_, isArea := processAreaNames[obj.rid]
		isBlock := obj.classID == IDDBClass || obj.classID == IDFBClass || obj.classID == IDUDTClass
		if !isArea && !(name != "" && isBlock) {
			continue
		}
		c := commentCandidate{rid: obj.rid, classID: obj.classID, name: name, area: isArea,
			root: obj.classID == IDDBClass && obj.rid&0xFFFF0000 == IDDBClassRelationArea<<16}
		for _, attribute := range CommentAttributes {
			c.documents = append(c.documents, obj.attributes[attribute])
		}
		out = append(out, c)
	}
	return out
}

// Add takes the blocks and process areas of an EXPLORE reply (its payload, starting with
// the return value), at any depth. An object added again with its documents replaces the
// one added before. A malformed reply adds nothing.
func (cc *CommentCollector) Add(payload []byte) error {
	c := newCursor(payload)
	if _, err := c.vu64(); err != nil {
		return fmt.Errorf("EXPLORE payload is truncated or malformed: %w", err)
	}
	var candidates []commentCandidate
	if start := bytes.IndexByte(payload[c.offset:], ElementStartOfObject); start >= 0 {
		items, err := DecodeTrees(payload[c.offset+start:])
		if err != nil {
			return fmt.Errorf("EXPLORE payload is truncated or malformed: %w", err)
		}
		candidates = commentCandidates(items)
	}
	for _, obj := range candidates {
		name := obj.name
		if obj.root && !cc.rootSeen[name] {
			cc.rootSeen[name] = true
			cc.roots = append(cc.roots, name)
		}
		var streams []PresetStream
		for _, document := range obj.documents {
			streams = append(streams, PresetStreams(document, cc.dicts)...)
		}
		if len(streams) == 0 {
			continue
		}
		if obj.area {
			bc, err := areaCommentsFor(streams)
			if err != nil {
				cc.Skipped = append(cc.Skipped, fmt.Errorf("comments of object 0x%08X: %w", obj.rid, err))
				continue
			}
			if _, ok := cc.areas[obj.rid]; !ok {
				cc.areaOrder = append(cc.areaOrder, obj.rid)
			}
			cc.areas[obj.rid] = bc
		} else {
			bc, err := blockCommentsFor(streams)
			if err != nil {
				cc.Skipped = append(cc.Skipped, fmt.Errorf("comments of object 0x%08X: %w", obj.rid, err))
				continue
			}
			cc.blocks[name] = bc
		}
	}
	return nil
}

// Resolve resolves the comments of the data blocks and process areas added so far onto
// variable names. A member typed with a UDT or FB takes that block's comments, and a DB
// those of its FB or UDT; the block's own comments win, language by language. Every typed
// member gets a copy, so maxComments bounds the names over every block and copy and
// maxDepth the nesting of blocks typed with blocks.
func (cc *CommentCollector) Resolve(maxComments, maxDepth int) (*Comments, error) {
	r := &commentResolver{blocks: cc.blocks, types: map[string][]*InterfaceMember{}, find: idIndex{},
		maxComments: maxComments, maxDepth: maxDepth, resolved: map[string]*commentMap{}}
	for name, b := range cc.blocks {
		r.types[name] = b.iface.Members
	}
	result := newCommentMap()
	for _, name := range cc.roots {
		if _, ok := cc.blocks[name]; !ok {
			continue
		}
		block, err := r.block(name)
		if err != nil {
			return nil, err
		}
		for _, path := range block.names {
			result.set(name+"."+path, block.byKey[path])
		}
	}
	for _, rid := range cc.areaOrder {
		area, err := r.comments(cc.areas[rid])
		if err != nil {
			return nil, err
		}
		for _, path := range area.names {
			if err := r.merge(result, processAreaNames[rid]+"."+path, area.byKey[path]); err != nil {
				return nil, err
			}
		}
	}
	return newComments(result), nil
}

type commentResolver struct {
	blocks      map[string]blockComments
	types       map[string][]*InterfaceMember
	find        idIndex
	maxComments int
	maxDepth    int
	count       int
	resolving   []string
	resolved    map[string]*commentMap
}

func (r *commentResolver) merge(comments *commentMap, name string, t texts) error {
	if _, ok := comments.byKey[name]; !ok {
		r.count++
		if r.count > r.maxComments {
			return fmt.Errorf("comments resolve to more than %d names", r.maxComments)
		}
	}
	comments.set(name, comments.byKey[name].with(t))
	return nil
}

func (r *commentResolver) isResolving(name string) bool {
	for _, n := range r.resolving {
		if n == name {
			return true
		}
	}
	return false
}

func (r *commentResolver) block(name string) (*commentMap, error) {
	if m, ok := r.resolved[name]; ok {
		return m, nil
	}
	if len(r.resolving) > r.maxDepth {
		return nil, fmt.Errorf("blocks typed with blocks nest deeper than %d levels", r.maxDepth)
	}
	r.resolving = append(r.resolving, name)
	m, err := r.comments(r.blocks[name])
	r.resolving = r.resolving[:len(r.resolving)-1]
	if err != nil {
		return nil, err
	}
	r.resolved[name] = m
	return m, nil
}

func (r *commentResolver) comments(b blockComments) (*commentMap, error) {
	out := newCommentMap()
	var walk func(members []*InterfaceMember, prefix string) error
	walk = func(members []*InterfaceMember, prefix string) error {
		for _, m := range members {
			path := prefix + m.Name
			typed, isTyped := m.TypedBlock()
			if _, known := r.blocks[typed]; isTyped && known && !r.isResolving(typed) {
				typedComments, err := r.block(typed)
				if err != nil {
					return err
				}
				for _, p := range typedComments.names {
					if err := r.merge(out, path+"."+p, typedComments.byKey[p]); err != nil {
						return err
					}
				}
			}
			// The fields of an inline Struct are the block's own; those of a typed member
			// belong to its type.
			if !isTyped && m.ElementType() == "Struct" {
				if err := walk(m.Fields, path+"."); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(b.iface.Members, ""); err != nil {
		return nil, err
	}
	var sources []*commentMap
	if src, ok := r.blocks[b.iface.Source]; ok && b.iface.Source != "" {
		sources = append(sources, src.lineComments)
	}
	sources = append(sources, b.lineComments)
	for _, lc := range sources {
		if lc == nil {
			continue
		}
		for _, idPath := range lc.names {
			name, ok := resolveIDPath(b.iface.Members, idPath, r.types, r.find.find)
			if ok && name != "" {
				if err := r.merge(out, name, lc.byKey[idPath]); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

var commentIndexPattern = regexp.MustCompile(`\[[^\]]*\]`)

type indexAt struct {
	offset int
	index  string
}

// splitIndexes splits "DB.m[1].s[2,3]" into "DB.m.s" and each index with its offset
// in that shape.
func splitIndexes(name string) (string, []indexAt) {
	var shape strings.Builder
	var indexes []indexAt
	last := 0
	for _, loc := range commentIndexPattern.FindAllStringIndex(name, -1) {
		shape.WriteString(name[last:loc[0]])
		indexes = append(indexes, indexAt{shape.Len(), name[loc[0]:loc[1]]})
		last = loc[1]
	}
	shape.WriteString(name[last:])
	return shape.String(), indexes
}

// Comments are the comments of a program keyed by the variable names browse returns,
// e.g. "Motors.speed[1]" or "IArea.Start" (s7commplus Comments).
type Comments struct {
	// LanguagesPresent are the languages any comment has, in the order first seen; the
	// first is the default.
	LanguagesPresent []string
	names            []string
	entries          map[string]texts
	layouts          map[string]map[string][]int
}

func newComments(m *commentMap) *Comments {
	c := &Comments{entries: map[string]texts{}, layouts: map[string]map[string][]int{}}
	rank := map[string]int{}
	for _, name := range m.names {
		for _, t := range m.byKey[name] {
			if _, ok := rank[t.Language]; !ok {
				rank[t.Language] = len(c.LanguagesPresent)
				c.LanguagesPresent = append(c.LanguagesPresent, t.Language)
			}
		}
	}
	for _, name := range m.names {
		t := m.byKey[name]
		if len(t) == 0 {
			continue
		}
		sorted := append(texts(nil), t...)
		sort.SliceStable(sorted, func(i, j int) bool { return rank[sorted[i].Language] < rank[sorted[j].Language] })
		c.names = append(c.names, name)
		c.entries[name] = sorted
		shape, indexes := splitIndexes(name)
		set := map[int]bool{}
		for _, ix := range indexes {
			set[ix.offset] = true
		}
		var layout []int
		for o := range set {
			layout = append(layout, o)
		}
		sort.Ints(layout)
		if c.layouts[shape] == nil {
			c.layouts[shape] = map[string][]int{}
		}
		c.layouts[shape][fmt.Sprint(layout)] = layout
	}
	return c
}

// Names lists the names that have a comment, in the order they were resolved.
func (c *Comments) Names() []string { return append([]string(nil), c.names...) }

// Len is the number of names with a comment.
func (c *Comments) Len() int { return len(c.names) }

// Get returns the name's own comment in the first of LanguagesPresent it has.
func (c *Comments) Get(name string) (string, bool) {
	t, ok := c.entries[name]
	if !ok {
		return "", false
	}
	return t[0].Text, true
}

// Texts returns the name's own comment in each language, in the order of
// LanguagesPresent.
func (c *Comments) Texts(name string) []CommentText {
	return append([]CommentText(nil), c.entries[name]...)
}

// Languages returns the text Find returns for each language.
func (c *Comments) Languages(name string) []CommentText {
	var merged texts
	seen := map[string]bool{}
	for _, candidate := range c.candidates(name) {
		for _, t := range c.entries[candidate] {
			if !seen[t.Language] {
				seen[t.Language] = true
				merged = append(merged, t)
			}
		}
	}
	return merged
}

// Find returns the comment of a variable, of the array it is an element of, or of its
// field in every element: "DB.values[3]" falls back to "DB.values" and
// "DB.motors[1].speed" to "DB.motors.speed", dropping the fewest indexes first, the
// innermost first. With language "", the first language of LanguagesPresent any of
// these names has wins.
func (c *Comments) Find(name, language string) (string, bool) {
	t := c.Languages(name)
	if language != "" {
		for _, x := range t {
			if x.Language == language {
				return x.Text, true
			}
		}
		return "", false
	}
	for _, present := range c.LanguagesPresent {
		for _, x := range t {
			if x.Language == present {
				return x.Text, true
			}
		}
	}
	return "", false
}

func (c *Comments) candidates(name string) []string {
	shape, indexes := splitIndexes(name)
	offsets := make([]int, len(indexes))
	has := map[int]bool{}
	for i, ix := range indexes {
		offsets[i] = ix.offset
		has[ix.offset] = true
	}
	type scored struct {
		layout  map[int]bool
		size    int
		dropped []int
	}
	var layouts []scored
	for _, layout := range c.layouts[shape] {
		set := map[int]bool{}
		fits := true
		for _, o := range layout {
			set[o] = true
			if !has[o] {
				fits = false
			}
		}
		if !fits {
			continue
		}
		var dropped []int
		for i, o := range offsets {
			if !set[o] {
				dropped = append(dropped, len(offsets)-1-i)
			}
		}
		sort.Ints(dropped)
		layouts = append(layouts, scored{set, len(layout), dropped})
	}
	sort.Slice(layouts, func(i, j int) bool {
		a, b := layouts[i], layouts[j]
		if a.size != b.size {
			return a.size > b.size
		}
		for k := 0; k < len(a.dropped) && k < len(b.dropped); k++ {
			if a.dropped[k] != b.dropped[k] {
				return a.dropped[k] < b.dropped[k]
			}
		}
		return len(a.dropped) < len(b.dropped)
	})
	out := make([]string, 0, len(layouts))
	for _, l := range layouts {
		var b strings.Builder
		last := 0
		for _, ix := range indexes {
			if l.layout[ix.offset] {
				b.WriteString(shape[last:ix.offset])
				b.WriteString(ix.index)
				last = ix.offset
			}
		}
		b.WriteString(shape[last:])
		out = append(out, b.String())
	}
	return out
}

// GetComments reads the comments typed in TIA Portal for every data block and process
// area, with one EXPLORE of the program, keyed by the names browse returns. Experimental,
// as in s7commplus; documents decompress with dicts (see LoadZlibDictionaries). An object
// whose documents are corrupt is skipped.
func (c *Client) GetComments(dicts ZlibDictionaries, maxComments, maxDepth int) (*Comments, error) {
	payload, err := c.ExploreRaw(IDNativeThePLCProgram, CommentAttributes)
	if err != nil {
		return nil, err
	}
	collector := NewCommentCollector(dicts)
	if err := collector.Add(payload); err != nil {
		return nil, err
	}
	return collector.Resolve(maxComments, maxDepth)
}
