package s7commplus

import (
	"fmt"
	"strings"
)

// TypeInformation explores the type-information container (no attribute list, as
// s7commplus browse() sends it) and returns its type objects. The reply spans many
// fragments.
func (c *Client) TypeInformation() ([]TypeObject, error) {
	items, err := c.Explore(IDObjectOMSTypeInfoContainer, nil)
	if err != nil {
		return nil, err
	}
	return collectTypeObjects(items), nil
}

// TypeInfoID is the type-info id of a data block or other access area: the relation id
// its LID 1 holds (s7commplus _read_typeinfo_rid).
func (c *Client) TypeInfoID(area uint32) (uint32, error) {
	v, err := c.read(Address{Area: area, LIDs: []uint32{1}})
	if err != nil {
		return 0, err
	}
	return typeIDOf(area, v)
}

// typeIDOf is the type-info id in the value of an access area's LID 1.
func typeIDOf(area uint32, v Value) (uint32, error) {
	id, ok := v.Uint()
	if v.Kind != KindScalar || v.Datatype != TypeRID || !ok {
		return 0, fmt.Errorf("%w: LID 1 of access area %d is not a RID", ErrProtocol, area)
	}
	return uint32(id), nil
}

// Symbol is a leaf of a data block's symbol tree, as s7commplus browse() lists it: its
// name with the block's, its access area and LIDs, and its software datatype.
type Symbol struct {
	Name         string
	Area         uint32
	LIDs         []uint32
	SoftDatatype byte
	// StringLength is the declared length of a STRING or WSTRING (0: unknown).
	StringLength int
	// Declared says what TIA Portal's block editor shows for the tag: whether it is retentive,
	// accessible and writable from an HMI, and visible in HMI engineering.
	Declared DeclaredFlags
}

// Address is the symbol's address for ReadMulti and WriteMulti.
func (s Symbol) Address() Address { return Address{Area: s.Area, LIDs: s.LIDs} }

// ProcessArea is a controller area that browse() lists after the data blocks: its name,
// its access area and the type-info id that describes its tags.
type ProcessArea struct {
	Name           string
	Area, TypeInfo uint32
}

// ProcessAreas are the areas s7commplus browse() adds after the data blocks, with their
// synthetic type-info ids (s7commplus typeinfo.PROCESS_AREAS).
var ProcessAreas = []ProcessArea{
	{"IArea", 80, 0x90010000},
	{"QArea", 81, 0x90020000},
	{"MArea", 82, 0x90030000},
	{"S7Timers", 84, 0x90050000},
	{"S7Counters", 83, 0x90060000},
}

// Symbols lists every leaf of every data block, then of the process areas (inputs,
// outputs, markers, timers and counters), as s7commplus browse() does. A block whose LID 1
// the PLC does not give is left out, as s7commplus does. It always asks the PLC.
func (c *Client) Symbols() (symbols []Symbol, err error) {
	err = c.autoRetry(func() error { symbols, err = c.symbols(); return err })
	return symbols, err
}

func (c *Client) symbols() ([]Symbol, error) {
	t, src := &c.tags, clientTags{c}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.loaded = false
	roots, _, err := t.use(src, c.ConnectionGeneration(), 0, func(*tagRoot) bool { return true })
	if err != nil {
		return nil, err
	}
	var out []Symbol
	for _, r := range roots {
		out = append(out, t.symbolsOf(r)...)
	}
	return out, nil
}

// rootSymbols lists the leaves of a root that are of a type s7commplus browse() lists.
func rootSymbols(name string, area, typeID uint32, types []TypeObject) []Symbol {
	var out []Symbol
	for _, leaf := range Leaves(types, typeID) {
		if !IsBrowsedType(leaf.SoftDatatype) {
			continue
		}
		out = append(out, Symbol{Name: name + leaf.Name, Area: area, LIDs: leaf.LIDs, SoftDatatype: leaf.SoftDatatype, StringLength: leaf.StringLength, Declared: leaf.Declared})
	}
	return out
}

func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func splitTag(tag string) (block, name string) {
	block, name, _ = strings.Cut(tag, ".")
	return block, name
}

// ResolveTags returns the address of each tag name, Block.Member[index]..., in order. A
// block name that names no data block may name a process area, such as MArea.Start. An
// unknown block or name fails before anything is read.
//
// The data-block list and the type information are read once and kept; see
// Options.TagCheckInterval. An address is only good for the program it was resolved in:
// resolve again after a download.
func (c *Client) ResolveTags(tags []string) ([]Address, error) { return c.resolveTags(tags, false) }

func (c *Client) resolveTags(tags []string, write bool) ([]Address, error) {
	named := map[string]bool{}
	for _, tag := range tags {
		block, _ := splitTag(tag)
		named[block] = true
	}
	out := make([]Address, len(tags))
	match := func(r *tagRoot) bool { return named[r.name] }
	err := c.withTags(write, match, func(t *tagCatalog, roots []*tagRoot) error {
		byName := map[string]*tagRoot{}
		for _, r := range roots {
			if byName[r.name] == nil {
				byName[r.name] = r
			}
		}
		for i, tag := range tags {
			block, name := splitTag(tag)
			r := byName[block]
			if r == nil {
				return fmt.Errorf("no data block %s", block)
			}
			if !r.known {
				return r.err
			}
			lids, err := ResolveName(t.types, r.typeID, name)
			if err != nil {
				return err
			}
			out[i] = Address{Area: r.area, LIDs: lids}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ReadTag reads a tag by name, Block.Member[index]...: the block's type information
// gives the LID path, then a symbolic read. See Options.TagCheckInterval for how the name
// is resolved.
func (c *Client) ReadTag(tag string) (v Value, err error) {
	err = c.autoRetry(func() error {
		addresses, err := c.ResolveTags([]string{tag})
		if err != nil {
			return err
		}
		v, err = c.read(addresses[0])
		return err
	})
	return v, err
}

// ReadTags reads several tags by name in as few requests as the limits allow: per tag,
// its value or its PLC error.
func (c *Client) ReadTags(tags []string) (results []ItemResult, err error) {
	err = c.autoRetry(func() error {
		addresses, err := c.ResolveTags(tags)
		if err != nil {
			return err
		}
		results, err = c.readMulti(addresses)
		return err
	})
	return results, err
}

// WriteTags writes typed values to several tags by name (the PValue type given, as in
// s7commplus-lean writeTags). Refused items are reported as a *WriteError.
func (c *Client) WriteTags(tags []string, values []Value) error {
	if len(tags) != len(values) {
		return fmt.Errorf("%d tags and %d values", len(tags), len(values))
	}
	addresses, err := c.resolveTags(tags, true)
	if err != nil {
		return err
	}
	items := make([]WriteItem, len(tags))
	for i := range tags {
		items[i] = WriteItem{Address: addresses[i], Value: values[i]}
	}
	return c.WriteMulti(items)
}
