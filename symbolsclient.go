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
}

// Address is the symbol's address for ReadMulti and WriteMulti.
func (s Symbol) Address() Address { return Address{Area: s.Area, LIDs: s.LIDs} }

// Symbols lists every leaf of every data block. A block whose LID 1 the PLC does not
// give is left out, as s7commplus does.
func (c *Client) Symbols() (symbols []Symbol, err error) {
	err = c.autoRetry(func() error { symbols, err = c.symbols(); return err })
	return symbols, err
}

func (c *Client) symbols() ([]Symbol, error) {
	blocks, err := c.ListDataBlocks()
	if err != nil {
		return nil, err
	}
	type root struct {
		name         string
		area, typeID uint32
	}
	var roots []root
	for _, b := range blocks {
		if b.Number == 0 || b.RelationID == 0 {
			continue
		}
		id, err := c.TypeInfoID(b.RelationID)
		if err != nil {
			if c.isClosed() {
				return nil, err
			}
			continue
		}
		if id != 0 {
			roots = append(roots, root{b.Name, b.RelationID, id})
		}
	}
	types, err := c.TypeInformation()
	if err != nil {
		return nil, err
	}
	var out []Symbol
	for _, r := range roots {
		for _, leaf := range Leaves(types, r.typeID) {
			out = append(out, Symbol{Name: r.name + leaf.Name, Area: r.area, LIDs: leaf.LIDs, SoftDatatype: leaf.SoftDatatype, StringLength: leaf.StringLength})
		}
	}
	return out, nil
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

// ResolveTags returns the address of each tag name, Block.Member[index]..., in order.
// The data-block list and the type information are read once, and each block's
// type-info id once. An unknown block or name fails before anything is read.
func (c *Client) ResolveTags(tags []string) ([]Address, error) {
	blocks, err := c.ListDataBlocks()
	if err != nil {
		return nil, err
	}
	type root struct{ area, typeID uint32 }
	roots := map[string]root{}
	for _, tag := range tags {
		block, _ := splitTag(tag)
		if _, ok := roots[block]; ok {
			continue
		}
		var area uint32
		found := false
		for _, b := range blocks {
			if b.Name == block {
				area, found = b.RelationID, true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("no data block %s", block)
		}
		id, err := c.TypeInfoID(area)
		if err != nil {
			return nil, err
		}
		roots[block] = root{area, id}
	}
	types, err := c.TypeInformation()
	if err != nil {
		return nil, err
	}
	out := make([]Address, len(tags))
	for i, tag := range tags {
		block, name := splitTag(tag)
		r := roots[block]
		lids, err := ResolveName(types, r.typeID, name)
		if err != nil {
			return nil, err
		}
		out[i] = Address{Area: r.area, LIDs: lids}
	}
	return out, nil
}

// ReadTag reads a tag by name, Block.Member[index]...: the block's type information
// gives the LID path, then a symbolic read.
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
// lean-s7commplus writeTags). Refused items are reported as a *WriteError.
func (c *Client) WriteTags(tags []string, values []Value) error {
	if len(tags) != len(values) {
		return fmt.Errorf("%d tags and %d values", len(tags), len(values))
	}
	addresses, err := c.ResolveTags(tags)
	if err != nil {
		return err
	}
	items := make([]WriteItem, len(tags))
	for i := range tags {
		items[i] = WriteItem{Address: addresses[i], Value: values[i]}
	}
	return c.WriteMulti(items)
}
