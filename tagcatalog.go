package s7commplus

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultTagCheckInterval is the default of Options.TagCheckInterval.
const DefaultTagCheckInterval = 10 * time.Second

// idTypeModificationTime is VARIABLE_TYPE_STRUCT_MODIFICATION_TIME (s7commplus protocol.py),
// which changes when a type object does.
const idTypeModificationTime = 529

// tagSource reads what tag names are resolved from.
type tagSource interface {
	dataBlocks() ([]DataBlock, error)
	// typeObjects returns the type objects and, by relation id, the modification time of
	// each that reports one.
	typeObjects() ([]TypeObject, map[uint32]string, error)
	// typeIDs reads the type-info id of each access area, or its error.
	typeIDs(areas []uint32) ([]typeIDResult, error)
	// typeTime reads one type object's modification time; "" when the PLC does not give it.
	typeTime(typeID uint32) (string, error)
}

type typeIDResult struct {
	id  uint32
	err error
}

// tagRoot is a data block or process area in the catalog.
type tagRoot struct {
	name string
	area uint32
	// typeID is read when the root is first used; process areas have a fixed one.
	typeID  uint32
	known   bool
	err     error // why typeID is not known
	process bool
	checked time.Time
	symbols []Symbol
	listed  bool
}

// tagCatalog keeps what tag names resolve to, so that a name does not cost an EXPLORE of
// the PLC's type information each time. A name's address says nothing about the program it
// was read from, and the PLC does not check it: after a download it may be another
// variable's. So the blocks a call names are compared with the PLC again: before every
// write, and before a read when the last comparison is older than the interval.
//
// What is compared is the data-block list, each named block's type-info id and the
// modification time of its type object; when the PLC does not give that time, all type
// information is read again. As in s7commplus, a change that shows in none of
// them (such as one in a nested type alone) goes unseen until RefreshTagCatalog.
type tagCatalog struct {
	mu         sync.Mutex
	loaded     bool
	generation uint64
	listed     time.Time
	blocks     []DataBlock
	roots      []*tagRoot
	types      []TypeObject
	times      map[uint32]string
	// silent are the types whose time the PLC gives in the whole type information but not
	// when asked for it alone. A comparison that needs one reads everything again.
	silent map[uint32]bool
}

func (t *tagCatalog) load(src tagSource) error {
	t.loaded = false
	blocks, err := src.dataBlocks()
	if err != nil {
		return err
	}
	now := time.Now()
	types, times, err := src.typeObjects()
	if err != nil {
		return err
	}
	t.blocks, t.types, t.times, t.listed = blocks, types, times, now
	t.roots = nil
	for _, b := range blocks {
		if b.Number == 0 || b.RelationID == 0 {
			continue
		}
		t.roots = append(t.roots, &tagRoot{name: b.Name, area: b.RelationID, checked: now})
	}
	for _, a := range ProcessAreas {
		t.roots = append(t.roots, &tagRoot{name: a.Name, area: a.Area, typeID: a.TypeInfo, known: true, process: true, checked: now})
	}
	t.loaded = true
	return nil
}

// use returns the roots that match says a call needs, loading the catalog or comparing
// them with the PLC first when the last comparison is older than maxAge (negative: never).
// fresh says that everything returned was read or compared in this call.
func (t *tagCatalog) use(src tagSource, generation uint64, maxAge time.Duration, match func(*tagRoot) bool) (roots []*tagRoot, fresh bool, err error) {
	if !t.loaded {
		t.generation = generation
		if err := t.load(src); err != nil {
			return nil, false, err
		}
		fresh = true
	} else if maxAge >= 0 {
		if t.generation != generation {
			// The PLC may have been given another program while it was gone.
			maxAge = 0
		}
		changed, err := t.changed(src, maxAge, match)
		if err != nil {
			return nil, false, err
		}
		if changed {
			if err := t.load(src); err != nil {
				return nil, false, err
			}
		}
		fresh = changed || maxAge == 0
		if t.generation != generation {
			for _, r := range t.roots {
				if !match(r) {
					r.checked = time.Time{}
				}
			}
			t.generation = generation
		}
	}
	for _, r := range t.roots {
		if match(r) {
			roots = append(roots, r)
		}
	}
	return roots, fresh, t.readTypeIDs(src, roots)
}

// changed compares the block list and the matching roots with the PLC.
func (t *tagCatalog) changed(src tagSource, maxAge time.Duration, match func(*tagRoot) bool) (bool, error) {
	due := func(last time.Time) bool { return time.Since(last) >= maxAge }
	if due(t.listed) {
		blocks, err := src.dataBlocks()
		if err != nil {
			return false, err
		}
		if !slices.Equal(blocks, t.blocks) {
			return true, nil
		}
		t.listed = time.Now()
	}
	var roots []*tagRoot
	var areas []uint32
	for _, r := range t.roots {
		if match(r) && due(r.checked) {
			roots = append(roots, r)
			if r.known && !r.process {
				areas = append(areas, r.area)
			}
		}
	}
	if len(areas) > 0 {
		ids, err := src.typeIDs(areas)
		if err != nil {
			return false, err
		}
		at := 0
		for _, r := range roots {
			if !r.known || r.process {
				continue
			}
			if ids[at].err != nil || ids[at].id != r.typeID {
				return true, nil
			}
			at++
		}
	}
	if err := t.readTypeIDs(src, roots); err != nil {
		return false, err
	}
	for _, r := range roots {
		if r.known {
			seen := t.times[r.typeID]
			if seen == "" || t.silent[r.typeID] {
				return true, nil
			}
			current, err := src.typeTime(r.typeID)
			if err != nil {
				return false, err
			}
			if current != seen {
				if current == "" {
					if t.silent == nil {
						t.silent = map[uint32]bool{}
					}
					t.silent[r.typeID] = true
				}
				return true, nil
			}
		}
		r.checked = time.Now()
	}
	return false, nil
}

// readTypeIDs reads the type-info ids not known yet. One the PLC refuses stays unknown.
func (t *tagCatalog) readTypeIDs(src tagSource, roots []*tagRoot) error {
	var unknown []*tagRoot
	var areas []uint32
	for _, r := range roots {
		if !r.known {
			unknown = append(unknown, r)
			areas = append(areas, r.area)
		}
	}
	if len(areas) == 0 {
		return nil
	}
	ids, err := src.typeIDs(areas)
	if err != nil {
		return err
	}
	for i, r := range unknown {
		r.typeID, r.known, r.err = ids[i].id, ids[i].err == nil, ids[i].err
	}
	return nil
}

// symbolsOf lists a root's tags; they are kept.
func (t *tagCatalog) symbolsOf(r *tagRoot) []Symbol {
	if !r.listed && r.known && r.typeID != 0 {
		r.symbols, r.listed = rootSymbols(r.name, r.area, r.typeID, t.types), true
	}
	return r.symbols
}

// tagAge is the oldest comparison with the PLC a call may rely on.
func (c *Client) tagAge(write bool) time.Duration {
	if write && c.opts.TagCheckInterval > 0 {
		return 0
	}
	return c.opts.TagCheckInterval
}

// withTags runs find on the catalog's roots that match, and once more on roots just
// compared with the PLC when it fails on older ones.
func (c *Client) withTags(write bool, match func(*tagRoot) bool, find func(t *tagCatalog, roots []*tagRoot) error) error {
	t, src := &c.tags, clientTags{c}
	t.mu.Lock()
	defer t.mu.Unlock()
	age := c.tagAge(write)
	roots, fresh, err := t.use(src, c.ConnectionGeneration(), age, match)
	if err != nil {
		return err
	}
	err = find(t, roots)
	if err == nil || fresh || age < 0 {
		return err
	}
	if roots, _, err = t.use(src, c.ConnectionGeneration(), 0, match); err != nil {
		return err
	}
	return find(t, roots)
}

// RefreshTagCatalog reads the data-block list and the type information again. The client
// keeps them to resolve tag names and compares them with the PLC by itself (see
// Options.TagCheckInterval); call this after a download that it may not notice.
func (c *Client) RefreshTagCatalog() error {
	return c.autoRetry(func() error {
		c.tags.mu.Lock()
		defer c.tags.mu.Unlock()
		c.tags.silent = nil
		c.tags.generation = c.ConnectionGeneration()
		return c.tags.load(clientTags{c})
	})
}

// clientTags reads the catalog's contents from the PLC.
type clientTags struct{ c *Client }

func (s clientTags) dataBlocks() ([]DataBlock, error) { return s.c.ListDataBlocks() }

func (s clientTags) typeObjects() ([]TypeObject, map[uint32]string, error) {
	items, err := s.c.Explore(IDObjectOMSTypeInfoContainer, nil)
	if err != nil {
		return nil, nil, err
	}
	return collectTypeObjects(items), typeTimes(items), nil
}

func (s clientTags) typeIDs(areas []uint32) ([]typeIDResult, error) {
	addresses := make([]Address, len(areas))
	for i, area := range areas {
		addresses[i] = Address{Area: area, LIDs: []uint32{1}}
	}
	results, err := s.c.readMulti(addresses)
	if err != nil {
		return nil, err
	}
	out := make([]typeIDResult, len(areas))
	for i, r := range results {
		var refused *ReturnValueError
		if len(areas) > 1 && errors.As(r.Err, &refused) {
			// The request was refused as a whole: find out which block it was.
			r.Value, r.Err = s.c.read(addresses[i])
			if r.Err != nil && s.c.isClosed() {
				return nil, r.Err
			}
		}
		if r.Err != nil {
			out[i].err = r.Err
			continue
		}
		out[i].id, out[i].err = typeIDOf(areas[i], r.Value)
	}
	return out, nil
}

func (s clientTags) typeTime(typeID uint32) (string, error) {
	items, err := s.c.Explore(typeID, []uint32{idTypeModificationTime})
	if err != nil {
		if (errors.Is(err, ErrPLC) || errors.Is(err, ErrProtocol)) && !s.c.isClosed() {
			return "", nil // refused, or answered with something else
		}
		return "", err
	}
	return typeTimes(items)[typeID], nil
}

// typeTimes returns the modification time of each object that has one, by relation id: its
// datatype and bytes, which are only compared.
func typeTimes(items []Item) map[uint32]string {
	times := map[uint32]string{}
	var stack []uint32
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			stack = append(stack, it.RelationID)
		case ItemObjectEnd:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ItemAttribute:
			if it.ID == idTypeModificationTime && len(stack) > 0 {
				times[stack[len(stack)-1]] = fmt.Sprintf("%d:%x", it.Value.Datatype, it.Value.Bytes())
			}
		}
	}
	return times
}

// inRoot reports whether a tag, struct or array name lies in the root called root.
func inRoot(name, root string) bool {
	rest, ok := strings.CutPrefix(name, root)
	return ok && (rest == "" || rest[0] == '.' || rest[0] == '[')
}
