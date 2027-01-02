package s7commplus

import (
	"encoding/binary"
	"hash/adler32"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The blocks of a PLC program in the folders of the TIA project, from an EXPLORE reply. The
// object 0x8A11FFFF holds a zlib stream with an XML document, without zlib's last block and
// checksum; s7commplus program_structure.py describes it and says on which CPUs it was seen.

const (
	idESInfo                    = 0x8A11FFFF
	idConstantsGlobalSymbolics  = 4275
	maxProgramStructureDocument = 64 << 20
)

var escapedXMLName = regexp.MustCompile(`_x([0-9A-Fa-f]{4})_`)

// StructureBlock is a block or PLC data type of the program.
type StructureBlock struct {
	RelationID uint32
	Name       string
	Number     int64
	BlockType  string // "OB", "FB", "FC", "DB" or "UDT", as the PLC sends it
	Subtype    string // a finer type, e.g. "OB.ProgramCycle" or "DB.Safety"
	Language   string // its programming language, e.g. "SCL" or "DB"; "" for a data type
	// Modified is when it was last changed, in UTC, as the PLC writes it (ISO 8601 with seven
	// decimals).
	Modified string
	// Folder are the names of the folders it is in, the outermost first; empty outside any.
	Folder []string
}

// StructureTagTable is a tag table of the program.
type StructureTagTable struct {
	Name     string
	Modified string // as StructureBlock.Modified
	Folder   []string
}

// ProgramStructure is the blocks, data types and tag tables of a PLC program with their
// folders.
type ProgramStructure struct {
	Blocks []StructureBlock // in the order the PLC lists them
	// TagTables are the tag tables. An S7-1200 lists none.
	TagTables []StructureTagTable
	// XML is the document they were read from, which also has fingerprints of each block.
	XML string
}

// Folders are the folders that hold something, each as the names of its path, sorted.
func (p ProgramStructure) Folders() [][]string {
	var out [][]string
	add := func(folder []string) {
		at := sort.Search(len(out), func(i int) bool { return compareFolders(out[i], folder) >= 0 })
		if len(folder) == 0 || at < len(out) && compareFolders(out[at], folder) == 0 {
			return
		}
		out = append(out, nil)
		copy(out[at+1:], out[at:])
		out[at] = folder
	}
	for _, b := range p.Blocks {
		add(b.Folder)
	}
	for _, t := range p.TagTables {
		add(t.Folder)
	}
	return out
}

// InFolder are the blocks directly in a folder, given by the names of its path; without
// names those in no folder.
func (p ProgramStructure) InFolder(folder ...string) []StructureBlock {
	var out []StructureBlock
	for _, b := range p.Blocks {
		if compareFolders(b.Folder, folder) == 0 {
			out = append(out, b)
		}
	}
	return out
}

func compareFolders(a, b []string) int {
	for i := range a {
		if i == len(b) {
			return 1
		}
		if c := strings.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	if len(a) < len(b) {
		return -1
	}
	return 0
}

// inflateOpenEnded decompresses a zlib stream without a preset dictionary that may end
// before its last block, as a PLC sends the program structure.
func inflateOpenEnded(data []byte) ([]byte, error) {
	if len(data) < 2 {
		return nil, nil
	}
	if data[0]&0x0f != 8 || data[0]>>4 > 7 || binary.BigEndian.Uint16(data)%31 != 0 || data[1]&0x20 != 0 {
		return nil, protocolError("the program structure is no zlib stream")
	}
	out, used, truncated, err := inflateLimited(data[2:], nil, maxProgramStructureDocument)
	if err != nil {
		return nil, protocolError("the program structure cannot be unpacked: %v", err)
	}
	if trailer := data[2+used:]; !truncated && len(trailer) >= 4 && binary.BigEndian.Uint32(trailer) != adler32.Checksum(out) {
		return nil, protocolError("the program structure has a wrong checksum")
	}
	return out, nil
}

func parseProgramStructure(items []Item) (p ProgramStructure, err error) {
	o, err := exploredObject(items, idESInfo)
	if err != nil {
		return p, err
	}
	blob, ok := o.blob(idConstantsGlobalSymbolics)
	if !ok {
		return p, protocolError("the reply does not carry the program structure")
	}
	document, err := inflateOpenEnded(blob)
	if err != nil {
		return p, err
	}
	p.XML = pythonUTF8(document)
	root, err := parseXML(p.XML)
	if err != nil {
		return p, protocolError("the program structure is not XML")
	}
	entities := root.findAll("Entity")
	folders := map[string][]string{}
	var target *xmlNode
	for _, e := range entities {
		if id, _ := e.get("Id"); id == "Target" {
			target = e
			structureFolders(target, folders)
			break
		}
	}
	for _, e := range entities {
		header := e.find("Header")
		if id, _ := e.get("Id"); id != "Block" || header == nil {
			continue
		}
		text := e.getDefault("Rid", "")
		rid, err := pyInt(text, 10)
		if err != nil || rid < 0 || rid > 0xffffffff {
			return p, protocolError("the program structure has a block with the RID %q", text)
		}
		number, err := pyInt(header.getDefault("Number", ""), 10)
		if err != nil {
			return p, protocolError("block 0x%08X of the program structure has no number", rid)
		}
		p.Blocks = append(p.Blocks, StructureBlock{uint32(rid), header.getDefault("Name", ""), number, header.getDefault("Type", ""),
			header.getDefault("SubType", ""), header.getDefault("ProgrammingLanguage", ""), header.getDefault("LastModified", ""), folders[text]})
	}
	if target != nil {
		for _, t := range target.iter("TagTable", nil) {
			name := t.getDefault("Name", "")
			p.TagTables = append(p.TagTables, StructureTagTable{name, t.getDefault("LoadRelevantModifiedTime", ""), folders[name]})
		}
	}
	return p, nil
}

// structureFolders finds the folder of each online id. One listed twice is in the last, in
// the order s7commplus reads them: of the folders side by side the last one first.
func structureFolders(target *xmlNode, folders map[string][]string) {
	type pendingGroup struct {
		group  *xmlNode
		parent []string
	}
	for _, unit := range target.findAll("GroupStructureV2/Unit") {
		var top []string
		if name := unit.getDefault("Name", ""); name != "" {
			top = []string{name}
		}
		var pending []pendingGroup
		for _, section := range unit.children {
			for _, g := range section.findAll("Group") {
				pending = append(pending, pendingGroup{g, top})
			}
		}
		for len(pending) > 0 {
			next := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			path := append(append([]string(nil), next.parent...), next.group.getDefault("Name", ""))
			for _, id := range next.group.findAll("OnlineId") {
				folders[unescapeXMLName(id.text)] = path
			}
			for _, g := range next.group.findAll("Group") {
				pending = append(pending, pendingGroup{g, path})
			}
		}
	}
}

// unescapeXMLName undoes the _xHHHH_ escapes of an XML name.
func unescapeXMLName(text string) string {
	return escapedXMLName.ReplaceAllStringFunc(text, func(m string) string {
		n, _ := strconv.ParseUint(m[2:6], 16, 16)
		return string(rune(n))
	})
}

// ProgramStructure reads the blocks, data types and tag tables of the program with the
// folders they are in in TIA Portal (experimental, as in s7commplus).
func (c *Client) ProgramStructure() (ProgramStructure, error) {
	items, err := c.Explore(idESInfo, []uint32{idConstantsGlobalSymbolics})
	if err != nil {
		return ProgramStructure{}, err
	}
	return parseProgramStructure(items)
}
