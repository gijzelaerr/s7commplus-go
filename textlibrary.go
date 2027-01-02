package s7commplus

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf8"
)

// The text lists, project languages, configured alarm texts and alarm classes a PLC holds,
// from EXPLORE replies. s7commplus text_library.py and alarm.py describe the layouts and say
// on which CPUs they were seen.

const (
	idNativeTheTextContainer = 114
	idTextContainerLanguages = 2717
	idTextLibraryOffsets     = 608
	idTextLibraryStrings     = 609
	idAlarmTextsBase         = 0x8A360000 // plus the LCID
	idTextListsBase          = 0x8A370000 // plus the LCID, or 0 for the texts of no language
	idLanguageTextsBase      = 0x8A380000 // plus the LCID
	idSystemDiagnostics      = 0x8A7E0000
	idTextListNames          = 3613
	idBlockAlarmDescription  = 7853

	textLibraryVersion     = 2
	textTableHeaderSize    = 16
	lastAdditionalTextKind = 10
)

// TextListEntry is the text a text list has for a value.
type TextListEntry struct {
	Value uint16
	Text  string
}

// TextList is a text list of the PLC in one language.
type TextList struct {
	// Number is the number alarm texts use as %t#<number>K.
	Number uint16
	// LanguageID is the Windows LCID of the texts, 0 for texts of no language.
	LanguageID uint32
	Texts      []TextListEntry
}

// TextListName is the number of a text list that has a known name.
type TextListName struct {
	Name   string
	Number uint16
}

// proDiagTextLists are the numbers TIA Portal gives the text lists of ProDiag supervisions.
// Source: dotnetprojects/S7CommPlusDriver, S7CommPlusTextLists.cs.
var proDiagTextLists = []TextListName{
	{"SYSTEM_Global_ProDiag_SupervisionCategories", 0x8200},
	{"SYSTEM_Global_ProDiag_SupervisionSubCategories1", 0x8201},
	{"SYSTEM_Global_ProDiag_SupervisionSubCategories2", 0x8202},
	{"SYSTEM_Global_ProDiag_SupervisionTypes", 0x8203},
}

// TextLists are the text lists of a PLC.
type TextLists struct {
	Languages []uint32 // the LCIDs of the project languages
	Lists     []TextList
	// Names are the numbers of the lists with a known name. The PLC names only its system
	// diagnostics lists; add the names of your own lists to have %t#<name> filled in.
	Names []TextListName
}

// Find returns the text of value in the list with a number. A text missing in the language
// is looked up in the list of no language.
func (t *TextLists) Find(number uint16, value uint64, languageID uint32) (string, bool) {
	return t.find(uint64(number), value, languageID)
}

// FindNamed is Find for a list with a name.
func (t *TextLists) FindNamed(name string, value uint64, languageID uint32) (string, bool) {
	for _, n := range t.Names {
		if n.Name == name {
			return t.find(uint64(n.Number), value, languageID)
		}
	}
	return "", false
}

func (t *TextLists) find(number, value uint64, languageID uint32) (string, bool) {
	for _, language := range []uint32{languageID, 0} {
		for _, l := range t.Lists {
			if uint64(l.Number) != number || l.LanguageID != language {
				continue
			}
			for _, e := range l.Texts {
				if uint64(e.Value) == value {
					return e.Text, true
				}
			}
			break
		}
	}
	return "", false
}

// textLibrary is the index tables and texts of a text library object.
type textLibrary struct {
	tables [][]byte
	texts  []byte
	// left is how many bytes of each table indexes may still use. Indexes that do not
	// overlap fit in their table, so a reply cannot ask for more work.
	left []int
}

func textLibraryOf(o *object, tables int) (*textLibrary, error) {
	lib := &textLibrary{}
	if v := o.attrs[idTextLibraryOffsets].value; v != nil && v.Kind == KindBlobArray {
		for _, e := range v.Elements {
			lib.tables = append(lib.tables, e.Raw)
			lib.left = append(lib.left, len(e.Raw))
		}
	}
	texts, ok := o.blob(idTextLibraryStrings)
	if len(lib.tables) != tables || !ok {
		return nil, protocolError("text library 0x%08X has no %d index tables and texts", o.relationID, tables)
	}
	lib.texts = texts
	sized := func(data []byte, size int) bool {
		return len(data) >= size+4 && binary.LittleEndian.Uint32(data) == textLibraryVersion &&
			uint64(binary.LittleEndian.Uint32(data[size:])) == uint64(len(data))
	}
	for _, table := range lib.tables {
		if !sized(table, 12) {
			return nil, protocolError("text library 0x%08X has an unknown index table", o.relationID)
		}
	}
	if !sized(texts, 4) {
		return nil, protocolError("text library 0x%08X has unknown texts", o.relationID)
	}
	return lib, nil
}

type textRecord struct{ key, offset uint32 }

// records are the records of the index at offset of a table, each a key of keySize bytes and
// an offset.
func (l *textLibrary) records(table int, offset uint32, keySize int) ([]textRecord, error) {
	data := l.tables[table]
	if uint64(offset)+4 > uint64(len(data)) {
		return nil, protocolError("text library table of %d bytes has no index at %d", len(data), offset)
	}
	count := uint64(binary.LittleEndian.Uint32(data[offset:]))
	rest := data[offset+4:]
	size := uint64(keySize + 4)
	if count*size > uint64(len(rest)) || 4+int(count*size) > l.left[table] {
		return nil, protocolError("text library index of %d records does not fit in its table of %d bytes", count, len(data))
	}
	l.left[table] -= 4 + int(count*size)
	out := make([]textRecord, count)
	for i := range out {
		record := rest[uint64(i)*size:]
		for b := keySize - 1; b >= 0; b-- {
			out[i].key = out[i].key<<8 | uint32(record[b])
		}
		out[i].offset = binary.LittleEndian.Uint32(record[keySize:])
	}
	return out, nil
}

func (l *textLibrary) text(offset uint32) (string, error) {
	start := uint64(offset) + 2
	if start <= uint64(len(l.texts)) {
		if end := start + uint64(binary.LittleEndian.Uint16(l.texts[offset:])); end <= uint64(len(l.texts)) {
			return pythonUTF8(l.texts[start:end]), nil
		}
	}
	return "", protocolError("the text at %d does not fit in the text library of %d bytes", offset, len(l.texts))
}

func parseTextLists(items []Item, languageID uint32) ([]TextList, error) {
	o, err := exploredObject(items, idTextListsBase+languageID)
	if err != nil {
		return nil, err
	}
	lib, err := textLibraryOf(o, 2)
	if err != nil {
		return nil, err
	}
	numbers, err := lib.records(0, textTableHeaderSize, 2)
	if err != nil {
		return nil, err
	}
	out := make([]TextList, len(numbers))
	for i, n := range numbers {
		out[i] = TextList{Number: uint16(n.key), LanguageID: languageID}
		values, err := lib.records(1, n.offset, 2)
		if err != nil {
			return nil, err
		}
		index := map[uint32]int{}
		for _, v := range values {
			text, err := lib.text(v.offset)
			if err != nil {
				return nil, err
			}
			if at, seen := index[v.key]; seen {
				out[i].Texts[at].Text = text
				continue
			}
			index[v.key] = len(out[i].Texts)
			out[i].Texts = append(out[i].Texts, TextListEntry{uint16(v.key), text})
		}
	}
	return out, nil
}

func parseAlarmTexts(items []Item, languageID uint32) ([]ConfiguredAlarm, error) {
	o, err := exploredObject(items, idAlarmTextsBase+languageID)
	if err != nil {
		return nil, err
	}
	lib, err := textLibraryOf(o, 3)
	if err != nil {
		return nil, err
	}
	blocks, err := lib.records(0, textTableHeaderSize, 4)
	if err != nil {
		return nil, err
	}
	var out []ConfiguredAlarm
	index := map[uint64]int{}
	for _, block := range blocks {
		alarms, err := lib.records(1, block.offset, 2)
		if err != nil {
			return nil, err
		}
		for _, alarm := range alarms {
			kinds, err := lib.records(2, alarm.offset, 1)
			if err != nil {
				return nil, err
			}
			a := ConfiguredAlarm{uint64(block.key)<<32 | uint64(alarm.key)<<16, AlarmTexts{LanguageID: languageID}}
			for _, kind := range kinds {
				if kind.key > lastAdditionalTextKind {
					continue // 255 is no text but a number of unknown meaning
				}
				text, err := lib.text(kind.offset)
				if err != nil {
					return nil, err
				}
				switch kind.key {
				case 0:
					a.Texts.InfoText = text
				case 1:
					a.Texts.AlarmText = text
				default:
					a.Texts.AdditionalTexts[kind.key-2] = text
				}
			}
			if at, seen := index[a.CPUAlarmID]; seen {
				out[at] = a
				continue
			}
			index[a.CPUAlarmID] = len(out)
			out = append(out, a)
		}
	}
	return out, nil
}

func parseLanguages(items []Item) ([]uint32, error) {
	container, err := exploredObject(items, idNativeTheTextContainer)
	if err != nil {
		return nil, err
	}
	var out []uint32
	add := func(language uint32) {
		if language != 0 && !containsUint32(out, language) {
			out = append(out, language)
		}
	}
	if v := container.attrs[idTextContainerLanguages].value; v != nil {
		elements := []Value{*v}
		if v.Kind == KindArray {
			elements = nil
			for size, raw := arrayElementSize(v.Datatype), v.Raw; len(raw) > 0; raw = raw[size:] {
				elements = append(elements, Value{Kind: KindScalar, Datatype: v.Datatype, Raw: raw[:size]})
			}
		}
		for _, e := range elements {
			if n, ok := PythonInt(e); ok && n.IsUint64() && n.Uint64() <= 0xffffffff {
				add(uint32(n.Uint64()))
			}
		}
	}
	for _, child := range container.children {
		if child.relationID&0xffff0000 == idLanguageTextsBase {
			add(child.relationID & 0xffff)
		}
	}
	return out, nil
}

func setTextListName(names []TextListName, name string, number uint16) []TextListName {
	for i := range names {
		if names[i].Name == name {
			names[i].Number = number
			return names
		}
	}
	return append(names, TextListName{name, number})
}

func parseTextListNames(items []Item) ([]TextListName, error) {
	o, err := exploredObject(items, idSystemDiagnostics)
	if err != nil {
		return nil, err
	}
	data, ok := o.blob(idTextListNames)
	if !ok {
		return nil, nil
	}
	if len(data) < 4 || uint64(binary.BigEndian.Uint32(data))*4 > uint64(len(data)-4) {
		if len(data) == 0 {
			return nil, nil
		}
		return nil, protocolError("the text list names do not fit in %d bytes", len(data))
	}
	entries := data[4 : 4+4*binary.BigEndian.Uint32(data)]
	names := data[4+len(entries):]
	var out []TextListName
	for ; len(entries) > 0; entries = entries[4:] {
		number, offset := binary.BigEndian.Uint16(entries), int(binary.BigEndian.Uint16(entries[2:]))
		end := -1
		if offset <= len(names) {
			end = bytes.IndexByte(names[offset:], 0)
		}
		if end < 0 {
			return nil, protocolError("the name of text list %d has no end", number)
		}
		out = setTextListName(out, pythonUTF8(names[offset:offset+end]), number)
	}
	return out, nil
}

// LocalizedText is a text in one language, by its Windows LCID.
type LocalizedText struct {
	LanguageID uint32
	Text       string
}

// AlarmClass is an alarm class of the TIA project.
type AlarmClass struct {
	ID   int64 // the id alarms use for it (AlarmHMIInfo.AlarmClass)
	Name string
	// Priority and Acknowledge, whether its alarms must be acknowledged, are nil when the PLC
	// does not say.
	Priority     *int64
	Acknowledge  *bool
	DisplayNames []LocalizedText
	ShortNames   []LocalizedText
}

// standardAlarmClasses are the classes every TIA project has. A PLC lists only the classes
// its blocks use.
func standardAlarmClasses() []AlarmClass {
	yes, no, priority := true, false, int64(0)
	return []AlarmClass{
		{ID: 33, Name: "Acknowledgement", Priority: &priority, Acknowledge: &yes},
		{ID: 34, Name: "No Acknowledgement", Priority: &priority, Acknowledge: &no},
	}
}

func setLocalizedText(texts []LocalizedText, languageID uint32, text string) []LocalizedText {
	for i := range texts {
		if texts[i].LanguageID == languageID {
			texts[i].Text = text
			return texts
		}
	}
	return append(texts, LocalizedText{languageID, text})
}

// parseAlarmClasses reads the classes of the blocks' attribute 7853, a sparse array of XML
// documents of which one is an AlarmClassList, by id.
func parseAlarmClasses(items []Item) ([]AlarmClass, error) {
	program, err := exploredObject(items, IDNativeThePLCProgram)
	if err != nil {
		return nil, err
	}
	classes := standardAlarmClasses()
	for _, o := range program.walk() {
		for _, document := range sparseBlobs(o.attrs[idBlockAlarmDescription].value) {
			if !bytes.Contains(document.Value.Raw, []byte("<AlarmClassList")) {
				continue
			}
			var root *xmlNode
			if err = errXML; utf8.Valid(document.Value.Raw) {
				root, err = parseXML(string(document.Value.Raw))
			}
			if err != nil {
				return nil, protocolError("the alarm classes of block 0x%08X are not XML", o.relationID)
			}
			for _, element := range root.findAll("AlarmClass") {
				class, err := alarmClassOf(element)
				if err != nil {
					return nil, protocolError("the alarm classes of block 0x%08X: %v", o.relationID, err)
				}
				classes = addAlarmClass(classes, class)
			}
		}
	}
	return classes, nil
}

// addAlarmClass keeps the classes sorted by id. Of a class listed twice the last one counts,
// with the names of both.
func addAlarmClass(classes []AlarmClass, class AlarmClass) []AlarmClass {
	at := 0
	for at < len(classes) && classes[at].ID < class.ID {
		at++
	}
	if at < len(classes) && classes[at].ID == class.ID {
		display, short := classes[at].DisplayNames, classes[at].ShortNames
		for _, t := range class.DisplayNames {
			display = setLocalizedText(display, t.LanguageID, t.Text)
		}
		for _, t := range class.ShortNames {
			short = setLocalizedText(short, t.LanguageID, t.Text)
		}
		class.DisplayNames, class.ShortNames = display, short
		classes[at] = class
		return classes
	}
	classes = append(classes, AlarmClass{})
	copy(classes[at+1:], classes[at:])
	classes[at] = class
	return classes
}

func alarmClassOf(element *xmlNode) (AlarmClass, error) {
	c := AlarmClass{Name: element.getDefault("Name", "")}
	var err error
	if c.ID, err = pyInt(element.getDefault("Id", ""), 10); err != nil {
		return c, err
	}
	if priority, ok := element.get("Prio"); ok {
		n, err := pyInt(priority, 10)
		if err != nil {
			return c, err
		}
		c.Priority = &n
	}
	if acknowledge, ok := element.get("Ack"); ok {
		yes := strings.EqualFold(acknowledge, "true") || acknowledge == "1"
		c.Acknowledge = &yes
	}
	for _, names := range []struct {
		tag string
		to  *[]LocalizedText
	}{{"DisplayName", &c.DisplayNames}, {"ShortName", &c.ShortNames}} {
		for _, text := range element.findAll(names.tag) {
			languageID, err := pyInt(text.getDefault("LCID", "0"), 10)
			if err != nil {
				return c, err
			}
			if languageID < 0 || languageID > 0xffffffff {
				return c, fmt.Errorf("%d is not an LCID", languageID)
			}
			*names.to = setLocalizedText(*names.to, uint32(languageID), text.text)
		}
	}
	return c, nil
}

// Languages returns the Windows LCIDs of the project languages.
func (c *Client) Languages() ([]uint32, error) {
	items, err := c.Explore(idNativeTheTextContainer, []uint32{idTextContainerLanguages})
	if err != nil {
		return nil, err
	}
	return parseLanguages(items)
}

// TextLists reads the text lists of the program and of the system diagnostics in the given
// languages (none: every project language), and those of no language.
func (c *Client) TextLists(languages ...uint32) (*TextLists, error) {
	asked := len(languages) > 0
	if !asked {
		var err error
		if languages, err = c.Languages(); err != nil {
			return nil, err
		}
	}
	lists := &TextLists{Languages: languages, Names: append([]TextListName(nil), proDiagTextLists...)}
	done := map[uint32]bool{}
	for _, language := range append([]uint32{0}, languages...) {
		if done[language] {
			continue
		}
		done[language] = true
		items, found, err := c.exploreIfFound(idTextListsBase+language, nil, !asked || language == 0)
		if err != nil {
			return nil, err
		}
		if found {
			read, err := parseTextLists(items, language)
			if err != nil {
				return nil, err
			}
			lists.Lists = append(lists.Lists, read...)
		}
	}
	items, found, err := c.exploreIfFound(idSystemDiagnostics, []uint32{idTextListNames}, true)
	if err != nil || !found {
		return lists, err
	}
	names, err := parseTextListNames(items)
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		lists.Names = setTextListName(lists.Names, n.Name, n.Number)
	}
	return lists, nil
}

// ConfiguredAlarm is an alarm the PLC can raise, with its texts in one language.
type ConfiguredAlarm struct {
	CPUAlarmID uint64 // as Alarm.CPUAlarmID
	Texts      AlarmTexts
}

// AlarmTexts reads the texts of every alarm the PLC can raise, whether it is active or not,
// in the given languages (none: every project language), one language after the other. Their
// tokens are not filled in.
func (c *Client) AlarmTexts(languages ...uint32) ([]ConfiguredAlarm, error) {
	asked := len(languages) > 0
	if !asked {
		var err error
		if languages, err = c.Languages(); err != nil {
			return nil, err
		}
	}
	var out []ConfiguredAlarm
	for _, language := range languages {
		items, found, err := c.exploreIfFound(idAlarmTextsBase+language, nil, !asked)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		alarms, err := parseAlarmTexts(items, language)
		if err != nil {
			return nil, err
		}
		out = append(out, alarms...)
	}
	return out, nil
}

// AlarmClasses reads the alarm classes of the project: the two that every project has and
// those the blocks of the PLC use.
func (c *Client) AlarmClasses() ([]AlarmClass, error) {
	items, err := c.Explore(IDNativeThePLCProgram, []uint32{idBlockAlarmDescription})
	if err != nil {
		return nil, err
	}
	return parseAlarmClasses(items)
}
