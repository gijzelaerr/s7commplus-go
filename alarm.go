package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Alarm object attributes and the alarm subscription's ids (s7commplus protocol.Ids).
const (
	IDNativeAlarmSubsystem = 8

	idAlarmUpdateRelevantDAI = 2667
	IDAlarmComing            = 2673
	IDAlarmGoing             = 2677
	IDAlarmTexts             = 2715
	IDAlarmHMIInfo           = 7813

	idSubscriptionTriggerMode = 1005
	idSubscriptionDelayTime   = 1050
	idAlarmRefClass           = 2662
	idAlarmRefDomain          = 2659
	idAlarmRefSubsystem       = 2660
	idAlarmRefDomainFilter    = 7731
	idAlarmRefSendTexts       = 8173
	idAlarmRefTextLanguages   = 8181

	// Members of an alarm's Coming or Going struct.
	idAlarmStateTimestamp        = 3475
	idAlarmStateAssociatedValues = 3476
	idAlarmStateAcknowledged     = 3646

	alarmSubscriptionRelation = 0x7FFFC001
	alarmReferenceRelation    = 0x51010001
)

// AlarmTexts are an alarm's texts in one language.
type AlarmTexts struct {
	LanguageID uint32
	InfoText   string
	AlarmText  string
	// AdditionalTexts are the additional texts 1 to 9.
	AdditionalTexts [9]string
}

// invariantLanguage is the language id of alarm texts that hold for every language.
const invariantLanguage = 127

// AlarmHMIInfo is what an alarm tells a display, decoded from Alarm.HMIInfo. The fields
// after Priority are nil when the PLC sends an older layout without them.
type AlarmHMIInfo struct {
	SyntaxID      uint16 // the layout: 256 up to the priority, 258 and more with every field
	Version       uint16
	ClientAlarmID uint32 // the number TIA Portal gives the alarm
	Priority      uint8
	// AlarmClass is the id of its class (see Client.AlarmClasses), e.g. 34 for "No
	// Acknowledgement".
	AlarmClass *uint16
	Producer   *uint8 // the kind of producer, e.g. 5 for a motion control alarm
	GroupID    *uint8 // its acknowledgement group
	Flags      *uint8 // of unknown meaning
}

// HMI decodes HMIInfo; ok is false when it is cut short or has an unknown layout.
func (a Alarm) HMI() (info AlarmHMIInfo, ok bool) { return parseHMIInfo(a.HMIInfo) }

func parseHMIInfo(data []byte) (info AlarmHMIInfo, ok bool) {
	if len(data) < 9 || binary.BigEndian.Uint16(data) < 256 {
		return info, false
	}
	info = AlarmHMIInfo{SyntaxID: binary.BigEndian.Uint16(data), Version: binary.BigEndian.Uint16(data[2:]),
		ClientAlarmID: binary.BigEndian.Uint32(data[4:]), Priority: data[8]}
	if info.SyntaxID < 258 {
		return info, true
	}
	if len(data) < 17 {
		return AlarmHMIInfo{}, false
	}
	class := binary.BigEndian.Uint16(data[12:])
	info.AlarmClass, info.Producer, info.GroupID, info.Flags = &class, &data[14], &data[15], &data[16]
	return info, true
}

// Alarm is the state of a PLC alarm, as s7commplus's Alarm reads it from an alarm
// object.
type Alarm struct {
	CPUAlarmID      uint64
	AllStatesInfo   int64
	Domain          int64
	MessageType     int64
	SequenceCounter int64
	Name            string
	// State is "coming", "going" or "unknown".
	State                string
	Timestamp            *uint64
	AcknowledgeTimestamp *uint64
	HMIInfo              []byte
	AssociatedValues     [][]byte
	// Texts by language id, with the associated values filled in.
	Texts map[uint32]AlarmTexts
}

// AlarmEvent is an alarm notification with its alarms decoded.
type AlarmEvent struct {
	SubscriptionID uint32
	CreditTick     byte
	SequenceNumber uint32
	ChangeCounter  byte
	Timestamp      *uint64
	Alarms         []Alarm
}

// alarmAttribute is a top-level attribute of an alarm object: a value, or a struct's
// direct members in order (a member that is itself a struct has a nil value).
type alarmAttribute struct {
	value   *Value
	members []alarmMember
}

type alarmMember struct {
	key   uint32
	value *Value
}

// member is the value of the last member with key, as s7commplus's dictionary keeps it;
// ok is false without one.
func (a alarmAttribute) member(key uint32) (*Value, bool) {
	for i := len(a.members) - 1; i >= 0; i-- {
		if a.members[i].key == key {
			return a.members[i].value, true
		}
	}
	return nil, false
}

// splitObjects splits decoded trees into their outermost objects.
func splitObjects(items []Item) [][]Item {
	var objects [][]Item
	var stack []int
	start := 0
	for i, it := range items {
		if len(stack) == 0 {
			start = i
		}
		next, ok := step(stack, it)
		if !ok {
			return objects
		}
		stack = next
		if len(stack) == 0 {
			objects = append(objects, items[start:i+1])
		}
	}
	return objects
}

// alarmAttributes are an object's top-level attributes, the last of two with the same
// id kept, as s7commplus's dictionary does.
func alarmAttributes(items []Item) map[uint32]alarmAttribute {
	out := map[uint32]alarmAttribute{}
	var stack []int
	var current uint32
	for _, it := range items {
		switch {
		case len(stack) == 1 && it.Kind == ItemAttribute:
			v := it.Value
			out[it.ID] = alarmAttribute{value: &v}
		case len(stack) == 1 && it.Kind == ItemAttributeStruct:
			current = it.ID
			out[it.ID] = alarmAttribute{}
		case len(stack) == 2 && stack[1] == frameStruct && it.Kind == ItemMember:
			v := it.Value
			a := out[current]
			a.members = append(a.members, alarmMember{it.ID, &v})
			out[current] = a
		case len(stack) == 2 && stack[1] == frameStruct && it.Kind == ItemMemberStruct:
			a := out[current]
			a.members = append(a.members, alarmMember{it.ID, nil}) // not a value s7commplus reads
			out[current] = a
		}
		next, ok := step(stack, it)
		if !ok {
			break
		}
		stack = next
	}
	return out
}

func alarmInt(attrs map[uint32]alarmAttribute, id uint32) (*big.Int, error) {
	a, ok := attrs[id]
	if !ok {
		return new(big.Int), nil
	}
	if a.value == nil {
		return nil, fmt.Errorf("alarm attribute %d is a struct", id)
	}
	n, ok := PythonInt(*a.value)
	if !ok {
		return nil, fmt.Errorf("alarm attribute %d is not an integer", id)
	}
	return n, nil
}

func smallInt(n *big.Int, id uint32) (int64, error) {
	if !n.IsInt64() {
		return 0, fmt.Errorf("alarm attribute %d is out of range", id)
	}
	return n.Int64(), nil
}

// pythonUTF8 decodes UTF-8 as Python's errors="replace" does: U+FFFD per invalid byte.
func pythonUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		sb.WriteRune(r)
		b = b[size:]
	}
	return sb.String()
}

// isBlob says whether a value is a BLOB scalar; s7commplus ignores anything else where
// it expects one.
func isBlob(v Value) bool { return v.Kind == KindScalar && v.Datatype == TypeBlob }

// alarmTextsRaw are the texts of one language as the alarm object carries them: text
// ids 1 (info text), 2 (alarm text) and 3 to 11, as UTF-8 bytes.
type alarmTextsRaw struct {
	language uint32
	texts    [11][]byte
}

// alarmRecord is an alarm object as s7commplus _alarm_from_object reads it, before its
// texts are decoded and filled in (s7commplus-lean AlarmRecord).
type alarmRecord struct {
	cpuAlarmID, allStatesInfo, domain, messageType, sequenceCounter *big.Int
	// name is nil when attribute 233 holds a value that is not a WString.
	name                            []byte
	state                           string
	timestamp, acknowledgeTimestamp *big.Int
	hmiInfo                         []byte
	associated                      []Value
	texts                           []alarmTextsRaw
}

// alarmRecordOf reads an alarm object; it fails when one of the five integer fields is
// not an integer.
func alarmRecordOf(items []Item) (alarmRecord, error) {
	attrs := alarmAttributes(items)
	var r alarmRecord
	for _, f := range []struct {
		id  uint32
		dst **big.Int
	}{
		{IDAlarmCPUAlarmID, &r.cpuAlarmID}, {IDAlarmAllStatesInfo, &r.allStatesInfo}, {IDAlarmDomain, &r.domain},
		{IDAlarmMessageType, &r.messageType}, {IDAlarmSequenceCounter, &r.sequenceCounter},
	} {
		n, err := alarmInt(attrs, f.id)
		if err != nil {
			return r, err
		}
		*f.dst = n
	}
	r.name = []byte{}
	if name, ok := attrs[IDObjectVariableTypeName]; ok {
		r.name = nil
		if name.value != nil {
			if text, ok := name.value.Text(); ok {
				r.name = []byte(text)
			}
		}
	}
	stateID, state := uint32(IDAlarmComing), "coming"
	if _, ok := attrs[IDAlarmComing]; !ok {
		stateID, state = IDAlarmGoing, "going"
	}
	r.state = "unknown"
	if s, ok := attrs[stateID]; ok && !(s.value != nil && s.value.Kind == KindScalar && s.value.Datatype == TypeNull) {
		r.state = state
		memberInt := func(key uint32) *big.Int {
			if v, ok := s.member(key); ok && v != nil {
				if n, ok := PythonInt(*v); ok {
					return n
				}
			}
			return nil
		}
		if s.value == nil {
			r.timestamp = memberInt(idAlarmStateTimestamp)
			r.acknowledgeTimestamp = memberInt(idAlarmStateAcknowledged)
			if v, ok := s.member(idAlarmStateAssociatedValues); ok && v != nil && v.Kind == KindBlobArray {
				for _, e := range v.Elements {
					if isBlob(e) {
						r.associated = append(r.associated, e)
					}
				}
			}
		}
	}
	r.hmiInfo = []byte{}
	if h, ok := attrs[IDAlarmHMIInfo]; ok && h.value != nil && isBlob(*h.value) {
		r.hmiInfo = h.value.Raw
	}
	r.texts = alarmTextsOf(attrs[IDAlarmTexts])
	return r, nil
}

// alarmTextsOf groups the BLOB entries of an alarm's texts attribute, a sparse array or a
// struct keyed by language << 16 | text id, by language in the order the languages first
// appear (s7commplus _alarm_texts).
func alarmTextsOf(a alarmAttribute) []alarmTextsRaw {
	type entry struct {
		key  uint32
		data []byte
		ok   bool
	}
	var entries []entry
	switch {
	case a.value != nil && a.value.Kind == KindSparse:
		for _, e := range a.value.Entries {
			entries = append(entries, entry{e.Key, e.Value.Raw, isBlob(e.Value)})
		}
	case a.value == nil:
		// A struct's dict has its struct id under key 0 first, which is no BLOB.
		entries = append(entries, entry{0, nil, false})
		for _, m := range a.members {
			ok := m.value != nil && isBlob(*m.value)
			var data []byte
			if ok {
				data = m.value.Raw
			}
			entries = append(entries, entry{m.key, data, ok})
		}
	}
	// A repeated key keeps its first position and takes its last value.
	var keys []uint32
	last := map[uint32]entry{}
	for _, e := range entries {
		if _, seen := last[e.key]; !seen {
			keys = append(keys, e.key)
		}
		last[e.key] = e
	}
	var out []alarmTextsRaw
	index := map[uint32]int{}
	for _, k := range keys {
		e := last[k]
		if !e.ok {
			continue
		}
		language, id := k>>16, k&0xffff
		i, seen := index[language]
		if !seen {
			i = len(out)
			index[language] = i
			out = append(out, alarmTextsRaw{language: language})
		}
		if 1 <= id && id <= 11 {
			out[i].texts[id-1] = e.data
		}
	}
	return out
}

// decodeAlarm reads an alarm object as s7commplus _alarm_from_object does. languages
// filters the texts (nil: all); lists, when not nil, fills in the texts of text lists.
func decodeAlarm(items []Item, languages []uint32, lists *TextLists) (Alarm, error) {
	r, err := alarmRecordOf(items)
	var a Alarm
	if err != nil {
		return a, err
	}
	if r.cpuAlarmID.Sign() < 0 || !r.cpuAlarmID.IsUint64() {
		return a, errors.New("alarm id is out of range")
	}
	a.CPUAlarmID = r.cpuAlarmID.Uint64()
	for _, f := range []struct {
		id  uint32
		n   *big.Int
		dst *int64
	}{
		{IDAlarmAllStatesInfo, r.allStatesInfo, &a.AllStatesInfo}, {IDAlarmDomain, r.domain, &a.Domain},
		{IDAlarmMessageType, r.messageType, &a.MessageType}, {IDAlarmSequenceCounter, r.sequenceCounter, &a.SequenceCounter},
	} {
		if *f.dst, err = smallInt(f.n, f.id); err != nil {
			return a, err
		}
	}
	a.Name = pythonUTF8(r.name)
	a.State = r.state
	stamp := func(n *big.Int) *uint64 {
		if n == nil || n.Sign() < 0 || !n.IsUint64() {
			return nil
		}
		u := n.Uint64()
		return &u
	}
	a.Timestamp, a.AcknowledgeTimestamp = stamp(r.timestamp), stamp(r.acknowledgeTimestamp)
	a.HMIInfo = r.hmiInfo
	a.AssociatedValues = make([][]byte, len(r.associated))
	for i, v := range r.associated {
		a.AssociatedValues[i] = v.Raw
	}
	a.Texts = map[uint32]AlarmTexts{}
	if lists != nil {
		r.texts = translateInvariant(r.texts, lists.Languages)
	}
	for _, t := range r.texts {
		if languages != nil && !containsUint32(languages, t.language) {
			continue
		}
		text := func(i int) string { return fillAlarmText(pythonUTF8(t.texts[i]), r.associated, lists, t.language) }
		at := AlarmTexts{LanguageID: t.language, InfoText: text(0), AlarmText: text(1)}
		for i := range at.AdditionalTexts {
			at.AdditionalTexts[i] = text(2 + i)
		}
		a.Texts[t.language] = at
	}
	return a, nil
}

// translateInvariant adds the texts for every language, which only text lists translate,
// once for each project language without texts of its own.
func translateInvariant(all []alarmTextsRaw, languages []uint32) []alarmTextsRaw {
	known := map[uint32]bool{}
	var invariant *alarmTextsRaw
	for i, t := range all {
		known[t.language] = true
		if t.language == invariantLanguage {
			invariant = &all[i]
		}
	}
	if invariant == nil {
		return all
	}
	out := append([]alarmTextsRaw(nil), all...)
	for _, language := range languages {
		if !known[language] {
			known[language] = true
			out = append(out, alarmTextsRaw{language: language, texts: invariant.texts})
		}
	}
	return out
}

func containsUint32(list []uint32, v uint32) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Softdatatype root ids of associated values (s7commplus alarm._SOFTDATATYPE_*).
const (
	sdBool    = 0x02000001
	sdByte    = 0x02000002
	sdChar    = 0x02000003
	sdWord    = 0x02000004
	sdInt     = 0x02000005
	sdDWord   = 0x02000006
	sdDInt    = 0x02000007
	sdReal    = 0x02000008
	sdString  = 0x02000013
	sdLReal   = 0x02000030
	sdUSInt   = 0x02000034
	sdUInt    = 0x02000035
	sdUDInt   = 0x02000036
	sdSInt    = 0x02000037
	sdWChar   = 0x0200003D
	sdWString = 0x0200003E
)

// associatedValue decodes an associated value by its softdatatype: an int64, float64,
// bool or string; nil when it cannot.
func associatedValue(v Value) any {
	root, b := v.BlobRoot, v.Raw
	need := func(n int) bool { return len(b) >= n }
	switch {
	case root == sdString || root>>16 == 0x020A:
		if !need(2) || len(b) < 2+int(b[1]) {
			if !need(2) {
				return nil
			}
			return latin1(b[2:])
		}
		return latin1(b[2 : 2+int(b[1])])
	case root == sdWString || root>>16 == 0x020B:
		if !need(4) {
			return nil
		}
		size := int(binary.BigEndian.Uint16(b[2:]))
		end := 4 + 2*size
		if end > len(b) {
			end = len(b)
		}
		return utf16BE(b[4:end])
	case root == sdBool:
		if !need(1) {
			return nil
		}
		return b[0] != 0
	case root == sdByte || root == sdUSInt:
		if !need(1) {
			return nil
		}
		return int64(b[0])
	case root == sdChar:
		return latin1(b[:min(1, len(b))])
	case root == sdSInt:
		if len(b) != 1 {
			return nil
		}
		return int64(int8(b[0]))
	case root == sdWord || root == sdUInt:
		if len(b) != 2 {
			return nil
		}
		return int64(binary.BigEndian.Uint16(b))
	case root == sdInt:
		if len(b) != 2 {
			return nil
		}
		return int64(int16(binary.BigEndian.Uint16(b)))
	case root == sdDWord || root == sdUDInt:
		if len(b) != 4 {
			return nil
		}
		return int64(binary.BigEndian.Uint32(b))
	case root == sdDInt:
		if len(b) != 4 {
			return nil
		}
		return int64(int32(binary.BigEndian.Uint32(b)))
	case root == sdReal:
		if len(b) != 4 {
			return nil
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b)))
	case root == sdLReal:
		if len(b) != 8 {
			return nil
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b))
	case root == sdWChar:
		return utf16BE(b[:min(2, len(b))])
	}
	return nil
}

func latin1(b []byte) string {
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

// utf16BE decodes UTF-16BE as Python's errors="replace" does, closely enough for
// alarm texts: an odd trailing byte or a lone surrogate becomes U+FFFD.
func utf16BE(b []byte) string {
	var sb strings.Builder
	for i := 0; i < len(b); i += 2 {
		if i+1 >= len(b) {
			sb.WriteRune(utf8.RuneError)
			break
		}
		u := rune(binary.BigEndian.Uint16(b[i:]))
		if u >= 0xD800 && u < 0xDC00 && i+3 < len(b) {
			lo := rune(binary.BigEndian.Uint16(b[i+2:]))
			if lo >= 0xDC00 && lo < 0xE000 {
				sb.WriteRune(0x10000 + (u-0xD800)<<10 + (lo - 0xDC00))
				i += 2
				continue
			}
		}
		if u >= 0xD800 && u < 0xE000 {
			u = utf8.RuneError
		}
		sb.WriteRune(u)
	}
	return sb.String()
}

// What a token in an alarm text may be (s7commplus alarm.py).
var (
	associatedValueToken = regexp.MustCompile(`@(\d{1,9})([BCDIORTWXY]?)(%[^@]+)@`)
	textListConversion   = regexp.MustCompile(`^%\d*t#((?s:.+))$`)
	textListNumber       = regexp.MustCompile(`^(\d{1,9})([BCDIWXYK]?)$`)
	hexOrBinary          = regexp.MustCompile(`^%(\d{0,3})([xXb])$`)
	anyConversion        = regexp.MustCompile(`%[-+ #0]*\d*(?:\.\d*)?[hlL]?([a-zA-Z])`)
	// hugeConversion has a width or precision of four digits or more: no alarm text has
	// one, and it would make a string of that size.
	hugeConversion = regexp.MustCompile(`%[^%a-zA-Z]*\d{4}`)
)

// How deep texts of text lists may use other text lists, and how many texts one alarm text
// may look up.
const (
	maxTextListDepth   = 8
	maxTextListLookups = 1000
)

// elementSize is the size of an element type a token can name, as in @5W%d@; 0 for none.
func elementSize(element string) int {
	switch element {
	case "B", "C", "Y":
		return 1
	case "W", "I":
		return 2
	case "D", "X", "R":
		return 4
	case "O":
		return 8
	}
	return 0
}

// alarmFiller fills the tokens of one alarm text. An alarm of a Program_Alarm has one typed
// value per number, as in @1%d@. A system diagnostics alarm has one block of bytes instead:
// untyped BLOBs, of which the second holds them, and @3W%d@ is its third word.
type alarmFiller struct {
	values   []Value
	packed   []byte
	isPacked bool
	lists    *TextLists
	language uint32
	lookups  int
}

// fillAlarmText replaces the tokens of a text by the associated values they name, and with
// lists those that name a text list by its text, which may hold tokens itself: @1%t#280K@
// uses list 280, @1W%t#7W@ the list whose number is in word 7 and @1%t#Name@ a named one. A
// token that cannot be filled in stays as it is (s7commplus _interpolate_associated_values).
func fillAlarmText(text string, values []Value, lists *TextLists, language uint32) string {
	f := &alarmFiller{values: values, lists: lists, language: language, isPacked: len(values) > 1}
	for _, v := range values {
		f.isPacked = f.isPacked && v.BlobRoot == 0
	}
	if f.isPacked {
		f.packed = values[1].Raw
	}
	return f.fill(text, 0)
}

func (f *alarmFiller) fill(text string, depth int) string {
	return associatedValueToken.ReplaceAllStringFunc(text, func(token string) string {
		m := associatedValueToken.FindStringSubmatch(token)
		index, _ := strconv.Atoi(m[1])
		if list := textListConversion.FindStringSubmatch(m[3]); list != nil {
			if out, ok := f.listed(index, m[2], list[1], depth); ok {
				return out
			}
			return token
		}
		v := f.value(index, m[2])
		if v == nil {
			return token
		}
		if out, ok := f.show(v, index, m[2], m[3]); ok {
			return out
		}
		return token
	})
}

// value is value index: []byte for an integer or an element of the packed values, else what
// associatedValue returns; nil without one.
func (f *alarmFiller) value(index int, element string) any {
	size := elementSize(element)
	if f.isPacked {
		if size == 0 || index < 1 || index*size > len(f.packed) {
			return nil
		}
		return f.packed[(index-1)*size : index*size]
	}
	if index >= len(f.values) {
		return nil
	}
	v := associatedValue(f.values[index])
	n, ok := v.(int64)
	if b, isBool := v.(bool); isBool {
		n, ok = boolInt(b), true
	}
	if size == 0 || !ok {
		return v
	}
	return binary.BigEndian.AppendUint64(nil, uint64(n))[8-size:]
}

// unsigned is a value as the unsigned number of its bytes; ok is false for one that is no
// integer.
func (f *alarmFiller) unsigned(v any, index int) (uint64, bool) {
	switch x := v.(type) {
	case []byte:
		var n uint64
		for _, b := range x {
			n = n<<8 | uint64(b)
		}
		return n, true
	case bool:
		return uint64(boolInt(x)), true
	case int64:
		if size := len(f.values[index].Raw); x < 0 && size < 8 {
			return uint64(x) & (1<<(8*size) - 1), true
		}
		return uint64(x), true
	}
	return 0, false
}

func (f *alarmFiller) listed(index int, element, name string, depth int) (string, bool) {
	value, ok := f.unsigned(f.value(index, element), index)
	if f.lists == nil || !ok || depth >= maxTextListDepth || f.lookups >= maxTextListLookups {
		return "", false
	}
	var text string
	if m := textListNumber.FindStringSubmatch(name); m != nil {
		number, _ := strconv.ParseUint(m[1], 10, 64)
		if m[2] != "" && m[2] != "K" {
			if number, ok = f.unsigned(f.value(int(number), m[2]), int(number)); !ok {
				f.lookups++
				return "", false
			}
		}
		text, ok = f.lists.find(number, value, f.language)
	} else {
		text, ok = f.lists.FindNamed(name, value, f.language)
	}
	f.lookups++
	if !ok {
		return "", false
	}
	return f.fill(text, depth+1), true
}

// show is a value as the conversion of a token shows it.
func (f *alarmFiller) show(v any, index int, element, conversion string) (string, bool) {
	kind := anyConversion.FindStringSubmatch(conversion)
	if kind == nil || hugeConversion.MatchString(conversion) {
		return "", false
	}
	raw, isBytes := v.([]byte)
	n, isInteger := f.unsigned(v, index)
	switch {
	case isInteger && strings.Contains("xXbuo", kind[1]):
		// Padded with zeros: system diagnostics texts show a MAC address as @35Y%2X@-@36Y%2X@.
		if m := hexOrBinary.FindStringSubmatch(conversion); m != nil {
			base := 16
			if m[2] == "b" {
				base = 2
			}
			digits := strconv.FormatUint(n, base)
			if m[2] == "X" {
				digits = strings.ToUpper(digits)
			}
			width, _ := strconv.Atoi(m[1])
			return strings.Repeat("0", max(0, width-len(digits))) + digits, true
		}
		v = n
	case isBytes && strings.Contains("eEfFgG", kind[1]):
		switch element {
		case "O":
			v = math.Float64frombits(binary.BigEndian.Uint64(raw))
		case "R", "X", "D":
			v = float64(math.Float32frombits(binary.BigEndian.Uint32(raw)))
		default:
			return "", false
		}
	case isBytes && kind[1] == "s":
		v = strings.Trim(strings.Map(func(r rune) rune {
			if r < 0x20 || 0x7f <= r && r <= 0xa0 || r == 0xad {
				return ' '
			}
			return r
		}, latin1(raw)), " ")
	case isBytes && strings.Contains("di", kind[1]):
		shift := 64 - 8*len(raw)
		v = int64(n<<shift) >> shift
	case isBytes:
		v = n
	}
	return pythonPercent(conversion, v)
}

var percentSpec = regexp.MustCompile(`^%([-+ #0]*)(\d*)(?:\.(\d*))?[hlL]?([diouxXeEfFgGcrsa])((?s:.*))$`)

// pythonPercent formats one value with a Python %-format, for the conversions alarm
// texts use; false where Python raises or the format is one this does not handle.
func pythonPercent(format string, v any) (string, bool) {
	m := percentSpec.FindStringSubmatch(format)
	if m == nil {
		return "", false
	}
	flags, width, precision, conv, rest := m[1], m[2], m[3], m[4], m[5]
	if precision == "" && strings.Contains(format[:len(format)-len(rest)], ".") {
		precision = "0"
	}
	if strings.Contains(rest, "%") {
		return "", false // a second conversion needs a tuple in Python
	}
	spec := "%" + flags + width
	if precision != "" {
		spec += "." + precision
	}
	var out string
	switch conv {
	case "d", "i", "u":
		if n, ok := v.(uint64); ok {
			out = fmt.Sprintf(spec+"d", n)
			break
		}
		n, ok := pythonIntOf(v)
		if !ok {
			return "", false
		}
		out = fmt.Sprintf(spec+"d", n)
	case "o", "x", "X":
		var n any
		switch x := v.(type) {
		case int64, uint64:
			n = x
		case bool:
			n = boolInt(x)
		default:
			return "", false
		}
		s := fmt.Sprintf(spec+conv, n)
		if conv == "o" && strings.Contains(flags, "#") {
			s = strings.Replace(s, "0", "0o", 1)
		}
		out = s
	case "e", "E", "f", "F", "g", "G":
		f, ok := pythonFloatOf(v)
		if !ok {
			return "", false
		}
		if precision == "" {
			spec += ".6"
		}
		c := conv
		if c == "F" {
			c = "f"
		}
		out = fmt.Sprintf(spec+c, f)
	case "s", "r", "a":
		s := pythonStr(v, conv != "s")
		if precision != "" {
			p, _ := strconv.Atoi(precision)
			if r := []rune(s); len(r) > p {
				s = string(r[:p])
			}
		}
		out = fmt.Sprintf("%"+flags+width+"s", s)
	case "c":
		var r rune
		switch x := v.(type) {
		case int64:
			if x < 0 || x > 0x10FFFF {
				return "", false
			}
			r = rune(x)
		case uint64:
			if x > 0x10FFFF {
				return "", false
			}
			r = rune(x)
		case bool:
			r = rune(boolInt(x))
		case string:
			rs := []rune(x)
			if len(rs) != 1 {
				return "", false
			}
			r = rs[0]
		default:
			return "", false
		}
		out = fmt.Sprintf("%"+flags+width+"c", r)
	default:
		return "", false
	}
	return out + rest, true
}

func boolInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func pythonIntOf(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case bool:
		return boolInt(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Abs(x) >= 1<<63 {
			return 0, false
		}
		return int64(x), true
	}
	return 0, false
}

func pythonFloatOf(v any) (float64, bool) {
	switch x := v.(type) {
	case int64:
		return float64(x), true
	case bool:
		return float64(boolInt(x)), true
	case float64:
		return x, true
	}
	return 0, false
}

// pythonStr is Python's str() (or repr()) of a decoded associated value.
func pythonStr(v any, repr bool) string {
	switch x := v.(type) {
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		if x {
			return "True"
		}
		return "False"
	case float64:
		return pythonFloatRepr(x)
	case string:
		if repr {
			return "'" + strings.ReplaceAll(strings.ReplaceAll(x, `\`, `\\`), "'", `\'`) + "'"
		}
		return x
	}
	return ""
}

// pythonFloatRepr is Python's repr() of a float: the shortest round-trip digits, in
// exponent form below 1e-4 and from 1e16.
func pythonFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	if a := math.Abs(f); a != 0 && (a < 1e-4 || a >= 1e16) {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		mantissa, exp, _ := strings.Cut(s, "e")
		sign, digits := exp[:1], strings.TrimLeft(exp[1:], "0")
		if len(digits) < 2 {
			digits = strings.Repeat("0", 2-len(digits)) + digits
		}
		return mantissa + "e" + sign + digits
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// DecodeAlarmEvent decodes an alarm notification message into its alarms; languages
// filters the alarm texts (nil: all).
func DecodeAlarmEvent(message []byte, languages []uint32) (AlarmEvent, error) {
	return DecodeAlarmEventWith(message, languages, nil)
}

// DecodeAlarmEventWith is DecodeAlarmEvent that also fills in the texts of text lists.
func DecodeAlarmEventWith(message []byte, languages []uint32, lists *TextLists) (AlarmEvent, error) {
	n, _, err := DecodeAlarmNotification(message)
	if err != nil {
		return AlarmEvent{}, err
	}
	e := AlarmEvent{
		SubscriptionID: n.SubscriptionIDOf(), CreditTick: n.Head.CreditTick, SequenceNumber: n.Head.SequenceNumber,
		ChangeCounter: n.Head.ChangeCounter, Timestamp: n.Head.Timestamp,
	}
	for _, object := range n.Objects {
		if !isAlarmObject(object) {
			continue
		}
		a, err := decodeAlarm(object, languages, lists)
		if err != nil {
			return e, err
		}
		e.Alarms = append(e.Alarms, a)
	}
	return e, nil
}

// buildAlarmSubscriptionPayload is the CreateObject payload of an alarm subscription
// (s7commplus build_alarm_subscription_request). Without textsAndDomainFilter (an
// S7-1200) the alarm reference leaves out the domain filter and the text attributes.
func buildAlarmSubscriptionPayload(container uint32, languages []uint32, domains []uint16, creditLimit int,
	textsAndDomainFilter bool) ([]byte, error) {
	if creditLimit < -1 || creditLimit > 255 {
		return nil, errors.New("s7commplus: the alarm credit limit must be -1 (unlimited) or 0 to 255")
	}
	if !textsAndDomainFilter && (languages != nil || domains != nil) {
		return nil, errors.New("s7commplus: this PLC refuses the alarm domain filter and text languages in an alarm " +
			"subscription; pass no languages and no domains")
	}
	if domains == nil {
		domains = []uint16{0xffff}
	}
	out := binary.BigEndian.AppendUint32(nil, container)
	out = vlq.AppendUint32(append(out, 0x00, TypeUDInt), 0)
	out = binary.BigEndian.AppendUint32(out, 0)
	out = binary.BigEndian.AppendUint32(append(out, ElementStartOfObject), alarmSubscriptionRelation)
	out = vlq.AppendUint32(out, idClassSubscription)
	out = vlq.AppendUint32(vlq.AppendUint32(out, 0), 0)
	name := []byte(fmt.Sprintf("Subscription_%d", alarmSubscriptionRelation))
	out = appendAttribute(out, IDObjectVariableTypeName, TypeWString, append(vlq.AppendUint32(nil, uint32(len(name))), name...)...)
	out = appendAttribute(out, idSubscriptionFunctionClass, TypeUSInt, 2)
	out = appendAttribute(out, idSubscriptionMissedSendings, TypeUInt, 0, 0)
	out = appendAttribute(out, idSubscriptionSubsystemError, TypeLInt, 0)
	out = appendAttribute(out, idSubscriptionRouteMode, TypeUSInt, 2)
	out = appendAttribute(out, idSubscriptionActive, TypeBool, 1)
	out = vlq.AppendUint32(append(out, ElementAttribute), idSubscriptionReferenceList)
	out = appendUDIntArray(out, 0x20, []uint32{0x80010000, 0, 0})
	out = appendAttribute(out, idSubscriptionCycleTime, TypeUDInt, 0)
	out = appendAttribute(out, idSubscriptionDelayTime, TypeUDInt, 0)
	out = appendAttribute(out, idSubscriptionDisabled, TypeUSInt, 0)
	out = appendAttribute(out, idSubscriptionCount, TypeUSInt, 0)
	out = appendAttribute(out, idSubscriptionCreditLimit, TypeInt, byte(uint16(int16(creditLimit))>>8), byte(creditLimit))
	out = appendAttribute(out, idSubscriptionTicks, TypeUInt, 0xff, 0xff)

	out = binary.BigEndian.AppendUint32(append(out, ElementStartOfObject), alarmReferenceRelation)
	out = vlq.AppendUint32(out, idAlarmRefClass)
	out = vlq.AppendUint32(vlq.AppendUint32(out, 0), 0)
	driver := []byte("S7pDriver_Alarming")
	out = appendAttribute(out, IDObjectVariableTypeName, TypeWString, append(vlq.AppendUint32(nil, uint32(len(driver))), driver...)...)
	out = appendAttribute(out, idSubscriptionTriggerMode, TypeUSInt, 3)
	out = vlq.AppendUint32(append(out, ElementAttribute), idAlarmRefDomain)
	out = appendUIntArray(out, 0x10, make([]uint16, 10))
	if textsAndDomainFilter {
		out = vlq.AppendUint32(append(out, ElementAttribute), idAlarmRefDomainFilter)
		out = appendUIntArray(out, 0x20, domains)
		out = vlq.AppendUint32(append(out, ElementAttribute), idAlarmRefTextLanguages)
		out = appendUDIntArray(out, 0x20, languages)
		out = appendAttribute(out, idAlarmRefSendTexts, TypeBool, 1)
	}
	out = vlq.AppendUint32(append(out, ElementRelation), idAlarmRefSubsystem)
	out = binary.BigEndian.AppendUint32(out, IDNativeAlarmSubsystem)
	out = append(out, ElementTerminatingObject, ElementTerminatingObject)
	return binary.BigEndian.AppendUint32(out, 0), nil
}

func appendUDIntArray(out []byte, flags byte, values []uint32) []byte {
	out = vlq.AppendUint32(append(out, flags, TypeUDInt), uint32(len(values)))
	for _, v := range values {
		out = vlq.AppendUint32(out, v)
	}
	return out
}

func appendUIntArray(out []byte, flags byte, values []uint16) []byte {
	out = vlq.AppendUint32(append(out, flags, TypeUInt), uint32(len(values)))
	for _, v := range values {
		out = binary.BigEndian.AppendUint16(out, v)
	}
	return out
}

// buildAlarmExplorePayload is the EXPLORE of the alarm subsystem's active alarms
// (s7commplus build_alarm_explore_request).
func buildAlarmExplorePayload() []byte {
	attributes := []uint32{
		IDAlarmCPUAlarmID, IDAlarmAllStatesInfo, IDAlarmDomain, IDAlarmComing, IDAlarmGoing, IDAlarmMessageType,
		IDAlarmHMIInfo, IDObjectVariableTypeName, IDAlarmSequenceCounter, IDAlarmTexts,
	}
	out := binary.BigEndian.AppendUint32(nil, IDNativeAlarmSubsystem)
	out = vlq.AppendUint32(out, idAlarmUpdateRelevantDAI)
	out = append(out, 0x01, 0x01, 0x00, 0x00)
	out = vlq.AppendUint32(out, uint32(len(attributes)))
	for _, a := range attributes {
		out = vlq.AppendUint32(out, a)
	}
	return append(binary.BigEndian.AppendUint32(out, 0), 0x00)
}

// decodeAlarmExplore reads the alarms of an alarm-subsystem EXPLORE reply body, as
// s7commplus parse_alarm_explore_response does: the ExploreId and any IntegrityId come
// before the objects (the s7commplus emulator starts the objects right away).
func decodeAlarmExplore(body []byte, languages []uint32, lists *TextLists) ([]Alarm, error) {
	c := newCursor(body)
	rv, err := c.vu64()
	if err != nil {
		return nil, fmt.Errorf("alarm EXPLORE reply: %w", err)
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: "alarm browse", Code: rv}
	}
	if c.remaining() > 0 && c.data[c.offset] != ElementStartOfObject {
		if _, err := c.u32(); err != nil {
			return nil, fmt.Errorf("alarm EXPLORE id: %w", err)
		}
		for c.remaining() > 0 && c.data[c.offset] != ElementStartOfObject {
			if _, err := c.vu32(); err != nil {
				return nil, fmt.Errorf("alarm EXPLORE reply: %w", err)
			}
		}
	}
	items, err := DecodeTrees(c.rest())
	if err != nil {
		return nil, fmt.Errorf("alarm EXPLORE tree: %w", err)
	}
	var alarms []Alarm
	for _, object := range splitObjects(items) {
		if !isAlarmObject(object) {
			continue
		}
		a, err := decodeAlarm(object, languages, lists)
		if err != nil {
			return nil, fmt.Errorf("alarm EXPLORE: %w", err)
		}
		alarms = append(alarms, a)
	}
	return alarms, nil
}

// ReadAlarms returns the PLC's active alarms, a snapshot that needs no alarm
// subscription; languages filters the texts (nil: all).
func (c *Client) ReadAlarms(languages []uint32) ([]Alarm, error) {
	return c.ReadAlarmsWith(languages, nil)
}

// ReadAlarmsWith is ReadAlarms that also fills in the texts of text lists, which
// Client.TextLists reads. Without them such a token stays in the text. An alarm whose texts
// hold for every language then has them in each language of lists.
func (c *Client) ReadAlarmsWith(languages []uint32, lists *TextLists) ([]Alarm, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionExplore, buildAlarmExplorePayload(), 5)
	if err != nil {
		return nil, err
	}
	return decodeAlarmExplore(r.body, languages, lists)
}

// AlarmSubscribeOptions configure an alarm subscription.
type AlarmSubscribeOptions struct {
	// Languages are the Windows LCIDs of the texts to send (nil: every configured
	// language), and Domains the alarm domains (nil: all). An S7-1200 refuses both.
	Languages []uint32
	Domains   []uint16
	// CreditLimit is the notification credit limit: 0 means s7commplus's 10, -1
	// unlimited.
	CreditLimit int
}

var s71200OrderNumber = regexp.MustCompile(`(?:^|;)\s*(?:6ES7|6AG1) 21\d-`)

// alarmTextsAndDomainFilter says whether an alarm subscription may carry the domain
// filter and the text attributes, which an S7-1200 refuses (s7commplus
// _alarm_texts_and_domain_filter): not with the S7-1200 key family, nor when the
// device string names an S7-1200 order number.
func (c *Client) alarmTextsAndDomainFilter() bool {
	if c.s.sessionKey != nil && c.s.family == 0x01 {
		return false
	}
	if text, ok := SessionVersionString(c.s.serverSessionVersion); ok && s71200OrderNumber.MatchString(text) {
		return false
	}
	return true
}

// SubscribeAlarms creates an alarm subscription and returns its object id; its
// notifications arrive through ReceiveAlarms.
func (c *Client) SubscribeAlarms(opts *AlarmSubscribeOptions) (uint32, error) {
	var o AlarmSubscribeOptions
	if opts != nil {
		o = *opts
	}
	if o.CreditLimit == 0 {
		o.CreditLimit = 10
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.subscriptionID == 0 {
		return 0, fmt.Errorf("%w: PLC did not provide a subscription container object", ErrProtocol)
	}
	payload, err := buildAlarmSubscriptionPayload(c.s.subscriptionID, o.Languages, o.Domains, o.CreditLimit,
		c.alarmTextsAndDomainFilter())
	if err != nil {
		return 0, err
	}
	r, err := c.exchange(FunctionCreateObject, payload, len(payload)-11)
	if err != nil {
		return 0, err
	}
	rv, ids, err := objectIDsOf(r.body)
	if err != nil {
		c.closeTransport()
		return 0, fmt.Errorf("alarm subscription reply: %w", err)
	}
	if rv != 0 || len(ids) == 0 {
		return 0, &ReturnValueError{Operation: "alarm subscription", Code: rv}
	}
	if c.alarmSubscriptions == nil {
		c.alarmSubscriptions = map[uint32]bool{}
	}
	c.alarmSubscriptions[ids[0]] = true
	return ids[0], nil
}

// UnsubscribeAlarms deletes an alarm subscription of this client; its queued
// notifications are dropped.
func (c *Client) UnsubscribeAlarms(id uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.alarmSubscriptions[id] {
		return fmt.Errorf("s7commplus: unknown alarm subscription 0x%X", id)
	}
	r, err := c.exchange(FunctionDeleteObject, buildDeleteSubscriptionPayload(id, c.writeDeleteFixedQualifier()), 4)
	if err != nil {
		return err
	}
	if rv, err := returnValueOf(r.body); err == nil && rv&0x8000 != 0 {
		return &ReturnValueError{Operation: "alarm subscription delete", Code: rv}
	}
	delete(c.alarmSubscriptions, id)
	kept := c.notifications[:0]
	for _, m := range c.notifications {
		if notificationSubscription(m) != id {
			kept = append(kept, m)
		}
	}
	c.notifications = kept
	return nil
}

// ReceiveAlarms returns the next alarm notification of this session's alarm
// subscriptions, waiting up to timeout (0: the request timeout); languages filters the
// texts (nil: all). Data notifications that arrive meanwhile stay queued for
// ReceiveNotification. A wait that ends before any byte of a notification arrived fails
// with ErrTimeout and leaves the session open. Other methods can be called while it
// waits; Close ends the wait with ErrConnection.
func (c *Client) ReceiveAlarms(timeout time.Duration, languages []uint32) (e AlarmEvent, err error) {
	return c.ReceiveAlarmsWith(timeout, languages, nil)
}

// ReceiveAlarmsWith is ReceiveAlarms that also fills in the texts of text lists, as
// ReadAlarmsWith does.
func (c *Client) ReceiveAlarmsWith(timeout time.Duration, languages []uint32, lists *TextLists) (e AlarmEvent, err error) {
	err = c.nextNotification(timeout, func() (bool, error) {
		message, ok := c.takeNotification(func(id uint32) bool { return c.alarmSubscriptions[id] })
		if !ok {
			return false, nil
		}
		decoded, err := DecodeAlarmEventWith(message, languages, lists)
		if err != nil {
			return false, fmt.Errorf("alarm notification: %w", err)
		}
		e = decoded
		return true, nil
	})
	return e, err
}

// notificationSubscription is the subscription a notification message belongs to: the
// head's id, or for an alarm notification whose head id is 0 the alarm part's.
func notificationSubscription(message []byte) uint32 {
	if len(message) < 5 {
		return 0
	}
	if id := binary.BigEndian.Uint32(message[1:5]); id != 0 {
		return id
	}
	if a, _, err := DecodeAlarmNotification(message); err == nil {
		return a.SubscriptionIDOf()
	}
	return 0
}

// takeNotification removes and returns the first queued notification whose
// subscription matches, dropping those that belong to no live subscription of this
// client.
func (c *Client) takeNotification(match func(uint32) bool) ([]byte, bool) {
	kept := c.notifications[:0]
	var found []byte
	for _, m := range c.notifications {
		id := notificationSubscription(m)
		switch {
		case found == nil && match(id):
			found = m
		case c.subscriptions[id] != nil || c.alarmSubscriptions[id] || c.blockWatches[id].job != 0:
			kept = append(kept, m)
		}
	}
	c.notifications = kept
	return found, found != nil
}
