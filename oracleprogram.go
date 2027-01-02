package s7commplus

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The conformance corpus's kinds of a program's texts, alarm classes, folders, tag flags,
// limits, snapshots, traces and block watches; s7commplus-lean's DecodeMain.lean describes
// what each answer holds.

// init fills it, since a reader of an EXPLORE reply leads back to DecodeOracle.
var programOracles map[string]func(data []byte) (string, error)

func init() {
	programOracles = map[string]func(data []byte) (string, error){
		"textlists": oracleTextLists, "alarmtexts": oracleAlarmTexts, "languages": oracleLanguages, "listnames": oracleListNames,
		"alarmclasses": oracleAlarmClasses, "hmiinfo": oracleHMIInfo, "listtext": oracleListText, "program": oracleProgramStructure,
		"cpuvars": oracleCPUVariables, "snapvalue": oracleSnapshotValue, "traces": oracleTraces, "measurements": oracleMeasurements,
		"watch": oracleWatch, "jobrequest": oracleJobRequest, "blocktype": oracleBlockType, "tagflags": oracleTagFlags,
		"findblock": oracleFindBlock,
	}
}

// specReader reads the numbers and texts of a case, one after another; a read past the end
// sets failed.
type specReader struct {
	data   []byte
	failed bool
}

func (r *specReader) take(n int) []byte {
	if n > len(r.data) {
		r.failed, r.data = true, nil
		return make([]byte, n)
	}
	out := r.data[:n]
	r.data = r.data[n:]
	return out
}

func (r *specReader) u8() int     { return int(r.take(1)[0]) }
func (r *specReader) u16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }
func (r *specReader) u32() uint32 { return binary.BigEndian.Uint32(r.take(4)) }
func (r *specReader) raw() []byte { return r.take(int(r.u16())) }

func (r *specReader) text() string {
	b := r.raw()
	r.failed = r.failed || !utf8.Valid(b)
	return string(b)
}

// done is nil when everything was read and nothing is left over.
func (r *specReader) done() error {
	if r.failed || len(r.data) > 0 {
		return errOracle
	}
	return nil
}

func optBool(b *bool) string {
	if b == nil {
		return "-"
	}
	return strconv.Itoa(boolBit(*b))
}

func optInt(n *int64) string {
	if n == nil {
		return "-"
	}
	return strconv.FormatInt(*n, 10)
}

func optSmall[T uint8 | uint16](n *T) string {
	if n == nil {
		return "-"
	}
	return strconv.FormatUint(uint64(*n), 10)
}

func hexTexts(texts ...string) []string {
	out := make([]string, len(texts))
	for i, t := range texts {
		out[i] = hexOf([]byte(t))
	}
	return out
}

func joined[T any](items []T, separator string, show func(T) string) string {
	parts := make([]string, len(items))
	for i, item := range items {
		parts[i] = show(item)
	}
	return strings.Join(parts, separator)
}

func languageReply(data []byte) (uint32, []Item, error) {
	if len(data) < 2 {
		return 0, nil, errOracle
	}
	items, err := exploreItemsChecked(data[2:])
	return uint32(binary.BigEndian.Uint16(data)), items, err
}

func oracleTextLists(data []byte) (string, error) {
	language, items, err := languageReply(data)
	if err != nil {
		return "", err
	}
	lists, err := parseTextLists(items, language)
	return joined(lists, ";", func(l TextList) string {
		texts := append([]TextListEntry(nil), l.Texts...)
		sort.Slice(texts, func(i, j int) bool { return texts[i].Value < texts[j].Value })
		return fmt.Sprintf("%d/%d/", l.Number, l.LanguageID) + joined(texts, ",", func(e TextListEntry) string {
			return fmt.Sprintf("%d=%s", e.Value, hexOf([]byte(e.Text)))
		})
	}), err
}

func oracleAlarmTexts(data []byte) (string, error) {
	language, items, err := languageReply(data)
	if err != nil {
		return "", err
	}
	alarms, err := parseAlarmTexts(items, language)
	sort.SliceStable(alarms, func(i, j int) bool { return alarms[i].CPUAlarmID < alarms[j].CPUAlarmID })
	return joined(alarms, ";", func(a ConfiguredAlarm) string {
		texts := append([]string{a.Texts.InfoText, a.Texts.AlarmText}, a.Texts.AdditionalTexts[:]...)
		return fmt.Sprintf("%d/%s", a.CPUAlarmID, strings.Join(hexTexts(texts...), "/"))
	}), err
}

func oracleLanguages(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	// s7commplus-lean reads only an array of UInt, as PLCs send it.
	if o, err := exploredObject(items, idNativeTheTextContainer); err != nil {
		return "", err
	} else if a, ok := o.attrs[idTextContainerLanguages]; ok {
		if a.value == nil || a.value.Kind != KindArray || a.value.Datatype != TypeUInt {
			return "", errOracle
		}
	}
	languages, err := parseLanguages(items)
	return joined(languages, ",", func(l uint32) string { return strconv.FormatUint(uint64(l), 10) }), err
}

func oracleListNames(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	names, err := parseTextListNames(items)
	return joined(names, ",", func(n TextListName) string { return fmt.Sprintf("%s=%d", hexOf([]byte(n.Name)), n.Number) }), err
}

func oracleAlarmClasses(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	classes, err := parseAlarmClasses(items)
	names := func(texts []LocalizedText) string {
		return joined(texts, ",", func(t LocalizedText) string { return fmt.Sprintf("%d=%s", t.LanguageID, hexOf([]byte(t.Text))) })
	}
	return joined(classes, ";", func(c AlarmClass) string {
		return fmt.Sprintf("%d/%s/%s/%s/%s/%s", c.ID, hexOf([]byte(c.Name)), optInt(c.Priority), optBool(c.Acknowledge),
			names(c.DisplayNames), names(c.ShortNames))
	}), err
}

func oracleHMIInfo(data []byte) (string, error) {
	i, ok := parseHMIInfo(data)
	if !ok {
		return "", errOracle
	}
	return fmt.Sprintf("%d/%d/%d/%d/%s/%s/%s/%s", i.SyntaxID, i.Version, i.ClientAlarmID, i.Priority, optSmall(i.AlarmClass),
		optSmall(i.Producer), optSmall(i.GroupID), optSmall(i.Flags)), nil
}

func oracleListText(data []byte) (string, error) {
	r := &specReader{data: data}
	language := uint32(r.u16())
	lists := &TextLists{Names: append([]TextListName(nil), proDiagTextLists...)}
	for n := r.u8(); n > 0; n-- {
		lists.Names = append(lists.Names, TextListName{r.text(), r.u16()})
	}
	for n := r.u8(); n > 0; n-- {
		l := TextList{Number: r.u16(), LanguageID: uint32(r.u16())}
		l.Texts = []TextListEntry{{r.u16(), pythonUTF8(r.raw())}}
		lists.Lists = append(lists.Lists, l)
	}
	var values []Value
	for n := r.u8(); n > 0; n-- {
		values = append(values, Value{Kind: KindScalar, Datatype: TypeBlob, BlobRoot: r.u32(), Raw: r.raw()})
	}
	if r.failed {
		return "", errOracle
	}
	return hexOf([]byte(fillAlarmText(pythonUTF8(r.data), values, lists, language))), nil
}

func oracleProgramStructure(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	p, err := parseProgramStructure(items)
	if strings.ContainsRune(p.XML, utf8.RuneError) {
		return "", errOracle // s7commplus-lean refuses a document that is not UTF-8
	}
	folder := func(names []string) string { return strings.Join(hexTexts(names...), ">") }
	return joined(p.Blocks, ";", func(b StructureBlock) string {
		return fmt.Sprintf("%d/%d/%s/%s", b.RelationID, b.Number,
			strings.Join(hexTexts(b.Name, b.BlockType, b.Subtype, b.Language, b.Modified), "/"), folder(b.Folder))
	}) + "|" + joined(p.TagTables, ";", func(t StructureTagTable) string {
		return strings.Join(hexTexts(t.Name, t.Modified), "/") + "/" + folder(t.Folder)
	}), err
}

func oracleCPUVariables(data []byte) (string, error) {
	r := &specReader{data: data}
	switch what := r.u8(); what {
	case 0, 1:
		count := len(cycleTimeVariables)
		if what == 1 {
			count = len(limitVariables)
		}
		values, err := variablesFromReply(r.data, count, "read")
		if err != nil {
			return "", err
		}
		order := []int{4, 3, 2, 1, 0}
		if what == 1 {
			order = []int{0, 1, 2, 3, 4, 5, 6, 7}
		}
		return joined(order, "/", func(i int) string {
			if values[i] == nil {
				return "-"
			}
			return values[i].String()
		}), nil
	case 2:
		reply := r.raw()
		if r.failed {
			return "", errOracle
		}
		values, err := variablesFromReply(reply, len(memoryVariables), "read")
		if err != nil {
			return "", err
		}
		card, err := variablesFromReply(r.data, len(memoryCardVariables), "")
		u := memoryUsageOf(values, card)
		return joined([]*MemoryArea{u.Load, u.Work, u.Code, u.Data, u.Retain}, "/", func(a *MemoryArea) string {
			if a == nil {
				return "-"
			}
			return fmt.Sprintf("%d:%d", a.Total, a.Used)
		}), err
	}
	return "", errOracle
}

func oracleSnapshotValue(data []byte) (string, error) {
	r := &specReader{data: data}
	what := r.u8()
	datatypes := []byte{TypeRID, TypeULInt, TypeBlob, TypeUDInt}
	if r.failed || what >= len(datatypes) {
		return "", errOracle
	}
	raw, err := snapshotValue(r.data, datatypes[what], "oracle")
	switch {
	case err != nil:
		return "", err
	case what == 2:
		return hexOf(raw), nil
	case what == 1:
		return strconv.FormatUint(binary.BigEndian.Uint64(raw), 10), nil
	}
	return strconv.FormatUint(uint64(binary.BigEndian.Uint32(raw)), 10), nil
}

func optMicroseconds(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return strconv.FormatInt(t.UnixMicro(), 10)
}

func hexes(blobs ...[]byte) string { return joined(blobs, "/", hex.EncodeToString) }

func oracleTraces(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	traces, err := parseTraces(items)
	return joined(traces, ";", func(t Trace) string {
		return fmt.Sprintf("%d/%s/%s/%s/%s/%s/%s/%d", t.ObjectID, hexOf([]byte(t.Name)), optBool(t.Enabled), optBool(t.Permanent),
			optMicroseconds(t.Created), optUint(t.BufferSize),
			hexes(t.Request, t.Trigger, t.Interpretation, t.ClientData, t.Result, t.Samples), boolBit(t.Completed()))
	}), err
}

func oracleMeasurements(data []byte) (string, error) {
	items, err := exploreItemsChecked(data)
	if err != nil {
		return "", err
	}
	traces, err := parseStoredTraces(items)
	return joined(traces, ";", func(t StoredTrace) string {
		return fmt.Sprintf("%d/%s/%s/%s/%s/%s/%s", t.ObjectID, hexOf([]byte(t.Name)), optMicroseconds(t.Activated),
			optMicroseconds(t.Saved), optUint(t.SequenceNumber), optUint(t.BufferSize),
			hexes(t.Request, t.Trigger, t.Interpretation, t.Result, t.Samples))
	}), err
}

func oracleWatch(data []byte) (string, error) {
	r := &specReader{data: data}
	offset := int(r.u16())
	if r.failed {
		return "", errOracle
	}
	n, _, err := DecodeNotification(r.data)
	if err != nil {
		return "", err
	}
	result := watchResult(n)
	rlo, count := "end", "end"
	if executions, on, reached, err := result.WatchPoint(offset); err == nil {
		rlo, count = "-", strconv.FormatUint(uint64(executions), 10)
		if reached {
			rlo = strconv.Itoa(boolBit(on))
		}
	}
	return fmt.Sprintf("%d/%s/%s/%s/%s", result.SequenceNumber, optBool(result.Enabled), hexOf(result.Data), rlo, count), nil
}

func oracleJobRequest(data []byte) (string, error) {
	r := &specReader{data: data}
	version := func() bool {
		v := r.u8()
		r.failed = r.failed || v > 1
		return v == 0
	}
	path := func() (object uint32, address []uint32) {
		object = r.u32()
		for n := r.u8(); n > 0; n-- {
			address = append(address, r.u32())
		}
		return object, address
	}
	var payload []byte
	var err error
	switch what := r.u8(); what {
	case 0:
		fixed := version()
		object, variables := path()
		payload = buildVariablesReadPayload(object, variables, fixed)
	case 1:
		object, address := path()
		payload = buildGetVarSubstreamedPath(object, address, false)
	case 2:
		object, address := path()
		if r.failed {
			return "", errOracle
		}
		return hexOf(buildSetVarSubstreamedPayload(object, address, r.data)), nil
	case 3:
		payload = buildLimitsReadPayload(version())
	case 4:
		job := TraceJob{Name: r.text(), Request: r.raw(), Trigger: r.raw(), Interpretation: r.raw(), BufferSize: r.u32()}
		flags := r.u8()
		if flags > 3 {
			return "", errOracle
		}
		if flags&1 != 0 {
			job.ClientData = append([]byte{}, r.raw()...)
		}
		job.Temporary = flags&2 == 0
		payload, err = job.payload()
	case 5:
		session, name := r.u32(), r.text()
		request, trigger := r.raw(), r.raw()
		payload, err = watchPayload(session, name, request, trigger)
	case 6:
		payload = watchSubscriptionPayload(r.u32(), r.u32(), r.u32(), r.text())
	default:
		return "", errOracle
	}
	if err == nil {
		err = r.done()
	}
	return hexOf(payload), err
}

func oracleBlockType(data []byte) (string, error) {
	r := &specReader{data: data}
	o := ProgramObject{ClassID: r.u32(), RelationID: r.u32(), ClassFlags: r.u32()}
	kind := o.BlockType()
	if kind == "" {
		kind = "-"
	}
	return fmt.Sprintf("%s/%d", kind, boolBit(o.IsFailsafe())), r.done()
}

func oracleFindBlock(data []byte) (string, error) {
	r := &specReader{data: data}
	var objects []ProgramObject
	for n := r.u8(); n > 0; n-- {
		o := ProgramObject{RelationID: r.u32(), ClassID: r.u32(), Name: r.text()}
		if number := r.u32(); number != 0 {
			o.BlockNumber = &number
		}
		objects = append(objects, o)
	}
	types := []string{"DB", "FB", "FC", "OB", "SFB", "SFC"}
	index := r.u8()
	if index >= len(types) {
		index = 3
	}
	var name string
	var number uint32
	byName := r.u8() == 0
	if byName {
		name = r.text()
	} else {
		number = r.u32()
	}
	if err := r.done(); err != nil {
		return "", err
	}
	rid, err := findBlock(objects, types[index], name, number, byName)
	return strconv.FormatUint(uint64(rid), 10), err
}

// oracleTagFlags shows retain, accessible, writable and visible of every tag of a small
// program.
func oracleTagFlags(data []byte) (string, error) {
	r := &specReader{data: data}
	var types []TypeObject
	for n := r.u8(); n > 0; n-- {
		t := TypeObject{RelationID: r.u32()}
		r.u32() // its size
		if r.failed {
			return "", errOracle
		}
		c := newCursor(r.data)
		var err error
		if t.Vartypes, err = decodeVartypeList(c); err != nil {
			return "", err
		}
		if t.Varnames, err = decodeVarnameList(c); err != nil {
			return "", err
		}
		r.data = r.data[c.offset:]
		if len(t.Vartypes) > 0 { // as collectTypeObjects
			types = append(types, t)
		}
	}
	var tags []Symbol
	type root struct {
		name   string
		typeID uint32
	}
	var roots []root
	for n := r.u8(); n > 0; n-- {
		name := r.text()
		r.u32() // its access area
		roots = append(roots, root{name, r.u32()})
	}
	for n := r.u8(); n > 0; n-- {
		r.text() // a name to find
	}
	if r.failed {
		return "", errOracle
	}
	for _, t := range types {
		for _, e := range t.Vartypes {
			if s := shapeOf(e); s.kind == shapeArray && s.total > 1000 {
				return "", errOracle
			}
		}
	}
	for _, root := range roots {
		tags = append(tags, rootSymbols(root.name, 0, root.typeID, types)...)
	}
	if len(tags) > 1000 {
		return "", errOracle
	}
	return joined(tags, ";", func(s Symbol) string {
		d := s.Declared
		return fmt.Sprintf("%s/%d%d%d%d", hexOf([]byte(s.Name)), boolBit(d.Retain()), boolBit(d.Accessible()), boolBit(d.Writable()), boolBit(d.Visible()))
	}), nil
}
