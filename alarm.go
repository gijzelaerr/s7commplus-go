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
// direct members.
type alarmAttribute struct {
	value   *Value
	members map[uint32]Value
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
			out[it.ID] = alarmAttribute{members: map[uint32]Value{}}
		case len(stack) == 2 && stack[1] == frameStruct && it.Kind == ItemMember:
			out[current].members[it.ID] = it.Value
		case len(stack) == 2 && stack[1] == frameStruct && it.Kind == ItemMemberStruct:
			delete(out[current].members, it.ID) // not a value s7commplus reads
		}
		next, ok := step(stack, it)
		if !ok {
			break
		}
		stack = next
	}
	return out
}

// pythonNumber is int() of an alarm attribute: integers, and floats truncated.
func pythonNumber(v Value) (*big.Int, bool) {
	if n, ok := PythonInt(v); ok {
		return n, true
	}
	if v.Kind != KindScalar {
		return nil, false
	}
	var f float64
	switch {
	case v.Datatype == TypeReal && len(v.Raw) == 4:
		f = float64(math.Float32frombits(binary.BigEndian.Uint32(v.Raw)))
	case v.Datatype == TypeLReal && len(v.Raw) == 8:
		f = math.Float64frombits(binary.BigEndian.Uint64(v.Raw))
	default:
		return nil, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, false
	}
	n, _ := big.NewFloat(math.Trunc(f)).Int(nil)
	return n, true
}

func alarmInt(attrs map[uint32]alarmAttribute, id uint32) (*big.Int, error) {
	a, ok := attrs[id]
	if !ok {
		return new(big.Int), nil
	}
	if a.value == nil {
		return nil, fmt.Errorf("alarm attribute %d is a struct", id)
	}
	n, ok := pythonNumber(*a.value)
	if !ok {
		return nil, fmt.Errorf("alarm attribute %d is not a number", id)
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

// decodeAlarm reads an alarm object as s7commplus _alarm_from_object does. languages
// filters the texts (nil: all).
func decodeAlarm(items []Item, languages []uint32) (Alarm, error) {
	attrs := alarmAttributes(items)
	var a Alarm
	id, err := alarmInt(attrs, IDAlarmCPUAlarmID)
	if err != nil {
		return a, err
	}
	if id.Sign() < 0 || !id.IsUint64() {
		return a, errors.New("alarm id is out of range")
	}
	a.CPUAlarmID = id.Uint64()
	for _, f := range []struct {
		id  uint32
		dst *int64
	}{
		{IDAlarmAllStatesInfo, &a.AllStatesInfo}, {IDAlarmDomain, &a.Domain},
		{IDAlarmMessageType, &a.MessageType}, {IDAlarmSequenceCounter, &a.SequenceCounter},
	} {
		n, err := alarmInt(attrs, f.id)
		if err != nil {
			return a, err
		}
		if *f.dst, err = smallInt(n, f.id); err != nil {
			return a, err
		}
	}
	if name, ok := attrs[IDObjectVariableTypeName]; ok && name.value != nil {
		if text, ok := name.value.Text(); ok {
			a.Name = pythonUTF8([]byte(text))
		}
	}
	stateID, state := uint32(IDAlarmComing), "coming"
	if _, ok := attrs[IDAlarmComing]; !ok {
		stateID, state = IDAlarmGoing, "going"
	}
	a.State = "unknown"
	var associated []Value
	if s, ok := attrs[stateID]; ok {
		a.State = state
		if s.members != nil {
			stamp := func(id uint32) *uint64 {
				v, ok := s.members[id]
				if !ok {
					return nil
				}
				n, ok := PythonInt(v)
				if !ok || n.Sign() < 0 || !n.IsUint64() {
					return nil
				}
				u := n.Uint64()
				return &u
			}
			a.Timestamp = stamp(idAlarmStateTimestamp)
			a.AcknowledgeTimestamp = stamp(idAlarmStateAcknowledged)
			if v, ok := s.members[idAlarmStateAssociatedValues]; ok && v.Kind == KindBlobArray && v.Datatype == TypeBlob {
				associated = v.Elements
			}
		}
	}
	if h, ok := attrs[IDAlarmHMIInfo]; ok && h.value != nil && isBlob(*h.value) {
		a.HMIInfo = h.value.Raw
	} else {
		a.HMIInfo = []byte{}
	}
	a.AssociatedValues = make([][]byte, len(associated))
	for i, v := range associated {
		a.AssociatedValues[i] = v.Raw
	}
	a.Texts = map[uint32]AlarmTexts{}
	if t, ok := attrs[IDAlarmTexts]; ok && t.value != nil && t.value.Kind == KindSparse && t.value.Datatype == TypeBlob {
		grouped := map[uint32]map[uint32]string{}
		var order []uint32
		for _, e := range t.value.Entries {
			language, textID := e.Key>>16, e.Key&0xffff
			if languages != nil && !containsUint32(languages, language) {
				continue
			}
			if _, ok := grouped[language]; !ok {
				grouped[language] = map[uint32]string{}
				order = append(order, language)
			}
			grouped[language][textID] = interpolateAssociatedValues(pythonUTF8(e.Value.Raw), associated)
		}
		for _, language := range order {
			texts := grouped[language]
			at := AlarmTexts{LanguageID: language, InfoText: texts[1], AlarmText: texts[2]}
			for i := range at.AdditionalTexts {
				at.AdditionalTexts[i] = texts[uint32(3+i)]
			}
			a.Texts[language] = at
		}
	}
	return a, nil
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

var associatedValueToken = regexp.MustCompile(`@(\d+)(%[^@]+)@`)

// interpolateAssociatedValues fills in @N%fmt@ tokens with the alarm's associated
// values, as s7commplus does; a token it cannot fill stays as it is.
func interpolateAssociatedValues(text string, values []Value) string {
	return associatedValueToken.ReplaceAllStringFunc(text, func(token string) string {
		m := associatedValueToken.FindStringSubmatch(token)
		index, err := strconv.Atoi(m[1])
		if err != nil || index >= len(values) {
			return token
		}
		v := associatedValue(values[index])
		if v == nil {
			return token
		}
		if out, ok := pythonPercent(m[2], v); ok {
			return out
		}
		return token
	})
}

var percentSpec = regexp.MustCompile(`^%([-+ #0]*)(\d*)(?:\.(\d+))?([diouxXeEfFgGcrsa])(.*)$`)

// pythonPercent formats one value with a Python %-format, for the conversions alarm
// texts use; false where Python raises or the format is one this does not handle.
func pythonPercent(format string, v any) (string, bool) {
	m := percentSpec.FindStringSubmatch(format)
	if m == nil {
		return "", false
	}
	flags, width, precision, conv, rest := m[1], m[2], m[3], m[4], m[5]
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
		n, ok := pythonIntOf(v)
		if !ok {
			return "", false
		}
		out = fmt.Sprintf(spec+"d", n)
	case "o", "x", "X":
		n, ok := v.(int64)
		if b, isBool := v.(bool); isBool {
			n, ok = boolInt(b), true
		}
		if !ok {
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
		a, err := decodeAlarm(object, languages)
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
func decodeAlarmExplore(body []byte, languages []uint32) ([]Alarm, error) {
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
		a, err := decodeAlarm(object, languages)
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
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionExplore, buildAlarmExplorePayload(), 5)
	if err != nil {
		return nil, err
	}
	return decodeAlarmExplore(r.body, languages)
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
// with ErrTimeout and leaves the session open.
func (c *Client) ReceiveAlarms(timeout time.Duration, languages []uint32) (AlarmEvent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if timeout <= 0 {
		timeout = c.opts.RequestTimeout
	}
	deadline := time.Now().Add(timeout)
	for {
		if message, ok := c.takeNotification(func(id uint32) bool { return c.alarmSubscriptions[id] }); ok {
			e, err := DecodeAlarmEvent(message, languages)
			if err != nil {
				return AlarmEvent{}, fmt.Errorf("alarm notification: %w", err)
			}
			return e, nil
		}
		if c.closed || c.conn == nil {
			return AlarmEvent{}, connectionError("not connected")
		}
		if err := c.awaitNotification(deadline); err != nil {
			return AlarmEvent{}, err
		}
	}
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
		case c.subscriptions[id] != nil || c.alarmSubscriptions[id]:
			kept = append(kept, m)
		}
	}
	c.notifications = kept
	return found, found != nil
}
