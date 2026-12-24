package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// Software datatypes of PLC tags (s7commplus typeinfo.Softdatatype).
const (
	SoftBool        = 1
	SoftByte        = 2
	SoftChar        = 3
	SoftWord        = 4
	SoftInt         = 5
	SoftDWord       = 6
	SoftDInt        = 7
	SoftReal        = 8
	SoftDate        = 9
	SoftTimeOfDay   = 10
	SoftTime        = 11
	SoftS5Time      = 12
	SoftDateAndTime = 14
	SoftString      = 19
	SoftBBool       = 40
	SoftLReal       = 48
	SoftULInt       = 49
	SoftLInt        = 50
	SoftLWord       = 51
	SoftUSInt       = 52
	SoftUInt        = 53
	SoftUDInt       = 54
	SoftSInt        = 55
	SoftWChar       = 61
	SoftWString     = 62
	SoftLTime       = 64
	SoftLTOD        = 65
	SoftLDT         = 66
	SoftDTL         = 67
)

// TimeOfDay is a TIME_OF_DAY or LTOD value: the time since midnight.
type TimeOfDay time.Duration

// integer layouts: the width in bytes and whether the type is signed. The system types
// (HW_*, OB_*, EVENT_*, CONN_*, DB_*, PORT, RTM, PIP, AOM_IDENT, the OPC UA types) are
// integers too, OB_* signed (s7commplus values._FORMATS).
var integerTypes = map[byte]struct {
	width  int
	signed bool
}{
	SoftByte: {1, false}, SoftWord: {2, false}, SoftDWord: {4, false}, SoftLWord: {8, false},
	SoftSInt: {1, true}, SoftInt: {2, true}, SoftDInt: {4, true}, SoftLInt: {8, true},
	SoftUSInt: {1, false}, SoftUInt: {2, false}, SoftUDInt: {4, false}, SoftULInt: {8, false},
	128: {4, false}, 129: {4, false}, 130: {4, false}, 134: {4, false}, // AOM_IDENT, EVENT_*
	144: {2, false}, 145: {2, false}, 146: {2, false}, 147: {2, false}, 148: {2, false}, // HW_*
	149: {2, false}, 150: {2, false}, 151: {2, false}, 152: {2, false}, 153: {2, false},
	154: {2, false}, 155: {2, false}, 156: {2, false},
	160: {2, true}, 161: {2, true}, 162: {2, true}, 163: {2, true}, 164: {2, true}, // OB_*
	168: {2, false}, 169: {2, false}, 170: {2, false}, 171: {4, false}, // CONN_*
	173: {2, false}, 174: {2, false}, 175: {2, false}, // PORT, RTM, PIP
	192: {2, true}, 193: {2, true}, 195: {2, true}, 196: {2, true}, 197: {2, true}, // OB_*
	200: {1, false}, 201: {4, false}, // OPC_UA_LOCALIZEDTEXTENCODINGMASK, OPC_UA_BYTESTRINGACTUALLENGTH
	208: {2, false}, 209: {2, false}, 210: {2, false}, // DB_ANY, DB_WWW, DB_DYN
}

// wireTypes is the PValue type a tag of each software datatype is written as
// (s7commplus catalog._WIRE_TYPES); the system integer types follow their width and
// sign: WORD or DWORD, INT for OB_*, UINT for PORT, RTM, PIP and DB_*.
var wireTypes = map[byte]byte{
	SoftBool: TypeBool, SoftBBool: TypeBool, SoftByte: TypeByte, SoftWord: TypeWord, SoftInt: TypeInt,
	SoftDWord: TypeDWord, SoftDInt: TypeDInt, SoftReal: TypeReal, SoftDate: TypeUInt, SoftTimeOfDay: TypeUDInt,
	SoftTime: TypeDInt, SoftS5Time: TypeWord, SoftLReal: TypeLReal, SoftULInt: TypeULInt, SoftLInt: TypeLInt,
	SoftLWord: TypeLWord, SoftUSInt: TypeUSInt, SoftUInt: TypeUInt, SoftUDInt: TypeUDInt, SoftSInt: TypeSInt,
	SoftWChar: TypeUInt, SoftLTime: TypeTimespan, SoftLTOD: TypeULInt, SoftLDT: TypeTimestamp,
	128: TypeDWord, 129: TypeDWord, 130: TypeDWord, 134: TypeDWord,
	144: TypeWord, 145: TypeWord, 146: TypeWord, 147: TypeWord, 148: TypeWord, 149: TypeWord, 150: TypeWord,
	151: TypeWord, 152: TypeWord, 153: TypeWord, 154: TypeWord, 155: TypeWord, 156: TypeWord,
	160: TypeInt, 161: TypeInt, 162: TypeInt, 163: TypeInt, 164: TypeInt,
	168: TypeWord, 169: TypeWord, 170: TypeWord, 171: TypeDWord, 173: TypeUInt, 174: TypeUInt, 175: TypeUInt,
	192: TypeInt, 193: TypeInt, 195: TypeInt, 196: TypeInt, 197: TypeInt,
	200: TypeByte, 201: TypeUDInt, 208: TypeUInt, 209: TypeUInt, 210: TypeUInt,
}

// tagPValue is the PValue that writes a tag's raw bytes, in the forms s7commplus
// write_tags sends (catalog._WRITE_FORMS): a CHAR as a USINT, a STRING and a
// DATE_AND_TIME as a USINT array, a WSTRING as a UINT array.
func tagPValue(soft byte, raw []byte) (Value, error) {
	switch soft {
	case SoftChar:
		return ScalarValue(TypeUSInt, raw)
	case SoftString, SoftDateAndTime:
		return ArrayValue(TypeUSInt, raw)
	case SoftWString:
		return ArrayValue(TypeUInt, raw)
	}
	wire, ok := wireTypes[soft]
	if !ok {
		return Value{}, fmt.Errorf("no S7CommPlus wire datatype for %s", softName(soft))
	}
	return ScalarValue(wire, raw)
}

const (
	stringMax   = 254
	wstringMax  = 16382
	msPerDay    = 86_400_000
	nsPerDay    = 86_400_000_000_000
	dateMaxDays = 65378 // 2168-12-31 counted from 1990-01-01
)

var (
	epoch1990 = time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	s5Bases   = [4]int64{10, 100, 1000, 10000}
)

var errUndecodable = errors.New("undecodable")

func bcd(b byte) (int, error) {
	hi, lo := b>>4, b&0x0f
	if hi > 9 || lo > 9 {
		return 0, errUndecodable
	}
	return int(hi)*10 + int(lo), nil
}

func toBCD(v int) byte { return byte(v/10)<<4 | byte(v%10) }

func decodeUTF16BE(raw []byte) (string, error) {
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.BigEndian.Uint16(raw[2*i:])
	}
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case u >= 0xD800 && u < 0xDC00:
			if i+1 >= len(units) || units[i+1] < 0xDC00 || units[i+1] >= 0xE000 {
				return "", errUndecodable
			}
			i++
		case u >= 0xDC00 && u < 0xE000:
			return "", errUndecodable
		}
	}
	return string(utf16.Decode(units)), nil
}

func decodeTagValue(soft byte, raw []byte) (any, error) {
	if soft == SoftBool || soft == SoftBBool {
		if len(raw) != 1 {
			return nil, errUndecodable
		}
		return raw[0] != 0, nil
	}
	if t, ok := integerTypes[soft]; ok {
		if len(raw) != t.width {
			return nil, errUndecodable
		}
		var u uint64
		for _, b := range raw {
			u = u<<8 | uint64(b)
		}
		if t.signed {
			shift := uint(64 - 8*t.width)
			return int64(u<<shift) >> shift, nil
		}
		return u, nil
	}
	switch soft {
	case SoftReal:
		if len(raw) != 4 {
			return nil, errUndecodable
		}
		return math.Float32frombits(binary.BigEndian.Uint32(raw)), nil
	case SoftLReal:
		if len(raw) != 8 {
			return nil, errUndecodable
		}
		return math.Float64frombits(binary.BigEndian.Uint64(raw)), nil
	case SoftChar:
		if len(raw) != 1 {
			return nil, errUndecodable
		}
		return latin1(raw), nil
	case SoftWChar:
		if len(raw) != 2 {
			return nil, errUndecodable
		}
		return decodeUTF16BE(raw)
	case SoftString:
		if len(raw) < 2 || raw[0] > stringMax || raw[1] > raw[0] || 2+int(raw[1]) > len(raw) {
			return nil, errUndecodable
		}
		return latin1(raw[2 : 2+int(raw[1])]), nil
	case SoftWString:
		if len(raw) < 4 {
			return nil, errUndecodable
		}
		maximum, length := int(binary.BigEndian.Uint16(raw)), int(binary.BigEndian.Uint16(raw[2:]))
		if maximum > wstringMax || length > maximum || 4+2*length > len(raw) {
			return nil, errUndecodable
		}
		return decodeUTF16BE(raw[4 : 4+2*length])
	case SoftDate:
		if len(raw) != 2 {
			return nil, errUndecodable
		}
		days := int(binary.BigEndian.Uint16(raw))
		if days > dateMaxDays {
			return nil, errUndecodable
		}
		return epoch1990.AddDate(0, 0, days), nil
	case SoftTime:
		if len(raw) != 4 {
			return nil, errUndecodable
		}
		return time.Duration(int32(binary.BigEndian.Uint32(raw))) * time.Millisecond, nil
	case SoftLTime:
		if len(raw) != 8 {
			return nil, errUndecodable
		}
		return time.Duration(int64(binary.BigEndian.Uint64(raw))), nil
	case SoftTimeOfDay:
		if len(raw) != 4 {
			return nil, errUndecodable
		}
		ms := binary.BigEndian.Uint32(raw)
		if ms >= msPerDay {
			return nil, errUndecodable
		}
		return TimeOfDay(time.Duration(ms) * time.Millisecond), nil
	case SoftLTOD:
		if len(raw) != 8 {
			return nil, errUndecodable
		}
		ns := binary.BigEndian.Uint64(raw)
		if ns >= nsPerDay {
			return nil, errUndecodable
		}
		return TimeOfDay(ns), nil
	case SoftLDT:
		if len(raw) != 8 {
			return nil, errUndecodable
		}
		ns := int64(binary.BigEndian.Uint64(raw))
		if ns < 0 {
			return nil, errUndecodable
		}
		return time.Unix(0, ns).UTC(), nil
	case SoftDateAndTime:
		if len(raw) != 8 {
			return nil, errUndecodable
		}
		var f [6]int
		for i := range f {
			v, err := bcd(raw[i])
			if err != nil {
				return nil, err
			}
			f[i] = v
		}
		if raw[7]>>4 > 9 {
			return nil, errUndecodable
		}
		centis, err := bcd(raw[6])
		if err != nil {
			return nil, err
		}
		ms := centis*10 + int(raw[7]>>4)
		year := f[0] + 2000
		if f[0] >= 90 {
			year = f[0] + 1900
		}
		t, ok := validDate(year, f[1], f[2], f[3], f[4], f[5], ms*1_000_000)
		if !ok {
			return nil, errUndecodable
		}
		return t, nil
	case SoftS5Time:
		if len(raw) != 2 {
			return nil, errUndecodable
		}
		word := binary.BigEndian.Uint16(raw)
		hundreds, err := bcd(byte(word>>8) & 0x0f)
		if err != nil {
			return nil, err
		}
		rest, err := bcd(byte(word))
		if err != nil {
			return nil, err
		}
		return time.Duration(int64(hundreds*100+rest)*s5Bases[(word>>12)&3]) * time.Millisecond, nil
	}
	return nil, errUndecodable
}

// validDate is the time a calendar date names, false where Python's datetime refuses it.
func validDate(year, month, day, hour, minute, second, nanos int) (time.Time, bool) {
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59 || second > 59 ||
		hour < 0 || minute < 0 || second < 0 || nanos < 0 || nanos >= 1e9 {
		return time.Time{}, false
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, nanos, time.UTC)
	if t.Day() != day {
		return time.Time{}, false
	}
	return t, true
}

// DecodeTagValue is the Go value of a tag's raw bytes, by its software datatype, as
// s7commplus values.decode reads them: bool; int64 for signed integers (and OB_*),
// uint64 for unsigned ones and bit strings (and the other system types); float32
// (REAL) or float64 (LREAL); string (CHAR, WCHAR, STRING, WSTRING; single-byte types
// as Latin-1); time.Time in UTC for DATE, DATE_AND_TIME and LDT, which store no time
// zone; time.Duration for TIME, LTIME and S5TIME; TimeOfDay for TIME_OF_DAY and LTOD.
// Unlike s7commplus, nanosecond types keep their nanoseconds. Bytes of the wrong
// length or outside the type's range are returned unchanged, as []byte.
func DecodeTagValue(softDatatype byte, raw []byte) any {
	v, err := decodeTagValue(softDatatype, raw)
	if err != nil {
		return append([]byte(nil), raw...)
	}
	return v
}

func asInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int8:
		return int64(x), true
	case int16:
		return int64(x), true
	case int32:
		return int64(x), true
	case int64:
		return x, true
	case uint8:
		return int64(x), true
	case uint16:
		return int64(x), true
	case uint32:
		return int64(x), true
	case uint:
		if uint64(x) > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	case uint64:
		if x > math.MaxInt64 {
			return 0, false
		}
		return int64(x), true
	}
	return 0, false
}

func isInteger(v any) bool {
	switch v.(type) {
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return true
	}
	return false
}

func softName(soft byte) string {
	names := map[byte]string{
		SoftBool: "BOOL", SoftByte: "BYTE", SoftChar: "CHAR", SoftWord: "WORD", SoftInt: "INT", SoftDWord: "DWORD",
		SoftDInt: "DINT", SoftReal: "REAL", SoftDate: "DATE", SoftTimeOfDay: "TIMEOFDAY", SoftTime: "TIME",
		SoftS5Time: "S5TIME", SoftDateAndTime: "DATEANDTIME", SoftString: "STRING", SoftBBool: "BBOOL",
		SoftLReal: "LREAL", SoftULInt: "ULINT", SoftLInt: "LINT", SoftLWord: "LWORD", SoftUSInt: "USINT",
		SoftUInt: "UINT", SoftUDInt: "UDINT", SoftSInt: "SINT", SoftWChar: "WCHAR", SoftWString: "WSTRING",
		SoftLTime: "LTIME", SoftLTOD: "LTOD", SoftLDT: "LDT", SoftDTL: "DTL",
	}
	if n, ok := names[soft]; ok {
		return n
	}
	return fmt.Sprintf("softdatatype %d", soft)
}

// ValueTypeError is a value of the wrong Go type for a tag.
type ValueTypeError struct{ Message string }

func (e *ValueTypeError) Error() string { return "s7commplus: " + e.Message }

func typeErr(format string, args ...any) error {
	return &ValueTypeError{Message: fmt.Sprintf(format, args...)}
}

func rangeErr(format string, args ...any) error {
	return fmt.Errorf("s7commplus: "+format, args...)
}

// EncodeTagValue is the raw bytes of v for a tag of a software datatype, as s7commplus
// values.encode builds them. It takes what DecodeTagValue returns, and also: 0 or 1 for
// a BOOL; any integer type for integers, and for REAL and LREAL; an integer in the
// type's own unit for time types (milliseconds for TIME, TIME_OF_DAY and S5TIME,
// nanoseconds for LTIME, LTOD and LDT); time.Duration for TIME_OF_DAY and LTOD.
// stringLength is the declared length of a STRING or WSTRING (Symbol.StringLength),
// which they are padded to; 0 (unknown) fails for these two types. A ValueTypeError
// reports a value of the wrong Go type; other errors a value out of range.
func EncodeTagValue(softDatatype byte, v any, stringLength int) ([]byte, error) {
	name := softName(softDatatype)
	soft := softDatatype
	if soft == SoftBool || soft == SoftBBool {
		var bit int64
		switch x := v.(type) {
		case bool:
			if x {
				bit = 1
			}
		default:
			n, ok := asInt(v)
			if !ok {
				if isInteger(v) {
					return nil, rangeErr("%s takes a bool, 0 or 1, got %v", name, v)
				}
				return nil, typeErr("%s takes a bool, got %T", name, v)
			}
			if n != 0 && n != 1 {
				return nil, rangeErr("%s takes a bool, 0 or 1, got %d", name, n)
			}
			bit = n
		}
		return []byte{byte(bit)}, nil
	}
	if t, ok := integerTypes[soft]; ok {
		if !isInteger(v) {
			return nil, typeErr("%s takes an integer, got %T", name, v)
		}
		out := make([]byte, 8)
		var u uint64
		if x, ok := v.(uint64); ok {
			u = x
			if x > math.MaxInt64 && (t.signed || t.width < 8) {
				return nil, rangeErr("%d does not fit a %s", x, name)
			}
		} else if x, ok := v.(uint); ok {
			u = uint64(x)
			if u > math.MaxInt64 && (t.signed || t.width < 8) {
				return nil, rangeErr("%d does not fit a %s", x, name)
			}
		} else {
			n, _ := asInt(v)
			bits := uint(8 * t.width)
			if t.signed {
				if bits < 64 && (n < -(1<<(bits-1)) || n >= 1<<(bits-1)) {
					return nil, rangeErr("%d does not fit a %s", n, name)
				}
			} else if n < 0 || (bits < 64 && n >= 1<<bits) {
				return nil, rangeErr("%d does not fit a %s", n, name)
			}
			u = uint64(n)
		}
		binary.BigEndian.PutUint64(out, u)
		return out[8-t.width:], nil
	}
	switch soft {
	case SoftReal, SoftLReal:
		var f float64
		switch x := v.(type) {
		case float32:
			f = float64(x)
		case float64:
			f = x
		default:
			if !isInteger(v) {
				return nil, typeErr("%s takes a float, got %T", name, v)
			}
			if n, ok := asInt(v); ok {
				f = float64(n)
			} else {
				f = float64(v.(uint64))
			}
		}
		if soft == SoftReal {
			if !math.IsInf(f, 0) && !math.IsNaN(f) && math.Abs(f) > math.MaxFloat32 && math.IsInf(float64(float32(f)), 0) {
				return nil, rangeErr("%v does not fit a REAL", f)
			}
			return binary.BigEndian.AppendUint32(nil, math.Float32bits(float32(f))), nil
		}
		return binary.BigEndian.AppendUint64(nil, math.Float64bits(f)), nil
	case SoftChar, SoftWChar:
		s, ok := v.(string)
		if !ok || utf8.RuneCountInString(s) != 1 {
			return nil, typeErr("%s takes a one-character string, got %#v", name, v)
		}
		r, _ := utf8.DecodeRuneInString(s)
		if soft == SoftChar {
			if r > 0xff {
				return nil, rangeErr("%q cannot be stored in a CHAR", s)
			}
			return []byte{byte(r)}, nil
		}
		if r > 0xffff || (r >= 0xD800 && r < 0xE000) {
			return nil, rangeErr("%q cannot be stored in a WCHAR", s)
		}
		return binary.BigEndian.AppendUint16(nil, uint16(r)), nil
	case SoftString, SoftWString:
		s, ok := v.(string)
		if !ok {
			return nil, typeErr("%s takes a string, got %T", name, v)
		}
		wide := soft == SoftWString
		limit := stringMax
		if wide {
			limit = wstringMax
		}
		if stringLength == 0 {
			return nil, rangeErr("a %s is written with its declared length, which is unknown (string length 0)", name)
		}
		if stringLength < 1 || stringLength > limit {
			return nil, rangeErr("a %s is declared with 1 to %d characters, got %d", name, limit, stringLength)
		}
		var chars []byte
		length := 0
		for _, r := range s {
			if !wide {
				if r > 0xff {
					return nil, rangeErr("%q cannot be stored in a STRING", s)
				}
				chars = append(chars, byte(r))
				length++
				continue
			}
			if r >= 0xD800 && r < 0xE000 {
				return nil, rangeErr("%q cannot be stored in a WSTRING", s)
			}
			for _, u := range utf16.Encode([]rune{r}) {
				chars = binary.BigEndian.AppendUint16(chars, u)
				length++
			}
		}
		if length > stringLength {
			return nil, rangeErr("%s[%d] holds at most %d characters, got %d", name, stringLength, stringLength, length)
		}
		var out []byte
		if wide {
			out = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, uint16(stringLength)), uint16(length))
			out = append(out, chars...)
			return append(out, make([]byte, 2*(stringLength-length))...), nil
		}
		out = append([]byte{byte(stringLength), byte(length)}, chars...)
		return append(out, make([]byte, stringLength-length)...), nil
	case SoftDate:
		t, ok := v.(time.Time)
		if !ok {
			return nil, typeErr("DATE takes a time.Time, got %T", v)
		}
		y, m, d := t.Date()
		days := int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Sub(epoch1990).Hours() / 24)
		if t.Hour() != 0 || t.Minute() != 0 || t.Second() != 0 || t.Nanosecond() != 0 {
			return nil, rangeErr("DATE holds a date only, got %s", t)
		}
		if days < 0 || days > dateMaxDays {
			return nil, rangeErr("DATE holds 1990-01-01 to 2168-12-31, got %s", t.Format("2006-01-02"))
		}
		return binary.BigEndian.AppendUint16(nil, uint16(days)), nil
	case SoftTime, SoftLTime, SoftS5Time:
		var amount int64
		switch x := v.(type) {
		case time.Duration:
			if soft == SoftLTime {
				amount = int64(x)
			} else {
				if x%time.Millisecond != 0 {
					return nil, rangeErr("%s holds whole milliseconds, got %s", name, x)
				}
				amount = int64(x / time.Millisecond)
			}
		default:
			n, ok := asInt(v)
			if !ok {
				if isInteger(v) {
					return nil, rangeErr("%v does not fit a %s", v, name)
				}
				return nil, typeErr("%s takes a time.Duration or an integer, got %T", name, v)
			}
			amount = n
		}
		switch soft {
		case SoftTime:
			if amount < math.MinInt32 || amount > math.MaxInt32 {
				return nil, rangeErr("%d does not fit a TIME", amount)
			}
			return binary.BigEndian.AppendUint32(nil, uint32(int32(amount))), nil
		case SoftLTime:
			return binary.BigEndian.AppendUint64(nil, uint64(amount)), nil
		}
		for i, base := range s5Bases {
			if amount >= 0 && amount%base == 0 && amount/base <= 999 {
				count := amount / base
				return binary.BigEndian.AppendUint16(nil, uint16(i<<12)|uint16(count/100)<<8|uint16(toBCD(int(count%100)))), nil
			}
		}
		return nil, rangeErr("S5TIME cannot hold %d ms (0 to 9990 s, in steps of its time base)", amount)
	case SoftTimeOfDay, SoftLTOD:
		nanos := soft == SoftLTOD
		var amount int64
		var d time.Duration
		isDuration := false
		switch x := v.(type) {
		case TimeOfDay:
			d, isDuration = time.Duration(x), true
		case time.Duration:
			d, isDuration = x, true
		default:
			n, ok := asInt(v)
			if !ok {
				if isInteger(v) {
					return nil, rangeErr("%s must be within one day, got %v", name, v)
				}
				return nil, typeErr("%s takes a TimeOfDay, time.Duration or integer, got %T", name, v)
			}
			amount = n
		}
		if isDuration {
			if nanos {
				amount = int64(d)
			} else {
				if d%time.Millisecond != 0 {
					return nil, rangeErr("TIME_OF_DAY holds whole milliseconds, got %s", d)
				}
				amount = int64(d / time.Millisecond)
			}
		}
		limit := int64(msPerDay)
		if nanos {
			limit = nsPerDay
		}
		if amount < 0 || amount >= limit {
			return nil, rangeErr("%s must be within one day, got %d", name, amount)
		}
		if nanos {
			return binary.BigEndian.AppendUint64(nil, uint64(amount)), nil
		}
		return binary.BigEndian.AppendUint32(nil, uint32(amount)), nil
	case SoftLDT:
		var amount int64
		switch x := v.(type) {
		case time.Time:
			if x.Before(time.Unix(0, 0)) || x.After(time.Unix(0, math.MaxInt64)) {
				return nil, rangeErr("LDT holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got %s", x)
			}
			amount = x.UnixNano()
		default:
			n, ok := asInt(v)
			if !ok {
				if isInteger(v) {
					return nil, rangeErr("LDT holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got %v", v)
				}
				return nil, typeErr("LDT takes a time.Time or an integer, got %T", v)
			}
			amount = n
		}
		if amount < 0 {
			return nil, rangeErr("LDT holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got %d", amount)
		}
		return binary.BigEndian.AppendUint64(nil, uint64(amount)), nil
	case SoftDateAndTime:
		t, ok := v.(time.Time)
		if !ok {
			return nil, typeErr("DATE_AND_TIME takes a time.Time, got %T", v)
		}
		t = t.UTC()
		if t.Year() < 1990 || t.Year() > 2089 {
			return nil, rangeErr("DATE_AND_TIME holds 1990 to 2089, got %d", t.Year())
		}
		if t.Nanosecond()%1_000_000 != 0 {
			return nil, rangeErr("DATE_AND_TIME holds whole milliseconds, got %s", t)
		}
		ms := t.Nanosecond() / 1_000_000
		weekday := int(t.Weekday()) + 1 // 1 = Sunday
		out := []byte{
			toBCD(t.Year() % 100), toBCD(int(t.Month())), toBCD(t.Day()), toBCD(t.Hour()), toBCD(t.Minute()),
			toBCD(t.Second()), toBCD(ms / 10),
		}
		return append(out, byte(ms%10)<<4|byte(weekday)), nil
	}
	return nil, typeErr("writing %s values is not supported", name)
}

// pathStep is a member name or an array index (one number per dimension).
type pathStep struct {
	member  string
	indices []int
}

func (s pathStep) isIndex() bool { return s.indices != nil }

func (s pathStep) key() string {
	if !s.isIndex() {
		return "." + s.member
	}
	parts := make([]string, len(s.indices))
	for i, n := range s.indices {
		parts[i] = strconv.Itoa(n)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

var memberToken = regexp.MustCompile(`^(?:\.([^.\[\]]+)|\[(-?\d+(?:,-?\d+)*)\])`)

// memberPath splits the part of name after prefix into member names and indices.
func memberPath(prefix, name string) ([]pathStep, error) {
	rest := name[len(prefix):]
	var path []pathStep
	for rest != "" {
		m := memberToken.FindStringSubmatch(rest)
		if m == nil {
			return nil, fmt.Errorf("cannot split %q below %q", name, prefix)
		}
		if m[1] != "" {
			path = append(path, pathStep{member: m[1]})
		} else {
			var idx []int
			for _, part := range strings.Split(m[2], ",") {
				n, err := strconv.Atoi(part)
				if err != nil {
					return nil, fmt.Errorf("cannot split %q below %q", name, prefix)
				}
				idx = append(idx, n)
			}
			path = append(path, pathStep{indices: idx})
		}
		rest = rest[len(m[0]):]
	}
	return path, nil
}

func isMember(prefix, name string) bool {
	return len(name) > len(prefix) && strings.HasPrefix(name, prefix) && strings.ContainsRune(".[", rune(name[len(prefix)]))
}

// LeafValue is a decoded leaf of a struct or array, by its full name.
type LeafValue struct {
	Name  string
	Value any
}

// node is a struct or array under construction: children by step key, in order.
type node struct {
	keys     []string
	steps    []pathStep
	children map[string]any
}

func newNode() *node { return &node{children: map[string]any{}} }

func (n *node) set(step pathStep, v any) {
	k := step.key()
	if _, ok := n.children[k]; !ok {
		n.keys = append(n.keys, k)
		n.steps = append(n.steps, step)
	}
	n.children[k] = v
}

var dtlMembers = []string{"YEAR", "MONTH", "DAY", "WEEKDAY", "HOUR", "MINUTE", "SECOND", "NANOSECOND"}

func finish(v any) any {
	n, ok := v.(*node)
	if !ok {
		return v
	}
	allIndices := len(n.steps) > 0
	for _, s := range n.steps {
		if !s.isIndex() {
			allIndices = false
		}
	}
	if allIndices {
		type element struct {
			indices []int
			value   any
		}
		elements := make([]element, len(n.steps))
		for i, s := range n.steps {
			elements[i] = element{s.indices, finish(n.children[n.keys[i]])}
		}
		var nest func([]element) []any
		nest = func(es []element) []any {
			sort.SliceStable(es, func(i, j int) bool { return lessIndices(es[i].indices, es[j].indices) })
			one := true
			for _, e := range es {
				if len(e.indices) != 1 {
					one = false
				}
			}
			if one {
				out := make([]any, len(es))
				for i, e := range es {
					out[i] = e.value
				}
				return out
			}
			var firsts []int
			groups := map[int][]element{}
			for _, e := range es {
				if _, seen := groups[e.indices[0]]; !seen {
					firsts = append(firsts, e.indices[0])
				}
				groups[e.indices[0]] = append(groups[e.indices[0]], element{e.indices[1:], e.value})
			}
			sort.Ints(firsts)
			out := make([]any, len(firsts))
			for i, f := range firsts {
				out[i] = nest(groups[f])
			}
			return out
		}
		return nest(elements)
	}
	members := make(map[string]any, len(n.keys))
	for i, s := range n.steps {
		k := s.member
		if s.isIndex() {
			k = s.key()
		}
		members[k] = finish(n.children[n.keys[i]])
	}
	if len(members) == len(dtlMembers) {
		isDTL := true
		for _, m := range dtlMembers {
			if _, ok := members[m]; !ok {
				isDTL = false
			}
		}
		if isDTL {
			if t, ok := dtlTime(members); ok {
				return t
			}
		}
	}
	return members
}

func lessIndices(a, b []int) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

func dtlTime(m map[string]any) (time.Time, bool) {
	var f [7]int64
	for i, name := range []string{"YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND", "NANOSECOND"} {
		var n int64
		switch x := m[name].(type) {
		case uint64:
			if x > math.MaxInt64 {
				return time.Time{}, false
			}
			n = int64(x)
		case int64:
			n = x
		default:
			return time.Time{}, false
		}
		f[i] = n
	}
	if f[6] < 0 || f[6] >= 1e9 || f[0] > 9999 {
		return time.Time{}, false
	}
	// Python's datetime keeps microseconds; the PLC's nanoseconds are kept here.
	return validDate(int(f[0]), int(f[1]), int(f[2]), int(f[3]), int(f[4]), int(f[5]), int(f[6]))
}

// AssembleValue builds the struct (map[string]any keyed by member name) or array
// ([]any in index order, nested per dimension) at prefix from its decoded leaves, as
// s7commplus values.assemble does. A struct whose members are exactly a DTL's becomes
// a time.Time in UTC (one with an invalid date stays a map).
func AssembleValue(prefix string, leaves []LeafValue) (any, error) {
	root := newNode()
	for _, leaf := range leaves {
		path, err := memberPath(prefix, leaf.Name)
		if err != nil {
			return nil, err
		}
		if len(path) == 0 {
			return nil, fmt.Errorf("%q is not inside %q", leaf.Name, prefix)
		}
		n := root
		for _, step := range path[:len(path)-1] {
			child, ok := n.children[step.key()]
			if !ok {
				child = newNode()
				n.set(step, child)
			}
			next, isNode := child.(*node)
			if !isNode {
				return nil, fmt.Errorf("%q nests below the leaf %q", leaf.Name, step.key())
			}
			n = next
		}
		last := path[len(path)-1]
		if _, ok := n.children[last.key()]; ok {
			return nil, fmt.Errorf("%q names a leaf twice or below another leaf", leaf.Name)
		}
		n.set(last, leaf.Value)
	}
	return finish(root), nil
}

// dtlMemberValues are a DTL's members for t (s7commplus values._dtl_members).
func dtlMemberValues(t time.Time) (map[string]any, error) {
	t = t.UTC()
	if t.Before(time.Unix(0, 0)) || t.After(time.Unix(0, math.MaxInt64)) {
		return nil, rangeErr("DTL holds 1970-01-01 to 2262-04-11 23:47:16.854775807, got %s", t)
	}
	return map[string]any{
		"YEAR": int64(t.Year()), "MONTH": int64(t.Month()), "DAY": int64(t.Day()), "WEEKDAY": int64(t.Weekday()) + 1,
		"HOUR": int64(t.Hour()), "MINUTE": int64(t.Minute()), "SECOND": int64(t.Second()), "NANOSECOND": int64(t.Nanosecond()),
	}, nil
}

func renderPath(path []pathStep) string {
	var b strings.Builder
	for _, s := range path {
		b.WriteString(s.key())
	}
	return b.String()
}

// SplitValue maps v for the struct or array at prefix onto its leaf names, the inverse
// of AssembleValue: a map[string]any may give only some members (the others are not
// written) but no unknown ones; a slice must give every element of its array (nested
// slices for a multi-dimensional one). A time.Time is taken for a DTL, and only for a
// DTL.
func SplitValue(prefix string, v any, leafNames []string) (map[string]any, error) {
	paths := make([][]pathStep, len(leafNames))
	children := map[string][]pathStep{}
	for i, name := range leafNames {
		path, err := memberPath(prefix, name)
		if err != nil {
			return nil, err
		}
		paths[i] = path
		for depth, step := range path {
			here := renderPath(path[:depth])
			known := false
			for _, k := range children[here] {
				if k.key() == step.key() {
					known = true
				}
			}
			if !known {
				children[here] = append(children[here], step)
			}
		}
	}
	checked := map[string]bool{}
	result := map[string]any{}
	for i, name := range leafNames {
		path := paths[i]
		current := v
		given := true
		for depth, step := range path {
			here := renderPath(path[:depth])
			where := prefix + here
			if t, ok := current.(time.Time); ok && isDTLStep(children[here]) {
				m, err := dtlMemberValues(t)
				if err != nil {
					return nil, err
				}
				current = m
			}
			switch x := current.(type) {
			case map[string]any:
				if !checked[here] {
					for k := range x {
						if !hasChild(children[here], k) {
							return nil, rangeErr("%s has no member or element %q", where, k)
						}
					}
					checked[here] = true
				}
				k := step.member
				if step.isIndex() {
					k = step.key()
				}
				child, ok := x[k]
				if !ok && step.isIndex() && len(step.indices) == 1 {
					child, ok = x[strconv.Itoa(step.indices[0])]
				}
				if !ok {
					given = false
				}
				current = child
			case []any:
				if !step.isIndex() {
					return nil, typeErr("%s is a struct; give a map[string]any, got %T", where, current)
				}
				element, err := pickElement(x, step.indices, children[here], where)
				if err != nil {
					return nil, err
				}
				current = element
			default:
				if step.isIndex() {
					return nil, typeErr("%s is an array; give a []any, got %T", where, current)
				}
				return nil, typeErr("%s is a struct; give a map[string]any, got %T", where, current)
			}
			if !given {
				break
			}
		}
		if given {
			result[name] = current
		}
	}
	return result, nil
}

func isDTLStep(steps []pathStep) bool {
	if len(steps) != len(dtlMembers) {
		return false
	}
	for _, m := range dtlMembers {
		if !hasChild(steps, m) {
			return false
		}
	}
	return true
}

// hasChild says whether a map key names one of the steps: a member name, an index as
// "[i,j]", or a one-dimensional index as "i".
func hasChild(steps []pathStep, key string) bool {
	for _, s := range steps {
		if (!s.isIndex() && s.member == key) || (s.isIndex() && s.key() == key) ||
			(s.isIndex() && len(s.indices) == 1 && strconv.Itoa(s.indices[0]) == key) {
			return true
		}
	}
	return false
}

func pickElement(list []any, step []int, known []pathStep, where string) (any, error) {
	var current any = list
	for dim, index := range step {
		seen := map[int]bool{}
		var values []int
		for _, k := range known {
			if len(k.indices) > dim && equalInts(k.indices[:dim], step[:dim]) && !seen[k.indices[dim]] {
				seen[k.indices[dim]] = true
				values = append(values, k.indices[dim])
			}
		}
		sort.Ints(values)
		l, ok := current.([]any)
		if !ok {
			return nil, typeErr("%s dimension %d must be a []any, got %T", where, dim+1, current)
		}
		if len(l) != len(values) {
			return nil, rangeErr("%s dimension %d has %d elements, got %d", where, dim+1, len(values), len(l))
		}
		at := sort.SearchInts(values, index)
		current = l[at]
	}
	return current, nil
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// valuePlan is a requested name and its leaf symbols: the symbol itself for a leaf.
type valuePlan struct {
	name   string
	leaf   bool
	leaves []Symbol
}

func (c *Client) planValues(names []string, write bool) ([]valuePlan, error) {
	plans := make([]valuePlan, len(names))
	match := func(r *tagRoot) bool {
		return slices.ContainsFunc(names, func(name string) bool { return inRoot(name, r.name) })
	}
	err := c.withTags(write, match, func(t *tagCatalog, roots []*tagRoot) error {
		for i, name := range names {
			plans[i] = valuePlan{name: name}
			for _, r := range roots {
				if !inRoot(name, r.name) {
					continue
				}
				for _, s := range t.symbolsOf(r) {
					if s.Name == name {
						plans[i].leaf, plans[i].leaves = true, []Symbol{s}
						break
					}
					if isMember(name, s.Name) {
						plans[i].leaves = append(plans[i].leaves, s)
					}
				}
				if plans[i].leaf {
					break
				}
			}
			if len(plans[i].leaves) == 0 {
				return fmt.Errorf("s7commplus: %q is neither a tag nor a struct or array of the PLC program", name)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return plans, nil
}

// ReadValues reads tags, structs or arrays by name as Go values, all their leaves in
// one batch (split over several requests when large): a leaf gives DecodeTagValue's
// value, a struct a map[string]any, an array a []any (see AssembleValue). A PLC error
// for any leaf fails the call.
func (c *Client) ReadValues(names []string) (values []any, err error) {
	err = c.autoRetry(func() error { values, err = c.readValues(names); return err })
	return values, err
}

func (c *Client) readValues(names []string) ([]any, error) {
	plans, err := c.planValues(names, false)
	if err != nil {
		return nil, err
	}
	var addresses []Address
	for _, p := range plans {
		for _, s := range p.leaves {
			addresses = append(addresses, s.Address())
		}
	}
	results, err := c.readMulti(addresses)
	if err != nil {
		return nil, err
	}
	out := make([]any, len(plans))
	at := 0
	for i, p := range plans {
		leaves := make([]LeafValue, len(p.leaves))
		for j, s := range p.leaves {
			r := results[at]
			at++
			if r.Err != nil {
				return nil, fmt.Errorf("%s: %w", s.Name, r.Err)
			}
			leaves[j] = LeafValue{s.Name, DecodeTagValue(s.SoftDatatype, r.Value.Bytes())}
		}
		if p.leaf {
			out[i] = leaves[0].Value
			continue
		}
		if out[i], err = AssembleValue(p.name, leaves); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ReadValue reads one tag, struct or array by name; see ReadValues.
func (c *Client) ReadValue(name string) (any, error) {
	var values []any
	err := c.autoRetry(func() (err error) { values, err = c.readValues([]string{name}); return err })
	if err != nil {
		return nil, err
	}
	return values[0], nil
}

// WriteValues writes Go values to tags, structs or arrays by name. It takes what
// ReadValues returns; a map for a struct may give only some members. Every leaf is
// encoded before anything is sent; the leaves then go as one batch, split over several
// requests when large, so a large batch is not atomic.
func (c *Client) WriteValues(values map[string]any) error {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	plans, err := c.planValues(names, true)
	if err != nil {
		return err
	}
	var items []WriteItem
	for _, p := range plans {
		assigned := map[string]any{p.name: values[p.name]}
		if !p.leaf {
			leafNames := make([]string, len(p.leaves))
			for i, s := range p.leaves {
				leafNames[i] = s.Name
			}
			if assigned, err = SplitValue(p.name, values[p.name], leafNames); err != nil {
				return err
			}
		}
		for _, s := range p.leaves {
			v, ok := assigned[s.Name]
			if !ok {
				continue
			}
			raw, err := EncodeTagValue(s.SoftDatatype, v, s.StringLength)
			if err != nil {
				return fmt.Errorf("%s: %w", s.Name, err)
			}
			value, err := tagPValue(s.SoftDatatype, raw)
			if err != nil {
				return fmt.Errorf("%s: %w", s.Name, err)
			}
			items = append(items, WriteItem{Address: s.Address(), Value: value})
		}
	}
	return c.WriteMulti(items)
}

// WriteValue writes one tag, struct or array by name; see WriteValues.
func (c *Client) WriteValue(name string, v any) error {
	return c.WriteValues(map[string]any{name: v})
}
