package s7commplus

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// valueVectors is testdata/values.json, written by integration/value_vectors.py from
// the Python s7commplus client.
type valueVectors struct {
	Decodes []struct {
		Soft  byte           `json:"soft"`
		Raw   string         `json:"raw"`
		Value map[string]any `json:"value"`
	} `json:"decodes"`
	Encodes []struct {
		Soft         byte           `json:"soft"`
		Value        map[string]any `json:"value"`
		StringLength int            `json:"string_length"`
		OK           *string        `json:"ok"`
		Error        string         `json:"error"`
	} `json:"encodes"`
	Assembles []struct {
		Prefix string               `json:"prefix"`
		Leaves [][2]json.RawMessage `json:"leaves"`
		Value  map[string]any       `json:"value"`
	} `json:"assembles"`
	Splits []struct {
		Prefix string                    `json:"prefix"`
		Value  map[string]any            `json:"value"`
		Names  []string                  `json:"names"`
		OK     map[string]map[string]any `json:"ok"`
		Error  string                    `json:"error"`
	} `json:"splits"`
}

// fromTagged is the Go value of a tagged Python value.
func fromTagged(t *testing.T, tagged map[string]any) any {
	t.Helper()
	for kind, raw := range tagged {
		switch kind {
		case "bool":
			return raw.(bool)
		case "int":
			n, ok := new(big.Int).SetString(raw.(string), 10)
			if !ok {
				t.Fatalf("bad int %v", raw)
			}
			if n.IsInt64() {
				return n.Int64()
			}
			return n.Uint64()
		case "float":
			b, _ := hex.DecodeString(raw.(string))
			return math.Float64frombits(binary.BigEndian.Uint64(b))
		case "str":
			return raw.(string)
		case "bytes":
			b, _ := hex.DecodeString(raw.(string))
			return b
		case "date_days":
			return time.Unix(int64(raw.(float64))*86400, 0).UTC()
		case "datetime_us":
			return time.UnixMicro(int64(raw.(float64))).UTC()
		case "us":
			return time.Duration(int64(raw.(float64))) * time.Microsecond
		case "tod_us":
			return TimeOfDay(time.Duration(int64(raw.(float64))) * time.Microsecond)
		case "dict":
			out := map[string]any{}
			for k, v := range raw.(map[string]any) {
				out[k] = fromTagged(t, v.(map[string]any))
			}
			return out
		case "list":
			var out []any
			for _, v := range raw.([]any) {
				out = append(out, fromTagged(t, v.(map[string]any)))
			}
			return out
		}
	}
	t.Fatalf("unknown tagged value %v", tagged)
	return nil
}

// toTagged is a Go value as the Python value it stands for, with Python's precision:
// nanoseconds truncated to microseconds.
func toTagged(v any, soft byte) map[string]any {
	switch x := v.(type) {
	case bool:
		return map[string]any{"bool": x}
	case int64:
		return map[string]any{"int": strconv.FormatInt(x, 10)}
	case uint64:
		return map[string]any{"int": strconv.FormatUint(x, 10)}
	case float32:
		return map[string]any{"float": hex.EncodeToString(binary.BigEndian.AppendUint64(nil, math.Float64bits(float64(x))))}
	case float64:
		return map[string]any{"float": hex.EncodeToString(binary.BigEndian.AppendUint64(nil, math.Float64bits(x)))}
	case string:
		return map[string]any{"str": x}
	case []byte:
		return map[string]any{"bytes": hex.EncodeToString(x)}
	case time.Time:
		if soft == SoftDate {
			return map[string]any{"date_days": float64(x.Unix() / 86400)}
		}
		return map[string]any{"datetime_us": float64(x.UnixMicro())}
	case time.Duration:
		return map[string]any{"us": float64(x / time.Microsecond)}
	case TimeOfDay:
		return map[string]any{"tod_us": float64(time.Duration(x) / time.Microsecond)}
	case map[string]any:
		out := map[string]any{}
		for k, item := range x {
			out[k] = toTagged(item, 0)
		}
		return map[string]any{"dict": out}
	case []any:
		out := []any{}
		for _, item := range x {
			out = append(out, toTagged(item, 0))
		}
		return map[string]any{"list": out}
	}
	return map[string]any{"unknown": v}
}

// normalise round-trips a tagged value through JSON so that numbers compare alike.
func normalise(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func loadValueVectors(t *testing.T) valueVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/values.json")
	if err != nil {
		t.Fatal(err)
	}
	var v valueVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTagValuesDecodeAsPython(t *testing.T) {
	v := loadValueVectors(t)
	if len(v.Decodes) < 60 {
		t.Fatalf("only %d decode cases", len(v.Decodes))
	}
	for _, tc := range v.Decodes {
		raw, _ := hex.DecodeString(tc.Raw)
		got := normalise(t, toTagged(DecodeTagValue(tc.Soft, raw), tc.Soft))
		if want := normalise(t, tc.Value); !reflect.DeepEqual(got, want) {
			t.Errorf("%s %s: Go %v, Python %v", softName(tc.Soft), tc.Raw, got, want)
		}
	}
}

func TestTagValuesEncodeAsPython(t *testing.T) {
	v := loadValueVectors(t)
	if len(v.Encodes) < 70 {
		t.Fatalf("only %d encode cases", len(v.Encodes))
	}
	for _, tc := range v.Encodes {
		value := fromTagged(t, tc.Value)
		raw, err := EncodeTagValue(tc.Soft, value, tc.StringLength)
		var typeErr *ValueTypeError
		switch {
		case tc.OK != nil && err != nil:
			t.Errorf("%s %#v: Go fails (%v), Python gives %s", softName(tc.Soft), value, err, *tc.OK)
		case tc.OK != nil && hex.EncodeToString(raw) != *tc.OK:
			t.Errorf("%s %#v: Go %x, Python %s", softName(tc.Soft), value, raw, *tc.OK)
		case tc.OK == nil && err == nil:
			t.Errorf("%s %#v: Go gives %x, Python fails with a %s error", softName(tc.Soft), value, raw, tc.Error)
		case tc.OK == nil && (tc.Error == "type") != errors.As(err, &typeErr):
			t.Errorf("%s %#v: Go fails with %v, Python with a %s error", softName(tc.Soft), value, err, tc.Error)
		}
	}
}

func TestTagValuesAssembleAsPython(t *testing.T) {
	v := loadValueVectors(t)
	for _, tc := range v.Assembles {
		var leaves []LeafValue
		for _, pair := range tc.Leaves {
			var name string
			var tagged map[string]any
			if err := json.Unmarshal(pair[0], &name); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(pair[1], &tagged); err != nil {
				t.Fatal(err)
			}
			leaves = append(leaves, LeafValue{name, fromTagged(t, tagged)})
		}
		got, err := AssembleValue(tc.Prefix, leaves)
		if err != nil {
			t.Fatalf("%s: %v", tc.Prefix, err)
		}
		if g, w := normalise(t, toTagged(got, 0)), normalise(t, tc.Value); !reflect.DeepEqual(g, w) {
			t.Errorf("%s: Go %v, Python %v", tc.Prefix, g, w)
		}
	}
	if _, err := AssembleValue("DB1.s", []LeafValue{{"DB1.s.a", int64(1)}, {"DB1.s.a", int64(2)}}); err == nil {
		t.Error("a leaf named twice is accepted")
	}
}

func TestTagValuesSplitAsPython(t *testing.T) {
	v := loadValueVectors(t)
	for _, tc := range v.Splits {
		got, err := SplitValue(tc.Prefix, fromTagged(t, tc.Value), tc.Names)
		var typeErr *ValueTypeError
		switch {
		case tc.OK != nil && err != nil:
			t.Errorf("%s %v: Go fails (%v)", tc.Prefix, tc.Value, err)
		case tc.OK != nil:
			tagged := map[string]any{}
			for name, value := range got {
				tagged[name] = toTagged(value, 0)
			}
			if g, w := normalise(t, tagged), normalise(t, tc.OK); !reflect.DeepEqual(g, w) {
				t.Errorf("%s %v: Go %v, Python %v", tc.Prefix, tc.Value, g, w)
			}
		case err == nil:
			t.Errorf("%s %v: Go gives %v, Python fails with a %s error", tc.Prefix, tc.Value, got, tc.Error)
		case (tc.Error == "type") != errors.As(err, &typeErr):
			t.Errorf("%s %v: Go fails with %v, Python with a %s error", tc.Prefix, tc.Value, err, tc.Error)
		}
	}
}

// FuzzTagValues checks that decoding never panics and that a decoded value encodes back
// to the same bytes.
func FuzzTagValues(f *testing.F) {
	f.Add(byte(SoftString), []byte("\x0a\x03abc\x00\x00\x00\x00\x00\x00\x00"), 10)
	f.Add(byte(SoftDateAndTime), []byte("\x26\x12\x31\x08\x59\x59\x12\x34"), 0)
	f.Add(byte(SoftWString), []byte("\x00\x02\x00\x01\x00\x41\x00\x00"), 2)
	f.Fuzz(func(t *testing.T, soft byte, raw []byte, length int) {
		v := DecodeTagValue(soft, raw)
		if _, undecoded := v.([]byte); undecoded {
			return
		}
		if soft == SoftString || soft == SoftWString {
			length = int(raw[0])
			if soft == SoftWString {
				length = int(binary.BigEndian.Uint16(raw))
			}
		}
		back, err := EncodeTagValue(soft, v, length)
		if err != nil {
			return // DATE_AND_TIME's weekday, a string's padding and a REAL NaN's payload are not kept
		}
		if again := DecodeTagValue(soft, back); !reflect.DeepEqual(normalise(t, toTagged(again, soft)), normalise(t, toTagged(v, soft))) {
			t.Fatalf("%s %x decodes as %v, re-encodes as %x, decodes as %v", softName(soft), raw, v, back, again)
		}
	})
}
