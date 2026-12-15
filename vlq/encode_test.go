package vlq

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// testdata/encode.json holds [kind, value, hex] triples produced by s7commplus's encoders
// (s7commplus/vlq.py at gijzelaerr/s7commplus-python 417562b): edge values around every power of
// two and 200 random values per kind.
func TestEncodersMatchPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/encode.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases [][3]string
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var got []byte
		switch c[0] {
		case "u32":
			v, _ := strconv.ParseUint(c[1], 10, 32)
			got = Uint32(uint32(v))
			if back, n, err := DecodeUint32(got); err != nil || back != uint32(v) || n != len(got) {
				t.Errorf("u32 %s does not decode back", c[1])
			}
		case "u64":
			v, _ := strconv.ParseUint(c[1], 10, 64)
			got = Uint64(v)
			if back, n, err := DecodeUint64(got); err != nil || back != v || n != len(got) {
				t.Errorf("u64 %s does not decode back", c[1])
			}
		case "i32":
			v, _ := strconv.ParseInt(c[1], 10, 32)
			got = Int32(int32(v))
			if back, n, err := DecodeInt32(got); err != nil || back != int32(v) || n != len(got) {
				t.Errorf("i32 %s does not decode back", c[1])
			}
		case "i64":
			v, _ := strconv.ParseInt(c[1], 10, 64)
			got = Int64(v)
			if back, n, err := DecodeInt64(got); err != nil || back != v || n != len(got) {
				t.Errorf("i64 %s does not decode back", c[1])
			}
		}
		if hex.EncodeToString(got) != c[2] {
			t.Errorf("%s %s: got %x, want %s", c[0], c[1], got, c[2])
		}
	}
	if len(cases) < 1000 {
		t.Fatalf("only %d cases", len(cases))
	}
}
