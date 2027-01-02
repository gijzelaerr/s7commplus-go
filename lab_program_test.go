package s7commplus

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// labReplies are replies of real CPUs (testdata/lab_program.json), by CPU and what they are.
func labReplies(t *testing.T) map[string][]byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/lab_program.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Replies []struct{ CPU, What, Hex string }
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, r := range file.Replies {
		out[r.CPU+" "+r.What] = mustHex(t, r.Hex)
	}
	return out
}

func TestLabCPUVariables(t *testing.T) {
	replies := labReplies(t)
	for _, tc := range []struct {
		name string
		kind byte
		want string
	}{
		{"CPU 1511-1 PN limits and what is free", 1, "250/2000/524288/-/-/-/-/-"},
		{"CPU 1211C limits", 1, "40/400/102400/-/50/50/-/-"},
		{"CPU 1211C cycle time", 0, "1000000/1000000/2000000/0/150000000"},
	} {
		got, err := oracleCPUVariables(append([]byte{tc.kind}, replies[tc.name]...))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		} else if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
	for cpu, want := range map[string]string{
		"CPU 1211C":     "1048576:250183/76800:28801/-/-/14336:1656",
		"CPU 1511-1 PN": "4204544",
	} {
		values, err := variablesFromReply(replies[cpu+" memory"], len(memoryVariables), "read")
		if err != nil {
			t.Fatal(err)
		}
		card, err := variablesFromReply(replies[cpu+" memory card"], len(memoryCardVariables), "")
		if err != nil {
			t.Fatal(err)
		}
		u := memoryUsageOf(values, card)
		got := joined([]*MemoryArea{u.Load, u.Work, u.Code, u.Data, u.Retain}, "/", func(a *MemoryArea) string {
			if a == nil {
				return "-"
			}
			return fmt.Sprintf("%d:%d", a.Total, a.Used)
		})
		if !strings.HasPrefix(got, want) {
			t.Errorf("memory of %s: %s, want %s", cpu, got, want)
		}
	}
}

// An S7-1500 sends its languages as an array with the flags 0x20, an S7-1200 only as the
// objects of their texts.
func TestLabLanguagesAndTraces(t *testing.T) {
	replies := labReplies(t)
	for cpu, want := range map[string][]uint32{"CPU 1211C": {1031}, "CPU 1511-1 PN": {1031, 1033}} {
		items, err := exploreItemsChecked(replies[cpu+" languages"])
		if err != nil {
			t.Fatal(err)
		}
		if got, err := parseLanguages(items); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("languages of %s: %v %v, want %v", cpu, got, err, want)
		}
	}
	items, err := exploreItemsChecked(replies["CPU 1511-1 PN trace jobs"])
	if err != nil {
		t.Fatal(err)
	}
	if traces, err := parseTraces(items); err != nil || len(traces) != 0 {
		t.Errorf("traces of a CPU without any: %v %v", traces, err)
	}
}

func TestTextListsInAlarmTexts(t *testing.T) {
	lists := &TextLists{
		Lists: []TextList{
			{Number: 2, LanguageID: 1031, Texts: []TextListEntry{{4, "STOP"}, {8, "RUN @1%d@"}}},
			{Number: 3, Texts: []TextListEntry{{8, "@1%t#3@"}}},
		},
		Names: []TextListName{{"Modes", 2}},
	}
	values := []Value{{Kind: KindScalar, Datatype: TypeBlob, BlobRoot: 0x02000004, Raw: []byte{0, 8}}}
	for text, want := range map[string]string{
		"@1%t#2K@ @1%t#Modes@":  "@1%t#2K@ @1%t#Modes@",
		"@0%t#2K@, @0%t#Modes@": "RUN @1%d@, RUN @1%d@",
		"@0%t#9@":               "@0%t#9@",
		"@0%04x@ @0%99999d@":    "0008 @0%99999d@",
	} {
		if got := fillAlarmText(text, values, lists, 1031); got != want {
			t.Errorf("%q is %q, want %q", text, got, want)
		}
	}
	// A list whose text uses the list itself ends at the greatest depth.
	lists.Lists[1].Texts[0].Text = "@0%t#3@"
	if got := fillAlarmText("@0%t#3@", values, lists, 1031); got != "@0%t#3@" {
		t.Errorf("a list in itself: %q", got)
	}
}

func TestInflateLimit(t *testing.T) {
	// A fixed block of one literal and 200 copies of it.
	if out, _, _, err := inflateLimited([]byte{0x4b, 0x4c, 0x1c, 0x05, 0xc3, 0x0c, 0x00}, nil, 1<<20); err != nil {
		t.Fatalf("%d bytes, %v", len(out), err)
	}
	if _, _, _, err := inflateLimited([]byte{0x4b, 0x4c, 0x1c, 0x05, 0xc3, 0x0c, 0x00}, nil, 2); err == nil {
		t.Fatal("an output over the limit is not refused")
	}
}
