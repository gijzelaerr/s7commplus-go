package s7commplus

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type commentQuery struct {
	Name      string             `json:"name"`
	Languages [][2]string        `json:"languages"`
	Find      *string            `json:"find"`
	FindIn    map[string]*string `json:"find_in"`
}

type commentDescription struct {
	LanguagesPresent []string       `json:"languages_present"`
	Entries          []commentEntry `json:"entries"`
	Queries          []commentQuery `json:"queries"`
}

type commentEntry struct {
	Name  string
	Texts [][2]string
}

func (e *commentEntry) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if err := json.Unmarshal(raw[0], &e.Name); err != nil {
		return err
	}
	return json.Unmarshal(raw[1], &e.Texts)
}

type commentVectors struct {
	Cases []struct {
		commentDescription
		Name        string  `json:"name"`
		Payload     string  `json:"payload"`
		MaxComments int     `json:"max_comments"`
		MaxDepth    int     `json:"max_depth"`
		Error       *string `json:"error"`
	} `json:"cases"`
	Comments []commentDescription `json:"comments"`
}

func pairs(t []CommentText) [][2]string {
	out := [][2]string{}
	for _, x := range t {
		out = append(out, [2]string{x.Language, x.Text})
	}
	return out
}

func optional(s string, ok bool) *string {
	if !ok {
		return nil
	}
	return &s
}

func checkComments(t *testing.T, label string, c *Comments, want commentDescription) {
	t.Helper()
	if !reflect.DeepEqual(append([]string{}, c.LanguagesPresent...), append([]string{}, want.LanguagesPresent...)) {
		t.Errorf("%s: languages %v, want %v", label, c.LanguagesPresent, want.LanguagesPresent)
	}
	var got []commentEntry
	for _, name := range c.Names() {
		got = append(got, commentEntry{name, pairs(c.Texts(name))})
	}
	if len(got) != len(want.Entries) || (len(got) > 0 && !reflect.DeepEqual(got, want.Entries)) {
		t.Errorf("%s: entries\n got %v\nwant %v", label, got, want.Entries)
	}
	for _, q := range want.Queries {
		if l := pairs(c.Languages(q.Name)); !reflect.DeepEqual(l, append([][2]string{}, q.Languages...)) {
			t.Errorf("%s: Languages(%q) = %v, want %v", label, q.Name, l, q.Languages)
		}
		if f := optional(c.Find(q.Name, "")); !reflect.DeepEqual(f, q.Find) {
			t.Errorf("%s: Find(%q) = %v, want %v", label, q.Name, f, q.Find)
		}
		for lang, want := range q.FindIn {
			if f := optional(c.Find(q.Name, lang)); !reflect.DeepEqual(f, want) {
				t.Errorf("%s: Find(%q, %q) = %v, want %v", label, q.Name, lang, f, want)
			}
		}
	}
}

// TestCommentsAgainstPython collects and resolves the program replies of
// testdata/comments.json (integration/comment_vectors.py) and compares with s7commplus.
func TestCommentsAgainstPython(t *testing.T) {
	data, err := os.ReadFile("testdata/comments.json")
	if err != nil {
		t.Fatal(err)
	}
	var v commentVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	dicts, err := LoadZlibDictionaries("testdata/comment_dicts")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range v.Cases {
		payload, err := hex.DecodeString(tc.Payload)
		if err != nil {
			t.Fatal(err)
		}
		collector := NewCommentCollector(dicts)
		err = collector.Add(payload)
		var comments *Comments
		if err == nil {
			comments, err = collector.Resolve(tc.MaxComments, tc.MaxDepth)
		}
		if tc.Error != nil {
			if err == nil {
				t.Errorf("%s: no error, want %q", tc.Name, *tc.Error)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.Name, err)
			continue
		}
		checkComments(t, tc.Name, comments, tc.commentDescription)
	}
	for i, tc := range v.Comments {
		m := newCommentMap()
		for _, e := range tc.Entries {
			var tx texts
			for _, p := range e.Texts {
				tx = append(tx, CommentText{p[0], p[1]})
			}
			m.set(e.Name, tx)
		}
		checkComments(t, "comments "+string(rune('A'+i%26)), newComments(m), tc)
	}
}

func FuzzCommentCollector(f *testing.F) {
	data, err := os.ReadFile("testdata/comments.json")
	if err != nil {
		f.Fatal(err)
	}
	var v commentVectors
	if err := json.Unmarshal(data, &v); err != nil {
		f.Fatal(err)
	}
	for _, tc := range v.Cases {
		payload, _ := hex.DecodeString(tc.Payload)
		f.Add(payload)
	}
	dicts, err := LoadZlibDictionaries("testdata/comment_dicts")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		collector := NewCommentCollector(dicts)
		if collector.Add(payload) != nil {
			return
		}
		comments, err := collector.Resolve(10_000, 16)
		if err != nil {
			return
		}
		for _, name := range comments.Names() {
			comments.Find(name+"[1]", "")
		}
	})
}
