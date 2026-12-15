package s7commplus

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/adler32"
	"os"
	"path/filepath"
	"testing"
)

func TestCollectProgramObjects(t *testing.T) {
	// thePLCProgram holding DB1 (UTF-16 name, UDINT number) and an FB with a one-byte
	// name, a USINT language and Unlinked; objects close children first.
	var b []byte
	start := func(rid, class uint32) {
		b = append(b, ElementStartOfObject)
		b = binary.BigEndian.AppendUint32(b, rid)
		b = append(b, byte(class>>14)|0x80, byte(class>>7)|0x80, byte(class&0x7f), 0, 0)
	}
	attr := func(id uint32, value []byte) {
		b = append(b, ElementAttribute, byte(id>>7)|0x80, byte(id&0x7f))
		b = append(b, value...)
	}
	start(IDNativeThePLCProgram, 2577)
	start(0x8A0E0001, IDDBClass)
	attr(IDObjectVariableTypeName, []byte{0x00, TypeWString, 4, 0, 'D', 0, 'B'})
	attr(IDBlockBlockNumber, []byte{0x00, TypeUDInt, 1})
	b = append(b, ElementTerminatingObject)
	start(0x8A120005, 0x0A12)
	attr(IDObjectVariableTypeName, []byte{0x00, TypeWString, 2, 'F', 'B'})
	attr(IDBlockLanguage, []byte{0x00, TypeUSInt, 4})
	attr(IDBlockUnlinked, []byte{0x00, TypeBool, 1})
	b = append(b, ElementTerminatingObject)
	b = append(b, ElementTerminatingObject)
	items, err := DecodeTrees(b)
	if err != nil {
		t.Fatal(err)
	}
	got := collectProgramObjects(items)
	if len(got) != 3 {
		t.Fatalf("got %d objects: %+v", len(got), got)
	}
	db, fb, program := got[0], got[1], got[2]
	if n, ok := db.Number(); db.Name != "DB" || !ok || n != 1 || !db.IsDataBlock() {
		t.Errorf("DB: %+v", db)
	}
	if fb.Name != "FB" || fb.LanguageName() != "SCL" || !fb.Unlinked || fb.BlockNumber != nil {
		t.Errorf("FB: %+v", fb)
	}
	if _, ok := fb.Number(); ok {
		t.Errorf("FB without BlockNumber has a number")
	}
	if program.RelationID != IDNativeThePLCProgram || program.Name != "" {
		t.Errorf("program: %+v", program)
	}
	if BlockLanguageName(999) != "language 999" || BlockLanguageName(0) != "UNDEF" {
		t.Error("BlockLanguageName")
	}
}

func presetStream(t *testing.T, dict []byte, text string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriterDict(&buf, 6, dict)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	out := append([]byte{0x78, 0x7D}, binary.BigEndian.AppendUint32(nil, adler32.Checksum(dict))...)
	out = append(out, buf.Bytes()...)
	return binary.BigEndian.AppendUint32(out, adler32.Checksum([]byte(text)))
}

func TestFindAndDecompress(t *testing.T) {
	dict := []byte("<Root><Comment Path=\"\"><DictEntry Language=\"en-US\"></DictEntry></Comment></Root>")
	text := "<Root><Comment Path=\"1\"><DictEntry Language=\"en-US\">héllo</DictEntry></Comment></Root>"
	stream := presetStream(t, dict, text)
	reply := append([]byte{0x00, 0x12, 0x34}, stream...)
	reply = append(reply, 0x00, 0x00)

	if _, ok := FindAndDecompress(reply, nil); ok {
		t.Error("decoded without the dictionary")
	}
	if _, err := DecompressBlob(stream, nil); !errors.Is(err, ErrUnknownDictionary) {
		t.Errorf("err = %v", err)
	}
	dir := t.TempDir()
	name := filepath.Join(dir, "x_Test.xml")
	if err := os.WriteFile(name, append(dict, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	dicts, err := LoadZlibDictionaries(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := FindAndDecompress(reply, dicts); !ok || got != text {
		t.Errorf("got %q, %v", got, ok)
	}

	// A plain zlib stream needs no dictionary.
	var plain bytes.Buffer
	w := zlib.NewWriter(&plain)
	_, _ = w.Write([]byte("<a/>"))
	_ = w.Close()
	if got, ok := FindAndDecompress(append([]byte{1, 2}, plain.Bytes()...), nil); !ok || got != "<a/>" {
		t.Errorf("plain: %q, %v", got, ok)
	}

	// A file named after another Adler-32 is refused.
	bad := filepath.Join(dir, "00000001_Bad.xml")
	_ = os.WriteFile(bad, dict, 0o600)
	if _, err := LoadZlibDictionaries(dir); err == nil {
		t.Error("mismatched dictionary name accepted")
	}
}
