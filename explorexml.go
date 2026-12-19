package s7commplus

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ZlibDictionary is a zlib preset dictionary and the kind of document it compresses,
// e.g. "LineComm" or "DebugInfo IntfDesc".
type ZlibDictionary struct {
	Kind    string
	Version uint32
	Data    []byte
}

// ZlibDictionaries maps the Adler-32 of a zlib preset dictionary to the dictionary.
//
// S7-1200/1500 controllers compress XML metadata (interfaces, comments, ...) against
// Siemens preset dictionaries. This module ships none: the known ones come from
// thomas-v2/S7CommPlusDriver under the LGPL-3.0. Load them with LoadZlibDictionaries,
// e.g. from the zlib_dicts directory of the s7commplus Python package.
type ZlibDictionaries map[uint32]ZlibDictionary

// LoadZlibDictionaries reads every *.xml file of dir as a preset dictionary, without the
// file's trailing newlines. Files are named as in s7commplus, {adler32}_{kind}_{version}.xml
// (an underscore in the kind stands for a space); the Adler-32 must match the name. A
// file named otherwise is keyed by its checksum and has no kind.
func LoadZlibDictionaries(dir string) (ZlibDictionaries, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.xml"))
	if err != nil {
		return nil, err
	}
	out := ZlibDictionaries{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		// Stored as readable files with a trailing newline, which the dictionary
		// does not hold (s7commplus strips it too).
		data = bytes.TrimRight(data, "\n")
		sum := adler32.Checksum(data)
		base := filepath.Base(p)
		d := ZlibDictionary{Data: data}
		if prefix, rest, ok := strings.Cut(strings.TrimSuffix(base, ".xml"), "_"); ok {
			if named, err := strconv.ParseUint(prefix, 16, 32); err == nil {
				if uint32(named) != sum {
					return nil, fmt.Errorf("zlib dictionary %s: Adler-32 is %08x, not %s", base, sum, prefix)
				}
				if i := strings.LastIndexByte(rest, '_'); i >= 0 {
					if v, err := strconv.ParseUint(rest[i+1:], 16, 32); err == nil {
						d.Kind = strings.ReplaceAll(rest[:i], "_", " ")
						d.Version = uint32(v)
					}
				}
			}
		}
		if _, dup := out[sum]; dup {
			return nil, fmt.Errorf("zlib dictionary %s repeats Adler-32 %08x", base, sum)
		}
		out[sum] = d
	}
	return out, nil
}

// ErrUnknownDictionary is returned for a zlib stream compressed against a preset
// dictionary that is not loaded.
var ErrUnknownDictionary = errors.New("unknown zlib preset dictionary")

// DecompressBlob decompresses the zlib stream at the start of data, supplying the preset
// dictionary when the stream names one (s7commplus decompress_blob). The text must be
// UTF-8.
func DecompressBlob(data []byte, dicts ZlibDictionaries) (string, error) {
	var out []byte
	var err error
	if len(data) >= 6 && data[0] == 0x78 && data[1]&0x20 != 0 {
		id := binary.BigEndian.Uint32(data[2:6])
		dict, ok := dicts[id]
		if !ok {
			return "", fmt.Errorf("%w: adler32=0x%08x", ErrUnknownDictionary, id)
		}
		// The raw deflate stream after the header. The trailing Adler-32 is not checked, as zlib's decompressobj does not; a
		// stream cut short is refused rather than read in part (s7commplus-lean
		// ExploreXml.attempt).
		var truncated bool
		out, truncated, err = inflateRaw(data[6:], dict.Data)
		if err == nil && truncated {
			err = errTruncatedStream
		}
	} else {
		var r io.ReadCloser
		r, err = zlib.NewReader(bytes.NewReader(data))
		if err == nil {
			out, err = io.ReadAll(r)
		}
	}
	if err != nil {
		return "", err
	}
	if !utf8.Valid(out) {
		return "", errors.New("decompressed blob is not UTF-8")
	}
	return string(out), nil
}

// errTruncatedStream is a preset-dictionary stream whose input ends before its final block.
var errTruncatedStream = errors.New("zlib stream is cut short")

// presetIdentities are the preset dictionaries s7commplus knows, by Adler-32: the kind
// and version in the names of its zlib_dicts files (from thomas-v2/S7CommPlusDriver).
var presetIdentities = map[uint32]struct {
	Kind    string
	Version uint32
}{
	0x1398a37f: {"CompilerSettings", 0x90000001},
	0x1bac39f0: {"DebugInfo", 0x90000001},
	0x3c55436a: {"LineComm", 0x98000001},
	0x4b8416f0: {"IntfDesc", 0x90000001},
	0x5814b03b: {"IdentES", 0x98000001},
	0x66052b13: {"DebugInfo IntfDesc", 0x98000001},
	0x79b2bda3: {"LineComm", 0x90000001},
	0x81d8db20: {"IdentES", 0x90000002},
	0x845fc605: {"NWT", 0x98000001},
	0x9b6a3a92: {"ExtRefData", 0x90000001},
	0xab6fa31e: {"NWC", 0x90000001},
	0xb0155ff8: {"IntRefData", 0x98000001},
	0xc5d26ac3: {"NWC", 0x98000001},
	0xce9b821b: {"IntfDescTag", 0x90000001},
	0xda4a88f4: {"IntRefData", 0x90000001},
	0xdf91b6bb: {"IdentES", 0x90000001},
	0xe2729ea1: {"TagLineComm", 0x90000001},
	0xefaeae49: {"BodyDesc", 0x90000001},
	0xfd69ac74: {"NWT", 0x90000001},
}

// presetHeader returns the dictionary Adler-32 of the preset-dictionary zlib header at
// pos: CMF 0x78, the FDICT flag and a valid FCHECK.
func presetHeader(data []byte, pos int) (uint32, bool) {
	if pos+6 > len(data) || data[pos] != 0x78 || data[pos+1]&0x20 == 0 || binary.BigEndian.Uint16(data[pos:])%31 != 0 {
		return 0, false
	}
	return binary.BigEndian.Uint32(data[pos+2:]), true
}

// PresetStream is a decompressed preset-dictionary zlib stream.
type PresetStream struct {
	Kind    string
	Version uint32
	Text    string
}

// PresetStreams decompresses every preset-dictionary zlib stream in data that names a
// dictionary of dicts, in order (s7commplus iter_preset_streams). A header that does
// not decode, often one inside compressed data, and an empty document are skipped.
func PresetStreams(data []byte, dicts ZlibDictionaries) []PresetStream {
	var out []PresetStream
	for pos := 0; pos+6 <= len(data); pos++ {
		id, ok := presetHeader(data, pos)
		if !ok {
			continue
		}
		d, ok := dicts[id]
		if !ok {
			continue
		}
		text, err := DecompressBlob(data[pos:], dicts)
		if err != nil || text == "" {
			continue
		}
		out = append(out, PresetStream{Kind: d.Kind, Version: d.Version, Text: text})
	}
	return out
}

// FindAndDecompress decompresses the first zlib stream found in an EXPLORE reply: a
// preset-dictionary stream (78 7D) first, then the standard headers 78 01, 78 5E, 78 9C
// and 78 DA, as s7commplus find_and_decompress does. ok is false when none decodes.
// A preset-dictionary stream cut short gives no document: ok is false.
func FindAndDecompress(data []byte, dicts ZlibDictionaries) (text string, ok bool) {
	text, ok, err := findAndDecompress(data, dicts)
	return text, ok && err == nil
}

// findAndDecompress is FindAndDecompress that fails for a preset-dictionary stream cut
// short instead of trying the next magic (s7commplus-lean ExploreXml.findAndDecompress).
func findAndDecompress(data []byte, dicts ZlibDictionaries) (string, bool, error) {
	for _, magic := range [][]byte{{0x78, 0x7D}, {0x78, 0x01}, {0x78, 0x5E}, {0x78, 0x9C}, {0x78, 0xDA}} {
		pos := bytes.Index(data, magic)
		if pos < 0 {
			continue
		}
		s, err := DecompressBlob(data[pos:], dicts)
		if err == nil {
			return s, true, nil
		}
		if errors.Is(err, errTruncatedStream) {
			return "", false, err
		}
	}
	return "", false, nil
}

// ExploreRaw sends an EXPLORE of object (0: the PLC program) for the given attributes
// (none: all) and returns the reply payload after its return value is checked.
func (c *Client) ExploreRaw(object uint32, attributes []uint32) ([]byte, error) {
	if object == 0 {
		object = IDNativeThePLCProgram
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionExplore, buildExplorePayload(object, attributes), 5)
	if err != nil {
		return nil, err
	}
	rv, err := newCursor(r.body).vu64()
	if err != nil {
		return nil, fmt.Errorf("EXPLORE reply: %w", err)
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: fmt.Sprintf("EXPLORE of 0x%08X", object), Code: rv}
	}
	return r.body, nil
}

// ExploreXML explores an object (0: the PLC program) and decompresses the first zlib
// stream of the reply. ok is false when the reply holds no stream that decodes with
// dicts. Experimental, as in s7commplus.
func (c *Client) ExploreXML(object uint32, attributes []uint32, dicts ZlibDictionaries) (xml string, ok bool, err error) {
	raw, err := c.ExploreRaw(object, attributes)
	if err != nil {
		return "", false, err
	}
	xml, ok = FindAndDecompress(raw, dicts)
	return xml, ok, nil
}
