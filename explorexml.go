package s7commplus

import (
	"bytes"
	"compress/flate"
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

// ZlibDictionaries maps the Adler-32 of a zlib preset dictionary to the dictionary.
//
// S7-1200/1500 controllers compress XML metadata (interfaces, comments, ...) against
// Siemens preset dictionaries. This module ships none: the known ones come from
// thomas-v2/S7CommPlusDriver under the LGPL-3.0. Load them with LoadZlibDictionaries,
// e.g. from the zlib_dicts directory of the s7commplus Python package.
type ZlibDictionaries map[uint32][]byte

// LoadZlibDictionaries reads every *.xml file of dir as a preset dictionary, keyed by
// its Adler-32, without the file's trailing newlines. A file named <adler32 hex>_...
// must match its name.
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
		if prefix, _, ok := strings.Cut(base, "_"); ok {
			if named, err := strconv.ParseUint(prefix, 16, 32); err == nil && uint32(named) != sum {
				return nil, fmt.Errorf("zlib dictionary %s: Adler-32 is %08x, not %s", base, sum, prefix)
			}
		}
		out[sum] = data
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
		// The raw deflate stream after the header; like s7commplus, the trailing
		// Adler-32 is not checked.
		r := flate.NewReaderDict(bytes.NewReader(data[6:]), dict)
		out, err = io.ReadAll(r)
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

// FindAndDecompress decompresses the first zlib stream found in an EXPLORE reply: a
// preset-dictionary stream (78 7D) first, then the standard headers 78 01, 78 5E, 78 9C
// and 78 DA, as s7commplus find_and_decompress does. ok is false when none decodes.
func FindAndDecompress(data []byte, dicts ZlibDictionaries) (text string, ok bool) {
	for _, magic := range [][]byte{{0x78, 0x7D}, {0x78, 0x01}, {0x78, 0x5E}, {0x78, 0x9C}, {0x78, 0xDA}} {
		pos := bytes.Index(data, magic)
		if pos < 0 {
			continue
		}
		if s, err := DecompressBlob(data[pos:], dicts); err == nil {
			return s, true
		}
	}
	return "", false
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
