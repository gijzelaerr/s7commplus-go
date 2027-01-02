package s7commplus

import (
	"errors"
	"math"
)

// A raw DEFLATE (RFC 1951) decoder in the style of Mark Adler's puff.c, with zlib's
// acceptance rules where they differ, ported from s7commplus-lean's Inflate module.
// s7commplus reads preset-dictionary streams with zlib.decompressobj(wbits=-15, zdict=...),
// and Go's compress/flate refuses some streams zlib reads (an empty code-length code,
// which zlib reads as zero lengths, one bit each), so this decoder decides those:
//
//   - a Huffman code may be incomplete only when it is a single code of length 1, or
//     empty; an over-subscribed code is refused;
//   - a symbol of an incomplete code that has no code is refused after the bits zlib
//     reads for it; an empty code-length code reads every symbol as a zero length;
//   - the literal/length code must give symbol 256 a length; more than 286 literal/length
//     or 30 distance codes are refused; symbols 286, 287, 30 and 31 are refused;
//   - a distance may reach into the dictionary but not before it.

var errInflateTruncated = errors.New("inflate: input ends before the final block")

type bitReader struct {
	data []byte
	pos  int
	// limit is the most bytes inflateCodes may put out, the dictionary's among them.
	limit int
}

func (b *bitReader) bit() (int, error) {
	if b.pos/8 >= len(b.data) {
		return 0, errInflateTruncated
	}
	v := int(b.data[b.pos/8]>>(b.pos%8)) & 1
	b.pos++
	return v, nil
}

func (b *bitReader) read(n int) (int, error) {
	v := 0
	for i := 0; i < n; i++ {
		bit, err := b.bit()
		if err != nil {
			return 0, err
		}
		v |= bit << i
	}
	return v, nil
}

type huffman struct {
	counts  [16]int
	symbols []int
}

// buildHuffman returns the canonical code of the given lengths, or false when it is
// over-subscribed, or incomplete and not allowed to be (zlib inflate_table).
func buildHuffman(lengths []int, codeLengths bool) (*huffman, bool) {
	h := &huffman{}
	for _, l := range lengths {
		if l < 16 {
			h.counts[l]++
		}
	}
	maxLen := 0
	for l := 1; l < 16; l++ {
		if h.counts[l] > 0 {
			maxLen = l
		}
	}
	left := 1
	for l := 1; l < 16; l++ {
		left = 2*left - h.counts[l]
		if left < 0 {
			return nil, false
		}
	}
	if maxLen > 0 && left > 0 && (codeLengths || maxLen != 1) {
		return nil, false
	}
	for l := 1; l < 16; l++ {
		for s, sl := range lengths {
			if sl == l {
				h.symbols = append(h.symbols, s)
			}
		}
	}
	h.counts[0] = 0
	return h, true
}

func (h *huffman) decode(b *bitReader) (int, error) {
	code, first, index := 0, 0, 0
	for l := 1; l < 16; l++ {
		bit, err := b.bit()
		if err != nil {
			return 0, err
		}
		code |= bit
		count := h.counts[l]
		if code < first+count {
			return h.symbols[index+code-first], nil
		}
		longer := 0
		for m := l + 1; m < 16; m++ {
			longer += h.counts[m]
		}
		if longer == 0 {
			break
		}
		index += count
		first = (first + count) << 1
		code <<= 1
	}
	return 0, errors.New("inflate: invalid code")
}

var (
	lengthBase  = [...]int{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lengthExtra = [...]int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distBase    = [...]int{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
		2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distExtra       = [...]int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
	codeLengthOrder = [...]int{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}
)

func fixedCodes() (*huffman, *huffman) {
	lengths := make([]int, 288)
	for i := range lengths {
		switch {
		case i < 144:
			lengths[i] = 8
		case i < 256:
			lengths[i] = 9
		case i < 280:
			lengths[i] = 7
		default:
			lengths[i] = 8
		}
	}
	lit, _ := buildHuffman(lengths, false)
	dists := make([]int, 32)
	for i := range dists {
		dists[i] = 5
	}
	dist, _ := buildHuffman(dists, false)
	return lit, dist
}

// inflateCodes decodes the symbols of one Huffman block until the end of the block.
func inflateCodes(lit, dist *huffman, b *bitReader, history []byte) ([]byte, error) {
	for {
		sym, err := lit.decode(b)
		if err != nil {
			return nil, err
		}
		if len(history) >= b.limit && sym != 256 {
			return nil, errors.New("inflate: the output is too large")
		}
		if sym < 256 {
			history = append(history, byte(sym))
			continue
		}
		if sym == 256 {
			return history, nil
		}
		i := sym - 257
		if i >= 29 {
			return nil, errors.New("inflate: invalid literal/length code")
		}
		extra, err := b.read(lengthExtra[i])
		if err != nil {
			return nil, err
		}
		length := lengthBase[i] + extra
		dsym, err := dist.decode(b)
		if err != nil {
			return nil, err
		}
		if dsym >= 30 {
			return nil, errors.New("inflate: invalid distance code")
		}
		dextra, err := b.read(distExtra[dsym])
		if err != nil {
			return nil, err
		}
		distance := distBase[dsym] + dextra
		if distance > len(history) {
			return nil, errors.New("inflate: invalid distance too far back")
		}
		for k := 0; k < length; k++ {
			history = append(history, history[len(history)-distance])
		}
	}
}

// readCodeLengths reads count code lengths with the code-length code (nil: the empty
// code, which zlib reads as a zero length per bit).
func readCodeLengths(clen *huffman, count int, b *bitReader) ([]int, error) {
	lengths := make([]int, 0, count)
	for len(lengths) < count {
		var sym int
		var err error
		if clen != nil {
			sym, err = clen.decode(b)
		} else {
			_, err = b.bit()
		}
		if err != nil {
			return nil, err
		}
		if sym < 16 {
			lengths = append(lengths, sym)
			continue
		}
		value, repeatBits, repeatBase := 0, 7, 11
		switch sym {
		case 16:
			if len(lengths) == 0 {
				return nil, errors.New("inflate: invalid bit length repeat")
			}
			value, repeatBits, repeatBase = lengths[len(lengths)-1], 2, 3
		case 17:
			repeatBits, repeatBase = 3, 3
		}
		extra, err := b.read(repeatBits)
		if err != nil {
			return nil, err
		}
		n := repeatBase + extra
		if len(lengths)+n > count {
			return nil, errors.New("inflate: invalid bit length repeat")
		}
		for k := 0; k < n; k++ {
			lengths = append(lengths, value)
		}
	}
	return lengths, nil
}

func dynamicCodes(b *bitReader) (*huffman, *huffman, error) {
	nlen, err := b.read(5)
	if err != nil {
		return nil, nil, err
	}
	ndist, err := b.read(5)
	if err != nil {
		return nil, nil, err
	}
	ncode, err := b.read(4)
	if err != nil {
		return nil, nil, err
	}
	nlen, ndist, ncode = nlen+257, ndist+1, ncode+4
	if nlen > 286 || ndist > 30 {
		return nil, nil, errors.New("inflate: too many length or distance symbols")
	}
	clens := make([]int, 19)
	empty := true
	for i := 0; i < ncode; i++ {
		l, err := b.read(3)
		if err != nil {
			return nil, nil, err
		}
		clens[codeLengthOrder[i]] = l
		if l != 0 {
			empty = false
		}
	}
	var clen *huffman
	if !empty {
		var ok bool
		if clen, ok = buildHuffman(clens, true); !ok {
			return nil, nil, errors.New("inflate: invalid code lengths set")
		}
	}
	lengths, err := readCodeLengths(clen, nlen+ndist, b)
	if err != nil {
		return nil, nil, err
	}
	if lengths[256] == 0 {
		return nil, nil, errors.New("inflate: invalid code -- missing end-of-block")
	}
	lit, ok := buildHuffman(lengths[:nlen], false)
	if !ok {
		return nil, nil, errors.New("inflate: invalid literal/lengths set")
	}
	dist, ok := buildHuffman(lengths[nlen:], false)
	if !ok {
		return nil, nil, errors.New("inflate: invalid distances set")
	}
	return lit, dist, nil
}

func storedBlock(b *bitReader, history []byte) ([]byte, error) {
	at := (b.pos + 7) / 8
	if at+4 > len(b.data) {
		return nil, errInflateTruncated
	}
	n := int(b.data[at]) | int(b.data[at+1])<<8
	complement := int(b.data[at+2]) | int(b.data[at+3])<<8
	if n+complement != 0xFFFF {
		return nil, errors.New("inflate: invalid stored block lengths")
	}
	if at+4+n > len(b.data) {
		return nil, errInflateTruncated
	}
	b.pos = 8 * (at + 4 + n)
	return append(history, b.data[at+4:at+4+n]...), nil
}

// inflateRaw inflates a raw DEFLATE stream with a preset dictionary. truncated reports
// that the input ended before the final block did, which zlib's decompressobj answers
// with the output so far and no error; out then holds the whole blocks.
func inflateRaw(stream, dict []byte) (out []byte, truncated bool, err error) {
	out, _, truncated, err = inflateLimited(stream, dict, math.MaxInt-len(dict))
	return out, truncated, err
}

// inflateLimited is inflateRaw that refuses an output of much more than limit bytes; used
// is how many bytes of the stream it read.
func inflateLimited(stream, dict []byte, limit int) (out []byte, used int, truncated bool, err error) {
	b := &bitReader{data: stream, limit: len(dict) + limit}
	history := append([]byte(nil), dict...)
	for {
		complete := history
		last, err := b.bit()
		if err == nil {
			var kind int
			kind, err = b.read(2)
			if err == nil {
				switch kind {
				case 0:
					history, err = storedBlock(b, history)
				case 1:
					lit, dist := fixedCodes()
					history, err = inflateCodes(lit, dist, b, history)
				case 2:
					var lit, dist *huffman
					if lit, dist, err = dynamicCodes(b); err == nil {
						history, err = inflateCodes(lit, dist, b, history)
					}
				default:
					err = errors.New("inflate: invalid block type")
				}
			}
		}
		if errors.Is(err, errInflateTruncated) {
			return complete[len(dict):], len(stream), true, nil
		}
		if err != nil {
			return nil, 0, false, err
		}
		if last == 1 {
			return history[len(dict):], (b.pos + 7) / 8, false, nil
		}
	}
}
