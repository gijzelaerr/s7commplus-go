package s7commplus

import (
	"strings"
	"unicode/utf8"
)

// LegitimationMode is the password exchange a PLC's firmware expects.
type LegitimationMode int

const (
	// LegitimationNone: the firmware does not support legitimation.
	LegitimationNone LegitimationMode = iota
	// LegitimationLegacy: SHA-1 of the password XORed with the challenge.
	LegitimationLegacy
	// LegitimationNew: the AES-encrypted exchange keyed from the TLS session.
	LegitimationNew
)

func (m LegitimationMode) String() string {
	switch m {
	case LegitimationLegacy:
		return "legacy"
	case LegitimationNew:
		return "new"
	}
	return "none"
}

// SessionVersionString returns the device string of a ServerSessionVersion, such as
// "1;6ES7 512-1CK01-0AB0;V2.9": the first place where the PAOM string element (319, VLQ
// 82 3f) is followed by a WString that is valid UTF-8, as s7commplus
// extract_session_version_string and s7commplus-lean sessionVersionString find it.
func SessionVersionString(raw []byte) (string, bool) {
	for index := 0; index+2 <= len(raw); index++ {
		if raw[index] != 0x82 || raw[index+1] != 0x3f {
			continue
		}
		c := &cursor{data: raw, offset: index + 2}
		if _, err := c.u8(); err != nil {
			continue
		}
		datatype, err := c.u8()
		if err != nil || datatype != TypeWString {
			continue
		}
		length, err := c.vu32()
		if err != nil || uint64(length) > uint64(c.remaining()) {
			continue
		}
		text, _ := c.bytes(int(length))
		if utf8.Valid(text) {
			return string(text), true
		}
	}
	return "", false
}

func isASCIISpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\x0b' || r == '\x0c' || ('\x1c' <= r && r <= '\x1f')
}

func isASCIIDigit(r rune) bool { return '0' <= r && r <= '9' }

// modelSeries is the series digit of the last model number in an order number: the
// first of three digits after a 1 or 7 and optional whitespace.
func modelSeries(field []rune) (rune, bool) {
	var found rune
	ok := false
	for i, r := range field {
		if r != '1' && r != '7' {
			continue
		}
		rest := field[i+1:]
		for len(rest) > 0 && isASCIISpace(rest[0]) {
			rest = rest[1:]
		}
		if len(rest) >= 3 && isASCIIDigit(rest[0]) && isASCIIDigit(rest[1]) && isASCIIDigit(rest[2]) {
			found, ok = rest[0], true
		}
	}
	return found, ok
}

func firmwareNumber(field []rune) (int, bool) {
	if len(field) == 0 || !strings.ContainsRune("VvSs", field[0]) {
		return 0, false
	}
	rest := field[1:]
	major := 0
	for major < len(rest) && isASCIIDigit(rest[major]) {
		major++
	}
	if major < 1 || major > 2 || major >= len(rest) || rest[major] != '.' {
		return 0, false
	}
	minor := rest[major+1:]
	if len(minor) < 1 || len(minor) > 4 {
		return 0, false
	}
	for _, r := range minor {
		if !isASCIIDigit(r) {
			return 0, false
		}
	}
	return digits(rest[:major])*100 + digits(minor), true
}

func digits(rs []rune) int {
	v := 0
	for _, r := range rs {
		v = v*10 + int(r-'0')
	}
	return v
}

func parsePaom(text string) (rune, int, bool) {
	if strings.ContainsRune(text, '\n') {
		return 0, 0, false
	}
	fields := strings.Split(text, ";")
	if len(fields) < 3 {
		return 0, 0, false
	}
	series, ok := orderNumberSeries([]rune(fields[1]))
	if !ok {
		return 0, 0, false
	}
	firmware, ok := firmwareNumber([]rune(fields[len(fields)-1]))
	return series, firmware, ok
}

// dropPrefixAnyCase removes the upper-case ASCII prefix from field, matched in any case.
func dropPrefixAnyCase(field []rune, prefix string) ([]rune, bool) {
	p := []rune(prefix)
	if len(field) < len(p) {
		return nil, false
	}
	for i, r := range p {
		c := field[i]
		if 'a' <= c && c <= 'z' {
			c = c - 'a' + 'A'
		}
		if c != r {
			return nil, false
		}
	}
	return field[len(p):], true
}

func trimSpaces(field []rune) []rune {
	for len(field) > 0 && isASCIISpace(field[0]) {
		field = field[1:]
	}
	return field
}

// orderNumberSeries is the series digit of an order number as s7commplus _parse_paom_string
// picks it: 5 for a SINUMERIK ONE (6FC5 5xx, 6FC5 317), the 2 or 5 after 6AG2 for a SIPLUS
// RAIL number, else modelSeries.
func orderNumberSeries(field []rune) (rune, bool) {
	if rest, ok := dropPrefixAnyCase(field, "6FC5"); ok {
		rest = trimSpaces(rest)
		if len(rest) >= 3 && ((rest[0] == '5' && isASCIIDigit(rest[1]) && isASCIIDigit(rest[2])) ||
			(rest[0] == '3' && rest[1] == '1' && rest[2] == '7')) {
			return '5', true
		}
	}
	if rest, ok := dropPrefixAnyCase(trimSpaces(field), "6AG2"); ok {
		rest = trimSpaces(rest)
		if len(rest) >= 3 && (rest[0] == '2' || rest[0] == '5') && isASCIIDigit(rest[1]) && isASCIIDigit(rest[2]) {
			return rest[0], true
		}
	}
	return modelSeries(field)
}

func isASCIILetter(r rune) bool { return ('A' <= r && r <= 'Z') || ('a' <= r && r <= 'z') }

// isS71200G2 is whether an order number is an S7-1200 G2's, as s7commplus
// _S7_1200_G2_ORDER_NUMBER matches it: an S7-1200 number (21x) whose second group has a 5
// in its fourth place (6ES7 214-1AH50-0XB0, 6ES7 216-1AL51-0XB0, 6AG1 214-1AF50-2XB0).
func isS71200G2(field []rune) bool {
	field = trimSpaces(field)
	if len(field) == 0 || field[0] != '6' {
		return false
	}
	rest, ok := dropPrefixAnyCase(field[1:], "ES7")
	if !ok {
		rest, ok = dropPrefixAnyCase(field[1:], "AG")
		if !ok || len(rest) == 0 || !isASCIIDigit(rest[0]) {
			return false
		}
		rest = rest[1:]
	}
	p := trimSpaces(rest)
	return len(p) >= 10 && p[0] == '2' && p[1] == '1' && isASCIIDigit(p[2]) && p[3] == '-' && isASCIIDigit(p[4]) &&
		isASCIILetter(p[5]) && isASCIILetter(p[6]) && p[7] == '5' && isASCIIDigit(p[8]) && p[9] == '-'
}

// DecideLegitimationMode is the exchange the firmware of a device string expects, as
// s7commplus decide_legitimation_mode and s7commplus-lean decideLegitimationMode decide.
func DecideLegitimationMode(text string) LegitimationMode {
	series, firmware, ok := parsePaom(text)
	if !ok {
		return LegitimationNone
	}
	switch {
	case series == '5':
		if firmware < 209 {
			return LegitimationNone
		}
		if firmware < 301 {
			return LegitimationLegacy
		}
		return LegitimationNew
	case series == '2' && isS71200G2([]rune(strings.Split(text, ";")[1])):
		return LegitimationNew
	case series == '2':
		if firmware < 403 {
			return LegitimationNone
		}
		if firmware < 407 {
			return LegitimationLegacy
		}
		return LegitimationNew
	case series == '6':
		if firmware < 2109 {
			return LegitimationNone
		}
		return LegitimationLegacy
	}
	return LegitimationNone
}

// valueStart is where a value starts after a GetVarSubstreamed return value, as
// s7commplus _response_pvalue_offset finds it: at the cursor when its flags and datatype
// match header, else after a zero marker.
func valueStart(c *cursor, header func(flags, datatype byte) bool) {
	if c.remaining() < 2 {
		return
	}
	flags, datatype := c.data[c.offset], c.data[c.offset+1]
	if !header(flags, datatype) && flags == 0 {
		c.offset++
	}
}

// DecodeLegitimationChallenge returns the challenge of a GetVarSubstreamed reply: the
// return value, an optional zero marker, then a BLOB or a USINT array.
func DecodeLegitimationChallenge(payload []byte) ([]byte, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return nil, err
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: "GetVarSubstreamed", Code: rv}
	}
	valueStart(c, func(flags, datatype byte) bool {
		return datatype == TypeBlob || (datatype == TypeUSInt && flags&0x10 != 0)
	})
	flags, err := c.u8()
	if err != nil {
		return nil, err
	}
	datatype, err := c.u8()
	if err != nil {
		return nil, err
	}
	switch {
	case datatype == TypeBlob:
		if _, err := c.vu32(); err != nil {
			return nil, err
		}
	case datatype == TypeUSInt && flags&0x10 != 0:
	default:
		return nil, c.fail("unexpected challenge value")
	}
	return decodeBytes(c)
}

// DecodeProtectionLevel returns the effective protection level of a GetVarSubstreamed
// reply: the return value, an optional zero marker, then a scalar UDInt. Lower is more
// privileged: 0 no protection, 1 full access, 2 read access, 3 HMI access, 4 no access.
func DecodeProtectionLevel(payload []byte) (uint32, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return 0, err
	}
	if rv != 0 {
		return 0, &ReturnValueError{Operation: "GetVarSubstreamed for the protection level", Code: rv}
	}
	header := func(flags, datatype byte) bool { return datatype == TypeUDInt && flags&0x10 == 0 }
	valueStart(c, header)
	flags, err := c.u8()
	if err != nil {
		return 0, err
	}
	datatype, err := c.u8()
	if err != nil {
		return 0, err
	}
	if !header(flags, datatype) {
		return 0, c.fail("expected a scalar UDInt")
	}
	return c.vu32()
}
