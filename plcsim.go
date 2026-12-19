package s7commplus

import "github.com/gijzelaerr/s7commplus-go/vlq"

// plcsimEchoRewrite is the value PLCSIM needs in elements 315 to 318 of the echoed
// ServerSessionVersion: the S7-1500's (s7commplus _PLCSIM_SERVER_SESSION_VERSION_REWRITES,
// verified there against PLCSIM Advanced V8, which refuses the legitimation otherwise).
func plcsimEchoRewrite(key uint32) []byte {
	switch key {
	case 315, 316:
		return []byte{0x84, 0x00}
	case 317, 318:
		return []byte{0x84, 0x81, 0x82, 0x40}
	}
	return nil
}

type structElement struct {
	key         uint32
	start, stop int
}

// structElements lists the elements of a struct value at their boundaries (s7commplus
// iter_struct_elements): the key and where each value starts and ends. The walk stops at
// the terminator, at a value it cannot size (only scalar UDInts and length-prefixed
// WSTRINGs, BLOBs and S7STRINGs are sized), or at damage.
func structElements(raw []byte) []structElement {
	if len(raw) < 2 || raw[1] != TypeStruct {
		return nil
	}
	var out []structElement
	offset := 6
	for offset < len(raw) {
		key, n, err := vlq.DecodeUint32(raw[offset:])
		if err != nil || key == 0 {
			break
		}
		pos := offset + n
		if pos+2 > len(raw) {
			break
		}
		flags, datatype, start := raw[pos], raw[pos+1], pos+2
		if flags&0x10 != 0 {
			break
		}
		value, m, err := vlq.DecodeUint32(raw[start:])
		if err != nil {
			break
		}
		switch datatype {
		case TypeUDInt:
			offset = start + m
		case TypeWString, TypeBlob, TypeS7String:
			offset = start + m + int(value)
			if offset > len(raw) {
				return out
			}
		default:
			return out
		}
		out = append(out, structElement{key, start, offset})
	}
	return out
}

// patchPlcsimServerSessionVersion is the ServerSessionVersion a PLCSIM session echoes in
// its setup: the values of elements 315 to 318 replaced, every other byte kept
// (s7commplus _patch_plcsim_server_session_version).
func patchPlcsimServerSessionVersion(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	cursor := 0
	for _, e := range structElements(raw) {
		if replacement := plcsimEchoRewrite(e.key); replacement != nil {
			out = append(append(out, raw[cursor:e.start]...), replacement...)
			cursor = e.stop
		}
	}
	return append(out, raw[cursor:]...)
}
