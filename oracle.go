package s7commplus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/adler32"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// DecodeOracle answers one case of the s7commplus-lean conformance corpus
// (conformance/v1): kind names the decoder and data is its input. It returns the result
// and the number of bytes consumed as s7commplus-lean's DecodeMain.lean prints them, or
// ok false where the Lean oracle answers `err`. It exists for
// cmd/s7commplus-decode-oracle; the results are test output, not an API.
func DecodeOracle(kind string, data []byte) (result string, consumed int, ok bool) {
	result, consumed, err := decodeOracle(kind, data)
	if err != nil {
		return "", 0, false
	}
	return result, consumed, true
}

var errOracle = protocolError("rejected")

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func optUint(v *uint64) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatUint(*v, 10)
}

func decodeOracle(kind string, data []byte) (string, int, error) {
	if program := programOracles[kind]; program != nil {
		result, err := program(data)
		return result, 0, err
	}
	switch kind {
	case "u32":
		v, n, err := vlq.DecodeUint32(data)
		return strconv.FormatUint(uint64(v), 10), n, err
	case "u64":
		v, n, err := vlq.DecodeUint64(data)
		return strconv.FormatUint(v, 10), n, err
	case "i32":
		v, n, err := vlq.DecodeInt32(data)
		return strconv.FormatInt(int64(v), 10), n, err
	case "i64":
		v, n, err := vlq.DecodeInt64(data)
		return strconv.FormatInt(v, 10), n, err
	case "pvalue":
		v, n, err := DecodePValue(data)
		return hexOf(v.Bytes()), n, err
	case "challenge":
		challenge, err := DecodeLegitimationChallenge(data)
		return hexOf(challenge), 0, err
	case "level":
		level, err := DecodeProtectionLevel(data)
		return strconv.FormatUint(uint64(level), 10), 0, err
	case "mode":
		mode := LegitimationNone
		if text, ok := SessionVersionString(data); ok {
			mode = DecideLegitimationMode(text)
		}
		return mode.String(), 0, nil
	case "vartypes":
		list, n, err := DecodeVartypeList(data)
		parts := make([]string, len(list))
		for i, e := range list {
			parts[i] = fmt.Sprintf("%d:%d:%d:%d:%d", e.LID(), e.SymbolCRC(), e.SoftDatatype(), e.AttributeFlags(), e.BitOffsetFlags())
		}
		return strings.Join(parts, ";"), n, err
	case "varnames":
		list, n, err := DecodeVarnameList(data)
		parts := make([]string, len(list))
		for i, name := range list {
			parts[i] = hexOf(name)
		}
		return strings.Join(parts, ","), n, err
	case "notification":
		note, n, err := DecodeNotification(data)
		return NotificationText(note), n, err
	case "alarm":
		alarm, n, err := DecodeAlarmNotification(data)
		if err != nil {
			return "", 0, err
		}
		if n != len(data) {
			return "", 0, errOracle
		}
		text, ok := AlarmText(alarm)
		if !ok {
			return "", 0, errOracle
		}
		return text, n, nil
	case "sessioninfo":
		oms := "-"
		if v, ok := sessionOMSVersion(data); ok {
			project := "-"
			if v.Project != nil {
				project = strconv.FormatUint(uint64(*v.Project), 10)
			}
			oms = fmt.Sprintf("%d/%s", v.System, project)
		}
		device := "-"
		if text, ok := SessionVersionString(data); ok {
			if info, ok := ParseDeviceString(text); ok {
				name, family := "-", "-"
				if info.Name != "" {
					name = hexOf([]byte(info.Name))
				}
				if info.Family != "" {
					family = info.Family
				}
				device = fmt.Sprintf("%s/%s/%s/%s", hexOf([]byte(info.OrderNumber)), hexOf([]byte(info.Firmware)), name, family)
			}
		}
		return oms + "|" + device, 0, nil
	case "varreply":
		v, err := variableReply(data, "oracle")
		if err != nil {
			return "", 0, err
		}
		return fmt.Sprintf("%d/%s", v.Datatype, hexOf(v.Bytes())), 0, nil
	case "clock":
		v, err := variableReply(data, "oracle")
		if err != nil {
			return "", 0, err
		}
		if v.Kind != KindScalar || v.Datatype != TypeTimestamp || len(v.Raw) != 8 {
			return "", 0, errOracle
		}
		return strconv.FormatUint(binary.BigEndian.Uint64(v.Raw)/uint64(time.Microsecond), 10), 0, nil
	case "im0", "im1", "im2", "im3":
		return oracleIM(kind, data)
	case "readreply":
		if len(data) < 1 || data[0] == 0 {
			return "", 0, errOracle
		}
		r, err := decodeReadReply(data[1:])
		if err != nil {
			return "", 0, err
		}
		results, err := r.results(int(data[0]), "oracle")
		if rv, refused := err.(*ReturnValueError); refused && rv.Operation == "oracle" {
			return "refused", 0, nil
		}
		if err != nil {
			return "", 0, err
		}
		parts := make([]string, len(results))
		for i, res := range results {
			if res.Err != nil {
				parts[i] = "-"
			} else {
				parts[i] = "v" + hexOf(res.Value.Bytes())
			}
		}
		return strings.Join(parts, ","), 0, nil
	case "writereply":
		if len(data) < 1 || data[0] == 0 {
			return "", 0, errOracle
		}
		count := int(data[0])
		errs, refused, err := writeReplyErrors(data[1:], count)
		if err != nil {
			return "", 0, err
		}
		if refused {
			return "refused", 0, nil
		}
		parts := make([]string, count)
		for i := range parts {
			if code, failed := errs[i+1]; failed {
				parts[i] = strconv.FormatUint(code, 10)
			} else {
				parts[i] = "-"
			}
		}
		return strings.Join(parts, ","), 0, nil
	case "cpustate":
		items, err := exploreItemsChecked(data)
		if err != nil {
			return "", 0, err
		}
		if !hasObject(items, IDNativeTheCPUExecUnit) {
			return "", 0, errOracle
		}
		return cpuStateOf(items).String(), 0, nil
	case "blockprops":
		if len(data) < 4 {
			return "", 0, errOracle
		}
		items, err := exploreItemsChecked(data[4:])
		if err != nil {
			return "", 0, err
		}
		p, err := DecodeBlockProperties(binary.BigEndian.Uint32(data), items)
		if err != nil {
			return "", 0, err
		}
		return blockPropsText(p), 0, nil
	case "createobj":
		var s session
		if err := s.applyCreateObjectReply(VersionV1, data); err != nil {
			return "", 0, err
		}
		number := func(v *uint32) string {
			if v == nil {
				return "-"
			}
			return strconv.FormatUint(uint64(*v), 10)
		}
		fingerprint, challenge := "-", "-"
		if s.fingerprint != "" {
			fingerprint = hexOf([]byte(s.fingerprint))
		}
		if s.challenge != nil {
			challenge = hexOf(s.challenge)
		}
		return fmt.Sprintf("%s/%s/%s/%s/%s", hexOf(s.serverSessionVersion), fingerprint, challenge, number(s.role), number(s.roles)), 0, nil
	case "incoming":
		if len(data) < 2 {
			return "", 0, errOracle
		}
		sorted, err := sortIncoming(binary.BigEndian.Uint16(data), data[2:])
		return sorted, 0, err
	case "reassemble":
		version, message, err := reassembleMessage(data)
		if err != nil {
			return "", 0, err
		}
		return fmt.Sprintf("%d:%s", version, hexOf(message)), 0, nil
	case "reflist":
		counter, items, n, err := decodeReferenceList(data)
		if err != nil {
			return "", 0, err
		}
		if n != len(data) {
			return "", 0, errOracle
		}
		parts := make([]string, len(items))
		for i, it := range items {
			lids := make([]string, len(it.LIDs))
			for j, lid := range it.LIDs {
				lids[j] = strconv.FormatUint(uint64(lid), 10)
			}
			parts[i] = fmt.Sprintf("%d/%d/%s", it.Reference, it.Area, strings.Join(lids, "."))
		}
		return fmt.Sprintf("%d|%s", counter, strings.Join(parts, ",")), n, nil
	case "xml":
		if !utf8.Valid(data) {
			return "", 0, errOracle
		}
		root, err := parseXML(string(data))
		if err != nil {
			return "", 0, err
		}
		return xmlText(root), 0, nil
	case "identes":
		if len(data) < 9 || !utf8.Valid(data[9:]) {
			return "", 0, errOracle
		}
		p := BlockProperties{ClassID: IDFBClass, HasIdentES: true}
		if data[0]&1 != 0 {
			p.ClassID = IDDBClass
		}
		if data[0]&2 != 0 {
			rid := binary.BigEndian.Uint32(data[1:])
			p.TypeInfoRID = &rid
		}
		if data[0]&4 != 0 {
			n := uint64(binary.BigEndian.Uint32(data[5:]))
			p.Number = &n
		}
		var root *xmlNode
		if len(data) > 9 {
			root, _ = parseXML(string(data[9:]))
		}
		d := blockDetails(p, root)
		str := func(s *string) string {
			if s == nil {
				return "-"
			}
			return hexOf([]byte(*s))
		}
		kind, number := "-", "-"
		if d.DataBlockKind != "" {
			kind = d.DataBlockKind
		}
		if d.TypeNumber != nil {
			number = strconv.FormatInt(*d.TypeNumber, 10)
		}
		return strings.Join([]string{str(d.Author), str(d.Family), str(d.UserDefinedID), str(d.Version),
			str(d.DataBlockType), kind, str(d.TypeName), number}, "/"), 0, nil
	case "programobjects":
		_, n, err := vlq.DecodeUint64(data)
		if err != nil {
			return "", 0, err
		}
		items, end, err := decodeTrees(data[n:])
		if err != nil {
			return "", 0, err
		}
		if len(bytes.Trim(data[n+end:], "\x00")) > 0 {
			return "", 0, errOracle
		}
		for _, it := range items {
			if it.Kind == ItemRelation || it.Kind == ItemVartypes || it.Kind == ItemVarnames {
				return "", 0, errOracle
			}
		}
		var parts []string
		for _, o := range collectProgramObjects(items) {
			language, number := "-", "-"
			if o.Language != nil {
				language = strconv.FormatUint(uint64(*o.Language), 10)
			}
			if o.BlockNumber != nil {
				number = strconv.FormatUint(uint64(*o.BlockNumber), 10)
			}
			parts = append(parts, fmt.Sprintf("%d:%d:%s:%s:%d:%d:%s", o.RelationID, o.ClassID, hexOf([]byte(o.Name)),
				language, boolBit(o.KnowhowProtected), boolBit(o.Unlinked), number))
		}
		if len(parts) == 0 {
			return "none", 0, nil
		}
		return strings.Join(parts, ";"), 0, nil
	case "commentobjects":
		_, n, err := vlq.DecodeUint64(data)
		if err != nil {
			return "", 0, err
		}
		if n < len(data) && data[n] != ElementStartOfObject && bytes.IndexByte(data[n:], ElementStartOfObject) >= 0 {
			return "", 0, errOracle
		}
		items, err := DecodeTrees(data[n:])
		if err != nil {
			return "", 0, err
		}
		var parts []string
		for _, o := range commentCandidates(items) {
			fields := []string{strconv.FormatUint(uint64(o.rid), 10), strconv.FormatUint(uint64(o.classID), 10),
				hexOf([]byte(o.name)), strconv.Itoa(boolBit(o.area)), strconv.Itoa(boolBit(o.root))}
			for _, d := range o.documents {
				fields = append(fields, hexOf(d))
			}
			parts = append(parts, strings.Join(fields, ":"))
		}
		if len(parts) == 0 {
			return "none", 0, nil
		}
		return strings.Join(parts, ";"), 0, nil
	case "linecomments":
		if len(data) < 1 || 1+int(data[0]) > len(data) || !utf8.Valid(data[1:1+int(data[0])]) || !utf8.Valid(data[1+int(data[0]):]) {
			return "", 0, errOracle
		}
		root, err := parseXML(string(data[1+int(data[0]):]))
		if err != nil {
			return "", 0, err
		}
		m := lineCommentsOf([]*xmlNode{root}, string(data[1:1+int(data[0])]))
		if len(m.names) == 0 {
			return "none", 0, nil
		}
		parts := make([]string, len(m.names))
		for i, name := range m.names {
			parts[i] = hexOf([]byte(name)) + "=" + textsText(m.byKey[name])
		}
		return strings.Join(parts, ";"), 0, nil
	case "interface", "tagxml":
		var iface BlockInterface
		var err error
		if kind == "interface" {
			if len(data) < 3 || !utf8.Valid(data[3:]) {
				return "", 0, errOracle
			}
			iface, err = ParseBlockInterface(string(data[3:]), int(binary.BigEndian.Uint16(data)), int(data[2]))
		} else {
			if !utf8.Valid(data) {
				return "", 0, errOracle
			}
			iface, err = parseTagInterface([]string{string(data)})
		}
		if err != nil {
			return "", 0, err
		}
		return interfaceText(iface), 0, nil
	case "idpath":
		return oracleIDPath(data)
	case "resolve":
		return oracleResolve(data)
	case "gcm24":
		if len(data) < 32 {
			return "", 0, errors.New("key and IV")
		}
		sealed, tag, err := sessionkey.Gcm24Encrypt(data[:16], data[16:32], data[32:])
		if err != nil {
			return "", 0, err
		}
		return hex.EncodeToString(sealed) + "/" + hex.EncodeToString(tag[:]), 0, nil
	case "plcsimecho":
		patched := patchPlcsimServerSessionVersion(data)
		if len(patched) == 0 {
			return "-", 0, nil
		}
		return hex.EncodeToString(patched), 0, nil
	case "plcsimblob":
		if len(data) != 20+24+24+16+32+64 {
			return "", 0, errors.New("sizes")
		}
		blob, key, err := sessionkey.PlcsimBlob(data[116:180], data[0:20], data[20:44], data[44:68], data[68:84], data[84:116])
		if err != nil {
			return "", 0, err
		}
		return hex.EncodeToString(blob) + "/" + hex.EncodeToString(key), 0, nil
	case "plcsimlegit":
		if len(data) < 20+24+16+32+64 || !utf8.Valid(data[156:]) {
			return "", 0, errors.New("sizes or password")
		}
		blob, err := sessionkey.PlcsimLegitimation(data[92:156], data[0:20], data[20:44], string(data[156:]), data[44:60], data[60:92])
		if err != nil {
			return "", 0, err
		}
		return hex.EncodeToString(blob), 0, nil
	case "alarmrecords":
		items, end, err := decodeTrees(data)
		if err != nil {
			return "", 0, err
		}
		var records []string
		for _, object := range splitObjects(items) {
			if !isAlarmObject(object) {
				continue
			}
			r, err := alarmRecordOf(object)
			if err != nil {
				return "", 0, err
			}
			records = append(records, alarmRecordText(r))
		}
		return strings.Join(records, ";"), end, nil
	case "presets":
		var parts []string
		for pos := range data {
			id, ok := presetHeader(data, pos)
			if !ok {
				continue
			}
			if p, ok := presetIdentities[id]; ok {
				parts = append(parts, fmt.Sprintf("%d:%s:%08x", pos, strings.ReplaceAll(p.Kind, " ", "_"), p.Version))
			}
		}
		if len(parts) == 0 {
			return "none", 0, nil
		}
		return strings.Join(parts, ";"), 0, nil
	case "inflate":
		dict, stream, err := splitDictionary(data)
		if err != nil {
			return "", 0, err
		}
		out, truncated, err := inflateRaw(stream, dict)
		if err != nil {
			return "", 0, err
		}
		if truncated {
			return "truncated", 0, nil
		}
		return hexOf(out), 0, nil
	case "explorexml":
		dict, reply, err := splitDictionary(data)
		if err != nil {
			return "", 0, err
		}
		dicts := ZlibDictionaries{}
		if len(dict) > 0 {
			dicts[adler32.Checksum(dict)] = ZlibDictionary{Data: dict}
		}
		text, ok, err := findAndDecompress(reply, dicts)
		if err != nil {
			return "", 0, err
		}
		if !ok {
			return "none", 0, nil
		}
		return "t" + hexOf([]byte(text)), 0, nil
	}
	return "", 0, errOracle
}

// xmlText is an element as (TAG,NAME=VALUE,...,TEXT,CHILD,...,TAIL), strings in hex.
func xmlText(n *xmlNode) string {
	opt := func(s string, ok bool) string {
		if !ok {
			return "-"
		}
		return "t" + hexOf([]byte(s))
	}
	var b strings.Builder
	b.WriteString("(" + hexOf([]byte(n.tag)))
	for _, a := range n.attrs {
		b.WriteString("," + hexOf([]byte(a.name)) + "=" + hexOf([]byte(a.value)))
	}
	b.WriteString("," + opt(n.text, n.hasText))
	for _, c := range n.children {
		b.WriteString("," + xmlText(c))
	}
	b.WriteString("," + opt(n.tail, n.hasTail) + ")")
	return b.String()
}

func boolBit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func textsText(t texts) string {
	parts := make([]string, len(t))
	for i, x := range t {
		parts[i] = hexOf([]byte(x.Language)) + ":" + hexOf([]byte(x.Text))
	}
	return strings.Join(parts, ",")
}

func memberText(m *InterfaceMember) string {
	referenced := "-"
	if m.ReferencedType != "" {
		referenced = hexOf([]byte(m.ReferencedType))
	}
	var b strings.Builder
	b.WriteString("(" + strings.Join([]string{hexOf([]byte(m.Name)), hexOf([]byte(m.DataType)), strconv.FormatInt(m.LID, 10),
		strconv.FormatInt(m.Offset, 10), strconv.FormatInt(m.RID, 10), hexOf([]byte(m.Section)), strconv.FormatInt(m.ID, 10),
		referenced}, ":"))
	for _, f := range m.Fields {
		b.WriteString("," + memberText(f))
	}
	return b.String() + ")"
}

func interfaceText(i BlockInterface) string {
	var b strings.Builder
	b.WriteString("[")
	for _, m := range i.Members {
		b.WriteString(memberText(m))
	}
	source, kind := "-", "-"
	if i.Source != "" {
		source = hexOf([]byte(i.Source))
	}
	if i.Kind != "" {
		kind = hexOf([]byte(i.Kind))
	}
	refs := make([]string, len(i.References))
	for j, r := range i.References {
		refs[j] = hexOf([]byte(r))
	}
	b.WriteString("];" + source + ";" + kind + ";" + strings.Join(refs, ","))
	return b.String()
}

// splitDictionary splits a UInt16 length, a dictionary and the rest.
func splitDictionary(data []byte) ([]byte, []byte, error) {
	if len(data) < 2 {
		return nil, nil, errOracle
	}
	n := int(binary.BigEndian.Uint16(data))
	if 2+n > len(data) {
		return nil, nil, errOracle
	}
	return data[2 : 2+n], data[2+n:], nil
}

func oracleIM(kind string, data []byte) (string, int, error) {
	var blockType uint16
	var widths []int
	switch kind {
	case "im0":
		blockType, widths = im0BlockType, []int{2, 20, 16, 2, 4, 10}
	case "im1":
		blockType, widths = im1BlockType, []int{32, 22}
	case "im2":
		blockType, widths = im2BlockType, []int{16}
	case "im3":
		blockType, widths = im3BlockType, []int{54}
	}
	size := imHeader
	for _, w := range widths {
		size += w
	}
	if err := checkIMRecord(data, blockType, size); err != nil {
		return "", 0, err
	}
	if kind == "im0" {
		var id Identification
		if err := decodeIMRecord(&id, IDIM0Data, data); err != nil {
			return "", 0, err
		}
		return fmt.Sprintf("%s/%s/%d/%c%d.%d.%d", hexOf(data[imHeader+2:imHeader+22]), hexOf(data[imHeader+22:imHeader+38]),
			*id.HardwareRevision, data[imHeader+40], data[imHeader+41], data[imHeader+42], data[imHeader+43]), 0, nil
	}
	parts := make([]string, len(widths))
	offset := imHeader
	for i, w := range widths {
		parts[i] = hexOf(data[offset : offset+w])
		offset += w
	}
	return strings.Join(parts, "/"), 0, nil
}

func hasObject(items []Item, relationID uint32) bool {
	for _, it := range items {
		if it.Kind == ItemObjectStart && it.RelationID == relationID {
			return true
		}
	}
	return false
}

func blockPropsText(p BlockProperties) string {
	texts := func(list []Text) string {
		parts := make([]string, len(list))
		for i, t := range list {
			parts[i] = fmt.Sprintf("%d=%s", t.LCID, hexOf(t.Text))
		}
		return strings.Join(parts, ",")
	}
	or := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	name := "-"
	if p.Name != nil {
		name = hexOf(p.Name)
	}
	typeInfo := "-"
	if p.TypeInfoRID != nil {
		typeInfo = strconv.FormatUint(uint64(*p.TypeInfoRID), 10)
	}
	kind := p.DataBlockKind()
	if kind == "" && p.BlockType() == "DB" {
		kind = "?"
	}
	return strings.Join([]string{or(p.BlockType()), name, optUint(p.Number), optUint(p.Language), optUint(p.LoadMemory),
		optUint(p.WorkMemory), optUint(p.CodeModified), optUint(p.InterfaceModified), optUint(p.DataModified),
		optUint(p.LastLoaded), texts(p.Title), texts(p.Comment), typeInfo, or(kind)}, "/")
}

// exploreItemsChecked reads an EXPLORE reply as a controller sends it: return value,
// ExploreId, IntegrityId, the objects and a zero trailer.
func exploreItemsChecked(data []byte) ([]Item, error) {
	header := true
	return exploreItems(data, &header, true)
}

// writeReplyErrors reads a SetMultiVariables reply for count items as s7commplus-lean
// WriteReply.itemErrors does: refused is true for a request refused as a whole.
func writeReplyErrors(payload []byte, count int) (map[int]uint64, bool, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return nil, false, err
	}
	errs := map[int]uint64{}
	outside := false
	for {
		item, err := c.vu32()
		if err != nil {
			return nil, false, err
		}
		if item == 0 {
			break
		}
		code, err := c.vu64()
		if err != nil {
			return nil, false, err
		}
		if _, dup := errs[int(item)]; dup || item > uint32(count) {
			outside = true
		}
		errs[int(item)] = code
	}
	perItem := rv == 0 || ((rv>>32)&0xff == 0 && rv&0xffff == serviceExecutedWithPartialError && len(errs) > 0)
	if !perItem {
		return nil, true, nil
	}
	if outside {
		return nil, false, errOracle
	}
	return errs, false, nil
}

// sortIncoming says what a reply wait does with frame, the first fragment of a message,
// while it waits for the reply with sequence number expected.
func sortIncoming(expected uint16, frame []byte) (string, error) {
	if len(frame) >= 4 && frame[0] == ProtocolID && frame[1] == VersionSystemEvent {
		length := int(binary.BigEndian.Uint16(frame[2:]))
		end := min(4+length, len(frame))
		if err := checkSystemEvent(frame[4:end]); err != nil {
			return "", err
		}
		return "skip", nil
	}
	if len(frame) < 4 || frame[0] != ProtocolID {
		return "", errOracle
	}
	length := int(binary.BigEndian.Uint16(frame[2:]))
	data := frame[4:min(4+length, len(frame))]
	message, err := plainFragment(frame[1], data)
	if err != nil {
		return "", err
	}
	switch classifyIncoming(message, expected) {
	case incomingNotification:
		return "note:" + hexOf(message), nil
	case incomingStale:
		return "stale", nil
	case incomingReply:
		return "reply", nil
	}
	return "", errOracle
}

// oneChunk is a chunkSource that delivers its bytes once.
type oneChunk struct{ data []byte }

func (s *oneChunk) receive(time.Time) ([]byte, error) {
	if s.data == nil {
		return nil, connectionError("end of input")
	}
	d := s.data
	s.data = nil
	return d, nil
}

// reassembleMessage reads one whole message from data, which must hold nothing else.
func reassembleMessage(data []byte) (byte, []byte, error) {
	s := &pduStream{source: &oneChunk{data: data}}
	version, message, err := s.next(time.Time{}, func(_ byte, d []byte) ([]byte, error) { return d, nil })
	if err != nil {
		return 0, nil, err
	}
	if version == VersionSystemEvent || len(s.buf) != 0 {
		return 0, nil, errOracle
	}
	return version, message, nil
}

// refItem is one item of a subscription's reference list.
type refItem struct {
	Reference, Area, CRC, SubArea uint32
	LIDs                          []uint32
}

// decodeReferenceList reads a subscription's reference list attribute value, a UDInt
// array of a list header and one record per item, as buildSubscriptionPayload writes it.
func decodeReferenceList(data []byte) (byte, []refItem, int, error) {
	c := newCursor(data)
	flags, err := c.u8()
	if err != nil {
		return 0, nil, 0, err
	}
	datatype, err := c.u8()
	if err != nil {
		return 0, nil, 0, err
	}
	if flags != 0x20 || datatype != TypeUDInt {
		return 0, nil, 0, errOracle
	}
	count, err := c.vu32()
	if err != nil {
		return 0, nil, 0, err
	}
	var values []uint32
	for i := uint32(0); i < count; i++ {
		v, err := c.vu32()
		if err != nil {
			return 0, nil, 0, err
		}
		values = append(values, v)
	}
	if len(values) < 3 || values[0]&0xffff != 0 || values[0]>>24 != 0x80 || values[1] != 0 {
		return 0, nil, 0, errOracle
	}
	counter := byte(values[0] >> 16)
	n, rest := values[2], values[3:]
	var items []refItem
	for ; n > 0; n-- {
		if len(rest) < 6 {
			return 0, nil, 0, errOracle
		}
		header := rest[0]
		ids := int(header & 0xffff)
		if header>>16 != 0x8004 || ids < 2 || rest[2] != 0 || ids-1 > len(rest)-6 {
			return 0, nil, 0, errOracle
		}
		items = append(items, refItem{rest[1], rest[3], rest[4], rest[5], rest[6 : 6+ids-1]})
		rest = rest[6+ids-1:]
	}
	if len(rest) != 0 {
		return 0, nil, 0, errOracle
	}
	return counter, items, c.offset, nil
}

func oracleIDPath(data []byte) (string, int, error) {
	if len(data) < 1 {
		return "", 0, errOracle
	}
	n := int(data[0])
	if 1+n+2 > len(data) || !utf8.Valid(data[1:1+n]) {
		return "", 0, errOracle
	}
	path := string(data[1 : 1+n])
	m := int(binary.BigEndian.Uint16(data[1+n:]))
	start := 3 + n
	if start+m > len(data) || !utf8.Valid(data[start:start+m]) || !utf8.Valid(data[start+m:]) {
		return "", 0, errOracle
	}
	main, err := ParseBlockInterface(string(data[start:start+m]), 250_000, 64)
	if err != nil {
		return "", 0, err
	}
	types := map[string][]*InterfaceMember{}
	if rest := data[start+m:]; len(rest) > 0 {
		t, err := ParseBlockInterface(string(rest), 250_000, 64)
		if err != nil {
			return "", 0, err
		}
		for _, r := range main.References {
			types[r] = t.Members
		}
	}
	name, ok := ResolveIDPath(main.Members, path, types)
	if !ok {
		return "none", 0, nil
	}
	return hexOf([]byte(name)), 0, nil
}

// oracleResolve feeds CommentCollector the blocks and process areas of the input and
// resolves their comments (s7commplus-lean DecodeMain resolveLine).
func oracleResolve(data []byte) (string, int, error) {
	if len(data) < 6 {
		return "", 0, errOracle
	}
	maxComments := int(binary.BigEndian.Uint32(data))
	maxDepth := int(data[4])
	count := int(data[5])
	pos := 6
	str16 := func() (string, error) {
		if pos+2 > len(data) {
			return "", errOracle
		}
		n := int(binary.BigEndian.Uint16(data[pos:]))
		if pos+2+n > len(data) || !utf8.Valid(data[pos+2:pos+2+n]) {
			return "", errOracle
		}
		t := string(data[pos+2 : pos+2+n])
		pos += 2 + n
		return t, nil
	}
	areaRIDs := []uint32{80, 81, 82, 84, 83}
	cc := NewCommentCollector(nil)
	streamsOf := func(kinds [2]string, texts [2]string) []PresetStream {
		var out []PresetStream
		for i, t := range texts {
			if t != "" {
				out = append(out, PresetStream{Kind: kinds[i], Text: t})
			}
		}
		return out
	}
	for range count {
		if pos >= len(data) {
			return "", 0, errOracle
		}
		kind := data[pos]
		pos++
		switch {
		case kind <= 1:
			var docs [3]string
			for i := range docs {
				t, err := str16()
				if err != nil {
					return "", 0, err
				}
				docs[i] = t
			}
			name := docs[0]
			if name == "" {
				continue
			}
			if kind == 0 && !cc.rootSeen[name] {
				cc.rootSeen[name] = true
				cc.roots = append(cc.roots, name)
			}
			if docs[1] == "" && docs[2] == "" {
				continue
			}
			if bc, err := blockCommentsFor(streamsOf([2]string{kindIntfDesc, kindLineComments}, [2]string{docs[1], docs[2]})); err == nil {
				cc.blocks[name] = bc
			}
		case kind == 2:
			if pos >= len(data) {
				return "", 0, errOracle
			}
			index := int(data[pos])
			pos++
			tags, err := str16()
			if err != nil {
				return "", 0, err
			}
			lines, err := str16()
			if err != nil {
				return "", 0, err
			}
			if index >= len(areaRIDs) {
				return "", 0, errOracle
			}
			if tags == "" && lines == "" {
				continue
			}
			rid := areaRIDs[index]
			if bc, err := areaCommentsFor(streamsOf([2]string{kindTagInterface, kindTagComments}, [2]string{tags, lines})); err == nil {
				if _, ok := cc.areas[rid]; !ok {
					cc.areaOrder = append(cc.areaOrder, rid)
				}
				cc.areas[rid] = bc
			}
		default:
			return "", 0, errOracle
		}
	}
	if pos >= len(data) {
		return "", 0, errOracle
	}
	queryCount := int(data[pos])
	pos++
	type query struct{ name, language string }
	var queries []query
	for range queryCount {
		name, err := str16()
		if err != nil {
			return "", 0, err
		}
		language, err := str16()
		if err != nil {
			return "", 0, err
		}
		queries = append(queries, query{name, language})
	}
	comments, err := cc.Resolve(maxComments, maxDepth)
	if err != nil {
		return "", 0, err
	}
	entries := make([]string, len(comments.names))
	for i, name := range comments.names {
		entries[i] = hexOf([]byte(name)) + "=" + textsText(comments.entries[name])
	}
	languages := make([]string, len(comments.LanguagesPresent))
	for i, l := range comments.LanguagesPresent {
		languages[i] = hexOf([]byte(l))
	}
	answers := make([]string, len(queries))
	for i, q := range queries {
		found := "-"
		if t, ok := comments.Find(q.name, q.language); ok {
			found = hexOf([]byte(t))
		}
		answers[i] = found + "/" + textsText(comments.Languages(q.name))
	}
	text := strings.Join(entries, ";") + "|" + strings.Join(languages, ",") + "|" + strings.Join(answers, ",")
	return text, 0, nil
}

func alarmRecordText(r alarmRecord) string {
	opt := func(n *big.Int) string {
		if n == nil {
			return "-"
		}
		return n.String()
	}
	name := "?"
	if r.name != nil {
		name = hexOf(r.name)
	}
	values := make([]string, len(r.associated))
	for i, v := range r.associated {
		values[i] = hexOf(v.Raw)
	}
	texts := make([]string, len(r.texts))
	for i, t := range r.texts {
		parts := make([]string, len(t.texts))
		for j, x := range t.texts {
			parts[j] = hexOf(x)
		}
		texts[i] = fmt.Sprintf("%d=%s", t.language, strings.Join(parts, "/"))
	}
	return strings.Join([]string{r.cpuAlarmID.String(), r.allStatesInfo.String(), r.domain.String(), r.messageType.String(),
		r.sequenceCounter.String(), name, r.state, opt(r.timestamp), opt(r.acknowledgeTimestamp), hexOf(r.hmiInfo),
		strings.Join(values, ","), strings.Join(texts, ",")}, "|")
}
