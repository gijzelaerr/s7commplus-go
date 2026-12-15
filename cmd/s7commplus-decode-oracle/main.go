// Command s7commplus-decode-oracle answers the lean-s7commplus conformance corpus: `KIND HEX`
// lines in, `ok RESULT CONSUMED` or `err` out, as DecodeMain.lean answers. Kinds this
// module does not decode yet answer `err`.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	s7 "github.com/gijzelaerr/s7commplus-go"
	"github.com/gijzelaerr/s7commplus-go/vlq"
)

func answer(line string) string {
	line = strings.TrimRight(line, "\r ")
	kind, hexed, _ := strings.Cut(line, " ")
	if strings.Contains(hexed, " ") {
		return "err"
	}
	data, err := hex.DecodeString(hexed)
	if err != nil {
		return "err"
	}
	var value any
	var n int
	switch kind {
	case "u32":
		value, n, err = vlq.DecodeUint32(data)
	case "u64":
		value, n, err = vlq.DecodeUint64(data)
	case "i32":
		value, n, err = vlq.DecodeInt32(data)
	case "i64":
		value, n, err = vlq.DecodeInt64(data)
	case "pvalue":
		var v s7.Value
		v, n, err = s7.DecodePValue(data)
		value = hex.EncodeToString(v.Bytes())
	case "challenge":
		var challenge []byte
		challenge, err = s7.DecodeLegitimationChallenge(data)
		value = hex.EncodeToString(challenge)
	case "level":
		value, err = s7.DecodeProtectionLevel(data)
	case "mode":
		mode := s7.LegitimationNone
		if text, ok := s7.SessionVersionString(data); ok {
			mode = s7.DecideLegitimationMode(text)
		}
		value = mode.String()
	case "vartypes":
		var list []s7.VartypeElement
		list, n, err = s7.DecodeVartypeList(data)
		parts := make([]string, len(list))
		for i, e := range list {
			parts[i] = fmt.Sprintf("%d:%d:%d:%d:%d", e.LID(), e.SymbolCRC(), e.SoftDatatype(), e.AttributeFlags(), e.BitOffsetFlags())
		}
		value = strings.Join(parts, ";")
	case "varnames":
		var list [][]byte
		list, n, err = s7.DecodeVarnameList(data)
		parts := make([]string, len(list))
		for i, name := range list {
			parts[i] = hex.EncodeToString(name)
		}
		value = strings.Join(parts, ",")
	case "notification":
		var note s7.Notification
		note, n, err = s7.DecodeNotification(data)
		value = s7.NotificationText(note)
	case "alarm":
		var alarm s7.AlarmNotification
		alarm, n, err = s7.DecodeAlarmNotification(data)
		if err == nil && n != len(data) {
			return "err"
		}
		var ok bool
		if value, ok = s7.AlarmText(alarm); !ok && err == nil {
			return "err"
		}
	default:
		return "err"
	}
	if err != nil {
		return "err"
	}
	return fmt.Sprintf("ok %v %d", value, n)
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<16), 1<<26)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		fmt.Fprintln(out, answer(in.Text()))
	}
}
