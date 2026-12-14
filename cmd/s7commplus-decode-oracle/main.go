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
	default:
		return "err"
	}
	if err != nil {
		return "err"
	}
	return fmt.Sprintf("ok %d %d", value, n)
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
