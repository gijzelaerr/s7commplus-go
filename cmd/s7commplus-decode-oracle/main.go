// Command s7commplus-decode-oracle answers the s7commplus-lean conformance corpus: `KIND HEX`
// lines in, `ok RESULT CONSUMED` or `err` out, as DecodeMain.lean answers.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	s7 "github.com/gijzelaerr/s7commplus-go"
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
	result, n, ok := s7.DecodeOracle(kind, data)
	if !ok {
		return "err"
	}
	return fmt.Sprintf("ok %s %d", result, n)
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
