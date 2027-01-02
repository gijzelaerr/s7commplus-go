// Command s7commplus-cli is a command-line S7CommPlus client with the commands and output
// of s7commplus-lean's s7commplus-lean-cli, so that the same integration tests drive both:
//
//	s7commplus-cli [--emulator] [--max-items N] [--max-request-bytes N]
//	    [--sessionkey] [--session-key-fingerprint FF:KEYID] [--test-key2 HEX] [--renew]
//	    [--pin SHA256HEX | --insecure | --tls-ca PEM] [--tls-cert PEM --tls-key PEM]
//	    [--password PW [--user NAME]] HOST PORT COMMAND...
//
//	info                               session id, version, TLS, SessionKey, protection
//	                                   level and device string, one per line
//	read DB START SIZE                 the bytes as hex
//	write DB START HEX
//	browse                             "number name" per data block
//	cpu-state                          RUN, STOP or UNKNOWN
//	block-properties RID               one "field value" line per property sent
//	read-lids AREA LID...              the datatype and the value's bytes
//	type-of AREA                       the type-info id of an access area
//	type-info                          every type object and its members
//	symbols                            every tag of every data block and process area
//	read-tag BLOCK.TAG                 a tag's datatype and bytes
//	read-multi DB:START:SIZE...        one line per range
//	write-multi DB:START:HEX...        one line per item
//	read-lids-multi AREA:LID:LID...    one line per variable
//	write-lids-multi AREA:LID:LID=HEX...  one line per variable
//	read-tags BLOCK.TAG...             one line per tag
//	tag-details                        retain, accessible, writable and visible of every tag
//	languages, text-lists [LCID...], alarm-texts [LCID...], alarm-classes, alarm-messages
//	                                   the texts the PLC holds, and its active alarms with them
//	program-structure                  the blocks and tag tables with their folders
//	cycle-time, memory-usage, limits   the state of the CPU and what it allows its clients
//	snapshot DB                        every value of a data block at once
//	load-snapshot DB TYPE_INFO LAYOUT_STAMP CLASSIC RETAIN VOLATILE --allow-control
//	reset-to-start-values DB --allow-control
//	traces, stored-traces              the trace jobs and the saved measurements
//	create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE --allow-control
//	enable-trace ID on|off --allow-control
//	delete-trace ID --allow-control, delete-stored-trace ID --allow-control
//	watch-block COUNT NAME REQUEST TRIGGER --allow-control
//	subscribe COUNT AREA:LID:LID...    COUNT notifications, "REF=HEX" per item, then unsubscribe
//
// docs/CLI.md of s7commplus-lean describes what the commands from tag-details to watch-block
// print. Loading a snapshot or the start values overwrites every value of the block and needs
// --session-role 1, which asks the PLC for that role at connect.
//
// The multi-item commands print, per item in order, the bytes as hex (read-multi), the
// datatype and bytes (read-lids-multi), ok (write-multi, write-lids-multi, which writes
// each value as a BLOB), or "error 0xCODE" with the PLC's error for that item; they exit
// 0 when some items fail. --max-items and --max-request-bytes set the batch limits
// (defaults 50 and 900; 0 turns a limit off). --emulator says the peer is the s7commplus
// emulator, whose EXPLORE replies have no ExploreId before the objects and whose
// SessionKey replies place their IntegrityIds differently from a controller's.
//
// A V1 SessionKey session starts whenever the PLC asks for one; --sessionkey is accepted
// for s7commplus-lean-cli's command lines. --session-key-fingerprint FF:KEYID names the
// public key for a PLC that advertises only its key family or none; without it the client
// tries the family's bundled keys. --test-key2 HEX uses that key2 instead of a
// random one, so the session key matches the one an emulator holds, and --password PW
// legitimates the session. --renew renews the session key once after connecting.
//
// --pin, --insecure and --tls-ca run the session over TLS, as s7commplus-lean-tls-cli
// does: --pin checks the SHA-256 fingerprint of the PLC certificate (colons allowed),
// --insecure accepts any certificate and says so, --tls-ca verifies it against a CA (and
// the host name). --tls-cert and --tls-key offer a client certificate. Over TLS,
// --password legitimates the session in the exchange the firmware expects and --user
// adds a user name to the new exchange.
//
// Areas and LIDs are decimal or 0x hex; a data block's area is 0x8A0E0000 plus its
// number, I, Q and M are 80, 81 and 82. Codes print as 0x and upper-case hex.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	s7 "github.com/gijzelaerr/s7commplus-go"
)

const usage = "usage: s7commplus-cli [--emulator] [--timeout SECONDS] [--session-role N] [--max-items N] [--max-request-bytes N] [--sessionkey] [--session-key-fingerprint FF:KEYID] [--test-key2 HEX] [--renew] " +
	"[--pin SHA256HEX | --insecure | --tls-ca PEM] [--tls-cert PEM --tls-key PEM] [--password PW [--user NAME]] HOST PORT " +
	"(info | read DB START SIZE | write DB START HEX | browse | cpu-state | block-properties RID | read-lids AREA LID... | " +
	"type-of AREA | type-info | symbols | read-tag BLOCK.TAG | read-tags BLOCK.TAG... | " +
	"read-multi DB:START:SIZE... | write-multi DB:START:HEX... | read-lids-multi AREA:LID:LID... | " +
	"write-lids-multi AREA:LID:LID=HEX... | subscribe COUNT AREA:LID:LID... | alarms | subscribe-alarms COUNT | identification | plc-time | set-plc-time UNIX_NS | operating-state stop|run | read-value NAME | write-value NAME JSON | device-info | program-objects | explore-xml DICTDIR RID [ATTR...] | comments DICTDIR | session-info | " +
	"tag-details | languages | text-lists [LCID...] | alarm-texts [LCID...] | alarm-classes | alarm-messages | program-structure | " +
	"cycle-time | memory-usage | limits | snapshot DB | traces | stored-traces | " +
	"(load-snapshot DB TYPE_INFO LAYOUT_STAMP CLASSIC RETAIN VOLATILE | reset-to-start-values DB | " +
	"create-trace NAME REQUEST TRIGGER INTERPRETATION SIZE | enable-trace ID on|off | delete-trace ID | delete-stored-trace ID | " +
	"watch-block COUNT NAME REQUEST TRIGGER) --allow-control)"

var errUsage = errors.New("usage")

func main() {
	code, err := run(os.Args[1:])
	if errors.Is(err, errUsage) {
		fmt.Fprintln(os.Stderr, usage)
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
	}
	os.Exit(code)
}

// takeOption removes "flag N" from args and returns N, or def when absent.
func takeOption(args []string, flag string, def int) (int, []string, error) {
	for i, a := range args {
		if a != flag {
			continue
		}
		if i+1 >= len(args) {
			return 0, nil, errUsage
		}
		n, err := strconv.ParseUint(args[i+1], 10, 31)
		if err != nil {
			return 0, nil, errUsage
		}
		rest := append(append([]string(nil), args[:i]...), args[i+2:]...)
		return int(n), rest, nil
	}
	return def, args, nil
}

func limit(n int) int {
	if n == 0 {
		return -1 // off
	}
	return n
}

func run(args []string) (int, error) {
	emulator := false
	var rest []string
	for _, a := range args {
		if a == "--emulator" {
			emulator = true
		} else {
			rest = append(rest, a)
		}
	}
	maxItems, rest, err := takeOption(rest, "--max-items", 50)
	if err != nil {
		return 2, err
	}
	maxBytes, rest, err := takeOption(rest, "--max-request-bytes", 900)
	if err != nil {
		return 2, err
	}
	opts := &s7.Options{Limits: s7.Limits{MaxItems: limit(maxItems), MaxRequestBytes: limit(maxBytes)}, Emulator: emulator}
	var user, certFile, keyFile string
	renew := false
	hasPassword, hasUser := false, false
	for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
		switch {
		case rest[0] == "--pin" && len(rest) > 1:
			pin, err := parseHex(strings.ReplaceAll(rest[1], ":", ""))
			if err != nil || len(pin) != 32 || opts.TLS {
				return 2, errUsage
			}
			opts.TLS, opts.TLSCertFingerprint = true, pin
			rest = rest[2:]
		case rest[0] == "--insecure":
			if opts.TLS {
				return 2, errUsage
			}
			opts.TLS, opts.TLSInsecureSkipVerify = true, true
			rest = rest[1:]
		case rest[0] == "--tls-ca" && len(rest) > 1:
			pem, err := os.ReadFile(rest[1])
			if err != nil {
				return 2, err
			}
			pool, err := s7.LoadCertPool(pem)
			if err != nil || opts.TLS {
				return 2, errUsage
			}
			opts.TLS, opts.TLSRootCAs = true, pool
			rest = rest[2:]
		case rest[0] == "--tls-cert" && len(rest) > 1:
			certFile, rest = rest[1], rest[2:]
		case rest[0] == "--tls-key" && len(rest) > 1:
			keyFile, rest = rest[1], rest[2:]
		case rest[0] == "--user" && len(rest) > 1 && !hasUser:
			user, hasUser = rest[1], true
			rest = rest[2:]
		case rest[0] == "--timeout" && len(rest) > 1:
			seconds, err := strconv.ParseFloat(rest[1], 64)
			if err != nil || seconds <= 0 || seconds > 3600 {
				return 2, errUsage
			}
			opts.Timeout = time.Duration(seconds * float64(time.Second))
			rest = rest[2:]
		case rest[0] == "--session-role" && len(rest) > 1:
			role, err := parseNumber(rest[1], 32)
			if err != nil {
				return 2, errUsage
			}
			opts.SessionRole = uint32(role)
			rest = rest[2:]
		case rest[0] == "--renew":
			renew = true
			rest = rest[1:]
		case rest[0] == "--sessionkey":
			// SessionKey sessions start whenever the PLC asks for one.
			rest = rest[1:]
		case rest[0] == "--session-key-fingerprint" && len(rest) > 1:
			opts.SessionKeyFingerprint = rest[1]
			rest = rest[2:]
		case rest[0] == "--test-key2" && len(rest) > 1:
			key2, err := parseHex(rest[1])
			if err != nil || len(key2) != 24 {
				return 2, errUsage
			}
			opts.TestKey2 = key2
			rest = rest[2:]
		case rest[0] == "--password" && len(rest) > 1 && !hasPassword:
			opts.Password, hasPassword = rest[1], true
			rest = rest[2:]
		default:
			return 2, fmt.Errorf("%s is not supported", rest[0])
		}
	}
	if hasUser && !hasPassword {
		return 2, errors.New("--user needs --password")
	}
	opts.Username = user
	if (certFile == "") != (keyFile == "") || certFile != "" && !opts.TLS {
		return 2, errUsage
	}
	if certFile != "" {
		certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return 2, err
		}
		opts.TLSCertificates = []tls.Certificate{certificate}
	}
	if len(rest) < 3 {
		return 2, errUsage
	}
	port, err := strconv.ParseUint(rest[1], 10, 16)
	if err != nil {
		return 2, errUsage
	}
	cmd, err := parseCommand(rest[2:])
	if err != nil {
		return 2, err
	}
	if opts.TLSInsecureSkipVerify {
		fmt.Fprintln(os.Stderr, "warning: --insecure accepts any certificate")
	}
	// Over TLS the CLI legitimates after the session opens, to report it.
	password := ""
	if opts.TLS {
		password, opts.Password, opts.Username = opts.Password, "", ""
	}
	client, err := s7.DialHostPort(context.Background(), rest[0], int(port), opts)
	if err != nil {
		return 1, err
	}
	defer client.Close()
	if renew {
		if err := client.RenewSessionKey(); err != nil {
			return 1, err
		}
	}
	if opts.TLS {
		fmt.Fprintf(os.Stderr, "connected over %s\n", client.TLSVersion())
		if password != "" {
			if err := legitimate(client, password, user); err != nil {
				return 1, err
			}
		}
	}
	if err := cmd(client); err != nil {
		return 1, err
	}
	return 0, nil
}

// legitimate legitimates a TLS session after it opens and says what it did, as
// s7commplus-lean-tls-cli does: the legacy exchange has no user name, so --user is then
// left out with a warning.
func legitimate(client *s7.Client, password, user string) error {
	mode := client.LegitimationMode()
	sendUser := user
	if mode == s7.LegitimationLegacy {
		sendUser = ""
	}
	report, err := client.Authenticate(password, sendUser)
	if err != nil {
		return err
	}
	if report == nil {
		level, _ := client.ProtectionLevel()
		fmt.Fprintf(os.Stderr, "not legitimated: the PLC grants full access (protection level %d)\n", level)
		return nil
	}
	fmt.Fprintf(os.Stderr, "legitimated (%s), protection level %d -> %d\n", report.Mode, report.Before, report.After)
	if report.Mode == s7.LegitimationLegacy && user != "" {
		fmt.Fprintln(os.Stderr, "warning: the legacy legitimation has no user name; --user was not sent")
	}
	return nil
}

// textOf is UTF-8 text, or its bytes as hex when they are not UTF-8.
func textOf(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return hex.EncodeToString(b)
}

// blockPropertiesLines are one "field value" line per property the block sent, then its
// type info and, for a data block without an IdentES document, its kind
// (s7commplus-lean blockPropertiesLines).
func blockPropertiesLines(p s7.BlockProperties) []string {
	kind := p.BlockType()
	if kind == "" {
		kind = fmt.Sprintf("class %d", p.ClassID)
	}
	lines := []string{"type " + kind}
	if p.Name != nil {
		lines = append(lines, "name "+textOf(p.Name))
	}
	for _, f := range []struct {
		field string
		value *uint64
	}{
		{"number", p.Number}, {"language", p.Language}, {"load-memory", p.LoadMemory},
		{"work-memory", p.WorkMemory}, {"code-modified", p.CodeModified},
		{"interface-modified", p.InterfaceModified}, {"data-modified", p.DataModified},
		{"last-loaded", p.LastLoaded},
	} {
		if f.value != nil {
			lines = append(lines, fmt.Sprintf("%s %d", f.field, *f.value))
		}
	}
	for _, t := range p.Title {
		lines = append(lines, fmt.Sprintf("title %d %s", t.LCID, textOf(t.Text)))
	}
	for _, t := range p.Comment {
		lines = append(lines, fmt.Sprintf("comment %d %s", t.LCID, textOf(t.Text)))
	}
	if p.TypeInfoRID != nil {
		lines = append(lines, "type-info "+s7.ShowCode(uint64(*p.TypeInfoRID)))
	}
	if kind := p.DataBlockKind(); kind != "" {
		lines = append(lines, "db-kind "+kind)
	}
	return lines
}

type command func(*s7.Client) error

func parseNumber(text string, bits int) (uint64, error) {
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
		return strconv.ParseUint(text[2:], 16, bits)
	}
	return strconv.ParseUint(text, 10, bits)
}

func parseDecimal(text string, bits int) (uint64, error) {
	return strconv.ParseUint(text, 10, bits)
}

func parseHex(text string) ([]byte, error) {
	if len(text)%2 != 0 {
		return nil, errUsage
	}
	return hex.DecodeString(text)
}

// parseItem parses DB:START:REST.
func parseItem(text string) (uint16, uint32, string, error) {
	parts := strings.Split(text, ":")
	if len(parts) != 3 {
		return 0, 0, "", errUsage
	}
	db, err1 := parseDecimal(parts[0], 16)
	start, err2 := parseDecimal(parts[1], 32)
	if err1 != nil || err2 != nil {
		return 0, 0, "", errUsage
	}
	return uint16(db), uint32(start), parts[2], nil
}

// parsePath parses AREA:LID:LID....
func parsePath(text string) (s7.Address, error) {
	parts := strings.Split(text, ":")
	if len(parts) < 2 {
		return s7.Address{}, errUsage
	}
	return parseLids(parts[0], parts[1:])
}

func parseLids(area string, lids []string) (s7.Address, error) {
	a, err := parseNumber(area, 32)
	if err != nil {
		return s7.Address{}, errUsage
	}
	address := s7.Address{Area: uint32(a)}
	for _, l := range lids {
		lid, err := parseNumber(l, 32)
		if err != nil {
			return s7.Address{}, errUsage
		}
		address.LIDs = append(address.LIDs, uint32(lid))
	}
	return address, nil
}

func valueLine(v s7.Value) string {
	return fmt.Sprintf("0x%02x %s", v.Datatype, hex.EncodeToString(v.Bytes()))
}

func errorLine(err error) string {
	var rv *s7.ReturnValueError
	if errors.As(err, &rv) {
		return "error " + s7.ShowCode(rv.Code)
	}
	return "error " + err.Error()
}

func writtenLines(n int, err error) error {
	refused := map[int]uint64{}
	var we *s7.WriteError
	if errors.As(err, &we) {
		refused = we.Refused
	} else if err != nil {
		return err
	}
	for i := 0; i < n; i++ {
		if code, ok := refused[i]; ok {
			fmt.Println("error " + s7.ShowCode(code))
		} else {
			fmt.Println("ok")
		}
	}
	return nil
}

func parseCommand(args []string) (command, error) {
	if len(args) == 0 {
		return nil, errUsage
	}
	name, args := args[0], args[1:]
	if cmd, known, err := parseProgramCommand(name, args); known {
		return cmd, err
	}
	switch {
	case name == "read" && len(args) == 3:
		db, err1 := parseDecimal(args[0], 16)
		start, err2 := parseDecimal(args[1], 32)
		size, err3 := parseDecimal(args[2], 32)
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			data, err := c.ReadDB(uint16(db), uint32(start), uint32(size))
			if err != nil {
				return err
			}
			fmt.Println(hex.EncodeToString(data))
			return nil
		}, nil
	case name == "write" && len(args) == 3:
		db, err1 := parseDecimal(args[0], 16)
		start, err2 := parseDecimal(args[1], 32)
		data, err3 := parseHex(args[2])
		if err1 != nil || err2 != nil || err3 != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error { return c.WriteDB(uint16(db), uint32(start), data) }, nil
	case name == "browse" && len(args) == 0:
		return func(c *s7.Client) error {
			blocks, err := c.ListDataBlocks()
			if err != nil {
				return err
			}
			for _, b := range blocks {
				fmt.Printf("%d %s\n", b.Number, b.Name)
			}
			return nil
		}, nil
	case name == "cpu-state" && len(args) == 0:
		return func(c *s7.Client) error {
			state, err := c.CPUState()
			if err != nil {
				return err
			}
			fmt.Println(state)
			return nil
		}, nil
	case name == "read-lids" && len(args) >= 2:
		address, err := parseLids(args[0], args[1:])
		if err != nil {
			return nil, err
		}
		return func(c *s7.Client) error {
			v, err := c.Read(address)
			if err != nil {
				return err
			}
			fmt.Println(valueLine(v))
			return nil
		}, nil
	case name == "block-properties" && len(args) == 1:
		rid, err := parseNumber(args[0], 32)
		if err != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			p, err := c.BlockProperties(uint32(rid))
			if err != nil {
				return err
			}
			for _, line := range blockPropertiesLines(p) {
				fmt.Println(line)
			}
			return nil
		}, nil
	case name == "subscribe" && len(args) >= 2:
		count, err := parseDecimal(args[0], 16)
		if err != nil || count == 0 {
			return nil, errUsage
		}
		var items []s7.SubscriptionItem
		for _, a := range args[1:] {
			address, err := parsePath(a)
			if err != nil {
				return nil, err
			}
			items = append(items, s7.SubscriptionItemOf(address))
		}
		return func(c *s7.Client) error {
			id, err := c.Subscribe(items, &s7.SubscribeOptions{Cycle: 100 * time.Millisecond})
			if err != nil {
				return err
			}
			for i := uint64(0); i < count; i++ {
				n, err := c.ReceiveNotification(5 * time.Second)
				if err != nil {
					return err
				}
				var parts []string
				for _, it := range n.Items {
					if it.Failed() {
						parts = append(parts, fmt.Sprintf("%d=error %d", it.Reference, it.Status))
					} else {
						parts = append(parts, fmt.Sprintf("%d=%s", it.Reference, hex.EncodeToString(it.Value.Bytes())))
					}
				}
				fmt.Println(strings.Join(parts, " "))
			}
			return c.Unsubscribe(id)
		}, nil
	case name == "program-objects" && len(args) == 0:
		return func(c *s7.Client) error {
			objects, err := c.ProgramObjects()
			if err != nil {
				return err
			}
			for _, o := range objects {
				number := "-"
				if n, ok := o.Number(); ok {
					number = strconv.FormatUint(uint64(n), 10)
				}
				fmt.Printf("%08x %d %s %s\n", o.RelationID, o.ClassID, number, o.Name)
			}
			return nil
		}, nil
	case name == "explore-xml" && len(args) >= 2:
		rid, err := parseNumber(args[1], 32)
		if err != nil {
			return nil, errUsage
		}
		var attributes []uint32
		for _, a := range args[2:] {
			n, err := parseNumber(a, 32)
			if err != nil {
				return nil, errUsage
			}
			attributes = append(attributes, uint32(n))
		}
		return func(c *s7.Client) error {
			dicts, err := s7.LoadZlibDictionaries(args[0])
			if err != nil {
				return err
			}
			xml, ok, err := c.ExploreXML(uint32(rid), attributes, dicts)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("no zlib stream in the reply")
			}
			fmt.Print(xml)
			return nil
		}, nil
	case name == "comments" && len(args) == 1:
		return func(c *s7.Client) error {
			dicts, err := s7.LoadZlibDictionaries(args[0])
			if err != nil {
				return err
			}
			comments, err := c.GetComments(dicts, 1_000_000, 64)
			if err != nil {
				return err
			}
			for _, name := range comments.Names() {
				text, _ := comments.Get(name)
				quoted, _ := json.Marshal(text)
				fmt.Printf("%s %s\n", name, quoted)
			}
			return nil
		}, nil
	case name == "info" && len(args) == 0:
		return func(c *s7.Client) error {
			fmt.Printf("session 0x%08x\n", c.SessionID())
			fmt.Printf("version %d\n", c.ProtocolVersion())
			fmt.Printf("tls %v\n", c.TLSVersion() != "")
			if fp, ok := c.SessionKeyFingerprint(); ok {
				fmt.Printf("session-key %s\n", fp)
			}
			if level, ok := c.ProtectionLevel(); ok {
				fmt.Printf("protection-level %d\n", level)
			} else {
				fmt.Println("protection-level none")
			}
			if device, ok := c.DeviceString(); ok {
				fmt.Printf("device %s\n", device)
			}
			return nil
		}, nil
	case name == "session-info" && len(args) == 0:
		return func(c *s7.Client) error {
			fmt.Printf("secured %v\n", c.SecuredSession())
			if roles, ok := c.ServerSessionRoles(); ok {
				fmt.Printf("roles %d\n", roles)
			} else {
				fmt.Println("roles -")
			}
			if oms, ok := c.SessionOMSVersion(); ok {
				project := "-"
				if oms.Project != nil {
					project = strconv.FormatUint(uint64(*oms.Project), 10)
				}
				fmt.Printf("oms %d %s\n", oms.System, project)
			} else {
				fmt.Println("oms -")
			}
			if fp, ok := c.SessionKeyFingerprint(); ok {
				fmt.Printf("session-key %s\n", fp)
			} else {
				fmt.Println("session-key -")
			}
			return nil
		}, nil
	case name == "device-info" && len(args) == 0:
		return func(c *s7.Client) error {
			info, ok := c.DeviceInfo()
			if !ok {
				return errors.New("the PLC sent no device string")
			}
			fmt.Printf("%s\n%s\n%s\n%s\n", info.OrderNumber, info.Firmware, info.Name, info.Family)
			return nil
		}, nil
	case name == "read-value" && len(args) == 1:
		return func(c *s7.Client) error {
			v, err := c.ReadValue(args[0])
			if err != nil {
				return err
			}
			out, err := json.Marshal(v)
			if err != nil {
				return err
			}
			fmt.Println(string(out))
			return nil
		}, nil
	case name == "write-value" && len(args) == 2:
		d := json.NewDecoder(strings.NewReader(args[1]))
		d.UseNumber()
		var raw any
		if err := d.Decode(&raw); err != nil {
			return nil, errUsage
		}
		value := jsonValue(raw)
		return func(c *s7.Client) error { return c.WriteValue(args[0], value) }, nil
	case name == "identification" && len(args) == 0:
		return func(c *s7.Client) error {
			id, err := c.ReadIdentification()
			if err != nil {
				return err
			}
			field := func(label string, value *string) {
				if value == nil {
					fmt.Printf("%s -\n", label)
				} else {
					fmt.Printf("%s %q\n", label, *value)
				}
			}
			field("order-number", id.OrderNumber)
			field("serial-number", id.SerialNumber)
			if id.HardwareRevision == nil {
				fmt.Println("hardware-revision -")
			} else {
				fmt.Printf("hardware-revision %d\n", *id.HardwareRevision)
			}
			field("firmware", id.Firmware)
			field("plant-designation", id.PlantDesignation)
			field("location", id.Location)
			field("installation-date", id.InstallationDate)
			field("additional-information", id.AdditionalInformation)
			field("module-name", id.ModuleName)
			return nil
		}, nil
	case name == "plc-time" && len(args) == 0:
		return func(c *s7.Client) error {
			t, err := c.PLCTime()
			if err != nil {
				return err
			}
			fmt.Println(t.UnixNano(), t.Format(time.RFC3339Nano))
			return nil
		}, nil
	case name == "set-plc-time" && len(args) == 1:
		ns, err := parseDecimal(args[0], 63)
		if err != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			return c.SetPLCTime(time.Unix(0, int64(ns)).UTC())
		}, nil
	case name == "operating-state" && len(args) == 1:
		state := map[string]s7.OperatingStateRequest{"stop": s7.RequestStop, "run": s7.RequestRun}[args[0]]
		if state == 0 {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			if err := c.SetOperatingState(state, 20*time.Second); err != nil {
				return err
			}
			now, err := c.CPUState()
			if err != nil {
				return err
			}
			fmt.Println(now)
			return nil
		}, nil
	case name == "alarms" && len(args) == 0:
		return func(c *s7.Client) error {
			alarms, err := c.ReadAlarms(nil)
			if err != nil {
				return err
			}
			for _, a := range alarms {
				fmt.Println(alarmLine(a))
			}
			return nil
		}, nil
	case name == "subscribe-alarms" && len(args) == 1:
		count, err := parseDecimal(args[0], 16)
		if err != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			id, err := c.SubscribeAlarms(nil)
			if err != nil {
				return err
			}
			for i := uint64(0); i < count; i++ {
				e, err := c.ReceiveAlarms(5*time.Second, nil)
				if err != nil {
					return err
				}
				for _, a := range e.Alarms {
					fmt.Println(alarmLine(a))
				}
			}
			return c.UnsubscribeAlarms(id)
		}, nil
	case name == "type-of" && len(args) == 1:
		area, err := parseNumber(args[0], 32)
		if err != nil {
			return nil, errUsage
		}
		return func(c *s7.Client) error {
			id, err := c.TypeInfoID(uint32(area))
			if err != nil {
				return err
			}
			fmt.Println(id)
			return nil
		}, nil
	case name == "type-info" && len(args) == 0:
		return func(c *s7.Client) error {
			types, err := c.TypeInformation()
			if err != nil {
				return err
			}
			for _, t := range types {
				fmt.Printf("type %d\n", t.RelationID)
				for i, e := range t.Vartypes {
					var name []byte
					if i < len(t.Varnames) {
						name = t.Varnames[i]
					}
					fmt.Printf("  %d %d %d %s\n", e.LID(), e.SoftDatatype(), e.Kind(), s7.NameText(name))
				}
			}
			return nil
		}, nil
	case name == "symbols" && len(args) == 0:
		return func(c *s7.Client) error {
			symbols, err := c.Symbols()
			if err != nil {
				return err
			}
			for _, sym := range symbols {
				fmt.Printf("%s %s %d\n", sym.Name, s7.AccessSequence(sym.Area, sym.LIDs), sym.SoftDatatype)
			}
			return nil
		}, nil
	case name == "read-tag" && len(args) == 1:
		return func(c *s7.Client) error {
			v, err := c.ReadTag(args[0])
			if err != nil {
				return err
			}
			fmt.Println(valueLine(v))
			return nil
		}, nil
	case name == "read-tags" && len(args) > 0:
		return func(c *s7.Client) error {
			results, err := c.ReadTags(args)
			if err != nil {
				return err
			}
			for _, r := range results {
				if r.Err != nil {
					fmt.Println(errorLine(r.Err))
				} else {
					fmt.Println(valueLine(r.Value))
				}
			}
			return nil
		}, nil
	case name == "read-multi" && len(args) > 0:
		var addresses []s7.Address
		for _, a := range args {
			db, start, rest, err := parseItem(a)
			if err != nil {
				return nil, err
			}
			size, err := parseDecimal(rest, 32)
			if err != nil {
				return nil, errUsage
			}
			addresses = append(addresses, s7.DBAddress(db, start, uint32(size)))
		}
		return func(c *s7.Client) error {
			results, err := c.ReadMulti(addresses)
			if err != nil {
				return err
			}
			for _, r := range results {
				if r.Err != nil {
					fmt.Println(errorLine(r.Err))
				} else {
					fmt.Println(hex.EncodeToString(r.Value.Bytes()))
				}
			}
			return nil
		}, nil
	case name == "write-multi" && len(args) > 0:
		var items []s7.WriteItem
		for _, a := range args {
			db, start, rest, err := parseItem(a)
			if err != nil {
				return nil, err
			}
			data, err := parseHex(rest)
			if err != nil {
				return nil, errUsage
			}
			items = append(items, s7.WriteItem{Address: s7.DBAddress(db, start, uint32(len(data))), Value: s7.BlobValue(data)})
		}
		return func(c *s7.Client) error { return writtenLines(len(items), c.WriteMulti(items)) }, nil
	case name == "read-lids-multi" && len(args) > 0:
		var addresses []s7.Address
		for _, a := range args {
			address, err := parsePath(a)
			if err != nil {
				return nil, err
			}
			addresses = append(addresses, address)
		}
		return func(c *s7.Client) error {
			results, err := c.ReadMulti(addresses)
			if err != nil {
				return err
			}
			for _, r := range results {
				if r.Err != nil {
					fmt.Println(errorLine(r.Err))
				} else {
					fmt.Println(valueLine(r.Value))
				}
			}
			return nil
		}, nil
	case name == "write-lids-multi" && len(args) > 0:
		var items []s7.WriteItem
		for _, a := range args {
			path, hexText, ok := strings.Cut(a, "=")
			if !ok || strings.Contains(hexText, "=") {
				return nil, errUsage
			}
			address, err := parsePath(path)
			if err != nil {
				return nil, err
			}
			data, err := parseHex(hexText)
			if err != nil {
				return nil, errUsage
			}
			items = append(items, s7.WriteItem{Address: address, Value: s7.BlobValue(data)})
		}
		return func(c *s7.Client) error { return writtenLines(len(items), c.WriteMulti(items)) }, nil
	}
	return nil, errUsage
}

// alarmLine prints an alarm as ID STATE DOMAIN SEQUENCE NAME, then its texts by language.
func alarmLine(a s7.Alarm) string {
	line := fmt.Sprintf("0x%016X %s %d %d %s", a.CPUAlarmID, a.State, a.Domain, a.SequenceCounter, a.Name)
	languages := make([]uint32, 0, len(a.Texts))
	for l := range a.Texts {
		languages = append(languages, l)
	}
	sort.Slice(languages, func(i, j int) bool { return languages[i] < languages[j] })
	for _, l := range languages {
		line += fmt.Sprintf(" %d=%q", l, a.Texts[l].AlarmText)
	}
	return line
}

// jsonValue turns decoded JSON into what WriteValue takes: integers as int64, other
// numbers as float64.
func jsonValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
		f, _ := x.Float64()
		return f
	case []any:
		for i := range x {
			x[i] = jsonValue(x[i])
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = jsonValue(x[k])
		}
		return x
	}
	return v
}
