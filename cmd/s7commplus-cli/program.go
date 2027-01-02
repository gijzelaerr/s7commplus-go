package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	s7 "github.com/gijzelaerr/s7commplus-go"
)

// The commands on the program, its texts, the CPU and its jobs, with the output of
// s7commplus-lean-cli: the fields of a line separated by tabs, tabs, line ends and
// backslashes in a text escaped, and "-" for an absent value or no bytes.

var fieldEscapes = strings.NewReplacer("\\", "\\\\", "\t", "\\t", "\n", "\\n", "\r", "\\r")

func printRow(fields ...any) {
	shown := make([]string, len(fields))
	for i, f := range fields {
		shown[i] = fieldEscapes.Replace(fmt.Sprint(f))
	}
	fmt.Println(strings.Join(shown, "\t"))
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func orDash[T any](v *T, show func(T) string) string {
	if v == nil {
		return "-"
	}
	return show(*v)
}

func plain[T any](v T) string { return fmt.Sprint(v) }

func nanoseconds(t time.Time) string { return strconv.FormatInt(t.UnixNano(), 10) }

func bytesText(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

// printed is a command that reads something and prints it.
func printed[T any](read func(*s7.Client) (T, error), show func(T)) command {
	return func(c *s7.Client) error {
		found, err := read(c)
		if err == nil {
			show(found)
		}
		return err
	}
}

func each[T any](show func(T)) func([]T) {
	return func(items []T) {
		for _, item := range items {
			show(item)
		}
	}
}

func showTextLists(t *s7.TextLists) {
	for _, n := range t.Names {
		printRow("name", n.Name, n.Number)
	}
	for _, l := range t.Lists {
		for _, e := range l.Texts {
			printRow(l.Number, l.LanguageID, e.Value, e.Text)
		}
	}
}

func showConfiguredAlarm(a s7.ConfiguredAlarm) {
	show := func(kind, text string) {
		if text != "" {
			printRow(a.CPUAlarmID, a.Texts.LanguageID, kind, text)
		}
	}
	show("info", a.Texts.InfoText)
	show("alarm", a.Texts.AlarmText)
	for i, text := range a.Texts.AdditionalTexts {
		show(fmt.Sprintf("additional%d", i+1), text)
	}
}

func showAlarmClass(c s7.AlarmClass) {
	printRow("class", c.ID, c.Name, orDash(c.Priority, plain[int64]), orDash(c.Acknowledge, yesNo))
	for _, t := range c.DisplayNames {
		printRow("display-name", c.ID, t.LanguageID, t.Text)
	}
	for _, t := range c.ShortNames {
		printRow("short-name", c.ID, t.LanguageID, t.Text)
	}
}

func showAlarmMessage(a s7.Alarm) {
	class, producer, priority := "-", "-", "-"
	if info, ok := a.HMI(); ok {
		class, producer = orDash(info.AlarmClass, plain[uint16]), orDash(info.Producer, plain[uint8])
		priority = fmt.Sprint(info.Priority)
	}
	printRow("alarm", a.CPUAlarmID, a.State, class, producer, priority)
	var languages []int
	for l := range a.Texts {
		languages = append(languages, int(l))
	}
	sort.Ints(languages)
	for _, l := range languages {
		t := a.Texts[uint32(l)]
		if t.InfoText != "" {
			printRow("info", a.CPUAlarmID, l, t.InfoText)
		}
		if t.AlarmText != "" {
			printRow("alarm", a.CPUAlarmID, l, t.AlarmText)
		}
	}
}

func showProgramStructure(p s7.ProgramStructure) {
	for _, b := range p.Blocks {
		printRow("block", b.RelationID, b.BlockType, b.Number, b.Name, b.Subtype, b.Language, b.Modified, strings.Join(b.Folder, "/"))
	}
	for _, t := range p.TagTables {
		printRow("tag-table", t.Name, t.Modified, strings.Join(t.Folder, "/"))
	}
}

func showCycleTime(t s7.CycleTime) {
	show := func(name string, d *time.Duration) {
		if d != nil {
			fmt.Printf("%s %d\n", name, d.Nanoseconds())
		}
	}
	show("current", t.Current)
	show("shortest", t.Shortest)
	show("longest", t.Longest)
	show("minimum", t.Minimum)
	show("monitoring", t.Monitoring)
}

func showMemoryUsage(u s7.MemoryUsage) {
	show := func(name string, a *s7.MemoryArea) {
		if a != nil {
			fmt.Printf("%s %d %d\n", name, a.Total, a.Used)
		}
	}
	show("load", u.Load)
	show("work", u.Work)
	show("code", u.Code)
	show("data", u.Data)
	show("retain", u.Retain)
}

func showLimits(l s7.CommunicationLimits) {
	show := func(name string, n *int64) {
		if n != nil {
			fmt.Printf("%s %d\n", name, *n)
		}
	}
	show("tags-per-read", l.TagsPerRead)
	show("tags-per-write", l.TagsPerWrite)
	show("subscriptions", l.Subscriptions)
	show("subscriptions-free", l.SubscriptionsFree)
	show("subscribed-tags", l.SubscribedTags)
	show("subscribed-tags-free", l.SubscribedTagsFree)
	show("subscription-memory", l.SubscriptionMemory)
	show("subscription-memory-free", l.SubscriptionMemoryFree)
}

func showSnapshot(s s7.DataBlockSnapshot) {
	fmt.Printf("type-info 0x%X\nlayout-stamp 0x%X\n", s.TypeInfoRID, s.LayoutStamp)
	fmt.Printf("classic %s\nretain %s\nvolatile %s\n", bytesText(s.Classic), bytesText(s.Retain), bytesText(s.Volatile))
}

func showTrace(t s7.Trace) {
	printRow(fmt.Sprintf("0x%X", t.ObjectID), t.Name, orDash(t.Enabled, yesNo), orDash(t.Permanent, yesNo),
		orDash(t.Created, nanoseconds), orDash(t.BufferSize, plain[uint64]), yesNo(t.Completed()),
		bytesText(t.Request), bytesText(t.Trigger), bytesText(t.Interpretation), bytesText(t.Samples))
}

func showStoredTrace(t s7.StoredTrace) {
	printRow(fmt.Sprintf("0x%X", t.ObjectID), t.Name, orDash(t.Activated, nanoseconds), orDash(t.Saved, nanoseconds),
		orDash(t.SequenceNumber, plain[uint64]), orDash(t.BufferSize, plain[uint64]),
		bytesText(t.Request), bytesText(t.Trigger), bytesText(t.Interpretation), bytesText(t.Samples))
}

func showTagDetails(s s7.Symbol) {
	d := s.Declared
	printRow(s.Name, yesNo(d.Retain()), yesNo(d.Accessible()), yesNo(d.Writable()), yesNo(d.Visible()))
}

// parseProgramCommand parses the commands of this file; known is false for another one.
func parseProgramCommand(name string, args []string) (cmd command, known bool, err error) {
	switch name {
	case "text-lists", "alarm-texts":
		var languages []uint32
		for _, a := range args {
			language, err := parseDecimal(a, 16)
			if err != nil {
				return nil, true, errUsage
			}
			languages = append(languages, uint32(language))
		}
		if name == "text-lists" {
			return printed(func(c *s7.Client) (*s7.TextLists, error) { return c.TextLists(languages...) }, showTextLists), true, nil
		}
		read := func(c *s7.Client) ([]s7.ConfiguredAlarm, error) { return c.AlarmTexts(languages...) }
		return printed(read, each(showConfiguredAlarm)), true, nil
	case "snapshot":
		if len(args) != 1 {
			return nil, true, errUsage
		}
		db, err := parseDecimal(args[0], 16)
		if err != nil {
			return nil, true, errUsage
		}
		return printed(func(c *s7.Client) (s7.DataBlockSnapshot, error) { return c.TakeSnapshot(uint16(db)) }, showSnapshot), true, nil
	}
	if cmd = readCommands[name]; cmd != nil {
		if len(args) > 0 {
			return nil, true, errUsage
		}
		return cmd, true, nil
	}
	parse, known := controlCommands[name]
	if !known {
		return nil, false, nil
	}
	allowed := false
	var rest []string
	for _, a := range args {
		if a == "--allow-control" {
			allowed = true
		} else {
			rest = append(rest, a)
		}
	}
	if cmd = parse(rest); cmd == nil {
		return nil, true, errUsage
	}
	if !allowed {
		return nil, true, fmt.Errorf("%s changes the PLC; add --allow-control to run it", name)
	}
	return cmd, true, nil
}

// readCommands only read, and take no arguments.
var readCommands = map[string]command{
	"tag-details":   printed((*s7.Client).Symbols, each(showTagDetails)),
	"languages":     printed((*s7.Client).Languages, each(func(l uint32) { fmt.Println(l) })),
	"alarm-classes": printed((*s7.Client).AlarmClasses, each(showAlarmClass)),
	"alarm-messages": func(c *s7.Client) error {
		lists, err := c.TextLists()
		if err != nil {
			return err
		}
		alarms, err := c.ReadAlarmsWith(nil, lists)
		each(showAlarmMessage)(alarms)
		return err
	},
	"program-structure": printed((*s7.Client).ProgramStructure, showProgramStructure),
	"cycle-time":        printed((*s7.Client).CycleTime, showCycleTime),
	"memory-usage":      printed((*s7.Client).MemoryUsage, showMemoryUsage),
	"limits":            printed((*s7.Client).CommunicationLimits, showLimits),
	"traces":            printed(func(c *s7.Client) ([]s7.Trace, error) { return c.Traces(true) }, each(showTrace)),
	"stored-traces":     printed(func(c *s7.Client) ([]s7.StoredTrace, error) { return c.StoredTraces(true) }, each(showStoredTrace)),
}

// bytesArgs parses hex arguments, "-" for no bytes.
func bytesArgs(args ...string) ([][]byte, error) {
	out := make([][]byte, len(args))
	for i, a := range args {
		if a == "-" {
			continue
		}
		var err error
		if out[i], err = parseHex(a); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// controlCommands change the PLC; each returns nil for arguments it does not take.
var controlCommands = map[string]func(args []string) command{
	"load-snapshot": func(args []string) command {
		if len(args) != 6 {
			return nil
		}
		db, err1 := parseDecimal(args[0], 16)
		typeInfo, err2 := parseNumber(args[1], 32)
		stamp, err3 := parseNumber(args[2], 64)
		parts, err4 := bytesArgs(args[3:]...)
		if errors.Join(err1, err2, err3, err4) != nil {
			return nil
		}
		s := s7.DataBlockSnapshot{Number: uint16(db), TypeInfoRID: uint32(typeInfo), LayoutStamp: stamp,
			Classic: parts[0], Retain: parts[1], Volatile: parts[2]}
		return func(c *s7.Client) error { return c.LoadSnapshot(s) }
	},
	"reset-to-start-values": func(args []string) command {
		if len(args) != 1 {
			return nil
		}
		db, err := parseDecimal(args[0], 16)
		if err != nil {
			return nil
		}
		return func(c *s7.Client) error { return c.ResetToStartValues(uint16(db)) }
	},
	"create-trace": func(args []string) command {
		if len(args) != 5 {
			return nil
		}
		parts, err1 := bytesArgs(args[1:4]...)
		size, err2 := parseDecimal(args[4], 32)
		if errors.Join(err1, err2) != nil {
			return nil
		}
		job := s7.TraceJob{Name: args[0], Request: parts[0], Trigger: parts[1], Interpretation: parts[2], BufferSize: uint32(size)}
		return func(c *s7.Client) error {
			id, err := c.CreateTrace(job)
			if err == nil {
				fmt.Printf("0x%X\n", id)
			}
			return err
		}
	},
	"enable-trace": func(args []string) command {
		if len(args) != 2 || args[1] != "on" && args[1] != "off" {
			return nil
		}
		id, err := parseNumber(args[0], 32)
		if err != nil {
			return nil
		}
		return func(c *s7.Client) error { return c.SetTraceEnabled(uint32(id), args[1] == "on") }
	},
	"delete-trace":        deleteCommand((*s7.Client).DeleteTrace),
	"delete-stored-trace": deleteCommand((*s7.Client).DeleteStoredTrace),
	"watch-block": func(args []string) command {
		if len(args) != 4 {
			return nil
		}
		count, err1 := parseDecimal(args[0], 16)
		parts, err2 := bytesArgs(args[2:]...)
		if errors.Join(err1, err2) != nil {
			return nil
		}
		return func(c *s7.Client) error {
			id, err := c.CreateBlockWatch(args[1], parts[0], parts[1])
			if err != nil {
				return err
			}
			for ; count > 0 && err == nil; count-- {
				var r s7.BlockWatchResult
				if r, err = c.ReceiveBlockWatchResult(id, 5*time.Second); err == nil {
					fmt.Printf("%d %s %s\n", r.SequenceNumber, orDash(r.Enabled, yesNo), bytesText(r.Data))
				}
			}
			return errors.Join(err, c.DeleteBlockWatch(id))
		}
	},
}

func deleteCommand(remove func(*s7.Client, uint32) error) func(args []string) command {
	return func(args []string) command {
		if len(args) != 1 {
			return nil
		}
		id, err := parseNumber(args[0], 32)
		if err != nil {
			return nil
		}
		return func(c *s7.Client) error { return remove(c, uint32(id)) }
	}
}
