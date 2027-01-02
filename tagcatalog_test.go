package s7commplus

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// fakeProgram is a tagSource that counts what is asked of it. Type 0x1000+n describes
// block n.
type fakeProgram struct {
	blocks []DataBlock
	ids    map[uint32]uint32
	times  map[uint32]string
	silent bool // does not answer for one type's time
	fail   error
	asked  []string
}

func (f *fakeProgram) dataBlocks() ([]DataBlock, error) {
	f.asked = append(f.asked, "list")
	return slices.Clone(f.blocks), f.fail
}

func (f *fakeProgram) typeObjects() ([]TypeObject, map[uint32]string, error) {
	f.asked = append(f.asked, "types")
	times := map[uint32]string{}
	for id, at := range f.times {
		times[id] = at
	}
	return nil, times, f.fail
}

func (f *fakeProgram) typeIDs(areas []uint32) ([]typeIDResult, error) {
	f.asked = append(f.asked, fmt.Sprint("ids", areas))
	out := make([]typeIDResult, len(areas))
	for i, area := range areas {
		if out[i].id = f.ids[area]; out[i].id == 0 {
			out[i].err = ErrPLC
		}
	}
	return out, f.fail
}

func (f *fakeProgram) typeTime(id uint32) (string, error) {
	f.asked = append(f.asked, fmt.Sprintf("time%x", id))
	if f.silent {
		return "", f.fail
	}
	return f.times[id], f.fail
}

func newFakeProgram() *fakeProgram {
	return &fakeProgram{
		blocks: []DataBlock{{RelationID: 1, Name: "A", Number: 1}, {RelationID: 2, Name: "B", Number: 2}},
		ids:    map[uint32]uint32{1: 0x1001, 2: 0x1002},
		times:  map[uint32]string{0x1001: "t1", 0x1002: "t2"},
	}
}

const wholeLoad = "list types ids[1]"

func TestTagCatalogComparesOnlyWhatACallNeeds(t *testing.T) {
	var c tagCatalog
	f := newFakeProgram()
	use := func(name string, generation uint64, maxAge time.Duration) string {
		t.Helper()
		f.asked = nil
		roots, _, err := c.use(f, generation, maxAge, func(r *tagRoot) bool { return r.name == name })
		if err != nil {
			t.Fatal(err)
		}
		if len(roots) != 1 || roots[0].name != name {
			t.Fatalf("roots of %s: %v", name, roots)
		}
		return strings.Join(f.asked, " ")
	}
	expect := func(step, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: asked %q, want %q", step, got, want)
		}
	}
	expect("first use", use("A", 0, time.Hour), wholeLoad)
	expect("again", use("A", 0, time.Hour), "")
	expect("before a write", use("A", 0, 0), "list ids[1] time1001")
	expect("another block", use("B", 0, time.Hour), "ids[2]")
	expect("a process area", use("MArea", 0, time.Hour), "")
	expect("after a reconnect", use("A", 1, time.Hour), "list ids[1] time1001")
	expect("the other block after a reconnect", use("B", 1, time.Hour), "ids[2] time1002")
	expect("both compared", use("B", 1, time.Hour), "")
	expect("comparisons off", use("A", 2, -1), "")

	f.times[0x1001] = "t1b"
	expect("changed type", use("A", 1, 0), "list ids[1] time1001 list types ids[1]")
	f.ids[1] = 0x1003
	f.times[0x1003] = "t3"
	expect("other type", use("A", 1, 0), "list ids[1] list types ids[1]")
	f.blocks[1].Name = "C"
	expect("renamed block", use("C", 1, 0), "list list types ids[2]")
}

func TestTagCatalogRemembersAPLCThatGivesNoTime(t *testing.T) {
	var c tagCatalog
	f := newFakeProgram()
	f.silent = true
	use := func() string {
		f.asked = nil
		if _, _, err := c.use(f, 0, 0, func(r *tagRoot) bool { return r.name == "A" }); err != nil {
			t.Fatal(err)
		}
		return strings.Join(f.asked, " ")
	}
	use()
	if got := use(); got != "list ids[1] time1001 "+wholeLoad {
		t.Errorf("first comparison asked %q", got)
	}
	// Without the time, only the whole type information shows a change.
	if got := use(); got != "list ids[1] "+wholeLoad {
		t.Errorf("second comparison asked %q", got)
	}
}

func TestTagCatalogFindsTheFirstTagOfAnArea(t *testing.T) {
	// The marker area has no type object until the program has a marker tag.
	var c tagCatalog
	f := newFakeProgram()
	match := func(r *tagRoot) bool { return r.name == "MArea" }
	for range 2 {
		f.asked = nil
		if _, _, err := c.use(f, 0, 0, match); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(f.asked, " "); got != "list list types" {
		t.Errorf("comparison asked %q", got)
	}
}

func TestTagCatalogDoesNotTrustAFailedComparison(t *testing.T) {
	var c tagCatalog
	f := newFakeProgram()
	match := func(r *tagRoot) bool { return r.name == "A" }
	if _, _, err := c.use(f, 0, 0, match); err != nil {
		t.Fatal(err)
	}
	f.fail = ErrConnection
	if _, _, err := c.use(f, 1, time.Hour, match); !errors.Is(err, ErrConnection) {
		t.Fatalf("comparison over a dropped connection: %v", err)
	}
	f.fail, f.asked = nil, nil
	if _, _, err := c.use(f, 1, time.Hour, match); err != nil || len(f.asked) == 0 {
		t.Errorf("the next use asked %q, %v", f.asked, err)
	}
}

// TestEmulatorTagCatalog starts its own emulator, with the Python that integration/run.py
// names in S7COMMPLUS_PYTHON, and changes its program under the client.
func TestEmulatorTagCatalog(t *testing.T) {
	t.Run("times", func(t *testing.T) { testEmulatorTagCatalog(t, 4, "--tags") })
	// This PLC does not give a type's modification time on its own.
	t.Run("no times", func(t *testing.T) { testEmulatorTagCatalog(t, 7, "--tags", "--no-type-times") })
}

func testEmulatorTagCatalog(t *testing.T, writeRequests int, flags ...string) {
	python := os.Getenv("S7COMMPLUS_PYTHON")
	if python == "" {
		t.Skip("S7COMMPLUS_PYTHON is not set; integration/run.py sets it")
	}
	emulator := exec.Command(python, append([]string{"integration/emulator.py"}, flags...)...)
	emulator.Stderr = os.Stderr
	stdin, err := emulator.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := emulator.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := emulator.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { stdin.Close(); _ = emulator.Wait() }()
	lines := bufio.NewReader(stdout)
	port, err := lines.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	change := func(command string) {
		t.Helper()
		if _, err := io.WriteString(stdin, command+"\n"); err != nil {
			t.Fatal(err)
		}
		if answer, err := lines.ReadString('\n'); err != nil || strings.TrimSpace(answer) != "ok" {
			t.Fatalf("%s: %q %v", command, answer, err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c, err := Dial(ctx, "127.0.0.1:"+strings.TrimSpace(port), &Options{Emulator: true, TagCheckInterval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	requests := func(op func() error) int {
		t.Helper()
		c.mu.Lock()
		before := c.s.sequence
		c.mu.Unlock()
		if err := op(); err != nil {
			t.Fatal(err)
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return int(c.s.sequence - before)
	}
	read := func(tag string, want any) func() error {
		return func() error {
			got, err := c.ReadValue(tag)
			if err == nil && fmt.Sprint(got) != fmt.Sprint(want) {
				err = fmt.Errorf("%s is %v, want %v", tag, got, want)
			}
			return err
		}
	}
	write := func(tag string, v any) func() error {
		return func() error { return c.WriteValue(tag, v) }
	}
	check := func(step string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s took %d requests, want %d", step, got, want)
		}
	}
	check("the first read", requests(read("DB6.count", 7)), 4)
	check("the next read", requests(read("DB6.limit", 100)), 1)
	check("ReadTag", requests(func() error { _, err := c.ReadTag("DB6.count"); return err }), 1)
	check("a write", requests(write("DB6.count", int64(8))), writeRequests)
	check("the read after it", requests(read("DB6.count", 8)), 1)

	// The new program has another member where count was: a write by name must not land on it.
	change("move-tags")
	if err := write("DB6.count", int64(42))(); err != nil {
		t.Fatal(err)
	}
	for tag, want := range map[string]int{"DB6.added": 99, "DB6.count": 42, "DB6.limit": 100} {
		check(tag, requests(read(tag, want)), 1)
	}

	// A name the kept list does not have is looked for in the PLC.
	change("add-db 9 4")
	if _, err := c.ReadTag("DB9.x"); err == nil || strings.Contains(err.Error(), "no data block") {
		t.Errorf("a tag of a new block without type information: %v", err)
	}
	if err := c.RefreshTagCatalog(); err != nil {
		t.Fatal(err)
	}
	check("a read after RefreshTagCatalog", requests(read("DB6.count", 42)), 2)
}
