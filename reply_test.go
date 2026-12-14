package s7commplus

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func TestReadReply(t *testing.T) {
	// rv 0; item 1 = BLOB "aabb", item 3 = USINT 7; item 2 failed with 0x8104
	payload := mustHex(t, "00"+"01"+"0014"+"00"+"02aabb"+"03"+"0002"+"07"+"00"+"02"+"828204"+"00")
	r, err := decodeReadReply(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.results(3, "read")
	if err != nil {
		t.Fatal(err)
	}
	if string(res[0].Value.Bytes()) != "\xaa\xbb" || res[2].Value.Bytes()[0] != 7 {
		t.Errorf("values %v", res)
	}
	var rv *ReturnValueError
	if !errors.As(res[1].Err, &rv) || rv.Code != 0x8104 || !errors.Is(res[1].Err, ErrPLC) {
		t.Errorf("item 2: %v", res[1].Err)
	}
	if _, err := r.results(2, "read"); !errors.Is(err, ErrProtocol) {
		t.Errorf("a reply naming item 3 of 2 must fail: %v", err)
	}
	if _, err := r.results(4, "read"); !errors.Is(err, ErrProtocol) {
		t.Errorf("an unanswered item must fail: %v", err)
	}
}

func TestReadReplyRefusedAsAWhole(t *testing.T) {
	r, err := decodeReadReply(mustHex(t, "828204"+"00"+"00"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.results(1, "read"); !errors.Is(err, ErrPLC) {
		t.Errorf("got %v", err)
	}
}

func TestReadReplyMalformed(t *testing.T) {
	for _, h := range []string{
		"",                                       // no return value
		"00",                                     // no value list
		"0001",                                   // item without value
		"00010014",                               // truncated value
		"0001001400" + "02aa",                    // BLOB shorter than its length
		"00010014000100" + "0100140001aa" + "00", // item named twice
		"00" + "00" + "01",                       // error list without code
		"00" + "00",                              // error list unterminated
	} {
		if _, err := decodeReadReply(mustHex(t, h)); err == nil {
			t.Errorf("%s: accepted", h)
		} else if !errors.Is(err, ErrProtocol) {
			t.Errorf("%s: %v is not a protocol error", h, err)
		}
	}
}

func TestWriteReply(t *testing.T) {
	errs, err := decodeWriteReply(mustHex(t, "00"), 2, "write")
	if err != nil || len(errs) != 0 {
		t.Errorf("rv 0: %v %v", errs, err)
	}
	// SERVICE_EXECUTED_WITH_PARTIAL_ERROR lists item 2
	errs, err = decodeWriteReply(mustHex(t, "13"+"02"+"828204"+"00"), 3, "write")
	if err != nil || len(errs) != 1 || errs[2] != 0x8104 {
		t.Errorf("partial: %v %v", errs, err)
	}
	// any other return value refuses each item
	errs, err = decodeWriteReply(mustHex(t, "828204"), 2, "write")
	if err != nil || len(errs) != 2 || errs[1] != 0x8104 || errs[2] != 0x8104 {
		t.Errorf("whole: %v %v", errs, err)
	}
	if _, err := decodeWriteReply(mustHex(t, "00"+"05"+"01"+"00"), 2, "write"); err == nil {
		t.Error("an error for item 5 of 2 was accepted")
	}
}

// chunks is a chunkSource that delivers fixed pieces.
type chunks [][]byte

func (c *chunks) receive(time.Time) ([]byte, error) {
	if len(*c) == 0 {
		return nil, connectionError("closed")
	}
	next := (*c)[0]
	*c = (*c)[1:]
	return next, nil
}

func TestStreamReassembly(t *testing.T) {
	event := mustHex(t, "72fe0010"+"00000000000000000000000000000000")
	src := chunks{
		mustHex(t, "72010003aabbcc"),
		event,
		mustHex(t, "7201000201"),
		mustHex(t, "0272010000"),
		mustHex(t, "72020001ff72020000"),
	}
	s := &pduStream{source: &src}
	identity := func(_ byte, d []byte) ([]byte, error) { return d, nil }
	version, msg, err := s.next(time.Time{}, identity)
	if err != nil || version != 1 || string(msg) != "\xaa\xbb\xcc\x01\x02" {
		t.Fatalf("got %d %x %v", version, msg, err)
	}
	version, msg, err = s.next(time.Time{}, identity)
	if err != nil || version != 2 || string(msg) != "\xff" {
		t.Fatalf("got %d %x %v", version, msg, err)
	}
	src = chunks{mustHex(t, "72010001aa72020001bb")}
	s = &pduStream{source: &src}
	if _, _, err := s.next(time.Time{}, identity); !errors.Is(err, ErrProtocol) {
		t.Errorf("a version change inside a reply must fail: %v", err)
	}
	src = chunks{mustHex(t, "11223344")}
	s = &pduStream{source: &src}
	if _, _, err := s.next(time.Time{}, identity); !errors.Is(err, ErrConnection) {
		t.Errorf("a non-S7CommPlus frame must fail: %v", err)
	}
}

func TestFatalSystemEvent(t *testing.T) {
	// struct with member 40305 (0x9D71) LINT -1
	payload := mustHex(t, "00000000000000000000000000000000"+"00000017"+"00000000"+"00009d71"+"00000009"+"ffffffffffffffff"+"00000000")
	if err := checkSystemEvent(payload); !errors.Is(err, ErrProtocol) {
		t.Errorf("got %v", err)
	}
	ok := mustHex(t, "00000000000000000000000000000000"+"00000017"+"00000000"+"00009d71"+"00000009"+"0000000000000001"+"00000000")
	if err := checkSystemEvent(ok); err != nil {
		t.Errorf("got %v", err)
	}
}

func FuzzReplies(f *testing.F) {
	f.Add(mustHexF("00010014000202aabb0000"))
	f.Add(mustHexF("0000000001a10000000300000000a2a3"))
	f.Add(mustHexF("13028282040000"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := decodeReadReply(data); err == nil {
			_, _ = r.results(3, "read")
		}
		_, _ = decodeWriteReply(data, 3, "write")
		_, _ = DecodeTrees(data)
		if items, err := exploreItems(data, nil, false); err == nil {
			collectDataBlocks(items)
			cpuStateOf(items)
		}
		var s session
		_ = s.applyCreateObjectReply(VersionV1, data)
		_, _ = DecodeProtectionLevel(data)
		_ = checkSystemEvent(data)
		src := chunks{data}
		st := &pduStream{source: &src}
		_, _, _ = st.next(time.Time{}, func(_ byte, d []byte) ([]byte, error) { return d, nil })
	})
}

func mustHexF(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
