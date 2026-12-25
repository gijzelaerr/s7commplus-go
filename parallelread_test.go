package s7commplus

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// setupReplies are the replies of s7commplus's emulator: COTP confirm, CreateObject, SessionSetup and
// protection level (refused).
var setupReplies = []string{
	"0300000e09d00001000100c0010a",
	"0300004002f0807201003132000004ca00000000000002018780808001a100000001000000a38231000401a38232000201a38232000401a20000000072010000",
	"0300001c02f0807201000d3200000542000000010000000072010000",
	"0300001f02f080720100103200000586000000020000001002000072010000",
}

func playedValue(sequence, value byte) []byte {
	reply, _ := hex.DecodeString("0300002602f08072010017320000054c00000003000001001400040001020300000072010000")
	reply[19], reply[27] = sequence, value
	return reply
}

func playedRefusal(sequence byte) []byte {
	reply, _ := hex.DecodeString("0300001d02f0807201000e320000054c00000003001100000072010000")
	reply[19] = sequence
	return reply
}

func readPlayedRequest(conn net.Conn) error {
	var header [4]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return err
	}
	_, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(header[2:]))-4)
	return err
}

// dialScript connects a client with two requests of one item in flight to a server that answers the
// session setup and then runs script.
func dialScript(t *testing.T, script func(net.Conn) error) (*Client, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	played := make(chan error, 1)
	go func() {
		played <- func() error {
			conn, err := listener.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			for _, reply := range setupReplies {
				if err := readPlayedRequest(conn); err != nil {
					return err
				}
				frame, _ := hex.DecodeString(reply)
				if _, err := conn.Write(frame); err != nil {
					return err
				}
			}
			return script(conn)
		}()
	}()
	client, err := Dial(context.Background(), listener.Addr().String(),
		&Options{Timeout: 5 * time.Second, MaxParallel: 2, Limits: Limits{MaxItems: 1}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, played
}

func TestLargeReadSendsAtMostMaxParallelRequestsAhead(t *testing.T) {
	client, played := dialScript(t, func(conn net.Conn) error {
		if err := errors.Join(readPlayedRequest(conn), readPlayedRequest(conn)); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, _ := conn.Read(make([]byte, 1)); n != 0 {
			return errors.New("a third request came before the first reply")
		}
		_ = conn.SetReadDeadline(time.Time{})
		_, _ = conn.Write(playedValue(3, 10))
		if err := readPlayedRequest(conn); err != nil {
			return err
		}
		_, err := conn.Write(append(playedValue(4, 11), playedValue(5, 12)...))
		return err
	})
	results, err := client.ReadMulti([]Address{DBAddress(1, 0, 4), DBAddress(1, 4, 4), DBAddress(1, 8, 4)})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []byte{10, 11, 12} {
		if raw := results[i].Value.Raw; results[i].Err != nil || len(raw) == 0 || raw[0] != want {
			t.Errorf("item %d: %v, %v", i, raw, results[i].Err)
		}
	}
	if err := <-played; err != nil {
		t.Error(err)
	}
}

func TestRefusedRequestLeavesTheSessionUsable(t *testing.T) {
	client, played := dialScript(t, func(conn net.Conn) error {
		if err := errors.Join(readPlayedRequest(conn), readPlayedRequest(conn)); err != nil {
			return err
		}
		_, _ = conn.Write(append(playedRefusal(3), playedValue(4, 11)...))
		if err := readPlayedRequest(conn); err != nil {
			return err
		}
		_, err := conn.Write(playedValue(5, 12))
		return err
	})
	results, err := client.ReadMulti([]Address{DBAddress(1, 0, 4), DBAddress(1, 4, 4)})
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Err == nil || results[1].Err != nil {
		t.Errorf("got %v", results)
	}
	if data, err := client.ReadDB(1, 8, 4); err != nil || data[0] != 12 {
		t.Errorf("the next read: %v, %v", data, err)
	}
	if err := <-played; err != nil {
		t.Error(err)
	}
}
