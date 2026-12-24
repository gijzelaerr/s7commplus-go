package s7commplus

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestEmulatorReconnect runs against the Python emulator when integration/run.py gives
// its address in S7COMMPLUS_EMULATOR: Reconnect sets up a new session and Resubscribe
// brings back a data subscription.
func TestEmulatorReconnect(t *testing.T) {
	address := os.Getenv("S7COMMPLUS_EMULATOR")
	if address == "" {
		t.Skip("S7COMMPLUS_EMULATOR is not set; integration/run.py sets it")
	}
	ctx := context.Background()
	c, err := Dial(ctx, address, &Options{Emulator: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	before := c.SessionID()
	item := SubscriptionItemOf(Address{Area: IDDBAccessAreaBase | 1, LIDs: []uint32{3, 0, 4}})
	old, err := c.Subscribe([]SubscriptionItem{item}, &SubscribeOptions{Cycle: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReceiveNotification(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if err := c.Reconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if c.SessionID() == before {
		t.Errorf("the session id stayed 0x%X after Reconnect", before)
	}
	if _, err := c.ReadDB(1, 0, 4); err != nil {
		t.Fatalf("read after Reconnect: %v", err)
	}
	renewed, err := c.Resubscribe()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := renewed[old]
	if !ok || len(renewed) != 1 {
		t.Fatalf("Resubscribe gave %v for subscription 0x%X", renewed, old)
	}
	n, err := c.ReceiveNotification(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if n.SubscriptionID != id || len(n.Items) != 1 || n.Items[0].Failed() {
		t.Errorf("first notification after Resubscribe: %+v", n)
	}
	if again, err := c.Resubscribe(); err != nil || len(again) != 0 {
		t.Errorf("a second Resubscribe gave %v, %v", again, err)
	}
}

// dropConnection closes the TCP connection under the client, as a PLC that resets it.
func dropConnection(c *Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.conn.Close()
}

// TestEmulatorAutoReconnect: a read that finds the connection dropped reconnects and
// runs again, a write does not, nor a read within the minimum interval, nor one while a
// subscription depends on the session.
func TestEmulatorAutoReconnect(t *testing.T) {
	address := os.Getenv("S7COMMPLUS_EMULATOR")
	if address == "" {
		t.Skip("S7COMMPLUS_EMULATOR is not set; integration/run.py sets it")
	}
	c, err := Dial(context.Background(), address, &Options{Emulator: true, AutoReconnect: true,
		AutoReconnectMinInterval: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want, err := c.ReadDB(1, 0, 4)
	if err != nil {
		t.Fatal(err)
	}

	dropConnection(c)
	if got, err := c.ReadDB(1, 0, 4); err != nil || string(got) != string(want) {
		t.Fatalf("read after a drop: %x, %v", got, err)
	}
	if g := c.ConnectionGeneration(); g != 1 {
		t.Fatalf("generation %d after one automatic reconnect", g)
	}

	// Within the minimum interval the drop reaches the caller.
	dropConnection(c)
	if _, err := c.ReadValues(nil); !errors.Is(err, ErrConnection) {
		t.Fatalf("a read right after a reconnect: %v", err)
	}
	time.Sleep(350 * time.Millisecond)
	if _, err := c.CPUState(); err != nil {
		t.Fatalf("CPUState after the interval: %v", err)
	}

	// A write is never replayed; the next read reconnects.
	time.Sleep(350 * time.Millisecond)
	dropConnection(c)
	if err := c.WriteDB(1, 0, want); !errors.Is(err, ErrConnection) {
		t.Fatalf("a write after a drop: %v", err)
	}
	generation := c.ConnectionGeneration()
	if _, err := c.ReadIdentification(); err != nil || c.ConnectionGeneration() != generation+1 {
		t.Fatalf("read after the failed write: %v, generation %d", err, c.ConnectionGeneration())
	}

	// A live subscription stands auto-reconnect down.
	time.Sleep(350 * time.Millisecond)
	item := SubscriptionItemOf(Address{Area: IDDBAccessAreaBase | 1, LIDs: []uint32{3, 0, 4}})
	if _, err := c.Subscribe([]SubscriptionItem{item}, &SubscribeOptions{Cycle: 20 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	dropConnection(c)
	if _, err := c.ReadDB(1, 0, 4); !errors.Is(err, ErrConnection) || !strings.Contains(err.Error(), "Resubscribe") {
		t.Fatalf("a read with a subscription: %v", err)
	}
	if err := c.Reconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resubscribe(); err != nil {
		t.Fatal(err)
	}

	// Turned off, or after Close, nothing reconnects.
	c.SetAutoReconnect(false)
	time.Sleep(350 * time.Millisecond)
	dropConnection(c)
	if _, err := c.ReadDB(1, 0, 4); !errors.Is(err, ErrConnection) {
		t.Fatalf("a read with auto-reconnect off: %v", err)
	}
	c.SetAutoReconnect(true)
	_ = c.Close()
	if _, err := c.ReadDB(1, 0, 4); !errors.Is(err, ErrConnection) {
		t.Fatalf("a read after Close: %v", err)
	}
}

// slowProxy forwards between a client and address, holding back each reply until delay
// after the client's last frame, as a PLC that takes delay to answer each request.
func slowProxy(t *testing.T, address string, delay time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", address)
			if err != nil {
				_ = client.Close()
				return
			}
			var mu sync.Mutex
			var asked time.Time
			go func() {
				defer server.Close()
				buffer := make([]byte, 65536)
				for {
					n, err := client.Read(buffer)
					if err != nil {
						return
					}
					mu.Lock()
					asked = time.Now()
					mu.Unlock()
					if _, err := server.Write(buffer[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer client.Close()
				buffer := make([]byte, 65536)
				for {
					n, err := server.Read(buffer)
					if err != nil {
						return
					}
					mu.Lock()
					due := asked.Add(delay)
					mu.Unlock()
					time.Sleep(time.Until(due))
					if _, err := client.Write(buffer[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return listener.Addr().String()
}

// TestEmulatorSlowSetup: Timeout bounds each step of the session setup, not the whole
// setup, which on a CPU 1211C with TLS and a login takes longer than the 5 s default
// while every step takes less.
func TestEmulatorSlowSetup(t *testing.T) {
	address := os.Getenv("S7COMMPLUS_EMULATOR")
	if address == "" {
		t.Skip("S7COMMPLUS_EMULATOR is not set; integration/run.py sets it")
	}
	proxy := slowProxy(t, address, 600*time.Millisecond)
	c, err := Dial(context.Background(), proxy, &Options{Emulator: true, Timeout: time.Second})
	if err != nil {
		t.Fatalf("a setup of three 0.6 s steps with a 1 s timeout: %v", err)
	}
	defer c.Close()
	if _, err := c.ReadDB(1, 0, 4); err != nil {
		t.Fatal(err)
	}
}

// TestEmulatorNotificationWait: other methods run while a notification is waited for, and
// Close ends the wait.
func TestEmulatorNotificationWait(t *testing.T) {
	address := os.Getenv("S7COMMPLUS_EMULATOR")
	if address == "" {
		t.Skip("S7COMMPLUS_EMULATOR is not set; integration/run.py sets it")
	}
	c, err := Dial(context.Background(), address, &Options{Emulator: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	item := SubscriptionItemOf(DBAddress(1, 0, 4))
	id, err := c.Subscribe([]SubscriptionItem{item}, &SubscribeOptions{Cycle: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReceiveNotification(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	original, err := c.ReadDB(1, 0, 4)
	if err != nil {
		t.Fatal(err)
	}

	type result struct {
		n   Notification
		err error
	}
	wait := func(timeout time.Duration) <-chan result {
		done := make(chan result, 1)
		go func() {
			n, err := c.ReceiveNotification(timeout)
			done <- result{n, err}
		}()
		time.Sleep(50 * time.Millisecond)
		return done
	}

	// Nothing changes, so nothing arrives: reads must not wait for the wait to end.
	idle := wait(2 * time.Second)
	started := time.Now()
	for range 10 {
		if _, err := c.ReadDB(1, 0, 4); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(started); took > 1500*time.Millisecond {
		t.Errorf("10 reads took %v during a wait", took)
	}
	if r := <-idle; !errors.Is(r.err, ErrTimeout) {
		t.Errorf("a wait without a change: %v", r.err)
	}

	changed := make([]byte, len(original))
	for i, b := range original {
		changed[i] = ^b
	}
	change := wait(5 * time.Second)
	if err := c.WriteDB(1, 0, changed); err != nil {
		t.Fatal(err)
	}
	if r := <-change; r.err != nil || r.n.SubscriptionID != id {
		t.Errorf("the change: %+v, %v", r.n, r.err)
	}
	if err := c.WriteDB(1, 0, original); err != nil {
		t.Fatal(err)
	}
	for { // the change back
		if _, err := c.ReceiveNotification(200 * time.Millisecond); err != nil {
			break
		}
	}

	last := wait(30 * time.Second)
	started = time.Now()
	c.Close()
	if r := <-last; !errors.Is(r.err, ErrConnection) {
		t.Errorf("a wait ended by Close: %v", r.err)
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("Close took %v during a wait", took)
	}
}
