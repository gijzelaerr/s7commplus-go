package s7commplus

import (
	"context"
	"os"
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
