package s7commplus

import (
	"net"
	"testing"
	"time"

	"github.com/gijzelaerr/s7commplus-go/sessionkey"
)

// writeBudgetRecorder records, at each write, how long the write deadline left.
type writeBudgetRecorder struct {
	net.Conn
	deadline time.Time
	budgets  []time.Duration
}

func (c *writeBudgetRecorder) SetWriteDeadline(d time.Time) error { c.deadline = d; return nil }
func (c *writeBudgetRecorder) SetReadDeadline(time.Time) error    { return nil }
func (c *writeBudgetRecorder) Write(b []byte) (int, error) {
	c.budgets = append(c.budgets, time.Until(c.deadline))
	return len(b), nil
}
func (c *writeBudgetRecorder) Close() error { return nil }

// Issue 22: the DeleteObject and the COTP disconnect request at close keep a one-second
// budget even when the transport timeout is longer.
func TestCloseWritesKeepShutdownBudget(t *testing.T) {
	conn := &writeBudgetRecorder{}
	c := &Client{conn: &isoConn{conn: conn, timeout: 5 * time.Second}}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if len(conn.budgets) != 2 {
		t.Fatalf("got %d writes at close, want 2", len(conn.budgets))
	}
	for _, budget := range conn.budgets {
		if budget > shutdownWriteBudget {
			t.Errorf("close write budget %v exceeds %v", budget, shutdownWriteBudget)
		}
	}
}

// A shorter transport timeout stays the budget of the shutdown writes.
func TestCloseWritesKeepShorterTimeout(t *testing.T) {
	conn := &writeBudgetRecorder{}
	c := &Client{conn: &isoConn{conn: conn, timeout: 200 * time.Millisecond}}
	_ = c.Close()
	for _, budget := range conn.budgets {
		if budget > 200*time.Millisecond {
			t.Errorf("close write budget %v exceeds the 200ms timeout", budget)
		}
	}
}

// Ordinary requests keep the configured timeout.
func TestRequestWritesKeepTimeout(t *testing.T) {
	conn := &writeBudgetRecorder{}
	iso := &isoConn{conn: conn, timeout: 5 * time.Second}
	if err := iso.send([]byte{0x72}); err != nil {
		t.Fatal(err)
	}
	if conn.budgets[0] < 4*time.Second {
		t.Errorf("request write budget %v, want the 5s timeout", conn.budgets[0])
	}
}

// Issue 21: an automatic renewal whose challenge read fails closes the session.
func TestAutomaticRenewalFailureCloses(t *testing.T) {
	conn := &writeBudgetRecorder{}
	key := make([]byte, 32)
	reply := encodeRequestHeader(FunctionError, 0, 0, 0)[:10]
	reply[0] = OpcodeResponse
	c := &Client{
		opts:   Options{SessionKeyRenewal: 10 * time.Millisecond}.withDefaults(),
		conn:   &isoConn{conn: conn, timeout: time.Second},
		stream: &pduStream{buf: frameRequest(reply, VersionV3, key)},
		s:      session{sessionKey: key, family: sessionkey.FamilyS71200, withIntegrity: true},
	}
	defer c.Close()
	c.mu.Lock()
	c.scheduleRenewal()
	c.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for c.RenewalError() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if c.RenewalError() == nil {
		t.Fatal("the automatic renewal reported no error")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed || c.conn != nil {
		t.Errorf("after a failed renewal: closed=%v, transport retained=%v", c.closed, c.conn != nil)
	}
}
