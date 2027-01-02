package s7commplus

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// errAutoReconnectStandDown explains why a dropped session with subscriptions is not
// rebuilt behind the caller's back (s7commplus _AUTO_RECONNECT_STAND_DOWN).
const errAutoReconnectStandDown = "connection lost while data or alarm subscriptions depend on the session; " +
	"auto-reconnect does not rebuild it silently: call Reconnect, then Resubscribe, and create alarm subscriptions again"

// AutoReconnect reports whether reads reconnect and run once more after finding the
// connection dropped.
func (c *Client) AutoReconnect() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.autoReconnect
}

// SetAutoReconnect turns automatic reconnects of reads on or off; the setting outlasts
// reconnects. Only reads retry (ReadMulti, Read, ReadDB, ReadArea, ReadTag, ReadTags,
// ReadValue, ReadValues, Symbols, CPUState, ReadIdentification, PLCTime), and only after
// an ErrConnection: a timeout reaches the caller, and the next call, which finds the
// session closed, reconnects. Writes are never replayed. While data or alarm
// subscriptions depend on the session, a drop is reported instead.
func (c *Client) SetAutoReconnect(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.autoReconnect = enabled
}

// ConnectionGeneration counts the reconnects the client has made; a change means the
// session was rebuilt.
func (c *Client) ConnectionGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// autoRetry runs a read, and once more on a new session when auto-reconnect is on and
// the read found the connection dropped. Reads call the unexported forms of each other,
// so an operation reconnects at most once.
func (c *Client) autoRetry(op func() error) error {
	c.mu.Lock()
	enabled, generation := c.autoReconnect, c.generation
	c.mu.Unlock()
	err := op()
	if !enabled || err == nil || !errors.Is(err, ErrConnection) {
		return err
	}
	retry, recoverErr := c.recoverDroppedConnection(generation, err)
	if recoverErr != nil {
		return recoverErr
	}
	if !retry {
		return err
	}
	return op()
}

// recoverDroppedConnection reconnects for the retry of a read that started on session
// generation and failed with dropped. It returns false to hand dropped to the caller.
func (c *Client) recoverDroppedConnection(generation uint64, dropped error) (bool, error) {
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()
	c.mu.Lock()
	if c.generation != generation {
		// Another call already rebuilt the session; retry on it.
		c.mu.Unlock()
		return true, nil
	}
	if c.userClosed {
		c.mu.Unlock()
		return false, nil
	}
	if len(c.subscriptions) > 0 || len(c.pendingRestore) > 0 || len(c.alarmSubscriptions) > 0 || len(c.blockWatches) > 0 {
		c.mu.Unlock()
		return false, fmt.Errorf("%w: %s (%v)", ErrConnection, errAutoReconnectStandDown, dropped)
	}
	if !c.lastAutoReconnect.IsZero() && time.Since(c.lastAutoReconnect) < c.opts.AutoReconnectMinInterval {
		c.mu.Unlock()
		return false, nil
	}
	c.mu.Unlock()
	err := c.Reconnect(context.Background())
	c.mu.Lock()
	c.lastAutoReconnect = time.Now()
	c.mu.Unlock()
	if err != nil {
		return false, err
	}
	return true, nil
}
