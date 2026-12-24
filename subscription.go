package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Data subscriptions (experimental, as in s7commplus): a CreateObject of a Subscription
// object (class 1001) in the session's subscription container; the PLC then pushes
// notifications (opcode 0x33) with the initial values and every change.

// Ids of the Subscription class (s7commplus protocol.py).
const (
	idClassSubscription          = 1001
	idSubscriptionMissedSendings = 1002
	idSubscriptionSubsystemError = 1003
	idSubscriptionRouteMode      = 1040
	idSubscriptionActive         = 1041
	idSubscriptionReferenceList  = 1048
	idSubscriptionCycleTime      = 1049
	idSubscriptionDisabled       = 1051
	idSubscriptionCount          = 1052
	idSubscriptionCreditLimit    = 1053
	idSubscriptionTicks          = 1054
	idSubscriptionFunctionClass  = 1082
)

// SubscriptionItem is one variable of a data subscription: an access area and LID path,
// as a symbolic read addresses it.
type SubscriptionItem struct {
	Area uint32
	LIDs []uint32
	// SubArea is the access sub-area; 0 infers it: DBValueActual for a data block,
	// ControllerAreaValueActual otherwise.
	SubArea   uint32
	SymbolCRC uint32
	// ReferenceID numbers the item in notifications; 0 numbers it by its position,
	// from 1.
	ReferenceID uint32
}

// SubscriptionItemOf is the subscription item of an address, such as one ResolveTags or
// Symbol.Address returns.
func SubscriptionItemOf(a Address) SubscriptionItem {
	return SubscriptionItem{Area: a.Area, LIDs: a.LIDs, SymbolCRC: a.SymbolCRC}
}

func (i SubscriptionItem) subArea() uint32 {
	switch {
	case i.SubArea != 0:
		return i.SubArea
	case i.Area&0xffff0000 == IDDBAccessAreaBase:
		return IDDBValueActual
	}
	return IDControllerAreaValueActual
}

// SubscribeOptions configure a data subscription; zero fields take s7commplus's
// defaults.
type SubscribeOptions struct {
	// Cycle is the sampling cycle; default 100 ms.
	Cycle time.Duration
	// CreditLimit is the number of notifications the PLC may send before it needs more
	// credits; default 10 (what real S7-1500s accept); -1 is unlimited.
	CreditLimit int
	// CreditStep is how many credits ReceiveNotification adds before a finite limit
	// runs out; default 5; -1 adds none.
	CreditStep int
}

type subscriptionState struct {
	// items and options recreate the subscription after a reconnect (Resubscribe).
	items           []SubscriptionItem
	options         SubscribeOptions
	changeCounter   byte
	creditLimit     int
	creditStep      int
	nextCreditLimit int
}

func appendAttribute(out []byte, id uint32, datatype byte, value ...byte) []byte {
	out = vlq.AppendUint32(append(out, ElementAttribute), id)
	return append(append(out, 0x00, datatype), value...)
}

// buildSubscriptionPayload is the CreateObject payload of a data subscription and its
// IntegrityId tail (s7commplus build_subscription_request): the IntegrityId goes between
// the request set and the object.
func buildSubscriptionPayload(container uint32, items []SubscriptionItem, cycleMs uint32, creditLimit int16,
	changeCounter byte, relationID uint32) ([]byte, int, error) {
	if len(items) == 0 {
		return nil, 0, errors.New("s7commplus: a subscription needs at least one item")
	}
	out := binary.BigEndian.AppendUint32(nil, container)
	out = vlq.AppendUint32(append(out, 0x00, TypeUDInt), 0)
	out = binary.BigEndian.AppendUint32(out, 0)
	requestSet := len(out)
	out = binary.BigEndian.AppendUint32(append(out, ElementStartOfObject), relationID)
	out = vlq.AppendUint32(out, idClassSubscription)
	out = vlq.AppendUint32(vlq.AppendUint32(out, 0), 0)
	name := []byte(fmt.Sprintf("Subscription_%d", relationID))
	out = appendAttribute(out, IDObjectVariableTypeName, TypeWString, append(vlq.AppendUint32(nil, uint32(len(name))), name...)...)
	out = appendAttribute(out, idSubscriptionFunctionClass, TypeUSInt, 0)
	out = appendAttribute(out, idSubscriptionMissedSendings, TypeUInt, 0, 0)
	out = appendAttribute(out, idSubscriptionSubsystemError, TypeLInt, 0)
	out = appendAttribute(out, idSubscriptionRouteMode, TypeUSInt, 0x14)
	out = appendAttribute(out, idSubscriptionActive, TypeBool, 1)
	// The reference list: a UDInt array of a header and one record per item.
	values := []uint32{0x80000000 | uint32(changeCounter)<<16, 0, uint32(len(items))}
	used := map[uint32]bool{}
	for i, item := range items {
		if len(item.LIDs) == 0 {
			return nil, 0, errors.New("s7commplus: a subscription item needs at least one LID")
		}
		ref := item.ReferenceID
		if ref == 0 {
			ref = uint32(i + 1)
		}
		if used[ref] {
			return nil, 0, fmt.Errorf("s7commplus: duplicate subscription reference id %d", ref)
		}
		used[ref] = true
		values = append(values, 0x80040000|uint32(1+len(item.LIDs)), ref, 0, item.Area, item.SymbolCRC, item.subArea())
		values = append(values, item.LIDs...)
	}
	out = vlq.AppendUint32(append(out, ElementAttribute), idSubscriptionReferenceList)
	out = vlq.AppendUint32(append(out, 0x20, TypeUDInt), uint32(len(values)))
	for _, v := range values {
		out = vlq.AppendUint32(out, v)
	}
	out = appendAttribute(out, idSubscriptionCycleTime, TypeUDInt, vlq.AppendUint32(nil, cycleMs)...)
	out = appendAttribute(out, idSubscriptionDisabled, TypeUSInt, 0)
	out = appendAttribute(out, idSubscriptionCount, TypeUSInt, 0)
	out = appendAttribute(out, idSubscriptionCreditLimit, TypeInt, byte(uint16(creditLimit)>>8), byte(creditLimit))
	out = appendAttribute(out, idSubscriptionTicks, TypeUInt, 0xff, 0xff)
	out = appendAttribute(out, 1055, TypeUSInt, 0)
	out = append(out, ElementTerminatingObject, 0, 0, 0, 0)
	return out, len(out) - requestSet, nil
}

// objectIDsOf returns the return value and object ids of a CreateObject reply.
func objectIDsOf(payload []byte) (uint64, []uint32, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return 0, nil, err
	}
	count, err := c.u8()
	if err != nil {
		return rv, nil, err
	}
	ids := make([]uint32, count)
	for i := range ids {
		if ids[i], err = c.vu32(); err != nil {
			return rv, nil, err
		}
	}
	return rv, ids, nil
}

// Subscribe creates a data subscription and returns its object id. Notifications then
// arrive through ReceiveNotification.
func (c *Client) Subscribe(items []SubscriptionItem, opts *SubscribeOptions) (uint32, error) {
	var o SubscribeOptions
	if opts != nil {
		o = *opts
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.subscribeLocked(items, o)
}

func (c *Client) subscribeLocked(items []SubscriptionItem, o SubscribeOptions) (uint32, error) {
	requested := o
	if o.Cycle <= 0 {
		o.Cycle = 100 * time.Millisecond
	}
	if o.CreditLimit == 0 {
		o.CreditLimit = 10
	}
	if o.CreditStep == 0 {
		o.CreditStep = 5
	}
	if o.CreditLimit < -1 || o.CreditLimit > 0x7fff || o.CreditStep < -1 || o.CreditStep > 255 {
		return 0, errors.New("s7commplus: CreditLimit must be -1 to 32767 and CreditStep -1 to 255")
	}
	cycle := o.Cycle.Milliseconds()
	if cycle > 0xffffffff {
		return 0, errors.New("s7commplus: the subscription cycle is too long")
	}
	if c.s.subscriptionID == 0 {
		return 0, fmt.Errorf("%w: PLC did not provide a subscription container object", ErrProtocol)
	}
	if c.subscriptions == nil {
		c.subscriptions = map[uint32]*subscriptionState{}
		c.subscriptionCounter, c.subscriptionRelation = 1, 0x7FFFC001
	}
	payload, tail, err := buildSubscriptionPayload(c.s.subscriptionID, items, uint32(cycle), int16(o.CreditLimit),
		c.subscriptionCounter, c.subscriptionRelation)
	if err != nil {
		return 0, err
	}
	if limit := c.opts.Limits.MaxRequestBytes; limit > 0 && len(payload)+c.s.requestFrameOverhead() > limit {
		return 0, fmt.Errorf("s7commplus: the subscription request needs %d bytes, over max_request_bytes=%d; subscribe fewer items",
			len(payload)+c.s.requestFrameOverhead(), limit)
	}
	r, err := c.exchange(FunctionCreateObject, payload, tail)
	if err != nil {
		return 0, err
	}
	rv, ids, err := objectIDsOf(r.body)
	if err != nil {
		c.closeTransport()
		return 0, fmt.Errorf("subscription reply: %w", err)
	}
	if rv != 0 || len(ids) == 0 {
		return 0, &ReturnValueError{Operation: "subscription", Code: rv}
	}
	step := o.CreditStep
	if step < 0 {
		step = 0
	}
	c.subscriptions[ids[0]] = &subscriptionState{
		items: append([]SubscriptionItem(nil), items...), options: requested,
		changeCounter: c.subscriptionCounter, creditLimit: o.CreditLimit, creditStep: step, nextCreditLimit: o.CreditLimit,
	}
	c.subscriptionCounter = c.subscriptionCounter%0xff + 1
	c.subscriptionRelation++
	return ids[0], nil
}

// writeDeleteFixedQualifier says whether the subscription delete writes its
// ObjectQualifier as a fixed word: in a plain V1 session only (s7commplus
// _write_delete_qualifier_version: SessionKey sessions use the V2 layout).
func (c *Client) writeDeleteFixedQualifier() bool {
	return c.s.version == VersionV1 && c.s.sessionKey == nil
}

// Unsubscribe deletes a data subscription: the subscription object itself, not the
// session's subscription container, in which later subscriptions are created.
func (c *Client) Unsubscribe(id uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.subscriptions[id]; !ok {
		return fmt.Errorf("s7commplus: unknown subscription 0x%X", id)
	}
	r, err := c.exchange(FunctionDeleteObject, buildDeleteSubscriptionPayload(id, c.writeDeleteFixedQualifier()), 4)
	if err != nil {
		return err
	}
	if rv, err := returnValueOf(r.body); err == nil && rv&0x8000 != 0 {
		return &ReturnValueError{Operation: "subscription delete", Code: rv}
	}
	delete(c.subscriptions, id)
	return nil
}

// buildDeleteSubscriptionPayload is the DeleteObject of a subscription object
// (s7commplus build_delete_subscription_request).
func buildDeleteSubscriptionPayload(id uint32, fixedQualifier bool) []byte {
	payload := binary.BigEndian.AppendUint32(nil, id)
	payload = append(payload, 0x00)
	payload = encodeObjectQualifier(payload, 0, fixedQualifier)
	return binary.BigEndian.AppendUint32(payload, 0)
}

// sendCredit replenishes a subscription's credits with a SetVariable that gets no reply
// (s7commplus _build_subscription_credit_frame).
func (c *Client) sendCredit(id uint32, limit int) error {
	value := []byte{0x00, TypeInt, byte(uint16(limit) >> 8), byte(limit)}
	payload := buildSetVariablePayload(id, idSubscriptionCreditLimit, value)
	p := c.s.encodeRequestFlags(FunctionSetVariable, payload, 4, 0x74)
	if err := c.sendFrame(p.frame); err != nil {
		c.closeTransport()
		return err
	}
	c.s.requestSent(p)
	return nil
}

// ReceiveNotification returns the next notification of a data subscription of this
// session, waiting up to timeout (0: the request timeout). Notifications that arrived
// while waiting for replies come first. A wait that ends before any byte of a
// notification arrived fails with ErrTimeout and leaves the session open. Credits are
// replenished as the PLC uses them up, as s7commplus does. Other methods can be called
// while it waits; Close ends the wait with ErrConnection.
func (c *Client) ReceiveNotification(timeout time.Duration) (n Notification, err error) {
	err = c.nextNotification(timeout, func() (bool, error) {
		for {
			message, ok := c.takeNotification(func(id uint32) bool { return c.subscriptions[id] != nil })
			if !ok {
				return false, nil
			}
			decoded, _, err := DecodeNotification(message)
			if err != nil {
				return false, fmt.Errorf("notification: %w", err)
			}
			state := c.subscriptions[decoded.SubscriptionID]
			if decoded.ChangeCounter != state.changeCounter {
				continue // one from before a re-subscription
			}
			n = decoded
			if state.creditLimit > 0 && state.creditStep > 0 && int(n.CreditTick) >= state.nextCreditLimit-1 {
				state.nextCreditLimit = (state.nextCreditLimit + state.creditStep) % 255
				if state.nextCreditLimit == 0 {
					state.nextCreditLimit = state.creditStep
				}
				if err := c.sendCredit(n.SubscriptionID, state.nextCreditLimit); err != nil {
					return true, err
				}
			}
			return true, nil
		}
	})
	return n, err
}

// notificationPoll is how long a wait for a notification holds the client's lock at a
// time, and so the longest it delays another method.
const notificationPoll = 20 * time.Millisecond

// nextNotification calls take, with the lock held, until it finds a notification or
// timeout passes, and reads what arrives in between.
func (c *Client) nextNotification(timeout time.Duration, take func() (bool, error)) error {
	if timeout <= 0 {
		timeout = c.opts.RequestTimeout
	}
	deadline := time.Now().Add(timeout)
	c.mu.Lock()
	defer c.mu.Unlock()
	generation := c.generation
	for {
		if found, err := take(); found || err != nil {
			return err
		}
		if c.closed || c.conn == nil {
			return connectionError("not connected")
		}
		if c.generation != generation {
			return connectionError("the client reconnected during the wait; its subscriptions ended")
		}
		slice := time.Now().Add(notificationPoll)
		if slice.After(deadline) {
			slice = deadline
		}
		arrived, err := c.awaitNotification(slice)
		if err != nil {
			return err
		}
		if !arrived {
			if !time.Now().Before(deadline) {
				return timeoutError("no notification within the timeout")
			}
			// Let a waiting method have the lock.
			c.mu.Unlock()
			runtime.Gosched()
			c.mu.Lock()
		}
	}
}

// awaitNotification reads the next message when no request is outstanding and queues a
// notification; SystemEvents are checked and skipped. It returns false if nothing began
// to arrive until idle.
func (c *Client) awaitNotification(idle time.Time) (bool, error) {
	if len(c.stream.buf) == 0 && (c.cotp == nil || len(c.cotp.pending) == 0) {
		// Nothing buffered: a timeout before the first byte leaves the stream (and a TLS
		// session, which a timed-out read would break) intact.
		if err := c.conn.waitIdle(idle); err != nil {
			if errors.Is(err, ErrTimeout) {
				return false, nil
			}
			c.closeTransport()
			return false, err
		}
	}
	version, message, err := c.stream.next(time.Now().Add(c.opts.RequestTimeout), c.fragments())
	if err != nil {
		c.closeTransport()
		return false, err
	}
	if version == VersionSystemEvent {
		if err := checkSystemEvent(message); err != nil {
			c.closeTransport()
			return false, err
		}
		return true, nil
	}
	if len(message) > 0 && (message[0] == OpcodeResponse || message[0] == OpcodeResponse2) {
		return true, nil // a late reply, such as one to a credit update, which needs none
	}
	if len(message) == 0 || message[0] != OpcodeNotification {
		c.closeTransport()
		return false, protocolError("unexpected message while waiting for a notification")
	}
	if len(c.notifications) < maxQueuedNotifications {
		c.notifications = append(c.notifications, message)
	}
	return true, nil
}

// Resubscribe recreates the data subscriptions that were live when the session was
// lost, after Reconnect, and returns their new ids by their old ones. Notifications
// from the gap are not replayed. A subscription that fails to come back stays pending
// for the next call; its error is returned after the others were tried.
func (c *Client) Resubscribe() (map[uint32]uint32, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	renewed := map[uint32]uint32{}
	var firstErr error
	var still []pendingSubscription
	for _, p := range c.pendingRestore {
		id, err := c.subscribeLocked(p.state.items, p.state.options)
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("subscription 0x%X: %w", p.oldID, err)
			}
			still = append(still, p)
			continue
		}
		renewed[p.oldID] = id
	}
	c.pendingRestore = still
	return renewed, firstErr
}

// pendingSubscription is a data subscription of a lost session, kept for Resubscribe.
type pendingSubscription struct {
	oldID uint32
	state *subscriptionState
}
