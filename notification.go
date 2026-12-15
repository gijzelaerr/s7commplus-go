package s7commplus

import (
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// Notifications (opcode 0x33) a PLC sends for a subscription, as s7commplus-lean
// Notification.lean and Alarm.lean decode them (layout from s7commplus
// subscription.parse_subscription_notification and alarm.parse_alarm_notification):
//
//   - the opcode, the subscription object id (u32), three reserved words, the credit
//     tick (one byte) and the sequence number (VLQ);
//   - either a change counter (one nonzero byte), or an eight-byte big-endian timestamp
//     in microseconds whose first byte is 0, then the change counter;
//   - the items, each a status byte and its body, ending with status 0x00: 0x92 an item
//     reference (u32) and a value, 0x9B a VLQ item reference and a value, 0x03 or 0x13
//     an item reference (u32) whose read failed.
//
// An alarm notification has no items; when the next byte is present and not 0, the alarm
// part follows: the alarm subscription id (u32), a reserved word, the return value 0x81,
// then the alarm objects, each an object tree, as long as the next byte is 0xA1.

// NotificationItem is one item of a notification: a value, or the status of an item
// whose read failed.
type NotificationItem struct {
	Status    byte // 0x92, 0x9B (VLQ reference), 0x03 or 0x13 (failed)
	Reference uint32
	Value     Value
}

// Failed says the item carries no value.
func (i NotificationItem) Failed() bool { return i.Status == 0x03 || i.Status == 0x13 }

// Notification is a decoded subscription notification.
type Notification struct {
	SubscriptionID uint32
	Reserved       [3]uint16
	CreditTick     byte
	SequenceNumber uint32
	// Timestamp is in microseconds, when the PLC sent one.
	Timestamp     *uint64
	ChangeCounter byte
	Items         []NotificationItem
}

const maxNotificationItems = 1 << 16

func decodeNotification(c *cursor) (Notification, error) {
	var n Notification
	op, err := c.u8()
	if err != nil {
		return n, err
	}
	if op != OpcodeNotification {
		c.offset--
		return n, c.fail(fmt.Sprintf("expected a notification, got opcode %d", op))
	}
	if n.SubscriptionID, err = c.u32(); err != nil {
		return n, err
	}
	for i := range n.Reserved {
		if n.Reserved[i], err = c.u16(); err != nil {
			return n, err
		}
	}
	if n.CreditTick, err = c.u8(); err != nil {
		return n, err
	}
	if n.SequenceNumber, err = c.vu32(); err != nil {
		return n, err
	}
	first, err := c.peek()
	if err != nil {
		return n, err
	}
	if first == 0 {
		ts, err := c.u64()
		if err != nil {
			return n, err
		}
		n.Timestamp = &ts
	}
	if n.ChangeCounter, err = c.u8(); err != nil {
		return n, err
	}
	for {
		if len(n.Items) >= maxNotificationItems {
			return n, c.fail("notification item list is too long")
		}
		status, err := c.u8()
		if err != nil {
			return n, err
		}
		item := NotificationItem{Status: status}
		switch status {
		case 0x00:
			return n, nil
		case 0x92:
			if item.Reference, err = c.u32(); err != nil {
				return n, err
			}
			if item.Value, err = decodeValue(c); err != nil {
				return n, err
			}
		case 0x9b:
			if item.Reference, err = c.vu32(); err != nil {
				return n, err
			}
			if item.Value, err = decodeValue(c); err != nil {
				return n, err
			}
		case 0x03, 0x13:
			if item.Reference, err = c.u32(); err != nil {
				return n, err
			}
		default:
			c.offset--
			return n, c.fail(fmt.Sprintf("unsupported notification item status %d", status))
		}
		n.Items = append(n.Items, item)
	}
}

// DecodeNotification decodes a notification from its opcode to the end of its item list
// and returns how many bytes it took.
func DecodeNotification(data []byte) (Notification, int, error) {
	c := newCursor(data)
	n, err := decodeNotification(c)
	return n, c.offset, err
}

// AlarmObjectClass is the class of an alarm object (s7commplus Ids.ALARM_DAI_CLASS_RID).
const AlarmObjectClass = 2681

// AlarmNotification is a decoded alarm notification: its head, and the alarm part when
// there is one.
type AlarmNotification struct {
	Head Notification
	// HasAlarms says the alarm part is present.
	HasAlarms           bool
	AlarmSubscriptionID uint32
	Reserved            uint16
	// Objects are the alarm objects, each as its object-tree items.
	Objects [][]Item
}

// DecodeAlarmNotification decodes an alarm notification and returns how many bytes it
// took.
func DecodeAlarmNotification(data []byte) (AlarmNotification, int, error) {
	c := newCursor(data)
	var a AlarmNotification
	head, err := decodeNotification(c)
	if err != nil {
		return a, c.offset, err
	}
	a.Head = head
	if len(head.Items) > 0 {
		return a, c.offset, c.fail("alarm notification with data-change values")
	}
	if next, err := c.peek(); err != nil || next == 0 {
		return a, c.offset, nil
	}
	a.HasAlarms = true
	if a.AlarmSubscriptionID, err = c.u32(); err != nil {
		return a, c.offset, err
	}
	if a.Reserved, err = c.u16(); err != nil {
		return a, c.offset, err
	}
	rv, err := c.u8()
	if err != nil {
		return a, c.offset, err
	}
	if rv != 0x81 {
		c.offset--
		return a, c.offset, c.fail(fmt.Sprintf("unsupported alarm return value %d", rv))
	}
	for {
		next, err := c.peek()
		if err != nil || next != ElementStartOfObject {
			return a, c.offset, nil
		}
		object, err := decodeTree(c)
		if err != nil {
			return a, c.offset, err
		}
		a.Objects = append(a.Objects, object)
	}
}

// SubscriptionIDOf is the subscription the alarm notification belongs to: the head's,
// or the alarm part's when the head's is 0, as s7commplus reads it.
func (a AlarmNotification) SubscriptionIDOf() uint32 {
	if a.HasAlarms && a.Head.SubscriptionID == 0 {
		return a.AlarmSubscriptionID
	}
	return a.Head.SubscriptionID
}

// Alarm attribute ids (s7commplus Ids).
const (
	IDAlarmCPUAlarmID       = 2670
	IDAlarmAllStatesInfo    = 2671
	IDAlarmDomain           = 2672
	IDAlarmMessageType      = 4079
	IDAlarmSequenceCounter  = 7917
	IDAlarmAlarmTexts       = 7859
	IDAlarmAssociatedValues = 7860
)

// TopAttributes are the attributes of an object tree's outermost object, in order; a
// struct attribute has a nil value.
func TopAttributes(items []Item) []struct {
	ID    uint32
	Value *Value
} {
	var out []struct {
		ID    uint32
		Value *Value
	}
	var stack []int
	for _, it := range items {
		if len(stack) == 1 && stack[0] == frameObject {
			switch it.Kind {
			case ItemAttribute:
				v := it.Value
				out = append(out, struct {
					ID    uint32
					Value *Value
				}{it.ID, &v})
			case ItemAttributeStruct:
				out = append(out, struct {
					ID    uint32
					Value *Value
				}{it.ID, nil})
			}
		}
		next, ok := step(stack, it)
		if !ok {
			next = nil
		}
		stack = next
	}
	return out
}

// PythonInt is the integer Python's int() gives a value of an integer datatype, as
// s7commplus reads alarm attributes; false for other values.
func PythonInt(v Value) (*big.Int, bool) {
	if v.Kind != KindScalar || len(v.Raw) == 0 || len(v.Raw) > 8 {
		return nil, false
	}
	var u uint64
	for _, b := range v.Raw {
		u = u<<8 | uint64(b)
	}
	width := uint(len(v.Raw) * 8)
	switch v.Datatype {
	case TypeBool:
		if u != 0 {
			u = 1
		}
		return new(big.Int).SetUint64(u), true
	case TypeUSInt, TypeByte, TypeUInt, TypeWord, TypeUDInt, TypeAID, TypeDWord, TypeRID, TypeULInt, TypeLWord, TypeTimestamp:
		return new(big.Int).SetUint64(u), true
	case TypeSInt, TypeInt, TypeDInt, TypeLInt, TypeTimespan:
		return big.NewInt(int64(u<<(64-width)) >> (64 - width)), true
	}
	return nil, false
}

// alarmView is s7commplus's view of an alarm object: CpuAlarmId, AllStatesInfo, Domain,
// MessageType and SequenceCounter as int() reads them (0 when absent), or false when one
// is not an integer.
func alarmView(items []Item) (string, bool) {
	attrs := TopAttributes(items)
	var fields []string
	for _, id := range []uint32{IDAlarmCPUAlarmID, IDAlarmAllStatesInfo, IDAlarmDomain, IDAlarmMessageType, IDAlarmSequenceCounter} {
		text := "0"
		for i := len(attrs) - 1; i >= 0; i-- {
			if attrs[i].ID != id {
				continue
			}
			if attrs[i].Value == nil {
				return "", false
			}
			n, ok := PythonInt(*attrs[i].Value)
			if !ok {
				return "", false
			}
			text = n.String()
			break
		}
		fields = append(fields, text)
	}
	return strings.Join(fields, "/"), true
}

func isAlarmObject(items []Item) bool {
	return len(items) > 0 && items[0].Kind == ItemObjectStart && items[0].ClassID == AlarmObjectClass
}

func timestampText(t *uint64) string {
	if t == nil {
		return "-"
	}
	return strconv.FormatUint(*t, 10)
}

// NotificationText is the decode oracle's view of a notification (s7commplus-lean
// DecodeMain notificationText): ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:VALUES:ERRORS, VALUES
// as REF=HEX and ERRORS as REF=STATUS, each sorted by reference, the last of two items
// with the same reference kept, as s7commplus's dictionaries do.
func NotificationText(n Notification) string {
	values, errors := map[uint32]string{}, map[uint32]string{}
	for _, it := range n.Items {
		if it.Failed() {
			errors[it.Reference] = strconv.Itoa(int(it.Status))
		} else {
			values[it.Reference] = fmt.Sprintf("%x", it.Value.Bytes())
		}
	}
	render := func(m map[uint32]string) string {
		keys := make([]uint32, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = fmt.Sprintf("%d=%s", k, m[k])
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprintf("%d:%d:%d:%s:%d:%s:%s", n.SubscriptionID, n.CreditTick, n.SequenceNumber,
		timestampText(n.Timestamp), n.ChangeCounter, render(values), render(errors))
}

// AlarmText is the decode oracle's view of an alarm notification (s7commplus-lean
// DecodeMain alarmText): ID:TICK:SEQUENCE:TIMESTAMP:COUNTER:ALARMS, ALARMS the alarm view
// of each alarm-class object, joined by commas; false when an alarm field is not an
// integer.
func AlarmText(a AlarmNotification) (string, bool) {
	var views []string
	for _, object := range a.Objects {
		if !isAlarmObject(object) {
			continue
		}
		view, ok := alarmView(object)
		if !ok {
			return "", false
		}
		views = append(views, view)
	}
	h := a.Head
	return fmt.Sprintf("%d:%d:%d:%s:%d:%s", a.SubscriptionIDOf(), h.CreditTick, h.SequenceNumber,
		timestampText(h.Timestamp), h.ChangeCounter, strings.Join(views, ",")), true
}
