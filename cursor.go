package s7commplus

import (
	"encoding/binary"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// cursor reads untrusted bytes; every read is bounds-checked and fails with a
// DecodeError instead of panicking, as lean-s7's bounded cursor does.
type cursor struct {
	data   []byte
	offset int
}

func newCursor(data []byte) *cursor { return &cursor{data: data} }

func (c *cursor) fail(reason string) error { return &DecodeError{Offset: c.offset, Reason: reason} }

func (c *cursor) remaining() int { return len(c.data) - c.offset }

func (c *cursor) rest() []byte { return c.data[c.offset:] }

func (c *cursor) need(n int) error {
	if n < 0 || c.remaining() < n {
		return c.fail("input ends early")
	}
	return nil
}

func (c *cursor) peek() (byte, error) {
	if err := c.need(1); err != nil {
		return 0, err
	}
	return c.data[c.offset], nil
}

func (c *cursor) u8() (byte, error) {
	if err := c.need(1); err != nil {
		return 0, err
	}
	b := c.data[c.offset]
	c.offset++
	return b, nil
}

func (c *cursor) u16() (uint16, error) {
	if err := c.need(2); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint16(c.data[c.offset:])
	c.offset += 2
	return v, nil
}

func (c *cursor) u32() (uint32, error) {
	if err := c.need(4); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint32(c.data[c.offset:])
	c.offset += 4
	return v, nil
}

func (c *cursor) u64() (uint64, error) {
	if err := c.need(8); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(c.data[c.offset:])
	c.offset += 8
	return v, nil
}

func (c *cursor) bytes(n int) ([]byte, error) {
	if err := c.need(n); err != nil {
		return nil, err
	}
	out := c.data[c.offset : c.offset+n : c.offset+n]
	c.offset += n
	return out, nil
}

func (c *cursor) vlqErr(err error) error { return c.fail(err.Error()) }

func (c *cursor) vu32() (uint32, error) {
	v, n, err := vlq.DecodeUint32(c.rest())
	if err != nil {
		return 0, c.vlqErr(err)
	}
	c.offset += n
	return v, nil
}

func (c *cursor) vu64() (uint64, error) {
	v, n, err := vlq.DecodeUint64(c.rest())
	if err != nil {
		return 0, c.vlqErr(err)
	}
	c.offset += n
	return v, nil
}

func (c *cursor) vi32() (int32, error) {
	v, n, err := vlq.DecodeInt32(c.rest())
	if err != nil {
		return 0, c.vlqErr(err)
	}
	c.offset += n
	return v, nil
}

func (c *cursor) vi64() (int64, error) {
	v, n, err := vlq.DecodeInt64(c.rest())
	if err != nil {
		return 0, c.vlqErr(err)
	}
	c.offset += n
	return v, nil
}

func (c *cursor) finish() error {
	if c.remaining() != 0 {
		return c.fail("unexpected bytes after the end")
	}
	return nil
}

func be16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
