package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Snapshots of a data block's values and its start values, as TIA Portal's "Snapshot of the
// actual values" and "Load snapshots as actual values" move them (s7commplus snapshot.py,
// which has the captures this comes from). The PLC keeps the values in up to three parts
// below the block: 3 those with a fixed place, all of a standard-access block's, 4 the
// retentive and 5 the other ones of an optimized block.

const (
	idDBValueInitial            = 2548
	idSessionCollaborationToken = 1845

	snapshotTypeInfo    = 1
	snapshotLayoutStamp = 6
	snapshotSize        = 0xFFFFFFF9
)

var snapshotParts = [3]struct {
	id   uint32
	name string
}{{3, "classic"}, {4, "retain"}, {5, "volatile"}}

// DataBlockSnapshot holds all values of a data block at one moment. They are the PLC's own
// bytes, which only fit a data block with the same number and layout.
type DataBlockSnapshot struct {
	Number uint16
	// TypeInfoRID and LayoutStamp tell whether a block still has the layout of the snapshot.
	TypeInfoRID uint32
	LayoutStamp uint64
	Classic     []byte // the values with a fixed place: all of a block with standard access
	Retain      []byte // the retentive values of a block with optimized access
	Volatile    []byte // the other values of a block with optimized access
}

func (s *DataBlockSnapshot) parts() [3]*[]byte { return [3]*[]byte{&s.Classic, &s.Retain, &s.Volatile} }

// snapshotValue is the value of a GetVarSubStreamed reply: the return value, a zero byte and
// one scalar of datatype.
func snapshotValue(body []byte, datatype byte, operation string) ([]byte, error) {
	c := newCursor(body)
	rv, err := c.vu64()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", operation, err)
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: operation, Code: rv}
	}
	if head, err := c.bytes(3); err != nil || head[0] != 0 || head[1] != 0 || head[2] != datatype {
		return nil, protocolError("%s: expected datatype 0x%02X", operation, datatype)
	}
	v, err := decodePValueBody(datatype, c)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", operation, err)
	}
	return v.Raw, nil
}

func (c *Client) readSnapshotValue(number uint16, address []uint32, datatype byte, what string) ([]byte, error) {
	payload := buildGetVarSubstreamedPath(IDDBAccessAreaBase|uint32(number), address, false)
	r, err := c.exchange(FunctionGetVarSubstreamed, payload, 4)
	if err != nil {
		return nil, err
	}
	return snapshotValue(r.body, datatype, fmt.Sprintf("read of the %s of DB%d", what, number))
}

func (c *Client) readBlockLayout(number uint16) (typeInfo uint32, stamp uint64, err error) {
	rid, err := c.readSnapshotValue(number, []uint32{IDDBValueActual, snapshotTypeInfo}, TypeRID, "type info")
	if err != nil {
		return 0, 0, err
	}
	raw, err := c.readSnapshotValue(number, []uint32{IDDBValueActual, snapshotLayoutStamp}, TypeULInt, "layout stamp")
	if err != nil {
		return 0, 0, err
	}
	return binary.BigEndian.Uint32(rid), binary.BigEndian.Uint64(raw), nil
}

func (c *Client) readBlockValues(number uint16, values uint32) (s DataBlockSnapshot, err error) {
	if number == 0 {
		return s, errors.New("s7commplus: data block number 0 is not 1 to 65535")
	}
	err = c.autoRetry(func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		typeInfo, stamp, err := c.readBlockLayout(number)
		if err != nil {
			return err
		}
		s = DataBlockSnapshot{Number: number, TypeInfoRID: typeInfo, LayoutStamp: stamp}
		for i, data := range s.parts() {
			part := snapshotParts[i]
			if *data, err = c.readSnapshotValue(number, []uint32{values, part.id}, TypeBlob, part.name+" values"); err != nil {
				return err
			}
		}
		return nil
	})
	return s, err
}

// TakeSnapshot reads every value of a data block at once.
func (c *Client) TakeSnapshot(number uint16) (DataBlockSnapshot, error) {
	return c.readBlockValues(number, IDDBValueActual)
}

// ResetToStartValues writes the start values the PLC holds for a data block to its actual
// values. It overwrites every value of the block, as LoadSnapshot does, and needs the same
// session.
func (c *Client) ResetToStartValues(number uint16) error {
	s, err := c.readBlockValues(number, idDBValueInitial)
	if err != nil {
		return err
	}
	return c.LoadSnapshot(s)
}

// LoadSnapshot writes a snapshot back to its data block, over every value the block holds.
//
// It needs a session with Options.SessionRole 1. A CPU 1511-1 PN FW V2.9.9 and a CPU 1512SP
// F-1 PN FW V4.1.6 accept it so; a CPU 1211C FW V4.7 refuses it with that role too. Nothing
// is written when the block no longer has the layout of the snapshot, or when a part does not
// fit in one request of Limits.MaxRequestBytes: loading such a block has not been captured.
// The parts are written one after another, so a failure can leave some of them written; the
// error says which.
func (c *Client) LoadSnapshot(s DataBlockSnapshot) error {
	if s.Number == 0 {
		return errors.New("s7commplus: data block number 0 is not 1 to 65535")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var payloads [3][]byte
	for i, data := range s.parts() {
		value := append(vlq.AppendUint32([]byte{0, TypeBlob, 0}, uint32(len(*data))), *data...)
		address := []uint32{IDDBValueActual, snapshotParts[i].id}
		payloads[i] = buildSetVarSubstreamedPayload(IDDBAccessAreaBase|uint32(s.Number), address, value)
		if limit, size := c.opts.Limits.MaxRequestBytes, len(payloads[i])+c.s.requestFrameOverhead(); limit > 0 && size > limit {
			return fmt.Errorf("s7commplus: the %d bytes of %s values of DB%d need a %d-byte request, over MaxRequestBytes %d; "+
				"loading a block this large is not supported", len(*data), snapshotParts[i].name, s.Number, size, limit)
		}
	}
	// TIA Portal brackets the writes with two writes of this variable of its session: false
	// before the first and Null after the last.
	err := c.setVariable(c.s.id, idSessionCollaborationToken, []byte{0, TypeBool, 0}, "start of loading data block values")
	if err != nil {
		var rv *ReturnValueError
		if errors.As(err, &rv) && isServiceResult(rv.Code, serviceServiceNotAllowed) {
			return fmt.Errorf("%w: nothing was written; loading needs a connection with session role 1, and a CPU 1211C FW V4.7 refuses "+
				"it with that role too", err)
		}
		return err
	}
	end := func() error {
		return c.setVariable(c.s.id, idSessionCollaborationToken, []byte{0, TypeNull},
			"end of loading data block values, which were written")
	}
	var attempted []string
	if err := c.loadParts(s, payloads, &attempted); err != nil {
		if len(attempted) > 0 {
			err = fmt.Errorf("%w (the %s values of DB%d may have been written)", err, strings.Join(attempted, " and "), s.Number)
		}
		if !c.closed {
			_ = end() // the first error is the one that matters
		}
		return err
	}
	return end()
}

func (c *Client) loadParts(s DataBlockSnapshot, payloads [3][]byte, attempted *[]string) error {
	typeInfo, stamp, err := c.readBlockLayout(s.Number)
	if err != nil {
		return err
	}
	same := typeInfo == s.TypeInfoRID && stamp == s.LayoutStamp
	for i, data := range s.parts() {
		part := snapshotParts[i]
		raw, err := c.readSnapshotValue(s.Number, []uint32{IDDBValueActual, part.id, snapshotSize}, TypeUDInt,
			"size of the "+part.name+" values")
		if err != nil {
			return err
		}
		same = same && uint64(binary.BigEndian.Uint32(raw)) == uint64(len(*data))
	}
	if !same {
		return fmt.Errorf("s7commplus: DB%d in the PLC no longer has the layout of the snapshot; nothing was written", s.Number)
	}
	for i, payload := range payloads {
		name := snapshotParts[i].name
		*attempted = append(*attempted, name)
		r, err := c.exchange(FunctionSetVarSubstreamed, payload, 4)
		if err != nil {
			return err
		}
		if err := checkReturnValue(r.body, fmt.Sprintf("write of the %s values of DB%d", name, s.Number)); err != nil {
			return err
		}
	}
	return nil
}

// checkReturnValue refuses a reply whose return value is not 0.
func checkReturnValue(body []byte, operation string) error {
	rv, err := returnValueOf(body)
	if err != nil {
		return protocolError("%s: %v", operation, err)
	}
	if rv != 0 {
		return &ReturnValueError{Operation: operation, Code: rv}
	}
	return nil
}

// setVariable writes an encoded value to one attribute of an object.
func (c *Client) setVariable(object, attribute uint32, value []byte, operation string) error {
	r, err := c.exchange(FunctionSetVariable, buildSetVariablePayload(object, attribute, value), 4)
	if err != nil {
		return err
	}
	return checkReturnValue(r.body, operation)
}
