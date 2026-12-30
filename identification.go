package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// The CPU's identification records and clock (s7commplus identification.py, from TIA
// Portal V21 captures of a CPU 1211C FW V4.5.2 and a CPU 1512SP F-1 PN FW V1.8.4).
const (
	IDNativeTheIMData       = 49
	IDNativeTheCPUCommon    = 50
	IDIM0Data               = 3753
	IDIM1Data               = 4063
	IDIM2Data               = 4064
	IDIM3Data               = 4065
	IDCPUCommonTime         = 2421
	idOperatingStateRequest = 0x877

	im0BlockType = 0x0020
	im1BlockType = 0x0021
	im2BlockType = 0x0022
	im3BlockType = 0x0023
	imHeader     = 6
)

// Identification is what a CPU reports about itself in its PROFINET I&M records and its
// module name. A field is nil when the PLC refused the read it comes from (some PLCs
// refuse I&M1 to I&M3 and the module name before a password login). Text fields have
// their padding removed.
type Identification struct {
	OrderNumber           *string // I&M0, e.g. "6ES7 211-1AE40-0XB0"
	SerialNumber          *string // I&M0
	HardwareRevision      *uint16 // I&M0
	Firmware              *string // I&M0, with its prefix, e.g. "V4.5.2"
	PlantDesignation      *string // I&M1 tag function
	Location              *string // I&M1 tag location
	InstallationDate      *string // I&M2, as TIA wrote it, e.g. "2026-11-26 11:28"
	AdditionalInformation *string // I&M3 descriptor
	ModuleName            *string // the CPU's name in the TIA project
}

func imText(record []byte, start, length int) *string {
	b := record[start : start+length]
	s := make([]rune, 0, len(b))
	for _, c := range b {
		if c < 0x80 {
			s = append(s, rune(c))
		} else {
			s = append(s, '�')
		}
	}
	t := strings.Trim(string(s), " \x00")
	return &t
}

func checkIMRecord(record []byte, blockType uint16, size int) error {
	if len(record) < size {
		return fmt.Errorf("I&M record 0x%04X is %d bytes, expected at least %d", blockType, len(record), size)
	}
	if found := binary.BigEndian.Uint16(record); found != blockType {
		return fmt.Errorf("expected I&M block type 0x%04X, got 0x%04X", blockType, found)
	}
	return nil
}

// decodeIMRecord fills id with the fields of one I&M record read from address. An empty
// I&M1 to I&M3 record, which a CPU with no project loaded returns, leaves them nil.
func decodeIMRecord(id *Identification, address uint32, record []byte) error {
	if len(record) == 0 && address != IDIM0Data {
		return nil
	}
	switch address {
	case IDIM0Data:
		if err := checkIMRecord(record, im0BlockType, imHeader+54); err != nil {
			return err
		}
		prefix := record[imHeader+40]
		if !strings.ContainsRune("VRPUT", rune(prefix)) {
			return fmt.Errorf("unknown firmware revision prefix 0x%02X", prefix)
		}
		hardware := binary.BigEndian.Uint16(record[imHeader+38:])
		firmware := fmt.Sprintf("%c%d.%d.%d", prefix, record[imHeader+41], record[imHeader+42], record[imHeader+43])
		id.OrderNumber, id.SerialNumber = imText(record, imHeader+2, 20), imText(record, imHeader+22, 16)
		id.HardwareRevision, id.Firmware = &hardware, &firmware
	case IDIM1Data:
		if err := checkIMRecord(record, im1BlockType, imHeader+54); err != nil {
			return err
		}
		id.PlantDesignation, id.Location = imText(record, imHeader, 32), imText(record, imHeader+32, 22)
	case IDIM2Data:
		if err := checkIMRecord(record, im2BlockType, imHeader+16); err != nil {
			return err
		}
		id.InstallationDate = imText(record, imHeader, 16)
	case IDIM3Data:
		if err := checkIMRecord(record, im3BlockType, imHeader+54); err != nil {
			return err
		}
		id.AdditionalInformation = imText(record, imHeader, 54)
	}
	return nil
}

// variableReply decodes a GetVarSubStreamed reply of a BLOB, WString or Timestamp: the
// return value, an optional zero byte, then the value (s7commplus parse_variable_reply).
func variableReply(body []byte, operation string) (Value, error) {
	c := newCursor(body)
	rv, err := c.vu64()
	if err != nil {
		return Value{}, fmt.Errorf("%s: truncated ReturnValue", operation)
	}
	if rv != 0 {
		return Value{}, &ReturnValueError{Operation: operation, Code: rv}
	}
	supported := func(flags, datatype byte) bool {
		return flags == 0 && (datatype == TypeBlob || datatype == TypeWString || datatype == TypeTimestamp)
	}
	if !(c.remaining() >= 2 && supported(c.data[c.offset], c.data[c.offset+1])) && c.remaining() > 0 && c.data[c.offset] == 0 {
		c.offset++
	}
	if c.remaining() < 2 {
		return Value{}, protocolError("%s: missing PValue header", operation)
	}
	v, err := decodeValue(c)
	if err != nil {
		return Value{}, protocolError("%s: %v", operation, err)
	}
	return v, nil
}

// ReadIdentification reads the CPU's four I&M records and its module name, one request
// each, as TIA Portal's "Online & diagnostics" page does. A read the PLC refuses leaves
// its fields nil, and so does an empty I&M1 to I&M3 record of a CPU with no project loaded.
func (c *Client) ReadIdentification() (id Identification, err error) {
	err = c.autoRetry(func() error { id, err = c.readIdentification(); return err })
	return id, err
}

func (c *Client) readIdentification() (Identification, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var id Identification
	reads := []struct{ object, address uint32 }{
		{IDNativeTheIMData, IDIM0Data}, {IDNativeTheIMData, IDIM1Data}, {IDNativeTheIMData, IDIM2Data},
		{IDNativeTheIMData, IDIM3Data}, {IDNativeTheCPUCommon, IDObjectVariableTypeName},
	}
	for _, read := range reads {
		what := fmt.Sprintf("Read of the I&M record %d", read.address)
		if read.address == IDObjectVariableTypeName {
			what = "Read of the module name"
		}
		r, err := c.exchange(FunctionGetVarSubstreamed, buildGetVarSubstreamedPayload(read.object, read.address, false), 4)
		if err != nil {
			return id, err
		}
		v, err := variableReply(r.body, what)
		var refused *ReturnValueError
		if errors.As(err, &refused) {
			continue
		}
		if err != nil {
			return id, err
		}
		if read.address == IDObjectVariableTypeName {
			if v.Kind != KindScalar || v.Datatype != TypeWString {
				return id, protocolError("malformed identification reply: the module name is datatype 0x%02X, not a WString", v.Datatype)
			}
			name := pythonUTF8(v.Raw)
			id.ModuleName = &name
			continue
		}
		if v.Kind != KindScalar || v.Datatype != TypeBlob {
			return id, protocolError("malformed identification reply: I&M record %d is datatype 0x%02X, not a BLOB", read.address, v.Datatype)
		}
		if err := decodeIMRecord(&id, read.address, v.Raw); err != nil {
			return id, protocolError("malformed identification reply: %v", err)
		}
	}
	return id, nil
}

// PLCTime reads the PLC's clock, which counts nanoseconds since 1970 in UTC.
func (c *Client) PLCTime() (t time.Time, err error) {
	err = c.autoRetry(func() error { t, err = c.plcTime(); return err })
	return t, err
}

func (c *Client) plcTime() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionGetVarSubstreamed, buildGetVarSubstreamedPayload(IDNativeTheCPUCommon, IDCPUCommonTime, false), 4)
	if err != nil {
		return time.Time{}, err
	}
	v, err := variableReply(r.body, "Read of the PLC time")
	if err != nil {
		return time.Time{}, err
	}
	if v.Kind != KindScalar || v.Datatype != TypeTimestamp || len(v.Raw) != 8 {
		return time.Time{}, protocolError("malformed PLC time reply: datatype 0x%02X with %d bytes", v.Datatype, len(v.Raw))
	}
	ns := binary.BigEndian.Uint64(v.Raw)
	return time.Unix(int64(ns/1e9), int64(ns%1e9)).UTC(), nil
}

// buildClockWritePayload is the SetVariable that sets the PLC clock, as TIA Portal's
// "Set time" sends it.
func buildClockWritePayload(t time.Time) ([]byte, error) {
	if t.Before(time.Unix(0, 0)) {
		return nil, fmt.Errorf("s7commplus: the PLC time must be from 1970-01-01 UTC on, got %s", t.Format(time.RFC3339Nano))
	}
	ns := uint64(t.Unix())*1e9 + uint64(t.Nanosecond())
	value := binary.BigEndian.AppendUint64([]byte{0x00, TypeTimestamp}, ns)
	return buildSetVariablePayload(IDNativeTheCPUCommon, IDCPUCommonTime, value), nil
}

// SetPLCTime sets the PLC's clock. The PLC keeps it in UTC.
func (c *Client) SetPLCTime(t time.Time) error {
	payload, err := buildClockWritePayload(t)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.exchange(FunctionSetVariable, payload, 4)
	if err != nil {
		return err
	}
	if rv, err := returnValueOf(r.body); err != nil {
		return protocolError("PLC time write reply: %v", err)
	} else if rv != 0 {
		return &ReturnValueError{Operation: "Write of the PLC time", Code: rv}
	}
	return nil
}

// OperatingStateRequest is a value written to CPUexecUnit.OperatingStateREQ.
type OperatingStateRequest int32

const (
	RequestStop OperatingStateRequest = 1 // switch the CPU to STOP
	RequestRun  OperatingStateRequest = 3 // switch the CPU to RUN
)

// buildOperatingStatePayload is the SetVariable that writes OperatingStateREQ as a DINT
// (s7commplus _build_set_operating_state_payload).
func buildOperatingStatePayload(state OperatingStateRequest) []byte {
	value := vlq.AppendInt32([]byte{0x00, TypeDInt}, int32(state))
	return buildSetVariablePayload(IDNativeTheCPUExecUnit, idOperatingStateRequest, value)
}

// SetOperatingState stops (RequestStop) or starts (RequestRun) the PLC program and,
// with a timeout above 0, waits until CPUState reports the state. STOP and RUN are
// confirmed on five CPUs (s7commplus issue #8); other requests are refused. This stops
// or starts the PLC program: use it only on a controller where that is safe.
func (c *Client) SetOperatingState(state OperatingStateRequest, timeout time.Duration) error {
	target := CPUStop
	switch state {
	case RequestStop:
	case RequestRun:
		target = CPURun
	default:
		return fmt.Errorf("s7commplus: operating-state request %d has not been validated on a PLC; only STOP and RUN are", state)
	}
	reportsState := false
	if timeout > 0 {
		before, err := c.CPUState()
		if err != nil {
			return err
		}
		reportsState = before != CPUUnknown
	}
	c.mu.Lock()
	r, err := c.exchange(FunctionSetVariable, buildOperatingStatePayload(state), 4)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if rv, err := returnValueOf(r.body); err != nil {
		return protocolError("operating-state reply: %v", err)
	} else if rv != 0 {
		name := map[OperatingStateRequest]string{RequestStop: "STOP", RequestRun: "RUN"}[state]
		return &ReturnValueError{Operation: "operating-state request " + name, Code: rv}
	}
	if timeout <= 0 {
		return nil
	}
	deadline := time.Now().Add(timeout)
	for {
		reached, err := c.CPUState()
		if err != nil {
			return err
		}
		if reached == target || (reached == CPUUnknown && !reportsState) {
			return nil
		}
		if time.Now().After(deadline) {
			return timeoutError("the CPU reports %s, not %s, %s after the request was accepted", reached, target, timeout)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
