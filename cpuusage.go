package s7commplus

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"time"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// The CPU's cycle time and memory usage, and what it lets its clients ask for, each from
// one read of several variables of one object (s7commplus cpu_usage.py and cpu_limits.py,
// which say on which CPUs they were seen).

const (
	idNativeTheCardReaderWriter = 51
	idObjectRoot                = 201
	idSystemLimits              = 1037
	idFreeItems                 = 1081
)

// The variables of theCPUexecUnit, theCPUcommon and the card reader/writer, in the order
// TIA Portal asks for them.
var (
	cycleTimeVariables  = []uint32{2171, 2172, 2173, 2174, 2175}
	memoryVariables     = []uint32{2343, 2344, 2416, 2417, 2418, 2419, 4554, 4555, 4556, 4557}
	memoryCardVariables = []uint32{2116, 2117}
	// limitVariables are the array and element of each field of CommunicationLimits.
	limitVariables = [8][2]uint32{{idSystemLimits, 1000}, {idSystemLimits, 1001}, {idSystemLimits, 0}, {idFreeItems, 0},
		{idSystemLimits, 1}, {idFreeItems, 1}, {idSystemLimits, 2}, {idFreeItems, 2}}
)

// CycleTime is the cycle time of the CPU. A value the PLC did not send is nil.
type CycleTime struct {
	Current  *time.Duration // the current or last cycle
	Shortest *time.Duration // the shortest cycle measured
	Longest  *time.Duration // the longest cycle measured
	// Minimum is the configured minimum cycle time, 0 when none is set, and Monitoring the
	// configured cycle monitoring time.
	Minimum, Monitoring *time.Duration
}

// MemoryArea is the size of one of the CPU's memories and how much of it is in use, in bytes.
type MemoryArea struct{ Total, Used int64 }

// Free is the number of bytes not in use.
func (a MemoryArea) Free() int64 { return a.Total - a.Used }

// MemoryUsage is how much of the CPU's memories is in use. A memory the PLC does not report
// is nil.
type MemoryUsage struct {
	Load *MemoryArea // the memory card of an S7-1500
	Work *MemoryArea // on an S7-1500 Code and Data together
	// Code and Data are the two parts of an S7-1500's work memory.
	Code, Data *MemoryArea
	Retain     *MemoryArea
}

// CommunicationLimits are what a CPU lets its clients ask for. A limit the PLC did not send
// is nil.
type CommunicationLimits struct {
	TagsPerRead, TagsPerWrite *int64 // the most tags in one request
	// The subscriptions of all clients together, the tags in them and their memory in bytes:
	// the most there may be, and how many are free.
	Subscriptions, SubscriptionsFree           *int64
	SubscribedTags, SubscribedTagsFree         *int64
	SubscriptionMemory, SubscriptionMemoryFree *int64
}

func buildVariablesReadPayload(object uint32, variables []uint32, fixedQualifier bool) []byte {
	out := binary.BigEndian.AppendUint32(nil, object)
	out = vlq.AppendUint32(out, uint32(len(variables)))
	out = vlq.AppendUint32(out, uint32(len(variables)))
	for _, v := range variables {
		out = vlq.AppendUint32(out, v)
	}
	out = encodeObjectQualifier(out, 0, fixedQualifier)
	return append(out, 0, 0, 0, 0)
}

func buildLimitsReadPayload(fixedQualifier bool) []byte {
	out := vlq.AppendUint32([]byte{0, 0, 0, 0}, uint32(len(limitVariables)))
	out = vlq.AppendUint32(out, uint32(5*len(limitVariables)))
	for _, v := range limitVariables {
		for _, field := range []uint32{0, idObjectRoot, 2, v[0], v[1]} {
			out = vlq.AppendUint32(out, field)
		}
	}
	out = encodeObjectQualifier(out, 0, fixedQualifier)
	return append(out, 0, 0, 0, 0)
}

// variablesFromReply returns the integers a reply holds by the index of their variable. A
// variable the PLC refused is left out; when it answered none and operation is not "", the
// refusal is the error.
func variablesFromReply(body []byte, count int, operation string) (map[int]*big.Int, error) {
	c := newCursor(body)
	rv, err := c.vu64()
	if err != nil {
		return nil, fmt.Errorf("read of CPU variables: %w", err)
	}
	values := map[int]*big.Int{}
	for {
		item, err := c.vu32()
		if err != nil {
			return nil, fmt.Errorf("read of CPU variables: %w", err)
		}
		if item == 0 {
			break
		}
		if uint64(item) > uint64(count) {
			return nil, protocolError("read of CPU variables: unexpected item %d", item)
		}
		v, err := decodeValue(c)
		if err != nil {
			return nil, fmt.Errorf("read of CPU variables: %w", err)
		}
		n, ok := PythonInt(v)
		switch v.Datatype {
		case TypeUDInt, TypeDInt, TypeULInt, TypeTimespan:
		default:
			ok = false
		}
		if !ok || v.Kind != KindScalar {
			return nil, protocolError("read of CPU variables: variable %d has datatype 0x%02X", item, v.Datatype)
		}
		values[int(item)-1] = n
	}
	if len(values) == 0 && operation != "" && rv != 0 {
		return nil, &ReturnValueError{Operation: operation, Code: rv}
	}
	return values, nil
}

func int64Of(n *big.Int) *int64 {
	if n == nil || !n.IsInt64() {
		return nil
	}
	v := n.Int64()
	return &v
}

func (c *Client) readCPUVariables(payload func(fixedQualifier bool) []byte, count int, operation string) (values map[int]*big.Int, err error) {
	err = c.autoRetry(func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		r, err := c.exchange(FunctionGetMultiVariables, payload(c.s.fixedQualifier()), 4)
		if err != nil {
			return err
		}
		values, err = variablesFromReply(r.body, count, operation)
		return err
	})
	return values, err
}

func (c *Client) readObjectVariables(object uint32, variables []uint32, operation string) (map[int]*big.Int, error) {
	payload := func(fixed bool) []byte { return buildVariablesReadPayload(object, variables, fixed) }
	return c.readCPUVariables(payload, len(variables), operation)
}

// CycleTime reads the cycle times that TIA Portal's "Online & diagnostics" shows.
func (c *Client) CycleTime() (CycleTime, error) {
	values, err := c.readObjectVariables(IDNativeTheCPUExecUnit, cycleTimeVariables, "read of the cycle time")
	if err != nil {
		return CycleTime{}, err
	}
	at := func(i int) *time.Duration {
		n := int64Of(values[i])
		if n == nil {
			return nil
		}
		d := time.Duration(*n)
		return &d
	}
	return CycleTime{Monitoring: at(0), Minimum: at(1), Longest: at(2), Shortest: at(3), Current: at(4)}, nil
}

// MemoryUsage reads the memories that TIA Portal's "Online & diagnostics" shows.
func (c *Client) MemoryUsage() (MemoryUsage, error) {
	values, err := c.readObjectVariables(IDNativeTheCPUCommon, memoryVariables, "read of the memory usage")
	if err != nil {
		return MemoryUsage{}, err
	}
	card, err := c.readObjectVariables(idNativeTheCardReaderWriter, memoryCardVariables, "")
	if err != nil {
		return MemoryUsage{}, err
	}
	return memoryUsageOf(values, card), nil
}

func memoryUsageOf(values, card map[int]*big.Int) MemoryUsage {
	area := func(values map[int]*big.Int, size, used int) *MemoryArea {
		total, inUse := int64Of(values[size]), int64Of(values[used])
		// An S7-1200 answers 0 for the size of a memory it does not have.
		if total == nil || inUse == nil || *total == 0 {
			return nil
		}
		return &MemoryArea{*total, *inUse}
	}
	u := MemoryUsage{Load: area(values, 0, 1), Work: area(values, 4, 5), Code: area(values, 6, 9), Data: area(values, 7, 8),
		Retain: area(values, 2, 3)}
	if onCard := area(card, 0, 1); onCard != nil && u.Code != nil {
		u.Load = onCard
	}
	return u
}

// CommunicationLimits reads how many tags a request may hold and how many subscriptions the
// CPU has, in use and free.
func (c *Client) CommunicationLimits() (CommunicationLimits, error) {
	values, err := c.readCPUVariables(buildLimitsReadPayload, len(limitVariables), "read of the communication limits")
	if err != nil {
		return CommunicationLimits{}, err
	}
	at := func(i int) *int64 { return int64Of(values[i]) }
	return CommunicationLimits{at(0), at(1), at(2), at(3), at(4), at(5), at(6), at(7)}, nil
}
