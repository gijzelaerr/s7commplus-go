package s7commplus

import "encoding/binary"

// CPUState is a CPU's operating state.
type CPUState int

// The operating states.
const (
	CPUUnknown CPUState = iota
	CPURun
	CPUStop
)

func (s CPUState) String() string {
	switch s {
	case CPURun:
		return "RUN"
	case CPUStop:
		return "STOP"
	}
	return "UNKNOWN"
}

// The ids that carry the operating state in theCPUexecUnit (s7commplus Ids.CPU_EXEC_UNIT_*).
const (
	operatingStateAttribute uint32 = 0x8BD
	operatingStateStructID  uint32 = 0xD99
	operatingStateMember    uint32 = 0xD9E
	executingAttribute      uint32 = 0x1F80
	operatingModeAttribute  uint32 = 0x1F81
	// operatingStateRun and operatingStateStop are controller evidence: 8 RUN and 4 STOP
	// on a CPU 1512SP F-1 PN (s7commplus OPERATING_STATE_RUN_OBSERVED, _STOP_OBSERVED).
	operatingStateRun  int32 = 8
	operatingStateStop int32 = 4
)

// cpuStateOf decides the operating state from the items of an EXPLORE of theCPUexecUnit,
// as lean-s7commplus cpuState does: the DINT member 0xD9E of each struct attribute 0x8BD
// with struct id 0xD99 decides when the reply has one (8 RUN, 4 STOP); otherwise the UINT
// attributes 0x1F80 and 0x1F81 do (1 and 7 RUN, 0 and 0 STOP). Anything else, or values
// that disagree, is UNKNOWN.
func cpuStateOf(items []Item) CPUState {
	var codes []int32
	// frames holds, per open struct, whether it is an operating-state struct whose
	// member 0xD9E has not been seen yet.
	var frames []bool
	var executing, mode []uint64
	for _, it := range items {
		switch it.Kind {
		case ItemAttributeStruct:
			frames = append(frames, it.ID == operatingStateAttribute && it.Target == operatingStateStructID)
		case ItemMemberStruct:
			frames = append(frames, false)
		case ItemStructEnd:
			if len(frames) > 0 {
				frames = frames[:len(frames)-1]
			}
		case ItemMember:
			if n := len(frames); n > 0 && frames[n-1] && it.ID == operatingStateMember {
				frames[n-1] = false
				if it.Value.Kind == KindScalar && it.Value.Datatype == TypeDInt && len(it.Value.Raw) == 4 {
					codes = append(codes, int32(binary.BigEndian.Uint32(it.Value.Raw)))
				}
			}
		case ItemAttribute:
			if it.Value.Kind == KindScalar && it.Value.Datatype == TypeUInt {
				v, _ := it.Value.Uint()
				switch it.ID {
				case executingAttribute:
					executing = append(executing, v)
				case operatingModeAttribute:
					mode = append(mode, v)
				}
			}
		}
	}
	all := func(values []uint64, want uint64) bool {
		for _, v := range values {
			if v != want {
				return false
			}
		}
		return len(values) > 0
	}
	if len(codes) > 0 {
		run, stop := true, true
		for _, c := range codes {
			run = run && c == operatingStateRun
			stop = stop && c == operatingStateStop
		}
		switch {
		case run:
			return CPURun
		case stop:
			return CPUStop
		}
		return CPUUnknown
	}
	switch {
	case all(executing, 1) && all(mode, 7):
		return CPURun
	case all(executing, 0) && all(mode, 0):
		return CPUStop
	}
	return CPUUnknown
}

// CPUState reads the CPU's operating state, by EXPLORE of theCPUexecUnit.
func (c *Client) CPUState() (state CPUState, err error) {
	err = c.autoRetry(func() error { state, err = c.cpuState(); return err })
	return state, err
}

func (c *Client) cpuState() (CPUState, error) {
	items, err := c.Explore(IDNativeTheCPUExecUnit, nil)
	if err != nil {
		return CPUUnknown, err
	}
	for _, it := range items {
		if it.Kind == ItemObjectStart && it.RelationID == IDNativeTheCPUExecUnit {
			return cpuStateOf(items), nil
		}
	}
	return CPUUnknown, protocolError("EXPLORE reply holds no CPU execution unit")
}
