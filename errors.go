package s7commplus

import (
	"errors"
	"fmt"
)

// The kinds of failure, to test with errors.Is.
var (
	// ErrConnection: the transport failed or the connection is closed.
	ErrConnection = errors.New("s7commplus: connection error")
	// ErrProtocol: the peer sent something this client does not accept.
	ErrProtocol = errors.New("s7commplus: protocol error")
	// ErrIntegrity: a reply of a SessionKey session failed its integrity check; the
	// session is closed.
	ErrIntegrity = errors.New("s7commplus: integrity error")
	// ErrTimeout: a reply did not arrive in time; the session is closed.
	ErrTimeout = errors.New("s7commplus: timeout")
	// ErrAuthentication: the PLC refused the password.
	ErrAuthentication = errors.New("s7commplus: authentication error")
	// ErrCertificate: the PLC's TLS certificate failed verification or its pin, or the
	// TLS options name no way to check it.
	ErrCertificate = errors.New("s7commplus: certificate error")
	// ErrPLC: the PLC answered with an error for a request or an item.
	ErrPLC = errors.New("s7commplus: PLC error")
)

// DecodeError reports bytes a decoder does not accept, and where.
type DecodeError struct {
	Offset int
	Reason string
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("s7commplus: invalid data at offset %d: %s", e.Offset, e.Reason)
}

// Is makes a DecodeError match ErrProtocol.
func (e *DecodeError) Is(target error) bool { return target == ErrProtocol }

// ReturnValueError is a non-zero return value of a request, or the error of one item.
type ReturnValueError struct {
	Operation string
	Code      uint64
}

func (e *ReturnValueError) Error() string {
	return fmt.Sprintf("s7commplus: %s failed: PLC returned %s (%s)", e.Operation, ShowCode(e.Code), DescribeReturnValue(e.Code))
}

// Is makes a ReturnValueError match ErrPLC.
func (e *ReturnValueError) Is(target error) bool { return target == ErrPLC }

// ShowCode formats a return value or error code as lean-s7commplus and the CLI print
// it: 0x and upper-case hex.
func ShowCode(code uint64) string { return fmt.Sprintf("0x%X", code) }

// DescribeReturnValue names the fields of a return value, as s7commplus ReturnValue does:
// a 16-bit code (or a subsystem's 32-bit code), its subsystem and whether it failed.
func DescribeReturnValue(code uint64) string {
	source := (code >> 32) & 0xff
	failed := code>>63 != 0
	var value int64
	if source != 0 {
		value = int64(int32(uint32(code)))
	} else {
		value = int64(int16(uint16(code)))
	}
	text := fmt.Sprintf("code %d", value)
	if source != 0 {
		text = fmt.Sprintf("subsystem 0x%02X code %d", source, value)
	}
	if failed {
		text += ", error flag set"
	}
	return text
}

func connectionError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrConnection}, args...)...)
}

func protocolError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrProtocol}, args...)...)
}

func integrityError(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrIntegrity}, args...)...)
}

func errorf(kind error, format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{kind}, args...)...)
}
