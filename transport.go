package s7commplus

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

// isoConn is ISO-on-TCP: TPKT (RFC 1006) frames carrying COTP (ISO 8073 class 0) data
// units. S7CommPlus connects with the calling TSAP 0x0600 and the called TSAP
// "SIMATIC-ROOT-HMI".
type isoConn struct {
	conn      net.Conn
	remoteRef uint16
	pduSize   int
	timeout   time.Duration
	// peeked is a first byte waitIdle read ahead of readTPKT.
	peeked []byte
	// shuttingDown limits every later write to shutdownWriteBudget: the DeleteObject and
	// the COTP disconnect request at close are best effort.
	shuttingDown bool
}

// shutdownWriteBudget is the longest a best-effort write at close may block.
const shutdownWriteBudget = time.Second

// writeTimeout is the budget of the next write: the transport timeout, or at most
// shutdownWriteBudget once the connection is shutting down.
func (c *isoConn) writeTimeout() time.Duration {
	if c.shuttingDown && (c.timeout <= 0 || c.timeout > shutdownWriteBudget) {
		return shutdownWriteBudget
	}
	return c.timeout
}

const tpduSizeExponent = 0x0a // 1024 bytes, as s7commplus requests

func dialISO(ctx context.Context, address string, timeout time.Duration) (*isoConn, error) {
	dialer := net.Dialer{Timeout: timeout, KeepAlive: 60 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, connectionError("TCP connection to %s failed: %v", address, err)
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
	}
	c := &isoConn{conn: conn, pduSize: 240, timeout: timeout}
	if err := c.connectCOTP(); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

// encodeConnectionRequest is the COTP CR with the parameters in s7commplus's order:
// calling TSAP, called TSAP, TPDU size.
func encodeConnectionRequest() []byte {
	params := []byte{0xc1, 2}
	params = binary.BigEndian.AppendUint16(params, LocalTSAP)
	params = append(params, 0xc2, byte(len(RemoteTSAP)))
	params = append(params, RemoteTSAP...)
	params = append(params, 0xc0, 1, tpduSizeExponent)
	out := []byte{byte(6 + len(params)), 0xe0, 0, 0, 0, 1, 0}
	return append(out, params...)
}

func (c *isoConn) connectCOTP() error {
	if err := c.writeTPKT(encodeConnectionRequest()); err != nil {
		return err
	}
	payload, err := c.readTPKT(time.Now().Add(c.timeout))
	if err != nil {
		return err
	}
	if len(payload) < 7 || payload[1] != 0xd0 {
		return connectionError("expected a COTP connection confirm")
	}
	c.remoteRef = binary.BigEndian.Uint16(payload[4:])
	params := payload[7:]
	for len(params) >= 2 {
		code, length := params[0], int(params[1])
		if 2+length > len(params) {
			break
		}
		value := params[2 : 2+length]
		if code == 0xc0 && length == 1 && value[0] >= 7 && value[0] <= 13 {
			c.pduSize = 1 << value[0]
		}
		params = params[2+length:]
	}
	return nil
}

func (c *isoConn) writeTPKT(payload []byte) error {
	if len(payload)+4 > 0xffff {
		return connectionError("TPKT frame too long")
	}
	frame := make([]byte, 0, len(payload)+4)
	frame = append(frame, 3, 0)
	frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)+4))
	frame = append(frame, payload...)
	_ = c.conn.SetWriteDeadline(time.Now().Add(c.writeTimeout()))
	if _, err := c.conn.Write(frame); err != nil {
		return transportError("send", err)
	}
	return nil
}

func transportError(what string, err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return timeoutError("%s timed out", what)
	}
	return connectionError("%s failed: %v", what, err)
}

func timeoutError(format string, args ...any) error {
	return errorf(ErrTimeout, format, args...)
}

func (c *isoConn) readTPKT(deadline time.Time) ([]byte, error) {
	_ = c.conn.SetReadDeadline(deadline)
	var header [4]byte
	n := copy(header[:], c.peeked)
	c.peeked = nil
	if _, err := io.ReadFull(c.conn, header[n:]); err != nil {
		return nil, transportError("receive", err)
	}
	length := int(binary.BigEndian.Uint16(header[2:]))
	if header[0] != 3 || length < 7 {
		return nil, connectionError("invalid TPKT header % x", header)
	}
	payload := make([]byte, length-4)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return nil, transportError("receive", err)
	}
	return payload, nil
}

// waitIdle waits until the peer starts sending, up to deadline. A timeout before the
// first byte leaves the stream intact and returns ErrTimeout.
func (c *isoConn) waitIdle(deadline time.Time) error {
	if len(c.peeked) > 0 {
		return nil
	}
	_ = c.conn.SetReadDeadline(deadline)
	var b [1]byte
	if _, err := io.ReadFull(c.conn, b[:]); err != nil {
		return transportError("receive", err)
	}
	c.peeked = b[:]
	return nil
}

// send sends one S7CommPlus frame in one COTP data unit marked end of TSDU, as
// s7commplus does.
func (c *isoConn) send(data []byte) error {
	return c.writeTPKT(append([]byte{2, 0xf0, 0x80}, data...))
}

// receive returns the data of the next COTP data unit.
func (c *isoConn) receive(deadline time.Time) ([]byte, error) {
	payload, err := c.readTPKT(deadline)
	if err != nil {
		return nil, err
	}
	if len(payload) < 3 || payload[0] != 2 || payload[1] != 0xf0 || payload[2]&0x7f != 0 {
		return nil, connectionError("expected a COTP data unit, got % x", payload[:min(len(payload), 3)])
	}
	return payload[3:], nil
}

func (c *isoConn) close() error {
	// COTP disconnect request, best effort
	dr := []byte{6, 0x80}
	dr = binary.BigEndian.AppendUint16(dr, c.remoteRef)
	dr = append(dr, 0, 1, 0, 0)
	c.shuttingDown = true
	_ = c.writeTPKT(dr)
	return c.conn.Close()
}
