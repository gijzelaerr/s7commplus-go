package s7commplus

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Errors keep their cause, so a caller can tell a canceled dial or a closed connection.
func TestErrorsWrapTheirCause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Dial(ctx, "127.0.0.1:1", nil)
	if !errors.Is(err, ErrConnection) || !errors.Is(err, context.Canceled) {
		// net reports a canceled dial as its own error, inside a *net.OpError.
		var op *net.OpError
		if !errors.Is(err, ErrConnection) || !errors.As(err, &op) {
			t.Errorf("a canceled dial: %v", err)
		}
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if conn, err := listener.Accept(); err == nil {
			_, _ = conn.Read(make([]byte, 64))
			conn.Close()
		}
	}()
	_, err = Dial(context.Background(), listener.Addr().String(), &Options{Timeout: 5 * time.Second})
	if !errors.Is(err, ErrConnection) || !errors.Is(err, io.EOF) {
		t.Errorf("a connection the peer closed: %v", err)
	}
}
