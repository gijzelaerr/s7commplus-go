package vlq

import (
	"errors"
	"math"
	"testing"
)

func TestKnownValues(t *testing.T) {
	if v, n, err := DecodeUint32([]byte{0x81, 0x00}); err != nil || v != 128 || n != 2 {
		t.Fatalf("81 00: %d %d %v", v, n, err)
	}
	if v, n, err := DecodeInt32([]byte{0x40}); err != nil || v != -64 || n != 1 {
		t.Fatalf("40: %d %d %v", v, n, err)
	}
	nine := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	if v, n, err := DecodeUint64(nine); err != nil || v != math.MaxUint64 || n != 9 {
		t.Fatalf("nine ff as u64: %d %d %v", v, n, err)
	}
	if v, n, err := DecodeInt64(nine); err != nil || v != -1 || n != 9 {
		t.Fatalf("nine ff as i64: %d %d %v", v, n, err)
	}
	if _, _, err := DecodeUint32([]byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x00}); !errors.Is(err, ErrTooLong) {
		t.Fatalf("six groups: %v", err)
	}
	if _, _, err := DecodeUint32([]byte{0x81}); !errors.Is(err, ErrTruncated) {
		t.Fatalf("truncated: %v", err)
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add([]byte{0x81, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, decode := range []func([]byte) (int, error){
			func(d []byte) (int, error) { _, n, err := DecodeUint32(d); return n, err },
			func(d []byte) (int, error) { _, n, err := DecodeUint64(d); return n, err },
			func(d []byte) (int, error) { _, n, err := DecodeInt32(d); return n, err },
			func(d []byte) (int, error) { _, n, err := DecodeInt64(d); return n, err },
		} {
			if n, err := decode(data); err == nil && (n < 1 || n > len(data)) {
				t.Fatalf("consumed %d of %d bytes", n, len(data))
			}
		}
	})
}
