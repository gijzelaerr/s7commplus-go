// Command stress is the client integration/stress.py runs: HOST PORT SECONDS SEED. It
// writes and reads back data, reads several items at once and asks for CPU information
// until SECONDS have passed, connects again when the connection is gone, and prints what
// happened as one line of JSON.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gijzelaerr/s7commplus-go"
)

const (
	db      = 2
	dbSize  = 65536
	longest = 700
)

type result struct {
	OK         int      `json:"ok"`
	Errors     int      `json:"errors"`
	Connects   int      `json:"connects"`
	Mismatches int      `json:"mismatches"`
	WrongSize  int      `json:"wrong_size"`
	Unexpected []string `json:"unexpected"`
	SlowestMS  int64    `json:"slowest_ms"`
	Recovered  bool     `json:"recovered"`
}

type stress struct {
	result
	rng     *rand.Rand
	start   int
	written []byte // what the last successful write left at start
}

func (s *stress) compare(got, want []byte) {
	if len(got) != len(want) {
		s.WrongSize++
	} else if !bytes.Equal(got, want) {
		s.Mismatches++
	}
}

func (s *stress) writeAndRead(c *s7commplus.Client) error {
	s.written = nil
	data := make([]byte, 1+s.rng.Intn(longest))
	s.rng.Read(data)
	s.start = s.rng.Intn(dbSize - len(data))
	if err := c.WriteDB(db, uint32(s.start), data); err != nil {
		return err
	}
	s.written = data
	got, err := c.ReadDB(db, uint32(s.start), uint32(len(data)))
	if err == nil {
		s.compare(got, data)
	}
	return err
}

func (s *stress) readItems(c *s7commplus.Client) error {
	if len(s.written) < 8 {
		return s.writeAndRead(c)
	}
	items := make([]s7commplus.Address, 5)
	offsets, sizes := make([]int, 5), make([]int, 5)
	for i := range items {
		sizes[i] = 1 + s.rng.Intn(min(200, len(s.written)))
		offsets[i] = s.rng.Intn(len(s.written) - sizes[i] + 1)
		items[i] = s7commplus.DBAddress(db, uint32(s.start+offsets[i]), uint32(sizes[i]))
	}
	got, err := c.ReadMulti(items)
	if err != nil {
		return err
	}
	if len(got) != len(items) {
		s.WrongSize++
		return nil
	}
	for i, r := range got {
		if r.Err != nil {
			return r.Err
		}
		s.compare(r.Value.Bytes(), s.written[offsets[i]:offsets[i]+sizes[i]])
	}
	return nil
}

func (s *stress) information(c *s7commplus.Client) (err error) {
	switch s.rng.Intn(3) {
	case 0:
		_, err = c.CPUState()
	case 1:
		_, err = c.PLCTime()
	default:
		_, err = c.ListDataBlocks()
	}
	return err
}

func own(err error) bool {
	for _, kind := range []error{
		s7commplus.ErrConnection, s7commplus.ErrProtocol, s7commplus.ErrIntegrity,
		s7commplus.ErrTimeout, s7commplus.ErrCertificate, s7commplus.ErrPLC,
	} {
		if errors.Is(err, kind) {
			return true
		}
	}
	return false
}

// options are those of the session STRESS_SESSION names: plain, sessionkey or tls:SHA256.
func options() *s7commplus.Options {
	opts := &s7commplus.Options{Timeout: 2 * time.Second, RequestTimeout: 500 * time.Millisecond,
		ExploreTimeout: 500 * time.Millisecond, Emulator: true,
		Limits: s7commplus.Limits{MaxItems: 1}} // several requests at once for one read
	kind, fingerprint, _ := strings.Cut(os.Getenv("STRESS_SESSION"), ":")
	switch kind {
	case "tls":
		opts.TLS = true
		opts.TLSCertFingerprint, _ = hex.DecodeString(fingerprint)
	case "sessionkey":
		for b := byte(100); b < 124; b++ {
			opts.TestKey2 = append(opts.TestKey2, b)
		}
	}
	return opts
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: stress HOST PORT SECONDS SEED")
		os.Exit(2)
	}
	port, _ := strconv.Atoi(os.Args[2])
	seconds, _ := strconv.ParseFloat(os.Args[3], 64)
	seed, _ := strconv.ParseInt(os.Args[4], 10, 64)
	end := time.Now().Add(time.Duration(seconds * float64(time.Second)))
	s := &stress{rng: rand.New(rand.NewSource(seed))}
	s.Unexpected = []string{}
	var c *s7commplus.Client
	for time.Now().Before(end) {
		began := time.Now()
		var err error
		if c == nil {
			s.Connects++
			c, err = s7commplus.DialHostPort(context.Background(), os.Args[1], port, options())
		} else {
			switch choice := s.rng.Intn(500); {
			case choice == 0:
				_ = c.Close()
				c = nil
			case choice < 250:
				err = s.writeAndRead(c)
			case choice < 400:
				err = s.readItems(c)
			default:
				err = s.information(c)
			}
		}
		s.SlowestMS = max(s.SlowestMS, time.Since(began).Milliseconds())
		s.Recovered = err == nil
		if err == nil {
			s.OK++
			continue
		}
		s.Errors++
		// a connection that is gone refuses every request
		if c != nil && !errors.Is(err, s7commplus.ErrPLC) {
			_ = c.Close()
			c = nil
		}
		if !own(err) {
			s.Unexpected = append(s.Unexpected, fmt.Sprintf("%T: %v", err, err))
		}
		fmt.Fprintln(os.Stderr, err)
		time.Sleep(10 * time.Millisecond)
	}
	if c != nil {
		_ = c.Close()
	}
	_ = json.NewEncoder(os.Stdout).Encode(s.result)
}
