package s7commplus

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"
	"unicode/utf16"
)

// Options configure a Client. The zero value is usable: every zero field takes its
// default.
type Options struct {
	// Timeout bounds the TCP connect and the whole session setup. Default 5 s.
	Timeout time.Duration
	// RequestTimeout bounds the wait for each reply once the session is set up.
	// Default: Timeout.
	RequestTimeout time.Duration
	// ExploreTimeout bounds the wait for the reply to an EXPLORE, whose answer can be
	// large. Default 30 s.
	ExploreTimeout time.Duration
	// Limits split multi-item reads and writes over several requests. Default
	// DefaultLimits; set a field to -1 to turn that limit off.
	Limits Limits
	// ExploreHeader says whether EXPLORE replies carry an ExploreId before their objects,
	// as a controller's do and the s7commplus emulator's do not. Nil detects it from the
	// reply.
	ExploreHeader *bool
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.RequestTimeout <= 0 {
		o.RequestTimeout = o.Timeout
	}
	if o.ExploreTimeout <= 0 {
		o.ExploreTimeout = 30 * time.Second
	}
	if o.Limits == (Limits{}) {
		o.Limits = DefaultLimits
	}
	if o.Limits.MaxItems < 0 {
		o.Limits.MaxItems = 0
	}
	if o.Limits.MaxRequestBytes < 0 {
		o.Limits.MaxRequestBytes = 0
	}
	return o
}

// maxQueuedNotifications bounds the notifications kept while waiting for replies.
const maxQueuedNotifications = 256

// Client is an S7CommPlus session with a PLC. Its methods are safe for concurrent use;
// requests are sent one at a time.
//
// A transport, protocol or integrity failure, or a timeout, closes the session: the
// stream can no longer be trusted. A PLC error for a request or an item (ErrPLC) leaves
// it open.
type Client struct {
	mu              sync.Mutex
	opts            Options
	conn            *isoConn
	stream          *pduStream
	s               session
	protectionLevel *uint32
	notifications   [][]byte
	closed          bool
}

// Dial connects to the PLC at address (host:port; the S7CommPlus port is 102) and sets
// up a plain S7CommPlus session.
func Dial(ctx context.Context, address string, opts *Options) (*Client, error) {
	var o Options
	if opts != nil {
		o = *opts
	}
	o = o.withDefaults()
	deadline := time.Now().Add(o.Timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	conn, err := dialISO(ctx, address, o.Timeout)
	if err != nil {
		return nil, err
	}
	c := &Client{opts: o, conn: conn}
	c.stream = &pduStream{source: conn}
	if err := c.setup(deadline); err != nil {
		c.closeTransport()
		return nil, err
	}
	return c, nil
}

// DialHostPort is Dial with a host and a port.
func DialHostPort(ctx context.Context, host string, port int, opts *Options) (*Client, error) {
	return Dial(ctx, net.JoinHostPort(host, strconv.Itoa(port)), opts)
}

// setup runs CreateObject, the SessionSetup that echoes the ServerSessionVersion, and
// reads the protection level, as s7commplus S7CommPlusConnection.connect does without TLS.
func (c *Client) setup(deadline time.Time) error {
	p := c.s.encodeCreateObject()
	if err := c.conn.send(p.frame); err != nil {
		return err
	}
	version, payload, err := c.awaitReply(p, deadline)
	if err != nil {
		return err
	}
	if err := c.s.applyCreateObjectReply(version, payload); err != nil {
		return err
	}
	if c.s.version >= VersionV2 {
		return connectionError("PLC reports S7CommPlus V%d, which needs TLS; TLS sessions are not supported yet", c.s.version)
	}
	setup := c.s.encodeSessionSetup(nil)
	if err := c.conn.send(setup.frame); err != nil {
		return err
	}
	_, reply, err := c.awaitReply(setup, deadline)
	if err != nil {
		return err
	}
	rv, err := returnValueOf(reply)
	if err != nil {
		return err
	}
	if rv != 0 {
		return fmt.Errorf("%w: S7CommPlus session setup was rejected by the PLC (return value %s)", ErrConnection, ShowCode(rv))
	}
	// A PLC that does not report a protection level is still usable.
	levelPayload := buildGetVarSubstreamedPayload(c.s.id, IDEffectiveProtectionLevel, c.s.fixedQualifier())
	reply, err = c.exchangeLocked(FunctionGetVarSubstreamed, levelPayload, 4, c.opts.RequestTimeout)
	if err != nil {
		return err
	}
	if level, err := DecodeProtectionLevel(reply); err == nil {
		c.protectionLevel = &level
	}
	return nil
}

// awaitReply waits for the reply to p and returns its frame version and payload:
// SystemEvents are checked and skipped, notifications queued and stale replies to
// earlier requests skipped.
func (c *Client) awaitReply(p pending, deadline time.Time) (byte, []byte, error) {
	events, stale := 0, 0
	for {
		version, message, err := c.stream.next(deadline, c.fragment)
		if err != nil {
			return 0, nil, err
		}
		if version == VersionSystemEvent {
			if err := checkSystemEvent(message); err != nil {
				return 0, nil, err
			}
			if events++; events > maxSystemEventsPerReply {
				return 0, nil, protocolError("too many SystemEvents while waiting for a reply")
			}
			continue
		}
		if len(message) >= 10 {
			switch message[0] {
			case OpcodeNotification:
				if len(c.notifications) < maxQueuedNotifications {
					c.notifications = append(c.notifications, message)
				}
				continue
			case OpcodeResponse, OpcodeResponse2:
				seq := binary.BigEndian.Uint16(message[7:])
				if d := p.sequence - seq; d != 0 && d < 0x8000 {
					if stale++; stale > maxStaleRepliesPerWait {
						return 0, nil, protocolError("too many stale replies while waiting for sequence %d", p.sequence)
					}
					continue
				}
			default:
				return 0, nil, protocolError("unexpected opcode 0x%02X while waiting for a reply", message[0])
			}
		}
		_, payload, err := c.s.checkReply(p, message)
		if err != nil {
			return 0, nil, err
		}
		return version, payload, nil
	}
}

// fragment unwraps one fragment: a V3 frame of a session without a SessionKey still
// starts with the integrity envelope, which nothing verifies.
func (c *Client) fragment(version byte, data []byte) ([]byte, error) {
	if c.s.sessionKey != nil {
		return nil, integrityError("SessionKey sessions are not supported yet")
	}
	if version == VersionV3 && len(data) > 0 {
		n := int(data[0])
		if len(data) <= 1+n {
			return nil, protocolError("truncated S7CommPlus V3 integrity envelope")
		}
		return data[1+n:], nil
	}
	return data, nil
}

// exchangeLocked sends one request and returns its reply's payload. A failure other
// than a PLC error closes the session.
func (c *Client) exchangeLocked(function uint16, payload []byte, tail int, timeout time.Duration) ([]byte, error) {
	if c.closed || c.conn == nil {
		return nil, connectionError("not connected")
	}
	p := c.s.encodeRequest(function, payload, tail)
	if err := c.conn.send(p.frame); err != nil {
		c.closeTransport()
		return nil, err
	}
	c.s.requestSent(p)
	_, reply, err := c.awaitReply(p, time.Now().Add(timeout))
	if err != nil {
		c.closeTransport()
		return nil, err
	}
	return reply, nil
}

func (c *Client) exchange(function uint16, payload []byte, tail int) ([]byte, error) {
	timeout := c.opts.RequestTimeout
	if function == FunctionExplore {
		timeout = c.opts.ExploreTimeout
	}
	return c.exchangeLocked(function, payload, tail, timeout)
}

func (c *Client) closeTransport() {
	if c.conn != nil {
		_ = c.conn.close()
		c.conn = nil
	}
	c.closed = true
}

// Close ends the session with a DeleteObject (best effort) and closes the connection.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		c.closed = true
		return nil
	}
	_ = c.conn.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_ = c.conn.send(c.s.encodeDeleteSession())
	c.closeTransport()
	return nil
}

// ProtocolVersion is the session's frame version (1, 2 or 3).
func (c *Client) ProtocolVersion() byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.version
}

// SessionID is the session id the PLC assigned.
func (c *Client) SessionID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s.id
}

// ProtectionLevel is the session's effective protection level, if the PLC reported one:
// 0 no protection, 1 full access, 2 read access, 3 HMI access, 4 no access.
func (c *Client) ProtectionLevel() (uint32, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.protectionLevel == nil {
		return 0, false
	}
	return *c.protectionLevel, true
}

// Notifications returns and forgets the notification messages received while waiting
// for replies.
func (c *Client) Notifications() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.notifications
	c.notifications = nil
	return out
}

// ReadMulti reads several addresses. A batch over the limits is split over several
// requests, sent in order. Each result holds the value or the PLC's error for the item;
// the returned error is for the requests themselves.
func (c *Client) ReadMulti(addresses []Address) ([]ItemResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fixed := c.s.fixedQualifier()
	ranges, payloads, err := planRequests(len(addresses), c.opts.Limits, c.s.requestFrameOverhead(),
		func(start, end int) []byte { return buildReadPayload(addresses[start:end], fixed) })
	if err != nil {
		return nil, err
	}
	out := make([]ItemResult, 0, len(addresses))
	for i, r := range ranges {
		reply, err := c.exchange(FunctionGetMultiVariables, payloads[i], 4)
		if err != nil {
			return nil, err
		}
		decoded, err := decodeReadReply(reply)
		if err != nil {
			c.closeTransport()
			return nil, fmt.Errorf("read reply: %w", err)
		}
		count := r[1] - r[0]
		results, err := decoded.results(count, "GetMultiVariables")
		var rv *ReturnValueError
		if errors.As(err, &rv) {
			// A request refused as a whole fails each of its items.
			results = make([]ItemResult, count)
			for j := range results {
				results[j].Err = err
			}
		} else if err != nil {
			return nil, err
		}
		out = append(out, results...)
	}
	return out, nil
}

// Read reads one address.
func (c *Client) Read(address Address) (Value, error) {
	results, err := c.ReadMulti([]Address{address})
	if err != nil {
		return Value{}, err
	}
	return results[0].Value, results[0].Err
}

// ReadDB reads size bytes at start of data block db.
func (c *Client) ReadDB(db uint16, start, size uint32) ([]byte, error) {
	v, err := c.Read(DBAddress(db, start, size))
	if err != nil {
		return nil, err
	}
	return v.Bytes(), nil
}

// ReadArea reads size bytes at start of a controller area (AreaInputs, AreaOutputs,
// AreaMarkers).
func (c *Client) ReadArea(area, start, size uint32) ([]byte, error) {
	v, err := c.Read(AreaAddress(area, start, size))
	if err != nil {
		return nil, err
	}
	return v.Bytes(), nil
}

// WriteError reports the items of a write the PLC refused, numbered from 0 in the
// order they were given, with the PLC's error code.
type WriteError struct {
	Refused map[int]uint64
}

func (e *WriteError) Error() string {
	return fmt.Sprintf("s7commplus: PLC refused %d of the written items", len(e.Refused))
}

// Is makes a WriteError match ErrPLC.
func (e *WriteError) Is(target error) bool { return target == ErrPLC }

// WriteMulti writes several items. A batch over the limits is split over several
// requests, sent in order, so it is not atomic: the PLC writes every item it does not
// refuse. Refused items are reported, after the last request, as a *WriteError.
func (c *Client) WriteMulti(items []WriteItem) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	fixed := c.s.fixedQualifier()
	ranges, payloads, err := planRequests(len(items), c.opts.Limits, c.s.requestFrameOverhead(),
		func(start, end int) []byte { return buildWritePayload(items[start:end], fixed) })
	if err != nil {
		return err
	}
	refused := map[int]uint64{}
	for i, r := range ranges {
		reply, err := c.exchange(FunctionSetMultiVariables, payloads[i], 4)
		if err != nil {
			return err
		}
		errs, err := decodeWriteReply(reply, r[1]-r[0], "SetMultiVariables")
		if err != nil {
			c.closeTransport()
			return fmt.Errorf("write reply: %w", err)
		}
		for item, code := range errs {
			refused[r[0]+item-1] = code
		}
	}
	if len(refused) > 0 {
		return &WriteError{Refused: refused}
	}
	return nil
}

// Write writes one value.
func (c *Client) Write(address Address, value Value) error {
	return singleWrite(c.WriteMulti([]WriteItem{{Address: address, Value: value}}))
}

func singleWrite(err error) error {
	var we *WriteError
	if errors.As(err, &we) {
		return &ReturnValueError{Operation: "write", Code: we.Refused[0]}
	}
	return err
}

// WriteDB writes data at start of data block db, as a BLOB.
func (c *Client) WriteDB(db uint16, start uint32, data []byte) error {
	return c.Write(DBAddress(db, start, uint32(len(data))), BlobValue(data))
}

// WriteArea writes data at start of a controller area, as a BLOB.
func (c *Client) WriteArea(area, start uint32, data []byte) error {
	return c.Write(AreaAddress(area, start, uint32(len(data))), BlobValue(data))
}

// Explore asks for an object's tree (with the given attributes; none: all) and returns
// the items of the reply's trees.
func (c *Client) Explore(object uint32, attributes []uint32) ([]Item, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reply, err := c.exchange(FunctionExplore, buildExplorePayload(object, attributes), 5)
	if err != nil {
		return nil, err
	}
	return exploreItems(reply, c.opts.ExploreHeader, c.s.sessionKey != nil)
}

// exploreItems decodes the trees of an EXPLORE reply. A controller follows the return
// value with the ExploreId (and in a SessionKey session the IntegrityId) before the
// objects; the s7commplus emulator starts the objects right away. With header nil the
// layout is detected: objects start with 0xA1.
func exploreItems(payload []byte, header *bool, integrityID bool) ([]Item, error) {
	c := newCursor(payload)
	rv, err := c.vu64()
	if err != nil {
		return nil, fmt.Errorf("EXPLORE reply: %w", err)
	}
	if rv != 0 {
		return nil, &ReturnValueError{Operation: "EXPLORE", Code: rv}
	}
	hasHeader := c.remaining() > 0 && c.data[c.offset] != ElementStartOfObject
	if header != nil {
		hasHeader = *header
	}
	if hasHeader {
		if _, err := c.u32(); err != nil {
			return nil, fmt.Errorf("EXPLORE id: %w", err)
		}
		if integrityID {
			if _, err := c.vu32(); err != nil {
				return nil, fmt.Errorf("EXPLORE IntegrityId: %w", err)
			}
		}
	}
	items, err := DecodeTrees(c.rest())
	if err != nil {
		return nil, fmt.Errorf("EXPLORE tree: %w", err)
	}
	return items, nil
}

// DataBlock is a data block of the PLC program.
type DataBlock struct {
	RelationID uint32
	Name       string
	Number     uint32
}

// ListDataBlocks lists the data blocks of the PLC program, by EXPLORE of thePLCProgram.
func (c *Client) ListDataBlocks() ([]DataBlock, error) {
	items, err := c.Explore(IDNativeThePLCProgram, []uint32{IDObjectVariableTypeName, IDBlockBlockNumber})
	if err != nil {
		return nil, err
	}
	return collectDataBlocks(items), nil
}

// collectDataBlocks takes each data-block object (class 2574) with its own name and
// number attributes: an instance data block holds nested objects with names of their
// own (lean-s7commplus collectDataBlocks).
func collectDataBlocks(items []Item) []DataBlock {
	var out []DataBlock
	depth, level := 0, -1
	var cur DataBlock
	for _, it := range items {
		switch it.Kind {
		case ItemObjectStart:
			depth++
			if level < 0 && it.ClassID == IDDBClass {
				level = depth
				cur = DataBlock{RelationID: it.RelationID}
			}
		case ItemObjectEnd:
			if depth == level {
				out = append(out, cur)
				level = -1
			}
			depth--
		case ItemAttribute:
			if depth != level || it.Value.Kind != KindScalar {
				continue
			}
			switch {
			case it.ID == IDObjectVariableTypeName && it.Value.Datatype == TypeWString:
				cur.Name = decodeName(it.Value.Raw)
			case it.ID == IDBlockBlockNumber && (it.Value.Datatype == TypeUDInt || it.Value.Datatype == TypeUInt):
				n, _ := it.Value.Uint()
				cur.Number = uint32(n)
			}
		}
	}
	return out
}

// decodeName reads a name attribute: UTF-16BE when it holds a zero byte (the emulator),
// one byte per character otherwise (an S7-1500), as s7commplus decides.
func decodeName(b []byte) string {
	for _, x := range b {
		if x == 0 {
			units := make([]uint16, len(b)/2)
			for i := range units {
				units[i] = binary.BigEndian.Uint16(b[2*i:])
			}
			return string(utf16.Decode(units))
		}
	}
	runes := make([]rune, len(b))
	for i, x := range b {
		runes[i] = rune(x)
	}
	return string(runes)
}
