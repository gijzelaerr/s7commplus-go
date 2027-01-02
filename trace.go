package s7commplus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/gijzelaerr/s7commplus-go/vlq"
)

// Trace jobs and block watch jobs of a PLC (experimental, as in s7commplus trace.py, which
// has the sources; only the reads of a PLC without trace jobs were tested on PLCs).
//
// A trace job records tags in the PLC when its trigger comes; TIA Portal's trace editor
// shows it. A watch job reports the values inside a block while it runs; TIA Portal's
// "Monitoring on" in the block editor uses one. What a job records, and when, is in byte
// strings of an unpublished format: the request and the trigger, and for a trace the
// interpretation, which tells how to read its samples. They are sent and returned as they
// are. Take them from a trace that TIA Portal made or from a recording of TIA Portal.

const (
	idTISJobContainer   = 7
	idMeasurements      = 116
	idTraceJobClass     = 8138
	idMeasurementClass  = 8143
	idWatchJobClass     = 2709
	idWatchRefClass     = 2712
	idWatchRefJob       = 2697
	idWatchRefAddCredit = 2711
	idNewRIDOnServer    = 211
	idReferenceMode     = 1005

	idJobEnabledConfigured = 2687
	idJobEnabled           = 2688
	idJobContinuing        = 2689
	idJobCreated           = 2690
	idJobModifying         = 2691
	idJobCredit            = 2692
	idJobRequest           = 2693
	idJobTrigger           = 2694
	idJobResult            = 2695
	idJobBufferSize        = 7647
	idJobClientData        = 7648
	idJobInterpretation    = 8140
	idJobSamples           = 8142

	idMeasurementActivated      = 8145
	idMeasurementInterpretation = 8147
	idMeasurementSamples        = 8148
	idMeasurementBufferSize     = 8149
	idMeasurementSequence       = 8150
	idMeasurementRequest        = 8151
	idMeasurementResult         = 8152
	idMeasurementSaved          = 8153
	idMeasurementTrigger        = 8154

	watchResultReference  = 9
	watchCreditReference  = 10
	watchEnabledReference = 11
)

var (
	traceAttributes = []uint32{IDObjectVariableTypeName, idJobEnabledConfigured, idJobEnabled, idJobContinuing, idJobCreated,
		idJobRequest, idJobTrigger, idJobBufferSize, idJobClientData, idJobInterpretation}
	traceResultAttributes = []uint32{idJobResult, idJobSamples}
	measurementAttributes = []uint32{IDObjectVariableTypeName, idMeasurementActivated, idMeasurementInterpretation,
		idMeasurementBufferSize, idMeasurementSequence, idMeasurementRequest, idMeasurementSaved, idMeasurementTrigger}
	measurementResultAttributes = []uint32{idMeasurementResult, idMeasurementSamples}
)

// Trace is a trace job in a PLC.
type Trace struct {
	// ObjectID is the object it is in the PLC, which SetTraceEnabled and DeleteTrace take.
	ObjectID uint32
	Name     string
	// Enabled says whether it waits for its trigger or records, Permanent whether it stays
	// when the connection that made it ends; nil when the PLC does not say.
	Enabled, Permanent *bool
	Created            *time.Time
	BufferSize         *uint64 // the bytes reserved for its samples
	Request            []byte  // what it records, as the PLC holds it
	Trigger            []byte  // when it records
	Interpretation     []byte  // how to read its samples
	ClientData         []byte  // what the program that made it stored with it
	// Result is the state of the recording and Samples what it recorded, as the PLC holds
	// them; empty unless they were read.
	Result, Samples []byte
}

// Completed reports whether the trigger came and the recording ended, by the first bytes of
// Result.
func (t Trace) Completed() bool {
	return len(t.Result) > 18 && t.Result[0] == 0x0C && t.Result[16] != 0 && t.Result[17] != 0 && t.Result[18] != 0
}

// StoredTrace is a trace measurement saved on the memory card of a PLC.
type StoredTrace struct {
	ObjectID  uint32 // the object it is in the PLC, which DeleteStoredTrace takes
	Name      string
	Activated *time.Time // when its trace job was enabled
	Saved     *time.Time
	// SequenceNumber is its number among those of the same trace.
	SequenceNumber                                    *uint64
	BufferSize                                        *uint64
	Request, Trigger, Interpretation, Result, Samples []byte // as in Trace
}

// BlockWatchResult is one report of a block watch job.
type BlockWatchResult struct {
	WatchID        uint32 // the watch that CreateBlockWatch returned
	SequenceNumber uint32
	Enabled        *bool  // whether the job is enabled; nil when the PLC did not send it
	Data           []byte // the values, at the offsets its request gave them
}

// WatchPoint reads the watch point at an offset: how often it was reached and, when
// reached is true, its result of logic operation.
func (r BlockWatchResult) WatchPoint(offset int) (executions uint32, rlo, reached bool, err error) {
	if offset < 0 || offset+4 > len(r.Data) {
		return 0, false, false, fmt.Errorf("s7commplus: no watch point at %d in %d bytes", offset, len(r.Data))
	}
	word := binary.BigEndian.Uint32(r.Data[offset:])
	return word & 0x3FFFFFFF, word>>31 != 0, word != 0, nil
}

// time is a timestamp attribute, in nanoseconds since 1970 UTC; nil without it or for a
// zero. Like s7commplus it drops the part of a microsecond.
func (o *object) time(id uint32) *time.Time {
	n := o.uint(id)
	if n == nil || *n == 0 {
		return nil
	}
	t := time.UnixMicro(int64(*n / 1000)).UTC()
	return &t
}

func parseTraces(items []Item) ([]Trace, error) {
	container, err := exploredObject(items, idTISJobContainer)
	if err != nil {
		return nil, err
	}
	var out []Trace
	for _, o := range container.walk() {
		// The class of a trace job is said to differ by firmware.
		if _, interpreted := o.attrs[idJobInterpretation]; o.classID != idTraceJobClass && !interpreted {
			continue
		}
		enabled := o.bool(idJobEnabled)
		if enabled == nil {
			enabled = o.bool(idJobEnabledConfigured)
		}
		out = append(out, Trace{
			ObjectID: o.relationID, Name: o.text(IDObjectVariableTypeName), Enabled: enabled, Permanent: o.bool(idJobContinuing),
			Created: o.time(idJobCreated), BufferSize: o.uint(idJobBufferSize), Request: o.firstBlob(idJobRequest),
			Trigger: o.firstBlob(idJobTrigger), Interpretation: o.firstBlob(idJobInterpretation), ClientData: o.firstBlob(idJobClientData),
			Result: o.firstBlob(idJobResult), Samples: o.firstBlob(idJobSamples),
		})
	}
	return out, nil
}

func parseStoredTraces(items []Item) ([]StoredTrace, error) {
	container, err := exploredObject(items, idMeasurements)
	if err != nil {
		return nil, err
	}
	var out []StoredTrace
	for _, o := range container.walk() {
		if o.classID != idMeasurementClass {
			continue
		}
		out = append(out, StoredTrace{
			ObjectID: o.relationID, Name: o.text(IDObjectVariableTypeName), Activated: o.time(idMeasurementActivated),
			Saved: o.time(idMeasurementSaved), SequenceNumber: o.uint(idMeasurementSequence), BufferSize: o.uint(idMeasurementBufferSize),
			Request: o.firstBlob(idMeasurementRequest), Trigger: o.firstBlob(idMeasurementTrigger),
			Interpretation: o.firstBlob(idMeasurementInterpretation), Result: o.firstBlob(idMeasurementResult),
			Samples: o.firstBlob(idMeasurementSamples),
		})
	}
	return out, nil
}

// withLength is a byte string behind its length.
func withLength(b []byte) []byte { return append(vlq.AppendUint32(nil, uint32(len(b))), b...) }

func appendNameAttribute(out []byte, name string) []byte {
	return appendAttribute(out, IDObjectVariableTypeName, TypeWString, withLength([]byte(name))...)
}

// appendBlobAttribute is an attribute with an untyped BLOB.
func appendBlobAttribute(out []byte, id uint32, value []byte) []byte {
	return appendAttribute(out, id, TypeBlob, append([]byte{0}, withLength(value)...)...)
}

// createObjectPayload is a CreateObject payload of one object in parent. Its IntegrityId
// tail is len-11.
func createObjectPayload(parent, relationID, classID, classFlags uint32, body []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, parent)
	out = append(out, 0, TypeUDInt, 0, 0, 0, 0, 0, ElementStartOfObject)
	out = binary.BigEndian.AppendUint32(out, relationID)
	out = append(vlq.AppendUint32(vlq.AppendUint32(out, classID), classFlags), 0)
	return append(append(out, body...), ElementTerminatingObject, 0, 0, 0, 0)
}

func checkJobBytes(names []string, blobs ...[]byte) error {
	for i, b := range blobs {
		if len(b) == 0 {
			return fmt.Errorf("s7commplus: a job needs a %s", names[i])
		}
	}
	return nil
}

// TraceJob is what CreateTrace installs.
type TraceJob struct {
	Name string
	// Request, Trigger and Interpretation say what to record, when, and how to read the
	// samples; they are those of a trace that TIA Portal made, e.g. of Traces.
	Request, Trigger, Interpretation []byte
	BufferSize                       uint32 // the bytes to reserve for the samples
	ClientData                       []byte // anything to store with the job; nil for nothing
	Temporary                        bool   // remove the job when this connection ends
	Disabled                         bool   // do not wait for the trigger until SetTraceEnabled
}

func (j TraceJob) payload() ([]byte, error) {
	if err := checkJobBytes([]string{"request", "trigger", "interpretation"}, j.Request, j.Trigger, j.Interpretation); err != nil {
		return nil, err
	}
	body := appendNameAttribute(nil, j.Name)
	body = appendBlobAttribute(body, idJobRequest, j.Request)
	body = appendBlobAttribute(body, idJobTrigger, j.Trigger)
	body = appendAttribute(body, idJobBufferSize, TypeUDInt, vlq.AppendUint32(nil, j.BufferSize)...)
	body = appendBlobAttribute(body, idJobInterpretation, j.Interpretation)
	if j.ClientData != nil {
		body = appendBlobAttribute(body, idJobClientData, j.ClientData)
	}
	if j.Temporary { // a trace job is permanent unless told otherwise
		body = appendAttribute(body, idJobContinuing, TypeBool, 0)
	}
	return createObjectPayload(idTISJobContainer, idNewRIDOnServer, idTraceJobClass, 0x20, body), nil
}

func watchPayload(session uint32, name string, request, trigger []byte) ([]byte, error) {
	if err := checkJobBytes([]string{"request", "trigger"}, request, trigger); err != nil {
		return nil, err
	}
	body := appendNameAttribute(nil, name)
	body = appendBlobAttribute(body, idJobRequest, request)
	body = appendBlobAttribute(body, idJobTrigger, trigger)
	body = appendAttribute(body, idJobModifying, TypeBool, 0)
	return createObjectPayload(session, idNewRIDOnServer, idWatchJobClass, 0, body), nil
}

// watchSubscriptionPayload is the subscription to a block watch job with its reference
// object.
func watchSubscriptionPayload(container, session, job uint32, name string) []byte {
	references := []uint32{0x80010000, 0, 3}
	for _, r := range [][2]uint32{{watchResultReference, idJobResult}, {watchCreditReference, idJobCredit}, {watchEnabledReference, idJobEnabled}} {
		references = append(references, 0x80120001, r[0], session, job, 0, r[1])
	}
	body := appendNameAttribute(nil, "Subscription_"+name)
	body = appendAttribute(body, idSubscriptionFunctionClass, TypeUSInt, 1)
	body = appendAttribute(body, idSubscriptionMissedSendings, TypeUInt, 0, 0)
	body = appendAttribute(body, idSubscriptionSubsystemError, TypeLInt, 0)
	body = appendAttribute(body, idSubscriptionRouteMode, TypeUSInt, 1)
	body = appendAttribute(body, idSubscriptionActive, TypeBool, 1)
	body = vlq.AppendUint32(append(body, ElementAttribute), idSubscriptionReferenceList)
	body = appendUDIntArray(body, 0x20, references)
	body = appendAttribute(body, idSubscriptionCycleTime, TypeUDInt, 0)
	body = appendAttribute(body, idSubscriptionDisabled, TypeUSInt, 0)
	body = appendAttribute(body, idSubscriptionCount, TypeUSInt, 0)
	body = appendAttribute(body, idSubscriptionCreditLimit, TypeInt, 0xff, 0xff)
	body = appendAttribute(body, idSubscriptionTicks, TypeUInt, 0xff, 0xff)
	body = appendAttribute(body, 1055, TypeUSInt, 0)
	body = binary.BigEndian.AppendUint32(append(body, ElementStartOfObject), idNewRIDOnServer)
	body = append(vlq.AppendUint32(body, idWatchRefClass), 0, 0)
	body = appendNameAttribute(body, "TisSubscriptionRef_"+name)
	body = appendAttribute(body, idReferenceMode, TypeUSInt, 1)
	body = appendAttribute(body, idWatchRefAddCredit, TypeUSInt, 0)
	body = binary.BigEndian.AppendUint32(vlq.AppendUint32(append(body, ElementRelation), idWatchRefJob), job)
	return createObjectPayload(container, 0x7FFFC001, idClassSubscription, 0, append(body, ElementTerminatingObject))
}

func watchResult(n Notification) BlockWatchResult {
	r := BlockWatchResult{WatchID: n.SubscriptionID, SequenceNumber: n.SequenceNumber}
	for _, item := range n.Items {
		if item.Failed() {
			continue
		}
		switch b := item.Value.Bytes(); item.Reference {
		case watchEnabledReference:
			if r.Enabled = nil; len(b) > 0 {
				enabled := b[0] != 0
				r.Enabled = &enabled
			}
		case watchResultReference:
			r.Data = b
		}
	}
	return r
}

// Traces reads the trace jobs in the PLC, those of TIA Portal too; withResults reads their
// recordings as well.
func (c *Client) Traces(withResults bool) ([]Trace, error) {
	attributes := traceAttributes
	if withResults {
		attributes = append(append([]uint32(nil), attributes...), traceResultAttributes...)
	}
	items, err := c.Explore(idTISJobContainer, attributes)
	if err != nil {
		return nil, err
	}
	return parseTraces(items)
}

// StoredTraces reads the trace measurements saved on the PLC's memory card; none on a PLC
// that saves no measurements.
func (c *Client) StoredTraces(withResults bool) ([]StoredTrace, error) {
	attributes := measurementAttributes
	if withResults {
		attributes = append(append([]uint32(nil), attributes...), measurementResultAttributes...)
	}
	items, found, err := c.exploreIfFound(idMeasurements, attributes, true)
	if err != nil || !found {
		return nil, err
	}
	return parseStoredTraces(items)
}

// CreateTrace installs a trace job in the PLC and returns its object id. It was never run on
// a PLC. It changes the PLC: the job uses its memory and cycle time until DeleteTrace. When
// the trigger came, Traces(true) has the recording; see Trace.Completed. When enabling the
// job fails, its id comes with the error, for the job is in the PLC. It is never retried.
func (c *Client) CreateTrace(job TraceJob) (uint32, error) {
	payload, err := job.payload()
	if err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ids, err := c.createJobObjects(payload, 1, "creation of the trace")
	if err != nil {
		return 0, err
	}
	if !job.Disabled {
		if err := c.setTraceEnabled(ids[0], true); err != nil {
			return ids[0], fmt.Errorf("%w (the trace job 0x%X is in the PLC, and was not enabled)", err, ids[0])
		}
	}
	return ids[0], nil
}

// SetTraceEnabled has a trace job wait for its trigger, again if it already recorded, or
// stops it. It was never run on a PLC and is never retried.
func (c *Client) SetTraceEnabled(traceID uint32, enabled bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.setTraceEnabled(traceID, enabled)
}

func (c *Client) setTraceEnabled(traceID uint32, enabled bool) error {
	return c.setVariable(traceID, idJobEnabledConfigured, []byte{0, TypeBool, byte(boolBit(enabled))}, "enabling or disabling the trace")
}

// DeleteTrace removes a trace job and its recording from the PLC. Nothing is deleted when
// the PLC has no trace with that id. It was never run on a PLC and is never retried.
func (c *Client) DeleteTrace(traceID uint32) error {
	traces, err := c.Traces(false)
	if err != nil {
		return err
	}
	for _, t := range traces {
		if t.ObjectID == traceID {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.deleteJobObject(traceID, "deletion of the trace")
		}
	}
	return fmt.Errorf("s7commplus: the PLC has no trace 0x%X", traceID)
}

// DeleteStoredTrace deletes a trace measurement from the PLC's memory card, as DeleteTrace
// does a trace job.
func (c *Client) DeleteStoredTrace(traceID uint32) error {
	traces, err := c.StoredTraces(false)
	if err != nil {
		return err
	}
	for _, t := range traces {
		if t.ObjectID == traceID {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.deleteJobObject(traceID, "deletion of the trace measurement")
		}
	}
	return fmt.Errorf("s7commplus: the PLC has no trace measurement 0x%X", traceID)
}

// blockWatch is the job and the subscription reference of a block watch.
type blockWatch struct{ job, reference uint32 }

// CreateBlockWatch has the PLC report the values inside a running block, as TIA Portal's
// block editor shows them online, and returns the id of the watch. It was never run on a
// PLC. It changes the PLC: watching takes cycle time until DeleteBlockWatch or the end of
// the connection. When the PLC refuses it, what was made before is removed again. It is
// never retried.
func (c *Client) CreateBlockWatch(name string, request, trigger []byte) (uint32, error) {
	if err := checkJobBytes([]string{"request", "trigger"}, request, trigger); err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.s.subscriptionID == 0 {
		return 0, fmt.Errorf("%w: PLC did not provide a subscription container object", ErrProtocol)
	}
	payload, err := watchPayload(c.s.id, name, request, trigger)
	if err != nil {
		return 0, err
	}
	ids, err := c.createJobObjects(payload, 1, "creation of the block watch")
	if err != nil {
		return 0, err
	}
	job := ids[0]
	created := []uint32{job}
	fail := func(err error) (uint32, error) {
		for _, id := range created {
			if !c.closed {
				_ = c.deleteJobObject(id, "removal of the block watch") // the first error is the one that matters
			}
		}
		delete(c.blockWatches, created[0])
		return 0, err
	}
	ids, err = c.createJobObjects(watchSubscriptionPayload(c.s.subscriptionID, c.s.id, job, name), 2, "subscription to the block watch")
	if err != nil {
		return fail(err)
	}
	watch := blockWatch{job, ids[1]}
	created = []uint32{ids[0], job}
	if c.blockWatches == nil {
		c.blockWatches = map[uint32]blockWatch{}
	}
	c.blockWatches[ids[0]] = watch
	if err := c.setVariable(job, idJobEnabledConfigured, []byte{0, TypeBool, 1}, "start of the block watch"); err != nil {
		return fail(err)
	}
	if err := c.addBlockWatchCredit(watch); err != nil {
		return fail(err)
	}
	return ids[0], nil
}

// ReceiveBlockWatchResult waits up to timeout (0: the request timeout) for the PLC's next
// report on a block watch, and asks it for the one after. Like ReceiveNotification, a wait
// that ends in ErrTimeout leaves the session open.
func (c *Client) ReceiveBlockWatchResult(watchID uint32, timeout time.Duration) (r BlockWatchResult, err error) {
	err = c.nextNotification(timeout, func() (bool, error) {
		watch, ok := c.blockWatches[watchID]
		if !ok {
			return false, fmt.Errorf("s7commplus: unknown block watch 0x%X", watchID)
		}
		message, ok := c.takeNotification(func(id uint32) bool { return id == watchID })
		if !ok {
			return false, nil
		}
		n, _, err := DecodeNotification(message)
		if err != nil {
			return false, fmt.Errorf("notification: %w", err)
		}
		r = watchResult(n)
		return true, c.addBlockWatchCredit(watch)
	})
	return r, err
}

// DeleteBlockWatch stops a block watch and removes it from the PLC.
func (c *Client) DeleteBlockWatch(watchID uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	watch, ok := c.blockWatches[watchID]
	if !ok {
		return fmt.Errorf("s7commplus: unknown block watch 0x%X", watchID)
	}
	delete(c.blockWatches, watchID)
	err := c.deleteJobObject(watchID, "deletion of the subscription to the block watch")
	if c.closed {
		return err
	}
	return errors.Join(err, c.deleteJobObject(watch.job, "deletion of the block watch"))
}

func (c *Client) addBlockWatchCredit(w blockWatch) error {
	return c.setVariable(w.reference, idWatchRefAddCredit, []byte{0, TypeUSInt, 1}, "request of a block watch report")
}

// createJobObjects sends a CreateObject and returns the ids of the objects, at least count.
func (c *Client) createJobObjects(payload []byte, count int, operation string) ([]uint32, error) {
	r, err := c.exchange(FunctionCreateObject, payload, len(payload)-11)
	if err != nil {
		return nil, err
	}
	rv, ids, err := objectIDsOf(r.body)
	if rv != 0 {
		return nil, &ReturnValueError{Operation: operation, Code: rv}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", operation, err)
	}
	if len(ids) < count {
		return nil, protocolError("%s: the PLC returned %d of %d object ids", operation, len(ids), count)
	}
	return ids, nil
}

func (c *Client) deleteJobObject(id uint32, operation string) error {
	r, err := c.exchange(FunctionDeleteObject, buildDeleteSubscriptionPayload(id, c.writeDeleteFixedQualifier()), 4)
	if err != nil {
		return err
	}
	return checkReturnValue(r.body, operation)
}
