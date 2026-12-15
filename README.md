# s7commplus-go

An unofficial pure-Go implementation (no cgo) of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), using only the standard library. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** early. It works against the Python s7commplus emulator in plain V1 sessions,
V1 SessionKey sessions (S7-1500 and S7-1200 key families, with password legitimation)
and TLS sessions (InitSSL and TLS inside COTP, certificate pinning or CA verification,
legacy and new password legitimation with the OMS exporter secret): reading and writing
data blocks and the I, Q and M areas by byte range or by LID path, multi-item reads and
writes split over several requests, symbolic tags by name (Block.Member[index], resolved
from the PLC's type information), listing the data blocks and every tag, and reading the
CPU state. Block properties work too, and SessionKey sessions renew their key every 25 minutes
(`Options.SessionKeyRenewal`), data subscriptions deliver change notifications with
credit replenishment, and alarms can be read (`ReadAlarms`) or subscribed to
(`SubscribeAlarms`, `ReceiveAlarms`), with their texts and associated values decoded as
s7commplus does. `ReadIdentification` reads the CPU's I&M records and module name,
`PLCTime` and `SetPLCTime` its clock, and `SetOperatingState` switches it between RUN and
STOP. `ReadValue` and `WriteValue` read and write tags, structs and arrays by name as Go
values (bool, int64, uint64, float32/64, string, time.Time, time.Duration, maps and slices),
with the conversions s7commplus's `values` module makes. `Reconnect` sets up a new session
with the same options and `Resubscribe` brings back the data subscriptions of the old one;
`DeviceInfo` names the CPU from its device string. `ProgramObjects` lists every block and
UDT of the program, and `ExploreXML` decompresses the XML metadata of an EXPLORE reply.
Controllers compress that XML against Siemens preset dictionaries, which this module does
not ship (the known ones come from thomas-v2/S7CommPlusDriver under the LGPL-3.0): load
them with `LoadZlibDictionaries`, for example from the `zlib_dicts` directory of the
s7commplus Python package. With them, `GetComments` resolves the comments typed in TIA Portal
onto the names the tag browse gives, as s7commplus `get_comments` does (`ParseBlockInterface`
and `CommentCollector` are the I/O-free parts). `SecuredSession`, `ServerSessionRoles`,
`SessionOMSVersion` and `SessionKeyFingerprint` report what the PLC said about the session.
With `Options.AutoReconnect`, a read that finds the connection dropped reconnects once and
runs again; writes are never replayed, and a session with subscriptions is not rebuilt
behind the caller's back.
Nothing has been run against a real controller, and the emulator does not
serve alarms: alarm decoding is checked against the Python client's on built messages. Do not connect this to production equipment: test
only against an isolated, non-safety-critical controller.

```go
client, err := s7commplus.DialHostPort(ctx, "192.168.1.10", 102, nil)
if err != nil {
	return err
}
defer client.Close()
data, err := client.ReadDB(1, 0, 4)
err = client.WriteDB(1, 0, []byte{1, 2, 3, 4})
results, err := client.ReadMulti([]s7commplus.Address{
	s7commplus.DBAddress(1, 0, 4),
	s7commplus.AreaAddress(s7commplus.AreaMarkers, 10, 2),
})
```

Over TLS, check the PLC certificate by its SHA-256 fingerprint (a self-signed PLC
certificate), against a CA (`TLSRootCAs`, which also checks the host name), or both;
a password legitimates the session in the exchange the firmware expects:

```go
client, err := s7commplus.DialHostPort(ctx, "192.168.1.10", 102, &s7commplus.Options{
	TLS:                true,
	TLSCertFingerprint: fingerprint, // 32 bytes
	Password:           password,
})
```

A PLC that asks for a V1 SessionKey session (S7-1200 and S7-1500 without TLS) gets one
automatically; `Options.Password` then runs its password legitimation.
`RenewSessionKey` renews its key on demand.

A data subscription sends every item first, then the items that changed:

```go
id, err := client.Subscribe([]s7commplus.SubscriptionItem{
	s7commplus.SubscriptionItemOf(address), // from ResolveTags or a Symbol
}, &s7commplus.SubscribeOptions{Cycle: 100 * time.Millisecond})
for {
	n, err := client.ReceiveNotification(5 * time.Second)
	if errors.Is(err, s7commplus.ErrTimeout) {
		continue // nothing changed; the session stays open
	}
	...
}
err = client.Unsubscribe(id)
```

Errors match `ErrConnection`, `ErrProtocol`, `ErrTimeout`, `ErrIntegrity`,
`ErrAuthentication`, `ErrCertificate` or `ErrPLC` with `errors.Is`. A PLC error for a request or an item
leaves the session open; any other failure closes it.

## Build and test

```console
go test ./...
go build ./cmd/s7commplus-cli ./cmd/s7commplus-decode-oracle
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus@$(cat S7COMMPLUS_PIN)"
python integration/run.py
python integration/tls.py
```

`cmd/s7commplus-cli` has the commands and the output of lean-s7commplus's
`lean-s7commplus-cli` (`read`, `write`, `browse`, `cpu-state`, `block-properties`, `read-lids`,
`type-of`, `type-info`, `symbols`, `read-tag`, `read-tags`, `read-multi`,
`write-multi`, `read-lids-multi`, `write-lids-multi` so far), and
`integration/run.py` runs the same checks as lean-s7commplus's against the Python
emulator, with whole replies, with replies split into 8-byte fragments and in SessionKey
sessions of both key families. `integration/tls.py` runs lean-s7commplus's TLS checks:
the CLI's `--pin`, `--insecure` and `--tls-ca` against the emulator with TLS, and
`--password`/`--user` against an emulator that checks each legitimation answer byte for
byte against the Python client's.
`testdata/requests.json` holds request bytes the pinned Python client builds
(`integration/request_vectors.py`); the Go builders must match them byte for byte.

## Conformance

`CORPUS_PIN` is the lean-s7commplus commit whose `conformance/v1` corpus this library
must pass, and `CORPUS_KINDS` lists the decoder kinds it implements so far. CI runs:

```console
python lean-s7commplus/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" ./s7commplus-decode-oracle
```

A scheduled workflow opens a pull request when the corpus changes. A fix for a bug
starts as a corpus case in lean-s7commplus, so it fails here, in the other ports and in
s7commplus until each is fixed.

## Licence

MIT. Code derived from Python s7commplus keeps its attribution; the V1 SessionKey
code in `sessionkey/` derives from HarpoS7 (MIT) and carries its notice
(`sessionkey/LICENSE-HarpoS7`).
