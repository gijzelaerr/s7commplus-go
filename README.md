# s7commplus-go

An unofficial pure-Go implementation (no cgo) of the Siemens S7CommPlus protocol (S7-1200 and
S7-1500), using only the standard library. Its codecs are
checked against the [lean-s7commplus](https://github.com/gijzelaerr/lean-s7commplus)
conformance corpus, the language-neutral cases generated from the Lean model.

**Status:** early. Plain (V1, no TLS) sessions work against the Python s7commplus
emulator: reading and writing data blocks and the I, Q and M areas by byte range or by
LID path, multi-item reads and writes split over several requests, listing the data
blocks and reading the CPU state. V1 SessionKey sessions, TLS (V2/V3), password
legitimation, symbolic tags and subscriptions are not there yet, so most real S7-1200
and S7-1500 controllers cannot be reached with it today. Do not connect this to
production equipment: test only against an isolated, non-safety-critical controller.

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

Errors match `ErrConnection`, `ErrProtocol`, `ErrTimeout`, `ErrIntegrity`,
`ErrAuthentication` or `ErrPLC` with `errors.Is`. A PLC error for a request or an item
leaves the session open; any other failure closes it.

## Build and test

```console
go test ./...
go build ./cmd/s7commplus-cli ./cmd/s7commplus-decode-oracle
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus@$(cat S7COMMPLUS_PIN)"
python integration/run.py
```

`cmd/s7commplus-cli` has the commands and the output of lean-s7commplus's
`lean-s7commplus-cli` (`read`, `write`, `browse`, `cpu-state`, `read-lids`,
`read-multi`, `write-multi`, `read-lids-multi`, `write-lids-multi` so far), and
`integration/run.py` runs the same checks as lean-s7commplus's against the Python
emulator, with whole replies and with replies split into 8-byte fragments.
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
code, when added, derives from HarpoS7 (MIT) and will carry its notice.
