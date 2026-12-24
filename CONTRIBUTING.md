# Contributing

## Checks

```console
gofmt -l .
go vet ./...
go test ./...
```

The integration tests run the client against the Python s7commplus emulator, at the
commit in `S7COMMPLUS_PIN`:

```console
python -m pip install "s7commplus @ git+https://github.com/gijzelaerr/s7commplus-python@$(cat S7COMMPLUS_PIN)"
python integration/run.py   # plain and SessionKey sessions, split replies
python integration/tls.py   # TLS sessions and password legitimation
```

`cmd/s7commplus-cli` speaks the command-line contract of s7commplus-lean's
`s7commplus-lean-cli`, so the same checks drive both.

## Vectors from the Python client

Several tests compare with what the pinned Python client builds and decodes. CI
regenerates each file and fails on a difference:

| File | Generator |
| --- | --- |
| `testdata/requests.json` | `integration/request_vectors.py` |
| `testdata/alarms.json` | `integration/alarm_vectors.py` |
| `testdata/values.json` | `integration/value_vectors.py` |
| `testdata/comments.json`, `testdata/comment_dicts/` | `integration/comment_vectors.py` |
| `devices_table.go` | `integration/devices_table.py` |

Regenerate them after bumping `S7COMMPLUS_PIN`, e.g.
`python integration/value_vectors.py > testdata/values.json`.

## Conformance corpus

`CORPUS_PIN` is the s7commplus-lean commit whose `conformance/v1` corpus the decoders
must pass, and `CORPUS_KINDS` the decoder kinds they implement:

```console
go build ./cmd/s7commplus-decode-oracle
python s7commplus-lean/integration/conformance.py check-oracle --kinds "$(cat CORPUS_KINDS)" ./s7commplus-decode-oracle
```

A scheduled workflow opens a pull request when the corpus changes. A protocol bug is
fixed by adding a corpus case in s7commplus-lean first, so that it fails here and in
every other implementation until each is fixed.

## Stress test

`integration/stress.py` puts the client behind a proxy that delays, drops, repeats and damages the replies of the
s7commplus emulator, and checks that it never hangs, crashes or returns data of the wrong size, and that it recovers
(CI runs it once a week, not on pull requests). `--session` is `plain`, `sessionkey` or `tls`:

```console
go build -race -o bin/stress ./internal/stress
python integration/stress.py --session tls -- bin/stress
```

## Releases

A release is a `vX.Y.Z` tag on `main`; the Go module proxy and pkg.go.dev pick it up.
The release workflow then publishes a GitHub release with `s7commplus-cli` binaries.
Add the user-visible changes to `CHANGELOG.md` first.

## Rules

- Commits carry the author's own name; no AI attribution.
- Decoders treat PLC data as untrusted: validate every length and never panic.
- Do not translate thomas-v2/S7CommPlusDriver (LGPL-3.0) code; constants may be used
  with a citation.
