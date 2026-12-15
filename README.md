# s7commplus-go

[![Go Reference](https://pkg.go.dev/badge/github.com/gijzelaerr/s7commplus-go.svg)](https://pkg.go.dev/github.com/gijzelaerr/s7commplus-go)
[![CI](https://github.com/gijzelaerr/s7commplus-go/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-go/actions/workflows/ci.yml)

A pure-Go client for the Siemens S7CommPlus protocol of S7-1200 and S7-1500 PLCs: plain,
SessionKey and TLS sessions, symbolic tags, subscriptions, alarms and more. No cgo, no
dependencies outside the standard library.

> [!WARNING]
> This is an unofficial implementation, tested against the
> [s7commplus](https://github.com/gijzelaerr/s7commplus-python) emulator only. Use it
> with an isolated, non-safety-critical controller.

## Install

```console
go get github.com/gijzelaerr/s7commplus-go
```

## Use

```go
client, err := s7commplus.DialHostPort(ctx, "192.168.0.1", 102, nil)
if err != nil {
	return err
}
defer client.Close()

data, err := client.ReadDB(1, 0, 4)              // bytes of DB1
speed, err := client.ReadValue("Motor.speed")    // a tag by name, as a Go value
err = client.WriteValue("Motor.setpoint", 1500.0)
```

See the [package documentation](https://pkg.go.dev/github.com/gijzelaerr/s7commplus-go)
for TLS, subscriptions, alarms and the rest, and
[`cmd/s7commplus-cli`](cmd/s7commplus-cli) for a command-line client.

## Related projects

- [s7commplus](https://github.com/gijzelaerr/s7commplus-python), the Python client this
  one follows.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean), a Lean 4 model of the
  protocol whose conformance corpus this client passes.
- Ports in [C/C++](https://github.com/gijzelaerr/s7commplus-c),
  [Rust](https://github.com/gijzelaerr/s7commplus-rust) and
  [Java](https://github.com/gijzelaerr/s7commplus-java).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the tests and the conformance checks.

## Licence

MIT. The V1 SessionKey code in `sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
