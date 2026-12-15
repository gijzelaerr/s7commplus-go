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

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): pure Python client, server emulator and tools.
- [lean-s7](https://github.com/gijzelaerr/lean-s7): Lean 4 implementation with machine-checked codec properties and a language-neutral conformance corpus.

**S7CommPlus (S7-1200/1500)**

- [s7commplus](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the ports below.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.

**Applications and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the tests and the conformance checks.

## Licence

MIT. The V1 SessionKey code in `sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
