# s7commplus-go

[![Go Reference](https://pkg.go.dev/badge/github.com/gijzelaerr/s7commplus-go.svg)](https://pkg.go.dev/github.com/gijzelaerr/s7commplus-go)
[![CI](https://github.com/gijzelaerr/s7commplus-go/actions/workflows/ci.yml/badge.svg)](https://github.com/gijzelaerr/s7commplus-go/actions/workflows/ci.yml)

A pure-Go client for the Siemens S7CommPlus protocol of S7-1200 and S7-1500 PLCs: plain,
SessionKey and TLS sessions, symbolic tags, subscriptions, alarms and more. No cgo, no
dependencies outside the standard library.

> [!WARNING]
> This is an unofficial implementation, not a Siemens product, and it has been tested
> against the [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python)
> emulator only. Use it only with an isolated, non-safety-critical controller.

## Install

```console
go get github.com/gijzelaerr/s7commplus-go
```

## Quick start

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

## Documentation

- [Package documentation](https://pkg.go.dev/github.com/gijzelaerr/s7commplus-go): TLS,
  passwords, tags, subscriptions, alarms and the rest
- [Command-line client](cmd/s7commplus-cli)
- [Contributing](CONTRIBUTING.md): tests, the emulator and the conformance corpus
- [Changelog](CHANGELOG.md)

## Related projects

This project is one of a family of open-source Siemens S7 libraries and tools:

**Classic S7 (S7-300/400, and PUT/GET on S7-1200/1500)**

- [python-snap7](https://github.com/gijzelaerr/python-snap7): Python client, server emulator and tools (`pip install python-snap7`).
- [s7-lean](https://github.com/gijzelaerr/s7-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks python-snap7.

**S7CommPlus (S7-1200/1500)**

- [s7commplus-python](https://github.com/gijzelaerr/s7commplus-python): Python client and server emulator (`pip install s7commplus`); the behavioural reference for the other implementations.
- [s7commplus-lean](https://github.com/gijzelaerr/s7commplus-lean): Lean 4 implementation with machine-checked codec properties; its conformance corpus checks the other implementations.
- [s7commplus-c](https://github.com/gijzelaerr/s7commplus-c): C11 client with a header-only C++17 wrapper.
- [s7commplus-rust](https://github.com/gijzelaerr/s7commplus-rust): Rust client.
- [s7commplus-java](https://github.com/gijzelaerr/s7commplus-java): Java client.

**Applications, research and test material**

- [ha-s7](https://github.com/gijzelaerr/ha-s7): Home Assistant integration built on python-snap7 and s7commplus-python.
- [s7-ground-truth](https://github.com/gijzelaerr/s7-ground-truth): TIA Portal test project with expected values, for checking S7 client libraries against real PLCs.
- [s7commplus-research](https://github.com/gijzelaerr/s7commplus-research): Research behind the V1 SessionKey implementation of s7commplus-python.

## License

MIT; see [LICENSE](LICENSE). The V1 SessionKey code in `sessionkey/` derives from HarpoS7 (MIT) and carries its
notice.
