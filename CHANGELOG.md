# Changelog

## Unreleased

- `Options.Timeout` now bounds each step of the session setup (connect, TLS handshake,
  each setup reply) instead of the whole setup. A CPU 1211C FW V4.7 with TLS and a
  login needs about 6 s for the whole setup, so the 5 s default timed out about half the
  time there.
- `s7commplus-cli --timeout SECONDS` sets it.

## v0.1.0 (2026-12-15)

First release.

- Sessions: plain V1, V1 SessionKey (S7-1200 and S7-1500 key families, with key
  renewal and password legitimation; a PLC that names only its key family, or none
  as an S7-1500 on FW V1.8, gets each bundled key of the family in turn, or the one
  named by `Options.SessionKeyFingerprint`) and TLS (certificate pinning or CA verification,
  legacy and new legitimation).
- Reading and writing data blocks and the I, Q and M areas, by byte range or LID path,
  with multi-item batching.
- Symbolic tags and typed values (`ReadValue`, `WriteValue`) from the PLC's type
  information.
- Data subscriptions, alarm subscriptions and active-alarm reads.
- CPU state, RUN/STOP, identification, clock, block properties, program objects,
  EXPLORE XML and TIA comments.
- `Reconnect`, `Resubscribe` and `Options.AutoReconnect` for reads.
- `s7commplus-cli`, a command-line client.
