# Changelog

## v0.4.0 (2027-01-02)

- The client asks the PLC for no ServerSession.Role. It asked for role 1, which TIA Portal uses, and
  an S7-1200 was reported to refuse one of the two while the other is connected
  (gijzelaerr/s7commplus-python#11). `Options.SessionRole` asks for a role; 1 is the old behaviour.
- `ReadIdentification` works on a CPU with no project loaded. Such a CPU answers the I&M1 to I&M3 reads with empty
  records, which was an error; their fields are now nil (gijzelaerr/s7commplus-python#352).
- New, as in s7commplus-python (gijzelaerr/s7commplus-python#357 to #365):
  - `Symbol.Declared` says whether a tag is retentive and what an HMI may do with it, `ProgramObject` and
    `BlockProperties` have `BlockType` (with SFB and SFC) and `IsFailsafe`, and `FindBlock` finds a block by type and
    name or number.
  - `CycleTime`, `MemoryUsage` and `CommunicationLimits`.
  - `TakeSnapshot` reads every value of a data block at once; `LoadSnapshot` and `ResetToStartValues` write a snapshot
    or the start values back. They need `Options.SessionRole` 1, and no S7-1200 is known to accept them.
  - `TextLists`, `Languages`, `AlarmTexts` and `AlarmClasses` read the texts the PLC holds, `Alarm.HMI` the class and
    priority of an alarm. `ReadAlarmsWith` and `ReceiveAlarmsWith` fill in the texts of text lists.
  - `ProgramStructure` reads the folders the blocks are in.
  - `Traces`, `StoredTraces`, `CreateTrace`, `SetTraceEnabled`, `DeleteTrace` and `DeleteStoredTrace`, and
    `CreateBlockWatch`, `ReceiveBlockWatchResult` and `DeleteBlockWatch`.
    Installing these jobs, and loading a snapshot with this library, has run on the emulator only, never on a PLC.
  - `s7commplus-cli` has commands for all of them, and `--session-role`.
- Alarm texts of system diagnostics alarms, such as `@3W%d@`, are filled in, and `%x` shows a negative integer as the
  unsigned number of its bytes.
- An array with the flags 0x20 is read, as an S7-1500 sends its project languages.

## v0.3.0 (2026-12-25)

- `ReceiveNotification` and `ReceiveAlarms` no longer block the client's other methods while they
  wait, and `Close` ends them with `ErrConnection`.
- Errors wrap their cause: `errors.Is(err, context.Canceled)`, `errors.Is(err, io.EOF)` and
  `errors.As` with `*net.OpError` or the `crypto/x509` errors now work.
- Reads and writes by name keep the data-block list and the type information instead of reading
  all of it again on every call, which took seconds on a real PLC. The client compares the named
  blocks with the PLC program before every write, before a read when the last comparison is older
  than `Options.TagCheckInterval` (10 seconds by default), and after a reconnect.
  `RefreshTagCatalog` reads everything again.
- A built test program of 4 MB is no longer part of the module.
- A read of many items or tags sends up to 8 of the requests it is split into at once instead of
  waiting for each reply. A script that sent the same requests to lab PLCs over a VPN read 800
  tags 5 to 7 times as fast from two S7-1500s and 2.6 times from an S7-1200. `Options.MaxParallel`
  changes the number; 1 is the old behaviour. Writes still go one at a time.
- A reply in several fragments whose later fragments each carry only an HMAC of their own is
  accepted from an S7-1200 only. S7-1500 controllers and S7-PLCSIM chain the HMACs of a reply, so
  theirs must.
- A read of a byte range whose answer is not the size that was asked for fails with `ErrProtocol`
  instead of returning the bytes.

## v0.2.0 (2026-12-23)

- An S7-1200 that names no public key, as a CPU 1215C on FW V4.0 (6ES7 215-1HG40-0XB0) does, now
  connects: the client tries the bundled S7-1200 keys and signs with the key inside the SecurityKey
  blob, as s7commplus does (gijzelaerr/s7commplus-python#335). Checked on
  that CPU, read-only: the tag list and 20 tag values equal those of the Python client.
- V1 SessionKey sessions with S7-PLCSIM Advanced (key family 03), as s7commplus has them:
  the 216-byte P-256 blob, the echoed ServerSessionVersion with the S7-1500's elements
  315-318, no address-323 activation, every reply's IntegrityId after the body, the
  284-byte legitimation answer, and no key renewal (`RenewSessionKey` refuses).
  `sessionkey.Authenticate` and `SolveLegitimation` take `FamilyPlcsim`. Checked against
  the s7commplus emulator; not yet run against PLCSIM itself.
- A failed automatic SessionKey renewal now closes the session, as `RenewalError` documents;
  a failed challenge read left it open with no renewal scheduled (#21).
- `Close` keeps its one-second budget for the DeleteObject and the COTP disconnect request
  (or the transport timeout, if shorter), also over TLS; each write reset it to the full
  transport timeout (#22).
- Password legitimation picks the new exchange for every S7-1200 G2, not only the order numbers
  ending in `50-0XB0`: the CPU 1216C/1217C G2 (`51-0XB0`) and every SIPLUS G2 got none at V4.2,
  so no password was sent. SIPLUS RAIL (`6AG2 ...`) order numbers are read too, and a
  SINUMERIK ONE (`6FC5 5xx`, `6FC5 317`) counts as an S7-1500, as s7commplus does
  (gijzelaerr/s7commplus-python#327).
- The device table holds every CPU of TIA Portal V21.1's catalog (348 entries, was 76).
- The conformance oracle and CI now check all 44 decoder kinds of the s7commplus-lean
  corpus (was 12). Bugs this found and fixed, each now as strict as s7commplus-lean:
  - Block and object names are read UTF-8 first, then UTF-16BE (with a zero byte) or
    Latin-1 (gijzelaerr/s7commplus-python#325); program objects took UTF-16BE only.
  - EXPLORE replies with bytes after the objects are refused.
  - A read reply with a non-zero return value and no error list is refused.
  - A preset-dictionary stream that is cut short is refused instead of read in part, and
    streams are inflated by a zlib-compatible decoder (compress/flate called some streams
    zlib reads "corrupt").
  - The XML reader (TIA comments, interfaces, block properties) follows the subset
    s7commplus-lean accepts instead of `encoding/xml`, which took malformed markup such as
    `<!)--` as a directive.
  - Program objects decide know-how protection by the attribute's value, and struct
    members no longer leak into their parent's attributes.
  - Device strings are trimmed like Python's `str.strip` (0x1c to 0x1f too).
- `sessionkey.PlcsimBlob`, `sessionkey.PlcsimLegitimation` and `sessionkey.Gcm24Encrypt`:
  the S7-PLCSIM (key family 03) SessionKey blob and legitimation answer, checked byte for
  byte against s7commplus.
- `Options.Timeout` now bounds each step of the session setup (connect, TLS handshake,
  each setup reply) instead of the whole setup. A CPU 1211C FW V4.7 with TLS and a
  login needs about 6 s for the whole setup, so the 5 s default timed out about half the
  time there.
- `s7commplus-cli --timeout SECONDS` sets it.
- `Symbols`, `ListDataBlocks` and `ProgramObjects`' `IsDataBlock` include technology-object
  data blocks (ClassId 4600), such as a SpeedAxis (#26). New: `IDTechnologyObjectClass`, and
  the block kind `technology_object`.
- `Symbols` also lists the process areas (inputs, outputs, markers, timers and counters), and
  `ReadTag`, `ReadTags` and `WriteTags` accept their names (#27). It lists only the tag types
  s7commplus `browse()` lists. New: `ProcessArea`, `ProcessAreas`, `IsBrowsedType`.
- `s7commplus-cli subscribe` asks for a 100 ms cycle; real CPUs refused its 20 ms.
- The conformance corpus is that of s7commplus-lean v0.3.0.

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
