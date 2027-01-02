"""End-to-end test of the Go client against the Python s7commplus emulator.

Builds cmd/s7commplus-cli, starts integration/emulator.py, runs the CLI against it and
checks each result against the emulator's data and against the Python client, with
whole replies, with replies split into 8-byte fragments, and in V1 SessionKey sessions
with split replies and a key of family 01, then of family 00. The checks follow
s7commplus-lean integration/run.py, whose CLI has the same commands and output. In the
SessionKey passes both clients get key2 instead of drawing it, so that the session key
they derive from it and the emulator's challenge is the one the emulator holds; the
emulator cannot decrypt the blob and accepts any legitimation answer, which the
known-answer tests check instead.

usage: run.py
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from s7commplus import Client

sys.path.insert(0, str(Path(__file__).resolve().parent))
from program_checks import program_checks
from sessionkey_emulator import KEY2, SESSION_KEY

ROOT = Path(__file__).resolve().parent.parent
CLI = Path(tempfile.mkdtemp()) / ("s7commplus-cli.exe" if os.name == "nt" else "s7commplus-cli")


KEYED = False
PASSWORD = "secret"


def cli(port: int, *args: str, emulator: bool = True, flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    prefix = ["--emulator", *flags] if emulator else [*flags]
    if KEYED:
        prefix += ["--test-key2", KEY2.hex(), "--password", PASSWORD]
    return subprocess.run(
        [str(CLI), *prefix, "127.0.0.1", str(port), *args], capture_output=True, text=True, timeout=60, check=False
    )


def patch_python_authenticator() -> None:
    """Give the Python client key2; it builds the blob and derives the session key."""
    from s7commplus.v1_session_key.real_plc import authenticator

    original = authenticator.RealPlcAuthenticator.__init__

    def with_key2(self: authenticator.RealPlcAuthenticator, key1: bytes | None = None, key2: bytes | None = None) -> None:
        original(self, key1, KEY2)

    authenticator.RealPlcAuthenticator.__init__ = with_key2  # type: ignore[method-assign]


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")
    print(f"ok: {message}")


def run_checks(max_response_pdu: int | None, sessionkey: bool = False) -> None:
    global KEYED
    KEYED = sessionkey
    arguments = ([] if max_response_pdu is None else [str(max_response_pdu)]) + (["--sessionkey"] if sessionkey else [])
    print(f"emulator max_response_pdu={max_response_pdu} sessionkey={sessionkey}")
    emulator = subprocess.Popen(
        [sys.executable, str(ROOT / "integration" / "emulator.py"), *arguments],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert emulator.stdout is not None
        port = int(emulator.stdout.readline())

        read = cli(port, "read", "1", "2", "4")
        expect(read.returncode == 0 and read.stdout.strip() == "02030405", f"read DB1.2..6: {read.stdout!r} {read.stderr!r}")
        whole = cli(port, "read", "1", "0", "16")
        expect(whole.stdout.strip() == bytes(range(16)).hex(), f"read DB1.0..16: {whole.stdout!r} {whole.stderr!r}")

        write = cli(port, "write", "1", "0", "aabb")
        expect(write.returncode == 0, f"write DB1.0..2: {write.stderr!r}")
        after = cli(port, "read", "1", "0", "4")
        expect(after.stdout.strip() == "aabb0203", f"read after write: {after.stdout!r}")

        # Two items per request forces three requests; the missing DB99 and the range
        # past the end of DB1 fail on their own.
        multi_items = ["1:0:4", "7:0:4", "99:0:1", "1:12:4", "1:14:4"]
        multi = cli(port, "--max-items", "2", "read-multi", *multi_items)
        lines = multi.stdout.splitlines()
        expect(
            multi.returncode == 0
            and len(lines) == 5
            and lines[:2] == ["aabb0203", "00000000"]
            and lines[3] == "0c0d0e0f"
            and lines[2].startswith("error ")
            and lines[4].startswith("error "),
            f"read-multi over three requests: {multi.stdout!r} {multi.stderr!r}",
        )
        one = cli(port, "--max-items", "0", "--max-request-bytes", "0", "read-multi", *multi_items)
        expect(one.stdout == multi.stdout, f"read-multi in one request agrees: {one.stdout!r}")
        too_large = cli(port, "--max-request-bytes", "50", "read-multi", "1:0:4")
        expect(
            too_large.returncode != 0 and "alone needs" in too_large.stderr,
            f"an item too large is refused: {too_large.stderr.strip()!r}",
        )
        written = cli(port, "--max-items", "1", "write-multi", "7:0:0102", "99:0:aa", "7:2:0304")
        wlines = written.stdout.splitlines()
        expect(
            written.returncode == 0
            and len(wlines) == 3
            and wlines[0] == "ok"
            and wlines[2] == "ok"
            and wlines[1].startswith("error "),
            f"write-multi over three requests: {written.stdout!r} {written.stderr!r}",
        )
        back = cli(port, "read", "7", "0", "4")
        expect(back.stdout.strip() == "01020304", f"read after write-multi: {back.stdout!r}")
        lids_written = cli(port, "--max-items", "1", "write-lids-multi", "0x8A0E0007:3:0:2=0a0b", "0x8A0E0001:10=00")
        lid_written = lids_written.stdout.splitlines()
        expect(
            lids_written.returncode == 0
            and len(lid_written) == 2
            and lid_written[0] == "ok"
            and lid_written[1].startswith("error "),
            f"write-lids-multi: {lids_written.stdout!r} {lids_written.stderr!r}",
        )
        lid_back = cli(port, "read", "7", "0", "4")
        expect(lid_back.stdout.strip() == "0a0b0304", f"read after write-lids-multi: {lid_back.stdout!r}")
        lids_multi = cli(port, "--max-items", "2", "read-lids-multi", "0x8A0E0001:3:0:4", "0x8A0E0001:10", "0x8A0E0007:3:0:4")
        lid_lines = lids_multi.stdout.splitlines()
        expect(
            lids_multi.returncode == 0
            and len(lid_lines) == 3
            and lid_lines[0] == "0x14 aabb0203"
            and lid_lines[1].startswith("error ")
            and lid_lines[2] == "0x14 0a0b0304",
            f"read-lids-multi: {lids_multi.stdout!r} {lids_multi.stderr!r}",
        )
        lids = cli(port, "read-lids", "0x8A0E0001", "3", "0", "4")
        expect(
            lids.returncode == 0 and lids.stdout.strip() == "0x14 aabb0203",
            f"read-lids DB1 [3, 0, 4]: {lids.stdout!r} {lids.stderr!r}",
        )
        member = cli(port, "read-lids", "0x8A0E0001", "10")
        expect(
            member.returncode != 0 and "PLC returned" in member.stderr,
            f"read-lids of a member path fails: {member.stderr.strip()!r}",
        )

        browse = cli(port, "browse")
        expect(
            browse.returncode == 0 and browse.stdout.split("\n")[:2] == ["1 DB1", "7 DB7"],
            f"browse: {browse.stdout!r} {browse.stderr!r}",
        )
        state = cli(port, "cpu-state")
        expect(state.returncode == 0 and state.stdout.strip() == "RUN", f"cpu-state: {state.stdout!r} {state.stderr!r}")
        # block-properties: DB1 with the emulator's IdentES document, DB7 with texts and without one.
        db1 = cli(port, "block-properties", "0x8A0E0001")
        expect(
            db1.returncode == 0
            and db1.stdout.splitlines()[:6]
            == ["type DB", "name DB1", "number 1", "language 5", "load-memory 4112", "work-memory 16"]
            and "type-info 0x92000001" in db1.stdout
            and "db-kind" not in db1.stdout,
            f"block-properties DB1: {db1.stdout!r} {db1.stderr!r}",
        )
        db7 = cli(port, "block-properties", "0x8A0E0007")
        lines = db7.stdout.splitlines()
        expect(
            db7.returncode == 0
            and "title 1033 Recipe data" in lines
            and "title 1031 Rezeptdaten" in lines
            and "comment 1033 Set by the HMI" in lines
            and lines[-1] == "db-kind global",
            f"block-properties DB7: {db7.stdout!r} {db7.stderr!r}",
        )
        missing = cli(port, "block-properties", "0x8A0E0009")
        expect(
            missing.returncode != 0 and "returned" in missing.stderr,
            f"block-properties of a missing DB fails: {missing.stderr.strip()!r}",
        )

        if sessionkey:
            # Without key2 the Go client derives a session key the emulator does not
            # hold, so the emulator refuses its first keyed request: the session is keyed.
            unkeyed = subprocess.run(
                [str(CLI), "--emulator", "127.0.0.1", str(port), "read", "1", "0", "4"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            expect(unkeyed.returncode != 0, f"a session key the emulator does not hold is refused: {unkeyed.stderr.strip()!r}")
            # The emulator answers the renewal's SecurityKey write with a generic error
            # frame; the client refuses it and closes, as the Lean client does.
            renewed = subprocess.run(
                [str(CLI), "--emulator", "--test-key2", KEY2.hex(), "--renew", "127.0.0.1", str(port), "read", "1", "0", "4"],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            expect(
                renewed.returncode != 0 and "did not accept the renewed SessionKey" in renewed.stderr,
                f"renewal against the emulator is refused: {renewed.stderr.strip()!r}",
            )

        missing = cli(port, "read", "99", "0", "1")
        expect(missing.returncode != 0, f"read of a missing DB fails: {missing.stderr.strip()!r}")

        again = cli(port, "--max-items", "2", "read-multi", *multi_items)
        go_multi = [line.split()[0] for line in again.stdout.splitlines()]
        # Differential: the Python client sees the same data the Go client wrote.
        client = Client()
        client.connect("127.0.0.1", port=port, password=PASSWORD if sessionkey else None)
        if sessionkey:
            expect(client._connection._session_key == SESSION_KEY, "Python client runs a SessionKey session")
        try:
            expect(client.db_read(1, 0, 4).hex() == after.stdout.strip(), "Python client agrees on DB1.0..4")
            ranges = [tuple(int(part) for part in item.split(":")) for item in multi_items]
            python_multi = [value.hex() if value else "error" for value in client.db_read_multi(ranges)]
            client.db_write(7, 0, b"\x01\x02\x03\x04")
        finally:
            client.disconnect()
        mine = cli(port, "read", "7", "0", "4")
        expect(mine.stdout.strip() == "01020304", f"Go client reads the Python client's write: {mine.stdout!r}")
        expect(python_multi == go_multi, f"Python db_read_multi agrees with read-multi: {python_multi!r}")
        subscription_checks(port, sessionkey)
        device = cli(port, "device-info")
        python_client = Client()
        python_client.connect("127.0.0.1", port=port, password=PASSWORD if sessionkey else None)
        try:
            info = python_client.device_info
        finally:
            python_client.disconnect()
        if info is None:
            expect(
                device.returncode == 1 and "no device string" in device.stderr,
                "device-info: like the Python client, no device string from this emulator",
            )
        else:
            expect(
                device.stdout.splitlines() == [info.order_number, info.firmware, info.name or "", info.family or ""],
                f"device-info agrees with the Python client: {device.stdout.splitlines()!r}",
            )
        if not sessionkey:
            api = subprocess.run(
                ["go", "test", "-count=1", "-v", "-run", "TestEmulator", "."],
                cwd=ROOT,
                env={**os.environ, "S7COMMPLUS_EMULATOR": f"127.0.0.1:{port}", "S7COMMPLUS_PYTHON": sys.executable},
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            expect(
                api.returncode == 0
                and "--- PASS: TestEmulatorReconnect" in api.stdout
                and "--- PASS: TestEmulatorAutoReconnect" in api.stdout
                and "--- PASS: TestEmulatorNotificationWait" in api.stdout
                and "--- PASS: TestEmulatorTagCatalog" in api.stdout
                and "--- PASS: TestEmulatorSlowSetup" in api.stdout,
                f"Reconnect, Resubscribe, auto-reconnect, reads during a wait, kept tag names and a slow setup against the emulator: {api.stdout[-800:]}{api.stderr[-500:]}",
            )
        device_checks(port, sessionkey)
        if not sessionkey:
            program_object_checks(port)
        program_checks(cli, expect, port, sessionkey)
        alarms = cli(port, "alarms")
        expect(alarms.returncode == 0 and alarms.stdout == "", f"alarms: the emulator has no active alarms: {alarms.stderr!r}")
        refused = cli(port, "subscribe-alarms", "1")
        expect(
            refused.returncode == 1 and "alarm subscription failed: PLC returned 0x800000000000FFF1" in refused.stderr,
            f"the emulator refuses an alarm subscription: {refused.stderr.strip()!r}",
        )
    finally:
        if emulator.stdin is not None:
            emulator.stdin.close()
        emulator.wait(timeout=30)


def program_object_checks(port: int) -> None:
    """program-objects and explore-xml, compared with the Python client."""
    import s7commplus.zlib_dicts

    client = Client()
    client.connect("127.0.0.1", port=port)
    try:
        python_objects = client.program_objects()
        python_xml = client.explore_xml(0x8A0E0001)
        python_comments = client.get_comments()
    finally:
        client.disconnect()
    objects = cli(port, "program-objects")
    expected = [f"{o.rid:08x} {o.class_id} {'-' if o.number is None else o.number} {o.name}".rstrip() for o in python_objects]
    expect(
        objects.returncode == 0 and [line.rstrip() for line in objects.stdout.splitlines()] == expected and expected,
        f"program-objects agrees with the Python client: {objects.stdout!r} {objects.stderr!r} vs {expected!r}",
    )
    dicts = str(Path(s7commplus.zlib_dicts.__file__).parent)
    xml = cli(port, "explore-xml", dicts, "0x8A0E0001")
    expect(
        python_xml is not None and xml.returncode == 0 and xml.stdout == python_xml,
        f"explore-xml of DB1 agrees with the Python client: {xml.stdout[:200]!r} {xml.stderr!r} vs {(python_xml or '')[:200]!r}",
    )
    comments = cli(port, "comments", dicts)
    expect(
        comments.returncode == 0
        and comments.stdout.splitlines() == [f"{name} {json.dumps(text)}" for name, text in python_comments.items()],
        f"comments agree with the Python client: {comments.stdout!r} {comments.stderr!r} vs {dict(python_comments)!r}",
    )
    none = cli(port, "explore-xml", str(Path(tempfile.mkdtemp())), "0x8A0E0001")
    expect(
        none.returncode == 1 and "no zlib stream" in none.stderr,
        f"explore-xml without the dictionaries finds no stream: {none.stderr.strip()!r}",
    )


def session_info_checks(port: int, sessionkey: bool) -> None:
    """secured, roles, OMS version and SessionKey fingerprint, compared with the Python client."""
    client = Client()
    client.connect("127.0.0.1", port=port, password=PASSWORD if sessionkey else None)
    try:
        oms = client.session_oms_version
        expected = [
            f"secured {'true' if client.secured_session else 'false'}",
            f"roles {'-' if client.server_session_roles is None else client.server_session_roles}",
            "oms -" if oms is None else f"oms {oms[0]} {'-' if oms[1] is None else oms[1]}",
            f"session-key {client.session_key_fingerprint or '-'}",
        ]
    finally:
        client.disconnect()
    info = cli(port, "session-info")
    got = info.stdout.splitlines()
    # The emulator sends its per-connection session id as Roles (305), so the two
    # connections differ there: compare the other lines and that both have a value.
    roles_agree = len(got) == len(expected) and (got[1] == expected[1] or (got[1] != "roles -" and expected[1] != "roles -"))
    expect(
        info.returncode == 0 and roles_agree and got[:1] + got[2:] == expected[:1] + expected[2:],
        f"session-info agrees with the Python client: {info.stdout!r} {info.stderr!r} vs {expected!r}",
    )


def device_checks(port: int, sessionkey: bool) -> None:
    """Identification, the PLC clock and RUN/STOP, compared with the Python client."""
    session_info_checks(port, sessionkey)
    ident = cli(port, "identification")
    fields = dict(line.split(" ", 1) for line in ident.stdout.splitlines())
    client = Client()
    client.connect("127.0.0.1", port=port, password=PASSWORD if sessionkey else None)
    try:
        python = client.read_identification()
        expect(
            ident.returncode == 0
            and fields["order-number"] == json.dumps(python.order_number)
            and fields["firmware"] == json.dumps(python.firmware)
            and fields["hardware-revision"] == str(python.hardware_revision)
            and fields["installation-date"] == json.dumps(python.installation_date)
            and fields["module-name"] == json.dumps(python.module_name),
            f"identification agrees with the Python client: {fields!r}",
        )
        written = cli(port, "set-plc-time", "1800000000123456789")
        expect(written.returncode == 0, f"set-plc-time: {written.stderr.strip()!r}")
        python_time = client.get_plc_time()
        expect(
            python_time.isoformat() == "2027-01-15T08:00:00.123456+00:00",
            f"the Python client reads the clock the Go client set: {python_time.isoformat()}",
        )
        read = cli(port, "plc-time")
        expect(read.stdout.split()[0] == "1800000000123456789", f"plc-time reads it back: {read.stdout.strip()!r}")
        stopped = cli(port, "operating-state", "stop")
        expect(stopped.stdout.strip() == "STOP" and client.get_cpu_state() == "STOP", "operating-state stop stops the CPU")
        started = cli(port, "operating-state", "run")
        expect(started.stdout.strip() == "RUN" and client.get_cpu_state() == "RUN", "operating-state run starts it again")
    finally:
        client.disconnect()


NOTIFICATIONS = 15


def subscription_checks(port: int, sessionkey: bool) -> None:
    """Subscribe with the Go client, change a value with the Python client, see only that item again."""
    prefix = ["--emulator"] + (["--test-key2", KEY2.hex(), "--password", PASSWORD] if sessionkey else [])
    items = ["0x8A0E0007:3:0:4", "0x8A0E0001:3:0:2", "0x8A0E0063:2"]
    process = subprocess.Popen(
        [str(CLI), *prefix, "127.0.0.1", str(port), "subscribe", str(NOTIFICATIONS), *items],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout is not None
        first = process.stdout.readline().strip()
        expect(
            re.fullmatch(r"1=01020304 2=[0-9a-f]{4} 3=error 19", first) is not None,
            f"first notification carries every item: {first!r}",
        )
        # More notifications than the initial credit limit (10): the client must grant more.
        client = Client()
        client.connect("127.0.0.1", port=port, password=PASSWORD if sessionkey else None)
        try:
            later = []
            for value in range(10, 10 + NOTIFICATIONS - 1):
                client.db_write(7, 0, bytes([value]) * 4)
                later.append(process.stdout.readline().strip())
        finally:
            client.disconnect()
        expect(
            later == [f"1={value:02x}{value:02x}{value:02x}{value:02x}" for value in range(10, 10 + NOTIFICATIONS - 1)],
            f"later notifications carry only the changed item, past the credit limit: {later[:2]!r}...",
        )
        _, stderr = process.communicate(timeout=30)
        expect(process.returncode == 0, f"subscribe unsubscribes and exits cleanly: {stderr.strip()!r}")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def run_family00_checks() -> None:
    """A SessionKey session with a key of family 00 (S7-1500), split replies.

    The emulator ends its family-00 read, write and SetVariable replies as a CPU 1512SP
    F-1 PN does, so the controller profile (no --emulator) reads and writes too; only its
    EXPLORE reply, without an ExploreId, needs --emulator.
    """
    global KEYED
    KEYED = True
    print("emulator max_response_pdu=8 sessionkey=True family=00")
    emulator = subprocess.Popen(
        [sys.executable, str(ROOT / "integration" / "emulator.py"), "8", "--sessionkey", "--family00"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert emulator.stdout is not None
        port = int(emulator.stdout.readline())
        read = cli(port, "read", "1", "2", "4")
        expect(
            read.returncode == 0 and read.stdout.strip() == "02030405",
            f"family 00: read DB1.2..6: {read.stdout!r} {read.stderr!r}",
        )
        write = cli(port, "write", "1", "0", "aabb")
        expect(write.returncode == 0, f"family 00: write DB1.0..2: {write.stderr!r}")
        after = cli(port, "read", "1", "0", "4")
        expect(after.stdout.strip() == "aabb0203", f"family 00: read after write: {after.stdout!r}")
        multi = cli(port, "--max-items", "1", "read-multi", "1:0:2", "99:0:1", "7:0:4")
        lines = multi.stdout.splitlines()
        expect(
            multi.returncode == 0
            and len(lines) == 3
            and lines[0] == "aabb"
            and lines[1].startswith("error ")
            and lines[2] == "00000000",
            f"family 00: read-multi: {multi.stdout!r} {multi.stderr!r}",
        )
        written = cli(port, "--max-items", "1", "write-multi", "7:0:0102", "7:2:0304")
        expect(
            written.returncode == 0 and written.stdout.split() == ["ok", "ok"],
            f"family 00: write-multi: {written.stdout!r} {written.stderr!r}",
        )
        browse = cli(port, "browse")
        expect(
            browse.returncode == 0 and browse.stdout.split("\n")[:2] == ["1 DB1", "7 DB7"],
            f"family 00: browse: {browse.stdout!r} {browse.stderr!r}",
        )
        state = cli(port, "cpu-state")
        expect(
            state.returncode == 0 and state.stdout.strip() == "RUN", f"family 00: cpu-state: {state.stdout!r} {state.stderr!r}"
        )

        read = cli(port, "read", "7", "0", "4", emulator=False)
        expect(
            read.returncode == 0 and read.stdout.strip() == "01020304",
            f"family 00, controller profile: read: {read.stdout!r} {read.stderr!r}",
        )
        write = cli(port, "write", "7", "0", "0a0b", emulator=False)
        expect(write.returncode == 0, f"family 00, controller profile: write: {write.stderr!r}")

        client = Client()
        client.connect("127.0.0.1", port=port, password=PASSWORD)
        try:
            expect(client._connection._session_key == SESSION_KEY, "family 00: Python client runs a SessionKey session")
            expect(client.db_read(7, 0, 4).hex() == "0a0b0304", "family 00: Python client reads the Go client's write")
            client.db_write(7, 0, b"\x05\x06")
        finally:
            client.disconnect()
        mine = cli(port, "read", "7", "0", "2")
        expect(mine.stdout.strip() == "0506", f"family 00: Go client reads the Python client's write: {mine.stdout!r}")
    finally:
        if emulator.stdin is not None:
            emulator.stdin.close()
        emulator.wait(timeout=30)


def start_emulator(*arguments: str) -> tuple[subprocess.Popen[str], int]:
    emulator = subprocess.Popen(
        [sys.executable, str(ROOT / "integration" / "emulator.py"), *arguments],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    assert emulator.stdout is not None
    return emulator, int(emulator.stdout.readline())


def stop_emulator(emulator: subprocess.Popen[str]) -> None:
    if emulator.stdin is not None:
        emulator.stdin.close()
    emulator.wait(timeout=30)


def key_probe_checks() -> None:
    """A PLC that names only its key family, or no key: the client tries the family's
    bundled keys, one session each, until the PLC accepts one, as the Python client does."""
    global KEYED
    KEYED = True
    family01 = "01:BD426B091F08731A"  # the third bundled key of family 01
    emulator, port = start_emulator("--sessionkey", "--fingerprint", family01, "--advertise", "family")
    try:
        info = cli(port, "session-info")
        expect(
            info.returncode == 0 and f"session-key {family01}" in info.stdout.splitlines(),
            f"family-only key id: the client finds the accepted key: {info.stdout!r} {info.stderr!r}",
        )
        named = cli(port, "read", "1", "2", "4", flags=("--session-key-fingerprint", family01))
        expect(
            named.returncode == 0 and named.stdout.strip() == "02030405",
            f"family-only key id: a named key connects: {named.stdout!r} {named.stderr!r}",
        )
        wrong = cli(port, "read", "1", "2", "4", flags=("--session-key-fingerprint", "01:A95850575DF7B3DE"))
        expect(
            wrong.returncode != 0 and "SessionKey setup was rejected" in wrong.stderr,
            f"family-only key id: a named key the PLC refuses fails: {wrong.stderr.strip()!r}",
        )
        other = cli(port, "read", "1", "2", "4", flags=("--session-key-fingerprint", "00:0448ACCBD5A0BFD2"))
        expect(
            other.returncode != 0 and "does not belong" in other.stderr,
            f"family-only key id: a key of another family is refused: {other.stderr.strip()!r}",
        )
        # The Python client (s7commplus-python f306889) does not probe here: its
        # CreateObject parser keeps attribute 233 only as a full key id, so it never sees
        # the family and sends no SecurityKey.
    finally:
        stop_emulator(emulator)

    family00 = "00:181B7B0847D11694"  # the key TIA Portal V21 sent a CPU 1512SP F-1 PN
    emulator, port = start_emulator("--sessionkey", "--fingerprint", family00, "--advertise", "none")
    try:
        info = cli(port, "session-info")
        expect(
            info.returncode == 0 and f"session-key {family00}" in info.stdout.splitlines(),
            f"S7-1500 FW V1.8 without a key id: the client probes family 00: {info.stdout!r} {info.stderr!r}",
        )
        info = cli(port, "info")
        lines = info.stdout.splitlines()
        expect(
            info.returncode == 0
            and lines[1:4] == ["version 1", "tls false", f"session-key {family00}"]
            and lines[-1] == "device 1;6ES7 512-1SK01-0AB0 ;V1.8",
            f"S7-1500 FW V1.8 without a key id: info: {info.stdout!r} {info.stderr!r}",
        )
        read = cli(port, "read", "1", "2", "4")
        expect(
            read.returncode == 0 and read.stdout.strip() == "02030405",
            f"S7-1500 FW V1.8 without a key id: read: {read.stdout!r} {read.stderr!r}",
        )
        named = cli(port, "session-info", flags=("--session-key-fingerprint", family00))
        expect(
            named.returncode == 0 and f"session-key {family00}" in named.stdout.splitlines(),
            f"S7-1500 FW V1.8 without a key id: a named key connects: {named.stdout!r} {named.stderr!r}",
        )
        client = Client()
        client.connect("127.0.0.1", port=port, password=PASSWORD)
        try:
            expect(
                client._connection._session_key == SESSION_KEY,
                "S7-1500 FW V1.8 without a key id: the Python client finds the key too",
            )
        finally:
            client.disconnect()
    finally:
        stop_emulator(emulator)

    # An S7-1200 on FW V4.0: no key id, and the key inside the blob signs the frames.
    emulator, port = start_emulator("--sessionkey", "--fingerprint", family01, "--advertise", "none-s71200")
    try:
        info = cli(port, "session-info")
        expect(
            info.returncode == 0 and f"session-key {family01}" in info.stdout.splitlines(),
            f"S7-1200 FW V4.0 without a key id: the client probes family 01: {info.stdout!r} {info.stderr!r}",
        )
        for flags in ((), ("--session-key-fingerprint", family01)):
            read = cli(port, "read", "1", "2", "4", flags=flags)
            expect(
                read.returncode == 0 and read.stdout.strip() == "02030405",
                f"S7-1200 FW V4.0 without a key id: read {flags}: {read.stdout!r} {read.stderr!r}",
            )
    finally:
        stop_emulator(emulator)


def plcsim_checks() -> None:
    """S7-PLCSIM's key family 03: the P-256 blob is checked byte for byte against
    s7commplus in sessionkey's tests; here the session runs against the emulator, which
    holds the session key s7commplus derives from key1 = KEY2. Its family-03 replies lead
    with the IntegrityId, as --emulator reads them; it does not lay out PLCSIM's write
    replies, so multi-request writes are left out (as in s7commplus-rust)."""
    global KEYED
    KEYED = False
    fingerprint = "03:09013727CCBFBF3C"
    key = ("--test-key2", KEY2.hex())
    for max_response_pdu in ([], ["8"]):
        label = "PLCSIM family 03" + (", 8-byte fragments" if max_response_pdu else "")
        print(f"emulator {label}")
        emulator, port = start_emulator("--sessionkey", "--fingerprint", fingerprint, *max_response_pdu)
        try:
            info = cli(port, "session-info", flags=key)
            expect(
                info.returncode == 0 and f"session-key {fingerprint}" in info.stdout.splitlines(),
                f"{label}: session-info: {info.stdout!r} {info.stderr!r}",
            )
            write = cli(port, "write", "7", "0", "0a0b0c0d", flags=key)
            read = cli(port, "read", "7", "0", "4", flags=key)
            expect(
                write.returncode == 0 and read.stdout.strip() == "0a0b0c0d",
                f"{label}: write and read back: {write.stderr!r} {read.stdout!r} {read.stderr!r}",
            )
            legitimated = cli(port, "read", "1", "2", "4", flags=key + ("--password", PASSWORD))
            expect(
                legitimated.returncode == 0 and legitimated.stdout.strip() == "02030405",
                f"{label}: read after the 284-byte legitimation: {legitimated.stdout!r} {legitimated.stderr!r}",
            )
            renewed = cli(port, "read", "1", "0", "1", flags=key + ("--renew",))
            expect(
                renewed.returncode != 0 and "does not accept a session key renewal" in renewed.stderr,
                f"{label}: no session key renewal: {renewed.stderr.strip()!r}",
            )
            wrong = cli(port, "read", "1", "0", "1", flags=("--test-key2", "00" * 24))
            expect(wrong.returncode != 0, f"{label}: another session key fails: {wrong.stderr.strip()!r}")
        finally:
            stop_emulator(emulator)


def main() -> None:
    subprocess.run(["go", "build", "-o", str(CLI), "./cmd/s7commplus-cli"], cwd=ROOT, check=True)
    run_checks(None)
    run_checks(8)
    patch_python_authenticator()
    run_checks(8, sessionkey=True)
    run_family00_checks()
    key_probe_checks()
    plcsim_checks()
    print("integration: all checks passed")


if __name__ == "__main__":
    main()
