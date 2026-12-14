"""End-to-end test of the Go client against the Python s7commplus emulator.

Builds cmd/s7commplus-cli, starts integration/emulator.py, runs the CLI against it and
checks each result against the emulator's data and against the Python client, with
whole replies and with replies split into 8-byte fragments. The checks follow
lean-s7commplus integration/run.py, whose CLI has the same commands and output.

usage: run.py
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

from s7commplus import Client

ROOT = Path(__file__).resolve().parent.parent
CLI = Path(tempfile.mkdtemp()) / ("s7commplus-cli.exe" if os.name == "nt" else "s7commplus-cli")


def cli(port: int, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(CLI), "--emulator", "127.0.0.1", str(port), *args], capture_output=True, text=True, timeout=60, check=False
    )


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(f"FAIL: {message}")
    print(f"ok: {message}")


def run_checks(max_response_pdu: int | None) -> None:
    arguments = [] if max_response_pdu is None else [str(max_response_pdu)]
    print(f"emulator max_response_pdu={max_response_pdu}")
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
            written.returncode == 0 and len(wlines) == 3 and wlines[0] == "ok" and wlines[2] == "ok" and wlines[1].startswith("error "),
            f"write-multi over three requests: {written.stdout!r} {written.stderr!r}",
        )
        back = cli(port, "read", "7", "0", "4")
        expect(back.stdout.strip() == "01020304", f"read after write-multi: {back.stdout!r}")
        lids_written = cli(port, "--max-items", "1", "write-lids-multi", "0x8A0E0007:3:0:2=0a0b", "0x8A0E0001:10=00")
        lid_written = lids_written.stdout.splitlines()
        expect(
            lids_written.returncode == 0 and len(lid_written) == 2 and lid_written[0] == "ok" and lid_written[1].startswith("error "),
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
        expect(lids.returncode == 0 and lids.stdout.strip() == "0x14 aabb0203", f"read-lids DB1 [3, 0, 4]: {lids.stdout!r} {lids.stderr!r}")
        member = cli(port, "read-lids", "0x8A0E0001", "10")
        expect(member.returncode != 0 and "PLC returned" in member.stderr, f"read-lids of a member path fails: {member.stderr.strip()!r}")

        browse = cli(port, "browse")
        expect(browse.returncode == 0 and browse.stdout.split("\n")[:2] == ["1 DB1", "7 DB7"], f"browse: {browse.stdout!r} {browse.stderr!r}")
        state = cli(port, "cpu-state")
        expect(state.returncode == 0 and state.stdout.strip() == "RUN", f"cpu-state: {state.stdout!r} {state.stderr!r}")

        missing = cli(port, "read", "99", "0", "1")
        expect(missing.returncode != 0, f"read of a missing DB fails: {missing.stderr.strip()!r}")

        again = cli(port, "--max-items", "2", "read-multi", *multi_items)
        go_multi = [line.split()[0] for line in again.stdout.splitlines()]
        # Differential: the Python client sees the same data the Go client wrote.
        client = Client()
        client.connect("127.0.0.1", port=port)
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
    finally:
        if emulator.stdin is not None:
            emulator.stdin.close()
        emulator.wait(timeout=30)


def main() -> None:
    subprocess.run(["go", "build", "-o", str(CLI), "./cmd/s7commplus-cli"], cwd=ROOT, check=True)
    run_checks(None)
    run_checks(8)
    print("integration: all checks passed")


if __name__ == "__main__":
    main()
