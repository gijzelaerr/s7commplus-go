"""Run the Python s7commplus emulator for the Go client.

Prints the port on the first line, then serves until stdin closes. DB1 holds the bytes
0..15, DB7 four zero bytes (as s7commplus-lean integration/emulator.py sets them up).
With MAX_RESPONSE_PDU, the emulator splits every reply after the session setup into
fragments of at most that many bytes. With `--sessionkey`, it runs in V1 SessionKey mode
(integration/sessionkey_emulator.py) with a key of family 01, or of family 00 with
`--family00` as well, or with the key `--fingerprint FP`. `--advertise family` names
only the key family in the CreateObject reply, `--advertise none` no key at all, as an
S7-1500 on FW V1.8 (CPU 1512SP F-1 PN) does, `--advertise none-s71200` as an S7-1200 on
FW V4.0 (CPU 1215C) does.

With `--tags`, DB6 has named variables. A line on stdin is a change of the program while serving, as a
download makes; each is answered with "ok":

    move-tags       lay DB6 out again: other addresses for the same names
    add-db N SIZE   add a data block

With `--type-times` as well the emulator answers an EXPLORE of a single type object, as a PLC does;
s7commplus's own answers that there is no such object.

usage: emulator.py [--tags [--type-times]] [--sessionkey [--family00 | --fingerprint FP] [--advertise family|none|none-s71200]] [MAX_RESPONSE_PDU]
"""

import sys

from s7commplus.protocol import FunctionCode
from s7commplus.server import S7CommPlusServer
from sessionkey_emulator import FAMILY_00_FINGERPRINT, FINGERPRINT, make_server


class TypeTimesServer(S7CommPlusServer):
    def _handle_explore(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        rid = int.from_bytes(request_data[:4], "big")
        for db in self._data_blocks.values():
            if rid and db.generated_type_info_rid == rid:
                header = self._build_response_header(FunctionCode.EXPLORE, seq_num)
                return bytes(header) + b"\x00" + (db.type_info_object() or b"") + bytes(4)
        return super()._handle_explore(seq_num, session_id, request_data)


def register_tags(server: S7CommPlusServer, moved: bool) -> None:
    """DB6 with an Int count and an Int limit; moved, a new member comes first."""
    members = ["added", "count", "limit"] if moved else ["count", "limit"]
    db = server.register_db(6, {name: ("Int", 2 * index) for index, name in enumerate(members)}, size=16)
    if moved:
        db.interface_modified_ns += 1  # as a download changes it
    for index, name in enumerate(members):
        db.write(2 * index, {"added": 99, "count": 7, "limit": 100}[name].to_bytes(2, "big"))


def change_program(server: S7CommPlusServer, words: list[str]) -> None:
    if words == ["move-tags"]:
        register_tags(server, moved=True)
    elif len(words) == 3 and words[0] == "add-db":
        server.register_raw_db(int(words[1]), bytearray(int(words[2])))
    else:
        raise SystemExit(f"unknown command {words!r}")


def main() -> None:
    arguments = sys.argv[1:]

    def option(name: str, default: str) -> str:
        if name not in arguments:
            return default
        index = arguments.index(name)
        value = arguments[index + 1]
        del arguments[index : index + 2]
        return value

    fingerprint = option("--fingerprint", FAMILY_00_FINGERPRINT if "--family00" in arguments else FINGERPRINT)
    advertise = option("--advertise", "full")
    sessionkey = "--sessionkey" in arguments
    numbers = [argument for argument in arguments if argument not in ("--sessionkey", "--family00", "--tags", "--type-times")]
    max_response_pdu = int(numbers[0]) if numbers else None
    server = (
        make_server(max_response_pdu, fingerprint, advertise)
        if sessionkey
        else (TypeTimesServer if "--type-times" in arguments else S7CommPlusServer)(max_response_pdu=max_response_pdu)
    )
    server.register_raw_db(1, bytearray(range(16)))
    db7 = server.register_raw_db(7, bytearray(4))
    db7.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
    db7.comments = {1033: "Set by the HMI"}
    db7.ident_es = None
    if "--tags" in arguments:
        register_tags(server, moved=False)
    server.start(port=0)  # the OS picks a free port
    print(server.port, flush=True)
    try:
        for line in sys.stdin:
            change_program(server, line.split())
            print("ok", flush=True)
    finally:
        server.stop()


if __name__ == "__main__":
    main()
