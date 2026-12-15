"""Run the Python s7commplus emulator for the Go client.

Prints the port on the first line, then serves until stdin closes. DB1 holds the bytes
0..15, DB7 four zero bytes (as lean-s7commplus integration/emulator.py sets them up).
With MAX_RESPONSE_PDU, the emulator splits every reply after the session setup into
fragments of at most that many bytes. With `--sessionkey`, it runs in V1 SessionKey mode
(integration/sessionkey_emulator.py) with a key of family 01, or of family 00 with
`--family00` as well.

usage: emulator.py [--sessionkey [--family00]] [MAX_RESPONSE_PDU]
"""

import sys

from s7commplus.server import S7CommPlusServer
from sessionkey_emulator import FAMILY_00_FINGERPRINT, FINGERPRINT, make_server


def main() -> None:
    arguments = sys.argv[1:]
    sessionkey = "--sessionkey" in arguments
    fingerprint = FAMILY_00_FINGERPRINT if "--family00" in arguments else FINGERPRINT
    numbers = [argument for argument in arguments if argument not in ("--sessionkey", "--family00")]
    max_response_pdu = int(numbers[0]) if numbers else None
    server = make_server(max_response_pdu, fingerprint) if sessionkey else S7CommPlusServer(max_response_pdu=max_response_pdu)
    server.register_raw_db(1, bytearray(range(16)))
    db7 = server.register_raw_db(7, bytearray(4))
    db7.titles = {1033: "Recipe data", 1031: "Rezeptdaten"}
    db7.comments = {1033: "Set by the HMI"}
    db7.ident_es = None
    server.start(port=0)  # the OS picks a free port
    print(server.port, flush=True)
    try:
        sys.stdin.read()
    finally:
        server.stop()


if __name__ == "__main__":
    main()
