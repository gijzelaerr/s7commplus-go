"""Run the Python s7commplus emulator for the Go client.

Prints the port on the first line, then serves until stdin closes. DB1 holds the bytes
0..15, DB7 four zero bytes (as lean-s7commplus integration/emulator.py sets them up).
With MAX_RESPONSE_PDU, the emulator splits every reply after the session setup into
fragments of at most that many bytes.

usage: emulator.py [MAX_RESPONSE_PDU]
"""

import sys

from s7commplus.server import S7CommPlusServer


def main() -> None:
    arguments = sys.argv[1:]
    max_response_pdu = int(arguments[0]) if arguments else None
    server = S7CommPlusServer(max_response_pdu=max_response_pdu)
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(7, bytearray(4))
    server.start(port=0)  # the OS picks a free port
    print(server.port, flush=True)
    try:
        sys.stdin.read()
    finally:
        server.stop()


if __name__ == "__main__":
    main()
