"""Write testdata/requests.json: request bytes as the Python s7commplus client builds them.

The Go tests (request_test.go) build the same requests and compare them byte for byte.
Regenerate with the s7commplus version CI pins:

    python integration/request_vectors.py > testdata/requests.json
"""

import datetime
import json
import sys

from s7commplus import client as c
from s7commplus._handshake import (
    _build_get_var_substreamed_payload,
    _build_session_activate_payload,
    _build_session_setup_frame,
    _build_v1_get_var_substreamed_payload,
    _build_v1_legitimation_payload,
    _encode_security_key_struct,
)
from s7commplus.connection import S7CommPlusConnection, _build_subscription_credit_frame
from s7commplus.identification import clock_read_payload, clock_write_payload, identification_reads
from s7commplus.legitimation import build_legacy_response, build_new_response
from s7commplus.protocol import DataType, ProtocolVersion
from s7commplus.subscription import SubscriptionItem, build_delete_subscription_request, build_subscription_request
from s7commplus.v1_session_key.keys import KeyFamily, get_public_key

V1, V2 = ProtocolVersion.V1, ProtocolVersion.V2

# A ServerSessionVersion struct with a PAOM device string (element 319) to strip.
SSV = bytes.fromhex("00170000013a823b000484824100823c00048140823d00048480c040823e000484820401823f00150a3120303030302d3030")
SSV += bytes.fromhex("00")


def cases() -> list[dict[str, object]]:
    out: list[dict[str, object]] = []

    def add(name: str, data: bytes, **inputs: object) -> None:
        out.append({"name": name, "hex": data.hex(), **inputs})

    for version, fixed in ((V1, True), (V2, False)):
        reads = [(1, 0, 4), (7, 2, 300), (65535, 4294967295, 1)]
        add(f"read fixed={fixed}", c._build_read_payload(reads, version), fixed=fixed, reads=reads)
        writes = [(1, 0, b"\xaa\xbb"), (300, 70000, bytes(range(200)))]
        add(
            f"write fixed={fixed}",
            c._build_write_payload([(db, start, data, DataType.BLOB) for db, start, data in writes], version),
            fixed=fixed,
            writes=[[db, start, data.hex()] for db, start, data in writes],
        )
        add(f"area read fixed={fixed}", c._build_area_read_payload(82, 10, 2, version), fixed=fixed, area=[82, 10, 2])
        symbolic = [(0x8A0E0001, [3, 0, 4], 0), (82, [1, 7, 300], 0x12345678)]
        add(
            f"symbolic read fixed={fixed}",
            c._build_multi_symbolic_read_payload(symbolic, version),
            fixed=fixed,
            symbolic=[[area, lids, crc] for area, lids, crc in symbolic],
        )
        add(
            f"get var substreamed fixed={fixed}",
            _build_get_var_substreamed_payload(0x12345, 1842, protocol_version=version),
            fixed=fixed,
            object=0x12345,
            address=1842,
        )
    add("explore", c._build_explore_request(3, [233, 2521]), object=3, attributes=[233, 2521])
    add("explore no attributes", c._build_explore_request(52, []), object=52, attributes=[])

    conn = S7CommPlusConnection("127.0.0.1")
    add("create object", conn._encode_create_object().frame, role=0)
    conn._sequence_number, conn._requested_session_role = 0, 1
    add("create object role 1", conn._encode_create_object().frame, role=1)
    conn._requested_session_role = None
    add("session setup", _build_session_setup_frame(0x70000123, 1, SSV, V1), session=0x70000123, sequence=1, ssv=SSV.hex())
    conn._session_id = 0x70000123
    conn._protocol_version = V1
    conn._sequence_number = 9
    add("delete session", conn._encode_delete_session(), session=0x70000123, sequence=9)
    blob = bytes(range(180))
    session_key = bytes(range(50, 74))
    for family, fingerprint in ((KeyFamily.S7_1500, "00:0448ACCBD5A0BFD2"), (KeyFamily.S7_1200, "01:BD426B091F08731A")):
        security_key = _encode_security_key_struct(get_public_key(fingerprint), family, blob, session_key)
        add(f"security key {fingerprint}", security_key, fingerprint=fingerprint, blob=blob.hex(), session_key=session_key.hex())
        add(
            f"keyed session setup {fingerprint}",
            _build_session_setup_frame(0x70000123, 1, SSV, V1, security_key),
            session=0x70000123,
            sequence=1,
            ssv=SSV.hex(),
            fingerprint=fingerprint,
            blob=blob.hex(),
            session_key=session_key.hex(),
        )
        add(
            f"challenge read {fingerprint}",
            _build_v1_get_var_substreamed_payload(family, 0x70000123, 303, 4),
            session=0x70000123,
            sequence=4,
            fingerprint=fingerprint,
        )
    add("activation", _build_session_activate_payload(0x70000123, 3), session=0x70000123, sequence=3)
    conn._sequence_number = 0
    add("init ssl", conn._encode_init_ssl().frame)
    conn._session_id = 0x70000123
    add("tls challenge read", conn._legitimation_challenge_payload(), session=0x70000123)
    challenge = bytes(range(100, 120))
    oms = bytes(range(32))
    legacy = build_legacy_response("sécret", challenge)
    add(
        "legacy legitimation",
        conn._legacy_legitimation_payload(legacy),
        session=0x70000123,
        password="sécret",
        challenge=challenge.hex(),
    )
    for user in ("", "admin"):
        answer = build_new_response("sécret", challenge, oms, user)
        add(
            f"new legitimation user={user}",
            conn._new_legitimation_payload(answer),
            session=0x70000123,
            password="sécret",
            username=user,
            challenge=challenge.hex(),
            oms=oms.hex(),
        )
    add(
        "legitimation",
        _build_v1_legitimation_payload(0x70000123, 5, bytes(range(248)), KeyFamily.S7_1500),
        session=0x70000123,
        blob=bytes(range(248)).hex(),
    )
    subscription_items = [
        SubscriptionItem(0x8A0E0001, (3, 0, 4)),
        SubscriptionItem(82, (1, 7), symbol_crc=0x12345678, reference_id=9),
        SubscriptionItem(0x8A0E0002, (5,), access_sub_area=0x99),
    ]
    payload, tail = build_subscription_request(0x70000123, subscription_items, cycle_ms=250, credit_limit=-1, change_counter=3)
    add(
        "subscription create",
        payload,
        tail=tail,
        container=0x70000123,
        cycle_ms=250,
        credit_limit=-1,
        change_counter=3,
        items=[[i.access_area, list(i.lids), i.access_sub_area or 0, i.symbol_crc, i.reference_id] for i in subscription_items],
    )
    for version, fixed in ((V1, True), (V2, False)):
        add(
            f"subscription delete fixed={fixed}",
            build_delete_subscription_request(0x70000456, version),
            fixed=fixed,
            object=0x70000456,
        )
    add(
        "subscription credit",
        _build_subscription_credit_frame(0x70000456, 15, 9, 0x70000123, None, V1, None),
        object=0x70000456,
        session=0x70000123,
        sequence=9,
    )
    for address, payload in identification_reads():
        add(f"identification read {address}", payload, address=address)
    add("clock read", clock_read_payload())
    moment = datetime.datetime(2027, 1, 15, 8, 0, 0, 123456, tzinfo=datetime.UTC)
    add("clock write", clock_write_payload(moment), unix_ns=1800000000123456000)
    for state in (1, 3):
        add(f"operating state {state}", c._build_set_operating_state_payload(52, state), state=state)
    return out


if __name__ == "__main__":
    lines = [json.dumps(case) for case in cases()]
    sys.stdout.write("[\n" + ",\n".join(lines) + "\n]\n")
