"""Write testdata/alarms.json: alarm requests and decoded alarms as the Python s7commplus client builds and reads them.

The Go tests (alarm_test.go) build the same requests, decode the same messages and compare.
Regenerate with the s7commplus version CI pins:

    python integration/alarm_vectors.py > testdata/alarms.json
"""

import json
import struct
import sys
from typing import Any

from s7commplus.alarm import (
    Alarm,
    build_alarm_explore_request,
    build_alarm_subscription_request,
    parse_alarm_explore_response,
    parse_alarm_notification,
)
from s7commplus.protocol import DataType, ElementID, Ids, Opcode, ProtocolVersion
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq

COMING, GOING = Ids.ALARM_DAI_COMING, Ids.ALARM_DAI_GOING


def attribute(attribute_id: int, datatype: int, value: bytes, flags: int = 0) -> bytes:
    return bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(attribute_id) + bytes([flags, datatype]) + value


def blob(root_id: int, value: bytes) -> bytes:
    metadata = bytes(8) + b"\x03" if root_id > 1 else b""
    return encode_uint32_vlq(root_id) + metadata + encode_uint32_vlq(len(value)) + value


def texts(entries: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray()
    for language_id, text_id, raw in entries:
        out += encode_uint32_vlq((language_id << 16) | text_id) + encode_uint32_vlq(0) + encode_uint32_vlq(len(raw)) + raw
    return attribute(Ids.ALARM_DAI_TEXTS, DataType.BLOB, bytes(out) + b"\x00", flags=0x40)


def alarm_object(
    *,
    alarm_id: bytes = attribute(Ids.ALARM_DAI_CPU_ALARM_ID, DataType.LWORD, struct.pack(">Q", 0x8A7E0001002A0000)),
    state: int | None = COMING,
    timestamps: tuple[int | None, int | None] = (123456789, None),
    values: list[bytes] | None = None,
    text_entries: list[tuple[int, int, bytes]] | None = None,
    name: bytes = b"Motor1",
    extra: bytes = b"",
    class_id: int = Ids.ALARM_DAI_CLASS_RID,
) -> bytes:
    out = bytearray([ElementID.START_OF_OBJECT]) + struct.pack(">I", 0x8A7E0001)
    out += encode_uint32_vlq(class_id) + encode_uint32_vlq(0) + encode_uint32_vlq(0)
    out += alarm_id
    out += attribute(Ids.ALARM_DAI_ALL_STATES_INFO, DataType.USINT, b"\x03")
    out += attribute(Ids.ALARM_DAI_DOMAIN, DataType.UINT, struct.pack(">H", 256))
    out += attribute(Ids.ALARM_DAI_MESSAGE_TYPE, DataType.DINT, b"\x7f")  # VLQ -1
    out += attribute(Ids.ALARM_DAI_SEQUENCE_COUNTER, DataType.UDINT, encode_uint32_vlq(17))
    out += attribute(Ids.OBJECT_VARIABLE_TYPE_NAME, DataType.WSTRING, encode_uint32_vlq(len(name)) + name)
    out += attribute(Ids.ALARM_DAI_HMI_INFO, DataType.BLOB, b"\x00\x03hmi")
    if state is not None:
        members = bytearray(struct.pack(">I", state))
        if timestamps[0] is not None:
            members += encode_uint32_vlq(3475) + bytes([0, DataType.TIMESTAMP]) + struct.pack(">Q", timestamps[0])
        if timestamps[1] is not None:
            members += encode_uint32_vlq(3646) + bytes([0, DataType.TIMESTAMP]) + struct.pack(">Q", timestamps[1])
        if values is not None:
            members += encode_uint32_vlq(3476) + bytes([0x10, DataType.BLOB]) + encode_uint32_vlq(len(values)) + b"".join(values)
        out += attribute(state, DataType.STRUCT, bytes(members) + b"\x00")
    if text_entries is not None:
        out += texts(text_entries)
    out += extra
    return bytes(out) + bytes([ElementID.TERMINATING_OBJECT])


VALUES = [
    blob(1, b"type-info"),
    blob(0x02000005, struct.pack(">h", -4)),
    blob(0x02000008, struct.pack(">f", 1.5)),
    blob(0x02000001, b"\x01"),
    blob(0x0200003E, struct.pack(">HH", 8, 3) + "Gaß".encode("utf-16-be")),
    blob(0x020A00FE, b"\xfe\x09=F6+S2-G1"),
    blob(0x02000036, struct.pack(">I", 3000000000)),
    blob(0x02000030, struct.pack(">d", 1e20)),
    blob(0x02000003, b"Z"),
    blob(0x02000034, b"\x41"),
    blob(0x02000030, struct.pack(">d", 0.0001234)),
]
TEXTS = [
    (1031, 1, b"Info"),
    (1031, 2, b"Alarm @1%d@ @5%s@"),
    (1033, 2, b"Alert @2%5.2f@|@2%s@|@3%s@|@3%d@|@4%s@|@1%x@|@6%X@|@7%s@|@7%g@|@10%r@|@10%s@"),
    (1033, 3, b"@8%c@ @9%c@ @9%04d@ @2%e@ @1%+d@ @0%s@ @99%d@ @4%d@ @6%#o@ @2%-6.1f@!"),
    (1033, 4, b"@3%x@ @2%i@ @5%.3s@ @1%u@ @2%G@ @6%,d@ @5%10s@ @1%%@"),
    (1036, 1, b"caf\xc3\xa9 \xff"),
]

OBJECTS = {
    "full": alarm_object(values=VALUES, text_entries=TEXTS),
    "going with acknowledgement": alarm_object(state=GOING, timestamps=(5, 6), values=VALUES[:2], text_entries=TEXTS[:2]),
    "no state": alarm_object(state=None, text_entries=[]),
    "no texts": alarm_object(),
    "bad name": alarm_object(name=b"M\xffx"),
    "duplicate": alarm_object(extra=attribute(Ids.ALARM_DAI_SEQUENCE_COUNTER, DataType.UDINT, encode_uint32_vlq(99))),
    "ulint id": alarm_object(alarm_id=attribute(Ids.ALARM_DAI_CPU_ALARM_ID, DataType.ULINT, encode_uint64_vlq(2**63 + 5))),
    "absent id": alarm_object(alarm_id=b""),
}


def alarm_json(alarm: Alarm) -> dict[str, Any]:
    return {
        "cpu_alarm_id": alarm.cpu_alarm_id,
        "all_states_info": alarm.all_states_info,
        "domain": alarm.domain,
        "message_type": alarm.message_type,
        "sequence_counter": alarm.sequence_counter,
        "name": alarm.name,
        "state": alarm.state,
        "timestamp": alarm.timestamp,
        "acknowledge_timestamp": alarm.acknowledge_timestamp,
        "hmi_info": alarm.hmi_info.hex(),
        "associated_values": [value.hex() for value in alarm.associated_values],
        "texts": {
            str(language): {"info": t.info_text, "alarm": t.alarm_text, "additional": list(t.additional_texts)}
            for language, t in alarm.texts.items()
        },
    }


def notification_body(objects: list[bytes], timestamp: int | None = None) -> bytes:
    body = bytearray([Opcode.NOTIFICATION]) + struct.pack(">IHHH", 0x11223344, 0, 0, 0)
    body += b"\x05" + encode_uint32_vlq(12)
    body += (struct.pack(">Q", timestamp) + b"\x07") if timestamp is not None else b"\x01"
    body += b"\x00" + struct.pack(">IH", 0x11223344, 0) + b"\x81" + b"".join(objects)
    return bytes(body)


def main() -> None:
    requests = []
    for name, languages, domains, credit, full in (
        ("defaults", None, None, 10, True),
        ("filters", [1031, 1033], [1, 256], -1, True),
        ("S7-1200", None, None, 255, False),
    ):
        payload = build_alarm_subscription_request(0x70000123, languages, domains, credit, texts_and_domain_filter=full)
        requests.append(
            {"name": name, "hex": payload.hex(), "languages": languages, "domains": domains, "credit_limit": credit, "full": full}
        )
    requests.append({"name": "explore", "hex": build_alarm_explore_request().hex()})

    decodes = []
    for name, obj in OBJECTS.items():
        for languages in (None, [1033]):
            explore = encode_uint64_vlq(0) + struct.pack(">I", Ids.NATIVE_THE_ALARM_SUBSYSTEM_RID) + encode_uint32_vlq(4) + obj
            alarms = parse_alarm_explore_response(explore, languages)
            decodes.append(
                {
                    "name": f"explore {name} {languages}",
                    "kind": "explore",
                    "hex": explore.hex(),
                    "languages": languages,
                    "alarms": [alarm_json(a) for a in alarms],
                }
            )
    other_class = alarm_object(class_id=1234)
    for name, body in (
        ("notification", notification_body([OBJECTS["full"], other_class, OBJECTS["no texts"]])),
        ("notification with timestamp", notification_body([OBJECTS["going with acknowledgement"]], timestamp=0x102)),
    ):
        frame = struct.pack(">BBH", 0x72, ProtocolVersion.V2, len(body)) + body + struct.pack(">BBH", 0x72, ProtocolVersion.V2, 0)
        n = parse_alarm_notification(frame)
        decodes.append(
            {
                "name": name,
                "kind": "notification",
                "hex": body.hex(),
                "languages": None,
                "subscription_id": n.subscription_id,
                "credit_tick": n.credit_tick,
                "sequence_number": n.sequence_number,
                "change_counter": n.subscription_change_counter,
                "timestamp": n.timestamp,
                "alarms": [alarm_json(a) for a in n.alarms],
            }
        )
    json.dump({"requests": requests, "decodes": decodes}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
