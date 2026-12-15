"""Write testdata/values.json: tag values as the Python s7commplus client decodes, encodes and assembles them.

The Go tests (values_test.go) decode, encode and assemble the same cases and compare.
Regenerate with the s7commplus version CI pins:

    python integration/value_vectors.py > testdata/values.json
"""

import datetime
import json
import math
import struct
import sys
from typing import Any

from s7commplus.typeinfo import Softdatatype as S
from s7commplus.values import assemble, decode, encode, split

EPOCH = datetime.datetime(1970, 1, 1)  # noqa: DTZ001 - s7commplus DTL values are naive


def tag(value: Any) -> Any:
    """A Python value as tagged JSON."""
    if isinstance(value, bool):
        return {"bool": value}
    if isinstance(value, int):
        return {"int": str(value)}
    if isinstance(value, float):
        return {"float": struct.pack(">d", value).hex()}
    if isinstance(value, str):
        return {"str": value}
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if isinstance(value, datetime.datetime):
        return {"datetime_us": (value - EPOCH) // datetime.timedelta(microseconds=1)}
    if isinstance(value, datetime.date):
        return {"date_days": (value - EPOCH.date()).days}
    if isinstance(value, datetime.timedelta):
        return {"us": value // datetime.timedelta(microseconds=1)}
    if isinstance(value, datetime.time):
        return {"tod_us": ((value.hour * 60 + value.minute) * 60 + value.second) * 1_000_000 + value.microsecond}
    if isinstance(value, dict):
        return {"dict": {str(key): tag(item) for key, item in value.items()}}
    if isinstance(value, list):
        return {"list": [tag(item) for item in value]}
    raise TypeError(type(value))


RAWS: dict[S, list[bytes]] = {
    S.BOOL: [b"\x00", b"\x01", b"\x02", b""],
    S.BBOOL: [b"\x01"],
    S.BYTE: [b"\xff", b"\x01\x02"],
    S.WORD: [b"\x12\x34"],
    S.DWORD: [b"\xde\xad\xbe\xef"],
    S.LWORD: [b"\xff" * 8],
    S.SINT: [b"\x80", b"\x7f"],
    S.INT: [b"\xff\xfe"],
    S.DINT: [b"\x80\x00\x00\x00"],
    S.LINT: [b"\x80" + bytes(7), b"\xff" * 8],
    S.USINT: [b"\xfe"],
    S.UINT: [b"\xff\xff"],
    S.UDINT: [b"\xff\xff\xff\xff"],
    S.ULINT: [b"\xff" * 8],
    S.REAL: [struct.pack(">f", 1.1), struct.pack(">f", -math.inf), b"\x7f\xc0\x00\x00"],
    S.LREAL: [struct.pack(">d", 2.5e-300)],
    S.OB_ANY: [b"\xff\xff"],
    S.HW_IO: [b"\xff\xff"],
    S.CONN_R_ID: [b"\x00\x00\x01\x00"],
    S.DB_ANY: [b"\x00\x07"],
    S.OPC_UA_LOCALIZEDTEXTENCODINGMASK: [b"\x03"],
    S.CHAR: [b"A", b"\xe9", b"AB"],
    S.WCHAR: [b"\x00\xdf", b"\xd8\x00", b"\x00"],
    S.STRING: [b"\x0a\x03abc\x00\x00\x00\x00\x00\x00\x00", b"\x02\x03abc", b"\xff\x00", b"\x05\x02\xe9x"],
    S.WSTRING: [
        b"\x00\x04\x00\x02\x00\x47\x00\xdf\x00\x00\x00\x00",
        b"\x00\x01\x00\x02\x00a\x00b",
        b"\x00\x02\x00\x01\xdc\x00\x00\x00",
    ],
    S.DATE: [b"\x00\x00", b"\x30\x00", b"\xff\x62", b"\xff\x63"],
    S.TIME: [b"\xff\xff\xff\xff", b"\x00\x01\x00\x00"],
    S.LTIME: [struct.pack(">q", -1_234_567), struct.pack(">q", 86_400_000_000_123)],
    S.TIMEOFDAY: [struct.pack(">I", 86_399_999), struct.pack(">I", 86_400_000)],
    S.LTOD: [struct.pack(">Q", 3_600_000_000_999), struct.pack(">Q", 86_400_000_000_000)],
    S.LDT: [struct.pack(">q", 1_700_000_000_123_456_789), struct.pack(">q", -1)],
    S.DATEANDTIME: [
        bytes.fromhex("2612310859591234"),
        bytes.fromhex("9001010000000002"),
        bytes.fromhex("8912310000000002"),
        bytes.fromhex("2602300000000002"),
        bytes.fromhex("26013100000000a2"),
        bytes.fromhex("2a01010000000002"),
    ],
    S.S5TIME: [b"\x00\x00", b"\x39\x99", b"\x12\x34", b"\x00\xaa"],
    S.DTL: [b"\x00" * 12],
}

D = datetime.datetime
TD = datetime.timedelta
ENCODES: list[tuple[S, Any, int]] = [
    (S.BOOL, True, 0),
    (S.BOOL, 0, 0),
    (S.BOOL, 2, 0),
    (S.BOOL, "x", 0),
    (S.BYTE, 255, 0),
    (S.BYTE, 256, 0),
    (S.BYTE, -1, 0),
    (S.SINT, -128, 0),
    (S.SINT, 128, 0),
    (S.INT, True, 0),
    (S.INT, 1.0, 0),
    (S.LINT, -(2**63), 0),
    (S.ULINT, 2**64 - 1, 0),
    (S.ULINT, -1, 0),
    (S.LWORD, 2**63, 0),
    (S.OB_ANY, -2, 0),
    (S.DB_ANY, 65535, 0),
    (S.REAL, 1.5, 0),
    (S.REAL, 3, 0),
    (S.REAL, 1e39, 0),
    (S.REAL, math.inf, 0),
    (S.REAL, "1", 0),
    (S.LREAL, -0.0, 0),
    (S.CHAR, "é", 0),
    (S.CHAR, "€", 0),
    (S.CHAR, "ab", 0),
    (S.CHAR, 65, 0),
    (S.WCHAR, "ß", 0),
    (S.WCHAR, "😀", 0),
    (S.STRING, "abc", 10),
    (S.STRING, "", 1),
    (S.STRING, "abc", 2),
    (S.STRING, "abc", 0),
    (S.STRING, "abc", 255),
    (S.STRING, "€", 5),
    (S.STRING, 5, 5),
    (S.WSTRING, "Gaß", 4),
    (S.WSTRING, "😀", 2),
    (S.WSTRING, "😀", 1),
    (S.WSTRING, "a", 16383),
    (S.DATE, datetime.date(1990, 1, 1), 0),
    (S.DATE, datetime.date(2168, 12, 31), 0),
    (S.DATE, datetime.date(2169, 1, 1), 0),
    (S.DATE, datetime.date(1989, 12, 31), 0),
    (S.DATE, 5, 0),
    (S.TIME, TD(milliseconds=-5), 0),
    (S.TIME, TD(microseconds=5), 0),
    (S.TIME, 2**31, 0),
    (S.TIME, -(2**31), 0),
    (S.TIME, "1", 0),
    (S.LTIME, TD(days=-1, microseconds=7), 0),
    (S.LTIME, 123, 0),
    (S.S5TIME, TD(seconds=9990), 0),
    (S.S5TIME, 990, 0),
    (S.S5TIME, 1000, 0),
    (S.S5TIME, 1001, 0),
    (S.S5TIME, 99900, 0),
    (S.S5TIME, -10, 0),
    (S.TIMEOFDAY, datetime.time(23, 59, 59, 999000), 0),
    (S.TIMEOFDAY, datetime.time(1, 0, 0, 1), 0),
    (S.TIMEOFDAY, 86_400_000, 0),
    (S.TIMEOFDAY, -1, 0),
    (S.LTOD, datetime.time(1, 2, 3, 4), 0),
    (S.LTOD, 86_399_999_999_999, 0),
    (S.LDT, D(2026, 12, 14, 18, 30, 1, 123456), 0),
    (S.LDT, D(1969, 12, 31, 23, 59, 59), 0),
    (S.LDT, 5, 0),
    (S.LDT, -5, 0),
    (S.DATEANDTIME, D(2026, 12, 13, 8, 59, 59, 123000), 0),
    (S.DATEANDTIME, D(1990, 1, 1), 0),
    (S.DATEANDTIME, D(2090, 1, 1), 0),
    (S.DATEANDTIME, D(2026, 1, 1, 0, 0, 0, 1), 0),
    (S.DATEANDTIME, "x", 0),
    (S.DTL, 1, 0),
]

DTL_LEAVES = [
    ("YEAR", 2026),
    ("MONTH", 12),
    ("DAY", 14),
    ("WEEKDAY", 2),
    ("HOUR", 18),
    ("MINUTE", 5),
    ("SECOND", 6),
    ("NANOSECOND", 123456789),
]
ASSEMBLES: list[tuple[str, list[tuple[str, Any]]]] = [
    ("DB1.s", [("DB1.s.a", 1), ("DB1.s.b", True), ("DB1.s.inner.c", "x")]),
    ("DB1.arr", [("DB1.arr[2]", 20), ("DB1.arr[0]", 0), ("DB1.arr[1]", 10)]),
    ("DB1.m", [(f"DB1.m[{i},{j}]", 10 * i + j) for j in (-1, 0) for i in (1, 2, 3)]),
    ("DB1.structs", [("DB1.structs[0].x", 1), ("DB1.structs[0].y", 2), ("DB1.structs[1].x", 3), ("DB1.structs[1].y", 4)]),
    ("DB1.when", [(f"DB1.when.{name}", value) for name, value in DTL_LEAVES]),
    ("DB1.bad", [(f"DB1.bad.{name}", 0) for name, _ in DTL_LEAVES]),
    ("DB1.dtls", [(f"DB1.dtls[1].{name}", value) for name, value in DTL_LEAVES]),
]
SPLITS: list[tuple[str, Any, list[str]]] = [
    ("DB1.s", {"a": 1, "inner": {"c": "y"}}, ["DB1.s.a", "DB1.s.b", "DB1.s.inner.c"]),
    ("DB1.s", {"a": 1, "zzz": 2}, ["DB1.s.a", "DB1.s.b"]),
    ("DB1.s", [1, 2], ["DB1.s.a", "DB1.s.b"]),
    ("DB1.arr", [5, 6, 7], ["DB1.arr[0]", "DB1.arr[1]", "DB1.arr[2]"]),
    ("DB1.arr", [5, 6], ["DB1.arr[0]", "DB1.arr[1]", "DB1.arr[2]"]),
    ("DB1.arr", {1: 6}, ["DB1.arr[0]", "DB1.arr[1]", "DB1.arr[2]"]),
    ("DB1.arr", {"a": 6}, ["DB1.arr[0]", "DB1.arr[1]", "DB1.arr[2]"]),
    ("DB1.arr", 5, ["DB1.arr[0]", "DB1.arr[1]"]),
    ("DB1.m", [[11, 21, 31], [12, 22, 32]], [f"DB1.m[{i},{j}]" for j in (-1, 0) for i in (1, 2, 3)]),
    ("DB1.m", [[11, 21], [12, 22]], [f"DB1.m[{i},{j}]" for j in (-1, 0) for i in (1, 2, 3)]),
    ("DB1.m", [[11, 12], [21, 22], [31, 32]], [f"DB1.m[{i},{j}]" for j in (-1, 0) for i in (1, 2, 3)]),
    ("DB1.structs", [{"x": 1}, {"y": 4}], ["DB1.structs[0].x", "DB1.structs[0].y", "DB1.structs[1].x", "DB1.structs[1].y"]),
    ("DB1.when", D(2026, 12, 15, 1, 2, 3, 4), [f"DB1.when.{name}" for name, _ in DTL_LEAVES]),
    ("DB1.when", D(1960, 1, 1), [f"DB1.when.{name}" for name, _ in DTL_LEAVES]),
    ("DB1.s", D(2026, 1, 1), ["DB1.s.a", "DB1.s.b"]),
]


def outcome(function: Any) -> dict[str, Any]:
    try:
        return {"ok": function()}
    except TypeError:
        return {"error": "type"}
    except ValueError:
        return {"error": "value"}


def main() -> None:
    decodes = [
        {"soft": int(soft), "raw": raw.hex(), "value": tag(decode(soft, raw))} for soft, raws in RAWS.items() for raw in raws
    ]
    encodes = []
    for soft, value, length in ENCODES:
        result = outcome(lambda s=soft, v=value, n=length: encode(s, v, string_length=n).hex())
        encodes.append({"soft": int(soft), "value": tag(value), "string_length": length, **result})
    assembles = [
        {"prefix": prefix, "leaves": [[name, tag(value)] for name, value in leaves], "value": tag(assemble(prefix, leaves))}
        for prefix, leaves in ASSEMBLES
    ]
    splits = []
    for prefix, value, names in SPLITS:
        result = outcome(lambda p=prefix, v=value, n=names: {name: tag(item) for name, item in split(p, v, n).items()})
        splits.append({"prefix": prefix, "value": tag(value), "names": names, **result})
    json.dump({"decodes": decodes, "encodes": encodes, "assembles": assembles, "splits": splits}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
