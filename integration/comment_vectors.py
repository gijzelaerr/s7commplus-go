"""Write testdata/comments.json and testdata/comment_dicts/: TIA comments as the Python s7commplus client resolves them.

The Go tests (comments_test.go) collect and resolve the same EXPLORE replies of the program and compare
the comments, and Find and Languages for many names. The documents are compressed against small preset
dictionaries made up here (testdata/comment_dicts), registered with s7commplus for the run, so that no
LGPL-3.0 dictionary is needed. Regenerate with the s7commplus version CI pins:

    python integration/comment_vectors.py > testdata/comments.json
"""

import json
import random
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

from s7commplus import zlib_dicts
from s7commplus.blob_decompressor import compress_blob
from s7commplus.codec import encode_pvalue_blob
from s7commplus.comments import CommentCollector, Comments
from s7commplus.protocol import DataType, ElementID, Ids
from s7commplus.vlq import encode_uint32_vlq, encode_uint64_vlq

DICTS = Path(__file__).resolve().parent.parent / "testdata" / "comment_dicts"

# Made-up preset dictionaries, one per document kind GetComments reads.
DICTIONARIES = {
    "DebugInfo IntfDesc": '<BlockInterface><Part Kind="DBSource" Block=""><Payload><Root><Member ID="" Name="" RID="0x02000005" '
    'LID="" StdO="" /></Root></Payload><SubParts><Part Kind="Structure"></Part></SubParts></Part></BlockInterface>',
    "IntfDesc": '<BlockInterface><Part Kind="BlockSource" Block=""><Payload><Root><Member ID="" Name="" /></Root></Payload></Part>',
    "LineComm": '<InterfaceLineComments><Part Kind="Comments"><Comment Path=""><DictEntry Language="en-US"></DictEntry>'
    "</Comment></Part></InterfaceLineComments>",
    "IntfDescTag": '<IdentContainer><Ident Name="" LID=""><SimpleType>Bool</SimpleType></Ident></IdentContainer>',
    "TagLineComm": '<CommentDictionary><TagLineComments><Comment RefID=""><DictEntry Language="en-US"></DictEntry></Comment>'
    "</TagLineComments></CommentDictionary>",
}


def register() -> dict[str, int]:
    """Register the made-up dictionaries with s7commplus and write them out; returns each kind's Adler-32."""
    DICTS.mkdir(parents=True, exist_ok=True)
    for old in DICTS.glob("*.xml"):
        old.unlink()
    ids = {}
    for kind, text in DICTIONARIES.items():
        data = text.encode()
        adler = zlib.adler32(data)
        zlib_dicts.ZLIB_DICTIONARIES[adler] = data
        zlib_dicts.ZLIB_DICT_NAMES[adler] = kind
        zlib_dicts.ZLIB_DICT_IDENTITIES[adler] = zlib_dicts.PresetIdentity(adler, kind, 1)
        (DICTS / f"{adler:08x}_{kind.replace(' ', '_')}_00000001.xml").write_bytes(data + b"\n")
        ids[kind] = adler
    return ids


IDS: dict[str, int] = {}


def blob(kind: str, xml: str) -> bytes:
    return compress_blob(xml, zlib_dicts.ZLIB_DICT_IDENTITIES[IDS[kind]])


DB1, DB2, DB3, DB4 = 0x8A0E0001, 0x8A0E0002, 0x8A0E0003, 0x8A0E0004
PUMP, IDLE, MOTOR, STRUCT_UDT, CALC = 0x8A120001, 0x8A120002, 0x89FD0001, 0x89FD0002, 0x8A130001
I_AREA, Q_AREA = Ids.NATIVE_THE_I_AREA_RID, Ids.NATIVE_THE_Q_AREA_RID

DB1_INTERFACE = (
    '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root>'
    '<Member ID="51" Name="level" RID="0x02000005" LID="1" StdO="0" />'
    '<Member ID="52" Name="motor" RID="0x91000001" Type=\'"Motor"\' LID="2" StdO="2" />'
    '<Member ID="53" Name="limits" RID="0x02010005" Type="Array[0..2] of Int" LID="3" StdO="6" />'
    '<Member ID="54" Name="cfg" RID="0x00000000" SubPartIndex="0" LID="4" StdO="12" />'
    '</Root></Payload><SubParts><Part Kind="Structure"><Payload><Member>'
    '<Member ID="51" Name="gain" RID="0x02000008" LID="5" StdO="12" />'
    "</Member></Payload></Part></SubParts></Part></BlockInterface>"
)
DB1_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Tank level</DictEntry>'
    '<DictEntry Language="de-DE">Füllstand</DictEntry></Comment>'
    '<Comment Path="53"><DictEntry Language="en-US">Limits</DictEntry></Comment>'
    '<Comment Path="53[1]"><DictEntry Language="de-DE">Grenze 1</DictEntry></Comment>'
    '<Comment Path="54:51"><DictEntry Language="en-US">Gain</DictEntry></Comment>'
    '<Comment Path="52:51"><DictEntry Language="en-US">Plant motor speed</DictEntry></Comment>'
    '<Comment Path="99"><DictEntry Language="en-US">No such member</DictEntry></Comment>'
    '<Comment Path="53[1,2]"><DictEntry Language="en-US">Wrong dimensions</DictEntry></Comment>'
    '<Comment UId="7"><DictEntry Language="en-US">No path</DictEntry></Comment>'
    '<Comment Path="51"><DictEntry Language="fr-FR">Niveau</DictEntry><DictEntry Language="en-US"/>'
    '<DictEntry Language="it-IT"> </DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
MOTOR_SOURCE = (
    '<Part Kind="DataTypeSource" Block="Motor"><Payload><Root>'
    '<Member ID="51" Name="speed" RID="0x02000008" LID="1" StdO="0" />'
    '<Member ID="52" Name="current" RID="0x02000008" LID="2" StdO="4" />'
    "</Root></Payload></Part>"
)
MOTOR_INTERFACE = f"<BlockInterface>{MOTOR_SOURCE}</BlockInterface>"
MOTOR_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Motor speed</DictEntry>'
    '<DictEntry Language="de-DE">Drehzahl</DictEntry></Comment>'
    '<Comment Path="52"><DictEntry Language="en-US">Motor current</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
DB3_INTERFACE = f'<BlockInterface><Part Kind="Values" Block="DB3"><SubParts>{MOTOR_SOURCE}</SubParts></Part></BlockInterface>'
DB3_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="de-DE">Pumpendrehzahl</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
PUMP_SOURCE = (
    '<Part Kind="BlockSource" Block="Pump"><Payload><Root>'
    '<Member ID="5" Name="Static" SubPartIndex="0" StdO="0" />'
    '<Member ID="6" Name="Input" SubPartIndex="1" StdO="0" />'
    '</Root></Payload><SubParts><Part Kind="StaticSection"><Payload><Member>'
    '<Member ID="51" Name="running" RID="0x02000001" LID="1" StdO="0" />'
    '<Member ID="52" Name="motors" RID="0x91000001" Type=\'Array[0..1] of "Motor"\' LID="2" StdO="2" />'
    '</Member></Payload></Part><Part Kind="InputSection"><Payload><Member>'
    '<Member ID="53" Name="enable" RID="0x02000001" LID="3" StdO="0" />'
    '</Member></Payload></Part><Part Kind="OutputSection"><Payload><Member>'
    '<Member ID="54" Name="done" RID="0x02000001" LID="4" StdO="0" />'
    "</Member></Payload></Part></SubParts></Part>"
)
PUMP_INTERFACE = f"<BlockInterface>{PUMP_SOURCE}</BlockInterface>"
DB2_INTERFACE = f'<BlockInterface><Part Kind="Values" Block="DB2"><SubParts>{PUMP_SOURCE}</SubParts></Part></BlockInterface>'
PUMP_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Pump running</DictEntry></Comment>'
    '<Comment Path="52[1]:51"><DictEntry Language="en-US">Second motor speed</DictEntry></Comment>'
    '<Comment Path="53"><DictEntry Language="en-US">Enable</DictEntry></Comment>'
    '<Comment Path="54"><DictEntry Language="en-US">Done</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
STRUCT_UDT_INTERFACE = (
    '<BlockInterface><Part Kind="DataTypeSource" Block="Struct"><Payload><Root>'
    '<Member ID="51" Name="x" RID="0x02000005" LID="1" StdO="0" />'
    "</Root></Payload></Part></BlockInterface>"
)
STRUCT_UDT_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">UDT Struct x</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
# DB4: a two-dimensional array of the UDT "Struct", an array of inline Structs and an unquoted type
DB4_INTERFACE = (
    '<BlockInterface><Part Kind="DBSource" Block="DB4"><Payload><Root>'
    '<Member ID="51" Name="grid" RID="0x91000002" Type=\'Array[0..1, 0..2] of "Struct"\' LID="1" StdO="0" />'
    '<Member ID="52" Name="rows" RID="0x00000000" Type="Array[0..3] of Struct" SubPartIndex="0" LID="2" StdO="0" />'
    '<Member ID="53" Name="flags" RID="0x91000003" Type="PC_Flags" LID="3" StdO="0" />'
    '<Member ID="54" Name="timer" RID="0x91000004" Type="IEC_TIMER" SubPartIndex="1" LID="4" StdO="0" />'
    '<Member Name="noid" RID="0x02000005" LID="5" StdO="0" />'
    '<Member ID="56" Name="odd" RID="0x0300000A" LID="6" StdO="0" />'
    '</Root></Payload><SubParts><Part Kind="Structure"><Payload><Member>'
    '<Member ID="51" Name="a" RID="0x02000005" LID="7" StdO="0" />'
    '<Member ID="52" Name="b" RID="0x02000005" LID="8" StdO="0" />'
    '</Member></Payload></Part><Part Block="IEC_TIMER" /></SubParts></Part></BlockInterface>'
)
DB4_LINE_COMMENTS = (
    '<InterfaceLineComments><Part Kind="Comments">'
    '<Comment Path="51"><DictEntry Language="en-US">Grid</DictEntry></Comment>'
    '<Comment Path="51[1,2]"><DictEntry Language="en-US">Corner</DictEntry></Comment>'
    '<Comment Path="51[0,1]:51"><DictEntry Language="de-DE">Ecke x</DictEntry></Comment>'
    '<Comment Path="52:51"><DictEntry Language="en-US">Row a</DictEntry></Comment>'
    '<Comment Path="52[2]:52"><DictEntry Language="en-US">Row 2 b</DictEntry></Comment>'
    '<Comment Path="52[2]"><DictEntry Language="en-US">Row 2</DictEntry></Comment>'
    '<Comment Path="53"><DictEntry Language="en-US">Flags</DictEntry></Comment>'
    '<Comment Path="54"><DictEntry Language="en-US">Timer</DictEntry></Comment>'
    '<Comment Path="0"><DictEntry Language="en-US">Zero id</DictEntry></Comment>'
    '<Comment Path="56"><DictEntry Language="en-US">Odd type</DictEntry></Comment>'
    '<Comment Path="51:x"><DictEntry Language="en-US">Bad segment</DictEntry></Comment>'
    "</Part></InterfaceLineComments>"
)
I_AREA_TAGS = (
    '<IdentContainer><Ident Name="Start" LID="7"><SimpleType>Bool</SimpleType></Ident><Ident Name="Stop" LID="8" />'
    '<Ident Name="Drive" LID="9"><UserDataType>Motor</UserDataType></Ident><Ident Name="" LID="10" />'
    '<Ident Name="Bad" LID="x1" /><Ident Name="level" LID="11" /></IdentContainer>'
)
I_AREA_TAG_COMMENTS = (
    "<CommentDictionary><TagLineComments>"
    '<Comment RefID="7"><DictEntry Language="en-US">Start button</DictEntry></Comment>'
    '<Comment RefID="11"><DictEntry Language="en-US">Level switch</DictEntry></Comment>'
    "</TagLineComments></CommentDictionary>"
)
Q_AREA_TAGS = '<IdentContainer><Ident Name="Lamp" LID="3" /></IdentContainer>'
Q_AREA_TAG_COMMENTS = (
    '<CommentDictionary><TagLineComments><Comment RefID="3"><DictEntry Language="nl-NL">Lamp</DictEntry></Comment>'
    "</TagLineComments></CommentDictionary>"
)


def documents() -> dict[int, list[tuple[str, str]]]:
    return {
        DB1: [("DebugInfo IntfDesc", DB1_INTERFACE), ("LineComm", DB1_LINE_COMMENTS)],
        DB2: [("IntfDesc", DB2_INTERFACE)],
        DB3: [("DebugInfo IntfDesc", DB3_INTERFACE), ("LineComm", DB3_LINE_COMMENTS)],
        DB4: [("DebugInfo IntfDesc", DB4_INTERFACE), ("LineComm", DB4_LINE_COMMENTS)],
        PUMP: [("DebugInfo IntfDesc", PUMP_INTERFACE), ("LineComm", PUMP_LINE_COMMENTS)],
        MOTOR: [("DebugInfo IntfDesc", MOTOR_INTERFACE), ("LineComm", MOTOR_LINE_COMMENTS)],
        STRUCT_UDT: [("DebugInfo IntfDesc", STRUCT_UDT_INTERFACE), ("LineComm", STRUCT_UDT_LINE_COMMENTS)],
        I_AREA: [("IntfDescTag", I_AREA_TAGS), ("TagLineComm", I_AREA_TAG_COMMENTS)],
        Q_AREA: [("IntfDescTag", Q_AREA_TAGS), ("TagLineComm", Q_AREA_TAG_COMMENTS)],
    }


def objects() -> list[tuple[int, int, str]]:
    return [
        (DB1, Ids.DB_CLASS_RID, "DB1"),
        (DB2, Ids.DB_CLASS_RID, "DB2"),
        (DB3, Ids.DB_CLASS_RID, "DB3"),
        (DB4, Ids.DB_CLASS_RID, "DB4"),
        (PUMP, Ids.FB_CLASS_RID, "Pump"),
        (IDLE, Ids.FB_CLASS_RID, "Idle"),
        (MOTOR, Ids.UDT_CLASS_RID, "Motor"),
        (STRUCT_UDT, Ids.UDT_CLASS_RID, "Struct"),
        (CALC, Ids.FC_CLASS_RID, "Calc"),
    ]


def program_reply(
    objs: list[tuple[int, int, str]], payloads: dict[int, bytes], *, latin1: bool = False, explore_id: bool = False
) -> bytes:
    """An EXPLORE reply of the program: every object below PLCProgram with its name and its documents as one BLOB."""
    names = {rid: name for rid, _, name in objs}
    classes = {rid: class_id for rid, class_id, _ in objs}

    def start(rid: int, class_id: int, name: str | None) -> bytes:
        obj = bytes([ElementID.START_OF_OBJECT]) + struct.pack(">I", rid) + encode_uint32_vlq(class_id) + b"\x00\x00"
        if name is None:
            return obj
        encoded = name.encode("latin-1" if latin1 else "utf-16-be")
        return (
            obj
            + bytes([ElementID.ATTRIBUTE])
            + encode_uint32_vlq(Ids.OBJECT_VARIABLE_TYPE_NAME)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(encoded))
            + encoded
        )

    reply = encode_uint64_vlq(0)
    if explore_id:
        reply += struct.pack(">I", Ids.NATIVE_THE_PLC_PROGRAM_RID)
    reply += start(Ids.NATIVE_THE_PLC_PROGRAM_RID, Ids.PLC_PROGRAM_CLASS_RID, "PLCProgram")
    for rid in {**names, **payloads}:
        reply += start(rid, classes.get(rid, 0), names.get(rid))
        if rid in payloads:
            reply += bytes([ElementID.ATTRIBUTE]) + encode_uint32_vlq(Ids.DATA_INTERFACE_INTERFACE_DESCRIPTION)
            reply += encode_pvalue_blob(payloads[rid])
        reply += bytes([ElementID.TERMINATING_OBJECT])
    return reply + bytes([ElementID.TERMINATING_OBJECT]) + struct.pack(">I", 0)


def payloads_of(docs: dict[int, list[tuple[str, str]]]) -> dict[int, bytes]:
    return {rid: b"\x00\x01".join(blob(kind, xml) for kind, xml in d) for rid, d in docs.items()}


def queries(names: list[str], rng: random.Random) -> list[str]:
    """Each name, and variants with indexes added or changed, as browse() could name elements."""
    out = list(names)
    for name in names:
        parts = name.split(".")
        for _ in range(3):
            variant = [
                p if rng.random() < 0.5 else (p.split("[")[0] + rng.choice(["[0]", "[1]", "[2]", "[1,2]", "[0,1]"]))
                for p in parts
            ]
            out.append(".".join(variant))
    return list(dict.fromkeys(out))


def describe(comments: Comments, extra: list[str], rng: random.Random) -> dict[str, Any]:
    languages = [*comments.languages_present, "xx-XX"]
    results = []
    for name in queries([*comments, *extra], rng):
        results.append(
            {
                "name": name,
                "languages": [[lang, text] for lang, text in comments.languages(name).items()],
                "find": comments.find(name),
                "find_in": {lang: comments.find(name, lang) for lang in languages},
            }
        )
    return {
        "languages_present": list(comments.languages_present),
        "entries": [[name, [[lang, text] for lang, text in comments._entries[name].items()]] for name in comments],
        "queries": results,
    }


def case(name: str, payload: bytes, rng: random.Random, max_comments: int = 1_000_000, max_depth: int = 64) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "payload": payload.hex(), "max_comments": max_comments, "max_depth": max_depth}
    collector = CommentCollector()
    try:
        collector.add(payload)
        comments = collector.resolve(max_comments=max_comments, max_depth=max_depth)
    except ValueError as exc:
        out["error"] = str(exc)
        return out
    out.update(describe(comments, ["DB1.limits[2]", "DB4.rows[2].a", "DB4.grid[0,1].x", "IArea.Start[1]"], rng))
    return out


def nested_udts() -> tuple[list[tuple[int, int, str]], dict[int, bytes]]:
    a = '<BlockInterface><Part Kind="DataTypeSource" Block="A"><Payload><Root><Member ID="51" Name="b" RID="0x91000001" Type=\'"B"\' /></Root></Payload></Part></BlockInterface>'
    b = '<BlockInterface><Part Kind="DataTypeSource" Block="B"><Payload><Root><Member ID="51" Name="a" RID="0x91000001" Type=\'"A"\' /></Root></Payload></Part></BlockInterface>'
    db = '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root><Member ID="51" Name="x" RID="0x91000001" Type=\'"A"\' /></Root></Payload></Part></BlockInterface>'
    comment = (
        '<InterfaceLineComments><Comment Path="51"><DictEntry Language="en-US">{}</DictEntry></Comment></InterfaceLineComments>'
    )
    payloads = {
        DB1: blob("DebugInfo IntfDesc", db),
        0x89FD0001: blob("DebugInfo IntfDesc", a) + blob("LineComm", comment.format("A.b")),
        0x89FD0002: blob("DebugInfo IntfDesc", b) + blob("LineComm", comment.format("B.a")),
    }
    objs = [(DB1, Ids.DB_CLASS_RID, "DB1"), (0x89FD0001, Ids.UDT_CLASS_RID, "A"), (0x89FD0002, Ids.UDT_CLASS_RID, "B")]
    return objs, payloads


def referenced_type() -> tuple[list[tuple[int, int, str]], dict[int, bytes]]:
    db = (
        '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root>'
        '<Member ID="51" Name="t" RID="0x91000001" Type=\'"Alias"\' SubPartIndex="0" />'
        '</Root></Payload><SubParts><Part Block="Lib" /></SubParts></Part></BlockInterface>'
    )
    lib = '<BlockInterface><Part Kind="BlockSource" Block="Lib"><Payload><Root><Member ID="51" Name="x" RID="0x02000005" /></Root></Payload></Part></BlockInterface>'
    lib_comments = '<InterfaceLineComments><Comment Path="51"><DictEntry Language="en-US">From Lib</DictEntry></Comment></InterfaceLineComments>'
    payloads = {
        DB1: blob("DebugInfo IntfDesc", db),
        MOTOR: blob("DebugInfo IntfDesc", lib) + blob("LineComm", lib_comments),
    }
    return [(DB1, Ids.DB_CLASS_RID, "DB1"), (MOTOR, Ids.FB_CLASS_RID, "Lib")], payloads


def comments_find(rng: random.Random) -> list[dict[str, Any]]:
    """Comments built from entries directly, with names of many indexes, and Find on random names of the same shapes."""
    cases = []
    languages = ["en-US", "de-DE", "fr-FR"]
    indexes = ["[0]", "[1]", "[2]", "[1,2]", "[0][1]"]
    for _ in range(60):
        entries: dict[str, dict[str, str]] = {}
        # a few shapes, each with comments at several index layouts, so that the fallbacks compete
        for _ in range(rng.randint(1, 3)):
            shape = [rng.choice(["a", "b", "m", "s"]) + str(depth) for depth in range(rng.randint(1, 4))]
            for _ in range(rng.randint(1, 6)):
                name = ".".join(p + (rng.choice(indexes) if rng.random() < 0.5 else "") for p in shape)
                entries[name] = {lang: f"{lang} {len(entries)}" for lang in rng.sample(languages, rng.randint(1, 3))}
        comments = Comments(entries)
        names = list(entries)
        extra = []
        for name in names:
            shape = name.replace("[0][1]", "").replace("[1,2]", "").replace("[0]", "").replace("[1]", "").replace("[2]", "")
            for _ in range(4):
                extra.append(
                    ".".join(p + rng.choice(["", "[0]", "[1]", "[2]", "[1,2]", "[0][1]", "[3]"]) for p in shape.split("."))
                )
        cases.append(
            {
                "entries": [[name, [[lang, text] for lang, text in texts.items()]] for name, texts in entries.items()],
                **describe(comments, extra, rng),
            }
        )
    return cases


def main() -> None:
    IDS.update(register())
    rng = random.Random(7)
    docs = documents()
    payloads = payloads_of(docs)
    # an FC types no member: its corrupt document is never parsed
    payloads[CALC] = blob("LineComm", "<InterfaceLineComments>")
    objs = objects()
    cases = [case("program", program_reply(objs, payloads), rng)]
    cases.append(case("program with an ExploreId", program_reply(objs, payloads, explore_id=True), rng))
    cases.append(case("one-byte names", program_reply(objs, payloads, latin1=True), rng))
    renamed = [(DB1, Ids.DB_CLASS_RID, "IArea"), *objs[1:]]
    cases.append(case("a DB named like a process area", program_reply(renamed, payloads), rng))
    cases.append(case("too many comments", program_reply(objs, payloads), rng, max_comments=5))
    # corrupt documents: the object is skipped
    corrupt = dict(payloads)
    corrupt[DB3] = blob("DebugInfo IntfDesc", "<BlockInterface><Part") + blob("LineComm", DB3_LINE_COMMENTS)
    corrupt[DB4] = blob("LineComm", "<Comment")
    truncated = blob("DebugInfo IntfDesc", DB1_INTERFACE)
    corrupt[DB1] = truncated[: len(truncated) // 2]
    corrupt[I_AREA] = blob("IntfDescTag", "<IdentContainer>")
    cases.append(case("corrupt documents", program_reply(objs, corrupt), rng))
    # limits of one interface: members typed with a part listed many times
    many = (
        '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root>'
        + "".join(f'<Member ID="{i}" Name="m{i}" RID="0x02000005" />' for i in range(1, 30))
        + "</Root></Payload></Part></BlockInterface>"
    )
    cases.append(case("many members", program_reply(objs, {**payloads, DB1: blob("DebugInfo IntfDesc", many)}), rng))
    bad_int = '<BlockInterface><Part Kind="DBSource" Block="DB1"><Payload><Root><Member ID="x" Name="m" RID="0x02000005" /></Root></Payload></Part></BlockInterface>'
    cases.append(
        case(
            "a member id that is no number",
            program_reply(objs, {**payloads, DB1: blob("DebugInfo IntfDesc", bad_int) + blob("LineComm", DB1_LINE_COMMENTS)}),
            rng,
        )
    )
    nested = nested_udts()
    for depth in (64, 2, 1):
        cases.append(case(f"nested UDTs, max depth {depth}", program_reply(*nested), rng, max_depth=depth))
    cases.append(case("a type named by its referenced type", program_reply(*referenced_type()), rng))
    cases.append(case("cut inside an object", bytes([0x00, 0xA1, 0x8A, 0x0E]), rng))
    cases.append(case("no objects", bytes([0x00]), rng))
    json.dump({"cases": cases, "comments": comments_find(rng)}, sys.stdout, indent=1, ensure_ascii=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
