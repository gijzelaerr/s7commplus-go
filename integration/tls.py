"""The Go CLI over TLS against the Python s7commplus emulator with TLS.

Follows lean-s7commplus tls/integration.py, whose TLS CLI has the same options and
messages: makes a self-signed ECDSA P-256 certificate, starts the emulator with TLS
(records in COTP data units after InitSSL, as on a real S7-1500) and protocol V2, and
runs cmd/s7commplus-cli against it with the right pin, with --insecure and with the
certificate as --tls-ca: the handshake, then CreateObject, SetupSession and the
protection-level read inside TLS, a browse, reads and writes the emulator must apply.
A wrong pin must fail before the session opens.

The emulator cannot legitimate over TLS: its ServerSessionVersion carries no device
string and it accepts any SetVariable. `LegitimatingServer` (from lean-s7commplus) adds
a device string and a protection level and checks each legitimation write against
s7commplus's own `build_legacy_response` and `build_new_response`, the latter with the
OMS secret from the emulator's side of the TLS session (its key log and the RFC 8446
exporter). So a byte-exact response also confirms the client's exporter.

usage: tls.py
"""

import datetime
import hashlib
import hmac
import ipaddress
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from s7commplus.legitimation import build_legacy_response, build_new_response
from s7commplus.protocol import DataType, FunctionCode, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.vlq import decode_uint32_vlq, encode_uint32_vlq, encode_uint64_vlq

ROOT = Path(__file__).resolve().parent.parent
CLI = Path(tempfile.mkdtemp()) / ("s7commplus-cli.exe" if os.name == "nt" else "s7commplus-cli")

SET_VARIABLE = 0x04F2
SERVER_SESSION_VERSION = 306
EFFECTIVE_PROTECTION_LEVEL = 1842
SERVER_SESSION_REQUEST = 303
SERVER_SESSION_RESPONSE = 304
LEGITIMATE = 1846
# How a CPU 1211C FW V4.7 refuses a wrong access-level password (s7commplus _handshake.py).
ACCESS_DENIED = 0x80008318FFFFFF9C


def self_signed(directory: Path) -> tuple[Path, Path, bytes]:
    """A P-256 key and certificate as PEM files, and the certificate's DER."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "s7commplus-go test PLC")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        # --tls-ca checks the host name, as s7commplus does with tls_ca.
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path, cert_path = directory / "key.pem", directory / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return key_path, cert_path, certificate.public_bytes(serialization.Encoding.DER)


def cli(check: list[str], port: int, *args: str, options: tuple[str, ...] = ()) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(CLI), *check, *options, "127.0.0.1", str(port), *args],
        encoding="utf-8",
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def expect(condition: bool, message: str, result: subprocess.CompletedProcess[str] | None = None) -> None:
    if not condition:
        detail = f"\nstdout: {result.stdout}\nstderr: {result.stderr}" if result is not None else ""
        raise SystemExit(f"FAIL: {message}{detail}")
    print(f"ok: {message}")


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int, hashmod: Any) -> bytes:
    """RFC 8446 section 7.1 HKDF-Expand-Label."""
    full_label = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full_label)]) + full_label + bytes([len(context)]) + context
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(secret, block + info + bytes([counter]), hashmod).digest()
        output += block
        counter += 1
    return output[:length]


def oms_secret(exporter_master_secret: bytes) -> bytes:
    """RFC 8446 section 7.5 exporter for EXPERIMENTAL_OMS, 32 bytes, no context. The
    suite's hash is the one as long as the exporter master secret: crypto/tls cannot
    restrict the TLS 1.3 suites, so TLS_AES_256_GCM_SHA384 (SHA-384) can be negotiated."""
    hashmod = hashlib.sha384 if len(exporter_master_secret) == 48 else hashlib.sha256
    empty = hashmod(b"").digest()
    derived = hkdf_expand_label(exporter_master_secret, b"EXPERIMENTAL_OMS", empty, hashmod().digest_size, hashmod)
    return hkdf_expand_label(derived, b"exporter", empty, 32, hashmod)


class LegitimatingServer(S7CommPlusServer):  # type: ignore[misc]
    """The emulator with a device string, a protection level and a legitimation check."""

    def __init__(self, device: str, password: str, user: str = "", level: int = 3) -> None:
        super().__init__(protocol_version=ProtocolVersion.V2)
        self.device = device
        self.password = password
        self.user = user
        self.level = level
        self.keylog: Optional[Path] = None
        self.challenge: Optional[bytes] = None
        self.responses: list[tuple[int, bool]] = []

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        response = super()._handle_create_object(seq_num, request_data)
        # Its last ServerSessionVersion is a bare UDInt; a real PLC sends a struct with
        # the device string (element 319).
        udint = encode_uint32_vlq(SERVER_SESSION_VERSION) + bytes([0x00, DataType.UDINT])
        udint += encode_uint32_vlq(self._protocol_version)
        at = response.rfind(udint)
        if at < 0:
            raise SystemExit("FAIL: the emulator's CreateObject reply has no ServerSessionVersion")
        paom = self.device.encode("utf-8")
        version = bytes([0x00, DataType.STRUCT]) + struct.pack(">I", 314)
        version += encode_uint32_vlq(319) + bytes([0x00, DataType.WSTRING]) + encode_uint32_vlq(len(paom)) + paom
        version += b"\x00"
        return response[:at] + encode_uint32_vlq(SERVER_SESSION_VERSION) + version + response[at + len(udint) :]

    def _handle_get_var_substreamed(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        # [object id][20 04 01][address]...
        address, _ = decode_uint32_vlq(request_data, 7)
        header = self._build_response_header(FunctionCode.GET_VAR_SUBSTREAMED, seq_num) + encode_uint64_vlq(0) + b"\x00"
        if address == EFFECTIVE_PROTECTION_LEVEL:
            return header + bytes([0x00, DataType.UDINT]) + encode_uint32_vlq(self.level)
        if address == SERVER_SESSION_REQUEST:
            self.challenge = os.urandom(20)
            return header + bytes([0x10, DataType.USINT]) + encode_uint32_vlq(20) + self.challenge
        return bytes(super()._handle_get_var_substreamed(seq_num, session_id, request_data))

    def oms_secret(self) -> bytes:
        assert self.keylog is not None
        secrets = [line.split() for line in self.keylog.read_text().splitlines() if line.startswith("EXPORTER_SECRET ")]
        return oms_secret(bytes.fromhex(secrets[-1][2]))

    def _handle_set_variable(self, seq_num: int, session_id: int, request_data: bytes) -> bytes:
        # [object id][count][address][value]
        _, used = decode_uint32_vlq(request_data, 4)
        address, more = decode_uint32_vlq(request_data, 4 + used)
        if address not in (SERVER_SESSION_RESPONSE, LEGITIMATE):
            return bytes(super()._handle_set_variable(seq_num, session_id, request_data))
        offset = 4 + used + more
        if address == SERVER_SESSION_RESPONSE and request_data[offset : offset + 2] == bytes([0x10, DataType.USINT]):
            offset += 2
            expected = build_legacy_response(self.password, self.challenge or b"")
        elif address == LEGITIMATE and request_data[offset : offset + 3] == bytes([0x00, DataType.BLOB, 0x00]):
            offset += 3
            expected = build_new_response(self.password, self.challenge or b"", self.oms_secret(), self.user)
        else:
            expected = None
        size, used = decode_uint32_vlq(request_data, offset)
        accepted = expected is not None and request_data[offset + used : offset + used + size] == expected
        self.responses.append((address, accepted))
        if accepted:
            self.level = 1
        response = self._build_response_header(SET_VARIABLE, seq_num)
        return bytes(response + encode_uint64_vlq(0 if accepted else ACCESS_DENIED) + struct.pack(">I", 0))


def legitimation(directory: Path, key_path: Path, cert_path: Path) -> None:
    """--password and --user against `LegitimatingServer`, and against the stock emulator."""
    legacy_device = "1;6ES7 512-1DK01-0AB0 ;V2.9"
    new_device = "1;6ES7 512-1DK01-0AB0 ;V3.1"
    cases: list[tuple[str, str, str, str, int, tuple[str, ...], int, str, list[tuple[int, bool]]]] = [
        # label, device, server password, server user, level, CLI options, exit, stderr, responses
        (
            "legacy",
            legacy_device,
            "secret",
            "",
            3,
            ("--password", "secret"),
            0,
            "legitimated (legacy), protection level 3 -> 1",
            [(SERVER_SESSION_RESPONSE, True)],
        ),
        (
            "legacy with a user",
            legacy_device,
            "secret",
            "",
            3,
            ("--password", "secret", "--user", "admin"),
            0,
            "--user was not sent",
            [(SERVER_SESSION_RESPONSE, True)],
        ),
        (
            "new",
            new_device,
            "secret",
            "",
            3,
            ("--password", "secret"),
            0,
            "legitimated (new), protection level 3 -> 1",
            [(LEGITIMATE, True)],
        ),
        (
            "new with a user",
            new_device,
            "sécret",
            "admin",
            4,
            ("--user", "admin", "--password", "sécret"),
            0,
            "legitimated (new), protection level 4 -> 1",
            [(LEGITIMATE, True)],
        ),
        (
            "new with a wrong password",
            new_device,
            "secret",
            "admin",
            3,
            ("--password", "wrong", "--user", "admin"),
            1,
            "wrong password",
            [(LEGITIMATE, False)],
        ),
        (
            "legacy with a wrong password",
            legacy_device,
            "secret",
            "",
            3,
            ("--password", "wrong"),
            1,
            "wrong password",
            [(SERVER_SESSION_RESPONSE, False)],
        ),
        (
            "full access",
            new_device,
            "secret",
            "",
            1,
            ("--password", "secret"),
            0,
            "not legitimated: the PLC grants full access (protection level 1)",
            [],
        ),
        (
            "firmware without legitimation",
            "1;6ES7 215-1AG40-0XB0 ;V4.2",
            "secret",
            "",
            3,
            ("--password", "secret"),
            1,
            "PLC firmware version does not support legitimation",
            [],
        ),
    ]
    for label, device, password, user, level, options, code, message, responses in cases:
        server = LegitimatingServer(device, password, user, level)
        server.register_raw_db(1, bytearray(range(16)))
        server.start(port=0, use_tls=True, tls_cert=str(cert_path), tls_key=str(key_path))
        port = server.port
        server.keylog = directory / f"keylog-{port}"
        server._ssl_context.keylog_filename = str(server.keylog)
        try:
            result = cli(["--insecure"], port, "browse", options=options)
            expect(result.returncode == code, f"{label}: exits {code}", result)
            expect(message in result.stderr, f"{label}: reports {message!r}", result)
            expect(server.responses == responses, f"{label}: the emulator got the expected response", result)
            if not responses:
                expect(server.challenge is None, f"{label}: no challenge is read", result)
        finally:
            server.stop()

    stock = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
    stock.start(port=0, use_tls=True, tls_cert=str(cert_path), tls_key=str(key_path))
    port = stock.port
    try:
        result = cli(["--insecure"], port, "browse", options=("--password", "secret"))
        expect(result.returncode == 1, "stock emulator: --password exits 1", result)
        expect(
            "does not report a protection level" in result.stderr,
            "stock emulator: its protection level is unreadable",
            result,
        )
    finally:
        stock.stop()
    lone = cli(["--insecure"], 102, "browse", options=("--user", "admin"))
    expect(lone.returncode == 2 and "--user needs --password" in lone.stderr, "--user needs --password", lone)


def main() -> None:
    subprocess.run(["go", "build", "-o", str(CLI), "./cmd/s7commplus-cli"], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory() as temporary:
        key_path, cert_path, der = self_signed(Path(temporary))
        pin = hashlib.sha256(der).hexdigest()
        server = S7CommPlusServer(protocol_version=ProtocolVersion.V2)
        server.register_raw_db(1, bytearray(range(16)))
        server.register_raw_db(7, bytearray(4))
        server.start(port=0, use_tls=True, tls_cert=str(cert_path), tls_key=str(key_path))
        port = server.port
        try:
            for check in (["--pin", pin], ["--insecure"], ["--tls-ca", str(cert_path)]):
                label = check[0]
                browse = cli(check, port, "browse")
                expect(browse.returncode == 0, f"{label}: browse exits 0", browse)
                expect("connected over TLSv1.3" in browse.stderr, f"{label}: the session runs over TLS 1.3", browse)
                if label == "--insecure":
                    expect("warning: --insecure" in browse.stderr, "--insecure warns", browse)
                read = cli(check, port, "read", "1", "2", "4")
                expect(read.returncode == 0 and read.stdout.strip() == "02030405", f"{label}: read DB1.2..6", read)
                value = {"--pin": "deadbeef", "--insecure": "01020304"}.get(label, "cafef00d")
                write = cli(check, port, "write", "7", "0", value)
                expect(write.returncode == 0, f"{label}: write exits 0", write)
                data = bytes(server.get_db(7).data)
                expect(data.hex() == value, f"{label}: the emulator's DB7 holds {value}", write)
                back = cli(check, port, "read", "7", "0", "4")
                expect(back.returncode == 0 and back.stdout.strip() == value, f"{label}: read DB7 back", back)
                # Two items in one SetMultiVariables request: both reach the emulator, and the
                # CLI decodes the reply.
                multi = cli(check, port, "write-multi", f"7:0:{value[4:]}", f"1:14:{value[:4]}")
                expect(multi.returncode == 0, f"{label}: write-multi exits 0", multi)
                expect(
                    bytes(server.get_db(7).data)[:2].hex() == value[4:] and bytes(server.get_db(1).data)[14:].hex() == value[:4],
                    f"{label}: write-multi wrote both items",
                    multi,
                )
                # Two items and a missing data block in one GetMultiVariables request.
                many = cli(check, port, "read-multi", "7:0:2", "1:14:2", "99:0:1")
                lines = many.stdout.splitlines()
                expect(many.returncode == 0 and lines[:2] == [value[4:], value[:4]], f"{label}: read-multi reads both items", many)
                expect(
                    len(lines) == 3 and re.fullmatch(r"error 0x[0-9A-F]+", lines[2]) is not None,
                    f"{label}: read-multi reports the missing DB in hex",
                    many,
                )
                # The emulator lists its data blocks in the browse.
                expect(browse.stdout.split()[:4] == ["1", "DB1", "7", "DB7"], f"{label}: browse lists DB1 and DB7", browse)
            missing = cli(["--insecure"], port, "read", "99", "0", "1")
            expect(missing.returncode == 1 and "PLC returned 0x" in missing.stderr, "a read of a missing DB is refused", missing)
            wrong = cli(["--pin", "00" * 32], port, "browse")
            expect(wrong.returncode == 1, "a wrong pin exits 1", wrong)
            expect("does not match the pinned fingerprint" in wrong.stderr, "a wrong pin is reported", wrong)
            expect(wrong.stdout == "", "a wrong pin reads nothing", wrong)
        finally:
            server.stop()
        legitimation(Path(temporary), key_path, cert_path)
    print("all TLS integration checks passed")


if __name__ == "__main__":
    sys.exit(main())
