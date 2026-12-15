"""The s7commplus emulator in SessionKey mode, as the integration tests run it.

The emulator writes the ServerSessionVersion struct id as a VLQ (`82 3a`), where a
real CPU 1214C writes a 4-byte word (`00 00 01 3a`, s7commplus#136). Python's client
reads past that, so the order string it should strip is never reached. This subclass
writes the struct the way the real controller does (s7commplus#151).
"""

import struct

from s7commplus.codec import encode_typed_value
from s7commplus.protocol import DataType, ElementID, Ids, ProtocolVersion
from s7commplus.server import S7CommPlusServer
from s7commplus.v1_session_key.key_derivation import derive_session_key
from s7commplus.vlq import encode_uint32_vlq

FINGERPRINT = "01:BD426B091F08731A"
# A key of family 00 (S7-1500), for the family-00 pass of run.py.
FAMILY_00_FINGERPRINT = "00:0448ACCBD5A0BFD2"
CHALLENGE = bytes(range(20))
# The clients get key2 instead of drawing it; the emulator holds the session key that
# s7commplus derives from it and the challenge.
KEY2 = bytes(range(100, 124))
SESSION_KEY = derive_session_key(KEY2, CHALLENGE)


class SessionKeyServer(S7CommPlusServer):
    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        paom = b"1;6ES7 215-1AG40-0XB0 ;V4.2"
        return (
            bytes([0x00, DataType.STRUCT])
            + struct.pack(">I", 314)
            + encode_uint32_vlq(315)
            + bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(ProtocolVersion.V1)
            + encode_uint32_vlq(319)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(paom))
            + paom
            + bytes([0x00])
        )


class FamilyOnlyServer(SessionKeyServer):
    """Names only its key family in the CreateObject reply, as some PLCs do, while it
    still checks the SecurityKey against its full key id."""

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        full = self._public_key_fingerprint
        self._public_key_fingerprint = full[:2] if full else full
        try:
            return super()._handle_create_object(seq_num, request_data)
        finally:
            self._public_key_fingerprint = full


class UnnamedKeyServer(SessionKeyServer):
    """An S7-1500 on FW V1.8 (CPU 1512SP F-1 PN, FW V1.8.4): it sends a challenge but no
    public key id, and accepts the family-00 key TIA Portal sends (s7commplus
    _unadvertised_key_family, capture of 2026-11-30)."""

    @staticmethod
    def _build_server_session_version_struct() -> bytes:
        paom = b"1;6ES7 512-1SK01-0AB0 ;V1.8"
        return (
            bytes([0x00, DataType.STRUCT])
            + struct.pack(">I", 314)
            + encode_uint32_vlq(315)
            + bytes([0x00, DataType.UDINT])
            + encode_uint32_vlq(ProtocolVersion.V1)
            + encode_uint32_vlq(319)
            + bytes([0x00, DataType.WSTRING])
            + encode_uint32_vlq(len(paom))
            + paom
            + bytes([0x00])
        )

    def _handle_create_object(self, seq_num: int, request_data: bytes) -> bytes:
        reply = super()._handle_create_object(seq_num, request_data)
        assert self._public_key_fingerprint is not None
        attribute = (
            bytes([ElementID.ATTRIBUTE])
            + encode_uint32_vlq(Ids.OBJECT_VARIABLE_TYPE_NAME)
            + bytes([0x00])
            + encode_typed_value(DataType.WSTRING, self._public_key_fingerprint)
        )
        assert reply.count(attribute) == 1
        return reply.replace(attribute, b"")


def make_server(
    max_response_pdu: int | None = None, fingerprint: str = FINGERPRINT, advertise: str = "full"
) -> SessionKeyServer:
    server_class = {"full": SessionKeyServer, "family": FamilyOnlyServer, "none": UnnamedKeyServer}[advertise]
    return server_class(
        public_key_fingerprint=fingerprint,
        session_challenge=CHALLENGE,
        session_key=SESSION_KEY,
        max_response_pdu=max_response_pdu,
    )
