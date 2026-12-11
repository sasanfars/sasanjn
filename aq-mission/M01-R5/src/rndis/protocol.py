"""RNDIS message layer, R5.

Corrected against R4-03, which proved two classifier defects with synthetic
input:

  1. an INITIALIZE_CMPLT carrying RequestId 0xDEADBEEF was accepted as
     CONFIRMED_RNDIS for a request that used 0x51510001 — the reply was never
     tied to the transaction that produced it;
  2. an INITIALIZE_CMPLT with status = FAILURE was also labelled
     CONFIRMED_RNDIS — protocol recognition was conflated with successful
     initialization.

Both are fixed structurally: `parse_reply` takes the outstanding request (type,
id, expected length) and refuses to return a "confirmed" verdict unless every
field lines up. The distinction the report demanded is now explicit in the
types:

    protocol_recognised   — the frame is a well-formed RNDIS message
    request_matched       — its RequestId equals the one we sent
    type_matched          — its type is the completion of what we sent
    length_valid          — its MessageLength is consistent with its payload
    status_success        — its completion status is STATUS_SUCCESS

Only the conjunction of all five may be described as a successful
initialisation. `network_accepted` is a separate, later question answered by
whether frames actually flow.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- #
#  Message types
# --------------------------------------------------------------------------- #
INITIALIZE_MSG = 0x00000002
INITIALIZE_CMPLT = 0x80000002
HALT_MSG = 0x00000003
QUERY_MSG = 0x00000004
QUERY_CMPLT = 0x80000004
SET_MSG = 0x00000005
SET_CMPLT = 0x80000005
RESET_MSG = 0x00000006
RESET_CMPLT = 0x80000006
INDICATE_STATUS_MSG = 0x00000007
KEEPALIVE_MSG = 0x00000008
KEEPALIVE_CMPLT = 0x80000008
PACKET_MSG = 0x00000001

NAMES = {
    INITIALIZE_MSG: "INITIALIZE_MSG", INITIALIZE_CMPLT: "INITIALIZE_CMPLT",
    HALT_MSG: "HALT_MSG", QUERY_MSG: "QUERY_MSG", QUERY_CMPLT: "QUERY_CMPLT",
    SET_MSG: "SET_MSG", SET_CMPLT: "SET_CMPLT", RESET_MSG: "RESET_MSG",
    RESET_CMPLT: "RESET_CMPLT", INDICATE_STATUS_MSG: "INDICATE_STATUS_MSG",
    KEEPALIVE_MSG: "KEEPALIVE_MSG", KEEPALIVE_CMPLT: "KEEPALIVE_CMPLT",
    PACKET_MSG: "PACKET_MSG",
}

# Canonical completion for each request, and its fixed body length.
COMPLETION_OF = {
    INITIALIZE_MSG: INITIALIZE_CMPLT,
    QUERY_MSG: QUERY_CMPLT,
    SET_MSG: SET_CMPLT,
    RESET_MSG: RESET_CMPLT,
    KEEPALIVE_MSG: KEEPALIVE_CMPLT,
}

# RNDIS spec: MessageLength of the completion messages, header included.
EXPECTED_COMPLETION_LEN = {
    INITIALIZE_CMPLT: 52,
    RESET_CMPLT: 16,
    KEEPALIVE_CMPLT: 24,          # 12 header + 4 status + 8 padding per spec
    SET_CMPLT: 16,
}
QUERY_CMPLT_MIN_LEN = 28          # 12 header + 16 request-id/status/len/offset

HEADER_LEN = 12
PACKET_HDR_LEN = 48

# --------------------------------------------------------------------------- #
#  Status codes
# --------------------------------------------------------------------------- #
STATUS_SUCCESS = 0x00000000
STATUS_FAILURE = 0xC0000001
STATUS_INVALID_DATA = 0xC0010015
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_MEDIA_CONNECT = 0x00010001
STATUS_MEDIA_DISCONNECT = 0x00010002

STATUS_NAMES = {
    STATUS_SUCCESS: "SUCCESS", STATUS_FAILURE: "FAILURE",
    STATUS_INVALID_DATA: "INVALID_DATA", STATUS_NOT_SUPPORTED: "NOT_SUPPORTED",
    STATUS_MEDIA_CONNECT: "MEDIA_CONNECT", STATUS_MEDIA_DISCONNECT: "MEDIA_DISCONNECT",
}


def status_name(code: int) -> str:
    return STATUS_NAMES.get(code, f"UNKNOWN_STATUS(0x{code:08X})")


# --------------------------------------------------------------------------- #
#  OIDs
# --------------------------------------------------------------------------- #
OID_GEN_SUPPORTED_LIST = 0x00010101
OID_GEN_HARDWARE_STATUS = 0x00010102
OID_GEN_MEDIA_SUPPORTED = 0x00010103
OID_GEN_MEDIA_IN_USE = 0x00010104
OID_GEN_MAXIMUM_FRAME_SIZE = 0x00010106
OID_GEN_LINK_SPEED = 0x00010107
OID_GEN_MAXIMUM_TOTAL_SIZE = 0x00010111
OID_GEN_MAC_OPTIONS = 0x00010113
OID_GEN_MEDIA_CONNECT_STATUS = 0x00010114
OID_GEN_CURRENT_PACKET_FILTER = 0x0001010E
OID_GEN_PHYSICAL_MEDIUM = 0x00010202
OID_802_3_PERMANENT_ADDRESS = 0x01010101
OID_802_3_CURRENT_ADDRESS = 0x01010102
OID_802_3_MAXIMUM_LIST_SIZE = 0x01010103
OID_802_3_MULTICAST_LIST = 0x01010104

OID_NAMES = {
    OID_GEN_SUPPORTED_LIST: "OID_GEN_SUPPORTED_LIST",
    OID_GEN_HARDWARE_STATUS: "OID_GEN_HARDWARE_STATUS",
    OID_GEN_MEDIA_SUPPORTED: "OID_GEN_MEDIA_SUPPORTED",
    OID_GEN_MEDIA_IN_USE: "OID_GEN_MEDIA_IN_USE",
    OID_GEN_MAXIMUM_FRAME_SIZE: "OID_GEN_MAXIMUM_FRAME_SIZE",
    OID_GEN_LINK_SPEED: "OID_GEN_LINK_SPEED",
    OID_GEN_MAXIMUM_TOTAL_SIZE: "OID_GEN_MAXIMUM_TOTAL_SIZE",
    OID_GEN_MAC_OPTIONS: "OID_GEN_MAC_OPTIONS",
    OID_GEN_MEDIA_CONNECT_STATUS: "OID_GEN_MEDIA_CONNECT_STATUS",
    OID_GEN_CURRENT_PACKET_FILTER: "OID_GEN_CURRENT_PACKET_FILTER",
    OID_GEN_PHYSICAL_MEDIUM: "OID_GEN_PHYSICAL_MEDIUM",
    OID_802_3_PERMANENT_ADDRESS: "OID_802_3_PERMANENT_ADDRESS",
    OID_802_3_CURRENT_ADDRESS: "OID_802_3_CURRENT_ADDRESS",
    OID_802_3_MAXIMUM_LIST_SIZE: "OID_802_3_MAXIMUM_LIST_SIZE",
    OID_802_3_MULTICAST_LIST: "OID_802_3_MULTICAST_LIST",
}


def oid_name(oid: int) -> str:
    return OID_NAMES.get(oid, f"OID_0x{oid:08X}")


FILTER_DIRECTED = 0x00000001
FILTER_MULTICAST = 0x00000002
FILTER_ALL_MULTICAST = 0x00000004
FILTER_BROADCAST = 0x00000008
FILTER_PROMISCUOUS = 0x00000020
FILTER_DEFAULT = FILTER_DIRECTED | FILTER_BROADCAST

MEDIUM_802_3 = 0x00000000


# --------------------------------------------------------------------------- #
#  Errors
# --------------------------------------------------------------------------- #
class RndisError(Exception):
    pass


class Timeout(RndisError):
    pass


class ProtocolError(RndisError):
    """Frame is not a well-formed RNDIS message."""


class MismatchError(RndisError):
    """Well-formed, but not the answer to the transaction we have outstanding."""

    def __init__(self, message: str, reason: str):
        super().__init__(message)
        self.reason = reason


# --------------------------------------------------------------------------- #
#  Encoding
# --------------------------------------------------------------------------- #
def round_up(value: int, exponent: int) -> int:
    if exponent <= 0:
        return value
    align = 1 << exponent
    return (value + align - 1) & ~(align - 1)


def encode_initialize(request_id: int, max_transfer_size: int = 0x4000,
                      major: int = 1, minor: int = 0) -> bytes:
    return struct.pack("<IIIIII", INITIALIZE_MSG, 24, request_id,
                       major, minor, max_transfer_size)


def encode_halt(request_id: int) -> bytes:
    return struct.pack("<III", HALT_MSG, HEADER_LEN, request_id)


def encode_query(request_id: int, oid: int, buf: bytes = b"") -> bytes:
    off = round_up(28, 2)
    body = struct.pack("<IIII", oid, len(buf), off if buf else 0, 0)
    return struct.pack("<III", QUERY_MSG, 28 + len(buf), request_id) + body + buf


def encode_set(request_id: int, oid: int, buf: bytes = b"") -> bytes:
    off = round_up(28, 2)
    body = struct.pack("<IIII", oid, len(buf), off if buf else 0, 0)
    return struct.pack("<III", SET_MSG, 28 + len(buf), request_id) + body + buf


def encode_packet(request_id: int, frame: bytes, alignment: int = 2) -> bytes:
    data_offset = round_up(PACKET_HDR_LEN, alignment)
    total = data_offset + len(frame)
    hdr = struct.pack("<III", PACKET_MSG, total, request_id)
    tail = struct.pack("<IIIIIIIII", data_offset, len(frame), 0, 0, 0, 0, 0, 0, 0)
    return hdr + tail + b"\x00" * (data_offset - PACKET_HDR_LEN) + frame


def encode_keepalive_cmplt(request_id: int, status: int = STATUS_SUCCESS) -> bytes:
    return struct.pack("<IIII", KEEPALIVE_CMPLT, 16, request_id, status)


def mac_to_bytes(mac: str) -> bytes:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC: {mac}")
    return bytes(int(p, 16) for p in parts)


# --------------------------------------------------------------------------- #
#  Decoding
# --------------------------------------------------------------------------- #
@dataclass
class Message:
    type: int
    length: int
    request_id: int
    body: bytes
    raw: bytes = field(repr=False, default=b"")

    @property
    def name(self) -> str:
        return NAMES.get(self.type, f"0x{self.type:08X}")

    def quoted_length_ok(self) -> bool:
        return self.length == len(self.raw)

    def parse_packet(self) -> bytes:
        if self.type != PACKET_MSG:
            raise MismatchError(f"expected PACKET_MSG, got {self.name}", "type")
        data_offset, data_len = struct.unpack_from("<II", self.body, 0)
        end = data_offset + data_len
        if end > len(self.raw) or data_offset < PACKET_HDR_LEN:
            raise ProtocolError(
                f"PACKET_MSG data window [{data_offset},{end}) outside message "
                f"of {len(self.raw)} bytes")
        return self.raw[data_offset:end]


def parse_message(buf: bytes) -> Message | None:
    """Return a complete Message, None if more bytes are needed.

    Raises ProtocolError only for bytes that cannot be an RNDIS message at all,
    so a stream desynchronisation is reported rather than silently skipped.
    """
    if len(buf) < HEADER_LEN:
        return None
    mtype, mlen, req = struct.unpack_from("<III", buf, 0)
    if mlen < HEADER_LEN or mlen > 0x01000000:
        raise ProtocolError(
            f"implausible MessageLength {mlen} with type 0x{mtype:08X} "
            f"(first bytes {buf[:12].hex()})")
    if len(buf) < mlen:
        return None
    raw = buf[:mlen]
    return Message(mtype, mlen, req, raw[HEADER_LEN:], raw)


def split_transfers(message: bytes, max_transfer_size: int) -> list[bytes]:
    if max_transfer_size <= 0:
        return [message]
    return [message[i:i + max_transfer_size]
            for i in range(0, len(message), max_transfer_size)]


# --------------------------------------------------------------------------- #
#  R4-03: transaction-aware validation
# --------------------------------------------------------------------------- #
@dataclass
class Validation:
    """The five independent facts, kept apart on purpose."""
    protocol_recognised: bool = False
    request_matched: bool = False
    type_matched: bool = False
    length_valid: bool = False
    status_success: bool = False
    status: int | None = None
    reason: str = ""
    message: Message | None = None

    @property
    def accepted(self) -> bool:
        """All five must hold before anything may be called success."""
        return (self.protocol_recognised and self.request_matched
                and self.type_matched and self.length_valid and self.status_success)

    def as_dict(self) -> dict:
        return {
            "protocol_recognised": self.protocol_recognised,
            "request_matched": self.request_matched,
            "type_matched": self.type_matched,
            "length_valid": self.length_valid,
            "status_success": self.status_success,
            "status": (f"0x{self.status:08X}" if self.status is not None else None),
            "status_name": (status_name(self.status) if self.status is not None else None),
            "reason": self.reason,
            "accepted": self.accepted,
        }


def _completion_status(msg: Message) -> int | None:
    """Status field sits at body offset 0 for every completion message."""
    if len(msg.body) < 4:
        return None
    return struct.unpack_from("<I", msg.body, 0)[0]


def validate_reply(reply: Message, request_type: int, request_id: int) -> Validation:
    """Validate a reply against the transaction that is actually outstanding."""
    v = Validation(message=reply)

    expected_type = COMPLETION_OF.get(request_type)
    if expected_type is None:
        v.reason = f"request type 0x{request_type:08X} has no completion"
        return v

    # 1. Is it an RNDIS message we know at all?
    v.protocol_recognised = reply.type in NAMES
    if not v.protocol_recognised:
        v.reason = (f"message type 0x{reply.type:08X} is not an RNDIS type; "
                    "cannot be treated as protocol evidence")
        return v

    # 2. Is it the completion of OUR request?
    v.type_matched = reply.type == expected_type
    if not v.type_matched:
        v.reason = (f"expected {NAMES[expected_type]} for our request, got "
                    f"{reply.name}")
        return v

    # 3. Does its MessageLength agree with the bytes we received?
    v.length_valid = reply.quoted_length_ok()
    if expected_type in EXPECTED_COMPLETION_LEN:
        want = EXPECTED_COMPLETION_LEN[expected_type]
        if reply.length != want:
            v.length_valid = False
            v.reason = (f"{reply.name} MessageLength {reply.length} != the "
                        f"{want} the spec defines")
            return v
    elif expected_type == QUERY_CMPLT and reply.length < QUERY_CMPLT_MIN_LEN:
        v.length_valid = False
        v.reason = (f"QUERY_CMPLT MessageLength {reply.length} < minimum "
                    f"{QUERY_CMPLT_MIN_LEN}")
        return v
    if not v.length_valid:
        v.reason = ("MessageLength disagrees with the bytes received "
                    f"({reply.length} vs {len(reply.raw)})")
        return v

    # 4. Is it addressed to our transaction?  (R4-03 defect 1)
    v.request_matched = reply.request_id == request_id
    if not v.request_matched:
        v.reason = (f"RequestId mismatch: reply 0x{reply.request_id:08X} vs our "
                    f"request 0x{request_id:08X} — stale or unrelated response, "
                    "rejected")
        return v

    # 5. Did the device report success?  (R4-03 defect 2)
    v.status = _completion_status(reply)
    if v.status is None:
        v.reason = "completion carries no status field"
        return v
    v.status_success = v.status == STATUS_SUCCESS
    if not v.status_success:
        v.reason = (f"device replied with status {status_name(v.status)}: RNDIS "
                    "protocol is recognised but this operation did not succeed")
        return v

    v.reason = "reply matches the outstanding transaction and reports success"
    return v


def validate_query_reply(reply: Message, request_id: int, oid: int) -> Validation:
    """QUERY_CMPLT additionally has to be about the OID we asked for."""
    v = validate_reply(reply, QUERY_MSG, request_id)
    if not v.accepted:
        return v
    reply_oid = struct.unpack_from("<I", reply.body, 4)[0]
    if reply_oid != oid:
        v.status_success = False
        v.reason = (f"QUERY_CMPLT is about {oid_name(reply_oid)} but we asked for "
                    f"{oid_name(oid)} — rejected")
    return v
