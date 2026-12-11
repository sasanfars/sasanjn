"""RNDIS (Remote NDIS) message layer — implementation of the Microsoft RNDIS
over USB specification (Open DeviceNet / MS-RNDIS 1.0), independent of any
vendor INF.

Everything here is pure Python, no third-party dependencies. The same module is
used for (a) talking to the real TD-8817 over its usbser COM port and (b) the
simulated device used by the automated tests.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Optional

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
    HALT_MSG: "HALT_MSG",
    QUERY_MSG: "QUERY_MSG", QUERY_CMPLT: "QUERY_CMPLT",
    SET_MSG: "SET_MSG", SET_CMPLT: "SET_CMPLT",
    RESET_MSG: "RESET_MSG", RESET_CMPLT: "RESET_CMPLT",
    INDICATE_STATUS_MSG: "INDICATE_STATUS_MSG",
    KEEPALIVE_MSG: "KEEPALIVE_MSG", KEEPALIVE_CMPLT: "KEEPALIVE_CMPLT",
    PACKET_MSG: "PACKET_MSG",
}

HEADER_LEN = 12
PACKET_HDR_LEN = 48                      # header + remotedevice packet fields

# --------------------------------------------------------------------------- #
#  Status values (spec section 2.7).  Only the ones we can assert are named;
#  anything else is reported as an unknown code rather than guessed.
# --------------------------------------------------------------------------- #
STATUS_SUCCESS = 0x00000000
STATUS_FAILURE = 0xC0000001
STATUS_INVALID_DATA = 0xC0010015
STATUS_NOT_SUPPORTED = 0xC00000BB
STATUS_MEDIA_CONNECT = 0x00010001
STATUS_MEDIA_DISCONNECT = 0x00010002

STATUS_NAMES = {
    STATUS_SUCCESS: "SUCCESS",
    STATUS_FAILURE: "FAILURE",
    STATUS_INVALID_DATA: "INVALID_DATA",
    STATUS_NOT_SUPPORTED: "NOT_SUPPORTED",
    STATUS_MEDIA_CONNECT: "MEDIA_CONNECT",
    STATUS_MEDIA_DISCONNECT: "MEDIA_DISCONNECT",
}


def status_name(code: int) -> str:
    return STATUS_NAMES.get(code, f"UNKNOWN_STATUS(0x{code:08X})")


# --------------------------------------------------------------------------- #
#  OIDs (subset of NDIS object identifiers used by RNDIS)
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


# NDIS packet filter bits
FILTER_DIRECTED = 0x00000001
FILTER_MULTICAST = 0x00000002
FILTER_ALL_MULTICAST = 0x00000004
FILTER_BROADCAST = 0x00000008
FILTER_PROMISCUOUS = 0x00000020
FILTER_DEFAULT = FILTER_DIRECTED | FILTER_BROADCAST

# NDIS medium values
MEDIUM_802_3 = 0x00000000


def round_up(value: int, exponent: int) -> int:
    """Round up to a multiple of 2**exponent (RNDIS PacketAlignmentFactor)."""
    if exponent <= 0:
        return value
    align = 1 << exponent
    return (value + align - 1) & ~(align - 1)


class RndisError(Exception):
    """Raised for protocol level failures."""


class Timeout(RndisError):
    pass


# --------------------------------------------------------------------------- #
#  Message containers
# --------------------------------------------------------------------------- #
@dataclass
class InitializeResult:
    status: int
    major: int
    minor: int
    device_flags: int
    medium: int
    max_packets_per_transfer: int
    max_transfer_size: int
    packet_alignment: int
    af_list_offset: int
    af_list_size: int
    raw: bytes = field(repr=False, default=b"")

    @property
    def media_name(self) -> str:
        return {0: "802.3", 1: "802.5", 2: "FDDI", 3: "WAN", 4: "LocalTalk",
                5: "DIX", 6: "ARCnet raw", 7: "ARCnet 878.2", 8: "ARCNET 878.2",
                9: "ATM", 10: "Wireless WAN", 11: "IrDA", 12: "Bpc",
                13: "CoWan", 14: "1394", 15: "InfiniBand"}.get(self.medium, f"medium_{self.medium}")


@dataclass
class QueryResult:
    status: int
    oid: int
    data: bytes
    raw: bytes = field(repr=False, default=b"")

    def as_uint32(self) -> int:
        if len(self.data) < 4:
            raise RndisError(f"{oid_name(self.oid)}: expected 4 bytes, got {len(self.data)}")
        return struct.unpack_from("<I", self.data, 0)[0]

    def as_mac(self) -> str:
        if len(self.data) < 6:
            raise RndisError(f"{oid_name(self.oid)}: expected 6 bytes, got {len(self.data)}")
        return ":".join(f"{b:02x}" for b in self.data[:6])


def mac_to_bytes(mac: str) -> bytes:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"bad MAC: {mac}")
    return bytes(int(p, 16) for p in parts)


def encode_initialize(request_id: int, max_transfer_size: int = 0x4000,
                      major: int = 1, minor: int = 0) -> bytes:
    return struct.pack("<IIIIII", INITIALIZE_MSG, 24, request_id,
                       major, minor, max_transfer_size)


def encode_halt(request_id: int) -> bytes:
    return struct.pack("<III", HALT_MSG, HEADER_LEN, request_id)


def encode_query(request_id: int, oid: int, buf: bytes = b"") -> bytes:
    off = round_up(28, 2)
    body = struct.pack("<IIII", oid, len(buf), off if buf else 0, 0)
    msg = struct.pack("<III", QUERY_MSG, 28 + len(buf), request_id) + body
    return msg + buf


def encode_set(request_id: int, oid: int, buf: bytes = b"") -> bytes:
    off = round_up(28, 2)
    body = struct.pack("<IIII", oid, len(buf), off if buf else 0, 0)
    msg = struct.pack("<III", SET_MSG, 28 + len(buf), request_id) + body
    return msg + buf


def encode_packet(request_id: int, frame: bytes, alignment: int = 2) -> bytes:
    """Wrap one Ethernet frame in an RNDIS PACKET_MSG."""
    data_offset = round_up(PACKET_HDR_LEN, alignment)
    total = data_offset + len(frame)
    hdr = struct.pack("<III", PACKET_MSG, total, request_id)
    tail = struct.pack("<IIIIIIIII",
                       data_offset, len(frame),
                       0, 0, 0,      # OOB
                       0, 0,         # per-packet info
                       0,            # VcHandle
                       0)            # reserved
    pad = b"\x00" * (data_offset - PACKET_HDR_LEN)
    return hdr + tail + pad + frame


def encode_keepalive_cmplt(request_id: int, status: int = STATUS_SUCCESS) -> bytes:
    return struct.pack("<IIII", KEEPALIVE_CMPLT, 16, request_id, status)


@dataclass
class Message:
    type: int
    request_id: int
    body: bytes
    raw: bytes

    @property
    def name(self) -> str:
        return NAMES.get(self.type, f"0x{self.type:08X}")

    def parse_initialize_cmplt(self) -> InitializeResult:
        if self.type != INITIALIZE_CMPLT:
            raise RndisError(f"expected INITIALIZE_CMPLT, got {self.name}")
        (status, major, minor, flags, medium,
         max_pkts, max_xfer, align, af_off, af_size) = struct.unpack_from("<IIIIIIIIII", self.body, 0)
        return InitializeResult(status, major, minor, flags, medium, max_pkts,
                                max_xfer, align, af_off, af_size, self.raw)

    def parse_query_cmplt(self, oid: int) -> QueryResult:
        if self.type != QUERY_CMPLT:
            raise RndisError(f"expected QUERY_CMPLT, got {self.name}")
        status, length, offset, _vc = struct.unpack_from("<IIII", self.body, 0)
        data = self.raw[offset:offset + length] if length else b""
        return QueryResult(status, oid, data, self.raw)

    def parse_set_cmplt(self) -> int:
        if self.type != SET_CMPLT:
            raise RndisError(f"expected SET_CMPLT, got {self.name}")
        return struct.unpack_from("<I", self.body, 0)[0]

    def parse_packet(self) -> bytes:
        if self.type != PACKET_MSG:
            raise RndisError(f"expected PACKET_MSG, got {self.name}")
        (data_offset, data_len) = struct.unpack_from("<II", self.body, 0)
        start = data_offset
        end = start + data_len
        if end > len(self.raw):
            raise RndisError(f"packet data runs past message ({end} > {len(self.raw)})")
        return self.raw[start:end]


def parse_message(buf: bytes) -> Optional[Message]:
    """Return a Message if a complete one is present, else None."""
    if len(buf) < HEADER_LEN:
        return None
    mtype, mlen, req = struct.unpack_from("<III", buf, 0)
    if mlen < HEADER_LEN or mlen > 0x01000000:
        raise RndisError(f"implausible message length {mlen} (type=0x{mtype:08X})")
    if len(buf) < mlen:
        return None
    return Message(mtype, req, buf[HEADER_LEN:mlen], buf[:mlen])


def split_transfers(message: bytes, max_transfer_size: int) -> list[bytes]:
    """Split one RNDIS message into USB bulk transfers of at most max size."""
    if max_transfer_size <= 0:
        return [message]
    return [message[i:i + max_transfer_size]
            for i in range(0, len(message), max_transfer_size)]
