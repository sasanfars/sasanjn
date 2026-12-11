"""Simulated RNDIS device used by the automated tests and by the manifest tool.

The simulator implements the *host-visible* side of RNDIS as specified by
Microsoft, with an 802.3 medium, and records what the host sends so the tests can
assert on framing, alignment, filters and keepalive handling.

It is explicitly a *model*, not evidence about the real modem: nothing that
happens here implies anything about TD-8817 firmware behaviour.  The tests say so.
"""
from __future__ import annotations

import struct

import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from rndis import protocol as P

MANUFACTURER = b"TrendChip"
MODEL = b"TD-8817 RNDIS"


def _string(str_id: int) -> str:
    return {1: "TrendChip Semiconductor", 2: "TP-LINK TD-8817 USB RNDIS",
            3: "000000000000"}.get(str_id, "")


class SimulatedDevice:
    def __init__(self, mac: str = "02:12:a7:31:60:01", link_up: bool = True,
                 max_transfer_size: int = 0x4000, packet_alignment: int = 2,
                 corrupt_on_packet: int | None = None) -> None:
        self.mac = P.mac_to_bytes(mac)
        self.link_up = link_up
        self.max_transfer_size = max_transfer_size
        self.packet_alignment = packet_alignment
        self.corrupt_on_packet = corrupt_on_packet
        self.initialized = False
        self.filter = 0
        self.rx_buffer = bytearray()
        self.sent_frames: list[bytes] = []
        self.host_frames: list[bytes] = []
        self.queries: list[int] = []
        self.sets: list[tuple[int, bytes]] = []
        self.keepalive_counter = 0
        self.msgs_since_keepalive = 0
        self.halt_seen = False
        self.unsupported_oids = {0x00020102}     # pretend one OID is unhandled
        self._reply = bytearray()

    # -- inbound ---------------------------------------------------------- #
    def on_host_write(self, chunk: bytes) -> bytes:
        self.rx_buffer += chunk
        self._reply = bytearray()
        while True:
            msg = P.parse_message(bytes(self.rx_buffer))
            if msg is None:
                break
            del self.rx_buffer[:len(msg.raw)]
            self._handle(msg)
            self.msgs_since_keepalive += 1
            if self.msgs_since_keepalive >= 2:
                self._reply += self._keepalive()
                self.msgs_since_keepalive = 0
        return bytes(self._reply)

    def _handle(self, msg: P.Message) -> None:
        if msg.type == P.INITIALIZE_MSG:
            major, minor, xfer = struct.unpack_from("<III", msg.body, 0)
            self.initialized = True
            self.max_transfer_size = min(xfer or self.max_transfer_size, self.max_transfer_size)
            # 12-byte header + 40-byte payload = 52 bytes, per the RNDIS spec.
            self._reply += struct.pack("<III", P.INITIALIZE_CMPLT, 52, msg.request_id)
            self._reply += struct.pack("<I", P.STATUS_SUCCESS)
            self._reply += struct.pack("<II", 1, 0)               # major, minor
            self._reply += struct.pack("<I", 0)                   # DeviceFlags
            self._reply += struct.pack("<I", 0)                   # Medium = 802.3
            self._reply += struct.pack("<I", 1)                   # MaxPacketsPerTransfer
            self._reply += struct.pack("<I", self.max_transfer_size)
            self._reply += struct.pack("<I", self.packet_alignment)
            self._reply += struct.pack("<II", 0x1C, 4)            # AFListOffset/Size
        elif msg.type == P.QUERY_MSG:
            oid, length, offset, _dev = struct.unpack_from("<IIII", msg.body, 0)
            self.queries.append(oid)
            payload = self._query_value(oid)
            if payload is None:
                status = P.STATUS_NOT_SUPPORTED
                payload = b""
            else:
                status = P.STATUS_SUCCESS
            off = P.round_up(28, 2)   # 4-byte alignment (exponent 2)
            body = struct.pack("<IIII", status, len(payload), off if payload else 0, 0) + payload
            self._reply += struct.pack("<III", P.QUERY_CMPLT, P.HEADER_LEN + len(body),
                                       msg.request_id) + body
        elif msg.type == P.SET_MSG:
            oid, length, offset, _dev = struct.unpack_from("<IIII", msg.body, 0)
            value = msg.raw[offset:offset + length] if length else b""
            self.sets.append((oid, value))
            if oid == P.OID_GEN_CURRENT_PACKET_FILTER and len(value) == 4:
                self.filter = struct.unpack("<I", value)[0]
            status = P.STATUS_SUCCESS
            self._reply += struct.pack("<IIII", P.SET_CMPLT, 16, msg.request_id, status)
        elif msg.type == P.RESET_MSG:
            self.initialized = False
            self.filter = 0
            self._reply += struct.pack("<IIII", P.RESET_CMPLT, 16, msg.request_id,
                                       P.STATUS_SUCCESS)
        elif msg.type == P.HALT_MSG:
            self.halt_seen = True
            self.initialized = False
        elif msg.type == P.KEEPALIVE_CMPLT:
            pass
        elif msg.type == P.PACKET_MSG:
            frame = msg.parse_packet()
            # Enforce the negotiated alignment, exactly like a device would.
            off = struct.unpack_from("<I", msg.body, 0)[0]
            if off % (1 << self.packet_alignment):
                self._reply += self._indicate(0x80000005)      # INVALID_DATA
                return
            if self.corrupt_on_packet is not None and len(self.host_frames) == self.corrupt_on_packet:
                frame = frame[:-1] + bytes([frame[-1] ^ 0xFF])
            self.host_frames.append(frame)
            self.sent_frames.append(frame)
        else:
            raise AssertionError(f"simulator got unknown message type 0x{msg.type:08X}")

    # -- outbound --------------------------------------------------------- #
    def _keepalive(self) -> bytes:
        self.keepalive_counter += 1
        return struct.pack("<III", P.KEEPALIVE_MSG, P.HEADER_LEN, 0x70000000 + self.keepalive_counter)

    def _indicate(self, status: int, buf: bytes = b"") -> bytes:
        off = P.round_up(24, 2)
        body = struct.pack("<III", status, len(buf), off if buf else 0) + buf
        return struct.pack("<III", P.INDICATE_STATUS_MSG, P.HEADER_LEN + len(body), 0) + body

    def _query_value(self, oid: int):
        if oid in self.unsupported_oids:
            return None
        if oid == P.OID_GEN_SUPPORTED_LIST:
            oids = [P.OID_GEN_SUPPORTED_LIST, P.OID_GEN_HARDWARE_STATUS,
                    P.OID_GEN_MEDIA_SUPPORTED, P.OID_GEN_MEDIA_IN_USE,
                    P.OID_GEN_MAXIMUM_FRAME_SIZE, P.OID_GEN_LINK_SPEED,
                    P.OID_GEN_MAXIMUM_TOTAL_SIZE, P.OID_GEN_MAC_OPTIONS,
                    P.OID_GEN_MEDIA_CONNECT_STATUS, P.OID_GEN_CURRENT_PACKET_FILTER,
                    P.OID_802_3_PERMANENT_ADDRESS, P.OID_802_3_CURRENT_ADDRESS,
                    P.OID_802_3_MAXIMUM_LIST_SIZE]
            return b"".join(struct.pack("<I", o) for o in oids)
        if oid == P.OID_GEN_HARDWARE_STATUS:
            return struct.pack("<I", 0)              # NdisHardwareStatusReady
        if oid == P.OID_GEN_MEDIA_SUPPORTED:
            return struct.pack("<I", P.MEDIUM_802_3)
        if oid == P.OID_GEN_MEDIA_IN_USE:
            return struct.pack("<I", P.MEDIUM_802_3)
        if oid == P.OID_GEN_MAXIMUM_FRAME_SIZE:
            return struct.pack("<I", 1514)
        if oid == P.OID_GEN_MAXIMUM_TOTAL_SIZE:
            return struct.pack("<I", 1552)
        if oid == P.OID_GEN_LINK_SPEED:
            return struct.pack("<I", 12000000)        # 12 Mbit/s full speed bus
        if oid == P.OID_GEN_MAC_OPTIONS:
            return struct.pack("<I", 0x00000004)     # NDIS_MAC_OPTION_NO_LOOPBACK
        if oid == P.OID_GEN_MEDIA_CONNECT_STATUS:
            return struct.pack("<I", 0 if self.link_up else 1)
        if oid == P.OID_GEN_CURRENT_PACKET_FILTER:
            return struct.pack("<I", self.filter)
        if oid in (P.OID_802_3_CURRENT_ADDRESS, P.OID_802_3_PERMANENT_ADDRESS):
            return self.mac
        if oid == P.OID_802_3_MAXIMUM_LIST_SIZE:
            return struct.pack("<I", 32)
        return struct.pack("<I", 0)

    # -- device -> host --------------------------------------------------- #
    def push_frame(self, frame: bytes) -> bytes:
        """Build the INDICATE/PACKET message a real device would emit."""
        align = self.packet_alignment
        data_offset = P.round_up(P.PACKET_HDR_LEN, align)
        total = data_offset + len(frame)
        hdr = struct.pack("<III", P.PACKET_MSG, total, 0x30000000 + self.keepalive_counter)
        tail = struct.pack("<IIIIIIIII", data_offset, len(frame), 0, 0, 0, 0, 0, 0, 0)
        pad = b"\x00" * (data_offset - P.PACKET_HDR_LEN)
        return hdr + tail + pad + frame

    def set_link(self, up: bool) -> bytes:
        self.link_up = up
        return self._indicate(P.STATUS_MEDIA_CONNECT if up else P.STATUS_MEDIA_DISCONNECT)

    # -- control-plane test hooks (respond to standard control requests) --- #
    def control(self, request_type: int, request: int, value: int, index: int,
                length: int) -> bytes:
        """Minimal CDC class control handling, mirroring the spec tables."""
        if request_type == 0x21 and request == 0x00:          # SEND_ENCAPSULATED_COMMAND
            from . import cdc
            body = cdc.EncapsulatedCommand.parse(_PENDING_COMMANDS.pop(0))
            return self._handle_encapsulated(body)
        if request_type == 0xA1 and request == 0x01:          # GET_ENCAPSULATED_RESPONSE
            return self._pending_response
        if request_type == 0xA1 and request == 0x03:          # GET_LINE_CODING
            return struct.pack("<IBBB", 115200, 0, 0, 8)
        if request_type == 0x21 and request == 0x02:          # SET_LINE_CODING
            return b""
        raise NotImplementedError(f"control 0x{request_type:02X}/0x{request:02X} unsupported")


# The simulator's control path is exercised by tests/test_protocol.py; the
# queue below keeps it dependency-free.
_PENDING_COMMANDS: list[bytes] = []
