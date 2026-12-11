"""RNDIS session over the control channel, with a separate data path.

R4-04 found that even after the control probe, `main` still opened COM7 and
sent INITIALIZE there, and the control backend was never wired into the data
path. This module fixes the architecture:

    ControlSession   — everything that must go on EP0: INITIALIZE, QUERY, SET,
                       RESET, HALT, keepalives
    DataPath         — bulk-only: PACKET_MSG frames on endpoints 0x02 / 0x81

They share one UsbDk redirect handle (one device, two pipes) but are otherwise
independent objects, so it is impossible to "initialise over COM" by accident:
nothing in DataPath can construct or send a control message, and nothing in
ControlSession touches the bulk endpoints.

Every transaction is validated against its own RequestId (R4-03).
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field

from . import channels, protocol as P
from .control import ControlChannel


class SessionError(RuntimeError):
    pass


@dataclass
class TxRecord:
    kind: str                 # 'initialize' | 'query' | 'set' | 'reset' | 'halt'
    request_id: int
    oid: int | None = None
    sent: bytes = b""
    reply_len: int = 0
    validation: dict = field(default_factory=dict)
    elapsed_ms: float = 0.0

    @property
    def ok(self) -> bool:
        return bool(self.validation.get("accepted"))


class ControlSession:
    def __init__(self, channel: ControlChannel, timeout_ms: int = 600,
                 verbose: bool = False):
        self.ch = channel
        self.timeout_ms = timeout_ms
        self.verbose = verbose
        self.next_request_id = 0x51510001
        self.tx: list[TxRecord] = []
        self.init: dict | None = None
        self.link_up: bool | None = None
        self.events: list[dict] = []
        self._held: list[P.Message] = []
        self._pending = bytearray()      # bytes belonging to a later message
        self._parse_failures = 0
        self.keepalives = 0

    # -- plumbing ---------------------------------------------------------- #
    def _id(self) -> int:
        rid = self.next_request_id
        self.next_request_id += 1
        return rid

    def _recv(self, timeout_ms: int) -> P.Message | None:
        """Read one new message from the channel. Held messages are separate."""
        deadline = time.monotonic() + timeout_ms / 1000.0
        # Bytes that arrived after the previous message completed must survive.
        buf = bytearray(self._pending)
        self._pending = bytearray()
        while time.monotonic() < deadline:
            try:
                msg = P.parse_message(bytes(buf))
            except P.ProtocolError:
                self._parse_failures += 1
                buf.clear()
                msg = None
            if msg is not None:
                del buf[:len(msg.raw)]
                if buf:
                    self._pending += buf
                return msg
            chunk = self.ch.read_response(
                max(30, int((deadline - time.monotonic()) * 1000)))
            if chunk:
                buf += chunk
        if buf:
            self._pending += buf
        return None

    def _hold(self, msg: P.Message) -> None:
        """Remember a message that is not ours, preserving arrival order."""
        self._held.append(msg)

    def pop_held(self, request_id: int) -> P.Message | None:
        """Find a previously held message that belongs to this transaction."""
        for i, msg in enumerate(self._held):
            if msg.request_id == request_id and msg.type not in (
                    P.INDICATE_STATUS_MSG, P.KEEPALIVE_MSG):
                del self._held[i]
                return msg
        return None

    def _handle_indication(self, msg: P.Message) -> None:
        status, length, off = struct.unpack_from("<III", msg.body, 0)
        ev = {"type": "indicate", "status": status,
              "name": P.status_name(status),
              "payload": msg.raw[off:off + length].hex()}
        if ev not in self.events:
            self.events.append(ev)
        if status == P.STATUS_MEDIA_CONNECT:
            self.link_up = True
        elif status == P.STATUS_MEDIA_DISCONNECT:
            self.link_up = False

    def _transact(self, kind: str, request: bytes, request_id: int,
                  request_type: int, oid: int | None = None) -> P.Validation:
        t0 = time.monotonic()
        self.ch.send_command(request)
        rec = TxRecord(kind=kind, request_id=request_id, oid=oid, sent=request)
        deadline = time.monotonic() + self.timeout_ms / 1000.0
        while True:
            if time.monotonic() >= deadline:
                rec.validation = {
                    "accepted": False, "protocol_recognised": False,
                    "request_matched": False, "type_matched": False,
                    "length_valid": False, "status_success": False,
                    "reason": "no response within timeout"}
                rec.elapsed_ms = (time.monotonic() - t0) * 1000
                self.tx.append(rec)
                return P.Validation(reason="no response within timeout")

            # A reply that arrived early and was held for this transaction wins.
            msg = self.pop_held(request_id)
            if msg is None:
                left = max(30, int((deadline - time.monotonic()) * 1000))
                msg = self._recv(left)
            if msg is None:
                continue
            rec.reply_len = len(msg.raw)

            if msg.type == P.KEEPALIVE_MSG:
                # answer it, then keep waiting for our own completion
                self.ch.send_command(P.encode_keepalive_cmplt(msg.request_id))
                self.keepalives += 1
                continue
            if msg.type == P.INDICATE_STATUS_MSG:
                self._handle_indication(msg)
                continue
            if msg.type != P.COMPLETION_OF.get(request_type) or \
                    msg.request_id != request_id:
                # stale, unrelated or wrong type: hold it for a later
                # transaction and keep waiting. Never accept it (R4-03).
                self._hold(msg)
                continue

            v = P.validate_reply(msg, request_type, request_id)
            rec.validation = v.as_dict()
            rec.elapsed_ms = (time.monotonic() - t0) * 1000
            self.tx.append(rec)
            return v

    # -- public API -------------------------------------------------------- #
    def initialize(self, max_transfer_size: int = 0x4000) -> dict:
        rid = self._id()
        req = P.encode_initialize(rid, max_transfer_size)
        v = self._transact("initialize", req, rid, P.INITIALIZE_MSG)
        if not v.accepted:
            raise SessionError(f"INITIALIZE rejected: {v.reason}")
        (status, major, minor, flags, medium, max_pkts, max_xfer, align,
         af_off, af_size) = struct.unpack_from("<IIIIIIIIII", v.message.body, 0)
        self.init = {
            "rndis_major": major, "rndis_minor": minor,
            "device_flags": f"0x{flags:08X}", "medium": medium,
            "medium_name": {0: "802.3", 14: "1394"}.get(medium, str(medium)),
            "max_packets_per_transfer": max_pkts,
            "max_transfer_size": max_xfer, "packet_alignment": align,
            "af_list_offset": af_off, "af_list_size": af_size,
        }
        return self.init

    def query(self, oid: int) -> bytes:
        rid = self._id()
        req = P.encode_query(rid, oid)
        v = self._transact("query", req, rid, P.QUERY_MSG, oid=oid)
        if not v.accepted:
            raise SessionError(f"QUERY {P.oid_name(oid)} rejected: {v.reason}")
        msg = v.message
        status, length, offset, _dev = struct.unpack_from("<IIII", msg.body, 0)
        return msg.raw[offset:offset + length] if length else b""

    def query_u32(self, oid: int) -> int:
        data = self.query(oid)
        if len(data) < 4:
            raise SessionError(f"{P.oid_name(oid)}: expected 4 bytes, got {len(data)}")
        return struct.unpack_from("<I", data, 0)[0]

    def query_mac(self, oid: int = P.OID_802_3_CURRENT_ADDRESS) -> str:
        data = self.query(oid)
        if len(data) < 6:
            raise SessionError(f"{P.oid_name(oid)}: expected 6 bytes, got {len(data)}")
        return ":".join(f"{b:02x}" for b in data[:6])

    def set_oid(self, oid: int, value: bytes) -> None:
        rid = self._id()
        req = P.encode_set(rid, oid, value)
        v = self._transact("set", req, rid, P.SET_MSG, oid=oid)
        if not v.accepted:
            raise SessionError(f"SET {P.oid_name(oid)} rejected: {v.reason}")

    def set_packet_filter(self, bits: int = P.FILTER_DEFAULT) -> None:
        self.set_oid(P.OID_GEN_CURRENT_PACKET_FILTER, struct.pack("<I", bits))

    def reset(self) -> None:
        rid = self._id()
        req = struct.pack("<III", P.RESET_MSG, P.HEADER_LEN, rid)
        v = self._transact("reset", req, rid, P.RESET_MSG)
        self.init = None
        if not v.accepted:
            raise SessionError(f"RESET rejected: {v.reason}")

    def halt(self) -> bool:
        rid = self._id()
        try:
            self.ch.send_command(P.encode_halt(rid))
            self.tx.append(TxRecord(kind="halt", request_id=rid))
            return True
        except Exception:  # noqa: BLE001
            return False

    # -- the facts acceptance needs ---------------------------------------- #
    def probe_facts(self) -> dict:
        """MAC, MTU/frame size, link state — each independently validated."""
        facts: dict = {}
        for label, oid in (("mac", P.OID_802_3_CURRENT_ADDRESS),
                           ("permanent_mac", P.OID_802_3_PERMANENT_ADDRESS)):
            try:
                facts[label] = self.query_mac(oid)
            except Exception as exc:  # noqa: BLE001
                facts[label] = f"error: {exc}"
        for label, oid in (("max_frame_size", P.OID_GEN_MAXIMUM_FRAME_SIZE),
                           ("max_total_size", P.OID_GEN_MAXIMUM_TOTAL_SIZE),
                           ("link_speed", P.OID_GEN_LINK_SPEED),
                           ("media_in_use", P.OID_GEN_MEDIA_IN_USE),
                           ("media_connect", P.OID_GEN_MEDIA_CONNECT_STATUS)):
            try:
                facts[label] = self.query_u32(oid)
            except Exception as exc:  # noqa: BLE001
                facts[label] = f"error: {exc}"
        mfs = facts.get("max_frame_size")
        # MTU is the IP payload budget: frame size minus 14-byte header
        facts["mtu"] = (mfs - 14) if isinstance(mfs, int) and mfs > 14 else None
        return facts

    def poll_events(self, timeout_ms: int = 120) -> list[dict]:
        """Collect INDICATE_STATUS / KEEPALIVE without waiting for a completion."""
        self._drain_events()
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            msg = self._recv(max(30, int((deadline - time.monotonic()) * 1000)))
            if msg is None:
                continue
            if msg.type == P.KEEPALIVE_MSG:
                self.ch.send_command(P.encode_keepalive_cmplt(msg.request_id))
                self.keepalives += 1
                continue
            if msg.type == P.INDICATE_STATUS_MSG:
                self._handle_indication(msg)
                continue
            self._hold(msg)
        return list(self.events)

    def _handle_indication(self, msg: P.Message) -> None:
        status, length, off = struct.unpack_from("<III", msg.body, 0)
        ev = {"type": "indicate", "status": status, "name": P.status_name(status),
              "payload": msg.raw[off:off + length].hex()}
        if ev not in self.events:
            self.events.append(ev)
        if status == P.STATUS_MEDIA_CONNECT:
            self.link_up = True
        elif status == P.STATUS_MEDIA_DISCONNECT:
            self.link_up = False

    def _drain_events(self) -> None:
        pass

    def close(self):
        self.halt()
        try:
            self.ch.close()
        except Exception:  # noqa: BLE001
            pass


class DataPath:
    """Bulk-only PACKET_MSG transport. Cannot send control messages."""

    def __init__(self, backend, in_ep: int = 0x81, out_ep: int = 0x02,
                 alignment: int = 2, max_transfer: int = 0x4000,
                 timeout_ms: int = 1000):
        self.b = backend
        self.in_ep, self.out_ep = in_ep, out_ep
        self.alignment = alignment
        self.max_transfer = max_transfer
        self.timeout_ms = timeout_ms
        self.rx_frames = 0
        self.tx_frames = 0
        self._rxbuf = bytearray()

    def send(self, frame: bytes) -> int:
        msg = P.encode_packet(0x30000000 + self.tx_frames, frame, self.alignment)
        max_frame = max(64, self.max_transfer - P.round_up(P.PACKET_HDR_LEN, self.alignment))
        sent = 0
        for off in range(0, len(msg), max_frame):
            sent += self.b.bulk_out(self.out_ep, msg[off:off + max_frame],
                                    timeout_ms=self.timeout_ms)
        self.tx_frames += 1
        return sent

    def receive(self, timeout_ms: int | None = None) -> bytes | None:
        deadline = time.monotonic() + (timeout_ms or self.timeout_ms) / 1000.0
        while time.monotonic() < deadline:
            try:
                msg = P.parse_message(bytes(self._rxbuf))
            except P.ProtocolError:
                self._rxbuf.clear()
                msg = None
            if msg is not None:
                del self._rxbuf[:len(msg.raw)]
                if msg.type == P.PACKET_MSG:
                    self.rx_frames += 1
                    return msg.parse_packet()
                continue
            chunk = self.b.bulk_in(self.in_ep, 4096, timeout_ms=250)
            if chunk:
                self._rxbuf += chunk
        return None

    def stats(self) -> dict:
        return {"tx_frames": self.tx_frames, "rx_frames": self.rx_frames,
                "pending_bytes": len(self._rxbuf)}
