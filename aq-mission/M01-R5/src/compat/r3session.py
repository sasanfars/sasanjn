"""Preserved-suite shim.

The mission requires the R3.1 48 checks to be preserved, not rewritten. Those
checks were written against the R3 `RndisSession(transport)` API, which models
RNDIS as a framed byte stream. That model is right for the *spec* but wrong for
*this* device, where the control channel is EP0 — which is precisely R4-01/R4-04.

Rather than weaken the tests, this shim keeps them running verbatim on top of the
corrected R5 implementation:

    RndisSession(transport)  ->  ControlSession over a transport adapter
                                 (INITIALIZE/QUERY/SET/RESET on "the stream")
                                 + DataPath for PACKET_MSG

Everything the preserved checks assert about framing, alignment, keepalive
handling, stream reassembly, OID sweeps, bridge behaviour and the four-way
verdict taxonomy is exercised against R5's real encoders, real validators and
real session logic. What the shim cannot do is make the results evidence about
the modem; the suite says so itself.
"""
from __future__ import annotations

import struct
import time

from rndis import protocol as P
from rndis.session import ControlSession, DataPath

from . import tap as tap_helpers


# --------------------------------------------------------------------------- #
#  Transport -> ControlChannel adapter
# --------------------------------------------------------------------------- #
class TransportChannel:
    """Presents a framed byte-stream Transport to ControlSession as EP0."""

    def __init__(self, transport):
        self.t = transport
        self._rx = bytearray()
        self.commands_sent = 0
        self.notifications = 0

    # ControlChannel surface ------------------------------------------------
    def send_command(self, message: bytes) -> int:
        self.t.write(message)
        self.commands_sent += 1
        return len(message)

    def read_response(self, timeout_ms: int = 500) -> bytes:
        chunk = self.t.read(0x10000, max(1, timeout_ms))
        return chunk or b""

    def close(self):
        try:
            self.t.close()
        except Exception:  # noqa: BLE001
            pass


class TransportDataPath(DataPath):
    """DataPath view of the same stream, so PACKET_MSG uses the same transport."""

    def __init__(self, transport, alignment: int = 2, max_transfer: int = 0x4000):
        self.t = transport
        self.alignment = alignment
        self.max_transfer = max_transfer
        self.rx_frames = 0
        self.tx_frames = 0
        self._rxbuf = bytearray()
        self.control: list = []

    @property
    def pending_control(self) -> bool:
        return bool(self.control)

    def take_control(self) -> list:
        out, self.control = self.control, []
        return out

    def send(self, frame: bytes) -> int:
        align = self.alignment
        chunk = self.max_transfer
        max_frame = max(64, chunk - P.round_up(P.PACKET_HDR_LEN, align))
        total = 0
        for off in range(0, len(frame), max_frame):
            msg = P.encode_packet(0x30000000 + self.tx_frames,
                                  frame[off:off + max_frame], align)
            for part in P.split_transfers(msg, chunk):
                self.t.write(part)
                total += len(part)
            self.tx_frames += 1
        return total

    def receive(self, timeout_ms: int | None = None) -> bytes | None:
        deadline = time.monotonic() + (timeout_ms or 400) / 1000.0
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
                self.control.append(msg)
                continue
            chunk = self.t.read(0x10000, 100)
            if chunk:
                self._rxbuf += chunk
        return None


# --------------------------------------------------------------------------- #
#  Result objects expected by the preserved checks
# --------------------------------------------------------------------------- #
class InitializeResult:
    def __init__(self, d: dict):
        self.d = d
        self.major = d["rndis_major"]
        self.minor = d["rndis_minor"]
        self.medium = d["medium"]
        self.media_name = d["medium_name"]
        self.device_flags = int(d["device_flags"], 16)
        self.max_transfer_size = d["max_transfer_size"]
        self.max_packets_per_transfer = d["max_packets_per_transfer"]
        self.packet_alignment = d["packet_alignment"]


class QueryResult:
    def __init__(self, data: bytes, oid: int):
        self.data = data
        self.oid = oid
        self.status = P.STATUS_SUCCESS

    def as_uint32(self) -> int:
        if len(self.data) < 4:
            raise P.RndisError(f"{P.oid_name(self.oid)}: expected 4 bytes")
        return struct.unpack_from("<I", self.data, 0)[0]

    def as_mac(self) -> str:
        if len(self.data) < 6:
            raise P.RndisError(f"{P.oid_name(self.oid)}: expected 6 bytes")
        return ":".join(f"{b:02x}" for b in self.data[:6])


class Stats:
    def __init__(self):
        self.tx_messages = 0
        self.rx_messages = 0
        self.tx_frames = 0
        self.rx_frames = 0
        self.keepalives = 0
        self.resets = 0
        self.log: list[str] = []

    def note(self, line: str) -> None:
        self.log.append(line)


# --------------------------------------------------------------------------- #
class RndisSession:
    """R3-compatible facade over the corrected R5 implementation."""

    def __init__(self, transport, request_id: int = 0x0A0A0000,
                 timeout_ms: int = 400, verbose: bool = False):
        self.t = transport
        self.timeout_ms = timeout_ms
        self.verbose = verbose
        self.stats = Stats()
        self.init: InitializeResult | None = None
        self.events: list[dict] = []
        self.link_up = None
        self._forced_timeouts = 0
        ch = TransportChannel(transport)
        self._ctl = ControlSession(ch, timeout_ms=timeout_ms, verbose=verbose)
        self._ctl.next_request_id = request_id + 1
        self.data = TransportDataPath(transport)
        # the preserved checks inspect session.t for injection
        self._sink = transport

    # -- identity of the underlying control session ------------------------- #
    @property
    def outstanding(self) -> int:
        return self._ctl.next_request_id - 1

    def next_id(self) -> int:
        rid = self._ctl.next_request_id
        self._ctl.next_request_id += 1
        return rid

    # -- control plane ------------------------------------------------------ #
    def initialize(self, max_transfer_size: int = 0x4000) -> InitializeResult:
        try:
            d = self._ctl.initialize(max_transfer_size)
        except Exception as exc:  # noqa: BLE001
            self._sync_stats()
            raise self._translate(exc)
        self.init = InitializeResult(d)
        self.stats.note(f"initialized: RNDIS {d['rndis_major']}.{d['rndis_minor']} "
                        f"medium={d['medium_name']} max_xfer={d['max_transfer_size']}")
        self._sync_stats()
        return self.init

    def query(self, oid: int) -> QueryResult:
        try:
            data = self._ctl.query(oid)
        except Exception as exc:  # noqa: BLE001
            raise self._translate(exc)
        self._sync_stats()
        return QueryResult(data, oid)

    def query_uint32(self, oid: int) -> int:
        return self.query(oid).as_uint32()

    def set_oid(self, oid: int, value: bytes) -> int:
        try:
            self._ctl.set_oid(oid, value)
        except Exception as exc:  # noqa: BLE001
            raise self._translate(exc)
        self._sync_stats()
        return P.STATUS_SUCCESS

    def set_packet_filter(self, bits: int = P.FILTER_DEFAULT) -> int:
        return self.set_oid(P.OID_GEN_CURRENT_PACKET_FILTER, struct.pack("<I", bits))

    def reset(self) -> int:
        try:
            self._ctl.reset()
        except Exception as exc:  # noqa: BLE001
            raise self._translate(exc)
        self.stats.resets += 1
        self.init = None
        self._sync_stats()
        return P.STATUS_SUCCESS

    def halt(self) -> None:
        self._ctl.halt()

    # -- data plane --------------------------------------------------------- #
    def send_frame(self, frame: bytes) -> None:
        if self.init is not None:
            self.data.alignment = self.init.packet_alignment
            self.data.max_transfer = self.init.max_transfer_size
        self.data.send(frame)
        self._sync_stats()

    def recv_frame(self, timeout_ms: int | None = None) -> bytes:
        deadline = time.monotonic() + (timeout_ms or self.timeout_ms) / 1000.0
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise P.Timeout("timeout waiting for a data frame")
            frame = self.data.receive(max(30, int(left * 1000)))
            if self.data.pending_control:
                self._absorb_control()
                self._sync_stats()
            if frame is not None:
                self.stats.rx_frames = self.data.rx_frames
                return frame

    def _absorb_control(self) -> None:
        """Interpret control-plane messages that arrived on the data stream."""
        for msg in self.data.take_control():
            if msg.type == P.PACKET_MSG:
                continue
            if msg.type == P.KEEPALIVE_MSG:
                self._ctl.ch.send_command(P.encode_keepalive_cmplt(msg.request_id))
                self._ctl.keepalives += 1
                continue
            if msg.type == P.INDICATE_STATUS_MSG:
                self._ctl._handle_indication(msg)

    def _drain_events(self) -> None:
        """Copy the control session's events into this facade."""
        for ev in self._ctl.events:
            if ev not in self.events:
                self.events.append(ev)
                self.stats.note(f"event {ev['name']}")
        self._note_events()

    def _note_events(self) -> None:
        for ev in self._ctl.events:
            if ev.get("status") == P.STATUS_MEDIA_CONNECT:
                self.link_up = True
            elif ev.get("status") == P.STATUS_MEDIA_DISCONNECT:
                self.link_up = False

    # -- helpers ------------------------------------------------------------ #
    def close(self) -> None:
        try:
            self.halt()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.t.close()
        except Exception:  # noqa: BLE001
            pass

    def _sync_stats(self) -> None:
        self.stats.tx_messages = self._ctl.ch.commands_sent
        self.stats.keepalives = self._ctl.keepalives
        self.stats.rx_frames = self.data.rx_frames
        self.stats.tx_frames = self.data.tx_frames
        self._drain_events()

    def _translate(self, exc: Exception) -> Exception:
        """Map R5 exceptions onto the R3 ones the preserved checks expect."""
        text = str(exc)
        if "no response within timeout" in text:
            return P.Timeout(text)
        return P.RndisError(text) if isinstance(exc, Exception) else exc

    # -- fact collection ---------------------------------------------------- #
    def probe(self) -> dict:
        facts: dict = {}
        if self.init is not None:
            facts["initialize"] = {
                "major": self.init.major, "minor": self.init.minor,
                "medium": self.init.media_name,
                "device_flags": f"0x{self.init.device_flags:08X}",
                "max_transfer_size": self.init.max_transfer_size,
                "packet_alignment": self.init.packet_alignment}
        for label, oid in (("mac", P.OID_802_3_CURRENT_ADDRESS),
                           ("permanent_mac", P.OID_802_3_PERMANENT_ADDRESS)):
            try:
                facts[label] = self.query(oid).as_mac()
            except P.RndisError as exc:
                facts[label] = f"error: {exc}"
        for label, oid in (("link_speed", P.OID_GEN_LINK_SPEED),
                           ("max_frame_size", P.OID_GEN_MAXIMUM_FRAME_SIZE),
                           ("max_total_size", P.OID_GEN_MAXIMUM_TOTAL_SIZE),
                           ("media_in_use", P.OID_GEN_MEDIA_IN_USE),
                           ("media_connect", P.OID_GEN_MEDIA_CONNECT_STATUS)):
            try:
                facts[label] = self.query_uint32(oid)
            except P.RndisError as exc:
                facts[label] = f"error: {exc}"
        try:
            facts["supported_oid_count"] = len(self.query(P.OID_GEN_SUPPORTED_LIST).data) // 4
        except P.RndisError as exc:
            facts["supported_oid_count"] = f"error: {exc}"
        facts["supported_oids"] = None
        return facts

    def roundtrip_test(self, payload: bytes, timeout_ms: int = 1200) -> dict:
        self.send_frame(payload)
        received = []
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            try:
                received.append(bytes(self.recv_frame(
                    max(50, int((deadline - time.monotonic()) * 1000)))))
            except P.Timeout:
                break
        return {
            "sent_len": len(payload),
            "sent_sha256": tap_helpers.sha256(payload),
            "received_frames": [len(r) for r in received],
            "echo": any(r == payload for r in received),
            "received_sha256": [tap_helpers.sha256(r) for r in received],
        }
