"""RNDIS host session: handshake, OID queries, packet TX/RX, keepalive.

Used identically against the real modem (SerialTransport) and the simulator.
"""
from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field

from . import protocol as P
from .transport import Transport


@dataclass
class SessionStats:
    tx_messages: int = 0
    rx_messages: int = 0
    tx_frames: int = 0
    rx_frames: int = 0
    keepalives: int = 0
    resets: int = 0
    log: list[str] = field(default_factory=list)

    def note(self, line: str) -> None:
        self.log.append(line)


class RndisSession:
    def __init__(self, transport: Transport, request_id: int = 0x0A0A0000,
                 timeout_ms: int = 400, verbose: bool = False):
        self.t = transport
        self.outstanding = request_id
        self.timeout_ms = timeout_ms
        self.verbose = verbose
        self.stats = SessionStats()
        self.init: P.InitializeResult | None = None
        self.events: list[dict] = []
        self._rxbuf = bytearray()
        self._held: list[P.Message] = []
        self.link_up: bool | None = None

    # -- plumbing ---------------------------------------------------------- #
    def next_id(self) -> int:
        self.outstanding += 1
        return self.outstanding

    def _send(self, message: bytes) -> None:
        # The device rejects messages larger than what it advertised in
        # MaxTransferSize during INITIALIZE_CMPLT, so honour it.
        chunk = 0x10000 if self.init is None else (self.init.max_transfer_size or 0x10000)
        for part in P.split_transfers(message, chunk):
            self.t.write(part)
        self.stats.tx_messages += 1
        if self.verbose:
            self.stats.note(f"TX {(message[0:4].hex())} len={len(message)}")

    def _recv_message(self, timeout_ms: int | None = None) -> P.Message:
        # TCP-style stream reassembly: bytes belonging to the *next* message must
        # survive the return, otherwise pipelined traffic is silently dropped.
        if self._held:
            return self._held.pop(0)
        buf = self._rxbuf
        deadline = time.monotonic() + (timeout_ms or self.timeout_ms) / 1000.0
        while True:
            msg = P.parse_message(bytes(buf))
            if msg is not None:
                del buf[:len(msg.raw)]
                self.stats.rx_messages += 1
                return msg
            left = deadline - time.monotonic()
            if left <= 0:
                raise P.Timeout(
                    f"timeout waiting for RNDIS message (have {len(buf)} bytes: "
                    f"{bytes(buf[:32]).hex() or 'nothing'})")
            chunk = self.t.read(0x10000, max(1, int(left * 1000)))
            if chunk:
                buf += chunk

    def _transact(self, message: bytes, expect: int, tolerate_keepalive: bool = True) -> P.Message:
        rid = struct.unpack_from("<I", message, 8)[0]
        self._send(message)
        deadline = time.monotonic() + self.timeout_ms / 1000.0
        while True:
            msg = self._recv_message(max(1, int((deadline - time.monotonic()) * 1000)))
            if msg.request_id != rid and msg.type != P.PACKET_MSG:
                # INDICATE_STATUS / KEEPALIVE may arrive unsolicited on the same
                # channel; acknowledge keepalives and keep looking for our reply.
                if msg.type == P.KEEPALIVE_MSG:
                    self.t.write(P.encode_keepalive_cmplt(msg.request_id))
                    self.stats.keepalives += 1
                    continue
                if tolerate_keepalive:
                    self._held.append(msg)
                    continue
            if msg.type != expect:
                raise P.RndisError(f"unexpected {msg.name} while waiting for "
                                   f"{P.NAMES.get(expect, hex(expect))}")
            return msg

    # -- public API -------------------------------------------------------- #
    def initialize(self, max_transfer_size: int = 0x4000) -> P.InitializeResult:
        rid = self.next_id()
        msg = self._transact(P.encode_initialize(rid, max_transfer_size), P.INITIALIZE_CMPLT)
        res = msg.parse_initialize_cmplt()
        if res.status != P.STATUS_SUCCESS:
            raise P.RndisError(f"INITIALIZE failed: {P.status_name(res.status)}")
        self.init = res
        self.stats.note(f"initialized: RNDIS {res.major}.{res.minor} medium={res.media_name} "
                        f"max_xfer={res.max_transfer_size} max_pkts={res.max_packets_per_transfer} "
                        f"align=2^{res.packet_alignment}")
        return res

    def query(self, oid: int) -> P.QueryResult:
        rid = self.next_id()
        msg = self._transact(P.encode_query(rid, oid), P.QUERY_CMPLT)
        res = msg.parse_query_cmplt(oid)
        if res.status != P.STATUS_SUCCESS:
            raise P.RndisError(f"QUERY {P.oid_name(oid)} failed: {P.status_name(res.status)}")
        return res

    def query_uint32(self, oid: int) -> int:
        return self.query(oid).as_uint32()

    def set_oid(self, oid: int, value: bytes) -> int:
        rid = self.next_id()
        msg = self._transact(P.encode_set(rid, oid, value), P.SET_CMPLT)
        return msg.parse_set_cmplt()

    def set_packet_filter(self, bits: int = P.FILTER_DEFAULT) -> int:
        return self.set_oid(P.OID_GEN_CURRENT_PACKET_FILTER, struct.pack("<I", bits))

    def reset(self) -> int:
        rid = self.next_id()
        msg = self._transact(struct.pack("<III", P.RESET_MSG, P.HEADER_LEN, rid), P.RESET_CMPLT)
        self.stats.resets += 1
        self.init = None
        return struct.unpack_from("<I", msg.body, 0)[0]

    def halt(self) -> None:
        rid = self.next_id()
        self._send(P.encode_halt(rid))

    def send_frame(self, frame: bytes) -> None:
        align = self.init.packet_alignment if self.init else 2
        chunk = self.init.max_transfer_size if self.init else 0x10000
        # Never exceed the negotiated transfer size: split at frame level.
        max_frame = max(64, chunk - P.round_up(P.PACKET_HDR_LEN, align))
        for off in range(0, len(frame), max_frame):
            part = frame[off:off + max_frame]
            rid = self.next_id()
            self._send(P.encode_packet(rid, part, align))
            self.stats.tx_frames += 1

    def recv_frame(self, timeout_ms: int | None = None) -> bytes:
        before = self.stats.keepalives
        while True:
            msg = self._recv_message(timeout_ms)
            if msg.type == P.PACKET_MSG:
                self.stats.rx_frames += 1
                return msg.parse_packet()
            if msg.type == P.KEEPALIVE_MSG:
                self.t.write(P.encode_keepalive_cmplt(msg.request_id))
                self.stats.keepalives += 1
                continue
            if msg.type == P.INDICATE_STATUS_MSG:
                status, length, off = struct.unpack_from("<III", msg.body, 0)
                self.events.append({"type": "indicate", "status": status,
                                    "name": P.status_name(status),
                                    "payload": msg.raw[off:off + length].hex()})
                if status == P.STATUS_MEDIA_CONNECT:
                    self.link_up = True
                elif status == P.STATUS_MEDIA_DISCONNECT:
                    self.link_up = False
                continue
            if self.stats.keepalives != before:
                continue
            self.stats.note(f"ignored {msg.name} while waiting for data")

    def close(self) -> None:
        try:
            self.halt()
        except Exception:  # noqa: BLE001 - best effort
            pass
        self.t.close()

    # -- higher level helpers ---------------------------------------------- #
    def probe(self) -> dict:
        """Collect the facts needed to tell RNDIS from CDC-ECM/ACM/serial."""
        facts: dict = {}
        facts["initialize"] = {
            "major": self.init.major, "minor": self.init.minor,
            "medium": self.init.media_name,
            "device_flags": f"0x{self.init.device_flags:08X}",
            "max_transfer_size": self.init.max_transfer_size,
            "packet_alignment": self.init.packet_alignment,
        }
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
            supported = self.query(P.OID_GEN_SUPPORTED_LIST).data
            facts["supported_oid_count"] = len(supported) // 4
        except P.RndisError as exc:
            facts["supported_oid_count"] = f"error: {exc}"
        facts["supported_oids"] = None
        return facts

    def roundtrip_test(self, payload: bytes, timeout_ms: int = 1200) -> dict:
        """Send an Ethernet frame and report what (if anything) comes back.

        On a real modem the reply will not be an echo of our payload; the point
        of this call is that the device accepted an 802.3 frame, raised no
        error and produced traffic, which is the minimum evidence of a working
        data path.  Anything echoed back is reported verbatim for the operator.
        """
        self.send_frame(payload)
        received = []
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            try:
                received.append(bytes(self.recv_frame(max(50, int(
                    (deadline - time.monotonic()) * 1000)))))
            except P.Timeout:
                break
        return {
            "sent_len": len(payload),
            "sent_sha256": _sha256(payload),
            "received_frames": [len(r) for r in received],
            "echo": any(r == payload for r in received),
            "received_sha256": [_sha256(r) for r in received],
        }


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()
