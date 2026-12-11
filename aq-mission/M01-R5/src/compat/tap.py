"""L2 framing helpers for the user-mode bridge.

The bridge moves Ethernet frames from an RNDIS transport to a TAP-Windows
adapter (OpenVPN's tap0901).  TAP-Windows takes 802.3 frames exactly as they
appear on the wire, so no encapsulation is needed — only size checks and the
bookkeeping needed for a deterministic test.
"""
from __future__ import annotations

import hashlib
import struct

BROADCAST = b"\xff" * 6

# Ethernet payload limits
MIN_FRAME = 60
MAX_FRAME = 1514
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806


def frame_kind(frame: bytes) -> str:
    if len(frame) < 14:
        return "truncated"
    ethertype = struct.unpack_from(">H", frame, 12)[0]
    return {ETH_P_IP: "ipv4", ETH_P_ARP: "arp"}.get(ethertype, f"0x{ethertype:04x}")


def is_valid_frame(frame: bytes) -> tuple[bool, str]:
    if len(frame) < MIN_FRAME:
        return False, f"short frame ({len(frame)} < {MIN_FRAME})"
    if len(frame) > MAX_FRAME:
        return False, f"oversize frame ({len(frame)} > {MAX_FRAME})"
    if frame[0] & 0x01 and frame != BROADCAST:
        return True, "multicast"
    return True, "ok"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_arp_request_for(frame: bytes, ip: str) -> bool:
    """True when frame is an ARP request asking for ``ip``."""
    if len(frame) < 42 or frame_kind(frame) != "arp":
        return False
    opcode = struct.unpack_from(">H", frame, 20)[0]
    if opcode != 1:
        return False
    target = ".".join(str(b) for b in frame[38:42])
    return target == ip


def arp_request(mac: bytes, spa: str, tpa: str) -> bytes:
    """Build a minimal ARP request broadcast for a smoke test."""
    def ip_bytes(a: str) -> bytes:
        return bytes(int(x) for x in a.split("."))
    frame = (BROADCAST + mac + struct.pack(">H", ETH_P_ARP) +
             struct.pack(">HHBBH", 1, ETH_P_IP, 6, 4, 1) +
             mac + ip_bytes(spa) + b"\x00" * 6 + ip_bytes(tpa))
    return frame + b"\x00" * max(0, MIN_FRAME - len(frame))


def icmp_echo(mac: bytes, src_mac: bytes, sip: str, dip: str, seq: int = 1,
              payload: bytes = b"aquorimera") -> bytes:
    """Build an Ethernet/IPv4/ICMP echo request (no checksum optimisation)."""
    def ip_bytes(a: str) -> bytes:
        return bytes(int(x) for x in a.split("."))

    icmp = struct.pack(">BBHHH", 8, 0, 0, 0x1234, seq) + payload
    checksum = _ones_complement(icmp)
    icmp = struct.pack(">BBHHH", 8, 0, checksum, 0x1234, seq) + payload

    total_len = 20 + len(icmp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total_len, 0, 0, 64, 1, 0,
                     ip_bytes(sip), ip_bytes(dip))
    ip = ip[:10] + struct.pack(">H", _ones_complement(ip)) + ip[12:]
    frame = mac + src_mac + struct.pack(">H", ETH_P_IP) + ip + icmp
    if len(frame) < MIN_FRAME:
        frame += b"\x00" * (MIN_FRAME - len(frame))
    return frame


def checksum_ok(data: bytes) -> bool:
    """RFC 1071 verification: a correct header sums to zero."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += struct.unpack_from(">H", data, i)[0]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def _ones_complement(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += struct.unpack_from(">H", data, i)[0]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF
