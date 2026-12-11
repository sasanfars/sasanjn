r"""Npcap-based USB capture: passively record the RNDIS exchange on the wire.

Purpose
-------
The decisive unknown left by R2 is behavioural, not structural: does the TD-8817
firmware actually implement RNDIS, and how does it respond to
REMOTE_NDIS_INITIALIZE_MSG?  A byte-level capture of the bulk pipe answers that
without guessing.

This module uses Npcap's "USBPcap" compatible capture (npcap installs a \\.\npcap
device; USBPcap likewise provides \.\USBPcap1).  Both are *optional third-party
tools* — the report states clearly that installing either is a separate decision,
that Npcap free-mode is redistributable but USBPcap is GPL, and that nothing here
downloads them automatically.

If neither is present the module degrades to "unavailable" with an explicit
message, and the operator falls back to the bulk-pipe probe, which is documented as 
"""
from __future__ import annotations

import ctypes
import sys

# USB 2.0 packet types inside USBPcap headers (USBPcap 1.x spec)
USBPcap_PACKET_TYPE_HEADER = 0x01
USBPcap_PACKET_TYPE_SUBMIT = 0x02
USBPcap_PACKET_TYPE_COMPLETE = 0x03
USBPcap_PACKET_TYPE_CONFIG = 0x04


def available() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "USB capture requires Windows"
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    for dev in (r"\\.\USBPcap1", r"\\.\npcap"):
        h = k.CreateFileW(dev, 0x80000000 | 0x40000000, 3, None, 3, 0, None)
        if h not in (None, ctypes.c_void_p(-1).value):
            k.CloseHandle(h)
            return True, f"capture device available: {dev}"
    return False, ("no USBPcap/npcap device found — USB capture is OPTIONAL; "
                   "use --probe over the COM port instead")


def describe_plan(device_port: int = 5) -> dict:
    """The exact capture recipe the operator follows (no automation needed)."""
    return {
        "tool": "USBPcapCMD (ships with Wireshark) or Npcap's USBPcap equivalent",
        "install_decision": "SEPARATE owner decision — nothing here downloads it",
        "steps": [
            "1. Plug the modem's USB cable into the SAME hub port used before "
            f"(hub port {device_port}) and note the root hub.",
            "2. Run: USBPcapCMD.exe -d " + "\\\\." + "\\" + "USBPcap1 -o capture.pcap "
            "-A --devices <root-hub-port>",
            "3. While capturing, unplug/replug the modem, then run probe.py --port COM7.",
            "4. Stop with Ctrl-C. Send capture.pcap back for offline dissection.",
        ],
        "what_proves_what": {
            "an INITIALIZE_CMPLT on the bulk IN endpoint": "firmware speaks RNDIS",
            "no response and a stall/timeout": "firmware implements only a "
                                               "serial command interpreter",
            "device re-enumerates into a different descriptor set": "a second "
            "USB personality exists (mode switch)",
        },
        "privacy_note": "the capture contains all bulk traffic on that pipe; a "
                        "PPP/ATM session on the modem would expose lines"
                        " (no credentials — this modem has no PPPoE auth in bridge mode).",
    }


class UsbCapture:
    """Thin wrapper over a USBPcap handle; yields (endpoint, direction, bytes)."""

    def __init__(self, device_path: str = r"\\.\USBPcap1"):
        if sys.platform != "win32":
            raise OSError("Windows only")
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.handle = self.k.CreateFileW(device_path, 0x80000000 | 0x40000000,
                                         3, None, 3, 0, None)
        if self.handle in (None, ctypes.c_void_p(-1).value):
            raise OSError(ctypes.get_last_error(), f"cannot open {device_path}")

    def read_packet(self) -> bytes | None:
        buf = ctypes.create_string_buffer(65536)
        got = ctypes.c_ulong()
        ok = self.k.ReadFile(self.handle, buf, 65536, ctypes.byref(got), None)
        if not ok or got.value == 0:
            return None
        return buf.raw[:got.value]

    def close(self) -> None:
        try:
            self.k.CloseHandle(self.handle)
        except Exception:  # noqa: BLE001
            pass


def summarise_bulk_payloads(pcap: bytes) -> list[dict]:
    """Very small pcap parser: returns USB bulk transfers that look like RNDIS.

    This deliberately does not try to be a full USBPcap decoder.  It extracts
    packets, filters them by size and reports any that begin with a plausible
    RNDIS message type — which is exactly the evidence R3 needs.
    """
    import struct
    if len(pcap) < 24:
        return []
    magic = pcap[:4]
    # Microsecond and nanosecond variants; the two orders of each magic word
    # cover big- and little-endian writers.
    if magic == b"\xd4\xc3\xb2\xa1" or magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4" or magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        return []
    out: list[dict] = []
    off = 24
    plausible = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
    while off + 16 <= len(pcap):
        ts_s, ts_u, incl, orig = struct.unpack_from(endian + "IIII", pcap, off)
        off += 16
        data = pcap[off:off + incl]
        off += incl
        if len(data) < 32:
            continue
        # USBPcap header: 0x01 header, then irpId, status, function, info,
        # bus, device, endpoint, transfer, dataLength ...
        if data[0] != USBPcap_PACKET_TYPE_HEADER:
            continue
        try:
            hdr_len = struct.unpack_from("<H", data, 2)[0]
        except struct.error:
            continue
        if not (27 <= hdr_len <= 64) or len(data) < hdr_len:
            continue
        payload = data[hdr_len:]
        if len(payload) < 4:
            continue
        mtype = struct.unpack_from("<I", payload, 0)[0]
        if mtype in plausible:
            out.append({"type": f"0x{mtype:08X}", "len": len(payload),
                        "hex": payload[:64].hex()})
    return out
