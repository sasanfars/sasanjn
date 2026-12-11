"""RNDIS control channel over UsbDk, corrected for R4-01/R4-03/R4-04.

The control channel is not a byte stream: it is a request/response protocol on
EP0 plus an interrupt notification. This module turns that into the two
operations a session needs:

    send_command(msg)         SEND_ENCAPSULATED_COMMAND (0x21/0x00) on EP0
    await_response(timeout)   wait for RESPONSE_AVAILABLE on the interrupt pipe,
                              then GET_ENCAPSULATED_RESPONSE (0xA1/0x01) on EP0

Everything about *validating* the bytes is in protocol.validate_reply; this
layer never decides that a reply is acceptable, it only transports it.
"""
from __future__ import annotations

import struct
import time

from . import channels, protocol as P


class ControlUnavailable(RuntimeError):
    """The control channel cannot be used on this machine right now."""


# CDC class requests (USB CDC 1.2 §6.2)
SEND_ENCAPSULATED_COMMAND = 0x00
GET_ENCAPSULATED_RESPONSE = 0x01
REQUEST_TYPE_OUT = 0x21 + 0x00       # host->device, class, interface
REQUEST_TYPE_IN = 0xA1 + 0x00        # device->host, class, interface

RESPONSE_AVAILABLE = 0x00000001
GET_RESPONSE_BUFFER = 0x0400         # spec minimum host buffer


class ControlChannel:
    """Binds an RNDIS session to a real UsbDk device."""

    def __init__(self, backend, interface: int = 0, irq_endpoint: int = 0x83,
                 response_endpoint: int = 0x80, verbose: bool = False):
        self.b = backend
        self.interface = interface
        self.irq_endpoint = irq_endpoint
        self.response_endpoint = response_endpoint
        self.verbose = verbose
        self.log: list[str] = []
        self.commands_sent = 0
        self.notifications = 0

    # -- control plane ------------------------------------------------------ #
    def send_command(self, message: bytes) -> int:
        """SEND_ENCAPSULATED_COMMAND. Returns bytes accepted."""
        n = self.b.control_out(REQUEST_TYPE_OUT, SEND_ENCAPSULATED_COMMAND,
                               0x0000, self.interface, message)
        self.commands_sent += 1
        if self.verbose:
            self.log.append(f"tx {P.NAMES.get(struct.unpack_from('<I', message, 0)[0], '?')}"
                            f" {len(message)}B")
        return n

    def read_response(self, timeout_ms: int = 500) -> bytes:
        """Poll the notification endpoint, then GET_ENCAPSULATED_RESPONSE."""
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            left = max(20, int((deadline - time.monotonic()) * 1000))
            note = self.b.interrupt_in(self.irq_endpoint, 16, min(left, 250))
            if len(note) >= 4:
                kind = struct.unpack_from("<I", note, 0)[0]
                if kind == RESPONSE_AVAILABLE:
                    self.notifications += 1
                    data = self.b.control_in(REQUEST_TYPE_IN,
                                             GET_ENCAPSULATED_RESPONSE,
                                             0x0000, self.interface,
                                             GET_RESPONSE_BUFFER)
                    # The spec permits a one-byte 0x00 meaning "nothing to say".
                    if data == b"\x00":
                        return b""
                    if self.verbose:
                        self.log.append(f"rx {len(data)}B")
                    return data
        return b""

    def close(self):
        self.b.close()


# --------------------------------------------------------------------------- #
#  Test double: a scripted control channel with NO kernel involvement
# --------------------------------------------------------------------------- #
class MockUsbDkBackend:
    """Stands in for UsbDkBackend in the test suite.

    It records exactly what R4 found defective so the regressions can assert on
    it: which symbol set was required, how the setup packet was framed, whether
    a reply was tied to its request.
    """

    def __init__(self, devices=None, replies: list[bytes] | None = None,
                 notify: bool = True, one_byte_zero: bool = False):
        self.devices = devices or []
        self.replies = list(replies or [])
        self.notify = notify
        self.one_byte_zero = one_byte_zero
        self.sent: list[bytes] = []
        self.closed = False
        self.captured = False
        self.stop_called = False
        self.control_outs: list[dict] = []
        self.control_ins: list[dict] = []

    # enumeration / redirect
    def list_devices(self):
        return list(self.devices)

    def find(self, vid, pid):
        return [d for d in self.devices if d.vid == vid and d.pid == pid]

    def start_redirect(self, device):
        self.captured = True

    def stop_redirect(self):
        self.stop_called = True
        self.captured = False
        return True

    # EP0
    def control_out(self, request_type, request, value, index, data, timeout_ms=1000):
        self.sent.append(bytes(data))
        self.control_outs.append({"request_type": request_type, "request": request,
                                  "value": value, "index": index,
                                  "length": len(data)})
        return len(data)

    def control_in(self, request_type, request, value, index, length, timeout_ms=1000):
        self.control_ins.append({"request_type": request_type, "request": request,
                                 "index": index, "length": length})
        if self.one_byte_zero:
            return b"\x00"
        return self.replies.pop(0) if self.replies else b""

    def interrupt_in(self, endpoint, length=16, timeout_ms=500):
        if self.notify:
            return struct.pack("<II", RESPONSE_AVAILABLE, 0)
        time.sleep(min(timeout_ms, 40) / 1000.0)
        return b""

    def bulk_in(self, endpoint, length, timeout_ms=1000):
        return b""

    def bulk_out(self, endpoint, data, timeout_ms=1000):
        return len(data)

    def close(self):
        self.closed = True
        self.stop_called = True
        return {"stopped_redirect": True, "dangling_events": 0}


# --------------------------------------------------------------------------- #
def probe_control_channel(backend, interface: int = 0, timeout_ms: int = 600,
                          request_id: int = 0x51510001) -> dict:
    """The one operation that can settle the firmware question.

    Returns the raw exchange plus the validation facts. It deliberately does not
    turn the result into a single word: the caller decides, from
    protocol_recognised / request_matched / status_success.
    """
    ch = ControlChannel(backend, interface=interface, verbose=True)
    request = P.encode_initialize(request_id, 0x4000)
    out: dict = {
        "channel": channels.Channel.CONTROL.value,
        "backend": type(backend).__name__,
        "request_id": f"0x{request_id:08X}",
        "request_hex": request.hex(),
    }
    try:
        ch.send_command(request)
    except Exception as exc:  # noqa: BLE001
        out.update({"stage": "send", "error": f"{type(exc).__name__}: {exc}",
                    "protocol_recognised": False, "request_matched": False,
                    "type_matched": False, "length_valid": False,
                    "status_success": False, "accepted": False})
        return out

    raw = b""
    try:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline and not raw:
            raw = ch.read_response(max(50, int((deadline - time.monotonic()) * 1000)))
    except Exception as exc:  # noqa: BLE001
        out.update({"stage": "read", "error": f"{type(exc).__name__}: {exc}"})
        raw = b""

    out["response_len"] = len(raw)
    out["response_hex"] = raw[:64].hex()
    if not raw:
        out.update({"stage": "no-response", "protocol_recognised": False,
                    "request_matched": False, "type_matched": False,
                    "length_valid": False, "status_success": False,
                    "accepted": False,
                    "reason": "control channel accepted the request but no "
                              "RESPONSE_AVAILABLE arrived within the timeout"})
        return out

    try:
        msg = P.parse_message(raw)
    except P.ProtocolError as exc:
        out.update({"stage": "parse", "protocol_recognised": False,
                    "request_matched": False, "type_matched": False,
                    "length_valid": False, "status_success": False,
                    "accepted": False, "reason": f"unparseable: {exc}"})
        return out
    if msg is None:
        out.update({"stage": "parse", "protocol_recognised": False,
                    "request_matched": False, "type_matched": False,
                    "length_valid": False, "status_success": False,
                    "accepted": False, "reason": "truncated message"})
        return out

    v = P.validate_reply(msg, P.INITIALIZE_MSG, request_id)
    out.update({"stage": "validated"})
    out.update(v.as_dict())
    if v.accepted:
        body = msg.body
        (status, major, minor, flags, medium, max_pkts, max_xfer, align,
         af_off, af_size) = struct.unpack_from("<IIIIIIIIII", body, 0)
        out["initialize"] = {
            "rndis_major": major, "rndis_minor": minor,
            "device_flags": f"0x{flags:08X}", "medium": medium,
            "max_packets_per_transfer": max_pkts,
            "max_transfer_size": max_xfer, "packet_alignment": align,
            "af_list_offset": af_off, "af_list_size": af_size,
        }
    return out
