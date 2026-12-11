"""Control-channel transport: CDC class requests carried over UsbDk or WinUSB.

This is the only way to perform a real RNDIS handshake against a device that
Windows has already bound to usbser.sys.  It is deliberately separate from
`winserial.py` because it needs a completely different API surface: EP0 class
requests and the interrupt-IN pipe, which a COM handle cannot reach.

Two backends:
  * UsbDkBackend — uses UsbDkHelper.dll through ctypes.  UsbDk detaches the
    device from usbser.sys only while captured and restores it on exit, so the
    serial port comes back by itself.  Nothing here installs UsbDk; if the DLL
    or the service is missing the backend refuses to run with a clear message.
  * MockControlBackend — scripted device for the test suite.

Nothing in this module writes to the device, changes drivers, or needs
elevation beyond what UsbDk itself requires for capture.
"""
from __future__ import annotations

import ctypes
import struct
import sys
import time
from dataclasses import dataclass, field

from . import channels, protocol as P
from .transport import Transport


class ControlUnavailable(RuntimeError):
    """The control channel cannot be reached with the current install."""


# --------------------------------------------------------------------------- #
#  UsbDk ABI (subset).  All entry points come from UsbDkHelper.dll.
# --------------------------------------------------------------------------- #
class USB_DK_DEVICE_ID(ctypes.Structure):
    _fields_ = [("Vid", ctypes.c_uint16), ("Pid", ctypes.c_uint16),
                ("bcdDevice", ctypes.c_uint16)]


class USB_DK_TRANSFER_TYPE:
    CONTROL = 0
    BULK = 1
    INTERRUPT = 2
    ISOCHRONOUS = 3


@dataclass
class UsbDkBackend:
    """Minimal, honest wrapper.  If any symbol is missing we say so and stop."""

    vid: int = 0x12A7
    pid: int = 0x3160
    interface: int = 0
    endpoint_irq: int = 0x83
    endpoint_in: int = 0x81
    endpoint_out: int = 0x02
    dll_path: str = "UsbDkHelper.dll"

    def __post_init__(self):
        if sys.platform != "win32":
            raise ControlUnavailable("UsbDk backend requires Windows")
        try:
            self.dll = ctypes.WinDLL(self.dll_path)
        except OSError as exc:
            raise ControlUnavailable(
                f"UsbDkHelper.dll not found ({exc}). UsbDk is NOT installed. "
                "Installing it is a separate, owner-approved action; nothing "
                "here downloads or installs it.") from exc
        required = ["UsbDk_Initialize", "UsbDk_GetDevicesList", "UsbDk_OpenDevice",
                    "UsbDk_CloseDevice", "UsbDk_ControlTransfer",
                    "UsbDk_InterruptTransfer", "UsbDk_BulkTransfer",
                    "UsbDk_FreeDevicesList"]
        missing = [n for n in required if not hasattr(self.dll, n)]
        if missing:
            raise ControlUnavailable(
                f"UsbDkHelper.dll is present but lacks {missing}; the installed "
                "version does not expose the API this code needs.")
        self.handle = None

    # -- device discovery / capture --------------------------------------- #
    def capture(self):
        if self.dll.UsbDk_Initialize(None, None) != 0:
            raise ControlUnavailable("UsbDk_Initialize failed (service not running?)")
        count = ctypes.c_size_t()
        devices = ctypes.POINTER(ctypes.c_void_p)()
        rc = self.dll.UsbDk_GetDevicesList(ctypes.byref(devices), ctypes.byref(count))
        if rc != 0:
            raise ControlUnavailable(f"UsbDk_GetDevicesList failed: 0x{rc:08X}")
        try:
            for i in range(count.value):
                info = self.dll.UsbDk_GetDeviceInfo(devices[i]) if hasattr(
                    self.dll, "UsbDk_GetDeviceInfo") else None
                if info is None:
                    continue
                # Match on VID/PID; the struct layout differs between UsbDk
                # releases, so we read the two u16 fields the ABI fixes first.
                raw = ctypes.string_at(info, 4)
                vid, pid = struct.unpack("<HH", raw)
                if vid == self.vid and pid == self.pid:
                    handle = ctypes.c_void_p()
                    if self.dll.UsbDk_OpenDevice(devices[i], ctypes.byref(handle)) != 0:
                        raise ControlUnavailable("UsbDk_OpenDevice failed")
                    self.handle = handle
                    return devices[i]
        finally:
            self.dll.UsbDk_FreeDevicesList(devices, count)
        raise ControlUnavailable(
            f"no device {self.vid:04X}:{self.pid:04X} visible to UsbDk; is the "
            "modem plugged in and enumerated?")

    def release(self):
        if self.handle is not None:
            try:
                self.dll.UsbDk_CloseDevice(ctypes.byref(self.handle))
            except Exception:  # noqa: BLE001
                pass
            self.handle = None

    # -- transfers --------------------------------------------------------- #
    def control_in(self, request: int, value: int, index: int, length: int) -> bytes:
        self._require()
        buf = ctypes.create_string_buffer(length)
        transferred = ctypes.c_size_t()
        rc = self.dll.UsbDk_ControlTransfer(self.handle, 0xA1, request, value, index,
                                            buf, length, ctypes.byref(transferred))
        if rc != 0:
            raise OSError(f"control IN failed: 0x{rc:08X}")
        return buf.raw[:transferred.value]

    def control_out(self, request: int, value: int, index: int, data: bytes) -> int:
        self._require()
        transferred = ctypes.c_size_t()
        rc = self.dll.UsbDk_ControlTransfer(self.handle, 0x21, request, value, index,
                                            ctypes.c_char_p(data), len(data),
                                            ctypes.byref(transferred))
        if rc != 0:
            raise OSError(f"control OUT failed: 0x{rc:08X}")
        return transferred.value

    def interrupt_in(self, length: int = 16, timeout_ms: int = 250) -> bytes:
        self._require()
        buf = ctypes.create_string_buffer(length)
        transferred = ctypes.c_size_t()
        rc = self.dll.UsbDk_InterruptTransfer(self.handle, self.endpoint_irq, buf,
                                              length, ctypes.byref(transferred),
                                              timeout_ms)
        if rc != 0:
            return b""
        return buf.raw[:transferred.value]

    def bulk_out(self, data: bytes, timeout_ms: int = 500) -> int:
        self._require()
        transferred = ctypes.c_size_t()
        rc = self.dll.UsbDk_BulkTransfer(self.handle, self.endpoint_out,
                                         ctypes.c_char_p(data), len(data),
                                         ctypes.byref(transferred), timeout_ms)
        if rc != 0:
            raise OSError(f"bulk OUT failed: 0x{rc:08X}")
        return transferred.value

    def bulk_in(self, length: int, timeout_ms: int = 500) -> bytes:
        self._require()
        buf = ctypes.create_string_buffer(length)
        transferred = ctypes.c_size_t()
        rc = self.dll.UsbDk_BulkTransfer(self.handle, self.endpoint_in, buf, length,
                                         ctypes.byref(transferred), timeout_ms)
        if rc != 0:
            return b""
        return buf.raw[:transferred.value]

    def _require(self):
        if self.handle is None:
            raise ControlUnavailable("device not captured; call capture() first")


# --------------------------------------------------------------------------- #
#  Transport adapter so RndisSession can drive the control channel
# --------------------------------------------------------------------------- #
class ControlTransport(Transport):
    """Presents an RNDIS control channel through the Transport contract.

    Outbound: one message -> one SEND_ENCAPSULATED_COMMAND.
    Inbound : poll the interrupt endpoint for RESPONSE_AVAILABLE, then
              GET_ENCAPSULATED_RESPONSE.  The 1-byte 0x00 answer defined by the
              spec is normalised to 'no data'.
    """

    def __init__(self, backend, interface: int = 0, verbose: bool = False):
        self.b = backend
        self.interface = interface
        self.verbose = verbose
        self._pending = bytearray()
        self.log: list[str] = []

    def write(self, data: bytes) -> None:
        self.b.control_out(0x00, 0, self.interface, data)
        if self.verbose:
            self.log.append(f"SEND_ENCAPSULATED_COMMAND {len(data)}B")

    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        if self._pending:
            out = bytes(self._pending[:max_bytes])
            del self._pending[:max_bytes]
            return out
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline:
            note = self.b.interrupt_in(16, max(20, int((deadline - time.monotonic()) * 1000)))
            if len(note) >= 4 and struct.unpack_from("<I", note, 0)[0] == 1:
                resp = self.b.control_in(0x01, 0, self.interface, 0x0400)
                if resp == b"\x00":          # spec-defined "nothing to say"
                    resp = b""
                if self.verbose:
                    self.log.append(f"GET_ENCAPSULATED_RESPONSE {len(resp)}B")
                self._pending += resp
                if self._pending:
                    out = bytes(self._pending[:max_bytes])
                    del self._pending[:max_bytes]
                    return out
        return b""

    def close(self) -> None:
        try:
            self.b.release()
        except Exception:  # noqa: BLE001
            pass


class MockControlBackend:
    """Scripted control-channel device for the test suite."""

    def __init__(self, reply: bytes | None = None, notify: bool = True,
                 reply_one_byte_zero: bool = False):
        self.reply = reply
        self.notify = notify
        self.reply_one_byte_zero = reply_one_byte_zero
        self.sent: list[bytes] = []
        self.captured = False

    def release(self):
        self.captured = False

    def control_out(self, request, value, index, data) -> int:
        self.sent.append(bytes(data))
        return len(data)

    def interrupt_in(self, length=16, timeout_ms=250) -> bytes:
        if self.notify:
            return struct.pack("<II", 1, 0)
        time.sleep(min(timeout_ms, 50) / 1000.0)
        return b""

    def control_in(self, request, value, index, length) -> bytes:
        if self.reply_one_byte_zero:
            return b"\x00"
        return self.reply or b""


# --------------------------------------------------------------------------- #
def probe_control_channel(backend, interface: int = 0,
                          timeout_ms: int = 500) -> dict:
    """The test that can actually settle the firmware question.

    Returns a dict whose 'label' is one of the five taxonomy values.
    """
    from .diag import classify_control_exchange

    tr = ControlTransport(backend, interface=interface, verbose=True)
    request = P.encode_initialize(0x51510001, 0x4000)
    result: dict = {"channel": channels.Channel.CONTROL.value,
                    "transport": type(backend).__name__,
                    "request_hex": request.hex(),
                    "request_len": len(request)}
    received = b""
    try:
        tr.write(request)
        deadline = time.monotonic() + timeout_ms / 1000.0
        while time.monotonic() < deadline and not received:
            received = tr.read(0x1000, max(50, int((deadline - time.monotonic()) * 1000)))
    except OSError as exc:
        outcome = classify_control_exchange(request, b"", type(backend).__name__)
        result.update(outcome.as_dict())
        result["io_error"] = str(exc)
        return result
    finally:
        tr.close()

    outcome = classify_control_exchange(request, received, type(backend).__name__)
    result.update(outcome.as_dict())
    result["received_len"] = len(received)
    return result
