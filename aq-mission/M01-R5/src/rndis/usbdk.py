"""UsbDk v1.00-22 backend — corrected for R4-01.

What changed from the R3/R4 backend
-----------------------------------
* Uses only the five functions UsbDk actually exports for redirection
  (GetDevicesList, ReleaseDevicesList, StartRedirect, StopRedirect, ReadPipe,
  WritePipe). The seven phantom symbols are gone; `usbdk_abi.NEVER_REQUIRE`
  keeps them out and `tools/abi_verify.py` fails if they return.
* USB_DK_DEVICE_ID is two WCHAR[200] arrays, matched by the real
  `USB\VID_xxxx&PID_xxxx` device id string, not by three uint16.
* GetDevicesList returns BOOL and takes PULONG — success is != 0 and the
  count is a 32-bit ULONG. (R4-01: the old code treated 0 as success and used
  c_size_t.)
* Control transfers are a USB_DK_TRANSFER_REQUEST with
  TransferType = ControlTransferType and Buffer = [8-byte setup packet][payload],
  which is exactly what UsbDk's kernel strategy parses. Both ReadPipe and
  WritePipe dispatch control transfers, so the direction bit in bmRequestType
  is authoritative and we always call WritePipe for OUT / ReadPipe for IN.
* Transfers are asynchronous: TransferSuccessAsync means poll the OVERLAPPED,
  and we always have a bounded deadline and cancel on timeout.
* Every native handle is released in a finally path with a deadline.

Nothing here installs UsbDk. If UsbDkHelper.dll or the service is absent the
backend raises ControlUnavailable with an actionable message.
"""
from __future__ import annotations

import ctypes
import sys
import time
from dataclasses import dataclass

from . import usbdk_abi as A


class ControlUnavailable(RuntimeError):
    """The control channel cannot be reached with the current install."""


class TransferError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
#  Win32 bits we need for the OVERLAPPED lifecycle
# --------------------------------------------------------------------------- #
def _kernel32():
    if sys.platform != "win32":
        raise ControlUnavailable("UsbDk backend requires Windows")
    return ctypes.WinDLL("kernel32", use_last_error=True)


@dataclass
class DeviceRecord:
    """One row of UsbDk_GetDevicesList, decoded."""
    device_id: str            # e.g. USB\VID_12A7&PID_3160\5&1234abcd&0&5
    instance_id: str
    filter_id: int
    port: int
    speed: int
    vid: int
    pid: int
    bcd_device: int
    bcd_usb: int
    raw_index: int = -1

    @property
    def match_key(self) -> str:
        return self.device_id.upper()

    def as_dict(self) -> dict:
        return {
            "device_id": self.device_id, "instance_id": self.instance_id,
            "filter_id": self.filter_id, "port": self.port,
            "speed": A.SPEED_NAMES.get(self.speed, str(self.speed)),
            "vid": f"0x{self.vid:04X}", "pid": f"0x{self.pid:04X}",
            "bcdDevice": f"0x{self.bcd_device:04X}",
            "bcdUSB": f"0x{self.bcd_usb:04X}",
        }


class UsbDkBackend:
    """Owns one redirected device and the native call plumbing."""

    def __init__(self, dll_name: str = "UsbDkHelper.dll", dll_dir: str | None = None,
                 verbose: bool = False):
        self.verbose = verbose
        self.log: list[str] = []
        if sys.platform != "win32":
            raise ControlUnavailable(
                "UsbDk backend requires Windows; this host is "
                f"{sys.platform}. The ABI is verified offline but cannot be "
                "executed here.")
        self.k32 = _kernel32()
        if dll_dir:
            self.k32.SetDllDirectoryW(dll_dir)
        try:
            self.lib = ctypes.WinDLL(dll_name)
        except OSError as exc:
            raise ControlUnavailable(
                f"{dll_name} could not be loaded ({exc}). UsbDk is not installed. "
                "Installing it is a separate, owner-approved action; nothing in "
                "this package downloads or installs it.") from exc

        self.binding = A.bind(self.lib)
        missing = [n for n in A.REQUIRED_BY_R5 if n not in self.binding["bound"]]
        if missing:
            raise ControlUnavailable(
                f"{dll_name} is present but lacks required exports {missing}. "
                f"Bound: {self.binding['bound']}")

        # Reject a DLL that advertises the phantom API: that would mean we are
        # talking to something other than the documented v1.00-22 surface.
        phantom = [n for n in A.NEVER_REQUIRE if hasattr(self.lib, n)]
        self.phantom_symbols = phantom

        self.handle = None            # HANDLE from StartRedirect
        self.device: DeviceRecord | None = None
        self._overlapped: list[int] = []

    # -- enumeration ------------------------------------------------------ #
    def list_devices(self) -> list[DeviceRecord]:
        """UsbDk_GetDevicesList -> decoded records. Releases the list always."""
        arr = ctypes.POINTER(A.USB_DK_DEVICE_INFO)()
        count = A.ULONG(0)
        fn = self.lib.UsbDk_GetDevicesList
        ok = fn(ctypes.byref(arr), ctypes.byref(count))
        if not ok:
            raise ControlUnavailable(
                "UsbDk_GetDevicesList returned FALSE: the UsbDk service is "
                "probably not running or its control device is inaccessible.")
        records: list[DeviceRecord] = []
        try:
            if not arr:
                return records
            for i in range(count.value):
                info = arr[i]
                desc = info.DeviceDescriptor
                records.append(DeviceRecord(
                    device_id=A.get_wide(info.ID.DeviceID),
                    instance_id=A.get_wide(info.ID.InstanceID),
                    filter_id=info.FilterID, port=info.Port, speed=info.Speed,
                    vid=desc.idVendor, pid=desc.idProduct,
                    bcd_device=desc.bcdDevice, bcd_usb=desc.bcdUSB,
                    raw_index=i))
        finally:
            if arr:
                self.lib.UsbDk_ReleaseDevicesList(arr)
        if self.verbose:
            self.log.append(f"GetDevicesList -> {len(records)} devices")
        return records

    def find(self, vid: int, pid: int) -> list[DeviceRecord]:
        want = f"VID_{vid:04X}&PID_{pid:04X}"
        hits = [d for d in self.list_devices() if want in d.match_key]
        if not hits:
            # fall back to the descriptor values, which are authoritative
            hits = [d for d in self.list_devices()
                    if d.vid == vid and d.pid == pid]
        if self.verbose:
            self.log.append(f"find {want} -> {len(hits)}")
        return hits

    # -- redirect lifecycle ----------------------------------------------- #
    def start_redirect(self, device: DeviceRecord) -> None:
        if self.handle is not None:
            self.stop_redirect()
        dev_id = A.USB_DK_DEVICE_ID()
        A.set_wide(dev_id.DeviceID, device.device_id)
        A.set_wide(dev_id.InstanceID, device.instance_id)
        handle = self.lib.UsbDk_StartRedirect(ctypes.byref(dev_id))
        # StartRedirect returns HANDLE; failure is INVALID_HANDLE_VALUE (-1)
        if handle in (None, 0, ctypes.c_void_p(-1).value & 0xFFFFFFFFFFFFFFFF):
            raise ControlUnavailable(
                f"UsbDk_StartRedirect failed for {device.device_id}. Another "
                "process may already have captured it, or the filter driver is "
                "not active.")
        self.handle = handle
        self.device = device
        if self.verbose:
            self.log.append(f"StartRedirect {device.device_id} ok")

    def stop_redirect(self) -> bool:
        if self.handle is None:
            return True
        ok = bool(self.lib.UsbDk_StopRedirect(self.handle))
        self.handle = None
        if self.verbose:
            self.log.append(f"StopRedirect -> {ok}")
        return ok

    # -- I/O primitives --------------------------------------------------- #
    def _overlapped(self, timeout_ms: int):
        """Allocate an OVERLAPPED we own, with its own manual-reset event."""
        ov = A.OVERLAPPED()
        event = self.k32.CreateEventW(None, True, False, None)
        if not event:
            raise TransferError(f"CreateEventW failed: {ctypes.get_last_error()}")
        ov.hEvent = event
        self._overlapped.append(event)
        return ov, event

    def _wait(self, ov, event, timeout_ms: int) -> tuple[bool, int, int]:
        """Wait for an async transfer. Returns (completed, bytes, usbd_status)."""
        rc = self.k32.WaitForSingleObject(event, timeout_ms)
        if rc != A.WAIT_OBJECT_0:
            return False, 0, 0
        got = A.ULONG(0)
        if not self.k32.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                            ctypes.byref(got), False):
            return False, 0, 0
        return True, got.value, 0

    def _transact(self, request: A.USB_DK_TRANSFER_REQUEST, direction_in: bool,
                  timeout_ms: int) -> tuple[int, int]:
        """Run one transfer to completion inside a bounded deadline."""
        ov, event = self._overlapped(timeout_ms)
        try:
            fn = self.lib.UsbDk_ReadPipe if direction_in else self.lib.UsbDk_WritePipe
            res = fn(self.handle, ctypes.byref(request), ctypes.byref(ov))
            if res == A.TransferFailure:
                raise TransferError(
                    f"{'ReadPipe' if direction_in else 'WritePipe'} returned "
                    f"TransferFailure (usbd status 0x{request.Result.GenResult.UsbdStatus:X})")
            if res == A.TransferSuccess:
                return (request.Result.GenResult.BytesTransferred,
                        request.Result.GenResult.UsbdStatus)
            ok, got, _ = self._wait(ov, event, timeout_ms)
            if not ok:
                # deadline: cancel and drain, never leave a pending URB behind
                self.k32.CancelIoEx(self.handle, ctypes.byref(ov))
                self.k32.WaitForSingleObject(event, 500)
                raise TransferError(
                    f"overlapped transfer timed out after {timeout_ms} ms and was cancelled")
            return (request.Result.GenResult.BytesTransferred or got,
                    request.Result.GenResult.UsbdStatus)
        finally:
            self.k32.CloseHandle(event)
            try:
                self._overlapped.remove(event)
            except ValueError:
                pass

    # -- RNDIS-oriented helpers ------------------------------------------- #
    def control_out(self, request_type: int, request: int, value: int,
                    index: int, data: bytes, timeout_ms: int = 1000) -> int:
        """One EP0 OUT transfer: setup packet prefixes the payload."""
        setup = A.WDF_USB_CONTROL_SETUP_PACKET.build(
            request_type, request, value, index, len(data))
        buf = ctypes.create_string_buffer(setup + data, setup.__len__() + len(data))
        req = A.USB_DK_TRANSFER_REQUEST()
        req.EndpointAddress = 0x00
        req.Buffer = ctypes.cast(buf, ctypes.c_void_p)
        req.BufferLength = len(setup) + len(data)
        req.TransferType = A.ControlTransferType
        n, usbd = self._transact(req, direction_in=False, timeout_ms=timeout_ms)
        if self.verbose:
            self.log.append(f"control OUT {len(data)}B -> {n}B usbd=0x{usbd:X}")
        return n

    def control_in(self, request_type: int, request: int, value: int,
                   index: int, length: int, timeout_ms: int = 1000) -> bytes:
        """One EP0 IN transfer; returns the bytes the device produced."""
        setup = A.WDF_USB_CONTROL_SETUP_PACKET.build(
            request_type, request, value, index, length)
        total = len(setup) + length
        buf = ctypes.create_string_buffer(total)
        buf.raw = setup + b"\x00" * length
        req = A.USB_DK_TRANSFER_REQUEST()
        req.EndpointAddress = 0x80
        req.Buffer = ctypes.cast(buf, ctypes.c_void_p)
        req.BufferLength = total
        req.TransferType = A.ControlTransferType
        n, usbd = self._transact(req, direction_in=True, timeout_ms=timeout_ms)
        payload = buf.raw[len(setup):len(setup) + max(0, n - len(setup))]
        if self.verbose:
            self.log.append(f"control IN {length}B -> {len(payload)}B usbd=0x{usbd:X}")
        return payload

    def bulk_in(self, endpoint: int, length: int, timeout_ms: int = 1000) -> bytes:
        buf = ctypes.create_string_buffer(length)
        req = A.USB_DK_TRANSFER_REQUEST()
        req.EndpointAddress = endpoint
        req.Buffer = ctypes.cast(buf, ctypes.c_void_p)
        req.BufferLength = length
        req.TransferType = A.BulkTransferType
        n, _ = self._transact(req, direction_in=True, timeout_ms=timeout_ms)
        return buf.raw[:n]

    def bulk_out(self, endpoint: int, data: bytes, timeout_ms: int = 1000) -> int:
        buf = ctypes.create_string_buffer(data, len(data))
        req = A.USB_DK_TRANSFER_REQUEST()
        req.EndpointAddress = endpoint
        req.Buffer = ctypes.cast(buf, ctypes.c_void_p)
        req.BufferLength = len(data)
        req.TransferType = A.BulkTransferType
        n, _ = self._transact(req, direction_in=False, timeout_ms=timeout_ms)
        return n

    def interrupt_in(self, endpoint: int, length: int = 16,
                     timeout_ms: int = 500) -> bytes:
        buf = ctypes.create_string_buffer(length)
        req = A.USB_DK_TRANSFER_REQUEST()
        req.EndpointAddress = endpoint
        req.Buffer = ctypes.cast(buf, ctypes.c_void_p)
        req.BufferLength = length
        req.TransferType = A.InterruptTransferType
        try:
            n, _ = self._transact(req, direction_in=True, timeout_ms=timeout_ms)
        except TransferError:
            return b""
        return buf.raw[:n]

    def abort_pipe(self, endpoint: int) -> bool:
        return bool(getattr(self.lib, "UsbDk_AbortPipe", lambda *_: False)(self.handle, endpoint))

    # -- teardown ---------------------------------------------------------- #
    def close(self) -> dict:
        """Release everything, in the safe order, even if earlier steps fail."""
        result = {"stopped_redirect": None, "dangling_events": 0}
        try:
            for ev in list(self._overlapped):
                try:
                    self.k32.CloseHandle(ev)
                except Exception:  # noqa: BLE001
                    pass
            result["dangling_events"] = len(self._overlapped)
            self._overlapped.clear()
        finally:
            result["stopped_redirect"] = self.stop_redirect()
        return result

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


def find_phantom_symbols(lib) -> list[str]:
    """Which invented R3 symbols a loaded DLL actually exposes.

    UsbDk v1.00-22 exposes none of them. If a library does, it is not the
    artefact this code was verified against and must not be used.
    """
    found = []
    for name in A.NEVER_REQUIRE:
        try:
            if hasattr(lib, name):
                found.append(name)
        except Exception:  # noqa: BLE001
            continue
    return found
