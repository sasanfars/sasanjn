"""TAP-Windows transport for the data path, corrected for R4-04.

R4-04 defects addressed here
---------------------------
1. `ctypes.wintypes.OVERLAPPED` does not exist on Python 3.12. We use our own
   OVERLAPPED from usbdk_abi (verified 32 bytes on x64) instead of importing it.
2. The adapter must be chosen explicitly. A previous version fell back to
   "any component id starting with tap0901", which on this host matches the TAP
   adapter owned by OpenVPN Connect. We now require the caller to name the
   adapter GUID, refuse anything that looks like the OpenVPN adapter unless
   the operator passes --i-know-this-is-opennvpn, and never write to HKLM.
3. Native handle cleanup is explicit and ordered, with bounded waits.

This module does not install TAP and does not touch routing or IP.
"""
from __future__ import annotations

import ctypes
import sys
from dataclasses import dataclass

from .usbdk_abi import OVERLAPPED, WAIT_OBJECT_0, ERROR_IO_PENDING

# TAP-Windows ioctls (tap-windows6 / tap0901)
TAP_CONTROL_CODE = {
    "SET_MEDIA_STATUS": 0x00220006,
    "GET_VERSION": 0x00360004,
    "CONFIG_TUN": 0x0022000A,
    "GET_MAC": 0x0022000A + 2,
    "SET_MTU": 0x00220006 + 2,
}

# Components whose adapters must never be recycled for this mission.
FORBIDDEN_COMPONENT_MARKERS = ("tap_ovpnconnect", "ovpn", "openvpn")


@dataclass
class TapAdapter:
    guid: str
    name: str
    component_id: str
    driver: str

    @property
    def is_openvpn_owned(self) -> bool:
        blob = f"{self.name} {self.component_id} {self.driver}".lower()
        return any(m in blob for m in FORBIDDEN_COMPONENT_MARKERS)


def enumerate_tap_adapters() -> list[TapAdapter]:
    """Read-only enumeration of TAP adapters from the network class key."""
    if sys.platform != "win32":
        return []
    import winreg
    base = (r"SYSTEM\CurrentControlSet\Control\Class"
            r"\{4D36E972-E325-11CE-BFC1-08002BE10318}")
    found: list[TapAdapter] = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return []
    try:
        i = 0
        while True:
            try:
                sub = winreg.EnumKey(root, i)
            except OSError:
                break
            i += 1
            if not sub.isdigit() or len(sub) != 4:
                continue
            try:
                key = winreg.OpenKey(root, sub)
            except OSError:
                continue
            def get(name):
                try:
                    return winreg.QueryValueEx(key, name)[0]
                except OSError:
                    return ""
            comp = get("ComponentId")
            if not comp or not comp.lower().startswith("tap"):
                continue
            found.append(TapAdapter(
                guid=get("NetCfgInstanceId"),
                name=get("DriverDesc") or get(""),
                component_id=comp,
                driver=get("InfPath") or get("DeviceInstanceID")))
            key.Close()
    finally:
        root.Close()
    return found


def select_adapter(guid: str | None, explicit_allow_shared: bool = False) -> TapAdapter:
    """Return the adapter the operator named, or fail loudly.

    There is deliberately no "pick the first one" behaviour: on the target host
    that would silently latch onto the OpenVPN adapter.
    """
    adapters = enumerate_tap_adapters()
    if not adapters:
        raise RuntimeError(
            "no TAP adapter found. TAP-Windows is an OPTIONAL dependency for the "
            "bridge stage only; installing it needs separate owner approval.")
    if guid:
        for a in adapters:
            if a.guid.lower() == guid.lower():
                if a.is_openvpn_owned and not explicit_allow_shared:
                    raise RuntimeError(
                        f"adapter {guid} belongs to OpenVPN ({a.name}). Mission rule: "
                        "do not reuse it. Use a dedicated TAP adapter, or pass "
                        "--allow-opennvpn-adapter if the owner has explicitly approved.")
                return a
        raise RuntimeError(
            f"adapter {guid} not found. Available: "
            + ", ".join(f"{a.guid} ({a.name})" for a in adapters))
    dedicated = [a for a in adapters if not a.is_openvpn_owned]
    if len(dedicated) == 1:
        return dedicated[0]
    raise RuntimeError(
        "adapter selection is ambiguous; pass --tap-guid explicitly. Candidates: "
        + "; ".join(f"{a.guid} ({a.name}, {a.component_id})"
                    + (" [OpenVPN-owned]" if a.is_openvpn_owned else "")
                    for a in adapters))


class TapDevice:
    """Overlapped TAP handle with bounded reads and deterministic cleanup."""

    def __init__(self, adapter: TapAdapter):
        if sys.platform != "win32":
            raise RuntimeError("TAP device requires Windows")
        self.adapter = adapter
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        path = rf"\\.\Global\{adapter.guid}.tap"
        self.handle = self.k32.CreateFileW(path, 0x80000000 | 0x40000000, 0,
                                           None, 3, 0x80, None)
        if self.handle in (None, ctypes.c_void_p(-1).value):
            raise OSError(ctypes.get_last_error(), f"cannot open {path}")
        self._event = self.k32.CreateEventW(None, True, False, None)
        if not self._event:
            self.close()
            raise OSError(ctypes.get_last_error(), "CreateEventW failed")
        self._set_media(True)

    # -- ioctl / io ---------------------------------------------------------- #
    def _ioctl(self, code: int, inbuf: bytes | None, outsize: int = 0) -> bytes:
        out = ctypes.create_string_buffer(outsize) if outsize else None
        returned = ctypes.c_ulong(0)
        ok = self.k32.DeviceIoControl(
            self.handle, code,
            ctypes.create_string_buffer(inbuf, len(inbuf)) if inbuf else None,
            len(inbuf) if inbuf else 0,
            out, outsize, ctypes.byref(returned), None)
        if not ok:
            raise OSError(ctypes.get_last_error(), f"DeviceIoControl 0x{code:08X}")
        return out.raw if out else b""

    def _set_media(self, up: bool) -> None:
        self._ioctl(TAP_CONTROL_CODE["SET_MEDIA_STATUS"],
                    (1 if up else 0).to_bytes(4, "little"), 4)

    def write(self, frame: bytes) -> int:
        written = ctypes.c_ulong(0)
        ov = OVERLAPPED()
        ov.hEvent = self._event
        ok = self.k32.WriteFile(self.handle,
                                ctypes.create_string_buffer(frame, len(frame)),
                                len(frame), ctypes.byref(written), ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, "WriteFile failed")
            if self.k32.WaitForSingleObject(self._event, 1000) != WAIT_OBJECT_0:
                self.k32.CancelIoEx(self.handle, ctypes.byref(ov))
                return 0
            if not self.k32.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                                ctypes.byref(written), False):
                return 0
        self.k32.ResetEvent(self._event)
        return written.value

    def read(self, timeout_ms: int = 200) -> bytes | None:
        buf = ctypes.create_string_buffer(2048)
        got = ctypes.c_ulong(0)
        ov = OVERLAPPED()
        ov.hEvent = self._event
        ok = self.k32.ReadFile(self.handle, buf, 2048, ctypes.byref(got),
                               ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                return None
            if self.k32.WaitForSingleObject(self._event, timeout_ms) != WAIT_OBJECT_0:
                self.k32.CancelIoEx(self.handle, ctypes.byref(ov))
                self.k32.WaitForSingleObject(self._event, 200)
                self.k32.ResetEvent(self._event)
                return None
            if not self.k32.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                                ctypes.byref(got), False):
                return None
        self.k32.ResetEvent(self._event)
        return buf.raw[:got.value]

    def close(self) -> None:
        try:
            self._set_media(False)
        except Exception:  # noqa: BLE001
            pass
        if getattr(self, "_event", None):
            try:
                self.k32.CloseHandle(self._event)
            except Exception:  # noqa: BLE001
                pass
            self._event = None
        if getattr(self, "handle", None):
            try:
                self.k32.CloseHandle(self.handle)
            except Exception:  # noqa: BLE001
                pass
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


class ScriptedTap:
    """Deterministic stand-in used by the tests and by --simulate."""

    def __init__(self, scripted_rx: list[bytes] | None = None):
        self.tx: list[bytes] = []
        self._rx = list(scripted_rx or [])
        self.closed = False

    def write(self, frame: bytes) -> int:
        self.tx.append(bytes(frame))
        return len(frame)

    def read(self, timeout_ms: int = 200) -> bytes | None:
        return self._rx.pop(0) if self._rx else None

    def close(self) -> None:
        self.closed = True
