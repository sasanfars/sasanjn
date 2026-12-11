"""User-mode layer-2 bridge: RNDIS transport  <->  TAP-Windows adapter.

This is the component that turns "the modem answers on a COM port" into
"Windows has an extra network interface".  All of it runs in user mode, so no
kernel driver, no test signing and no signature bypass is involved.

Design notes
------------
* One thread per direction, bounded queues, a single writer per sink.
* Frames are validated before they reach the TAP device (size/ethertype), and
  statistics are kept so acceptance evidence can be produced automatically.
* ``--dry-run`` runs the state machine against an in-process simulator so the
  bridge can be exercised on a machine that has neither the modem nor TAP.
"""
from __future__ import annotations

import argparse
import json
import queue
import signal
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import protocol as P
from . import tap

TAP_IOCTL_SET_MEDIA_STATUS = 0x00220006 if sys.platform == "win32" else 0
TAP_IOCTL_GET_VERSION = 0x00360004 if sys.platform == "win32" else 0
TAP_IOCTL_CONFIG_TUN = 0x0022000A if sys.platform == "win32" else 0


@dataclass
class BridgeStats:
    started_at: float = field(default_factory=time.time)
    host_to_modem_frames: int = 0
    modem_to_host_frames: int = 0
    bytes_to_modem: int = 0
    bytes_to_host: int = 0
    dropped: int = 0
    errors: list[str] = field(default_factory=list)
    sha_tx: list[str] = field(default_factory=list)
    sha_rx: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "uptime_s": round(time.time() - self.started_at, 3),
            "host_to_modem_frames": self.host_to_modem_frames,
            "modem_to_host_frames": self.modem_to_host_frames,
            "bytes_to_modem": self.bytes_to_modem,
            "bytes_to_host": self.bytes_to_host,
            "dropped": self.dropped,
            "errors": self.errors[-20:],
            "sha256_tx_first": self.sha_tx[:10],
            "sha256_rx_first": self.sha_rx[:10],
        }


class TapDevice:
    """Minimal TAP-Windows (tap0901) wrapper using only ctypes."""

    def __init__(self, name: str = "tap0901", guid: str | None = None):
        import ctypes
        from ctypes import wintypes
        self._ctypes = ctypes
        self._wintypes = wintypes
        self.overlapped = wintypes.OVERLAPPED()
        h = ctypes.windll.kernel32.CreateEventW(None, True, False, None)
        self.overlapped.hEvent = h
        self.handle = self._open(name, guid)
        if self.handle in (None, wintypes.HANDLE(-1).value):
            raise OSError(f"cannot open TAP adapter {name!r}: {ctypes.GetLastError()}")
        self._set_media(True)

    def _open(self, name: str, guid: str | None):
        ctypes = self._ctypes
        key = (rf"SYSTEM\CurrentControlSet\Control\Class"
               rf"\{{4D36E972-E325-11CE-BFC1-08002BE10318}}")
        comp_id = rf"tap0901" if not guid else rf"tap0901:{guid}"
        advapi = ctypes.windll.advapi32
        kernel = ctypes.windll.kernel32
        hkey = ctypes.c_void_p()
        if advapi.RegOpenKeyExW(advapi.HKEY_LOCAL_MACHINE, key, 0,
                                advapi.KEY_READ, ctypes.byref(hkey)) != 0:
            return None
        try:
            i = 0
            while True:
                sub = ctypes.create_unicode_buffer(256)
                cb = ctypes.c_ulong(256)
                if advapi.RegEnumKeyExW(hkey, i, sub, ctypes.byref(cb), None, None,
                                        None, None) != 0:
                    return None
                i += 1
                comp = self._reg_sz(advapi, hkey, sub.value, "ComponentId")
                if comp is None or not comp.lower().startswith(comp_id.lower()):
                    continue
                net_cfg = self._reg_sz(advapi, hkey, sub.value, "NetCfgInstanceId")
                if not net_cfg:
                    continue
                path = (rf"\\\\.\\Global\\{net_cfg}.tap")
                handle = kernel.CreateFileW(
                    path, 0x80000000 | 0x40000000, 0,
                    None, 3, 0x80, None)          # OPEN_EXISTING, FILE_ATTRIBUTE_SYSTEM
                if handle not in (None, self._wintypes.HANDLE(-1).value):
                    return handle
            return None
        finally:
            advapi.RegCloseKey(hkey)

    @staticmethod
    def _reg_sz(advapi, hkey, sub, value):
        import ctypes
        key = ctypes.c_void_p()
        if advapi.RegOpenKeyExW(hkey, sub, 0, 1, ctypes.byref(key)) != 0:
            return None
        buf = ctypes.create_unicode_buffer(256)
        size = ctypes.c_ulong(512)
        typ = ctypes.c_ulong()
        ok = advapi.RegQueryValueExW(key, value, None, ctypes.byref(typ), buf,
                                     ctypes.byref(size))
        advapi.RegCloseKey(key)
        return buf.value if ok == 0 else None

    def _ioctl(self, code: int, inbuf: bytes, outsize: int = 0) -> bytes:
        import ctypes
        from ctypes import wintypes
        kernel = self._ctypes.windll.kernel32
        inbuf_obj = ctypes.create_string_buffer(inbuf, len(inbuf))
        outbuf = ctypes.create_string_buffer(outsize)
        returned = wintypes.DWORD()
        ok = kernel.DeviceIoControl(self.handle, code, inbuf_obj, len(inbuf),
                                    outbuf if outsize else None, outsize,
                                    ctypes.byref(returned), None)
        if not ok:
            raise OSError(f"DeviceIoControl(0x{code:08X}) failed: {ctypes.GetLastError()}")
        return outbuf.raw

    def _set_media(self, up: bool) -> None:
        self._ioctl(TAP_IOCTL_SET_MEDIA_STATUS, (1 if up else 0).to_bytes(4, "little"), 4)

    def write(self, frame: bytes) -> None:
        import ctypes
        from ctypes import wintypes
        kernel = self._ctypes.windll.kernel32
        written = wintypes.DWORD()
        ok = kernel.WriteFile(self.handle, ctypes.create_string_buffer(frame, len(frame)),
                              len(frame), ctypes.byref(written), None)
        if not ok:
            raise OSError(f"TAP write failed: {ctypes.GetLastError()}")

    def read(self, timeout_ms: int = 200) -> bytes | None:
        import ctypes
        from ctypes import wintypes
        kernel = self._ctypes.windll.kernel32
        buf = ctypes.create_string_buffer(2048)
        read = wintypes.DWORD()
        ok = kernel.ReadFile(self.handle, buf, 2048, ctypes.byref(read),
                             ctypes.byref(self.overlapped))
        if not ok:
            err = ctypes.GetLastError()
            if err == 997:                         # ERROR_IO_PENDING
                kernel.WaitForSingleObject(self.overlapped.hEvent, timeout_ms)
                if kernel.GetOverlappedResult(self.handle, ctypes.byref(self.overlapped),
                                              ctypes.byref(read), False):
                    return buf.raw[:read.value]
                kernel.CancelIoEx(self.handle, ctypes.byref(self.overlapped))
                return None
            return None
        return buf.raw[:read.value]

    def close(self) -> None:
        try:
            self._set_media(False)
        except Exception:  # noqa: BLE001
            pass
        self._ctypes.windll.kernel32.CloseHandle(self.handle)


class MemoryTap:
    """Test double for TapDevice: frames in/out and recorded statistics."""

    def __init__(self, scripted_rx: list[bytes] | None = None):
        self.tx_frames: list[bytes] = []
        self.rx_queue: queue.Queue = queue.Queue()
        for f in scripted_rx or []:
            self.rx_queue.put(f)
        self._pending: bytes | None = None

    def write(self, frame: bytes) -> None:
        self.tx_frames.append(frame)

    def read(self, timeout_ms: int = 200) -> bytes | None:
        try:
            return self.rx_queue.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None

    def close(self) -> None:
        pass


class Bridge:
    def __init__(self, session, tapdev, verbose: bool = False):
        self.session = session
        self.tap = tapdev
        self.verbose = verbose
        self.stats = BridgeStats()
        self.stop_event = threading.Event()
        self._lock = threading.Lock()

    def start(self) -> None:
        threading.Thread(target=self._tap_to_modem, name="tap>modem", daemon=True).start()
        threading.Thread(target=self._modem_to_tap, name="modem>tap", daemon=True).start()

    def _tap_to_modem(self) -> None:
        while not self.stop_event.is_set():
            frame = self.tap.read(200)
            if not frame:
                continue
            ok, why = tap.is_valid_frame(frame)
            if not ok:
                self.stats.dropped += 1
                if self.verbose:
                    self.stats.errors.append(f"drop tx: {why}")
                continue
            try:
                self.session.send_frame(frame)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"tx error: {exc}")
                self.stats.dropped += 1
                continue
            with self._lock:
                self.stats.host_to_modem_frames += 1
                self.stats.bytes_to_modem += len(frame)
                self.stats.sha_tx.append(tap.sha256(frame))

    def _modem_to_tap(self) -> None:
        while not self.stop_event.is_set():
            try:
                frame = self.session.recv_frame(200)
            except P.Timeout:
                continue
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"rx error: {exc}")
                continue
            ok, why = tap.is_valid_frame(frame)
            if not ok:
                self.stats.dropped += 1
                if self.verbose:
                    self.stats.errors.append(f"drop rx: {why}")
                continue
            try:
                self.tap.write(frame)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"tap write error: {exc}")
                continue
            with self._lock:
                self.stats.modem_to_host_frames += 1
                self.stats.bytes_to_host += len(frame)
                self.stats.sha_rx.append(tap.sha256(frame))

    def stop(self, grace_s: float = 0.5) -> dict:
        self.stop_event.set()
        time.sleep(grace_s)
        try:
            self.session.close()
        except Exception:  # noqa: BLE001
            pass
        self.tap.close()
        return self.stats.as_dict()


def probe(port: str | None, args) -> int:
    """Channel-aware diagnosis.

    IMPORTANT: a COM-port probe reaches the RNDIS *data* channel only, and
    INITIALIZE_MSG travels on the *control* channel. A silent COM probe is
    therefore TRANSPORT_UNSUPPORTED, never "the device is not RNDIS". The only
    route that can produce a firmware verdict is --control (UsbDk).
    """
    from . import channels, diag
    from .transport import open_serial
    from .session import RndisSession

    report: dict = {
        "port": port or "simulator",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "channel_analysis": channels.describe(),
    }

    if args.control:
        from .control import ControlUnavailable, UsbDkBackend, probe_control_channel
        try:
            backend = UsbDkBackend()
            backend.capture()
        except ControlUnavailable as exc:
            report["outcome"] = {
                "label": "TRANSPORT_UNSUPPORTED",
                "status": "transport_unsupported",
                "channel": "control",
                "transport": "usbdk",
                "detail": str(exc),
                "proves_firmware_lacks_rndis": False,
            }
            _emit(report, args)
            return 3
        report["outcome"] = probe_control_channel(backend, timeout_ms=args.timeout)
        _emit(report, args)
        return 0 if report["outcome"]["label"] == "CONFIRMED_RNDIS" else 2

    if port:
        tr = open_serial(port, args.baud)
    else:
        from .simulator import SimulatedDevice
        from .transport import MockTransport
        tr = MockTransport(SimulatedDevice())

    session = RndisSession(tr, timeout_ms=args.timeout, verbose=args.verbose)
    try:
        init = session.initialize()
        report["outcome"] = {
            "label": "CONFIRMED_RNDIS", "status": "confirmed", "channel": "data",
            "transport": "com-port (usbser.sys)",
            "detail": "handshake completed on the data channel (simulator or a "
                      "device that answers bulk-only)",
            "proves_firmware_lacks_rndis": False,
            "initialize": {"major": init.major, "minor": init.minor,
                           "medium": init.medium,
                           "max_transfer_size": init.max_transfer_size,
                           "packet_alignment": init.packet_alignment},
        }
        report["facts"] = session.probe()
        rc = 0
    except P.Timeout as exc:
        outcome = diag.classify_com_probe(len("".encode()), b"", True)
        report["outcome"] = outcome.as_dict()
        report["outcome"]["detail"] += f" (transport detail: {exc})"
        rc = 3
    except Exception as exc:  # noqa: BLE001
        report["outcome"] = {
            "label": "INCONCLUSIVE", "status": "inconclusive", "channel": "data",
            "transport": "com-port (usbser.sys)",
            "detail": f"{type(exc).__name__}: {exc}",
            "proves_firmware_lacks_rndis": False,
        }
        rc = 2
    session.halt()
    report.setdefault("environment", diag.enumerate_environment())
    _emit(report, args)
    return rc


def _emit(report: dict, args) -> None:
    text = json.dumps(report, indent=2, ensure_ascii=False)
    print(text)
    if getattr(args, "out", None):
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"\nsaved: {args.out}", file=sys.stderr)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="rndis-bridge",
        description="TD-8817 RNDIS user-mode bridge (no kernel driver, no test signing)")
    ap.add_argument("--port", help="COM port of the modem, e.g. COM7 (omit for simulator)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--timeout", type=int, default=400, help="per-message timeout (ms)")
    ap.add_argument("--tap", default="tap0901", help="TAP-Windows component id")
    ap.add_argument("--tap-guid", default=None)
    ap.add_argument("--probe", action="store_true",
                    help="channel-aware diagnosis (never claims NOT_RNDIS)")
    ap.add_argument("--control", action="store_true",
                    help="use the CONTROL channel via UsbDk (the only way to "
                         "settle the firmware question); requires UsbDk installed")
    ap.add_argument("--env", action="store_true",
                    help="report which transports exist on this machine")
    ap.add_argument("--out", help="write the JSON report here")
    ap.add_argument("--duration", type=int, default=0, help="run bridge for N seconds")
    ap.add_argument("--verbose", action="store_true", default=False)
    args = ap.parse_args(argv)

    if args.env:
        from . import diag
        env = diag.enumerate_environment()
        print(json.dumps(env, indent=2, ensure_ascii=False))
        if args.out:
            Path(args.out).write_text(json.dumps(env, indent=2), encoding="utf-8")
        return 0

    if args.probe or args.control:
        return probe(args.port, args)

    from .transport import open_serial
    from .session import RndisSession
    from .simulator import SimulatedDevice
    from .transport import MockTransport

    if args.port:
        session = RndisSession(open_serial(args.port, args.baud),
                               timeout_ms=args.timeout, verbose=args.verbose)
        tapdev = TapDevice(args.tap, args.tap_guid)
    else:
        sim = SimulatedDevice()
        session = RndisSession(MockTransport(sim), timeout_ms=args.timeout,
                               verbose=args.verbose)
        tapdev = MemoryTap()
    session.initialize()
    session.set_packet_filter(P.FILTER_DIRECTED | P.FILTER_BROADCAST |
                              P.FILTER_ALL_MULTICAST)
    bridge = Bridge(session, tapdev, verbose=args.verbose)
    bridge.start()

    def _stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _stop)
    try:
        if args.duration:
            time.sleep(args.duration)
        else:
            while True:
                time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    stats = bridge.stop()
    print(json.dumps(stats, indent=2))
    if args.out:
        Path(args.out).write_text(json.dumps(stats, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
