"""The complete data path: ControlSession (EP0)  +  DataPath (bulk)  +  TAP.

R4-04 requirement: connect the corrected control-channel transport to the actual
network bridge, and never initialise over COM7.

Structure
---------
    UsbDkBackend ── ControlChannel ── ControlSession   (INITIALIZE/OID/filter)
                 └─ DataPath                            (PACKET_MSG frames)
                                └── Bridge ── TapDevice (dedicated adapter)

The COM port does not appear anywhere in this module. A session can only be
created from a redirected UsbDk device.
"""
from __future__ import annotations

import hashlib
import json
import queue
import threading
import time
from dataclasses import dataclass, field

from . import protocol as P
from .session import ControlSession, DataPath, SessionError

MIN_FRAME, MAX_FRAME = 60, 1514


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def valid_frame(frame: bytes) -> tuple[bool, str]:
    if len(frame) < MIN_FRAME:
        return False, f"runt ({len(frame)} < {MIN_FRAME})"
    if len(frame) > MAX_FRAME:
        return False, f"oversize ({len(frame)} > {MAX_FRAME})"
    return True, "ok"


@dataclass
class BridgeStats:
    started: float = field(default_factory=time.time)
    to_modem_frames: int = 0
    from_modem_frames: int = 0
    bytes_to_modem: int = 0
    bytes_from_modem: int = 0
    dropped: int = 0
    errors: list = field(default_factory=list)
    sha_tx: list = field(default_factory=list)
    sha_rx: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "uptime_s": round(time.time() - self.started, 3),
            "to_modem_frames": self.to_modem_frames,
            "from_modem_frames": self.from_modem_frames,
            "bytes_to_modem": self.bytes_to_modem,
            "bytes_from_modem": self.bytes_from_modem,
            "dropped": self.dropped,
            "errors": self.errors[-20:],
            "sha256_tx_first": self.sha_tx[:8],
            "sha256_rx_first": self.sha_rx[:8],
        }


class Bridge:
    def __init__(self, data: DataPath, tap, verbose: bool = False):
        self.data = data
        self.tap = tap
        self.verbose = verbose
        self.stats = BridgeStats()
        self.stop_event = threading.Event()
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._threads = [
            threading.Thread(target=self._tap_to_modem, name="tap>usb", daemon=True),
            threading.Thread(target=self._modem_to_tap, name="usb>tap", daemon=True),
        ]
        for t in self._threads:
            t.start()

    def _tap_to_modem(self) -> None:
        while not self.stop_event.is_set():
            try:
                frame = self.tap.read(200)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"tap read: {exc}")
                time.sleep(0.05)
                continue
            if not frame:
                continue
            ok, why = valid_frame(frame)
            if not ok:
                self.stats.dropped += 1
                if self.verbose:
                    self.stats.errors.append(f"drop tx: {why}")
                continue
            try:
                self.data.send(frame)
            except Exception as exc:  # noqa: BLE001
                self.stats.dropped += 1
                self.stats.errors.append(f"usb send: {exc}")
                continue
            self.stats.to_modem_frames += 1
            self.stats.bytes_to_modem += len(frame)
            self.stats.sha_tx.append(sha256(frame))

    def _modem_to_tap(self) -> None:
        while not self.stop_event.is_set():
            try:
                frame = self.data.receive(200)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"usb recv: {exc}")
                continue
            if not frame:
                continue
            ok, why = valid_frame(frame)
            if not ok:
                self.stats.dropped += 1
                if self.verbose:
                    self.stats.errors.append(f"drop rx: {why}")
                continue
            try:
                self.tap.write(frame)
            except Exception as exc:  # noqa: BLE001
                self.stats.errors.append(f"tap write: {exc}")
                continue
            self.stats.from_modem_frames += 1
            self.stats.bytes_from_modem += len(frame)
            self.stats.sha_rx.append(sha256(frame))

    def stop(self, grace_s: float = 0.4) -> dict:
        self.stop_event.set()
        for t in self._threads:
            t.join(timeout=grace_s)
        return self.stats.as_dict()


# --------------------------------------------------------------------------- #
#  Session factory — the only sanctioned way to bring a link up
# --------------------------------------------------------------------------- #
def open_session(vid: int = 0x12A7, pid: int = 0x3160, interface: int = 0,
                 irq_endpoint: int = 0x83, in_ep: int = 0x81, out_ep: int = 0x02,
                 timeout_ms: int = 800, verbose: bool = False):
    """Enumerate, capture exactly one device, initialise over EP0.

    Returns (backend, session, data, facts). The caller owns the backend and
    must call backend.close() in a finally block — see tools/acceptance.py.
    """
    from .control import ControlChannel
    from .usbdk import UsbDkBackend

    backend = UsbDkBackend(verbose=verbose)
    try:
        devices = backend.find(vid, pid)
        if not devices:
            raise SessionError(
                f"UsbDk sees no device {vid:04X}:{pid:04X}. Plug the modem in and "
                "confirm it enumerates; nothing else in this path can proceed.")
        target = devices[0]
        backend.start_redirect(target)

        session = ControlSession(
            ControlChannel(backend, interface=interface, irq_endpoint=irq_endpoint,
                           verbose=verbose),
            timeout_ms=timeout_ms, verbose=verbose)
        init = session.initialize()
        facts = {"device": target.as_dict(), "initialize": init}
        facts.update(session.probe_facts())
        data = DataPath(backend, in_ep=in_ep, out_ep=out_ep,
                        alignment=init["packet_alignment"],
                        max_transfer=init["max_transfer_size"],
                        timeout_ms=timeout_ms)
        return backend, session, data, facts
    except Exception:
        backend.close()
        raise
