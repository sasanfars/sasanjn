"""Transport abstraction for the RNDIS channel.

Two concrete transports:
  * SerialTransport  — the real modem, which Windows exposes as a CDC COM port
                       (usbser.sys).  Bulk data is carried by ReadFile/WriteFile.
  * MockTransport    — a scripted device for the automated test suite.

Both speak the same "framed byte stream" contract because the actual USB device
always performs a data transaction (RNDIS message) followed by a status
(completion) interrupt notification, just in a different carrier.
"""
from __future__ import annotations

import abc
import time
from typing import Callable


class Transport(abc.ABC):
    """Framed byte stream with transfer-granular reads."""

    @abc.abstractmethod
    def write(self, data: bytes) -> None: ...

    @abc.abstractmethod
    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        """Return up to max_bytes, or b'' on timeout (never blocks longer)."""

    @abc.abstractmethod
    def close(self) -> None: ...

    # Convenience ---------------------------------------------------------- #
    def drain(self, settle_ms: int = 50) -> None:
        keep = self.read(0x10000, settle_ms)
        while keep:
            keep = self.read(0x10000, settle_ms)


class MockTransport(Transport):
    """In-process loopback with a programmable device model.

    reads delegate to ``device.on_host_write`` which returns the bytes the
    simulated device would put on the wire in response.
    """

    def __init__(self, device, latency_s: float = 0.0):
        self.device = device
        self.latency_s = latency_s
        self._pending = bytearray()
        self.closed = False
        self.write_log: list[bytes] = []

    def write(self, data: bytes) -> None:
        if self.closed:
            raise OSError("transport closed")
        self.write_log.append(bytes(data))
        self._pending += self.device.on_host_write(bytes(data))

    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while not self._pending and time.monotonic() < deadline:
            time.sleep(min(self.latency_s, 0.005))
        if not self._pending:
            return b""
        out = bytes(self._pending[:max_bytes])
        del self._pending[:max_bytes]
        return out

    def inject(self, data: bytes) -> None:
        """Test hook: pretend the device sent data unsolicited."""
        self._pending += data

    def close(self) -> None:
        self.closed = True


def open_serial(port: str, baud: int = 115200) -> Transport:
    """Open a Windows COM port (real modem).  Raises SerialUnavailable if pyserial
    is missing."""
    try:
        import serial  # type: ignore
    except ImportError as exc:  # pragma: no cover - exercised only on Windows
        raise SerialUnavailable(
            "pyserial is not installed: pip install pyserial") from exc
    return _PyserialTransport(serial.Serial(port, baudrate=baud, timeout=0,
                                            write_timeout=5, rtscts=False,
                                            dsrdtr=False))


class SerialUnavailable(RuntimeError):
    pass


class _PyserialTransport(Transport):
    def __init__(self, ser):
        self.ser = ser

    def write(self, data: bytes) -> None:
        self.ser.write(data)
        self.ser.flush()

    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        self.ser.timeout = timeout_ms / 1000.0
        return self.ser.read(max_bytes)

    def close(self) -> None:
        try:
            self.ser.close()
        except Exception:  # noqa: BLE001
            pass


class ReplayTransport(Transport):
    """Replays a captured hex exchange; used to regression-test real captures."""

    def __init__(self, exchanges: list[dict]):
        self.exchanges = exchanges
        self.idx = 0
        self._pending = bytearray()

    def write(self, data: bytes) -> None:
        if self.idx >= len(self.exchanges):
            self._pending += b""
            return
        ex = self.exchanges[self.idx]
        expected = bytes.fromhex(ex["tx"])
        if data != expected:
            raise AssertionError(
                f"exchange {self.idx}: tx mismatch\n  got {data.hex()}\n  exp {expected.hex()}")
        self._pending += bytes.fromhex(ex["rx"])

    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        self.idx += 1
        out = bytes(self._pending[:max_bytes])
        del self._pending[:max_bytes]
        return out

    def close(self) -> None:
        pass


def _unused(_: Callable) -> None:  # keep the typing import meaningful
    pass
