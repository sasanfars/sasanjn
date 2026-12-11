"""Zero-dependency Windows COM port transport (ctypes only).

Why this exists: the project forbids downloading untrusted executables and we
cannot rely on pip being available on the owner's workstation.  `pyserial` would
be a convenient shortcut, but a pure ctypes Win32 layer means the whole stack
runs on a clean Windows 10 install with only the stock python.org interpreter.

Only three Win32 calls are needed: CreateFileW, SetCommState and overlapped
ReadFile/WriteFile — usbser.sys exposes the modem's bulk endpoints through
exactly this interface.
"""
from __future__ import annotations

import ctypes
import sys
import time
from ctypes import wintypes

from .transport import Transport, SerialUnavailable

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
FILE_FLAG_OVERLAPPED = 0x40000000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
ERROR_IO_PENDING = 997
INFINITE = 0xFFFFFFFF


class DCB(ctypes.Structure):
    _fields_ = [
        ("DCBlength", wintypes.DWORD), ("BaudRate", wintypes.DWORD),
        ("fBinary", wintypes.DWORD, 1), ("fParity", wintypes.DWORD, 1),
        ("fOutxCtsFlow", wintypes.DWORD, 1), ("fOutxDsrFlow", wintypes.DWORD, 1),
        ("fDtrControl", wintypes.DWORD, 2), ("fDsrSensitivity", wintypes.DWORD, 1),
        ("fTXContinueOnXoff", wintypes.DWORD, 1), ("fOutX", wintypes.DWORD, 1),
        ("fInX", wintypes.DWORD, 1), ("fErrorChar", wintypes.DWORD, 1),
        ("fNull", wintypes.DWORD, 1), ("fRtsControl", wintypes.DWORD, 2),
        ("fAbortOnError", wintypes.DWORD, 1), ("fDummy2", wintypes.DWORD, 17),
        ("wReserved", wintypes.WORD), ("XonLim", wintypes.WORD),
        ("XoffLim", wintypes.WORD), ("ByteSize", wintypes.BYTE),
        ("Parity", wintypes.BYTE), ("StopBits", wintypes.BYTE),
        ("XonChar", ctypes.c_char), ("XoffChar", ctypes.c_char),
        ("ErrorChar", ctypes.c_char), ("EofChar", ctypes.c_char),
        ("EvtChar", ctypes.c_char), ("wReserved1", wintypes.WORD),
    ]


class COMMTIMEOUTS(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in (
        "ReadIntervalTimeout", "ReadTotalTimeoutMultiplier", "ReadTotalTimeoutConstant",
        "WriteTotalTimeoutMultiplier", "WriteTotalTimeoutConstant")]


def _k32():
    if sys.platform != "win32":
        raise SerialUnavailable("win32 serial transport requires Windows")
    return ctypes.WinDLL("kernel32", use_last_error=True)


class Win32Serial(Transport):
    """Overlapped COM port with bounded reads (timeout honoured exactly)."""

    def __init__(self, port: str, baud: int = 115200):
        self.k = _k32()
        self.handle = self.k.CreateFileW(port, GENERIC_READ | GENERIC_WRITE,
                                        0, None, OPEN_EXISTING,
                                        FILE_FLAG_OVERLAPPED, None)
        if self.handle in (None, INVALID_HANDLE_VALUE):
            raise OSError(ctypes.get_last_error(), f"cannot open {port}")
        dcb = DCB()
        dcb.DCBlength = ctypes.sizeof(DCB)
        if not self.k.GetCommState(self.handle, ctypes.byref(dcb)):
            raise OSError(ctypes.get_last_error(), "GetCommState failed")
        dcb.BaudRate = baud
        dcb.ByteSize = 8
        dcb.Parity = 0
        dcb.StopBits = 0
        dcb.fBinary = 1
        dcb.fOutxCtsFlow = 0
        dcb.fOutxDsrFlow = 0
        dcb.fRtsControl = 1          # RTS_CONTROL_ENABLE
        dcb.fDtrControl = 1          # DTR_CONTROL_ENABLE
        dcb.fAbortOnError = 0
        if not self.k.SetCommState(self.handle, ctypes.byref(dcb)):
            raise OSError(ctypes.get_last_error(), "SetCommState failed")
        to = COMMTIMEOUTS()
        to.ReadIntervalTimeout = 0
        to.ReadTotalTimeoutMultiplier = 0
        to.ReadTotalTimeoutConstant = 0
        to.WriteTotalTimeoutConstant = 5000
        self.k.SetCommTimeouts(self.handle, ctypes.byref(to))
        self._ev_read = self.k.CreateEventW(None, True, False, None)
        self._ev_write = self.k.CreateEventW(None, True, False, None)

    # ------------------------------------------------------------------ #
    def write(self, data: bytes) -> None:
        ov = wintypes.OVERLAPPED()
        ov.hEvent = self._ev_write
        buf = ctypes.create_string_buffer(data, len(data))
        written = wintypes.DWORD()
        ok = self.k.WriteFile(self.handle, buf, len(data), ctypes.byref(written),
                              ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                raise OSError(err, "WriteFile failed")
            self.k.WaitForSingleObject(ov.hEvent, 5000)
            if not self.k.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                              ctypes.byref(written), False):
                raise OSError(ctypes.get_last_error(), "overlapped write failed")
        ctypes.windll.kernel32.ResetEvent(self._ev_write)

    def read(self, max_bytes: int, timeout_ms: int) -> bytes:
        ov = wintypes.OVERLAPPED()
        ov.hEvent = self._ev_read
        buf = ctypes.create_string_buffer(max_bytes)
        got = wintypes.DWORD()
        ok = self.k.ReadFile(self.handle, buf, max_bytes, ctypes.byref(got),
                             ctypes.byref(ov))
        if not ok:
            err = ctypes.get_last_error()
            if err != ERROR_IO_PENDING:
                return b""
            rc = self.k.WaitForSingleObject(ov.hEvent, timeout_ms)
            if rc != 0:                                      # WAIT_OBJECT_0
                self.k.CancelIoEx(self.handle, ctypes.byref(ov))
                self.k.WaitForSingleObject(ov.hEvent, 200)
                ctypes.windll.kernel32.ResetEvent(self._ev_read)
                return b""
            if not self.k.GetOverlappedResult(self.handle, ctypes.byref(ov),
                                              ctypes.byref(got), False):
                return b""
        ctypes.windll.kernel32.ResetEvent(self._ev_read)
        return buf.raw[:got.value]

    def drain(self, settle_ms: int = 50) -> None:
        self.k.PurgeComm(self.handle, 0x000C)                # RXABORT|RXCLEAR
        deadline = time.monotonic() + settle_ms / 1000.0
        while time.monotonic() < deadline:
            if not self.read(0x10000, 20):
                return

    def close(self) -> None:
        for ev in (self._ev_read, self._ev_write):
            try:
                self.k.CloseHandle(ev)
            except Exception:  # noqa: BLE001
                pass
        try:
            self.k.CloseHandle(self.handle)
        except Exception:  # noqa: BLE001
            pass


def open_com(port: str, baud: int = 115200) -> Transport:
    return Win32Serial(port, baud)
