"""Test doubles shared by the preserved checks (port of R3 MemoryTap)."""
from __future__ import annotations

import queue

MIN_FRAME, MAX_FRAME = 60, 1514


class MemoryTap:
    """In-memory TAP stand-in: frames in/out, recorded for assertions."""

    def __init__(self, scripted_rx: list[bytes] | None = None):
        self.tx_frames: list[bytes] = []
        self.rx_queue: queue.Queue = queue.Queue()
        for f in scripted_rx or []:
            self.rx_queue.put(f)

    def write(self, frame: bytes) -> int:
        self.tx_frames.append(bytes(frame))
        return len(frame)

    def read(self, timeout_ms: int = 200) -> bytes | None:
        try:
            return self.rx_queue.get(timeout=timeout_ms / 1000.0)
        except queue.Empty:
            return None

    def close(self) -> None:
        pass
