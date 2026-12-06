"""Shared fixtures for the AQ-Secretary M28 test suite (stdlib unittest only)."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SRC))

from aqsec.app import Secretary  # noqa: E402
from aqsec.config import load  # noqa: E402

# Extracted, hash-verified M28 input components (never modified; tests copy them).
COMPONENTS = Path(os.environ.get("AQ_M28_COMPONENTS", SRC.parent.parent / "components"))
QA_DIR = COMPONENTS / "AQ-QA-ADAPTER-V1-AQ-TEST-LAB-OPENCODE-QA06-20261204" / "AQ-QA-Adapter-V1"
UAF_DIR = COMPONENTS / "AQ-UAF-P0-20261202-V1-components"
AM_DIR = UAF_DIR / "Agent-Memory"
MR_DIR = UAF_DIR / "Model-Router"
OC_DIR = COMPONENTS / "AQ-OPENCODE-BRIDGE-P1-20261202-V1"


def need(path: Path):
    return unittest.skipUnless(path.exists(), f"component not available: {path}")


class SecTestCase(unittest.TestCase):
    """Fresh Secretary in a temp directory per test."""

    overrides: dict = {}

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aqsec-test-"))
        self.sec = self.make()

    def make(self, extra: dict | None = None) -> Secretary:
        ov = {"state_dir": str(self.tmp / "state"),
              "archive": {"inbox": str(self.tmp / "state/inbox"), "outbox": str(self.tmp / "state/outbox"),
                          "store": str(self.tmp / "state/store"), "quarantine": str(self.tmp / "state/quarantine"),
                          "settle_seconds": 0},
              "transfers": {"mock_remote_dir": str(self.tmp / "remote"), "base_backoff_seconds": 0,
                            "manual_manifest_dir": str(self.tmp / "state/outbox/manual-uploads")}}
        cfg = load(None, _merge(_merge(ov, self.overrides), extra or {}), root=SRC)
        return Secretary(cfg)

    def tearDown(self):
        try:
            self.sec.shutdown()
            self.sec.store.close() if hasattr(self.sec.store, "close") else None
        finally:
            shutil.rmtree(self.tmp, ignore_errors=True)

    # convenience
    def file(self, name: str, data: bytes | str, where: Path | None = None) -> Path:
        p = (where or self.tmp / "src") / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
        return p

    def stored(self, name="evidence.txt", data="verified evidence\n") -> dict:
        r = self.sec.archive.ingest(self.file(name, data))
        self.assertEqual(r["status"], "stored", r)
        return r


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out
