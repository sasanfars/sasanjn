"""Shared test helpers: throwaway kernel per test, mock-only."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from multisec.kernel import Kernel

REPO = Path(__file__).resolve().parent.parent
PROFILES = REPO / "multisec_config" / "SECRETARY-PROFILES.json"
AGENTS = REPO / "multisec_config" / "agents.seed.json"
BASELINE_ZIP = REPO / "baseline" / "AQ-SECRETARY-M28-RC2.3.zip"
BASELINE_SHA256 = "478d3917577fe6b3879e951f7d55cc61f058ed81efcd53a103ee20b0608ea79b"


class KernelTestCase(unittest.TestCase):
    def setUp(self):
        self.state = Path(tempfile.mkdtemp(prefix="msec-test-"))
        self.kernel = Kernel(self.state, PROFILES)
        self.kernel.seed_agents(json.loads(AGENTS.read_text(encoding="utf-8"))["agents"])

    def tearDown(self):
        import shutil
        self.kernel.close()
        shutil.rmtree(self.state, ignore_errors=True)
