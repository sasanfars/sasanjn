"""§8 synthetic workflow end-to-end + companion dashboard server (auth + endpoints)."""

from __future__ import annotations

import json
import subprocess
import sys as _sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from multisec.demo import run as run_demo
from multisec.server import _load_token

import unittest


class TestDemoWorkflow(unittest.TestCase):
    def test_full_section8_workflow_passes(self):
        evidence = Path(tempfile.mkdtemp(prefix="msec-demo-evidence-"))
        out = run_demo(evidence)
        assert out["all_passed"], out["checks"]
        assert len(out["checks"]) >= 12
        json_files = list(evidence.glob("multisec-demo-*.json"))
        log_files = list(evidence.glob("multisec-demo-*.log"))
        assert json_files and log_files
        saved = json.loads(json_files[-1].read_text(encoding="utf-8"))
        assert saved["all_passed"] and saved["synthetic"] and saved["mode"] == "isolated-mock-only"


class TestServer(unittest.TestCase):
    def test_auth_and_endpoints(self):
        tmp = Path(tempfile.mkdtemp(prefix="msec-server-"))
        port = 8739 + (id(self) % 200)
        profiles = Path(__file__).resolve().parent.parent / "multisec_config" / "SECRETARY-PROFILES.json"
        proc = subprocess.Popen([_sys.executable, "-m", "multisec", "--state", str(tmp),
                                 "--profiles", str(profiles), "serve",
                                 "--host", "127.0.0.1", "--port", str(port)],
                                cwd=str(Path(__file__).resolve().parent.parent),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            token = _load_token(tmp)
            import time
            deadline = time.time() + 30
            base = f"http://127.0.0.1:{port}"
            ready = False
            while time.time() < deadline and not ready:
                try:
                    with urllib.request.urlopen(f"{base}/healthz", timeout=2) as r:
                        ready = r.status == 200
                except Exception:
                    time.sleep(0.2)
            assert ready, "server did not start"

            # unauthenticated /api -> 401
            try:
                urllib.request.urlopen(f"{base}/api/ms/state", timeout=5)
                raise AssertionError("unauthenticated call did not 401")
            except urllib.error.HTTPError as e:
                assert e.code == 401

            # static dashboard served without token (login screen; no data)
            with urllib.request.urlopen(f"{base}/multisec", timeout=5) as r:
                body = r.read().decode("utf-8")
                assert "Multi-Secretary" in body
            with urllib.request.urlopen(f"{base}/static/style.css", timeout=5) as r:
                assert "--acc" in r.read().decode("utf-8")  # RC2.3 design tokens

            # authorized calls
            req = urllib.request.Request(f"{base}/api/ms/state", headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=10) as r:
                state = json.loads(r.read().decode("utf-8"))
                assert state["version"].startswith("1.0.0-msec")
                assert len(state["secretaries"]) == 5
                assert state["simulated"] is True

            # estop via API (operator token), then clear
            req = urllib.request.Request(f"{base}/api/ms/estop", method="POST",
                                         data=json.dumps({"action": "raise", "reason": "test"}).encode(),
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=10) as r:
                assert json.loads(r.read().decode())["active"] is True
            req = urllib.request.Request(f"{base}/api/ms/estop", method="POST",
                                         data=json.dumps({"action": "clear"}).encode(),
                                         headers={"Authorization": f"Bearer {token}"})
            with urllib.request.urlopen(req, timeout=10) as r:
                assert json.loads(r.read().decode())["active"] is False
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
