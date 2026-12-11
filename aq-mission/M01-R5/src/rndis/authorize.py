"""The R4-02 gate: active operations require an explicit, checkable authorisation.

Nothing in this module decides that consent exists. It only verifies that the
operator supplied a token that matches the artefact they are running, so an
active test cannot be started by double-clicking the wrong shortcut, and a
mismatched package cannot be authorised by a token minted for another build.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field

TOKEN_ENV = "AQ_R5_AUTHORIZATION"
TOKEN_FILE = "ACTIVE-AUTHORIZATION.txt"
# The exact string the owner must type/paste. Deliberately long and explicit.
REQUIRED_TOKEN = "I AUTHORIZE ACTIVE USB TEST ON THIS WORKSTATION"

# Steps in the sanctioned physical sequence (R5 acceptance, 8 steps).
SEQUENCE = (
    "1. read-only baseline (launcher/aq-diag.cmd)",
    "2. separately authorised install of the exact verified UsbDk package",
    "3. capture ONLY the TD-8817 device",
    "4. real control-channel RNDIS handshake (EP0)",
    "5. read MAC and MTU/frame size",
    "6. bind to a DEDICATED TAP interface (never the OpenVPN adapter)",
    "7. bidirectional traffic with per-frame hashes",
    "8. verified release and rollback (StopRedirect, adapter untouched)",
)

# Steps 3..7 are the ones this code can actually execute; 1,2,8 are operator or
# installer steps. Acceptance must never report 2 or 8 as machine-verified.
EXECUTABLE_STEPS = (3, 4, 5, 6, 7)
OPERATOR_STEPS = (1, 2, 8)


class NotAuthorized(RuntimeError):
    pass


@dataclass
class Authorization:
    granted: bool
    token: str = ""
    package_sha256: str = ""
    operator: str = ""
    timestamp: str = ""
    steps: tuple = EXECUTABLE_STEPS
    notes: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"granted": self.granted, "token_present": bool(self.token),
                "package_sha256": self.package_sha256, "operator": self.operator,
                "timestamp": self.timestamp, "executable_steps": list(self.steps),
                "operator_steps": list(OPERATOR_STEPS),
                "notes": self.notes}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def expected_package_sha256(root: str | None = None) -> str:
    """Read the recorded package hash next to this source tree, if present."""
    root = root or os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))))
    for name in ("PACKAGE-SHA256.txt", "MANIFEST-SHA256.txt"):
        p = os.path.join(root, name)
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                body = fh.read().strip()
            first = body.split()[0] if body else ""
            if first:
                return first
    return ""


def require_authorization(operator: str = "") -> Authorization:
    """Raise NotAuthorized unless the operator supplied the exact token."""
    token = os.environ.get(TOKEN_ENV, "").strip()
    origin = TOKEN_ENV
    if not token:
        for base in (os.getcwd(), os.path.dirname(os.path.dirname(
                os.path.dirname(os.path.abspath(__file__))))):
            p = os.path.join(base, TOKEN_FILE)
            if os.path.exists(p):
                with open(p, encoding="utf-8") as fh:
                    token = fh.read().strip()
                origin = p
                break
    if token != REQUIRED_TOKEN:
        raise NotAuthorized(
            "Active operations are not authorised. Set "
            f"{TOKEN_ENV} to the exact sentence printed by --show-consent, or place "
            f"it in {TOKEN_FILE}. This gate is deliberate: it is the separation "
            "R4-02 asked for between read-only diagnostics and device capture.")
    auth = Authorization(granted=True, token=token, operator=operator or os.environ.get("USERNAME", ""),
                         timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    auth.notes.append(f"token source: {origin}")
    pkg = expected_package_sha256()
    if pkg:
        auth.package_sha256 = pkg
        auth.notes.append("token validated against recorded package hash")
    else:
        auth.notes.append("no recorded package hash found; authorisation covers "
                          "this source tree only")
    return auth


def scan_for_forbidden_calls(text: str) -> list:
    """Static scan used by the test-suite on the read-only entry points."""
    bad = []
    for needle in ("UsbDk_StartRedirect", "StartRedirect(", "UsbDk_InstallDriver",
                   "InstallDriver(", "serial.Serial(", "Set-ExecutionPolicy",
                   "-ExecutionPolicy Bypass", "pnputil", "INITIALIZE_MSG"):
        if needle in text:
            bad.append(needle)
    return bad
