"""Build the single downloadable artifact for the owner.

Produces a ZIP that is self-contained: implementation, tests, INF package,
documentation, SHA-256 manifest and the Windows launcher.  The owner must never
have to reconstruct files from GitHub by hand.

Rules honoured here:
  * no binaries that need authentication to obtain (no UsbDk, no Npcap, no TAP)
  * no __pycache__, no .pyc, no editor droppings
  * the manifest inside the ZIP is regenerated over the ZIP's own contents and
    verified after writing, so a corrupt archive fails the build rather than
    reaching the owner
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

R3 = Path(__file__).resolve().parent.parent
OUT = R3 / "dist"
NAME = "AQ-INFRA-USB-DRIVER-M01-R3"
EXCLUDE_DIRS = {"__pycache__", "dist", ".git", ".pytest_cache"}
EXCLUDE_SUFFIX = {".pyc", ".pyo"}
EXCLUDE_NAMES = {"SHA256SUMS.txt", "EVIDENCE.json"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def collect() -> list[Path]:
    files: list[Path] = []
    for p in sorted(R3.rglob("*")):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in p.parts):
            continue
        if p.suffix in EXCLUDE_SUFFIX:
            continue
        if p.name in EXCLUDE_NAMES and p.parent == R3:
            continue
        files.append(p)
    return files


def main() -> int:
    OUT.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    zip_path = OUT / f"{NAME}-{stamp}.zip"

    files = collect()
    manifest_lines: list[str] = []
    for p in files:
        rel = p.relative_to(R3).as_posix()
        manifest_lines.append(f"{sha256(p)}  {rel}")
    manifest = "\n".join(manifest_lines) + "\n"

    readme = f"""AQ-INFRA-USB-DRIVER-M01-R3
TD-8817 V7.1 — USB network interface, implementation package

Built: {datetime.now(timezone.utc).isoformat(timespec='seconds')}
Files: {len(files)}

START HERE
  1. Read REPORT-FA.md            (Persian engineering report)
  2. Read docs/CHANNEL-ANALYSIS-FA.md  (why a COM probe cannot answer the question)
  3. Run  launcher\\aq-diag.cmd    (Windows, read-only, no install)

WHAT IS IN HERE
  src/rndis/        full RNDIS implementation (protocol, session, channels,
                    control channel via UsbDk, TAP bridge, capture, simulator)
  src/tests/        48-check automated harness
  packages/B-*/     INF that binds in-box usb80236.sys to this device
  packages/D-*/     no-driver user-mode bridge
  launcher/         Windows diagnostic launcher + read-only collector
  docs/             channel analysis, dependencies, signing, acceptance, approval
  tools/            INF linter, package builder, ZIP builder

WHAT THIS PACKAGE DOES NOT CONTAIN
  * no kernel binary of ours (package B uses Microsoft's signed usb80236.sys)
  * no UsbDk / Npcap / TAP installers (they must come from their own vendors,
    and installing them is a separate owner decision)
  * no signature, no certificate, no test-mode switch
  * no claim that the firmware speaks RNDIS — that is still unverified

VERIFY THE DOWNLOAD
  Windows : certutil -hashfile <this.zip> SHA256
  Any OS  : see {NAME}-{stamp}.zip.sha256
"""
    (R3 / "dist" / "_README.txt").write_text(readme, encoding="utf-8")

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in files:
            z.write(p, f"{NAME}/{p.relative_to(R3).as_posix()}")
        z.writestr(f"{NAME}/SHA256SUMS.txt", manifest)   # paths relative to NAME/
        z.writestr(f"{NAME}/README.txt", readme)

    digest = sha256(zip_path)
    sidecar = zip_path.with_suffix(".zip.sha256")
    sidecar.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")

    receipt = {
        "artifact": zip_path.name,
        "sha256": digest,
        "bytes": zip_path.stat().st_size,
        "entries": len(files) + 2,
        "built": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verified_after_write": None,
    }
    # verify the archive actually opens and its manifest matches
    with zipfile.ZipFile(zip_path) as z:
        bad = z.testzip()
        receipt["archive_integrity"] = "ok" if bad is None else f"corrupt: {bad}"
        inner = z.read(f"{NAME}/SHA256SUMS.txt").decode()
        mismatch = []
        for line in inner.strip().splitlines():
            want, rel = line.split("  ", 1)
            try:
                got = hashlib.sha256(z.read(f"{NAME}/{rel}")).hexdigest()
            except KeyError:
                mismatch.append(f"missing {rel}")
                continue
            if got != want:
                mismatch.append(f"changed {rel}")
        receipt["manifest_mismatches"] = mismatch[:10]
        receipt["verified_after_write"] = not mismatch
    (OUT / "BUILD-RECEIPT.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")

    print(json.dumps(receipt, indent=2))
    return 0 if receipt["verified_after_write"] else 1


if __name__ == "__main__":
    sys.exit(main())
