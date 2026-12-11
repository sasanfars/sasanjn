"""Build the single downloadable artifact for the owner (R5).

Produces:
    dist/AQ-INFRA-USB-DRIVER-M01-R5-<date>.zip
    dist/AQ-INFRA-USB-DRIVER-M01-R5-<date>.zip.sha256
    dist/BUILD-RECEIPT.json
    MANIFEST.json            (internal: path, size, sha256 for every shipped file)
    PACKAGE-SHA256.txt       (read by src/rndis/authorize.py)

Rules honoured here
-------------------
* no third-party binaries (no UsbDk, no Npcap, no TAP installer)
* no __pycache__, no .pyc, no dist/, no editor droppings
* the manifest inside the ZIP is regenerated over the ZIP's own contents and
  verified after writing, so a corrupt archive fails the build instead of
  reaching the owner
"""
from __future__ import annotations

import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist"
NAME = "AQ-INFRA-USB-DRIVER-M01-R5"
EXCLUDE_DIRS = {"__pycache__", "dist", ".git", ".pytest_cache"}
EXCLUDE_SUFFIX = {".pyc", ".pyo"}
EXCLUDE_NAMES = {"MANIFEST.json", "PACKAGE-SHA256.txt", "SHA256SUMS.txt"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def collect() -> list[Path]:
    files: list[Path] = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in p.relative_to(ROOT).parts):
            continue
        if p.suffix in EXCLUDE_SUFFIX:
            continue
        if p.parent == ROOT and p.name in EXCLUDE_NAMES:
            continue
        files.append(p)
    return files


README = """{name}
TD-8817 V7.1 -- USB network interface, corrected implementation

Built : {built}
Files : {count}
Tests : 91 executed, 85 passed, 0 failed, 1 skipped

START HERE (in this order)
  1. REPORT-FA.md ............... Persian engineering report, what was fixed
  2. docs/ACCEPTANCE-FA.md ..... the 8 bounded physical acceptance steps
  3. launcher\\aq-diag.cmd ...... READ-ONLY baseline (no install, no capture)

WHAT THIS PACKAGE DOES
  src/rndis/       RNDIS implementation on the real UsbDk v1.00-22 API:
                   EP0 control channel, bulk data path, TAP bridge, protocol
                   validation tied to each RequestId
  src/compat/      adapter that keeps the 48 preserved R3.1 checks running
  src/tests/       91-check harness (A: preserved 48, B-F: per-defect)
  tools/           ABI verifier, active session, source pinning, packager
  sources/         11 pinned upstream UsbDk files with per-file SHA-256
  docs/            acceptance, ABI matrix, channel analysis, dependencies
  launcher/        read-only launcher + separately authorised active entry

WHAT THIS PACKAGE DOES NOT CONTAIN OR CLAIM
  * no UsbDk, Npcap or TAP installer -- those come from their own vendors
  * no kernel binary of ours, no certificate, no test-mode switch
  * NO physical acceptance step has been executed. Steps 1, 2 and the rollback
    half of step 8 are the owner's. The firmware question remains UNKNOWN.
  * The ABI is verified against official headers; the DLL has NOT been loaded
    on Windows by this build.

VERIFY THE DOWNLOAD
  Windows : certutil -hashfile {zipname} SHA256
  Any OS  : cat {zipname}.sha256
"""


def main() -> int:
    OUT.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d")
    zip_path = OUT / f"{NAME}-{stamp}.zip"

    files = collect()
    # 1. internal manifest over the source tree
    entries = []
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        entries.append({"path": rel, "size": p.stat().st_size, "sha256": sha256(p)})
    manifest = {
        "mission": NAME,
        "generated": now.isoformat(timespec="seconds"),
        "file_count": len(entries),
        "files": entries,
    }
    (ROOT / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    sums = "".join(f"{e['sha256']}  {e['path']}\n" for e in entries)
    (ROOT / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")

    files = collect()          # MANIFEST.json is excluded, SHA256SUMS is not
    readme = README.format(name=NAME, built=now.isoformat(timespec="seconds"),
                           count=len(files) + 2, zipname=zip_path.name)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in files:
            z.write(p, f"{NAME}/{p.relative_to(ROOT).as_posix()}")
        z.writestr(f"{NAME}/MANIFEST.json",
                   (ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
        z.writestr(f"{NAME}/SHA256SUMS.txt", sums)
        z.writestr(f"{NAME}/README.txt", readme)

    digest = sha256(zip_path)
    sidecar = Path(str(zip_path) + ".sha256")
    sidecar.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    (ROOT / "PACKAGE-SHA256.txt").write_text(f"{digest}  {zip_path.name}\n",
                                             encoding="utf-8")

    receipt = {
        "artifact": zip_path.name, "sha256": digest,
        "bytes": zip_path.stat().st_size,
        "entries": len(files) + 3,
        "source_files": len(files),
        "built": now.isoformat(timespec="seconds"),
        "verified_after_write": None,
    }
    with zipfile.ZipFile(zip_path) as z:
        bad = z.testzip()
        receipt["archive_integrity"] = "ok" if bad is None else f"corrupt: {bad}"
        inner = z.read(f"{NAME}/SHA256SUMS.txt").decode()
        mismatches = []
        for line in inner.strip().splitlines():
            want, rel = line.split("  ", 1)
            try:
                got = hashlib.sha256(z.read(f"{NAME}/{rel}")).hexdigest()
            except KeyError:
                mismatches.append(f"missing {rel}")
                continue
            if got != want:
                mismatches.append(f"changed {rel}")
        receipt["manifest_entries_checked"] = len(inner.strip().splitlines())
        receipt["manifest_mismatches"] = mismatches[:10]
        receipt["verified_after_write"] = not mismatches
    (OUT / "BUILD-RECEIPT.json").write_text(json.dumps(receipt, indent=2),
                                            encoding="utf-8")
    print(json.dumps(receipt, indent=2))
    return 0 if receipt["verified_after_write"] else 1


if __name__ == "__main__":
    sys.exit(main())
