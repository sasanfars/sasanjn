#!/usr/bin/env python3
"""Assemble the deliverable ZIP for AQ-INFRA-USB-FIRMWARE-M01.

Contents:
  REPORT-FA.md                 Persian report (primary deliverable)
  PROTOCOL-EVIDENCE-EN.md      English technical evidence
  cross-version.json           per-build machine-readable results
  SHA256-INVENTORY.json        digests of originals, sections, tools, evidence
  SHA256SUMS.txt               flat `sha256  path` list for sha256sum -c
  tools/*.py                   reproducible extraction + analysis tools
  sections/<build>/*.bin       unpacked section images (analysis inputs)
  originals/*.zip.sha256       digests only; archives themselves are NOT shipped
                               (they stay in Drive byte-identical)

Usage:
    build_package.py --root .. --out ../dist/<name>.zip
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import zipfile

SHIP_SECTIONS = [
    ("_ATU-R-065800.bin", "ADSL ATU-R image - RNDIS lives here"),
    ("main-code.bin", "main MIPS code section"),
    ("TC_V_0.05-014C00.bin", "HTTP/web UI section"),
    ("A-055800.bin", "FDATA section"),
]

BUILDS = {
    "110826": "TD-8817_V7_110826",
    "120509": "TD-8817_v7_120509",
    "130217": "TD-8817_V7_130217",
}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="..")
    ap.add_argument("--out", default="../dist/AQ-INFRA-USB-FIRMWARE-M01.zip")
    a = ap.parse_args(argv)

    root = os.path.abspath(a.root)
    fw = os.path.join(root, "M01-FW")
    out = os.path.abspath(a.out)
    os.makedirs(os.path.dirname(out), exist_ok=True)

    entries = []  # (arcname, abspath)

    for name in ("REPORT-FA.md", "PROTOCOL-EVIDENCE-EN.md"):
        p = os.path.join(fw, "docs", name)
        if os.path.exists(p):
            entries.append((name, p))

    for name, src in (("cross-version.json", "evidence/cross-version.json"),
                      ("SHA256-INVENTORY.json", "docs/SHA256-INVENTORY.json"),
                      ("SHA256SUMS.txt", "docs/SHA256SUMS.txt")):
        p = os.path.join(fw, src)
        if os.path.exists(p):
            entries.append((name, p))

    tools_dir = os.path.join(fw, "tools")
    for fn in sorted(os.listdir(tools_dir)):
        if fn.endswith(".py"):
            entries.append((f"tools/{fn}", os.path.join(tools_dir, fn)))

    for tag, dirname in BUILDS.items():
        unp = os.path.join(fw, "extract", dirname, "unpacked")
        for fn, _desc in SHIP_SECTIONS:
            p = os.path.join(unp, fn)
            if os.path.exists(p):
                entries.append((f"sections/{tag}/{fn}", p))

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for arc, path in entries:
            z.write(path, arc)

    total = os.path.getsize(out)
    digest = sha256(out)
    print(f"{out}")
    print(f"  {len(entries)} entries, {total:,} bytes")
    print(f"  sha256 {digest}")

    # side-by-side .sha256 for the Drive upload convention
    with open(out + ".sha256", "w") as fh:
        fh.write(f"{digest}  {os.path.basename(out)}\n")
    print(f"  wrote {os.path.basename(out)}.sha256")

    manifest = {
        "entries": len(entries),
        "bytes": total,
        "sha256": digest,
        "files": [{"arcname": arc, "size": os.path.getsize(p),
                   "sha256": sha256(p)} for arc, p in entries],
    }
    with open(os.path.join(os.path.dirname(out), "MANIFEST.json"), "w") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    print(f"  wrote MANIFEST.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
