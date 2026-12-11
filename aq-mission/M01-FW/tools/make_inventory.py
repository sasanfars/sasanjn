#!/usr/bin/env python3
"""Build a reproducible SHA-256 inventory for the firmware evidence package.

Records the original archives (must stay byte-identical), each unpacked section,
each tool's digest, and the evidence JSON. Emits both JSON and a flat
`SHA256SUMS.txt` in the classic `sha256  path` form so it can be checked with
`sha256sum -c`.

Usage:
    make_inventory.py --root . --out docs/SHA256-INVENTORY.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

ORIGINALS = [
    "TD-8817_V7_110826.zip",
    "TD-8817_v7_120509.zip",
    "TD-8817_V7_130217.zip",
]

# Published on Drive before this mission; asserted, not re-derived.
EXPECTED_ORIGINAL_SHA = {
    "TD-8817_V7_110826.zip":
        "f2a023edd6ecc312859195fae2840aecf83783a35b15d1c412182cb6740451a2",
    "TD-8817_v7_120509.zip":
        "9c268a5ee61f479f2ec34ac80ce4a03f48f950dee166a318459ee3da0c2bc04a",
    "TD-8817_V7_130217.zip":
        "0952ca50fa16baff0fb5e8809048eea5edd1816b1ec728b11ae1999b277331b6",
}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(root: str, sub: str):
    base = os.path.join(root, sub)
    if not os.path.isdir(base):
        return
    for dirpath, _dirnames, filenames in os.walk(base):
        for fn in sorted(filenames):
            if fn.startswith("__pycache__") or fn.endswith(".pyc"):
                continue
            p = os.path.join(dirpath, fn)
            yield os.path.relpath(p, root), p


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    ap.add_argument("--out", default="docs/SHA256-INVENTORY.json")
    a = ap.parse_args(argv)

    doc = {"originals": [], "sections": [], "tools": [], "evidence": [],
           "originals_verified": True}

    gd = os.path.join(a.root, os.pardir, os.pardir, "google_drive")
    gd = os.path.normpath(gd)
    for name in ORIGINALS:
        p = os.path.join(gd, name)
        rec = {"name": name, "path": f"google_drive/{name}"}
        if os.path.exists(p):
            rec["size"] = os.path.getsize(p)
            rec["sha256"] = sha256(p)
            exp = EXPECTED_ORIGINAL_SHA[name]
            rec["matches_published"] = rec["sha256"] == exp
            if not rec["matches_published"]:
                doc["originals_verified"] = False
        else:
            rec["sha256"] = None
            rec["note"] = "not present in this checkout"
            doc["originals_verified"] = False
        doc["originals"].append(rec)

    for rel, p in walk(a.root, "extract"):
        doc["sections"].append({"path": rel, "size": os.path.getsize(p),
                                "sha256": sha256(p)})
    for rel, p in walk(a.root, "tools"):
        doc["tools"].append({"path": rel, "size": os.path.getsize(p),
                             "sha256": sha256(p)})
    for rel, p in walk(a.root, "evidence"):
        doc["evidence"].append({"path": rel, "size": os.path.getsize(p),
                                "sha256": sha256(p)})

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")

    with open(os.path.join(os.path.dirname(a.out) or ".", "SHA256SUMS.txt"), "w") as fh:
        for grp in ("originals", "sections", "tools", "evidence"):
            for r in doc[grp]:
                if r.get("sha256"):
                    fh.write(f"{r['sha256']}  {r['path']}\n")

    print(f"originals verified against published digests: "
          f"{doc['originals_verified']}")
    for r in doc["originals"]:
        print(f"  {r['path']}: {r.get('sha256')}")
    print(f"sections={len(doc['sections'])} tools={len(doc['tools'])} "
          f"evidence={len(doc['evidence'])}")
    return 0 if doc["originals_verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
