"""Fetch the exact UsbDk v1.00-22 sources we validate the ABI against.

Uses the GitHub contents API (api.github.com), which is reachable from this
sandbox, and stores the raw bytes locally so the ABI review is reproducible and
the reviewed text is pinned by SHA-256 rather than by quote.

Nothing here runs or loads a binary; these are text sources only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

TAG = "v1.00-22"
REPO = "daynix/UsbDk"
FILES = [
    "UsbDkHelper/UsbDkHelper.h",
    "UsbDkHelper/UsbDkHelper.cpp",
    "UsbDkHelper/RedirectorAccess.cpp",
    "UsbDkHelper/RedirectorAccess.h",
    "UsbDkHelper/DeviceMgr.cpp",
    "UsbDkHelper/DriverAccess.cpp",
    "UsbDk/UsbDkData.h",
    "UsbDk/Public.h",
    "UsbDk/RedirectorStrategy.cpp",
    "UsbDkController/UsbDkController.cpp",
    "UsbDkInstHelper/UsbDkInstHelper.cpp",
]
OUT = Path(__file__).resolve().parent.parent / "sources" / f"usbdk-{TAG}"


def fetch(path: str) -> bytes:
    url = f"https://api.github.com/repos/{REPO}/contents/{path}?ref={TAG}"
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github.raw",
        "User-Agent": "aq-r5-abi-review",
    })
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    index = {"tag": TAG, "repo": REPO, "files": {}}
    for rel in FILES:
        try:
            data = fetch(rel)
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL {rel}: {exc}")
            index["files"][rel] = {"error": str(exc)}
            continue
        dest = OUT / rel.replace("/", "__")
        dest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        index["files"][rel] = {"sha256": digest, "bytes": len(data),
                               "local": dest.name}
        print(f"ok   {rel:52s} {len(data):7d}B  {digest[:16]}...")
    (OUT / "INDEX.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
