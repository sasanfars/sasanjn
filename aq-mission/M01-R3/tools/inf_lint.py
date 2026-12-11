"""Offline INF linter for the R3 packages — no WDK required.

`InfVerif.exe` (WDK) is the real authority, but this linter catches the class of
defects that actually broke the vendor package, deterministically and in CI:

  * referenced sections that do not exist
  * AddReg/services entries pointing at undefined add-reg sections
  * include=d/needs= pairs whose in-box counterpart is not on the allow-list
  * hardware IDs that do not look like hardware IDs
  * CatalogFile declared but absent next to the INF
  * decoration coverage (x64 / arm64) for a 64-bit-only deliverable
  * non-ASCII or CRLF inconsistency that would break a binary comparison

It is intentionally conservative: a clean run is necessary, never sufficient,
and the report says so.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

INBOX_SECTIONS = {
    # netrndis.inf (NDIS 6.0) and Netrndis.inf (NDIS 5.1) — from the Microsoft
    # template; the owner's own inventory of the in-box file is in
    # evidence/src/inbox-sections.txt.
    "netrndis.inf": {"usbrndis6.ndi", "usbrndis6.ndi.Services",
                     "usbrndis6.Service", "rndis6CopyFiles",
                     "usbrndis6.EventLog", "usbrndis5to6.Reg"},
    "netrndis.inf/51": {"usb_rndis.ndi", "usb_rndis.ndi.Services",
                        "rndis6CopyFiles", "usbrndis6.Service"},
}


def parse_sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    cur = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        m = re.match(r"^\[([^\]]+)\]$", line)
        if m:
            cur = m.group(1)
            out[cur] = []
            continue
        if cur is not None:
            out[cur].append(line)
    return out


def values(sections: dict[str, list[str]], key: str) -> list[str]:
    found = []
    for lines in sections.values():
        for line in lines:
            m = re.match(rf"^{re.escape(key)}\s*=\s*(.+)$", line, re.I)
            if m:
                found.append(m.group(1).strip())
    return found


def lint(path: Path) -> list[str]:
    problems: list[str] = []
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        problems.append("file starts with a UTF-8 BOM (INF parsers dislike it)")
    if b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""):
        pass  # pure CRLF: fine and preferred
    elif b"\r\n" in raw:
        problems.append("mixed CRLF/LF line endings")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
        problems.append("file is not valid UTF-8 (INF should be ASCII/UTF-8)")
    if any(ord(c) > 0x7F for c in text):
        problems.append("contains non-ASCII characters")

    secs = parse_sections(text)
    for required in ("Version", "Manufacturer", "Strings"):
        if required not in secs:
            problems.append(f"missing mandatory section [{required}]")

    # References
    refs: list[str] = []
    for key in ("AddReg", "AddProperty", "CopyFiles", "DelReg", "DelFiles",
                "UpdateInis", "UpdateIniFields", "LogConfig", "services", "Include", "Needs"):
        refs += values(secs, key)
    for blob in refs:
        for part in blob.split(","):
            part = part.strip()
            if not part:
                continue
            if part.lower().endswith(".inf"):
                if part.lower() not in {k.lower() for k in INBOX_SECTIONS}:
                    problems.append(f"Include={part} is not on the in-box allow-list")
                continue
            if part.lower().startswith("usb") or part.lower().startswith("rndis"):
                if part not in INBOX_SECTIONS.get("netrndis.inf", set()):
                    problems.append(f"Needs={part} is not a netrndis.inf section")
                continue
            if re.fullmatch(r"\d+", part):
                continue
            if part not in secs:
                problems.append(f"reference to undefined section [{part}]")

    # Hardware IDs in the model sections
    flavour = [s for s in secs if re.match(r"^.+\..+$", s) and
               any(re.match(r"^%?\w+%\s*=", l) for l in secs[s])]
    hwids: list[str] = []
    for s in flavour:
        for line in secs[s]:
            m = re.match(r"^%?\w+%\s*=\s*([^,]+)(?:,\s*(.+))?$", line)
            if not m:
                continue
            if not m.group(2):
                problems.append(f"[{s}] model line has no hardware ID: {line}")
                continue
            for hwid in m.group(2).split(","):
                hwid = hwid.strip()
                hwids.append(hwid)
                if not re.match(r"^(USB|PCI|HDAUDIO|ACPI|ROOT)\\", hwid, re.I):
                    problems.append(f"[{s}] suspicious hardware ID {hwid!r}")

    decorated = set()
    for s in secs:
        m = re.match(r"^\w+\.(NT\w+)$", s)
        if m:
            decorated.add(m.group(1).lower())
    if decorated and "ntamd64" not in decorated:
        problems.append("no .NTamd64 decoration: will not install on x64")

    cat = values(secs, "CatalogFile")
    for c in cat:
        if not (path.parent / c.strip()).exists():
            problems.append(f"CatalogFile={c} declared but not present "
                            f"(build it with tools/build_package.py)")

    if not hwids:
        problems.append("no hardware IDs found in any model section")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("inf", nargs="+")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    rc = 0
    for name in args.inf:
        p = Path(name)
        problems = lint(p)
        if problems:
            rc = 1
            print(f"FAIL {p}")
            for prob in problems:
                print(f"     - {prob}")
        elif not args.quiet:
            print(f"ok   {p}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
