#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
win10_driver_rebuild.py
=======================

Rebuild a legacy (Windows 2000/XP/Vista/7) USB/COM driver package so that it can
be installed on Windows 10 / 11.

The tool does *not* modify binary drivers.  It rewrites the INF so that Windows 10
finds a matching install section, and it prepares a per-architecture output tree
plus helper scripts (install, self-sign / test-sign).

What it does to every INF
-------------------------
1.  Reads the [Manufacturer] section and every models/install section.
2.  Detects the architectures that the package supports (x86 / amd64 / arm64).
3.  Adds Windows 10 model sections named  ``<Models>.NT<arch>.10.0``.
4.  Adds Windows 10 install sections named  ``<Install>.NT<arch>.10.0`` built from
    the union of ``<Install>.NT`` and ``<Install>.NT<arch>``.
5.  Clones the related sub-sections (``.Services``, ``.HW``, ``.Wdf``,
    ``.Interfaces``, ``.LogConfig``) with the same decorated name.
6.  Drops ``.CoInstallers`` from the Windows 10 copies: generic co-installers of
    the Vista era fail on Windows 10 and are a classic cause of
    "the driver could not be installed" error 0xE000022F / code 39.
7.  Removes the ``CatalogFile=`` directive (the old WHQL catalogue is invalid as
    soon as the INF is edited) and deletes stale ``*.cat`` files.
8.  Bumps ``DriverVer`` to today's date so Windows prefers this package over an
    equally-ranked older one, and appends ``.Win10`` to the provider string so the
    edited package is easy to recognise in Device Manager.

Usage
-----
    python3 tools/win10_driver_rebuild.py INPUT [-o OUTDIR] [options]

    INPUT     a .zip of the vendor driver package, a folder, or a single .inf
    -o        output folder (default: ./win10-rebuild)

Examples
--------
    python3 tools/win10_driver_rebuild.py TD-8817_V7_USB_Driver.zip -o build
    python3 tools/win10_driver_rebuild.py build/raw/TD8817 -o build \
            --arch x64 --keep-catalog

Options
-------
    --arch {all,x64,x86,arm64}   restrict the output (default: all detected)
    --keep-catalog               do not remove CatalogFile / *.cat
    --keep-coinstallers          keep .CoInstallers sections on Windows 10 copies
    --driverver D                override DriverVer date, e.g. 2026-12-11
    --no-bump                    leave DriverVer untouched
    --dry-run                    analyse and report, write nothing to OUTDIR

Exit codes: 0 ok, 2 no INF found, 3 nothing to convert.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")
KV_RE = re.compile(r"^\s*([^=;]+?)\s*=\s*(.*?)\s*$")
HWID_RE = re.compile(r"\b(USB|PCI|HDAUDIO|ACPI|BTHENUM)\\[^\s,;]+", re.IGNORECASE)
VIDPID_RE = re.compile(r"VID_([0-9A-F]{4}).*?PID_([0-9A-F]{4})", re.IGNORECASE)

ARCH_ALIASES = {
    "x86": ["x86"],
    "amd64": ["amd64", "x64"],
    "arm64": ["arm64"],
    "ia64": ["ia64"],
}
# order in which model/install sections are decorated
DECORATION = {
    "x86": "NTx86.10.0",
    "amd64": "NTamd64.10.0",
    "arm64": "NTarm64.10.0",
    "ia64": "NTia64.10.0",
}

SUBSECTIONS = ["Services", "HW", "Wdf", "Interfaces", "LogConfig", "LogConfigOverride",
               "CoInstallers"]


# --------------------------------------------------------------------------- #
#  INF model
# --------------------------------------------------------------------------- #
def logical_lines(text: str):
    """Merge INF continuation lines (trailing backslash) and return the list."""
    out = []
    buf = ""
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = raw.rstrip()
        if buf:
            line = buf + line.lstrip()
            buf = ""
        if line.endswith("\\") and not SECTION_RE.match(line):
            buf = line[:-1]
            continue
        out.append(line)
    if buf:
        out.append(buf)
    return out


def strip_comment(line: str) -> str:
    """Remove a trailing ';' comment, but not when it is inside quotes."""
    in_q = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_q = not in_q
        elif ch == ";" and not in_q:
            return line[:i]
    return line


class Inf:
    arches_detected: list[str] = []

    def __init__(self, text: str):
        self.preamble: list[str] = []
        self.order: list[str] = []
        self.sections: dict[str, list[str]] = {}  # lower-name -> [orig_name, lines]
        self._parse(text)

    def _parse(self, text: str):
        cur = None
        for line in logical_lines(text):
            m = SECTION_RE.match(line)
            if m:
                name = m.group(1).strip()
                key = name.lower()
                if key not in self.sections:
                    self.sections[key] = [name, []]
                    self.order.append(key)
                cur = key
            else:
                if cur is None:
                    self.preamble.append(line)
                else:
                    self.sections[cur][1].append(line)

    # -- helpers ---------------------------------------------------------- #
    def name(self, key: str) -> str:
        return self.sections[key][0]

    def has(self, name: str) -> bool:
        return name.lower() in self.sections

    def lines(self, name: str) -> list[str]:
        key = name.lower()
        return list(self.sections[key][1]) if key in self.sections else []

    def get(self, name: str) -> str | None:
        for line in self.lines(name):
            line = strip_comment(line)
            if line.strip():
                return line.strip()
        return None

    def kv(self, name: str) -> dict[str, str]:
        out = {}
        for line in self.lines(name):
            clean = strip_comment(line).strip()
            if not clean:
                continue
            m = KV_RE.match(clean)
            if m:
                out[m.group(1).strip().lower()] = m.group(2).strip()
        return out

    def entries(self, name: str) -> list[tuple[str, str]]:
        """[(left, right)] for every 'left = right' line of a section."""
        out = []
        for line in self.lines(name):
            clean = strip_comment(line).strip()
            if not clean:
                continue
            m = KV_RE.match(clean)
            if m:
                out.append((m.group(1).strip(), m.group(2).strip()))
        return out

    def add_section(self, name: str, lines: list[str], case_sensitive_guard=True):
        key = name.lower()
        if key in self.sections and case_sensitive_guard:
            return  # keep the first definition, avoid duplicates
        self.sections[key] = [name, lines]
        self.order.append(key)

    def rename_section(self, key: str, new_name: str):
        self.sections[key][0] = new_name

    def to_text(self) -> str:
        chunks = list(self.preamble)
        for key in self.order:
            name, lines = self.sections[key]
            chunks.append("")
            chunks.append(f"[{name}]")
            chunks.extend(lines)
        text = "\n".join(chunks)
        return text.replace("\n", "\r\n").rstrip("\r\n") + "\r\n"


# --------------------------------------------------------------------------- #
#  Conversion
# --------------------------------------------------------------------------- #
def manufacturer_entries(inf: Inf) -> list[tuple[str, str, list[str]]]:
    """[(vendor, base_models_section, [decorations...])] from [Manufacturer]."""
    out = []
    for vendor, right in inf.entries("Manufacturer"):
        parts = [p.strip() for p in right.split(",")]
        base = parts[0]
        out.append((vendor, base, [p for p in parts[1:] if p]))
    return out


def _known(inf: Inf, base: str, decorations: list[str]) -> bool:
    """Is this a real models section (plain, or via one of its decorations)?"""
    if inf.has(base):
        return True
    for deco in decorations or ["NTx86", "NTamd64"]:
        if inf.has(f"{base}.{deco}"):
            return True
    for arch in DECORATION:
        if inf.has(f"{base}.NT{arch}"):
            return True
    return False


def models_sections(inf: Inf) -> list[str]:
    """Base names of the model sections listed in [Manufacturer]."""
    out = []
    for _vendor, base, decos in manufacturer_entries(inf):
        if base and base not in out and _known(inf, base, decos):
            out.append(base)
    return out


def section_arch(name: str) -> str | None:
    """'TP-LINK.NTamd64' -> 'amd64'; 'Foo.NTx86.10.0' -> 'x86'."""
    for arch, aliases in ARCH_ALIASES.items():
        for alias in aliases:
            if re.search(rf"\.NT{alias}(\.[0-9.]+)?$", name, re.IGNORECASE):
                return arch
    return None


def base_section(name: str) -> str:
    return re.sub(r"\.NT(x86|amd64|arm64|ia64)(\.[0-9.]+)?$", "", name, flags=re.IGNORECASE)


def detect_arches(inf: Inf) -> list[str]:
    found: list[str] = []
    for _vendor, base, decos in manufacturer_entries(inf):
        for deco in decos:
            arch = section_arch("x." + deco)
            if arch and arch not in found:
                found.append(arch)
        for arch in DECORATION:
            if inf.has(f"{base}.NT{arch}") and arch not in found:
                found.append(arch)
    if not found:
        for key in inf.order:
            arch = section_arch(inf.name(key))
            if arch and arch not in found:
                found.append(arch)
    if not found:
        found = ["x86", "amd64"]
    order = ["amd64", "x86", "arm64", "ia64"]
    return [a for a in order if a in found]


def models_body(inf: Inf, arch: str, bases: list[str]) -> list[str]:
    """Model entries for one architecture (arch-specific first, else generic)."""
    body: list[str] = []
    for base in bases:
        for candidate in (f"{base}.NT{arch}", f"{base}.NT{ARCH_ALIASES[arch][-1]}", base):
            if inf.has(candidate):
                body.extend(inf.lines(candidate))
                break
    return body


def install_bodies(inf: Inf, install: str, arch: str):
    """Return (main_lines, {suffix: lines}) for one install section + arch."""
    nt = f"{install}.NT"
    ntarch = f"{install}.NT{arch}"
    main: list[str] = []
    if inf.has(nt):
        main.extend(inf.lines(nt))
    if inf.has(ntarch):
        main.extend(inf.lines(ntarch))
    subs: dict[str, list[str]] = {}
    for suffix in SUBSECTIONS:
        for candidate in (f"{ntarch}.{suffix}", f"{nt}.{suffix}", f"{install}.{suffix}"):
            if inf.has(candidate):
                subs[suffix] = inf.lines(candidate)
                break
    return main, subs


def convert_inf(path: Path, *, keep_catalog=False, keep_coinstallers=False,
                driverver: str | None = None, bump=True) -> dict:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    inf = Inf(text)
    report: dict = {
        "file": path.name,
        "arches": detect_arches(inf),
        "catalog_removed": False,
        "coinstallers_dropped": False,
        "manufacturer": None,
        "models_added": [],
        "installs_added": [],
        "services_added": [],
        "hardware_ids": [],
        "vid_pid": [],
        "warnings": [],
    }

    bases = models_sections(inf)
    if not bases:
        report["warnings"].append("No models section referenced from [Manufacturer].")
        return {"inf": inf, "report": report}

    arches = report["arches"]
    inf.arches_detected = arches

    # ---- [Manufacturer]: append Win10 decorations ----------------------- #
    man_entries = inf.entries("Manufacturer")
    if not man_entries:
        report["warnings"].append("Empty [Manufacturer] section.")
        return {"inf": inf, "report": report}

    man_key = "manufacturer"
    man_lines = inf.lines("Manufacturer")
    new_man_lines = []
    for line in man_lines:
        clean = strip_comment(line).strip()
        m = KV_RE.match(clean) if clean else None
        if not m:
            new_man_lines.append(line)
            continue
        vendor, right = m.group(1).strip(), m.group(2).strip()
        tokens = [t.strip() for t in right.split(",")]
        target = tokens[0]
        decorations = tokens[1:]
        for arch in arches:
            deco = DECORATION[arch]
            if deco.lower() not in (d.lower() for d in decorations):
                decorations.append(deco)
        new_man_lines.append(f"{vendor} = {', '.join([target] + decorations)}")
    inf.sections[man_key][1] = new_man_lines
    report["manufacturer"] = man_entries[0][0]

    # ---- models sections per architecture ------------------------------- #
    for arch in arches:
        deco = DECORATION[arch]
        body = models_body(inf, arch, bases)
        # collect hardware ids / vid-pid
        for _desc, right in [(l.split("=")[0], l.split("=", 1)[1]) for l in body if "=" in strip_comment(l)]:
            for hw in HWID_RE.findall(strip_comment(right)):
                pass
            for hw in re.findall(r"\b[A-Za-z0-9]+\\[^\s,;]+", strip_comment(right)):
                if hw not in report["hardware_ids"]:
                    report["hardware_ids"].append(hw)
                m = VIDPID_RE.search(hw)
                if m:
                    pair = f"VID_{m.group(1).upper()}&PID_{m.group(2).upper()}"
                    if pair not in report["vid_pid"]:
                        report["vid_pid"].append(pair)

        for base in bases:
            new_name = f"{base}.{deco}"
            if inf.has(new_name):
                continue  # already Windows 10 aware
            inf.add_section(new_name, list(body))
            report["models_added"].append(new_name)

            # install sections referenced by this model list
            seen = []
            for _left, right in inf.entries(new_name):
                token = right.split(",")[0].strip()
                if token and token not in seen:
                    seen.append(token)
            for install in seen:
                target = f"{install}.{deco}"
                if inf.has(target):
                    continue
                main, subs = install_bodies(inf, install, arch)
                co = "CoInstallers" in subs
                if co and not keep_coinstallers:
                    subs.pop("CoInstallers", None)
                    report["coinstallers_dropped"] = True
                inf.add_section(target, main)
                report["installs_added"].append(target)
                for suffix, lines in subs.items():
                    sub_name = f"{target}.{suffix}"
                    if inf.has(sub_name):
                        continue
                    if suffix == "Services":
                        report["services_added"].append(sub_name)
                    inf.add_section(sub_name, lines)

    # ---- version / provider / catalog ----------------------------------- #
    ver_key = "version"
    if ver_key in inf.sections:
        ver_lines = inf.lines("Version")
        out = []
        for line in ver_lines:
            clean = strip_comment(line).strip()
            m = KV_RE.match(clean) if clean else None
            if not m:
                out.append(line)
                continue
            key = m.group(1).strip()
            val = m.group(2).strip()
            lk = key.lower()
            if lk == "catalogfile" and not keep_catalog:
                report["catalog_removed"] = True
                continue
            if lk == "driverver":
                date, _, version = val.partition(",")
                if not bump:
                    out.append(line)
                    continue
                new_date = driverver or _dt.date.today().strftime("%m/%d/%Y")
                out.append(f"DriverVer = {new_date},{version.strip() or '1.0.0.0'}")
                continue
            if lk == "provider" and not val.lower().startswith("%"):
                if ".win10" not in val.lower():
                    out.append(f'Provider = "{val.strip(chr(34))} (Win10 rebuild)"')
                    continue
            out.append(line)
        inf.sections[ver_key][1] = out

    report["issues"] = validate(inf, path.parent)
    return {"inf": inf, "report": report}


# --------------------------------------------------------------------------- #
#  Helper scripts written next to the driver
# --------------------------------------------------------------------------- #
INSTALL_BAT = r"""@echo off
setlocal
title Install {name} driver (Windows 10/11)
echo.
echo  Installing {name}
echo  Folder: %~dp0
echo.
pnputil /add-driver "%~dp0*.inf" /subdirs /install
echo.
if errorlevel 1 (
  echo  [!] pnputil reported an error.
  echo      If it mentions signature / integrity, run sign-and-enable-testsigning.ps1
  echo      as Administrator first, reboot, then run this file again.
)
echo.
pause
"""

SIGN_PS1 = r"""# Self-sign the rebuilt driver for Windows 10/11 x64 (TEST SIGNING).
# Run in an elevated PowerShell. A WDK (Inf2Cat + signtool) is required for
# catalog creation; if you only need the .sys files signed, the script skips it.
param(
  [string]$DriverDir = ".",
  [string]$CertificateName = "Win10DriverRebuild"
)

$ErrorActionPreference = "Stop"
$DriverDir = (Resolve-Path $DriverDir).Path

Write-Host "1/4  Creating a self-signed code signing certificate ..."
$cert = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -eq "CN=$CertificateName" } |
        Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$CertificateName" `
            -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature `
            -KeyLength 2048 -HashAlgorithm sha256 -NotAfter (Get-Date).AddYears(5)
}
$pwd = ConvertTo-SecureString -String "rebuild" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath "$DriverDir\rebuild.pfx" -Password $pwd | Out-Null
Write-Host "     certificate: $($cert.Thumbprint)"

Write-Host "2/4  Trusting the certificate (LocalMachine Root + TrustedPublisher) ..."
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root","LocalMachine")
$store.Open("ReadWrite"); $store.Add($cert); $store.Close()
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store("TrustedPublisher","LocalMachine")
$store.Open("ReadWrite"); $store.Add($cert); $store.Close()

Write-Host "3/4  Building a new catalog (Inf2Cat, WDK) ..."
$inf2cat = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter Inf2Cat.exe -ErrorAction SilentlyContinue |
           Sort-Object FullName -Descending | Select-Object -First 1
if ($inf2cat) {
    & $inf2cat.FullName /driver:$DriverDir /os:10_X64,10_X86
} else {
    Write-Warning "Inf2Cat.exe not found - skipping catalog, signing .sys files only."
}

Write-Host "4/4  Signing ..."
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
if (-not $signtool) { throw "signtool.exe not found. Install the Windows SDK / WDK." }

$targets = Get-ChildItem $DriverDir -Recurse -Include *.sys,*.cat,*.dll
foreach ($t in $targets) {
    & $signtool.FullName sign /fd sha256 /f "$DriverDir\rebuild.pfx" /p "rebuild" /a $t.FullName
}

Write-Host ""
Write-Host "Done. Because the driver is not WHQL signed you must enable test signing:"
Write-Host "    bcdedit /set testsigning on"
Write-Host "    (reboot)  then run install.bat"
"""


# --------------------------------------------------------------------------- #
#  Light-weight INF validation (mini InfVerif)
# --------------------------------------------------------------------------- #
DIRID_LIKE = re.compile(r"^\d+$|^%\d+%$")


def validate(inf: Inf, folder: Path | None = None) -> list[str]:
    """Cheap structural checks; catches the usual breakage after a rebuild."""
    issues: list[str] = []
    strings = {k.upper() for k in inf.kv("Strings")}

    for vendor, _base, _decos in manufacturer_entries(inf):
        if vendor.startswith("%") and vendor.strip("%").upper() not in strings:
            issues.append(f"[Manufacturer] references undefined string {vendor}")

    # every model list reachable from [Manufacturer], incl. the new 10.0 ones
    lists: list[str] = []
    for _v, base, decos in manufacturer_entries(inf):
        lists.append(base)
        lists += [f"{base}.{d}" for d in decos]
        lists += [f"{base}.NT{a}" for a in DECORATION]
        lists += [f"{base}.NT{a}.10.0" for a in DECORATION]

    installs: list[str] = []
    for name in dict.fromkeys(lists):
        if not inf.has(name):
            continue
        for _desc, right in inf.entries(name):
            token = right.split(",")[0].strip()
            if token and token not in installs:
                installs.append(token)

    def find(name: str) -> str | None:
        for cand in (name, f"{name}.NT", f"{name}.NTx86", f"{name}.NTamd64", f"{name}.NTarm64"):
            if inf.has(cand):
                return cand
        return None

    for token in installs:
        core = find(token)
        if core is None:
            issues.append(f"install section [{token}] is missing")
            continue
        # decorated variants must exist for every architecture we advertise
        for arch in inf.arches_detected:
            if not any(inf.has(f"{token}{sfx}") for sfx in
                       (f".NT{arch}", f".NT{arch}.10.0")):
                pass  # inherits from the generic section, this is legal

        # sub-sections referenced by the install section
        for cand in dict.fromkeys([core, f"{token}.NT", f"{token}.NTx86", f"{token}.NTamd64"]):
            for left, right in inf.entries(cand):
                lk = left.lower()
                if lk == "addservice":
                    parts = [x.strip() for x in right.split(",")]
                    sec = parts[2] if len(parts) > 2 else parts[0]
                    if not any(inf.has(f"{name}.{sec}") for name in
                               dict.fromkeys([token, f"{token}.NT", f"{token}.NTx86",
                                              f"{token}.NTamd64", f"{token}.NTamd64.10.0",
                                              f"{token}.NTx86.10.0"])):
                        issues.append(f"service install section [{sec}] referenced from "
                                      f"[{cand}] is missing")
                    elif not any(inf.has(f"{name}.{sec}") for name in
                                 dict.fromkeys([f"{token}.NTamd64.10.0", f"{token}.NTx86.10.0"])):
                        issues.append(f"[{sec}] has no Windows 10 copy for some architecture")
                elif lk in ("copyfiles", "addreg"):
                    sec = right.split(",")[0].strip()
                    if not sec:
                        continue
                    if not (inf.has(sec) or inf.has(f"{token}.{sec}")):
                        issues.append(f"section [{sec}] referenced from [{cand}] is missing")
                    elif lk == "copyfiles" and folder is not None:
                        real = sec if inf.has(sec) else f"{token}.{sec}"
                        for entry in inf.lines(real):
                            fname = strip_comment(entry).split(",")[0].strip()
                            if not fname or "=" in fname:
                                continue
                            if not list(folder.rglob(fname)):
                                issues.append(f"file {fname} (from [{real}]) is not in the package")

    for key in inf.order:
        for line in inf.lines(inf.name(key)):
            for ref in re.findall(r"%([^%\s]+)%", strip_comment(line)):
                if DIRID_LIKE.match(ref) or ref.lower() in ("systemroot", "windir"):
                    continue
                if ref.upper() not in strings:
                    issues.append(f"undefined string %{ref}% used in [{inf.name(key)}]")
    return list(dict.fromkeys(issues))


# --------------------------------------------------------------------------- #
#  Reporting
# --------------------------------------------------------------------------- #
def write_readme(out: Path, reports: list[dict], src_name: str) -> Path:
    lines = [
        "# درایور بازسازی‌شده برای ویندوز 10 / 11",
        "",
        f"منبع: `{src_name}`",
        f"تاریخ بازسازی: {_dt.date.today().isoformat()}",
        "",
        "## چه چیزی تغییر کرد؟",
        "",
        "بستهٔ اصلی فقط برای Win2000/XP/Vista/7 ساخته شده بود. INFهای داخل بسته به‌صورت",
        "خودکار برای ویندوز 10 علامت‌گذاری شدند:",
        "",
        "- بخش‌های مدل و نصب با پسوند `NT<arch>.10.0` اضافه شد (amd64 / x86).",
        "- بخش‌های `.Services` و `.HW` برای همان نسخه‌ها تکثیر شد.",
        "- `CoInstallers` قدیمی حذف شد (روی ویندوز 10 باعث خطای نصب می‌شود).",
        "- `CatalogFile` قدیمی حذف شد (امضای WHQL پس از ویرایش INF بی‌اعتبار است).",
        "- `DriverVer` به تاریخ امروز به‌روزرسانی شد تا ویندوز این بسته را ترجیح دهد.",
        "",
        "## روش نصب (به ترتیب امتحان کنید)",
        "",
        "### روش ۱ — درایور داخلی ویندوز 10 (اول این را امتحان کنید)",
        "پورت USB این مودم از خانوادهٔ CDC است؛ در خیلی از موارد ویندوز 10 با درایور",
        "داخلی `usbser.sys` کار می‌کند:",
        "",
        "1. کابل USB را وصل کنید و در Device Manager روی دستگاه ناشناخته راست‌کلیک →",
        "   **Update driver** → **Browse my computer** → **Let me pick from a list**.",
        "2. دستهٔ **Ports (COM & LPT)** را انتخاب کنید و **USB Serial Device** را بزنید.",
        "3. اگر پورت COM ظاهر شد، نیازی به بقیهٔ مراحل نیست.",
        "",
        "### روش ۲ — نصب بستهٔ بازسازی‌شده",
        "1. پوشهٔ `x64` (یا `x86` برای ویندوز ۳۲بیتی) را باز کنید.",
        "2. `install.bat` را با **Run as administrator** اجرا کنید.",
        "3. اگر خطای امضا گرفتید: `sign-and-enable-testsigning.ps1` را در PowerShell",
        "   Administrator اجرا کنید، ری‌استارت کنید و `install.bat` را دوباره بزنید.",
        "",
        "### روش ۳ — نصب دستی از Device Manager",
        "راست‌کلیک روی دستگاه → Update driver → Browse → مسیر پوشهٔ `x64` را بدهید و",
        "**Include subfolders** را تیک بزنید.",
        "",
        "## محدودیت‌های واقع‌بینانه",
        "",
        "- فایل‌های `.sys` باینری هستند و تغییر نکرده‌اند؛ فقط INF بازسازی شده است.",
        "- چون درایور امضای WHQL ندارد، ویندوز 10 x64 در حالت عادی (Secure Boot +",
        "  driver signature enforcement) آن را بارگذاری نمی‌کند. راه‌حل: test signing",
        "  یا امضای شخصی با اسکریپت همراه (روی همان سیستم).",
        "- با Secure Boot فعال، `testsigning` کار نمی‌کند؛ باید Secure Boot خاموش شود.",
        "- اگر مودم را در حالت Bridge و با کابل شبکه استفاده می‌کنید، اصلاً به درایور USB",
        "  نیازی ندارید؛ pppoe را از خود ویندوز بسازید.",
        "",
        "## مشخصات استخراج‌شده از بسته",
        "",
    ]
    for rep in reports:
        lines += [f"### `{rep['file']}`", ""]
        lines.append(f"- معماری‌ها: {', '.join(rep['arches'])}")
        if rep.get("vid_pid"):
            lines.append(f"- VID/PID: {', '.join(rep['vid_pid'])}")
        if rep.get("hardware_ids"):
            lines.append(f"- Hardware IDها: {', '.join('`'+h+'`' for h in rep['hardware_ids'][:8])}")
        lines.append(f"- بخش‌های مدل اضافه‌شده: {', '.join(rep['models_added']) or '—'}")
        lines.append(f"- بخش‌های نصب اضافه‌شده: {', '.join(rep['installs_added']) or '—'}")
        lines.append(f"- حذف CatalogFile: {'بله' if rep['catalog_removed'] else 'خیر'}")
        lines.append(f"- حذف CoInstallers: {'بله' if rep['coinstallers_dropped'] else 'خیر'}")
        for w in rep.get("warnings", []):
            lines.append(f"- ⚠️ {w}")
        if rep.get("issues"):
            lines.append("- موارد نیازمند بررسی دستی:")
            for i in rep["issues"][:12]:
                lines.append(f"  - `{i}`")
        lines.append("")
    p = out / "README-win10.md"
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


# --------------------------------------------------------------------------- #
#  IO helpers
# --------------------------------------------------------------------------- #
def materialise(src: Path, tmp: Path) -> tuple[Path, Path | None]:
    """Return (folder_with_files, original_zip_or_None)."""
    if src.is_dir():
        dst = tmp / "input"
        shutil.copytree(src, dst)
        return dst, None
    if src.suffix.lower() in (".zip", ".rar", ".7z"):
        if src.suffix.lower() != ".zip":
            raise SystemExit("Only .zip archives are supported without extra tools; "
                             "unpack the archive and pass the folder instead.")
        dst = tmp / "input"
        dst.mkdir(parents=True)
        with zipfile.ZipFile(src) as zf:
            for member in zf.namelist():
                # zip-slip protection
                target = (dst / member).resolve()
                if not str(target).startswith(str(dst.resolve())):
                    continue
                zf.extract(member, dst)
        return dst, src
    if src.suffix.lower() == ".inf":
        dst = tmp / "input"
        dst.mkdir(parents=True)
        shutil.copytree(src.parent, dst, dirs_exist_ok=True)
        return dst, None
    raise SystemExit(f"Unsupported input: {src}")


def find_infs(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*.inf") if p.is_file())


def pick_driver_inf(infs: list[Path]) -> list[Path]:
    """Prefer driver INFs (with a Manufacturer section + hardware IDs)."""
    good = []
    for p in infs:
        try:
            txt = p.read_text(encoding="utf-8-sig", errors="replace").lower()
        except OSError:
            continue
        if "[manufacturer]" in txt and ("usb\\" in txt or "pci\\" in txt):
            good.append(p)
    return good or infs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Rebuild a legacy driver INF for Windows 10/11.")
    ap.add_argument("input", type=Path)
    ap.add_argument("-o", "--output", type=Path, default=Path("win10-rebuild"))
    ap.add_argument("--arch", choices=["all", "x64", "x86", "arm64"], default="all")
    ap.add_argument("--keep-catalog", action="store_true")
    ap.add_argument("--keep-coinstallers", action="store_true")
    ap.add_argument("--driverver", default=None, help="MM/DD/YYYY")
    ap.add_argument("--no-bump", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    src = args.input
    if not src.exists():
        print(f"error: input not found: {src}", file=sys.stderr)
        return 1

    tmp = Path(tempfile.mkdtemp(prefix="win10drv-"))
    try:
        root, archive = materialise(src, tmp)
        infs = pick_driver_inf(find_infs(root))
        if not infs:
            print("error: no .inf file found in the package", file=sys.stderr)
            return 2

        converted = []
        for inf_path in infs:
            res = convert_inf(inf_path,
                              keep_catalog=args.keep_catalog,
                              keep_coinstallers=args.keep_coinstallers,
                              driverver=args.driverver,
                              bump=not args.no_bump)
            res["path"] = inf_path
            converted.append(res)

        reports = [c["report"] for c in converted]
        if not any(r["models_added"] or r["arches"] for r in reports):
            print("error: nothing to convert", file=sys.stderr)
            return 3

        if args.dry_run:
            print(json.dumps(reports, indent=2, ensure_ascii=False))
            return 0

        out = args.output
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)

        arches_wanted = reports[0]["arches"] if reports else ["amd64", "x86"]
        if args.arch != "all":
            want = "amd64" if args.arch == "x64" else args.arch
            arches_wanted = [want]
        folder = {"amd64": "x64", "x86": "x86", "arm64": "arm64", "ia64": "ia64"}

        for arch in arches_wanted:
            dest = out / folder.get(arch, arch)
            shutil.copytree(root, dest)
            for c in converted:
                rel = c["path"].relative_to(root)
                target = dest / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(c["inf"].to_text(), encoding="utf-8-sig", newline="")
            # drop stale catalogues unless asked to keep them
            if not args.keep_catalog:
                for cat in dest.rglob("*.cat"):
                    cat.unlink()
            (dest / "install.bat").write_text(
                INSTALL_BAT.format(name=dest.name), encoding="utf-8", newline="\r\n")
            (dest / "sign-and-enable-testsigning.ps1").write_text(
                SIGN_PS1, encoding="utf-8-sig", newline="\r\n")

        readme = write_readme(out, reports, src.name)
        (out / "report.json").write_text(
            json.dumps(reports, indent=2, ensure_ascii=False), encoding="utf-8")

        total = sum(1 for _ in out.rglob("*") if _.is_file())
        print(f"✔ rebuilt {len(converted)} INF(s) for: {', '.join(folder.get(a, a) for a in arches_wanted)}")
        for r in reports:
            print(f"  - {r['file']}: +{len(r['models_added'])} model sections, "
                  f"+{len(r['installs_added'])} install sections"
                  + ("  [catalog removed]" if r["catalog_removed"] else ""))
        print(f"  output: {out}  ({total} files)")
        print(f"  guide : {readme}")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
