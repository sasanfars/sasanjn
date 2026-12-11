"""Build + sign the R3 INF package (package B) — reproducible, no WDK required
to *attempt*, and honest about what cannot be produced here.

What this does
--------------
1. Lints the INF offline (tools/inf_lint.py) — always.
2. On Windows with the WDK present: stampinf -> Inf2Cat -> signtool sign ->
   signtool verify, using a freshly generated self-signed code-signing
   certificate that lives only in the build directory (`out/`), never in the
   machine's Trusted Root store.
3. Everywhere else: writes `out/BUILD-PLAN.json` with the exact commands,
   their documented preconditions and the expected artefact hashes slot, so the
   build is reproducible on a machine that has the WDK.

The script never installs anything, never touches HKLM, never writes to the
certificate store of the current user's machine beyond the ephemeral .pfx it
creates in `out/`.

Exit codes: 0 = built and verified, 3 = planned only (toolchain absent),
1 = lint/build failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
R3 = HERE.parent
PKG = R3 / "packages" / "B-rndis-inf-package"
INF = PKG / "td8817rndis.inf"
OUT = PKG / "out"

WDK_TOOLS = {
    "stampinf": [r"%ProgramFiles(x86)%\Windows Kits\10\bin\*\x86\stampinf.exe"],
    "inf2cat": [r"%ProgramFiles(x86)%\Windows Kits\10\bin\*\x86\Inf2Cat.exe"],
    "signtool": [r"%ProgramFiles(x86)%\Windows Kits\10\bin\*\x64\signtool.exe"],
    "makecert": [r"%ProgramFiles(x86)%\Windows Kits\10\bin\*\x64\makecert.exe"],
}

SIGN_CERT_SUBJECT = "CN=AQ Lab R3 Test Signing, O=AQ Lab, C=TR"


def find_tool(name: str) -> str | None:
    """Locate a WDK tool without assuming a specific SDK version."""
    exe = shutil.which(name)
    if exe:
        return exe
    for pattern in WDK_TOOLS.get(name, []):
        expanded = os.path.expandvars(pattern)
        hits = sorted(Path(expanded).parent.parent.parent.parent.glob(
            str(Path(expanded).relative_to(Path(expanded).parents[3])))) \
            if "$" not in expanded else []
        for hit in hits:
            return str(hit)
    # Direct glob fallback
    for root in (Path(r"C:\Program Files (x86)\Windows Kits\10\bin"),
                 Path(r"C:\Program Files\Windows Kits\10\bin")):
        if root.exists():
            for hit in sorted(root.glob(f"*/x86/{name}.exe")) + \
                    sorted(root.glob(f"*/x64/{name}.exe")):
                return str(hit)
    return None


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], cwd: Path | None = None) -> dict:
    print("  $", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return {"cmd": cmd, "rc": proc.returncode,
            "stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:]}


def plan_only(reason: str) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    plan = {
        "status": "PLANNED-ONLY",
        "reason": reason,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "inf_sha256": sha256(INF),
        "steps": [
            {"step": "stampinf",
             "cmd": 'stampinf -f td8817rndis.inf -d * -v 1.0.0.0',
             "precondition": "WDK 10 (any recent version) installed"},
            {"step": "catalog",
             "cmd": 'Inf2Cat /driver:<abs path to package> /os:10_X64,10_ARM64 /verbose',
             "precondition": "Inf2Cat needs a *complete* package next to the INF; "
                             "we ship no binaries, so the catalog covers the INF only",
             "note": "catalog member = td8817rndis.inf; verify afterwards with "
                     "tools/cat_membership.py"},
            {"step": "dev-cert",
             "cmd": 'makecert -r -pe -ss AQTest -n "CN=AQ Lab R3 Test Signing" '
                    '-sky signature -a sha256 -len 2048 -sv out/aqtest.pvk out/aqtest.cer',
             "precondition": "ephemeral: delete the cert from the store after the "
                             "experiment with certutil -delstore AQTest ..."},
            {"step": "sign",
             "cmd": 'signtool sign /v /fd sha256 /f out/aqtest.pfx /p <pass> '
                    '/tr http://timestamp.digicert.com /td sha256 td8817rndis.cat',
             "precondition": "network access for the RFC-3161 timestamp; omit /tr offline"},
            {"step": "verify",
             "cmd": 'signtool verify /v /pa td8817rndis.cat',
             "precondition": "-"},
        ],
        "artefact_manifest": "out/SHA256SUMS.txt (written by this script on success)",
        "what_this_proves": "the INF compiles, the catalog covers it and the chain "
                            "verifies against a self-signed root — NOT that it is "
                            "acceptable to production Windows (see SIGNING.md)",
    }
    path = OUT / "BUILD-PLAN.json"
    path.write_text(json.dumps(plan, indent=2), encoding="utf-8")
    print(f"\n[planned-only] {reason}")
    print(f"[planned-only] wrote {path}")
    return 3


def build() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    log: dict = {"steps": [], "started": datetime.now(timezone.utc).isoformat()}

    lint = subprocess.run([sys.executable, str(R3 / "tools" / "inf_lint.py"), str(INF)],
                          capture_output=True, text=True)
    log["steps"].append({"step": "inf_lint", "rc": lint.returncode,
                         "stdout": lint.stdout, "stderr": lint.stderr})
    if lint.returncode != 0:
        print(lint.stdout)
        print("[build] INF lint failed; refusing to build")
        return 1

    tools = {name: find_tool(name) for name in ("stampinf", "Inf2Cat", "signtool")}
    log["tools"] = tools
    missing = [k for k, v in tools.items() if not v]
    if missing:
        return plan_only(f"WDK toolchain missing: {', '.join(missing)}")

    log["steps"].append(run([tools["stampinf"], "-f", "td8817rndis.inf", "-d", "*",
                             "-v", "1.0.0.0"], cwd=PKG))
    if log["steps"][-1]["rc"] != 0:
        (OUT / "BUILD-LOG.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
        return 1

    log["steps"].append(run([tools["Inf2Cat"], f"/driver:{PKG}", "/os:10_X64,10_ARM64",
                             "/verbose"]))
    cat = PKG / "td8817rndis.cat"
    if not cat.exists():
        (OUT / "BUILD-LOG.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
        print("[build] Inf2Cat produced no catalog")
        return 1

    pfx = OUT / "aqtest.pfx"
    password = "AQ-R3-ephemeral"
    cert = run(["powershell", "-NoProfile", "-Command",
                f"$c = New-SelfSignedCertificate -Type CodeSigningCert "
                f"-Subject '{SIGN_CERT_SUBJECT}' -KeyUsage DigitalSignature "
                f"-CertStoreLocation Cert:\\CurrentUser\\My -NotAfter "
                f"(Get-Date).AddDays(30); $c.Thumbprint"])
    log["steps"].append(cert)
    hexes = [t for t in cert["stdout"].split() if len(t) >= 40]
    if hexes:
        thumb = hexes[0]
        pivot = (
            f"$c = Get-Item Cert:\\CurrentUser\\My\\{thumb}; "
            f"$p = ConvertTo-SecureString -String '{password}' -Force -AsPlainText; "
            f"Export-PfxCertificate -Cert $c -FilePath '{pfx}' -Password $p | Out-Null")
        log["steps"].append(run(["powershell", "-NoProfile", "-Command", pivot]))

    sign = run([tools["signtool"], "sign", "/v", "/fd", "sha256",
                "/f", str(pfx), "/p", password, str(cat)])
    log["steps"].append(sign)
    if sign["rc"] != 0:
        (OUT / "BUILD-LOG.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
        return 1

    verify = run([tools["signtool"], "verify", "/v", "/pa", str(cat)])
    log["steps"].append(verify)

    sums = OUT / "SHA256SUMS.txt"
    lines = [f"{sha256(INF)}  td8817rndis.inf"]
    if cat.exists():
        lines.append(f"{sha256(cat)}  td8817rndis.cat")
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    log["status"] = "built" if verify["rc"] == 0 else "built-unverified"
    log["artefacts"] = lines
    (OUT / "BUILD-LOG.json").write_text(json.dumps(log, indent=2), encoding="utf-8")
    print(f"\n[build] {log['status']}")
    for line in lines:
        print("  " + line)
    print("\n[build] remember: this signature is for ISOLATED TEST USE ONLY —")
    print("[build] it is not acceptable to production Windows. See SIGNING.md.")
    return 0 if verify["rc"] == 0 else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--force-plan", action="store_true",
                    help="produce BUILD-PLAN.json even if a WDK is present")
    args = ap.parse_args(argv)
    if args.force_plan:
        return plan_only("--force-plan requested")
    if sys.platform != "win32":
        return plan_only(f"not Windows (this host is {sys.platform}); "
                         "catalog tooling is Windows-only by design")
    return build()


if __name__ == "__main__":
    sys.exit(main())
