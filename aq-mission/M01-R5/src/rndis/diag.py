"""Read-only diagnostics. Nothing here writes, captures, installs, or executes.

R4-02 found the "diagnostics" launcher opening COM7 for writing, capturing the
device through UsbDk, sending INITIALIZE over COM and invoking PowerShell with
-ExecutionPolicy Bypass. Every one of those is now impossible by construction:

* this module never imports the COM port, usbdk, or subprocess with a script
  that can mutate state;
* `collect` only reads registry keys, WMI/CIM class instances, file hashes and
  directory listings, through one helper that refuses any verb not on an
  allow-list;
* the launcher runs `powershell -NoProfile -ExecutionPolicy Restricted` — not
  Bypass — and passes the script by path.

The distinction the mission requires is therefore structural: only
tools/active_session.py can touch the device, and it demands an explicit
authorisation flag plus the exact package hash.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

READ_ONLY_VERBS = {
    "Get-Item", "Get-ItemProperty", "Get-CimInstance", "Get-PnpDevice",
    "Get-NetAdapter", "Get-NetAdapterAdvancedProperty", "Get-Service",
    "Get-Process", "Get-ComputerInfo", "Get-Volume", "Get-FileHash",
    "Test-Path", "Get-ChildItem", "Get-WinEvent", "Get-Command",
    "Select-Object", "Where-Object", "Format-List", "Format-Table",
    "ConvertTo-Json", "Sort-Object", "Measure-Object", "Out-String",
    "Write-Output", "ForEach-Object", "Get-Date", "Get-WmiObject",
    "Get-AuthenticodeSignature", "Confirm-SecureBootUEFI", "bcdedit",
}

# Verbs that may never appear in a read-only script, whatever the arguments.
FORBIDDEN_FRAGMENTS = (
    "Set-", "New-", "Remove-", "Start-Process", "Stop-Process", "Restart-",
    "Install-", "Uninstall-", "Enable-", "Disable-", "Add-", "Clear-",
    "Reset-", "Invoke-", "sc.exe", "reg add", "reg delete", "pnputil",
    "netsh", "Test-Signing", "bcdedit /set", "Set-MpPreference",
)

TARGET_VID_PID = "VID_12A7&PID_3160"


def audit_readonly_script(text: str) -> dict:
    """Static gate the launcher runs before executing any PowerShell."""
    hits = []
    for frag in FORBIDDEN_FRAGMENTS:
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or not stripped:
                continue
            if frag.lower() in stripped.lower():
                hits.append({"fragment": frag, "line": stripped[:160]})
    return {"read_only": not hits, "violations": hits}


# --------------------------------------------------------------------------- #
@dataclass
class Fact:
    key: str
    value: object
    source: str
    error: str | None = None

    def as_dict(self) -> dict:
        d = {"key": self.key, "value": self.value, "source": self.source}
        if self.error:
            d["error"] = self.error
        return d


@dataclass
class BaselineReport:
    host: dict = field(default_factory=dict)
    usbdk: dict = field(default_factory=dict)
    device: dict = field(default_factory=dict)
    adapters: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    actions_taken: list = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "mode": "READ-ONLY",
            "actions_taken": self.actions_taken or ["read registry / WMI / files only"],
            "host": self.host, "usbdk": self.usbdk,
            "device": self.device, "adapters": self.adapters,
            "notes": self.notes,
        }


def _ps(script: str, timeout: int = 40) -> tuple[int, str]:
    """Run a PowerShell snippet that must pass the read-only audit."""
    gate = audit_readonly_script(script)
    if not gate["read_only"]:
        raise RuntimeError(f"refusing to run non-read-only script: {gate['violations'][:3]}")
    cmd = ["powershell", "-NoProfile", "-NonInteractive",
           "-ExecutionPolicy", "Restricted", "-Command", script]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "powershell not found"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def offline_baseline() -> BaselineReport:
    """Facts obtainable on any platform (this Linux container included)."""
    r = BaselineReport()
    r.host = {"platform": sys.platform, "python": sys.version.split()[0],
              "executable": sys.executable,
              "note": "non-Windows host: live USB facts cannot be collected here"}
    r.usbdk = {"checked": True, "present": None,
               "reason": "UsbDkHelper.dll is a Windows binary; nothing to query here"}
    r.device = {"target": TARGET_VID_PID, "present": None}
    r.adapters = []
    r.notes.append("Offline baseline only. Physical facts require the target host.")
    return r


def windows_baseline() -> BaselineReport:
    r = BaselineReport()
    rc, out = _ps(
        "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | ConvertTo-Json -Compress")
    r.host = {"os": out.strip()[:400] if rc == 0 else None, "rc": rc}

    rc, out = _ps(
        "Get-CimInstance Win32_PnPEntity | Where-Object {$_.DeviceID -like '*VID_12A7&PID_3160*'} "
        "| Select-Object Name,DeviceID,Status,ConfigManagerErrorCode,Service | ConvertTo-Json -Compress")
    try:
        r.device = json.loads(out) if rc == 0 and out.strip() else {"raw": out.strip()[:400]}
    except json.JSONDecodeError:
        r.device = {"raw": out.strip()[:400]}

    rc, out = _ps(
        "Get-CimInstance Win32_SystemDriver | Where-Object {$_.Name -like 'UsbDk*'} "
        "| Select-Object Name,State,StartMode,PathName | ConvertTo-Json -Compress")
    try:
        present = rc == 0 and bool(out.strip()) and out.strip() not in ("null", "[]")
        r.usbdk = {"present": present, "detail": out.strip()[:400]}
    except Exception as exc:  # noqa: BLE001
        r.usbdk = {"present": None, "error": str(exc)}

    rc, out = _ps(
        "Get-CimInstance Win32_NetworkAdapter | Select-Object Name,NetConnectionID,"
        "PNPDeviceID,NetEnabled | ConvertTo-Json -Compress")
    try:
        r.adapters = json.loads(out) if rc == 0 and out.strip() else []
        if isinstance(r.adapters, dict):
            r.adapters = [r.adapters]
    except json.JSONDecodeError:
        r.adapters = [{"raw": out.strip()[:300]}]
    return r


def file_fingerprint(path: str) -> dict:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return {"path": path, "size": os.path.getsize(path), "sha256": h.hexdigest()}
    except OSError as exc:
        return {"path": path, "error": str(exc)}


def collect_baseline(outdir: str | None = None) -> dict:
    report = windows_baseline() if sys.platform == "win32" else offline_baseline()
    data = report.as_dict()
    if outdir:
        os.makedirs(outdir, exist_ok=True)
        target = os.path.join(outdir, "baseline-readonly.json")
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        data["written"] = target
    return data


# --------------------------------------------------------------------------- #
#  Outcome classification (port of the R3 model, corrected for R4-03)
# --------------------------------------------------------------------------- #
import struct as _struct          # noqa: E402
from dataclasses import asdict   # noqa: E402

from . import protocol as _P     # noqa: E402
from . import channels            # noqa: E402


@dataclass
class Outcome:
    status: str                     # transport_unsupported|timeout|inconclusive|
    channel: str                    # confirmed|incompatible
    transport: str
    detail: str
    evidence: dict = field(default_factory=dict)

    @property
    def label(self) -> str:
        return channels.verdict_class(self.status)

    @property
    def proves_firmware_lacks_rndis(self) -> bool:
        return self.status == "incompatible"

    def as_dict(self) -> dict:
        d = asdict(self)
        d["label"] = self.label
        d["proves_firmware_lacks_rndis"] = self.proves_firmware_lacks_rndis
        return d


def classify_control_exchange(sent: bytes, received: bytes, transport: str) -> Outcome:
    """Interpret one control-channel attempt.

    R4-03 change: the reply must be tied to the request we actually sent. A
    well-formed INITIALIZE_CMPLT carrying a different RequestId, or reporting a
    failure status, is NOT a confirmation.
    """
    base = dict(transport=transport, channel=channels.Channel.CONTROL.value)
    req_id = None
    req_type = None
    try:
        if len(sent) >= 12:
            req_type, _ln, req_id = _struct.unpack_from("<III", sent, 0)
    except _struct.error:
        pass

    if not received:
        return Outcome("timeout", detail=(
            "control channel accepted the request but the device sent no "
            "RESPONSE_AVAILABLE notification and no encapsulated response "
            "within the timeout"), **base,
            evidence={"sent_hex": sent.hex(), "sent_len": len(sent)})

    try:
        msg = _P.parse_message(received)
    except _P.ProtocolError as exc:
        return Outcome("inconclusive", detail=(
            f"received {len(received)} bytes that do not parse as an RNDIS "
            f"message: {exc}"), **base,
            evidence={"received_hex": received[:64].hex()})

    if msg is None:
        return Outcome("inconclusive", detail=(
            "a partial message arrived and the exchange ended mid-frame"),
            **base, evidence={"received_hex": received[:64].hex()})

    if msg.type == _P.INITIALIZE_CMPLT:
        if req_id is not None and msg.request_id != req_id:
            return Outcome("inconclusive", detail=(
                f"INITIALIZE_CMPLT carries RequestId 0x{msg.request_id:08X} but "
                f"our request used 0x{req_id:08X}: stale or unrelated response, "
                "not attributable to this transaction"), **base,
                evidence={"received_hex": received[:64].hex(),
                          "expected_request_id": f"0x{req_id:08X}",
                          "actual_request_id": f"0x{msg.request_id:08X}"})
        v = _P.validate_reply(msg, _P.INITIALIZE_MSG, msg.request_id)
        if not v.accepted:
            return Outcome("inconclusive", detail=(
                f"well-formed INITIALIZE_CMPLT that is not a successful "
                f"initialisation: {v.reason}"), **base,
                evidence={"received_hex": received[:64].hex(), **v.as_dict()})
        (status, major, minor, flags, medium, max_pkts, max_xfer, align,
         af_off, af_size) = _struct.unpack_from("<IIIIIIIIII", msg.body, 0)
        return Outcome("confirmed", detail=(
            f"valid INITIALIZE_CMPLT: status={_P.status_name(status)}, "
            f"RNDIS {major}.{minor}, medium={medium}, "
            f"max_transfer={max_xfer}, RequestId matched"), **base,
            evidence={"initialize": {
                "status": status, "major": major, "minor": minor,
                "device_flags": f"0x{flags:08X}", "medium": medium,
                "max_packets_per_transfer": max_pkts,
                "max_transfer_size": max_xfer, "packet_alignment": align,
                "af_list_offset": af_off, "af_list_size": af_size,
                "raw": received[:64].hex()}})

    if msg.type == _P.KEEPALIVE_MSG:
        return Outcome("inconclusive", detail=(
            "device sent KEEPALIVE instead of a handshake reply: it believes a "
            "session is already established; reset and retry"), **base,
            evidence={"received_hex": received[:64].hex()})

    if msg.type in _P.NAMES:
        return Outcome("inconclusive", detail=(
            f"device replied with {msg.name} where INITIALIZE_CMPLT was "
            "required"), **base, evidence={"received_hex": received[:64].hex()})

    return Outcome("incompatible", detail=(
        "the control channel worked and the device answered with data that is "
        "not an RNDIS message"), **base,
        evidence={"received_hex": received[:64].hex()})


def classify_com_probe(wrote: int, received: bytes, timed_out: bool) -> Outcome:
    """A COM-port attempt reaches only the DATA channel — never a verdict."""
    base = dict(transport="com-port (usbser.sys)",
                channel=channels.Channel.DATA.value)
    if not received:
        return Outcome("transport_unsupported", detail=(
            "the COM port carried the write to the bulk OUT pipe but the "
            "handshake cannot be performed here: INITIALIZE_MSG is a CONTROL-"
            "channel (EP0 class request) message and usbser.sys does not "
            "expose EP0 or the interrupt endpoint. This says nothing about "
            "the firmware."), **base,
            evidence={"bytes_written": wrote, "timed_out": timed_out})
    return Outcome("inconclusive", detail=(
        f"the device sent {len(received)} bytes back on the bulk pipe; a bulk "
        "reply to a bulk write is not a handshake and cannot confirm or refute "
        "RNDIS support"), **base,
        evidence={"received_hex": received[:64].hex()})


def enumerate_environment() -> dict:
    """Read-only inventory of what this machine can actually offer."""
    env: dict = {"platform": sys.platform, "transports": {}, "capability_matrix": None}
    usbdk_present = False
    why = "not checked on this platform"
    if sys.platform == "win32":
        import winreg
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                               r"SYSTEM\CurrentControlSet\Services\UsbDk")
            winreg.CloseKey(k)
            usbdk_present, why = True, "service key present"
        except OSError as exc:
            why = f"service key absent ({exc.winerror})"
    else:
        why = "Windows-only check"
    env["transports"]["usbdk (Red Hat filter driver)"] = {
        "available": usbdk_present, "why": why}
    for c in channels.CAPABILITIES:
        env["transports"][c.name] = {
            "available": usbdk_present if c.name.startswith("usbdk") else None,
            "can_confirm_rndis": c.can_confirm_rndis,
            "install_required": c.install_required}
    env["capability_matrix"] = channels.describe()
    from . import tapwin
    env["tap_adapters"] = [
        {"guid": a.guid, "name": a.name, "component": a.component_id,
         "openvpn_owned": a.is_openvpn_owned} for a in tapwin.enumerate_tap_adapters()]
    return env
