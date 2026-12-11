"""Four-way diagnostic classifier + channel-aware probes.

Why this file exists
--------------------
The R3 `--probe` only spoke the DATA channel and called a timeout "NOT_RNDIS".
That was a category error: on this hardware the control channel is unreachable
through a COM port at all (see channels.py). This module implements the
taxonomy the owner asked for, and refuses to promote a transport limitation
into a protocol conclusion.

Outcomes
--------
  TRANSPORT_UNSUPPORTED  the transport cannot reach the channel the test needs
  TIMEOUT                the transport *can* reach it, but nothing arrived
  INCONCLUSIVE           something arrived and cannot be interpreted
  CONFIRMED_RNDIS        a valid INITIALIZE_CMPLT arrived on the control channel
  PROTOCOL_INCOMPATIBLE  the control channel worked and the device answered
                         something that is definitively not RNDIS
"""
from __future__ import annotations

import json
import struct
import time
from dataclasses import dataclass, field, asdict

from . import channels, protocol as P


@dataclass
class Outcome:
    status: str                      # one of channels.verdict_class keys
    channel: str
    transport: str
    detail: str
    evidence: dict = field(default_factory=dict)

    # -- classification helpers ------------------------------------------- #
    @property
    def label(self) -> str:
        return channels.verdict_class(self.status)

    @property
    def proves_firmware_lacks_rndis(self) -> bool:
        """Only one outcome licenses this conclusion."""
        return self.status == "incompatible"

    def as_dict(self) -> dict:
        d = asdict(self)
        d["label"] = self.label
        d["proves_firmware_lacks_rndis"] = self.proves_firmware_lacks_rndis
        return d


def classify_control_exchange(sent: bytes, received: bytes,
                             transport: str) -> Outcome:
    """Interpret a control-channel attempt.  This is the only function allowed
    to produce a firmware verdict."""
    base = dict(transport=transport, channel=channels.Channel.CONTROL.value)

    if not received:
        return Outcome("timeout", detail=(
            "control channel accepted the request but the device sent no "
            "RESPONSE_AVAILABLE notification and no encapsulated response "
            "within the timeout"), **base,
            evidence={"sent_hex": sent.hex(), "sent_len": len(sent)})

    msg = None
    try:
        msg = P.parse_message(received)
    except P.RndisError as exc:
        return Outcome("inconclusive", detail=(
            f"received {len(received)} bytes that do not parse as an RNDIS "
            f"message: {exc}"), **base,
            evidence={"received_hex": received[:64].hex()})

    if msg is not None and msg.type == P.INITIALIZE_CMPLT:
        try:
            res = msg.parse_initialize_cmplt()
        except P.RndisError as exc:
            return Outcome("inconclusive", detail=f"malformed INITIALIZE_CMPLT: {exc}",
                           **base, evidence={"received_hex": received[:64].hex()})
        return Outcome("confirmed", detail=(
            f"valid INITIALIZE_CMPLT: status={P.status_name(res.status)}, "
            f"RNDIS {res.major}.{res.minor}, medium={res.media_name}, "
            f"max_transfer={res.max_transfer_size}"), **base,
            evidence={"initialize": res.__dict__ | {"raw": res.raw.hex()}})

    if msg is None:
        return Outcome("inconclusive", detail=(
            "a partial message arrived and the exchange ended mid-frame"),
            **base, evidence={"received_hex": received[:64].hex()})

    if msg.type == P.KEEPALIVE_MSG:
        return Outcome("inconclusive", detail=(
            "device sent KEEPALIVE instead of a handshake reply: it believes a "
            "session is already established; reset and retry"),
            **base, evidence={"received_hex": received[:64].hex()})

    # A well-formed RNDIS message that is not the handshake reply, or a
    # non-RNDIS payload: the device received and answered on the control
    # channel but is not speaking this protocol correctly.
    if msg.type in P.NAMES:
        return Outcome("inconclusive", detail=(
            f"device replied with {msg.name} where INITIALIZE_CMPLT was "
            "required"), **base, evidence={"received_hex": received[:64].hex()})

    return Outcome("incompatible", detail=(
        "the control channel worked and the device answered with data that is "
        "not an RNDIS message"), **base,
        evidence={"received_hex": received[:64].hex()})


def classify_com_probe(wrote: int, received: bytes, timed_out: bool) -> Outcome:
    """A COM-port attempt can only ever reach the DATA channel.

    Both possible results are transport statements.  This function *cannot*
    return 'incompatible' — that is the whole point of the file.
    """
    base = dict(transport="com-port (usbser.sys)", channel=channels.Channel.DATA.value)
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


def classify_wedge_test(wrote_before: bool, wrote_after_ok: bool,
                        error_after: str | None) -> Outcome:
    """Interpret the malformed-frame (wedge) test on the bulk pipe.

    The test writes a deliberately invalid RNDIS frame.  A device that parses
    bulk data as RNDIS must choke on it; a transport that merely buffers bytes
    will not notice.  This distinguishes 'the bulk pipe really reaches RNDIS
    framing logic' from 'the COM port is a byte sink' — still without making
    any claim about the control channel.
    """
    base = dict(transport="com-port (usbser.sys)", channel=channels.Channel.DATA.value)
    if wrote_after_ok and not error_after:
        return Outcome("inconclusive", detail=(
            "the deliberately malformed frame produced no visible effect: "
            "either the transport absorbed it or the firmware ignored it. "
            "Insufficient to conclude anything."), **base,
            evidence={"wrote_before": wrote_before, "error_after": error_after})
    return Outcome("inconclusive", detail=(
        "the malformed frame caused a transport-level failure, which shows the "
        "bulk pipe is live and buffered but still says nothing about the "
        "control channel"), **base,
        evidence={"wrote_before": wrote_before, "error_after": error_after})


# --------------------------------------------------------------------------- #
#  Channel enumeration — reachable without the hardware
# --------------------------------------------------------------------------- #
def enumerate_environment() -> dict:
    """Report which transports exist on this machine, without installing any."""
    import sys
    from . import npcap

    env: dict = {"platform": sys.platform, "python": sys.version.split()[0],
                 "transports": {}}

    # COM readiness: does a COM port even exist to try?
    if sys.platform == "win32":
        try:
            from . import winserial  # noqa: F401
            env["transports"]["com-port (usbser.sys)"] = {
                "available": True, "why": "ctypes Win32 serial layer is importable"}
        except Exception as exc:  # noqa: BLE001
            env["transports"]["com-port (usbser.sys)"] = {
                "available": False, "why": str(exc)}
    else:
        env["transports"]["com-port (usbser.sys)"] = {
            "available": False, "why": "not Windows"}

    # UsbDk: look for the filter driver service/registry key; never install it.
    usbdk_present = False
    if sys.platform == "win32":
        import winreg
        for path in (r"SYSTEM\CurrentControlSet\Services\UsbDk",
                     r"SYSTEM\CurrentControlSet\Services\usbdk"):
            try:
                winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path).Close()
                usbdk_present = True
                break
            except OSError:
                continue
    env["transports"]["usbdk (Red Hat filter driver)"] = {
        "available": usbdk_present,
        "why": "service key present" if usbdk_present else
               "not installed (a separate, owner-approved action)"}

    # WinUSB / libusbK: cannot be used without a device-specific INF.
    for name in ("winusb (function driver swap)", "libusbK / libusb-winf32 (filter or function)"):
        env["transports"][name.replace("libusb-winf32", "libusb-win32")] = {
            "available": False,
            "why": "requires a device-specific INF with a valid catalog "
                   "(same signing wall as package B)"}

    ok, why = npcap.available()
    env["transports"]["usb capture (USBPcap/Npcap)"] = {"available": ok, "why": why}

    env["capability_matrix"] = channels.describe()
    return env


def write_report(path: str, env: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(env, fh, indent=2, ensure_ascii=False)
