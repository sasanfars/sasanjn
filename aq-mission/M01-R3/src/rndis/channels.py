"""Channel model — which USB pipe carries which part of RNDIS, and what a
given transport can and cannot reach.

This module exists because of a real defect in the R3 `--probe` design:

    RNDIS does NOT carry its control messages on the bulk data pipe.
    Microsoft's "Control Channel Characteristics" page defines them as
    CDC class requests on the default control pipe (EP0):

        SEND_ENCAPSULATED_COMMAND   bmRequestType 0x21  bRequest 0x00
        GET_ENCAPSULATED_RESPONSE   bmRequestType 0xA1  bRequest 0x01
        RESPONSE_AVAILABLE          interrupt IN notification

    and only PACKET_MSG structures on the bulk pipe.

usbser.sys (CDC-ACM) exposes *only* the data pipe to a COM handle: ReadFile
and WriteFile land on the bulk endpoints.  It never forwards EP0 class
requests to user mode, and it never gives access to the interrupt endpoint.
Therefore a COM-port probe can carry `PACKET_MSG` but it can NEVER carry
`INITIALIZE_MSG`, and a silent COM probe is a statement about the transport,
not about the firmware.

Getting this wrong would have produced a false "the device is not RNDIS"
conclusion.  Everything below is written so that mistake is impossible.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Channel(str, Enum):
    """The three distinct USB paths RNDIS uses."""

    CONTROL = "control"          # EP0, class requests -> INITIALIZE/QUERY/SET/RESET
    DATA = "data"                # bulk OUT 0x02 / bulk IN 0x81 -> PACKET_MSG
    EVENT = "event"              # interrupt IN 0x83 -> RESPONSE_AVAILABLE etc.


# Which RNDIS message types travel on which channel.
CHANNEL_OF_MESSAGE: dict[str, Channel] = {
    "INITIALIZE_MSG": Channel.CONTROL,
    "INITIALIZE_CMPLT": Channel.CONTROL,
    "QUERY_MSG": Channel.CONTROL,
    "QUERY_CMPLT": Channel.CONTROL,
    "SET_MSG": Channel.CONTROL,
    "SET_CMPLT": Channel.CONTROL,
    "RESET_MSG": Channel.CONTROL,
    "RESET_CMPLT": Channel.CONTROL,
    "KEEPALIVE_MSG": Channel.CONTROL,
    "KEEPALIVE_CMPLT": Channel.CONTROL,
    "INDICATE_STATUS_MSG": Channel.CONTROL,
    "HALT_MSG": Channel.CONTROL,
    "PACKET_MSG": Channel.DATA,
}


@dataclass(frozen=True)
class TransportCapability:
    name: str
    channels: frozenset
    install_required: str          # what must be present/installed
    signing: str                   # signing consequence
    driver_binding_change: bool    # does the modem leave usbser.sys?
    risk: str                      # plain-language risk to the workstation
    can_confirm_rndis: bool        # can a negative result be trusted?
    notes: str


# --------------------------------------------------------------------------- #
#  The capability matrix.  Every row is a statement about Windows' USB stack,
#  not about the TD-8817 — so all of it is verifiable without the hardware.
# --------------------------------------------------------------------------- #
CAPABILITIES: tuple[TransportCapability, ...] = (
    TransportCapability(
        name="com-port (usbser.sys)",
        channels=frozenset({Channel.DATA}),
        install_required="nothing — the in-box driver is already bound",
        signing="none (no new driver)",
        driver_binding_change=False,
        risk="none; read-only probe is a few bytes on an idle port",
        can_confirm_rndis=False,
        notes="Reaches the bulk pipe only. Can send and receive PACKET_MSG, so it "
              "can carry traffic *after* someone else initialises the link. It can "
              "never send INITIALIZE_MSG, therefore it can never establish a link "
              "by itself and a silent probe proves nothing about the firmware.",
    ),
    TransportCapability(
        name="usbdk (Red Hat filter driver)",
        channels=frozenset({Channel.CONTROL, Channel.DATA, Channel.EVENT}),
        install_required="UsbDk MSI (kernel filter driver) + reboot",
        signing="Red Hat cross-signed binaries; NO INF for our device, NO "
                "self-signing, NO test mode",
        driver_binding_change=True,
        risk="kernel-mode filter driver added to the USB stack; device is "
             "detached from usbser.sys only while captured, and restored "
             "automatically if the client exits. Needs separate owner approval.",
        can_confirm_rndis=True,
        notes="The only path found that exposes EP0 class requests to user mode "
              "on a device that already has a function driver. Because it is a "
              "filter driver it does not need WHQL for the *device*, but it is "
              "still a kernel component and therefore still a security decision.",
    ),
    TransportCapability(
        name="winusb (function driver swap)",
        channels=frozenset({Channel.CONTROL, Channel.DATA, Channel.EVENT}),
        install_required="rebind the device to winusb.sys",
        signing="REQUIRES a device-specific INF with a valid catalog — the same "
                "wall as package B",
        driver_binding_change=True,
        risk="replaces the serial driver for the whole device",
        can_confirm_rndis=True,
        notes="Technically the cleanest API, but this device has no Microsoft OS "
              "descriptors (no 0xEE string, CDC 1.10 header only), so WinUSB "
              "cannot auto-bind. It needs an INF = same signing problem.",
    ),
    TransportCapability(
        name="libusbK / libusb-win32 (filter or function)",
        channels=frozenset({Channel.CONTROL, Channel.DATA, Channel.EVENT}),
        install_required="a device-specific INF, or their filter installers",
        signing="INF catalog required for the function driver case",
        driver_binding_change=True,
        risk="third-party kernel component; the INF route repeats package B's "
             "signing wall",
        can_confirm_rndis=True,
        notes="Same ceiling as WinUSB. Listed for completeness, not recommended.",
    ),
)

CAP_BY_NAME = {c.name: c for c in CAPABILITIES}


def capabilities_for(channels) -> list[TransportCapability]:
    need = set(channels)
    return [c for c in CAPABILITIES if need <= set(c.channels)]


def describe() -> dict:
    return {
        "message_channel_map": {k: v.value for k, v in CHANNEL_OF_MESSAGE.items()},
        "transports": [
            {
                "name": c.name,
                "channels": sorted(ch.value for ch in c.channels),
                "can_confirm_rndis": c.can_confirm_rndis,
                "driver_binding_change": c.driver_binding_change,
                "install_required": c.install_required,
                "signing": c.signing,
                "risk": c.risk,
                "notes": c.notes,
            }
            for c in CAPABILITIES
        ],
        "conclusion": (
            "A COM-port probe reaches the DATA channel only. Because "
            "INITIALIZE_MSG is a CONTROL-channel message, a failed COM probe is "
            "classified TRANSPORT_UNSUPPORTED, never PROTOCOL_INCOMPATIBLE. "
            "Only usbdk/libusbK/winusb can produce a firmware verdict."
        ),
    }


def verdict_class(status: str) -> str:
    """Map an outcome to the owner's required four-way taxonomy."""
    return {
        "transport_unsupported": "TRANSPORT_UNSUPPORTED",
        "timeout": "TIMEOUT",
        "inconclusive": "INCONCLUSIVE",
        "confirmed": "CONFIRMED_RNDIS",
        "incompatible": "PROTOCOL_INCOMPATIBLE",
    }[status]
