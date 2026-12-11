"""Which USB pipe carries which RNDIS message, and what each transport can reach.

Unchanged in substance from R3 (it was correct there) but kept in R5 because the
whole diagnosis rests on it: INITIALIZE_MSG is a CDC class request on EP0, so a
COM port can only ever reach the DATA channel and can never conclude anything
about firmware support.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Channel(str, Enum):
    CONTROL = "control"      # EP0 class requests: INITIALIZE, QUERY, SET, RESET
    DATA = "data"            # bulk OUT 0x02 / bulk IN 0x81: PACKET_MSG
    EVENT = "event"          # interrupt IN 0x83: RESPONSE_AVAILABLE


CHANNEL_OF_MESSAGE = {
    "INITIALIZE_MSG": Channel.CONTROL, "INITIALIZE_CMPLT": Channel.CONTROL,
    "QUERY_MSG": Channel.CONTROL, "QUERY_CMPLT": Channel.CONTROL,
    "SET_MSG": Channel.CONTROL, "SET_CMPLT": Channel.CONTROL,
    "RESET_MSG": Channel.CONTROL, "RESET_CMPLT": Channel.CONTROL,
    "KEEPALIVE_MSG": Channel.CONTROL, "KEEPALIVE_CMPLT": Channel.CONTROL,
    "INDICATE_STATUS_MSG": Channel.CONTROL, "HALT_MSG": Channel.CONTROL,
    "PACKET_MSG": Channel.DATA,
}


@dataclass(frozen=True)
class TransportCapability:
    name: str
    channels: frozenset
    install_required: str
    signing: str
    driver_binding_change: bool
    risk: str
    can_confirm_rndis: bool
    notes: str


CAPABILITIES = (
    TransportCapability(
        name="com-port (usbser.sys)", channels=frozenset({Channel.DATA}),
        install_required="nothing — already bound",
        signing="none", driver_binding_change=False,
        risk="none, but it cannot answer the question",
        can_confirm_rndis=False,
        notes="Bulk pipe only. Can move PACKET_MSG after someone else initialises "
              "the link; cannot send INITIALIZE_MSG, so a silent probe is a "
              "statement about the transport, never about the firmware."),
    TransportCapability(
        name="usbdk v1.00-22", channels=frozenset({Channel.CONTROL, Channel.DATA,
                                                   Channel.EVENT}),
        install_required="UsbDk MSI (owner-approved) + possible reboot",
        signing="Red Hat cross-signed; no per-device INF, no test signing",
        driver_binding_change=True,
        risk="kernel filter driver joins the USB stack; the device leaves "
             "usbser.sys only while captured and is restored when the handle "
             "closes or the process dies",
        can_confirm_rndis=True,
        notes="The only route found that exposes EP0 to user mode without a "
              "device-specific INF."),
    TransportCapability(
        name="winusb / libusbK", channels=frozenset({Channel.CONTROL, Channel.DATA,
                                                      Channel.EVENT}),
        install_required="rebind to a third-party function driver via INF",
        signing="INF catalog required — the same wall as package B",
        driver_binding_change=True,
        risk="replaces the serial driver for the whole device",
        can_confirm_rndis=True,
        notes="Device has no Microsoft OS descriptors, so WinUSB cannot "
              "auto-bind; needs the INF we cannot validly sign for production."),
    TransportCapability(
        name="usb capture (USBPcap/Npcap)",
        channels=frozenset({Channel.CONTROL, Channel.DATA, Channel.EVENT}),
        install_required="capture driver (optional third-party)",
        signing="vendor-signed", driver_binding_change=False,
        risk="passive only; reads everything on the bus segment",
        can_confirm_rndis=False,
        notes="Observes but cannot initiate the handshake; useful as "
              "corroboration, not as a primary verdict."),
)

CAP_BY_NAME = {c.name: c for c in CAPABILITIES}


def describe() -> dict:
    return {
        "message_channel_map": {k: v.value for k, v in CHANNEL_OF_MESSAGE.items()},
        "transports": [
            {"name": c.name, "channels": sorted(ch.value for ch in c.channels),
             "can_confirm_rndis": c.can_confirm_rndis,
             "driver_binding_change": c.driver_binding_change,
             "install_required": c.install_required, "signing": c.signing,
             "risk": c.risk, "notes": c.notes}
            for c in CAPABILITIES
        ],
        "conclusion": (
            "A COM-port probe reaches the DATA channel only. INITIALIZE_MSG is a "
            "CONTROL-channel message, so a failed COM probe is "
            "TRANSPORT_UNSUPPORTED, never PROTOCOL_INCOMPATIBLE."),
    }


def verdict_class(status: str) -> str:
    """Map an internal outcome status to the owner's required taxonomy."""
    return {
        "transport_unsupported": "TRANSPORT_UNSUPPORTED",
        "timeout": "TIMEOUT",
        "inconclusive": "INCONCLUSIVE",
        "confirmed": "CONFIRMED_RNDIS",
        "incompatible": "PROTOCOL_INCOMPATIBLE",
    }[status]
