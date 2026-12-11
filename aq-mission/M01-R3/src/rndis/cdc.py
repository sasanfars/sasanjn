"""CDC class-layer helpers: how RNDIS is *carried* by USB.

Two carriers matter for TD-8817:

  control plane — CDC class requests on the default pipe (EP0):
      SEND_ENCAPSULATED_COMMAND (0x00) / GET_ENCAPSULATED_RESPONSE (0x01)
      plus the Ethernet Networking Functional Descriptor (subtype 0x0F).

  data plane    — REMOTE_NDIS_PACKET_MSG structures on the bulk pair
      (0x02 OUT / 0x81 IN as observed on this device).

Windows exposes the *data plane* through usbser.sys as a byte stream but does not
expose EP0 class requests, which is the single most important fact for deciding
whether a driver-free (user-mode) design can initialise this modem.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

# CDC class-specific requests (USB CDC 1.2, table 19)
SEND_ENCAPSULATED_COMMAND = 0x00
GET_ENCAPSULATED_RESPONSE = 0x01
SET_COMMAND = 0x02
GET_DATA = 0x03
SET_LINE_CODING = 0x20
GET_LINE_CODING = 0x21
SET_CONTROL_LINE_STATE = 0x22

REQUEST_TYPE_SEND = 0x21          # host->device, class, interface
REQUEST_TYPE_GET = 0xA1           # device->host, class, interface

# CDC functional descriptor subtypes
CS_INTERFACE = 0x24
SUBTYPE_HEADER = 0x00
SUBTYPE_CALL_MGMT = 0x01
SUBTYPE_ACM = 0x02
SUBTYPE_UNION = 0x06
SUBTYPE_ETH_NETWORKING = 0x0F

# Interface class triples seen on this device (from the R2 evidence file)
CLASS_CDC = 0x02
CLASS_CDC_DATA = 0x0A


@dataclass
class EthernetFunctionalDescriptor:
    """CDC Ethernet Networking Functional Descriptor (subtype 0x0F)."""
    i_mac_address: int
    eth_statistics: int
    max_segment_size: int
    num_mc_filters: int
    num_power_filters: int

    @classmethod
    def parse(cls, blob: bytes) -> "EthernetFunctionalDescriptor":
        if len(blob) < 13 or blob[0] != 13 or blob[1] != CS_INTERFACE \
                or blob[2] != SUBTYPE_ETH_NETWORKING:
            raise ValueError(f"not an Ethernet functional descriptor: {blob.hex()}")
        i_mac = blob[3]
        stats = struct.unpack_from("<I", blob, 4)[0]
        seg = struct.unpack_from("<H", blob, 8)[0]
        mc = struct.unpack_from("<H", blob, 10)[0]
        pw = blob[12]
        return cls(i_mac, stats, seg, mc, pw)


def parse_configuration(blob: bytes) -> dict:
    """Summarise a configuration descriptor the way this project needs it."""
    out: dict = {"interfaces": [], "endpoints": []}
    i = 0
    cur_iface = None
    while i + 1 < len(blob):
        blen, btype = blob[i], blob[i + 1]
        if blen == 0:
            break
        seg = blob[i:i + blen]
        if btype == 0x04:                       # INTERFACE
            cur_iface = {
                "number": seg[2], "alternate": seg[3], "endpoints": seg[4],
                "class": seg[5], "subclass": seg[6], "protocol": seg[7],
            }
            out["interfaces"].append(cur_iface)
        elif btype == 0x05 and cur_iface is not None:   # ENDPOINT
            ep = {
                "address": seg[2],
                "direction": "in" if seg[2] & 0x80 else "out",
                "number": seg[2] & 0x0F,
                "attributes": seg[3],
                "transfer": {0: "control", 1: "isochronous", 2: "bulk", 3: "interrupt"}
                            .get(seg[3] & 0x03, "?"),
                "max_packet": struct.unpack_from("<H", seg, 4)[0] & 0x7FF,
                "interval": seg[6],
                "interface": cur_iface["number"],
            }
            out["endpoints"].append(ep)
        elif btype == 0x24 and len(seg) > 2:            # CS_INTERFACE
            out.setdefault("functional", []).append(
                {"subtype": seg[2], "hex": seg.hex()})
        i += blen
    return out


def is_rndis_layout(config: dict) -> bool:
    """02/02/FF on the communications interface is *the* classic RNDIS signature."""
    comm = [i for i in config["interfaces"] if i["class"] == CLASS_CDC]
    data = [i for i in config["interfaces"] if i["class"] == CLASS_CDC_DATA]
    if not comm or not data:
        return False
    i0 = comm[0]
    return i0["subclass"] == 0x02 and i0["protocol"] == 0xFF


def is_ecm_layout(config: dict) -> bool:
    """CDC-ECM announces itself with an Ethernet functional descriptor (0x0F)."""
    return any(f["subtype"] == SUBTYPE_ETH_NETWORKING for f in config.get("functional", []))
