#!/usr/bin/env python3
"""Find and decode the USB descriptor set that the firmware itself embeds.

The TD-8817 firmware carries its descriptor block inside the compressed ATU-R
section. We locate it by the device-descriptor signature and then walk the
concatenated descriptors properly, which yields the endpoint map without
guessing.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

DESC_TYPE = {1: "DEVICE", 2: "CONFIGURATION", 3: "STRING", 4: "INTERFACE",
             5: "ENDPOINT", 6: "DEVICE_QUALIFIER", 7: "OTHER_SPEED_CONFIG",
             0x21: "CS_INTERFACE", 0x24: "CS_INTERFACE(CDC)",
             0x25: "CS_ENDPOINT(CDC)"}

CDC_SUBTYPE = {0x00: "HEADER", 0x01: "CALL_MANAGEMENT", 0x02: "ACM",
               0x03: "DIRECT_LINE", 0x04: "TELEPHONE_RINGER", 0x05: "UNION",
               0x06: "COUNTRY_SELECTION", 0x07: "PROTOCOL_UNIT",
               0x0F: "ETHERNET_NETWORKING"}


def find_device_descriptor(d: bytes, vid: int, pid: int) -> int | None:
    needle = struct.pack("<HH", vid, pid)
    for i in range(len(d) - 18):
        if d[i] == 0x12 and d[i + 1] == 0x01 and d[i + 8:i + 12] == needle:
            return i
    return None


def decode(d: bytes, base: int) -> dict:
    dev = d[base:base + 18]
    out = {
        "device": {
            "offset": f"0x{base:06X}",
            "bLength": dev[0], "bDescriptorType": dev[1],
            "bcdUSB": f"0x{struct.unpack_from('<H', dev, 2)[0]:04X}",
            "bDeviceClass": dev[4], "bDeviceSubClass": dev[5],
            "bDeviceProtocol": dev[6], "bMaxPacketSize0": dev[7],
            "idVendor": f"0x{struct.unpack_from('<H', dev, 8)[0]:04X}",
            "idProduct": f"0x{struct.unpack_from('<H', dev, 10)[0]:04X}",
            "bcdDevice": f"0x{struct.unpack_from('<H', dev, 12)[0]:04X}",
            "raw": dev.hex(),
        },
        "string_descriptors": [], "configurations": [], "interfaces": [],
        "endpoints": [], "cdc_functional": [],
    }
    # the device descriptor is followed by its string descriptors
    i = base + 18
    while i < len(d) - 2:
        ln, typ = d[i], d[i + 1]
        if ln == 0 or typ != 3:
            break
        if d[i + 2] == 0x09 and d[i + 3] == 0x04:      # LANGID table
            langs = [f"0x{struct.unpack_from('<H', d, j)[0]:04X}"
                     for j in range(i + 2, i + ln, 2)]
            out["string_descriptors"].append({"offset": f"0x{i:06X}",
                                              "type": "LANGID", "langids": langs})
        else:
            text = d[i + 2:i + ln].decode("utf-16-le", "replace")
            out["string_descriptors"].append({"offset": f"0x{i:06X}",
                                              "type": "STRING", "text": text,
                                              "raw": d[i:i + ln].hex()})
        i += ln
    # pointer to the configuration descriptor can precede the device descriptor
    ptr = struct.unpack_from("<I", d, base + 18)[0] if base + 22 <= len(d) else 0
    # walk descriptors from the first 09 02 after the strings
    start = None
    for j in range(i, min(len(d), i + 0x40)):
        if d[j] == 9 and d[j + 1] == 2:
            start = j
            break
    if start is None:
        return out
    j = start
    cur_if = None
    while j < len(d):
        ln, typ = d[j], d[j + 1]
        if ln < 2 or typ not in DESC_TYPE:
            break
        seg = d[j:j + ln]
        if typ == 2:
            total = struct.unpack_from("<H", seg, 2)[0]
            out["configurations"].append({
                "offset": f"0x{j:06X}", "wTotalLength": total,
                "bNumInterfaces": seg[4], "bConfigurationValue": seg[5],
                "iConfiguration": seg[6], "bmAttributes": f"0x{seg[7]:02X}",
                "bMaxPower": f"{seg[8] * 2} mA", "raw": seg.hex()})
            if ln < total:
                pass
        elif typ == 4:
            cur_if = seg[2]
            out["interfaces"].append({
                "offset": f"0x{j:06X}", "bInterfaceNumber": seg[2],
                "bAlternateSetting": seg[3], "bNumEndpoints": seg[4],
                "bInterfaceClass": f"0x{seg[5]:02X}",
                "bInterfaceSubClass": f"0x{seg[6]:02X}",
                "bInterfaceProtocol": f"0x{seg[7]:02X}",
                "kind": {0x02: "CDC communications", 0x0A: "CDC data",
                         0xFF: "vendor"}.get(seg[5], "other"),
                "raw": seg.hex()})
        elif typ == 5:
            addr = seg[2]
            out["endpoints"].append({
                "offset": f"0x{j:06X}", "bEndpointAddress": f"0x{addr:02X}",
                "direction": "IN" if addr & 0x80 else "OUT", "number": addr & 0x0F,
                "bmAttributes": f"0x{seg[3]:02X}",
                "transfer": {0: "control", 1: "isochronous", 2: "bulk",
                             3: "interrupt"}.get(seg[3] & 3, "?"),
                "wMaxPacketSize": struct.unpack_from("<H", seg, 4)[0] & 0x7FF,
                "bInterval": seg[6], "interface": cur_if, "raw": seg.hex()})
        elif typ == 0x24:
            out["cdc_functional"].append({
                "offset": f"0x{j:06X}", "bDescriptorSubtype": f"0x{seg[2]:02X}",
                "subtype_name": CDC_SUBTYPE.get(seg[2], "unknown"),
                "raw": seg.hex()})
        elif typ == 6:
            out.setdefault("device_qualifier", []).append(
                {"offset": f"0x{j:06X}", "raw": seg.hex()})
        j += ln
        if j > start + 0x100:
            break
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    p = Path(sys.argv[1])
    vid = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x12A7
    pid = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x3160
    d = p.read_bytes()
    base = find_device_descriptor(d, vid, pid)
    if base is None:
        print(json.dumps({"found": False, "vid": f"0x{vid:04X}",
                          "pid": f"0x{pid:04X}"}, indent=2))
        return 1
    out = {"found": True, "source": p.name, **decode(d, base)}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
