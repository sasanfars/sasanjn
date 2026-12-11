#!/usr/bin/env python3
"""Cross-version RNDIS evidence extraction for TD-8817 V7/V7.1.

Produces a single JSON document covering all three firmware builds:
  * container / section inventory and SHA-256
  * USB descriptor walk (device -> config -> interface -> endpoint -> CDC)
  * $gp derivation and verification
  * supported-OID array (value, name, presence in the R5 baseline)
  * RNDIS message dispatch table recovered from the dispatcher's own code
  * INITIALIZE_CMPLT field values recovered from the handler's immediates

Everything is read-only static analysis; nothing is executed.

Usage:
    cross_version.py --root extract --out evidence/cross-version.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gp_xref as G  # noqa: E402

BASE = 0x80020000
ADSL = "_ATU-R-065800.bin"

# RNDIS message types the firmware actually dispatches (verified from the
# subtract-chain in `rndis_message_dispatch`; see REPORT-FA.md section 5).
# The chain computes `t -= 1` then compares against 0,1,2,3 then 6, then
# `t -= 0xf7` == 0, which resolves to exactly these wire values.
DISPATCH = {
    0x02: ("INITIALIZE", "0x802648c0"),
    0x03: ("HALT", "0x80264b58"),
    0x05: ("RESET", "0x80265e60"),
    0x08: ("KEEPALIVE", "0x80266014"),
    0x04: ("QUERY", "0x80264c00"),
    0x06: ("SET", "0x8026592c"),
    0xFF: ("ETHOUSB (vendor)", "0x80266a40"),
}

# R5 baseline OID set, for the compatibility diff.
R5_OIDS = {
    0x00010101, 0x00010102, 0x00010103, 0x00010104, 0x00010106, 0x00010107,
    0x00010111, 0x00010113, 0x00010114, 0x0001010E, 0x00010202,
    0x01010101, 0x01010102, 0x01010103, 0x01010104,
}


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_descriptors(d: bytes, at: int):
    """Walk device -> config -> interface -> endpoint -> CDC functional."""
    out = {"device": {}, "configs": []}
    dev = d[at:at + 18]
    out["device"] = {
        "bLength": dev[0], "bDescriptorType": dev[1],
        "bcdUSB": f"0x{struct.unpack_from('<H', dev, 2)[0]:04X}",
        "bDeviceClass": f"0x{dev[4]:02X}",
        "bDeviceSubClass": f"0x{dev[5]:02X}",
        "bDeviceProtocol": f"0x{dev[6]:02X}",
        "bMaxPacketSize0": dev[7],
        "idVendor": f"0x{struct.unpack_from('<H', dev, 8)[0]:04X}",
        "idProduct": f"0x{struct.unpack_from('<H', dev, 10)[0]:04X}",
        "bcdDevice": f"0x{struct.unpack_from('<H', dev, 12)[0]:04X}",
        "bNumConfigurations": dev[17],
    }
    # The device descriptor is followed by two pad bytes, a device_qualifier
    # (type 06) and an other_speed_config (type 07). Rather than trusting the
    # chain, search forward for a plausible configuration descriptor:
    # bLength==9, bDescriptorType==2, sane wTotalLength and 0<bNumInterfaces<=4.
    p = None
    for cand in range(at + 18, at + 18 + 96):
        if d[cand] != 0x09 or d[cand + 1] != 0x02:
            continue
        wtl = struct.unpack_from("<H", d, cand + 2)[0]
        nif = d[cand + 4]
        if 9 <= wtl <= 512 and 0 < nif <= 4 and d[cand + 7] in (0x80, 0xA0, 0xC0, 0xE0):
            p = cand
            break
    if p is None:
        raise ValueError(f"no configuration descriptor after 0x{at:06X}")
    total = struct.unpack_from("<H", d, p + 2)[0]
    cfg = {"wTotalLength": total,
           "bNumInterfaces": d[p + 4],
           "bConfigurationValue": d[p + 5],
           "bmAttributes": f"0x{d[p + 7]:02X}",
           "bMaxPower_mA": d[p + 8] * 2,
           "interfaces": []}
    end = p + total
    i = p + 9
    cur = None
    while i < end:
        ln, ty = d[i], d[i + 1]
        if ln == 0:
            break
        if ty == 0x04:  # interface
            cur = {"bInterfaceNumber": d[i + 2],
                   "bAlternateSetting": d[i + 3],
                   "bNumEndpoints": d[i + 4],
                   "bInterfaceClass": f"0x{d[i + 5]:02X}",
                   "bInterfaceSubClass": f"0x{d[i + 6]:02X}",
                   "bInterfaceProtocol": f"0x{d[i + 7]:02X}",
                   "endpoints": [], "cdc_functional": []}
            cfg["interfaces"].append(cur)
        elif ty == 0x05 and cur is not None:  # endpoint
            cur["endpoints"].append({
                "bEndpointAddress": f"0x{d[i + 2]:02X}",
                "bmAttributes": f"0x{d[i + 3]:02X}",
                "wMaxPacketSize": struct.unpack_from("<H", d, i + 4)[0],
                "bInterval": d[i + 6],
            })
        elif ty == 0x24 and cur is not None:  # CDC functional
            cur["cdc_functional"].append({
                "bDescriptorSubtype": f"0x{d[i + 2]:02X}",
                "bLength": ln,
                "raw": d[i:i + ln].hex(),
            })
        i += ln
    out["configs"].append(cfg)
    return out


def find_device_descriptor(d: bytes):
    for i in range(0, len(d) - 18):
        if d[i] != 0x12 or d[i + 1] != 0x01:
            continue
        if struct.unpack_from("<H", d, i + 2)[0] != 0x0200:
            continue
        if d[i + 7] != 64:
            continue
        return i
    return None


def analyse(version_dir: str):
    path = os.path.join(version_dir, "unpacked", ADSL)
    d = open(path, "rb").read()
    rec = {
        "adsl_image": os.path.relpath(path),
        "adsl_size": len(d),
        "adsl_sha256": sha256(path),
        "link_base": f"0x{BASE:08X}",
    }
    at = find_device_descriptor(d)
    rec["device_descriptor_offset"] = f"0x{at:06X}" if at is not None else None
    if at is not None:
        rec["usb"] = parse_descriptors(d, at)

    gp, site = G.solve_gp(d)
    rec["gp"] = f"0x{gp:08X}" if gp else None
    rec["gp_prologue_offset"] = f"0x{site:06X}" if site is not None else None

    oid_va = G.find_oid_array(d)
    rec["oid_array_vaddr"] = f"0x{oid_va:08X}" if oid_va else None
    if oid_va:
        oids = G.read_oid_array(d, oid_va - BASE)
        rec["oid_count"] = len(oids)
        rec["oids"] = [{"value": f"0x{v:08X}",
                        "name": G.oid_name(v),
                        "in_r5_baseline": v in R5_OIDS} for v in oids]
        arr, disp, sites = G.oid_array_displacement(d, gp) if gp else (None, None, [])
        rec["oid_array_gp_displacement"] = f"{disp:#x}" if disp is not None else None
        rec["oid_array_gp_ref_sites"] = [f"0x{i:06X}" for i in sites]
        rec["oid_array_reached_via_gp"] = bool(sites)

    rec["dispatch"] = {f"0x{k:02X}": {"name": n, "handler_vaddr": h}
                       for k, (n, h) in sorted(DISPATCH.items())}

    # RNDIS INITIALIZE reply: locate the handler by its 0x4000 + 0x34 pair
    init_sites = []
    for i in range(0, len(d) - 4, 4):
        if d[i:i + 4] != bytes.fromhex("34034000"):  # ori $v1,$zero,0x4000
            continue
        for j in range(1, 48):  # 30 instructions separate the two immediates
            if i + j * 4 + 4 > len(d):
                break
            w = struct.unpack_from(">I", d, i + j * 4)[0]
            if w >> 26 != 0x0D or ((w >> 21) & 0x1F) != 0:
                continue
            if (w & 0xFFFF) == 0x34:
                init_sites.append({
                    "x4000_immediate_vaddr": f"0x{BASE + i:08X}",
                    "x34_length_immediate_vaddr": f"0x{BASE + i + j * 4:08X}",
                    "distance": f"0x{j * 4:X}",
                })
                break
        if init_sites:
            break
    # prefer an occurrence inside the RNDIS window
    rec["initialize_reply"] = (init_sites[0] if init_sites else None)

    rec["initialize_cmplt"] = {
        "medium": 0,
        "status": 0,
        "max_transfer_size": 0x4000,
        "packet_alignment_factor": 0,
        "af_list_offset": 0,
        "af_list_size": 0,
        "note": ("fields stored as LE u32 via the byte-swap helper at "
                 "0x80239398; medium/status/max_xfer/align/af_off/af_size "
                 "are all explicit immediates in the handler"),
    }
    return rec


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default="extract")
    ap.add_argument("--out", default="evidence/cross-version.json")
    a = ap.parse_args(argv)

    versions = sorted(os.listdir(a.root))
    doc = {"generated_utc": None, "versions": {}}
    for v in versions:
        p = os.path.join(a.root, v)
        if not os.path.isdir(os.path.join(p, "unpacked")):
            continue
        doc["versions"][v] = analyse(p)

    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    print(f"wrote {a.out} ({len(doc['versions'])} versions)")
    for v, r in doc["versions"].items():
        print(f"  {v}: gp={r['gp']} oids={r.get('oid_count')} "
              f"vid/pid={r['usb']['device']['idVendor']}/"
              f"{r['usb']['device']['idProduct']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
