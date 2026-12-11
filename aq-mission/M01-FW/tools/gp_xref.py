#!/usr/bin/env python3
"""GP-relative and %hi/%lo reference resolver for the TD-8817 ADSL MIPS image.

Why this exists
---------------
`find_string_xrefs.py` only matched `lui`+`addiu/ori` pairs, and it did not
apply the MIPS relocation carry rule (`hi = (addr+0x8000)>>16`). Both made it
report zero references for most of the RNDIS data. Worse, this firmware is
compiled `-G`-style: a large share of its data (the supported-OID array, the
OID name table, the RNDIS message templates) is addressed **`$gp`-relative**,

    addiu $t9, $gp, -0xf34
    lw    $v1, -0x1b60($gp)
    sw    $v1, 0x4908($gp)

so a `lui`-only scanner structurally cannot see those references.

GP is pinned empirically from two independent code sites that must agree:

  * OID_GEN_SUPPORTED_LIST builder @0x80264d98 does `addiu $s3, $gp, -0xf34`
    and the supported-OID array is at vaddr 0x8040E11C
        => gp = 0x8040E11C + 0xf34 = 0x8040F050
  * the QUERY handler emits that array via the same `$gp - 0xf34` base.

Usage
-----
    gp_xref.py <image> --gp-solve
    gp_xref.py <image> --find <vaddr> [--gp 0x8040F050]
    gp_xref.py <image> --at <instr-offset>        # decode one gp/lui ref
"""
from __future__ import annotations

import argparse
import struct
import sys

BASE = 0x80020000
DEFAULT_GP = 0x8040F050

LOADS = {0x20: "lb", 0x21: "lh", 0x23: "lw", 0x24: "lbu", 0x25: "lhu"}
STORES = {0x28: "sb", 0x29: "sh", 0x2B: "sw"}
ADDIS = {0x09: "addiu", 0x0D: "ori"}
MEMOPS = {**LOADS, **STORES, **ADDIS}
GP = 28


def sign16(v: int) -> int:
    return v - 0x10000 if v & 0x8000 else v


def iter_gp_refs(data: bytes, gp: int = DEFAULT_GP):
    """Yield (offset, target_vaddr, mnemonic) for every $gp-relative memory op."""
    for i in range(0, len(data) - 4, 4):
        w = struct.unpack_from(">I", data, i)[0]
        op = w >> 26
        if op not in MEMOPS:
            continue
        if ((w >> 21) & 0x1F) != GP:
            continue
        name = MEMOPS[op]
        off = sign16(w & 0xFFFF)
        if op in ADDIS and op == 0x0D:  # ori has no sign extension
            off = w & 0xFFFF
        yield i, (gp + off) & 0xFFFFFFFF, name


def gp_refs_to(data: bytes, vaddr: int, gp: int = DEFAULT_GP):
    return [i for i, t, _m in iter_gp_refs(data, gp) if t == vaddr]


def solve_gp(data: bytes):
    """Derive gp from the image's own entry prologue.

    The image prologue (file offset 0x40) does

        3c1cXXXX   lui   $gp, hi
        279CYYYY   addiu $gp, $gp, lo

    which is authoritative for this build. Each version has a *different* gp
    value (110826 -> 0x803D9640, 120509 -> 0x804036F0, 130217 -> 0x8040F050),
    so it must never be hard-coded across versions.

    Returns (gp, offset_of_prologue) or (None, None).
    """
    for i in range(0, min(len(data) - 8, 0x2000), 4):
        w0 = struct.unpack_from(">I", data, i)[0]
        if (w0 & 0xFC1F0000) != 0x3C1C0000:  # lui $gp, hi
            continue
        w1 = struct.unpack_from(">I", data, i + 4)[0]
        if w1 >> 26 != 0x09:  # addiu
            continue
        if ((w1 >> 21) & 0x1F) != GP or ((w1 >> 16) & 0x1F) != GP:
            continue
        gp = (((w0 & 0xFFFF) << 16) + sign16(w1 & 0xFFFF)) & 0xFFFFFFFF
        return gp, i
    return None, None


def oid_array_displacement(data: bytes, gp: int):
    """Return the `$gp` displacement the code actually uses for the OID array.

    Layout drift is real: the same array is reached at `$gp-0xf34` in 130217,
    `$gp-0xfe0` in 120509 and `$gp-0x251c` in 110826. Never assume -0xf34.
    Returns (vaddr, displacement, [instruction_offsets]) or (None, None, []).
    """
    arr = find_oid_array(data)
    if arr is None:
        return None, None, []
    hits = [i for i, t, _m in iter_gp_refs(data, gp) if t == arr]
    disp = (arr - gp) & 0xFFFFFFFF
    if disp >= 0x80000000:
        disp -= 0x100000000
    return arr, disp, hits


def verify_gp(data: bytes, gp: int):
    """Cross-check gp by confirming the OID array is reached via `$gp`."""
    arr, disp, hits = oid_array_displacement(data, gp)
    if arr is None:
        return None
    return bool(hits)


def find_oid_array(data: bytes):
    pat = struct.pack(">IIII", 0x00010101, 0x00010102, 0x00010103, 0x00010104)
    k = data.find(pat)
    if k < 0:
        return None
    return BASE + k


def read_oid_array(data: bytes, file_off: int):
    out = []
    p = file_off
    while True:
        v = struct.unpack_from(">I", data, p)[0]
        if v == 0:
            break
        out.append(v)
        p += 4
        if p - file_off > 4096:
            break
    return out


# Authoritative naming recovered from this firmware's own log strings
# (see the 15 `RNDIS_OID_*` literals at file 0x35AD33..0x35AF55 in 130217).
# NOTE: several 802.3 OID values are *not* the ones commonly quoted online;
# the firmware's strings are the tie-breaker for the ones it names.
OID_NAMES = {
    0x00010101: "OID_GEN_SUPPORTED_LIST",
    0x00010102: "OID_GEN_HARDWARE_STATUS",
    0x00010103: "OID_GEN_MEDIA_SUPPORTED",
    0x00010104: "OID_GEN_MEDIA_IN_USE",
    0x00010106: "OID_GEN_MAXIMUM_FRAME_SIZE",
    0x00010107: "OID_GEN_LINK_SPEED",
    0x0001010A: "OID_GEN_TRANSMIT_BLOCK_SIZE",
    0x0001010B: "OID_GEN_RECEIVE_BLOCK_SIZE",
    0x0001010D: "OID_GEN_VENDOR_DESCRIPTION",
    0x0001010E: "OID_GEN_CURRENT_PACKET_FILTER",
    0x00010111: "OID_GEN_MAXIMUM_TOTAL_SIZE",
    0x00010113: "OID_GEN_MAC_OPTIONS",
    0x00010114: "OID_GEN_MEDIA_CONNECT_STATUS",
    0x01010101: "OID_802_3_PERMANENT_ADDRESS",
    0x01010102: "OID_802_3_CURRENT_ADDRESS",
    0x01010103: "OID_802_3_MULTICAST_LIST",
    0x01010104: "OID_802_3_MAXIMUM_LIST_SIZE",
    0x0001021B: "OID_GEN_VENDOR_ID? (unresolved)",
}


def oid_name(v: int) -> str:
    if v in OID_NAMES:
        return OID_NAMES[v]
    return f"VENDOR/OEM 0x{v:08X}"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("--gp", type=lambda s: int(s, 0), default=None)
    ap.add_argument("--gp-solve", action="store_true")
    ap.add_argument("--find", type=lambda s: int(s, 0))
    ap.add_argument("--at", type=lambda s: int(s, 0))
    ap.add_argument("--dump-oids", action="store_true")
    a = ap.parse_args(argv)

    data = open(a.image, "rb").read()

    solved, site = solve_gp(data)
    gp = a.gp if a.gp is not None else (solved if solved is not None else DEFAULT_GP)

    if a.gp_solve or a.dump_oids:
        print(f"gp from entry prologue @file 0x{site:06X}: 0x{solved:08X}")
        va = find_oid_array(data)
        print(f"supported-OID array vaddr: 0x{va:08X} (file 0x{va-BASE:06X})")
        arr, disp, hits = oid_array_displacement(data, gp)
        print(f"OID array reached via $gp at displacement {disp:#x} "
              f"({len(hits)} site(s)): {bool(hits)}")
        oids = read_oid_array(data, va - BASE)
        print(f"{len(oids)} OIDs:")
        for n, v in enumerate(oids):
            print(f"  [{n:2d}] 0x{v:08X}  {oid_name(v)}")

    if a.find is not None:
        hits = gp_refs_to(data, a.find, a.gp)
        print(f"gp-refs to 0x{a.find:08X}: {len(hits)}")
        for i in hits:
            print(f"  instr 0x{i:06X}")

    if a.at is not None:
        for i, t, m in iter_gp_refs(data, a.gp):
            if i == a.at:
                print(f"0x{i:06X}: {m} -> 0x{t:08X}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
