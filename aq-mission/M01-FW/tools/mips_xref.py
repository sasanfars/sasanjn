#!/usr/bin/env python3
"""Correct MIPS32-BE %hi/%lo reference resolver.

The earlier find_string_xrefs.py matched `lui`/`addiu` only when the target's
high half appeared literally in the `lui`. That is wrong: the MIPS relocation
splits an address as

    hi = (addr + 0x8000) >> 16          # carries when %lo >= 0x8000
    lo = addr & 0xFFFF                  # sign-extended by addiu/lw/sw/ori

so every address whose low half is >= 0x8000 was missed (i.e. roughly half of
all data in the image, including most of the OID name table and the supported
OID array). This module resolves correctly and searches for `lui` + dependent
instruction pairs, supporting ori (unsigned lo) and addiu/lw/sw/lbu/lhu (signed
lo) forms.

Usage:
    mips_xref.py <image> <vaddr> [--base 0x80020000] [--limit N]
    mips_xref.py <image> --sweep --base 0x80020000   # histogram of all targets
"""
from __future__ import annotations

import argparse
import struct
import sys

INSNS = {
    0x09: ("addiu", True),
    0x0D: ("ori", False),
    0x20: ("lb", True),
    0x21: ("lh", True),
    0x23: ("lw", True),
    0x24: ("lbu", True),
    0x25: ("lhu", True),
    0x28: ("sb", True),
    0x29: ("sh", True),
    0x2B: ("sw", True),
}

DISCARD_BELOW = 0x80000000


def sign16(v: int) -> int:
    return v - 0x10000 if v & 0x8000 else v


def hi_of(addr: int) -> int:
    return ((addr + 0x8000) >> 16) & 0xFFFF


def lo_of(addr: int) -> int:
    return addr & 0xFFFF


def iter_lui_pairs(data: bytes, base: int = 0):
    """Yield (instr_offset, target_addr, [mnemonic, ...]) for every lui+use pair."""
    n = len(data) - 8
    for i in range(0, n, 4):
        w0 = struct.unpack_from(">I", data, i)[0]
        if (w0 & 0xFC000000) != 0x3C000000:
            continue
        rt_hi = (w0 >> 16) & 0x1F
        hi = w0 & 0xFFFF
        for k in (4, 8):
            w1 = struct.unpack_from(">I", data, i + k)[0]
            op = w1 >> 26
            if op not in INSNS:
                continue
            name, signed = INSNS[op]
            rs = (w1 >> 21) & 0x1F
            rt = (w1 >> 16) & 0x1F
            imm = w1 & 0xFFFF
            if rs != rt_hi:
                continue
            off = sign16(imm) if signed else imm
            addr = (((hi << 16) + off) & 0xFFFFFFFF)
            if addr < DISCARD_BELOW:
                continue
            yield i, addr, name + ("+lui" if k == 8 else "+lui/1")


def xrefs_to(data: bytes, vaddr: int) -> list[int]:
    hits = []
    for i, addr, _mn in iter_lui_pairs(data):
        if addr == vaddr:
            hits.append(i)
    return hits


def find_string_xrefs(data: bytes, file_off: int, base: int) -> list[int]:
    return xrefs_to(data, base + file_off)


def addr_of(data: bytes, file_off: int, base: int) -> int:
    return base + file_off


def resolve_from(data: bytes, offset: int, base: int):
    """Try to resolve a lui+dependent pair starting at `offset`."""
    w0 = struct.unpack_from(">I", data, offset)[0]
    if (w0 & 0xFC000000) != 0x3C000000:
        return None
    hi = w0 & 0xFFFF
    rt_hi = (w0 >> 16) & 0x1F
    for k in (4, 8):
        if offset + k + 4 > len(data):
            continue
        w1 = struct.unpack_from(">I", data, offset + k)[0]
        op = w1 >> 26
        if op not in INSNS:
            continue
        name, signed = INSNS[op]
        if ((w1 >> 21) & 0x1F) != rt_hi:
            continue
        imm = w1 & 0xFFFF
        off = sign16(imm) if signed else imm
        addr = ((hi << 16) + off) & 0xFFFFFFFF
        if addr < DISCARD_BELOW:
            continue
        return addr, name
    return None


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("vaddr", nargs="?", type=lambda s: int(s, 0))
    ap.add_argument("--base", type=lambda s: int(s, 0), default=0x80020000)
    ap.add_argument("--limit", type=int, default=40)
    ap.add_argument("--string", action="store_true", help="vaddr is a file offset")
    ap.add_argument("--sweep", action="store_true", help="print target histogram")
    a = ap.parse_args(argv)

    data = open(a.image, "rb").read()
    if a.sweep:
        from collections import Counter
        c = Counter()
        for _i, addr, _m in iter_lui_pairs(data):
            c[addr] += 1
        print(f"{len(c)} distinct resolved targets")
        for addr, n in c.most_common(a.limit):
            print(f"  0x{addr:08X}  x{n}")
        return 0

    if a.vaddr is None:
        ap.error("vaddr required unless --sweep")
    target = a.vaddr if not a.string else a.base + a.vaddr
    hits = xrefs_to(data, target)
    print(f"target 0x{target:08X}: {len(hits)} reference(s)")
    for i in hits[: a.limit]:
        r = resolve_from(data, i, a.base)
        hint = ""
        if r:
            hint = f" resolves {r[0]:08X} via {r[1]}"
        print(f"  instr 0x{i:06X}{hint}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
