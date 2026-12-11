#!/usr/bin/env python3
"""Find code that references a string (MIPS32 BE, ADSL image).

The ATU-R image is a big-endian MIPS32 blob whose link base is unknown, so this
tool resolves xrefs by pattern rather than by a full disassembly:

  * lui reg, hi16  +  addiu reg, reg, lo16   (the classic %hi/%lo pair)
  * lui reg, hi16  +  ori   reg, reg, lo16

For a string at file offset S the runtime address is BASE+S; with BASE
estimated from the image start we test every plausible hi/lo pair and keep the
ones whose round-trip lands exactly on the string. This is deterministic and
does not need a symbol table.
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

MIPS_NOP = b"\x00\x00\x00\x00"


def find_xrefs(d: bytes, target: int) -> list[dict]:
    """Return instruction offsets whose lui+addiu/ori pair forms `target`."""
    hits = []
    hi = (target >> 16) & 0xFFFF
    lo = target & 0xFFFF
    for i in range(0, len(d) - 8, 4):
        w0 = struct.unpack_from(">I", d, i)[0]
        # lui rt, imm  = 0x3C000000 | rt<<16 | imm
        if (w0 & 0xFFFF0000) != 0x3C000000 | (w0 & 0x001F0000):
            continue
        if (w0 & 0xFFFF) != hi:
            continue
        rt = (w0 >> 16) & 0x1F
        w1 = struct.unpack_from(">I", d, i + 4)[0]
        op = w1 >> 26
        rs = (w1 >> 21) & 0x1F
        rt1 = (w1 >> 16) & 0x1F
        imm = w1 & 0xFFFF
        if rs != rt or rt1 != rt:
            continue
        if op == 0x09:                      # addiu
            val = (hi << 16) + (imm - 0x10000 if imm & 0x8000 else imm)
        elif op == 0x0D:                    # ori
            val = (hi << 16) | imm
        else:
            continue
        if val & 0xFFFFFFFF == target & 0xFFFFFFFF:
            hits.append({"instr_offset": i, "lui": f"{w0:08x}",
                         "pair": f"{w1:08x}", "value": f"0x{val & 0xFFFFFFFF:08X}"})
    return hits


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    p = Path(sys.argv[1])
    d = p.read_bytes()
    needle = sys.argv[2].encode()
    base = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0
    offs = []
    start = 0
    while True:
        k = d.find(needle, start)
        if k < 0:
            break
        offs.append(k)
        start = k + 1
    out = {"source": p.name, "base": f"0x{base:X}", "string": needle.decode("latin1"),
           "occurrences": []}
    for o in offs:
        xr = find_xrefs(d, base + o)
        out["occurrences"].append({"file_offset": f"0x{o:06X}",
                                   "vaddr": f"0x{base + o:08X}", "xrefs": xr})
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
