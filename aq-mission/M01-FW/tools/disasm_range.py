#!/usr/bin/env python3
"""Disassemble a byte range of the big-endian MIPS32 images with capstone."""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from capstone import Cs, CS_ARCH_MIPS, CS_MODE_MIPS32, CS_MODE_BIG_ENDIAN
except ImportError:
    sys.exit("capstone is required: pip install capstone")

md = Cs(CS_ARCH_MIPS, CS_MODE_MIPS32 | CS_MODE_BIG_ENDIAN)
md.detail = False


def show(path: Path, start: int, length: int, base: int = 0) -> None:
    d = path.read_bytes()
    seg = d[start:start + length]
    for ins in md.disasm(seg, base + start):
        print(f"{ins.address:08x}  {ins.bytes.hex():<8}  {ins.mnemonic:<8} {ins.op_str}")


if __name__ == "__main__":
    p = Path(sys.argv[1])
    s = int(sys.argv[2], 0)
    n = int(sys.argv[3], 0) if len(sys.argv) > 3 else 64
    base = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0
    show(p, s, n, base)
