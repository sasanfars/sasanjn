#!/usr/bin/env python3
"""Unpack a TP-Link/TrendChip "ras" firmware image (TD-8817 V7 family).

Container layout (reverse-engineered from the three archives, all consistent):

    offset 0x00  u32 BE  load address of the main code (0x00800080)
    offset 0x06  "SIG"
    offset 0x09  u8[3]   flavour 0x03 0x00 0x14
    offset 0x0a  u32 BE  payload length  (consumes the rest of the file: 0x30+len == filesize)
    offset 0x0e  u32 BE  0
    offset 0x10  u32 BE  entry point of the main code
    offset 0x14  u32     checksum
    offset 0x18  u32 BE  *_gCpuEnd
    offset 0x1c  u32 BE  *_gDramEnd
    offset 0x20  u32 BE  *_gGp
    offset 0x24  u32 BE  *_gRamEnd
    offset 0x27  u32 BE  *_gTagStart
    offset 0x30  code    big-endian MIPS32, loaded at 0x00800080

Compressed sub-images inside the code are "SIG" blocks:

    hdr 6 bytes zero, "SIG", type u8
    at o+4   u32 BE  length of the compressed payload
    at o+0x14 u32 BE compressed size
    at o+0x18 u32 BE (0x005d0000 family)
    at o+0x1c char[16] name tag ("HTTP_TC V 0.05", "FDATA", "ADSL ATU-R")
    payload starts at o+0x33 (type 4) and is raw LZMA with the 13-byte header
    rewritten (uncompressed-size field zeroed by the vendor bootloader)
"""
from __future__ import annotations

import hashlib
import json
import lzma
import re
import struct
import sys
from pathlib import Path

MIPS_LOAD = 0x00800080


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_header(d: bytes) -> dict:
    if d[6:9] != b"SIG":
        raise ValueError("not a TrendChip ras image (no SIG magic at 0x06)")
    payload_len = struct.unpack_from(">I", d, 0x0A)[0]
    return {
        "magic_at_0x06": "SIG",
        "flavour": d[9:12].hex(),
        "load_address": f"0x{struct.unpack_from('>I', d, 0)[0]:08X}",
        "payload_length": payload_len,
        "declared_total": 0x30 + payload_len,
        "actual_total": len(d),
        "header_consistent": 0x30 + payload_len == len(d),
        "entry": f"0x{struct.unpack_from('>I', d, 0x10)[0]:08X}",
        "checksum": f"0x{struct.unpack_from('>I', d, 0x14)[0]:08X}",
        "cpu_end": f"0x{struct.unpack_from('>I', d, 0x18)[0]:08X}",
        "dram_end": f"0x{struct.unpack_from('>I', d, 0x1C)[0]:08X}",
        "tag_start": f"0x{struct.unpack_from('>I', d, 0x27)[0]:08X}",
        "sha256": sha256(d),
    }


def find_sig_sections(d: bytes) -> list[dict]:
    """Locate real section headers: 6 null bytes, 'SIG', type 0x04."""
    out = []
    for m in re.finditer(b"\x00\x00\x00\x00\x00\x00SIG", d):
        hdr = m.start()
        typ = d[hdr + 9]
        if typ != 0x04:
            continue
        length = struct.unpack_from(">I", d, hdr + 10)[0]
        comp = struct.unpack_from(">I", d, hdr + 0x14)[0]
        name = d[hdr + 0x1C:hdr + 0x2C].split(b"\x00")[0].decode("latin1", "replace")
        out.append({"header_offset": hdr, "type": typ, "declared_length": length,
                    "compressed_size": comp, "name": name,
                    "payload_offset": hdr + 0x33})
    return out


def fix_lzma_header(blob: bytes) -> bytes:
    """The vendor zeroes the uncompressed-size field; restore the unknown marker."""
    if len(blob) < 13:
        raise ValueError("payload too short for an LZMA header")
    fixed = blob[:5] + b"\xff\xff\xff\xff\xff\xff\xff\xff" + blob[13:]
    return fixed


def decompress_section(d: bytes, sec: dict) -> bytes:
    start = sec["payload_offset"]
    end = min(len(d), start + sec["compressed_size"] + 64)
    last_err = None
    for trim in range(0, 8):
        for base in (start, start + 1, start + 2, start + 3):
            blob = d[base:end - trim]
            if len(blob) < 13:
                continue
            for candidate in (fix_lzma_header(blob), blob):
                try:
                    out = lzma.decompress(candidate, format=lzma.FORMAT_ALONE)
                    if len(out) > 64:
                        return out
                except Exception as exc:  # noqa: BLE001
                    last_err = exc
    raise ValueError(f"LZMA decompression failed for {sec['name']}: {last_err}")


def unpack(path: Path, outdir: Path) -> dict:
    d = path.read_bytes()
    outdir.mkdir(parents=True, exist_ok=True)
    report = {"source": path.name, "size": len(d), "header": parse_header(d),
              "sections": []}

    (outdir / "main-code.bin").write_bytes(d[0x30:])
    report["main_code"] = {"file": "main-code.bin", "offset_in_ras": "0x30",
                           "vaddr": f"0x{MIPS_LOAD:08X}",
                           "size": len(d) - 0x30, "sha256": sha256(d[0x30:])}

    for sec in find_sig_sections(d):
        entry = dict(sec)
        entry["header_offset"] = f"0x{sec['header_offset']:X}"
        try:
            blob = decompress_section(d, sec)
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", sec["name"]) or "section"
            fname = f"{safe}-{sec['header_offset']:06X}.bin"
            (outdir / fname).write_bytes(blob)
            entry.update({"status": "extracted", "file": fname,
                          "uncompressed_size": len(blob),
                          "sha256": sha256(blob),
                          "preview_ascii": "".join(
                              chr(b) if 32 <= b < 127 else "." for b in blob[:64])})
        except Exception as exc:  # noqa: BLE001
            entry.update({"status": "failed", "error": str(exc)})
        report["sections"].append(entry)
    return report


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    src = Path(sys.argv[1])
    outdir = Path(sys.argv[2]) if len(sys.argv) > 2 else src.with_suffix("")
    rep = unpack(src, outdir)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
