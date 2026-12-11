#!/usr/bin/env python3
"""Catalog membership test: which extracted files are actually covered by a .cat?

Test method: a Windows driver catalog (PKCS#7 SignedData, content type
SPC_INDIRECT_DATA_OBJID 1.3.6.1.4.1.311.2.1.4) stores one raw SHA-1 member tag
per catalogued file. We take SHA-1 of every extracted file and look for the exact
20 bytes inside the catalog DER. That is a byte-exact membership test and does
not depend on parsing the CTL structure.
"""
import hashlib, json, sys
from pathlib import Path


def sha1_file(p: Path) -> bytes:
    return hashlib.sha1(p.read_bytes()).digest()


def main():
    cat = Path(sys.argv[1])
    files = [Path(p) for p in sys.argv[2:]]
    blob = cat.read_bytes()
    print(f'catalog : {cat}  {len(blob)} bytes  sha256={hashlib.sha256(blob).hexdigest()}')
    for f in files:
        if not f.is_file():
            continue
        h = sha1_file(f)
        hit = blob.find(h)
        print(f'  {"MATCH " if hit >= 0 else "NOT-IN-CAT"} {h.hex().upper()}  {f.name}'
              + (f'  (tag at DER offset {hit})' if hit >= 0 else ''))


if __name__ == '__main__':
    main()
