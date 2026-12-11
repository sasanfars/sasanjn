#!/usr/bin/env python3
"""AQ-INFRA-USB-DRIVER-M01-R2 : independent, read-only InstallShield extractor.

Layout field-for-field cross-checked against twogood/unshield (cabfile.h, file.c).
Nothing from the installer is executed; output is written only under --out.

Usage:
    python3 tools/aq/is_extract.py Setup.exe --outdir work/extracted/a
"""
import argparse, hashlib, json, struct, zlib
from pathlib import Path

CAB_SIG = b'ISc('


def find_cabinets(data: bytes):
    """[{'base', 'version', 'desc_off'}] for every 'ISc(' that looks like a v5/v14 volume."""
    out, i = [], 0
    while True:
        i = data.find(CAB_SIG, i)
        if i < 0:
            return out
        ver = struct.unpack_from('<I', data, i + 4)[0]
        if (ver >> 24) in (1, 2, 4):
            out.append({'base': i, 'version': ver})
        i += 4


def parse_header(data: bytes, base: int):
    """Return (file_count, descriptors, directory_names)."""
    ver, volinfo, desc_off, desc_size = struct.unpack_from('<IIII', data, base + 4)
    major = (ver & 0xffff) // 100 if (ver >> 24) in (2, 4) else ((ver >> 12) & 0xF)
    c = desc_off
    u32 = lambda o: struct.unpack_from('<I', data, base + o)[0]

    if major <= 5:                       # IS5 0x3a-byte descriptors
        fto, fts = u32(c + 0x0c), u32(c + 0x14)
        ndir, nfile = u32(c + 0x1c), u32(c + 0x28)
        table = [u32(c + fto + i * 4) for i in range(ndir + nfile)]
        descrs = []
        for i in range(nfile):
            p = c + fto + table[ndir + i]
            flags = struct.unpack_from('<H', data, base + p)[0]
            esz, csz = u32(p + 6), u32(p + 10)
            doff = u32(p + 0x22)
            md5 = data[base + p + 0x26:base + p + 0x36].hex()
            noff = u32(p + 2)
            descrs.append(dict(i=i, flags=flags, expanded=esz, compressed=csz,
                               offset=doff, md5=md5, name_offset=noff,
                               dir_index=struct.unpack_from('<H', data, base + p + 4)[0],
                               volume=1))
        return dict(major=major, fto=fto, ndir=ndir, nfile=nfile, table=table,
                    descrs=descrs, c=c)

    fto, fts = u32(c + 0x0c), u32(c + 0x14)
    ndir, nfile = u32(c + 0x1c), u32(c + 0x28)
    fto2 = u32(c + 0x2c)
    table = [u32(c + fto + i * 4) for i in range(ndir + nfile)]
    tbl = c + fto + fto2                        # descriptor table base
    descrs = []
    for i in range(nfile):
        p = tbl + i * 0x57
        flags = struct.unpack_from('<H', data, base + p)[0]
        esz, csz, doff = struct.unpack_from('<QQQ', data, base + p + 2)
        md5 = data[base + p + 26:base + p + 42].hex()
        noff = struct.unpack_from('<I', data, base + p + 58)[0]
        dirs = struct.unpack_from('<H', data, base + p + 62)[0]
        dli = struct.unpack_from('<I', data, base + p + 0x45)[0]
        vol = struct.unpack_from('<H', data, base + p + 0x55)[0]
        descrs.append(dict(i=i, flags=flags, expanded=esz, compressed=csz, offset=doff,
                           md5=md5, name_offset=noff, dir_index=dirs, dir_list=dli,
                           volume=vol))
    return dict(major=major, fto=fto, ndir=ndir, nfile=nfile, table=table,
                descrs=descrs, c=c, fto2=fto2)


def read_name(data, base, c, fto, noff, unicode_names):
    if unicode_names:
        p = base + c + fto + noff
        end = p
        while not (data[end] == 0 and data[end + 1] == 0):
            end += 2
        return data[p:end].decode('utf-16-le', 'replace')
    p = base + c + fto + noff
    end = data.find(b'\0', p)
    return data[p:end].decode('ascii', 'replace') if end > 0 else '<?>'


def inflate(raw: bytes, chunked=True) -> bytes:
    if not chunked:
        return zlib.decompress(raw, -15)
    buf, q = bytearray(), 0
    while q + 2 <= len(raw):
        n = struct.unpack_from('<H', raw, q)[0]
        q += 2
        if n == 0 or q + n > len(raw):
            break
        buf += zlib.decompress(raw[q:q + n], -15)
        q += n
    return bytes(buf)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('exe')
    ap.add_argument('--outdir', required=True)
    ap.add_argument('--all', action='store_true', help='write every entry, not just inf/cat')
    a = ap.parse_args()

    path = Path(a.exe)
    data = path.read_bytes()
    out = Path(a.outdir)
    out.mkdir(parents=True, exist_ok=True)

    cabs = find_cabinets(data)
    header = next((c for c in cabs if struct.unpack_from('<I', data, c['base'] + 16)[0]),
                  None)
    if not header:
        raise SystemExit('no header volume found')
    hdr = parse_header(data, header['base'])
    unicode_names = hdr['major'] >= 17
    # Volumes are numbered 1..n in descriptor order; the header volume itself is
    # not a data volume. Data volumes follow in file order.
    data_vols = [c['base'] for c in cabs if c is not header]
    volumes = {i + 1: base for i, base in enumerate(data_vols)}

    rows = []
    for d in hdr['descrs']:
        rec = {k: d[k] for k in ('i', 'flags', 'expanded', 'compressed', 'md5')}
        rec['name'] = read_name(data, header['base'], hdr['c'], hdr['fto'],
                                d['name_offset'], unicode_names)
        if d['flags'] & 8:                                    # invalid / deleted
            rec['status'] = 'invalid/deleted'
            rec['invalid'] = True
            rows.append(rec)
            continue
        if d['offset'] == 0:
            rec['status'] = 'embedded-resource-or-substream'
            rows.append(rec)
            continue
        vbase = volumes.get(d['volume'])
        if vbase is None:
            rec['status'] = 'volume-missing'
            rows.append(rec)
            continue
        start = vbase + d['offset']
        raw = data[start:start + d['compressed']]
        try:
            blob = inflate(raw) if d['flags'] & 4 else raw
            ok = hashlib.md5(blob).digest().hex() == d['md5'] and len(blob) == d['expanded']
        except Exception as exc:                              # noqa: BLE001
            rec['status'] = f'error: {exc}'
            rows.append(rec)
            continue
        rec['md5_verified'] = ok
        rec['sha256'] = hashlib.sha256(blob).hexdigest()
        rec['status'] = 'ok' if ok else 'MD5-MISMATCH'
        if ok and (a.all or rec['name'].lower().endswith(('.inf', '.cat', '.sys'))):
            (out / rec['name']).write_bytes(blob)
        rows.append(rec)

    manifest = dict(source=str(path), size=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    major_version=hdr['major'], files=rows)
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=2, ensure_ascii=False))
    for r in rows:
        print(f"{r['i']:2d} {r['name'][:30]:30s} {r['status']:28s} "
              f"e={r['expanded']:>7} md5ok={r.get('md5_verified')}")


if __name__ == '__main__':
    main()
