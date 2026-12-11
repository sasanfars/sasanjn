#!/usr/bin/env python3
"""Does any signed (WHQL) catalog member tag match a given INF byte-for-byte?

Inputs: one or more .cat files and one or more candidate .inf files.
Output: a byte-exact membership matrix plus the catalog's own metadata
(member filename, OSAttr, HWID) so the *signed* target can be characterised.
"""
import hashlib, re, sys
from pathlib import Path


def utf16_strings(blob: bytes, minlen=4):
    out = []
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % minlen, blob):
        out.append((m.start(), m.group().decode('utf-16-le')))
    return out


def member_tags(blob: bytes):
    return {m.group().decode('utf-16-le')
            for m in re.finditer(rb'(?:[0-9A-F]\x00){40}', blob)}


def members(blob: bytes):
    """Group on the 40-hex member tag lines: name follows, then OSAttr, then optional HWID."""
    lines = utf16_strings(blob)
    cur = None
    out2 = []
    for off, s in lines:
        if re.fullmatch(r'[0-9A-F]{40}', s):
            cur = {'tag': s}
            out2.append(cur)
        elif cur is not None and s not in ('<<<Obsolete>>>',):
            cur.setdefault('meta', []).append(s)
    for m in out2:
        meta = [x for x in m.get('meta', []) if not x.startswith('L{')]
        m['os_attr'] = next((x for x in meta if re.fullmatch(r'\d+:\d+\.\d+', x)), None)
        m['file'] = next((x for x in meta if '.' in x and not re.fullmatch(r'\d+:\d+\.\d+', x)), None)
        m.pop('meta', None)
    return out2, lines


def main():
    args = [Path(p) for p in sys.argv[1:]]
    cats = [p for p in args if p.suffix.lower() == '.cat']
    infs = [p for p in args if p.suffix.lower() == '.inf']
    if not cats or not infs:
        raise SystemExit('usage: honest_analysis.py *.cat *.inf')
    infs += [Path(p) for p in []]

    for cat in cats:
        blob = cat.read_bytes()
        mem, lines = members(blob)
        print(f'== {cat}  {len(blob)} B  sha256={hashlib.sha256(blob).hexdigest()}')
        hwids = [s for _o, s in lines if '\\' in s and ('vid_' in s.lower() or 'pid_' in s.lower())]
        print(f'   HWID in catalog: {hwids or "none"}')
        print(f'   signed members: {len(mem)}')
        tags = {bytes.fromhex(m["tag"]) for m in mem}
        for m in mem:
            print(f'     {m["tag"]}  {m.get("file","?"):28s} OSAttr={m.get("os_attr","?")}')
        for inf in infs:
            h = hashlib.sha1(inf.read_bytes()).digest()
            print(f'   {"MATCH   " if h in tags else "NO-MATCH"} {h.hex().upper()}  {inf.name}')
    # cross-catalog: is one INF signed by another platform's catalog?
    print()
    print('note: a NO-MATCH means the INF in hand is NOT the INF that Microsoft signed.')
    print('      Rebuilding the package from it is a fresh unsigned driver, not a recovery.')


if __name__ == '__main__':
    main()
