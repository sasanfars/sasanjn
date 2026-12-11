"""Read-only CLI: environment inventory and offline ABI sanity.

    python -m rndis --env [--out FILE]
    python -m rndis --layout

Active operations live in tools/active_session.py and require authorisation;
there is deliberately no flag here that can capture a device.
"""
from __future__ import annotations

import argparse
import json
import sys

from . import usbdk_abi as A


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="rndis", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--env", action="store_true", help="inventory transports/adapters")
    ap.add_argument("--layout", action="store_true", help="print struct layouts")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)

    if not (args.env or args.layout):
        ap.print_help()
        return 2

    data: dict = {}
    if args.layout:
        data["layout"] = A.layout_report()
    if args.env:
        from . import diag
        data["environment"] = diag.enumerate_environment()
        data["mode"] = "READ-ONLY"

    text = json.dumps(data, indent=2, ensure_ascii=False)
    if args.out:
        from pathlib import Path
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"written: {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
