"""CLI: python -m multisec <init|demo|serve|health|report|estop|benchmark>

Isolated / mock-only. No credentials, no provider calls.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

from .kernel import DEFAULT_PROFILES, Kernel
from .util_ext import utc_now
from .version import MISSION_ID, SCOPE, __version__

DEFAULT_STATE = Path("state-multisec")


def _token_path(state_dir: Path) -> Path:
    p = state_dir / "operator.token"
    try:
        p.chmod(0o600)
    except OSError:
        pass
    return p


def cmd_init(args) -> int:
    state = Path(args.state)
    k = Kernel(state, Path(args.profiles))
    seeded = k.seed_agents(json.loads(Path(args.agents).read_text(encoding="utf-8"))["agents"]) if args.agents else 0
    token_path = _token_path(state)
    if not token_path.exists():
        token_path.write_text(secrets.token_urlsafe(32) + "\n", encoding="utf-8")
        try:
            token_path.chmod(0o600)
        except OSError:
            pass
    print(json.dumps({"version": __version__, "mission_id": MISSION_ID, "scope": SCOPE,
                      "state_dir": str(state), "agents_seeded": seeded,
                      "token_file": str(token_path),
                      "profile_validation": "ok",
                      "audit_head": k.audit_head()}, indent=2))
    k.close()
    return 0


def cmd_demo(args) -> int:
    from .demo import run
    out = run(Path(args.evidence), keep_state=args.keep_state)
    return 0 if out["all_passed"] else 1


def cmd_serve(args) -> int:
    from .server import serve
    return serve(Path(args.state), Path(args.profiles), args.host, args.port)


def cmd_health(args) -> int:
    k = Kernel(Path(args.state), Path(args.profiles))
    ov = k.overview()
    health = {"ok": ov["audit_head"]["ok"] and not ov["estop"]["active"],
              "version": __version__, "mission_id": MISSION_ID,
              "audit_head": ov["audit_head"], "estop": ov["estop"],
              "secretaries": {s["sec_id"]: s["state"] for s in ov["secretaries"]},
              "mission_stats_by_dept": ov["mission_stats_by_dept"],
              "evidence_count": ov["evidence_count"], "at": utc_now()}
    print(json.dumps(health, indent=2))
    k.close()
    return 0 if health["ok"] else 1


def cmd_report(args) -> int:
    k = Kernel(Path(args.state), Path(args.profiles))
    ov = k.overview()
    print(json.dumps(ov, indent=2, ensure_ascii=False))
    k.close()
    return 0


def cmd_estop(args) -> int:
    k = Kernel(Path(args.state), Path(args.profiles))
    if args.clear:
        out = k.emergency_clear("operator")
    else:
        out = k.emergency_stop("operator", args.reason or "operator CLI")
    print(json.dumps(out, indent=2))
    k.close()
    return 0


def cmd_benchmark(args) -> int:
    from .benchmark import run_benchmark
    counts = tuple(int(c) for c in str(args.counts).split(",") if c.strip().isdigit())
    out = run_benchmark(Path(args.evidence), profile_counts=counts, jobs_per_dept=args.jobs)
    return 0 if out else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="multisec", description="AQ Multi-Secretary Foundation (isolated, mock-only)")
    ap.add_argument("--state", default=str(DEFAULT_STATE), help="extension state directory")
    ap.add_argument("--profiles", default=str(DEFAULT_PROFILES), help="SECRETARY-PROFILES.json path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="initialize state, seed optional agents, create operator token")
    p.add_argument("--agents", default="", help="seed JSON file: {\"agents\": [...]} (aqsec registry schema)")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("demo", help="run the synthetic §8 validation workflow")
    p.add_argument("--evidence", default="deliverables/evidence")
    p.add_argument("--keep-state", action="store_true")
    p.set_defaults(fn=cmd_demo)

    p = sub.add_parser("serve", help="run the companion dashboard/API server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8739)
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("health", help="health probe (audit chain + estop)")
    p.set_defaults(fn=cmd_health)

    p = sub.add_parser("report", help="dump the full overview JSON")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("estop", help="raise (default) or --clear the emergency stop as operator")
    p.add_argument("--clear", action="store_true")
    p.add_argument("--reason", default="")
    p.set_defaults(fn=cmd_estop)

    p = sub.add_parser("benchmark", help="resource consumption for 1/3/5 secretary profiles")
    p.add_argument("--counts", default="1,3,5")
    p.add_argument("--jobs", type=int, default=24)
    p.add_argument("--evidence", default="deliverables/evidence")
    p.set_defaults(fn=cmd_benchmark)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
