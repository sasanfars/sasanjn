"""Command line entry point: python -m aqsec <command>."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .config import ConfigError, load


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="aqsec", description="AQ-Secretary M28 (isolated, mock-first)")
    p.add_argument("--config", default=None, help="path to secretary.json")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    sub.add_parser("init")
    sub.add_parser("health")
    sub.add_parser("tick")
    sub.add_parser("inventory")
    sub.add_parser("verify-audit")
    q = sub.add_parser("qa-import")
    q.add_argument("run_dir")
    q.add_argument("--mission")
    pb = sub.add_parser("pbt-import")
    pb.add_argument("file")
    pb.add_argument("--tool", required=True, choices=["hypothesis", "fast-check"])
    pb.add_argument("--product", default="")
    i = sub.add_parser("ingest")
    i.add_argument("path")
    g = sub.add_parser("gate")
    g.add_argument("product")
    sub.add_parser("backup")
    sub.add_parser("version")
    k = sub.add_parser("keys", help="RC2.2: key-file privacy check and Windows ACL remediation plan")
    ksub = k.add_subparsers(dest="keys_cmd", required=True)
    ksub.add_parser("check")
    kp = ksub.add_parser("acl-plan")
    kp.add_argument("--sid", help="SID of the account that runs the Secretary (default: current account)")
    kp.add_argument("--extra-sid", action="append", default=[], help="additional account SID (e.g. a service account)")
    for name, helptext in (("acl-rollback", "read-only: analyse acl-plan backups and print the exact rollback"),
                           ("acl-restore", "DACL-only restore of acl-plan backups without SeRestorePrivilege"
                                           " (dry run unless --apply)"),
                           ("acl-verify", "read-only: compare every object's DACL with the backups")):
        kr = ksub.add_parser(name, help=helptext)
        kr.add_argument("--dir-backup", required=True)
        kr.add_argument("--children-backup", required=True)
        if name == "acl-restore":
            kr.add_argument("--apply", action="store_true")
    args = p.parse_args(argv)
    if args.cmd == "version":
        print(__version__)
        return 0
    try:
        cfg = load(args.config)
    except ConfigError as exc:
        print(json.dumps({"error": str(exc)}))
        return 2
    if args.cmd == "keys":  # works without opening the state database (diagnoses lock-outs)
        handler = {"check": lambda: _keys_check(cfg, args.config), "acl-plan": lambda: _acl_plan(cfg, args)}.get(
            args.keys_cmd, lambda: _acl_rollback(cfg, args))
        out, rc = handler()
        print(json.dumps(out, indent=2, default=str, ensure_ascii=True))
        return rc
    from .app import Secretary
    from .remote import RemoteError
    import sqlite3
    try:
        sec = Secretary(cfg)
    except sqlite3.OperationalError as exc:  # RC2.2 (OC-RC2-002): clear diagnosis instead of a traceback
        print(json.dumps({"error": "state database cannot be opened", "detail": str(exc)[:200],
                          "state": cfg.get("_state"),
                          "hint": "If file permissions were changed (e.g. icacls), run 'python -E -B -m aqsec --config "
                                  "<secretary.json> keys check' and restore the ACL backup / follow the rollback in "
                                  "docs/WINDOWS-INSTALL.md. Otherwise check that no other process locks the database."},
                         ensure_ascii=True), file=sys.stderr)
        return 4
    except RemoteError as exc:  # RC2.3 (D4 neighbour): malformed remote/master.key fails closed, clearly
        print(json.dumps({"error": "key material is malformed", "detail": str(exc)[:200],
                          "hint": "run 'python -E -B -m aqsec --config <secretary.json> keys check' from the installation"
                                  " directory; see docs/MIGRATION.md (RC2.3: malformed key files)"},
                         ensure_ascii=True), file=sys.stderr)
        return 5
    try:
        if args.cmd == "serve":
            from .security import KeyPrivacyError
            from .server import serve
            try:
                serve(sec, args.host, args.port)
            except KeyPrivacyError as exc:  # RC2.1: refuse to serve with exposed key files
                print(str(exc), file=sys.stderr)
                return 3
            return 0
        out = {
            "init": lambda: {"initialized": True, "state": str(sec.state_dir), "recovery": sec.recovery_report,
                             "key_privacy": _key_privacy(sec)},
            "health": sec.health,
            "tick": sec.tick,
            "inventory": sec.inventory,
            "verify-audit": lambda: sec.security_view()["audit_verify"],
            "qa-import": lambda: sec.qa.import_run(Path(args.run_dir), "operator", args.mission),
            "pbt-import": lambda: sec.qa.import_pbt(Path(args.file), args.tool, "operator", args.product),
            "ingest": lambda: sec.archive.ingest(Path(args.path), "operator"),
            "gate": lambda: sec.qa.release_gate(args.product),
            "backup": lambda: _backup(sec),
        }[args.cmd]()
        # RC2.1 (OPENCODE-RC1-010 / W-MINOR-01): ASCII JSON escapes so Unicode (e.g. Persian)
        # paths survive legacy Windows console code pages; parsed values are identical.
        print(json.dumps(out, indent=2, default=str, ensure_ascii=True))
        return 0
    finally:
        if args.cmd != "serve":
            sec.shutdown()


def _backup(sec) -> dict:
    """State backup for rollback: DB snapshot + pairing/theme-independent config refs + SHA256SUMS."""
    import time
    from .util import hash_file, write_exclusive
    dest = sec.state_dir / "backups" / time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    sec.store.backup_to(dest / "secretary.sqlite3")
    lines = []
    for f in sorted(dest.rglob("*")):
        if f.is_file():
            lines.append(f"{hash_file(f)[0]}  {f.relative_to(dest).as_posix()}")
    write_exclusive(dest / "SHA256SUMS.txt", ("\n".join(lines) + "\n").encode())
    return {"backup": str(dest), "files": len(lines),
            "note": "archive store/quarantine are append-only and are not duplicated; copy state/ for a full offline backup"}



def _keys_check(cfg, config_path) -> tuple[dict, int]:
    """Read-only. ok=true requires: every present key file private AND well-formed AND readable,
    and the state database openable read-write. Never prints key material."""
    import os
    import sqlite3
    from .security import key_file_exposure, key_paths, secret_file_problem, windows_dacl_sddl
    from .winacl import sddl_untrusted_access, trusted_key_sids
    state = Path(cfg["_state"])
    files, ok_private, ok_access = {}, True, True
    for kp in key_paths(state):
        entry = {"present": kp.exists()}
        if kp.exists():
            entry["exposure"] = key_file_exposure(kp, cfg=cfg)
            entry["problem"] = secret_file_problem(kp)
            ok_private &= not entry["exposure"]
            ok_access &= entry["problem"] is None and not any("empty-dacl" in f for f in entry["exposure"])
        files[str(kp)] = entry
    db = state / "secretary.sqlite3"
    dbres = {"present": db.exists()}
    if db.exists():
        try:
            con = sqlite3.connect(db.resolve().as_uri() + "?mode=rw", uri=True, timeout=5)
            try:
                dbres.update(openable=True, quick_check=con.execute("PRAGMA quick_check").fetchone()[0])
            finally:
                con.close()
        except sqlite3.Error as exc:
            dbres.update(openable=False, error=f"{exc.__class__.__name__}: {str(exc)[:120]}")
            ok_access = False
    out = {"ok": bool(ok_private and ok_access), "private": bool(ok_private), "accessible": bool(ok_access),
           "files": files, "database": dbres}
    if os.name == "nt" and state.exists():
        try:
            trusted = trusted_key_sids(cfg)
            out["state_dir_inheritable_broad_access"] = (
                ["acl-unverifiable:current-account-sid-unknown"] if trusted is None else
                sddl_untrusted_access(windows_dacl_sddl(state), trusted, include_inherit_only=True))
        except Exception as exc:
            out["state_dir_inheritable_broad_access"] = [f"acl-unverifiable:{exc.__class__.__name__}"]
    if not out["ok"]:
        from .security import key_privacy_remediation
        out["remediation"] = key_privacy_remediation(state, config_hint=str(config_path or "<secretary.json>"))
    return out, (0 if out["ok"] else 5)


def _acl_plan(cfg, args) -> tuple[dict, int]:
    """Prints the exact scoped commands; the Secretary never executes ACL changes itself."""
    import subprocess
    import time
    from .security import parse_whoami_user_csv, windows_acl_plan
    state = Path(cfg["_state"])
    sid = args.sid
    if not sid:
        try:
            r = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=15)
            sid = parse_whoami_user_csv(r.stdout)
        except Exception:
            sid = None
    plan = windows_acl_plan(str(state), sid, args.extra_sid, config_hint=str(args.config or "<secretary.json>"),
                            stamp=time.strftime("%Y%m%d-%H%M%S"), has_marker=(state / "secretary.sqlite3").is_file(),
                            install_root=str(Path(__file__).resolve().parent.parent))
    return plan, (0 if plan.get("ok") else 2)


def _acl_rollback(cfg, args) -> tuple[dict, int]:
    """RC2.3: privilege-free rollback of an acl-plan (OC: icacls /restore -> 1300). Scope: state dir only.
    Exit codes: 0 ok/exact, 2 refused or malformed backup, 6 restore incomplete or differences remain."""
    import os
    from . import winacl
    from .security import acl_plan_refusal, windows_dacl_sddl
    state = Path(cfg["_state"]).resolve()
    if os.name != "nt":
        return {"ok": False, "refusal": "Windows only (ACL rollback)"}, 2
    refusal = acl_plan_refusal(str(state))
    if refusal:
        return {"ok": False, "refusal": refusal}, 2
    try:
        dir_entries = winacl.read_backup_file(args.dir_backup)
        child_entries = winacl.read_backup_file(args.children_backup)
        targets = winacl.restore_targets(str(state), dir_entries, child_entries)
        decision = winacl.rollback_plan(str(state), dir_entries, child_entries)
    except (OSError, ValueError, UnicodeError) as exc:
        return {"ok": False, "refusal": f"backup unusable: {exc.__class__.__name__}: {str(exc)[:160]}"}, 2
    if not decision.get("ok"):
        return decision, 2
    reader = windows_dacl_sddl
    if args.keys_cmd == "acl-rollback":
        decision["currently_different_objects"] = len(winacl.compare_with_backup(targets, reader))
        return decision, 0
    if args.keys_cmd == "acl-verify":
        diffs = winacl.compare_with_backup(targets, reader)
        return {"ok": not diffs, "objects": len(targets), "different_objects": len(diffs), "differences": diffs}, \
            (0 if not diffs else 6)
    if not args.apply:
        return {"ok": True, "dry_run": True, "decision": decision,
                "would_write": [{"path": t["path"], "dacl": winacl.explicit_restore_sddl(t["sddl"])[0]}
                                for t in targets]}, 0
    res = winacl.native_restore(targets, winacl.windows_set_dacl, reader,
                                is_link=lambda p: os.path.islink(p) or bool(getattr(os.lstat(p), "st_file_attributes", 0)
                                                                            & 0x400))
    res["ok"] = res["exact"]
    return res, (0 if res["exact"] else 6)


def _key_privacy(sec) -> dict:
    """Read-only report for installers (init does not refuse; serve does)."""
    from .security import key_privacy_remediation, key_privacy_report
    from .server import key_files
    exposed = key_privacy_report(key_files(sec))
    return {"private": not exposed, "files": exposed,
            "remediation": key_privacy_remediation(sec.state_dir) if exposed else None}


if __name__ == "__main__":  # RC2.3: at module end, so `python -m aqsec.cli keys ...` finds every helper
    sys.exit(main())
