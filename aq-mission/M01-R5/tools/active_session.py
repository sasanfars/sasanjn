#!/usr/bin/env python3
"""Execute the active part of the R5 acceptance sequence (steps 3-7).

    python tools/active_session.py --operator NAME [--tap-guid {GUID}]
                                   [--duration 20] [--dry-run] [--json]

What it does, in order, and nothing else:

    3. capture ONLY the TD-8817 (VID_12A7&PID_3160) through UsbDk
    4. real control-channel RNDIS handshake on EP0
    5. read MAC and MTU / frame size
    6. bind to the DEDICATED TAP adapter the operator named
    7. bidirectional traffic, per-frame SHA-256, for --duration seconds

Then it releases: HALT, StopRedirect, close the TAP handle — in that order,
inside finally blocks, so a Ctrl-C still leaves the device with its own driver.

It does NOT install UsbDk, change policy, or reboot. Steps 1, 2 and 8 belong to
the operator and are recorded as such in the output.

Exit codes
    0  steps 3-7 completed and evidence was written
    2  not authorised
    3  prerequisite missing (no Windows, no UsbDk, no device)
    4  transport reached the device but the protocol answer was negative/absent
    5  data path failed after a successful handshake
    6  TAP/interface problem (no dedicated adapter, or OpenVPN adapter refused)
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from rndis import authorize, protocol as P          # noqa: E402
from rndis import diag                             # noqa: E402


def _emit(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--operator", default="")
    ap.add_argument("--tap-guid", default=None,
                    help="GUID of the DEDICATED TAP adapter (never the OpenVPN one)")
    ap.add_argument("--allow-opennvpn-adapter", action="store_true",
                    help="only if the owner has explicitly approved reusing it")
    ap.add_argument("--duration", type=float, default=20.0)
    ap.add_argument("--vid", type=lambda s: int(s, 0), default=0x12A7)
    ap.add_argument("--pid", type=lambda s: int(s, 0), default=0x3160)
    ap.add_argument("--dry-run", action="store_true",
                    help="validate authorisation and prerequisites, touch nothing")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    out_path = ROOT / "evidence" / "active-session.json"
    report: dict = {
        "mission": "AQ-INFRA-USB-DRIVER-M01-R5",
        "mode": "ACTIVE",
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "steps": {str(i): {"status": "not-run"} for i in range(1, 9)},
        "operator_steps": list(authorize.OPERATOR_STEPS),
        "machine_steps": list(authorize.EXECUTABLE_STEPS),
    }
    report["steps"]["1"] = {"status": "operator", "detail":
                            "read-only baseline is launcher/aq-diag.cmd"}
    report["steps"]["2"] = {"status": "operator", "detail":
                            "install the exact verified UsbDk package; not done here"}
    report["steps"]["8"] = {"status": "pending", "detail":
                            "release verified by this run; rollback is the operator's"}

    # -- authorisation (R4-02) ---------------------------------------------- #
    try:
        auth = authorize.require_authorization(args.operator)
    except authorize.NotAuthorized as exc:
        report["authorization"] = {"granted": False, "reason": str(exc)}
        _emit(out_path, report)
        print(f"NOT AUTHORISED: {exc}", file=sys.stderr)
        return 2
    report["authorization"] = auth.as_dict()

    if sys.platform != "win32":
        report["error"] = ("active path requires Windows; this host is "
                           f"{sys.platform}")
        _emit(out_path, report)
        print(report["error"], file=sys.stderr)
        return 3

    from rndis.tapwin import ScriptedTap, TapDevice, select_adapter
    from rndis.usbdk import ControlUnavailable, UsbDkBackend

    if args.dry_run:
        report["dry_run"] = True
        _emit(out_path, report)
        print("authorisation ok; prerequisites not exercised (--dry-run)")
        return 0

    backend = None
    session = None
    tapdev = None
    rc = 0
    try:
        # -- step 3: capture only the target device ------------------------- #
        backend = UsbDkBackend(verbose=True)
        devices = backend.find(args.vid, args.pid)
        if not devices:
            report["steps"]["3"] = {"status": "failed",
                                    "detail": "no matching device visible to UsbDk"}
            rc = 3
            raise SystemExit
        target = devices[0]
        backend.start_redirect(target)
        report["steps"]["3"] = {
            "status": "done", "captured": target.as_dict(),
            "other_devices_visible": len(devices) - 1,
            "phantom_symbols_exposed": backend.phantom_symbols,
        }
        if backend.phantom_symbols:
            report["steps"]["3"]["warning"] = (
                "the loaded DLL exposes symbols v1.00-22 does not have; "
                "results below are suspect")

        # -- step 4: real control-channel handshake ------------------------- #
        from rndis.control import ControlChannel, probe_control_channel
        probe = probe_control_channel(backend, timeout_ms=900)
        report["steps"]["4"] = {
            "status": "done" if probe.get("accepted") else "rejected",
            "channel": "control (EP0)",
            "probe": probe,
        }
        if not probe.get("accepted"):
            rc = 4
            raise SystemExit

        from rndis.session import ControlSession, DataPath
        session = ControlSession(ControlChannel(backend, verbose=True),
                                 timeout_ms=900, verbose=True)
        init = session.initialize()

        # -- step 5: MAC / MTU --------------------------------------------- #
        facts = session.probe_facts()
        report["steps"]["5"] = {"status": "done", "initialize": init, "facts": facts}
        mac = facts.get("mac")
        if not isinstance(mac, str) or ":" not in mac:
            report["steps"]["5"]["status"] = "failed"
            rc = 4
            raise SystemExit

        # -- step 6: dedicated TAP only ------------------------------------ #
        adapter = select_adapter(args.tap_guid, args.allow_opennvpn_adapter)
        session.set_packet_filter(P.FILTER_DIRECTED | P.FILTER_BROADCAST)
        try:
            tapdev = TapDevice(adapter)
        except OSError as exc:
            report["steps"]["6"] = {"status": "failed",
                                    "adapter": adapter.__dict__,
                                    "detail": f"cannot open TAP: {exc}"}
            rc = 6
            raise SystemExit
        report["steps"]["6"] = {"status": "done", "adapter": {
            "guid": adapter.guid, "name": adapter.name,
            "component": adapter.component_id,
            "openvpn_owned": adapter.is_openvpn_owned}}

        # -- step 7: bidirectional traffic ---------------------------------- #
        from rndis.bridge import Bridge
        data = DataPath(backend, alignment=init["packet_alignment"],
                        max_transfer=init["max_transfer_size"], timeout_ms=900)
        bridge = Bridge(data, tapdev, verbose=True)
        bridge.start()
        time.sleep(max(1.0, args.duration))
        stats = bridge.stop(0.5)
        report["steps"]["7"] = {
            "status": "done" if (stats["to_modem_frames"] or stats["from_modem_frames"])
            else "inconclusive",
            "stats": stats,
            "note": ("frames moved in both directions" if
                     stats["to_modem_frames"] and stats["from_modem_frames"] else
                     "traffic did not complete in both directions; see stats"),
        }
        if not (stats["to_modem_frames"] and stats["from_modem_frames"]):
            rc = 5
    except SystemExit:
        pass
    except ControlUnavailable as exc:
        report.setdefault("steps", {})["3"] = {"status": "failed", "detail": str(exc)}
        report["error"] = str(exc)
        rc = 3
    except Exception as exc:  # noqa: BLE001
        report["error"] = f"{type(exc).__name__}: {exc}"
        if rc == 0:
            rc = 5
    finally:
        # -- release: HALT, StopRedirect, close TAP ------------------------- #
        released: dict = {}
        if session is not None:
            try:
                session.halt()
                released["halt_sent"] = True
            except Exception as exc:  # noqa: BLE001
                released["halt_sent"] = f"error: {exc}"
        if backend is not None:
            try:
                released["backend_close"] = backend.close()
            except Exception as exc:  # noqa: BLE001
                released["backend_close"] = f"error: {exc}"
        if tapdev is not None:
            try:
                tapdev.close()
                released["tap_closed"] = True
            except Exception as exc:  # noqa: BLE001
                released["tap_closed"] = f"error: {exc}"
        report["release"] = released
        report["steps"]["8"] = {
            "status": "done" if released.get("backend_close") not in (None, False)
            else "incomplete",
            "detail": "StopRedirect + handle release executed in finally",
            "evidence": released,
        }
        report["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        report["exit_code"] = rc
        report["honesty"] = (
            "Steps 1, 2 and the rollback half of 8 are operator actions and are "
            "NOT verified by this run. Anything not in 'steps' above did not "
            "happen.")
        _emit(out_path, report)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"evidence: {out_path}")
        for step in ("3", "4", "5", "6", "7", "8"):
            print(f"  step {step}: {report['steps'][step]['status']}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
