# Package D — user-mode RNDIS bridge (no kernel driver, no signing)

**Status:** source complete, 34/34 automated checks pass, hardware behaviour UNVERIFIED.
**Risk to the live workstation:** none until step 4 (TAP install), which is reversible.

## What it does
Keeps `usbser.sys` as the only driver bound to the modem. A normal Python process
speaks RNDIS over the COM port and bridges Layer-2 frames to a TAP-Windows
adapter. Windows sees an extra Ethernet interface; nothing kernel-mode is ours.

## Files
| path | role |
|---|---|
| `src/rndis/protocol.py` | RNDIS message encode/decode (spec-exact) |
| `src/rndis/session.py`   | handshake, OID, PACKET_MSG, keepalive, RESET |
| `src/rndis/winserial.py` | zero-dependency ctypes COM port (no pip) |
| `src/rndis/bridge.py`    | the bridge + `--probe` CLI |
| `src/rndis/tap.py`       | 802.3 helpers, ARP/ICMP builders, checksums |
| `src/rndis/npcap.py`     | optional passive USB capture (never auto-installed) |
| `src/tests/run_selftest.py` | 34-check harness + capture replay slot |

## Steps (each one reversible)
1. `cd src && python -m rndis --probe --port COM7 --out probe.json`
   *Nothing is installed. Exit code 0 + "RNDIS_CONFIRMED" ⇒ continue.*
2. If step 1 says NOT_RNDIS, **stop** — no driver can help; report the result.
3. Install TAP-Windows (ships with OpenVPN or the standalone tap-windows
   package). This adds a network adapter with no traffic path until step 4.
   It is a separate, user-approved action; see `../../docs/APPROVAL-REQUEST-FA.md`.
4. `python -m rndis --port COM7 --tap tap0901 --out bridge.json`
5. Assign an address on the new interface, ping the modem's LAN side, copy a
   file, compare SHA-256. Record every hash in `../../evidence/acceptance.json`.

## Rollback
`python -m rndis --port COM7` is a normal process: Ctrl-C ends it. TAP removal is
Device Manager → uninstall device, or `tapctl delete <name>`. The modem's driver
binding is never touched by this package, so the serial port stays as it was.
