# AQ-INFRA-USB-DRIVER-M01-R3 — build a working USB NIC for TD-8817 V7.1

**Verdict: IMPLEMENTATION READY / CONDITIONAL GO.** Not an operational pass: the
modem is not physically reachable from this environment, so the one decisive
question — does the firmware answer `REMOTE_NDIS_INITIALIZE_MSG`? — is answered by
a single read-only command on the owner's PC, not by argument.

## Layout
```
REPORT-FA.md              full Persian engineering report (start here)
MATRIX.json              scored feasibility matrix for pathways A..F
EVIDENCE.json            machine record (selftest results, verdict, next action)
SHA256SUMS.txt           manifest of every file in this directory
docs/
  PATH-A-DIAGNOSIS-EN.txt  why every previous attempt failed + the one real fix
  SIGNING.md             4-question split, catalog options, compatibility matrix
  PHYSICAL-ACCEPTANCE-FA.md  step-by-step acceptance + rollback
  APPROVAL-REQUEST-FA.md    the two decisions that need the owner
src/rndis/               implementation (protocol, session, bridge, TAP, capture)
src/tests/run_selftest.py 34-check harness + hardware capture replay slot
packages/B-rndis-inf-package/  INF that binds in-box usb80236.sys to this device
packages/D-user-mode-bridge/   no-driver bridge, README + procedure
tools/inf_lint.py        offline INF linter (catches the vendor's defect)
tools/build_package.py   stampinf/Inf2Cat/signtool pipeline, plan-only off-Windows
evidence/                selftest-results.json (regenerated on each run)
```

## Quick start (no risk, no elevation)
```
cd src
python -m rndis --probe --port COM7 --out probe.json
```

## What is proven and what is not
* **Proven here:** wire format, handshake state machine, OID handling, data
  plane, bridge, framing, linter rules, build plan. 34 checks, reproducible.
* **Not proven here:** that the modem's 2009 firmware implements RNDIS at all.
  Everything in this directory is built so that one command settles it.
