# INTEGRATION-AND-ROLLBACK
**Mission:** AQ-M28-MULTI-SECRETARY-FOUNDATION-20261206-V1 · **Extension:** 1.0.0-msec-rc1 · **Baseline:** AQ-Secretary M28 RC2.3 (0.29.0-rc2.3)

## 1. What was delivered, and where it lives

```
<AQ-SECRETARY-REPO>/                     (this repository, branch arena/8a2003b7-sasanjn)
├── AQ-SECRETARY-M28-RC2.3/              ← RC2.3 baseline, VENDORED BYTE-IDENTICAL (zip SHA verified)
├── baseline/
│   ├── AQ-SECRETARY-M28-RC2.3.zip       ← the accepted baseline artifact (SHA-256 478d3917…a79b)
│   └── AQ-SECRETARY-M28-RC2.3.zip.sha256
├── multisec/                            ← the extension (separately versioned 1.0.0-msec-rc1)
│   ├── _bootstrap.py                    locates aqsec (AQ_RC23_HOME override possible)
│   ├── profiles.py permissions.py queues.py memory.py bus.py resources.py
│   ├── secretaries.py kernel.py server.py demo.py benchmark.py cli.py version.py
│   └── dashboard/                       companion UI (RC2.3 design tokens)
├── multisec_config/
│   ├── SECRETARY-PROFILES.json          canonical profile configuration
│   └── agents.seed.json                 §5 agent allocation seed (mock/manual channels)
├── multisec_tests/                      34 regression tests (extension + baseline integrity)
├── deliverables/                        this documentation pack + raw evidence
└── state-multisec/                      runtime state (git-ignored; contains operator token)
```

**RC2.3 is not modified.** Enforced mechanically: `multisec_tests/test_multisec_recovery.py::TestBaselineIntegrity` compares every `aqsec/*.py` in the vendored tree byte-for-byte against the verified baseline zip; the zip itself is checked against the accepted SHA-256. The extension imports `aqsec`; nothing writes into RC2.3's own state DB.

## 2. Integration steps (when the owner accepts the prototype)

1. Copy `AQ-SECRETARY-M28-RC2.3/` (or keep using the accepted install) and the `multisec/` + `multisec_config/` + `multisec_tests/` trees alongside it — no file inside the RC2.3 install is touched.
2. `python3 -m multisec init --agents multisec_config/agents.seed.json` → creates `state-multisec/`, validates profiles (fail-closed), seeds the shared registry, writes `state-multisec/operator.token` (0600).
3. Optional review: `python3 -m multisec health` (audit chain + E-STOP state) and `python3 -m multisec report`.
4. Dashboard: `python3 -m multisec serve --host 127.0.0.1 --port 8739` → open `/multisec`, paste the operator token. Non-loopback binds require TLS in front (same rule as RC2.3; the prototype defaults to loopback).
5. Full validation any time: `python3 -m multisec demo --evidence deliverables/evidence` (16 checks) and `python3 -m multisec benchmark`.
6. RC2.3 keeps running exactly as before, independently; nothing in this prototype connects to it or starts/stops it.

Configuration surface (all in `multisec_config/SECRETARY-PROFILES.json`): `runtime.max_workers`, `runtime.queue_max_depth`, `runtime.idle_deactivate_seconds`, per-secretary `budget`, `max_concurrent`, `owns_artifacts`, `can_talk_to`, portfolio lists. No source changes are needed for adjusting department scope, budgets or products.

## 3. Rollback (fully reversible, in this order)

| Step | Action | Effect |
|---|---|---|
| R1 | Stop the companion server (Ctrl-C / stop process `multisec serve`) | tick loop + dashboard end; RC2.3 unaffected |
| R2 | Archive or delete `state-multisec/` | all prototype state (missions, evidence, audit) removed; it is the only write location of the extension |
| R3 | Delete/ignore `multisec/`, `multisec_config/`, `multisec_tests/` directories | extension code gone; `AQ-SECRETARY-M28-RC2.3/` and any RC2.3 `state/` untouched |
| R4 | Re-verify baseline | `cd AQ-SECRETARY-M28-RC2.3 && python3 -m unittest discover -s tests` → 346 OK; optional `sha256sum` check against `baseline/*.sha256` |
| R5 | Remove the Drive delivery subfolder (owner decision) | the delivery is a prototype package, not an operational release |

Rollback is clean because the extension is: (a) additive-only (new package, new `ms_*` tables in its OWN database), (b) separately versioned, (c) import-isolated via `_bootstrap.py`, (d) state-isolated (`state-multisec/`).

## 4. Compatibility notes and known limitations (honest list)

- **Python ≥ 3.10** (matches RC2.3); stdlib only; no new dependencies.
- **Windows acceptance remains PENDING** for the extension (as it already is for parts of RC2.3 — B-01 gap stays open per mission §11). The extension uses only portable stdlib paths it inherited via RC2.3 code; no Windows-specific code was added.
- The companion dashboard is a **separate process from RC2.3's server** by design; running both simultaneously is fine (different ports, different state DBs). Do not bind the dashboard non-loopback without TLS in front.
- SEC-01 consumes **synthetic** provider results; pointing it at real providers requires the owner-authorized API work (mission explicitly forbids duplication of that ongoing effort) plus an approval-gated intel provider — out of scope here.
- The `ms_conflicts` register requires the owner to act for resolution (`awaiting-owner`); there is no automatic conflict resolution.
- The prototype's §8 demo runs against a throwaway state dir each time; the dashboard's live demo runs against `state-multisec` and is idempotent by mission-id (re-clicking does not duplicate missions).

## 5. Release gate (unchanged)

- AQ-CORE-LOCK-001: **ACTIVE**.
- F-01 LIVE / PILOT / Integrated Core LIVE: **NO-GO**.
- This prototype is delivered for **independent acceptance and owner approval**; it must not be merged into the operational release before that gate. It authorizes nothing: no releases, no provider calls, no credentials, no browser automation, no VPS/VM operations.
