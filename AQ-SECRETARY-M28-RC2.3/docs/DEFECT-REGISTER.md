# RC2 defect register and OpenCode reconciliation

Implementation: `aqsec/defects.py` (table `rc_defects`). Desktop UI: **RC2 defects** tab. API: `GET /api/defects`, `POST /api/defects/import`, `POST /api/defects/<id>/update`.

## Fields

Each record has these fields:

- defect ID (`^[A-Z][A-Z0-9]{1,15}-RC[12]-\d{3,4}$`, e.g. `OC-RC1-001`, `ARENA-RC2-001`)
- severity (`S1-critical` … `S4-minor`)
- affected component
- reproduction procedure
- raw evidence: SHA-256 values of items **stored by the Secretary archive**. Unhashed or unknown evidence is rejected.
- root cause
- proposed correction
- regression tests
- RC2 integration status
- source, reporter, independent verifier, patch hash, injection flags, full history

## Rules (enforced in code)

1. **Reports are untrusted data.** Each report is schema-validated and credential-scanned (refused if a secret is found). Prompt-injection heuristics only add flags. Nothing in a report triggers an action.
2. **Patches are never applied automatically.** A submitted patch is stored as an archive item (hash recorded). A human must review it and then apply or re-implement it.
3. Status flow: `reported → triaged → reproduced → root-caused → fix-proposed → fix-verified → integrated` (plus `rejected`, `deferred`, `duplicate`).
   - `fix-proposed` requires a proposed correction.
   - `fix-verified` requires at least one regression test **and a verifier other than the reporter**.
   - `integrated` requires that independent verification.
4. **Scope.**
   - `minor`: small, compatible, single-module. Such fixes may be integrated after verification.
   - `major`: architectural or cross-module. These are corrected inside RC2 by the RC2 engineer.
   - Any open `major` defect sets `rc2_release_blocked: true`.
5. **RC1 is never modified.** "Integrated" means fixed in RC2 source plus a regression test. The RC1 tree is checked against a 56-file SHA-256 freeze list before every delivery.

## Status of the OpenCode Windows validation of RC1

**No OpenCode RC1 validation report had been received when this RC was built.** Checked:
- the M28 Drive folder (only the RC1 delivery files and checkpoints are present)
- a Drive-wide search for files modified since 2026-12-03 whose names contain RC1, OpenCode or DEFECT

Reconciliation is therefore **PENDING**, and the intake is ready. When OpenCode delivers its report:

```text
1. Desktop UI → RC2 defects → paste the report JSON → Import   (or POST /api/defects/import, body {"source":"opencode","defects":[...]})
2. Evidence files first go through the archive inbox so that their SHA-256 values exist (raw_evidence must reference them).
3. Triage each defect: reproduce in RC2 → root-cause → fix-proposed → fix-verified (independent verifier) → integrated.
```

Report format: see `config/defects/ARENA-RC2-findings.json`. It has the same shape, with `"source": "opencode"`.

## Arena findings in RC2 (`config/defects/ARENA-RC2-findings.json`)

| ID | Sev | Scope | Component | Summary | Fix in RC2 | Regression tests | Status |
|---|---|---|---|---|---|---|---|
| ARENA-RC2-001 | S2-major | major | archive.transfers / recovery | RC1 restart recovery re-queued in-progress uploads **without remote readback**, which could create a duplicate upload of an irreversible external write | `recover()` marks such transfers `unknown`. Module Q verifies an existing remote copy first, by md5/size. Manual routes need a human readback. Re-upload happens only after a proven mismatch. | `test_transfer_readback_first_no_reupload`, `test_manual_route_unknown_upload_requires_human`, `test_corrupt_remote_copy_is_reuploaded` | fixed + tested; **awaiting an independent verifier** (blocks the RC2 release flag) |
| ARENA-RC2-002 | S4-minor | minor | ui/mobile/app.js | The phone opened two remote sessions concurrently after pairing. The first signed call got 401 and was then retried successfully. | Single-flight `openSession()`. `call()` opens a session before its first request. | `tests/ui/ui-smoke.js` (problems = 0); static check in `test_mobile_entry_redirects_into_sw_scope` | fixed + tested; awaiting verifier |
| ARENA-RC2-003 | S3-moderate | minor | server static routing | `/mobile/` was served outside the service-worker scope `/ui/mobile/`, so the PWA was never SW-controlled from that URL | `/mobile`, `/mobile/` and `/ui/mobile/` now answer **302** to `/ui/mobile/index.html` | `test_mobile_entry_redirects_into_sw_scope`; `ui-smoke.js` → `sw_controlled: true` | fixed + tested; awaiting verifier |

ARENA-RC2-002 and -003 were found by the real headless-browser UI smoke test that was added in RC2. All three are in the register with status `reported`. Arena is the reporter, so it cannot set `fix-verified` itself. The owner or OpenCode verifies them.

## Inherited known defects (RC1 seed, unchanged)

`config/known-defects.seed.json` (QA register, module H):
- SpendGate SG-P1: critical, open, release NO-GO
- PyEscrow CB-PE-6 test gap
- QA Adapter T09: Windows-only, platform limitation
- Model-Router off-host Model-Radar DB missing
- OpenCode P1 request_id allocator: fixed on the Secretary side

## RC2.1: OpenCode Windows findings (0.29.0-rc2.1)

`config/defects/OPENCODE-RC1-WIN-findings.json` holds the 13 OpenCode findings from the RC1 Windows recovery review V2 (W-MAJOR-01..09, W-MINOR-01/02, W-TEST-01/02) as `OPENCODE-RC1-001..013`, with `source: opencode`. Import it with `POST /api/defects/import` (body = file content).
Arena reconciled all 13 against RC2 (all confirmed) and corrected them in RC2.1 with regression tests. The status was advanced to **`fix-proposed`** only. `fix-verified` / `integrated` need OpenCode's independent Windows run (`docs/WINDOWS-ACCEPTANCE-RC2.1.md`). Until then, `open_major = 9` and `rc2_release_blocked = true` by design.
Per-finding table: `docs/AQ-M28-RC2.1-RECONCILIATION-REPORT.md`. OpenCode's minor patch (SHA-256 `82374329…aa55`) was reviewed hunk by hunk and re-applied by hand; it was never applied automatically.

## RC2.2 (0.29.0-rc2.2)

Import file: `config/defects/RC2.2-findings.json` (OC-RC2-001..004, ARENA-RC2-004; 0 rejections, tested).
Status proposed by Arena: **fix-proposed** for all five. Moving to `fix-verified` requires a non-reporter
verifier; the Windows items (OC-RC2-002 / W-09, OC-RC2-004 Edge) require OpenCode's Windows run.
This also completes the previously partial items W-09 (D2) and ARENA-RC2-001 (D3: replace proven
mismatches) pending that verification.

## RC2.3 (0.29.0-rc2.3)

Source: OpenCode's RC2.2 Windows acceptance evidence (packages B and C, verified by hash before use).
Mapping to OpenCode's defect labels, with the status proposed by Arena. Arena reported none of these
except ARENA-RC2-004:

| Finding | Register ID | Proposed status | Verification still required |
|---|---|---|---|
| D1 stale queued mission snapshot overwrites newer state | OC-RC2-001 (reopened) | fix-proposed; Linux-verified | OpenCode Windows run (`WINDOWS-ACCEPTANCE-RC2.3.md` §1.1) |
| D2a explicit Authenticated Users ACE survives remediation | OC-RC2-002a (reopened) | fix-proposed | Windows only (§2) |
| D2b Local account S-1-5-113 not detected | OC-RC2-002b (reopened) | fix-proposed | Windows only (§1.3, §2.1) |
| ACL rollback `icacls /restore` error 1300 | OC-RC2-002 (reopened) | fix-proposed | Windows only (§2.8–2.11) |
| D3a quarantine bytes indexed under another hash | NB-1 (OpenCode label; no register ID yet) | fix-proposed; Linux-verified | §1.4, §3.1 |
| D3b missing archive raises, transfer stays pending | "D3 / missing store" (OpenCode label; no register ID yet) | fix-proposed; Linux-verified | §1.5, §3.2 |
| D4a/b NUL, BOM, multiline, invalid UTF-8 tokens accepted | ARENA-RC2-004a/b (reopened) | fix-proposed; Linux-verified | §1.6–1.7, §4 |

No import file is shipped for RC2.3. Register entries require evidence hashes of items stored by the
Secretary archive, and the OpenCode evidence was not ingested into a Secretary instance in this isolated
build. Statuses therefore stay as documented here and in `AQ-M28-RC2.3-CORRECTIVE-REPORT.md`, until a
non-reporter verifier updates them.
