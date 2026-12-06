# Blocker register and missing-input register — M28 RC1

## Blockers

| ID | Blocker | Impact | Owner / unblock | Status |
|---|---|---|---|---|
| B-01 | No authorized Windows executor in this session (Linux sandbox only) | `.ps1`/`.bat`, Windows ACLs, junction/reparse detection, QA Adapter T09, desktop notifications on Windows all untested | Authorized Windows executor runs WINDOWS-INSTALL §2 and §6 | OPEN (PENDING) |
| B-02 | Original Arena Chat Exporter / Smart Notifier not found (MI-02/MI-03); no browser in sandbox | Userscript template is unvalidated; selectors are placeholders | Owner supplies the originals or validates selectors in a disposable profile | OPEN |
| B-03 | No credentials allowed (by mission rule) | No real Drive/GitHub/API uploader; transfers use mock or manual readback | Owner decision for a credentialed uploader under the approval gate (future mission) | BY DESIGN |
| B-04 | Model-Radar DB/source missing (MI-01) | Router integrated test blocked; RouterView reports `RADAR_UNAVAILABLE` | Owner supplies `radar.sqlite3` or the Model-Radar source | OPEN |
| B-05 | AM backup set missing (MI-07) | `aq_memory_restore_test.py` blocked (baseline) | Owner supplies `Backups/20261201-231022-750343/` | OPEN |
| B-06 | Live AM DB not authorized (MI-08) | Secretary validated against an AM **copy** only | Owner decision to connect the live AM (writes mission mirrors) | OPEN (owner) |
| B-07 | Codex / ChatGPT Work quota exhausted | Registered as `blocked`; no automated cross-review by them | Quota restore | OPEN (external) |
| B-08 | DeepAI Code network/VPN failure; Gemini CLI path broken + region limit | Registered `blocked` / `manual-only`; manual relay only | Owner environment fix | OPEN (external) |

## Missing-input register (from Phase 0/1, unchanged)

| ID | Missing input | Searched | Effect in RC1 |
|---|---|---|---|
| MI-01 | Model-Radar DB/source | Drive folders + all 5 archives | B-04 |
| MI-02 | Arena Chat Exporter | Drive (name + parent listings), archives | minimal userscript template |
| MI-03 | Smart Notifier | same | local UI notifications |
| MI-04 | AQ-PET / Guardian assets | same; dashboard folder empty | default theme pack (replaceable) |
| MI-05 | Dashboard content | dashboard folder 1GlKC4jxeybiiMyNpZB6P5JNfIwNSl2qP empty | new UI (`ui/`) |
| MI-06 | Cherry Studio profile file | archives | registry seed from report 08 |
| MI-07 | AM backup set | UAF archive | B-05 |
| MI-08 | Live AM DB | not requested (isolation) | B-06 |

## Planned (not blockers)

| ID | Item |
|---|---|
| P-01 | Per-agent connectivity probes via authorized channels only (e.g. `aqp1_status`, `aq_agent_status`) with evidence capture |
| P-02 | Quarantine release workflow (approval-gated, copy-out, never delete) |
| P-03 | Real intelligence provider plug-in after the AQ-API-POOL results (owner is testing separately) |
| P-04 | Pin Agent-Memory dir hashes at start-up (refuse modified AM code) |
| P-05 | Adapters for Cline / DeepAI / Abacus (report 09 order: OpenCode → DeepAI → others) |
