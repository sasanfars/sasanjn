# AQ-M28 — Unified Secretary Software Evolution — RC1 Delivery Report

Mission `AQ-M28-ARENA-SECRETARY-EVOLUTION-20261204-V1` · Engineer/reviewer: Arena · Release `0.28.0-rc1`
Scope: isolated, offline, mock-first implementation. **AQ-CORE-LOCK-001 ACTIVE · LIVE/PILOT NO-GO ·
Windows execution PENDING.** No provider calls, credentials, paid services, VM/host changes or
public-repository uploads were made.

## 1. Outcome

| Phase | Result |
|---|---|
| 0 Recover | 5 archives + sidecars downloaded; SHA-256 and internal manifests verified (UAF 51/51, automation 14/14, OpenCode 24/24, QA OK). Baselines run. CP1 uploaded + verified. |
| 1 Matrix | Reuse matrix + missing-input register MI-01…MI-08 (Phase 0/1 report, Drive 1Umz6WHrfu-Rjv97b4BxqiIjyJEMz6MMW). |
| 2 Integrate | Agent-Memory V1.4, QA Adapter V1, OpenCode P1 lab, Model-Router V1.4 (read-only), ChatGPT P0 + executor/scanner (inventory) integrated **unchanged**. |
| 3 Implement | Modules A–J + OpenCode request_id allocator + replaceable intelligence provider (mock), stdlib only. |
| 4 Test | **108/108** on Linux (system Python with shim, and real `mcp` 1.30.0). 22 integration tests use real component copies. 9 defects found and fixed. Recovered components 845/845 unchanged. |
| 5 RC | Docs: architecture, integration, security review, Windows install, rollback, matrix, blockers, test results. |
| 6 Package | `AQ-SECRETARY-M28-RC1.zip` + internal `SHA256SUMS.txt` + sidecar `.zip.sha256`, uploaded to the M28 Drive folder with readback verification (see upload receipt). |

## 2. Key decisions

1. **No parallel hub/ledger** (report 09). The Secretary DB is an operational projection.
   Agent-Memory and the Hub stay authoritative. Divergence is reported, never auto-resolved.
2. **Completion ≠ acceptance.** Claims are stored untrusted. Acceptance needs Secretary-hashed
   evidence and a reviewer independent of the assignee and the claimant.
3. **Fail closed everywhere:** unknown agent/action → deny; config with credentials → refuse to
   start; DB integrity failure → refuse to start; audit break → critical alert.
4. **Sensitive actions need single-use approvals:** external transfer, adapter run, OpenCode enqueue,
   channel enable, permission change, memory export, quarantine release, external notifications.
5. **Missing originals are recorded, not recreated:** Chat Exporter, Notifier and PET Guardian (MI-02…04)
   are replaced only by minimal, replaceable equivalents.
6. The OpenCode P1 "no request_id allocator" blocker is fixed **on the Secretary side** without
   modifying the bridge.

## 3. What the owner can do now (isolated)

1. Verify and extract the ZIP. Run `scripts/install.sh --self-test` (Linux) or
   `scripts\install.bat --self-test` (Windows, by an authorized executor). Then start and open the UI.
2. Drop files into `state/inbox` to see completion detection, hashing, quarantine and the PET.
3. Import sealed QA Adapter runs: `python -m aqsec qa-import <run-dir>`.
4. Track missions through the lifecycle and approve or deny pending actions in **Human actions**.

## 4. Not done / blocked (details in BLOCKERS.md)

B-01 Windows execution (PENDING) · B-02 live browser selectors (MI-02/03) · B-03 credentialed
uploaders (by design) · B-04 Model-Radar (MI-01) · B-05 AM backup set (MI-07) · B-06 live AM DB
(owner decision) · B-07 Codex/ChatGPT Work quota · B-08 DeepAI/Gemini environment.

## 5. Owner decisions requested

| ID | Decision |
|---|---|
| OD-M28-1 | Authorize a Windows executor run of WINDOWS-INSTALL §2/§6 (no ACL/policy changes) |
| OD-M28-2 | Connect the Secretary to the live Agent-Memory (writes mission mirrors), or keep using a copy |
| OD-M28-3 | Supply MI-01 / MI-02 / MI-03 / MI-04 / MI-07 originals, if available |
| OD-M28-4 | Priority of P-01 (authorized connectivity probes) vs P-05 (DeepAI/Cline/Abacus adapters) |
