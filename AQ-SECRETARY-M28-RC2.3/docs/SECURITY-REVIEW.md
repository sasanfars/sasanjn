# Security review — AQ-Secretary M28 RC1

Reviewer: Arena (independent engineer). Scope: source in this package; isolated Linux mock validation.
Principle: **prompts are not a security boundary.** All enforcement is in code: permission checks,
state machines, hashes and approvals. Text from agents is data only.

## Threat model and controls

| # | Threat | Control (code) | Test evidence |
|---|---|---|---|
| T1 | Agent claims completion/acceptance it did not earn | Completion stored as `trusted:false` claim. Acceptance requires the `evidence-received` stage, a reviewer ≠ assignee ≠ claimant, and that agents accept only as themselves (`missions.py`). | `MissionTests` (7 negative) |
| T2 | Fabricated evidence (hash supplied by agent) | Evidence must reference an archive item **hashed and stored by the Secretary** (`_stored`). Caller flags are ignored. | `test_evidence_must_be_secretary_stored`, API test |
| T3 | Tampered or forged QA results | SEAL manifest hash + per-file SHA-256 + file count re-verified. Re-sealed forgery with `claims_trusted=true` is rejected. Agent claims never override sealed status. | `QAAdapterIntegration` (tamper ×2, forgery, fabricate) |
| T4 | Replay or misuse of approvals | Single-use `consume()` bound to the action name. Only principals with `approval.decide` (the operator) can decide. Agents cannot self-approve. Double decisions are rejected. | `ApprovalTests` (6) |
| T5 | Privilege escalation via config/profile | Unknown action/agent/profile → deny. `*` only for `operator`. Reserved principals (`operator`, `system`, `browser`, `inbox`) cannot be registered. Invalid profile files refuse to load. | `PermissionsFailClosed` (8), reserved-id test |
| T6 | Credentials in config/logs/reports | Config loader rejects credential-like keys **and** values. Approval params redacted. Files containing secrets are quarantined and never routable. The token is never logged (the HTTP log prints the path only). | `ConfigFailClosed`, quarantine tests, server test |
| T7 | Prompt injection in reports | Injection patterns flagged as `untrusted_flags` + a security event. No code path turns text into actions or approvals. | `test_prompt_injection_flagged_but_stored_as_untrusted` |
| T8 | Path attacks (symlink, junction, traversal, protected paths) | Links/reparse points are quarantined **without following or copying**. Protected paths (Option-E, Mission-Runner, AQ-M27, Hyper-V, .ssh, .git, credentials, …) are refused. Zip traversal/symlink/bomb checks run. The UI static path is allow-listed. | archive tests, UI traversal test |
| T9 | Evidence overwrite or deletion | O_EXCL writes, read-only vault files, and a fail-closed integrity check when the vault copy differs. No delete code path exists. | `test_store_never_overwritten`, outbox versioning |
| T10 | Corrupt or partial uploads | Readback md5 + size (+ sha256) must match. Retry/backoff ends in `failed`. Local store re-hashed before upload. Manual readback is checked against the stored md5. | `TransferTests` (8) |
| T11 | Local web attacks (CSRF, DNS rebinding, XSS) | Token in a custom header (not a cookie) → no CSRF. Host allow-list. CSP `script-src 'self'`, no inline script, `frame-ancestors 'self'` by default. All UI output HTML-escaped. Body limit 2 MB. | `ServerTests` (11) |
| T12 | Browser automation abuse / CAPTCHA | Bridge OFF by default. Pairing key + origin allow-list + rate limit. Only observe events. Exports must be `user_initiated`. CAPTCHA → human request + mission `waiting-human`. No solver, no clicks, no hidden endpoints. | `BrowserTests` (7) |
| T13 | Unauthorized execution | Only two executable paths exist (QA Adapter, OpenCode `lab.py`). Both are disabled by default, need an approved single-use approval, are re-validated after approval, use `shell=False` with fixed argv, and are limited to synthetic operations (`fixture.echo/scan`, L0/L1). | exec-disabled + approved-run tests |
| T14 | Audit tampering | SHA-256 hash chain. Verified at start and on demand. A break raises a critical alert and a security event. | `test_tampered_audit_raises_critical_on_restart` |
| T15 | External data disclosure | No network client in the codebase. Notifications are local (browser Notification API + WebAudio). External uploader not implemented. `notifications.external` needs approval. | code review: `grep` finds no urllib/requests/http.client/socket/smtplib client in `aqsec/`; the only HTTP callers are the UI (same-origin `fetch`) and the userscript (POST to 127.0.0.1 only) |

## Residual risks / limitations (accepted for RC1, tracked)

1. **Windows ACLs:** on Windows `chmod 0600` does not restrict other local users. The token and
   pairing key rely on the user-profile ACL. Install under the owner's profile (WINDOWS-INSTALL §2).
   PENDING Windows validation.
2. **Same-user malware** can read the token file. Accepted: this is a local single-user tool, not a
   multi-tenant service.
3. **Agent-Memory in-process import** executes AM code in the Secretary process. It is trusted
   because it is the owner's own verified component (hash-matched), but a modified AM file would run
   with the Secretary's rights. Mitigation: pin the AM dir hash in operations (planned P-04).
4. **QA Adapter is not an OS sandbox** (its own README). Only synthetic profiles are allowed.
5. **The browser userscript template is unvalidated** against live sites (no browser in the build
   sandbox). Selectors are placeholders; MI-02/MI-03 originals are preferred.
6. **Reparse detection on Windows** uses `st_file_attributes` (FILE_ATTRIBUTE_REPARSE_POINT); it is
   verified on Linux symlinks only. QA Adapter T09 (junctions) also needs Windows.
7. **The preview configuration** (`allowed_hosts: ["*"]`, `frame_ancestors *`, 0.0.0.0) exists only
   for the Arena preview and must never be used in an install.

## Verdict

**Approved for isolated mock validation (RC1).** Not approved for LIVE/PILOT or for use with real
credentials. Windows execution is PENDING.
