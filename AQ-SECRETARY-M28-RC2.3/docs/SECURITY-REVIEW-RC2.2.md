# RC2.2 security review (Arena engineering pass, not an external audit)

| Topic | Finding / control | Status |
|---|---|---|
| Authentication | ARENA-RC2-004: empty or short `operator.token` was fail-open (unauthenticated 200 on RC2.1). `serve` now refuses empty or truncated key files and tokens shorter than 32 characters. | fixed, tested |
| New API routes | `GET /api/memory/outbox` (no stored arguments returned), `POST /api/memory/outbox/requeue` (ids: list of ints, bool rejected, at most 1000), `POST /api/transfers/{id}/requeue` (permission `transfer.request`, external routes require a NEW single-use approval, local-tamper or approval failures not requeueable). All require `X-AQ-Token`; all requeues are audited. | tested |
| Outbox replay | Only public Agent-Memory tool functions can be invoked by stored rows (no `_`/dunder or unknown names → permanent dead letter). | tested |
| ACL remediation | The Secretary never changes ACLs. The plan is argv-exact (no shell string), scoped to the state directory, and refuses roots, system dirs, Users, whole or shared profiles, UNC/device paths, `.`/`..`, missing marker DB, and broad (Everyone, Users, Authenticated Users, Interactive, Anonymous, Guests, Network) or malformed SIDs. SIDs only, no account names (localization-safe). Backups + `/restore` rollback. | Linux-tested; **Windows pending** |
| Key handling | `keys check` never prints key material (tested). Rotation is delete + restart (create-if-missing writers). | tested |
| Lock-out detection | Empty DACL reported as `empty-dacl(no-account-can-open)`; DB-unopenable diagnosis without traceback (exit 4). | tested (SDDL injection); Windows pending |
| Corrupt objects | Quarantine by rename (never delete); atomic replace; symlinks at the target are moved, never followed; temp files ignored by recovery lookup. | tested |
| Archive content | No state, key or DB files, private keys, tokens or symlinks (Review 3 scan). | PASS |
| Out of scope (unchanged) | No provider, Drive or GitHub calls; no credential access; no host or browser configuration; Option E / AQ-CORE-LOCK-001 respected. | held |
| Open | NB-1 `_quarantine` evidence copy not verified (S4); the live AM call can hold the Secretary lock ≤ 10 s during an AM lock. | recorded |
