# Architecture — AQ-Secretary M28

## Position in the AQUORIMERA stack

```
 Owner (P0) ── browser UI (token) ──► AQ-Secretary (this) ──► operational projection (SQLite, WAL)
                                         │  ▲
         approvals (single-use) ◄────────┘  │ events → AQ-PET + notifications (local only)
                                            │
   ┌─────────────── reuses, never replaces ─┴─────────────────────────────────────────┐
   │ Agent-Memory V1.4 (authoritative memory)   Hub/UAF P0 (authoritative comms core) │
   │ QA Adapter V1 (sealed synthetic runs)      Model-Router V1.4 (read-only view)    │
   │ OpenCode Bridge P1 lab (approved enqueue)  ChatGPT Bridge P0 (inventory only)    │
   └──────────────────────────────────────────────────────────────────────────────────┘
```

Report 09 rule respected: *no parallel hub, no parallel ledger.* The Secretary's database is an
**operational projection** (what the owner sees and approves). Agent-Memory and the Hub stay
authoritative. Differences are reported (`/api/missions/divergence`) and never auto-resolved.

## Process model

- One Python process, standard library only: `ThreadingHTTPServer`, plus a background ticker
  (default every 5 s) for inbox scan, transfer processing and the unobservable sweep.
- CPU-first and low memory: no model is loaded and no framework is used. Measured idle RSS: about 25 MB, 0.1 % CPU (Linux preview instance with all components configured).
- Single SQLite file `state/secretary.sqlite3` with `journal_mode=WAL` and `synchronous=FULL`.
  Each write is one short transaction under a process lock.
- **Safe shutdown:** SIGINT/SIGTERM/SIGBREAK stop the ticker, close the server, append
  `secretary.stop` to the audit chain and set `clean_shutdown=1`.
- **Recovery at start:** DB `integrity_check` (fail closed), audit-chain verification (critical
  alert on break), reset of in-progress transfers after an unclean stop (idempotent by
  sha256 + destination), re-seed without overwriting, Agent-Memory outbox replay, and the
  unobservable sweep.

## State directory

| Path | Purpose | Write rule |
|---|---|---|
| `secretary.sqlite3` | projection DB (≈20 tables) | transactional |
| `operator.token` | UI/API token (0600) | created once, O_EXCL |
| `browser-pairing.key` | userscript pairing key (0600) | created once |
| `inbox/` | drop zone (owner, browser export) | read-only to Secretary |
| `store/<sha[:2]>/<sha>/<name>` | content-addressed evidence vault | O_EXCL, 0444, never overwritten |
| `quarantine/<sha>/<name>` | rejected items | O_EXCL, 0400 |
| `outbox/<mission>/pkg-NNN/` | delivery packages + SHA256SUMS | new dir per package |
| `backups/<ts>/` | `aqsec backup` snapshots | new dir per backup |

## Data flows

1. **File arrives** → inbox watch (size/mtime stable *and* settle time elapsed; temp suffixes
   ignored) → link/reparse/protected checks *without following* → hash → secret, injection and
   zip checks → `stored` | `duplicate` | `quarantined` → event → PET/notification.
2. **Transfer** → route plan → `transfers` row (idempotent) → external routes wait for an
   approval → uploader (`mock` | `manual`) → **readback** (md5 + size [+ sha256]) → `verified`,
   or retry with exponential backoff, ending in `failed`.
3. **Mission** → state machine with optimistic versioning → completion stored as an
   *untrusted claim* → evidence must be Secretary-stored archive items → acceptance by a
   reviewer independent of the assignee and the claimant → mirrored to Agent-Memory.
4. **QA** → the adapter run (approval-gated, off by default) or an existing run dir → SEAL +
   SHA256SUMS re-verified by the Secretary → verdict → evidence entry in AM → release gate
   from the defect register.

## Replaceable parts

- **Intelligence provider:** use `intel.register_provider(name, cls)` and set `intelligence.provider`.
  Output is always labelled `unverified-model-output` and cannot become evidence.
- **Uploader:** `MockDriveUploader` / `ManualUploader` implement `upload()` + `readback()`. A real
  Drive uploader is deliberately *not* included, because no credentials are allowed (see BLOCKERS B-03).
- **PET theme:** JSON pack (label, emoji, colour, CSS animation hook, tone or local sound file).
- **Permission profiles:** `config/permissions.json`. Agents map to a profile in the registry.
