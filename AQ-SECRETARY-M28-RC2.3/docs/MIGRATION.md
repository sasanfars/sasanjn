# Migration: RC1 (0.28.0-rc1) → RC2 (0.29.0-rc2)

RC2 is a **drop-in upgrade** that keeps RC1's `state/`. The database change is **additive only**: schema v1 → v2 adds new tables and never alters or drops an RC1 table or column.

New tables:
- `browser_sessions`, `browser_actions`, `browser_steps`, `browser_downloads`, `challenges`
- `mission_lanes`, `mission_controls`
- `gw_notifications`, `gw_deliveries`
- `remote_pairing`, `remote_devices`, `remote_sessions`, `remote_nonces`, `remote_confirms`
- `ops_jobs`, `ops_runs`, `ops_schedules`, `agent_availability`
- `recovery_events`, `rc_defects`

## Steps (Windows paths in brackets)

1. **Back up RC1.** Stop RC1 (Ctrl+C, wait for `stopped cleanly`), then:
   ```bash
   scripts/backup.sh            # [scripts\backup.ps1]  → state/backups/<UTC>/secretary.sqlite3 + SHA256SUMS.txt
   ```
   Keep the RC1 folder unchanged. Do not delete it.
2. Unpack RC2 into a **new** folder, for example `AQ-SECRETARY-M28-RC2`, and verify the archive first:
   ```bash
   sha256sum -c AQ-SECRETARY-M28-RC2.zip.sha256     # [certutil -hashfile AQ-SECRETARY-M28-RC2.zip SHA256]
   ```
3. Copy RC1's `secretary.json` and `state/` into the RC2 folder. **Copy, do not move**, so RC1 stays runnable.
4. Merge the new RC2 sections from `config/secretary.example.json` into your `secretary.json` if you want to change their defaults. Every RC2 feature that acts on the outside world is **off** until you enable it:
   - `browser_controller.enabled`
   - `remote.enabled`
   - `challenge.auto_test_challenge`

   The ops engine runs internal jobs only.
5. Optional: install the browser tools with `scripts/install.sh --with-browser` [`scripts\install.ps1 -WithBrowser`].
6. Start RC2 with `scripts/start.sh` [`scripts\start.bat`]. On first open:
   - `meta.schema_version` becomes `2` and `meta.migrated_from` is set to `1`
   - the startup recovery report lists `schema.migrated_from: "1"`
7. Verify:
   ```bash
   python -m aqsec --config secretary.json health        # db_integrity ok, audit ok
   python -m aqsec --config secretary.json verify-audit  # the RC1 hash chain continues unbroken
   ```

## Behaviour changes to be aware of

| Area | RC1 | RC2 |
|---|---|---|
| Upload interrupted by a crash | Re-queued and uploaded again | Marked `unknown`; readback first; re-upload only after a proven mismatch (**ARENA-RC2-001**) |
| `/mobile` | (did not exist) | Phone PWA; redirects into `/ui/mobile/` |
| Non-loopback bind without TLS | Allowed (no TLS support at all) | **Refused** unless `server.allow_plain_http_non_loopback` (only behind a TLS reverse proxy) |
| Notifications | `notifications` table + PET | Also routed through the gateway (dedupe, receipts, mobile queue). RC1 views unchanged. |

## Evidence

`tests/test_rc2_migration.py`:
- creates real RC1 state with the frozen RC1 code
- opens it with RC2: schema v2, `migrated_from`, missions/agents/audit intact, audit chain ok
- re-opens the migrated DB with RC1 (rollback)

It needs the RC1 tree (`AQ_RC1_SRC`) and is skipped in the shipped zip.

## RC2 (0.29.0-rc2) → RC2.1 (0.29.0-rc2.1)

Drop-in. **No schema change** (still v2): replace the program files and keep `state/`.
- `memory_outbox` may now contain op `secretary.mirror_mission` and state `conflict`, both in existing TEXT columns.
- Security-driven behavior changes (see the reconciliation report §3):
  1. QA runs with unsealed files are rejected.
  2. Linked or junctioned source ancestors are quarantined, and linked archive directories refuse startup.
  3. Transfers via non-local routes need approval, and unknown routes are refused.
  4. Encrypted ZIP members are quarantined.
  5. `serve` refuses exposed key files (exit 3).
- Before upgrading a Windows install outside the user profile, run `python -B -m aqsec --config secretary.json init` and check `key_privacy`.

## RC2.1 → RC2.2 (0.29.0-rc2.2)

- One additive table `memory_outbox_retry` (created automatically). `schema_version` stays **2**.
- At first start, outbox rows that RC2/RC2.1 stranded in `failed` are requeued once (transient errors)
  or relabelled `permanent:<Cls>` (deterministic errors). See the recovery report `memory_outbox_stranded`.
- No configuration changes are required. New optional CLI commands: `keys check`, `keys acl-plan`.
- Verified: an RC2.1-created state upgrades, and the re-upgrade is idempotent (Review 3).

## RC2.2 → RC2.3 (0.29.0-rc2.3)

Drop-in. Replace the program files and keep `state\`. `schema_version` stays **2**. All schema changes
are additive and are created automatically at the first start:
- Table `memory_mirror_hw(mission_id, version, state, updated_at)`: the highest mission version confirmed
  in Agent-Memory (D1 / OC-RC2-001). A queued older snapshot is recorded as `done` with error
  `superseded:vN<=vM` and is not applied.
- Index `memory_outbox_state_id(state, id)` on `memory_outbox`.
- Table `memory_outbox_mirror_version(outbox_id, version)`: the mission version of a queued
  `secretary.mirror_mission` row. The row's own arguments keep exactly the RC2.2 keys, so that RC2.2 can
  still replay them after a rollback. RC2.2 rows (which have no version) still replay; they are checked
  against the current mission state and, if superseded, are labelled `superseded:unversioned<=vM`.

**New optional configuration section** (the defaults apply when it is absent):

```json
"memory": {"startup_replay_budget_seconds": 2.0, "group_commit_rows": 32}
```

- `startup_replay_budget_seconds` is how long the start-up waits for the Agent-Memory backlog. Whatever
  remains is replayed by a background thread, and `tick` takes over if that thread stops. `null` restores
  the RC2.2 behaviour: start-up blocks until the backlog is fully replayed.
- `group_commit_rows` is the number of replay outcomes recorded per Secretary transaction. Each outcome is
  recorded only after Agent-Memory has returned. A crash can therefore re-apply at most this many rows,
  and Agent-Memory deduplicates them (no duplicate effects). `1` gives the RC2.2 behaviour: one commit per
  row. Values are clamped to 1–500. A negative budget is treated as 0, so start-up does not replay and
  the whole backlog goes to the background thread.

**Readiness.** `health` and `GET /api/health` now include
`readiness: {state: starting|recovering|ready, memory_replay: {...}}`. While the state is `recovering`,
`GET /api/missions/divergence` returns 503, because it depends on a fully replayed outbox. Every other
endpoint answers normally. During recovery an E-STOP pauses the replay (`memory_replay.state: paused`), and
`tick` resumes it after the E-STOP is cleared.

**Behaviour changes that may need operator action:**
1. **Malformed key files** (D4). `serve` refuses to start with exit 3 when `operator.token` or
   `browser-pairing.key` contains a BOM, more than one line, control or NUL bytes, invalid UTF-8,
   non-ASCII characters, leading or trailing spaces, characters outside `A-Z a-z 0-9 _ -`, or more than
   512 characters. A single trailing line break (LF or CRLF) is still accepted. Generated tokens always
   pass. A `remote\master.key` that is not exactly 32 bytes, or is degenerate, makes every command exit
   **5**.
   **Recovery:** stop the Secretary, delete the file reported by name, and start again. A new key is
   generated. Then re-enter the token in the UI, or re-pair the phones and the browser bridge. The file
   contents are never printed.
2. **Quarantine and vault integrity** (D3a). If an object with the same name but different bytes already
   exists, it is moved to `.integrity-preserved\` instead of being trusted. Its index hash is always the
   hash of the stored bytes.
3. **Transfers** (D3b). If the local vault object is missing, the transfer ends `failed` with error
   `local-store-unavailable` and a recovery event is written. A temporary I/O error (for example a sharing
   violation) leaves the transfer retriable.
4. **ACL commands** (D2). `keys acl-plan` prints `python -E` commands instead of `-I`, and adds `/remove:g`
   for explicit grants to other accounts. New read-only commands: `keys acl-rollback` and `keys acl-verify`.
   New command `keys acl-restore [--apply]`. See `WINDOWS-INSTALL.md`.

**Verification after the upgrade:** `python -E -B -m aqsec --config secretary.json health` must show
`db_integrity: ok`, `audit.ok: true` and, once the backlog is done, `readiness.state: ready`.
Verified on Linux: an RC2.2-created state upgrades, and a repeated upgrade is idempotent (see the Review 3
report). On Windows this is WINDOWS-ACCEPTANCE-PENDING.
