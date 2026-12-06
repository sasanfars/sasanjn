# Rollback and recovery

## RC2.1 → RC2 (0.29.0-rc2.1 → 0.29.0-rc2)

Same schema (v2): put the RC2 program files back and keep `state/`. Caveats:
- Pending `memory_outbox` rows with op `secretary.mirror_mission` (written by RC2.1) are unknown to RC2. RC2 marks them `failed` on replay. Replay them with RC2.1 before rolling back, or re-mirror manually.
- Rolling back re-opens the OpenCode findings W-MAJOR-01..09 (see `AQ-M28-RC2.1-RECONCILIATION-REPORT.md`).

## RC2 → RC1 (0.29.0-rc2 → 0.28.0-rc1)

The RC2 schema is additive, so **RC1 opens an RC2 database unchanged** (`tests/test_rc2_migration.py`). RC1 simply ignores the RC2 tables and the `schema_version=2` marker.

1. In RC2:
   - **Resolve every transfer in state `unknown`** (Transfers tab: readback or manual readback). RC1 does not know that state and would leave such transfers untouched.
   - Resolve every ops job in state `unknown` (Operations tab).
   - Press **E-STOP**, which closes all browser sessions.
2. Stop RC2 and wait for `stopped cleanly`.
3. Either start the untouched RC1 folder with its **own** `state/` (the state before migration), or copy RC2's `state/` into it (RC2 data is kept but unused by RC1).
4. Paired phones stop working under RC1, because RC1 has no `/api/remote`. Revoke them in RC2 first if the rollback is permanent.
5. Remember that RC1 still contains ARENA-RC2-001: after an unclean RC1 shutdown, check the Transfers tab before you process the queue.
6. Restoring the pre-migration backup (`state/backups/<UTC>/…`, below) is always possible, but you lose everything recorded after the upgrade.

## Generic procedure (any release)

The Secretary never modifies Agent-Memory source, the Hub/UAF, Option E, Mission Runner or any
recovered component. Rolling back therefore only concerns the Secretary folder and its `state/`.

## Before upgrading

1. `scripts/backup.sh` (Windows: `scripts\backup.ps1`). This creates
   `state/backups/<UTC>/secretary.sqlite3` (online SQLite backup) and `SHA256SUMS.txt`.
2. Keep the previous release folder unchanged (e.g. `AQ-SECRETARY-M28-RC1-prev`).

## Roll back to the previous release

1. Stop the Secretary (Ctrl+C; wait for `stopped cleanly`).
2. Start the previous release folder with the **same** `state/` copied in, or with its own older
   `state/`.
3. If the DB schema is newer than the old code expects, restore the backup DB:
   copy `state/backups/<UTC>/secretary.sqlite3` → `state/secretary.sqlite3` after checking it with
   `sha256sum -c SHA256SUMS.txt` (Windows: `certutil -hashfile`). Remove `secretary.sqlite3-wal`
   and `-shm` **only** while the Secretary is stopped.
4. `python -m aqsec --config secretary.json health` → `db_integrity: ok`, `audit.ok: true`.

## Recovery scenarios

| Situation | What happens / what to do |
|---|---|
| Crash or power loss | Next start reports `previous_shutdown: unclean` and verifies DB + audit. RC2: in-progress transfers become `unknown` and are verified by readback before any re-upload. Irreversible ops jobs with an unknown outcome wait for an operator decision. Browser sessions restart with GET-only re-navigation. |
| `db_integrity` ≠ ok | Start is refused (fail closed). Restore the latest backup (step 3). The evidence vault `store/` is content-addressed and unaffected. |
| Audit chain broken | Start continues (append-only chain grows from the current head) with a **critical** PET/notification and a security event. Preserve the DB copy for investigation; do not "repair" the chain. |
| Agent-Memory unavailable | Writes queue in `memory_outbox` and replay automatically on the next start with AM available. |
| Tampered vault file | Ingest/transfer fails closed (`store integrity violation` / `local store integrity mismatch`). The tampered file is preserved as evidence. |
| Uninstall | Stop it, then archive the whole folder (including `state/`). No services, tasks or registry entries exist to remove. |

## RC2.2 → RC2.1

Stop RC2.2 and start RC2.1 on the same `state\`. RC2.1 ignores `memory_outbox_retry` (verified:
`init`, `health`, `verify-audit`, `tick` OK on an RC2.2-touched state). Rows still `pending` stay
pending. RC2.1 would again mark a transiently failing replay `failed`; RC2.2 recovers such rows on the
next upgrade. ACL changes made with `keys acl-plan` are reverted with the printed `icacls /restore` steps.

## RC2.3 → RC2.2

Same schema (v2). RC2.2 ignores the tables `memory_mirror_hw` and `memory_outbox_mirror_version`, and the
index `memory_outbox_state_id`.

1. Recommended: in RC2.3, **wait until `health` shows `readiness.state: ready`** and
   `GET /api/memory/outbox` shows no `pending` rows. RC2.2 can replay pending RC2.3 rows (the arguments
   have the RC2.2 format; verified on Linux by the rollback drill), but it replays them **without** the
   D1 ordering protection. Draining in RC2.3 first avoids that.
2. Stop RC2.3 and wait for `stopped cleanly`. If a background replay is still running, it stops between
   two rows. Rows it did not record stay `pending` and are replayed idempotently.
3. Start RC2.2 on the same `state\`.
4. Rolling back reopens D1–D4 (OC-RC2-001, OC-RC2-002a/b, NB-1, the missing-archive transfer, and the
   malformed-token findings). A key file that RC2.3 rejected is accepted again by RC2.2. Replace such
   files rather than keeping them.
5. ACL changes made with an RC2.3 `keys acl-plan` are reverted with `keys acl-rollback`, then
   `icacls <state> /reset /T /C` or `keys acl-restore --apply`, then `keys acl-verify`
   (`WINDOWS-INSTALL.md`). Do this **before** going back to RC2.2, whose rollback text still prints
   `icacls /restore`, which needs SeRestorePrivilege.
