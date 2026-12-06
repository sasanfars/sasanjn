# Windows 10 installation (PENDING validation by an authorized Windows executor)

> These steps have **not** been executed on Windows by the author (Linux sandbox only).
> The first Windows run must be performed and recorded by an authorized Windows executor.
> Nothing here changes execution policy, ACLs, services, scheduled tasks, the registry,
> Hyper-V or any VM.

## 1. Prerequisites

- Windows 10 x64, ordinary user account (no admin rights needed).
- Python 3.11 x64 from python.org (per-user install). Check: `python --version` → 3.10+.
  If `python` resolves to the Microsoft Store stub, set `AQ_PYTHON` to the full path of `python.exe`.
- Optional: `pip install --user mcp==1.30.0` (only to import Agent-Memory with real FastMCP).

## 2. Install

1. Verify the release ZIP: `certutil -hashfile AQ-SECRETARY-M28-RC1.zip SHA256` must equal the
   value in `AQ-SECRETARY-M28-RC1.zip.sha256`.
2. Extract it **inside your user profile**, e.g. `C:\Users\<you>\AQ\AQ-SECRETARY-M28`. Do not use
   `C:\Aquorimera-Lab\Option-E`, `Mission-Runner`, `AQ-M27` or any protected path; the Secretary
   refuses protected archive dirs.
3. From `cmd` in that folder: `scripts\install.bat --self-test`
   (PowerShell alternative, with no policy change: `powershell -NoProfile -File scripts\install.ps1 -SelfTest`.
   If the local policy blocks scripts, use the `.bat`. **Do not** bypass execution policy.)
4. Expected: `init` JSON output, then `Ran 108 tests … OK`. Component integration tests are
   *skipped* unless `AQ_M28_COMPONENTS` points to extracted component copies.
   Known platform note: symlink tests are skipped on Windows. Junction behaviour is covered by
   reparse checks and needs explicit verification (BLOCKERS B-01).

## 3. Configure (`secretary.json`)

- Keep `components.*` **empty** for the first, isolated run.
- Recommended next step (still isolated): point the components at **copies** of
  Agent-Memory / Model-Router / QA Adapter, not the live directories.
- Pointing `agent_memory_dir` at the live `C:\Aquorimera-Lab\Agent-Memory` writes mission mirrors
  into the live memory DB. That is an **owner decision**, not authorized under M28.
- Never add credentials. The loader refuses to start if it finds any.

## 4. Start / stop

- Start: `scripts\start.bat` → open `http://127.0.0.1:8728/`. Paste the token from
  `state\operator.token`.
- Stop: `Ctrl+C` (or `Ctrl+Break`) in the console. A clean stop prints `AQ-Secretary stopped cleanly.`
- Autostart is **not** installed (no native task registration without authorization).

## 5. Browser observer (optional, OFF by default)

1. Set `"browser": {"enabled": true, "allowed_origins": ["https://arena.ai"]}` in `secretary.json`.
2. Install `browser\aq-secretary-observer.user.js` in a userscript manager. Set `ENABLED = true` and
   paste the key from `state\browser-pairing.key`. Verify the selectors (placeholders) first.

## 6. Evidence to return after the Windows run

`python -m aqsec --config secretary.json health`, the full self-test output, `python --version`,
`ver`, and confirmation that `state\` files are not readable by other local users
(`icacls state\operator.token`, read-only listing — no ACL change).

## RC2 additions (0.29.0-rc2) — also PENDING Windows validation

| Step | Command / setting |
|---|---|
| Install with the browser controller | Install Node.js ≥ 18 (per-user MSI or zip from nodejs.org), then `powershell -NoProfile -File scripts\install.ps1 -SelfTest -WithBrowser` |
| Browser | `"browser_controller": {"enabled": true, "browser": "msedge", …}`. This uses the preinstalled Edge with a **dedicated** profile under `state\browser\profiles\`. Your normal Edge profile is not touched. |
| Real-browser self-test | `set AQ_PLAYWRIGHT_MCP=node tools\browser\node_modules\@playwright\mcp\cli.js` and `set AQ_BROWSER_CHANNEL=msedge`, then `cd tests && python -B -m unittest test_rc2_playwright_real`. Uses the system browser unless `AQ_CHROMIUM` is set. |
| UI smoke test (optional) | Start a **test** instance with `remote.enabled=true`, then `set BASE=http://127.0.0.1:8728`, `set TOKEN_FILE=state\operator.token`, `set AQ_BROWSER_CHANNEL=msedge` and `node tests\ui\ui-smoke.js` |
| Phone access | See `docs\REMOTE-ACCESS.md`. TLS is required for a LAN/VPN bind. When the Windows Firewall prompt appears, allow **Private networks only**. |

Record for the Windows executor:
- `python --version`, `node --version`
- the full output of `install.ps1 -SelfTest -WithBrowser`
- the output of `test_rc2_playwright_real`
- `ui-smoke.js` (PASS/FAIL JSON)
- `python -m aqsec --config secretary.json health`

## RC2.1 additions (0.29.0-rc2.1): PENDING Windows validation

- **Key-file privacy:** `init` prints `key_privacy`. `serve` / `start.bat` **refuses to start (exit 3)** if `state\operator.token`, `state\browser-pairing.key` or `state\remote\master.key` grant any access to Users, Authenticated Users, Everyone, Interactive, Guests or Anonymous. This happens with broad inherited ACLs, for example a folder directly under `C:\`.
  - Recommended: install under your user profile (`%USERPROFILE%\…`).
  - Alternative (your decision; the Secretary never changes ACLs): **superseded in RC2.2.** The RC2.1 command (`icacls <state> /inheritance:r /grant:r … /T`) locks existing files out (OC-RC2-002). Do not run it; use the RC2.2 procedure below.
- **Links and junctions:** the archive directories (`inbox`, `outbox`, `store`, `quarantine`) and their parent folders must be real folders, not junctions or symlinks. Files whose path passes through a junction are quarantined. Avoid OneDrive-synced folders for `state\`.
- **Legacy consoles:** CLI JSON uses `\u` escapes, so Persian paths no longer crash `cp1252` consoles.
- Acceptance steps: `docs\WINDOWS-ACCEPTANCE-RC2.1.md`.

## RC2.2 additions (0.29.0-rc2.2): PENDING Windows validation

### Key-file ACL remediation (replaces the RC2.1 command, OC-RC2-002)

**Why the RC2.1 command failed.** With `/T`, `icacls` applies `/inheritance:r` to every existing child as
well as to the state folder. Each existing file loses the ACEs it had inherited. The `(OI)(CI)` grants on
the folder do not replace them, so the files end up with an empty protected DACL (`D:PAI`). Nobody can
open them, including you and SYSTEM, and `init` fails with `unable to open database file`.

**Preferred fix:** stop the Secretary and move the installation under your user profile (`%USERPROFILE%\…`).

**Alternative: scoped, reversible procedure (operator decision).**
1. Stop the Secretary. Open `cmd.exe` or PowerShell **in the installation directory** (the folder that
   contains the `aqsec` folder), as the account that runs the Secretary.
2. Run `python -E -B -m aqsec --config secretary.json keys acl-plan`. The Secretary only **prints** a plan
   and never runs it. The plan is built for this state directory and uses your account SID (from
   `whoami /user /fo csv`), so it works the same on any Windows display language. The command refuses a
   drive root, `C:\Windows`, `Program Files`, `ProgramData`, `C:\Users`, a whole user profile, or any
   folder that does not contain `secretary.sqlite3`. If your SID cannot be detected, pass `--sid S-1-5-21-…`.
   For a service account, add `--extra-sid` (and list that SID in `security.trusted_key_sids`).
   RC2.3: RC2.2 printed `python -I …`. `-I` removes the current directory from the module search path,
   so that command always failed with "No module named aqsec" (OpenCode: step 5 exit 1). `-E` still
   ignores `PYTHON*` environment variables.
3. Run the printed steps in order:
   1. `icacls "<state>\*" /save <backup-children> /T /C`: back up the ACLs inside the state directory.
   2. `icacls "<state>" /save <backup-dir> /C`: back up the ACL of the state directory itself.
   3. `icacls "<state>" /inheritance:r /grant:r *<your SID>:(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F [/remove:g *<SID> …]`:
      changes **only** the state directory. There is **no `/T`**. RC2.3 (OC-RC2-002a): `/inheritance:r`
      only drops *inherited* entries, so the plan reads the directory's current ACL and adds `/remove:g` for
      every **explicit** grant to any other account (for example Authenticated Users). Otherwise step 4
      would copy that grant into every file.
   4. `icacls "<state>\*" /reset /T /C`: existing files and folders drop their explicit or protected
      ACLs and inherit from the now-private state directory.
   5. `python -E -B -m aqsec --config secretary.json keys check` (from the installation directory): verify.
      This must print `"ok": true`, meaning every key file is private **and** openable, the database opens
      read-write, and `quick_check` returns `ok`. Exit code 0 means OK; 5 means not OK.
   6. Rotate the previously exposed keys: delete `operator.token`, `browser-pairing.key` and
      `remote\master.key`, then start the Secretary. New keys are generated. Re-enter the token in the UI,
      and re-pair your phones and the browser bridge.
4. **Rollback** (if step 5 is not OK). RC2.3: `icacls /restore` needs a privilege (SeRestorePrivilege) that
   an ordinary account does not have; OpenCode got error 1300 and 12 objects stayed changed. Use:
   1. `python -E -B -m aqsec --config secretary.json keys acl-rollback --dir-backup <backup-dir> --children-backup <backup-children>`:
      read-only. It checks that every backup entry lies inside the state directory and prints the method.
   2. If it prints `"method": "reset-to-inherited"` (the default installation, where every object only
      inherited its ACL): `icacls "<state>" /reset /T /C`. This needs no privilege and restores exactly
      the backed-up ACLs, because the parent folder was never changed.
   3. If it prints `"method": "native-dacl-restore"` (the backup contains explicit or protected ACLs):
      `… keys acl-restore --dir-backup … --children-backup …` shows what would be written (dry run); add
      `--apply` to write it. It writes only the DACL of each object inside the state directory, parent
      first. That needs WRITE_DAC, which the owner has, and no privilege.
   4. Always finish with `… keys acl-verify --dir-backup … --children-backup …`. It compares every
      object's DACL with the backup and prints `different_objects` (exit 0 = identical, 6 = differences).
   - `icacls … /restore` remains possible for an **administrator** only.
5. Never use `/inheritance:r` together with `/T`. Never change the parent folder, the drive root or a
   user profile. Never take ownership.

**What RC2.3 detects:**
- Key files are classified with an **allow-list**. Only SYSTEM, Administrators, the account running the
  Secretary and SIDs listed in `security.trusted_key_sids` may hold any right. Any other entry is reported
  by SID, whatever its name or display language. That includes `Local account` (S-1-5-113), other local
  users, Authenticated Users and app-package groups. RC2.2 used a short list of broad groups and missed
  S-1-5-113 (OC-RC2-002b). If the running account cannot be determined, the check fails closed.
- `keys check` and `serve` report an empty DACL (`D:PAI`) as `empty-dacl(no-account-can-open)`.
- If the database cannot be opened, every command except `keys` exits with code **4** and prints a short
  diagnosis instead of a traceback.
- `serve` refuses to start (exit 3) if a key file is empty, truncated or **malformed**: a BOM, several
  lines, control or NUL bytes, invalid UTF-8 or non-ASCII, or characters outside `A-Z a-z 0-9 _ -`.
  A single trailing line break (LF or CRLF) is accepted (ARENA-RC2-004a/b). A malformed
  `remote\master.key` (not exactly 32 bytes, or degenerate) makes every command exit 5. Recovery: stop
  the Secretary, delete the reported file and start again. A new key is generated (see MIGRATION.md).

**Validation status:** the plan generator, scope guards, SID parsing, SDDL allow-list and rollback logic are
unit-tested on Linux with injected ACL readers and writers. **None of it has been run on Windows by Arena.**
The independent Windows executor must run it on a disposable copy of a state directory with broad ACLs.
See `docs\WINDOWS-ACCEPTANCE-RC2.3.md`.

### Durable Agent-Memory replay (OC-RC2-001)

- A temporary Agent-Memory failure (for example `database is locked`) leaves the outbox row **pending**.
  It is retried with backoff (5 s doubling, capped at 15 min) on every `tick`, and once at start-up.
- Only deterministic errors (bad arguments, unknown operation) move a row to `failed` with a
  `permanent:` label.
- To inspect the outbox: `GET /api/memory/outbox`.
- To requeue after fixing the cause: `POST /api/memory/outbox/requeue {"ids": [..]}`. This action is
  audited.
- Rows that RC2/RC2.1 stranded in `failed` are requeued automatically once at start-up (see the
  recovery report entry `memory_outbox_stranded`).

### Corrupt object in the local mock uploader (OC-RC2-003)

- An existing object at the destination is now **hashed** instead of trusted because it exists.
- If its bytes differ, it is moved to `<mock_remote_dir>-quarantine\` (never deleted). The correct bytes
  are then written atomically and read back.
- An audit entry `transfer.remote_replaced` and a recovery event are recorded.
- To retry a `failed` transfer: `POST /api/transfers/<id>/requeue`. This needs `transfer.request`.
  External routes need a new approval. A failure caused by local tampering cannot be requeued.
- This applies to the **local mock uploader only**. It is not evidence for any real Drive or GitHub
  upload.

## RC2.3 additions (0.29.0-rc2.3): PENDING Windows validation

The key-file ACL procedure above was updated in RC2.3 (D2a explicit grants, D2b Local account
S-1-5-113, `-E` instead of `-I`, privilege-free rollback). Additional changes:

### Start-up and readiness

- At start-up the Secretary replays the Agent-Memory backlog for at most
  `memory.startup_replay_budget_seconds` (default 2 s), then starts serving. The rest of the backlog is
  replayed by a background thread.
- `health` / `GET /api/health` show `readiness.state`: `starting`, then `recovering` while the backlog
  is being replayed, then `ready`. `GET /api/missions/divergence` answers 503 until the state is `ready`.
- E-STOP pauses the recovery (`readiness.memory_replay.state: paused`). Ctrl+C stops it between two rows.
  In both cases unfinished rows stay `pending`, and they are replayed later without duplicates.
- To keep the RC2.2 behaviour (start-up blocks until the whole backlog is replayed), set
  `"memory": {"startup_replay_budget_seconds": null}` in `secretary.json`.

### Durability is unchanged

The SQLite database stays in WAL mode with `synchronous=FULL`. An outbox row is marked `done` only after
Agent-Memory has returned. Up to `memory.group_commit_rows` (default 32) outcomes are written in one
transaction; after a crash at most that many rows are re-applied, and Agent-Memory deduplicates them.

### Transfers and quarantine

- A missing vault object makes the transfer `failed` (`local-store-unavailable`) instead of an
  uncaught error.
- A file that is temporarily locked (sharing violation) is retried.
- Quarantine and vault entries are written atomically. A pre-existing file with other bytes is kept
  under `.integrity-preserved\`.
