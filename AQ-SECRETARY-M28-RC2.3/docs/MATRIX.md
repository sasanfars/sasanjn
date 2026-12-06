# Implemented / tested / planned matrix — M28 RC1

Legend: **I** = implemented · **T-L** = tested on Linux (automated, raw log in `logs/`) ·
**T-W** = tested on Windows (PENDING for all) · **P** = planned / not in RC1 · **B** = blocked (see BLOCKERS)

| Module | Capability | I | T-L | T-W | Notes |
|---|---|---|---|---|---|
| A Registry | Agents (Arena, ChatGPT, ChatGPT Work, Codex, OpenCode, Gemini, DeepAI, Cline, Abacus, Cherry Secretary, QA Adapter), tools, channels, limits, profiles | ✔ | ✔ | — | 11 seeded from reports 08/09 |
| A | Status ladder; ≥ connected requires Secretary-hashed evidence; history | ✔ | ✔ | — | |
| A | Future agents | ✔ | ✔ | — | seed/JSON; reserved ids blocked |
| A | Live connectivity probes per agent | — | — | — | **P** (P-01). No probe without an authorized channel |
| B Router | Route plan from verified channels; manual relay always available; classification limits | ✔ | ✔ | — | |
| B | Drive / GitHub / API execution | — | — | — | **B-03** (no credentials allowed). Manual + mock uploader instead |
| B | MCP / local FS / browser import | ✔ | ✔ | — | as plan kinds; local-fs transfers via mock uploader |
| C Archive | Inbox completion detection, temp-file ignore, settle | ✔ | ✔ | — | |
| C | Mission/project identification, classification (AM classifier) | ✔ | ✔ | — | |
| C | SHA-256 + MD5, dedupe, versions, never overwrite, quarantine | ✔ | ✔ | — | |
| C | Outbox packages with SHA256SUMS | ✔ | ✔ | — | |
| C | Upload retry + readback verification | ✔ | ✔ (mock + manual) | — | real Drive: **B-03** |
| C | Folder map | ✔ | ✔ | — | |
| C | Quarantine release workflow | — | — | — | **P** (P-02). Action `quarantine.release` reserved and approval-gated |
| D Memory | AM V1.4 adapter: mission mirror, verified evidence vs claim, search, statistics | ✔ | ✔ (real AM copy) | — | |
| D | Outbox + replay on restart | ✔ | ✔ | — | |
| D | Divergence report (no auto-resolve) | ✔ | ✔ | — | |
| D | Live AM DB | — | — | — | **B** MI-08 / owner decision |
| E Missions | Full lifecycle, optimistic versions, events, PET/notify | ✔ | ✔ | — | |
| E | Independent acceptance (≠ assignee, ≠ claimant, as-self) | ✔ | ✔ | — | |
| E | Temporarily-unobservable sweep + resume | ✔ | ✔ | — | |
| F Browser | Pairing, origin allow-list, rate limit, event kinds | ✔ | ✔ | — | OFF by default |
| F | CAPTCHA detection → human request (never bypass) | ✔ | ✔ (API) | — | live site: **B-02** |
| F | User-initiated export → inbox (untrusted header) | ✔ | ✔ (API) | — | |
| F | Userscript selectors on live sites | template | — | — | **B-02** (MI-02/03 originals) |
| F | Desktop notification + sound | ✔ (UI) | partial (no headless browser) | — | Notification API + WebAudio |
| G PET | 9 states, priority, sticky/decay, history, acknowledge | ✔ | ✔ | — | |
| G | Replaceable theme (look + tone/local file) with validation | ✔ | ✔ | — | |
| G | Original AQ-PET Guardian art/sounds | — | — | — | **B** MI-04 |
| H QA | Sealed-run verification of real QA06 runs, tamper + forgery | ✔ | ✔ | — | |
| H | Approved real adapter run | ✔ | ✔ | — | T09 junction: **B-01** |
| H | Assignment + independent result | ✔ | ✔ | — | |
| H | Known-defect register + release gate | ✔ | ✔ | — | CB-SG-1 → spendgate NO-GO |
| H | Hypothesis / fast-check evidence import | ✔ | ✔ | — | junit + text |
| I Security | Permissions, approvals, protected paths, secrets, injection flags, audit chain | ✔ | ✔ | — | |
| I | Windows ACL verification | — | — | — | **B-01** |
| J UI | 11 panels, token login, PET, sound toggle, approvals, transitions | ✔ | ✔ (API + static, served in preview) | — | |
| Channels | OpenCode P1 request_id allocator + approved enqueue | ✔ | ✔ (real lab copy) | — | resolves report-09 blocker on the Secretary side |
| Intelligence | Replaceable provider; mock default; Router read-only view | ✔ | ✔ | — | real model provider: **P** (P-03), needs AQ-API-POOL outcome |
| Ops | Install/start/backup scripts (.sh/.ps1/.bat), recovery, safe shutdown | ✔ | ✔ (.sh) | — | .ps1/.bat syntax not executed: **B-01** |
