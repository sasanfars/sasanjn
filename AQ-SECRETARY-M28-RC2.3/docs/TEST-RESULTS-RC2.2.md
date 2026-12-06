# RC2.2 test results (Arena, Linux; Windows pending)

Environment: Debian 12, Python 3.11.2, Node 22, headless Chromium (Linux), `mcp==1.30.0` (real FastMCP)
for the OpenCode harness. No provider calls and no network services. Raw logs: `docs/test-logs/rc2.2/`.

| Run | Result | Log |
|---|---|---|
| Full suite, workspace (RC2.2 final) | 268 run, 0 fail, 3 skipped (Playwright env-gated) | `unittest-full-rc2.2.log` |
| New regressions `test_rc22_corrective.py` on RC2.1 (copy) | 39 run: 15 fail, 20 error, 4 pass (3 invariant guards + data-file import) | `before-rc2.1-new-regression-tests.log` |
| New regressions on RC2.2 | 39/39 OK | `after-rc2.2-new-regression-tests.log` |
| OpenCode harness (ported, real FastMCP, OC AM fixture) on RC2.1 | 8 run, 3 FAIL | `repro/BEFORE-RC2.1-opencode-harness.log` |
| OpenCode harness on RC2.2 | 8/8 OK | `repro/AFTER-RC2.2-opencode-harness.final.log` |
| Review 2 adversarial (17 cases) | run 1: 4 defects + 2 harness errors → run 3 / run 4: 17/17 | `review2/` |
| Review 3 clean-room, no components | 268 OK, 26 skipped | `review3/cleanroom/a-no-components.log` |
| Review 3 clean-room, with components | 268 OK, 4 skipped | `review3/cleanroom/b-with-components.log` |
| Review 3 CLI/HTTP smoke from the extract | 14/14 | `review3/cleanroom/c-cli-http-smoke.log` |
| Review 3 upgrade → rollback → re-upgrade + resources | 10/10 steps | `review3/R3-upgrade-rollback-resources.*` |
| UI smoke (shipped `ui-smoke.js`, headless Chromium) before / after favicon | 18 tabs, 0 problems / 18 tabs, 0 problems | `ui-smoke/` |

## Test-change register

| Test | Change | Reason |
|---|---|---|
| `test_archive_transfers.TransferTests.test_corrupt_upload_detected_by_readback` | `corrupt_next` 1 → 99 | A one-shot corruption is now repaired on retry (OC-RC2-003). The invariant "corruption is never accepted" is kept with persistent corruption. The one-shot case is covered by `test_one_shot_corruption_in_transit_recovers_on_retry`. |

No other existing test was modified or removed. Skipped tests: see §8 of the RC2.2 report.
