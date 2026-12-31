# 95239 — Isolated Integration Staging & Boundary Consolidation (Arna)

Scope: preparation only. The sealed candidate 95224
(`AQ-MASTER-95161-R8-95224-CONSOLIDATED-REMEDIATION.zip`, Drive
`1mjvh2sdKpeZGb0nXr12jgesRccgOep3f`, SHA-256
`e7b1a807017ce9c1e8d6010c856ba8c16d6e3bece9f904918fc08a771ccf2378`) is
referenced by identity only and is NOT modified, extracted for editing,
or re-sealed by this instruction. No component code was changed; no
protected contract was altered; no permission was expanded.

## Consolidated boundaries (existing components only — no parallel platform)

| Boundary | Component / owner | State at 95239 | Evidence anchor |
|---|---|---|---|
| Core contracts & SDK | Arsa (aq_sdk 0.3.0) | Ready at contract level; no SDK-owned defect; Browser has NO SDK surface (owner direction needed) | 95233 archive `b79a2e25…` (verified) |
| Secretariat | Secretariat engine + bindings | Executable bindings PASS (doc 06 rows 1–4); scheduled execution is owner decision Q-04; idempotency-key migration documented, not executed (needs `--owner-approval`) | 95233; candidate doc 02/06 |
| Account & Usage Monitor | Arna quota-monitor | 95224 developer-remediated (M25-03-CONC, F08-DUP); pending Arta independent re-acceptance; NOT ACCEPTED | 95224 `e7b1a807…`; Arta 95215 verdicts |
| Browser Workspace / multi-agent UX | Bafi | Isolated prototype + specs complete as loose-file delivery; pre-acceptance fixes F-UI-01..07 owned by component owners (95229); no SDK surface | 95230 folder `1Y21beoW…`; 95229 `135ade6d…` |
| Control Center | Bafi (AQ-UNIFIED-CONTROL-CENTER-01) | 95229 findings: F-UI-01 (HOLD banner hidden/buttons enabled), F-UI-02 (WCAG AA), F-UI-03 (Grant parity), F-UI-04 (translation), F-UI-07 (identity/theme namespaces) — fix before acceptance | 95229 §6–§8 |
| Launcher / updater | XingRo | BLOCKED_STANDBY; candidate 2.2.1.15 NOT installed; exclusivity UNQUALIFIED (official interface limit); install needs fresh aggregated owner confirmation | 95225 `577a5b9f…` (verified); evidence archive `a91219ab…` NOT located |
| Infrastructure / Hyper-V lab | XingSo | Archive verified + registered; VM-dependent qualification OPEN (no privileged preflight) | 95228 `20ffcf28…`; receipt `1BVKcBWY…` |
| Antigravity coordination (95238) | Antigravity | No delivery record located (Drive + register both empty) — targets existing components above once delivered | 95239 register consolidation |

## Dependency mismatches — disposition (no protected-contract change)

1. **95228 receipt stale phrase** ("prepared-not-appended") vs register
   (delta present + later confirmation): resolved by append-only
   clarification in the 95239 register entry; history untouched.
2. **Bafi adapter (95230) vs 95224 contract names/status labels**
   (U-01/U-02): recorded OPEN; adapting names would alter the protected
   wire contract — owner decision A.1/A.2 territory, not changed here.
3. **Browser Workspace vs SDK surface** (95233 inventory: zero Browser
   surface): recorded as owner-direction item; no new SDK surface
   created by Arna (would be new component work for Antigravity/Bafi).
4. **F-UI-01..07** (95229): assigned to component owners (Bafi for
   Control Center/Browser; quota view already addressed in 95224 for
   history health). Not fixed here — fixing other agents' components
   in this consolidation pass would blur independent acceptance.
5. **95225 evidence archive referenced but not located** (`a91219ab…`):
   recorded as incomplete portion; sanitized delta archive verified.

## Host work vs VM-dependent work

- **Host (can proceed now, no VM):** register consolidation (done);
  Arta re-acceptance of 95224; owner decisions (A.1/A.2, M40-NESTED,
  ROW-62, Q-04); F-UI fixes in existing components; Launcher boundary
  condition work in synthetic profiles; unified qualification runs on
  the existing host once the above close.
- **VM-dependent (blocked on privileged VM access, does not block host
  work):** Hyper-V lab qualification (95228: Get-VM permission-denied,
  B identity/protected-state recovery evidence, S4U disposition,
  sustained capacity/disk budget); any Windows-native Launcher install
  qualification beyond synthetic profiles.

## Smallest remaining sequence to unified qualification

1. Arta independent re-acceptance of 95224 (C16/F10 probes).
2. Owner decisions: A.1/A.2 + M40-NESTED definition + ROW-62 (a/b/c) +
   Q-04 (recorded; none taken by agents).
3. Component owners close F-UI-01..07; Arta UI acceptance.
4. XingRo technical boundary conditions clear; fresh aggregated owner
   confirmation for exact Launcher bytes/scope; install qualification.
5. Hyper-V privileged preflight when VM access is granted (parallel —
   not on the host critical path).
6. Single unified qualification run on the existing host; only then
   any R9 designation / acceptance discussion (not claimed here).

Holds preserved throughout: AQ-CORE-LOCK-001, SECURITY HOLD,
Integrated Execution HOLD, PRODUCTION/LIVE/PILOT NO-GO; Q-03 0/1 NOT RUN;
Q-06 UNAUTHORIZED; zero additional monetary expenditure.
