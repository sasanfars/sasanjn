# Integration — reuse of recovered components

All inputs were downloaded from Drive and SHA-256 verified (Phase 0). Their internal manifests
were also verified. **No recovered component was modified.** After the full test campaign, all
845 extracted files still match `inputs-index/EXTRACTED-SHA256.txt`. Every test ran against copies.

| Component (source archive) | How the Secretary uses it | Code | Tested |
|---|---|---|---|
| **Agent-Memory V1.4** (UAF P0 components) | Imported in-process from `agent_memory_dir`. Calls `save_memory`, `register_asset`, `register_mission`, `update_mission`, `get_mission`, `memory_statistics` and `smart_search`; `classify_asset` drives archive classification. DB path asserted to be the configured copy. FastMCP import shim only when `mcp` is absent (no MCP server is started). | `memory.py` | 6 tests, with real `mcp` 1.30.0 and with the shim |
| **Model-Router V1.4** | Read-only (`mode=ro`) view of budget limits and health. No provider calls. Model-Radar missing → reported `RADAR_UNAVAILABLE` (MI-01). | `intel.py` `RouterView` | DB bytes unchanged after use |
| **QA Adapter V1** (QA06) | Sealed runs re-verified (SEAL `aq-qa-seal/1`, manifest hash, every SHA256SUMS entry, file count, `claims_trusted`). Optional approved execution: `qa_adapter.py --policy … --authorize-run` (off by default). | `qa.py` | 11 tests incl. a real adapter run and a re-sealed forgery |
| **OpenCode Bridge P1** | Fixes the report-09 blocker "*no request_id allocator*" **on the Secretary side**: idempotent UUIDv4 allocation, then an approved `lab.py enqueue <uuid> fixture.echo|fixture.scan L0|L1`. Bridge code unchanged. | `channels.py` | 4 tests incl. a real `lab.py setup` + `enqueue` |
| **ChatGPT Bridge P0** | Static inventory (file presence + SHA-256). The registry records the historical desktop success as a *claim*. | `channels.bridge_inventory` | inventory endpoint |
| **Hub / UAF P0** | Not duplicated. The Secretary stores `hub_ref` on missions and treats Hub/AM as authoritative. | `missions.py` | — |
| **Restricted executor / Scanner** (automation backup) | Inventory only; executor actions stay with the existing Cherry profile tools. | `channels.bridge_inventory` | baseline 18/18 (Phase 0) |
| **Cherry Studio Secretary profile** | Seeded as agent `secretary-cherry` (8 MCP servers, report 08). Profile file itself missing (MI-06). | `agents.seed.json` | seed tests |
| **Arena Chat Exporter / Smart Notifier / AQ-PET Guardian** | **Not found** in authorized archives (MI-02/03/04). Replaced *minimally*: observe-only userscript template + PET engine + local notifications. Originals can replace them when supplied. | `browser/`, `pet.py`, `ui/` | 12 tests |

## Reports used as requirements

- Report 08: Cherry profile, AM V1.4 tools, Router caps 20/10/0, Model-Radar results.
- Report 09: status vocabulary, "Secretary is the central interface", no parallel hub/ledger,
  OpenCode P1 allocator blocker, Gemini manual relay, DeepAI network failure.
- QA02 / FU1: known defects CB-SG-1 (SpendGate, release blocker) and PE-TG-1. Hypothesis and
  fast-check are adopted as PBT evidence formats. Model-Router is not used as an endpoint.

## Status mapping (Secretary → Agent-Memory V1.4)

| Secretary | AM |
|---|---|
| created, authorized | PENDING |
| assigned, running | IN_PROGRESS |
| waiting-human, temporarily-unobservable | HOLD |
| failed | BLOCKED |
| completed, evidence-received, independently-accepted | REPORTED_COMPLETE (+ evidence JSON with Secretary state and acceptor) |

AM V1.4 has no "accepted" status. Acceptance is carried in the evidence field and in the Secretary's
audit chain. Adding an AM status would change AM source and is out of scope (AQ-CORE-LOCK-001).
