"""Module B: Universal Data Router.

Chooses a transfer route from an agent's *recorded* channels and the payload
policy. It plans; it does not perform hidden transfers. External routes
(Drive, GitHub, API) require explicit owner approval and are executed only
through the Archive Manager's transfer queue.

Policy (fail-closed)
- Unknown agent or no channel -> manual fallback (always available).
- Classification L2+ (confidential) never goes to GitHub; GitHub routes must
  point at a repository explicitly marked private in config.
- Public repositories are never a destination for proprietary content.
- A channel whose verification status is not proven is "candidate", ranked
  below verified channels, and the plan says so.
"""

from __future__ import annotations

ROUTE_ORDER = ["local-fs", "mcp-stdio", "uaf-queue", "drive", "github", "api", "browser", "manual"]
EXTERNAL = {"drive", "github", "api"}
CLASSIFICATIONS = ["L0", "L1", "L2", "L3"]


class RouteError(Exception):
    pass


def plan(agent: dict | None, payload: dict, config: dict | None = None) -> dict:
    """payload = {name, size, classification, direction: 'to-agent'|'from-agent', purpose}."""
    config = config or {}
    cls = payload.get("classification", "L1")
    if cls not in CLASSIFICATIONS:
        raise RouteError("invalid classification")
    size = int(payload.get("size", 0))
    candidates, rejected = [], []
    channels = (agent or {}).get("channels") or []
    verified_agent = bool((agent or {}).get("verified"))
    for ch in channels:
        kind = ch.get("kind")
        reason = None
        if kind not in ROUTE_ORDER:
            reason = "unknown channel kind"
        elif kind == "github":
            if cls in ("L2", "L3"):
                reason = "classification forbids GitHub"
            elif not ch.get("private_repo_verified"):
                reason = "repository not verified private (public repos are never a destination)"
        elif kind == "api" and not ch.get("approved"):
            reason = "API not on approved list"
        elif kind == "browser" and not config.get("browser", {}).get("enabled"):
            reason = "browser integration disabled"
        if ch.get("max_bytes") and size > ch["max_bytes"]:
            reason = f"payload exceeds channel limit {ch['max_bytes']}"
        if payload.get("direction") == "to-agent" and ch.get("read_only"):
            reason = "channel is read-only for this direction"
        if reason:
            rejected.append({"kind": kind, "name": ch.get("name"), "reason": reason})
            continue
        status = "verified" if (ch.get("verified") and verified_agent) else "candidate"
        candidates.append({"kind": kind, "name": ch.get("name"), "status": status,
                           "requires_approval": kind in EXTERNAL,
                           "rank": (0 if status == "verified" else 1, ROUTE_ORDER.index(kind))})
    candidates.sort(key=lambda c: c["rank"])
    for c in candidates:
        c.pop("rank")
    manual = {"kind": "manual", "name": "owner-relay", "status": "always-available", "requires_approval": False,
              "instructions": "Owner copies the outbox package and its SHA256SUMS to the agent, then records the receipt."}
    candidates = [c for c in candidates if c["kind"] != "manual"] or []  # manual relay is represented once, below
    chosen = candidates[0] if candidates else manual
    return {"agent": (agent or {}).get("agent_id"), "classification": cls, "chosen": chosen,
            "alternatives": candidates[1:] + ([manual] if candidates else []), "rejected": rejected,
            "note": "Plan only. External routes execute via the approved transfer queue."}
