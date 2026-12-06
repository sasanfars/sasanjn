"""The five logical secretary runtimes and their synthetic, mock-only handlers.

One lightweight runtime (the kernel) hosts all five; the departments differ in
behavior and scope, not in heavyweight machinery. Handlers are deterministic,
idempotent (UNIQUE keys), budget-aware and evidence-producing. Model output is
always labelled `unverified-model-output` (aqsec.intel mock provider). No real
provider calls, no credentials, no browser automation, no paid operations.
"""

from __future__ import annotations

from aqsec.intel import MockProvider

from .util_ext import canonical_json, sha256_hex, utc_now

INTEL = MockProvider()


def _evidence(kernel, dept: str, mission_id: str | None, kind: str, content: dict) -> str:
    payload = canonical_json(content)
    return kernel.add_evidence(dept, mission_id, kind, payload)


# --- SEC-01: API & Model Intelligence ------------------------------------------------

def api_evaluate(kernel, job: dict) -> dict:
    """Synthetic capability evaluation over MOCK provider results. Deterministic ranking;
    never calls a real provider (mode: mock-only)."""
    dept = job["dept"]
    payload = _payload(job)
    mission_id = job["mission_id"]
    candidates = payload.get("candidates", [])
    if not candidates:
        candidates = [
            {"provider": "mock-alpha", "model": "alpha-mini", "capability": "summarize", "score": 0.72},
            {"provider": "mock-beta", "model": "beta-coder", "capability": "summarize", "score": 0.88},
            {"provider": "mock-gamma", "model": "gamma-vision", "capability": "vision", "score": 0.64},
        ]
    model_units = 0.5 * max(1, len(candidates))
    kernel.governor.check_budget(dept, model_units=model_units)
    results = []
    with kernel.store.tx() as db:
        now = utc_now()
        for i, c in enumerate(sorted(candidates, key=lambda x: (-float(x.get("score", 0)), x["provider"]))):
            eval_id = f"EVAL-{mission_id}-{i + 1}"
            verdict = ("recommended" if i == 0 and float(c.get("score", 0)) >= 0.75
                       else "capable" if float(c.get("score", 0)) >= 0.6 else "not-recommended")
            db.execute("INSERT INTO ms_evaluations (eval_id, dept, mission_id, provider, model, capability,"
                       " score, verdict, label, at) VALUES (?,?,?,?,?,?,?,?,?,?)"
                       " ON CONFLICT(eval_id) DO NOTHING",
                       (eval_id, dept, mission_id, c["provider"], c.get("model", ""),
                        c.get("capability", "general"), float(c.get("score", 0)), verdict,
                        "unverified-model-output", now))
            results.append({"eval_id": eval_id, "provider": c["provider"], "capability": c.get("capability", "general"),
                            "score": float(c.get("score", 0)), "verdict": verdict,
                            "label": "unverified-model-output"})
    kernel.governor.consume(dept, model_units=model_units)
    ranked = results[0] if results else None
    ev_sha = _evidence(kernel, dept, mission_id, "api-evaluation", {"results": results,
                                                                   "synthetic": True, "mode": "mock-only"})
    return {"ranked": ranked, "results": results, "evidence": ev_sha, "synthetic": True}


def api_recommend(kernel, job: dict) -> dict:
    """Model recommendation for a mission: best approved evaluation for the capability."""
    dept = job["dept"]
    payload = _payload(job)
    capability = payload.get("capability", "summarize")
    with kernel.store.tx() as db:
        row = db.execute("SELECT provider, model, score, eval_id FROM ms_evaluations WHERE dept=? AND"
                         " capability=? ORDER BY score DESC LIMIT 1", (dept, capability)).fetchone()
    if row is None:
        return {"recommendation": None, "reason": "no synthetic evaluation available", "synthetic": True}
    kernel.governor.consume(dept, tool_units=0.1)
    return {"recommendation": {"provider": row["provider"], "model": row["model"],
                               "score": row["score"], "eval_id": row["eval_id"], "capability": capability},
            "label": "unverified-model-output", "synthetic": True}


# --- SEC-02: Commercial Product Secretary ---------------------------------------------

def product_acceptance(kernel, job: dict) -> dict:
    """Synthetic product acceptance coordination: QA via the RC2.3 DefectRegister
    (reused unchanged on the extension store), release readiness gating.
    NEVER authorizes a commercial release automatically (owner-only decision)."""
    dept = job["dept"]
    payload = _payload(job)
    mission_id = job["mission_id"]
    product = payload.get("product", "SpendGate")
    product_id = f"product:{product.lower().replace(' ', '-')}"
    kernel.perms.check_writable(kernel.store, "sec-02", product_id)
    kernel.governor.consume(dept, tool_units=0.2)
    qa_result = {"suite": payload.get("suite", "synthetic-regression"), "passed": bool(payload.get("passed", True))}
    defects_added = 0
    if not qa_result["passed"]:
        defect_id = payload.get("defect_id") or f"SG-MSEC-{mission_id[-3:]}"
        with kernel.store.tx() as db:
            exists = db.execute("SELECT 1 FROM defects WHERE defect_id=?", (defect_id,)).fetchone()
            if not exists:
                db.execute("INSERT INTO defects (defect_id, title, product, severity, status, release_blocker,"
                           " evidence, source, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                           (defect_id, payload.get("defect_title", f"{product}: synthetic QA failure"),
                            product, payload.get("severity", "S3-moderate"), "reported",
                            1 if payload.get("severity", "S3-moderate") in ("S1-critical", "S2-major") else 0,
                            sha256_hex(canonical_json(payload)), "sec-02-synthetic", utc_now()))
                defects_added = 1
    open_defects = kernel.store.one("SELECT COUNT(*) c FROM defects WHERE product=? AND status NOT IN"
                                    " ('integrated','rejected')", (product,))
    open_n = open_defects["c"] if open_defects else 0
    release_state = "no-go" if open_n else "pending-owner-acceptance"
    with kernel.store.tx() as db:
        now = utc_now()
        db.execute("INSERT INTO ms_products (product_id, dept, name, state, release_state, qa_state,"
                   " open_defects, notes, updated_at) VALUES (?,?,?,?,?,?,?,?,?)"
                   " ON CONFLICT(product_id) DO UPDATE SET state=excluded.state,"
                   " release_state=excluded.release_state, qa_state=excluded.qa_state,"
                   " open_defects=excluded.open_defects, notes=excluded.notes, updated_at=excluded.updated_at",
                   (product_id, dept, product, "qa-coordinated", release_state,
                    "passed" if qa_result["passed"] else "failed", open_n,
                    "synthetic acceptance; release authorization is owner-only", now))
    ev_sha = _evidence(kernel, dept, mission_id, "product-acceptance",
                       {"product": product, "qa": qa_result, "open_defects": open_n,
                        "release_state": release_state, "auto_release": False, "synthetic": True})
    return {"product": product, "release_state": release_state, "open_defects": open_n,
            "defects_added": defects_added, "evidence": ev_sha, "synthetic": True}


def product_register(kernel, job: dict) -> dict:
    dept = job["dept"]
    payload = _payload(job)
    product = payload.get("product")
    if not product:
        raise ValueError("product.register requires 'product'")
    product_id = f"product:{product.lower().replace(' ', '-')}"
    kernel.perms.check_writable(kernel.store, "sec-02", product_id)
    with kernel.store.tx() as db:
        now = utc_now()
        db.execute("INSERT INTO ms_products (product_id, dept, name, state, release_state, qa_state, updated_at)"
                   " VALUES (?,?,?,?,?,?,?) ON CONFLICT(product_id) DO NOTHING",
                   (product_id, dept, product, "inventoried", "no-go", "not-started", now))
    return {"product": product, "state": "inventoried", "release_state": "no-go", "synthetic": True}


# --- SEC-03: Product Development Secretary --------------------------------------------

def dev_build(kernel, job: dict) -> dict:
    """Synthetic development mission: durable checkpoints, agent assignment from the
    shared registry, evidence collection. Preserves existing project restrictions
    (mock-only; no live systems)."""
    dept = job["dept"]
    payload = _payload(job)
    mission_id = job["mission_id"]
    project = payload.get("project", "QUANTIX")
    project_key = f"dev:{project.lower().replace(' ', '-')}"
    kernel.perms.check_writable(kernel.store, "sec-03", project_key)
    step = int(payload.get("step", 1))
    steps = int(payload.get("steps", 3))
    agent = payload.get("agent") or kernel.pick_agent()
    # durable checkpoint BEFORE the synthetic step (restart-safe)
    kernel.queues.checkpoint(job["job_id"], {"project": project, "step": step, "agent": agent, "phase": "pre"})
    kernel.governor.consume(dept, tool_units=0.3)
    done = step >= steps
    if not done:
        # multi-step synthetic work: re-enqueue the next step under the same mission (idempotent key)
        kernel.queues.enqueue_job(dept, mission_id, "dev.build",
                                  dict(payload, step=step + 1),
                                  idem_key=f"{mission_id}:step{step + 1}",
                                  estop_active=kernel.governor.estop_active)
    ev_sha = _evidence(kernel, dept, mission_id, "dev-step",
                       {"project": project, "step": step, "of": steps, "agent": agent,
                        "completed": done, "synthetic": True})
    kernel.queues.checkpoint(job["job_id"], {"project": project, "step": step, "agent": agent, "phase": "post"})
    return {"project": project, "step": step, "steps": steps, "agent": agent, "completed": done,
            "evidence": ev_sha, "synthetic": True}


# --- SEC-04: Knowledge & Innovation Secretary -----------------------------------------

def info_classify(kernel, job: dict) -> dict:
    """Incoming information classification with duplicate detection. Brainstorming is
    recorded privately; OFFICIAL idea registration requires an owner approval."""
    dept = job["dept"]
    payload = _payload(job)
    mission_id = job["mission_id"]
    title = payload.get("title", "untitled-info")
    content = payload.get("content", "")
    source = payload.get("source", "synthetic")
    classification = INTEL.classify(content)
    content_sha = sha256_hex(canonical_json({"title": title, "content": content}))
    duplicate_of = None
    with kernel.store.tx() as db:
        row = db.execute("SELECT entry_id FROM ms_knowledge WHERE content_hash_key=?", (content_sha,)).fetchone()
        if row:
            duplicate_of = row["entry_id"]
    kernel.memory.write_private("sec-04", f"info:{content_sha[:12]}",
                                canonical_json({"title": title, "class": classification["class"],
                                                "source": source, "sha256": content_sha,
                                                "duplicate_of": duplicate_of}),
                                kind="classified-info", mission_id=mission_id)
    proposal = None
    if payload.get("register_as_idea") and duplicate_of is None:
        proposal = kernel.memory.propose_knowledge(
            "sec-04", title, content, source, approver=kernel.approvals,
            estop_active=kernel.governor.estop_active)
    result = {"title": title, "class": classification["class"], "label": classification["label"],
              "sha256": content_sha, "duplicate_of": duplicate_of, "proposal": proposal,
              "synthetic": True}
    result["evidence"] = _evidence(kernel, dept, mission_id, "info-classification", result)
    return result


# --- SEC-00: Chief Secretary ------------------------------------------------------------

def report_consolidate(kernel, job: dict) -> dict:
    """Consolidated cross-department report: missions, conflicts, budgets, products,
    evaluations, knowledge, escalations. Escalation to the owner is a message + notification."""
    dept = job["dept"]
    mission_id = job["mission_id"]
    with kernel.store.tx() as db:
        by_dept = [dict(r) for r in db.execute(
            "SELECT dept, COUNT(*) total, SUM(state='completed') completed, SUM(state IN ('queued','running')) active,"
            " SUM(state='failed') failed FROM ms_missions GROUP BY dept ORDER BY dept")]
        conflicts_open = [dict(r) for r in db.execute("SELECT * FROM ms_conflicts WHERE state='open'")]
        escalations = [dict(r) for r in db.execute(
            "SELECT id, from_sec, subject, state FROM ms_messages WHERE kind='escalation' ORDER BY id")]
        products = [dict(r) for r in db.execute("SELECT product_id, name, release_state, open_defects FROM ms_products")]
        evals = db.execute("SELECT COUNT(*) c FROM ms_evaluations").fetchone()["c"]
        kn = {r["status"]: r["c"] for r in db.execute("SELECT status, COUNT(*) c FROM ms_knowledge GROUP BY status")}
        budgets = [dict(r) for r in db.execute("SELECT dept, model_used, model_units_max, tool_used,"
                                               " tool_units_max FROM ms_budgets ORDER BY dept")]
    body = {"by_dept": by_dept, "conflicts_open": conflicts_open, "escalations": escalations,
            "products": products, "evaluations": evals, "knowledge": kn, "budgets": budgets,
            "consolidated_by": "SEC-00", "synthetic": True}
    report_id = f"REP-{mission_id}"
    with kernel.store.tx() as db:
        db.execute("INSERT INTO ms_reports (report_id, dept, kind, title, body, evidence_sha256, at)"
                   " VALUES (?,?,?,?,?,?,?) ON CONFLICT(report_id) DO NOTHING",
                   (report_id, dept, "consolidated", "Multi-secretary consolidated report",
                    canonical_json(body), sha256_hex(canonical_json(body)), utc_now()))
    ev_sha = _evidence(kernel, dept, mission_id, "consolidated-report", {"report_id": report_id, **body})
    if conflicts_open:
        kernel.bus.send("SEC-00", "SEC-00", "report", "consolidated report includes OPEN conflicts",
                        {"report_id": report_id, "open_conflicts": len(conflicts_open)})
        kernel.notifications.add("human-required", "warning",
                                 "Owner decision needed: open cross-department conflicts",
                                 f"report {report_id}")
    return {"report_id": report_id, "body": body, "evidence": ev_sha, "synthetic": True}


def conflict_resolve(kernel, job: dict) -> dict:
    """SEC-00 conflict resolution. Decisions that change ownership require the OWNER;
    here the resolution is queued for the owner and recorded (never self-decided)."""
    dept = job["dept"]
    payload = _payload(job)
    conflict_id = payload.get("conflict_id")
    if conflict_id is None:
        raise ValueError("conflict.resolve requires conflict_id")
    with kernel.store.tx() as db:
        row = db.execute("SELECT * FROM ms_conflicts WHERE id=?", (conflict_id,)).fetchone()
        if row is None:
            raise KeyError(f"unknown conflict {conflict_id}")
        approval_id = kernel.approvals.request(
            "conflict.resolve",
            {"conflict_id": conflict_id, "subject": row["subject"], "requester": row["requester"],
             "owner": row["owner"]}, requested_by="sec-00")
        db.execute("UPDATE ms_conflicts SET state='awaiting-owner', resolution=?, at=?, resolved_at=NULL"
                   " WHERE id=?", (f"owner approval requested (#{approval_id})", utc_now(), conflict_id))
        kernel.bus.send("SEC-00", row["requester"], "conflict", f"conflict #{conflict_id} escalated to owner",
                        {"conflict_id": conflict_id, "approval_id": approval_id})
    ev_sha = _evidence(kernel, dept, job["mission_id"], "conflict-resolution",
                       {"conflict_id": conflict_id, "approval_id": approval_id, "decided_by": "owner-pending",
                        "synthetic": True})
    return {"conflict_id": conflict_id, "approval_id": approval_id, "evidence": ev_sha, "synthetic": True}


def resource_allocate(kernel, job: dict) -> dict:
    """Resource/budget allocation within the configured maxima (SEC-00 only)."""
    dept = job["dept"]
    payload = _payload(job)
    target_dept = payload.get("dept")
    model_delta = float(payload.get("model_units", 0))
    tool_delta = float(payload.get("tool_units", 0))
    if target_dept not in kernel.profiles.by_dept:
        raise ValueError(f"unknown department {target_dept}")
    with kernel.store.tx() as db:
        row = db.execute("SELECT model_units_max, tool_units_max FROM ms_budgets WHERE dept=?",
                         (target_dept,)).fetchone()
        new_model = max(0.0, row["model_units_max"] + model_delta)
        new_tool = max(0.0, row["tool_units_max"] + tool_delta)
        db.execute("UPDATE ms_budgets SET model_units_max=?, tool_units_max=?, updated_at=? WHERE dept=?",
                   (new_model, new_tool, utc_now(), target_dept))
    ev_sha = _evidence(kernel, dept, job["mission_id"], "resource-allocation",
                       {"target_dept": target_dept, "model_units_max": new_model,
                        "tool_units_max": new_tool, "synthetic": True})
    return {"target_dept": target_dept, "model_units_max": new_model, "tool_units_max": new_tool,
            "evidence": ev_sha, "synthetic": True}


def _payload(job: dict) -> dict:
    import json
    try:
        return json.loads(job["payload"]) if isinstance(job["payload"], str) else dict(job["payload"])
    except Exception:
        return {}


HANDLERS = {
    "api.evaluate": ("SEC-01", api_evaluate),
    "api.recommend": ("SEC-01", api_recommend),
    "product.acceptance": ("SEC-02", product_acceptance),
    "product.register": ("SEC-02", product_register),
    "dev.build": ("SEC-03", dev_build),
    "info.classify": ("SEC-04", info_classify),
    "report.consolidate": ("SEC-00", report_consolidate),
    "conflict.resolve": ("SEC-00", conflict_resolve),
    "resource.allocate": ("SEC-00", resource_allocate),
}
