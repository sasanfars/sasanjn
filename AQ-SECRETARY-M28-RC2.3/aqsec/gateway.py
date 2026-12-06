"""Module P: provider-independent Notification Gateway.

Every module publishes through one gateway: Secretary, AQ-PET Desktop,
AQ-PET Mobile, Browser Controller, Agent Registry, Mission Manager, QA,
Archive and the Security Guardian.

- Priorities: low < normal < high < critical.
- Deduplication: same dedupe key inside the window -> repeat_count++ (no new deliveries).
- Routing: config rules map (source, kind, min_priority) -> targets.
- Targets/transports (local only by default):
    desktop       RC1 notification list + AQ-PET state (immediate receipt)
    log           append-only JSONL file in the state dir (immediate receipt)
    mock          in-memory list (tests / dry runs)
    mobile:<id>   offline queue; the paired device pulls over the signed remote API,
                  then posts delivery receipts (sent -> delivered -> acked)
    mobile:*      every paired, non-revoked device holding the 'notifications' scope
- Sleep mode per device: below-critical deliveries are deferred during quiet
  hours and released on wake; critical always passes.
- No external notification service is used unless the operator explicitly enables one
  (notifications.external is approval-gated; no such transport ships in RC2).
"""

from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .security import redact
from .util import utc_now

PRIORITIES = {"low": 10, "normal": 20, "high": 30, "critical": 40}
KIND_PRIORITY = {
    "critical-defect": "critical", "security": "critical", "estop": "critical",
    "captcha": "high", "human-required": "high", "error": "high", "disconnect": "high",
    "approval-needed": "high", "recovery": "high",
    "mission-completed": "normal", "test-completed": "normal", "file-received": "normal",
    "archive-verified": "normal", "file-delivered": "normal", "agent-status": "normal",
    "agent-working": "low", "info": "low",
}
SOURCES = {"secretary", "pet", "mobile", "browser", "registry", "missions", "qa", "archive", "security",
           "ops", "recovery", "remote", "api-pool", "defects", "challenge"}
MOBILE_SCOPE = "notifications"


class GatewayError(Exception):
    pass


def _parse_hhmm(v: str) -> int:
    h, m = str(v).split(":")
    h, m = int(h), int(m)
    if not (0 <= h < 24 and 0 <= m < 60):
        raise GatewayError("invalid HH:MM")
    return h * 60 + m


def is_sleeping(settings: dict, now: float | None = None) -> bool:
    """Quiet hours (device local time via utc_offset_minutes) or a manual 'sleep until'."""
    now = time.time() if now is None else now
    sleep = (settings or {}).get("sleep") or {}
    if float(sleep.get("until_epoch") or 0) > now:
        return True
    if not sleep.get("enabled"):
        return False
    local = datetime.fromtimestamp(now, timezone.utc) + timedelta(minutes=int(sleep.get("utc_offset_minutes", 0)))
    minute = local.hour * 60 + local.minute
    start, end = _parse_hhmm(sleep.get("start", "23:00")), _parse_hhmm(sleep.get("end", "07:00"))
    return (start <= minute < end) if start <= end else (minute >= start or minute < end)


class Gateway:
    def __init__(self, store, cfg: dict, desktop_sink=None, clock=time.time):
        self.store = store
        self.cfg = cfg["gateway"]
        self.window = float(self.cfg["dedupe_window_seconds"])
        self.ttl = float(self.cfg["delivery_ttl_seconds"])
        self.routes = self.cfg["routes"]
        for r in self.routes:
            if r.get("min_priority", "low") not in PRIORITIES:
                raise GatewayError("invalid route priority")
        self.log_path = Path(self.cfg["log_file"])
        self.desktop_sink = desktop_sink
        self.clock = clock
        self.mock: list[dict] = []
        self._lock = threading.RLock()
        self.transport_failures: dict[str, int] = {}  # test hook: target -> remaining forced failures

    # -- publish -------------------------------------------------------------------
    def publish(self, source: str, kind: str, title: str, body: str = "", mission_id: str | None = None,
                priority: str | None = None, dedupe_key: str | None = None) -> dict:
        if source not in SOURCES:
            raise GatewayError("unknown source")
        priority = priority or KIND_PRIORITY.get(kind, "normal")
        if priority not in PRIORITIES:
            raise GatewayError("invalid priority")
        title, body = redact(str(title))[:200], redact(str(body or ""))[:2000]
        key = (dedupe_key or f"{source}|{kind}|{mission_id or ''}|{title}")[:400]
        now = self.clock()
        with self._lock:
            with self.store.tx() as db:
                prev = db.execute("SELECT id, priority FROM gw_notifications WHERE dedupe_key=? AND last_epoch>=? "
                                  "ORDER BY id DESC LIMIT 1", (key, now - self.window)).fetchone()
                if prev and PRIORITIES[prev["priority"]] >= PRIORITIES[priority]:
                    db.execute("UPDATE gw_notifications SET repeat_count=repeat_count+1, last_epoch=? WHERE id=?",
                               (now, prev["id"]))
                    return {"id": prev["id"], "deduplicated": True, "deliveries": []}
                cur = db.execute("INSERT INTO gw_notifications (dedupe_key, source, kind, priority, title, body, mission_id,"
                                 " created_epoch, last_epoch, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                 (key, source, kind, priority, title, body, mission_id, now, now, utc_now()))
                nid = cur.lastrowid
                targets = self._targets(db, source, kind, priority)
                for t in targets:
                    db.execute("INSERT OR IGNORE INTO gw_deliveries (notification_id, target, status, next_epoch, updated_at)"
                               " VALUES (?,?,?,?,?)", (nid, t, "queued", now, utc_now()))
            n = {"id": nid, "source": source, "kind": kind, "priority": priority, "title": title, "body": body,
                 "mission_id": mission_id}
            for t in targets:
                if not t.startswith("mobile:"):
                    self._push(n, t)
            return {"id": nid, "deduplicated": False, "deliveries": targets}

    def _targets(self, db, source: str, kind: str, priority: str) -> list[str]:
        out: list[str] = []
        for r in self.routes:
            if PRIORITIES[priority] < PRIORITIES[r.get("min_priority", "low")]:
                continue
            if r.get("sources") and source not in r["sources"]:
                continue
            if r.get("kinds") and kind not in r["kinds"]:
                continue
            for t in r.get("targets", []):
                if t == "mobile:*":
                    for d in db.execute("SELECT device_id, scopes FROM remote_devices WHERE revoked=0 AND expires_epoch>?",
                                        (self.clock(),)).fetchall():
                        if MOBILE_SCOPE in json.loads(d["scopes"]):
                            out.append("mobile:" + d["device_id"])
                elif t in ("desktop", "log", "mock") or t.startswith("mobile:"):
                    out.append(t)
                else:
                    raise GatewayError(f"unknown transport {t} (external transports are not enabled)")
        return list(dict.fromkeys(out))

    # -- push transports ---------------------------------------------------------------
    def _push(self, n: dict, target: str) -> None:
        try:
            if self.transport_failures.get(target, 0) > 0:
                self.transport_failures[target] -= 1
                raise OSError("simulated transport failure")
            if target == "desktop":
                if self.desktop_sink:
                    self.desktop_sink(n)
            elif target == "log":
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"at": utc_now(), **n}, ensure_ascii=False) + "\n")
            elif target == "mock":
                self.mock.append(n)
            self._set(n["id"], target, status="delivered", receipt_at=utc_now())
        except Exception as exc:
            row = self.store.one("SELECT attempts FROM gw_deliveries WHERE notification_id=? AND target=?", (n["id"], target))
            attempts = (row["attempts"] if row else 0) + 1
            status = "failed" if attempts >= 5 else "retry"
            self._set(n["id"], target, status=status, attempts=attempts, last_error=exc.__class__.__name__,
                      next_epoch=self.clock() + min(300, 2 ** attempts))

    def process(self) -> dict:
        """Retry failed push deliveries and expire stale mobile deliveries (offline queue TTL)."""
        now = self.clock()
        retried = 0
        for d in self.store.query("SELECT d.*, n.source, n.kind, n.priority, n.title, n.body, n.mission_id FROM gw_deliveries d"
                                  " JOIN gw_notifications n ON n.id=d.notification_id WHERE d.status='retry' AND d.next_epoch<=?",
                                  (now,)):
            n = {k: d[k] for k in ("source", "kind", "priority", "title", "body", "mission_id")} | {"id": d["notification_id"]}
            self._push(n, d["target"])
            retried += 1
        with self.store.tx() as db:
            cur = db.execute("UPDATE gw_deliveries SET status='expired', updated_at=? WHERE status IN ('queued','deferred') "
                             "AND notification_id IN (SELECT id FROM gw_notifications WHERE created_epoch<?)",
                             (utc_now(), now - self.ttl))
        return {"retried": retried, "expired": cur.rowcount}

    # -- mobile pull (offline queue + receipts) -----------------------------------------
    def pull_for_device(self, device_id: str, settings: dict, limit: int = 50) -> list[dict]:
        now = self.clock()
        sleeping = is_sleeping(settings, now)
        min_p = PRIORITIES.get((settings or {}).get("min_priority", "low"), 10)
        rows = self.store.query("SELECT d.id delivery_id, d.status, n.* FROM gw_deliveries d JOIN gw_notifications n "
                                "ON n.id=d.notification_id WHERE d.target=? AND (d.status IN ('queued','deferred') "
                                "OR (d.status='sent' AND d.next_epoch<=?)) ORDER BY n.id LIMIT ?",
                                ("mobile:" + device_id, now, limit * 2))
        out = []
        with self.store.tx() as db:
            for r in rows:
                p = PRIORITIES[r["priority"]]
                if p < min_p and r["priority"] != "critical":
                    db.execute("UPDATE gw_deliveries SET status='filtered', updated_at=? WHERE id=?", (utc_now(), r["delivery_id"]))
                    continue
                if sleeping and r["priority"] != "critical":
                    if r["status"] != "deferred":
                        db.execute("UPDATE gw_deliveries SET status='deferred', updated_at=? WHERE id=?",
                                   (utc_now(), r["delivery_id"]))
                    continue
                # at-least-once: re-offered after 60 s if the device never confirmed receipt
                db.execute("UPDATE gw_deliveries SET status='sent', attempts=attempts+1, next_epoch=?, updated_at=? WHERE id=?",
                           (now + 60, utc_now(), r["delivery_id"]))
                out.append({k: r[k] for k in ("delivery_id", "id", "source", "kind", "priority", "title", "body",
                                               "mission_id", "repeat_count", "created_at")})
                if len(out) >= limit:
                    break
        return out

    def receipt(self, device_id: str, delivery_id: int, status: str) -> dict:
        if status not in ("delivered", "acked"):
            raise GatewayError("invalid receipt status")
        with self.store.tx() as db:
            row = db.execute("SELECT * FROM gw_deliveries WHERE id=?", (delivery_id,)).fetchone()
            if not row or row["target"] != "mobile:" + device_id:
                raise GatewayError("unknown delivery")  # a device can only confirm its own deliveries
            if row["status"] not in ("sent", "delivered", "acked"):
                raise GatewayError("delivery not in a receivable state")
            if row["status"] == "acked" or (row["status"] == "delivered" and status == "delivered"):
                return {"delivery_id": delivery_id, "status": row["status"], "idempotent": True}  # at-least-once safe
            db.execute("UPDATE gw_deliveries SET status=?, receipt_at=?, updated_at=? WHERE id=?",
                       (status, utc_now(), utc_now(), delivery_id))
        return {"delivery_id": delivery_id, "status": status}

    # -- views ------------------------------------------------------------------------------
    def _set(self, nid: int, target: str, **fields) -> None:
        fields["updated_at"] = utc_now()
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.store.tx() as db:
            db.execute(f"UPDATE gw_deliveries SET {cols} WHERE notification_id=? AND target=?", (*fields.values(), nid, target))

    def history(self, limit: int = 100) -> list[dict]:
        return self.store.query("SELECT * FROM gw_notifications ORDER BY id DESC LIMIT ?", (limit,))

    def deliveries(self, notification_id: int | None = None, limit: int = 200) -> list[dict]:
        if notification_id is not None:
            return self.store.query("SELECT * FROM gw_deliveries WHERE notification_id=? ORDER BY id", (notification_id,))
        return self.store.query("SELECT * FROM gw_deliveries ORDER BY id DESC LIMIT ?", (limit,))

    def stats(self) -> dict:
        rows = self.store.query("SELECT status, COUNT(*) n FROM gw_deliveries GROUP BY status")
        return {r["status"]: r["n"] for r in rows}
