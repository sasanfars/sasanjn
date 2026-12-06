"""Module C: Archive Manager.

Never overwrites or deletes evidence:
- inbox originals are left in place (only recorded as processed);
- stored copies are created with O_EXCL under store/<sha[:2]>/<sha>/<name>;
- quarantined copies are created with O_EXCL under quarantine/<sha>/<name>;
- the index is append-only per (source_path, sha256).

Completion detection: a file is considered complete when it has no temporary
suffix, is older than `settle_seconds`, and its size/mtime were unchanged on
two consecutive scans.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import time
import zipfile
import zlib
from pathlib import Path

from .router import ROUTE_ORDER
from .security import audit_append, find_secrets, injection_flags, is_protected, redact
from .util import (CHUNK, SourceChangedError, copy_exclusive, epoch, hash_file, install_verified_copy, is_reparse_or_link,
                   is_within, path_has_reparse, safe_name, utc_now, write_exclusive)

TEMP_SUFFIXES = (".part", ".crdownload", ".tmp", ".download", ".partial", ".opdownload", "~")
DANGEROUS_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".vbs", ".js.lnk", ".lnk", ".hta", ".cpl", ".jar", ".reg"}
TEXT_EXT = {".txt", ".md", ".json", ".jsonl", ".csv", ".xml", ".log", ".py", ".ps1", ".sh", ".bat", ".yml",
            ".yaml", ".toml", ".ini", ".cfg", ".ts", ".js", ".html", ".tsv", ".sha256"}
MISSION_RE = re.compile(r"\bAQ-[A-Z0-9]+(?:-[A-Z0-9]+)*\b")
COPY_SUFFIX_RE = re.compile(r"\s*\(\d+\)(?=\.[^.]+$|$)")

# Agent-Memory V1.4 classifier groups are reused when the component is configured;
# this fallback mirrors its extension groups for standalone/mock operation.
FALLBACK_GROUPS = {
    "SOURCE_CODE": {".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".cpp", ".cs", ".java", ".ps1", ".sh", ".bat"},
    "ARCHIVE": {".zip", ".rar", ".7z", ".tar", ".gz"},
    "DOCUMENT": {".pdf", ".docx", ".doc", ".txt", ".md", ".pptx", ".xlsx"},
    "DATA": {".json", ".csv", ".xml", ".jsonl"},
    "DATABASE": {".sqlite", ".sqlite3", ".db"},
    "IMAGE": {".png", ".jpg", ".jpeg", ".svg", ".webp"},
    "INTEGRITY": {".sha256", ".sha512", ".md5"},
}


def identify(name: str, head_text: str = "") -> tuple[str | None, str | None]:
    """Return (mission_id, project) from file name, then content head."""
    for source in (name.upper(), head_text[:4096]):
        m = MISSION_RE.search(source)
        if m:
            mission = m.group(0)
            parts = mission.split("-")
            project = "-".join(parts[:2]) if len(parts) >= 2 else mission
            return mission, project
    return None, None


class Archive:
    def __init__(self, store, cfg: dict, resolve, classifier=None, events=None):
        a = cfg["archive"]
        self.cfg = cfg
        self.store = store
        self.inbox = resolve(a["inbox"])
        self.outbox = resolve(a["outbox"])
        self.vault = resolve(a["store"])
        self.quarantine_dir = resolve(a["quarantine"])
        self.settle = float(a["settle_seconds"])
        self.max_bytes = int(a["max_file_bytes"])
        self.scan_text_bytes = int(a["scan_text_bytes"])
        self.folder_map = a.get("folder_map", [])
        self.protected = cfg["security"].get("protected_paths", [])
        self.classifier = classifier
        self.events = events or (lambda *a, **k: None)
        for d in (self.inbox, self.outbox, self.vault, self.quarantine_dir):
            # RC2.1 (OPENCODE-RC1-003 / W-MAJOR-03): validate BEFORE creating anything and again
            # after; a junction/symlink anywhere in the chain could redirect evidence writes
            # outside the intended storage boundary. The resolved target is checked as well.
            self._check_dir_chain(d)
            d.mkdir(parents=True, exist_ok=True)
            self._check_dir_chain(d)
            if is_protected(d, self.protected) or is_protected(os.path.realpath(d), self.protected):
                raise RuntimeError(f"archive directory is protected: {d}")

    @staticmethod
    def _check_dir_chain(d: Path) -> None:
        if path_has_reparse(d, stop=None):
            raise RuntimeError(f"archive directory or one of its parents is a link/junction/reparse point: {d}"
                               " - configure the real (non-linked) path")

    # -- classification ----------------------------------------------------
    def classify(self, name: str) -> str:
        if self.classifier:
            try:
                result = self.classifier(name)
                if isinstance(result, dict):
                    return str(result.get("group") or result.get("category") or result.get("classification") or "OTHER")
                return str(result)
            except Exception:
                pass
        ext = Path(name).suffix.lower()
        for group, exts in FALLBACK_GROUPS.items():
            if ext in exts:
                return group
        return "OTHER"

    def map_folder(self, mission_id: str | None, project: str | None, name: str) -> dict:
        for rule in self.folder_map:
            pattern = rule.get("pattern", "")
            target = " ".join(filter(None, [mission_id, project, name]))
            if pattern and re.search(pattern, target):
                return {"drive_folder_id": rule.get("drive_folder_id"), "subdir": rule.get("subdir", "mapped")}
        return {"drive_folder_id": None, "subdir": project or "unsorted"}

    # -- inbox scanning -------------------------------------------------------
    def scan_inbox(self, submitter: str = "inbox", now: float | None = None) -> list[dict]:
        now = now if now is not None else epoch()
        results = []
        for path in sorted(self.inbox.rglob("*")):
            try:
                if is_reparse_or_link(path):
                    results.append(self._quarantine_path(path, ["link-or-reparse-point"], submitter))
                    continue
                if not path.is_file():
                    continue
                name = path.name
                if name.lower().endswith(TEMP_SUFFIXES) or name.startswith(".~"):
                    continue
                st = path.stat()
                key = str(path)
                with self.store.tx() as db:
                    row = db.execute("SELECT * FROM inbox_watch WHERE path=?", (key,)).fetchone()
                    if row is None:
                        db.execute("INSERT INTO inbox_watch (path,size,mtime,stable_count) VALUES (?,?,?,0)",
                                   (key, st.st_size, st.st_mtime))
                        continue
                    if row["processed"] and row["size"] == st.st_size and row["mtime"] == st.st_mtime:
                        continue
                    if row["size"] != st.st_size or row["mtime"] != st.st_mtime:
                        db.execute("UPDATE inbox_watch SET size=?, mtime=?, stable_count=0, processed=0 WHERE path=?",
                                   (st.st_size, st.st_mtime, key))
                        continue
                    if now - st.st_mtime < self.settle:
                        db.execute("UPDATE inbox_watch SET stable_count=stable_count+1 WHERE path=?", (key,))
                        continue
                result = self.ingest(path, submitter=submitter)
                with self.store.tx() as db:
                    db.execute("UPDATE inbox_watch SET processed=1, processed_sha256=? WHERE path=?",
                               (result.get("sha256"), key))
                results.append(result)
            except (OSError, RuntimeError) as exc:  # RC2.3: RuntimeError (source changed) no longer aborts tick()
                results.append({"path": str(path), "status": "error", "error": exc.__class__.__name__})
        return results

    # -- ingestion ----------------------------------------------------------
    def ingest(self, path: Path, submitter: str = "operator", mission_hint: str | None = None) -> dict:
        path = Path(path)
        reasons = []
        # RC2.1 (OPENCODE-RC1-002 / W-MAJOR-02): RC1/RC2 used stop=path for sources outside
        # the inbox, so an ancestor junction was never inspected. Inside the inbox the chain is
        # checked up to the inbox (whose own ancestors are validated at startup); outside it,
        # up to the filesystem root. Links are reported, never resolved away first.
        stop = self.inbox if is_within(path, self.inbox) else None
        if path_has_reparse(path, stop=stop):
            reasons.append("link-or-reparse-point")
        if is_protected(path, self.protected):
            reasons.append("protected-path")
        if reasons:
            return self._quarantine_path(path, reasons, submitter)
        sha, md5, size = hash_file(path)
        name = safe_name(path.name)
        ext = Path(name).suffix.lower()
        head = ""
        flags: list[str] = []
        if size == 0:
            reasons.append("empty-file")
        if size > self.max_bytes:
            reasons.append("too-large")
        lowered = name.lower()
        if ext in DANGEROUS_EXT or any(lowered.endswith(e) for e in DANGEROUS_EXT):
            reasons.append("dangerous-extension")
        if re.search(r"\.(pdf|docx?|txt|md|jpg|png|zip)\.(exe|scr|bat|cmd|js|vbs|ps1|lnk)$", lowered):
            reasons.append("double-extension")
        if ext in TEXT_EXT and 0 < size <= self.scan_text_bytes:
            head = path.read_bytes().decode("utf-8", errors="replace")
            secrets = find_secrets(head)
            if secrets:
                reasons.append("secret-detected:" + ",".join(sorted({s["type"] for s in secrets})))
            flags = injection_flags(head)
        if ext == ".zip" and "too-large" not in reasons:
            reasons += self._zip_risks(path)
        mission_id, project = identify(name, head)
        mission_id = mission_hint or mission_id
        classification = self.classify(name)
        if reasons:
            return self._quarantine(path, name, sha, md5, size, reasons, submitter, mission_id, project, classification, flags)
        version_key = f"{project or 'unsorted'}/{COPY_SUFFIX_RE.sub('', name).lower()}"
        with self.store.tx() as db:
            existing = db.execute("SELECT * FROM archive_items WHERE source_path=? AND sha256=?", (str(path), sha)).fetchone()
            if existing:
                return dict(existing) | {"status": existing["status"], "already_indexed": True}
            dup = db.execute("SELECT store_path FROM archive_items WHERE sha256=? AND status IN ('stored','duplicate') LIMIT 1",
                             (sha,)).fetchone()
            prior_versions = db.execute(
                "SELECT DISTINCT sha256 FROM archive_items WHERE version_key=? AND status='stored'", (version_key,)).fetchall()
        if dup:
            status, store_path, version = "duplicate", dup["store_path"], None
        else:
            dest = self.vault / sha[:2] / sha / name
            # RC2.3: RC2.2 raised "store integrity violation" forever for a partial/corrupt object left
            # at the content-addressed name (e.g. an interrupted RC2.2 copy) and copied a CHANGED source
            # into place before checking it. Now: verified temp copy + atomic exclusive install; a
            # mismatching existing object is preserved (moved, never deleted) and recorded.
            try:
                placed = install_verified_copy(path, dest, sha, 0o444, self.vault / ".integrity-preserved")
            except SourceChangedError:
                raise RuntimeError("source changed during ingestion") from None
            if placed["preserved"]:
                self._record_preserved("vault", name, sha, placed["preserved"])
            status, store_path = "stored", str(dest)
            version = len(prior_versions) + 1
        with self.store.tx() as db:
            db.execute(
                "INSERT INTO archive_items (name, source_path, sha256, md5, size, mission_id, project, classification,"
                " version_key, version, status, store_path, reasons, untrusted_flags, submitter, received_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (name, str(path), sha, md5, size, mission_id, project, classification, version_key, version, status,
                 store_path, "[]", json.dumps(flags), submitter, utc_now()))
            audit_append(db, submitter, "archive." + status, name, {"sha256": sha, "size": size, "mission": mission_id})
            if flags:
                db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                           ("untrusted-content-flags", "warning", json.dumps({"name": name, "flags": flags}), utc_now()))
        self.events("file-received", f"{name} ({status})", mission_id)
        return {"name": name, "sha256": sha, "md5": md5, "size": size, "status": status, "store_path": store_path,
                "mission_id": mission_id, "project": project, "classification": classification, "version": version,
                "untrusted_flags": flags, "folder": self.map_folder(mission_id, project, name)}

    def _zip_risks(self, path: Path) -> list[str]:
        risks = []
        try:
            with zipfile.ZipFile(path) as zf:
                total = 0
                for info in zf.infolist():
                    n = info.filename.replace("\\", "/")
                    if n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"):
                        risks.append("zip-path-traversal")
                        break
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        risks.append("zip-symlink-entry")
                        break
                    total += info.file_size
                compressed = max(1, path.stat().st_size)
                if total > 2_000_000_000 or total / compressed > 200:
                    risks.append("zip-bomb-ratio")
                if not risks:
                    risks += self._zip_payload_risks(zf)
        except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, OSError, ValueError):
            risks.append("corrupt-zip")
        return risks

    def _zip_payload_risks(self, zf: zipfile.ZipFile) -> list[str]:
        """RC2.1 (OPENCODE-RC1-008 / W-MAJOR-08): read every member to verify its CRC.

        Runs only after the metadata checks above passed (declared total <= 2 GB and ratio
        <= 200), streams in 1 MiB blocks (bounded memory) and stops at the first problem.
        zipfile itself raises BadZipFile on a CRC mismatch and refuses to return more than
        the declared size; the byte count is re-checked here anyway. Members that cannot be
        verified (encrypted / unsupported compression) are quarantined, not stored."""
        for info in zf.infolist():
            if info.is_dir():
                continue
            if info.flag_bits & 0x1:
                return ["zip-encrypted-member-unverifiable"]
            read = 0
            try:
                with zf.open(info) as member:
                    while True:
                        block = member.read(CHUNK)
                        if not block:
                            break
                        read += len(block)
                        if read > info.file_size:
                            return ["zip-member-size-mismatch"]
            except NotImplementedError:
                return ["zip-unsupported-compression"]
            except (zipfile.BadZipFile, EOFError, zlib.error, OSError, RuntimeError):
                return ["zip-member-crc-or-payload-corrupt"]
            if read != info.file_size:
                return ["zip-member-size-mismatch"]
        return []

    def _quarantine_path(self, path: Path, reasons: list[str], submitter: str) -> dict:
        """Record a link/protected path without following or reading it."""
        name = safe_name(path.name)
        with self.store.tx() as db:
            exists = db.execute("SELECT id FROM archive_items WHERE source_path=? AND sha256='-'", (str(path),)).fetchone()
            if not exists:
                db.execute(
                    "INSERT INTO archive_items (name, source_path, sha256, md5, size, status, reasons, submitter, received_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (name, str(path), "-", "-", 0, "quarantined", json.dumps(reasons), submitter, utc_now()))
                db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                           ("quarantine", "high", json.dumps({"name": name, "reasons": reasons}), utc_now()))
                audit_append(db, submitter, "archive.quarantine", name, {"reasons": reasons, "copied": False})
        return {"name": name, "status": "quarantined", "reasons": reasons, "copied": False}

    def _quarantine(self, path, name, sha, md5, size, reasons, submitter, mission_id, project, classification, flags):
        dest = self.quarantine_dir / sha / name
        # RC2.3 (NB-1 / OC D3a): RC2.2 skipped the copy whenever dest EXISTED and indexed the submitted
        # sha with store_path=dest without hashing dest, so stale/corrupt/partial bytes were indexed as
        # the submitted evidence. Invariant: the indexed sha256 is the hash of the bytes at store_path.
        stored = False
        if "too-large" not in reasons:
            try:
                placed = install_verified_copy(path, dest, sha, 0o400, self.quarantine_dir / ".integrity-preserved")
            except SourceChangedError:
                raise RuntimeError("source changed during ingestion") from None
            stored = placed["sha256"] == sha
            if placed["preserved"]:
                self._record_preserved("quarantine", name, sha, placed["preserved"])
        with self.store.tx() as db:
            existing = db.execute("SELECT id FROM archive_items WHERE source_path=? AND sha256=?", (str(path), sha)).fetchone()
            if not existing:
                db.execute(
                    "INSERT INTO archive_items (name, source_path, sha256, md5, size, mission_id, project, classification,"
                    " status, store_path, reasons, untrusted_flags, submitter, received_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (name, str(path), sha, md5, size, mission_id, project, classification, "quarantined",
                     str(dest) if stored else None, json.dumps(reasons), json.dumps(flags), submitter, utc_now()))
                db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                           ("quarantine", "high", json.dumps({"name": name, "sha256": sha, "reasons": reasons}), utc_now()))
                audit_append(db, submitter, "archive.quarantine", name, {"sha256": sha, "reasons": reasons})
        self.events("error", f"quarantined {name}: {', '.join(reasons)}", mission_id)
        return {"name": name, "sha256": sha, "size": size, "status": "quarantined", "reasons": reasons,
                "mission_id": mission_id}

    def _record_preserved(self, area: str, name: str, sha: str, preserved: dict) -> None:
        """RC2.3: an existing content-addressed object did not match its address; it was moved aside
        (evidence preserved) and the verified bytes installed. Recorded, never silent."""
        detail = {"area": area, "name": name, "expected_sha256": sha, "found_sha256": preserved.get("found_sha256"),
                  "preserved_at": preserved.get("moved_to")}
        with self.store.tx() as db:
            db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                       ("archive", f"{area}-object-mismatch", sha, "preserve-and-replace", "replaced-verified", utc_now()))
            db.execute("INSERT INTO security_events (kind, severity, detail, at) VALUES (?,?,?,?)",
                       (f"{area}-object-mismatch", "high", json.dumps(detail), utc_now()))
            audit_append(db, "system", f"archive.{area}.preserved", name, detail)
        self.events("error", f"{area} object for {name} did not match its hash; preserved and replaced", None)

    # -- outbox -----------------------------------------------------------------
    def prepare_outbox(self, mission_id: str, item_shas: list[str], note: str = "") -> dict:
        """Create a new, versioned outbox package with SHA256SUMS. Never reuses a directory."""
        if not MISSION_RE.fullmatch(mission_id or ""):
            raise ValueError("invalid mission id")
        items = []
        for sha in item_shas:
            row = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (sha,))
            if not row:
                raise ValueError("item not stored or quarantined: " + sha[:12])
            items.append(row)
        n = 1
        while (self.outbox / mission_id / f"pkg-{n:03d}").exists():
            n += 1
        pkg = self.outbox / mission_id / f"pkg-{n:03d}"
        lines = []
        for row in items:
            try:  # RC2.3: verified before it receives its name (RC2.2 left wrong bytes in the package)
                got, _ = copy_exclusive(Path(row["store_path"]), pkg / row["name"], 0o444, expected_sha256=row["sha256"])
            except SourceChangedError:
                raise RuntimeError("stored copy failed verification") from None
            lines.append(f"{got}  {row['name']}")
        write_exclusive(pkg / "SHA256SUMS.txt", ("\n".join(lines) + "\n").encode())
        write_exclusive(pkg / "PACKAGE.json", json.dumps({"mission_id": mission_id, "created": utc_now(), "note": note,
                                                           "files": len(items), "untrusted": True}, indent=2).encode())
        with self.store.tx() as db:
            audit_append(db, "operator", "outbox.prepare", mission_id, {"package": pkg.name, "files": len(items)})
        return {"package": str(pkg), "files": len(items)}

    def items(self, limit: int = 200) -> list[dict]:
        return self.store.query("SELECT * FROM archive_items ORDER BY id DESC LIMIT ?", (limit,))


# --- transfers ------------------------------------------------------------------


class UploadError(Exception):
    pass


def place_verified(target: Path, data: bytes, mode: int, quarantine_dir: Path) -> dict:
    """RC2.2 (OC-RC2-003): content-verified, atomic object placement.

    RC2/RC2.1 skipped the write whenever the deterministic target already EXISTED, so a proven
    corrupt existing object was never rewritten and every retry read the same bad bytes.
    Invariant now: existence is not integrity. An existing object is hashed; identical bytes are
    left untouched (idempotent, no duplicate); different bytes (or a link / non-regular file)
    are MOVED to a quarantine directory (evidence preserved, never deleted) and the correct bytes
    are written to a temp file in the same directory and atomically renamed into place."""
    expected = hashlib.sha256(data).hexdigest()
    repaired = None
    if target.is_symlink() or target.exists():
        if not target.is_symlink() and target.is_file() and hash_file(target)[0] == expected:
            return {"written": False, "sha256": expected}
        actual = "not-a-regular-file"
        if not target.is_symlink() and target.is_file():
            actual = hash_file(target)[0]
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        q = quarantine_dir / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}-{target.name}"
        os.replace(target, q)  # rename, not delete: corrupt bytes stay available as evidence
        repaired = {"quarantined": str(q), "corrupt_sha256": actual}
    tmp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    try:
        write_exclusive(tmp, data, 0o600)
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                os.chmod(tmp, 0o600)
                tmp.unlink()
            except OSError:
                pass
    return {"written": True, "sha256": expected, "repaired": repaired}


class MockDriveUploader:
    """Local stand-in for Drive used in mock validation. Supports fault injection.

    Scope note: this is the shipped LOCAL MOCK only. Its repair behaviour (RC2.2) is not evidence
    for any real Google Drive / GitHub / API uploader, none of which is implemented or tested."""

    kind = "mock"

    def __init__(self, remote_dir: Path):
        self.remote = Path(remote_dir)
        self.remote.mkdir(parents=True, exist_ok=True)
        # sibling (not inside the remote tree): cannot collide with any destination name
        self.quarantine = self.remote.with_name(self.remote.name + "-quarantine")
        self.fail_next = 0
        self.corrupt_next = 0

    def upload(self, local: Path, name: str, destination: str) -> dict:
        if self.fail_next > 0:
            self.fail_next -= 1
            raise UploadError("simulated transient failure")
        sha, md5, size = hash_file(local)
        remote_id = "mock-" + sha[:24]
        target = self.remote / safe_name(destination or "root") / remote_id / name
        data = local.read_bytes()
        if hashlib.sha256(data).hexdigest() != sha:
            raise UploadError("local file changed during upload")
        if self.corrupt_next > 0:  # fault injection: corruption in transit (the stored copy is wrong)
            self.corrupt_next -= 1
            data = data[:-1] + bytes([data[-1] ^ 1]) if data else b"x"
        target.parent.mkdir(parents=True, exist_ok=True)
        res = place_verified(target, data, 0o444, self.quarantine)
        out = {"remote_id": remote_id}
        if res.get("repaired"):
            out["repaired"] = res["repaired"]
        return out

    def find_by_sha256(self, sha: str, destination: str) -> dict | None:
        """Readback-first support for recovery: does the remote already hold these bytes?"""
        d = self.remote / safe_name(destination or "root") / ("mock-" + sha[:24])
        if d.is_dir():
            for f in d.iterdir():
                # RC2.2: ignore place_verified temp files left by an interrupted write
                if f.name.startswith(".") and f.name.endswith(".tmp"):
                    continue
                if f.is_file() and not f.is_symlink() and hash_file(f)[0] == sha:
                    return {"remote_id": d.name, "name": f.name}
        return None

    def readback(self, remote_id: str, name: str, destination: str) -> dict:
        target = self.remote / safe_name(destination or "root") / remote_id / name
        if not target.exists():
            raise UploadError("remote object missing")
        sha, md5, size = hash_file(target)
        return {"md5": md5, "size": size, "sha256": sha}


class ManualUploader:
    """Writes an owner-facing upload manifest; readback is entered by the operator."""

    kind = "manual"

    def __init__(self, manifest_dir: Path):
        self.dir = Path(manifest_dir)
        self.dir.mkdir(parents=True, exist_ok=True)

    def upload(self, local: Path, name: str, destination: str) -> dict:
        sha, md5, size = hash_file(local)
        manifest = self.dir / f"{sha[:16]}-{safe_name(name)}.upload.json"
        # RC2.2 (same pattern as OC-RC2-003): an existing manifest is verified, not trusted by existence.
        place_verified(manifest, json.dumps({"file": str(local), "name": name, "destination_folder": destination,
                                             "sha256": sha, "md5": md5, "size": size,
                                             "instructions": "Upload, then record remote id + md5 via the UI."},
                                            indent=2).encode(), 0o600, self.dir.with_name(self.dir.name + "-quarantine"))
        raise UploadError("manual-pending")

    def readback(self, remote_id, name, destination):
        raise UploadError("manual-readback-required")


# RC2.1 (OPENCODE-RC1-005 / W-MAJOR-05): explicit route allowlist (the router's ROUTE_ORDER).
# Only routes that stay on this machine or are human-executed skip the approval; every other
# known route needs an explicit operator approval; unknown routes are refused.
TRANSFER_ROUTES = set(ROUTE_ORDER)
LOCAL_ROUTES = {"local-fs", "mcp-stdio", "uaf-queue", "manual"}


class Transfers:
    def __init__(self, store, cfg: dict, uploader, approvals, events=None, clock=time.time, permissions=None):
        self.store = store
        self.cfg = cfg["transfers"]
        self.uploader = uploader
        self.approvals = approvals
        self.events = events or (lambda *a, **k: None)
        self.clock = clock
        self.permissions = permissions

    def _approval_params(self, item_sha: str, route: str, destination: str, name: str) -> dict:
        return {"sha256": item_sha, "route": route, "destination": destination, "name": name}

    def request(self, item_sha: str, route: str, destination: str, actor: str) -> dict:
        # RC2.1 (OPENCODE-RC1-006 / W-MAJOR-06): the component boundary enforces transfer.request
        # itself (fail closed without a permissions object); RC1/RC2 relied on the HTTP router.
        if self.permissions is None or not self.permissions.allowed(actor, "transfer.request"):
            raise PermissionError("not permitted: transfer.request")
        if not isinstance(route, str) or route not in TRANSFER_ROUTES:
            raise ValueError(f"unknown transfer route: {str(route)[:40]!r}")
        if not isinstance(destination, str) or not destination.strip() or len(destination) > 2000:
            raise ValueError("invalid destination")
        row = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (item_sha,))
        if not row:
            raise ValueError("only stored (non-quarantined) items can be transferred")
        existing = self.store.one("SELECT * FROM transfers WHERE item_sha256=? AND route=? AND destination=?",
                                  (item_sha, route, destination))
        if existing:  # idempotent: no second (dangling) approval for the same transfer
            return existing | {"idempotent": True}
        approval_id = None
        state = "pending"
        if route not in LOCAL_ROUTES:
            approval_id = self.approvals.request("transfer.external",
                                                 self._approval_params(item_sha, route, destination, row["name"]), actor)
            state = "awaiting-approval"
        with self.store.tx() as db:
            existing = db.execute("SELECT * FROM transfers WHERE item_sha256=? AND route=? AND destination=?",
                                  (item_sha, route, destination)).fetchone()
            if existing:
                return dict(existing) | {"idempotent": True}
            db.execute("INSERT INTO transfers (item_sha256, item_name, route, destination, state, approval_id, created_at,"
                       " updated_at) VALUES (?,?,?,?,?,?,?,?)",
                       (item_sha, row["name"], route, destination, state, approval_id, utc_now(), utc_now()))
            audit_append(db, actor, "transfer.request", row["name"], {"route": route, "destination": destination})
        return self.store.one("SELECT * FROM transfers WHERE item_sha256=? AND route=? AND destination=?",
                              (item_sha, route, destination))

    def process(self) -> list[dict]:
        out = []
        now = self.clock()
        for t in self.store.query("SELECT * FROM transfers WHERE state IN ('pending','awaiting-approval','retry')"
                                  " ORDER BY id"):
            if t["state"] == "awaiting-approval":
                decision = self.approvals.status(t["approval_id"])
                if decision == "approved":
                    if not self._consume_approval(t):
                        continue
                    t["state"] = "pending"
                elif decision == "denied":
                    self._set(t["id"], state="denied")
                    continue
                else:
                    continue
            if t["next_attempt_at"] > now:
                continue
            try:
                out.append(self._attempt(t))
            except Exception as exc:  # RC2.3 (OC D3b): one row can never escape process() and block the queue
                out.append(self._internal_failure(t, exc))
        return out

    def _internal_failure(self, t: dict, exc: Exception) -> dict:
        """Unexpected error inside an attempt. Before the upload started the row is retried with
        backoff; once it was 'in-progress' the remote outcome is UNKNOWN -> readback-first recovery."""
        msg = f"internal:{exc.__class__.__name__}"
        cur = self.store.one("SELECT state, attempts FROM transfers WHERE id=?", (t["id"],)) or {}
        if cur.get("state") == "in-progress":
            self._set(t["id"], state="unknown", error=msg)
            return {"id": t["id"], "state": "unknown", "error": msg}
        return self._local_failure(t, msg, permanent=False)

    def _local_failure(self, t: dict, msg: str, permanent: bool) -> dict:
        """RC2.3 (OC D3b): local preflight failures are durable, diagnosable attempt outcomes.
        Never 'verified' without verified evidence; never left 'pending' with attempts 0 / error NULL."""
        attempts = int(t["attempts"]) + 1
        if permanent or attempts >= int(self.cfg["max_attempts"]):
            self._set(t["id"], state="failed", error=msg, attempts=attempts)
            with self.store.tx() as db:
                db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                           ("transfer", "local-store-unavailable", str(t["id"]), "mark-failed",
                            "operator-requeue-after-restore", utc_now()))
                audit_append(db, "system", "transfer.local_failure", t["item_name"], {"id": t["id"], "error": msg,
                                                                                     "attempts": attempts})
            self.events("error", f"transfer failed: {t['item_name']} ({msg})", None)
            return {"id": t["id"], "state": "failed", "error": msg, "attempts": attempts}
        delay = float(self.cfg["base_backoff_seconds"]) * (2 ** (attempts - 1))
        self._set(t["id"], state="retry", error=msg, attempts=attempts, next_attempt_at=self.clock() + delay)
        return {"id": t["id"], "state": "retry", "error": msg, "retry_in": delay, "attempts": attempts}

    def _consume_approval(self, t: dict) -> bool:
        """RC2.1 (OPENCODE-RC1-004 / W-MAJOR-04): consume the single-use approval atomically
        with the awaiting-approval -> pending transition, bound to the immutable transfer
        parameters. Retries / readback-first recovery of THIS transfer row reuse that one
        consumption; any other (sha, route, destination) is a different row + approval."""
        expected = redact(json.dumps(self._approval_params(t["item_sha256"], t["route"], t["destination"],
                                                           t["item_name"]), sort_keys=True))
        with self.store.tx() as db:
            cur = db.execute("SELECT state FROM transfers WHERE id=?", (t["id"],)).fetchone()
            if not cur or cur["state"] != "awaiting-approval":
                return False
            ap = db.execute("SELECT * FROM approvals WHERE id=?", (t["approval_id"],)).fetchone()
            reason = None
            if not ap or ap["action"] != "transfer.external" or ap["state"] != "approved":
                reason = "approval not valid for transfer.external"
            elif ap["consumed"]:
                reason = "approval already consumed"
            elif ap["params"] != expected:
                reason = "approval parameters do not match the transfer"
            if reason:
                db.execute("UPDATE transfers SET state='failed', error=?, updated_at=? WHERE id=?",
                           (reason, utc_now(), t["id"]))
                audit_append(db, "system", "transfer.approval_rejected", t["item_name"], {"id": t["id"], "reason": reason})
                return False
            db.execute("UPDATE approvals SET consumed=1 WHERE id=?", (t["approval_id"],))
            db.execute("UPDATE transfers SET state='pending', updated_at=? WHERE id=?", (utc_now(), t["id"]))
            audit_append(db, "system", "approval.consume", "transfer.external",
                         {"id": t["approval_id"], "transfer": t["id"]})
        return True

    def _attempt(self, t: dict) -> dict:
        item = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (t["item_sha256"],))
        if not item or not item["store_path"]:  # RC2.3: was a TypeError escaping process()
            return self._local_failure(t, "local store item missing", permanent=True)
        local = Path(item["store_path"])
        try:  # RC2.3 (OC D3b): RC2.2 ran this preflight outside any handler -> FileNotFoundError escaped
            local_sha, local_md5, local_size = hash_file(local)
        except FileNotFoundError:
            return self._local_failure(t, "local store missing", permanent=True)
        except OSError as exc:  # sharing violation / AV scan / permission: transient, bounded by max_attempts
            return self._local_failure(t, f"local store unreadable: {exc.__class__.__name__}", permanent=False)
        if local_sha != t["item_sha256"]:
            self._set(t["id"], state="failed", error="local store integrity mismatch")
            return {"id": t["id"], "state": "failed"}
        self._set(t["id"], state="in-progress", attempts=t["attempts"] + 1)
        try:
            remote = self.uploader.upload(local, t["item_name"], t["destination"])
            if remote.get("repaired"):
                self._record_repair(t, remote["repaired"])
            rb = self.uploader.readback(remote["remote_id"], t["item_name"], t["destination"])
            ok = rb["md5"] == local_md5 and int(rb["size"]) == local_size and rb.get("sha256", local_sha) == local_sha
            if not ok:
                raise UploadError("readback mismatch")
            self._set(t["id"], state="verified", remote_id=remote["remote_id"], remote_md5=rb["md5"],
                      remote_size=int(rb["size"]), readback=json.dumps(rb), error=None)
            self.events("archive-verified", f"{t['item_name']} verified at {t['destination']}", None)
            return {"id": t["id"], "state": "verified", "remote_id": remote["remote_id"]}
        except (UploadError, OSError) as exc:
            # RC2.2 Review 2 (R2-F1): an I/O error while writing/replacing the object (interrupted rename,
            # read-only destination, full disk) is a failed ATTEMPT (retry/failed), never an exception that
            # escapes process() and leaves the row 'in-progress'.
            msg = str(exc) if isinstance(exc, UploadError) else f"remote write error: {exc.__class__.__name__}"
            if msg == "manual-pending":
                self._set(t["id"], state="manual-pending", error=None)
                return {"id": t["id"], "state": "manual-pending"}
            attempts = t["attempts"] + 1
            if attempts >= int(self.cfg["max_attempts"]):
                self._set(t["id"], state="failed", error=msg)
                self.events("error", f"transfer failed: {t['item_name']} ({msg})", None)
                return {"id": t["id"], "state": "failed", "error": msg}
            delay = float(self.cfg["base_backoff_seconds"]) * (2 ** (attempts - 1))
            self._set(t["id"], state="retry", error=msg, next_attempt_at=self.clock() + delay)
            return {"id": t["id"], "state": "retry", "error": msg, "retry_in": delay}

    def _record_repair(self, t: dict, repaired: dict) -> None:
        with self.store.tx() as db:
            db.execute("INSERT INTO recovery_events (trigger, kind, target, action, outcome, at) VALUES (?,?,?,?,?,?)",
                       ("transfer", "remote-object-mismatch", str(t["id"]), "quarantine-and-replace",
                        "replaced-pending-readback", utc_now()))
            audit_append(db, "system", "transfer.remote_replaced", t["item_name"],
                         {"id": t["id"], "corrupt_sha256": repaired.get("corrupt_sha256"),
                          "quarantined": repaired.get("quarantined")})
        self.events("error", f"remote copy of {t['item_name']} did not match; quarantined and replaced (verifying)", None)

    # RC2.2: failed transfers were terminal with no supported retry (request() is idempotent and
    # returns the failed row). Requeue is an explicit operator action; failures that must not be
    # retried blindly (local tamper, approval rejection) stay failed.
    REQUEUE_BLOCKED = ("local store integrity mismatch", "approval")

    def requeue(self, transfer_id: int, actor: str) -> dict:
        if self.permissions is None or not self.permissions.allowed(actor, "transfer.request"):
            raise PermissionError("not permitted: transfer.request")
        t = self.store.one("SELECT * FROM transfers WHERE id=?", (transfer_id,))
        if not t or t["state"] != "failed":
            raise ValueError("only failed transfers can be requeued")
        if (t["error"] or "").startswith(self.REQUEUE_BLOCKED):
            raise ValueError(f"transfer failure is not requeueable: {t['error']}")
        approval_id, state = None, "retry"
        if t["route"] not in LOCAL_ROUTES:  # a new external send needs a new, single-use approval
            approval_id = self.approvals.request("transfer.external", self._approval_params(
                t["item_sha256"], t["route"], t["destination"], t["item_name"]), actor)
            state = "awaiting-approval"
        with self.store.tx() as db:
            cur = db.execute("UPDATE transfers SET state=?, attempts=0, next_attempt_at=0, error=NULL,"
                             " approval_id=COALESCE(?, approval_id), updated_at=? WHERE id=? AND state='failed'",
                             (state, approval_id, utc_now(), transfer_id))
            if cur.rowcount != 1:
                raise ValueError("transfer changed concurrently")
            audit_append(db, actor, "transfer.requeue", t["item_name"],
                         {"id": transfer_id, "previous_error": t["error"], "state": state})
        return self.store.one("SELECT * FROM transfers WHERE id=?", (transfer_id,))

    def record_manual_readback(self, transfer_id: int, remote_id: str, remote_md5: str, remote_size: int, actor: str) -> dict:
        t = self.store.one("SELECT * FROM transfers WHERE id=?", (transfer_id,))
        if not t or t["state"] not in ("manual-pending", "unknown"):
            raise ValueError("transfer is not awaiting manual readback")
        item = self.store.one("SELECT * FROM archive_items WHERE sha256=? AND status='stored'", (t["item_sha256"],))
        ok = remote_md5.lower() == item["md5"] and int(remote_size) == item["size"]
        self._set(transfer_id, state="verified" if ok else "failed", remote_id=remote_id, remote_md5=remote_md5.lower(),
                  remote_size=int(remote_size), readback=json.dumps({"entered_by": actor, "md5_match": ok}),
                  error=None if ok else "manual readback mismatch")
        with self.store.tx() as db:
            audit_append(db, actor, "transfer.manual_readback", t["item_name"], {"ok": ok, "remote_id": remote_id})
        return self.store.one("SELECT * FROM transfers WHERE id=?", (transfer_id,))

    def recover(self) -> int:
        """After an unclean shutdown, in-progress attempts have an UNKNOWN outcome.

        RC2 fix (ARENA-RC2-001): RC1 re-queued them for upload directly. They are now
        marked 'unknown' and module Q performs readback-first (verify an existing remote
        copy before any re-upload; manual routes require a human readback)."""
        with self.store.tx() as db:
            cur = db.execute("UPDATE transfers SET state='unknown', updated_at=? WHERE state='in-progress'", (utc_now(),))
            return cur.rowcount

    def _set(self, tid: int, **fields):
        fields["updated_at"] = utc_now()
        cols = ", ".join(f"{k}=?" for k in fields)
        with self.store.tx() as db:
            db.execute(f"UPDATE transfers SET {cols} WHERE id=?", (*fields.values(), tid))

    def list(self) -> list[dict]:
        return self.store.query("SELECT * FROM transfers ORDER BY id DESC LIMIT 200")
