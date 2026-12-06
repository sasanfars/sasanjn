"""Small, dependency-free helpers shared by all modules."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

IS_WINDOWS = os.name == "nt"
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
CHUNK = 1024 * 1024


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def epoch() -> float:
    return time.time()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: Path) -> tuple[str, str, int]:
    """Return (sha256, md5, size) of a regular file, streaming."""
    s, m, n = hashlib.sha256(), hashlib.md5(), 0
    with open(path, "rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            s.update(block)
            m.update(block)
            n += len(block)
    return s.hexdigest(), m.hexdigest(), n


def canonical_json(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def is_reparse_or_link(path: Path) -> bool:
    """True for symlinks, Windows junctions and other reparse points."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def path_has_reparse(path: Path, stop: Path | None = None) -> bool:
    """Check the path and every parent up to `stop` for links/reparse points."""
    path = Path(os.path.abspath(path))
    stop = Path(os.path.abspath(stop)) if stop else None
    current = path
    while True:
        if is_reparse_or_link(current):
            return True
        if stop is not None and current == stop:
            return False
        parent = current.parent
        if parent == current:
            return False
        current = parent


def norm(path) -> str:
    p = os.path.normcase(os.path.abspath(str(path)))
    return p.rstrip("\\/") or p


def is_within(path, root) -> bool:
    p, r = norm(path), norm(root)
    return p == r or p.startswith(r + os.sep)


def _fsync_dir(directory: Path) -> None:
    """POSIX: make a completed rename/link durable. Windows has no directory fsync (NTFS journals it)."""
    if IS_WINDOWS:
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _install_exclusive(tmp: Path, dst: Path) -> None:
    """Atomically give the completed temp file its final name WITHOUT ever replacing an existing file.
    POSIX: link() fails with EEXIST; Windows: rename() fails with FileExistsError. A reader therefore
    sees either no file or the complete, fsynced file - never a partial one (RC2.3)."""
    if IS_WINDOWS:
        os.rename(tmp, dst)
    else:
        try:
            os.link(tmp, dst)
        except FileExistsError:
            raise
        except OSError:  # filesystem without hard links (FAT/exFAT/some FUSE): checked rename fallback
            if os.path.lexists(dst):
                raise FileExistsError(str(dst)) from None
            os.rename(tmp, dst)
        else:
            os.unlink(tmp)
    _fsync_dir(dst.parent)


def _temp_name(dst: Path) -> Path:
    import secrets as _secrets
    return dst.with_name(f".{dst.name}.{_secrets.token_hex(6)}.tmp")


def _discard(tmp: Path) -> None:
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    try:
        os.unlink(tmp)
    except OSError:
        pass


def write_exclusive(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Create a new file; never overwrite an existing one.

    RC2.3: RC2.2 created the FINAL name first and wrote into it, so a crash / power loss / full disk
    between create and write left an empty or partial file under the final name (the root of
    ARENA-RC2-004's empty operator.token and of a partial quarantine/vault object later trusted by
    existence, NB-1). Now: temp file in the same directory (O_EXCL, mode applied at creation),
    write + fsync, then an exclusive atomic install. FileExistsError is still raised if `path` exists."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise FileExistsError(str(path))
    tmp = _temp_name(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _install_exclusive(tmp, path)
    except BaseException:
        _discard(tmp)
        raise


def copy_exclusive(src: Path, dst: Path, mode: int = 0o600, expected_sha256: str | None = None) -> tuple[str, int]:
    """Stream-copy src to a new dst. Returns (sha256, size) of the bytes written.

    RC2.3: copied into a same-directory temp file, fsynced and verified BEFORE it receives the final
    name (atomic, exclusive install). With expected_sha256 a changed source never reaches dst
    (RC2.2 left the wrong bytes under the hash-addressed name and raised afterwards)."""
    src, dst = Path(src), Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(dst):
        raise FileExistsError(str(dst))
    tmp = _temp_name(dst)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    h, n = hashlib.sha256(), 0
    try:
        with open(src, "rb") as reader, os.fdopen(fd, "wb") as writer:
            while True:
                block = reader.read(CHUNK)
                if not block:
                    break
                h.update(block)
                n += len(block)
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
        digest = h.hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise SourceChangedError("source changed during copy")
        os.chmod(tmp, mode)
        _install_exclusive(tmp, dst)
    except BaseException:
        _discard(tmp)  # a partial or unverified copy is not evidence; remove only our own temp file
        raise
    return h.hexdigest(), n


class SourceChangedError(RuntimeError):
    pass


def install_verified_copy(src: Path, dst: Path, expected_sha256: str, mode: int, preserve_dir: Path) -> dict:
    """RC2.3 (NB-1 / D3a): content-addressed placement where EXISTENCE IS NOT INTEGRITY.

    - dst absent: atomic verified copy (above).
    - dst present with identical bytes: reused (idempotent, nothing rewritten).
    - dst present with different bytes, or a link / non-regular object: the existing object is MOVED
      (rename, never deleted) to preserve_dir as evidence, then the verified bytes are installed.
    Returns {"sha256": digest of the bytes now at dst, "reused": bool, "preserved": {...}|None}.
    The caller indexes the returned digest, which is always the hash of the bytes at dst."""
    src, dst = Path(src), Path(dst)
    preserved = None
    if os.path.lexists(dst):
        regular = not dst.is_symlink() and dst.is_file() and not is_reparse_or_link(dst)
        actual = hash_file(dst)[0] if regular else "not-a-regular-file"
        if actual == expected_sha256:
            return {"sha256": actual, "reused": True, "preserved": None}
        preserve_dir = Path(preserve_dir)
        preserve_dir.mkdir(parents=True, exist_ok=True)
        import secrets as _secrets
        q = preserve_dir / f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{_secrets.token_hex(4)}-{dst.name}"
        os.replace(dst, q)
        _fsync_dir(preserve_dir)
        preserved = {"moved_to": str(q), "found_sha256": actual}
    digest, _ = copy_exclusive(src, dst, mode, expected_sha256=expected_sha256)
    return {"sha256": digest, "reused": False, "preserved": preserved}


def atomic_write_text(path: Path, text: str) -> None:
    """Replace a *state/config* file atomically (never used for evidence)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp-" + str(os.getpid()))
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._ \-()\[\]+@=,\u0600-\u06FF]")


def safe_name(name: str, limit: int = 180) -> str:
    base = os.path.basename(name.replace("\\", "/")) or "unnamed"
    base = SAFE_NAME_RE.sub("_", base).strip(" .") or "unnamed"
    if base.upper().split(".")[0] in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}:
        base = "_" + base
    return base[:limit]


def python_exe() -> str:
    return sys.executable or "python"
