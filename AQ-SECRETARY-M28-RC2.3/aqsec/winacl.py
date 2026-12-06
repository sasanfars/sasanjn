"""RC2.3: Windows ACL helpers for the key-privacy check and the scoped, reversible ACL plan.

OC-RC2-002b (S-1-5-113 not detected): RC2.2 classified a DACL with a DENY-LIST of well-known broad
SIDs, so any principal missing from the list (Local account S-1-5-113, other local user accounts,
ALL APPLICATION PACKAGES, ...) counted as private. RC2.3 classifies with an ALLOW-LIST:

    an allow-ACE that grants any right on a key file is acceptable only for
      SYSTEM (S-1-5-18), BUILTIN\\Administrators (S-1-5-32-544), the account running the Secretary,
      SIDs the operator configured explicitly (security.trusted_key_sids),
      OWNER RIGHTS (S-1-3-4) when the object's owner is itself trusted,
      CREATOR OWNER (S-1-3-0) on inherit-only (template) ACEs.
    Every other principal - named or not, in any UI language - is a finding.

The SDDL alias table below is used only to translate the two-letter SDDL constants to SIDs
(Microsoft "SID strings" table); it is not a list of "bad" principals.

Rollback (OC: icacls /restore exited 1300 ERROR_NOT_ALL_ASSIGNED, 12 objects differed): icacls /restore
requires privileges an ordinary account does not hold. RC2.3 reads the very same `icacls /save` backup
files and restores ONLY the DACL of each object inside the state directory through
SetNamedSecurityInfoW, which needs WRITE_DAC (implicitly held by the object owner) and no privilege.
The Secretary still never changes ACLs on its own: restore is an explicit operator command, dry-run by
default, scope-checked, and verified object by object against the backup afterwards.
Windows behaviour is UNVERIFIED on Linux: WINDOWS-ACCEPTANCE-PENDING.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PureWindowsPath

SID_RE = re.compile(r"^S-1-[0-9]+(-[0-9]+){1,14}$")
SYSTEM, ADMINISTRATORS = "S-1-5-18", "S-1-5-32-544"
OWNER_RIGHTS, CREATOR_OWNER = "S-1-3-4", "S-1-3-0"

# Machine-independent SDDL SID string constants (translation only).
SDDL_ALIAS_SID = {
    "AA": "S-1-5-32-579", "AC": "S-1-15-2-1", "AN": "S-1-5-7", "AO": "S-1-5-32-548", "AS": "S-1-18-1",
    "AU": "S-1-5-11", "BA": "S-1-5-32-544", "BG": "S-1-5-32-546", "BO": "S-1-5-32-551", "BU": "S-1-5-32-545",
    "CD": "S-1-5-32-574", "CG": "S-1-3-1", "CO": "S-1-3-0", "CY": "S-1-5-32-569", "ED": "S-1-5-9",
    "ER": "S-1-5-32-573", "ES": "S-1-5-32-576", "HA": "S-1-5-32-578", "HI": "S-1-16-12288", "IS": "S-1-5-32-568",
    "IU": "S-1-5-4", "LS": "S-1-5-19", "LU": "S-1-5-32-559", "LW": "S-1-16-4096", "ME": "S-1-16-8192",
    "MP": "S-1-16-8448", "MS": "S-1-5-32-577", "MU": "S-1-5-32-558", "NO": "S-1-5-32-556", "NS": "S-1-5-20",
    "NU": "S-1-5-2", "OW": "S-1-3-4", "PO": "S-1-5-32-550", "PS": "S-1-5-10", "PU": "S-1-5-32-547",
    "RA": "S-1-5-32-575", "RC": "S-1-5-12", "RD": "S-1-5-32-555", "RE": "S-1-5-32-552", "RM": "S-1-5-32-580",
    "RU": "S-1-5-32-554", "SI": "S-1-16-16384", "SO": "S-1-5-32-549", "SS": "S-1-18-2", "SU": "S-1-5-6",
    "SY": "S-1-5-18", "WD": "S-1-1-0", "WR": "S-1-5-33",
}
# Domain/machine-relative constants (need the domain SID to translate). "LA" = local built-in Administrator.
DOMAIN_RELATIVE_ALIASES = {"DA", "DU", "DG", "DC", "DD", "CA", "EA", "SA", "PA", "RS", "LA", "LG", "RO", "CN", "AP",
                           "KA", "EK", "HO", "UD"}
ALLOW_ACE_TYPES = {"A", "OA", "XA", "ZA"}
_OWNER_RE = re.compile(r"O:(S-1-\d+(?:-\d+)+|[A-Z]{2})(?=G:|D:|S:|$)")


def norm_sid(token: str) -> str:
    t = (token or "").strip().upper()
    return SDDL_ALIAS_SID.get(t, t)


def sddl_owner(sddl: str) -> str | None:
    m = _OWNER_RE.search(sddl or "")
    return norm_sid(m.group(1)) if m else None


def _dacl_part(sddl: str) -> str | None:
    if not isinstance(sddl, str) or "D:" not in sddl:
        return None
    dacl = sddl[sddl.index("D:") + 2:]
    if "S:" in dacl:
        dacl = dacl[:dacl.index("S:")]
    return dacl


def sddl_dacl_flags(sddl: str) -> str:
    """Control flags in front of the first ACE: P (protected), AI, AR."""
    dacl = _dacl_part(sddl) or ""
    return dacl.split("(", 1)[0]


def sddl_aces(sddl: str) -> list[dict]:
    dacl = _dacl_part(sddl) or ""
    out = []
    for ace in re.findall(r"\(([^()]*)\)", dacl):
        parts = ace.split(";")
        if len(parts) < 6:
            out.append({"raw": ace, "unparseable": True})
            continue
        flags = re.findall("..", parts[1])
        out.append({"raw": ace, "type": parts[0], "flags": flags, "rights": parts[2], "sid_text": parts[5],
                    "sid": norm_sid(parts[5]), "inherited": "ID" in flags, "inherit_only": "IO" in flags})
    return out


def sddl_untrusted_access(sddl: str, trusted, include_inherit_only: bool = False) -> list[str]:
    """Allow-list classification (see module docstring). Returns findings as "<SID-as-written>:<rights>"."""
    dacl = _dacl_part(sddl)
    if dacl is None:
        return ["no-dacl-information"]
    if dacl.startswith("NO_ACCESS_CONTROL"):
        return ["null-dacl(everyone-full-access)"]
    trusted_set = {norm_sid(s) for s in (trusted or ()) if s} | {SYSTEM, ADMINISTRATORS}
    owner = sddl_owner(sddl)
    found = []
    for a in sddl_aces(sddl):
        if a.get("unparseable"):
            found.append("unparseable-ace:" + a["raw"][:40])
            continue
        if a["type"] not in ALLOW_ACE_TYPES or (a["inherit_only"] and not include_inherit_only):
            continue
        if a["rights"] in ("", "0x0", "0"):
            continue
        sid = a["sid"]
        if sid in trusted_set:
            continue
        if sid == OWNER_RIGHTS and owner is not None and owner in trusted_set:
            continue
        if sid == CREATOR_OWNER and a["inherit_only"]:
            continue  # template ACE: becomes the creating account (the Secretary) on new objects
        if a["sid_text"].upper() == "LA" and any(t.startswith("S-1-5-21-") and t.endswith("-500") for t in trusted_set):
            continue
        label = a["sid_text"] + ":" + a["rights"]
        if sid == OWNER_RIGHTS:
            label += "(owner-unverified)" if owner is None else "(owner-untrusted)"
        found.append(label)
    return found


# --- the account that runs the Secretary ---------------------------------------------------
_SID_CACHE: dict = {}


def windows_current_user_sid() -> str | None:  # pragma: no cover - Windows only (OpenCode verifies)
    """Token user SID of this process: Win32 first, `whoami /user /fo csv /nh` as fallback. None if both fail."""
    if "sid" in _SID_CACHE:
        return _SID_CACHE["sid"]
    sid = None
    try:
        import ctypes
        from ctypes import wintypes
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                 ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
        TOKEN_QUERY, TOKEN_USER_CLASS = 0x0008, 1
        tok = wintypes.HANDLE()
        if advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(tok)):
            try:
                need = wintypes.DWORD(0)
                advapi32.GetTokenInformation(tok, TOKEN_USER_CLASS, None, 0, ctypes.byref(need))
                if need.value:
                    buf = ctypes.create_string_buffer(need.value)
                    if advapi32.GetTokenInformation(tok, TOKEN_USER_CLASS, buf, need, ctypes.byref(need)):
                        psid = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER.User.Sid (first field)
                        text = wintypes.LPWSTR()
                        if psid and advapi32.ConvertSidToStringSidW(psid, ctypes.byref(text)):
                            try:
                                sid = text.value
                            finally:
                                kernel32.LocalFree(ctypes.cast(text, ctypes.c_void_p))
            finally:
                kernel32.CloseHandle(tok)
    except Exception:
        sid = None
    if not (sid and SID_RE.match(sid)):
        try:
            import subprocess
            from .security import parse_whoami_user_csv
            r = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=15)
            sid = parse_whoami_user_csv(r.stdout)
        except Exception:
            sid = None
    sid = sid if sid and SID_RE.match(sid) else None
    _SID_CACHE["sid"] = sid
    return sid


def trusted_key_sids(cfg: dict | None = None) -> list[str] | None:
    """Trusted principals for key files, or None when the running account cannot be determined
    (callers then FAIL CLOSED). Off Windows the POSIX mode check is used instead."""
    extra = [s for s in ((cfg or {}).get("security", {}).get("trusted_key_sids") or []) if SID_RE.match(str(s))]
    me = windows_current_user_sid() if os.name == "nt" else None
    if me is None:
        return None
    return [me] + extra


# --- icacls /save backups -------------------------------------------------------------------
def parse_icacls_save(data: bytes) -> list[tuple[str, str]]:
    """`icacls ... /save` writes UTF-16LE text: alternating lines <relative path> / <SDDL>.
    Accepts UTF-16 with/without BOM and (for test fixtures) UTF-8. Raises ValueError if malformed."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16")
    elif len(data) >= 2 and data[1:2] == b"\x00":
        text = data.decode("utf-16-le")
    else:
        text = data.decode("utf-8-sig")
    lines = [ln for ln in text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if ln != ""]
    if len(lines) % 2:
        raise ValueError("icacls backup has an odd number of lines")
    out = []
    for i in range(0, len(lines), 2):
        name, sddl = lines[i], lines[i + 1]
        if "D:" not in sddl or name.startswith("D:"):
            raise ValueError(f"icacls backup entry {i // 2 + 1} is not <path>/<SDDL>")
        out.append((name, sddl))
    return out


def _within(child: PureWindowsPath, root: PureWindowsPath) -> bool:
    c = [p.lower() for p in child.parts]
    r = [p.lower() for p in root.parts]
    return c[:len(r)] == r


def restore_targets(state_dir: str, dir_entries, child_entries) -> list[dict]:
    """Map backup entries to absolute paths INSIDE the state directory (scope guard), top-down order."""
    sd = PureWindowsPath(state_dir)
    targets = []
    for base, entries in ((sd.parent, dir_entries), (sd, child_entries)):
        for name, sddl in entries:
            rel = PureWindowsPath(name)
            if rel.is_absolute() or rel.drive or any(p in ("..", ".") for p in rel.parts):
                raise ValueError(f"backup entry escapes its base: {name!r}")
            path = base / rel
            if not _within(path, sd):
                raise ValueError(f"backup entry outside the state directory: {name!r}")
            targets.append({"path": str(path), "sddl": sddl, "depth": len(path.parts)})
    targets.sort(key=lambda t: (t["depth"], t["path"].lower()))
    return targets


def fully_inherited(sddl: str) -> bool:
    """True when the DACL is not protected and contains only inherited ACEs (Windows default)."""
    return "P" not in re.findall("P|AI|AR", sddl_dacl_flags(sddl)) and \
        all(a.get("inherited") for a in sddl_aces(sddl) if not a.get("unparseable"))


def rollback_plan(state_dir: str, dir_entries, child_entries) -> dict:
    """Decide the exact, privilege-free rollback for a backup taken by acl-plan steps 1-2."""
    targets = restore_targets(state_dir, dir_entries, child_entries)
    if not targets:
        return {"ok": False, "refusal": "backup is empty"}
    all_inherited = all(fully_inherited(t["sddl"]) for t in targets)
    out = {"ok": True, "objects": len(targets), "all_objects_fully_inherited": all_inherited,
           "privilege_required": "none (WRITE_DAC on each object; the owner holds it implicitly)",
           "never": ["icacls ... /restore (needs SeRestorePrivilege for an ordinary account: OC error 1300)"]}
    if all_inherited:
        out["method"] = "reset-to-inherited"
        out["argv"] = ["icacls", str(PureWindowsPath(state_dir)), "/reset", "/T", "/C"]
        out["why"] = ("every backed-up object only inherited its ACEs (no explicit ACE, not protected), so"
                      " re-inheriting from the unchanged parent restores the backed-up DACLs exactly")
    else:
        out["method"] = "native-dacl-restore"
        out["why"] = "the backup contains explicit or protected DACLs; they are re-applied object by object"
    return out


def compare_with_backup(targets, reader) -> list[dict]:
    """Exact verification: re-read each object's DACL SDDL and compare with the backup (string equality
    of the DACL part; owner/group are not part of an icacls backup)."""
    diffs = []
    for t in targets:
        try:
            now = reader(t["path"])
        except Exception as exc:
            diffs.append({"path": t["path"], "error": exc.__class__.__name__})
            continue
        if "D:" + (_dacl_part(now) or "") != "D:" + (_dacl_part(t["sddl"]) or ""):
            diffs.append({"path": t["path"], "backup": t["sddl"], "current": now})
    return diffs


def explicit_restore_sddl(sddl: str) -> tuple[str, bool]:
    """DACL to write back: control flags + EXPLICIT ACEs only (inherited ACEs are recomputed by Windows
    from the restored parent). Returns (sddl, protected)."""
    flags = sddl_dacl_flags(sddl)
    protected = "P" in re.findall("P|AI|AR", flags)
    explicit = "".join(f"({a['raw']})" for a in sddl_aces(sddl) if not a.get("unparseable") and not a["inherited"])
    return "D:" + ("P" if protected else "") + explicit, protected


def native_restore(targets, writer, reader, is_link=None) -> dict:
    """Apply explicit_restore_sddl() top-down, then verify every object against the backup."""
    applied, errors = [], []
    for t in targets:
        if is_link and is_link(t["path"]):
            errors.append({"path": t["path"], "error": "reparse-point-refused"})
            continue
        restore, protected = explicit_restore_sddl(t["sddl"])
        try:
            writer(t["path"], restore, protected)
            applied.append(t["path"])
        except Exception as exc:
            errors.append({"path": t["path"], "error": f"{exc.__class__.__name__}: {str(exc)[:120]}"})
    diffs = compare_with_backup(targets, reader)
    return {"applied": len(applied), "errors": errors, "different_objects": len(diffs), "differences": diffs,
            "exact": not errors and not diffs}


def windows_set_dacl(path: str, sddl: str, protected: bool) -> None:  # pragma: no cover - Windows only
    """SetNamedSecurityInfoW(DACL only). PROTECTED_/UNPROTECTED_DACL_SECURITY_INFORMATION controls
    inheritance; no owner/SACL is written, so no privilege beyond WRITE_DAC is needed."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    conv = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
    conv.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    conv.restype = wintypes.BOOL
    get_dacl = advapi32.GetSecurityDescriptorDacl
    get_dacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p),
                         ctypes.POINTER(wintypes.BOOL)]
    get_dacl.restype = wintypes.BOOL
    set_info = advapi32.SetNamedSecurityInfoW
    set_info.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p]
    set_info.restype = wintypes.DWORD
    SE_FILE_OBJECT, DACL_SECURITY_INFORMATION = 1, 0x4
    PROTECTED_DACL, UNPROTECTED_DACL = 0x80000000, 0x20000000
    sd = ctypes.c_void_p()
    if not conv(sddl, 1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        if not get_dacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)) or not present:
            raise OSError("restore SDDL has no DACL")
        info = DACL_SECURITY_INFORMATION | (PROTECTED_DACL if protected else UNPROTECTED_DACL)
        rc = set_info(str(path), SE_FILE_OBJECT, info, None, None, dacl, None)
        if rc != 0:
            raise OSError(rc, "SetNamedSecurityInfoW failed")
    finally:
        kernel32.LocalFree(sd)


def read_backup_file(path) -> list[tuple[str, str]]:
    return parse_icacls_save(Path(path).read_bytes())
