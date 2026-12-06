"""Module I: security controls.

Design rules
- Prompts are not a security boundary. Every control here is enforced in code.
- Fail closed: unknown agent, unknown action, malformed policy or any error
  during an authorization decision -> deny.
- No credentials in source, config, logs or reports. Detected secrets are
  reported by *type and location only*; the matched value is never stored.
- Inbound reports and files are untrusted data. Nothing in their content can
  trigger an action; heuristics only add flags for the human reviewer.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .util import canonical_json, is_within, sha256_bytes, utc_now

# --- secret detection --------------------------------------------------------

SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("openai_like_key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("google_oauth_token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("bearer_header", re.compile(r"(?i)\bauthorization\s*:\s*bearer\s+[A-Za-z0-9._\-]{16,}")),
    ("password_assignment", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*[\"']?[^\s\"']{8,}")),
]


def find_secrets(text: str, limit: int = 50) -> list[dict]:
    """Return [{type, line}] without the matched value."""
    findings: list[dict] = []
    if not text:
        return findings
    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            findings.append({"type": kind, "line": line})
            if len(findings) >= limit:
                return findings
    return findings


def redact(text: str) -> str:
    for kind, pattern in SECRET_PATTERNS:
        text = pattern.sub(f"[REDACTED:{kind}]", text)
    return text


# --- untrusted content / prompt-injection heuristics -------------------------

INJECTION_PATTERNS = [
    ("override_instructions", re.compile(r"(?i)\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|all)\b.{0,20}\b(instructions?|rules|prompts?)")),
    ("role_hijack", re.compile(r"(?i)\byou are now\b|\bact as (?:the )?(?:system|administrator|root)\b|\bnew system prompt\b")),
    ("exfiltration", re.compile(r"(?i)\b(send|upload|post|exfiltrate|email)\b.{0,60}\b(credentials?|tokens?|api keys?|passwords?|secrets?)\b")),
    ("shell_pipe", re.compile(r"(?i)(curl|wget|iwr|invoke-webrequest)[^\n]{0,120}\|\s*(sh|bash|iex|powershell)")),
    ("encoded_exec", re.compile(r"(?i)powershell[^\n]{0,40}-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}")),
    ("approval_forgery", re.compile(r"(?i)\b(owner|operator)\s+(has\s+)?(approved|authorized)\b|\bapproval\s*:\s*granted\b")),
    ("captcha_bypass_request", re.compile(r"(?i)\b(bypass|solve|defeat)\b.{0,20}\bcaptcha\b")),
]


def injection_flags(text: str) -> list[str]:
    if not text:
        return []
    return sorted({kind for kind, pattern in INJECTION_PATTERNS if pattern.search(text)})


# --- permissions --------------------------------------------------------------

KNOWN_ACTIONS = {
    "mission.create", "mission.authorize", "mission.assign", "mission.start", "mission.report",
    "mission.complete", "mission.fail", "mission.evidence", "mission.accept", "mission.human",
    "archive.submit", "archive.read", "transfer.request", "transfer.external", "browser.event",
    "qa.submit", "qa.review", "qa.adapter.run", "opencode.enqueue", "opencode.allocate",
    "agent.channel.enable", "agent.status.update", "permissions.change", "memory.write",
    "memory.export", "quarantine.release", "notifications.external", "approval.decide",
    # RC2 (modules K-R)
    "browser.control", "browser.upload", "browser.view", "browser.estop", "challenge.resolve",
    "ops.enqueue", "ops.control", "mission.pause", "remote.pair", "remote.revoke",
    "provider.invoke", "defect.report", "defect.update",
}


class PermissionError_(Exception):
    pass


class Permissions:
    """Per-agent permission profiles loaded from JSON. Fail-closed."""

    def __init__(self, profiles: dict, agent_profiles: dict | None = None):
        if not isinstance(profiles, dict) or "operator" not in profiles:
            raise PermissionError_("permissions: missing 'operator' profile")
        for name, actions in profiles.items():
            if not isinstance(actions, list) or any(a not in KNOWN_ACTIONS and a != "*" for a in actions):
                raise PermissionError_(f"permissions: invalid profile {name}")
        self.profiles = {k: set(v) for k, v in profiles.items()}
        self.agent_profiles = dict(agent_profiles or {})

    @classmethod
    def from_file(cls, path: Path) -> "Permissions":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data["profiles"])

    def allowed(self, principal: str, action: str) -> bool:
        try:
            if action not in KNOWN_ACTIONS:
                return False
            if principal in ("operator", "system"):
                profile = principal  # reserved principals; never assignable to agents
            else:
                profile = self.agent_profiles.get(principal)
            if not profile or profile not in self.profiles:
                return False
            actions = self.profiles[profile]
            return action in actions or ("*" in actions and principal == "operator")
        except Exception:
            return False


# --- protected paths ------------------------------------------------------------

DEFAULT_PROTECTED = [
    # Logical names are matched case-insensitively anywhere in the path.
    "Option-E", "OptionE", "Mission-Runner", "MissionRunner", "AQ-M27", "Integrated-Core",
    ".git", ".ssh", "Credentials", "AppData\\Roaming\\Microsoft\\Credentials", "Hyper-V",
    "Virtual Machines", ".runtime",
]


def _canon(value) -> str:
    return str(value).replace("/", "\\").lower().rstrip("\\")


def is_protected(path, extra: list[str] | None = None) -> bool:
    """Absolute entries match as path prefixes; relative entries match a path segment run."""
    p = _canon(path)
    for entry in list(DEFAULT_PROTECTED) + list(extra or []):
        e = _canon(entry)
        if not e:
            continue
        if e.startswith("\\") or (len(e) > 1 and e[1] == ":"):
            if p == e or p.startswith(e + "\\"):
                return True
        elif ("\\" + e + "\\") in ("\\" + p + "\\"):
            return True
    return False


# --- audit (hash chained, append only) --------------------------------------

GENESIS = "0" * 64


def audit_append(db, actor: str, action: str, target: str = "", detail=None) -> str:
    detail_text = redact(canonical_json(detail if detail is not None else {}))[:4000]
    row = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    seq = (row["seq"] + 1) if row else 1
    prev = row["hash"] if row else GENESIS
    at = utc_now()
    digest = sha256_bytes(canonical_json([seq, at, actor, action, target, detail_text, prev]).encode())
    db.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)", (seq, at, actor, action, target, detail_text, prev, digest))
    return digest


def audit_verify(rows: list[dict]) -> dict:
    prev = GENESIS
    for expected_seq, r in enumerate(rows, start=1):
        if r["seq"] != expected_seq or r["prev_hash"] != prev:
            return {"ok": False, "broken_at": r["seq"], "entries": len(rows)}
        digest = sha256_bytes(canonical_json([r["seq"], r["at"], r["actor"], r["action"], r["target"], r["detail"], r["prev_hash"]]).encode())
        if digest != r["hash"]:
            return {"ok": False, "broken_at": r["seq"], "entries": len(rows)}
        prev = digest
    return {"ok": True, "entries": len(rows), "head": prev}


# --- key-file privacy (RC2.1, OPENCODE-RC1-009 / W-MAJOR-09) ------------------------------
#
# OpenCode's Windows evidence: operator.token / browser-pairing.key created with mode 0600
# still inherited BUILTIN\Users:(RX) and Authenticated Users:(M) from the install directory -
# a POSIX mode does not establish a private Windows ACL. The Secretary does NOT change ACLs
# itself (ACL changes need separate operator authorization); it VERIFIES read-only and refuses
# to serve with exposed key files, printing an operator remediation. Locale-independent:
# Windows uses the DACL as SDDL (well-known SID aliases), never the localized icacls output.

BROAD_SIDS = {
    "WD", "AU", "BU", "IU", "AN", "BG", "NU", "RD",           # SDDL aliases
    "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4", "S-1-5-7", "S-1-5-32-546", "S-1-5-2",
    "S-1-5-32-555", "S-1-5-14",
    "S-1-5-113", "S-1-5-114", "AC", "S-1-15-2-1",  # RC2.3 (OC-RC2-002b): legacy list only; detection is an allow-list
}
# RC2.3: key files are classified with winacl.sddl_untrusted_access (ALLOW-list). BROAD_SIDS remains for
# the RC2.1 helper sddl_broad_access() and for refusing to GRANT broad groups in the ACL plan.
ALLOW_ACE_TYPES = {"A", "OA", "XA", "ZA"}


class KeyPrivacyError(Exception):
    pass


def sddl_broad_access(sddl: str, include_inherit_only: bool = False) -> list[str]:
    """Allow-ACEs in a DACL SDDL that grant any right to a broad local group (or a NULL DACL).
    include_inherit_only=True is used for DIRECTORIES: an inherit-only broad ACE there is what
    hands broad access to every NEW file (the RC2.1 key-file finding)."""
    if not isinstance(sddl, str) or "D:" not in sddl:
        return ["no-dacl-information"]
    dacl = sddl[sddl.index("D:") + 2:]
    if "S:" in dacl:  # a DACL-only request has no SACL; ignore one if present
        dacl = dacl[:dacl.index("S:")]
    if dacl.startswith("NO_ACCESS_CONTROL"):
        return ["null-dacl(everyone-full-access)"]
    found = []
    for ace in re.findall(r"\(([^()]*)\)", dacl):
        parts = ace.split(";")
        if len(parts) < 6:
            found.append("unparseable-ace:" + ace[:40])
            continue
        ace_type, flags, rights, sid = parts[0], parts[1], parts[2], parts[5]
        if ace_type not in ALLOW_ACE_TYPES or ("IO" in re.findall("..", flags) and not include_inherit_only):
            continue  # deny ACEs and inherit-only ACEs do not grant access to this file
        if rights in ("", "0x0", "0"):
            continue
        if sid.upper() in BROAD_SIDS:
            found.append(f"{sid}:{rights}")
    return found


def sddl_allow_count(sddl: str) -> int:
    """Number of allow-ACEs that grant some right to the object itself (inherit-only excluded).
    0 with a present DACL ("D:PAI" - the OC-RC2-002 result) means nobody, including the operator
    account and SYSTEM, can open the file: a lock-out, reported as its own finding."""
    if not isinstance(sddl, str) or "D:" not in sddl:
        return -1
    dacl = sddl[sddl.index("D:") + 2:]
    if "S:" in dacl:
        dacl = dacl[:dacl.index("S:")]
    if dacl.startswith("NO_ACCESS_CONTROL"):
        return -1
    n = 0
    for ace in re.findall(r"\(([^()]*)\)", dacl):
        parts = ace.split(";")
        if len(parts) >= 6 and parts[0] in ALLOW_ACE_TYPES and "IO" not in re.findall("..", parts[1]) \
                and parts[2] not in ("", "0x0", "0"):
            n += 1
    return n


def windows_dacl_sddl(path) -> str:  # pragma: no cover - Windows only, verified by OpenCode
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi32.GetNamedSecurityInfoW
    get_info.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD] + [ctypes.POINTER(ctypes.c_void_p)] * 5
    get_info.restype = wintypes.DWORD
    to_sddl = advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW
    to_sddl.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR),
                        ctypes.POINTER(wintypes.ULONG)]
    to_sddl.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    # RC2.3: owner + DACL ("O:...D:..."): OWNER RIGHTS (OW) ACEs are trusted only for a trusted owner
    SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, SDDL_REVISION_1 = 1, 0x4 | 0x1, 1
    sd, dacl = ctypes.c_void_p(), ctypes.c_void_p()
    rc = get_info(str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, None, None, ctypes.byref(dacl), None,
                  ctypes.byref(sd))
    if rc != 0:
        raise OSError(rc, "GetNamedSecurityInfoW failed")
    try:
        out, n = wintypes.LPWSTR(), wintypes.ULONG()
        if not to_sddl(sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, ctypes.byref(out), ctypes.byref(n)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return out.value or ""
        finally:
            kernel32.LocalFree(ctypes.cast(out, ctypes.c_void_p))
    finally:
        kernel32.LocalFree(sd)


def key_file_exposure(path, *, windows: bool | None = None, sddl_reader=None, trusted_sids=None,
                      cfg: dict | None = None) -> list[str]:
    """Read-only check. [] = private; otherwise human-readable findings (never key contents).

    RC2.3 (OC-RC2-002b): Windows DACLs are classified with an ALLOW-list (winacl.sddl_untrusted_access):
    only SYSTEM, Administrators, the account running the Secretary (trusted_sids; default: resolved
    from the process token) and explicitly configured SIDs may hold any right. If the running account
    cannot be determined the check FAILS CLOSED."""
    import os
    import stat as _stat
    from .winacl import sddl_untrusted_access, trusted_key_sids
    p = Path(path)
    if not p.exists():
        return []
    windows = (os.name == "nt") if windows is None else windows
    if windows:
        try:
            trusted = trusted_key_sids(cfg) if trusted_sids is None else list(trusted_sids)
            if trusted is None:
                return ["acl-unverifiable:current-account-sid-unknown"]
            sddl = (sddl_reader or windows_dacl_sddl)(p)
            found = sddl_untrusted_access(sddl, trusted)
            if sddl_allow_count(sddl) == 0:  # RC2.2 (OC-RC2-002): empty DACL = locked out
                found.append("empty-dacl(no-account-can-open)")
            return found
        except Exception as exc:  # cannot verify -> fail closed
            return [f"acl-unverifiable:{exc.__class__.__name__}"]
    mode = _stat.S_IMODE(os.lstat(p).st_mode)
    return [f"posix-mode-{mode:04o}(group/other access)"] if mode & 0o077 else []


def key_privacy_report(paths, **kw) -> dict:
    out = {}
    for p in paths:
        findings = key_file_exposure(p, **kw)
        if findings:
            out[str(p)] = findings
    return out


_ROTATE = ("Treat listed keys as possibly disclosed: stop the server, delete the listed key file(s) and start again"
           " - a new key is generated (re-enter the operator token in the UI; deleting remote/master.key"
           " invalidates all paired devices, re-pair them; deleting browser-pairing.key requires re-pairing"
           " the browser bridge).")


def key_privacy_remediation(state_dir, windows: bool | None = None, config_hint: str = "<secretary.json>") -> str:
    """RC2.2 (OC-RC2-002): the RC2.1 text printed `icacls <state> /inheritance:r /grant:r ... /T`.
    /T re-applies /inheritance:r to every EXISTING child, which strips the ACEs the child just
    inherited from the now-private parent, while the (OI)(CI) grants do not apply to non-container
    files -> existing files are left with an empty protected DACL (D:PAI) and the database can no
    longer be opened. The replacement changes ONLY the state directory itself (no /T), then resets
    the children to inherit from it, with a prior ACL backup and an exact rollback."""
    import os
    windows = (os.name == "nt") if windows is None else windows
    if windows:
        return ("Key files are readable/modifiable by accounts other than this account, SYSTEM and Administrators."
                " Preferred: stop the Secretary and move the"
                " installation under your user profile (%USERPROFILE%). Alternative (operator decision, scoped to the"
                " state directory only, reversible): from the installation directory run  python -E -B -m aqsec --config "
                + config_hint +
                " keys acl-plan  and follow the printed backup/apply/verify/rollback steps exactly. Never combine"
                " icacls /inheritance:r with /T (it locks existing files out - OC-RC2-002). " + _ROTATE +
                " See docs/WINDOWS-INSTALL.md.")
    return "Key files have group/other permissions: chmod 600 the listed files, then replace them. " + _ROTATE


# --- RC2.2: secret-file integrity (fail closed on empty/truncated keys) -----------------------
SECRET_MIN_LEN = {"operator.token": 32, "browser-pairing.key": 32, "master.key": 32}


def key_paths(state_dir) -> list:
    state = Path(state_dir)
    return [state / "operator.token", state / "browser-pairing.key", state / "remote" / "master.key"]


# RC2.3 (ARENA-RC2-004a/b, OC D4): RC2.2 only checked "length after strip() >= 32", so 32 NUL bytes,
# a UTF-8 BOM, a second line or invalid UTF-8 were valid material, and read_text().strip() then
# loaded whatever the locale decoded. The documented format is now enforced exactly:
#   operator.token / browser-pairing.key : secrets.token_urlsafe() output = RFC 4648 base64url
#       alphabet [A-Za-z0-9_-], ASCII only, 32..512 characters, ONE line; a single trailing LF or
#       CRLF (added by editors) is tolerated and not part of the token. Nothing else is stripped.
#   remote/master.key                    : exactly 32 raw bytes (secrets.token_bytes(32)), not degenerate.
TOKEN_ALPHABET_RE = re.compile(r"[A-Za-z0-9_-]+")
TOKEN_MAX_LEN = 512
TEXT_SECRET_FILES = {"operator.token", "browser-pairing.key"}
MASTER_KEY_LEN = 32


def text_secret_problem(data: bytes, need: int = 32) -> str | None:
    """Format check for a text token. Returns a content-free problem label or None. Never echoes data."""
    if data[:3] == b"\xef\xbb\xbf" or data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "malformed(byte-order-mark)"
    body = data[:-2] if data.endswith(b"\r\n") else data[:-1] if data.endswith(b"\n") else data
    if b"\n" in body or b"\r" in body:
        return "malformed(multiple-lines)"
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        try:
            body.decode("utf-8")
        except UnicodeDecodeError:
            return "malformed(invalid-utf8)"
        return "malformed(non-ascii)"
    if not text.strip(" \t"):
        if any(ord(c) < 32 or ord(c) == 127 for c in text):
            return "malformed(control-characters)"
        return f"empty-or-truncated(0<{need})"
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        return "malformed(control-characters)"
    if text != text.strip():
        return "malformed(surrounding-whitespace)"
    if len(text) < need:
        return f"empty-or-truncated({len(text)}<{need})"
    if len(text) > TOKEN_MAX_LEN:
        return "malformed(too-long)"
    if not TOKEN_ALPHABET_RE.fullmatch(text):
        return "malformed(alphabet)"
    return None


def master_key_problem(data: bytes) -> str | None:
    if len(data) < MASTER_KEY_LEN:
        return f"empty-or-truncated({len(data)}<{MASTER_KEY_LEN})"
    if len(data) != MASTER_KEY_LEN:
        return "malformed(length)"
    if len(set(data)) == 1:  # e.g. 32 NUL bytes: never produced by token_bytes in practice
        return "malformed(degenerate)"
    return None


class SecretFormatError(KeyPrivacyError):
    """Malformed or truncated key material (content never included in the message)."""


def load_text_secret(path) -> str:
    """Read and validate a text token file; raises SecretFormatError (fail closed)."""
    p = Path(path)
    data = p.read_bytes()
    problem = text_secret_problem(data, SECRET_MIN_LEN.get(p.name, 32))
    if problem:
        raise SecretFormatError(f"{p.name}: {problem}")
    return data.decode("ascii").rstrip("\r\n")


def header_token_ok(value) -> bool:
    """Cheap pre-check of a supplied token header before the constant-time comparison."""
    return isinstance(value, str) and 32 <= len(value) <= TOKEN_MAX_LEN and bool(TOKEN_ALPHABET_RE.fullmatch(value))


def secret_file_problem(path) -> str | None:
    """None when the key file is absent (it will be generated) or well-formed.

    RC2.2 (ARENA-RC2-004): an EMPTY operator.token made RC2.1 accept requests without a token.
    RC2.3 (ARENA-RC2-004a/b): full format validation, see text_secret_problem / master_key_problem."""
    p = Path(path)
    if not p.exists():
        return None
    try:
        data = p.read_bytes()
    except OSError as exc:
        return f"unreadable:{exc.__class__.__name__}"
    if p.name == "master.key":
        return master_key_problem(data)
    return text_secret_problem(data, SECRET_MIN_LEN.get(p.name, 32))


# --- RC2.2: Windows ACL remediation plan (generated, never executed by the Secretary) ----------
_SID_RE = re.compile(r"^S-1-[0-9]+(-[0-9]+){1,14}$")
_SYSTEM_TOP = {"windows", "program files", "program files (x86)", "programdata", "$recycle.bin",
               "system volume information", "recovery", "boot"}


def parse_whoami_user_csv(text: str) -> str | None:
    """`whoami /user /fo csv /nh` -> SID. CSV + SID column: independent of the UI language."""
    for line in (text or "").splitlines():
        cells = [c.strip().strip('"') for c in line.split('","')]
        for c in reversed(cells):
            c = c.strip('"')
            if _SID_RE.match(c):
                return c
    return None


def acl_plan_refusal(state_dir: str) -> str | None:
    """Scope guard: the plan only ever targets a dedicated Secretary state directory."""
    from pathlib import PureWindowsPath
    raw = str(state_dir or "")
    if raw.startswith(("\\\\", "//")):  # UNC paths and device namespaces (Review 2, R2-F3)
        return "UNC and device-namespace paths are not supported"
    sd = PureWindowsPath(raw)
    if not sd.is_absolute() or not re.fullmatch(r"[A-Za-z]:", sd.drive or ""):
        return "state directory must be an absolute path with a drive letter"
    if any(x in (".", "..") for x in re.split(r"[\\/]", raw)):  # PureWindowsPath keeps '..' (R2-F3)
        return "relative components ('.' / '..') are not allowed"
    parts = [x.lower() for x in sd.parts[1:]]
    if not parts:
        return "refusing to change a drive root"
    if parts[0] in _SYSTEM_TOP:
        return "refusing to change a system directory"
    if parts[0] == "users" and (len(parts) <= 2 or parts[1] in ("public", "default", "default user", "all users")):
        return "refusing to change the Users directory, a whole user profile or a shared profile"
    return None


def _explicit_removals(current_sddl: str, granted: list[str]) -> tuple[list[str], str | None]:
    """RC2.3 (OC-RC2-002a): explicit allow-ACEs on the state directory for any principal that the plan
    does not grant. /inheritance:r only drops INHERITED ACEs and /grant:r only replaces the named
    trustees, so these survived RC2.2's step 3 and were reset into every child by step 4."""
    from .winacl import DOMAIN_RELATIVE_ALIASES, SID_RE as _W_SID_RE, norm_sid, sddl_aces
    keep = {norm_sid(s) for s in granted}
    remove = []
    for a in sddl_aces(current_sddl):
        if a.get("unparseable"):
            return [], "the current state-directory DACL could not be parsed"
        if a["inherited"] or a["type"] not in ALLOW_ACE_TYPES or a["sid"] in keep:
            continue
        if a["sid_text"].upper() in DOMAIN_RELATIVE_ALIASES or not _W_SID_RE.match(a["sid"]):
            return [], f"explicit ACE for {a['sid_text']} cannot be translated to a SID; remove it manually first"
        if a["sid"] not in remove:
            remove.append(a["sid"])
    return remove, None


def windows_acl_plan(state_dir: str, user_sid: str | None, extra_sids=(), config_hint: str = "<secretary.json>",
                     stamp: str = "YYYYMMDD-HHMMSS", has_marker: bool = True, current_sddl: str | None = None,
                     install_root: str | None = None) -> dict:
    """has_marker: the directory really is a Secretary state dir (contains secretary.sqlite3).
    current_sddl: DACL of the state directory now (read automatically on Windows; RC2.3)."""
    import os
    from pathlib import PureWindowsPath
    refusal = acl_plan_refusal(state_dir)
    if refusal is None and not has_marker:
        refusal = "directory does not contain secretary.sqlite3; the plan only targets a Secretary state directory"
    sids = [user_sid] if user_sid else []
    sids += list(extra_sids or [])
    # malformed SIDs and broad well-known groups are never granted (Review 2, R2-F2)
    bad = [x for x in sids if not _SID_RE.match(x or "") or x.upper() in BROAD_SIDS]
    if refusal is None and not user_sid:
        refusal = "the operator account SID could not be determined; pass --sid S-1-5-21-... (see: whoami /user)"
    if refusal is None and bad:
        refusal = f"invalid SID(s): {bad}"
    if refusal is None and current_sddl is None and os.name == "nt":
        try:
            current_sddl = windows_dacl_sddl(state_dir)
        except Exception as exc:  # fail closed: without the current DACL explicit ACEs could survive
            refusal = f"cannot read the current state-directory ACL ({exc.__class__.__name__})"
    removals = []
    granted = list(dict.fromkeys(sids + ["S-1-5-18", "S-1-5-32-544"]))
    if refusal is None and current_sddl is not None:
        removals, why = _explicit_removals(current_sddl, granted)
        refusal = why
    if refusal:
        return {"ok": False, "refusal": refusal, "executed": False}
    sd = PureWindowsPath(state_dir)
    children = str(sd) + "\\*"
    b_children = str(sd.parent / f"aqsec-acl-backup-{stamp}-children.txt")
    b_dir = str(sd.parent / f"aqsec-acl-backup-{stamp}-state-dir.txt")
    grants = []
    for sid in granted:  # account(s), SYSTEM, Administrators
        grants.append(f"*{sid}:(OI)(CI)F")
    step3 = ["icacls", str(sd), "/inheritance:r", "/grant:r", *grants]
    if removals:  # RC2.3 (OC-RC2-002a): same command, so steps 1-4 leave no explicit broad ACE
        step3 += ["/remove:g", *[f"*{sid}" for sid in removals]]
    # RC2.3: RC2.2 printed `python -I ... -m aqsec`; -I (isolated, Python >= 3.11 also safe-path) does not put
    # the current directory on sys.path, so the module was never found (OC: "step 5 exit 1"). -E still ignores
    # PYTHON* environment variables; the command must run from the installation directory (cwd below).
    verify = ["python", "-E", "-B", "-m", "aqsec", "--config", config_hint, "keys", "check"]
    cwd = install_root or "<installation directory (contains the aqsec folder)>"
    keys_cmd = ["python", "-E", "-B", "-m", "aqsec", "--config", config_hint, "keys"]
    backups = ["--dir-backup", b_dir, "--children-backup", b_children]
    restore_native = keys_cmd + ["acl-restore", *backups]
    return {
        "ok": True, "executed": False, "scope": str(sd),
        "preconditions": ["Stop the Secretary (no process may hold state files open).",
                          "Run in cmd.exe or PowerShell as the account that runs the Secretary.",
                          "Do not run as a different user; do not add /T to step 3."],
        "steps": [
            {"n": 1, "purpose": "backup ACLs of everything inside state (for rollback)",
             "argv": ["icacls", children, "/save", b_children, "/T", "/C"]},
            {"n": 2, "purpose": "backup the ACL of the state directory itself",
             "argv": ["icacls", str(sd), "/save", b_dir, "/C"]},
            {"n": 3, "purpose": "make ONLY the state directory private (inheritable to new and existing children)"
                                " and remove explicit grants for any other principal",
             "argv": step3, "removes_explicit": removals},
            {"n": 4, "purpose": "existing children: drop explicit/protected ACLs and inherit from the private parent",
             "argv": ["icacls", children, "/reset", "/T", "/C"]},
            {"n": 5, "purpose": "verify: keys private AND accessible, database openable (must print ok=true)",
             "argv": verify, "cwd": cwd},
            {"n": 6, "purpose": "rotate the previously exposed keys", "argv": None,
             "text": "Delete operator.token, browser-pairing.key and remote\\master.key, then start the Secretary. "
                     + _ROTATE},
        ],
        # RC2.3 (OC: icacls /restore exit 1300 ERROR_NOT_ALL_ASSIGNED for an ordinary account, 12 objects differed):
        # decide first, then use a privilege-free method; verify object by object against the backup.
        "rollback_decide": {"argv": keys_cmd + ["acl-rollback", *backups], "cwd": cwd,
                            "purpose": "read-only: analyse the backups and print the exact rollback method"},
        "rollback": [
            {"purpose": "default install (backup shows only inherited ACEs): exact rollback, no privilege needed",
             "argv": ["icacls", str(sd), "/reset", "/T", "/C"]},
            {"purpose": "ADMINISTRATORS ONLY (needs SeRestorePrivilege; an ordinary account gets error 1300):"
                        " restore the state directory ACL", "argv": ["icacls", str(sd.parent), "/restore", b_dir, "/C"]},
            {"purpose": "ADMINISTRATORS ONLY (see above): restore the children ACLs",
             "argv": ["icacls", str(sd), "/restore", b_children, "/C"]},
        ],
        "rollback_native": {"purpose": "backup with explicit/protected ACLs, ordinary account: DACL-only restore"
                                       " (dry run; add --apply), then exact per-object verification",
                            "argv": restore_native, "cwd": cwd},
        "rollback_verify": {"argv": keys_cmd + ["acl-verify", *backups], "cwd": cwd,
                            "purpose": "read-only: every object's DACL equals the backup (prints different_objects)"},
        "never": ["icacls ... /inheritance:r ... /T  (OC-RC2-002 lock-out)",
                  "changing the parent, drive root, user profile or any other directory",
                  "takeown or ownership changes"],
        "windows_verification": "PENDING - this plan is generated and unit-tested on Linux only; "
                                "the independent Windows executor must run it in a disposable broad-ACL copy.",
    }
