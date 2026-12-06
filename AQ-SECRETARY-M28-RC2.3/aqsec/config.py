"""Configuration loading. Fail-closed: invalid config refuses to start.

Configuration never contains credentials. Keys whose names look like secrets
are rejected, and string values that look like tokens are rejected.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path

from .security import find_secrets

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS = {
    "instance_name": "AQUORIMERA Secretary (M28)",
    "state_dir": "state",
    "server": {"host": "127.0.0.1", "port": 8728, "allowed_hosts": ["127.0.0.1", "localhost"],
               "max_body_bytes": 2_000_000, "frame_ancestors": "'self'"},
    "archive": {
        "inbox": "state/inbox", "outbox": "state/outbox", "store": "state/store",
        "quarantine": "state/quarantine", "settle_seconds": 2, "max_file_bytes": 200_000_000,
        "scan_text_bytes": 2_000_000,
        "folder_map": [],
    },
    "transfers": {"uploader": "mock", "mock_remote_dir": "state/mock-remote", "max_attempts": 5,
                  "base_backoff_seconds": 5, "manual_manifest_dir": "state/outbox/manual-uploads"},
    "components": {
        "agent_memory_dir": "",
        "model_router_dir": "",
        "qa_adapter_dir": "",
        "opencode_p1_dir": "",
        "chatgpt_bridge_dir": "",
        "executor_dir": "",
    },
    "opencode_p1": {"allow_operator_exec": False, "python": ""},
    "qa": {"allow_adapter_exec": False, "python": ""},
    "browser": {"enabled": False, "allowed_origins": [], "rate_per_minute": 60, "max_export_bytes": 2_000_000},
    "notifications": {"desktop": True, "sound": True, "external_services": False},
    "pet": {"theme": "config/pet-theme-default.json", "decay_seconds": 600},
    "security": {
        "protected_paths": [],
        "permissions": "config/permissions.json",
        "require_approval": ["transfer.external", "agent.channel.enable", "qa.adapter.run",
                             "opencode.enqueue", "permissions.change", "memory.export",
                             "quarantine.release", "notifications.external",
                             "browser.upload", "provider.invoke"],
        # RC2.3 (OC-RC2-002b): Windows key files may only be accessible to SYSTEM, Administrators, the account
        # running the Secretary and these explicitly listed SIDs (e.g. a service account). SIDs only, no names.
        "trusted_key_sids": [],
    },
    "agents_seed": "config/agents.seed.json",
    "defects_seed": "config/known-defects.seed.json",
    "intelligence": {"provider": "mock"},
    "missions": {"unobservable_after_seconds": 3600},
    # RC2.3 (performance C): start-up replays the Agent-Memory outbox for at most this many seconds, then
    # continues in the background (readiness state "recovering"); null = RC2.2 behaviour (unbounded, blocking).
    # group_commit_rows (performance B): replay outcomes recorded per transaction (1 = RC2.2 behaviour).
    "memory": {"startup_replay_budget_seconds": 2.0, "group_commit_rows": 32},
    # ---- RC2 ---------------------------------------------------------------
    "browser_controller": {
        "enabled": False,
        "mcp_command": ["node", "tools/browser/node_modules/@playwright/mcp/cli.js"],
        "browser": "", "executable_path": "", "headless": True, "launch_args": [], "env": {},
        "profiles_dir": "state/browser/profiles", "work_dir": "state/browser/work",
        "evidence_dir": "state/browser/evidence", "call_timeout_seconds": 60, "max_restarts_per_hour": 3,
        "max_download_bytes": 200_000_000,
        "denied_domains": ["arena.ai", "*.arena.ai", "lmarena.ai", "*.lmarena.ai"],
        "automation_permitted_services": [],
        "profiles": {},
    },
    "challenge": {"owner_test_sites": [], "auto_test_challenge": False},
    "gateway": {"dedupe_window_seconds": 300, "delivery_ttl_seconds": 7 * 86400, "log_file": "state/notify-log.jsonl",
                "routes": [{"min_priority": "low", "targets": ["desktop", "log"]},
                           {"min_priority": "normal", "targets": ["mobile:*"]}]},
    "remote": {"enabled": False, "pairing_ttl_seconds": 300, "pairing_max_attempts": 5,
               "session_ttl_seconds": 3600, "device_ttl_days": 30, "clock_skew_seconds": 120,
               "confirm_ttl_seconds": 90, "max_failures": 10, "lockout_seconds": 900,
               "default_scopes": ["view", "notifications", "estop"],
               "remote_denied_actions": ["transfer.external", "permissions.change", "memory.export",
                                         "quarantine.release", "notifications.external", "provider.invoke"]},
    "ops": {"enabled": True, "max_concurrent": 3, "max_per_agent": 1, "lease_seconds": 900,
            "default_max_attempts": 5, "cooldown_base_seconds": 30, "cooldown_max_seconds": 3600,
            "min_disk_free_mb": 500, "max_rss_mb": 512, "tick_seconds": 5},
    "api_pool": {"file": "config/api-pool.example.json", "circuit_failures": 3, "circuit_open_seconds": 300},
    "tls": {"cert_file": "", "key_file": ""},
}

FORBIDDEN_KEY_PARTS = ("password", "passwd", "secret", "api_key", "apikey", "token", "credential",
                       "private_key", "oauth", "bearer")


class ConfigError(Exception):
    pass


def _merge(base: dict, extra: dict) -> dict:
    out = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def _check_no_secrets(node, path="$"):
    if isinstance(node, dict):
        for key, value in node.items():
            low = str(key).lower()
            if any(part in low for part in FORBIDDEN_KEY_PARTS):
                raise ConfigError(f"credential-like key not allowed in config: {path}.{key}")
            _check_no_secrets(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _check_no_secrets(value, f"{path}[{i}]")
    elif isinstance(node, str):
        if find_secrets(node):
            raise ConfigError(f"credential-like value not allowed in config: {path}")


def load(path: str | os.PathLike | None = None, overrides: dict | None = None, root: Path | None = None) -> dict:
    root = Path(root or ROOT)
    data = {}
    if path:
        p = Path(path)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ConfigError(f"cannot read config {p}: {exc.__class__.__name__}") from None
        if not isinstance(data, dict):
            raise ConfigError("config root must be an object")
    cfg = _merge(DEFAULTS, data)
    if overrides:
        cfg = _merge(cfg, overrides)
    _check_no_secrets(cfg)
    cfg["_root"] = str(root)
    cfg["_state"] = str(resolve(cfg, cfg["state_dir"]))
    # A "state/" prefix always means "inside the configured state directory".
    for section, keys in (("archive", ("inbox", "outbox", "store", "quarantine")),
                          ("transfers", ("mock_remote_dir", "manual_manifest_dir"))):
        for key in keys:
            value = str(cfg[section][key]).replace("\\", "/")
            if value == "state" or value.startswith("state/"):
                cfg[section][key] = str(Path(cfg["_state"]) / value[len("state/"):]) if value != "state" else cfg["_state"]
    for section, keys in (("browser_controller", ("profiles_dir", "work_dir", "evidence_dir")), ("gateway", ("log_file",))):
        for key in keys:
            value = str(cfg[section][key]).replace("\\", "/")
            if value.startswith("state/"):
                cfg[section][key] = str(Path(cfg["_state"]) / value[len("state/"):])
    host = str(cfg["server"]["host"])
    loopback = host in ("127.0.0.1", "localhost", "::1")
    tls_on = bool(cfg["tls"].get("cert_file")) and bool(cfg["tls"].get("key_file"))
    if not loopback and not tls_on and not cfg["server"].get("allow_plain_http_non_loopback", False):
        raise ConfigError("non-loopback bind requires TLS (tls.cert_file/key_file) - see REMOTE-ACCESS.md")
    if cfg["remote"].get("enabled") and not loopback and not tls_on and not cfg["server"].get("allow_plain_http_non_loopback", False):
        raise ConfigError("remote access requires TLS")
    port = cfg["server"]["port"]
    if not isinstance(port, int) or not (0 <= port < 65536):
        raise ConfigError("invalid server.port")
    return cfg


def resolve(cfg: dict, value: str) -> Path:
    p = Path(os.path.expandvars(str(value)))
    if not p.is_absolute():
        p = Path(cfg["_root"]) / p
    return Path(os.path.abspath(p))
