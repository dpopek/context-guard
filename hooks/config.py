"""Stat-keyed configuration loader and in-memory cache for `config.json`."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from core.contracts import normalize_read_confirm_policy
from core.platform_io import warn
from integrations.antigravity_keepalive import DEFAULT_KEEPALIVE_CONFIG, parse_keepalive_config
from integrations.claude_keepalive import DEFAULT_CLAUDE_KEEPALIVE_CONFIG, parse_claude_keepalive_config

DEFAULT_USER_CONFIG_PATH = Path.home() / ".config" / "context-guard" / "config.json"
KNOWN_HARNESSES = ("antigravity", "claude", "cursor", "codex")
REQUIRED_CONFIG_KEYS: tuple[str, ...] = (
    "read_confirm_policy", "optimizers", "integrations", "regret_window_steps", "policy_packs", "model_labels",
)
READ_CONFIRM_POLICIES: frozenset[str] = frozenset({"strict", "bounded"})
OPTIMIZER_MODES: frozenset[str] = frozenset({"active", "shadow", "off"})
CLI_REWRITE_MODES: frozenset[str] = frozenset({"auto", "scoped", "force", "shadow", "off"})
SUBAGENT_MODEL_MODES: frozenset[str] = frozenset({"flash", "flash_lite", "off"})
SHELL_EDIT_GUARD_MODES: frozenset[str] = frozenset({"off", "shadow", "warn", "active", "block"})
INTEGRATION_MODES: frozenset[str] = frozenset({"active", "off"})
SPOOL_ISOLATION_MODES: frozenset[str] = frozenset({"workspace", "session", "global"})
DEFAULT_MAX_SPOOL_ENTRY_BYTES = 4 * 1024 * 1024
LEGACY_SECURITY_CONFIG_KEYS: tuple[str, ...] = ("restricted_bq_datasets", "allowed_bq_views_dataset", "enforce_governance_policy")
LEGACY_SECURITY_DOMAIN_MAP: dict[str, frozenset[str]] = {
    "restricted_bq_datasets": frozenset({"bigquery_guard", "bigquery", "bq"}),
    "allowed_bq_views_dataset": frozenset({"bigquery_guard", "bigquery", "bq"}),
    "enforce_governance_policy": frozenset({"governance_guard", "governance"}),
}


@dataclass(frozen=True)
class _CachedConfigEntry:
    stat_key: tuple[str, int, int]
    raw: dict[str, Any] | None
    error: str | None


_CONFIG_CACHE: dict[str, _CachedConfigEntry] = {}


def resolve_user_config_path(
    home: Path | None = None, env: Mapping[str, str] | None = None, os_name: str = os.name
) -> Path:
    """Resolve per-user `config.json` across POSIX (`~/.config` / `$XDG_CONFIG_HOME`) and Windows (`%APPDATA%` / `%LOCALAPPDATA%`)."""
    eff_home = home if home is not None else Path.home()
    eff_env = env if env is not None else os.environ
    primary = eff_home / ".config" / "context-guard" / "config.json"
    if primary.exists():
        return primary
    if (xdg_raw := str(eff_env.get("XDG_CONFIG_HOME") or "").strip()):
        xdg_candidate = Path(xdg_raw).expanduser() / "context-guard" / "config.json"
        if xdg_candidate.exists():
            return xdg_candidate
    if os_name == "nt":
        for var_name in ("APPDATA", "LOCALAPPDATA"):
            if (win_raw := str(eff_env.get(var_name) or "").strip()):
                win_candidate = Path(win_raw).expanduser() / "context-guard" / "config.json"
                if win_candidate.exists():
                    return win_candidate
    return primary


def _resolve_effective_config_path(config_path: Path | None, default_path: Path | None) -> Path:
    if config_path is not None:
        return config_path
    if (env_override := os.environ.get("CONTEXT_GUARD_CONFIG_PATH", "").strip()):
        return Path(env_override).expanduser()
    if default_path is not None and default_path != DEFAULT_USER_CONFIG_PATH:
        return default_path
    return resolve_user_config_path()


def cached_raw_config_status(config_path: Path | None = None, *, default_path: Path | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """Return `(raw_dict_copy, error_reason)` backed by `(realpath, st_mtime_ns, st_size)` cache.

    Missing files evict any stale entry for `realpath` and return `(None, None)` silently.
    Unreadable files (`PermissionError`, `IsADirectoryError`, `UnicodeDecodeError`) evict stale
    entries and return `(None, "cannot read config (<ExcType>)")` without caching transient I/O
    errors. Malformed or non-object JSON logs `warn` once per `(realpath, st_mtime_ns, st_size)`
    tuple and caches the error until the file changes on disk.
    """
    effective_path = _resolve_effective_config_path(config_path, default_path)
    try:
        st = os.stat(effective_path)
    except FileNotFoundError:
        if _CONFIG_CACHE:
            _CONFIG_CACHE.pop(os.path.realpath(effective_path), None)
        return None, None
    except OSError as exc:
        if _CONFIG_CACHE:
            _CONFIG_CACHE.pop(os.path.realpath(effective_path), None)
        return None, f"cannot read config ({type(exc).__name__})"

    realpath = os.path.realpath(effective_path)

    stat_key = (realpath, st.st_mtime_ns, st.st_size)
    cached = _CONFIG_CACHE.get(realpath)
    if cached is not None and cached.stat_key == stat_key:
        return (dict(cached.raw) if cached.raw is not None else None), cached.error

    try:
        raw_text = effective_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        _CONFIG_CACHE.pop(realpath, None)
        return None, None
    except (OSError, ValueError) as exc:
        _CONFIG_CACHE.pop(realpath, None)
        return None, f"cannot read config ({type(exc).__name__})"

    try:
        parsed = json.loads(raw_text)
    except (ValueError, TypeError):
        err = "invalid JSON syntax"
        warn(f"Invalid JSON syntax in {effective_path}")
        _CONFIG_CACHE[realpath] = _CachedConfigEntry(stat_key=stat_key, raw=None, error=err)
        return None, err

    if not isinstance(parsed, dict):
        err = f"config root must be a JSON object, got {type(parsed).__name__}"
        warn(f"Invalid config root in {effective_path}: {err}")
        _CONFIG_CACHE[realpath] = _CachedConfigEntry(stat_key=stat_key, raw=None, error=err)
        return None, err

    stored = dict(parsed)
    _CONFIG_CACHE[realpath] = _CachedConfigEntry(stat_key=stat_key, raw=stored, error=None)
    return dict(stored), None


def cached_raw_config(
    config_path: Path | None = None,
    *,
    default_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return a shallow copy of the parsed `config.json` dict, or `None` if absent/invalid."""
    raw, _ = cached_raw_config_status(config_path, default_path=default_path)
    return raw


def clear_config_cache() -> None:
    """Clear the in-memory `config.json` stat cache."""
    _CONFIG_CACHE.clear()


def default_runtime_config() -> dict[str, Any]:
    """Return clean default universal v4.4 runtime configuration."""
    return {
        "read_confirm_policy": "strict",
        "optimizers": {
            "range_trim": "active", "auto_outline": "active", "cli_rewrites": "auto",
            "output_spool": "off", "shell_edit_guard": "off", "subagent_model": "flash",
        },
        "integrations": {"atlassian_twg": "off", "cursor_spool_mcp": "off"},
        "spool": {"isolation": "workspace", "max_spool_entry_bytes": DEFAULT_MAX_SPOOL_ENTRY_BYTES},
        "keepalive": {"antigravity": dict(DEFAULT_KEEPALIVE_CONFIG), "claude": dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG)},
        "regret_window_steps": 2,
        "policy_packs": [],
        "model_labels": {},
        "repo_map_path": None, "workspace_root": None, "legacy_security_keys": (),
        "config_path": None, "config_error": None,
    }


def _parse_governor_config(raw_gov: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Validate optional `governor` config object and normalize string fields."""
    if raw_gov is None:
        return None, None
    if not isinstance(raw_gov, dict):
        return None, "invalid 'governor': expected object"
    gov_out: dict[str, Any] = {}
    for key in ("harness_build_id", "adapter_version"):
        val = raw_gov.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip():
                return None, f"invalid 'governor.{key}'"
            gov_out[key] = val.strip()
    for key in ("require_runtime_verified", "evidence_gate_required"):
        val = raw_gov.get(key)
        if val is not None:
            if not isinstance(val, bool):
                return None, f"invalid 'governor.{key}'"
            gov_out[key] = val
    rep_val = raw_gov.get("evidence_report")
    if rep_val is not None:
        if not isinstance(rep_val, dict):
            return None, "invalid 'governor.evidence_report'"
        gov_out["evidence_report"] = dict(rep_val)
    return gov_out, None


def load_runtime_config(config_path: Path | None = None) -> dict[str, Any]:
    """Pure loader validating universal config.json schema without writing state or emitting warnings."""
    defaults = default_runtime_config()
    eff_path = _resolve_effective_config_path(config_path, DEFAULT_USER_CONFIG_PATH)
    raw, err = cached_raw_config_status(config_path, default_path=DEFAULT_USER_CONFIG_PATH)
    if err is not None:
        return {**defaults, "config_path": str(eff_path), "config_error": err}
    if raw is None:
        return {**defaults, "config_path": str(eff_path)}

    read_policy = normalize_read_confirm_policy(raw.get("read_confirm_policy", "strict"), KNOWN_HARNESSES)
    if read_policy is None:
        return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'read_confirm_policy'"}

    opt_out = dict(defaults["optimizers"])
    raw_opts = raw.get("optimizers")
    if raw_opts is not None:
        if not isinstance(raw_opts, dict):
            return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'optimizers': expected object"}
        for key in ("range_trim", "auto_outline", "output_spool", "dynamic_tool_mutation"):
            if key in raw_opts:
                val = raw_opts[key]
                if not isinstance(val, str) or val not in OPTIMIZER_MODES:
                    return {**defaults, "config_path": str(eff_path), "config_error": f"invalid 'optimizers.{key}'"}
                opt_out[key] = val
        if "cli_rewrites" in raw_opts:
            cval = raw_opts["cli_rewrites"]
            if not isinstance(cval, str) or cval not in CLI_REWRITE_MODES:
                return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'optimizers.cli_rewrites'"}
            opt_out["cli_rewrites"] = cval
        if "shell_edit_guard" in raw_opts:
            sval = raw_opts["shell_edit_guard"]
            if not isinstance(sval, str) or sval not in SHELL_EDIT_GUARD_MODES:
                return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'optimizers.shell_edit_guard'"}
            opt_out["shell_edit_guard"] = sval
        if "subagent_model" in raw_opts:
            smval = raw_opts["subagent_model"]
            if not isinstance(smval, str) or smval not in SUBAGENT_MODEL_MODES:
                return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'optimizers.subagent_model'"}
            opt_out["subagent_model"] = smval

    int_out = dict(defaults["integrations"])
    raw_ints = raw.get("integrations")
    if raw_ints is not None:
        if not isinstance(raw_ints, dict):
            return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'integrations': expected object"}
        for key in ("atlassian_twg", "cursor_spool_mcp"):
            if key in raw_ints:
                val = raw_ints[key]
                if not isinstance(val, str) or val not in INTEGRATION_MODES:
                    return {**defaults, "config_path": str(eff_path), "config_error": f"invalid 'integrations.{key}'"}
                int_out[key] = val

    regret_raw = raw.get("regret_window_steps", 2)
    if isinstance(regret_raw, bool) or not isinstance(regret_raw, int) or regret_raw < 1:
        return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'regret_window_steps'"}

    raw_packs = raw.get("policy_packs", [])
    if not isinstance(raw_packs, list) or any(not isinstance(item, dict) for item in raw_packs):
        return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'policy_packs': expected list"}

    raw_labels = raw.get("model_labels", {})
    if not isinstance(raw_labels, dict):
        return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'model_labels': expected object"}
    model_labels = {h: v.strip() for h, v in raw_labels.items() if h in KNOWN_HARNESSES and isinstance(v, str) and v.strip()}
    legacy_keys = tuple(k for k in LEGACY_SECURITY_CONFIG_KEYS if raw.get(k) not in (None, False, "", []))
    ws_raw = raw.get("workspace_root")
    workspace_root = str(Path(ws_raw).expanduser()) if isinstance(ws_raw, str) and ws_raw.strip() else None
    rm_raw = raw.get("repo_map_path")
    repo_map_path = str(Path(rm_raw).expanduser()) if isinstance(rm_raw, str) and rm_raw.strip() else None
    spool_out = dict(defaults["spool"])
    if "spool" in raw:
        if not isinstance((raw_sp := raw["spool"]), dict) or not isinstance((sval := raw_sp.get("isolation", "workspace")), str) or sval not in SPOOL_ISOLATION_MODES:
            return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'spool'"}
        spool_out["isolation"] = sval
        if "max_spool_entry_bytes" in raw_sp:
            if isinstance((mval := raw_sp["max_spool_entry_bytes"]), bool) or not isinstance(mval, int) or mval < 1:
                return {**defaults, "config_path": str(eff_path), "config_error": "invalid 'spool'"}
            spool_out["max_spool_entry_bytes"] = mval

    ka_out: dict[str, Any] = {
        "antigravity": dict(DEFAULT_KEEPALIVE_CONFIG),
        "claude": dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG),
    }
    ka_err: str | None = None
    cl_ka_err: str | None = None
    if "keepalive" in raw:
        raw_ka = raw.get("keepalive")
        ka_out, ka_err = parse_keepalive_config(raw_ka)
        cl_out, cl_ka_err = parse_claude_keepalive_config(raw_ka)
        ka_out = {**ka_out, "claude": cl_out}
        if not isinstance(raw_ka, dict):
            cl_ka_err = None

    gov_out, gov_err = _parse_governor_config(raw.get("governor"))
    if gov_err is not None:
        return {**defaults, "config_path": str(eff_path), "config_error": gov_err}

    out: dict[str, Any] = {
        "read_confirm_policy": read_policy, "optimizers": opt_out, "integrations": int_out,
        "regret_window_steps": regret_raw, "policy_packs": [dict(p) for p in raw_packs],
        "model_labels": model_labels, "repo_map_path": repo_map_path, "workspace_root": workspace_root,
        "legacy_security_keys": legacy_keys, "spool": spool_out, "keepalive": ka_out,
        **({"keepalive_config_error": ka_err} if ka_err is not None else {}),
        **({"claude_keepalive_config_error": cl_ka_err} if cl_ka_err is not None else {}),
        **({"concise_rules": raw["concise_rules"]} if "concise_rules" in raw else {}),
        "config_path": str(eff_path), "config_error": None,
    }
    if gov_out is not None:
        out["governor"] = gov_out
    return out


_RTK_CMD_RE = re.compile(r"(?:^|[\s;|&(/\\])rtk(?:\.exe)?(?=$|[\s;|&)])")


def _parse_hooks_section_for_rtk(cfg_file: Path) -> Any:
    try:
        raw_text = cfg_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        warn(f"unable to read hook config {cfg_file}: {type(exc).__name__}: {exc}")
        return None
    try:
        parsed = json.loads(raw_text)
    except (ValueError, TypeError) as exc:
        warn(f"corrupt JSON in hook config {cfg_file}: {exc}")
        return None
    if not isinstance(parsed, Mapping):
        warn(f"invalid JSON root in hook config {cfg_file}: expected object")
        return None
    return parsed.get("hooks")


def scan_hooks_for_rtk(cwd: str | Path | None = None, *, home: Path | None = None) -> bool:
    """Return True if Claude or Cursor user/workspace hook configs invoke `rtk`."""
    roots = [home or Path.home()] + ([Path(cwd)] if cwd else [])
    rels = ((".claude", "settings.json"), (".claude", "settings.local.json"), (".cursor", "hooks.json"))
    queue = [h for r in roots for p in rels if (h := _parse_hooks_section_for_rtk(r.joinpath(*p))) is not None]
    while queue:
        cur = queue.pop()
        if isinstance(cur, Mapping):
            if isinstance((cmd := cur.get("command")), str) and _RTK_CMD_RE.search(cmd):
                return True
            queue.extend(val for key, val in cur.items() if key != "command")
        elif isinstance(cur, list):
            queue.extend(cur)
    return False
