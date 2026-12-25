"""Opt-in Claude prompt-cache keep-alive config, transcript inspection, and fuse registry."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

from core.cold_cache import parse_iso_ts
from core.contracts import KEEPALIVE_MARKER_PREFIX
from core.platform_io import (
    LOCK_EX,
    LOCK_UN,
    check_unsafe_link,
    coerce_float,
    coerce_int,
    flock,
    read_json_object_or_quarantine,
    resolve_plugin_root,
    write_json_atomic,
)

CLAUDE_KEEPALIVE_SCHEMA_VERSION = 1
CLAUDE_KEEPALIVE_MODES: frozenset[str] = frozenset({"off", "shadow", "active"})
CLAUDE_KEEPALIVE_AUTH_MODES: frozenset[str] = frozenset({"api_key", "any"})
COMMERCIAL_PROVIDER_ENV_FLAGS: tuple[str, ...] = (
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
)
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes"})
CLAUDE_KEEPALIVE_FAILURE_BACKOFF_SECONDS = 600
CLAUDE_KEEPALIVE_INFLIGHT_RESERVE_SECONDS = 120
CLAUDE_KEEPALIVE_STALE_PRUNE_SECONDS = 172_800
DEFAULT_CLAUDE_HEAD_BYTES = 65_536
DEFAULT_CLAUDE_TAIL_BYTES = 4_194_304
DEFAULT_CLAUDE_PROJECTS_DIR = Path.home() / ".claude" / "projects"
DEFAULT_CLAUDE_KEEPALIVE_REGISTRY_PATH = resolve_plugin_root() / "telemetry" / "claude_keepalive_registry.json"
CLAUDE_HEARTBEAT_PROMPT_TEMPLATE = (
    f"{KEEPALIVE_MARKER_PREFIX}{{nonce}}] Cache keep-alive ping #{{seq}}/{{max_pings}}. "
    "Reply with exactly OK. Do not call tools or edit files."
)

DEFAULT_CLAUDE_KEEPALIVE_CONFIG: dict[str, Any] = {
    "mode": "off",
    "auth_mode": "api_key",
    "interval_seconds": 3_000,
    "max_gap_seconds": 3_480,
    "max_pings": 3,
    "min_context_tokens": 100_000,
    "max_sessions": 3,
    "max_transcript_bytes": 536_870_912,
    "timeout_seconds": 45,
    "min_cache_read_ratio": 0.90,
    "max_cache_write_ratio": 0.25,
    "poll_seconds": 60,
}

_USAGE_KEYS = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_EFFORT_RE = re.compile(r"^[a-z]{1,16}$")
_PERMISSION_MODE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,31}$")
_RELOCATED_MARKERS = (b'"type":"relocated"', b'"type": "relocated"')
if sys.platform == "win32":
    _OPEN_READ_FLAGS = os.O_RDONLY | os.O_BINARY
else:
    _OPEN_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW


@dataclass(frozen=True)
class ClaudeCandidate:
    """Validated idle Claude transcript snapshot eligible for keep-alive checks."""

    session_id: str
    transcript_path: str
    cwd: str
    model: str
    effort: str
    permission_mode: str
    last_call_ts: float
    context_tokens: int
    file_size: int
    file_mtime_ns: int


@dataclass(frozen=True)
class ClaudeInspectResult:
    """Outcome of inspecting one Claude transcript head and tail."""

    candidate: ClaudeCandidate | None
    skip_reason: str | None


@dataclass(frozen=True)
class ClaudePingResult:
    """Result and cache telemetry from one `claude -p --resume` keep-alive attempt."""

    ok: bool
    nonce: str
    now: float
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    ephemeral_5m_only: bool = False
    error: str | None = None
    abort_session: bool = False
    duration_ms: int = 0


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _parse_int(raw: Mapping[str, Any], key: str, default: int, lo: int, hi: int) -> tuple[int, str | None]:
    if key not in raw:
        return default, None
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
        return default, f"invalid 'keepalive.claude.{key}'"
    return val, None


def _parse_float(raw: Mapping[str, Any], key: str, default: float, lo: float, hi: float) -> tuple[float, str | None]:
    if key not in raw:
        return default, None
    val = raw[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return default, f"invalid 'keepalive.claude.{key}'"
    fval = float(val)
    if not math.isfinite(fval) or fval < lo or fval > hi:
        return default, f"invalid 'keepalive.claude.{key}'"
    return fval, None


def parse_claude_keepalive_config(raw_ka: Any) -> tuple[dict[str, Any], str | None]:
    """Validate optional `keepalive.claude` block, defaulting safely to `mode='off'`."""
    out = dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG)
    if raw_ka is None:
        return out, None
    if not isinstance(raw_ka, dict):
        return out, "invalid 'keepalive': expected object"
    raw_cl = raw_ka.get("claude")
    if raw_cl is None:
        return out, None
    if not isinstance(raw_cl, dict):
        return out, "invalid 'keepalive.claude': expected object"
    if "mode" in raw_cl:
        mval = raw_cl["mode"]
        if not isinstance(mval, str) or mval not in CLAUDE_KEEPALIVE_MODES:
            return dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG), "invalid 'keepalive.claude.mode'"
        out["mode"] = mval
    if "auth_mode" in raw_cl:
        aval = raw_cl["auth_mode"]
        if not isinstance(aval, str) or aval not in CLAUDE_KEEPALIVE_AUTH_MODES:
            return dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG), "invalid 'keepalive.claude.auth_mode'"
        out["auth_mode"] = aval

    int_specs = (
        ("interval_seconds", 1_800, 3_300),
        ("max_pings", 1, 4),
        ("min_context_tokens", 50_000, 1_000_000),
        ("max_sessions", 1, 10),
        ("max_transcript_bytes", 10_485_760, 1_073_741_824),
        ("timeout_seconds", 10, 120),
        ("poll_seconds", 15, 300),
    )
    for key, lo, hi in int_specs:
        parsed, err = _parse_int(raw_cl, key, int(out[key]), lo, hi)
        if err is not None:
            return dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG), err
        out[key] = parsed

    parsed_gap, err = _parse_int(raw_cl, "max_gap_seconds", int(out["max_gap_seconds"]), int(out["interval_seconds"]) + 60, 3_540)
    if err is not None:
        return dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG), err
    out["max_gap_seconds"] = parsed_gap

    for fkey, flo, fhi in (("min_cache_read_ratio", 0.50, 1.00), ("max_cache_write_ratio", 0.05, 1.00)):
        fval, ferr = _parse_float(raw_cl, fkey, float(out[fkey]), flo, fhi)
        if ferr is not None:
            return dict(DEFAULT_CLAUDE_KEEPALIVE_CONFIG), ferr
        out[fkey] = fval
    return out, None


def is_valid_claude_session_id(value: Any) -> bool:
    """Return True when `value` is a safe session identifier (blocks CLI option injection)."""
    return isinstance(value, str) and bool(_SESSION_ID_RE.match(value))


def is_valid_claude_model(value: Any) -> bool:
    """Return True when `value` is a safe non-flag, non-synthetic Claude model identifier."""
    return isinstance(value, str) and bool(value) and not value.startswith("<") and bool(_MODEL_RE.match(value))


def is_valid_claude_effort(value: Any) -> bool:
    """Return True when `value` is a safe non-flag Claude reasoning effort level."""
    return isinstance(value, str) and bool(_EFFORT_RE.match(value))


def is_valid_claude_permission_mode(value: Any) -> bool:
    """Return True when `value` is a safe non-flag Claude permission mode."""
    return isinstance(value, str) and bool(_PERMISSION_MODE_RE.match(value))


def has_commercial_claude_auth(env: Mapping[str, str] | None = None) -> bool:
    """Return True when `env` provides an explicit API key or commercial 3P provider flag."""
    source: Mapping[str, str] = os.environ if env is None else env
    raw_key = source.get("ANTHROPIC_API_KEY")
    if isinstance(raw_key, str) and raw_key.strip():
        return True
    for flag in COMMERCIAL_PROVIDER_ENV_FLAGS:
        raw_flag = source.get(flag)
        if isinstance(raw_flag, str) and raw_flag.strip().lower() in _TRUTHY_ENV_VALUES:
            return True
    return False


def build_claude_ping_env(auth_mode: str, env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Copy `env` for a keep-alive CLI subprocess, stripping OAuth tokens in `api_key` mode."""
    source: Mapping[str, str] = os.environ if env is None else env
    child_env = dict(source)
    if auth_mode == "api_key":
        if os.name == "nt":
            for key in [k for k in child_env if k.upper() == "CLAUDE_CODE_OAUTH_TOKEN"]:
                child_env.pop(key, None)
        else:
            child_env.pop("CLAUDE_CODE_OAUTH_TOKEN", None)
    return child_env


def empty_claude_registry() -> dict[str, Any]:
    """Return a fresh Claude keep-alive registry structure."""
    return {"schema_version": CLAUDE_KEEPALIVE_SCHEMA_VERSION, "sessions": {}}


def normalize_claude_registry(raw: Any) -> dict[str, Any]:
    """Validate top-level Claude registry object, dropping malformed session rows."""
    if not isinstance(raw, Mapping):
        return empty_claude_registry()
    raw_sessions = raw.get("sessions")
    if not isinstance(raw_sessions, Mapping):
        return empty_claude_registry()
    sessions = {
        str(sid): dict(row)
        for sid, row in raw_sessions.items()
        if is_valid_claude_session_id(sid) and isinstance(row, Mapping)
    }
    return {"schema_version": CLAUDE_KEEPALIVE_SCHEMA_VERSION, "sessions": sessions}


def _read_head_and_tail_bytes(fh: Any, size: int, head_bytes: int, tail_bytes: int) -> tuple[bytes, bytes, int]:
    head = fh.read(min(size, max(0, head_bytes)))
    tail_start = max(0, size - max(0, tail_bytes))
    tail_len = max(0, size - tail_start)
    fh.seek(tail_start)
    tail = fh.read(tail_len)
    return head, tail, tail_start


def _parse_head_metadata(head_raw: bytes) -> tuple[str, str]:
    head_cwd = ""
    head_pm = ""
    for line in head_raw.decode("utf-8", errors="replace").split("\n"):
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        if not head_cwd:
            raw_cwd = obj.get("cwd")
            if isinstance(raw_cwd, str) and raw_cwd.strip():
                head_cwd = raw_cwd.strip()
        if not head_pm:
            raw_pm = obj.get("permissionMode")
            if isinstance(raw_pm, str) and raw_pm.strip():
                head_pm = raw_pm.strip()
        if head_cwd and head_pm:
            break
    return head_cwd, head_pm


def _parse_ttl_flag(usage: Mapping[str, Any]) -> str:
    created = usage.get("cache_creation")
    if not isinstance(created, Mapping):
        return ""
    e1h = _count(created.get("ephemeral_1h_input_tokens"))
    e5m = _count(created.get("ephemeral_5m_input_tokens"))
    if e1h > 0 and e5m == 0:
        return "1h"
    if e1h > 0 and e5m > 0:
        return "mixed"
    if e5m > 0:
        return "5m"
    return ""


def _parse_tail_state(tail_raw: bytes, tail_start: int) -> tuple[dict[str, Any] | None, str, str, str | None]:
    text = tail_raw.decode("utf-8", errors="replace")
    if tail_start > 0:
        newline = text.find("\n")
        text = "" if newline < 0 else text[newline + 1:]

    last_pm = ""
    ttl_flag = ""
    last_asst: dict[str, Any] | None = None
    saw_compact = False
    saw_pending_user = False
    for line in reversed(text.split("\n")):
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("isSidechain") is True:
            continue
        if not last_pm:
            raw_pm = obj.get("permissionMode")
            if isinstance(raw_pm, str) and raw_pm.strip():
                last_pm = raw_pm.strip()
        if obj.get("type") == "system" and obj.get("subtype") == "compact_boundary":
            if last_asst is None:
                saw_compact = True
                continue
            break
        if obj.get("type") == "user":
            if last_asst is None and obj.get("isMeta") is not True:
                saw_pending_user = True
            continue
        if obj.get("type") != "assistant":
            continue
        msg = obj.get("message")
        usage = msg.get("usage") if isinstance(msg, Mapping) else None
        if not isinstance(usage, Mapping):
            continue
        ctx = sum(_count(usage.get(k)) for k in _USAGE_KEYS)
        if ctx <= 0:
            continue
        if not ttl_flag:
            ttl_flag = _parse_ttl_flag(usage)
        if last_asst is None:
            if saw_compact:
                return None, last_pm, ttl_flag, "compact_boundary"
            if saw_pending_user:
                return None, last_pm, ttl_flag, "mid_turn"
            last_asst = {
                "timestamp": obj.get("timestamp"),
                "model": msg.get("model") if isinstance(msg, Mapping) else None,
                "stop_reason": msg.get("stop_reason") if isinstance(msg, Mapping) else None,
                "effort": obj.get("effort"),
                "context_tokens": ctx,
            }
        if last_pm and ttl_flag:
            break
    if last_asst is None:
        reason = "compact_boundary" if saw_compact else ("mid_turn" if saw_pending_user else "no_call_ts")
        return None, last_pm, ttl_flag, reason
    return last_asst, last_pm, ttl_flag, None


def inspect_claude_transcript(
    path: Path,
    *,
    max_transcript_bytes: int = DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_transcript_bytes"],
    head_bytes: int = DEFAULT_CLAUDE_HEAD_BYTES,
    tail_bytes: int = DEFAULT_CLAUDE_TAIL_BYTES,
) -> ClaudeInspectResult:
    """Inspect transcript head/tail without full-file reads and validate eligibility metadata."""
    session_id = path.stem
    if not is_valid_claude_session_id(session_id):
        return ClaudeInspectResult(None, "invalid_session_id")
    if check_unsafe_link(path):
        return ClaudeInspectResult(None, "unsafe_link")
    try:
        st_pre = path.stat()
    except OSError:
        return ClaudeInspectResult(None, "unreadable")
    if not stat.S_ISREG(st_pre.st_mode):
        return ClaudeInspectResult(None, "not_regular_file")
    if st_pre.st_size == 0:
        return ClaudeInspectResult(None, "empty")
    if st_pre.st_size > max_transcript_bytes:
        return ClaudeInspectResult(None, "transcript_too_large")
    try:
        fd = os.open(str(path), _OPEN_READ_FLAGS)
    except OSError:
        return ClaudeInspectResult(None, "unreadable")
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return ClaudeInspectResult(None, "not_regular_file")
            if st.st_size == 0:
                return ClaudeInspectResult(None, "empty")
            if st.st_size > max_transcript_bytes:
                return ClaudeInspectResult(None, "transcript_too_large")
            head_raw, tail_raw, tail_start = _read_head_and_tail_bytes(fh, st.st_size, head_bytes, tail_bytes)
    except OSError:
        return ClaudeInspectResult(None, "unreadable")

    if any(marker in head_raw or marker in tail_raw for marker in _RELOCATED_MARKERS):
        return ClaudeInspectResult(None, "relocated")

    head_cwd, head_pm = _parse_head_metadata(head_raw)
    last_asst, last_pm, ttl_flag, tail_err = _parse_tail_state(tail_raw, tail_start)
    if tail_err is not None or last_asst is None:
        return ClaudeInspectResult(None, tail_err or "no_call_ts")
    if last_asst.get("stop_reason") != "end_turn":
        return ClaudeInspectResult(None, "mid_turn")
    last_call_ts = parse_iso_ts(last_asst.get("timestamp"))
    if last_call_ts is None:
        return ClaudeInspectResult(None, "no_call_ts")
    raw_model = last_asst.get("model")
    model = raw_model.strip() if isinstance(raw_model, str) else ""
    if not is_valid_claude_model(model):
        return ClaudeInspectResult(None, "invalid_model")
    if ttl_flag != "1h":
        return ClaudeInspectResult(None, "not_1h_ttl")
    if not head_cwd or not os.path.isabs(head_cwd) or not os.path.isdir(head_cwd):
        return ClaudeInspectResult(None, "invalid_cwd")

    raw_effort = last_asst.get("effort")
    effort = raw_effort.strip() if isinstance(raw_effort, str) and is_valid_claude_effort(raw_effort.strip()) else ""
    pm = last_pm if is_valid_claude_permission_mode(last_pm) else (head_pm if is_valid_claude_permission_mode(head_pm) else "")
    return ClaudeInspectResult(
        ClaudeCandidate(
            session_id=session_id,
            transcript_path=str(path),
            cwd=head_cwd,
            model=model,
            effort=effort,
            permission_mode=pm,
            last_call_ts=last_call_ts,
            context_tokens=int(last_asst["context_tokens"]),
            file_size=int(st.st_size),
            file_mtime_ns=int(st.st_mtime_ns),
        ),
        None,
    )


def sync_entry_with_candidate(entry: Mapping[str, Any] | None, cand: ClaudeCandidate) -> dict[str, Any]:
    """Upsert registry state for `cand`, resetting the fuse when `last_call_ts` advances."""
    prev_call_ts = coerce_float(entry.get("last_call_ts"), 0.0) if isinstance(entry, Mapping) else 0.0
    if not isinstance(entry, Mapping) or cand.last_call_ts > prev_call_ts:
        return {
            "session_id": cand.session_id,
            "model": cand.model,
            "context_tokens": cand.context_tokens,
            "last_call_ts": cand.last_call_ts,
            "file_size": cand.file_size,
            "file_mtime_ns": cand.file_mtime_ns,
            "last_ping_ts": None,
            "last_ping_nonce": None,
            "pings_sent": 0,
            "cooldown_until_ts": 0.0,
            "aborted": False,
            "abort_reason": None,
            "last_error": None,
        }
    if cand.last_call_ts < prev_call_ts:
        return dict(entry)
    updated = dict(entry)
    updated["session_id"] = cand.session_id
    updated["model"] = cand.model
    updated["context_tokens"] = cand.context_tokens
    updated["file_size"] = cand.file_size
    updated["file_mtime_ns"] = cand.file_mtime_ns
    return updated


def evaluate_claude_eligibility(
    entry: Mapping[str, Any],
    cand: ClaudeCandidate,
    *,
    cfg: Mapping[str, Any],
    now: float,
) -> tuple[bool, str]:
    """Return `(eligible, reason)` checking abort latch, floor, fuse, cooldown, and TTL window."""
    if bool(entry.get("aborted", False)):
        return False, "aborted"
    min_ctx = coerce_int(cfg.get("min_context_tokens"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["min_context_tokens"])
    if cand.context_tokens < min_ctx:
        return False, "ctx_below_min"
    max_pings = coerce_int(cfg.get("max_pings"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_pings"])
    if coerce_int(entry.get("pings_sent"), 0) >= max_pings:
        return False, "fuse_exhausted"
    if now < coerce_float(entry.get("cooldown_until_ts"), 0.0):
        return False, "cooldown"
    anchor_ts = max(cand.last_call_ts, coerce_float(entry.get("last_ping_ts"), 0.0))
    gap = now - anchor_ts
    max_gap = coerce_int(cfg.get("max_gap_seconds"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_gap_seconds"])
    interval = coerce_int(cfg.get("interval_seconds"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["interval_seconds"])
    if gap > max_gap:
        return False, "stale_gap"
    if gap < interval:
        return False, "too_soon"
    return True, "eligible"


def verify_claude_ping_response(
    payload: Any,
    *,
    expected_prev_ctx: int,
    cfg: Mapping[str, Any],
) -> tuple[bool, int, int, bool, str | None, bool]:
    """Validate `claude -p --output-format json` cache telemetry fail-closed against prior context."""
    if not isinstance(payload, Mapping):
        return False, 0, 0, False, "invalid_json", True
    if payload.get("is_error") is True:
        return False, 0, 0, False, "cli_is_error", False
    usage = payload.get("usage")
    if not isinstance(usage, Mapping):
        return False, 0, 0, False, "missing_usage", True
    cache_read = _count(usage.get("cache_read_input_tokens"))
    cache_write = _count(usage.get("cache_creation_input_tokens"))
    ttl_flag = _parse_ttl_flag(usage)
    if ttl_flag == "5m":
        return False, cache_read, cache_write, True, "response_5m_ttl", True
    if ttl_flag == "mixed":
        return False, cache_read, cache_write, False, "response_mixed_ttl", True
    min_read_ratio = coerce_float(
        cfg.get("min_cache_read_ratio"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["min_cache_read_ratio"]
    )
    max_write_ratio = coerce_float(
        cfg.get("max_cache_write_ratio"), DEFAULT_CLAUDE_KEEPALIVE_CONFIG["max_cache_write_ratio"]
    )
    if expected_prev_ctx <= 0 or cache_read < min_read_ratio * expected_prev_ctx:
        return False, cache_read, cache_write, False, "cache_read_ratio_low", True
    if cache_write > max_write_ratio * expected_prev_ctx:
        return False, cache_read, cache_write, False, "cache_write_ratio_high", True
    return True, cache_read, cache_write, False, None, False


def record_claude_ping_attempt(entry: Mapping[str, Any], result: ClaudePingResult) -> dict[str, Any]:
    """Return updated session row after a ping attempt, latching `aborted` on structural failure."""
    updated = dict(entry)
    updated["last_ping_nonce"] = result.nonce
    if result.ok:
        updated["pings_sent"] = max(0, coerce_int(updated.get("pings_sent"), 0)) + 1
        updated["last_ping_ts"] = result.now
        updated["cooldown_until_ts"] = 0.0
        updated["last_error"] = None
        updated["last_cache_read_tokens"] = result.cache_read_tokens
        updated["last_cache_write_tokens"] = result.cache_write_tokens
        updated["last_duration_ms"] = result.duration_ms
        return updated
    err_text = str(result.error or "ping_failed")
    updated["last_error"] = err_text[:240]
    if result.abort_session:
        updated["aborted"] = True
        updated["abort_reason"] = err_text[:120]
    else:
        updated["cooldown_until_ts"] = result.now + CLAUDE_KEEPALIVE_FAILURE_BACKOFF_SECONDS
    return updated


def prune_stale_claude_entries(
    registry: dict[str, Any],
    *,
    now: float,
    max_age_seconds: int = CLAUDE_KEEPALIVE_STALE_PRUNE_SECONDS,
) -> int:
    """Drop Claude sessions untouched for more than `max_age_seconds`; return removed count."""
    sessions = registry.get("sessions")
    if not isinstance(sessions, dict):
        registry["sessions"] = {}
        return 0
    cutoff = now - max(1, coerce_int(max_age_seconds, CLAUDE_KEEPALIVE_STALE_PRUNE_SECONDS))
    stale = [
        sid
        for sid, row in sessions.items()
        if max(coerce_float(row.get("last_call_ts"), 0.0), coerce_float(row.get("last_ping_ts"), 0.0)) < cutoff
    ]
    for sid in stale:
        del sessions[sid]
    return len(stale)


@contextmanager
def _registry_lock(registry_path: Path) -> Iterator[None]:
    registry_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = registry_path.with_suffix(".lock")
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        flock(lock_fh.fileno(), LOCK_EX)
        try:
            yield
        finally:
            flock(lock_fh.fileno(), LOCK_UN)


def update_claude_registry_locked(
    registry_path: Path,
    mutator: Callable[[dict[str, Any]], bool],
) -> dict[str, Any]:
    """Read, mutate, and atomically rewrite `registry_path` under an exclusive `flock`."""
    with _registry_lock(registry_path):
        reg = normalize_claude_registry(read_json_object_or_quarantine(registry_path))
        if mutator(reg):
            write_json_atomic(registry_path, reg, prefix=".cg_clka.", mode=0o600)
        return reg
