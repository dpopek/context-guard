"""Opt-in Antigravity prompt-cache keep-alive state machine and locked registry."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
from typing import Any

from core.contracts import KEEPALIVE_MARKER_PREFIX
from core.platform_io import (
    LOCK_EX,
    LOCK_UN,
    coerce_float,
    coerce_int,
    flock,
    read_json_object_or_quarantine,
    resolve_plugin_root,
    warn,
    write_json_atomic,
)

HEARTBEAT_PREFIX = KEEPALIVE_MARKER_PREFIX
HEARTBEAT_PROMPT_TEMPLATE = (
    "[cg-keepalive:{nonce}] Cache keep-alive ping #{seq}/{max_pings}. "
    "Reply with exactly OK. Do not call tools or edit files."
)
KEEPALIVE_SCHEMA_VERSION = 1
KEEPALIVE_MODES: frozenset[str] = frozenset({"off", "shadow", "active"})
KEEPALIVE_STALE_PRUNE_SECONDS = 86_400
KEEPALIVE_FAILURE_BACKOFF_SECONDS = 300
KEEPALIVE_INFLIGHT_RESERVE_SECONDS = 30
_CONVERSATION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

DEFAULT_KEEPALIVE_CONFIG: dict[str, Any] = {
    "mode": "off",
    "interval_seconds": 210,
    "max_gap_seconds": 300,
    "max_pings": 6,
    "min_context_tokens": 100_000,
    "max_idle_after_user_seconds": 1_800,
    "poll_seconds": 15,
}

DEFAULT_KEEPALIVE_REGISTRY_PATH = resolve_plugin_root() / "telemetry" / "keepalive_registry.json"


def parse_keepalive_int(raw_ag: Mapping[str, Any], key: str, default: int, lo: int, hi: int) -> tuple[int, str | None]:
    """Validate one bounded integer option inside `keepalive.antigravity`."""
    if key not in raw_ag:
        return default, None
    val = raw_ag[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
        return default, f"invalid 'keepalive.antigravity.{key}'"
    return val, None


def parse_keepalive_config(raw_ka: Any) -> tuple[dict[str, Any], str | None]:
    """Validate optional `keepalive.antigravity` block, defaulting safely to `mode='off'`."""
    out = dict(DEFAULT_KEEPALIVE_CONFIG)
    if raw_ka is None:
        return {"antigravity": out}, None
    if not isinstance(raw_ka, dict):
        return {"antigravity": out}, "invalid 'keepalive': expected object"
    raw_ag = raw_ka.get("antigravity")
    if raw_ag is None:
        return {"antigravity": out}, None
    if not isinstance(raw_ag, dict):
        return {"antigravity": out}, "invalid 'keepalive.antigravity': expected object"
    if "mode" in raw_ag:
        mval = raw_ag["mode"]
        if not isinstance(mval, str) or mval not in KEEPALIVE_MODES:
            return {"antigravity": out}, "invalid 'keepalive.antigravity.mode'"
        out["mode"] = mval
    for key, lo, hi in (("interval_seconds", 120, 270), ("max_pings", 1, 10), ("min_context_tokens", 30_000, 1_000_000), ("poll_seconds", 5, 60)):
        parsed, err = parse_keepalive_int(raw_ag, key, int(out[key]), lo, hi)
        if err is not None:
            return {"antigravity": dict(DEFAULT_KEEPALIVE_CONFIG)}, err
        out[key] = parsed
    parsed_gap, err = parse_keepalive_int(raw_ag, "max_gap_seconds", int(out["max_gap_seconds"]), int(out["interval_seconds"]) + 15, 360)
    if err is not None:
        return {"antigravity": dict(DEFAULT_KEEPALIVE_CONFIG)}, err
    out["max_gap_seconds"] = parsed_gap
    parsed_idle, err = parse_keepalive_int(raw_ag, "max_idle_after_user_seconds", int(out["max_idle_after_user_seconds"]), int(out["interval_seconds"]), 3_600)
    if err is not None:
        return {"antigravity": dict(DEFAULT_KEEPALIVE_CONFIG)}, err
    out["max_idle_after_user_seconds"] = parsed_idle
    return {"antigravity": out}, None


def empty_registry() -> dict[str, Any]:
    """Return a fresh keep-alive registry structure."""
    return {"schema_version": KEEPALIVE_SCHEMA_VERSION, "conversations": {}}


def is_valid_conversation_id(value: Any) -> bool:
    """Return True when `value` is a safe identifier (blocks CLI option injection)."""
    return isinstance(value, str) and bool(_CONVERSATION_ID_RE.match(value))


def is_keepalive_message(text: str | None) -> bool:
    """Return True when `text` starts with the Context-Guard keep-alive marker."""
    return isinstance(text, str) and text.lstrip().startswith(HEARTBEAT_PREFIX)


def _user_input_digest(text: str | None) -> str:
    if not isinstance(text, str):
        return ""
    stripped = text.strip()
    return hashlib.sha256(stripped.encode("utf-8", errors="replace")).hexdigest()[:16] if stripped else ""


@dataclass(frozen=True)
class InvocationSnapshot:
    """Immutable invocation state recorded for keep-alive fuse evaluation."""

    conversation_id: str
    invocation_num: int
    last_user_input: str | None
    last_call_ts: float
    context_tokens: int
    model: str
    now: float
    reset_context: bool = False
    turn_kind: str = ""
    turn_step_idx: int = -1
    rewind_step_idx: int | None = None


@dataclass(frozen=True)
class InvocationMeta:
    """Compact transcript telemetry passed from `hooks.pre_invocation`."""

    last_call_ts: float
    context_tokens: int
    model: str
    now: float
    is_compact: bool = False
    turn_kind: str = ""
    turn_step_idx: int = -1
    rewind_step_idx: int | None = None


@dataclass(frozen=True)
class PingOutcome:
    """Result of one keep-alive send attempt."""

    nonce: str
    ok: bool
    now: float
    error: str | None = None
    backoff_seconds: int = KEEPALIVE_FAILURE_BACKOFF_SECONDS


def normalize_registry(raw: Any) -> dict[str, Any]:
    """Validate top-level registry object, dropping malformed conversation rows."""
    if not isinstance(raw, Mapping):
        return empty_registry()
    raw_convs = raw.get("conversations")
    if not isinstance(raw_convs, Mapping):
        return empty_registry()
    convs = {
        str(cid): dict(row)
        for cid, row in raw_convs.items()
        if is_valid_conversation_id(cid) and isinstance(row, Mapping)
    }
    return {"schema_version": KEEPALIVE_SCHEMA_VERSION, "conversations": convs}


def apply_pre_invocation_update(
    entry: dict[str, Any] | None,
    snap: InvocationSnapshot,
) -> dict[str, Any]:
    """Update a conversation entry on `PreInvocation`, resetting the fuse only on real user turns."""
    cur = dict(entry) if isinstance(entry, Mapping) else {}
    now_f = coerce_float(snap.now, 0.0)
    prev_call_ts = coerce_float(cur.get("last_call_ts"), 0.0)
    next_call_ts = max(prev_call_ts, coerce_float(snap.last_call_ts, 0.0))
    if next_call_ts <= 0.0:
        next_call_ts = now_f
    eff_ctx = max(0, coerce_int(snap.context_tokens, 0))
    prev_ctx = max(0, coerce_int(cur.get("context_tokens"), 0))
    next_ctx = eff_ctx if eff_ctx > 0 else (0 if snap.reset_context else prev_ctx)
    clean_model = snap.model.strip() if isinstance(snap.model, str) and snap.model.strip() else str(cur.get("model") or "")

    is_hb = is_keepalive_message(snap.last_user_input)
    is_sys_input = isinstance(snap.last_user_input, str) and "<SYSTEM_MESSAGE>" in snap.last_user_input
    has_user_text = isinstance(snap.last_user_input, str) and bool(snap.last_user_input.strip())
    is_first_inv = (not isinstance(snap.invocation_num, bool)) and isinstance(snap.invocation_num, int) and snap.invocation_num == 0
    is_followup_inv = (not isinstance(snap.invocation_num, bool)) and isinstance(snap.invocation_num, int) and snap.invocation_num >= 1
    cur_real_step = max(-1, coerce_int(cur.get("last_real_user_step_idx"), -1))
    rw = snap.rewind_step_idx if (not isinstance(snap.rewind_step_idx, bool) and isinstance(snap.rewind_step_idx, int) and snap.rewind_step_idx >= 0) else None
    prev_real_step = max(-1, rw - 1) if (rw is not None and cur_real_step >= rw) else cur_real_step
    valid_step = (not isinstance(snap.turn_step_idx, bool)) and isinstance(snap.turn_step_idx, int)
    within_rewind = rw is None or snap.turn_step_idx <= rw
    has_new_explicit_turn = snap.turn_kind == "user_explicit" and valid_step and snap.turn_step_idx > prev_real_step and within_rewind
    raw_pending_after = cur.get("pending_user_turn_after_step")
    pending_after = (
        raw_pending_after
        if (not isinstance(raw_pending_after, bool) and isinstance(raw_pending_after, int) and raw_pending_after >= 0)
        else None
    )
    pending_ts = coerce_float(cur.get("pending_user_turn_ts"), 0.0)
    pending_digest = cur.get("pending_user_turn_digest") if isinstance(cur.get("pending_user_turn_digest"), str) else ""
    input_digest = _user_input_digest(snap.last_user_input)
    pending_active = rw is None and pending_after is not None and pending_ts > 0.0 and bool(pending_digest)
    # Recover a real user turn once when PreInvocation(0) raced transcript flush; keep SYSTEM_MESSAGE/keepalive fail-closed.
    delayed_real_turn = (
        pending_active
        and is_followup_inv
        and pending_after is not None
        and snap.turn_kind == "user_explicit"
        and valid_step
        and snap.turn_step_idx > pending_after
        and snap.turn_step_idx > prev_real_step
        and input_digest == pending_digest
    )
    is_real_user_turn = (not is_hb) and (not is_sys_input) and has_user_text and ((is_first_inv and has_new_explicit_turn) or delayed_real_turn)

    if is_real_user_turn:
        real_user_ts = min(pending_ts, now_f) if (delayed_real_turn and pending_ts > 0.0) else now_f
        return {
            "conversation_id": snap.conversation_id,
            "model": clean_model,
            "context_tokens": next_ctx,
            "last_call_ts": max(next_call_ts, now_f),
            "last_real_user_ts": real_user_ts,
            "last_real_user_step_idx": snap.turn_step_idx,
            "last_ping_ts": cur.get("last_ping_ts"),
            "last_ping_nonce": None,
            "pings_sent": 0,
            "cooldown_until_ts": 0.0,
            "last_error": None,
            "archived": False,
        }

    next_pending: dict[str, Any] = {}
    can_arm_pending = (
        is_first_inv
        and rw is None
        and (not is_hb)
        and (not is_sys_input)
        and has_user_text
        and bool(snap.turn_kind)
        and valid_step
        and snap.turn_step_idx >= 0
        and bool(input_digest)
    )
    if can_arm_pending:
        next_pending = {
            "pending_user_turn_after_step": max(prev_real_step, snap.turn_step_idx),
            "pending_user_turn_ts": now_f,
            "pending_user_turn_digest": input_digest,
        }
    elif (
        pending_active
        and is_followup_inv
        and (not is_hb)
        and (not is_sys_input)
        and has_user_text
        and pending_after is not None
        and not (valid_step and snap.turn_step_idx > pending_after and snap.turn_kind in ("system", "keepalive"))
        and input_digest == pending_digest
    ):
        next_pending = {
            "pending_user_turn_after_step": pending_after,
            "pending_user_turn_ts": pending_ts,
            "pending_user_turn_digest": pending_digest,
        }

    raw_real_ts = coerce_float(cur.get("last_real_user_ts"), 0.0)
    return {
        "conversation_id": snap.conversation_id,
        "model": clean_model,
        "context_tokens": next_ctx,
        "last_call_ts": next_call_ts,
        "last_real_user_ts": raw_real_ts if raw_real_ts > 0.0 else now_f,
        "last_real_user_step_idx": prev_real_step,
        "last_ping_ts": cur.get("last_ping_ts"),
        "last_ping_nonce": cur.get("last_ping_nonce"),
        "pings_sent": max(0, coerce_int(cur.get("pings_sent"), 0)),
        "cooldown_until_ts": coerce_float(cur.get("cooldown_until_ts"), 0.0),
        "last_error": cur.get("last_error"),
        "archived": bool(cur.get("archived", False)),
        **next_pending,
    }


def evaluate_ping_eligibility(
    entry: Mapping[str, Any],
    *,
    cfg: Mapping[str, Any],
    now: float,
    run_state: str,
    archived: bool,
) -> tuple[bool, str]:
    """Return `(eligible, reason)` checking fuse, idle bounds, sleep gap, and context floor."""
    if archived or bool(entry.get("archived", False)):
        return False, "archived"
    if run_state != "RUN_STATE_IDLE":
        return False, "not_idle"
    min_ctx = coerce_int(cfg.get("min_context_tokens"), DEFAULT_KEEPALIVE_CONFIG["min_context_tokens"])
    if coerce_int(entry.get("context_tokens"), 0) < min_ctx:
        return False, "ctx_below_min"
    max_pings = coerce_int(cfg.get("max_pings"), DEFAULT_KEEPALIVE_CONFIG["max_pings"])
    if coerce_int(entry.get("pings_sent"), 0) >= max_pings:
        return False, "fuse_exhausted"
    if now < coerce_float(entry.get("cooldown_until_ts"), 0.0):
        return False, "cooldown"
    last_real_user_ts = coerce_float(entry.get("last_real_user_ts"), 0.0)
    max_user_idle = coerce_int(
        cfg.get("max_idle_after_user_seconds"),
        DEFAULT_KEEPALIVE_CONFIG["max_idle_after_user_seconds"],
    )
    if last_real_user_ts <= 0.0 or (now - last_real_user_ts) >= max_user_idle:
        return False, "user_idle_cap"
    last_call_ts = coerce_float(entry.get("last_call_ts"), 0.0)
    last_ping_ts = coerce_float(entry.get("last_ping_ts"), 0.0)
    anchor_ts = max(last_call_ts, last_ping_ts)
    if anchor_ts <= 0.0:
        return False, "no_call_ts"
    max_gap = coerce_int(cfg.get("max_gap_seconds"), DEFAULT_KEEPALIVE_CONFIG["max_gap_seconds"])
    interval = coerce_int(cfg.get("interval_seconds"), DEFAULT_KEEPALIVE_CONFIG["interval_seconds"])
    gap = now - anchor_ts
    if gap > max_gap:
        return False, "stale_gap"
    if gap < interval:
        return False, "too_soon"
    return True, "eligible"


def record_ping_attempt(
    entry: Mapping[str, Any],
    outcome: PingOutcome,
) -> dict[str, Any]:
    """Return updated entry after a send attempt, preserving `pings_sent` on failure."""
    updated = dict(entry)
    updated["last_ping_nonce"] = outcome.nonce
    if outcome.ok:
        updated["pings_sent"] = max(0, coerce_int(updated.get("pings_sent"), 0)) + 1
        updated["last_ping_ts"] = outcome.now
        updated["cooldown_until_ts"] = 0.0
        updated["last_error"] = None
    else:
        updated["cooldown_until_ts"] = outcome.now + max(1, coerce_int(outcome.backoff_seconds, KEEPALIVE_FAILURE_BACKOFF_SECONDS))
        updated["last_error"] = str(outcome.error or "send_failed")[:240]
    return updated


def prune_stale_entries(
    registry: dict[str, Any],
    *,
    now: float,
    max_age_seconds: int = KEEPALIVE_STALE_PRUNE_SECONDS,
) -> int:
    """Drop conversations untouched for more than `max_age_seconds`; return removed count."""
    convs = registry.get("conversations")
    if not isinstance(convs, dict):
        registry["conversations"] = {}
        return 0
    cutoff = now - max(1, coerce_int(max_age_seconds, KEEPALIVE_STALE_PRUNE_SECONDS))
    stale = [
        cid
        for cid, row in convs.items()
        if max(
            coerce_float(row.get("last_call_ts"), 0.0),
            coerce_float(row.get("last_real_user_ts"), 0.0),
            coerce_float(row.get("last_ping_ts"), 0.0),
        )
        < cutoff
    ]
    for cid in stale:
        del convs[cid]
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


def update_registry_locked(
    registry_path: Path,
    mutator: Callable[[dict[str, Any]], bool],
) -> dict[str, Any]:
    """Read, mutate, and atomically rewrite `registry_path` under an exclusive `flock`."""
    with _registry_lock(registry_path):
        reg = normalize_registry(read_json_object_or_quarantine(registry_path))
        if mutator(reg):
            write_json_atomic(registry_path, reg, prefix=".cg_ka.", mode=0o600)
        return reg


def maybe_record_invocation(
    runtime_cfg: Mapping[str, Any],
    payload: Mapping[str, Any],
    meta: InvocationMeta,
    *,
    registry_path: Path | None = None,
) -> bool:
    """Record a main-thread invocation when `keepalive.antigravity.mode` is `shadow` or `active`."""
    conv_id = str(payload.get("conversationId") or payload.get("conversation_id") or "").strip()
    root_cid = str(payload.get("rootConversationId") or "").strip()
    if not is_valid_conversation_id(conv_id) or (root_cid and root_cid != conv_id):
        return False
    mode = ((runtime_cfg.get("keepalive") or {}).get("antigravity") or {}).get("mode")
    if mode not in ("shadow", "active"):
        return False
    last_ui = payload.get("lastUserInput")
    raw_inv = payload.get("invocationNum")
    inv_num = raw_inv if (isinstance(raw_inv, int) and not isinstance(raw_inv, bool)) else -1
    snap = InvocationSnapshot(
        conversation_id=conv_id,
        invocation_num=inv_num,
        last_user_input=(last_ui if isinstance(last_ui, str) else None),
        last_call_ts=meta.last_call_ts,
        context_tokens=meta.context_tokens,
        model=meta.model,
        now=meta.now,
        reset_context=(meta.is_compact and meta.context_tokens <= 0),
        turn_kind=meta.turn_kind,
        turn_step_idx=meta.turn_step_idx,
        rewind_step_idx=meta.rewind_step_idx,
    )
    return record_invocation_snapshot(
        registry_path if registry_path is not None else DEFAULT_KEEPALIVE_REGISTRY_PATH,
        snap,
    )


def record_invocation_snapshot(registry_path: Path, snap: InvocationSnapshot) -> bool:
    """Fail-open registry upsert invoked post-lock from `hooks.pre_invocation`."""
    cid = snap.conversation_id.strip() if isinstance(snap.conversation_id, str) else ""
    if not is_valid_conversation_id(cid):
        return False
    clean_snap = InvocationSnapshot(
        conversation_id=cid,
        invocation_num=snap.invocation_num,
        last_user_input=snap.last_user_input,
        last_call_ts=snap.last_call_ts,
        context_tokens=snap.context_tokens,
        model=snap.model,
        now=snap.now,
        reset_context=snap.reset_context,
        turn_kind=snap.turn_kind,
        turn_step_idx=snap.turn_step_idx,
        rewind_step_idx=snap.rewind_step_idx,
    )

    def _mutate(reg: dict[str, Any]) -> bool:
        convs = reg["conversations"]
        existing = convs.get(cid)
        convs[cid] = apply_pre_invocation_update(existing if isinstance(existing, dict) else None, clean_snap)
        return True

    try:
        update_registry_locked(registry_path, _mutate)
        return True
    except (OSError, ValueError, TypeError) as exc:
        warn(f"keepalive registry upsert skipped: {type(exc).__name__}: {exc}")
        return False
