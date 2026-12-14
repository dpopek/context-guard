"""Pure retention compaction and normalisation helpers for `token_usage` ledgers."""

from __future__ import annotations

from datetime import datetime, timezone
import math
import os
import time
from typing import Any, Mapping

from core.platform_io import now_iso
from services.transcript_parsers import nonneg_int

ACTIVE_SEEN_ID_FILES_LIMIT: int = 150
SEEN_ID_MAIN_RETENTION_DAYS: int = 7
SEEN_ID_SUBAGENT_RETENTION_HOURS: int = 24
SEALED_CURSOR_RETENTION_DAYS: int = 7
# cost_drivers state that outlives a seal: a file appended after it opens no second subagent run, and a recap
# right after it is still priced from the last main-thread context.
_SEALED_COST_CTX_KEYS: tuple[str, ...] = ("live", "run", "model", "ctx")

ROLLBACK_CURSOR_KEYS: tuple[str, ...] = (
    "folded_totals",
    "folded_days",
    "folded_comp_use",
    "folded_ag_coverage",
    "folded_ag_cache",
    "folded_ag_steps",
    "folded_cache_gaps",
    "folded_cost_drivers",
    "folded_preamble",
    "last_total",
    "pending_parts",
    "codex_pending_parts",
)

_SECONDS_PER_HOUR = 3600.0
_SECONDS_PER_DAY = 86400.0

__all__ = [
    "ACTIVE_SEEN_ID_FILES_LIMIT",
    "ROLLBACK_CURSOR_KEYS",
    "SEALED_CURSOR_RETENTION_DAYS",
    "SEEN_ID_MAIN_RETENTION_DAYS",
    "SEEN_ID_SUBAGENT_RETENTION_HOURS",
    "compact_usage_state",
    "normalise_last_compaction",
]


def _resolve_now_ts(now_ts: float | None) -> float:
    if now_ts is None or isinstance(now_ts, bool):
        return time.time()
    if isinstance(now_ts, (int, float)) and math.isfinite(now_ts):
        return float(now_ts)
    return time.time()


def _utc_iso(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return now_iso()


def _resolve_cursor_mtime(key: str, cursor: Mapping[str, Any]) -> float:
    raw_mtime = cursor.get("mtime")
    if isinstance(raw_mtime, (int, float)) and not isinstance(raw_mtime, bool) and math.isfinite(raw_mtime):
        return float(raw_mtime)
    try:
        st_mtime = float(os.stat(key).st_mtime)
    except (OSError, ValueError):
        return 0.0
    return st_mtime if math.isfinite(st_mtime) else 0.0


def _is_subagent_key(key: str) -> bool:
    norm = key.replace("\\", "/")
    return "/subagents/" in norm or norm.startswith("subagents/")


def _strip_rollback_keys(cursor: dict[str, Any]) -> bool:
    stripped = False
    for rkey in (*ROLLBACK_CURSOR_KEYS, "codex_pending_call_ids", "last_msg_cost"):
        if rkey in cursor:
            cursor.pop(rkey, None)
            stripped = True
    raw_ctx = cursor.pop("cost_ctx", None)
    kept = {key: raw_ctx[key] for key in _SEALED_COST_CTX_KEYS if key in raw_ctx} if isinstance(raw_ctx, dict) else {}
    if kept:
        cursor["cost_ctx"] = kept
    return stripped or (raw_ctx is not None and kept != raw_ctx)


def normalise_last_compaction(raw: Any) -> dict[str, Any] | None:
    """Normalise a persisted `last_compaction` summary mapping, returning None when absent or invalid."""
    if not isinstance(raw, Mapping):
        return None
    raw_at = raw.get("at")
    if not isinstance(raw_at, str):
        return None
    at = raw_at.strip()
    if not at:
        return None
    return {
        "at": at,
        "compacted_cursors": nonneg_int(raw.get("compacted_cursors")),
        "pruned_seen_id_files": nonneg_int(raw.get("pruned_seen_id_files")),
        "pruned_seen_ids": nonneg_int(raw.get("pruned_seen_ids")),
    }


def compact_usage_state(
    state: dict[str, Any],
    *,
    now_ts: float | None = None,
    active_file_limit: int = ACTIVE_SEEN_ID_FILES_LIMIT,
    main_retention_days: int = SEEN_ID_MAIN_RETENTION_DAYS,
    subagent_retention_hours: int = SEEN_ID_SUBAGENT_RETENTION_HOURS,
) -> dict[str, int]:
    """Seal stale or overflow cursors, drop their rollback blobs and `seen_ids`, and keep aggregates/offsets intact."""
    cursors = state.get("cursors")
    if not isinstance(cursors, dict):
        return {
            "compacted_cursors": 0,
            "pruned_seen_id_files": 0,
            "pruned_seen_ids": 0,
        }
    seen_ids = state.get("seen_ids")
    seen_map: dict[str, Any] | None = seen_ids if isinstance(seen_ids, dict) else None

    eff_now = _resolve_now_ts(now_ts)
    eff_limit = max(0, int(active_file_limit))
    main_cutoff = eff_now - max(0.0, float(main_retention_days)) * _SECONDS_PER_DAY
    subagent_cutoff = eff_now - max(0.0, float(subagent_retention_hours)) * _SECONDS_PER_HOUR

    mtimes: dict[str, float] = {
        key: _resolve_cursor_mtime(key, cursor)
        for key, cursor in cursors.items()
        if isinstance(key, str) and isinstance(cursor, dict)
    }
    ranked_keys = sorted(mtimes, key=lambda key: (mtimes[key], key), reverse=True)
    active_keys = set(ranked_keys[:eff_limit])

    compacted_cursors = 0
    pruned_seen_id_files = 0
    pruned_seen_ids = 0

    for key in ranked_keys:
        cutoff = subagent_cutoff if _is_subagent_key(key) else main_cutoff
        if key in active_keys and mtimes[key] >= cutoff:
            continue
        cursor = cursors[key]
        was_sealed = cursor.get("sealed") is True
        stripped = _strip_rollback_keys(cursor)
        cursor["sealed"] = True
        if not was_sealed or stripped:
            compacted_cursors += 1
        if seen_map is not None and key in seen_map:
            removed = seen_map.pop(key)
            pruned_seen_id_files += 1
            if isinstance(removed, (list, tuple, set)):
                pruned_seen_ids += sum(1 for item in removed if isinstance(item, str))

    summary = {
        "compacted_cursors": compacted_cursors,
        "pruned_seen_id_files": pruned_seen_id_files,
        "pruned_seen_ids": pruned_seen_ids,
    }
    if compacted_cursors or pruned_seen_id_files or pruned_seen_ids:
        state["last_compaction"] = {
            "at": _utc_iso(eff_now),
            **summary,
        }
    return summary
