"""Antigravity prompt-cache loss and context-band telemetry, folded per planner step from transcripts.

A step loses the cache when the previous step's context exceeded LOSS_MIN_PREV_CTX tokens and the
step re-read less than LOSS_RATIO of it from cache. The cause is the first match of: compaction
(`CHECKPOINT`), model change (sub-tagged `plan_mode` when a plan-mode system message preceded it),
`USER_INPUT`, a gap of at least GAP_SECONDS, otherwise `other`. Rows are flat per-day counters so
rewind reconciliation can subtract them like the other ledger sections.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from services.transcript_parsers import UsageEvent, nonneg_int

SECTION = "antigravity_cache"
LOSS_MIN_PREV_CTX = 30_000
LOSS_RATIO = 0.5
GAP_SECONDS = 300
# Mean uncached input of a step without cache loss (Antigravity transcripts 2026-11-10..28).
NEW_CONTENT_ESTIMATE = 6_600
CAUSES = ("checkpoint", "model_change", "user_input", "gap_ge_5m", "other")
BANDS = (("lt50k", 50_000), ("50k-100k", 100_000), ("100k-200k", 200_000), ("200k-400k", 400_000), ("ge400k", None))
_PLAN_MODE_MARKERS = ("Plan mode is off", "Plan mode is on")


def normalise(raw: Any) -> dict[str, dict[str, int]]:
    """Per-day flat counter rows; a non-dict section or row is dropped."""
    if not isinstance(raw, dict):
        return {}
    return {
        str(day): {str(k): nonneg_int(v) for k, v in row.items()}
        for day, row in raw.items()
        if isinstance(row, dict)
    }


def note_record(cursor: dict[str, Any], record: dict[str, Any]) -> None:
    """Remember non-planner records between two planner steps that explain a cache loss."""
    rec_type = record.get("type")
    flags = cursor.setdefault("ag_between", [])
    if rec_type == "CHECKPOINT":
        flag = "checkpoint"
    elif rec_type == "USER_INPUT":
        flag = "user_input"
    elif rec_type == "SYSTEM_MESSAGE" and any(m in str(record.get("content") or "") for m in _PLAN_MODE_MARKERS):
        flag = "plan_mode"
    else:
        return
    if flag not in flags:
        flags.append(flag)


def _timestamp(value: Any) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _band(ctx: int) -> str:
    for name, upper in BANDS:
        if upper is None or ctx < upper:
            return name
    return BANDS[-1][0]


def _cause(prev: dict[str, Any], flags: list[str], event: UsageEvent, ts: float | None) -> str:
    if "checkpoint" in flags:
        return "checkpoint"
    prev_model = prev.get("model")
    if prev_model and event.model and prev_model != event.model:
        return "model_change"
    if "user_input" in flags:
        return "user_input"
    prev_ts = prev.get("ts")
    if ts is not None and isinstance(prev_ts, (int, float)) and ts - prev_ts >= GAP_SECONDS:
        return "gap_ge_5m"
    return "other"


def _add(row: dict[str, int], delta: dict[str, int]) -> None:
    for key, value in delta.items():
        row[key] = nonneg_int(row.get(key)) + value


def fold_step(state: dict[str, Any], cursor: dict[str, Any], event: UsageEvent, record: dict[str, Any]) -> None:
    """Classify one planner step with usage and add it to the day row and the cursor's folded deltas."""
    ctx = event.input + event.cache_read
    ts = _timestamp(record.get("created_at") or record.get("createdAt"))
    raw_prev = cursor.get("ag_prev")
    prev: dict[str, Any] | None = raw_prev if isinstance(raw_prev, dict) else None
    flags = [f for f in cursor.pop("ag_between", []) or [] if isinstance(f, str)]
    prev_ctx = nonneg_int(prev.get("ctx")) if prev is not None else 0
    lost = prev_ctx > LOSS_MIN_PREV_CTX and event.cache_read < LOSS_RATIO * prev_ctx
    delta: dict[str, int] = {}
    if event.is_sidechain:
        delta["side.steps"] = 1
        if lost:
            delta.update({"side.loss_steps": 1, "side.loss_uncached": event.input})
    else:
        band = _band(ctx)
        delta.update({"steps": 1, "uncached": event.input, f"band.{band}.steps": 1, f"band.{band}.cache_read": event.cache_read})
        if lost and prev is not None:
            cause = _cause(prev, flags, event, ts)
            delta.update({
                "loss_steps": 1,
                "loss_uncached": event.input,
                "loss_excess": max(0, event.input - NEW_CONTENT_ESTIMATE),
                f"cause.{cause}.n": 1,
                f"cause.{cause}.uncached": event.input,
                f"cause.{cause}.excess": max(0, event.input - NEW_CONTENT_ESTIMATE),
            })
            if cause == "model_change" and "plan_mode" in flags:
                delta["plan_mode"] = 1
    cursor["ag_prev"] = {"ctx": ctx, "model": event.model, "ts": ts}
    day = event.day or "unknown"
    _add(state.setdefault("antigravity_cache", {}).setdefault(day, {}), delta)
    _add(cursor.setdefault("folded_ag_cache", {}).setdefault(day, {}), delta)


def rollback(state: dict[str, Any], cursor: dict[str, Any]) -> None:
    """Subtract a cursor's folded deltas before its file is re-read from zero."""
    folded = cursor.get("folded_ag_cache")
    section = state.get("antigravity_cache")
    if not isinstance(folded, dict) or not isinstance(section, dict):
        return
    for day, delta in folded.items():
        row = section.get(day)
        if not isinstance(row, dict) or not isinstance(delta, dict):
            continue
        for key, value in delta.items():
            left = nonneg_int(row.get(key)) - nonneg_int(value)
            if left > 0:
                row[key] = left
            else:
                row.pop(key, None)
        if not row:
            del section[day]


def summary(state: dict[str, Any]) -> dict[str, Any]:
    """Totals over all days: steps, uncached input, loss counts per cause, cache read per context band."""
    section = normalise(state.get("antigravity_cache"))
    total: dict[str, int] = {}
    for row in section.values():
        _add(total, row)
    return {
        "since": min(section) if section else None,
        "steps": total.get("steps", 0),
        "uncached": total.get("uncached", 0),
        "loss_steps": total.get("loss_steps", 0),
        "loss_uncached": total.get("loss_uncached", 0),
        "loss_excess": total.get("loss_excess", 0),
        "plan_mode": total.get("plan_mode", 0),
        "by_cause": {
            c: {k: total.get(f"cause.{c}.{k}", 0) for k in ("n", "uncached", "excess")} for c in CAUSES
        },
        "bands": {b: {"steps": total.get(f"band.{b}.steps", 0), "cache_read": total.get(f"band.{b}.cache_read", 0)} for b, _ in BANDS},
        "sidechain": {k: total.get(f"side.{k}", 0) for k in ("steps", "loss_steps", "loss_uncached")},
    }


def _pct(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "0.0%"


def render_lines(state: dict[str, Any]) -> list[str]:
    """Markdown lines for `--usage`; empty when no Antigravity step was classified yet. The first line is blank."""
    s = summary(state)
    if not s["steps"]:
        return []
    lines = [
        "",
        f"### Antigravity cache loss (since `{s['since']}`)",
        "",
        "| Cause | Steps | Uncached at loss | Excess (est.) |",
        "|---|---:|---:|---:|",
    ]
    for cause in CAUSES:
        row = s["by_cause"][cause]
        if not row["n"]:
            continue
        label = f"model_change (plan mode: {s['plan_mode']})" if cause == "model_change" else cause
        lines.append(f"| {label} | {row['n']:,} | {row['uncached']:,} | {row['excess']:,} |")
    lines.extend([
        "",
        f"Cache loss: {_pct(s['loss_steps'], s['steps'])} of steps, {_pct(s['loss_uncached'], s['uncached'])} of uncached input.",
        "",
        "| Context band | Steps | Cache read | Share |",
        "|---|---:|---:|---:|",
    ])
    cache_total = sum(b["cache_read"] for b in s["bands"].values())
    for name, _ in BANDS:
        band = s["bands"][name]
        if band["steps"]:
            lines.append(f"| {name} | {band['steps']:,} | {band['cache_read']:,} | {_pct(band['cache_read'], cache_total)} |")
    side = s["sidechain"]
    if side["steps"]:
        lines.append("")
        lines.append(f"_Subagent steps (not above): {side['steps']:,}, cache loss on {side['loss_steps']:,}"
            f" ({side['loss_uncached']:,} uncached)._")
    return lines
