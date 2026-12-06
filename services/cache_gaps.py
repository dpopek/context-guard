"""Prompt-cache loss by idle gap per harness and thread, folded per model call from transcripts.

A transition is two consecutive calls of one transcript thread on the same model, where the previous
context reached MIN_PREV_CTX tokens and the new one kept at least SHRINK_RATIO of it (a smaller
context means compaction or a clear, which no keep-alive prevents). It is lost when the call read
less than LOSS_RATIO of the previous context from cache; `rewritten` is what that call then sent
uncached or wrote to cache. Rows are flat per-day counters keyed `<harness>.<thread>.<gap>.<n|lost|
rewritten>` plus `claude.<thread>.ttl_<5m|1h>` cache writes, so rewind reconciliation can subtract
them like the other ledger sections.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Any

from hooks.model_identity import UNKNOWN_MODEL
from services.transcript_parsers import UsageEvent, nonneg_int

SECTION = "cache_gaps"
MIN_PREV_CTX = 30_000
LOSS_RATIO = 0.5
SHRINK_RATIO = 0.7
# Upper bounds in minutes; straddle the 5-minute and 1-hour cache TTLs.
GAPS = (
    ("lt5m", 5), ("5-10m", 10), ("10-30m", 30), ("30-55m", 55), ("55-65m", 65), ("65-120m", 120),
    ("2-6h", 360), ("ge6h", None),
)
HARNESSES = ("claude", "codex", "antigravity")
THREADS = ("main", "sub")
TTLS = ("5m", "1h")
_LONG_FRACTION = re.compile(r"(\.\d{6})\d+")


def normalise(raw: Any) -> dict[str, dict[str, int]]:
    """Per-day flat counter rows; a non-dict section or row is dropped."""
    if not isinstance(raw, dict):
        return {}
    return {
        str(day): {str(k): nonneg_int(v) for k, v in row.items()}
        for day, row in raw.items()
        if isinstance(row, dict)
    }


def _timestamp(record: dict[str, Any]) -> float | None:
    value = record.get("timestamp") or record.get("created_at") or record.get("createdAt")
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(_LONG_FRACTION.sub(r"\1", value.replace("Z", "+00:00"))).timestamp()
    except ValueError:
        return None


def _gap(minutes: float) -> str:
    for name, upper in GAPS:
        if upper is None or minutes < upper:
            return name
    return GAPS[-1][0]


def _ttl_writes(record: dict[str, Any]) -> dict[str, int]:
    message = record.get("message")
    usage = message.get("usage") if isinstance(message, dict) else None
    split = usage.get("cache_creation") if isinstance(usage, dict) else None
    if not isinstance(split, dict):
        return {}
    return {ttl: nonneg_int(split.get(f"ephemeral_{ttl}_input_tokens")) for ttl in TTLS}


def _add(row: dict[str, int], delta: dict[str, int]) -> None:
    for key, value in delta.items():
        row[key] = nonneg_int(row.get(key)) + value


@dataclass(frozen=True)
class Call:
    """One parsed model call of a transcript, as fold_call sees it.

    `counted` is False for a message already counted (a repeated record or a resumed copy): it still
    moves the previous call, so the first new call after a resume measures the real idle gap.
    """

    harness: str
    event: UsageEvent
    record: dict[str, Any]
    main_thread: bool
    counted: bool = True


def fold_call(state: dict[str, Any], cursor: dict[str, Any], call: Call) -> None:
    """Move the cursor's previous call of this thread to `call`; when counted, add its transition."""
    harness, event, record = call.harness, call.event, call.record
    if harness not in HARNESSES or event.total_only or event.model == UNKNOWN_MODEL:
        return
    thread = "sub" if event.is_sidechain or not call.main_thread else "main"
    ctx = event.input + event.cache_read + event.cache_write
    ts = _timestamp(record)
    raw_prevs = cursor.get("gap_prev")
    prevs: dict[str, Any] = raw_prevs if isinstance(raw_prevs, dict) else {}
    raw_prev = prevs.get(thread)
    prev: dict[str, Any] = raw_prev if isinstance(raw_prev, dict) else {}
    prevs[thread] = {"ctx": ctx, "model": event.model, "ts": ts}
    cursor["gap_prev"] = prevs
    if not call.counted:
        return
    delta: dict[str, int] = {}
    if harness == "claude":
        delta.update({f"claude.{thread}.ttl_{ttl}": n for ttl, n in _ttl_writes(record).items() if n})
    prev_ctx = nonneg_int(prev.get("ctx"))
    prev_ts = prev.get("ts")
    if (
        prev_ctx >= MIN_PREV_CTX
        and prev.get("model") == event.model
        and ctx >= SHRINK_RATIO * prev_ctx
        and ts is not None
        and isinstance(prev_ts, (int, float))
        and not isinstance(prev_ts, bool)
        and ts >= prev_ts
    ):
        base = f"{harness}.{thread}.{_gap((ts - prev_ts) / 60)}"
        delta[f"{base}.n"] = 1
        if event.cache_read < LOSS_RATIO * prev_ctx:
            delta.update({f"{base}.lost": 1, f"{base}.rewritten": ctx - event.cache_read})
    if not delta:
        return
    day = event.day or "unknown"
    _add(state.setdefault("cache_gaps", {}).setdefault(day, {}), delta)
    _add(cursor.setdefault("folded_cache_gaps", {}).setdefault(day, {}), delta)


def rollback(state: dict[str, Any], cursor: dict[str, Any]) -> None:
    """Subtract a cursor's folded deltas before its file is re-read from zero."""
    folded = cursor.get("folded_cache_gaps")
    section = state.get("cache_gaps")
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
    """Totals over all days: one row per harness, thread and gap with a transition, and Claude writes per TTL."""
    section = normalise(state.get("cache_gaps"))
    total: dict[str, int] = {}
    for row in section.values():
        _add(total, row)
    rows = []
    for harness in HARNESSES:
        for thread in THREADS:
            for gap, _ in GAPS:
                base = f"{harness}.{thread}.{gap}"
                calls = total.get(f"{base}.n", 0)
                if calls:
                    rows.append({
                        "harness": harness, "thread": thread, "gap": gap, "calls": calls,
                        "lost": total.get(f"{base}.lost", 0), "rewritten": total.get(f"{base}.rewritten", 0),
                    })
    return {
        "since": min(section) if section else None,
        "rows": rows,
        "ttl": {thread: {ttl: total.get(f"claude.{thread}.ttl_{ttl}", 0) for ttl in TTLS} for thread in THREADS},
    }


def _pct(part: int, whole: int) -> str:
    return f"{100.0 * part / whole:.1f}%" if whole else "0.0%"


def render_lines(state: dict[str, Any]) -> list[str]:
    """Markdown lines for `--usage`; empty before the first transition. The first line is blank."""
    s = summary(state)
    if not s["rows"]:
        return []
    lines = [
        "",
        f"### Prompt-cache loss by idle gap (since `{s['since']}`)",
        "",
        "| Harness | Thread | Gap | Calls | Lost | Loss rate | Rewritten |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for r in s["rows"]:
        lines.append(
            f"| {r['harness']} | {r['thread']} | {r['gap']} | {r['calls']:,} | {r['lost']:,} | "
            f"{_pct(r['lost'], r['calls'])} | {r['rewritten']:,} |"
        )
    ttl = [
        f"{thread} 5m {s['ttl'][thread]['5m']:,} / 1h {s['ttl'][thread]['1h']:,}"
        for thread in THREADS
        if any(s["ttl"][thread].values())
    ]
    if ttl:
        lines.extend(["", f"Claude cache writes by TTL: {'; '.join(ttl)}."])
    lines.extend([
        "",
        f"_Calls: consecutive calls on one model after at least {MIN_PREV_CTX:,} tokens of context;"
        " lost: under half of it read from cache._",
    ])
    return lines
