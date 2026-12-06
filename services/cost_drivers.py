"""Claude cost drivers per day, folded per model call from Claude Code transcripts.

Rows are flat per-day counters, like the other ledger sections, so rewind reconciliation can subtract
them: `all.<calls|tokens|cost_uusd>` for every counted Claude call, and `trig.<trigger>.<turns|calls|
tokens|cost_uusd>` for main-thread calls, keyed by the record that started the turn (a typed prompt, a
message from another session, a subagent or task report, a scheduled task). `eff.<level>.<calls|output|
thinking>` follow the effort of the file's last `api-request`. Session recaps (`recap.*`, `recap_reused.*`
when idle compaction reused one) and idle compactions (`idle_compact.*`, `idle_compact_reuse.n`) have no
usage record, so they are estimated as a cache write of the last main-thread context. Subagent calls add
`sub.<agent>|<model>|<source>.*`, with the type and launch source read once from the file's `.meta.json`.
Costs are list-price estimates in micro-dollars. Only the last WINDOW_DAYS days, counted back from the
newest day, are kept; a day after tomorrow (UTC) is skipped, so one future timestamp cannot blind the window.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

from hooks.model_identity import UNKNOWN_MODEL
from services.cache_gaps import Call
from services.concise_ab import NOTICE_PREFIXES, SHELL_PREFIXES
from services.tariffs import compute_turn_tariff_cost_usd
from services.transcript_parsers import UsageEvent, nonneg_int, parse_utc_day

SECTION = "cost_drivers"
WINDOW_DAYS = 30
TRIGGERS = (
    "typed", "other_session", "subagent_report", "task_notification", "scheduled", "own_session_report", "other",
)
EFFORTS = ("low", "medium", "high", "xhigh", "max")
REUSE_MARK = "Compacted using a summary written while you were away"
OWN_MARK = "Compacted while idle"
_IDLE_SETTING = "idleCompaction"
_MIRROR = "folded_cost_drivers"
_CTX = "cost_ctx"


def normalise(raw: Any) -> dict[str, dict[str, int]]:
    """Per-day flat counter rows; a non-dict section, a non-dict row or a key that is not a day is dropped."""
    if not isinstance(raw, dict):
        return {}
    return {
        day: {str(k): nonneg_int(v) for k, v in row.items()}
        for day, row in raw.items()
        if isinstance(day, str) and parse_utc_day(day) == day and isinstance(row, dict)
    }


def _prompt_text(record: dict[str, Any]) -> str | None:
    message = record.get("message")
    content = message.get("content") if isinstance(message, dict) else None
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return None
    blocks = [block for block in content if isinstance(block, dict)]
    if any(block.get("type") == "tool_result" for block in blocks):
        return None
    return "\n".join(
        block["text"] for block in blocks if block.get("type") == "text" and isinstance(block.get("text"), str)
    )


def classify_trigger(record: dict[str, Any]) -> str | None:
    """The trigger a `user` record starts a turn with, or None for a tool result, meta record or compact summary."""
    if record.get("type") != "user" or record.get("isMeta") is True or record.get("isCompactSummary") is True:
        return None
    text = _prompt_text(record)
    if text is None:
        return None
    text = text.lstrip()
    origin = record.get("origin")
    kind = origin.get("kind") if isinstance(origin, dict) else None
    sender = origin.get("from") if isinstance(origin, dict) else None
    if kind == "peer":
        return "other_session" if str(sender).startswith("local_") else "subagent_report"
    if kind == "task-notification" or text.startswith("<task-notification"):
        return "task_notification"
    if text.startswith("<scheduled-task"):
        return "scheduled"
    if kind is None and text.startswith("<system-reminder>") and "you started (local_" in text:
        return "own_session_report"
    machine = SHELL_PREFIXES if kind == "human" else SHELL_PREFIXES + NOTICE_PREFIXES
    if kind in (None, "human") and not text.startswith(machine):
        return "typed"
    return "other"


def _ctx(cursor: dict[str, Any]) -> dict[str, Any]:
    raw = cursor.get(_CTX)
    ctx: dict[str, Any] = raw if isinstance(raw, dict) else {}
    cursor[_CTX] = ctx
    return ctx


def _effort(record: dict[str, Any]) -> str:
    params = record.get("params")
    config = params.get("output_config") if isinstance(params, dict) else None
    value = config.get("effort") if isinstance(config, dict) else None
    if value in EFFORTS:
        return str(value)
    return "other" if isinstance(value, str) else "unset"


def _estimate(ctx: dict[str, Any]) -> dict[str, int]:
    """A request with no usage record of its own, priced as a cache write of the last main-thread context."""
    tokens = nonneg_int(ctx.get("ctx"))
    model = ctx.get("model")
    cost = compute_turn_tariff_cost_usd(model, cache_write_tokens=tokens) if isinstance(model, str) else None
    return {"n": 1, "tokens": tokens, "cost_uusd": round((cost or 0.0) * 1_000_000)}


def _note_system(state: dict[str, Any], cursor: dict[str, Any], record: dict[str, Any]) -> None:
    """Count a recap or an idle compaction once the file has a counted call, so copied history is skipped."""
    ctx = _ctx(cursor)
    day = parse_utc_day(record.get("timestamp"))
    if ctx.get("live") is not True or not day:
        return
    subtype, content = record.get("subtype"), record.get("content")
    if subtype == "away_summary":
        recap = _estimate(ctx)
        ctx["recap"] = {"day": day, "tokens": recap["tokens"], "cost": recap["cost_uusd"]}
        _add(state, cursor, day, {f"recap.{key}": value for key, value in recap.items()})
    if subtype != "informational" or not isinstance(content, str) or _IDLE_SETTING not in content:
        return
    if REUSE_MARK in content:
        _add(state, cursor, day, {"idle_compact_reuse.n": 1})
        pending = ctx.pop("recap", None)
        recap_day = pending.get("day") if isinstance(pending, dict) else None
        if isinstance(pending, dict) and isinstance(recap_day, str) and parse_utc_day(recap_day) == recap_day:
            reused = {"n": 1, "tokens": nonneg_int(pending.get("tokens")), "cost_uusd": nonneg_int(pending.get("cost"))}
            _add(state, cursor, recap_day, {f"recap_reused.{key}": value for key, value in reused.items()})
    if OWN_MARK in content:
        _add(state, cursor, day, {f"idle_compact.{key}": value for key, value in _estimate(ctx).items()})


def read_agent_meta(path: Path) -> tuple[str, str]:
    """`(agent_type, source)` from a subagent transcript's sibling `.meta.json`; source is `explicit` with a model."""
    raw: Any = None
    try:
        raw = json.loads(path.with_name(path.stem + ".meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = None
    meta: dict[str, Any] = raw if isinstance(raw, dict) else {}
    agent_type, model = meta.get("agentType"), meta.get("model")
    name = agent_type.replace("|", "/") if isinstance(agent_type, str) and agent_type else "unknown"
    return name, "explicit" if isinstance(model, str) and model else "default"


def note_record(state: dict[str, Any], cursor: dict[str, Any], record: dict[str, Any], path: Path) -> None:
    """Track the effort level, a subagent file's type, and on main-thread files the turn's trigger and markers."""
    kind = record.get("type")
    if kind == "api-request":
        _ctx(cursor)["effort"] = _effort(record)
        return
    if "subagents" in path.parts:
        ctx = _ctx(cursor)
        if "agent" not in ctx:
            ctx["agent"] = list(read_agent_meta(path))
        return
    if kind == "system":
        _note_system(state, cursor, record)
        return
    trigger = classify_trigger(record)
    if trigger is not None:
        ctx = _ctx(cursor)
        ctx["trigger"] = trigger
        ctx["turn_open"] = True


def _cutoff(newest: str) -> str:
    return (date.fromisoformat(newest) - timedelta(days=WINDOW_DAYS)).isoformat()


def _add(state: dict[str, Any], cursor: dict[str, Any], day: str, delta: dict[str, int]) -> None:
    """Add `delta` to the day's row and the cursor's mirror; a day before the window is skipped, a new day prunes."""
    raw = state.get(SECTION)
    section: dict[str, Any] = raw if isinstance(raw, dict) else {}
    state[SECTION] = section
    tomorrow = (datetime.now(timezone.utc).date() + timedelta(days=1)).isoformat()
    if day > tomorrow or (section and day < _cutoff(max(section))):
        return
    raw_mirror = cursor.get(_MIRROR)
    mirror: dict[str, Any] = raw_mirror if isinstance(raw_mirror, dict) else {}
    cursor[_MIRROR] = mirror
    new_day = day not in section
    for target in (section, mirror):
        row = target.setdefault(day, {})
        for key, value in delta.items():
            row[key] = nonneg_int(row.get(key)) + value
    if new_day:
        cutoff = _cutoff(max(section))
        for target in (section, mirror):
            for old in [d for d in target if d < cutoff]:
                del target[old]


def _thinking(record: dict[str, Any]) -> int:
    message = record.get("message")
    usage = message.get("usage") if isinstance(message, dict) else None
    details = usage.get("output_tokens_details") if isinstance(usage, dict) else None
    return nonneg_int(details.get("thinking_tokens")) if isinstance(details, dict) else 0


def _sub_delta(ctx: dict[str, Any], event: UsageEvent, figures: dict[str, int]) -> dict[str, int]:
    """`sub.<agent>|<model>|<source>.*` for a subagent call; the file's first counted call opens its run."""
    agent = ctx.get("agent")
    valid = isinstance(agent, list) and len(agent) == 2 and all(isinstance(part, str) for part in agent)
    agent_type, source = (agent[0], agent[1]) if valid and isinstance(agent, list) else ("unknown", "default")
    base = f"sub.{agent_type}|{event.model}|{source}"
    delta = {f"{base}.{key}": value for key, value in figures.items()}
    delta.update({f"{base}.cache_write": event.cache_write, f"{base}.output": event.output})
    if ctx.get("run") is not True:
        delta[f"{base}.runs"] = 1
        ctx["run"] = True
    return delta


def fold_call(state: dict[str, Any], cursor: dict[str, Any], call: Call) -> None:
    """Track the main thread's model and context; when counted, add the call to its day and its turn's trigger."""
    event = call.event
    if call.harness != "claude" or event.total_only or event.model == UNKNOWN_MODEL:
        return
    main = call.main_thread and not event.is_sidechain
    ctx = _ctx(cursor)
    if main:
        ctx["model"] = event.model
        ctx["ctx"] = event.input + event.cache_read + event.cache_write
    day = event.day
    if not call.counted or not day or parse_utc_day(day) != day:
        return
    ctx["live"] = True
    cost = compute_turn_tariff_cost_usd(
        event.model, input_tokens=event.input, cache_write_tokens=event.cache_write,
        cache_read_tokens=event.cache_read, output_tokens=event.output,
    )
    figures = {
        "calls": 1,
        "tokens": event.input + event.cache_read + event.cache_write + event.output,
        "cost_uusd": round((cost or 0.0) * 1_000_000),
    }
    delta = {f"all.{key}": value for key, value in figures.items()}
    raw_level = ctx.get("effort")
    level = raw_level if raw_level in (*EFFORTS, "other") else "unset"
    delta.update({
        f"eff.{level}.calls": 1, f"eff.{level}.output": event.output, f"eff.{level}.thinking": _thinking(call.record),
    })
    if not call.main_thread:
        delta.update(_sub_delta(ctx, event, figures))
    if main:
        trigger = ctx.get("trigger")
        name = trigger if trigger in TRIGGERS else "other"
        delta.update({f"trig.{name}.{key}": value for key, value in figures.items()})
        if ctx.pop("turn_open", False) is True:
            delta[f"trig.{name}.turns"] = 1
    _add(state, cursor, day, delta)


def rollback(state: dict[str, Any], cursor: dict[str, Any]) -> None:
    """Subtract a cursor's folded deltas before its file is re-read from zero; days already pruned are skipped."""
    folded = cursor.get(_MIRROR)
    section = state.get(SECTION)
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
