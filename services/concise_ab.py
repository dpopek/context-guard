"""Concise-rules A/B: one row per Claude Code main transcript that ran our SessionStart hook.

A row starts at the `hook_success` attachment of `pre_invocation.py --event SessionStart` and records
whether the rules were injected (`hook_additional_context`) or already present in an instruction file
(`instructions`). Each new main-thread model call adds its output tokens, list-price cost and the
user prompts typed since the previous call, so the report can compare the arms per call. Rows are
keyed by transcript path; a rewound file pops its row and refolds it from the start.
"""

from __future__ import annotations

from datetime import date
import math
from typing import Any

from core.concise_rules import RULES_SENTINEL
from hooks.model_identity import UNKNOWN_MODEL
from services.cache_gaps import Call
from services.tariffs import compute_turn_tariff_cost_usd
from services.transcript_parsers import nonneg_int, parse_utc_day

RETENTION_DAYS = 90
TEXT_FIELDS = ("session", "start", "day", "entrypoint")
FLAG_FIELDS = ("injected", "file_block")
COUNT_FIELDS = ("main_calls", "prompts", "pending", "output")
COST_FIELDS = ("cost", "out_cost")


def _nonneg_float(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return 0.0
    return max(0.0, float(value))


def _clean_row(row: dict[str, Any]) -> dict[str, Any]:
    models = row.get("models")
    return {
        **{name: row[name] if isinstance(row.get(name), str) else "" for name in TEXT_FIELDS},
        **{name: row.get(name) is True for name in FLAG_FIELDS},
        **{name: nonneg_int(row.get(name)) for name in COUNT_FIELDS},
        **{name: _nonneg_float(row.get(name)) for name in COST_FIELDS},
        "models": {str(k): nonneg_int(v) for k, v in models.items()} if isinstance(models, dict) else {},
    }


def normalise(raw: Any) -> dict[str, dict[str, Any]]:
    """Valid rows of a stored section; rows more than RETENTION_DAYS before the newest row's day are dropped."""
    if not isinstance(raw, dict):
        return {}
    rows = {
        str(key): _clean_row(row)
        for key, row in raw.items()
        if isinstance(row, dict) and isinstance(row.get("session"), str) and parse_utc_day(row.get("day"))
    }
    ordinals = {key: date.fromisoformat(parse_utc_day(row["day"])).toordinal() for key, row in rows.items()}
    newest = max(ordinals.values(), default=0)
    return {key: row for key, row in rows.items() if newest - ordinals[key] <= RETENTION_DAYS}


def _is_our_hook(body: dict[str, Any]) -> bool:
    command = body.get("command")
    return (
        body.get("type") == "hook_success"
        and body.get("hookEvent") == "SessionStart"
        and isinstance(command, str)
        and "pre_invocation.py" in command
        and "--event SessionStart" in command
    )


def _has_sentinel(content: Any) -> bool:
    parts = content if isinstance(content, list) else [content]
    return any(isinstance(part, str) and RULES_SENTINEL in part for part in parts)


def _note_attachment(state: dict[str, Any], key: str, record: dict[str, Any], body: dict[str, Any]) -> None:
    rows = state.setdefault("concise_ab", {})
    row = rows.get(key)
    session, start = record.get("sessionId"), record.get("timestamp")
    if row is None and _is_our_hook(body) and isinstance(session, str) and parse_utc_day(start):
        entrypoint = record.get("entrypoint")
        rows[key] = _clean_row({
            "session": session, "start": start, "day": parse_utc_day(start),
            "entrypoint": entrypoint if isinstance(entrypoint, str) else "",
        })
        return
    if not isinstance(row, dict):
        return
    kind = body.get("type")
    if kind == "hook_additional_context" and body.get("hookEvent") == "SessionStart":
        row["injected"] = row.get("injected") is True or _has_sentinel(body.get("content"))
    files = body.get("files")
    if kind == "instructions" and isinstance(files, list):
        if any(isinstance(f, dict) and _has_sentinel(f.get("content")) for f in files):
            row["file_block"] = True


def note_record(state: dict[str, Any], key: str, record: dict[str, Any], main_thread: bool) -> None:
    """Start the transcript's row at our SessionStart hook; then note injection, file block and prompts."""
    if not main_thread or record.get("isSidechain") is True:
        return
    body = record.get("attachment")
    if record.get("type") == "attachment" and isinstance(body, dict):
        _note_attachment(state, key, record, body)
        return
    row = state.get("concise_ab", {}).get(key)
    message = record.get("message")
    if (
        isinstance(row, dict)
        and record.get("type") == "user"
        and record.get("isMeta") is not True
        and isinstance(message, dict)
        and isinstance(message.get("content"), str)
    ):
        row["pending"] = nonneg_int(row.get("pending")) + 1


def fold_call(state: dict[str, Any], key: str, call: Call) -> None:
    """Add a counted main-thread call to the row; every main call with a known model ends the pending prompts."""
    row = state.get("concise_ab", {}).get(key)
    event = call.event
    if not isinstance(row, dict) or not call.main_thread or event.is_sidechain:
        return
    if event.total_only or event.model == UNKNOWN_MODEL:
        return
    if call.counted:
        cost = compute_turn_tariff_cost_usd(
            event.model, input_tokens=event.input, cache_write_tokens=event.cache_write,
            cache_read_tokens=event.cache_read, output_tokens=event.output,
        )
        out_cost = compute_turn_tariff_cost_usd(event.model, output_tokens=event.output)
        row["main_calls"] = nonneg_int(row.get("main_calls")) + 1
        row["output"] = nonneg_int(row.get("output")) + event.output
        row["cost"] = _nonneg_float(row.get("cost")) + (cost or 0.0)
        row["out_cost"] = _nonneg_float(row.get("out_cost")) + (out_cost or 0.0)
        models = row.setdefault("models", {})
        models[event.model] = nonneg_int(models.get(event.model)) + 1
        row["prompts"] = nonneg_int(row.get("prompts")) + nonneg_int(row.get("pending"))
    row["pending"] = 0


def rollback(state: dict[str, Any], key: str) -> None:
    """Drop the transcript's row before its file is refolded from the start."""
    rows = state.get("concise_ab")
    if isinstance(rows, dict):
        rows.pop(key, None)
