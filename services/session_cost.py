"""Cost of one or more Claude Code sessions, summed from their transcripts.

A session is `<root>/*/<session_id>.jsonl` plus its `<session_id>/subagents/*.jsonl` files. Calls are
de-duplicated by `message.id` across every file (a resumed or forked session copies earlier lines).
`input_equivalent_tokens` weighs each token class by its price relative to uncached input.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterator, Sequence

from services.tariffs import TARIFF_EFFECTIVE_DATE, resolve_model_tariff
from services.transcript_parsers import UsageEvent, parse_claude_record

SCHEMA_VERSION = 1
_SESSION_ID = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_COUNTS = ("model_calls", "input", "cache_write", "cache_read", "output")


def session_files(root: Path, session_id: str) -> list[Path]:
    """Main transcript and subagent transcripts of a session, sorted; `[]` when the main file is missing."""
    if not _SESSION_ID.match(session_id):
        return []
    root = Path(root)
    mains = sorted(root.glob(f"*/{session_id}.jsonl"))
    if not mains:
        return []
    subs = sorted(root.glob(f"*/{session_id}/subagents/*.jsonl"))
    return sorted(set(mains + subs))


def _records(path: Path) -> Iterator[dict[str, Any]]:
    try:
        handle = path.open("r", encoding="utf-8", errors="replace")
    except OSError:
        return
    with handle:
        for line in handle:
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if isinstance(record, dict):
                yield record


def _blank() -> dict[str, Any]:
    row: dict[str, Any] = {name: 0 for name in _COUNTS}
    row["input_equivalent_tokens"] = 0.0
    row["cost_usd"] = 0.0
    return row


def _finish(row: dict[str, Any]) -> dict[str, Any]:
    row["input_equivalent_tokens"] = int(round(row["input_equivalent_tokens"]))
    row["cost_usd"] = round(row["cost_usd"], 4)
    return row


def _add_call(event: UsageEvent, row: dict[str, Any], totals: dict[str, Any]) -> None:
    counts = {
        "model_calls": 1,
        "input": event.input,
        "cache_write": event.cache_write,
        "cache_read": event.cache_read,
        "output": event.output,
    }
    for name, value in counts.items():
        row[name] += value
        totals[name] += value
    tariff = resolve_model_tariff(event.model)
    if tariff is None:
        totals["unpriced_calls"] += 1
        return
    t_in, t_write, t_read, t_out = tariff
    usd = (event.input * t_in + event.cache_write * t_write + event.cache_read * t_read + event.output * t_out) / 1_000_000
    equivalent = usd * 1_000_000 / t_in if t_in else 0.0
    for target in (row, totals):
        target["input_equivalent_tokens"] += equivalent
        target["cost_usd"] += usd


def _events(files: Sequence[Path]) -> Iterator[UsageEvent]:
    for path in files:
        for record in _records(path):
            event = parse_claude_record(record)
            if event is not None:
                yield event


def compute(root: Path, session_ids: Sequence[str]) -> dict[str, Any]:
    """The `cg session-cost` JSON document (schema version 1) for the given sessions."""
    sessions: list[dict[str, Any]] = []
    totals = _blank()
    totals["unpriced_calls"] = 0
    by_model: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for sid in session_ids:
        files = session_files(root, sid)
        sessions.append({"session_id": sid, "found": bool(files), "transcripts": len(files)})
        for event in _events(files):
            if event.message_id:
                if event.message_id in seen:
                    continue
                seen.add(event.message_id)
            _add_call(event, by_model.setdefault(event.model, _blank()), totals)
    return {
        "schema_version": SCHEMA_VERSION,
        "harness": "claude",
        "tariff_effective_date": TARIFF_EFFECTIVE_DATE,
        "sessions": sessions,
        "totals": _finish(totals),
        "by_model": {model: _finish(row) for model, row in sorted(by_model.items())},
    }
