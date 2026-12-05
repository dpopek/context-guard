from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from core.cold_cache import (
    COLD_GAP_MINUTES,
    MIN_CONTEXT_TOKENS,
    LastCall,
    claude_last_call,
    cold_hint,
    parse_iso_ts,
    read_tail,
)

BASE = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def _assistant(ts: str, ctx: int, **extra: Any) -> str:
    usage = {"input_tokens": 2, "cache_read_input_tokens": ctx - 2, "cache_creation_input_tokens": 0}
    return json.dumps({"type": "assistant", "isSidechain": False, "timestamp": ts, "message": {"usage": usage}, **extra})


def test_parse_iso_ts_accepts_z_any_fraction_and_naive_as_utc() -> None:
    assert parse_iso_ts("2026-12-04T10:00:00Z") == BASE
    assert parse_iso_ts("2026-12-04T10:00:00.5Z") == BASE + 0.5
    assert parse_iso_ts("2026-12-04T10:00:00.123456789Z") == pytest.approx(BASE + 0.123456)
    assert parse_iso_ts("2026-12-04T10:00:00") == BASE
    assert parse_iso_ts("2026-12-04T11:00:00+01:00") == BASE
    for bad in ("", "yesterday", None, 17, True):
        assert parse_iso_ts(bad) is None


def test_cold_hint_thresholds_per_harness() -> None:
    now, big = BASE + 3600, MIN_CONTEXT_TOKENS
    assert COLD_GAP_MINUTES == {"claude": 60, "antigravity": 30}
    assert cold_hint("claude", LastCall(BASE, big), now) is not None
    assert cold_hint("claude", LastCall(BASE + 60, big), now) is None  # 59 min
    assert cold_hint("claude", LastCall(BASE, big - 1), now) is None
    assert cold_hint("antigravity", LastCall(now - 1800, big), now) is not None
    assert cold_hint("antigravity", LastCall(now - 1740, big), now) is None  # 29 min
    assert cold_hint("codex", LastCall(BASE, big), now) is None
    assert cold_hint("claude", None, now) is None
    assert cold_hint("claude", LastCall(now + 600, big), now) is None  # clock skew


def test_cold_hint_message_quotes_gap_and_context() -> None:
    msg = cold_hint("claude", LastCall(BASE, 183_400), BASE + 75 * 60)
    assert msg is not None and msg.startswith("CONTEXT-GUARD COLD CACHE:")
    assert "was 75 min ago" in msg and "about 183k tokens" in msg and "`/compact`" in msg
    assert "was 5 h ago" in (cold_hint("claude", LastCall(BASE, 183_400), BASE + 359 * 60) or "")


def test_claude_last_call_takes_latest_main_thread_call() -> None:
    tail = "\n".join([
        _assistant("2026-12-04T09:00:00.000Z", 150_000),
        json.dumps({"type": "user", "timestamp": "2026-12-04T09:01:00.000Z"}),
        _assistant("2026-12-04T09:30:00.000Z", 120_000, isSidechain=True),
    ])
    assert claude_last_call(tail) == LastCall(parse_iso_ts("2026-12-04T09:00:00.000Z") or 0.0, 150_000)


def test_claude_last_call_none_after_compaction_without_calls_or_on_bad_timestamp() -> None:
    boundary = json.dumps({"type": "system", "subtype": "compact_boundary", "timestamp": "2026-12-04T09:05:00.000Z"})
    assert claude_last_call(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + boundary) is None
    assert claude_last_call("") is None
    assert claude_last_call('{"type": "user"}\n{bad json') is None
    newest_bad = _assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + _assistant("not-a-date", 150_000)
    assert claude_last_call(newest_bad) is None


def test_claude_last_call_skips_zero_usage_records() -> None:
    synthetic = json.dumps({"type": "assistant", "isSidechain": False, "timestamp": "2026-12-04T09:40:00.000Z",
                            "message": {"model": "<synthetic>", "usage": {"input_tokens": 0, "output_tokens": 0}}})
    last = claude_last_call(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + synthetic)
    assert last is not None and last.ts == parse_iso_ts("2026-12-04T09:00:00.000Z")


def test_read_tail_drops_partial_first_line_and_fails_quiet(tmp_path: Path) -> None:
    p = tmp_path / "t.jsonl"
    p.write_text("A" * 100 + "\n" + "second\n", encoding="utf-8")
    assert read_tail(str(p), max_bytes=10) == "second\n"
    assert read_tail(str(p)) == p.read_text(encoding="utf-8")
    assert read_tail(str(tmp_path / "missing.jsonl")) == ""
    assert read_tail(str(tmp_path)) == ""
    big = tmp_path / "big.jsonl"  # Review Focus 3: the call record is cut, only tool output follows
    big.write_text(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + json.dumps({"type": "user", "x": "y" * 5000}) + "\n", encoding="utf-8")
    assert claude_last_call(read_tail(str(big), max_bytes=4000)) is None
