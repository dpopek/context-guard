"""Tests for bounded token_usage cursor and seen_ids retention compaction."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest

from services import token_usage, usage_retention
from services.usage_retention import (
    ACTIVE_SEEN_ID_FILES_LIMIT,
    ROLLBACK_CURSOR_KEYS,
    SEALED_CURSOR_RETENTION_DAYS,
    SEEN_ID_MAIN_RETENTION_DAYS,
    SEEN_ID_SUBAGENT_RETENTION_HOURS,
    compact_usage_state,
    normalise_last_compaction,
)

_NOW = 1_763_600_000.0  # Fixed UTC epoch for deterministic retention tests.


def _make_cursor(
    mtime: float | None,
    *,
    offset: int = 2048,
    inode: int = 101,
    model: str = "claude-opus-5-5",
    preamble_done: bool = True,
    with_rollback: bool = True,
) -> dict[str, Any]:
    cursor: dict[str, Any] = {
        "inode": inode,
        "offset": offset,
        "model": model,
        "preamble_done": preamble_done,
    }
    if mtime is not None:
        cursor["mtime"] = mtime
    if with_rollback:
        cursor["folded_totals"] = {
            f"claude|{model}": {
                "input": 1000,
                "output": 250,
                "cache_read": 5000,
                "cache_write": 400,
                "events": 5,
                "total_only": 0,
            }
        }
        cursor["folded_days"] = {
            "2026-11-10": {
                "claude": {
                    "input": 1000,
                    "output": 250,
                    "cache_read": 5000,
                    "cache_write": 400,
                    "events": 5,
                    "total_only": 0,
                }
            }
        }
        cursor["folded_comp_use"] = {"2026-11-10": {"tool:read": 4, "mcp:docs": 2}}
        cursor["folded_ag_coverage"] = {"planner": 3, "with_usage": 2}
        cursor["folded_ag_cache"] = {"2026-11-10": {"steps": 1}}
        cursor["folded_preamble"] = {"harness": "claude", "measured": 5400}
        cursor["last_total"] = [1000, 5000, 250, 0, 6250]
        cursor["pending_parts"] = {"claudemd": {"user": 1200}}
        cursor["codex_pending_parts"] = {"developer": 800}
    return cursor


def test_retention_constants_and_rollback_keys() -> None:
    assert ACTIVE_SEEN_ID_FILES_LIMIT == 150
    assert SEEN_ID_MAIN_RETENTION_DAYS == 7
    assert SEEN_ID_SUBAGENT_RETENTION_HOURS == 24
    assert SEALED_CURSOR_RETENTION_DAYS == 7
    assert set(ROLLBACK_CURSOR_KEYS) == {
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
    }
    assert hasattr(usage_retention, "compact_usage_state")
    assert hasattr(usage_retention, "normalise_last_compaction")


def test_compact_prunes_old_main_cursor_over_7_days_and_preserves_aggregates() -> None:
    old_key = "/tmp/claude/proj/old-session.jsonl"
    boundary_key = "/tmp/claude/proj/exact-7d.jsonl"
    fresh_key = "/tmp/claude/proj/fresh.jsonl"
    state = token_usage.empty_usage_state()
    state["totals"] = {
        "claude|claude-opus-5-5": {
            "input": 3000,
            "output": 600,
            "cache_read": 15000,
            "cache_write": 900,
            "events": 12,
            "total_only": 0,
        }
    }
    state["by_day"] = {
        "2026-11-10": {
            "claude": {
                "input": 3000,
                "output": 600,
                "cache_read": 15000,
                "cache_write": 900,
                "events": 12,
                "total_only": 0,
            }
        }
    }
    state["preamble"] = {"claude": [5400, 6100]}
    state["preamble_parts"] = [{"measured": 5400, "components": {"claudemd": {"user": 1200}}}]
    state["cursors"] = {
        old_key: _make_cursor(_NOW - (7 * 86400) - 1, offset=8192, inode=42),
        boundary_key: _make_cursor(_NOW - (7 * 86400), offset=4096, inode=43),
        fresh_key: _make_cursor(_NOW - 600, offset=1024, inode=44),
    }
    state["seen_ids"] = {
        old_key: [f"msg_{i}" for i in range(5)],
        boundary_key: ["msg_b1"],
        fresh_key: ["msg_f1", "msg_f2"],
    }
    expected_totals = copy.deepcopy(state["totals"])
    expected_by_day = copy.deepcopy(state["by_day"])
    expected_preamble = copy.deepcopy(state["preamble"])
    expected_parts = copy.deepcopy(state["preamble_parts"])
    expected_boundary = copy.deepcopy(state["cursors"][boundary_key])
    expected_fresh = copy.deepcopy(state["cursors"][fresh_key])

    result = compact_usage_state(state, now_ts=_NOW)

    assert result == {
        "compacted_cursors": 1,
        "pruned_seen_id_files": 1,
        "pruned_seen_ids": 5,
    }
    assert state["totals"] == expected_totals
    assert state["by_day"] == expected_by_day
    assert state["preamble"] == expected_preamble
    assert state["preamble_parts"] == expected_parts

    old_cursor = state["cursors"][old_key]
    assert old_cursor["sealed"] is True
    assert old_cursor["offset"] == 8192
    assert old_cursor["inode"] == 42
    assert old_cursor["model"] == "claude-opus-5-5"
    assert old_cursor["preamble_done"] is True
    for key in ROLLBACK_CURSOR_KEYS:
        assert key not in old_cursor
    assert old_key not in state["seen_ids"]

    assert state["cursors"][boundary_key] == expected_boundary
    assert state["cursors"][fresh_key] == expected_fresh
    assert state["seen_ids"][boundary_key] == ["msg_b1"]
    assert state["seen_ids"][fresh_key] == ["msg_f1", "msg_f2"]
    assert isinstance(state["last_compaction"], dict)
    assert state["last_compaction"]["compacted_cursors"] == 1
    assert state["last_compaction"]["pruned_seen_id_files"] == 1
    assert state["last_compaction"]["pruned_seen_ids"] == 5
    assert isinstance(state["last_compaction"]["at"], str) and state["last_compaction"]["at"]


def test_compact_prunes_old_subagent_over_24_hours_posix_and_windows_paths() -> None:
    posix_old = "/Users/dev/.claude/projects/p/s1/subagents/agent-1.jsonl"
    win_old = r"C:\Users\dev\.claude\projects\p\s2\subagents\agent-2.jsonl"
    sub_fresh = "/Users/dev/.claude/projects/p/s3/subagents/agent-3.jsonl"
    non_sub_2d = "/Users/dev/.claude/projects/subagents_notes/main.jsonl"
    state = token_usage.empty_usage_state()
    state["cursors"] = {
        posix_old: _make_cursor(_NOW - (24 * 3600) - 1, offset=500, inode=1),
        win_old: _make_cursor(_NOW - (30 * 3600), offset=600, inode=2),
        sub_fresh: _make_cursor(_NOW - (23 * 3600), offset=700, inode=3),
        non_sub_2d: _make_cursor(_NOW - (48 * 3600), offset=800, inode=4),
    }
    state["seen_ids"] = {
        posix_old: ["s_1", "s_2"],
        win_old: ["w_1"],
        sub_fresh: ["f_1"],
        non_sub_2d: ["m_1"],
    }

    result = compact_usage_state(state, now_ts=_NOW)

    assert result == {
        "compacted_cursors": 2,
        "pruned_seen_id_files": 2,
        "pruned_seen_ids": 3,
    }
    assert state["cursors"][posix_old]["sealed"] is True
    assert state["cursors"][posix_old]["offset"] == 500
    assert state["cursors"][win_old]["sealed"] is True
    assert state["cursors"][win_old]["offset"] == 600
    assert posix_old not in state["seen_ids"]
    assert win_old not in state["seen_ids"]
    assert "sealed" not in state["cursors"][sub_fresh]
    assert "sealed" not in state["cursors"][non_sub_2d]
    assert state["seen_ids"][sub_fresh] == ["f_1"]
    assert state["seen_ids"][non_sub_2d] == ["m_1"]


def test_compact_enforces_active_file_limit_cap_newest_first() -> None:
    total_files = ACTIVE_SEEN_ID_FILES_LIMIT + 12
    state = token_usage.empty_usage_state()
    keys_oldest_to_newest: list[str] = []
    for idx in range(total_files):
        key = f"/tmp/claude/proj/session-{idx:03d}.jsonl"
        keys_oldest_to_newest.append(key)
        mtime = _NOW - (total_files - idx) * 10.0
        state["cursors"][key] = _make_cursor(mtime, offset=100 + idx, inode=1000 + idx)
        state["seen_ids"][key] = [f"m_{idx}_a", f"m_{idx}_b"]

    result = compact_usage_state(state, now_ts=_NOW)

    assert result == {
        "compacted_cursors": 12,
        "pruned_seen_id_files": 12,
        "pruned_seen_ids": 24,
    }
    for idx, key in enumerate(keys_oldest_to_newest[:12]):
        assert state["cursors"][key]["sealed"] is True
        assert state["cursors"][key]["offset"] == 100 + idx
        assert key not in state["seen_ids"]
        for rkey in ROLLBACK_CURSOR_KEYS:
            assert rkey not in state["cursors"][key]
    for key in keys_oldest_to_newest[12:]:
        assert "sealed" not in state["cursors"][key]
        assert key in state["seen_ids"]
        assert "folded_totals" in state["cursors"][key]

    zero_cap = compact_usage_state(state, now_ts=_NOW, active_file_limit=0)
    assert zero_cap == {
        "compacted_cursors": ACTIVE_SEEN_ID_FILES_LIMIT,
        "pruned_seen_id_files": ACTIVE_SEEN_ID_FILES_LIMIT,
        "pruned_seen_ids": ACTIVE_SEEN_ID_FILES_LIMIT * 2,
    }
    assert state["seen_ids"] == {}


def test_compact_falls_back_to_os_stat_mtime_once_and_zero_when_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    live_file = tmp_path / "live.jsonl"
    stale_file = tmp_path / "stale.jsonl"
    missing_file = tmp_path / "missing.jsonl"
    live_file.write_text("{}\n", encoding="utf-8")
    stale_file.write_text("{}\n", encoding="utf-8")
    os.utime(live_file, (_NOW - 120.0, _NOW - 120.0))
    os.utime(stale_file, (_NOW - 8 * 86400, _NOW - 8 * 86400))

    explicit_key = str(tmp_path / "explicit.jsonl")
    live_key = str(live_file)
    stale_key = str(stale_file)
    missing_key = str(missing_file)

    state = token_usage.empty_usage_state()
    state["cursors"] = {
        explicit_key: _make_cursor(_NOW - 30.0, offset=50, inode=1),
        live_key: _make_cursor(None, offset=60, inode=2),
        stale_key: _make_cursor(None, offset=70, inode=3),
        missing_key: _make_cursor(None, offset=80, inode=4),
    }
    state["cursors"][stale_key]["mtime"] = None
    state["seen_ids"] = {
        explicit_key: ["e1"],
        live_key: ["l1"],
        stale_key: ["s1", "s2"],
        missing_key: ["x1"],
    }

    stat_calls: list[str] = []
    real_stat = os.stat

    def _spy_stat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        stat_calls.append(str(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", _spy_stat)
    result = compact_usage_state(state, now_ts=_NOW)

    assert result == {
        "compacted_cursors": 2,
        "pruned_seen_id_files": 2,
        "pruned_seen_ids": 3,
    }
    assert stat_calls.count(explicit_key) == 0
    assert stat_calls.count(live_key) == 1
    assert stat_calls.count(stale_key) == 1
    assert stat_calls.count(missing_key) == 1
    assert "sealed" not in state["cursors"][explicit_key]
    assert "sealed" not in state["cursors"][live_key]
    assert state["cursors"][stale_key]["sealed"] is True
    assert state["cursors"][missing_key]["sealed"] is True
    assert state["cursors"][missing_key]["offset"] == 80
    assert set(state["seen_ids"]) == {explicit_key, live_key}


def test_compact_is_idempotent_and_preserves_last_compaction_on_noop() -> None:
    state = token_usage.empty_usage_state()
    fresh_key = "/tmp/claude/p/fresh.jsonl"
    old_key = "/tmp/claude/p/old.jsonl"
    state["cursors"] = {fresh_key: _make_cursor(_NOW - 60.0, offset=100, inode=1)}
    state["seen_ids"] = {fresh_key: ["f1"]}

    noop_initial = compact_usage_state(state, now_ts=_NOW)
    assert noop_initial == {
        "compacted_cursors": 0,
        "pruned_seen_id_files": 0,
        "pruned_seen_ids": 0,
    }
    assert state.get("last_compaction") is None

    state["cursors"][old_key] = _make_cursor(_NOW - 10 * 86400, offset=200, inode=2)
    state["seen_ids"][old_key] = ["o1", "o2"]
    first = compact_usage_state(state, now_ts=_NOW)
    assert first == {
        "compacted_cursors": 1,
        "pruned_seen_id_files": 1,
        "pruned_seen_ids": 2,
    }
    recorded = copy.deepcopy(state["last_compaction"])
    assert recorded is not None and recorded["compacted_cursors"] == 1

    second = compact_usage_state(state, now_ts=_NOW + 300.0)
    assert second == {
        "compacted_cursors": 0,
        "pruned_seen_id_files": 0,
        "pruned_seen_ids": 0,
    }
    assert state["last_compaction"] == recorded


def test_compact_shrinks_over_100kb_ledger_fixture_while_keeping_offsets() -> None:
    state = token_usage.empty_usage_state()
    for idx in range(210):
        key = f"/tmp/claude/proj/old-session-{idx:04d}.jsonl"
        state["cursors"][key] = _make_cursor(_NOW - (8 * 86400) - idx, offset=4096 + idx, inode=idx + 1)
        state["seen_ids"][key] = [f"msg_{idx}_{j:03d}" for j in range(30)]
    for idx in range(5):
        key = f"/tmp/claude/proj/active-{idx}.jsonl"
        state["cursors"][key] = _make_cursor(_NOW - idx * 60.0, offset=9000 + idx, inode=5000 + idx)
        state["seen_ids"][key] = [f"active_{idx}_m1", f"active_{idx}_m2"]
    state["totals"] = {"claude|claude-opus-5-5": {"input": 500000, "output": 80000, "cache_read": 900000, "cache_write": 10000, "events": 6300, "total_only": 0}}
    state["by_day"] = {"2026-11-12": {"claude": {"input": 500000, "output": 80000, "cache_read": 900000, "cache_write": 10000, "events": 6300, "total_only": 0}}}

    before_json = json.dumps(state, indent=2)
    assert len(before_json.encode("utf-8")) > 100_000

    summary = compact_usage_state(state, now_ts=_NOW)
    after_json = json.dumps(state, indent=2)

    assert summary == {
        "compacted_cursors": 210,
        "pruned_seen_id_files": 210,
        "pruned_seen_ids": 6300,
    }
    assert len(after_json.encode("utf-8")) < len(before_json.encode("utf-8")) // 2
    assert len(state["cursors"]) == 215
    assert state["cursors"]["/tmp/claude/proj/old-session-0000.jsonl"]["offset"] == 4096
    assert len(state["seen_ids"]) == 5
    assert state["totals"]["claude|claude-opus-5-5"]["events"] == 6300


def test_compact_integration_with_token_usage_fold_does_not_reread_sealed_file(tmp_path: Path) -> None:
    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    transcript = roots["claude"] / "proj" / "sess.jsonl"
    transcript.parent.mkdir(parents=True)
    line1 = {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-10T10:00:00Z",
        "message": {
            "id": "msg_1",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 1000, "cache_creation_input_tokens": 50},
        },
    }
    line2 = {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-10T10:01:00Z",
        "message": {
            "id": "msg_2",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 25, "output_tokens": 5, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
        },
    }
    transcript.write_text(json.dumps(line1) + "\n", encoding="utf-8")

    state = token_usage.empty_usage_state()
    token_usage.ingest_transcripts(state, roots)
    assert state["totals"]["claude|claude-opus-5-5"]["events"] == 1
    assert state["preamble"]["claude"] == [1150]

    compact_usage_state(state, now_ts=_NOW, active_file_limit=0)
    assert state["cursors"][str(transcript)]["sealed"] is True
    assert str(transcript) not in state["seen_ids"]

    assert token_usage.ingest_transcripts(state, roots) == 0
    assert state["totals"]["claude|claude-opus-5-5"]["events"] == 1
    assert state["preamble"]["claude"] == [1150]

    with transcript.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line2) + "\n")
    assert token_usage.ingest_transcripts(state, roots) > 0
    assert state["totals"]["claude|claude-opus-5-5"]["events"] == 2
    assert state["totals"]["claude|claude-opus-5-5"]["input"] == 125
    assert state["preamble"]["claude"] == [1150]


def test_normalise_last_compaction_handles_valid_and_corrupt_inputs() -> None:
    assert normalise_last_compaction(None) is None
    assert normalise_last_compaction([]) is None
    assert normalise_last_compaction("2026-11-20T00:00:00Z") is None
    assert normalise_last_compaction(True) is None
    assert normalise_last_compaction({}) is None
    assert normalise_last_compaction({"at": ""}) is None
    assert normalise_last_compaction({"at": "   "}) is None
    assert normalise_last_compaction({"at": 123, "compacted_cursors": 1}) is None

    clean = normalise_last_compaction(
        {
            "at": " 2026-11-20T06:26:02+00:00 ",
            "compacted_cursors": 12,
            "pruned_seen_id_files": -3,
            "pruned_seen_ids": True,
            "extra": "ignored",
        }
    )
    assert clean == {
        "at": "2026-11-20T06:26:02+00:00",
        "compacted_cursors": 12,
        "pruned_seen_id_files": 0,
        "pruned_seen_ids": 0,
    }


def test_compact_handles_malformed_state_sections_gracefully() -> None:
    malformed: dict[str, Any] = {"cursors": "bad", "seen_ids": None}
    assert compact_usage_state(malformed, now_ts=_NOW) == {
        "compacted_cursors": 0,
        "pruned_seen_id_files": 0,
        "pruned_seen_ids": 0,
    }
    mixed: dict[str, Any] = {
        "cursors": {
            "not_a_dict": "oops",
            "/tmp/old.jsonl": _make_cursor(_NOW - 10 * 86400, offset=10),
        },
        "seen_ids": {"/tmp/old.jsonl": "corrupt-not-a-list"},
    }
    assert compact_usage_state(mixed, now_ts=_NOW) == {
        "compacted_cursors": 1,
        "pruned_seen_id_files": 1,
        "pruned_seen_ids": 0,
    }
    assert mixed["cursors"]["/tmp/old.jsonl"]["sealed"] is True
    assert mixed["seen_ids"] == {}


def test_sealing_mid_turn_codex_cursor_strips_pending_call_ids() -> None:
    old_cx = "/Users/dev/.codex/sessions/2026/11/01/rollout-1.jsonl"
    state = token_usage.empty_usage_state()
    state["cursors"][old_cx] = _make_cursor(_NOW - 8 * 86400, offset=512, inode=9, model="gpt-5")
    state["cursors"][old_cx]["codex_pending_call_ids"] = ["call_stale_1"]
    state["cursors"][old_cx]["last_msg_cost"] = {
        "harness": "claude",
        "msg_id": "m1",
        "usd": 0.1,
        "model": "claude-sonnet-4-6",
        "cids": ["t1"],
    }
    state["seen_ids"][old_cx] = ["m1"]
    summary = compact_usage_state(state, now_ts=_NOW)
    assert summary["compacted_cursors"] == 1
    assert "codex_pending_call_ids" not in state["cursors"][old_cx]
    assert "last_msg_cost" not in state["cursors"][old_cx]
    assert state["cursors"][old_cx]["sealed"] is True


def test_restore_usage_state_normalises_recent_turn_costs_and_last_compaction(tmp_path: Path) -> None:
    ledger = tmp_path / "token_usage.json"
    ledger.write_text(
        json.dumps(
            {
                "schema_version": 3,
                "recent_turn_costs": {
                    "bad_key": {"usd": 1.0, "k": 1, "model": "gpt-5"},
                    "claude|t1": {"usd": 0.25, "k": 2, "model": "claude-sonnet-4-6"},
                    "codex|bad": {"usd": -1.0, "k": 1, "model": "gpt-5"},
                },
                "last_compaction": {
                    "at": "2026-11-20T06:00:00+00:00",
                    "compacted_cursors": 3,
                    "pruned_seen_id_files": "bad",
                    "pruned_seen_ids": 17,
                },
            }
        ),
        encoding="utf-8",
    )
    restored = token_usage.restore_usage_state(ledger)
    assert restored["recent_turn_costs"] == {
        "claude|t1": {"usd": 0.25, "k": 2, "model": "claude-sonnet-4-6"}
    }
    assert restored["last_compaction"] == {
        "at": "2026-11-20T06:00:00+00:00",
        "compacted_cursors": 3,
        "pruned_seen_id_files": 0,
        "pruned_seen_ids": 17,
    }

    ledger.write_text(json.dumps({"schema_version": 3, "last_compaction": {"at": ""}}), encoding="utf-8")
    assert token_usage.restore_usage_state(ledger)["last_compaction"] is None


def test_e2e_ingest_joins_claude_codex_antigravity_with_outcomes_report(tmp_path: Path) -> None:
    from services.outcomes_report import compute_associated_model_costs
    from services.tariffs import compute_turn_tariff_cost_usd

    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    cl_path = roots["claude"] / "p" / "s1.jsonl"
    cl_path.parent.mkdir(parents=True)
    cl_path.write_text(
        json.dumps(
            {
                "type": "assistant",
                "timestamp": "2026-11-19T10:00:00Z",
                "message": {
                    "id": "cl_m1",
                    "model": "claude-sonnet-4-6",
                    "content": [
                        {"type": "tool_use", "id": "cl_call_1", "name": "Read"},
                        {"type": "tool_use", "id": "cl_call_2", "name": "Bash"},
                    ],
                    "usage": {"input_tokens": 100_000, "output_tokens": 2_000},
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )

    cx_path = roots["codex"] / "2026" / "11" / "19" / "rollout-1.jsonl"
    cx_path.parent.mkdir(parents=True)
    cx_path.write_text(
        "\n".join(
            [
                json.dumps({"type": "turn_context", "payload": {"model": "gpt-5"}}),
                json.dumps({"type": "response_item", "payload": {"type": "function_call", "call_id": "cx_call_1"}}),
                json.dumps(
                    {
                        "type": "event_msg",
                        "timestamp": "2026-11-19T10:01:00Z",
                        "payload": {
                            "type": "token_count",
                            "info": {
                                "last_token_usage": {"input_tokens": 200_000, "cached_input_tokens": 0, "output_tokens": 4_000},
                                "total_token_usage": {"input_tokens": 200_000, "output_tokens": 4_000, "total_tokens": 204_000},
                            },
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ag_path = roots["antigravity"] / "ag-conv-42" / ".system_generated" / "logs" / "transcript_full.jsonl"
    ag_path.parent.mkdir(parents=True)
    ag_path.write_text(
        json.dumps(
            {
                "type": "PLANNER_RESPONSE",
                "step_index": 3,
                "model": "gemini-4-carbon",
                "created_at": "2026-11-19T10:02:00Z",
                "input_tokens": 50_000,
                "output_tokens": 1_000,
                "cache_read_tokens": 0,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    usage_state = token_usage.empty_usage_state()
    token_usage.ingest_transcripts(usage_state, roots)

    outcomes_state: dict[str, Any] = {
        "schema_version": 4,
        "by_key": {
            "claude|claude-sonnet-4-6|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
            "codex|gpt-5|outline_pull": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
            "antigravity|gemini-4-carbon|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
        },
        "step_ledger": {
            "cl-sess:1": [{"event_id": "cl_call_1:outline", "key": "claude|claude-sonnet-4-6|outline"}],
            "cx-sess:1": [{"event_id": "cx_call_1:outline_pull", "key": "codex|gpt-5|outline_pull"}],
            "ag-conv-42:3": [{"event_id": "ag_ev_3:outline", "key": "antigravity|gemini-4-carbon|outline"}],
        },
    }
    costs = compute_associated_model_costs(outcomes_state, usage_state)
    cl_usd = compute_turn_tariff_cost_usd("claude-sonnet-4-6", input_tokens=100_000, output_tokens=2_000)
    cx_usd = compute_turn_tariff_cost_usd("gpt-5", input_tokens=200_000, output_tokens=4_000)
    ag_usd = compute_turn_tariff_cost_usd("gemini-4-carbon", input_tokens=50_000, output_tokens=1_000)
    assert cl_usd is not None and cx_usd is not None and ag_usd is not None
    assert costs["attribution_method"] == "call_id_joined"
    assert costs["matched_calls"] == 3
    assert costs["estimated_associated_model_cost_usd"] == pytest.approx((cl_usd / 2.0) + cx_usd + ag_usd)


def test_refresh_and_snapshot_wire_retention_and_rewind_sealed_cursor(tmp_path: Path) -> None:
    import time

    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    old_f = roots["claude"] / "p" / "old.jsonl"
    new_f = roots["claude"] / "p" / "new.jsonl"
    old_f.parent.mkdir(parents=True)
    old_line = {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-01T10:00:00.000Z",
        "message": {
            "id": "m_old_long_transcript_message_before_rewind",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 50, "output_tokens": 5, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
        },
    }
    new_line = {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-19T10:00:00.000Z",
        "message": {
            "id": "m_new",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 75, "output_tokens": 5, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
        },
    }
    old_f.write_text(json.dumps(old_line) + "\n", encoding="utf-8")
    new_f.write_text(json.dumps(new_line) + "\n", encoding="utf-8")
    now = time.time()
    os.utime(old_f, (now - 9 * 86400, now - 9 * 86400))
    os.utime(new_f, (now - 60, now - 60))

    snap = token_usage.read_usage_snapshot(None, roots=roots)
    assert snap["cursors"][str(old_f)]["sealed"] is True
    assert str(old_f) not in snap["seen_ids"]
    assert str(new_f) in snap["seen_ids"]

    ledger = tmp_path / "token_usage.json"
    st = token_usage.refresh_usage(ledger, roots)
    assert st["cursors"][str(old_f)]["mtime"] < now - 8 * 86400
    assert st["cursors"][str(old_f)]["sealed"] is True
    assert st["last_compaction"]["compacted_cursors"] == 1
    assert str(new_f) in st["seen_ids"]

    rewound_line = {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-20T10:00:00.000Z",
        "message": {
            "id": "m_rewound",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 10, "output_tokens": 1, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0},
        },
    }
    old_f.write_text(json.dumps(rewound_line) + "\n", encoding="utf-8")
    os.utime(old_f, (now, now))
    st2 = token_usage.refresh_usage(ledger, roots)
    assert "sealed" not in st2["cursors"][str(old_f)]
    assert st2["totals"]["claude|claude-opus-5-5"]["input"] == 135
    assert st2["cursors"][str(old_f)]["mtime"] >= now - 5.0


def test_e2e_live_transcript_shapes_multichunk_codex_exec_and_ag_tool_offset(tmp_path: Path) -> None:
    from services.outcomes_report import compute_associated_model_costs
    from services.tariffs import compute_turn_tariff_cost_usd

    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    cl_path = roots["claude"] / "p" / "stream.jsonl"
    cl_path.parent.mkdir(parents=True)
    cl_msg: dict[str, Any] = {
        "id": "msg_stream_1",
        "model": "claude-sonnet-4-6",
        "usage": {"input_tokens": 200_000, "output_tokens": 1_000},
    }
    cl_base: dict[str, Any] = {
        "type": "assistant",
        "timestamp": "2026-11-19T11:00:00Z",
        "message": cl_msg,
    }
    cl_t1 = {**cl_base, "message": {**cl_msg, "content": [{"type": "tool_use", "id": "tu_s1"}]}}
    cl_t2 = {**cl_base, "message": {**cl_msg, "content": [{"type": "tool_use", "id": "tu_s2"}]}}
    cl_path.write_text("\n".join([json.dumps(cl_base), json.dumps(cl_t1), json.dumps(cl_t2)]) + "\n", encoding="utf-8")

    cx_path = roots["codex"] / "2026" / "11" / "19" / "rollout-live.jsonl"
    cx_path.parent.mkdir(parents=True)
    cx_path.write_text(
        "\n".join(
            [
                json.dumps({"type": "turn_context", "payload": {"model": "gpt-5"}}),
                json.dumps({"type": "response_item", "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "call_outer_wrap"}}),
                json.dumps({"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "CommandExecution", "id": "exec-live-1"}}}),
                json.dumps(
                    {
                        "type": "event_msg",
                        "timestamp": "2026-11-19T11:01:00Z",
                        "payload": {
                            "type": "token_count",
                            "info": {
                                "last_token_usage": {"input_tokens": 100_000, "cached_input_tokens": 0, "output_tokens": 2_000},
                                "total_token_usage": {"input_tokens": 100_000, "output_tokens": 2_000, "total_tokens": 102_000},
                            },
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ag_path = roots["antigravity"] / "ag-live-1" / ".system_generated" / "logs" / "transcript_full.jsonl"
    ag_path.parent.mkdir(parents=True)
    ag_path.write_text(
        json.dumps(
            {
                "type": "PLANNER_RESPONSE",
                "step_index": 10,
                "model": "gemini-4-carbon",
                "created_at": "2026-11-19T11:02:00Z",
                "tool_calls": [{"name": "view_file"}, {"name": "grep_search"}],
                "input_tokens": 80_000,
                "output_tokens": 500,
                "cache_read_tokens": 0,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    state = token_usage.empty_usage_state()
    token_usage.ingest_transcripts(state, roots)

    assert state["totals"]["claude|claude-sonnet-4-6"]["events"] == 1
    assert state["recent_turn_costs"]["claude|tu_s1"]["k"] == 2
    assert state["recent_turn_costs"]["claude|tu_s2"]["k"] == 2
    assert "codex|call_outer_wrap" not in state["recent_turn_costs"]
    assert state["recent_turn_costs"]["codex|exec-live-1"]["k"] == 1
    assert "antigravity|ag-live-1:10" not in state["recent_turn_costs"]
    assert state["recent_turn_costs"]["antigravity|ag-live-1:11"]["k"] == 2
    assert state["recent_turn_costs"]["antigravity|ag-live-1:12"]["k"] == 2

    outcomes = {
        "schema_version": 4,
        "by_key": {
            "claude|claude-sonnet-4-6|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
            "codex|gpt-5|outline_pull": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
            "antigravity|gemini-4-carbon|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0, "archived_weighted_turns": 0.0},
        },
        "step_ledger": {
            "cl-live:1": [{"event_id": "tu_s2:outline", "key": "claude|claude-sonnet-4-6|outline"}],
            "cx-live:1": [{"event_id": "exec-live-1:outline_pull", "key": "codex|gpt-5|outline_pull"}],
            "ag-live-1:12": [{"event_id": "ag_t2:outline", "key": "antigravity|gemini-4-carbon|outline"}],
        },
    }
    costs = compute_associated_model_costs(outcomes, state)
    cl_usd = compute_turn_tariff_cost_usd("claude-sonnet-4-6", input_tokens=200_000, output_tokens=1_000)
    cx_usd = compute_turn_tariff_cost_usd("gpt-5", input_tokens=100_000, output_tokens=2_000)
    ag_usd = compute_turn_tariff_cost_usd("gemini-4-carbon", input_tokens=80_000, output_tokens=500)
    assert cl_usd is not None and cx_usd is not None and ag_usd is not None
    assert costs["attribution_method"] == "call_id_joined"
    assert costs["matched_calls"] == 3
    assert costs["estimated_associated_model_cost_usd"] == pytest.approx((cl_usd / 2.0) + cx_usd + (ag_usd / 2.0))

