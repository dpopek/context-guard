"""Tests for v5.5.1 retention keys, cross-poll turn cost seeds, Codex resets, and transcript-group cost caps."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest

from services import token_usage
from services.call_correlation import TurnCostAccumulator, attribute_outcomes_with_call_join
from services.outcomes_report import compute_associated_model_costs
from services.tariffs import compute_turn_tariff_cost_usd
from services.transcript_parsers import UsageEvent
from services.usage_retention import ROLLBACK_CURSOR_KEYS, compact_usage_state


def _claude_line(mid: str, tool_ids: tuple[str, ...], inp: int, out: int = 0) -> dict[str, Any]:
    return {
        "type": "assistant",
        "isSidechain": False,
        "timestamp": "2026-11-20T10:00:00Z",
        "message": {
            "id": mid,
            "model": "claude-sonnet-4-6",
            "content": [{"type": "tool_use", "id": tid, "name": "Read"} for tid in tool_ids],
            "usage": {"input_tokens": inp, "output_tokens": out},
        },
    }


def test_usage_retention_strips_folded_ag_cache_and_last_msg_cost() -> None:
    assert "folded_ag_cache" in ROLLBACK_CURSOR_KEYS
    now = 1_800_000_000.0
    state = token_usage.empty_usage_state()
    old_key = "/Users/dev/.claude/projects/p/old.jsonl"
    fresh_key = "/Users/dev/.claude/projects/p/fresh.jsonl"
    seed = {"harness": "claude", "msg_id": "m1", "usd": 0.25, "model": "claude-sonnet-4-6", "cids": ["t1"]}
    state["cursors"] = {
        old_key: {"inode": 1, "offset": 500, "mtime": now - 8 * 86400, "folded_ag_cache": {"2026-11-01": {"steps": 2}}, "last_msg_cost": dict(seed)},
        fresh_key: {"inode": 2, "offset": 600, "mtime": now - 30.0, "folded_ag_cache": {"2026-11-20": {"steps": 1}}, "last_msg_cost": dict(seed)},
    }
    summary = compact_usage_state(state, now_ts=now)
    assert summary["compacted_cursors"] == 1
    assert state["cursors"][old_key]["sealed"] is True
    assert "folded_ag_cache" not in state["cursors"][old_key]
    assert "last_msg_cost" not in state["cursors"][old_key]
    assert "folded_ag_cache" in state["cursors"][fresh_key]
    assert state["cursors"][fresh_key]["last_msg_cost"] == seed


def test_turn_cost_accumulator_seed_validation_and_export() -> None:
    bad_seeds: list[Any] = [
        None,
        "bad",
        {"harness": "", "msg_id": "m1", "usd": 0.1, "cids": []},
        {"harness": "claude", "msg_id": "", "usd": 0.1, "cids": []},
        {"harness": "claude", "msg_id": "m1", "usd": True, "cids": []},
        {"harness": "claude", "msg_id": "m1", "usd": -0.1, "cids": []},
        {"harness": "claude", "msg_id": "m1", "usd": math.nan, "cids": []},
        {"harness": "claude", "msg_id": "m1", "usd": 0.1, "cids": "not-list"},
    ]
    for bad in bad_seeds:
        assert TurnCostAccumulator(seed=bad).export_seed() is None

    state: dict[str, Any] = {}
    acc = TurnCostAccumulator(seed={"session_id": "claude", "msg_id": "m_1", "cost_usd": 3.0, "model": "claude-sonnet-4-6", "call_ids": ("tu_1", "")})
    assert state == {}
    acc.record(state, UsageEvent("claude", "unknown", "m_1", False, 1_000_000, 2_000, 0, 0, "2026-11-20", call_ids=("tu_2",)))
    assert state["recent_turn_costs"]["claude|tu_1"] == {"usd": pytest.approx(3.03), "k": 2, "model": "claude-sonnet-4-6"}
    assert state["recent_turn_costs"]["claude|tu_2"] == {"usd": pytest.approx(3.03), "k": 2, "model": "claude-sonnet-4-6"}
    assert acc.export_seed() == {
        "harness": "claude",
        "msg_id": "m_1",
        "usd": pytest.approx(3.03),
        "model": "claude-sonnet-4-6",
        "cids": ["tu_1", "tu_2"],
    }


def test_cross_poll_claude_multiline_persists_last_msg_cost_and_merges_k(tmp_path: Path) -> None:
    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    cl_file = roots["claude"] / "proj" / "s1.jsonl"
    cl_file.parent.mkdir(parents=True)
    cl_file.write_text(json.dumps(_claude_line("m_split", ("tu_1",), 1_000_000, 0)) + "\n", encoding="utf-8")

    state = token_usage.empty_usage_state()
    token_usage.ingest_transcripts(state, roots)
    assert state["recent_turn_costs"]["claude|tu_1"] == {"usd": pytest.approx(3.0), "k": 1, "model": "claude-sonnet-4-6"}
    assert state["cursors"][str(cl_file)]["last_msg_cost"]["cids"] == ["tu_1"]

    with cl_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(_claude_line("m_split", ("tu_2",), 1_000_000, 2_000)) + "\n")
    token_usage.ingest_transcripts(state, roots)
    assert state["totals"]["claude|claude-sonnet-4-6"]["events"] == 1
    assert state["recent_turn_costs"]["claude|tu_1"] == {"usd": pytest.approx(3.03), "k": 2, "model": "claude-sonnet-4-6"}
    assert state["recent_turn_costs"]["claude|tu_2"] == {"usd": pytest.approx(3.03), "k": 2, "model": "claude-sonnet-4-6"}
    assert state["cursors"][str(cl_file)]["last_msg_cost"]["cids"] == ["tu_1", "tu_2"]

    cl_file.write_text(json.dumps({"type": "user", "message": {"role": "user", "content": "reset"}}) + "\n", encoding="utf-8")
    token_usage.ingest_transcripts(state, roots)
    assert "last_msg_cost" not in state["cursors"][str(cl_file)]


def test_codex_interrupted_turn_clears_pending_call_ids(tmp_path: Path) -> None:
    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    cx_file = roots["codex"] / "2026" / "11" / "20" / "rollout-1.jsonl"
    cx_file.parent.mkdir(parents=True)
    head = [
        {"type": "turn_context", "payload": {"model": "gpt-5"}},
        {"type": "response_item", "payload": {"type": "function_call", "call_id": "cx_aborted_1"}},
    ]
    cx_file.write_text("\n".join(json.dumps(r) for r in head) + "\n", encoding="utf-8")

    state = token_usage.empty_usage_state()
    token_usage.ingest_transcripts(state, roots)
    assert state["cursors"][str(cx_file)]["codex_pending_call_ids"] == ["cx_aborted_1"]

    tail = [
        {"type": "event_msg", "payload": {"type": "user_message", "message": "new turn"}},
        {"type": "response_item", "payload": {"type": "function_call", "call_id": "cx_real_1"}},
        {
            "type": "event_msg",
            "timestamp": "2026-11-20T10:01:00Z",
            "payload": {
                "type": "token_count",
                "info": {
                    "last_token_usage": {"input_tokens": 100_000, "cached_input_tokens": 0, "output_tokens": 0},
                    "total_token_usage": {"input_tokens": 100_000, "output_tokens": 0, "total_tokens": 100_000},
                },
            },
        },
        {"type": "response_item", "payload": {"type": "function_call", "call_id": "cx_aborted_2"}},
        {"type": "event_msg", "payload": {"type": "task_started"}},
        {"type": "response_item", "payload": {"type": "function_call", "call_id": "cx_real_2"}},
        {
            "type": "event_msg",
            "timestamp": "2026-11-20T10:02:00Z",
            "payload": {
                "type": "token_count",
                "info": {
                    "last_token_usage": {"input_tokens": 200_000, "cached_input_tokens": 0, "output_tokens": 0},
                    "total_token_usage": {"input_tokens": 300_000, "output_tokens": 0, "total_tokens": 300_000},
                },
            },
        },
    ]
    with cx_file.open("a", encoding="utf-8") as fh:
        fh.write("\n".join(json.dumps(r) for r in tail) + "\n")
    token_usage.ingest_transcripts(state, roots)

    assert "codex|cx_aborted_1" not in state["recent_turn_costs"]
    assert "codex|cx_aborted_2" not in state["recent_turn_costs"]
    assert state["recent_turn_costs"]["codex|cx_real_1"]["k"] == 1
    assert state["recent_turn_costs"]["codex|cx_real_2"]["k"] == 1
    cx_expected = compute_turn_tariff_cost_usd("gpt-5", input_tokens=100_000)
    assert cx_expected is not None and state["recent_turn_costs"]["codex|cx_real_1"]["usd"] == pytest.approx(cx_expected)


def test_call_join_transcript_groups_and_divergent_hook_model_budget_cap() -> None:
    outcomes_cap = {
        "schema_version": 4,
        "by_key": {
            "antigravity|gemini-pro-orchestrator|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0},
            "antigravity|gemini-4-carbon|range_trim": {"total": 1, "applied": 1, "weighted_turns": 1.0},
        },
        "step_ledger": {"ag-1:5": [{"event_id": "ag_ev_1:outline", "key": "antigravity|gemini-pro-orchestrator|outline"}]},
    }
    usage_cap = {
        "totals": {"antigravity|gemini-4-carbon": {"events": 2, "input": 350_000, "cache_write": 0, "cache_read": 0, "output": 0, "total_only": 0}},
        "recent_turn_costs": {"antigravity|ag-1:5": {"usd": 0.80, "k": 1, "model": "gemini-4-carbon"}},
    }
    default_join = attribute_outcomes_with_call_join(outcomes_cap, usage_cap)
    assert set(default_join["antigravity|gemini-pro-orchestrator|outline"]) == {"matched_calls", "matched_cost_usd", "matched_weighted_steps"}
    tg_join = attribute_outcomes_with_call_join(outcomes_cap, usage_cap, include_transcript_groups=True)
    assert tg_join["antigravity|gemini-pro-orchestrator|outline"]["by_transcript_group"] == {"antigravity|gemini-4-carbon": pytest.approx(0.80)}

    capped = compute_associated_model_costs(outcomes_cap, usage_cap)
    assert capped["budget_capped"] is True
    assert capped["estimated_associated_model_cost_usd"] == pytest.approx(0.70)
    assert capped["by_key"]["antigravity|gemini-pro-orchestrator|outline"]["estimated_associated_model_cost_usd"] == pytest.approx(0.70)
    assert capped["by_key"]["antigravity|gemini-4-carbon|range_trim"]["estimated_associated_model_cost_usd"] == pytest.approx(0.0)

    outcomes_res = {
        "schema_version": 4,
        "by_key": {
            "claude|unknown|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0},
            "claude|claude-sonnet-4-6|range_trim": {"total": 1, "applied": 1, "weighted_turns": 1.0},
        },
        "step_ledger": {"cl-1:1": [{"event_id": "tu_1:outline", "key": "claude|unknown|outline"}]},
    }
    usage_res = {
        "totals": {"claude|claude-sonnet-4-6": {"events": 1, "input": 250_000, "cache_write": 0, "cache_read": 0, "output": 0, "total_only": 0}},
        "recent_turn_costs": {"claude|tu_1": {"usd": 0.40, "k": 1, "model": "claude-sonnet-4-6"}},
    }
    res_costs = compute_associated_model_costs(outcomes_res, usage_res)
    assert res_costs["budget_capped"] is True
    assert res_costs["by_key"]["claude|unknown|outline"]["estimated_associated_model_cost_usd"] == pytest.approx(0.40)
    assert res_costs["by_key"]["claude|unknown|outline"]["budget_capped"] is False
    assert res_costs["by_key"]["claude|claude-sonnet-4-6|range_trim"]["estimated_associated_model_cost_usd"] == pytest.approx(0.35)
    assert res_costs["by_key"]["claude|claude-sonnet-4-6|range_trim"]["budget_capped"] is True
    assert res_costs["estimated_associated_model_cost_usd"] == pytest.approx(0.75)
