"""Tests for per-call_id / Antigravity step_index cost correlation and outcomes attribution."""

from __future__ import annotations

import math
from pathlib import Path
from typing import Any

import pytest

from hooks import pre_tool_use as ptu
from services.call_correlation import (
    CALL_COST_INDEX_MAX,
    TurnCostAccumulator,
    attribute_outcomes_with_call_join,
    extract_codex_pending_call_id,
    normalise_recent_turn_costs,
    record_turn_cost_entry,
)
from services.outcomes_report import (
    COST_ATTRIBUTION_BASIS,
    compute_associated_model_costs,
    render_outcomes_report,
)
from services.tariffs import TARIFF_EFFECTIVE_DATE, compute_turn_tariff_cost_usd
from services.transcript_parsers import UsageEvent, parse_antigravity_record, parse_claude_record
from tests.helpers import read_outcomes_ledger


def _claude_tool_record(
    *,
    mid: str = "msg_1",
    model: str = "claude-sonnet-4-6",
    tool_ids: tuple[str, ...] = ("toolu_1",),
    inp: int = 1000,
    out: int = 200,
    cache_read: int = 0,
    cache_write: int = 0,
) -> dict[str, Any]:
    content: list[dict[str, Any]] = [{"type": "text", "text": "reading"}]
    for tid in tool_ids:
        content.append({"type": "tool_use", "id": tid, "name": "Read", "input": {"file_path": "/tmp/x.py"}})
    return {
        "type": "assistant",
        "timestamp": "2026-11-19T10:00:00Z",
        "message": {
            "id": mid,
            "model": model,
            "content": content,
            "usage": {
                "input_tokens": inp,
                "output_tokens": out,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": cache_write,
            },
        },
    }


def test_parse_claude_record_extracts_tool_use_call_ids_and_dedupes() -> None:
    rec = _claude_tool_record(tool_ids=("toolu_a", "toolu_b", "toolu_a"))
    rec["message"]["content"].extend(
        [
            "not-a-dict",
            {"type": "tool_result", "id": "ignored_result"},
            {"type": "tool_use", "id": "   ", "name": "Read"},
            {"type": "tool_use", "id": 123, "name": "Read"},
            {"type": "tool_use", "id": " toolu_c ", "name": "Bash"},
        ]
    )
    ev = parse_claude_record(rec)
    assert ev is not None
    assert ev.call_ids == ("toolu_a", "toolu_b", "toolu_c")
    assert ev.step_idx == 0


def test_parse_antigravity_record_extracts_positive_int_step_idx() -> None:
    ev = parse_antigravity_record(
        {
            "type": "PLANNER_RESPONSE",
            "step_index": 7,
            "model": "gemini-4-carbon",
            "input_tokens": 1000,
            "output_tokens": 100,
        },
        "unknown",
    )
    assert ev is not None
    assert ev.step_idx == 7
    assert ev.call_ids == ()

    for bad_step in (0, -3, True, "7", None):
        ev_bad = parse_antigravity_record(
            {
                "type": "PLANNER_RESPONSE",
                "step_index": bad_step,
                "input_tokens": 100,
                "output_tokens": 10,
            },
            "gemini-4-carbon",
        )
        assert ev_bad is not None
        assert ev_bad.step_idx == 0


def test_extract_codex_pending_call_id() -> None:
    fn_rec = {
        "type": "response_item",
        "payload": {"type": "function_call", "name": "exec_command", "call_id": " call_fn_1 "},
    }
    custom_rec = {
        "type": "response_item",
        "payload": {"type": "custom_tool_call", "name": "apply_patch", "call_id": "call_custom_2"},
    }
    assert extract_codex_pending_call_id(fn_rec) == "call_fn_1"
    assert extract_codex_pending_call_id(custom_rec) == "call_custom_2"
    assert extract_codex_pending_call_id({"type": "event_msg", "payload": {"type": "function_call", "call_id": "x"}}) is None
    assert extract_codex_pending_call_id({"type": "response_item", "payload": {"type": "message", "call_id": "x"}}) is None
    assert extract_codex_pending_call_id({"type": "response_item", "payload": {"type": "function_call", "call_id": "  "}}) is None
    assert extract_codex_pending_call_id({"type": "response_item", "payload": None}) is None


def test_record_turn_cost_entry_indexes_claude_codex_antigravity_and_prunes_fifo() -> None:
    state: dict[str, Any] = {}
    ev_cl = UsageEvent(
        harness="claude",
        model="claude-sonnet-4-6",
        message_id="m1",
        is_sidechain=False,
        input=1_000_000,
        output=0,
        cache_read=0,
        cache_write=0,
        day="2026-11-19",
        call_ids=("toolu_1", "toolu_2"),
    )
    record_turn_cost_entry(state, ev_cl)
    assert state["recent_turn_costs"]["claude|toolu_1"] == {
        "usd": 3.0,
        "k": 2,
        "model": "claude-sonnet-4-6",
    }
    assert state["recent_turn_costs"]["claude|toolu_2"]["k"] == 2

    ev_ag_a = UsageEvent(
        harness="antigravity",
        model="gemini-4-carbon",
        message_id="",
        is_sidechain=False,
        input=1_000_000,
        output=0,
        cache_read=0,
        cache_write=0,
        day="2026-11-19",
        step_idx=3,
    )
    ev_ag_b = UsageEvent(
        harness="antigravity",
        model="gemini-4-argon",
        message_id="",
        is_sidechain=False,
        input=500_000,
        output=0,
        cache_read=0,
        cache_write=0,
        day="2026-11-19",
        step_idx=3,
    )
    record_turn_cost_entry(state, ev_ag_a, session_id="sess-a")
    record_turn_cost_entry(state, ev_ag_b, session_id="sess-b")
    record_turn_cost_entry(state, ev_ag_a, session_id="")
    assert state["recent_turn_costs"]["antigravity|sess-a:3"]["usd"] == pytest.approx(2.0)
    assert state["recent_turn_costs"]["antigravity|sess-b:3"]["usd"] == pytest.approx(1.0)
    assert state["recent_turn_costs"]["antigravity|step:3"]["usd"] == pytest.approx(2.0)

    # Unpriced & total_only events are never recorded.
    ev_unpriced = UsageEvent("claude", "custom-model", "m2", False, 1000, 0, 0, 0, "2026-11-19", call_ids=("toolu_u",))
    ev_total = UsageEvent("codex", "gpt-5", "m3", False, 1000, 0, 0, 0, "2026-11-19", total_only=True, call_ids=("call_t",))
    record_turn_cost_entry(state, ev_unpriced)
    record_turn_cost_entry(state, ev_total)
    assert "claude|toolu_u" not in state["recent_turn_costs"]
    assert "codex|call_t" not in state["recent_turn_costs"]

    # FIFO pruning respects max_entries.
    fifo_state: dict[str, Any] = {}
    for idx in range(5):
        ev = UsageEvent("codex", "gpt-5", "", False, 1_000_000, 0, 0, 0, "2026-11-19", call_ids=(f"c_{idx}",))
        record_turn_cost_entry(fifo_state, ev, max_entries=3)
    assert list(fifo_state["recent_turn_costs"]) == ["codex|c_2", "codex|c_3", "codex|c_4"]


def test_normalise_recent_turn_costs_sanitises_corrupt_entries_and_caps_size() -> None:
    assert normalise_recent_turn_costs(None) == {}
    assert normalise_recent_turn_costs(["bad"]) == {}
    raw: dict[str, Any] = {
        "no_pipe": {"usd": 1.0, "k": 1, "model": "m"},
        "claude|bool_usd": {"usd": True, "k": 1, "model": "m"},
        "claude|nan_usd": {"usd": math.nan, "k": 1, "model": "m"},
        "claude|neg_usd": {"usd": -0.5, "k": 1, "model": "m"},
        "claude|bad_entry": "not-a-dict",
        "claude|ok_clamp": {"usd": 0.123456789, "k": 0, "model": "  "},
    }
    # Per-harness cap keeps newest CALL_COST_INDEX_MAX entries per harness without evicting other harnesses.
    raw2: dict[str, Any] = {"antigravity|ag-s:1": {"usd": 0.5, "k": 1, "model": "gemini-4-carbon"}}
    for i in range(CALL_COST_INDEX_MAX + 5):
        raw2[f"codex|cx_{i}"] = {"usd": 0.01, "k": 2, "model": "gpt-5"}
    cleaned = normalise_recent_turn_costs(raw2)
    assert len(cleaned) == CALL_COST_INDEX_MAX + 1
    assert "antigravity|ag-s:1" in cleaned
    assert "codex|cx_0" not in cleaned
    assert f"codex|cx_{CALL_COST_INDEX_MAX + 4}" in cleaned
    small = normalise_recent_turn_costs({"claude|ok_clamp": {"usd": 0.123456789, "k": False, "model": ""}})
    assert small == {"claude|ok_clamp": {"usd": 0.12345679, "k": 1, "model": "unknown"}}


def test_attribute_outcomes_with_call_join_parallel_multi_session_and_no_double_count() -> None:
    outcomes_state: dict[str, Any] = {
        "step_ledger": {
            # Claude turn with k=3 parallel tool calls: 2 intervened, 1 normal tool call.
            "s-cl:1": [
                {"event_id": "toolu_1:outline", "key": "claude|claude-sonnet-4-6|outline"},
                {"event_id": "toolu_2:range_trim", "key": "claude|claude-sonnet-4-6|range_trim"},
            ],
            # Same call_id triggering cli_rewrite + output_spool -> splits 1/k across both without double-counting.
            "s-cl:2": [
                {"event_id": "toolu_4:cli_rewrite", "key": "claude|claude-sonnet-4-6|cli_rewrite"},
                {"event_id": "toolu_4:output_spool", "key": "claude|claude-sonnet-4-6|output_spool"},
            ],
            # Multi-session Antigravity step_index=1 in two sessions; sess-1 has 2 outlines in same step.
            "ag-1:1": [
                {"event_id": "ag_a:outline", "key": "antigravity|gemini-4-carbon|outline"},
                {"event_id": "ag_b:outline", "key": "antigravity|gemini-4-carbon|outline"},
            ],
            "ag-2:1": [
                {"event_id": "ag_c:outline", "key": "antigravity|gemini-4-argon|outline"},
            ],
            # Codex call_id match.
            "cx-1:1": [
                {"event_id": "call_cx_1:outline_pull", "key": "codex|gpt-5|outline_pull"},
            ],
        }
    }
    usage_state = {
        "recent_turn_costs": {
            "claude|toolu_1": {"usd": 0.30, "k": 3, "model": "claude-sonnet-4-6"},
            "claude|toolu_2": {"usd": 0.30, "k": 3, "model": "claude-sonnet-4-6"},
            "claude|toolu_3": {"usd": 0.30, "k": 3, "model": "claude-sonnet-4-6"},
            "claude|toolu_4": {"usd": 0.20, "k": 1, "model": "claude-sonnet-4-6"},
            "antigravity|ag-1:1": {"usd": 0.50, "k": 1, "model": "gemini-4-carbon"},
            "antigravity|ag-2:1": {"usd": 0.12, "k": 1, "model": "gemini-4-argon"},
            "codex|call_cx_1": {"usd": 0.25, "k": 1, "model": "gpt-5"},
        }
    }
    joined = attribute_outcomes_with_call_join(outcomes_state, usage_state)
    assert joined["claude|claude-sonnet-4-6|outline"] == {
        "matched_calls": 1,
        "matched_cost_usd": pytest.approx(0.10),
        "matched_weighted_steps": pytest.approx(0.5),
    }
    assert joined["claude|claude-sonnet-4-6|range_trim"] == {
        "matched_calls": 1,
        "matched_cost_usd": pytest.approx(0.10),
        "matched_weighted_steps": pytest.approx(0.5),
    }
    cli_cost = joined["claude|claude-sonnet-4-6|cli_rewrite"]["matched_cost_usd"]
    sp_cost = joined["claude|claude-sonnet-4-6|output_spool"]["matched_cost_usd"]
    assert cli_cost + sp_cost == pytest.approx(0.20)
    assert joined["antigravity|gemini-4-carbon|outline"] == {
        "matched_calls": 2,
        "matched_cost_usd": pytest.approx(0.50),
        "matched_weighted_steps": pytest.approx(1.0),
    }
    assert joined["antigravity|gemini-4-argon|outline"] == {
        "matched_calls": 1,
        "matched_cost_usd": pytest.approx(0.12),
        "matched_weighted_steps": pytest.approx(1.0),
    }
    assert joined["codex|gpt-5|outline_pull"] == {
        "matched_calls": 1,
        "matched_cost_usd": pytest.approx(0.25),
        "matched_weighted_steps": pytest.approx(1.0),
    }
    assert attribute_outcomes_with_call_join(None, None) == {}


def test_compute_associated_model_costs_no_double_counting_and_all_methods() -> None:
    # 1) Pure call_id_joined row + mixed row (1 matched step + 2 unmatched fallback steps) + unpriced row
    outcomes_state: dict[str, Any] = {
        "schema_version": 4,
        "updated_at": "2026-11-19T12:00:00Z",
        "by_key": {
            "claude|claude-sonnet-4-6|outline": {
                "total": 1,
                "applied": 1,
                "recovery": {"none": 0, "targeted": 1, "full": 0, "pending_or_unknown": 0},
                "regret": {"none": 0, "suspected": 0, "confirmed": 0, "unknown": 1},
                "evidence": {"observed": 0, "heuristic": 1, "replay": 0, "causal_ab": 0},
                "weighted_turns": 1.0,
                "archived_weighted_turns": 0.0,
            },
            "claude|claude-sonnet-4-6|range_trim": {
                "total": 3,
                "applied": 3,
                "recovery": {"none": 0, "targeted": 0, "full": 0, "pending_or_unknown": 0},
                "regret": {"none": 0, "suspected": 0, "confirmed": 0, "unknown": 0},
                "evidence": {"observed": 0, "heuristic": 0, "replay": 0, "causal_ab": 0},
                "weighted_turns": 3.0,
                "archived_weighted_turns": 2.0,
            },
            "codex|custom-unpriced|cli_rewrite": {
                "total": 1,
                "applied": 1,
                "recovery": {"none": 0, "targeted": 0, "full": 0, "pending_or_unknown": 0},
                "regret": {"none": 0, "suspected": 0, "confirmed": 0, "unknown": 0},
                "evidence": {"observed": 0, "heuristic": 0, "replay": 0, "causal_ab": 0},
                "weighted_turns": 1.0,
                "archived_weighted_turns": 0.0,
            },
        },
        "step_ledger": {
            "s1:1": [{"event_id": "c_out:outline", "key": "claude|claude-sonnet-4-6|outline"}],
            "s1:2": [{"event_id": "c_rt:range_trim", "key": "claude|claude-sonnet-4-6|range_trim"}],
        },
    }
    # totals: 10 events, 1M input ($3.00 total -> $0.30/event mean)
    usage_state = {
        "totals": {
            "claude|claude-sonnet-4-6": {
                "events": 10,
                "input": 1_000_000,
                "cache_write": 0,
                "cache_read": 0,
                "output": 0,
                "total_only": 0,
            }
        },
        "recent_turn_costs": {
            "claude|c_out": {"usd": 0.45, "k": 1, "model": "claude-sonnet-4-6"},
            "claude|c_rt": {"usd": 0.25, "k": 1, "model": "claude-sonnet-4-6"},
        },
    }
    costs = compute_associated_model_costs(outcomes_state, usage_state)
    assert costs["tariff_effective_date"] == TARIFF_EFFECTIVE_DATE
    assert costs["attribution_method"] == "mixed_call_id_and_step_weighted"
    assert costs["matched_calls"] == 2
    assert costs["matched_cost_usd"] == pytest.approx(0.70)
    # outline: exact $0.45 (no fallback added!)
    r_out = costs["by_key"]["claude|claude-sonnet-4-6|outline"]
    assert r_out["attribution_method"] == "call_id_joined"
    assert r_out["matched_calls"] == 1
    assert r_out["matched_cost_usd"] == pytest.approx(0.45)
    assert r_out["estimated_associated_model_cost_usd"] == pytest.approx(0.45)
    # range_trim: exact $0.25 + fallback on (3.0 - 1.0 = 2.0) * $0.30 = $0.60 -> $0.85 total!
    r_rt = costs["by_key"]["claude|claude-sonnet-4-6|range_trim"]
    assert r_rt["attribution_method"] == "mixed_call_id_and_step_weighted"
    assert r_rt["matched_calls"] == 1
    assert r_rt["matched_cost_usd"] == pytest.approx(0.25)
    assert r_rt["estimated_associated_model_cost_usd"] == pytest.approx(0.85)
    assert costs["by_key"]["codex|custom-unpriced|cli_rewrite"]["attribution_method"] == "unpriced"
    assert costs["estimated_associated_model_cost_usd"] == pytest.approx(1.30)

    # Pure call_id_joined case (no fallback rows)
    pure_out = {
        "schema_version": 4,
        "by_key": {"claude|claude-sonnet-4-6|outline": outcomes_state["by_key"]["claude|claude-sonnet-4-6|outline"]},
        "step_ledger": {"s1:1": [{"event_id": "c_out:outline", "key": "claude|claude-sonnet-4-6|outline"}]},
    }
    pure_costs = compute_associated_model_costs(pure_out, usage_state)
    assert pure_costs["attribution_method"] == "call_id_joined"
    assert pure_costs["matched_calls"] == 1
    assert pure_costs["matched_cost_usd"] == pytest.approx(0.45)
    assert pure_costs["estimated_associated_model_cost_usd"] == pytest.approx(0.45)

    # None / empty cases
    empty_costs = compute_associated_model_costs({}, None)
    assert empty_costs["attribution_method"] == "none"
    assert empty_costs["matched_calls"] == 0
    assert empty_costs["matched_cost_usd"] == 0.0

    # Rendered report preserves non-causal notice and includes attribution summary
    report = render_outcomes_report(outcomes_state, usage_state)
    assert "non-causal" in report.lower()
    assert "per-call_id" in COST_ATTRIBUTION_BASIS
    assert "mixed_call_id_and_step_weighted" in report
    assert "(call_id)" in report
    assert "(mixed)" in report


def test_e2e_hook_outcomes_join_with_parsed_transcript_events(tmp_path: Path) -> None:
    sd = tmp_path / "state"
    sd.mkdir()
    target = tmp_path / "app.py"
    target.write_text("\n".join(f"line_{i} = {i}" for i in range(40)) + "\n", encoding="utf-8")

    # 1) Claude hook records step_ledger with real tool_use_id
    ptu.evaluate_hook(
        {
            "session_id": "cl-e2e",
            "tool_use_id": "toolu_e2e_1",
            "tool_name": "Bash",
            "tool_input": {"command": f"cg-outline {target}"},
        },
        state_dir=str(sd),
        cli_harness="claude",
    )
    # 2) Antigravity hook records step_ledger with conversationId + stepIdx + callId
    ptu.evaluate_hook(
        {
            "conversationId": "ag-e2e",
            "stepIdx": 4,
            "toolCall": {"name": "run_command", "callId": "ag_call_4", "args": {"CommandLine": f"cg-outline {target}"}},
        },
        state_dir=str(sd),
    )

    cl_ev = parse_claude_record(
        _claude_tool_record(model="claude-sonnet-4-6", tool_ids=("toolu_e2e_1", "toolu_e2e_2"), inp=500_000, out=10_000)
    )
    ag_ev = parse_antigravity_record(
        {
            "type": "PLANNER_RESPONSE",
            "step_index": 4,
            "model": "gemini-4-carbon",
            "input_tokens": 200_000,
            "output_tokens": 5_000,
        },
        "unknown",
    )
    assert cl_ev is not None and ag_ev is not None
    usage_state: dict[str, Any] = {}
    record_turn_cost_entry(usage_state, cl_ev)
    record_turn_cost_entry(usage_state, ag_ev, session_id="ag-e2e")

    ledger = read_outcomes_ledger(sd)
    costs = compute_associated_model_costs(ledger, usage_state)
    expected_cl = compute_turn_tariff_cost_usd("claude-sonnet-4-6", input_tokens=500_000, output_tokens=10_000)
    expected_ag = compute_turn_tariff_cost_usd("gemini-4-carbon", input_tokens=200_000, output_tokens=5_000)
    assert expected_cl is not None and expected_ag is not None
    assert costs["attribution_method"] == "call_id_joined"
    assert costs["matched_calls"] == 2
    assert costs["matched_cost_usd"] == pytest.approx((expected_cl / 2.0) + expected_ag)
    assert costs["estimated_associated_model_cost_usd"] == pytest.approx((expected_cl / 2.0) + expected_ag)


def test_antigravity_tool_call_span_indexes_p_plus_1_through_n() -> None:
    ag_rec = {
        "type": "PLANNER_RESPONSE",
        "step_index": 130,
        "model": "orchestratorcarbon",
        "tool_calls": [{"name": "read_file"}, {"name": "read_file"}, {"name": "run_command"}],
        "input_tokens": 1_000_000,
        "output_tokens": 0,
    }
    ev = parse_antigravity_record(ag_rec, "unknown")
    assert ev is not None and ev.step_idx == 130 and ev.step_tool_count == 3
    state: dict[str, Any] = {}
    record_turn_cost_entry(state, ev, session_id="ag-live")
    rtc = state["recent_turn_costs"]
    assert "antigravity|ag-live:130" not in rtc
    for step_num in (131, 132, 133):
        assert rtc[f"antigravity|ag-live:{step_num}"] == {"usd": 2.0, "k": 3, "model": "orchestrator-carbon"}
    joined = attribute_outcomes_with_call_join(
        {"step_ledger": {"ag-live:133": [{"event_id": "call_99:cli_rewrite", "key": "antigravity|orchestratorcarbon|cli_rewrite"}]}},
        state,
    )
    assert joined["antigravity|orchestratorcarbon|cli_rewrite"]["matched_cost_usd"] == pytest.approx(2.0 / 3.0)


def test_claude_streaming_multiline_message_id_merges_call_ids() -> None:
    state: dict[str, Any] = {}
    acc = TurnCostAccumulator()
    chunk_think = {
        "type": "assistant",
        "timestamp": "2026-11-20T08:00:00Z",
        "message": {
            "id": "msg_stream_1",
            "model": "claude-sonnet-4-6",
            "content": [{"type": "thinking", "thinking": "..."}],
            "usage": {"input_tokens": 1_000_000, "output_tokens": 0},
        },
    }
    chunk_t1 = _claude_tool_record(mid="msg_stream_1", tool_ids=("toolu_s1",), inp=1_000_000, out=0)
    chunk_t2 = _claude_tool_record(mid="msg_stream_1", tool_ids=("toolu_s2",), inp=1_000_000, out=0)
    chunk_t3 = _claude_tool_record(mid="msg_stream_1", tool_ids=("toolu_s3",), inp=1_000_000, out=0)
    for rec in (chunk_think, chunk_t1, chunk_t2, chunk_t3):
        ev = parse_claude_record(rec)
        assert ev is not None
        acc.record(state, ev)
    rtc = state["recent_turn_costs"]
    for cid in ("toolu_s1", "toolu_s2", "toolu_s3"):
        assert rtc[f"claude|{cid}"] == {"usd": 3.0, "k": 3, "model": "claude-sonnet-4-6"}


def test_codex_extract_pending_call_id_handles_item_completed_and_skips_exec_wrapper() -> None:
    exec_wrapper = {"type": "response_item", "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "call_wrap_1"}}
    cmd_1 = {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "CommandExecution", "id": "exec-uuid-1"}}}
    cmd_2 = {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "FileChange", "id": "exec-uuid-2"}}}
    mcp_1 = {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "McpToolCall", "id": "exec-uuid-3"}}}
    user_msg = {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "UserMessage", "id": "item-1"}}}
    subagent = {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "SubAgentActivity", "id": "call_sub"}}}
    apply_patch = {"type": "response_item", "payload": {"type": "custom_tool_call", "name": "apply_patch", "call_id": "call_patch_1"}}

    assert extract_codex_pending_call_id(exec_wrapper) is None
    assert extract_codex_pending_call_id(cmd_1) == "exec-uuid-1"
    assert extract_codex_pending_call_id(cmd_2) == "exec-uuid-2"
    assert extract_codex_pending_call_id(mcp_1) == "exec-uuid-3"
    assert extract_codex_pending_call_id(user_msg) is None
    assert extract_codex_pending_call_id(subagent) is None
    assert extract_codex_pending_call_id(apply_patch) == "call_patch_1"

