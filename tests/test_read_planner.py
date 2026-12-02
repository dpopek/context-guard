"""Tests for read planning, slice caps, byte offsets, range-trim telemetry, and step propagation."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from hooks import outcomes, pre_tool_use as ptu
from hooks.read_planner import (
    covering_read_step,
    handle_file_read_verdict,
    normalize_effective_bounds,
    normalize_recorded_ranges,
    trim_partially_covered_range,
)
from hooks.config import clear_config_cache
from hooks.post_tool_use import handle_post_tool_use
from hooks.telemetry import HARNESS_READ_CAPS, cap_end_line_for_harness, load_telemetry_stats
from tests.helpers import ag_read, read_outcomes_ledger, read_session_state, write_python_module


def test_byte_offset_pagination_logs_telemetry_without_trim(tmp_path: Path) -> None:
    big = write_python_module(tmp_path / "big_80kb.py", funcs=400, pad=180)
    state_dir = tmp_path / "state"

    assert (
        ptu.evaluate_hook(
            {"conversationId": "c1", "stepIdx": 1, "toolCall": {"name": "read_file", "args": {"Path": str(big), "StartLine": 1, "EndLine": 400}}},
            state_dir=str(state_dir),
        )
        == {"decision": "allow"}
    )
    stats_before = load_telemetry_stats(state_dir / "telemetry_stats.json")
    allowed_before = stats_before["events"]["allowed_reads"]
    baseline_before = stats_before["baseline_bytes"]

    r_page = ptu.evaluate_hook(
        {"conversationId": "c1", "stepIdx": 2, "toolCall": {"name": "read_file", "args": {"Path": str(big), "StartLine": 1, "EndLine": 800, "ByteOffset": 46080}}},
        state_dir=str(state_dir),
    )
    assert r_page == {"decision": "allow"}

    stats_after = load_telemetry_stats(state_dir / "telemetry_stats.json")
    assert stats_after["events"]["allowed_reads"] == allowed_before + 1
    assert stats_after["baseline_bytes"] > baseline_before


def test_antigravity_uncapped_read_on_2000_line_50kb_file_records_capped_slice(tmp_path: Path) -> None:
    big = write_python_module(tmp_path / "two_thousand.py", funcs=100, pad=16, body_lines=20)
    assert big.stat().st_size > 46_080

    state_dir = tmp_path / "state"
    canon = os.path.realpath(str(big))

    assert (
        ptu.evaluate_hook(
            {"conversationId": "c1", "stepIdx": 1, "toolCall": {"id": "ag_cap_1", "name": "read_file", "args": {"Path": str(big)}}},
            state_dir=str(state_dir),
        )
        == {"decision": "allow"}
    )
    handle_post_tool_use(
        "antigravity",
        {"conversationId": "c1", "stepIdx": 1, "toolCall": {"id": "ag_cap_1", "name": "read_file", "args": {"Path": str(big)}}},
        state_dir=state_dir,
        event_name="PostToolUse",
    )
    state = read_session_state(state_dir)
    reads = state["files"][canon]["reads"]
    assert len(reads) == 1
    assert reads[0][0] == 1 and reads[0][1] <= 800 and reads[0][3] == 1

    # Because lines > 800 were not delivered, requesting lines 801..900 is allowed untouched
    assert (
        ptu.evaluate_hook(
            {"conversationId": "c1", "stepIdx": 2, "toolCall": {"name": "read_file", "args": {"Path": str(big), "StartLine": 801, "EndLine": 900}}},
            state_dir=str(state_dir),
        )
        == {"decision": "allow"}
    )


def test_harness_slice_caps_match_contract() -> None:
    ag_lines, ag_bytes = HARNESS_READ_CAPS["antigravity"]
    cl_lines, cl_bytes = HARNESS_READ_CAPS["claude"]
    assert ag_lines == 800 and ag_bytes == 46_080
    assert cl_lines == 2000 and cl_bytes == 80_000
    assert cap_end_line_for_harness("antigravity", 1, -1) == 800
    assert cap_end_line_for_harness("claude", 1, -1) == 2000
    assert cap_end_line_for_harness("claude", 500, 1200) == 1200


def test_effective_step_idx_survives_interleaved_auto_step_increment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mcp_dir = tmp_path / ".system_generated" / "steps" / "1"
    mcp_dir.mkdir(parents=True)
    mcp_out = mcp_dir / "output.txt"
    mcp_out.write_text(
        json.dumps({"file_name": "payload.py", "content": "\n".join(f"v_{i} = {i}" for i in range(1500))}),
        encoding="utf-8",
    )
    state_dir = tmp_path / "state"
    recorded: list[tuple[str, str, str]] = []

    def _capture_outcome(
        harness: str,
        model: str,
        kind: str,
        scope: str,
        ledger_path: Path | None = None,
        *,
        increment_total: bool = True,
    ) -> None:
        recorded.append((harness, kind, scope))
        outcomes.record_direct_outcome(harness, model, kind, scope, ledger_path, increment_total=increment_total)

    monkeypatch.setattr(ptu, "record_direct_outcome", _capture_outcome)

    out1 = ptu.evaluate_hook(
        {"session_id": "s-step", "tool_name": "Read", "tool_input": {"file_path": str(mcp_out)}},
        state_dir=str(state_dir),
        cli_harness="claude",
    )
    assert out1["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert ("claude", "outline", "applied") in recorded

    res = handle_file_read_verdict(
        state_dir_path=state_dir,
        raw_path=str(mcp_out),
        start_line=1,
        end_line=50,
        byte_offset=0,
        step_idx=0,
        auto_increment_step=True,
        harness="claude",
    )
    assert res.effective_step_idx >= 2


def test_camel_case_transcript_path_extracts_model_in_pre_tool_use(tmp_path: Path) -> None:
    tx = tmp_path / "transcript.jsonl"
    tx.write_text(
        json.dumps({"type": "USER_INPUT", "content": "hi"})
        + "\n"
        + json.dumps({"type": "assistant", "message": {"model": "gemini-3.1-pro-high"}})
        + "\n",
        encoding="utf-8",
    )
    mcp_dir = tmp_path / ".system_generated" / "steps" / "2"
    mcp_dir.mkdir(parents=True)
    mcp_out = mcp_dir / "output.txt"
    mcp_out.write_text(
        json.dumps({"file_name": "payload.py", "content": "\n".join(f"v_{i} = {i}" for i in range(1500))}),
        encoding="utf-8",
    )
    state_dir = tmp_path / "state"

    r1 = ptu.evaluate_hook(
        {
            "conversationId": "conv-m",
            "artifactDirectoryPath": str(state_dir),
            "transcriptPath": str(tx),
            "stepIdx": 1,
            "toolCall": {"name": "read_file", "args": {"Path": str(mcp_out)}},
        },
        state_dir=str(state_dir),
    )
    assert r1["decision"] == "deny"

    ledger = read_outcomes_ledger(state_dir)
    key = "antigravity|gemini-3.1-pro-high|outline"
    assert key in ledger.get("by_key", {})
    assert ledger["by_key"][key]["applied"] == 1


def test_range_trim_records_telemetry_and_direct_outcome(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = tmp_path / "cg_cfg.json"
    cfg.write_text(json.dumps({"read_confirm_policy": "bounded"}), encoding="utf-8")
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg))
    clear_config_cache()
    try:
        target = write_python_module(tmp_path / "mod.py", funcs=25, body_lines=7)
        state_dir = tmp_path / "state"

        assert ag_read(target, state_dir, start_line=1, end_line=100, step_idx=1, confirm=True) == {"decision": "allow"}
        res_trim = ag_read(target, state_dir, start_line=50, end_line=150, step_idx=2, confirm=True)
        assert res_trim == {"decision": "allow", "overwrite": {"StartLine": 101, "EndLine": 150}}

        stats = load_telemetry_stats(state_dir / "telemetry_stats.json")
        assert stats["events"]["ranges_trimmed"] == 1
        assert stats["saved_bytes"] > 0

        ledger = read_outcomes_ledger(state_dir)
        assert sum(row["total"] for k, row in ledger["by_key"].items() if k.endswith("|range_trim")) == 1
    finally:
        clear_config_cache()


def test_trim_bounds_and_interval_normalization_edge_cases() -> None:
    reads = [[1, 50, 1, 2], [100, 150, 2, 2]]
    assert trim_partially_covered_range(reads, 60, 90, target_lines=200) is None  # disjoint
    assert trim_partially_covered_range(reads, 10, 40, target_lines=200) is None  # fully covered
    assert trim_partially_covered_range(reads, 30, 80, target_lines=200) == (51, 80)
    assert trim_partially_covered_range(reads, 70, 120, target_lines=200) == (70, 99)
    assert trim_partially_covered_range(reads, 1, -1, target_lines=200) == (51, 200)
    assert trim_partially_covered_range(reads, 1, -1, target_lines=0) is None
    assert normalize_effective_bounds(250, 300, target_lines=200) is None  # past EOF

    normed = normalize_recorded_ranges([[1, -1, 3, 2], [0, 10, 1, 2]], target_lines=200)
    assert normed == [[1, 200, 3, 2]]
    assert covering_read_step(normed, 50, 150, target_lines=200) == 3


def test_antigravity_unbounded_read_ignores_cached_lines_above_harness_cap(
    tmp_path: Path,
) -> None:
    target = tmp_path / "big_1200.py"
    target.write_text("".join(f"x = {i}\n" for i in range(1, 1201)), encoding="utf-8")
    state_dir = str(tmp_path / "state_cap")

    res_tail = ptu.evaluate_hook(
        {
            "conversationId": "c-cap",
            "stepIdx": 1,
            "toolCall": {
                "name": "read_file",
                "args": {"Path": str(target), "StartLine": 900, "EndLine": 1200},
            },
        },
        state_dir=state_dir,
    )
    assert res_tail == {"decision": "allow"}

    res_unbounded = ptu.evaluate_hook(
        {
            "conversationId": "c-cap",
            "stepIdx": 2,
            "toolCall": {"name": "read_file", "args": {"Path": str(target)}},
        },
        state_dir=state_dir,
    )
    assert res_unbounded == {"decision": "allow"}
    assert load_telemetry_stats(Path(state_dir) / "telemetry_stats.json")["events"].get("ranges_trimmed", 0) == 0


def test_telemetry_and_outcomes_resolve_default_paths_lazily(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import hooks.telemetry as tele

    tele_path = tmp_path / "lazy_telemetry.json"
    out_path = tmp_path / "lazy_outcomes.jsonl"
    monkeypatch.setattr(tele, "DEFAULT_TELEMETRY_PATH", tele_path)
    monkeypatch.setattr(outcomes, "DEFAULT_OUTCOMES_PATH", out_path)

    outcomes.record_direct_outcome("claude", "gpt-5", "range_trim")
    assert out_path.is_file()
    loaded_outcomes = outcomes.load_outcomes()
    assert loaded_outcomes["by_key"]["claude|gpt-5|range_trim"]["total"] == 1

    tele_path.write_text(json.dumps({"saved_bytes": 777}), encoding="utf-8")
    assert tele.load_telemetry_stats().get("saved_bytes") == 777


def test_unbounded_claude_cursor_skip_range_trim_but_bounded_and_recent_paths_work(
    isolated_user_env: Path, tmp_path: Path
) -> None:
    cfg_p = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_p.parent.mkdir(parents=True, exist_ok=True)
    cfg_p.write_text(json.dumps({"optimizers": {"range_trim": "active", "auto_outline": "off"}, "read_confirm_policy": "bounded"}), encoding="utf-8")
    clear_config_cache()
    mod = write_python_module(tmp_path / "m_unb.py", funcs=60, body_lines=6)
    sd_cl, sd_cu = tmp_path / "sd_cl", tmp_path / "sd_cu"

    # Populate prior covered read [1..250] on Claude and verify unbounded Read passes through without range_trim.
    r_bnd = ptu.evaluate_hook({"session_id": "s1", "tool_use_id": "u1", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 250}}, state_dir=str(sd_cl), cli_harness="claude")
    assert r_bnd == {}
    handle_post_tool_use("claude", {"hook_event_name": "PostToolBatch", "session_id": "s1", "tool_calls": [{"tool_use_id": "u1", "tool_name": "Read", "tool_input": {"file_path": str(mod)}, "tool_response": "\n".join(mod.read_text(encoding="utf-8").splitlines()[:250])}]}, state_dir=str(sd_cl), event_name="PostToolBatch")
    r_unb = ptu.evaluate_hook({"session_id": "s1", "tool_use_id": "u2", "tool_name": "Read", "tool_input": {"file_path": str(mod)}}, state_dir=str(sd_cl), cli_harness="claude")
    assert r_unb == {}
    st_cl = read_session_state(sd_cl)
    assert os.path.realpath(str(mod)) in st_cl.get("recent_paths", {})

    # Bounded overlapping Claude Read DOES trim.
    r_trim = ptu.evaluate_hook({"session_id": "s1", "tool_use_id": "u3", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 300}}, state_dir=str(sd_cl), cli_harness="claude")
    assert r_trim["hookSpecificOutput"]["updatedInput"]["offset"] == 251

    # Unbounded Cursor Read also skips range_trim even when [1..200] was previously read.
    ptu.evaluate_hook({"session_id": "s2", "call_id": "cu1", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 200}}, state_dir=str(sd_cu), cli_harness="cursor")
    handle_post_tool_use("cursor", {"hook_event_name": "PostToolUse", "session_id": "s2", "call_id": "cu1", "tool_name": "Read", "tool_input": {"file_path": str(mod)}, "tool_output": {"lines": 200, "startLine": 1}}, state_dir=str(sd_cu))
    assert ptu.evaluate_hook({"session_id": "s2", "call_id": "cu2", "tool_name": "Read", "tool_input": {"file_path": str(mod)}}, state_dir=str(sd_cu), cli_harness="cursor") == {}


def test_per_harness_read_confirm_policy_cursor_ignored_bounds_and_perm_gate(
    isolated_user_env: Path, tmp_path: Path
) -> None:
    cfg_p = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_p.parent.mkdir(parents=True, exist_ok=True)
    cfg_p.write_text(json.dumps({"optimizers": {"range_trim": "active", "auto_outline": "off"}, "read_confirm_policy": {"cursor": "bounded", "claude": "strict"}}), encoding="utf-8")
    clear_config_cache()
    mod = write_python_module(tmp_path / "m_cur.py", funcs=80, body_lines=6)
    sd = tmp_path / "sd_cur"

    # permission_mode="default" skips range_trim rewrite; None / bypassPermissions allows trim.
    ptu.evaluate_hook({"session_id": "c1", "call_id": "c-r1", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 100}}, state_dir=str(sd), cli_harness="cursor")
    handle_post_tool_use("cursor", {"hook_event_name": "PostToolUse", "session_id": "c1", "call_id": "c-r1", "tool_name": "Read", "tool_input": {"file_path": str(mod)}, "tool_output": {"lines": 100, "startLine": 1}}, state_dir=str(sd))
    assert ptu.evaluate_hook({"session_id": "c1", "call_id": "c-def", "permission_mode": "default", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 150}}, state_dir=str(sd), cli_harness="cursor") == {}

    # Cursor bounded trim confirms at tier=1 under dict policy {"cursor": "bounded"}.
    r_ok = ptu.evaluate_hook({"session_id": "c1", "call_id": "c-r2", "permission_mode": "bypassPermissions", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 150}}, state_dir=str(sd), cli_harness="cursor")
    assert r_ok["hookSpecificOutput"]["updatedInput"]["offset"] == 101
    handle_post_tool_use("cursor", {"hook_event_name": "PostToolUse", "session_id": "c1", "call_id": "c-r2", "tool_name": "Read", "tool_input": {"file_path": str(mod)}, "tool_output": {"lines": 50, "startLine": 101}}, state_dir=str(sd))
    assert load_telemetry_stats(sd / "telemetry_stats.json")["events"].get("ranges_trimmed", 0) == 1

    # When Cursor tool_output shows Cursor ignored offset/limit (400 lines instead of 50), drop to tier=0 and flag session.
    ptu.evaluate_hook({"session_id": "c1", "call_id": "c-r3", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 200}}, state_dir=str(sd), cli_harness="cursor")
    handle_post_tool_use("cursor", {"hook_event_name": "PostToolUse", "session_id": "c1", "call_id": "c-r3", "tool_name": "Read", "tool_input": {"file_path": str(mod)}, "tool_output": {"lines": 400, "startLine": 1}}, state_dir=str(sd))
    assert read_session_state(sd).get("cursor_read_trim_ignored") is True
    assert load_telemetry_stats(sd / "telemetry_stats.json")["events"].get("ranges_trimmed", 0) == 1
    assert ptu.evaluate_hook({"session_id": "c1", "call_id": "c-r4", "tool_name": "Read", "tool_input": {"file_path": str(mod), "offset": 1, "limit": 220}}, state_dir=str(sd), cli_harness="cursor") == {}
