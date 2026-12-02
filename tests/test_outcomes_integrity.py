"""Integrity tests for Schema v4 outcomes attribution, step-0 eviction, open_windows, and write failures."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from hooks import outcomes, session_lifecycle, telemetry, telemetry_core
from spool import classifier as spool_classifier, spans as spool_spans, store as spool_store


def test_outcomes_step_zero_eviction_does_not_blackhole_future_step_zero_events(tmp_path: Path) -> None:
    ledger = tmp_path / "outcomes.json"
    assert outcomes.record_direct_outcome(
        "antigravity",
        "gemini-2.5-pro",
        "cli_rewrite",
        "applied",
        ledger,
        session_id="s-ag",
        step_idx=0,
        call_id="c-0",
    )

    for step in range(1, outcomes.STEP_LEDGER_MAX_ENTRIES + 4):
        assert outcomes.record_direct_outcome(
            "claude",
            "claude-sonnet-4-6",
            "range_trim",
            "applied",
            ledger,
            session_id="s-other",
            step_idx=step,
            call_id=f"other-{step}",
        )

    mid = outcomes.load_outcomes(ledger)
    assert "s-ag" not in mid["archived_max_step_by_session"]
    assert "s-ag:0" not in mid["archived_step_keys"]
    assert mid["archived_max_step_by_session"]["s-other"] >= 3

    assert outcomes.record_direct_outcome(
        "antigravity",
        "gemini-2.5-pro",
        "cli_rewrite",
        "applied",
        ledger,
        session_id="s-ag",
        step_idx=0,
        call_id="c-0-next",
    )
    after = outcomes.load_outcomes(ledger)
    assert after["late_unattributed"]["total"] == 0
    row = after["by_key"]["antigravity|gemini-2.5-pro|cli_rewrite"]
    assert row["total"] == 2
    assert row["applied"] == 2
    assert row["weighted_turns"] == pytest.approx(2.0)

    # Positive step already archived still routes to late_unattributed.
    assert outcomes.record_direct_outcome(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        "applied",
        ledger,
        session_id="s-other",
        step_idx=1,
        call_id="late-1",
    )
    assert outcomes.load_outcomes(ledger)["late_unattributed"]["total"] == 1


def test_outcomes_pipe_in_session_id_and_multiple_windows_same_file(tmp_path: Path) -> None:
    ledger = tmp_path / "outcomes.json"
    file_a = tmp_path / "a.py"
    file_a.write_text("x = 1\n", encoding="utf-8")
    canon_a = os.path.realpath(str(file_a))

    sess_pipe = "org|team|1"
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        sess_pipe,
        canon_a,
        step_idx=1,
        regret_window_steps=10,
        ledger_path=ledger,
        meta={"trimmed_start": 1, "trimmed_end": 20},
    )
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        sess_pipe,
        canon_a,
        step_idx=2,
        regret_window_steps=10,
        ledger_path=ledger,
        meta={"trimmed_start": 50, "trimmed_end": 80},
    )
    # Colliding composite string with different session/target split must not overwrite.
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        "org",
        f"team|1|{canon_a}",
        step_idx=2,
        regret_window_steps=10,
        ledger_path=ledger,
        meta={"trimmed_start": 1, "trimmed_end": 10},
    )

    loaded = outcomes.load_outcomes(ledger)
    assert len(loaded["open_windows"]) == 3
    for win in loaded["open_windows"].values():
        assert win["kind"] == "range_trim"
        assert isinstance(win["target_path"], str) and win["target_path"]

    # Overlapping only first trim span [1, 20] resolves Window 1 and leaves Window 2 open.
    assert outcomes.record_range_trim_regret(sess_pipe, canon_a, 5, 15, step_idx=3, ledger_path=ledger)
    mid = outcomes.load_outcomes(ledger)
    assert len(mid["open_windows"]) == 2
    assert mid["by_key"]["claude|claude-sonnet-4-6|range_trim"]["recovery"]["targeted"] == 1

    # Overlapping second trim span [50, 80] resolves Window 2 while "org" stays untouched.
    assert outcomes.record_range_trim_regret(sess_pipe, canon_a, 60, 70, step_idx=4, ledger_path=ledger)
    final = outcomes.load_outcomes(ledger)
    assert len(final["open_windows"]) == 1
    assert next(iter(final["open_windows"].values()))["session_id"] == "org"
    assert final["by_key"]["claude|claude-sonnet-4-6|range_trim"]["recovery"]["targeted"] == 2

    # Consuming windows on pipe-containing session_id works cleanly via stored target_path/kind.
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "outline",
        sess_pipe,
        canon_a,
        step_idx=5,
        regret_window_steps=10,
        ledger_path=ledger,
    )
    outcomes.consume_outcome_windows(sess_pipe, canon_a, kind="outline", ledger_path=ledger)
    after_consume = outcomes.load_outcomes(ledger)
    assert len(after_consume["open_windows"]) == 1
    assert next(iter(after_consume["open_windows"].values()))["session_id"] == "org"


def test_outcomes_reconcile_returns_false_when_atomic_write_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ledger = tmp_path / "outcomes.json"
    target = tmp_path / "mod.py"
    target.write_text("a = 1\n", encoding="utf-8")
    canon = os.path.realpath(str(target))

    assert outcomes.record_direct_outcome(
        "claude", "claude-sonnet-4-6", "range_trim", "applied", ledger, session_id="s-fail", step_idx=1, call_id="c1"
    )
    assert not outcomes.record_direct_outcome(
        "claude", "claude-sonnet-4-6", "range_trim", "applied", ledger, session_id="s-fail", step_idx=1, call_id="c1"
    )
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        "s-fail",
        canon,
        step_idx=1,
        regret_window_steps=8,
        ledger_path=ledger,
        meta={"trimmed_start": 1, "trimmed_end": 20},
    )
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "cli_rewrite",
        "s-fail",
        "cli:pytest:tests",
        step_idx=1,
        regret_window_steps=8,
        ledger_path=ledger,
    )
    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "output_spool",
        "s-fail",
        "spool:sp_abc",
        step_idx=1,
        regret_window_steps=8,
        ledger_path=ledger,
        meta={"cmd_sig": "bash:pytest"},
    )

    def _fail_write(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(outcomes, "write_json_atomic", _fail_write)
    assert outcomes.record_range_trim_regret("s-fail", canon, 5, 10, step_idx=2, ledger_path=ledger) is False
    assert outcomes.record_cli_verbose_regret("s-fail", "pytest:tests", step_idx=2, ledger_path=ledger) is False
    assert outcomes.record_spool_followup("s-fail", "sp_abc", "targeted", "none", step_idx=2, ledger_path=ledger) is False
    assert outcomes.record_spool_followup_request(
        "s-fail", "sp_abc", {"call_id": "c-req", "recovery": "targeted", "regret": "none", "step_idx": 2}, ledger_path=ledger
    ) is False
    assert outcomes.record_spool_command_repeat("s-fail", "bash:pytest", step_idx=2, ledger_path=ledger) is False
    err = capsys.readouterr().err
    assert "direct outcome telemetry skipped: OSError: disk full" in err
    assert len(outcomes.load_outcomes(ledger)["open_windows"]) == 3


def test_spool_followup_request_and_result_write_failure_leaves_window_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ledger = tmp_path / "outcomes.json"
    assert outcomes.record_spool_followup_request(
        "s-miss", "sp_abc", {"call_id": "c1", "recovery": "targeted", "regret": "none", "step_idx": 1}, ledger_path=ledger
    ) is False
    assert outcomes.resolve_spool_followup_result("s-miss", "c1", True, ledger_path=ledger) is False

    outcomes.open_outcome_window(
        "claude", "claude-sonnet-4-6", "output_spool", "s-ok", "spool:sp_abc", step_idx=1,
        regret_window_steps=6, ledger_path=ledger, meta={"cmd_sig": "sig1", "total_lines": 250, "call_id": "em1"},
    )
    assert outcomes.record_spool_followup_request(
        "s-ok", "sp_abc", {"call_id": "c-rec", "recovery": "targeted", "regret": "none", "step_idx": 2}, ledger_path=ledger
    ) is True

    def _fail_write(*_args: object, **_kwargs: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(outcomes, "write_json_atomic", _fail_write)
    assert outcomes.resolve_spool_followup_result("s-ok", "c-rec", True, ledger_path=ledger) is False
    monkeypatch.undo()
    loaded = outcomes.load_outcomes(ledger)
    assert "s-ok|spool:sp_abc|output_spool" in loaded["open_windows"]
    assert loaded["open_windows"]["s-ok|spool:sp_abc|output_spool"]["meta"]["p_cid"] == "c-rec"


def test_outcomes_dual_ended_trim_spans_trigger_regret_on_tail_reread(tmp_path: Path) -> None:
    ledger = tmp_path / "outcomes.json"
    target = tmp_path / "dual.py"
    target.write_text("x = 1\n", encoding="utf-8")
    canon = os.path.realpath(str(target))

    outcomes.open_outcome_window(
        "claude",
        "claude-sonnet-4-6",
        "range_trim",
        "s-dual",
        canon,
        step_idx=1,
        regret_window_steps=8,
        ledger_path=ledger,
        meta={"trimmed_spans": [[1, 20], [81, 100]]},
    )
    persisted_meta = next(iter(outcomes.load_outcomes(ledger)["open_windows"].values()))["meta"]
    assert persisted_meta["trimmed_spans"] == [[1, 20], [81, 100]]

    # Disjoint middle slice [30, 50] must NOT trigger regret.
    assert outcomes.record_range_trim_regret("s-dual", canon, 30, 50, step_idx=2, ledger_path=ledger) is False
    assert len(outcomes.load_outcomes(ledger)["open_windows"]) == 1

    # Tail re-read [85, 95] overlaps second span [81, 100] and resolves regret.
    assert outcomes.record_range_trim_regret("s-dual", canon, 85, 95, step_idx=3, ledger_path=ledger) is True
    assert outcomes.load_outcomes(ledger)["open_windows"] == {}
    row = outcomes.load_outcomes(ledger)["by_key"]["claude|claude-sonnet-4-6|range_trim"]
    assert row["recovery"]["targeted"] == 1
    assert row["regret"]["suspected"] == 1


def test_post_tool_use_default_state_dir_writes_range_trim_to_default_outcomes_ledger(
    tmp_path: Path, isolated_user_env: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json
    from hooks import config, post_tool_use, pre_tool_use

    cfg_path = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps({"read_confirm_policy": "bounded", "optimizers": {"range_trim": "active"}}), encoding="utf-8")
    config.clear_config_cache()
    default_outcomes = tmp_path / "default_outcomes.json"
    monkeypatch.setattr(outcomes, "DEFAULT_OUTCOMES_PATH", default_outcomes)
    target = tmp_path / "mod.py"
    target.write_text("\n".join(f"x_{i} = {i}" for i in range(1, 140)) + "\n", encoding="utf-8")

    try:
        assert pre_tool_use.evaluate_hook(
            {"conversationId": "s-def-out", "stepIdx": 1, "toolCall": {"id": "c1", "name": "read_file", "args": {"Path": str(target), "StartLine": 1, "EndLine": 50}}},
            state_dir=None,
        ) == {"decision": "allow"}
        post_tool_use.handle_post_tool_use(
            "antigravity",
            {"conversationId": "s-def-out", "stepIdx": 1, "toolCall": {"id": "c1", "name": "read_file", "args": {"Path": str(target), "StartLine": 1, "EndLine": 50}}},
            state_dir=None,
        )
        res_trim = pre_tool_use.evaluate_hook(
            {"conversationId": "s-def-out", "stepIdx": 2, "toolCall": {"id": "c2", "name": "read_file", "args": {"Path": str(target), "StartLine": 1, "EndLine": 100}}},
            state_dir=None,
        )
        assert res_trim == {"decision": "allow", "overwrite": {"StartLine": 51, "EndLine": 100}}
        post_tool_use.handle_post_tool_use(
            "antigravity",
            {"conversationId": "s-def-out", "stepIdx": 2, "toolCall": {"id": "c2", "name": "read_file", "args": {"Path": str(target), "StartLine": 1, "EndLine": 100}}},
            state_dir=None,
        )
        doc = outcomes.load_outcomes(default_outcomes)
        assert any(k.endswith("|range_trim") and row.get("applied") == 1 for k, row in doc["by_key"].items())
    finally:
        config.clear_config_cache()


def test_archived_max_step_skips_stale_windows_and_recovers_step_floor(tmp_path: Path) -> None:
    ledger = tmp_path / "outcomes.json"
    assert outcomes.read_session_archived_max_step(ledger, "s-arch") == 0

    for step in range(1, outcomes.STEP_LEDGER_MAX_ENTRIES + 6):
        assert outcomes.record_direct_outcome(
            "claude", "claude-sonnet-4-6", "range_trim", "applied", ledger,
            session_id="s-arch", step_idx=step, call_id=f"c-{step}",
        )
    floor = outcomes.read_session_archived_max_step(ledger, "s-arch")
    assert floor >= 5
    assert outcomes.read_session_archived_max_step(ledger, "s-other") == 0

    # Archived step must NOT open a window (prevents recovery > total / >100% inflation).
    outcomes.open_outcome_window(
        "claude", "claude-sonnet-4-6", "range_trim", "s-arch", "/tmp/stale.py",
        step_idx=floor, regret_window_steps=4, ledger_path=ledger, meta={"trimmed_start": 1, "trimmed_end": 10},
    )
    assert outcomes.load_outcomes(ledger)["open_windows"] == {}


def test_confirmed_vs_suspected_regret_and_deferred_mutation_windows(tmp_path: Path) -> None:
    ledger = tmp_path / "outcomes.json"
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    canon = os.path.realpath(str(target))

    outcomes.open_outcome_window("claude", "m", "cli_rewrite", "s1", "cli:sig1", step_idx=1, regret_window_steps=6, ledger_path=ledger)
    outcomes.open_outcome_window(
        "claude", "m", "range_trim", "s1", canon, step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"trimmed_start": 1, "trimmed_end": 20},
    )
    outcomes.open_outcome_window(
        "claude", "m", "output_spool", "s1", "spool:sp_1", step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"cmd_sig": "bash:pytest", "saved_bytes": 4096},
    )
    # PreToolUse(Edit) with include_range_trim=False closes cli_rewrite & clears cmd_sig, leaving range_trim open.
    outcomes.reconcile_mutation_windows("s1", [canon], ledger_path=ledger, include_range_trim=False)
    mid = outcomes.load_outcomes(ledger)
    assert mid["by_key"]["claude|m|cli_rewrite"]["regret"]["none"] == 1
    assert "s1|spool:sp_1|output_spool" in mid["open_windows"]
    assert mid["open_windows"]["s1|spool:sp_1|output_spool"]["meta"]["cmd_sig"] == ""
    assert f"s1|{canon}|range_trim" in mid["open_windows"]

    # Edit failure fallback promotes range_trim regret to confirmed (both via edit_bypass helper and is_shell_bypass='edit').
    assert outcomes.record_range_trim_edit_bypass("s1", canon, step_idx=2, ledger_path=ledger) is True
    assert outcomes.load_outcomes(ledger)["by_key"]["claude|m|range_trim"]["regret"] == {"none": 0, "suspected": 0, "confirmed": 1, "unknown": 0}
    outcomes.open_outcome_window(
        "claude", "m", "range_trim", "s1b", canon, step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"trimmed_start": 1, "trimmed_end": 20},
    )
    assert outcomes.record_range_trim_regret("s1b", canon, 1, None, step_idx=2, is_shell_bypass="edit", ledger_path=ledger) is True
    assert outcomes.load_outcomes(ledger)["by_key"]["claude|m|range_trim"]["regret"]["confirmed"] == 2

    # Shell cat bypass without is_edit_bypass stays suspected.
    outcomes.open_outcome_window(
        "claude", "m", "range_trim", "s2", canon, step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"trimmed_start": 1, "trimmed_end": 20},
    )
    assert outcomes.record_range_trim_regret("s2", canon, 1, None, step_idx=2, is_shell_bypass=True, ledger_path=ledger) is True
    assert outcomes.load_outcomes(ledger)["by_key"]["claude|m|range_trim"]["regret"]["suspected"] == 1

    # Explicit bypasses (verbose CLI & spool repeat) emit confirmed regret and propagate reversals.
    outcomes.open_outcome_window("claude", "m", "cli_rewrite", "s2", "cli:sig2", step_idx=1, regret_window_steps=6, ledger_path=ledger)
    assert outcomes.record_cli_verbose_regret("s2", "sig2", step_idx=2, ledger_path=ledger) is True
    assert outcomes.load_outcomes(ledger)["by_key"]["claude|m|cli_rewrite"]["regret"]["confirmed"] == 1

    outcomes.open_outcome_window(
        "cursor", "m", "output_spool", "s2", "spool:sp_2", step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"cmd_sig": "sh:pytest", "saved_bytes": 9000, "harness": "cursor"},
    )
    rep_rev: list[dict[str, object]] = []
    assert outcomes.record_spool_command_repeat("s2", "sh:pytest", step_idx=2, ledger_path=ledger, reversals_out=rep_rev) is True
    assert rep_rev == [{"harness": "cursor", "saved_bytes": 9000, "recovery": "full", "regret": "confirmed"}]
    assert outcomes.load_outcomes(ledger)["by_key"]["cursor|m|output_spool"]["regret"]["confirmed"] == 1


def test_spool_reversal_metadata_and_telemetry_delta_credits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ledger = tmp_path / "outcomes.json"
    outcomes.open_outcome_window(
        "cursor", "m", "output_spool", "s-rev", "spool:sp_r1", step_idx=1, regret_window_steps=6,
        ledger_path=ledger, meta={"cmd_sig": "s", "saved_bytes": 3200},
    )
    assert outcomes.record_spool_followup_request(
        "s-rev", "sp_r1", {"call_id": "c-r1", "recovery": "targeted", "regret": "none", "step_idx": 2}, ledger_path=ledger,
    ) is True
    rev_ok, rev_meta = outcomes.resolve_spool_followup_with_reversal("s-rev", "c-r1", True, spool_id="sp_r1", ledger_path=ledger)
    assert rev_ok is True
    assert rev_meta == {"harness": "cursor", "saved_bytes": 3200, "recovery": "targeted", "regret": "none"}

    # Direct spool_spans resolution unit check + succeeded=False pending clear + write-failure rollback check
    wins = {"k": {"key": "claude|m|output_spool", "session_id": "sx", "kind": "output_spool", "target_path": "spool:sp_x", "step_idx": 1, "expires_step": 8, "meta": {"p_cid": "cx", "p_rec": "full", "p_reg": "confirmed", "saved_bytes": 1500}}}
    res = spool_spans.resolve_spool_window_in_state(wins, "sx", "cx", True, "sp_x")
    assert res == spool_spans.SpoolWindowResolution("claude|m|output_spool", "full", "confirmed", 1500, "claude")
    wins_fail: dict[str, Any] = {"k": {"key": "claude|m|output_spool", "session_id": "sx", "kind": "output_spool", "target_path": "spool:sp_x", "step_idx": 1, "expires_step": 8, "meta": {"p_cid": "cx", "p_rec": "targeted", "p_reg": "none"}}}
    assert spool_spans.resolve_spool_window_in_state(wins_fail, "sx", "cx", False, "sp_x") == spool_spans.SpoolWindowResolution("", "", "", 0, "")
    assert "p_cid" not in wins_fail["k"]["meta"]

    # Unbounded direct_read -> confirmed, whereas bounded >200 & >80% direct_read -> suspected
    ws = tmp_path / "ws_cls"
    ws.mkdir()
    sp_dir = tmp_path / "sp_cls"
    sp_res = spool_store.spool_tool_output("\n".join(f"row {i}: " + ("z" * 70) for i in range(250)), session_id="s-cls", call_id="c-cls", harness="claude", tool_name="Bash", workspace_root=ws, spool_dir=sp_dir, now_ts=100.0)
    assert sp_res is not None
    blob = sp_dir / f"{sp_res[0].spool_id}.txt"
    unbounded_cls = spool_classifier.classify_pre_tool_spool_followup("Read", {"file_path": str(blob)}, workspace_root=ws, spool_dir=sp_dir)
    bounded_full_cls = spool_classifier.classify_pre_tool_spool_followup("Read", {"file_path": str(blob), "limit": 250}, workspace_root=ws, spool_dir=sp_dir)
    assert unbounded_cls is not None and unbounded_cls["regret"] == "confirmed"
    assert bounded_full_cls is not None and bounded_full_cls["recovery"] == "full" and bounded_full_cls["regret"] == "suspected"

    stats = tmp_path / "stats.json"
    assert "shell_edit_bypasses" in telemetry_core.EVENT_KEYS
    telemetry.record_telemetry_event("claude", "cli_rewrites", 0, 0, stats_path=stats)
    delta_c = telemetry.record_telemetry_byte_delta("claude", "cli_rewrites", telemetry_core.Credit(600, 240), stats_path=stats, event_id="ev-cli-1")
    assert delta_c == telemetry_core.Credit(600, 240)
    # Idempotent event_id deduplicates PostToolUse byte delta, and zero delta is no-op
    assert telemetry.record_telemetry_byte_delta("claude", "cli_rewrites", telemetry_core.Credit(600, 240), stats_path=stats, event_id="ev-cli-1") == telemetry_core.NO_CREDIT
    assert telemetry.record_telemetry_byte_delta("claude", "cli_rewrites", telemetry_core.NO_CREDIT, stats_path=stats) == telemetry_core.NO_CREDIT
    st1 = telemetry.load_telemetry_stats(stats)
    assert st1["events"]["cli_rewrites"] == 1
    assert st1["saved_bytes"] == 240 and st1["by_harness"]["claude"]["hits"] == 1

    # Partial reversal deducts saved_bytes even when baseline_bytes==0, keeping hits and last_event intact
    telemetry.record_telemetry_event("claude", "outputs_spooled", 5000, 4000, stats_path=stats)
    telemetry.record_credit_reversal("claude", -1000, stats_path=stats, is_partial=True)
    st2 = telemetry.load_telemetry_stats(stats)
    assert st2["saved_bytes"] == 3240 and st2["by_harness"]["claude"]["hits"] == 2 and "last_event" in st2

    # Full reversal (is_partial=False) deducts saved_bytes with b_raw==0 AND decrements hits
    telemetry.record_telemetry_event("claude", "credit_reversals", 0, -2000, stats_path=stats)
    st3 = telemetry.load_telemetry_stats(stats)
    assert st3["saved_bytes"] == 1240 and st3["by_harness"]["claude"]["hits"] == 1 and "last_event" not in st3
    telemetry.record_telemetry_event("claude", "shell_edit_bypasses", 0, 0, stats_path=stats)
    assert telemetry.load_telemetry_stats(stats)["events"]["shell_edit_bypasses"] == 1

    # Failed atomic write leaves reversals_out untouched
    outcomes.open_outcome_window("claude", "m", "output_spool", "s-fail-rev", "spool:sp_f", step_idx=1, ledger_path=ledger, meta={"cmd_sig": "fail_sig", "saved_bytes": 500})
    monkeypatch.setattr(outcomes, "write_json_atomic", lambda *_a, **_kw: (_ for _ in ()).throw(OSError("disk full")))
    fail_rev: list[dict[str, object]] = []
    assert outcomes.record_spool_command_repeat("s-fail-rev", "fail_sig", step_idx=2, ledger_path=ledger, reversals_out=fail_rev) is False
    assert fail_rev == []


def test_session_lifecycle_recent_paths_fifo_and_edit_bypass_tracking(tmp_path: Path) -> None:
    state: dict[str, Any] = {"files": {}}
    paths = [tmp_path / f"f_{i}.py" for i in range(70)]
    for idx, p in enumerate(paths):
        assert session_lifecycle.mark_recent_read(state, str(p), step=idx + 1) is True
    recent = state["recent_paths"]
    assert isinstance(recent, dict) and len(recent) == session_lifecycle.RECENT_PATHS_MAX == 64
    assert os.path.realpath(str(paths[0])) not in recent
    assert os.path.realpath(str(paths[-1])) in recent

    target = os.path.realpath(str(paths[-1]))
    state["files"] = {target: {"sha256": "abc", "reads": [[1, 20, 70, 2]]}}
    assert session_lifecycle.invalidate_mutated_paths(state, [target]) is True
    assert target in state["recent_paths"]

    assert session_lifecycle.record_recent_edit(state, [target], step=71, phase="pre") is True
    snap1 = session_lifecycle.snapshot_recent_paths(state)
    assert target in snap1["tracked_files"] and snap1["edit_bypass_candidates"] == (target,)

    assert session_lifecycle.record_recent_edit(state, [target], step=71, phase="fail") is True
    snap2 = session_lifecycle.snapshot_recent_paths(state)
    assert snap2["edit_bypass_candidates"] == (target,)

    # Partial rewind (>0) and incremental compaction preserve recent_paths
    session_lifecycle.prune_state_on_rewind(state, current_step=50, inclusive=True)
    session_lifecycle.apply_compaction_boundary(state, checkpoint_step=60)
    assert target in state["recent_paths"]

    # Successful retry clears edit_bypass_candidates while preserving tracked_files
    assert session_lifecycle.record_recent_edit(state, [target], step=72, phase="ok") is True
    snap3 = session_lifecycle.snapshot_recent_paths(state)
    assert target in snap3["tracked_files"] and snap3["edit_bypass_candidates"] == ()

    # Full rewind (step=0) and full compaction (checkpoint_step=None) clear recent_paths
    assert session_lifecycle.prune_state_on_rewind(state, current_step=0, inclusive=True) is True
    assert "recent_paths" not in state
    corrupt_state: dict[str, Any] = {"files": {}, "recent_paths": "bad"}
    assert session_lifecycle.snapshot_recent_paths(corrupt_state) == {"tracked_files": (), "edit_bypass_candidates": ()}
    assert session_lifecycle.mark_recent_read(corrupt_state, target, step=1) is True
    session_lifecycle.apply_compaction_boundary(corrupt_state, checkpoint_step=None)
    assert "recent_paths" not in corrupt_state
