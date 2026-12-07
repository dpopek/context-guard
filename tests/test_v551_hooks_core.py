"""Unit and integration tests for subagent compaction isolation, transcript ctrl dedupe, spool steps, and shell bypass filters."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from core.contracts import (
    AntigravityScanState,
    AntigravityStepMetrics,
    fold_antigravity_step_metrics,
    scan_antigravity_jsonl_delta,
)
from core.shell_lexer import extract_shell_write_targets
from hooks import config, outcomes, post_tool_use, pre_compact, pre_tool_use, session_end, state_store, telemetry, telemetry_core
from policies.api import PolicyContext
from policies.repeat_deny import evaluate_shell_edit_guard, is_ignored_repo_path
from tests.helpers import claude_read, read_outcomes_ledger, read_session_state


def test_subagent_pre_compact_and_session_end_isolation(tmp_path: Path) -> None:
    sd = tmp_path / "sd"
    sd.mkdir()
    sp = telemetry.shadow_path_for(sd)
    op = outcomes.ledger_path_for(str(sd))
    assert sp is not None and op is not None

    s_main = "s-iso"
    s_sub1 = state_store.outcomes_session_id({"agent_id": "worker-1"}, s_main)
    s_sub2 = state_store.outcomes_session_id({"agent_id": "worker-2"}, s_main)
    s_other = "s-other"
    for idx, sess in enumerate((s_main, s_sub1, s_sub2, s_other), start=1):
        assert telemetry.record_shadow_read(sess, str(tmp_path / f"f{idx}.py"), 1, 20, idx, 2, f"sha-{idx}", shadow_path=sp)
        outcomes.record_direct_outcome("claude", "claude-sonnet-4-6", "outline", "applied", op, session_id=sess, step_idx=idx, call_id=f"c-{idx}")
        outcomes.open_outcome_window("claude", "claude-sonnet-4-6", "outline", sess, str(tmp_path / f"f{idx}.py"), step_idx=idx, regret_window_steps=8, ledger_path=op)

    # Non-full invalidation on parent must not wipe subagent paths.
    sh_state = telemetry.load_shadow_ledger(sp)
    telemetry_core.apply_shadow_invalidation(sh_state, session_id=s_main, ckpt=1, full_compact=False)
    assert sh_state["sessions"][s_sub1]["paths"] and sh_state["sessions"][s_sub2]["paths"]

    # Subagent PreCompact isolates ONLY worker-1.
    assert pre_compact.handle_pre_compact({"session_id": s_main, "agent_id": "worker-1"}, state_dir=str(sd)) == {}
    after_sub = telemetry.load_shadow_ledger(sp)["sessions"]
    assert after_sub[s_sub1]["paths"] == {}
    assert after_sub[s_main]["paths"] and after_sub[s_sub2]["paths"] and after_sub[s_other]["paths"]
    open_after_sub = {w["session_id"] for w in read_outcomes_ledger(sd)["open_windows"].values()}
    assert open_after_sub == {s_main, s_sub2, s_other}

    # Parent PreCompact clears parent AND remaining subagents (worker-2), leaving s_other untouched.
    assert pre_compact.handle_pre_compact({"session_id": s_main}, state_dir=str(sd)) == {}
    after_main = telemetry.load_shadow_ledger(sp)["sessions"]
    assert after_main[s_main]["paths"] == {} and after_main[s_sub2]["paths"] == {} and after_main[s_other]["paths"]
    assert {w["session_id"] for w in read_outcomes_ledger(sd)["open_windows"].values()} == {s_other}

    # SessionEnd isolates subagent close first, then parent close catches remaining subagents.
    se_main = "s-end"
    se_sub1 = state_store.outcomes_session_id({"agent_id": "a1"}, se_main)
    se_sub2 = state_store.outcomes_session_id({"agent_id": "a2"}, se_main)
    for idx, sess in enumerate((se_main, se_sub1, se_sub2), start=1):
        outcomes.open_outcome_window("claude", "claude-sonnet-4-6", "range_trim", sess, str(tmp_path / f"e{idx}.py"), step_idx=idx, regret_window_steps=8, ledger_path=op)
    session_end.handle_session_end({"session_id": se_main, "agent_id": "a1"}, state_dir=str(sd))
    assert {w["session_id"] for w in read_outcomes_ledger(sd)["open_windows"].values()} == {s_other, se_main, se_sub2}
    session_end.handle_session_end({"session_id": se_main}, state_dir=str(sd))
    assert {w["session_id"] for w in read_outcomes_ledger(sd)["open_windows"].values()} == {s_other}


def test_contracts_assistant_prefilter_and_same_step_ctrl_dedupe(tmp_path: Path) -> None:
    log_p = tmp_path / "claude_ag.jsonl"
    log_p.write_text(
        json.dumps({"type": "assistant", "step_index": 3, "message": {"model": "<synthetic>"}}) + "\n"
        + json.dumps({"type": "assistant", "step_index": 4, "message": {"model": "claude-sonnet-4-6"}}) + "\n",
        encoding="utf-8",
    )
    st, metrics = scan_antigravity_jsonl_delta(str(log_p), AntigravityScanState(), collect_metrics=True)
    assert st.start_offset == log_p.stat().st_size
    assert [m.model for m in metrics] == ["claude-sonnet-4-6"] and metrics[0].record_type == "assistant"

    # Distinct control record types at the same step_index in one batch must all be kept.
    m_prev_plan = AntigravityStepMetrics("SYSTEM_MESSAGE", 2, plan_mode_marker="on")
    m_cp = AntigravityStepMetrics("CHECKPOINT", 5, is_checkpoint=True)
    m_plan_same = AntigravityStepMetrics("SYSTEM_MESSAGE", 5, plan_mode_marker="off")
    m_plan_dup = AntigravityStepMetrics("SYSTEM_MESSAGE", 5, plan_mode_marker="on")
    m_ui_same = AntigravityStepMetrics("USER_INPUT", 5, model="gemini-4-carbon-high")
    m_pr1 = AntigravityStepMetrics("PLANNER_RESPONSE", 4, input_tokens=50000, cache_read_tokens=40000, context_tokens=90000, model="gemini-3-pro")
    m_pr2 = AntigravityStepMetrics("PLANNER_RESPONSE", 6, input_tokens=45000, cache_read_tokens=0, context_tokens=45000, model="gemini-4-carbon-high")

    c1 = fold_antigravity_step_metrics([m_prev_plan, m_pr1], ())
    assert c1["max_ctrl_step_idx"] == 2
    c2 = fold_antigravity_step_metrics([m_cp, m_plan_same, m_plan_dup, m_ui_same, m_pr2], (), prev_cursor=c1)
    assert c2["max_ctrl_step_idx"] == 5
    assert c2["plan_mode_transition"] == "plan_mode_off" and c2["plan_mode_loss_tokens"] == 45000
    assert c2["latest_model"] == "gemini-4-carbon-high"
    # Replaying step 5 with prev_cursor=c2 skips stale step <= 5 controls.
    c3 = fold_antigravity_step_metrics([AntigravityStepMetrics("SYSTEM_MESSAGE", 5, plan_mode_marker="on")], (), prev_cursor=c2)
    assert c3["pending_plan_mode"] is None

    # Assistant record updates folded latest_model and triggers model-switch cache loss on next PLANNER_RESPONSE.
    c_asst = fold_antigravity_step_metrics([
        AntigravityStepMetrics("PLANNER_RESPONSE", 1, input_tokens=1000, cache_read_tokens=90000, context_tokens=91000, model="claude-sonnet-4-6"),
        AntigravityStepMetrics("assistant", 2, model="claude-opus-5-5"),
    ], ())
    assert c_asst["latest_model"] == "claude-opus-5-5"
    c_sw = fold_antigravity_step_metrics([AntigravityStepMetrics("PLANNER_RESPONSE", 3, input_tokens=4000, cache_read_tokens=0, context_tokens=4000, model="claude-sonnet-4-6")], (), prev_cursor=c_asst)
    assert c_sw["plan_mode_transition"] == "claude-opus-5-5->claude-sonnet-4-6" and c_sw["plan_mode_loss_tokens"] == 4000


def test_advance_session_step_spool_call_steps_and_cli_queue_filter(
    isolated_user_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sd_unit = tmp_path / "sd_unit"
    sd_unit.mkdir()
    with state_store.locked_state(sd_unit) as txn:
        txn.state["spool_call_steps"] = {"bad_bool": True, "bad_str": "nope", 123: 4}
        txn.dirty = True
    assert state_store.advance_session_step(sd_unit, call_id="") == 1
    assert "bad_bool" in read_session_state(sd_unit)["spool_call_steps"]
    for idx in range(1, 36):
        step = state_store.advance_session_step(sd_unit, call_id=f"cid-{idx}")
        assert step == idx + 1
    scs = read_session_state(sd_unit)["spool_call_steps"]
    assert len(scs) == 32 and "bad_bool" not in scs and "cid-3" not in scs and scs["cid-35"] == 36

    monkeypatch.setenv("CONTEXT_GUARD_SPOOL_DIR", str(tmp_path / "spool"))
    cfg_p = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_p.parent.mkdir(parents=True, exist_ok=True)
    cfg_p.write_text(json.dumps({"optimizers": {"cli_rewrites": "auto", "output_spool": "active"}}), encoding="utf-8")
    config.clear_config_cache()
    sd = tmp_path / "sd_e2e"
    sd.mkdir()

    pre_py = pre_tool_use.evaluate_hook(
        {"session_id": "s-q", "tool_use_id": "c-py", "tool_name": "Bash", "tool_input": {"command": "pytest tests/"}, "permission_mode": "bypassPermissions", "cwd": str(tmp_path)},
        state_dir=str(sd), cli_harness="claude",
    )
    assert pre_py["hookSpecificOutput"]["updatedInput"]["command"] == "pytest tests/ -q --tb=short --no-header"
    st1 = read_session_state(sd)
    assert st1["auto_step_seq"] == 1 and st1["spool_call_steps"] == {"c-py": 1}
    assert [x["key"] for x in st1["pending_cli_rewrites"]] == ["id:c-py"]

    big_out = "\n".join(f"passed line {i} " + ("x" * 60) for i in range(260)) + "\n"
    post_tool_use.handle_post_tool_use(
        "claude",
        {"hook_event_name": "PostToolUse", "session_id": "s-q", "tool_use_id": "c-py", "tool_name": "Bash", "tool_input": {"command": "pytest tests/"}, "tool_response": {"stdout": big_out, "stderr": ""}, "cwd": str(tmp_path)},
        state_dir=str(sd),
    )
    assert read_session_state(sd)["auto_step_seq"] == 1  # reused step 1 from spool_call_steps
    assert "s-q:1" in read_outcomes_ledger(sd)["step_ledger"]

    # Non-header-cap rewrite ("cargo build" -> "other") must NOT enqueue into pending_cli_rewrites.
    pre_cargo = pre_tool_use.evaluate_hook(
        {"session_id": "s-q", "tool_use_id": "c-cargo", "tool_name": "Bash", "tool_input": {"command": "cargo build"}, "permission_mode": "bypassPermissions", "cwd": str(tmp_path)},
        state_dir=str(sd), cli_harness="claude",
    )
    assert pre_cargo["hookSpecificOutput"]["updatedInput"]["command"] == "cargo build -q"
    st2 = read_session_state(sd)
    assert st2["auto_step_seq"] == 2 and st2["spool_call_steps"]["c-cargo"] == 2
    assert "pending_cli_rewrites" not in st2

    # Non-shell MCP call also stores call_id -> step in spool_call_steps.
    pre_tool_use.evaluate_hook(
        {"session_id": "s-q", "tool_use_id": "c-mcp", "tool_name": "mcp__fs__list_dir", "tool_input": {"path": "."}, "cwd": str(tmp_path)},
        state_dir=str(sd), cli_harness="claude",
    )
    assert read_session_state(sd)["spool_call_steps"]["c-mcp"] == 3

    # Fresh non-existent state_dir first call CLI rewrite persists spool_call_steps[cid]=1 and PostToolUse reuses step 1.
    fresh_sd = tmp_path / "sd_fresh"
    pre_tool_use.evaluate_hook(
        {"session_id": "s-fresh", "tool_use_id": "c-first", "tool_name": "Bash", "tool_input": {"command": "pytest tests/"}, "permission_mode": "bypassPermissions", "cwd": str(tmp_path)},
        state_dir=str(fresh_sd), cli_harness="claude",
    )
    st_first = read_session_state(fresh_sd)
    assert st_first["auto_step_seq"] == 1 and st_first["spool_call_steps"] == {"c-first": 1}
    post_tool_use.handle_post_tool_use(
        "claude",
        {"hook_event_name": "PostToolUse", "session_id": "s-fresh", "tool_use_id": "c-first", "tool_name": "Bash", "tool_input": {"command": "pytest tests/"}, "tool_response": {"stdout": big_out, "stderr": ""}, "cwd": str(tmp_path)},
        state_dir=str(fresh_sd),
    )
    assert read_session_state(fresh_sd)["auto_step_seq"] == 1
    assert "s-fresh:1" in read_outcomes_ledger(fresh_sd)["step_ledger"]


def test_shell_edit_bypasses_repo_ignored_segments_and_ln_targets(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    sub = ws / "out"
    sub.mkdir()
    assert dict(extract_shell_write_targets("ln -s a.py link.py && ln -sf x.py out/y.py && ln -t out p.py q.py", cwd=str(ws))) == {
        os.path.realpath(str(ws / "link.py")): "cli_mutation",
        os.path.realpath(str(sub / "y.py")): "cli_mutation",
        os.path.realpath(str(sub / "p.py")): "cli_mutation",
        os.path.realpath(str(sub / "q.py")): "cli_mutation",
    }

    # Ignored segments inside .git repo do not trigger shell_edit_guard; parent dirs above .git are ignored.
    repo = tmp_path / "venv" / "myproj"
    (repo / ".git").mkdir(parents=True)
    for rel in ("src/app.py", ".venv/lib/mod.py", "node_modules/pkg/index.js", "__pycache__/a.pyc", "dist/out.js", "build/gen.py", ".git/config"):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x = 1\n", encoding="utf-8")

    def _ctx(cmd: str) -> PolicyContext:
        return PolicyContext("claude", "c1", "run_command", {"CommandLine": cmd}, (), "Bash", {"command": cmd}, str(repo), "s1", 1, str(repo), {}, None, {}, cmd)

    dec_src = evaluate_shell_edit_guard(_ctx("echo x > src/app.py"), "active")
    assert dec_src is not None and dec_src.decision == "deny"
    for ignored_rel in (".venv/lib/mod.py", "node_modules/pkg/index.js", "__pycache__/a.pyc", "dist/out.js", "build/gen.py", ".git/config"):
        assert evaluate_shell_edit_guard(_ctx(f"echo x > {ignored_rel}"), "active") is None
    wt = tmp_path / "wt_repo"
    wt.mkdir()
    (wt / ".git").write_text("gitdir: ../repo/.git/worktrees/wt\n", encoding="utf-8")
    assert evaluate_shell_edit_guard(PolicyContext("claude", "c1", "run_command", {"CommandLine": "echo x > .git"}, (), "Bash", {"command": "echo x > .git"}, str(wt), "s1", 1, str(wt), {}, None, {}, "echo x > .git"), "active") is None

    # cli_mutation (ln/rm) invalidates read cache without inflating shell_edit_bypasses; inline_or_redir does record bypass.
    sd = tmp_path / "sd_byp"
    sd.mkdir()
    fa, fb = repo / "a.py", repo / "b.py"
    fa.write_text("a = 1\n", encoding="utf-8")
    fb.write_text("b = 1\n", encoding="utf-8")
    claude_read(fa, sd, session_id="sb", tool_use_id="r-a")
    claude_read(fb, sd, session_id="sb", tool_use_id="r-b")
    post_tool_use.handle_post_tool_use("claude", {"hook_event_name": "PostToolUse", "session_id": "sb", "tool_use_id": "sh-ln", "tool_name": "Bash", "tool_input": {"command": "ln -sf x.py a.py"}, "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo)}, state_dir=str(sd))
    assert os.path.realpath(str(fa)) not in read_session_state(sd).get("files", {})
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json")["events"].get("shell_edit_bypasses", 0) == 0

    post_tool_use.handle_post_tool_use("claude", {"hook_event_name": "PostToolUse", "session_id": "sb", "tool_use_id": "sh-red", "tool_name": "Bash", "tool_input": {"command": "echo z > b.py"}, "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo)}, state_dir=str(sd))
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json")["events"]["shell_edit_bypasses"] == 1


def test_shell_lexer_preserves_windows_backslashes_and_posix_escapes(monkeypatch: pytest.MonkeyPatch) -> None:
    win_target = r"C:\Users\dev\AppData\Local\Temp\edit_target.py"
    win_cwd = r"C:\Users\dev\AppData\Local\Temp"
    assert (win_target, "inline_or_redir") in extract_shell_write_targets(f"cat <<'EOF' > {win_target}\nprint(1)\nEOF", cwd=win_cwd)
    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "nt")
        assert extract_shell_write_targets("echo x > sub\\edit_target.py") == (("sub\\edit_target.py", "inline_or_redir"),)
        mp.setattr(os, "name", "posix")
        assert extract_shell_write_targets("echo x > foo\\ bar.py") == (("foo bar.py", "inline_or_redir"),)


def test_shell_edit_guard_skips_gitignored_and_scratch_unless_edit_failed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / ".git" / "info").mkdir(parents=True)
    (repo / ".gitignore").write_text("telemetry/\n*.log\n/root_only.tmp\n", encoding="utf-8")
    (repo / ".git" / "info" / "exclude").write_text("local_notes/\n", encoding="utf-8")

    sdd_dir = repo / ".superpowers" / "sdd" / "2026-12-06-cg-budget-cost-drivers"
    sdd_prog = sdd_dir / "progress.md"
    sdd_green = sdd_dir / "t5-green.txt"
    telem_nested = repo / "telemetry" / "nested"
    custom_dir = repo / "custom_scratch"
    local_notes = repo / "local_notes"
    ledgers = repo / "ledgers"
    src_dir = repo / "src"
    for d in (sdd_dir, telem_nested, custom_dir, local_notes, ledgers, src_dir):
        d.mkdir(parents=True, exist_ok=True)
    (custom_dir / ".gitignore").write_text("*\n", encoding="utf-8")
    (telem_nested / ".gitignore").write_text("!important.json\n", encoding="utf-8")
    (ledgers / ".gitignore").write_text("*\n!progress.md\n", encoding="utf-8")

    files = [
        sdd_prog,
        sdd_green,
        repo / "telemetry" / "run.json",
        telem_nested / "important.json",
        custom_dir / "note.txt",
        local_notes / "todo.md",
        src_dir / "debug.log",
        repo / "root_only.tmp",
        src_dir / "root_only.tmp",
        ledgers / "progress.md",
        ledgers / "other.md",
    ]
    for f in files:
        f.write_text("x\n", encoding="utf-8")

    ext_scratch = tmp_path / "ext_tmp" / "scratch.md"
    ext_scratch.parent.mkdir(parents=True, exist_ok=True)
    ext_scratch.write_text("scratch\n", encoding="utf-8")

    def _ctx(cmd: str, snap: dict[str, Any] | None = None) -> PolicyContext:
        return PolicyContext(
            "claude", "c1", "run_command", {"CommandLine": cmd}, (),
            "Bash", {"command": cmd}, str(repo), "s1", 1, str(repo), {}, None, snap or {}, cmd,
        )

    assert is_ignored_repo_path(str(sdd_prog)) is True
    assert is_ignored_repo_path(str(sdd_green)) is True
    assert is_ignored_repo_path(str(repo / "telemetry" / "run.json")) is True
    assert is_ignored_repo_path(str(telem_nested / "important.json")) is True
    assert is_ignored_repo_path(str(custom_dir / "note.txt")) is True
    assert is_ignored_repo_path(str(local_notes / "todo.md")) is True
    assert is_ignored_repo_path(str(src_dir / "debug.log")) is True
    assert is_ignored_repo_path(str(repo / "root_only.tmp")) is True
    assert is_ignored_repo_path(str(src_dir / "root_only.tmp")) is False
    assert is_ignored_repo_path(str(ledgers / "other.md")) is True
    assert is_ignored_repo_path(str(ledgers / "progress.md")) is False

    tracked_snap = {
        "tracked_files": [
            str(sdd_prog), str(sdd_green), str(repo / "telemetry" / "run.json"),
            str(telem_nested / "important.json"), str(custom_dir / "note.txt"),
            str(local_notes / "todo.md"), str(src_dir / "debug.log"),
            str(repo / "root_only.tmp"), str(ledgers / "other.md"), str(ext_scratch),
        ]
    }
    for rel in (
        ".superpowers/sdd/2026-12-06-cg-budget-cost-drivers/progress.md",
        "telemetry/run.json",
        "telemetry/nested/important.json",
        "custom_scratch/note.txt",
        "local_notes/todo.md",
        "src/debug.log",
        "root_only.tmp",
        "ledgers/other.md",
    ):
        assert evaluate_shell_edit_guard(_ctx(f"printf 'x\\n' >> {rel}"), "active") is None
        assert evaluate_shell_edit_guard(_ctx(f"printf 'x\\n' >> {rel}", tracked_snap), "active") is None
    assert evaluate_shell_edit_guard(_ctx("echo ok > .superpowers/sdd/2026-12-06-cg-budget-cost-drivers/t5-green.txt", tracked_snap), "active") is None
    assert evaluate_shell_edit_guard(_ctx(f"printf 'x\\n' >> {ext_scratch}", tracked_snap), "active") is None

    for protected_cmd in (
        "echo x > src/root_only.tmp",
        "echo x >> ledgers/progress.md",
    ):
        dec = evaluate_shell_edit_guard(_ctx(protected_cmd), "active")
        assert dec is not None and dec.decision == "deny"
    dec_new = evaluate_shell_edit_guard(_ctx("echo x > new.py", {"tracked_files": ["new.py"]}), "active")
    assert dec_new is not None and dec_new.decision == "deny"

    for bypass_cmd, bypass_path in (
        (f"printf 'x\\n' >> {ext_scratch}", str(ext_scratch)),
        ("printf 'x\\n' >> .superpowers/sdd/2026-12-06-cg-budget-cost-drivers/progress.md", str(sdd_prog)),
        ("echo x > telemetry/run.json", str(repo / "telemetry" / "run.json")),
    ):
        dec_byp = evaluate_shell_edit_guard(_ctx(bypass_cmd, {"edit_bypass_candidates": [bypass_path]}), "active")
        assert dec_byp is not None and dec_byp.decision == "deny"

    sd = tmp_path / "sd_ign"
    sd.mkdir()
    claude_read(sdd_prog, sd, session_id="s-ign", tool_use_id="r-sdd")
    assert os.path.realpath(str(sdd_prog)) in read_session_state(sd).get("files", {})
    post_tool_use.handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse", "session_id": "s-ign", "tool_use_id": "sh-sdd",
            "tool_name": "Bash",
            "tool_input": {"command": "printf 'Task 1\\n' >> .superpowers/sdd/2026-12-06-cg-budget-cost-drivers/progress.md"},
            "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo),
        },
        state_dir=str(sd),
    )
    assert os.path.realpath(str(sdd_prog)) not in read_session_state(sd).get("files", {})
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json")["events"].get("shell_edit_bypasses", 0) == 0


def test_post_tool_use_shell_bypass_parity_and_windows_ignored_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".gitignore").write_text(".superpowers/\n", encoding="utf-8")
    sdd_prog = repo / ".superpowers" / "sdd" / "progress.md"
    sdd_prog.parent.mkdir(parents=True)
    sdd_prog.write_text("x\n", encoding="utf-8")
    ext_scratch = tmp_path / "outside" / "scratch.md"
    ext_scratch.parent.mkdir(parents=True)
    ext_scratch.write_text("scratch\n", encoding="utf-8")

    sd = tmp_path / "sd"
    sd.mkdir()
    # 1. Read external scratch outside cwd/repo -> shell write must NOT increment shell_edit_bypasses.
    claude_read(ext_scratch, sd, session_id="sp", tool_use_id="r-ext")
    post_tool_use.handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse", "session_id": "sp", "tool_use_id": "sh-ext",
            "tool_name": "Bash", "tool_input": {"command": f"printf 'y\\n' >> {ext_scratch}"},
            "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo),
        },
        state_dir=str(sd),
    )
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json").get("events", {}).get("shell_edit_bypasses", 0) == 0

    # 2. Brand-new untracked repo file written via shell -> must NOT increment shell_edit_bypasses.
    brand_new = repo / "brand_new_untracked.py"
    brand_new.write_text("x = 1\n", encoding="utf-8")
    post_tool_use.handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse", "session_id": "sp", "tool_use_id": "sh-new",
            "tool_name": "Bash", "tool_input": {"command": "echo 'x = 1' > brand_new_untracked.py"},
            "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo),
        },
        state_dir=str(sd),
    )
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json").get("events", {}).get("shell_edit_bypasses", 0) == 0

    # 3. Ignored repo file with prior failed Edit -> shell redirect MUST increment shell_edit_bypasses.
    post_tool_use.handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUseFailure", "session_id": "sp", "tool_use_id": "e-sdd",
            "tool_name": "Edit", "tool_input": {"file_path": str(sdd_prog)}, "error": "String not found",
        },
        state_dir=str(sd), event_name="PostToolUseFailure",
    )
    post_tool_use.handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse", "session_id": "sp", "tool_use_id": "sh-sdd-fail",
            "tool_name": "Bash", "tool_input": {"command": "printf 'retry\\n' >> .superpowers/sdd/progress.md"},
            "tool_response": {"stdout": "", "stderr": ""}, "cwd": str(repo),
        },
        state_dir=str(sd),
    )
    assert telemetry.load_telemetry_stats(sd / "telemetry_stats.json")["events"]["shell_edit_bypasses"] == 1

    # 4. Windows case-insensitive .git and ignored segments.
    monkeypatch.setattr("policies.repeat_deny.IS_WINDOWS", True)
    assert is_ignored_repo_path(str(repo / ".GIT" / "config")) is True
    assert is_ignored_repo_path(str(repo / "Dist" / "out.js")) is True
    assert is_ignored_repo_path(str(repo / "Node_Modules" / "pkg" / "index.js")) is True
    assert is_ignored_repo_path(str(repo / ".Venv" / "lib" / "m.py")) is True
