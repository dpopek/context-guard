"""Unit tests for domain-agnostic PostToolUse hook-thrash state machine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from core.contracts import SpoolDecision
from hooks import config as guard_config
from hooks import harness_adapter, outcomes
from hooks.post_tool_use import handle_post_tool_use
from hooks.telemetry import load_telemetry_stats
from services import outcomes_report, status_service
from spool import store as spool_store
from tests.helpers import read_outcomes_ledger
from policies.hook_thrash import (
    HOOK_THRASH_HINT,
    HOOK_THRASH_MODES,
    HOOK_THRASH_STATE_KEY,
    MAX_THRASH_WINDOW_SECONDS,
    MAX_THRASH_WINDOW_STEPS,
    HookThrashTransition,
    ShellThrashEvent,
    advance_shell_thrash_state,
    is_benign_git_noop,
    is_gate_hook_command,
    record_mutation_in_thrash_state,
)


def test_constants_and_modes_match_contract() -> None:
    assert HOOK_THRASH_STATE_KEY == "hook_thrash"
    assert HOOK_THRASH_MODES == frozenset({"active", "telemetry_only", "off"})
    assert MAX_THRASH_WINDOW_STEPS == 12
    assert MAX_THRASH_WINDOW_SECONDS == 900.0
    assert HOOK_THRASH_HINT.startswith("[context-guard]")
    ev = ShellThrashEvent(command="git commit", outcome="fail")
    assert ev.output is None
    assert ev.mode == "active"
    assert ev.step_hint == 1
    assert ev.now_ts == 0.0


def test_detects_reject_edit_reject_cycle_and_emits_hint_at_second_bounce() -> None:
    state: dict[str, object] = {}

    t1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command='git commit -m "x"',
            outcome="fail",
            output="pre-commit hook failed",
            mode="active",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert isinstance(t1, HookThrashTransition)
    assert t1.dirty is True
    assert t1.emit_detected is False
    assert t1.emit_resolved is False
    assert t1.bounces == 1
    assert t1.hint is None

    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=105.0) is True
    assert record_mutation_in_thrash_state(state, step_hint=3, now_ts=106.0) is False

    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command='git commit -m "x"',
            outcome="fail",
            output="pre-commit hook failed again",
            mode="active",
            step_hint=4,
            now_ts=110.0,
        ),
    )
    assert t2.dirty is True
    assert t2.emit_detected is True
    assert t2.emit_resolved is False
    assert t2.bounces == 2
    assert t2.hint == HOOK_THRASH_HINT


def test_blind_retry_without_intervening_edit_does_not_increment_thrash() -> None:
    state: dict[str, object] = {}

    t1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="lint failed",
            mode="active",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert t1.bounces == 1
    assert t1.emit_detected is False

    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="lint failed",
            mode="active",
            step_hint=2,
            now_ts=105.0,
        ),
    )
    assert t2.bounces == 1
    assert t2.emit_detected is False
    assert t2.hint is None


def test_tdd_test_runs_and_clean_tree_git_status_never_trigger_thrash() -> None:
    state: dict[str, object] = {}

    for step in range(1, 5):
        t_test = advance_shell_thrash_state(
            state,
            ShellThrashEvent(
                command="pytest -q",
                outcome="fail",
                output="1 failed",
                mode="active",
                step_hint=step * 2,
                now_ts=100.0 + step,
            ),
        )
        assert t_test == HookThrashTransition(
            dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
        )
        assert record_mutation_in_thrash_state(state, step_hint=step * 2 + 1, now_ts=100.5 + step) is False

    t_noop = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="On branch main\nnothing to commit, working tree clean",
            mode="active",
            step_hint=20,
            now_ts=200.0,
        ),
    )
    assert t_noop.dirty is False
    assert t_noop.emit_detected is False
    assert HOOK_THRASH_STATE_KEY not in state


def test_successful_gate_command_resolves_and_resets_state() -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook error",
            mode="active",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=102.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook error",
            mode="active",
            step_hint=3,
            now_ts=105.0,
        ),
    )
    assert t2.bounces == 2
    assert t2.emit_detected is True

    t_ok = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="pass",
            output="[main abc123] fix",
            mode="active",
            step_hint=4,
            now_ts=110.0,
        ),
    )
    assert t_ok.dirty is True
    assert t_ok.emit_resolved is True
    assert t_ok.emit_detected is False
    assert t_ok.hint is None
    assert HOOK_THRASH_STATE_KEY not in state

    t_next = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook error",
            mode="active",
            step_hint=5,
            now_ts=115.0,
        ),
    )
    assert t_next.bounces == 1
    assert t_next.emit_detected is False

    t_quiet_ok = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="pass",
            output="ok",
            mode="active",
            step_hint=6,
            now_ts=120.0,
        ),
    )
    assert t_quiet_ok.dirty is True
    assert t_quiet_ok.emit_resolved is False
    assert HOOK_THRASH_STATE_KEY not in state


@pytest.mark.parametrize(
    ("fail_step", "fail_ts"),
    [
        (5 + MAX_THRASH_WINDOW_STEPS + 1, 120.0),  # step expiry only
        (7, 100.0 + MAX_THRASH_WINDOW_SECONDS + 1.0),  # seconds expiry only
        (3, 105.0),  # session step rewind only
    ],
)
def test_expired_window_by_steps_or_seconds_restarts_at_bounce_one(
    fail_step: int, fail_ts: float
) -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook failed",
            mode="active",
            step_hint=3,
            now_ts=90.0,
        ),
    )
    assert record_mutation_in_thrash_state(state, step_hint=4, now_ts=95.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook failed",
            mode="active",
            step_hint=5,
            now_ts=100.0,
        ),
    )
    assert t2.bounces == 2
    assert t2.emit_detected is True
    assert record_mutation_in_thrash_state(state, step_hint=6, now_ts=101.0) is True

    t_after = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook failed",
            mode="active",
            step_hint=fail_step,
            now_ts=fail_ts,
        ),
    )
    assert t_after.bounces == 1
    assert t_after.emit_detected is False
    assert t_after.hint is None


def test_expired_window_does_not_arm_mutation() -> None:
    state: dict[str, object] = {}
    advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook failed",
            mode="active",
            step_hint=5,
            now_ts=100.0,
        ),
    )
    assert (
        record_mutation_in_thrash_state(
            state,
            step_hint=5 + MAX_THRASH_WINDOW_STEPS + 1,
            now_ts=110.0,
        )
        is False
    )
    assert (
        record_mutation_in_thrash_state(
            state,
            step_hint=6,
            now_ts=100.0 + MAX_THRASH_WINDOW_SECONDS + 1.0,
        )
        is False
    )
    assert record_mutation_in_thrash_state(state, step_hint=3, now_ts=101.0) is False


def test_telemetry_only_mode_suppresses_hint_but_emits_detected() -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git push",
            outcome="fail",
            output="pre-push rejected",
            mode="telemetry_only",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=105.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git push",
            outcome="fail",
            output="pre-push rejected",
            mode="telemetry_only",
            step_hint=3,
            now_ts=110.0,
        ),
    )
    assert t2.dirty is True
    assert t2.emit_detected is True
    assert t2.bounces == 2
    assert t2.hint is None


def test_off_mode_is_noop() -> None:
    state: dict[str, object] = {}
    t = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="hook failed",
            mode="off",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert t == HookThrashTransition(
        dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
    )
    assert state == {}


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ('git commit -m "fix"', True),
        ('git commit -n -m "bypass"', True),
        ("git commit --dry-run", False),
        ('git -C /tmp/repo -c user.name=Dev --no-pager commit -m "ok"', True),
        ("git --git-dir=/tmp/.git --work-tree=/tmp push origin main", True),
        ("git push --dry-run origin main", False),
        ("git push -n origin main", False),
        ("git push -fn origin main", False),
        ("git status", False),
        ("git diff --stat", False),
        ("git log -n 5", False),
        ("git add .", False),
        ("git fetch origin", False),
        ('git add src/a.py && git commit -m "feat"', True),
        ("pre-commit run --all-files", True),
        ("lefthook run pre-commit", True),
        ("husky", True),
        ("npx -y husky", True),
        ("npx --no-install pre-commit run", True),
        ("bunx lefthook run pre-commit", True),
        ("uvx pre-commit run --all-files", True),
        ("pnpm dlx pre-commit run", True),
        ("pnpm exec lefthook run pre-commit", True),
        ("yarn lefthook run pre-commit", True),
        ("uv run pre-commit run", True),
        ("poetry run pre-commit run", True),
        ("pre-commit --version", False),
        ("pre-commit help", False),
        ("uv run pytest -q", False),
        ("pytest tests/test_pre_commit.py", False),
        ('echo "git commit -m fake"', False),
        ("npm test", False),
        ("cargo test", False),
        ("mypy policies", False),
        ("ruff check .", False),
        ("", False),
    ],
)
def test_is_gate_hook_command(command: str, expected: bool) -> None:
    assert is_gate_hook_command(command) is expected


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("On branch main\nnothing to commit, working tree clean\n", True),
        ("no changes added to commit (use 'git add')", True),
        ("Everything up-to-date", True),
        ("pre-commit hook failed with exit code 1", False),
        ("", False),
        (None, False),
    ],
)
def test_is_benign_git_noop(output: str | None, expected: bool) -> None:
    assert is_benign_git_noop(output) is expected


def _write_cfg(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, optimizers: dict[str, Any]
) -> Path:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"optimizers": optimizers}), encoding="utf-8")
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    guard_config.clear_config_cache()
    return cfg_path


def _claude_bash_fail(cmd: str, cid: str, step: int, error: str) -> dict[str, Any]:
    return {
        "hook_event_name": "PostToolUseFailure",
        "session_id": "s-thrash",
        "tool_use_id": cid,
        "stepIdx": step,
        "tool_name": "Bash",
        "tool_input": {"command": cmd},
        "error": error,
    }


def _claude_edit(path: Path, cid: str, step: int) -> dict[str, Any]:
    return {
        "hook_event_name": "PostToolUse",
        "session_id": "s-thrash",
        "tool_use_id": cid,
        "stepIdx": step,
        "tool_name": "Edit",
        "tool_input": {"file_path": str(path)},
        "tool_response": {"ok": True},
    }


def _thrash_outcome_row(state_dir: Path, harness: str) -> dict[str, Any]:
    doc = read_outcomes_ledger(state_dir)
    matches = [v for k, v in doc["by_key"].items() if k.startswith(f"{harness}|") and k.endswith("|hook_thrash")]
    assert len(matches) == 1, f"expected 1 hook_thrash row for {harness}, got {doc['by_key']}"
    return matches[0]


def test_claude_end_to_end_hook_thrash_emits_additional_context_and_telemetry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "src" / "app.py"
    target.parent.mkdir(parents=True)
    target.write_text("x = 1\n", encoding="utf-8")

    r1 = handle_post_tool_use(
        "claude",
        _claude_bash_fail('git commit -m "a"', "c1", 1, "Exit code 1\npre-commit rejected"),
        state_dir=sdir,
        event_name="PostToolUseFailure",
    )
    assert r1 == {}

    r2 = handle_post_tool_use("claude", _claude_edit(target, "e1", 2), state_dir=sdir)
    assert r2 == {}

    r3 = handle_post_tool_use(
        "claude",
        _claude_bash_fail('git commit -m "a"', "c2", 3, "Exit code 1\npre-commit rejected again"),
        state_dir=sdir,
        event_name="PostToolUseFailure",
    )
    assert r3 == {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": HOOK_THRASH_HINT,
        }
    }
    stats = load_telemetry_stats(sdir / "telemetry_stats.json")
    assert stats["events"]["hook_thrash_bounces"] == 1
    row = _thrash_outcome_row(sdir, "claude")
    assert row["total"] == 1
    assert row["applied"] == 1

    r4 = handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse",
            "session_id": "s-thrash",
            "tool_use_id": "c3",
            "stepIdx": 4,
            "tool_name": "Bash",
            "tool_input": {"command": 'git commit -m "a"'},
            "tool_response": {"stdout": "[main abc] a\n", "stderr": ""},
        },
        state_dir=sdir,
    )
    assert r4 == {}
    resolved = _thrash_outcome_row(sdir, "claude")
    assert resolved["total"] == 1
    assert resolved["recovery"]["targeted"] == 1
    assert resolved["regret"]["none"] == 1
    assert resolved["evidence"]["observed"] == 1
    assert "hook_thrash" in outcomes.INTERVENTION_KINDS


def test_claude_merges_spooled_output_with_additional_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"output_spool": "active", "hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    big_err = "lint error line\n" * 1500  # > 20 KB
    spooled_out = {"stdout": "", "stderr": "[spooled preview]"}

    merged_direct = harness_adapter.attach_post_tool_hint(
        "claude",
        {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": spooled_out}},
        HOOK_THRASH_HINT,
        raw_output=big_err,
    )
    assert merged_direct["hookSpecificOutput"] == {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": spooled_out,
        "additionalContext": HOOK_THRASH_HINT,
    }
    ag_merged = harness_adapter.attach_post_tool_hint(
        "antigravity",
        {"overwriteResult": "spooled summary"},
        HOOK_THRASH_HINT,
        raw_output=big_err,
    )
    assert ag_merged == {"overwriteResult": f"spooled summary\n\n{HOOK_THRASH_HINT}"}

    handle_post_tool_use(
        "claude",
        _claude_bash_fail('git commit -m "a"', "c1", 1, f"Exit code 1\n{big_err}"),
        state_dir=sdir,
        event_name="PostToolUseFailure",
    )
    handle_post_tool_use("claude", _claude_edit(target, "e1", 2), state_dir=sdir)

    monkeypatch.setattr(
        spool_store,
        "spool_post_tool_output",
        lambda *_a, **_kw: (SpoolDecision(harness="claude", updated_output=spooled_out, shape="dict"), None),
    )
    r3 = handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse",
            "session_id": "s-thrash",
            "tool_use_id": "c2",
            "stepIdx": 3,
            "tool_name": "Bash",
            "tool_input": {"command": 'git commit -m "a"'},
            "tool_response": {"stdout": "", "stderr": big_err, "is_error": True},
        },
        state_dir=sdir,
    )
    hso = r3["hookSpecificOutput"]
    assert hso["hookEventName"] == "PostToolUse"
    assert hso["updatedToolOutput"] == spooled_out
    assert hso["additionalContext"] == HOOK_THRASH_HINT
    assert load_telemetry_stats(sdir / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1


def test_antigravity_appends_hint_to_raw_error_text_without_losing_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")
    raw_err = "pre-commit failed: missing docstring in app.py"

    r1 = handle_post_tool_use(
        "antigravity",
        {
            "conversationId": "ag-1",
            "stepIdx": 1,
            "toolCall": {"name": "run_command", "id": "a1", "args": {"CommandLine": 'git commit -m "a"'}},
            "result": {"stderr": raw_err, "exit_code": 1},
        },
        state_dir=sdir,
    )
    assert r1 == {}

    handle_post_tool_use(
        "antigravity",
        {
            "conversationId": "ag-1",
            "stepIdx": 2,
            "toolCall": {"name": "edit_file", "id": "e1", "args": {"Path": str(target)}},
            "result": {"ok": True},
        },
        state_dir=sdir,
    )

    r3 = handle_post_tool_use(
        "antigravity",
        {
            "conversationId": "ag-1",
            "stepIdx": 3,
            "toolCall": {"name": "run_command", "id": "a2", "args": {"CommandLine": 'git commit -m "a"'}},
            "error": raw_err,
        },
        state_dir=sdir,
        event_name="PostToolUseFailure",
    )
    assert r3 == {"overwriteResult": f"{raw_err}\n\n{HOOK_THRASH_HINT}"}
    assert load_telemetry_stats(sdir / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1


@pytest.mark.parametrize("harness", ["codex", "cursor", "antigravity_none"])
def test_codex_cursor_and_none_output_stay_telemetry_only_on_wire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, harness: str
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")

    if harness == "codex":
        fail1 = {"session_id": "cx-1", "call_id": "c1", "stepIdx": 1, "tool_name": "Bash", "tool_input": {"command": 'git commit -m "a"'}, "tool_response": {"output": "rejected", "exit_code": 1}}
        edit = {"session_id": "cx-1", "call_id": "e1", "stepIdx": 2, "tool_name": "apply_patch", "tool_input": f"*** Begin Patch\n*** Update File: {target}\n*** End Patch", "tool_response": {"output": "ok", "exit_code": 0}}
        fail2 = {**fail1, "call_id": "c2", "stepIdx": 3}
        eff_h = "codex"
    elif harness == "cursor":
        fail1 = {"conversation_id": "cu-1", "call_id": "c1", "stepIdx": 1, "tool_name": "Shell", "tool_input": {"command": 'git commit -m "a"'}, "tool_output": {"output": "rejected", "exitCode": 1}}
        edit = {"conversation_id": "cu-1", "call_id": "e1", "stepIdx": 2, "tool_name": "StrReplace", "tool_input": {"file_path": str(target)}, "tool_output": {"ok": True}}
        fail2 = {**fail1, "call_id": "c2", "stepIdx": 3}
        eff_h = "cursor"
    else:
        fail1 = {"conversationId": "ag-n", "stepIdx": 1, "toolCall": {"name": "run_command", "id": "c1", "args": {"CommandLine": 'git commit -m "a"'}}, "is_error": True}
        edit = {"conversationId": "ag-n", "stepIdx": 2, "toolCall": {"name": "edit_file", "id": "e1", "args": {"Path": str(target)}}, "result": {"ok": True}}
        fail2 = {"conversationId": "ag-n", "stepIdx": 3, "toolCall": {"name": "run_command", "id": "c2", "args": {"CommandLine": 'git commit -m "a"'}}, "is_error": True}
        eff_h = "antigravity"

    assert handle_post_tool_use(eff_h, fail1, state_dir=sdir) == {}
    assert handle_post_tool_use(eff_h, edit, state_dir=sdir) == {}
    assert handle_post_tool_use(eff_h, fail2, state_dir=sdir) == {}
    assert load_telemetry_stats(sdir / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1


def test_config_validates_hook_thrash_guidance_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert guard_config.default_runtime_config()["optimizers"]["hook_thrash_guidance"] == "active"

    for mode in ("active", "telemetry_only", "off"):
        _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": mode})
        loaded = guard_config.load_runtime_config()
        assert loaded["config_error"] is None
        assert loaded["optimizers"]["hook_thrash_guidance"] == mode

    for bad in ("invalid", 123, True):
        _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": bad})
        loaded = guard_config.load_runtime_config()
        assert loaded["config_error"] == "invalid 'optimizers.hook_thrash_guidance'"
        assert loaded["optimizers"]["hook_thrash_guidance"] == "active"


def test_telemetry_only_off_and_non_gate_shell_write_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")

    # telemetry_only: emits telemetry, no wire hint
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "telemetry_only"})
    sdir_tel = tmp_path / "state-tel"
    handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c1", 1, "Exit code 1\nno"), state_dir=sdir_tel, event_name="PostToolUseFailure")
    handle_post_tool_use("claude", _claude_edit(target, "e1", 2), state_dir=sdir_tel)
    assert handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c2", 3, "Exit code 1\nno"), state_dir=sdir_tel, event_name="PostToolUseFailure") == {}
    assert load_telemetry_stats(sdir_tel / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1
    assert _thrash_outcome_row(sdir_tel, "claude")["total"] == 1

    # off: no state, no telemetry, no hint
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "off"})
    sdir_off = tmp_path / "state-off"
    handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c1", 1, "Exit code 1\nno"), state_dir=sdir_off, event_name="PostToolUseFailure")
    handle_post_tool_use("claude", _claude_edit(target, "e1", 2), state_dir=sdir_off)
    assert handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c2", 3, "Exit code 1\nno"), state_dir=sdir_off, event_name="PostToolUseFailure") == {}
    assert load_telemetry_stats(sdir_off / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 0
    assert not (sdir_off / ".context_guard_state.json").exists()

    # non-gate shell write counts as mutation, and PostToolUseFailure without Exit code counts as fail
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir_sh = tmp_path / "state-sh"
    handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c1", 1, "pre-commit rejected"), state_dir=sdir_sh, event_name="PostToolUseFailure")
    handle_post_tool_use(
        "claude",
        {
            "hook_event_name": "PostToolUse",
            "session_id": "s-thrash",
            "tool_use_id": "w1",
            "stepIdx": 2,
            "cwd": str(tmp_path),
            "tool_name": "Bash",
            "tool_input": {"command": f"echo fix > {target}"},
            "tool_response": {"stdout": "", "stderr": ""},
        },
        state_dir=sdir_sh,
    )
    resp = handle_post_tool_use("claude", _claude_bash_fail('git commit -m "a"', "c2", 3, "pre-commit rejected again"), state_dir=sdir_sh, event_name="PostToolUseFailure")
    assert resp == {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": HOOK_THRASH_HINT}}
    assert load_telemetry_stats(sdir_sh / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1


def test_status_markdown_and_outcomes_surface_hook_thrash() -> None:
    md_nonzero = status_service.render_markdown_report(
        {"events": {"hook_thrash_bounces": 3}, "by_harness": {}}
    )
    assert "| Repeated Hook Rejection Loops (`hook_thrash_bounces`) | 3 |" in md_nonzero

    md_zero = status_service.render_markdown_report(
        {"events": {"hook_thrash_bounces": 0}, "by_harness": {}}
    )
    assert "hook_thrash_bounces" not in md_zero

    outcomes_md = outcomes_report.render_outcomes_report(
        {
            "by_key": {
                "claude|claude-sonnet|hook_thrash": {
                    "total": 2,
                    "recovery": {"targeted": 0, "full": 0},
                    "regret": {"suspected": 0, "confirmed": 0},
                }
            }
        }
    )
    assert "| claude | claude-sonnet | hook_thrash | 2 |" in outcomes_md

