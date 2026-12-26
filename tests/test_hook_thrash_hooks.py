"""Integration tests for PostToolUse hook-thrash adapter, config, lifecycle, and status."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from core.contracts import SpoolDecision
from hooks import config as guard_config
from hooks import harness_adapter, outcomes, session_end, session_lifecycle, state_store
from hooks.post_tool_use import handle_post_tool_use
from hooks.telemetry import load_telemetry_stats
from policies.hook_thrash import HOOK_THRASH_HINT, HOOK_THRASH_STATE_KEY
from services import outcomes_report, status_service
from spool import store as spool_store
from tests.helpers import read_outcomes_ledger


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
            "hookEventName": "PostToolUseFailure",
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
        event_name="PostToolUseFailure",
    )
    assert merged_direct["hookSpecificOutput"] == {
        "hookEventName": "PostToolUse",
        "updatedToolOutput": spooled_out,
        "additionalContext": HOOK_THRASH_HINT,
    }
    fresh_fail = harness_adapter.attach_post_tool_hint(
        "claude", {}, HOOK_THRASH_HINT, raw_output=big_err, event_name="PostToolUseFailure"
    )
    assert fresh_fail["hookSpecificOutput"] == {
        "hookEventName": "PostToolUseFailure",
        "additionalContext": HOOK_THRASH_HINT,
    }
    ag_merged = harness_adapter.attach_post_tool_hint(
        "antigravity", {"overwriteResult": "spooled summary"}, HOOK_THRASH_HINT, raw_output=big_err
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


def test_codex_string_response_does_not_wipe_active_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")

    fail1 = {"session_id": "cx-unk", "call_id": "c1", "stepIdx": 1, "tool_name": "Bash", "tool_input": {"command": 'git commit -m "a"'}, "tool_response": {"output": "rejected", "exit_code": 1}}
    edit = {"session_id": "cx-unk", "call_id": "e1", "stepIdx": 2, "tool_name": "apply_patch", "tool_input": f"*** Begin Patch\n*** Update File: {target}\n*** End Patch", "tool_response": {"output": "ok", "exit_code": 0}}
    fail2 = {**fail1, "call_id": "c2", "stepIdx": 3}
    unk_str = {"session_id": "cx-unk", "call_id": "c3", "stepIdx": 4, "tool_name": "Bash", "tool_input": {"command": 'git commit -m "a"'}, "tool_response": "output without exit code"}

    handle_post_tool_use("codex", fail1, state_dir=sdir)
    handle_post_tool_use("codex", edit, state_dir=sdir)
    handle_post_tool_use("codex", fail2, state_dir=sdir)
    handle_post_tool_use("codex", unk_str, state_dir=sdir)

    snap = state_store.read_state_snapshot(sdir)
    assert isinstance(snap.get(HOOK_THRASH_STATE_KEY), dict)
    assert snap[HOOK_THRASH_STATE_KEY]["bounces"] == 2
    row = _thrash_outcome_row(sdir, "codex")
    assert row["recovery"]["targeted"] == 0


def test_cursor_tool_output_is_error_without_exit_code_increments_bounces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    target = tmp_path / "app.py"
    target.write_text("x = 1\n", encoding="utf-8")

    fail1 = {"conversation_id": "cu-err", "call_id": "c1", "stepIdx": 1, "tool_name": "Shell", "tool_input": {"command": 'git commit -m "a"'}, "tool_output": {"is_error": True, "stderr": "hook failed"}}
    edit = {"conversation_id": "cu-err", "call_id": "e1", "stepIdx": 2, "tool_name": "StrReplace", "tool_input": {"file_path": str(target)}, "tool_output": {"ok": True}}
    fail2 = {**fail1, "call_id": "c2", "stepIdx": 3}

    assert handle_post_tool_use("cursor", fail1, state_dir=sdir) == {}
    assert handle_post_tool_use("cursor", edit, state_dir=sdir) == {}
    assert handle_post_tool_use("cursor", fail2, state_dir=sdir) == {}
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
    assert resp == {"hookSpecificOutput": {"hookEventName": "PostToolUseFailure", "additionalContext": HOOK_THRASH_HINT}}
    assert load_telemetry_stats(sdir_sh / "telemetry_stats.json")["events"]["hook_thrash_bounces"] == 1


def test_session_end_and_rewind_clear_hook_thrash_state(tmp_path: Path) -> None:
    sdir = tmp_path / "state"
    with state_store.locked_state(sdir) as txn:
        txn.state[HOOK_THRASH_STATE_KEY] = {
            "family": "commit",
            "bounces": 2,
            "edited_since_reject": True,
            "last_step": 5,
            "last_ts": 100.0,
        }
        txn.dirty = True

    session_end.handle_session_end({"session_id": "s-end"}, state_dir=str(sdir))
    assert HOOK_THRASH_STATE_KEY not in state_store.read_state_snapshot(sdir)

    state_gt: dict[str, Any] = {HOOK_THRASH_STATE_KEY: {"family": "commit", "bounces": 2, "last_step": 6, "last_ts": 100.0}, "files": {}}
    assert session_lifecycle.prune_state_on_rewind(state_gt, current_step=5, inclusive=True) is True
    assert HOOK_THRASH_STATE_KEY not in state_gt

    state_eq_inc: dict[str, Any] = {HOOK_THRASH_STATE_KEY: {"family": "commit", "bounces": 2, "last_step": 5, "last_ts": 100.0}, "files": {}}
    assert session_lifecycle.prune_state_on_rewind(state_eq_inc, current_step=5, inclusive=True) is True
    assert HOOK_THRASH_STATE_KEY not in state_eq_inc

    state_eq_exc: dict[str, Any] = {HOOK_THRASH_STATE_KEY: {"family": "commit", "bounces": 2, "last_step": 5, "last_ts": 100.0}, "files": {}}
    assert session_lifecycle.prune_state_on_rewind(state_eq_exc, current_step=5, inclusive=False) is False
    assert HOOK_THRASH_STATE_KEY in state_eq_exc

    state_lt: dict[str, Any] = {HOOK_THRASH_STATE_KEY: {"family": "commit", "bounces": 2, "last_step": 3, "last_ts": 100.0}, "files": {}}
    assert session_lifecycle.prune_state_on_rewind(state_lt, current_step=5, inclusive=True) is False
    assert HOOK_THRASH_STATE_KEY in state_lt

    state_zero: dict[str, Any] = {HOOK_THRASH_STATE_KEY: {"family": "commit", "bounces": 2, "last_step": 3, "last_ts": 100.0}, "files": {}}
    assert session_lifecycle.prune_state_on_rewind(state_zero, current_step=0, inclusive=True) is True
    assert HOOK_THRASH_STATE_KEY not in state_zero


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


def test_cursor_failure_error_message_benign_git_noop_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_cfg(tmp_path, monkeypatch, {"hook_thrash_guidance": "active"})
    sdir = tmp_path / "state"
    fail_clean = {
        "conversation_id": "cu-noop",
        "call_id": "c1",
        "stepIdx": 1,
        "tool_name": "Shell",
        "tool_input": {"command": 'git commit -m "a"'},
        "error_message": "On branch main\nnothing to commit, working tree clean\n",
    }
    assert handle_post_tool_use("cursor", fail_clean, state_dir=sdir, event_name="PostToolUseFailure") == {}
    assert HOOK_THRASH_STATE_KEY not in state_store.read_state_snapshot(sdir)

