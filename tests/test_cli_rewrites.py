"""CLI rewrites must trim output without changing what the command finds or runs."""
from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from hooks import config as guard_config
from hooks.harness_adapter import (
    AUTO_APPROVED_PERMISSION_MODES,
    can_rewrite_shell_command,
    format_pre_tool_output,
    normalize_pre_tool_payload,
)
from hooks.pre_tool_use import evaluate_hook, main as pre_tool_use_main
from hooks.shell_parser import rewrite_quiet_cli_flags
from hooks.telemetry import load_telemetry_stats
from integrations.atlassian_twg import rewrite_twg_cli_command
from tests.helpers import read_outcomes_ledger


def test_grep_inside_an_excluded_directory_is_left_alone() -> None:
    assert rewrite_quiet_cli_flags("grep -rn foo src") is None
    assert rewrite_quiet_cli_flags('grep -rn "node_modules" src') is None
    assert rewrite_quiet_cli_flags("grep -rn useState node_modules/react/index.js", include_scope_filters=True) is None
    assert rewrite_quiet_cli_flags("grep -rn foo ./.venv/lib/python3.11/site-packages/pkg", include_scope_filters=True) is None
    assert rewrite_quiet_cli_flags('grep -rn "node_modules" src', include_scope_filters=True) is not None
    assert "--exclude-dir=node_modules" in (rewrite_quiet_cli_flags("grep -rn foo src", include_scope_filters=True) or "")


def test_package_manager_test_commands_pass_through_without_silent_flag() -> None:
    assert rewrite_quiet_cli_flags("npm test") is None
    assert rewrite_quiet_cli_flags("pnpm test") is None
    assert rewrite_quiet_cli_flags("pnpm run test") is None
    assert rewrite_quiet_cli_flags("cd /repo && pnpm test") is None
    assert rewrite_quiet_cli_flags("yarn test") is None


def test_twg_keeps_cd_when_an_argument_is_a_relative_file(tmp_path: Path, isolated_user_env: Path) -> None:
    _ = isolated_user_env
    assert rewrite_quiet_cli_flags("cd /repo && twg jira workitem get PROJ-1 --output json") is None
    assert rewrite_quiet_cli_flags("cd /repo && twg jira workitem get PROJ-1 --output json", enable_atlassian_twg=True) == (
        "twg jira workitem get PROJ-1 --output json"
    )
    assert rewrite_twg_cli_command("cd /repo && twg jira workitem get PROJ-1 --output json") == (
        "twg jira workitem get PROJ-1 --output json"
    )
    for cmd in (
        "cd /repo && twg jira workitem update PROJ-1 --fields-json @payload.json",
        "cd /repo && twg artifacts share ./out/report.html",
        "cd /repo && twg artifacts share out/report.csv",
    ):
        assert rewrite_quiet_cli_flags(cmd) is None
        assert rewrite_quiet_cli_flags(cmd, enable_atlassian_twg=True) is None
        assert rewrite_twg_cli_command(cmd) is None
    assert rewrite_quiet_cli_flags("cd /repo && twg artifacts share /abs/report.html", enable_atlassian_twg=True) == (
        "twg artifacts share /abs/report.html"
    )
    res_off = evaluate_hook(
        {
            "conversationId": "c-twg-off",
            "stepIdx": 1,
            "toolCall": {"name": "run_command", "args": {"CommandLine": "TWG_AGENT_DEFAULTS=1 ~/.local/bin/twg jira status"}},
        },
        state_dir=str(tmp_path / "state"),
    )
    assert res_off == {"decision": "allow"}


def test_can_rewrite_shell_command_enforces_harness_and_permission_mode() -> None:
    assert AUTO_APPROVED_PERMISSION_MODES == frozenset({"bypassPermissions", "dontAsk", "auto"})

    ag_norm = normalize_pre_tool_payload(
        {"conversationId": "ag-1", "stepIdx": 1, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}},
        cli_harness="antigravity",
    )
    assert ag_norm.permission_mode is None
    assert can_rewrite_shell_command(ag_norm) is True

    for harness, tool in (("claude", "Bash"), ("cursor", "Shell"), ("cursor", "Bash"), ("cursor", "run_terminal_cmd")):
        for mode in ("bypassPermissions", "dontAsk", "auto", "  auto  "):
            for key in ("permission_mode", "permissionMode"):
                norm = normalize_pre_tool_payload(
                    {"session_id": "s1", "tool_name": tool, "tool_input": {"command": "git status"}, key: mode},
                    cli_harness=harness,
                )
                assert norm.permission_mode == mode.strip()
                assert can_rewrite_shell_command(norm) is True

        for blocked_mode in ("default", "acceptEdits", "plan"):
            norm_blocked = normalize_pre_tool_payload(
                {"session_id": "s1", "tool_name": tool, "tool_input": {"command": "git status"}, "permission_mode": blocked_mode},
                cli_harness=harness,
            )
            assert norm_blocked.permission_mode == blocked_mode
            assert can_rewrite_shell_command(norm_blocked) is False

        for unsafe_raw in (None, "", "   ", True, False, 123, {"mode": "auto"}, ["bypassPermissions"]):
            payload: dict[str, Any] = {"session_id": "s1", "tool_name": tool, "tool_input": {"command": "git status"}}
            if unsafe_raw is not None:
                payload["permission_mode"] = unsafe_raw
            norm_none = normalize_pre_tool_payload(payload, cli_harness=harness)
            assert norm_none.permission_mode is None
            assert can_rewrite_shell_command(norm_none) is False

    for codex_tool, codex_input in (("exec_command", {"cmd": "git status"}), ("Bash", {"command": "git status"})):
        codex_norm = normalize_pre_tool_payload(
            {"session_id": "cx-1", "tool_name": codex_tool, "tool_input": codex_input, "permission_mode": "bypassPermissions"},
            cli_harness="codex",
        )
        assert codex_norm.permission_mode == "bypassPermissions"
        assert can_rewrite_shell_command(codex_norm) is False


@pytest.mark.parametrize(
    ("harness", "tool_name", "extra"),
    [
        ("claude", "Bash", {}),
        ("claude", "Bash", {"permission_mode": ""}),
        ("claude", "Bash", {"permission_mode": "default"}),
        ("claude", "Bash", {"permission_mode": "acceptEdits"}),
        ("claude", "Bash", {"permission_mode": "plan"}),
        ("claude", "Bash", {"permission_mode": True}),
        ("claude", "Bash", {"permission_mode": 42}),
        ("claude", "Bash", {"permission_mode": {"mode": "bypassPermissions"}}),
        ("cursor", "Shell", {}),
        ("cursor", "Shell", {"permission_mode": ""}),
        ("cursor", "Shell", {"permission_mode": "default"}),
        ("cursor", "Shell", {"permissionMode": "acceptEdits"}),
        ("cursor", "Bash", {"permission_mode": "plan"}),
    ],
)
def test_claude_and_cursor_skip_cli_rewrite_when_permission_mode_is_interactive_or_missing(
    tmp_path: Path, harness: str, tool_name: str, extra: dict[str, Any]
) -> None:
    state_dir = tmp_path / "state"
    for cmd in ("pytest tests/", "git status"):
        payload: dict[str, Any] = {"session_id": "s-int", "tool_name": tool_name, "tool_input": {"command": cmd}, **extra}
        res = evaluate_hook(payload, state_dir=str(state_dir), cli_harness=harness)
        assert res == {}

    stats = load_telemetry_stats(state_dir / "telemetry_stats.json")
    assert stats["events"]["cli_rewrites"] == 0
    assert read_outcomes_ledger(state_dir)["by_key"] == {}


@pytest.mark.parametrize(
    ("harness", "tool_name", "perm_key", "perm_val"),
    [
        ("claude", "Bash", "permission_mode", "bypassPermissions"),
        ("claude", "Bash", "permission_mode", "dontAsk"),
        ("claude", "Bash", "permissionMode", "auto"),
        ("cursor", "Shell", "permission_mode", "bypassPermissions"),
        ("cursor", "Shell", "permissionMode", "dontAsk"),
        ("cursor", "Bash", "permission_mode", "  auto  "),
    ],
)
def test_claude_and_cursor_rewrite_cli_flags_when_permission_mode_auto_approved(
    tmp_path: Path, harness: str, tool_name: str, perm_key: str, perm_val: str
) -> None:
    state_dir = tmp_path / "state"
    transcript = tmp_path / "claude.jsonl"
    transcript.write_text(json.dumps({"message": {"model": "claude-sonnet-4-6"}}) + "\n", encoding="utf-8")
    expected_model = "claude-sonnet-4-6" if harness == "claude" else "unknown"

    cases = (
        ("pytest tests/", "pytest tests/ -q --tb=short --no-header"),
        ("git status", "git status -sb"),
    )
    for idx, (cmd, expected_cmd) in enumerate(cases, start=1):
        payload: dict[str, Any] = {
            "session_id": "s-auto",
            "tool_name": tool_name,
            "tool_input": {"command": cmd},
            perm_key: perm_val,
        }
        if harness == "claude":
            payload["transcript_path"] = str(transcript)
        res = evaluate_hook(payload, state_dir=str(state_dir), cli_harness=harness)
        assert res == {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "allow",
                "updatedInput": {"command": expected_cmd},
            }
        }
        stats = load_telemetry_stats(state_dir / "telemetry_stats.json")
        assert stats["events"]["cli_rewrites"] == idx
        assert stats["baseline_bytes"] == 0
        assert stats["saved_bytes"] == 0

    ledger = read_outcomes_ledger(state_dir)
    row = ledger["by_key"][f"{harness}|{expected_model}|cli_rewrite"]
    assert row["total"] == 2
    assert row["applied"] == 2


def test_codex_never_rewrites_cli_flags_even_in_bypass_mode(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    for tool_name, tool_input in (
        ("exec_command", {"cmd": "pytest tests/"}),
        ("exec_command", {"cmd": "git status"}),
        ("Bash", {"command": "pytest tests/"}),
    ):
        res = evaluate_hook(
            {
                "session_id": "cx-bypass",
                "tool_name": tool_name,
                "tool_input": tool_input,
                "permission_mode": "bypassPermissions",
            },
            state_dir=str(state_dir),
            cli_harness="codex",
        )
        assert res == {}

    stats = load_telemetry_stats(state_dir / "telemetry_stats.json")
    assert stats["events"]["cli_rewrites"] == 0
    assert read_outcomes_ledger(state_dir)["by_key"] == {}


def test_cli_rewrite_updated_input_preserves_command_keys_and_skips_unrewritten_commands(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    res_cursor_cmd = evaluate_hook(
        {
            "session_id": "s-keys",
            "tool_name": "Shell",
            "tool_input": {"command": "git status", "working_directory": "/repo"},
            "permissionMode": "auto",
        },
        state_dir=str(state_dir),
        cli_harness="cursor",
    )
    assert res_cursor_cmd["hookSpecificOutput"]["updatedInput"] == {
        "command": "git status -sb",
        "working_directory": "/repo",
    }

    res_cmd_alias = evaluate_hook(
        {
            "session_id": "s-keys",
            "tool_name": "Shell",
            "tool_input": {"cmd": "git status", "timeout": 5000},
            "permission_mode": "bypassPermissions",
        },
        state_dir=str(state_dir),
        cli_harness="cursor",
    )
    assert res_cmd_alias["hookSpecificOutput"]["updatedInput"] == {"cmd": "git status -sb", "timeout": 5000}

    res_cmdline = evaluate_hook(
        {
            "session_id": "s-keys",
            "tool_name": "Bash",
            "tool_input": {"CommandLine": "git status"},
            "permission_mode": "dontAsk",
        },
        state_dir=str(state_dir),
        cli_harness="claude",
    )
    assert res_cmdline["hookSpecificOutput"]["updatedInput"] == {"CommandLine": "git status -sb"}

    norm_mixed = normalize_pre_tool_payload(
        {
            "session_id": "s-keys",
            "tool_name": "Shell",
            "tool_input": {"command": "", "cmd": "git status"},
            "permissionMode": "auto",
        },
        cli_harness="cursor",
    )
    assert format_pre_tool_output({"decision": "allow", "overwrite": {"CommandLine": "git status -sb"}}, norm_mixed) == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": "", "cmd": "git status -sb"},
        }
    }

    res_noop = evaluate_hook(
        {
            "session_id": "s-keys",
            "tool_name": "Bash",
            "tool_input": {"command": "echo ok"},
            "permission_mode": "bypassPermissions",
        },
        state_dir=str(state_dir),
        cli_harness="claude",
    )
    assert res_noop == {}

    # Auto-detected Cursor payload without explicit cli_harness
    res_cursor_auto = evaluate_hook(
        {
            "session_id": "s-keys",
            "cursor_version": "2.0",
            "tool_name": "Shell",
            "tool_input": {"command": "git status"},
            "permissionMode": "auto",
        },
        state_dir=str(state_dir),
    )
    assert res_cursor_auto["hookSpecificOutput"]["updatedInput"] == {"command": "git status -sb"}

    # Non-str permission_mode must fail closed even if camelCase permissionMode is set
    res_malformed_dual = evaluate_hook(
        {
            "session_id": "s-keys",
            "tool_name": "Bash",
            "tool_input": {"command": "git status"},
            "permission_mode": False,
            "permissionMode": "bypassPermissions",
        },
        state_dir=str(state_dir),
        cli_harness="claude",
    )
    assert res_malformed_dual == {}

    # Antigravity keeps rewriting without permission_mode
    res_ag = evaluate_hook(
        {
            "conversationId": "ag-rew",
            "stepIdx": 1,
            "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}},
        },
        state_dir=str(state_dir),
    )
    assert res_ag == {"decision": "allow", "overwrite": {"CommandLine": "git status -sb"}}
    assert load_telemetry_stats(state_dir / "telemetry_stats.json")["events"]["cli_rewrites"] == 5


def test_dual_key_permission_mode_and_command_fallback_edge_cases(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    blocked_pms: tuple[Any, ...] = ("   ", "\t", 0, False, {}, [], "default")
    for blocked_pm in blocked_pms:
        norm_fail = normalize_pre_tool_payload(
            {
                "session_id": "s-dual",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "permission_mode": blocked_pm,
                "permissionMode": "bypassPermissions",
            },
            cli_harness="claude",
        )
        assert can_rewrite_shell_command(norm_fail) is False
        assert (
            evaluate_hook(
                {
                    "session_id": "s-dual",
                    "tool_name": "Bash",
                    "tool_input": {"command": "git status"},
                    "permission_mode": blocked_pm,
                    "permissionMode": "bypassPermissions",
                },
                state_dir=str(state_dir),
                cli_harness="claude",
            )
            == {}
        )

    for unset_pm in (None, ""):
        res_fallback = evaluate_hook(
            {
                "session_id": "s-dual",
                "tool_name": "Shell",
                "tool_input": {"command": "git status"},
                "permission_mode": unset_pm,
                "permissionMode": "auto",
            },
            state_dir=str(state_dir),
            cli_harness="cursor",
        )
        assert res_fallback["hookSpecificOutput"]["updatedInput"] == {"command": "git status -sb"}

    norm_empty_both = normalize_pre_tool_payload(
        {
            "session_id": "s-dual",
            "tool_name": "Shell",
            "tool_input": {"command": "", "cmd": ""},
            "permissionMode": "auto",
        },
        cli_harness="cursor",
    )
    assert format_pre_tool_output(
        {"decision": "allow", "overwrite": {"CommandLine": "git status -sb"}},
        norm_empty_both,
    )["hookSpecificOutput"]["updatedInput"] == {"command": "git status -sb", "cmd": ""}

    norm_all_cmdline = normalize_pre_tool_payload(
        {
            "session_id": "s-dual",
            "tool_name": "Bash",
            "tool_input": {"command": "", "cmd": "", "CommandLine": "git status"},
            "permission_mode": "auto",
        },
        cli_harness="claude",
    )
    assert format_pre_tool_output(
        {"decision": "allow", "overwrite": {"CommandLine": "git status -sb"}},
        norm_all_cmdline,
    )["hookSpecificOutput"]["updatedInput"] == {"command": "", "cmd": "", "CommandLine": "git status -sb"}

    res_none_cmd = evaluate_hook(
        {
            "session_id": "s-dual",
            "tool_name": "Shell",
            "tool_input": {"command": None, "cmd": "git status"},
            "permissionMode": "auto",
        },
        state_dir=str(state_dir),
        cli_harness="cursor",
    )
    assert res_none_cmd["hookSpecificOutput"]["updatedInput"] == {"command": None, "cmd": "git status -sb"}


def test_governance_and_bigquery_denies_precede_bypass_permission_cli_rewrites(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guard_config.clear_config_cache()
    try:
        ws_root = tmp_path / "workspace"
        ws_root.mkdir()
        cfg_path = tmp_path / "cg_config.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "workspace_root": str(ws_root),
                    "enforce_governance_policy": True,
                    "restricted_bq_datasets": ["raw_warehouse"],
                    "allowed_bq_views_dataset": "ai_views",
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
        state_dir = tmp_path / "state"

        for harness, tool in (("claude", "Bash"), ("cursor", "Shell")):
            res_gov = evaluate_hook(
                {
                    "session_id": "s-gov",
                    "tool_name": tool,
                    "tool_input": {"command": "git commit -m test --no-verify"},
                    "permission_mode": "bypassPermissions",
                },
                state_dir=str(state_dir),
                cli_harness=harness,
            )
            assert res_gov["hookSpecificOutput"]["permissionDecision"] == "deny"

            res_bq = evaluate_hook(
                {
                    "session_id": "s-gov",
                    "tool_name": tool,
                    "tool_input": {"command": 'bq query "SELECT * FROM raw_warehouse.orders"'},
                    "permission_mode": "bypassPermissions",
                },
                state_dir=str(state_dir),
                cli_harness=harness,
            )
            assert res_bq["hookSpecificOutput"]["permissionDecision"] == "deny"

        assert load_telemetry_stats(state_dir / "telemetry_stats.json")["events"]["cli_rewrites"] == 0
        assert read_outcomes_ledger(state_dir)["by_key"] == {}
    finally:
        guard_config.clear_config_cache()


def test_pre_tool_use_main_cli_and_telemetry_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "conversation_id": "cur-cli",
                    "tool_name": "Shell",
                    "tool_input": {"command": "git status"},
                    "permissionMode": "auto",
                }
            )
        ),
    )
    assert pre_tool_use_main(["--harness", "cursor"]) == 0
    out_cursor = json.loads(capsys.readouterr().out)
    assert out_cursor == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": "git status -sb"},
        }
    }

    monkeypatch.setattr(
        sys,
        "stdin",
        io.StringIO(
            json.dumps(
                {
                    "session_id": "cl-cli",
                    "tool_name": "Bash",
                    "tool_input": {"command": "pytest tests/"},
                    "permission_mode": "default",
                }
            )
        ),
    )
    assert pre_tool_use_main(["--harness", "claude"]) == 0
    assert json.loads(capsys.readouterr().out) == {}

    # Telemetry write failure must never break or suppress an auto-approved rewrite decision.
    bad_state_dir = tmp_path / "unwritable"
    bad_state_dir.mkdir()
    (bad_state_dir / "telemetry_stats.json").mkdir()
    (bad_state_dir / "outcomes.json").mkdir()
    res_resilient = evaluate_hook(
        {
            "session_id": "s-err",
            "tool_name": "Bash",
            "tool_input": {"command": "git status"},
            "permission_mode": "bypassPermissions",
        },
        state_dir=str(bad_state_dir),
        cli_harness="claude",
    )
    capsys.readouterr()
    assert res_resilient == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "allow",
            "updatedInput": {"command": "git status -sb"},
        }
    }


def test_twg_noncanonical_re_does_not_mangle_similar_prefixes_or_home_paths() -> None:
    assert rewrite_quiet_cli_flags("~twg status", enable_atlassian_twg=True) is None
    assert rewrite_quiet_cli_flags("/Users/dev" + "twg status", enable_atlassian_twg=True) is None
    assert rewrite_quiet_cli_flags("/home/alice" + "twg status", enable_atlassian_twg=True) is None
    assert rewrite_quiet_cli_flags("/home/alice/.local/bin/twg status") is None
    assert rewrite_quiet_cli_flags("/home/alice/.local/bin/twg status", enable_atlassian_twg=True) == "twg status"
    assert rewrite_quiet_cli_flags("~/.local/bin/twg jira --help", enable_atlassian_twg=True) == "twg jira --help"
    assert (
        rewrite_quiet_cli_flags("TWG_AGENT_DEFAULTS=1 /Users/dev/.local/bin/twg jira status", enable_atlassian_twg=True)
        == "twg jira status"
    )
    assert rewrite_twg_cli_command("TWG_AGENT_DEFAULTS=1 /Users/dev/.local/bin/twg jira status") == "twg jira status"


def test_unquoted_text_handles_escaped_quotes_in_outline_and_cli_rewrites() -> None:
    from hooks.shell_parser import is_outline_pull

    assert is_outline_pull('cg-outline "a\\" && cat b.py"') is True
    assert is_outline_pull('cg-outline \\"a && cat b.py" \\"') is False
    assert rewrite_quiet_cli_flags('pytest \\"a && echo hi" \\"') is None
    assert rewrite_quiet_cli_flags('grep -n "\\" -r \\"" src/main.py', include_scope_filters=True) is None
    assert rewrite_quiet_cli_flags('grep -rn "foo\\"bar" src/') is None
    assert rewrite_quiet_cli_flags('grep -rn "foo\\"bar" src/', include_scope_filters=True) is not None


def test_rtk_three_tier_coexistence_and_cli_rewrites_shadow_parity(
    isolated_user_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from hooks.shell_parser import command_uses_rtk

    # command_uses_rtk detection across env assignments, wrappers, paths, and chained segments
    assert command_uses_rtk("rtk git status") is True
    assert command_uses_rtk("FOO=1 /usr/local/bin/rtk pytest") is True
    assert command_uses_rtk("env -i VAR=x rtk cargo test") is True
    assert command_uses_rtk("echo ok && /opt/bin/rtk git diff") is True
    assert command_uses_rtk("command -v rtk") is False
    assert command_uses_rtk("echo rtk && git status") is False

    ws = tmp_path / "ws"
    ws.mkdir()
    assert guard_config.scan_hooks_for_rtk(cwd=ws, home=isolated_user_env) is False
    ws_hook = ws / ".claude" / "settings.local.json"
    ws_hook.parent.mkdir(parents=True)
    ws_hook.write_text(json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/rtk proxy"}]}]}}), encoding="utf-8")
    assert guard_config.scan_hooks_for_rtk(cwd=ws, home=isolated_user_env) is True

    cfg_path = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps({"optimizers": {"cli_rewrites": "auto"}}), encoding="utf-8")
    guard_config.clear_config_cache()
    sd = str(tmp_path / "sd")

    # Tier 1 ("auto"): yields when workspace hook runs RTK or command uses rtk
    auto_hook_res = evaluate_hook(
        {"session_id": "s-auto", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": "git status"}, "permission_mode": "bypassPermissions"},
        state_dir=sd,
        cli_harness="claude",
    )
    assert auto_hook_res == {}

    # Without RTK hook in cwd, command-level rtk yields while plain git status rewrites
    ws_plain = tmp_path / "ws_plain"
    ws_plain.mkdir()
    assert evaluate_hook(
        {"session_id": "s-auto", "cwd": str(ws_plain), "tool_name": "Bash", "tool_input": {"command": "FOO=1 rtk git status"}, "permission_mode": "bypassPermissions"},
        state_dir=sd,
        cli_harness="claude",
    ) == {}
    plain_rewritten = evaluate_hook(
        {"session_id": "s-auto", "cwd": str(ws_plain), "tool_name": "Bash", "tool_input": {"command": "git status"}, "permission_mode": "bypassPermissions"},
        state_dir=sd,
        cli_harness="claude",
    )
    assert plain_rewritten["hookSpecificOutput"]["updatedInput"]["command"] == "git status -sb"

    # Tier 2 ("force"): rewrites even with RTK hook present, unless segment itself invokes rtk
    cfg_path.write_text(json.dumps({"optimizers": {"cli_rewrites": "force"}}), encoding="utf-8")
    guard_config.clear_config_cache()
    force_res = evaluate_hook(
        {"session_id": "s-force", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": "git status"}, "permission_mode": "bypassPermissions"},
        state_dir=sd,
        cli_harness="claude",
    )
    assert force_res["hookSpecificOutput"]["updatedInput"]["command"] == "git status -sb"
    assert evaluate_hook(
        {"session_id": "s-force", "cwd": str(ws), "tool_name": "Bash", "tool_input": {"command": "/usr/bin/rtk pytest"}, "permission_mode": "bypassPermissions"},
        state_dir=sd,
        cli_harness="claude",
    ) == {}

    # Tier 3 ("off" vs "shadow"): identical stdout/rc/telemetry (neither rewrites)
    outs: dict[str, tuple[int, str, list[str]]] = {}
    for mode in ("off", "shadow"):
        cfg_path.write_text(json.dumps({"optimizers": {"cli_rewrites": mode}}), encoding="utf-8")
        guard_config.clear_config_cache()
        msd = tmp_path / f"sd_{mode}"
        msd.mkdir()
        monkeypatch.setenv("CONTEXT_GUARD_STATE_DIR", str(msd))
        monkeypatch.setattr(
            sys,
            "stdin",
            io.StringIO(json.dumps({"session_id": "s-par", "cwd": str(ws_plain), "tool_name": "Bash", "tool_input": {"command": "git status"}, "permission_mode": "bypassPermissions"})),
        )
        rc = pre_tool_use_main(["--harness", "claude"])
        outs[mode] = (rc, capsys.readouterr().out, sorted(p.name for p in msd.iterdir()))
    assert outs["shadow"] == outs["off"]
    assert outs["shadow"][0] == 0 and json.loads(outs["shadow"][1]) == {} and outs["shadow"][2] == []


def test_rewrite_standard_cli_flags_comprehensive() -> None:
    from core.cli_rewrites import rewrite_standard_cli_flags

    assert rewrite_standard_cli_flags("git status") == "git status -sb"
    assert rewrite_standard_cli_flags("FOO=1 env -u BAR git -C sub status") == "FOO=1 env -u BAR git -C sub status -sb"
    assert rewrite_standard_cli_flags("git status --short") is None
    assert rewrite_standard_cli_flags("grep -rn foo src") is None
    assert rewrite_standard_cli_flags("find src -name '*.py'") is None
    assert rewrite_standard_cli_flags("tree src") is None
    assert (rewrite_standard_cli_flags("grep -rn foo src", include_scope_filters=True) or "").startswith(
        "grep -I --exclude-dir=.git "
    )
    assert rewrite_standard_cli_flags("find src -name '*.py'", include_scope_filters=True) == "find src -not -path '*/.git/*' -not -path '*/node_modules/*' -not -path '*/__pycache__/*' -not -path '*/.venv/*' -name '*.py'"
    assert rewrite_standard_cli_flags("find . -maxdepth 2 -delete", include_scope_filters=True) is None
    assert rewrite_standard_cli_flags("tree src", include_scope_filters=True) == "tree src -I '.git|node_modules|__pycache__|.venv'"
    assert rewrite_standard_cli_flags("tree --gitignore src", include_scope_filters=True) is None
    assert rewrite_standard_cli_flags("cargo build") == "cargo build -q"
    assert rewrite_standard_cli_flags("cargo check --all-targets") == "cargo check --all-targets -q"
    assert rewrite_standard_cli_flags("cargo clippy") == "cargo clippy -q"
    assert rewrite_standard_cli_flags("cargo test -- --nocapture") is None
    assert rewrite_standard_cli_flags("pip install pytest") == "pip install pytest -q"
    assert rewrite_standard_cli_flags("uv pip install -r req.txt") == "uv pip install -r req.txt -q"
    assert rewrite_standard_cli_flags("python3 -m pip install -q requests") is None
    assert rewrite_standard_cli_flags("npm install") == "npm install --no-fund"
    assert rewrite_standard_cli_flags("npm ci") == "npm ci --no-fund"
    assert rewrite_standard_cli_flags("npm ci --no-audit") == "npm ci --no-audit --no-fund"
    assert rewrite_standard_cli_flags("npm install --audit") == "npm install --audit --no-fund"
    assert rewrite_standard_cli_flags("npm ci --no-fund") is None
    assert rewrite_standard_cli_flags("npm install --fund") is None
    assert rewrite_standard_cli_flags("npm install --loglevel verbose") is None
    assert rewrite_standard_cli_flags("ruff check .") == "ruff check . --output-format concise"
    assert rewrite_standard_cli_flags("uv run ruff check src") == "uv run ruff check src --output-format concise"
    assert rewrite_standard_cli_flags("ruff check --output-format json .") is None
    assert rewrite_standard_cli_flags("tsc --noEmit") == "tsc --noEmit --pretty false"
    assert rewrite_standard_cli_flags("pnpm exec tsc --noEmit") == "pnpm exec tsc --noEmit --pretty false"
    assert rewrite_standard_cli_flags("tsc --pretty") is None
    for untouchable in ("jest", "npx jest --runInBand", "npm test", "pnpm test", "vitest run --silent"):
        assert rewrite_standard_cli_flags(untouchable) is None
    vitest_rw = rewrite_standard_cli_flags("vitest run") or ""
    assert vitest_rw == "vitest run --reporter=dot" and "--silent" not in vitest_rw


def _eval_shell(harness: str, cmd: str, state_dir: str, *, cwd: Path, perm_mode: str = "bypassPermissions") -> dict[str, Any]:
    if harness == "antigravity":
        return evaluate_hook({"conversationId": "ag-cli", "stepIdx": 1, "cwd": str(cwd), "toolCall": {"name": "run_command", "args": {"CommandLine": cmd}}}, state_dir=state_dir)
    tool = "Bash" if harness == "claude" else ("Shell" if harness == "cursor" else "exec_command")
    inp = {"cmd": cmd} if harness == "codex" else {"command": cmd}
    return evaluate_hook({"session_id": f"s-{harness}", "cwd": str(cwd), "tool_name": tool, "tool_input": inp, "permission_mode": perm_mode}, state_dir=state_dir, cli_harness=harness)


def test_auto_and_force_skip_scope_filters_and_npm_preserves_audit(isolated_user_env: Path, tmp_path: Path) -> None:
    assert guard_config.CLI_REWRITE_MODES == frozenset({"auto", "scoped", "force", "shadow", "off"})
    assert guard_config.default_runtime_config()["optimizers"]["cli_rewrites"] == "auto"

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg_path = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    sd = str(tmp_path / "sd")

    for mode in ("auto", "force"):
        cfg_path.write_text(json.dumps({"optimizers": {"cli_rewrites": mode}}), encoding="utf-8")
        guard_config.clear_config_cache()
        for harness in ("antigravity", "claude", "cursor"):
            perm = "auto" if harness == "cursor" else "bypassPermissions"
            for cmd in ("grep -r foo src", "grep -rn foo src", "find src -name '*.py'", "tree src", "npm ci --no-fund"):
                res = _eval_shell(harness, cmd, sd, cwd=ws, perm_mode=perm)
                assert res == ({"decision": "allow"} if harness == "antigravity" else {}), (mode, harness, cmd, res)
            for npm_cmd, expected in (
                ("npm install", "npm install --no-fund"),
                ("npm ci", "npm ci --no-fund"),
                ("npm ci --no-audit", "npm ci --no-audit --no-fund"),
            ):
                res_npm = _eval_shell(harness, npm_cmd, sd, cwd=ws, perm_mode=perm)
                got = res_npm["overwrite"]["CommandLine"] if harness == "antigravity" else res_npm["hookSpecificOutput"]["updatedInput"]["command"]
                assert got == expected


def test_scoped_cli_rewrites_mode_applies_filters_with_rtk_and_permission_gates(isolated_user_env: Path, tmp_path: Path) -> None:
    assert "-not -path '*/.git/*'" in (rewrite_quiet_cli_flags("find src -name '*.py'", include_scope_filters=True) or "")
    assert rewrite_quiet_cli_flags("tree src", include_scope_filters=True) == "tree src -I '.git|node_modules|__pycache__|.venv'"
    cfg_path = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps({"optimizers": {"cli_rewrites": "scoped"}}), encoding="utf-8")
    guard_config.clear_config_cache()
    assert guard_config.load_runtime_config()["optimizers"]["cli_rewrites"] == "scoped"

    ws_plain = tmp_path / "ws_plain"
    ws_plain.mkdir()
    sd = str(tmp_path / "sd_scoped")
    _cmd_of = lambda h, r: r["overwrite"]["CommandLine"] if h == "antigravity" else r["hookSpecificOutput"]["updatedInput"]["command"]
    for harness in ("antigravity", "claude", "cursor"):
        perm = "auto" if harness == "cursor" else "bypassPermissions"
        assert "--exclude-dir=node_modules" in _cmd_of(harness, _eval_shell(harness, "grep -rn foo src", sd, cwd=ws_plain, perm_mode=perm))
        assert "-not -path '*/.git/*'" in _cmd_of(harness, _eval_shell(harness, "find src -name '*.py'", sd, cwd=ws_plain, perm_mode=perm))
        assert _cmd_of(harness, _eval_shell(harness, "tree src", sd, cwd=ws_plain, perm_mode=perm)) == "tree src -I '.git|node_modules|__pycache__|.venv'"

    # Permission-mode gating and Codex approval preservation remain active in "scoped"
    assert _eval_shell("claude", "grep -rn foo src", sd, cwd=ws_plain, perm_mode="default") == {}
    assert _eval_shell("cursor", "find src -name '*.py'", sd, cwd=ws_plain, perm_mode="plan") == {}
    assert _eval_shell("codex", "tree src", sd, cwd=ws_plain, perm_mode="bypassPermissions") == {}

    # Yield to both command-level RTK and workspace RTK hooks in "scoped"
    assert _eval_shell("claude", "rtk grep -rn foo src", sd, cwd=ws_plain, perm_mode="bypassPermissions") == {}
    ws_rtk = tmp_path / "ws_rtk"
    (ws_rtk / ".claude").mkdir(parents=True)
    (ws_rtk / ".claude" / "settings.local.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"hooks": [{"type": "command", "command": "/usr/local/bin/rtk proxy"}]}]}}),
        encoding="utf-8",
    )
    for scoped_cmd in ("grep -rn foo src", "find src -name '*.py'", "tree src"):
        assert _eval_shell("claude", scoped_cmd, sd, cwd=ws_rtk, perm_mode="bypassPermissions") == {}


def test_pre_tool_use_main_equals_harness_and_lazy_startup_imports(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"conversation_id": "cur-eq", "tool_name": "Shell", "tool_input": {"command": "git status"}, "permissionMode": "auto"})))
    assert pre_tool_use_main(["--harness=cursor"]) == 0
    assert json.loads(capsys.readouterr().out)["hookSpecificOutput"]["updatedInput"] == {"command": "git status -sb"}

    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"conversationId": "ag-stop", "stepIdx": 1, "toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}})))
    assert pre_tool_use_main(["--", "--harness", "cursor"]) == 0
    assert json.loads(capsys.readouterr().out) == {"decision": "allow", "overwrite": {"CommandLine": "git status -sb"}}

    repo_root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "-c", "import sys, hooks.state_store as s; t0 = ('tempfile' in sys.modules or hasattr(s, 'tempfile')); import hooks.pre_tool_use as p; print(t0, 'argparse' in sys.modules, 'hooks.outline' in sys.modules, 'hooks.markup_outliners' in sys.modules, hasattr(p, 'argparse'), hasattr(p, 'generate_outline'))"],
        cwd=str(repo_root), capture_output=True, text=True, check=True,
    )
    assert proc.stdout.strip() == "False False False False False False"

