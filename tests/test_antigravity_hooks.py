"""Tests for Antigravity SessionStart, R1 compaction/cold-cache, R2 gate, PostToolUse.result/overwriteResult, and lastUserInput."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from core.cold_cache import parse_iso_ts
from core.concise_rules import RULES_SENTINEL, RULES_TEXT, arm_for
from core.contracts import SpoolDecision
from hooks import config, pre_invocation, pre_tool_use
from hooks.harness_adapter import format_post_tool_spool_response, normalize_pre_tool_payload
from hooks.post_tool_use import ShellCall, handle_post_tool_use, normalise_payload
from hooks.telemetry import load_telemetry_stats
from integrations.antigravity import (
    extract_ag_command_body,
    extract_antigravity_step_output_ref,
    has_concise_rules_sentinel,
    is_antigravity_async_launch,
    is_antigravity_subagent_payload,
    is_antigravity_truncated_output,
    parse_antigravity_shell_result,
)
from spool.classifier import prepare_post_tool_spool_candidate
from spool.store import resolve_spool_dir, slice_spool, spool_post_tool_output
from tests.harness_payload_fixtures import ag_post_shell_payload, ag_pre_read_payload, ag_pre_shell_payload

ROOT = Path(__file__).resolve().parent.parent
RULES_ID = next(f"ag-s{i}" for i in range(200) if arm_for(f"ag-s{i}") == "rules")
CONTROL_ID = next(f"ag-s{i}" for i in range(200) if arm_for(f"ag-s{i}") == "control")


def _write_cfg(home_dir: Path, payload: dict[str, Any]) -> Path:
    cfg_path = home_dir / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text(json.dumps(payload), encoding="utf-8")
    config.clear_config_cache()
    return cfg_path


def test_r2_invoke_subagent_downtier_and_mixed_batch(isolated_user_env: Path, tmp_path: Path) -> None:
    import re
    from hooks.outcomes import ledger_path_for, open_outcome_window
    from hooks.state_store import state_file_in

    hooks_doc = json.loads((ROOT / "hooks.json").read_text(encoding="utf-8"))["context-guard"]
    assert re.search(hooks_doc["PreToolUse"][0]["matcher"], "invoke_subagent")
    assert "SessionStart" in hooks_doc
    assert hooks_doc["SessionStart"][0]["command"] == "python3 ./hooks/pre_invocation.py --harness antigravity --event SessionStart"

    sd = tmp_path / "r2_sd"
    sd.mkdir()
    _write_cfg(isolated_user_env, {})

    def _call(args: dict[str, Any], *, step: int = 1) -> dict[str, Any]:
        return pre_tool_use.evaluate_hook(
            {"conversationId": "c-r2", "stepIdx": step, "toolCall": {"name": "invoke_subagent", "args": args}},
            state_dir=str(sd),
        )

    assert _call({"TypeName": "research", "Role": "Researcher", "Prompt": "check"}) == {
        "decision": "allow",
        "overwrite": {"Model": "flash"},
    }
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p", "Model": "pro"}) == {"decision": "allow"}
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p", "Model": "inherit"}) == {"decision": "allow"}
    assert _call({"TypeName": "self", "Role": "Peer", "Prompt": "p"}) == {"decision": "allow"}

    mixed_in = [
        {"TypeName": "research", "Role": "R1", "Prompt": "scan repo"},
        {"TypeName": "research", "Role": "R2", "Prompt": "deep", "Model": "pro"},
        {"TypeName": "research", "Role": "R3", "Prompt": "keep", "Model": "inherit"},
        {"TypeName": "self", "Role": "S1", "Prompt": "clone"},
        {"TypeName": "browser", "Role": "B1", "Prompt": "open page"},
    ]
    assert _call({"Subagents": mixed_in}) == {
        "decision": "allow",
        "overwrite": {
            "Subagents": [
                {"TypeName": "research", "Role": "R1", "Prompt": "scan repo", "Model": "flash"},
                {"TypeName": "research", "Role": "R2", "Prompt": "deep", "Model": "pro"},
                {"TypeName": "research", "Role": "R3", "Prompt": "keep", "Model": "inherit"},
                {"TypeName": "self", "Role": "S1", "Prompt": "clone"},
                {"TypeName": "browser", "Role": "B1", "Prompt": "open page"},
            ]
        },
    }

    # Down-tier only: state file / transcript indicating Hydrogen Medium/Low or Flash Lite stays "inherit"
    for light_mod in ("gemini-4-hydrogen-medium", "gemini4hydrogenmedium", "gemini-4-hydrogen-low", "gemini-3.5-flash-lite"):
        state_file_in(sd).write_text(
            json.dumps({"files": {}, "transcript_cursor": {"latest_model": light_mod}, "model": light_mod}),
            encoding="utf-8",
        )
        assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}) == {"decision": "allow"}

    tr_dir = sd / ".system_generated" / "logs"
    tr_dir.mkdir(parents=True, exist_ok=True)
    tr_file = tr_dir / "transcript.jsonl"
    for heavy_mod in ("gemini-4-carbon-high", "gemini-4-neon-medium", "gemini-4-hydrogen-xhigh", "gemini-4-hydrogen-high"):
        tr_file.write_text(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "model": heavy_mod}) + "\n", encoding="utf-8")
        assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}) == {
            "decision": "allow",
            "overwrite": {"Model": "flash"},
        }

    # subagent_model config modes: flash_lite, off, and invalid validation
    _write_cfg(isolated_user_env, {"optimizers": {"subagent_model": "flash_lite"}})
    tr_file.write_text(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-4-hydrogen-medium"}) + "\n", encoding="utf-8")
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}) == {
        "decision": "allow",
        "overwrite": {"Model": "flash_lite"},
    }
    tr_file.write_text(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-3.5-flash-lite"}) + "\n", encoding="utf-8")
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}) == {"decision": "allow"}

    _write_cfg(isolated_user_env, {"optimizers": {"subagent_model": "off"}})
    tr_file.write_text(json.dumps({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-4-carbon-high"}) + "\n", encoding="utf-8")
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}) == {"decision": "allow"}

    _write_cfg(isolated_user_env, {"optimizers": {"subagent_model": "invalid_tier"}})
    assert config.load_runtime_config()["config_error"] == "invalid 'optimizers.subagent_model'"

    # Outcome window closing still executes on invoke_subagent step
    _write_cfg(isolated_user_env, {})
    open_outcome_window("antigravity", "gemini-4-carbon-high", "outline", "c-r2", str(tmp_path / "f.py"), 1, regret_window_steps=1, ledger_path=ledger_path_for(str(sd)))
    assert _call({"TypeName": "research", "Role": "R", "Prompt": "p"}, step=4) == {
        "decision": "allow",
        "overwrite": {"Model": "flash"},
    }
    lp = ledger_path_for(str(sd))
    assert lp is not None and json.loads(lp.read_text(encoding="utf-8")).get("sessions", {}) == {}


def test_antigravity_cold_cache_6m_and_70k_in_pre_invocation(tmp_path: Path) -> None:
    sd, tr = tmp_path / "cold_sd", tmp_path / "transcript.jsonl"
    sd.mkdir()
    tr.write_text(
        json.dumps(
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-12-13T10:00:00Z",
                "input_tokens": 50_000,
                "cache_read_tokens": 25_000,
                "model": "gemini-3-pro",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    base_ts = parse_iso_ts("2026-12-13T10:00:00Z") or 0.0
    res_5m = pre_invocation.handle_pre_invocation(
        {"conversationId": "c-cold", "initialNumSteps": 2, "transcriptPath": str(tr)},
        state_dir=str(sd),
        now=base_ts + 300.0,
    )
    assert res_5m == {}

    res_6m = pre_invocation.handle_pre_invocation(
        {"conversationId": "c-cold", "initialNumSteps": 3, "transcriptPath": str(tr)},
        state_dir=str(sd),
        now=base_ts + 370.0,
    )
    assert "injectSteps" in res_6m
    assert "CONTEXT-GUARD COLD CACHE" in res_6m["injectSteps"][0]["ephemeralMessage"]


def test_antigravity_shell_result_parser_and_step_ref_helpers() -> None:
    assert parse_antigravity_shell_result("", None, from_result=True) == ("", "ok")
    assert parse_antigravity_shell_result("Command exited with code 0.", None, from_result=True) == ("", "ok")
    assert parse_antigravity_shell_result("Command exited with code 0.\n\nCommand output:\nok\n", None, from_result=True) == ("ok\n", "ok")
    assert parse_antigravity_shell_result("Command exited with code 2.\n\nCommand output:\nerr\n", None, from_result=True)[1] == "fail"
    assert parse_antigravity_shell_result("Exited with code -1\nbad", None, from_result=True)[1] == "fail"
    assert parse_antigravity_shell_result("", "boom", from_result=True) == ("boom", "fail")
    async_txt = "Tool is running as a background task with task id: task-9"
    assert is_antigravity_async_launch(async_txt) is True
    assert parse_antigravity_shell_result(async_txt, None, from_result=True) == (async_txt, "ok")
    trunc_txt = "The tool's output was truncated due to being too long. You can find the full output in a file at file:///tmp/ws/.system_generated/steps/12/output.txt."
    assert is_antigravity_truncated_output(trunc_txt) is True
    assert extract_antigravity_step_output_ref(trunc_txt) == ("/tmp/ws/.system_generated/steps/12/output.txt", 12)
    assert extract_ag_command_body("Created At: x\nCommand exited with code 0.\n\nCommand output:\nbody") == "body"


def test_antigravity_post_tool_use_result_and_overwrite_result_spooling(
    isolated_user_env: Path, tmp_path: Path
) -> None:
    _write_cfg(isolated_user_env, {"optimizers": {"output_spool": "active", "cli_rewrites": "off"}})
    ws = tmp_path / "repo"
    ws.mkdir()
    sd = tmp_path / "ag_sd"
    sd.mkdir()
    stats = sd / "telemetry_stats.json"

    # Empty result string -> ok, 0 tokens, not unknown/unparsed
    empty_pl = ag_post_shell_payload("true", result="", cwd=ws, workspace_paths=[str(ws)])
    assert normalise_payload("antigravity", empty_pl) == ShellCall("true", "", "ok")
    assert handle_post_tool_use("antigravity", empty_pl, stats_path=stats, state_dir=str(sd)) == {}

    # Async launch notice -> ok, never spooled even if >12KB
    big_async = "Tool is running as a background task with task id: t-1\n" + ("pad " * 4000)
    assert prepare_post_tool_spool_candidate("antigravity", ag_post_shell_payload("sleep 9", result=big_async, cwd=ws)) is None
    assert handle_post_tool_use("antigravity", ag_post_shell_payload("sleep 9", result=big_async, cwd=ws, workspace_paths=[str(ws)]), stats_path=stats, state_dir=str(sd)) == {}

    # Already-truncated output.txt pointer -> ok, never re-spooled
    big_trunc = (
        "The tool's output was truncated due to being too long. "
        "You can find the full output in a file at file:///tmp/conv/.system_generated/steps/7/output.txt.\n"
        + ("line\n" * 3000)
    )
    assert prepare_post_tool_spool_candidate("antigravity", ag_post_shell_payload("cat big", result=big_trunc, cwd=ws)) is None

    # Non-zero exit code -> fail, never spooled
    big_fail = "Command exited with code 1.\n\nCommand output:\n" + ("ERR\n" * 4000)
    assert prepare_post_tool_spool_candidate("antigravity", ag_post_shell_payload("pytest", result=big_fail, cwd=ws)) is None

    # Sync full > 12KB -> spooled via overwriteResult and recoverable via slice_spool
    big_out = "\n".join(f"row {i}: {'x' * 70}" for i in range(260))
    sync_pl = ag_post_shell_payload("pytest", result=big_out, call_id="ag_big_1", step_idx=3, cwd=ws, workspace_paths=[str(ws)])
    resp = handle_post_tool_use("antigravity", sync_pl, stats_path=stats, state_dir=str(sd))
    assert "overwriteResult" in resp and "CONTEXT-GUARD OUTPUT SPOOL:" in resp["overwriteResult"]
    sid_line = resp["overwriteResult"].splitlines()[0]
    sid = sid_line.split("CONTEXT-GUARD OUTPUT SPOOL: ")[1].split(" |")[0]
    recovered = slice_spool(sid, start_line=1, limit=300, workspace_root=ws, spool_dir=resolve_spool_dir(str(sd)))
    assert recovered["ok"] is True and recovered["returned_lines"] == 260

    # MCP call_mcp_tool dict/content formatting emits overwriteResult JSON string
    assert format_post_tool_spool_response("antigravity", SpoolDecision("antigravity", "sum", "str", {})) == {"overwriteResult": "sum"}
    dict_resp = format_post_tool_spool_response("antigravity", SpoolDecision("antigravity", {"output": "sum"}, "output", {}))
    assert json.loads(dict_resp["overwriteResult"]) == {"output": "sum"}

    # Fallback to spool_post_tool_output directly on Antigravity call_mcp_tool
    mcp_pl = {
        "conversationId": "conv-ag-01",
        "stepIdx": 4,
        "toolCall": {"id": "ag_mcp_1", "name": "call_mcp_tool", "args": {"ServerName": "s", "ToolName": "t"}},
        "result": big_out,
        "workspacePaths": [str(ws)],
    }
    dec_mcp, meta_mcp = spool_post_tool_output("antigravity", mcp_pl, mode="active", session_id="conv-ag-01", call_id="ag_mcp_1", spool_dir=sd / "spool")
    assert dec_mcp is not None and meta_mcp is not None
    assert "overwriteResult" in format_post_tool_spool_response("antigravity", dec_mcp)

    st = load_telemetry_stats(stats)["shell_output"]
    assert st["unparsed"] == 0
    assert st["harnesses"]["antigravity"]["other"]["ok"] == 2
    assert st["harnesses"]["antigravity"]["test"]["ok"] == 1


def test_last_user_input_controls_git_diff_and_log_rewrites(tmp_path: Path) -> None:
    assert normalize_pre_tool_payload(ag_pre_read_payload("a.py", last_user_input="read a")).last_user_input == "read a"
    assert normalize_pre_tool_payload(ag_pre_shell_payload("git diff HEAD~1")).last_user_input == ""

    sd = tmp_path / "lui_sd"
    sd.mkdir()
    r_stat = pre_tool_use.evaluate_hook(
        ag_pre_shell_payload("git diff HEAD~1", step_idx=1, last_user_input="summarize recent changes"),
        state_dir=str(sd),
    )
    assert r_stat == {"decision": "allow", "overwrite": {"CommandLine": "git diff HEAD~1 --stat"}}

    r_full = pre_tool_use.evaluate_hook(
        ag_pre_shell_payload("git diff HEAD~1", step_idx=2, last_user_input="show full diff please"),
        state_dir=str(sd),
    )
    assert r_full == {"decision": "allow"}

    r_pl_log = pre_tool_use.evaluate_hook(
        ag_pre_shell_payload("git log", step_idx=3, last_user_input="pokaż pełny log commitów"),
        state_dir=str(sd),
    )
    assert r_pl_log == {"decision": "allow"}


def test_antigravity_session_start_single_injection_and_guards(
    isolated_user_env: Path, tmp_path: Path
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    sd = tmp_path / "ss_sd"
    sd.mkdir()
    tr = tmp_path / "transcript.jsonl"
    tr.write_text("", encoding="utf-8")

    # 1. Off mode -> {}
    assert pre_invocation.handle_antigravity_session_start(
        {"conversationId": RULES_ID, "workspacePaths": [str(ws)], "transcriptPath": str(tr)},
        {"concise_rules": "off"},
        state_dir=str(sd),
        home=isolated_user_env,
    ) == {}

    # 2. File mode fresh -> injects once, second call dedupes via state_dir sentinel
    expected = {"injectSteps": [{"systemMessage": {"systemMessage": RULES_TEXT}}]}
    pl_file = {"conversationId": "conv-file-1", "workspacePaths": [str(ws)], "transcriptPath": str(tr)}
    assert pre_invocation.handle_antigravity_session_start(pl_file, {"concise_rules": "file"}, state_dir=str(sd), home=isolated_user_env) == expected
    assert pre_invocation.handle_antigravity_session_start(pl_file, {"concise_rules": "file"}, state_dir=str(sd), home=isolated_user_env) == {}

    # 3. Subagent skip in file mode when rootConversationId != conversationId
    sub_pl = {"conversationId": "sub-1", "rootConversationId": "root-1", "workspacePaths": [str(ws)]}
    assert is_antigravity_subagent_payload(sub_pl) is True
    assert pre_invocation.handle_antigravity_session_start(sub_pl, {"concise_rules": "file"}, state_dir=str(tmp_path / "sd_sub"), home=isolated_user_env) == {}

    # 4. Instruction file sentinel (~/.gemini/GEMINI.md or workspace AGENTS.md) suppresses injection
    gemini_md = isolated_user_env / ".gemini" / "GEMINI.md"
    gemini_md.parent.mkdir(parents=True, exist_ok=True)
    gemini_md.write_text(f"# Global\n{RULES_SENTINEL}\n", encoding="utf-8")
    assert has_concise_rules_sentinel({"workspacePaths": [str(ws)]}, home=isolated_user_env) is True
    assert pre_invocation.handle_antigravity_session_start({"conversationId": "conv-gem"}, {"concise_rules": "file"}, state_dir=str(tmp_path / "sd_gem"), home=isolated_user_env) == {}
    gemini_md.unlink()

    ws_agents = ws / ".agents" / "AGENTS.md"
    ws_agents.parent.mkdir(parents=True, exist_ok=True)
    ws_agents.write_text(f"{RULES_SENTINEL}\n", encoding="utf-8")
    assert has_concise_rules_sentinel({"workspacePaths": [str(ws)]}, home=isolated_user_env) is True
    ws_agents.unlink()

    # 5. transcriptPath sentinel suppresses injection
    tr.write_text(json.dumps({"type": "SYSTEM_MESSAGE", "content": RULES_TEXT}) + "\n", encoding="utf-8")
    assert has_concise_rules_sentinel({"workspacePaths": [str(ws)], "transcriptPath": str(tr)}, home=isolated_user_env) is True
    assert pre_invocation.handle_antigravity_session_start({"conversationId": "conv-tr", "workspacePaths": [str(ws)], "transcriptPath": str(tr)}, {"concise_rules": "file"}, state_dir=str(tmp_path / "sd_tr"), home=isolated_user_env) == {}

    # 6. ab mode rules vs control + CLI subprocess entrypoint
    tr_clean = tmp_path / "tr_clean.jsonl"
    tr_clean.write_text("", encoding="utf-8")
    cfg_path = _write_cfg(isolated_user_env, {"concise_rules": "ab"})
    script = ROOT / "hooks" / "pre_invocation.py"
    env = {"PATH": str(Path(sys.executable).parent) + ":/usr/bin:/bin", "HOME": str(isolated_user_env), "USERPROFILE": str(isolated_user_env), "CONTEXT_GUARD_CONFIG_PATH": str(cfg_path)}
    env.update({k: os.environ[k] for k in ("SYSTEMROOT",) if k in os.environ})  # Windows: Python 3.9 cannot seed its hash without it
    art_dir = tmp_path / "cli_art"
    art_dir.mkdir()
    p_rules = subprocess.run(
        [sys.executable, str(script), "--harness", "antigravity", "--event", "SessionStart"],
        input=json.dumps({"conversationId": RULES_ID, "artifactDirectoryPath": str(art_dir), "workspacePaths": [str(ws)], "transcriptPath": str(tr_clean)}),
        text=True, capture_output=True, env=env, check=False,
    )
    assert p_rules.returncode == 0
    assert json.loads(p_rules.stdout) == expected

    p_rules_2 = subprocess.run(
        [sys.executable, str(script), "--harness", "antigravity", "--event", "SessionStart"],
        input=json.dumps({"conversationId": RULES_ID, "artifactDirectoryPath": str(art_dir), "workspacePaths": [str(ws)], "transcriptPath": str(tr_clean)}),
        text=True, capture_output=True, env=env, check=False,
    )
    assert p_rules_2.returncode == 0
    assert json.loads(p_rules_2.stdout) == {}

    p_ctrl = subprocess.run(
        [sys.executable, str(script), "--harness", "antigravity", "--event", "SessionStart"],
        input=json.dumps({"conversationId": CONTROL_ID, "artifactDirectoryPath": str(tmp_path / "cli_ctrl"), "workspacePaths": [str(ws)], "transcriptPath": str(tr_clean)}),
        text=True, capture_output=True, env=env, check=False,
    )
    assert p_ctrl.returncode == 0
    assert json.loads(p_ctrl.stdout) == {}
