"""Tests for Evidence Engine live pilot readiness, verified gate persistence, and persisted governor gating."""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
from typing import Any

import pytest

from bin import cg, cg_eval
from core import platform_io
from evidence import pilot_runner
from evidence.pilot_runner import (
    check_pilot_readiness,
    default_evidence_gate_path,
    save_verified_evidence_gate,
)
from evidence.runner import evaluate_campaign_runs, run_offline_evidence_replay
from hooks import config as hooks_config
from policies import governor as policies_governor
from policies.governor import (
    DEFAULT_EVIDENCE_GATE_FILENAME,
    apply_runtime_governor,
    evaluate_governor,
    record_governor_signal,
)

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def _manifest_version() -> str:
    return str(json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))["version"])


def _build_verified_runs(
    ws_root: Path,
    *,
    tier: str = "small_live_pilot",
    harness_id: str = "claude",
    passed: bool = True,
    shared_ws: bool = False,
) -> list[dict[str, Any]]:
    tasks = 6 if tier == "small_live_pilot" else 12
    arms = ("baseline", "context_guard") if tier == "small_live_pilot" else ("baseline", "context_guard", "context_guard_rtk")
    repeats = 3 if tier == "small_live_pilot" else 2
    ver = _manifest_version()
    shared_dir = ws_root / "shared_ws"
    if shared_ws:
        shared_dir.mkdir(parents=True, exist_ok=True)
    runs: list[dict[str, Any]] = []
    for idx, arm, rep in itertools.product(range(1, tasks + 1), arms, range(repeats)):
        tid = f"task_{idx:02d}"
        ws = shared_dir if shared_ws else (ws_root / f"{harness_id}_{arm}_{tid}_r{rep}")
        ws.mkdir(parents=True, exist_ok=True)
        runs.append({
            "run_id": f"{harness_id}_{arm}_{tid}_r{rep}",
            "task_id": tid,
            "pass_criterion_id": f"criterion_{idx:02d}",
            "arm": arm,
            "repeat_idx": rep,
            "harness_id": harness_id,
            "harness": harness_id,
            "harness_build_id": "2.1.300" if harness_id != "cursor" else "1.2.3",
            "model_id": "claude-sonnet-4-6",
            "context_guard_version": ver,
            "workspace_id": "ws_shared" if shared_ws else f"ws_{harness_id}_{arm}_{tid}_r{rep}",
            "isolated_workspace": str(ws),
            "budget": {"max_turns": 20, "timeout_s": 300.0, "max_cost_usd": 2.0},
            "outcome_class": "passed" if passed else "failed_attempt",
            "passed": passed,
            "turns": 2 if arm != "baseline" else 4,
            "latency_ms": 600.0 if arm != "baseline" else 900.0,
            "cost_usd": 0.04 if arm != "baseline" else 0.08,
            "fresh_input_tokens": 900,
            "output_tokens": 200,
            "cache_read_tokens": None if harness_id == "cursor" else 3500,
            "cache_write_tokens": None if harness_id == "cursor" else 400,
            "ttl_cache_misses": 0,
            "reliability_failures": 0,
        })
    return runs


def _make_verified_report(ws_root: Path, *, tier: str = "small_live_pilot", harness_id: str = "claude") -> dict[str, Any]:
    runs = _build_verified_runs(ws_root, tier=tier, harness_id=harness_id)
    return dict(
        evaluate_campaign_runs(
            runs,
            campaign_id=f"test_{tier}_{harness_id}",
            tier=tier,
            harness_id=harness_id,
            harness_build_id="2.1.300" if harness_id != "cursor" else "1.2.3",
            model_id="claude-sonnet-4-6",
            bootstrap_iters=200,
            run_cursor_gate=(harness_id == "cursor"),
        )
    )


def _install_fake_hooks(home_dir: Path, harness_id: str, *, mode: str = "off") -> None:
    pre_script = PLUGIN_ROOT / "hooks" / "pre_tool_use.py"
    post_script = PLUGIN_ROOT / "hooks" / "post_tool_use.py"
    if harness_id == "claude":
        p = home_dir / ".claude" / "settings.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        post_grp: dict[str, Any] = (
            {"matcher": "Bash|mcp__.*", "hooks": [{"type": "command", "command": f"python3 {post_script} --harness claude"}]}
            if mode in ("active", "shadow")
            else {"matcher": "Bash", "hooks": [{"type": "command", "command": f"python3 {post_script} --harness claude", "async": True}]}
        )
        p.write_text(json.dumps({
            "hooks": {
                "PreToolUse": [{"matcher": "Read|Bash", "hooks": [{"type": "command", "command": f"python3 {pre_script} --harness claude"}]}],
                "PostToolUse": [post_grp],
            }
        }), encoding="utf-8")
    elif harness_id == "cursor":
        p = home_dir / ".cursor" / "hooks.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        post_matcher = "Shell|Read|MCP:.*|mcp__.*" if mode in ("active", "shadow") else "Shell|run_terminal_cmd|Read|read_file|Edit|Write|StrReplace|MultiStrReplace|EditFile|WriteFile|Delete|DeleteFile|edit_file|write_file"
        p.write_text(json.dumps({
            "hooks": {
                "preToolUse": [{"command": f"python3 {pre_script} --harness cursor", "matcher": "Shell|Read"}],
                "postToolUse": [{"command": f"python3 {post_script} --harness cursor", "matcher": post_matcher}],
            }
        }), encoding="utf-8")
    elif harness_id == "codex":
        p = home_dir / ".codex" / "hooks.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({
            "hooks": {
                "PreToolUse": [{"matcher": "^(Bash)$", "hooks": [{"type": "command", "command": f"python3 {pre_script} --harness codex"}]}],
            }
        }), encoding="utf-8")


def test_default_evidence_gate_path_resolution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    custom = tmp_path / "custom_state"
    assert default_evidence_gate_path(custom) == custom / DEFAULT_EVIDENCE_GATE_FILENAME
    assert default_evidence_gate_path(custom / "spool") == custom / "spool" / DEFAULT_EVIDENCE_GATE_FILENAME

    monkeypatch.setenv("CONTEXT_GUARD_STATE_DIR", str(tmp_path / "env_state" / "spool"))
    assert default_evidence_gate_path() == tmp_path / "env_state" / DEFAULT_EVIDENCE_GATE_FILENAME

    monkeypatch.delenv("CONTEXT_GUARD_STATE_DIR", raising=False)
    fake_home = tmp_path / "cg_home"
    monkeypatch.setenv("CONTEXT_GUARD_HOME", str(fake_home))
    assert default_evidence_gate_path() == fake_home.resolve() / "telemetry" / DEFAULT_EVIDENCE_GATE_FILENAME


def test_save_verified_evidence_gate_pilot_release_and_rejections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pilot_report = _make_verified_report(tmp_path / "ws_pilot", tier="small_live_pilot", harness_id="claude")
    pilot_gate = tmp_path / "pilot_state" / DEFAULT_EVIDENCE_GATE_FILENAME
    res_pilot = save_verified_evidence_gate(pilot_report, target_path=pilot_gate)
    assert res_pilot["ok"] is True
    assert res_pilot["saved"] is True
    assert res_pilot["gate_path"] == str(pilot_gate)
    assert res_pilot["tier"] == "small_live_pilot"
    assert pilot_gate.is_file()
    if os.name != "nt":
        assert (pilot_gate.stat().st_mode & 0o777) == 0o600
    assert not [p for p in pilot_gate.parent.iterdir() if p.name.startswith(".cg_tmp.")]

    release_report = _make_verified_report(tmp_path / "ws_release", tier="release_evaluation", harness_id="claude")
    sdir = tmp_path / "env_gate_state"
    monkeypatch.setenv("CONTEXT_GUARD_STATE_DIR", str(sdir))
    res_rel = save_verified_evidence_gate(release_report)
    assert res_rel["ok"] is True and res_rel["saved"] is True
    assert (sdir / DEFAULT_EVIDENCE_GATE_FILENAME).is_file()

    # Refuses offline_replay without creating directories or partial files
    offline_target = tmp_path / "never_created" / DEFAULT_EVIDENCE_GATE_FILENAME
    offline_rep = run_offline_evidence_replay()
    res_off = save_verified_evidence_gate(offline_rep, target_path=offline_target)
    assert res_off["ok"] is False and res_off["saved"] is False
    assert res_off["error"] == "offline_replay_rejected"
    assert not offline_target.parent.exists()

    # Refuses failing or tampered reports without overwriting an existing valid gate
    before_bytes = pilot_gate.read_bytes()
    failing_runs = _build_verified_runs(tmp_path / "ws_fail", tier="small_live_pilot", passed=False)
    failing_rep = dict(evaluate_campaign_runs(failing_runs, campaign_id="fail_pilot", tier="small_live_pilot", harness_id="claude", harness_build_id="2.1.300", model_id="claude-sonnet-4-6", bootstrap_iters=200))
    res_fail = save_verified_evidence_gate(failing_rep, target_path=pilot_gate)
    assert res_fail["ok"] is False and res_fail["saved"] is False
    assert pilot_gate.read_bytes() == before_bytes

    invalid_runs: Any = ["not_a_mapping"]
    res_bad_type = save_verified_evidence_gate(invalid_runs, target_path=offline_target)
    assert res_bad_type["ok"] is False and res_bad_type["saved"] is False
    assert not offline_target.exists()

    # Unsafe symlink and hardlink targets rejected
    if hasattr(os, "symlink"):
        real_outside = tmp_path / "outside.json"
        real_outside.write_text('{"keep": true}', encoding="utf-8")
        sym_path = tmp_path / "sym_gate.json"
        sym_gate: Path | None = sym_path
        try:
            sym_path.symlink_to(real_outside)
        except OSError:
            sym_gate = None
        if sym_gate is not None:
            res_sym = save_verified_evidence_gate(pilot_report, target_path=sym_gate)
            assert res_sym["ok"] is False and res_sym["saved"] is False and res_sym["error"] == "unsafe_path"
            assert json.loads(real_outside.read_text(encoding="utf-8")) == {"keep": True}

    if hasattr(os, "link"):
        hard_src = tmp_path / "hard_src.json"
        hard_src.write_text('{"hard": true}', encoding="utf-8")
        hard_path = tmp_path / "hard_gate.json"
        hard_gate: Path | None = hard_path
        try:
            os.link(str(hard_src), str(hard_path))
        except OSError:
            hard_gate = None
        if hard_gate is not None:
            res_hard = save_verified_evidence_gate(pilot_report, target_path=hard_gate)
            assert res_hard["ok"] is False and res_hard["saved"] is False and res_hard["error"] == "unsafe_path"


def test_persisted_governor_gate_links_versions_and_runtime_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg: dict[str, Any] = {"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True}}
    sdir = tmp_path / "gov_state"
    sdir.mkdir()
    report = _make_verified_report(tmp_path / "ws_gov", tier="small_live_pilot", harness_id="claude")
    assert save_verified_evidence_gate(report, target_path=sdir / DEFAULT_EVIDENCE_GATE_FILENAME)["ok"] is True

    applied = apply_runtime_governor(cfg, "claude", state_dir=sdir, payload={"tool_name": "Bash"})
    assert applied["optimizers"]["output_spool"] == "active"

    # Inline report continues to work identically
    inline_cfg = {"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True, "evidence_report": {"gate_verdict": {"ok": True}}}}
    assert apply_runtime_governor(inline_cfg, "claude", state_dir=tmp_path / "empty_inline", payload={"tool_name": "Bash"})["optimizers"]["output_spool"] == "active"

    # Version unreadable -> does not falsely reject persisted gate when rest is valid
    monkeypatch.setattr(policies_governor, "read_plugin_version", lambda: "unavailable")
    monkeypatch.setattr(platform_io, "read_plugin_version", lambda: "unavailable")
    assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is True
    monkeypatch.undo()

    # Non-boolean truthy gate_verdict.ok fails closed
    gate_file = sdir / DEFAULT_EVIDENCE_GATE_FILENAME
    tampered = json.loads(gate_file.read_text(encoding="utf-8"))
    tampered["gate_verdict"] = {"ok": 1}
    gate_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is False

    # Symlink and hardlink fail closed on read
    if hasattr(os, "symlink"):
        sym_dir = tmp_path / "sym_gov"
        sym_dir.mkdir()
        valid_target = tmp_path / "valid_target.json"
        valid_target.write_text(json.dumps(report), encoding="utf-8")
        try:
            (sym_dir / DEFAULT_EVIDENCE_GATE_FILENAME).symlink_to(valid_target)
        except OSError:
            pass
        else:
            sym_res = evaluate_governor("claude", runtime_cfg=cfg, state_dir=sym_dir)
            assert sym_res["evidence_gate_passed"] is False
            assert sym_res["decisions"]["output_spool"]["selected_mode"] == "shadow"
            assert sym_res["decisions"]["output_spool"]["reason"] == "evidence_gate_not_passed"

    if hasattr(os, "link"):
        hard_dir = tmp_path / "hard_gov"
        hard_dir.mkdir()
        src_valid = tmp_path / "src_valid.json"
        src_valid.write_text(json.dumps(report), encoding="utf-8")
        try:
            os.link(str(src_valid), str(hard_dir / DEFAULT_EVIDENCE_GATE_FILENAME))
        except OSError:
            pass
        else:
            hard_res = evaluate_governor("claude", runtime_cfg=cfg, state_dir=hard_dir)
            assert hard_res["evidence_gate_passed"] is False
            assert hard_res["decisions"]["output_spool"]["selected_mode"] == "shadow"


def test_check_pilot_readiness_offline_non_mutating_and_blockers(
    isolated_user_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _deny_net(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("network forbidden in check_pilot_readiness")

    def _deny_subproc(*_a: Any, **_kw: Any) -> Any:
        raise AssertionError("subprocess forbidden in check_pilot_readiness")

    monkeypatch.setattr(socket, "create_connection", _deny_net)
    monkeypatch.setattr(socket.socket, "connect", _deny_net)
    monkeypatch.setattr(subprocess, "run", _deny_subproc)
    monkeypatch.setattr(subprocess, "Popen", _deny_subproc)

    _install_fake_hooks(isolated_user_env, "claude", mode="off")
    fake_bin_dir = tmp_path / "bin"
    fake_bin_dir.mkdir()
    fake_claude = fake_bin_dir / "claude"
    fake_claude.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: str(fake_claude) if name == "claude" else None)

    absent_state = tmp_path / "absent_state"
    monkeypatch.setenv("CONTEXT_GUARD_SPOOL_DIR", str(absent_state / "spool"))
    ready = check_pilot_readiness("claude", state_dir=absent_state)
    assert ready["ok"] is True and ready["ready"] is True
    assert ready["offline_only"] is True and ready["network_executed"] is False and ready["subprocesses_spawned"] == 0
    assert ready["cli_binary"]["present"] is True and ready["cli_binary"]["binary_name"] == "claude"
    assert ready["hooks"]["registered"] is True and ready["hooks"]["ok"] is True
    assert ready["config"]["ok"] is True
    assert ready["spool"]["ok"] is True
    assert ready["governor"]["ok"] is True
    assert ready["evidence_gate"]["status"] == "missing"
    assert not absent_state.exists()  # Strictly non-mutating

    # Missing CLI binary -> blocker
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    no_cli = check_pilot_readiness("claude", state_dir=absent_state)
    assert no_cli["ok"] is False and no_cli["checks"]["cli_binary_present"] is False
    assert any("cli_binary" in b for b in no_cli["blockers"])
    monkeypatch.setattr(shutil, "which", lambda name: str(fake_claude) if name == "claude" else None)

    # Evidence gate required: missing -> fail, saved valid -> pass, wrong harness -> fail
    gated_cfg = {"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True}}
    gate_dir = tmp_path / "gated_state"
    gate_dir.mkdir()
    gated_missing = check_pilot_readiness("claude", runtime_cfg=gated_cfg, state_dir=gate_dir)
    assert gated_missing["ok"] is False
    assert gated_missing["checks"]["evidence_gate_satisfied"] is False
    assert gated_missing["governor"]["effective_optimizers"]["output_spool"] == "shadow"

    rep_claude = _make_verified_report(tmp_path / "ws_ready", tier="small_live_pilot", harness_id="claude")
    assert save_verified_evidence_gate(rep_claude, target_path=gate_dir / DEFAULT_EVIDENCE_GATE_FILENAME)["ok"] is True
    gated_pass = check_pilot_readiness("claude", runtime_cfg=gated_cfg, state_dir=gate_dir)
    assert gated_pass["ok"] is True
    assert gated_pass["checks"]["evidence_gate_satisfied"] is True
    assert gated_pass["evidence_gate"]["status"] == "verified"
    assert gated_pass["governor"]["effective_optimizers"]["output_spool"] == "active"

    # Tripped breaker -> unhealthy governor
    record_governor_signal("output_spool", "integrity_mismatch", state_dir=gate_dir)
    tripped = check_pilot_readiness("claude", runtime_cfg=gated_cfg, state_dir=gate_dir)
    assert tripped["ok"] is False
    assert tripped["checks"]["governor_healthy"] is False
    assert "output_spool" in tripped["governor"]["tripped_optimizers"]

    # Corrupt user config.json -> config invalid
    cfg_path = isolated_user_env / ".config" / "context-guard" / "config.json"
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    cfg_path.write_text("{corrupt", encoding="utf-8")
    hooks_config.clear_config_cache()
    bad_cfg = check_pilot_readiness("claude", state_dir=absent_state)
    assert bad_cfg["ok"] is False and bad_cfg["checks"]["config_valid"] is False

    # Antigravity checks plugin_root manifest & hooks.json
    monkeypatch.setenv("CONTEXT_GUARD_HOME", str(PLUGIN_ROOT))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/local/bin/agy" if name == "agy" else None)
    cfg_path.write_text("{}", encoding="utf-8")
    hooks_config.clear_config_cache()
    ag_ready = check_pilot_readiness("antigravity", state_dir=absent_state)
    assert ag_ready["ok"] is True and ag_ready["hooks"]["registered"] is True


def test_cg_eval_cli_readiness_and_save_gate_modes(
    isolated_user_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_hooks(isolated_user_env, "claude", mode="off")
    fake_claude = tmp_path / "fake_claude"
    fake_claude.write_text("", encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: str(fake_claude) if name == "claude" else None)
    state_dir = tmp_path / "cli_state"
    monkeypatch.setenv("CONTEXT_GUARD_STATE_DIR", str(state_dir))
    monkeypatch.setenv("CONTEXT_GUARD_SPOOL_DIR", str(state_dir / "spool"))

    assert cg.main(["eval", "--readiness", "--json"]) == 0
    r1 = json.loads(capsys.readouterr().out)
    assert r1["ok"] is True and r1["harness_id"] == "claude" and r1["evidence_gate"]["status"] == "missing"

    assert cg_eval.main(["--pilot", "--readiness", "--json"]) == 0
    r2 = json.loads(capsys.readouterr().out)
    assert r2["ok"] is True and r2["cli_binary"]["present"] is True

    assert cg_eval.main(["--readiness", "--markdown"]) == 0
    md_out = capsys.readouterr().out
    assert "# Context-Guard Pilot Readiness (`claude`)" in md_out

    # --pilot --runs-file ... --save-gate saves verified evidence_report.json and unlocks governor
    runs_path = tmp_path / "pilot_runs.json"
    runs_path.write_text(json.dumps({
        "campaign_id": "cli_save_gate_pilot",
        "harness_id": "claude",
        "harness_build_id": "2.1.300",
        "model_id": "claude-sonnet-4-6",
        "runs": _build_verified_runs(tmp_path / "ws_cli", tier="small_live_pilot", harness_id="claude"),
    }), encoding="utf-8")
    md_file = tmp_path / "out" / "pilot_summary.md"
    assert cg_eval.main(["--pilot", "--runs-file", str(runs_path), "--save-gate", "--markdown", "--output", str(md_file)]) == 0
    capsys.readouterr()
    assert md_file.is_file() and "# Context-Guard Evidence Report" in md_file.read_text(encoding="utf-8")
    gate_file = state_dir / DEFAULT_EVIDENCE_GATE_FILENAME
    assert gate_file.is_file()

    gated_cfg = {"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True}}
    assert evaluate_governor("claude", runtime_cfg=gated_cfg)["evidence_gate_passed"] is True
    assert cg_eval.main(["--pilot", "--runs-file", str(runs_path), "--save-gate", "--json"]) == 0
    save_json = json.loads(capsys.readouterr().out)
    assert save_json["gate_verdict"]["ok"] is True and save_json["evidence_gate_save"]["saved"] is True

    # Failing runs with --save-gate fails and does not overwrite gate
    fail_runs_path = tmp_path / "fail_runs.json"
    fail_runs_path.write_text(json.dumps({
        "campaign_id": "cli_fail_pilot",
        "harness_id": "claude",
        "harness_build_id": "2.1.300",
        "model_id": "claude-sonnet-4-6",
        "runs": _build_verified_runs(tmp_path / "ws_cli_fail", tier="small_live_pilot", passed=False),
    }), encoding="utf-8")
    gate_file.unlink()
    assert cg_eval.main(["--pilot", "--runs-file", str(fail_runs_path), "--save-gate", "--json"]) == 1
    fail_out = json.loads(capsys.readouterr().out)
    assert fail_out["evidence_gate_save"]["saved"] is False
    assert not gate_file.exists()

    # Invalid flag combinations
    for bad_args in (
        ["--readiness", "--plan", "--json"],
        ["--readiness", "--runs-file", str(runs_path), "--json"],
        ["--readiness", "--save-gate", "--json"],
        ["--readiness", "--conformance", "--json"],
        ["--readiness", "--offline-replay", "--json"],
        ["--save-gate", "--json"],
        ["--pilot", "--plan", "--save-gate", "--json"],
        ["--offline-replay", "--save-gate", "--json"],
        ["--conformance", "--save-gate", "--json"],
    ):
        assert cg_eval.main(bad_args) == 2
        err_obj = json.loads(capsys.readouterr().out)
        assert err_obj["ok"] is False and err_obj["error"] in ("invalid_arguments", "offline_replay_rejected")

    assert callable(getattr(pilot_runner, "check_pilot_readiness"))
