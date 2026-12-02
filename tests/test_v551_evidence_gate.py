"""Regression tests for evidence-gate TOCTOU, cg eval save-gate, readiness, and Cursor status checks."""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import shutil
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from bin import cg_eval
from evidence import pilot_runner
from evidence.conformance import build_capability_limitation_matrix
from evidence.pilot_runner import check_pilot_readiness, load_runs_file_bundle, save_verified_evidence_gate
from evidence.runner import evaluate_campaign_runs
from policies.governor import DEFAULT_EVIDENCE_GATE_FILENAME, evaluate_governor
from services.harness_status import (
    CURSOR_MATCHER, CURSOR_POST_MATCHER, CURSOR_POST_SPOOL_MATCHER, CURSOR_PRE_SPOOL_MATCHER, verify_harness_hooks,
)
from spool.receipts import DEFAULT_MAX_SPOOL_ENTRY_BYTES, parse_spool_config_map, read_spool_config

PLUGIN_ROOT = Path(__file__).resolve().parent.parent


def _manifest_version() -> str:
    return str(json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))["version"])


def _release_runs(ws_root: Path, *, harness_id: str = "claude") -> list[dict[str, Any]]:
    ver = _manifest_version()
    runs: list[dict[str, Any]] = []
    for idx, arm, rep in itertools.product(range(1, 13), ("baseline", "context_guard", "context_guard_rtk"), (0, 1)):
        tid = f"task_{idx:02d}"
        ws = ws_root / f"{arm}_{tid}_r{rep}"
        ws.mkdir(parents=True, exist_ok=True)
        runs.append({
            "run_id": f"{harness_id}_{arm}_{tid}_r{rep}", "task_id": tid, "pass_criterion_id": f"criterion_{idx:02d}",
            "arm": arm, "repeat_idx": rep, "harness_id": harness_id, "harness": harness_id, "harness_build_id": "2.1.300",
            "model_id": "claude-sonnet-4-6", "context_guard_version": ver, "workspace_id": f"ws_{arm}_{tid}_r{rep}",
            "isolated_workspace": str(ws), "budget": {"max_turns": 20, "timeout_s": 300.0, "max_cost_usd": 2.0},
            "outcome_class": "passed", "passed": True, "turns": 2 if arm != "baseline" else 4, "latency_ms": 500.0,
            "cost_usd": 0.04 if arm != "baseline" else 0.08, "fresh_input_tokens": 900, "output_tokens": 200,
            "cache_read_tokens": 3500, "cache_write_tokens": 400, "ttl_cache_misses": 0, "reliability_failures": 0,
        })
    return runs


def _valid_gate_doc(harness_id: str = "claude") -> dict[str, Any]:
    return {
        "schema_version": 1, "tier": "small_live_pilot", "statistical_proof": False,
        "environment": {"harness_id": harness_id, "harness_build_id": "2.1.300", "context_guard_version": _manifest_version()},
        "gate_verdict": {"ok": True},
    }


def _patch_fstat_ino(monkeypatch: pytest.MonkeyPatch, target_path: Path, ino_override: int, lstat_ino: int | None = None) -> None:
    real_lstat, real_fstat, real_open = os.lstat, os.fstat, os.open
    targets = {os.path.abspath(str(target_path)), os.path.realpath(str(target_path))}
    tracked_fds: set[int] = set()

    def _is_target(path_arg: Any) -> bool:
        try:
            return os.path.abspath(os.fspath(path_arg)) in targets
        except (TypeError, ValueError):
            return False

    def _fake_open(path_arg: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        fd = real_open(path_arg, flags, *args, **kwargs)
        tracked_fds.add(fd) if _is_target(path_arg) else tracked_fds.discard(fd)
        return fd

    def _fake_lstat(path_arg: Any, *args: Any, **kwargs: Any) -> Any:
        res = real_lstat(path_arg, *args, **kwargs)
        if lstat_ino is not None and _is_target(path_arg):
            return SimpleNamespace(st_mode=res.st_mode, st_nlink=res.st_nlink, st_dev=res.st_dev, st_ino=lstat_ino)
        return res

    def _fake_fstat(fd: int) -> Any:
        res = real_fstat(fd)
        if fd in tracked_fds:
            return SimpleNamespace(st_mode=res.st_mode, st_nlink=res.st_nlink, st_dev=res.st_dev, st_ino=ino_override)
        return res

    monkeypatch.setattr(os, "open", _fake_open)
    if lstat_ino is not None:
        monkeypatch.setattr(os, "lstat", _fake_lstat)
    monkeypatch.setattr(os, "fstat", _fake_fstat)


def test_cg_eval_save_gate_release_allowed_and_offline_replay_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    sdir = tmp_path / "gate_state"
    monkeypatch.setenv("CONTEXT_GUARD_STATE_DIR", str(sdir))
    bundle = tmp_path / "release_runs.json"
    bundle.write_text(json.dumps({
        "campaign_id": "rel_save_01", "harness_id": "claude", "harness_build_id": "2.1.300",
        "model_id": "claude-sonnet-4-6", "runs": _release_runs(tmp_path / "ws_rel"),
    }), encoding="utf-8")

    assert cg_eval.main(["--release", "--runs-file", str(bundle), "--save-gate", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tier"] == "release_evaluation" and out["statistical_proof"] is True and out["evidence_gate_save"]["saved"] is True
    assert evaluate_governor("claude", runtime_cfg={"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True}})["evidence_gate_passed"] is True

    for bad_args in (["--runs-file", str(bundle), "--save-gate", "--json"], ["--offline-replay", "--runs-file", str(bundle), "--save-gate", "--json"], ["--pilot", "--save-gate", "--json"], ["--release", "--save-gate", "--json"]):
        assert cg_eval.main(bad_args) == 2
        assert json.loads(capsys.readouterr().out)["error"] == "invalid_arguments"


def test_parse_spool_config_map_and_read_spool_config(tmp_path: Path) -> None:
    assert parse_spool_config_map(None) == ("workspace", DEFAULT_MAX_SPOOL_ENTRY_BYTES, None)
    assert parse_spool_config_map({}) == ("workspace", DEFAULT_MAX_SPOOL_ENTRY_BYTES, None)
    assert parse_spool_config_map(MappingProxyType({"spool": {"isolation": "session", "max_spool_entry_bytes": 2048}})) == ("session", 2048, None)
    for bad in ({"spool": "bad"}, {"spool": {"isolation": "bad"}}, {"spool": {"isolation": "workspace", "max_spool_entry_bytes": True}}, {"spool": {"isolation": "workspace", "max_spool_entry_bytes": 0}}):
        assert parse_spool_config_map(bad) == ("", DEFAULT_MAX_SPOOL_ENTRY_BYTES, "invalid_spool_config")
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"spool": {"isolation": "global", "max_spool_entry_bytes": 4096}}), encoding="utf-8")
    assert read_spool_config(cfg) == ("global", 4096, None)


def test_pilot_readiness_schema_version_config_hooks_and_load_runs_toctou(
    isolated_user_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    pre_script, post_script = PLUGIN_ROOT / "hooks" / "pre_tool_use.py", PLUGIN_ROOT / "hooks" / "post_tool_use.py"
    cl_p = isolated_user_env / ".claude" / "settings.json"
    cl_p.parent.mkdir(parents=True, exist_ok=True)
    cl_p.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Read|Bash", "hooks": [{"type": "command", "command": f"python3 {pre_script} --harness claude"}]}],
        "PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": f"python3 {post_script} --harness claude", "async": True}]}],
    }}), encoding="utf-8")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/claude" if name in ("claude", "codex") else None)

    sdir = tmp_path / "state"
    sdir.mkdir()
    monkeypatch.setenv("CONTEXT_GUARD_SPOOL_DIR", str(sdir / "spool"))
    rep = evaluate_campaign_runs(_release_runs(tmp_path / "ws_p"), campaign_id="p_rel", tier="release_evaluation", harness_id="claude", harness_build_id="2.1.300", model_id="claude-sonnet-4-6", bootstrap_iters=100)
    gate_file = sdir / DEFAULT_EVIDENCE_GATE_FILENAME
    assert save_verified_evidence_gate(rep, target_path=gate_file)["ok"] is True

    # Dict read_confirm_policy, invalid in-memory spool, and mismatched spool hook check
    r_bad_spool = check_pilot_readiness("claude", runtime_cfg={"read_confirm_policy": {"claude": "bounded"}, "optimizers": {"output_spool": "active"}, "spool": {"isolation": "invalid"}}, state_dir=sdir)
    assert r_bad_spool["config"]["read_confirm_policy"] == "bounded"
    assert r_bad_spool["spool"]["ok"] is False and r_bad_spool["spool"]["config_error"] == "invalid_spool_config"
    assert r_bad_spool["checks"]["spool_healthy"] is False
    assert r_bad_spool["checks"]["hooks_registered"] is False and r_bad_spool["hooks"]["ok"] is False

    # Stale spool matcher in Claude settings must fail hooks_registered even when output_spool == "off"
    cl_p.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"matcher": "Read|Bash", "hooks": [{"type": "command", "command": f"python3 {pre_script} --harness claude"}]}],
        "PostToolUse": [{"matcher": "Bash|mcp__.*", "hooks": [{"type": "command", "command": f"python3 {post_script} --harness claude"}]}],
    }}), encoding="utf-8")
    r_off_stale = check_pilot_readiness("claude", runtime_cfg={"optimizers": {"output_spool": "off"}}, state_dir=sdir)
    assert r_off_stale["checks"]["hooks_registered"] is False and r_off_stale["hooks"]["spool_hook_ok"] is False

    # Codex drift_codes "codex_hooks_feature_disabled" blocks hooks_registered
    cx_p = isolated_user_env / ".codex" / "hooks.json"
    cx_p.parent.mkdir(parents=True, exist_ok=True)
    cx_p.write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "^(Bash)$", "hooks": [{"type": "command", "command": f"python3 {pre_script} --harness codex"}]}]}}), encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(pilot_runner, "inspect_native_security_drift", lambda **_kw: {"ok": False, "drift_codes": ["codex_hooks_feature_disabled"], "codex": {"features_hooks_enabled": False, "has_trust_level": True}})
        r_codex = check_pilot_readiness("codex", runtime_cfg={}, state_dir=sdir)
    assert r_codex["checks"]["hooks_registered"] is False and r_codex["ok"] is False
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/claude" if name == "claude" else None)

    # Unsupported/missing/bool schema_version on gate
    for bad_sv in (None, True, 99, "1"):
        doc = json.loads(gate_file.read_text(encoding="utf-8"))
        doc.pop("schema_version", None) if bad_sv is None else doc.__setitem__("schema_version", bad_sv)
        gate_file.write_text(json.dumps(doc), encoding="utf-8")
        res = check_pilot_readiness("claude", runtime_cfg={"governor": {"evidence_gate_required": True}}, state_dir=sdir)
        assert res["evidence_gate"]["exists"] is True and res["evidence_gate"]["valid"] is False and res["evidence_gate"]["reason"] == "unsupported_schema_version"

    # TOCTOU inode mismatch on persisted gate & load_runs_file_bundle + Win32 zero-inode tolerance
    assert save_verified_evidence_gate(rep, target_path=gate_file)["ok"] is True
    runs_bundle = tmp_path / "runs.json"
    runs_bundle.write_text(json.dumps([{"run_id": "r1"}]), encoding="utf-8")
    with monkeypatch.context() as mp:
        _patch_fstat_ino(mp, gate_file, 999999999)
        assert check_pilot_readiness("claude", runtime_cfg={"governor": {"evidence_gate_required": True}}, state_dir=sdir)["evidence_gate"]["status"] == "unsafe_path"
        _patch_fstat_ino(mp, runs_bundle, 999999999)
        assert load_runs_file_bundle(runs_bundle)[2] == "runs file does not exist or is an unsafe link"
    with monkeypatch.context() as mp:
        _patch_fstat_ino(mp, runs_bundle, 0, lstat_ino=0)
        rows, _, err = load_runs_file_bundle(runs_bundle)
        assert err is None and len(rows) == 1
    assert load_runs_file_bundle(tmp_path)[2] == "runs file does not exist or is an unsafe link"
    if hasattr(os, "symlink"):
        sym_runs = tmp_path / "sym_runs.json"
        try:
            sym_runs.symlink_to(runs_bundle)
        except OSError:
            pass
        else:
            assert load_runs_file_bundle(sym_runs)[2] == "runs file does not exist or is an unsafe link"


def test_governor_disk_gate_hardening_and_toctou(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sdir = tmp_path / "gov_state"
    sdir.mkdir()
    gpath = sdir / DEFAULT_EVIDENCE_GATE_FILENAME
    cfg: dict[str, Any] = {"optimizers": {"output_spool": "active"}, "governor": {"evidence_gate_required": True}}
    gpath.write_text(json.dumps(_valid_gate_doc()), encoding="utf-8")
    assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is True

    for bad_doc in (
        {k: v for k, v in _valid_gate_doc().items() if k != "schema_version"},
        {**_valid_gate_doc(), "schema_version": True},
        {**_valid_gate_doc(), "schema_version": 2},
        {**_valid_gate_doc(), "environment": {**_valid_gate_doc()["environment"], "harness_build_id": "offline-replay"}},
        {**_valid_gate_doc(), "tier": "release_evaluation", "statistical_proof": False},
        {k: v for k, v in {**_valid_gate_doc(), "tier": "release_evaluation"}.items() if k != "statistical_proof"},
        {**_valid_gate_doc(), "tier": "release_evaluation", "statistical_proof": None},
    ):
        gpath.write_text(json.dumps(bad_doc), encoding="utf-8")
        assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is False

    gpath.write_text(json.dumps({**_valid_gate_doc(), "tier": "release_evaluation", "statistical_proof": True}), encoding="utf-8")
    assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is True
    with monkeypatch.context() as mp:
        _patch_fstat_ino(mp, gpath, 888888888)
        assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is False
    with monkeypatch.context() as mp:
        _patch_fstat_ino(mp, gpath, 0, lstat_ino=0)
        assert evaluate_governor("claude", runtime_cfg=cfg, state_dir=sdir)["evidence_gate_passed"] is True


def test_cursor_conformance_hooks_events_harness_status_and_roadmap(tmp_path: Path) -> None:
    assert "postToolUseFailure" in build_capability_limitation_matrix(include_offline_benchmarks=False)["harnesses"]["cursor"]["lifecycle_hooks"]
    pre_s, post_s = PLUGIN_ROOT / "hooks" / "pre_tool_use.py", PLUGIN_ROOT / "hooks" / "post_tool_use.py"
    cl_p, cu_p, cx_p = tmp_path / "cl.json", tmp_path / "cu.json", tmp_path / "cx.json"
    cl_p.write_text("{}", encoding="utf-8")
    cx_p.write_text("{}", encoding="utf-8")

    def _write_cu(pre_groups: list[dict[str, Any]], post_matcher: str, with_fail: bool) -> None:
        hooks: dict[str, Any] = {"preToolUse": pre_groups, "postToolUse": [{"command": f"python3 {post_s} --harness cursor", "matcher": post_matcher}]}
        if with_fail:
            hooks["postToolUseFailure"] = [{"command": f"python3 {post_s} --harness cursor --event PostToolUseFailure", "matcher": post_matcher}]
        cu_p.write_text(json.dumps({"hooks": hooks}), encoding="utf-8")

    _write_cu([{"matcher": CURSOR_MATCHER, "hooks": [{"command": f"python3 {pre_s} --harness cursor"}]}], CURSOR_POST_SPOOL_MATCHER, False)
    vh_bad_pre = verify_harness_hooks(cl_p, cu_p, cx_p, output_spool_mode="active")
    assert vh_bad_pre["cursor"]["spool_hook_ok"] is False and vh_bad_pre["cursor"]["cursor_post_failure_ok"] is False

    _write_cu([{"command": f"python3 {pre_s} --harness cursor", "matcher": CURSOR_PRE_SPOOL_MATCHER}], CURSOR_POST_MATCHER, True)
    vh_stale_pre = verify_harness_hooks(cl_p, cu_p, cx_p, output_spool_mode="off")
    assert vh_stale_pre["cursor"]["spool_hook_ok"] is False and vh_stale_pre["cursor"]["cursor_post_failure_ok"] is True

    _write_cu([{"matcher": CURSOR_PRE_SPOOL_MATCHER, "hooks": [{"command": f"python3 {pre_s} --harness cursor"}]}], CURSOR_POST_SPOOL_MATCHER, True)
    vh_ok = verify_harness_hooks(cl_p, cu_p, cx_p, output_spool_mode="active")
    assert vh_ok["cursor"]["spool_hook_ok"] is True and vh_ok["cursor"]["cursor_post_failure_ok"] is True

    eval_row = [ln for ln in (PLUGIN_ROOT / "ROADMAP.md").read_text(encoding="utf-8").splitlines() if ln.startswith("| `cg eval` |")][0]
    assert "[--readiness] [--save-gate]" in eval_row
