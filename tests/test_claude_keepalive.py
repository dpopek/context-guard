"""Unit, failure-mode, and lifecycle tests for opt-in Claude prompt-cache keep-alive."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from hooks import config as guard_config
from integrations import antigravity_keepalive as ag_ka
from integrations import claude_keepalive as cl_ka
from services import claude_keepalive_daemon as cl_daemon
from services import keepalive_daemon as ag_daemon


def _write_cfg(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    guard_config.clear_config_cache()
    return path


def _active_cfg(**overrides: Any) -> dict[str, Any]:
    cfg = dict(cl_ka.DEFAULT_CLAUDE_KEEPALIVE_CONFIG)
    cfg["mode"] = "active"
    cfg.update(overrides)
    return cfg


def _asst_line(
    ts: str,
    *,
    model: str = "claude-opus-5-6",
    stop_reason: str = "end_turn",
    effort: str | None = "medium",
    cwd: str = "",
    cache_read: int = 150_000,
    cache_write: int = 1_500,
    input_tokens: int = 2,
    e1h: int | None = None,
    e5m: int = 0,
    is_sidechain: bool = False,
    permission_mode: str | None = None,
) -> dict[str, Any]:
    created_1h = cache_write if e1h is None else e1h
    row: dict[str, Any] = {
        "type": "assistant",
        "timestamp": ts,
        "isSidechain": is_sidechain,
        "message": {
            "model": model,
            "stop_reason": stop_reason,
            "usage": {
                "input_tokens": input_tokens,
                "cache_read_input_tokens": cache_read,
                "cache_creation_input_tokens": cache_write,
                "cache_creation": {
                    "ephemeral_1h_input_tokens": created_1h,
                    "ephemeral_5m_input_tokens": e5m,
                },
            },
        },
    }
    if cwd:
        row["cwd"] = cwd
    if effort is not None:
        row["effort"] = effort
    if permission_mode is not None:
        row["permissionMode"] = permission_mode
    return row


def _write_transcript(
    projects_dir: Path,
    session_id: str,
    rows: list[dict[str, Any]],
    *,
    project_slug: str = "proj-a",
    mtime: float | None = None,
) -> Path:
    proj = projects_dir / project_slug
    proj.mkdir(parents=True, exist_ok=True)
    path = proj / f"{session_id}.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _valid_rows(cwd: str, ts: str = "2026-12-25T10:00:00.000Z", **asst_kwargs: Any) -> list[dict[str, Any]]:
    return [
        {"type": "user", "cwd": cwd, "permissionMode": "auto", "timestamp": "2026-12-25T09:50:00.000Z"},
        _asst_line(ts, cwd=str(Path(cwd) / "nested"), **asst_kwargs),
    ]


def test_default_config_claude_keepalive_off(tmp_path: Path) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {})
    loaded = guard_config.load_runtime_config(cfg_path)
    assert loaded["config_error"] is None
    assert loaded["keepalive"]["antigravity"] == ag_ka.DEFAULT_KEEPALIVE_CONFIG
    assert loaded["keepalive"]["claude"] == cl_ka.DEFAULT_CLAUDE_KEEPALIVE_CONFIG
    assert loaded["keepalive"]["claude"]["mode"] == "off"
    assert loaded["keepalive"]["claude"]["auth_mode"] == "api_key"
    assert loaded["keepalive"]["claude"]["interval_seconds"] == 3_000
    assert loaded["keepalive"]["claude"]["max_gap_seconds"] == 3_480
    assert loaded["keepalive"]["claude"]["max_pings"] == 3
    assert loaded["keepalive"]["claude"]["max_transcript_bytes"] == 536_870_912


@pytest.mark.parametrize(
    "bad_block",
    [
        {"mode": "invalid"},
        {"auth_mode": "oauth"},
        {"auth_mode": "API_KEY"},
        {"auth_mode": True},
        {"interval_seconds": 600},
        {"interval_seconds": 3_400},
        {"interval_seconds": 3_000, "max_gap_seconds": 3_030},
        {"max_gap_seconds": 3_600},
        {"max_pings": 0},
        {"max_pings": 5},
        {"max_pings": True},
        {"min_context_tokens": 10_000},
        {"max_sessions": 0},
        {"max_sessions": 11},
        {"max_transcript_bytes": 1_000},
        {"timeout_seconds": 5},
        {"min_cache_read_ratio": 0.2},
        {"min_cache_read_ratio": float("nan")},
        {"min_cache_read_ratio": True},
        {"max_cache_write_ratio": 1.5},
        {"poll_seconds": 5},
    ],
)
def test_invalid_claude_config_fails_safe_without_disabling_antigravity(
    tmp_path: Path, bad_block: dict[str, Any]
) -> None:
    cfg_path = _write_cfg(
        tmp_path / "config.json",
        {"keepalive": {"antigravity": {"mode": "active"}, "claude": bad_block}},
    )
    loaded = guard_config.load_runtime_config(cfg_path)
    assert loaded["config_error"] is None
    assert loaded["keepalive"]["antigravity"]["mode"] == "active"
    assert loaded["keepalive"]["claude"]["mode"] == "off"
    assert loaded["claude_keepalive_config_error"] is not None


def test_inspect_accepts_valid_1h_session_and_uses_head_cwd_and_pm(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    nested = root_cwd / "nested"
    nested.mkdir(parents=True)
    path = _write_transcript(
        tmp_path / "projects",
        "1ef529c7-6664-4456-8031-6a64731067ac",
        _valid_rows(str(root_cwd), effort="max", cache_read=149_000, cache_write=1_500),
    )
    res = cl_ka.inspect_claude_transcript(path)
    assert res.skip_reason is None
    assert res.candidate is not None
    assert res.candidate.cwd == str(root_cwd)
    assert res.candidate.permission_mode == "auto"
    assert res.candidate.model == "claude-opus-5-6"
    assert res.candidate.effort == "max"
    assert res.candidate.context_tokens == 150_502


@pytest.mark.parametrize("location", ["head", "tail"])
def test_inspect_skips_relocated_in_head_or_tail(tmp_path: Path, location: str) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    proj = tmp_path / "projects" / "proj-a"
    proj.mkdir(parents=True)
    path = proj / "5a3f3c4b-4ba9-417a-ad79-d874fe1b26ee.jsonl"
    padding = json.dumps({"type": "note", "pad": "x" * 600})
    valid = "\n".join(json.dumps(r) for r in _valid_rows(str(root_cwd)))
    if location == "head":
        raw = json.dumps({"type": "relocated", "from": "/a"}) + "\n" + padding + "\n" + valid + "\n"
    else:
        raw = padding + "\n" + valid + "\n" + '{"type":"relocated","from":"/a"}\n'
    path.write_text(raw, encoding="utf-8")
    res = cl_ka.inspect_claude_transcript(path, head_bytes=120, tail_bytes=420)
    assert res.candidate is None
    assert res.skip_reason == "relocated"


def test_inspect_skips_partial_first_tail_line_non_overlapping(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    proj = tmp_path / "projects" / "proj-a"
    proj.mkdir(parents=True)
    path = proj / "partial-tail-1.jsonl"
    head_row = json.dumps({"type": "user", "cwd": str(root_cwd), "permissionMode": "auto"})
    pad_row = json.dumps({"type": "note", "pad": "z" * 400})
    asst_row = json.dumps(_valid_rows(str(root_cwd))[-1])
    path.write_text(f"{head_row}\n{pad_row}\n{asst_row}\n", encoding="utf-8")
    res = cl_ka.inspect_claude_transcript(path, head_bytes=len(head_row) + 10, tail_bytes=len(asst_row) + 40)
    assert res.candidate is not None
    assert res.skip_reason is None
    assert res.candidate.cwd == str(root_cwd)


def test_inspect_skips_oversize_before_reading(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    path = _write_transcript(tmp_path / "projects", "oversize-1", _valid_rows(str(root_cwd)))

    def _forbid_open(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("open() must not be called for oversized transcripts")

    monkeypatch.setattr(Path, "open", _forbid_open)
    res = cl_ka.inspect_claude_transcript(path, max_transcript_bytes=10)
    assert res.candidate is None
    assert res.skip_reason == "transcript_too_large"


def test_inspect_skips_mid_turn_compact_boundary_5m_ttl_and_sidechain(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"

    mid = _write_transcript(projects, "mid-1", _valid_rows(str(root_cwd), stop_reason="tool_use"))
    assert cl_ka.inspect_claude_transcript(mid).skip_reason == "mid_turn"

    compact_rows = _valid_rows(str(root_cwd)) + [{"type": "system", "subtype": "compact_boundary"}]
    cmp_path = _write_transcript(projects, "cmp-1", compact_rows)
    assert cl_ka.inspect_claude_transcript(cmp_path).skip_reason == "compact_boundary"

    ttl5_path = _write_transcript(projects, "ttl5-1", _valid_rows(str(root_cwd), e1h=0, e5m=500))
    assert cl_ka.inspect_claude_transcript(ttl5_path).skip_reason == "not_1h_ttl"

    side_rows = _valid_rows(str(root_cwd)) + [
        _asst_line("2026-12-25T10:01:00.000Z", stop_reason="tool_use", is_sidechain=True)
    ]
    side_path = _write_transcript(projects, "side-1", side_rows)
    side_res = cl_ka.inspect_claude_transcript(side_path)
    assert side_res.candidate is not None
    assert side_res.skip_reason is None


def test_inspect_uses_prior_1h_ttl_when_last_creation_is_zero(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    rows = [
        {"type": "user", "cwd": str(root_cwd), "permissionMode": "auto"},
        _asst_line("2026-12-25T09:59:00.000Z", cache_read=140_000, cache_write=2_000, e1h=2_000, e5m=0),
        _asst_line("2026-12-25T10:00:00.000Z", cache_read=142_000, cache_write=0, e1h=0, e5m=0),
    ]
    path = _write_transcript(tmp_path / "projects", "zero-cc-1", rows)
    res = cl_ka.inspect_claude_transcript(path)
    assert res.skip_reason is None
    assert res.candidate is not None


def test_inspect_rejects_option_injection_and_synthetic_model(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"

    bad_sid = _write_transcript(projects, "-bad-flag", _valid_rows(str(root_cwd)))
    assert cl_ka.inspect_claude_transcript(bad_sid).skip_reason == "invalid_session_id"

    bad_model = _write_transcript(projects, "bad-model-1", _valid_rows(str(root_cwd), model="<synthetic>"))
    assert cl_ka.inspect_claude_transcript(bad_model).skip_reason == "invalid_model"

    dash_model = _write_transcript(projects, "bad-model-2", _valid_rows(str(root_cwd), model="--evil"))
    assert cl_ka.inspect_claude_transcript(dash_model).skip_reason == "invalid_model"


def test_build_command_disables_hooks_and_persistence() -> None:
    cand = cl_ka.ClaudeCandidate(
        session_id="1ef529c7-6664-4456-8031-6a64731067ac",
        transcript_path="/tmp/s.jsonl",
        cwd="/tmp",
        model="claude-opus-5-6",
        effort="medium",
        permission_mode="auto",
        last_call_ts=1_000.0,
        context_tokens=150_000,
        file_size=1024,
        file_mtime_ns=1,
    )
    cmd = cl_daemon.build_claude_ping_command("claude", cand, "[cg-keepalive:abcd1234] ping")
    assert cmd[:7] == ["claude", "-p", "[cg-keepalive:abcd1234] ping", "--resume", cand.session_id, "--model", "claude-opus-5-6"]
    assert "--effort" in cmd and cmd[cmd.index("--effort") + 1] == "medium"
    assert "--permission-mode" in cmd and cmd[cmd.index("--permission-mode") + 1] == "auto"
    assert "--no-session-persistence" in cmd
    assert cmd[cmd.index("--settings") + 1] == '{"disableAllHooks": true}'
    assert cmd[cmd.index("--output-format") + 1] == "json"

    cand_no_opt = cl_ka.ClaudeCandidate(**{**cand.__dict__, "effort": "", "permission_mode": ""})
    cmd2 = cl_daemon.build_claude_ping_command("claude", cand_no_opt, "ping")
    assert "--effort" not in cmd2
    assert "--permission-mode" not in cmd2


def test_verify_response_ratio_gate_accepts_89pct_total_when_prev_ctx_cached() -> None:
    payload = {
        "is_error": False,
        "usage": {
            "cache_read_input_tokens": 165_267,
            "cache_creation_input_tokens": 20_400,
            "cache_creation": {"ephemeral_1h_input_tokens": 20_400, "ephemeral_5m_input_tokens": 0},
        },
    }
    ok, cr, cc, e5m, err, abort = cl_ka.verify_claude_ping_response(
        payload, expected_prev_ctx=165_269, cfg=cl_ka.DEFAULT_CLAUDE_KEEPALIVE_CONFIG
    )
    assert ok is True
    assert (cr, cc, e5m, err, abort) == (165_267, 20_400, False, None, False)


@pytest.mark.parametrize(
    ("payload", "expected_err", "expected_abort"),
    [
        ("not-a-dict", "invalid_json", True),
        ({"is_error": True}, "cli_is_error", False),
        ({"is_error": False}, "missing_usage", True),
        (
            {
                "usage": {
                    "cache_read_input_tokens": 11_906,
                    "cache_creation_input_tokens": 85_968,
                    "cache_creation": {"ephemeral_1h_input_tokens": 85_968, "ephemeral_5m_input_tokens": 0},
                }
            },
            "cache_read_ratio_low",
            True,
        ),
        (
            {
                "usage": {
                    "cache_read_input_tokens": 150_000,
                    "cache_creation_input_tokens": 60_000,
                    "cache_creation": {"ephemeral_1h_input_tokens": 60_000, "ephemeral_5m_input_tokens": 0},
                }
            },
            "cache_write_ratio_high",
            True,
        ),
        (
            {
                "usage": {
                    "cache_read_input_tokens": 150_000,
                    "cache_creation_input_tokens": 10_000,
                    "cache_creation": {"ephemeral_1h_input_tokens": 0, "ephemeral_5m_input_tokens": 10_000},
                }
            },
            "response_5m_ttl",
            True,
        ),
    ],
)
def test_verify_response_ratio_gate_aborts_on_low_read_high_write_or_5m_ttl(
    payload: Any, expected_err: str, expected_abort: bool
) -> None:
    ok, _cr, _cc, _e5m, err, abort = cl_ka.verify_claude_ping_response(
        payload, expected_prev_ctx=150_000, cfg=cl_ka.DEFAULT_CLAUDE_KEEPALIVE_CONFIG
    )
    assert ok is False
    assert err == expected_err
    assert abort is expected_abort


def test_send_ping_timeout_sets_cooldown_and_mutation_aborts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    path = _write_transcript(tmp_path / "projects", "send-1", _valid_rows(str(root_cwd)))
    cand = cl_ka.inspect_claude_transcript(path).candidate
    assert cand is not None
    fake_cli = tmp_path / "claude"
    fake_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(fake_cli, 0o755)

    def _make_popen(on_communicate: Any) -> type[Any]:
        class _FakePopen:
            def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
                self.pid = 9999
                self.returncode = 0
                self._first = True

            def communicate(self, timeout: float | None = None) -> tuple[str, str]:
                if self._first:
                    self._first = False
                    return on_communicate(timeout)
                return "", ""

            def kill(self) -> None:
                return None

        return _FakePopen

    def _timeout(_timeout: float | None) -> tuple[str, str]:
        raise subprocess.TimeoutExpired(cmd=["claude"], timeout=45)

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(cl_daemon.subprocess, "Popen", _make_popen(_timeout))
    monkeypatch.setattr(cl_daemon.subprocess, "run", _fake_run)
    if hasattr(os, "killpg"):
        monkeypatch.setattr(os, "killpg", lambda _pid, _sig: None)
    t_res = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg=_active_cfg(), nonce="n1", now_fn=lambda: 2_000.0, cli_path=str(fake_cli), env={"ANTHROPIC_API_KEY": "sk-test"}
        ),
    )
    assert t_res.ok is False and t_res.abort_session is False and t_res.error == "cli_timeout"
    row_after = cl_ka.record_claude_ping_attempt({"pings_sent": 1}, t_res)
    assert row_after["pings_sent"] == 1
    assert row_after["cooldown_until_ts"] == 2_600.0

    def _mutate_same_turn(_timeout: float | None) -> tuple[str, str]:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "last-prompt", "note": "drift"}) + "\n")
        return "{}", ""

    monkeypatch.setattr(cl_daemon.subprocess, "Popen", _make_popen(_mutate_same_turn))
    m_res = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg=_active_cfg(), nonce="n2", now_fn=lambda: 2_010.0, cli_path=str(fake_cli), env={"ANTHROPIC_API_KEY": "sk-test"}
        ),
    )
    assert m_res.ok is False and m_res.abort_session is True and m_res.error == "session_mutated"

    def _mutate_new_turn(_timeout: float | None) -> tuple[str, str]:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(_asst_line("2026-12-25T10:05:00.000Z")) + "\n")
        return "{}", ""

    monkeypatch.setattr(cl_daemon.subprocess, "Popen", _make_popen(_mutate_new_turn))
    c_res = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg=_active_cfg(), nonce="n3", now_fn=lambda: 2_020.0, cli_path=str(fake_cli), env={"ANTHROPIC_API_KEY": "sk-test"}
        ),
    )
    assert c_res.ok is False and c_res.abort_session is False and c_res.error == "concurrent_user_turn"


def test_tick_shadow_mode_dedups_and_mode_600(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"
    base_ts = cl_ka.parse_iso_ts("2026-12-25T10:00:00.000Z")
    assert base_ts is not None
    _write_transcript(projects, "shadow-1", _valid_rows(str(root_cwd)), mtime=base_ts)
    reg = tmp_path / "claude_reg.json"
    shadow = tmp_path / "claude_shadow.jsonl"
    seen: set[tuple[str, float]] = set()
    calls: list[str] = []

    def _forbidden_send(cand: cl_ka.ClaudeCandidate, _prompt: str, nonce: str) -> cl_ka.ClaudePingResult:
        calls.append(cand.session_id)
        return cl_ka.ClaudePingResult(True, nonce, base_ts + 3_050.0)

    r1 = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=shadow,
            cfg={"keepalive": {"claude": _active_cfg(mode="shadow")}},
            now=base_ts + 3_050.0,
            send_fn=_forbidden_send,
            seen_shadow=seen,
        )
    )
    r2 = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=shadow,
            cfg={"keepalive": {"claude": _active_cfg(mode="shadow")}},
            now=base_ts + 3_110.0,
            send_fn=_forbidden_send,
            seen_shadow=seen,
        )
    )
    assert calls == []
    assert r1["shadow"] == 1
    assert r2["shadow"] == 0 and r2["skipped"]["shadow_dedup"] == 1
    if os.name != "nt":
        assert stat.S_IMODE(shadow.stat().st_mode) == 0o600


def test_tick_active_lifecycle_max_pings_cap_and_user_reset(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"
    base_ts = cl_ka.parse_iso_ts("2026-12-25T10:00:00.000Z")
    assert base_ts is not None
    paths: dict[str, Path] = {}
    for idx in range(5):
        sid = f"sess-{idx}"
        ts_str = f"2026-12-25T10:0{idx}:00.000Z"
        paths[sid] = _write_transcript(projects, sid, _valid_rows(str(root_cwd), ts=ts_str), mtime=base_ts + idx * 60)

    reg = tmp_path / "claude_reg.json"
    shadow = tmp_path / "claude_shadow.jsonl"
    sent_sids: list[str] = []

    def _ok_send(cand: cl_ka.ClaudeCandidate, _prompt: str, nonce: str) -> cl_ka.ClaudePingResult:
        sent_sids.append(cand.session_id)
        return cl_ka.ClaudePingResult(True, nonce, now_val, cache_read_tokens=150_000, cache_write_tokens=10_000)

    cfg = {"keepalive": {"claude": _active_cfg(max_sessions=3, max_pings=3)}}
    now_val = base_ts + 3_300.0
    r1 = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(projects_dir=projects, registry_path=reg, shadow_path=shadow, cfg=cfg, now=now_val, send_fn=_ok_send)
    )
    assert r1["sent"] == 3
    assert r1["skipped"]["max_sessions_cap"] == 2
    assert sent_sids == ["sess-4", "sess-3", "sess-2"]

    for step in range(2, 5):
        now_val = base_ts + 3_300.0 + (step - 1) * 3_000.0
        # Keep only sess-4 inside active discovery window by updating mtime without touching last_call_ts.
        os.utime(paths["sess-4"], (now_val - 60, now_val - 60))
        r = cl_daemon.run_claude_keepalive_tick(
            cl_daemon.ClaudeTickOptions(
                projects_dir=projects,
                registry_path=reg,
                shadow_path=shadow,
                cfg={"keepalive": {"claude": _active_cfg(max_sessions=1, max_pings=3)}},
                now=now_val,
                send_fn=_ok_send,
            )
        )
        if step <= 3:
            assert r["sent"] == 1
        else:
            assert r["sent"] == 0 and r["skipped"]["fuse_exhausted"] == 1

    # Advance sess-4 with a real user turn -> fuse resets cleanly.
    new_ts_str = "2026-12-25T13:00:00.000Z"
    new_ts = cl_ka.parse_iso_ts(new_ts_str)
    assert new_ts is not None
    _write_transcript(projects, "sess-4", _valid_rows(str(root_cwd), ts=new_ts_str), mtime=new_ts)
    now_val = new_ts + 3_050.0
    r_reset = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=shadow,
            cfg={"keepalive": {"claude": _active_cfg(max_sessions=1, max_pings=3)}},
            now=now_val,
            send_fn=_ok_send,
        )
    )
    assert r_reset["sent"] == 1
    row = json.loads(reg.read_text(encoding="utf-8"))["sessions"]["sess-4"]
    assert row["pings_sent"] == 1 and row["aborted"] is False


def test_tick_finalize_preserves_concurrent_user_reset(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"
    base_ts = cl_ka.parse_iso_ts("2026-12-25T10:00:00.000Z")
    assert base_ts is not None
    _write_transcript(projects, "race-1", _valid_rows(str(root_cwd)), mtime=base_ts)
    reg = tmp_path / "claude_reg.json"

    def _racing_send(cand: cl_ka.ClaudeCandidate, _prompt: str, nonce: str) -> cl_ka.ClaudePingResult:
        cl_ka.update_claude_registry_locked(
            reg,
            lambda data: bool(
                data["sessions"].__setitem__(
                    cand.session_id,
                    cl_ka.sync_entry_with_candidate(
                        data["sessions"].get(cand.session_id),
                        cl_ka.ClaudeCandidate(**{**cand.__dict__, "last_call_ts": cand.last_call_ts + 50.0}),
                    ),
                )
                or True
            ),
        )
        return cl_ka.ClaudePingResult(True, nonce, base_ts + 3_050.0, cache_read_tokens=150_000, cache_write_tokens=1_000)

    cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=tmp_path / "s.jsonl",
            cfg={"keepalive": {"claude": _active_cfg()}},
            now=base_ts + 3_050.0,
            send_fn=_racing_send,
        )
    )
    row = json.loads(reg.read_text(encoding="utf-8"))["sessions"]["race-1"]
    assert row["pings_sent"] == 0
    assert row["last_call_ts"] == base_ts + 50.0


def test_daemon_loop_runs_claude_only_when_antigravity_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = _write_cfg(
        tmp_path / "config.json",
        {"keepalive": {"antigravity": {"mode": "off"}, "claude": {"mode": "active", "poll_seconds": 75}}},
    )
    claude_calls: list[int] = []
    ag_calls: list[int] = []

    def _fake_ag_tick(*_a: Any, **_k: Any) -> dict[str, Any]:
        ag_calls.append(1)
        return {}

    def _fake_claude_tick(*_a: Any, **_k: Any) -> dict[str, Any]:
        claude_calls.append(1)
        return {}

    monkeypatch.setattr(ag_daemon, "run_keepalive_tick", _fake_ag_tick)
    monkeypatch.setattr(ag_daemon, "run_claude_keepalive_tick", _fake_claude_tick)

    class _OneShotStop(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def is_set(self) -> bool:
            return self.calls > 0

        def wait(self, timeout: float | None = None) -> bool:
            self.calls += 1
            assert timeout is not None and 70.0 <= timeout <= 75.0
            return True

    assert ag_daemon.run_daemon_loop(stop_event=_OneShotStop(), config_path=cfg_path) == 0
    assert len(claude_calls) == 1
    assert ag_calls == []


def test_daemon_loop_claude_wait_does_not_exceed_poll_on_worker_race(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = _write_cfg(
        tmp_path / "config.json",
        {"keepalive": {"antigravity": {"mode": "off"}, "claude": {"mode": "active", "poll_seconds": 75}}},
    )
    main_tid = threading.get_ident()
    main_sampled = threading.Event()
    worker_done = threading.Event()
    main_calls = 0

    def _fake_monotonic() -> float:
        nonlocal main_calls
        if threading.get_ident() == main_tid:
            main_calls += 1
            if main_calls == 1:
                return 100.0
            if main_calls == 2:
                main_sampled.set()
                worker_done.wait(timeout=2.0)
                return 100.0001
            return 100.0006
        main_sampled.wait(timeout=2.0)
        return 100.0005

    def _fake_claude_tick(*_a: Any, **_k: Any) -> dict[str, Any]:
        main_sampled.wait(timeout=2.0)
        return {}

    monkeypatch.setattr(ag_daemon.time, "monotonic", _fake_monotonic)
    monkeypatch.setattr(ag_daemon, "run_claude_keepalive_tick", _fake_claude_tick)
    class _ObservedThread(threading.Thread):
        def run(self) -> None:
            try:
                super().run()
            finally:
                worker_done.set()

    monkeypatch.setattr(ag_daemon.threading, "Thread", _ObservedThread)
    waits: list[float | None] = []

    class _OneShotStop(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def is_set(self) -> bool:
            return self.calls > 0

        def wait(self, timeout: float | None = None) -> bool:
            self.calls += 1
            waits.append(timeout)
            return True

    assert ag_daemon.run_daemon_loop(stop_event=_OneShotStop(), config_path=cfg_path) == 0
    assert len(waits) == 1
    assert waits[0] is not None and 70.0 <= waits[0] <= 75.0
    assert waits[0] == pytest.approx(74.9999)


def test_daemon_loop_sleeps_60s_when_both_off(tmp_path: Path) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {})

    class _OneShotStop(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def is_set(self) -> bool:
            return self.calls > 0

        def wait(self, timeout: float | None = None) -> bool:
            self.calls += 1
            assert timeout == 60
            return True

    assert ag_daemon.run_daemon_loop(stop_event=_OneShotStop(), config_path=cfg_path) == 0


def test_has_commercial_claude_auth_and_env_isolation() -> None:
    assert cl_ka.has_commercial_claude_auth({}) is False
    assert cl_ka.has_commercial_claude_auth({"ANTHROPIC_API_KEY": ""}) is False
    assert cl_ka.has_commercial_claude_auth({"ANTHROPIC_API_KEY": "   "}) is False
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_USE_BEDROCK": "0"}) is False
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_USE_VERTEX": "false"}) is False
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_OAUTH_TOKEN": "tok-1"}) is False
    assert cl_ka.has_commercial_claude_auth({"ANTHROPIC_API_KEY": "sk-test"}) is True
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_USE_BEDROCK": "1"}) is True
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_USE_VERTEX": "TRUE"}) is True
    assert cl_ka.has_commercial_claude_auth({"CLAUDE_CODE_USE_FOUNDRY": "yes"}) is True

    raw_env = {"ANTHROPIC_API_KEY": "sk-test", "CLAUDE_CODE_OAUTH_TOKEN": "oauth-secret", "PATH": "/bin"}
    api_env = cl_ka.build_claude_ping_env("api_key", raw_env)
    assert api_env["ANTHROPIC_API_KEY"] == "sk-test"
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in api_env
    assert raw_env["CLAUDE_CODE_OAUTH_TOKEN"] == "oauth-secret"

    any_env = cl_ka.build_claude_ping_env("any", raw_env)
    assert any_env["CLAUDE_CODE_OAUTH_TOKEN"] == "oauth-secret"
    assert any_env is not raw_env
