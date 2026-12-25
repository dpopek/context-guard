"""Regression and integration tests for Claude keep-alive review fixes and daemon paths."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any

import pytest

from bin import cg_keepalive_sidecar
from hooks import config as hooks_config
from integrations import claude_keepalive as cl_ka
from services import claude_keepalive_daemon as cl_daemon
from services import keepalive_daemon as ag_daemon


def _base_rows(cwd: str, *, ts: str = "2026-12-25T10:00:00.000Z", pm: str | None = "auto") -> list[dict[str, Any]]:
    asst: dict[str, Any] = {
        "type": "assistant",
        "timestamp": ts,
        "effort": "high",
        "message": {
            "model": "claude-opus-5-6",
            "stop_reason": "end_turn",
            "usage": {
                "input_tokens": 2,
                "cache_read_input_tokens": 149_000,
                "cache_creation_input_tokens": 1_500,
                "cache_creation": {"ephemeral_1h_input_tokens": 1_500, "ephemeral_5m_input_tokens": 0},
            },
        },
    }
    if pm is not None:
        asst["permissionMode"] = pm
    return [{"type": "user", "cwd": cwd, "permissionMode": "auto", "isMeta": True}, asst]


def _write_jsonl(
    projects_dir: Path,
    sid: str,
    rows: list[dict[str, Any]],
    *,
    slug: str = "proj-a",
    mtime: float | None = None,
) -> Path:
    proj = projects_dir / slug
    proj.mkdir(parents=True, exist_ok=True)
    path = proj / f"{sid}.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _make_fake_cli(tmp_path: Path) -> str:
    cli = tmp_path / "fake_claude"
    cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    cli.chmod(0o755)
    return str(cli)


def test_tail_ignores_sidechain_permission_mode(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    rows = _base_rows(str(root_cwd), pm="auto")
    rows.append({"type": "progress", "isSidechain": True, "permissionMode": "bypassPermissions"})
    path = _write_jsonl(tmp_path / "projects", "sidechain-pm-1", rows)
    res = cl_ka.inspect_claude_transcript(path)
    assert res.candidate is not None
    assert res.candidate.permission_mode == "auto"


def test_tail_rejects_unanswered_user_turn_but_allows_is_meta(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    rows_pending = _base_rows(str(root_cwd))
    rows_pending.append({"type": "user", "message": {"role": "user", "content": [{"type": "text", "text": "hi"}]}})
    pending_path = _write_jsonl(tmp_path / "projects", "pending-user-1", rows_pending)
    res_pending = cl_ka.inspect_claude_transcript(pending_path)
    assert res_pending.candidate is None
    assert res_pending.skip_reason == "mid_turn"

    rows_meta = _base_rows(str(root_cwd))
    rows_meta.append({"type": "user", "isMeta": True, "message": {"role": "user", "content": "meta"}})
    meta_path = _write_jsonl(tmp_path / "projects", "meta-user-1", rows_meta)
    res_meta = cl_ka.inspect_claude_transcript(meta_path)
    assert res_meta.candidate is not None
    assert res_meta.skip_reason is None


def test_inspect_rejects_relative_cwd_directory_and_deep_json(tmp_path: Path) -> None:
    proj = tmp_path / "projects" / "proj-a"
    proj.mkdir(parents=True)
    rel_path = _write_jsonl(tmp_path / "projects", "rel-cwd-1", _base_rows("relative/path"))
    res_rel = cl_ka.inspect_claude_transcript(rel_path)
    assert res_rel.candidate is None
    assert res_rel.skip_reason == "invalid_cwd"

    dir_jsonl = proj / "dir-entry.jsonl"
    dir_jsonl.mkdir()
    res_dir = cl_ka.inspect_claude_transcript(dir_jsonl)
    assert res_dir.candidate is None
    assert res_dir.skip_reason == "not_regular_file"

    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    deep_line = ("[" * 1_500) + ("0" + "]" * 1_500)
    deep_path = proj / "deep-json-1.jsonl"
    deep_path.write_text(
        deep_line + "\n" + "\n".join(json.dumps(r) for r in _base_rows(str(root_cwd))) + "\n",
        encoding="utf-8",
    )
    res_deep = cl_ka.inspect_claude_transcript(deep_path)
    assert res_deep.candidate is not None


def test_sync_entry_ignores_stale_candidate(tmp_path: Path) -> None:
    existing = {
        "session_id": "sess-1",
        "model": "claude-opus-5-6",
        "context_tokens": 180_000,
        "last_call_ts": 2_000.0,
        "file_size": 900,
        "file_mtime_ns": 900,
        "pings_sent": 1,
    }
    stale = cl_ka.ClaudeCandidate(
        session_id="sess-1",
        transcript_path=str(tmp_path / "sess-1.jsonl"),
        cwd=str(tmp_path),
        model="claude-sonnet-4-5",
        effort="low",
        permission_mode="auto",
        last_call_ts=1_500.0,
        context_tokens=110_000,
        file_size=500,
        file_mtime_ns=500,
    )
    synced = cl_ka.sync_entry_with_candidate(existing, stale)
    assert synced == existing


def test_verify_rejects_mixed_ttl_without_5m_only_flag() -> None:
    payload = {
        "is_error": False,
        "usage": {
            "cache_read_input_tokens": 149_000,
            "cache_creation_input_tokens": 1_000,
            "cache_creation": {"ephemeral_1h_input_tokens": 800, "ephemeral_5m_input_tokens": 200},
        },
    }
    ok, _read, _write, e5m_only, err, abort = cl_ka.verify_claude_ping_response(
        payload,
        expected_prev_ctx=150_000,
        cfg=cl_ka.DEFAULT_CLAUDE_KEEPALIVE_CONFIG,
    )
    assert ok is False
    assert e5m_only is False
    assert err == "response_mixed_ttl"
    assert abort is True


def test_discover_transcripts_filters_and_keeps_fresh_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 10_000.0
    projects = tmp_path / "projects"
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    fresh = _write_jsonl(projects, "fresh-1", _base_rows(str(root_cwd)), mtime=now - 30.0)
    _write_jsonl(projects, "stale-1", _base_rows(str(root_cwd)), mtime=now - 5_000.0)
    empty = projects / "proj-a" / "empty-1.jsonl"
    empty.write_text("", encoding="utf-8")
    os.utime(empty, (now - 10.0, now - 10.0))
    max_bytes = fresh.stat().st_size + 50
    big = projects / "proj-a" / "big-1.jsonl"
    big.write_text("x" * (max_bytes + 50), encoding="utf-8")
    os.utime(big, (now - 10.0, now - 10.0))
    (projects / "proj-a" / "dir-1.jsonl").mkdir()
    sub = projects / "proj-a" / "subagents"
    sub.mkdir()
    sub_file = sub / "agent-1.jsonl"
    sub_file.write_text("{}\n", encoding="utf-8")
    os.utime(sub_file, (now - 10.0, now - 10.0))

    linked_file = _write_jsonl(projects, "link-1", _base_rows(str(root_cwd)), mtime=now - 10.0)
    linked_parent_file = _write_jsonl(
        projects, "nested-link", _base_rows(str(root_cwd)), slug="linked-proj", mtime=now - 10.0
    )
    linked_parent = linked_parent_file.parent
    monkeypatch.setattr(cl_daemon, "check_unsafe_link", lambda p: Path(p) in {linked_file, linked_parent})

    found, skipped = cl_daemon.discover_claude_transcripts(
        projects, now=now, max_idle_seconds=3_480, max_transcript_bytes=max_bytes
    )
    assert found == [fresh]
    assert skipped["stale_gap"] == 1
    assert skipped["empty"] == 1
    assert skipped["transcript_too_large"] == 1
    assert skipped["not_regular_file"] == 1
    assert skipped["unsafe_link"] == 2


def test_send_ping_happy_path_errors_and_defense_in_depth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    transcript = _write_jsonl(tmp_path / "projects", "send-1", _base_rows(str(root_cwd)))
    cli_bin = _make_fake_cli(tmp_path)
    cand = cl_ka.ClaudeCandidate(
        session_id="send-1",
        transcript_path=str(transcript),
        cwd=str(root_cwd),
        model="claude-opus-5-6",
        effort="high",
        permission_mode="auto",
        last_call_ts=1_000.0,
        context_tokens=150_000,
        file_size=transcript.stat().st_size,
        file_mtime_ns=transcript.stat().st_mtime_ns,
    )
    captured: dict[str, Any] = {}

    class _FakePopen:
        def __init__(self, cmd: list[str], **kwargs: Any) -> None:
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            self.pid = 42424
            self.returncode = int(captured.get("rc", 0))

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            captured["timeout"] = timeout
            if captured.get("raise_timeout"):
                raise subprocess.TimeoutExpired(captured["cmd"], timeout or 10)
            return str(captured.get("stdout", "")), str(captured.get("stderr", ""))

        def kill(self) -> None:
            captured["killed"] = True

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)
    captured["stdout"] = json.dumps(
        {
            "is_error": False,
            "duration_ms": 1_234,
            "usage": {
                "cache_read_input_tokens": 149_000,
                "cache_creation_input_tokens": 1_000,
                "cache_creation": {"ephemeral_1h_input_tokens": 1_000, "ephemeral_5m_input_tokens": 0},
            },
        }
    )
    api_env = {"ANTHROPIC_API_KEY": "sk-test", "CLAUDE_CODE_OAUTH_TOKEN": "oauth-drop"}
    res = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg={"timeout_seconds": 30}, nonce="abc12345", now_fn=lambda: 5_000.0, cli_path=cli_bin, env=api_env
        ),
    )
    assert res.ok is True
    assert res.duration_ms == 1_234
    assert captured["kwargs"]["cwd"] == str(root_cwd)
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert "CLAUDE_CODE_OAUTH_TOKEN" not in captured["kwargs"]["env"]
    assert captured["kwargs"]["env"]["ANTHROPIC_API_KEY"] == "sk-test"
    assert captured["timeout"] == 30

    # Non-zero exit extracts JSON error field cleanly and caps stderr to 240 chars.
    captured["rc"] = 1
    captured["stdout"] = json.dumps({"error": "rate_limited", "secret": "ignore"})
    captured["stderr"] = ""
    err_json = cl_daemon.send_claude_keepalive_ping(
        cand, "ping", cl_daemon.ClaudePingOptions(cfg={}, nonce="n2", now_fn=lambda: 5_000.0, cli_path=cli_bin, env=api_env)
    )
    assert err_json.ok is False
    assert err_json.abort_session is False
    assert err_json.error == "rate_limited"

    captured["stderr"] = "E" * 300
    err_long = cl_daemon.send_claude_keepalive_ping(
        cand, "ping", cl_daemon.ClaudePingOptions(cfg={}, nonce="n3", now_fn=lambda: 5_000.0, cli_path=cli_bin, env=api_env)
    )
    assert err_long.error is not None and len(err_long.error) == 240

    # Invalid JSON stdout aborts session.
    captured["rc"] = 0
    captured["stderr"] = ""
    captured["stdout"] = "{not-json"
    bad_json = cl_daemon.send_claude_keepalive_ping(
        cand, "ping", cl_daemon.ClaudePingOptions(cfg={}, nonce="n4", now_fn=lambda: 5_000.0, cli_path=cli_bin, env=api_env)
    )
    assert bad_json.ok is False
    assert bad_json.abort_session is True
    assert bad_json.error == "invalid_json"

    # CLI missing returns non-aborting cli_not_found.
    missing = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(cfg={}, nonce="n5", now_fn=lambda: 5_000.0, cli_path=str(tmp_path / "absent"), env=api_env),
    )
    assert missing.error == "cli_not_found"
    assert missing.abort_session is False

    # Defense-in-depth validation blocks injected fields and relative cwd.
    for bad_cand, expected_err in (
        (cl_ka.ClaudeCandidate(**{**cand.__dict__, "model": "--bad"}), "invalid_model"),
        (cl_ka.ClaudeCandidate(**{**cand.__dict__, "effort": "--max"}), "invalid_effort"),
        (cl_ka.ClaudeCandidate(**{**cand.__dict__, "permission_mode": "--auto"}), "invalid_permission_mode"),
        (cl_ka.ClaudeCandidate(**{**cand.__dict__, "cwd": "rel/dir"}), "invalid_cwd"),
    ):
        rejected = cl_daemon.send_claude_keepalive_ping(
            bad_cand, "ping", cl_daemon.ClaudePingOptions(cfg={}, nonce="n6", now_fn=lambda: 5_000.0, cli_path=cli_bin)
        )
        assert rejected.abort_session is True
        assert rejected.error == expected_err


def test_send_ping_timeout_terminates_process_group(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    transcript = _write_jsonl(tmp_path / "projects", "timeout-1", _base_rows(str(root_cwd)))
    cli_bin = _make_fake_cli(tmp_path)
    cand = cl_ka.ClaudeCandidate(
        session_id="timeout-1",
        transcript_path=str(transcript),
        cwd=str(root_cwd),
        model="claude-opus-5-6",
        effort="high",
        permission_mode="auto",
        last_call_ts=1_000.0,
        context_tokens=150_000,
        file_size=transcript.stat().st_size,
        file_mtime_ns=transcript.stat().st_mtime_ns,
    )
    events: list[str] = []

    class _TimeoutPopen:
        def __init__(self, _cmd: list[str], **_kwargs: Any) -> None:
            self.pid = 7777
            self.returncode: int | None = None
            self.first = True

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            if self.first:
                self.first = False
                raise subprocess.TimeoutExpired(["claude"], timeout or 10)
            events.append("drained")
            return "", ""

        def kill(self) -> None:
            events.append("killed")

    def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        events.append(f"run:{' '.join(cmd)}")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "Popen", _TimeoutPopen)
    monkeypatch.setattr(subprocess, "run", _fake_run)
    if hasattr(os, "killpg"):
        monkeypatch.setattr(os, "killpg", lambda pid, sig: events.append(f"killpg:{pid}:{sig}"))
    res = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg={"timeout_seconds": 15}, nonce="t1", now_fn=lambda: 5_000.0, cli_path=cli_bin, env={"ANTHROPIC_API_KEY": "sk-test"}
        ),
    )
    assert res.ok is False
    assert res.abort_session is False
    assert res.error == "cli_timeout"
    assert "drained" in events
    assert any(
        e.startswith(("killpg:7777:", "run:taskkill /PID 7777 ")) or e == "killed" for e in events
    )


def test_shadow_log_rotation_and_empty_path_prune_and_corrupt_registry(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"
    base_ts = cl_ka.parse_iso_ts("2026-12-25T10:00:00.000Z")
    assert base_ts is not None
    _write_jsonl(projects, "shadow-rot-1", _base_rows(str(root_cwd), ts="2026-12-25T10:00:00.000Z"), mtime=base_ts)
    shadow = tmp_path / "claude_shadow.jsonl"
    shadow.write_text("x" * 262_144, encoding="utf-8")
    reg = tmp_path / "claude_reg.json"
    reg.write_text("{corrupt", encoding="utf-8")
    summary = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=shadow,
            cfg={"keepalive": {"claude": {"mode": "shadow"}}},
            now=base_ts + 3_050.0,
        )
    )
    assert summary["shadow"] == 1
    assert shadow.with_name(shadow.name + ".1").is_file()
    assert shadow.is_file()
    assert shadow.stat().st_size < 10_000

    # Stale entries are pruned even when discover_claude_transcripts returns no paths.
    empty_projects = tmp_path / "empty_projects"
    empty_projects.mkdir()
    reg_stale = tmp_path / "stale_reg.json"
    reg_stale.write_text(
        json.dumps({"schema_version": 1, "sessions": {"old-1": {"last_call_ts": 1.0, "last_ping_ts": None}}}),
        encoding="utf-8",
    )
    cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=empty_projects,
            registry_path=reg_stale,
            shadow_path=tmp_path / "s2.jsonl",
            cfg={"keepalive": {"claude": {"mode": "shadow"}}},
            now=base_ts + 3_050.0,
        )
    )
    assert json.loads(reg_stale.read_text(encoding="utf-8"))["sessions"] == {}


def test_inflight_reservation_blocks_concurrent_double_ping(tmp_path: Path) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    projects = tmp_path / "projects"
    base_ts = cl_ka.parse_iso_ts("2026-12-25T10:00:00.000Z")
    assert base_ts is not None
    _write_jsonl(projects, "inflight-1", _base_rows(str(root_cwd)), mtime=base_ts)
    reg = tmp_path / "reg.json"
    now = base_ts + 3_050.0
    reg.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "sessions": {
                    "inflight-1": {
                        "session_id": "inflight-1",
                        "last_call_ts": base_ts,
                        "cooldown_until_ts": now + 60.0,
                        "pings_sent": 0,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    sent: list[str] = []

    def _record_send(cand: cl_ka.ClaudeCandidate, _p: str, n: str) -> cl_ka.ClaudePingResult:
        sent.append(cand.session_id)
        return cl_ka.ClaudePingResult(True, n, now)

    summary = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg,
            shadow_path=tmp_path / "s.jsonl",
            cfg={"keepalive": {"claude": {"mode": "active"}}},
            now=now,
            send_fn=_record_send,
        )
    )
    assert sent == []
    assert summary["sent"] == 0
    assert summary["skipped"]["cooldown"] == 1


def test_sidecar_once_preserves_antigravity_keys_and_isolates_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(
        cg_keepalive_sidecar,
        "run_keepalive_tick",
        lambda: {"mode": "off", "checked": 0, "sent": 0, "shadow": 0, "failed": 0, "skipped": {}},
    )
    monkeypatch.setattr(
        cg_keepalive_sidecar,
        "run_claude_keepalive_tick",
        lambda: {"mode": "shadow", "checked": 1, "sent": 0, "shadow": 1, "failed": 0, "aborted": 0, "skipped": {}},
    )
    assert cg_keepalive_sidecar.main(["--once"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mode"] == "off"
    assert data["checked"] == 0
    assert data["claude"]["mode"] == "shadow"
    assert data["claude"]["shadow"] == 1

    def _boom() -> dict[str, Any]:
        raise RuntimeError("ag failure")

    monkeypatch.setattr(cg_keepalive_sidecar, "run_keepalive_tick", _boom)
    assert cg_keepalive_sidecar.main(["--once"]) == 1
    data_err = json.loads(capsys.readouterr().out)
    assert data_err["mode"] == "error"
    assert data_err["claude"]["mode"] == "shadow"


def test_daemon_loop_dual_harness_does_not_starve_antigravity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "keepalive": {
                    "antigravity": {"mode": "active", "poll_seconds": 5},
                    "claude": {"mode": "active", "poll_seconds": 60},
                }
            }
        ),
        encoding="utf-8",
    )
    claude_started = threading.Event()
    release_claude = threading.Event()
    ag_times: list[float] = []

    def _slow_claude(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        claude_started.set()
        release_claude.wait(timeout=2.0)
        raise RuntimeError("transient claude boom")

    def _fast_ag(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        ag_times.append(time.monotonic())
        return {}

    monkeypatch.setattr(ag_daemon, "run_claude_keepalive_tick", _slow_claude)
    monkeypatch.setattr(ag_daemon, "run_keepalive_tick", _fast_ag)

    class _TwoLoopStop(threading.Event):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def is_set(self) -> bool:
            return self.calls >= 1

        def wait(self, timeout: float | None = None) -> bool:
            self.calls += 1
            assert timeout is not None and timeout <= 5.0
            assert claude_started.wait(timeout=1.0)
            release_claude.set()
            return True

    t0 = time.monotonic()
    assert ag_daemon.run_daemon_loop(stop_event=_TwoLoopStop(), config_path=cfg_path) == 0
    elapsed = time.monotonic() - t0
    assert claude_started.is_set()
    assert len(ag_times) == 1
    assert elapsed < 1.5


def test_config_non_dict_keepalive_and_claude_error_isolation(tmp_path: Path) -> None:
    cfg_non_dict = tmp_path / "bad_ka.json"
    cfg_non_dict.write_text(json.dumps({"keepalive": "active"}), encoding="utf-8")
    loaded_bad = hooks_config.load_runtime_config(cfg_non_dict)
    assert loaded_bad["keepalive"]["antigravity"]["mode"] == "off"
    assert loaded_bad["keepalive"]["claude"]["mode"] == "off"
    assert loaded_bad.get("keepalive_config_error") is not None

    cfg_cl_bad = tmp_path / "bad_cl.json"
    cfg_cl_bad.write_text(
        json.dumps(
            {
                "keepalive": {
                    "antigravity": {"mode": "active"},
                    "claude": {"mode": "active", "max_pings": 99},
                }
            }
        ),
        encoding="utf-8",
    )
    loaded_cl_bad = hooks_config.load_runtime_config(cfg_cl_bad)
    assert loaded_cl_bad["keepalive"]["antigravity"]["mode"] == "active"
    assert loaded_cl_bad["keepalive"]["claude"]["mode"] == "off"
    assert loaded_cl_bad.get("claude_keepalive_config_error") is not None


def test_daemon_loop_warns_on_claude_config_error_when_both_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = tmp_path / "bad_cl.json"
    cfg_path.write_text(
        json.dumps({"keepalive": {"claude": {"mode": "active", "max_pings": 99}}}),
        encoding="utf-8",
    )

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
    assert "claude keepalive forced off" in capsys.readouterr().err


def test_send_ping_requires_api_key_by_default_and_allows_any(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    transcript = _write_jsonl(tmp_path / "projects", "auth-1", _base_rows(str(root_cwd)))
    cli_bin = _make_fake_cli(tmp_path)
    cand = cl_ka.ClaudeCandidate(
        session_id="auth-1",
        transcript_path=str(transcript),
        cwd=str(root_cwd),
        model="claude-opus-5-6",
        effort="high",
        permission_mode="auto",
        last_call_ts=1_000.0,
        context_tokens=150_000,
        file_size=transcript.stat().st_size,
        file_mtime_ns=transcript.stat().st_mtime_ns,
    )
    seen_envs: list[dict[str, str] | None] = []

    class _FakePopen:
        def __init__(self, _cmd: list[str], **kwargs: Any) -> None:
            seen_envs.append(kwargs.get("env"))
            self.pid = 5151
            self.returncode = 0

        def communicate(self, timeout: float | None = None) -> tuple[str, str]:
            _ = timeout
            return (
                json.dumps(
                    {
                        "is_error": False,
                        "duration_ms": 100,
                        "usage": {
                            "cache_read_input_tokens": 149_000,
                            "cache_creation_input_tokens": 1_000,
                            "cache_creation": {"ephemeral_1h_input_tokens": 1_000, "ephemeral_5m_input_tokens": 0},
                        },
                    }
                ),
                "",
            )

    monkeypatch.setattr(subprocess, "Popen", _FakePopen)

    no_key = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(cfg={}, nonce="a1", now_fn=lambda: 5_000.0, cli_path=cli_bin, env={"CLAUDE_CODE_OAUTH_TOKEN": "tok"}),
    )
    assert no_key.ok is False
    assert no_key.error == "api_key_required"
    assert no_key.abort_session is False
    assert seen_envs == []

    bad_mode = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg={"auth_mode": "oauth"}, nonce="a2", now_fn=lambda: 5_000.0, cli_path=cli_bin, env={"ANTHROPIC_API_KEY": "sk-test"}
        ),
    )
    assert bad_mode.ok is False
    assert bad_mode.error == "invalid_auth_mode"
    assert bad_mode.abort_session is True
    assert seen_envs == []

    bedrock_ok = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg={"auth_mode": "api_key"},
            nonce="a3",
            now_fn=lambda: 5_000.0,
            cli_path=cli_bin,
            env={"CLAUDE_CODE_USE_BEDROCK": "1", "CLAUDE_CODE_OAUTH_TOKEN": "drop-me"},
        ),
    )
    assert bedrock_ok.ok is True
    assert seen_envs[-1] is not None and "CLAUDE_CODE_OAUTH_TOKEN" not in seen_envs[-1]

    any_ok = cl_daemon.send_claude_keepalive_ping(
        cand,
        "ping",
        cl_daemon.ClaudePingOptions(
            cfg={"auth_mode": "any"},
            nonce="a4",
            now_fn=lambda: 5_000.0,
            cli_path=cli_bin,
            env={"CLAUDE_CODE_OAUTH_TOKEN": "keep-me"},
        ),
    )
    assert any_ok.ok is True
    assert seen_envs[-1] is not None and seen_envs[-1]["CLAUDE_CODE_OAUTH_TOKEN"] == "keep-me"


def test_tick_skips_active_without_api_key_and_shadow_reports_readiness(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    projects = tmp_path / "projects"
    root_cwd = tmp_path / "project"
    root_cwd.mkdir()
    now = 10_000.0
    ts_iso = "1970-01-01T01:55:00.000Z"  # epoch 6900 -> idle 3100s (in 3000..3480s window)
    _write_jsonl(projects, "tick-auth-1", _base_rows(str(root_cwd), ts=ts_iso), mtime=now - 60.0)
    reg_path = tmp_path / "reg.json"
    shadow_path = tmp_path / "shadow.jsonl"
    cli_bin = _make_fake_cli(tmp_path)

    active_res = cl_daemon.run_claude_keepalive_tick(
        cl_daemon.ClaudeTickOptions(
            projects_dir=projects,
            registry_path=reg_path,
            shadow_path=shadow_path,
            cfg={"keepalive": {"claude": {"mode": "active"}}},
            now=now,
            cli_path=cli_bin,
            env={},
        )
    )
    assert active_res["sent"] == 0
    assert active_res["skipped"]["api_key_required"] == 1
    assert not reg_path.exists()
    assert "api_key_required" in capsys.readouterr().err

    for env_map, expected_ready in (({}, False), ({"ANTHROPIC_API_KEY": "sk-test"}, True)):
        shadow_res = cl_daemon.run_claude_keepalive_tick(
            cl_daemon.ClaudeTickOptions(
                projects_dir=projects,
                registry_path=reg_path,
                shadow_path=shadow_path,
                cfg={"keepalive": {"claude": {"mode": "shadow"}}},
                now=now,
                env=env_map,
            )
        )
        assert shadow_res["shadow"] == 1
        last_evt = json.loads(shadow_path.read_text(encoding="utf-8").splitlines()[-1])
        assert last_evt["auth_mode"] == "api_key"
        assert last_evt["commercial_auth_ready"] is expected_ready
