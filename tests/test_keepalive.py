"""Unit and failure-mode tests for opt-in Antigravity cache keep-alive sidecar."""

from __future__ import annotations

import email.message
import io
import json
import os
import stat
import threading
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from hooks.harness_adapter import NormalizedToolCall
from hooks import config as guard_config
from hooks import policy_engine, pre_invocation
from integrations import antigravity_keepalive as ka
from services import keepalive_daemon as daemon


def _active_cfg(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "mode": "active",
        "interval_seconds": 240,
        "max_gap_seconds": 300,
        "max_pings": 6,
        "min_context_tokens": 100_000,
        "max_idle_after_user_seconds": 1_800,
        "poll_seconds": 15,
    }
    base.update(overrides)
    return base


def _write_cfg(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    guard_config.clear_config_cache()
    return path


def _make_entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversation_id": "conv-1",
        "model": "gemini-4-neon",
        "context_tokens": 180_000,
        "last_call_ts": 1000.0,
        "last_real_user_ts": 900.0,
        "last_ping_ts": None,
        "last_ping_nonce": None,
        "pings_sent": 0,
        "cooldown_until_ts": 0.0,
        "last_error": None,
        "archived": False,
    }
    base.update(overrides)
    return base


def test_default_config_keepalive_off(tmp_path: Path) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {})
    loaded = guard_config.load_runtime_config(cfg_path)
    assert loaded["config_error"] is None
    assert loaded["keepalive"]["antigravity"] == ka.DEFAULT_KEEPALIVE_CONFIG
    assert loaded["keepalive"]["antigravity"]["mode"] == "off"
    assert loaded["keepalive"]["antigravity"]["interval_seconds"] == 210
    assert loaded["keepalive"]["antigravity"]["max_pings"] == 6
    assert loaded["keepalive"]["antigravity"]["max_idle_after_user_seconds"] == 1_800


@pytest.mark.parametrize(
    "bad_block",
    [
        {"mode": "bad"},
        {"max_pings": 0},
        {"max_pings": 11},
        {"max_pings": True},
        {"interval_seconds": 600},
        {"interval_seconds": 240, "max_gap_seconds": 240},
        {"min_context_tokens": 1000},
        {"max_idle_after_user_seconds": 120},
        {"poll_seconds": 1},
    ],
)
def test_invalid_keepalive_config_fails_safe_off_nonblocking(tmp_path: Path, bad_block: dict[str, Any]) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {"keepalive": {"antigravity": bad_block}})
    loaded = guard_config.load_runtime_config(cfg_path)
    assert loaded["config_error"] is None
    assert loaded["keepalive_config_error"] is not None
    assert loaded["keepalive"]["antigravity"]["mode"] == "off"
    norm = NormalizedToolCall(
        harness="antigravity",
        canonical_tool="run_command",
        canonical_args={"CommandLine": "ls"},
        original_tool_name="run_command",
        original_tool_input={"CommandLine": "ls"},
        session_id="sess-1",
        step_idx=1,
        cwd=str(tmp_path),
        artifact_dir=None,
        mutated_paths=(),
        permission_mode=None,
    )
    assert policy_engine.apply_policy_packs(norm, loaded) is None


def test_keepalive_marker_does_not_reset_fuse() -> None:
    prompt = ka.HEARTBEAT_PROMPT_TEMPLATE.format(nonce="abcd1234", seq=3, max_pings=6)
    assert ka.is_keepalive_message(prompt) is True
    assert ka.is_keepalive_message("continue") is False
    prev = _make_entry(pings_sent=3, last_real_user_ts=500.0, last_ping_ts=900.0, cooldown_until_ts=0.0)
    updated = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-1",
            invocation_num=0,
            last_user_input=prompt,
            last_call_ts=1050.0,
            context_tokens=182_000,
            model="gemini-4-neon",
            now=1055.0,
            turn_kind="user_explicit",
            turn_step_idx=5,
        ),
    )
    assert updated["pings_sent"] == 3
    assert updated["last_real_user_ts"] == 500.0
    assert updated["last_call_ts"] == 1050.0
    assert updated["context_tokens"] == 182_000


def test_real_user_turn_resets_exhausted_fuse_and_advances_call_ts() -> None:
    prev = _make_entry(
        pings_sent=6,
        last_real_user_ts=100.0,
        last_call_ts=1000.0,
        last_ping_nonce="deadbeef",
        cooldown_until_ts=5000.0,
        last_error="boom",
        archived=True,
    )
    updated = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-1",
            invocation_num=0,
            last_user_input="continue",
            last_call_ts=1000.0,
            context_tokens=190_000,
            model="gemini-4-neon",
            now=2000.0,
            turn_kind="user_explicit",
            turn_step_idx=5,
        ),
    )
    assert updated["pings_sent"] == 0
    assert updated["last_call_ts"] == 2000.0
    assert updated["last_real_user_ts"] == 2000.0
    assert updated["cooldown_until_ts"] == 0.0
    assert updated["last_ping_nonce"] is None
    assert updated["last_error"] is None
    assert updated["archived"] is False


@pytest.mark.parametrize("bad_inv", [None, "0", True, False, 0.0, 1])
@pytest.mark.parametrize("user_text", ["real prompt", "", "   ", None])
def test_missing_or_invalid_invocation_num_or_empty_input_never_resets_fuse(
    tmp_path: Path, bad_inv: Any, user_text: Any
) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="conv-inv",
            invocation_num=0,
            last_user_input="start",
            last_call_ts=1000.0,
            context_tokens=180_000,
            model="gemini-4-neon",
            now=1000.0,
        ),
    )
    ka.update_registry_locked(
        reg,
        lambda r: r["conversations"]["conv-inv"].update({"pings_sent": 4, "last_real_user_ts": 1000.0}) or True,
    )
    payload: dict[str, Any] = {"conversationId": "conv-inv"}
    if bad_inv is not None:
        payload["invocationNum"] = bad_inv
    if user_text is not None:
        payload["lastUserInput"] = user_text
    ka.maybe_record_invocation(
        {"keepalive": {"antigravity": {"mode": "active"}}},
        payload,
        ka.InvocationMeta(last_call_ts=1200.0, context_tokens=185_000, model="gemini-4-neon", now=1500.0, turn_kind="user_explicit", turn_step_idx=5),
        registry_path=reg,
    )
    row = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["conv-inv"]
    assert row["pings_sent"] == 4
    assert row["last_real_user_ts"] == 1000.0


def test_post_compact_zero_ctx_resets_previous_context_tokens() -> None:
    prev = _make_entry(context_tokens=250_000)
    updated = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-cp",
            invocation_num=0,
            last_user_input="after compact",
            last_call_ts=1000.0,
            context_tokens=0,
            model="gemini-4-neon",
            now=1500.0,
            reset_context=True,
        ),
    )
    assert updated["context_tokens"] == 0


def test_tool_followup_does_not_reset_fuse() -> None:
    prev = _make_entry(pings_sent=2, last_real_user_ts=400.0, last_call_ts=900.0)
    updated = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-1",
            invocation_num=2,
            last_user_input="real prompt text",
            last_call_ts=950.0,
            context_tokens=185_000,
            model="gemini-4-neon",
            now=960.0,
            turn_kind="user_explicit",
            turn_step_idx=5,
        ),
    )
    assert updated["pings_sent"] == 2
    assert updated["last_real_user_ts"] == 400.0
    assert updated["last_call_ts"] == 950.0


def test_eligibility_window_and_wake_from_sleep() -> None:
    cfg = _active_cfg()
    entry = _make_entry(last_call_ts=1000.0, last_real_user_ts=1000.0)
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1239.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "too_soon")
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1240.0, run_state="RUN_STATE_IDLE", archived=False) == (True, "eligible")
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1300.0, run_state="RUN_STATE_IDLE", archived=False) == (True, "eligible")
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1301.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "stale_gap")


def test_eligibility_uses_last_ping_ts_anchor() -> None:
    cfg = _active_cfg()
    entry = _make_entry(last_call_ts=1000.0, last_ping_ts=1240.0, last_real_user_ts=1000.0, pings_sent=1)
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1290.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "too_soon")
    assert ka.evaluate_ping_eligibility(entry, cfg=cfg, now=1480.0, run_state="RUN_STATE_IDLE", archived=False) == (True, "eligible")


def test_eligibility_caps_and_idle_guard() -> None:
    cfg = _active_cfg()
    assert ka.evaluate_ping_eligibility(_make_entry(pings_sent=6), cfg=cfg, now=1250.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "fuse_exhausted")
    assert ka.evaluate_ping_eligibility(_make_entry(last_real_user_ts=100.0, last_call_ts=2000.0), cfg=cfg, now=2250.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "user_idle_cap")
    assert ka.evaluate_ping_eligibility(_make_entry(), cfg=cfg, now=1250.0, run_state="RUN_STATE_RUNNING", archived=False) == (False, "not_idle")
    assert ka.evaluate_ping_eligibility(_make_entry(), cfg=cfg, now=1250.0, run_state="RUN_STATE_IDLE", archived=True) == (False, "archived")
    assert ka.evaluate_ping_eligibility(_make_entry(context_tokens=50_000), cfg=cfg, now=1250.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "ctx_below_min")
    assert ka.evaluate_ping_eligibility(_make_entry(cooldown_until_ts=1400.0), cfg=cfg, now=1250.0, run_state="RUN_STATE_IDLE", archived=False) == (False, "cooldown")


def test_shadow_mode_never_invokes_agentapi(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    shadow = tmp_path / "keepalive_shadow.jsonl"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="conv-s",
            invocation_num=0,
            last_user_input="hello",
            last_call_ts=1000.0,
            context_tokens=150_000,
            model="gemini-4-neon",
            now=1000.0,
        ),
    )
    calls: list[tuple[str, str]] = []

    def _send(cid: str, prompt: str) -> tuple[bool, str | None]:
        calls.append((cid, prompt))
        return True, None

    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=shadow,
            cfg={"keepalive": {"antigravity": _active_cfg(mode="shadow")}},
            now=1250.0,
            fetch_fn=lambda _cid: ("RUN_STATE_IDLE", False, None),
            send_fn=_send,
        )
    )
    assert calls == []
    assert res["shadow"] == 1
    lines = [json.loads(ln) for ln in shadow.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 1
    assert lines[0]["conversation_id"] == "conv-s"
    assert lines[0]["reason"] == "eligible"


def test_get_conversation_error_skips_ping(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="conv-err",
            invocation_num=0,
            last_user_input="hello",
            last_call_ts=1000.0,
            context_tokens=150_000,
            model="gemini-4-neon",
            now=1000.0,
        ),
    )
    sent: list[str] = []

    def _record_send(cid: str, _prompt: str) -> tuple[bool, str | None]:
        sent.append(cid)
        return True, None

    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0,
            fetch_fn=lambda _cid: (None, False, "timeout"),
            send_fn=_record_send,
        )
    )
    assert sent == []
    assert res["sent"] == 0
    assert res["skipped"]["fetch_error"] == 1


def test_agentapi_failure_sets_cooldown(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="conv-f",
            invocation_num=0,
            last_user_input="hello",
            last_call_ts=1000.0,
            context_tokens=150_000,
            model="gemini-4-neon",
            now=1000.0,
        ),
    )
    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0,
            fetch_fn=lambda _cid: ("RUN_STATE_IDLE", False, None),
            send_fn=lambda _cid, _prompt: (False, "exit status 1"),
        )
    )
    assert res["sent"] == 0
    assert res["failed"] == 1
    data = json.loads(reg.read_text(encoding="utf-8"))
    entry = data["conversations"]["conv-f"]
    assert entry["pings_sent"] == 0
    assert entry["cooldown_until_ts"] == 1550.0
    assert entry["last_error"] == "exit status 1"


def test_active_tick_sends_without_model_flag_and_increments_fuse(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    captured_cmds: list[list[str]] = []

    class _Proc:
        returncode = 0
        stderr = ""
        stdout = ""

    def _fake_run(cmd: list[str], **_kwargs: Any) -> _Proc:
        captured_cmds.append(cmd)
        return _Proc()

    monkeypatch.setattr(daemon.subprocess, "run", _fake_run)
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="conv-ok",
            invocation_num=0,
            last_user_input="real message",
            last_call_ts=1000.0,
            context_tokens=180_000,
            model="gemini-4-neon",
            now=1000.0,
        ),
    )
    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0,
            fetch_fn=lambda _cid: ("RUN_STATE_IDLE", False, None),
        )
    )
    assert res["sent"] == 1
    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    assert cmd[:3] == ["agentapi", "send-message", "--as-user"]
    assert all(not part.startswith("--model") for part in cmd)
    assert cmd[3] == "conv-ok"
    assert ka.is_keepalive_message(cmd[4]) is True
    data = json.loads(reg.read_text(encoding="utf-8"))
    assert data["conversations"]["conv-ok"]["pings_sent"] == 1


def test_daemon_prunes_stale_entries(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="old-conv",
            invocation_num=0,
            last_user_input="hi",
            last_call_ts=100.0,
            context_tokens=150_000,
            model="gemini-4-neon",
            now=100.0,
        ),
    )
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(
            conversation_id="new-conv",
            invocation_num=0,
            last_user_input="hi",
            last_call_ts=90_000.0,
            context_tokens=150_000,
            model="gemini-4-neon",
            now=90_000.0,
        ),
    )
    daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=90_100.0,
            fetch_fn=lambda _cid: ("RUN_STATE_IDLE", False, None),
            send_fn=lambda _cid, _prompt: (True, None),
        )
    )
    data = json.loads(reg.read_text(encoding="utf-8"))
    assert "old-conv" not in data["conversations"]
    assert "new-conv" in data["conversations"]


def test_subagent_never_registered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {"keepalive": {"antigravity": _active_cfg(mode="active")}})
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reg = tmp_path / "keepalive_registry.json"
    monkeypatch.setattr(
        pre_invocation,
        "inspect_transcript_checkpoint",
        lambda _p, _c=None: pre_invocation.TranscriptScan(0, 100, {"is_subagent": True, "latest_call_ts": 1000.0, "latest_context_tokens": 150_000, "latest_model": "gemini-4-neon"}),
    )
    pre_invocation.handle_pre_invocation(
        {"conversationId": "sub-1", "invocationNum": 0, "initialNumSteps": 1, "lastUserInput": "work", "transcriptPath": str(tmp_path / "t.jsonl")},
        state_dir=str(state_dir),
        now=1010.0,
        keepalive_registry_path=reg,
    )
    assert not reg.exists()


def test_pre_invocation_registers_active_main_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_path = _write_cfg(tmp_path / "config.json", {"keepalive": {"antigravity": _active_cfg(mode="active")}})
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reg = tmp_path / "keepalive_registry.json"
    monkeypatch.setattr(
        pre_invocation,
        "inspect_transcript_checkpoint",
        lambda _p, _c=None: pre_invocation.TranscriptScan(0, 100, {"is_subagent": False, "latest_call_ts": 1000.0, "latest_context_tokens": 150_000, "latest_model": "gemini-4-neon", "last_turn_kind": "user_explicit", "last_turn_step_idx": 4}),
    )
    pre_invocation.handle_pre_invocation(
        {"conversationId": "main-1", "invocationNum": 0, "initialNumSteps": 5, "lastUserInput": "real question", "transcriptPath": str(tmp_path / "t.jsonl")},
        state_dir=str(state_dir),
        now=1010.0,
        keepalive_registry_path=reg,
    )
    data = json.loads(reg.read_text(encoding="utf-8"))
    entry = data["conversations"]["main-1"]
    assert entry["pings_sent"] == 0
    assert entry["context_tokens"] == 150_000
    assert entry["last_call_ts"] == 1010.0
    assert entry["last_real_user_ts"] == 1010.0


def test_sidecar_manifest_resolves_existing_script() -> None:
    root = Path(__file__).resolve().parent.parent
    manifest_path = root / "sidecars" / "cache-keepalive" / "sidecar.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["command"] == "python3"
    assert manifest["restart_policy"] == "always"
    assert "arguments" not in manifest
    assert "agent_permissions" not in manifest
    resolved = (manifest_path.parent / manifest["args"][0]).resolve()
    assert resolved == (root / "bin" / "cg_keepalive_sidecar.py").resolve()
    assert resolved.is_file()


@pytest.mark.parametrize(
    "bad_addr",
    ["http://127.0.0.1:8080", "user@127.0.0.1:8080", "evil.example.com:8080", "127.0.0.1:99999", "127.0.0.1:80/path", "127.0.0.1"],
)
def test_fetch_conversation_state_rejects_invalid_ls_address(bad_addr: str) -> None:
    res = daemon.fetch_conversation_state("conv-1", env={"ANTIGRAVITY_LS_ADDRESS": bad_addr, "ANTIGRAVITY_CSRF_TOKEN": "tok"})
    assert res == (None, False, "invalid_ls_addr")


def test_fetch_conversation_state_handles_404_500_invalid_json_missing_env_and_loopback_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert daemon.fetch_conversation_state("conv-1", env={}) == (None, False, "missing_ls_env")
    seen_handlers: list[Any] = []

    class _FakeResp:
        def __init__(self, body: str) -> None:
            self._body = body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def read(self) -> bytes:
            return self._body.encode("utf-8")

    def _make_opener(outcome: Any) -> Any:
        def _build_opener(*handlers: Any) -> Any:
            seen_handlers.extend(handlers)

            class _Opener:
                def open(self, _req: Any, timeout: float = 0) -> _FakeResp:
                    if isinstance(outcome, Exception):
                        raise outcome
                    return _FakeResp(str(outcome))

            return _Opener()

        return _build_opener

    env = {"ANTIGRAVITY_LS_ADDRESS": "127.0.0.1:4321", "ANTIGRAVITY_CSRF_TOKEN": "csrf"}
    monkeypatch.setattr(daemon.urllib.request, "build_opener", _make_opener(daemon.urllib.error.HTTPError("http://x", 404, "not found", email.message.Message(), io.BytesIO())))
    assert daemon.fetch_conversation_state("conv-1", env=env) == ("NOT_FOUND", True, None)
    assert any(getattr(h, "proxies", None) == {} for h in seen_handlers)

    monkeypatch.setattr(daemon.urllib.request, "build_opener", _make_opener(daemon.urllib.error.HTTPError("http://x", 500, "err", email.message.Message(), io.BytesIO())))
    assert daemon.fetch_conversation_state("conv-1", env=env) == (None, False, "http_500")

    monkeypatch.setattr(daemon.urllib.request, "build_opener", _make_opener("{bad json"))
    assert daemon.fetch_conversation_state("conv-1", env=env) == (None, False, "invalid_json")


@pytest.mark.parametrize("bad_cid", ["--model=flash", "-flag", "bad space", "../escape", ""])
def test_conversation_id_option_injection_rejected(bad_cid: str, tmp_path: Path) -> None:
    assert ka.is_valid_conversation_id(bad_cid) is False
    assert daemon.send_keepalive_message(bad_cid, "ping") == (False, "invalid_conversation_id")
    assert daemon.fetch_conversation_state(bad_cid, env={"ANTIGRAVITY_LS_ADDRESS": "127.0.0.1:1234", "ANTIGRAVITY_CSRF_TOKEN": "t"}) == (
        None,
        False,
        "invalid_conversation_id",
    )
    reg = tmp_path / "reg.json"
    assert ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id=bad_cid, invocation_num=0, last_user_input="hi", last_call_ts=1.0, context_tokens=200_000, model="m", now=1.0),
    ) is False
    assert not reg.exists()


def test_finalize_preserves_concurrent_real_user_reset(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-race", invocation_num=0, last_user_input="hi", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0, turn_kind="user_explicit", turn_step_idx=0),
    )

    def _send_with_concurrent_reset(_cid: str, _prompt: str) -> tuple[bool, str | None]:
        ka.record_invocation_snapshot(
            reg,
            ka.InvocationSnapshot(conversation_id="conv-race", invocation_num=0, last_user_input="new user msg", last_call_ts=1260.0, context_tokens=180_000, model="m", now=1260.0, turn_kind="user_explicit", turn_step_idx=1),
        )
        return True, None

    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0,
            fetch_fn=lambda _cid: ("RUN_STATE_IDLE", False, None),
            send_fn=_send_with_concurrent_reset,
        )
    )
    assert res["sent"] == 1
    row = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["conv-race"]
    assert row["pings_sent"] == 0
    assert row["last_real_user_ts"] == 1260.0


def test_inflight_reservation_blocks_concurrent_double_ping(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-dup", invocation_num=0, last_user_input="hi", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0),
    )
    sent_calls: list[str] = []

    def _dup_send(c2: str, _p2: str) -> tuple[bool, str | None]:
        sent_calls.append(f"dup:{c2}")
        return True, None

    def _send_with_second_tick(cid: str, _prompt: str) -> tuple[bool, str | None]:
        sent_calls.append(cid)
        daemon.run_keepalive_tick(
            daemon.TickOptions(
                registry_path=reg,
                shadow_path=tmp_path / "shadow.jsonl",
                cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
                now=1255.0,
                fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None),
                send_fn=_dup_send,
            )
        )
        return True, None

    daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "shadow.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0,
            fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None),
            send_fn=_send_with_second_tick,
        )
    )
    assert sent_calls == ["conv-dup"]


def test_shadow_log_dedup_mode_600_and_rotation(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    shadow = tmp_path / "keepalive_shadow.jsonl"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-sh", invocation_num=0, last_user_input="hi", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0),
    )
    seen: set[tuple[str, float]] = set()
    r1 = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg, shadow_path=shadow, cfg={"keepalive": {"antigravity": _active_cfg(mode="shadow")}},
            now=1250.0, fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None), seen_shadow=seen,
        )
    )
    r2 = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg, shadow_path=shadow, cfg={"keepalive": {"antigravity": _active_cfg(mode="shadow")}},
            now=1265.0, fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None), seen_shadow=seen,
        )
    )
    assert r1["shadow"] == 1
    assert r2["shadow"] == 0 and r2["skipped"]["shadow_dedup"] == 1
    if os.name != "nt":
        assert stat.S_IMODE(shadow.stat().st_mode) == 0o600
    shadow.write_bytes(b"x" * 262_144)
    r3 = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg, shadow_path=shadow, cfg={"keepalive": {"antigravity": _active_cfg(mode="shadow")}},
            now=1270.0, fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None),
        )
    )
    assert r3["shadow"] == 1
    assert shadow.with_name(shadow.name + ".1").is_file()


def test_archived_404_persists_until_real_user_turn_and_corrupt_registry_recovers(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    reg.write_text("{corrupt", encoding="utf-8")
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-a", invocation_num=0, last_user_input="hi", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0, turn_kind="user_explicit", turn_step_idx=0),
    )
    daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg, shadow_path=tmp_path / "s.jsonl", cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            now=1250.0, fetch_fn=lambda _c: ("NOT_FOUND", True, None), send_fn=lambda _c, _p: (True, None),
        )
    )
    assert json.loads(reg.read_text(encoding="utf-8"))["conversations"]["conv-a"]["archived"] is True
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-a", invocation_num=0, last_user_input="back", last_call_ts=1250.0, context_tokens=180_000, model="m", now=1300.0, turn_kind="user_explicit", turn_step_idx=1),
    )
    assert json.loads(reg.read_text(encoding="utf-8"))["conversations"]["conv-a"]["archived"] is False


def test_full_six_ping_lifecycle_and_daemon_idle_exit(tmp_path: Path) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-6", invocation_num=0, last_user_input="start", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0),
    )
    sent = 0
    for step in range(1, 8):
        now_ts = 1000.0 + step * 240.0
        res = daemon.run_keepalive_tick(
            daemon.TickOptions(
                registry_path=reg,
                shadow_path=tmp_path / "s.jsonl",
                cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
                now=now_ts,
                fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None),
                send_fn=lambda _c, _p: (True, None),
            )
        )
        if step <= 6:
            assert res["sent"] == 1
            sent += 1
        else:
            assert res["sent"] == 0
            assert res["skipped"]["fuse_exhausted"] == 1
    assert sent == 6

    cfg_path = _write_cfg(tmp_path / "cfg_off.json", {})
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

    assert daemon.run_daemon_loop(stop_event=_OneShotStop(), registry_path=reg, config_path=cfg_path) == 0


def test_reserve_and_send_uses_fresh_clock_when_now_omitted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reg = tmp_path / "keepalive_registry.json"
    ka.record_invocation_snapshot(
        reg,
        ka.InvocationSnapshot(conversation_id="conv-clk", invocation_num=0, last_user_input="start", last_call_ts=1000.0, context_tokens=180_000, model="m", now=1000.0),
    )
    ticks = iter([1250.0, 1250.0, 1251.0, 1252.0, 1258.0])
    monkeypatch.setattr(daemon.time, "time", lambda: next(ticks))
    res = daemon.run_keepalive_tick(
        daemon.TickOptions(
            registry_path=reg,
            shadow_path=tmp_path / "s.jsonl",
            cfg={"keepalive": {"antigravity": _active_cfg(mode="active")}},
            fetch_fn=lambda _c: ("RUN_STATE_IDLE", False, None),
            send_fn=lambda _c, _p: (True, None),
        )
    )
    assert res["sent"] == 1
    row = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["conv-clk"]
    assert row["last_ping_ts"] == 1258.0
