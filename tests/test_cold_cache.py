from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from core.cold_cache import (
    ANTIGRAVITY_COMPACTION_PROFILE,
    CLAUDE_IDLE_COMPACT_MIN_TOKENS,
    COLD_GAP_MINUTES,
    COMPACTION_PROFILES,
    MIN_CONTEXT_TOKENS,
    CompactionProfile,
    LastCall,
    classify_compaction_tier,
    claude_idle_compact_min_tokens,
    claude_last_call,
    cold_hint,
    parse_iso_ts,
    read_tail,
    resolve_compaction_profile,
    resolve_session_compaction_profile,
)
from core.contracts import fold_antigravity_step_metrics, parse_antigravity_step_metrics
from hooks.pre_invocation import (
    HARD_CONTEXT_TOKENS,
    PLAN_MODE_LOSS_WARN_TOKENS,
    SOFT_CONTEXT_TOKENS,
    handle_pre_invocation,
    handle_user_prompt_submit,
)
from services.harness_status import is_cg_command
from tests.helpers import read_session_state
from services.installer_service import format_hook_script_path, install_all, resolve_python_command, uninstall_all

BASE = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc).timestamp()


def _assistant(ts: str, ctx: int, **extra: Any) -> str:
    usage = {"input_tokens": 2, "cache_read_input_tokens": ctx - 2, "cache_creation_input_tokens": 0}
    return json.dumps({"type": "assistant", "isSidechain": False, "timestamp": ts, "message": {"usage": usage}, **extra})


def test_parse_iso_ts_accepts_z_any_fraction_and_naive_as_utc() -> None:
    assert parse_iso_ts("2026-12-04T10:00:00Z") == BASE
    assert parse_iso_ts("2026-12-04T10:00:00.5Z") == BASE + 0.5
    assert parse_iso_ts("2026-12-04T10:00:00.123456789Z") == pytest.approx(BASE + 0.123456)
    assert parse_iso_ts("2026-12-04T10:00:00") == BASE
    assert parse_iso_ts("2026-12-04T11:00:00+01:00") == BASE
    for bad in ("", "yesterday", None, 17, True):
        assert parse_iso_ts(bad) is None


def test_cold_hint_thresholds_per_harness() -> None:
    now, big = BASE + 3600, MIN_CONTEXT_TOKENS
    assert COLD_GAP_MINUTES == {"claude": 60, "antigravity": 6}
    assert cold_hint("claude", LastCall(BASE, big), now) is not None
    assert cold_hint("claude", LastCall(BASE + 60, big), now) is None  # 59 min
    assert cold_hint("claude", LastCall(BASE, big - 1), now) is None
    assert cold_hint("antigravity", LastCall(now - 360, 70_000), now) is not None
    assert cold_hint("antigravity", LastCall(now - 300, 70_000), now) is None  # 5 min
    assert cold_hint("antigravity", LastCall(now - 360, 69_999), now) is None
    assert cold_hint("codex", LastCall(BASE, big), now) is None
    assert cold_hint("claude", None, now) is None
    assert cold_hint("claude", LastCall(now + 600, big), now) is None  # clock skew


def test_cold_hint_message_quotes_gap_and_context() -> None:
    msg = cold_hint("claude", LastCall(BASE, 183_400), BASE + 75 * 60)
    assert msg is not None and msg.startswith("CONTEXT-GUARD COLD CACHE:")
    assert "was 75 min ago" in msg and "about 183k tokens" in msg and "`/compact`" in msg
    assert "was 5 h ago" in (cold_hint("claude", LastCall(BASE, 183_400), BASE + 359 * 60) or "")


def test_claude_last_call_takes_latest_main_thread_call() -> None:
    tail = "\n".join([
        _assistant("2026-12-04T09:00:00.000Z", 150_000),
        json.dumps({"type": "user", "timestamp": "2026-12-04T09:01:00.000Z"}),
        _assistant("2026-12-04T09:30:00.000Z", 120_000, isSidechain=True),
    ])
    assert claude_last_call(tail) == LastCall(parse_iso_ts("2026-12-04T09:00:00.000Z") or 0.0, 150_000)


def test_claude_last_call_none_after_compaction_without_calls_or_on_bad_timestamp() -> None:
    boundary = json.dumps({"type": "system", "subtype": "compact_boundary", "timestamp": "2026-12-04T09:05:00.000Z"})
    assert claude_last_call(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + boundary) is None
    assert claude_last_call("") is None
    assert claude_last_call('{"type": "user"}\n{bad json') is None
    newest_bad = _assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + _assistant("not-a-date", 150_000)
    assert claude_last_call(newest_bad) is None


def test_claude_last_call_skips_zero_usage_records() -> None:
    synthetic = json.dumps({"type": "assistant", "isSidechain": False, "timestamp": "2026-12-04T09:40:00.000Z",
                            "message": {"model": "<synthetic>", "usage": {"input_tokens": 0, "output_tokens": 0}}})
    last = claude_last_call(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + synthetic)
    assert last is not None and last.ts == parse_iso_ts("2026-12-04T09:00:00.000Z")


def test_claude_last_call_keeps_records_with_unicode_line_separators_whole() -> None:
    older = _assistant("2026-12-04T08:00:00.000Z", 150_000)
    newest = json.dumps({"type": "assistant", "isSidechain": False, "timestamp": "2026-12-04T10:00:05.000Z",
                         "message": {"content": "a\u2028b\u2029c\x85d",
                                     "usage": {"input_tokens": 2, "cache_read_input_tokens": 149_998}}}, ensure_ascii=False)
    last = claude_last_call(older + "\n" + newest + "\n")
    assert last is not None and last.ts == parse_iso_ts("2026-12-04T10:00:05.000Z")


def _cached_call(ctx: int, five_min: int = 0, one_hour: int = 0, ts: str = "2026-12-04T09:00:00.000Z") -> str:
    usage = {"input_tokens": 2, "cache_read_input_tokens": ctx - 2 - five_min - one_hour,
             "cache_creation_input_tokens": five_min + one_hour,
             "cache_creation": {"ephemeral_5m_input_tokens": five_min, "ephemeral_1h_input_tokens": one_hour}}
    return json.dumps({"type": "assistant", "isSidechain": False, "timestamp": ts, "message": {"usage": usage}})


def test_claude_last_call_flags_calls_that_wrote_only_five_minute_cache() -> None:
    assert claude_last_call(_cached_call(215_000, five_min=900)) == LastCall(BASE - 3600, 215_000, short_ttl=True)
    assert claude_last_call(_cached_call(215_000, one_hour=900)) == LastCall(BASE - 3600, 215_000, short_ttl=False)
    assert claude_last_call(_cached_call(215_000)) == LastCall(BASE - 3600, 215_000, short_ttl=False)
    assert claude_last_call(_assistant("2026-12-04T09:00:00.000Z", 215_000)) == LastCall(BASE - 3600, 215_000)


def test_claude_idle_compact_threshold_follows_documented_default_floor_and_env() -> None:
    key = "CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS"
    assert CLAUDE_IDLE_COMPACT_MIN_TOKENS == 200_000
    assert claude_idle_compact_min_tokens({}, []) == 200_000
    assert claude_idle_compact_min_tokens({key: "150000"}, []) == 150_000
    assert claude_idle_compact_min_tokens({key: "50000"}, []) == 100_000  # raised to the 100k floor
    for bad in ("", "abc", "0", "-5", "1.5"):
        assert claude_idle_compact_min_tokens({key: bad}, []) == 200_000
    assert claude_idle_compact_min_tokens({}, [{"env": {key: "120000"}}]) == 120_000


def test_claude_idle_compact_threshold_is_none_when_settings_or_env_turn_it_off() -> None:
    assert claude_idle_compact_min_tokens({"DISABLE_AUTO_COMPACT": "1"}, []) is None
    assert claude_idle_compact_min_tokens({"DISABLE_AUTO_COMPACT": "0"}, []) == 200_000
    assert claude_idle_compact_min_tokens({}, [{"env": {"DISABLE_AUTO_COMPACT": "true"}}]) is None
    assert claude_idle_compact_min_tokens({}, [{"idleCompaction": False}]) is None
    assert claude_idle_compact_min_tokens({}, [{"autoCompactEnabled": False}]) is None
    assert claude_idle_compact_min_tokens({}, [{"idleCompaction": False}, {"idleCompaction": True}]) == 200_000
    assert claude_idle_compact_min_tokens({}, [{"idleCompaction": "false"}]) == 200_000  # not a boolean: ignored

def test_read_tail_drops_partial_first_line_and_fails_quiet(tmp_path: Path) -> None:
    p = tmp_path / "t.jsonl"
    raw = ("A" * 100 + "\nsecond\n").encode("utf-8")
    p.write_bytes(raw)
    assert read_tail(str(p), max_bytes=10) == "second\n"
    assert read_tail(str(p)) == raw.decode("utf-8")
    crlf = tmp_path / "crlf.jsonl"
    crlf.write_bytes(b"A" * 100 + b"\r\nsecond\r\n")
    assert read_tail(str(crlf), max_bytes=10) == "second\r\n"
    assert read_tail(str(tmp_path / "missing.jsonl")) == ""
    assert read_tail(str(tmp_path)) == ""
    big = tmp_path / "big.jsonl"  # Review Focus 3: the call record is cut, only tool output follows
    big.write_text(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n" + json.dumps({"type": "user", "x": "y" * 5000}) + "\n", encoding="utf-8")
    assert claude_last_call(read_tail(str(big), max_bytes=4000)) is None


def test_user_prompt_submit_adds_context_only_when_cold(tmp_path: Path) -> None:
    t = tmp_path / "s.jsonl"
    t.write_text(_assistant("2026-12-04T09:00:00.000Z", 150_000) + "\n", encoding="utf-8")
    base = parse_iso_ts("2026-12-04T09:00:00.000Z") or 0.0
    out = handle_user_prompt_submit({"transcript_path": str(t), "hook_event_name": "UserPromptSubmit"}, now=base + 61 * 60)
    assert out["hookSpecificOutput"]["hookEventName"] == "UserPromptSubmit"
    assert out["hookSpecificOutput"]["additionalContext"].startswith("CONTEXT-GUARD COLD CACHE:")
    assert handle_user_prompt_submit({"transcript_path": str(t)}, now=base + 10 * 60) == {}
    assert handle_user_prompt_submit({"transcript_path": str(tmp_path / "missing.jsonl")}, now=base + 61 * 60) == {}
    assert handle_user_prompt_submit("not a dict", now=base) == {}


@pytest.fixture
def claude_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    for var in ("CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS", "DISABLE_AUTO_COMPACT"):
        monkeypatch.delenv(var, raising=False)
    return home


def _write_settings(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _prompt_after_87_min(tmp_path: Path, record: str, cwd: Path | None = None) -> dict[str, Any]:
    t = tmp_path / "s.jsonl"
    t.write_text(record + "\n", encoding="utf-8")
    payload: dict[str, Any] = {"transcript_path": str(t), **({"cwd": str(cwd)} if cwd else {})}
    return handle_user_prompt_submit(payload, now=BASE - 3600 + 87 * 60)


def test_user_prompt_submit_defers_to_native_idle_compaction_at_its_threshold(tmp_path: Path, claude_home: Path) -> None:
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, one_hour=900)) == {}
    assert _prompt_after_87_min(tmp_path, _cached_call(199_999, one_hour=900)) != {}
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, five_min=900)) != {}  # 5-min TTL: no idle compaction


def test_user_prompt_submit_hints_above_threshold_when_idle_compaction_is_off(tmp_path: Path, claude_home: Path) -> None:
    project = tmp_path / "project"
    _write_settings(project / ".claude" / "settings.local.json", {"idleCompaction": False})
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, one_hour=900), cwd=project) != {}
    _write_settings(project / ".claude" / "settings.local.json", {"idleCompaction": True})
    _write_settings(project / ".claude" / "settings.json", {"idleCompaction": False})
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, one_hour=900), cwd=project) == {}  # local wins
    _write_settings(claude_home / ".claude" / "settings.json", {"autoCompactEnabled": False})
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, one_hour=900)) != {}
    (claude_home / ".claude" / "settings.json").write_text("{broken", encoding="utf-8")
    assert _prompt_after_87_min(tmp_path, _cached_call(215_000, one_hour=900)) == {}


def test_user_prompt_submit_cli_dispatches_on_harness_flag_and_exits_zero(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parent.parent / "hooks" / "pre_invocation.py"
    t = tmp_path / "s.jsonl"
    two_hours_ago = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    t.write_text(_assistant(two_hours_ago, 150_000) + "\n", encoding="utf-8")

    def run(stdin: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(script), "--harness", "claude"], input=stdin, text=True, capture_output=True, check=False)

    cold = run(json.dumps({"transcript_path": str(t)}))
    assert cold.returncode == 0 and "COLD CACHE" in json.loads(cold.stdout)["hookSpecificOutput"]["additionalContext"]
    for stdin in ("{bad json", json.dumps({"transcript_path": str(tmp_path / "none.jsonl")})):
        proc = run(stdin)
        assert proc.returncode == 0 and json.loads(proc.stdout) == {}


def test_installer_registers_and_removes_claude_prompt_hint(tmp_path: Path) -> None:
    claude_cfg, cursor_cfg, codex_cfg, codex_toml = (tmp_path / n for n in ("claude.json", "cursor.json", "codex.json", "config.toml"))
    foreign = {"hooks": [{"type": "command", "command": "echo foreign"}]}
    claude_cfg.write_text(json.dumps({"hooks": {"UserPromptSubmit": [foreign]}}), encoding="utf-8")
    for cfg in (cursor_cfg, codex_cfg):
        cfg.write_text("{}", encoding="utf-8")
    codex_toml.write_text('model = "gpt-6.1-sol"\n', encoding="utf-8")
    plugin_root = Path(__file__).resolve().parent.parent
    cmd = f"{resolve_python_command()} {format_hook_script_path(plugin_root / 'hooks' / 'pre_invocation.py')} --harness claude"
    expected = {"hooks": [{"type": "command", "command": cmd, "timeout": 5}]}
    install_all(plugin_root, claude_cfg, cursor_cfg, codex_cfg, codex_toml)
    install_all(plugin_root, claude_cfg, cursor_cfg, codex_cfg, codex_toml)
    assert json.loads(claude_cfg.read_text(encoding="utf-8"))["hooks"]["UserPromptSubmit"] == [foreign, expected]
    assert is_cg_command(cmd) and not is_cg_command("python3 ./hooks/pre_invocation.py")
    uninstall_all(claude_cfg, cursor_cfg, codex_cfg, codex_toml)
    assert json.loads(claude_cfg.read_text(encoding="utf-8"))["hooks"]["UserPromptSubmit"] == [foreign]


def _planner(step: int, ctx: int, created_at: str | None = None) -> str:
    rec: dict[str, Any] = {"step_index": step, "type": "PLANNER_RESPONSE", "input_tokens": 1_000, "cache_read_tokens": ctx - 1_000}
    if created_at:
        rec["created_at"] = created_at
    return json.dumps(rec)


def _ag(tmp_path: Path, lines: list[str], now: float, steps: int = 10) -> dict[str, Any]:
    state_dir, t = tmp_path / "state", tmp_path / "transcript.jsonl"
    state_dir.mkdir(parents=True, exist_ok=True)
    if not t.exists():
        t.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return handle_pre_invocation({"conversationId": "c", "initialNumSteps": steps, "transcriptPath": str(t)}, state_dir=str(state_dir), now=now)


def _messages(out: dict[str, Any]) -> list[str]:
    return [s["ephemeralMessage"] for s in out.get("injectSteps", [])]


AG_TS = "2026-12-04T22:41:24Z"


def test_step_metrics_carry_created_at_into_cursor() -> None:
    m = parse_antigravity_step_metrics({"type": "PLANNER_RESPONSE", "step_index": 3, "input_tokens": 10, "created_at": AG_TS})
    assert m is not None and m.created_at == parse_iso_ts(AG_TS)
    assert fold_antigravity_step_metrics([m])["latest_call_ts"] == m.created_at
    later = parse_antigravity_step_metrics({"type": "PLANNER_RESPONSE", "step_index": 4, "input_tokens": 10})
    assert later is not None
    assert fold_antigravity_step_metrics([later], (), {"latest_call_ts": m.created_at, "max_metric_step_idx": 3})["latest_call_ts"] is None


def test_antigravity_cold_return_hints_once_per_call(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    first = _ag(tmp_path, [_planner(5, 110_000, AG_TS)], base + 31 * 60)
    assert [m[:25] for m in _messages(first)] == ["CONTEXT-GUARD COLD CACHE:"]
    assert _ag(tmp_path, [], base + 32 * 60, steps=11) == {}  # Review Focus 5
    assert _ag(tmp_path / "warm", [_planner(5, 110_000, AG_TS)], base + 5 * 60) == {}


def test_antigravity_cold_hint_replaces_soft_reminder_but_not_hard_stop(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    soft = _messages(_ag(tmp_path / "soft", [_planner(5, SOFT_CONTEXT_TOKENS, AG_TS)], base + 31 * 60))
    assert len(soft) == 1 and soft[0].startswith("CONTEXT-GUARD COLD CACHE:")
    hard = _messages(_ag(tmp_path / "hard", [_planner(5, HARD_CONTEXT_TOKENS, AG_TS)], base + 31 * 60))
    assert len(hard) == 1 and "AUTO-COMPACT HIGH-WATERMARK WARNING" in hard[0]


def test_antigravity_no_hint_for_subagent_missing_timestamp_or_after_checkpoint(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    sub_head = json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "<SYSTEM_MESSAGE>delegated task</SYSTEM_MESSAGE>"})
    assert _ag(tmp_path / "sub", [sub_head, _planner(5, 110_000, AG_TS)], base + 31 * 60) == {}
    assert _ag(tmp_path / "nots", [_planner(5, 110_000, AG_TS), _planner(6, 110_000)], base + 31 * 60) == {}  # Review Focus 4
    cp = json.dumps({"step_index": 6, "type": "CHECKPOINT"})
    assert _ag(tmp_path / "cp", [_planner(5, 110_000, AG_TS), cp], base + 31 * 60) == {}


def test_antigravity_cold_hint_records_soft_cooldown_only_when_it_replaces_the_reminder(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    soft = _messages(_ag(tmp_path / "soft", [_planner(5, SOFT_CONTEXT_TOKENS, AG_TS)], base + 31 * 60, steps=12))
    assert len(soft) == 1 and soft[0].startswith("CONTEXT-GUARD COLD CACHE:")
    assert read_session_state(tmp_path / "soft" / "state")["last_compact_warn_step"] == 12
    alone = _messages(_ag(tmp_path / "alone", [_planner(5, 110_000, AG_TS)], base + 31 * 60, steps=12))
    assert len(alone) == 1 and alone[0].startswith("CONTEXT-GUARD COLD CACHE:")
    assert int(read_session_state(tmp_path / "alone" / "state").get("last_compact_warn_step") or 0) == 0


def test_compaction_tier_classification_and_profiles() -> None:
    expected = {
        "window_200k": CompactionProfile("window_200k", 140_000, 175_000, 80_000),
        "frontier_1m": CompactionProfile("frontier_1m", 180_000, 350_000, 80_000),
        "standard_1m": CompactionProfile("standard_1m", 200_000, 350_000, 100_000),
        "fast_1m": CompactionProfile("fast_1m", 260_000, 400_000, 150_000),
    }
    assert COMPACTION_PROFILES == expected

    samples = {
        "window_200k": (
            "claude-sonnet-4-6", "claudesonnet4.6", "claude-opus-4-6",
            "us.anthropic.claude-opus-4-6-v1:0",
            "claude-haiku-4-5-20251001", "claude-3-5-haiku", "gpt-4o",
            "gpt4o", "GPT 4o", "gpt4omini", "gpt4turbo", "gpt3.5",
            "gpt-4o-mini", "o3", "o4-mini", "qwen-agent", "bonsai-27b",
        ),
        "frontier_1m": (
            "gemini-4-neon-xhigh", "gemini4neonxhigh", "gemini-pro-orchestrator-neon",
            "claude-opus-5-5", "claudeopus5.5", "claude-opus-4-8",
            "us.anthropic.claude-opus-5-5-v1:0", "us.anthropic.claude-opus-4-6-v1:0[1m]",
            "claude-fable-5-2", "claudefable5.2", "gpt-6-astra", "gpt-6.2-astra",
            "GPT 6.2 Astra", "gpt6.2astra",
            "claude-opus-4-6[1m]", "claude-opus-4-6-1m", "Claude Opus 4.6 (1M)", "claudeopus4.6-1m",
        ),
        "standard_1m": (
            None, "", "unknown", "<synthetic>", "auto",
            "gemini-4-hydrogen-xhigh", "gemini4carbonhigh", "gemini-4-argon-high",
            "orchestratorcarbon", "gemini-3.1-pro", "gemini-3-pro",
            "claude-sonnet-5-5", "claudesonnet5.5", "claude-sonnet-4-6[1m]",
            "Claude Sonnet 4.6 (1M)", "claudesonnet4.6-1m",
            "anthropic.claude-sonnet-5-5-20260514-v1:0", "claude-sonnet-5-5@20260514",
            "gpt-6.1-sol", "gpt6.1sol", "gpt-5.4", "gpt-4.1", "gpt4.1",
        ),
        "fast_1m": (
            "gemini-3.8-flash", "gemini-flash-worker-agy", "claude-haiku-5-5",
            "claudehaiku5.5", "claude-haiku-4-5[1m]", "Claude Haiku 4.5 (1M)", "gpt-6-luna",
            "gpt-5-mini", "gpt5mini", "GPT 5 Mini", "gpt-4.1-mini", "gpt4.1mini", "gpt6luna",
        ),
    }
    for tier, models in samples.items():
        for model in models:
            assert classify_compaction_tier(model) == tier
            assert resolve_compaction_profile(model) == expected[tier]
            churned = resolve_compaction_profile(model, model_churn=True)
            assert churned.tier == tier
            assert churned.soft_tokens == (expected[tier].soft_tokens * 3) // 4
            assert churned.hard_tokens == expected[tier].hard_tokens
            assert churned.cold_min_tokens == expected[tier].cold_min_tokens

    mixed_1m = resolve_session_compaction_profile(["gemini-4-neon-xhigh", "gemini-flash-worker-agy"], model_churn=True)
    assert mixed_1m == CompactionProfile("frontier_1m", 135_000, 350_000, 80_000)

    mixed_win = resolve_session_compaction_profile(["gemini-4-hydrogen-xhigh", "claude-sonnet-4-6"])
    assert mixed_win == CompactionProfile("window_200k", 140_000, 175_000, 80_000)


def test_claude_last_call_and_cold_hint_use_model_thresholds(tmp_path: Path, claude_home: Path) -> None:
    def _cached_model(ctx: int, model: str, one_hour: int = 0) -> str:
        usage: dict[str, Any] = {"input_tokens": 2, "cache_read_input_tokens": ctx - 2 - one_hour, "cache_creation_input_tokens": one_hour}
        if one_hour:
            usage["cache_creation"] = {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": one_hour}
        return json.dumps({"type": "assistant", "isSidechain": False, "timestamp": "2026-12-04T09:00:00.000Z",
                           "message": {"model": model, "usage": usage}})

    parsed = claude_last_call(_cached_model(85_000, "claude-opus-5-5"))
    assert parsed is not None and parsed.model == "claude-opus-5-5"
    assert _prompt_after_87_min(tmp_path, _cached_model(85_000, "claude-opus-5-5")) != {}
    assert _prompt_after_87_min(tmp_path, _cached_model(79_000, "claude-opus-5-5")) == {}
    assert _prompt_after_87_min(tmp_path, _cached_model(210_000, "claude-opus-5-5", one_hour=900)) == {}
    assert _prompt_after_87_min(tmp_path, _cached_model(120_000, "claude-haiku-5-5")) == {}
    assert _prompt_after_87_min(tmp_path, _cached_model(155_000, "claude-haiku-5-5")) != {}


def test_pre_invocation_profiles_200k_fast_1m_and_model_churn(tmp_path: Path) -> None:
    def _m_planner(step: int, ctx: int, model: str, created_at: str | None = None, inp: int = 1_000) -> str:
        rec: dict[str, Any] = {"step_index": step, "type": "PLANNER_RESPONSE", "model": model, "input_tokens": inp, "cache_read_tokens": max(0, ctx - inp)}
        if created_at:
            rec["created_at"] = created_at
        return json.dumps(rec)

    base = parse_iso_ts(AG_TS) or 0.0
    for d in ("w200_soft", "w200_hard", "w200_sub", "fast_warm", "fast_cold", "fast_soft", "fast_hard", "churn"):
        (tmp_path / d).mkdir()

    # window_200k: soft at 145k, hard at 180k (175k ceiling), subagent ceiling at 180k
    w_soft = _messages(_ag(tmp_path / "w200_soft", [_m_planner(1, 145_000, "claude-sonnet-4-6")], base))
    assert len(w_soft) == 1 and "AUTO-COMPACT SENSOR" in w_soft[0]
    w_hard = _messages(_ag(tmp_path / "w200_hard", [_m_planner(1, 180_000, "claude-sonnet-4-6")], base))
    assert len(w_hard) == 1 and "AUTO-COMPACT HIGH-WATERMARK WARNING" in w_hard[0] and "(175k tokens / 1024 KB)" in w_hard[0]
    sub_head = json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "<SYSTEM_MESSAGE>task</SYSTEM_MESSAGE>"})
    w_sub = _messages(_ag(tmp_path / "w200_sub", [sub_head, _m_planner(1, 180_000, "claude-sonnet-4-6")], base))
    assert len(w_sub) == 1 and "SUBAGENT CONTEXT CEILING" in w_sub[0]

    # antigravity_1m: quiet at 110k warm and 65k cold, soft at 130k (125k threshold), hard at 225k (220k ceiling)
    assert _ag(tmp_path / "fast_warm", [_m_planner(1, 110_000, "gemini-flash-worker-agy", AG_TS)], base + 60) == {}
    assert _ag(tmp_path / "fast_cold", [_m_planner(1, 65_000, "gemini-flash-worker-agy", AG_TS)], base + 31 * 60) == {}
    f_soft = _messages(_ag(tmp_path / "fast_soft", [_m_planner(1, 130_000, "gemini-flash-worker-agy", AG_TS)], base + 60))
    assert len(f_soft) == 1 and "AUTO-COMPACT SENSOR" in f_soft[0]
    f_hard = _messages(_ag(tmp_path / "fast_hard", [_m_planner(1, 225_000, "gemini-flash-worker-agy", AG_TS)], base + 60))
    assert len(f_hard) == 1 and "AUTO-COMPACT HIGH-WATERMARK WARNING" in f_hard[0] and "(220k tokens / 1024 KB)" in f_hard[0]

    # model_churn persists at 93.75k soft until CHECKPOINT resets post_cp_models and post_cp_model_churn
    churn_tr = tmp_path / "churn" / "transcript.jsonl"
    churn_sd = tmp_path / "churn" / "state"
    churn_sd.mkdir()
    churn_tr.write_text("\n".join([
        _m_planner(1, 90_000, "gemini-4-hydrogen-xhigh"),
        _m_planner(2, PLAN_MODE_LOSS_WARN_TOKENS + 5_000, "gemini-4-carbon-high", inp=PLAN_MODE_LOSS_WARN_TOKENS + 5_000),
    ]) + "\n", encoding="utf-8")
    r_loss = handle_pre_invocation({"conversationId": "ch", "initialNumSteps": 3, "transcriptPath": str(churn_tr)}, state_dir=str(churn_sd), now=base)
    assert any("PROMPT CACHE LOSS (Model Switch)" in m for m in _messages(r_loss))
    with open(churn_tr, "a", encoding="utf-8") as fh:
        fh.write(_m_planner(4, 100_000, "gemini-4-carbon-high") + "\n")
    r_churn_soft = handle_pre_invocation({"conversationId": "ch", "initialNumSteps": 5, "transcriptPath": str(churn_tr)}, state_dir=str(churn_sd), now=base)
    assert any("AUTO-COMPACT SENSOR" in m for m in _messages(r_churn_soft))
    with open(churn_tr, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 6, "type": "CHECKPOINT"}) + "\n")
        fh.write(_m_planner(7, 110_000, "gemini-flash-worker-agy") + "\n")
    r_after_cp = handle_pre_invocation({"conversationId": "ch", "initialNumSteps": 8, "transcriptPath": str(churn_tr)}, state_dir=str(churn_sd), now=base)
    assert r_after_cp == {}


def test_antigravity_1m_display_names_ui_switch_and_post_cp_reset(tmp_path: Path) -> None:
    def _ui(step: int, sel: str) -> str:
        return json.dumps({
            "step_index": step, "type": "USER_INPUT",
            "content": f"<USER_SETTINGS_CHANGE>\nThe user changed setting `Model Selection` from X to {sel}.\n</USER_SETTINGS_CHANGE>",
        })

    def _pr(step: int, ctx: int, model: str | None = None, *, inp: int = 1_000, cr: int | None = None) -> str:
        c_read = max(0, ctx - inp) if cr is None else cr
        rec: dict[str, Any] = {"step_index": step, "type": "PLANNER_RESPONSE", "input_tokens": inp, "cache_read_tokens": c_read}
        if model is not None:
            rec["model"] = model
        return json.dumps(rec)

    base = parse_iso_ts(AG_TS) or 0.0
    # 1. "Claude Opus 4.6 (1M)" in UI resolves frontier_1m (soft 180k, hard 350k), NOT window_200k (175k hard stop).
    tr_1m = tmp_path / "opus1m" / "transcript.jsonl"
    sd_1m = tmp_path / "opus1m" / "state"
    sd_1m.mkdir(parents=True)
    tr_1m.write_text("\n".join([_ui(1, "Claude Opus 4.6 (1M)"), _pr(2, 185_000)]) + "\n", encoding="utf-8")
    m_1m = _messages(handle_pre_invocation({"conversationId": "o1m", "initialNumSteps": 3, "transcriptPath": str(tr_1m)}, state_dir=str(sd_1m), now=base))
    assert len(m_1m) == 1 and "AUTO-COMPACT SENSOR" in m_1m[0] and "HIGH-WATERMARK WARNING" not in m_1m[0]
    tr_b1m = tmp_path / "b1m" / "transcript.jsonl"
    sd_b1m = tmp_path / "b1m" / "state"
    sd_b1m.mkdir(parents=True)
    tr_b1m.write_text(_pr(1, 185_000, "claude-opus-4-6[1m]") + "\n", encoding="utf-8")
    m_b1m = _messages(handle_pre_invocation({"conversationId": "b1m", "initialNumSteps": 2, "transcriptPath": str(tr_b1m)}, state_dir=str(sd_b1m), now=base))
    assert len(m_b1m) == 1 and "AUTO-COMPACT SENSOR" in m_b1m[0] and "HIGH-WATERMARK WARNING" not in m_b1m[0]

    # 2. "GPT 4o" display slug resolves window_200k (hard 175k).
    tr_4o = tmp_path / "gpt4o" / "transcript.jsonl"
    sd_4o = tmp_path / "gpt4o" / "state"
    sd_4o.mkdir(parents=True)
    tr_4o.write_text("\n".join([_ui(1, "GPT 4o"), _pr(2, 180_000)]) + "\n", encoding="utf-8")
    m_4o = _messages(handle_pre_invocation({"conversationId": "g4o", "initialNumSteps": 3, "transcriptPath": str(tr_4o)}, state_dir=str(sd_4o), now=base))
    assert len(m_4o) == 1 and "AUTO-COMPACT HIGH-WATERMARK WARNING" in m_4o[0] and "(175k tokens / 1024 KB)" in m_4o[0]

    def _pm(obj: dict[str, Any]) -> Any:
        m = parse_antigravity_step_metrics(obj)
        assert m is not None
        return m

    # 3. UI dropdown switch USER_INPUT triggers Model Switch + churn; transient A->B->A does not.
    c0 = fold_antigravity_step_metrics([_pm({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-4-hydrogen-xhigh", "input_tokens": 2_000, "cache_read_tokens": 88_000})])
    c1 = fold_antigravity_step_metrics([_pm(json.loads(_ui(2, "Claude Sonnet 4.6 (1M)")))], prev_cursor=c0)
    c2 = fold_antigravity_step_metrics([_pm(json.loads(_pr(3, 45_000, None, inp=45_000, cr=0)))], prev_cursor=c1)
    assert c2["plan_mode_transition"] == "gemini-4-hydrogen-xhigh->claudesonnet4.6-1m"
    assert c2["plan_mode_loss_tokens"] == 45_000 and c2["post_cp_model_churn"] is True

    c_ret = fold_antigravity_step_metrics([
        _pm({"step_index": 2, "type": "USER_INPUT", "content": json.loads(_ui(2, "Claude Sonnet 4.6 (1M)"))["content"]}),
        _pm({"step_index": 3, "type": "USER_INPUT", "content": json.loads(_ui(3, "Gemini 4 Hydrogen XHigh"))["content"]}),
        _pm({"step_index": 4, "type": "PLANNER_RESPONSE", "input_tokens": 45_000, "cache_read_tokens": 0}),
    ], prev_cursor=c0)
    assert c_ret["plan_mode_transition"] == "" and c_ret["post_cp_model_churn"] is False

    # 4. CHECKPOINT resets execution model: post-compact switch on uncached turn must NOT report Model Switch or churn.
    c_big = fold_antigravity_step_metrics([_pm({"step_index": 1, "type": "PLANNER_RESPONSE", "model": "gemini-4-hydrogen-xhigh", "input_tokens": 2_000, "cache_read_tokens": 198_000})])
    c_cp = fold_antigravity_step_metrics([_pm({"step_index": 2, "type": "CHECKPOINT"})], prev_cursor=c_big)
    c_post = fold_antigravity_step_metrics([
        _pm(json.loads(_ui(3, "Claude Sonnet 5.5"))),
        _pm(json.loads(_pr(4, 35_000, None, inp=35_000, cr=0))),
    ], prev_cursor=c_cp)
    assert c_post["plan_mode_transition"] == "" and c_post["plan_mode_loss_tokens"] == 0 and c_post["post_cp_model_churn"] is False


def test_antigravity_compaction_profile_thresholds_and_churn() -> None:
    assert ANTIGRAVITY_COMPACTION_PROFILE == CompactionProfile("antigravity_1m", 125_000, 220_000, 70_000)

    for model in (None, "", "gemini-4-hydrogen-xhigh", "gemini-4-neon-xhigh", "gemini-flash-worker-agy", "claude-opus-4-6[1m]"):
        prof = resolve_compaction_profile(model, harness="antigravity")
        assert prof == CompactionProfile("antigravity_1m", 125_000, 220_000, 70_000)
        churned = resolve_compaction_profile(model, model_churn=True, harness="antigravity")
        assert churned == CompactionProfile("antigravity_1m", 93_750, 220_000, 70_000)

    w200 = resolve_compaction_profile("claude-sonnet-4-6", harness="antigravity")
    assert w200 == CompactionProfile("window_200k", 125_000, 175_000, 70_000)
    assert resolve_compaction_profile("claude-sonnet-4-6", model_churn=True, harness="antigravity") == CompactionProfile(
        "window_200k", 93_750, 175_000, 70_000
    )

    assert resolve_session_compaction_profile((), harness="antigravity") == CompactionProfile(
        "antigravity_1m", 125_000, 220_000, 70_000
    )
    assert resolve_session_compaction_profile((), model_churn=True, harness="antigravity") == CompactionProfile(
        "antigravity_1m", 93_750, 220_000, 70_000
    )
    assert resolve_session_compaction_profile(
        ["gemini-4-hydrogen-xhigh", "claude-sonnet-4-6"], model_churn=True, harness="antigravity"
    ) == CompactionProfile("window_200k", 93_750, 175_000, 70_000)

    assert cold_hint("antigravity", LastCall(BASE, 70_000, model="gemini-3.8-flash"), BASE + 6 * 60) is not None
    assert cold_hint("antigravity", LastCall(BASE, 69_999, model="gemini-3.8-flash"), BASE + 6 * 60) is None
    assert cold_hint("antigravity", LastCall(BASE, 120_000, model="gemini-3.8-flash"), BASE + 5 * 60 + 59) is None
