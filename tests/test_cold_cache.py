from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from core.cold_cache import (
    CLAUDE_IDLE_COMPACT_MIN_TOKENS,
    COLD_GAP_MINUTES,
    MIN_CONTEXT_TOKENS,
    LastCall,
    claude_idle_compact_min_tokens,
    claude_last_call,
    cold_hint,
    parse_iso_ts,
    read_tail,
)
from core.contracts import fold_antigravity_step_metrics, parse_antigravity_step_metrics
from hooks.pre_invocation import HARD_CONTEXT_TOKENS, SOFT_CONTEXT_TOKENS, handle_pre_invocation, handle_user_prompt_submit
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
    assert COLD_GAP_MINUTES == {"claude": 60, "antigravity": 30}
    assert cold_hint("claude", LastCall(BASE, big), now) is not None
    assert cold_hint("claude", LastCall(BASE + 60, big), now) is None  # 59 min
    assert cold_hint("claude", LastCall(BASE, big - 1), now) is None
    assert cold_hint("antigravity", LastCall(now - 1800, big), now) is not None
    assert cold_hint("antigravity", LastCall(now - 1740, big), now) is None  # 29 min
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
    p.write_text("A" * 100 + "\n" + "second\n", encoding="utf-8")
    assert read_tail(str(p), max_bytes=10) == "second\n"
    assert read_tail(str(p)) == p.read_text(encoding="utf-8")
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
    first = _ag(tmp_path, [_planner(5, 150_000, AG_TS)], base + 31 * 60)
    assert [m[:25] for m in _messages(first)] == ["CONTEXT-GUARD COLD CACHE:"]
    assert _ag(tmp_path, [], base + 32 * 60, steps=11) == {}  # Review Focus 5
    assert _ag(tmp_path / "warm", [_planner(5, 150_000, AG_TS)], base + 29 * 60) == {}


def test_antigravity_cold_hint_replaces_soft_reminder_but_not_hard_stop(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    soft = _messages(_ag(tmp_path / "soft", [_planner(5, SOFT_CONTEXT_TOKENS, AG_TS)], base + 31 * 60))
    assert len(soft) == 1 and soft[0].startswith("CONTEXT-GUARD COLD CACHE:")
    hard = _messages(_ag(tmp_path / "hard", [_planner(5, HARD_CONTEXT_TOKENS, AG_TS)], base + 31 * 60))
    assert len(hard) == 1 and "AUTO-COMPACT HARD STOP" in hard[0]


def test_antigravity_no_hint_for_subagent_missing_timestamp_or_after_checkpoint(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    sub_head = json.dumps({"step_index": 0, "type": "USER_INPUT", "content": "<SYSTEM_MESSAGE>delegated task</SYSTEM_MESSAGE>"})
    assert _ag(tmp_path / "sub", [sub_head, _planner(5, 150_000, AG_TS)], base + 31 * 60) == {}
    assert _ag(tmp_path / "nots", [_planner(5, 150_000, AG_TS), _planner(6, 150_000)], base + 31 * 60) == {}  # Review Focus 4
    cp = json.dumps({"step_index": 6, "type": "CHECKPOINT"})
    assert _ag(tmp_path / "cp", [_planner(5, 150_000, AG_TS), cp], base + 31 * 60) == {}


def test_antigravity_cold_hint_records_soft_cooldown_only_when_it_replaces_the_reminder(tmp_path: Path) -> None:
    base = parse_iso_ts(AG_TS) or 0.0
    soft = _messages(_ag(tmp_path / "soft", [_planner(5, SOFT_CONTEXT_TOKENS, AG_TS)], base + 31 * 60, steps=12))
    assert len(soft) == 1 and soft[0].startswith("CONTEXT-GUARD COLD CACHE:")
    assert read_session_state(tmp_path / "soft" / "state")["last_compact_warn_step"] == 12
    alone = _messages(_ag(tmp_path / "alone", [_planner(5, 150_000, AG_TS)], base + 31 * 60, steps=12))
    assert len(alone) == 1 and alone[0].startswith("CONTEXT-GUARD COLD CACHE:")
    assert int(read_session_state(tmp_path / "alone" / "state").get("last_compact_warn_step") or 0) == 0
