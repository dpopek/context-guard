"""Regression tests for USER_EXPLICIT transcript-verified keep-alive fuse resets."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from core.contracts import (
    AntigravityScanState,
    fold_antigravity_step_metrics,
    parse_antigravity_step_metrics,
    scan_antigravity_jsonl_delta,
)
from hooks import pre_invocation
from integrations import antigravity_keepalive as ka


def _make_entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "conversation_id": "conv-ut",
        "model": "gemini-4-neon",
        "context_tokens": 180_000,
        "last_call_ts": 1000.0,
        "last_real_user_ts": 500.0,
        "last_real_user_step_idx": 10,
        "last_ping_ts": None,
        "last_ping_nonce": "abc123",
        "pings_sent": 5,
        "cooldown_until_ts": 2000.0,
        "last_error": "transient",
        "archived": True,
    }
    base.update(overrides)
    return base


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


@pytest.mark.parametrize(
    ("record", "expected_kind"),
    [
        ({"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 12, "content": "<USER_REQUEST>\nok\n</USER_REQUEST>"}, "user_explicit"),
        ({"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 13, "content": "<USER_REQUEST>\nwhy did [cg-keepalive: break?\n</USER_REQUEST>"}, "user_explicit"),
        ({"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 14, "content": "<USER_REQUEST>\n[cg-keepalive:deadbeef] Cache keep-alive ping #1/6.\n</USER_REQUEST>"}, "keepalive"),
        ({"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 15, "content": "<USER_REQUEST>\n   \n</USER_REQUEST>"}, "other"),
        ({"type": "USER_INPUT", "source": "USER_EXPLICIT", "step_index": 16, "content": "<USER_SETTINGS_CHANGE>Model Selection</USER_SETTINGS_CHANGE>"}, "other"),
        ({"type": "USER_INPUT", "source": "SYSTEM", "step_index": 17, "content": "<USER_REQUEST>\nspoofed\n</USER_REQUEST>"}, "other"),
        ({"type": "SYSTEM_MESSAGE", "source": "SYSTEM", "step_index": 18, "content": "<SYSTEM_MESSAGE>timer fired</SYSTEM_MESSAGE>"}, "system"),
        ({"type": "SYSTEM_MESSAGE", "source": "SYSTEM_SDK", "step_index": 19, "content": "sdk notice"}, "system"),
    ],
)
def test_parse_step_metrics_classifies_turn_kind(record: dict[str, Any], expected_kind: str) -> None:
    parsed = parse_antigravity_step_metrics(record)
    assert parsed is not None
    assert parsed.turn_kind == expected_kind


@pytest.mark.parametrize(
    ("turn_kind", "turn_step", "last_user_input"),
    [
        ("system", 20, "previous real user prompt"),
        ("keepalive", 20, "previous real user prompt"),
        ("other", 20, "previous real user prompt"),
        ("", -1, "previous real user prompt"),
        ("user_explicit", 10, "same step replay"),
        ("user_explicit", 9, "older step replay"),
        ("user_explicit", True, "bool step"),
        ("user_explicit", 20, "<SYSTEM_MESSAGE>timer</SYSTEM_MESSAGE>"),
    ],
)
def test_non_explicit_or_non_advancing_turn_never_resets_fuse(
    turn_kind: str, turn_step: Any, last_user_input: str
) -> None:
    prev = _make_entry()
    updated = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut",
            invocation_num=0,
            last_user_input=last_user_input,
            last_call_ts=1100.0,
            context_tokens=185_000,
            model="gemini-4-neon",
            now=1200.0,
            turn_kind=turn_kind,
            turn_step_idx=turn_step,
        ),
    )
    assert updated["pings_sent"] == 5
    assert updated["last_real_user_ts"] == 500.0
    assert updated["last_real_user_step_idx"] == 10
    assert updated["cooldown_until_ts"] == 2000.0
    assert updated["last_error"] == "transient"
    assert updated["archived"] is True


def test_identical_user_message_at_higher_step_resets_and_checkpoint_keeps_step(tmp_path: Path) -> None:
    tr = tmp_path / "transcript.jsonl"
    _write_jsonl(
        tr,
        [
            {"step_index": 5, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nok\n</USER_REQUEST>"},
            {"step_index": 6, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "gemini-4-neon", "input_tokens": 120_000, "cache_read_tokens": 0, "created_at": "2026-12-24T15:00:00Z"},
            {"step_index": 7, "source": "SYSTEM", "type": "CHECKPOINT", "content": "summary"},
        ],
    )
    st1, m1 = scan_antigravity_jsonl_delta(str(tr), AntigravityScanState(), collect_metrics=True)
    cur_cp = fold_antigravity_step_metrics(m1, (), {"is_subagent": st1.is_subagent})
    assert cur_cp["last_turn_kind"] == "user_explicit"
    assert cur_cp["last_turn_step_idx"] == 5

    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 8, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>timer</SYSTEM_MESSAGE>"}) + "\n")
    st2, m2 = scan_antigravity_jsonl_delta(str(tr), st1, collect_metrics=True)
    cur2 = fold_antigravity_step_metrics(m2, (), cur_cp)
    assert cur2["last_turn_kind"] == "system"
    assert cur2["last_turn_step_idx"] == 8

    # Append a second identical "ok" from the user at step 9 and verify fuse resets.
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 9, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nok\n</USER_REQUEST>"}) + "\n")
    st3, m3 = scan_antigravity_jsonl_delta(str(tr), st2, collect_metrics=True)
    cur3 = fold_antigravity_step_metrics(m3, (), cur2)
    assert st3.is_subagent is False
    assert cur3["last_turn_kind"] == "user_explicit"
    assert cur3["last_turn_step_idx"] == 9
    updated = ka.apply_pre_invocation_update(
        _make_entry(last_real_user_step_idx=5),
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="ok", last_call_ts=1100.0,
            context_tokens=185_000, model="gemini-4-neon", now=1200.0,
            turn_kind=str(cur3["last_turn_kind"]), turn_step_idx=int(cur3["last_turn_step_idx"]),
        ),
    )
    assert updated["pings_sent"] == 0
    assert updated["last_real_user_step_idx"] == 9


def test_pre_invocation_end_to_end_system_wakeup_does_not_reset_fuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps({"keepalive": {"antigravity": {"mode": "active", "max_pings": 6}}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reg = tmp_path / "keepalive_registry.json"
    tr = tmp_path / "transcript.jsonl"
    _write_jsonl(
        tr,
        [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nstart\n</USER_REQUEST>"},
            {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "gemini-4-neon", "input_tokens": 130_000, "cache_read_tokens": 0, "created_at": "2026-12-24T15:00:00Z"},
        ],
    )
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c1", "invocationNum": 0, "initialNumSteps": 2, "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir),
        now=1000.0,
        keepalive_registry_path=reg,
    )
    ka.update_registry_locked(
        reg,
        lambda r: r["conversations"]["c1"].update({"pings_sent": 4, "cooldown_until_ts": 1500.0, "last_error": "err"}) or True,
    )
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 2, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>wakeup</SYSTEM_MESSAGE>"}) + "\n")
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c1", "invocationNum": 0, "initialNumSteps": 3, "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir),
        now=1300.0,
        keepalive_registry_path=reg,
    )
    row = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c1"]
    assert row["pings_sent"] == 4
    assert row["last_real_user_ts"] == 1000.0
    assert row["last_real_user_step_idx"] == 0
    assert row["cooldown_until_ts"] == 1500.0
    assert row["last_error"] == "err"

    # Follow with a SYSTEM_SDK message; still must not reset.
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 3, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "sdk event"}) + "\n")
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c1", "invocationNum": 0, "initialNumSteps": 4, "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir),
        now=1400.0,
        keepalive_registry_path=reg,
    )
    row2 = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c1"]
    assert row2["pings_sent"] == 4
    assert row2["last_real_user_ts"] == 1000.0

    # Real USER_EXPLICIT turn at step 4 resets fuse cleanly.
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 4, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nstart\n</USER_REQUEST>"}) + "\n")
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c1", "invocationNum": 0, "initialNumSteps": 5, "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir),
        now=1600.0,
        keepalive_registry_path=reg,
    )
    row3 = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c1"]
    assert row3["pings_sent"] == 0
    assert row3["last_real_user_ts"] == 1600.0
    assert row3["last_real_user_step_idx"] == 4
    assert row3["cooldown_until_ts"] == 0.0
    assert row3["last_error"] is None


def test_rewind_clamps_high_water_mark_without_spurious_reset() -> None:
    prev = _make_entry(last_real_user_step_idx=10)
    # Partial rewind (15 -> 12) keeps last_real_user_step_idx=10 and ignores stale step 10.
    partial = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="old", last_call_ts=1100.0,
            context_tokens=185_000, model="gemini-4-neon", now=1200.0,
            turn_kind="user_explicit", turn_step_idx=10, rewind_step_idx=12,
        ),
    )
    assert partial["pings_sent"] == 5
    assert partial["last_real_user_step_idx"] == 10

    # Deeper rewind (15 -> 8) rejects stale cursor step 10 and clamps high-water mark to 7 (not -1).
    deeper = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="old", last_call_ts=1100.0,
            context_tokens=185_000, model="gemini-4-neon", now=1200.0,
            turn_kind="user_explicit", turn_step_idx=10, rewind_step_idx=8,
        ),
    )
    assert deeper["pings_sent"] == 5
    assert deeper["last_real_user_step_idx"] == 7

    # Next real user message at step 8 resets cleanly against clamped 7.
    resumed = ka.apply_pre_invocation_update(
        deeper,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="new", last_call_ts=1200.0,
            context_tokens=185_000, model="gemini-4-neon", now=1300.0,
            turn_kind="user_explicit", turn_step_idx=8,
        ),
    )
    assert resumed["pings_sent"] == 0
    assert resumed["last_real_user_step_idx"] == 8


def test_stepless_user_input_never_borrows_previous_step_index(tmp_path: Path) -> None:
    tr = tmp_path / "transcript.jsonl"
    _write_jsonl(
        tr,
        [
            {"step_index": 10, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>timer</SYSTEM_MESSAGE>"},
            {"source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nhi\n</USER_REQUEST>"},
        ],
    )
    _, metrics = scan_antigravity_jsonl_delta(str(tr), AntigravityScanState(), collect_metrics=True)
    cur = fold_antigravity_step_metrics(metrics, (), {})
    assert cur["last_turn_kind"] == "user_explicit"
    assert cur["last_turn_step_idx"] == -1
    updated = ka.apply_pre_invocation_update(
        _make_entry(last_real_user_step_idx=4),
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="hi", last_call_ts=1100.0,
            context_tokens=185_000, model="gemini-4-neon", now=1200.0,
            turn_kind=str(cur["last_turn_kind"]), turn_step_idx=int(cur["last_turn_step_idx"]),
        ),
    )
    assert updated["pings_sent"] == 5
    assert updated["last_real_user_step_idx"] == 4


def test_same_step_collisions_fail_closed_and_upgrade_other(tmp_path: Path) -> None:
    tr1 = tmp_path / "t1.jsonl"
    _write_jsonl(
        tr1,
        [
            {"step_index": 5, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nreal\n</USER_REQUEST>"},
            {"step_index": 5, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\n[cg-keepalive:deadbeef] ping\n</USER_REQUEST>"},
        ],
    )
    _, m1 = scan_antigravity_jsonl_delta(str(tr1), AntigravityScanState(), collect_metrics=True)
    assert fold_antigravity_step_metrics(m1, (), {})["last_turn_kind"] == "keepalive"

    tr2 = tmp_path / "t2.jsonl"
    _write_jsonl(
        tr2,
        [
            {"step_index": 6, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_SETTINGS_CHANGE>m</USER_SETTINGS_CHANGE>"},
            {"step_index": 6, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nreal\n</USER_REQUEST>"},
        ],
    )
    _, m2 = scan_antigravity_jsonl_delta(str(tr2), AntigravityScanState(), collect_metrics=True)
    assert fold_antigravity_step_metrics(m2, (), {})["last_turn_kind"] == "user_explicit"

    tr3 = tmp_path / "t3.jsonl"
    _write_jsonl(
        tr3,
        [
            {"step_index": 7, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nreal\n</USER_REQUEST>"},
            {"step_index": 7, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>sys</SYSTEM_MESSAGE>"},
        ],
    )
    _, m3 = scan_antigravity_jsonl_delta(str(tr3), AntigravityScanState(), collect_metrics=True)
    assert fold_antigravity_step_metrics(m3, (), {})["last_turn_kind"] == "system"


def test_legacy_row_and_keepalive_e2e_and_malformed_initial_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy = _make_entry()
    legacy.pop("last_real_user_step_idx")
    after_sys = ka.apply_pre_invocation_update(
        legacy,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="old", last_call_ts=1100.0,
            context_tokens=185_000, model="gemini-4-neon", now=1200.0, turn_kind="system", turn_step_idx=5,
        ),
    )
    assert after_sys["pings_sent"] == 5
    after_real = ka.apply_pre_invocation_update(
        after_sys,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="back", last_call_ts=1150.0,
            context_tokens=185_000, model="gemini-4-neon", now=1250.0, turn_kind="user_explicit", turn_step_idx=6,
        ),
    )
    assert after_real["pings_sent"] == 0
    assert after_real["last_real_user_step_idx"] == 6

    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"keepalive": {"antigravity": {"mode": "active", "max_pings": 6}}}), encoding="utf-8")
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reg = tmp_path / "keepalive_registry.json"
    tr = tmp_path / "transcript.jsonl"
    _write_jsonl(
        tr,
        [
            {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nstart\n</USER_REQUEST>"},
            {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "model": "gemini-4-neon", "input_tokens": 130_000, "cache_read_tokens": 0, "created_at": "2026-12-24T15:00:00Z"},
        ],
    )
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c2", "invocationNum": 0, "initialNumSteps": 2, "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1000.0, keepalive_registry_path=reg,
    )
    ka.update_registry_locked(reg, lambda r: r["conversations"]["c2"].update({"pings_sent": 4}) or True)
    # Malformed initialNumSteps must not trigger rewind or reset.
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c2", "invocationNum": 0, "initialNumSteps": "bad", "lastUserInput": "start", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1100.0, keepalive_registry_path=reg,
    )
    row = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c2"]
    assert row["pings_sent"] == 4
    assert row["last_real_user_step_idx"] == 0

    # End-to-end keepalive USER_INPUT must not reset fuse.
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\n[cg-keepalive:abcd1234] Cache keep-alive ping #5/6.\n</USER_REQUEST>"}) + "\n")
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c2", "invocationNum": 0, "initialNumSteps": 3, "lastUserInput": "[cg-keepalive:abcd1234] Cache keep-alive ping #5/6.", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1250.0, keepalive_registry_path=reg,
    )
    row2 = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c2"]
    assert row2["pings_sent"] == 4
    assert row2["last_real_user_step_idx"] == 0


def test_flush_race_post_checkpoint_recovers_on_followup_invocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(json.dumps({"keepalive": {"antigravity": {"mode": "active", "max_pings": 6}}}), encoding="utf-8")
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(cfg_path))
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    reg = tmp_path / "keepalive_registry.json"
    tr = tmp_path / "transcript.jsonl"
    _write_jsonl(
        tr,
        [
            {"step_index": 948, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\n/compact\n</USER_REQUEST>"},
            {"step_index": 949, "source": "SYSTEM_SDK", "type": "SYSTEM_MESSAGE", "content": "<SYSTEM_MESSAGE>compact notice</SYSTEM_MESSAGE>"},
            {"step_index": 950, "source": "SYSTEM", "type": "CHECKPOINT", "content": "summary"},
        ],
    )
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c-race", "invocationNum": 0, "initialNumSteps": 951, "lastUserInput": "/compact", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1000.0, keepalive_registry_path=reg,
    )
    ka.update_registry_locked(
        reg,
        lambda r: r["conversations"]["c-race"].update({"pings_sent": 3, "cooldown_until_ts": 1500.0, "last_error": "err"}) or True,
    )

    # Host fires PreInvocation(0) for real user turn 951 before flushing step 951 to transcript.
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c-race", "invocationNum": 0, "initialNumSteps": 952, "lastUserInput": "started it", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1100.0, keepalive_registry_path=reg,
    )
    mid = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c-race"]
    assert mid["pings_sent"] == 3
    assert mid["last_real_user_step_idx"] == -1
    assert mid["pending_user_turn_after_step"] == 949

    # Step 951 flushes before invocationNum=1 and must commit once using inv=0 arrival timestamp.
    with tr.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"step_index": 951, "source": "USER_EXPLICIT", "type": "USER_INPUT", "content": "<USER_REQUEST>\nstarted it\n</USER_REQUEST>"}) + "\n")
    pre_invocation.handle_pre_invocation(
        {"conversationId": "c-race", "invocationNum": 1, "initialNumSteps": 953, "lastUserInput": "started it", "transcriptPath": str(tr)},
        state_dir=str(state_dir), now=1104.0, keepalive_registry_path=reg,
    )
    after = json.loads(reg.read_text(encoding="utf-8"))["conversations"]["c-race"]
    assert after["pings_sent"] == 0
    assert after["last_real_user_step_idx"] == 951
    assert after["last_real_user_ts"] == 1100.0
    assert after["cooldown_until_ts"] == 0.0
    assert after["last_error"] is None
    assert "pending_user_turn_after_step" not in after


def test_flush_race_handles_delayed_keepalive_and_multihop_commit() -> None:
    prev = _make_entry(last_real_user_step_idx=100, pings_sent=4)
    # Turn 102 starts right after a keepalive ping (101), not yet flushed on inv=0.
    s0 = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="back now", last_call_ts=1050.0,
            context_tokens=185_000, model="gemini-4-neon", now=1100.0, turn_kind="keepalive", turn_step_idx=101,
        ),
    )
    assert s0["pings_sent"] == 4
    assert s0["pending_user_turn_after_step"] == 101

    # Still unflushed at inv=1 -> stays armed, still fail-closed.
    s1 = ka.apply_pre_invocation_update(
        s0,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=1, last_user_input="back now", last_call_ts=1050.0,
            context_tokens=185_000, model="gemini-4-neon", now=1102.0, turn_kind="keepalive", turn_step_idx=101,
        ),
    )
    assert s1["pings_sent"] == 4
    assert s1["pending_user_turn_after_step"] == 101

    # Flushes by inv=2 -> commits using inv=0 timestamp (1100.0) and clears pending keys.
    s2 = ka.apply_pre_invocation_update(
        s1,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=2, last_user_input="back now", last_call_ts=1050.0,
            context_tokens=185_000, model="gemini-4-neon", now=1105.0, turn_kind="user_explicit", turn_step_idx=102,
        ),
    )
    assert s2["pings_sent"] == 0
    assert s2["last_real_user_step_idx"] == 102
    assert s2["last_real_user_ts"] == 1100.0
    assert "pending_user_turn_after_step" not in s2


@pytest.mark.parametrize("flushed_kind", ["system", "keepalive"])
def test_flush_race_disarms_fail_closed_on_system_or_keepalive(flushed_kind: str) -> None:
    prev = _make_entry(last_real_user_step_idx=1002, pings_sent=4, last_real_user_ts=900.0)
    armed = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="test", last_call_ts=1000.0,
            context_tokens=185_000, model="gemini-4-neon", now=1100.0, turn_kind="user_explicit", turn_step_idx=1002,
        ),
    )
    assert armed["pings_sent"] == 4
    assert armed["pending_user_turn_after_step"] == 1002

    # When step 1009 flushes as system or keepalive on inv=1, fuse stays intact and pending clears.
    disarmed = ka.apply_pre_invocation_update(
        armed,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=1, last_user_input="test", last_call_ts=1000.0,
            context_tokens=185_000, model="gemini-4-neon", now=1103.0, turn_kind=flushed_kind, turn_step_idx=1009,
        ),
    )
    assert disarmed["pings_sent"] == 4
    assert disarmed["last_real_user_step_idx"] == 1002
    assert disarmed["last_real_user_ts"] == 900.0
    assert "pending_user_turn_after_step" not in disarmed


def test_flush_race_blocks_keepalive_prompt_digest_mismatch_and_rewind() -> None:
    prev = _make_entry(last_real_user_step_idx=10, pings_sent=4, last_real_user_ts=900.0)
    armed = ka.apply_pre_invocation_update(
        prev,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="real", last_call_ts=1000.0,
            context_tokens=185_000, model="gemini-4-neon", now=1100.0, turn_kind="system", turn_step_idx=11,
        ),
    )
    assert armed["pending_user_turn_after_step"] == 11

    # Different lastUserInput on followup must not commit and clears pending.
    mismatch = ka.apply_pre_invocation_update(
        armed,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=1, last_user_input="other", last_call_ts=1000.0,
            context_tokens=185_000, model="gemini-4-neon", now=1102.0, turn_kind="user_explicit", turn_step_idx=12,
        ),
    )
    assert mismatch["pings_sent"] == 4
    assert "pending_user_turn_after_step" not in mismatch

    # Incoming keepalive ping at inv=0 clears pending and never resets.
    after_hb = ka.apply_pre_invocation_update(
        armed,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0,
            last_user_input="[cg-keepalive:deadbeef] Cache keep-alive ping #5/6.",
            last_call_ts=1000.0, context_tokens=185_000, model="gemini-4-neon", now=1200.0,
            turn_kind="user_explicit", turn_step_idx=12,
        ),
    )
    assert after_hb["pings_sent"] == 4
    assert "pending_user_turn_after_step" not in after_hb

    # Rewind clears pending and never arms from stale pre-rewind state.
    after_rw = ka.apply_pre_invocation_update(
        armed,
        ka.InvocationSnapshot(
            conversation_id="conv-ut", invocation_num=0, last_user_input="real", last_call_ts=1000.0,
            context_tokens=185_000, model="gemini-4-neon", now=1105.0,
            turn_kind="user_explicit", turn_step_idx=12, rewind_step_idx=8,
        ),
    )
    assert after_rw["pings_sent"] == 4
    assert after_rw["last_real_user_step_idx"] == 7
    assert "pending_user_turn_after_step" not in after_rw
