"""Claude cost drivers folded per day from Claude Code transcripts."""
from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

import pytest

from services import token_usage
from services.cost_drivers import classify_trigger, read_agent_meta
from services.tariffs import compute_turn_tariff_cost_usd
from services.token_usage import ingest_transcripts, restore_usage_state
from services.usage_retention import ROLLBACK_CURSOR_KEYS, compact_usage_state

DAY = "2026-12-01"
SID = "sess-1"
REUSE = "Compacted using a summary written while you were away"
OWN = "Compacted while idle, before the prompt cache expired"
IDLE_OFF = '"idleCompaction": false'


def roots_in(tmp_path: Path) -> dict[str, Path]:
    return {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}


def write(path: Path, records: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def main_file(roots: dict[str, Path], name: str = "s") -> Path:
    return roots["claude"] / "p" / f"{name}.jsonl"


def sub_file(roots: dict[str, Path], agent_id: str = "a1") -> Path:
    return roots["claude"] / "p" / "s" / "subagents" / f"agent-{agent_id}.jsonl"


def with_meta(path: Path, meta: Any) -> Path:
    meta_path = path.with_name(path.stem + ".meta.json")
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(meta if isinstance(meta, str) else json.dumps(meta), encoding="utf-8")
    return path


def append(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in records))


def fold(roots: dict[str, Path], state: dict[str, Any] | None = None) -> dict[str, Any]:
    state = state if state is not None else token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    return state


def merged(state: dict[str, Any]) -> dict[str, int]:
    total: dict[str, int] = {}
    for row in state["cost_drivers"].values():
        for key, value in row.items():
            total[key] = total.get(key, 0) + value
    return total


def prompt(ts: str, text: Any = "q", origin: Any = None, day: str = DAY) -> dict[str, Any]:
    record: dict[str, Any] = {"type": "user", "sessionId": SID, "timestamp": f"{day}T{ts}.000Z", "isMeta": False,
                              "message": {"role": "user", "content": text}}
    if origin is not None:
        record["origin"] = origin
    return record


def call(mid: str, ts: str, out: int = 100, model: str = "claude-opus-5-5", day: str = DAY,
         thinking: int | None = None) -> dict[str, Any]:
    usage: dict[str, Any] = {"input_tokens": 10, "output_tokens": out, "cache_read_input_tokens": 1_000,
                             "cache_creation_input_tokens": 500}
    if thinking is not None:
        usage["output_tokens_details"] = {"thinking_tokens": thinking}
    return {"type": "assistant", "sessionId": SID, "timestamp": f"{day}T{ts}.000Z", "isSidechain": False,
            "message": {"id": mid, "model": model, "usage": usage}}


def api(effort: Any) -> dict[str, Any]:
    return {"type": "api-request", "params": {"output_config": {"effort": effort}}}


def system(ts: str, subtype: str, content: Any = None) -> dict[str, Any]:
    return {"type": "system", "subtype": subtype, "timestamp": f"{DAY}T{ts}.000Z", "content": content}


def tool_result(ts: str) -> dict[str, Any]:
    return {"type": "user", "sessionId": SID, "timestamp": f"{DAY}T{ts}.000Z",
            "message": {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]}}


@pytest.mark.parametrize(("record", "expected"), [
    (prompt("t"), "typed"),
    (prompt("t", origin={"kind": "human"}), "typed"),
    (prompt("t", "<bash-input>ls</bash-input>", origin={"kind": "human"}), "other"),
    (prompt("t", origin={"kind": "peer", "from": "local_ab12"}), "other_session"),
    (prompt("t", origin={"kind": "peer", "from": "a1b2c3"}), "subagent_report"),
    (prompt("t", "<task-notification>x", origin={"kind": "task-notification"}), "task_notification"),
    (prompt("t", '<scheduled-task name="x">go</scheduled-task>'), "scheduled"),
    (prompt("t", "<system-reminder>Session you started (local_ab12) reported"), "own_session_report"),
    (prompt("t", "<system-reminder>something else"), "other"),
    (prompt("t", origin="peer"), "typed"),
    (prompt("t", [{"type": "text", "text": "q"}, {"type": "image"}]), "typed"),
    (tool_result("t"), None),
    ({**prompt("t"), "isMeta": True}, None),
    ({**prompt("t"), "isCompactSummary": True}, None),
])
def test_classify_trigger_markers(record: dict[str, Any], expected: str | None) -> None:
    assert classify_trigger(record) == expected


def test_calls_fold_by_turn_trigger(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        prompt("10:00:00"), call("m1", "10:00:05"), tool_result("10:00:06"), call("m2", "10:00:10"),
        prompt("10:05:00", origin={"kind": "peer", "from": "local_x"}), call("m3", "10:05:05"),
    ])
    m = merged(fold(roots))
    assert (m["trig.typed.turns"], m["trig.typed.calls"], m["trig.typed.tokens"]) == (1, 2, 3_220)
    assert (m["trig.other_session.turns"], m["trig.other_session.calls"]) == (1, 1)
    assert (m["all.calls"], m["all.tokens"]) == (3, 4_830)
    assert m["all.cost_uusd"] > 0


def test_copied_calls_count_once(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    for name in ("a", "b"):
        write(main_file(roots, name), [prompt("10:00:00"), call("m1", "10:00:05")])
    m = merged(fold(roots))
    assert (m["all.calls"], m["trig.typed.turns"]) == (1, 1)


def test_trigger_survives_incremental_read(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    path = write(main_file(roots), [prompt("10:00:00", '<scheduled-task name="x">go</scheduled-task>'),
                                    call("m1", "10:00:05")])
    state = fold(roots)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(call("m2", "10:00:10")) + "\n")
    m = merged(fold(roots, state))
    assert (m["trig.scheduled.calls"], m["trig.scheduled.turns"]) == (2, 1)


def test_rewind_matches_fresh_fold(tmp_path: Path) -> None:
    records = [prompt("10:00:00"), call("m1", "10:00:05"),
               prompt("10:05:00", origin={"kind": "peer", "from": "local_x"}), call("m2", "10:05:05")]
    roots = roots_in(tmp_path / "rewound")
    path = write(main_file(roots), records)
    state = fold(roots)
    write(path, records[:2])
    fold(roots, state)
    fresh = roots_in(tmp_path / "fresh")
    write(main_file(fresh), records[:2])
    assert state["cost_drivers"] == fold(fresh)["cost_drivers"]


def test_old_days_pruned_and_skipped(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots, "a"), [call("m0", "10:00:00", day="2026-10-01"), call("m1", "10:00:00")])
    state = fold(roots)
    assert set(state["cost_drivers"]) == {DAY}
    write(main_file(roots, "b"), [call("m2", "10:00:00", day="2026-10-15")])
    fold(roots, state)
    assert set(state["cost_drivers"]) == {DAY}


def test_section_restores_and_rollback_key_is_listed(tmp_path: Path) -> None:
    assert "folded_cost_drivers" in ROLLBACK_CURSOR_KEYS
    raw = {"cost_drivers": {DAY: {"all.calls": -2, "x": "y"}, "bad": {"a": 1}, "2026-12-02": "junk"}}
    ledger = tmp_path / "usage.json"
    ledger.write_text(json.dumps(raw), encoding="utf-8")
    assert restore_usage_state(ledger)["cost_drivers"] == {DAY: {"all.calls": 0, "x": 0}}


def test_unknown_shapes_do_not_raise(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        {"type": "user", "origin": "peer", "message": {"content": 5}}, {"type": "user"},
        {"type": "assistant", "message": "x"}, {"type": "system"}, {"type": "api-request", "params": [1]},
        call("m1", "10:00:05"),
    ])
    assert merged(fold(roots))["all.calls"] == 1


def test_subagent_calls_skip_triggers(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(sub_file(roots), [prompt("10:00:00"), call("m9", "10:00:05")])
    m = merged(fold(roots))
    assert m["all.calls"] == 1
    assert not any(key.startswith("trig.") for key in m)


def test_sealed_cursor_keeps_only_lasting_cost_state(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [prompt("10:00:00"), api("high"), call("m1", "10:00:05")])
    state = fold(roots)
    later = time.time() + 30 * 86400
    compact_usage_state(state, now_ts=later)
    assert [c.get("cost_ctx") for c in state["cursors"].values()] == [
        {"live": True, "model": "claude-opus-5-5", "ctx": 1_510}]
    assert all("folded_cost_drivers" not in c for c in state["cursors"].values())
    assert compact_usage_state(state, now_ts=later)["compacted_cursors"] == 0
    assert merged(state)["all.calls"] == 1


def test_sealed_subagent_reactivation_keeps_one_run(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    path = write(sub_file(roots), [prompt("10:00:00"), call("m1", "10:00:05")])
    state = fold(roots)
    compact_usage_state(state, active_file_limit=0)
    append(path, [call("m2", "10:00:10")])
    m = merged(fold(roots, state))
    assert (m["all.calls"], m["sub.unknown|claude-opus-5-5|default.runs"]) == (2, 1)


def test_sealed_main_reactivation_counts_priced_recap(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    path = write(main_file(roots), [prompt("10:00:00"), call("m1", "10:00:05")])
    state = fold(roots)
    compact_usage_state(state, active_file_limit=0)
    append(path, [system("10:30:00", "away_summary", "r")])
    m = merged(fold(roots, state))
    assert (m["recap.n"], m["recap.tokens"]) == (1, 1_510)


def test_future_day_does_not_blind_the_window(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [call("m0", "10:00:00", day="2999-01-01"), prompt("10:00:01"), call("m1", "10:00:05")])
    assert list(fold(roots)["cost_drivers"]) == [DAY]


def test_effort_applies_until_next_request(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        call("m0", "10:00:00"), api("high"), call("m1", "10:00:05", thinking=40), api("low"), call("m2", "10:00:10"),
        api("turbo"), call("m3", "10:00:15"),
    ])
    m = merged(fold(roots))
    assert (m["eff.unset.calls"], m["eff.high.calls"], m["eff.high.thinking"], m["eff.high.output"]) == (1, 1, 40, 100)
    assert (m["eff.low.calls"], m["eff.other.calls"]) == (1, 1)


def test_recap_cost_is_estimated_from_last_context(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [prompt("10:00:00"), call("m1", "10:00:05"), system("10:30:00", "away_summary", "r")])
    m = merged(fold(roots))
    usd = compute_turn_tariff_cost_usd("claude-opus-5-5", input_tokens=0, cache_write_tokens=1_510,
                                       cache_read_tokens=0, output_tokens=0)
    assert usd
    assert (m["recap.n"], m["recap.tokens"], m["recap.cost_uusd"]) == (1, 1_510, round(usd * 1_000_000))


def test_recap_reused_by_idle_compaction(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        prompt("10:00:00"), call("m1", "10:00:05"), system("10:30:00", "away_summary", "r"),
        system("11:30:00", "informational", f"{REUSE} ({IDLE_OFF} turns this off)"),
    ])
    m = merged(fold(roots))
    assert (m["recap.n"], m["recap_reused.n"], m["recap_reused.tokens"], m["idle_compact_reuse.n"]) == (1, 1, 1_510, 1)
    assert "idle_compact.n" not in m


def test_idle_compaction_own_request_is_estimated(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [call("m1", "10:00:05"), system("11:30:00", "informational", f"{OWN} ({IDLE_OFF})")])
    m = merged(fold(roots))
    assert (m["idle_compact.n"], m["idle_compact.tokens"]) == (1, 1_510)
    assert "recap.n" not in m


def test_markers_in_copied_history_not_counted(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    head = [prompt("10:00:00"), call("m1", "10:00:05"), system("10:30:00", "away_summary", "r")]
    write(main_file(roots, "a"), head)
    write(main_file(roots, "b"), [*head, prompt("11:00:00"), call("m2", "11:00:05")])
    assert merged(fold(roots))["recap.n"] == 1


def test_unrelated_system_records_ignored(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        prompt("10:00:00"), call("m1", "10:00:05"), system("10:10:00", "informational", "Model switched"),
        system("10:20:00", "x", f"{OWN} ({IDLE_OFF})"), system("10:30:00", "informational", OWN),
    ])
    assert not any(key.startswith(("recap", "idle_compact")) for key in merged(fold(roots)))


SONNET = "claude-sonnet-5-5"
EXPLORE = {"agentType": "Explore", "isBuiltIn": True}


def test_subagent_run_keyed_by_type_model_source(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(with_meta(sub_file(roots), EXPLORE), [call("s1", "10:00:00", model=SONNET), call("s2", "10:00:05", model=SONNET)])
    m = merged(fold(roots))
    base = f"sub.Explore|{SONNET}|default"
    assert (m[f"{base}.runs"], m[f"{base}.calls"], m[f"{base}.cache_write"], m[f"{base}.output"]) == (1, 2, 1_000, 200)
    assert m[f"{base}.tokens"] == 3_220
    assert m[f"{base}.cost_uusd"] > 0


def test_meta_model_marks_explicit(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(with_meta(sub_file(roots), {**EXPLORE, "model": "sonnet"}), [call("s1", "10:00:00", model=SONNET)])
    m = merged(fold(roots))
    assert any(key.startswith(f"sub.Explore|{SONNET}|explicit.") for key in m)


def test_missing_or_broken_meta_is_unknown_default(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(sub_file(roots, "a1"), [call("s1", "10:00:00", model=SONNET)])
    write(with_meta(sub_file(roots, "a2"), "not json"), [call("s2", "10:00:00", model=SONNET)])
    m = merged(fold(roots))
    subs = [key for key in m if key.startswith("sub.")]
    assert m[f"sub.unknown|{SONNET}|default.runs"] == 2
    assert all(key.startswith("sub.unknown|") and "|default." in key for key in subs)


def test_meta_read_once_per_file(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    path = write(with_meta(sub_file(roots), EXPLORE), [call("s1", "10:00:00", model=SONNET)])
    state = fold(roots)
    path.with_name(path.stem + ".meta.json").unlink()
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(call("s2", "10:00:05", model=SONNET)) + "\n")
    m = merged(fold(roots, state))
    assert m[f"sub.Explore|{SONNET}|default.calls"] == 2
    assert m[f"sub.Explore|{SONNET}|default.runs"] == 1


def test_read_agent_meta_sanitises_type(tmp_path: Path) -> None:
    assert read_agent_meta(with_meta(tmp_path / "agent-x.jsonl", {"agentType": "a|b", "model": ""})) == ("a/b", "default")
    assert read_agent_meta(with_meta(tmp_path / "agent-y.jsonl", {"agentType": 5, "model": "opus"})) == ("unknown", "explicit")
    assert read_agent_meta(tmp_path / "agent-z.jsonl") == ("unknown", "default")
