"""Prompt-cache loss by idle gap, folded from Claude Code, Codex and Antigravity transcripts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from services import cache_gaps, token_usage
from services.token_usage import ingest_transcripts, restore_usage_state
from services.usage_report import PreambleBreakdown, render_usage_sections, usage_summary
from services.usage_retention import ROLLBACK_CURSOR_KEYS

DAY = "2026-12-01"


def roots_in(tmp_path: Path) -> dict[str, Path]:
    return {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}


def write(path: Path, records: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def claude(mid: str, ts: str, read: int, written: int, inp: int = 10, ttl: str = "1h",
           model: str = "claude-opus-5-5") -> dict[str, Any]:
    split = {"ephemeral_5m_input_tokens": written if ttl == "5m" else 0,
             "ephemeral_1h_input_tokens": written if ttl == "1h" else 0}
    usage = {"input_tokens": inp, "output_tokens": 5, "cache_read_input_tokens": read,
             "cache_creation_input_tokens": written, "cache_creation": split}
    return {"type": "assistant", "timestamp": f"{DAY}T{ts}.000Z", "message": {"id": mid, "model": model, "usage": usage}}


def main_file(roots: dict[str, Path], name: str = "s") -> Path:
    return roots["claude"] / "p" / f"{name}.jsonl"


def fold(roots: dict[str, Path], state: dict[str, Any] | None = None) -> dict[str, Any]:
    state = state if state is not None else token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    return state


def day_row(tmp_path: Path, records: list[dict[str, Any]]) -> dict[str, int]:
    roots = roots_in(tmp_path)
    write(main_file(roots), records)
    return fold(roots)["cache_gaps"].get(DAY, {})


def transitions(row: dict[str, int]) -> int:
    return sum(v for k, v in row.items() if k.endswith(".n"))


def three_call_session() -> list[dict[str, Any]]:
    return [
        claude("m1", "10:00:00", read=0, written=100_000),
        claude("m2", "10:03:00", read=100_000, written=2_000),
        claude("m3", "11:13:00", read=0, written=103_000),
    ]


def test_gap_after_ttl_is_a_loss_and_short_gap_a_hit(tmp_path: Path) -> None:
    row = day_row(tmp_path, three_call_session())
    assert row["claude.main.lt5m.n"] == 1
    assert row.get("claude.main.lt5m.lost", 0) == 0
    assert row["claude.main.65-120m.n"] == 1
    assert row["claude.main.65-120m.lost"] == 1
    assert row["claude.main.65-120m.rewritten"] == 103_010
    assert row["claude.main.ttl_1h"] == 205_000
    assert row.get("claude.main.ttl_5m", 0) == 0


def test_gap_bucket_boundaries(tmp_path: Path) -> None:
    times = ["10:00:00", "10:04:59", "10:09:59", "11:04:59", "17:04:59"]
    row = day_row(tmp_path, [claude(f"m{i}", t, read=100_000, written=0) for i, t in enumerate(times)])
    assert row["claude.main.lt5m.n"] == 1  # 4:59
    assert row["claude.main.5-10m.n"] == 1  # exactly 5:00
    assert row["claude.main.55-65m.n"] == 1  # exactly 55:00
    assert row["claude.main.ge6h.n"] == 1  # exactly 6 h
    assert transitions(row) == 4


def test_loss_needs_cache_read_below_half_of_previous_context(tmp_path: Path) -> None:
    row = day_row(tmp_path, [
        claude("m1", "10:00:00", read=0, written=100_000, inp=0),
        claude("m2", "10:01:00", read=50_000, written=50_000, inp=0),
        claude("m3", "10:02:00", read=49_999, written=50_001, inp=0),
    ])
    assert row["claude.main.lt5m.n"] == 2
    assert row["claude.main.lt5m.lost"] == 1
    assert row["claude.main.lt5m.rewritten"] == 50_001


def test_small_context_model_change_and_shrink_are_not_transitions(tmp_path: Path) -> None:
    small = day_row(tmp_path / "a", [claude("m1", "10:00:00", read=0, written=20_000, inp=9_000),
                                     claude("m2", "11:10:00", read=0, written=29_000)])
    switched = day_row(tmp_path / "b", [claude("m1", "10:00:00", read=0, written=100_000),
                                        claude("m2", "11:10:00", read=0, written=100_000, model="claude-sonnet-5-5")])
    shrunk = day_row(tmp_path / "c", [claude("m1", "10:00:00", read=0, written=100_000),
                                      claude("m2", "11:10:00", read=0, written=60_000)])
    assert (transitions(small), transitions(switched), transitions(shrunk)) == (0, 0, 0)


def test_subagent_file_is_its_own_thread_with_5m_writes(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(roots["claude"] / "p" / "s" / "subagents" / "agent-a.jsonl", [
        claude("a1", "10:00:00", read=0, written=80_000, ttl="5m"),
        claude("a2", "10:06:00", read=0, written=81_000, ttl="5m"),
    ])
    row = fold(roots)["cache_gaps"][DAY]
    assert row["claude.sub.5-10m.lost"] == 1
    assert row["claude.sub.ttl_5m"] == 161_000
    assert not any(k.startswith("claude.main.") for k in row)


def codex_event(ts: str, total: int, inp: int, cached: int) -> dict[str, Any]:
    last = {"input_tokens": inp, "cached_input_tokens": cached, "output_tokens": 10}
    return {"timestamp": f"{DAY}T{ts}.000Z", "type": "event_msg", "payload": {
        "type": "token_count", "info": {"total_token_usage": {"total_tokens": total}, "last_token_usage": last}}}


def test_codex_gap_uses_record_timestamps(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(roots["codex"] / "2026" / "12" / "01" / "rollout-x.jsonl", [
        {"type": "turn_context", "payload": {"model": "gpt-6.1-sol"}},
        codex_event("10:00:00", 80_010, inp=80_000, cached=0),
        codex_event("10:40:00", 162_020, inp=82_000, cached=1_000),
    ])
    row = fold(roots)["cache_gaps"][DAY]
    assert row["codex.main.30-55m.n"] == 1
    assert row["codex.main.30-55m.lost"] == 1
    assert row["codex.main.30-55m.rewritten"] == 81_000


def test_antigravity_gap_uses_created_at(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)

    def step(ts: str, inp: int, cache: int) -> dict[str, Any]:
        return {"type": "PLANNER_RESPONSE", "input_tokens": inp, "cache_read_tokens": cache,
                "output_tokens": 100, "created_at": f"{DAY}T{ts}Z", "model": "gemini-a"}

    write(roots["antigravity"] / "conv" / ".system_generated" / "logs" / "transcript_full.jsonl",
          [step("10:00:00", 10_000, 90_000), step("10:06:00", 100_000, 0)])
    row = fold(roots)["cache_gaps"][DAY]
    assert row["antigravity.main.5-10m.lost"] == 1
    assert row["antigravity.main.5-10m.rewritten"] == 100_000


def test_repeated_and_resumed_copies_move_prev_but_count_once(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    first = claude("m1", "10:00:00", read=0, written=100_000)
    write(main_file(roots, "a"), [first, first])
    state = fold(roots)
    assert transitions(state["cache_gaps"].get(DAY, {})) == 0
    write(main_file(roots, "b"), [first, claude("m2", "11:10:00", read=0, written=100_000)])
    row = fold(roots, state)["cache_gaps"][DAY]
    assert transitions(row) == 1
    assert row["claude.main.65-120m.lost"] == 1
    assert row["claude.main.ttl_1h"] == 200_000  # the copy's write is not counted again


def test_rewind_rolls_back_and_refold_is_identical(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    records = three_call_session()
    path = write(main_file(roots), records)
    state = fold(roots)
    first = json.loads(json.dumps(state["cache_gaps"]))
    write(path, records[:1])  # shrunk file restarts from zero
    fold(roots, state)
    assert transitions(state["cache_gaps"].get(DAY, {})) == 0
    write(path, records)
    fold(roots, state)
    assert state["cache_gaps"] == first
    state["cursors"][str(path)]["inode"] = -1  # replaced file: roll back everything, refold from zero
    fold(roots, state)
    assert state["cache_gaps"] == first
    assert "folded_cache_gaps" in ROLLBACK_CURSOR_KEYS


def test_mistyped_section_normalises_to_empty(tmp_path: Path) -> None:
    ledger = tmp_path / "usage.json"
    ledger.write_text(json.dumps({"cache_gaps": {DAY: "x", "bad": {"claude.main.lt5m.n": "y"}}}), encoding="utf-8")
    assert restore_usage_state(ledger)["cache_gaps"] == {"bad": {"claude.main.lt5m.n": 0}}
    ledger.write_text(json.dumps({"cache_gaps": []}), encoding="utf-8")
    assert restore_usage_state(ledger)["cache_gaps"] == {}


def test_report_lines_summary_and_usage_sections(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), three_call_session())
    state = fold(roots)
    text = "\n".join(cache_gaps.render_lines(state))
    assert f"### Prompt-cache loss by idle gap (since `{DAY}`)" in text
    assert "| claude | main | lt5m | 1 | 0 | 0.0% | 0 |" in text
    assert "| claude | main | 65-120m | 1 | 1 | 100.0% | 103,010 |" in text
    assert "Claude cache writes by TTL: main 5m 0 / 1h 205,000." in text
    summary = cache_gaps.summary(state)
    assert summary["since"] == DAY
    assert {"harness": "claude", "thread": "main", "gap": "65-120m", "calls": 1, "lost": 1,
            "rewritten": 103_010} in summary["rows"]
    breakdown = PreambleBreakdown(components=(), memory_lines=0)
    assert usage_summary(state, 0, breakdown)["cache_gaps"] == summary
    assert "### Prompt-cache loss by idle gap" in "\n".join(render_usage_sections(state, 0, breakdown))


def test_report_is_empty_without_transitions() -> None:
    state = token_usage.empty_usage_state()
    assert cache_gaps.render_lines(state) == []
    assert cache_gaps.summary(state) == {"since": None, "rows": [], "ttl": {"main": {"5m": 0, "1h": 0},
                                                                            "sub": {"5m": 0, "1h": 0}}}


def test_registered_sections_start_empty_and_survive_restore(tmp_path: Path) -> None:
    from services import antigravity_cache, concise_ab
    names = [mod.SECTION for mod in (antigravity_cache, cache_gaps, concise_ab)]
    assert names == ["antigravity_cache", "cache_gaps", "concise_ab"]
    assert all(token_usage.empty_usage_state()[name] == {} for name in names)
    ledger = tmp_path / "usage.json"
    ledger.write_text(json.dumps({name: "junk" for name in names}), encoding="utf-8")
    assert all(restore_usage_state(ledger)[name] == {} for name in names)
