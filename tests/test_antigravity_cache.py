"""Antigravity cache-loss and context-band telemetry folded from transcripts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from services import antigravity_cache, token_usage
from services.token_usage import ingest_transcripts, restore_usage_state

DAY = "2026-11-28"


def pr(inp: int, cache: int, ts: str = "10:00:00", model: str = "gemini-a") -> dict[str, Any]:
    return {
        "type": "PLANNER_RESPONSE",
        "input_tokens": inp,
        "cache_read_tokens": cache,
        "output_tokens": 100,
        "created_at": f"{DAY}T{ts}Z",
        "model": model,
    }


def sysmsg(text: str, step: int = 5) -> dict[str, Any]:
    return {"type": "SYSTEM_MESSAGE", "step_index": step, "content": f"The following is a <SYSTEM_MESSAGE>\n\n<SYSTEM_MESSAGE>\n{text}"}


def transcript(tmp_path: Path, records: list[dict[str, Any]], conv: str = "conv") -> tuple[dict[str, Path], Path]:
    roots = {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}
    path = roots["antigravity"] / conv / ".system_generated" / "logs" / "transcript_full.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return roots, path


def day_row(records: list[dict[str, Any]], tmp_path: Path) -> dict[str, int]:
    roots, _ = transcript(tmp_path, records)
    state = token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    return state["antigravity_cache"].get(DAY, {})


def test_first_step_is_never_a_loss(tmp_path: Path) -> None:
    row = day_row([{"type": "USER_INPUT", "content": "<USER_REQUEST>x"}, pr(60000, 0)], tmp_path)
    assert row["steps"] == 1
    assert row.get("loss_steps", 0) == 0


def test_loss_needs_prev_context_above_threshold_and_ratio_below_half(tmp_path: Path) -> None:
    hit = day_row([pr(10000, 50000), pr(5000, 30000, "10:00:10")], tmp_path / "a")
    assert hit.get("loss_steps", 0) == 0  # 30000 / 60000 == 0.5 is not below half
    miss = day_row([pr(10000, 50000), pr(5000, 29000, "10:00:10")], tmp_path / "b")
    assert miss["loss_steps"] == 1
    assert miss["loss_uncached"] == 5000
    small = day_row([pr(20000, 9000), pr(20000, 0, "10:00:10")], tmp_path / "c")
    assert small.get("loss_steps", 0) == 0  # previous context 29000 is below 30000


def test_loss_excess_subtracts_new_content_estimate(tmp_path: Path) -> None:
    row = day_row([pr(10000, 90000), pr(100000, 0, "10:00:10"), pr(3000, 0, "10:00:20")], tmp_path)
    assert row["loss_steps"] == 2
    assert row["loss_excess"] == 100000 - antigravity_cache.NEW_CONTENT_ESTIMATE


def test_checkpoint_beats_model_change(tmp_path: Path) -> None:
    row = day_row([pr(10000, 90000), {"type": "CHECKPOINT"}, pr(40000, 0, "10:00:10", model="gemini-b")], tmp_path)
    assert row["cause.checkpoint.n"] == 1
    assert row.get("cause.model_change.n", 0) == 0


def test_model_change_is_tagged_plan_mode_only_with_the_message(tmp_path: Path) -> None:
    plain = day_row([pr(10000, 90000), pr(90000, 0, "10:00:10", model="gemini-b")], tmp_path / "a")
    assert plain["cause.model_change.n"] == 1
    assert plain["cause.model_change.uncached"] == 90000
    assert plain.get("plan_mode", 0) == 0
    tagged = day_row(
        [pr(10000, 90000), sysmsg("Plan mode is off: this turn runs on the execution model."),
         pr(90000, 0, "10:00:10", model="gemini-b")],
        tmp_path / "b",
    )
    assert tagged["cause.model_change.n"] == 1
    assert tagged["plan_mode"] == 1


def test_plan_message_without_model_change_is_not_model_change(tmp_path: Path) -> None:
    row = day_row(
        [pr(10000, 90000), sysmsg("[plan review] Plan mode is on: this turn runs on the planning model."),
         pr(90000, 0, "10:00:10")],
        tmp_path,
    )
    assert row.get("cause.model_change.n", 0) == 0
    assert row["cause.other.n"] == 1


def test_user_input_and_gap_causes(tmp_path: Path) -> None:
    user = day_row([pr(10000, 90000), {"type": "USER_INPUT", "content": "<USER_REQUEST>go"}, pr(90000, 0, "10:00:10")],
                   tmp_path / "a")
    assert user["cause.user_input.n"] == 1
    gap = day_row([pr(10000, 90000), pr(90000, 0, "10:06:00")], tmp_path / "b")
    assert gap["cause.gap_ge_5m.n"] == 1
    other = day_row([pr(10000, 90000), pr(90000, 0, "10:04:59")], tmp_path / "c")
    assert other["cause.other.n"] == 1


def test_context_bands_count_steps_and_cache_read(tmp_path: Path) -> None:
    row = day_row([pr(10000, 30000), pr(5000, 250000, "10:00:10"), pr(5000, 450000, "10:00:20")], tmp_path)
    assert row["band.lt50k.steps"] == 1
    assert row["band.200k-400k.steps"] == 1
    assert row["band.200k-400k.cache_read"] == 250000
    assert row["band.ge400k.cache_read"] == 450000


def test_subagent_transcript_goes_to_its_own_bucket(tmp_path: Path) -> None:
    row = day_row([sysmsg("You are a subagent.", step=0), pr(10000, 90000), pr(90000, 0, "10:00:10")], tmp_path)
    assert row.get("steps", 0) == 0
    assert row["side.steps"] == 2
    assert row["side.loss_steps"] == 1
    assert row["side.loss_uncached"] == 90000
    roots, _ = transcript(tmp_path / "r", [sysmsg("You are a subagent.", step=0), pr(10000, 90000), pr(90000, 0, "10:00:10")])
    state = token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    assert antigravity_cache.render_lines(state) == []  # no main-thread steps, no section


def test_state_carries_across_runs_on_appended_lines(tmp_path: Path) -> None:
    roots, path = transcript(tmp_path, [pr(10000, 90000)])
    state = token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(pr(90000, 0, "10:00:10", model="gemini-b")) + "\n")
    ingest_transcripts(state, roots)
    assert state["antigravity_cache"][DAY]["cause.model_change.n"] == 1


def test_rewind_rolls_back_and_refold_is_identical(tmp_path: Path) -> None:
    records = [pr(10000, 90000), pr(90000, 0, "10:00:10", model="gemini-b"), pr(5000, 95000, "10:00:20", model="gemini-b")]
    roots, path = transcript(tmp_path, records)
    state = token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    first = json.loads(json.dumps(state["antigravity_cache"]))
    path.write_text(json.dumps(records[0]) + "\n", encoding="utf-8")  # shrunk file restarts from zero
    ingest_transcripts(state, roots)
    assert state["antigravity_cache"][DAY].get("loss_steps", 0) == 0
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    ingest_transcripts(state, roots)
    assert state["antigravity_cache"] == first
    state["cursors"][str(path)]["inode"] = -1  # replaced file: roll back everything, refold from zero
    ingest_transcripts(state, roots)
    assert state["antigravity_cache"] == first


def test_mistyped_section_normalises_to_empty(tmp_path: Path) -> None:
    ledger = tmp_path / "usage.json"
    ledger.write_text(json.dumps({"antigravity_cache": {"2026-11-28": "x", "bad": {"steps": "y"}}}), encoding="utf-8")
    state = restore_usage_state(ledger)
    assert state["antigravity_cache"] == {"bad": {"steps": 0}}
    ledger.write_text(json.dumps({"antigravity_cache": []}), encoding="utf-8")
    assert restore_usage_state(ledger)["antigravity_cache"] == {}


def test_report_lines_show_causes_and_shares(tmp_path: Path) -> None:
    roots, _ = transcript(
        tmp_path,
        [pr(10000, 90000), sysmsg("Plan mode is off: x"), pr(90000, 0, "10:00:10", model="gemini-b"),
         pr(5000, 95000, "10:00:20", model="gemini-b")],
    )
    state = token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    text = "\n".join(antigravity_cache.render_lines(state))
    assert "### Antigravity cache loss (since `2026-11-28`)" in text
    assert "| model_change (plan mode: 1) | 1 | 90,000 |" in text
    assert "Cache loss: 33.3% of steps, 85.7% of uncached input." in text
    assert "| 100k-200k |" in text
    summary = antigravity_cache.summary(state)
    assert summary["loss_steps"] == 1 and summary["by_cause"]["model_change"]["n"] == 1


def test_report_is_empty_without_data() -> None:
    assert antigravity_cache.render_lines(token_usage.empty_usage_state()) == []
