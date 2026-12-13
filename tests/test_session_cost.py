from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from services.session_cost import SCHEMA_VERSION, compute, session_files
from services.tariffs import TARIFF_EFFECTIVE_DATE, resolve_model_tariff


def _line(
    msg_id: str,
    model: str = "claude-opus-5-5",
    inp: int = 10,
    out: int = 5,
    read: int = 0,
    write: int = 0,
) -> str:
    return json.dumps(
        {
            "type": "assistant",
            "timestamp": "2026-12-13T10:00:00Z",
            "message": {
                "id": msg_id,
                "model": model,
                "usage": {
                    "input_tokens": inp,
                    "output_tokens": out,
                    "cache_read_input_tokens": read,
                    "cache_creation_input_tokens": write,
                },
            },
        }
    )


def _write(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_sums_main_and_subagent_files(tmp_path: Path) -> None:
    sid = "sess-1"
    _write(tmp_path / "proj" / f"{sid}.jsonl", [_line("m1"), _line("m2")])
    _write(tmp_path / "proj" / sid / "subagents" / "agent-a.jsonl", [_line("m3", model="claude-sonnet-5-5")])
    doc = compute(tmp_path, [sid])
    assert doc["schema_version"] == SCHEMA_VERSION == 1
    assert doc["harness"] == "claude"
    assert doc["tariff_effective_date"] == TARIFF_EFFECTIVE_DATE
    assert doc["totals"]["model_calls"] == 3
    assert doc["sessions"][0] == {"session_id": sid, "found": True, "transcripts": 2}
    assert set(doc["by_model"]) == {"claude-opus-5-5", "claude-sonnet-5-5"}


def test_input_equivalent_and_usd_follow_the_tariff(tmp_path: Path) -> None:
    sid = "sess-2"
    _write(tmp_path / "p" / f"{sid}.jsonl", [_line("m1", inp=1000, write=1000, read=10000, out=100)])
    tariff = resolve_model_tariff("claude-opus-5-5")
    assert tariff is not None
    t_in, t_write, t_read, t_out = tariff
    expected_eq = 1000 + 1000 * t_write / t_in + 10000 * t_read / t_in + 100 * t_out / t_in
    expected_usd = (1000 * t_in + 1000 * t_write + 10000 * t_read + 100 * t_out) / 1_000_000
    totals = compute(tmp_path, [sid])["totals"]
    assert totals["input_equivalent_tokens"] == round(expected_eq)
    assert totals["cost_usd"] == pytest.approx(expected_usd)
    assert totals["unpriced_calls"] == 0
    assert (totals["input"], totals["cache_write"], totals["cache_read"], totals["output"]) == (1000, 1000, 10000, 100)


def test_duplicate_message_id_counts_once(tmp_path: Path) -> None:
    _write(tmp_path / "p" / "a.jsonl", [_line("same")])
    _write(tmp_path / "p" / "b.jsonl", [_line("same")])
    assert compute(tmp_path, ["a", "b"])["totals"]["model_calls"] == 1


def test_unpriced_model_is_counted_but_not_priced(tmp_path: Path) -> None:
    _write(tmp_path / "p" / "s.jsonl", [_line("m1", model="mystery-1")])
    totals = compute(tmp_path, ["s"])["totals"]
    assert totals["model_calls"] == 1
    assert totals["unpriced_calls"] == 1
    assert totals["input_equivalent_tokens"] == 0
    assert totals["cost_usd"] == 0.0
    assert (totals["input"], totals["output"]) == (10, 5)


def test_priced_and_unpriced_mix_prices_only_the_priced_call(tmp_path: Path) -> None:
    _write(tmp_path / "p" / "s.jsonl", [_line("m1", inp=1000, out=100), _line("m2", model="mystery-1")])
    priced_only = compute(_copy_priced(tmp_path), ["s"])["totals"]["cost_usd"]
    totals = compute(tmp_path, ["s"])["totals"]
    assert totals["unpriced_calls"] == 1
    assert totals["model_calls"] == 2
    assert totals["cost_usd"] == priced_only > 0


def _copy_priced(tmp_path: Path) -> Path:
    other = tmp_path / "priced-only"
    _write(other / "p" / "s.jsonl", [_line("m1", inp=1000, out=100)])
    return other


def test_missing_session_is_reported_not_found(tmp_path: Path) -> None:
    doc: dict[str, Any] = compute(tmp_path, ["nope"])
    assert doc["sessions"][0]["found"] is False
    assert doc["sessions"][0]["transcripts"] == 0
    assert all(v == 0 for v in doc["totals"].values())


def test_session_id_with_path_separator_finds_nothing(tmp_path: Path) -> None:
    _write(tmp_path / "x.jsonl", [_line("m1")])
    _write(tmp_path / "p" / "x.jsonl", [_line("m2")])
    assert session_files(tmp_path, "../x") == []
    assert session_files(tmp_path, "p/x") == []


def test_malformed_lines_are_skipped(tmp_path: Path) -> None:
    _write(tmp_path / "p" / "s.jsonl", [_line("m1"), "not json {", "[1, 2, 3]"])
    assert compute(tmp_path, ["s"])["totals"]["model_calls"] == 1


@pytest.mark.parametrize("bad", ["*", "?", "[a]", "", "a..b", "a\\b", "a/b"])
def test_unsafe_session_ids_find_nothing(tmp_path: Path, bad: str) -> None:
    _write(tmp_path / "p" / "abc.jsonl", [_line("m1")])
    assert session_files(tmp_path, bad) == []


def test_uuid_session_id_still_works(tmp_path: Path) -> None:
    sid = "123e4567-e89b-12d3-a456-426614174000"
    _write(tmp_path / "p" / f"{sid}.jsonl", [_line("m1")])
    assert len(session_files(tmp_path, sid)) == 1
