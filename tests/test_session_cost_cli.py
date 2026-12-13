from __future__ import annotations

import json
from pathlib import Path

import pytest

from bin.cg import main as cg_main
from services.token_usage import transcript_roots_for_home

SID = "11111111-2222-3333-4444-555555555555"


def _write_session(root: Path) -> None:
    project = root / "proj"
    project.mkdir(parents=True)
    record = {
        "type": "assistant",
        "timestamp": "2026-12-13T10:00:00Z",
        "message": {
            "id": "msg_1",
            "model": "claude-opus-5-5",
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 0},
        },
    }
    (project / f"{SID}.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")


def test_json_output_matches_schema(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_session(tmp_path)
    assert cg_main(["session-cost", "--json", "--root", str(tmp_path), SID]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert set(doc) >= {"schema_version", "harness", "tariff_effective_date", "sessions", "totals", "by_model"}
    assert doc["harness"] == "claude"
    assert doc["schema_version"] == 1
    assert doc["totals"]["model_calls"] == 1


def test_missing_session_exits_3_and_still_prints(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cg_main(["session-cost", "--json", "--root", str(tmp_path), "nope"]) == 3
    doc = json.loads(capsys.readouterr().out)
    assert doc["sessions"][0]["found"] is False


def test_no_session_id_exits_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert cg_main(["session-cost"]) == 2
    assert capsys.readouterr().out == ""


def test_text_output_has_a_total_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _write_session(tmp_path)
    assert cg_main(["session-cost", "--root", str(tmp_path), SID]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert any(line.startswith("claude-opus-5-5") for line in lines)
    total = [line for line in lines if line.startswith("total")]
    assert len(total) == 1
    assert "1 call" in total[0]


def test_default_root_is_the_home_projects_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    _write_session(transcript_roots_for_home(tmp_path)["claude"])
    assert cg_main(["session-cost", "--json", SID]) == 0
    assert json.loads(capsys.readouterr().out)["sessions"][0]["found"] is True


def test_help_lists_session_cost(capsys: pytest.CaptureFixture[str]) -> None:
    assert cg_main(["--help"]) == 0
    assert "session-cost" in capsys.readouterr().out
