"""Tests for offline Antigravity step measurement (`services/antigravity_steps.py`) and ledger integration."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from services import antigravity_steps, token_usage
from services.token_usage import USAGE_SCHEMA_VERSION, empty_usage_state, fold_jsonl_file, ingest_transcripts, migrate_usage_state, refresh_usage
from services.usage_retention import ROLLBACK_CURSOR_KEYS, compact_usage_state


def _ag_roots(tmp_path: Path) -> dict[str, Path]:
    roots = token_usage.transcript_roots_for_home(tmp_path)
    for r in roots.values():
        r.mkdir(parents=True, exist_ok=True)
    return roots


def _write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def test_antigravity_steps_all_4_states_and_no_double_counting(tmp_path: Path) -> None:
    roots = _ag_roots(tmp_path)
    conv_dir = roots["antigravity"] / "conv-steps-1"
    sys_dir = conv_dir / ".system_generated"
    tr_full = sys_dir / "logs" / "transcript_full.jsonl"
    tr_compact = sys_dir / "logs" / "transcript.jsonl"

    # Step 2: sync full (output.txt exists on disk too, must NOT be read for inline sync_full!)
    step2_out = sys_dir / "steps" / "2" / "output.txt"
    step2_out.parent.mkdir(parents=True, exist_ok=True)
    step2_out.write_text("should never be read\n" * 100, encoding="utf-8")

    # Step 4: sync truncated -> output.txt MUST be read once (8000 bytes -> 2000 tokens, 5-20k bucket)
    step4_out = sys_dir / "steps" / "4" / "output.txt"
    step4_out.parent.mkdir(parents=True, exist_ok=True)
    step4_text = "x" * 8000
    step4_out.write_text(step4_text, encoding="utf-8")

    # Step 5: async launch notice (and a task-t1.log file that must NEVER be counted)
    task_log = sys_dir / "steps" / "5" / "task-t1.log"
    task_log.parent.mkdir(parents=True, exist_ok=True)
    task_log.write_text("async log " * 500, encoding="utf-8")

    # Step 7: async completion truncated -> output.txt read once
    step7_out = sys_dir / "steps" / "7" / "output.txt"
    step7_out.parent.mkdir(parents=True, exist_ok=True)
    step7_out.write_text("y" * 2000, encoding="utf-8")

    # Step 9: fail truncated -> fail_steps=1 and output.txt read once
    step9_out = sys_dir / "steps" / "9" / "output.txt"
    step9_out.parent.mkdir(parents=True, exist_ok=True)
    step9_out.write_text("z" * 400, encoding="utf-8")

    records: list[dict[str, Any]] = [
        {"step_index": 1, "type": "GENERIC", "created_at": "2026-12-13T10:00:00Z", "content": "Command exited with code 1.\n\nCommand output:\nbad"},
        {"step_index": 2, "type": "GENERIC", "created_at": "2026-12-13T10:00:01Z", "content": "Command exited with code 0.\n\nCommand output:\nok"},
        {"step_index": 3, "type": "GENERIC", "created_at": "2026-12-13T10:00:02Z", "content": "Created At: 2026-12-13\nCompleted At: 2026-12-13\nShowing lines 1-5 of 5\n1: file:///.../steps/4/output.txt"},
        {
            "step_index": 4, "type": "GENERIC", "created_at": "2026-12-13T10:00:03Z",
            "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{step4_out}.",
        },
        {
            "step_index": 5, "type": "GENERIC", "created_at": "2026-12-13T10:00:04Z",
            "content": "Tool is running as a background task with task id: t-99",
        },
        # Repeated async notice with same task id must dedup
        {
            "step_index": 6, "type": "GENERIC", "created_at": "2026-12-13T10:00:05Z",
            "content": "Tool is running as a background task with task id: t-99",
        },
        {
            "step_index": 7, "type": "GENERIC", "created_at": "2026-12-13T10:00:06Z",
            "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{step7_out}.",
        },
        # Repeated pointer to step 7 in command_status at step 8 must NOT double-count step 7
        {
            "step_index": 8, "type": "GENERIC", "created_at": "2026-12-13T10:00:07Z",
            "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{step7_out}.",
        },
        {
            "step_index": 9, "type": "GENERIC", "status": "ERROR", "created_at": "2026-12-13T10:00:08Z",
            "content": f"Command exited with code 2.\nThe tool's output was truncated due to being too long. You can find the full output in a file at file://{step9_out}.",
        },
    ]
    _write_jsonl(tr_full, records)
    _write_jsonl(tr_compact, records)

    usage_path = tmp_path / "telemetry" / "token_usage.json"
    state = refresh_usage(state_path=usage_path, roots=roots)
    s = antigravity_steps.summary(state)
    assert s["inline_steps"] == 1
    assert s["fail_steps"] == 2
    assert s["async_launches"] == 1
    assert s["truncated_steps"] == 3
    assert s["truncated_bytes"] == 8000 + 2000 + 400
    assert s["truncated_tokens"] == (8000 + 2000 + 400) // 4
    assert s["buckets"]["5-20k"] == 1
    assert s["buckets"]["1-5k"] == 1
    assert s["buckets"]["<1k"] == 1

    # Folding transcript.jsonl in the same conversation must NOT double-count already-seen (conv_id, step_idx)
    fold_jsonl_file(state, "antigravity", tr_compact, budget=10_000_000)
    assert antigravity_steps.summary(state) == s

    # Repeated refresh_usage stays idempotent
    state2 = refresh_usage(state_path=usage_path, roots=roots)
    assert antigravity_steps.summary(state2) == s


def test_antigravity_steps_rewind_rollback_retention_and_symlink_safety(tmp_path: Path) -> None:
    roots = _ag_roots(tmp_path)
    conv_dir = roots["antigravity"] / "conv-rb"
    sys_dir = conv_dir / ".system_generated"
    tr = sys_dir / "logs" / "transcript_full.jsonl"
    out_2 = sys_dir / "steps" / "2" / "output.txt"
    out_2.parent.mkdir(parents=True, exist_ok=True)
    out_2.write_text("a" * 1600, encoding="utf-8")

    # Symlink step 3 output must be refused safely
    real_secret = tmp_path / "outside.txt"
    real_secret.write_text("secret " * 500, encoding="utf-8")
    out_3 = sys_dir / "steps" / "3" / "output.txt"
    out_3.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        out_3.symlink_to(real_secret)

    _write_jsonl(tr, [
        {"step_index": 2, "type": "GENERIC", "created_at": "2026-12-13T10:00:00Z", "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{out_2}"},
        {"step_index": 3, "type": "GENERIC", "created_at": "2026-12-13T10:00:01Z", "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{out_3}"},
    ])

    state = empty_usage_state()
    ingest_transcripts(state, roots)
    assert antigravity_steps.summary(state)["truncated_steps"] == 1
    assert antigravity_steps.summary(state)["truncated_bytes"] == 1600
    if os.name != "nt":
        assert antigravity_steps.summary(state)["truncated_missing"] == 1

    # Simulate file rewind/truncation -> rollback clears old counts and seen_steps, then re-folds cleanly
    out_2.write_text("b" * 2400, encoding="utf-8")
    _write_jsonl(tr, [
        {"step_index": 2, "type": "GENERIC", "created_at": "2026-12-13T10:00:00Z", "content": f"The tool's output was truncated due to being too long. You can find the full output in a file at file://{out_2}"},
    ])
    ingest_transcripts(state, roots)
    s_after = antigravity_steps.summary(state)
    assert s_after["truncated_steps"] == 1
    assert s_after["truncated_bytes"] == 2400
    assert s_after["truncated_missing"] == 0

    # Retention compaction strips folded_ag_steps from sealed cursors
    assert "folded_ag_steps" in ROLLBACK_CURSOR_KEYS
    assert "folded_ag_steps" in state["cursors"][str(tr)]
    compact_usage_state(state, active_file_limit=0)
    assert "folded_ag_steps" not in state["cursors"][str(tr)]
    assert antigravity_steps.summary(state)["truncated_bytes"] == 2400


def test_migrate_usage_state_clears_antigravity_steps_and_keeps_schema_v3(tmp_path: Path) -> None:
    roots = _ag_roots(tmp_path)
    state: dict[str, Any] = {
        "schema_version": 2,
        "cursors": {},
        "seen_ids": {},
        "totals": {"claude|sonnet": {"events": 1}},
        "by_day": {"2026-12-13": {"claude": {"events": 1}}},
        "preamble": {},
        "backlog": {},
        "antigravity_steps": {"by_day": {"2026-12-13": {"truncated_steps": 5}}, "seen_steps": ["old:1"]},
    }
    assert migrate_usage_state(state, roots) is True
    assert state["schema_version"] == USAGE_SCHEMA_VERSION == 3
    assert state["antigravity_steps"] == {}
    assert state["totals"] == {"claude|sonnet": {"events": 1}}
