"""Offline Antigravity step output (`steps/<stepIdx>/output.txt`) measurement for `token_usage.json`."""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping

from core.platform_io import check_unsafe_link
from hooks.shell_output import BUCKETS, measure
from integrations.antigravity import (
    AG_EXIT_CODE_RE,
    extract_antigravity_step_output_ref,
    is_antigravity_async_launch,
)
from services.transcript_parsers import nonneg_int, parse_utc_day

SECTION = "antigravity_steps"
MAX_SEEN_STEPS = 10_000
MAX_STEP_OUTPUT_BYTES = 8 * 1024 * 1024

_READ_FILE_OUTPUT_RE = re.compile(
    r"^(?:Created At:.*\n)?(?:Completed At:.*\n)?Showing lines \d+-\d+ of \d+",
    re.MULTILINE,
)
_ASYNC_TASK_ID_RE = re.compile(r"task id:\s*([^\s,.;]+)", re.IGNORECASE)
if sys.platform == "win32":
    _O_FLAGS = os.O_BINARY
else:
    _O_FLAGS = os.O_NOFOLLOW

__all__ = [
    "MAX_SEEN_STEPS",
    "MAX_STEP_OUTPUT_BYTES",
    "SECTION",
    "classify_generic_record",
    "conversation_dir_and_id",
    "fold_record",
    "normalise",
    "rollback",
    "summary",
]


def _dedup_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if isinstance(item, str) and item and item not in seen:
            seen.add(item)
            out.append(item)
    return out[-MAX_SEEN_STEPS:]


def normalise(raw: Any) -> dict[str, Any]:
    """Normalise persisted `antigravity_steps` state section; return `{}` when empty or invalid."""
    if not isinstance(raw, dict):
        return {}
    raw_days = raw.get("by_day")
    by_day: dict[str, dict[str, int]] = {}
    if isinstance(raw_days, dict):
        for day, row in raw_days.items():
            if not isinstance(row, dict):
                continue
            cleaned = {str(k): nonneg_int(v) for k, v in row.items() if nonneg_int(v) > 0}
            if cleaned:
                by_day[str(day)] = cleaned
    seen_steps = _dedup_str_list(raw.get("seen_steps"))
    seen_tasks = _dedup_str_list(raw.get("seen_tasks"))
    if not by_day and not seen_steps and not seen_tasks:
        return {}
    out: dict[str, Any] = {"by_day": by_day, "seen_steps": seen_steps}
    if seen_tasks:
        out["seen_tasks"] = seen_tasks
    return out


def conversation_dir_and_id(transcript_path: Path) -> tuple[Path, str]:
    """Resolve `(conversation_dir, conversation_id)` from an Antigravity transcript path."""
    if (
        len(transcript_path.parts) >= 4
        and transcript_path.parent.name == "logs"
        and transcript_path.parents[1].name == ".system_generated"
    ):
        conv_dir = transcript_path.parents[2]
        return conv_dir, conv_dir.name or "default"
    return transcript_path.parent, transcript_path.parent.name or "default"


def _resolve_step_output_path(conv_dir: Path, raw_ref: str, step_idx: int) -> Path | None:
    candidates: list[Path] = [conv_dir / ".system_generated" / "steps" / str(step_idx) / "output.txt"]
    if raw_ref:
        candidates.append(Path(raw_ref))
    for cand in candidates:
        if check_unsafe_link(cand):
            continue
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    return None


def _read_bounded_text(path: Path, max_bytes: int = MAX_STEP_OUTPUT_BYTES) -> str | None:
    if check_unsafe_link(path):
        return None
    flags = os.O_RDONLY | _O_FLAGS
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(max_bytes)
    except OSError:
        return None
    return raw.decode("utf-8", errors="replace")


def classify_generic_record(
    record: Mapping[str, Any],
) -> tuple[str, tuple[str, int] | None, str | None] | None:
    """Classify one Antigravity `GENERIC` transcript record into one of the 4 run_command states."""
    if record.get("type") != "GENERIC":
        return None
    content = str(record.get("content") or "")
    raw_s = record.get("step_index")
    rec_step = raw_s if isinstance(raw_s, int) and not isinstance(raw_s, bool) and raw_s >= 0 else None
    if is_antigravity_async_launch(content):
        tm = _ASYNC_TASK_ID_RE.search(content)
        return ("async_launch", (("", rec_step) if rec_step is not None else None), tm.group(1) if tm else None)
    if not _READ_FILE_OUTPUT_RE.search(content) and (ref := extract_antigravity_step_output_ref(content)) is not None:
        m_exit = AG_EXIT_CODE_RE.search(content)
        exit_nz = False
        if m_exit is not None:
            c_str = m_exit.group(1) if m_exit.group(1) is not None else m_exit.group(2)
            exit_nz = int(c_str) != 0
        is_fail = record.get("status") == "ERROR" or exit_nz
        return ("fail_truncated" if is_fail else "sync_truncated", ref, None)
    if record.get("status") == "ERROR":
        return ("fail_inline", (("", rec_step) if rec_step is not None else None), None)
    if (m_exit := AG_EXIT_CODE_RE.search(content)) is not None:
        c_str = m_exit.group(1) if m_exit.group(1) is not None else m_exit.group(2)
        kind = "fail_inline" if int(c_str) != 0 else "sync_full"
        return (kind, (("", rec_step) if rec_step is not None else None), None)
    return None


def _add_delta(row: dict[str, int], delta: Mapping[str, int]) -> None:
    for key, val in delta.items():
        row[key] = nonneg_int(row.get(key)) + nonneg_int(val)


def fold_record(
    state: dict[str, Any],
    cursor: dict[str, Any],
    record: Mapping[str, Any],
    transcript_path: Path,
    fallback_day: str,
) -> None:
    """Fold one Antigravity transcript record into `state['antigravity_steps']` with `(conv_id, step_idx)` dedup."""
    classified = classify_generic_record(record)
    if classified is None:
        return
    kind, ref_info, task_id = classified
    conv_dir, conv_id = conversation_dir_and_id(transcript_path)
    step_idx = ref_info[1] if ref_info is not None else None
    step_key = f"{conv_id}:{step_idx}" if step_idx is not None else None

    sec = state.setdefault(SECTION, {})
    by_day = sec.setdefault("by_day", {})
    seen_steps = sec.setdefault("seen_steps", [])
    if step_key is not None and step_key in seen_steps:
        return
    seen_tasks = sec.setdefault("seen_tasks", [])
    if kind == "async_launch" and task_id and task_id in seen_tasks:
        return

    day = parse_utc_day(record.get("created_at") or record.get("createdAt")) or fallback_day or "unknown"
    delta: dict[str, int] = {}
    if kind == "async_launch":
        delta["async_launches"] = 1
    elif kind == "sync_full":
        delta["inline_steps"] = 1
    elif kind == "fail_inline":
        delta["fail_steps"] = 1
    elif kind in ("sync_truncated", "fail_truncated") and ref_info is not None:
        raw_ref, ref_step = ref_info
        if kind == "fail_truncated":
            delta["fail_steps"] = 1
        out_path = _resolve_step_output_path(conv_dir, raw_ref, ref_step)
        text = _read_bounded_text(out_path) if out_path is not None else None
        if text is not None:
            m = measure(text, "antigravity")
            delta["truncated_steps"] = 1
            delta["truncated_bytes"] = len(text.encode("utf-8", errors="ignore"))
            delta["truncated_tokens"] = m.tokens
            delta[f"buckets.{m.bucket}"] = 1
        else:
            delta["truncated_missing"] = 1

    if not delta:
        return
    _add_delta(by_day.setdefault(day, {}), delta)
    folded = cursor.setdefault("folded_ag_steps", {})
    _add_delta(folded.setdefault("by_day", {}).setdefault(day, {}), delta)
    if step_key is not None:
        seen_steps.append(step_key)
        del seen_steps[:-MAX_SEEN_STEPS]
        folded.setdefault("seen_steps", []).append(step_key)
    if kind == "async_launch" and task_id:
        seen_tasks.append(task_id)
        del seen_tasks[:-MAX_SEEN_STEPS]
        folded.setdefault("seen_tasks", []).append(task_id)


def rollback(state: dict[str, Any], cursor: dict[str, Any]) -> None:
    """Subtract a cursor's folded `antigravity_steps` deltas and seen keys on file rewind/rotation."""
    folded = cursor.get("folded_ag_steps")
    section = state.get(SECTION)
    if not isinstance(folded, dict) or not isinstance(section, dict):
        return
    by_day = section.get("by_day")
    f_days = folded.get("by_day")
    if isinstance(by_day, dict) and isinstance(f_days, dict):
        for day, delta in f_days.items():
            row = by_day.get(day)
            if not isinstance(row, dict) or not isinstance(delta, dict):
                continue
            for key, value in delta.items():
                left = nonneg_int(row.get(key)) - nonneg_int(value)
                if left > 0:
                    row[key] = left
                else:
                    row.pop(key, None)
            if not row:
                del by_day[day]
    for list_key in ("seen_steps", "seen_tasks"):
        cur_items = section.get(list_key)
        drop_items = folded.get(list_key)
        if isinstance(cur_items, list) and isinstance(drop_items, list) and drop_items:
            drop_set = set(drop_items)
            section[list_key] = [item for item in cur_items if item not in drop_set]


def summary(state: dict[str, Any]) -> dict[str, Any]:
    """Aggregate offline Antigravity step counts, bytes, tokens, and bucket distribution."""
    norm = normalise(state.get(SECTION))
    raw_by_day = norm.get("by_day")
    by_day: dict[str, Any] = raw_by_day if isinstance(raw_by_day, dict) else {}
    total: dict[str, int] = {}
    for row in by_day.values():
        _add_delta(total, row)
    return {
        "since": min(by_day) if by_day else None,
        "truncated_steps": total.get("truncated_steps", 0),
        "truncated_bytes": total.get("truncated_bytes", 0),
        "truncated_tokens": total.get("truncated_tokens", 0),
        "truncated_missing": total.get("truncated_missing", 0),
        "fail_steps": total.get("fail_steps", 0),
        "inline_steps": total.get("inline_steps", 0),
        "async_launches": total.get("async_launches", 0),
        "buckets": {b: total.get(f"buckets.{b}", 0) for b in BUCKETS},
        "seen_steps": len(norm.get("seen_steps") or ()),
    }
