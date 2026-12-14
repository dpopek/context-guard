"""Real token usage read offline from harness transcripts (Claude Code, Codex, Antigravity, Cursor)."""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

from core.platform_io import (
    LOCK_EX, LOCK_UN, flock, now_iso, read_json_object_or_quarantine, resolve_plugin_root, warn, write_json_atomic,
)
from hooks.json_outliners import ANTIGRAVITY_FULL_TRANSCRIPT_GLOB
from hooks.model_identity import UNKNOWN_MODEL, detect_codex_model, normalize_model_label, pinned_model
from services import antigravity_cache, antigravity_steps, cache_gaps, concise_ab, cost_drivers
from services.call_correlation import TurnCostAccumulator, extract_codex_pending_call_id, normalise_recent_turn_costs
from services.preamble_attribution import (
    CODEX_CLI_HARNESS, MalformedAttachment, accumulate_codex_preamble, attribute_record, cap_parts_to_measured,
    codex_session_traits, finalize_codex_preamble, merge_parts, usage_keys,
)
from services.transcript_parsers import (
    UsageEvent, antigravity_model_from_record, codex_model_from_record, codex_total_counts, estimate_cursor_tokens,
    nonneg_int, parse_antigravity_record, parse_claude_record, parse_codex_record, parse_utc_day,
)
from services.usage_retention import compact_usage_state, normalise_last_compaction

_ROOT = resolve_plugin_root()
DEFAULT_USAGE_PATH = _ROOT / "telemetry" / "token_usage.json"
PASSIVE_BUDGET_MAX_BYTES = 8 * 1024 * 1024


def transcript_roots_for_home(home: Path) -> dict[str, Path]:
    """Return default per-harness transcript root directories rooted under `home`."""
    h = Path(home)
    return {
        "antigravity": h / ".gemini" / "antigravity" / "brain",
        "claude": h / ".claude" / "projects",
        "codex": h / ".codex" / "sessions",
        "cursor": h / ".cursor" / "projects",
    }


TRANSCRIPT_ROOTS: dict[str, Path] = transcript_roots_for_home(Path.home())
_TRANSCRIPT_GLOBS: dict[str, tuple[str, ...]] = {
    "antigravity": (ANTIGRAVITY_FULL_TRANSCRIPT_GLOB,),
    "claude": ("*/*.jsonl", "*/*/subagents/*.jsonl"),
    "codex": ("*/*/*/rollout-*.jsonl",),
    "cursor": ("*/agent-transcripts/*.json",),
}
MAX_BYTES_PER_RUN = 1024 * 1024 * 1024
USAGE_SCHEMA_VERSION = 3
PREAMBLE_HISTORY = 200
COMPONENT_USE_DAYS = 90
_ROW_COUNTS = ("input", "output", "cache_read", "cache_write")
_SECTIONS = (antigravity_cache, antigravity_steps, cache_gaps, concise_ab, cost_drivers)


def empty_usage_state() -> dict[str, Any]:
    """A ledger with no measurements."""
    return {
        "schema_version": USAGE_SCHEMA_VERSION,
        "cursors": {},
        "seen_ids": {},
        "cursor_estimates": {},
        "totals": {},
        "by_day": {},
        "preamble": {},
        "preamble_parts": [],
        "codex_preamble_parts": [],
        "component_use": {},
        "component_use_since": None,
        "backlog": {},
        "antigravity_coverage": {"planner": 0, "with_usage": 0},
        "antigravity_last_model": UNKNOWN_MODEL,
        **{mod.SECTION: {} for mod in _SECTIONS},
        "recent_turn_costs": {},
        "last_compaction": None,
        "skipped_lines": 0,
        "saved_tokens_at_start": 0,
        "started_at": None,
        "updated_at": None,
    }


def _clean_counter_row(row: dict[str, Any]) -> dict[str, int]:
    return {str(k): nonneg_int(v) for k, v in row.items()}


def _normalise_usage_raw(raw: dict[str, Any]) -> dict[str, Any]:
    state = empty_usage_state()
    if raw:
        raw_ver = raw.get("schema_version")
        state["schema_version"] = (
            raw_ver if isinstance(raw_ver, int) and not isinstance(raw_ver, bool) and raw_ver >= 0 else 0
        )
    for key, default in list(state.items()):
        if key == "schema_version":
            continue
        value = raw.get(key)
        if default is None:
            if isinstance(value, str):
                state[key] = value
        elif isinstance(value, type(default)) and not isinstance(value, bool):
            state[key] = value
    coverage = state["antigravity_coverage"]
    state["antigravity_coverage"] = {name: nonneg_int(coverage.get(name)) for name in ("planner", "with_usage")}
    state["backlog"] = {str(harness): nonneg_int(size) for harness, size in state["backlog"].items()}
    raw_ag_last = state.get("antigravity_last_model")
    stripped_ag = raw_ag_last.strip() if isinstance(raw_ag_last, str) else ""
    norm_ag_last = (
        normalize_model_label(stripped_ag)
        if stripped_ag and not stripped_ag.startswith("<")
        else UNKNOWN_MODEL
    )
    state["antigravity_last_model"] = (
        norm_ag_last if norm_ag_last not in (UNKNOWN_MODEL, "auto") else UNKNOWN_MODEL
    )
    # A non-dict row or mistyped inner entry would crash the next refresh before rewrite, repeating on every run.
    state["totals"] = {
        str(k): _clean_counter_row(row) for k, row in state["totals"].items() if isinstance(row, dict)
    }
    state["component_use"] = {
        str(day): _clean_counter_row(row) for day, row in state["component_use"].items() if isinstance(row, dict)
    }
    state["by_day"] = {
        str(day): {str(harness): _clean_counter_row(totals) for harness, totals in row.items() if isinstance(totals, dict)}
        for day, row in state["by_day"].items()
        if isinstance(row, dict)
    }
    state["preamble"] = {
        str(harness): [nonneg_int(x) for x in vals if not isinstance(x, bool)]
        for harness, vals in state["preamble"].items()
        if isinstance(vals, list)
    }
    for mod in _SECTIONS:
        state[mod.SECTION] = mod.normalise(state[mod.SECTION])
    state["preamble_parts"] = [row for row in state["preamble_parts"] if isinstance(row, dict)]
    state["codex_preamble_parts"] = [row for row in state["codex_preamble_parts"] if isinstance(row, dict)]
    state["recent_turn_costs"] = normalise_recent_turn_costs(raw.get("recent_turn_costs"))
    state["last_compaction"] = normalise_last_compaction(raw.get("last_compaction"))
    return state


def restore_usage_state(path: Path) -> dict[str, Any]:
    """The ledger at `path` with missing or mistyped sections reset; a file that is not a JSON object is quarantined."""
    try:
        raw = read_json_object_or_quarantine(path) or {}
    except OSError:
        raw = {}
    return _normalise_usage_raw(raw)


def list_transcripts(harness: str, root: Path) -> list[Path]:
    """Transcript files of one harness under `root`, oldest first (path breaks ties, so the order is stable)."""
    found: dict[Path, float] = {}
    for pattern in _TRANSCRIPT_GLOBS[harness]:
        try:
            matches = [path for path in root.glob(pattern) if path.is_file()]
        except OSError:
            continue
        for path in matches:
            try:
                found[path] = path.stat().st_mtime
            except OSError:
                continue
    return sorted(found, key=lambda path: (found[path], str(path)))


def _mtime_day(mtime: float) -> str:
    return datetime.fromtimestamp(mtime, tz=timezone.utc).strftime("%Y-%m-%d")


def _fold_into(row: dict[str, Any], event: UsageEvent) -> None:
    for name in _ROW_COUNTS:
        row[name] = nonneg_int(row.get(name)) + getattr(event, name)
    row["events"] = nonneg_int(row.get("events")) + 1
    row["total_only"] = nonneg_int(row.get("total_only")) + int(event.total_only)


def add_event(state: dict[str, Any], event: UsageEvent, cursor: dict[str, Any] | None = None) -> None:
    """Add one call to totals and per-day harness rows, recording per-file deltas on `cursor` when provided."""
    model_key = f"{event.harness}|{event.model}"
    _fold_into(state["totals"].setdefault(model_key, {}), event)
    if event.day:
        _fold_into(state["by_day"].setdefault(event.day, {}).setdefault(event.harness, {}), event)
    if cursor is not None:
        ftot = cursor.setdefault("folded_totals", {})
        _fold_into(ftot.setdefault(model_key, {}), event)
        if event.day:
            fdays = cursor.setdefault("folded_days", {})
            _fold_into(fdays.setdefault(event.day, {}).setdefault(event.harness, {}), event)


def add_preamble(state: dict[str, Any], harness: str, event: UsageEvent) -> int:
    """Append a session's first-call context size, keeping the last PREAMBLE_HISTORY values; returns that size."""
    measured = event.input + event.cache_read + event.cache_write
    history = state["preamble"].setdefault(harness, [])
    history.append(measured)
    del history[:-PREAMBLE_HISTORY]
    return measured


def add_preamble_parts(state: dict[str, Any], measured: int, components: dict[str, Any]) -> None:
    """Append one Claude Code session's preamble breakdown, keeping the last PREAMBLE_HISTORY."""
    history = state["preamble_parts"]
    history.append({"measured": measured, "components": components})
    del history[:-PREAMBLE_HISTORY]


def add_codex_preamble_parts(state: dict[str, Any], measured: int, cohort: str, components: dict[str, Any]) -> dict[str, Any]:
    """Append one Codex main-thread session's preamble breakdown, keeping the last PREAMBLE_HISTORY."""
    capped = cap_parts_to_measured(measured, components)
    history = state.setdefault("codex_preamble_parts", [])
    history.append({"measured": measured, "cohort": cohort, "components": capped})
    del history[:-PREAMBLE_HISTORY]
    return capped


def _note_claude_record(
    state: dict[str, Any],
    cursor: dict[str, Any],
    record: dict[str, Any],
    main_thread: bool,
    seen: set[str],
    known: Counter[str],
    fallback_day: str,
) -> None:
    """Buffer a main-thread file's preamble attachments and count the plugin or server behind each tool call.

    Tool calls of a message counted in another file (a resumed copy) are skipped; the lines of one message in
    this file each carry their own content blocks, so each line is counted.
    """
    if main_thread and not cursor.get("preamble_done"):
        try:
            parts = attribute_record(record)
        except MalformedAttachment:
            state["skipped_lines"] += 1
            parts = None
        if parts:
            cursor["pending_parts"] = merge_parts(cursor.get("pending_parts"), parts)
    keys = usage_keys(record)
    if not keys:
        return
    message = record.get("message")
    message_id = str(message.get("id") or "") if isinstance(message, dict) else ""
    if message_id and known[message_id] > 0 and message_id not in seen:
        return
    comp_day = parse_utc_day(record.get("timestamp")) or fallback_day
    row = state["component_use"].setdefault(comp_day, {})
    fcomp = cursor.setdefault("folded_comp_use", {}).setdefault(comp_day, {})
    for key in keys:
        row[key] = nonneg_int(row.get(key)) + 1
        fcomp[key] = nonneg_int(fcomp.get(key)) + 1


def _event_from(
    state: dict[str, Any], harness: str, record: dict[str, Any], cursor: dict[str, Any], default_model: str
) -> UsageEvent | None:
    """Dispatch one record to its harness parser; also tracks the Codex model and the Antigravity coverage."""
    if harness == "claude":
        return parse_claude_record(record)
    if harness == "codex":
        traits = codex_session_traits(record)
        if traits is not None:
            sidechain, cohort = traits
            if sidechain:
                cursor["is_sidechain"] = True
            if cohort:
                cursor["codex_cohort"] = cohort
            return None
        if not cursor.get("preamble_done") and not cursor.get("is_sidechain"):
            codex_pending = accumulate_codex_preamble(cursor.get("codex_pending_parts"), record)
            if codex_pending is not None:
                cursor["codex_pending_parts"] = codex_pending
        if (
            record.get("type") == "event_msg"
            and isinstance((ev_p := record.get("payload")), dict)
            and ev_p.get("type") in ("user_message", "task_started")
        ):
            cursor.pop("codex_pending_call_ids", None)
        if (cid := extract_codex_pending_call_id(record)):
            raw_cids = cursor.get("codex_pending_call_ids")
            cids = raw_cids if isinstance(raw_cids, list) else []
            if cid not in cids:
                cids.append(cid)
                del cids[:-64]
            cursor["codex_pending_call_ids"] = cids
            return None
        model = codex_model_from_record(record)
        if model:
            cursor["model"] = model
            return None
        total = codex_total_counts(record)
        if total is not None:
            if cursor.get("last_total") == total:
                return None
            cursor["last_total"] = total
        cur_model = cursor.get("model")
        norm_cur = normalize_model_label(cur_model) if isinstance(cur_model, str) and cur_model else ""
        ev = parse_codex_record(record, (norm_cur if norm_cur != UNKNOWN_MODEL else "") or default_model)
        if ev is not None:
            popped = cursor.pop("codex_pending_call_ids", None)
            clean = tuple(c for c in popped if isinstance(c, str) and c) if isinstance(popped, list) else ()
            if clean or cursor.get("is_sidechain"):
                return replace(
                    ev, call_ids=clean or ev.call_ids, is_sidechain=bool(cursor.get("is_sidechain")) or ev.is_sidechain
                )
        return ev
    if harness == "antigravity":
        rec_type = record.get("type")
        if rec_type in ("USER_INPUT", "SYSTEM_MESSAGE"):
            content = str(record.get("content") or "")
            if rec_type == "USER_INPUT" and "<USER_REQUEST>" in content:
                cursor["has_user_request"] = True
                cursor["is_sidechain"] = False
            elif (
                record.get("step_index") in (0, None)
                and not cursor.get("has_user_request")
                and "<SYSTEM_MESSAGE>" in content
            ):
                cursor["is_sidechain"] = True
            if rec_type == "USER_INPUT":
                sel_model = antigravity_model_from_record(record)
                if sel_model:
                    cursor["model"] = sel_model
                    if not cursor.get("is_sidechain"):
                        state["antigravity_last_model"] = sel_model
        if record.get("type") == "PLANNER_RESPONSE":
            state["antigravity_coverage"]["planner"] += 1
            fag = cursor.setdefault("folded_ag_coverage", {})
            fag["planner"] = nonneg_int(fag.get("planner")) + 1
        cur_model = cursor.get("model")
        norm_cur = normalize_model_label(cur_model) if isinstance(cur_model, str) and cur_model else ""
        event = parse_antigravity_record(record, (norm_cur if norm_cur != UNKNOWN_MODEL else "") or default_model)
        if event is not None:
            state["antigravity_coverage"]["with_usage"] += 1
            fag = cursor.setdefault("folded_ag_coverage", {})
            fag["with_usage"] = nonneg_int(fag.get("with_usage")) + 1
            if event.model != UNKNOWN_MODEL:
                cursor["model"] = event.model
                if not cursor.get("is_sidechain"):
                    state["antigravity_last_model"] = event.model
            if cursor.get("is_sidechain"):
                return replace(event, is_sidechain=True)
        return event
    return None


def _id_list(value: Any) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def known_message_ids(state: dict[str, Any]) -> Counter[str]:
    """How many files have counted each message id; any count above 0 makes the id a duplicate."""
    known: Counter[str] = Counter()
    for ids in state["seen_ids"].values():
        known.update(_id_list(ids))
    return known


def _subtract_counts(target: dict[str, Any], delta: dict[str, Any], *, prune_zero_keys: bool = False) -> bool:
    """Subtract `delta` counters from `target`, clamping at 0; returns True when the row has no remaining activity."""
    for field, raw_val in delta.items():
        dec = nonneg_int(raw_val)
        if dec:
            target[field] = max(0, nonneg_int(target.get(field)) - dec)
    if prune_zero_keys:
        for key in [k for k, v in target.items() if nonneg_int(v) == 0]:
            del target[key]
        return not target
    return nonneg_int(target.get("events")) == 0


def _pop_last_equal(items: Any, target: Any) -> None:
    if not isinstance(items, list):
        return
    for idx in range(len(items) - 1, -1, -1):
        if items[idx] == target:
            del items[idx]
            return


def _reconcile_rewind(state: dict[str, Any], key: str, cursor: dict[str, Any], known: Counter[str]) -> None:
    """Roll back per-file contributions recorded on `cursor` before re-reading a truncated or replaced file."""
    folded_totals = cursor.get("folded_totals")
    if isinstance(folded_totals, dict):
        for model_key, delta in folded_totals.items():
            row = state["totals"].get(model_key)
            if isinstance(delta, dict) and isinstance(row, dict) and _subtract_counts(row, delta):
                del state["totals"][model_key]
    folded_days = cursor.get("folded_days")
    if isinstance(folded_days, dict):
        for day, harnesses in folded_days.items():
            day_row = state["by_day"].get(day)
            if not isinstance(harnesses, dict) or not isinstance(day_row, dict):
                continue
            for h_name, delta in harnesses.items():
                h_row = day_row.get(h_name)
                if isinstance(delta, dict) and isinstance(h_row, dict) and _subtract_counts(h_row, delta):
                    del day_row[h_name]
            if not day_row:
                del state["by_day"][day]
    folded_comp = cursor.get("folded_comp_use")
    if isinstance(folded_comp, dict):
        for day, delta in folded_comp.items():
            day_row = state["component_use"].get(day)
            if (
                isinstance(delta, dict)
                and isinstance(day_row, dict)
                and _subtract_counts(day_row, delta, prune_zero_keys=True)
            ):
                del state["component_use"][day]
    pre = cursor.get("folded_preamble")
    if isinstance(pre, dict):
        p_harness = pre.get("harness")
        if isinstance(p_harness, str) and "measured" in pre:
            hist = state["preamble"].get(p_harness)
            _pop_last_equal(hist, nonneg_int(pre.get("measured")))
            if isinstance(hist, list) and not hist:
                state["preamble"].pop(p_harness, None)
        if "parts" in pre:
            _pop_last_equal(state.get("preamble_parts"), pre["parts"])
        if "codex_parts" in pre:
            _pop_last_equal(state.get("codex_preamble_parts"), pre["codex_parts"])
    folded_ag = cursor.get("folded_ag_coverage")
    if isinstance(folded_ag, dict) and isinstance(state.get("antigravity_coverage"), dict):
        _subtract_counts(state["antigravity_coverage"], folded_ag)
    for mod in (antigravity_cache, antigravity_steps, cache_gaps, cost_drivers): mod.rollback(state, cursor)
    concise_ab.rollback(state, key)
    old_ids = _id_list(state["seen_ids"].pop(key, None))
    known.subtract(old_ids)
    for mid in old_ids:
        if known[mid] <= 0:
            known.pop(mid, None)


def fold_jsonl_file(
    state: dict[str, Any], harness: str, path: Path, budget: int, known: Counter[str] | None = None
) -> int:
    """Fold the complete lines added to one JSONL transcript since its cursor; returns the bytes consumed.

    `known` holds the message ids counted in any file (built once per run by `ingest_transcripts`); an
    id counted elsewhere is a copy from a resumed or forked session and is skipped, and a file whose
    first main-thread call is such a copy contributes no preamble.
    For Claude Code it also buffers the preamble attachments of a main-thread file until its first call and
    counts tool calls per plugin or server (`_note_claude_record`).
    """
    if known is None:
        known = known_message_ids(state)
    try:
        stat = path.stat()
    except OSError:
        return 0
    key = str(path)
    cursor = state["cursors"].get(key)
    if not isinstance(cursor, dict) or cursor.get("inode") != stat.st_ino or stat.st_size < nonneg_int(cursor.get("offset")):
        _reconcile_rewind(state, key, cursor if isinstance(cursor, dict) else {}, known)
        cursor = {"inode": stat.st_ino, "offset": 0, "model": None, "preamble_done": False}
        state["cursors"][key] = cursor
    offset = nonneg_int(cursor.get("offset"))
    cursor["mtime"] = float(stat.st_mtime)
    if stat.st_size <= offset or budget <= 0:
        state["cursors"][key] = cursor
        return 0
    try:
        with path.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read(min(budget, stat.st_size - offset))
    except OSError:
        return 0
    body = chunk[: chunk.rfind(b"\n") + 1]
    if not body:
        return 0
    fixed_model = pinned_model(harness)
    if harness == "codex":
        default_model = detect_codex_model(None)
    elif harness == "antigravity":
        raw_last = state.get("antigravity_last_model")
        default_model = raw_last if isinstance(raw_last, str) and raw_last else UNKNOWN_MODEL
    else:
        default_model = UNKNOWN_MODEL
    fallback_day = _mtime_day(stat.st_mtime)
    main_thread = "subagents" not in path.parts
    ag_log = (
        harness == "antigravity" and len(path.parts) >= 4
        and path.parent.name == "logs" and path.parents[1].name == ".system_generated"
    )
    session_id = path.parents[2].name if ag_log else ""
    seen = set(_id_list(state["seen_ids"].get(key)))
    turn_costs = TurnCostAccumulator(seed=cursor.get("last_msg_cost"))
    for raw in body.splitlines():
        if not raw.strip():
            continue
        try:
            record = json.loads(raw)
        except ValueError:
            record = None
        if not isinstance(record, dict):
            state["skipped_lines"] += 1
            continue
        if harness == "claude":
            _note_claude_record(state, cursor, record, main_thread, seen, known, fallback_day)
            concise_ab.note_record(state, key, record, main_thread)
            cost_drivers.note_record(state, cursor, record, path)
        elif harness == "antigravity":
            antigravity_cache.note_record(cursor, record)
            antigravity_steps.fold_record(state, cursor, record, path, fallback_day)
        event = _event_from(state, harness, record, cursor, default_model)
        if event is None:
            continue
        first_main = main_thread and not event.is_sidechain and not cursor.get("preamble_done")
        copy = bool(event.message_id) and known[event.message_id] > 0
        call = cache_gaps.Call(harness, event, record, main_thread, counted=not copy)
        for section in (cache_gaps, cost_drivers): section.fold_call(state, cursor, call)
        concise_ab.fold_call(state, key, call)
        if event.message_id:
            if known[event.message_id] > 0:
                if event.message_id in seen:
                    eff = replace(event, model=fixed_model) if fixed_model else event
                    turn_costs.record(state, eff, session_id=session_id)
                elif first_main:
                    cursor["preamble_done"] = True
                    cursor.pop("pending_parts", None)
                    cursor.pop("codex_pending_parts", None)
                continue
            seen.add(event.message_id)
            known[event.message_id] += 1
        if fixed_model:
            event = replace(event, model=fixed_model)
        if not event.day:
            event = replace(event, day=fallback_day)
        add_event(state, event, cursor)
        if harness == "antigravity":
            antigravity_cache.fold_step(state, cursor, event, record)
        turn_costs.record(state, event, session_id=session_id)
        if first_main:
            measured = add_preamble(state, harness, event)
            cursor["preamble_done"] = True
            pre_meta: dict[str, Any] = {"harness": harness, "measured": measured}
            parts = cursor.pop("pending_parts", None)
            if parts:
                add_preamble_parts(state, measured, parts)
                pre_meta["parts"] = {"measured": measured, "components": parts}
            codex_parts = finalize_codex_preamble(cursor.pop("codex_pending_parts", None))
            if harness == "codex" and codex_parts:
                cohort = str(cursor.get("codex_cohort") or CODEX_CLI_HARNESS)
                capped = add_codex_preamble_parts(state, measured, cohort, codex_parts)
                pre_meta["codex_parts"] = {"measured": measured, "cohort": cohort, "components": capped}
            cursor["folded_preamble"] = pre_meta
    cursor.pop("sealed", None)
    if (seed_out := turn_costs.export_seed()) is not None:
        cursor["last_msg_cost"] = seed_out
    else:
        cursor.pop("last_msg_cost", None)
    cursor["offset"] = offset + len(body)
    state["cursors"][key] = cursor
    if seen:
        state["seen_ids"][key] = sorted(seen)
    return len(body)


def _estimate_is_current(state: dict[str, Any], key: str, stat: Any) -> bool:
    previous = state["cursor_estimates"].get(key)
    return isinstance(previous, dict) and previous.get("inode") == stat.st_ino and previous.get("size") == stat.st_size


def fold_cursor_file(state: dict[str, Any], path: Path, budget: int = MAX_BYTES_PER_RUN) -> int:
    """Re-estimate one Cursor transcript when its inode or size changed; returns the bytes read.

    The estimate replaces the previous one. A file larger than `budget` waits for a later run; an
    unparseable file is stored with 0 tokens so it is not re-read until it changes.
    """
    try:
        stat = path.stat()
    except OSError:
        return 0
    key = str(path)
    if _estimate_is_current(state, key, stat) or stat.st_size > budget:
        return 0
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    try:
        tokens = estimate_cursor_tokens(json.loads(text))
    except ValueError:
        state["skipped_lines"] += 1
        tokens = 0
    state["cursor_estimates"][key] = {
        "inode": stat.st_ino,
        "size": stat.st_size,
        "tokens": tokens,
        "day": _mtime_day(stat.st_mtime),
    }
    return stat.st_size


def _unread_bytes(state: dict[str, Any], harness: str, path: Path) -> int:
    """Bytes of one transcript not yet folded: past the cursor offset, or the whole Cursor file when its estimate is stale."""
    try:
        stat = path.stat()
    except OSError:
        return 0
    key = str(path)
    if harness == "cursor":
        return 0 if _estimate_is_current(state, key, stat) else stat.st_size
    cursor = state["cursors"].get(key)
    offset = nonneg_int(cursor.get("offset")) if isinstance(cursor, dict) else 0
    if not isinstance(cursor, dict) or cursor.get("inode") != stat.st_ino or stat.st_size < offset:
        return stat.st_size
    return stat.st_size - offset


def _fold_harness(state: dict[str, Any], harness: str, paths: list[Path], budget: int, known: Counter[str]) -> int:
    spent = 0
    for path in paths:
        if spent >= budget:
            break
        if harness == "cursor":
            spent += fold_cursor_file(state, path, budget - spent)
        else:
            spent += fold_jsonl_file(state, harness, path, budget - spent, known)
    return spent


def ingest_transcripts(state: dict[str, Any], roots: dict[str, Path], max_bytes: int = MAX_BYTES_PER_RUN) -> int:
    """Fold transcript bytes added since the last run into `state` within `max_bytes`; returns bytes consumed.

    The budget is shared: harnesses are served from the smallest backlog up, each taking at most an
    equal share of what is left, so a share one harness does not need passes to the others. Within a
    harness the oldest files come first. Unread bytes per harness are left in `state["backlog"]`.
    """
    known = known_message_ids(state)
    listed = {harness: list_transcripts(harness, roots[harness]) for harness in sorted(roots)}
    pending = {harness: sum(_unread_bytes(state, harness, path) for path in paths) for harness, paths in listed.items()}
    waiting = sorted((harness for harness in listed if pending[harness] > 0), key=lambda harness: (pending[harness], harness))
    used = 0
    for index, harness in enumerate(waiting):
        share = (max_bytes - used) // (len(waiting) - index)
        used += _fold_harness(state, harness, listed[harness], share, known)
    state["backlog"] = {
        harness: sum(_unread_bytes(state, harness, path) for path in paths) for harness, paths in listed.items()
    }
    return used


def prune_vanished(state: dict[str, Any]) -> None:
    """Drop cursors, seen ids and Cursor estimates of transcripts that no longer exist; totals stay."""
    for section in ("cursors", "seen_ids", "cursor_estimates"):
        for key in [name for name in state[section] if not Path(name).exists()]:
            del state[section][key]


def prune_component_use(state: dict[str, Any], today: date) -> None:
    """Drop tool-call counts of malformed days and of days more than COMPONENT_USE_DAYS before `today`."""
    cutoff = (today - timedelta(days=COMPONENT_USE_DAYS)).isoformat()
    for day in [name for name in state["component_use"] if parse_utc_day(name) != name or name < cutoff]:
        del state["component_use"][day]


def migrate_usage_state(state: dict[str, Any], roots: dict[str, Path] | None = None) -> bool:
    """Reset legacy Antigravity (and Codex below v2) slices for schema upgrade while preserving other history."""
    prev_ver = nonneg_int(state.get("schema_version"))
    if prev_ver >= USAGE_SCHEMA_VERSION:
        return False
    eff_roots = roots if roots is not None else TRANSCRIPT_ROOTS
    reset_harnesses: tuple[str, ...] = ("antigravity",) if prev_ver == 2 else ("antigravity", "codex")
    prefixes = tuple(str(eff_roots[h]) for h in reset_harnesses if h in eff_roots)
    for section in ("cursors", "seen_ids"):
        state[section] = {
            k: v
            for k, v in state[section].items()
            if not (
                any(k == p or k.startswith((p + "/", p + "\\")) for p in prefixes)
                or ("antigravity" in reset_harnesses and Path(k).name in ("transcript.jsonl", "transcript_full.jsonl"))
                or ("codex" in reset_harnesses and Path(k).name.startswith("rollout-"))
            )
        }
    reset_totals = tuple(f"{h}|" for h in reset_harnesses)
    state["totals"] = {k: v for k, v in state["totals"].items() if not k.startswith(reset_totals)}
    for day in list(state["by_day"]):
        for h in reset_harnesses:
            state["by_day"][day].pop(h, None)
        if not state["by_day"][day]:
            del state["by_day"][day]
    for h in reset_harnesses:
        state["preamble"].pop(h, None)
        state["backlog"].pop(h, None)
    if "codex" in reset_harnesses:
        state["codex_preamble_parts"] = []
    state["antigravity_coverage"] = {"planner": 0, "with_usage": 0}
    state["antigravity_last_model"] = UNKNOWN_MODEL
    state["antigravity_steps"] = {}
    state["schema_version"] = USAGE_SCHEMA_VERSION
    return True


def _refresh_usage_unlocked(
    target: Path,
    roots: dict[str, Path] | None,
    max_bytes: int,
    saved_tokens_now: int,
    persist: bool = True,
) -> dict[str, Any]:
    state = restore_usage_state(target)
    eff_roots = roots if roots is not None else TRANSCRIPT_ROOTS
    migrate_usage_state(state, eff_roots)
    if state["started_at"] is None:
        state["started_at"] = now_iso()
        state["saved_tokens_at_start"] = max(0, int(saved_tokens_now))
    ingest_transcripts(state, eff_roots, max_bytes)
    prune_vanished(state)
    compact_usage_state(state)
    state["updated_at"] = now_iso()
    today = date.fromisoformat(state["updated_at"][:10])
    if state["component_use_since"] is None:
        state["component_use_since"] = today.isoformat()
    prune_component_use(state, today)
    if persist:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            write_json_atomic(target, state, prefix=".token_usage.")
        except OSError as exc:
            warn(f"token usage save skipped: {type(exc).__name__}: {exc}")
    return state


def refresh_usage(
    state_path: Path | None = None,
    roots: dict[str, Path] | None = None,
    max_bytes: int = MAX_BYTES_PER_RUN,
    saved_tokens_now: int = 0,
) -> dict[str, Any]:
    """Load the ledger, fold new transcript lines into it, persist it and return it."""
    target = state_path or DEFAULT_USAGE_PATH
    lock_path = target.with_suffix(".lock")
    lock_fh = None
    locked = False
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        lock_fh = open(lock_path, "a+", encoding="utf-8")
        flock(lock_fh.fileno(), LOCK_EX)
        locked = True
    except OSError as exc:
        if lock_fh is not None:
            lock_fh.close()
            lock_fh = None
        warn(f"token usage lock skipped: {type(exc).__name__}: {exc}")
    if not locked:
        return _refresh_usage_unlocked(
            target,
            roots=roots,
            max_bytes=max_bytes,
            saved_tokens_now=saved_tokens_now,
            persist=False,
        )
    try:
        return _refresh_usage_unlocked(
            target, roots=roots, max_bytes=max_bytes, saved_tokens_now=saved_tokens_now
        )
    finally:
        if lock_fh is not None:
            try:
                flock(lock_fh.fileno(), LOCK_UN)
            except OSError:
                pass
            lock_fh.close()


def read_usage_snapshot(
    state_path: Path | None = None,
    roots: dict[str, Path] | None = None,
    max_bytes: int = PASSIVE_BUDGET_MAX_BYTES,
) -> dict[str, Any]:
    """Pure read-only in-memory snapshot of usage state without creating directories, locks, or files."""
    if state_path is not None and state_path.is_file():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            raw = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            raw = {}
        state = _normalise_usage_raw(raw)
    else:
        state = empty_usage_state()
    eff_roots = roots if roots is not None else TRANSCRIPT_ROOTS
    migrate_usage_state(state, eff_roots)
    ingest_transcripts(state, eff_roots, max_bytes)
    prune_vanished(state)
    compact_usage_state(state)
    state["updated_at"] = now_iso()
    today = date.fromisoformat(state["updated_at"][:10])
    if state["component_use_since"] is None and (
        bool(state["component_use"]) or bool(state["totals"]) or any(bool(v) for v in state["preamble"].values())
    ):
        state["component_use_since"] = today.isoformat()
    prune_component_use(state, today)
    return state
