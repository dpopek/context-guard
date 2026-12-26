"""Direct intervention outcome telemetry (Schema v4) and conservative delivered-line estimation."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from core.contracts import HARNESS_CAPABILITIES, OutcomeWindow, WindowAction
from core.platform_io import (
    LOCK_EX, LOCK_UN, flock, now_iso,
    read_json_object_or_quarantine, resolve_plugin_root, warn, write_json_atomic,
)
from spool.spans import (
    ARCHIVED_STEP_KEYS_MAX, EVIDENCE_KEYS, OUTCOMES_DIM_KEYS, OUTCOMES_SCHEMA_VERSION,
    RECOVERY_KEYS, REGRET_KEYS, STEP_LEDGER_MAX_ENTRIES, can_reuse_outcome_window,
    clean_outcome_meta, default_outcome_row, default_outcomes_dict, evict_step_ledger,
    mark_spool_followup_request_in_state, nni_int, normalise_outcomes_ledger,
    pop_spool_followup_in_state, recompute_weighted_turns, resolve_spool_window_in_state,
    should_close_outcome_window, spool_window_reversal_meta, trim_window_overlaps,
)

SCHEMA_VERSION = OUTCOMES_SCHEMA_VERSION
OUTCOMES = ("applied", "targeted_followup", "full_bypass", "shell_bypass")
INTERVENTION_KINDS = OUTCOMES_KINDS = ("outline", "range_trim", "cli_rewrite", "outline_pull", "output_spool", "hook_thrash")
DEFAULT_OUTCOMES_PATH = resolve_plugin_root() / "telemetry" / "outcomes.json"
_LEGACY_DIMS = {
    "targeted_followup": ("targeted", "unknown", "heuristic"),
    **dict.fromkeys(("full_bypass", "shell_bypass"), ("full", "suspected", "heuristic")),
}


def ledger_path_for(state_dir: str | None) -> Path | None:
    """Isolated outcomes ledger path next to a state_dir override, or None for default ledger."""
    return (Path(state_dir) / "outcomes.json") if state_dir else None


def load_outcomes(outcomes_path: Path | None = None) -> dict[str, Any]:
    """Load and normalize outcomes ledger from disk; returns defaults when absent or corrupt."""
    try:
        return normalise_outcomes_ledger(json.loads((outcomes_path or DEFAULT_OUTCOMES_PATH).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return default_outcomes_dict()


def read_session_archived_max_step(outcomes_path: Path | None, session_id: str) -> int:
    """Read archived max positive step watermark for `session_id` without mutating state."""
    if not isinstance(session_id, str) or not session_id or not (target := outcomes_path or DEFAULT_OUTCOMES_PATH).is_file():
        return 0
    doc = load_outcomes(target)
    max_step = nni_int((doc.get("archived_max_step_by_session") or {}).get(session_id))
    prefix = f"{session_id}:"
    step_vals = [int(t) for sk in (doc.get("archived_step_keys") or ()) if isinstance(sk, str) and sk.startswith(prefix) and (t := sk[len(prefix):]).isdigit()]
    return max([max_step, *step_vals])


def compute_regret_rates(row: Mapping[str, Any]) -> dict[str, Any]:
    """Compute pure regret rates over resolved counts (none+suspected+confirmed), excluding unknown."""
    reg: Mapping[str, Any] = r if isinstance((r := row.get("regret")), Mapping) else {}
    n, s, c = nni_int(reg.get("none")), nni_int(reg.get("suspected")), nni_int(reg.get("confirmed"))
    res = n + s + c
    return {"resolved": res, "confirmed_regret_rate": (c / res) if res else 0.0, "suspected_regret_rate": ((c + s) / res) if res else 0.0}


def estimate_delivered_end_line(
    harness: str, start_line: int, end_line: int, total_lines: int, slice_bytes: int | None
) -> int | None:
    """Conservative PreToolUse estimate of the last delivered line; None when coverage is unknown."""
    if total_lines <= 0 or slice_bytes is None or slice_bytes < 0:
        return None
    caps = HARNESS_CAPABILITIES.get(harness, HARNESS_CAPABILITIES["claude"])
    req_end = total_lines if (end_line == -1 or end_line > total_lines) else end_line
    return None if (req_end < start_line or slice_bytes > caps.max_coverage_bytes) else min(req_end, max(1, start_line) + caps.max_lines - 1)


def _apply_row_outcome(
    state: dict[str, Any], key: str, outcome: str = "", inc_total: bool = False,
    count: int = 1, rec: str | None = None, reg: str | None = None, evi: str | None = None,
) -> None:
    row = state["by_key"].setdefault(key, default_outcome_row())
    if inc_total:
        row["total"] = nni_int(row.get("total")) + count
    if outcome == "applied":
        row["applied"] = nni_int(row.get("applied")) + count
    if rec is None and reg is None and evi is None and outcome in _LEGACY_DIMS:
        rec, reg, evi = _LEGACY_DIMS[outcome]
    for (dim, keys), val in zip(OUTCOMES_DIM_KEYS, (rec, reg, evi)):
        if val in keys:
            row[dim][val] = nni_int(row[dim].get(val)) + count


def _bump_bucket(state: dict[str, Any], name: str, key: str, count: int) -> None:
    state[name]["total"] += count
    state[name]["by_key"][key] = state[name]["by_key"].get(key, 0) + count


def _mutate_outcomes_state(
    state: dict[str, Any], key: str, outcome: str, inc_total: bool, count: int, rec: str | None,
    reg: str | None, evi: str | None, session_id: str | None, step_idx: int | None, call_id: str | None,
) -> bool:
    if not inc_total:
        _apply_row_outcome(state, key, outcome, False, count, rec, reg, evi)
        return True
    if not (isinstance(call_id, str) and call_id and isinstance(session_id, str) and session_id and step_idx is not None):
        _bump_bucket(state, "unattributed_anon", key, count)
        _apply_row_outcome(state, key, outcome, True, count, rec, reg, evi)
        return True
    s_int, step_key = int(step_idx), f"{session_id}:{int(step_idx)}"
    if s_int > 0 and (
        step_key in state["archived_step_keys"] or s_int <= nni_int(state["archived_max_step_by_session"].get(session_id))
    ):
        _bump_bucket(state, "late_unattributed", key, count)
        return True
    evs, event_id = state["step_ledger"].setdefault(step_key, []), f"{call_id}:{key.rsplit('|', 1)[-1]}"
    if any(item.get("event_id") == event_id for item in evs):
        return False
    evs.append({"event_id": event_id, "key": key})
    _apply_row_outcome(state, key, outcome, True, count, rec, reg, evi)
    evict_step_ledger(state, STEP_LEDGER_MAX_ENTRIES, ARCHIVED_STEP_KEYS_MAX)
    recompute_weighted_turns(state)
    return True


def _real(p: str) -> str:
    try:
        return os.path.realpath(p) if p else ""
    except OSError:
        return p


def _reconcile_windows(
    session_id: str, pred: Callable[[str, str, dict[str, Any]], WindowAction], *,
    ledger_path: Path | None = None, step_idx: int | None = None, include_subagents: bool = False,
) -> bool:
    if not (ledger_path or DEFAULT_OUTCOMES_PATH).is_file():
        return False
    sub_prefix = f"{session_id}#sub:" if (bool(session_id) and include_subagents and "#sub:" not in session_id) else ""

    def _step(st: dict[str, Any], _key: str) -> bool:
        mutated = False
        for wk in list(st["open_windows"]):
            if not isinstance((w := st["open_windows"].get(wk)), dict):
                continue
            w_sess = w.get("session_id")
            if w_sess != session_id and not (sub_prefix and isinstance(w_sess, str) and w_sess.startswith(sub_prefix)):
                continue
            if step_idx is not None and step_idx > 0 and step_idx > int(w.get("expires_step", 0)):
                continue
            raw_tp, raw_k = w.get("target_path"), w.get("kind")
            if isinstance(raw_tp, str) and raw_tp and isinstance(raw_k, str) and raw_k:
                target_path, kind = raw_tp, raw_k
            else:
                parsed = OutcomeWindow.from_dict(w, legacy_key=wk)
                target_path = parsed.target_path if parsed is not None else ""
                kind = parsed.kind if parsed is not None else ""
            action = pred(target_path, kind, w)
            if action.kind == "keep":
                continue
            if action.kind == "resolve":
                if action.outcome_dims is not None:
                    _apply_row_outcome(st, w["key"], "", False, 1, *action.outcome_dims)
                st["open_windows"].pop(wk, None)
            elif action.kind == "drop":
                st["open_windows"].pop(wk, None)
            mutated = True
        return mutated

    return record_direct_outcome("", "", "", ledger_path=ledger_path, count=0, _mut=_step)


def record_direct_outcome(
    harness: str, model: str, kind: str, outcome: str = "applied", ledger_path: Path | None = None,
    *, increment_total: bool = True, count: int = 1, recovery: str | None = None, regret: str | None = None,
    evidence: str | None = None, session_id: str | None = None, step_idx: int | None = None,
    call_id: str | None = None, _mut: Callable[[dict[str, Any], str], bool] | None = None,
) -> bool:
    """Atomically record one Schema v4 outcome event or window transition under flock; True on write."""
    if count <= 0 and _mut is None:
        return False
    try:
        target = ledger_path or DEFAULT_OUTCOMES_PATH
        key = f"{harness or 'unknown'}|{model or 'unknown'}|{kind or 'unknown'}"
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target.with_suffix(".lock"), "a+", encoding="utf-8") as lock_fh:
            flock(lock_fh.fileno(), LOCK_EX)
            try:
                state = normalise_outcomes_ledger(read_json_object_or_quarantine(target))
                changed = _mut(state, key) if _mut is not None else _mutate_outcomes_state(
                    state, key, outcome, increment_total, count, recovery, regret, evidence, session_id, step_idx, call_id,
                )
                if not changed:
                    return False
                state["updated_at"] = now_iso()
                write_json_atomic(target, state, prefix=".outcomes.")
                return True
            finally:
                flock(lock_fh.fileno(), LOCK_UN)
    except Exception as exc:  # noqa: BLE001 - telemetry is best-effort by contract
        warn(f"direct outcome telemetry skipped: {type(exc).__name__}: {exc}")
        return False


def open_outcome_window(
    harness: str, model: str, kind: str, session_id: str, target_path: str, step_idx: int,
    regret_window_steps: int = 8, ledger_path: Path | None = None, *, meta: Mapping[str, Any] | None = None,
) -> None:
    """Register an open regret observation window through the locked outcomes writer."""
    cm = clean_outcome_meta(meta)
    if kind == "output_spool" and "harness" not in cm and len(cm) < 8:
        cm["harness"] = str(harness or "unknown")[:160]

    def _open(st: dict[str, Any], key: str) -> bool:
        s_int = int(step_idx)
        if s_int > 0 and (f"{session_id}:{s_int}" in st["archived_step_keys"] or s_int <= nni_int(st["archived_max_step_by_session"].get(session_id))):
            return False
        base_key, open_wins = f"{session_id}|{target_path}|{kind}", st["open_windows"]
        win_key = next((
            wk for wk, w in open_wins.items()
            if isinstance(w, dict) and (w.get("session_id"), w.get("target_path"), w.get("kind")) == (session_id, target_path, kind) and can_reuse_outcome_window(w, kind, step_idx, cm)
        ), "")
        if not win_key:
            win_key = base_key
            if win_key in open_wins:
                idx = 1
                while f"{base_key}#{idx}" in open_wins:
                    idx += 1
                win_key = f"{base_key}#{idx}"
        open_wins[win_key] = OutcomeWindow(session_id, key, target_path, kind, s_int, s_int + max(1, int(regret_window_steps)), dict(cm)).to_dict()
        return True

    record_direct_outcome(harness, model, kind, ledger_path=ledger_path, count=0, _mut=_open)


def close_outcome_windows(session_id: str, current_step: int | None = None, *, force_all: bool = False, rewind_step: int | None = None, ledger_path: Path | None = None) -> None:
    """Close expired, compacted, rewound, or ended windows into none/none/observed."""
    _reconcile_windows(session_id, lambda _wp, _k, w: WindowAction("resolve", ("none", "none", "observed")) if should_close_outcome_window(w, current_step, force_all, rewind_step) else WindowAction("keep"), ledger_path=ledger_path, include_subagents=force_all)


def consume_outcome_windows(session_id: str, target_paths: tuple[str, ...] | list[str] | str, *, kind: str | None = None, ledger_path: Path | None = None) -> None:
    """Drop resolved open regret windows for `target_paths` so recovery.none is never double-counted."""
    raw = (target_paths,) if isinstance(target_paths, str) else tuple(target_paths)
    if cands := {x for p in raw if isinstance(p, str) and p for x in (p, _real(p)) if x}:
        _reconcile_windows(session_id, lambda wp, k, _w: WindowAction("drop") if (kind is None or k == kind) and (wp in cands or _real(wp) in cands) else WindowAction("keep"), ledger_path=ledger_path)


def _mutate_outcomes_if_exists(ledger_path: Path | None, fn: Callable[[dict[str, Any], str], bool]) -> bool:
    return (ledger_path or DEFAULT_OUTCOMES_PATH).is_file() and record_direct_outcome("", "", "", ledger_path=ledger_path, count=0, _mut=fn)

def record_spool_followup(session_id: str, spool_id: str, recovery: str, regret: str, step_idx: int, *, evidence: str = "observed", ledger_path: Path | None = None) -> bool:
    """Resolve at most one open output_spool window by spool_id with observed recovery/regret."""
    def _mut(st: dict[str, Any], _k: str) -> bool:
        if (key := pop_spool_followup_in_state(st["open_windows"], session_id, spool_id, step_idx)) is None:
            return False
        _apply_row_outcome(st, key, "", False, 1, recovery, regret, evidence)
        return True
    return bool(spool_id) and _mutate_outcomes_if_exists(ledger_path, _mut)

def record_spool_followup_request(session_id: str, spool_id: str, req: Mapping[str, Any], *, ledger_path: Path | None = None) -> bool:
    """Record pending PreToolUse follow-up metadata on one open output_spool window without closing it."""
    return bool(spool_id and isinstance(req, Mapping)) and _mutate_outcomes_if_exists(ledger_path, lambda st, _k: mark_spool_followup_request_in_state(st["open_windows"], session_id, spool_id, req))

def resolve_spool_followup_result(session_id: str, call_id: str, succeeded: bool, *, spool_id: str = "", ledger_path: Path | None = None) -> bool:
    """Resolve one pending output_spool follow-up on PostToolUse success, or clear pending state on failure."""
    def _mut(st: dict[str, Any], _k: str) -> bool:
        if (res := resolve_spool_window_in_state(st["open_windows"], session_id, call_id, succeeded, spool_id)) is None:
            return False
        if res.win_key:
            _apply_row_outcome(st, res.win_key, "", False, 1, res.recovery, res.regret, "observed")
        return True
    return bool(call_id or spool_id) and _mutate_outcomes_if_exists(ledger_path, _mut)


def resolve_spool_followup_with_reversal(session_id: str, call_id: str, succeeded: bool, *, spool_id: str = "", ledger_path: Path | None = None) -> tuple[bool, dict[str, Any] | None]:
    """Resolve one pending output_spool follow-up and return `(changed, reversal_meta_or_none)`."""
    pending: list[dict[str, Any]] = []
    def _mut(st: dict[str, Any], _k: str) -> bool:
        if (res := resolve_spool_window_in_state(st["open_windows"], session_id, call_id, succeeded, spool_id)) is None:
            return False
        if res.win_key:
            _apply_row_outcome(st, res.win_key, "", False, 1, res.recovery, res.regret, "observed")
            pending.append({"harness": res.harness, "saved_bytes": res.saved_bytes, "recovery": res.recovery, "regret": res.regret})
        return True
    ok = bool(call_id or spool_id) and _mutate_outcomes_if_exists(ledger_path, _mut)
    return ok, (pending[0] if ok and pending else None)


def record_spool_command_repeat(session_id: str, cmd_sig: str, step_idx: int, *, ledger_path: Path | None = None, reversals_out: list[dict[str, Any]] | None = None) -> bool:
    """Resolve matching open output_spool windows as full/confirmed/observed on repeat command."""
    pending: list[dict[str, Any]] = []
    def _on_repeat(_wp: str, k: str, w: dict[str, Any]) -> WindowAction:
        if k == "output_spool" and isinstance((m := w.get("meta")), Mapping) and m.get("cmd_sig") == cmd_sig:
            sb, harness = spool_window_reversal_meta(w)
            pending.append({"harness": harness, "saved_bytes": sb, "recovery": "full", "regret": "confirmed"})
            return WindowAction("resolve", ("full", "confirmed", "observed"))
        return WindowAction("keep")
    if (ok := bool(cmd_sig) and _reconcile_windows(session_id, _on_repeat, ledger_path=ledger_path, step_idx=step_idx)) and reversals_out is not None and pending:
        reversals_out.extend(pending)
    return ok


def record_cli_verbose_regret(session_id: str, base_sig: str, step_idx: int, *, ledger_path: Path | None = None) -> bool:
    """Resolve matching open cli_rewrite window as full/confirmed/observed on verbose override."""
    return bool(base_sig) and _reconcile_windows(session_id, lambda wp, k, _w: WindowAction("resolve", ("full", "confirmed", "observed")) if k == "cli_rewrite" and wp == f"cli:{base_sig}" else WindowAction("keep"), ledger_path=ledger_path, step_idx=step_idx)


def _range_trim_pred(tr: str, req_start: int, req_end: int | None, is_bypass: bool, regret: str) -> Callable[[str, str, dict[str, Any]], WindowAction]:
    def _pred(wp: str, k: str, w: dict[str, Any]) -> WindowAction:
        return WindowAction("resolve", ("targeted", regret, "observed")) if k == "range_trim" and _real(str(w.get("target_path") or wp)) == tr and trim_window_overlaps(w.get("meta"), req_start, req_end, is_bypass) else WindowAction("keep")
    return _pred


def record_range_trim_regret(session_id: str, canon_path: str, req_start: int, req_end: int | None, step_idx: int, *, is_shell_bypass: bool | str = False, ledger_path: Path | None = None) -> bool:
    """Resolve matching open range_trim windows (`is_shell_bypass='edit'` emits confirmed regret)."""
    return bool(tr := _real(canon_path)) and _reconcile_windows(session_id, _range_trim_pred(tr, req_start, req_end, bool(is_shell_bypass), "confirmed" if is_shell_bypass == "edit" else "suspected"), ledger_path=ledger_path, step_idx=step_idx)


def record_range_trim_edit_bypass(session_id: str, canon_path: str, step_idx: int, *, ledger_path: Path | None = None) -> bool:
    """Resolve matching open range_trim windows as targeted/confirmed/observed on Edit shell bypass."""
    return bool(tr := _real(canon_path)) and _reconcile_windows(session_id, _range_trim_pred(tr, 1, None, True, "confirmed"), ledger_path=ledger_path, step_idx=step_idx)


def _on_mutation_win(wp: str, k: str, w: dict[str, Any], mut_real: set[str], include_range_trim: bool = True) -> WindowAction:
    if k == "cli_rewrite" or (include_range_trim and k == "range_trim" and _real(str(w.get("target_path") or wp)) in mut_real):
        return WindowAction("resolve", ("none", "none", "observed"))
    if k == "output_spool" and isinstance((m := w.get("meta")), dict) and m.get("cmd_sig"):
        m["cmd_sig"] = ""
        return WindowAction("mutate")
    return WindowAction("keep")


def reconcile_mutation_windows(session_id: str, mutated_paths: Iterable[str], *, ledger_path: Path | None = None, include_range_trim: bool = True) -> None:
    """Close cli_rewrite & (optionally) matching range_trim windows on file edit, and clear spool cmd_sig."""
    mut_real = {_real(p) for p in mutated_paths if isinstance(p, str) and p} - {""}
    _reconcile_windows(session_id, lambda wp, k, w: _on_mutation_win(wp, k, w, mut_real, include_range_trim), ledger_path=ledger_path)


def dispatch_direct_outcome(
    fn: Callable[..., Any], harness: str, model: str, kind: str, outcome: str = "applied",
    ledger_path: Path | None = None, *, increment_total: bool = True, count: int = 1,
    session_id: str | None = None, step_idx: int | None = None, call_id: str | None = None,
) -> None:
    """Call `record_direct_outcome` (real or legacy-mocked) with Schema v4 attribution fallback."""
    try:
        fn(harness, model, kind, outcome, ledger_path, increment_total=increment_total, count=count, session_id=session_id, step_idx=step_idx, call_id=call_id)
    except TypeError:
        if fn is record_direct_outcome:
            raise
        for _ in range(max(1, count)):
            fn(harness, model, kind, outcome, ledger_path, increment_total=increment_total)
