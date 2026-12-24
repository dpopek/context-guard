"""Antigravity PreInvocation hook for checkpoint-aware auto-compact sensing and cache pruning."""

from __future__ import annotations

import copy
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, NamedTuple

_PLUGIN_ROOT = str(Path(__file__).resolve().parent.parent)
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from core.cold_cache import HARD_CONTEXT_TOKENS, SOFT_CONTEXT_TOKENS, LastCall, claude_cold_hint, cold_hint, resolve_session_compaction_profile
from core.concise_rules import antigravity_session_start_output, concise_mode, session_start_output
from core.contracts import AntigravityScanState, AntigravityStepMetrics, fold_antigravity_step_metrics, scan_antigravity_jsonl_delta
from core.platform_io import coerce_int, warn
from hooks.config import load_runtime_config
from hooks.drift_probe import inspect_native_security_drift
from hooks.json_outliners import ANTIGRAVITY_FULL_TRANSCRIPT_NAME
from hooks.outcomes import close_outcome_windows, ledger_path_for
from hooks.policy_engine import notify_session_transition
from hooks.session_lifecycle import apply_compaction_boundary, prune_state_on_rewind
from hooks.state_store import emit_json_and_sanitize_stdio, locked_state, resolve_state_dir
from hooks.telemetry import DEFAULT_SHADOW_PATH, invalidate_shadow_ledger, shadow_path_for
from integrations.antigravity import has_concise_rules_sentinel, is_antigravity_subagent_payload
from integrations.antigravity_keepalive import InvocationMeta, maybe_record_invocation

BYTES_THRESHOLD = 512 * 1024  # 512 KB post-checkpoint fallback
HARD_BYTES_THRESHOLD = 1024 * 1024  # 1024 KB hard compact fallback
WARN_COOLDOWN_STEPS = 20
PLAN_MODE_LOSS_WARN_TOKENS = 30_000


class TranscriptScan(NamedTuple):
    """Checkpoint position and the cursor to store; `cursor` is None when nothing was read."""
    last_cp_step: int
    bytes_since_cp: int
    cursor: dict[str, Any] | None


def scan_jsonl_incremental(file_path: str, start_offset: int, last_cp_step: int, cp_end_offset: int, is_subagent: bool = False) -> tuple[int, int, int, bool]:
    """Scan JSONL delta from start_offset and return (new_offset, last_cp_step, cp_end_offset, is_subagent)."""
    st, _ = scan_antigravity_jsonl_delta(file_path, AntigravityScanState(start_offset, last_cp_step, cp_end_offset, is_subagent), collect_metrics=False)
    return (st.start_offset, st.last_cp_step, st.cp_end_offset, st.is_subagent)


_scan_jsonl_incremental = scan_jsonl_incremental
_ORIG_SCAN_JSONL = scan_jsonl_incremental


def _scan_delta(file_path: str, state: AntigravityScanState, metrics_out: list[AntigravityStepMetrics]) -> AntigravityScanState:
    if scan_jsonl_incremental is _ORIG_SCAN_JSONL:
        st, metrics = scan_antigravity_jsonl_delta(file_path, state, collect_metrics=True)
        metrics_out.extend(metrics)
        return st
    no, cp, cpo, sub = scan_jsonl_incremental(file_path, state.start_offset, state.last_cp_step, state.cp_end_offset, is_subagent=state.is_subagent)
    return AntigravityScanState(no, cp, cpo, sub)


def inspect_transcript_checkpoint(transcript_path: str | None, cursor: dict[str, Any] | None = None) -> TranscriptScan:
    """Scan transcript from `cursor` (O(delta)), folding token metrics without mutating input."""
    if not transcript_path: return TranscriptScan(0, 0, None)
    try:
        canon = os.path.realpath(transcript_path)
        if not os.path.isfile(canon): return TranscriptScan(0, 0, None)
        st = os.stat(canon)
        valid = isinstance(cursor, dict) and cursor.get("path") == canon and int(cursor.get("inode") or 0) == st.st_ino and st.st_size >= int(cursor.get("offset") or 0)
        c = cursor if valid and isinstance(cursor, dict) else {}
        canon_m: list[AntigravityStepMetrics] = []
        s1 = _scan_delta(canon, AntigravityScanState(int(c.get("offset") or 0), int(c.get("last_cp_step") or 0), int(c.get("cp_end_offset") or 0), bool(c.get("is_subagent", False))), canon_m)
        new_off, last_cp, cp_end_off, is_sub = s1.start_offset, s1.last_cp_step, s1.cp_end_offset, s1.is_subagent
        full_off = full_cp_off = full_ino = full_b = 0
        full_m: list[AntigravityStepMetrics] = []
        if (fc := Path(canon).with_name(ANTIGRAVITY_FULL_TRANSCRIPT_NAME)).is_file() and (full_canon := os.path.realpath(str(fc))) != canon:
            fst = os.stat(full_canon)
            full_ino, prev_fo = fst.st_ino, int(c.get("full_offset") or 0)
            if fst.st_size >= prev_fo and full_ino == int(c.get("full_inode") or 0):
                full_off, full_cp_off = prev_fo, int(c.get("full_cp_offset") or 0)
            s2 = _scan_delta(full_canon, AntigravityScanState(full_off, last_cp, full_cp_off, is_sub), full_m)
            full_off, full_cp_off = s2.start_offset, s2.cp_end_offset
            last_cp, is_sub, full_b = max(last_cp, s2.last_cp_step), is_sub or s2.is_subagent, max(0, full_off - full_cp_off)
        next_c = {
            "path": canon, "inode": st.st_ino, "offset": new_off, "last_cp_step": last_cp, "cp_end_offset": cp_end_off,
            "full_offset": full_off, "full_cp_offset": full_cp_off, "full_inode": full_ino, "is_subagent": is_sub,
            **fold_antigravity_step_metrics(canon_m, full_m, c),
        }
        return TranscriptScan(last_cp, max(max(0, new_off - cp_end_off), full_b), next_c)
    except OSError:
        return TranscriptScan(0, 0, None)


def handle_pre_invocation(payload: dict[str, Any], state_dir: str | None = None, now: float | None = None, *, keepalive_registry_path: Path | None = None) -> dict[str, Any]:
    """Evaluate PreInvocation payload, prune pre-checkpoint cache, and inject compact reminder."""
    if not isinstance(payload, dict): return {}
    raw_steps = payload.get("initialNumSteps")
    try: initial_steps, inv_steps_valid = (int(raw_steps), True) if isinstance(raw_steps, (int, str)) and not isinstance(raw_steps, bool) and int(raw_steps) >= 0 else (0, False)
    except (ValueError, TypeError): initial_steps, inv_steps_valid = 0, False
    eff_now = time.time() if now is None else float(now)
    transcript_path, state_dir_path = payload.get("transcriptPath"), resolve_state_dir(payload, state_dir)
    sess_id = str(payload.get("session_id") or payload.get("conversationId") or payload.get("conversation_id") or "default")
    sp, op = shadow_path_for(state_dir), ledger_path_for(state_dir)
    should_warn = is_hard_stop = is_subagent = is_rewind = is_compact = needs_drift_probe = lock1_ok = False
    steps_since_cp = bytes_since_cp = effective_ctx = last_cp_step = 0
    hard_tok, ka_meta, ka_turn = HARD_CONTEXT_TOKENS, (0.0, ""), ("", -1)
    cache_loss_info: tuple[int, str] | None = None
    transition_snapshot: dict[str, Any] | None = None
    drift_notice: str | None = None
    cold_msg: str | None = None
    try:
        with locked_state(state_dir_path) as txn:
            state, mutated = txn.state, False
            max_seen = int(state.get("max_inv_steps") or state.get("max_step_idx") or 0)
            is_rewind = inv_steps_valid and (initial_steps < max_seen or (initial_steps == 0 and bool(state.get("files"))))
            if is_rewind:
                if prune_state_on_rewind(state, initial_steps, inclusive=True): mutated = True
                if state.pop("last_cache_loss_sig", None) is not None: mutated = True
            prev_inv = int(state.get("max_inv_steps") or 0)
            if (is_rewind or initial_steps > prev_inv) and prev_inv != initial_steps:
                state["max_inv_steps"], mutated = initial_steps, True

            stored_cursor = state.get("transcript_cursor")
            scan = inspect_transcript_checkpoint(transcript_path if isinstance(transcript_path, str) else None, stored_cursor if isinstance(stored_cursor, dict) else None)
            last_cp_step, bytes_since_cp = scan.last_cp_step, scan.bytes_since_cp
            if scan.cursor is not None and scan.cursor != stored_cursor:
                state["transcript_cursor"], mutated = scan.cursor, True
            c_dict = cur if isinstance((cur := state.get("transcript_cursor")), dict) else {}
            is_subagent, steps_since_cp = bool(c_dict.get("is_subagent", False)), max(0, initial_steps - last_cp_step)
            if last_cp_step > int(state.get("last_checkpoint_step") or 0):
                apply_compaction_boundary(state, checkpoint_step=last_cp_step)
                is_compact = mutated = True

            needs_drift_probe = not bool(state.get("drift_warned"))
            max_m_step = int(c_dict["max_metric_step_idx"]) if c_dict.get("max_metric_step_idx") is not None else -1
            latest_ctx, post_cp = int(c_dict.get("latest_context_tokens") or 0), (last_cp_step == 0 or max_m_step > last_cp_step)
            latest_model = str(c_dict.get("latest_model") or "")
            prof = resolve_session_compaction_profile(c_dict.get("post_cp_models") if post_cp else (), fallback_model=latest_model, model_churn=bool(c_dict.get("post_cp_model_churn")) and post_cp, harness="antigravity")
            effective_ctx, hard_tok = (latest_ctx if (latest_ctx > 0 and post_cp) else 0), prof.hard_tokens
            is_hard_stop = effective_ctx >= hard_tok if effective_ctx > 0 else bytes_since_cp >= HARD_BYTES_THRESHOLD
            soft_crossed = effective_ctx >= prof.soft_tokens if effective_ctx > 0 else bytes_since_cp >= BYTES_THRESHOLD
            if is_hard_stop or (not is_subagent and soft_crossed):
                lw = int(state.get("last_compact_warn_step") or 0)
                if lw <= last_cp_step or lw == 0 or (initial_steps - lw) >= WARN_COOLDOWN_STEPS:
                    should_warn, state["last_compact_warn_step"], mutated = True, max(1, initial_steps), True
            call_ts = c_dict.get("latest_call_ts")
            ka_meta = ((float(call_ts) if isinstance(call_ts, (int, float)) and not isinstance(call_ts, bool) else 0.0), (latest_model if post_cp else ""))
            ka_turn = (str(c_dict.get("last_turn_kind") or ""), coerce_int(c_dict.get("last_turn_step_idx"), -1))
            if not is_subagent and ka_meta[0] > 0 and call_ts != state.get("cold_hint_call_ts"):
                if cold_msg := cold_hint("antigravity", LastCall(ka_meta[0], effective_ctx, model=ka_meta[1]), eff_now): state["cold_hint_call_ts"], mutated = call_ts, True

            loss_tokens, loss_trans = int(c_dict.get("plan_mode_loss_tokens") or 0), str(c_dict.get("plan_mode_transition") or "")
            if post_cp and loss_tokens >= PLAN_MODE_LOSS_WARN_TOKENS and state.get("last_cache_loss_sig") != (loss_sig := f"{max_m_step}:{loss_trans}"):
                cache_loss_info, state["last_cache_loss_sig"], mutated = (loss_tokens, loss_trans), loss_sig, True
            if is_rewind or is_compact: transition_snapshot = copy.deepcopy(state)
            if mutated: txn.dirty = True
        lock1_ok = True
    except (OSError, ValueError, TypeError) as exc:
        warn(f"pre_invocation sensor skipped: {type(exc).__name__}: {exc}")

    if lock1_ok:
        runtime_cfg: dict[str, Any] | None = None
        try:
            for active, kind in ((is_rewind, "rewind"), (is_compact, "compact")):
                if not active: continue
                if (sp or DEFAULT_SHADOW_PATH).is_file():
                    if kind == "rewind": invalidate_shadow_ledger(session_id=sess_id, max_step=initial_steps, inclusive_rewind=True, shadow_path=sp)
                    else: invalidate_shadow_ledger(session_id=sess_id, checkpoint_step=last_cp_step, shadow_path=sp)
                close_outcome_windows(sess_id, rewind_step=(initial_steps if kind == "rewind" else None), force_all=(kind == "compact"), ledger_path=op)
                runtime_cfg = runtime_cfg if runtime_cfg is not None else load_runtime_config()
                if transition_snapshot is not None: notify_session_transition(kind, transition_snapshot, runtime_cfg)
            if needs_drift_probe:
                runtime_cfg = runtime_cfg if runtime_cfg is not None else load_runtime_config()
                drift = inspect_native_security_drift(runtime_cfg, probe_claude=True)
                if drift.get("security_active"):
                    if "NATIVE_FAIL_CLOSED_DRIFT" in drift.get("drift_codes", ()):
                        drift_notice = f"CONTEXT-GUARD NATIVE_FAIL_CLOSED_DRIFT: {drift.get('remediation') or 'Re-run install_harnesses.py.'}"
                    try:
                        with locked_state(state_dir_path) as txn2:
                            if not txn2.state.get("drift_warned"): txn2.state["drift_warned"], txn2.dirty = True, True
                    except (OSError, ValueError, TypeError) as exc:
                        warn(f"pre_invocation drift_warned save skipped: {type(exc).__name__}: {exc}")
            if not is_subagent:
                runtime_cfg = runtime_cfg if runtime_cfg is not None else load_runtime_config()
                maybe_record_invocation(runtime_cfg, payload, InvocationMeta(ka_meta[0], effective_ctx, ka_meta[1], eff_now, is_compact=is_compact, turn_kind=ka_turn[0], turn_step_idx=ka_turn[1], rewind_step_idx=(initial_steps if is_rewind else None)), registry_path=keepalive_registry_path)
        except (OSError, ValueError, TypeError) as exc:
            warn(f"pre_invocation post-lock step skipped: {type(exc).__name__}: {exc}")

    steps: list[dict[str, Any]] = [{"ephemeralMessage": drift_notice}] if drift_notice else []
    if cache_loss_info is not None:
        loss_tok, loss_trans = cache_loss_info
        kind, advice = (("Plan Mode", "Avoid toggling Plan Mode mid-session on large context.") if loss_trans.startswith("plan_mode_")
                        else ("Model Switch", "Keep one model per active session."))
        steps.append({"ephemeralMessage": f"CONTEXT-GUARD PROMPT CACHE LOSS ({kind}): {loss_trans} invalidated ~{loss_tok // 1000}k uncached input tokens. {advice}"})
    if cold_msg and not (should_warn and is_hard_stop):
        steps.append({"ephemeralMessage": cold_msg})
    elif should_warn:
        kb = max(1, bytes_since_cp // 1024)
        usage = f"{effective_ctx // 1000}k tokens ({steps_since_cp} steps, {kb} KB)" if effective_ctx > 0 else f"{steps_since_cp} steps ({kb} KB)"
        if is_subagent:
            msg = f"CONTEXT-GUARD SUBAGENT CONTEXT CEILING: Subagent trajectory has reached {usage}. Subagents cannot run `/compact`. Finish your current atomic step, synthesize your findings into a concise summary (<40 lines), and immediately return your response to the parent agent via `send_message`."
        elif is_hard_stop:
            msg = (f"CONTEXT-GUARD AUTO-COMPACT HIGH-WATERMARK WARNING: Active context since last checkpoint has reached {usage}, exceeding the hard ceiling "
                   f"({hard_tok // 1000}k tokens / {HARD_BYTES_THRESHOLD // 1024} KB). URGENT COMPACTION WARNING: Finish ONLY your current atomic step "
                   "(if running `/executing-plans`, update the progress ledger and DO NOT start the next plan task). Do NOT start any new multi-step exploration or implementation phase — immediately yield the turn and ask the user to run `/compact` before continuing.")
        else:
            msg = f"CONTEXT-GUARD AUTO-COMPACT SENSOR: Active context since last checkpoint has reached {usage}. At the end of your current response, display a prominent reminder recommending that the user run `/compact` before starting the next phase."
        steps.append({"ephemeralMessage": msg})
    return {"injectSteps": steps} if steps else {}


def handle_user_prompt_submit(payload: Any, now: float | None = None) -> dict[str, Any]:
    """Claude Code UserPromptSubmit: add the cold-cache `/compact` hint as additionalContext; never blocks."""
    path, cwd = (payload.get("transcript_path"), payload.get("cwd")) if isinstance(payload, dict) else (None, None)
    hint = claude_cold_hint(path, cwd if isinstance(cwd, str) else None, time.time() if now is None else now, os.environ, Path.home()) if isinstance(path, str) and path else None
    return {"hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext": hint}} if hint else {}


def handle_antigravity_session_start(payload: Any, runtime_cfg: dict[str, Any] | None = None, *, state_dir: str | None = None, home: Path | None = None) -> dict[str, Any]:
    """Antigravity SessionStart (`injectSteps`): inject `Concise rules` at most once per conversation."""
    if not isinstance(payload, dict): return {}
    cfg = runtime_cfg if runtime_cfg is not None else load_runtime_config()
    if (mode := concise_mode(cfg.get("concise_rules"))) == "off": return {}
    if mode == "file" and is_antigravity_subagent_payload(payload): return {}
    if has_concise_rules_sentinel(payload, home=home) or not antigravity_session_start_output(payload, mode, already_injected=False): return {}
    already = False
    try:
        with locked_state(resolve_state_dir(payload, state_dir)) as txn:
            if not (already := bool(txn.state.get("concise_session_start_injected"))): txn.state["concise_session_start_injected"], txn.dirty = True, True
    except OSError as exc: warn(f"session_start state skipped: {type(exc).__name__}: {exc}")
    return antigravity_session_start_output(payload, mode, already_injected=already)

def main() -> int:
    out_obj: dict[str, Any] = {}
    try:
        if (raw_input := sys.stdin.read()).strip() and isinstance((payload := json.loads(raw_input)), dict):
            argv = sys.argv[1:]
            if argv[:4] == ["--harness", "claude", "--event", "SessionStart"]: out_obj = session_start_output(payload, load_runtime_config().get("concise_rules"), os.environ)
            elif argv[:4] == ["--harness", "antigravity", "--event", "SessionStart"] or payload.get("hookEventName") == "SessionStart": out_obj = handle_antigravity_session_start(payload)
            elif argv[:2] == ["--harness", "claude"]: out_obj = handle_user_prompt_submit(payload)
            else: out_obj = handle_pre_invocation(payload)
    except Exception as exc:  # noqa: BLE001 - hook CLI must fail open
        warn(f"pre_invocation main failed: {type(exc).__name__}: {exc}")
    return emit_json_and_sanitize_stdio(out_obj)

if __name__ == "__main__": raise SystemExit(main())
