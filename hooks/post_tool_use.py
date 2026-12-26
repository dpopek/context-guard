#!/usr/bin/env python3
"""PostToolUse, PostToolBatch, and PostToolUseFailure hook for Read Ledger v2 & shell telemetry."""
from __future__ import annotations

import argparse, hmac, json, os, re, shlex, sys, time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

sys.path[:0] = [r] if (r := str(Path(__file__).resolve().parent.parent)) not in sys.path else []

from core.contracts import HARNESS_CAPABILITIES, resolve_read_confirm_policy  # noqa: E402 -- sys.path setup precedes local imports
from core.platform_io import extract_workspace_roots, resolve_path_with_roots, warn  # noqa: E402 -- sys.path setup precedes local imports
from core.shell_lexer import extract_shell_write_targets  # noqa: E402 -- sys.path setup precedes local imports
from hooks import config, file_io, harness_adapter, model_identity, policy_engine, read_planner  # noqa: E402 -- sys.path setup precedes local imports
from hooks import session_lifecycle, shell_parser, state_store, telemetry, telemetry_core  # noqa: E402 -- sys.path setup precedes local imports
from hooks.outcomes import (dispatch_direct_outcome, ledger_path_for, open_outcome_window,  # noqa: E402 -- sys.path setup precedes local imports
                            read_session_archived_max_step, reconcile_mutation_windows, record_direct_outcome,
                            record_range_trim_regret, resolve_spool_followup_with_reversal)
from hooks.shell_output import classify_family, measure  # noqa: E402 -- sys.path setup precedes local imports
from hooks.telemetry import (record_credit_reversal, record_shell_output,  # noqa: E402 -- sys.path setup precedes local imports
                             record_telemetry_byte_delta, record_telemetry_event)
from integrations.antigravity import parse_antigravity_shell_result  # noqa: E402 -- sys.path setup precedes local imports
from policies.api import PolicyPostContext  # noqa: E402 -- sys.path setup precedes local imports
from policies.governor import apply_runtime_governor  # noqa: E402 -- sys.path setup precedes local imports
from policies.hook_thrash import (  # noqa: E402 -- sys.path setup precedes local imports
    HookThrashTransition, ShellThrashEvent, advance_shell_thrash_state, is_gate_hook_command, record_mutation_in_thrash_state,
)
from policies.repeat_deny import is_shell_edit_bypass_target  # noqa: E402 -- sys.path setup precedes local imports
from spool import receipts as spool_receipts, spans as spool_spans, store as spool_store  # noqa: E402 -- sys.path setup precedes local imports

_SHELL_TOOLS = {
    "antigravity": frozenset(("run_command",)),
    "claude": frozenset(("Bash",)),
    "codex": frozenset(("Bash", "shell", "exec_command", "exec")),
    "cursor": frozenset(("Shell", "run_terminal_cmd")),
}
_READ_TOOLS = frozenset(("Read", "NotebookRead", "read_file", "view_file"))
_MUTATION_TOOLS = frozenset(("Edit", "MultiEdit", "Write", "NotebookEdit", "StrReplace", "MultiStrReplace", "EditFile", "WriteFile",
                             "Delete", "DeleteFile", "delete_file", "apply_patch", "ApplyPatch", "edit_file", "write_file",
                             "replace_file_content", "multi_replace_file_content", "write_to_file"))
_PATH_KEYS = ("file_path", "notebook_path", "path", "relative_workspace_path", "target_file", "filePath", "Path", "AbsolutePath", "TargetFile")
_EXIT_RE = re.compile(r"^Exit code -?\d+$")

@dataclass(frozen=True)
class ShellCall:
    """One shell call as the hook sees it; `output` None means it was not found in the payload."""
    command: str
    output: str | None
    outcome: str

def _command_of(payload: dict[str, Any]) -> str:
    tc = payload.get("toolCall")
    src = tc.get("args") if isinstance(tc, dict) and isinstance(tc.get("args"), dict) else payload.get("tool_input")
    cmd = src.get("CommandLine") or src.get("command") or src.get("cmd") if isinstance(src, dict) else None
    return cmd if isinstance(cmd, str) else (shlex.join(str(p) for p in cmd) if isinstance(cmd, list) else "")

def _output_of(data: dict[str, Any]) -> str | None:
    if isinstance((out := data.get("output")), str): return out
    parts = [s for k in ("stdout", "stderr") if isinstance((s := data.get(k)), str)]
    if parts: return "".join(parts)
    for k in ("text", "content"):
        if isinstance((v := data.get(k)), str): return v
    return None

def _is_payload_error(payload: Mapping[str, Any], resp: Any = None) -> bool:
    r = resp if isinstance(resp, Mapping) else {}
    return bool(payload.get("is_error") or payload.get("error") or r.get("is_error") or r.get("error")
                or str(payload.get("status") or "").lower() in ("error", "failed", "failure"))

def _dict_shell_call(cmd: str, data: Any, code_keys: tuple[str, ...] = (), *, fail_hint: bool = False) -> ShellCall:
    if not isinstance(data, dict) or (out := _output_of(data)) is None:
        return ShellCall(cmd, None, "fail" if fail_hint else "unknown")
    if fail_hint: return ShellCall(cmd, out, "fail")
    if not code_keys: return ShellCall(cmd, out, "ok")
    for ck in code_keys:
        if ck in data and isinstance((c := data[ck]), int) and not isinstance(c, bool):
            return ShellCall(cmd, out, "ok" if c == 0 else "fail")
    return ShellCall(cmd, out, "unknown")

def _claude_call(payload: dict[str, Any]) -> ShellCall:
    cmd = _command_of(payload)
    if payload.get("hook_event_name") != "PostToolUseFailure": return _dict_shell_call(cmd, payload.get("tool_response"))
    if not isinstance((err := payload.get("error")), str): return ShellCall(cmd, None, "unknown")
    first, _, rest = err.partition("\n")
    return ShellCall(cmd, rest, "fail") if _EXIT_RE.match(first.strip()) else ShellCall(cmd, err, "unknown")

def _codex_call(payload: dict[str, Any]) -> ShellCall:
    cmd, resp = _command_of(payload), payload.get("tool_response")
    return ShellCall(cmd, resp, "unknown") if isinstance(resp, str) else _dict_shell_call(cmd, resp, ("exit_code",))

def _cursor_call(payload: dict[str, Any]) -> ShellCall:
    cmd, data, fh = _command_of(payload), payload.get("tool_output"), _is_payload_error(payload)
    if isinstance(data, str):
        try: data = json.loads(data)
        except ValueError: return ShellCall(cmd, data, "fail" if fh else "unknown")
        if isinstance(data, str): return ShellCall(cmd, data, "fail" if fh else "unknown")
    sc = _dict_shell_call(cmd, data, ("exitCode",))
    return ShellCall(sc.command, sc.output, "fail") if (fh and sc.outcome == "unknown") else sc

def _antigravity_call(payload: dict[str, Any]) -> ShellCall:
    cmd, raw_res, err = _command_of(payload), payload.get("result"), payload.get("error")
    if raw_res is not None:
        out, outcome = parse_antigravity_shell_result(raw_res, err, is_error=_is_payload_error(payload, raw_res if isinstance(raw_res, Mapping) else None), from_result=True)
        return ShellCall(cmd, out, outcome)
    resp = next((payload[k] for k in ("tool_response", "toolResponse", "tool_output", "toolOutput") if payload.get(k) is not None), None)
    fh = _is_payload_error(payload, resp)
    if isinstance(resp, str) or (resp is None and isinstance(err, str) and err):
        out, outcome = parse_antigravity_shell_result(resp, err, is_error=fh, from_result=False)
        return ShellCall(cmd, out, outcome)
    return _dict_shell_call(cmd, resp, ("exit_code", "exitCode"), fail_hint=fh)

_CALL_BUILDERS = {"antigravity": _antigravity_call, "claude": _claude_call, "codex": _codex_call, "cursor": _cursor_call}

def normalise_payload(harness: str, payload: dict[str, Any]) -> ShellCall | None:
    """The shell call in a PostToolUse payload; None for non-shell tools or an unknown harness."""
    return _CALL_BUILDERS[harness](payload) if harness in _CALL_BUILDERS and _tool_name(payload) in _SHELL_TOOLS.get(harness, ()) else None

def extract_claude_batch_read_text(item: dict[str, Any]) -> str | None:
    """Extract plain delivered text from one Claude `PostToolBatch` `tool_calls` entry."""
    if not isinstance(item, dict) or item.get("is_error") or item.get("truncated"): return None
    if isinstance((resp := item.get("tool_response")), str): return resp or None
    if not isinstance(resp, list) or not resp or not all(isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str) for b in resp): return None
    return "\n".join(b["text"] for b in resp) or None

def _body_matches_pending(body: str, pending: dict[str, Any], expected_lines: int) -> bool:
    exp, nb = pending.get("expected_norm_sha256"), body.replace("\r\n", "\n").replace("\r", "\n")
    if not isinstance(exp, str) or not exp or not nb: return False
    lines = (nb[:-1] if nb.endswith("\n") else nb).split("\n")
    return len(lines) == expected_lines and hmac.compare_digest(read_planner.normalize_read_body_fingerprint("\n".join(lines)), exp)

def _is_redacted_output(val: Any) -> bool:
    if isinstance(val, str):
        low = val.lower()
        return not val.strip() or "[redacted]" in low or "content omitted" in low
    return val is None or (isinstance(val, dict) and bool(val.get("redacted")))

def _clean_cwd(raw: Any) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() not in ("", "/", "\\") else None

def _candidate_paths_from_payload(payload: dict[str, Any], cwd: str | None, ws_roots: Sequence[str] = ()) -> tuple[str, ...]:
    srcs = [v for k in ("tool_input", "tool_response") if isinstance((v := payload.get(k)), dict)]
    if isinstance((tc := payload.get("toolCall")), dict) and isinstance(tc.get("args"), dict): srcs.append(tc["args"])
    if isinstance((tr := payload.get("tool_response")), dict) and isinstance((fo := tr.get("file")), dict): srcs.append(fo)
    out: list[str] = []
    for s in srcs:
        for k in _PATH_KEYS:
            if isinstance((v := s.get(k)), str) and (cl := v.strip()):
                res = (resolve_path_with_roots(cl, ws_roots[0], (*ws_roots[1:], *((cwd,) if cwd else ())))
                       if k == "relative_workspace_path" and ws_roots else resolve_path_with_roots(cl, cwd, ws_roots))
                if res and res not in out: out.append(res)
    return tuple(out)

def _locate_pending_entry(files_map: dict[str, Any], cid: str, candidates: tuple[str, ...]) -> tuple[str | None, dict[str, Any] | None, str]:
    raw_keys = list(dict.fromkeys(k for raw in candidates for k in (os.path.realpath(raw), raw)))
    raw_set = set(raw_keys)
    for k in dict.fromkeys([*raw_keys, *files_map]):
        if not isinstance((ent := files_map.get(k)), dict): continue
        if cid and isinstance((comp := ent.get("completed_read_ids")), dict) and cid in comp: return k, ent, "completed"
        if cid and isinstance((pend := ent.get("pending_reads")), dict) and cid in pend: return k, ent, "pending"
        if not cid and isinstance((pm := ent.get("pending_reads")), dict):
            for c, r in pm.items():
                if isinstance(r, dict) and r.get("synthetic_id") and (
                    k in raw_set or (isinstance((rp := r.get("redirect_path")), str) and rp and (rp in raw_set or os.path.realpath(rp) in raw_set))
                ):
                    return k, ent, f"synth:{c}"
    return None, None, "missing"

def _cursor_bounds_ignored(out: Any, pending: Mapping[str, Any], expected_lines: int) -> bool:
    es, ee = int(pending.get("exec_start") or 0), int(pending.get("exec_end") or -1)
    if expected_lines < 1 or not (bool(pending.get("is_trim")) or ee >= es >= 1):
        return False
    if isinstance(out, str) or (isinstance(out, Mapping) and ("text" in out or "content" in out)):
        txt = out if isinstance(out, str) else (out.get("text") or out.get("content"))
        if not isinstance(txt, str) or not txt or _is_redacted_output(txt):
            return False
        nb = txt.replace("\r\n", "\n").replace("\r", "\n")
        actual = len((nb[:-1] if nb.endswith("\n") else nb).split("\n"))
        return actual != expected_lines and (bool(pending.get("is_trim")) or actual > expected_lines)
    if isinstance(out, Mapping):
        rep_l = next((v for k in ("lines", "numLines", "lineCount") if isinstance((v := out.get(k)), int) and not isinstance(v, bool) and v > 0), None)
        rs, re_ = out.get("startLine"), out.get("endLine")
        if rep_l is None and isinstance(rs, int) and not isinstance(rs, bool) and isinstance(re_, int) and not isinstance(re_, bool) and re_ >= rs >= 1:
            rep_l = re_ - rs + 1
        bad_start = isinstance(rs, int) and not isinstance(rs, bool) and rs >= 1 and rs != es
        return (rep_l is not None and rep_l != expected_lines) or bad_start
    return False


def _resolve_read_tier(harness: str, payload: dict[str, Any], pending: dict[str, Any], actual_target: str, *, is_batch: bool, is_failure: bool) -> tuple[int, bool]:
    """Return `(tier_or_provisional, is_final)` for a pending read."""
    resp = raw if isinstance((raw := payload.get("tool_response")), dict) else {}
    if _is_payload_error(payload, resp) or is_failure or payload.get("truncated") or resp.get("truncated") or pending.get("synthetic_id") or int(pending.get("byte_offset") or 0) != 0:
        return 0, True
    es, de = int(pending.get("exec_start") or 0), int(pending.get("delivered_end") or -1)
    lines, s_bytes = de - es + 1, int(pending.get("slice_bytes") or 0)
    d_sha = file_io.compute_file_sha256(actual_target)
    if es < 1 or de < es or not d_sha or not hmac.compare_digest(d_sha, str(pending.get("sha256") or "")): return 0, True
    caps = HARNESS_CAPABILITIES.get(harness)
    if harness in ("claude", "cursor") and caps is not None:
        if lines > caps.max_lines or s_bytes > caps.max_coverage_bytes: return 0, True
        if harness == "claude":
            if not is_batch: return 1, False
            text = extract_claude_batch_read_text(payload)
            return (2 if (text is not None and _body_matches_pending(text, pending, lines)) else 0), True
        out = payload.get("tool_output")
        if _is_redacted_output(out) or not isinstance(out, (str, dict)) or (isinstance(out, dict) and not out): return 0, True
        if isinstance(out, str): return (2 if _body_matches_pending(out, pending, lines) else 0), True
        if "text" in out or "content" in out:
            txt = out.get("text") or out.get("content")
            return (2 if _body_matches_pending(txt, pending, lines) else 0) if isinstance(txt, str) and not _is_redacted_output(txt) else 0, True
        return (0 if _cursor_bounds_ignored(out, pending, lines) else 1), True
    ok_ag = harness == "antigravity" and caps is not None and 1 <= lines <= caps.max_lines and s_bytes <= caps.max_coverage_bytes
    return (1 if ok_ag else 0), True

def _tool_name(payload: dict[str, Any]) -> str:
    tc = payload.get("toolCall")
    return str(payload.get("tool_name") or (tc.get("name") if isinstance(tc, dict) else "") or "")

def _extract_item_call_id(item: dict[str, Any]) -> str:
    tc = raw if isinstance((raw := item.get("toolCall")), dict) else {}
    return str(next((item[k] for k in ("tool_use_id", "call_id", "tool_call_id", "callId") if item.get(k)), "") or tc.get("id") or tc.get("callId") or "")

def _extract_trimmed_spans(pend: dict[str, Any]) -> tuple[tuple[int, int], ...]:
    if isinstance((raw_spans := pend.get("trimmed_spans")), list):
        spans = tuple((int(sp[0]), int(sp[1])) for sp in raw_spans
                      if isinstance(sp, (list, tuple)) and len(sp) >= 2 and isinstance(sp[0], int) and not isinstance(sp[0], bool)
                      and isinstance(sp[1], int) and not isinstance(sp[1], bool) and 0 < sp[0] <= sp[1])
        if spans: return spans
    ts, te = pend.get("trimmed_start"), pend.get("trimmed_end")
    return ((int(ts), int(te)),) if isinstance(ts, int) and not isinstance(ts, bool) and isinstance(te, int) and not isinstance(te, bool) and 0 < ts <= te else ()

@dataclass(frozen=True)
class _PostCtx:
    harness: str
    sess_id: str
    outcomes_sess_id: str
    sdir: Path
    sp: Path | None
    sh_path: Path | None
    out_p: Path | None
    ws_roots: tuple[str, ...]
    step_hint: int
    thrash_mode: str = "active"

def _apply_read_confirmation(ctx: _PostCtx, payload: dict[str, Any], cfg: dict[str, Any], *, eff_event: str) -> list[tuple[str, str, int, tuple[tuple[int, int], ...]]]:
    if not state_store.state_file_in(ctx.sdir).is_file(): return []
    min_tier, is_shadow = (1 if resolve_read_confirm_policy(cfg, ctx.harness) == "bounded" else 2), ((cfg.get("optimizers") or {}).get("range_trim") == "shadow")
    items = ([x for x in raw_c if isinstance(x, dict)] if eff_event == "PostToolBatch" and isinstance((raw_c := payload.get("tool_calls")), list)
             else ([payload] if eff_event == "PostToolUseFailure" or _tool_name(payload) in _READ_TOOLS else []))
    if not items: return []
    credits, shadow_reads, trims = [], [], []
    cwd = _clean_cwd(payload.get("cwd")) or (_clean_cwd(ctx.ws_roots[0]) if ctx.ws_roots else None)
    is_batch, is_fail = eff_event == "PostToolBatch", eff_event == "PostToolUseFailure"
    with state_store.locked_state(ctx.sdir) as txn:
        files_map, state_mod = txn.state.setdefault("files", {}), str(txn.state.get("model") or "unknown")
        for item in items:
            cid = _extract_item_call_id(item)
            canon, entry, st = _locate_pending_entry(files_map, cid, _candidate_paths_from_payload(item, _clean_cwd(item.get("cwd")) or cwd, ctx.ws_roots))
            if st in ("missing", "completed") or canon is None or entry is None: continue
            eff_cid, pm = (st.split(":", 1)[1] if st.startswith("synth:") else cid), entry.get("pending_reads")
            if not isinstance(pm, dict) or not isinstance((pend := pm.get(eff_cid)), dict): continue
            tier, is_final = _resolve_read_tier(ctx.harness, item, pend, str(pend.get("redirect_path") or canon), is_batch=is_batch, is_failure=is_fail)
            if not is_final:
                pend.update({"post_stage": "tool_executed", "provisional_tier": tier, "credited": False}); txn.dirty = True
                continue
            pm.pop(eff_cid, None)
            if not pm: entry.pop("pending_reads", None)
            if tier == 0 and ctx.harness == "cursor" and not is_fail and _cursor_bounds_ignored(item.get("tool_output"), pend, int(pend.get("delivered_end") or -1) - int(pend.get("exec_start") or 0) + 1):
                txn.state["cursor_read_trim_ignored"] = True
            if tier not in (1, 2):
                if cid: session_lifecycle.record_completed_read_id(entry, cid, tier, False)
                txn.dirty = True
                continue
            iv = [int(pend["exec_start"]), int(pend["delivered_end"]), int(pend["step"]), tier]
            if isinstance((reads := entry.setdefault("reads", [])), list): reads.append(iv); entry["reads"] = state_store.merge_intervals(reads)
            if redir := pend.get("redirect_path"): read_planner.mirror_unwrapped_entry(files_map, str(redir), int(pend["step"]), read_interval=iv)
            if is_shadow and not int(pend.get("byte_offset") or 0) and (s_end := int(pend["delivered_end"]) if int(pend["delivered_end"]) > 0 else int(pend.get("exec_end") or -1)) > 0:
                shadow_reads.append((str(pend.get("canonical_target") or canon), int(pend["exec_start"]), s_end, int(pend["step"]), tier, str(pend.get("sha256") or "")))
            credited = False
            if pend.get("is_trim") and tier >= min_tier and not pend.get("credited"):
                credited, pm_m, p_step = True, pend.get("model"), int(pend.get("step") or 0)
                mod = pm_m if isinstance(pm_m, str) and pm_m not in ("", "unknown") else state_mod
                credits.append((mod, int(pend.get("req_bytes") or 0), int(pend.get("saved_bytes") or 0), p_step, None if pend.get("synthetic_id") else (cid or None)))
                if spans := _extract_trimmed_spans(pend): trims.append((mod, str(pend.get("canonical_target") or canon), p_step, spans))
            if cid: session_lifecycle.record_completed_read_id(entry, cid, tier, credited)
            txn.dirty = True
    for mod, req_b, saved_b, p_step, p_cid in credits:
        record_telemetry_event(ctx.harness, "ranges_trimmed", req_b, saved_b, stats_path=ctx.sp)
        dispatch_direct_outcome(record_direct_outcome, ctx.harness, mod, "range_trim", "applied", ctx.out_p, session_id=ctx.outcomes_sess_id, step_idx=p_step, call_id=p_cid)
    for s_c, s_s, s_e, s_st, s_t, s_sh in shadow_reads: telemetry.record_shadow_read(ctx.outcomes_sess_id, s_c, s_s, s_e, s_st, s_t, s_sh, min_tier=min_tier, shadow_path=ctx.sh_path)
    return trims

def _extract_mutation_targets(payload: dict[str, Any], ws_roots: Sequence[str] = ()) -> list[str]:
    tn = _tool_name(payload)
    cwd = _clean_cwd(payload.get("cwd")) or (_clean_cwd(ws_roots[0]) if ws_roots else None)
    targets = list(_candidate_paths_from_payload(payload, cwd, ws_roots))
    if tn in ("apply_patch", "ApplyPatch"):
        src = payload.get("tool_input")
        targets.extend(harness_adapter.extract_apply_patch_paths(src if isinstance(src, (dict, str)) else "", cwd, ws_roots))
    return list(dict.fromkeys(os.path.realpath(t) for t in targets if t))

def _apply_mutation_invalidation(ctx: _PostCtx, payload: dict[str, Any], *, edit_phase: str = "") -> list[str]:
    if _tool_name(payload) not in _MUTATION_TOOLS or not (targets := _extract_mutation_targets(payload, ctx.ws_roots)): return []
    if state_store.state_file_in(ctx.sdir).is_file():
        with state_store.locked_state(ctx.sdir) as txn:
            if edit_phase != "fail" and session_lifecycle.invalidate_mutated_paths(txn.state, targets): txn.dirty = True
            if edit_phase and session_lifecycle.record_recent_edit(txn.state, targets, ctx.step_hint, phase=edit_phase): txn.dirty = True
    if edit_phase != "fail" and (ctx.sh_path or telemetry.DEFAULT_SHADOW_PATH).is_file():
        for t in targets: telemetry.invalidate_shadow_ledger(raw_path=t, shadow_path=ctx.sh_path)
    return targets

def _batch_items(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance((raw_c := payload.get("tool_calls")), list): return []
    inherited: dict[str, Any] = {k: payload[k] for k in ("cwd", "session_id", "conversation_id", "conversationId", "workspace_roots", "workspacePaths") if k in payload}
    return [{**inherited, **item} for item in raw_c if isinstance(item, dict)]

def _run_post_hook_for_item(harness: str, item: dict[str, Any], cfg: dict[str, Any], sdir: Path, *, is_failure: bool) -> None:
    norm = harness_adapter.normalize_pre_tool_payload(item, cli_harness=harness)
    resp = item["result"] if item.get("result") is not None else (item.get("tool_response") or item.get("toolResponse"))
    err = item.get("error") or (resp.get("error") if isinstance(resp, dict) else None)
    ok = not is_failure and not bool(err) and item.get("is_error") is not True
    policy_engine.run_post_tool_hooks(PolicyPostContext(
        harness=norm.harness, call_id=norm.call_id, canonical_tool=norm.canonical_tool, canonical_args=norm.canonical_args,
        mutated_paths=norm.mutated_paths, original_tool_name=norm.original_tool_name, tool_input=norm.original_tool_input,
        succeeded=ok, error=str(err) if err else None, cwd=norm.cwd, state_dir=str(sdir)), cfg)

def _advance_spool_step_and_model(ctx: _PostCtx, payload: dict[str, Any], call_id: str = "") -> tuple[int, str]:
    raw_s = payload.get("stepIdx")
    step_idx = raw_s if isinstance(raw_s, int) and not isinstance(raw_s, bool) and raw_s > 0 else 0
    snap = state_store.read_state_snapshot(ctx.sdir)
    mod, seen_steps = str(snap.get("model") or ""), snap.get("spool_call_steps")
    if step_idx <= 0 and call_id and isinstance(seen_steps, dict) and isinstance((ps := seen_steps.get(call_id)), int) and not isinstance(ps, bool) and ps > 0:
        step_idx = ps
    elif step_idx <= 0:
        if ctx.sdir.is_dir() and int(snap.get("auto_step_seq") or 0) > 0:
            step_idx = state_store.advance_session_step(ctx.sdir, call_id)
        else:
            arch_floor = read_session_archived_max_step(ctx.out_p, ctx.outcomes_sess_id)
            with state_store.locked_state(ctx.sdir) as txn:
                cur = int(txn.state.get("auto_step_seq") or 0)
                nxt = (max(cur, arch_floor) if cur <= 0 else cur) + 1
                txn.state["auto_step_seq"], txn.dirty, step_idx = nxt, True, nxt
                state_store.record_spool_call_step(txn.state, call_id, nxt)
                mod = mod or str(txn.state.get("model") or "")
    if not mod or mod == "unknown":
        tr = payload.get("transcript_path") or payload.get("transcriptPath")
        mod = model_identity.detect_model(ctx.harness, ctx.sess_id, tr if isinstance(tr, str) else None, state_dir=ctx.sdir)
    return step_idx, mod or "unknown"

def _extracted_output_bytes(harness: str, item: dict[str, Any]) -> int:
    if (sc := normalise_payload(harness, item)) is not None and sc.output is not None:
        return len(sc.output.encode("utf-8", errors="ignore"))
    if harness == "claude" and (txt := extract_claude_batch_read_text(item)) is not None:
        return len(txt.encode("utf-8", errors="ignore"))
    if harness == "antigravity" and item.get("result") is not None: raw = item["result"]
    else: raw = item.get("tool_output") if harness == "cursor" else (item.get("tool_response") or item.get("toolResponse") or item.get("tool_output"))
    if isinstance(raw, str): return len(raw.encode("utf-8", errors="ignore"))
    if isinstance(raw, dict): return len((_output_of(raw) or json.dumps(raw)).encode("utf-8", errors="ignore"))
    return 0

def _pop_cli_locked(state: dict[str, Any], tool_nm: str, cmd: str, item_cid: str, step_hint: int) -> tuple[dict[str, Any] | None, bool]:
    cmd_sig = spool_store.compute_command_signature(tool_nm, cmd)
    prev_len = len(pr) if isinstance((pr := state.get("pending_cli_rewrites")), list) else 0
    popped = state_store.pop_pending_cli_rewrite(state, call_id=item_cid, cmd_sig=cmd_sig, step=step_hint)
    cur_len = len(cr) if isinstance((cr := state.get("pending_cli_rewrites")), list) else 0
    return popped, popped is not None or cur_len != prev_len

def _track_shell_writes_locked(state: dict[str, Any], w_targets: tuple[str, ...], step_hint: int) -> tuple[set[str], set[str], bool]:
    r_snap = session_lifecycle.snapshot_recent_paths(state)
    tracked = {x for p in r_snap["tracked_files"] for x in (p, os.path.realpath(p), os.path.normcase(os.path.realpath(p)))}
    cands = {x for p in r_snap["edit_bypass_candidates"] for x in (p, os.path.realpath(p), os.path.normcase(os.path.realpath(p)))}
    dirty = session_lifecycle.invalidate_mutated_paths(state, w_targets)
    if (matched := [wt for wt in w_targets if wt in cands or os.path.normcase(os.path.realpath(wt)) in cands]):
        dirty = session_lifecycle.record_recent_edit(state, matched, step_hint, phase="ok") or dirty
    return tracked, cands, dirty

def _apply_shell_post_telemetry(ctx: _PostCtx, item: dict[str, Any], sc: ShellCall, *, has_pending_cli: bool) -> None:
    item_cid, has_state = _extract_item_call_id(item), state_store.state_file_in(ctx.sdir).is_file()
    item_cwd = _clean_cwd(item.get("cwd")) or (_clean_cwd(ctx.ws_roots[0]) if ctx.ws_roots else None)
    w_pairs = () if sc.outcome == "fail" or not sc.command else extract_shell_write_targets(sc.command, cwd=item_cwd, workspace_roots=ctx.ws_roots)
    w_targets = tuple(dict.fromkeys(p for p, _ in w_pairs))
    popped: dict[str, Any] | None = None
    tracked_set: set[str] = set()
    edit_cands: set[str] = set()
    if has_state and (has_pending_cli or w_targets):
        with state_store.locked_state(ctx.sdir) as txn:
            if has_pending_cli:
                popped, cli_d = _pop_cli_locked(txn.state, _tool_name(item) or "Bash", sc.command, item_cid, ctx.step_hint)
                if cli_d: txn.dirty = True
            if w_targets:
                tracked_set, edit_cands, wr_d = _track_shell_writes_locked(txn.state, w_targets, ctx.step_hint)
                th_d = ctx.thrash_mode != "off" and not is_gate_hook_command(sc.command) and record_mutation_in_thrash_state(txn.state, step_hint=ctx.step_hint, now_ts=time.time())
                if wr_d or th_d: txn.dirty = True
    if popped is not None and sc.outcome != "fail" and sc.output is not None:
        cap, actual_b = shell_parser.CLI_REWRITE_HEADER_CAPS.get(str(popped.get("rule") or ""), 0), len(sc.output.encode("utf-8", errors="ignore"))
        if (saved_b := min(cap, max(0, actual_b))) > 0:
            record_telemetry_byte_delta(ctx.harness, "cli_rewrites", telemetry_core.Credit(actual_b + saved_b, saved_b), stats_path=ctx.sp, event_id=item_cid or None)
    if not w_targets: return
    if (ctx.sh_path or telemetry.DEFAULT_SHADOW_PATH).is_file():
        for wt in w_targets: telemetry.invalidate_shadow_ledger(raw_path=wt, shadow_path=ctx.sh_path)
    eff_roots = ctx.ws_roots or ((item_cwd,) if item_cwd else ())
    if any(k == "inline_or_redir" and is_shell_edit_bypass_target(p, tracked_set, edit_cands, eff_roots) for p, k in w_pairs):
        record_telemetry_event(ctx.harness, "shell_edit_bypasses", 0, 0, stats_path=ctx.sp, event_id=item_cid or None)
    bypass_ts = [wt for wt in w_targets if wt in edit_cands or os.path.normcase(os.path.realpath(wt)) in edit_cands]
    routine_ts = [wt for wt in w_targets if wt not in edit_cands and os.path.normcase(os.path.realpath(wt)) not in edit_cands]
    for bt in bypass_ts: record_range_trim_regret(ctx.outcomes_sess_id, bt, 1, None, ctx.step_hint, is_shell_bypass="edit", ledger_path=ctx.out_p)
    if routine_ts: reconcile_mutation_windows(ctx.outcomes_sess_id, routine_ts, ledger_path=ctx.out_p, include_range_trim=True)

def _process_post_item(ctx: _PostCtx, item: dict[str, Any], ev: str, eff_spool_dir: Path, *, has_pending_cli: bool) -> tuple[bool, list[str]]:
    i_cid = _extract_item_call_id(item)
    rec_ok, rec_sid = spool_spans.classify_post_tool_recovery_outcome(ctx.harness, item, ev, eff_spool_dir)
    if i_cid or rec_sid:
        changed, rev = resolve_spool_followup_with_reversal(ctx.outcomes_sess_id, i_cid, rec_ok, spool_id=rec_sid, ledger_path=ctx.out_p)
        if changed and rev is not None and (sb := int(rev.get("saved_bytes") or 0)) > 0:
            is_part = rev.get("recovery") == "targeted"
            if (rev_b := min(sb, _extracted_output_bytes(ctx.harness, item)) if is_part else sb) > 0:
                record_credit_reversal(str(rev.get("harness") or ctx.harness), rev_b, stats_path=ctx.sp, is_partial=is_part, event_id=i_cid or None)
    raw_r = item["result"] if item.get("result") is not None else (item.get("tool_response") or item.get("toolResponse"))
    item_fail = (ev == "PostToolUseFailure") or _is_payload_error(item, raw_r)
    if _tool_name(item) in _MUTATION_TOOLS:
        res_m = _apply_mutation_invalidation(ctx, item, edit_phase=("fail" if item_fail else "ok"))
        return (not item_fail), ([] if item_fail else res_m)
    if not item_fail and (sc := normalise_payload(ctx.harness, item)) is not None:
        _apply_shell_post_telemetry(ctx, item, sc, has_pending_cli=has_pending_cli)
    return False, []

def _emit_hook_thrash_telemetry(ctx: _PostCtx, payload: dict[str, Any], state_mod: str, tr: HookThrashTransition) -> None:
    tr_path = payload.get("transcript_path") or payload.get("transcriptPath")
    mod = state_mod if state_mod and state_mod != "unknown" else (
        model_identity.detect_model(ctx.harness, ctx.sess_id, tr_path if isinstance(tr_path, str) else None, state_dir=ctx.sdir) or "unknown"
    )
    if tr.emit_detected:
        cid = _extract_item_call_id(payload)
        record_telemetry_event(ctx.harness, "hook_thrash_bounces", 0, 0, stats_path=ctx.sp, event_id=cid or None)
        dispatch_direct_outcome(record_direct_outcome, ctx.harness, mod, "hook_thrash", "applied", ctx.out_p,
                                session_id=ctx.outcomes_sess_id, step_idx=ctx.step_hint, call_id=cid or None)
    if tr.emit_resolved:
        record_direct_outcome(ctx.harness, mod, "hook_thrash", "", ctx.out_p,
                              increment_total=False, recovery="targeted", regret="none", evidence="observed")

def _fallback_error_text(payload: dict[str, Any]) -> str | None:
    for key in ("error", "error_message"):
        val = payload.get(key)
        if isinstance(val, str) and val:
            return val
    return None

def _apply_hook_thrash(
    ctx: _PostCtx, payload: dict[str, Any], call: ShellCall | None, *, had_mutation: bool, is_failure_event: bool,
) -> str | None:
    if ctx.thrash_mode == "off": return None
    now_ts = time.time()
    if had_mutation and state_store.state_file_in(ctx.sdir).is_file():
        with state_store.locked_state(ctx.sdir) as txn:
            if record_mutation_in_thrash_state(txn.state, step_hint=ctx.step_hint, now_ts=now_ts): txn.dirty = True
    if call is None or not is_gate_hook_command(call.command): return None
    raw_r = (
        payload["result"]
        if payload.get("result") is not None
        else (payload.get("tool_response") or payload.get("toolResponse") or payload.get("tool_output") or payload.get("toolOutput"))
    )
    is_fail = is_failure_event or call.outcome == "fail" or _is_payload_error(payload, raw_r)
    eff_out = call.output if call.output is not None else _fallback_error_text(payload)
    ev_obj = ShellThrashEvent(call.command, "fail" if is_fail else call.outcome, eff_out, ctx.thrash_mode, ctx.step_hint, now_ts)
    with state_store.locked_state(ctx.sdir) as txn:
        tr = advance_shell_thrash_state(txn.state, ev_obj)
        if tr.dirty: txn.dirty = True
        state_mod = str(txn.state.get("model") or "")
    if tr.emit_detected or tr.emit_resolved:
        _emit_hook_thrash_telemetry(ctx, payload, state_mod, tr)
    return tr.hint

def _warn_hook_error(exc: BaseException, context: str) -> None:
    state_store.run_telemetry_safely(lambda: warn(f"shell output hook failed: {type(exc).__name__}"), context=context)

def handle_post_tool_use(harness: str, payload: dict[str, Any], stats_path: Path | None = None, *,
                         state_dir: str | Path | None = None, event_name: str | None = None) -> dict[str, Any]:
    """Record shell telemetry, read confirmations (`PostToolUse`/`PostToolBatch`/`Failure`), and hooks."""
    try:
        t0 = time.perf_counter()
        sp = stats_path or ((Path(state_dir) / "telemetry_stats.json") if state_dir else None)
        ev = str(event_name or payload.get("hook_event_name") or payload.get("event") or "PostToolUse")
        call: ShellCall | None = None
        if ev in ("PostToolUse", "PostToolUseFailure") and (call := normalise_payload(harness, payload)):
            record_shell_output(harness, classify_family(call.command), measure(call.output, harness) if call.output is not None else None, call.outcome, sp)
        cfg = apply_runtime_governor(config.load_runtime_config(), harness, state_dir=(sd_str := str(state_dir) if state_dir is not None else None), payload=payload)
        sdir, sh_path, out_p = state_store.resolve_state_dir(payload, sd_str), telemetry.shadow_path_for(sd_str), ledger_path_for(sd_str)
        sess_id = str(payload.get("session_id") or payload.get("conversation_id") or payload.get("conversationId") or "default")
        outcomes_sess_id, cid = state_store.outcomes_session_id(payload, sess_id), _extract_item_call_id(payload)
        out_mode, eff_spool_dir = str((cfg.get("optimizers") or {}).get("output_spool") or "off"), spool_store.resolve_spool_dir(str(sdir) if state_dir is not None else None)
        ws_roots = extract_workspace_roots(payload)
        snap = state_store.read_state_snapshot(sdir) if state_store.state_file_in(sdir).is_file() else {}
        spool_resp, spool_meta = {}, None
        if ev == "PostToolUse" and out_mode in ("active", "shadow"):
            nat = isinstance((rs := payload.get("stepIdx")), int) and not isinstance(rs, bool) and rs > 0
            tc, tkey = spool_spans.resolve_verified_turn_key(payload, {} if nat else snap, sess_id)
            spool_dec, spool_meta = spool_store.spool_post_tool_output(
                harness, payload, mode=out_mode, session_id=sess_id, call_id=cid, workspace_root=_clean_cwd(payload.get("cwd")),
                workspace_roots=ws_roots or None, turn_key=tkey, spool_dir=eff_spool_dir,
                turn_correlation=tc, hook_duration_ms=round((time.perf_counter() - t0) * 1000.0, 3))
            spool_resp = harness_adapter.format_post_tool_spool_response(harness, spool_dec)
        elif ev == "PostToolBatch":
            spool_receipts.persist_spool_delivery_verification(payload, harness=harness, session_id=sess_id, workspace_root=_clean_cwd(payload.get("cwd")), workspace_roots=ws_roots or None, spool_dir=eff_spool_dir)

        batch_items = _batch_items(payload) if ev == "PostToolBatch" else []
        items = batch_items if ev == "PostToolBatch" else ([payload] if ev in ("PostToolUse", "PostToolUseFailure") else [])
        raw_s = payload.get("stepIdx")
        step_hint = raw_s if isinstance(raw_s, int) and not isinstance(raw_s, bool) and raw_s > 0 else max(1, int(snap.get("auto_step_seq") or 0))
        ctx = _PostCtx(harness, sess_id, outcomes_sess_id, sdir, sp, sh_path, out_p, ws_roots, step_hint,
                       thrash_mode=str((cfg.get("optimizers") or {}).get("hook_thrash_guidance") or "active"))
        has_pending_cli, mut_paths, had_mutation = bool(snap.get("pending_cli_rewrites")), [], False
        for item in items:
            m_ok, m_res = _process_post_item(ctx, item, ev, eff_spool_dir, has_pending_cli=has_pending_cli)
            if m_ok: had_mutation = True; mut_paths.extend(m_res)
        mut_paths = list(dict.fromkeys(mut_paths))

        trims = _apply_read_confirmation(ctx, payload, cfg, eff_event=ev)
        reg_win = max(1, int(cfg.get("regret_window_steps") or 2))
        if spool_meta is not None and out_mode == "active":
            step_idx, mod = _advance_spool_step_and_model(ctx, payload, call_id=cid)
            record_telemetry_event(harness, "outputs_spooled", int(spool_meta["total_bytes"]), int(spool_meta["saved_bytes"]), stats_path=sp, event_id=cid or None)
            dispatch_direct_outcome(record_direct_outcome, harness, mod, "output_spool", "applied", out_p, session_id=outcomes_sess_id, step_idx=step_idx, call_id=cid or None)
            open_outcome_window(harness, mod, "output_spool", outcomes_sess_id, f"spool:{spool_meta['spool_id']}", step_idx, regret_window_steps=reg_win,
                                ledger_path=out_p, meta={"cmd_sig": str(spool_meta.get("cmd_sig") or ""), "total_lines": int(spool_meta.get("total_lines") or 0), "saved_bytes": int(spool_meta.get("saved_bytes") or 0), "call_id": cid})
        elif spool_meta is not None and out_mode == "shadow":
            telemetry.record_shadow_spool(harness, spool_meta, state_dir=sd_str, shadow_path=sh_path)
        for mod_rt, canon_rt, p_step, spans in trims:
            open_outcome_window(harness, mod_rt, "range_trim", outcomes_sess_id, canon_rt, p_step, regret_window_steps=reg_win, ledger_path=out_p,
                                meta={"trimmed_start": spans[0][0], "trimmed_end": spans[0][1], **({"trimmed_spans": [[s, e] for s, e in spans]} if len(spans) > 1 else {})})
        if had_mutation: reconcile_mutation_windows(outcomes_sess_id, mut_paths, ledger_path=out_p)
        thrash_hint = _apply_hook_thrash(ctx, payload, call, had_mutation=had_mutation, is_failure_event=(ev == "PostToolUseFailure"))
        if any(isinstance(p, dict) and p.get("enabled", True) for p in (cfg.get("policy_packs") or ())):
            for h_item in (batch_items if ev == "PostToolBatch" else [payload]): _run_post_hook_for_item(harness, h_item, cfg, sdir, is_failure=(ev == "PostToolUseFailure"))
        return harness_adapter.attach_post_tool_hint(harness, spool_resp, thrash_hint, raw_output=(call.output if call is not None else None), event_name=ev)
    except Exception as exc:  # noqa: BLE001 - hook must never fail tool execution
        _warn_hook_error(exc, "post_tool_use")
        return {}

def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: read PostToolUse/PostToolBatch JSON from stdin, emit JSON response and exit 0."""
    res: dict[str, Any] = {}
    try:
        parser = argparse.ArgumentParser(add_help=False)
        for flag, default in (("--harness", None), ("--event", None), ("--state-dir", None)): parser.add_argument(flag, default=default)
        args, _ = parser.parse_known_args(argv)
        if (raw := sys.stdin.read()).strip() and isinstance((pl := json.loads(raw)), dict):
            eff_h = args.harness or harness_adapter.detect_harness(pl, cli_harness=args.harness)
            res = handle_post_tool_use(eff_h, pl, state_dir=args.state_dir, event_name=args.event)
    except (Exception, SystemExit) as exc:  # noqa: BLE001 - hook must never fail tool execution
        _warn_hook_error(exc, "post_tool_use_main")
    return state_store.emit_json_and_sanitize_stdio(res or {})

if __name__ == "__main__":
    raise SystemExit(main())
