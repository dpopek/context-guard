"""Session-scoped escalation of repeated policy-pack denies (fail-open, message-only)."""
from __future__ import annotations

import hashlib, json, os, re, time
from pathlib import Path
from typing import Any, Mapping, Sequence

from core.platform_io import resolve_path_with_roots, warn, write_json_atomic
from core.shell_lexer import extract_shell_write_targets
from policies.api import PolicyContext, PolicyDecision

__all__ = [
    "REPEAT_DENY_NOTE",
    "REPEAT_DENY_WINDOW_S",
    "SHELL_EDIT_GUARD_VALID_MODES",
    "escalate_repeat_deny",
    "evaluate_shell_edit_guard",
]

SHELL_EDIT_GUARD_VALID_MODES: frozenset[str] = frozenset({"off", "shadow", "warn", "active", "block"})

_STATE_FILE = "policy_deny_last.json"
REPEAT_DENY_WINDOW_S = 600.0
REPEAT_DENY_NOTE = (" REPEATED BLOCK: this rule already blocked your previous attempt. Stop retrying or working around it;"
                    " this action is outside the agent's scope. Report to the operator and continue with other work.")


def escalate_repeat_deny(reason: str, pack_id: str, call_id: str, state_dir_path: Path | None, *, now_ts: float | None = None) -> str:
    """Append REPEAT_DENY_NOTE when the same pack rule blocks a new call within the window; never changes the decision.

    Fail-open: any error returns `reason` unchanged. State is unlocked (message-only), so concurrent calls may race.
    """
    if state_dir_path is None:
        return reason
    try:
        return _escalate(reason, pack_id, call_id, Path(state_dir_path), time.time() if now_ts is None else float(now_ts))
    except Exception as exc:  # e.g. RecursionError on a hostile state file
        warn(f"repeat-deny escalation skipped: {type(exc).__name__}")
        return reason


def _escalate(reason: str, pack_id: str, call_id: str, state_dir_path: Path, now: float) -> str:
    sig = hashlib.sha256(f"{pack_id}\0{re.sub(r'`[^`]*`', '', reason)}".encode("utf-8", "replace")).hexdigest()[:16]
    target = state_dir_path / _STATE_FILE
    try:
        raw = json.loads(target.read_text(encoding="utf-8")) if target.is_file() else {}
    except (OSError, ValueError):
        raw = {}
    prev = raw if isinstance(raw, dict) else {}
    same_rule = prev.get("sig") == sig
    if same_rule and call_id and prev.get("call_id") == call_id:  # same call_id evaluated again
        return reason + REPEAT_DENY_NOTE if prev.get("escalated") is True else reason
    prev_ts = prev.get("ts")
    repeat = same_rule and isinstance(prev_ts, (int, float)) and 0 <= now - float(prev_ts) <= REPEAT_DENY_WINDOW_S
    try:
        write_json_atomic(target, {"sig": sig, "call_id": call_id, "ts": now, "escalated": repeat})
    except OSError as exc:
        warn(f"repeat-deny state not saved: {type(exc).__name__}")
    return reason + REPEAT_DENY_NOTE if repeat else reason


def _extract_guard_command(ctx: PolicyContext) -> str:
    keys = ("CommandLine", "command_line", "command", "cmd")
    candidates: list[Any] = [ctx.raw_command]
    for mapping in (ctx.canonical_args, ctx.tool_input):
        if isinstance(mapping, Mapping):
            candidates.extend(mapping.get(k) for k in keys)
    for item in candidates:
        if isinstance(item, str) and item.strip():
            return item
    return ""


def _guard_workspace_roots(ctx: PolicyContext) -> tuple[str, ...]:
    roots: list[str] = []
    for mapping in (ctx.session_state_snapshot, ctx.settings):
        if not isinstance(mapping, Mapping):
            continue
        raw_roots = mapping.get("workspace_roots")
        if isinstance(raw_roots, (list, tuple, set)):
            roots.extend(r.strip() for r in raw_roots if isinstance(r, str) and r.strip())
        single = mapping.get("workspace_root")
        if isinstance(single, str) and single.strip():
            roots.append(single.strip())
    return tuple(dict.fromkeys(roots))


def _snapshot_candidate_paths(snapshot: Any, cwd: str | None, ws_roots: Sequence[str]) -> set[str]:
    if not isinstance(snapshot, Mapping):
        return set()
    known: set[str] = set()
    for key in ("tracked_files", "edit_bypass_candidates"):
        raw = snapshot.get(key)
        items = list(raw.keys()) if isinstance(raw, Mapping) else (list(raw) if isinstance(raw, (list, tuple, set, frozenset)) else [])
        for item in items:
            raw_path = item.get("path") or item.get("file_path") if isinstance(item, Mapping) else item
            if isinstance(raw_path, str) and raw_path.strip():
                resolved = resolve_path_with_roots(raw_path.strip(), cwd, ws_roots)
                known.add(resolved)
                known.add(resolved.replace("\\", "/"))
    return known


_IGNORED_REPO_SEGMENTS: frozenset[str] = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox",
    ".cache", "dist", "build", "target", ".next", ".nuxt",
})


def _is_existing_git_repo_file(path_str: str) -> bool:
    try:
        if not os.path.isfile(path_str):
            return False
        abs_path = os.path.abspath(path_str)
        if os.path.basename(abs_path) == ".git":
            return False
        cur = os.path.dirname(abs_path)
        segments: list[str] = []
        while cur:
            base = os.path.basename(cur)
            if base == ".git":
                return False
            if os.path.exists(os.path.join(cur, ".git")):
                return not any(seg in _IGNORED_REPO_SEGMENTS for seg in segments)
            segments.append(base)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    except OSError:
        return False
    return False


def evaluate_shell_edit_guard(ctx: PolicyContext, mode: str) -> PolicyDecision | None:
    """Guard against inline/redirect shell writes targeting tracked or repository-existing files."""
    clean_mode = str(mode or "off").strip().lower()
    if clean_mode in ("", "off") or clean_mode not in SHELL_EDIT_GUARD_VALID_MODES:
        return None
    if ctx.canonical_tool != "run_command":
        return None
    command_line = _extract_guard_command(ctx)
    if not command_line or "# overwrite-ok" in command_line:
        return None
    ws_roots = _guard_workspace_roots(ctx)
    inline_targets = [
        path for path, kind in extract_shell_write_targets(command_line, cwd=ctx.cwd, workspace_roots=ws_roots)
        if kind == "inline_or_redir"
    ]
    if not inline_targets:
        return None
    known = _snapshot_candidate_paths(ctx.session_state_snapshot, ctx.cwd, ws_roots)
    matched = [
        tgt for tgt in inline_targets
        if tgt in known or tgt.replace("\\", "/") in known or _is_existing_git_repo_file(tgt)
    ]
    if not matched:
        return None
    sample = ", ".join(f"`{p}`" for p in matched[:3]) + (" ..." if len(matched) > 3 else "")
    reason = (
        f"Shell inline/redirection write targets tracked or existing repository file(s): {sample}. "
        "Perform an unbounded Read(file_path) without offset/limit, verify cwd, use native Edit/StrReplace/Write, "
        "or append `# overwrite-ok` if shell overwrite is intentional."
    )
    is_block = clean_mode in ("active", "block")
    return PolicyDecision(
        decision="deny" if is_block else "allow",
        reason=reason,
        metadata={
            "rule": "shell_edit_guard",
            "mode": clean_mode,
            "shadow_warning": not is_block,
            "targets": list(matched),
        },
    )
