"""Domain-agnostic PostToolUse state machine for commit/push hook-thrash detection."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from core.shell_lexer import (
    normalize_cmd_basename,
    split_shell_segments,
    strip_command_wrappers,
    tokenize_shell_segment,
)

__all__ = [
    "HOOK_THRASH_HINT",
    "HOOK_THRASH_MODES",
    "HOOK_THRASH_STATE_KEY",
    "HookThrashTransition",
    "MAX_THRASH_WINDOW_SECONDS",
    "MAX_THRASH_WINDOW_STEPS",
    "ShellThrashEvent",
    "advance_shell_thrash_state",
    "is_benign_git_noop",
    "is_gate_hook_command",
    "record_mutation_in_thrash_state",
]

HOOK_THRASH_STATE_KEY = "hook_thrash"
HOOK_THRASH_MODES: frozenset[str] = frozenset({"active", "telemetry_only", "off"})
MAX_THRASH_WINDOW_STEPS = 12
MAX_THRASH_WINDOW_SECONDS = 900.0
HOOK_THRASH_HINT = (
    "[context-guard] Repeated commit/push hook rejection after edits: "
    "fix the underlying defect or stop and escalate to the operator instead of working around the guard."
)

_BENIGN_GIT_NOOP_PHRASES: tuple[str, ...] = (
    "nothing to commit",
    "working tree clean",
    "no changes added to commit",
    "everything up-to-date",
)

_GIT_VALUE_GLOBAL_FLAGS: frozenset[str] = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--namespace",
        "--super-prefix",
        "--config-env",
        "--exec-path",
    }
)
_GIT_PREFIX_GLOBAL_FLAGS: tuple[str, ...] = (
    "-C",
    "-c",
    "--git-dir=",
    "--work-tree=",
    "--namespace=",
    "--super-prefix=",
    "--config-env=",
    "--exec-path=",
)
_GIT_BOOL_GLOBAL_FLAGS: frozenset[str] = frozenset(
    {
        "--no-pager",
        "-p",
        "--paginate",
        "--no-replace-objects",
        "--bare",
        "--no-optional-locks",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-lazy-fetch",
    }
)

_HOOK_RUNNERS: frozenset[str] = frozenset({"pre-commit", "lefthook", "husky"})
_READ_ONLY_RUNNER_ARGS: frozenset[str] = frozenset({"--version", "-V", "--help", "-h", "help", "version"})

_DIRECT_PKG_RUNNERS: dict[str, frozenset[str]] = {
    "npx": frozenset({"-p", "--package", "-c", "--call"}),
    "bunx": frozenset(),
    "uvx": frozenset({"-p", "--python", "--from", "--with", "--with-editable", "--with-requirements"}),
}
_SUBCMD_PKG_RUNNERS: dict[str, tuple[frozenset[str], frozenset[str], frozenset[str]]] = {
    # (pre_subcmd_value_flags, subcmds, post_subcmd_value_flags)
    "pnpm": (
        frozenset({"-C", "--dir", "--filter"}),
        frozenset({"dlx", "exec"}),
        frozenset({"--package", "-p"}),
    ),
    "yarn": (
        frozenset({"--cwd"}),
        frozenset({"dlx", "exec", "run"}),
        frozenset({"-p", "--package"}),
    ),
    "uv": (
        frozenset({"-C", "--directory", "--project"}),
        frozenset({"run"}),
        frozenset({"-p", "--python", "--with", "--with-editable", "--with-requirements"}),
    ),
    "poetry": (
        frozenset({"-C", "--directory"}),
        frozenset({"run"}),
        frozenset(),
    ),
}


@dataclass(frozen=True)
class ShellThrashEvent:
    """Normalized PostToolUse shell execution payload for hook-thrash tracking."""

    command: str
    outcome: str
    output: str | None = None
    mode: str = "active"
    step_hint: int = 1
    now_ts: float = 0.0


@dataclass(frozen=True)
class HookThrashTransition:
    """Result of advancing the PostToolUse hook-thrash state machine."""

    dirty: bool
    emit_detected: bool
    emit_resolved: bool
    bounces: int
    hint: str | None


def _skip_runner_flags(tokens: Sequence[str], start: int, value_flags: frozenset[str]) -> int:
    i, n = start, len(tokens)
    while i < n and tokens[i].startswith("-") and tokens[i] != "--":
        flag = tokens[i]
        i += 2 if flag in value_flags and i + 1 < n else 1
    if i < n and tokens[i] == "--":
        i += 1
    return i


def _strip_package_runner_prefix(tokens: Sequence[str]) -> list[str]:
    toks = list(tokens)
    for _ in range(4):
        if not toks:
            return toks
        cmd = normalize_cmd_basename(toks[0])
        if cmd in _DIRECT_PKG_RUNNERS:
            idx = _skip_runner_flags(toks, 1, _DIRECT_PKG_RUNNERS[cmd])
            toks = toks[idx:]
            continue
        if cmd in _SUBCMD_PKG_RUNNERS:
            pre_val_flags, subcmds, post_val_flags = _SUBCMD_PKG_RUNNERS[cmd]
            idx = _skip_runner_flags(toks, 1, pre_val_flags)
            if idx < len(toks) and toks[idx] in subcmds:
                idx = _skip_runner_flags(toks, idx + 1, post_val_flags)
                toks = toks[idx:]
                continue
            if cmd == "yarn" and idx < len(toks) and normalize_cmd_basename(toks[idx]) in _HOOK_RUNNERS:
                toks = toks[idx:]
                continue
        break
    return toks


def _git_subcommand_and_args(tokens: Sequence[str]) -> tuple[str, list[str]] | None:
    i, n = 1, len(tokens)
    while i < n:
        tok = tokens[i]
        if tok in _GIT_VALUE_GLOBAL_FLAGS:
            if i + 1 >= n:
                return None
            i += 2
        elif tok in _GIT_BOOL_GLOBAL_FLAGS or tok.startswith(_GIT_PREFIX_GLOBAL_FLAGS):
            i += 1
        elif tok.startswith("-"):
            return None
        else:
            return tok, list(tokens[i + 1 :])
    return None


def _is_git_gate_subcommand(sub: str, args: Sequence[str]) -> bool:
    flag_args = args[: args.index("--")] if "--" in args else args
    if sub == "commit":
        return "--dry-run" not in flag_args
    if sub == "push":
        return not any(
            tok == "--dry-run"
            or tok == "-n"
            or (tok.startswith("-") and not tok.startswith(("--", "-o")) and "n" in tok[1:])
            for tok in flag_args
        )
    return False


def is_gate_hook_command(command: str) -> bool:
    """Return True when any shell segment invokes a git commit/push or hook runner gate."""
    if not isinstance(command, str) or not command.strip():
        return False
    for seg in split_shell_segments(command, include_subshells=True):
        toks = tokenize_shell_segment(seg, fallback_split=True)
        toks = strip_command_wrappers(toks)
        toks = _strip_package_runner_prefix(toks)
        if not toks:
            continue
        cmd = normalize_cmd_basename(toks[0])
        if cmd == "git":
            parsed = _git_subcommand_and_args(toks)
            if parsed is not None and _is_git_gate_subcommand(parsed[0], parsed[1]):
                return True
        elif cmd in _HOOK_RUNNERS:
            rest = toks[1:]
            if not rest or rest[0] not in _READ_ONLY_RUNNER_ARGS:
                return True
    return False


def is_benign_git_noop(output: str | None) -> bool:
    """Return True when command output indicates a clean/no-op git state rather than hook failure."""
    if not isinstance(output, str) or not output:
        return False
    lowered = output.lower()
    return any(phrase in lowered for phrase in _BENIGN_GIT_NOOP_PHRASES)


def _read_active_window(
    state: dict[str, Any], *, step_hint: int, now_ts: float
) -> dict[str, Any] | None:
    raw = state.get(HOOK_THRASH_STATE_KEY)
    if not isinstance(raw, dict):
        return None
    bounces = raw.get("bounces")
    last_step = raw.get("last_step")
    last_ts = raw.get("last_ts")
    if isinstance(bounces, bool) or not isinstance(bounces, int) or bounces < 1:
        return None
    if isinstance(last_step, bool) or not isinstance(last_step, int):
        return None
    if isinstance(last_ts, bool) or not isinstance(last_ts, (int, float)):
        return None
    if step_hint < last_step:
        return None
    if step_hint - last_step > MAX_THRASH_WINDOW_STEPS:
        return None
    if (now_ts - float(last_ts)) > MAX_THRASH_WINDOW_SECONDS:
        return None
    return raw


def record_mutation_in_thrash_state(
    state: dict[str, Any], *, step_hint: int, now_ts: float
) -> bool:
    """Mark an active non-expired hook-thrash window as having an edit since the last reject."""
    entry = _read_active_window(state, step_hint=step_hint, now_ts=now_ts)
    if entry is None:
        return False
    if entry.get("edited_since_reject") is True:
        return False
    entry["edited_since_reject"] = True
    return True


def advance_shell_thrash_state(
    state: dict[str, Any],
    event: ShellThrashEvent,
) -> HookThrashTransition:
    """Advance hook-thrash state after a PostToolUse shell execution."""
    if (
        event.mode not in HOOK_THRASH_MODES
        or event.mode == "off"
        or not is_gate_hook_command(event.command)
    ):
        return HookThrashTransition(
            dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
        )

    active = _read_active_window(state, step_hint=event.step_hint, now_ts=event.now_ts)

    if event.outcome != "fail":
        if HOOK_THRASH_STATE_KEY not in state:
            return HookThrashTransition(
                dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
            )
        state.pop(HOOK_THRASH_STATE_KEY, None)
        resolved = active is not None and int(active["bounces"]) >= 2
        return HookThrashTransition(
            dirty=True, emit_detected=False, emit_resolved=resolved, bounces=0, hint=None
        )

    if is_benign_git_noop(event.output):
        return HookThrashTransition(
            dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
        )

    if active is None:
        state[HOOK_THRASH_STATE_KEY] = {
            "bounces": 1,
            "edited_since_reject": False,
            "last_step": int(event.step_hint),
            "last_ts": float(event.now_ts),
        }
        return HookThrashTransition(
            dirty=True, emit_detected=False, emit_resolved=False, bounces=1, hint=None
        )

    prev_bounces = max(1, int(active["bounces"]))
    if active.get("edited_since_reject") is not True:
        state[HOOK_THRASH_STATE_KEY] = {
            "bounces": prev_bounces,
            "edited_since_reject": False,
            "last_step": int(event.step_hint),
            "last_ts": float(event.now_ts),
        }
        return HookThrashTransition(
            dirty=True,
            emit_detected=False,
            emit_resolved=False,
            bounces=prev_bounces,
            hint=None,
        )

    new_bounces = prev_bounces + 1
    state[HOOK_THRASH_STATE_KEY] = {
        "bounces": new_bounces,
        "edited_since_reject": False,
        "last_step": int(event.step_hint),
        "last_ts": float(event.now_ts),
    }
    detected = new_bounces >= 2
    hint = HOOK_THRASH_HINT if (detected and event.mode == "active") else None
    return HookThrashTransition(
        dirty=True,
        emit_detected=detected,
        emit_resolved=False,
        bounces=new_bounces,
        hint=hint,
    )
