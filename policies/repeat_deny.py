"""Session-scoped escalation of repeated policy-pack denies (fail-open, message-only)."""
from __future__ import annotations

import hashlib, json, os, re, time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Collection, Mapping, Sequence

from core.platform_io import resolve_path_with_roots, warn, write_json_atomic
from core.shell_lexer import extract_shell_write_targets
from policies.api import PolicyContext, PolicyDecision

__all__ = [
    "REPEAT_DENY_NOTE",
    "REPEAT_DENY_WINDOW_S",
    "SHELL_EDIT_GUARD_VALID_MODES",
    "escalate_repeat_deny",
    "evaluate_shell_edit_guard",
    "is_ignored_repo_path",
    "is_shell_edit_bypass_target",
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


def _path_variants(path_str: str) -> tuple[str, ...]:
    norm = path_str.replace("\\", "/")
    nc = os.path.normcase(path_str)
    variants = [path_str, norm, nc, nc.replace("\\", "/")]
    try:
        rp = os.path.realpath(path_str)
        rp_nc = os.path.normcase(rp)
        variants.extend((rp, rp.replace("\\", "/"), rp_nc, rp_nc.replace("\\", "/")))
    except OSError:
        pass
    return tuple(dict.fromkeys(v for v in variants if v))


def _snapshot_paths_for_keys(snapshot: Any, keys: Sequence[str], cwd: str | None, ws_roots: Sequence[str]) -> set[str]:
    if not isinstance(snapshot, Mapping):
        return set()
    known: set[str] = set()
    for key in keys:
        raw = snapshot.get(key)
        items = list(raw.keys()) if isinstance(raw, Mapping) else (list(raw) if isinstance(raw, (list, tuple, set, frozenset)) else [])
        for item in items:
            raw_path = item.get("path") or item.get("file_path") if isinstance(item, Mapping) else item
            if isinstance(raw_path, str) and raw_path.strip():
                known.update(_path_variants(resolve_path_with_roots(raw_path.strip(), cwd, ws_roots)))
    return known


_IGNORED_REPO_SEGMENTS: frozenset[str] = frozenset({
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".nox",
    ".cache", "dist", "build", "target", ".next", ".nuxt",
    ".superpowers", ".worktrees", "htmlcov", ".coverage",
    ".parcel-cache", ".turbo", ".svelte-kit",
})
_IGNORE_FILE_MAX_BYTES = 65536
_IGNORE_LINE_MAX_CHARS = 512


@dataclass(frozen=True)
class _IgnoreRule:
    negated: bool
    dir_only: bool
    anchored: bool
    regex: re.Pattern[str]


IS_WINDOWS: bool = os.name == "nt"


def _norm_seg(seg: str) -> str:
    return seg.lower() if IS_WINDOWS else seg


def _has_git_segment(abs_path: str) -> bool:
    cur = abs_path
    while cur:
        if _norm_seg(os.path.basename(cur)) == ".git":
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _find_git_repo_root(path_str: str) -> tuple[str | None, list[str]]:
    if not path_str:
        return None, []
    try:
        abs_path = os.path.abspath(path_str)
        base_name = os.path.basename(abs_path)
        if not base_name or _norm_seg(base_name) == ".git":
            return None, []
        cur = os.path.dirname(abs_path)
        dir_segments: list[str] = []
        while cur:
            seg = os.path.basename(cur)
            if _norm_seg(seg) == ".git":
                return None, []
            if os.path.exists(os.path.join(cur, ".git")):
                return cur, [*reversed(dir_segments), base_name]
            if seg:
                dir_segments.append(seg)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    except OSError:
        return None, []
    return None, []


def _strip_unescaped_trailing_spaces(line: str) -> str:
    end = len(line)
    while end > 0 and line[end - 1] == " ":
        bs = 0
        k = end - 2
        while k >= 0 and line[k] == "\\":
            bs += 1
            k -= 1
        if bs % 2 == 1:
            break
        end -= 1
    return line[:end]


def _compile_char_class(pattern: str, start: int) -> tuple[str, int]:
    n = len(pattern)
    j = start + 1
    if j < n and pattern[j] in ("!", "^"):
        j += 1
    if j < n and pattern[j] == "]":
        j += 1
    while j < n and pattern[j] != "]":
        j += 2 if pattern[j] == "\\" and j + 1 < n else 1
    if j >= n:
        return re.escape("["), start + 1
    body = pattern[start + 1 : j]
    neg = body.startswith(("!", "^"))
    inner = re.sub(r"(?<!\\)\[", r"\[", body[1:] if neg else body)
    return (f"(?!/)[^{inner}]" if neg else f"(?!/)[{inner}]"), j + 1


def _compile_gitignore_glob(pattern: str) -> re.Pattern[str]:
    flags = re.IGNORECASE if IS_WINDOWS else 0
    if pattern == "**":
        return re.compile(r"^.+$", flags)
    out: list[str] = ["^"]
    i, n = 0, len(pattern)
    while i < n:
        if i == 0 and pattern.startswith("**/"):
            while pattern[i : i + 3] == "**/":
                i += 3
            out.append("(?:[^/]+/)*")
            continue
        if pattern[i : i + 4] == "/**/":
            out.append("/")
            i += 1
            while pattern[i : i + 3] == "**/":
                i += 3
            out.append("(?:[^/]+/)*")
            continue
        if pattern[i:] == "/**":
            out.append("/.+")
            break
        ch = pattern[i]
        if ch == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        elif ch == "*":
            while i < n and pattern[i] == "*":
                i += 1
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            cls_re, i = _compile_char_class(pattern, i)
            out.append(cls_re)
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out), flags)


def _compile_gitignore_rule(raw_line: str) -> _IgnoreRule | None:
    if not raw_line or len(raw_line) > _IGNORE_LINE_MAX_CHARS:
        return None
    line = _strip_unescaped_trailing_spaces(raw_line)
    if not line or line.startswith("#"):
        return None
    negated = line.startswith("!")
    if negated:
        line = line[1:]
    if not line:
        return None
    dir_only = line.endswith("/")
    if dir_only:
        line = line.rstrip("/")
    if not line:
        return None
    anchored = "/" in line
    if line.startswith("/"):
        line = line.lstrip("/")
    if not line:
        return None
    try:
        regex = _compile_gitignore_glob(line)
    except re.error:
        return None
    return _IgnoreRule(negated=negated, dir_only=dir_only, anchored=anchored, regex=regex)


def _load_ignore_rules(ignore_path: str) -> tuple[_IgnoreRule, ...]:
    try:
        if not os.path.isfile(ignore_path) or os.path.getsize(ignore_path) > _IGNORE_FILE_MAX_BYTES:
            return ()
        with open(ignore_path, encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read(_IGNORE_FILE_MAX_BYTES)
    except OSError:
        return ()
    return tuple(rule for raw in raw_text.splitlines() if (rule := _compile_gitignore_rule(raw)) is not None)


def _matches_repo_gitignore(repo_root: str, rel_parts: Sequence[str], is_target_dir: bool) -> bool:
    rules_by_depth: dict[int, tuple[_IgnoreRule, ...]] = {
        0: (
            *_load_ignore_rules(os.path.join(repo_root, ".git", "info", "exclude")),
            *_load_ignore_rules(os.path.join(repo_root, ".gitignore")),
        )
    }
    dir_cursor, ignored = repo_root, False
    for idx in range(len(rel_parts)):
        if idx > 0:
            dir_cursor = os.path.join(dir_cursor, rel_parts[idx - 1])
            rules_by_depth[idx] = _load_ignore_rules(os.path.join(dir_cursor, ".gitignore"))
        cand_is_dir = True if idx < len(rel_parts) - 1 else is_target_dir
        cand_parts = rel_parts[: idx + 1]
        base_name = cand_parts[-1]
        ignored = False
        for depth in range(idx + 1):
            rules = rules_by_depth.get(depth, ())
            if not rules:
                continue
            sub_path = "/".join(cand_parts[depth:])
            for rule in rules:
                if rule.dir_only and not cand_is_dir:
                    continue
                if rule.regex.match(sub_path if rule.anchored else base_name):
                    ignored = not rule.negated
        if ignored and idx < len(rel_parts) - 1:
            return True
    return ignored


def is_ignored_repo_path(path_str: str) -> bool:
    """Return True if `path_str` is inside `.git`, ignored segments, `.gitignore`, or `.git/info/exclude`."""
    if not isinstance(path_str, str) or not path_str.strip():
        return False
    try:
        abs_path = os.path.abspath(path_str)
        if _has_git_segment(abs_path):
            return True
        repo_root, rel_parts = _find_git_repo_root(abs_path)
        if repo_root is None or not rel_parts:
            return False
        if any(_norm_seg(seg) in _IGNORED_REPO_SEGMENTS for seg in rel_parts):
            return True
        return _matches_repo_gitignore(repo_root, rel_parts, os.path.isdir(abs_path))
    except OSError:
        return False


def _is_existing_git_repo_file(path_str: str) -> bool:
    try:
        if not os.path.isfile(path_str):
            return False
    except OSError:
        return False
    repo_root, _ = _find_git_repo_root(path_str)
    return repo_root is not None and not is_ignored_repo_path(path_str)


def _is_in_guard_scope(path_str: str, eff_roots: Sequence[str]) -> bool:
    if not eff_roots or _find_git_repo_root(path_str)[0] is not None:
        return True
    try:
        norm_tgt = os.path.normcase(os.path.realpath(path_str))
    except OSError:
        norm_tgt = os.path.normcase(os.path.abspath(path_str))
    for root in eff_roots:
        try:
            norm_root = os.path.normcase(os.path.realpath(root))
            if os.path.commonpath((norm_tgt, norm_root)) == norm_root:
                return True
        except (OSError, ValueError):
            continue
    return False


def is_shell_edit_bypass_target(
    path_str: str,
    tracked_paths: Collection[str],
    bypass_candidates: Collection[str],
    eff_roots: Sequence[str] = (),
    *,
    check_existing_repo_file: bool = False,
) -> bool:
    """Return True if writing `path_str` via shell inline/redirect constitutes an edit bypass."""
    variants = _path_variants(path_str)
    if any(v in bypass_candidates for v in variants):
        return True
    if is_ignored_repo_path(path_str):
        return False
    if any(v in tracked_paths for v in variants) and _is_in_guard_scope(path_str, eff_roots):
        return True
    return check_existing_repo_file and _is_existing_git_repo_file(path_str)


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
    eff_roots = ws_roots or ((ctx.cwd.strip(),) if isinstance(ctx.cwd, str) and ctx.cwd.strip() else ())
    inline_targets = [
        path for path, kind in extract_shell_write_targets(command_line, cwd=ctx.cwd, workspace_roots=ws_roots)
        if kind == "inline_or_redir"
    ]
    if not inline_targets:
        return None
    bypass_cands = _snapshot_paths_for_keys(ctx.session_state_snapshot, ("edit_bypass_candidates",), ctx.cwd, ws_roots)
    session_tracked = _snapshot_paths_for_keys(ctx.session_state_snapshot, ("tracked_files",), ctx.cwd, ws_roots)
    matched = [
        tgt for tgt in inline_targets
        if is_shell_edit_bypass_target(tgt, session_tracked, bypass_cands, eff_roots, check_existing_repo_file=True)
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
