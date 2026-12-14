"""Lossless standard CLI flag rewriting, leading prefix peeling, and full-git-output intent detection."""

from __future__ import annotations

from collections.abc import Sequence
import os
import re

from core.shell_lexer import (
    iter_unquoted,
    normalize_cmd_basename,
    token_spans,
    tokenize_shell_segment,
    unquoted_text,
)

_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PYTEST_SINGLE_CMD_RE = re.compile(
    r"^\s*(?:(?:poetry|uv|pipenv|pdm)\s+run\s+)?(?:(?:[\w./-]+/)?pytest|(?:[\w./-]+/)?python3?(?:\.\d+)?\s+-m\s+pytest)(?:\s+.*)?$"
)
_VITEST_SINGLE_CMD_RE = re.compile(r"^\s*(?:(?:npx|pnpm|yarn)\s+)?(?:[\w./-]+/)?vitest(?:\s+run)?(?:\s+.*)?$")
_GREP_EXCLUDED_DIRS = frozenset({".git", ".mypy_cache", ".pytest_cache", "__pycache__", "node_modules", "venv", ".venv", ".ruff_cache"})
_GREP_CACHE_EXCLUDE_FLAGS = "-I " + " ".join(f"--exclude-dir={d}" for d in sorted(_GREP_EXCLUDED_DIRS))
_GREP_FILE_EXCLUDE_FLAGS = " ".join(f"'--exclude={p}'" for p in ("*.min.js", "*.min.css", "*.map", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"))
_GREP_BIN_RE = re.compile(r"^((?:[\w./-]+/)?grep)\s+(.+)$", re.DOTALL)
_GREP_RECURSIVE_FLAG_RE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)")
_FIND_EXCLUDED_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv"})
_FIND_EXCLUDE_FLAGS = " ".join(f"-not -path '*/{d}/*'" for d in (".git", "node_modules", "__pycache__", ".venv"))
_FIND_UNSAFE_TOKS = frozenset({
    "-o", "-or", "-prune", "-not", "!", "(", ")", "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls", "-quit", "-help", "--help",
})
_GIT_VALUE_GLOBAL_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree"})
_GIT_GLOBAL_PREFIX_FLAGS = ("-C", "-c", "--git-dir=", "--work-tree=")
_GIT_DIFF_ALLOWED_FLAGS = frozenset({
    "--cached", "--staged", "--no-color", "--no-ext-diff", "-w", "-b", "--ignore-all-space", "--ignore-space-change", "--relative",
})
_GIT_LOG_ALLOWED_FLAGS = frozenset({
    "--oneline", "--graph", "--decorate", "--all", "--branches", "--tags", "--remotes",
    "--first-parent", "--merges", "--no-merges", "--reverse", "--abbrev-commit",
})
_GIT_LOG_ALLOWED_PREFIXES = ("--author=", "--since=", "--until=", "--after=", "--before=", "--grep=")
_GIT_LOG_LIMIT_RE = re.compile(r"(?:-n\d+|--max-count=\d+|-\d+)")
_FULL_GIT_OUTPUT_RE = re.compile(
    r"(?:\b(?:full|entire|complete|raw|untruncated)\s+(?:git\s+)?(?:diff|patch|log|commit\s+log|commit\s+history)\b"
    r"|\bshow\s+(?:the\s+)?(?:full\s+)?patch\b"
    r"|\b(?:without|no|bez)\s+--(?:stat|oneline)\b"
    r"|\b(?:pe[łl]n(?:y|a|ego|ą)|ca[łl](?:y|ego|a|ą))\s+(?:git\s+)?(?:diff\w*|log\w*|patch\w*|histori\w*)\b"
    r"|\bpoka[żz]\s+(?:ca[łl]y\s+|pe[łl]ny\s+)?patch\w*\b"
    r"|\bgit\s+(?:diff|log)\s+[^\n]*?(?:--patch\b|-p\b|--stat\b|--pretty\b|--format\b))",
    re.IGNORECASE,
)

__all__ = [
    "rewrite_standard_cli_flags",
    "split_leading_env_prefixes",
    "wants_full_git_output",
]


def wants_full_git_output(text: str | None) -> bool:
    """Return True when user prompt text explicitly asks for full git diff, patch, or log output."""
    return isinstance(text, str) and bool(text.strip()) and bool(_FULL_GIT_OUTPUT_RE.search(text))


def _has_unsafe_subst(segment: str) -> bool:
    quote, escaped = "", False
    n = len(segment)
    for idx, ch in enumerate(segment):
        if escaped:
            escaped = False
        elif ch == "\\" and quote != "'":
            escaped = True
        elif quote == "'":
            if ch == "'":
                quote = ""
        elif quote == '"':
            if ch == '"':
                quote = ""
            elif ch == "`" or (ch == "$" and idx + 1 < n and segment[idx + 1] == "("):
                return True
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "`" or (ch == "$" and idx + 1 < n and segment[idx + 1] == "("):
            return True
    return bool(quote)


def _split_one_leading_env_prefix(text: str) -> tuple[str, str] | None:
    seg, rest, sep_end = "", "", -1
    n = len(text)
    skip_to = -1
    for idx, ch in iter_unquoted(text):
        if idx < skip_to:
            continue
        if ch in ("(", ")", "|", "<", ">", "\n"):
            return None
        if ch == "&":
            if idx + 1 < n and text[idx + 1] == "&":
                seg, rest, sep_end = text[:idx], text[idx + 2 :], idx + 2
                break
            return None
        if ch == ";":
            seg, rest, sep_end = text[:idx], text[idx + 1 :], idx + 1
            break
        skip_to = -1
    if sep_end < 0 or not seg.strip() or _has_unsafe_subst(seg):
        return None
    ws_len = len(rest) - len(rest.lstrip(" \t"))
    tail = rest[ws_len:]
    if not tail.strip():
        return None
    toks = tokenize_shell_segment(seg, os_name=os.name)
    if not toks:
        return None
    is_cd = toks[0] == "cd" and (
        (len(toks) == 2 and not toks[1].startswith("-"))
        or (len(toks) == 3 and toks[1] in ("-L", "-P", "--") and not toks[2].startswith("-"))
    )
    is_export = toks[0] == "export" and len(toks) >= 2 and all(_ASSIGNMENT_RE.match(t) for t in toks[1:])
    if not (is_cd or is_export):
        return None
    return (text[: sep_end + ws_len], tail)


def split_leading_env_prefixes(command: str) -> tuple[str, str]:
    """Peel leading `cd <dir>` and simple `export VAR=VAL ...` segments joined by `&&` or `;`."""
    if not isinstance(command, str) or not command:
        return ("", command if isinstance(command, str) else "")
    parts: list[str] = []
    rem = command
    while (step := _split_one_leading_env_prefix(rem)) is not None:
        pfx, rem = step
        parts.append(pfx)
    return ("".join(parts), rem)


def _split_leading_env_prefix(stripped: str) -> tuple[str, str] | None:
    spans, idx = token_spans(stripped), 0
    while idx < len(spans) and ((_ASSIGNMENT_RE.match(spans[idx][2]) and not any(c in spans[idx][2] for c in ";|&<>()")) or normalize_cmd_basename(spans[idx][2]) == "env"):
        if normalize_cmd_basename(spans[idx][2]) != "env":
            idx += 1
            continue
        idx += 1
        while idx < len(spans) and spans[idx][2].startswith("-") and spans[idx][2] != "--":
            fl = spans[idx][2]
            if fl in ("-S", "--split-string") or fl.startswith("--split-string="):
                return None
            idx += 2 if fl in ("-u", "--unset", "-C", "--chdir") and idx + 1 < len(spans) else 1
        idx += 1 if idx < len(spans) and spans[idx][2] == "--" else 0
    return None if idx >= len(spans) else (stripped[: spans[idx][0]], stripped[spans[idx][0] :])


def _rewrite_grep_cmd(body: str) -> str | None:
    if not (m := _GREP_BIN_RE.match(body)):
        return None
    raw_args, unq = m.group(2), f" {unquoted_text(m.group(2))} "
    if not _GREP_RECURSIVE_FLAG_RE.search(unq) or "--exclude-dir" in unq or (tokens := tokenize_shell_segment(raw_args, os_name=os.name)) is None:
        return None
    if any(_GREP_EXCLUDED_DIRS.intersection(t.replace("\\", "/").split("/")) for t in [x for x in tokens if not x.startswith("-")][1:]):
        return None
    after_dd, add_file = False, True
    for tok in tokens:
        after_dd = after_dd or tok == "--"
        if (not after_dd and tok.startswith(("--exclude", "--include"))) or (base := os.path.basename(tok).lower()) in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock") or base.endswith((".min.js", ".min.css", ".map")):
            add_file = False
            break
    return f"{m.group(1)} {_GREP_CACHE_EXCLUDE_FLAGS}{' ' + _GREP_FILE_EXCLUDE_FLAGS if add_file else ''} {raw_args}"


def _rewrite_find_cmd(body: str, tokens: list[str]) -> str | None:
    if any(t in _FIND_UNSAFE_TOKS or t.startswith(("-path", "-wholename", "-ipath", "-iwholename", "-regex")) for t in tokens[1:]) or any(d in body for d in _FIND_EXCLUDED_DIRS):
        return None
    spans, idx = token_spans(body), 1
    while idx < len(spans) and spans[idx][2] in ("-H", "-L", "-P"):
        idx += 1
    while idx < len(spans) and not spans[idx][2].startswith("-"):
        if _FIND_EXCLUDED_DIRS.intersection(spans[idx][2].replace("\\", "/").split("/")):
            return None
        idx += 1
    return f"{body} {_FIND_EXCLUDE_FLAGS}" if idx >= len(spans) else f"{body[:spans[idx][0]]}{_FIND_EXCLUDE_FLAGS} {body[spans[idx][0]:]}"


def _has_opt(tokens: Sequence[str], exact: tuple[str, ...], prefixes: tuple[str, ...] = ()) -> bool:
    return any(t in exact or (prefixes and t.startswith(prefixes)) for t in tokens)


def _git_subcommand_index(tokens: Sequence[str]) -> int | None:
    i, n = 1, len(tokens)
    while i < n and tokens[i].startswith("-"):
        tok = tokens[i]
        if tok in _GIT_VALUE_GLOBAL_FLAGS:
            if i + 1 >= n:
                return None
            i += 2
        elif tok == "--no-pager" or tok.startswith(_GIT_GLOBAL_PREFIX_FLAGS):
            i += 1
        else:
            return None
    return i if i < n else None


def _inject_git_flags(body: str, dd_pos: int, flags: str) -> str:
    return f"{body} {flags}" if dd_pos < 0 else f"{body[:dd_pos]}{flags} {body[dd_pos:]}"


def _rewrite_git_cmd(body: str, tokens: list[str], *, preserve_full_git_output: bool) -> str | None:
    if (sub_idx := _git_subcommand_index(tokens)) is None:
        return None
    sub, rest = tokens[sub_idx], tokens[sub_idx + 1 :]
    if sub == "status":
        return None if ("--" in tokens or any(t.startswith("-") for t in rest)) else f"{body} -sb"
    if sub not in ("diff", "log") or preserve_full_git_output:
        return None
    spans = token_spans(body)
    dd_idx = next((k for k in range(sub_idx + 1, len(tokens)) if tokens[k] == "--"), None)
    if dd_idx is not None:
        if len(spans) != len(tokens) or body[spans[dd_idx][0] : spans[dd_idx][1]] != "--":
            return None
        pre_dd, dd_pos = tokens[sub_idx + 1 : dd_idx], spans[dd_idx][0]
    else:
        pre_dd, dd_pos = rest, -1
    if sub == "diff":
        if any(t.startswith("-") and t not in _GIT_DIFF_ALLOWED_FLAGS for t in pre_dd):
            return None
        return _inject_git_flags(body, dd_pos, "--stat")
    has_oneline, has_limit, j = False, False, 0
    while j < len(pre_dd):
        tok = pre_dd[j]
        if tok == "--oneline":
            has_oneline = True
            j += 1
        elif tok in ("-n", "--max-count"):
            if j + 1 >= len(pre_dd) or not pre_dd[j + 1].isdigit():
                return None
            has_limit = True
            j += 2
        elif _GIT_LOG_LIMIT_RE.fullmatch(tok):
            has_limit = True
            j += 1
        elif tok in _GIT_LOG_ALLOWED_FLAGS or tok.startswith(_GIT_LOG_ALLOWED_PREFIXES):
            j += 1
        elif tok.startswith("-"):
            return None
        else:
            j += 1
    add_parts = ([] if has_oneline else ["--oneline"]) + ([] if has_limit else ["-n 20"])
    return _inject_git_flags(body, dd_pos, " ".join(add_parts)) if add_parts else None


def rewrite_standard_cli_flags(
    command_line: str,
    *,
    include_scope_filters: bool = False,
    preserve_full_git_output: bool = False,
) -> str | None:
    """Append lossless output-trimming flags to single-statement CLI commands when safe."""
    if not isinstance(command_line, str) or not command_line.strip():
        return None
    cd_prefix, remainder = split_leading_env_prefixes(command_line.strip())
    stripped = remainder.strip()
    if not stripped or any(op in stripped for op in ("\n", "`", "$(")) or any(op in unquoted_text(stripped) for op in (";", "&&", "||", "|", "&", ">", "<")):
        return None
    if (split_env := _split_leading_env_prefix(stripped)) is None:
        return None
    env_prefix, body = split_env
    if not (tokens := tokenize_shell_segment(body, os_name=os.name)):
        return None
    pfx = f"{cd_prefix}{env_prefix}"
    if include_scope_filters and (grep_rw := _rewrite_grep_cmd(body)) is not None:
        return f"{pfx}{grep_rw}"
    b0, suffix = normalize_cmd_basename(tokens[0]), ""
    if b0 == "git":
        return f"{pfx}{rw}" if (rw := _rewrite_git_cmd(body, tokens, preserve_full_git_output=preserve_full_git_output)) else None
    if "--" in tokens:
        return None
    if include_scope_filters and b0 == "find":
        return f"{pfx}{rw}" if (rw := _rewrite_find_cmd(body, tokens)) else None
    if _PYTEST_SINGLE_CMD_RE.match(body) and not _has_opt(tokens, ("--quiet", "--verbose"), ("--tb", "--verbosity")) and not any(re.fullmatch(r"-[a-zA-Z]*[qv][a-zA-Z]*", t) for t in tokens):
        suffix = "-q --tb=short --no-header"
    elif b0 == "cargo" and tokens[1:2] in (["test"], ["build"], ["check"], ["clippy"]) and not _has_opt(tokens[2:], ("--quiet", "--verbose", "--nocapture", "-h", "--help"), ("--message-format",)) and not any(re.fullmatch(r"-[qv]+", t) for t in tokens[2:]):
        suffix = "-q"
    elif _VITEST_SINGLE_CMD_RE.match(body) and not re.search(r"(?:^|\s)(?:--silent|--reporter)(?:\s|$|=)", body) and not _has_opt(tokens[1:], ("-h", "--help")):
        suffix = "--reporter=dot"
    elif include_scope_filters and b0 == "tree" and not _has_opt(tokens[1:], ("--gitignore", "-h", "--help", "--version"), ("-I",)) and not any(_FIND_EXCLUDED_DIRS.intersection(t.replace("\\", "/").split("/")) for t in tokens[1:] if not t.startswith("-")):
        suffix = "-I '.git|node_modules|__pycache__|.venv'"
    elif (pip_off := 4 if b0.startswith("python") and tokens[1:4] == ["-m", "pip", "install"] else (3 if b0 == "uv" and tokens[1:3] == ["pip", "install"] else (2 if b0 in ("pip", "pip3") and tokens[1:2] == ["install"] else -1))) >= 0 and len(tokens) > pip_off and not _has_opt(tokens[pip_off:], ("--quiet", "--verbose", "--dry-run", "-h", "--help")) and not any(re.fullmatch(r"-[qv]+", t) for t in tokens[pip_off:]):
        suffix = "-q"
    elif b0 == "npm" and tokens[1:2] in (["install"], ["ci"]) and not _has_opt(tokens[2:], ("--no-fund", "--fund", "--silent", "-s", "--json", "-h", "--help"), ("--loglevel",)):
        suffix = "--no-fund"
    elif (r_idx := 2 if b0 in ("uv", "poetry", "pdm", "pipenv") and tokens[1:2] == ["run"] and len(tokens) > 2 and normalize_cmd_basename(tokens[2]) == "ruff" else (0 if b0 == "ruff" else -1)) >= 0 and tokens[r_idx + 1 : r_idx + 2] == ["check"] and not _has_opt(tokens[r_idx + 2 :], ("--output-format", "-q", "--quiet", "-s", "--silent", "-v", "--verbose", "--diff", "--show-files", "-h", "--help"), ("--output-format=",)):
        suffix = "--output-format concise"
    elif (b0 == "tsc" or (b0 in ("npx", "bunx") and tokens[1:2] == ["tsc"]) or (b0 == "pnpm" and (tokens[1:2] == ["tsc"] or tokens[1:3] == ["exec", "tsc"]))) and not _has_opt(tokens[1:], ("--pretty", "-h", "--help", "-v", "--version", "--showConfig", "--listFilesOnly"), ("--pretty=",)):
        suffix = "--pretty false"
    return f"{pfx}{body} {suffix}" if suffix else None
