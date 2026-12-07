"""Canonical Layer 0 shell command preparation, segmentation, tokenization, and wrapper stripping."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import ntpath
import os
import re
import shlex
from typing import Any, Literal, overload

from core.platform_io import resolve_path_with_roots

_LEADING_CD_PREFIX_RE = re.compile(
    r"^(\s*cd\s+(?:\"[^\"]+\"|'[^']+'|[^;&|<>`\n]+?)\s*(?:&&|;)\s*)(.+)$",
    re.DOTALL,
)
_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||;|\|")
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")

DEFAULT_EXEC_WRAPPERS: frozenset[str] = frozenset(
    ("env", "command", "exec", "nohup", "time", "builtin")
)
SHELL_FAMILY_WRAPPERS: frozenset[str] = DEFAULT_EXEC_WRAPPERS | frozenset(
    ("sudo", "nice", "taskpolicy", "timeout", "npx")
)
_WRAPPERS_WITH_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset(("-u", "--unset", "-C", "--chdir", "-S", "--split-string")),
    "nice": frozenset(("-n", "--adjustment")),
    "taskpolicy": frozenset(("-c", "-d")),
    "sudo": frozenset(("-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U")),
    "timeout": frozenset(("-k", "--kill-after", "-s", "--signal")),
    "npx": frozenset(("-p", "--package", "-c", "--call")),
}

__all__ = [
    "DEFAULT_EXEC_WRAPPERS",
    "SHELL_FAMILY_WRAPPERS",
    "effective_cwd",
    "extract_shell_write_targets",
    "first_pipeline_segment",
    "first_segment_tokens",
    "first_statement",
    "is_sed_in_place",
    "iter_unquoted",
    "normalize_cmd_basename",
    "prepare_shell_lines",
    "resolve_shell_targets",
    "rewrite_standard_cli_flags",
    "split_leading_cd_prefix",
    "split_pipeline",
    "split_shell_segments",
    "split_unquoted_segments",
    "strip_command_wrappers",
    "tokenize_shell_segment",
    "unquoted_text",
]


def normalize_cmd_basename(token: str) -> str:
    """Return lowercase command basename with path prefixes and Windows suffixes stripped."""
    name = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if name.endswith(ext):
            return name[: -len(ext)]
    return name


def split_leading_cd_prefix(command: str) -> tuple[str, str]:
    """Split a leading `cd <dir> && ...` or `cd <dir>; ...` prefix from the remainder."""
    match = _LEADING_CD_PREFIX_RE.match(command)
    return (match.group(1), match.group(2)) if match else ("", command)


def iter_unquoted(text: str) -> Iterator[tuple[int, str]]:
    """Yield `(index, char)` for characters outside single/double quotes and backslash escapes."""
    quote, escaped = "", False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
        elif ch == "\\" and quote != "'":
            escaped = True
        elif quote:
            quote = "" if ch == quote else quote
        elif ch in ("'", '"'):
            quote = ch
        else:
            yield idx, ch


def unquoted_text(text: str) -> str:
    """Return characters in `text` that appear outside quotes and backslash escapes."""
    return "".join(ch for _, ch in iter_unquoted(text))


def first_statement(text: str) -> str:
    """Extract the first shell statement ending at `;`, newline, `||`, `&&`, or background `&`."""
    n = len(text)
    for idx, ch in iter_unquoted(text):
        if ch in (";", "\n") or (ch == "|" and idx + 1 < n and text[idx + 1] == "|"):
            return text[:idx]
        if ch == "&":
            prev = text[idx - 1] if idx > 0 else ""
            nxt = text[idx + 1] if idx + 1 < n else ""
            if nxt == "&" or (prev not in (">", "<", "|") and nxt != ">"):
                return text[:idx]
    return text


def split_pipeline(statement: str) -> list[str]:
    """Split one shell statement at unquoted `|` / `|&` pipeline operators."""
    parts: list[str] = []
    start = 0
    for idx, ch in iter_unquoted(statement):
        if ch == "|":
            parts.append(statement[start:idx])
            start = idx + (2 if idx + 1 < len(statement) and statement[idx + 1] == "&" else 1)
    parts.append(statement[start:])
    return parts


def first_pipeline_segment(text: str) -> str:
    """Return the first pipeline segment of the first statement in `text`."""
    return split_pipeline(first_statement(text))[0]


def prepare_shell_lines(command: str) -> str:
    """Turn unquoted newlines into `;` and drop whole-line `#` comments; raise ValueError on open quote."""
    out: list[str] = []
    quote = ""
    line_start = True
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 1
                out.append(command[i])
            elif ch == quote:
                quote = ""
        elif ch == "\\" and i + 1 < n:
            out.append(ch + command[i + 1])
            i += 1
            line_start = False
        elif ch == "\n":
            out.append(" ; ")
            line_start = True
        elif ch == "#" and line_start:
            end = command.find("\n", i)
            i = n if end == -1 else end - 1
        else:
            if ch in "'\"":
                quote = ch
            if not ch.isspace():
                line_start = False
            out.append(ch)
        i += 1
    if quote:
        raise ValueError("unbalanced quote")
    return "".join(out)


def split_unquoted_segments(prepared: str) -> list[str]:
    """Split a quote-balanced shell string at unquoted `;`, `|`, `&&`, and `||`."""
    segments, start, skip_to = [], 0, -1
    for i, ch in iter_unquoted(prepared):
        if i < skip_to:
            continue
        if prepared[i : i + 2] in ("&&", "||"):
            segments.append(prepared[start:i])
            start = skip_to = i + 2
        elif ch in (";", "|"):
            segments.append(prepared[start:i])
            start = skip_to = i + 1
    segments.append(prepared[start:])
    return [seg.strip() for seg in segments if seg.strip()]


def split_shell_segments(command: str, *, include_subshells: bool = False) -> list[str]:
    """Split `command` into non-empty stripped segments across chains, pipes, and optionally subshells."""
    if include_subshells:
        segs: list[str] = []
        start = 0
        for idx, ch in iter_unquoted(command):
            if ch in ";\n|&()":
                if (seg := command[start:idx].strip()):
                    segs.append(seg)
                start = idx + 1
        if (tail := command[start:].strip()):
            segs.append(tail)
        return segs
    try:
        return split_unquoted_segments(prepare_shell_lines(command))
    except ValueError:
        return [seg.strip() for seg in _SEGMENT_SPLIT_RE.split(command) if seg.strip()]


def _escape_windows_backslashes(text: str, eff_os: str) -> str:
    out: list[str] = []
    has_drive, tok_len, quote, i, n = False, 0, "", 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            out.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 1
                out.append(text[i])
            elif ch == quote:
                quote = ""
        elif ch in ("'", '"'):
            quote = ch
            out.append(ch)
        elif ch.isspace() or ch in "|&;()<>=":
            has_drive, tok_len = False, 0
            out.append(ch)
        elif ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "\\":
                out.append("\\\\\\\\" if eff_os == "nt" and tok_len == 0 else "\\\\")
            elif (has_drive or eff_os == "nt") and not nxt.isspace() and nxt not in "\"'|&;<>()$`":
                out.append("\\\\" + nxt)
            else:
                out.append("\\" + nxt)
            tok_len += 1
            i += 1
        else:
            if out and tok_len == 1 and ch == ":" and out[-1].isalpha():
                has_drive = True
            tok_len += 1
            out.append(ch)
        i += 1
    return "".join(out)


@overload
def tokenize_shell_segment(
    segment: str, *, fallback_split: Literal[True], os_name: str | None = None
) -> list[str]: ...


@overload
def tokenize_shell_segment(
    segment: str, *, fallback_split: Literal[False] = False, os_name: str | None = None
) -> list[str] | None: ...


@overload
def tokenize_shell_segment(
    segment: str, *, fallback_split: bool, os_name: str | None = None
) -> list[str] | None: ...


def tokenize_shell_segment(
    segment: str,
    *,
    fallback_split: bool = False,
    os_name: str | None = None,
) -> list[str] | None:
    """Tokenize one shell segment with Windows backslash tolerance; fallback or None on open quote."""
    eff_os = os.name if os_name is None else os_name
    prepared = _escape_windows_backslashes(segment, eff_os) if "\\" in segment else segment
    try:
        return shlex.split(prepared)
    except ValueError:
        return segment.split() if fallback_split else None


def strip_command_wrappers(
    tokens: Sequence[str],
    *,
    wrappers: frozenset[str] = DEFAULT_EXEC_WRAPPERS,
) -> list[str]:
    """Strip leading env assignments and execution wrappers (`env`, `nice`, `taskpolicy`, etc.)."""
    toks = list(tokens)
    i, n = 0, len(toks)
    while i < n:
        tok = toks[i]
        if _ASSIGNMENT_RE.match(tok):
            i += 1
            continue
        base = normalize_cmd_basename(tok)
        if base in wrappers:
            if base == "command" and i + 1 < n and toks[i + 1] in ("-v", "-V"):
                break
            val_flags = _WRAPPERS_WITH_VALUE_FLAGS.get(base, frozenset())
            i += 1
            while i < n and toks[i].startswith("-") and toks[i] != "--":
                flag = toks[i]
                i += 2 if flag in val_flags and i + 1 < n else 1
            if i < n and toks[i] == "--":
                i += 1
            if base == "timeout" and i < n and _DURATION_RE.match(toks[i]):
                i += 1
            continue
        break
    return toks[i:]


def first_segment_tokens(command: str, *, os_name: str | None = None) -> list[str]:
    """Tokenize the first meaningful segment of `command`, skipping a leading `cd` segment."""
    segments = [
        toks
        for seg in split_shell_segments(command)
        if (toks := tokenize_shell_segment(seg, fallback_split=True, os_name=os_name))
    ]
    if len(segments) > 1 and segments[0][:1] == ["cd"]:
        return segments[1]
    return segments[0] if segments else []


_SKIP_REDIR_TOKENS = frozenset({">", ">>", "1>", "1>>", "2>", "2>>", "&>", "&>>", "<", "<<", "<<-", "<<<", "0<", "0<<", "0<<<"})
_NON_FILE_TARGETS = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/zero", "nul", "NUL", "-"})
_PYTEST_SINGLE_CMD_RE = re.compile(r"^\s*(?:(?:poetry|uv|pipenv|pdm)\s+run\s+)?(?:(?:[\w./-]+/)?pytest|(?:[\w./-]+/)?python3?(?:\.\d+)?\s+-m\s+pytest)(?:\s+.*)?$")
_VITEST_SINGLE_CMD_RE = re.compile(r"^\s*(?:(?:npx|pnpm|yarn)\s+)?(?:[\w./-]+/)?vitest(?:\s+run)?(?:\s+.*)?$")
_GREP_EXCLUDED_DIRS = frozenset({".git", ".mypy_cache", ".pytest_cache", "__pycache__", "node_modules", "venv", ".venv", ".ruff_cache"})
_GREP_CACHE_EXCLUDE_FLAGS = "-I " + " ".join(f"--exclude-dir={d}" for d in sorted(_GREP_EXCLUDED_DIRS))
_GREP_FILE_EXCLUDE_FLAGS = " ".join(f"'--exclude={p}'" for p in ("*.min.js", "*.min.css", "*.map", "package-lock.json", "pnpm-lock.yaml", "yarn.lock"))
_GREP_BIN_RE = re.compile(r"^((?:[\w./-]+/)?grep)\s+(.+)$", re.DOTALL)
_GREP_RECURSIVE_FLAG_RE = re.compile(r"(?:^|\s)(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$)")
_FIND_EXCLUDED_DIRS = frozenset({".git", "node_modules", "__pycache__", ".venv"})
_FIND_EXCLUDE_FLAGS = " ".join(f"-not -path '*/{d}/*'" for d in (".git", "node_modules", "__pycache__", ".venv"))
_FIND_UNSAFE_TOKS = frozenset({"-o", "-or", "-prune", "-not", "!", "(", ")", "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls", "-quit", "-help", "--help"})
_WRITE_MODE_RE = re.compile(r"""(?:^|,)\s*(?:mode\s*=\s*)?['"][^'"]*(?:w|a|x|\+)[^'"]*['"]""")
_MODE_OPEN_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (re.compile(r"""\bopen\(\s*(['"])([^'"]+)\1\s*,([^)]*)\)""", re.DOTALL), re.compile(r"""\bPath\(\s*(['"])([^'"]+)\1\s*\)\s*\.\s*open\(([^)]*)\)""", re.DOTALL)),
    "ruby": (re.compile(r"""\bFile\.open\(\s*(['"])([^'"]+)\1\s*,([^)]*)\)""", re.DOTALL),),
}
_INLINE_WRITE_RES: dict[str, tuple[re.Pattern[str], ...]] = {
    "python": (re.compile(r"""\bPath\(\s*(['"])([^'"]+)\1\s*\)\s*\.\s*(?:write_text|write_bytes|unlink|replace|rename)\("""), re.compile(r"""\b(?:os\.(?:replace|rename)|shutil\.(?:copy|copy2|copyfile|move))\([^,]+,\s*(['"])([^'"]+)\1|\bos\.(?:remove|unlink)\(\s*(['"])([^'"]+)\3""", re.DOTALL)),
    "node": (re.compile(r"""\bfs\.(?:promises\.)?(?:(?:writeFile|appendFile|truncate|rm|unlink)(?:Sync)?|createWriteStream)\(\s*(['"])([^'"]+)\1|\bfs\.(?:promises\.)?(?:rename|copyFile)(?:Sync)?\([^,]+,\s*(['"])([^'"]+)\3""", re.DOTALL),),
    "php": (re.compile(r"""\b(?:file_put_contents|unlink)\(\s*(['"])([^'"]+)\1|\bfopen\(\s*(['"])([^'"]+)\3\s*,\s*['"][waxc+]|\b(?:rename|copy)\([^,]+,\s*(['"])([^'"]+)\5""", re.DOTALL),),
    "ruby": (re.compile(r"""\bFile\.(?:write|binwrite)\(\s*(['"])([^'"]+)\1""", re.DOTALL),),
    "perl": (re.compile(r"""\bopen\([^,]+,\s*(?:['"]>>?['"]\s*,\s*(['"])([^'"]+)\1|(['"])>>?\s*([^'"]+)\3)""", re.DOTALL),),
}
_POS_WRITE_KINDS = {"tee": ("inline_or_redir", frozenset()), "rm": ("cli_mutation", frozenset()), "unlink": ("cli_mutation", frozenset()), "touch": ("cli_mutation", frozenset({"-d", "-t", "-r"})), "truncate": ("cli_mutation", frozenset({"-s", "--size", "-r", "--reference"}))}


def effective_cwd(cd_prefix: str, cwd: str | None, *, os_mod: Any = os) -> str | None:
    """Resolve effective working directory after a leading `cd <dir> &&|;` prefix."""
    if not cd_prefix:
        return cwd
    head = cd_prefix.rstrip()
    head = head[:-2].strip() if head.endswith("&&") else (head[:-1].strip() if head.endswith(";") else head)
    tokens = tokenize_shell_segment(head, os_name=os_mod.name)
    raw_dir = next((t for t in tokens[1:] if not t.startswith("-")), "") if tokens and tokens[0] == "cd" else ""
    target_dir = os_mod.path.expanduser(raw_dir) if raw_dir else ""
    return cwd if not target_dir else (target_dir if (os_mod.path.isabs(target_dir) or not cwd) else os_mod.path.join(cwd, target_dir))


def resolve_shell_targets(tokens: Sequence[str], eff_cwd: str | None, *, os_mod: Any = os) -> list[str]:
    """Resolve existing file targets from tokenized shell operands, skipping redirections and flags."""
    out, seen, skip_next = [], set(), False
    for tok in tokens:
        if skip_next or tok in _SKIP_REDIR_TOKENS:
            skip_next = not skip_next and tok in _SKIP_REDIR_TOKENS
            continue
        if tok and not tok.startswith(("-", ">", "1>", "2>", "&>", "<", "0<")) and "\x00" not in tok:
            exp = os_mod.path.expanduser(tok)
            try:
                canon = os_mod.path.realpath(exp if (os_mod.path.isabs(exp) or not eff_cwd) else os_mod.path.join(eff_cwd, exp))
                if canon not in seen and os_mod.path.isfile(canon):
                    seen.add(canon)
                    out.append(canon)
            except (OSError, ValueError):
                pass
    return out


def _scan_sed_args(args: Sequence[str]) -> tuple[bool, list[str], list[str]]:
    in_place, had_ef, i, end_opts = False, False, 0, False
    scripts: list[str] = []
    files: list[str] = []
    while i < len(args):
        tok = args[i]
        if not end_opts and tok == "--":
            end_opts = True
        elif not end_opts and (tok == "--in-place" or tok.startswith("--in-place=")):
            in_place = True
        elif not end_opts and (tok.startswith(("--expression=", "--file=")) or (tok in ("-e", "--expression", "-f", "--file") and i + 1 < len(args))):
            had_ef = True
            if tok.startswith("--expression="):
                scripts.append(tok.split("=", 1)[1])
            elif tok in ("-e", "--expression", "-f", "--file"):
                scripts.append(args[i + 1]) if tok in ("-e", "--expression") else None
                i += 1
        elif not end_opts and tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            idx_e = min((k for k, c in enumerate(tok[1:]) if c in ("e", "f")), default=len(tok))
            in_place = in_place or any(c in ("i", "I") for c in tok[1 : 1 + idx_e])
            if idx_e < len(tok):
                had_ef = True
                if tok[-1] in ("e", "f") and i + 1 < len(args):
                    scripts.append(args[i + 1]) if tok[-1] == "e" else None
                    i += 1
            elif tok[-1] in ("i", "I") and i + 1 < len(args) and (args[i + 1] == "" or (args[i + 1].startswith(".") and len(args) - i > 3)):
                i += 1
        elif end_opts or not tok.startswith("--"):
            (scripts if not had_ef and not scripts else files).append(tok)
        i += 1
    return in_place, scripts, files


def is_sed_in_place(args: Sequence[str]) -> bool:
    """Return True if `sed` flags include `-i`, `-I`, or `--in-place`."""
    return _scan_sed_args(args)[0]


def _read_shell_word(text: str, i: int, stop: str = "") -> tuple[int, str]:
    quote, buf, n = "", [], len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n and text[i + 1] in ('"', "\\", "$", "`"):
                i += 1
                buf.append(text[i])
            elif ch == quote:
                quote = ""
            else:
                buf.append(ch)
        elif ch.isspace() or (stop and ch in stop):
            break
        elif ch in ("'", '"'):
            quote = ch
        else:
            win_sep = (os.name == "nt" or (len(buf) >= 2 and buf[0].isalpha() and buf[1] == ":")) and i + 1 < n and not text[i + 1].isspace() and text[i + 1] not in "\"'|&;<>()$`\\"
            i += 1 if ch == "\\" and i + 1 < n and not win_sep else 0
            buf.append(text[i])
        i += 1
    return i, "".join(buf)


def _token_spans(text: str) -> list[tuple[int, int, str]]:
    spans, i, n = [], 0, len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i < n:
            end, word = _read_shell_word(text, i)
            spans.append((i, end, word))
            i = end
    return spans


def _split_leading_env_prefix(stripped: str) -> tuple[str, str] | None:
    spans, idx = _token_spans(stripped), 0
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
    spans, idx = _token_spans(body), 1
    while idx < len(spans) and spans[idx][2] in ("-H", "-L", "-P"):
        idx += 1
    while idx < len(spans) and not spans[idx][2].startswith("-"):
        if _FIND_EXCLUDED_DIRS.intersection(spans[idx][2].replace("\\", "/").split("/")):
            return None
        idx += 1
    return f"{body} {_FIND_EXCLUDE_FLAGS}" if idx >= len(spans) else f"{body[:spans[idx][0]]}{_FIND_EXCLUDE_FLAGS} {body[spans[idx][0]:]}"


def _has_opt(tokens: Sequence[str], exact: tuple[str, ...], prefixes: tuple[str, ...] = ()) -> bool:
    return any(t in exact or (prefixes and t.startswith(prefixes)) for t in tokens)


def rewrite_standard_cli_flags(command_line: str, *, include_scope_filters: bool = False) -> str | None:
    """Append lossless output-trimming flags to single-statement CLI commands when safe."""
    if not isinstance(command_line, str) or not command_line.strip():
        return None
    cd_prefix, remainder = split_leading_cd_prefix(command_line.strip())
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
    if "--" in tokens:
        return None
    b0, suffix = normalize_cmd_basename(tokens[0]), ""
    if b0 == "git":
        i = 1
        while i + 1 < len(tokens) and tokens[i] == "-C":
            i += 2
        suffix = "-sb" if i == len(tokens) - 1 and tokens[i] == "status" else ""
    elif include_scope_filters and b0 == "find":
        return f"{pfx}{rw}" if (rw := _rewrite_find_cmd(body, tokens)) else None
    elif _PYTEST_SINGLE_CMD_RE.match(body) and not _has_opt(tokens, ("--quiet", "--verbose"), ("--tb", "--verbosity")) and not any(re.fullmatch(r"-[a-zA-Z]*[qv][a-zA-Z]*", t) for t in tokens):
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


def _strip_heredocs(command_line: str) -> tuple[str, list[str]]:
    out_parts: list[str] = []
    bodies: list[str] = []
    pending: list[tuple[str, bool, int]] = []
    quote, hd_re = "", re.compile(r"""<<(-?)\s*(\\?['"]?[A-Za-z_0-9.-]+['"]?)""")
    for line in command_line.splitlines(keepends=True):
        if pending:
            delim, strip_tabs, idx = pending[0]
            cmp_line = line.lstrip("\t") if strip_tabs else line
            if cmp_line.rstrip("\r\n") == delim:
                pending.pop(0)
            else:
                bodies[idx] += cmp_line if strip_tabs else line
            continue
        rewritten, copy_from, j, m = [], 0, 0, len(line)
        while j < m:
            ch = line[j]
            if quote or (ch == "\\" and j + 1 < m):
                step = 2 if (ch == "\\" and quote != "'" and j + 1 < m) else 1
                quote, j = ("" if (quote and step == 1 and ch == quote) else quote), j + step
            elif ch in ("'", '"'):
                quote, j = ch, j + 1
            elif line[j : j + 2] == "<<" and line[j : j + 3] != "<<<" and (hm := hd_re.match(line, j)):
                raw_d = hm.group(2).lstrip("\\")
                pending.append((raw_d[1:-1] if len(raw_d) >= 2 and raw_d[0] == raw_d[-1] and raw_d[0] in ("'", '"') else raw_d, hm.group(1) == "-", len(bodies)))
                bodies.append("")
                rewritten.append(f"{line[copy_from:j]}<<__CG_HD_{len(bodies) - 1}__")
                copy_from = j = hm.end()
            else:
                j += 1
        out_parts.append("".join(rewritten) + line[copy_from:])
    return "".join(out_parts), bodies


def _split_top_level_chains(text: str) -> list[tuple[str, str]]:
    items, start, depth, skip_to, n = [], 0, 0, -1, len(text)
    for i, ch in iter_unquoted(text):
        if i < skip_to:
            continue
        if ch in "()" and (ch == "(" and (i == 0 or text[i - 1] != "$") or ch == ")" and depth > 0):
            depth += 1 if ch == "(" else -1
        elif depth == 0 and text[i : i + 2] in ("&&", "||", "|&"):
            items.append((text[start:i].strip(), text[i : i + 2]))
            start = skip_to = i + 2
        elif depth == 0 and (ch in (";", "|", "\n") or (ch == "&" and (i == 0 or text[i - 1] not in (">", "<", "|")) and (i + 1 >= n or text[i + 1] != ">"))):
            items.append((text[start:i].strip(), ch))
            start = skip_to = i + 1
    return [(s, op) for s, op in items + [(text[start:].strip(), "")] if s]


def _scan_redirections(segment: str) -> tuple[str, list[str], list[int]]:
    chunks, targets, hd_ids, copy_from, skip_to, depth, n = [], [], [], 0, -1, 0, len(segment)
    for i, ch in iter_unquoted(segment):
        if i < skip_to:
            continue
        if ch in "()" and (ch == "(" and (i == 0 or segment[i - 1] != "$") or ch == ")" and depth > 0):
            depth += 1 if ch == "(" else -1
        elif depth == 0 and ch == "<" and (hm := re.match(r"<<__CG_HD_(\d+)__", segment[i:])):
            chunks.append(segment[copy_from:i])
            hd_ids.append(int(hm.group(1)))
            copy_from = skip_to = i + len(hm.group(0))
        elif depth == 0 and ((ch == "&" and i + 1 < n and segment[i + 1] == ">") or ch == ">"):
            op_s = i
            while ch == ">" and op_s > copy_from and segment[op_s - 1].isdigit():
                op_s -= 1
            if op_s < i and op_s > copy_from and not segment[op_s - 1].isspace() and segment[op_s - 1] not in ";|&()":
                op_s = i
            rm = re.match(r"(?:&|[0-9]*)>>?\|?(&?)", segment[op_s:])
            op_end = op_s + (len(rm.group(0)) if rm else 1)
            if rm and rm.group(1):
                skip_to = op_end
                continue
            j = op_end + len(segment[op_end:]) - len(segment[op_end:].lstrip())
            j, tgt = _read_shell_word(segment, j, ";|&><")
            chunks.append(segment[copy_from:op_s])
            copy_from = skip_to = j
            if tgt and tgt not in _NON_FILE_TARGETS and not tgt.startswith("__CG_HD_"):
                targets.append(tgt)
    return ("".join(chunks) + segment[copy_from:]).strip(), targets, hd_ids


def _parse_cli_flags(args: Sequence[str], val_flags: frozenset[str], *, allow_combined_val: bool = False) -> tuple[dict[str, list[str]], set[str], list[str]]:
    vals: dict[str, list[str]] = {}
    chars: set[str] = set()
    pos: list[str] = []
    i, end_opts = 0, False
    while i < len(args):
        tok = args[i]
        if not end_opts and tok == "--":
            end_opts = True
        elif not end_opts and tok.startswith("-") and len(tok) > 1:
            if "=" in tok and (k := tok.split("=", 1)[0]) in val_flags:
                vals.setdefault(k, []).append(tok.split("=", 1)[1])
            elif tok in val_flags and i + 1 < len(args):
                vals.setdefault(tok, []).append(args[i + 1])
                i += 1
            elif not tok.startswith("--"):
                chars.update(tok[1:])
                if allow_combined_val and (last := f"-{tok[-1]}") in val_flags and i + 1 < len(args):
                    vals.setdefault(last, []).append(args[i + 1])
                    i += 1
        else:
            pos.append(tok)
        i += 1
    return vals, chars, pos


def _extract_inline_code_targets(code: str, lang: str) -> list[str]:
    out = [g for rx in _INLINE_WRITE_RES.get(lang, ()) for m in rx.finditer(code) for g in m.groups()[1::2] if g]
    for rx in _MODE_OPEN_PATTERNS.get(lang, ()):
        out.extend(m.group(2) for m in rx.finditer(code) if _WRITE_MODE_RE.search("," + m.group(3)))
    if lang == "php":
        out.extend(m.group(3) for m in re.finditer(r"""(\$\w+)\s*=\s*fopen\(\s*(['"])([^'"]+)\2""", code, re.DOTALL) if re.search(rf"\b(?:fwrite|fputs)\(\s*{re.escape(m.group(1))}\b", code))
    return [t for t in out if t and t not in _NON_FILE_TARGETS]


def _extract_diff_file_targets(bodies: Sequence[str], patch_files: Sequence[str], strip_p: int | None, cwd: str | None, ws_roots: Sequence[str]) -> list[str]:
    texts, out = list(bodies), []
    for pf in patch_files:
        try:
            if os.path.isfile(p_res := resolve_path_with_roots(pf, cwd, ws_roots)) and os.path.getsize(p_res) <= 262_144:
                with open(p_res, encoding="utf-8", errors="replace") as fh:
                    texts.append(fh.read())
        except OSError:
            pass
    for m in (mt for text in texts for mt in re.finditer(r"""^(?:\+\+\+\s+([^\t\r\n]+)|(?:rename|copy)\s+to\s+(.+))$""", text, re.MULTILINE)):
        if (raw := (m.group(1) or m.group(2) or "").strip()) and raw not in ("/dev/null", "nul", "NUL"):
            norm = raw.replace("\\", "/")
            norm = ("/".join(norm.split("/")[strip_p:]) if len(norm.split("/")) > strip_p else norm) if (strip_p and strip_p > 0) else (norm[2:] if strip_p is None and norm.startswith(("a/", "b/")) else norm)
            out.append(resolve_path_with_roots(norm, cwd, ws_roots)) if norm else None
    return out


def _extract_sed_targets(args: Sequence[str]) -> list[str]:
    in_place, scripts, files = _scan_sed_args(args)
    rx = re.compile(r"""(?:^|[;\n]|(?:\d+|\$)\s*(?:,\s*(?:\d+|\$|\+\s*\d+)\s*)?)\s*w\s+([^\s;'"]+)""")
    return (list(files) if in_place else []) + [m.group(1) for sc in scripts for m in rx.finditer(sc) if m.group(1) not in _NON_FILE_TARGETS]


def _extract_awk_targets(args: Sequence[str]) -> list[str]:
    vals, chars, pos = _parse_cli_flags(args, frozenset({"-i", "--include", "-F", "-v", "-f", "--field-separator", "--assign", "--file"}))
    in_place = "inplace" in (vals.get("-i", []) + vals.get("--include", [])) or "-iinplace" in args
    files = [p for p in pos if not (_ASSIGNMENT_RE.match(p) and not any(c in p for c in ";|&<>()"))]
    prog = "" if (any(k in vals for k in ("-f", "--file")) or "f" in chars or not files) else files.pop(0)
    return (list(files) if in_place else []) + ([m.group(1) for m in re.finditer(r'>{1,2}\s*"([^"]+)"', prog) if m.group(1) not in _NON_FILE_TARGETS] if prog else [])


def _extract_cp_mv_install(cmd: str, args: Sequence[str], cwd: str | None, ws_roots: Sequence[str]) -> list[str]:
    val_f = frozenset({"-t", "--target-directory", "-S", "--suffix"} | ({"-m", "--mode", "-o", "--owner", "-g", "--group"} if cmd == "install" else set()))
    vals, chars, pos = _parse_cli_flags(args, val_f)
    t_dir = (vals.get("-t") or vals.get("--target-directory") or [""])[-1]
    if (cmd == "install" and ("d" in chars or "--directory" in args)) or (not t_dir and len(pos) < 2):
        return []
    sources, dst = (pos, t_dir) if t_dir else (pos[:-1], pos[-1])
    res_dst = resolve_path_with_roots(dst, cwd, ws_roots)
    if t_dir or dst.endswith(("/", "\\")) or len(sources) > 1 or os.path.isdir(res_dst):
        out: list[str] = []
        for src in sources:
            name = src.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
            out.append(ntpath.normpath(ntpath.join(res_dst, name)) if (os.name != "nt" and len(res_dst) >= 3 and res_dst[0].isalpha() and res_dst[1] == ":") else (os.path.join(res_dst, name) if name else res_dst))
        return out
    return [res_dst]


def _extract_git_cli_targets(args: Sequence[str], cwd: str | None, ws_roots: Sequence[str], piped_hd: list[str]) -> list[str]:
    git_cwd, i = cwd, 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C" and i + 1 < len(args):
            git_cwd, i = resolve_path_with_roots(args[i + 1], git_cwd, ws_roots), i + 2
        else:
            i += 2 if args[i] in ("-c", "--git-dir", "--work-tree") and i + 1 < len(args) else 1
    if i >= len(args):
        return []
    sub, rest = args[i], args[i + 1 :]
    if sub == "apply":
        strip_p = next((int(t[2:]) for t in rest if re.fullmatch(r"-p\d+", t)), None)
        return _extract_diff_file_targets(piped_hd, [t for t in rest if not t.startswith("-")], strip_p, git_cwd, ws_roots)
    if sub == "restore" and not (any(t in ("-S", "--staged") for t in rest) and not any(t in ("-W", "--worktree") for t in rest)):
        return [resolve_path_with_roots(f, git_cwd, ws_roots) for f in (rest[rest.index("--") + 1 :] if "--" in rest else [t for t in rest if not t.startswith("-")])]
    if sub == "checkout":
        files = rest[rest.index("--") + 1 :] if "--" in rest else ([] if any(t in ("-b", "-B", "--orphan") for t in rest) else [t for t in rest if not t.startswith("-") and os.path.isfile(resolve_path_with_roots(t, git_cwd, ws_roots))])
        return [resolve_path_with_roots(f, git_cwd, ws_roots) for f in files]
    return [resolve_path_with_roots(".", git_cwd, ws_roots)] if ((sub == "reset" and "--hard" in rest) or sub in ("merge", "rebase", "pull") or (sub == "stash" and rest[:1] in (["pop"], ["apply"]))) else []


def _extract_patch_targets(args: Sequence[str], cwd: str | None, ws_roots: Sequence[str], piped_hd: list[str]) -> list[str]:
    vals, _, pos = _parse_cli_flags(args, frozenset({"-o", "--output", "-d", "--directory", "-i", "--input", "-p", "--strip"}))
    dirs = vals.get("-d") or vals.get("--directory") or []
    pcwd = resolve_path_with_roots(dirs[-1], cwd, ws_roots) if dirs else cwd
    p_vals = vals.get("-p") or vals.get("--strip") or [t[2:] for t in args if re.fullmatch(r"-p\d+", t)]
    strip_p = int(p_vals[-1]) if p_vals and p_vals[-1].isdigit() else None
    out = [resolve_path_with_roots(f, pcwd, ws_roots) for f in vals.get("-o", []) + vals.get("--output", [])]
    return out + _extract_diff_file_targets(piped_hd, vals.get("-i", []) + vals.get("--input", []), strip_p, pcwd, ws_roots) + ([resolve_path_with_roots(pos[0], pcwd, ws_roots)] if pos else [])


def _extract_segment_writes(clean_seg: str, hd_bodies: list[str], piped_hd: list[str], cwd: str | None, ws_roots: Sequence[str]) -> tuple[list[tuple[str, str]], list[str]]:
    tokens = tokenize_shell_segment(clean_seg, fallback_split=True, os_name=os.name)
    stripped = strip_command_wrappers(tokens, wrappers=SHELL_FAMILY_WRAPPERS) if tokens else []
    if not stripped:
        return [], []
    cmd, args = normalize_cmd_basename(stripped[0]), stripped[1:]
    if cmd == "cat" and not args and hd_bodies:
        return [], list(hd_bodies)
    found: list[tuple[str, str]] = []
    if cmd in _POS_WRITE_KINDS:
        kind, val_f = _POS_WRITE_KINDS[cmd]
        found.extend((resolve_path_with_roots(t, cwd, ws_roots), kind) for t in _parse_cli_flags(args, val_f)[2] if t not in _NON_FILE_TARGETS)
    elif cmd in ("sed", "gsed", "awk", "gawk", "mawk", "nawk"):
        found.extend((resolve_path_with_roots(t, cwd, ws_roots), "inline_or_redir") for t in (_extract_sed_targets if cmd in ("sed", "gsed") else _extract_awk_targets)(args))
    elif cmd in ("bash", "sh", "zsh"):
        for body in [args[i + 1] for i, t in enumerate(args) if t in ("-c", "-lc") and i + 1 < len(args)] + hd_bodies + piped_hd:
            found.extend(extract_shell_write_targets(body, cwd, ws_roots))
    elif cmd in ("node", "nodejs", "php", "perl", "ruby") or cmd.startswith("python"):
        lang = "python" if cmd.startswith("python") else ("node" if cmd == "nodejs" else cmd)
        cflag = {"python": "-c", "node": "-e", "php": "-r", "perl": "-e", "ruby": "-e"}[lang]
        vals, chars, pos = _parse_cli_flags(args, frozenset({cflag} | ({"--eval"} if lang == "node" else ({"-E"} if lang == "perl" else set()))), allow_combined_val=(lang in ("perl", "ruby")))
        if lang in ("perl", "ruby") and "i" in chars:
            found.extend((resolve_path_with_roots(p, cwd, ws_roots), "inline_or_redir") for p in pos)
        codes = list(vals.get(cflag, []) + vals.get("--eval", []) + vals.get("-E", [])) + ((hd_bodies + piped_hd) if (not pos or pos[0] == "-") else [])
        found.extend((resolve_path_with_roots(t, cwd, ws_roots), "inline_or_redir") for c in codes for t in _extract_inline_code_targets(c, lang))
    elif cmd in ("cp", "mv", "install", "ln", "patch", "git"):
        paths = _extract_cp_mv_install(cmd, args, cwd, ws_roots) if cmd in ("cp", "mv", "install", "ln") else (_extract_patch_targets if cmd == "patch" else _extract_git_cli_targets)(args, cwd, ws_roots, hd_bodies + piped_hd)
        found.extend((p, "cli_mutation") for p in paths)
    elif cmd == "dd":
        found.extend((resolve_path_with_roots(t[3:], cwd, ws_roots), "cli_mutation") for t in args if t.startswith("of=") and t[3:] not in _NON_FILE_TARGETS)
    return found, []


def _scan_write_sequence(text: str, all_bodies: Sequence[str], cwd: str | None, ws_roots: Sequence[str]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    piped_hd: list[str] = []
    cur_cwd = cwd
    for seg, op in _split_top_level_chains(text):
        clean_seg, redirs, hd_ids = _scan_redirections(seg)
        seg_bodies = [all_bodies[idx] for idx in hd_ids if 0 <= idx < len(all_bodies)]
        out.extend((resolve_path_with_roots(t, cur_cwd, ws_roots), "inline_or_redir") for t in redirs)
        if clean_seg.startswith("(") and clean_seg.endswith(")"):
            out.extend(_scan_write_sequence(clean_seg[1:-1], all_bodies, cur_cwd, ws_roots))
            piped_hd = []
        elif op != "|" and len(toks := tokenize_shell_segment(clean_seg, os_name=os.name) or []) >= 2 and toks[0] == "cd" and not toks[1].startswith("-"):
            cur_cwd, piped_hd = resolve_path_with_roots(toks[1], cur_cwd, ws_roots), []
        else:
            seg_writes, next_pipe_hd = _extract_segment_writes(clean_seg, seg_bodies, piped_hd, cur_cwd, ws_roots)
            out.extend(seg_writes)
            piped_hd = next_pipe_hd if op == "|" else []
    return out


def extract_shell_write_targets(command_line: str, cwd: str | None = None, workspace_roots: Sequence[str] = ()) -> tuple[tuple[str, str], ...]:
    """Extract deduplicated `(resolved_path, write_kind)` targets written by `command_line`."""
    if not isinstance(command_line, str) or not command_line.strip():
        return ()
    stripped_cmd, bodies = _strip_heredocs(command_line)
    kind_by_path: dict[str, str] = {}
    for path, kind in _scan_write_sequence(stripped_cmd, bodies, cwd, workspace_roots):
        if path and (path not in kind_by_path or kind == "inline_or_redir"):
            kind_by_path[path] = kind
    return tuple(kind_by_path.items())
