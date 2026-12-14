"""Quiet CLI flag rewriter and outline/read target parser for shell PreToolUse."""

from __future__ import annotations

import os
import re

from core.cli_rewrites import rewrite_standard_cli_flags, split_leading_env_prefixes
from core.shell_lexer import (
    effective_cwd, first_pipeline_segment, first_statement, is_sed_in_place, normalize_cmd_basename,
    resolve_shell_targets, split_leading_cd_prefix, split_pipeline, split_shell_segments,
    strip_command_wrappers, tokenize_shell_segment, unquoted_text,
)

_SHELL_CHAIN_OPERATORS = (";", "&&", "||", "|", "\n", "`", "$(")
_SHELL_REDIRECTION_OPERATORS = (">", "<")
CLI_REWRITE_HEADER_CAPS: dict[str, int] = {"pytest_quiet": 240, "git_status_sb": 140, "vitest_dot": 120}
_SED_CLAUSE_LINE_RE = re.compile(r"^(\d+|\$)\s*p$")
_SED_CLAUSE_RANGE_RE = re.compile(r"^(\d+)\s*,\s*(\d+)\s*p$")
_SED_CLAUSE_PLUS_RE = re.compile(r"^(\d+)\s*,\s*\+\s*(\d+)\s*p$")
_SED_CLAUSE_EOF_RE = re.compile(r"^(\d+)\s*,\s*\$\s*p$")
_SED_CLAUSE_QUIT_RE = re.compile(r"^\d+\s*q$")
_SHELL_OUTLINE_CMD_RE = re.compile(
    r"^\s*(?:(?:[\w./:\\-]+[\\/])?python3?(?:\.\d+)?(?:\.exe)?\s+(?:-[a-zA-Z0-9]+\s+)*)?(?:[~$\w./:\\-]+[\\/])?(?:outline\.py|cg-outline(?:\.(?:exe|cmd|bat))?)\s+\S+",
    re.IGNORECASE,
)
_SHELL_READER_BINS = frozenset({"cat", "head", "tail", "sed", "awk", "less", "bat", "nl"})
_UNBOUNDED_SHELL_DUMP_BINS = frozenset({"cat", "less", "bat", "nl"})
_RTK_UNBALANCED_RE = re.compile(r"^\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:env\s+)?(?:[^\s;|&()\"']*/)?rtk(?:\.exe)?(?:\s|$)")


def _split_tokens(text: str) -> list[str] | None: return tokenize_shell_segment(text, os_name=os.name)


def is_outline_pull(command_line: str) -> bool:
    """Return True iff single command asks the outline CLI (`cg-outline` / `outline.py`) for a file skeleton."""
    _, remainder = split_leading_cd_prefix(command_line)
    if any(op in unquoted_text(remainder) for op in _SHELL_CHAIN_OPERATORS + _SHELL_REDIRECTION_OPERATORS): return False
    return bool(_SHELL_OUTLINE_CMD_RE.match(remainder.strip()))


def extract_outline_pull_targets(command_line: str, cwd: str | None = None) -> list[str]:
    """Return canonical existing file targets for an outline-pull shell command."""
    if not is_outline_pull(command_line): return []
    cd_prefix, remainder = split_leading_cd_prefix(command_line)
    if not (tokens := _split_tokens(remainder)): return []
    idx = next((i for i, t in enumerate(tokens) if normalize_cmd_basename(t) in ("outline.py", "cg-outline")), -1)
    return resolve_shell_targets(tokens[idx + 1 :], effective_cwd(cd_prefix, cwd, os_mod=os), os_mod=os) if idx >= 0 else []


def is_unbounded_shell_dump(command_line: str) -> bool:
    """Return True iff the first pipeline segment invokes an unbounded shell file dumper."""
    tokens = _split_tokens(first_pipeline_segment(split_leading_cd_prefix(command_line)[1]))
    return bool(tokens and normalize_cmd_basename(tokens[0]) in _UNBOUNDED_SHELL_DUMP_BINS)


def extract_shell_read_targets(command_line: str, cwd: str | None = None) -> list[str]:
    """Return deduplicated existing file targets read by the first pipeline segment."""
    cd_prefix, remainder = split_leading_cd_prefix(command_line)
    if not (tokens := _split_tokens(first_pipeline_segment(remainder))):
        return []
    bin_name = normalize_cmd_basename(tokens[0])
    if bin_name not in _SHELL_READER_BINS or (bin_name == "sed" and is_sed_in_place(tokens[1:])):
        return []
    return resolve_shell_targets(tokens[1:], effective_cwd(cd_prefix, cwd, os_mod=os), os_mod=os)


def _parse_ht_spec(cmd: str, spec: str, is_bytes: bool, total_lines: int | None) -> int | None:
    if not spec:
        return None
    if is_bytes:
        if (cmd == "tail" and spec[0] == "+") or (cmd == "head" and spec[0] == "-"):
            return None
        raw = spec[1:] if spec[0] in "+-" else spec
        return max(1, (int(raw) + 39) // 40) if raw.isdigit() and int(raw) > 0 else None
    if spec[0] == "+" and spec[1:].isdigit():
        val = int(spec[1:])
        if cmd == "head":
            return val if val > 0 else None
        return max(1, total_lines - val + 1) if val >= 2 and total_lines and total_lines > 0 else None
    raw = spec[1:] if (spec[0] == "-" and cmd != "head") else ("" if spec[0] in "+-" else spec)
    return int(raw) if raw.isdigit() and int(raw) > 0 else None


def _head_tail_bound(cmd: str, args: list[str], total_lines: int | None) -> int | None:
    bound: int | None = 10
    pending: str | None = None
    for tok in args:
        if pending is not None:
            if (bound := _parse_ht_spec(cmd, tok, pending == "c", total_lines)) is None:
                return None
            pending = None
        elif tok == "--":
            break
        elif cmd == "tail" and (tok in ("--follow", "--retry") or tok.startswith("--follow=")):
            return None
        elif tok in ("--lines", "--bytes"):
            pending = "c" if tok == "--bytes" else "n"
        elif tok.startswith(("--lines=", "--bytes=")):
            if (bound := _parse_ht_spec(cmd, tok.split("=", 1)[1], tok.startswith("--bytes="), total_lines)) is None:
                return None
        elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            if tok[1:].isdigit():
                if (bound := _parse_ht_spec(cmd, tok[1:], False, total_lines)) is None:
                    return None
                continue
            for j, ch in enumerate(tok[1:]):
                if (cmd == "tail" and ch in ("f", "F")) or ch not in ("n", "c", "q", "v", "z"):
                    return None
                if ch in ("n", "c"):
                    if (rest := tok[j + 2 :]):
                        if (bound := _parse_ht_spec(cmd, rest, ch == "c", total_lines)) is None:
                            return None
                    else:
                        pending = ch
                    break
    return None if pending is not None else bound


def _sed_bound(args: list[str], total_lines: int | None) -> int | None:
    quiet, explicit_expr, expect_expr, end_opts = False, False, False, False
    scripts, positionals = [], []
    for tok in args:
        if expect_expr:
            scripts.append(tok)
            expect_expr = False
        elif not end_opts and tok == "--":
            end_opts = True
        elif not end_opts and tok in ("--quiet", "--silent"):
            quiet = True
        elif not end_opts and (tok in ("--in-place", "-i", "-I", "-f", "--file") or tok.startswith(("--in-place=", "--file="))):
            return None
        elif not end_opts and tok in ("-e", "--expression"):
            explicit_expr = expect_expr = True
        elif not end_opts and tok.startswith("--expression="):
            explicit_expr = True
            scripts.append(tok.split("=", 1)[1])
        elif not end_opts and tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            for j, ch in enumerate(tok[1:]):
                if ch not in ("n", "e", "E", "r", "u", "z"):
                    return None
                if ch == "n":
                    quiet = True
                elif ch == "e":
                    explicit_expr = True
                    if (rest := tok[j + 2 :]):
                        scripts.append(rest)
                    else:
                        expect_expr = True
                    break
        elif not tok.startswith("-") or end_opts or tok == "-":
            positionals.append(tok)
        else:
            return None
    if expect_expr or not quiet or (not explicit_expr and not positionals):
        return None
    if not explicit_expr:
        scripts.append(positionals[0])
    total = 0
    for part in scripts:
        for raw_c in re.split(r"[;\n]", part):
            c = raw_c.strip()
            if not c or _SED_CLAUSE_QUIT_RE.fullmatch(c):
                continue
            if (m := _SED_CLAUSE_LINE_RE.fullmatch(c)) and m.group(1) != "0":
                total += 1
            elif (m := _SED_CLAUSE_RANGE_RE.fullmatch(c)) and 1 <= int(m.group(1)) <= int(m.group(2)):
                total += int(m.group(2)) - int(m.group(1)) + 1
            elif (m := _SED_CLAUSE_PLUS_RE.fullmatch(c)) and int(m.group(1)) >= 1:
                total += int(m.group(2)) + 1
            elif (m := _SED_CLAUSE_EOF_RE.fullmatch(c)) and int(m.group(1)) >= 2 and total_lines and total_lines > 0:
                total += max(1, total_lines - int(m.group(1)) + 1)
            else:
                return None
    return total if total > 0 else None


def is_bounded_shell_read(command_line: str, total_lines: int | None = None, max_lines: int = 250) -> bool:
    """Return True iff the first shell statement stays within `max_lines` of bounded output."""
    bound: int | None = None
    upstream_is_raw = True
    for seg in split_pipeline(first_statement(split_leading_cd_prefix(command_line)[1])):
        if not (tokens := _split_tokens(seg)):
            return False
        cmd = normalize_cmd_basename(tokens[0])
        if cmd in ("cat", "nl", "bat"):
            continue
        eff_total = total_lines if upstream_is_raw else bound
        stage = _head_tail_bound(cmd, tokens[1:], eff_total) if cmd in ("head", "tail") else (
            _sed_bound(tokens[1:], eff_total) if cmd == "sed" else None
        )
        upstream_is_raw = False
        if cmd not in ("head", "tail", "sed"):
            bound = None
        elif stage is not None:
            bound = stage if bound is None else min(bound, stage)
    return bound is not None and 0 < bound <= max_lines


def cli_rewrite_rule_for(orig_cmd: str, rewritten_cmd: str) -> str:
    """Identify deterministic boilerplate rule for a `rewrite_quiet_cli_flags` output."""
    for suffix, rule in (("-q --tb=short --no-header", "pytest_quiet"), (" status -sb", "git_status_sb"), ("--reporter=dot", "vitest_dot")):
        if rewritten_cmd.endswith(suffix) and not orig_cmd.rstrip().endswith(suffix):
            return rule
    orig_head, rew_head = orig_cmd.split(" -- ", 1)[0], rewritten_cmd.split(" -- ", 1)[0]
    if rew_head.endswith(" --stat") and not orig_head.rstrip().endswith(" --stat"): return "git_diff_stat"
    if any(tok in rew_head and tok not in orig_head and (rew_head.endswith(tok) or f"{tok} -n 20" in rew_head) for tok in (" --oneline", " -n 20")):
        return "git_log_oneline"
    return "other"


def rewrite_quiet_cli_flags(command_line: str, *, enable_atlassian_twg: bool = False, include_scope_filters: bool = False, preserve_full_git_output: bool = False) -> str | None:
    """Append output-trimming flags to single-statement test runners, CLI tools, git status/diff/log, or scoped search."""
    prefix, remainder = split_leading_env_prefixes(command_line.strip())
    stripped = remainder.strip()
    if any(op in unquoted_text(stripped) for op in (*_SHELL_CHAIN_OPERATORS, "&", *_SHELL_REDIRECTION_OPERATORS)): return None
    if enable_atlassian_twg and "twg" in stripped:
        from integrations.atlassian_twg import rewrite_twg_cli_command
        if (twg_rewritten := rewrite_twg_cli_command(command_line)) is not None: return twg_rewritten
        if prefix and (twg_rewritten := rewrite_twg_cli_command(stripped)) is not None: return f"{prefix}{twg_rewritten}"
    return rewrite_standard_cli_flags(command_line, include_scope_filters=include_scope_filters, preserve_full_git_output=preserve_full_git_output)


def command_uses_rtk(command_line: str) -> bool:
    """Return True if any shell segment in `command_line` invokes `rtk` (incl. env/path prefixes)."""
    if not isinstance(command_line, str) or not command_line.strip():
        return False
    for seg in split_shell_segments(command_line, include_subshells=True):
        if (toks := _split_tokens(seg)) is None:
            if _RTK_UNBALANCED_RE.match(seg):
                return True
            continue
        stripped = strip_command_wrappers(toks)
        if stripped and normalize_cmd_basename(stripped[0]) == "rtk":
            return True
    return False
