"""Tests for multi-prefix peeling, `git status/diff/log` rewrites, `--` pathspecs, and full-output intent."""

from __future__ import annotations

from core.cli_rewrites import (
    rewrite_standard_cli_flags,
    split_leading_env_prefixes,
    wants_full_git_output,
)
from hooks.shell_parser import cli_rewrite_rule_for, rewrite_quiet_cli_flags


def test_split_leading_env_prefixes_valid_and_rejected_chains() -> None:
    assert split_leading_env_prefixes("cd repo && export FOO=1 && pytest tests/") == (
        "cd repo && export FOO=1 && ",
        "pytest tests/",
    )
    assert split_leading_env_prefixes("cd '/tmp/my repo'; export A=1 B='x && y'; git status") == (
        "cd '/tmp/my repo'; export A=1 B='x && y'; ",
        "git status",
    )
    assert split_leading_env_prefixes("export FOO=1 && cd sub && git -C nested diff") == (
        "export FOO=1 && cd sub && ",
        "git -C nested diff",
    )
    assert split_leading_env_prefixes("pytest -q") == ("", "pytest -q")
    assert split_leading_env_prefixes("cd repo && ") == ("", "cd repo && ")

    # Unsafe substitutions, subshells, pipes, redirects, and non-assignment exports must not be peeled.
    for unsafe in (
        "export FOO=$(whoami) && pytest",
        "export FOO=`whoami` && pytest",
        'export FOO="$(id)" && pytest',
        "cd $(pwd) && pytest",
        "(cd repo) && pytest",
        "cd repo | pytest",
        "cd repo > /tmp/out && pytest",
        "export -f fn && pytest",
        "export FOO && pytest",
        "export FOO=1 | pytest",
    ):
        assert split_leading_env_prefixes(unsafe) == ("", unsafe), unsafe

    assert rewrite_standard_cli_flags("cd repo && export FOO=1 && pytest tests/") == (
        "cd repo && export FOO=1 && pytest tests/ -q --tb=short --no-header"
    )
    assert rewrite_quiet_cli_flags("cd repo && export FOO=1 && pytest tests/") == (
        "cd repo && export FOO=1 && pytest tests/ -q --tb=short --no-header"
    )
    assert rewrite_quiet_cli_flags("cd repo && export FOO=$(id) && pytest tests/") is None
    assert (
        rewrite_quiet_cli_flags("cd a && export X=1 && ~/.local/bin/twg work query", enable_atlassian_twg=True)
        == "cd a && export X=1 && twg work query"
    )
    assert (
        rewrite_quiet_cli_flags("export X=1 && ~/.local/bin/twg work query", enable_atlassian_twg=True)
        == "export X=1 && twg work query"
    )
    assert (
        rewrite_quiet_cli_flags("cd /Users/dev/workspace && twg work query", enable_atlassian_twg=True)
        == "twg work query"
    )
    assert rewrite_quiet_cli_flags("cd a && export X=1 && twg work query", enable_atlassian_twg=True) is None


def test_git_global_flags_and_status_rewrites() -> None:
    assert rewrite_standard_cli_flags("git -C sub status") == "git -C sub status -sb"
    assert rewrite_standard_cli_flags("git -c color.ui=false --no-pager status") == (
        "git -c color.ui=false --no-pager status -sb"
    )
    assert rewrite_standard_cli_flags("git --git-dir /tmp/.git --work-tree /tmp/wt status") == (
        "git --git-dir /tmp/.git --work-tree /tmp/wt status -sb"
    )
    assert rewrite_standard_cli_flags("git --git-dir=/tmp/.git --work-tree=/tmp/wt status") == (
        "git --git-dir=/tmp/.git --work-tree=/tmp/wt status -sb"
    )
    assert rewrite_standard_cli_flags("git status --short") is None
    assert rewrite_standard_cli_flags("git status --porcelain") is None
    assert rewrite_standard_cli_flags("git status -- src/") is None
    assert rewrite_standard_cli_flags("git -C") is None


def test_git_diff_allowlist_pathspecs_and_preserve_full_output() -> None:
    assert rewrite_standard_cli_flags("git diff") == "git diff --stat"
    assert rewrite_standard_cli_flags("git -C sub diff") == "git -C sub diff --stat"
    assert rewrite_standard_cli_flags("git diff --cached") == "git diff --cached --stat"
    assert rewrite_standard_cli_flags("git diff --staged -w --relative") == (
        "git diff --staged -w --relative --stat"
    )
    assert rewrite_standard_cli_flags("git -C sub diff -- a.py 'b c.py'") == (
        "git -C sub diff --stat -- a.py 'b c.py'"
    )
    assert rewrite_standard_cli_flags("git diff --cached -- a.py") == "git diff --cached --stat -- a.py"
    assert rewrite_standard_cli_flags("cd repo && export FOO=1 && git -C sub diff -- a.py") == (
        "cd repo && export FOO=1 && git -C sub diff --stat -- a.py"
    )

    # Disallowed / format / stat / unknown flags skip rewrite.
    for skip_cmd in (
        "git diff -p",
        "git diff --patch",
        "git diff -u",
        "git diff -U5",
        "git diff --unified=0",
        "git diff --stat",
        "git diff --numstat",
        "git diff --shortstat",
        "git diff --name-only",
        "git diff --name-status",
        "git diff --raw",
        "git diff --full-index",
        "git diff --word-diff",
        "git diff -h",
        "git diff --help",
        "git diff --check",
        "git diff --unknown-flag",
        "git diff --cached --stat -- a.py",
    ):
        assert rewrite_standard_cli_flags(skip_cmd) is None, skip_cmd

    assert rewrite_standard_cli_flags("git -C sub diff -- a.py", preserve_full_git_output=True) is None
    assert rewrite_quiet_cli_flags("git diff -- a.py", preserve_full_git_output=True) is None


def test_git_log_allowlist_limits_pathspecs_and_preserve_full_output() -> None:
    assert rewrite_standard_cli_flags("git log") == "git log --oneline -n 20"
    assert rewrite_standard_cli_flags("git -C sub log") == "git -C sub log --oneline -n 20"
    assert rewrite_standard_cli_flags("git log --oneline") == "git log --oneline -n 20"
    assert rewrite_standard_cli_flags("git log -n 10") == "git log -n 10 --oneline"
    assert rewrite_standard_cli_flags("git log -5") == "git log -5 --oneline"
    assert rewrite_standard_cli_flags("git log --max-count=15") == "git log --max-count=15 --oneline"
    assert rewrite_standard_cli_flags("git log --max-count 15") == "git log --max-count 15 --oneline"
    assert rewrite_standard_cli_flags("git log --oneline -n 10") is None
    assert rewrite_standard_cli_flags("git log --oneline -5") is None
    assert rewrite_standard_cli_flags("git log --graph --decorate --all -- a.py") == (
        "git log --graph --decorate --all --oneline -n 20 -- a.py"
    )
    assert rewrite_standard_cli_flags("git log --author=alice --since=2026-01-01 --grep='fix bug' -- a.py") == (
        "git log --author=alice --since=2026-01-01 --grep='fix bug' --oneline -n 20 -- a.py"
    )

    for skip_cmd in (
        "git log -p",
        "git log --patch",
        "git log --stat",
        "git log --numstat",
        "git log --shortstat",
        "git log --name-only",
        "git log --name-status",
        "git log --pretty=fuller",
        "git log --format=%H",
        "git log --raw",
        "git log --full-history",
        "git log -h",
        "git log --help",
        "git log --follow -- a.py",
        "git log -n",
        "git log -n abc",
    ):
        assert rewrite_standard_cli_flags(skip_cmd) is None, skip_cmd

    assert rewrite_standard_cli_flags("git log", preserve_full_git_output=True) is None
    assert rewrite_quiet_cli_flags("git -C sub log -- a.py", preserve_full_git_output=True) is None


def test_wants_full_git_output_and_cli_rewrite_rule_detection() -> None:
    for positive in (
        "Please show me the full diff of changes",
        "Give me the full log for this branch",
        "show entire diff before commit",
        "show patch for the last commit",
        "Pokaż pełny diff zmian",
        "Chcę pełny log commitów",
        "pokaż cały diff",
        "run git diff without --stat",
        "git log --oneline bez --oneline",
    ):
        assert wants_full_git_output(positive) is True, positive

    for negative in (
        None,
        "",
        "   ",
        "check git status and fix tests",
        "summarize the diff stats",
        "show recent commits",
    ):
        assert wants_full_git_output(negative) is False, negative

    assert cli_rewrite_rule_for("git status", "git status -sb") == "git_status_sb"
    assert cli_rewrite_rule_for("git diff", "git diff --stat") == "git_diff_stat"
    assert cli_rewrite_rule_for("git -C sub diff -- a.py", "git -C sub diff --stat -- a.py") == "git_diff_stat"
    assert cli_rewrite_rule_for("git log", "git log --oneline -n 20") == "git_log_oneline"
    assert cli_rewrite_rule_for("git log --oneline", "git log --oneline -n 20") == "git_log_oneline"
    assert cli_rewrite_rule_for("git log -n 5 -- a.py", "git log -n 5 --oneline -- a.py") == "git_log_oneline"
    assert cli_rewrite_rule_for("git log -- a.py", "git log --oneline -n 20 -- a.py") == "git_log_oneline"
    assert cli_rewrite_rule_for("git -C dir diff -- --stat", "git -C dir diff --stat -- --stat") == "git_diff_stat"
    assert (
        cli_rewrite_rule_for("git -C dir log -- --oneline", "git -C dir log --oneline -n 20 -- --oneline")
        == "git_log_oneline"
    )
    assert (
        cli_rewrite_rule_for("git -C dir log --oneline -- -n 20", "git -C dir log --oneline -n 20 -- -n 20")
        == "git_log_oneline"
    )
