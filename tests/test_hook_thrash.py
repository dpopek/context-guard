"""Unit tests for domain-agnostic PostToolUse hook-thrash state machine."""

from __future__ import annotations

import pytest

from policies.hook_thrash import (
    HOOK_THRASH_HINT,
    HOOK_THRASH_MODES,
    HOOK_THRASH_STATE_KEY,
    MAX_THRASH_WINDOW_SECONDS,
    MAX_THRASH_WINDOW_STEPS,
    HookThrashTransition,
    ShellThrashEvent,
    advance_shell_thrash_state,
    gate_command_families,
    is_benign_git_noop,
    is_gate_hook_command,
    record_mutation_in_thrash_state,
)


def test_constants_and_modes_match_contract() -> None:
    assert HOOK_THRASH_STATE_KEY == "hook_thrash"
    assert HOOK_THRASH_MODES == frozenset({"active", "telemetry_only", "off"})
    assert MAX_THRASH_WINDOW_STEPS == 12
    assert MAX_THRASH_WINDOW_SECONDS == 900.0
    assert HOOK_THRASH_HINT.startswith("[context-guard]")
    ev = ShellThrashEvent(command="git commit", outcome="fail")
    assert ev.output is None
    assert ev.mode == "active"
    assert ev.step_hint == 1
    assert ev.now_ts == 0.0


def test_detects_reject_edit_reject_cycle_and_emits_hint_at_second_bounce() -> None:
    state: dict[str, object] = {}

    t1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command='git commit -m "x"',
            outcome="fail",
            output="pre-commit hook failed",
            mode="active",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert isinstance(t1, HookThrashTransition)
    assert t1.dirty is True
    assert t1.emit_detected is False
    assert t1.emit_resolved is False
    assert t1.bounces == 1
    assert t1.hint is None
    entry = state[HOOK_THRASH_STATE_KEY]
    assert isinstance(entry, dict)
    assert entry["family"] == "commit"

    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=105.0) is True
    assert record_mutation_in_thrash_state(state, step_hint=3, now_ts=106.0) is False

    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command='git commit -m "x"',
            outcome="fail",
            output="pre-commit hook failed again",
            mode="active",
            step_hint=4,
            now_ts=110.0,
        ),
    )
    assert t2.dirty is True
    assert t2.emit_detected is True
    assert t2.emit_resolved is False
    assert t2.bounces == 2
    assert t2.hint == HOOK_THRASH_HINT


def test_blind_retry_without_intervening_edit_does_not_increment_thrash() -> None:
    state: dict[str, object] = {}

    t1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="lint failed",
            mode="active",
            step_hint=1,
            now_ts=100.0,
        ),
    )
    assert t1.bounces == 1
    assert t1.emit_detected is False

    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="lint failed",
            mode="active",
            step_hint=2,
            now_ts=105.0,
        ),
    )
    assert t2.bounces == 1
    assert t2.emit_detected is False
    assert t2.hint is None


def test_tdd_test_runs_and_clean_tree_git_status_never_trigger_thrash() -> None:
    state: dict[str, object] = {}

    for step in range(1, 5):
        t_test = advance_shell_thrash_state(
            state,
            ShellThrashEvent(
                command="pytest -q",
                outcome="fail",
                output="1 failed",
                mode="active",
                step_hint=step * 2,
                now_ts=100.0 + step,
            ),
        )
        assert t_test == HookThrashTransition(
            dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
        )
        assert record_mutation_in_thrash_state(state, step_hint=step * 2 + 1, now_ts=100.5 + step) is False

    t_noop = advance_shell_thrash_state(
        state,
        ShellThrashEvent(
            command="git commit",
            outcome="fail",
            output="On branch main\nnothing to commit, working tree clean",
            mode="active",
            step_hint=20,
            now_ts=200.0,
        ),
    )
    assert t_noop.dirty is False
    assert t_noop.emit_detected is False
    assert HOOK_THRASH_STATE_KEY not in state


def test_successful_gate_command_resolves_and_resets_state() -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook error", step_hint=1, now_ts=100.0),
    )
    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=102.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook error", step_hint=3, now_ts=105.0),
    )
    assert t2.bounces == 2
    assert t2.emit_detected is True

    t_ok = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="pass", output="[main abc123] fix", step_hint=4, now_ts=110.0),
    )
    assert t_ok.dirty is True
    assert t_ok.emit_resolved is True
    assert t_ok.emit_detected is False
    assert t_ok.hint is None
    assert HOOK_THRASH_STATE_KEY not in state

    t_next = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook error", step_hint=5, now_ts=115.0),
    )
    assert t_next.bounces == 1
    assert t_next.emit_detected is False

    t_quiet_ok = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="pass", output="ok", step_hint=6, now_ts=120.0),
    )
    assert t_quiet_ok.dirty is True
    assert t_quiet_ok.emit_resolved is False
    assert HOOK_THRASH_STATE_KEY not in state


def test_unknown_outcome_preserves_active_window_without_false_resolution() -> None:
    state: dict[str, object] = {}

    t_idle = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="unknown", output="ambiguous", step_hint=1, now_ts=100.0),
    )
    assert t_idle == HookThrashTransition(
        dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
    )
    assert HOOK_THRASH_STATE_KEY not in state

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook error", step_hint=2, now_ts=101.0),
    )
    assert record_mutation_in_thrash_state(state, step_hint=3, now_ts=102.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook error", step_hint=4, now_ts=103.0),
    )
    assert t2.bounces == 2

    t_unk = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="unknown", output="plain text output", step_hint=5, now_ts=104.0),
    )
    assert t_unk == HookThrashTransition(
        dirty=False, emit_detected=False, emit_resolved=False, bounces=2, hint=None
    )
    assert isinstance(state.get(HOOK_THRASH_STATE_KEY), dict)


def test_command_family_isolation_and_compound_resolution() -> None:
    assert gate_command_families('git commit -m "fix" && git push origin main') == ("commit", "push")
    assert gate_command_families("git push && git push origin main") == ("push",)
    assert gate_command_families("uv run env -u GIT_DIR git commit -m x") == ("commit",)

    # Different failing family restarts window at bounce 1.
    state: dict[str, object] = {}
    t_c1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command='git commit -m "a"', outcome="fail", output="hook failed", step_hint=1, now_ts=100.0),
    )
    assert t_c1.bounces == 1
    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=101.0) is True
    t_p1 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git push origin main", outcome="fail", output="pre-push failed", step_hint=3, now_ts=102.0),
    )
    assert t_p1.dirty is True
    assert t_p1.bounces == 1
    assert t_p1.emit_detected is False
    assert t_p1.hint is None
    push_entry = state[HOOK_THRASH_STATE_KEY]
    assert isinstance(push_entry, dict) and push_entry["family"] == "push"

    # Standalone push ok does not resolve commit bounce==2; compound commit && push ok does.
    commit_state: dict[str, object] = {}
    advance_shell_thrash_state(
        commit_state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=1, now_ts=100.0),
    )
    assert record_mutation_in_thrash_state(commit_state, step_hint=2, now_ts=101.0) is True
    t_b2 = advance_shell_thrash_state(
        commit_state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=3, now_ts=102.0),
    )
    assert t_b2.bounces == 2

    t_wrong_ok = advance_shell_thrash_state(
        commit_state,
        ShellThrashEvent(command="git push origin main", outcome="pass", output="ok", step_hint=4, now_ts=103.0),
    )
    assert t_wrong_ok == HookThrashTransition(
        dirty=False, emit_detected=False, emit_resolved=False, bounces=2, hint=None
    )
    commit_entry = commit_state[HOOK_THRASH_STATE_KEY]
    assert isinstance(commit_entry, dict) and commit_entry["family"] == "commit"

    t_compound_ok = advance_shell_thrash_state(
        commit_state,
        ShellThrashEvent(command='git commit -m "fix" && git push', outcome="pass", output="ok", step_hint=5, now_ts=104.0),
    )
    assert t_compound_ok == HookThrashTransition(
        dirty=True, emit_detected=False, emit_resolved=True, bounces=0, hint=None
    )
    assert HOOK_THRASH_STATE_KEY not in commit_state

    # Legacy dict without "family" remains backward-compatible and matches any family.
    legacy: dict[str, object] = {
        HOOK_THRASH_STATE_KEY: {"bounces": 2, "edited_since_reject": True, "last_step": 1, "last_ts": 100.0}
    }
    t_legacy_ok = advance_shell_thrash_state(
        legacy,
        ShellThrashEvent(command="git push", outcome="pass", output="ok", step_hint=2, now_ts=101.0),
    )
    assert t_legacy_ok.emit_resolved is True
    assert HOOK_THRASH_STATE_KEY not in legacy


@pytest.mark.parametrize(
    ("fail_step", "fail_ts"),
    [
        (5 + MAX_THRASH_WINDOW_STEPS + 1, 120.0),  # step expiry only
        (7, 100.0 + MAX_THRASH_WINDOW_SECONDS + 1.0),  # seconds expiry only
        (3, 105.0),  # session step rewind only
    ],
)
def test_expired_window_by_steps_or_seconds_restarts_at_bounce_one(
    fail_step: int, fail_ts: float
) -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=3, now_ts=90.0),
    )
    assert record_mutation_in_thrash_state(state, step_hint=4, now_ts=95.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=5, now_ts=100.0),
    )
    assert t2.bounces == 2
    assert t2.emit_detected is True
    assert record_mutation_in_thrash_state(state, step_hint=6, now_ts=101.0) is True

    t_after = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=fail_step, now_ts=fail_ts),
    )
    assert t_after.bounces == 1
    assert t_after.emit_detected is False
    assert t_after.hint is None


def test_expired_window_does_not_arm_mutation() -> None:
    state: dict[str, object] = {}
    advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", step_hint=5, now_ts=100.0),
    )
    assert record_mutation_in_thrash_state(state, step_hint=5 + MAX_THRASH_WINDOW_STEPS + 1, now_ts=110.0) is False
    assert record_mutation_in_thrash_state(state, step_hint=6, now_ts=100.0 + MAX_THRASH_WINDOW_SECONDS + 1.0) is False
    assert record_mutation_in_thrash_state(state, step_hint=3, now_ts=101.0) is False


def test_telemetry_only_mode_suppresses_hint_but_emits_detected() -> None:
    state: dict[str, object] = {}

    advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git push", outcome="fail", output="pre-push rejected", mode="telemetry_only", step_hint=1, now_ts=100.0),
    )
    assert record_mutation_in_thrash_state(state, step_hint=2, now_ts=105.0) is True
    t2 = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git push", outcome="fail", output="pre-push rejected", mode="telemetry_only", step_hint=3, now_ts=110.0),
    )
    assert t2.dirty is True
    assert t2.emit_detected is True
    assert t2.bounces == 2
    assert t2.hint is None


def test_off_mode_is_noop() -> None:
    state: dict[str, object] = {}
    t = advance_shell_thrash_state(
        state,
        ShellThrashEvent(command="git commit", outcome="fail", output="hook failed", mode="off", step_hint=1, now_ts=100.0),
    )
    assert t == HookThrashTransition(
        dirty=False, emit_detected=False, emit_resolved=False, bounces=0, hint=None
    )
    assert state == {}


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ('git commit -m "fix"', True),
        ('git commit -n -m "bypass"', True),
        ('git commit --status -m "with status"', True),
        ("git commit --dry-run", False),
        ("git commit -h", False),
        ("git commit --help", False),
        ("git commit --short", False),
        ("git commit --porcelain", False),
        ("git commit --long", False),
        ('git -C /tmp/repo -c user.name=Dev --no-pager commit -m "ok"', True),
        ("git --git-dir=/tmp/.git --work-tree=/tmp push origin main", True),
        ("git push --dry-run origin main", False),
        ("git push -n origin main", False),
        ("git push -fn origin main", False),
        ("git push -h", False),
        ("git push --help", False),
        ("git status", False),
        ("git diff --stat", False),
        ("git log -n 5", False),
        ("git add .", False),
        ("git fetch origin", False),
        ('git add src/a.py && git commit -m "feat"', True),
        ("uv run env -u GIT_DIR git commit -m fix", True),
        ("sudo env uv run env -u GIT_DIR git commit", True),
        ('timeout 30 git commit -m "x"', True),
        ("pre-commit run --all-files", True),
        ("lefthook run pre-commit", True),
        ("husky", True),
        ("npx -y husky", True),
        ("npx --no-install pre-commit run", True),
        ("bunx lefthook run pre-commit", True),
        ("uvx pre-commit run --all-files", True),
        ("pnpm dlx pre-commit run", True),
        ("pnpm exec lefthook run pre-commit", True),
        ("yarn lefthook run pre-commit", True),
        ("uv run pre-commit run", True),
        ("poetry run pre-commit run", True),
        ("pre-commit --version", False),
        ("pre-commit help", False),
        ("pre-commit install", False),
        ("pre-commit uninstall", False),
        ("pre-commit autoupdate", False),
        ("pre-commit clean", False),
        ("pre-commit gc", False),
        ("pre-commit init-templatedir .git-tpl", False),
        ("pre-commit sample-config", False),
        ("pre-commit validate-config", False),
        ("pre-commit validate-manifest", False),
        ("lefthook install", False),
        ("husky install", False),
        ("uv run pytest -q", False),
        ("pytest tests/test_pre_commit.py", False),
        ('echo "git commit -m fake"', False),
        ("npm test", False),
        ("cargo test", False),
        ("mypy policies", False),
        ("ruff check .", False),
        ("", False),
    ],
)
def test_is_gate_hook_command(command: str, expected: bool) -> None:
    assert is_gate_hook_command(command) is expected


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("On branch main\nnothing to commit, working tree clean\n", True),
        ("no changes added to commit (use 'git add')", True),
        ("Everything up-to-date", True),
        ("pre-commit hook failed with exit code 1", False),
        ("", False),
        (None, False),
    ],
)
def test_is_benign_git_noop(output: str | None, expected: bool) -> None:
    assert is_benign_git_noop(output) is expected


def test_compound_gate_family_overlap_and_narrowing() -> None:
    # 1. git push fail -> edit -> git commit && git push fail => bounces == 2
    s1: dict[str, object] = {}
    t1 = advance_shell_thrash_state(
        s1, ShellThrashEvent(command="git push origin main", outcome="fail", output="pre-push failed", step_hint=1, now_ts=100.0)
    )
    assert t1.bounces == 1 and not t1.emit_detected
    assert record_mutation_in_thrash_state(s1, step_hint=2, now_ts=105.0) is True
    t2 = advance_shell_thrash_state(
        s1, ShellThrashEvent(command='git commit -m "fix" && git push origin main', outcome="fail", output="pre-push failed", step_hint=3, now_ts=110.0)
    )
    assert t2.bounces == 2 and t2.emit_detected and t2.hint == HOOK_THRASH_HINT

    # 2. git commit && git push fail -> edit -> git commit ok -> git push fail => bounces == 2
    s2: dict[str, object] = {}
    advance_shell_thrash_state(
        s2, ShellThrashEvent(command='git commit -m "a" && git push', outcome="fail", output="pre-push failed", step_hint=1, now_ts=100.0)
    )
    assert record_mutation_in_thrash_state(s2, step_hint=2, now_ts=105.0) is True
    t_mid = advance_shell_thrash_state(
        s2, ShellThrashEvent(command='git commit -m "b"', outcome="ok", output="[main 1234567] b", step_hint=3, now_ts=110.0)
    )
    assert t_mid.bounces == 1 and not t_mid.emit_resolved and HOOK_THRASH_STATE_KEY in s2
    t_push = advance_shell_thrash_state(
        s2, ShellThrashEvent(command="git push", outcome="fail", output="pre-push failed", step_hint=4, now_ts=115.0)
    )
    assert t_push.bounces == 2 and t_push.emit_detected

    # Sequential commit ok + push ok resolves a >=2 compound window
    t_push_ok = advance_shell_thrash_state(
        s2, ShellThrashEvent(command="git push", outcome="ok", output="main -> main", step_hint=5, now_ts=120.0)
    )
    assert t_push_ok.emit_resolved and t_push_ok.bounces == 0 and HOOK_THRASH_STATE_KEY not in s2

    # 3. Disjoint families (pre-commit run vs git push) still reset to 1
    s3: dict[str, object] = {}
    advance_shell_thrash_state(
        s3, ShellThrashEvent(command="pre-commit run --all-files", outcome="fail", output="failed", step_hint=1, now_ts=100.0)
    )
    record_mutation_in_thrash_state(s3, step_hint=2, now_ts=105.0)
    t_disjoint = advance_shell_thrash_state(
        s3, ShellThrashEvent(command="git push", outcome="fail", output="rejected", step_hint=3, now_ts=110.0)
    )
    assert t_disjoint.bounces == 1 and not t_disjoint.emit_detected

