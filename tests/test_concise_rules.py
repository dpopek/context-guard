from __future__ import annotations

import hashlib
import random

from core.concise_rules import (
    RULES_SENTINEL,
    RULES_TEXT,
    arm_for,
    concise_mode,
    session_start_context,
    session_start_output,
)

RULES_ID = next(f"s{i}" for i in range(200) if arm_for(f"s{i}") == "rules")
CONTROL_ID = next(f"s{i}" for i in range(200) if arm_for(f"s{i}") == "control")


def test_rules_text_shape() -> None:
    assert RULES_TEXT.splitlines()[0] == RULES_SENTINEL == "Context-Guard response discipline:"
    assert len(RULES_TEXT) <= 1000 and not RULES_TEXT.endswith("\n")
    assert len(RULES_TEXT.splitlines()) == 8
    assert "never weaken a test or change its expected values" in RULES_TEXT


def test_arm_is_stable_and_balanced() -> None:
    rng = random.Random(7)
    ids = [f"{rng.getrandbits(128):032x}" for _ in range(10_000)]
    share = sum(arm_for(i) == "rules" for i in ids) / len(ids)
    assert 0.47 <= share <= 0.53
    assert all(arm_for(i) == arm_for(i) for i in ids[:100])
    expected = "rules" if int(hashlib.sha256(b"a").hexdigest()[:8], 16) % 2 == 1 else "control"
    assert arm_for("a") == expected


def test_concise_mode_accepts_only_known_strings() -> None:
    values = ("off", "file", "ab", "AB", "", None, 1, ["ab"])
    assert [concise_mode(v) for v in values] == ["off", "file", "ab", "off", "off", "off", "off", "off"]


def test_context_only_in_ab_for_rules_arm_and_fresh_sources() -> None:
    env = {"CLAUDE_CODE_ENTRYPOINT": "claude-desktop"}
    ok = {"session_id": RULES_ID, "source": "startup"}
    assert session_start_context(ok, "ab", env) == RULES_TEXT
    for src in ("clear", "compact"):
        assert session_start_context({**ok, "source": src}, "ab", env) == RULES_TEXT
    for other in ("resume", "fork", None):
        assert session_start_context({**ok, "source": other}, "ab", env) is None
    assert session_start_context({**ok, "session_id": CONTROL_ID}, "ab", env) is None
    for mode in ("off", "file", "bogus", None):
        assert session_start_context(ok, mode, env) is None


def test_entrypoint_gate() -> None:
    ok = {"session_id": RULES_ID, "source": "startup"}
    assert session_start_context(ok, "ab", {}) == RULES_TEXT  # missing variable counts as interactive
    assert session_start_context(ok, "ab", {"CLAUDE_CODE_ENTRYPOINT": "cli"}) == RULES_TEXT
    assert session_start_context(ok, "ab", {"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}) is None


def test_malformed_payloads_give_nothing() -> None:
    bad_payloads: tuple[object, ...] = (None, [], "x", {}, {"session_id": 5, "source": "startup"}, {"session_id": "", "source": "startup"})
    for bad in bad_payloads:
        assert session_start_context(bad, "ab", {}) is None
        assert session_start_output(bad, "ab", {}) == {}


def test_output_shape() -> None:
    out = session_start_output({"session_id": RULES_ID, "source": "startup"}, "ab", {})
    assert out == {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": RULES_TEXT}}
    assert session_start_output({"session_id": CONTROL_ID, "source": "startup"}, "ab", {}) == {}
