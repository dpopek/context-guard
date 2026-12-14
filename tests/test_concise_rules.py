from __future__ import annotations

import hashlib
import json
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

from core.concise_rules import (
    CONTROL_TEXT,
    RULES_SENTINEL,
    RULES_TEXT,
    antigravity_session_start_output,
    arm_for,
    concise_mode,
    session_start_context,
    session_start_output,
)
from hooks.config import load_runtime_config

RULES_ID = next(f"s{i}" for i in range(200) if arm_for(f"s{i}") == "rules")
CONTROL_ID = next(f"s{i}" for i in range(200) if arm_for(f"s{i}") == "control")


def test_rules_text_shape() -> None:
    assert RULES_TEXT.splitlines()[0] == RULES_SENTINEL == "Context-Guard response discipline:"
    assert len(RULES_TEXT) <= 1000 and not RULES_TEXT.endswith("\n")
    assert len(RULES_TEXT.splitlines()) == 8
    assert "never weaken a test or change its expected values" in RULES_TEXT


def test_control_marker_is_short_and_carries_no_rules() -> None:
    # Claude Code records a SessionStart hook only when it returns context, so the control arm sends a marker.
    assert RULES_SENTINEL not in CONTROL_TEXT and CONTROL_TEXT.startswith("Context-Guard")
    assert len(CONTROL_TEXT) <= 80 and "\n" not in CONTROL_TEXT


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
    control = {**ok, "session_id": CONTROL_ID}
    assert session_start_context(control, "ab", env) == CONTROL_TEXT
    assert session_start_context({**control, "source": "resume"}, "ab", env) is None
    assert session_start_context(control, "ab", {"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}) is None
    assert session_start_context(control, "file", env) is None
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
    control = session_start_output({"session_id": CONTROL_ID, "source": "startup"}, "ab", {})
    assert control == {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": CONTROL_TEXT}}


def _config(tmp_path: Path, name: str, raw: dict[str, object]) -> Path:
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


def test_runtime_config_passes_the_raw_value(tmp_path: Path) -> None:
    assert load_runtime_config(_config(tmp_path, "ab", {"concise_rules": "ab"}))["concise_rules"] == "ab"
    odd = load_runtime_config(_config(tmp_path, "odd", {"concise_rules": 7}))
    assert odd["concise_rules"] == 7 and odd["config_error"] is None
    assert "concise_rules" not in load_runtime_config(_config(tmp_path, "empty", {}))


def test_config_error_elsewhere_drops_the_key(tmp_path: Path) -> None:
    cfg = load_runtime_config(_config(tmp_path, "bad", {"concise_rules": "ab", "regret_window_steps": 0}))
    assert cfg["config_error"] and "concise_rules" not in cfg
    assert session_start_output({"session_id": RULES_ID, "source": "startup"}, cfg.get("concise_rules"), {}) == {}


def test_session_start_cli(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parent.parent / "hooks" / "pre_invocation.py"
    env = {**os.environ, "HOME": str(tmp_path), "CLAUDE_CODE_ENTRYPOINT": "cli",
           "CONTEXT_GUARD_CONFIG_PATH": str(_config(tmp_path, "cli", {"concise_rules": "ab"}))}

    def run(stdin: str) -> subprocess.CompletedProcess[str]:
        argv = [sys.executable, str(script), "--harness", "claude", "--event", "SessionStart"]
        return subprocess.run(argv, input=stdin, text=True, capture_output=True, env=env, check=False)

    payload = {"session_id": RULES_ID, "source": "startup", "hook_event_name": "SessionStart"}
    rules = run(json.dumps(payload))
    assert rules.returncode == 0
    assert json.loads(rules.stdout) == {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": RULES_TEXT}}
    control = json.loads(run(json.dumps({**payload, "session_id": CONTROL_ID})).stdout)
    assert control["hookSpecificOutput"]["additionalContext"] == CONTROL_TEXT
    broken = run("not json")
    assert broken.returncode == 0 and json.loads(broken.stdout) == {}


def test_antigravity_session_start_output_modes_and_dedupe() -> None:
    expected = {"injectSteps": [{"systemMessage": {"systemMessage": RULES_TEXT}}]}
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "file") == expected
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "file", already_injected=True) == {}
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "ab") == expected
    assert antigravity_session_start_output({"conversation_id": RULES_ID}, "ab") == expected
    assert antigravity_session_start_output({"conversationId": CONTROL_ID}, "ab") == {}
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "ab", already_injected=True) == {}
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "off") == {}
    assert antigravity_session_start_output({"conversationId": RULES_ID}, "bogus") == {}
    bad_ab: tuple[Any, ...] = (None, [], "x", {}, {"conversationId": ""})
    for bad in bad_ab:
        assert antigravity_session_start_output(bad, "ab") == {}
    bad_file: tuple[Any, ...] = (None, [], "x")
    for bad in bad_file:
        assert antigravity_session_start_output(bad, "file") == {}
