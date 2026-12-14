"""Opt-in concise-response rules: the single rules text and the Claude SessionStart A/B injection."""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

RULES_SENTINEL = "Context-Guard response discipline:"
RULES_TEXT = "\n".join((
    RULES_SENTINEL,
    "- Make the smallest correct change. No unrequested refactors, renames, cleanups or extra features.",
    "- Lead with the answer or the result. No preamble, no restating the request, no closing offers.",
    "- Report routine steps (reading files, running commands, passing checks) in one line or not at all.",
    "- Do not repeat what earlier messages or tool output already said.",
    "- Show only the code that changed; never re-print whole files.",
    "- Prefer short, plain sentences; use lists only when they add structure.",
    "- These rules shorten responses only. They never override safety rules, user or project instructions,"
    " or tests: never weaken a test or change its expected values to make it pass.",
))
# Claude Code records a SessionStart hook in the transcript only when it returns context, so the control
# arm gets this inert marker: without it the report could never see a control session.
CONTROL_TEXT = "Context-Guard A/B: control session, no extra instructions."
CONCISE_MODES = ("off", "file", "ab")
INJECT_SOURCES = ("startup", "clear", "compact")
INTERACTIVE_ENTRYPOINTS = ("claude-desktop", "cli")


def concise_mode(value: Any) -> str:
    """Return the configured mode; anything that is not a known mode string means "off"."""
    return value if isinstance(value, str) and value in CONCISE_MODES else "off"


def arm_for(session_id: str) -> str:
    """Stable 50/50 arm assignment from the session id, reproducible by the report."""
    return "rules" if int(hashlib.sha256(session_id.encode()).hexdigest()[:8], 16) % 2 == 1 else "control"


def session_start_context(payload: Any, mode: Any, env: Mapping[str, str]) -> str | None:
    """In "ab" mode, for an interactive fresh session start: RULES_TEXT (rules arm) or CONTROL_TEXT; else None."""
    if concise_mode(mode) != "ab" or not isinstance(payload, dict):
        return None
    session_id = payload.get("session_id")
    if not isinstance(session_id, str) or not session_id or payload.get("source") not in INJECT_SOURCES:
        return None
    if env.get("CLAUDE_CODE_ENTRYPOINT", "cli") not in INTERACTIVE_ENTRYPOINTS:
        return None
    return RULES_TEXT if arm_for(session_id) == "rules" else CONTROL_TEXT


def session_start_output(payload: Any, mode: Any, env: Mapping[str, str]) -> dict[str, Any]:
    """SessionStart hook output carrying the arm's context, or {} (the hook CLI's main() fails open on errors)."""
    context = session_start_context(payload, mode, env)
    if context is None:
        return {}
    return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context}}


def antigravity_session_start_output(
    payload: Any, mode: Any, *, already_injected: bool = False
) -> dict[str, Any]:
    """Antigravity SessionStart hook output (`injectSteps`) for `file` or `ab` mode, or {}."""
    resolved_mode = concise_mode(mode)
    if resolved_mode == "off" or not isinstance(payload, dict) or already_injected:
        return {}
    if resolved_mode == "ab":
        conv_id = payload.get("conversationId") or payload.get("conversation_id")
        if not isinstance(conv_id, str) or not conv_id or arm_for(conv_id) != "rules":
            return {}
    return {"injectSteps": [{"systemMessage": {"systemMessage": RULES_TEXT}}]}
