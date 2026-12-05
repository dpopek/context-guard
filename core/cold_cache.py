"""Cold prompt-cache detection and the `/compact` hint text shared by Claude Code and Antigravity."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any

COLD_GAP_MINUTES: dict[str, int] = {"claude": 60, "antigravity": 30}
MIN_CONTEXT_TOKENS = 100_000
TAIL_BYTES = 256 * 1024

_FRACTION_RE = re.compile(r"\.(\d+)")
_USAGE_KEYS = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")


@dataclass(frozen=True)
class LastCall:
    """The last main-thread model call: epoch seconds and context size in tokens."""

    ts: float
    context_tokens: int


def parse_iso_ts(value: Any) -> float | None:
    """Parse an ISO-8601 timestamp to epoch seconds; naive values are UTC, any fraction length works."""
    if not isinstance(value, str) or not value:
        return None
    text = value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value
    text = _FRACTION_RE.sub(lambda m: "." + (m.group(1) + "000000")[:6], text, count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def _context_tokens(usage: dict[str, Any]) -> int:
    total = 0
    for key in _USAGE_KEYS:
        val = usage.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            total += val
    return total


def claude_last_call(tail: str) -> LastCall | None:
    """Return the newest main-thread Claude call in a transcript tail, or None if none is usable."""
    for line in reversed(tail.split("\n")):  # not splitlines(): JSON may hold raw U+2028/U+0085
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "system" and obj.get("subtype") == "compact_boundary":
            return None
        if obj.get("type") != "assistant" or obj.get("isSidechain") is True:
            continue
        message = obj.get("message")
        usage = message.get("usage") if isinstance(message, dict) else None
        if not isinstance(usage, dict):
            continue
        ctx = _context_tokens(usage)
        if ctx <= 0:
            continue
        ts = parse_iso_ts(obj.get("timestamp"))
        return None if ts is None else LastCall(ts, ctx)
    return None


def read_tail(path: str, max_bytes: int = TAIL_BYTES) -> str:
    """Read the last `max_bytes` of a file as text, dropping a partial first line; "" on any error."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            start = max(0, size - max_bytes)
            fh.seek(start)
            data = fh.read()
    except (OSError, ValueError):
        return ""
    text = data.decode("utf-8", errors="replace")
    if start > 0:
        newline = text.find("\n")
        text = "" if newline < 0 else text[newline + 1:]
    return text


def cold_hint(harness: str, last: LastCall | None, now: float) -> str | None:
    """Return the cold-cache `/compact` hint when the idle gap and context size cross the thresholds."""
    if last is None or harness not in COLD_GAP_MINUTES:
        return None
    gap_seconds = now - last.ts
    if gap_seconds < COLD_GAP_MINUTES[harness] * 60 or last.context_tokens < MIN_CONTEXT_TOKENS:
        return None
    minutes = int(gap_seconds // 60)
    gap = f"{minutes} min" if minutes < 120 else f"{minutes // 60} h"
    return (
        f"CONTEXT-GUARD COLD CACHE: The last model call in this session was {gap} ago, so the prompt "
        f"cache has expired and this turn re-sends about {last.context_tokens // 1000}k tokens uncached. "
        "Answer the user's request normally. At the end of your response, add one short line recommending "
        "`/compact` now: the cache is warm again after this turn, so compaction is cheap and every later "
        "turn reads a smaller context."
    )
