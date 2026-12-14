"""Cold prompt-cache detection and the `/compact` hint text shared by Claude Code and Antigravity."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

COLD_GAP_MINUTES: dict[str, int] = {"claude": 60, "antigravity": 6}
MIN_CONTEXT_TOKENS = 100_000
SOFT_CONTEXT_TOKENS = 200_000
HARD_CONTEXT_TOKENS = 350_000
TAIL_BYTES = 256 * 1024
# Claude Code's native idle compaction (`idleCompaction`, settings reference): default and floor
# of `CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS`. It applies its summary only after the user's next
# prompt, so a UserPromptSubmit hook cannot see its compact_boundary yet.
CLAUDE_IDLE_COMPACT_MIN_TOKENS = 200_000
CLAUDE_IDLE_COMPACT_FLOOR_TOKENS = 100_000

_FRACTION_RE = re.compile(r"\.(\d+)")
_DIGITS_RE = re.compile(r"\s*\d+\s*")
_USAGE_KEYS = ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens")
_TRUTHY = ("1", "true", "yes", "on")
_PROVIDER_PREFIXES = ("models/", "anthropic/", "openai/", "google/")
_EXPLICIT_1M_RE = re.compile(r"(?:^|[-_.:/\[\(\s])1m(?:$|[-_.:/\]\)\s])")
_CLAUDE_1M_GEN_RE = re.compile(
    r"(?:^|[-_.:/])claude[-_.\s]?(?:opus|sonnet|haiku|fable)[-_.\s]?(?:4[-_.]8|[5-9])(?:$|[-_.:/@\[\(\s0-9a-z])"
)
_WINDOW_200K_PREFIXES = (
    "gpt-4o", "gpt4o", "gpt 4o", "gpt-4-turbo", "gpt4turbo", "gpt 4 turbo",
    "gpt-3.5", "gpt3.5", "gpt 3.5", "o1", "o3", "o4", "qwen", "bonsai", "llama", "deepseek", "mistral",
)


@dataclass(frozen=True)
class CompactionProfile:
    """Model-tiered auto-compact and cold-cache token thresholds."""

    tier: str
    soft_tokens: int
    hard_tokens: int
    cold_min_tokens: int


COMPACTION_PROFILES: dict[str, CompactionProfile] = {
    "window_200k": CompactionProfile("window_200k", 140_000, 175_000, 80_000),
    "frontier_1m": CompactionProfile("frontier_1m", 180_000, 350_000, 80_000),
    "standard_1m": CompactionProfile("standard_1m", SOFT_CONTEXT_TOKENS, HARD_CONTEXT_TOKENS, MIN_CONTEXT_TOKENS),
    "fast_1m": CompactionProfile("fast_1m", 260_000, 400_000, 150_000),
}
ANTIGRAVITY_COMPACTION_PROFILE = CompactionProfile("antigravity_1m", 125_000, 220_000, 70_000)
_ANTIGRAVITY_200K_PROFILE = CompactionProfile("window_200k", 125_000, 175_000, 70_000)


@dataclass(frozen=True)
class LastCall:
    """The last main-thread model call: epoch seconds, context size in tokens, whether it wrote
    prompt cache only with the 5-minute TTL (native idle compaction needs 1-hour TTL), and model."""

    ts: float
    context_tokens: int
    short_ttl: bool = False
    model: str = ""


def classify_compaction_tier(model: str | None) -> str:
    """Map a raw or normalized model slug to `window_200k`, `frontier_1m`, `standard_1m`, or `fast_1m`."""
    if not isinstance(model, str):
        return "standard_1m"
    raw = model.strip().lower()
    for pfx in _PROVIDER_PREFIXES:
        if raw.startswith(pfx):
            raw = raw[len(pfx):]
            break
    if not raw or raw.startswith("<") or raw in ("unknown", "auto"):
        return "standard_1m"
    has_1m = bool(_EXPLICIT_1M_RE.search(raw))
    if raw.startswith(("gemini", "orchestrator")):
        return "fast_1m" if "flash" in raw else ("frontier_1m" if "neon" in raw else "standard_1m")
    if "claude" in raw:
        if not (has_1m or _CLAUDE_1M_GEN_RE.search(raw)):
            return "window_200k"
        if "haiku" in raw:
            return "fast_1m"
        return "frontier_1m" if ("opus" in raw or "fable" in raw) else "standard_1m"
    if not has_1m and raw.startswith(_WINDOW_200K_PREFIXES):
        return "window_200k"
    if raw.startswith("gpt"):
        if "astra" in raw:
            return "frontier_1m"
        if any(tok in raw for tok in ("mini", "nano", "luna")):
            return "fast_1m"
    return "standard_1m"


def resolve_compaction_profile(
    model: str | None = None, *, model_churn: bool = False, harness: str | None = None
) -> CompactionProfile:
    """Return the compaction profile for `model`, dampening soft threshold by 25% under model churn."""
    tier = classify_compaction_tier(model)
    if harness == "antigravity":
        base = _ANTIGRAVITY_200K_PROFILE if tier == "window_200k" else ANTIGRAVITY_COMPACTION_PROFILE
    else:
        base = COMPACTION_PROFILES[tier]
    if not model_churn:
        return base
    return CompactionProfile(base.tier, (base.soft_tokens * 3) // 4, base.hard_tokens, base.cold_min_tokens)


def resolve_session_compaction_profile(
    models: Any = (), *, fallback_model: str | None = None, model_churn: bool = False, harness: str | None = None
) -> CompactionProfile:
    """Resolve the most conservative profile across active phase models, avoiding Plan/Execute oscillation."""
    candidates = (
        [m for m in models if isinstance(m, str) and m.strip()]
        if isinstance(models, Sequence) and not isinstance(models, (str, bytes))
        else []
    )
    if not candidates and isinstance(fallback_model, str) and fallback_model.strip():
        candidates = [fallback_model]
    profiles = [resolve_compaction_profile(m, harness=harness) for m in candidates] or [
        resolve_compaction_profile(None, harness=harness)
    ]
    tightest = min(profiles, key=lambda p: (p.hard_tokens, p.soft_tokens, p.cold_min_tokens))
    soft = min(p.soft_tokens for p in profiles)
    return CompactionProfile(
        tier=tightest.tier,
        soft_tokens=(soft * 3) // 4 if model_churn else soft,
        hard_tokens=min(p.hard_tokens for p in profiles),
        cold_min_tokens=min(p.cold_min_tokens for p in profiles),
    )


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


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _context_tokens(usage: dict[str, Any]) -> int:
    return sum(_count(usage.get(key)) for key in _USAGE_KEYS)


def _short_ttl_only(usage: dict[str, Any]) -> bool:
    created = usage.get("cache_creation")
    if not isinstance(created, dict):
        return False
    return _count(created.get("ephemeral_5m_input_tokens")) > 0 and _count(created.get("ephemeral_1h_input_tokens")) == 0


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
        raw_model = message.get("model") if isinstance(message, dict) else None
        stripped_model = raw_model.strip() if isinstance(raw_model, str) else ""
        model = stripped_model if stripped_model and not stripped_model.startswith("<") else ""
        return None if ts is None else LastCall(ts, ctx, _short_ttl_only(usage), model)
    return None


def claude_idle_compact_min_tokens(env: Mapping[str, str], settings: Sequence[Mapping[str, Any]]) -> int | None:
    """Claude Code's native idle-compaction threshold in tokens, or None when env or settings turn it off.

    `settings` holds the user, project and local settings objects in increasing precedence; their
    `env` blocks override the process environment, as Claude Code applies them.
    """
    merged_env = dict(env)
    flags: dict[str, bool] = {}
    for layer in settings:
        layer_env = layer.get("env")
        if isinstance(layer_env, Mapping):
            merged_env.update((k, v) for k, v in layer_env.items() if isinstance(k, str) and isinstance(v, str))
        for key in ("idleCompaction", "autoCompactEnabled"):
            if isinstance(layer.get(key), bool):
                flags[key] = layer[key]
    if merged_env.get("DISABLE_AUTO_COMPACT", "").strip().lower() in _TRUTHY or False in flags.values():
        return None
    raw = merged_env.get("CLAUDE_CODE_IDLE_COMPACT_MIN_TOKENS", "")
    if _DIGITS_RE.fullmatch(raw) and int(raw) > 0:
        return max(CLAUDE_IDLE_COMPACT_FLOOR_TOKENS, int(raw))
    return CLAUDE_IDLE_COMPACT_MIN_TOKENS


def read_claude_settings(home: Path, cwd: str | None) -> list[dict[str, Any]]:
    """User, project and local Claude Code settings objects in increasing precedence; unreadable files are skipped."""
    paths = [home / ".claude" / "settings.json"]
    if cwd:
        paths += [Path(cwd) / ".claude" / "settings.json", Path(cwd) / ".claude" / "settings.local.json"]
    layers: list[dict[str, Any]] = []
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            layers.append(data)
    return layers


def claude_cold_hint(transcript_path: str, cwd: str | None, now: float, env: Mapping[str, str], home: Path) -> str | None:
    """Claude's cold-cache hint, or None when native idle compaction already replaced the context."""
    last = claude_last_call(read_tail(transcript_path))
    hint = cold_hint("claude", last, now)
    if hint is None or last is None or last.short_ttl:
        return hint
    native_min = claude_idle_compact_min_tokens(env, read_claude_settings(home, cwd))
    return None if native_min is not None and last.context_tokens >= native_min else hint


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
    min_tokens = resolve_compaction_profile(last.model, harness=harness).cold_min_tokens
    if gap_seconds < COLD_GAP_MINUTES[harness] * 60 or last.context_tokens < min_tokens:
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
