"""Dated API list-price tariffs and pure per-turn / per-group cost attribution."""

from __future__ import annotations

from typing import Any, Mapping

TARIFF_EFFECTIVE_DATE = "2026-11-19"

# USD per 1M tokens: (input, cache_write, cache_read, output) as of TARIFF_EFFECTIVE_DATE.
MODEL_TARIFFS_PER_M: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-5": (4.0, 5.0, 0.40, 20.0),
    "claude-opus-5": (5.0, 6.25, 0.50, 25.0),
    "claude-opus-4-8": (4.0, 5.0, 0.40, 20.0),
    "claude-opus-4-6": (15.0, 18.75, 1.50, 75.0),
    "claude-opus-4-5": (15.0, 18.75, 1.50, 75.0),
    "claude-opus-4-1": (15.0, 18.75, 1.50, 75.0),
    "claude-opus-4": (15.0, 18.75, 1.50, 75.0),
    "claude-sonnet-5-5": (2.0, 2.50, 0.10, 10.0),
    "claude-sonnet-5": (2.0, 2.50, 0.10, 10.0),
    "claude-sonnet-4-6": (3.0, 3.75, 0.30, 15.0),
    "claude-sonnet-4-5": (3.0, 3.75, 0.30, 15.0),
    "claude-sonnet-4": (3.0, 3.75, 0.30, 15.0),
    "claude-haiku-5-5": (0.10, 0.125, 0.01, 0.50),
    "claude-haiku-4-5": (1.0, 1.25, 0.10, 5.0),
    "claude-3-5-haiku": (0.80, 1.00, 0.08, 4.0),
    "claude-fable-5-2": (8.0, 10.0, 0.80, 40.0),
    "claude-fable-5-1": (8.0, 10.0, 0.80, 40.0),
    "claude-fable-5": (8.0, 10.0, 0.80, 40.0),
    "gpt-6.2-astra": (8.0, 8.0, 0.80, 40.0),
    "gpt-6-astra": (8.0, 8.0, 0.80, 40.0),
    "gpt-6.2-sol": (2.0, 2.0, 0.10, 10.0),
    "gpt-6.1-sol": (2.0, 2.0, 0.10, 10.0),
    "gpt-6-sol": (2.0, 2.0, 0.10, 10.0),
    "gpt-6-luna": (0.10, 0.10, 0.01, 0.50),
    "gpt-5.4": (2.50, 2.50, 0.25, 15.0),
    "gpt-5-mini": (0.25, 0.25, 0.025, 2.0),
    "gpt-5": (1.25, 1.25, 0.125, 10.0),
    "gpt-4.1-mini": (0.40, 0.40, 0.10, 1.60),
    "gpt-4.1": (2.00, 2.00, 0.50, 8.0),
    "gpt-4o-mini": (0.15, 0.15, 0.075, 0.60),
    "gpt-4o": (2.50, 2.50, 1.25, 10.0),
    "o4-mini": (1.10, 1.10, 0.275, 4.40),
    "o3": (2.00, 2.00, 0.50, 8.0),
    "gemini-4-neon": (3.0, 3.0, 0.15, 15.0),
    "gemini-4-hydrogen": (1.50, 1.50, 0.075, 7.50),
    "gemini-4-carbon": (2.0, 2.0, 0.10, 10.0),
    "gemini-4-argon": (2.0, 2.0, 0.10, 10.0),
    "gemini-3.8-flash": (0.75, 0.75, 0.075, 3.75),
    "gemini-3.5-flash": (1.50, 1.50, 0.15, 9.0),
    "gemini-3.1-pro": (2.00, 2.00, 0.20, 12.0),
    "gemini-3-flash": (0.50, 0.50, 0.05, 3.0),
    "gemini-2.5-pro": (1.25, 1.25, 0.3125, 10.0),
    "gemini-2.5-flash": (0.30, 0.30, 0.075, 2.50),
}

_SORTED_PREFIXES = tuple(sorted(MODEL_TARIFFS_PER_M, key=len, reverse=True))
_PROVIDER_PREFIXES = ("models/", "anthropic/", "openai/", "google/")

# Normalized alias prefixes -> (canonical_model, precision).
_MODEL_ALIASES: dict[str, tuple[str, str]] = {
    "gemini4neon": ("gemini-4-neon", "list_price"),
    "gemini4hydrogen": ("gemini-4-hydrogen", "list_price"),
    "gemini4carbon": ("gemini-4-carbon", "list_price"),
    "gemini4argon": ("gemini-4-argon", "list_price"),
    "gemini-pro-orchestrator": ("gemini-4-carbon", "tier_alias"),
    "orchestratorcarbon": ("gemini-4-carbon", "tier_alias"),
    "orchestratorargon": ("gemini-4-carbon", "tier_alias"),
    "gemini-flash-worker-agy": ("gemini-3.5-flash", "tier_alias"),
    "codex-auto-review": ("gpt-6.1-sol", "tier_alias"),
    "claudesonnet4.6": ("claude-sonnet-4-6", "list_price"),
    "claudesonnet5.5": ("claude-sonnet-5-5", "list_price"),
    "claudeopus5.5": ("claude-opus-5-5", "list_price"),
    "claudehaiku5.5": ("claude-haiku-5-5", "list_price"),
    "claudefable5.2": ("claude-fable-5-2", "list_price"),
}
_SORTED_ALIASES = tuple(sorted(_MODEL_ALIASES, key=len, reverse=True))
_HYPHENLESS_ALIASES: dict[str, tuple[str, str]] = {
    alias.replace("-", ""): target for alias, target in _MODEL_ALIASES.items()
}
_SORTED_HYPHENLESS_ALIASES = tuple(sorted(_HYPHENLESS_ALIASES, key=len, reverse=True))


def _nonneg_int(val: Any) -> int:
    try:
        return max(0, int(val or 0))
    except (TypeError, ValueError):
        return 0


def _strip_provider_prefix(norm: str) -> str:
    for pfx in _PROVIDER_PREFIXES:
        if norm.startswith(pfx):
            return norm[len(pfx) :]
    return norm


def _resolve_tariff_parts(
    model: str | None,
) -> tuple[tuple[float, float, float, float] | None, str | None, str]:
    if not isinstance(model, str):
        return None, None, "unpriced"
    norm = _strip_provider_prefix(model.strip().lower())
    if not norm or norm == "unknown":
        return None, None, "unpriced"
    if norm in MODEL_TARIFFS_PER_M:
        return MODEL_TARIFFS_PER_M[norm], norm, "list_price"
    for candidate in _SORTED_PREFIXES:
        if (
            norm.startswith(candidate + "-")
            or norm.startswith(candidate + ".")
            or norm.startswith(candidate + ":")
        ):
            return MODEL_TARIFFS_PER_M[candidate], candidate, "list_price"
    for alias in _SORTED_ALIASES:
        if norm.startswith(alias):
            canonical, precision = _MODEL_ALIASES[alias]
            return MODEL_TARIFFS_PER_M[canonical], canonical, precision
    hyphenless = norm.replace("-", "")
    for alias in _SORTED_HYPHENLESS_ALIASES:
        if hyphenless.startswith(alias):
            canonical, precision = _HYPHENLESS_ALIASES[alias]
            return MODEL_TARIFFS_PER_M[canonical], canonical, precision
    return None, None, "unpriced"


def resolve_model_tariff_info(model: str | None) -> dict[str, Any]:
    """Resolve tariff rates, canonical model slug, and precision (`list_price`|`tier_alias`|`unpriced`)."""
    rates, canonical, precision = _resolve_tariff_parts(model)
    return {"rates": rates, "canonical_model": canonical, "precision": precision}


def resolve_model_tariff(model: str | None) -> tuple[float, float, float, float] | None:
    """Resolve `(input, cache_write, cache_read, output)` USD/1M list prices or None if unpriced."""
    return _resolve_tariff_parts(model)[0]


def compute_turn_tariff_cost_usd(
    model: str | None,
    *,
    input_tokens: int = 0,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
    output_tokens: int = 0,
    total_only: int | bool = False,
) -> float | None:
    """Pure USD cost calculation (`/ 1_000_000.0`); returns None for unpriced or total-only entries."""
    if total_only:
        return None
    rates = resolve_model_tariff(model)
    if rates is None:
        return None
    p_in, p_cw, p_cr, p_out = rates
    return (
        _nonneg_int(input_tokens) * p_in
        + _nonneg_int(cache_write_tokens) * p_cw
        + _nonneg_int(cache_read_tokens) * p_cr
        + _nonneg_int(output_tokens) * p_out
    ) / 1_000_000.0


def attribute_turn_cost(totals: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Attribute measured list-price USD and mean per-event cost across `(harness|model)` totals."""
    if not isinstance(totals, Mapping):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for key, raw in totals.items():
        if not isinstance(key, str) or "|" not in key or not isinstance(raw, Mapping):
            continue
        harness, _, model = key.partition("|")
        events = _nonneg_int(raw.get("events"))
        total_only = _nonneg_int(raw.get("total_only"))
        if events <= 0 or total_only >= events:
            measured = None
            mean_event = None
        else:
            measured = compute_turn_tariff_cost_usd(
                model,
                input_tokens=_nonneg_int(raw.get("input")),
                cache_write_tokens=_nonneg_int(raw.get("cache_write")),
                cache_read_tokens=_nonneg_int(raw.get("cache_read")),
                output_tokens=_nonneg_int(raw.get("output")),
            )
            mean_event = (measured / events) if measured is not None else None
        out[key] = {
            "harness": harness,
            "model": model,
            "events": events,
            "measured_cost_usd": measured,
            "mean_event_cost_usd": mean_event,
            "tariff_effective_date": TARIFF_EFFECTIVE_DATE,
        }
    return out
