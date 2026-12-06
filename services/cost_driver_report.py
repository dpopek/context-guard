"""`cg budget` cost-driver figures and evidence-gated advice from the `cost_drivers` ledger section.

Figures sum the last WINDOW_DAYS days. An advice item needs measured cost (estimated for recaps): at
least MIN_COLLECT_DAYS of collection, EVENT_FLOOR events and COST_FLOOR_SHARE of Claude cost, and its
setting must not already be off. Effort and idle compaction are figures only. Background features that
leave no transcript record get one low-severity item with no figure.
"""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from core.cold_cache import read_claude_settings
from services import cost_drivers

MIN_COLLECT_DAYS = 7
EVENT_FLOOR = 3
COST_FLOOR_SHARE = 0.005
MEDIUM_SHARE = 0.01
HIGH_SHARE = 0.05
LSP_MARKETPLACE = "claude-plugins-official"
LSP_MARKERS: tuple[tuple[str, str], ...] = (
    ("tsconfig.json", "typescript-lsp"),
    ("pyproject.toml", "pyright-lsp"), ("setup.py", "pyright-lsp"), ("setup.cfg", "pyright-lsp"),
    ("go.mod", "gopls-lsp"),
    ("Cargo.toml", "rust-analyzer-lsp"),
    ("composer.json", "php-lsp"),
    ("pom.xml", "jdtls-lsp"), ("build.gradle", "jdtls-lsp"),
    ("build.gradle.kts", "kotlin-lsp"),
    ("*.csproj", "csharp-lsp"),
    ("Package.swift", "swift-lsp"),
    ("Gemfile", "ruby-lsp"),
    ("CMakeLists.txt", "clangd-lsp"), ("compile_commands.json", "clangd-lsp"),
)
_LEVELS = (*cost_drivers.EFFORTS, "other", "unset")
_SUB_FIELDS = ("runs", "calls", "tokens", "cache_write", "output")
_GOAL_ENV = "CLAUDE_CODE_GOAL_CHECKIN_MINUTES"
_SUGGEST_FLAG = "promptSuggestionEnabled"
_FEATURES = {
    _GOAL_ENV: "goal check-ins (CLAUDE_CODE_GOAL_CHECKIN_MINUTES=0 turns them off)",
    _SUGGEST_FLAG: 'prompt suggestions ("promptSuggestionEnabled": false)',
}
_RECAP_COPY = (
    'Set "awaySummaryEnabled": false in settings.json: {n:,} standalone session recaps cost ~{tok:,} tokens'
    " ({pct:.1%} of Claude cost) in 30 days.",
    "Saving not measured; recap cost is estimated as one full cache write of the context. {reused:,} recap(s)"
    " were reused by idle compaction: with it on, disabling recaps can move that cost to a separate compaction"
    " request.",
)
# driver, kind, target, (action, caveat)
_TURN_ADVICE = (
    ("other_session", "background_cross_session_turns", "crossSessionInbound", (
        'Set "crossSessionInbound": "hold" in settings.json: {n:,} turns started by messages from other sessions'
        " cost {tok:,} tokens ({pct:.1%}) in 30 days. Held messages wait for you instead of starting a turn.",
        "Saving not measured; held turns still run when you accept them.",
    )),
    ("scheduled", "background_scheduled_turns", "scheduled tasks / /loop", (
        "Lengthen the interval of scheduled tasks and /loop, or stop the ones you no longer need: {n:,} turns cost"
        " {tok:,} tokens ({pct:.1%}) in 30 days.",
        "Saving not measured; a longer interval lowers this cost but does not remove it.",
    )),
)
_EXPLORE_COPY = (
    "Define an Explore agent with model: haiku (or set model: haiku in your existing override): {n:,}"
    " default-model runs on {models} cost {tok:,} tokens ({pct:.1%}) in 30 days.",
    "Saving not measured; Haiku may need more calls. {k:,} run(s) given a model by the calling agent are excluded.",
)
_LSP_COPY = (
    "Run `/plugin install {plugin}@" + LSP_MARKETPLACE + "`: this workspace has `{marker}`, and code intelligence can"
    " replace some file reads and searches. The language server binary must be on PATH.",
    "Saving not measured; the plugin adds its own tool definitions to the prompt.",
)
_UNMEASURED_COPY = (
    "Background features with no transcript trace may use tokens while you are idle: {features}. Turn them off"
    " if you do not use them.",
    "Cost unavailable: these features leave no transcript record.",
)


def _usd(uusd: int) -> float:
    return uusd / 1_000_000


def _share(part_uusd: int, total_uusd: int) -> float:
    return part_uusd / total_uusd if total_uusd > 0 else 0.0


def _window(usage_state: Mapping[str, Any] | None, window_start: str) -> tuple[str | None, dict[str, int]]:
    """The earliest day of the whole section, and every counter summed over days from `window_start` on."""
    raw = usage_state.get(cost_drivers.SECTION) if isinstance(usage_state, Mapping) else None
    section = cost_drivers.normalise(raw)
    merged: dict[str, int] = {}
    for day, row in section.items():
        if day >= window_start:
            for key, value in row.items():
                merged[key] = merged.get(key, 0) + value
    return (min(section) if section else None), merged


def _background(m: Mapping[str, int], total_uusd: int) -> list[dict[str, Any]]:
    rows = []
    for trigger in cost_drivers.TRIGGERS:
        calls = m.get(f"trig.{trigger}.calls", 0)
        if not calls:
            continue
        cost = m.get(f"trig.{trigger}.cost_uusd", 0)
        rows.append({
            "driver": trigger, "events": m.get(f"trig.{trigger}.turns", 0), "calls": calls,
            "tokens": m.get(f"trig.{trigger}.tokens", 0), "cost_usd": _usd(cost),
            "cost_share": _share(cost, total_uusd), "basis": "measured",
        })
    return sorted(rows, key=lambda row: -row["cost_usd"])


def _recap(m: Mapping[str, int], total_uusd: int) -> dict[str, Any]:
    count, reused = m.get("recap.n", 0), m.get("recap_reused.n", 0)
    cost = max(0, m.get("recap.cost_uusd", 0) - m.get("recap_reused.cost_uusd", 0))
    return {
        "count": count, "reused": reused, "standalone": max(0, count - reused),
        "standalone_tokens": max(0, m.get("recap.tokens", 0) - m.get("recap_reused.tokens", 0)),
        "standalone_cost_usd": _usd(cost), "standalone_share": _share(cost, total_uusd),
    }


def _idle_compaction(m: Mapping[str, int]) -> dict[str, Any]:
    return {
        "own": m.get("idle_compact.n", 0), "own_tokens": m.get("idle_compact.tokens", 0),
        "own_cost_usd": _usd(m.get("idle_compact.cost_uusd", 0)), "reuse": m.get("idle_compact_reuse.n", 0),
    }


def _effort(m: Mapping[str, int]) -> list[dict[str, Any]]:
    rows = []
    for level in _LEVELS:
        calls = m.get(f"eff.{level}.calls", 0)
        if calls:
            output, thinking = m.get(f"eff.{level}.output", 0), m.get(f"eff.{level}.thinking", 0)
            rows.append({"level": level, "calls": calls, "output": output, "thinking": thinking,
                         "thinking_share": thinking / output if output else None})
    return rows


def _subagents(m: Mapping[str, int], total_uusd: int) -> list[dict[str, Any]]:
    """One row per `sub.<agent>|<model>|<source>`, most expensive first."""
    acc: dict[tuple[str, str, str], dict[str, int]] = {}
    for key, value in m.items():
        if not key.startswith("sub."):
            continue
        ident, _, field = key[len("sub."):].rpartition(".")
        agent, sep, rest = ident.partition("|")
        model, sep_source, source = rest.rpartition("|")
        if field and sep and sep_source:
            acc.setdefault((agent, model, source), {})[field] = value
    rows = [
        {"agent_type": agent, "model": model, "source": source, **{f: row.get(f, 0) for f in _SUB_FIELDS},
         "cost_usd": _usd(row.get("cost_uusd", 0)), "cost_share": _share(row.get("cost_uusd", 0), total_uusd)}
        for (agent, model, source), row in acc.items()
    ]
    return sorted(rows, key=lambda row: (-row["cost_usd"], row["agent_type"], row["model"], row["source"]))


def summary(usage_state: Mapping[str, Any] | None, today: date) -> dict[str, Any]:
    """30-day Claude cost-driver figures; every share is of the window's total Claude cost."""
    window_start = (today - timedelta(days=cost_drivers.WINDOW_DAYS - 1)).isoformat()
    since, m = _window(usage_state, window_start)
    total_uusd = m.get("all.cost_uusd", 0)
    return {
        "window_days": cost_drivers.WINDOW_DAYS,
        "window_start": window_start,
        "since": since,
        "collected_days": max(0, (today - date.fromisoformat(since)).days + 1) if since else 0,
        "total": {"calls": m.get("all.calls", 0), "tokens": m.get("all.tokens", 0), "cost_usd": _usd(total_uusd)},
        "background": _background(m, total_uusd),
        "recap": _recap(m, total_uusd),
        "idle_compaction": _idle_compaction(m),
        "effort": _effort(m),
        "subagents": _subagents(m, total_uusd),
    }


def merge_settings(layers: Sequence[Mapping[str, Any]], env: Mapping[str, str]) -> dict[str, Any]:
    """Effective Claude settings: scalar flags and `enabledPlugins` (a later layer wins), env over the process env."""
    flags: dict[str, Any] = {}
    merged_env = dict(env)
    plugins: dict[str, bool] = {}
    for layer in layers:
        if not isinstance(layer, Mapping):
            continue
        flags.update({k: v for k, v in layer.items() if isinstance(k, str) and isinstance(v, (bool, str, int))})
        block = layer.get("env")
        if isinstance(block, Mapping):
            merged_env.update({k: v for k, v in block.items() if isinstance(k, str) and isinstance(v, str)})
        enabled = layer.get("enabledPlugins")
        if isinstance(enabled, Mapping):
            plugins.update({k: v for k, v in enabled.items() if isinstance(k, str) and isinstance(v, bool)})
    return {"flags": flags, "env": merged_env, "plugins": plugins}


def _severity(share: float) -> str:
    return "high" if share >= HIGH_SHARE else "medium" if share >= MEDIUM_SHARE else "low"


def _clears_floors(figures: Mapping[str, Any], events: int, share: float) -> bool:
    collected = figures.get("collected_days", 0)
    return collected >= MIN_COLLECT_DAYS and events >= EVENT_FLOOR and share >= COST_FLOOR_SHARE


def _item(kind: str, target: str, copy: tuple[str, str], cost_30d: dict[str, Any] | None) -> dict[str, Any]:
    return {
        "id": f"{kind}:claude", "kind": kind,
        "severity": _severity(cost_30d["cost_share"]) if cost_30d else "low",
        "harness": "claude", "target": target, "action": copy[0], "estimated_tokens_delta": None,
        "evidence": cost_30d["basis"] if cost_30d else "unavailable", "auto_applied": False,
        "guaranteed_savings": False, "cache_caveat": copy[1], "cost_30d": cost_30d,
    }


def _recap_item(figures: Mapping[str, Any], flags: Mapping[str, Any]) -> list[dict[str, Any]]:
    recap = figures["recap"]
    n, tok, share = recap["standalone"], recap["standalone_tokens"], recap["standalone_share"]
    if flags.get("awaySummaryEnabled") is False or not _clears_floors(figures, n, share):
        return []
    copy = (_RECAP_COPY[0].format(n=n, tok=tok, pct=share), _RECAP_COPY[1].format(reused=recap["reused"]))
    cost = {"tokens": tok, "cost_share": share, "basis": "estimated"}
    return [_item("background_session_recap", "awaySummaryEnabled", copy, cost)]


def _turn_items(figures: Mapping[str, Any], flags: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = {row["driver"]: row for row in figures["background"]}
    items = []
    for driver, kind, target, (action, caveat) in _TURN_ADVICE:
        row = rows.get(driver)
        if row is None or not _clears_floors(figures, row["events"], row["cost_share"]):
            continue
        if driver == "other_session" and flags.get("crossSessionInbound") in ("hold", "refuse"):
            continue
        copy = (action.format(n=row["events"], tok=row["tokens"], pct=row["cost_share"]), caveat)
        items.append(_item(kind, target, copy, {"tokens": row["tokens"], "cost_share": row["cost_share"],
                                                "basis": "measured"}))
    return items


def _explore_item(figures: Mapping[str, Any]) -> list[dict[str, Any]]:
    explore = [row for row in figures["subagents"] if row["agent_type"] == "Explore"]
    counted = [row for row in explore if row["source"] == "default" and "haiku" not in row["model"].lower()]
    runs = sum(row["runs"] for row in counted)
    share = sum(row["cost_share"] for row in counted)
    if not counted or not _clears_floors(figures, runs, share):
        return []
    tok = sum(row["tokens"] for row in counted)
    models = ", ".join(sorted({row["model"] for row in counted}))
    explicit = sum(row["runs"] for row in explore if row["source"] == "explicit")
    copy = (_EXPLORE_COPY[0].format(n=runs, models=models, tok=tok, pct=share), _EXPLORE_COPY[1].format(k=explicit))
    cost = {"tokens": tok, "cost_share": share, "basis": "measured"}
    return [_item("subagent_model_exploration", "Explore", copy, cost)]


def _unmeasured_item(figures: Mapping[str, Any], effective: Mapping[str, Any]) -> list[dict[str, Any]]:
    flags, env = effective.get("flags", {}), effective.get("env", {})
    off = {_GOAL_ENV: str(env.get(_GOAL_ENV, "")).strip() == "0", _SUGGEST_FLAG: flags.get(_SUGGEST_FLAG) is False}
    on = [name for name in _FEATURES if not off[name]]
    if not figures["total"]["calls"] or not on:
        return []
    action = _UNMEASURED_COPY[0].format(features=" and ".join(_FEATURES[name] for name in on))
    return [_item("background_unmeasured", ", ".join(on), (action, _UNMEASURED_COPY[1]), None)]


def advice_items(figures: Mapping[str, Any], effective: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Claude advice items in `cg budget` recommendation shape, each backed by its 30-day cost."""
    flags = effective.get("flags", {})
    return [
        *_recap_item(figures, flags), *_turn_items(figures, flags), *_explore_item(figures),
        *_unmeasured_item(figures, effective),
    ]


def claude_project_dir(home: Path, workspace: Path) -> Path:
    """Claude Code's transcript directory for `workspace`: every non-alphanumeric character becomes `-`."""
    return home / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(workspace))


def _has_marker(workspace: Path, marker: str) -> bool:
    if marker.startswith("*"):
        return any(workspace.glob(marker))
    return (workspace / marker).is_file()


def _recent_transcript(project: Path, today: date) -> bool:
    """A top-level `*.jsonl` modified in the last WINDOW_DAYS days; stat only, never read."""
    cutoff = today - timedelta(days=cost_drivers.WINDOW_DAYS - 1)
    found = False
    try:
        found = any(date.fromtimestamp(log.stat().st_mtime) >= cutoff for log in project.glob("*.jsonl"))
    except OSError:
        found = False
    return found


def lsp_items(workspace: Path, home: Path, today: date, plugins: Mapping[str, Any]) -> list[dict[str, Any]]:
    """One low-severity item per official LSP plugin whose language marker the workspace has and that is not enabled."""
    if not _recent_transcript(claude_project_dir(home, workspace), today):
        return []
    found: dict[str, str] = {}
    for marker, plugin in LSP_MARKERS:
        if plugin not in found and _has_marker(workspace, marker):
            found[plugin] = marker
    return [
        {**_item("lsp_plugin_missing", f"{plugin}@{LSP_MARKETPLACE}",
                 (_LSP_COPY[0].format(plugin=plugin, marker=marker), _LSP_COPY[1]), None),
         "id": f"lsp_plugin_missing:{plugin}"}
        for plugin, marker in found.items()
        if plugins.get(f"{plugin}@{LSP_MARKETPLACE}") is not True
    ]


def collect(
    usage_state: Mapping[str, Any] | None, *, home: Path, workspace: Path | None, today: date, env: Mapping[str, str],
) -> dict[str, Any]:
    """Figures and advice items for `cg budget`; settings are read from the user and workspace layers."""
    figures = summary(usage_state, today)
    effective = merge_settings(read_claude_settings(home, str(workspace) if workspace else None), env)
    items = advice_items(figures, effective)
    if workspace is not None:
        items += lsp_items(workspace, home, today, effective["plugins"])
    return {"figures": figures, "items": items}


def _pct(value: Any) -> str:
    return f"{value:.1%}" if isinstance(value, (int, float)) and not isinstance(value, bool) else "-"


def _table(title: str, header: Sequence[str], rows: Sequence[Sequence[Any]]) -> list[str]:
    if not rows:
        return []
    cells = [[f"{v:,}" if isinstance(v, int) and not isinstance(v, bool) else str(v) for v in row] for row in rows]
    return ["", f"### {title}", "", "| " + " | ".join(header) + " |", "|" + "---|" * len(header),
            *("| " + " | ".join(row) + " |" for row in cells)]


def _background_rows(figures: Mapping[str, Any]) -> list[list[Any]]:
    recap, idle, total = figures["recap"], figures["idle_compaction"], figures["total"]["cost_usd"]
    rows: list[list[Any]] = [
        [r["driver"], r["events"], r["calls"], r["tokens"], _pct(r["cost_share"]), r["basis"]]
        for r in figures["background"]
    ]
    return rows + [
        ["session recap (standalone)", recap["standalone"], "-", recap["standalone_tokens"],
         _pct(recap["standalone_share"]), "estimated"],
        ["session recap (reused by idle compaction)", recap["reused"], "-", "-", "-", "estimated"],
        ["idle compaction (own request)", idle["own"], "-", idle["own_tokens"],
         _pct(idle["own_cost_usd"] / total if total > 0 else 0.0), "estimated"],
        ["idle compaction (reused recap)", idle["reuse"], "-", "-", "-", "estimated"],
    ]


def render_lines(figures: Mapping[str, Any]) -> list[str]:
    """Markdown section for `cg budget`; empty when the window holds no Claude activity."""
    recap, idle = figures["recap"], figures["idle_compaction"]
    tables = (figures["background"], figures["effort"], figures["subagents"])
    if not figures["total"]["calls"] and not any(tables) and not (recap["count"] or idle["own"] or idle["reuse"]):
        return []
    effort = [[r["level"], r["calls"], r["output"], r["thinking"], _pct(r["thinking_share"])] for r in figures["effort"]]
    subagents = [
        [r["agent_type"], r["model"], r["source"], r["runs"], r["calls"], r["cache_write"], r["output"],
         _pct(r["cost_share"])]
        for r in figures["subagents"]
    ]
    return [
        "", "## Claude cost drivers (last 30 days)", "",
        f"_Collecting since `{figures['since']}` ({figures['collected_days']} days). Tokens and list-price estimates,"
        " not billing._",
        *_table("Turns and background work", ("Driver", "Events", "Calls", "Tokens", "Cost share", "Basis"),
                _background_rows(figures)),
        *_table("Effort", ("Effort", "Calls", "Output", "Thinking", "Thinking share"), effort),
        *_table("Subagents", ("Agent type", "Model", "Launch", "Runs", "Calls", "Cache write", "Output", "Cost share"),
                subagents),
    ]
