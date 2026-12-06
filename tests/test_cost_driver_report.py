"""`cg budget` cost-driver figures and evidence-gated advice from the usage ledger."""
from __future__ import annotations

import os
from datetime import date, datetime
from pathlib import Path
from typing import Any

import pytest

from services.cost_driver_report import (
    advice_items, claude_project_dir, collect, lsp_items, merge_settings, render_lines, summary,
)
from services.token_usage import empty_usage_state

TODAY = date(2026, 12, 6)
COLLECTING = {"2026-11-20": {"all.calls": 1}}


def state_with(rows: dict[str, dict[str, int]]) -> dict[str, Any]:
    state = empty_usage_state()
    state["cost_drivers"] = rows
    return state


def kinds(items: list[dict[str, Any]]) -> set[str]:
    return {item["kind"] for item in items}


def only(items: list[dict[str, Any]], kind: str) -> dict[str, Any]:
    found = [item for item in items if item["kind"] == kind]
    assert len(found) == 1, found
    return found[0]


def severity_of(items: list[dict[str, Any]], kind: str) -> str | None:
    found = [item["severity"] for item in items if item["kind"] == kind]
    return found[0] if found else None


def items_for(rows: dict[str, dict[str, int]], *layers: dict[str, Any]) -> list[dict[str, Any]]:
    return advice_items(summary(state_with({**COLLECTING, **rows}), TODAY), merge_settings(list(layers), {}))


def cross_session(turns: int = 3, cost: int = 60_000) -> dict[str, dict[str, int]]:
    return {"2026-12-01": {"all.calls": 10, "all.cost_uusd": 1_000_000, "trig.other_session.turns": turns,
                           "trig.other_session.calls": turns, "trig.other_session.tokens": 6_000,
                           "trig.other_session.cost_uusd": cost}}


def test_summary_window_since_and_totals() -> None:
    rows = {"2026-11-06": {"all.calls": 5}, "2026-11-07": {"all.calls": 1, "all.cost_uusd": 1_000},
            "2026-12-06": {"all.calls": 2, "all.tokens": 300, "all.cost_uusd": 3_000}}
    f = summary(state_with(rows), TODAY)
    assert (f["since"], f["collected_days"], f["window_start"], f["window_days"]) == ("2026-11-06", 31, "2026-11-07", 30)
    assert f["total"] == {"calls": 3, "tokens": 300, "cost_usd": pytest.approx(0.004)}


def test_tables_carry_shares() -> None:
    rows = {"2026-12-01": {
        "all.calls": 10, "all.cost_uusd": 1_000_000, "trig.other_session.calls": 1, "trig.other_session.turns": 1,
        "trig.other_session.cost_uusd": 60_000, "eff.high.calls": 1, "eff.high.output": 100, "eff.high.thinking": 40,
        "sub.a|m|default.runs": 1, "sub.a|m|default.calls": 1, "sub.a|m|default.cost_uusd": 20_000,
        "sub.Explore|m|explicit.runs": 2, "sub.Explore|m|explicit.calls": 4, "sub.Explore|m|explicit.cost_uusd": 300_000,
    }}
    f = summary(state_with(rows), TODAY)
    assert f["background"] == [{"driver": "other_session", "events": 1, "calls": 1, "tokens": 0,
                                "cost_usd": pytest.approx(0.06), "cost_share": pytest.approx(0.06), "basis": "measured"}]
    assert f["effort"][0]["thinking_share"] == pytest.approx(0.4)
    assert [r["cost_usd"] for r in f["subagents"]] == sorted((r["cost_usd"] for r in f["subagents"]), reverse=True)
    assert f["subagents"][0]["agent_type"] == "Explore" and f["subagents"][0]["cost_share"] == pytest.approx(0.3)


def test_no_measured_items_before_seven_days() -> None:
    six_days = summary(state_with(cross_session()), TODAY)
    seven_days = summary(state_with({**cross_session(), "2026-11-30": {"all.calls": 1}}), TODAY)
    assert "background_cross_session_turns" not in kinds(advice_items(six_days, merge_settings([], {})))
    assert "background_cross_session_turns" in kinds(advice_items(seven_days, merge_settings([], {})))


def test_cross_session_item_shape() -> None:
    item = only(items_for(cross_session()), "background_cross_session_turns")
    assert item["severity"] == "high" and item["estimated_tokens_delta"] is None and item["evidence"] == "measured"
    assert item["cost_30d"] == {"tokens": 6_000, "cost_share": pytest.approx(0.06), "basis": "measured"}
    assert (item["id"], item["harness"], item["auto_applied"], item["guaranteed_savings"]) == (
        "background_cross_session_turns:claude", "claude", False, False)
    assert item["target"] == "crossSessionInbound"
    assert item["action"].startswith('Set "crossSessionInbound": "hold" in settings.json: 3 turns started by')
    assert "cost 6,000 tokens (6.0%) in 30 days." in item["action"]


@pytest.mark.parametrize(("turns", "cost", "severity"), [
    (2, 60_000, None), (3, 4_000, None), (3, 5_000, "low"), (3, 10_000, "medium"), (3, 50_000, "high")])
def test_floors_and_severity(turns: int, cost: int, severity: str | None) -> None:
    assert severity_of(items_for(cross_session(turns, cost)), "background_cross_session_turns") == severity


def test_settings_already_off_suppress_items() -> None:
    rows = {**cross_session(), "2026-12-02": {"recap.n": 3, "recap.tokens": 3_000, "recap.cost_uusd": 30_000}}
    f = summary(state_with({**COLLECTING, **rows}), TODAY)
    assert {"background_cross_session_turns", "background_session_recap"} <= kinds(advice_items(f, merge_settings([], {})))
    off = merge_settings([{"crossSessionInbound": "hold"}, {"awaySummaryEnabled": False}], {})
    assert not {"background_cross_session_turns", "background_session_recap"} & kinds(advice_items(f, off))
    assert "background_session_recap" in kinds(advice_items(f, merge_settings([{"awaySummaryEnabled": "false"}], {})))


def test_recap_item_counts_standalone_recaps_only() -> None:
    base = {"all.calls": 10, "all.cost_uusd": 1_000_000}
    few = {"2026-12-01": {**base, "recap.n": 5, "recap.tokens": 5_000, "recap.cost_uusd": 50_000,
                          "recap_reused.n": 3, "recap_reused.tokens": 3_000, "recap_reused.cost_uusd": 30_000}}
    assert "background_session_recap" not in kinds(items_for(few))
    enough = {"2026-12-01": {**base, "recap.n": 6, "recap.tokens": 6_000, "recap.cost_uusd": 60_000,
                             "recap_reused.n": 3, "recap_reused.tokens": 3_000, "recap_reused.cost_uusd": 30_000}}
    item = only(items_for(enough), "background_session_recap")
    assert item["cost_30d"] == {"tokens": 3_000, "cost_share": pytest.approx(0.03), "basis": "estimated"}
    assert item["evidence"] == "estimated" and item["target"] == "awaySummaryEnabled"
    assert "3 recap(s) were reused" in item["cache_caveat"]
    assert "3 standalone session recaps cost ~3,000 tokens (3.0% of Claude cost)" in item["action"]


def test_explore_advice_only_for_default_non_haiku_runs() -> None:
    rows = {"2026-12-01": {
        "all.calls": 50, "all.cost_uusd": 1_000_000,
        "sub.Explore|claude-opus-5-5|default.runs": 3, "sub.Explore|claude-opus-5-5|default.calls": 3,
        "sub.Explore|claude-opus-5-5|default.tokens": 9_000, "sub.Explore|claude-opus-5-5|default.cost_uusd": 20_000,
        "sub.Explore|claude-opus-5-5|explicit.runs": 10, "sub.Explore|claude-opus-5-5|explicit.cost_uusd": 500_000,
        "sub.Explore|claude-haiku-5-5|default.runs": 9, "sub.Explore|claude-haiku-5-5|default.cost_uusd": 10_000,
        "sub.read-only-reviewer|claude-opus-5-5|default.runs": 20,
        "sub.read-only-reviewer|claude-opus-5-5|default.cost_uusd": 300_000,
    }}
    items = items_for(rows)
    sub = [it for it in items if it["kind"] == "subagent_model_exploration"]
    assert len(sub) == 1 and sub[0]["target"] == "Explore"
    assert sub[0]["cost_30d"]["cost_share"] == pytest.approx(0.02) and "10 run(s)" in sub[0]["cache_caveat"]
    assert "3 default-model runs on claude-opus-5-5 cost 9,000 tokens (2.0%)" in sub[0]["action"]


def test_explore_needs_three_default_runs() -> None:
    rows = {"2026-12-01": {"all.calls": 10, "all.cost_uusd": 1_000_000, "sub.Explore|claude-opus-5-5|default.runs": 2,
                           "sub.Explore|claude-opus-5-5|default.cost_uusd": 50_000}}
    assert "subagent_model_exploration" not in kinds(items_for(rows))


def test_unmeasured_item_lists_features_not_turned_off() -> None:
    f = summary(state_with({"2026-12-05": {"all.calls": 1}}), TODAY)
    item = only(advice_items(f, merge_settings([], {})), "background_unmeasured")
    assert (item["severity"], item["evidence"], item["cost_30d"]) == ("low", "unavailable", None)
    assert item["target"] == "CLAUDE_CODE_GOAL_CHECKIN_MINUTES, promptSuggestionEnabled"
    assert "goal check-ins (CLAUDE_CODE_GOAL_CHECKIN_MINUTES=0 turns them off) and prompt suggestions" in item["action"]
    goal_off = advice_items(f, merge_settings([], {"CLAUDE_CODE_GOAL_CHECKIN_MINUTES": " 0 "}))
    assert "CLAUDE_CODE_GOAL_CHECKIN_MINUTES" not in only(goal_off, "background_unmeasured")["action"]
    both_off = merge_settings([{"promptSuggestionEnabled": False, "env": {"CLAUDE_CODE_GOAL_CHECKIN_MINUTES": "0"}}], {})
    assert "background_unmeasured" not in kinds(advice_items(f, both_off))
    assert "background_unmeasured" not in kinds(advice_items(summary(state_with({}), TODAY), merge_settings([], {})))


def test_effort_and_idle_compaction_are_never_advised() -> None:
    rows = {"2026-12-01": {"all.calls": 100, "all.cost_uusd": 1_000_000, "eff.max.calls": 90,
                           "eff.max.output": 9_000, "idle_compact.n": 50, "idle_compact.tokens": 50_000,
                           "idle_compact.cost_uusd": 200_000}}
    f = summary(state_with({**COLLECTING, **rows}), TODAY)
    assert f["idle_compaction"]["own"] == 50 and f["effort"][0]["level"] == "max"
    assert kinds(advice_items(f, merge_settings([], {}))) <= {"background_unmeasured"}


def test_merge_settings_layers_and_env() -> None:
    eff = merge_settings(
        [{"a": 1, "b": "x", "nested": {"k": 1}, "env": {"E": "1", "N": 2}, "enabledPlugins": {"p@m": True, "q": "y"}},
         {"a": 2, "env": {"E": "2"}, "enabledPlugins": {"p@m": False}}],
        {"E": "0", "P": "proc"},
    )
    assert eff == {"flags": {"a": 2, "b": "x"}, "env": {"E": "2", "P": "proc"}, "plugins": {"p@m": False}}


def test_junk_ledger_yields_empty_figures() -> None:
    for usage in (None, {"cost_drivers": "x"}, {"cost_drivers": {"2026-12-06": "y"}}):
        f = summary(usage, TODAY)
        assert (f["since"], f["total"]["calls"], f["background"], f["subagents"]) == (None, 0, [], [])
        assert advice_items(f, merge_settings([], {})) == []


def lsp_setup(tmp_path: Path, *markers: str, transcript_day: date | None = TODAY) -> tuple[Path, Path]:
    ws, home = tmp_path / "ws", tmp_path / "home"
    ws.mkdir(parents=True)
    for name in markers:
        (ws / name).write_text("")
    if transcript_day is not None:
        project = claude_project_dir(home, ws)
        project.mkdir(parents=True)
        log = project / "s.jsonl"
        log.write_text("{}")
        stamp = datetime(transcript_day.year, transcript_day.month, transcript_day.day, 12).timestamp()
        os.utime(log, (stamp, stamp))
    return ws, home


def test_lsp_item_for_marker_without_plugin(tmp_path: Path) -> None:
    ws, home = lsp_setup(tmp_path, "pyproject.toml")
    (item,) = lsp_items(ws, home, TODAY, {})
    assert (item["id"], item["target"], item["severity"]) == (
        "lsp_plugin_missing:pyright-lsp", "pyright-lsp@claude-plugins-official", "low")
    assert (item["kind"], item["evidence"], item["cost_30d"]) == ("lsp_plugin_missing", "unavailable", None)
    assert "/plugin install pyright-lsp@claude-plugins-official" in item["action"]
    assert "this workspace has `pyproject.toml`" in item["action"] and "PATH" in item["action"]


def test_lsp_no_item_when_plugin_enabled(tmp_path: Path) -> None:
    ws, home = lsp_setup(tmp_path, "pyproject.toml")
    assert lsp_items(ws, home, TODAY, {"pyright-lsp@claude-plugins-official": True}) == []
    assert len(lsp_items(ws, home, TODAY, {"pyright-lsp@claude-plugins-official": False})) == 1


def test_lsp_needs_recent_transcript(tmp_path: Path) -> None:
    ws, home = lsp_setup(tmp_path / "none", "go.mod", transcript_day=None)
    assert lsp_items(ws, home, TODAY, {}) == []
    ws, home = lsp_setup(tmp_path / "old", "go.mod", transcript_day=date(2026, 10, 27))
    assert lsp_items(ws, home, TODAY, {}) == []
    ws, home = lsp_setup(tmp_path / "edge", "go.mod", transcript_day=date(2026, 11, 7))
    assert [it["target"] for it in lsp_items(ws, home, TODAY, {})] == ["gopls-lsp@claude-plugins-official"]


def test_lsp_csproj_glob_and_dedupe(tmp_path: Path) -> None:
    ws, home = lsp_setup(tmp_path, "App.csproj", "pyproject.toml", "setup.py")
    assert [it["target"].split("@")[0] for it in lsp_items(ws, home, TODAY, {})] == ["pyright-lsp", "csharp-lsp"]


def test_claude_project_dir_name(tmp_path: Path) -> None:
    assert claude_project_dir(tmp_path, Path("/a/b.c/d")) == tmp_path / ".claude" / "projects" / "-a-b-c-d"


def test_render_lines_sections() -> None:
    rows = {"2026-12-01": {
        "all.calls": 10, "all.cost_uusd": 1_000_000, "trig.typed.turns": 2, "trig.typed.calls": 8,
        "trig.typed.tokens": 4_000, "trig.typed.cost_uusd": 700_000, "eff.high.calls": 8, "eff.high.output": 800,
        "eff.high.thinking": 200, "sub.Explore|claude-opus-5-5|default.runs": 1,
        "sub.Explore|claude-opus-5-5|default.calls": 2, "sub.Explore|claude-opus-5-5|default.cost_uusd": 300_000,
        "recap.n": 2, "recap.tokens": 2_000, "recap.cost_uusd": 20_000,
    }}
    lines = render_lines(summary(state_with(rows), TODAY))
    assert lines[0] == "" and "## Claude cost drivers (last 30 days)" in lines
    assert "_Collecting since `2026-12-01` (6 days). Tokens and list-price estimates, not billing._" in lines
    assert "| Driver | Events | Calls | Tokens | Cost share | Basis |" in lines
    assert "| typed | 2 | 8 | 4,000 | 70.0% | measured |" in lines
    assert any(line.startswith("| session recap (standalone) | 2 |") for line in lines)
    assert any(line.startswith("| Effort |") for line in lines) and "| high | 8 | 800 | 200 | 25.0% |" in lines
    assert any(line.startswith("| Explore | claude-opus-5-5 | default | 1 | 2 |") for line in lines)
    assert render_lines(summary(state_with({}), TODAY)) == []


def test_collect_reads_workspace_settings(tmp_path: Path) -> None:
    home, ws = tmp_path / "home", tmp_path / "ws"
    (ws / ".claude").mkdir(parents=True)
    (ws / ".claude" / "settings.json").write_text('{"crossSessionInbound": "hold"}')
    state = state_with({**COLLECTING, **cross_session()})
    assert "background_cross_session_turns" in kinds(collect(state, home=home, workspace=None, today=TODAY, env={})["items"])
    out = collect(state, home=home, workspace=ws, today=TODAY, env={})
    assert "background_cross_session_turns" not in kinds(out["items"]) and out["figures"]["total"]["calls"] > 0
