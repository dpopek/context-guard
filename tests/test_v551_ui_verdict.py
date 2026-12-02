"""Tests for 30d verdict labels, container-query CSS, and JS/Python divergent-model cost parity."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest

from services.outcomes_report import COST_ATTRIBUTION_BASIS, compute_associated_model_costs, render_outcomes_report
from services.tariffs import TARIFF_EFFECTIVE_DATE

EXT_DIR = Path(__file__).resolve().parent.parent / "vscode-extension"
_VSCODE_MOCK = (
    'const M=require("module"),orig=M._load;'
    'M._load=function(r,p,m){return r==="vscode"?{MarkdownString:class{constructor(){this.value="";}'
    'appendMarkdown(s){this.value+=s;}}}:orig.apply(this,arguments);};'
)


def _run_node(script_body: str, *args: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["node", "-e", _VSCODE_MOCK + "\n" + script_body, *args],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )
    return dict(json.loads(proc.stdout.strip()))


def _insights(status: str, days: int, net_saved: int) -> dict[str, Any]:
    return {
        "cacheHitLabel": "91.5%",
        "preambleLast": {"harness": "claude (cli)", "last": 18_400, "recentMedian": 18_000, "sessions": 5},
        "preambleByHarness": {},
        "sunsetVerdict": {"windowDays": days, "targetDays": 30, "netSaved": net_saved, "status": status},
        "doctor": {"ok": True, "registeredCount": 4, "totalHarnesses": 4, "statusLabel": "OK (4/4)"},
    }


def test_verdict_short_labels_preserve_raw_code_and_subtitle_without_overflow() -> None:
    stats = {"saved_tokens": 42_000, "baseline_tokens": 100_000, "reduction_pct": 42.0}
    cases = [
        ("collecting_30d_window", "Collecting", False, 12, 42_000, "+42.0k tok"),
        ("net_positive", "Net Positive", True, 31, 150_000, "+150.0k tok"),
        ("partial_coverage_positive", "Partial Positive", True, 30, 85_000, "+85.0k tok"),
        ("sunset_candidate", "Review / Sunset", False, 35, -5_000, "-5.0k tok"),
        ("future_status", "future_status", False, 30, 0, "+0 tok"),
    ]
    payload = {s: _insights(s, d, n) for s, _, _, d, n, _ in cases}
    script = (
        'const path=require("path"),vscode=require("vscode"),r=require(path.resolve(process.argv[1],"renderers.js"));'
        'const stats=JSON.parse(process.argv[2]),cases=JSON.parse(process.argv[3]),out={};'
        'for(const[s,i]of Object.entries(cases)){out[s]={md:r.buildTooltipMarkdown(vscode.MarkdownString,"0.0.0",stats,"",i).value,'
        'sidebar:r.renderSidebarHtml("0.0.0",stats,i),webview:r.renderWebviewHtml("0.0.0",stats,i)};}'
        'out._none={sidebar:r.renderSidebarHtml("0.0.0",stats,{sunsetVerdict:null}),webview:r.renderWebviewHtml("0.0.0",stats,{sunsetVerdict:null})};'
        'console.log(JSON.stringify(out));'
    )
    res = _run_node(script, str(EXT_DIR), json.dumps(stats), json.dumps(payload))
    for status, label, is_accent, days, _saved, signed_tok in cases:
        b, acc = res[status], (" accent" if is_accent else "")
        sb = re.search(
            r'<div class="kpi-card"><div class="kpi-lbl">30d Verdict</div>'
            r'<div class="kpi-val(?P<acc>[^"]*)">(?P<val>[^<]+)</div>(?P<sub><div class="kpi-lbl">.*?</div>)?</div>',
            b["sidebar"],
        )
        wv = re.search(
            r'<div class="card"><div class="label">30d Verdict</div>'
            r'<div class="value(?P<acc>[^"]*)">(?P<val>[^<]+)</div>(?P<sub><div class="label">.*?</div>)?</div>',
            b["webview"],
        )
        assert sb is not None and wv is not None, status
        for match in (sb, wv):
            assert match.group("acc") == acc
            assert match.group("val") == label
            sub = match.group("sub") or ""
            assert f"{days}/30d ({signed_tok})" in sub and f"<code>{status}</code>" in sub
        if label != status:
            assert status not in sb.group("val") and status not in wv.group("val")
            assert f"**30d Verdict:** {label} (`{status}`)" in b["md"]
        else:
            assert f"**30d Verdict:** `{status}`" in b["md"]
        assert f"*({days}/30d \\({signed_tok}\\))*" in b["md"]

    assert '<div class="kpi-val">n/a</div>' in res["_none"]["sidebar"]
    assert '<div class="value">n/a</div>' in res["_none"]["webview"]
    assert "<code>n/a</code>" not in res["_none"]["webview"]


def test_sidebar_and_webview_card_css_contain_container_wrap_and_clamp_rules() -> None:
    stats = {"saved_tokens": 1000, "baseline_tokens": 2000, "reduction_pct": 50.0}
    script = (
        'const path=require("path"),r=require(path.resolve(process.argv[1],"renderers.js")),s=JSON.parse(process.argv[2]);'
        'console.log(JSON.stringify({sidebar:r.renderSidebarHtml("0.0.0",s,null),webview:r.renderWebviewHtml("0.0.0",s,null)}));'
    )
    res = _run_node(script, str(EXT_DIR), json.dumps(stats))
    checks = [
        (res["sidebar"], r"\.kpi-card\s*\{([^}]+)\}", ("container-type: inline-size", "min-inline-size: 0")),
        (res["sidebar"], r"\.kpi-lbl\s*\{([^}]+)\}", ("overflow-wrap: anywhere",)),
        (res["sidebar"], r"\.kpi-val\s*\{([^}]+)\}", ("overflow-wrap: anywhere",)),
        (res["webview"], r"\.card\s*\{([^}]+)\}", ("container-type: inline-size", "min-inline-size: 0")),
        (res["webview"], r"\.card \.label\s*\{([^}]+)\}", ("overflow-wrap: anywhere",)),
        (res["webview"], r"\.card \.value\s*\{([^}]+)\}", ("overflow-wrap: anywhere", "clamp(")),
    ]
    for html, sel, props in checks:
        m = re.search(sel, html)
        assert m is not None, sel
        for prop in props:
            assert prop in m.group(1)


def test_summarize_outcomes_cost_impact_matches_python_when_hook_model_diverges() -> None:
    scenarios = [
        (
            {
                "schema_version": 4,
                "by_key": {
                    "antigravity|gemini-pro-orchestrator|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0},
                    "antigravity|gemini-4-carbon|range_trim": {"total": 1, "applied": 1, "weighted_turns": 1.0},
                },
                "step_ledger": {"ag-1:5": [{"event_id": "ag_ev_1:outline", "key": "antigravity|gemini-pro-orchestrator|outline"}]},
            },
            {
                "totals": {"antigravity|gemini-4-carbon": {"events": 2, "input": 350_000, "cache_write": 0, "cache_read": 0, "output": 0, "total_only": 0}},
                "recent_turn_costs": {"antigravity|ag-1:5": {"usd": 0.80, "k": 1, "model": "gemini-4-carbon"}},
            },
        ),
        (
            {
                "schema_version": 4,
                "by_key": {
                    "claude|unknown|outline": {"total": 1, "applied": 1, "weighted_turns": 1.0},
                    "claude|claude-sonnet-4-6|range_trim": {"total": 1, "applied": 1, "weighted_turns": 1.0},
                },
                "step_ledger": {"cl-1:1": [{"event_id": "tu_1:outline", "key": "claude|unknown|outline"}]},
            },
            {
                "totals": {"claude|claude-sonnet-4-6": {"events": 1, "input": 250_000, "cache_write": 0, "cache_read": 0, "output": 0, "total_only": 0}},
                "recent_turn_costs": {"claude|tu_1": {"usd": 0.40, "k": 1, "model": "claude-sonnet-4-6"}},
            },
        ),
    ]
    script = (
        'const path=require("path"),ci=require(path.resolve(process.argv[1],"cost_insights.js"));'
        'const pairs=JSON.parse(process.argv[2]);'
        'console.log(JSON.stringify({basis:ci.COST_ATTRIBUTION_BASIS,effectiveDate:ci.TARIFF_EFFECTIVE_DATE,'
        'impacts:pairs.map(([o,u])=>ci.summarizeOutcomesCostImpact(o,u))}));'
    )
    js_res = _run_node(script, str(EXT_DIR), json.dumps(scenarios))
    assert js_res["basis"] == COST_ATTRIBUTION_BASIS
    assert js_res["effectiveDate"] == TARIFF_EFFECTIVE_DATE
    for (outcomes, usage), js_impact in zip(scenarios, js_res["impacts"]):
        py_costs = compute_associated_model_costs(outcomes, usage)
        assert f"_Basis: {COST_ATTRIBUTION_BASIS}_" in render_outcomes_report(outcomes, usage)
        for field in ("basis", "tariff_effective_date", "causal_ab", "attribution_method", "matched_calls", "budget_capped"):
            assert js_impact[field] == py_costs[field]
        for af in ("matched_cost_usd", "weighted_intervention_steps", "estimated_associated_model_cost_usd"):
            assert js_impact[af] == pytest.approx(py_costs[af])
        assert set(js_impact["by_key"]) == set(py_costs["by_key"])
        for key, py_row in py_costs["by_key"].items():
            js_row = js_impact["by_key"][key]
            for f in ("budget_capped", "unpriced", "attribution_method", "matched_calls"):
                assert js_row[f] == py_row[f]
            for af in ("weighted_intervention_steps", "estimated_associated_model_cost_usd", "matched_cost_usd"):
                assert js_row[af] == pytest.approx(py_row[af])


def test_cost_insights_rejects_null_empty_usd_and_matches_zero_weight_unpriced() -> None:
    out_zero = {"schema_version": 4, "by_key": {"claude|custom-unpriced|outline": {"total": 1, "applied": 1, "weighted_turns": 0.0}}, "step_ledger": {"s:1": [{"event_id": "c1:outline", "key": "claude|custom-unpriced|outline"}]}}
    bad_usage = {"totals": {}, "recent_turn_costs": {"claude|c1": {"usd": None, "k": 1}, "claude|c2": {"usd": "", "k": 1}, "claude|c3": ["bad"]}}
    script = (
        'const path=require("path"),ci=require(path.resolve(process.argv[1],"cost_insights.js"));'
        'console.log(JSON.stringify(ci.summarizeOutcomesCostImpact(JSON.parse(process.argv[2]),JSON.parse(process.argv[3]))));'
    )
    js_res = _run_node(script, str(EXT_DIR), json.dumps(out_zero), json.dumps(bad_usage))
    py_res = compute_associated_model_costs(out_zero, bad_usage)
    assert js_res["matched_calls"] == py_res["matched_calls"] == 0
    assert js_res["matched_cost_usd"] == py_res["matched_cost_usd"] == 0
    assert js_res["attribution_method"] == py_res["attribution_method"] == "unpriced"
    assert js_res["unpriced"] is True
    assert js_res["estimated_associated_model_cost_usd"] is None and py_res["estimated_associated_model_cost_usd"] is None
    assert js_res["by_key"]["claude|custom-unpriced|outline"]["unpriced"] is True
    assert js_res["by_key"]["claude|custom-unpriced|outline"]["attribution_method"] == "unpriced"

