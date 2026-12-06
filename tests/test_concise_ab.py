"""Concise-rules A/B rows folded from Claude Code transcripts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from core.concise_rules import RULES_TEXT, arm_for
from services import token_usage
from services.concise_ab import decide, min_detectable_effect, noise_threshold, render_lines, summary
from services.token_usage import ingest_transcripts, restore_usage_state
from services.usage_report import PreambleBreakdown, render_usage_sections, usage_summary

DAY = "2026-12-01"
SID = "sess-1"
OUR_CMD = "python3 /x/hooks/pre_invocation.py --harness claude --event SessionStart"


def roots_in(tmp_path: Path) -> dict[str, Path]:
    return {name: tmp_path / "t" / name for name in ("antigravity", "claude", "codex", "cursor")}


def write(path: Path, records: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
    return path


def main_file(roots: dict[str, Path], name: str = "s") -> Path:
    return roots["claude"] / "p" / f"{name}.jsonl"


def fold(roots: dict[str, Path], state: dict[str, Any] | None = None) -> dict[str, Any]:
    state = state if state is not None else token_usage.empty_usage_state()
    ingest_transcripts(state, roots)
    return state


def _attachment(ts: str, body: dict[str, Any], sid: str = SID, entry: str = "claude-desktop") -> dict[str, Any]:
    return {"type": "attachment", "attachment": body, "sessionId": sid, "timestamp": f"{DAY}T{ts}.000Z",
            "entrypoint": entry, "isSidechain": False}


def hook(ts: str, entry: str = "claude-desktop", command: Any = OUR_CMD) -> dict[str, Any]:
    body = {"type": "hook_success", "hookEvent": "SessionStart", "hookName": "SessionStart:startup", "command": command}
    return _attachment(ts, body, entry=entry)


def injection(ts: str, text: Any = RULES_TEXT) -> dict[str, Any]:
    return _attachment(ts, {"type": "hook_additional_context", "hookEvent": "SessionStart", "content": [text]})


def instructions(ts: str, text: str) -> dict[str, Any]:
    return _attachment(ts, {"type": "instructions", "files": [{"path": "/h/CLAUDE.md", "content": text, "type": "User"}]})


def prompt(ts: str, text: Any = "q", meta: bool = False) -> dict[str, Any]:
    return {"type": "user", "sessionId": SID, "timestamp": f"{DAY}T{ts}.000Z", "isMeta": meta,
            "message": {"role": "user", "content": text}}


def call(mid: str, ts: str, out: int, model: str = "claude-opus-5-5", sidechain: bool = False) -> dict[str, Any]:
    usage = {"input_tokens": 10, "output_tokens": out, "cache_read_input_tokens": 1_000, "cache_creation_input_tokens": 0}
    return {"type": "assistant", "timestamp": f"{DAY}T{ts}.000Z", "isSidechain": sidechain,
            "message": {"id": mid, "model": model, "usage": usage}}


def only_row(state: dict[str, Any]) -> dict[str, Any]:
    rows = list(state["concise_ab"].values())
    assert len(rows) == 1
    return rows[0]


def test_no_row_without_our_session_start_hook(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [prompt("10:00:00"), call("m1", "10:00:05", 10)])
    assert fold(roots)["concise_ab"] == {}
    write(main_file(roots, "other"), [hook("10:00:00", command="run-hook.cmd session-start"), call("m2", "10:00:05", 10)])
    assert fold(roots)["concise_ab"] == {}


def test_row_counts_calls_prompts_output_and_cost(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    tool_result = {"type": "user", "timestamp": f"{DAY}T10:02:00.000Z", "message": {"role": "user", "content": [{"type": "tool_result"}]}}
    write(main_file(roots), [
        hook("10:00:00"), injection("10:00:00"), prompt("10:00:01"), call("m1", "10:00:05", 100),
        call("m1", "10:00:06", 100), prompt("10:01:00"), call("m2", "10:01:05", 50), tool_result,
        prompt("10:02:01", meta=True), call("m3", "10:02:05", 25),
    ])
    row = only_row(fold(roots))
    assert (row["main_calls"], row["prompts"], row["output"]) == (3, 2, 175)
    assert row["injected"] and not row["file_block"] and row["models"] == {"claude-opus-5-5": 3}
    assert row["session"] == SID and row["entrypoint"] == "claude-desktop" and row["day"] == DAY
    assert row["cost"] > row["out_cost"] > 0


def test_file_block_detected(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [hook("10:00:00"), instructions("10:00:00", f"# rules\n{RULES_TEXT}\n"), call("m1", "10:00:05", 10)])
    row = only_row(fold(roots))
    assert row["file_block"] and not row["injected"]


def test_fork_copy_counts_neither_copied_calls_nor_their_prompts(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    original = [hook("10:00:00"), injection("10:00:00"), prompt("10:00:01"), call("m1", "10:00:05", 100)]
    write(main_file(roots, "a"), original)
    state = fold(roots)
    path_b = write(main_file(roots, "b"), [*original, prompt("11:00:00"), call("m9", "11:00:05", 7)])
    row = fold(roots, state)["concise_ab"][str(path_b)]
    assert (row["main_calls"], row["prompts"], row["output"]) == (1, 1, 7)
    assert row["injected"] is True


def test_subagent_and_sidechain_records_are_ignored(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(roots["claude"] / "p" / "s" / "subagents" / "agent-1.jsonl", [hook("10:00:00"), call("a1", "10:00:05", 10)])
    assert fold(roots)["concise_ab"] == {}
    write(main_file(roots), [hook("10:00:00"), prompt("10:00:01"), call("x1", "10:00:03", 99, sidechain=True),
                             call("m1", "10:00:05", 10)])
    row = only_row(fold(roots))
    assert (row["main_calls"], row["prompts"], row["output"]) == (1, 1, 10)


def test_second_session_start_keeps_one_row(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [hook("10:00:00"), injection("10:00:00"), call("m1", "10:00:05", 10),
                             hook("11:00:00"), call("m2", "11:00:05", 10)])
    row = only_row(fold(roots))
    assert row["main_calls"] == 2 and row["injected"] is True and row["start"] == f"{DAY}T10:00:00.000Z"


def test_rewind_rolls_back_and_refold_is_identical(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    records = [hook("10:00:00"), injection("10:00:00"), prompt("10:00:01"), call("m1", "10:00:05", 10),
               prompt("10:01:00"), call("m2", "10:01:05", 20)]
    path = write(main_file(roots), records)
    state = fold(roots)
    first = json.loads(json.dumps(state["concise_ab"]))
    write(path, records[:1])  # shrunk file restarts from zero
    fold(roots, state)
    assert only_row(state)["main_calls"] == 0
    write(path, records)
    fold(roots, state)
    assert state["concise_ab"] == first
    state["cursors"][str(path)]["inode"] = -1  # replaced file: roll back everything, refold from zero
    fold(roots, state)
    assert state["concise_ab"] == first


def test_malformed_attachments_do_not_raise(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    write(main_file(roots), [
        hook("10:00:00"), {"type": "attachment", "attachment": "x"}, injection("10:00:00", text=None),
        hook("10:00:00", command=5), _attachment("10:00:00", {"type": "instructions", "files": "x"}),
        {"type": "user", "message": None}, prompt("10:00:01"), call("m1", "10:00:05", 10),
    ])
    row = only_row(fold(roots))
    assert (row["main_calls"], row["prompts"]) == (1, 1) and not row["injected"]


def test_windows_hook_command_is_recognized(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    cmd = '"C:\\Python\\python.exe" C:\\cg\\hooks\\pre_invocation.py --harness claude --event SessionStart'
    write(main_file(roots), [hook("10:00:00", command=cmd), call("m1", "10:00:05", 10)])
    assert only_row(fold(roots))["main_calls"] == 1


def test_normalise_drops_bad_and_expired_rows(tmp_path: Path) -> None:
    good = {"session": "a", "start": "2026-12-01T10:00:00Z", "day": "2026-12-01", "entrypoint": "cli",
            "injected": True, "file_block": False, "main_calls": "x", "prompts": 2, "pending": 0, "output": 5,
            "cost": 0.5, "out_cost": -1, "models": {"claude-opus-5-5": 1, "bad": "y"}}
    old = {**good, "session": "b", "day": "2026-08-31"}
    edge = {**good, "session": "c", "day": "2026-09-02"}
    ledger = tmp_path / "usage.json"
    ledger.write_text(json.dumps({"concise_ab": {"/a": good, "/b": old, "/c": edge, "/d": "x", "/e": {"day": DAY}}}),
                      encoding="utf-8")
    rows = restore_usage_state(ledger)["concise_ab"]
    assert sorted(rows) == ["/a", "/c"]
    assert rows["/a"]["main_calls"] == 0 and rows["/a"]["out_cost"] == 0.0 and rows["/a"]["cost"] == 0.5
    assert rows["/a"]["models"] == {"claude-opus-5-5": 1, "bad": 0} and rows["/a"]["injected"] is True


NON_PROMPTS: tuple[dict[str, Any], ...] = (
    {"origin": {"kind": "task-notification"}, "message": {"role": "user", "content": "<task-notification>x"}},
    {"isCompactSummary": True, "message": {"role": "user", "content": "This session is being continued"}},
    {"origin": {"kind": "human"}, "message": {"role": "user", "content": "<bash-input>ls</bash-input>"}},
    {"message": {"role": "user", "content": "<local-command-stdout>ok</local-command-stdout>"}},
    {"message": {"role": "user", "content": "<system-reminder>note</system-reminder>"}},
    {"message": {"role": "user", "content": " <task-notification>legacy</task-notification>"}},
)


@pytest.mark.parametrize("extra", NON_PROMPTS)
def test_only_human_prompts_count(tmp_path: Path, extra: dict[str, Any]) -> None:
    roots = roots_in(tmp_path)
    human = {**prompt("10:00:01"), "origin": {"kind": "human"}}
    write(main_file(roots), [hook("10:00:00"), human, {**prompt("10:00:02"), **extra}, prompt("10:00:03", "legacy"),
                             call("m1", "10:00:05", 10)])
    assert only_row(fold(roots))["prompts"] == 2


def test_human_prompt_with_a_reminder_prefix_counts(tmp_path: Path) -> None:
    roots = roots_in(tmp_path)
    human = {**prompt("10:00:01", "<system-reminder>r</system-reminder>\nreal question"), "origin": {"kind": "human"}}
    write(main_file(roots), [hook("10:00:00"), human, call("m1", "10:00:05", 10)])
    assert only_row(fold(roots))["prompts"] == 1


def ids(arm: str, n: int) -> list[str]:
    return [sid for sid in (f"s{i}" for i in range(10 * n + 50)) if arm_for(sid) == arm][:n]


def row(session: str, start: str, **kw: Any) -> dict[str, Any]:
    base = {"session": session, "start": f"{DAY}T{start}.000Z", "day": DAY, "entrypoint": "cli",
            "injected": arm_for(session) == "rules", "file_block": False, "main_calls": 4, "prompts": 2,
            "pending": 0, "output": 400, "cost": 1.0, "out_cost": 0.2, "models": {"claude-opus-5-5": 4}}
    return {**base, **kw}


def ab_state(rows: list[dict[str, Any]]) -> dict[str, Any]:
    state = token_usage.empty_usage_state()
    state["concise_ab"] = {f"/p/{i}.jsonl": r for i, r in enumerate(rows)}
    return state


def test_threshold_and_mde_values() -> None:
    assert abs(noise_threshold(0.7, 338) - 0.1057) < 1e-3
    assert abs(min_detectable_effect(0.7, 338) - 0.1509) < 1e-3


def test_decide_rules() -> None:
    assert decide(337, -0.5, 0.0, 0.7, 0.0) == (None, "checkpoint not reached (337/338)")
    assert decide(338, -0.15, 0.10, 0.7, 0.0)[0] == "keep"
    assert decide(338, -0.50, 0.11, 0.7, 0.0)[0] == "drop"
    assert decide(338, -0.10, 0.0, 0.7, 0.0)[0] == "drop"  # inside T ≈ 0.106
    assert decide(338, None, 0.0, 0.7, 0.0) == (None, "no baseline")
    assert decide(338, -0.5, None, 0.7, 0.0) == (None, "no baseline")


def test_prompts_guard_ignores_noise() -> None:
    # prompts/session CV 1.0: noise alone exceeds +15.1% at 338 per arm, so the guard is max(10%, 15.1%)
    assert decide(338, -0.5, 0.14, 0.7, 1.0)[0] == "keep"
    assert decide(338, -0.5, 0.16, 0.7, 1.0) == ("drop", "prompts/session +16.0%, above the +15.1% guard")


def test_no_injected_session_means_no_report() -> None:
    state = ab_state([row(sid, "10:00:00") for sid in ids("control", 3)])
    assert summary(state) == {} and render_lines(state) == []


def test_classification_buckets() -> None:
    r, c = ids("rules", 3), ids("control", 5)
    state = ab_state([
        row(r[0], "10:00:00"), row(c[0], "10:30:00"), row(r[1], "10:40:00", injected=False),
        row(r[2], "12:00:00", entrypoint="sdk-cli"), row(c[1], "11:00:00", file_block=True),
        row(c[2], "11:10:00", main_calls=2), row(c[3], "09:00:00"),
        row(c[4], "11:20:00", entrypoint="claude-desktop"),
    ])
    s = summary(state)
    assert s["sessions"] == {"rules": 1, "control": 2, "missed": 1}
    assert s["excluded"] == {"entrypoint": 1, "file_block": 1, "few_calls": 1, "outside_window": 1}
    assert s["window"] == [f"{DAY}T10:00:00.000Z", f"{DAY}T12:00:00.000Z"]


def test_rows_sharing_a_session_merge() -> None:
    r, c = ids("rules", 1), ids("control", 1)
    state = ab_state([row(r[0], "10:00:00", main_calls=2, models={"m": 2}),
                      row(r[0], "11:00:00", main_calls=2, models={"m": 2}), row(c[0], "10:00:00")])
    s = summary(state)
    assert s["sessions"] == {"rules": 1, "control": 1, "missed": 0}
    assert s["pooled"]["rules"]["output_per_call"] == 200.0 and s["pooled"]["rules"]["prompts_per_session"] == 4.0


def test_models_below_ten_per_arm_are_hidden() -> None:
    r, c = ids("rules", 20), ids("control", 20)
    rows = [row(sid, "10:00:00", models={"A": 4}) for sid in r[:10] + c[:10]]
    rows += [row(sid, "10:00:00", models={"B": 3, "C": 1}) for sid in r[10:19] + c[10:20]]
    assert [m["model"] for m in summary(ab_state(rows))["models"]] == ["A"]


def test_early_report_shows_no_verdict() -> None:
    sessions = ids("rules", 5) + ids("control", 5)
    state = ab_state([row(sid, "10:00:00", output=400 + 40 * i) for i, sid in enumerate(sessions)])
    s = summary(state)
    assert s["verdict"] is None and s["reason"] == "checkpoint not reached (5/338)"
    text = "\n".join(render_lines(state))
    assert "### Concise rules A/B (since `2026-12-01`)" in text
    assert "checkpoint not reached (5/338)" in text and "MDE" in text and "descriptive, not decisive" in text


def test_checkpoint_verdict_keeps_lower_output() -> None:
    rules = [row(sid, "10:00:00", output=300) for sid in ids("rules", 338)]
    control = [row(sid, "10:00:00") for sid in ids("control", 338)]
    s = summary(ab_state(rules + control))
    assert s["verdict"] == "keep" and abs(s["diff"]["output_per_call"] + 0.25) < 1e-9
    assert abs(s["est_cost_effect"] + 0.05) < 1e-9 and s["diff"]["prompts_per_session"] == 0.0


def test_mde_line_agrees_with_the_verdict() -> None:
    def state(rules_out: tuple[int, int]) -> dict[str, Any]:
        rules = [row(sid, "10:00:00", output=rules_out[i % 2]) for i, sid in enumerate(ids("rules", 338))]
        return ab_state(rules + [row(sid, "10:00:00", output=(2800, 400)[i % 2])
                                 for i, sid in enumerate(ids("control", 338))])

    beyond = state((2436, 348))  # output/call -13%: beyond T ≈ 11.4%, inside MDE ≈ 16.3% (CV ≈ 0.755)
    s = summary(beyond)
    assert s["verdict"] == "keep" and s["threshold"] < 0.13 < s["mde"]
    assert "not yet distinguishable" not in "\n".join(render_lines(beyond))
    inside = state((2660, 380))  # output/call -5%: inside T
    assert summary(inside)["verdict"] == "drop"
    assert "not yet distinguishable from noise" in "\n".join(render_lines(inside))


def test_report_reaches_usage_sections() -> None:
    state = ab_state([row(sid, "10:00:00") for sid in ids("rules", 2) + ids("control", 2)])
    breakdown = PreambleBreakdown(components=(), memory_lines=0)
    assert usage_summary(state, 0, breakdown)["concise_ab"] == summary(state)
    assert "### Concise rules A/B" in "\n".join(render_usage_sections(state, 0, breakdown))
