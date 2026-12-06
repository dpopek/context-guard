"""Concise-rules A/B rows folded from Claude Code transcripts."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.concise_rules import RULES_TEXT
from services import token_usage
from services.token_usage import ingest_transcripts, restore_usage_state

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
