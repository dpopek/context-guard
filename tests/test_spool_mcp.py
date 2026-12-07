from __future__ import annotations

import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

import pytest

from services.migration_guard import RollbackJournal
from bin.cg_spool import main as cg_spool_main
from spool.classifier import slice_verified_lines
from spool.gc import SpoolGrepQuery, SpoolReadScope, SpoolSliceQuery
from spool.mcp_server import is_cursor_spool_mcp_configured, serve_stdio, sync_cursor_spool_mcp
from spool.spans import DEFAULT_SPOOL_GREP_LINE_BYTES, DEFAULT_SPOOL_SLICE_MAX_BYTES, SpoolBytePage, grep_lines_with_spans
from spool.store import grep_spool, query_spool_grep, query_spool_slice, slice_spool, spool_post_tool_output, spool_tool_output

REPO_ROOT = Path(__file__).resolve().parent.parent


def encode_lsp(payload: Any) -> bytes:
    """Encode a JSON value as an LSP Content-Length frame."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def parse_lsp_stream(raw: bytes) -> list[dict[str, Any]]:
    """Decode all LSP Content-Length frames from a byte buffer."""
    frames: list[dict[str, Any]] = []
    pos = 0
    while pos < len(raw):
        sep = raw.find(b"\r\n\r\n", pos)
        assert sep != -1, f"Missing LSP header terminator at offset {pos}"
        hdr = raw[pos:sep].decode("ascii")
        assert hdr.lower().startswith("content-length:")
        length = int(hdr.split(":", 1)[1].strip())
        start = sep + 4
        end = start + length
        assert end <= len(raw)
        frames.append(json.loads(raw[start:end].decode("utf-8")))
        pos = end
    return frames


def seed_sample_spool(spool_dir: Path, workspace_root: Path | None = None) -> str:
    """Create a deterministic spooled output entry and return its spool_id."""
    lines = [f"entry-{i:04d} " + ("d" * 70) for i in range(1, 221)]
    lines[119] = "entry-0120 ALERT_TOKEN " + ("d" * 60)
    res = spool_tool_output(
        "\n".join(lines) + "\n",
        session_id="mcp-sess",
        call_id="mcp-c1",
        harness="cursor",
        tool_name="MCP:demo:logs",
        workspace_root=workspace_root or REPO_ROOT,
        spool_dir=spool_dir,
        now_ts=1_700_000_500.0,
    )
    assert res is not None
    return res[0].spool_id


def test_mcp_server_ndjson_initialize_ping_list_call_and_errors(tmp_path: Path) -> None:
    """Verify NDJSON initialize version lookup, ping, tools/list, tools/call, and JSON-RPC errors."""
    spool_dir = tmp_path / "spool"
    sid = seed_sample_spool(spool_dir)
    expected_version = json.loads((REPO_ROOT / "plugin.json").read_text(encoding="utf-8"))["version"]

    requests: list[bytes] = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cg_spool_list", "arguments": {"session_id": "mcp-sess"}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cg_spool_slice", "arguments": {"spool_id": sid, "start_line": 119, "limit": 3}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "cg_spool_grep", "arguments": {"spool_id": sid, "pattern": "ALERT_TOKEN"}}}).encode("utf-8"),
        b"{not valid json",
        b"[1, 2, 3]",
        json.dumps({"jsonrpc": "2.0", "id": 7, "method": "unknown/method"}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "unknown_tool", "arguments": {}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "cg_spool_slice", "arguments": {"spool_id": sid, "limit": True}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "cg_spool_grep", "arguments": {"spool_id": sid, "pattern": "[unclosed"}}}).encode("utf-8"),
    ]
    in_buf = io.BytesIO(b"\n".join(requests) + b"\n")
    out_buf = io.BytesIO()

    rc = serve_stdio(spool_dir=spool_dir, stdin=in_buf, stdout=out_buf, plugin_root=REPO_ROOT, workspace_root=REPO_ROOT)
    assert rc == 0
    replies = [json.loads(line.decode("utf-8")) for line in out_buf.getvalue().splitlines() if line.strip()]
    assert len(replies) == 12

    init_res = replies[0]["result"]
    assert init_res["serverInfo"]["name"] == "context-guard-spool"
    assert init_res["serverInfo"]["version"] == expected_version
    assert replies[1]["result"] == {}
    tool_names = [t["name"] for t in replies[2]["result"]["tools"]]
    assert tool_names == ["cg_spool_slice", "cg_spool_grep", "cg_spool_list"]

    list_body = json.loads(replies[3]["result"]["content"][0]["text"])
    assert replies[3]["result"]["isError"] is False
    assert list_body["count"] == 1 and list_body["entries"][0]["spool_id"] == sid

    slice_body = json.loads(replies[4]["result"]["content"][0]["text"])
    assert replies[4]["result"]["isError"] is False
    assert "ALERT_TOKEN" in slice_body["content"]

    grep_body = json.loads(replies[5]["result"]["content"][0]["text"])
    assert grep_body["match_count"] == 1 and grep_body["matches"][0]["line"] == 120

    assert replies[6]["error"]["code"] == -32700
    assert replies[7]["error"]["code"] == -32600
    assert replies[8]["error"]["code"] == -32601
    assert replies[9]["error"]["code"] == -32601
    assert replies[10]["error"]["code"] == -32602
    assert replies[11]["result"]["isError"] is True
    assert "invalid_regex" in json.loads(replies[11]["result"]["content"][0]["text"])["error"]

    # Confirm dynamic plugin.json version override on a custom plugin_root.
    alt_root = tmp_path / "alt_plugin"
    alt_root.mkdir()
    (alt_root / "plugin.json").write_text(json.dumps({"version": "9.8.7"}), encoding="utf-8")
    alt_out = io.BytesIO()
    assert serve_stdio(
        spool_dir=spool_dir,
        stdin=io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize"}).encode("utf-8") + b"\n"),
        stdout=alt_out,
        plugin_root=alt_root,
        workspace_root=REPO_ROOT,
    ) == 0
    assert json.loads(alt_out.getvalue().decode("utf-8"))["result"]["serverInfo"]["version"] == "9.8.7"


def test_mcp_server_content_length_framing_matches_input_mode_and_notifications(tmp_path: Path) -> None:
    """Reply strictly in LSP Content-Length framing and emit zero bytes for notifications."""
    spool_dir = tmp_path / "spool"
    seed_sample_spool(spool_dir)

    raw_in = b"".join(
        [
            encode_lsp({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            encode_lsp({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            encode_lsp({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            encode_lsp({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cg_spool_list", "arguments": {}}}),
            b"Content-Length: notanumber\r\n\r\n",
        ]
    )
    out_buf = io.BytesIO()
    rc = serve_stdio(spool_dir=spool_dir, stdin=io.BytesIO(raw_in), stdout=out_buf, plugin_root=REPO_ROOT, workspace_root=REPO_ROOT)
    assert rc == 0

    frames = parse_lsp_stream(out_buf.getvalue())
    assert [f.get("id") for f in frames] == [1, 2, 3, None]
    assert frames[0]["result"]["serverInfo"]["name"] == "context-guard-spool"
    assert len(frames[1]["result"]["tools"]) == 3
    assert json.loads(frames[2]["result"]["content"][0]["text"])["count"] == 1
    assert frames[3]["error"]["code"] == -32700


def test_mcp_server_subprocess_eof_and_tool_execution_errors(tmp_path: Path) -> None:
    """Spawn bin/cg_spool.py mcp over stdio, exercise tool errors, and exit 0 on EOF."""
    spool_dir = tmp_path / "spool"
    sid = seed_sample_spool(spool_dir)

    payload = b"\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8"),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cg_spool_slice", "arguments": {"spool_id": "sp_000000000000"}}}).encode("utf-8"),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cg_spool_grep", "arguments": {"spool_id": sid, "pattern": "("}}}).encode("utf-8"),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cg_spool_list", "arguments": {}}}).encode("utf-8"),
        ]
    ) + b"\n"

    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "bin" / "cg_spool.py"), "mcp", "--spool-dir", str(spool_dir), "--workspace", str(REPO_ROOT)],
        cwd=str(REPO_ROOT),
        input=payload,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stderr == b""
    lines = [json.loads(line.decode("utf-8")) for line in proc.stdout.splitlines() if line.strip()]
    assert [row["id"] for row in lines] == [1, 2, 3, 4]
    assert lines[1]["result"]["isError"] is True
    assert json.loads(lines[1]["result"]["content"][0]["text"])["error"] == "spool_not_found"
    assert lines[2]["result"]["isError"] is True
    assert "invalid_regex" in json.loads(lines[2]["result"]["content"][0]["text"])["error"]
    assert lines[3]["result"]["isError"] is False


def test_sync_cursor_spool_mcp_preserves_foreign_servers_and_never_creates_empty_file(tmp_path: Path) -> None:
    """Sync context-guard-spool safely without clobbering foreign servers or creating empty files."""
    mcp_path = tmp_path / ".cursor" / "mcp.json"

    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=False) == "absent"
    assert not mcp_path.exists()

    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=True, dry_run=True) == "created"
    assert not mcp_path.exists()

    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=True, py_executable="/opt/py/bin/python3") == "created"
    assert mcp_path.exists()
    if os.name != "nt":
        assert stat.S_IMODE(mcp_path.stat().st_mode) == 0o600
    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=True, py_executable="/opt/py/bin/python3") == "unchanged"

    # Populate foreign server + top-level keys, ensure non-destructive update and removal.
    seed_cfg = {
        "mcpServers": {"foreign-srv": {"command": "node", "args": ["index.js"]}},
        "customSetting": {"keep": True},
    }
    mcp_path.write_text(json.dumps(seed_cfg, indent=2), encoding="utf-8")

    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=True, py_executable="python3") == "updated"
    updated = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert updated["customSetting"] == {"keep": True}
    assert updated["mcpServers"]["foreign-srv"] == {"command": "node", "args": ["index.js"]}
    assert updated["mcpServers"]["context-guard-spool"] == {
        "command": "python3",
        "args": [str((REPO_ROOT / "bin" / "cg_spool.py").resolve()), "mcp", "--workspace", "${workspaceFolder}"],
    }
    assert is_cursor_spool_mcp_configured(mcp_path) is True

    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=False) == "removed"
    assert is_cursor_spool_mcp_configured(mcp_path) is False
    after_remove = json.loads(mcp_path.read_text(encoding="utf-8"))
    assert "context-guard-spool" not in after_remove["mcpServers"]
    assert after_remove["mcpServers"]["foreign-srv"] == {"command": "node", "args": ["index.js"]}
    assert after_remove["customSetting"] == {"keep": True}
    assert sync_cursor_spool_mcp(mcp_path, REPO_ROOT, enabled=False) == "unchanged"

    bad_path = tmp_path / "bad.json"
    bad_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError):
        sync_cursor_spool_mcp(bad_path, REPO_ROOT, enabled=True)

    if os.name != "nt":
        link_path = tmp_path / "link_mcp.json"
        link_path.symlink_to(mcp_path)
        with pytest.raises(OSError):
            sync_cursor_spool_mcp(link_path, REPO_ROOT, enabled=True)


def test_sync_cursor_spool_mcp_rollback_journal_restores_on_exception(tmp_path: Path) -> None:
    """Restore existing mcp.json and remove newly created mcp.json when RollbackJournal aborts."""
    existing = tmp_path / "existing_mcp.json"
    initial_text = json.dumps({"mcpServers": {"foreign": {"command": "echo"}}}, indent=2) + "\n"
    existing.write_text(initial_text, encoding="utf-8")

    with pytest.raises(RuntimeError):
        with RollbackJournal() as journal:
            status = sync_cursor_spool_mcp(existing, REPO_ROOT, enabled=True, journal=journal)
            assert status == "updated"
            assert "context-guard-spool" in json.loads(existing.read_text(encoding="utf-8"))["mcpServers"]
            raise RuntimeError("abort install")

    assert existing.read_text(encoding="utf-8") == initial_text

    fresh = tmp_path / "fresh_mcp.json"
    with pytest.raises(RuntimeError):
        with RollbackJournal() as journal:
            status = sync_cursor_spool_mcp(fresh, REPO_ROOT, enabled=True, journal=journal)
            assert status == "created"
            assert fresh.exists()
            raise RuntimeError("abort fresh install")

    assert not fresh.exists()


def _short_lines(count: int, width: int) -> str:
    return "".join(f"{i:04d} {'y' * (width - 6)}\n" for i in range(count))


def test_mcp_output_spools_only_above_byte_gate_while_shell_keeps_line_gate(tmp_path: Path) -> None:
    """Many short MCP lines under the byte gate stay inline; shell output keeps the line-count gate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    spool_dir = tmp_path / "spool"
    many_short = _short_lines(300, 24)  # 300 lines, ~7 KB: under the 12 KB byte gate
    big = _short_lines(300, 48)  # 300 lines, ~14 KB: over the byte gate

    def run(tool: str, text: str, call: str) -> Any:
        resp: Any = {"stdout": text, "stderr": ""} if tool == "Bash" else [{"type": "text", "text": text}]
        tin: Any = {"command": "dump"} if tool == "Bash" else {"q": call}
        decision, _meta = spool_post_tool_output(
            "claude", {"tool_name": tool, "tool_input": tin, "tool_response": resp, "cwd": str(repo)},
            mode="active", session_id="s1", call_id=call, spool_dir=spool_dir, now_ts=1_000.0,
        )
        return decision

    assert len(many_short.encode()) < 12_288 < len(big.encode())
    assert run("mcp__demo__tree", many_short, "m1") is None
    assert run("mcp__demo__tree", big, "m2") is not None
    assert run("Bash", many_short, "b1") is not None


def _build_250kb_utf8_single_line() -> str:
    unit = "abc_żółć€🚀_"  # 17 UTF-8 bytes per unit with 2/3/4-byte chars across boundaries
    chunk = unit * (125_000 // len(unit.encode("utf-8")))
    mid = "NEEDLE_MID_🚀_TOKEN"
    tail = unit * (125_000 // len(unit.encode("utf-8")))
    return f'{{"payload":"{chunk}{mid}{tail}"}}'


def test_single_line_250kb_slice_cap_and_utf8_pagination(tmp_path: Path) -> None:
    """Cap single-line 250 KB slices <= 32768 B and reassemble losslessly across UTF-8 boundaries."""
    repo = tmp_path / "repo_250k"
    (repo / ".git").mkdir(parents=True)
    spool_dir = tmp_path / "spool"
    huge_line = _build_250kb_utf8_single_line()
    huge_bytes = huge_line.encode("utf-8")
    assert len(huge_bytes) >= 245_000

    res = spool_tool_output(
        huge_line, session_id="s-big", call_id="c-big", harness="claude", tool_name="Bash",
        workspace_root=repo, spool_dir=spool_dir, now_ts=1_000.0,
    )
    assert res is not None
    sid = res[0].spool_id

    pages: list[str] = []
    offset = 0
    page_spans: list[tuple[int, int]] = []
    while True:
        sl = query_spool_slice(
            sid, SpoolSliceQuery(start_line=1, limit=1, byte_offset=offset),
            SpoolReadScope(workspace_root=repo, spool_dir=spool_dir, now_ts=1_001.0 + len(pages)),
        )
        assert sl["ok"] is True
        assert sl["end_line"] == 1 and sl["returned_lines"] == 1
        chunk_bytes = sl["content"].encode("utf-8")
        assert 0 < len(chunk_bytes) == sl["returned_bytes"] <= DEFAULT_SPOOL_SLICE_MAX_BYTES
        assert sl["byte_offset"] == offset
        page_spans.append((sl["byte_offset"], sl["byte_offset"] + sl["returned_bytes"]))
        pages.append(sl["content"])
        if sl["next_byte_offset"] is None:
            assert sl["truncated"] is False
            break
        assert sl["truncated"] is True
        assert sl["next_byte_offset"] == sl["byte_offset"] + sl["returned_bytes"]
        offset = sl["next_byte_offset"]

    assert len(pages) >= 8
    assert "".join(pages) == huge_line

    # Verify ContextReceiptV1 recorded exact chunk byte_span for each recovery page.
    rcpt_rows = [json.loads(ln) for ln in (spool_dir / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    rec_rows = [r for r in rcpt_rows if r["event_type"] == "spool_recovery"]
    assert [tuple(r["byte_span"]) for r in rec_rows] == page_spans
    assert all(r["line_span"] == [0, 1] for r in rec_rows)

    # Edge cases: eff_max < char width (4-byte emoji), mid-codepoint offset, out-of-range offset, and multi-line cap.
    f_tiny, _, b_tiny = slice_verified_lines(["🚀ab"], 1, 1, None, SpoolBytePage(byte_offset=0, max_bytes=2))
    assert f_tiny["content"] == "🚀" and f_tiny["returned_bytes"] == 4 and f_tiny["next_byte_offset"] == 4 and b_tiny == (0, 4)

    f_mid, _, b_mid = slice_verified_lines(["🚀ab"], 1, 1, None, SpoolBytePage(byte_offset=2, max_bytes=32_768))
    assert f_mid["byte_offset"] == 0 and f_mid["content"] == "🚀ab" and f_mid["next_byte_offset"] is None and b_mid == (0, 6)

    f_oob_1, _, _ = slice_verified_lines(["abc"], 1, 1, None, SpoolBytePage(byte_offset=3))
    assert (f_oob_1["returned_lines"], f_oob_1["returned_bytes"], f_oob_1["content"], f_oob_1["next_byte_offset"], f_oob_1["truncated"]) == (0, 0, "", None, False)
    f_oob_2, _, _ = slice_verified_lines(["abc", "def"], 1, 2, None, SpoolBytePage(byte_offset=3))
    assert (f_oob_2["returned_lines"], f_oob_2["returned_bytes"], f_oob_2["content"], f_oob_2["next_byte_offset"], f_oob_2["truncated"]) == (0, 0, "", None, True)

    f_multi, _, _ = slice_verified_lines(["a" * 20_000, "b" * 20_000], 1, 5, None, SpoolBytePage(max_bytes=32_768))
    assert f_multi["end_line"] == 1 and f_multi["returned_lines"] == 1 and f_multi["next_byte_offset"] is None and f_multi["truncated"] is True


def test_single_line_250kb_slice_and_grep_cli_and_mcp(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Exercise 250 KB slice/grep byte caps and CLI/MCP arguments end-to-end."""

    repo = tmp_path / "repo_cli_mcp"
    (repo / ".git").mkdir(parents=True)
    spool_dir = tmp_path / "spool"
    huge_line = _build_250kb_utf8_single_line()
    sp_single = spool_tool_output(
        huge_line, session_id="s-cm", call_id="c-1", harness="claude", tool_name="Bash",
        workspace_root=repo, spool_dir=spool_dir, now_ts=1_000.0,
    )
    assert sp_single is not None
    sid_single = sp_single[0].spool_id

    # 1. CLI slice non-JSON prints <= 32768 B to stdout and a 1-line continuation hint to stderr.
    rc = cg_spool_main(["slice", sid_single, "--start", "1", "--limit", "1", "--workspace", str(repo), "--spool-dir", str(spool_dir)])
    assert rc == 0
    cap = capsys.readouterr()
    assert 0 < len(cap.out.rstrip("\n").encode("utf-8")) <= DEFAULT_SPOOL_SLICE_MAX_BYTES
    assert "--byte-offset" in cap.err and len(cap.err.strip().splitlines()) == 1

    nxt = int(cap.err.strip().split("--byte-offset", 1)[1].strip().rstrip("]"))
    assert cg_spool_main([
        "slice", sid_single, "--start", "1", "--limit", "1",
        "--byte-offset", str(nxt), "--max-bytes", "4096",
        "--workspace", str(repo), "--spool-dir", str(spool_dir), "--json",
    ]) == 0
    cap_json = capsys.readouterr()
    assert cap_json.err == ""
    page2 = json.loads(cap_json.out)
    assert page2["byte_offset"] == nxt and page2["returned_bytes"] <= 4096 and page2["next_byte_offset"] == nxt + page2["returned_bytes"]

    # 2. Grep on 250 KB single-line clips around match <= 4096 B and marks truncated=True.
    gr_single = grep_spool(sid_single, "NEEDLE_MID_🚀_TOKEN", workspace_root=repo, spool_dir=spool_dir, now_ts=1_010.0)
    assert gr_single["ok"] is True and gr_single["match_count"] == 1 and gr_single["truncated"] is True
    match_txt = gr_single["matches"][0]["text"]
    assert "NEEDLE_MID_🚀_TOKEN" in match_txt
    assert len(match_txt.encode("utf-8")) <= DEFAULT_SPOOL_GREP_LINE_BYTES

    # 3. Grep cumulative byte cap across multiple 3 KB lines + first-match context cap.
    multi_lines = [f"HIT_ROW_{i:03d} " + ("ż" * 1_500) for i in range(25)]
    multi_blob = "\n".join(multi_lines) + "\n"
    sp_multi = spool_tool_output(
        multi_blob, session_id="s-cm", call_id="c-2", harness="claude", tool_name="Bash",
        workspace_root=repo, spool_dir=spool_dir, now_ts=1_020.0,
    )
    assert sp_multi is not None
    sid_multi = sp_multi[0].spool_id
    gr_cap = query_spool_grep(
        sid_multi, SpoolGrepQuery("HIT_ROW_", max_bytes=8_000),
        SpoolReadScope(workspace_root=repo, spool_dir=spool_dir, now_ts=1_021.0),
    )
    assert gr_cap["ok"] is True and gr_cap["truncated"] is True and 1 <= gr_cap["match_count"] <= 3
    total_match_bytes = sum(len(m["text"].encode("utf-8")) for m in gr_cap["matches"])
    assert total_match_bytes <= 8_000

    # First match with large context still returns 1 match cleanly within max_bytes.
    ctx_matches, ctx_trunc, _ = grep_lines_with_spans(multi_lines, re.compile("HIT_ROW_010"), max_matches=5, context_lines=5, max_bytes=4_000)
    assert len(ctx_matches) == 1 and ctx_trunc is True
    first_ctx_bytes = (
        len(ctx_matches[0]["text"].encode("utf-8"))
        + sum(len(x.encode("utf-8")) for x in ctx_matches[0]["before"])
        + sum(len(x.encode("utf-8")) for x in ctx_matches[0]["after"])
    )
    assert first_ctx_bytes <= 4_000

    # 4. CLI grep --max-bytes and MCP cg_spool_slice / cg_spool_grep roundtrip + schema check.
    assert cg_spool_main([
        "grep", sid_multi, "HIT_ROW_", "--max-bytes", "6500",
        "--workspace", str(repo), "--spool-dir", str(spool_dir), "--json",
    ]) == 0
    cli_grep = json.loads(capsys.readouterr().out)
    assert cli_grep["truncated"] is True and sum(len(m["text"].encode("utf-8")) for m in cli_grep["matches"]) <= 6_500

    reqs = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "cg_spool_slice", "arguments": {"spool_id": sid_single, "start_line": 1, "limit": 1, "byte_offset": nxt, "max_bytes": 4096}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "cg_spool_grep", "arguments": {"spool_id": sid_multi, "pattern": "HIT_ROW_", "max_bytes": 6500}}}).encode("utf-8"),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "cg_spool_slice", "arguments": {"spool_id": sid_single, "byte_offset": True}}}).encode("utf-8"),
    ]
    out_buf = io.BytesIO()
    assert serve_stdio(spool_dir=spool_dir, stdin=io.BytesIO(b"\n".join(reqs) + b"\n"), stdout=out_buf, plugin_root=REPO_ROOT, workspace_root=repo) == 0
    replies = [json.loads(line.decode("utf-8")) for line in out_buf.getvalue().splitlines() if line.strip()]
    schemas = {t["name"]: t["inputSchema"]["properties"] for t in replies[1]["result"]["tools"]}
    assert "byte_offset" in schemas["cg_spool_slice"] and "max_bytes" in schemas["cg_spool_slice"]
    assert "max_bytes" in schemas["cg_spool_grep"]
    mcp_sl = json.loads(replies[2]["result"]["content"][0]["text"])
    assert mcp_sl["byte_offset"] == nxt and mcp_sl["returned_bytes"] <= 4096 and mcp_sl["truncated"] is True
    mcp_gr = json.loads(replies[3]["result"]["content"][0]["text"])
    assert mcp_gr["truncated"] is True and sum(len(m["text"].encode("utf-8")) for m in mcp_gr["matches"]) <= 6_500
    assert replies[4]["error"]["code"] == -32602


def test_spool_exports_exact_budget_grep_cutoff_and_root_cwd_fallback(tmp_path: Path) -> None:
    """Verify package exports, exact-fit context cutoff `truncated=True`, and `'/'` cwd fallback."""
    import spool

    for sym in ("SpoolBytePage", "SpoolGrepQuery", "SpoolReadScope", "SpoolSliceQuery", "query_spool_grep", "query_spool_slice"):
        assert hasattr(spool, sym) and sym in spool.__all__

    ms_cut, trunc_cut, _ = grep_lines_with_spans(["before10ch", "NEEDLE", "after9chr"], re.compile("NEEDLE"), 5, 1, max_bytes=16)
    assert trunc_cut is True and ms_cut[0]["before"] == ["before10ch"] and ms_cut[0]["after"] == []
    ms_fit, trunc_fit, _ = grep_lines_with_spans(["before10ch", "NEEDLE"], re.compile("NEEDLE"), 5, 1, max_bytes=16)
    assert trunc_fit is False and ms_fit[0]["before"] == ["before10ch"]

    repo = tmp_path / "ag_root_cwd"
    (repo / ".git").mkdir(parents=True)
    dec, meta = spool_post_tool_output(
        "claude", {"tool_name": "Bash", "tool_input": {"command": "cat huge.log"}, "cwd": "/", "workspacePaths": [str(repo)]},
        mode="active", session_id="s-ag", call_id="c-ag", raw_text="row payload\n" * 1_500, spool_dir=tmp_path / "sp", now_ts=1_050.0,
    )
    assert dec is not None and meta is not None and meta["spool_id"].startswith("sp_")


