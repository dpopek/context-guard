from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.concise_rules import RULES_TEXT
from services import status_service
from services.installer_service import install_all, uninstall_all
from services.instruction_block import (
    BLOCK_BODY,
    BLOCK_END,
    BLOCK_START,
    CONCISE_BLOCK,
    CONCISE_BLOCK_END,
    CONCISE_BLOCK_START,
    OUTLINE_BLOCK,
    install_concise_rules,
    remove_block,
    uninstall_concise_rules,
    upsert_block,
)

USER_TEXT = "# My rules\n\nAlways answer in Polish.\n"
PLUGIN_ROOT = Path(__file__).resolve().parent.parent
HOOK_TAIL = "pre_invocation.py --harness claude --event SessionStart"


def _baks(root: Path) -> list[Path]:
    return sorted(root.rglob("*.bak"))


def test_concise_block_text() -> None:
    assert CONCISE_BLOCK_START == "<!-- context-guard:concise-rules:start -->"
    assert CONCISE_BLOCK_END == "<!-- context-guard:concise-rules:end -->"
    assert CONCISE_BLOCK.text == f"{CONCISE_BLOCK_START}\n{RULES_TEXT}\n{CONCISE_BLOCK_END}\n"
    assert OUTLINE_BLOCK.text == f"{BLOCK_START}\n{BLOCK_BODY}\n{BLOCK_END}\n"


def test_concise_create_update_unchanged_remove(tmp_path: Path) -> None:
    path = tmp_path / "CLAUDE.md"
    path.write_bytes(USER_TEXT.encode("utf-8"))
    assert upsert_block(path, block=CONCISE_BLOCK) == "updated"
    assert upsert_block(path, block=CONCISE_BLOCK) == "unchanged"
    canonical = path.read_bytes().decode("utf-8")
    path.write_bytes(canonical.replace("Lead with the answer", "Lead with filler").encode("utf-8"))
    assert upsert_block(path, block=CONCISE_BLOCK) == "updated"
    assert path.read_bytes().decode("utf-8") == canonical
    assert remove_block(path, block=CONCISE_BLOCK) is True
    assert path.read_bytes() == USER_TEXT.encode("utf-8")
    assert _baks(tmp_path) == [tmp_path / "CLAUDE.md.bak"]


def test_both_blocks_coexist_and_remove_independently(tmp_path: Path) -> None:
    path = tmp_path / "AGENTS.md"
    path.write_bytes(USER_TEXT.encode("utf-8"))
    upsert_block(path)
    with_outline = path.read_bytes()
    assert upsert_block(path, block=CONCISE_BLOCK) == "updated"
    text = path.read_text(encoding="utf-8")
    assert BLOCK_BODY in text and RULES_TEXT in text
    assert remove_block(path, block=CONCISE_BLOCK) is True
    assert path.read_bytes() == with_outline
    assert remove_block(path) is True
    assert path.read_bytes() == USER_TEXT.encode("utf-8")


def test_crlf_text_outside_markers_is_byte_identical(tmp_path: Path) -> None:
    path = tmp_path / "GEMINI.md"
    path.write_bytes(b"a\r\nb\r\n")
    upsert_block(path, block=CONCISE_BLOCK)
    remove_block(path, block=CONCISE_BLOCK)
    assert path.read_bytes() == b"a\r\nb\r\n"
    crlf_block = CONCISE_BLOCK.text.replace("\n", "\r\n").encode("utf-8")
    path.write_bytes(b"a\r\nb\r\n\r\n" + crlf_block)
    assert remove_block(path, block=CONCISE_BLOCK) is True
    assert path.read_bytes() == b"a\r\nb\r\n"


def test_top_of_file_remove_and_pure_crlf_upsert_idempotency(tmp_path: Path) -> None:
    fresh = tmp_path / "fresh.md"
    assert upsert_block(fresh, block=OUTLINE_BLOCK) == "created"
    assert upsert_block(fresh, block=CONCISE_BLOCK) == "updated"
    assert remove_block(fresh, block=OUTLINE_BLOCK) is True
    assert remove_block(fresh, block=CONCISE_BLOCK) is True
    assert fresh.read_bytes() == b""

    with_gap = tmp_path / "with_gap.md"
    with_gap.write_bytes((OUTLINE_BLOCK.text + "\n# Tail\n").encode("utf-8"))
    assert remove_block(with_gap, block=OUTLINE_BLOCK) is True
    assert with_gap.read_bytes() == b"# Tail\n"

    with_crlf_gap = tmp_path / "with_crlf_gap.md"
    with_crlf_gap.write_bytes((OUTLINE_BLOCK.text.replace("\n", "\r\n") + "\r\n# Tail\r\n").encode("utf-8"))
    assert remove_block(with_crlf_gap, block=OUTLINE_BLOCK) is True
    assert with_crlf_gap.read_bytes() == b"# Tail\r\n"

    no_gap = tmp_path / "no_gap.md"
    no_gap.write_bytes((OUTLINE_BLOCK.text + "# Tail\n").encode("utf-8"))
    assert remove_block(no_gap, block=OUTLINE_BLOCK) is True
    assert no_gap.read_bytes() == b"# Tail\n"

    crlf_path = tmp_path / "crlf.md"
    crlf_path.write_bytes(b"a\r\nb\r\n")
    assert upsert_block(crlf_path, block=CONCISE_BLOCK) == "updated"
    assert crlf_path.read_bytes() == b"a\r\nb\r\n\r\n" + CONCISE_BLOCK.text.replace("\n", "\r\n").encode("utf-8")
    assert upsert_block(crlf_path, block=CONCISE_BLOCK) == "unchanged"
    # Even if a mixed-EOL or LF block was externally converted to CRLF, upsert remains unchanged.
    crlf_path.write_bytes(b"a\r\nb\r\n\r\n" + CONCISE_BLOCK.text.replace("\n", "\r\n").encode("utf-8"))
    assert upsert_block(crlf_path, block=CONCISE_BLOCK) == "unchanged"
    # Pre-fix LF-delimited block inside an otherwise pure-CRLF file heals to CRLF on upsert.
    crlf_path.write_bytes(b"a\r\nb\r\n\r\n" + CONCISE_BLOCK.text.encode("utf-8"))
    assert upsert_block(crlf_path, block=CONCISE_BLOCK) == "updated"
    assert crlf_path.read_bytes() == b"a\r\nb\r\n\r\n" + CONCISE_BLOCK.text.replace("\n", "\r\n").encode("utf-8")


def test_install_concise_rules_modes(tmp_path: Path) -> None:
    with_text = tmp_path / "claude" / "CLAUDE.md"
    with_text.parent.mkdir()
    with_text.write_text(USER_TEXT, encoding="utf-8")
    fresh = tmp_path / "codex" / "AGENTS.md"
    fresh.parent.mkdir()
    files = (with_text, fresh, tmp_path / "absent-harness" / "GEMINI.md")

    dry = install_concise_rules("file", False, files, True)
    assert dry == {"concise_rules_block": "updated, created, skipped (no harness directory)"}
    assert with_text.read_text(encoding="utf-8") == USER_TEXT and not fresh.exists()
    assert install_concise_rules("file", False, files, False)["concise_rules_block"] == "updated, created, skipped (no harness directory)"
    assert install_concise_rules("file", False, files, False)["concise_rules_block"] == "unchanged, unchanged, skipped (no harness directory)"
    assert install_concise_rules("ab", False, files, False)["concise_rules_block"] == "removed, removed, absent"
    assert with_text.read_text(encoding="utf-8") == USER_TEXT
    baks = _baks(tmp_path)
    plain = tmp_path / "plain" / "CLAUDE.md"
    plain.parent.mkdir()
    plain.write_text(USER_TEXT, encoding="utf-8")
    assert install_concise_rules("off", False, (plain,), False)["concise_rules_block"] == "absent"
    assert _baks(tmp_path) == baks and plain.read_text(encoding="utf-8") == USER_TEXT
    assert install_concise_rules("file", False, None, False) == {"concise_rules_block": "skipped (not requested)"}
    install_concise_rules("file", False, files, False)
    assert uninstall_concise_rules(False, files, False) == {"concise_rules_block": "removed, removed, absent"}
    assert with_text.read_text(encoding="utf-8") == USER_TEXT


def _configs(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    settings, cursor, codex, toml = (tmp_path / n for n in ("settings.json", "cursor.json", "codex.json", "config.toml"))
    for path in (settings, cursor, codex):
        path.write_text("{}", encoding="utf-8")
    toml.write_text('model = "x"\n', encoding="utf-8")
    return settings, cursor, codex, toml


def _use_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, raw: dict[str, object] | None) -> None:
    path = tmp_path / "cfg" / f"{name}.json"
    if raw is not None:
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(raw), encoding="utf-8")
    monkeypatch.setenv("CONTEXT_GUARD_CONFIG_PATH", str(path))


def _session_start(settings: Path) -> list[dict[str, object]]:
    groups = json.loads(settings.read_text(encoding="utf-8")).get("hooks", {}).get("SessionStart", [])
    return [handler for group in groups for handler in group.get("hooks", [])]


def _ours(settings: Path) -> list[dict[str, object]]:
    return [h for h in _session_start(settings) if str(h.get("command", "")).endswith(HOOK_TAIL)]


def _claude_dir_file(tmp_path: Path) -> Path:
    path = tmp_path / "claude" / "CLAUDE.md"
    path.parent.mkdir(exist_ok=True)
    if not path.exists():
        path.write_text(USER_TEXT, encoding="utf-8")
    return path


def test_ab_mode_registers_session_start_and_removes_the_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configs, inst = _configs(tmp_path), _claude_dir_file(tmp_path)
    _use_config(tmp_path, monkeypatch, "file", {"concise_rules": "file"})
    assert install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))["concise_rules_block"] == "updated"
    assert RULES_TEXT in inst.read_text(encoding="utf-8") and _ours(configs[0]) == []
    _use_config(tmp_path, monkeypatch, "ab", {"concise_rules": "ab"})
    assert install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))["concise_rules_block"].startswith("removed")
    ours = _ours(configs[0])
    assert len(ours) == 1 and ours[0]["timeout"] == 5
    settings_bytes = configs[0].read_bytes()
    install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))
    assert configs[0].read_bytes() == settings_bytes


def test_off_removes_our_handler_and_keeps_user_session_start_hooks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configs, inst = _configs(tmp_path), _claude_dir_file(tmp_path)
    user_hook = {"type": "command", "command": "echo hi"}
    configs[0].write_text(json.dumps({"hooks": {"SessionStart": [{"hooks": [user_hook]}]}}), encoding="utf-8")
    _use_config(tmp_path, monkeypatch, "ab", {"concise_rules": "ab"})
    install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))
    assert len(_ours(configs[0])) == 1
    _use_config(tmp_path, monkeypatch, "off", {"concise_rules": "off"})
    res = install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))
    assert _ours(configs[0]) == [] and user_hook in _session_start(configs[0])
    assert res["concise_rules_block"] == "absent" and inst.read_text(encoding="utf-8") == USER_TEXT


def test_default_install_adds_no_session_start_and_no_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configs = _configs(tmp_path)
    _use_config(tmp_path, monkeypatch, "missing", None)
    res = install_all(PLUGIN_ROOT, *configs)
    assert _ours(configs[0]) == [] and res["concise_rules_block"] == "skipped (not requested)"


def test_uninstall_removes_the_block(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configs, inst = _configs(tmp_path), _claude_dir_file(tmp_path)
    _use_config(tmp_path, monkeypatch, "file", {"concise_rules": "file"})
    install_all(PLUGIN_ROOT, *configs, instruction_files=(inst,))
    assert uninstall_all(*configs, instruction_files=(inst,))["concise_rules_block"].startswith("removed")
    assert inst.read_text(encoding="utf-8") == USER_TEXT


def test_doctor_reports_invalid_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    configs = _configs(tmp_path)
    kwargs = {"claude_settings_path": configs[0], "cursor_hooks_path": configs[1], "codex_hooks_path": configs[2]}
    _use_config(tmp_path, monkeypatch, "bogus", {"concise_rules": "bogus"})
    report = status_service.run_doctor(**kwargs)
    assert report["concise_rules"] == {"mode": "off", "value": "bogus", "ok": False}
    assert "| Concise rules | `WARN` |" in status_service.render_doctor_report(report)
    _use_config(tmp_path, monkeypatch, "ab", {"concise_rules": "ab"})
    report = status_service.run_doctor(**kwargs)
    assert report["concise_rules"]["ok"] is True
    assert "| Concise rules | `OK` | mode `ab` |" in status_service.render_doctor_report(report)
