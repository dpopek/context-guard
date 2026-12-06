from __future__ import annotations

from pathlib import Path

from core.concise_rules import RULES_TEXT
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


def _baks(root: Path) -> list[Path]:
    return sorted(root.rglob("*.bak"))


def test_concise_block_text() -> None:
    assert CONCISE_BLOCK_START == "<!-- context-guard:concise-rules:start -->"
    assert CONCISE_BLOCK_END == "<!-- context-guard:concise-rules:end -->"
    assert CONCISE_BLOCK.text == f"{CONCISE_BLOCK_START}\n{RULES_TEXT}\n{CONCISE_BLOCK_END}\n"
    assert OUTLINE_BLOCK.text == f"{BLOCK_START}\n{BLOCK_BODY}\n{BLOCK_END}\n"


def test_concise_create_update_unchanged_remove(tmp_path: Path) -> None:
    path = tmp_path / "CLAUDE.md"
    path.write_text(USER_TEXT, encoding="utf-8")
    assert upsert_block(path, block=CONCISE_BLOCK) == "updated"
    assert upsert_block(path, block=CONCISE_BLOCK) == "unchanged"
    canonical = path.read_text(encoding="utf-8")
    path.write_text(canonical.replace("Lead with the answer", "Lead with filler"), encoding="utf-8")
    assert upsert_block(path, block=CONCISE_BLOCK) == "updated"
    assert path.read_text(encoding="utf-8") == canonical
    assert remove_block(path, block=CONCISE_BLOCK) is True
    assert path.read_bytes() == USER_TEXT.encode("utf-8")
    assert _baks(tmp_path) == [tmp_path / "CLAUDE.md.bak"]


def test_both_blocks_coexist_and_remove_independently(tmp_path: Path) -> None:
    path = tmp_path / "AGENTS.md"
    path.write_text(USER_TEXT, encoding="utf-8")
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
