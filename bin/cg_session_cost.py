"""Thin CLI for `cg session-cost`: model calls, tokens and list-price cost of Claude sessions."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from services.session_cost import compute
from services.token_usage import transcript_roots_for_home


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cg session-cost",
        description="Sum one or more Claude Code sessions' model calls, tokens and list-price cost.",
    )
    parser.add_argument("--json", action="store_true", help="print the schema-version-1 JSON document")
    parser.add_argument("--root", metavar="DIR", help="Claude Code projects directory (default: ~/.claude/projects)")
    parser.add_argument("session_ids", nargs="+", metavar="session-id", help="session id (transcript file stem)")
    return parser


def _row(label: str, row: dict[str, Any]) -> str:
    calls = row["model_calls"]
    noun = "call" if calls == 1 else "calls"
    return (
        f"{label}  {calls} {noun}  in {row['input']}  write {row['cache_write']}  "
        f"read {row['cache_read']}  out {row['output']}  eq {row['input_equivalent_tokens']}  "
        f"${row['cost_usd']:.4f}"
    )


def _render_text(doc: dict[str, Any]) -> str:
    lines = [_row(model, row) for model, row in doc["by_model"].items()]
    totals = doc["totals"]
    total = _row("total", totals)
    if totals["unpriced_calls"]:
        total += f"  unpriced {totals['unpriced_calls']}"
    lines.append(total)
    for session in doc["sessions"]:
        if not session["found"]:
            lines.append(f"not found: {session['session_id']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Print the cost of the given sessions; exit 0 (all found), 3 (one missing), 2 (bad arguments)."""
    try:
        args = _build_parser().parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    root = Path(args.root) if args.root else transcript_roots_for_home(Path.home())["claude"]
    doc = compute(root, args.session_ids)
    print(json.dumps(doc, indent=2) if args.json else _render_text(doc))
    return 0 if all(s["found"] for s in doc["sessions"]) else 3


if __name__ == "__main__":
    raise SystemExit(main())
