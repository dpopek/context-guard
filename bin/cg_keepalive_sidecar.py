#!/usr/bin/env python3
"""Thin sidecar CLI entrypoint for opt-in Antigravity and Claude prompt-cache keep-alive."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

_PLUGIN_ROOT = str(Path(__file__).resolve().parent.parent)
if _PLUGIN_ROOT not in sys.path:
    sys.path.insert(0, _PLUGIN_ROOT)

from services.claude_keepalive_daemon import run_claude_keepalive_tick
from services.keepalive_daemon import run_daemon_loop, run_keepalive_tick


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Context-Guard opt-in cache keep-alive sidecar")
    parser.add_argument("--once", action="store_true", help="Run a single evaluation tick and print JSON summary")
    args = parser.parse_args(argv)
    if args.once:
        exit_code = 0
        try:
            result = run_keepalive_tick()
        except Exception as exc:  # noqa: BLE001 -- isolate harness failures in --once output
            result = {"mode": "error", "error": f"{type(exc).__name__}: {exc}"}
            exit_code = 1
        try:
            result["claude"] = run_claude_keepalive_tick()
        except Exception as exc:  # noqa: BLE001 -- isolate harness failures in --once output
            result["claude"] = {"mode": "error", "error": f"{type(exc).__name__}: {exc}"}
            exit_code = 1
        print(json.dumps(result, sort_keys=True))
        return exit_code
    stop_event = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda _s, _f: stop_event.set())
    return run_daemon_loop(stop_event=stop_event)


if __name__ == "__main__":
    raise SystemExit(main())
