#!/usr/bin/env python3
"""Attribute one parallel `cargo kani -j` log to the registered ring-proof harnesses.

`formal/run-ring-proofs.sh` verifies every registered harness in one Kani
invocation. Kani labels each result block with the worker thread that produced
it, and names the harness only on the `Checking harness` line that thread
printed before, so the harness of a block is the latest one its thread started.

A registered harness passes only when every Kani harness its (substring) filter
matches reached `VERIFICATION:- SUCCESSFUL` and satisfied at least one cover,
the same evidence the former one-harness-at-a-time loop demanded. Names of the
harnesses that did not are printed one per line as `FAIL <filter>` so the
caller can re-run exactly those alone for an attributable log.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

START = re.compile(r"^Thread (\d+): Checking harness (\S+?)\.\.\.\s*$")
BLOCK = re.compile(r"^Thread (\d+):\s*$")
VERDICT = re.compile(r"^VERIFICATION:- SUCCESSFUL( \(encountered one or more panics as expected\))?$")
COVER = re.compile(r"\*\* [1-9][0-9]* of [1-9][0-9]* cover properties satisfied")


def parse(text: str) -> dict[str, bool]:
    """Qualified harness name -> whether its block carried verdict and cover."""
    current: dict[str, str] = {}
    verdict: dict[str, bool] = {}
    cover: dict[str, bool] = {}
    result: dict[str, bool] = {}
    active: str | None = None
    for line in text.splitlines():
        started = START.match(line)
        if started:
            thread, name = started.groups()
            current[thread] = name
            result.setdefault(name, False)
            active = None
            continue
        block = BLOCK.match(line)
        if block:
            active = current.get(block.group(1))
            if active is not None:
                verdict[active] = False
                cover[active] = False
            continue
        if active is None:
            continue
        if VERDICT.match(line):
            verdict[active] = True
        elif COVER.search(line):
            cover[active] = True
        if verdict.get(active) and cover.get(active):
            result[active] = True
    return result


def check(text: str, filters: list[str]) -> list[str]:
    result = parse(text)
    failed = []
    for name in filters:
        matched = [qualified for qualified in result if name in qualified]
        if not matched or not all(result[qualified] for qualified in matched):
            failed.append(name)
    return failed


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: check-kani-output.py LOG HARNESS...", file=sys.stderr)
        return 2
    failed = check(Path(argv[1]).read_text(encoding="utf-8", errors="replace"), argv[2:])
    for name in failed:
        print(f"FAIL {name}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
