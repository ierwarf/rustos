#!/usr/bin/env python3
"""Close the loop on formal/ring-proofs.tsv.

Every registered source exists, every `kani::proof` and every loom/shuttle test
in the proof crate is registered exactly once, every registered harness exists,
and every Kani harness contains a `kani::cover!`. With --compiled, also
check the exact tests enumerated by libtest, including backend fan-out.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "formal/ring-proofs.tsv"
CRATE = ROOT / "formal/ring-proof-kernel"
SRC = CRATE / "src"


def fail(message: str) -> None:
    raise SystemExit(f"ring-proofs: {message}")


def check_compiled(list_file: pathlib.Path, proofs: list[list[str]]) -> None:
    compiled: dict[str, set[str]] = defaultdict(set)
    for line in list_file.read_text(encoding="utf-8").splitlines():
        if line.endswith(": test"):
            name = line.removesuffix(": test")
            compiled[name.rsplit("::", 1)[-1]].add(name)
    expected = {row[4]: row[2] for row in proofs if row[2] != "kani"}
    if compiled.keys() != expected.keys():
        fail(f"compiled tests and registry differ: unregistered={sorted(compiled.keys() - expected.keys())} missing={sorted(expected.keys() - compiled.keys())}")
    for name, tool in expected.items():
        paths = compiled[name]
        if tool == "loom+shuttle":
            backends = sorted(
                backend for path in paths for backend in ("loom", "shuttle")
                if any(part.startswith(backend) for part in path.split("::")[:-1])
            )
            if len(paths) != 2 or backends != ["loom", "shuttle"]:
                fail(f"{name}: expected separate compiled Loom and Shuttle tests, got {sorted(paths)}")
        elif len(paths) != 1:
            fail(f"{name}: expected one compiled {tool} test, got {sorted(paths)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiled", type=pathlib.Path, help="cargo test --lib -- --list output")
    args = parser.parse_args()
    sources: dict[str, list[str]] = {}
    proofs: list[list[str]] = []
    registry_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in [REGISTRY, *sorted((ROOT / "formal/ring-proofs.d").glob("*.tsv"))]
    )
    for line in registry_text.splitlines():
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if cols[0] == "source":
            if len(cols) != 7:
                fail(f"source row needs 7 columns: {line}")
            if cols[1] in sources:
                fail(f"duplicate source {cols[1]}")
            if not (ROOT / cols[5]).is_file():
                fail(f"missing source file {cols[5]}")
            if cols[3] not in {"0", "3"}:
                fail(f"ring must be 0 or 3: {line}")
            sources[cols[1]] = cols
        elif cols[0] == "proof":
            if len(cols) != 6 or not cols[5].strip():
                fail(f"proof row needs 6 columns and an invariant: {line}")
            proofs.append(cols)
        elif cols[0] not in {"rule", "mirror"}:
            fail(f"unknown row kind {cols[0]}")

    for _, pid, tool, source, harness, _ in proofs:
        if source not in sources:
            fail(f"proof {pid} names unknown source {source}")
        if tool not in {"kani", "loom", "loom+shuttle", "shuttle", "exhaustive"}:
            fail(f"proof {pid} has unknown tool {tool}")
        # The endpoint object has no atomics and runs verbatim under both
        # tools' Mutexes. Other concurrent sources must be retargeted.
        variants = set(sources[source][4].split(","))
        if source == "endpoint_priority" and tool == "loom+shuttle":
            continue
        if tool != "exhaustive" and not set(tool.split("+")) <= variants:
            fail(f"proof {pid} uses a tool the source {source} is not retargeted for")
    ids = [p[1] for p in proofs]
    if len(set(ids)) != len(ids):
        fail("duplicate proof id")
    harnesses = [p[4] for p in proofs]
    if len(set(harnesses)) != len(harnesses):
        fail("harness registered more than once")

    kani_defined: dict[str, str] = {}
    for path in sorted(SRC.glob("*.rs")):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r"#\[kani::proof\]", text):
            nxt = text.find("#[kani::proof]", match.end())
            body = text[match.start() : nxt if nxt >= 0 else len(text)]
            name = re.search(r"\bfn\s+(\w+)\s*\(", body)
            if name is None:
                fail(f"{path.name}: kani::proof without a function")
            fn = name.group(1)
            if fn in kani_defined:
                fail(f"duplicate Kani harness {fn}")
            kani_defined[fn] = path.name
            if "kani::cover!" not in body:
                fail(f"Kani harness {fn} has no kani::cover! (vacuity guard)")
    registered_kani = {p[4] for p in proofs if p[2] == "kani"}
    if registered_kani != set(kani_defined):
        fail(
            "Kani harnesses and registry differ: unregistered="
            f"{sorted(set(kani_defined) - registered_kani)} missing={sorted(registered_kani - set(kani_defined))}"
        )

    exhaustive_defined = set(
        name
        for file in sorted(SRC.glob("*_exhaustive.rs"))
        for name in re.findall(r"#\[test\]\s+(?:#\[[^\]]*\]\s+)*fn\s+(\w+)\s*\(", file.read_text(encoding="utf-8"))
    )
    registered_exhaustive = {p[4] for p in proofs if p[2] == "exhaustive"}
    if registered_exhaustive != exhaustive_defined:
        fail(f"exhaustive tests and registry differ: {sorted(exhaustive_defined ^ registered_exhaustive)}")
    conc_text = "".join(
        file.read_text(encoding="utf-8")
        for file in sorted(SRC.glob("*_concurrency.rs"))
    )
    conc_defined = set(re.findall(r"#\[test\]\s+(?:#\[[^\]]*\]\s+)*fn\s+(\w+)\s*\(", conc_text))
    registered_conc = {p[4] for p in proofs if p[2] in {"loom", "loom+shuttle", "shuttle"}}
    if registered_conc != conc_defined:
        fail(
            "loom/shuttle tests and registry differ: unregistered="
            f"{sorted(conc_defined - registered_conc)} missing={sorted(registered_conc - conc_defined)}"
        )
    for source_id, cols in sources.items():
        if not any(p[3] == source_id for p in proofs):
            fail(f"source {source_id} has no registered proof")
    if args.compiled is not None:
        check_compiled(args.compiled, proofs)
    counts = {tool: sum(p[2] == tool for p in proofs) for tool in ("loom", "loom+shuttle", "shuttle")}
    print(
        f"ring-proofs: {len(sources)} sources, {len(proofs)} proofs "
        f"({len(registered_kani)} Kani, {counts['loom+shuttle']} loom+shuttle, "
        f"{counts['loom']} loom-only, {counts['shuttle']} shuttle-only, "
        f"{len(registered_exhaustive)} exhaustive)"
    )


if __name__ == "__main__":
    main()
