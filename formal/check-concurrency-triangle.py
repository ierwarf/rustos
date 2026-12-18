#!/usr/bin/env python3
"""Reject stale or vacuous links between concurrency models and RustOS source."""

from __future__ import annotations

import csv
import pathlib
import re
import concurrent.futures
import subprocess
import sys
import tomllib


ROOT = pathlib.Path(__file__).resolve().parent.parent
FORMAL = ROOT / "formal"
REGISTRY = FORMAL / "concurrency-triangle.toml"
LOOM_ROOT = FORMAL / "loom-proof-kernel" / "src"
SHUTTLE_ROOT = FORMAL / "shuttle-proof-kernel" / "src"
LOOM_MANIFEST = FORMAL / "loom-proof-kernel" / "Cargo.toml"
SHUTTLE_MANIFEST = FORMAL / "shuttle-proof-kernel" / "Cargo.toml"
FLOWS = FORMAL / "system-flows.tsv"
LOCK = FORMAL / "herdtools.lock"
LITMUS = FORMAL / "litmus"
HERD_MODELS = {
    "x86tso-mixed.cat": ("x86_64", "X86_64"),
    "rc11.cat": ("rc11", "C"),
}


def fail(message: str) -> None:
    raise ValueError(message)


def require(condition: bool, message: str) -> None:
    if not condition:
        fail(message)


def function_exists(source: str, function: str) -> bool:
    return re.search(rf"\bfn\s+{re.escape(function)}(?:<[^>\n]+>)?\s*\(", source) is not None


def proof_function_count(source: str, function: str) -> int:
    return len(re.findall(rf"\bfn\s+{re.escape(function)}\s*\(", source))


def rust_tree_source(root: pathlib.Path) -> str:
    sources = sorted(root.rglob("*.rs"))
    require(bool(sources), f"missing Rust proof sources under {root.relative_to(ROOT)}")
    return "\n".join(source.read_text(encoding="utf-8") for source in sources)


def compiled_tests(manifest: pathlib.Path) -> str:
    return subprocess.check_output(
        [
            "cargo",
            "test",
            "-q",
            "--lib",
            "--manifest-path",
            str(manifest),
            "--",
            "--list",
        ],
        cwd=ROOT,
        text=True,
        stderr=subprocess.STDOUT,
    )


def compiled_test_exists(test_list: str, function: str) -> bool:
    return f"tests::{function}: test" in test_list.splitlines()


def valid_id(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value) is not None


def valid_source_path(value: object) -> bool:
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9_./-]+\.(?:rs|c|h)", value) is not None
        and all(part not in {"", ".", ".."} for part in value.split("/"))
    )


RUST_RAW_START = re.compile(r'(?:br|cr|r)(#*)\"')
RUST_QUOTED = re.compile(r"(?:[bc]?\"(?:\\.|[^\"\\])*\"|b?'(?:\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|[^\n])|[^'\\\n])')", re.S)
RUST_WORD = re.compile(r"(?:r#)?[A-Za-z_]\w*|[0-9][A-Za-z0-9_]*")


def rust_anchor_tokens(source: str) -> list[str]:
    """Token-level glue locator, not a parser or a proof of reachability.

    Preserve literal contents as one token so an example inside a string
    cannot satisfy executable-code anchors. Nested Rust block comments are
    skipped. Lifetime apostrophes are punctuation, not whole quoted literals.
    """
    tokens = []
    i = 0
    while i < len(source):
        if source[i].isspace():
            i += 1
            continue
        if source.startswith("//", i):
            end = source.find("\n", i)
            i = len(source) if end < 0 else end + 1
            continue
        if source.startswith("/*", i):
            depth = 1
            i += 2
            while depth and i < len(source):
                if source.startswith("/*", i):
                    depth += 1
                    i += 2
                elif source.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            require(depth == 0, "unterminated Rust block comment")
            continue
        raw = RUST_RAW_START.match(source, i)
        if raw:
            close = '"' + raw[1]
            end = source.find(close, raw.end())
            require(end >= 0, "unterminated Rust raw string")
            end += len(close)
        else:
            matched = RUST_QUOTED.match(source, i) or RUST_WORD.match(source, i)
            end = matched.end() if matched else i + 1
        tokens.append(source[i:end])
        i = end
    return tokens


def has_token_sequence(haystack: list[str], needle: list[str]) -> bool:
    return bool(needle) and any(
        token == needle[0] and haystack[i:i + len(needle)] == needle
        for i, token in enumerate(haystack)
    )


def anchor_syntax(path: pathlib.Path) -> str:
    # The reviewed C evidence is unchanged; it needs a separate lexer.
    return "rust-tokens" if path.suffix == ".rs" else "literal"


def check_anchors(ident: str, text: str, anchors: object, syntax: str = "literal") -> None:
    require(isinstance(anchors, list) and anchors and all(isinstance(anchor, str) and anchor.strip() for anchor in anchors), f"{ident}: invalid source_anchors")
    require(syntax in {"literal", "rust-tokens"}, f"{ident}: unknown anchor syntax {syntax!r}")
    tokens = rust_anchor_tokens(text) if syntax == "rust-tokens" else None
    for anchor in anchors:
        found = anchor in text if tokens is None else has_token_sequence(tokens, rust_anchor_tokens(anchor))
        require(found, f"{ident}: stale source ordering anchor: {anchor}")


def check_rust_anchor_lexer() -> None:
    target = ["write(); admission.publish_ready();"]
    good = "fn helper<'a>() { write ( ); /* nested /* blocks */ work */ admission . publish_ready ( ); }"
    check_anchors("lexer-selftest", good, target, "rust-tokens")
    missing = [
        "// write(); admission.publish_ready();\nfn helper() {}",
        "/* write(); /* inner */ admission.publish_ready(); */",
        'let x = "write(); admission.publish_ready();";',
        'let x = r##"write(); admission.publish_ready(); // still literal"##;',
        "fn helper() { rewrite(); admission.publish_ready(); }",
        "fn helper() { admission.publish_ready(); write(); }",
    ]
    for example in missing:
        try:
            check_anchors("lexer-selftest", example, target, "rust-tokens")
        except ValueError:
            continue
        fail("lexer-selftest: accepted an anchor absent from executable token sequence")


def check_herd_pair(ident: str, entry: dict, seen: set[str], allowed_models: set[str]) -> None:
    model = entry.get("herd_cat")
    require(isinstance(model, str) and model in allowed_models, f"{ident}: unexpected herd model {model!r}")
    require("herd_not_applicable" not in entry, f"{ident}: registered herd pair also claims non-applicability")
    directory, architecture = HERD_MODELS[model]
    predicates = []
    for key in ("herd_test", "herd_mutant"):
        file = entry.get(key)
        suffix = ".mutant.litmus" if key == "herd_mutant" else ".litmus"
        require(isinstance(file, str) and re.fullmatch(rf"formal/litmus/{directory}/[a-z0-9_]+{re.escape(suffix)}", file), f"{ident}: invalid {key}: {file!r}")
        require(file not in seen, f"{ident}: duplicate herd litmus {file}")
        seen.add(file)
        content = (ROOT / file).read_text(encoding="utf-8")
        require(content.startswith(architecture + " "), f"{ident}: litmus must use {architecture} architecture")
        # The mutant must witness the exact bad outcome forbidden by the
        # baseline, not merely some unrelated outcome with a positive count.
        predicate = re.search(r"(?m)^exists\s+(\(.+\))\s*\Z", content)
        require(predicate is not None, f"{ident}: litmus must end in an explicit forbidden outcome")
        predicates.append(re.sub(r"\s+", "", predicate[1]))
    require(predicates[0] == predicates[1], f"{ident}: herd mutant changed the forbidden outcome")


def main() -> None:
    check_rust_anchor_lexer()
    try:
        with REGISTRY.open("rb") as handle:
            data = tomllib.load(handle)
        require(data.get("schema") == "rustos-concurrency-triangle-v1", "unsupported concurrency triangle schema")
        budget = data.get("budget")
        require(isinstance(budget, dict), "missing concurrency triangle budget")
        for key, minimum, maximum in (
            ("loom_max_branches", 1, 10_000),
            ("shuttle_iterations", 16, 2_048),
            ("shuttle_pct_depth", 1, 4),
            ("shuttle_max_seconds", 1, 120),
            ("herd_max_seconds", 1, 60),
        ):
            value = budget.get(key)
            require(isinstance(value, int) and minimum <= value <= maximum, f"invalid bounded budget {key}: {value!r}")

        scenarios = data.get("scenario")
        require(isinstance(scenarios, list) and scenarios, "empty concurrency triangle registry")
        ids = [entry.get("id") for entry in scenarios if isinstance(entry, dict)]
        require(len(ids) == len(scenarios) and all(valid_id(value) for value in ids), "missing or invalid scenario id")
        require(ids == sorted(ids) and len(set(ids)) == len(ids), "scenario ids must be unique and sorted")

        with FLOWS.open(newline="", encoding="utf-8") as handle:
            flow_rows = [
                {key.lstrip("# ").strip(): value for key, value in row.items()}
                for row in csv.DictReader(handle, delimiter="\t")
            ]
        loom_source = rust_tree_source(LOOM_ROOT)
        shuttle_source = rust_tree_source(SHUTTLE_ROOT)
        # Two independent manifests, each paying its own Cargo entry and build.
        # Listing them concurrently made this lane's dominant cost a maximum
        # rather than a sum; the calls share nothing but the repository root.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            loom_future = pool.submit(compiled_tests, LOOM_MANIFEST)
            shuttle_future = pool.submit(compiled_tests, SHUTTLE_MANIFEST)
            loom_tests = loom_future.result()
            shuttle_tests = shuttle_future.result()
        herd_seen: set[str] = set()
        for entry in scenarios:
            ident = entry["id"]
            require(entry.get("severity") in {"critical", "high"}, f"{ident}: severity must be critical/high")
            for field in ("flow", "model", "source", "source_symbol", "invariant", "loom_test", "shuttle_test"):
                require(isinstance(entry.get(field), str) and entry[field], f"{ident}: missing {field}")
            source_path = ROOT / entry["source"]
            require(source_path.is_file(), f"{ident}: missing source {entry['source']}")
            source_text = source_path.read_text(encoding="utf-8")
            require(function_exists(source_text, entry["source_symbol"]), f"{ident}: missing source symbol {entry['source_symbol']}")
            check_anchors(ident, source_text, entry.get("source_anchors"), anchor_syntax(source_path))
            require(
                any(row.get("flow_id") == entry["flow"] and row.get("model") == entry["model"] and row.get("source") == entry["source"] for row in flow_rows),
                f"{ident}: no matching system-flow row",
            )
            require(proof_function_count(loom_source, entry["loom_test"]) == 1, f"{ident}: Loom test must have one exact source definition {entry['loom_test']}")
            require(proof_function_count(shuttle_source, entry["shuttle_test"]) == 1, f"{ident}: Shuttle test must have one exact source definition {entry['shuttle_test']}")
            require(compiled_test_exists(loom_tests, entry["loom_test"]), f"{ident}: Loom test is not compiled {entry['loom_test']}")
            require(compiled_test_exists(shuttle_tests, entry["shuttle_test"]), f"{ident}: Shuttle test is not compiled {entry['shuttle_test']}")

            if not any(key in entry for key in ("herd_test", "herd_mutant", "herd_cat")):
                reason = entry.get("herd_not_applicable")
                require(isinstance(reason, str) and len(reason) >= 24, f"{ident}: herd omission needs a precise non-applicability reason")
                continue
            check_herd_pair(ident, entry, herd_seen, {"x86tso-mixed.cat"})

        edges = data.get("atomic_edge")
        require(isinstance(edges, list) and edges, "empty local atomic edge registry")
        edge_ids = []
        for edge in edges:
            require(isinstance(edge, dict), "atomic edge must be a table")
            ident = edge.get("id")
            require(valid_id(ident), f"invalid atomic edge id {ident!r}")
            require(ident not in ids, f"{ident}: atomic edge shadows a triangle scenario")
            edge_ids.append(ident)
            invariant = edge.get("invariant")
            require(isinstance(invariant, str) and invariant.strip(), f"{ident}: missing invariant")
            anchors = edge.get("source_anchors")
            require(isinstance(anchors, list) and anchors, f"{ident}: missing source anchors")
            for anchor in anchors:
                require(isinstance(anchor, dict), f"{ident}: source anchor must be a table")
                file = anchor.get("source")
                require(valid_source_path(file), f"{ident}: invalid source {file!r}")
                source_path = ROOT / file
                check_anchors(ident, source_path.read_text(encoding="utf-8"), anchor.get("text"), anchor_syntax(source_path))
            check_herd_pair(ident, edge, herd_seen, set(HERD_MODELS))
        require(edge_ids == sorted(set(edge_ids)), "atomic edge ids must be unique and sorted")
        discovered = {path.relative_to(ROOT).as_posix() for path in LITMUS.rglob("*.litmus")}
        require(discovered == herd_seen, f"unregistered litmus files: {sorted(discovered - herd_seen)}")

        with LOCK.open("rb") as handle:
            lock = tomllib.load(handle)
        require(lock.get("version") == "7.58", "herdtools lock must pin 7.58")
        digest = lock.get("source_sha256")
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest) is not None, "invalid herdtools source SHA-256")
        package_digest = lock.get("package_sha256")
        require(lock.get("package_version") == "7.58-1", "herdtools package must pin 7.58-1")
        require(isinstance(package_digest, str) and re.fullmatch(r"[0-9a-f]{64}", package_digest) is not None, "invalid herdtools package SHA-256")
    except (OSError, subprocess.CalledProcessError, tomllib.TOMLDecodeError, ValueError) as error:
        print(f"concurrency triangle check failed: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError) and error.output:
            print(error.output, file=sys.stderr, end="")
        raise SystemExit(1)
    print(f"concurrency triangle is valid scenarios={len(scenarios)} atomic_edges={len(edges)} herd_litmus={len(herd_seen) // 2}")


if __name__ == "__main__":
    main()
