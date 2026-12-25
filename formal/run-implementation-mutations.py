#!/usr/bin/env python3
"""Prove that registered implementation-contract regressions are detected.

Severity gate (docs/ai/formal-scope-policy.md, section 2):

* critical and high rows are blocking in every profile: each must be executed
  and killed by its exact witness (100%).
* medium and low rows are advisory. The ``nightly`` profile (the default for a
  direct run) executes every one and fails on any survivor. The ``pr`` profile
  executes them only for packages with a changed file and reports a survivor
  as a WARNING line (also recorded in the summary), never silently.
* A witness that cannot be established (baseline failure) is a registry defect
  and fails in every profile for every severity.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import functools
import hashlib
import inspect
import json
import os
import re
import shutil
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path


TIMEOUT_RETURNCODE = -1024
BLOCKING_SEVERITIES = frozenset({"critical", "high"})
ADVISORY_SEVERITIES = frozenset({"medium", "low"})
SEVERITIES = BLOCKING_SEVERITIES | ADVISORY_SEVERITIES
PROFILES = ("pr", "nightly")
OCCURRENCE_SPEC = re.compile(r"(?:(?P<selected>[1-9][0-9]*)/)?(?P<total>[1-9][0-9]*)$")
LISTED_TEST = re.compile(r"(?m)^(?P<name>[^\s].*): test$")

# A shard checkout is copied once per shard into /tmp, which is RAM-backed on
# this host. The live tree carries ~1.3 GiB of ignored tool output (the proof
# kernels' own `target/` alone is ~0.9 GiB), so eight shards used to pin ~10 GiB
# of tmpfs, overflow its quota mid-copy, and push the rest of the machine into
# swap. None of these paths is source: they are build products, model-checker
# state, editor caches and logs, and the clone from `HEAD` still restores any
# tracked file that happens to live under one of them.
_MIRROR_EXCLUDED_TOP_LEVEL = frozenset(
    {
        ".git",
        "target",
        "build",
        "logs",
        "perf.data",
        ".serena",
        ".pi",
        ".tlacache",
        "_apalache-out",
        "states",
        "result_output_dir",
    }
)
_MIRROR_EXCLUDED_PATHS = (
    # Nested agent checkouts contain unrelated sources and their own build trees.
    Path(".claude/worktrees"),
    Path("driver-domains/linux/out"),
    Path("driver-domains/linux/out-sim"),
)
_MIRROR_EXCLUDED_GLOBS = ("formal/*/target", "formal/*/_apalache-out", "formal/__pycache__")


FIELDS = (
    "id",
    "severity",
    "source",
    "scope",
    "kind",
    "match_tokens",
    "sub_match",
    "replace",
    "occurrence",
    "package",
    "features",
    "target",
    "test",
    "max_ms",
)

RUNNER_REPO_ROOT = Path(__file__).resolve().parent.parent
MUTATION_AST_DIR = RUNNER_REPO_ROOT / "tools" / "mutation-ast"
MUTATION_AST_BIN = MUTATION_AST_DIR / "target" / "release" / "mutation-ast"
_ASM_LABEL_RE = re.compile(r"^([A-Za-z_.$][A-Za-z0-9_.$]*)\s*:")
_ASM_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\$[+-]?[A-Za-z0-9_.$]+|%[A-Za-z0-9]+|[A-Za-z_.$][A-Za-z0-9_.$]*|0[xX][0-9A-Fa-f]+|[0-9]+|[^\s]'
)


def source_path(root: Path, identity: str, raw_source: str) -> Path:
    """Resolve one registry source without permitting checkout escape."""
    if Path(raw_source).is_absolute() or ".." in Path(raw_source).parts:
        raise SystemExit(f"{identity}: source must be a repository-relative path")
    candidate = root / raw_source
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError as error:
        raise SystemExit(f"{identity}: source escapes the repository: {raw_source!r}") from error
    if not candidate.is_file():
        raise SystemExit(f"{identity}: missing source {raw_source}")
    return candidate


def package_name_for_source(root: Path, identity: str, source: Path) -> str:
    """Read only ancestor manifests; mutation preflight must not walk the tree."""
    current = source.parent
    while current != root:
        manifest = current / "Cargo.toml"
        if manifest.is_file():
            try:
                package = tomllib.loads(manifest.read_text(encoding="utf-8")).get(
                    "package", {}
                )
            except tomllib.TOMLDecodeError as error:
                raise SystemExit(f"{identity}: invalid package manifest {manifest}") from error
            name = package.get("name")
            if isinstance(name, str):
                return name
            raise SystemExit(f"{identity}: source manifest has no package name: {manifest}")
        current = current.parent
    raise SystemExit(f"{identity}: no package manifest owns {source.relative_to(root)}")


class AnchorResolutionError(ValueError):
    """One registry row cannot identify a stable source mutation location."""


def parse_occurrence(identity: str, raw_value: str) -> tuple[int, int | None]:
    """Return the selected occurrence and exact expected anchor total.

    ``N`` is permitted only for a unique source anchor. ``N/M`` is required
    for a genuinely ambiguous anchor and selects N of exactly M occurrences.
    The total is part of the registry contract, so inserting an earlier
    identical string fails the preflight instead of silently retargeting a
    later mutation.
    """
    match = OCCURRENCE_SPEC.fullmatch(raw_value)
    if match is None:
        raise SystemExit(
            f"{identity}: invalid occurrence {raw_value!r}; expected N or N/M"
        )
    selected = int(match.group("selected") or match.group("total"))
    expected_total = (
        int(match.group("total")) if match.group("selected") is not None else None
    )
    if expected_total is not None and selected > expected_total:
        raise SystemExit(
            f"{identity}: occurrence selects {selected} of only {expected_total}"
        )
    if expected_total == 1:
        raise SystemExit(
            f"{identity}: explicit occurrence is forbidden for a unique anchor"
        )
    return selected, expected_total


def mutation_ast_binary() -> Path:
    """Return the built `tools/mutation-ast` release binary, building offline if stale."""
    sources = [MUTATION_AST_DIR / "Cargo.toml", *MUTATION_AST_DIR.glob("src/*.rs")]
    newest_src = max((p.stat().st_mtime_ns for p in sources if p.is_file()), default=0)
    if not MUTATION_AST_BIN.is_file() or MUTATION_AST_BIN.stat().st_mtime_ns < newest_src:
        subprocess.run(
            [
                "cargo",
                "build",
                "--release",
                "--offline",
                "--manifest-path",
                str(MUTATION_AST_DIR / "Cargo.toml"),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    return MUTATION_AST_BIN


def run_mutation_ast(
    root: Path, subcommand: str, payload: list[dict[str, object]]
) -> list[dict[str, object]]:
    """Invoke `mutation-ast <subcommand>` with JSON batch input on stdin."""
    if not payload:
        return []
    binary = mutation_ast_binary()
    result = subprocess.run(
        [str(binary), subcommand, "--root", str(root)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"mutation-ast {subcommand} failed (exit {result.returncode}): {result.stderr or result.stdout}"
        )
    return json.loads(result.stdout)


def _asm_strip_comments_and_tokenize(source_text: str) -> list[tuple[str, int, int, int]]:
    """Return (token, start_byte, end_byte, line_1idx) for assembly text."""
    raw = source_text.encode("utf-8")
    n = len(raw)
    out: list[tuple[str, int, int, int]] = []
    line = 1
    i = 0
    while i < n:
        b = raw[i]
        if b in (ord(" "), ord("\t"), ord("\r")):
            i += 1
            continue
        if b == ord("\n"):
            line += 1
            i += 1
            continue
        if b == ord("#") or (b == ord("/") and i + 1 < n and raw[i + 1] == ord("/")):
            nl = raw.find(b"\n", i)
            i = n if nl < 0 else nl
            continue
        if b == ord("/") and i + 1 < n and raw[i + 1] == ord("*"):
            end = raw.find(b"*/", i + 2)
            if end < 0:
                break
            line += raw.count(b"\n", i, end + 2)
            i = end + 2
            continue
        if b == ord('"'):
            j = i + 1
            while j < n:
                if raw[j] == ord("\\"):
                    j += 2
                    continue
                if raw[j] == ord('"'):
                    j += 1
                    break
                if raw[j] == ord("\n"):
                    line += 1
                j += 1
            out.append((raw[i:j].decode("utf-8", errors="replace"), i, j, line))
            i = j
            continue
        # Match one assembly token at byte offset i.
        m = _ASM_TOKEN_RE.match(source_text[len(raw[:i].decode("utf-8", errors="replace")):])
        if m is None:
            i += 1
            continue
        tok = m.group(0)
        tok_bytes = len(tok.encode("utf-8"))
        out.append((tok, i, i + tok_bytes, line))
        i += tok_bytes
    return out


def _asm_label_spans(source_text: str) -> dict[str, list[tuple[str, int, int, int]]]:
    """Group tokenized assembly instructions under their enclosing label."""
    tokens = _asm_strip_comments_and_tokenize(source_text)
    labels: dict[str, list[tuple[str, int, int, int]]] = {}
    current = "<file>"
    i = 0
    while i < len(tokens):
        tok = tokens[i][0]
        if i + 1 < len(tokens) and tokens[i + 1][0] == ":" and _ASM_LABEL_RE.match(tok + ":"):
            current = f"label:{tok}"
            labels.setdefault(current, [])
            i += 2
            continue
        labels.setdefault(current, []).append(tokens[i])
        i += 1
    return labels


def resolve_asm_anchor(
    identity: str,
    source: Path,
    source_text: str,
    scope: str,
    kind: str,
    match_tokens: str,
    selected: int,
    expected_total: int | None,
) -> dict[str, int | str]:
    """Resolve one label-scoped, comment/whitespace-insensitive assembly selector."""
    if kind != "asm_instr":
        raise AnchorResolutionError(
            f"{identity}: unsupported assembly selector kind {kind!r} in {source}; expected 'asm_instr'"
        )
    labels = _asm_label_spans(source_text)
    scope_tokens = labels.get(scope)
    if scope_tokens is None:
        raise AnchorResolutionError(f"{identity}: assembly scope {scope!r} not found in {source}")
    needle_tokens = [tok for tok, _, _, _ in _asm_strip_comments_and_tokenize(match_tokens)]
    if not needle_tokens:
        raise AnchorResolutionError(f"{identity}: empty assembly match_tokens")
    scope_texts = [tok for tok, _, _, _ in scope_tokens]
    hits: list[int] = []
    limit = len(scope_texts) - len(needle_tokens)
    for idx in range(limit + 1):
        if scope_texts[idx : idx + len(needle_tokens)] == needle_tokens:
            hits.append(idx)
    actual_total = len(hits)
    if expected_total is None:
        if actual_total != 1:
            raise AnchorResolutionError(
                f"{identity}: stale or ambiguous assembly selector in {source} ({scope}): "
                f"found total={actual_total}, selected={selected}"
            )
        if selected != 1:
            raise AnchorResolutionError(
                f"{identity}: stale assembly selector in {source} ({scope}): "
                f"selected={selected} exceeds total=1"
            )
    elif actual_total != expected_total:
        raise AnchorResolutionError(
            f"{identity}: stale or drifted assembly selector in {source} ({scope}): "
            f"expected total={expected_total}, found={actual_total}"
        )
    start_idx = hits[selected - 1]
    start_byte = scope_tokens[start_idx][1]
    end_byte = scope_tokens[start_idx + len(needle_tokens) - 1][2]
    line = scope_tokens[start_idx][3]
    raw = source_text.encode("utf-8")
    return {
        "anchor_start_byte": start_byte,
        "anchor_end_byte": end_byte,
        "anchor_offset": start_byte,
        "anchor_line": line,
        "anchor_total": actual_total,
        "matched_text": raw[start_byte:end_byte].decode("utf-8"),
        "anchor_context_sha256": hashlib.sha256(
            " ".join(scope_texts).encode("utf-8")
        ).hexdigest(),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
    }


def resolve_anchors_batch(
    root: Path,
    mutations: list[dict[str, str | int]],
    anchor_issues: list[str] | None = None,
) -> list[dict[str, str | int]]:
    """Resolve all Rust AST selectors in one `mutation-ast` batch plus asm selectors."""
    rust_payload: list[dict[str, object]] = []
    rust_by_id: dict[str, dict[str, str | int]] = {}
    resolved: list[dict[str, str | int]] = []
    path = root / "formal/implementation-mutations.tsv"

    for mutation in mutations:
        identity = str(mutation["id"])
        source_rel = str(mutation["source"])
        source = source_path(root, identity, source_rel)
        if source_rel.endswith(".rs"):
            sub_match = str(mutation["sub_match"])
            entry: dict[str, object] = {
                "id": identity,
                "source": source_rel,
                "scope": str(mutation["scope"]),
                "kind": str(mutation["kind"]),
                "match_tokens": str(mutation["match_tokens"]),
                "occurrence": str(mutation["anchor_spec"]),
            }
            if sub_match != "-":
                entry["sub_match"] = sub_match
            rust_payload.append(entry)
            rust_by_id[identity] = mutation
        else:
            try:
                source_text = source.read_text(encoding="utf-8")
                mutation.update(
                    resolve_asm_anchor(
                        identity,
                        source,
                        source_text,
                        str(mutation["scope"]),
                        str(mutation["kind"]),
                        str(mutation["match_tokens"]),
                        int(mutation["occurrence"]),
                        mutation.get("_expected_total"),  # type: ignore[arg-type]
                    )
                )
                resolved.append(mutation)
            except AnchorResolutionError as error:
                if anchor_issues is None:
                    raise SystemExit(str(error)) from error
                anchor_issues.append(f"{path}: {error}")

    if rust_payload:
        results = run_mutation_ast(root, "resolve-batch", rust_payload)
        for item in results:
            identity = str(item["id"])
            mutation = rust_by_id[identity]
            if not item.get("ok"):
                message = (
                    f"{path}: {identity}: AST selector failed in {mutation['source']} "
                    f"(scope={mutation['scope']!r}, kind={mutation['kind']!r}): {item.get('error')}"
                )
                if anchor_issues is None:
                    raise SystemExit(message)
                anchor_issues.append(message)
                continue
            mutation.update(
                {
                    "anchor_start_byte": int(item["start_byte"]),
                    "anchor_end_byte": int(item["end_byte"]),
                    "anchor_offset": int(item["start_byte"]),
                    "anchor_line": int(item["line"]),
                    "anchor_total": int(item["total_in_scope"]),
                    "matched_text": str(item["matched_text"]),
                    "anchor_context_sha256": str(item["context_sha256"]),
                    "source_sha256": str(item["source_sha256"]),
                }
            )
            resolved.append(mutation)
    order = {str(m["id"]): idx for idx, m in enumerate(mutations)}
    resolved.sort(key=lambda m: order[str(m["id"])])
    for m in resolved:
        m.pop("_expected_total", None)
    return resolved


def read_registry(
    root: Path, anchor_issues: list[str] | None = None
) -> list[dict[str, str | int]]:
    path = root / "formal/implementation-mutations.tsv"
    staged: list[dict[str, str | int]] = []
    identities: set[str] = set()
    semantic_rows: dict[tuple[str, ...], tuple[str, int]] = {}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw or raw.startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) != len(FIELDS):
            raise SystemExit(f"{path}:{number}: expected {len(FIELDS)} fields, got {len(fields)}")
        mutation: dict[str, str | int] = dict(zip(FIELDS, fields, strict=True))
        identity = str(mutation["id"])
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", identity) or identity in identities:
            raise SystemExit(f"{path}:{number}: invalid or duplicate id {identity!r}")
        identities.add(identity)
        semantic = tuple(
            str(mutation[field])
            for field in (
                "source",
                "scope",
                "kind",
                "match_tokens",
                "sub_match",
                "replace",
                "occurrence",
                "package",
                "features",
                "target",
                "test",
            )
        )
        if previous := semantic_rows.get(semantic):
            previous_id, previous_line = previous
            message = (
                f"{path}:{number}: duplicate semantic mutation row with "
                f"{previous_id} at line {previous_line}"
            )
            if anchor_issues is None:
                raise SystemExit(message)
            anchor_issues.append(message)
        else:
            semantic_rows[semantic] = (identity, number)
        if mutation["severity"] not in SEVERITIES:
            raise SystemExit(
                f"{identity}: severity {mutation['severity']!r} is not one of "
                + "|".join(sorted(SEVERITIES))
            )
        if mutation["target"] not in {"all", "lib"}:
            raise SystemExit(f"{identity}: target must be all or lib")
        raw_occurrence = str(mutation["occurrence"])
        selected, expected_total = parse_occurrence(identity, raw_occurrence)
        mutation["occurrence"] = selected
        mutation["anchor_spec"] = raw_occurrence
        mutation["_expected_total"] = expected_total  # type: ignore[assignment]
        try:
            mutation["max_ms"] = int(str(mutation["max_ms"]))
        except ValueError as error:
            raise SystemExit(f"{identity}: invalid max_ms") from error
        if not 1_000 <= int(mutation["max_ms"]) <= 300_000:
            raise SystemExit(f"{identity}: max_ms is outside 1000..=300000")
        if not str(mutation["scope"]) or not str(mutation["kind"]) or not str(mutation["match_tokens"]):
            raise SystemExit(f"{identity}: AST selector scope, kind, and match_tokens must not be empty")
        if str(mutation["match_tokens"]) == str(mutation["replace"]):
            raise SystemExit(f"{identity}: mutation replacement must change the selector")
        source = source_path(root, identity, str(mutation["source"]))
        package = package_name_for_source(root, identity, source)
        if package != mutation["package"]:
            raise SystemExit(
                f"{identity}: source package is {package!r}, not registered package "
                f"{mutation['package']!r}"
            )
        staged.append(mutation)
    mutations = resolve_anchors_batch(root, staged, anchor_issues)
    if anchor_issues:
        raise SystemExit(
            "implementation mutation registry preflight failed:\n"
            + "\n".join(anchor_issues)
        )
    if not mutations:
        raise SystemExit("implementation mutation registry is empty")
    if [mutation["id"] for mutation in mutations] != sorted(identities):
        raise SystemExit("implementation mutation ids must be sorted and unique")
    return mutations


def cargo_test_base_command(mutation: dict[str, str | int]) -> list[str]:
    command = ["cargo", "test", "-q", "-p", str(mutation["package"])]
    if mutation["features"] != "-":
        command.extend(["--features", str(mutation["features"])])
    if mutation["target"] == "lib":
        command.append("--lib")
    return command


def run_cargo_command(
    checkout: Path,
    target_dir: Path,
    command: list[str],
    timeout_ms: int,
) -> tuple[subprocess.CompletedProcess[str], int]:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_INCREMENTAL"] = "1"
    # Mutation witnesses only observe compile/test pass vs kill, so dropping DWARF
    # inside the runner's isolated target tree avoids writing and linking debuginfo.
    env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
    started = time.monotonic()
    # Cargo launches libtest as a child. subprocess.run(timeout=...) kills
    # Cargo alone: a spinning mutant can then survive for hours, consuming a
    # host CPU and perturbing every later KVM measurement. Own one isolated
    # process group and reap it on timeout AND runner interruption.
    with subprocess.Popen(
        command,
        cwd=checkout,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=(os.name == "posix"),
    ) as process:
        try:
            output, _ = process.communicate(timeout=timeout_ms / 1000)
            result = subprocess.CompletedProcess(command, process.returncode, stdout=output)
        except subprocess.TimeoutExpired:
            kill_witness_group(process)
            output, _ = process.communicate()
            # Timeout is a kill only after the EXACT mutant witness started;
            # baseline/listing/compile timeouts remain failed preconditions.
            result = subprocess.CompletedProcess(
                command,
                returncode=TIMEOUT_RETURNCODE,
                stdout=output + f"\nrustos: witness exceeded max_ms={timeout_ms}\n",
            )
        except BaseException:
            kill_witness_group(process)
            process.communicate()
            raise
    return result, round((time.monotonic() - started) * 1000)


def kill_witness_group(process: subprocess.Popen[str]) -> None:
    """Terminate only this runner-owned session, including Cargo descendants."""
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
    except ProcessLookupError:
        pass


def list_cargo_tests(
    checkout: Path,
    target_dir: Path,
    mutation: dict[str, str | int],
) -> tuple[subprocess.CompletedProcess[str], int]:
    """List the package's test binary contents without executing tests."""
    return run_cargo_command(
        checkout,
        target_dir,
        [*cargo_test_base_command(mutation), "--", "--list"],
        int(mutation["max_ms"]),
    )


def resolve_listed_witness(
    listing: str,
    registered: str,
) -> tuple[str | None, str | None]:
    """Resolve the registered witness to exactly one listed libtest name."""
    listed = [match.group("name") for match in LISTED_TEST.finditer(listing)]
    if "::" in registered:
        matches = [name for name in listed if name == registered]
    else:
        matches = [name for name in listed if name.rsplit("::", 1)[-1] == registered]
    if len(matches) != 1:
        return (
            None,
            "registered witness must resolve to exactly one libtest name; "
            f"matches={len(matches)}",
        )
    return matches[0], None


def run_exact_witness(
    checkout: Path,
    target_dir: Path,
    mutation: dict[str, str | int],
    witness: str,
) -> tuple[subprocess.CompletedProcess[str], int]:
    command = [*cargo_test_base_command(mutation), witness, "--", "--exact"]
    result, elapsed_ms = run_cargo_command(
        checkout, target_dir, command, int(mutation["max_ms"])
    )
    proof = (
        "rustos: exact-witness "
        f"registered={mutation['test']} resolved={witness} "
        f"command={shlex.join(command)}\n"
    )
    return (
        subprocess.CompletedProcess(
            result.args,
            result.returncode,
            stdout=proof + result.stdout,
        ),
        elapsed_ms,
    )


def exact_witness_executed(output: str, witness: str) -> bool:
    """Require an exact command seal and one libtest execution, not a filter hit."""
    proof = f"resolved={witness} " in output and " --exact" in output
    completed = bool(
        re.search(rf"(?m)^test {re.escape(witness)} \.\.\. (?:ok|FAILED|ignored)$", output)
    )
    # panic=abort profiles can terminate before libtest prints the completed
    # test line.  The exact command plus one selected test still proves the
    # named witness began, whereas a compile-only rejection prints neither.
    started = bool(re.search(r"(?m)^running 1 test$", output))
    return proof and (completed or started)


def exact_witness_failed(output: str, witness: str) -> bool:
    """Distinguish a failing selected witness from another Cargo target error."""
    proof = f"resolved={witness} " in output and " --exact" in output
    completed = re.search(
        rf"(?m)^test {re.escape(witness)} \.\.\. (?P<status>ok|FAILED|ignored)$",
        output,
    )
    if completed is not None:
        return proof and completed.group("status") == "FAILED"
    # In panic=abort profiles libtest may never print the result line. The
    # resolved --exact command can execute only this test, so its one-test
    # start is sufficient evidence of a witness-triggered abort.
    return proof and bool(re.search(r"(?m)^running 1 test$", output))


def mutation_was_killed(returncode: int, output: str, witness: str) -> bool:
    """Credit only a failure or timeout reached by the selected witness.

    Cargo may spend most of a mutation budget compiling or linking. A timeout
    before libtest announces the one resolved test is therefore invalid
    evidence, just like any other compile-only rejection.
    """
    if returncode == TIMEOUT_RETURNCODE:
        return exact_witness_executed(output, witness)
    return returncode != 0 and exact_witness_failed(output, witness)


def replace_resolved_anchor(text: str, mutation: dict[str, str | int]) -> str:
    raw = text.encode("utf-8")
    expected_sha256 = str(mutation["source_sha256"])
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != expected_sha256:
        raise ValueError("source changed after mutation preflight; refusing to retarget")
    start_byte = int(mutation.get("anchor_start_byte", mutation["anchor_offset"]))
    expected = str(mutation.get("matched_text", mutation.get("match_tokens", "")))
    end_byte = int(
        mutation.get("anchor_end_byte", start_byte + len(expected.encode("utf-8")))
    )
    if raw[start_byte:end_byte].decode("utf-8") != expected:
        raise ValueError("resolved AST mutation span disappeared")
    return (
        raw[:start_byte] + str(mutation["replace"]).encode("utf-8") + raw[end_byte:]
    ).decode("utf-8")


def mirror_live_tree(root: Path, destination: Path) -> None:
    """Mirror the live worktree into a fresh clone without build artifacts.

    `prepare_checkout` creates `destination` from `HEAD` before this function
    runs.  Replacing every non-Git entry therefore preserves untracked source
    edits and deletions while retaining the clone's object database.  The
    fallback preserves the `rsync -a --delete` contract when `rsync` is not
    installed on the host; it is not a weaker source-seal path.
    """

    def excluded(path: Path) -> bool:
        relative = path.relative_to(root)
        if relative.parts and relative.parts[0] in _MIRROR_EXCLUDED_TOP_LEVEL:
            return True
        return any(
            relative == excluded_path for excluded_path in _MIRROR_EXCLUDED_PATHS
        ) or any(relative.match(pattern) for pattern in _MIRROR_EXCLUDED_GLOBS)

    def ignored_names(directory: str, names: list[str]) -> set[str]:
        directory_path = Path(directory)
        return {
            name
            for name in names
            if excluded(directory_path / name)
        }

    for existing in destination.iterdir():
        if existing.name == ".git":
            continue
        if existing.is_dir() and not existing.is_symlink():
            shutil.rmtree(existing)
        else:
            existing.unlink()

    for source in root.iterdir():
        if excluded(source):
            continue
        target = destination / source.name
        if source.is_dir() and not source.is_symlink():
            shutil.copytree(
                source,
                target,
                symlinks=True,
                copy_function=shutil.copy2,
                ignore=ignored_names,
            )
        else:
            shutil.copy2(source, target, follow_symlinks=False)


def prepare_checkout(root: Path, destination: Path) -> None:
    subprocess.run(
        ["git", "clone", "-q", "--shared", "--no-checkout", str(root), str(destination)],
        check=True,
    )
    subprocess.run(["git", "-C", str(destination), "checkout", "-q", "HEAD"], check=True)
    command = ["rsync", "-a", "--delete"]
    # These are repository-root artifacts, not arbitrary source directories
    # named build/target/logs (e.g. tools/xtask/src/build is product source).
    command.extend(f"--exclude=/{value}" for value in sorted(_MIRROR_EXCLUDED_TOP_LEVEL))
    command.extend(f"--exclude=/{value}" for value in _MIRROR_EXCLUDED_PATHS)
    command.extend(f"--exclude=/{value}" for value in _MIRROR_EXCLUDED_GLOBS)
    command.extend([f"{root}/", f"{destination}/"])
    if shutil.which("rsync") is not None:
        subprocess.run(command, check=True)
    else:
        mirror_live_tree(root, destination)


def build_key(mutation: dict[str, str | int]) -> tuple[str, str, str]:
    """The Cargo selection that decides which test binary is built."""
    return (
        str(mutation["package"]),
        str(mutation["features"]),
        str(mutation["target"]),
    )


@functools.lru_cache(maxsize=None)
def witness_context_index(package_root_raw: str) -> dict[str, tuple[tuple[str, bytes], ...]]:
    """Index literal Rust test bodies once per package for cache-key routing."""
    package_root = Path(package_root_raw)
    indexed: dict[str, list[tuple[str, bytes]]] = {}
    declaration = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    for path in package_root.rglob("*.rs"):
        if "target" in path.relative_to(package_root).parts:
            continue
        text = path.read_text(encoding="utf-8")
        for match in declaration.finditer(text):
            body_start = text.find("{", match.end())
            if body_start < 0:
                continue
            depth = 0
            body_end = body_start
            for body_end in range(body_start, len(text)):
                if text[body_end] == "{":
                    depth += 1
                elif text[body_end] == "}":
                    depth -= 1
                    if depth == 0:
                        body_end += 1
                        break
            if depth != 0:
                continue
            context_start = max(0, text.rfind("#[test]", 0, match.start()))
            indexed.setdefault(match.group(1), []).append(
                (str(path), text[context_start:body_end].encode("utf-8"))
            )
    return {name: tuple(contexts) for name, contexts in indexed.items()}


# Functions whose source decides what an anchor, a witness run and a kill mean.
# The cache seals these bodies instead of the whole runner file, so logging,
# sharding, checkpoint or comment edits no longer discard ~1400 already-killed
# decisions. Approximation: kill semantics introduced OUTSIDE these functions
# must be added here (or bump the cache tag); cache-disabled runs re-audit.
KILL_SEMANTICS = (
    "parse_occurrence", "mutation_ast_binary", "run_mutation_ast",
    "_asm_strip_comments_and_tokenize", "_asm_label_spans", "resolve_asm_anchor",
    "resolve_anchors_batch", "cargo_test_base_command",
    "resolve_listed_witness", "run_exact_witness", "exact_witness_executed",
    "exact_witness_failed", "mutation_was_killed", "replace_resolved_anchor",
    "witness_context_index",
)


@functools.lru_cache(maxsize=None)
def kill_semantics_digest() -> str:
    digest = hashlib.sha256()
    for name in KILL_SEMANTICS:
        function = globals()[name]
        function = getattr(function, "__wrapped__", function)
        digest.update(name.encode())
        digest.update(b"\0")
        digest.update(inspect.getsource(function).encode())
        digest.update(b"\0")
    return digest.hexdigest()


@functools.lru_cache(maxsize=None)
def _locked_packages(lock_text: str) -> tuple[dict[str, list[dict]], dict[tuple[str, str], dict]]:
    """Index Cargo.lock once: by name, and by (name, version)."""
    by_name: dict[str, list[dict]] = {}
    by_exact: dict[tuple[str, str], dict] = {}
    for entry in tomllib.loads(lock_text).get("package", []):
        by_name.setdefault(entry["name"], []).append(entry)
        by_exact[(entry["name"], entry["version"])] = entry
    return by_name, by_exact


@functools.lru_cache(maxsize=None)
def lock_closure_digest(root_raw: str, package: str) -> str:
    """Digest of exactly the locked packages `package` can link against.

    Hashing the whole lockfile makes every mutation's key depend on every
    crate in the workspace, so adding one dev-dependency to one crate
    re-executed all ~1700 mutants. A Rust package compiles against its own
    transitive dependency closure and nothing else, which is also how cargo
    fingerprints a unit (per-dependency, not per-workspace). Walking the
    closure from the package keeps that scope: a lock edit that does not touch
    the package's closure no longer discards its evidence, while any change to
    a reachable crate's version, source, checksum or dependency list still does.
    Falls back to the whole file whenever the package cannot be resolved.
    """
    lock = Path(root_raw) / "Cargo.lock"
    if not lock.is_file():
        return "no-lock"
    text = lock.read_text(encoding="utf-8")
    by_name, by_exact = _locked_packages(text)
    starts = by_name.get(package)
    if not starts:
        return "whole:" + hashlib.sha256(text.encode()).hexdigest()
    seen: dict[tuple[str, str], dict] = {}
    stack = list(starts)
    while stack:
        entry = stack.pop()
        key = (entry["name"], entry["version"])
        if key in seen:
            continue
        seen[key] = entry
        for dependency in entry.get("dependencies", []):
            parts = dependency.split(" ")
            name = parts[0]
            if len(parts) > 1 and (name, parts[1]) in by_exact:
                stack.append(by_exact[(name, parts[1])])
            else:
                stack.extend(by_name.get(name, []))
    digest = hashlib.sha256()
    for key in sorted(seen):
        entry = seen[key]
        digest.update(json.dumps(entry, sort_keys=True, default=str).encode())
        digest.update(b"\0")
    return digest.hexdigest()


def mutation_cache_key(
    root: Path, mutation: dict[str, str | int], *, whole_lock: bool = False
) -> str:
    """Seal one anchor, its witness and literal includes, and build policy inputs.

    Mutation evidence is deliberately cached at the decision witness rather
    than the containing package. Rust compiles a package as one unit, but a
    line insertion beside one scheduler decision does not invalidate hundreds
    of independent already-killed decisions. This is a bounded incremental
    approximation: changes outside the selected anchor and witness body are
    re-audited by cache-disabled qualification/nightly runs.
    """
    source = source_path(root, str(mutation["id"]), str(mutation["source"]))
    package_root = source.parent
    while package_root != root and not (package_root / "Cargo.toml").is_file():
        package_root = package_root.parent
    if package_root == root:
        raise ValueError(f"no package root for {mutation['source']}")
    digest = hashlib.sha256()
    # `whole_lock` reproduces the v4 key so evidence written before the
    # dependency-closure scoping can be migrated once instead of re-executed.
    digest.update(
        b"rustos-implementation-mutation-cache-v4\0"
        if whole_lock
        else b"rustos-implementation-mutation-cache-v6\0"
    )
    semantic_fields = (
        "id", "source", "scope", "kind", "match_tokens", "sub_match",
        "replace", "anchor_spec", "package", "features", "target", "test", "max_ms",
    )
    for field in semantic_fields:
        digest.update(field.encode())
        digest.update(b"\0")
        digest.update(str(mutation[field]).encode())
        digest.update(b"\0")
    digest.update(str(mutation["anchor_context_sha256"]).encode())
    digest.update(b"\0")

    leaf = str(mutation["test"]).rsplit("::", 1)[-1]
    witness_contexts = [
        (Path(path), context)
        for path, context in witness_context_index(str(package_root)).get(leaf, ())
    ]
    if not witness_contexts:
        # Macro-generated or otherwise non-literal witnesses keep the previous
        # conservative package scope instead of receiving an unsafe cache hit.
        witness_contexts = [
            (path, path.read_bytes())
            for path in package_root.rglob("*.rs")
            if "target" not in path.relative_to(package_root).parts
        ]
    inputs = [package_root / "Cargo.toml"]
    literal_include = re.compile(rb'\binclude_(?:str|bytes)!\s*\(\s*"([^"\\\r\n]+)"\s*\)')
    for path, context in sorted(witness_contexts, key=lambda item: item[0]):
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(context)
        digest.update(b"\0")
        # Assembly/comparator data included by a literal witness must invalidate
        # its evidence even if the Rust body and mutation anchor are unchanged.
        for match in literal_include.finditer(context):
            included = (path.parent / match.group(1).decode("utf-8")).resolve()
            if not included.is_relative_to(root.resolve()):
                raise ValueError(f"witness include escapes repository: {included}")
            inputs.append(included)

    for name in ("Cargo.toml", ".cargo/config.toml", "rust-toolchain.toml"):
        path = root / name
        if path.is_file():
            inputs.append(path)
    if whole_lock:
        if (root / "Cargo.lock").is_file():
            inputs.append(root / "Cargo.lock")
    else:
        digest.update(b"lock-closure\0")
        digest.update(lock_closure_digest(str(root), str(mutation["package"])).encode())
        digest.update(b"\0")
    digest.update(kill_semantics_digest().encode())
    digest.update(b"\0")
    for path in sorted(set(inputs)):
        relative = path.relative_to(root)
        digest.update(relative.as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def reusable_mutation_outcomes(
    root: Path,
    mutations: list[dict[str, str | int]],
    summary_path: Path,
    registry_sha256: str,
) -> tuple[list[dict[str, str | int]], list[dict[str, str | int]]]:
    """Split current rows into reusable kills and rows that must execute."""
    if os.environ.get("RUSTOS_IMPLEMENTATION_MUTATION_CACHE", "on") == "off":
        for mutation in mutations:
            mutation["cache_key"] = mutation_cache_key(root, mutation)
        return [], mutations
    try:
        previous_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        previous_summary = {}
    previous = {
        str(entry.get("id")): entry
        for entry in previous_summary.get("mutations", [])
        if isinstance(entry, dict) and entry.get("status") == "killed"
    }
    # Kills checkpointed by an interrupted run. Each line carries its own exact
    # cache key, so it is reused under the same exact-key rule as the summary.
    for entry in read_checkpoint(checkpoint_path(summary_path)):
        previous[str(entry.get("id"))] = {
            key: value for key, value in entry.items() if key != "cache_reused"
        }
    reused: list[dict[str, str | int]] = []
    pending: list[dict[str, str | int]] = []
    for mutation in mutations:
        cache_key = mutation_cache_key(root, mutation)
        old = previous.get(str(mutation["id"]))
        exact = old is not None and old.get("cache_key") == cache_key
        if exact:
            reused.append({
                **mutation,
                "status": "killed",
                "cache_key": cache_key,
                "cache_reused": True,
                "resolved_witness": old.get("resolved_witness", mutation["test"]),
            })
        else:
            mutation["cache_key"] = cache_key
            pending.append(mutation)
    return reused, pending


def checkpoint_path(summary_path: Path) -> Path:
    return summary_path.with_name(summary_path.stem + ".partial.jsonl")


def read_checkpoint(path: Path) -> list[dict[str, str | int]]:
    entries = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return entries
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue  # a torn final line from an interrupted append
        if isinstance(entry, dict) and entry.get("status") == "killed" and entry.get("cache_key"):
            entries.append(entry)
    return entries


class Checkpoint:
    """Append each exact-key kill as it lands so an interrupted lane resumes."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()

    def record(self, outcome: dict[str, str | int]) -> None:
        if self.path is None or outcome.get("status") != "killed":
            return
        line = json.dumps(
            {key: value for key, value in outcome.items() if key != "detail"},
            sort_keys=True,
        )
        with self._lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")


CHECKPOINT = Checkpoint(None)


@dataclass(frozen=True)
class WitnessBaseline:
    """One pristine-tree precondition shared by every mutant of a witness."""

    witness: str | None
    listing: str
    listing_elapsed_ms: int
    baseline: str
    baseline_elapsed_ms: int
    established_by: str
    error: str | None


class PristineBaselines:
    """Establish each shard's unmutated-tree facts once instead of per mutant.

    The witness listing depends only on the package/feature/target selection,
    and the baseline depends only on that selection plus the registered test
    name. Both are properties of the pristine checkout, whose exact bytes are
    sealed by `source_sha256` and restored after every mutant. Proving them
    once per witness therefore proves exactly what proving them once per
    mutation did, over exactly the same bytes - but it removes two of the three
    Cargo rebuilds each mutation used to pay, because the tree no longer has to
    travel mutant -> pristine -> mutant. Establishing them all before the first
    mutant runs is what keeps that promise: the whole priming phase sees one
    unmutated tree, so each package compiles once for every witness it owns.
    """

    def __init__(
        self,
        checkout: Path,
        target_dir: Path,
        artifact_dir: Path,
        originals: dict[str, str],
    ) -> None:
        self.checkout = checkout
        self.target_dir = target_dir
        self.artifact_dir = artifact_dir
        self.originals = originals
        self._listings: dict[tuple[str, str, str], tuple[int, str, int]] = {}
        self._witnesses: dict[tuple[str, str, str, str], WitnessBaseline] = {}
        # Rows sharing a witness may register different budgets. The shared
        # listing and baseline are preconditions, not kill claims, so they get
        # the most generous budget any member grants - otherwise the shortest
        # row could time out the precondition its longer sibling paid for. Each
        # mutant still runs under its own registered `max_ms`.
        self._budgets: dict[tuple[str, ...], int] = {}

    def restore(self) -> None:
        """Return every registered source to its sealed original bytes.

        The rewrite is unconditional even when the bytes already match, and
        that is load-bearing rather than lazy. `CARGO_TARGET_DIR` outlives the
        lane, and `rsync -a` gives the fresh checkout the live tree's mtimes -
        which are older than the artifacts a previous run left behind for the
        very same paths, and the last thing that run compiled for a mutated
        source was the mutant. Touching every registered source here makes the
        priming build strictly newer than anything a previous run cached, so a
        baseline can never be adjudicated against a stale mutant binary.
        """
        for relative, original in self.originals.items():
            (self.checkout / relative).write_text(original, encoding="utf-8")

    def establish(self, mutations: list[dict[str, str | int]]) -> None:
        for mutation in mutations:
            for key in (build_key(mutation), self._witness_key(mutation)):
                budget = int(mutation["max_ms"])
                self._budgets[key] = max(self._budgets.get(key, 0), budget)
        self.restore()
        for mutation in mutations:
            self._establish_one(mutation)

    @staticmethod
    def _witness_key(mutation: dict[str, str | int]) -> tuple[str, ...]:
        return (*build_key(mutation), str(mutation["test"]))

    def _budgeted(
        self,
        mutation: dict[str, str | int],
        key: tuple[str, ...],
    ) -> dict[str, str | int]:
        budget = max(self._budgets.get(key, 0), int(mutation["max_ms"]))
        return {**mutation, "max_ms": budget}

    def for_mutation(self, mutation: dict[str, str | int]) -> WitnessBaseline:
        key = self._witness_key(mutation)
        established = self._witnesses.get(key)
        if established is None:
            # A lookup that was not primed can only be reached with the tree in
            # an unknown state, so restore before measuring the pristine facts.
            self.restore()
            established = self._establish_one(mutation)
        return established

    def _listing(self, mutation: dict[str, str | int]) -> tuple[int, str, int]:
        key = build_key(mutation)
        cached = self._listings.get(key)
        if cached is None:
            listing, elapsed_ms = list_cargo_tests(
                self.checkout, self.target_dir, self._budgeted(mutation, key)
            )
            cached = (listing.returncode, listing.stdout, elapsed_ms)
            self._listings[key] = cached
        return cached

    def _establish_one(self, mutation: dict[str, str | int]) -> WitnessBaseline:
        key = self._witness_key(mutation)
        if (established := self._witnesses.get(key)) is not None:
            return established
        identity = str(mutation["id"])
        returncode, listing, listing_ms = self._listing(mutation)
        if returncode != 0:
            established = WitnessBaseline(
                witness=None,
                listing=listing,
                listing_elapsed_ms=listing_ms,
                baseline="",
                baseline_elapsed_ms=0,
                established_by=identity,
                error="could not list the registered witness",
            )
            self._witnesses[key] = established
            return established
        witness, resolution_error = resolve_listed_witness(
            listing, str(mutation["test"])
        )
        if resolution_error is not None or witness is None:
            established = WitnessBaseline(
                witness=None,
                listing=listing,
                listing_elapsed_ms=listing_ms,
                baseline="",
                baseline_elapsed_ms=0,
                established_by=identity,
                error=resolution_error,
            )
            self._witnesses[key] = established
            return established
        baseline, baseline_ms = run_exact_witness(
            self.checkout, self.target_dir, self._budgeted(mutation, key), witness
        )
        error = None
        if (
            baseline.returncode != 0
            or not exact_witness_executed(baseline.stdout, witness)
            or not re.search(r"test result: ok\. 1 passed;", baseline.stdout)
        ):
            error = "baseline did not execute exactly the registered witness"
        established = WitnessBaseline(
            witness=witness,
            listing=listing,
            listing_elapsed_ms=listing_ms,
            baseline=baseline.stdout,
            baseline_elapsed_ms=baseline_ms,
            established_by=identity,
            error=error,
        )
        self._witnesses[key] = established
        return established


def evaluate_mutation(
    baselines: PristineBaselines,
    mutation: dict[str, str | int],
) -> dict[str, str | int]:
    """Run one mutant against the pristine-tree witness already proven for it."""
    identity = str(mutation["id"])
    artifact_dir = baselines.artifact_dir
    established = baselines.for_mutation(mutation)
    (artifact_dir / f"{identity}-witness-list.log").write_text(
        f"rustos: registered-witness={mutation['test']}\n"
        f"rustos: pristine-listing established-by={established.established_by}\n"
        + established.listing,
        encoding="utf-8",
    )
    (artifact_dir / f"{identity}-baseline.log").write_text(
        f"rustos: pristine-baseline established-by={established.established_by}\n"
        + established.baseline,
        encoding="utf-8",
    )
    if established.error is not None or established.witness is None:
        return {
            **mutation,
            "status": "baseline-failed",
            "detail": established.error or "the registered witness was not established",
        }
    witness = established.witness

    source = baselines.checkout / str(mutation["source"])
    original = baselines.originals[str(mutation["source"])]
    mutated = replace_resolved_anchor(original, mutation)
    source.write_text(mutated, encoding="utf-8")
    mutant, mutant_ms = run_exact_witness(
        baselines.checkout, baselines.target_dir, mutation, witness
    )
    (artifact_dir / f"{identity}-mutant.log").write_text(mutant.stdout, encoding="utf-8")
    source.write_text(original, encoding="utf-8")
    # Some freestanding service profiles use panic=abort even in host tests, so
    # Cargo can terminate after `running N tests` without a libtest `FAILED`
    # footer. The resolved --exact filter and its execution seal distinguish a
    # witness kill from a compile-only failure or an unrelated filtered test.
    killed = mutation_was_killed(mutant.returncode, mutant.stdout, witness)
    if not killed:
        detail = (
            "implementation mutant survived"
            if mutant.returncode == 0
            else "mutant was invalid instead of killed by its witness"
        )
        return {**mutation, "status": "survived", "detail": detail}
    return {
        **mutation,
        "status": "killed",
        "resolved_witness": witness,
        "witness_listing_elapsed_ms": established.listing_elapsed_ms,
        "baseline_elapsed_ms": established.baseline_elapsed_ms,
        "mutant_elapsed_ms": mutant_ms,
    }


# A shard's own `CARGO_TARGET_DIR` measured ~1.5 GiB warm with line-tables (less
# with debug=0), and one rustc+lld shard fits well under 2 GiB resident set.
SHARD_DISK_BUDGET_BYTES = 2 * 1024 * 1024 * 1024
SHARD_MEMORY_BUDGET_BYTES = 2 * 1024 * 1024 * 1024

# Empirical per-mutant rebuild/link weights (ms) used for LPT shard balancing so
# fast crates do not finish early and leave slow kernel-ps shards under-utilized.
_PACKAGE_UNIT_WEIGHT_MS = {
    "kernel-ps": 5_000,
    "kernel-ipc-runtime": 3_900,
    "kernel-compat": 2_800,
}


def partition_shard_buckets(
    ordered: list[dict[str, str | int]], shards: int
) -> list[list[dict[str, str | int]]]:
    """Distribute whole-file mutation groups across shards by weighted LPT cost."""
    buckets: list[list[dict[str, str | int]]] = [[] for _ in range(shards)]
    by_source: dict[str, list[dict[str, str | int]]] = {}
    for mutation in ordered:
        by_source.setdefault(str(mutation["source"]), []).append(mutation)

    def group_cost(group: list[dict[str, str | int]]) -> int:
        return sum(_PACKAGE_UNIT_WEIGHT_MS.get(str(m["package"]), 1_000) for m in group)

    loads = [0] * shards
    for group in sorted(by_source.values(), key=lambda g: (group_cost(g), len(g)), reverse=True):
        lightest = min(range(shards), key=lambda i: (loads[i], i))
        buckets[lightest].extend(group)
        loads[lightest] += group_cost(group)
    return buckets


def available_memory_bytes() -> int:
    """Memory a new shard can actually use, page cache included.

    `SC_AVPHYS_PAGES` counts only never-used pages, so on a workstation whose
    RAM is mostly reclaimable file cache it reported ~3 GiB free of ~22 GiB
    available and pinned the lane to a single shard. `MemAvailable` is the
    kernel's own estimate of what can be allocated without swapping.
    """
    try:
        with open("/proc/meminfo", encoding="ascii") as meminfo:
            for line in meminfo:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    try:
        return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        return 4 * SHARD_MEMORY_BUDGET_BYTES


def shard_count(mutation_count: int, artifact_dir: Path) -> int:
    """How many checkouts to run concurrently.

    Each shard needs its own checkout and its own `CARGO_TARGET_DIR`, because a
    mutation rewrites source in place and cargo serializes on a target lock.
    That makes a shard expensive in disk, and the first attempt at four shards
    filled the device mid-run - which is strictly worse than running
    sequentially, because it fails the lane and leaves the target trees behind.
    So free space decides, and the default is one shard on a full disk.
    """
    override = os.environ.get("RUSTOS_MUTATION_SHARDS")
    if override:
        return max(1, min(int(override), mutation_count))
    try:
        free = shutil.disk_usage(artifact_dir).free
    except OSError:
        return 1
    affordable = 1 + int(free // SHARD_DISK_BUDGET_BYTES)
    # One kernel-crate rustc/link per shard; keep that resident set in RAM.
    memory = max(1, int(available_memory_bytes() // SHARD_MEMORY_BUDGET_BYTES))
    return max(1, min(8, (os.cpu_count() or 1) // 2, mutation_count, affordable, memory))


def run_bucket_mutations(
    checkout: Path,
    target_dir: Path,
    artifact_dir: Path,
    mutations: list[dict[str, str | int]],
    originals: dict[str, str],
) -> list[dict[str, str | int]]:
    """Prove one shard's pristine preconditions, then run only its mutants."""
    ordered = sorted(
        mutations, key=lambda entry: (*build_key(entry), str(entry["source"]))
    )
    baselines = PristineBaselines(checkout, target_dir, artifact_dir, originals)
    baselines.establish(ordered)
    outcomes = []
    for mutation in ordered:
        outcome = evaluate_mutation(baselines, mutation)
        CHECKPOINT.record(outcome)
        outcomes.append(outcome)
    return outcomes


def run_shards(
    checkout: Path,
    target_dir: Path,
    artifact_dir: Path,
    mutations: list[dict[str, str | int]],
    originals: dict[str, str],
    temp: str,
) -> list[dict[str, str | int]]:
    # Keep every mutation of one source file in the same shard and adjacent to
    # its neighbours: cargo then rebuilds one crate incrementally instead of
    # alternating between crates on every run.
    ordered = sorted(
        mutations, key=lambda entry: (*build_key(entry), str(entry["source"]))
    )
    shards = shard_count(len(ordered), artifact_dir)
    if shards == 1:
        return run_bucket_mutations(
            checkout, target_dir, artifact_dir, ordered, originals
        )

    buckets = partition_shard_buckets(ordered, shards)

    def run_bucket(index: int) -> list[dict[str, str | int]]:
        bucket = buckets[index]
        if not bucket:
            return []
        if index == 0:
            shard_checkout, shard_target = checkout, target_dir
        else:
            shard_checkout = Path(temp) / f"checkout-{index}"
            prepare_checkout(checkout, shard_checkout)
            shard_target = artifact_dir / f"target-{index}"
        try:
            return run_bucket_mutations(
                shard_checkout, shard_target, artifact_dir, bucket, originals
            )
        finally:
            # Incremental sessions are valuable inside one bucket's retries,
            # but retaining them across shards turns a 6.5 GiB cache into 50+ GiB.
            shutil.rmtree(shard_target / "debug" / "incremental", ignore_errors=True)
            if index > 0 and os.environ.get("RUSTOS_KEEP_MUTATION_SHARDS") != "1":
                shutil.rmtree(shard_target, ignore_errors=True)

    outcomes: list[dict[str, str | int]] = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=shards) as pool:
            for bucket_outcomes in pool.map(run_bucket, range(shards)):
                outcomes.extend(bucket_outcomes)
    finally:
        for stale_shard in artifact_dir.glob("target-*"):
            if stale_shard.is_dir():
                shutil.rmtree(stale_shard, ignore_errors=True)
    return outcomes


def changed_files(root: Path, base: str | None = None) -> set[str]:
    """Repository-relative paths changed against ``base`` (default HEAD) plus untracked."""
    changed = subprocess.check_output(
        ["git", "diff", "--name-only", base or "HEAD", "--"], cwd=root, text=True
    ).splitlines()
    changed += subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard"], cwd=root, text=True
    ).splitlines()
    return {path for path in changed if path}


def changed_mutation_ids(root: Path, base: str | None = None) -> set[str]:
    """Mutation IDs whose registry row was added or modified against ``base``."""
    diff = subprocess.check_output(
        ["git", "diff", "-U0", base or "HEAD", "--", "formal/implementation-mutations.tsv"],
        cwd=root,
        text=True,
    )
    ids: set[str] = set()
    for line in diff.splitlines():
        if not line.startswith("+") or line.startswith("+++") or line.startswith("+#"):
            continue
        identity = line[1:].split("\t", 1)[0].strip()
        if identity:
            ids.add(identity)
    return ids


def changed_packages(root: Path, base: str | None = None) -> set[str]:
    """Cargo packages owning a file changed against ``base`` (default HEAD).

    Uncommitted and untracked files count. A path with no ancestor manifest
    (docs, formal registries) selects no package; the nightly profile is what
    re-audits everything those could influence.
    """
    names: set[str] = set()
    for relative in changed_files(root, base):
        current = (root / relative).parent
        while current != root and root in current.parents:
            manifest = current / "Cargo.toml"
            if manifest.is_file():
                try:
                    name = tomllib.loads(manifest.read_text(encoding="utf-8")).get(
                        "package", {}
                    ).get("name")
                except tomllib.TOMLDecodeError:
                    name = None
                if isinstance(name, str):
                    names.add(name)
                    break
            current = current.parent
    return names


def _package_root_for(root: Path, raw_source: str) -> Path:
    current = (root / raw_source).parent
    while current != root and not (current / "Cargo.toml").is_file():
        current = current.parent
    return current


def _mutation_matches_touched_files(
    root: Path,
    mutation: dict[str, str | int],
    touched_files: set[str],
    touched_ids: set[str],
) -> bool:
    if str(mutation["id"]) in touched_ids or str(mutation["source"]) in touched_files:
        return True
    package_root = _package_root_for(root, str(mutation["source"]))
    if package_root == root:
        return False
    leaf = str(mutation["test"]).rsplit("::", 1)[-1]
    for path_raw, _ in witness_context_index(str(package_root)).get(leaf, ()):
        rel = Path(path_raw).relative_to(root).as_posix()
        if rel in touched_files:
            return True
    return False


def select_for_profile(
    root: Path,
    mutations: list[dict[str, str | int]],
    profile: str,
    touched_files: set[str],
    touched_ids: set[str] = frozenset(),  # type: ignore[assignment]
) -> tuple[list[dict[str, str | int]], list[dict[str, str | int]]]:
    """Return (rows to execute, rows deferred to nightly because inputs are untouched)."""
    if profile not in PROFILES:
        raise SystemExit(f"unknown mutation profile {profile!r}")
    if profile == "nightly":
        return list(mutations), []
    selected: list[dict[str, str | int]] = []
    skipped: list[dict[str, str | int]] = []
    for mutation in mutations:
        if _mutation_matches_touched_files(root, mutation, touched_files, set(touched_ids)):
            selected.append(mutation)
        else:
            skipped.append(mutation)
    return selected, skipped


def partition_outcomes(
    outcomes: list[dict[str, str | int]], profile: str
) -> tuple[list[dict[str, str | int]], list[dict[str, str | int]]]:
    """Split non-killed outcomes into (gate failures, warnings).

    Only a ``survived`` medium/low mutant under the ``pr`` profile is a
    warning. Everything else that was not killed fails the gate.
    """
    failures: list[dict[str, str | int]] = []
    warnings: list[dict[str, str | int]] = []
    for outcome in outcomes:
        if outcome.get("status") == "killed":
            continue
        advisory_survivor = (
            outcome.get("severity") in ADVISORY_SEVERITIES
            and outcome.get("status") == "survived"
        )
        (warnings if advisory_survivor and profile == "pr" else failures).append(outcome)
    return failures, warnings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Kill registered implementation mutants with their exact witnesses."
    )
    parser.add_argument(
        "--only",
        action="append",
        default=[],
        metavar="ID",
        help="run one registered mutation; repeat for a focused change set",
    )
    parser.add_argument(
        "--profile",
        choices=PROFILES,
        default="nightly",
        help=(
            "nightly (default): execute every row, any survivor fails; pr: execute "
            "rows whose mutated source, witness file, or registry entry changed "
            "(blocking critical/high, warning medium/low); nightly audits all rows"
        ),
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate registry anchors and duplicate semantics without running Cargo",
    )
    args = parser.parse_args()
    if args.check and args.only:
        parser.error("--check validates the complete registry and cannot be combined with --only")
    root = Path(
        subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"], text=True
        ).strip()
    )
    mutations = read_registry(root, [] if args.check else None)
    if args.check:
        print(f"implementation mutation preflight passed count={len(mutations)}")
        return 0
    focused_ids = set(args.only)
    if focused_ids:
        known_ids = {str(mutation["id"]) for mutation in mutations}
        unknown_ids = focused_ids - known_ids
        if unknown_ids:
            raise SystemExit(
                "unknown implementation mutation ids: " + ", ".join(sorted(unknown_ids))
            )
        mutations = [
            mutation
            for mutation in mutations
            if str(mutation["id"]) in focused_ids
        ]
    base_rev = os.environ.get("RUSTOS_MUTATION_CHANGED_BASE")
    touched_files = (
        changed_files(root, base_rev)
        if args.profile == "pr" and not focused_ids
        else set()
    )
    touched_ids = (
        changed_mutation_ids(root, base_rev)
        if args.profile == "pr" and not focused_ids
        else set()
    )
    if focused_ids:
        # A focused run executes exactly what was asked for, whatever its severity.
        skipped: list[dict[str, str | int]] = []
    else:
        mutations, skipped = select_for_profile(
            root, mutations, args.profile, touched_files, touched_ids
        )
    artifact_dir = root / "build/formal/implementation-mutations"
    artifact_dir.mkdir(parents=True, exist_ok=True)
    target_dir = artifact_dir / "target"

    registry = root / "formal/implementation-mutations.tsv"
    registry_sha256 = hashlib.sha256(registry.read_bytes()).hexdigest()
    summary_name = "focused-summary.json" if focused_ids else "summary.json"
    summary_path = artifact_dir / summary_name
    reused, pending = reusable_mutation_outcomes(
        root, mutations, summary_path, registry_sha256
    )
    outcomes = list(reused)
    if pending and os.environ.get("RUSTOS_IMPLEMENTATION_MUTATION_CACHE", "on") != "off":
        CHECKPOINT.path = checkpoint_path(summary_path)
    if pending:
        with tempfile.TemporaryDirectory(prefix="rustos-implementation-mutations-") as temp:
            checkout = Path(temp) / "checkout"
            prepare_checkout(root, checkout)
            originals = {
                str(mutation["source"]): (
                    checkout / str(mutation["source"])
                ).read_text(encoding="utf-8")
                for mutation in pending
            }
            for mutation in pending:
                source_name = str(mutation["source"])
                original = originals[source_name]
                if hashlib.sha256(original.encode("utf-8")).hexdigest() != mutation[
                    "source_sha256"
                ]:
                    raise SystemExit(
                        f"{mutation['id']}: source changed after mutation preflight; rerun the lane"
                    )
            executed = run_shards(
                checkout, target_dir, artifact_dir, pending, originals, temp
            )
            outcomes.extend(
                {**outcome, "cache_reused": False}
                for outcome in executed
            )
    outcomes.sort(key=lambda outcome: str(outcome["id"]))

    failures, warnings = partition_outcomes(outcomes, args.profile)
    for outcome in warnings:
        print(
            f"WARNING implementation mutation survivor ({outcome['severity']}): "
            f"{outcome['id']}: {outcome['detail']}",
            file=sys.stderr,
        )
    if skipped:
        print(
            f"implementation mutations: {len(skipped)} rows not executed "
            f"under profile={args.profile} (untouched source/witness); nightly executes them",
            file=sys.stderr,
        )
    if failures:
        for outcome in failures:
            print(
                f"{outcome['id']}: {outcome['detail']}",
                file=sys.stderr,
            )
        # Report every survivor in one run. A registry this size is a survey of
        # what the witnesses actually cover, and stopping at the first gap
        # turns one pass into one finding.
        raise SystemExit(
            f"implementation mutations failed: {len(failures)} of {len(outcomes)}"
        )
    results = [
        {key: value for key, value in outcome.items() if key != "detail"}
        for outcome in outcomes
    ]
    killed = [entry for entry in results if entry.get("status") == "killed"]
    blocking = [entry for entry in results if entry["severity"] in BLOCKING_SEVERITIES]

    summary = {
        "schema": "rustos-implementation-mutation-evidence-v1",
        "status": "passed",
        "registry_sha256": registry_sha256,
        "mutation_count": len(results),
        "kill_count": len(killed),
        "kill_ratio": len(killed) / len(results) if results else 1.0,
        "blocking_kill_ratio": 1.0,
        "profile": args.profile,
        "blocking_count": len(blocking),
        "advisory": {
            "executed": len(results) - len(blocking),
            "survivors": sorted(str(entry["id"]) for entry in warnings),
            "not_executed": sorted(str(entry["id"]) for entry in skipped),
        },
        "mutations": results,
        "scope": "focused" if focused_ids else "complete",
        "cache": {
            "reused": len(reused),
            "executed": len(pending),
            "approximation": "ast-selector-and-exact-witness-body-literal-includes-dependency-closure-kill-semantics-v6",
        },
    }
    summary_path.write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    checkpoint_path(summary_path).unlink(missing_ok=True)
    scope = "focused" if focused_ids else "complete"
    print(
        f"implementation mutations passed scope={scope} profile={args.profile} "
        f"killed={len(killed)}/{len(results)} warnings={len(warnings)} "
        f"skipped={len(skipped)} "
        f"reused={len(reused)} executed={len(pending)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
