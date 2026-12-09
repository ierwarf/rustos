#!/usr/bin/env python3
"""Prove that every binding-exempt path is not a verification input.

The verification-run binding hashes the source tree so a sealed result names the
exact tree it was produced from. `formal/binding-exempt-paths.txt` removes a few
prose documents from that hash. This checker is what keeps that sound: an exempt
path must exist, must be tracked, and must be mentioned by nothing under
`formal/` or `tools/`. The moment a document becomes an input -- parsed by a
checker, cited as evidence, or read by xtask -- this fails until the exemption is
withdrawn.
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from source_binding import binding_exempt_rules, is_binding_exempt, pattern_matches  # noqa: E402

ROOT = pathlib.Path(
    subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip()
)
EXEMPT_LIST = ROOT / "formal/binding-exempt-paths.txt"
SCANNED_ROOTS = ("formal", "tools")
DOC_LINTER_PATHS = frozenset(
    {
        "formal/check-rust-source-contracts.py",
        "tools/agent/check-doc-layout.py",
        "tools/xtask/src/abi_drift.rs",
    }
)


def raw_rules() -> list[str]:
    lines = EXEMPT_LIST.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def tracked_files() -> list[str]:
    output = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        text=True,
    )
    return sorted(entry for entry in output.split("\0") if entry)


def non_comment_lines(path: pathlib.Path, text: str) -> str:
    """Drop prose comments so owner-contract doc notes do not look like readers."""
    if path.suffix in {".py", ".sh", ".toml", ".tsv"}:
        lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        return "\n".join(lines)
    if path.suffix == ".rs":
        lines = [line for line in text.splitlines() if not line.lstrip().startswith("//")]
        return "\n".join(lines)
    return text


def main() -> int:
    errors: list[str] = []
    tracked = tracked_files()
    tracked_set = set(tracked)
    entries = raw_rules()
    rules = binding_exempt_rules(ROOT)
    if not rules:
        print("binding exemptions passed count=0")
        return 0
    if len(entries) != len(set(entries)):
        errors.append("binding-exempt-paths.txt contains a duplicate entry")

    for allow_exempt, pattern in rules:
        if not any(pattern_matches(pattern, rel) for rel in tracked):
            kind = "negation" if not allow_exempt else "exemption"
            errors.append(f"binding-exempt {kind} rule matches no tracked file: {pattern}")

    exempt = [rel for rel in tracked if is_binding_exempt(rel, rules)]
    for rel in exempt:
        if not rel.endswith(".md"):
            errors.append(f"binding-exempt path is not a markdown document: {rel}")

    haystack: list[tuple[str, str]] = []
    for scanned in SCANNED_ROOTS:
        for path in sorted((ROOT / scanned).rglob("*")):
            relative = path.relative_to(ROOT).as_posix()
            if (
                not path.is_file()
                or relative not in tracked_set
                or path == EXEMPT_LIST
                or relative in DOC_LINTER_PATHS
                or path.suffix in {".md", ".patch"}
            ):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            haystack.append((relative, non_comment_lines(path, text)))

    for rel in exempt:
        pattern = re.compile(rf"(?<![A-Za-z0-9_./-]){re.escape(rel)}(?![A-Za-z0-9_./-])")
        for scanner, text in haystack:
            if pattern.search(text):
                errors.append(
                    f"{scanner}: mentions binding-exempt path {rel}; it is a "
                    "verification input and must not be exempt from the binding"
                )

    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"binding exemptions passed count={len(exempt)} scanned={len(haystack)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
