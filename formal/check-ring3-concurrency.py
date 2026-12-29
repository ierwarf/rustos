#!/usr/bin/env python3
"""Static audit for Ring 3 service concurrency invariants.

Prevents regressions back to raw `static mut`, ad-hoc `spin::Mutex`, or
hand-rolled `UnsafeCell` global wrappers (`RootdIpcCell`-style) in production
Ring 3 service code under `services/`. Use `rustos_svc_runtime::park_mutex::ParkMutex`
and `rustos_svc_runtime::static_storage::{OwnerSlot, ThreadStacks, SingleOwnerCell}`.

Usage:
    python3 formal/check-ring3-concurrency.py
    python3 formal/check-ring3-concurrency.py --self-test
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN_DIRS = (
    ROOT / "services",
    ROOT / "libs" / "rustos-svc-runtime" / "src",
    ROOT / "libs" / "storage-fat" / "src",
)

STATIC_MUT_RE = re.compile(r"\bstatic\s+mut\b")
SPIN_MUTEX_RE = re.compile(
    r"\bspin\s*::\s*(?:Mutex|MutexGuard|RwLock|RwLockReadGuard|RwLockWriteGuard)\b"
    r"|\buse\s+spin\s*::[^;]*\b(?:Mutex|RwLock)\b"
)
RAW_UNSAFE_CELL_STATIC_RE = re.compile(
    r"\bstatic\s+[A-Z0-9_]+\s*:[^=;]*\bUnsafeCell\b|\bstruct\s+[A-Za-z0-9_]*IpcCell\b"
)


def strip_comments_and_strings(src: str) -> str:
    """Replace comments and string/char literals with spaces, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                elif src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def scan_source(rel: str, text: str) -> list[str]:
    clean = strip_comments_and_strings(text)
    findings: list[str] = []
    for label, pattern in (
        ("static mut", STATIC_MUT_RE),
        ("spin::Mutex/RwLock", SPIN_MUTEX_RE),
        ("raw UnsafeCell static", RAW_UNSAFE_CELL_STATIC_RE),
    ):
        for match in pattern.finditer(clean):
            line = clean.count("\n", 0, match.start()) + 1
            findings.append(f"{rel}:{line}: forbidden {label} in Ring 3 service")
    return findings


def self_test() -> int:
    assert not scan_source("ok.rs", "// static mut X: u8 = 0;\nlet s = \"spin::Mutex\";\n")
    assert scan_source("bad1.rs", "static mut BUF: [u8; 4] = [0; 4];")
    assert scan_source("bad2.rs", "use spin::Mutex;\nstatic LOCK: Mutex<u8> = Mutex::new(0);")
    assert scan_source("bad2b.rs", "use spin::RwLock;\nstatic LOCK: RwLock<u8> = RwLock::new(0);")
    assert scan_source("bad3.rs", "static CELL: UnsafeCell<u8> = UnsafeCell::new(0);")
    assert scan_source("bad4.rs", "struct FooIpcCell<T>(UnsafeCell<T>);")
    print("check-ring3-concurrency self-test passed")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return self_test()
    findings: list[str] = []
    files = 0
    for scan_dir in SCAN_DIRS:
        if not scan_dir.is_dir():
            continue
        for path in sorted(scan_dir.rglob("*.rs")):
            if "target" in path.parts or "tests" in path.parts or path.name == "tests.rs":
                continue
            files += 1
            rel = path.relative_to(ROOT).as_posix()
            findings.extend(scan_source(rel, path.read_text(encoding="utf-8")))
    if findings:
        for item in findings:
            print(item, file=sys.stderr)
        print(
            f"check-ring3-concurrency: FAILED ({len(findings)} finding(s) across {files} files)",
            file=sys.stderr,
        )
        return 1
    print(f"check-ring3-concurrency: OK ({files} files scanned, 0 findings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
