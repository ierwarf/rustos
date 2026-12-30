#!/usr/bin/env python3
"""Static audit: forbid known sleepable/blocking calls while holding raw Ring 0 spinlocks.

This complements runtime `lockdep` by catching `TrackedSpinLock` / `spin::Mutex`
guards whose live lexical scope calls into sleepable locks (`SleepLock`,
`ProcessStateLock`, `KernelWaitLock` / `mmio::*`, `MemfdReconcileLock`), blocking
IPC, or scheduler yields — even on code paths a default `kvm-smoke` does not boot.

Usage:
    python3 formal/check-kernel-lock-nesting.py
    python3 formal/check-kernel-lock-nesting.py --self-test
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
KERNEL_DIR = ROOT / "kernel"

SLEEPABLE_CALL_RE = re.compile(
    r"\b(?:"
    r"with_current_user_process_state(?:_mut)?|"
    r"with_process_state_by_generation(?:_mut)?|"
    r"with_process_state_mut|"
    r"with_process_state|"
    r"reconcile_memfd_mappings|"
    r"mmio::(?:map_\w+|unmap)|"
    r"install_doorbell|"
    r"ipc_ops::call_\w+|"
    r"call_win32_compat\w*|"
    r"with_devmgrd_publication|"
    r"commit_block_current_task\w*|"
    r"yield_now|"
    r"cond_resched|"
    r"(?:memfd|handle)\.(?:write_at|truncate)"
    r")\s*\("
)

# Explicit heap allocation/formatting calls forbidden under raw Ring 0 spinlocks.
RAW_ALLOC_RE = re.compile(
    r"\b(?:"
    r"alloc::format!|"
    r"format!|"
    r"Arc::new|"
    r"Box::new|"
    r"Vec::with_capacity|"
    r"String::from|"
    r"String::with_capacity|"
    r"to_vec|"
    r"to_string|"
    r"to_owned"
    r")\s*\("
)

# Statement-end temporary drop trap: `let _ = LOCK.lock()....pop_front();` drops
# the returned value BEFORE the temporary `MutexGuard` is released!
INLINE_LOCK_DISCARD_DROP_RE = re.compile(
    r"\blet\s+_\s*=\s*(?P<expr>[^;{}]+?)\.lock\s*\(\s*\)\s*\."
    r"[^;{}]*\b(?:pop_front|pop_back|pop|remove|take|clear)\s*\("
)

# Known non-raw (sleepable) lock type declarations in kernel/.
SLEEPABLE_DECL_RE = re.compile(
    r"(?:static\s+(?P<static_name>[A-Z0-9_]+)|(?P<field_name>[a-z_][a-z0-9_]*))\s*:\s*"
    r"[^=;]*\b(?:SleepLock|ProcessStateLock|MemfdReconcileLock|KernelWaitLock)\b"
)

# Tracked raw spinlock guard binding: `let [mut] guard = expr.lock();`
LOCK_BIND_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(?P<guard>[a-z_][a-z0-9_]*)\s*=\s*(?P<expr>[^;{}]+?)\.lock\s*\(\s*\)\s*;"
)

# Explicit early release: `drop(guard);` or `drop(guard.take());`
DROP_RE = re.compile(r"\bdrop\s*\(\s*(?P<guard>[a-z_][a-z0-9_]*)(?:\.take\(\))?\s*\)")

# Files that are exclusively host-test harnesses or internal waiter/scheduler primitives.
SKIP_PATH_PARTS = {"tests", "target"}
SKIP_FILES = {
    "kernel/ps/src/multitask/process_state_lock.rs",
    "kernel/io-manager/src/sync.rs",
    "kernel/nucleus-core/src/util/lockdep.rs",
    "kernel/nucleus-core/src/util/lockdep/tests.rs",
}

# Verified non-violations where the lock name is a sleepable lock in another module
# or where the `.lock()` is on a `TmpDirCursorGate` (which is itself sleepable).
KNOWN_SLEEPABLE_TYPES = {
    "TmpDirCursorGate",
}

# Verified cross-file sleepable fields/statics: `(rel_path_suffix, expr_ident)`.
KNOWN_SLEEPABLE_LOCK_EXPRS = {
    ("kernel/ps/src/user/memfd.rs", "reconcile_lock"),
    ("kernel/compat/src/user/syscall/linux/app_buffer_broker_ops.rs", "STATE"),
    ("kernel/compat/src/user/syscall/linux/kernel_vfs/tmpfs.rs", "state"),
    ("kernel/compat/src/user/syscall/linux/kernel_vfs/dir_cursor.rs", "self"),
    ("kernel/compat/src/user/syscall/linux/kernel_vfs/dir_cursor.rs", "cursor"),
    ("kernel/io-manager/src/driver/mmio.rs", "MMIO_REGISTRY"),
    ("kernel/io-manager/src/io/tty.rs", "TTY"),
    ("kernel/io-manager/src/io/console.rs", "CONSOLE"),
    ("kernel/io-manager/src/io/gui/backend.rs", "DISPLAY_BACKEND"),
    ("kernel/io-manager/src/io/dvm_network.rs", "STATE"),
    ("kernel/io-manager/src/io/dvm_network.rs", "TRANSPORT_LEASE"),
    ("kernel/io-manager/src/io/dvm_block.rs", "STATE"),
}


def strip_comments_and_strings(src: str) -> str:
    """Replace Rust comments and string/char literals with spaces, preserving newlines."""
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
        elif ch == "r" and nxt in ('"', "#"):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                out.append(" " * (j - i + 1))
                i = j + 1
                closing = '"' + ("#" * hashes)
                while i < n:
                    if src.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
                continue
            out.append(ch)
            i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("\n" if src[i + 1] == "\n" else "  ")
                    i += 2
                elif src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
        elif ch == "'" and i + 2 < n and (src[i + 1] == "\\" or src[i + 2] == "'"):
            # Character literal (not a lifetime).
            out.append(" ")
            i += 1
            if src[i] == "\\":
                out.append(" ")
                i += 1
            while i < n and src[i] != "'" and src[i] != "\n":
                out.append(" ")
                i += 1
            if i < n and src[i] == "'":
                out.append(" ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def is_sleepable_lock_expr(rel_path: str, expr: str, sleepable_names: set[str]) -> bool:
    ident = expr.strip().split(".")[-1].lstrip("&*").strip()
    if ident in sleepable_names:
        return True
    if (rel_path, ident) in KNOWN_SLEEPABLE_LOCK_EXPRS:
        return True
    if expr.strip().startswith("self") and (rel_path, "self") in KNOWN_SLEEPABLE_LOCK_EXPRS:
        return True
    return False


def scan_source(rel_path: str, raw_src: str) -> list[str]:
    clean = strip_comments_and_strings(raw_src)
    # Strip trailing `#[cfg(test)] mod tests { ... }` blocks to avoid test hooks.
    test_mod_match = re.search(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", clean)
    if test_mod_match:
        clean = clean[: test_mod_match.start()]

    sleepable_names = set()
    for m in SLEEPABLE_DECL_RE.finditer(clean):
        name = m.group("static_name") or m.group("field_name")
        if name:
            sleepable_names.add(name)

    findings: list[str] = []
    # Active raw guards: list of (guard_name, brace_depth, bind_line)
    active_guards: list[tuple[str, int, int]] = []
    depth = 0
    lines = clean.splitlines()
    for line_no, line in enumerate(lines, 1):
        # Track brace depth changes on lines before checking/retiring guards.
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
                active_guards = [g for g in active_guards if g[1] <= depth]

        # Check explicit drops.
        for dm in DROP_RE.finditer(line):
            gname = dm.group("guard")
            active_guards = [g for g in active_guards if g[0] != gname]

        # Check sleepable calls and heap allocations while any raw guard is live.
        if active_guards:
            gname, _, gline = active_guards[-1]
            # Skip `return Err(...)` lines that only construct a value.
            cm = SLEEPABLE_CALL_RE.search(line)
            if cm:
                # Allow `drop(g)` on same line before call.
                if not re.search(rf"\bdrop\s*\(\s*{re.escape(gname)}\s*\).*{re.escape(cm.group(0))}", line):
                    findings.append(
                        f"{rel_path}:{line_no}: sleepable call `{cm.group(0).strip()}` "
                        f"while raw guard `{gname}` (from line {gline}) is live"
                    )
            am = RAW_ALLOC_RE.search(line)
            if am:
                if not re.search(rf"\bdrop\s*\(\s*{re.escape(gname)}\s*\).*{re.escape(am.group(0))}", line):
                    findings.append(
                        f"{rel_path}:{line_no}: heap allocation `{am.group(0).strip()}` "
                        f"while raw guard `{gname}` (from line {gline}) is live"
                    )

        # Check statement-end drop-order trap on inline raw `.lock().remove/pop(...)`.
        dm_inline = INLINE_LOCK_DISCARD_DROP_RE.search(line)
        if dm_inline and not is_sleepable_lock_expr(rel_path, dm_inline.group("expr"), sleepable_names):
            findings.append(
                f"{rel_path}:{line_no}: `let _ = <raw_lock>.lock().pop/remove(...)` "
                f"drops the popped value while the temporary lock guard is still held; "
                f"bind to a local and drop after the statement"
            )

        # Check new raw lock bindings.
        for lm in LOCK_BIND_RE.finditer(line):
            gname = lm.group("guard")
            expr = lm.group("expr").strip()
            if gname == "_":
                continue
            if not is_sleepable_lock_expr(rel_path, expr, sleepable_names):
                active_guards.append((gname, depth, line_no))

        # Simple return clears guards inside single-exit branch scopes when on its own line.
        if re.match(r"^\s*return\b[^;]*;\s*$", line) and depth <= 2:
            active_guards.clear()

    return findings


def self_test() -> int:
    bad = """
    static STATE: TrackedSpinLock<u32, 1> = TrackedSpinLock::new(0);
    fn bad_fn() {
        let _guard = STATE.lock();
        let _ = crate::driver::mmio::map_shared_write_back(0, 4096);
    }
    """
    good_sleep = """
    static STATE: SleepLock<u32, 1> = SleepLock::new(0);
    fn good_sleep_fn() {
        let _guard = STATE.lock();
        with_current_user_process_state_mut(|_, _, _| {});
    }
    """
    good_dropped = """
    static STATE: TrackedSpinLock<u32, 1> = TrackedSpinLock::new(0);
    fn good_drop_fn() {
        let guard = STATE.lock();
        let val = *guard;
        drop(guard);
        let _ = crate::driver::mmio::map_shared_write_back(val as u64, 4096);
    }
    """
    bad_alloc = """
    static STATE: TrackedSpinLock<u32, 1> = TrackedSpinLock::new(0);
    fn bad_alloc_fn() {
        let _guard = STATE.lock();
        let _s = alloc::format!("x");
    }
    """
    bad_inline_drop = """
    static STATE: TrackedSpinLock<Vec<String>, 1> = TrackedSpinLock::new(Vec::new());
    fn bad_inline_drop_fn() {
        let _ = STATE.lock().pop();
    }
    """
    assert scan_source("bad.rs", bad), "expected violation for raw lock -> mmio::map"
    assert scan_source("bad_alloc.rs", bad_alloc), "expected violation for raw lock -> alloc::format!"
    assert scan_source("bad_inline_drop.rs", bad_inline_drop), "expected violation for inline lock discard drop"
    assert not scan_source("good_sleep.rs", good_sleep), "SleepLock should be allowed"
    assert not scan_source("good_drop.rs", good_dropped), "dropped guard should be allowed"
    print("check-kernel-lock-nesting: self-test passed")
    return 0


def main() -> int:
    if "--self-test" in sys.argv[1:]:
        return self_test()
    if not KERNEL_DIR.is_dir():
        print(f"error: {KERNEL_DIR} not found", file=sys.stderr)
        return 2

    all_findings: list[str] = []
    files_scanned = 0
    for path in sorted(KERNEL_DIR.rglob("*.rs")):
        rel = path.relative_to(ROOT).as_posix()
        if rel in SKIP_FILES or path.name == "tests.rs":
            continue
        if any(part in SKIP_PATH_PARTS for part in path.parts):
            continue
        files_scanned += 1
        all_findings.extend(scan_source(rel, path.read_text(errors="ignore")))

    if all_findings:
        for item in all_findings:
            print(item, file=sys.stderr)
        print(
            f"check-kernel-lock-nesting: FAILED ({len(all_findings)} finding(s) across {files_scanned} files)",
            file=sys.stderr,
        )
        return 1
    print(f"check-kernel-lock-nesting: OK ({files_scanned} files scanned, 0 findings)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
