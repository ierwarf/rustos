#!/usr/bin/env python3
"""Scan for store-buffering (Dekker) candidates in Rust sources.

A candidate is a function where an atomic write (store/swap/fetch_*/CAS) to
word A is followed within WINDOW lines by a read (load, or a CAS/RMW) of a
different word B, where at least one of the two accesses is weaker than SeqCst
and no SeqCst fence sits between them.  The candidate is ranked by whether the
mirrored pair (write B ... read A) occurs elsewhere: same function body
neighbourhood (same file), same crate, or anywhere in the scanned tree.  Only
mirrored pairs are real store-buffering shapes; unmirrored ones are listed last
and only with --all.  Words are identified by the last field/identifier before
the `.op(` call, so common names (`state`) over-match: every hit needs reading.

Also reports (a) comments that claim an atomic op "is a full barrier" /
"implies a fence" / "serializ..." near a non-SeqCst ordering, and (b) `fence(`
sites with the crate-level pairing.

Limits (read every hit; absence is not proof): a pair is only seen when both
accesses sit in one function within --window lines and name the word directly
(`x.field.op(`); pairs split across helpers, macros or accessor methods are
missed, `--all` is needed to see unmirrored halves (the old ProcessStateLock
unlock side only shows there), and locks/futex re-checks that make a pair safe
are not modelled: classify each hit by reading it.

Usage:
  tools/agent/scan-store-buffering.py [--root DIR ...] [--window N] [--limit N]
                                      [--all] [--section pairs|comments|fences]
No dependencies; output is bounded by --limit (default 60 lines per section).
Skips vendor/, target/, build/, formal/, test files and #[cfg(test)] tails.
"""
import argparse
import os
import re
import sys
from collections import defaultdict

SKIP_DIRS = {"vendor", "target", "build", "formal", ".git", "node_modules"}
OPS = r"(store|swap|fetch_[a-z_]+|compare_exchange_weak|compare_exchange|compare_and_swap|load|fetch_update)"
OP_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)?(?:\(\s*\)\s*)?\.\s*" + OPS + r"\s*\(")
ORD_RE = re.compile(r"\b(?:Ordering::)?(Relaxed|Acquire|Release|AcqRel|SeqCst)\b")
FN_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)")
CLAIM_RE = re.compile(
    r"full\s+(memory\s+)?barrier|implies?\s+a\s+(full\s+)?(memory\s+)?(fence|barrier)|acts?\s+as\s+a\s+(full\s+)?(memory\s+)?(fence|barrier)|"
    r"serializ|total\s+order|is\s+a\s+fence|(locked|lock-prefixed)\s+(instruction|rmw)|implicit(ly)?\s+(fence|barrier)",
    re.I,
)


def strip(text):
    """Return (code, comments) line lists: comments/strings blanked in code."""
    code, comm = [], []
    in_block = 0
    for line in text.split("\n"):
        out, com = [], []
        i, n = 0, len(line)
        in_str = False
        while i < n:
            ch = line[i]
            if in_block:
                if line.startswith("*/", i):
                    in_block -= 1
                    i += 2
                    continue
                if line.startswith("/*", i):
                    in_block += 1
                    i += 2
                    continue
                com.append(ch)
                i += 1
                continue
            if in_str:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                out.append(" ")
                i += 1
                continue
            if line.startswith("//", i):
                com.append(line[i:])
                break
            if line.startswith("/*", i):
                in_block += 1
                i += 2
                continue
            if ch == '"':
                in_str = True
                out.append(" ")
                i += 1
                continue
            out.append(ch)
            i += 1
        code.append("".join(out))
        comm.append("".join(com))
    return code, comm


def files(roots):
    for root in roots:
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in SKIP_DIRS]
            for fn in fns:
                if not fn.endswith(".rs"):
                    continue
                p = os.path.join(dp, fn)
                if "/tests/" in p or fn in ("tests.rs",) or fn.endswith("_tests.rs") or fn.endswith("_test.rs"):
                    continue
                yield p


def crate_of(path):
    parts = path.split(os.sep)
    # kernel/<crate>, services/<name>, libs/<name>, drivers/<a>/<b>
    n = 3 if parts[0] == "drivers" else 2
    return os.sep.join(parts[:n])


def accesses(code):
    """Yield (line_idx, word, op, ordering, is_write, is_read, fn_start_idx) per function."""
    # function ranges via brace matching from each `fn` that has a body
    depth = 0
    stack = []  # (fn_name, start_idx, depth_at_open)
    fn_of_line = [None] * len(code)
    pending = None
    for idx, line in enumerate(code):
        m = FN_RE.search(line)
        if m and pending is None:
            pending = (m.group(1), idx)
        for ch in line:
            if ch == "{":
                depth += 1
                if pending is not None:
                    stack.append((pending[0], pending[1], depth))
                    pending = None
            elif ch == "}":
                if stack and stack[-1][2] == depth:
                    stack.pop()
                depth -= 1
            elif ch == ";" and pending is not None and depth == (stack[-1][2] if stack else 0):
                pending = None  # trait method without body
        if stack:
            fn_of_line[idx] = (stack[-1][0], stack[-1][1])
    # (nested closures/fns are attributed to the innermost fn)
    res = []
    for idx, line in enumerate(code):
        for m in OP_RE.finditer(line):
            word, op = m.group(1), m.group(2)
            if word in ("self", "Self", "Ordering", "mem", "ptr"):
                continue
            # ordering args: up to 4 lines from the call
            tail = line[m.end():]
            for k in range(1, 4):
                if idx + k < len(code):
                    tail += " " + code[idx + k]
            # close the call roughly: take text up to matching paren
            d, end = 1, 0
            for end, ch in enumerate(tail):
                if ch == "(":
                    d += 1
                elif ch == ")":
                    d -= 1
                    if d == 0:
                        break
            args = tail[:end]
            ords = ORD_RE.findall(args)
            if not ords:
                continue
            # read side of a Dekker pair: a load or a CAS (its read half decides control flow)
            is_read = op == "load" or op.startswith("compare") or op == "fetch_update"
            is_write = op != "load"
            res.append((idx, word, op, ords, is_write, is_read, fn_of_line[idx]))
    return res


def weak(ords):
    return any(o != "SeqCst" for o in ords)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", action="append", help="directory to scan (default: kernel services libs drivers apps tools)")
    ap.add_argument("--window", type=int, default=25)
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument("--all", action="store_true", help="also list unmirrored pairs")
    ap.add_argument("--section", choices=["pairs", "comments", "fences", "all"], default="all")
    a = ap.parse_args()
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(here))
    os.chdir(repo)
    roots = a.root or [r for r in ("kernel", "services", "libs", "drivers", "apps", "tools") if os.path.isdir(r)]

    sites = []  # per-file data
    all_pairs = []  # (path, crate, fn, wline, wword, wop, word_ords, rline, rword, rop, rords)
    comment_hits, fence_sites = [], []
    for path in sorted(files(roots)):
        try:
            text = open(path, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        cut = re.search(r"^\s*#\[cfg\(test\)\]\s*\n\s*(pub\s+)?mod\s", text, re.M)
        if cut:
            text = text[: cut.start()]
        code, comm = strip(text)
        acc = accesses(code)
        crate = crate_of(path)
        fences = [i for i, l in enumerate(code) if re.search(r"\bfence\s*\(", l)]
        for i in fences:
            o = ORD_RE.findall(" ".join(code[i : i + 2]))
            fence_sites.append((path, crate, i + 1, o[0] if o else "?"))
        # comment claims near weak atomics
        weak_lines = [x[0] for x in acc if weak(x[3])]
        for i, c in enumerate(comm):
            if c and CLAIM_RE.search(c) and any(abs(w - i) <= 8 for w in weak_lines):
                comment_hits.append((path, i + 1, c.strip()[:110]))
        # pairs inside a function
        by_fn = defaultdict(list)
        for x in acc:
            if x[6]:
                by_fn[x[6]].append(x)
        for (fname, fstart), items in by_fn.items():
            for w in items:
                if not w[4]:
                    continue
                for r in items:
                    if r is w or r[1] == w[1] or not (0 < r[0] - w[0] <= a.window):
                        continue
                    if not r[5]:
                        continue
                    if any(w[0] <= f <= r[0] for f in fences):
                        # a fence between: SeqCst fence cures; others are reported via fences section
                        if any(re.search(r"SeqCst", " ".join(code[f : f + 2])) for f in fences if w[0] <= f <= r[0]):
                            continue
                    # every pair is kept for mirror detection; only weak ones are reported
                    all_pairs.append((path, crate, fname, w[0] + 1, w[1], w[2], w[3], r[0] + 1, r[1], r[2], r[3]))

    # mirror detection
    keyed = defaultdict(list)
    for p in all_pairs:
        keyed[(p[4], p[8])].append(p)  # (write word, read word)
    rows = []
    for p in all_pairs:
        if not (weak(p[6]) or weak(p[10])):
            continue
        mirrors = keyed.get((p[8], p[4]), [])
        # mirror must write B and read A; weak on at least one of the four accesses (already per pair)
        same_fn = [m for m in mirrors if m[0] == p[0] and m[2] == p[2]]
        same_file = [m for m in mirrors if m[0] == p[0]]
        same_crate = [m for m in mirrors if m[1] == p[1]]
        rank = 0 if same_file else (1 if same_crate else (2 if mirrors else 3))
        if rank == 3 and not a.all:
            continue
        rows.append((rank, p, mirrors))
    rows.sort(key=lambda r: (r[0], r[1][0], r[1][3]))

    def emit(title, lines):
        print(f"== {title} ({len(lines)}) ==")
        for l in lines[: a.limit]:
            print(l)
        if len(lines) > a.limit:
            print(f"... {len(lines) - a.limit} more (raise --limit)")

    if a.section in ("pairs", "all"):
        out = []
        seen = set()
        for rank, p, mirrors in rows:
            # each unordered pair once per direction pair
            key = (p[0], p[2], p[4], p[8], p[3])
            if key in seen:
                continue
            seen.add(key)
            where = {0: "same-file", 1: "same-crate", 2: "elsewhere", 3: "unmirrored"}[rank]
            m0 = mirrors[0] if mirrors else None
            mtxt = f" <-> {m0[0]}:{m0[3]} fn {m0[2]} ({m0[4]}.{m0[5]} then {m0[8]}.{m0[9]})" if m0 else ""
            out.append(
                f"[{where}] {p[0]}:{p[3]} fn {p[2]}: {p[4]}.{p[5]}{p[6]} -> {p[8]}.{p[9]}{p[10]} @{p[7]}{mtxt}"
            )
        emit("store->load pairs with weak ordering (mirrored first)", out)
    if a.section in ("comments", "all"):
        emit(
            "comments claiming a barrier/serialization near non-SeqCst atomics",
            [f"{p}:{n}: {t}" for p, n, t in comment_hits],
        )
    if a.section in ("fences", "all"):
        per_crate = defaultdict(list)
        for p, c, n, o in fence_sites:
            per_crate[c].append((p, n, o))
        out = []
        for c, items in sorted(per_crate.items()):
            note = "SINGLE (no pair in crate)" if len(items) == 1 else f"{len(items)} sites"
            for p, n, o in items:
                out.append(f"{p}:{n}: fence({o}) crate {c}: {note}")
        emit("fence( sites", out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
