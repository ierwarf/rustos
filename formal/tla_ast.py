#!/usr/bin/env python3
"""Standard-library-only TLA+ structural AST parser and mutation selector engine.

Tokenizes TLA+ specifications while skipping ``\\*`` line comments and nested
``(* ... *)`` block comments and preserving string literals with exact character
and UTF-8 byte offsets. Provides structural selectors scoped to top-level
definitions/operators so mutations survive unrelated edits, line shifts,
indentation drift, and comment changes.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass


class TlaAstError(ValueError):
    """Raised when a TLA+ module cannot be parsed or a selector fails to resolve."""


@dataclass(frozen=True)
class Token:
    """One non-trivia TLA+ token with exact character and UTF-8 byte spans."""

    kind: str  # "IDENT", "NUMBER", "STRING", "OP", "SEP"
    text: str
    start: int
    end: int
    start_byte: int
    end_byte: int
    line: int
    col: int


@dataclass(frozen=True)
class AstNode:
    """One structural node inside a TLA+ operator or top-level definition."""

    operator: str
    kind: str
    tok_lo: int
    tok_hi: int
    start: int
    end: int
    start_byte: int
    end_byte: int


@dataclass(frozen=True)
class Definition:
    """One top-level TLA+ definition, operator, or declaration."""

    name: str
    kind: str  # "operator", "constant", "variable", "extends", "assume", "theorem", "instance", "recursive"
    is_local: bool
    full_tok_lo: int
    full_tok_hi: int
    body_tok_lo: int
    body_tok_hi: int
    start: int
    end: int
    context_sha256: str


@dataclass(frozen=True)
class Module:
    """Parsed TLA+ module containing tokens, definitions, and structural nodes."""

    name: str | None
    text: str
    source_sha256: str
    tokens: tuple[Token, ...]
    definitions: tuple[Definition, ...]
    def_index: dict[str, Definition]
    nodes: tuple[AstNode, ...]


NODE_KINDS = frozenset(
    {
        "conjunct",
        "disjunct",
        "if_cond",
        "if_then",
        "if_else",
        "prime_assign",
        "operator_body",
        "token_seq",
    }
)

# Lower rank wins during selector inference when multiple nodes share the exact span.
_SPECIFICITY: dict[str, int] = {
    "prime_assign": 1,
    "if_cond": 2,
    "if_then": 3,
    "if_else": 4,
    "conjunct": 5,
    "disjunct": 6,
    "operator_body": 7,
    "token_seq": 255,
}

_TOP_DECL_KEYWORDS = frozenset(
    {
        "EXTENDS",
        "CONSTANT",
        "CONSTANTS",
        "VARIABLE",
        "VARIABLES",
        "ASSUME",
        "ASSUMPTION",
        "AXIOM",
        "THEOREM",
        "RECURSIVE",
        "INSTANCE",
    }
)

_OCCURRENCE_RE = re.compile(r"(?:(?P<selected>[1-9][0-9]*)/)?(?P<total>[1-9][0-9]*)$")

_MULTI_OPS = (
    "<=>",
    "|->",
    "<->",
    "==>",
    "...",
    "::=",
    "/\\",
    "\\/",
    "->",
    "<-",
    "=>",
    "~>",
    "==",
    "/=",
    "<=",
    ">=",
    "..",
    "<<",
    ">>",
    "[]",
    "<>",
    ":=",
    "!!",
    "##",
    "++",
    "--",
    "**",
    "//",
    "^^",
    "@@",
    "&&",
    "||",
    "$$",
    "??",
    "%%",
    "|-",
    "-|",
)

_OPEN_TO_CLOSE = {"(": ")", "[": "]", "{": "}", "<<": ">>"}
_CLOSE_DELIMS = frozenset({")", "]", "}", ">>"})


def _build_char_to_byte_table(text: str) -> list[int]:
    """Map every character index (including len(text)) to its exact UTF-8 byte offset."""
    if text.isascii():
        return list(range(len(text) + 1))
    offsets = [0] * (len(text) + 1)
    running = 0
    for idx, ch in enumerate(text):
        running += len(ch.encode("utf-8"))
        offsets[idx + 1] = running
    return offsets


def _char_to_line_table(text: str) -> list[int]:
    """Return 0-indexed start character offset of each 1-indexed line."""
    starts = [0]
    for idx, ch in enumerate(text):
        if ch == "\n":
            starts.append(idx + 1)
    return starts


def _offset_to_line_col(line_starts: list[int], char_idx: int) -> tuple[int, int]:
    lo = 0
    hi = len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= char_idx:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi + 1, char_idx - line_starts[hi]


def tokenize(text: str) -> list[Token]:
    """Tokenize TLA+ text, skipping ``\\*`` comments and nested ``(* ... *)`` comments."""
    n = len(text)
    byte_of = _build_char_to_byte_table(text)
    line_starts = _char_to_line_table(text)
    tokens: list[Token] = []
    i = 0

    def emit(kind: str, start: int, end: int) -> None:
        line, col = _offset_to_line_col(line_starts, start)
        tokens.append(
            Token(
                kind=kind,
                text=text[start:end],
                start=start,
                end=end,
                start_byte=byte_of[start],
                end_byte=byte_of[end],
                line=line,
                col=col,
            )
        )

    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue

        # Line comment: \* ...
        if text.startswith("\\*", i):
            nl = text.find("\n", i + 2)
            i = n if nl < 0 else nl
            continue

        # Nested block comment: (* ... *)
        if text.startswith("(*", i):
            start = i
            i += 2
            depth = 1
            while i < n and depth > 0:
                if text.startswith("(*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*)", i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
            if depth != 0:
                raise TlaAstError(f"unterminated (* block comment at offset {start}")
            continue

        # Module end footer bar (4+ '=') or module header/divider bar (4+ '-').
        if ch == "=" and text.startswith("====", i):
            end = i + 4
            while end < n and text[end] == "=":
                end += 1
            emit("SEP", i, end)
            i = end
            continue
        if ch == "-" and text.startswith("----", i):
            end = i + 4
            while end < n and text[end] == "-":
                end += 1
            emit("SEP", i, end)
            i = end
            continue

        # String literal "..."
        if ch == '"':
            start = i
            i += 1
            while i < n:
                c = text[i]
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                i += 1
            else:
                raise TlaAstError(f"unterminated string literal at offset {start}")
            emit("STRING", start, i)
            continue

        # Backslash operators (/\, \/, \in, \A, \E, \subseteq, ...)
        if ch == "\\":
            if text.startswith("/\\", i) or text.startswith("\\/", i):
                emit("OP", i, i + 2)
                i += 2
                continue
            end = i + 1
            while end < n and (text[end].isalpha() or text[end] == "_"):
                end += 1
            emit("OP", i, end)
            i = end
            continue

        # Conjunction operator /\
        if text.startswith("/\\", i):
            emit("OP", i, i + 2)
            i += 2
            continue

        # Identifiers and keywords
        if ch.isalpha() or ch == "_":
            end = i + 1
            while end < n and (text[end].isalnum() or text[end] == "_"):
                end += 1
            emit("IDENT", i, end)
            i = end
            continue

        # Integer literals
        if ch.isdigit():
            end = i + 1
            while end < n and text[end].isdigit():
                end += 1
            emit("NUMBER", i, end)
            i = end
            continue

        # Multi-character TLA+ operators
        matched_op = None
        for op in _MULTI_OPS:
            if text.startswith(op, i):
                matched_op = op
                break
        if matched_op is not None:
            emit("OP", i, i + len(matched_op))
            i += len(matched_op)
            continue

        # Single-character punctuation/operator
        emit("OP", i, i + 1)
        i += 1

    return tokens


def _normalize_tokens(tokens: list[Token] | tuple[Token, ...]) -> str:
    return " ".join(tok.text for tok in tokens)


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _match_balanced(tokens: list[Token], start: int) -> int | None:
    """If tokens[start] is an opening delimiter, return index of its matching closer."""
    if start >= len(tokens):
        return None
    opener = tokens[start].text
    closer = _OPEN_TO_CLOSE.get(opener)
    if closer is None:
        return None
    stack = [closer]
    idx = start + 1
    while idx < len(tokens):
        txt = tokens[idx].text
        if txt in _OPEN_TO_CLOSE:
            stack.append(_OPEN_TO_CLOSE[txt])
        elif txt == stack[-1]:
            stack.pop()
            if not stack:
                return idx
        idx += 1
    return None


def _match_op_def_header(tokens: list[Token], start: int, limit: int) -> tuple[str, int, bool] | None:
    """Check whether tokens[start:limit] begins a top-level operator definition.

    Returns ``(op_name, body_tok_start, is_local)`` if matched, else ``None``.
    """
    idx = start
    is_local = False
    if idx < limit and tokens[idx].text == "LOCAL":
        is_local = True
        idx += 1
    if idx >= limit or tokens[idx].kind != "IDENT":
        return None
    name = tokens[idx].text
    if name in _TOP_DECL_KEYWORDS or name in {
        "MODULE",
        "IF",
        "THEN",
        "ELSE",
        "LET",
        "IN",
        "CASE",
        "OTHER",
        "CHOOSE",
        "WITH",
        "ENABLED",
        "UNCHANGED",
        "SUBSET",
        "UNION",
        "DOMAIN",
        "EXCEPT",
    }:
        return None
    cursor = idx + 1
    if cursor < limit and tokens[cursor].text in {"(", "["}:
        close_idx = _match_balanced(tokens, cursor)
        if close_idx is None or close_idx >= limit:
            return None
        cursor = close_idx + 1
    if cursor < limit and tokens[cursor].text == "==":
        return name, cursor + 1, is_local
    return None


def _match_top_level_start(tokens: list[Token], idx: int, limit: int) -> tuple[str, str, int, bool] | None:
    """Match the start of a top-level declaration or operator definition.

    Returns ``(name, kind, body_tok_start, is_local)``.
    """
    if idx >= limit:
        return None
    txt = tokens[idx].text
    if txt == "LOCAL" and idx + 1 < limit and tokens[idx + 1].text == "INSTANCE":
        name = tokens[idx + 2].text if idx + 2 < limit and tokens[idx + 2].kind == "IDENT" else "INSTANCE"
        return name, "instance", idx + 2, True
    if txt in _TOP_DECL_KEYWORDS:
        kind_map = {
            "EXTENDS": "extends",
            "CONSTANT": "constant",
            "CONSTANTS": "constant",
            "VARIABLE": "variable",
            "VARIABLES": "variable",
            "ASSUME": "assume",
            "ASSUMPTION": "assume",
            "AXIOM": "assume",
            "THEOREM": "theorem",
            "RECURSIVE": "recursive",
            "INSTANCE": "instance",
        }
        kind = kind_map[txt]
        if txt == "THEOREM":
            # Support `THEOREM Name == ...` and anonymous `THEOREM ...`
            if idx + 2 < limit and tokens[idx + 1].kind == "IDENT" and tokens[idx + 2].text == "==":
                return tokens[idx + 1].text, kind, idx + 3, False
            return "THEOREM", kind, idx + 1, False
        if txt == "ASSUME" or txt == "ASSUMPTION" or txt == "AXIOM":
            if idx + 2 < limit and tokens[idx + 1].kind == "IDENT" and tokens[idx + 2].text == "==":
                return tokens[idx + 1].text, kind, idx + 3, False
            return txt, kind, idx + 1, False
        if txt == "RECURSIVE" and idx + 1 < limit and tokens[idx + 1].kind == "IDENT":
            return f"RECURSIVE:{tokens[idx + 1].text}", kind, idx + 1, False
        if txt == "INSTANCE" and idx + 1 < limit and tokens[idx + 1].kind == "IDENT":
            return tokens[idx + 1].text, kind, idx + 1, False
        return txt, kind, idx + 1, False

    op = _match_op_def_header(tokens, idx, limit)
    if op is not None:
        name, body_start, is_local = op
        return name, "operator", body_start, is_local
    return None


def _is_module_sep(tok: Token) -> bool:
    return tok.kind == "SEP" and tok.text.startswith("----")


def _is_module_end(tok: Token) -> bool:
    return tok.kind == "SEP" and tok.text.startswith("====")


def parse_module(text: str) -> Module:
    """Parse a TLA+ module into normalized tokens, top-level definitions, and AST nodes."""
    tokens = tokenize(text)
    source_sha = _sha256_hex(text)

    # Locate optional `---- MODULE Name ----` header and `====` footer.
    module_name: str | None = None
    body_start = 0
    body_end = len(tokens)
    for idx, tok in enumerate(tokens):
        if _is_module_sep(tok) and idx + 2 < len(tokens) and tokens[idx + 1].text == "MODULE":
            module_name = tokens[idx + 2].text
            cursor = idx + 3
            if cursor < len(tokens) and _is_module_sep(tokens[cursor]):
                cursor += 1
            body_start = cursor
            break
    for idx in range(body_start, len(tokens)):
        if _is_module_end(tokens[idx]):
            body_end = idx
            break

    # Identify all top-level definition start positions while tracking delimiter and LET depth.
    starts: list[tuple[int, str, str, int, bool]] = []
    delim_depth = 0
    let_depth = 0
    idx = body_start
    while idx < body_end:
        tok = tokens[idx]
        if tok.text in _OPEN_TO_CLOSE:
            delim_depth += 1
            idx += 1
            continue
        if tok.text in _CLOSE_DELIMS:
            if delim_depth > 0:
                delim_depth -= 1
            idx += 1
            continue
        if delim_depth == 0:
            if tok.text == "LET":
                let_depth += 1
                idx += 1
                continue
            if tok.text == "IN" and let_depth > 0:
                let_depth -= 1
                idx += 1
                continue
            if let_depth == 0:
                if _is_module_sep(tok):
                    starts.append((idx, "__SEP__", "sep", idx, False))
                    idx += 1
                    continue
                hit = _match_top_level_start(tokens, idx, body_end)
                if hit is not None:
                    name, kind, def_body_start, is_local = hit
                    starts.append((idx, name, kind, def_body_start, is_local))
                    idx = max(idx + 1, def_body_start)
                    continue
        idx += 1

    # Materialize definitions with unique names and normalized context hashes.
    definitions: list[Definition] = []
    def_index: dict[str, Definition] = {}
    name_counts: dict[str, int] = {}
    for pos, (tok_start, raw_name, kind, def_body_start, is_local) in enumerate(starts):
        if kind == "sep":
            continue
        tok_end = starts[pos + 1][0] if pos + 1 < len(starts) else body_end
        # Trim trailing separator tokens included right before next start.
        while tok_end > def_body_start and _is_module_sep(tokens[tok_end - 1]):
            tok_end -= 1
        if tok_end <= tok_start:
            continue
        count = name_counts.get(raw_name, 0) + 1
        name_counts[raw_name] = count
        unique_name = raw_name if count == 1 else f"{raw_name}#{count}"
        full_slice = tokens[tok_start:tok_end]
        context_sha = _sha256_hex(_normalize_tokens(full_slice))
        defn = Definition(
            name=unique_name,
            kind=kind,
            is_local=is_local,
            full_tok_lo=tok_start,
            full_tok_hi=tok_end,
            body_tok_lo=min(def_body_start, tok_end),
            body_tok_hi=tok_end,
            start=tokens[tok_start].start,
            end=tokens[tok_end - 1].end,
            context_sha256=context_sha,
        )
        definitions.append(defn)
        def_index[unique_name] = defn

    # Extract structural AST nodes inside each operator/theorem/assume body.
    nodes: list[AstNode] = []
    for defn in definitions:
        if defn.body_tok_lo < defn.body_tok_hi:
            nodes.append(_make_node(tokens, defn.name, "operator_body", defn.body_tok_lo, defn.body_tok_hi))
        if defn.kind in {"operator", "theorem", "assume"} and defn.body_tok_lo < defn.body_tok_hi:
            nodes.extend(_extract_body_nodes(tokens, defn.name, defn.body_tok_lo, defn.body_tok_hi))

    return Module(
        name=module_name,
        text=text,
        source_sha256=source_sha,
        tokens=tuple(tokens),
        definitions=tuple(definitions),
        def_index=def_index,
        nodes=tuple(nodes),
    )


def _make_node(tokens: list[Token], operator: str, kind: str, lo: int, hi: int) -> AstNode:
    return AstNode(
        operator=operator,
        kind=kind,
        tok_lo=lo,
        tok_hi=hi,
        start=tokens[lo].start,
        end=tokens[hi - 1].end,
        start_byte=tokens[lo].start_byte,
        end_byte=tokens[hi - 1].end_byte,
    )


def _extract_body_nodes(tokens: list[Token], operator: str, lo: int, hi: int) -> list[AstNode]:
    """Extract conjunct, disjunct, IF/THEN/ELSE, and primed assignment nodes inside [lo, hi)."""
    out: list[AstNode] = []
    seen: set[tuple[str, int, int]] = set()

    def add(kind: str, nlo: int, nhi: int) -> None:
        if nlo < nhi:
            key = (kind, nlo, nhi)
            if key not in seen:
                seen.add(key)
                out.append(_make_node(tokens, operator, kind, nlo, nhi))

    def scan_region(rlo: int, rhi: int) -> None:
        if rlo >= rhi:
            return
        _scan_bullets(rlo, rhi, "/\\", "conjunct")
        _scan_bullets(rlo, rhi, "\\/", "disjunct")
        _scan_if_exprs(rlo, rhi)
        _scan_prime_assigns(rlo, rhi)

    def _scan_bullets(rlo: int, rhi: int, op: str, node_kind: str) -> None:
        # Find top-level bullets within this region, honoring nesting and column alignment.
        depth = 0
        let_depth = 0
        if_depth = 0
        positions: list[tuple[int, int]] = []  # (tok_idx, col)
        i = rlo
        while i < rhi:
            txt = tokens[i].text
            if txt in _OPEN_TO_CLOSE:
                depth += 1
            elif txt in _CLOSE_DELIMS:
                if depth > 0:
                    depth -= 1
            elif depth == 0:
                if txt == "LET":
                    let_depth += 1
                elif txt == "IN" and let_depth > 0:
                    let_depth -= 1
                elif let_depth == 0:
                    if txt == "IF":
                        if_depth += 1
                    elif txt == "THEN" and if_depth > 0:
                        pass
                    elif txt == "ELSE" and if_depth > 0:
                        if_depth -= 1
                    elif if_depth == 0 and txt == op:
                        positions.append((i, tokens[i].col))
            i += 1

        if not positions:
            return

        # Group by the outermost bullet column when multiple bullets exist at the same column;
        # also record inline continuation bullets separately so individual clauses stay selectable.
        min_col = min(col for _, col in positions)
        outer = [idx for idx, col in positions if col == min_col]
        for k, start_idx in enumerate(outer):
            end_idx = outer[k + 1] if k + 1 < len(outer) else rhi
            add(node_kind, start_idx, end_idx)
            # Recurse strictly after the leading `/\` or `\/` token.
            scan_region(start_idx + 1, end_idx)
        # If there are inline bullets after the first outer bullet, also record them individually.
        if len(positions) > len(outer):
            for k, (start_idx, col) in enumerate(positions):
                if col == min_col:
                    continue
                end_idx = rhi
                for next_idx, next_col in positions[k + 1 :]:
                    if next_col <= col:
                        end_idx = next_idx
                        break
                add(node_kind, start_idx, end_idx)

    def _find_matching_then_else(if_idx: int, rhi: int) -> tuple[int, int] | None:
        depth = 0
        nested_if = 0
        then_idx: int | None = None
        i = if_idx + 1
        while i < rhi:
            txt = tokens[i].text
            if txt in _OPEN_TO_CLOSE:
                depth += 1
            elif txt in _CLOSE_DELIMS:
                if depth == 0:
                    return None
                depth -= 1
            elif depth == 0:
                if txt == "IF":
                    nested_if += 1
                elif txt == "THEN":
                    if nested_if == 0 and then_idx is None:
                        then_idx = i
                elif txt == "ELSE":
                    if nested_if > 0:
                        nested_if -= 1
                    elif then_idx is not None:
                        return then_idx, i
            i += 1
        return None

    def _find_else_end(else_idx: int, rhi: int, bullet_col: int | None) -> int:
        depth = 0
        nested_if = 0
        i = else_idx + 1
        while i < rhi:
            txt = tokens[i].text
            if txt in _OPEN_TO_CLOSE:
                depth += 1
            elif txt in _CLOSE_DELIMS:
                if depth == 0:
                    return i
                depth -= 1
            elif depth == 0:
                if txt == "IF":
                    nested_if += 1
                elif txt == "ELSE" and nested_if > 0:
                    nested_if -= 1
                elif nested_if == 0:
                    if txt in {"THEN", "ELSE", "IN"}:
                        return i
                    if txt in {"/\\", "\\/"} and bullet_col is not None and tokens[i].col <= bullet_col:
                        return i
            i += 1
        return rhi

    def _scan_if_exprs(rlo: int, rhi: int) -> None:
        i = rlo
        while i < rhi:
            if tokens[i].text == "IF":
                pair = _find_matching_then_else(i, rhi)
                if pair is not None:
                    then_idx, else_idx = pair
                    # If the IF started right after a bullet at the same line/earlier col, stop ELSE before sibling bullet.
                    bullet_col: int | None = None
                    if i > rlo and tokens[i - 1].text in {"/\\", "\\/"}:
                        bullet_col = tokens[i - 1].col
                    else_end = _find_else_end(else_idx, rhi, bullet_col)
                    add("if_cond", i + 1, then_idx)
                    add("if_then", then_idx + 1, else_idx)
                    add("if_else", else_idx + 1, else_end)
                    scan_region(i + 1, then_idx)
                    scan_region(then_idx + 1, else_idx)
                    scan_region(else_idx + 1, else_end)
                    i = else_end
                    continue
            elif tokens[i].text in _OPEN_TO_CLOSE:
                close_idx = _match_balanced(tokens, i)
                if close_idx is not None and close_idx < rhi:
                    scan_region(i + 1, close_idx)
                    i = close_idx + 1
                    continue
            i += 1

    def _scan_prime_assigns(rlo: int, rhi: int) -> None:
        i = rlo
        while i < rhi:
            tok = tokens[i]
            # Pattern 1: UNCHANGED <tuple | set | paren | ident>
            if tok.text == "UNCHANGED" and i + 1 < rhi:
                nxt = tokens[i + 1]
                if nxt.text in _OPEN_TO_CLOSE:
                    close_idx = _match_balanced(tokens, i + 1)
                    if close_idx is not None and close_idx < rhi:
                        add("prime_assign", i, close_idx + 1)
                        i = close_idx + 1
                        continue
                elif nxt.kind == "IDENT":
                    add("prime_assign", i, i + 2)
                    i += 2
                    continue

            # Pattern 2: var' = <rhs>
            if (
                tok.kind == "IDENT"
                and i + 2 < rhi
                and tokens[i + 1].text == "'"
                and tokens[i + 2].text == "="
            ):
                rhs_start = i + 3
                depth = 0
                nested_if = 0
                j = rhs_start
                while j < rhi:
                    t = tokens[j].text
                    if t in _OPEN_TO_CLOSE:
                        depth += 1
                    elif t in _CLOSE_DELIMS:
                        if depth == 0:
                            break
                        depth -= 1
                    elif depth == 0:
                        if t == "IF":
                            nested_if += 1
                        elif t == "ELSE" and nested_if > 0:
                            nested_if -= 1
                        elif nested_if == 0 and t in {"/\\", "\\/", "THEN", "ELSE", "IN", ","}:
                            break
                    j += 1
                if j > rhs_start:
                    add("prime_assign", i, j)
                i = max(i + 1, j)
                continue
            i += 1

    scan_region(lo, hi)
    # Also scan inside any top-level delimiters (`(...)`, `[...]`, `{...}`, `<<...>>`) and LET bodies.
    i = lo
    while i < hi:
        if tokens[i].text in _OPEN_TO_CLOSE:
            close_idx = _match_balanced(tokens, i)
            if close_idx is not None and close_idx < hi:
                scan_region(i + 1, close_idx)
                i = close_idx + 1
                continue
        if tokens[i].text == "LET":
            # Scan both local defs and body after matching IN.
            depth = 0
            j = i + 1
            while j < hi:
                t = tokens[j].text
                if t in _OPEN_TO_CLOSE:
                    depth += 1
                elif t in _CLOSE_DELIMS:
                    if depth > 0:
                        depth -= 1
                elif depth == 0 and t == "IN":
                    scan_region(j + 1, hi)
                    break
                j += 1
        i += 1

    out.sort(key=lambda n: (n.tok_lo, n.tok_hi, _SPECIFICITY.get(n.kind, 255)))
    return out


def _parse_occurrence(raw: int | str) -> tuple[int, int | None]:
    text = str(raw).strip()
    match = _OCCURRENCE_RE.fullmatch(text)
    if match is None:
        raise TlaAstError(f"invalid occurrence {raw!r}; expected N or N/M")
    selected = int(match.group("selected") or match.group("total"))
    expected_total = int(match.group("total")) if match.group("selected") is not None else None
    if expected_total is not None and selected > expected_total:
        raise TlaAstError(f"occurrence {raw!r} selects {selected} of only {expected_total}")
    if expected_total == 1:
        raise TlaAstError(f"occurrence {raw!r} forbids explicit '/1' for a unique anchor; use '1'")
    return selected, expected_total


def _format_occurrence(selected: int, total: int) -> str:
    return "1" if total == 1 else f"{selected}/{total}"


def _verify_occurrence(label: str, selected: int, expected_total: int | None, actual_total: int) -> None:
    if expected_total is None:
        if actual_total != 1:
            if actual_total == 0:
                raise TlaAstError(f"selector matched 0 candidates ({label})")
            if selected <= actual_total:
                raise TlaAstError(
                    f"ambiguous selector ({label}): found {actual_total}; use occurrence '{selected}/{actual_total}'"
                )
            raise TlaAstError(
                f"stale selector ({label}): selected {selected} exceeds found {actual_total}"
            )
        if selected != 1:
            raise TlaAstError(
                f"stale selector ({label}): selected {selected} exceeds found 1"
            )
    elif actual_total != expected_total:
        raise TlaAstError(
            f"stale or drifted selector ({label}): expected total {expected_total}, found {actual_total}"
        )


def _find_subsequence(haystack: tuple[Token, ...], lo: int, hi: int, needle: list[str]) -> list[int]:
    if not needle or lo + len(needle) > hi:
        return []
    hits: list[int] = []
    limit = hi - len(needle)
    for idx in range(lo, limit + 1):
        if all(haystack[idx + off].text == needle[off] for off in range(len(needle))):
            hits.append(idx)
    return hits


def _find_raw_offsets(text: str, find: str) -> list[int]:
    offsets: list[int] = []
    start = 0
    while True:
        idx = text.find(find, start)
        if idx < 0:
            return offsets
        offsets.append(idx)
        start = idx + len(find)


def operator_context_sha256(text: str, operator: str) -> str:
    """Return the comment- and whitespace-insensitive SHA-256 of one named operator."""
    mod = parse_module(text)
    defn = mod.def_index.get(operator)
    if defn is None:
        raise TlaAstError(f"operator {operator!r} not found in module {mod.name!r}")
    return defn.context_sha256


def resolve_selector(
    text: str,
    operator: str,
    kind: str,
    match_tokens: str,
    occurrence: int | str = "1",
) -> dict[str, int | str]:
    """Resolve one structural selector within a TLA+ module."""
    if kind not in NODE_KINDS:
        raise TlaAstError(f"unknown TLA+ selector kind {kind!r}")
    selected, expected_total = _parse_occurrence(occurrence)
    needle_tokens = tokenize(match_tokens)
    if not needle_tokens:
        raise TlaAstError("match_tokens must contain at least one TLA+ token")
    needle = [t.text for t in needle_tokens]

    mod = parse_module(text)
    defn = mod.def_index.get(operator)
    if defn is None:
        raise TlaAstError(f"operator {operator!r} not found in module {mod.name!r}")

    candidates: list[tuple[int, int]] = []
    if kind == "token_seq":
        hits = _find_subsequence(mod.tokens, defn.full_tok_lo, defn.full_tok_hi, needle)
        for h in hits:
            candidates.append((h, h + len(needle)))
    else:
        for node in mod.nodes:
            if node.operator != operator or node.kind != kind:
                continue
            node_texts = [t.text for t in mod.tokens[node.tok_lo : node.tok_hi]]
            if node_texts == needle:
                candidates.append((node.tok_lo, node.tok_hi))

    total = len(candidates)
    _verify_occurrence(f"operator={operator!r} kind={kind!r}", selected, expected_total, total)
    lo, hi = candidates[selected - 1]
    start_char = mod.tokens[lo].start
    end_char = mod.tokens[hi - 1].end
    start_byte = mod.tokens[lo].start_byte
    end_byte = mod.tokens[hi - 1].end_byte
    return {
        "operator": operator,
        "kind": kind,
        "match_tokens": _normalize_tokens(mod.tokens[lo:hi]),
        "occurrence": _format_occurrence(selected, total),
        "total_in_scope": total,
        "start_char": start_char,
        "end_char": end_char,
        "start_byte": start_byte,
        "end_byte": end_byte,
        "line": mod.tokens[lo].line,
        "context_sha256": defn.context_sha256,
        "source_sha256": mod.source_sha256,
        "matched_text": text[start_char:end_char],
    }


def infer_selector(
    text: str,
    find: str,
    occurrence: int | str = "1",
) -> dict[str, int | str | bool]:
    """Infer the tightest canonical structural selector for a legacy TLA+ substring anchor."""
    if not find:
        raise TlaAstError("find must not be empty")
    selected, expected_total = _parse_occurrence(occurrence)
    offsets = _find_raw_offsets(text, find)
    _verify_occurrence("legacy-raw", selected, expected_total, len(offsets))

    legacy_start = offsets[selected - 1]
    legacy_end = legacy_start + len(find)

    mod = parse_module(text)
    # Reject cuts that split an identifier, string, number, or multi-char operator.
    for tok in mod.tokens:
        if (tok.start < legacy_start < tok.end) or (tok.start < legacy_end < tok.end):
            raise TlaAstError(
                f"find splits TLA+ token {tok.text!r} at offsets {tok.start}..{tok.end}"
            )

    matched_indices = [
        idx
        for idx, tok in enumerate(mod.tokens)
        if tok.start >= legacy_start and tok.end <= legacy_end
    ]
    if not matched_indices:
        raise TlaAstError("find contains no TLA+ tokens (whitespace or comments only)")
    tok_lo = matched_indices[0]
    tok_hi = matched_indices[-1] + 1
    start_char = mod.tokens[tok_lo].start
    end_char = mod.tokens[tok_hi - 1].end

    # Pick the enclosing definition (preferring exact containment).
    enclosing = [
        d for d in mod.definitions if d.full_tok_lo <= tok_lo and tok_hi <= d.full_tok_hi
    ]
    if not enclosing:
        raise TlaAstError("find span does not lie inside any top-level TLA+ definition")
    defn = min(enclosing, key=lambda d: d.full_tok_hi - d.full_tok_lo)
    operator = defn.name

    match_tokens = _normalize_tokens(mod.tokens[tok_lo:tok_hi])
    needle = [t.text for t in mod.tokens[tok_lo:tok_hi]]
    # Ensure normalized tokens round-trip losslessly.
    retok = [t.text for t in tokenize(match_tokens)]
    if retok != needle:
        raise TlaAstError("normalized match_tokens failed lossless retokenization")

    exact_nodes = [
        n
        for n in mod.nodes
        if n.operator == operator and n.tok_lo == tok_lo and n.tok_hi == tok_hi
    ]
    exact_nodes.sort(key=lambda n: _SPECIFICITY.get(n.kind, 255))

    if exact_nodes:
        chosen_kind = exact_nodes[0].kind
        matches = [
            (n.tok_lo, n.tok_hi)
            for n in mod.nodes
            if n.operator == operator
            and n.kind == chosen_kind
            and [t.text for t in mod.tokens[n.tok_lo : n.tok_hi]] == needle
        ]
        matches.sort()
        idx = matches.index((tok_lo, tok_hi))
        occ_str = _format_occurrence(idx + 1, len(matches))
    else:
        chosen_kind = "token_seq"
        hits = _find_subsequence(mod.tokens, defn.full_tok_lo, defn.full_tok_hi, needle)
        spans = [(h, h + len(needle)) for h in hits]
        idx = spans.index((tok_lo, tok_hi))
        occ_str = _format_occurrence(idx + 1, len(spans))

    resolved = resolve_selector(text, operator, chosen_kind, match_tokens, occ_str)
    if resolved["start_char"] != start_char or resolved["end_char"] != end_char:
        raise TlaAstError(
            f"round-trip verification failed: inferred ({start_char}, {end_char}) "
            f"!= resolved ({resolved['start_char']}, {resolved['end_char']})"
        )

    return {
        **resolved,
        "legacy_start_char": legacy_start,
        "legacy_end_char": legacy_end,
        "trimmed": start_char != legacy_start or end_char != legacy_end,
    }


def replace_selector(text: str, selector: dict[str, int | str], replace: str) -> str:
    """Resolve ``selector`` against ``text`` and apply ``replace`` at the exact matched span."""
    operator = str(selector["operator"])
    kind = str(selector["kind"])
    match_tokens = str(selector["match_tokens"])
    occurrence = selector.get("occurrence", "1")
    resolved = resolve_selector(text, operator, kind, match_tokens, str(occurrence))
    start_char = int(resolved["start_char"])
    end_char = int(resolved["end_char"])
    return text[:start_char] + replace + text[end_char:]
