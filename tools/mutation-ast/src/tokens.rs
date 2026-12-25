//! Comment- and whitespace-insensitive Rust tokenizer with exact UTF-8 byte offsets.

use crate::error::AstError;

/// Coarse token class produced by the Rust anchor lexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    Lifetime,
    Literal,
    Punct,
    Shebang,
}

/// One non-trivia Rust token mapped to its exact UTF-8 byte span in the source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawToken {
    pub kind: TokenKind,
    pub text: String,
    pub start: usize,
    pub end: usize,
}

/// Tokenize Rust source (or a normalized `match_tokens` snippet), dropping whitespace
/// and all line/block/doc comments while preserving exact token text and byte spans.
pub fn tokenize(source: &str) -> Result<Vec<RawToken>, AstError> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut tokens = Vec::new();
    let mut prev_is_dot = false;

    // Optional file-level shebang (`#!/...`), excluding inner attributes (`#![...]`).
    if source.starts_with("#!") && !source.starts_with("#![") {
        let end = source.find('\n').unwrap_or(len);
        tokens.push(RawToken {
            kind: TokenKind::Shebang,
            text: source[..end].trim_end_matches('\r').to_string(),
            start: 0,
            end,
        });
        i = end;
    }

    while i < len {
        let ch = next_char(source, i)?;
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }

        // Line comments (`//`, `///`, `//!`).
        if source[i..].starts_with("//") {
            let nl = source[i..].find('\n').map_or(len, |rel| i + rel);
            i = nl;
            continue;
        }

        // Nested block comments (`/* ... */`, `/** ... */`, `/*! ... */`).
        if source[i..].starts_with("/*") {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if source[i..].starts_with("/*") {
                    depth += 1;
                    i += 2;
                } else if source[i..].starts_with("*/") {
                    depth -= 1;
                    i += 2;
                } else {
                    i += next_char(source, i)?.len_utf8();
                }
            }
            if depth != 0 {
                return Err(AstError::Lex {
                    offset: start,
                    message: "unterminated block comment".to_string(),
                });
            }
            continue;
        }

        // Raw identifier (`r#ident`).
        if let Some(after_r) = source[i..].strip_prefix("r#")
            && let Some(first) = after_r.chars().next()
            && is_ident_start(first)
        {
            let start = i;
            i += 2 + first.len_utf8();
            while i < len {
                let c = next_char(source, i)?;
                if is_ident_continue(c) {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(RawToken {
                kind: TokenKind::Ident,
                text: source[start..i].to_string(),
                start,
                end: i,
            });
            prev_is_dot = false;
            continue;
        }

        // Raw string literals (`r"..."`, `r#"..."#`, `br"..."`, `cr#"..."#`, etc.).
        if let Some(end) = try_lex_raw_string(source, i)? {
            tokens.push(RawToken {
                kind: TokenKind::Literal,
                text: source[i..end].to_string(),
                start: i,
                end,
            });
            i = end;
            prev_is_dot = false;
            continue;
        }

        // Byte string (`b"..."`), C string (`c"..."`), and byte char (`b'...'`).
        if let Some(end) = try_lex_prefixed_literal(source, i)? {
            tokens.push(RawToken {
                kind: TokenKind::Literal,
                text: source[i..end].to_string(),
                start: i,
                end,
            });
            i = end;
            prev_is_dot = false;
            continue;
        }

        // Normal string literal `"..."`.
        if ch == '"' {
            let end = lex_quoted(source, i, b'"')?;
            tokens.push(RawToken {
                kind: TokenKind::Literal,
                text: source[i..end].to_string(),
                start: i,
                end,
            });
            i = end;
            prev_is_dot = false;
            continue;
        }

        // Char literal `'a'` vs lifetime `'static` / `'_`.
        if ch == '\'' {
            if let Some(end) = try_lex_char_literal(source, i) {
                tokens.push(RawToken {
                    kind: TokenKind::Literal,
                    text: source[i..end].to_string(),
                    start: i,
                    end,
                });
                i = end;
                prev_is_dot = false;
                continue;
            }
            let after = i + 1;
            if after < len {
                let first = next_char(source, after)?;
                if is_ident_start(first) {
                    let start = i;
                    i = after + first.len_utf8();
                    while i < len {
                        let c = next_char(source, i)?;
                        if is_ident_continue(c) {
                            i += c.len_utf8();
                        } else {
                            break;
                        }
                    }
                    tokens.push(RawToken {
                        kind: TokenKind::Lifetime,
                        text: source[start..i].to_string(),
                        start,
                        end: i,
                    });
                    prev_is_dot = false;
                    continue;
                }
            }
            tokens.push(RawToken {
                kind: TokenKind::Punct,
                text: "'".to_string(),
                start: i,
                end: i + 1,
            });
            i += 1;
            prev_is_dot = false;
            continue;
        }

        // Identifiers and keywords.
        if is_ident_start(ch) {
            let start = i;
            i += ch.len_utf8();
            while i < len {
                let c = next_char(source, i)?;
                if is_ident_continue(c) {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(RawToken {
                kind: TokenKind::Ident,
                text: source[start..i].to_string(),
                start,
                end: i,
            });
            prev_is_dot = false;
            continue;
        }

        // Numeric literals.
        if ch.is_ascii_digit() {
            let start = i;
            let end = lex_number(source, i, prev_is_dot);
            tokens.push(RawToken {
                kind: TokenKind::Literal,
                text: source[start..end].to_string(),
                start,
                end,
            });
            i = end;
            prev_is_dot = false;
            continue;
        }

        // Punctuation (maximal-munch Rust operators).
        let punct_len = match_punct(&source[i..]).unwrap_or(ch.len_utf8());
        let text = &source[i..i + punct_len];
        tokens.push(RawToken {
            kind: TokenKind::Punct,
            text: text.to_string(),
            start: i,
            end: i + punct_len,
        });
        prev_is_dot = text == ".";
        i += punct_len;
    }

    Ok(tokens)
}

/// Format a slice of token texts into a canonical space-separated normalized string.
pub fn normalize_token_texts<'a>(texts: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::new();
    for (idx, text) in texts.into_iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(text);
    }
    out
}

/// Strip explicit `#[doc = ...]` and `#![doc = ...]` attribute tokens from a token stream.
///
/// Doc comments (`///`, `//!`, `/** */`, `/*! */`) are already stripped by [`tokenize`].
/// Removing explicit `#[doc = ...]` attributes keeps `context_sha256` identical whether
/// documentation is written as comments or attributes, while preserving non-doc attributes
/// such as `#[cfg(...)]`, `#[inline]`, or `#[doc(hidden)]`.
pub fn strip_doc_attr_tokens(tokens: &[RawToken]) -> Vec<&str> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        if let Some(skip_end) = match_doc_value_attr(tokens, i) {
            i = skip_end;
            continue;
        }
        out.push(tokens[i].text.as_str());
        i += 1;
    }
    out
}

fn match_doc_value_attr(tokens: &[RawToken], start: usize) -> Option<usize> {
    if tokens.get(start)?.text != "#" {
        return None;
    }
    let mut cursor = start + 1;
    if tokens.get(cursor).map(|t| t.text.as_str()) == Some("!") {
        cursor += 1;
    }
    if tokens.get(cursor)?.text != "[" {
        return None;
    }
    let doc_idx = cursor + 1;
    if tokens.get(doc_idx)?.text != "doc" {
        return None;
    }
    if tokens.get(doc_idx + 1)?.text != "=" {
        return None;
    }
    let mut depth = 1usize;
    let mut scan = cursor + 1;
    while scan < tokens.len() {
        match tokens[scan].text.as_str() {
            "[" => depth += 1,
            "]" => {
                depth -= 1;
                if depth == 0 {
                    return Some(scan + 1);
                }
            }
            _ => {}
        }
        scan += 1;
    }
    None
}

/// Find the token slice `[lo..hi)` fully contained within `[start_byte..end_byte]`.
pub fn tokens_within(tokens: &[RawToken], start_byte: usize, end_byte: usize) -> &[RawToken] {
    let lo = tokens.partition_point(|t| t.start < start_byte);
    let hi = tokens.partition_point(|t| t.end <= end_byte);
    if lo <= hi { &tokens[lo..hi] } else { &[] }
}

/// Return all starting token indices where `needle` matches `haystack` exactly.
pub fn find_subsequence(haystack: &[RawToken], needle: &[RawToken]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let limit = haystack.len() - needle.len();
    for idx in 0..=limit {
        let mut matched = true;
        for (offset, ntok) in needle.iter().enumerate() {
            if haystack[idx + offset].text != ntok.text {
                matched = false;
                break;
            }
        }
        if matched {
            hits.push(idx);
        }
    }
    hits
}

/// Compare a raw token slice against a normalized target token slice.
pub fn tokens_match(lhs: &[RawToken], rhs: &[RawToken]) -> bool {
    lhs.len() == rhs.len() && lhs.iter().zip(rhs.iter()).all(|(a, b)| a.text == b.text)
}

fn next_char(source: &str, byte_idx: usize) -> Result<char, AstError> {
    source[byte_idx..].chars().next().ok_or_else(|| AstError::Lex {
        offset: byte_idx,
        message: "unexpected end of input".to_string(),
    })
}

fn is_ident_start(ch: char) -> bool {
    ch == '_' || ch.is_alphabetic()
}

fn is_ident_continue(ch: char) -> bool {
    ch == '_' || ch.is_alphanumeric()
}

fn try_lex_raw_string(source: &str, start: usize) -> Result<Option<usize>, AstError> {
    let rest = &source[start..];
    let prefix_len = if rest.starts_with("br") || rest.starts_with("cr") {
        2
    } else if rest.starts_with('r') {
        1
    } else {
        return Ok(None);
    };
    let after_prefix = &rest[prefix_len..];
    let hashes = after_prefix.bytes().take_while(|&b| b == b'#').count();
    if after_prefix.as_bytes().get(hashes) != Some(&b'"') {
        return Ok(None);
    }
    let body_start = start + prefix_len + hashes + 1;
    let mut closing = String::with_capacity(hashes + 1);
    closing.push('"');
    for _ in 0..hashes {
        closing.push('#');
    }
    let rel = source[body_start..].find(&closing).ok_or_else(|| AstError::Lex {
        offset: start,
        message: "unterminated raw string literal".to_string(),
    })?;
    let mut end = body_start + rel + closing.len();
    end = consume_literal_suffix(source, end);
    Ok(Some(end))
}

fn try_lex_prefixed_literal(source: &str, start: usize) -> Result<Option<usize>, AstError> {
    let rest = &source[start..];
    if rest.starts_with("b\"") || rest.starts_with("c\"") {
        let end = lex_quoted(source, start + 1, b'"')?;
        return Ok(Some(consume_literal_suffix(source, end)));
    }
    if rest.starts_with("b'") {
        if let Some(end) = try_lex_char_literal(source, start + 1) {
            return Ok(Some(consume_literal_suffix(source, end)));
        }
    }
    Ok(None)
}

fn lex_quoted(source: &str, start: usize, quote: u8) -> Result<usize, AstError> {
    let bytes = source.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if b == quote {
            return Ok(consume_literal_suffix(source, i + 1));
        }
        i += 1;
    }
    Err(AstError::Lex {
        offset: start,
        message: "unterminated string literal".to_string(),
    })
}

fn try_lex_char_literal(source: &str, start: usize) -> Option<usize> {
    let rest = &source[start..];
    let inner = rest.strip_prefix('\'')?;
    let mut chars = inner.char_indices();
    let (_, first) = chars.next()?;
    let after_char = if first == '\\' {
        let (_, esc) = chars.next()?;
        match esc {
            'x' => {
                let _ = chars.next()?;
                let (idx, c) = chars.next()?;
                idx + c.len_utf8()
            }
            'u' => {
                let (_, open) = chars.next()?;
                if open != '{' {
                    return None;
                }
                loop {
                    let (idx, c) = chars.next()?;
                    if c == '}' {
                        break idx + 1;
                    }
                    if !c.is_ascii_hexdigit() && c != '_' {
                        return None;
                    }
                }
            }
            _ => {
                let (next_idx, next_c) = chars.next()?;
                if next_c == '\'' {
                    return Some(consume_literal_suffix(source, start + 1 + next_idx + 1));
                }
                return None;
            }
        }
    } else if first == '\'' {
        return None;
    } else {
        first.len_utf8()
    };
    if inner[after_char..].starts_with('\'') {
        Some(consume_literal_suffix(source, start + 1 + after_char + 1))
    } else {
        None
    }
}

fn lex_number(source: &str, start: usize, prev_is_dot: bool) -> usize {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = start;

    if bytes.get(i) == Some(&b'0') {
        match bytes.get(i + 1) {
            Some(b'x' | b'X' | b'b' | b'B' | b'o' | b'O') => {
                i += 2;
                while i < len && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
                    i += 1;
                }
                return consume_literal_suffix(source, i);
            }
            _ => {}
        }
    }

    while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }

    // Float fraction only when not immediately following `.` (keeps `tuple.0.1` split).
    if !prev_is_dot
        && bytes.get(i) == Some(&b'.')
        && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
    {
        i += 1;
        while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }

    // Scientific exponent.
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        let mut exp = i + 1;
        if matches!(bytes.get(exp), Some(b'+' | b'-')) {
            exp += 1;
        }
        if bytes.get(exp).is_some_and(u8::is_ascii_digit) {
            i = exp;
            while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
    }

    consume_literal_suffix(source, i)
}

fn consume_literal_suffix(source: &str, mut i: usize) -> usize {
    let len = source.len();
    if i < len
        && let Ok(first) = next_char(source, i)
        && is_ident_start(first)
    {
        i += first.len_utf8();
        while i < len {
            match next_char(source, i) {
                Ok(c) if is_ident_continue(c) => i += c.len_utf8(),
                _ => break,
            }
        }
    }
    i
}

fn match_punct(rest: &str) -> Option<usize> {
    const THREE: &[&str] = &["...", "..=", "<<=", ">>="];
    const TWO: &[&str] = &[
        "::", "..", "=>", "->", "<-", "&&", "||", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=",
        "%=", "&=", "|=", "^=", "<<", ">>",
    ];
    for op in THREE {
        if rest.starts_with(op) {
            return Some(3);
        }
    }
    for op in TWO {
        if rest.starts_with(op) {
            return Some(2);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{find_subsequence, normalize_token_texts, strip_doc_attr_tokens, tokenize};

    #[test]
    fn strips_comments_and_handles_nested_blocks_and_raw_strings() {
        let src = r##"
            /// doc comment
            fn foo() -> &'static str {
                /* outer /* inner */ still comment */
                let c = 'a';
                let s = r#"// not a comment /* nope */"#;
                let t = (1, (2, 3)).1.0;
                s
            }
        "##;
        let tokens = tokenize(src).unwrap();
        let texts: Vec<&str> = tokens.iter().map(|t| t.text.as_str()).collect();
        assert!(texts.contains(&"'static"));
        assert!(texts.contains(&"'a'"));
        assert!(texts.contains(&r##"r#"// not a comment /* nope */"#"##));
        assert!(texts.windows(4).any(|w| w == [".", "1", ".", "0"]));
        assert!(!texts.iter().any(|t| t.contains("doc comment")));
    }

    #[test]
    fn strip_doc_attr_keeps_cfg_and_doc_hidden() {
        let src = r#"#[doc = "hello"] #[doc(hidden)] #[cfg(test)] fn f() {}"#;
        let tokens = tokenize(src).unwrap();
        let stripped = strip_doc_attr_tokens(&tokens);
        let joined = normalize_token_texts(stripped);
        assert!(!joined.contains("hello"));
        assert!(joined.contains("hidden"));
        assert!(joined.contains("cfg"));
    }

    #[test]
    fn finds_normalized_subsequence_across_whitespace_and_comments() {
        let hay = tokenize("if a /* c */ || ! b { }").unwrap();
        let needle = tokenize("|| !b").unwrap();
        assert_eq!(find_subsequence(&hay, &needle), vec![2]);
    }
}
