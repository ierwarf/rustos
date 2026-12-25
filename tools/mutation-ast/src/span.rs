//! UTF-8-accurate conversion between `proc_macro2::LineColumn` spans and byte offsets.

use proc_macro2::{LineColumn, Span, TokenStream, TokenTree};
use quote::ToTokens;

/// Index of line-start byte offsets for a single UTF-8 source buffer.
///
/// `proc_macro2` with `span-locations` reports 1-indexed lines and 0-indexed
/// UTF-8 character columns (not byte offsets). This table maps both back to
/// exact UTF-8 byte offsets in O(line_len) time without scanning the whole file.
#[derive(Debug, Clone)]
pub struct SourceMap {
    line_starts: Vec<usize>,
    source_len: usize,
}

impl SourceMap {
    /// Build a line table for `source`.
    pub fn new(source: &str) -> Self {
        let mut line_starts = vec![0usize];
        for (idx, byte) in source.bytes().enumerate() {
            if byte == b'\n' {
                line_starts.push(idx + 1);
            }
        }
        Self {
            line_starts,
            source_len: source.len(),
        }
    }

    /// Convert a `proc_macro2::LineColumn` to an exact UTF-8 byte offset.
    ///
    /// Returns `None` for dummy spans (`line == 0`) or out-of-range locations.
    pub fn line_col_to_byte(&self, source: &str, lc: LineColumn) -> Option<usize> {
        if lc.line == 0 {
            return None;
        }
        let line_idx = lc.line - 1;
        let line_start = *self.line_starts.get(line_idx)?;
        let line_end = self
            .line_starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(self.source_len);
        let line_slice = source.get(line_start..line_end)?;
        if lc.column == 0 {
            return Some(line_start);
        }
        let mut chars = line_slice.char_indices();
        for _ in 0..lc.column {
            chars.next()?;
        }
        match chars.next() {
            Some((rel_byte, _)) => Some(line_start + rel_byte),
            None => Some(line_end),
        }
    }

    /// Convert a byte offset to a 1-indexed line number.
    pub fn byte_to_line(&self, byte_offset: usize) -> usize {
        match self.line_starts.binary_search(&byte_offset) {
            Ok(idx) => idx + 1,
            Err(idx) => idx,
        }
    }

    /// Convert a single `proc_macro2::Span` into an exact `(start, end)` byte range.
    pub fn span_bytes(&self, source: &str, span: Span) -> Option<(usize, usize)> {
        let start = self.line_col_to_byte(source, span.start())?;
        let end = self.line_col_to_byte(source, span.end())?;
        if start <= end && end <= self.source_len {
            Some((start, end))
        } else {
            None
        }
    }

    /// Compute the tightest `(start, end)` byte range covering all tokens in `node`.
    ///
    /// Walks nested `Group` delimiters explicitly so opening and closing braces,
    /// brackets, and parentheses are always included regardless of `Span::join`
    /// behavior.
    pub fn tokens_bytes(&self, source: &str, node: &impl ToTokens) -> Option<(usize, usize)> {
        let stream = node.to_token_stream();
        self.stream_bytes(source, stream)
    }

    fn stream_bytes(&self, source: &str, stream: TokenStream) -> Option<(usize, usize)> {
        let mut bounds: Option<(usize, usize)> = None;
        for tree in stream {
            self.extend_tree(source, &tree, &mut bounds);
        }
        bounds
    }

    fn extend_tree(&self, source: &str, tree: &TokenTree, bounds: &mut Option<(usize, usize)>) {
        match tree {
            TokenTree::Group(group) => {
                if let Some((s, e)) = self.span_bytes(source, group.span_open()) {
                    merge_bounds(bounds, s, e);
                }
                for inner in group.stream() {
                    self.extend_tree(source, &inner, bounds);
                }
                if let Some((s, e)) = self.span_bytes(source, group.span_close()) {
                    merge_bounds(bounds, s, e);
                }
            }
            TokenTree::Ident(ident) => {
                if let Some((s, e)) = self.span_bytes(source, ident.span()) {
                    merge_bounds(bounds, s, e);
                }
            }
            TokenTree::Punct(punct) => {
                if let Some((s, e)) = self.span_bytes(source, punct.span()) {
                    merge_bounds(bounds, s, e);
                }
            }
            TokenTree::Literal(lit) => {
                if let Some((s, e)) = self.span_bytes(source, lit.span()) {
                    merge_bounds(bounds, s, e);
                }
            }
        }
    }
}

fn merge_bounds(bounds: &mut Option<(usize, usize)>, start: usize, end: usize) {
    match bounds {
        Some((cur_start, cur_end)) => {
            if start < *cur_start {
                *cur_start = start;
            }
            if end > *cur_end {
                *cur_end = end;
            }
        }
        None => {
            *bounds = Some((start, end));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SourceMap;

    #[test]
    fn maps_multibyte_utf8_columns_to_exact_bytes() {
        let src = "// 한글 주석 🚀 café\nfn target(x: u32) -> u32 { x + 1 }\n";
        let file = syn::parse_file(src).unwrap();
        let map = SourceMap::new(src);
        let (start, end) = map.tokens_bytes(src, &file.items[0]).unwrap();
        assert_eq!(&src[start..end], "fn target(x: u32) -> u32 { x + 1 }");
        assert_eq!(map.byte_to_line(start), 2);
    }

    #[test]
    fn handles_same_line_multibyte_prefix_and_crlf() {
        let src = "let s = \"한글🚀\"; let y = x + 1;\r\n";
        let file: syn::File = syn::parse_str(&format!("fn f() {{ {src} }}")).unwrap();
        let full = format!("fn f() {{ {src} }}");
        let map = SourceMap::new(&full);
        let syn::Item::Fn(func) = &file.items[0] else {
            panic!("expected fn");
        };
        let (s2, e2) = map.tokens_bytes(&full, &func.block.stmts[1]).unwrap();
        assert_eq!(&full[s2..e2], "let y = x + 1;");
    }
}
