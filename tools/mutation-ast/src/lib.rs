//! Structural AST mutation anchor engine for RustOS.
//!
//! Resolves, infers, and syntax-checks Rust mutation sites using `syn` and
//! `proc-macro2` (`span-locations`) rather than raw line/substring anchors.

pub mod ast;
pub mod error;
pub mod selector;
pub mod sha256;
pub mod span;
pub mod tokens;

#[cfg(test)]
mod tests {
    use crate::ast::ParsedFile;
    use crate::selector::{check_patch_syntax, infer_in_file, resolve_in_file};

    #[test]
    fn context_hash_and_resolution_survive_comments_doc_comments_and_unrelated_items() {
        let base = r#"
pub fn alpha(x: u32) -> bool {
    if x > 10 {
        return true;
    }
    false
}
"#;
        let modified = r#"
//! Module doc added at top.

/// Unrelated helper.
pub fn unrelated() -> usize { 42 }

/// Added doc comment on target.
#[doc = "also ignored"]
pub fn alpha(
    x : u32
) -> bool {
    // Inner comment added.
    if /* mid */ x   >   10 {
        return true ;
    }
    false
}

// Trailing note 한글 🚀
fn another_unrelated() {}
"#;
        let p_base = ParsedFile::parse(base.to_string()).unwrap();
        let p_mod = ParsedFile::parse(modified.to_string()).unwrap();

        let inf = infer_in_file(&p_base, "x > 10", "1", None).unwrap();
        assert_eq!(inf.scope, "fn alpha");
        assert_eq!(inf.kind, "if_cond");
        assert_eq!(inf.occurrence, "1");
        assert!(!inf.trimmed);

        let r_base = resolve_in_file(
            &p_base,
            &inf.scope,
            &inf.kind,
            &inf.match_tokens,
            &inf.occurrence,
            None,
        )
        .unwrap();
        let r_mod = resolve_in_file(
            &p_mod,
            &inf.scope,
            &inf.kind,
            &inf.match_tokens,
            &inf.occurrence,
            None,
        )
        .unwrap();

        assert_eq!(r_base.context_sha256, r_mod.context_sha256);
        assert_ne!(r_base.source_sha256, r_mod.source_sha256);
        assert_eq!(&modified[r_mod.start_byte..r_mod.end_byte], "x   >   10");
        assert!(r_mod.line > r_base.line);
    }

    #[test]
    fn handles_multibyte_utf8_comments_before_anchor() {
        let src = "// 한글 주석 🚀 café naïve\nfn f(a: u64, b: u64) -> bool {\n    /* 이모지 🔥 */ a >= b\n}\n";
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf = infer_in_file(&parsed, "a >= b", "1", None).unwrap();
        assert_eq!(inf.scope, "fn f");
        assert_eq!(inf.kind, "binary");
        assert_eq!(&src[inf.start_byte..inf.end_byte], "a >= b");
        assert_eq!(inf.line, 3);
    }

    #[test]
    fn disambiguates_duplicate_impl_blocks_and_preserves_unique_methods() {
        let src = r#"
struct Gate;

impl Gate {
    fn open(&self, v: u32) -> bool { v > 0 }
}

impl Gate {
    fn close(&self, v: u32) -> bool { v == 0 }
}

#[cfg(feature = "alt")]
impl Gate {
    fn open(&self, v: u32) -> bool { v > 0 }
}

trait Check {
    fn ok(&self) -> bool { true }
}

impl Check for Gate {
    fn ok(&self) -> bool { false }
}
"#;
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf_close = infer_in_file(&parsed, "v == 0", "1", None).unwrap();
        assert_eq!(inf_close.scope, "impl Gate::close");

        let inf_open2 = infer_in_file(&parsed, "v > 0", "2/2", None).unwrap();
        assert_eq!(inf_open2.scope, "impl Gate::open#2");
        assert_eq!(inf_open2.occurrence, "1");

        let inf_trait_default = infer_in_file(&parsed, "true", "1", None).unwrap();
        assert_eq!(inf_trait_default.scope, "trait Check::ok");

        let inf_trait_impl = infer_in_file(&parsed, "false", "1", None).unwrap();
        assert_eq!(inf_trait_impl.scope, "impl Check for Gate::ok");
    }

    #[test]
    fn handles_nested_mod_closures_match_arms_if_let_and_token_seq() {
        let src = r#"
#[cfg(test)]
mod tests {
    pub fn check(opt: Option<u32>, flag: bool) -> u32 {
        let inc = |x: u32| x + 1;
        if let Some(v) = opt {
            if flag || !cond(v) {
                return match v {
                    n if n > 5 => inc(n),
                    _ => 0,
                };
            }
        }
        0
    }
    fn cond(v: u32) -> bool { v == 3 }
}
"#;
        let parsed = ParsedFile::parse(src.to_string()).unwrap();

        let inf_closure = infer_in_file(&parsed, "|x: u32| x + 1", "1", None).unwrap();
        assert_eq!(inf_closure.scope, "mod tests::fn check");
        assert_eq!(inf_closure.kind, "closure");

        let inf_guard = infer_in_file(&parsed, "n > 5", "1", None).unwrap();
        assert_eq!(inf_guard.kind, "arm_guard");

        let inf_arm = infer_in_file(&parsed, "n if n > 5 => inc(n),", "1", None).unwrap();
        assert_eq!(inf_arm.kind, "match_arm");

        let inf_pat = infer_in_file(&parsed, "_", "1", None).unwrap();
        assert_eq!(inf_pat.kind, "arm_pat");

        let inf_if_let = infer_in_file(&parsed, "let Some(v) = opt", "1", None).unwrap();
        assert_eq!(inf_if_let.kind, "if_cond");

        let inf_partial = infer_in_file(&parsed, "|| !cond(v)", "1", None).unwrap();
        assert_eq!(inf_partial.scope, "mod tests::fn check");
        assert_eq!(inf_partial.kind, "token_seq");
        assert_eq!(&src[inf_partial.start_byte..inf_partial.end_byte], "|| !cond(v)");

        // Sub-match inside enclosing `if_cond`.
        let sub = resolve_in_file(
            &parsed,
            "mod tests::fn check",
            "if_cond",
            "flag || !cond(v)",
            "1",
            Some("|| !cond(v)"),
        )
        .unwrap();
        assert_eq!(&src[sub.start_byte..sub.end_byte], "|| !cond(v)");

        // `check_patch_syntax` accepts valid replacement and rejects invalid syntax.
        assert!(check_patch_syntax(src, sub.start_byte, sub.end_byte, "|| false").is_ok());
        assert!(check_patch_syntax(src, sub.start_byte, sub.end_byte, "|| {{{").is_err());
    }

    #[test]
    fn infers_scoped_occurrence_not_file_wide() {
        let src = r#"
fn first(x: u32) -> bool {
    x > 0
}
fn second(x: u32) -> bool {
    (x > 0) && (x > 0)
}
"#;
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf = infer_in_file(&parsed, "x > 0", "3/3", None).unwrap();
        assert_eq!(inf.scope, "fn second");
        assert_eq!(inf.kind, "binary");
        assert_eq!(inf.occurrence, "2/2");
        assert_eq!(inf.total_in_scope, 2);
    }

    #[test]
    fn trims_leading_whitespace_on_legacy_find_and_round_trips() {
        let src = "fn f() {\n    let a = 1;\n    let b = a + 2;\n}\n";
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf = infer_in_file(&parsed, "    let a = 1;", "1", None).unwrap();
        assert!(inf.trimmed);
        assert_eq!(inf.kind, "let_stmt");
        assert_eq!(&src[inf.start_byte..inf.end_byte], "let a = 1;");
        assert_eq!(inf.legacy_start_byte + 4, inf.start_byte);
    }

    #[test]
    fn rejects_partial_token_cuts_and_ambiguous_selectors() {
        let src = "fn f(limit_max: u32) -> bool { limit_max > 0 && limit_max > 0 }\n";
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        assert!(infer_in_file(&parsed, "limit_m", "1", None).is_err());
        assert!(resolve_in_file(&parsed, "fn f", "binary", "limit_max > 0", "1", None).is_err());
        assert!(resolve_in_file(&parsed, "fn f", "binary", "limit_max > 0", "1/1", None).is_err());
    }

    #[test]
    fn handles_if_let_chain_syntax() {
        let src = "fn f(a: Option<u32>, b: u32) -> bool { if let Some(x) = a && x > b { true } else { false } }\n";
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf = infer_in_file(&parsed, "x > b", "1", None).unwrap();
        assert_eq!(inf.kind, "binary");
        assert_eq!(inf.scope, "fn f");
    }

    #[test]
    fn supports_const_static_struct_enum_and_sub_item_scopes() {
        let src = r#"
const MAX_ITEMS: usize = 8 * 4;
static LIMIT: usize = MAX_ITEMS + 1;
struct Config { size: usize }
enum State { Ready, Busy }
"#;
        let parsed = ParsedFile::parse(src.to_string()).unwrap();
        let inf_const = infer_in_file(&parsed, "8 * 4", "1", None).unwrap();
        assert_eq!(inf_const.scope, "const MAX_ITEMS");
        assert_eq!(inf_const.kind, "const_expr");

        let inf_static = infer_in_file(&parsed, "MAX_ITEMS + 1", "1", None).unwrap();
        assert_eq!(inf_static.scope, "static LIMIT");
        assert_eq!(inf_static.kind, "const_expr");

        assert!(parsed.scope("struct Config").is_some());
        assert!(parsed.scope("enum State").is_some());
    }
}
