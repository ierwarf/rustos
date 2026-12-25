//! Structural Rust source inventory. This is deliberately not a type checker
//! or a whole-program call graph. Unresolved calls are evidence, not zeroes.
use anyhow::{Result, bail};
use proc_macro2::Span;
use quote::ToTokens;
use serde::Serialize;
use sha2::{Digest, Sha256};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, File, ImplItem, Item, RangeLimits, Type};

#[derive(Debug, Serialize)]
pub(super) struct Site {
    pub selector: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receiver: Option<String>,
    pub line: usize,
    pub column: usize,
    /// Calls in a loop or deferred callback, including a known one-trip loop.
    pub repeated: bool,
    /// Local syntactic bound, excluding callees, not an execution measurement.
    pub max_visits: Option<u64>,
    #[serde(skip)]
    pub arguments: Vec<Operand>,
}

#[derive(Debug, Serialize)]
pub(super) struct Operand {
    pub expression: String,
    pub literal: Option<u64>,
}

impl From<&Expr> for Operand {
    fn from(expr: &Expr) -> Self {
        Self {
            expression: expr.to_token_stream().to_string(),
            literal: literal_integer(expr),
        }
    }
}

pub(super) fn inventory(file: &File, symbol: &str) -> Result<Vec<Site>> {
    let mut bodies = Vec::new();
    find_bodies(&file.items, "", symbol, &mut bodies);
    let [body] = bodies.as_slice() else {
        bail!(
            "expected one definition of {symbol}, found {}",
            bodies.len()
        );
    };
    let mut scanner = Scanner {
        sites: Vec::new(),
        depth: 0,
        visits: Some(1),
    };
    scanner.visit_block(body);
    Ok(scanner.sites)
}

fn find_bodies<'a>(items: &'a [Item], prefix: &str, want: &str, found: &mut Vec<&'a Block>) {
    for item in items {
        match item {
            Item::Fn(item) if format!("{prefix}{}", item.sig.ident) == want => {
                found.push(&item.block);
            }
            Item::Impl(item) => {
                let Type::Path(ty) = item.self_ty.as_ref() else {
                    continue;
                };
                let Some(owner) = ty.path.segments.last() else {
                    continue;
                };
                let owner = &owner.ident;
                // Allow an explicit trait qualifier when inherent/trait methods
                // have the same name. An ambiguous unqualified anchor fails.
                let trait_name = item.trait_.as_ref().map(|(_, path, _)| path_name(path));
                for member in &item.items {
                    if let ImplItem::Fn(method) = member {
                        let name = &method.sig.ident;
                        if format!("{prefix}{owner}::{name}") == want
                            || trait_name.as_ref().is_some_and(|t| {
                                format!("{prefix}<{owner} as {t}>::{name}") == want
                            })
                        {
                            found.push(&method.block);
                        }
                    }
                }
            }
            Item::Mod(module) => {
                if let Some((_, items)) = &module.content {
                    find_bodies(items, &format!("{prefix}{}::", module.ident), want, found);
                }
            }
            _ => {}
        }
    }
}

fn path_name(path: &syn::Path) -> String {
    let mut name = if path.leading_colon.is_some() {
        "::".to_owned()
    } else {
        String::new()
    };
    for (index, segment) in path.segments.iter().enumerate() {
        if index != 0 {
            name.push_str("::");
        }
        name.push_str(&segment.ident.to_string());
    }
    name
}

fn expression_path(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(path) if path.qself.is_none() => Some(path_name(&path.path)),
        Expr::Paren(expr) => expression_path(&expr.expr),
        Expr::Group(expr) => expression_path(&expr.expr),
        _ => None,
    }
}

fn literal_integer(expr: &Expr) -> Option<u64> {
    if let Expr::Lit(lit) = expr
        && let syn::Lit::Int(int) = &lit.lit
    {
        return int.base10_parse().ok();
    }
    None
}

fn literal_range(expr: &Expr) -> Option<u64> {
    let Expr::Range(range) = expr else {
        return None;
    };
    let start = literal_integer(range.start.as_deref()?)?;
    let end = literal_integer(range.end.as_deref()?)?;
    match range.limits {
        RangeLimits::HalfOpen(_) => Some(end.saturating_sub(start)),
        RangeLimits::Closed(_) if end >= start => end.checked_sub(start)?.checked_add(1),
        RangeLimits::Closed(_) => Some(0),
    }
}

struct Scanner {
    sites: Vec<Site>,
    depth: usize,
    visits: Option<u64>,
}

impl Scanner {
    fn record(&mut self, span: Span, selector: String, receiver: Option<String>) {
        let start = span.start();
        self.sites.push(Site {
            selector,
            receiver,
            line: start.line,
            column: start.column.saturating_add(1),
            repeated: self.depth != 0,
            max_visits: self.visits,
            arguments: Vec::new(),
        });
    }

    fn arguments(&mut self, args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>) {
        if let Some(site) = self.sites.last_mut() {
            site.arguments = args.iter().map(Operand::from).collect();
        }
    }

    fn repeat(&mut self, factor: Option<u64>, f: impl FnOnce(&mut Self)) {
        let previous = self.visits;
        self.visits = previous.zip(factor).and_then(|(v, f)| v.checked_mul(f));
        self.depth += 1;
        f(self);
        self.depth -= 1;
        self.visits = previous;
    }
}

impl<'ast> Visit<'ast> for Scanner {
    fn visit_item(&mut self, _: &'ast Item) {
        // A nested item's body is not executed by defining it. A call to it
        // still appears as a separate, usually opaque, boundary.
    }

    fn visit_expr_call(&mut self, expr: &'ast syn::ExprCall) {
        let selector = expression_path(&expr.func)
            .map_or_else(|| "indirect".to_owned(), |path| format!("fn:{path}"));
        self.record(expr.func.span(), selector, None);
        self.arguments(&expr.args);
        visit::visit_expr_call(self, expr);
    }

    fn visit_expr_method_call(&mut self, expr: &'ast syn::ExprMethodCall) {
        self.record(
            expr.method.span(),
            format!("method:{}", expr.method),
            expression_path(&expr.receiver),
        );
        self.arguments(&expr.args);
        visit::visit_expr_method_call(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        // Macro expansion is not inspected. Include a digest of its tokens so
        // a new call hidden inside an existing macro needs re-review as well.
        let digest = Sha256::digest(mac.tokens.to_string());
        self.record(
            mac.path.span(),
            format!("macro:{}#{digest:x}", path_name(&mac.path)),
            None,
        );
    }

    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.record(expr.for_token.span, "control:for".into(), None);
        self.visit_expr(&expr.expr);
        self.repeat(literal_range(&expr.expr), |s| s.visit_block(&expr.body));
    }

    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        self.record(expr.while_token.span, "control:while".into(), None);
        self.repeat(None, |s| visit::visit_expr_while(s, expr));
    }

    fn visit_expr_loop(&mut self, expr: &'ast syn::ExprLoop) {
        self.record(expr.loop_token.span, "control:loop".into(), None);
        self.repeat(None, |s| visit::visit_expr_loop(s, expr));
    }

    fn visit_expr_closure(&mut self, expr: &'ast syn::ExprClosure) {
        self.repeat(None, |s| s.visit_expr(&expr.body));
    }

    fn visit_expr_async(&mut self, expr: &'ast syn::ExprAsync) {
        self.repeat(None, |s| s.visit_block(&expr.block));
    }

    fn visit_expr_await(&mut self, expr: &'ast syn::ExprAwait) {
        self.record(expr.await_token.span, "control:await".into(), None);
        visit::visit_expr_await(self, expr);
    }
}
