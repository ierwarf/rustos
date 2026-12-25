//! Parsed Rust file index mapping canonical scopes, AST nodes, and normalized token hashes.

use std::collections::HashMap;

use quote::ToTokens;
use syn::visit::{self, Visit};
use syn::{Arm, Block, Expr, ImplItem, Item, Stmt, TraitItem};

use crate::error::AstError;
use crate::sha256::sha256_hex;
use crate::span::SourceMap;
use crate::tokens::{RawToken, normalize_token_texts, strip_doc_attr_tokens, tokenize, tokens_within};

/// Canonical AST node kinds supported by the mutation selector schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    Binary,
    Unary,
    IfCond,
    IfExpr,
    MatchExpr,
    MatchArm,
    ArmPat,
    ArmGuard,
    ArmBody,
    Call,
    MethodCall,
    LetStmt,
    ReturnExpr,
    Closure,
    FieldExpr,
    StructExpr,
    Block,
    Stmt,
    Expr,
    ConstExpr,
    Item,
    FnBody,
    TokenSeq,
}

impl NodeKind {
    /// Parse a selector `kind` string.
    pub fn parse(raw: &str) -> Result<Self, AstError> {
        match raw {
            "binary" => Ok(Self::Binary),
            "unary" => Ok(Self::Unary),
            "if_cond" => Ok(Self::IfCond),
            "if_expr" => Ok(Self::IfExpr),
            "match_expr" => Ok(Self::MatchExpr),
            "match_arm" => Ok(Self::MatchArm),
            "arm_pat" => Ok(Self::ArmPat),
            "arm_guard" => Ok(Self::ArmGuard),
            "arm_body" => Ok(Self::ArmBody),
            "call" => Ok(Self::Call),
            "method_call" => Ok(Self::MethodCall),
            "let_stmt" => Ok(Self::LetStmt),
            "return_expr" => Ok(Self::ReturnExpr),
            "closure" => Ok(Self::Closure),
            "field_expr" => Ok(Self::FieldExpr),
            "struct_expr" => Ok(Self::StructExpr),
            "block" => Ok(Self::Block),
            "stmt" => Ok(Self::Stmt),
            "expr" => Ok(Self::Expr),
            "const_expr" => Ok(Self::ConstExpr),
            "item" => Ok(Self::Item),
            "fn_body" => Ok(Self::FnBody),
            "token_seq" => Ok(Self::TokenSeq),
            other => Err(AstError::InvalidSelector {
                message: format!("unknown AST node kind {other:?}"),
            }),
        }
    }

    /// Return the canonical serialized name of this node kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Unary => "unary",
            Self::IfCond => "if_cond",
            Self::IfExpr => "if_expr",
            Self::MatchExpr => "match_expr",
            Self::MatchArm => "match_arm",
            Self::ArmPat => "arm_pat",
            Self::ArmGuard => "arm_guard",
            Self::ArmBody => "arm_body",
            Self::Call => "call",
            Self::MethodCall => "method_call",
            Self::LetStmt => "let_stmt",
            Self::ReturnExpr => "return_expr",
            Self::Closure => "closure",
            Self::FieldExpr => "field_expr",
            Self::StructExpr => "struct_expr",
            Self::Block => "block",
            Self::Stmt => "stmt",
            Self::Expr => "expr",
            Self::ConstExpr => "const_expr",
            Self::Item => "item",
            Self::FnBody => "fn_body",
            Self::TokenSeq => "token_seq",
        }
    }

    /// Lower rank means a tighter, more preferred selector kind during inference.
    pub fn specificity_rank(self) -> u8 {
        match self {
            Self::ArmPat => 1,
            Self::ArmGuard => 2,
            Self::ArmBody => 3,
            Self::IfCond => 4,
            Self::ConstExpr => 5,
            Self::Binary => 6,
            Self::Unary => 7,
            Self::FieldExpr => 8,
            Self::MethodCall => 9,
            Self::Call => 10,
            Self::ReturnExpr => 11,
            Self::Closure => 12,
            Self::StructExpr => 13,
            Self::IfExpr => 14,
            Self::MatchExpr => 15,
            Self::MatchArm => 16,
            Self::LetStmt => 17,
            Self::FnBody => 18,
            Self::Block => 19,
            Self::Stmt => 20,
            Self::Expr => 21,
            Self::Item => 22,
            Self::TokenSeq => 255,
        }
    }

    /// True if this node kind represents a Rust expression (matched when resolving `expr`).
    fn is_expr_kind(self) -> bool {
        matches!(
            self,
            Self::Binary
                | Self::Unary
                | Self::IfExpr
                | Self::MatchExpr
                | Self::Call
                | Self::MethodCall
                | Self::ReturnExpr
                | Self::Closure
                | Self::FieldExpr
                | Self::StructExpr
                | Self::Expr
        )
    }
}

/// One indexed canonical scope (function, method, const, static, type, struct, enum, trait, mod, impl).
#[derive(Debug, Clone)]
pub struct ScopeInfo {
    pub name: String,
    pub start: usize,
    pub end: usize,
    pub tok_lo: usize,
    pub tok_hi: usize,
    pub context_sha256: String,
}

/// One indexed AST node inside a canonical scope.
#[derive(Debug, Clone)]
pub struct AstNode {
    pub scope: String,
    pub kind: NodeKind,
    pub start: usize,
    pub end: usize,
    pub tok_lo: usize,
    pub tok_hi: usize,
}

/// Complete parsed representation of one Rust source file.
#[derive(Debug, Clone)]
pub struct ParsedFile {
    pub source: String,
    pub source_sha256: String,
    pub map: SourceMap,
    pub tokens: Vec<RawToken>,
    pub scopes: Vec<ScopeInfo>,
    pub scope_index: HashMap<String, usize>,
    pub nodes: Vec<AstNode>,
}

impl ParsedFile {
    /// Parse and index a Rust source file.
    pub fn parse(source: String) -> Result<Self, AstError> {
        let syntax = syn::parse_file(&source).map_err(|err| AstError::Parse {
            message: err.to_string(),
        })?;
        let source_sha256 = sha256_hex(source.as_bytes());
        let map = SourceMap::new(&source);
        let tokens = tokenize(&source)?;

        let mut collector = Collector {
            source: &source,
            map: &map,
            tokens: &tokens,
            parent_labels: Vec::new(),
            active_scopes: Vec::new(),
            scope_counts: HashMap::new(),
            scopes: Vec::new(),
            nodes: Vec::new(),
        };

        // Synthetic fallback scope for tokens/items outside any named item.
        let file_scope = collector.push_scope_raw("<file>".to_string(), 0, source.len());
        collector.visit_file(&syntax);
        let _ = file_scope;

        let scopes = collector.scopes;
        let nodes = collector.nodes;
        let mut scope_index = HashMap::with_capacity(scopes.len());
        for (idx, info) in scopes.iter().enumerate() {
            scope_index.insert(info.name.clone(), idx);
        }

        Ok(Self {
            source,
            source_sha256,
            map,
            tokens,
            scopes,
            scope_index,
            nodes,
        })
    }

    /// Look up a canonical scope by name.
    pub fn scope(&self, name: &str) -> Option<&ScopeInfo> {
        let idx = *self.scope_index.get(name)?;
        self.scopes.get(idx)
    }

    /// Find the innermost canonical scope fully enclosing `[start..end]`.
    pub fn innermost_scope(&self, start: usize, end: usize) -> &str {
        self.scopes
            .iter()
            .filter(|s| s.start <= start && end <= s.end)
            .min_by_key(|s| (s.end - s.start, usize::from(s.name == "<file>")))
            .map_or("<file>", |s| s.name.as_str())
    }

    /// Slice of normalized tokens inside `[tok_lo..tok_hi)`.
    pub fn token_slice(&self, tok_lo: usize, tok_hi: usize) -> &[RawToken] {
        if tok_lo <= tok_hi && tok_hi <= self.tokens.len() {
            &self.tokens[tok_lo..tok_hi]
        } else {
            &[]
        }
    }

    /// Normalized token string for `[tok_lo..tok_hi)`.
    pub fn normalized_text(&self, tok_lo: usize, tok_hi: usize) -> String {
        normalize_token_texts(self.token_slice(tok_lo, tok_hi).iter().map(|t| t.text.as_str()))
    }

    /// Return all AST nodes in `scope` matching `kind` (note `expr` also matches specialized expr kinds).
    pub fn nodes_in_scope(&self, scope: &str, kind: NodeKind) -> Vec<&AstNode> {
        let mut matches: Vec<&AstNode> = self
            .nodes
            .iter()
            .filter(|n| {
                n.scope == scope
                    && (n.kind == kind || (kind == NodeKind::Expr && n.kind.is_expr_kind()))
            })
            .collect();
        matches.sort_by_key(|n| (n.start, n.end, n.kind.specificity_rank()));
        // Deduplicate identical spans when `kind == NodeKind::Expr` matches a specialized node
        // plus its generic record.
        if kind == NodeKind::Expr {
            matches.dedup_by(|a, b| a.start == b.start && a.end == b.end);
        }
        matches
    }

    /// Return the normalized token bounds covering `[start_byte..end_byte]` if the span aligns
    /// cleanly to whole Rust tokens (rejecting empty spans and mid-token cuts).
    pub fn exact_token_bounds(&self, start_byte: usize, end_byte: usize) -> Result<(usize, usize), AstError> {
        let trimmed = tokens_within(&self.tokens, start_byte, end_byte);
        let Some(first) = trimmed.first() else {
            return Err(AstError::Infer {
                message: "span contains no Rust tokens (whitespace or comments only)".to_string(),
            });
        };
        let Some(last) = trimmed.last() else {
            return Err(AstError::Infer {
                message: "span contains no Rust tokens".to_string(),
            });
        };
        // Reject cuts that split an identifier, literal, or multi-char punctuation token.
        if let Some(straddling) = self
            .tokens
            .iter()
            .find(|t| (t.start < start_byte && start_byte < t.end) || (t.start < end_byte && end_byte < t.end))
        {
            return Err(AstError::Infer {
                message: format!(
                    "span splits Rust token {:?} at bytes {}..{}",
                    straddling.text, straddling.start, straddling.end
                ),
            });
        }
        let lo = self.tokens.partition_point(|t| t.start < first.start);
        let hi = self.tokens.partition_point(|t| t.end <= last.end);
        Ok((lo, hi))
    }
}

struct Collector<'a> {
    source: &'a str,
    map: &'a SourceMap,
    tokens: &'a [RawToken],
    parent_labels: Vec<String>,
    active_scopes: Vec<String>,
    scope_counts: HashMap<String, usize>,
    scopes: Vec<ScopeInfo>,
    nodes: Vec<AstNode>,
}

impl<'a> Collector<'a> {
    fn current_scope(&self) -> String {
        self.active_scopes
            .last()
            .cloned()
            .unwrap_or_else(|| "<file>".to_string())
    }

    fn canonical_name(&mut self, local_label: &str) -> String {
        let base = if self.parent_labels.is_empty() {
            local_label.to_string()
        } else {
            format!("{}::{local_label}", self.parent_labels.join("::"))
        };
        let count = self.scope_counts.entry(base.clone()).or_insert(0);
        *count += 1;
        if *count == 1 {
            base
        } else {
            format!("{base}#{}", *count)
        }
    }

    fn push_scope_raw(&mut self, name: String, start: usize, end: usize) -> usize {
        let (tok_lo, tok_hi) = token_range(self.tokens, start, end);
        let stripped = strip_doc_attr_tokens(&self.tokens[tok_lo..tok_hi]);
        let normalized = normalize_token_texts(stripped);
        let context_sha256 = sha256_hex(normalized.as_bytes());
        let idx = self.scopes.len();
        self.scopes.push(ScopeInfo {
            name: name.clone(),
            start,
            end,
            tok_lo,
            tok_hi,
            context_sha256,
        });
        self.active_scopes.push(name);
        idx
    }

    fn record_bytes(&mut self, kind: NodeKind, start: usize, end: usize) {
        let (tok_lo, tok_hi) = token_range(self.tokens, start, end);
        if tok_lo >= tok_hi {
            return;
        }
        let exact_start = self.tokens[tok_lo].start;
        let exact_end = self.tokens[tok_hi - 1].end;
        self.nodes.push(AstNode {
            scope: self.current_scope(),
            kind,
            start: exact_start,
            end: exact_end,
            tok_lo,
            tok_hi,
        });
    }

    fn record_node(&mut self, kind: NodeKind, node: &impl ToTokens) {
        if let Some((start, end)) = self.map.tokens_bytes(self.source, node) {
            self.record_bytes(kind, start, end);
        }
    }

    fn with_item_scope(
        &mut self,
        local_label: String,
        push_parent: bool,
        node: &impl ToTokens,
        f: impl FnOnce(&mut Self),
    ) {
        let Some((start, end)) = self.map.tokens_bytes(self.source, node) else {
            f(self);
            return;
        };
        let scope_name = self.canonical_name(&local_label);
        self.push_scope_raw(scope_name, start, end);
        // Record `item` inside its own scope so callers can select the item itself canonically.
        self.record_bytes(NodeKind::Item, start, end);
        if push_parent {
            self.parent_labels.push(local_label);
        }
        f(self);
        if push_parent {
            self.parent_labels.pop();
        }
        self.active_scopes.pop();
    }
}

fn token_range(tokens: &[RawToken], start: usize, end: usize) -> (usize, usize) {
    let lo = tokens.partition_point(|t| t.start < start);
    let hi = tokens.partition_point(|t| t.end <= end);
    if lo <= hi { (lo, hi) } else { (0, 0) }
}

fn compact_tokens(node: &impl ToTokens) -> String {
    let raw = node.to_token_stream().to_string();
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch.is_whitespace() {
            let prev = out.chars().last();
            let next = chars[i + 1..].iter().copied().find(|c| !c.is_whitespace());
            if let (Some(p), Some(n)) = (prev, next) {
                let needs_space = (p.is_alphanumeric() || p == '_')
                    && (n.is_alphanumeric() || n == '_' || n == '\'');
                if needs_space {
                    out.push(' ');
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

impl<'ast> Visit<'ast> for Collector<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Fn(func) => {
                let label = format!("fn {}", func.sig.ident);
                self.with_item_scope(label, true, func, |this| {
                    this.record_node(NodeKind::FnBody, &*func.block);
                    visit::visit_item_fn(this, func);
                });
            }
            Item::Mod(module) => {
                let label = format!("mod {}", module.ident);
                self.with_item_scope(label, true, module, |this| {
                    visit::visit_item_mod(this, module);
                });
            }
            Item::Impl(imp) => {
                let self_ty = compact_tokens(&*imp.self_ty);
                let label = match &imp.trait_ {
                    Some((_, path, _)) => format!("impl {} for {self_ty}", compact_tokens(path)),
                    None => format!("impl {self_ty}"),
                };
                self.with_item_scope(label, true, imp, |this| {
                    visit::visit_item_impl(this, imp);
                });
            }
            Item::Trait(tr) => {
                let label = format!("trait {}", tr.ident);
                self.with_item_scope(label, true, tr, |this| {
                    visit::visit_item_trait(this, tr);
                });
            }
            Item::Const(c) => {
                let label = format!("const {}", c.ident);
                self.with_item_scope(label, false, c, |this| {
                    this.record_node(NodeKind::ConstExpr, &*c.expr);
                    visit::visit_item_const(this, c);
                });
            }
            Item::Static(s) => {
                let label = format!("static {}", s.ident);
                self.with_item_scope(label, false, s, |this| {
                    this.record_node(NodeKind::ConstExpr, &*s.expr);
                    visit::visit_item_static(this, s);
                });
            }
            Item::Struct(s) => {
                let label = format!("struct {}", s.ident);
                self.with_item_scope(label, false, s, |this| {
                    visit::visit_item_struct(this, s);
                });
            }
            Item::Enum(e) => {
                let label = format!("enum {}", e.ident);
                self.with_item_scope(label, false, e, |this| {
                    visit::visit_item_enum(this, e);
                });
            }
            Item::Union(u) => {
                let label = format!("union {}", u.ident);
                self.with_item_scope(label, false, u, |this| {
                    visit::visit_item_union(this, u);
                });
            }
            Item::Type(ty) => {
                let label = format!("type {}", ty.ident);
                self.with_item_scope(label, false, ty, |this| {
                    visit::visit_item_type(this, ty);
                });
            }
            Item::Macro(mac) => {
                if let Some(ident) = &mac.ident {
                    let label = format!("macro {ident}");
                    self.with_item_scope(label, false, mac, |this| {
                        visit::visit_item_macro(this, mac);
                    });
                } else {
                    self.record_node(NodeKind::Item, mac);
                    visit::visit_item_macro(self, mac);
                }
            }
            other => {
                self.record_node(NodeKind::Item, other);
                visit::visit_item(self, other);
            }
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        match item {
            ImplItem::Fn(method) => {
                let label = method.sig.ident.to_string();
                self.with_item_scope(label, true, method, |this| {
                    this.record_node(NodeKind::FnBody, &method.block);
                    visit::visit_impl_item_fn(this, method);
                });
            }
            ImplItem::Const(c) => {
                let label = format!("const {}", c.ident);
                self.with_item_scope(label, false, c, |this| {
                    this.record_node(NodeKind::ConstExpr, &c.expr);
                    visit::visit_impl_item_const(this, c);
                });
            }
            ImplItem::Type(ty) => {
                let label = format!("type {}", ty.ident);
                self.with_item_scope(label, false, ty, |this| {
                    visit::visit_impl_item_type(this, ty);
                });
            }
            other => {
                self.record_node(NodeKind::Item, other);
                visit::visit_impl_item(self, other);
            }
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        match item {
            TraitItem::Fn(method) => {
                let label = method.sig.ident.to_string();
                self.with_item_scope(label, true, method, |this| {
                    if let Some(body) = &method.default {
                        this.record_node(NodeKind::FnBody, body);
                    }
                    visit::visit_trait_item_fn(this, method);
                });
            }
            TraitItem::Const(c) => {
                let label = format!("const {}", c.ident);
                self.with_item_scope(label, false, c, |this| {
                    if let Some((_, expr)) = &c.default {
                        this.record_node(NodeKind::ConstExpr, expr);
                    }
                    visit::visit_trait_item_const(this, c);
                });
            }
            TraitItem::Type(ty) => {
                let label = format!("type {}", ty.ident);
                self.with_item_scope(label, false, ty, |this| {
                    visit::visit_trait_item_type(this, ty);
                });
            }
            other => {
                self.record_node(NodeKind::Item, other);
                visit::visit_trait_item(self, other);
            }
        }
    }

    fn visit_block(&mut self, block: &'ast Block) {
        self.record_node(NodeKind::Block, block);
        visit::visit_block(self, block);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Local(local) => {
                self.record_node(NodeKind::LetStmt, local);
                self.record_node(NodeKind::Stmt, local);
            }
            Stmt::Expr(_, _) | Stmt::Macro(_) => {
                self.record_node(NodeKind::Stmt, stmt);
            }
            Stmt::Item(_) => {}
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_arm(&mut self, arm: &'ast Arm) {
        self.record_node(NodeKind::MatchArm, arm);
        self.record_node(NodeKind::ArmPat, &arm.pat);
        if let Some((_, guard)) = &arm.guard {
            self.record_node(NodeKind::ArmGuard, &**guard);
        }
        self.record_node(NodeKind::ArmBody, &*arm.body);
        visit::visit_arm(self, arm);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Binary(node) => self.record_node(NodeKind::Binary, node),
            Expr::Unary(node) => self.record_node(NodeKind::Unary, node),
            Expr::If(node) => {
                self.record_node(NodeKind::IfExpr, node);
                self.record_node(NodeKind::IfCond, &*node.cond);
            }
            Expr::Match(node) => self.record_node(NodeKind::MatchExpr, node),
            Expr::Call(node) => self.record_node(NodeKind::Call, node),
            Expr::MethodCall(node) => self.record_node(NodeKind::MethodCall, node),
            Expr::Return(node) => self.record_node(NodeKind::ReturnExpr, node),
            Expr::Closure(node) => self.record_node(NodeKind::Closure, node),
            Expr::Field(node) => self.record_node(NodeKind::FieldExpr, node),
            Expr::Struct(node) => self.record_node(NodeKind::StructExpr, node),
            Expr::Const(node) => self.record_node(NodeKind::ConstExpr, node),
            other => self.record_node(NodeKind::Expr, other),
        }
        visit::visit_expr(self, expr);
    }
}
