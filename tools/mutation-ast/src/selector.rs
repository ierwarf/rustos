//! Selector resolution, legacy anchor inference, round-trip verification, and syntax checking.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

use crate::ast::{NodeKind, ParsedFile};
use crate::error::AstError;
use crate::tokens::{find_subsequence, normalize_token_texts, tokenize, tokens_match};

/// Parsed occurrence specification (`N` unique, or `N/M` with exact total `M >= 2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Occurrence {
    pub selected: usize,
    pub expected_total: Option<usize>,
}

impl Occurrence {
    /// Parse an occurrence string (`"1"` or `"2/3"`).
    pub fn parse(raw: &str) -> Result<Self, AstError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(AstError::InvalidSelector {
                message: "empty occurrence specification".to_string(),
            });
        }
        if let Some((left, right)) = trimmed.split_once('/') {
            let selected = parse_positive(left, raw)?;
            let total = parse_positive(right, raw)?;
            if selected > total {
                return Err(AstError::InvalidSelector {
                    message: format!("occurrence {raw:?} selects {selected} of only {total}"),
                });
            }
            if total == 1 {
                return Err(AstError::InvalidSelector {
                    message: format!(
                        "occurrence {raw:?} forbids explicit '/1' for a unique anchor; use '1'"
                    ),
                });
            }
            Ok(Self {
                selected,
                expected_total: Some(total),
            })
        } else {
            let selected = parse_positive(trimmed, raw)?;
            Ok(Self {
                selected,
                expected_total: None,
            })
        }
    }

    /// Format back into canonical selector form (`"1"` or `"N/M"`).
    pub fn format_canonical(selected: usize, total: usize) -> String {
        if total == 1 {
            "1".to_string()
        } else {
            format!("{selected}/{total}")
        }
    }
}

fn parse_positive(part: &str, full: &str) -> Result<usize, AstError> {
    if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AstError::InvalidSelector {
            message: format!("invalid occurrence {full:?}; expected N or N/M"),
        });
    }
    let value: usize = part.parse().map_err(|_| AstError::InvalidSelector {
        message: format!("occurrence integer overflow in {full:?}"),
    })?;
    if value == 0 {
        return Err(AstError::InvalidSelector {
            message: format!("occurrence must be >= 1 in {full:?}"),
        });
    }
    Ok(value)
}

fn deserialize_optional_occurrence<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s)),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .map(|u| Some(u.to_string()))
            .ok_or_else(|| serde::de::Error::custom("occurrence number must be a positive integer")),
        Some(_) => Err(serde::de::Error::custom("occurrence must be a string or positive integer")),
    }
}

/// Input row for `resolve-batch`.
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveRequest {
    pub id: String,
    pub source: String,
    pub scope: String,
    pub kind: String,
    pub match_tokens: String,
    #[serde(default, deserialize_with = "deserialize_optional_occurrence")]
    pub occurrence: Option<String>,
    #[serde(default)]
    pub sub_match: Option<String>,
}

/// Output row for `resolve-batch`.
#[derive(Debug, Clone, Serialize)]
pub struct ResolveResponse {
    pub id: String,
    pub ok: bool,
    pub start_byte: Option<usize>,
    pub end_byte: Option<usize>,
    pub line: Option<usize>,
    pub scope: String,
    pub kind: String,
    pub total_in_scope: usize,
    pub context_sha256: Option<String>,
    pub source_sha256: Option<String>,
    pub matched_text: Option<String>,
    pub error: Option<String>,
}

/// Input row for `infer-batch`.
#[derive(Debug, Clone, Deserialize)]
pub struct InferRequest {
    pub id: String,
    pub source: String,
    pub find: String,
    #[serde(default, deserialize_with = "deserialize_optional_occurrence")]
    pub occurrence: Option<String>,
    #[serde(default)]
    pub expected_total: Option<usize>,
}

/// Output row for `infer-batch`.
#[derive(Debug, Clone, Serialize)]
pub struct InferResponse {
    pub id: String,
    pub ok: bool,
    pub source: String,
    pub scope: Option<String>,
    pub kind: Option<String>,
    pub match_tokens: Option<String>,
    pub occurrence: Option<String>,
    pub sub_match: Option<String>,
    pub total_in_scope: usize,
    pub start_byte: Option<usize>,
    pub end_byte: Option<usize>,
    pub legacy_start_byte: Option<usize>,
    pub legacy_end_byte: Option<usize>,
    pub trimmed: bool,
    pub line: Option<usize>,
    pub context_sha256: Option<String>,
    pub source_sha256: Option<String>,
    pub matched_text: Option<String>,
    pub error: Option<String>,
}

/// Input row for `check-patch`.
#[derive(Debug, Clone, Deserialize)]
pub struct CheckPatchRequest {
    pub id: String,
    pub source: String,
    #[serde(default)]
    pub start_byte: Option<usize>,
    #[serde(default)]
    pub end_byte: Option<usize>,
    pub replace: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub match_tokens: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_occurrence")]
    pub occurrence: Option<String>,
    #[serde(default)]
    pub sub_match: Option<String>,
}

/// Output row for `check-patch`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckPatchResponse {
    pub id: String,
    pub valid: bool,
    pub error: Option<String>,
}

/// Per-batch cache of parsed Rust source files.
pub struct FileCache {
    root: PathBuf,
    files: HashMap<PathBuf, ParsedFile>,
}

impl FileCache {
    /// Create a cache resolving relative paths against `root`.
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            files: HashMap::new(),
        }
    }

    /// Load, parse, and cache `raw_source`.
    pub fn get_or_parse(&mut self, raw_source: &str) -> Result<&ParsedFile, AstError> {
        let candidate = if Path::new(raw_source).is_absolute() {
            PathBuf::from(raw_source)
        } else {
            self.root.join(raw_source)
        };
        if !self.files.contains_key(&candidate) {
            let text = fs::read_to_string(&candidate).map_err(|err| AstError::Io {
                path: candidate.display().to_string(),
                message: err.to_string(),
            })?;
            let parsed = ParsedFile::parse(text)?;
            self.files.insert(candidate.clone(), parsed);
        }
        self.files.get(&candidate).ok_or_else(|| AstError::Io {
            path: candidate.display().to_string(),
            message: "cache entry missing after insert".to_string(),
        })
    }
}

/// Outcome of resolving one selector against an already parsed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSpan {
    pub start_byte: usize,
    pub end_byte: usize,
    pub line: usize,
    pub total_in_scope: usize,
    pub context_sha256: String,
    pub source_sha256: String,
    pub matched_text: String,
}

/// Resolve one AST selector within `parsed`.
pub fn resolve_in_file(
    parsed: &ParsedFile,
    scope: &str,
    kind_raw: &str,
    match_tokens: &str,
    occurrence_raw: &str,
    sub_match: Option<&str>,
) -> Result<ResolvedSpan, AstError> {
    let kind = NodeKind::parse(kind_raw)?;
    let occ = Occurrence::parse(occurrence_raw)?;
    let scope_info = parsed.scope(scope).ok_or_else(|| AstError::Resolve {
        message: format!("scope {scope:?} not found"),
    })?;
    let needle = tokenize(match_tokens)?;
    if needle.is_empty() {
        return Err(AstError::InvalidSelector {
            message: "match_tokens must contain at least one Rust token".to_string(),
        });
    }
    let sub_needle = match sub_match {
        Some(raw) => {
            let toks = tokenize(raw)?;
            if toks.is_empty() {
                return Err(AstError::InvalidSelector {
                    message: "sub_match must contain at least one Rust token".to_string(),
                });
            }
            Some(toks)
        }
        None => None,
    };

    let candidates: Vec<(usize, usize)> = if kind == NodeKind::TokenSeq {
        let scope_tokens = parsed.token_slice(scope_info.tok_lo, scope_info.tok_hi);
        let hits = find_subsequence(scope_tokens, &needle);
        let mut spans = Vec::with_capacity(hits.len());
        for idx in hits {
            let start = scope_tokens[idx].start;
            let end = scope_tokens[idx + needle.len() - 1].end;
            if let Some(sub) = &sub_needle {
                let node_toks = &scope_tokens[idx..idx + needle.len()];
                for sub_idx in find_subsequence(node_toks, sub) {
                    spans.push((node_toks[sub_idx].start, node_toks[sub_idx + sub.len() - 1].end));
                }
            } else {
                spans.push((start, end));
            }
        }
        spans
    } else {
        let mut spans = Vec::new();
        for node in parsed.nodes_in_scope(scope, kind) {
            let node_toks = parsed.token_slice(node.tok_lo, node.tok_hi);
            if !tokens_match(node_toks, &needle) {
                continue;
            }
            if let Some(sub) = &sub_needle {
                for sub_idx in find_subsequence(node_toks, sub) {
                    spans.push((node_toks[sub_idx].start, node_toks[sub_idx + sub.len() - 1].end));
                }
            } else {
                spans.push((node.start, node.end));
            }
        }
        spans
    };

    let total = candidates.len();
    verify_occurrence(scope, kind.as_str(), occ, total)?;
    let (start_byte, end_byte) = candidates[occ.selected - 1];
    let matched_text = parsed
        .source
        .get(start_byte..end_byte)
        .ok_or_else(|| AstError::Resolve {
            message: format!("resolved byte range {start_byte}..{end_byte} is not valid UTF-8"),
        })?
        .to_string();
    Ok(ResolvedSpan {
        start_byte,
        end_byte,
        line: parsed.map.byte_to_line(start_byte),
        total_in_scope: total,
        context_sha256: scope_info.context_sha256.clone(),
        source_sha256: parsed.source_sha256.clone(),
        matched_text,
    })
}

fn verify_occurrence(scope: &str, kind: &str, occ: Occurrence, actual_total: usize) -> Result<(), AstError> {
    match occ.expected_total {
        None => {
            if actual_total != 1 {
                if actual_total == 0 {
                    return Err(AstError::Resolve {
                        message: format!(
                            "selector matched 0 candidates in scope {scope:?} kind {kind:?}"
                        ),
                    });
                }
                if occ.selected <= actual_total {
                    return Err(AstError::Resolve {
                        message: format!(
                            "ambiguous selector in scope {scope:?} kind {kind:?}: found {actual_total}; use occurrence '{}/{actual_total}'",
                            occ.selected
                        ),
                    });
                }
                return Err(AstError::Resolve {
                    message: format!(
                        "stale selector in scope {scope:?} kind {kind:?}: selected {} exceeds found {actual_total}",
                        occ.selected
                    ),
                });
            }
            if occ.selected != 1 {
                return Err(AstError::Resolve {
                    message: format!(
                        "stale selector in scope {scope:?} kind {kind:?}: selected {} exceeds found 1",
                        occ.selected
                    ),
                });
            }
        }
        Some(expected) => {
            if actual_total != expected {
                return Err(AstError::Resolve {
                    message: format!(
                        "stale or drifted selector in scope {scope:?} kind {kind:?}: expected total {expected}, found {actual_total}"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Infer the tightest canonical AST selector for a legacy raw substring anchor and round-trip verify it.
pub fn infer_in_file(
    parsed: &ParsedFile,
    find: &str,
    occurrence_raw: &str,
    explicit_expected_total: Option<usize>,
) -> Result<InferredSelector, AstError> {
    if find.is_empty() {
        return Err(AstError::Infer {
            message: "legacy find string must not be empty".to_string(),
        });
    }
    let parsed_occ = Occurrence::parse(occurrence_raw)?;
    let expected_total = match (parsed_occ.expected_total, explicit_expected_total) {
        (Some(from_occ), Some(from_field)) if from_occ != from_field => {
            return Err(AstError::InvalidSelector {
                message: format!(
                    "occurrence {occurrence_raw:?} expects total {from_occ} but expected_total is {from_field}"
                ),
            });
        }
        (Some(from_occ), _) => Some(from_occ),
        (None, Some(from_field)) => Some(from_field),
        (None, None) => None,
    };
    let effective_occ = Occurrence {
        selected: parsed_occ.selected,
        expected_total,
    };

    let offsets = find_raw_offsets(&parsed.source, find);
    let actual_total = offsets.len();
    verify_occurrence("<legacy-file>", "raw", effective_occ, actual_total)?;

    let legacy_start = offsets[effective_occ.selected - 1];
    let legacy_end = legacy_start + find.len();
    let (tok_lo, tok_hi) = parsed.exact_token_bounds(legacy_start, legacy_end)?;
    let tok_slice = parsed.token_slice(tok_lo, tok_hi);
    let start_byte = tok_slice[0].start;
    let end_byte = tok_slice[tok_slice.len() - 1].end;
    let trimmed = start_byte != legacy_start || end_byte != legacy_end;
    let match_tokens = normalize_token_texts(tok_slice.iter().map(|t| t.text.as_str()));
    let scope = parsed.innermost_scope(start_byte, end_byte).to_string();

    // Verify canonical round-trip tokenization of `match_tokens`.
    let retokenized = tokenize(&match_tokens)?;
    if !tokens_match(&retokenized, tok_slice) {
        return Err(AstError::Infer {
            message: "normalized match_tokens failed lossless retokenization".to_string(),
        });
    }

    // Prefer exact AST node match over token_seq, ordered by tightest specificity rank.
    let mut exact_nodes: Vec<NodeKind> = parsed
        .nodes
        .iter()
        .filter(|n| n.scope == scope && n.start == start_byte && n.end == end_byte)
        .map(|n| n.kind)
        .collect();
    exact_nodes.sort_by_key(|k| k.specificity_rank());

    let (chosen_kind, chosen_idx, total_in_scope) = if let Some(&best_kind) = exact_nodes.first() {
        let mut matches: Vec<(usize, usize)> = parsed
            .nodes_in_scope(&scope, best_kind)
            .into_iter()
            .filter(|n| tokens_match(parsed.token_slice(n.tok_lo, n.tok_hi), tok_slice))
            .map(|n| (n.start, n.end))
            .collect();
        matches.sort();
        let idx = matches
            .iter()
            .position(|&span| span == (start_byte, end_byte))
            .ok_or_else(|| AstError::Infer {
                message: "inferred AST node disappeared during occurrence calculation".to_string(),
            })?;
        (best_kind, idx + 1, matches.len())
    } else {
        let scope_info = parsed.scope(&scope).ok_or_else(|| AstError::Infer {
            message: format!("inferred scope {scope:?} missing from scope index"),
        })?;
        let scope_toks = parsed.token_slice(scope_info.tok_lo, scope_info.tok_hi);
        let hits = find_subsequence(scope_toks, tok_slice);
        let spans: Vec<(usize, usize)> = hits
            .into_iter()
            .map(|h| (scope_toks[h].start, scope_toks[h + tok_slice.len() - 1].end))
            .collect();
        let idx = spans
            .iter()
            .position(|&span| span == (start_byte, end_byte))
            .ok_or_else(|| AstError::Infer {
                message: "inferred token_seq span not found inside enclosing scope".to_string(),
            })?;
        (NodeKind::TokenSeq, idx + 1, spans.len())
    };

    let occurrence = Occurrence::format_canonical(chosen_idx, total_in_scope);
    let resolved = resolve_in_file(
        parsed,
        &scope,
        chosen_kind.as_str(),
        &match_tokens,
        &occurrence,
        None,
    )?;
    if resolved.start_byte != start_byte || resolved.end_byte != end_byte {
        return Err(AstError::Infer {
            message: format!(
                "round-trip verification failed: inferred ({}, {}) != resolved ({}, {})",
                start_byte, end_byte, resolved.start_byte, resolved.end_byte
            ),
        });
    }

    Ok(InferredSelector {
        scope,
        kind: chosen_kind.as_str().to_string(),
        match_tokens,
        occurrence,
        total_in_scope: resolved.total_in_scope,
        start_byte: resolved.start_byte,
        end_byte: resolved.end_byte,
        legacy_start_byte: legacy_start,
        legacy_end_byte: legacy_end,
        trimmed,
        line: resolved.line,
        context_sha256: resolved.context_sha256,
        source_sha256: resolved.source_sha256,
        matched_text: resolved.matched_text,
    })
}

/// Successful output from [`infer_in_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferredSelector {
    pub scope: String,
    pub kind: String,
    pub match_tokens: String,
    pub occurrence: String,
    pub total_in_scope: usize,
    pub start_byte: usize,
    pub end_byte: usize,
    pub legacy_start_byte: usize,
    pub legacy_end_byte: usize,
    pub trimmed: bool,
    pub line: usize,
    pub context_sha256: String,
    pub source_sha256: String,
    pub matched_text: String,
}

fn find_raw_offsets(haystack: &str, needle: &str) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let abs = start + rel;
        offsets.push(abs);
        start = abs + needle.len();
    }
    offsets
}

/// Validate that replacing `[start_byte..end_byte]` with `replace` yields valid Rust syntax.
pub fn check_patch_syntax(
    source: &str,
    start_byte: usize,
    end_byte: usize,
    replace: &str,
) -> Result<(), AstError> {
    if start_byte > end_byte || end_byte > source.len() {
        return Err(AstError::InvalidSelector {
            message: format!(
                "byte range {start_byte}..{end_byte} out of bounds for file length {}",
                source.len()
            ),
        });
    }
    if !source.is_char_boundary(start_byte) || !source.is_char_boundary(end_byte) {
        return Err(AstError::InvalidSelector {
            message: format!("byte range {start_byte}..{end_byte} is not on UTF-8 char boundaries"),
        });
    }
    let mut patched = String::with_capacity(source.len() - (end_byte - start_byte) + replace.len());
    patched.push_str(&source[..start_byte]);
    patched.push_str(replace);
    patched.push_str(&source[end_byte..]);
    syn::parse_file(&patched).map_err(|err| AstError::Parse {
        message: err.to_string(),
    })?;
    Ok(())
}

/// Resolve a batch of selector requests using a shared AST cache.
pub fn resolve_batch(root: PathBuf, requests: Vec<ResolveRequest>) -> Vec<ResolveResponse> {
    let mut cache = FileCache::new(root);
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        let occ = req.occurrence.as_deref().unwrap_or("1");
        let parsed = match cache.get_or_parse(&req.source) {
            Ok(p) => p,
            Err(err) => {
                out.push(ResolveResponse {
                    id: req.id,
                    ok: false,
                    start_byte: None,
                    end_byte: None,
                    line: None,
                    scope: req.scope,
                    kind: req.kind,
                    total_in_scope: 0,
                    context_sha256: None,
                    source_sha256: None,
                    matched_text: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };
        let source_sha = parsed.source_sha256.clone();
        match resolve_in_file(
            parsed,
            &req.scope,
            &req.kind,
            &req.match_tokens,
            occ,
            req.sub_match.as_deref(),
        ) {
            Ok(res) => out.push(ResolveResponse {
                id: req.id,
                ok: true,
                start_byte: Some(res.start_byte),
                end_byte: Some(res.end_byte),
                line: Some(res.line),
                scope: req.scope,
                kind: req.kind,
                total_in_scope: res.total_in_scope,
                context_sha256: Some(res.context_sha256),
                source_sha256: Some(res.source_sha256),
                matched_text: Some(res.matched_text),
                error: None,
            }),
            Err(err) => out.push(ResolveResponse {
                id: req.id,
                ok: false,
                start_byte: None,
                end_byte: None,
                line: None,
                scope: req.scope,
                kind: req.kind,
                total_in_scope: 0,
                context_sha256: None,
                source_sha256: Some(source_sha),
                matched_text: None,
                error: Some(err.to_string()),
            }),
        }
    }
    out
}

/// Infer canonical AST selectors for a batch of legacy raw-substring entries.
pub fn infer_batch(root: PathBuf, requests: Vec<InferRequest>) -> Vec<InferResponse> {
    let mut cache = FileCache::new(root);
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        let occ = req.occurrence.as_deref().unwrap_or("1");
        let parsed = match cache.get_or_parse(&req.source) {
            Ok(p) => p,
            Err(err) => {
                out.push(InferResponse {
                    id: req.id,
                    ok: false,
                    source: req.source,
                    scope: None,
                    kind: None,
                    match_tokens: None,
                    occurrence: None,
                    sub_match: None,
                    total_in_scope: 0,
                    start_byte: None,
                    end_byte: None,
                    legacy_start_byte: None,
                    legacy_end_byte: None,
                    trimmed: false,
                    line: None,
                    context_sha256: None,
                    source_sha256: None,
                    matched_text: None,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };
        let source_sha = parsed.source_sha256.clone();
        match infer_in_file(parsed, &req.find, occ, req.expected_total) {
            Ok(inf) => out.push(InferResponse {
                id: req.id,
                ok: true,
                source: req.source,
                scope: Some(inf.scope),
                kind: Some(inf.kind),
                match_tokens: Some(inf.match_tokens),
                occurrence: Some(inf.occurrence),
                sub_match: None,
                total_in_scope: inf.total_in_scope,
                start_byte: Some(inf.start_byte),
                end_byte: Some(inf.end_byte),
                legacy_start_byte: Some(inf.legacy_start_byte),
                legacy_end_byte: Some(inf.legacy_end_byte),
                trimmed: inf.trimmed,
                line: Some(inf.line),
                context_sha256: Some(inf.context_sha256),
                source_sha256: Some(inf.source_sha256),
                matched_text: Some(inf.matched_text),
                error: None,
            }),
            Err(err) => out.push(InferResponse {
                id: req.id,
                ok: false,
                source: req.source,
                scope: None,
                kind: None,
                match_tokens: None,
                occurrence: None,
                sub_match: None,
                total_in_scope: 0,
                start_byte: None,
                end_byte: None,
                legacy_start_byte: None,
                legacy_end_byte: None,
                trimmed: false,
                line: None,
                context_sha256: None,
                source_sha256: Some(source_sha),
                matched_text: None,
                error: Some(err.to_string()),
            }),
        }
    }
    out
}

/// Syntax-check a batch of candidate replacements against their source files.
pub fn check_patch_batch(root: PathBuf, requests: Vec<CheckPatchRequest>) -> Vec<CheckPatchResponse> {
    let mut cache = FileCache::new(root);
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        let parsed = match cache.get_or_parse(&req.source) {
            Ok(p) => p,
            Err(err) => {
                out.push(CheckPatchResponse {
                    id: req.id,
                    valid: false,
                    error: Some(err.to_string()),
                });
                continue;
            }
        };
        let bounds = match (req.start_byte, req.end_byte) {
            (Some(s), Some(e)) => Ok((s, e)),
            (None, None) => match (req.scope.as_deref(), req.kind.as_deref(), req.match_tokens.as_deref()) {
                (Some(scope), Some(kind), Some(tokens)) => {
                    let occ = req.occurrence.as_deref().unwrap_or("1");
                    resolve_in_file(parsed, scope, kind, tokens, occ, req.sub_match.as_deref())
                        .map(|r| (r.start_byte, r.end_byte))
                }
                _ => Err(AstError::InvalidSelector {
                    message: "check-patch requires either (start_byte, end_byte) or (scope, kind, match_tokens)".to_string(),
                }),
            },
            _ => Err(AstError::InvalidSelector {
                message: "check-patch requires both start_byte and end_byte".to_string(),
            }),
        };
        match bounds.and_then(|(s, e)| check_patch_syntax(&parsed.source, s, e, &req.replace)) {
            Ok(()) => out.push(CheckPatchResponse {
                id: req.id,
                valid: true,
                error: None,
            }),
            Err(err) => out.push(CheckPatchResponse {
                id: req.id,
                valid: false,
                error: Some(err.to_string()),
            }),
        }
    }
    out
}
