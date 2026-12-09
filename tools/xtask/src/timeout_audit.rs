//! Inventory and ratchet for timeouts and polling in Ring 3 production code.
//!
//! - **Owner:** this module; the rule it enforces is
//!   `docs/ai/performance/ring3-redesign-plan.md` invariants I1 and I2.
//! - **Boundary:** it reads `services/*/src` and `libs/rustos-svc-runtime/src`
//!   as text. It does not parse Rust, so it counts lines, not semantics.
//! - **What is flagged:** a sleep or yield call, a duration built from a numeric
//!   literal, and a constant named like a timeout that is initialised from a
//!   numeric literal. A site is accepted when a comment on the same line or the
//!   comment lines directly above carry `timing(<tag>): <reason>` with a tag
//!   from [`TAGS`].
//! - **Ratchet:** untagged sites that already existed are recorded in
//!   [`BASELINE`]. `check` fails when the set changes in either direction, so a
//!   new untagged site cannot enter and a fixed one cannot be re-added by
//!   accident. `--write` regenerates the baseline and the inventory; the diff
//!   is the review.
//! - **Limits:** a constant whose value starts on a later line, a literal built
//!   in a macro, and kernel-side compat timers are not seen. Code inside
//!   `#[cfg(test)]` items and in `*_tests.rs` / `tests/` is skipped.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail};
use fs_err as fs;
use walkdir::WalkDir;

use crate::Result;

const BASELINE: &str = "docs/ai/performance/timeout-baseline.tsv";
const INVENTORY: &str = "docs/ai/performance/timeout-inventory.md";

/// Why a sleep or literal is legitimate. Anything else is a poll or a guess.
const TAGS: &[&str] = &["expiry", "backoff", "heartbeat", "hardware", "pace", "park"];

const SLEEP_CALLS: &[&str] = &[
    "sleep",
    "sleep_millis",
    "sleep_ns",
    "nanosleep",
    "yield_now",
    "sched_yield",
];
const DURATION_CTORS: &[&str] = &["from_millis", "from_secs", "from_micros", "from_nanos"];
/// Underscore-separated words that mark a constant as a time limit. Matched on
/// whole words so `USERNET` is not read as `US`, and protocol constants such
/// as `IP_MULTICAST_TTL` are left alone.
const CONST_NAME_WORDS: &[&str] = &[
    "TIMEOUT", "TIMEOUTS", "DEADLINE", "BACKOFF", "RETRY", "RETRIES", "WATCHDOG", "INTERVAL",
    "SPIN", "SPINS", "MS", "NS", "US",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Kind {
    Sleep,
    Literal,
    Const,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Sleep => "sleep",
            Kind::Literal => "literal",
            Kind::Const => "const",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Finding {
    path: String,
    line: usize,
    kind: Kind,
    text: String,
    tag: Option<String>,
}

impl Finding {
    fn key(&self) -> String {
        format!("{}\t{}\t{}", self.path, self.kind.label(), self.text)
    }

    fn service(&self) -> &str {
        service_of(&self.path)
    }
}

fn service_of(path: &str) -> &str {
    if let Some(rest) = path.strip_prefix("services/") {
        return rest.split('/').next().unwrap_or(rest);
    }
    if path.starts_with("libs/") {
        return path.split('/').nth(1).unwrap_or(path);
    }
    path
}

pub(crate) fn run(root: &Path, write: bool) -> Result<()> {
    let findings = scan_workspace(root)?;
    if write {
        if !rustos_user_abi::timeouts::PRODUCT_TIMEOUTS {
            bail!(
                "refusing to write the timeout inventory from a build with \
                 RUSTOS_TIMEOUT_EXPOSE_SCALE != 1"
            );
        }
        fs::write(root.join(BASELINE), render_baseline(&findings))?;
        fs::write(root.join(INVENTORY), render_inventory(&findings))?;
        println!(
            "xtask: wrote {BASELINE} and {INVENTORY} ({} sites, {} untagged)",
            findings.len(),
            findings.iter().filter(|f| f.tag.is_none()).count()
        );
        return Ok(());
    }
    print_summary(&findings);
    check_against_baseline(root, &findings)
}

/// The `cargo xtask check` / `build` gate.
pub(crate) fn check(root: &Path) -> Result<()> {
    let findings = scan_workspace(root)?;
    check_against_baseline(root, &findings)
}

fn scan_workspace(root: &Path) -> Result<Vec<Finding>> {
    let mut roots = Vec::new();
    for entry in fs::read_dir(root.join("services"))? {
        let src = entry?.path().join("src");
        if src.is_dir() {
            roots.push(src);
        }
    }
    let runtime = root.join("libs/rustos-svc-runtime/src");
    if runtime.is_dir() {
        roots.push(runtime);
    }
    roots.sort();

    let mut findings = Vec::new();
    for dir in roots {
        for entry in WalkDir::new(&dir).sort_by_file_name() {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type().is_file() || path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let relative = path
                .strip_prefix(root)
                .with_context(|| format!("{} is outside the root", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_path(&relative) {
                continue;
            }
            let text = fs::read_to_string(path)?;
            findings.extend(scan_source(&relative, &text));
        }
    }
    Ok(findings)
}

pub(crate) fn is_test_path(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    relative.split('/').any(|part| part == "tests" || part == "benches")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.ends_with("_test.rs")
}

fn scan_source(path: &str, text: &str) -> Vec<Finding> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    // Comment lines directly above the current line, newest last.
    let mut above: Vec<String> = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let raw = lines[index];
        if raw.trim_start().starts_with("#[cfg(test)]") {
            index = skip_item(&lines, index + 1);
            above.clear();
            continue;
        }
        let (code, comment) = split_code_comment(raw);
        if code.trim().is_empty() {
            if comment.is_empty() {
                above.clear();
            } else {
                above.push(comment);
                if above.len() > 4 {
                    above.remove(0);
                }
            }
            index += 1;
            continue;
        }
        if let Some(kind) = classify(&code) {
            let tag = tag_in(&comment).or_else(|| above.iter().rev().find_map(|c| tag_in(c)));
            out.push(Finding {
                path: path.to_owned(),
                line: index + 1,
                kind,
                text: normalize(&code),
                tag,
            });
        }
        above.clear();
        index += 1;
    }
    out
}

/// Index just past the item that starts at `start`, after any attributes.
pub(crate) fn skip_item(lines: &[&str], start: usize) -> usize {
    let mut at = start;
    while at < lines.len() && lines[at].trim_start().starts_with("#[") {
        at += 1;
    }
    let mut depth: i64 = 0;
    let mut opened = false;
    while at < lines.len() {
        let (code, _) = split_code_comment(lines[at]);
        for ch in code.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    opened = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        at += 1;
        if opened && depth <= 0 {
            return at;
        }
        if !opened && code.trim_end().ends_with(';') {
            return at;
        }
    }
    lines.len()
}

/// Splits a line into code and trailing comment. String and char literal
/// contents are blanked in the code half so braces and slashes inside them
/// are not misread.
pub(crate) fn split_code_comment(line: &str) -> (String, String) {
    let chars: Vec<char> = line.chars().collect();
    let mut code = String::new();
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '/' && chars.get(index + 1) == Some(&'/') {
            let comment: String = chars[index..].iter().collect();
            return (code, comment);
        }
        if ch == '"' {
            code.push('"');
            index += 1;
            while index < chars.len() && chars[index] != '"' {
                if chars[index] == '\\' {
                    index += 1;
                }
                index += 1;
            }
            code.push('"');
            index += 1;
            continue;
        }
        if ch == '\'' {
            if chars.get(index + 2) == Some(&'\'') {
                code.push_str("' '");
                index += 3;
                continue;
            }
            if chars.get(index + 1) == Some(&'\\') && chars.get(index + 3) == Some(&'\'') {
                code.push_str("' '");
                index += 4;
                continue;
            }
        }
        code.push(ch);
        index += 1;
    }
    (code, String::new())
}

pub(crate) fn normalize(code: &str) -> String {
    code.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_ident(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

/// Whether `name(` is called in `code` and not merely defined there.
fn has_call(code: &str, name: &str) -> bool {
    let mut from = 0;
    while let Some(found) = code[from..].find(name) {
        let start = from + found;
        let end = start + name.len();
        from = end;
        let before = code[..start].chars().next_back();
        if before.is_some_and(is_ident) {
            continue;
        }
        if !code[end..].trim_start().starts_with('(') {
            continue;
        }
        if code[..start].trim_end().ends_with("fn") {
            continue;
        }
        return true;
    }
    false
}

/// Whether `ctor(` is followed by a numeric literal.
fn has_numeric_ctor(code: &str, ctor: &str) -> bool {
    let mut from = 0;
    while let Some(found) = code[from..].find(ctor) {
        let end = from + found + ctor.len();
        from = end;
        let rest = code[end..].trim_start();
        if let Some(args) = rest.strip_prefix('(') {
            if args.trim_start().starts_with(|c: char| c.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn classify(code: &str) -> Option<Kind> {
    if SLEEP_CALLS.iter().any(|name| has_call(code, name)) {
        return Some(Kind::Sleep);
    }
    if DURATION_CTORS.iter().any(|ctor| has_numeric_ctor(code, ctor))
        || has_numeric_ctor(code, "Duration::new")
    {
        return Some(Kind::Literal);
    }
    if is_timing_const(code) {
        return Some(Kind::Const);
    }
    None
}

fn is_timing_const(code: &str) -> bool {
    let trimmed = code.trim_start();
    let after = match trimmed.find("const ") {
        Some(at) if trimmed[..at].split_whitespace().all(is_visibility_word) => {
            &trimmed[at + "const ".len()..]
        }
        _ => return false,
    };
    let name: String = after.chars().take_while(|c| is_ident(*c)).collect();
    if name.is_empty() || name == "_" || !name.split('_').any(|word| CONST_NAME_WORDS.contains(&word)) {
        return false;
    }
    let Some(value) = after.split_once('=').map(|(_, value)| value) else {
        return false;
    };
    // A value that names a manifest or class constant is not a literal.
    if value.contains("timeouts::") || value.contains("performance::") {
        return false;
    }
    has_standalone_number(value)
}

fn is_visibility_word(word: &str) -> bool {
    word == "pub" || word.starts_with("pub(")
}

/// A digit run that is not part of an identifier such as `u64` or `V5`.
fn has_standalone_number(text: &str) -> bool {
    let mut previous: Option<char> = None;
    for ch in text.chars() {
        if ch.is_ascii_digit() && !previous.is_some_and(is_ident) {
            return true;
        }
        previous = Some(ch);
    }
    false
}

/// Parses `timing(<tag>): <reason>` from a comment.
fn tag_in(comment: &str) -> Option<String> {
    let start = comment.find("timing(")? + "timing(".len();
    let rest = &comment[start..];
    let end = rest.find(')')?;
    let tag = &rest[..end];
    let reason = rest[end + 1..].strip_prefix(':')?;
    if reason.trim().is_empty() || !TAGS.contains(&tag) {
        return None;
    }
    Some(tag.to_owned())
}

fn render_baseline(findings: &[Finding]) -> String {
    let mut keys: Vec<String> = findings
        .iter()
        .filter(|f| f.tag.is_none())
        .map(|f| f.key().replace('\r', ""))
        .collect();
    keys.sort();
    let mut out = String::from(
        "# Generated by `cargo xtask timeouts --write`. Untagged timeout and polling sites\n\
         # that existed when the ratchet was introduced: path, kind, normalized code.\n\
         # Remove a line by fixing or tagging the site; never add one by hand.\n",
    );
    for key in keys {
        out.push_str(&key);
        out.push('\n');
    }
    out
}

fn read_baseline(root: &Path) -> Result<BTreeMap<String, usize>> {
    let path = root.join(BASELINE);
    let text = fs::read_to_string(&path).with_context(|| {
        format!("{BASELINE} is missing; run `cargo xtask timeouts --write` to create it")
    })?;
    let mut counts = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        *counts.entry(line.to_owned()).or_insert(0) += 1;
    }
    Ok(counts)
}

fn check_against_baseline(root: &Path, findings: &[Finding]) -> Result<()> {
    let mut remaining = read_baseline(root)?;
    let mut added: Vec<&Finding> = Vec::new();
    for finding in findings.iter().filter(|f| f.tag.is_none()) {
        match remaining.get_mut(&finding.key()) {
            Some(count) if *count > 0 => *count -= 1,
            _ => added.push(finding),
        }
    }
    let stale: Vec<&String> = remaining
        .iter()
        .filter(|(_, count)| **count > 0)
        .map(|(key, _)| key)
        .collect();
    if added.is_empty() && stale.is_empty() {
        return Ok(());
    }
    let mut message = String::new();
    if !added.is_empty() {
        message.push_str(
            "new untagged timeout or polling site(s). Take the limit from \
             rustos_user_abi::timeouts or the caller's deadline, or justify the site with \
             `// timing(<expiry|backoff|heartbeat|hardware|pace|park>): <reason>`:\n",
        );
        for finding in added.iter().take(40) {
            message.push_str(&format!(
                "  {}:{} [{}] {}\n",
                finding.path,
                finding.line,
                finding.kind.label(),
                finding.text
            ));
        }
        if added.len() > 40 {
            message.push_str(&format!("  ... and {} more\n", added.len() - 40));
        }
    }
    if !stale.is_empty() {
        message.push_str(&format!(
            "{} baseline entr{} no longer match the source (a site was fixed, tagged or \
             edited); run `cargo xtask timeouts --write` and review the diff:\n",
            stale.len(),
            if stale.len() == 1 { "y" } else { "ies" }
        ));
        for key in stale.iter().take(10) {
            message.push_str(&format!("  {key}\n"));
        }
    }
    bail!("{message}");
}

fn print_summary(findings: &[Finding]) {
    let mut by_service: BTreeMap<&str, [usize; 2]> = BTreeMap::new();
    for finding in findings {
        let slot = by_service.entry(finding.service()).or_default();
        slot[usize::from(finding.tag.is_some())] += 1;
    }
    println!("xtask: timeout sites (untagged / tagged) by service");
    for (service, [untagged, tagged]) in by_service {
        println!("  {service:<18} {untagged:>4} / {tagged:<4}");
    }
}

fn render_inventory(findings: &[Finding]) -> String {
    let mut out = String::from(
        "# Ring 3 timeout and polling inventory\n\n\
         Generated by `cargo xtask timeouts --write`; do not edit. Source of the rules:\n\
         [redesign plan](ring3-redesign-plan.md) invariants I1 and I2. The untagged sites are\n\
         listed one per line in [timeout-baseline.tsv](timeout-baseline.tsv).\n\n\
         Scope: `services/*/src` and `libs/rustos-svc-runtime/src`, production code only.\n\
         Not seen: a constant whose value starts on a later line, literals built in macros,\n\
         and kernel-side compat timers.\n\n",
    );

    out.push_str("## Sites by service\n\n| Service | sleep/yield | duration literal | timing const | untagged | tagged |\n|---|---:|---:|---:|---:|---:|\n");
    let mut services: BTreeMap<&str, [usize; 5]> = BTreeMap::new();
    for finding in findings {
        let row = services.entry(finding.service()).or_default();
        match finding.kind {
            Kind::Sleep => row[0] += 1,
            Kind::Literal => row[1] += 1,
            Kind::Const => row[2] += 1,
        }
        row[if finding.tag.is_some() { 4 } else { 3 }] += 1;
    }
    let mut totals = [0usize; 5];
    for (service, row) in &services {
        out.push_str(&format!(
            "| {service} | {} | {} | {} | {} | {} |\n",
            row[0], row[1], row[2], row[3], row[4]
        ));
        for (total, value) in totals.iter_mut().zip(row) {
            *total += value;
        }
    }
    out.push_str(&format!(
        "| **total** | {} | {} | {} | {} | {} |\n\n",
        totals[0], totals[1], totals[2], totals[3], totals[4]
    ));

    out.push_str("## Justified sites\n\n| Site | Kind | Tag |\n|---|---|---|\n");
    for finding in findings.iter().filter(|f| f.tag.is_some()) {
        out.push_str(&format!(
            "| `{}:{}` | {} | {} |\n",
            finding.path,
            finding.line,
            finding.kind.label(),
            finding.tag.as_deref().unwrap_or("")
        ));
    }

    out.push_str(
        "\n## Declared orderings\n\n`rustos_user_abi::timeouts::NESTINGS`; an open row is a \
         known violation owned by the named phase.\n\n\
         | Ordering | Inner (ms) | Outer (ms) | Status |\n|---|---:|---:|---|\n",
    );
    for nesting in rustos_user_abi::timeouts::NESTINGS {
        let status = match nesting.open {
            None => "holds".to_owned(),
            Some(reason) => format!("OPEN: {reason}"),
        };
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            nesting.name, nesting.inner_ms, nesting.outer_ms, status
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> Vec<Finding> {
        scan_source("services/demo/src/main.rs", text)
    }

    #[test]
    fn flags_sleep_literal_and_const() {
        let found = scan(
            "const POLL_MS: u64 = 5;\n\
             fn f() {\n    std::thread::sleep(d);\n    let d = Duration::from_millis(10);\n}\n",
        );
        let kinds: Vec<Kind> = found.iter().map(|f| f.kind).collect();
        assert_eq!(kinds, vec![Kind::Const, Kind::Sleep, Kind::Literal]);
    }

    #[test]
    fn a_definition_is_not_a_call() {
        assert!(scan("pub fn sleep_millis(ms: u64) {}\nfn yield_now() {}\n").is_empty());
    }

    #[test]
    fn manifest_and_class_constants_are_not_literals() {
        assert!(
            scan(
                "const A_MS: u64 = rustos_user_abi::timeouts::X_MS;\n\
                 const B_MS: u64 = rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS;\n"
            )
            .is_empty()
        );
    }

    #[test]
    fn identifier_digits_are_not_numbers() {
        assert!(scan("const FOO_MS: u64 = SOME_U64_BASE;\n").is_empty());
    }

    #[test]
    fn tag_on_the_line_or_directly_above_accepts_the_site() {
        let found = scan(
            "// timing(backoff): capped retry between whole attempts\n\
             sleep_millis(delay);\n\
             sleep_millis(1); // timing(hardware): device settle\n\
             sleep_millis(2);\n",
        );
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].tag.as_deref(), Some("backoff"));
        assert_eq!(found[1].tag.as_deref(), Some("hardware"));
        assert_eq!(found[2].tag, None);
    }

    #[test]
    fn tag_needs_a_known_name_and_a_reason() {
        assert_eq!(tag_in("// timing(expiry): bounded"), Some("expiry".into()));
        assert_eq!(tag_in("// timing(expiry):"), None);
        assert_eq!(tag_in("// timing(expiry) no colon"), None);
        assert_eq!(tag_in("// timing(whatever): reason"), None);
    }

    #[test]
    fn a_blank_line_ends_the_tag_scope() {
        let found = scan("// timing(expiry): why\n\nsleep_millis(1);\n");
        assert_eq!(found[0].tag, None);
    }

    #[test]
    fn cfg_test_items_are_skipped() {
        let found = scan(
            "fn real() { sleep_millis(1); }\n\
             #[cfg(test)]\n\
             mod tests {\n    fn t() { sleep_millis(2); }\n}\n\
             fn after() { sleep_millis(3); }\n",
        );
        assert_eq!(found.len(), 2);
        assert!(found[0].text.contains("sleep_millis(1)"));
        assert!(found[1].text.contains("sleep_millis(3)"));
    }

    #[test]
    fn strings_and_comments_do_not_trigger() {
        assert!(scan("let s = \"sleep_millis(5) {\"; // yield_now()\n").is_empty());
    }

    #[test]
    fn constant_names_match_whole_words_only() {
        assert!(scan("const QEMU_USERNET_ADDR: u8 = 15;\n").is_empty());
        assert!(scan("const IP_MULTICAST_TTL: u64 = 33;\n").is_empty());
        assert_eq!(scan("const WAIT_TTL_NS: u64 = 250;\n").len(), 1);
        assert_eq!(scan("pub(crate) const RETRY_BACKOFF: u64 = 3;\n").len(), 1);
    }

    #[test]
    fn test_paths_are_recognised() {
        assert!(is_test_path("services/x/src/foo_tests.rs"));
        assert!(is_test_path("services/x/src/tests.rs"));
        assert!(is_test_path("services/x/src/tests/mod.rs"));
        assert!(!is_test_path("services/x/src/main.rs"));
    }

    #[test]
    fn baseline_is_a_multiset() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("docs/ai/performance")).unwrap();
        let line = Finding {
            path: "services/demo/src/main.rs".into(),
            line: 1,
            kind: Kind::Sleep,
            text: "sleep_millis(1);".into(),
            tag: None,
        };
        fs::write(root.join(BASELINE), render_baseline(&[line.clone()])).unwrap();
        assert!(check_against_baseline(root, &[line.clone()]).is_ok());
        // A second identical site is new even though its text is already known.
        assert!(check_against_baseline(root, &[line.clone(), line.clone()]).is_err());
        // A baseline entry with no site is stale.
        assert!(check_against_baseline(root, &[]).is_err());
    }
}
