//! Ratchet for code that branches on the process ABI (`UserAbi::Linux` or
//! `UserAbi::Windows`) in kernel and Ring 3 production code.
//!
//! - **Owner:** this module; the rule is the personality contract in
//!   `docs/ai/contracts-abi.md`: a Linux ELF and a Windows PE share one process
//!   model, and only the syscall ABI and the personality's own platform differ.
//! - **Why:** every `if abi == ...` is a place where the two personalities can
//!   silently diverge (the credential split found on 2026-12-09 was one: Linux
//!   `setuid` updated a copy that identity consumers did not read).
//! - **Boundary:** text scan of `kernel/*/src`, `services/*/src` and `libs/*/src`;
//!   it does not parse Rust. Code in `#[cfg(test)]` items and test files is skipped.
//! - **Accepted:** a site whose line, or comment lines directly above, carry
//!   `abi(<tag>): <reason>` with a tag from [`TAGS`].
//! - **Ratchet:** untagged sites that existed when this was introduced are in
//!   [`BASELINE`]; `check` fails when the set changes in either direction.
//!   `--write` regenerates it and the diff is the review.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, bail};
use fs_err as fs;
use walkdir::WalkDir;

use crate::Result;
use crate::timeout_audit::{is_test_path, normalize, skip_item, split_code_comment};

const BASELINE: &str = "docs/ai/abi-branch-baseline.tsv";

/// Why a branch on the ABI is legitimate.
const TAGS: &[&str] = &[
    // The syscall number space differs, so dispatch must differ.
    "dispatch",
    // The site creates a task and states which ABI it has.
    "identity",
    // The operation exists for one personality only and refuses the other.
    "guard",
    // Behaviour differs on purpose; the reason must say why it cannot be shared.
    "policy",
];

const TOKENS: &[&str] = &["UserAbi::Linux", "UserAbi::Windows"];

#[derive(Clone, Debug, Eq, PartialEq)]
struct Site {
    path: String,
    line: usize,
    text: String,
    tag: Option<String>,
}

impl Site {
    fn key(&self) -> String {
        format!("{}\t{}", self.path, self.text)
    }
}

pub(crate) fn run(root: &Path, write: bool) -> Result<()> {
    let sites = scan_workspace(root)?;
    if write {
        fs::write(root.join(BASELINE), render_baseline(&sites))?;
        println!(
            "xtask: wrote {BASELINE} ({} sites, {} untagged)",
            sites.len(),
            sites.iter().filter(|s| s.tag.is_none()).count()
        );
        return Ok(());
    }
    check_against_baseline(root, &sites)
}

/// The `cargo xtask check` gate.
pub(crate) fn check(root: &Path) -> Result<()> {
    check_against_baseline(root, &scan_workspace(root)?)
}

fn scan_workspace(root: &Path) -> Result<Vec<Site>> {
    let mut dirs = Vec::new();
    for group in ["kernel", "services", "libs"] {
        for entry in fs::read_dir(root.join(group))? {
            let src = entry?.path().join("src");
            if src.is_dir() {
                dirs.push(src);
            }
        }
    }
    dirs.sort();
    let mut sites = Vec::new();
    for dir in dirs {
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
            if is_test_path(&relative) || is_test_support(&relative) {
                continue;
            }
            sites.extend(scan_source(&relative, &fs::read_to_string(path)?));
        }
    }
    Ok(sites)
}

/// Test-only modules the generic test-path rule does not name.
fn is_test_support(relative: &str) -> bool {
    relative.split('/').any(|part| part.ends_with("_tests"))
        || relative.ends_with("_witnesses.rs")
}

fn tag_in(comment: &str) -> Option<String> {
    let rest = &comment[comment.find("abi(")? + 4..];
    let tag = &rest[..rest.find("):")?];
    TAGS.contains(&tag).then(|| tag.to_owned())
}

fn scan_source(path: &str, text: &str) -> Vec<Site> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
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
        if TOKENS.iter().any(|token| code.contains(token)) {
            let tag = tag_in(&comment).or_else(|| above.iter().rev().find_map(|c| tag_in(c)));
            out.push(Site {
                path: path.to_owned(),
                line: index + 1,
                text: normalize(&code),
                tag,
            });
        }
        above.clear();
        index += 1;
    }
    out
}

fn render_baseline(sites: &[Site]) -> String {
    let mut keys: Vec<String> = sites.iter().filter(|s| s.tag.is_none()).map(Site::key).collect();
    keys.sort();
    let mut out = String::from(
        "# Generated by `cargo xtask abi-branches --write`. Untagged `UserAbi::Linux` /\n\
         # `UserAbi::Windows` sites that existed when the ratchet was introduced: path,\n\
         # normalized code. Remove a line by removing or tagging the site; never add one by hand.\n",
    );
    for key in keys {
        out.push_str(&key);
        out.push('\n');
    }
    out
}

fn check_against_baseline(root: &Path, sites: &[Site]) -> Result<()> {
    let text = fs::read_to_string(root.join(BASELINE)).with_context(|| {
        format!("{BASELINE} is missing; run `cargo xtask abi-branches --write` to create it")
    })?;
    let mut remaining: BTreeMap<String, usize> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        *remaining.entry(line.to_owned()).or_insert(0) += 1;
    }
    let mut added: Vec<&Site> = Vec::new();
    for site in sites.iter().filter(|s| s.tag.is_none()) {
        match remaining.get_mut(&site.key()) {
            Some(count) if *count > 0 => *count -= 1,
            _ => added.push(site),
        }
    }
    let stale: Vec<&String> =
        remaining.iter().filter(|(_, count)| **count > 0).map(|(key, _)| key).collect();
    if added.is_empty() && stale.is_empty() {
        return Ok(());
    }
    let mut message = String::new();
    if !added.is_empty() {
        message.push_str(
            "new branch on the process ABI. Share the code between personalities, or justify \
             the site with `// abi(<dispatch|identity|guard|policy>): <reason>`:\n",
        );
        for site in added.iter().take(40) {
            message.push_str(&format!("  {}:{} {}\n", site.path, site.line, site.text));
        }
    }
    if !stale.is_empty() {
        message.push_str(&format!(
            "{} baseline entr{} no longer match the source (a site was removed, tagged or \
             edited); run `cargo xtask abi-branches --write` and review the diff:\n",
            stale.len(),
            if stale.len() == 1 { "y" } else { "ies" }
        ));
        for key in stale.iter().take(40) {
            message.push_str(&format!("  {}\n", key.replace('\t', "  ")));
        }
    }
    bail!("{message}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untagged_sites_are_found_and_tagged_sites_are_accepted() {
        let source = "fn a(abi: UserAbi) {\n    if abi == UserAbi::Windows { x(); }\n    // abi(guard): Windows only\n    if abi != UserAbi::Windows { return; }\n    let y = abi == UserAbi::Linux; // abi(policy): reason\n}\n#[cfg(test)]\nmod t { fn b() { UserAbi::Linux; } }\n";
        let sites = scan_source("kernel/x/src/a.rs", source);
        assert_eq!(sites.len(), 3, "the cfg(test) module is skipped");
        assert_eq!(sites[0].tag, None);
        assert_eq!(sites[1].tag.as_deref(), Some("guard"));
        assert_eq!(sites[2].tag.as_deref(), Some("policy"));
    }

    #[test]
    fn an_unknown_tag_is_not_accepted() {
        let sites = scan_source("kernel/x/src/a.rs", "// abi(because): nope\nlet z = UserAbi::Linux;\n");
        assert_eq!(sites[0].tag, None);
    }
}
