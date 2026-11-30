//! Retargets the production files named by `formal/ring-proofs.tsv`.
//!
//! The proof crate never carries its own copy of a production algorithm. This
//! script reads each registered file, cuts the trailing `#[cfg(test)]` /
//! `#[cfg(kani)]` modules, applies the registered `rule` rows (exact text, must
//! match) and, for loom and shuttle, swaps the atomics and the spin hint for the
//! tool's and drops `const` from `fn`. The result is written under `OUT_DIR` and
//! included by `src/lib.rs`.
use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

struct Source {
    id: String,
    group: String,
    variants: Vec<String>,
    path: String,
}

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo = manifest.join("../..").canonicalize().unwrap();
    let registry = repo.join("formal/ring-proofs.tsv");
    println!("cargo:rerun-if-changed={}", registry.display());
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());

    let mut sources = Vec::new();
    let mut rules: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut registry_text = fs::read_to_string(&registry).unwrap();
    let parts = repo.join("formal/ring-proofs.d");
    println!("cargo:rerun-if-changed={}", parts.display());
    let mut part_files: Vec<_> = fs::read_dir(&parts).unwrap().map(|e| e.unwrap().path()).collect();
    part_files.sort();
    for part in part_files {
        println!("cargo:rerun-if-changed={}", part.display());
        registry_text.push('\n');
        registry_text.push_str(&fs::read_to_string(&part).unwrap());
    }
    for line in registry_text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols[0] {
            "source" => {
                assert!(cols.len() == 7, "source row needs 7 columns: {line}");
                sources.push(Source {
                    id: cols[1].into(),
                    group: cols[2].into(),
                    variants: cols[4].split(',').map(String::from).collect(),
                    path: cols[5].into(),
                });
            }
            "rule" => {
                assert!(cols.len() == 4, "rule row needs 4 columns: {line}");
                rules.entry(cols[1].into()).or_default().push((cols[2].into(), cols[3].into()));
            }
            "mirror" => {
                assert!(cols.len() == 4, "mirror row needs 4 columns: {line}");
                let file = repo.join(cols[2]);
                println!("cargo:rerun-if-changed={}", file.display());
                let text = fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", cols[2]));
                let want = cols[3].replace("\\n", "\n");
                assert!(text.contains(&want), "{}: mirrored text no longer present: {want}", cols[2]);
            }
            "proof" => {}
            other => panic!("unknown registry row kind {other}"),
        }
    }

    let mut mods: BTreeMap<(String, String), String> = BTreeMap::new();
    for source in &sources {
        let path = repo.join(&source.path);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", source.path));
        // Cut the trailing test/proof modules only: a `#[cfg(test)]` that gates a
        // module or `extern crate` (the test scaffolding) or any `#[cfg(kani)]`.
        // A `#[cfg(test)]` function elsewhere in the file stays.
        let lines: Vec<&str> = text.lines().collect();
        let mut offset = 0usize;
        let mut cut = text.len();
        for (index, line) in lines.iter().enumerate() {
            let next = lines.get(index + 1).copied().unwrap_or("");
            if *line == "#[cfg(kani)]"
                || (*line == "#[cfg(test)]" && (next.starts_with("mod ") || next.starts_with("extern crate")))
            {
                cut = offset;
                break;
            }
            offset += line.len() + 1;
        }
        let mut body = text[..cut].to_string();
        assert!(!body.contains("#[cfg(test)]\nmod "), "{}: test module must be trailing", source.path);
        for (from, to) in rules.get(&source.id).into_iter().flatten() {
            assert!(body.contains(from.as_str()), "{}: rule text no longer present: {from}", source.path);
            body = body.replace(from.as_str(), to);
        }
        for variant in &source.variants {
            let mut text = body.clone();
            if variant != "kani" {
                text = text
                    .replace("core::sync::atomic", &format!("{variant}::sync::atomic"))
                    .replace("core::hint::", &format!("{variant}::hint::"))
                    .replace("const fn", "fn");
                assert!(
                    !text.contains("core::sync::atomic"),
                    "{}: atomics not fully retargeted",
                    source.path
                );
            }
            let dir = out.join(variant);
            fs::create_dir_all(&dir).unwrap();
            let file = dir.join(format!("{}.rs", source.id));
            fs::write(&file, text).unwrap();
            let list = mods.entry((variant.clone(), source.group.clone())).or_default();
            writeln!(list, "#[path = {:?}]\npub mod {};", file.display().to_string(), source.id).unwrap();
        }
    }
    let mut groups: Vec<String> = ["root", "ipc", "mm", "lane_ps", "lane_mm", "lane_ipc", "lane_r3", "lane_ps2", "lane_mm2", "lane_ipc2", "lane_sb", "lane_p1", "lane_p2", "lane_p3"].iter().map(|g| g.to_string()).collect();
    for source in &sources {
        if !groups.contains(&source.group) {
            groups.push(source.group.clone());
        }
    }
    for variant in ["kani", "loom", "shuttle"] {
        for group in &groups {
            let text = mods.remove(&(variant.to_string(), group.clone())).unwrap_or_default();
            fs::write(out.join(format!("mods_{variant}_{group}.rs")), text).unwrap();
        }
    }
}
