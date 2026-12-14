//! Host-only source cost ratchet for reviewed RustOS hot-path boundaries.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

mod syntax;

const VERSION: u32 = 1;
const CONTRACT: &str = "docs/ai/performance/static-costs.toml";
const BASELINE: &str = "docs/ai/performance/static-cost-baseline.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    version: u32,
    effects: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    quantities: BTreeMap<String, Quantity>,
    scope: Vec<Scope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Quantity {
    arg: usize,
    unit: QuantityUnit,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum QuantityUnit {
    Bytes,
    Elements,
}

impl QuantityUnit {
    fn name(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Elements => "elements",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    id: String,
    domain: String,
    path: PathBuf,
    symbol: String,
    unit: String,
}

/// JSON columns: total sites, sites inside a loop/callback, sum of known
/// syntactic visits, sites whose visit count is unknown. The third column is
/// *partial* whenever the fourth is nonzero, and never includes callee work.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct Cost([u64; 4]);

impl Cost {
    fn record(&mut self, site: &syntax::Site) -> Result<()> {
        let visits = site.max_visits;
        for (count, delta) in self.0.iter_mut().zip([
            1,
            u64::from(site.repeated),
            visits.unwrap_or(0),
            u64::from(visits.is_none()),
        ]) {
            *count = count.checked_add(delta).context("static cost overflow")?;
        }
        Ok(())
    }

    fn exceeds(self, limit: Self) -> bool {
        self.0
            .into_iter()
            .zip(limit.0)
            .any(|(cost, limit)| cost > limit)
    }
}

type Counters = BTreeMap<String, Cost>;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    version: u32,
    scopes: BTreeMap<String, Ceiling>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ceiling {
    path: PathBuf,
    symbol: String,
    costs: Counters,
}

#[derive(Serialize)]
struct Evidence<'a> {
    scope: &'a Scope,
    source_sha256: String,
    costs: Counters,
    sites: Vec<ClassifiedSite>,
}

#[derive(Serialize)]
struct ClassifiedSite {
    bucket: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    quantity: Option<QuantityEvidence>,
    #[serde(flatten)]
    site: syntax::Site,
}

#[derive(Serialize)]
struct QuantityEvidence {
    bucket: String,
    unit: QuantityUnit,
    operand: syntax::Operand,
    /// Only when both the quantity and the local visit bound are literals.
    max_quantity: Option<u64>,
}

#[derive(Serialize)]
struct Report<'a> {
    version: u32,
    scopes: Vec<Evidence<'a>>,
    failures: Vec<String>,
}

impl Contract {
    fn selectors(&self) -> Result<BTreeMap<&str, &str>> {
        ensure!(
            self.version == VERSION,
            "unsupported static cost contract version {}",
            self.version
        );
        ensure!(!self.scope.is_empty(), "static cost contract has no scopes");
        ensure!(
            !self.effects.is_empty(),
            "static cost contract has no effects"
        );
        let mut selectors = BTreeMap::new();
        for (effect, calls) in &self.effects {
            ensure!(
                !effect.is_empty() && !calls.is_empty(),
                "effect {effect:?} has no selectors"
            );
            for call in calls {
                ensure!(
                    ["fn:", "method:", "control:"]
                        .iter()
                        .any(|p| call.starts_with(p) && call.len() > p.len()),
                    "invalid selector {call:?} for {effect} (macro and indirect calls must stay opaque)"
                );
                ensure!(
                    selectors.insert(call.as_str(), effect.as_str()).is_none(),
                    "duplicate selector {call}"
                );
            }
        }
        for selector in self.quantities.keys() {
            ensure!(
                selector.starts_with("fn:") && selectors.contains_key(selector.as_str()),
                "quantity requires a reviewed function selector: {selector}"
            );
        }
        let mut ids = BTreeSet::new();
        let mut anchors = BTreeSet::new();
        for scope in &self.scope {
            ensure!(
                !scope.id.is_empty()
                    && !scope.domain.is_empty()
                    && !scope.unit.is_empty()
                    && !scope.symbol.is_empty(),
                "incomplete cost scope {scope:?}"
            );
            ensure!(ids.insert(&scope.id), "duplicate scope {}", scope.id);
            ensure!(
                anchors.insert((&scope.path, &scope.symbol)),
                "duplicate anchor {}:{}",
                scope.path.display(),
                scope.symbol
            );
            ensure!(
                scope.path.extension().is_some_and(|ext| ext == "rs")
                    && scope
                        .path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_))),
                "scope {} needs a repository-relative Rust path",
                scope.id
            );
        }
        Ok(selectors)
    }
}

fn classify(site: &syntax::Site, selectors: &BTreeMap<&str, &str>) -> String {
    let specific = site.receiver.as_ref().map(|receiver| {
        format!(
            "{receiver}.{}",
            site.selector
                .strip_prefix("method:")
                .expect("method receiver")
        )
    });
    let specific = specific.as_ref().map(|s| format!("method:{s}"));
    if let Some(effect) = specific
        .as_deref()
        .and_then(|s| selectors.get(s))
        .or_else(|| selectors.get(site.selector.as_str()))
    {
        format!("effect:{effect}")
    } else {
        format!("opaque:{}", specific.as_deref().unwrap_or(&site.selector))
    }
}

fn analyze<'a>(root: &Path, contract: &'a Contract) -> Result<Report<'a>> {
    let selectors = contract.selectors()?;
    let mut files = BTreeMap::new();
    let mut scopes = Vec::new();
    let mut failures = Vec::new();
    for scope in &contract.scope {
        let result = (|| -> Result<Evidence<'a>> {
            let file = match files.entry(&scope.path) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let source = fs::read_to_string(root.join(&scope.path))?;
                    let digest = format!("{:x}", Sha256::digest(source.as_bytes()));
                    entry.insert((
                        syn::parse_file(&source).context("parse Rust source")?,
                        digest,
                    ))
                }
            };
            let mut costs = Counters::new();
            let sites = syntax::inventory(&file.0, &scope.symbol)?
                .into_iter()
                .map(|mut site| {
                    let bucket = classify(&site, &selectors);
                    costs.entry(bucket.clone()).or_default().record(&site)?;
                    let quantity = if let Some(quantity) = contract.quantities.get(&site.selector) {
                        ensure!(
                            quantity.arg < site.arguments.len(),
                            "{} has no size argument {} at line {}",
                            site.selector,
                            quantity.arg,
                            site.line
                        );
                        let operand = site.arguments.swap_remove(quantity.arg);
                        // A changed size expression is reviewable even when its
                        // value is not statically resolved in the local body.
                        let digest = Sha256::digest(operand.expression.as_bytes());
                        let size_bucket = format!(
                            "quantity:{}:{}#{digest:x}",
                            quantity.unit.name(),
                            site.selector
                        );
                        costs
                            .entry(size_bucket.clone())
                            .or_default()
                            .record(&site)?;
                        let max_quantity = operand
                            .literal
                            .zip(site.max_visits)
                            .and_then(|(amount, visits)| amount.checked_mul(visits));
                        Some(QuantityEvidence {
                            bucket: size_bucket,
                            unit: quantity.unit,
                            operand,
                            max_quantity,
                        })
                    } else {
                        None
                    };
                    site.arguments.clear();
                    Ok(ClassifiedSite {
                        bucket,
                        quantity,
                        site,
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Evidence {
                scope,
                source_sha256: file.1.clone(),
                costs,
                sites,
            })
        })();
        match result {
            Ok(evidence) => scopes.push(evidence),
            Err(err) => failures.push(format!(
                "{} ({}:{}): {err:#}",
                scope.id,
                scope.path.display(),
                scope.symbol
            )),
        }
    }
    Ok(Report {
        version: VERSION,
        scopes,
        failures,
    })
}

fn compare(report: &mut Report<'_>, baseline: &Baseline) {
    if baseline.version != VERSION {
        report.failures.push(format!(
            "unsupported static cost baseline version {}",
            baseline.version
        ));
        return;
    }
    let mut seen = BTreeSet::new();
    for evidence in &report.scopes {
        let scope = evidence.scope;
        seen.insert(&scope.id);
        let Some(ceiling) = baseline.scopes.get(&scope.id) else {
            report
                .failures
                .push(format!("{}: missing reviewed baseline", scope.id));
            continue;
        };
        if ceiling.path != scope.path || ceiling.symbol != scope.symbol {
            report.failures.push(format!(
                "{}: moved anchor requires renewed review",
                scope.id
            ));
            continue;
        }
        for (bucket, actual) in &evidence.costs {
            let limit = ceiling.costs.get(bucket).copied().unwrap_or_default();
            if actual.exceeds(limit) {
                let lines = evidence
                    .sites
                    .iter()
                    .filter(|site| {
                        &site.bucket == bucket
                            || site.quantity.as_ref().is_some_and(|q| &q.bucket == bucket)
                    })
                    .map(|site| site.site.line.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                report.failures.push(format!(
                    "{}: {bucket} {:?} exceeds {:?} ({} lines {lines})",
                    scope.id,
                    actual.0,
                    limit.0,
                    scope.path.display(),
                ));
            }
        }
    }
    for id in baseline.scopes.keys() {
        if !seen.contains(id) {
            report
                .failures
                .push(format!("{id}: reviewed scope missing from inventory"));
        }
    }
}

fn candidate(report: &Report<'_>) -> Baseline {
    Baseline {
        version: VERSION,
        scopes: report
            .scopes
            .iter()
            .map(|e| {
                (
                    e.scope.id.clone(),
                    Ceiling {
                        path: e.scope.path.clone(),
                        symbol: e.scope.symbol.clone(),
                        costs: e.costs.clone(),
                    },
                )
            })
            .collect(),
    }
}

fn write_new(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create new evidence file {}", path.display()))?;
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    Ok(())
}

pub(crate) fn run(
    root: &Path,
    report_path: Option<&Path>,
    candidate_path: Option<&Path>,
) -> Result<()> {
    let contract: Contract = toml::from_str(&fs::read_to_string(root.join(CONTRACT))?)
        .context("read static cost contracts")?;
    let mut report = analyze(root, &contract)?;
    if let Some(path) = candidate_path {
        // Create-new protects the live baseline, including via symlinks. A
        // candidate name must be different even on initial bootstrap.
        ensure!(
            path.file_name() != Path::new(BASELINE).file_name(),
            "candidate must not use the active baseline filename"
        );
        if report.failures.is_empty() {
            write_new(path, &candidate(&report))?;
        } else {
            report
                .failures
                .push("will not write a partial baseline candidate".into());
        }
    }
    match fs::read(root.join(BASELINE))
        .context("read reviewed static cost baseline")
        .and_then(|bytes| {
            serde_json::from_slice(&bytes).context("parse reviewed static cost baseline")
        }) {
        Ok(baseline) => compare(&mut report, &baseline),
        Err(err) => report.failures.push(format!("{err:#}")),
    }
    if let Some(path) = report_path {
        ensure!(
            path.file_name() != Path::new(BASELINE).file_name(),
            "report must not use the active baseline filename"
        );
        write_new(path, &report)?;
    }
    for evidence in &report.scopes {
        let effects = evidence
            .costs
            .iter()
            .filter_map(|(name, cost)| {
                name.strip_prefix("effect:")
                    .map(|kind| format!("{kind}={}", cost.0[0]))
            })
            .collect::<Vec<_>>()
            .join(" ");
        let opaque = evidence
            .sites
            .iter()
            .filter(|site| site.bucket.starts_with("opaque:"))
            .count();
        let unknown = evidence
            .sites
            .iter()
            .filter(|site| site.site.max_visits.is_none())
            .count();
        println!(
            "cost-check: {}/{} [{}] {} opaque-sites={} unknown-repeat-sites={}",
            evidence.scope.domain, evidence.scope.id, evidence.scope.unit, effects, opaque, unknown
        );
    }
    for failure in &report.failures {
        eprintln!("cost-check: {failure}");
    }
    if !report.failures.is_empty() {
        bail!("{} static cost check failure(s)", report.failures.len());
    }
    println!(
        "cost-check: {} reviewed Rust boundaries passed (source operations, not timings)",
        report.scopes.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests;
