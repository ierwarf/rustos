use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use serde::Serialize;

use super::registry::{ContractRegistry, ProductScenarioStep};
use crate::{Result, kvm::VerifiedDvmManifest};

#[derive(Clone, Copy, Debug)]
pub(crate) struct KvmRuntimeObservation {
    pub elapsed_ms: u64,
    pub storage: bool,
    pub input: bool,
    pub display: bool,
    pub network: bool,
    pub ui_budget: bool,
    pub storage_only: bool,
    /// Publish the functional acceptance artifact instead of the interactive
    /// artifact. Per-step timing remains explicitly advisory in this trace
    /// lane; the CLI's independent startup deadline still bounds liveness.
    /// A successful replay is not proof of the product's timing SLO.
    pub acceptance_artifact: bool,
}

#[derive(Serialize)]
struct RuntimeEvent<'a> {
    schema: &'static str,
    run_id: u64,
    topology: &'a str,
    scenario: &'a str,
    sequence: usize,
    step: &'a str,
    flow: &'a str,
    transition: &'a str,
    model: &'a str,
    log: &'a str,
    marker: &'a str,
    evidence: &'a str,
    requires: &'a [String],
    outcome: &'static str,
    guest_ts_us: u64,
    elapsed_ms: u64,
    deadline_ms: u64,
    source_line: usize,
    host_run_elapsed_ms: u64,
    network_exercised: bool,
    fps_proof: bool,
    source_tree_sha256: &'a str,
    rustos_boot_image_sha256: &'a str,
    dvm_manifest_sha256: &'a str,
}

pub(crate) fn record_kvm_runtime_trace(
    root: &Path,
    observation: KvmRuntimeObservation,
    rustos_log_path: &Path,
    dvm_log_path: &Path,
    launched_image: &Path,
    dvm_manifest: &VerifiedDvmManifest,
) -> Result<()> {
    let topology = if observation.storage_only {
        "storage-dvm"
    } else if observation.storage && observation.display {
        "qemu-commercial"
    } else {
        "qemu-control"
    };
    if topology == "qemu-commercial" && !observation.input {
        bail!("commercial KVM runtime evidence lacks the authenticated input topology");
    }

    let registry = ContractRegistry::load(root)?;
    registry.validate(root)?;
    let source_tree_sha256 = super::evidence::source_tree_hash(root)?;
    let rustos_boot_image_sha256 = super::evidence::hash_file(launched_image)
        .context("hash launched RustOS boot image for runtime evidence")?;
    // Preserve the digest of the bytes that passed artifact verification.
    // The replay checker independently reads the exact selected path.
    let dvm_manifest_sha256 = dvm_manifest.sha256();
    let topology_contract = registry
        .manifest
        .topologies
        .get(topology)
        .with_context(|| format!("runtime trace uses unregistered topology {topology}"))?;
    let mut steps = registry
        .scenarios
        .iter()
        .filter(|step| {
            step.topology == topology && step.scenario == topology_contract.runtime_scenario
        })
        .collect::<Vec<_>>();
    steps.sort_by_key(|step| step.sequence);
    if steps.is_empty() {
        bail!(
            "runtime trace topology {topology} has no scenario {}",
            topology_contract.runtime_scenario
        );
    }

    let rustos_log = fs::read_to_string(rustos_log_path)
        .with_context(|| format!("read {}", rustos_log_path.display()))?;
    let dvm_log = fs::read_to_string(dvm_log_path)
        .with_context(|| format!("read {}", dvm_log_path.display()))?;
    let rustos_lines = rustos_log.lines().collect::<Vec<_>>();
    let dvm_lines = dvm_log.lines().collect::<Vec<_>>();
    let mut observed_guest_ts_us = std::collections::BTreeMap::<&str, u64>::new();

    let run_id = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as u64;
    let artifact_dir = root.join("build/formal/runtime-traces");
    fs::create_dir_all(&artifact_dir)?;
    // Never replay a shared filename: independent lanes may finish together.
    // Keep each verified trace beside the exact launch's private logs.
    let private_dir = rustos_log_path.parent().context("runtime log lacks a launch directory")?
        .join("runtime-traces");
    fs::create_dir_all(&private_dir)?;
    let sequence = TRACE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let run_name = format!("kvm-{run_id}-{}-{sequence}", std::process::id());
    // Interactive observations must not replace the functional acceptance
    // artifact. Both kinds keep their recorded timestamps and advisory timing
    // classification; replay validates causal, identity and source bindings.
    let artifact_name = if observation.acceptance_artifact { "kvm-p0" } else { "kvm-p0-interactive" };
    let trace = private_dir.join(format!("{run_name}.jsonl"));
    let mut output = Vec::new();
    for step in steps {
        let not_before_us = required_timestamp_us(step, &observed_guest_ts_us)?;
        let (line_number, guest_ts_us) = match step.log.as_str() {
            "rustos" => find_structured_step(&rustos_lines, step, not_before_us)?,
            "dvm" => find_structured_step(&dvm_lines, step, not_before_us)?,
            other => bail!(
                "runtime trace step {} uses unsupported log {other}",
                step.step
            ),
        };
        for required in step.requires.iter().filter(|required| *required != "START") {
            let required_ts_us =
                observed_guest_ts_us
                    .get(required.as_str())
                    .with_context(|| {
                        format!(
                            "runtime trace step {} requires unobserved predecessor {required}",
                            step.step
                        )
                    })?;
            if guest_ts_us < *required_ts_us {
                bail!(
                    "runtime trace dependency moved backwards at {}: {} < {} us from {required}",
                    step.step,
                    guest_ts_us,
                    required_ts_us
                );
            }
        }
        let elapsed_ms = guest_ts_us.saturating_add(999) / 1_000;
        if elapsed_ms > step.deadline_ms {
            // Per-step boot deadlines are measurement fields, not acceptance
            // failures. The outer QEMU timeout remains the bounded liveness
            // gate and missing/out-of-order milestones still fail closed.
            println!(
                "xtask: runtime trace step {} landed after its advisory deadline: {} > {} ms",
                step.step, elapsed_ms, step.deadline_ms
            );
        }
        observed_guest_ts_us.insert(step.step.as_str(), guest_ts_us);
        let event = RuntimeEvent {
            schema: "rustos-formal-runtime-event-v5",
            run_id,
            topology,
            scenario: step.scenario.as_str(),
            sequence: step.sequence,
            step: step.step.as_str(),
            flow: step.flow.as_str(),
            transition: step.transition.as_str(),
            model: step.model.as_str(),
            log: step.log.as_str(),
            marker: step.marker.as_str(),
            evidence: step.evidence.as_str(),
            requires: &step.requires,
            outcome: "success",
            guest_ts_us,
            elapsed_ms,
            deadline_ms: step.deadline_ms,
            source_line: line_number,
            host_run_elapsed_ms: observation.elapsed_ms,
            network_exercised: observation.network,
            fps_proof: observation.ui_budget,
            source_tree_sha256: &source_tree_sha256,
            rustos_boot_image_sha256: &rustos_boot_image_sha256,
            dvm_manifest_sha256,
        };
        serde_json::to_writer(&mut output, &event)?;
        output.push(b'\n');
    }
    fs::write(&trace, output)?;

    let checker = root.join("formal/check-kvm-runtime-trace.py");
    let summary = private_dir.join(format!("{run_name}-summary.json"));
    let mut command = Command::new("python3");
    command.arg(checker).arg(&trace).arg("--deadlines-advisory")
        .arg("--boot-image").arg(launched_image)
        .arg("--dvm-manifest").arg(dvm_manifest.path());
    let status = command
        .args(["--registry"])
        .arg(root.join("formal/product-scenarios.tsv"))
        .args(["--root"])
        .arg(root)
        .args(["--topology", topology, "--summary"])
        .arg(&summary)
        .status()
        .context("replay KVM P0 runtime trace")?;
    if !status.success() {
        bail!("KVM P0 runtime trace did not conform to its product scenario; trace={}", trace.display());
    }
    // Only fully replayed output becomes the optional gate artifact. Copy to
    // a unique file on the destination filesystem, then atomically replace.
    publish_verified_trace(&trace, &artifact_dir.join(format!("{artifact_name}.jsonl")), &run_name)?;
    publish_verified_trace(&summary, &artifact_dir.join(format!("{artifact_name}-summary.json")), &run_name)?;
    println!("xtask: runtime trace timing=advisory evidence={}", trace.display());
    Ok(())
}

static TRACE_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn publish_verified_trace(source: &Path, destination: &Path, run_name: &str) -> Result<()> {
    let temporary = destination.with_extension(format!("{run_name}.tmp"));
    let result = (|| {
        fs::copy(source, &temporary)?;
        fs::rename(&temporary, destination)?;
        Ok(())
    })();
    if result.is_err() { let _ = fs::remove_file(&temporary); }
    result
}

fn required_timestamp_us(
    step: &ProductScenarioStep,
    observed: &std::collections::BTreeMap<&str, u64>,
) -> Result<u64> {
    let mut not_before_us = 0;
    for required in step.requires.iter().filter(|required| *required != "START") {
        let timestamp_us = observed.get(required.as_str()).with_context(|| {
            format!(
                "runtime trace step {} requires unobserved predecessor {required}",
                step.step
            )
        })?;
        not_before_us = not_before_us.max(*timestamp_us);
    }
    Ok(not_before_us)
}

fn find_structured_step(
    lines: &[&str], step: &ProductScenarioStep, not_before_us: u64,
) -> Result<(usize, u64)> {
    let mut premature_us = None;
    for (offset, line) in lines.iter().enumerate() {
        if !line.contains(step.marker.as_str()) {
            continue;
        }
        let milestone = verified_milestone(line).with_context(|| {
            format!(
                "runtime marker {} for step {} is not one complete kernel-stamped milestone frame",
                step.marker, step.step
            )
        })?;
        if !milestone_evidence_matches(milestone.semantic, step.evidence.as_str()) {
            bail!(
                "runtime marker {} for step {} does not satisfy evidence contract {}",
                step.marker,
                step.step,
                step.evidence
            );
        }
        // Repeated markers can precede the scenario's prerequisite (for
        // example, a different image was sealed before the storage barrier).
        // Validate framing and evidence even for those earlier occurrences;
        // accept only a witness after every selected prerequisite.
        if milestone.timestamp_us < not_before_us {
            premature_us.get_or_insert(milestone.timestamp_us);
            continue;
        }
        return Ok((offset + 1, milestone.timestamp_us));
    }
    if let Some(timestamp_us) = premature_us {
        bail!(
            "runtime trace dependency moved backwards at {}: no eligible repeat after {not_before_us} us (earlier marker {timestamp_us} us)",
            step.step
        );
    }
    bail!(
        "runtime trace is missing scenario marker {} for step {}",
        step.marker,
        step.step
    )
}

const MILESTONE_PREFIX: &str = "milestone-begin v=1 ";
const MILESTONE_CHECKSUM_PREFIX: &str = " checksum=";
const MILESTONE_SUFFIX: &str = " milestone-end\"";
const FNV1A64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A64_PRIME: u64 = 0x0000_0100_0000_01b3;

struct VerifiedMilestone<'a> {
    semantic: &'a str,
    timestamp_us: u64,
}

fn verified_milestone(line: &str) -> Option<VerifiedMilestone<'_>> {
    let semantic_start = line.find(MILESTONE_PREFIX)?;
    let checksum_offset =
        semantic_start + line[semantic_start..].find(MILESTONE_CHECKSUM_PREFIX)?;
    let checksum_start = checksum_offset.checked_add(MILESTONE_CHECKSUM_PREFIX.len())?;
    let checksum_end = checksum_start.checked_add(16)?;
    let expected = u64::from_str_radix(line.get(checksum_start..checksum_end)?, 16).ok()?;
    if line.get(checksum_end..)? != MILESTONE_SUFFIX
        || fnv1a64(line[semantic_start..checksum_offset].as_bytes()) != expected
    {
        return None;
    }
    let semantic = &line[semantic_start..checksum_offset];
    let timestamp_us = semantic.split_ascii_whitespace().find_map(|field| {
        field
            .strip_prefix("ts_us=")
            .and_then(|value| value.parse().ok())
    })?;
    Some(VerifiedMilestone {
        semantic,
        timestamp_us,
    })
}

pub(crate) fn verified_milestones_in_order(log: &str, markers: &[&str]) -> bool {
    let mut frames = log.lines().filter_map(verified_milestone);
    let mut not_before = 0;
    for marker in markers {
        let Some(frame) = frames.find(|frame| {
            frame.timestamp_us >= not_before
                && frame.semantic.split_ascii_whitespace().any(|field| field == *marker)
        }) else { return false; };
        not_before = frame.timestamp_us;
    }
    true
}

fn milestone_evidence_matches(semantic: &str, contract: &str) -> bool {
    let mut fields = std::collections::BTreeMap::new();
    for field in semantic.split_ascii_whitespace().skip(2) {
        let Some((key, value)) = field.split_once('=') else {
            return false;
        };
        if fields.insert(key, value).is_some() {
            return false;
        }
    }
    match contract {
        "none" => !fields.contains_key("evidence_v"),
        "executable-snapshot-v1" => {
            fields.get("evidence_v") == Some(&"1")
                && fields.get("backing") == Some(&"dvm-volume")
                && fields.get("provider_service") == Some(&"2")
                && [
                    "provider_generation",
                    "storage_epoch",
                    "mount_generation",
                    "request_id",
                ]
                .iter()
                .all(|key| {
                    fields
                        .get(*key)
                        .and_then(|value| value.parse::<u64>().ok())
                        .is_some_and(|value| value != 0)
                })
                && fields.get("sha256").is_some_and(|digest| {
                    digest.len() == 64
                        && digest
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                        && digest.bytes().any(|byte| byte != b'0')
                })
        }
        _ => false,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(FNV1A64_OFFSET_BASIS, |checksum, byte| {
        (checksum ^ u64::from(*byte)).wrapping_mul(FNV1A64_PRIME)
    })
}

#[cfg(test)]
mod tests {
    use super::{
        FNV1A64_OFFSET_BASIS, FNV1A64_PRIME, ProductScenarioStep, find_structured_step,
        milestone_evidence_matches, required_timestamp_us, verified_milestone,
        verified_milestones_in_order,
    };

    #[test]
    fn parallel_lanes_publish_complete_verified_files_without_sharing_replay_input() {
        let directory = tempfile::tempdir().unwrap();
        let first = directory.path().join("first.jsonl");
        let second = directory.path().join("second.jsonl");
        let destination = directory.path().join("kvm-p0.jsonl");
        let a = vec![b'a'; 128 * 1024];
        let b = vec![b'b'; 128 * 1024];
        std::fs::write(&first, &a).unwrap();
        std::fs::write(&second, &b).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let mut handles = Vec::new();
        for (name, source) in [("first", first.clone()), ("second", second.clone())] {
            let barrier = barrier.clone();
            let destination = destination.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                super::publish_verified_trace(&source, &destination, name).unwrap();
            }));
        }
        barrier.wait();
        for handle in handles { handle.join().unwrap(); }
        let published = std::fs::read(destination).unwrap();
        assert!(published == a || published == b);
        assert_eq!(std::fs::read(first).unwrap(), a);
        assert_eq!(std::fs::read(second).unwrap(), b);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 3);
    }

    fn framed(semantic: &str) -> String {
        let checksum = semantic
            .as_bytes()
            .iter()
            .fold(FNV1A64_OFFSET_BASIS, |value, byte| {
                (value ^ u64::from(*byte)).wrapping_mul(FNV1A64_PRIME)
            });
        format!("seq=7 msg=\"{semantic} checksum={checksum:016x} milestone-end\"")
    }

    fn step() -> ProductScenarioStep {
        ProductScenarioStep {
            scenario: "interactive-boot".into(), topology: "qemu-commercial".into(),
            sequence: 4, step: "executable-snapshot".into(),
            flow: "commercial-product-boot".into(), transition: "executable-snapshot".into(),
            model: "product-boot/ProductBoot".into(), log: "rustos".into(),
            marker: "name=product-executable-snapshot-sealed".into(),
            evidence: "executable-snapshot-v1".into(),
            requires: vec!["storage-data-plane".into()], deadline_ms: 4500,
        }
    }

    fn snapshot(timestamp: u64) -> String {
        framed(&format!("milestone-begin v=1 output_seq=7 seq=3 ts_us={timestamp} tick=9 cat=compat name=product-executable-snapshot-sealed arg0=0x1 arg1=0x2 pid=71 tid=72 dropped=0 discarded_bytes=0 evidence_v=1 backing=dvm-volume provider_service=2 provider_generation=7 storage_epoch=8 mount_generation=9 request_id=10 sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
    }

    #[test]
    fn causal_selection_requires_every_predecessor_and_uses_the_latest_bound() {
        let mut step = step();
        step.requires = vec!["START".into(), "first".into(), "second".into()];
        let observed = std::collections::BTreeMap::from([("first", 9), ("second", 100)]);
        assert_eq!(required_timestamp_us(&step, &observed).unwrap(), 100);
        assert!(required_timestamp_us(&step, &std::collections::BTreeMap::from([("first", 9)])).is_err());
        step.requires = vec!["START".into()];
        assert_eq!(required_timestamp_us(&step, &std::collections::BTreeMap::new()).unwrap(), 0);
    }

    #[test]
    fn causal_selection_uses_the_first_verified_repeat_after_every_predecessor() {
        let early = snapshot(99);
        let eligible = snapshot(100);
        let later = snapshot(101);
        assert_eq!(find_structured_step(&[&early, &eligible, &later], &step(), 100).unwrap(), (2, 100));
        assert_eq!(find_structured_step(&[&early], &step(), 99).unwrap(), (1, 99));
    }

    #[test]
    fn causal_selection_refuses_a_trace_with_only_premature_or_missing_markers() {
        let early = snapshot(99);
        assert!(find_structured_step(&[&early], &step(), 100).is_err());
        assert!(find_structured_step(&[], &step(), 100).is_err());
    }

    #[test]
    fn causal_selection_does_not_hide_malformed_or_wrong_identity_evidence() {
        let early = snapshot(99);
        let eligible = snapshot(100);
        let corrupt = early.replace("arg1=0x2", "arg1=0x3");
        assert!(find_structured_step(&[&corrupt, &eligible], &step(), 100).is_err());
        let incomplete = framed("milestone-begin v=1 output_seq=7 seq=3 ts_us=99 tick=9 cat=compat name=product-executable-snapshot-sealed arg0=0x1 arg1=0x2 pid=71 tid=72 dropped=0 discarded_bytes=0");
        assert!(find_structured_step(&[&incomplete, &eligible], &step(), 100).is_err());
        let wrong_identity = framed(&verified_milestone(&early).unwrap().semantic
            .replace("provider_service=2", "provider_service=3"));
        assert!(verified_milestone(&wrong_identity).is_some());
        assert!(find_structured_step(&[&wrong_identity, &eligible], &step(), 100).is_err());
    }

    #[test]
    fn product_trace_accepts_only_complete_checksumming_milestone_frames() {
        let complete = framed(
            "milestone-begin v=1 output_seq=7 seq=3 ts_us=4999123 tick=9 cat=compat name=product-first-frame arg0=0x1 arg1=0x2 pid=71 tid=72 dropped=0 discarded_bytes=0",
        );
        assert_eq!(
            verified_milestone(&complete).map(|milestone| milestone.timestamp_us),
            Some(4_999_123)
        );
        assert!(verified_milestone("wayclick: first frame presented").is_none());
        assert!(verified_milestone(&complete.replacen("arg1=0x2", "arg1=0x3", 1)).is_none());
    }

    #[test]
    fn bootstrap_requires_complete_ordered_milestones() {
        let clock = framed("milestone-begin v=1 ts_us=10 name=clocksource-ready");
        let root = framed("milestone-begin v=1 ts_us=20 name=product-root-core-ready");
        let early_root = framed("milestone-begin v=1 ts_us=9 name=product-root-core-ready");
        let markers = ["name=clocksource-ready", "name=product-root-core-ready"];
        assert!(verified_milestones_in_order(&format!("{clock}\n{root}"), &markers));
        assert!(!verified_milestones_in_order(&format!("{root}\n{clock}"), &markers));
        assert!(!verified_milestones_in_order(&format!("{clock}\n{early_root}"), &markers));
        assert!(!verified_milestones_in_order(&format!("{clock}\nname=product-root-core-ready"), &markers));
    }

    #[test]
    fn executable_snapshot_evidence_requires_every_kernel_stamped_identity_field() {
        let semantic = "milestone-begin v=1 output_seq=7 seq=3 ts_us=99 tick=9 cat=compat name=product-executable-snapshot-sealed arg0=0x1 arg1=0x2 pid=71 tid=72 dropped=0 discarded_bytes=0 evidence_v=1 backing=dvm-volume provider_service=2 provider_generation=7 storage_epoch=8 mount_generation=9 request_id=10 sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(milestone_evidence_matches(
            semantic,
            "executable-snapshot-v1"
        ));
        assert!(!milestone_evidence_matches(
            semantic.replacen("storage_epoch=8 ", "", 1).as_str(),
            "executable-snapshot-v1"
        ));
        assert!(!milestone_evidence_matches(
            semantic
                .replacen("backing=dvm-volume", "backing=bootstrap", 1)
                .as_str(),
            "executable-snapshot-v1"
        ));
    }
}
