//! Ring3 syscall, scheduler, and IPC cost lane.
//!
//! - **Owner:** this lane owns only launch, parse, and report; `apps/ipcbench`
//!   owns what is measured and every probe it runs uses a published ABI.
//! - **Boundary:** guest debugcon output is untrusted text; a malformed or
//!   missing result line reports as missing rather than as a zero cost.
//! - **Lifecycle:** boot the ordinary interactive topology, wait for the
//!   harness end marker, parse the run's debugcon log, then report.
//! - **Failure:** a run that never reaches the end marker fails the lane; a
//!   probe the guest skipped is reported as skipped, never as a passing zero.
//! - **Forbidden:** no bench-only kernel path, no privileged capability grant,
//!   and no baseline rewrite without an explicit request.

use std::fs;
use std::path::Path;

use anyhow::{Context, bail};

use crate::Result;
use crate::config::Config;
use crate::kvm;

mod component_disassembly;
mod core_paths;
mod gui;
mod components;
mod lifecycle;
mod local_shadow;
mod tails;
pub(crate) use components::bench_components;
pub(crate) use core_paths::linux_guest;
use lifecycle::{
    LifecycleTotal, lifecycle_trace_holds, parse_lifecycle_milestone, render_lifecycle,
    required_lifecycle_stages,
};
use local_shadow::{
    LocalShadowTotal, parse_milestone as parse_local_shadow_milestone,
    render as render_local_shadow,
};

const BEGIN_MARKER: &str = "ipcbench: begin";
const END_MARKER: &str = "ipcbench: end";
const RESULT_PREFIX: &str = "ipcbench: result ";
const SKIP_PREFIX: &str = "ipcbench: skip ";
const TSC_PREFIX: &str = "ipcbench: tsc_khz=";

/// The probe that contains no RustOS code.
///
/// `vmexit_cpuid` is `CPUID` from ring 3: the hypervisor exit and the host's
/// handling of it, and nothing this repository can change. Every figure in this
/// lane is an *invariant-TSC tick*, which advances at a fixed rate while the
/// core clock does not, so a host that boosts higher completes the same work in
/// fewer ticks. Comparing two runs across that shift reads as a uniform
/// improvement in every probe at once. Anchoring on a probe with no code in it
/// is what tells the two apart.
const HARDWARE_ANCHOR: &str = core_paths::contract::ISOLATED_HARDWARE_ANCHORS[0].0;

/// How far the anchor may move before a comparison stops being a comparison.
///
/// Seven consecutive runs held `vmexit_cpuid` between 4,760 and 4,840 ticks --
/// under 2% -- and the eighth read 3,960, a 17% shift with no guest change,
/// alongside a 17% shift in every other probe including `null_syscall_getpid`.
/// Three percent admits ordinary run-to-run variation and rejects that.
const ANCHOR_DRIFT_TOLERANCE_PERCENT: f64 = 3.0;

/// Guest TSC granularity, measured by `tsc_overhead` as its own `min`. A probe
/// at this floor is reporting the counter, not the work.
const TSC_GRANULARITY_TICKS: u64 = 40;

/// The smallest anchor-normalized change this lane can attribute to the guest.
///
/// Measured, not assumed. Three consecutive runs of one unchanged image against
/// one baseline reported `ipc_rt_intra_process` at +1.9%, -0.5% and -0.2%, and
/// `null_syscall_getpid` -- which is the control -- at +0.1%, +5.1% and -0.2%.
/// The binary was byte-identical across all three, so every one of those
/// numbers is the instrument. `min` over twenty thousand iterations is stable;
/// what is not stable is the anchor ratio the normalization divides by, and
/// the background service traffic the probes share a CPU with.
///
/// A change smaller than this needs a phase counter, which measures one
/// operation instead of a whole round trip, or more repeats. It does not need a
/// more confident reading of one pair of runs.
const RESOLVABLE_DELTA_PERCENT: f64 = 2.0;

/// Milestone families the in-kernel phase profiles publish. A name outside this
/// list is some other milestone that happens to carry two arguments, and
/// folding it into the phase table would invent a cost that was never measured.
const PHASE_PREFIXES: [&str; 5] = [
    "ipc-call-phase-",
    "ipc-server-phase-",
    "usermem-phase-",
    "lock-phase-",
    "syscall-phase-",
];

const COUNTER_PREFIXES: [&str; 1] = ["frame-batch-"];

const IPC_FAST_COUNTER_NAMES: [&str; 33] = [
    "ipc-fast-admission-attempt",
    "ipc-fast-admission-fallback",
    "ipc-fast-reservation-published",
    "ipc-fast-handoff-committed",
    "ipc-fast-handoff-rejected",
    "ipc-fast-receiver-taken",
    "ipc-fast-reply-published",
    "ipc-fast-caller-response",
    "ipc-fast-caller-terminal-error",
    "ipc-fast-caller-deadline",
    "ipc-fast-fused-reply-published",
    "ipc-fast-rollback",
    "ipc-fast-fallback-shape",
    "ipc-fast-fallback-no-waiting-receiver",
    "ipc-fast-fallback-deadline-arm",
    "ipc-fast-fallback-scheduler",
    "ipc-fast-caller-mm-rejected",
    "ipc-fast-handoff-reject-sender",
    "ipc-fast-handoff-reject-receiver",
    "ipc-fast-handoff-reject-donation",
    "ipc-fast-handoff-reject-eligibility",
    "ipc-fast-handoff-reject-custody",
    "ipc-fast-handoff-reject-ordering",
    "ipc-fast-eligibility-reject-budget-cpu",
    "ipc-fast-eligibility-reject-context-budget",
    "ipc-fast-eligibility-reject-domain-budget",
    "ipc-fast-eligibility-reject-foreign-execution-owner",
    "ipc-fast-eligibility-reject-root-cpu",
    "ipc-fast-eligibility-reject-idle-cpu",
    "ipc-fast-eligibility-reject-affinity",
    "ipc-fast-eligibility-reject-job-stopped",
    "ipc-fast-eligibility-reject-exec-quiesced",
    "ipc-fast-eligibility-reject-invalid-context",
];

/// One parsed probe result. Cycle counts are the primary record: they survive
/// a host frequency change, while the nanosecond columns do not.
struct BenchResult {
    name: String,
    iters: u64,
    min: u64,
    p50: u64,
    p99: u64,
    max: u64,
    mean: u64,
    min_ns: u64,
    p50_ns: u64,
}

/// One in-kernel phase profile family, summed over the run.
///
/// The kernel deliberately emits cycles and samples separately rather than an
/// average, because the sample count is half the finding: it says how many
/// times one operation performs the phase.
struct PhaseTotal {
    name: String,
    cycles: u128,
    samples: u128,
}

struct CounterTotal {
    name: String,
    units: u128,
    operations: u128,
}

struct KernelTailEvent {
    is_irq: bool,
    cpu: u8,
    kind: u8,
    flags: u8,
    task_slot: u32,
    tsc: u64,
    arg0: u64,
    arg1: u64,
    has_b: bool,
}

#[derive(Default)]
struct KernelTailTotal {
    drains: u64,
    total_events: u64,
    overwritten_events: u64,
    kind_counts: std::collections::BTreeMap<u8, u64>,
    events: Vec<KernelTailEvent>,
    pending_ev_a: Option<KernelTailEvent>,
}

impl KernelTailTotal {
    fn flush_pending(&mut self) {
        if let Some(ev) = self.pending_ev_a.take() {
            self.events.push(ev);
        }
    }

    fn is_empty(&self) -> bool {
        self.drains == 0 && self.kind_counts.is_empty() && self.events.is_empty()
    }
}

fn kernel_tail_kind_name(kind: u8) -> Option<&'static str> {
    match kind {
        1 => Some("EnqueueReq"),
        2 => Some("WakeTarget"),
        3 => Some("SwitchOut"),
        4 => Some("SwitchIn"),
        5 => Some("DirectHandoff"),
        6 => Some("ReplyPublish"),
        7 => Some("CallerWakeRetry"),
        8 => Some("IrqEntry"),
        9 => Some("RescheduleIpi"),
        10 => Some("QueueFullRetry"),
        11 => Some("WaitArm"),
        12 => Some("WaitResume"),
        13 => Some("SchedulerAck"),
        14 => Some("UserCopyOrValidate"),
        _ => None,
    }
}

fn parse_kernel_tail_milestone(line: &str, kernel_tails: &mut KernelTailTotal) -> bool {
    let Some(name) = milestone_name(line) else {
        return false;
    };
    if !matches!(
        name,
        "ipc-tail-summary" | "ipc-tail-kind" | "ipc-tail-ev-a" | "ipc-tail-ev-b"
    ) {
        return false;
    }
    let (Some(arg0), Some(arg1)) = (hex_field(line, "arg0="), hex_field(line, "arg1=")) else {
        return false;
    };
    match name {
        "ipc-tail-summary" => {
            kernel_tails.flush_pending();
            kernel_tails.drains = kernel_tails.drains.saturating_add(1);
            kernel_tails.total_events = kernel_tails.total_events.saturating_add(arg0);
            kernel_tails.overwritten_events =
                kernel_tails.overwritten_events.saturating_add(arg1);
        }
        "ipc-tail-kind" => {
            let kind = u8::try_from(arg0).unwrap_or(u8::MAX);
            let entry = kernel_tails.kind_counts.entry(kind).or_insert(0);
            *entry = entry.saturating_add(arg1);
        }
        "ipc-tail-ev-a" => {
            kernel_tails.flush_pending();
            kernel_tails.pending_ev_a = Some(KernelTailEvent {
                is_irq: ((arg0 >> 56) & 0xff) != 0,
                cpu: ((arg0 >> 48) & 0xff) as u8,
                kind: ((arg0 >> 40) & 0xff) as u8,
                flags: ((arg0 >> 32) & 0xff) as u8,
                task_slot: arg0 as u32,
                tsc: arg1,
                arg0: 0,
                arg1: 0,
                has_b: false,
            });
        }
        "ipc-tail-ev-b" => {
            if let Some(mut ev) = kernel_tails.pending_ev_a.take() {
                ev.arg0 = arg0;
                ev.arg1 = arg1;
                ev.has_b = true;
                kernel_tails.events.push(ev);
            }
        }
        _ => return false,
    }
    true
}

impl PhaseTotal {
    fn per_sample(&self) -> u128 {
        if self.samples == 0 {
            0
        } else {
            self.cycles / self.samples
        }
    }
}

fn field(line: &str, key: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|token| token.strip_prefix(key)?.parse().ok())
}

/// Reads a milestone argument, which the debugcon encoder writes as hex.
fn hex_field(line: &str, key: &str) -> Option<u64> {
    line.split_whitespace().find_map(|token| {
        let value = token.strip_prefix(key)?.strip_prefix("0x")?;
        u64::from_str_radix(value, 16).ok()
    })
}

fn milestone_name(line: &str) -> Option<&str> {
    line.split_whitespace()
        .find_map(|token| token.strip_prefix("name="))
}

/// Extracts one phase-profile milestone, if this line carries one.
fn parse_phase_milestone(line: &str) -> Option<(String, u64, u64)> {
    let name = milestone_name(line)?;
    if !PHASE_PREFIXES.iter().any(|prefix| name.starts_with(prefix)) {
        return None;
    }
    Some((
        name.to_owned(),
        hex_field(line, "arg0=")?,
        hex_field(line, "arg1=")?,
    ))
}

fn parse_counter_milestone(line: &str) -> Option<(String, u64, u64)> {
    let name = milestone_name(line)?;
    if name == "ipc-fastpath-counter" {
        let reason = usize::try_from(hex_field(line, "arg0=")?).ok()?;
        let count = hex_field(line, "arg1=")?;
        return Some((IPC_FAST_COUNTER_NAMES.get(reason)?.to_string(), count, 0));
    }
    if !COUNTER_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return None;
    }
    Some((
        name.to_owned(),
        hex_field(line, "arg0=")?,
        hex_field(line, "arg1=")?,
    ))
}

fn parse_result(line: &str) -> Option<BenchResult> {
    let name = line
        .split_whitespace()
        .find_map(|token| token.strip_prefix("name="))?
        .to_owned();
    let result = BenchResult {
        name,
        iters: field(line, "iters=")?,
        min: field(line, "min=")?,
        p50: field(line, "p50=")?,
        p99: field(line, "p99=")?,
        max: field(line, "max=")?,
        mean: field(line, "mean=")?,
        min_ns: field(line, "min_ns=")?,
        p50_ns: field(line, "p50_ns=")?,
    };
    // A clipped/malformed distribution is not worst-case evidence.
    (result.iters != 0
        && result.min <= result.p50
        && result.p50 <= result.p99
        && result.p99 <= result.max
        && (result.min..=result.max).contains(&result.mean))
        .then_some(result)
}

/// The guest writes through a debugcon envelope, so a result line arrives
/// wrapped rather than bare. Recover the payload before parsing.
fn payload_lines(log: &str) -> impl Iterator<Item = &str> {
    log.lines().map(|line| {
        let body = match line.find("payload=") {
            Some(index) => &line[index + "payload=".len()..],
            None => line,
        };
        body.trim_end().trim_end_matches("\\n")
    })
}

struct ParsedRun {
    tsc_khz: u64,
    results: Vec<BenchResult>,
    skipped: Vec<String>,
    phases: Vec<PhaseTotal>,
    counters: Vec<CounterTotal>,
    local_shadow: LocalShadowTotal,
    lifecycle: Vec<LifecycleTotal>,
    tails: tails::Data,
    kernel_tails: KernelTailTotal,
    placements: core_paths::Placements,
}

fn parse_log(log: &str) -> Result<ParsedRun> {
    let mut tsc_khz = 0;
    let mut results = Vec::new();
    let mut skipped = Vec::new();
    let mut phases: Vec<PhaseTotal> = Vec::new();
    let mut counters: Vec<CounterTotal> = Vec::new();
    let mut local_shadow = LocalShadowTotal::default();
    let mut lifecycle: Vec<LifecycleTotal> = Vec::new();
    let mut tails = tails::Data::default();
    let mut kernel_tails = KernelTailTotal::default();
    let mut placements = core_paths::Placements::default();
    let mut saw_end = false;
    // Scheduler policy is system-wide too, but IPC bench writes its TSC record
    // only after its isolate-settle interval. Its explicit begin marker is the
    // admissible evidence boundary; TSC remains a compatibility fallback for
    // older logs.
    let mut local_policy_window = false;
    // The phase counters are global and drain on a wall-clock window, so a
    // window that closed before the harness started describes boot, not the
    // benchmark. Accumulate only inside the run.
    let mut inside_run = false;

    for line in payload_lines(log) {
        if line.starts_with(BEGIN_MARKER) {
            local_policy_window = true;
        } else if let Some(rest) = line.strip_prefix(TSC_PREFIX) {
            anyhow::ensure!(!inside_run && !saw_end && tsc_khz == 0,
                "ipcbench reported multiple or out-of-order TSC records");
            tsc_khz = rest.trim().parse().context("invalid ipcbench TSC frequency")?;
            anyhow::ensure!(tsc_khz != 0, "ipcbench TSC frequency is zero");
            local_policy_window = true;
            inside_run = true;
        } else if let Some(rest) = line.strip_prefix(RESULT_PREFIX) {
            anyhow::ensure!(inside_run, "ipcbench result outside its measurement window");
            match parse_result(rest) {
                Some(result) => {
                    anyhow::ensure!(!results.iter().any(|old: &BenchResult| old.name == result.name),
                        "duplicate ipcbench result: {}", result.name);
                    results.push(result);
                },
                None => bail!("malformed ipcbench result line: {rest}"),
            }
        } else if let Some(rest) = line.strip_prefix("ipcbench: placement ") {
            anyhow::ensure!(inside_run, "ipcbench placement outside its measurement window");
            core_paths::record_placement(&mut placements, rest)?;
        } else if line.starts_with(tails::PREFIX)
            || line.starts_with(tails::SAMPLE_PREFIX)
            || line.starts_with(tails::SEQ_SUMMARY_PREFIX)
            || line.starts_with(tails::SEQ_PREFIX)
        {
            anyhow::ensure!(inside_run, "ipcbench tail outside its measurement window");
            tails.record(line)?;
        } else if let Some(rest) = line.strip_prefix(SKIP_PREFIX) {
            anyhow::ensure!(inside_run, "ipcbench skip outside its measurement window");
            skipped.push(rest.trim().to_owned());
        } else if line == END_MARKER {
            anyhow::ensure!(inside_run, "ipcbench end outside its measurement window");
            saw_end = true;
            inside_run = false;
        } else if local_policy_window && parse_local_shadow_milestone(line, &mut local_shadow) {
            // Count-only system-wide policy evidence can be emitted by the
            // scheduler's final wall-clock window after `ipcbench: end`.
            // The begin marker excludes pre-benchmark boot windows while
            // retaining the workload and final flush.
        } else if inside_run
            && milestone_name(line).is_some_and(|name| name.starts_with("lifecycle-"))
        {
            let Some((name, identity)) = parse_lifecycle_milestone(line) else {
                bail!("malformed lifecycle exact-target milestone: {line}");
            };
            match lifecycle.iter_mut().find(|total| total.name == name) {
                Some(total) => {
                    total.count += 1;
                    total.last = identity;
                }
                None => lifecycle.push(LifecycleTotal {
                    name,
                    count: 1,
                    first: identity,
                    last: identity,
                }),
            }
        } else if inside_run && let Some((name, cycles, samples)) = parse_phase_milestone(line) {
            match phases.iter_mut().find(|phase| phase.name == name) {
                Some(phase) => {
                    phase.cycles += u128::from(cycles);
                    phase.samples += u128::from(samples);
                }
                None => phases.push(PhaseTotal {
                    name,
                    cycles: u128::from(cycles),
                    samples: u128::from(samples),
                }),
            }
        } else if inside_run && parse_kernel_tail_milestone(line, &mut kernel_tails) {
        } else if inside_run && let Some((name, units, operations)) = parse_counter_milestone(line)
        {
            match counters.iter_mut().find(|counter| counter.name == name) {
                Some(counter) => {
                    counter.units += u128::from(units);
                    counter.operations += u128::from(operations);
                }
                None => counters.push(CounterTotal {
                    name,
                    units: u128::from(units),
                    operations: u128::from(operations),
                }),
            }
        }
    }
    kernel_tails.flush_pending();

    if !saw_end {
        bail!("ipcbench never reached its end marker; the harness did not finish");
    }
    if results.is_empty() {
        bail!("ipcbench finished but reported no results");
    }
    tails.validate(&results)?;
    core_paths::validate_placements(&placements, &results)?;
    phases.sort_by(|left, right| right.per_sample().cmp(&left.per_sample()));
    counters.sort_by(|left, right| left.name.cmp(&right.name));
    lifecycle.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(ParsedRun {
        tsc_khz,
        results,
        skipped,
        phases,
        counters,
        local_shadow,
        lifecycle,
        tails,
        kernel_tails,
        placements,
    })
}

fn render_counters(counters: &[CounterTotal]) -> String {
    if counters.is_empty() {
        return String::new();
    }
    let mut out =
        String::from("\nin-kernel workload counters (system-wide, summed over the run):\n");
    out.push_str(&format!(
        "  {:<36} {:>12} {:>12} {:>12}\n",
        "counter", "units", "operations", "units/op"
    ));
    out.push_str(&format!("  {}\n", "-".repeat(76)));
    for counter in counters {
        let operations = if counter.operations == 0 {
            "-".to_owned()
        } else {
            counter.operations.to_string()
        };
        let per_operation = if counter.operations == 0 {
            "-".to_owned()
        } else {
            (counter.units / counter.operations).to_string()
        };
        out.push_str(&format!(
            "  {:<36} {:>12} {:>12} {:>12}\n",
            counter.name, counter.units, operations, per_operation
        ));
    }
    out
}

/// Renders the in-kernel phase profiles the run collected.
///
/// These counters are system-wide, not bench-private: any task that ran during
/// the window contributes. That is stated in the header rather than hidden,
/// because a reader who assumes otherwise will over-attribute a phase to the
/// probe it sits next to.
/// The phase charged exactly once per synchronous IPC round trip, used as the
/// unit that decides which other phases can be attributed to one.
const ROUND_TRIP_UNIT_PHASE: &str = "ipc-call-phase-copy-request";

/// How close a phase's sample count must be to the unit's before it can be read
/// as "once per round trip".
const ATTRIBUTABLE_RATIO: (f64, f64) = (0.95, 1.05);

/// Phases that the syscall path charges exactly once per synchronous call.
/// Endpoint-wait, server, user-copy, lock, and syscall profiles are shared by
/// the mandatory desktop topology and intentionally have other multiplicities.
const ISOLATED_ONCE_PER_CALL_PHASES: [&str; 4] = [
    "ipc-call-phase-copy-request",
    "ipc-call-phase-enqueue",
    "ipc-call-phase-write-response",
    "ipc-call-phase-enqueue-deadline",
];

/// Whether every phase row divides cleanly into one round trip: the
/// acceptance test for `--isolate-probe`. A phase absent from the run, or
/// present but charged by a probe that never reaches `ipc_call` at all
/// (`ROUND_TRIP_UNIT_PHASE` itself unsampled), does not contradict isolation.
fn isolation_holds(phases: &[PhaseTotal]) -> bool {
    let Some(unit) = phases
        .iter()
        .find(|phase| phase.name == ROUND_TRIP_UNIT_PHASE)
        .map(|phase| phase.samples)
        .filter(|samples| *samples > 0)
    else {
        return true;
    };
    ISOLATED_ONCE_PER_CALL_PHASES.iter().all(|name| {
        phases
            .iter()
            .find(|phase| phase.name == *name)
            .is_none_or(|phase| {
                phase.samples == 0 || {
                    let ratio = phase.samples as f64 / unit as f64;
                    (ATTRIBUTABLE_RATIO.0..=ATTRIBUTABLE_RATIO.1).contains(&ratio)
                }
            })
    })
}

/// Semantic acceptance probes intentionally exercise scheduler transitions
/// rather than phase-profile attribution. Their kernel-stamped invariant is
/// the primary result gate; unrelated system-wide IPC housekeeping cannot be
/// divided by their iteration count and must not fabricate a failure.
fn requires_phase_attribution(probe: &str) -> bool {
    !matches!(
        probe,
        "scheduling_budget_exhaust_refill" | "ipc_nested_passive_server"
    )
}

fn strict_phase_attribution_required(rustos_vcpus: u8, probe: &str) -> bool {
    rustos_vcpus == 1 && requires_phase_attribution(probe)
}

fn isolated_primary_result_holds(run: &ParsedRun, probe: &str) -> bool {
    let primary_results = run
        .results
        .iter()
        .filter(|result| result.name == probe)
        .count();
    let primary_skips = run.skipped.iter().any(|skip| {
        skip.split_ascii_whitespace()
            .any(|field| field.strip_prefix("name=") == Some(probe))
    });
    let anchor_results = run
        .results
        .iter()
        .filter(|result| result.name == HARDWARE_ANCHOR)
        .count();
    primary_results == 1 && !primary_skips && (probe == HARDWARE_ANCHOR || anchor_results == 1)
}

fn render_phases(phases: &[PhaseTotal]) -> String {
    let mut out = String::new();
    if phases.is_empty() {
        return out;
    }
    let unit = phases
        .iter()
        .find(|phase| phase.name == ROUND_TRIP_UNIT_PHASE)
        .map(|phase| phase.samples)
        .filter(|samples| *samples > 0);

    out.push_str("\nin-kernel phase profile (system-wide, summed over the run):\n");
    out.push_str(&format!(
        "  {:<36} {:>12} {:>12} {:>8}\n",
        "phase", "samples", "cyc/sample", "per rt"
    ));
    out.push_str(&format!("  {}\n", "-".repeat(72)));
    for phase in phases {
        // The sample count is half the finding. A phase whose samples do not
        // match the unit's is charged by more probes than the round trip, and
        // its total cannot be divided into one -- which is exactly how an
        // aggregate gets multiplied by the wrong denominator and reported as a
        // per-call cost it never had.
        let per_round_trip = match unit {
            Some(unit) if phase.samples > 0 => {
                let ratio = phase.samples as f64 / unit as f64;
                if (ATTRIBUTABLE_RATIO.0..=ATTRIBUTABLE_RATIO.1).contains(&ratio) {
                    format!("{ratio:.2}")
                } else {
                    format!("({ratio:.2})")
                }
            }
            _ => String::from("-"),
        };
        out.push_str(&format!(
            "  {:<36} {:>12} {:>12} {:>8}\n",
            phase.name,
            phase.samples,
            phase.per_sample(),
            per_round_trip,
        ));
    }
    if unit.is_some() {
        out.push_str(
            "  a parenthesised ratio is shared with other probes: multiply it by\n             \x20 nothing, and do not read the phase as a per-round-trip cost\n",
        );
    }
    out
}

/// Reads the `min_cyc` column out of a previously written baseline table.
///
/// The baseline is the rendered table, so this parses what it wrote rather
/// than a second serialization that could drift from it.
fn parse_baseline_minimums(table: &str) -> Vec<(String, u64)> {
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let name = fields.next()?;
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || name == "probe" {
                return None;
            }
            let _iters: u64 = fields.next()?.parse().ok()?;
            let min: u64 = fields.next()?.parse().ok()?;
            Some((name.to_owned(), min))
        })
        .collect()
}

fn percent_change(before: u64, after: u64) -> f64 {
    if before == 0 {
        return 0.0;
    }
    ((after as f64 - before as f64) / before as f64) * 100.0
}

/// Compares this run's `min` column against a baseline, with the hardware
/// anchor in front of the result rather than in a footnote.
///
/// When the anchor held, the raw deltas are the answer. When it moved, the raw
/// deltas are contaminated by exactly that much, so the report says so and
/// prints the anchor-normalized column instead of a conclusion. Normalization
/// is an estimate and is labelled as one; the honest reading of a drifted run
/// is to rerun it, and the report says that too.
fn render_comparison(baseline_path: &Path, baseline: &str, results: &[BenchResult]) -> String {
    let previous = parse_baseline_minimums(baseline);
    let find_previous = |name: &str| {
        previous
            .iter()
            .find(|(probe, _)| probe == name)
            .map(|(_, min)| *min)
    };
    let current = |name: &str| {
        results
            .iter()
            .find(|result| result.name == name)
            .map(|result| result.min)
    };

    let mut out = format!("\ncomparison vs {}\n", baseline_path.display());
    let anchor = find_previous(HARDWARE_ANCHOR).zip(current(HARDWARE_ANCHOR));
    let Some((anchor_before, anchor_after)) = anchor else {
        out.push_str(&format!(
            "  no comparison: {HARDWARE_ANCHOR} is missing from one of the two runs, so\n               nothing separates a guest change from a host clock change\n"
        ));
        return out;
    };
    let anchor_drift = percent_change(anchor_before, anchor_after);
    let anchor_held = anchor_drift.abs() <= ANCHOR_DRIFT_TOLERANCE_PERCENT;
    out.push_str(&format!(
        "  anchor {HARDWARE_ANCHOR}: {anchor_before} -> {anchor_after} ({anchor_drift:+.1}%){}\n",
        if anchor_held {
            " -- held"
        } else {
            " -- MOVED, so every raw delta below is contaminated by this much"
        }
    ));
    let scale = if anchor_before == 0 {
        1.0
    } else {
        anchor_after as f64 / anchor_before as f64
    };

    out.push_str(&format!(
        "\n  {:<40} {:>10} {:>10} {:>9} {:>11}\n",
        "probe", "before", "after", "raw", "normalized"
    ));
    for result in results {
        let Some(before) = find_previous(&result.name) else {
            continue;
        };
        let raw = format!("{:.1}%", percent_change(before, result.min));
        // A probe already at the counter's granularity cannot scale with the
        // anchor: it reads the same handful of ticks at any core clock. Scaling
        // it produces a number that looks like a regression and means nothing.
        let normalized = if before <= TSC_GRANULARITY_TICKS || result.min <= TSC_GRANULARITY_TICKS {
            "floor".to_owned()
        } else {
            let expected = (before as f64 * scale).max(1.0);
            let delta = ((result.min as f64 - expected) / expected) * 100.0;
            // Below the instrument's own spread there is nothing to read. The
            // number is still printed, because hiding it invites the same
            // reader to go find it; the label is what stops it being reported
            // as a result.
            if delta.abs() < RESOLVABLE_DELTA_PERCENT {
                format!("{delta:.1}% noise")
            } else {
                format!("{delta:.1}%")
            }
        };
        out.push_str(&format!(
            "  {:<40} {:>10} {:>10} {:>9} {:>11}\n",
            result.name, before, result.min, raw, normalized,
        ));
    }
    if !anchor_held {
        out.push_str(
            "\n  The normalized column assumes every probe scales with the anchor, which is\n               an estimate, not a measurement. Rerun both sides in one session before\n               attributing a change to the guest.\n",
        );
    }
    out
}

fn render(tsc_khz: u64, results: &[BenchResult], skipped: &[String]) -> String {
    let mut out = String::new();
    out.push_str(&format!("tsc_khz={tsc_khz}\n\n"));
    out.push_str(&format!(
        "{:<40} {:>8} {:>10} {:>10} {:>10} {:>10} {:>10} {:>9} {:>9}\n",
        "probe", "iters", "min_cyc", "p50_cyc", "p99_cyc", "max_cyc", "mean_cyc", "min_ns", "p50_ns"
    ));
    out.push_str(&"-".repeat(123));
    out.push('\n');
    for result in results {
        out.push_str(&format!(
            "{:<40} {:>8} {:>10} {:>10} {:>10} {:>10} {:>10} {:>9} {:>9}\n",
            result.name,
            result.iters,
            result.min,
            result.p50,
            result.p99,
            result.max,
            result.mean,
            result.min_ns,
            result.p50_ns,
        ));
    }
    for entry in skipped {
        out.push_str(&format!("SKIPPED {entry}\n"));
    }
    out
}

fn render_kernel_tails(kernel_tails: &KernelTailTotal) -> String {
    if kernel_tails.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "\nkernel tail attribution (system-wide, drains={}, total_events={}, overwritten={}):\n",
        kernel_tails.drains, kernel_tails.total_events, kernel_tails.overwritten_events
    );
    if !kernel_tails.kind_counts.is_empty() {
        out.push_str("  kinds:");
        for (&kind, &count) in &kernel_tails.kind_counts {
            match kernel_tail_kind_name(kind) {
                Some(name) => out.push_str(&format!(" {name}={count}")),
                None => out.push_str(&format!(" Unknown({kind})={count}")),
            }
        }
        out.push('\n');
    }
    if !kernel_tails.events.is_empty() {
        out.push_str(&format!("  events ({}):\n", kernel_tails.events.len()));
        out.push_str(&format!(
            "    {:<8} {:<18} {:>5} {:>6} {:>16} {:>16} {:>16}\n",
            "ctx/cpu", "kind", "flags", "slot", "tsc", "arg0", "arg1"
        ));
        for ev in &kernel_tails.events {
            let ctx = format!("{}/{}", if ev.is_irq { "irq" } else { "task" }, ev.cpu);
            let kind = kernel_tail_kind_name(ev.kind)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("Unknown({})", ev.kind));
            let arg0 = if ev.has_b {
                format!("0x{:x}", ev.arg0)
            } else {
                "-".to_owned()
            };
            let arg1 = if ev.has_b {
                format!("0x{:x}", ev.arg1)
            } else {
                "-".to_owned()
            };
            out.push_str(&format!(
                "    {:<8} {:<18} 0x{:02x}  {:>6} {:>16} {:>16} {:>16}\n",
                ctx, kind, ev.flags, ev.task_slot, ev.tsc, arg0, arg1
            ));
        }
    }
    out
}

fn render_isolated(run: &ParsedRun, probe: &str, rustos_vcpus: u8, check: &str) -> String {
    let table = render(run.tsc_khz, &run.results, &run.skipped);
    let phases = render_phases(&run.phases);
    let counters = render_counters(&run.counters);
    let local_shadow = render_local_shadow(&run.local_shadow);
    let lifecycle = render_lifecycle(&run.lifecycle);
    let kernel_tails = render_kernel_tails(&run.kernel_tails);
    let tails = run.tails.render();
    format!(
        "\n=== ipcbench (isolated: {probe}, rustos_vcpus={rustos_vcpus}) ===\n\
         {table}{tails}{kernel_tails}{phases}{counters}{local_shadow}{lifecycle}\nisolation check: PASS ({check})\n"
    )
}

/// Derived costs the raw table cannot show: a round trip is only meaningful
/// against the local-syscall floor it is built on.
fn render_derived(results: &[BenchResult]) -> String {
    let find = |name: &str| results.iter().find(|result| result.name == name);
    let mut out = String::new();
    let (Some(local), Some(offload)) = (
        find("null_syscall_getpid"),
        find("ipc_rt_cross_process_syscalld_getuid"),
    ) else {
        return out;
    };
    let rt_min = offload.min.saturating_sub(local.min);
    let rt_p50 = offload.p50.saturating_sub(local.p50);
    out.push_str("\nderived:\n");
    out.push_str(&format!(
        "  cross-process IPC round trip (getuid - getpid): min={rt_min} cyc  p50={rt_p50} cyc\n"
    ));
    if local.min > 0 {
        out.push_str(&format!(
            "  round trip / local syscall ratio: min={:.1}x  p50={:.1}x\n",
            rt_min as f64 / local.min as f64,
            rt_p50 as f64 / local.p50 as f64,
        ));
    }
    out
}

/// Validate the actual unnormalised maximum, never min/p99 or a host-adjusted
/// value. Keep the production sample counts and exact isolated primary/anchor.
fn validate_ipc_max(run: &ParsedRun, probe: &str, limit: u64) -> Result<()> {
    anyhow::ensure!(limit != 0 && probe.starts_with("ipc_rt_"),
        "IPC maximum gate requires an isolated IPC round-trip probe and a nonzero limit");
    anyhow::ensure!(isolated_primary_result_holds(run, probe),
        "IPC maximum gate requires exactly one primary result and hardware anchor, without a skip");
    let primary = run
        .results
        .iter()
        .find(|result| result.name == probe)
        .context("missing isolated primary IPC result")?;
    let anchor = run
        .results
        .iter()
        .find(|result| result.name == HARDWARE_ANCHOR)
        .context("missing isolated hardware anchor result")?;
    anyhow::ensure!(primary.iters == 20_000 && anchor.iters == 50_000,
        "IPC maximum gate requires all 20000 IPC and 50000 anchor samples");
    anyhow::ensure!(primary.max <= limit,
        "IPC worst-case gate FAILED probe={probe} raw_max={} limit={limit} samples={} (no outliers removed)",
        primary.max, primary.iters);
    Ok(())
}

pub(crate) fn bench(
    config: &Config,
    baseline: Option<&Path>,
    compare: Option<&Path>,
    rustos_vcpus: u8,
    isolate_probe: Option<&str>,
    ipc_max_cycles: Option<u64>,
    linux_baseline: Option<&Path>,
) -> Result<()> {
    if isolate_probe == Some(core_paths::contract::GUI) {
        anyhow::ensure!(baseline.is_none() && compare.is_none() && linux_baseline.is_none()
            && ipc_max_cycles.is_none(), "core_gui has its own completion distributions; Linux GUI parity is not yet implemented");
        return gui::bench(config, rustos_vcpus);
    }
    if linux_baseline.is_some() {
        anyhow::ensure!(isolate_probe.is_some_and(core_paths::contract::is_suite),
            "--linux-baseline requires a core_* suite");
    }
    if ipc_max_cycles.is_some() {
        anyhow::ensure!(isolate_probe.is_some_and(|name| name.starts_with("ipc_rt_")),
            "IPC maximum gate requires an isolated IPC round-trip probe, not a suite");
        let project = &config.project;
        anyhow::ensure!(
            !project.ipc_telemetry.phase_profile
                && !project.scheduler_telemetry.phase_profile
                && !project.lock_telemetry.phase_profile
                && !project.syscall_telemetry.phase_profile
                && !project.usermem_telemetry.phase_profile
                && !project.lifecycle_telemetry.phase_profile
                && std::env::var_os("RUSTOS_VFS_CONTROL_PROFILE").is_none(),
            "IPC maximum gate refuses diagnostic profiles; use the shipping configuration"
        );
    }
    // Unconditional, and this is the second measurement bug this lane has had.
    // Building was opt-in, so a run that forgot the flag booted whatever image
    // was last built and reported it without complaint: two runs across a
    // kernel change produced the same binary's numbers twice and read as "the
    // change did nothing". Nothing in the output could have shown that. The
    // build is incremental, so paying for it always is cheaper than one wrong
    // conclusion.
    crate::build::build(config, false)?;

    // The harness is a session-startup program, so it needs the same
    // interactive topology an ordinary desktop launch brings up. Requiring the
    // end marker is what bounds the run: a guest that never finished must not
    // fall through to parsing a stale log.
    let core_suite = isolate_probe.filter(|name| core_paths::contract::is_suite(name));
    // Bind ordinary isolated IPC A/B runs to the same source/linked/staged ELF
    // evidence as core suites. Keep the ordinary IPC timeout and acceptance.
    let core_capture = isolate_probe.map(|probe| core_paths::Capture::begin(config, probe, rustos_vcpus)).transpose()?;
    // Multi-workload collection is diagnostic, not a relaxed product boot gate.
    // Ordinary isolated/IPC acceptance retains its existing readiness budget.
    let timeout_seconds = if core_suite.is_some() { 120 }
        else { benchmark_timeout_seconds(rustos_vcpus, isolate_probe.is_some()) };
    let mut kvm_args = vec![
        "--gui-dvm-surfaces".to_owned(),
        "--dvm-network-shmem".to_owned(),
        "--dvm-block-shmem".to_owned(),
        "--timeout".to_owned(),
        // Bound guest readiness and the required end marker (25 seconds, plus
        // the isolated probe's settle sleep).
        // kvm::run_one_smoke starts this clock only after both guests spawn;
        // building and host-side launch preparation are outside the budget.
        // Missing markers still fail, never yielding partial benchmark data.
        timeout_seconds.to_string(),
        // Lock contention is invisible on one CPU: `lock-phase-spin` only
        // moves when two CPUs actually want the same word. Comparing a
        // one-vCPU run against a multi-vCPU one is how a sharding or
        // lock-free change earns its risk.
        "--rustos-vcpus".to_owned(),
        rustos_vcpus.to_string(),
        "--expect".to_owned(),
        END_MARKER.to_owned(),
    ];
    if let Some(probe) = isolate_probe {
        // Every `ipc-call-phase-*`/`usermem-phase-*` counter is process-wide
        // for the whole boot, so running more than one probe in it makes a
        // phase's total undivideable by any one probe's round-trip count.
        // Restricting the boot to one probe is what makes the ratio below
        // meaningful instead of parenthesised.
        kvm_args.push("--ipcbench-probe".to_owned());
        kvm_args.push(probe.to_owned());
    }
    let launch = kvm::kvm_benchmark_command(config, kvm_args.into_iter())
        .context("boot the interactive topology and wait for the ipcbench end marker");

    let log_path = config.build_dir.join("kvm/rustos-debugcon.log");
    // Archive before propagating the launch error. The next run truncates this
    // path, so a guest panic that reproduces once in twenty used to cost a
    // whole fresh repro loop to see its message again -- the run that produced
    // it had already overwritten the evidence by the time anyone looked. The
    // canonical path is unchanged for every consumer; this only keeps copies
    // beside it.
    if let Err(error) = kvm::archive_run_log(&log_path) {
        eprintln!("xtask: could not archive the debugcon log: {error:#}");
    }
    if let Some(capture) = core_capture {
        capture.finish(config, &log_path, launch.is_ok())?;
    }
    launch?;
    let log = fs::read_to_string(&log_path)
        .with_context(|| format!("read debugcon log {}", log_path.display()))?;
    let run = parse_log(&log)?;

    if let Some(suite) = core_suite {
        println!("\n=== ipcbench core paths (suite={suite}, rustos_vcpus={rustos_vcpus}) ===\n{}{}{}{}",
            render(run.tsc_khz, &run.results, &run.skipped), run.tails.render(), render_kernel_tails(&run.kernel_tails), core_paths::render_quality(&run));
        core_paths::validate(&run, suite, false)?;
        if let Some(path) = linux_baseline {
            println!("{}", core_paths::compare_linux(config, &run, suite, rustos_vcpus, path)?);
        }
        println!("core-path suite collection COMPLETE (not optimization or tail-target acceptance)");
        return Ok(());
    }

    if let Some(probe) = isolate_probe {
        if !isolated_primary_result_holds(&run, probe) {
            bail!(
                "isolated ipcbench probe {probe} did not produce exactly one non-skipped primary result and one hardware anchor"
            );
        }
        let strict_phase_attribution = strict_phase_attribution_required(rustos_vcpus, probe);
        if strict_phase_attribution && !isolation_holds(&run.phases) {
            bail!("isolated ipcbench phase attribution failed for probe {probe}");
        }
        let lifecycle_trace = config.project.lifecycle_telemetry.phase_profile
            && !required_lifecycle_stages(probe).is_empty();
        if lifecycle_trace && !lifecycle_trace_holds(&run.lifecycle, probe) {
            bail!(
                "isolated lifecycle trace for {probe} omitted one or more required exact-target stages"
            );
        }
        let check = if strict_phase_attribution && lifecycle_trace {
            format!(
                "phase attribution inside {:.2}..={:.2} where applicable; exact-target lifecycle trace carries process, MM, and transaction generations for every required stage",
                ATTRIBUTABLE_RATIO.0, ATTRIBUTABLE_RATIO.1,
            )
        } else if strict_phase_attribution {
            format!(
                "phase attribution; the four once-per-call IPC rows are inside {:.2}..={:.2} per round trip, or absent; shared endpoint/usermem rows remain labelled",
                ATTRIBUTABLE_RATIO.0, ATTRIBUTABLE_RATIO.1,
            )
        } else if lifecycle_trace {
            "exact-target lifecycle trace; required spawn/exec/exit/reap stages carry process, MM, and transaction generations".to_owned()
        } else if rustos_vcpus > 1 {
            "kernel-stamped semantic result; SMP system-wide phase counters remain observational and are not claimed as probe-private attribution".to_owned()
        } else {
            "kernel-stamped semantic proof; the primary result is emitted only after every probe invariant passes".to_owned()
        };
        println!("{}", render_isolated(&run, probe, rustos_vcpus, &check));
        if let Some(limit) = ipc_max_cycles {
            validate_ipc_max(&run, probe, limit)?;
            println!("IPC worst-case gate PASS rustos_vcpus={rustos_vcpus} raw_max<={limit} samples=20000");
        }
        return Ok(());
    }

    let table = render(run.tsc_khz, &run.results, &run.skipped);
    let derived = render_derived(&run.results);
    let phases = render_phases(&run.phases);
    let counters = render_counters(&run.counters);
    let local_shadow = render_local_shadow(&run.local_shadow);
    let lifecycle = render_lifecycle(&run.lifecycle);
    let kernel_tails = render_kernel_tails(&run.kernel_tails);
    let tails = run.tails.render();
    println!("\n=== ipcbench ===\n{table}{tails}{kernel_tails}{derived}{phases}{counters}{local_shadow}{lifecycle}");
    core_paths::validate(&run, core_paths::contract::STATE, false)?;
    println!("persistent-state null/IPC regression rail PASS (p50 <= pristine-null / before-IPC x 1.5)");

    if let Some(path) = compare {
        let previous = fs::read_to_string(path)
            .with_context(|| format!("read comparison baseline {}", path.display()))?;
        println!("{}", render_comparison(path, &previous, &run.results));
    }

    if let Some(path) = baseline {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            path,
            format!("{table}{tails}{kernel_tails}{derived}{phases}{counters}{lifecycle}"),
        )
        .with_context(|| format!("write baseline {}", path.display()))?;
        println!("baseline written to {}", path.display());
    }
    Ok(())
}

/// Readiness plus the full probe table, for every topology.
const BENCHMARK_READINESS_SECONDS: u64 = 25;
/// `apps/ipcbench` `ISOLATE_SETTLE`: an isolated run sleeps this long before
/// measuring, so it must not come out of the probe's own budget.
const ISOLATE_SETTLE_SECONDS: u64 = 5;

const fn benchmark_timeout_seconds(_rustos_vcpus: u8, isolated: bool) -> u64 {
    if isolated {
        BENCHMARK_READINESS_SECONDS + ISOLATE_SETTLE_SECONDS
    } else {
        BENCHMARK_READINESS_SECONDS
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod kernel_tail_tests {
    use super::*;

    fn milestone(name: &str, arg0: u64, arg1: u64) -> String {
        format!(
            "seq=1 ts_us=100 tick=1 lvl=info cat=compat mod=nucleus_core::debug line=0 pid=- tid=- msg=\"milestone-begin v=1 output_seq=1 seq=1 ts_us=100 tick=1 cat=compat name={name} arg0=0x{arg0:x} arg1=0x{arg1:x} pid=- tid=- dropped=0 discarded_bytes=0 checksum=0 milestone-end\""
        )
    }

    #[test]
    fn kernel_tail_milestones_parse_inside_run_and_decode_all_event_kinds() {
        let pre = milestone("ipc-tail-summary", 99, 1);
        let summary = milestone("ipc-tail-summary", 14, 2);
        let mut kind_lines = String::new();
        for kind in 1..=14u64 {
            kind_lines.push_str(&milestone("ipc-tail-kind", kind, kind * 10));
            kind_lines.push('\n');
        }
        let meta = (1u64 << 56) | (2u64 << 48) | (8u64 << 40) | (0x5au64 << 32) | 17u64;
        let ev_a = milestone("ipc-tail-ev-a", meta, 123_456);
        let ev_b = milestone("ipc-tail-ev-b", 0xdead, 0xbeef);
        let post = milestone("ipc-tail-summary", 77, 3);
        let log = format!(
            "{pre}\n\
             user-debug payload=ipcbench: tsc_khz=3990809\\n\n\
             {summary}\n{kind_lines}{ev_a}\n{ev_b}\n\
             user-debug payload=ipcbench: result name=vmexit_cpuid iters=50000 min=4760 p50=4800 p99=5200 max=8000 mean=4900 min_ns=1192 p50_ns=1202\\n\n\
             user-debug payload=ipcbench: result name=ipc_rt_queued_0fd_16b iters=20000 min=100 p50=200 p99=300 max=400 mean=210 min_ns=25 p50_ns=50\\n\n\
             user-debug payload=ipcbench: end\\n\n\
             {post}\n"
        );
        let run = parse_log(&log).expect("kernel tail log parses");
        assert_eq!(run.kernel_tails.drains, 1);
        assert_eq!(run.kernel_tails.total_events, 14);
        assert_eq!(run.kernel_tails.overwritten_events, 2);
        assert_eq!(run.kernel_tails.events.len(), 1);
        let ev = &run.kernel_tails.events[0];
        assert!(ev.is_irq);
        assert_eq!(ev.cpu, 2);
        assert_eq!(ev.kind, 8);
        assert_eq!(ev.flags, 0x5a);
        assert_eq!(ev.task_slot, 17);
        assert_eq!(ev.tsc, 123_456);
        assert_eq!(ev.arg0, 0xdead);
        assert_eq!(ev.arg1, 0xbeef);
        assert!(ev.has_b);

        let rendered = render_kernel_tails(&run.kernel_tails);
        for name in [
            "EnqueueReq",
            "WakeTarget",
            "SwitchOut",
            "SwitchIn",
            "DirectHandoff",
            "ReplyPublish",
            "CallerWakeRetry",
            "IrqEntry",
            "RescheduleIpi",
            "QueueFullRetry",
            "WaitArm",
            "WaitResume",
            "SchedulerAck",
            "UserCopyOrValidate",
        ] {
            assert!(rendered.contains(name), "missing {name} in {rendered}");
        }
        assert!(rendered.contains("irq/2"), "{rendered}");
        assert!(rendered.contains("0xdead"), "{rendered}");
        assert!(rendered.contains("0xbeef"), "{rendered}");
        assert!(isolated_primary_result_holds(&run, "ipc_rt_queued_0fd_16b"));
    }

    #[test]
    fn new_isolated_ipc_probe_names_pass_primary_and_placement_checks() {
        for probe in [
            "ipc_rt_diag_register_echo",
            "ipc_rt_diag_switch_floor",
            "ipc_rt_queued_0fd_16b",
            "ipc_rt_queued_fd_16b",
            "ipc_rt_queued_reg_16b",
            "ipc_rt_queued_256b",
            "ipc_rt_queued_32k",
            "ipc_rt_queued_64k",
            "ipc_rt_bytes_32k",
            "ipc_rt_bytes_64k",
            "ipc_rt_queued_backlog",
            "ipc_rt_queued_cross_proc",
        ] {
            assert!(probe.starts_with("ipc_rt_"));
            assert!(requires_phase_attribution(probe));
            let log = format!(
                "user-debug payload=ipcbench: tsc_khz=3990809\\n\n\
                 user-debug payload=ipcbench: result name=vmexit_cpuid iters=50000 min=4760 p50=4800 p99=5200 max=8000 mean=4900 min_ns=1192 p50_ns=1202\\n\n\
                 user-debug payload=ipcbench: result name={probe} iters=20000 min=100 p50=200 p99=300 max=400 mean=210 min_ns=25 p50_ns=50\\n\n\
                 user-debug payload=ipcbench: end\\n\n"
            );
            let run = parse_log(&log).unwrap();
            assert!(run.kernel_tails.is_empty());
            assert!(render_kernel_tails(&run.kernel_tails).is_empty());
            assert!(isolated_primary_result_holds(&run, probe));
            validate_ipc_max(&run, probe, 400).unwrap();
        }
    }
}
