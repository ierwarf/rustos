//! Validated monotonic clocksource selection and conversion.
//!
//! - **Owner:** `kernel-hal` owns the one kernel monotonic time domain.
//! - **Boundary:** Firmware frequency/topology and hardware counters are
//!   admitted before they can own scheduler, timeout, or recovery decisions.
//! - **Lifecycle:** A source is uninitialized, validated, then immutable for
//!   the boot; source failure cannot silently switch time domains.
//! - **Concurrency:** Readers use the published source without allocation or
//!   service calls.
//! - **Failure:** Missing invariant-TSC/HPET support fails with an exact
//!   topology result rather than calendar-time substitution. A multiprocessor
//!   TSC upgrade requires a proven zero cross-CPU warp and otherwise remains
//!   fail-closed on the validated HPET counter.
//! - **Forbidden:** No RTC calendar value, backwards time, or per-caller clock
//!   policy.
//! - **Evidence:** `monotonic-deadline-lifecycle`.
use core::arch::asm;
use core::arch::x86_64::{CpuidResult, __cpuid};
use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};
use spin::Mutex;

const SOURCE_UNINITIALIZED: u8 = 0;
const SOURCE_HPET: u8 = 1;
const SOURCE_INVARIANT_TSC: u8 = 2;
const SOURCE_KVM_PVCLOCK: u8 = 3;

const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
const KVM_SIGNATURE_LEAF: u32 = 0x4000_0000;
const KVM_FEATURES_LEAF: u32 = 0x4000_0001;
const KVM_TIMING_LEAF: u32 = 0x4000_0010;
const KVM_FEATURE_CLOCKSOURCE2_BIT: u32 = 1 << 3;
const KVM_FEATURE_CLOCKSOURCE_STABLE_BIT: u32 = 1 << 24;
const PVCLOCK_TSC_STABLE_BIT: u8 = 1 << 0;
const PVCLOCK_INIT_POLL_LIMIT: usize = 100_000;

const HPET_CAPABILITIES_OFFSET: usize = 0x000;
const HPET_CONFIGURATION_OFFSET: usize = 0x010;
const HPET_MAIN_COUNTER_OFFSET: usize = 0x0f0;
const HPET_ENABLE: u64 = 1;
const HPET_COUNTER_64_BIT_CAPABLE: u64 = 1 << 13;
const FEMTOSECONDS_PER_SECOND: u128 = 1_000_000_000_000_000;
const FEMTOSECONDS_PER_NANOSECOND: u128 = 1_000_000;
const TSC_CALIBRATION_NANOS: u64 = 20_000_000;
// This is a failure bound, not a clock: exhausting it never admits a rate.
// A stalled HPET must not hang boot indefinitely.
const HPET_CALIBRATION_POLL_LIMIT: usize = 10_000_000;
const MIN_TSC_HZ: u64 = 1_000_000;
const MAX_TSC_HZ: u64 = 10_000_000_000;

static SOURCE: AtomicU8 = AtomicU8::new(SOURCE_UNINITIALIZED);
static HPET_BASE: AtomicU64 = AtomicU64::new(0);
static HPET_PERIOD_FS: AtomicU64 = AtomicU64::new(0);
static HPET_BASE_COUNTER: AtomicU64 = AtomicU64::new(0);
static TSC_BASE: AtomicU64 = AtomicU64::new(0);
static TSC_HZ: AtomicU64 = AtomicU64::new(0);
static PVCLOCK_BASE_NANOS: AtomicU64 = AtomicU64::new(0);
static PVCLOCK_HZ: AtomicU64 = AtomicU64::new(0);

/// Guest-RAM per-vCPU KVM pvclock page (`struct pvclock_vcpu_time_info`, 32 bytes).
/// Aligned to 64 bytes so no slot crosses a cache line or 4 KiB page boundary.
#[repr(C, align(64))]
struct PvClockVcpuTimeInfo {
    version: AtomicU32,
    pad0: u32,
    tsc_timestamp: u64,
    system_time: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    flags: u8,
    pad: [u8; 2],
}

impl PvClockVcpuTimeInfo {
    const fn zero() -> Self {
        Self {
            version: AtomicU32::new(0),
            pad0: 0,
            tsc_timestamp: 0,
            system_time: 0,
            tsc_to_system_mul: 0,
            tsc_shift: 0,
            flags: 0,
            pad: [0; 2],
        }
    }
}

struct PvClockSlot(UnsafeCell<PvClockVcpuTimeInfo>);

// SAFETY: Each vCPU registers its own distinct slot index with KVM via `MSR_KVM_SYSTEM_TIME_NEW`,
// and readers validate seqlock even/matching version around volatile field loads.
unsafe impl Sync for PvClockSlot {}

impl PvClockSlot {
    const fn zero() -> Self {
        Self(UnsafeCell::new(PvClockVcpuTimeInfo::zero()))
    }
}

static PVCLOCK_SLOTS: [PvClockSlot; super::acpi::MAX_SUPPORTED_CPUS] =
    [const { PvClockSlot::zero() }; super::acpi::MAX_SUPPORTED_CPUS];
static PVCLOCK_REGISTERED: [AtomicBool; super::acpi::MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; super::acpi::MAX_SUPPORTED_CPUS];

/// Fixed-point scale for every counter-to-nanosecond conversion:
/// `nanos = (delta * mult) >> NANOS_SHIFT`.
///
/// A `u128` division is a call into `__udivti3`, and LLVM does not strength
/// reduce one even when the divisor is a literal -- checked against the
/// generated assembly, not assumed. Reading the clock went through two of them:
/// `monotonic_nanos` divided by the rate, and `rtc::ticks` divided the result
/// again. There are 55 call sites of the first and about 90 of the second.
///
/// The multiplier is derived once, when the rate is admitted. 48 bits keeps it
/// inside a `u64` across the whole admitted rate range and bounds the truncation
/// at `delta / 2^48` -- under a nanosecond per hour of uptime at 4 GHz.
pub(crate) const NANOS_SHIFT: u32 = 48;
static TSC_NANOS_MULT: AtomicU64 = AtomicU64::new(0);
static HPET_NANOS_MULT: AtomicU64 = AtomicU64::new(0);

// Cross-CPU TSC warp rendezvous. A multiprocessor topology may publish the raw
// TSC as the global monotonic source only after every application processor has
// sampled, against the boot processor, for timestamps earlier than one
// already published by the other CPU. This bounded pairwise test can detect
// observed backwards time; it cannot prove future synchronization, drift,
// migration behavior or the ordering between two application processors.
//
// The alternative is not free. Without this admission the SMP monotonic source
// stays on the HPET main counter, whose every read is an MMIO access. Under a
// hardware-virtualized product topology that is a VM exit serialized against
// the other virtual CPUs, so scheduler, timeout, and IPC paths pay a
// cross-CPU-serialized exit for each timestamp.
const TSC_SYNC_NO_CPU: u32 = u32::MAX;
const TSC_SYNC_WINDOW_NANOS: u64 = 2_000_000;
const TSC_SYNC_RENDEZVOUS_TIMEOUT_NANOS: u64 = 200_000_000;
const TSC_SYNC_DEADLINE_POLL_SPINS: u32 = 1_024;
static TSC_SYNC_ACTIVE_CPU: AtomicU32 = AtomicU32::new(TSC_SYNC_NO_CPU);
static TSC_SYNC_RUNNING: AtomicBool = AtomicBool::new(false);
static TSC_SYNC_TARGET_PRESENT: AtomicBool = AtomicBool::new(false);
static TSC_SYNC_LAST: AtomicU64 = AtomicU64::new(0);
static TSC_SYNC_MAX_WARP: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSourceInfo {
    pub name: &'static str,
    pub frequency_hz: u64,
}

/// Why a TSC was or was not admitted, recorded during `init`.
///
/// The three fields are independent failure causes and a caller that sees only
/// "no clocksource" cannot tell them apart: a CPU without invariant TSC, an
/// invariant TSC whose rate no enumeration reports, and a rate that was
/// measured but fell outside the admitted range.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TscAdmissionFacts {
    pub invariant_supported: bool,
    /// Architectural CPUID leaf `0x15`, or an advertised KVM timing leaf.
    pub cpuid_frequency_hz: Option<u64>,
    /// Measured against another counter when CPUID cannot report a rate.
    pub calibrated_frequency_hz: Option<u64>,
}

static TSC_FACTS: Mutex<TscAdmissionFacts> = Mutex::new(TscAdmissionFacts {
    invariant_supported: false,
    cpuid_frequency_hz: None,
    calibrated_frequency_hz: None,
});

/// What `init` observed about this CPU's TSC.
pub fn tsc_admission_facts() -> TscAdmissionFacts {
    *TSC_FACTS.lock()
}

/// Installs a non-interrupt-counting monotonic clock source. The legacy RTC
/// periodic interrupt is deliberately not a clock source: virtual machines may
/// coalesce or lose those edges while the vCPU is descheduled. An invariant TSC
/// calibrated against HPET is preferred; a validated 64-bit HPET counter is the
/// bounded fallback.
pub fn init() -> Option<ClockSourceInfo> {
    // ORDERING: Acquire pairs with the Release publication of SOURCE below, so
    // a repeated `init` that sees a source also sees its Relaxed payload.
    if SOURCE.load(Ordering::Acquire) != SOURCE_UNINITIALIZED {
        return current_source();
    }

    let mut hpet = init_hpet();
    let invariant_supported = invariant_tsc_supported();
    let cpuid_frequency_hz = invariant_supported.then(cpuid_tsc_frequency_hz).flatten();
    let calibrated_frequency_hz = if invariant_supported && cpuid_frequency_hz.is_none() {
        let calibrated = hpet.and_then(calibrate_tsc_with_hpet);
        if calibrated.is_none() {
            // Calibration failure may mean the HPET stopped after its initial
            // progress check. Do not publish that same untrusted counter.
            hpet = None;
        }
        calibrated
    } else {
        None
    };
    *TSC_FACTS.lock() = TscAdmissionFacts {
        invariant_supported,
        cpuid_frequency_hz,
        calibrated_frequency_hz,
    };
    let tsc_hz = cpuid_frequency_hz
        .or(calibrated_frequency_hz)
        .filter(|hz| (MIN_TSC_HZ..=MAX_TSC_HZ).contains(hz));
    if let Some(tsc_hz) = tsc_hz {
        // The calibrated rate remains useful for each CPU's local
        // TSC-deadline clockevent even when HPET owns global monotonic time.
        TSC_HZ.store(tsc_hz, Ordering::Relaxed);
        TSC_NANOS_MULT.store(nanos_mult_from_hz(tsc_hz), Ordering::Relaxed);
        // Invariant TSC proves rate stability, not cross-CPU offset/skew. Only
        // a uniprocessor topology may expose the raw TSC here. A multiprocessor
        // topology starts on HPET and is upgraded by
        // `promote_smp_tsc_clocksource` once every application processor has
        // completed the bounded zero-warp rendezvous.
        if tsc_clocksource_admitted(super::smp::cpu_count()) {
            TSC_BASE.store(read_tsc_ordered(), Ordering::Relaxed);
            // ORDERING: Release publishes TSC_HZ, TSC_NANOS_MULT and TSC_BASE
            // (all stored Relaxed above) to every reader that Acquires SOURCE.
            SOURCE.store(SOURCE_INVARIANT_TSC, Ordering::Release);
            return Some(ClockSourceInfo {
                name: "invariant-tsc",
                frequency_hz: tsc_hz,
            });
        }
    }

    if let Some((base, period_fs, counter)) = hpet {
        HPET_BASE.store(base, Ordering::Relaxed);
        HPET_PERIOD_FS.store(period_fs, Ordering::Relaxed);
        HPET_NANOS_MULT.store(nanos_mult_from_period_fs(period_fs), Ordering::Relaxed);
        HPET_BASE_COUNTER.store(counter, Ordering::Relaxed);
        // ORDERING: Release publishes the HPET base, period, multiplier and
        // base counter (all stored Relaxed above) to Acquire readers of SOURCE.
        SOURCE.store(SOURCE_HPET, Ordering::Release);
        return Some(ClockSourceInfo {
            name: "hpet",
            frequency_hz: hpet_frequency_hz(period_fs),
        });
    }

    if let Some(pv_hz) = init_kvm_pvclock_bsp(tsc_hz) {
        PVCLOCK_HZ.store(pv_hz, Ordering::Relaxed);
        // ORDERING: Release publishes PVCLOCK_BASE_NANOS, PVCLOCK_HZ and slot 0
        // registration before making SOURCE_KVM_PVCLOCK visible to readers.
        SOURCE.store(SOURCE_KVM_PVCLOCK, Ordering::Release);
        return Some(ClockSourceInfo {
            name: "kvm-pvclock",
            frequency_hz: pv_hz,
        });
    }

    None
}

/// Registers the calling application processor's `MSR_KVM_SYSTEM_TIME_NEW` slot
/// when KVM pvclock is the active monotonic clocksource.
pub fn init_ap(logical_index: u8) {
    // ORDERING: Acquire pairs with the Release publication of SOURCE in `init_clocksource`.
    if SOURCE.load(Ordering::Acquire) != SOURCE_KVM_PVCLOCK {
        return;
    }
    if !register_cpu_pvclock(usize::from(logical_index)) {
        panic!(
            "SMP clocksource invariant: AP {logical_index} could not validate KVM pvclock slot"
        );
    }
}

pub fn current_source() -> Option<ClockSourceInfo> {
    // ORDERING: Acquire pairs with the Release publication of SOURCE, which
    // makes the payload loaded below visible.
    match SOURCE.load(Ordering::Acquire) {
        SOURCE_INVARIANT_TSC => Some(ClockSourceInfo {
            name: "invariant-tsc",
            // ORDERING: ordered after the SOURCE Acquire above; stronger than
            // needed and kept so the read cannot be hoisted above it.
            frequency_hz: TSC_HZ.load(Ordering::Acquire),
        }),
        SOURCE_HPET => {
            // ORDERING: as for TSC_HZ above.
            let period_fs = HPET_PERIOD_FS.load(Ordering::Acquire);
            Some(ClockSourceInfo {
                name: "hpet",
                frequency_hz: hpet_frequency_hz(period_fs),
            })
        }
        SOURCE_KVM_PVCLOCK => Some(ClockSourceInfo {
            name: "kvm-pvclock",
            // ORDERING: Acquire observes PVCLOCK_HZ written before SOURCE was published.
            frequency_hz: PVCLOCK_HZ.load(Ordering::Acquire),
        }),
        _ => None,
    }
}

/// Returns a CPU-local scheduler timestamp when an invariant TSC rate was
/// admitted. This is intentionally not global monotonic authority: callers
/// may only subtract two readings taken during one non-migratable execution
/// interval on the same CPU.
/// Both nanosecond views of one TSC read, or `None` when the invariant TSC is
/// not the clock source. `(monotonic, scheduler_local)` are what `monotonic_nanos`
/// and `scheduler_local_nanos` return for that reading.
///
/// The read is not preceded by `lfence`. The only consumer is the IPC lane's
/// per-switch sample (execution-interval charging and wait stamps), which
/// subtracts two readings of one CPU's clock at millisecond-scale slices and
/// saturates; the fence it used to pay (~140 ticks per round trip, two samples)
/// bought at most the few nanoseconds by which an unordered read can lead the
/// instructions before it. Cross-CPU warp admission and the boot calibration
/// keep `read_tsc_ordered`.
pub(crate) fn tsc_views() -> Option<(u64, u64)> {
    // ORDERING: Acquire pairs with the clocksource promotion, as `monotonic_nanos`.
    if SOURCE.load(Ordering::Acquire) != SOURCE_INVARIANT_TSC {
        return None;
    }
    let hz = TSC_HZ.load(Ordering::Relaxed);
    if hz == 0 {
        return None;
    }
    let tsc = read_tsc_unordered();
    let delta = tsc.saturating_sub(TSC_BASE.load(Ordering::Relaxed));
    Some((nanos_from_tsc_delta(delta, hz), nanos_from_tsc_delta(tsc, hz)))
}

pub fn scheduler_local_nanos() -> Option<u64> {
    let hz = invariant_tsc_frequency_hz()?;
    Some(nanos_from_tsc_delta(read_tsc_ordered(), hz))
}

pub fn invariant_tsc_frequency_hz() -> Option<u64> {
    // The rate is separately admitted for CPU-local TSC-deadline clockevents;
    // global monotonic time may deliberately remain on HPET under SMP.
    // ORDERING: Acquire observes the rate stored before clocksource admission;
    // zero remains the explicit not-calibrated sentinel.
    Some(TSC_HZ.load(Ordering::Acquire)).filter(|frequency| *frequency != 0)
}

/// One lock-free cross-CPU warp observation.
///
/// `TSC_SYNC_LAST` only ever advances, so it holds the largest timestamp any
/// participating CPU has published so far. Observing a local timestamp below
/// that published value proves this CPU's counter genuinely trails another
/// CPU's; a delay between the two reads can only make the local sample larger,
/// so the test has no false positives.
fn tsc_sync_step() {
    // ORDERING: Acquire observes the peer's published sample before this CPU
    // takes the timestamp it will compare against.
    let published = TSC_SYNC_LAST.load(Ordering::Acquire);
    let local = read_tsc_ordered();
    if local < published {
        TSC_SYNC_MAX_WARP.fetch_max(published - local, Ordering::Relaxed);
    }
    // ORDERING: AcqRel keeps the shared publication monotone and makes this
    // sample visible to the peer's next acquire load.
    TSC_SYNC_LAST.fetch_max(local, Ordering::AcqRel);
}

/// Application-processor participation in the bounded TSC warp rendezvous.
///
/// The caller is parked in its `OnlineParked` admission loop and owns no lock,
/// no allocation, and no interrupt state. It returns as soon as the boot
/// processor closes the window, so a rejected or absent rendezvous cannot
/// delay CPU admission beyond the boot processor's own bounded deadline.
pub fn tsc_sync_participate(logical_index: u32) {
    // ORDERING: Acquire pairs with the boot processor's target publication.
    if TSC_SYNC_ACTIVE_CPU.load(Ordering::Acquire) != logical_index {
        return;
    }
    // ORDERING: Release tells the boot processor this exact CPU joined before
    // any sample is contributed.
    TSC_SYNC_TARGET_PRESENT.store(true, Ordering::Release);
    // ORDERING: Acquire observes the window close published by the source.
    while TSC_SYNC_RUNNING.load(Ordering::Acquire) {
        tsc_sync_step();
    }
    // ORDERING: Release lets the source prove the target left the window
    // before the shared rendezvous state is reused for the next CPU.
    TSC_SYNC_TARGET_PRESENT.store(false, Ordering::Release);
}

/// Boot-processor side of the bounded TSC warp rendezvous with one exact
/// application processor.
///
/// Returns the largest cross-CPU backwards observation in nanoseconds, or
/// `None` when the rendezvous could not complete. Both outcomes are
/// fail-closed: only an exact zero-warp measurement can later admit the raw
/// TSC as the multiprocessor monotonic source.
pub fn measure_ap_tsc_warp_nanos(logical_index: u32) -> Option<u64> {
    // ORDERING: Acquire observes the calibrated rate published by clocksource
    // initialization before any rendezvous state is reused.
    let hz = TSC_HZ.load(Ordering::Acquire);
    if hz == 0 || logical_index == TSC_SYNC_NO_CPU {
        return None;
    }
    TSC_SYNC_MAX_WARP.store(0, Ordering::Relaxed);
    TSC_SYNC_LAST.store(read_tsc_ordered(), Ordering::Relaxed);
    TSC_SYNC_TARGET_PRESENT.store(false, Ordering::Relaxed);
    // ORDERING: Release opens the window before the target is named, so a CPU
    // that observes its own index never sees a stale closed window.
    TSC_SYNC_RUNNING.store(true, Ordering::Release);
    TSC_SYNC_ACTIVE_CPU.store(logical_index, Ordering::Release);

    let joined = wait_for_tsc_sync_target(true);
    if joined {
        let window_ticks = ticks_from_nanos(TSC_SYNC_WINDOW_NANOS, hz);
        let started_ticks = read_tsc_ordered();
        while read_tsc_ordered().saturating_sub(started_ticks) < window_ticks {
            tsc_sync_step();
        }
    }
    // ORDERING: Release closes the window before the target publication is
    // withdrawn, so the target always observes a terminating condition.
    TSC_SYNC_RUNNING.store(false, Ordering::Release);
    let left = wait_for_tsc_sync_target(false);
    TSC_SYNC_ACTIVE_CPU.store(TSC_SYNC_NO_CPU, Ordering::Release);
    if !joined || !left {
        return None;
    }
    Some(warp_nanos_for_admission(TSC_SYNC_MAX_WARP.load(Ordering::Relaxed), hz))
}

// The public diagnostic is in nanoseconds, but zero is also the admission
// predicate. Flooring a one-tick warp at GHz rates to zero would incorrectly
// admit a backwards sample; round every nonzero observation away from zero.
fn warp_nanos_for_admission(warp_ticks: u64, hz: u64) -> u64 {
    if warp_ticks == 0 { 0 } else { nanos_from_tsc_delta(warp_ticks, hz).max(1) }
}

/// Waits for the rendezvous target to reach `expected` presence within the
/// bounded rendezvous deadline. The deadline is sampled once per fixed spin
/// batch because the current monotonic source is still the MMIO counter this
/// admission exists to retire.
fn wait_for_tsc_sync_target(expected: bool) -> bool {
    let started_at = monotonic_nanos();
    let mut spins: u32 = 0;
    // ORDERING: Acquire pairs with the target's presence publication.
    while TSC_SYNC_TARGET_PRESENT.load(Ordering::Acquire) != expected {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(TSC_SYNC_DEADLINE_POLL_SPINS)
            && monotonic_nanos().saturating_sub(started_at) >= TSC_SYNC_RENDEZVOUS_TIMEOUT_NANOS
        {
            return false;
        }
        spin_loop();
    }
    true
}

/// Promotes the calibrated invariant TSC to the global monotonic source after
/// every application processor returned a zero observed pairwise warp.
///
/// The promotion is a one-way upgrade performed by the boot processor while
/// every other CPU is still parked before `SchedulerReady`, so no CPU can
/// observe the two time domains out of order. The new origin is chosen so the
/// first TSC-derived reading is not earlier than the last HPET-derived one.
pub fn promote_smp_tsc_clocksource(worst_warp_nanos: u64) -> Option<ClockSourceInfo> {
    if worst_warp_nanos != 0 {
        return None;
    }
    // ORDERING: Acquire observes the calibrated rate and the current source
    // publication. The upgrade is one-way and only ever replaces the validated
    // MMIO fallback, so a repeated promotion is rejected rather than retried.
    let hz = TSC_HZ.load(Ordering::Acquire);
    if hz == 0 || SOURCE.load(Ordering::Acquire) != SOURCE_HPET {
        return None;
    }
    let continuation_nanos = monotonic_nanos();
    let now = read_tsc_ordered();
    TSC_BASE.store(
        now.saturating_sub(ticks_from_nanos(continuation_nanos, hz)),
        Ordering::Relaxed,
    );
    // ORDERING: Release publishes the new origin before the source switch that
    // makes readers use it.
    SOURCE.store(SOURCE_INVARIANT_TSC, Ordering::Release);
    Some(ClockSourceInfo {
        name: "invariant-tsc",
        frequency_hz: hz,
    })
}

/// Bounded wall-clock budget for a spin loop, sampled once per fixed batch of
/// iterations.
///
/// A spin loop must never read the monotonic source on every iteration. Until
/// the multiprocessor TSC admission completes, that source is the HPET main
/// counter, and under the virtualized product topology each read is an exit
/// serialized against the other CPUs: a waiter polling it per iteration
/// actively slows the owner it is waiting for, which converts a bounded
/// dead-owner watchdog into the dominant cost of the path it protects.
///
/// Batching costs no useful resolution because every caller's budget is orders
/// of magnitude larger than one batch of spins.
pub struct SpinDeadline {
    started_at_nanos: u64,
    elapsed_nanos: u64,
    spins: u32,
}

impl SpinDeadline {
    const SAMPLE_INTERVAL_SPINS: u32 = 1_024;

    pub fn start() -> Self {
        Self {
            started_at_nanos: monotonic_nanos(),
            elapsed_nanos: 0,
            spins: 0,
        }
    }

    /// Returns the nanoseconds elapsed since the deadline started, refreshing
    /// the monotonic sample on the first call and once per batch afterwards.
    pub fn elapsed_nanos(&mut self) -> u64 {
        if self.spins.is_multiple_of(Self::SAMPLE_INTERVAL_SPINS) {
            self.elapsed_nanos = monotonic_nanos().saturating_sub(self.started_at_nanos);
        }
        self.spins = self.spins.wrapping_add(1);
        self.elapsed_nanos
    }

    /// Returns an exact, unbatched elapsed measurement. Use this only on a
    /// terminal path such as a watchdog panic message.
    pub fn exact_elapsed_nanos(&self) -> u64 {
        monotonic_nanos().saturating_sub(self.started_at_nanos)
    }
}

fn ticks_from_nanos(nanos: u64, hz: u64) -> u64 {
    u64::try_from(
        u128::from(nanos)
            .saturating_mul(u128::from(hz))
            .checked_div(1_000_000_000)
            .unwrap_or(u128::MAX),
    )
    .unwrap_or(u64::MAX)
}

/// [`monotonic_nanos`] for tick-resolution consumers: identical source,
/// base and scaling, with an unordered TSC read on the invariant-TSC source.
pub fn monotonic_nanos_coarse() -> u64 {
    // ORDERING: Acquire pairs with the clocksource promotion exactly as in
    // `monotonic_nanos`; the rate and base below were stored before it.
    if SOURCE.load(Ordering::Acquire) == SOURCE_INVARIANT_TSC {
        // ORDERING: Relaxed; published before the source (see above).
        let hz = TSC_HZ.load(Ordering::Relaxed);
        if hz == 0 {
            return 0;
        }
        // ORDERING: Relaxed; published before the source (see above).
        let delta = read_tsc_unordered().saturating_sub(TSC_BASE.load(Ordering::Relaxed));
        return nanos_from_tsc_delta(delta, hz);
    }
    monotonic_nanos()
}

/// Origin and scale of the invariant-TSC clocksource in 10 MHz QPC ticks.
///
/// A user process reproduces the counter with `rdtsc` as
/// `((tsc - tsc_base) * mult) >> 64`, so reading it costs no system call. The
/// pair is write-once: it exists only while the invariant TSC is the active
/// clocksource, and promotion to it happens once per boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QpcParams {
    pub tsc_base: u64,
    pub mult: u64,
}

/// QPC frequency every Windows process observes.
pub const QPC_FREQUENCY_HZ: u64 = 10_000_000;

/// Fixed-point multiplier turning TSC ticks into 10 MHz ticks (`>> 64`).
pub const fn qpc_mult_from_hz(tsc_hz: u64) -> u64 {
    (((QPC_FREQUENCY_HZ as u128) << 64) / tsc_hz as u128) as u64
}

/// QPC ticks for a TSC delta under `mult`.
pub const fn qpc_ticks_from_delta(delta: u64, mult: u64) -> u64 {
    ((delta as u128 * mult as u128) >> 64) as u64
}

pub fn qpc_params() -> Option<QpcParams> {
    // ORDERING: Acquire pairs with the clocksource promotion; the base and rate
    // were stored before the source was published.
    if SOURCE.load(Ordering::Acquire) != SOURCE_INVARIANT_TSC {
        return None;
    }
    let hz = TSC_HZ.load(Ordering::Relaxed);
    if hz == 0 {
        return None;
    }
    Some(QpcParams { tsc_base: TSC_BASE.load(Ordering::Relaxed), mult: qpc_mult_from_hz(hz) })
}

/// The QPC counter as the shared-data fast path computes it, so the system
/// call and the user-mode read never disagree.
pub fn qpc_ticks() -> Option<u64> {
    let params = qpc_params()?;
    Some(qpc_ticks_from_delta(read_tsc_ordered().saturating_sub(params.tsc_base), params.mult))
}

pub fn monotonic_nanos() -> u64 {
    // ORDERING: Acquire pairs with the Release publication of SOURCE; the
    // payload loads below are Relaxed because they are ordered after it.
    match SOURCE.load(Ordering::Acquire) {
        SOURCE_INVARIANT_TSC => {
            let hz = TSC_HZ.load(Ordering::Relaxed);
            if hz == 0 {
                return 0;
            }
            let delta = read_tsc_ordered().saturating_sub(TSC_BASE.load(Ordering::Relaxed));
            nanos_from_tsc_delta(delta, hz)
        }
        SOURCE_HPET => {
            let base = HPET_BASE.load(Ordering::Relaxed);
            let period_fs = HPET_PERIOD_FS.load(Ordering::Relaxed);
            let origin = HPET_BASE_COUNTER.load(Ordering::Relaxed);
            if base == 0 || period_fs == 0 {
                return 0;
            }
            let delta = read_hpet_counter(base).saturating_sub(origin);
            nanos_from_hpet_delta(delta, period_fs)
        }
        SOURCE_KVM_PVCLOCK => pvclock_monotonic_nanos(),
        _ => 0,
    }
}

fn init_hpet() -> Option<(u64, u64, u64)> {
    let base = crate::arch::acpi::hpet_address()?;
    let capabilities =
        // SAFETY: `base` is the HPET GAS address `parse_hpet_table` admitted: non-zero,
        // 1 KiB aligned and entirely below the identity-mapped limit, so the 64-bit
        // capability register at its fixed offset is a mapped, aligned MMIO read.
        unsafe { read_volatile((base as usize + HPET_CAPABILITIES_OFFSET) as *const u64) };
    let period_fs = capabilities >> 32;
    // The HPET specification requires a period no greater than 100 ns. A
    // zero/oversized value or a 32-bit-only counter cannot provide our
    // long-lived monotonic contract without an additional wrap interrupt.
    if capabilities & HPET_COUNTER_64_BIT_CAPABLE == 0 || period_fs == 0 || period_fs > 100_000_000
    {
        return None;
    }
    let configuration = (base as usize + HPET_CONFIGURATION_OFFSET) as *mut u64;
    // SAFETY: same admitted HPET block as the capability read; the configuration
    // register is 8-byte aligned inside the 1 KiB window and volatile access is
    // what the device requires. `init` runs once during single-CPU boot.
    let current = unsafe { read_volatile(configuration) };
    // SAFETY: read-modify-write sets only HPET_ENABLE on the admitted register; no
    // other agent programs the HPET configuration, so the RMW cannot race.
    unsafe { write_volatile(configuration, current | HPET_ENABLE) };
    let first = read_hpet_counter(base);
    let mut advanced = false;
    for _ in 0..100_000 {
        if read_hpet_counter(base) != first {
            advanced = true;
            break;
        }
        spin_loop();
    }
    if !advanced {
        return None;
    }
    Some((base, period_fs, read_hpet_counter(base)))
}

fn calibrate_tsc_with_hpet((base, period_fs, _): (u64, u64, u64)) -> Option<u64> {
    let calibration_ticks = ((u128::from(TSC_CALIBRATION_NANOS) * FEMTOSECONDS_PER_NANOSECOND)
        .div_ceil(u128::from(period_fs)))
    .try_into()
    .ok()?;
    let hpet_start = read_hpet_counter(base);
    let tsc_start = read_tsc_ordered();
    let target = hpet_start.checked_add(calibration_ticks)?;
    if !poll_counter_until(target, HPET_CALIBRATION_POLL_LIMIT, || read_hpet_counter(base)) {
        return None;
    }
    let tsc_end = read_tsc_ordered();
    let hpet_end = read_hpet_counter(base);
    let hpet_delta = hpet_end.saturating_sub(hpet_start);
    let tsc_delta = tsc_end.saturating_sub(tsc_start);
    if hpet_delta == 0 || tsc_delta == 0 {
        return None;
    }
    let elapsed_fs = u128::from(hpet_delta).checked_mul(u128::from(period_fs))?;
    let hz = u128::from(tsc_delta)
        .checked_mul(FEMTOSECONDS_PER_SECOND)?
        .checked_div(elapsed_fs)?;
    u64::try_from(hz).ok()
}

fn poll_counter_until(target: u64, limit: usize, mut read: impl FnMut() -> u64) -> bool {
    for _ in 0..limit {
        if read() >= target {
            return true;
        }
        spin_loop();
    }
    false
}

fn invariant_tsc_supported() -> bool {
    let maximum_extended_leaf = __cpuid(0x8000_0000).eax;
    maximum_extended_leaf >= 0x8000_0007 && __cpuid(0x8000_0007).edx & (1 << 8) != 0
}

const fn tsc_clocksource_admitted(cpu_count: usize) -> bool {
    cpu_count == 1
}

fn cpuid_tsc_frequency_hz() -> Option<u64> {
    tsc_frequency_from_cpuid(__cpuid)
}

fn tsc_frequency_from_cpuid(cpuid: impl Fn(u32) -> CpuidResult) -> Option<u64> {
    const HYPERVISOR_PRESENT: u32 = 1 << 31;
    let valid_rate = |hz| (MIN_TSC_HZ..=MAX_TSC_HZ).contains(&hz);
    let maximum_basic_leaf = cpuid(0).eax;
    if maximum_basic_leaf >= 0x15 {
        let leaf = cpuid(0x15);
        if let Some(hz) = (u64::from(leaf.ecx) * u64::from(leaf.ebx))
            .checked_div(u64::from(leaf.eax))
            .filter(|&hz| valid_rate(hz))
        {
            return Some(hz);
        }
    }
    if maximum_basic_leaf < 1 || cpuid(1).ecx & HYPERVISOR_PRESENT == 0 {
        return None;
    }
    let signature = cpuid(KVM_SIGNATURE_LEAF);
    if (signature.ebx, signature.ecx, signature.edx) != (0x4b4d_564b, 0x564b_4d56, 0x4d)
        || !(KVM_TIMING_LEAF..KVM_SIGNATURE_LEAF + 0x100).contains(&signature.eax)
    {
        return None;
    }
    // KVM VMMs that implement the timing leaf (e.g. Cloud Hypervisor) publish
    // the guest TSC rate in EAX in kHz. Neither the signature nor this rate
    // establishes invariance or cross-CPU monotonicity; init separately gates both.
    let hz = u64::from(cpuid(KVM_TIMING_LEAF).eax) * 1_000;
    valid_rate(hz).then_some(hz)
}

fn kvm_pvclock_supported_from_cpuid(cpuid: impl Fn(u32) -> CpuidResult) -> bool {
    const HYPERVISOR_PRESENT: u32 = 1 << 31;
    if cpuid(0).eax < 1 || (cpuid(1).ecx & HYPERVISOR_PRESENT) == 0 {
        return false;
    }
    let signature = cpuid(KVM_SIGNATURE_LEAF);
    if (signature.ebx, signature.ecx, signature.edx) != (0x4b4d_564b, 0x564b_4d56, 0x4d)
        || !(KVM_FEATURES_LEAF..KVM_SIGNATURE_LEAF + 0x100).contains(&signature.eax)
    {
        return false;
    }
    let required = KVM_FEATURE_CLOCKSOURCE2_BIT | KVM_FEATURE_CLOCKSOURCE_STABLE_BIT;
    (cpuid(KVM_FEATURES_LEAF).eax & required) == required
}

fn pvclock_nanos_from_raw(
    system_time: u64,
    tsc_timestamp: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    tsc: u64,
) -> u64 {
    let delta = u128::from(tsc.saturating_sub(tsc_timestamp));
    let shift_mag = u32::from(tsc_shift.unsigned_abs()).min(31);
    let shifted = if tsc_shift >= 0 {
        delta << shift_mag
    } else {
        delta >> shift_mag
    };
    let offset = u64::try_from((shifted.saturating_mul(u128::from(tsc_to_system_mul))) >> 32)
        .unwrap_or(u64::MAX);
    system_time.saturating_add(offset)
}

fn pvclock_freq_from_raw(tsc_to_system_mul: u32, tsc_shift: i8) -> Option<u64> {
    if tsc_to_system_mul == 0 {
        return None;
    }
    // ns_per_tick = mul * 2^(tsc_shift - 32), so hz = 1e9 * 2^(32 - tsc_shift) / mul
    let shift = 32_i32 - i32::from(tsc_shift);
    let numerator = if shift >= 0 {
        1_000_000_000_u128.checked_shl(shift as u32)?
    } else {
        1_000_000_000_u128 >> ((-shift) as u32)
    };
    let hz = u64::try_from(numerator / u128::from(tsc_to_system_mul)).ok()?;
    (MIN_TSC_HZ..=MAX_TSC_HZ).contains(&hz).then_some(hz)
}

fn pvclock_sample_slot(slot: &PvClockSlot) -> Option<(u64, u8, u32, i8)> {
    for _ in 0..PVCLOCK_INIT_POLL_LIMIT {
        let info_ptr = slot.0.get();
        // SAFETY: `info_ptr` points to a 64-byte-aligned static `PvClockVcpuTimeInfo` page;
        // `version` uses atomic Acquire loads and payload fields use volatile reads while
        // `version` is even and verified unchanged after reading the TSC.
        unsafe {
            // ORDERING: Acquire reads the even seqlock version before loading pvclock fields.
            let v1 = (*info_ptr).version.load(Ordering::Acquire);
            if v1 == 0 || (v1 & 1) != 0 {
                spin_loop();
                continue;
            }
            let tsc_timestamp = read_volatile(&(*info_ptr).tsc_timestamp);
            let system_time = read_volatile(&(*info_ptr).system_time);
            let tsc_to_system_mul = read_volatile(&(*info_ptr).tsc_to_system_mul);
            let tsc_shift = read_volatile(&(*info_ptr).tsc_shift);
            let flags = read_volatile(&(*info_ptr).flags);
            let tsc = read_tsc_ordered();
            // ORDERING: Acquire orders all payload volatile reads + rdtsc before the re-read of `version`.
            fence(Ordering::Acquire);
            let v2 = (*info_ptr).version.load(Ordering::Acquire);
            if v1 != v2 || tsc_to_system_mul == 0 {
                spin_loop();
                continue;
            }
            let nanos = pvclock_nanos_from_raw(
                system_time,
                tsc_timestamp,
                tsc_to_system_mul,
                tsc_shift,
                tsc,
            );
            return Some((nanos, flags, tsc_to_system_mul, tsc_shift));
        }
    }
    None
}

fn write_msr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    // SAFETY: Caller verified architectural KVM MSR availability; CPL0 execution only.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}

fn register_cpu_pvclock(cpu: usize) -> bool {
    if cpu >= PVCLOCK_SLOTS.len() {
        return false;
    }
    let virt = PVCLOCK_SLOTS[cpu].0.get() as u64;
    let phys = kernel_lowlevel::address::lower_half_addr(virt);
    if phys & 0x3f != 0 {
        return false;
    }
    write_msr(MSR_KVM_SYSTEM_TIME_NEW, phys | 1);
    let Some((_, flags, _, _)) = pvclock_sample_slot(&PVCLOCK_SLOTS[cpu]) else {
        return false;
    };
    if (flags & PVCLOCK_TSC_STABLE_BIT) == 0 {
        return false;
    }
    // ORDERING: Release publishes per-CPU slot validation before `pvclock_monotonic_nanos` selects this slot.
    PVCLOCK_REGISTERED[cpu].store(true, Ordering::Release);
    true
}

fn init_kvm_pvclock_bsp(tsc_hz: Option<u64>) -> Option<u64> {
    if !kvm_pvclock_supported_from_cpuid(__cpuid) {
        return None;
    }
    if !register_cpu_pvclock(0) {
        return None;
    }
    let (t1, flags, mul, shift) = pvclock_sample_slot(&PVCLOCK_SLOTS[0])?;
    if (flags & PVCLOCK_TSC_STABLE_BIT) == 0 {
        return None;
    }
    let (t2, _, _, _) = pvclock_sample_slot(&PVCLOCK_SLOTS[0])?;
    if t2 < t1 {
        return None;
    }
    let hz = tsc_hz.or_else(|| pvclock_freq_from_raw(mul, shift))?;
    PVCLOCK_BASE_NANOS.store(t1, Ordering::Relaxed);
    Some(hz)
}

fn pvclock_monotonic_nanos() -> u64 {
    loop {
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        let slot_idx = if cpu < PVCLOCK_REGISTERED.len()
            // ORDERING: Acquire pairs with the Release store after `register_cpu_pvclock` validates this CPU's slot.
            && PVCLOCK_REGISTERED[cpu].load(Ordering::Acquire)
        {
            cpu
        } else {
            0
        };
        let Some((sample, _, _, _)) = pvclock_sample_slot(&PVCLOCK_SLOTS[slot_idx]) else {
            return 0;
        };
        // ORDERING: Acquire prevents the trailing `current_cpu_index` check from reordering before `pvclock_sample_slot`.
        fence(Ordering::Acquire);
        if nucleus_core::util::lockdep::current_cpu_index() == cpu {
            return sample.saturating_sub(PVCLOCK_BASE_NANOS.load(Ordering::Relaxed));
        }
    }
}

fn read_hpet_counter(base: u64) -> u64 {
    // SAFETY: `base` was admitted as in `init_hpet` (aligned, identity-mapped); the
    // main counter is a read-only 64-bit MMIO register, so a volatile read has no
    // side effects and is valid from any CPU or context.
    unsafe { read_volatile((base as usize + HPET_MAIN_COUNTER_OFFSET) as *const u64) }
}

/// `rdtsc` without the leading `lfence`.
///
/// The fence waits for every earlier instruction to retire, which costs tens of
/// ticks and drains the out-of-order window. Callers that sample at scheduler
/// tick resolution (about a millisecond) cannot observe the few nanoseconds of
/// reordering it prevents; the cross-CPU warp admission and nanosecond budget
/// accounting keep the ordered read.
#[inline]
fn read_tsc_unordered() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: `rdtsc` reads the counter into two registers; it touches no
    // memory and is permitted at CPL0 and, here, at CPL3 by CR4.TSD clear.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

fn read_tsc_ordered() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: `lfence; rdtsc` reads the counter into two registers and touches
    // no memory; CR4.TSD is clear.
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// `1e9 / hz` in `NANOS_SHIFT` fixed point, rounded up.
///
/// Rounding up is the whole reason the conversions still round-trip. The
/// product is truncated by the shift, so a multiplier rounded *down* truncates
/// twice: at 2.5 GHz, one millisecond of counter came back as 999,999 ns and
/// the promotion-continuity witness caught it. A multiplier at or above the
/// true ratio makes the result at or above the division's, and the shift can
/// then only bring it back down to it.
fn nanos_mult_from_hz(hz: u64) -> u64 {
    let hz = u128::from(hz.max(1));
    u64::try_from((1_000_000_000_u128 << NANOS_SHIFT).div_ceil(hz)).unwrap_or(u64::MAX)
}

/// `period_fs / 1e6` in `NANOS_SHIFT` fixed point, rounded up for the same
/// reason as [`nanos_mult_from_hz`].
fn nanos_mult_from_period_fs(period_fs: u64) -> u64 {
    u64::try_from((u128::from(period_fs) << NANOS_SHIFT).div_ceil(FEMTOSECONDS_PER_NANOSECOND))
        .unwrap_or(u64::MAX)
}

/// One `mul` and one shift, where a division used to be a libcall.
#[inline]
pub(crate) fn scale_by_nanos_mult(delta: u64, mult: u64) -> u64 {
    u64::try_from((u128::from(delta) * u128::from(mult)) >> NANOS_SHIFT).unwrap_or(u64::MAX)
}

fn nanos_from_tsc_delta(delta: u64, hz: u64) -> u64 {
    // The multiplier is published with the rate, so a zero here means a caller
    // reached this before admission. Deriving it now keeps the answer exact
    // rather than reporting zero elapsed time.
    let mult = match TSC_NANOS_MULT.load(Ordering::Relaxed) {
        0 => nanos_mult_from_hz(hz),
        mult => mult,
    };
    scale_by_nanos_mult(delta, mult)
}

fn nanos_from_hpet_delta(delta: u64, period_fs: u64) -> u64 {
    let mult = match HPET_NANOS_MULT.load(Ordering::Relaxed) {
        0 => nanos_mult_from_period_fs(period_fs),
        mult => mult,
    };
    scale_by_nanos_mult(delta, mult)
}

/// The division this file used to perform, kept as the reference the fixed-point
/// conversions are checked against.
#[cfg(test)]
fn nanos_from_hpet_delta_by_division(delta: u64, period_fs: u64) -> u64 {
    u64::try_from(
        u128::from(delta)
            .saturating_mul(u128::from(period_fs))
            .checked_div(FEMTOSECONDS_PER_NANOSECOND)
            .unwrap_or(u128::MAX),
    )
    .unwrap_or(u64::MAX)
}

fn hpet_frequency_hz(period_fs: u64) -> u64 {
    if period_fs == 0 {
        0
    } else {
        u64::try_from(FEMTOSECONDS_PER_SECOND / u128::from(period_fs)).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpuid_words([eax, ebx, ecx, edx]: [u32; 4]) -> CpuidResult {
        CpuidResult { eax, ebx, ecx, edx }
    }

    #[test]
    fn tsc_frequency_prefers_architectural_rate_when_valid() {
        let cpuid = |leaf| cpuid_words(match leaf {
            0 => [0x15, 0, 0, 0],
            0x15 => [1, 100, 25_000_000, 0],
            _ => panic!("valid architectural rate needs no hypervisor query"),
        });
        assert_eq!(tsc_frequency_from_cpuid(cpuid), Some(2_500_000_000));
    }

    #[test]
    fn tsc_frequency_reads_only_an_enumerated_kvm_timing_leaf() {
        let from_kvm = |hypervisor_present, signature_ecx, last_leaf, rate_khz| {
            let cpuid = |leaf| cpuid_words(match leaf {
                0 => [0x15, 0, 0, 0],
                0x15 => [0; 4],
                1 => [0, 0, if hypervisor_present { 1 << 31 } else { 0 }, 0],
                0x4000_0000 if hypervisor_present => [last_leaf, 0x4b4d_564b, signature_ecx, 0x4d],
                0x4000_0010 if hypervisor_present && signature_ecx == 0x564b_4d56
                    && last_leaf == 0x4000_0010 => [rate_khz, 0, 0, 0],
                _ => panic!("unadvertised CPUID leaf {leaf:#x}"),
            });
            tsc_frequency_from_cpuid(cpuid)
        };
        const KVM: u32 = 0x564b_4d56;
        const LEAF: u32 = 0x4000_0010;
        assert_eq!(from_kvm(true, KVM, LEAF, 3_793_218), Some(3_793_218_000));
        assert_eq!(from_kvm(false, KVM, LEAF, 3_793_218), None);
        assert_eq!(from_kvm(true, 0, LEAF, 3_793_218), None);
        assert_eq!(from_kvm(true, KVM, LEAF - 1, 3_793_218), None);
        assert_eq!(from_kvm(true, KVM, LEAF, 0), None);
        assert_eq!(from_kvm(true, KVM, LEAF, u32::MAX), None);
    }

    #[test]
    fn hpet_calibration_poll_rejects_a_stalled_counter() {
        let mut reads = 0;
        assert!(!poll_counter_until(10, 3, || { reads += 1; 9 }));
        assert_eq!(reads, 3);
        assert!(poll_counter_until(10, 3, || { reads += 1; reads + 6 }));
        assert!(!poll_counter_until(0, 0, || 0));
    }

    #[test]
    fn subnanosecond_tsc_warp_cannot_round_to_zero_for_admission() {
        assert_eq!(warp_nanos_for_admission(0, 4_000_000_000), 0);
        assert_eq!(warp_nanos_for_admission(1, 4_000_000_000), 1);
        assert_eq!(warp_nanos_for_admission(4, 4_000_000_000), 1);
        assert!(warp_nanos_for_admission(8, 4_000_000_000) >= 1);
    }

    #[test]
    fn tsc_delta_conversion_is_exact_for_common_frequencies() {
        assert_eq!(nanos_from_tsc_delta(2_500_000, 2_500_000_000), 1_000_000);
        assert_eq!(
            nanos_from_tsc_delta(4_000_000_000, 4_000_000_000),
            1_000_000_000
        );
    }

    #[test]
    fn hpet_delta_conversion_uses_femtosecond_period() {
        assert_eq!(
            nanos_from_hpet_delta(10_000_000, 100_000_000),
            1_000_000_000
        );
        assert_eq!(hpet_frequency_hz(100_000_000), 10_000_000);
    }

    #[test]
    fn raw_tsc_global_clock_is_rejected_until_smp_offsets_are_admitted() {
        assert!(tsc_clocksource_admitted(1));
        assert!(!tsc_clocksource_admitted(2));
        assert!(!tsc_clocksource_admitted(4));
        assert!(!tsc_clocksource_admitted(8));
    }

    #[test]
    fn smp_tsc_promotion_requires_an_exact_zero_cross_cpu_warp() {
        // A promotion attempt is admissible only for a measured zero warp. Any
        // nonzero observation, and any rendezvous that failed to complete, must
        // leave the validated MMIO counter as the multiprocessor source.
        assert!(promote_smp_tsc_clocksource(1).is_none());
        assert!(promote_smp_tsc_clocksource(u64::MAX).is_none());
        // Zero warp is necessary but not sufficient: an uncalibrated rate or a
        // source that is not the HPET fallback still refuses the upgrade, so
        // the host-test build (no clocksource initialized) stays rejected.
        assert!(promote_smp_tsc_clocksource(0).is_none());
    }

    #[test]
    fn tsc_origin_conversion_round_trips_the_promotion_continuity_math() {
        // The promotion picks an origin so the first TSC-derived reading is not
        // earlier than the last HPET-derived one; both conversions must agree.
        let hz = 2_500_000_000_u64;
        assert_eq!(ticks_from_nanos(1_000_000_000, hz), hz);
        assert_eq!(nanos_from_tsc_delta(ticks_from_nanos(4_000, hz), hz), 4_000);
        assert_eq!(ticks_from_nanos(0, hz), 0);
    }

    /// The fixed-point conversion replaced a `__udivti3` call. It has to give
    /// the same answer as the division it replaced, across the whole admitted
    /// rate range and out to a realistic uptime, or it traded a real cost for a
    /// real bug.
    #[test]
    fn the_fixed_point_conversion_matches_the_division_it_replaced() {
        fn by_division(delta: u64, hz: u64) -> u64 {
            u64::try_from(
                u128::from(delta)
                    .saturating_mul(1_000_000_000)
                    .checked_div(u128::from(hz.max(1)))
                    .unwrap_or(u128::MAX),
            )
            .unwrap_or(u64::MAX)
        }

        for hz in [
            MIN_TSC_HZ,
            1_000_000_000,
            2_400_000_000,
            3_991_222_000,
            MAX_TSC_HZ,
        ] {
            let mult = nanos_mult_from_hz(hz);
            // One second, one hour, and one day of counter, plus the edges.
            for delta in [0, 1, 1_000, hz, hz * 3_600, hz.saturating_mul(86_400)] {
                let exact = by_division(delta, hz);
                let scaled = scale_by_nanos_mult(delta, mult);
                // The multiplier rounds up and the shift truncates, so the
                // result is never below the division's and never more than one
                // part in 2^48 of the counter delta above it.
                let slack = (u128::from(delta) >> NANOS_SHIFT) as u64 + 1;
                assert!(
                    scaled >= exact && scaled - exact <= slack,
                    "hz={hz} delta={delta}: fixed point {scaled} vs division {exact}"
                );
            }
        }
    }

    /// Same obligation for the HPET path, against the division still in this
    /// file as the reference.
    #[test]
    fn the_hpet_fixed_point_conversion_matches_its_division() {
        for period_fs in [69_841_279_u64, 100_000_000, 10_000_000] {
            let mult = nanos_mult_from_period_fs(period_fs);
            for delta in [0_u64, 1, 1_000, 14_318_180, 14_318_180 * 3_600] {
                let exact = nanos_from_hpet_delta_by_division(delta, period_fs);
                let scaled = scale_by_nanos_mult(delta, mult);
                let slack = (u128::from(delta) >> NANOS_SHIFT) as u64 + 1;
                assert!(
                    scaled >= exact && scaled - exact <= slack,
                    "period_fs={period_fs} delta={delta}: {scaled} vs {exact}"
                );
            }
        }
    }

    #[test]
    fn kvm_pvclock_requires_stable_clocksource_cpuid_bits() {
        let check = |hypervisor: bool, max_leaf: u32, features_eax: u32| {
            let cpuid = |leaf| {
                cpuid_words(match leaf {
                    0 => [1, 0, 0, 0],
                    1 => [0, 0, if hypervisor { 1 << 31 } else { 0 }, 0],
                    0x4000_0000 => [max_leaf, 0x4b4d_564b, 0x564b_4d56, 0x4d],
                    0x4000_0001 => [features_eax, 0, 0, 0],
                    _ => panic!("unexpected leaf {leaf:#x}"),
                })
            };
            kvm_pvclock_supported_from_cpuid(cpuid)
        };
        let both = KVM_FEATURE_CLOCKSOURCE2_BIT | KVM_FEATURE_CLOCKSOURCE_STABLE_BIT;
        assert!(check(true, 0x4000_0010, both));
        assert!(!check(false, 0x4000_0010, both));
        assert!(!check(true, 0x4000_0000, both));
        assert!(!check(true, 0x4000_0001, KVM_FEATURE_CLOCKSOURCE2_BIT));
        assert!(!check(true, 0x4000_0001, KVM_FEATURE_CLOCKSOURCE_STABLE_BIT));
    }

    #[test]
    fn kvm_pvclock_scaling_matches_shifted_multiplier() {
        // 2.0 GHz TSC (0.5 ns/tick):
        // - shift = 0, mul = 2^31 => 2_000_000 ticks = 1_000_000 ns
        // - shift = +1, mul = 2^30 => (delta << 1) * 2^30 >> 32 = delta * 0.5 ns
        // 4.0 GHz TSC (0.25 ns/tick):
        // - shift = -1, mul = 2^31 => 4_000_000 ticks = 1_000_000 ns
        assert_eq!(pvclock_nanos_from_raw(10_000, 1_000, 1 << 31, 0, 2_001_000), 1_010_000);
        assert_eq!(pvclock_nanos_from_raw(10_000, 1_000, 1 << 31, -1, 4_001_000), 1_010_000);
        assert_eq!(pvclock_nanos_from_raw(10_000, 1_000, 1 << 30, 1, 2_001_000), 1_010_000);
        assert_eq!(pvclock_freq_from_raw(1 << 31, 0), Some(2_000_000_000));
        assert_eq!(pvclock_freq_from_raw(1 << 31, -1), Some(4_000_000_000));
        assert_eq!(pvclock_freq_from_raw(1 << 30, 1), Some(2_000_000_000));
    }

    #[test]
    fn qpc_fixed_point_matches_exact_division_within_one_tick() {
        for hz in [1_000_000_000_u64, 2_419_200_000, 3_000_000_000, 4_700_000_000] {
            let mult = qpc_mult_from_hz(hz);
            for delta in [0_u64, 1, hz / 10_000_000, hz, 7 * hz + 12_345, 86_400 * hz] {
                let exact = (delta as u128 * QPC_FREQUENCY_HZ as u128 / hz as u128) as u64;
                let fast = qpc_ticks_from_delta(delta, mult);
                assert!(fast <= exact && exact - fast <= 1, "hz={hz} delta={delta}");
            }
        }
    }
}
