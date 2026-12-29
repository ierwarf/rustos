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
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::clock_protocol::{
    self, FEMTOSECONDS_PER_NANOSECOND, FEMTOSECONDS_PER_SECOND, MAX_TSC_HZ, MIN_TSC_HZ,
    SOURCE_HPET, SOURCE_INVARIANT_TSC, SOURCE_KVM_PVCLOCK, SOURCE_UNINITIALIZED, TSC_SYNC_NO_CPU,
    TscWarpRendezvous, hpet_frequency_hz, nanos_mult_from_hz, nanos_mult_from_period_fs,
    pvclock_freq_from_raw, pvclock_nanos_from_raw, ticks_from_nanos, try_qpc_mult_from_hz,
    warp_nanos_for_admission,
};
use super::pvclock_seqlock;

pub(crate) use super::clock_protocol::{NANOS_SHIFT, scale_by_nanos_mult};
pub use super::clock_protocol::{QPC_FREQUENCY_HZ, qpc_mult_from_hz, qpc_ticks_from_delta};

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
const TSC_CALIBRATION_NANOS: u64 = 20_000_000;
// This is a failure bound, not a clock: exhausting it never admits a rate.
// A stalled HPET must not hang boot indefinitely.
const HPET_CALIBRATION_POLL_LIMIT: usize = 10_000_000;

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
const TSC_SYNC_WINDOW_NANOS: u64 = 2_000_000;
const TSC_SYNC_RENDEZVOUS_TIMEOUT_NANOS: u64 = 200_000_000;
const TSC_SYNC_DEADLINE_POLL_SPINS: u32 = 1_024;
static TSC_SYNC: TscWarpRendezvous = TscWarpRendezvous::new();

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

static TSC_FACTS: TrackedSpinLock<TscAdmissionFacts, { LockClass::HalFirmware as u8 }> =
    TrackedSpinLock::new(TscAdmissionFacts {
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
            clock_protocol::publish_tsc_source(&SOURCE, &TSC_BASE, read_tsc_ordered());
            return Some(ClockSourceInfo {
                name: "invariant-tsc",
                frequency_hz: tsc_hz,
            });
        }
    }

    if let Some((base, period_fs, counter)) = hpet {
        clock_protocol::publish_hpet_source(
            &SOURCE,
            &HPET_BASE,
            &HPET_PERIOD_FS,
            &HPET_NANOS_MULT,
            &HPET_BASE_COUNTER,
            base,
            period_fs,
            counter,
        );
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
    let snap = clock_protocol::read_tsc_snapshot(&SOURCE, &TSC_HZ, &TSC_NANOS_MULT, &TSC_BASE)?;
    let tsc = read_tsc_unordered();
    let delta = tsc.saturating_sub(snap.base);
    Some((
        scale_by_nanos_mult(delta, snap.mult),
        scale_by_nanos_mult(tsc, snap.mult),
    ))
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

/// Application-processor participation in the bounded TSC warp rendezvous.
///
/// The caller is parked in its `OnlineParked` admission loop and owns no lock,
/// no allocation, and no interrupt state. It returns as soon as the boot
/// processor closes the window, so a rejected or absent rendezvous cannot
/// delay CPU admission beyond the boot processor's own bounded deadline.
pub fn tsc_sync_participate(logical_index: u32) {
    let _ = TSC_SYNC.participate(logical_index, read_tsc_ordered);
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
    let window_ticks = ticks_from_nanos(TSC_SYNC_WINDOW_NANOS, hz);
    let max_warp_ticks = TSC_SYNC.measure_with(
        logical_index,
        read_tsc_ordered,
        wait_for_tsc_sync_state,
        |rendezvous, read_tsc| {
            let started_ticks = read_tsc();
            while read_tsc().saturating_sub(started_ticks) < window_ticks {
                rendezvous.step(&mut *read_tsc);
            }
        },
    )?;
    Some(warp_nanos_for_admission(max_warp_ticks, hz))
}

/// Waits for the rendezvous state word to reach `expected` within the bounded
/// rendezvous deadline. The deadline is sampled once per fixed spin batch
/// because the current monotonic source is still the MMIO counter this
/// admission exists to retire.
fn wait_for_tsc_sync_state(state: &AtomicU64, expected: u64) -> bool {
    let started_at = monotonic_nanos();
    let mut spins: u32 = 0;
    // ORDERING: Acquire pairs with the target's state transition.
    while state.load(Ordering::Acquire) != expected {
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
    let hz = clock_protocol::promote_hpet_to_tsc(
        &SOURCE,
        &TSC_HZ,
        &TSC_BASE,
        worst_warp_nanos,
        monotonic_nanos,
        read_tsc_ordered,
    )?;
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

/// [`monotonic_nanos`] for tick-resolution consumers: identical source,
/// base and scaling, with an unordered TSC read on the invariant-TSC source.
pub fn monotonic_nanos_coarse() -> u64 {
    if let Some(snap) =
        clock_protocol::read_tsc_snapshot(&SOURCE, &TSC_HZ, &TSC_NANOS_MULT, &TSC_BASE)
    {
        let delta = read_tsc_unordered().saturating_sub(snap.base);
        return scale_by_nanos_mult(delta, snap.mult);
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

pub fn qpc_params() -> Option<QpcParams> {
    let snap = clock_protocol::read_tsc_snapshot(&SOURCE, &TSC_HZ, &TSC_NANOS_MULT, &TSC_BASE)?;
    let mult = try_qpc_mult_from_hz(snap.hz)?;
    Some(QpcParams { tsc_base: snap.base, mult })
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
    if capabilities & HPET_COUNTER_64_BIT_CAPABLE == 0 || period_fs == 0 || period_fs > clock_protocol::HPET_MAX_PERIOD_FS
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

fn pvclock_sample_slot(slot: &PvClockSlot) -> Option<(u64, u8, u32, i8)> {
    for _ in 0..PVCLOCK_INIT_POLL_LIMIT {
        let info_ptr = slot.0.get();
        // SAFETY: `info_ptr` points to a 64-byte-aligned static `PvClockVcpuTimeInfo` page;
        // `version` is an atomic and the payload fields are read volatile only between the
        // seqlock's even-version check and its unchanged-version re-check.
        let sample = pvclock_seqlock::read_validated(unsafe { &(*info_ptr).version }, || unsafe {
            let tsc_timestamp = read_volatile(&(*info_ptr).tsc_timestamp);
            let system_time = read_volatile(&(*info_ptr).system_time);
            let tsc_to_system_mul = read_volatile(&(*info_ptr).tsc_to_system_mul);
            let tsc_shift = read_volatile(&(*info_ptr).tsc_shift);
            let flags = read_volatile(&(*info_ptr).flags);
            let tsc = read_tsc_ordered();
            (tsc_timestamp, system_time, tsc_to_system_mul, tsc_shift, flags, tsc)
        });
        let Some((tsc_timestamp, system_time, tsc_to_system_mul, tsc_shift, flags, tsc)) = sample
        else {
            spin_loop();
            continue;
        };
        if tsc_to_system_mul == 0 {
            spin_loop();
            continue;
        }
        let nanos =
            pvclock_nanos_from_raw(system_time, tsc_timestamp, tsc_to_system_mul, tsc_shift, tsc);
        return Some((nanos, flags, tsc_to_system_mul, tsc_shift));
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

    #[test]
    fn qpc_multiplier_rejects_unrepresentable_low_tsc_rates() {
        assert_eq!(try_qpc_mult_from_hz(0), None);
        assert_eq!(try_qpc_mult_from_hz(MIN_TSC_HZ), None);
        assert_eq!(try_qpc_mult_from_hz(QPC_FREQUENCY_HZ), None);
        assert!(try_qpc_mult_from_hz(QPC_FREQUENCY_HZ + 1).is_some());
    }

    #[test]
    fn pvclock_freq_rejects_overflowing_left_shift() {
        assert_eq!(pvclock_freq_from_raw(1, -67), None);
        assert_eq!(pvclock_freq_from_raw(1, i8::MIN), None);
    }
}
