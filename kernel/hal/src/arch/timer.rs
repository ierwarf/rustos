//! Per-CPU local APIC TSC-deadline clockevent.
//!
//! - **Owner:** `kernel-hal` owns local timer hardware programming; kernel-ps
//!   owns scheduling policy after each edge.
//! - **Boundary:** Every online CPU, the BSP included, receives one fixed
//!   private vector and a calibrated invariant-TSC deadline. The legacy PIT is
//!   not a clockevent; the HPET/TSC clocksource supplies elapsed time.
//! - **Lifecycle:** Program the LVT while interrupts are disabled, arm before
//!   Online publication, rearm after clockevent work and before EOI, and stop
//!   on CPU teardown.
//! - **Concurrency:** Each CPU writes only its local APIC view, deadline MSR,
//!   and indexed quantum slot. The global sleeper registry is serviced by the
//!   BSP only; any CPU that registers an earlier deadline kicks the BSP with
//!   the private timer-kick IPI so the BSP reprograms its one-shot edge.
//! - **Failure:** Missing TSC deadline, invariant-TSC calibration, local APIC,
//!   or deadline progress fails CPU admission.
//! - **Forbidden:** No PIT or other shared timer programming, interrupt-counting
//!   wall clock, uncalibrated APIC count, vector shared with MSI, or deadline
//!   rounded up to a multiple of an unrelated period.
//! - **Evidence:** `per-cpu-clockevent-lifecycle`.
//!
//! The next edge is the earliest of the local quantum end, the BSP sleeper
//! deadline (BSP only), and a coalesced local device-wake edge requested by
//! kernel-ps. Neither a registry nor a device-wake edge resets the quantum
//! unless the quantum has actually expired.

use core::arch::x86_64::{__cpuid, _mm_mfence, _rdtsc};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use x86_64::registers::model_specific::Msr;

use super::acpi::MAX_SUPPORTED_CPUS;

mod registry_edge;

const IA32_TSC_DEADLINE: u32 = 0x6e0;
const CPUID_TSC_DEADLINE: u32 = 1 << 24;
const APIC_LVT_TSC_DEADLINE: u32 = 2 << 17;
const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Scheduler preemption quantum of every CPU. A private one-millisecond
/// quantum on every AP multiplied periodic scheduler entries by the CPU count
/// and made an otherwise idle 8-vCPU guest contend on scheduler bookkeeping
/// thousands of times per second. Immediate IPC/wake/IPI safe points remain
/// independent of this bounded periodic fallback.
pub const QUANTUM_NANOS: u64 = 4_000_000;

/// Keep device coalescing and retry backoff for a registry that *stays* due
/// after service. Neither should round up a newly armed short sleep.
const RETRY_EDGE_NANOS: u64 = 50_000;
const FIRST_EDGE_NANOS: u64 = 2_000;

fn registry_wait_nanos(due: u64, now: u64, serviced: bool) -> u64 {
    if serviced && due <= now {
        RETRY_EDGE_NANOS
    } else {
        due.saturating_sub(now).max(FIRST_EDGE_NANOS)
    }
}

/// TSC value at which each CPU's current scheduler quantum ends.
static QUANTUM_END: [nucleus_core::util::cache_padded::CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { nucleus_core::util::cache_padded::CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];

/// Optional earlier edge, written and cleared only by the owning CPU while
/// interrupts are masked. Registry reprogramming also observes this instant.
static DEVICE_WAKE_EDGE: [nucleus_core::util::cache_padded::CachePadded<AtomicU64>; MAX_SUPPORTED_CPUS] =
    [const { nucleus_core::util::cache_padded::CachePadded::new(AtomicU64::new(0)) }; MAX_SUPPORTED_CPUS];

/// Monotonic-nanosecond instant of the BSP's programmed edge, or zero while
/// the BSP clockevent is not running. A registry deadline later than this
/// needs no kick: the programmed edge re-reads the registry.
static BSP_EDGE_NANOS: AtomicU64 = AtomicU64::new(0);

/// Whether each CPU has suppressed its periodic quantum tick for tickless idle
/// (`NO_HZ_IDLE`). Written and cleared exclusively on the owning CPU while
/// interrupts are disabled.
static IDLE_TICK_STOPPED: [nucleus_core::util::cache_padded::CachePadded<AtomicBool>; MAX_SUPPORTED_CPUS] =
    [const { nucleus_core::util::cache_padded::CachePadded::new(AtomicBool::new(false)) }; MAX_SUPPORTED_CPUS];

/// Active BSP tickless-idle ceiling (nanoseconds) while `IDLE_TICK_STOPPED[0]`
/// is set; used by `rearm_bsp_for_registry` when an AP kicks the BSP with an
/// earlier sleeper deadline.
static BSP_IDLE_HORIZON_NANOS: AtomicU64 = AtomicU64::new(0);

/// Admits and arms this CPU's clockevent. The caller runs with interrupts
/// masked on the CPU it names (BSP before its scheduler starts, an AP before
/// it publishes Online).
pub fn init_current_cpu() -> bool {
    if x86_64::instructions::interrupts::are_enabled() {
        return false;
    }
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    if logical_index >= MAX_SUPPORTED_CPUS {
        return false;
    }
    if __cpuid(1).ecx & CPUID_TSC_DEADLINE == 0 {
        return false;
    }
    let Some(tsc_hz) = super::clock::invariant_tsc_frequency_hz() else {
        return false;
    };
    let Some(quantum) = cycles_for_nanos(QUANTUM_NANOS, tsc_hz) else {
        return false;
    };

    // Intel SDM's TSC-deadline programming contract requires the xAPIC LVT
    // write to become visible before the IA32_TSC_DEADLINE WRMSR.  Keeping the
    // LVT masked while arming can lose the only first edge if a heavily
    // oversubscribed vCPU is descheduled until after that deadline.
    if !super::msi::write_lvt_timer_for_current_cpu(
        (u32::from(super::idt::LOCAL_TIMER_VECTOR) & 0xff) | APIC_LVT_TSC_DEADLINE,
    ) {
        return false;
    }
    // SAFETY: MFENCE is in the x86_64 baseline. Intel specifies it to order
    // the LVT write (MMIO in xAPIC mode, a non-serializing WRMSR in x2APIC
    // mode) before the following IA32_TSC_DEADLINE WRMSR.
    unsafe { _mm_mfence() };
    // SAFETY: `_rdtsc` is available after invariant-TSC and deadline admission.
    let now = unsafe { _rdtsc() };
    let end = now
        .checked_add(quantum)
        .unwrap_or_else(|| panic!("local timer invariant: initial TSC deadline overflow"));
    // ORDERING: Release publishes the first quantum end after the fenced LVT
    // configuration and before this CPU can publish Online.
    QUANTUM_END[logical_index].store(end, Ordering::Release);
    DEVICE_WAKE_EDGE[logical_index].store(0, Ordering::Relaxed);
    IDLE_TICK_STOPPED[logical_index].store(false, Ordering::Relaxed);
    if logical_index == 0 {
        BSP_IDLE_HORIZON_NANOS.store(0, Ordering::Relaxed);
    }
    program_next_edge(logical_index, now, tsc_hz, false);
    true
}

/// Rearms the current CPU after an edge. Runs from the clockevent handler after
/// all scheduler work and before EOI: arming at entry would let the deadline
/// expire while IF=0 and cause an immediate interrupt on IRET, starving a newly
/// selected user context before its first instruction. The quantum restarts
/// from the handler's own clock read, so the next edge is strictly in the
/// future and no period is ever "caught up" in whole multiples.
pub fn arm_next_edge() {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    assert!(
        logical_index < MAX_SUPPORTED_CPUS,
        "local timer invariant: invalid CPU entered clockevent"
    );
    let Some(tsc_hz) = super::clock::invariant_tsc_frequency_hz() else {
        panic!("local timer invariant: invariant TSC disappeared (cpu={logical_index})");
    };
    // SAFETY: this handler runs only after the admitted TSC-deadline vector.
    let now = unsafe { _rdtsc() };
    // ORDERING: Acquire observes the initial or prior edge's quantum end.
    let end = QUANTUM_END[logical_index].load(Ordering::Acquire);
    assert_ne!(
        end, 0,
        "local timer invariant: interrupt arrived before initial deadline"
    );
    if now >= end {
        let Some(quantum) = cycles_for_nanos(QUANTUM_NANOS, tsc_hz) else {
            panic!(
                "local timer invariant: invalid TSC frequency (cpu={logical_index}, tsc_hz={tsc_hz})"
            );
        };
        let next = now
            .checked_add(quantum)
            .unwrap_or_else(|| panic!("local timer invariant: TSC deadline exhausted"));
        // ORDERING: Release publishes the restarted quantum before the
        // deadline MSR is armed.
        QUANTUM_END[logical_index].store(next, Ordering::Release);
    }
    // A clockevent has provided the requested safe point. If the scheduler
    // could not run here, kernel-ps still owns its durable reschedule request.
    DEVICE_WAKE_EDGE[logical_index].store(0, Ordering::Relaxed);
    IDLE_TICK_STOPPED[logical_index].store(false, Ordering::Relaxed);
    if logical_index == 0 {
        BSP_IDLE_HORIZON_NANOS.store(0, Ordering::Relaxed);
    }
    program_next_edge(logical_index, now, tsc_hz, true);
}

/// Suppresses this idle CPU's periodic `QUANTUM_NANOS` clockevent right before
/// `enable_and_hlt()` (`NO_HZ_IDLE`) so KVM/host CPUs can enter deep C-states
/// (C3/CC6/PC6) without waking 250 times per second per vCPU.
///
/// - **APs (`cpu != 0`):** disarm `IA32_TSC_DEADLINE` completely (`write 0`);
///   only a reschedule/TLB IPI or device IRQ wakes the AP.
/// - **BSP (`cpu == 0`):** arm a single one-shot edge for the earliest of
///   `rtc::next_service_nanos()` and `now + max_idle_nanos` (or keep the
///   ordinary quantum when `bsp_max_idle_nanos` is `None` or a sleeper is
///   already due within one quantum). Any AP registering an earlier sleeper
///   observes `BSP_EDGE_NANOS` via the SeqCst `registry_edge` protocol and
///   kicks the BSP with `TIMER_KICK_IPI_VECTOR`.
///
/// Must be called with interrupts disabled (`IF=0`) immediately before
/// `enable_and_hlt()`.
pub fn enter_tickless_idle(bsp_max_idle_nanos: Option<u64>) {
    if x86_64::instructions::interrupts::are_enabled() {
        return;
    }
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    if cpu >= MAX_SUPPORTED_CPUS {
        return;
    }
    if QUANTUM_END[cpu].load(Ordering::Acquire) == 0
        || DEVICE_WAKE_EDGE[cpu].load(Ordering::Relaxed) != 0
    {
        return;
    }
    if cpu != 0 {
        IDLE_TICK_STOPPED[cpu].store(true, Ordering::Relaxed);
        // Intel SDM Vol 3A §11.5.4.1 / AMD APM: writing 0 disarms TSC-deadline.
        write_deadline(0);
        return;
    }
    let Some(max_idle_nanos) = bsp_max_idle_nanos else {
        return;
    };
    if max_idle_nanos <= QUANTUM_NANOS {
        return;
    }
    let Some(tsc_hz) = super::clock::invariant_tsc_frequency_hz() else {
        return;
    };
    // SAFETY: CPUID admission proved invariant TSC + TSC-deadline exist.
    let now = unsafe { _rdtsc() };
    program_bsp_idle_edge(now, tsc_hz, max_idle_nanos);
}

/// Restores this CPU's periodic preemption quantum when leaving tickless idle.
/// Must be called with interrupts disabled (`IF=0`). Fast-path no-op whenever
/// tickless idle is not active on this CPU.
pub fn exit_tickless_idle() {
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    if cpu >= MAX_SUPPORTED_CPUS || !IDLE_TICK_STOPPED[cpu].load(Ordering::Relaxed) {
        return;
    }
    IDLE_TICK_STOPPED[cpu].store(false, Ordering::Relaxed);
    if cpu == 0 {
        BSP_IDLE_HORIZON_NANOS.store(0, Ordering::Relaxed);
    }
    let Some(tsc_hz) = super::clock::invariant_tsc_frequency_hz() else {
        return;
    };
    // SAFETY: CPUID admission proved invariant TSC + TSC-deadline exist.
    let now = unsafe { _rdtsc() };
    refresh_quantum_end_from_now(cpu, now, tsc_hz);
    program_next_edge(cpu, now, tsc_hz, false);
}

fn refresh_quantum_end_from_now(cpu: usize, now: u64, tsc_hz: u64) {
    if let Some(next) = cycles_for_nanos(QUANTUM_NANOS, tsc_hz).and_then(|q| now.checked_add(q)) {
        QUANTUM_END[cpu].store(next, Ordering::Release);
    }
}

fn choose_bsp_idle_wait_nanos(
    max_idle_nanos: u64,
    next_registry_due: Option<u64>,
    now_nanos: u64,
) -> Option<u64> {
    if max_idle_nanos <= QUANTUM_NANOS {
        return None;
    }
    let wait = match next_registry_due {
        Some(due) => registry_wait_nanos(due, now_nanos, false).min(max_idle_nanos),
        None => max_idle_nanos,
    };
    (wait > QUANTUM_NANOS).then_some(wait)
}

fn program_bsp_idle_edge(now: u64, tsc_hz: u64, max_idle_nanos: u64) {
    registry_edge::begin_rearm(&BSP_EDGE_NANOS);
    let now_nanos = super::rtc::monotonic_nanos();
    let next_due = super::rtc::next_service_nanos();
    if let Some(wait) = choose_bsp_idle_wait_nanos(max_idle_nanos, next_due, now_nanos)
        && let Some(deadline) = cycles_for_nanos(wait, tsc_hz).and_then(|c| now.checked_add(c))
    {
        BSP_IDLE_HORIZON_NANOS.store(max_idle_nanos, Ordering::Relaxed);
        IDLE_TICK_STOPPED[0].store(true, Ordering::Relaxed);
        // ORDERING: Release publishes the extended BSP edge to AP registry
        // writers; `begin_rearm` above already executed the paired SeqCst fence.
        BSP_EDGE_NANOS.store(now_nanos.saturating_add(wait).max(1), Ordering::Release);
        write_deadline(deadline);
        return;
    }
    IDLE_TICK_STOPPED[0].store(false, Ordering::Relaxed);
    BSP_IDLE_HORIZON_NANOS.store(0, Ordering::Relaxed);
    if QUANTUM_END[0].load(Ordering::Acquire) <= now {
        refresh_quantum_end_from_now(0, now, tsc_hz);
    }
    program_next_edge(0, now, tsc_hz, false);
}

/// Bring the next ordinary local clockevent forward. Kernel-ps calls this
/// after it has published a local reschedule; this never switches context in
/// a device interrupt or shortens the scheduler's quantum accounting.
pub fn request_local_device_wake_edge() {
    x86_64::instructions::interrupts::without_interrupts(|| {
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        let Some(edge) = DEVICE_WAKE_EDGE.get(cpu) else { return };
        // ORDERING: Acquire pairs with `arm_next_edge`'s Release store of `QUANTUM_END[cpu]`.
        if edge.load(Ordering::Relaxed) != 0 || QUANTUM_END[cpu].load(Ordering::Acquire) == 0 {
            return;
        }
        let Some(hz) = super::clock::invariant_tsc_frequency_hz() else { return };
        // SAFETY: this CPU initialized its calibrated TSC-deadline clockevent.
        let now = unsafe { _rdtsc() };
        if IDLE_TICK_STOPPED[cpu].swap(false, Ordering::Relaxed) {
            if cpu == 0 {
                BSP_IDLE_HORIZON_NANOS.store(0, Ordering::Relaxed);
            }
            if QUANTUM_END[cpu].load(Ordering::Acquire) <= now {
                refresh_quantum_end_from_now(cpu, now, hz);
            }
        }
        if let Some(due) = cycles_for_nanos(RETRY_EDGE_NANOS, hz).and_then(|cycles| now.checked_add(cycles)) {
            edge.store(due, Ordering::Relaxed);
            program_next_edge(cpu, now, hz, false);
        }
    });
}

/// Tells the BSP that the sleeper registry now needs service at `due_nanos`
/// (monotonic nanoseconds). Cheap when the BSP edge is already earlier.
pub(crate) fn note_registry_deadline(due_nanos: u64) {
    if !registry_edge::needs_kick(&BSP_EDGE_NANOS, due_nanos) {
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        if nucleus_core::util::lockdep::current_cpu_index() == 0 {
            rearm_bsp_for_registry();
            return;
        }
        let Some(bsp) = super::smp::snapshot(0) else {
            panic!("local timer invariant: the BSP lost its lifecycle descriptor (due_nanos={due_nanos})");
        };
        let bsp_apic_id = bsp.apic_id;
        super::msi::send_timer_kick_ipi(bsp_apic_id).unwrap_or_else(|error| {
            panic!("local timer invariant: kick IPI to the BSP failed: {error:?}")
        });
    });
}

/// Timer-kick vector body, on the BSP: re-read the registry and reprogram.
pub(crate) fn on_kick_interrupt() {
    assert_eq!(
        nucleus_core::util::lockdep::current_cpu_index(),
        0,
        "local timer invariant: timer kick delivered to a non-BSP CPU"
    );
    rearm_bsp_for_registry();
}

/// Reprograms the BSP edge without touching its quantum. Callers hold the BSP
/// with interrupts masked, so no edge can interleave between the registry read
/// and the MSR write.
fn rearm_bsp_for_registry() {
    let Some(tsc_hz) = super::clock::invariant_tsc_frequency_hz() else {
        return;
    };
    // SAFETY: only reached after the BSP clockevent admitted the TSC-deadline MSR.
    let now = unsafe { _rdtsc() };
    if IDLE_TICK_STOPPED[0].load(Ordering::Relaxed) {
        let horizon = BSP_IDLE_HORIZON_NANOS.load(Ordering::Relaxed);
        program_bsp_idle_edge(now, tsc_hz, horizon);
        return;
    }
    program_next_edge(0, now, tsc_hz, false);
}

fn program_next_edge(logical_index: usize, now: u64, tsc_hz: u64, serviced: bool) {
    // ORDERING: Acquire observes the quantum end published for this CPU.
    let quantum_end = QUANTUM_END[logical_index].load(Ordering::Acquire);
    let expedited = DEVICE_WAKE_EDGE[logical_index].load(Ordering::Relaxed);
    let mut deadline = choose_device_wake_edge(quantum_end, expedited);
    if logical_index == 0 {
        registry_edge::begin_rearm(&BSP_EDGE_NANOS);
        let now_nanos = super::rtc::monotonic_nanos();
        let registry = super::rtc::next_service_nanos().and_then(|due| {
            let wait = registry_wait_nanos(due, now_nanos, serviced);
            Some((wait, now.checked_add(cycles_for_nanos(wait, tsc_hz)?)?))
        });
        let mut edge_nanos = quantum_remaining_nanos(deadline, now, tsc_hz);
        if let Some((wait, registry_deadline)) = registry {
            if registry_deadline < deadline {
                deadline = registry_deadline;
                edge_nanos = wait;
            }
        }
        // ORDERING: Release publishes the BSP edge to registry writers that
        // decide whether a kick is owed.
        BSP_EDGE_NANOS.store(now_nanos.saturating_add(edge_nanos).max(1), Ordering::Release);
    }
    let min_edge_cycles = cycles_for_nanos(RETRY_EDGE_NANOS, tsc_hz).unwrap_or(1);
    let deadline = strictly_future_deadline(deadline, now, min_edge_cycles)
        .unwrap_or_else(|| panic!("local timer invariant: TSC deadline exhausted"));
    write_deadline(deadline);
}

fn choose_device_wake_edge(ordinary: u64, wake: u64) -> u64 {
    if wake == 0 { ordinary } else { ordinary.min(wake) }
}

/// The deadline to write for an edge that wanted `deadline`: itself while it is
/// still ahead of `now`, otherwise `min_edge_cycles` after `now`. A deadline at
/// or behind the counter would fire at once and, if still due, again on every
/// return, so a late or overdue edge is a catch-up that is strictly in the
/// future and no closer than the minimum edge. `None` when the counter cannot
/// represent it.
fn strictly_future_deadline(deadline: u64, now: u64, min_edge_cycles: u64) -> Option<u64> {
    if deadline <= now {
        now.checked_add(min_edge_cycles.max(1))
    } else {
        Some(deadline)
    }
}

fn quantum_remaining_nanos(quantum_end: u64, now: u64, tsc_hz: u64) -> u64 {
    nanos_for_cycles(quantum_end.saturating_sub(now), tsc_hz)
}

fn write_deadline(deadline: u64) {
    let mut deadline_msr = Msr::new(IA32_TSC_DEADLINE);
    // SAFETY: CPUID admission proved IA32_TSC_DEADLINE exists on this CPU.
    unsafe {
        deadline_msr.write(deadline);
    }
}

fn cycles_for_nanos(nanos: u64, tsc_hz: u64) -> Option<u64> {
    let cycles: u64 = (u128::from(tsc_hz) * u128::from(nanos))
        .div_ceil(NANOS_PER_SECOND)
        .try_into()
        .ok()?;
    (cycles != 0).then_some(cycles)
}

fn nanos_for_cycles(cycles: u64, tsc_hz: u64) -> u64 {
    (u128::from(cycles) * NANOS_PER_SECOND)
        .checked_div(u128::from(tsc_hz))
        .and_then(|nanos| u64::try_from(nanos).ok())
        .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::{choose_device_wake_edge, cycles_for_nanos, nanos_for_cycles, strictly_future_deadline};

    #[test]
    fn short_sleeps_do_not_pay_the_overdue_registry_backoff() {
        use super::{registry_wait_nanos, FIRST_EDGE_NANOS, RETRY_EDGE_NANOS};
        assert_eq!(registry_wait_nanos(11_000, 1_000, true), 10_000);
        assert_eq!(registry_wait_nanos(1_001, 1_000, false), FIRST_EDGE_NANOS);
        assert_eq!(registry_wait_nanos(900, 1_000, false), FIRST_EDGE_NANOS);
        assert_eq!(registry_wait_nanos(900, 1_000, true), RETRY_EDGE_NANOS);
    }

    #[test]
    fn a_local_device_wake_never_postpones_an_ordinary_clockevent() {
        assert_eq!(choose_device_wake_edge(100, 0), 100);
        assert_eq!(choose_device_wake_edge(100, 40), 40);
        assert_eq!(choose_device_wake_edge(30, 40), 30);
        assert_eq!(choose_device_wake_edge(30, 30), 30);
    }

    #[test]
    fn deadline_cycles_round_up_and_stay_strictly_positive() {
        assert_eq!(cycles_for_nanos(4_000_000, 3_000_000_000), Some(12_000_000));
        assert_eq!(cycles_for_nanos(1, 3_000_000_000), Some(3));
        assert_eq!(cycles_for_nanos(1, 1), Some(1), "a sub-cycle wait still takes one cycle");
        assert_eq!(cycles_for_nanos(0, 3_000_000_000), None);
        assert_eq!(cycles_for_nanos(u64::MAX, u64::MAX), None, "overflowing deadlines are refused");
    }

    #[test]
    fn tsc_deadline_interval_and_catchup_are_strictly_future_bounded() {
        let min_edge = 150_000;
        // A deadline still ahead is programmed as asked.
        assert_eq!(strictly_future_deadline(1_000_000, 10, min_edge), Some(1_000_000));
        // Overdue, exactly due and zero deadlines catch up to now + the minimum edge.
        assert_eq!(strictly_future_deadline(5, 1_000, min_edge), Some(1_000 + min_edge));
        assert_eq!(strictly_future_deadline(1_000, 1_000, min_edge), Some(1_000 + min_edge));
        assert_eq!(strictly_future_deadline(0, 1_000, min_edge), Some(1_000 + min_edge));
        // Never at or behind the counter, even for a degenerate zero minimum.
        assert_eq!(strictly_future_deadline(0, 1_000, 0), Some(1_001));
        // A counter that cannot hold the catch-up is refused, not wrapped.
        assert_eq!(strictly_future_deadline(0, u64::MAX, min_edge), None);
    }

    #[test]
    fn cycles_convert_back_to_nanos_without_overflow() {
        assert_eq!(nanos_for_cycles(12_000_000, 3_000_000_000), 4_000_000);
        assert_eq!(nanos_for_cycles(u64::MAX, 1), u64::MAX);
        assert_eq!(nanos_for_cycles(0, 3_000_000_000), 0);
    }

    #[test]
    fn bsp_tickless_idle_wait_respects_horizon_and_earlier_sleeper() {
        use super::{QUANTUM_NANOS, choose_bsp_idle_wait_nanos};
        // No sleeper -> sleep up to the idle horizon.
        assert_eq!(choose_bsp_idle_wait_nanos(250_000_000, None, 1_000), Some(250_000_000));
        // Distant sleeper -> capped by idle horizon.
        assert_eq!(
            choose_bsp_idle_wait_nanos(250_000_000, Some(900_000_000), 100_000_000),
            Some(250_000_000)
        );
        // Intermediate sleeper -> exact distance to sleeper.
        assert_eq!(
            choose_bsp_idle_wait_nanos(250_000_000, Some(150_000_000), 100_000_000),
            Some(50_000_000)
        );
        // Sleeper within one quantum -> keep ordinary quantum timer.
        assert_eq!(
            choose_bsp_idle_wait_nanos(250_000_000, Some(100_000_000 + QUANTUM_NANOS), 100_000_000),
            None
        );
        // Overdue sleeper -> keep ordinary quantum timer.
        assert_eq!(
            choose_bsp_idle_wait_nanos(250_000_000, Some(99_000_000), 100_000_000),
            None
        );
        // Horizon at or below one quantum -> never enter tickless idle.
        assert_eq!(choose_bsp_idle_wait_nanos(QUANTUM_NANOS, None, 1_000), None);
    }
}
