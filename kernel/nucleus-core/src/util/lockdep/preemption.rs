//! Per-CPU raw-guard accounting and independent dispatch preemption custody.
//! Raw units remain held + pending; effective depth additionally includes the
//! unique non-lock dispatch unit, retained across directory unlock/RSP commit.
//!
//! - **Owner:** this module owns the disable/enable depth and the pending
//!   reservation that a raw acquisition holds between its admission check and
//!   its held-stack publication.
//! - **Boundary:** every depth here is CPU-local. A caller that supplies a
//!   logical index must already hold interrupts masked or preemption disabled,
//!   so the index cannot change under it.
//! - **Lifecycle:** reserve pending on acquire, convert pending to held after
//!   the lock word is taken, decrement on release.
//! - **Concurrency:** the depth, the pending count, and the held-class stack
//!   must stay in correspondence; every transition asserts that they do.
//! - **Failure:** a mismatch, an underflow, or a depth past the bound is an
//!   invariant panic, never a silent correction.
//! - **Forbidden:** no scheduler dispatch and no migration while a depth is
//!   nonzero.
//! - **Evidence:** `scheduler-cpu-ownership`, `cpu-online-lifecycle`.
//!
//! Split out of `lockdep.rs` when that file crossed its size threshold. The
//! `_on` forms exist because the release path derived the same logical index
//! six times at roughly two hundred cycles apiece; taking it as an argument
//! removes the repeat without weakening any assertion.

// Used only under `rustos_boot_image`, where the real per-CPU preemption
// counters exist; the host build compiles a stub that needs neither.
#[cfg(rustos_boot_image)]
use super::*;
#[cfg(rustos_boot_image)]
use core::sync::atomic::Ordering;

mod dispatch;
pub use dispatch::DispatchPreemption;

fn effective_depth(raw: usize, cpu: usize) -> usize {
    match raw.checked_add(dispatch::depth_on(cpu)) {
        Some(effective) => effective,
        None => panic!(
            "effective CPU preemption depth overflow (cpu={cpu}, raw={raw}, dispatch={})",
            dispatch::depth_on(cpu)
        ),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreemptionSnapshot {
    pub logical_cpu: usize,
    pub apic_id: u32,
    pub depth: usize,
    pub pending_depth: usize,
    pub held_depth: usize,
    pub dispatch_depth: usize,
    pub top_class: Option<u8>,
}

#[inline]
#[cfg(any(rustos_boot_image, test))]
pub(super) const fn preemption_units_match(
    depth: usize,
    held_depth: usize,
    pending_depth: usize,
) -> bool {
    match held_depth.checked_add(pending_depth) {
        Some(expected) => depth == expected,
        None => false,
    }
}

#[inline]
#[cfg(any(rustos_boot_image, test))]
pub(super) const fn preemption_release_is_admissible(
    depth: usize,
    held_depth: usize,
    pending_depth: usize,
) -> bool {
    match held_depth.checked_add(pending_depth) {
        Some(units) => match units.checked_add(1) {
            Some(expected) => depth == expected,
            None => false,
        },
        None => false,
    }
}

/// Returns the current CPU's task-preemption nesting depth.
///
/// Interrupt handlers remain available while this is non-zero; only an
/// explicit task scheduler handoff is forbidden. The scheduler checks this
/// before every software reschedule entry.
///
/// One derivation and one load. This read [`preemption_snapshot`], which builds
/// and cross-validates six fields -- an APIC identity lookup, a second and third
/// atomic load, two held-stack scans, and a units assert with its formatting
/// arguments -- to answer a question that is one word. That cost reached the
/// nine `current.rs` entry points that open with [`preemption_disabled`], and
/// the per-site identity census ranked the snapshot's own derivation fourth of
/// every logical-index derivation in the kernel.
///
/// The units assert is not lost. Every `disable_preemption` makes the identical
/// assertion, and an acquire is the transition that can break the
/// depth/held/pending correspondence; a read cannot. The three `irq.rs` callers
/// that want the coherent six-field snapshot still take it directly.
#[inline]
pub fn preemption_depth() -> usize {
    #[cfg(rustos_boot_image)]
    {
        x86_64::instructions::interrupts::without_interrupts(|| {
            // Interrupts are masked, so the derived index and the depth read
            // against it name one CPU.
            let cpu = current_cpu_index();
            // ORDERING: Acquire observes completed guard/pending transitions
            // before a scheduler gate consumes this depth.
            effective_depth(CPU_LOCK_STATE[cpu].preempt_disable_depth.load(Ordering::Acquire), cpu)
        })
    }
    #[cfg(not(rustos_boot_image))]
    {
        effective_depth(0, 0)
    }
}

#[inline]
pub fn preemption_disabled() -> bool {
    preemption_depth() != 0
}

/// Raw preemption-disable depth observed atomically for any logical CPU.
/// Intended for lock-free cross-CPU timeout diagnostics; returns `0` when
/// `cpu` is out of range or on non-boot-image host builds.
#[inline]
pub fn raw_preemption_depth_on(cpu: usize) -> usize {
    #[cfg(rustos_boot_image)]
    {
        if cpu >= super::MAX_TRACKED_CPUS {
            return 0;
        }
        // ORDERING: Acquire observes completed transitions before diagnostics read it.
        CPU_LOCK_STATE[cpu]
            .preempt_disable_depth
            .load(Ordering::Acquire)
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = cpu;
        0
    }
}

/// Take one same-CPU, IRQ-atomic snapshot of scheduler-preemption ownership.
pub fn preemption_snapshot() -> PreemptionSnapshot {
    #[cfg(rustos_boot_image)]
    {
        return x86_64::instructions::interrupts::without_interrupts(|| {
            // Interrupts are masked, so one derivation serves the whole
            // snapshot. Asking again per field re-reads CPU-local
            // architectural state for an index already in a register.
            let logical_cpu = current_cpu_index();
            let apic_id = super::cpu_identity::apic_id_for_index(logical_cpu);
            // ORDERING: Acquire observes completed guard/pending transitions
            // before a scheduler gate consumes this coherent snapshot.
            let depth = CPU_LOCK_STATE[logical_cpu].preempt_disable_depth.load(Ordering::Acquire);
            let pending_depth = CPU_LOCK_STATE[logical_cpu].preempt_pending_depth.load(Ordering::Relaxed);
            let held_depth = held_spin_lock_depth_on(logical_cpu);
            let top_class = current_lock_class_on(logical_cpu);
            assert!(
                preemption_units_match(depth, held_depth, pending_depth),
                "raw-spin preemption snapshot mismatch cpu={} apic={:#x} depth={} held_depth={} pending_depth={} top_class={:?}",
                logical_cpu,
                apic_id,
                depth,
                held_depth,
                pending_depth,
                top_class
            );
            let dispatch_depth = dispatch::depth_on(logical_cpu);
            PreemptionSnapshot {
                logical_cpu,
                apic_id,
                depth: effective_depth(depth, logical_cpu),
                pending_depth,
                held_depth,
                dispatch_depth,
                top_class,
            }
        });
    }
    #[cfg(not(rustos_boot_image))]
    {
        PreemptionSnapshot {
            logical_cpu: 0,
            apic_id: 0,
            depth: effective_depth(0, 0),
            pending_depth: 0,
            held_depth: 0,
            dispatch_depth: dispatch::depth_on(0),
            top_class: None,
        }
    }
}

#[track_caller]
/// Disables preemption and returns the logical index it derived.
///
/// Preemption stays disabled for the guard's whole lifetime, so the index
/// cannot change afterwards -- that is the same invariant
/// `guard_release_is_admissible` checks on the way out. Returning it lets the
/// rest of the acquire reuse the answer instead of deriving it four more times.
#[cfg(rustos_boot_image)]
pub(super) fn disable_preemption() -> usize {
    disable_preemption_with(x86_64::instructions::interrupts::are_enabled())
}

/// `without_interrupts` for a caller that already read IF: the same
/// conditional `cli`/`sti`, without another `pushf`.
#[cfg(rustos_boot_image)]
#[inline(always)]
pub(super) fn masked<R>(irq_enabled: bool, f: impl FnOnce() -> R) -> R {
    if irq_enabled {
        x86_64::instructions::interrupts::disable();
    }
    let result = f();
    if irq_enabled {
        x86_64::instructions::interrupts::enable();
    }
    result
}

/// `disable_preemption` for a caller that already read IF.
#[cfg(rustos_boot_image)]
pub(super) fn disable_preemption_with(irq_enabled: bool) -> usize {
    masked(irq_enabled, || {
        let cpu = current_cpu_index();
        // ORDERING: Acquire observes the last same-CPU guard release before
        // checking the held plus pending ownership correspondence.
        let depth = CPU_LOCK_STATE[cpu].preempt_disable_depth.load(Ordering::Acquire);
        let held_depth = with_current_stack_on(cpu, |stack| stack.len);
        let pending_depth = CPU_LOCK_STATE[cpu].preempt_pending_depth.load(Ordering::Relaxed);
        assert!(
            preemption_units_match(depth, held_depth, pending_depth),
            "raw-spin preemption acquire mismatch cpu={} apic={:#x} depth={} held_depth={} pending_depth={} top_class={:?}",
            cpu,
            hardware_apic_id(),
            depth,
            held_depth,
            pending_depth,
            with_current_stack_on(cpu, |stack| stack
                .len
                .checked_sub(1)
                .map(|index| stack.classes[index]))
        );
        // ORDERING: the depth is CPU-private (only this CPU reads it to make a
        // decision); program order publishes guard entry before protected raw
        // state, and the lock word's own CAS orders it against other CPUs.
        let previous = super::cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_disable_depth, 1);
        assert!(
            previous < MAX_HELD_LOCK_DEPTH,
            "raw-spin preemption depth exceeded bound"
        );
        super::cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_pending_depth, 1);
        cpu
    })
}

#[cfg(rustos_boot_image)]
#[track_caller]
pub(super) fn enable_preemption(class: u8) {
    enable_preemption_on(current_cpu_index(), class);
}

/// `enable_preemption` for a caller that already derived its logical index
/// under interrupt masking. Every assertion below is unchanged.
#[cfg(rustos_boot_image)]
pub(super) fn enable_preemption_on(cpu: usize, class: u8) {
    // The architectural identity is only rendered in the failure messages
    // below. Deriving it eagerly cost a `CPUID` VM exit on every lock release.
    let held_depth = with_current_stack_on(cpu, |stack| stack.len);
    let pending_depth = CPU_LOCK_STATE[cpu].preempt_pending_depth.load(Ordering::Relaxed);
    // ORDERING: CPU-private depth; the lock word's release store already
    // published every protected write. Underflow is fatal below, so the
    // wrapped value is never observed by a continuing kernel.
    let observed = super::cpu_counter::dec(&CPU_LOCK_STATE[cpu].preempt_disable_depth);
    let previous = Some(observed).filter(|&depth| depth != 0).ok_or(observed);
    match previous {
        Ok(observed) if preemption_release_is_admissible(observed, held_depth, pending_depth) => {}
        Ok(observed) => panic!(
            "raw-spin preemption release mismatch class={} cpu={} apic={:#x} observed={} expected={} irq_depth={} held_depth={} pending_depth={} outer_class={:?}",
            class,
            cpu,
            hardware_apic_id(),
            observed,
            held_depth
                .checked_add(pending_depth)
                .and_then(|units| units.checked_add(1))
                .unwrap_or(usize::MAX),
            irq_context_depth(),
            held_depth,
            pending_depth,
            with_current_stack_on(cpu, |stack| stack
                .len
                .checked_sub(1)
                .map(|index| stack.classes[index]))
        ),
        Err(observed) => panic!(
            "raw-spin preemption depth underflow class={} cpu={} apic={:#x} observed={} irq_depth={} held_depth={} outer_class={:?}",
            class,
            cpu,
            hardware_apic_id(),
            observed,
            irq_context_depth(),
            held_depth,
            current_lock_class()
        ),
    }
}

#[cfg(rustos_boot_image)]
pub(super) fn cancel_pending_acquire() {
    let cpu = current_cpu_index();
    let previous = super::cpu_counter::dec(&CPU_LOCK_STATE[cpu].preempt_pending_depth);
    assert!(previous != 0, "raw-spin pending-acquire depth underflow");
}

#[cfg(rustos_boot_image)]
pub(super) fn cancel_pending_acquire_and_enable(class: u8) {
    x86_64::instructions::interrupts::without_interrupts(|| {
        cancel_pending_acquire();
        enable_preemption(class);
    });
}
