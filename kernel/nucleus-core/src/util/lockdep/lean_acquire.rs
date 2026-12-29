//! Shipping acquire half of a tracked raw guard, split from `lockdep.rs`.
//!
//! - **Owner:** the acquiring CPU, with IRQs masked for the guard's life.
//! - **Evidence:** release re-proves the CPU and held-class order
//!   (`guard_release.rs`); full validation stays in `lock_with`.

use super::*;

impl<T: ?Sized, const CLASS: u8> TrackedSpinLock<T, CLASS> {
    /// The shipping acquire for a caller whose IRQs are masked.
    ///
    /// With IF clear no handler can interleave with the bookkeeping, so the
    /// acquire needs only what release and the preemption assertions consume:
    /// the CPU-private depth, the held-class stack, and the spin itself. The
    /// lock-order graph, IRQ-classification, recursion scan and per-guard
    /// identity capture are validation, not enforcement; they run in host,
    /// test and hardening builds (`lock_with`), as in other kernels' lockdep.
    #[cfg(rustos_boot_image)]
    #[track_caller]
    #[inline(always)]
    pub(super) fn lock_lean(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        let cpu = current_cpu_index();
        work_budget::charge_acquire_for_class::<CLASS>(cpu);
        let guard = match self.inner.try_lock() {
            Some(guard) => {
                Self::push_lean(cpu);
                guard
            }
            None => {
                // Keep `preemption_depth == pending_depth + held_depth` while
                // spinning, and publish onto `HELD_STACKS` only once acquired.
                cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_disable_depth, 1);
                cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_pending_depth, 1);
                let guard = self.spin_lean(Location::caller());
                Self::commit_pending_lean(cpu);
                guard
            }
        };
        TrackedSpinGuard {
            guard: Some(guard),
            owner_cpu: cpu,
            owner_apic_id: 0,
            acquire_site: None,
            acquire_preemption_depth: 0,
            irqs_masked: true,
            lean: true,
        }
    }

    /// Converts a reserved pending preemption unit into a held-stack entry once
    /// the spinlock word has been acquired. Caller holds interrupts masked.
    #[cfg(rustos_boot_image)]
    #[inline(always)]
    fn commit_pending_lean(cpu: usize) {
        with_current_stack_on(cpu, |stack| {
            assert!(
                stack.len < stack.classes.len(),
                "lock-class nesting exceeds {}",
                MAX_HELD_LOCK_DEPTH
            );
            stack.classes[stack.len] = CLASS;
            stack.len += 1;
        });
        let previous = cpu_counter::dec(&CPU_LOCK_STATE[cpu].preempt_pending_depth);
        debug_assert!(previous != 0, "lean raw-spin pending depth underflow");
    }

    /// The CPU-private enforcement state of one acquire: the preemption depth and
    /// the held-class stack. The depth bound is the stack bound (they move
    /// together here), so only the stack length is checked.
    #[cfg(rustos_boot_image)]
    #[inline(always)]
    fn push_lean(cpu: usize) {
        // ORDERING: CPU-private depth; IRQs are masked for this window.
        cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_disable_depth, 1);
        with_current_stack_on(cpu, |stack| {
            assert!(
                stack.len < stack.classes.len(),
                "lock-class nesting exceeds {}",
                MAX_HELD_LOCK_DEPTH
            );
            stack.classes[stack.len] = CLASS;
            stack.len += 1;
        });
    }

    /// The shipping acquire for a caller whose IRQs are enabled.
    ///
    /// Only the CPU-private bookkeeping (index, depth, held-class push) needs
    /// interrupt exclusion, so a `cli`/`sti` pair brackets it and the spin runs
    /// with IRQs as the caller left them. Release masks the matching pop.
    #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
    #[track_caller]
    #[inline]
    pub(super) fn lock_lean_irq(&self) -> TrackedSpinGuard<'_, T, CLASS> {
        let acquire_site = Location::caller();
        x86_64::instructions::interrupts::disable();
        let cpu = current_cpu_index();
        work_budget::charge_acquire_for_class::<CLASS>(cpu);
        if let Some(guard) = self.inner.try_lock() {
            // ORDERING: CPU-private depth; IRQs are masked for this window.
            Self::push_lean(cpu);
            x86_64::instructions::interrupts::enable();
            return TrackedSpinGuard {
                guard: Some(guard),
                owner_cpu: cpu,
                owner_apic_id: 0,
                acquire_site: None,
                acquire_preemption_depth: 0,
                irqs_masked: false,
                lean: true,
            };
        }
        // Reserve a pending preemption unit so `HELD_STACKS` never falsely
        // reports `CLASS` as held while spinning with interrupts enabled.
        cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_disable_depth, 1);
        cpu_counter::add_usize(&CPU_LOCK_STATE[cpu].preempt_pending_depth, 1);
        x86_64::instructions::interrupts::enable();
        let guard = self.spin_lean(acquire_site);
        x86_64::instructions::interrupts::disable();
        Self::commit_pending_lean(cpu);
        x86_64::instructions::interrupts::enable();
        TrackedSpinGuard {
            guard: Some(guard),
            owner_cpu: cpu,
            owner_apic_id: 0,
            acquire_site: None,
            acquire_preemption_depth: 0,
            irqs_masked: false,
            lean: true,
        }
    }

    /// Shipping non-blocking `try_lock` matching the lean acquire/release
    /// discipline so hot SMP callers (`tlb_shootdown`, `IrqLeaf::try_lock`,
    /// `dvm_gpu_rpc`) do not fall back to the full validation path.
    #[cfg(all(rustos_boot_image, not(rustos_lock_phase_profile)))]
    #[inline]
    pub(super) fn try_lock_lean(&self) -> Option<TrackedSpinGuard<'_, T, CLASS>> {
        let irq_enabled = x86_64::instructions::interrupts::are_enabled();
        if irq_enabled {
            x86_64::instructions::interrupts::disable();
        }
        let cpu = current_cpu_index();
        work_budget::charge_acquire_for_class::<CLASS>(cpu);
        let guard = self.inner.try_lock();
        if let Some(guard) = guard {
            Self::push_lean(cpu);
            if irq_enabled {
                x86_64::instructions::interrupts::enable();
            }
            Some(TrackedSpinGuard {
                guard: Some(guard),
                owner_cpu: cpu,
                owner_apic_id: 0,
                acquire_site: None,
                acquire_preemption_depth: 0,
                irqs_masked: !irq_enabled,
                lean: true,
            })
        } else {
            if irq_enabled {
                x86_64::instructions::interrupts::enable();
            }
            None
        }
    }

    #[cfg(rustos_boot_image)]
    #[cold]
    #[inline(never)]
    fn spin_lean(&self, acquire_site: &'static Location<'static>) -> MutexGuard<'_, T> {
        let mut wait_start_tsc = 0_u64;
        let mut spins = 0usize;
        let mut backoff = 1usize;
        loop {
            if (spins == 0 || !self.inner.is_locked())
                && let Some(guard) = self.inner.try_lock()
            {
                break guard;
            }
            if spins == 0 {
                wait_start_tsc = read_tsc();
            }
            spins += 1;
            let wait_cycles = if spins & 0x3f == 0 {
                read_tsc().saturating_sub(wait_start_tsc)
            } else {
                0
            };
            if raw_spin_wait_exceeded(wait_cycles, spins) {
                panic!(
                    "tracked spin lock contention exceeded duration bound class={} wait_at={}:{} spins={} wait_cycles={} cycle_limit={} preempt_depth={}",
                    CLASS,
                    acquire_site.file(),
                    acquire_site.line(),
                    spins,
                    wait_cycles,
                    RAW_SPIN_CYCLE_LIMIT,
                    preemption_depth()
                );
            }
            for _ in 0..backoff {
                spin_loop();
            }
            backoff = (backoff << 1).min(32);
        }
    }
}
