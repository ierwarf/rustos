//! Per-slot SIMD and TLS execution payloads, outside Scheduler.
//! SIMD bytes have an exact immutable task binding and a consume-once exclusive
//! access guard. Current/Prepared allocation custody qualifies live access;
//! cold construction/exec/terminal commands retain their enclosing transaction.
use crate::multitask::task_table;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use super::super::stack_resources::{cpu_leases, task_start};
use super::{RunOwnerState, owner};
use crate::arch::simd::{SimdState, restore_state, save_state};

include!("simd_image.rs");

#[derive(Clone, Copy, Eq, PartialEq)]
struct FpuOwner {
    slot: usize,
    task_id: u64,
    epoch: u64,
}

#[cfg(not(test))]
struct CpuFpuOwner(UnsafeCell<Option<FpuOwner>>);
#[cfg(not(test))]
// SAFETY: element `cpu` is accessed only by `cpu` under `irq_excluded`.
unsafe impl Sync for CpuFpuOwner {}
#[cfg(not(test))]
static FPU_OWNERS: [nucleus_core::util::cache_padded::CachePadded<CpuFpuOwner>;
    nucleus_core::util::lockdep::MAX_TRACKED_CPUS] = [const {
    nucleus_core::util::cache_padded::CachePadded::new(CpuFpuOwner(UnsafeCell::new(None)))
}; nucleus_core::util::lockdep::MAX_TRACKED_CPUS];

#[cfg(test)]
std::thread_local! {
    static TEST_FPU_OWNER: core::cell::Cell<Option<FpuOwner>> = const { core::cell::Cell::new(None) };
}

#[inline]
fn fpu_owner(cpu: usize) -> Option<FpuOwner> {
    #[cfg(not(test))]
    {
        // SAFETY: own-CPU access with local IRQs excluded.
        unsafe { *FPU_OWNERS[cpu].0.get() }
    }
    #[cfg(test)]
    {
        let _ = cpu;
        TEST_FPU_OWNER.with(|cell| cell.get())
    }
}

#[inline]
fn set_fpu_owner(cpu: usize, owner: Option<FpuOwner>) {
    #[cfg(not(test))]
    {
        // SAFETY: own-CPU access with local IRQs excluded.
        unsafe { *FPU_OWNERS[cpu].0.get() = owner };
    }
    #[cfg(test)]
    {
        let _ = cpu;
        TEST_FPU_OWNER.with(|cell| cell.set(owner));
    }
}

#[inline]
fn clear_fpu_owner(cpu: usize) {
    if fpu_owner(cpu).is_some() {
        set_fpu_owner(cpu, None);
    }
}

impl SlotSimdState {
    /// Initializes a freshly allocated `SlotSimdState` in place without putting
    /// a multi-kilobyte `SimdState` temporary on the caller's stack.
    ///
    /// # Safety
    /// `dst` must point to valid, aligned, writable storage for `Self`.
    pub(in crate::multitask) unsafe fn init_in_place(dst: *mut Self) {
        // SAFETY: `SimdState` and atomics/bool/Option<u64> inside `SlotSimdState`
        // have no non-zero invariants except setting `None` explicitly below.
        unsafe {
            core::ptr::write_bytes(dst.cast::<u8>(), 0, core::mem::size_of::<Self>());
            core::ptr::addr_of_mut!((*dst).busy).write(AtomicBool::new(false));
            let image = (*dst).image.get();
            core::ptr::addr_of_mut!((*image).task_id).write(None);
            core::ptr::addr_of_mut!((*image).register_ipc).write(false);
            core::ptr::addr_of_mut!((*image).epoch).write(0);
        }
    }
}

/// Exact-task, non-transferable custody of a register-IPC syscall continuation.
/// This is not a CPU-local flag: migration carries the original slot binding.
#[must_use]
pub struct IpcRegisterSimdGuard {
    slot: usize,
    task_id: u64,
    _not_send: core::marker::PhantomData<*mut ()>,
}


impl Drop for IpcRegisterSimdGuard {
    fn drop(&mut self) {
        irq_excluded(|| {
            assert_eq!(live_identity(self.slot, false), self.task_id);
            task_table::get(self.slot).simd.with(|image| set_register_ipc(image, self.task_id, false));
        });
    }
}

/// # Safety
/// The outer syscall boundary has saved the entering MXCSR/x87 control word,
/// declares all FP/vector data caller-clobbered, and sanitizes that data and
/// restores those controls before *either* user-return route. No wide-SIMD
/// section may span an admitted IPC lane suspension. Interrupt/ordinary
/// scheduler transitions must continue to save and restore the full image.
pub unsafe fn begin_ipc_register_simd() -> IpcRegisterSimdGuard {
    irq_excluded(|| {
        let Some(slot) = crate::multitask::cpu_local::current_cpu_task_slot() else {
            panic!("scheduler::runqueue::simd_tls: register IPC SIMD entry lacks current task");
        };
        let task_id = live_identity(slot, false);
        task_table::get(slot).simd.with(|image| set_register_ipc(image, task_id, true));
        clear_fpu_owner(nucleus_core::util::lockdep::current_cpu_index());
        IpcRegisterSimdGuard {
            slot,
            task_id,
            _not_send: core::marker::PhantomData,
        }
    })
}

/// Re-form the guard of a register-IPC syscall whose Rust frames were abandoned
/// at a direct block: the marker `begin_ipc_register_simd` set stays set while
/// the task is parked, so this only proves it and takes over the drop.
///
/// # Safety
/// The caller is the parked task's own resume entry, on the CPU that task now
/// runs on, and the syscall that set the marker has not yet returned to user.
pub unsafe fn adopt_ipc_register_simd() -> IpcRegisterSimdGuard {
    irq_excluded(|| {
        let Some(slot) = crate::multitask::cpu_local::current_cpu_task_slot() else {
            panic!("scheduler::runqueue::simd_tls: parked register IPC resume lacks current task");
        };
        let task_id = live_identity(slot, false);
        task_table::get(slot).simd.with(|image| {
            assert_eq!(image.task_id, Some(task_id), "foreign parked register IPC SIMD identity");
            assert!(image.register_ipc, "parked register IPC lost its SIMD marker");
        });
        IpcRegisterSimdGuard {
            slot,
            task_id,
            _not_send: core::marker::PhantomData,
        }
    })
}

#[inline]
fn irq_excluded<R>(f: impl FnOnce() -> R) -> R {
    #[cfg(not(test))]
    {
        if x86_64::instructions::interrupts::are_enabled() {
            x86_64::instructions::interrupts::without_interrupts(f)
        } else {
            f()
        }
    }
    #[cfg(test)]
    {
        f()
    }
}

pub(crate) fn reset_before_publication() {
    for cpu in 0..nucleus_core::util::lockdep::MAX_TRACKED_CPUS {
        set_fpu_owner(cpu, None);
    }
    for slot in task_table::allocated_slots() {
        let task = task_table::get(slot);
        task.tls_fs_base.store(0, Ordering::Release);
        task.simd.with(|image| {
            image.state = SimdState::new();
            image.register_ipc = false;
            image.epoch = 0;
            image.task_id = None;
        });
    }
}
#[inline]
pub(crate) fn tls_fs_base(slot: usize) -> u64 {
    task_table::get(slot).tls_fs_base.load(Ordering::Acquire)
}
#[inline]
pub(crate) fn set_tls_fs_base(slot: usize, value: u64) {
    super::super::outgoing_image::assert_mutable(slot);
    task_table::get(slot).tls_fs_base.store(value, Ordering::Release);
}
pub(crate) fn clear_tls_fs_base(slot: usize) {
    super::super::outgoing_image::assert_mutable(slot);
    task_table::get(slot).tls_fs_base.store(0, Ordering::Release);
}

pub(crate) fn initialize_simd_state(slot: usize, task_id: u64) {
    irq_excluded(|| {
        assert_eq!(
            owner(slot).state,
            RunOwnerState::Dormant,
            "scheduler SIMD state initialized after owner publication"
        );
        assert!(
            cpu_leases::simd_unpublished_custody(slot),
            "SIMD construction has live CPU references"
        );
        task_table::get(slot).simd.initialize(task_id);
    });
}

pub(crate) fn reset_simd_state(slot: usize) {
    irq_excluded(|| {
        let Some(start) = task_start::read(slot) else {
            panic!("scheduler::runqueue::simd_tls: SIMD reset lacks task descriptor (slot={slot})");
        };
        let task_id = start.id;
        let Some(terminal) = cpu_leases::simd_reset_custody(slot) else {
            panic!("scheduler::runqueue::simd_tls: SIMD reset lacks exclusive lifecycle custody (slot={slot}, id={task_id})");
        };
        task_table::get(slot).simd.replace(task_id, terminal);
    });
}


fn live_identity(slot: usize, restoring: bool) -> u64 {
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    let current = cpu_leases::owns_current(cpu, slot);
    let prepared = cpu_leases::owns_prepared(cpu, slot);
    assert!(
        access_has_custody(current, prepared, restoring),
        "SIMD access lacks CPU execution/selection custody"
    );
    let Some(start) = task_start::read(slot) else {
        panic!("scheduler::runqueue::simd_tls: SIMD access lacks task descriptor (slot={slot})");
    };
    start.id
}
#[inline]
pub(crate) fn save_simd_state(slot: usize) {
    irq_excluded(|| {
        let task_id = live_identity(slot, false);
        task_table::get(slot).simd.bound(task_id, |state| unsafe { save_state(state) });
    });
}
#[inline]
pub(crate) fn restore_simd_state(slot: usize) {
    irq_excluded(|| {
        let task_id = live_identity(slot, true);
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        let task = task_table::get(slot);
        task.simd.with(|image| {
            assert_eq!(image.task_id, Some(task_id), "foreign SIMD task identity");
            if image.register_ipc {
                clear_fpu_owner(cpu);
                let state = &image.state;
                unsafe { restore_state(state) };
            } else {
                let owner = FpuOwner {
                    slot,
                    task_id,
                    epoch: image.epoch,
                };
                if fpu_owner(cpu) != Some(owner) {
                    let state = &image.state;
                    unsafe { restore_state(state) };
                    set_fpu_owner(cpu, Some(owner));
                }
            }
        });
        if task.has_debug_regs.load(Ordering::Acquire) {
            let regs = core::array::from_fn(|i| task.debug_regs[i].load(Ordering::Relaxed));
            crate::arch::simd::sync_debug_registers_for_cpu(cpu, &regs);
        } else {
            crate::arch::simd::clear_debug_registers_if_active_for_cpu(cpu);
        }
    });
}
/// Lane variants of the two accessors above for a caller that already holds
/// the masked IRQ scope and the slot's Current (save) or Prepared (restore)
/// allocation bank, and knows the task id: they skip the per-call CPU-index
/// derivation, bank-ownership assertion, descriptor read and busy-flag CAS.
///
/// # Safety
/// IRQs are masked on this CPU, this CPU's Current/Prepared bank is `slot`'s,
/// and `task_id` is `slot`'s bound task. No other CPU touches the image while
/// a bank covers it.
#[inline]
pub(crate) unsafe fn save_simd_state_lane(slot: usize, task_id: u64) {
    // SAFETY: caller contract; the bank excludes every other accessor.
    let image = unsafe { &mut *task_table::get(slot).simd.image.get() };
    debug_assert!(
        image.task_id == Some(task_id),
        "lane SIMD image names another task"
    );
    let _ = task_id;
    // SAFETY: the area is the slot's own image and IRQs are masked.
    if !image.register_ipc {
        unsafe { save_state(&mut image.state) };
    }
}
/// # Safety
/// As [`save_simd_state_lane`].
#[inline]
#[cfg(not(test))]
pub(crate) unsafe fn restore_simd_state_lane(slot: usize, task_id: u64) {
    // SAFETY: caller contract; the bank excludes every other accessor.
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    let task = task_table::get(slot);
    let image = unsafe { &mut *task.simd.image.get() };
    debug_assert!(
        image.task_id == Some(task_id),
        "lane SIMD image names another task"
    );
    // SAFETY: the area is the slot's own image and IRQs are masked.
    if !image.register_ipc {
        let owner = FpuOwner {
            slot,
            task_id,
            epoch: image.epoch,
        };
        if fpu_owner(cpu) != Some(owner) {
            unsafe { restore_state(&image.state) };
            set_fpu_owner(cpu, Some(owner));
        }
    } else {
        clear_fpu_owner(cpu);
    }
    if task.has_debug_regs.load(Ordering::Acquire) {
        let regs = core::array::from_fn(|i| task.debug_regs[i].load(Ordering::Relaxed));
        crate::arch::simd::sync_debug_registers_for_cpu(cpu, &regs);
    } else {
        crate::arch::simd::clear_debug_registers_if_active_for_cpu(cpu);
    }
}

/// Exclusive SIMD FXSAVE-prefix access for a remote suspended thread off all CPUs.
pub(in crate::multitask::scheduler) fn with_stopped_simd_bytes<R>(
    slot: usize,
    task_id: u64,
    f: impl FnOnce(&mut [u8; 512]) -> R,
) -> Option<R> {
    irq_excluded(|| {
        let lifecycle = crate::multitask::current_identity::lifecycle(slot);
        if lifecycle.retired || !lifecycle.suspended {
            return None;
        }
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        if cpu_leases::exclusive_image_bank_custody(slot, cpu) != Some(false) {
            return None;
        }
        Some(task_table::get(slot).simd.with(|image| {
            assert_eq!(image.task_id, Some(task_id), "foreign SIMD task identity");
            let before = *image.state.raw_bytes_mut();
            let out = f(image.state.raw_bytes_mut());
            if *image.state.raw_bytes_mut() != before {
                // `apply_win32_context` edits only the 512-byte FXSAVE prefix;
                // set x87+SSE bits in XSTATE_BV so XRSTOR loads the edit even
                // when the task previously held init state.
                image.state.mark_fxsave_prefix_dirty();
                image.epoch = image.epoch.wrapping_add(1).max(1);
            }
            out
        }))
    })
}

#[cfg(test)]
mod tests;
