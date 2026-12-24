//! Kernel mechanism for Win32 thread suspension, resumption, and remote
//! stopped-thread `CONTEXT` inspection/modification.

use core::mem::size_of;
use core::sync::atomic::Ordering;

use nucleus_core::util::lockdep::DispatchPreemption;

use super::thread_stop_protocol::{MAXIMUM_SUSPEND_COUNT, SuspendError};
use super::{
    SavedContext, current_identity as identity, frame_publication, runqueue, runqueue_policy,
    stack_resources, task_directory, wake_publication,
};
use crate::multitask::{cpu_local, task_table};
use crate::user::abi::UserAbi;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Win32SuspendError {
    InvalidTarget,
    CountExceeded,
    Busy,
}

pub struct StoppedUserContext<'a> {
    pub saved: &'a mut SavedContext,
    pub kernel_stack_base: u64,
    pub kernel_stack_top: u64,
    pub simd_bytes: &'a mut [u8; 512],
    pub debug_regs: &'a mut [u64; 6],
    pub override_rax: &'a mut Option<u64>,
}

/// `DR0..DR3`, then the architectural reset values of `DR6` and `DR7`.
const DEFAULT_DEBUG_REGS: [u64; 6] = [0, 0, 0, 0, 0xffff_0ff0, 0x0400];

/// Resets the Windows-only per-thread state of a task under construction.
///
/// The task is not published to any run queue yet, so only the constructing
/// CPU can touch these words; the Release stores order them before the later
/// publication that makes the task visible.
pub(super) fn reset_constructed_task(slot: usize, suspended: bool) {
    let task = task_table::get(slot);
    if suspended {
        task.win32_stop.reset_suspended();
    } else {
        task.win32_stop.reset_running();
    }
    // ORDERING: unpublished task; the run-queue admission releases it later.
    task.win32_override_rax_valid.store(false, Ordering::Release);
    for (dr, init) in task.debug_regs.iter().zip(DEFAULT_DEBUG_REGS) {
        // ORDERING: same unpublished-task rule as the override flag above.
        dr.store(init, Ordering::Release);
    }
    // ORDERING: same unpublished-task rule; clear after writing DEFAULT_DEBUG_REGS.
    task.has_debug_regs.store(false, Ordering::Release);
}

fn resolve_win32_slot(pid: u64, tid: u64) -> Option<usize> {
    let slot = task_directory::hint(tid)
        .filter(|&slot| stack_resources::task_start::read(slot).map(|s| s.id) == Some(tid))
        .or_else(|| {
            task_table::active_slots()
                .find(|&slot| stack_resources::task_start::read(slot).map(|s| s.id) == Some(tid))
        })?;
    let meta = identity::read(slot)?;
    let lifecycle = identity::lifecycle(slot);
    // abi(guard): remote suspend/context applies only to live Windows user threads in this process
    let abi_matches = meta.abi == Some(UserAbi::Windows);
    if !meta.user_mode
        || !abi_matches
        || meta.task_id != Some(tid)
        || meta.process_id != Some(pid)
        || lifecycle.retired
        || stack_resources::task_start::read(slot).map(|s| s.id) != Some(tid)
    {
        return None;
    }
    Some(slot)
}

fn sync_suspended_gate(slot: usize, tid: u64, reschedule_on_stop: bool) -> bool {
    for _ in 0..1024 {
        let mut scope = DispatchPreemption::enter();
        scope.mask_irqs();
        let Some(cohort) = identity::cohort::Cohort::begin_job_control(&[(slot, tid)]) else {
            drop(scope);
            crate::multitask::irq::yield_now();
            continue;
        };
        let mut cohort = cohort;
        cohort.begin_effects();
        let want_suspended = task_table::get(slot).win32_stop.is_suspended();
        let changed = cohort
            .set_suspended(slot, tid, want_suspended)
            .unwrap_or(false);
        if changed && want_suspended && reschedule_on_stop {
            runqueue_policy::request_owner_reschedule(slot);
        }
        cohort.complete();
        #[cfg(not(test))]
        crate::multitask::irq::flush_deferred_target_reschedules();
        return true;
    }
    false
}

/// Suspends `tid` (which may be unstarted, blocked, ready, running, or self)
/// and returns its previous Windows suspend count (`0..MAXIMUM_SUSPEND_COUNT`).
pub fn win32_suspend_thread(pid: u64, tid: u64) -> Result<u32, Win32SuspendError> {
    let Some(slot) = resolve_win32_slot(pid, tid) else {
        return Err(Win32SuspendError::InvalidTarget);
    };
    let task = task_table::get(slot);
    let outcome = match task.win32_stop.suspend() {
        Ok(out) => out,
        Err(SuspendError::Retired) => return Err(Win32SuspendError::InvalidTarget),
        Err(SuspendError::CountExceeded) => return Err(Win32SuspendError::CountExceeded),
    };
    if outcome.first_stop {
        let is_self = cpu_local::current_cpu_task_slot() == Some(slot);
        if !sync_suspended_gate(slot, tid, !is_self) {
            let _ = task.win32_stop.resume();
            return Err(Win32SuspendError::Busy);
        }
    }
    Ok(u32::from(outcome.previous_count))
}

/// Parks the current thread off its CPU if it is currently suspended (`count > 0`).
pub fn win32_park_if_self_suspended() {
    let Some(slot) = cpu_local::current_cpu_task_slot() else {
        return;
    };
    let task = task_table::get(slot);
    while task.win32_stop.is_suspended() && !identity::lifecycle(slot).retired {
        crate::multitask::irq::yield_now();
    }
}

pub fn win32_suspend_count(pid: u64, tid: u64) -> Option<u32> {
    let slot = resolve_win32_slot(pid, tid)?;
    Some(u32::from(task_table::get(slot).win32_stop.count()))
}

/// Resumes `tid` by one suspension count and returns its previous count.
/// Starts unstarted threads when transitioning `1 -> 0` before start, or wakes
/// previously suspended running/blocked threads when transitioning `1 -> 0`.
pub fn win32_resume_thread(pid: u64, tid: u64) -> Result<u32, Win32SuspendError> {
    let Some(slot) = resolve_win32_slot(pid, tid) else {
        return Err(Win32SuspendError::InvalidTarget);
    };
    let task = task_table::get(slot);
    let outcome = match task.win32_stop.resume() {
        Ok(out) => out,
        Err(SuspendError::Retired) => return Err(Win32SuspendError::InvalidTarget),
        Err(SuspendError::CountExceeded) => return Err(Win32SuspendError::CountExceeded),
    };
    if outcome.start_initial {
        let _ = crate::multitask::activate_suspended_user_task(tid);
        crate::multitask::set_next_spawn_pick_hint(tid);
        crate::multitask::request_deferred_reschedule();
    } else if outcome.clear_suspended_gate {
        let _ = sync_suspended_gate(slot, tid, false);
        let mut scope = DispatchPreemption::enter();
        scope.mask_irqs();
        if !task.win32_stop.is_suspended() && !identity::lifecycle(slot).retired {
            let owner = runqueue::owner(slot);
            let blocked = runqueue::wait::blocked(slot);
            if outcome.wake_deferred || (!blocked && !owner.runnable) {
                if let Some(binding) = wake_publication::Binding::capture(slot, tid) {
                    // SAFETY: masked DispatchPreemption on this CPU; `binding` holds
                    // exact task custody through runqueue wake effects.
                    let _ = unsafe {
                        wake_publication::guarded_owned(
                            binding,
                            &runqueue_policy::online_affinity_mask,
                        )
                    };
                }
            } else if owner.runnable {
                runqueue_policy::request_owner_reschedule(slot);
            }
        }
        #[cfg(not(test))]
        crate::multitask::irq::flush_deferred_target_reschedules();
    }
    Ok(u32::from(outcome.previous_count))
}

struct TempSuspendGuard {
    pid: u64,
    tid: u64,
    active: bool,
}

impl Drop for TempSuspendGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = win32_resume_thread(self.pid, self.tid);
        }
    }
}

/// Executes `f` with exclusive access to a stopped remote Win32 thread's saved
/// execution context, SIMD state, debug registers, and optional syscall-exit
/// `RAX` override.
pub fn win32_with_stopped_context<R>(
    pid: u64,
    tid: u64,
    mut f: impl FnMut(StoppedUserContext<'_>) -> R,
) -> Option<R> {
    let slot = resolve_win32_slot(pid, tid)?;
    let task = task_table::get(slot);
    if task.win32_stop.count() > MAXIMUM_SUSPEND_COUNT {
        return None;
    }

    let mut _temp_guard = TempSuspendGuard {
        pid,
        tid,
        active: false,
    };
    if !task.win32_stop.is_suspended() {
        win32_suspend_thread(pid, tid).ok()?;
        _temp_guard.active = true;
    }

    for _ in 0..8192 {
        let mut scope = DispatchPreemption::enter();
        scope.mask_irqs();
        let cpu = nucleus_core::util::lockdep::current_cpu_index();
        let meta = identity::read(slot)?;
        let lifecycle = identity::lifecycle(slot);
        if meta.task_id != Some(tid)
            || meta.process_id != Some(pid)
            || lifecycle.retired
            || !lifecycle.suspended
            || !task.win32_stop.is_suspended()
        {
            return None;
        }
        if cpu_local::task_execution_owner(slot).is_some()
            || identity::execution::count(slot) != 0
            || stack_resources::cpu_leases::exclusive_image_bank_custody(slot, cpu) != Some(false)
        {
            runqueue_policy::request_owner_reschedule(slot);
            #[cfg(not(test))]
            crate::multitask::irq::flush_deferred_target_reschedules();
            drop(scope);
            crate::multitask::irq::yield_now();
            continue;
        }
        let Some(cohort) = identity::cohort::Cohort::begin_job_control(&[(slot, tid)]) else {
            drop(scope);
            crate::multitask::irq::yield_now();
            continue;
        };
        if cpu_local::task_execution_owner(slot).is_some()
            || identity::execution::count(slot) != 1
            || stack_resources::cpu_leases::exclusive_image_bank_custody(slot, cpu) != Some(false)
        {
            drop(cohort);
            runqueue_policy::request_owner_reschedule(slot);
            #[cfg(not(test))]
            crate::multitask::irq::flush_deferred_target_reschedules();
            drop(scope);
            crate::multitask::irq::yield_now();
            continue;
        }
        let Some(token) = frame_publication::observed_frame_token(slot, cpu, false) else {
            drop(cohort);
            drop(scope);
            crate::multitask::irq::yield_now();
            continue;
        };
        let saved_rsp = token.saved_rsp;
        let saved_end = saved_rsp.checked_add(size_of::<SavedContext>())?;
        if saved_rsp < token.view.kernel_stack_base as usize
            || saved_end > token.view.kernel_stack_top as usize
        {
            return None;
        }
        task.win32_stop.try_mark_stopped();
        let res = stack_resources::frame_access::with_stopped_win32(
            slot,
            tid,
            &cohort,
            |base_ptr, len| {
            let base = base_ptr as usize;
            let end = base.checked_add(len)?;
            if saved_rsp < base || saved_end > end {
                return None;
            }
            runqueue::simd_tls::with_stopped_simd_bytes(slot, tid, |simd_bytes| {
                let mut debug_regs =
                    core::array::from_fn(|i| task.debug_regs[i].load(Ordering::Acquire));
                let mut override_rax = if task.win32_override_rax_valid.load(Ordering::Acquire) {
                    Some(task.win32_override_rax.load(Ordering::Acquire))
                } else {
                    None
                };
                // SAFETY: `FrameWriter::with_stopped_win32` + `Cohort` + off-CPU
                // checks guarantee exclusive mutable ownership of this task's saved
                // stack context and SIMD image for the duration of `f`.
                let saved = unsafe { &mut *(saved_rsp as *mut SavedContext) };
                let out = f(StoppedUserContext {
                    saved,
                    kernel_stack_base: token.view.kernel_stack_base,
                    kernel_stack_top: token.view.kernel_stack_top,
                    simd_bytes,
                    debug_regs: &mut debug_regs,
                    override_rax: &mut override_rax,
                });
                for (dst, src) in task.debug_regs.iter().zip(debug_regs.iter()) {
                    dst.store(*src, Ordering::Release);
                }
                // ORDERING: Release publishes armed DR7 flag after all 6 register stores.
                task.has_debug_regs
                    .store((debug_regs[5] & 0x00ff) != 0, Ordering::Release);
                match override_rax {
                    Some(val) => {
                        task.win32_override_rax.store(val, Ordering::Release);
                        task.win32_override_rax_valid.store(true, Ordering::Release);
                    }
                    None => {
                        task.win32_override_rax_valid.store(false, Ordering::Release);
                    }
                }
                out
            })
        })
        .flatten();
        drop(cohort);
        return res;
    }
    None
}

/// Consumes any deferred `RAX` override written by `NtSetContextThread` while
/// the current thread was parked inside a syscall.
pub fn take_current_user_rax_override() -> Option<u64> {
    let slot = cpu_local::current_cpu_task_slot()?;
    let task = task_table::get(slot);
    if task.win32_override_rax_valid.swap(false, Ordering::AcqRel) {
        Some(task.win32_override_rax.load(Ordering::Acquire))
    } else {
        None
    }
}

pub fn current_debug_regs() -> [u64; 6] {
    let Some(slot) = cpu_local::current_cpu_task_slot() else {
        return DEFAULT_DEBUG_REGS;
    };
    let task = task_table::get(slot);
    core::array::from_fn(|i| task.debug_regs[i].load(Ordering::Acquire))
}

pub fn set_current_debug_regs(regs: [u64; 6]) {
    let Some(slot) = cpu_local::current_cpu_task_slot() else {
        return;
    };
    let task = task_table::get(slot);
    for (dst, src) in task.debug_regs.iter().zip(regs.iter()) {
        dst.store(*src, Ordering::Release);
    }
    // ORDERING: Release publishes armed DR7 flag after all 6 register stores.
    task.has_debug_regs
        .store((regs[5] & 0x00ff) != 0, Ordering::Release);
    let cpu = nucleus_core::util::lockdep::current_cpu_index();
    crate::arch::simd::sync_debug_registers_for_cpu(cpu, &regs);
}
