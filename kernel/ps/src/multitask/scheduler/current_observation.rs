//! Owner: original Current banks/interval and exact target UID metadata loans.
//! Boundary: masked same-CPU Current -> TLS/idle/runtime; pinned target -> snapshot.
//! Lifecycle: original physical/MM/UID/funding units survive the last effect/read.
//! Concurrency: no raw leaf spans another owner or external work; target close wins admission.
//! Failure: missing or closing custody refuses, never falls back to a Scheduler catalog.
//! Forbidden: scalar Current/UID as lifetime, freshly resolved donor as executing funding.
//! Evidence: born-resource regressions; native CPU/ACK inputs are not hardware acceptance.
use super::{current_terminal::OriginalCurrent, stack_resources, task_directory,
    runqueue, current_identity as identity, linux_thread_state};
use nucleus_core::util::lockdep::DispatchPreemption;

fn scope<R>(f: impl FnOnce(&DispatchPreemption<'_>) -> R) -> R {
    let mut scope = DispatchPreemption::enter();
    scope.mask_irqs();
    f(&scope)
}

pub(in crate::multitask) fn runtime() -> Option<crate::multitask::SchedulingContextRuntimeSnapshot> {
    scope(runtime_in)
}
fn runtime_in(scope: &DispatchPreemption<'_>) -> Option<crate::multitask::SchedulingContextRuntimeSnapshot> {
    let current = OriginalCurrent::borrow(scope)?;
    let result = current.runtime_snapshot();
    current.check();
    result
}

/// CPU time the calling thread has consumed, including the interval it is in.
pub(in crate::multitask) fn thread_cpu_time_ns() -> Option<u64> {
    scope(|scope| {
        let current = OriginalCurrent::borrow(scope)?;
        let (slot, _) = current.member();
        Some(runqueue::consumed_cpu_time(slot, crate::arch::clock::scheduler_local_nanos()))
    })
}

/// Linux process CPU time: caller's exact open interval, settled peers and
/// accounted retirements, without forcing a cross-CPU dispatch or funding charge.
pub(in crate::multitask) fn process_cpu_time_ns() -> Option<u64> {
    scope(|scope| {
        let current = OriginalCurrent::borrow(scope)?;
        let handle = current.context().process_handle?;
        let (slot, id) = current.member();
        let caller_ns = runqueue::consumed_cpu_time(slot, crate::arch::clock::scheduler_local_nanos());
        let result = crate::multitask::process_placement::cpu_time_snapshot(handle, slot, id, caller_ns);
        current.check();
        result
    })
}

pub(in crate::multitask) fn set_tls(value: u64) {
    scope(|scope| { let _ = set_tls_in(scope, value); });
}
fn set_tls_in(scope: &DispatchPreemption<'_>, value: u64) -> bool {
    let Some(current) = OriginalCurrent::borrow(scope) else { return false; };
    let context = current.context();
    // abi(guard): the operation exists for one personality only
    if !context.user_mode || context.user_abi != Some(crate::user::abi::UserAbi::Linux) {
        return false;
    }
    let (slot, id) = current.member();
    // The process/thread state accepted this cache value before calling here.
    // Qualify the same Linux cell as well; no stale UID may touch the new cache.
    if !linux_thread_state::exact_state(slot, id).is_some_and(|state| state.fs_base == value) {
        return false;
    }
    runqueue::simd_tls::set_tls_fs_base(slot, value);
    current.check();
    true
}

pub(in crate::multitask) fn mark_root_idle() -> bool {
    scope(mark_root_idle_in)
}
pub(super) fn mark_root_idle_in(scope: &DispatchPreemption<'_>) -> bool {
    let Some(current) = OriginalCurrent::borrow(scope) else { return false; };
    if current.member() != (super::ROOT_TASK_SLOT, 0) || current.context().user_mode {
        return false;
    }
    runqueue::set_idle_slot(super::ROOT_TASK_SLOT, true);
    current.check();
    true
}

struct Target {
    pin: identity::execution::BindingPin,
    context: super::TaskContext,
}
impl Target {
    fn capture(id: u64) -> Option<Self> {
        task_directory::candidates(id).find_map(|slot| {
            let pin = identity::execution::pin_donation(slot, id)?;
            let context = stack_resources::context::read(slot)?;
            if stack_resources::task_start::read(slot)?.id != id || !context.user_mode {
                return None;
            }
            Some(Self { pin, context })
        })
    }
    fn linux(&self, pid: u64) -> Option<crate::multitask::LinuxThreadSnapshot> {
        if self.context.process_id != Some(pid)
            // abi(guard): the operation exists for one personality only
            || self.context.user_abi != Some(crate::user::abi::UserAbi::Linux) {
            return None;
        }
        Some(crate::multitask::LinuxThreadSnapshot {
            process_id: pid,
            thread_id: self.pin.id(),
            console_session: self.context.console_session,
            user_stack: self.context.user_stack,
            thread_state: linux_thread_state::exact_state(self.pin.slot(), self.pin.id())?,
        })
    }
}

#[inline]
fn without_interrupts<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    #[cfg(all(rustos_boot_image, not(test)))]
    {
        x86_64::instructions::interrupts::without_interrupts(f)
    }
    #[cfg(any(not(rustos_boot_image), test))]
    {
        f()
    }
}

/// Whether thread `id` of process `pid` still wants to run (`R`) rather than
/// being blocked or parked (`S`). `None` when no such live Linux user thread
/// exists. One atomic owner-word read under the target pin.
pub(in crate::multitask) fn thread_runnable(pid: u64, id: u64) -> Option<bool> {
    without_interrupts(|| {
        let target = Target::capture(id)?;
        if target.context.process_id != Some(pid)
            // abi(guard): the operation exists for one personality only
            || target.context.user_abi != Some(crate::user::abi::UserAbi::Linux)
        {
            return None;
        }
        Some(runqueue::owner(target.pin.slot()).runnable)
    })
}

/// Stores `comm` as the name of thread `id` of process `pid`.
pub(in crate::multitask) fn set_thread_comm(
    pid: u64,
    id: u64,
    comm: [u8; rustos_user_abi::linux::LINUX_TASK_COMM_LEN],
) -> bool {
    without_interrupts(|| {
        let Some(target) = Target::capture(id) else {
            return false;
        };
        if target.context.process_id != Some(pid)
            // abi(guard): the operation exists for one personality only
            || target.context.user_abi != Some(crate::user::abi::UserAbi::Linux)
        {
            return false;
        }
        linux_thread_state::set_comm_exact(target.pin.slot(), id, comm)
    })
}

pub(in crate::multitask) fn alive(id: u64) -> bool {
    without_interrupts(|| alive_in(id))
}
fn alive_in(id: u64) -> bool {
    task_directory::candidates(id).any(|slot| identity::observe_user_liveness(slot, id))
}
pub(in crate::multitask) fn user_target_abi_if_alive(
    pid: u64,
    id: u64,
) -> Option<crate::user::abi::UserAbi> {
    without_interrupts(|| user_target_abi_if_alive_in(pid, id))
}
fn user_target_abi_if_alive_in(pid: u64, id: u64) -> Option<crate::user::abi::UserAbi> {
    if pid == 0 {
        return None;
    }
    if id != 0 {
        return task_directory::candidates(id)
            .find_map(|slot| identity::observe_user_process_task_abi(slot, pid, id));
    }
    crate::multitask::task_table::active_slots()
        .find_map(|slot| identity::observe_user_process_task_abi(slot, pid, 0))
}
pub(in crate::multitask) fn log_ids(id: u64) -> Option<(u64, u64)> {
    without_interrupts(|| {
        let target = Target::capture(id)?;
        Some((target.context.process_id?, target.pin.id()))
    })
}

/// Authenticated IPC sender identity. A kernel sender is `(0, exact_task_id)`;
/// a missing/retired user must never be promoted to that namespace merely
/// because its diagnostic user snapshot is no longer available.
pub(in crate::multitask) fn ipc_sender_ids(id: u64) -> Option<(u64, u64)> {
    if id == 0 {
        return None;
    }
    without_interrupts(|| {
        task_directory::candidates(id).find_map(|slot| {
            let pin = identity::execution::pin_donation(slot, id)?;
            let context = stack_resources::context::read(slot)?;
            if stack_resources::task_start::read(slot)?.id != pin.id()
                || runqueue::owner(slot).state.is_terminal()
            {
                return None;
            }
            if context.user_mode {
                context.process_id.filter(|pid| *pid != 0).map(|pid| (pid, pin.id()))
            } else {
                // A context with inconsistent user metadata is incomplete,
                // not a kernel maintenance principal.
                (context.process_id.is_none() && context.user_abi.is_none())
                    .then_some((0, pin.id()))
            }
        })
    })
}
pub(in crate::multitask) fn linux(pid: u64, id: u64) -> Option<crate::multitask::LinuxThreadSnapshot> {
    without_interrupts(|| Target::capture(id)?.linux(pid))
}

#[cfg(test)]
mod tests;
