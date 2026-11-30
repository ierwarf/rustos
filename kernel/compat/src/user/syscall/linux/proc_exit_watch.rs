//! Exact process-exit evidence for the creator of a start-suspended child.
//!
//! - **Owner:** kernel-compat. The wire lives in
//!   `rustos_user_abi::syscall::proc_exit_watch`; the deferred-activation
//!   authority stays in `proc_broker_ops`.
//! - **Boundary:** enrollment requires the caller to still hold the one-shot
//!   deferred-activation authority of the exact target generation and to own
//!   the notification endpoint. Both retirement paths
//!   (`finish_linux_process_termination`, `finalize_terminated_process`) reach
//!   `offload_ops::record_process_exit`, which calls [`publish_process_exit`].
//! - **Lifecycle:** armed -> terminal (status published) -> taken. Cancel,
//!   watcher retirement and a full table remove or refuse entries without
//!   touching any other watch.
//! - **Concurrency:** one leaf registry lock of class `ServiceEndpointRegistry`
//!   (acquired after `ProcBrokerRegistry` by enrollment, alone elsewhere).
//!   Publication writes the status under the lock, drops it, and only then
//!   notifies the watcher's endpoint; the endpoint latch is the wake, the
//!   registry is the data. A consumer that snapshots (take) after a notify
//!   always sees the status; a notify that finds no parked receiver latches for
//!   the next bounded receive.
//! - **Failure:** a refused notify leaves the terminal record in place; the
//!   consumer's own liveness backstop (audited as a lost wake) is the bound.
//!   Nothing here invents an exit status.
//! - **Forbidden:** PID-only subscription, enrollment after activation,
//!   watching a process the caller did not create, wake under the registry
//!   lock, wake from allocator or IRQ context.

use super::*;
use heapless::Vec as FixedVec;
use kernel_ipc_runtime::api::KernelEndpointHandle;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{
    PROC_EXIT_WATCH_OP_CANCEL, PROC_EXIT_WATCH_OP_ENROLL, PROC_EXIT_WATCH_OP_TAKE,
    PROC_EXIT_WATCH_TAKE_MAX, RustosProcExitRecord, RustosProcExitWatchArgs,
    proc_exit_watch_shape_valid,
};

/// Same bound as the deferred-activation table: a watch exists only for a
/// child that holds (or held) such an authority.
pub(super) const MAX_EXIT_WATCHES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Watch {
    target_pid: u64,
    target_generation: u32,
    watcher_pid: u64,
    watcher_generation: u32,
    endpoint: u64,
    /// `Some` once retirement published the terminal wait status.
    status: Option<i32>,
}

#[derive(Debug, Eq, PartialEq)]
struct Notify {
    endpoint: u64,
    watcher_pid: u64,
}

struct ExitWatchRegistry {
    watches: FixedVec<Watch, MAX_EXIT_WATCHES>,
}

impl ExitWatchRegistry {
    const fn new() -> Self {
        Self { watches: FixedVec::new() }
    }

    fn enroll(&mut self, watch: Watch) -> Result<(), i64> {
        if self.watches.iter().any(|existing| existing.target_pid == watch.target_pid) {
            return Err(LINUX_EEXIST);
        }
        self.watches.push(watch).map_err(|_| LINUX_EAGAIN)
    }

    /// Records the terminal status of the exact incarnation, once.
    fn publish(&mut self, pid: u64, generation: u32, status: i32) -> Option<Notify> {
        let watch = self.watches.iter_mut().find(|watch| {
            watch.target_pid == pid && watch.target_generation == generation && watch.status.is_none()
        })?;
        watch.status = Some(status);
        Some(Notify { endpoint: watch.endpoint, watcher_pid: watch.watcher_pid })
    }

    /// Copies up to `out.len()` terminal records of `watcher` without removing
    /// them: removal happens only after the user copy-out succeeded.
    fn snapshot(&self, watcher_pid: u64, watcher_generation: u32, out: &mut [RustosProcExitRecord]) -> usize {
        let mut count = 0;
        for watch in self.watches.iter().filter(|watch| {
            watch.watcher_pid == watcher_pid && watch.watcher_generation == watcher_generation
        }) {
            let (Some(status), Some(slot)) = (watch.status, out.get_mut(count)) else {
                continue;
            };
            *slot = RustosProcExitRecord {
                pid: watch.target_pid,
                generation: watch.target_generation,
                status,
            };
            count += 1;
        }
        count
    }

    fn remove_taken(&mut self, watcher_pid: u64, watcher_generation: u32, taken: &[RustosProcExitRecord]) {
        self.watches.retain(|watch| {
            !(watch.watcher_pid == watcher_pid
                && watch.watcher_generation == watcher_generation
                && watch.status.is_some()
                && taken.iter().any(|record| {
                    record.pid == watch.target_pid && record.generation == watch.target_generation
                }))
        });
    }

    fn cancel(&mut self, watcher_pid: u64, watcher_generation: u32, target_pid: u64) -> bool {
        let before = self.watches.len();
        self.watches.retain(|watch| {
            !(watch.target_pid == target_pid
                && watch.watcher_pid == watcher_pid
                && watch.watcher_generation == watcher_generation)
        });
        self.watches.len() != before
    }

    fn drop_watcher(&mut self, watcher_pid: u64) -> usize {
        let before = self.watches.len();
        self.watches.retain(|watch| watch.watcher_pid != watcher_pid);
        before - self.watches.len()
    }
}

static EXIT_WATCHES: TrackedSpinLock<ExitWatchRegistry, { LockClass::ServiceEndpointRegistry as u8 }> =
    TrackedSpinLock::new(ExitWatchRegistry::new());

pub(super) fn syscall_linux_rustos_proc_exit_watch(args_ptr: u64) -> u64 {
    let args = match usermem::read_current_user_struct::<RustosProcExitWatchArgs>(args_ptr) {
        Ok(args) => args,
        Err(err) => return linux_errno(user_pointer_error_to_linux_errno(err)),
    };
    if !proc_exit_watch_shape_valid(&args) {
        return linux_errno(LINUX_EINVAL);
    }
    let Some(caller) = multitask::current_user_process_identity() else {
        return linux_errno(LINUX_ESRCH);
    };
    let result = match args.op {
        PROC_EXIT_WATCH_OP_ENROLL => enroll(&args, caller),
        PROC_EXIT_WATCH_OP_TAKE => take(&args, caller),
        PROC_EXIT_WATCH_OP_CANCEL => {
            let mut registry = EXIT_WATCHES.lock();
            registry
                .cancel(caller.process_id(), caller.process_generation(), args.target_pid)
                .then_some(0)
                .ok_or(LINUX_ESRCH)
        }
        _ => Err(LINUX_EINVAL),
    };
    linux_result(result)
}

fn enroll(args: &RustosProcExitWatchArgs, caller: multitask::ProcessIdentity) -> LinuxResult<u64> {
    // The endpoint check takes the IPC endpoint slot, a lower lock class than
    // the broker registry, so it is decided before that registry is entered.
    if !kernel_ipc_runtime::api::endpoint::is_owned_by_process(
        KernelEndpointHandle::from_raw(args.endpoint),
        caller.process_id(),
    ) {
        return Err(LINUX_EPERM);
    }
    let target = multitask::live_user_process_identity_by_pid(args.target_pid).ok_or(LINUX_ESRCH)?;
    // Linearized with activation: either the watch is installed while the
    // child still holds its one-shot authority, or activation consumed it first
    // and this refuses. A child that already ran cannot be enrolled.
    super::proc_broker_ops::with_deferred_activation_authority_for_exit_watch(
        args.target_pid,
        caller,
        target,
        || {
            EXIT_WATCHES.lock().enroll(Watch {
                target_pid: target.process_id(),
                target_generation: target.process_generation(),
                watcher_pid: caller.process_id(),
                watcher_generation: caller.process_generation(),
                endpoint: args.endpoint,
                status: None,
            })
        },
    )?;
    Ok(u64::from(target.process_generation()))
}

fn take(args: &RustosProcExitWatchArgs, caller: multitask::ProcessIdentity) -> LinuxResult<u64> {
    let mut records = [RustosProcExitRecord::default(); PROC_EXIT_WATCH_TAKE_MAX as usize];
    let room = (args.out_capacity as usize).min(records.len());
    let count = EXIT_WATCHES.lock().snapshot(
        caller.process_id(),
        caller.process_generation(),
        &mut records[..room],
    );
    if count == 0 {
        return Ok(0);
    }
    // Never touch pageable user memory under the registry lock; the single
    // caller identity owns these records, and only a successful copy-out
    // removes exactly what was copied.
    usermem::write_current_user_slice(args.out_ptr, &records[..count])
        .map_err(user_pointer_error_to_linux_errno)?;
    EXIT_WATCHES.lock().remove_taken(
        caller.process_id(),
        caller.process_generation(),
        &records[..count],
    );
    Ok(count as u64)
}

/// Publishes the terminal wait status of `pid` to its watcher, if any, then
/// notifies the watcher's endpoint. Called from `record_process_exit` after the
/// policy-service lifecycle queues are published and before the zombie becomes
/// visible, on both retirement paths. Never called with a kernel lock held.
pub(super) fn publish_process_exit(pid: u64, wait_status: i32) {
    let Some(generation) = multitask::process_generation_by_pid(pid) else {
        return;
    };
    let notify = EXIT_WATCHES.lock().publish(pid, generation, wait_status);
    if let Some(notify) = notify {
        notify_watcher(&notify);
    }
}

fn notify_watcher(notify: &Notify) {
    let Ok(wake) = kernel_ipc_runtime::api::endpoint::notify_endpoint(
        KernelEndpointHandle::from_raw(notify.endpoint),
        notify.watcher_pid,
        0,
    ) else {
        return;
    };
    let mut woke = false;
    for task_id in wake.receivers() {
        woke |= multitask::wake_task(*task_id);
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
}

/// Retires every watch owned by a process that is going away. Called from the
/// proc-broker terminal cleanup after the deferred-activation records of that
/// process were removed, so an enrollment that raced the cleanup is either
/// refused by the authority check or removed here.
pub(super) fn revoke_exit_watches_for_process(process_id: u64) {
    EXIT_WATCHES.lock().drop_watcher(process_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn watch(target: u64, generation: u32, watcher: u64) -> Watch {
        Watch {
            target_pid: target,
            target_generation: generation,
            watcher_pid: watcher,
            watcher_generation: 1,
            endpoint: 100 + watcher,
            status: None,
        }
    }

    #[test]
    fn publication_is_bound_to_the_exact_generation_and_happens_once() {
        let mut registry = ExitWatchRegistry::new();
        registry.enroll(watch(11, 5, 2)).unwrap();
        // A reused pid with another generation cannot answer for the watch.
        assert_eq!(registry.publish(11, 6, 0x0b), None);
        assert_eq!(registry.publish(12, 5, 0), None);
        let notify = registry.publish(11, 5, 0x0100).expect("exact incarnation");
        assert_eq!(notify, Notify { endpoint: 102, watcher_pid: 2 });
        assert_eq!(registry.publish(11, 5, 0x0b), None, "terminal status is immutable");
        let mut out = [RustosProcExitRecord::default(); 4];
        assert_eq!(registry.snapshot(2, 1, &mut out), 1);
        assert_eq!(out[0], RustosProcExitRecord { pid: 11, generation: 5, status: 0x0100 });
    }

    #[test]
    fn a_terminal_record_published_before_take_is_never_lost() {
        let mut registry = ExitWatchRegistry::new();
        registry.enroll(watch(11, 5, 2)).unwrap();
        registry.publish(11, 5, 9).unwrap();
        let mut out = [RustosProcExitRecord::default(); 4];
        // Snapshot does not consume: a failed user copy-out loses nothing.
        assert_eq!(registry.snapshot(2, 1, &mut out), 1);
        assert_eq!(registry.snapshot(2, 1, &mut out), 1);
        registry.remove_taken(2, 1, &out[..1]);
        assert_eq!(registry.snapshot(2, 1, &mut out), 0);
        assert!(registry.watches.is_empty());
    }

    #[test]
    fn take_is_bounded_and_leaves_the_untaken_records_for_the_next_wake() {
        let mut registry = ExitWatchRegistry::new();
        for pid in 1..=3 {
            registry.enroll(watch(pid, 1, 2)).unwrap();
            registry.publish(pid, 1, pid as i32).unwrap();
        }
        let mut out = [RustosProcExitRecord::default(); 2];
        assert_eq!(registry.snapshot(2, 1, &mut out), 2);
        registry.remove_taken(2, 1, &out);
        assert_eq!(registry.watches.len(), 1);
        let mut rest = [RustosProcExitRecord::default(); 2];
        assert_eq!(registry.snapshot(2, 1, &mut rest), 1);
        assert_eq!(rest[0].pid, 3);
    }

    #[test]
    fn armed_watches_are_not_records_and_another_watcher_sees_nothing() {
        let mut registry = ExitWatchRegistry::new();
        registry.enroll(watch(11, 5, 2)).unwrap();
        let mut out = [RustosProcExitRecord::default(); 2];
        assert_eq!(registry.snapshot(2, 1, &mut out), 0);
        registry.publish(11, 5, 1).unwrap();
        assert_eq!(registry.snapshot(3, 1, &mut out), 0, "foreign watcher");
        assert_eq!(registry.snapshot(2, 2, &mut out), 0, "stale watcher generation");
        registry.remove_taken(3, 1, &[RustosProcExitRecord { pid: 11, generation: 5, status: 1 }]);
        assert_eq!(registry.watches.len(), 1, "a foreign take cannot retire the record");
    }

    #[test]
    fn duplicate_targets_and_a_full_table_are_refused_without_side_effects() {
        let mut registry = ExitWatchRegistry::new();
        registry.enroll(watch(11, 5, 2)).unwrap();
        assert_eq!(registry.enroll(watch(11, 6, 3)), Err(LINUX_EEXIST));
        for pid in 100..(100 + MAX_EXIT_WATCHES as u64 - 1) {
            registry.enroll(watch(pid, 1, 2)).unwrap();
        }
        assert_eq!(registry.enroll(watch(9_999, 1, 2)), Err(LINUX_EAGAIN));
        assert_eq!(registry.watches.len(), MAX_EXIT_WATCHES);
    }

    #[test]
    fn cancel_and_watcher_retirement_remove_only_their_own_entries() {
        let mut registry = ExitWatchRegistry::new();
        registry.enroll(watch(11, 5, 2)).unwrap();
        registry.enroll(watch(12, 5, 3)).unwrap();
        assert!(!registry.cancel(3, 1, 11), "a foreign watcher cannot cancel");
        assert!(registry.cancel(2, 1, 11));
        assert_eq!(registry.drop_watcher(3), 1);
        assert!(registry.watches.is_empty());
        assert_eq!(registry.publish(12, 5, 1), None);
    }

    #[test]
    fn both_retirement_paths_publish_through_the_one_lifecycle_record() {
        let offload = include_str!("offload_ops.rs");
        let record = offload
            .split_once("pub(crate) fn record_process_exit(")
            .expect("record_process_exit")
            .1
            .split_once("/// Publish a non-last thread's exit")
            .expect("record_process_exit boundary")
            .0;
        assert!(record.contains("proc_exit_watch::publish_process_exit(pid, exit_status)"));
        let publish = record.find("publish_process_exit").unwrap();
        let last_queue = record.rfind("notify_rootd_supervisor").unwrap();
        assert!(last_queue < publish, "policy services see the exit no later than the watcher");
        // Both producers go through `record_process_exit`.
        for file in [include_str!("process_termination.rs"), include_str!("lifecycle_broker_ops.rs")] {
            assert!(file.contains("offload_ops::record_process_exit("));
        }
        let broker = include_str!("proc_broker_ops.rs");
        let cleanup = broker
            .split_once("pub(super) fn cleanup_proc_broker_state_for_process")
            .expect("cleanup")
            .1;
        let deferred = cleanup.find("let mut activations = DEFERRED_ACTIVATIONS.lock()").unwrap();
        let revoke = cleanup.find("revoke_exit_watches_for_process(process_id)").unwrap();
        assert!(deferred < revoke, "watch revoke follows the activation-authority removal");
    }

    #[test]
    fn publication_signals_only_after_the_lock_is_dropped_and_take_copies_outside_it() {
        let source = include_str!("proc_exit_watch.rs");
        let production = source.split_once("#[cfg(test)]").unwrap().0;
        let publish = production.split_once("pub(super) fn publish_process_exit").unwrap().1;
        let publish = publish.split_once("fn notify_watcher").unwrap().0;
        // The guard is a statement temporary: status first, signal second.
        assert!(publish.contains("let notify = EXIT_WATCHES.lock().publish("));
        assert!(publish.find("let notify =").unwrap() < publish.find("notify_watcher(&notify)").unwrap());
        let take = production.split_once("fn take(").unwrap().1;
        let take = take.split_once("/// Publishes the terminal").unwrap().0;
        assert!(take.contains("let count = EXIT_WATCHES.lock().snapshot("));
        assert!(take.find("write_current_user_slice").unwrap() < take.find("remove_taken").unwrap(),
            "records are removed only after a successful copy-out");
    }
}
