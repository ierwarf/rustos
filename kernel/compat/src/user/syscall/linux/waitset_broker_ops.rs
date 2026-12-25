//! Provider-generation registry for the general userspace wait set.
//!
//! - **Owner:** Compat owns waiter records; services own object readiness and
//!   generation advancement.
//! - **Boundary:** Provider observations and endpoint publications are accepted
//!   only from the exact live service owner.
//! - **Lifecycle:** Install exact observations, revalidate, match during arm,
//!   wake on generation change/revoke, then remove on every resume/exit path.
//! - **Concurrency:** The tracked registry lock contains bounded,
//!   allocation-free mutations; scheduler wake occurs after releasing it.
//! - **Failure:** Duplicate registration, capacity, task exit, provider restart,
//!   and stale generation remove or reject only the exact waiter.
//! - **Forbidden:** No provider scan loop, callback under lock, PID-only
//!   identity, or generation decrease.
//! - **Evidence:** `waitset`.
// Ring0 owns only bounded wait tokens and scheduler wakeup. Provider services
// own readiness state and generations; every wake is followed by a provider
// recheck before Linux-visible readiness is returned.
use super::*;
use core::sync::atomic::{fence, AtomicUsize, Ordering};
use lazy_static::lazy_static;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{
    WAITSET_INPUT_EVDEV_OBJECT_ID, WAITSET_INPUT_NATIVE_OBJECT_ID, WAITSET_MAX_INTERESTS,
    WAITSET_PROVIDER_INPUTD, WAITSET_PROVIDER_KERNEL,
    WAITSET_PROVIDER_MAX, WAITSET_PROVIDER_NETD,
    WAITSET_PROVIDER_SESSIOND, WAITSET_PROVIDER_VFSD, WAITSET_SIGNAL_FLAG_READY,
    WaitSetSignalBrokerArgs, waitset_signal_shape_valid,
};
// Per-task bound additionally allows the epoll instance's control observation.
pub(crate) const WAITSET_MAX_OBSERVATIONS: usize = WAITSET_MAX_INTERESTS + 1;
const INPUT_OPEN_DESCRIPTION_CAPACITY: usize = 256;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProviderObservation {
    pub provider: u16,
    pub object_id: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WaitSetWaiter {
    task_id: u64,
    process_id: u64,
    observation: ProviderObservation,
    arm_nonce: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InputOpenDescription {
    token: u64,
    access: u16,
    refs: u64,
}

/// Observations of `WAITSET_PROVIDER_KERNEL` currently installed in
/// `WAITSET_WAITERS`. Maintained only under that lock; read lock-free by
/// `wake_local_fd_object` so a pipe write with nobody waiting never scans the
/// waiter slab.
static KERNEL_OBSERVERS: AtomicUsize = AtomicUsize::new(0);

#[path = "waitset_readiness.rs"]
mod waitset_readiness;
use waitset_readiness::SignalEpoch;
pub(in crate::user::syscall::linux) use waitset_readiness::advance_netd_wait_generation;

/// Monotonic count of every waitset signal or provider revocation delivered
/// through this module (see `SignalEpoch`).
static WAITSET_SIGNAL_EPOCH: SignalEpoch = SignalEpoch::new();

pub(crate) fn signal_epoch() -> u64 {
    WAITSET_SIGNAL_EPOCH.load()
}

fn bump_signal_epoch() {
    WAITSET_SIGNAL_EPOCH.bump();
}

#[path = "waitset_table.rs"]
mod waitset_table;
use waitset_table::*;

lazy_static! {
    static ref WAITSET_WAITERS: TrackedSpinLock<
        alloc::boxed::Box<WaiterTable>,
        { LockClass::CompatWaitset as u8 },
    > = TrackedSpinLock::new(WaiterTable::boxed());
    static ref INPUT_OPEN_DESCRIPTIONS: TrackedSpinLock<
        [Option<InputOpenDescription>; INPUT_OPEN_DESCRIPTION_CAPACITY],
        { LockClass::InputOpenDescription as u8 },
    > = TrackedSpinLock::new([None; INPUT_OPEN_DESCRIPTION_CAPACITY]);
}

pub(crate) fn register_input_open_description(token: u64, access: u16) -> Result<(), i64> {
    if token == 0 || !matches!(access, INPUTD_ACCESS_NATIVE | INPUTD_ACCESS_EVDEV) {
        return Err(LINUX_EINVAL);
    }
    let mut objects = INPUT_OPEN_DESCRIPTIONS.lock();
    if objects.iter().flatten().any(|object| object.token == token) {
        return Err(LINUX_EEXIST);
    }
    let slot = objects
        .iter_mut()
        .find(|slot| slot.is_none())
        .ok_or(LINUX_EMFILE)?;
    *slot = Some(InputOpenDescription {
        token,
        access,
        refs: 1,
    });
    Ok(())
}

pub(crate) fn acquire_input_open_description(token: u64) -> Result<(), i64> {
    let mut objects = INPUT_OPEN_DESCRIPTIONS.lock();
    let object = objects
        .iter_mut()
        .flatten()
        .find(|object| object.token == token)
        .ok_or(LINUX_EBADF)?;
    object.refs = object.refs.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
    Ok(())
}

/// Drops one descriptor reference and reports whether it was the final one.
pub(crate) fn release_input_open_description(token: u64) -> Result<bool, i64> {
    let mut objects = INPUT_OPEN_DESCRIPTIONS.lock();
    let slot = objects
        .iter_mut()
        .find(|slot| slot.as_ref().is_some_and(|object| object.token == token))
        .ok_or(LINUX_EBADF)?;
    let Some(object) = slot.as_mut() else {
        return Err(LINUX_EBADF);
    };
    if object.refs > 1 {
        object.refs -= 1;
        return Ok(false);
    }
    *slot = None;
    Ok(true)
}

pub(crate) fn input_open_description_access(token: u64) -> Option<u16> {
    INPUT_OPEN_DESCRIPTIONS
        .lock()
        .iter()
        .flatten()
        .find(|object| object.token == token)
        .map(|object| object.access)
}

pub(crate) fn register_waitset_waiters(
    task_id: u64,
    process_id: u64,
    observations: &[ProviderObservation],
) -> Result<WaitSetArm, i64> {
    register_waitset_waiters_faultable(
        task_id,
        process_id,
        observations,
        nucleus_core::util::fault_injection::should_fail("waitset.register"),
    )
}

fn register_waitset_waiters_faultable(
    task_id: u64,
    process_id: u64,
    observations: &[ProviderObservation],
    injected_failure: bool,
) -> Result<WaitSetArm, i64> {
    if task_id == 0
        || process_id == 0
        || observations.is_empty()
        || observations.len() > WAITSET_MAX_OBSERVATIONS
        || observations.iter().any(|observation| {
            observation.provider == 0
                || observation.provider > WAITSET_PROVIDER_MAX
                || observation.generation == 0
        })
    {
        return Err(LINUX_EINVAL);
    }
    if injected_failure {
        return Err(LINUX_EBUSY);
    }
    let mut waiters = WAITSET_WAITERS.lock();
    let arm = waiters.replace(task_id, process_id, observations)?;
    drop(waiters);
    // ORDERING: pairs with the fence in `wake_local_fd_object`: either its counter load
    // sees this registration, or the caller's post-registration recheck of the
    // object sees the state change that load would otherwise have missed.
    fence(Ordering::SeqCst);
    Ok(arm)
}

/// Checks the exact arm after readiness recheck and scheduler arming.
// A removed arm cannot become live again, even if its slot was reused.
pub(crate) fn waitset_arm_is_live(arm: WaitSetArm) -> bool {
    WAITSET_WAITERS.lock().arm_is_live(arm)
}

pub(crate) fn remove_waitset_waiters(task_id: u64) -> usize {
    // ORDERING: an owning or retired task cannot concurrently install its
    // own observations. Use the bucket hint only to skip an empty cleanup.
    if TASK_WAITER_COUNTS[task_bucket(task_id)].load(Ordering::Acquire) == 0 {
        return 0;
    }
    WAITSET_WAITERS.lock().remove_for_task(task_id)
}

/// Returns true only while the exact provider observations installed by the
/// caller are still armed. Providers remove their matching slot before
/// waking, so this check closes the window between the final service recheck
/// and the scheduler arm without issuing service IPC from an armed task.
pub(crate) fn waitset_waiters_match(
    task_id: u64,
    process_id: u64,
    observations: &[ProviderObservation],
) -> bool {
    if observations.is_empty() {
        return true;
    }
    // ORDERING: these are already-installed observations of the waiting
    // caller. A nonempty bucket still requires exact validation under lock.
    if TASK_WAITER_COUNTS[task_bucket(task_id)].load(Ordering::Acquire) == 0 {
        return false;
    }
    WAITSET_WAITERS.lock().matches(task_id, process_id, observations)
}

pub(crate) fn remove_waitset_waiters_for_process(process_id: u64) {
    WAITSET_WAITERS.lock().remove_for_process(process_id);
}

pub(crate) fn revoke_waitset_provider(service_id: u64) {
    let Some(provider) = provider_for_service(service_id) else {
        return;
    };
    bump_signal_epoch();
    wake_matching(provider, None, None);
}

fn input_readiness_index(object_id: u64) -> Result<usize, i64> {
    match object_id {
        WAITSET_INPUT_NATIVE_OBJECT_ID => Ok(0),
        WAITSET_INPUT_EVDEV_OBJECT_ID => Ok(1),
        _ => Err(LINUX_EINVAL),
    }
}

pub(crate) fn input_readiness_level(object_id: u64, expected_epoch: Option<u64>) -> Result<(bool, u64), i64> {
    ipc_ops::input_readiness_level(input_readiness_index(object_id)?, expected_epoch)
}

/// Same publication/epoch/wake semantics as a standalone NETD signal,
/// issued only after a seeded socket prepare binds its exact reply. Keep
/// the waiter check even for a newborn token: a stale observer may overlap
/// reuse after final close. A newer regular publication always wins.
pub(in crate::user::syscall::linux) fn publish_netd_initial_socket_generation(
    owner: u64, epoch: u64, token: u64, generation: u64,
) {
    if ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD) != Some((owner, epoch)) {
        return;
    }
    service_ops::vfs_socket::note_netd_wait_generation(token, epoch, generation);
    bump_signal_epoch();
    wake_matching(WAITSET_PROVIDER_NETD, Some(token), Some(generation));
}

pub(super) fn syscall_linux_rustos_waitset_signal_broker(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let args: WaitSetSignalBrokerArgs = read_user_struct(args_ptr)?;
        // Keep the bounded generation range shared with seeded NETD ingress.
        if !waitset_signal_shape_valid(&args) || args.generation >> 63 != 0 {
            return Err(LINUX_EINVAL);
        }
        let service_id = service_for_provider(args.provider).ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
        let ready = args.flags & WAITSET_SIGNAL_FLAG_READY != 0;
        let generation = if args.provider == WAITSET_PROVIDER_INPUTD {
            let Some(revision) = ipc_ops::publish_input_readiness(
                process_id, input_readiness_index(args.object_id)?, args.generation, ready,
            )? else {
                return Ok(()); // Delayed publication from an earlier queue transition.
            };
            revision
        } else {
            let (_, epoch) = ipc_ops::live_service_endpoint_owner_and_epoch(service_id)
                .filter(|(owner, _)| *owner == process_id).ok_or(LINUX_EPERM)?;
            if args.provider == WAITSET_PROVIDER_NETD {
                // The endpoint lock is not held here. Exact epoch matching
                // in socket custody prevents a retired owner changing a
                // replacement's observation, without nesting those locks.
                service_ops::vfs_socket::note_netd_wait_generation(
                    args.object_id, epoch, args.generation,
                );
            }
            args.generation
        };
        bump_signal_epoch();
        wake_matching(args.provider, Some(args.object_id), Some(generation));
        if args.provider == WAITSET_PROVIDER_VFSD {
            crate::user::syscall::windows::notify_vfs_dir_change(args.object_id);
        }
        Ok(())
    })())
}

/// Wakes every waiter armed on kernel-local fd object `token` at a generation
/// older than `generation`. The caller publishes this after releasing the
/// object's own lock. Waiters are removed before they are woken (the same
/// contract as provider signals); a woken task re-registers if it still has to
/// wait.
pub(crate) fn wake_local_fd_object(token: u64, generation: u64) {
    const BATCH: usize = 8;
    // Bump the global signal epoch before checking `KERNEL_OBSERVERS` so a
    // waiter racing into `register_waitset_waiters` observes the epoch change
    // even if its observer count was not yet visible here.
    bump_signal_epoch();
    // A persistent epoll watcher is neither an armed thread nor a readiness bit
    // cache. Publish its bounded resample candidate even when nobody is asleep.
    multitask::epoll_notify_local_object(token);
    if KERNEL_OBSERVERS.load(Ordering::Relaxed) == 0 {
        return;
    }
    loop {
        let mut task_ids = [0_u64; BATCH];
        let (count, more) = take_local_waiters(token, generation, &mut task_ids);
        for task_id in task_ids.into_iter().take(count) {
            let _ = multitask::wake_task(task_id);
        }
        if !more {
            return;
        }
    }
}

/// Removes up to `task_ids.len()` distinct tasks with a matching kernel-local
/// observation; `more` reports that another distinct task still matches.
fn take_local_waiters(token: u64, generation: u64, task_ids: &mut [u64]) -> (usize, bool) {
    let mut count = 0_usize;
    let mut more = false;
    let mut waiters = WAITSET_WAITERS.lock();
    let mut cur = waiters.object_heads[object_bucket(WAITSET_PROVIDER_KERNEL, token)];
    while cur != WAITSET_NO_SLOT {
        let idx = cur as usize;
        let next = waiters.object_next[idx];
        if let Some(waiter) = waiters.slots[idx] {
            let observation = waiter.observation;
            if observation.provider == WAITSET_PROVIDER_KERNEL
                && observation.object_id == token
                && generation_advances(observation.generation, generation)
                && !task_ids[..count].contains(&waiter.task_id)
            {
                if count == task_ids.len() {
                    more = true;
                    break;
                }
                task_ids[count] = waiter.task_id;
                count += 1;
            }
        }
        cur = next;
    }
    for &task_id in &task_ids[..count] {
        waiters.remove_for_task(task_id);
    }
    (count, more)
}

/// A channel level became writable or reverted to netd status queries.
/// No service generation is fabricated: exact token waiters are invalidated
/// and recheck the transport (including those still arming a scheduler wait).
pub(in crate::user::syscall::linux) fn wake_netd_credit_waiters(token: u64) {
    bump_signal_epoch();
    wake_matching(WAITSET_PROVIDER_NETD, Some(token), None);
}

fn wake_matching(provider: u16, object_id: Option<u64>, generation: Option<u64>) {
    let task_ids = take_matching_waiters(provider, object_id, generation);
    for task_id in task_ids {
        let _ = multitask::wake_task(task_id);
    }
}

fn take_matching_waiters(
    provider: u16,
    object_id: Option<u64>,
    generation: Option<u64>,
) -> alloc::vec::Vec<u64> {
    let mut task_ids = alloc::vec::Vec::new();
    loop {
        let mut batch = [0_u64; 32];
        let (count, has_more) = WAITSET_WAITERS.lock()
            .take_matching_batch(provider, object_id, generation, &mut batch);
        task_ids.extend_from_slice(&batch[..count]);
        if !has_more {
            break;
        }
    }
    task_ids
}

fn service_for_provider(provider: u16) -> Option<u64> {
    match provider {
        WAITSET_PROVIDER_VFSD => Some(IPC_SERVICE_VFSD),
        WAITSET_PROVIDER_NETD => Some(IPC_SERVICE_NETD),
        WAITSET_PROVIDER_INPUTD => Some(IPC_SERVICE_INPUTD),
        WAITSET_PROVIDER_SESSIOND => Some(IPC_SERVICE_SESSIOND),
        _ => None,
    }
}

fn provider_for_service(service_id: u64) -> Option<u16> {
    match service_id {
        IPC_SERVICE_VFSD => Some(WAITSET_PROVIDER_VFSD),
        IPC_SERVICE_NETD => Some(WAITSET_PROVIDER_NETD),
        IPC_SERVICE_INPUTD => Some(WAITSET_PROVIDER_INPUTD),
        IPC_SERVICE_SESSIOND => Some(WAITSET_PROVIDER_SESSIOND),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ProviderObservation, acquire_input_open_description,
        generation_advances, input_open_description_access, provider_for_service,
        register_input_open_description, register_waitset_waiters,
        register_waitset_waiters_faultable, release_input_open_description, remove_waitset_waiters,
        service_for_provider, take_local_waiters, take_matching_waiters, waitset_waiters_match,
    };
    use rustos_user_abi::syscall::{
        WAITSET_PROVIDER_KERNEL, INPUTD_ACCESS_EVDEV, IPC_SERVICE_INPUTD, IPC_SERVICE_NETD, IPC_SERVICE_SESSIOND,
        IPC_SERVICE_VFSD, WAITSET_PROVIDER_INPUTD, WAITSET_PROVIDER_NETD,
        WAITSET_PROVIDER_SESSIOND, WAITSET_PROVIDER_VFSD,
    };
    use spin::Mutex;

    static WAITSET_TEST_GUARD: Mutex<()> = Mutex::new(());

    #[test]
    fn readiness_generation_requires_a_strict_monotonic_advance() {
        assert!(!generation_advances(0, 1));
        assert!(!generation_advances(7, 7));
        assert!(!generation_advances(7, 6));
        assert!(generation_advances(7, 8));
    }

    #[test]
    fn waiter_capacity_admits_one_maximal_arm_and_bounded_concurrency() {
        struct WaitsetCleanup([u64; 2]);

        impl Drop for WaitsetCleanup {
            fn drop(&mut self) {
                for task_id in self.0 {
                    super::remove_waitset_waiters(task_id);
                }
            }
        }

        let _guard = WAITSET_TEST_GUARD.lock();
        let task_a = u64::MAX - 21;
        let task_b = u64::MAX - 22;
        let process_a = u64::MAX - 23;
        let process_b = u64::MAX - 24;
        let first = (0..super::WAITSET_MAX_OBSERVATIONS)
            .map(|index| ProviderObservation {
                provider: WAITSET_PROVIDER_NETD,
                object_id: index as u64 + 1,
                generation: 8,
            })
            .collect::<alloc::vec::Vec<_>>();
        let second = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: u64::MAX - 52,
            generation: 9,
        }];
        let _cleanup = WaitsetCleanup([task_a, task_b]);

        register_waitset_waiters(task_a, process_a, &first).expect("arm one maximal waiter set");
        register_waitset_waiters(task_b, process_b, &second).expect("arm second waiter");
        assert!(waitset_waiters_match(task_a, process_a, &first));
        assert!(waitset_waiters_match(task_b, process_b, &second));

        let wake_tasks = take_matching_waiters(
            WAITSET_PROVIDER_NETD,
            Some(first[0].object_id),
            Some(9),
        );
        assert_eq!(wake_tasks.as_slice(), &[task_a]);
        assert!(!waitset_waiters_match(task_a, process_a, &first));
        assert!(waitset_waiters_match(task_b, process_b, &second));
    }

    #[test]
    fn waitset_capacity_preflight_allows_exact_replacement_when_full() {
        struct WaitsetCleanup(alloc::vec::Vec<u64>);

        impl Drop for WaitsetCleanup {
            fn drop(&mut self) {
                for task_id in self.0.iter().copied() {
                    super::remove_waitset_waiters(task_id);
                }
            }
        }

        const TEST_WAITERS: usize = super::WAITSET_SLAB_CAPACITY;
        let _guard = WAITSET_TEST_GUARD.lock();
        let mut cleanup = WaitsetCleanup(alloc::vec::Vec::new());
        let mut remaining = TEST_WAITERS;
        let mut first = None;
        while remaining != 0 {
            let count = remaining.min(super::WAITSET_MAX_OBSERVATIONS);
            let task_id = u64::MAX - 1_000 - cleanup.0.len() as u64;
            let process_id = task_id - 100;
            let observations = (0..count)
                .map(|index| ProviderObservation {
                    provider: WAITSET_PROVIDER_NETD,
                    object_id: index as u64 + 1,
                    generation: task_id,
                })
                .collect::<alloc::vec::Vec<_>>();
            register_waitset_waiters(task_id, process_id, &observations)
                .expect("use the full preallocated pool beyond the legacy ceiling");
            if first.is_none() {
                first = Some((task_id, process_id, observations.clone()));
            }
            cleanup.0.push(task_id);
            remaining -= count;
        }
        assert_eq!(
            super::WAITSET_WAITERS.lock().active_count,
            TEST_WAITERS
        );

        let (task_id, process_id, observations) = first.expect("one exact-capacity waiter set");
        assert_eq!(
            register_waitset_waiters(task_id - 50, process_id - 50, &observations[..1]),
            Err(super::LINUX_EBUSY)
        );
        assert!(waitset_waiters_match(task_id, process_id, &observations));
        let replacement = register_waitset_waiters(task_id, process_id, &observations)
            .expect("an exact replacement owns its existing capacity");
        assert!(super::waitset_arm_is_live(replacement));
    }

    #[test]
    fn waitset_provider_authority_maps_to_one_exact_service() {
        assert_eq!(
            service_for_provider(WAITSET_PROVIDER_VFSD),
            Some(IPC_SERVICE_VFSD)
        );
        assert_eq!(
            service_for_provider(WAITSET_PROVIDER_NETD),
            Some(IPC_SERVICE_NETD)
        );
        assert_eq!(
            service_for_provider(WAITSET_PROVIDER_INPUTD),
            Some(IPC_SERVICE_INPUTD)
        );
        assert_eq!(
            service_for_provider(WAITSET_PROVIDER_SESSIOND),
            Some(IPC_SERVICE_SESSIOND)
        );
        assert_eq!(
            provider_for_service(IPC_SERVICE_NETD),
            Some(WAITSET_PROVIDER_NETD)
        );
        assert_eq!(service_for_provider(0), None);
        assert_eq!(provider_for_service(u64::MAX), None);
    }

    #[test]
    fn input_open_description_survives_dup_until_the_final_close() {
        let token = u64::MAX - 17;
        register_input_open_description(token, INPUTD_ACCESS_EVDEV)
            .expect("unique input open description");
        acquire_input_open_description(token).expect("dup reference");
        assert_eq!(
            input_open_description_access(token),
            Some(INPUTD_ACCESS_EVDEV)
        );
        assert!(!release_input_open_description(token).expect("first close"));
        assert_eq!(
            input_open_description_access(token),
            Some(INPUTD_ACCESS_EVDEV)
        );
        assert!(release_input_open_description(token).expect("last close"));
        assert_eq!(input_open_description_access(token), None);
    }

    #[test]
    fn waiter_removal_before_scheduler_arm_is_detected_by_presence() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let task_id = u64::MAX - 101;
        let process_id = u64::MAX - 102;
        let observations = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: 41,
            generation: 7,
        }];
        register_waitset_waiters(task_id, process_id, &observations).expect("register waiter");
        assert!(waitset_waiters_match(task_id, process_id, &observations));
        assert_eq!(remove_waitset_waiters(task_id), 1);
        assert_eq!(remove_waitset_waiters(task_id), 0);
        assert!(!waitset_waiters_match(task_id, process_id, &observations));
    }

    #[test]
    fn waitset_match_requires_exact_task_process_pair() {
        struct WaitsetCleanup(u64);

        impl Drop for WaitsetCleanup {
            fn drop(&mut self) {
                super::remove_waitset_waiters(self.0);
            }
        }

        let _guard = WAITSET_TEST_GUARD.lock();
        let task_a = u64::MAX - 111;
        let task_b = u64::MAX - 112;
        let process_a = u64::MAX - 113;
        let process_b = u64::MAX - 114;
        let observations = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: 43,
            generation: 9,
        }];
        let _cleanup = WaitsetCleanup(task_a);

        register_waitset_waiters(task_a, process_a, &observations)
            .expect("register exact task/process waiter");
        assert!(!waitset_waiters_match(task_a, process_b, &observations));
        assert!(!waitset_waiters_match(task_b, process_a, &observations));
        assert!(waitset_waiters_match(task_a, process_a, &observations));

        // Only a matching commit may consume the waiter and nominate its task
        // for scheduler wakeup. The two cross-pairs leave it installed.
        let wake_tasks =
            take_matching_waiters(WAITSET_PROVIDER_NETD, Some(43), Some(10));
        assert_eq!(wake_tasks.as_slice(), &[task_a]);
        assert!(!waitset_waiters_match(task_a, process_a, &observations));
    }

    #[test]
    fn waitset_match_checks_observation_multiplicity() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let task = u64::MAX - 121;
        let process = u64::MAX - 122;
        let a = ProviderObservation { provider: WAITSET_PROVIDER_NETD, object_id: 41, generation: 7 };
        let b = ProviderObservation { object_id: 42, ..a };
        register_waitset_waiters(task, process, &[a, a, b]).unwrap();
        let exact = waitset_waiters_match(task, process, &[a, a, b]);
        let wrong_multiplicity = waitset_waiters_match(task, process, &[a, b, b]);
        remove_waitset_waiters(task);
        assert!(exact);
        // Same total length and same set of distinct observations, different
        // multiplicities. A set or length comparison alone would accept it.
        assert!(!wrong_multiplicity);
    }

    #[test]
    fn exact_arm_witness_does_not_revive_on_slot_reuse() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let task = u64::MAX - 131;
        let process = u64::MAX - 132;
        let a = ProviderObservation { provider: WAITSET_PROVIDER_NETD, object_id: 41, generation: 7 };
        let b = ProviderObservation { object_id: 42, ..a };
        let first = register_waitset_waiters(task, process, &[a, b]).unwrap();
        let replacement = register_waitset_waiters(task, process, &[a, b]).unwrap();
        assert_ne!(first, replacement);
        assert!(!super::waitset_arm_is_live(first));
        assert!(super::waitset_arm_is_live(replacement));
        // A wake matching the non-anchor observation removes the whole arm.
        assert_eq!(take_matching_waiters(WAITSET_PROVIDER_NETD, Some(a.object_id), Some(8)), [task]);
        assert!(!super::waitset_arm_is_live(replacement));
        let reused = register_waitset_waiters(task, process, &[a, b]).unwrap();
        assert!(!super::waitset_arm_is_live(replacement));
        assert!(super::waitset_arm_is_live(reused));
        remove_waitset_waiters(task);
        assert!(!super::waitset_arm_is_live(reused));
    }

    #[test]
    fn waitset_registration_fault_preserves_existing_observations() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let task_id = u64::MAX - 201;
        let process_id = u64::MAX - 202;
        let original = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: 41,
            generation: 11,
        }];
        let replacement = [ProviderObservation {
            provider: WAITSET_PROVIDER_VFSD,
            object_id: 42,
            generation: 12,
        }];
        register_waitset_waiters(task_id, process_id, &original).expect("register waiter");
        assert_eq!(
            register_waitset_waiters_faultable(task_id, process_id, &replacement, true),
            Err(super::LINUX_EBUSY)
        );
        assert!(waitset_waiters_match(task_id, process_id, &original));
        assert!(!waitset_waiters_match(task_id, process_id, &replacement));
        remove_waitset_waiters(task_id);
    }

    #[test]
    fn exact_object_publication_never_removes_a_foreign_wait_set() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let first_task = u64::MAX - 301;
        let second_task = u64::MAX - 302;
        let process_id = u64::MAX - 303;
        let first = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: 41,
            generation: 7,
        }];
        let colliding_object = (42..)
            .find(|&id| {
                super::object_bucket(WAITSET_PROVIDER_NETD, id)
                    == super::object_bucket(WAITSET_PROVIDER_NETD, 41)
            })
            .expect("hash bucket collision for object 41");
        let second = [ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: colliding_object,
            generation: 7,
        }];
        register_waitset_waiters(first_task, process_id, &first).expect("first exact waiter");
        register_waitset_waiters(second_task, process_id, &second).expect("second exact waiter");

        let task_ids = take_matching_waiters(WAITSET_PROVIDER_NETD, Some(41), Some(8));

        assert_eq!(task_ids.as_slice(), &[first_task]);
        assert!(!waitset_waiters_match(first_task, process_id, &first));
        assert!(waitset_waiters_match(second_task, process_id, &second));
        remove_waitset_waiters(second_task);
    }

    #[test]
    fn kernel_local_waiters_are_counted_matched_and_removed_exactly() {
        use core::sync::atomic::Ordering;
        let _guard = WAITSET_TEST_GUARD.lock();
        let (task_a, task_b, task_c, process) =
            (u64::MAX - 61, u64::MAX - 62, u64::MAX - 63, u64::MAX - 64);
        let token = u64::MAX - 65;
        let before = super::KERNEL_OBSERVERS.load(Ordering::Relaxed);
        let at = |generation| {
            [ProviderObservation {
                provider: WAITSET_PROVIDER_KERNEL,
                object_id: token,
                generation,
            }]
        };
        register_waitset_waiters(task_a, process, &at(4)).unwrap();
        register_waitset_waiters(task_b, process, &at(9)).unwrap();
        // A foreign-provider observation with the same object id never matches.
        register_waitset_waiters(
            task_c,
            process,
            &[ProviderObservation {
                provider: WAITSET_PROVIDER_NETD,
                object_id: token,
                generation: 1,
            }],
        )
        .unwrap();
        assert_eq!(super::KERNEL_OBSERVERS.load(Ordering::Relaxed), before + 2);

        let mut woken = [0_u64; 8];
        // Generation 9 advances task A (observed 4) but not task B (observed 9).
        let (count, more) = take_local_waiters(token, 9, &mut woken);
        assert_eq!((count, more, woken[0]), (1, false, task_a));
        assert_eq!(super::KERNEL_OBSERVERS.load(Ordering::Relaxed), before + 1);
        assert!(!waitset_waiters_match(task_a, process, &at(4)), "woken waiters are removed");
        assert!(waitset_waiters_match(task_b, process, &at(9)), "an equal generation is not a wake");
        assert!(waitset_waiters_match(task_c, process, &[ProviderObservation {
            provider: WAITSET_PROVIDER_NETD,
            object_id: token,
            generation: 1,
        }]));

        // Re-registering the same task replaces its observation without
        // double-counting.
        register_waitset_waiters(task_b, process, &at(9)).unwrap();
        assert_eq!(super::KERNEL_OBSERVERS.load(Ordering::Relaxed), before + 1);
        remove_waitset_waiters(task_b);
        remove_waitset_waiters(task_c);
        assert_eq!(super::KERNEL_OBSERVERS.load(Ordering::Relaxed), before);
    }

    #[test]
    fn kernel_local_wake_batches_report_when_more_waiters_remain() {
        let _guard = WAITSET_TEST_GUARD.lock();
        let process = u64::MAX - 70;
        let token = u64::MAX - 71;
        let tasks = [u64::MAX - 72, u64::MAX - 73, u64::MAX - 74];
        for task in tasks {
            register_waitset_waiters(
                task,
                process,
                &[ProviderObservation {
                    provider: WAITSET_PROVIDER_KERNEL,
                    object_id: token,
                    generation: 1,
                }],
            )
            .unwrap();
        }
        let mut first = [0_u64; 2];
        let (count, more) = take_local_waiters(token, 2, &mut first);
        assert_eq!((count, more), (2, true));
        let mut second = [0_u64; 2];
        let (count, more) = take_local_waiters(token, 2, &mut second);
        assert_eq!((count, more), (1, false));
        for task in tasks {
            remove_waitset_waiters(task);
        }
    }

    #[test]
    fn userspace_cannot_signal_the_kernel_provider() {
        assert_eq!(service_for_provider(WAITSET_PROVIDER_KERNEL), None);
    }
}
