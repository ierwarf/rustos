//! Linux poll/epoll wait ABI over cross-service readiness generations.
//!
//! - **Owner:** Compat owns fd-set semantics; provider services own readiness
//!   generations and `kernel-ps` owns task blocking.
//! - **Boundary:** User arrays, epoll registrations, signal masks, service
//!   replies, and provider generations are untrusted.
//! - **Lifecycle:** Query, register, requery, arm, presence-check, commit,
//!   resume, remove, disarm, and requery return one terminal outcome.
//! - **Concurrency:** Waiter identity binds task/process/open-description and
//!   provider epochs; provider calls are capped by the remaining app deadline.
//! - **Failure:** Signal, timeout, close, dup/exec, provider revoke/restart,
//!   peer exit, and late reply cannot lose a wake or revive a stale waiter.
//! - **Forbidden:** No periodic polling, one-shot timeout ignoring, fd-only
//!   registration, unbounded provider call, per-descriptor provider round trip,
//!   unclaimed edge/one-shot delivery, or app-specific readiness path.
//! - **Evidence:** `waitset` and `input-delivery-lifecycle`.
mod control;

use super::*;
use crate::arch::rtc::Deadline;
use alloc::vec;
use core::cmp::Reverse;
use super::super::broker_ops::waitset_broker_ops::{
    ProviderObservation, WAITSET_MAX_OBSERVATIONS, waitset_arm_is_live,
};

// Every provider-backed descriptor in one poll arm must fit in the exact
// object observation set installed in ring0.  Reject larger scans instead of
// silently collapsing them to a provider-wide wake bucket.
const MAX_POLL_FDS: usize = WAITSET_MAX_INTERESTS;
const POLLFD_SIZE: usize = size_of::<linux_abi::LinuxPollFd>();
const EPOLL_EVENT_SIZE: usize = size_of::<linux_abi::LinuxEpollEvent>();
const _: () = assert!(NETD_POLL_BATCH_MAX >= MAX_POLL_FDS);
const WAITSET_PROVIDER_QUERY_TIMEOUT_MS: u64 =
    rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS;

fn decode_pollfd(bytes: &[u8]) -> Result<(i32, u32), i64> {
    let fd_bytes: [u8; 4] = bytes
        .get(0..4)
        .ok_or(LINUX_EINVAL)?
        .try_into()
        .map_err(|_| LINUX_EINVAL)?;
    let event_bytes: [u8; 2] = bytes
        .get(4..6)
        .ok_or(LINUX_EINVAL)?
        .try_into()
        .map_err(|_| LINUX_EINVAL)?;
    Ok((
        i32::from_le_bytes(fd_bytes),
        u32::from(u16::from_le_bytes(event_bytes)),
    ))
}

const SELECT_MAX_FDS: usize = 4096;
const SELECT_POLLIN_EVENTS: u32 = (linux_abi::POLLIN as u32)
    | linux_abi::EPOLLRDNORM
    | linux_abi::EPOLLRDBAND
    | (linux_abi::POLLHUP as u32)
    | (linux_abi::POLLERR as u32);
const SELECT_POLLOUT_EVENTS: u32 = (linux_abi::POLLOUT as u32)
    | linux_abi::EPOLLWRNORM
    | linux_abi::EPOLLWRBAND
    | (linux_abi::POLLERR as u32);
const SELECT_POLLEX_EVENTS: u32 = linux_abi::POLLPRI as u32;

pub fn syscall_linux_poll(fds_ptr: u64, nfds: u64, timeout_ms: i64) -> u64 {
    let deadline_at = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
    linux_result(poll_fds_timeout(fds_ptr, nfds, timeout_ms == 0, deadline_at))
}

fn poll_fds_timeout(
    fds_ptr: u64, nfds: u64, immediate: bool, deadline_at: Option<Deadline>,
) -> LinuxResult<u64> {
    let nfds = usize::try_from(nfds).map_err(|_| LINUX_EINVAL)?;
    if nfds > MAX_POLL_FDS {
        return Err(LINUX_EINVAL);
    }
    let bytes = nfds * POLLFD_SIZE;
    const INLINE: usize = 32 * POLLFD_SIZE;
    let mut small = [0_u8; INLINE];
    let large;
    // Freeze interests for this syscall, like Linux do_sys_poll. A provider
    // retry refreshes readiness and exact descriptor custody, not user input.
    let input = if bytes <= INLINE {
        if bytes != 0 {
            read_user_bytes(fds_ptr, &mut small[..bytes])?;
        }
        &small[..bytes]
    } else {
        large = usermem::copy_from_current_user_to_vec(fds_ptr, bytes)
            .map_err(user_pointer_error_to_linux_errno)?;
        large.as_slice()
    };
    let mut scan = PollScan::default();
    scan.reserve_entries(nfds)?;
    let result = wait_until_poll_ready(immediate, deadline_at, || {
        collect_poll_readiness(input, deadline_at, !immediate, &mut scan)
    });
    let ready = match result {
        Ok(ready) => ready,
        Err(LINUX_EINTR) => 0,
        Err(errno) => return Err(errno),
    };
    // The raw wait publishes revents even on EINTR with no ready fds.
    // Incomplete scans never grant authority to copy stale scratch results.
    write_poll_results(fds_ptr, nfds, &scan.entries, ready, |writes| {
        usermem::write_current_user_bytes_batch(writes).map_err(user_pointer_error_to_linux_errno)
    })?;
    result
}

fn write_poll_results(
    fds_ptr: u64, nfds: usize, entries: &[PollEntry], ready: u64,
    mut write: impl FnMut(&[(u64, &[u8])]) -> LinuxResult<()>,
) -> LinuxResult<()> {
    if ready != 0 && entries.len() != nfds {
        return Err(LINUX_EIO);
    }
    // Linux always copies out revents, including an empty result. Neither
    // the copied-in revents nor concurrent user edits decide which stores
    // are omitted. fd/events are not outputs and must never be overwritten.
    const BATCH: usize = 16;
    for first in (0..nfds).step_by(BATCH) {
        let count = (nfds - first).min(BATCH);
        let mut bytes = [[0u8; 2]; BATCH];
        let mut pointers = [0u64; BATCH];
        for i in 0..count {
            let item = first + i;
            pointers[i] = fds_ptr.checked_add((item * POLLFD_SIZE + 6) as u64).ok_or(LINUX_EFAULT)?;
            if ready != 0 {
                bytes[i] = (entries[item].revents as i16).to_le_bytes();
            }
        }
        let writes: [(u64, &[u8]); BATCH] =
            core::array::from_fn(|i| (pointers[i], bytes[i].as_slice()));
        write(&writes[..count])?;
    }
    Ok(())
}

/// `now` plus `nanos`; a zero timeout is `now` itself, already reached.
fn deadline_from_nanos_at(nanos: u128, now: Deadline) -> Deadline {
    let nanos = u64::try_from(nanos).unwrap_or(u64::MAX);
    if nanos == 0 {
        return now;
    }
    Deadline::at_monotonic_nanos(now.as_nanos().saturating_add(nanos))
}

fn deadline_from_nanos(nanos: u128) -> Deadline {
    deadline_from_nanos_at(nanos, Deadline::now())
}

fn deadline_from_ms(timeout_ms: u64) -> Deadline {
    deadline_from_nanos(u128::from(timeout_ms) * 1_000_000)
}

/// The absolute `CLOCK_MONOTONIC` instant is already a deadline.
pub(super) fn monotonic_deadline_from_ns(deadline_ns: u64) -> Deadline {
    Deadline::at_monotonic_nanos(deadline_ns)
}

fn effective_sleep_deadline(
    caller_deadline: Option<Deadline>,
    observations: &[ProviderObservation],
) -> Option<Deadline> {
    let mut effective = caller_deadline;
    for obs in observations {
        if obs.provider == WAITSET_PROVIDER_KERNEL
            && let Some(timer_ns) = kernel_ps::api::local_fd_deadline_ns_of(obs.object_id)
        {
            let timer_tick = monotonic_deadline_from_ns(timer_ns);
            effective = Some(effective.map_or(timer_tick, |tick| tick.min(timer_tick)));
        }
    }
    effective
}

fn wait_until_poll_ready(
    immediate: bool,
    deadline_at: Option<Deadline>,
    mut collect: impl FnMut() -> Result<PollReadinessState, i64>,
) -> Result<u64, i64> {
    loop {
        let first = match collect() {
            Ok(state) => state,
            Err(LINUX_ETIMEDOUT)
                if deadline_at.is_some_and(|deadline| deadline.reached()) =>
            {
                return Ok(0);
            }
            Err(LINUX_ETIMEDOUT) => {
                if current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::cond_resched();
                continue;
            }
            Err(errno) => return Err(errno),
        };
        if first.ready != 0 {
            return Ok(first.ready);
        }
        if immediate
            || deadline_at.is_some_and(|deadline| deadline.reached())
        {
            return Ok(0);
        }
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
        let Some(task_id) = multitask::current_task_id() else {
            return Err(LINUX_EINVAL);
        };
        let Some(process_id) = multitask::current_user_process_id() else {
            return Err(LINUX_EINVAL);
        };
        // Only the once-only poll/select route may omit observation storage.
        let first_observations = first.observations.ok_or(LINUX_EIO)?;
        let arm = if first_observations.entries.is_empty() {
            None
        } else {
            Some(super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
                task_id,
                process_id,
                &first_observations.entries,
            )?)
        };
        let inotify_waiters = if super::super::kernel_vfs::inotify::has_instances() {
            let vfsd_epoch = waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0);
            super::super::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
                task_id,
                vfsd_epoch,
                first_observations
                    .entries
                    .iter()
                    .filter(|obs| obs.provider == WAITSET_PROVIDER_VFSD)
                    .map(|obs| obs.object_id),
            )
        } else {
            super::super::kernel_vfs::inotify::WaiterGuard::empty()
        };

        let second = match collect() {
            Ok(state) => state,
            Err(LINUX_ETIMEDOUT)
                if deadline_at.is_some_and(|deadline| deadline.reached()) =>
            {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                return Ok(0);
            }
            Err(LINUX_ETIMEDOUT) => {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                if current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::cond_resched();
                continue;
            }
            Err(errno) => {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                return Err(errno);
            }
        };
        let Some(second_observations) = second.observations else {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            return Err(LINUX_EIO);
        };
        if second.ready != 0
            || second_observations.entries != first_observations.entries
            || deadline_at.is_some_and(|deadline| deadline.reached())
        {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            if second.ready != 0 {
                return Ok(second.ready);
            }
            continue;
        }
        if !multitask::arm_block_current_task() {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if arm.is_some_and(|arm| !waitset_arm_is_live(arm)) || !inotify_waiters.still_matches() {
            drop(inotify_waiters);
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if has_unmasked_pending_signal() {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        if let Some(deadline) = effective_sleep_deadline(deadline_at, &second_observations.entries)
            && !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline)
        {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return Err(LINUX_EINVAL);
            }
        }
        super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
        super::super::process_termination::retire_if_current_process_exiting();
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}

/// One sample covers stdin, stdout, stderr and duplicate console fds in
/// this scan. Never retain it across the wait arm/recheck or a provider/session
/// replacement; the sampled generation still drives the normal wait-set path.
#[derive(Debug, Default)]
struct ConsoleReadinessScan {
    sample: Option<(u64, u64, (bool, bool, u64))>,
}

impl ConsoleReadinessScan {
    fn sample_with(
        &mut self,
        session: u64,
        provider_epoch: u64,
        query: impl FnOnce() -> LinuxResult<(bool, bool, u64)>,
    ) -> LinuxResult<(bool, bool, u64)> {
        if let Some((owner, epoch, result)) = self.sample
            && session == owner && provider_epoch == epoch
        {
            return Ok(result);
        }
        let result = query()?;
        self.sample = Some((session, provider_epoch, result));
        Ok(result)
    }

    fn sample(
        &mut self, session: u64, provider_epoch: u64, deadline: Option<Deadline>,
    ) -> LinuxResult<(bool, bool, u64)> {
        self.sample_with(session, provider_epoch, || {
            let result = console_readiness_via_sessiond_with_timeout(
                session, waitset_provider_query_timeout_ms(deadline),
            )?;
            // The normal request may race a restart. Do not cache a reply
            // produced after the sampled provider epoch was withdrawn.
            if waitset_provider_epoch(WAITSET_PROVIDER_SESSIOND) != Ok(provider_epoch) {
                return Err(LINUX_ENODEV);
            }
            Ok(result)
        })
    }
}

#[derive(Debug)]
struct PollReadinessState {
    ready: u64,
    provider_timed_out: bool,
    observations: Option<WaitObservations>,
    console: ConsoleReadinessScan,
}

/// Where one `pollfd` gets its readiness from. Provider-backed descriptors are
/// resolved together, one batched exchange per provider, after the whole array
/// has been classified.
enum PollRoute {
    Done(u32),
    Netd { token: u64 },
    Vfs,
    VfsKeyed { remote_id: u64 },
}

struct PollEntry {
    fd: i32,
    events: u32,
    revents: u32,
}

/// Per-syscall scratch; clearing the scan drops previous routing, while the
/// allocations and the independently frozen request can be reused on wake.
#[derive(Default)]
struct PollScan {
    entries: Vec<PollEntry>,
    netd_slots: Vec<usize>,
    netd_queries: Vec<(u64, u32)>,
    vfs_slots: Vec<usize>,
    vfs_keyed_slots: Vec<usize>,
    vfs_keyed_queries: Vec<(i32, u32, u64)>,
}

impl PollScan {
    fn reserve_entries(&mut self, count: usize) -> LinuxResult<()> {
        self.entries.try_reserve_exact(count).map_err(|_| LINUX_ENOMEM)
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.netd_slots.clear();
        self.netd_queries.clear();
        self.vfs_slots.clear();
        self.vfs_keyed_slots.clear();
        self.vfs_keyed_queries.clear();
    }
}

/// Wait after an exact empty input read, using the same interrupted/revoked
/// check-arm-recheck path as poll. The service never parks its receive owner.
pub(super) fn wait_input_readable(
    access: u16,
    expected_epoch: u64,
    descriptor_is_current: impl Fn() -> bool,
) -> LinuxResult<()> {
    wait_until_poll_ready(false, None, || {
        if !descriptor_is_current() { return Err(LINUX_EBADF); }
        let (ready, generation) = input_readiness_for_access(access, Some(expected_epoch))?;
        Ok(PollReadinessState {
            ready: u64::from(ready),
            provider_timed_out: false,
            console: ConsoleReadinessScan::default(),
            observations: Some(WaitObservations {
                entries: alloc::vec![ProviderObservation {
                    provider: WAITSET_PROVIDER_INPUTD,
                    object_id: waitset_input_object_id(access),
                    generation,
                }],
                overflowed: false,
            }),
        })
    })?;
    Ok(())
}

const LOCAL_POLL_BATCH: usize = 16;

#[derive(Clone, Copy)]
enum LocalPollTarget {
    Ignored,
    Missing,
    Token(u64),
}

/// One bounded read of the actual descriptor table. Holds no fd object or
/// provider locks; any non-local descriptor sends the whole range through the
/// established route instead. A token is never recycled, and readiness
/// resolves it again after the process-state lock is released.
fn snapshot_local_poll_targets(requests: &[(i32, u32)]) -> Option<[LocalPollTarget; LOCAL_POLL_BATCH]> {
    if requests.len() < 2 { return None; }
    multitask::with_current_user_process_state(|_, _, state| {
        let mut targets = [LocalPollTarget::Ignored; LOCAL_POLL_BATCH];
        for ((fd, _), target) in requests.iter().copied().zip(&mut targets) {
            *target = if fd < 0 {
                LocalPollTarget::Ignored
            } else if let Some(handle) = state.handles().get(fd as u64) {
                LocalPollTarget::Token(super::local_fd::waitset_object(handle)?)
            } else {
                LocalPollTarget::Missing
            };
        }
        Some(targets)
    }).flatten()
}

fn kernel_local_poll_events(token: u64, events: u32, state: &mut PollReadinessState) -> u32 {
    let Some(readiness) = kernel_ps::api::local_fd_readiness_of(token) else {
        return linux_abi::POLLNVAL as u32;
    };
    note_poll_observation(state, WAITSET_PROVIDER_KERNEL, token, readiness.generation);
    epoll_report_events(readiness.events, events)
}

fn collect_poll_readiness(
    input: &[u8],
    deadline_at: Option<Deadline>,
    can_wait: bool,
    scan: &mut PollScan,
) -> Result<PollReadinessState, i64> {
    let nfds = input.len() / POLLFD_SIZE;
    let mut state = PollReadinessState {
        ready: 0,
        provider_timed_out: false,
        observations: can_wait.then(|| WaitObservations::new(nfds)),
        console: ConsoleReadinessScan::default(),
    };
    scan.clear();
    for batch in input.chunks(LOCAL_POLL_BATCH * POLLFD_SIZE) {
        let mut requests = [(0, 0); LOCAL_POLL_BATCH];
        let count = batch.len() / POLLFD_SIZE;
        for (raw, request) in batch.chunks_exact(POLLFD_SIZE).zip(&mut requests) {
            *request = decode_pollfd(raw)?;
        }
        let requests = &requests[..count];
        if let Some(targets) = snapshot_local_poll_targets(requests) {
            for (&(fd, events), target) in requests.iter().zip(targets) {
                let revents = match target {
                    LocalPollTarget::Ignored => 0,
                    LocalPollTarget::Missing => linux_abi::POLLNVAL as u32,
                    LocalPollTarget::Token(token) => kernel_local_poll_events(token, events, &mut state),
                };
                scan.push_evaluated(fd, events, revents);
            }
        } else {
            for &(fd, events) in requests {
                scan.push(fd, events, deadline_at, &mut state)?;
            }
        }
    }
    state.ready = scan.resolve(deadline_at, &mut state)?;
    Ok(state)
}

impl PollScan {
    fn push(
        &mut self, fd: i32, events: u32, deadline_at: Option<Deadline>,
        state: &mut PollReadinessState,
    ) -> Result<u32, i64> {
        let index = self.entries.len();
        let route = if fd < 0 {
            PollRoute::Done(0)
        } else {
            match route_one_poll_fd(fd as u64, events, deadline_at, state) {
                Ok(route) => route,
                Err(LINUX_ETIMEDOUT) => {
                    state.provider_timed_out = true;
                    PollRoute::Done(0)
                }
                Err(errno) => return Err(errno),
            }
        };
        let revents = match route {
            PollRoute::Done(revents) => revents,
            PollRoute::Netd { token } => {
                self.netd_slots.push(index);
                self.netd_queries.push((token, events));
                0
            }
            PollRoute::Vfs => {
                self.vfs_slots.push(index);
                0
            }
            PollRoute::VfsKeyed { remote_id } => {
                self.vfs_keyed_slots.push(index);
                self.vfs_keyed_queries.push((fd, events, remote_id));
                0
            }
        };
        self.push_evaluated(fd, events, revents);
        Ok(revents)
    }

    fn push_evaluated(&mut self, fd: i32, events: u32, revents: u32) {
        self.entries.push(PollEntry { fd, events, revents });
    }

    fn resolve(&mut self, deadline_at: Option<Deadline>, state: &mut PollReadinessState) -> LinuxResult<u64> {
        resolve_poll_netd_batch(&mut self.entries, &self.netd_slots, &self.netd_queries, deadline_at, state)?;
        resolve_poll_vfs_batch(&mut self.entries, &self.vfs_slots, deadline_at, state)?;
        resolve_poll_vfs_keyed_batch(&mut self.entries, &self.vfs_keyed_slots, &self.vfs_keyed_queries, deadline_at, state)?;
        if let Some(observations) = &mut state.observations {
            observations.normalize();
            if observations.overflowed {
                return Err(LINUX_EINVAL);
            }
        }
        let ready = self.entries.iter().filter(|entry| entry.revents != 0).count() as u64;
        require_completed_provider_scan(state.provider_timed_out, ready != 0)?;
        Ok(ready)
    }
}

fn resolve_poll_netd_batch(
    entries: &mut [PollEntry],
    slots: &[usize],
    queries: &[(u64, u32)],
    deadline_at: Option<Deadline>,
    state: &mut PollReadinessState,
) -> Result<(), i64> {
    if queries.is_empty() {
        return Ok(());
    }
    let outcomes = match poll_netd_socket_batch(queries, waitset_provider_query_timeout_ms(deadline_at))
    {
        Ok(outcomes) => outcomes,
        Err(LINUX_ETIMEDOUT) => {
            state.provider_timed_out = true;
            return Ok(());
        }
        Err(errno) if provider_revoke_events(errno).is_some() => {
            for slot in slots {
                entries[*slot].revents = provider_revoke_events(errno).unwrap();
            }
            return Ok(());
        }
        Err(errno) => return Err(errno),
    };
    for (slot, ((token, events), outcome)) in slots.iter().zip(queries.iter().zip(outcomes)) {
        let ready_mask = poll_ready_bits(*events | linux_abi::POLLERR as u32 | linux_abi::POLLHUP as u32);
        entries[*slot].revents = match outcome {
            Ok((revents, generation)) => {
                note_poll_observation(state, WAITSET_PROVIDER_NETD, *token, generation);
                revents & ready_mask
            }
            Err(errno) if provider_revoke_events(errno).is_some() => {
                provider_revoke_events(errno).unwrap()
            }
            Err(errno) => return Err(errno),
        };
    }
    Ok(())
}

fn resolve_poll_vfs_batch(
    entries: &mut [PollEntry],
    slots: &[usize],
    deadline_at: Option<Deadline>,
    state: &mut PollReadinessState,
) -> Result<(), i64> {
    for chunk in slots.chunks(VFS_POLL_BATCH_MAX) {
        let queries = chunk
            .iter()
            .map(|slot| (entries[*slot].fd, entries[*slot].events))
            .collect::<Vec<_>>();
        match poll_vfs_batch(&queries, deadline_at) {
            Ok(revents) => {
                for (slot, revents) in chunk.iter().zip(revents) {
                    entries[*slot].revents = revents;
                }
            }
            Err(LINUX_ETIMEDOUT) => state.provider_timed_out = true,
            Err(errno) if provider_revoke_events(errno).is_some() => {
                for slot in chunk {
                    entries[*slot].revents = provider_revoke_events(errno).unwrap();
                }
            }
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

fn local_inotify_state(epoch: u64, remote_id: u64) -> (usize, u64) {
    super::super::kernel_vfs::inotify::pending_state(epoch, remote_id).unwrap_or((0, 0))
}

#[inline]
fn combine_inotify_generation(provider_gen: u64, local_gen: u64) -> u64 {
    let combined = provider_gen.saturating_add(local_gen) & 0x7fff_ffff_ffff_ffff;
    combined.max(1)
}

fn resolve_poll_vfs_keyed_batch(
    entries: &mut [PollEntry],
    slots: &[usize],
    queries: &[(i32, u32, u64)],
    deadline_at: Option<Deadline>,
    state: &mut PollReadinessState,
) -> Result<(), i64> {
    let vfsd_epoch = if super::super::kernel_vfs::inotify::has_instances() {
        waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0)
    } else {
        0
    };
    for (slot_chunk, query_chunk) in slots
        .chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX)
        .zip(queries.chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX))
    {
        match poll_vfs_keyed_batch(query_chunk, deadline_at) {
            Ok((revents, generation)) => {
                for ((slot, &(_, events, remote_id)), revents) in
                    slot_chunk.iter().zip(query_chunk.iter()).zip(revents)
                {
                    let (local_bytes, local_gen) = local_inotify_state(vfsd_epoch, remote_id);
                    let revents = if local_bytes > 0 {
                        revents | (events & (linux_abi::POLLIN as u32))
                    } else {
                        revents
                    };
                    let combined_gen = combine_inotify_generation(generation, local_gen);
                    note_poll_observation(state, WAITSET_PROVIDER_VFSD, remote_id, combined_gen);
                    entries[*slot].revents = revents;
                }
            }
            Err(LINUX_ETIMEDOUT) => {
                for (slot, &(_, events, remote_id)) in slot_chunk.iter().zip(query_chunk.iter()) {
                    let (local_bytes, _) = local_inotify_state(vfsd_epoch, remote_id);
                    if local_bytes > 0 {
                        entries[*slot].revents |= events & (linux_abi::POLLIN as u32);
                    }
                }
                state.provider_timed_out = true;
            }
            Err(errno) if provider_revoke_events(errno).is_some() => {
                for slot in slot_chunk {
                    entries[*slot].revents = provider_revoke_events(errno).unwrap();
                }
            }
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

fn require_completed_provider_scan(timed_out: bool, has_ready: bool) -> Result<(), i64> {
    if timed_out && !has_ready {
        Err(LINUX_ETIMEDOUT)
    } else {
        Ok(())
    }
}

fn route_one_poll_fd(
    fd: u64,
    events: u32,
    deadline_at: Option<Deadline>,
    state: &mut PollReadinessState,
) -> Result<PollRoute, i64> {
    let Some(handle) = current_kernel_handle(fd) else {
        return Ok(PollRoute::Done(linux_abi::POLLNVAL as u32));
    };
    match handle {
        multitask::KernelHandle::InetSocket(socket) => {
            let token = socket.token_id();
            let ring_ready = match socket.type_() {
                linux_abi::SOCK_DGRAM => super::super::stream_tx::udp::poll_read(token, events),
                linux_abi::SOCK_STREAM if super::super::stream_tx::enabled() => {
                    super::super::stream_tx::poll_attached(token, events)
                }
                _ => None,
            };
            if let Some((revents, generation)) = ring_ready {
                note_poll_observation(state, WAITSET_PROVIDER_NETD, token, generation);
                return Ok(PollRoute::Done(revents));
            }
            Ok(PollRoute::Netd { token })
        }
        multitask::KernelHandle::Epoll(epoll) => {
            let nested = collect_epoll_readiness(
                epoll.token_id(),
                1,
                deadline_at,
                EpollScanMode::Peek,
                false,
            )?;
            for observation in nested.observations {
                note_poll_observation_for_provider(state, observation);
            }
            Ok(PollRoute::Done(if nested.ready.is_empty() {
                0
            } else {
                events & linux_abi::POLLIN as u32
            }))
        }
        multitask::KernelHandle::Pipe(_)
        | multitask::KernelHandle::EventFd(_)
        | multitask::KernelHandle::TimerFd(_)
        | multitask::KernelHandle::SyncFile(_)
        | multitask::KernelHandle::UnixSocket(_) => {
            // Kernel-local object: readiness is read directly, with no
            // provider round trip, and its generation arms the waiter.
            let token = super::local_fd::waitset_object(&handle).ok_or(LINUX_EBADF)?;
            Ok(PollRoute::Done(kernel_local_poll_events(token, events, state)))
        }
        multitask::KernelHandle::Device(_) => {
            let Some((token, access, _)) = current_input_device_description(fd) else {
                return Ok(PollRoute::Vfs);
            };
            if super::super::broker_ops::waitset_broker_ops::input_open_description_access(token)
                != Some(access)
            {
                return Err(LINUX_EBADF);
            }
            let (ready, generation) = match input_readiness_for_access(access, None) {
                Ok(result) => result,
                Err(errno) if provider_revoke_events(errno).is_some() => {
                    return Ok(PollRoute::Done(provider_revoke_events(errno).unwrap()));
                }
                Err(errno) => return Err(errno),
            };
            note_poll_observation(
                state,
                WAITSET_PROVIDER_INPUTD,
                waitset_input_object_id(access),
                generation,
            );
            Ok(PollRoute::Done(if ready {
                events & (linux_abi::POLLIN as u32 | linux_abi::POLLPRI as u32)
            } else {
                0
            }))
        }
        multitask::KernelHandle::Console(console)
            if matches!(console.stream(), multitask::ConsoleStreamKind::Input
                | multitask::ConsoleStreamKind::Output | multitask::ConsoleStreamKind::Error)
                && !current_console_session_is_system() =>
        {
            let session = multitask::current_console_session().ok_or(LINUX_EBADF)?.raw();
            let sample = waitset_provider_epoch(WAITSET_PROVIDER_SESSIOND)
                .and_then(|epoch| state.console.sample(session, epoch, deadline_at));
            let (ready, live, generation) = match sample {
                Ok(result) => result,
                Err(errno) if provider_revoke_events(errno).is_some() => {
                    return Ok(PollRoute::Done(provider_revoke_events(errno).unwrap()));
                }
                Err(errno) => return Err(errno),
            };
            note_poll_observation(state, WAITSET_PROVIDER_SESSIOND, session, generation);
            Ok(PollRoute::Done(console_ready_events(console.stream(), live, ready, events)))
        }
        multitask::KernelHandle::Console(console)
            if matches!(
                console.stream(),
                multitask::ConsoleStreamKind::Output | multitask::ConsoleStreamKind::Error
            ) =>
        {
            Ok(PollRoute::Done(events & linux_abi::POLLOUT as u32))
        }
        multitask::KernelHandle::RemoteVfs(remote)
            if remote.kind() == multitask::RemoteVfsHandleKind::Inotify =>
        {
            Ok(PollRoute::VfsKeyed {
                remote_id: remote.remote_id(),
            })
        }
        _ => Ok(PollRoute::Vfs),
    }
}

fn provider_revoke_events(errno: i64) -> Option<u32> {
    matches!(
        errno,
        LINUX_EBADF | LINUX_ENODEV | LINUX_EPIPE | LINUX_ENOSYS
    )
    .then_some(linux_abi::POLLERR as u32 | linux_abi::POLLHUP as u32)
}

fn transient_waitset_scan_error(errno: i64) -> bool {
    // A VFS reply capability can be revoked after a bounded provider query
    // times out even while vfsd and the epoll object remain live. EPIPE is an
    // internal transport outcome, not a Linux epoll_wait(2) result. Re-scan
    // under the original application deadline so a late reply cannot kill an
    // otherwise valid wait set.
    errno == LINUX_EPIPE
}

/// Use only inputd's committed queue level (initially empty for every live
/// endpoint). Raw DVM ingress counters and synchronous STATS are not readiness.
fn input_readiness_for_access(access: u16, expected_epoch: Option<u64>) -> Result<(bool, u64), i64> {
    super::super::broker_ops::waitset_broker_ops::input_readiness_level(
        waitset_input_object_id(access), expected_epoch,
    )
}

fn waitset_provider_query_timeout_ms(deadline_at: Option<Deadline>) -> u64 {
    deadline_at.map_or(WAITSET_PROVIDER_QUERY_TIMEOUT_MS, |deadline| {
        waitset_provider_query_timeout_ms_from_remaining(deadline.remaining_nanos())
    })
}

fn waitset_provider_query_timeout_ms_from_remaining(remaining_nanos: u64) -> u64 {
    let milliseconds = remaining_nanos.saturating_add(999_999) / 1_000_000;
    milliseconds.clamp(1, WAITSET_PROVIDER_QUERY_TIMEOUT_MS)
}

fn note_poll_observation(
    state: &mut PollReadinessState,
    provider: u16,
    object_id: u64,
    generation: u64,
) {
    note_poll_observation_for_provider(
        state,
        ProviderObservation {
            provider,
            object_id,
            generation,
        },
    );
}

fn note_poll_observation_for_provider(
    state: &mut PollReadinessState,
    observation: ProviderObservation,
) {
    if let Some(observations) = &mut state.observations {
        observations.push(observation);
    }
}

/// Canonical exact-object observations for arm/recheck. A scan can encounter
/// many dup fds or overlapping epoll peeks. Buffer at most twice the distinct
/// key cap and normalize in place instead of moving the vector tail for each
/// observation. Exceeding the distinct cap is irreversible within this scan.
#[derive(Debug)]
struct WaitObservations {
    entries: Vec<ProviderObservation>,
    overflowed: bool,
}

impl WaitObservations {
    fn new(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            overflowed: false,
        }
    }

    fn push(&mut self, observation: ProviderObservation) {
        if self.overflowed {
            return;
        }
        self.entries.push(observation);
        if self.entries.len() == 2 * WAITSET_MAX_OBSERVATIONS {
            self.normalize();
        }
    }

    fn normalize(&mut self) {
        if self.overflowed {
            return;
        }
        self.entries.sort_unstable_by_key(|entry| {
            (entry.provider, entry.object_id, Reverse(entry.generation))
        });
        self.entries.dedup_by_key(|entry| (entry.provider, entry.object_id));
        self.overflowed = self.entries.len() > WAITSET_MAX_OBSERVATIONS;
    }
}

fn waitset_input_object_id(access: u16) -> u64 {
    match access {
        INPUTD_ACCESS_NATIVE => WAITSET_INPUT_NATIVE_OBJECT_ID,
        INPUTD_ACCESS_EVDEV => WAITSET_INPUT_EVDEV_OBJECT_ID,
        _ => 0,
    }
}

pub(in crate::user::syscall::linux) fn has_unmasked_pending_signal() -> bool {
    multitask::current_linux_thread_state()
        .is_some_and(|state| state.pending_signals & !state.signal_mask != 0)
}

fn acknowledge_epoll_wait_block(task_id: u64) {
    super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
    crate::arch::rtc::disarm_sleep_waiter(task_id);
}

/// Readiness of descriptors vfsd answers for, `VFS_POLL_BATCH_MAX` per round
/// trip. The reply echoes every entry in order with `revents` filled in.
fn poll_vfs_batch(queries: &[(i32, u32)], deadline_at: Option<Deadline>) -> Result<Vec<u32>, i64> {
    if queries.is_empty() || queries.len() > VFS_POLL_BATCH_MAX {
        return Err(LINUX_EINVAL);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_POLL_QUERY);
    request.arg0 = VFS_POLL_QUERY_POLL;
    request.payload_len = (queries.len() * POLLFD_SIZE) as u32;
    for (index, (fd, events)) in queries.iter().copied().enumerate() {
        let offset = index * POLLFD_SIZE;
        request.payload[offset..offset + 4].copy_from_slice(&fd.to_le_bytes());
        request.payload[offset + 4..offset + 6].copy_from_slice(&(events as i16).to_le_bytes());
        request.payload[offset + 6..offset + 8].copy_from_slice(&0_i16.to_le_bytes());
    }
    let response = call_vfs_ipc_request_with_timeout(
        &request,
        waitset_provider_query_timeout_ms(deadline_at),
    )?;
    ensure_vfs_status(&response)?;
    if response.payload_len as usize != queries.len() * POLLFD_SIZE {
        return Err(LINUX_EINVAL);
    }
    let mut revents = Vec::with_capacity(queries.len());
    for index in 0..queries.len() {
        let offset = index * POLLFD_SIZE;
        let value = u16::from_le_bytes(
            response.payload[offset + 6..offset + 8]
                .try_into()
                .map_err(|_| LINUX_EINVAL)?,
        );
        revents.push(u32::from(value));
    }
    Ok(revents)
}

fn poll_vfs_keyed_batch(
    queries: &[(i32, u32, u64)],
    deadline_at: Option<Deadline>,
) -> Result<(Vec<u32>, u64), i64> {
    const ENTRY_SIZE: usize = 16;
    if queries.is_empty() || queries.len() > rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX {
        return Err(LINUX_EINVAL);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_POLL_QUERY);
    request.arg0 = rustos_user_abi::syscall::VFS_POLL_QUERY_POLL_KEYED;
    request.payload_len = (queries.len() * ENTRY_SIZE) as u32;
    for (index, (fd, events, remote_id)) in queries.iter().copied().enumerate() {
        let offset = index * ENTRY_SIZE;
        request.payload[offset..offset + 4].copy_from_slice(&fd.to_le_bytes());
        request.payload[offset + 4..offset + 6].copy_from_slice(&(events as i16).to_le_bytes());
        request.payload[offset + 6..offset + 8].copy_from_slice(&0_i16.to_le_bytes());
        request.payload[offset + 8..offset + 16].copy_from_slice(&remote_id.to_le_bytes());
    }
    let response = call_vfs_ipc_request_with_timeout(
        &request,
        waitset_provider_query_timeout_ms(deadline_at),
    )?;
    ensure_vfs_status(&response)?;
    if response.payload_len as usize != queries.len() * ENTRY_SIZE {
        return Err(LINUX_EINVAL);
    }
    let generation = response.aux.max(1);
    let mut revents = Vec::with_capacity(queries.len());
    for index in 0..queries.len() {
        let offset = index * ENTRY_SIZE;
        let value = i16::from_le_bytes(
            response.payload[offset + 6..offset + 8]
                .try_into()
                .map_err(|_| LINUX_EINVAL)?,
        );
        revents.push(u32::from(value as u16));
    }
    Ok((revents, generation))
}

fn poll_ready_bits(requested: u32) -> u32 {
    requested
        & (linux_abi::POLLIN as u32
            | linux_abi::POLLPRI as u32
            | linux_abi::POLLOUT as u32
            | linux_abi::POLLERR as u32
            | linux_abi::POLLHUP as u32
            | linux_abi::POLLRDHUP as u32)
}

fn console_ready_events(
    stream: multitask::ConsoleStreamKind,
    live: bool,
    input_ready: bool,
    requested: u32,
) -> u32 {
    if !live {
        return linux_abi::POLLHUP as u32;
    }
    match stream {
        multitask::ConsoleStreamKind::Input if input_ready => requested & linux_abi::POLLIN as u32,
        multitask::ConsoleStreamKind::Output | multitask::ConsoleStreamKind::Error => {
            requested & linux_abi::POLLOUT as u32
        }
        _ => 0,
    }
}

fn read_wait_timespec(timeout_ptr: u64) -> LinuxResult<Option<LinuxTimespecWire>> {
    let timespec = read_user_optional_struct::<LinuxTimespecWire>(timeout_ptr)?;
    if let Some(ts) = timespec {
        process_time::validate_relative_sleep_timespec_locally(ts)?;
    }
    Ok(timespec)
}

fn relative_timespec_nanos(ts: LinuxTimespecWire) -> u128 {
    (ts.tv_sec as u128) * 1_000_000_000 + (ts.tv_nsec as u128)
}

fn read_wait_deadline(timeout_ptr: u64) -> LinuxResult<(bool, Option<Deadline>)> {
    let nanos = read_wait_timespec(timeout_ptr)?.map(relative_timespec_nanos);
    Ok((nanos == Some(0), nanos.map(deadline_from_nanos)))
}

fn wait_timeout_remaining(immediate: bool, deadline_at: Option<Deadline>) -> Option<u64> {
    if immediate { None } else { deadline_at.map(Deadline::remaining_nanos) }
}

fn copy_wait_timespec_timeout(ptr: u64, deadline_at: Option<Deadline>) {
    if let Some(ns) = deadline_at.map(Deadline::remaining_nanos) {
        let remaining = LinuxTimespecWire {
            tv_sec: (ns / 1_000_000_000) as i64,
            tv_nsec: (ns % 1_000_000_000) as i64,
        };
        // This is optional raw ABI writeback, not the required result buffer.
        let _ = write_user_bytes(ptr, as_bytes(&remaining));
    }
}

fn parse_select_timeout(timeout_ptr: u64) -> LinuxResult<(bool, Option<Deadline>)> {
    let Some(tv) = read_user_optional_struct::<linux_abi::LinuxTimeval>(timeout_ptr)? else {
        return Ok((false, None));
    };
    if tv.tv_sec < 0 || tv.tv_usec < 0 {
        return Err(LINUX_EINVAL);
    }
    let total_nanos = (tv.tv_sec as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add((tv.tv_usec as u128).saturating_mul(1_000));
    if total_nanos == 0 {
        Ok((true, Some(Deadline::now())))
    } else {
        Ok((false, Some(deadline_from_nanos(total_nanos))))
    }
}

fn remaining_timeval_from_nanos(remaining_nanos: u64) -> linux_abi::LinuxTimeval {
    let remaining_usec = u128::from(remaining_nanos) / 1_000;
    match i64::try_from(remaining_usec / 1_000_000) {
        Ok(tv_sec) => linux_abi::LinuxTimeval {
            tv_sec,
            tv_usec: (remaining_usec % 1_000_000) as i64,
        },
        Err(_) => linux_abi::LinuxTimeval {
            tv_sec: i64::MAX,
            tv_usec: 999_999,
        },
    }
}

pub fn syscall_linux_ppoll(
    frame: &mut SyscallFrame,
    fds_ptr: u64,
    nfds: u64,
    timeout_ptr: u64,
    sigmask_ptr: u64,
    sigset_size: u64,
) -> u64 {
    let (immediate, deadline_at) = match read_wait_deadline(timeout_ptr) {
        Ok(timeout) => timeout,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    wait_under_signal_mask(frame, sigmask_ptr, sigset_size, || {
        let result = poll_fds_timeout(fds_ptr, nfds, immediate, deadline_at);
        copy_wait_timespec_timeout(timeout_ptr, if immediate { None } else { deadline_at });
        result
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SelectRequestEntry {
    fd: i32,
    events: u32,
    in_read: bool,
    in_write: bool,
    in_except: bool,
}

/// Linux `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub fn syscall_linux_select(
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    timeout_ptr: u64,
) -> u64 {
    linux_result((|| {
        let (immediate, deadline_at) = parse_select_timeout(timeout_ptr)?;
        let result = execute_select(
            nfds,
            readfds_ptr,
            writefds_ptr,
            exceptfds_ptr,
            immediate,
            deadline_at,
        );
        if let Some(ns) = wait_timeout_remaining(immediate, deadline_at) {
            let _ = write_user_struct(timeout_ptr, &remaining_timeval_from_nanos(ns));
        }
        result
    })())
}

/// Linux `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask_arg)`.
pub fn syscall_linux_pselect6(
    frame: &mut SyscallFrame,
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    timeout_ptr: u64,
    sigmask_arg_ptr: u64,
) -> u64 {
    let prepared = (|| {
        let (immediate, deadline_at) = read_wait_deadline(timeout_ptr)?;
        let [ss_ptr, ss_len] =
            read_user_optional_struct::<[u64; 2]>(sigmask_arg_ptr)?.unwrap_or([0, 0]);
        Ok::<_, i64>((immediate, deadline_at, ss_ptr, ss_len))
    })();
    let (immediate, deadline_at, ss_ptr, ss_len) = match prepared {
        Ok(prepared) => prepared,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    wait_under_signal_mask(frame, ss_ptr, ss_len, || {
        let result = execute_select(
            nfds,
            readfds_ptr,
            writefds_ptr,
            exceptfds_ptr,
            immediate,
            deadline_at,
        );
        copy_wait_timespec_timeout(timeout_ptr, if immediate { None } else { deadline_at });
        result
    })
}

fn execute_select(
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    immediate: bool,
    deadline_at: Option<Deadline>,
) -> LinuxResult<u64> {
    let nfds_i64 = nfds as i64;
    if nfds_i64 < 0 || nfds_i64 as usize > SELECT_MAX_FDS {
        return Err(LINUX_EINVAL);
    }
    let nfds = nfds_i64 as usize;
    let word_count = nfds.div_ceil(64);
    let read_words = read_select_fd_set(readfds_ptr, word_count)?;
    let write_words = read_select_fd_set(writefds_ptr, word_count)?;
    let except_words = read_select_fd_set(exceptfds_ptr, word_count)?;

    let requests = decode_select_queries(nfds, &read_words, &write_words, &except_words);
    if requests.len() > MAX_POLL_FDS {
        return Err(LINUX_EINVAL);
    }
    for req in &requests {
        if current_kernel_handle(req.fd as u64).is_none() {
            return Err(LINUX_EBADF);
        }
    }

    let mut scan = PollScan::default();
    scan.reserve_entries(requests.len())?;
    let mut last_revents = vec![0_u32; requests.len()];
    wait_until_poll_ready(immediate, deadline_at, || {
        collect_select_readiness(&requests, deadline_at, !immediate, &mut last_revents, &mut scan)
    })?;

    let (ready_bits, out_read, out_write, out_except) = encode_select_results(
        &requests,
        &last_revents,
        word_count,
        readfds_ptr != 0,
        writefds_ptr != 0,
        exceptfds_ptr != 0,
    );
    write_select_fd_set(readfds_ptr, &out_read)?;
    write_select_fd_set(writefds_ptr, &out_write)?;
    write_select_fd_set(exceptfds_ptr, &out_except)?;
    Ok(ready_bits as u64)
}

fn read_select_fd_set(ptr: u64, word_count: usize) -> Result<Vec<u64>, i64> {
    if ptr == 0 || word_count == 0 {
        return Ok(Vec::new());
    }
    let byte_len = word_count
        .checked_mul(size_of::<u64>())
        .ok_or(LINUX_EINVAL)?;
    let mut raw = vec![0_u8; byte_len];
    read_user_bytes(ptr, &mut raw)?;
    Ok(raw
        .chunks_exact(8)
        .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
        .collect())
}

fn write_select_fd_set(ptr: u64, words: &[u64]) -> Result<(), i64> {
    if ptr == 0 || words.is_empty() {
        return Ok(());
    }
    let mut raw = Vec::with_capacity(words.len() * 8);
    for word in words {
        raw.extend_from_slice(&word.to_le_bytes());
    }
    write_user_bytes(ptr, &raw)
}

fn decode_select_queries(
    nfds: usize,
    read_words: &[u64],
    write_words: &[u64],
    except_words: &[u64],
) -> Vec<SelectRequestEntry> {
    let mut requests = Vec::new();
    for fd in 0..nfds {
        let word_idx = fd / 64;
        let bit = 1_u64 << (fd % 64);
        let in_read = read_words.get(word_idx).is_some_and(|w| w & bit != 0);
        let in_write = write_words.get(word_idx).is_some_and(|w| w & bit != 0);
        let in_except = except_words.get(word_idx).is_some_and(|w| w & bit != 0);
        if !in_read && !in_write && !in_except {
            continue;
        }
        let mut events = 0_u32;
        if in_read {
            events |= SELECT_POLLIN_EVENTS;
        }
        if in_write {
            events |= SELECT_POLLOUT_EVENTS;
        }
        if in_except {
            events |= SELECT_POLLEX_EVENTS;
        }
        requests.push(SelectRequestEntry {
            fd: fd as i32,
            events,
            in_read,
            in_write,
            in_except,
        });
    }
    requests
}

fn select_matched_bit_count(req: SelectRequestEntry, revents: u32) -> usize {
    let mut bits = 0usize;
    if req.in_read && (revents & SELECT_POLLIN_EVENTS) != 0 {
        bits += 1;
    }
    if req.in_write && (revents & SELECT_POLLOUT_EVENTS) != 0 {
        bits += 1;
    }
    if req.in_except && (revents & SELECT_POLLEX_EVENTS) != 0 {
        bits += 1;
    }
    bits
}

fn encode_select_results(
    requests: &[SelectRequestEntry],
    revents: &[u32],
    word_count: usize,
    has_read: bool,
    has_write: bool,
    has_except: bool,
) -> (usize, Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut out_read = if has_read { vec![0_u64; word_count] } else { Vec::new() };
    let mut out_write = if has_write { vec![0_u64; word_count] } else { Vec::new() };
    let mut out_except = if has_except { vec![0_u64; word_count] } else { Vec::new() };
    let mut ready_bits = 0usize;
    for (req, &rev) in requests.iter().zip(revents.iter()) {
        let fd = req.fd as usize;
        let word_idx = fd / 64;
        let bit = 1_u64 << (fd % 64);
        if has_read && req.in_read && (rev & SELECT_POLLIN_EVENTS) != 0 {
            out_read[word_idx] |= bit;
            ready_bits += 1;
        }
        if has_write && req.in_write && (rev & SELECT_POLLOUT_EVENTS) != 0 {
            out_write[word_idx] |= bit;
            ready_bits += 1;
        }
        if has_except && req.in_except && (rev & SELECT_POLLEX_EVENTS) != 0 {
            out_except[word_idx] |= bit;
            ready_bits += 1;
        }
    }
    (ready_bits, out_read, out_write, out_except)
}

fn collect_select_readiness(
    requests: &[SelectRequestEntry],
    deadline_at: Option<Deadline>,
    can_wait: bool,
    last_revents: &mut [u32],
    scan: &mut PollScan,
) -> Result<PollReadinessState, i64> {
    let mut state = PollReadinessState {
        ready: 0,
        provider_timed_out: false,
        observations: can_wait.then(|| WaitObservations::new(requests.len().min(WAITSET_MAX_INTERESTS))),
        console: ConsoleReadinessScan::default(),
    };
    scan.clear();
    for req in requests {
        let rev = scan.push(req.fd, req.events, deadline_at, &mut state)?;
        if rev & (linux_abi::POLLNVAL as u32) != 0 {
            return Err(LINUX_EBADF);
        }
    }
    scan.resolve(deadline_at, &mut state)?;
    for ((req, entry), out_rev) in requests.iter().zip(&scan.entries).zip(last_revents.iter_mut()) {
        if entry.revents & (linux_abi::POLLNVAL as u32) != 0 {
            return Err(LINUX_EBADF);
        }
        *out_rev = entry.revents;
        state.ready += select_matched_bit_count(*req, entry.revents) as u64;
    }
    Ok(state)
}

pub fn syscall_linux_epoll_pwait(
    frame: &mut SyscallFrame,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i64,
    sigmask_ptr: u64,
    sigset_size: u64,
) -> u64 {
    wait_under_signal_mask(frame, sigmask_ptr, sigset_size, || {
        let deadline = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
        epoll_wait_until(epfd, events_ptr, maxevents, timeout_ms == 0, deadline)
    })
}

/// `epoll_pwait2`: `epoll_pwait` with a `timespec` timeout (`NULL` blocks).
/// Keep the same absolute nanosecond deadline across every scan and park.
pub fn syscall_linux_epoll_pwait2(
    frame: &mut SyscallFrame,
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ptr: u64,
    sigmask_ptr: u64,
    sigset_size: u64,
) -> u64 {
    let (immediate, deadline) = match read_wait_deadline(timeout_ptr) {
        Ok(timeout) => timeout,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    wait_under_signal_mask(frame, sigmask_ptr, sigset_size, || {
        epoll_wait_until(epfd, events_ptr, maxevents, immediate, deadline)
    })
}

/// Runs `wait` as Linux's `ppoll`/`pselect6`/`epoll_pwait*` do: the temporary
/// mask replaces the thread's mask for the wait only, in procd's policy copy
/// as well as the ring0 one (procd selects the deliverable signal from its own
/// mask, so changing only the ring0 copy would never wake the wait for a
/// signal the temporary mask unblocks). A wait that ends with `EINTR` delivers
/// its signal while the temporary mask is still in force and saves the
/// original mask in the signal frame, so the handler's return restores it;
/// every other outcome restores the original mask first.
fn wait_under_signal_mask(
    frame: &mut SyscallFrame,
    sigmask_ptr: u64,
    sigset_size: u64,
    wait: impl FnOnce() -> LinuxResult<u64>,
) -> u64 {
    let original = match arm_wait_signal_mask(sigmask_ptr, sigset_size) {
        Ok(original) => original,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    let result = linux_result(wait());
    super::super::process_termination::retire_if_current_process_exiting();
    let Some(original) = original else {
        return complete_syscall_with_signals(frame, result, None).0;
    };
    if result != linux_errno(LINUX_EINTR) {
        restore_wait_signal_mask(original, false);
        return complete_syscall_with_signals(frame, result, None).0;
    }
    let (returned, delivered) = complete_syscall_with_signals(frame, result, Some(original));
    restore_wait_signal_mask(original, delivered);
    returned
}

/// Installs the temporary mask; returns the mask to restore, or `None` when
/// the caller passed no mask.
fn arm_wait_signal_mask(sigmask_ptr: u64, sigset_size: u64) -> LinuxResult<Option<u64>> {
    if sigmask_ptr == 0 {
        return Ok(None);
    }
    if sigset_size != size_of::<u64>() as u64 {
        return Err(LINUX_EINVAL);
    }
    let requested = sanitize_wait_signal_mask(read_user_struct::<u64>(sigmask_ptr)?);
    process_time::swap_signal_mask(requested).map(Some)
}

fn restore_wait_signal_mask(original: u64, handler_installed: bool) {
    process_time::restore_signal_mask_after_wait(original, handler_installed);
}

fn sanitize_wait_signal_mask(mask: u64) -> u64 {
    let unblockable = (1_u64 << (linux_abi::SIGKILL - 1)) | (1_u64 << (linux_abi::SIGSTOP - 1));
    mask & !unblockable
}

fn epoll_error_to_linux_errno(err: multitask::EpollError) -> i64 {
    match err {
        multitask::EpollError::Busy => LINUX_EBUSY,
        multitask::EpollError::Capacity => LINUX_ENOSPC,
        multitask::EpollError::Exists => LINUX_EEXIST,
        multitask::EpollError::InvalidArgument => LINUX_EINVAL,
        multitask::EpollError::NotFound => LINUX_ENOENT,
    }
}

pub fn syscall_linux_epoll_create1(flags: u64) -> u64 {
    linux_result((|| {
        if flags & !linux_abi::EPOLL_CLOEXEC != 0 {
            return Err(LINUX_EINVAL);
        }
        let epoll = multitask::EpollHandle::create(multitask::current_user_job_charge_group()).map_err(|err| match err {
            multitask::EpollError::Capacity => LINUX_EMFILE,
            other => epoll_error_to_linux_errno(other),
        })?;
        let epoll_token = epoll.token_id();
        let fd_flags = if flags & linux_abi::EPOLL_CLOEXEC != 0 {
            multitask::FD_CLOEXEC
        } else {
            0
        };
        let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state
                .handles_mut()
                .install_entry(multitask::HandleEntry::new(
                    multitask::KernelHandle::Epoll(epoll),
                    fd_flags,
                    linux_abi::O_RDONLY,
                ))
        });
        match installed {
            Some(Some(fd)) => Ok(fd),
            Some(None) => {
                retire_kernel_epoll(epoll_token);
                Err(LINUX_EMFILE)
            }
            None => {
                retire_kernel_epoll(epoll_token);
                Err(LINUX_ENOSYS)
            }
        }
    })())
}

pub fn syscall_linux_epoll_ctl(epfd: u64, op: u64, fd: u64, event_ptr: u64) -> u64 {
    linux_unit_result((|| {
        if epfd == fd {
            return Err(LINUX_EINVAL);
        }
        let epoll = epoll_handle_or_errno(epfd)?;

        if !matches!(
            op,
            linux_abi::EPOLL_CTL_ADD | linux_abi::EPOLL_CTL_MOD | linux_abi::EPOLL_CTL_DEL
        ) {
            return Err(LINUX_EINVAL);
        }
        let target = epoll_interest_target(fd)?;
        let provider_epoch = if epoll_ctl_requires_live_provider_epoch(op) {
            waitset_provider_epoch(target.provider)?
        } else {
            // DEL is keyed only by target fd plus open-description identity. Keep
            // the record structurally valid without making cleanup depend on a live
            // provider or its replacement epoch.
            1
        };

        let (events, data) = match op {
            linux_abi::EPOLL_CTL_ADD | linux_abi::EPOLL_CTL_MOD => {
                if event_ptr == 0 {
                    return Err(LINUX_EINVAL);
                }
                let (events, data) =
                    read_linux_epoll_event(event_ptr).map_err(user_pointer_error_to_linux_errno)?;
                // Linux: EPOLLEXCLUSIVE is ADD-only and combines only with the
                // bits that make a wake-one hint meaningful. An interest added
                // that way is later immutable (the kernel registry rejects MOD too).
                if events & linux_abi::EPOLLEXCLUSIVE != 0
                    && (op == linux_abi::EPOLL_CTL_MOD
                        || events & !linux_abi::EPOLLEXCLUSIVE_OK_BITS != 0)
                {
                    return Err(LINUX_EINVAL);
                }
                // EPOLLWAKEUP needs CAP_BLOCK_SUSPEND; RustOS has no suspend
                // blockers, so it is dropped exactly as for an unprivileged caller.
                (events & !linux_abi::EPOLLWAKEUP, data)
            }
            linux_abi::EPOLL_CTL_DEL => (0, 0),
            _ => unreachable!(),
        };

        let record = multitask::EpollInterestRecord {
            key: multitask::EpollInterestKey {
                target_fd: fd,
                provider: target.provider,
                object_id: target.object_id,
            },
            provider_epoch,
            events,
            data,
        };

        let guard = if epoll_ctl_requires_live_provider_epoch(op) {
            Some(acquire_epoll_target_guard(&target.handle)?)
        } else {
            None
        };
        let notified = op != linux_abi::EPOLL_CTL_DEL
            && local_read_notification_interest(&target.handle, events);
        let result = multitask::epoll_ctl_with_notifications(epoll.token_id(), op, record, notified);
        if result.is_ok() && op != linux_abi::EPOLL_CTL_DEL {
            super::local_fd::note_epoll_registered(&target.handle);
        }
        if let Ok(new_gen) = result {
            super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(
                epoll.token_id(),
                new_gen,
            );
        }
        if let Some(guard) = guard {
            release_epoll_target_guard(guard);
        }
        result.map(|_| ()).map_err(epoll_error_to_linux_errno)
    })())
}

/// Linux reports a descriptor that is not open as EBADF and one that is open
/// but not an epoll instance as EINVAL; runtimes branch on the difference.
fn epoll_handle_or_errno(epfd: u64) -> Result<multitask::EpollHandle, i64> {
    if let Some(epoll) = current_epoll_handle(epfd) {
        return Ok(epoll);
    }
    let open = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get(epfd).is_some()
    })
    .unwrap_or(false);
    Err(if open { LINUX_EINVAL } else { LINUX_EBADF })
}

/// Whether an `epoll_wait` error belongs to a live process (and should be
/// recorded and returned to userspace) rather than an exiting sibling racing
/// process teardown.
fn should_report_epoll_wait_failure(process_exiting: bool) -> bool {
    !process_exiting
}

/// Names which `epoll_wait` exit produced an error: the same errno comes from
/// several scan, registration and block-commit sites.
fn epoll_wait_failed(site: u64, errno: i64) -> i64 {
    if !should_report_epoll_wait_failure(super::super::process_termination::current_process_is_exiting()) {
        super::super::process_termination::retire_exiting_sibling_thread();
    }
    debug::record_milestone(debug::LogCategory::Compat, "epoll-wait-failed", site, errno.unsigned_abs());
    errno
}

fn parse_epoll_maxevents(maxevents: u64) -> LinuxResult<usize> {
    // `maxevents` is a C `int`; the register's upper half is not ABI.
    let Ok(maxevents) = usize::try_from(maxevents as u32 as i32) else {
        return Err(LINUX_EINVAL);
    };
    // Linux's EP_MAX_EVENTS bound. Larger-than-interest-table counts are legal
    // (libuv passes 1024) and are served in full by clamping: one wait can
    // never report more than the table's interests.
    if maxevents == 0 || maxevents > i32::MAX as usize / EPOLL_EVENT_SIZE {
        return Err(LINUX_EINVAL);
    }
    Ok(maxevents.min(MAX_POLL_FDS))
}

pub fn syscall_linux_epoll_wait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: i64,
) -> u64 {
    let deadline = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
    linux_result(epoll_wait_until(epfd, events_ptr, maxevents, timeout_ms == 0, deadline))
}

fn epoll_wait_until(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    immediate: bool,
    deadline_at: Option<Deadline>,
) -> LinuxResult<u64> {
    let maxevents = parse_epoll_maxevents(maxevents)?;
    validate_user_write(events_ptr, maxevents * EPOLL_EVENT_SIZE)?;
    let epoll = epoll_handle_or_errno(epfd)?;
    if immediate && let Some(result) = try_epoll_ready_now(epoll.token_id(), events_ptr, maxevents)?
    {
        return Ok(result);
    }
    loop {
        let signal_epoch_before = super::super::broker_ops::waitset_broker_ops::signal_epoch();
        let inotify_epoch_before = super::super::kernel_vfs::inotify::event_epoch();
        let first = match collect_epoll_readiness(
            epoll.token_id(),
            maxevents,
            deadline_at,
            EpollScanMode::Consume,
            immediate,
        ) {
            Ok(state) => state,
            Err(LINUX_ETIMEDOUT) if deadline_at.is_some_and(|deadline| deadline.reached()) => {
                return Ok(0);
            }
            Err(LINUX_ETIMEDOUT) => {
                if current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::cond_resched();
                continue;
            }
            Err(errno) if transient_waitset_scan_error(errno) => {
                multitask::cond_resched();
                continue;
            }
            Err(errno) => return Err(epoll_wait_failed(1, errno)),
        };
        if !first.ready.is_empty() {
            return write_epoll_ready_events(events_ptr, &first.ready);
        }
        if immediate || deadline_at.is_some_and(|deadline| deadline.reached()) {
            return Ok(0);
        }
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }

        let task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        let process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let arm = super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
            task_id,
            process_id,
            &first.observations,
        )
        .map_err(|errno| epoll_wait_failed(2, errno))?;
        let inotify_waiters = if super::super::kernel_vfs::inotify::has_instances() {
            let vfsd_epoch = waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0);
            super::super::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
                task_id,
                vfsd_epoch,
                first
                    .observations
                    .iter()
                    .filter(|obs| obs.provider == WAITSET_PROVIDER_VFSD)
                    .map(|obs| obs.object_id),
            )
        } else {
            super::super::kernel_vfs::inotify::WaiterGuard::empty()
        };

        // If no waitset signal, tmpfs inotify event, or provider revocation
        // occurred between the epoch samples before `first` and the `SeqCst`
        // fence closing registration, the second readiness scan cannot
        // observe a newly ready object and can be skipped without losing wakeups.
        let armed_observations = if super::super::broker_ops::waitset_broker_ops::signal_epoch()
            == signal_epoch_before
            && super::super::kernel_vfs::inotify::event_epoch() == inotify_epoch_before
        {
            if deadline_at.is_some_and(|deadline| deadline.reached()) {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                continue;
            }
            first.observations
        } else {
            let second = match collect_epoll_readiness(
                epoll.token_id(),
                maxevents,
                deadline_at,
                EpollScanMode::Consume,
                false,
            ) {
                Ok(state) => state,
                Err(LINUX_ETIMEDOUT) if deadline_at.is_some_and(|deadline| deadline.reached()) => {
                    super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    return Ok(0);
                }
                Err(LINUX_ETIMEDOUT) => {
                    super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    if current_wait_interrupted() {
                        return Err(LINUX_EINTR);
                    }
                    multitask::cond_resched();
                    continue;
                }
                Err(errno) if transient_waitset_scan_error(errno) => {
                    super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    multitask::cond_resched();
                    continue;
                }
                Err(errno) => {
                    super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                    return Err(epoll_wait_failed(3, errno));
                }
            };
            if !second.ready.is_empty()
                || second.observations != first.observations
                || deadline_at.is_some_and(|deadline| deadline.reached())
            {
                super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                if !second.ready.is_empty() {
                    return write_epoll_ready_events(events_ptr, &second.ready);
                }
                continue;
            }
            second.observations
        };
        if !multitask::arm_block_current_task() {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            // A prior typed reply wake from the readiness scan can still own
            // this slot's pending wake phase on another CPU; yield and rescan
            // rather than turning a transient cross-CPU phase into EINVAL.
            if multitask::current_task_id() != Some(task_id) {
                return Err(epoll_wait_failed(4, LINUX_EINVAL));
            }
            multitask::cond_resched();
            continue;
        }
        if !waitset_arm_is_live(arm) || !inotify_waiters.still_matches() {
            drop(inotify_waiters);
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if has_unmasked_pending_signal() {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        if let Some(deadline) = effective_sleep_deadline(deadline_at, &armed_observations)
            && !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline)
        {
            super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                acknowledge_epoll_wait_block(task_id);
                return Err(epoll_wait_failed(5, LINUX_EINVAL));
            }
        }
        acknowledge_epoll_wait_block(task_id);
        super::super::process_termination::retire_if_current_process_exiting();
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}

#[derive(Debug)]
struct EpollReadinessState {
    ready: Vec<(u32, u64)>,
    observations: Vec<ProviderObservation>,
}

fn epoll_ctl_requires_live_provider_epoch(op: u64) -> bool {
    op != linux_abi::EPOLL_CTL_DEL
}

struct EpollInterestTarget {
    provider: u16,
    object_id: u64,
    handle: multitask::KernelHandle,
}

enum EpollTargetGuard {
    Service(ServiceHandleRef),
    Console(multitask::ConsoleHandle),
}

fn epoll_interest_target(fd: u64) -> Result<EpollInterestTarget, i64> {
    let entry = multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.handles().get_entry(fd).cloned()
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    let handle = entry.handle().clone();
    let (provider, object_id) = match &handle {
        multitask::KernelHandle::InetSocket(socket) => (WAITSET_PROVIDER_NETD, socket.token_id()),
        multitask::KernelHandle::Device(device)
            if entry.rights().allows_read()
                && device.device_id() == kernel_object::api::device::DeviceId::Input =>
        {
            let access = match device.access_kind() {
                kernel_object::api::device::DeviceAccessKind::Native => INPUTD_ACCESS_NATIVE,
                kernel_object::api::device::DeviceAccessKind::Evdev => INPUTD_ACCESS_EVDEV,
            };
            if super::super::broker_ops::waitset_broker_ops::input_open_description_access(
                device.token_id(),
            ) != Some(access)
            {
                return Err(LINUX_EBADF);
            }
            (WAITSET_PROVIDER_INPUTD, device.token_id())
        }
        multitask::KernelHandle::Console(console) if !current_console_session_is_system() => {
            (WAITSET_PROVIDER_SESSIOND, console.token_id())
        }
        multitask::KernelHandle::RemoteVfs(remote)
            if remote.kind() == multitask::RemoteVfsHandleKind::Inotify =>
        {
            (WAITSET_PROVIDER_VFSD, remote.remote_id())
        }
        multitask::KernelHandle::Pipe(_)
        | multitask::KernelHandle::EventFd(_)
        | multitask::KernelHandle::TimerFd(_)
        | multitask::KernelHandle::SyncFile(_)
        | multitask::KernelHandle::UnixSocket(_) => (
            WAITSET_PROVIDER_KERNEL,
            super::local_fd::waitset_object(&handle).ok_or(LINUX_EBADF)?,
        ),
        _ => return Err(LINUX_EPERM),
    };
    Ok(EpollInterestTarget {
        provider,
        object_id,
        handle,
    })
}

fn acquire_epoll_target_guard(handle: &multitask::KernelHandle) -> Result<EpollTargetGuard, i64> {
    if let Some(handle_ref) = service_handle_ref_for_handle(handle) {
        acquire_service_handle_ref(&handle_ref)?;
        return Ok(EpollTargetGuard::Service(handle_ref));
    }
    if let multitask::KernelHandle::Console(console) = handle {
        if console.try_acquire_descriptor_reference() {
            return Ok(EpollTargetGuard::Console(console.clone()));
        }
        return Err(LINUX_EBADF);
    }
    Err(LINUX_EPERM)
}

fn release_epoll_target_guard(guard: EpollTargetGuard) {
    match guard {
        EpollTargetGuard::Service(handle_ref) => {
            release_service_handle_refs_bounded(&[handle_ref]);
        }
        EpollTargetGuard::Console(console) => {
            if console.release_descriptor_reference() {
                purge_kernel_epoll_object(WAITSET_PROVIDER_SESSIOND, console.token_id());
            }
        }
    }
}

fn waitset_provider_epoch(provider: u16) -> Result<u64, i64> {
    let service_id = match provider {
        WAITSET_PROVIDER_VFSD => IPC_SERVICE_VFSD,
        WAITSET_PROVIDER_NETD => IPC_SERVICE_NETD,
        WAITSET_PROVIDER_INPUTD => IPC_SERVICE_INPUTD,
        WAITSET_PROVIDER_SESSIOND => IPC_SERVICE_SESSIOND,
        // Ring0 is its own provider: there is no service endpoint to restart,
        // so the epoch is constant.
        WAITSET_PROVIDER_KERNEL => return Ok(1),
        _ => return Err(LINUX_EINVAL),
    };
    ipc_ops::service_endpoint_epoch(service_id).ok_or(LINUX_ENOSYS)
}

/// Whether a scan consumes edge-triggered and one-shot reports.
///
/// `epoll_wait` consumes: the events it returns are claimed in vfsd first, so
/// two waiters on one epoll object never both receive the same edge or the same
/// one-shot report. Nested readiness (`poll`/`epoll` on an epoll fd) only
/// peeks; it has to answer "would `epoll_wait` return something" without
/// stealing the report from the real waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EpollScanMode {
    Consume,
    Peek,
}

/// One interest whose provider reported readiness the application asked for.
struct EpollCandidate {
    events: u32,
    data: u64,
    claim: WaitSetClaimWire,
    /// Edge-triggered or one-shot: the report must be claimed in vfsd.
    gated: bool,
}

enum InterestScan {
    Skip,
    Netd,
    TimedOut,
    Ready { revents: u32, generation: u64 },
}

/// Provider-level event bits that satisfy the Linux event mask `events`.
fn epoll_provider_events(events: u32) -> u32 {
    let mut provider = events & (linux_abi::EPOLLPRI | linux_abi::EPOLLRDHUP);
    if events & (linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM) != 0 {
        provider |= linux_abi::EPOLLIN;
    }
    if events & (linux_abi::EPOLLOUT | linux_abi::EPOLLWRNORM) != 0 {
        provider |= linux_abi::EPOLLOUT;
    }
    provider
}

/// The stream ring carries a level and a wait-arm generation, not netd's
/// report generation for edge-triggered interests. Keep provider arbitration
/// for those interests, for one-shot claims and for urgent data.
fn epoll_can_read_stream_level(events: u32) -> bool {
    events & (linux_abi::EPOLLET | linux_abi::EPOLLONESHOT | linux_abi::EPOLLPRI
        | linux_abi::EPOLLRDHUP) == 0
}

/// The bits `epoll_wait` reports for provider readiness `provider_revents`
/// against the registered mask `requested`. `EPOLLERR` and `EPOLLHUP` are
/// always reported; the normal-data aliases appear only if they were asked for.
fn epoll_report_events(provider_revents: u32, requested: u32) -> u32 {
    let mut out = provider_revents
        & (linux_abi::EPOLLPRI | linux_abi::EPOLLRDHUP | linux_abi::EPOLLERR | linux_abi::EPOLLHUP)
        & (requested | linux_abi::EPOLLERR | linux_abi::EPOLLHUP);
    if provider_revents & linux_abi::EPOLLIN != 0 {
        out |= requested & (linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM);
    }
    if provider_revents & linux_abi::EPOLLOUT != 0 {
        out |= requested & (linux_abi::EPOLLOUT | linux_abi::EPOLLWRNORM);
    }
    out
}

/// Fail closed to the ordinary scan for any interest whose positive readiness
/// transitions are not covered by the local wake path. In particular write
/// readiness can change via socket options without a corresponding wake.
fn local_read_notification_interest(handle: &multitask::KernelHandle, events: u32) -> bool {
    const READ_BITS: u32 = linux_abi::EPOLLIN | linux_abi::EPOLLRDNORM;
    if events & READ_BITS == 0
        || events & !(READ_BITS | linux_abi::EPOLLERR | linux_abi::EPOLLHUP) != 0
    {
        return false;
    }
    match handle {
        multitask::KernelHandle::EventFd(_) => true,
        multitask::KernelHandle::UnixSocket(socket) => socket.has_epoll_read_notifications(),
        _ => false,
    }
}

fn probe_notified_readiness(probe: multitask::EpollReadyProbe) -> u32 {
    let provider_events = kernel_ps::api::local_fd_readiness_of(probe.record.key.object_id)
        .map_or(linux_abi::EPOLLERR | linux_abi::EPOLLHUP, |level| level.events);
    epoll_report_events(provider_events, probe.record.events)
}

fn epoll_snapshot_errno(err: multitask::EpollError) -> i64 {
    if err == multitask::EpollError::NotFound {
        LINUX_EIO
    } else {
        epoll_error_to_linux_errno(err)
    }
}

/// For an immediate wait we need no waiter observations. A fully subscribed
/// set may consult only the reverse-wake candidates; the fast path does not
/// consume or expose ET, ONESHOT, nested-peek or provider state.
fn try_epoll_ready_now(
    token: u64,
    events_ptr: u64,
    maxevents: usize,
) -> LinuxResult<Option<u64>> {
    let Some(snapshot) = multitask::epoll_ready_snapshot(token)
        .map_err(epoll_snapshot_errno)?
    else {
        return Ok(None);
    };
    match snapshot.probes {
        multitask::EpollProbeBatch::Empty => Ok(Some(0)),
        multitask::EpollProbeBatch::One(probe) => {
            let events = probe_notified_readiness(probe);
            let negative = if events == 0 { core::slice::from_ref(&probe) } else { &[] };
            if !multitask::epoll_validate_ready_snapshot(token, snapshot.generation, negative)
                .map_err(epoll_snapshot_errno)?
            {
                return Ok(None);
            }
            if events == 0 {
                return Ok(Some(0));
            }
            write_epoll_ready_events(events_ptr, &[(events, probe.record.data)]).map(Some)
        }
        multitask::EpollProbeBatch::Many(mut probes) => {
            let mut ready = Vec::with_capacity(probes.len().min(maxevents));
            let mut negative = 0;
            for i in 0..probes.len() {
                let probe = probes[i];
                let events = probe_notified_readiness(probe);
                if events == 0 {
                    probes[negative] = probe;
                    negative += 1;
                } else {
                    ready.push((events, probe.record.data));
                    if ready.len() == maxevents { break; }
                }
            }
            if !multitask::epoll_validate_ready_snapshot(token, snapshot.generation, &probes[..negative])
                .map_err(epoll_snapshot_errno)?
            {
                return Ok(None);
            }
            write_epoll_ready_events(events_ptr, &ready).map(Some)
        }
    }
}

fn collect_epoll_readiness(
    epoll_token: u64,
    maxevents: usize,
    deadline_at: Option<Deadline>,
    mode: EpollScanMode,
    immediate: bool,
) -> Result<EpollReadinessState, i64> {
    let (snapshot_generation, entries) =
        multitask::epoll_snapshot(epoll_token, WAITSET_MAX_INTERESTS).map_err(epoll_snapshot_errno)?;

    // Timeout zero cannot arm any waiter. Avoid allocating, sorting or
    // publishing observations even on the fallback provider scan.
    let mut observations = (!immediate).then(|| {
        let mut observations = WaitObservations::new(entries.len() + 1);
        observations.push(ProviderObservation {
            provider: WAITSET_PROVIDER_KERNEL,
            object_id: epoll_token,
            generation: snapshot_generation,
        });
        observations
    });
    let mut observe = |observation| {
        if let Some(observations) = &mut observations {
            observations.push(observation);
        }
    };
    let revoke_events = linux_abi::EPOLLERR | linux_abi::EPOLLHUP;
    let mut scans = Vec::with_capacity(entries.len());
    let mut console = ConsoleReadinessScan::default();
    let mut netd_slots = Vec::new();
    let mut netd_queries = Vec::new();
    let mut vfs_keyed_slots = Vec::new();
    let mut vfs_keyed_queries = Vec::new();
    for (index, (record, report)) in entries.iter().enumerate() {
        if report.disabled {
            // A reported one-shot stays silent until EPOLL_CTL_MOD re-arms it,
            // and that mutation advances the epoll object's own generation.
            scans.push(InterestScan::Skip);
            continue;
        }
        // A provider restart advances its endpoint epoch. Report the interest
        // as ERR|HUP once for an edge-triggered consumer. A provider epoch
        // cannot be compared to a readiness generation; reserve a terminal
        // report newer than any live report until EPOLL_CTL_MOD rebinds it.
        let revoked = match waitset_provider_epoch(record.key.provider) {
            Ok(current_epoch) => current_epoch != record.provider_epoch,
            Err(errno) if provider_revoke_events(errno).is_some() => true,
            Err(errno) => return Err(errno),
        };
        if revoked {
            scans.push(InterestScan::Ready {
                revents: revoke_events,
                generation: u64::MAX,
            });
            continue;
        }
        let provider_events = epoll_provider_events(record.events);
        if record.key.provider == WAITSET_PROVIDER_NETD {
            let token = record.key.object_id;
            let level = if immediate && record.events & (linux_abi::EPOLLET | linux_abi::EPOLLONESHOT) == 0 {
                super::super::stream_tx::readiness::immediate_level(token, record.provider_epoch, provider_events)
            } else {
                None
            };
            if let Some((revents, generation)) = level {
                scans.push(InterestScan::Ready { revents, generation });
                continue; // No waiter will be armed with an immediate-only level.
            }
            if epoll_can_read_stream_level(record.events)
                && super::super::stream_tx::enabled()
                && let Some((revents, generation)) = super::super::stream_tx::epoll_ready_attached(
                    token, provider_events, record.provider_epoch,
                )
            {
                observe(ProviderObservation {
                    provider: WAITSET_PROVIDER_NETD,
                    object_id: token,
                    generation,
                });
                scans.push(InterestScan::Ready { revents, generation });
                continue;
            }
            netd_slots.push(index);
            netd_queries.push((record.key.object_id, provider_events));
            scans.push(InterestScan::Netd);
            continue;
        }
        if record.key.provider == WAITSET_PROVIDER_VFSD {
            vfs_keyed_slots.push(index);
            vfs_keyed_queries.push((
                record.key.target_fd as i32,
                provider_events,
                record.key.object_id,
            ));
            scans.push(InterestScan::Netd);
            continue;
        }
        let queried = (|| -> Result<(u32, u64), i64> {
            Ok(match record.key.provider {
                WAITSET_PROVIDER_INPUTD => {
                    let access =
                        super::super::broker_ops::waitset_broker_ops::input_open_description_access(
                            record.key.object_id,
                        )
                        .ok_or(LINUX_EBADF)?;
                    let (is_ready, generation) =
                        input_readiness_for_access(access, Some(record.provider_epoch))?;
                    observe(ProviderObservation {
                        provider: WAITSET_PROVIDER_INPUTD,
                        object_id: waitset_input_object_id(access),
                        generation,
                    });
                    let revents = if is_ready {
                        provider_events & (linux_abi::EPOLLIN | linux_abi::EPOLLPRI)
                    } else {
                        0
                    };
                    (revents, generation)
                }
                WAITSET_PROVIDER_SESSIOND => {
                    let stream = multitask::ConsoleHandle::stream_for_token(record.key.object_id)
                        .ok_or(LINUX_EBADF)?;
                    let session = multitask::current_console_session()
                        .ok_or(LINUX_EBADF)?
                        .raw();
                    let (is_ready, live, generation) =
                        console.sample(session, record.provider_epoch, deadline_at)?;
                    observe(ProviderObservation {
                        provider: WAITSET_PROVIDER_SESSIOND,
                        object_id: session,
                        generation,
                    });
                    (
                        console_ready_events(stream, live, is_ready, provider_events),
                        generation,
                    )
                }
                WAITSET_PROVIDER_KERNEL => match kernel_ps::api::local_fd_readiness_of(
                    record.key.object_id,
                ) {
                    Some(readiness) => {
                        observe(ProviderObservation {
                            provider: WAITSET_PROVIDER_KERNEL,
                            object_id: record.key.object_id,
                            generation: readiness.generation,
                        });
                        (readiness.events, readiness.edge_generation(provider_events))
                    }
                    // The object closed while an interest survived (a purge
                    // that has not landed yet): report it like a revoked
                    // provider so the waiter can drop the descriptor.
                    None => (revoke_events, 1),
                },
                _ => return Err(LINUX_EIO),
            })
        })();
        scans.push(match queried {
            Ok((revents, generation)) => InterestScan::Ready { revents, generation },
            Err(LINUX_ETIMEDOUT) => InterestScan::TimedOut,
            // A provider snapshot can observe retirement after the initial
            // epoch check. The old interest is still terminal.
            Err(LINUX_ENODEV) if matches!(record.key.provider, WAITSET_PROVIDER_INPUTD | WAITSET_PROVIDER_SESSIOND) => InterestScan::Ready {
                revents: revoke_events,
                generation: u64::MAX,
            },
            Err(errno) if provider_revoke_events(errno).is_some() => InterestScan::Ready {
                revents: revoke_events,
                generation: 1,
            },
            Err(errno) => {
                crate::debug::info!(
                    compat,
                    "epoll provider query failed: provider={} object={:#x} errno={}",
                    record.key.provider,
                    record.key.object_id,
                    errno
                );
                return Err(errno);
            }
        });
    }

    // Only interests not satisfied by an exact attached stream level need
    // netd. Batch those into a single exchange.
    if !netd_queries.is_empty() {
        match poll_netd_socket_batch(&netd_queries, waitset_provider_query_timeout_ms(deadline_at)) {
            Ok(outcomes) => {
                for (slot, ((token, _), outcome)) in
                    netd_slots.iter().zip(netd_queries.iter().zip(outcomes))
                {
                    scans[*slot] = match outcome {
                        Ok((revents, generation)) => {
                            observe(ProviderObservation {
                                provider: WAITSET_PROVIDER_NETD,
                                object_id: *token,
                                generation,
                            });
                            InterestScan::Ready { revents, generation }
                        }
                        Err(errno) if provider_revoke_events(errno).is_some() => {
                            InterestScan::Ready {
                                revents: revoke_events,
                                generation: 1,
                            }
                        }
                        Err(LINUX_ETIMEDOUT) => InterestScan::TimedOut,
                        Err(errno) => return Err(errno),
                    };
                }
            }
            Err(LINUX_ETIMEDOUT) => {
                for slot in &netd_slots {
                    scans[*slot] = InterestScan::TimedOut;
                }
            }
            Err(errno) if provider_revoke_events(errno).is_some() => {
                for slot in &netd_slots {
                    scans[*slot] = InterestScan::Ready {
                        revents: revoke_events,
                        generation: 1,
                    };
                }
            }
            Err(errno) => return Err(errno),
        }
    }

    if !vfs_keyed_queries.is_empty() {
        let vfsd_epoch = if super::super::kernel_vfs::inotify::has_instances() {
            waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0)
        } else {
            0
        };
        for (slot_chunk, query_chunk) in vfs_keyed_slots
            .chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX)
            .zip(vfs_keyed_queries.chunks(rustos_user_abi::syscall::VFS_POLL_KEYED_BATCH_MAX))
        {
            match poll_vfs_keyed_batch(query_chunk, deadline_at) {
                Ok((outcomes, generation)) => {
                    for ((slot, &(_, provider_events, remote_id)), revents) in
                        slot_chunk.iter().zip(query_chunk.iter()).zip(outcomes)
                    {
                        let (local_bytes, local_gen) = local_inotify_state(vfsd_epoch, remote_id);
                        let revents = if local_bytes > 0 {
                            revents | (provider_events & linux_abi::EPOLLIN)
                        } else {
                            revents
                        };
                        let combined_gen = combine_inotify_generation(generation, local_gen);
                        observe(ProviderObservation {
                            provider: WAITSET_PROVIDER_VFSD,
                            object_id: remote_id,
                            generation: combined_gen,
                        });
                        scans[*slot] = InterestScan::Ready {
                            revents,
                            generation: combined_gen,
                        };
                    }
                }
                Err(LINUX_ETIMEDOUT) => {
                    for (slot, &(_, provider_events, remote_id)) in
                        slot_chunk.iter().zip(query_chunk.iter())
                    {
                        let (local_bytes, local_gen) = local_inotify_state(vfsd_epoch, remote_id);
                        let local_bits = if local_bytes > 0 {
                            provider_events & linux_abi::EPOLLIN
                        } else {
                            0
                        };
                        if local_bits != 0 {
                            let combined_gen = combine_inotify_generation(1, local_gen);
                            observe(ProviderObservation {
                                provider: WAITSET_PROVIDER_VFSD,
                                object_id: remote_id,
                                generation: combined_gen,
                            });
                            scans[*slot] = InterestScan::Ready {
                                revents: local_bits,
                                generation: combined_gen,
                            };
                        } else {
                            scans[*slot] = InterestScan::TimedOut;
                        }
                    }
                }
                Err(errno) if provider_revoke_events(errno).is_some() => {
                    for slot in slot_chunk {
                        scans[*slot] = InterestScan::Ready {
                            revents: revoke_events,
                            generation: 1,
                        };
                    }
                }
                Err(errno) => return Err(errno),
            }
        }
    }

    let mut provider_timed_out = false;
    let mut candidates = Vec::new();
    for ((record, report), scan) in entries.iter().zip(scans) {
        let (revents, generation) = match scan {
            InterestScan::Skip | InterestScan::Netd => continue,
            InterestScan::TimedOut => {
                provider_timed_out = true;
                continue;
            }
            InterestScan::Ready { revents, generation } => (revents, generation),
        };
        let reported = epoll_report_events(revents, record.events);
        if reported == 0 {
            continue;
        }
        let edge = record.events & linux_abi::EPOLLET != 0;
        let oneshot = record.events & linux_abi::EPOLLONESHOT != 0;
        // An edge was already reported when no newer provider generation exists.
        if edge && generation <= report.edge_generation {
            continue;
        }
        candidates.push(EpollCandidate {
            events: reported,
            data: record.data,
            claim: WaitSetClaimWire {
                provider: record.key.provider,
                target_fd: record.key.target_fd,
                object_id: record.key.object_id,
                generation,
                ..WaitSetClaimWire::default()
            },
            gated: edge || oneshot,
        });
    }

    let ready = select_epoll_events(epoll_token, snapshot_generation, &candidates, maxevents, mode)?;
    require_completed_provider_scan(provider_timed_out, !ready.is_empty())?;
    let observations = observations.map_or_else(Vec::new, |mut observations| {
        observations.normalize();
        // Each interest emits at most one observation. Including the
        // instance itself, the exact keys necessarily fit the arm cap.
        debug_assert!(!observations.overflowed);
        observations.entries
    });
    Ok(EpollReadinessState {
        ready,
        observations,
    })
}

/// Pick up to `maxevents` events in snapshot order. Level-triggered candidates
/// are taken as they are; edge-triggered and one-shot ones are claimed in the
/// kernel epoll registry first, and a candidate another waiter already claimed
/// is replaced by the next one so a lost race never turns a ready set into an
/// empty result.
fn select_epoll_events(
    epoll_token: u64,
    snapshot_generation: u64,
    candidates: &[EpollCandidate],
    maxevents: usize,
    mode: EpollScanMode,
) -> Result<Vec<(u32, u64)>, i64> {
    let mut ready = Vec::with_capacity(candidates.len().min(maxevents));
    for candidate in candidates {
        if ready.len() >= maxevents {
            break;
        }
        if candidate.gated && mode == EpollScanMode::Consume {
            let key = multitask::EpollInterestKey {
                target_fd: candidate.claim.target_fd,
                provider: candidate.claim.provider,
                object_id: candidate.claim.object_id,
            };
            let won = multitask::epoll_claim(epoll_token, key, candidate.claim.generation, snapshot_generation)
                .map_err(epoll_error_to_linux_errno)?;
            if !won {
                continue;
            }
        }
        ready.push((candidate.events, candidate.data));
    }
    Ok(ready)
}

fn write_epoll_ready_events(events_ptr: u64, ready: &[(u32, u64)]) -> LinuxResult<u64> {
    for (slot, (events, data)) in ready.iter().copied().enumerate() {
        let entry_ptr = events_ptr
            .checked_add((slot * EPOLL_EVENT_SIZE) as u64)
            .ok_or(LINUX_EFAULT)?;
        write_linux_epoll_event(entry_ptr, events, data)
            .map_err(user_pointer_error_to_linux_errno)?;
    }
    Ok(ready.len() as u64)
}

pub fn retire_kernel_epoll(token: u64) {
    if let Some(new_gen) = multitask::epoll_retire(token) {
        super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(token, new_gen);
    }
}

pub fn purge_kernel_epoll_object(provider: u16, object_id: u64) {
    if provider == 0 || object_id == 0 {
        return;
    }
    let wakes = multitask::epoll_purge_object(provider, object_id);
    for (epoll_token, new_gen) in wakes {
        super::super::broker_ops::waitset_broker_ops::wake_local_fd_object(epoll_token, new_gen);
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn nonblocking_poll_and_select_do_not_build_a_waiter_observation_table() {
        let mut scan = super::PollScan::default();
        for can_wait in [false, true] {
            let no_poll = super::collect_poll_readiness(&[], None, can_wait, &mut scan).unwrap();
            let no_select = super::collect_select_readiness(&[], None, can_wait, &mut [], &mut scan).unwrap();
            assert_eq!(no_poll.observations.is_some(), can_wait);
            assert_eq!(no_select.observations.is_some(), can_wait);
        }
    }

    #[test]
    fn frozen_poll_copyout_stores_revents_even_for_empty_results() {
        let mut calls = Vec::new();
        let mut wrote = Vec::new();
        super::write_poll_results(1024, 33, &[], 0, |batch| {
            calls.push(batch.len());
            wrote.extend(batch.iter().map(|&(ptr, bytes)| (ptr, [bytes[0],bytes[1]])));
            Ok(())
        }).unwrap();
        assert_eq!(calls, [16,16,1]);
        assert_eq!(wrote.len(), 33);
        for (index, (ptr, bytes)) in wrote.into_iter().enumerate() {
            assert_eq!(ptr, 1024 + 8*index as u64+6);
            assert_eq!(bytes, [0,0]);
        }
        let entries = [super::PollEntry { fd: 3, events: 1, revents: 1 },
                       super::PollEntry { fd: 3, events: 4, revents: 4 }];
        super::write_poll_results(1024, 2, &entries, 2, |batch| {
            assert_eq!(batch, [(1030, &[1,0][..]), (1038, &[4,0][..])]);
            Ok(())
        }).unwrap();
        assert_eq!(super::write_poll_results(1024, 1, &[], 0, |_| Err(super::LINUX_EFAULT)),
                   Err(super::LINUX_EFAULT));
        super::write_poll_results(u64::MAX, 0, &[], 0, |_| panic!("empty poll touches no user address"))
            .unwrap();
    }

    #[test]
    fn decode_pollfd_does_not_sign_extend_high_event_bit() {
        let raw = [5, 0, 0, 0, 0x00, 0x80, 0, 0];
        assert_eq!(decode_pollfd(&raw), Ok((5, 0x8000)));
        assert_eq!(decode_pollfd(&[1, 2, 3, 4, 5]), Err(LINUX_EINVAL));
    }

    #[test]
    fn deadline_helpers_avoid_zero_bias_and_u64_overflow() {
        let now = Deadline::at_monotonic_nanos(100);
        assert_eq!(deadline_from_nanos_at(0, now), now);
        assert_eq!(deadline_from_nanos_at(1, now), Deadline::at_monotonic_nanos(101));
        assert_eq!(
            deadline_from_nanos_at(u128::from(u64::MAX) * 1_000, now),
            Deadline::at_monotonic_nanos(u64::MAX)
        );
        assert_eq!(
            deadline_from_nanos_at(1_000_000_000_000 * 1_000_000, now),
            Deadline::at_monotonic_nanos(1_000_000_000_000_000_100)
        );
    }

    #[test]
    fn stream_levels_do_not_substitute_for_urgent_edge_or_oneshot_reports() {
        assert!(super::epoll_can_read_stream_level(linux_abi::EPOLLIN | linux_abi::EPOLLOUT));
        for option in [linux_abi::EPOLLPRI, linux_abi::EPOLLRDHUP, linux_abi::EPOLLET, linux_abi::EPOLLONESHOT] {
            assert!(!super::epoll_can_read_stream_level(linux_abi::EPOLLIN | option));
        }
    }

    #[test]
    fn console_readiness_shares_only_one_scan_and_exact_incarnation() {
        let mut scan = super::ConsoleReadinessScan::default();
        let mut calls = 0;
        let mut query = || { calls += 1; Ok((true, true, 7)) };
        for (session, epoch) in [(2, 8), (2, 8), (2, 8), (2, 9), (3, 9)] {
            assert_eq!(scan.sample_with(session, epoch, &mut query), Ok((true, true, 7)));
        }
        let mut rechecked = super::ConsoleReadinessScan::default();
        assert_eq!(rechecked.sample_with(3, 9, query), Ok((true, true, 7)));
        assert_eq!(calls, 4);
    }

    #[test]
    fn parse_epoll_maxevents_validates_bounds_and_clamps() {
        assert_eq!(parse_epoll_maxevents(0), Err(LINUX_EINVAL));
        assert_eq!(
            parse_epoll_maxevents((-1_i32 as i64) as u64),
            Err(LINUX_EINVAL)
        );
        assert_eq!(parse_epoll_maxevents(i32::MAX as u64), Err(LINUX_EINVAL));
        assert_eq!(parse_epoll_maxevents(1), Ok(1));
        assert_eq!(parse_epoll_maxevents((1_u64 << 32) | 4), Ok(4));
        assert_eq!(parse_epoll_maxevents(100_000), Ok(MAX_POLL_FDS));
    }

    #[test]
    fn remaining_timeval_saturates_above_i64_max() {
        // The largest instant a deadline can hold still fits a timeval, so the
        // saturating arm below it is only a guard against a wider future type.
        let huge = remaining_timeval_from_nanos(u64::MAX);
        assert_eq!(huge.tv_sec, 18_446_744_073);
        assert_eq!(huge.tv_usec, 709_551);

        let exact = remaining_timeval_from_nanos(1_500_000_000);
        assert_eq!(exact.tv_sec, 1);
        assert_eq!(exact.tv_usec, 500_000);
    }

    #[test]
    fn wait_timespec_preserves_submillisecond_deadlines_and_saturates() {
        let now = Deadline::at_monotonic_nanos(42);
        for ns in [0, 1, 50_000, 250_000, 999_999_999] {
            let span = relative_timespec_nanos(LinuxTimespecWire { tv_sec: 0, tv_nsec: ns });
            assert_eq!(deadline_from_nanos_at(span, now).as_nanos(), 42 + ns as u64);
        }
        let span = relative_timespec_nanos(LinuxTimespecWire { tv_sec: i64::MAX, tv_nsec: 999_999_999 });
        assert_eq!(deadline_from_nanos_at(span, now).as_nanos(), u64::MAX);
    }

    #[test]
    fn epoll_wait_failure_is_suppressed_for_exiting_process() {
        assert!(should_report_epoll_wait_failure(false));
        assert!(!should_report_epoll_wait_failure(true));
        // Without an active exiting user process, epoll_wait_failed reports
        // the exact errno as before.
        assert_eq!(epoll_wait_failed(1, LINUX_EIO), LINUX_EIO);
    }
}

#[cfg(test)]
mod tests;
