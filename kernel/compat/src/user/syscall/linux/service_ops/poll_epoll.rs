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
mod epoll_ctl;
mod epoll_wait;
mod poll_scan;
mod select_wait;

pub use epoll_ctl::{
    purge_kernel_epoll_object, retire_kernel_epoll, syscall_linux_epoll_create1,
    syscall_linux_epoll_ctl,
};
use epoll_ctl::{
    epoll_error_to_linux_errno, epoll_handle_or_errno,
};
#[cfg(test)]
use epoll_ctl::{
    EpollTargetGuard, acquire_epoll_target_guard, epoll_ctl_requires_live_provider_epoch,
};

pub use epoll_wait::{
    syscall_linux_epoll_pwait, syscall_linux_epoll_pwait2, syscall_linux_epoll_wait,
};
use epoll_wait::{EpollScanMode, collect_epoll_readiness, epoll_report_events};
#[cfg(test)]
use epoll_wait::{
    EpollCandidate, epoll_can_read_stream_level, epoll_provider_events, epoll_wait_failed,
    parse_epoll_maxevents, select_epoll_events, should_report_epoll_wait_failure,
};

pub use poll_scan::{syscall_linux_poll, syscall_linux_ppoll};
pub(in crate::user::syscall) use poll_scan::poll_kernel_fds_each;
pub(super) use poll_scan::wait_input_readable;
use poll_scan::{
    PollReadinessState, PollScan, require_completed_provider_scan, wait_until_poll_ready,
};
#[cfg(test)]
use poll_scan::{
    PollEntry, collect_poll_readiness, decode_pollfd,
    write_poll_results,
};

pub use select_wait::{syscall_linux_pselect6, syscall_linux_select};
#[cfg(test)]
use select_wait::{
    SELECT_POLLEX_EVENTS, SELECT_POLLIN_EVENTS, SELECT_POLLOUT_EVENTS, collect_select_readiness,
    decode_select_queries, encode_select_results, remaining_timeval_from_nanos,
};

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
pub(super) const MAX_POLL_FDS: usize = WAITSET_MAX_INTERESTS;
pub(super) const POLLFD_SIZE: usize = size_of::<linux_abi::LinuxPollFd>();
pub(super) const EPOLL_EVENT_SIZE: usize = size_of::<linux_abi::LinuxEpollEvent>();
const _: () = assert!(NETD_POLL_BATCH_MAX >= MAX_POLL_FDS);
const WAITSET_PROVIDER_QUERY_TIMEOUT_MS: u64 =
    rustos_user_abi::performance::IPC_READINESS_QUERY_HARD_LIMIT_MS;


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

/// One sample covers stdin, stdout, stderr and duplicate console fds in
/// this scan. Never retain it across the wait arm/recheck or a provider/session
/// replacement; the sampled generation still drives the normal wait-set path.
#[derive(Debug, Default)]
pub(super) struct ConsoleReadinessScan {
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

    pub(super) fn sample(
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


fn local_inotify_state(epoch: u64, remote_id: u64) -> (usize, u64) {
    super::super::kernel_vfs::inotify::pending_state(epoch, remote_id).unwrap_or((0, 0))
}

#[inline]
fn combine_inotify_generation(provider_gen: u64, local_gen: u64) -> u64 {
    let combined = provider_gen.saturating_add(local_gen) & 0x7fff_ffff_ffff_ffff;
    combined.max(1)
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
pub(super) struct WaitObservations {
    pub(super) entries: Vec<ProviderObservation>,
    pub(super) overflowed: bool,
}

impl WaitObservations {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            overflowed: false,
        }
    }

    pub(super) fn push(&mut self, observation: ProviderObservation) {
        if self.overflowed {
            return;
        }
        self.entries.push(observation);
        if self.entries.len() == 2 * WAITSET_MAX_OBSERVATIONS {
            self.normalize();
        }
    }

    pub(super) fn normalize(&mut self) {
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
