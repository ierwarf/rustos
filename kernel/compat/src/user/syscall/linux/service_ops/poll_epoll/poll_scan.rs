//! `poll`/`ppoll` syscall entrypoints, wait loop, and batched provider scanning.
//!
//! - **Owner:** Compat owns frozen `pollfd` snapshot semantics, revents copyout,
//!   and provider batching; providers own readiness generations and `kernel-ps`
//!   owns task blocking.
//! - **Boundary:** User `pollfd` arrays, descriptor numbers, timeouts, and
//!   batched provider replies are untrusted and bounded by `MAX_POLL_FDS`.
//! - **Lifecycle:** Freeze input array, scan local and batched provider targets,
//!   register exact-object waiters, recheck, arm/verify/commit block, disarm on
//!   wake, and write back `revents` (including empty/EINTR outcomes).
//! - **Concurrency:** Holds no descriptor table lock across provider IPC;
//!   `WaitObservations` preserves exact object generations across arm/recheck.
//! - **Failure:** Provider revoke maps per-fd to `POLLERR|POLLHUP`; provider
//!   timeouts never hide earlier readiness; incomplete scans never copy stale
//!   scratch `revents`.
//! - **Forbidden:** No periodic polling, per-fd provider round trips when
//!   batchable, overwriting `fd`/`events`, or blocking without recheck.
//! - **Evidence:** `waitset` and `input-delivery-lifecycle`.
use super::*;

pub(super) fn decode_pollfd(bytes: &[u8]) -> Result<(i32, u32), i64> {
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

pub fn syscall_linux_poll(fds_ptr: u64, nfds: u64, timeout_ms: i64) -> u64 {
    let deadline_at = (timeout_ms >= 0).then(|| deadline_from_ms(timeout_ms as u64));
    linux_result(poll_fds_timeout(fds_ptr, nfds, timeout_ms == 0, deadline_at))
}

/// Evaluates/waits on kernel file descriptors using the exact same batched
/// waitset/readiness machinery as Linux `poll(2)`. Returns one `revents` mask
/// per input entry (all zeroes on timeout).
pub(in crate::user::syscall) fn poll_kernel_fds_each(
    queries: &[(i32, u32)],
    timeout_ms: Option<u64>,
    mut on_ready: impl FnMut(usize, u32),
) -> LinuxResult<()> {
    if queries.len() > MAX_POLL_FDS {
        return Err(LINUX_EINVAL);
    }
    if queries.is_empty() {
        return Ok(());
    }
    let mut input = alloc::vec![0_u8; queries.len() * POLLFD_SIZE];
    for (idx, &(fd, events)) in queries.iter().enumerate() {
        let base = idx * POLLFD_SIZE;
        input[base..base + 4].copy_from_slice(&fd.to_le_bytes());
        input[base + 4..base + 6].copy_from_slice(&(events as u16).to_le_bytes());
    }
    let immediate = timeout_ms == Some(0);
    let deadline_at = timeout_ms.map(deadline_from_ms);
    let mut scan = PollScan::default();
    scan.reserve_entries(queries.len())?;
    let ready = wait_until_poll_ready(immediate, deadline_at, || {
        collect_poll_readiness(&input, deadline_at, !immediate, &mut scan)
    });
    match ready {
        Ok(0) => Ok(()),
        Ok(_) => {
            for (idx, entry) in scan.entries.iter().enumerate() {
                if entry.revents != 0 {
                    on_ready(idx, entry.revents);
                }
            }
            Ok(())
        }
        Err(errno) => Err(errno),
    }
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

pub(super) fn write_poll_results(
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

pub(super) fn wait_until_poll_ready(
    immediate: bool,
    deadline_at: Option<Deadline>,
    mut collect: impl FnMut() -> Result<PollReadinessState, i64>,
) -> Result<u64, i64> {
    loop {
        let gpu_fence_epoch_before = if kernel_ps::api::has_dynamic_sync_files() {
            kernel_io_manager::api::gpu_rpc::fence_irq_epoch()
        } else {
            0
        };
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
            Some(super::super::super::broker_ops::waitset_broker_ops::register_waitset_waiters(
                task_id,
                process_id,
                &first_observations.entries,
            )?)
        };
        let inotify_waiters = if super::super::super::kernel_vfs::inotify::has_instances() {
            let vfsd_epoch = waitset_provider_epoch(WAITSET_PROVIDER_VFSD).unwrap_or(0);
            super::super::super::kernel_vfs::inotify::WaiterGuard::register_vfsd_ids(
                task_id,
                vfsd_epoch,
                first_observations
                    .entries
                    .iter()
                    .filter(|obs| obs.provider == WAITSET_PROVIDER_VFSD)
                    .map(|obs| obs.object_id),
            )
        } else {
            super::super::super::kernel_vfs::inotify::WaiterGuard::empty()
        };
        // Only arm the global 64-slot GPU fence IRQ table when `first` saw a
        // still-pending dynamic `sync_file` (directly or via a nested epoll).
        let (gpu_fence_waiter, gpu_fence_saturated) = if first.has_pending_fence {
            kernel_io_manager::api::gpu_rpc::arm_fence_waiter(task_id)
        } else {
            (kernel_io_manager::api::gpu_rpc::FenceWaitGuard::empty(), false)
        };

        let second = match collect() {
            Ok(state) => state,
            Err(LINUX_ETIMEDOUT)
                if deadline_at.is_some_and(|deadline| deadline.reached()) =>
            {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                return Ok(0);
            }
            Err(LINUX_ETIMEDOUT) => {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                if current_wait_interrupted() {
                    return Err(LINUX_EINTR);
                }
                multitask::cond_resched();
                continue;
            }
            Err(errno) => {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                return Err(errno);
            }
        };
        let Some(second_observations) = second.observations else {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            return Err(LINUX_EIO);
        };
        if second.ready != 0
            || second_observations.entries != first_observations.entries
            || deadline_at.is_some_and(|deadline| deadline.reached())
        {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            if second.ready != 0 {
                return Ok(second.ready);
            }
            continue;
        }
        if !multitask::arm_block_current_task() {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_EINVAL);
            }
            multitask::cond_resched();
            continue;
        }
        if arm.is_some_and(|arm| !waitset_arm_is_live(arm))
            || !inotify_waiters.still_matches()
            || !gpu_fence_waiter.still_matches(gpu_fence_epoch_before)
        {
            drop(gpu_fence_waiter);
            drop(inotify_waiters);
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            continue;
        }
        if has_unmasked_pending_signal() {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            continue;
        }
        let sleep_deadline = if gpu_fence_saturated {
            let fallback = deadline_from_nanos(250_000);
            Some(deadline_at.map_or(fallback, |d| d.min(fallback)))
        } else {
            deadline_at
        };
        if let Some(deadline) = effective_sleep_deadline(sleep_deadline, &second_observations.entries)
            && !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline)
        {
            super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) | Some(false) => {}
            None => {
                super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return Err(LINUX_EINVAL);
            }
        }
        super::super::super::broker_ops::waitset_broker_ops::remove_waitset_waiters(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
        super::super::super::process_termination::retire_if_current_process_exiting();
        if current_wait_interrupted() {
            return Err(LINUX_EINTR);
        }
    }
}


#[derive(Debug)]
pub(super) struct PollReadinessState {
    pub(super) ready: u64,
    pub(super) provider_timed_out: bool,
    pub(super) observations: Option<WaitObservations>,
    pub(super) console: ConsoleReadinessScan,
    pub(super) has_pending_fence: bool,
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

#[derive(Clone, Copy)]
pub(super) struct PollEntry {
    pub(super) fd: i32,
    pub(super) events: u32,
    pub(super) revents: u32,
}

const INLINE_POLL_ENTRIES: usize = 32;

pub(super) enum PollEntries {
    Inline {
        items: [PollEntry; INLINE_POLL_ENTRIES],
        len: usize,
    },
    Heap(Vec<PollEntry>),
}

impl Default for PollEntries {
    fn default() -> Self {
        Self::Inline {
            items: [PollEntry { fd: 0, events: 0, revents: 0 }; INLINE_POLL_ENTRIES],
            len: 0,
        }
    }
}

impl core::ops::Deref for PollEntries {
    type Target = [PollEntry];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { items, len } => &items[..*len],
            Self::Heap(items) => items.as_slice(),
        }
    }
}

impl core::ops::DerefMut for PollEntries {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Inline { items, len } => &mut items[..*len],
            Self::Heap(items) => items.as_mut_slice(),
        }
    }
}

impl PollEntries {
    fn reserve_exact(&mut self, count: usize) -> LinuxResult<()> {
        if count <= INLINE_POLL_ENTRIES {
            return Ok(());
        }
        match self {
            Self::Inline { .. } => {
                let mut vec = Vec::new();
                vec.try_reserve_exact(count).map_err(|_| LINUX_ENOMEM)?;
                *self = Self::Heap(vec);
                Ok(())
            }
            Self::Heap(vec) => vec.try_reserve_exact(count).map_err(|_| LINUX_ENOMEM),
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Inline { len, .. } => *len = 0,
            Self::Heap(vec) => vec.clear(),
        }
    }

    fn push(&mut self, entry: PollEntry) {
        match self {
            Self::Inline { items, len } if *len < INLINE_POLL_ENTRIES => {
                items[*len] = entry;
                *len += 1;
            }
            Self::Inline { items, len } => {
                let mut vec = Vec::with_capacity((*len + 1).max(INLINE_POLL_ENTRIES * 2));
                vec.extend_from_slice(&items[..*len]);
                vec.push(entry);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(entry),
        }
    }
}

/// Per-syscall scratch; clearing the scan drops previous routing, while the
/// allocations and the independently frozen request can be reused on wake.
#[derive(Default)]
pub(super) struct PollScan {
    pub(super) entries: PollEntries,
    netd_slots: Vec<usize>,
    netd_queries: Vec<(u64, u32)>,
    vfs_slots: Vec<usize>,
    vfs_keyed_slots: Vec<usize>,
    vfs_keyed_queries: Vec<(i32, u32, u64)>,
}

impl PollScan {
    pub(super) fn reserve_entries(&mut self, count: usize) -> LinuxResult<()> {
        self.entries.reserve_exact(count)
    }

    pub(super) fn clear(&mut self) {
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
pub(in crate::user::syscall::linux::service_ops) fn wait_input_readable(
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
            has_pending_fence: false,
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
                LocalPollTarget::Token(super::super::local_fd::waitset_object(handle)?)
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
    state.has_pending_fence |= readiness.pending_fence;
    note_poll_observation(state, WAITSET_PROVIDER_KERNEL, token, readiness.generation);
    epoll_report_events(readiness.events, events)
}

pub(super) fn collect_poll_readiness(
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
        has_pending_fence: false,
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
    pub(super) fn push(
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

    pub(super) fn resolve(&mut self, deadline_at: Option<Deadline>, state: &mut PollReadinessState) -> LinuxResult<u64> {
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
        Err(errno) => {
            let Some(revents) = provider_revoke_events(errno) else {
                return Err(errno);
            };
            for slot in slots {
                entries[*slot].revents = revents;
            }
            return Ok(());
        }
    };
    for (slot, ((token, events), outcome)) in slots.iter().zip(queries.iter().zip(outcomes)) {
        let ready_mask = poll_ready_bits(*events | linux_abi::POLLERR as u32 | linux_abi::POLLHUP as u32);
        entries[*slot].revents = match outcome {
            Ok((revents, generation)) => {
                note_poll_observation(state, WAITSET_PROVIDER_NETD, *token, generation);
                revents & ready_mask
            }
            Err(errno) => provider_revoke_events(errno).ok_or(errno)?,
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
            Err(errno) => {
                let revents = provider_revoke_events(errno).ok_or(errno)?;
                for slot in chunk {
                    entries[*slot].revents = revents;
                }
            }
        }
    }
    Ok(())
}

fn resolve_poll_vfs_keyed_batch(
    entries: &mut [PollEntry],
    slots: &[usize],
    queries: &[(i32, u32, u64)],
    deadline_at: Option<Deadline>,
    state: &mut PollReadinessState,
) -> Result<(), i64> {
    let vfsd_epoch = if super::super::super::kernel_vfs::inotify::has_instances() {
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
            Err(errno) => {
                let revents = provider_revoke_events(errno).ok_or(errno)?;
                for slot in slot_chunk {
                    entries[*slot].revents = revents;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn require_completed_provider_scan(timed_out: bool, has_ready: bool) -> Result<(), i64> {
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
                linux_abi::SOCK_DGRAM => super::super::super::stream_tx::udp::poll_read(token, events),
                linux_abi::SOCK_STREAM if super::super::super::stream_tx::enabled() => {
                    super::super::super::stream_tx::poll_attached(token, events)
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
            state.has_pending_fence |= nested.has_pending_fence;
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
            let token = super::super::local_fd::waitset_object(&handle).ok_or(LINUX_EBADF)?;
            Ok(PollRoute::Done(kernel_local_poll_events(token, events, state)))
        }
        multitask::KernelHandle::Device(_) => {
            let Some((token, access, _)) = current_input_device_description(fd) else {
                return Ok(PollRoute::Vfs);
            };
            if super::super::super::broker_ops::waitset_broker_ops::input_open_description_access(token)
                != Some(access)
            {
                return Err(LINUX_EBADF);
            }
            let (ready, generation) = match input_readiness_for_access(access, None) {
                Ok(result) => result,
                Err(errno) => {
                    return Ok(PollRoute::Done(provider_revoke_events(errno).ok_or(errno)?));
                }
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
                Err(errno) => {
                    return Ok(PollRoute::Done(provider_revoke_events(errno).ok_or(errno)?));
                }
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
