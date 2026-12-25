use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::*;
use lazy_static::lazy_static;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{
    LIFECYCLE_DRAIN_MAX_EVENTS, LIFECYCLE_EVENT_EXIT, LIFECYCLE_EVENT_FORK,
    LifecycleDrainBrokerArgs, LifecycleEventWire,
    VFS_IPC_OP_FILE_IDENTITY, VFS_IPC_OP_PREAD64, VFS_IPC_PAYLOAD_CAPACITY, VfsFileIdentityWire,
};

/// Asks vfsd which backing file one open description names. The reply is the
/// only identity authority for a library binding; it is decoded from exactly
/// one `VfsFileIdentityWire` payload and rejected when malformed.
/// Asks vfsd which file `remote_id` names, on behalf of its owning process.
///
/// The mapping broker runs in syscalld's context, so the ambient request
/// identity (pid and tid, which vfsd checks against the IPC sender) is
/// syscalld's, while vfsd attributes the open description to the client that
/// opened it and answers ESTALE for any other pid. The thread identity stays
/// the sender's; only the pid names the client. vfsd accepts this split only for
/// this read-only operation and only from the live syscalld owner.
pub(super) fn call_remote_vfs_file_identity(
    remote_id: u64,
    client_pid: u64,
    deadline: CallerDeadline,
) -> Result<VfsFileIdentityWire, i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_FILE_IDENTITY);
    request.remote_id = remote_id;
    request.pid = client_pid;
    let response = call_vfs_ipc_request_within(&request, deadline)?;
    ensure_vfs_status(&response)?;
    decode_file_identity(&response.payload[..], response.payload_len as usize)
}

/// One vfsd round trip that spends no more than the caller's remaining budget.
/// Without a caller deadline it is the established class-limited call.
fn call_vfs_ipc_request_within(
    request: &VfsIpcRequest,
    deadline: CallerDeadline,
) -> Result<VfsServiceResponse, i64> {
    if !deadline.is_bounded() {
        return call_vfs_ipc_request(request);
    }
    let class_ms = ipc_ops::ServiceIpcClass::BulkData.timeout_ms();
    call_vfs_ipc_request_with_timeout(request, deadline.cap_timeout_ms(class_ms)?)
}

fn decode_file_identity(payload: &[u8], len: usize) -> Result<VfsFileIdentityWire, i64> {
    let bytes = payload.get(..len).ok_or(LINUX_EINVAL)?;
    let wire = VfsFileIdentityWire::from_bytes(bytes).ok_or(LINUX_EINVAL)?;
    if !wire.is_canonical() {
        return Err(LINUX_EINVAL);
    }
    Ok(wire)
}

#[cfg(test)]
mod file_identity_tests {
    use super::*;

    fn bytes(wire: VfsFileIdentityWire) -> [u8; 56] {
        wire.to_bytes()
    }
    fn good() -> VfsFileIdentityWire {
        VfsFileIdentityWire { volume: 1, object: 2, generation: 3, storage_epoch: 4, mount_generation: 5, len: 6, flags: 1 }
    }

    #[test]
    fn identity_reply_must_be_exactly_one_canonical_wire() {
        let payload = bytes(good());
        assert_eq!(decode_file_identity(&payload, 56), Ok(good()));
        assert_eq!(decode_file_identity(&payload, 55), Err(LINUX_EINVAL));
        assert_eq!(decode_file_identity(&payload, 57), Err(LINUX_EINVAL));
        assert_eq!(decode_file_identity(&payload[..40], 56), Err(LINUX_EINVAL));
        let zero_len = bytes(VfsFileIdentityWire { len: 0, ..good() });
        assert_eq!(decode_file_identity(&zero_len, 56), Err(LINUX_EINVAL));
        let unknown_flag = bytes(VfsFileIdentityWire { flags: 1 << 9, ..good() });
        assert_eq!(decode_file_identity(&unknown_flag, 56), Err(LINUX_EINVAL));
    }
}

/// Reads `len` bytes of `remote_id` at `offset` on behalf of `client_pid`, the
/// process that owns the open description. The mapping broker runs in
/// syscalld's context, so without naming the client vfsd answers ESTALE (the
/// description is funded to the client, not to syscalld); see
/// `call_remote_vfs_file_identity` for the identity split.
pub(super) fn call_remote_vfs_read_bytes(
    remote_id: u64,
    client_pid: u64,
    offset: u64,
    len: usize,
    deadline: CallerDeadline,
) -> Result<Vec<u8>, i64> {
    let mut bytes = Vec::new();
    while bytes.len() < len {
        let chunk_len = (len - bytes.len()).min(VFS_IPC_PAYLOAD_CAPACITY);
        let mut request = new_vfs_request(VFS_IPC_OP_PREAD64);
        request.remote_id = remote_id;
        request.pid = client_pid;
        request.arg0 = offset.saturating_add(bytes.len() as u64);
        request.arg1 = chunk_len as u64;
        let response = call_vfs_ipc_request_within(&request, deadline).inspect_err(|errno| {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!(
                    "proc-commit: remote read rejected stage=vfs-transport remote_id={remote_id} offset={} len={chunk_len} errno={errno}",
                    request.arg0,
                )
                .as_bytes(),
            );
        })?;
        ensure_vfs_status(&response).inspect_err(|errno| {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!(
                    "proc-commit: remote read rejected stage=vfs-status remote_id={remote_id} offset={} len={chunk_len} errno={errno}",
                    request.arg0,
                )
                .as_bytes(),
            );
        })?;
        let read = response.payload_len as usize;
        if read > chunk_len || read > response.payload.len() {
            return Err(LINUX_EINVAL);
        }
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&response.payload[..read]);
        if read < chunk_len {
            break;
        }
    }
    Ok(bytes)
}

lazy_static! {
    static ref ROOTD_LIFECYCLE_EVENTS: TrackedSpinLock<ProcessEventQueue, { LockClass::CompatLifecycle as u8 }> =
        TrackedSpinLock::new(ProcessEventQueue::new());
    static ref SYSCALLD_LIFECYCLE_EVENTS: TrackedSpinLock<ProcessEventQueue, { LockClass::CompatLifecycle as u8 }> =
        TrackedSpinLock::new(ProcessEventQueue::new());
    static ref VFSD_LIFECYCLE_EVENTS: TrackedSpinLock<ProcessEventQueue, { LockClass::CompatLifecycle as u8 }> =
        TrackedSpinLock::new(ProcessEventQueue::new());
}
// Wire drain batch stays `LIFECYCLE_DRAIN_MAX_EVENTS` (32), while the internal
// per-consumer FIFO buffers 256 events so fork/exit bursts do not trigger
// false overflows before a policy service finishes its current IPC turn.
const LIFECYCLE_QUEUE_CAPACITY: usize = 256;
type ProcessEventQueue = LifecycleEventQueue<LIFECYCLE_QUEUE_CAPACITY>;
static ROOTD_LIFECYCLE_EVENTS_OVERFLOWED: AtomicBool = AtomicBool::new(false);
static SYSCALLD_LIFECYCLE_EVENTS_OVERFLOWED: AtomicBool = AtomicBool::new(false);
static VFSD_LIFECYCLE_EVENTS_OVERFLOWED: AtomicBool = AtomicBool::new(false);
static ROOTD_LIFECYCLE_DRAIN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static SYSCALLD_LIFECYCLE_DRAIN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);
static VFSD_LIFECYCLE_DRAIN_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

#[cfg(all(rustos_boot_image, not(test)))]
const LIFECYCLE_NOTIFY_BACKING_ID: u64 = 0x4c49_4645_4e4f_5459;
#[cfg(all(rustos_boot_image, not(test)))]
const LIFECYCLE_NOTIFY_SLOT_STRIDE: usize = 64;

#[cfg(all(rustos_boot_image, not(test)))]
static LIFECYCLE_NOTIFY_FRAME_PHYS: spin::Once<Option<u64>> = spin::Once::new();

#[cfg(all(rustos_boot_image, not(test)))]
fn lifecycle_notify_frame_phys() -> Option<u64> {
    *LIFECYCLE_NOTIFY_FRAME_PHYS.call_once(|| {
        let frame = kernel_mm::api::frame_capability::allocate_zeroed_frame()?;
        let frame_phys = frame.as_u64();
        if !kernel_mm::api::phys::claim_private_file_cache_frame(
            frame_phys,
            LIFECYCLE_NOTIFY_BACKING_ID,
        ) {
            kernel_mm::api::phys::free_frame(frame);
            return None;
        }
        Some(frame_phys)
    })
}

fn notify_lifecycle_consumer(consumer: LifecycleConsumer) {
    #[cfg(all(rustos_boot_image, not(test)))]
    {
        // A producer may hold its queue lock or run on an exit path. Only
        // the MAP_NOTIFY broker may allocate; a newly mapped reader always
        // drains once and therefore covers earlier unnotified publications.
        let Some(frame_phys) = LIFECYCLE_NOTIFY_FRAME_PHYS.get().copied().flatten() else {
            return;
        };
        let slot_virt = kernel_mm::api::virt::higher_half_addr(frame_phys)
            + ((consumer as usize) * LIFECYCLE_NOTIFY_SLOT_STRIDE) as u64;
        // SAFETY: `frame_phys` is a permanently cached zeroed kernel frame below
        // the direct-map ceiling, mapped read-only in services and updated via
        // 8-byte aligned atomic increments at disjoint 64-byte consumer slots.
        let seq = unsafe { &*(slot_virt as *const core::sync::atomic::AtomicU64) };
        seq.fetch_add(1, Ordering::Release);
    }
    #[cfg(not(all(rustos_boot_image, not(test))))]
    let _ = consumer;
}

#[cfg(all(rustos_boot_image, not(test)))]
pub(super) fn map_lifecycle_notify_for_consumer(
    consumer: LifecycleConsumer,
) -> Result<u64, i64> {
    use kernel_mm::api::PageTableFlags;
    use x86_64::{VirtAddr, structures::paging::{PageSize, Size4KiB}};

    let page_size = Size4KiB::SIZE;
    let frame_phys = lifecycle_notify_frame_phys().ok_or(LINUX_ENOMEM)?;
    let page_flags = PageTableFlags::PRESENT
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;
    let Some(result) = multitask::with_current_user_process_state_mut(|_, abi, process_state| {
        // abi(guard): the operation exists for one personality only
        if abi != crate::user::abi::UserAbi::Linux {
            return Err(LINUX_ENOSYS);
        }
        if !process_state.admit_mapping_records(1) {
            return Err(LINUX_ENOMEM);
        }
        let start = {
            let (address_space, linux_process_state) =
                process_state.address_space_and_linux_process_state_mut();
            let Some(state) = linux_process_state.as_mut() else {
                return Err(LINUX_ENOSYS);
            };
            let start = super::memory_ops::find_bootstrap_mmap_start(
                address_space,
                state,
                0,
                page_size,
            )?;
            address_space
                .map_private_file_cow_alias_at(
                    VirtAddr::new(start),
                    0,
                    0,
                    frame_phys,
                    page_flags,
                    LIFECYCLE_NOTIFY_BACKING_ID,
                )
                .map_err(address_space_error_to_linux_errno)?;
            let end = start + page_size;
            state.mmap_next = state.mmap_next.max(end);
            start
        };
        process_state.set_mapping_cursor(start + page_size);
        Ok(start + ((consumer as usize) * LIFECYCLE_NOTIFY_SLOT_STRIDE) as u64)
    }) else {
        return Err(LINUX_ENOSYS);
    };
    result
}

#[cfg(not(all(rustos_boot_image, not(test))))]
pub(super) fn map_lifecycle_notify_for_consumer(
    _consumer: LifecycleConsumer,
) -> Result<u64, i64> {
    Err(LINUX_ENOSYS)
}

struct LifecycleEventQueue<const CAPACITY: usize> {
    events: [LifecycleEventWire; CAPACITY],
    len: usize,
}

impl<const CAPACITY: usize> LifecycleEventQueue<CAPACITY> {
    fn new() -> Self {
        Self {
            events: [LifecycleEventWire::default(); CAPACITY],
            len: 0,
        }
    }

    fn push(&mut self, event: LifecycleEventWire) -> bool {
        let Some(slot) = self.events.get_mut(self.len) else {
            return false;
        };
        *slot = event;
        self.len += 1;
        true
    }

    fn len(&self) -> usize {
        self.len
    }

    fn prefix(&self, count: usize) -> &[LifecycleEventWire] {
        &self.events[..count.min(self.len)]
    }

    fn drain_prefix(&mut self, count: usize) {
        let count = count.min(self.len);
        self.events.copy_within(count..self.len, 0);
        self.len -= count;
        self.events[self.len..].fill(LifecycleEventWire::default());
    }

    fn push_coalescing_unobserved_exit(&mut self, event: LifecycleEventWire) -> bool {
        if event.event == LIFECYCLE_EVENT_EXIT && event.pid != 0 {
            if let Some(fork_pos) = self.events[..self.len]
                .iter()
                .rposition(|e| e.event == LIFECYCLE_EVENT_FORK && e.pid == event.pid)
            {
                // Since `syscalld` drains before serving any request, a process
                // whose `FORK` event is still un-drained has never been observed
                // by `syscalld`; canceling events at or after that `FORK` (while
                // preserving any earlier `EXIT` from a prior incarnation of a
                // reused pid) prevents fork/exit bursts from overflowing the
                // bounded queue without losing live state.
                let mut write = fork_pos;
                for read in fork_pos..self.len {
                    if self.events[read].pid != event.pid {
                        self.events[write] = self.events[read];
                        write += 1;
                    }
                }
                self.events[write..self.len].fill(LifecycleEventWire::default());
                self.len = write;
                return true;
            }
        }
        self.push(event)
    }

    fn clear(&mut self) {
        self.events[..self.len].fill(LifecycleEventWire::default());
        self.len = 0;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LifecycleConsumer {
    RootSupervisor,
    LinuxSyscallPolicy,
    /// vfsd prunes and inherits its per-pid cwd from exit and fork evidence.
    VfsPolicy,
}

impl LifecycleConsumer {
    fn events(
        self,
    ) -> &'static TrackedSpinLock<ProcessEventQueue, { LockClass::CompatLifecycle as u8 }> {
        match self {
            Self::RootSupervisor => &ROOTD_LIFECYCLE_EVENTS,
            Self::LinuxSyscallPolicy => &SYSCALLD_LIFECYCLE_EVENTS,
            Self::VfsPolicy => &VFSD_LIFECYCLE_EVENTS,
        }
    }

    fn overflowed(self) -> &'static AtomicBool {
        match self {
            Self::RootSupervisor => &ROOTD_LIFECYCLE_EVENTS_OVERFLOWED,
            Self::LinuxSyscallPolicy => &SYSCALLD_LIFECYCLE_EVENTS_OVERFLOWED,
            Self::VfsPolicy => &VFSD_LIFECYCLE_EVENTS_OVERFLOWED,
        }
    }

    fn drain_in_progress(self) -> &'static AtomicBool {
        match self {
            Self::RootSupervisor => &ROOTD_LIFECYCLE_DRAIN_IN_PROGRESS,
            Self::LinuxSyscallPolicy => &SYSCALLD_LIFECYCLE_DRAIN_IN_PROGRESS,
            Self::VfsPolicy => &VFSD_LIFECYCLE_DRAIN_IN_PROGRESS,
        }
    }
}

struct LifecycleDrainClaim {
    state: &'static AtomicBool,
}

impl LifecycleDrainClaim {
    fn acquire(consumer: LifecycleConsumer) -> Result<Self, i64> {
        let state = consumer.drain_in_progress();
        state
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self { state })
            .map_err(|_| LINUX_EBUSY)
    }
}

impl Drop for LifecycleDrainClaim {
    fn drop(&mut self) {
        self.state.store(false, Ordering::Release);
    }
}

fn push_for_consumer(consumer: LifecycleConsumer, event: LifecycleEventWire) {
    let mut events = consumer.events().lock();
    let coalesces_unobserved = matches!(
        consumer,
        LifecycleConsumer::LinuxSyscallPolicy | LifecycleConsumer::VfsPolicy
    );
    let pushed = if coalesces_unobserved
        && !consumer.drain_in_progress().load(Ordering::Acquire)
    {
        events.push_coalescing_unobserved_exit(event)
    } else {
        events.push(event)
    };
    if !pushed {
        // Each consumer owns independent evidence. Rootd treats overflow
        // as terminal; policy services discard/revalidate cached per-process
        // state after observing their private overflow and then resume.
        consumer.overflowed().store(true, Ordering::Release);
    }
    notify_lifecycle_consumer(consumer);
    drop(events);
    if consumer == LifecycleConsumer::RootSupervisor && event.event == LIFECYCLE_EVENT_EXIT {
        // Publish evidence before ringing the latched supervisor endpoint,
        // and never take the IPC registry lock under the queue lock.
        super::ipc_ops::notify_rootd_supervisor();
    }
}

pub(crate) fn record_process_exit(pid: u64, parent_pid: u64, exit_status: i32) {
    let event = LifecycleEventWire {
        event: LIFECYCLE_EVENT_EXIT,
        pid,
        parent_pid,
        exit_status,
        ..LifecycleEventWire::default()
    };
    for consumer in [
        LifecycleConsumer::RootSupervisor,
        LifecycleConsumer::LinuxSyscallPolicy,
        LifecycleConsumer::VfsPolicy,
    ] {
        push_for_consumer(consumer, event);
    }
    // The creator of a watched start-suspended child learns the exact terminal
    // status only after every policy service has its own queue entry.
    super::proc_exit_watch::publish_process_exit(pid, exit_status);
}

/// Publish replacement-MM evidence before the blocked exec caller resumes.
/// Syscalld must discard its old image's VMA/guard cache, but keep credentials.
pub(crate) fn record_process_exec(pid: u64) {
    let consumer = LifecycleConsumer::LinuxSyscallPolicy;
    let event = LifecycleEventWire {
        event: rustos_user_abi::syscall::LIFECYCLE_EVENT_EXEC,
        pid,
        ..LifecycleEventWire::default()
    };
    let _guard = consumer.events().lock();
    let mut events = _guard;
    if !events.push(event) {
        consumer.overflowed().store(true, Ordering::Release);
    }
    notify_lifecycle_consumer(consumer);
}

fn push_lifecycle_event(consumers: &[LifecycleConsumer], event: LifecycleEventWire) {
    for &consumer in consumers {
        push_for_consumer(consumer, event);
    }
}

/// Publish a new child process to syscalld and vfsd before the child can run.
/// `pid` is the child and `parent_pid` the forking process, so vfsd can copy
/// the parent's cwd and syscalld can clone the parent's VMA/policy state before
/// the child's first request. The queue is FIFO and drained before each
/// request, which orders this event after any earlier exit of a reused pid and
/// before the child's first request; the parent's later mutations cannot
/// overtake it.
pub(crate) fn record_process_fork(pid: u64, parent_pid: u64) {
    let event = LifecycleEventWire {
        event: LIFECYCLE_EVENT_FORK,
        pid,
        parent_pid,
        ..LifecycleEventWire::default()
    };
    push_lifecycle_event(
        &[
            LifecycleConsumer::LinuxSyscallPolicy,
            LifecycleConsumer::VfsPolicy,
        ],
        event,
    );
}

/// Withdraw a fork event whose child never became runnable, so syscalld and
/// vfsd drop the state they cloned for a pid that no exit event will ever name.
pub(crate) fn record_process_fork_abandoned(pid: u64) {
    let event = LifecycleEventWire {
        event: LIFECYCLE_EVENT_EXIT,
        pid,
        ..LifecycleEventWire::default()
    };
    push_lifecycle_event(
        &[
            LifecycleConsumer::LinuxSyscallPolicy,
            LifecycleConsumer::VfsPolicy,
        ],
        event,
    );
}

pub(super) fn drain_lifecycle_events(
    args: &LifecycleDrainBrokerArgs,
    consumer: LifecycleConsumer,
) -> Result<u64, i64> {
    if args.out_capacity as usize > LIFECYCLE_DRAIN_MAX_EVENTS || args.out_count_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    let capacity = args.out_capacity as usize;
    if capacity != 0 && args.out_events_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    let _claim = LifecycleDrainClaim::acquire(consumer)?;
    let queue = consumer.events();
    let overflowed = consumer.overflowed();
    // Never access pageable user memory while holding the lifecycle spinlock.
    // The single-consumer claim keeps another drain from changing the prefix;
    // producers may only append to it.
    let mut snapshot = [LifecycleEventWire::default(); LIFECYCLE_DRAIN_MAX_EVENTS];
    let mut snapshot_len = 0_usize;
    {
        let mut events = queue.lock();
        if lifecycle_overflow_requires_rebase(consumer, &mut events, overflowed) {
            return Err(LINUX_EOVERFLOW);
        }
        let count = capacity.min(events.len());
        if count != 0 {
            snapshot[..count].copy_from_slice(events.prefix(count));
            snapshot_len = count;
        }
    }
    let process_count = snapshot_len;
    let out_count = snapshot_len as u32;
    if out_count != 0 {
        if let Err(error) =
            usermem::write_current_user_slice(args.out_events_ptr, &snapshot[..snapshot_len])
        {
            return Err(user_pointer_error_to_linux_errno(error));
        }
    }
    if let Err(error) = usermem::write_current_user_bytes(args.out_count_ptr, &out_count.to_le_bytes())
    {
        return Err(user_pointer_error_to_linux_errno(error));
    }
    if process_count != 0 {
        let mut events = queue.lock();
        if lifecycle_overflow_requires_rebase(consumer, &mut events, overflowed) {
            return Err(LINUX_EOVERFLOW);
        }
        debug_assert!(events.len() >= process_count);
        events.drain_prefix(process_count);
    }
    Ok(out_count as u64)
}

fn lifecycle_overflow_requires_rebase(
    consumer: LifecycleConsumer,
    events: &mut ProcessEventQueue,
    overflowed: &AtomicBool,
) -> bool {
    if !overflowed.load(Ordering::Acquire) {
        return false;
    }
    if consumer != LifecycleConsumer::RootSupervisor {
        // procd and syscalld treat EOVERFLOW as a command to forget every
        // cached per-process policy. Clearing only that consumer's private
        // queue and sticky bit under the same lock gives it a safe empty
        // baseline without weakening rootd's fatal evidence rule.
        events.clear();
        overflowed.store(false, Ordering::Release);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_lifecycle_queue_rejects_loss_instead_of_dropping_oldest_exit() {
        let mut events = ProcessEventQueue::new();
        for pid in 1..=LIFECYCLE_QUEUE_CAPACITY as u64 {
            assert!(events.push(LifecycleEventWire {
                event: LIFECYCLE_EVENT_EXIT,
                pid,
                ..LifecycleEventWire::default()
            }));
        }
        assert!(!events.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: u64::MAX,
            ..LifecycleEventWire::default()
        }));
        assert_eq!(events.len(), LIFECYCLE_QUEUE_CAPACITY);
        assert_eq!(events.prefix(1)[0].pid, 1);
    }

    #[test]
    fn vfsd_unobserved_fork_exit_burst_never_overflows() {
        let mut events = ProcessEventQueue::new();
        for pid in 50_000..52_000_u64 {
            assert!(events.push_coalescing_unobserved_exit(LifecycleEventWire {
                event: LIFECYCLE_EVENT_FORK,
                pid,
                parent_pid: 1,
                ..LifecycleEventWire::default()
            }));
            assert!(events.push_coalescing_unobserved_exit(LifecycleEventWire {
                event: LIFECYCLE_EVENT_EXIT,
                pid,
                parent_pid: 1,
                ..LifecycleEventWire::default()
            }));
        }
        assert_eq!(events.len(), 0);
    }

    #[test]
    fn syscalld_unobserved_fork_exit_burst_never_overflows() {
        let mut events = ProcessEventQueue::new();
        for pid in 100..20_100_u64 {
            assert!(events.push(LifecycleEventWire {
                event: LIFECYCLE_EVENT_FORK,
                pid,
                parent_pid: 1,
                ..LifecycleEventWire::default()
            }));
            assert!(events.push_coalescing_unobserved_exit(LifecycleEventWire {
                event: LIFECYCLE_EVENT_EXIT,
                pid,
                ..LifecycleEventWire::default()
            }));
        }
        assert_eq!(events.len(), 0);
    }

    #[test]
    fn lifecycle_drain_snapshot_preserves_events_appended_during_copyout() {
        let mut events = ProcessEventQueue::new();
        assert!(events.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 1,
            ..LifecycleEventWire::default()
        }));
        assert!(events.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 2,
            ..LifecycleEventWire::default()
        }));
        let snapshot = events.prefix(1).to_vec();
        assert!(events.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 3,
            ..LifecycleEventWire::default()
        }));

        events.drain_prefix(snapshot.len());

        assert_eq!(events.len(), 2);
        assert_eq!(events.prefix(2)[0].pid, 2);
        assert_eq!(events.prefix(2)[1].pid, 3);
    }

    #[test]
    fn vfsd_overflow_rebases_its_private_queue_only() {
        let mut vfsd = ProcessEventQueue::new();
        assert!(vfsd.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_FORK,
            pid: 9,
            parent_pid: 8,
            ..LifecycleEventWire::default()
        }));
        let overflow = AtomicBool::new(true);
        assert!(lifecycle_overflow_requires_rebase(
            LifecycleConsumer::VfsPolicy,
            &mut vfsd,
            &overflow,
        ));
        assert_eq!(vfsd.len(), 0);
        assert!(!overflow.load(Ordering::Acquire));
    }

    #[test]
    fn lifecycle_fanout_consumers_drain_independently() {
        let event = LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 7,
            ..LifecycleEventWire::default()
        };
        let mut rootd = ProcessEventQueue::new();
        let mut syscalld = ProcessEventQueue::new();
        assert!(rootd.push(event));
        assert!(syscalld.push(event));

        rootd.drain_prefix(1);

        assert_eq!(rootd.len(), 0);
        assert_eq!(syscalld.len(), 1);
        assert_eq!(syscalld.prefix(1)[0].pid, 7);

        let syscalld_overflow = AtomicBool::new(true);
        assert!(lifecycle_overflow_requires_rebase(
            LifecycleConsumer::LinuxSyscallPolicy,
            &mut syscalld,
            &syscalld_overflow,
        ));
        assert_eq!(syscalld.len(), 0);
        assert!(!syscalld_overflow.load(Ordering::Acquire));

        let rootd_overflow = AtomicBool::new(true);
        assert!(rootd.push(event));
        assert!(lifecycle_overflow_requires_rebase(
            LifecycleConsumer::RootSupervisor,
            &mut rootd,
            &rootd_overflow,
        ));
        assert_eq!(rootd.len(), 1);
        assert!(rootd_overflow.load(Ordering::Acquire));
    }

    #[test]
    fn lifecycle_event_wire_layout_is_stable() {
        assert_eq!(core::mem::size_of::<LifecycleEventWire>(), 32);
        assert_eq!(core::mem::offset_of!(LifecycleEventWire, tid), 24);
    }

    #[test]
    fn fork_and_abandoned_fork_reach_both_syscalld_and_vfsd() {
        LifecycleConsumer::LinuxSyscallPolicy.events().lock().clear();
        LifecycleConsumer::VfsPolicy.events().lock().clear();
        LifecycleConsumer::VfsPolicy
            .drain_in_progress()
            .store(false, Ordering::Release);

        // Both syscalld and vfsd drain before every request, so an unobserved
        // fork+exit pair cancels cleanly instead of overflowing either queue.
        record_process_fork(42, 7);
        record_process_fork_abandoned(42);
        assert_eq!(LifecycleConsumer::VfsPolicy.events().lock().len(), 0);
        assert_eq!(
            LifecycleConsumer::LinuxSyscallPolicy.events().lock().len(),
            0
        );

        // While a drain is in progress, producers preserve both events intact.
        LifecycleConsumer::VfsPolicy
            .drain_in_progress()
            .store(true, Ordering::Release);
        record_process_fork(43, 7);
        record_process_fork_abandoned(43);
        LifecycleConsumer::VfsPolicy
            .drain_in_progress()
            .store(false, Ordering::Release);
        let mut events = LifecycleConsumer::VfsPolicy.events().lock();
        assert_eq!(events.len(), 2);
        let slice = events.prefix(2);
        assert_eq!(slice[0].event, LIFECYCLE_EVENT_FORK);
        assert_eq!(slice[0].pid, 43);
        assert_eq!(slice[0].parent_pid, 7);
        assert_eq!(slice[1].event, LIFECYCLE_EVENT_EXIT);
        assert_eq!(slice[1].pid, 43);
        events.drain_prefix(2);
    }

    #[test]
    fn coalesced_unobserved_exit_preserves_prior_reused_pid_exit() {
        let mut queue = LifecycleEventQueue::<8>::new();
        assert!(queue.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 42,
            exit_status: 1,
            ..LifecycleEventWire::default()
        }));
        assert!(queue.push(LifecycleEventWire {
            event: LIFECYCLE_EVENT_FORK,
            pid: 42,
            parent_pid: 7,
            ..LifecycleEventWire::default()
        }));
        assert!(queue.push_coalescing_unobserved_exit(LifecycleEventWire {
            event: LIFECYCLE_EVENT_EXIT,
            pid: 42,
            exit_status: 2,
            ..LifecycleEventWire::default()
        }));
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.prefix(1)[0].event, LIFECYCLE_EVENT_EXIT);
        assert_eq!(queue.prefix(1)[0].pid, 42);
        assert_eq!(queue.prefix(1)[0].exit_status, 1);
    }
}
