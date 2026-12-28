//! Bounded deferred VFS mutation queue, close-ACK batching, and cursor gate.
//!
//! - **Owner:** Compat owns deferred retry custody and foreground cursor-gate
//!   serialization; `vfsd` owns the underlying open file description and
//!   checkpoint ledger.
//! - **Boundary:** Only validated, path-free, bounded-payload mutation and ACK
//!   records enter typed per-object lanes; purge ACKs inherit their original
//!   lane explicitly.
//! - **Lifecycle:** Capture on timeout/malformed/reconcile reply or confirmed
//!   tombstone, claim single in-flight owner (or bounded close-ACK batch),
//!   replay via housekeeping or cursor-gate drain, then settle or re-queue in
//!   the same lane.
//! - **Concurrency:** Fixed-capacity `RingBuffer` under `PENDING_VFS_MUTATIONS`
//!   lock; lock is never held across IPC and empty turns do no discovery.
//! - **Failure:** Queue saturation returns `ENOSPC` (with one reserved retry
//!   slot for in-flight owners and fallback direct ACK before recovery); partial
//!   batch settlement forces a scalar retry turn; dropped ACKs are logged via
//!   bounded telemetry without wedging `in_flight`.
//! - **Forbidden:** No allocate-under-lock growth, lane overtaking across
//!   unsettled settlements, dropped retry custody, or unbounded housekeeping
//!   replay loops.
//! - **Evidence:** `vfs-open-description`, `service-mutation-recovery`, and
//!   `vfs-delegated-description`.
use super::*;
use nucleus_core::util::{
    lockdep::{LockClass, TrackedSpinLock},
    ring::RingBuffer,
};
use rustos_user_abi::syscall::{
    VFS_CLOSE_ACK_BATCH_MAX, VFS_IPC_OP_CHECKPOINT_ACK_BATCH, VfsCloseAck,
};

// One extra storage slot preserves replay ownership while the foreground
// fills ordinary admission capacity with confirmed visibility ACKs.
const PENDING_VFS_MUTATION_CAPACITY: usize = 32 * 1024;
// Each unacknowledged close retains its tombstone and up to eight path
// chunks. Limit ordinary deferred ACK admission well below the 16K vfsd
// checkpoint record limit; leave the larger queue reserved for recovery.
const VFS_DEFERRED_ACK_HIGH_WATER: usize = 256;
const PENDING_VFS_MUTATION_STORAGE_CAPACITY: usize = PENDING_VFS_MUTATION_CAPACITY + 1;
const PENDING_VFS_PAYLOAD_CAPACITY: usize = 64;
pub(super) const HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS: usize = 1;
// The vfsd receiver is shared with foreground callers. The 16-item wire
// bound permits bulk transport but holding the receive turn that long hurt
// caller p99. Keep light queues scalar and bound each catch-up turn.
const CLOSE_ACK_BATCH_BACKLOG: usize = 8;
const CLOSE_ACKS_PER_TURN: usize = 4;
const _: () = assert!(CLOSE_ACKS_PER_TURN <= VFS_CLOSE_ACK_BATCH_MAX);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum VfsMutationLane {
    Description(u64),
    Epoll(u64),
    ProviderObject(u64, u64),
}

impl VfsMutationLane {
    fn for_request(request: &VfsIpcRequest) -> Result<Self, i64> {
        if request.op == VFS_IPC_OP_POLL_QUERY && request.arg0 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT {
            return Ok(if request.arg1 == u64::from(WAITSET_PROVIDER_VFSD) {
                Self::Description(request.arg2)
            } else { Self::ProviderObject(request.arg1, request.arg2) });
        }
        if request.op == VFS_IPC_OP_CHECKPOINT_ACK && request.arg2 == u64::from(VFS_IPC_OP_POLL_QUERY) {
            // A purge ACK carries the original mutation ID, not its target.
            // Its queue owner must inherit the original typed lane explicitly.
            if request.arg3 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT { return Err(LINUX_EINVAL); }
            return Ok(Self::Epoll(request.remote_id));
        }
        Ok(if request.op == VFS_IPC_OP_POLL_QUERY { Self::Epoll(request.remote_id) }
            else { Self::Description(request.remote_id) })
    }
}

#[derive(Clone, Copy)]
pub(super) struct PendingVfsMutation {
    pub(super) lane: VfsMutationLane,
    lane_head: bool,
    pub(super) op: u16,
    fd: u64,
    pub(super) remote_id: u64,
    pub(super) arg0: u64,
    arg1: u64,
    pub(super) arg2: u64,
    arg3: u64,
    flags: u32,
    dirfd: u64,
    pub(super) operation_hi: u64,
    pub(super) operation_lo: u64,
    payload_len: u32,
    payload: [u8; PENDING_VFS_PAYLOAD_CAPACITY],
}

pub(super) const VFS_CURSOR_GATE_SLOTS: usize = 64;
/// A cursor gate wait is a state-mutation transaction wait (`IPC_STATE_MUTATION_HARD_LIMIT_MS`);
/// expiry reports `ETIMEDOUT`, never `EBUSY`.
const VFS_CURSOR_GATE_WAIT_MS: u64 = rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS;

pub(super) enum VfsCursorClaim {
    Claimed,
    Busy,
}

pub(super) struct PendingVfsMutationQueue<const N: usize> {
    entries: RingBuffer<PendingVfsMutation, N>,
    in_flight: Option<PendingVfsMutation>,
    /// A batch retains custody in the physical FIFO prefix. Leaving it in
    /// place preserves duplicate/lane detection and reserves all retry slots.
    close_ack_batch_len: usize,
    retry_scalar_once: bool,
    /// Descriptions whose foreground cursor transaction (prepare, copy, settle)
    /// is open. vfsd refuses a second cursor operation on a prepared
    /// description with EBUSY, so the compat layer serialises them here.
    cursor_owners: [Option<u64>; VFS_CURSOR_GATE_SLOTS],
    /// Exact per-hash-bucket count of `Description(remote_id)` entries present
    /// in `entries` or `in_flight`, so `try_claim_cursor` skips scanning the
    /// queue whenever the bucket is empty.
    desc_lane_counts: [u32; 256],
}

impl<const N: usize> PendingVfsMutationQueue<N> {
    pub(super) const fn new() -> Self {
        Self {
            entries: RingBuffer::new(), in_flight: None, close_ack_batch_len: 0,
            retry_scalar_once: false, cursor_owners: [None; VFS_CURSOR_GATE_SLOTS],
            desc_lane_counts: [0; 256],
        }
    }

    #[inline]
    fn desc_bucket(remote_id: u64) -> usize {
        ((remote_id ^ (remote_id >> 8)) as usize) & 0xff
    }

    #[inline]
    fn inc_desc_lane(&mut self, lane: VfsMutationLane) {
        if let VfsMutationLane::Description(id) = lane {
            let bucket = Self::desc_bucket(id);
            self.desc_lane_counts[bucket] = self.desc_lane_counts[bucket].saturating_add(1);
        }
    }

    #[inline]
    fn dec_desc_lane(&mut self, lane: VfsMutationLane) {
        if let VfsMutationLane::Description(id) = lane {
            let bucket = Self::desc_bucket(id);
            debug_assert!(self.desc_lane_counts[bucket] > 0);
            self.desc_lane_counts[bucket] = self.desc_lane_counts[bucket].saturating_sub(1);
        }
    }

    #[inline]
    fn has_pending_desc(&self, remote_id: u64) -> bool {
        if self.desc_lane_counts[Self::desc_bucket(remote_id)] == 0 {
            return false;
        }
        let lane = VfsMutationLane::Description(remote_id);
        self.any(|entry| entry.lane == lane)
    }

    /// A description is claimable only when no foreground transaction owns it
    /// and no deferred mutation (an unsettled COMMIT/CANCEL, a retained close)
    /// is queued or being replayed for it: vfsd would still see it as prepared.
    pub(super) fn try_claim_cursor(&mut self, remote_id: u64) -> VfsCursorClaim {
        if self.cursor_owners.contains(&Some(remote_id)) || self.has_pending_desc(remote_id) {
            return VfsCursorClaim::Busy;
        }
        match self.cursor_owners.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => { *slot = Some(remote_id); VfsCursorClaim::Claimed }
            None => VfsCursorClaim::Busy,
        }
    }

    pub(super) fn release_cursor(&mut self, remote_id: u64) {
        let slot = self.cursor_owners.iter_mut().find(|slot| **slot == Some(remote_id));
        debug_assert!(slot.is_some(), "cursor gate released without an owner");
        if let Some(slot) = slot { *slot = None; }
    }

    pub(super) fn len(&self) -> usize { self.entries.len() }

    pub(super) fn any(&self, mut predicate: impl FnMut(&PendingVfsMutation) -> bool) -> bool {
        self.in_flight.as_ref().is_some_and(&mut predicate) || self.entries.any(predicate)
    }

    pub(super) fn push(&mut self, mut pending: PendingVfsMutation) -> bool {
        pending.lane_head = !self.any(|entry| entry.lane == pending.lane);
        let pushed = self.entries.push(pending);
        if pushed {
            self.inc_desc_lane(pending.lane);
        }
        pushed
    }

    pub(super) fn claim_close_ack_batch(&mut self) -> Option<([PendingVfsMutation; CLOSE_ACKS_PER_TURN], usize)> {
        if self.in_flight.is_some() || self.close_ack_batch_len != 0 {
            return None;
        }
        if core::mem::take(&mut self.retry_scalar_once) {
            return None;
        }
        let head = self.entries.peek()?;
        if !head.is_close_ack_head() || self.entries.len() < 2 {
            return None;
        }
        let mut batch = [head; CLOSE_ACKS_PER_TURN];
        let copied = self.entries.copy_into(&mut batch);
        let count = batch[..copied].iter().take_while(|entry| entry.is_close_ack_head()).count();
        if count < 2 {
            return None;
        }
        self.close_ack_batch_len = count;
        Some((batch, count))
    }

    pub(super) fn finish_close_ack_batch(&mut self, settled: u64) -> usize {
        let count = core::mem::take(&mut self.close_ack_batch_len);
        assert!(
            (2..=CLOSE_ACKS_PER_TURN).contains(&count)
                && settled >> count == 0
                && self.entries.len() >= count
        );
        let mut completed = 0usize;
        for i in 0..count {
            let Some(pending) = self.entries.pop() else {
                self.retry_scalar_once = true;
                return completed;
            };
            assert!(pending.is_close_ack_head());
            let acked = settled & (1 << i) != 0;
            self.in_flight = Some(pending);
            self.finish(pending, (!acked).then_some(pending));
            if acked {
                completed += 1;
            }
        }
        // Mixed-version providers or partial failure must not starve scalar
        // replay; validated successes are never put back in custody.
        self.retry_scalar_once = completed != count;
        completed
    }

    /// Claims the single replay owner for the first lane head (optionally of
    /// one lane). Returns `None` while another replayer holds the owner.
    pub(super) fn pop(&mut self, lane: Option<VfsMutationLane>) -> Option<PendingVfsMutation> {
        if self.in_flight.is_some() || self.close_ack_batch_len != 0 { return None; }
        let pending = self.entries.remove_first(|entry| entry.lane_head && lane.is_none_or(|lane| entry.lane == lane));
        assert!(pending.is_some() || lane.is_some() || self.entries.is_empty(), "nonempty VFS queue needs a lane head");
        self.in_flight = pending;
        pending
    }

    pub(super) fn finish(&mut self, pending: PendingVfsMutation, retry: Option<PendingVfsMutation>) {
        assert!(self.in_flight.is_some(), "VFS replay must retain its in-flight owner");
        let Some(held) = self.in_flight.take() else {
            return;
        };
        assert!((held.op, held.lane, held.operation_hi, held.operation_lo) ==
            (pending.op, pending.lane, pending.operation_hi, pending.operation_lo));
        self.dec_desc_lane(held.lane);
        let from_retry = retry.is_some();
        let next = retry.or_else(|| self.entries.remove_first(|entry| entry.lane == pending.lane));
        if let Some(mut next) = next {
            assert_eq!(next.lane, pending.lane, "replacement must stay in its typed lane");
            next.lane_head = true;
            // Only lane heads rotate. Followers retain order and cannot
            // overtake a settlement whose response alone may have been lost.
            assert!(self.entries.push(next), "popped vfs mutation must have retry capacity");
            if from_retry {
                self.inc_desc_lane(next.lane);
            }
        }
    }
}

pub(super) static PENDING_VFS_MUTATIONS: TrackedSpinLock<
    PendingVfsMutationQueue<PENDING_VFS_MUTATION_STORAGE_CAPACITY>,
    { LockClass::VfsDeferredMutation as u8 },
> = TrackedSpinLock::new(PendingVfsMutationQueue::new());

pub(super) fn vfs_checkpoint_ack_required(request: &VfsIpcRequest) -> bool {
    request.op == VFS_IPC_OP_CLOSE
        || request.op == VFS_IPC_OP_POLL_QUERY
            && (request.arg0 == VFS_POLL_QUERY_EPOLL_RETIRE
                || request.arg0 == VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
                || request.arg0 == VFS_POLL_QUERY_EPOLL_CTL
                    && request.arg1 == linux_abi::EPOLL_CTL_DEL)
}

fn settle_delegated_vfs_close(request: &VfsIpcRequest) -> bool {
    request.op == VFS_IPC_OP_CLOSE && multitask::acknowledge_vfs_description(
        request.remote_id, request.operation_hi, request.operation_lo,
    )
}

fn record_vfs_checkpoint_ack_drop(original: &VfsIpcRequest, errno: i64) {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; bounds critical telemetry volume under queue saturation.
    if RECORDED.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 32 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "vfs-checkpoint-ack-dropped",
            (u64::from(original.op) << 32) | (original.remote_id & 0xffff_ffff),
            errno.unsigned_abs(),
        );
    }
}

pub(super) fn acknowledge_vfs_checkpoint_mutation(original: &VfsIpcRequest) -> Result<(), i64> {
    // The authenticated reply has been decoded and final CLOSE confirmed.
    // The delegated ledger can now forget this exact terminal receipt in
    // place. No provider policy, refund or live handle is touched here.
    if settle_delegated_vfs_close(original) {
        return Ok(());
    }
    let ack = vfs_checkpoint_ack_request(original);
    let pending = match PendingVfsMutation::capture_ack(original, &ack) {
        Ok(pending) => pending,
        Err(errno) => {
            record_vfs_checkpoint_ack_drop(original, errno);
            return Err(errno);
        }
    };
    // The mutation is already confirmed; the ACK only releases replay
    // custody. Hand it off to the ordered maintenance queue on the common
    // path rather than making the successful caller wait on compaction.
    if enqueue_captured_vfs_mutation_bounded(pending, Some(VFS_DEFERRED_ACK_HIGH_WATER)).is_ok() {
        return Ok(());
    }
    // The exact same synchronous fallback also applies before deferred
    // visible closings can exhaust the independent checkpoint ledger.
    // A visibility ACK mutates custody and requires a state-mutation lease.
    let err = match ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        as_bytes(ack.as_ref()),
        vfs_request_service_class(&ack),
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    ) {
        Ok(bytes) => match decode_and_check_vfs_reply(ack.op, &bytes) {
            Ok(()) => return Ok(()),
            Err(errno) => errno,
        },
        Err(errno) => errno,
    };
    if let Err(enqueue_err) = enqueue_captured_vfs_mutation(pending) {
        record_vfs_checkpoint_ack_drop(original, enqueue_err);
        return Err(enqueue_err);
    }
    Err(err)
}

fn vfs_checkpoint_ack_request(original: &VfsIpcRequest) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut ack = new_vfs_request(VFS_IPC_OP_CHECKPOINT_ACK);
    ack.remote_id = original.remote_id;
    ack.arg0 = original.operation_hi;
    ack.arg1 = original.operation_lo;
    ack.arg2 = u64::from(original.op);
    ack.arg3 = if original.op == VFS_IPC_OP_POLL_QUERY {
        original.arg0
    } else {
        0
    };
    ack
}

pub fn settle_vfs_cursor_mutation(prepared: &VfsIpcRequest, commit: bool) -> Result<(), i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CURSOR_SETTLE);
    request.fd = prepared.fd;
    request.remote_id = prepared.remote_id;
    request.arg0 = prepared.operation_hi;
    request.arg1 = prepared.operation_lo;
    request.arg2 = if commit {
        VFS_CURSOR_SETTLE_COMMIT
    } else {
        VFS_CURSOR_SETTLE_CANCEL
    };
    let response = call_vfs_ipc_request_with_timeout(&request,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS)?;
    ensure_vfs_status(&response)
}

/// Explicitly synchronizes a dirty kernel-owned regular-file cursor to `vfsd`
/// (`VFS_CURSOR_SETTLE_SYNC`). Returns the settled cursor confirmed by `vfsd`.
pub fn settle_vfs_cursor_sync(fd: u64, remote_id: u64, cursor: u64) -> Result<u64, i64> {
    if cursor > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_CURSOR_SETTLE);
    request.fd = fd;
    request.remote_id = remote_id;
    request.arg0 = cursor;
    request.arg1 = 0;
    request.arg2 = VFS_CURSOR_SETTLE_SYNC;
    request.arg3 = 0;
    let response = call_vfs_ipc_request_with_timeout(
        &request,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )?;
    ensure_vfs_status(&response)?;
    Ok(response.value)
}

impl PendingVfsMutation {
    fn is_close_ack_head(&self) -> bool {
        self.lane_head && self.op == VFS_IPC_OP_CHECKPOINT_ACK
            && self.arg2 == u64::from(VFS_IPC_OP_CLOSE) && self.payload_len == 0
    }

    pub(super) fn capture(request: &VfsIpcRequest) -> Result<Self, i64> {
        Self::capture_in_lane(request, VfsMutationLane::for_request(request)?)
    }

    pub(super) fn capture_ack(original: &VfsIpcRequest, ack: &VfsIpcRequest) -> Result<Self, i64> {
        if !vfs_checkpoint_ack_required(original) || ack.op != VFS_IPC_OP_CHECKPOINT_ACK
            || (ack.arg0, ack.arg1) != (original.operation_hi, original.operation_lo)
            || ack.remote_id != original.remote_id || ack.arg2 != u64::from(original.op)
            || ack.arg3 != if original.op == VFS_IPC_OP_POLL_QUERY { original.arg0 } else { 0 }
        { return Err(LINUX_EINVAL); }
        Self::capture_in_lane(ack, VfsMutationLane::for_request(original)?)
    }

    fn capture_in_lane(request: &VfsIpcRequest, lane: VfsMutationLane) -> Result<Self, i64> {
        let payload_len = request.payload_len as usize;
        if payload_len > PENDING_VFS_PAYLOAD_CAPACITY || request.path_len != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut payload = [0_u8; PENDING_VFS_PAYLOAD_CAPACITY];
        payload[..payload_len].copy_from_slice(&request.payload[..payload_len]);
        Ok(Self {
            lane, lane_head: true,
            op: request.op, fd: request.fd, remote_id: request.remote_id,
            arg0: request.arg0, arg1: request.arg1, arg2: request.arg2, arg3: request.arg3,
            flags: request.flags, dirfd: request.dirfd,
            operation_hi: request.operation_hi, operation_lo: request.operation_lo,
            payload_len: request.payload_len, payload,
        })
    }

    pub(super) fn restore_into(&self, request: &mut VfsIpcRequest) {
        request.op = self.op;
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = self.arg0;
        request.arg1 = self.arg1;
        request.arg2 = self.arg2;
        request.arg3 = self.arg3;
        request.flags = self.flags;
        request.dirfd = self.dirfd;
        request.operation_hi = self.operation_hi;
        request.operation_lo = self.operation_lo;
        request.payload_len = self.payload_len;
        request.payload[..self.payload_len as usize].copy_from_slice(&self.payload[..self.payload_len as usize]);
    }
}

pub(super) fn retry_vfs_mutation_later<const N: usize>(queue: &mut PendingVfsMutationQueue<N>, pending: PendingVfsMutation) {
    // Retain this lane's first owner, allowing other lanes to progress.
    queue.finish(pending, Some(pending));
}

pub(super) fn enqueue_pending_vfs_mutation(request: &VfsIpcRequest) -> Result<(), i64> {
    enqueue_captured_vfs_mutation(PendingVfsMutation::capture(request)?)
}

fn enqueue_captured_vfs_mutation(pending: PendingVfsMutation) -> Result<(), i64> {
    enqueue_captured_vfs_mutation_bounded(pending, None)
}

fn enqueue_captured_vfs_mutation_bounded(pending: PendingVfsMutation, ack_limit: Option<usize>) -> Result<(), i64> {
    let admitted = admit_deferred_vfs(&mut *PENDING_VFS_MUTATIONS.lock(), pending, PENDING_VFS_MUTATION_CAPACITY, ack_limit)?;
    if admitted { multitask::kick_service_cleanup(); }
    Ok(())
}

pub(super) fn admit_deferred_vfs<const N: usize>(
    queue: &mut PendingVfsMutationQueue<N>, pending: PendingVfsMutation, capacity: usize, ack_limit: Option<usize>,
) -> Result<bool, i64> {
    let request = &pending;
    if queue.any(|entry| {
        if request.op == VFS_IPC_OP_CHECKPOINT_ACK {
            entry.op == VFS_IPC_OP_CHECKPOINT_ACK
                && entry.lane == request.lane
                && entry.arg0 == request.arg0
                && entry.arg1 == request.arg1
                && entry.arg2 == request.arg2
                && entry.arg3 == request.arg3
        } else {
            entry.operation_hi == request.operation_hi && entry.operation_lo == request.operation_lo
        }
    }) {
        return Ok(false);
    }
    if queue.len() >= capacity || ack_limit.is_some_and(|limit| {
        debug_assert_eq!(pending.op, VFS_IPC_OP_CHECKPOINT_ACK);
        // A same-lane ACK must still follow an existing deferred operation.
        queue.len() >= limit && !queue.any(|entry| entry.lane == pending.lane)
    }) {
        return Err(LINUX_ENOSPC);
    }
    let admitted = queue.push(pending);
    assert!(admitted, "vfs mutation admission capacity must be reserved");
    Ok(true)
}

pub(in crate::user::syscall::linux::service_ops) fn service_deferred_vfs_mutations() -> usize {
    let batch = if option_env!("RUSTOS_VFS_CLOSE_ACK_SCALAR").is_none() {
        let mut queue = PENDING_VFS_MUTATIONS.lock();
        if queue.len() >= CLOSE_ACK_BATCH_BACKLOG {
            queue.claim_close_ack_batch()
        } else {
            None
        }
    } else {
        None
    };
    if let Some((batch, count)) = batch {
        // The queue guard is dropped before entering the provider. Until the
        // result is validated, every receipt in the prefix is still ours.
        let mask = exchange_vfs_close_ack_batch(&batch[..count]).unwrap_or(0);
        if option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
            && rustos_user_abi::syscall::vfs_sample_control_description(batch[0].remote_id)
        {
            crate::debug::write_debugcon_only_line(alloc::format!(
                "vfs-ack-batch count={count} settled={}", mask.count_ones()
            ).as_bytes());
        }
        let settled = PENDING_VFS_MUTATIONS.lock().finish_close_ack_batch(mask);
        if settled != 0 {
            multitask::notify_resource(multitask::RES_VFS_CURSOR);
        }
        return settled;
    }
    drain_pending_vfs_mutations()
}

fn exchange_vfs_close_ack_batch(batch: &[PendingVfsMutation]) -> Result<u64, i64> {
    let mut request = new_vfs_request(VFS_IPC_OP_CHECKPOINT_ACK_BATCH);
    request.payload_len = (batch.len() * VfsCloseAck::BYTES) as u32;
    for (pending, dst) in batch.iter().zip(request.payload.chunks_exact_mut(VfsCloseAck::BYTES)) {
        dst.copy_from_slice(&VfsCloseAck {
            remote_id: pending.remote_id,
            operation_hi: pending.arg0,
            operation_lo: pending.arg1,
        }.to_bytes());
    }
    let response = ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        as_bytes(request.as_ref()),
        ipc_ops::ServiceIpcClass::StateMutation,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )?;
    let response = decode_vfs_reply(request.op, response)?;
    ensure_vfs_status(&response)?;
    if response.payload_len != 0 || response.aux != 0 || response.remote_id != 0
        || response.handle_kind != 0 || response.value >> batch.len() != 0
    {
        return Err(LINUX_EINVAL);
    }
    Ok(response.value)
}

fn drain_pending_vfs_mutations() -> usize {
    // This path is owned by the dedicated Ring 3 service-cleanup task, not
    // a foreground syscall tail. Keep one transaction per yielded turn, but
    // give that transaction the normal bounded control deadline. A 1 ms
    // cancel/retry loop was shorter than an SMP service round-trip: vfsd then
    // consumed an endless stream of already-revoked replies and starved boot.
    let mut attempted = 0usize;
    for _ in 0..HOUSEKEEPING_VFS_MAINTENANCE_ATTEMPTS {
        match replay_pending_vfs_mutation(None) {
            Some(true) => attempted += 1,
            Some(false) | None => return attempted,
        }
    }
    attempted
}

/// Replays one lane head. `None`: nothing to replay (empty, or another
/// replayer owns the queue); `Some(true)`: settled; `Some(false)`: the lane
/// head failed and was parked for a later attempt.
fn replay_pending_vfs_mutation(lane: Option<VfsMutationLane>) -> Option<bool> {
    let pending = PENDING_VFS_MUTATIONS.lock().pop(lane)?;
    let mut request = new_vfs_request(pending.op);
    pending.restore_into(&mut request);
    let completed = ipc_ops::call_service_endpoint_with_class_deadline(
        IPC_SERVICE_VFSD,
        vfs_request_wire(&request, as_bytes(request.as_ref())),
        ipc_ops::ServiceIpcClass::StateMutation,
        rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS,
    )
    .ok()
    .is_some_and(|bytes| decode_and_check_vfs_reply(request.op, &bytes).is_ok());
    if !completed {
        retry_vfs_mutation_later(&mut *PENDING_VFS_MUTATIONS.lock(), pending);
        return Some(false);
    }
    let next = if vfs_checkpoint_ack_required(&request) && !settle_delegated_vfs_close(&request) {
        // Replace the confirmed mutation by its exact ACK in the same
        // lane, using the reserved retry slot rather than fresh admission.
        let ack = vfs_checkpoint_ack_request(&request);
        match PendingVfsMutation::capture_ack(&request, &ack) {
            Ok(captured) => Some(captured),
            Err(errno) => {
                record_vfs_checkpoint_ack_drop(&request, errno);
                None
            }
        }
    } else { None };
    PENDING_VFS_MUTATIONS.lock().finish(pending, next);
    multitask::notify_resource(multitask::RES_VFS_CURSOR);
    Some(true)
}

/// Foreground ownership of one open file description's cursor, held from the
/// prepared vfsd request through the user copy and its COMMIT/CANCEL.
pub(in crate::user::syscall::linux::service_ops) struct VfsCursorGate(u64);

impl Drop for VfsCursorGate {
    fn drop(&mut self) {
        PENDING_VFS_MUTATIONS.lock().release_cursor(self.0);
        multitask::notify_resource(multitask::RES_VFS_CURSOR);
    }
}

/// Orders a cursor-mutating syscall after every earlier transaction on the
/// description: other foreground users and any unsettled deferred mutation.
/// Reconciliation is driven here rather than left to housekeeping latency,
/// because vfsd would answer the next cursor operation with EBUSY.
pub(in crate::user::syscall::linux::service_ops) fn acquire_vfs_cursor_gate(remote_id: u64) -> Result<VfsCursorGate, i64> {
    let mut deadline_ns = 0_u64;
    loop {
        let snap = multitask::snapshot_resource_epochs();
        if matches!(PENDING_VFS_MUTATIONS.lock().try_claim_cursor(remote_id), VfsCursorClaim::Claimed) {
            return Ok(VfsCursorGate(remote_id));
        }
        let now_ns = crate::arch::clock::monotonic_nanos();
        if deadline_ns == 0 {
            deadline_ns = now_ns.saturating_add(VFS_CURSOR_GATE_WAIT_MS.saturating_mul(1_000_000));
        }
        if now_ns >= deadline_ns {
            return Err(LINUX_ETIMEDOUT);
        }
        match replay_pending_vfs_mutation(Some(VfsMutationLane::Description(remote_id))) {
            Some(true) => continue,
            Some(false) => {
                let step = now_ns.saturating_add(1_000_000).min(deadline_ns);
                let _ = multitask::wait_for_resource_change(multitask::RES_VFS_CURSOR, &snap, step);
            }
            None => {
                let step = now_ns.saturating_add(25_000_000).min(deadline_ns);
                let _ = multitask::wait_for_resource_change(multitask::RES_VFS_CURSOR, &snap, step);
            }
        }
    }
}
