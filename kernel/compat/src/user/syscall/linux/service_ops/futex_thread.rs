//! Scheduler-local Linux futex wait, wake, requeue, and owner-death substrate.
//!
//! - **Owner:** Compat owns fixed Linux futex semantics; `kernel-ps` owns task
//!   blocking and process-generation user memory.
//! - **Boundary:** User addresses, futex words, flags, counts, robust lists, and
//!   deadlines are untrusted.
//! - **Lifecycle:** Validate/arm, pin the exact mapping generation, atomically
//!   compare-and-register, commit, wake/requeue/timeout/signal, remove, and
//!   exit cleanup.
//! - **Concurrency:** Exact mapping state is retained before the futex shard
//!   owner; waiter storage is sharded into cache-padded per-bucket locks,
//!   grows outside raw spinlocks, and never calls policy IPC in the transaction.
//! - **Failure:** Lost-wake races, timeout, signal, requeue overlap, exec,
//!   task exit, and bounded owner-death traversal converge without stale waiters.
//! - **Forbidden:** No syscalld hot-path call, unbounded robust-list walk,
//!   address-only waiter identity, or removal before wake ownership settles.
//! - **Evidence:** `futex-wait-lifecycle`.
use super::*;
use crate::arch::rtc::Deadline;
use nucleus_core::util::cache_padded::CachePadded;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use x86_64::VirtAddr;

const ROBUST_LIST_HEAD_SIZE: u64 = 24;
const ROBUST_LIST_LIMIT: usize = 2_048;
const ROBUST_CMPXCHG_RETRY_LIMIT: usize = 64;
const FUTEX_WAKE_OP_CAS_RETRY_LIMIT: usize = 64;
const FUTEX_WAKE_OP_OUTER_RETRY_LIMIT: usize = 64;
const FUTEX_WAITERS_BIT: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED_BIT: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;
const ROBUST_LIST_PI_BIT: u64 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FutexKey {
    /// Process-private rendezvous identity.
    Private {
        mm_generation: u64,
        address_space_root: u64,
        uaddr: u64,
    },
    /// Stable object/generation plus byte offset, independent of VA and PFN.
    Shared {
        backing: multitask::SharedFutexBackingKey,
    },
}

#[derive(Clone, Copy, Debug)]
struct FutexWaiter {
    key: FutexKey,
    task_id: u64,
    bitset: u32,
}

const FUTEX_SHARD_COUNT: usize = 64;
const FUTEX_TASK_BUCKETS: usize = 64;
const FUTEX_EMPTY: u32 = u32::MAX;

static FUTEX_TASK_BUCKET_COUNTS: [core::sync::atomic::AtomicU32; FUTEX_TASK_BUCKETS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; FUTEX_TASK_BUCKETS];
/// Bit `i` is set iff shard `i` currently holds at least one live waiter.
static FUTEX_SHARD_NONEMPTY: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Incremented under both ascending shard locks on every cross-shard requeue so
/// `take_futex_waiter` can detect a task moving across shards during its scan.
static FUTEX_REQUEUE_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline]
fn futex_shard_index(key: FutexKey) -> usize {
    let h = match key {
        FutexKey::Private {
            mm_generation,
            address_space_root,
            uaddr,
        } => {
            mm_generation.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ address_space_root.wrapping_mul(0xBF58_476D_1CE4_E5B9)
                ^ uaddr.wrapping_mul(0x94D0_49BB_1331_11EB)
        }
        FutexKey::Shared { backing } => match backing {
            multitask::SharedFutexBackingKey::Memfd {
                object_id,
                byte_offset,
            } => {
                object_id.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ byte_offset.wrapping_mul(0xBF58_476D_1CE4_E5B9)
            }
            multitask::SharedFutexBackingKey::SharedRegion {
                region_id,
                byte_offset,
            } => {
                region_id.wrapping_mul(0x94D0_49BB_1331_11EB)
                    ^ byte_offset.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            }
        },
    };
    ((h ^ (h >> 32)) as usize) & (FUTEX_SHARD_COUNT - 1)
}

#[inline]
fn futex_task_bucket(task_id: u64) -> usize {
    (task_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - 6)) as usize
}

#[derive(Clone, Copy)]
struct FutexSlot {
    waiter: FutexWaiter,
    prev: u32,
    next: u32,
    free_next: u32,
}

impl FutexSlot {
    const EMPTY: Self = Self {
        waiter: FutexWaiter {
            key: FutexKey::Private {
                mm_generation: 0,
                address_space_root: 0,
                uaddr: 0,
            },
            task_id: 0,
            bitset: 0,
        },
        prev: FUTEX_EMPTY,
        next: FUTEX_EMPTY,
        free_next: FUTEX_EMPTY,
    };
}

struct FutexShard {
    slots: alloc::vec::Vec<FutexSlot>,
    head: u32,
    free_head: u32,
    live_count: usize,
    free_count: usize,
}

impl FutexShard {
    const fn new() -> Self {
        Self {
            slots: alloc::vec::Vec::new(),
            head: FUTEX_EMPTY,
            free_head: FUTEX_EMPTY,
            live_count: 0,
            free_count: 0,
        }
    }

    #[inline]
    fn available_without_alloc(&self) -> usize {
        self.free_count
            .saturating_add(self.slots.capacity().saturating_sub(self.slots.len()))
    }

    fn link_slot(&mut self, shard_idx: usize, slot: u32, waiter: FutexWaiter) {
        let head = self.head;
        self.slots[slot as usize] = FutexSlot {
            waiter,
            prev: FUTEX_EMPTY,
            next: head,
            free_next: FUTEX_EMPTY,
        };
        if head != FUTEX_EMPTY {
            self.slots[head as usize].prev = slot;
        }
        self.head = slot;
        self.live_count += 1;
        if self.live_count == 1 {
            // ORDERING: Release publishes nonempty shard bit after linking.
            FUTEX_SHARD_NONEMPTY.fetch_or(1u64 << shard_idx, core::sync::atomic::Ordering::Release);
        }
        let tb = futex_task_bucket(waiter.task_id);
        // ORDERING: Release publishes task-bucket occupancy after linking.
        FUTEX_TASK_BUCKET_COUNTS[tb].fetch_add(1, core::sync::atomic::Ordering::Release);
    }

    fn remove_slot(&mut self, shard_idx: usize, slot: u32) -> FutexWaiter {
        let entry = self.slots[slot as usize];
        if entry.prev != FUTEX_EMPTY {
            self.slots[entry.prev as usize].next = entry.next;
        } else {
            self.head = entry.next;
        }
        if entry.next != FUTEX_EMPTY {
            self.slots[entry.next as usize].prev = entry.prev;
        }
        self.slots[slot as usize].prev = FUTEX_EMPTY;
        self.slots[slot as usize].next = FUTEX_EMPTY;
        self.slots[slot as usize].free_next = self.free_head;
        self.free_head = slot;
        self.free_count += 1;
        self.live_count -= 1;
        if self.live_count == 0 {
            // ORDERING: Release clears nonempty bit only after last slot unlinks.
            FUTEX_SHARD_NONEMPTY
                .fetch_and(!(1u64 << shard_idx), core::sync::atomic::Ordering::Release);
        }
        let tb = futex_task_bucket(entry.waiter.task_id);
        // ORDERING: Release publishes reduced occupancy after unlinking.
        FUTEX_TASK_BUCKET_COUNTS[tb].fetch_sub(1, core::sync::atomic::Ordering::Release);
        entry.waiter
    }

    /// Inserts `waiter` without invoking the heap allocator while locked.
    /// Returns `Ok(())` on success, or `Err(needed_cap)` when `spare` must be
    /// grown outside the lock before retrying.
    fn try_insert_with_spare(
        &mut self,
        shard_idx: usize,
        waiter: FutexWaiter,
        spare: &mut alloc::vec::Vec<FutexSlot>,
    ) -> Result<(), usize> {
        let _ = self.take_task(shard_idx, waiter.task_id);
        let slot = if self.free_head != FUTEX_EMPTY {
            let slot = self.free_head;
            self.free_head = self.slots[slot as usize].free_next;
            self.free_count -= 1;
            slot
        } else {
            if self.slots.len() == self.slots.capacity() {
                if spare.capacity() <= self.slots.len() {
                    return Err(self.slots.len().saturating_mul(2).max(16));
                }
                spare.clear();
                spare.extend_from_slice(self.slots.as_slice());
                core::mem::swap(&mut self.slots, spare);
            }
            let slot = self.slots.len() as u32;
            self.slots.push(FutexSlot::EMPTY);
            slot
        };
        self.link_slot(shard_idx, slot, waiter);
        Ok(())
    }

    /// Ensures this shard can accept `extra` additional inserts without
    /// allocating, swapping in `spare` if needed.
    fn ensure_capacity_with_spare(
        &mut self,
        extra: usize,
        spare: &mut alloc::vec::Vec<FutexSlot>,
    ) -> Result<(), usize> {
        if self.available_without_alloc() >= extra {
            return Ok(());
        }
        let needed_len = self
            .slots
            .len()
            .saturating_add(extra.saturating_sub(self.free_count));
        if spare.capacity() < needed_len {
            return Err(needed_len.next_power_of_two().max(16));
        }
        spare.clear();
        spare.extend_from_slice(self.slots.as_slice());
        core::mem::swap(&mut self.slots, spare);
        Ok(())
    }

    fn take_task(&mut self, shard_idx: usize, task_id: u64) -> bool {
        let mut cursor = self.head;
        let mut removed = false;
        while cursor != FUTEX_EMPTY {
            let next = self.slots[cursor as usize].next;
            if self.slots[cursor as usize].waiter.task_id == task_id {
                let _ = self.remove_slot(shard_idx, cursor);
                removed = true;
            }
            cursor = next;
        }
        removed
    }

    fn select_same_shard(
        &mut self,
        shard_idx: usize,
        from_key: FutexKey,
        to_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        bitset: u32,
        task_ids: &mut [u64],
    ) -> (usize, usize) {
        if max_wake == 0 && max_requeue == 0 {
            return (0, 0);
        }
        let mut wake_count = 0usize;
        let mut requeue_count = 0usize;
        let max_wake = max_wake.min(task_ids.len());
        let mut cursor = self.head;
        while cursor != FUTEX_EMPTY {
            let next = self.slots[cursor as usize].next;
            let waiter = self.slots[cursor as usize].waiter;
            if waiter.key == from_key && (waiter.bitset & bitset) != 0 {
                if wake_count < max_wake {
                    task_ids[wake_count] = waiter.task_id;
                    let _ = self.remove_slot(shard_idx, cursor);
                    wake_count += 1;
                } else if requeue_count < max_requeue {
                    self.slots[cursor as usize].waiter.key = to_key;
                    requeue_count += 1;
                } else {
                    break;
                }
            }
            cursor = next;
        }
        (wake_count, requeue_count)
    }

    fn select_requeue_to_peer(
        &mut self,
        from_idx: usize,
        to_shard: &mut Self,
        to_idx: usize,
        from_key: FutexKey,
        to_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        bitset: u32,
        task_ids: &mut [u64],
        to_spare: &mut alloc::vec::Vec<FutexSlot>,
    ) -> Result<(usize, usize), usize> {
        if max_wake == 0 && max_requeue == 0 {
            return Ok((0, 0));
        }
        let max_wake = max_wake.min(task_ids.len());
        let requeue_bound = max_requeue.min(self.live_count);
        if requeue_bound != 0 {
            to_shard.ensure_capacity_with_spare(requeue_bound, to_spare)?;
        }
        let mut wake_count = 0usize;
        let mut requeue_count = 0usize;
        let mut cursor = self.head;
        while cursor != FUTEX_EMPTY {
            let next = self.slots[cursor as usize].next;
            let waiter = self.slots[cursor as usize].waiter;
            if waiter.key == from_key && (waiter.bitset & bitset) != 0 {
                if wake_count < max_wake {
                    task_ids[wake_count] = waiter.task_id;
                    let _ = self.remove_slot(from_idx, cursor);
                    wake_count += 1;
                } else if requeue_count < max_requeue {
                    let mut moved = self.remove_slot(from_idx, cursor);
                    moved.key = to_key;
                    let inserted = to_shard.try_insert_with_spare(to_idx, moved, to_spare);
                    debug_assert!(inserted.is_ok(), "pre-sized destination shard must not fail");
                    requeue_count += 1;
                } else {
                    break;
                }
            }
            cursor = next;
        }
        if requeue_count != 0 {
            // ORDERING: Release publishes cross-shard move while both shards are locked.
            FUTEX_REQUEUE_SEQ.fetch_add(1, core::sync::atomic::Ordering::Release);
        }
        Ok((wake_count, requeue_count))
    }
}

const INLINE_WAKE_CAP: usize = 16;

enum WakeTaskBuf {
    Inline([u64; INLINE_WAKE_CAP]),
    Heap(alloc::vec::Vec<u64>),
}

impl WakeTaskBuf {
    fn new() -> Self {
        Self::Inline([0; INLINE_WAKE_CAP])
    }

    fn covers(&self, max_wake: usize, slot_bound: usize) -> bool {
        self.as_slice().len() >= max_wake.min(slot_bound)
    }

    fn grow(&mut self, max_wake: usize, slot_bound: usize) -> Result<(), i64> {
        if self.covers(max_wake, slot_bound) {
            return Ok(());
        }
        let cap = max_wake.min(slot_bound.saturating_add(64));
        let mut vec = alloc::vec::Vec::new();
        vec.try_reserve_exact(cap).map_err(|_| LINUX_ENOMEM)?;
        vec.resize(cap, 0);
        *self = Self::Heap(vec);
        Ok(())
    }

    fn as_mut_slice(&mut self) -> &mut [u64] {
        match self {
            Self::Inline(buf) => buf.as_mut_slice(),
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }

    fn as_slice(&self) -> &[u64] {
        match self {
            Self::Inline(buf) => buf.as_slice(),
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

static FUTEX_SHARDS: [CachePadded<TrackedSpinLock<FutexShard, { LockClass::FutexWaiter as u8 }>>;
    FUTEX_SHARD_COUNT] =
    [const { CachePadded::new(TrackedSpinLock::new(FutexShard::new())) }; FUTEX_SHARD_COUNT];

fn reserve_spare_slots(spare: &mut alloc::vec::Vec<FutexSlot>, cap: usize) -> Result<(), i64> {
    if cap >= FUTEX_EMPTY as usize {
        return Err(LINUX_ENOMEM);
    }
    if spare.capacity() < cap {
        spare.clear();
        spare.try_reserve_exact(cap).map_err(|_| LINUX_ENOMEM)?;
    }
    Ok(())
}

// Futex opcode/flag admission is part of the scheduler wait/wake substrate.
// Keep it local and allocation-free: putting a synchronous policy-service
// call before waiter/deadline registration can stall every userspace mutex and
// lets an unpark race ahead of the target's waiter installation.
/// Bounded retries of a futex whose word was transiently copy-on-write.
const FUTEX_COW_RETRIES: u32 = 16;

pub fn futex_impl(uaddr: u64, op: u64, val: u64, timeout_ptr: u64, uaddr2: u64, val3: u64) -> u64 {
    // `op` is a C `int`; the register's upper half is not ABI.
    let op = op as u32 as u64;
    // Linux rejects an unknown op (ENOSYS) and a zero bitset (EINVAL) before
    // it looks at the futex address, so alignment is checked last.
    if let Err(errno) = validate_futex_policy_locally(op, val3) {
        return linux_errno(errno);
    }
    if (uaddr & 0x3) != 0 {
        return linux_errno(LINUX_EINVAL);
    }
    let cmd = op & linux_abi::FUTEX_CMD_MASK;
    let dispatch = || match cmd {
        c if c == linux_abi::FUTEX_WAIT => futex_wait(
            uaddr,
            val as u32,
            timeout_ptr,
            linux_abi::FUTEX_BITSET_MATCH_ANY,
            op,
        ),
        c if c == linux_abi::FUTEX_WAIT_BITSET => {
            let bitset = val3 as u32;
            futex_wait(uaddr, val as u32, timeout_ptr, bitset, op)
        }
        c if c == linux_abi::FUTEX_WAKE => {
            futex_wake(uaddr, val, linux_abi::FUTEX_BITSET_MATCH_ANY, op)
        }
        c if c == linux_abi::FUTEX_WAKE_BITSET => {
            let bitset = val3 as u32;
            futex_wake(uaddr, val, bitset, op)
        }
        c if c == linux_abi::FUTEX_REQUEUE => futex_requeue(uaddr, val, timeout_ptr, uaddr2, op),
        c if c == linux_abi::FUTEX_CMP_REQUEUE => {
            futex_cmp_requeue(uaddr, val, timeout_ptr, uaddr2, val3, op)
        }
        c if c == linux_abi::FUTEX_WAKE_OP => {
            futex_wake_op(uaddr, val, timeout_ptr, uaddr2, val3, op)
        }
        _ => Err(LINUX_ENOSYS),
    };
    let mut result = dispatch();
    // Private wait and wake admit readable pages without breaking COW.
    // The remaining operations still use the existing writable admission;
    // a concurrent fork can temporarily downgrade the parent mapping.
    // Resolve that through the owner before retrying. EFAULT was reported
    // before queue mutation or successful atomic publication.
    let private_wait = op & linux_abi::FUTEX_PRIVATE_FLAG != 0
        && (cmd == linux_abi::FUTEX_WAIT || cmd == linux_abi::FUTEX_WAIT_BITSET);
    let private_wake = op & linux_abi::FUTEX_PRIVATE_FLAG != 0
        && (cmd == linux_abi::FUTEX_WAKE || cmd == linux_abi::FUTEX_WAKE_BITSET);
    if private_wake && result == Err(LINUX_EFAULT)
        && matches!(usermem::populate_anonymous_read_range(uaddr, size_of::<u32>()), Ok(true))
    {
        result = dispatch();
    }
    let mut attempts = 0;
    while !(private_wait || private_wake)
        && result == Err(LINUX_EFAULT)
        && attempts < FUTEX_COW_RETRIES
    {
        attempts += 1;
        let word = size_of::<u32>();
        let second_word = matches!(
            cmd,
            c if c == linux_abi::FUTEX_REQUEUE
                || c == linux_abi::FUTEX_CMP_REQUEUE
                || c == linux_abi::FUTEX_WAKE_OP
        );
        if usermem::validate_current_user_write_buffer(uaddr, word).is_err()
            || (second_word && usermem::validate_current_user_write_buffer(uaddr2, word).is_err())
        {
            break;
        }
        result = dispatch();
    }
    // Joining a retired thread requires eventual slot reclamation, not a
    // synchronous batch of unrelated process fd closes on this return path.
    // The dedicated cleanup executor owns provider IPC and wakes the pure
    // reaper after its exact runtime acknowledgement. This also applies to
    // service owners: a wake must never call back into that service itself.
    let should_kick_cleanup = matches!(
        cmd,
        c if c == linux_abi::FUTEX_WAIT || c == linux_abi::FUTEX_WAIT_BITSET
    ) && matches!(result, Ok(_) | Err(LINUX_EAGAIN))
        || matches!(result, Ok(woken) if woken > 0);
    if should_kick_cleanup && multitask::retirement_work_pending() {
        multitask::kick_housekeeping();
    }
    match result {
        Ok(value) => value,
        Err(errno) => linux_errno(errno),
    }
}

fn validate_futex_policy_locally(op: u64, val3: u64) -> Result<(), i64> {
    let cmd = op & linux_abi::FUTEX_CMD_MASK;
    let supported_flags = linux_abi::FUTEX_PRIVATE_FLAG | linux_abi::FUTEX_CLOCK_REALTIME;
    if (op & !linux_abi::FUTEX_CMD_MASK) & !supported_flags != 0 {
        return Err(LINUX_EINVAL);
    }
    if op & linux_abi::FUTEX_CLOCK_REALTIME != 0 && cmd != linux_abi::FUTEX_WAIT_BITSET {
        return Err(LINUX_ENOSYS);
    }
    match cmd {
        c if c == linux_abi::FUTEX_WAIT
            || c == linux_abi::FUTEX_WAKE
            || c == linux_abi::FUTEX_REQUEUE
            || c == linux_abi::FUTEX_CMP_REQUEUE =>
        {
            Ok(())
        }
        c if c == linux_abi::FUTEX_WAIT_BITSET || c == linux_abi::FUTEX_WAKE_BITSET => {
            if val3 as u32 == 0 {
                Err(LINUX_EINVAL)
            } else {
                Ok(())
            }
        }
        c if c == linux_abi::FUTEX_WAKE_OP => decode_wake_op(val3 as u32).map(|_| ()),
        _ => Err(LINUX_ENOSYS),
    }
}

#[derive(Clone, Copy)]
struct FutexWakeOp {
    op: u8,
    cmp: u8,
    oparg: i32,
    cmparg: i32,
}

fn sign_extend_12(bits: u32) -> i32 {
    (((bits & 0xfff) as i32) << 20) >> 20
}

fn decode_wake_op(encoded: u32) -> Result<FutexWakeOp, i64> {
    let raw_op = ((encoded >> 28) & 0xf) as u8;
    let op = raw_op & 0x7;
    let cmp = ((encoded >> 24) & 0xf) as u8;
    if op > 4 || cmp > 5 {
        return Err(LINUX_ENOSYS);
    }
    let mut oparg = sign_extend_12(encoded >> 12);
    if raw_op & 0x8 != 0 {
        oparg = 1_u32.wrapping_shl((oparg as u32) & 31) as i32;
    }
    let cmparg = sign_extend_12(encoded);
    Ok(FutexWakeOp {
        op,
        cmp,
        oparg,
        cmparg,
    })
}

/// Waits up to 100 ms for the scheduler to have a task slot to give,
/// kicking the housekeeping pass that returns exited tasks' slots.
fn wait_for_task_slot() -> bool {
    const RECLAIM_WAIT_NS: u64 = 100 * 1_000_000;
    let deadline_ns = crate::arch::clock::monotonic_nanos().saturating_add(RECLAIM_WAIT_NS);
    multitask::wait_for_resource(
        multitask::RES_TASK_SLOT,
        deadline_ns,
        multitask::kick_housekeeping,
        || multitask::task_slot_available().then_some(()),
    )
    .is_some()
}

fn restore_clone_tids(
    child_tid_ptr: u64,
    wrote_child_tid: bool,
    saved_child_tid: Option<[u8; 4]>,
    parent_tid_ptr: u64,
    wrote_parent_tid: bool,
    saved_parent_tid: Option<[u8; 4]>,
) {
    // Restore in reverse write order so overlapping pointers end at the original word.
    if wrote_child_tid
        && let Some(bytes) = saved_child_tid
    {
        let _ = usermem::write_current_user_bytes(child_tid_ptr, &bytes);
    }
    if wrote_parent_tid
        && let Some(bytes) = saved_parent_tid
    {
        let _ = usermem::write_current_user_bytes(parent_tid_ptr, &bytes);
    }
}

// RING3-MIGRATION-REFERENCE START: scheduler-thread substrate exception: procd
// owns Linux clone/thread admission policy. Ring0 keeps final
// same-address-space thread spawn and register substrate.
/// Bound on `linux-thread-clone-stage` records per boot.
const CLONE_STAGE_RECORD_BUDGET: u32 = 32;

/// Telemetry stage and Linux errno for a refused `spawn_user_thread_suspended`.
/// Each cause owns a stage so the log names the limit that was hit; stage 11
/// stays "scheduler task table exhausted" only. Errnos come from the shared
/// spawn table in `proc_broker_ops`.
const fn clone_spawn_refusal_stage(error: multitask::SpawnTaskError) -> u64 {
    use multitask::SpawnTaskError as E;
    match error {
        E::InvalidWeightMicros => 10,
        E::NoFreeTaskSlot => 11,
        E::MemoryQuota => 13,
        E::ThreadStackAllocation => 14,
        E::JobThreadLimit => 16,
        E::JobThreadMemory => 17,
        E::ProcessExiting => 18,
        E::ProcessExecInProgress => 19,
        E::ThreadCreatorUnavailable => 20,
        E::ThreadPublicationRefused => 21,
        E::ThreadMaterializationFailed => 22,
        E::ProcessLimit => 23,
    }
}

/// Names the occupancy behind a refused 2 MiB kernel stack: live task slots and
/// the kernel buddy heap that backs every stack (bounded like the stage record).
fn record_stack_exhaustion() {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; saturating telemetry budget counter.
    let within_budget = RECORDED
        .fetch_update(
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
            |recorded| (recorded < 8).then_some(recorded + 1),
        )
        .is_ok();
    if !within_budget {
        return;
    }
    let snapshot = multitask::task_capacity_snapshot();
    let (total, allocated) = kernel_mm::api::heap::usage_bytes().unwrap_or((0, 0));
    const MIB: u64 = 1024 * 1024;
    let free_mib = snapshot.free_ram_bytes / MIB;
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "linux-thread-stack-exhausted",
        (snapshot.live_tasks << 32) | (free_mib & 0xffff_ffff),
        ((allocated as u64 / MIB) << 32) | (total as u64 / MIB),
    );
}

/// Records and returns the errno of a refused thread spawn. When the capacity
/// authority's limit rejected it, the record's address field carries that
/// limit's value (task-table slots, per-process thread ceiling, root process
/// ceiling or kernel stack bytes) so the log names the limit that was hit; a
/// Job limit or a transient refusal carries the clone flags as before.
fn clone_spawn_refused(error: multitask::SpawnTaskError, flags: u64) -> u64 {
    if error == multitask::SpawnTaskError::ThreadStackAllocation {
        record_stack_exhaustion();
    }
    let detail = error
        .rejecting_limit()
        .map_or(flags, |limit| multitask::task_capacity().limit_value(limit));
    clone_stage_failed(
        clone_spawn_refusal_stage(error),
        process_spawn_error_to_linux_errno(error),
        detail,
    )
}

/// Names the step of a thread clone that failed. The bare errno of
/// `linux-thread-clone-rejected` cannot tell a procd plan refusal from a user
/// pointer that was not writable, which is the question that matters under
/// concurrent address-space churn. Bounded so a failure storm stays cheap.
fn clone_stage_failed(stage: u64, errno: i64, address: u64) -> u64 {
    static RECORDED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
    // ORDERING: Relaxed; a counter bounding telemetry volume. It saturates at
    // the budget, so a long failure storm can never wrap the counter and
    // re-open the budget.
    // The policy service is not guaranteed to emit an unconditional debugcon
    // record. Stage 1 is the most useful discriminator for sporadic EINVAL
    // under concurrent boot, so include it in the same bounded budget.
    let within_budget = RECORDED
        .fetch_update(
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
            |recorded| (recorded < CLONE_STAGE_RECORD_BUDGET).then_some(recorded + 1),
        )
        .is_ok();
    if within_budget {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "linux-thread-clone-stage",
            (stage << 32) | (errno.unsigned_abs() & 0xffff_ffff),
            address,
        );
    }
    linux_errno(errno)
}

pub fn clone_linux_thread(
    frame: &SyscallFrame,
    flags: u64,
    child_stack: u64,
    parent_tid_ptr: u64,
    child_tid_ptr: u64,
    tls: u64,
) -> u64 {
    const REQUIRED_THREAD_FLAGS: u64 = linux_abi::CLONE_VM
        | linux_abi::CLONE_FS
        | linux_abi::CLONE_FILES
        | linux_abi::CLONE_SIGHAND
        | linux_abi::CLONE_THREAD;
    if flags & REQUIRED_THREAD_FLAGS != REQUIRED_THREAD_FLAGS {
        return syscalld_fork(
            frame,
            flags,
            child_stack,
            parent_tid_ptr,
            child_tid_ptr,
            tls,
        );
    }
    // The thread-plan check is a pure function of the clone arguments and the
    // user VA range, both of which ring0 already owns for the mapping it is
    // about to create. It used to cost a procd round trip per thread start.
    if !valid_thread_plan_locally(flags, child_stack, tls) {
        return clone_stage_failed(5, LINUX_EINVAL, flags);
    }

    // The tid words live in the new thread's stack block, which a concurrent
    // fork in this multi-threaded process may have just made copy-on-write.
    // Only the owner-resolving user-copy path breaks that sharing; the raw
    // address-space writer reports EFAULT for a perfectly valid address.
    if flags & linux_abi::CLONE_PARENT_SETTID != 0 {
        if let Err(error) =
            usermem::validate_current_user_write_buffer(parent_tid_ptr, size_of::<u32>())
        {
            return clone_stage_failed(2, user_pointer_error_to_linux_errno(error), parent_tid_ptr);
        }
    }
    if flags & linux_abi::CLONE_CHILD_SETTID != 0 {
        if let Err(error) =
            usermem::validate_current_user_write_buffer(child_tid_ptr, size_of::<u32>())
        {
            return clone_stage_failed(3, user_pointer_error_to_linux_errno(error), child_tid_ptr);
        }
    }
    let Some(console_session) = multitask::current_console_session() else {
        return clone_stage_failed(6, LINUX_EINVAL, flags);
    };
    let Some(current_pid) = multitask::current_user_process_id() else {
        return clone_stage_failed(6, LINUX_EINVAL, flags);
    };
    let child_thread_state = match multitask::with_current_user_linux_state_mut(
        |_, _, abi, _address_space, _, linux_thread_state| {
            // abi(guard): the operation exists for one personality only
            if abi != crate::user::abi::UserAbi::Linux {
                return Err(LINUX_ENOSYS);
            }
            let Some(parent_thread_state) = linux_thread_state.as_ref() else {
                return Err(LINUX_ENOSYS);
            };
            let mut child_thread_state = *parent_thread_state;
            if flags & linux_abi::CLONE_SETTLS != 0 {
                child_thread_state.fs_base = tls;
            }
            child_thread_state.clear_child_tid = if flags & linux_abi::CLONE_CHILD_CLEARTID != 0 {
                child_tid_ptr
            } else {
                0
            };
            child_thread_state.robust_list_head = 0;
            child_thread_state.robust_list_len = 0;
            child_thread_state.rseq_area = 0;
            child_thread_state.rseq_len = 0;
            child_thread_state.rseq_signature = 0;
            child_thread_state.pending_signals = 0;
            child_thread_state.pending_sigchld_events = 0;
            child_thread_state.sigwait_set = 0;
            child_thread_state.signal_stack = linux_abi::LinuxSignalStack {
                sp: 0,
                flags: linux_abi::SS_DISABLE,
                _pad: 0,
                size: 0,
            };
            Ok(child_thread_state)
        },
    ) {
        Some(Ok(state)) => state,
        Some(Err(errno)) => return clone_stage_failed(7, errno, flags),
        None => return clone_stage_failed(8, LINUX_ENOSYS, flags),
    };

    let mut bootstrap = multitask::UserTaskBootstrap::new(
        // abi(identity): fork and clone create Linux tasks
        crate::user::abi::UserAbi::Linux,
        VirtAddr::new(frame.user_rip),
        VirtAddr::new(child_stack),
    );
    bootstrap.console_session = console_session;
    bootstrap.linux_thread_state = Some(child_thread_state);
    bootstrap.registers = multitask::UserTaskRegisters {
        rax: 0,
        rbx: frame.rbx,
        rcx: frame.user_rip,
        rdx: frame.rdx,
        rsi: frame.rsi,
        rdi: frame.rdi,
        rbp: frame.rbp,
        r8: frame.r8,
        r9: frame.r9,
        r10: frame.r10,
        r11: frame.user_rflags,
        r12: frame.r12,
        r13: frame.r13,
        r14: frame.r14,
        r15: frame.r15,
    };

    // A thread needs a scheduler task slot, and an exited task's slot is
    // returned by the housekeeping pass rather than by the exit itself. Wait
    // for it briefly, as `fork` does, instead of failing a thread create that
    // would succeed a millisecond later.
    if !wait_for_task_slot() {
        return clone_stage_failed(9, LINUX_EAGAIN, flags);
    }
    let child_tid = match multitask::spawn_user_thread_suspended(bootstrap) {
        Ok(tid) => tid,
        Err(error) => return clone_spawn_refused(error, flags),
    };
    let child_tid_bytes = (child_tid as u32).to_le_bytes();
    let mut saved_parent_tid: Option<[u8; 4]> = None;
    let mut wrote_parent_tid = false;
    let mut saved_child_tid: Option<[u8; 4]> = None;
    let mut wrote_child_tid = false;
    if flags & (linux_abi::CLONE_PARENT_SETTID | linux_abi::CLONE_CHILD_SETTID) != 0 {
        let mut result = Ok(());
        if flags & linux_abi::CLONE_PARENT_SETTID != 0 {
            let mut original = [0_u8; 4];
            if usermem::copy_from_current_user_exact(parent_tid_ptr, &mut original).is_ok() {
                saved_parent_tid = Some(original);
            }
            result = usermem::write_current_user_bytes(parent_tid_ptr, &child_tid_bytes);
            if result.is_ok() {
                wrote_parent_tid = true;
            }
        }
        if result.is_ok() && flags & linux_abi::CLONE_CHILD_SETTID != 0 {
            let mut original = [0_u8; 4];
            if usermem::copy_from_current_user_exact(child_tid_ptr, &mut original).is_ok() {
                saved_child_tid = Some(original);
            }
            result = usermem::write_current_user_bytes(child_tid_ptr, &child_tid_bytes);
            if result.is_ok() {
                wrote_child_tid = true;
            }
        }
        if let Err(error) = result {
            restore_clone_tids(
                child_tid_ptr,
                wrote_child_tid,
                saved_child_tid,
                parent_tid_ptr,
                wrote_parent_tid,
                saved_parent_tid,
            );
            let _ = multitask::abort_suspended_user_thread(child_tid, current_pid);
            return clone_stage_failed(4, user_pointer_error_to_linux_errno(error), parent_tid_ptr);
        }
    }
    if !multitask::activate_suspended_user_task(child_tid) {
        restore_clone_tids(
            child_tid_ptr,
            wrote_child_tid,
            saved_child_tid,
            parent_tid_ptr,
            wrote_parent_tid,
            saved_parent_tid,
        );
        let _ = multitask::abort_suspended_user_thread(child_tid, current_pid);
        return clone_stage_failed(12, LINUX_EAGAIN, flags);
    }
    // Publish the runnable child only after every shared-memory clone field is
    // committed. The one-shot handoff is now safe: the child cannot observe a
    // zero/stale TID or race its parent's rollback path.
    multitask::set_next_spawn_pick_hint(child_tid);
    multitask::request_deferred_reschedule();
    child_tid
}
// RING3-MIGRATION-REFERENCE END: procd-owned Linux clone/thread substrate exception.

fn valid_thread_plan_locally(flags: u64, child_stack: u64, tls: u64) -> bool {
    const REQUIRED_THREAD_FLAGS: u64 = linux_abi::CLONE_VM
        | linux_abi::CLONE_FS
        | linux_abi::CLONE_FILES
        | linux_abi::CLONE_SIGHAND
        | linux_abi::CLONE_THREAD;
    const OPTIONAL_THREAD_FLAGS: u64 = linux_abi::CLONE_SYSVSEM
        | linux_abi::CLONE_SETTLS
        | linux_abi::CLONE_PARENT_SETTID
        | linux_abi::CLONE_CHILD_CLEARTID
        | linux_abi::CLONE_CHILD_SETTID;
    let supported_flags = REQUIRED_THREAD_FLAGS | OPTIONAL_THREAD_FLAGS | linux_abi::CSIGNAL;
    flags & REQUIRED_THREAD_FLAGS == REQUIRED_THREAD_FLAGS
        && flags & linux_abi::CSIGNAL == 0
        && flags & !supported_flags == 0
        && child_stack != 0
        && (paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&child_stack)
        && (flags & linux_abi::CLONE_SETTLS == 0
            || tls == 0
            || (paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&tls))
}

fn futex_wait(
    uaddr: u64,
    expected: u32,
    timeout_ptr: u64,
    bitset: u32,
    op: u64,
) -> Result<u64, i64> {
    let deadline_at = futex_wait_deadline(op, timeout_ptr)?;
    let Some((task_id, abi, address_space_root)) = multitask::current_user_wait_binding() else {
        return Err(LINUX_ENOSYS);
    };
    // abi(guard): the operation exists for one personality only
    if abi != crate::user::abi::UserAbi::Linux {
        return Err(LINUX_ENOSYS);
    }
    let private = op & linux_abi::FUTEX_PRIVATE_FLAG != 0;
    let mut tried_private_fault_in = false;
    loop {
        while !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task_id) {
                return Err(LINUX_ENOSYS);
            }
            if deadline_at.is_some_and(|deadline| deadline.reached()) {
                return Err(LINUX_ETIMEDOUT);
            }
            multitask::cond_resched();
        }
        // Scope `retained` strictly to key lookup + atomic compare + waiter
        // insertion. Holding a `ProcessObjectPin` across
        // `commit_block_current_task_and_yield()` leaks it permanently if this
        // thread is retired while sleeping, wedging process reaping at job limit.
        // Avoid double-locking the waiter shard when the deadline is already
        // expired: compare the word and return EAGAIN or ETIMEDOUT directly.
        let already_expired = deadline_at.is_some_and(|deadline| deadline.reached());
        let mut spare_slots: alloc::vec::Vec<FutexSlot> = alloc::vec::Vec::new();
        let registration = loop {
            let attempt: Result<Result<(), usize>, i64> = {
                let bound = current_futex_binding();
                match bound {
                    Err(errno) => Err(errno),
                    Ok((bound_task_id, bound_root, retained)) => {
                        if bound_task_id != task_id || bound_root != address_space_root {
                            Err(LINUX_EINTR)
                        } else {
                            retained
                                .try_with_process_state(|process_state| {
                                    assert_eq!(
                                        process_state.address_space().root_phys().as_u64(),
                                        address_space_root,
                                        "futex invariant: scheduler and retained process disagree on address-space root"
                                    );
                                    let key = if private {
                                        // The exact mm generation and address are the identity; the
                                        // atomic load below admits the entire readable word. Do not
                                        // require writable memory or walk the same private page twice.
                                        private_futex_key(process_state, address_space_root, uaddr)
                                    } else {
                                        futex_read_key_for_process_state(
                                            process_state,
                                            address_space_root,
                                            uaddr,
                                            op,
                                        )?
                                    };
                                    if already_expired {
                                        let actual = process_state
                                            .address_space()
                                            .atomic_load_user_u32(uaddr)
                                            .map_err(user_pointer_error_to_linux_errno)?;
                                        if actual != expected {
                                            return Err(LINUX_EAGAIN);
                                        }
                                        return Err(LINUX_ETIMEDOUT);
                                    }
                                    let shard_idx = futex_shard_index(key);
                                    // Linearization point: the retained process state protects this
                                    // mapping while the atomic compare and waiter publication run in
                                    // the same futex shard transaction. WAKE cannot pass between them.
                                    let mut waiters = FUTEX_SHARDS[shard_idx].lock();
                                    let actual = process_state
                                        .address_space()
                                        .atomic_load_user_u32(uaddr)
                                        .map_err(user_pointer_error_to_linux_errno)?;
                                    if actual != expected {
                                        return Err(LINUX_EAGAIN);
                                    }
                                    Ok(waiters.try_insert_with_spare(
                                        shard_idx,
                                        FutexWaiter {
                                            key,
                                            task_id,
                                            bitset,
                                        },
                                        &mut spare_slots,
                                    ))
                                })
                                .unwrap_or(Err(LINUX_EINTR))
                        }
                    }
                }
            };
            match attempt {
                Ok(Ok(())) => break Ok(()),
                Ok(Err(needed)) => {
                    if let Err(errno) = reserve_spare_slots(&mut spare_slots, needed) {
                        break Err(errno);
                    }
                }
                Err(errno) => break Err(errno),
            }
        };
        if let Err(errno) = registration {
            let _ = multitask::cancel_block_current_task();
            if private && errno == LINUX_EFAULT && !tried_private_fault_in {
                tried_private_fault_in = true;
                // No waiter was published. A cold anonymous read may populate
                // here outside both guards; retry the same absolute deadline and
                // revalidate the exact bound mm before the comparison.
                if matches!(
                    usermem::populate_anonymous_read_range(uaddr, size_of::<u32>()),
                    Ok(true)
                ) {
                    continue;
                }
            }
            return Err(errno);
        }
        if super::poll_epoll::has_unmasked_pending_signal() {
            clear_futex_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            if current_wait_interrupted() {
                return Err(LINUX_EINTR);
            }
            if deadline_at.is_some_and(|deadline| deadline.reached()) {
                return Err(LINUX_ETIMEDOUT);
            }
            continue;
        }
        if deadline_at.is_some_and(|deadline| deadline.reached()) {
            clear_futex_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_ETIMEDOUT);
        }
        if let Some(deadline) = deadline_at
            && !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline)
        {
            clear_futex_waiter(task_id);
            let _ = multitask::cancel_block_current_task();
            // The bounded deadline table is exhausted; Linux has no EBUSY here and
            // ENOMEM is its errno for a failed kernel allocation.
            return Err(LINUX_ENOMEM);
        }
        match multitask::commit_block_current_task_and_yield() {
            Some(true) => {}
            Some(false) => {}
            None => {
                clear_futex_waiter(task_id);
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                return Err(LINUX_EINVAL);
            }
        }
        break;
    }
    // REQUEUE may have changed the key while this task slept. Cleanup is tied
    // to task identity, not the key captured before blocking, so timeout and
    // spurious-wake paths cannot strand a waiter in the bounded table. Keep
    // the deadline notification owned until this cleanup completes: removing
    // timer authority before the waiter-table transaction would make a stall
    // in the resumed kernel path indistinguishable from a completed wait.
    let still_waiting = take_futex_waiter(task_id);
    let timed_out = still_waiting
        && deadline_at.is_some_and(|deadline| deadline.reached());
    if deadline_at.is_some() {
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
    let interrupted = !timed_out && still_waiting && current_wait_interrupted();
    if timed_out {
        Err(LINUX_ETIMEDOUT)
    } else if interrupted {
        // The waiter remained registered, so neither FUTEX_WAKE nor REQUEUE
        // owned completion. An unmasked pending signal is the exact scheduler
        // wake cause and Linux requires interruption/restart semantics rather
        // than reporting a successful futex wake.
        Err(LINUX_EINTR)
    } else {
        // Linux permits spurious futex wakeups. A waiter removed by
        // FUTEX_WAKE and a task woken for an unrelated reason both return
        // success; userspace must re-check its atomic predicate.
        Ok(0)
    }
}

fn futex_wait_deadline(op: u64, timeout_ptr: u64) -> Result<Option<Deadline>, i64> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let timeout = usermem::read_current_user_struct::<LinuxTimespecWire>(timeout_ptr)
        .map_err(user_pointer_error_to_linux_errno)?;
    validate_futex_timespec(timeout)?;

    let timeout_nanos = if op & linux_abi::FUTEX_CMD_MASK == linux_abi::FUTEX_WAIT_BITSET {
        let clock_id = if op & linux_abi::FUTEX_CLOCK_REALTIME != 0 {
            linux_abi::CLOCK_REALTIME
        } else {
            linux_abi::CLOCK_MONOTONIC
        };
        let now = process_time::current_clock_timespec_substrate(clock_id);
        timespec_delta_nanos(timeout, now)
    } else {
        timespec_duration_nanos(timeout)
    };
    Ok(Some(Deadline::after_nanos(timeout_nanos)))
}

fn validate_futex_timespec(timespec: LinuxTimespecWire) -> Result<(), i64> {
    if timespec.tv_sec < 0 || !(0..1_000_000_000).contains(&timespec.tv_nsec) {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

fn timespec_duration_nanos(timespec: LinuxTimespecWire) -> u64 {
    let nanos = (timespec.tv_sec as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add(timespec.tv_nsec as u128);
    nanos.min(u64::MAX as u128) as u64
}

fn timespec_delta_nanos(deadline: LinuxTimespecWire, now: LinuxTimespecWire) -> u64 {
    if deadline.tv_sec < now.tv_sec
        || deadline.tv_sec == now.tv_sec && deadline.tv_nsec <= now.tv_nsec
    {
        return 0;
    }
    let mut seconds = deadline.tv_sec.saturating_sub(now.tv_sec);
    let nanos = if deadline.tv_nsec >= now.tv_nsec {
        deadline.tv_nsec - now.tv_nsec
    } else {
        seconds = seconds.saturating_sub(1);
        deadline.tv_nsec + 1_000_000_000 - now.tv_nsec
    };
    timespec_duration_nanos(LinuxTimespecWire {
        tv_sec: seconds,
        tv_nsec: nanos,
    })
}

/// `val` is a C `int`. Linux's `futex_wake` stops after `++ret >= nr_wake` and
/// only the futex2 `FLAGS_STRICT` path short-circuits `nr_wake == 0`, which the
/// legacy `futex` syscall never sets. So 0 and negative counts wake one waiter
/// (after the same key/address validation as any other count).
fn futex_wake_limit(raw: u64) -> usize {
    match raw as u32 as i32 {
        n if n <= 0 => 1,
        n => n as usize,
    }
}

fn futex_wake(uaddr: u64, max_wake: u64, bitset: u32, op: u64) -> Result<u64, i64> {
    let max_wake = futex_wake_limit(max_wake);
    let key = current_futex_wake_key(uaddr, op)?;
    Ok(wake_futex_waiters(key, max_wake, bitset) as u64)
}

/// Requeue counts are C `int`s; Linux rejects negative values with EINVAL.
fn futex_int_count(raw: u64) -> Result<usize, i64> {
    let value = raw as u32 as i32;
    usize::try_from(value).map_err(|_| LINUX_EINVAL)
}

fn futex_requeue(
    uaddr: u64,
    max_wake: u64,
    max_requeue: u64,
    uaddr2: u64,
    op: u64,
) -> Result<u64, i64> {
    futex_requeue_inner(uaddr, max_wake, max_requeue, uaddr2, None, op)
}

fn futex_cmp_requeue(
    uaddr: u64,
    max_wake: u64,
    max_requeue: u64,
    uaddr2: u64,
    expected: u64,
    op: u64,
) -> Result<u64, i64> {
    // Linux compares the 32-bit futex word; the upper register half is ignored.
    futex_requeue_inner(
        uaddr,
        max_wake,
        max_requeue,
        uaddr2,
        Some(expected as u32),
        op,
    )
}

fn futex_wake_op(
    uaddr: u64,
    max_wake1: u64,
    max_wake2: u64,
    uaddr2: u64,
    val3: u64,
    op: u64,
) -> Result<u64, i64> {
    if (uaddr2 & 0x3) != 0 {
        return Err(LINUX_EINVAL);
    }
    let decoded = decode_wake_op(val3 as u32)?;
    let max_wake1 = futex_wake_limit(max_wake1);
    let max_wake2 = futex_wake_limit(max_wake2);
    let (_, address_space_root, retained) = current_futex_binding()?;
    let mut task_ids1 = WakeTaskBuf::new();
    let mut task_ids2 = WakeTaskBuf::new();
    enum WakeOpAttempt {
        Done(usize, usize),
        GrowBuf(usize, usize),
        CasContended,
    }
    let mut cas_yields = 0usize;
    let (wake1, wake2) = loop {
        let attempt = retained
            .try_with_process_state(|process_state| {
                let key1 =
                    futex_read_key_for_process_state(process_state, address_space_root, uaddr, op)?;
                let key2 =
                    futex_key_for_process_state(process_state, address_space_root, uaddr2, op)?;
                let shard1 = futex_shard_index(key1);
                let shard2 = futex_shard_index(key2);
                let cas_uaddr2 = || -> Result<Option<u32>, i64> {
                    let mut oldval = process_state
                        .address_space()
                        .atomic_load_user_u32(uaddr2)
                        .map_err(address_space_error_to_linux_errno)?;
                    for _ in 0..FUTEX_WAKE_OP_CAS_RETRY_LIMIT {
                        let newval = match decoded.op {
                            0 => decoded.oparg as u32,
                            1 => oldval.wrapping_add(decoded.oparg as u32),
                            2 => oldval | (decoded.oparg as u32),
                            3 => oldval & !(decoded.oparg as u32),
                            _ => oldval ^ (decoded.oparg as u32),
                        };
                        match process_state
                            .address_space()
                            .atomic_compare_exchange_user_u32(uaddr2, oldval, newval)
                            .map_err(address_space_error_to_linux_errno)?
                        {
                            Ok(_) => return Ok(Some(oldval)),
                            Err(observed) => oldval = observed,
                        }
                    }
                    Ok(None)
                };
                let eval_cond = |oldval: u32| match decoded.cmp {
                    0 => (oldval as i32) == decoded.cmparg,
                    1 => (oldval as i32) != decoded.cmparg,
                    2 => (oldval as i32) < decoded.cmparg,
                    3 => (oldval as i32) <= decoded.cmparg,
                    4 => (oldval as i32) > decoded.cmparg,
                    _ => (oldval as i32) >= decoded.cmparg,
                };
                if shard1 == shard2 {
                    let mut waiters = FUTEX_SHARDS[shard1].lock();
                    let bound = waiters.live_count;
                    if !task_ids1.covers(max_wake1, bound) || !task_ids2.covers(max_wake2, bound) {
                        return Ok(WakeOpAttempt::GrowBuf(bound, bound));
                    }
                    let Some(oldval) = cas_uaddr2()? else {
                        return Ok(WakeOpAttempt::CasContended);
                    };
                    let cond = eval_cond(oldval);
                    let (wake1, _) = waiters.select_same_shard(
                        shard1,
                        key1,
                        key1,
                        max_wake1,
                        0,
                        linux_abi::FUTEX_BITSET_MATCH_ANY,
                        task_ids1.as_mut_slice(),
                    );
                    let wake2 = if cond {
                        waiters
                            .select_same_shard(
                                shard2,
                                key2,
                                key2,
                                max_wake2,
                                0,
                                linux_abi::FUTEX_BITSET_MATCH_ANY,
                                task_ids2.as_mut_slice(),
                            )
                            .0
                    } else {
                        0
                    };
                    return Ok::<_, i64>(WakeOpAttempt::Done(wake1, wake2));
                }
                let (lo, hi) = if shard1 < shard2 {
                    (shard1, shard2)
                } else {
                    (shard2, shard1)
                };
                let (mut lo_guard, mut hi_guard) = TrackedSpinLock::lock_ordered_pair::<
                    { LockClass::FutexWaiterPeer as u8 },
                >(&*FUTEX_SHARDS[lo], &*FUTEX_SHARDS[hi]);
                let (w1, w2): (&mut FutexShard, &mut FutexShard) = if shard1 < shard2 {
                    (&mut *lo_guard, &mut *hi_guard)
                } else {
                    (&mut *hi_guard, &mut *lo_guard)
                };
                let bound1 = w1.live_count;
                let bound2 = w2.live_count;
                if !task_ids1.covers(max_wake1, bound1) || !task_ids2.covers(max_wake2, bound2) {
                    return Ok(WakeOpAttempt::GrowBuf(bound1, bound2));
                }
                let Some(oldval) = cas_uaddr2()? else {
                    return Ok(WakeOpAttempt::CasContended);
                };
                let cond = eval_cond(oldval);
                let (wake1, _) = w1.select_same_shard(
                    shard1,
                    key1,
                    key1,
                    max_wake1,
                    0,
                    linux_abi::FUTEX_BITSET_MATCH_ANY,
                    task_ids1.as_mut_slice(),
                );
                let wake2 = if cond {
                    w2.select_same_shard(
                        shard2,
                        key2,
                        key2,
                        max_wake2,
                        0,
                        linux_abi::FUTEX_BITSET_MATCH_ANY,
                        task_ids2.as_mut_slice(),
                    )
                    .0
                } else {
                    0
                };
                Ok::<_, i64>(WakeOpAttempt::Done(wake1, wake2))
            })
            .ok_or(LINUX_EINTR)??;
        match attempt {
            WakeOpAttempt::Done(w1, w2) => break (w1, w2),
            WakeOpAttempt::GrowBuf(b1, b2) => {
                task_ids1.grow(max_wake1, b1)?;
                task_ids2.grow(max_wake2, b2)?;
            }
            WakeOpAttempt::CasContended => {
                cas_yields += 1;
                if cas_yields >= FUTEX_WAKE_OP_OUTER_RETRY_LIMIT {
                    return Err(LINUX_EAGAIN);
                }
                multitask::yield_now();
            }
        }
    };
    let woken1 = wake_selected_futex_tasks(task_ids1.as_slice(), wake1);
    let woken2 = wake_selected_futex_tasks(task_ids2.as_slice(), wake2);
    Ok((woken1 + woken2) as u64)
}

fn futex_requeue_inner(
    uaddr: u64,
    max_wake: u64,
    max_requeue: u64,
    uaddr2: u64,
    expected: Option<u32>,
    op: u64,
) -> Result<u64, i64> {
    if (uaddr2 & 0x3) != 0 {
        return Err(LINUX_EINVAL);
    }
    let max_wake = futex_int_count(max_wake)?;
    let max_requeue = futex_int_count(max_requeue)?;
    let (_, address_space_root, retained) = current_futex_binding()?;
    let mut task_ids = WakeTaskBuf::new();
    let mut to_spare: alloc::vec::Vec<FutexSlot> = alloc::vec::Vec::new();
    enum RequeueAttempt {
        Done(usize, usize),
        GrowWakeBuf(usize),
        GrowDestShard(usize),
    }
    let (wake_count, requeued) = loop {
        let attempt = retained
            .try_with_process_state(|process_state| {
                let from_key = futex_read_key_for_process_state(
                    process_state,
                    address_space_root,
                    uaddr,
                    op,
                )?;
                let to_key = futex_read_key_for_process_state(
                    process_state,
                    address_space_root,
                    uaddr2,
                    op,
                )?;
                let from_idx = futex_shard_index(from_key);
                let to_idx = futex_shard_index(to_key);
                if from_idx == to_idx {
                    let mut waiters = FUTEX_SHARDS[from_idx].lock();
                    if let Some(expected) = expected {
                        let actual = process_state
                            .address_space()
                            .atomic_load_user_u32(uaddr)
                            .map_err(address_space_error_to_linux_errno)?;
                        if actual != expected {
                            return Err(LINUX_EAGAIN);
                        }
                    }
                    let bound = waiters.live_count;
                    if !task_ids.covers(max_wake, bound) {
                        return Ok(RequeueAttempt::GrowWakeBuf(bound));
                    }
                    let (w, r) = waiters.select_same_shard(
                        from_idx,
                        from_key,
                        to_key,
                        max_wake,
                        max_requeue,
                        linux_abi::FUTEX_BITSET_MATCH_ANY,
                        task_ids.as_mut_slice(),
                    );
                    return Ok::<_, i64>(RequeueAttempt::Done(w, r));
                }
                let (lo, hi) = if from_idx < to_idx {
                    (from_idx, to_idx)
                } else {
                    (to_idx, from_idx)
                };
                let (mut lo_guard, mut hi_guard) = TrackedSpinLock::lock_ordered_pair::<
                    { LockClass::FutexWaiterPeer as u8 },
                >(&*FUTEX_SHARDS[lo], &*FUTEX_SHARDS[hi]);
                let (from_shard, to_shard): (&mut FutexShard, &mut FutexShard) =
                    if from_idx < to_idx {
                        (&mut *lo_guard, &mut *hi_guard)
                    } else {
                        (&mut *hi_guard, &mut *lo_guard)
                    };
                if let Some(expected) = expected {
                    let actual = process_state
                        .address_space()
                        .atomic_load_user_u32(uaddr)
                        .map_err(address_space_error_to_linux_errno)?;
                    if actual != expected {
                        return Err(LINUX_EAGAIN);
                    }
                }
                let bound = from_shard.live_count;
                if !task_ids.covers(max_wake, bound) {
                    return Ok(RequeueAttempt::GrowWakeBuf(bound));
                }
                match from_shard.select_requeue_to_peer(
                    from_idx,
                    to_shard,
                    to_idx,
                    from_key,
                    to_key,
                    max_wake,
                    max_requeue,
                    linux_abi::FUTEX_BITSET_MATCH_ANY,
                    task_ids.as_mut_slice(),
                    &mut to_spare,
                ) {
                    Ok((w, r)) => Ok::<_, i64>(RequeueAttempt::Done(w, r)),
                    Err(needed) => Ok(RequeueAttempt::GrowDestShard(needed)),
                }
            })
            .ok_or(LINUX_EINTR)??;
        match attempt {
            RequeueAttempt::Done(w, r) => break (w, r),
            RequeueAttempt::GrowWakeBuf(bound) => task_ids.grow(max_wake, bound)?,
            RequeueAttempt::GrowDestShard(needed) => reserve_spare_slots(&mut to_spare, needed)?,
        }
    };
    let woken = wake_selected_futex_tasks(task_ids.as_slice(), wake_count);
    Ok((woken + requeued) as u64)
}

#[track_caller]
fn current_futex_binding() -> Result<(u64, u64, multitask::RetainedCurrentUserAddressSpace), i64> {
    let Some((task_id, abi, address_space_root)) = multitask::current_user_wait_binding() else {
        return Err(LINUX_ENOSYS);
    };
    // abi(guard): the operation exists for one personality only
    if abi != crate::user::abi::UserAbi::Linux {
        return Err(LINUX_ENOSYS);
    }
    let retained =
        usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
    Ok((task_id, address_space_root, retained))
}

fn private_futex_key(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    uaddr: u64,
) -> FutexKey {
    FutexKey::Private {
        mm_generation: process_state.futex_namespace_id(),
        address_space_root,
        uaddr,
    }
}

/// Resolves a futex key for read-only operations (`FUTEX_WAIT`, `FUTEX_WAKE`,
/// `FUTEX_REQUEUE`, `FUTEX_WAKE_OP` `uaddr1`). Requires only readable access so
/// read-only mappings work and post-fork COW pages are not split unnecessarily.
fn futex_read_key_for_process_state(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    uaddr: u64,
    op: u64,
) -> Result<FutexKey, i64> {
    process_state
        .address_space()
        .validate_futex_read_word(uaddr)
        .map_err(address_space_error_to_linux_errno)?;
    let private = private_futex_key(process_state, address_space_root, uaddr);
    if op & linux_abi::FUTEX_PRIVATE_FLAG != 0 {
        return Ok(private);
    }
    match process_state.shared_futex_backing_key(uaddr) {
        Ok(backing) => Ok(FutexKey::Shared { backing }),
        Err(paging::AddressSpaceError::NotMapped) => Ok(private),
        Err(err) => Err(address_space_error_to_linux_errno(err)),
    }
}

fn futex_key_for_process_state(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    uaddr: u64,
    op: u64,
) -> Result<FutexKey, i64> {
    process_state
        .address_space()
        .validate_shared_futex_word(uaddr)
        .map_err(address_space_error_to_linux_errno)?;
    let private = private_futex_key(process_state, address_space_root, uaddr);
    if op & linux_abi::FUTEX_PRIVATE_FLAG != 0 {
        return Ok(private);
    }
    match process_state.shared_futex_backing_key(uaddr) {
        Ok(backing) => Ok(FutexKey::Shared { backing }),
        // Linux callers may omit FUTEX_PRIVATE_FLAG for process-local
        // anonymous memory. Without stable cross-process backing the exact mm
        // generation and VA remain the canonical rendezvous key.
        Err(paging::AddressSpaceError::NotMapped) => Ok(private),
        Err(err) => Err(address_space_error_to_linux_errno(err)),
    }
}

fn kernel_generated_futex_wake_keys(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    uaddr: u64,
) -> Result<[Option<FutexKey>; 2], i64> {
    process_state
        .address_space()
        .validate_shared_futex_word(uaddr)
        .map_err(address_space_error_to_linux_errno)?;
    let private = private_futex_key(process_state, address_space_root, uaddr);
    match process_state.shared_futex_backing_key(uaddr) {
        // Exit cleanup does not retain the userspace FUTEX_PRIVATE_FLAG. Try
        // the stable process-shared identity first, then the exact-mm identity
        // only if no shared waiter claimed completion.
        Ok(backing) => Ok(kernel_generated_futex_key_candidates(
            private,
            Some(FutexKey::Shared { backing }),
        )),
        Err(paging::AddressSpaceError::NotMapped) => {
            Ok(kernel_generated_futex_key_candidates(private, None))
        }
        Err(err) => Err(address_space_error_to_linux_errno(err)),
    }
}

fn kernel_generated_futex_key_candidates(
    private: FutexKey,
    shared: Option<FutexKey>,
) -> [Option<FutexKey>; 2] {
    match shared {
        Some(shared) => [Some(shared), Some(private)],
        None => [Some(private), None],
    }
}

fn current_futex_wake_key(uaddr: u64, op: u64) -> Result<FutexKey, i64> {
    let (_, address_space_root, retained) = current_futex_binding()?;
    retained
        .try_with_process_state(|process_state| {
            assert_eq!(
                process_state.address_space().root_phys().as_u64(),
                address_space_root,
                "futex invariant: scheduler and retained process disagree on address-space root"
            );
            if op & linux_abi::FUTEX_PRIVATE_FLAG != 0 {
                // This kernel still requires the private wake word to belong
                // to an accessible live mapping; it never writes that word.
                process_state
                    .address_space()
                    .validate_futex_read_word(uaddr)
                    .map_err(address_space_error_to_linux_errno)?;
                Ok(private_futex_key(process_state, address_space_root, uaddr))
            } else {
                futex_read_key_for_process_state(process_state, address_space_root, uaddr, op)
            }
        })
        .ok_or(LINUX_EINTR)?
}

#[cfg(test)]
struct FutexWaiterTable {
    shards: [FutexShard; FUTEX_SHARD_COUNT],
}

#[cfg(test)]
impl FutexWaiterTable {
    const fn new() -> Self {
        Self {
            shards: [const { FutexShard::new() }; FUTEX_SHARD_COUNT],
        }
    }

    fn shard_slots_len(&self, key: FutexKey) -> usize {
        self.shards[futex_shard_index(key)].slots.len()
    }

    fn insert(&mut self, waiter: FutexWaiter) -> Result<(), i64> {
        let _ = self.take_task(waiter.task_id);
        let idx = futex_shard_index(waiter.key);
        let mut spare = alloc::vec::Vec::new();
        loop {
            match self.shards[idx].try_insert_with_spare(idx, waiter, &mut spare) {
                Ok(()) => return Ok(()),
                Err(needed) => reserve_spare_slots(&mut spare, needed)?,
            }
        }
    }

    fn take_task(&mut self, task_id: u64) -> bool {
        let mut removed = false;
        for (idx, shard) in self.shards.iter_mut().enumerate() {
            if shard.take_task(idx, task_id) {
                removed = true;
            }
        }
        removed
    }

    fn select_requeue(
        &mut self,
        from_key: FutexKey,
        to_key: FutexKey,
        max_wake: usize,
        max_requeue: usize,
        bitset: u32,
        task_ids: &mut [u64],
    ) -> (usize, usize) {
        let from_idx = futex_shard_index(from_key);
        let to_idx = futex_shard_index(to_key);
        if from_idx == to_idx {
            return self.shards[from_idx].select_same_shard(
                from_idx,
                from_key,
                to_key,
                max_wake,
                max_requeue,
                bitset,
                task_ids,
            );
        }
        let mut to_spare = alloc::vec::Vec::new();
        loop {
            let (from_shard, to_shard) = if from_idx < to_idx {
                let (left, right) = self.shards.split_at_mut(to_idx);
                (&mut left[from_idx], &mut right[0])
            } else {
                let (left, right) = self.shards.split_at_mut(from_idx);
                (&mut right[0], &mut left[to_idx])
            };
            match from_shard.select_requeue_to_peer(
                from_idx,
                to_shard,
                to_idx,
                from_key,
                to_key,
                max_wake,
                max_requeue,
                bitset,
                task_ids,
                &mut to_spare,
            ) {
                Ok(res) => return res,
                Err(needed) => reserve_spare_slots(&mut to_spare, needed).expect("test reserve"),
            }
        }
    }
}

#[cfg(test)]
fn register_futex_waiter(waiter: FutexWaiter) -> Result<(), i64> {
    let shard_idx = futex_shard_index(waiter.key);
    let mut spare = alloc::vec::Vec::new();
    loop {
        let res = FUTEX_SHARDS[shard_idx]
            .lock()
            .try_insert_with_spare(shard_idx, waiter, &mut spare);
        match res {
            Ok(()) => return Ok(()),
            Err(needed) => reserve_spare_slots(&mut spare, needed)?,
        }
    }
}

fn clear_futex_waiter(task_id: u64) {
    let _ = take_futex_waiter(task_id);
}

pub(crate) fn cleanup_retired_task_waiter(task_id: u64) -> bool {
    take_futex_waiter(task_id)
}

fn take_futex_waiter(task_id: u64) -> bool {
    let tb = futex_task_bucket(task_id);
    // ORDERING: consume the task-bucket hint for a task cleaning up its own
    // wait or an already-retired task. Neither can register concurrently.
    // This does not authorize an empty-key WAKE fast path.
    if FUTEX_TASK_BUCKET_COUNTS[tb].load(core::sync::atomic::Ordering::Acquire) == 0 {
        return false;
    }
    loop {
        // ORDERING: Acquire pairs with cross-shard requeue's Release bump.
        let seq = FUTEX_REQUEUE_SEQ.load(core::sync::atomic::Ordering::Acquire);
        let mut mask = FUTEX_SHARD_NONEMPTY.load(core::sync::atomic::Ordering::Acquire);
        while mask != 0 {
            let shard_idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if FUTEX_SHARDS[shard_idx].lock().take_task(shard_idx, task_id) {
                return true;
            }
        }
        if FUTEX_REQUEUE_SEQ.load(core::sync::atomic::Ordering::Acquire) == seq {
            return false;
        }
    }
}

fn wake_futex_waiters(key: FutexKey, max_wake: usize, bitset: u32) -> usize {
    if max_wake == 0 {
        return 0;
    }
    let shard_idx = futex_shard_index(key);
    // Even an empty result must serialize with WAIT's compare-and-insert on
    // this key's shard. A waiter in another mm can hold this shard lock with
    // no slot published yet; an unlocked empty-count observation would miss it.
    if max_wake <= INLINE_WAKE_CAP {
        let mut task_ids = [0_u64; INLINE_WAKE_CAP];
        let wake_count = {
            let mut waiters = FUTEX_SHARDS[shard_idx].lock();
            waiters
                .select_same_shard(shard_idx, key, key, max_wake, 0, bitset, &mut task_ids)
                .0
        };
        let mut woken = 0usize;
        for task_id in task_ids.into_iter().take(wake_count) {
            if multitask::wake_user_task(task_id) {
                woken += 1;
            } else {
                crate::debug::println!("futex: selected waiter had no live task task={task_id}");
            }
        }
        return woken;
    }
    wake_futex_waiters_many(key, max_wake, bitset)
}

#[cold]
fn wake_futex_waiters_many(key: FutexKey, max_wake: usize, bitset: u32) -> usize {
    let shard_idx = futex_shard_index(key);
    let mut remaining = max_wake;
    let mut woken = 0usize;
    while remaining != 0 {
        let mut task_ids = [0_u64; 64];
        let take = remaining.min(task_ids.len());
        let wake_count = {
            let mut waiters = FUTEX_SHARDS[shard_idx].lock();
            waiters
                .select_same_shard(shard_idx, key, key, take, 0, bitset, &mut task_ids)
                .0
        };
        if wake_count == 0 {
            break;
        }
        remaining -= wake_count;
        for task_id in task_ids.into_iter().take(wake_count) {
            if multitask::wake_user_task(task_id) {
                woken += 1;
            } else {
                crate::debug::println!("futex: selected waiter had no live task task={task_id}");
            }
        }
        if wake_count < take {
            break;
        }
    }
    woken
}

fn wake_futex_waiter_candidates(
    keys: [Option<FutexKey>; 2],
    max_wake: usize,
    bitset: u32,
) -> usize {
    let mut woken = 0usize;
    for key in keys.into_iter().flatten() {
        if woken == max_wake {
            break;
        }
        woken += wake_futex_waiters(key, max_wake - woken, bitset);
    }
    woken
}

fn wake_selected_futex_tasks(task_ids: &[u64], count: usize) -> usize {
    let mut woken = 0usize;
    for task_id in task_ids.iter().copied().take(count) {
        if multitask::wake_user_task(task_id) {
            woken += 1;
        }
    }
    woken
}

fn robust_owner_death_value(value: u32, task_id: u64) -> Option<(u32, bool)> {
    let task_tid = u32::try_from(task_id).ok()? & FUTEX_TID_MASK;
    if value & FUTEX_TID_MASK != task_tid {
        return None;
    }
    Some((
        (value & FUTEX_WAITERS_BIT) | FUTEX_OWNER_DIED_BIT,
        value & FUTEX_WAITERS_BIT != 0,
    ))
}

fn robust_futex_address(entry: u64, offset: i64) -> Option<u64> {
    let address = if offset >= 0 {
        entry.checked_add(offset as u64)?
    } else {
        entry.checked_sub(offset.unsigned_abs())?
    };
    let end = address.checked_add(core::mem::size_of::<u32>() as u64)?;
    ((address & 0x3) == 0
        && (paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&address)
        && end <= paging::USER_SPACE_END_EXCLUSIVE)
        .then_some(address)
}

fn read_user_u64(address_space: &paging::ProcessAddressSpace, address: u64) -> Option<u64> {
    let mut bytes = [0_u8; 8];
    address_space
        .copy_from_user(VirtAddr::new(address), &mut bytes)
        .ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn cleanup_robust_futex(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    task_id: u64,
    entry: u64,
    futex_offset: i64,
) -> bool {
    let address_space = process_state.address_space();
    let Some(futex_address) = robust_futex_address(entry, futex_offset) else {
        return false;
    };
    let Ok(mut value) = address_space.atomic_load_user_u32(futex_address) else {
        return false;
    };
    for _ in 0..ROBUST_CMPXCHG_RETRY_LIMIT {
        let Some((owner_died, had_waiters)) = robust_owner_death_value(value, task_id) else {
            return false;
        };
        match address_space.atomic_compare_exchange_user_u32(futex_address, value, owner_died) {
            Ok(Ok(_)) => {
                if had_waiters {
                    if let Ok(keys) = kernel_generated_futex_wake_keys(
                        process_state,
                        address_space_root,
                        futex_address,
                    ) {
                        let _ = wake_futex_waiter_candidates(
                            keys,
                            1,
                            linux_abi::FUTEX_BITSET_MATCH_ANY,
                        );
                    }
                }
                return true;
            }
            Ok(Err(observed)) => value = observed,
            Err(_) => return false,
        }
    }
    false
}

fn cleanup_robust_list(
    process_state: &multitask::UserProcessState,
    address_space_root: u64,
    task_id: u64,
    robust_list_head: u64,
    robust_list_len: u64,
) -> usize {
    let address_space = process_state.address_space();
    if robust_list_head == 0 || robust_list_len != ROBUST_LIST_HEAD_SIZE {
        return 0;
    }
    let Some(mut entry) = read_user_u64(address_space, robust_list_head) else {
        return 0;
    };
    let Some(futex_offset) =
        read_user_u64(address_space, robust_list_head.saturating_add(8)).map(|value| value as i64)
    else {
        return 0;
    };
    let Some(pending) = read_user_u64(address_space, robust_list_head.saturating_add(16)) else {
        return 0;
    };
    let pending_entry = pending & !ROBUST_LIST_PI_BIT;
    let mut cleaned = 0usize;

    for _ in 0..ROBUST_LIST_LIMIT {
        let current_entry = entry & !ROBUST_LIST_PI_BIT;
        if current_entry == robust_list_head {
            break;
        }
        if current_entry == 0 || entry & ROBUST_LIST_PI_BIT != 0 {
            return cleaned;
        }
        let Some(next) = read_user_u64(address_space, current_entry) else {
            return cleaned;
        };
        if current_entry != pending_entry
            && cleanup_robust_futex(
                process_state,
                address_space_root,
                task_id,
                current_entry,
                futex_offset,
            )
        {
            cleaned += 1;
        }
        entry = next;
    }

    if pending_entry != 0
        && pending & ROBUST_LIST_PI_BIT == 0
        && cleanup_robust_futex(
            process_state,
            address_space_root,
            task_id,
            pending_entry,
            futex_offset,
        )
    {
        cleaned += 1;
    }
    cleaned
}

pub(crate) fn cleanup_retired_linux_thread_state(
    task_id: u64,
    process_id: u64,
    clear_child_tid: u64,
    robust_list_head: u64,
    robust_list_len: u64,
) -> usize {
    if process_id == 0 {
        return 0;
    }
    multitask::with_process_state_by_pid_mut(process_id, |process_state| {
        let address_space_root = process_state.address_space_root();
        let mut cleaned = cleanup_robust_list(
            process_state,
            address_space_root,
            task_id,
            robust_list_head,
            robust_list_len,
        );
        if clear_child_tid != 0
            && (clear_child_tid & 0x3) == 0
            && process_state
                .address_space()
                .atomic_store_user_u32_release(clear_child_tid, 0)
                .is_ok()
        {
            if let Ok(keys) =
                kernel_generated_futex_wake_keys(process_state, address_space_root, clear_child_tid)
            {
                let _ = wake_futex_waiter_candidates(keys, 1, linux_abi::FUTEX_BITSET_MATCH_ANY);
            }
            cleaned += 1;
        }
        cleaned
    })
    .unwrap_or(0)
}

pub fn cleanup_linux_thread_exit() {
    #[cfg(rustos_kcov)]
    super::kcov_ops::detach_current_task();
    if let Some(task_id) = multitask::current_user_thread_id() {
        clear_futex_waiter(task_id);
        crate::arch::rtc::disarm_sleep_waiter(task_id);
    }
    let cleanup = multitask::with_current_user_linux_state_mut(
        |process_id, task_id, abi, _, _, linux_thread_state| {
            // abi(guard): the operation exists for one personality only
            if abi != crate::user::abi::UserAbi::Linux {
                return None;
            }
            let state = linux_thread_state.as_mut()?;
            let cleanup = (
                process_id,
                task_id,
                state.clear_child_tid,
                state.robust_list_head,
                state.robust_list_len,
            );
            state.clear_child_tid = 0;
            state.robust_list_head = 0;
            state.robust_list_len = 0;
            Some(cleanup)
        },
    )
    .flatten();
    if let Some((process_id, task_id, clear_child_tid, robust_list_head, robust_list_len)) = cleanup
    {
        // The tid word is stored as an atomic on the physical page under the
        // process-state lock, which cannot break copy-on-write. If a sibling's
        // fork() just shared the page, the store would silently fail and the
        // joiner would sleep forever, so resolve the sharing first. Best
        // effort: a fork landing between this and the store can still win.
        if clear_child_tid != 0 {
            let _ = usermem::validate_current_user_write_buffer(clear_child_tid, size_of::<u32>());
        }
        let _ = cleanup_retired_linux_thread_state(
            task_id,
            process_id,
            clear_child_tid,
            robust_list_head,
            robust_list_len,
        );
    }
}

// RING3-MIGRATION-REFERENCE START: scheduler-thread substrate exception:
// syscalld/procd own Linux thread metadata admission policy. Ring0 keeps
// FS-base mutation and clear_child_tid substrate.
pub fn syscall_linux_arch_prctl(_code: u64, _arg: u64) -> u64 {
    // Pure range check on the code and the user VA bound; no service state.
    if !valid_arch_prctl_locally(_code, _arg) {
        return linux_errno(LINUX_EINVAL);
    }
    match _code {
        linux_abi::ARCH_SET_FS => {
            let Some(result) =
                multitask::with_current_user_linux_state_mut(|_, _, abi, _, _, thread_state| {
                    // abi(guard): the operation exists for one personality only
                    if abi != crate::user::abi::UserAbi::Linux {
                        return false;
                    }
                    let Some(state) = thread_state.as_mut() else {
                        return false;
                    };
                    state.fs_base = _arg;
                    x86_64::registers::model_specific::FsBase::write(x86_64::VirtAddr::new(_arg));
                    true
                })
            else {
                return linux_errno(LINUX_ENOSYS);
            };
            if result {
                multitask::set_current_linux_tls_fs_base(_arg);
                0
            } else {
                linux_errno(LINUX_ENOSYS)
            }
        }
        linux_abi::ARCH_GET_FS => {
            let fs = x86_64::registers::model_specific::FsBase::read().as_u64();
            linux_unit_result(write_user_bytes(_arg, &fs.to_le_bytes()))
        }
        _ => linux_errno(LINUX_EINVAL),
    }
}

pub fn syscall_linux_set_tid_address(user_ptr: u64) -> u64 {
    let Some(result) =
        multitask::with_current_user_linux_state_mut(|_, tid, abi, _, _, thread_state| {
            // abi(guard): the operation exists for one personality only
            if abi != crate::user::abi::UserAbi::Linux {
                return None;
            }
            let state = thread_state.as_mut()?;
            state.clear_child_tid = user_ptr;
            Some(tid)
        })
    else {
        return linux_errno(LINUX_ENOSYS);
    };
    result.unwrap_or_else(|| linux_errno(LINUX_ENOSYS))
}
// RING3-MIGRATION-REFERENCE END: syscalld/procd-owned Linux thread metadata substrate exception.

fn valid_arch_prctl_locally(code: u64, arg: u64) -> bool {
    match code {
        linux_abi::ARCH_SET_FS => {
            arg == 0 || (paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&arg)
        }
        linux_abi::ARCH_GET_FS => true,
        _ => false,
    }
}

pub fn syscall_linux_kill(pid: u64, signal: u64) -> u64 {
    // `pid` is a C `int`; the register's upper half is not ABI.
    let pid_i32 = pid as u32 as i32;
    if pid_i32 == -1 {
        // Broadcast `kill(-1, sig)` stays unsupported rather than risking
        // cross-session signal fanout.
        return linux_errno(LINUX_ENOSYS);
    }
    if signal > crate::user::linux::MAX_SIGNAL_NUMBER as u64 {
        return linux_errno(LINUX_EINVAL);
    }
    if pid_i32 > 0 {
        // tid 0: process-directed, so a retired leader cannot make kill() ESRCH.
        return procd_tgkill(pid_i32 as u64, 0, signal);
    }
    linux_unit_result(kill_process_group(pid_i32, signal))
}

fn can_signal_process(
    caller: multitask::ProcessSecurityContext,
    target: multitask::ProcessSecurityContext,
) -> bool {
    caller.is_logical_admin()
        || caller.uid() == target.uid()
        || caller.uid() == target.suid()
        || caller.euid() == target.uid()
        || caller.euid() == target.suid()
}

fn process_group_target(pid_i32: i32, caller_pgid: u64) -> Option<u64> {
    match pid_i32 {
        0 => Some(caller_pgid),
        ..=-2 => Some(i64::from(pid_i32).wrapping_neg() as u64),
        _ => None,
    }
}

fn kill_process_group(pid_i32: i32, signal: u64) -> Result<(), i64> {
    let caller_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
    let Some((caller_pgid, caller_sec)) =
        multitask::with_process_state_by_pid(caller_pid, |ps| {
            (
                ps.linux_posix().effective_pgid(caller_pid),
                ps.security(),
            )
        })
    else {
        return Err(LINUX_ESRCH);
    };
    let target_pgid = process_group_target(pid_i32, caller_pgid).ok_or(LINUX_EINVAL)?;
    let mut matched_any = false;
    let mut signal_self = false;
    let mut targets = alloc::vec::Vec::new();
    multitask::for_each_visible_process(|tpid, _, ps| {
        if ps.linux_posix().effective_pgid(tpid) != target_pgid {
            return;
        }
        matched_any = true;
        if !can_signal_process(caller_sec, ps.security()) {
            return;
        }
        if tpid == caller_pid {
            signal_self = true;
        } else {
            targets.push(tpid);
        }
    });
    if signal_self {
        targets.push(caller_pid);
    }
    if !matched_any {
        return Err(LINUX_ESRCH);
    }
    if targets.is_empty() {
        return Err(LINUX_EPERM);
    }
    let mut delivered = false;
    let mut last_err = LINUX_ESRCH;
    for target_pid in targets {
        match deliver_tgkill(target_pid, 0, signal) {
            Ok(()) => delivered = true,
            Err(err) => last_err = err,
        }
    }
    if delivered { Ok(()) } else { Err(last_err) }
}

pub fn syscall_linux_tkill(tid: u64, signal: u64) -> u64 {
    let tid_i64 = tid as u32 as i32 as i64;
    if let Some(errno) = thread_directed_target_error(tid_i64, None) {
        return linux_errno(errno);
    }
    let pid = match multitask::current_user_process_id() {
        Some(id) => id,
        None => return linux_errno(LINUX_ENOSYS),
    };
    procd_tgkill(pid, tid_i64 as u64, signal)
}

pub fn syscall_linux_tgkill(tgid: u64, tid: u64, signal: u64) -> u64 {
    let tid_i64 = tid as u32 as i32 as i64;
    let tgid_i64 = tgid as u32 as i32 as i64;
    if let Some(errno) = thread_directed_target_error(tid_i64, Some(tgid_i64)) {
        return linux_errno(errno);
    }
    procd_tgkill(tgid_i64 as u64, tid_i64 as u64, signal)
}

/// `tkill`/`tgkill` name one thread: a non-positive tid (or thread-group id)
/// is `EINVAL`. Only the internal `kill` path uses tid 0 for "the process".
fn thread_directed_target_error(tid: i64, tgid: Option<i64>) -> Option<i64> {
    (tid <= 0 || tgid.is_some_and(|tgid| tgid <= 0)).then_some(LINUX_EINVAL)
}

fn procd_tgkill(tgid: u64, tid: u64, signal: u64) -> u64 {
    linux_unit_result(deliver_tgkill(tgid, tid, signal))
}

fn deliver_tgkill(tgid: u64, tid: u64, signal: u64) -> Result<(), i64> {
    if signal > crate::user::linux::MAX_SIGNAL_NUMBER as u64 || tgid == 0 {
        return Err(LINUX_EINVAL);
    }
    let sender_pid = multitask::current_user_process_id().unwrap_or(0);
    let queued = if tid == 0 {
        multitask::queue_linux_process_signal(tgid, signal)
    } else {
        multitask::queue_linux_signal(tgid, tid, signal)
    };
    if matches!(queued, Ok(true))
        && tid == 0
        && signal == linux_abi::SIGKILL
        && sender_pid != tgid
    {
        // Do not call `terminate_process_once_and_finalize` against a process
        // that is already executing its own `finish_linux_process_termination`:
        // `Reason::Terminated` would forcibly retire the winning terminator
        // mid-teardown before it finishes closing handles or publishing status.
        if !multitask::is_user_process_exiting(tgid) {
            super::super::terminate_process_once_and_finalize(tgid);
        }
        return Ok(());
    }
    match queued {
        Ok(true) => Ok(()),
        Ok(false) => {
            if let Some(target_abi) = multitask::user_target_abi_if_alive(tgid, tid) {
                if signal == 0 {
                    return Ok(());
                }
                // abi(policy): a Windows process has no signal delivery; SIGKILL from another process terminates it
                if target_abi == multitask::UserAbi::Windows
                    && sender_pid != tgid
                    && signal == linux_abi::SIGKILL
                {
                    super::super::terminate_process_once_and_finalize(tgid);
                    return Ok(());
                }
            }
            Err(LINUX_ESRCH)
        }
        Err(()) => Err(LINUX_EAGAIN),
    }
}

pub fn syscall_linux_set_robust_list(head_ptr: u64, len: u64) -> u64 {
    if len != ROBUST_LIST_HEAD_SIZE {
        return linux_errno(LINUX_EINVAL);
    }
    if head_ptr != 0
        && (!(paging::USER_SPACE_BASE..paging::USER_SPACE_END_EXCLUSIVE).contains(&head_ptr)
            || head_ptr
                .checked_add(ROBUST_LIST_HEAD_SIZE)
                .is_none_or(|end| end > paging::USER_SPACE_END_EXCLUSIVE))
    {
        return linux_errno(LINUX_EFAULT);
    }
    // The thread's robust-list head lives only in `thread_state`, which
    // `get_robust_list`, exit cleanup and fork read; the syscalld mirror it
    // used to update was never consulted, so no round trip is needed.
    let updated = multitask::with_current_user_linux_state_mut(|_, _, abi, _, _, thread_state| {
        // abi(guard): the operation exists for one personality only
        if abi != crate::user::abi::UserAbi::Linux {
            return false;
        }
        let Some(state) = thread_state.as_mut() else {
            return false;
        };
        state.robust_list_head = head_ptr;
        state.robust_list_len = len;
        true
    })
    .unwrap_or(false);
    if updated {
        0
    } else {
        linux_errno(LINUX_ENOSYS)
    }
}

pub fn syscall_linux_get_robust_list(pid: u64, head_ptr_ptr: u64, len_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let current_process_id = multitask::current_user_process_id().ok_or(LINUX_ENOSYS)?;
        let current_task_id = multitask::current_user_thread_id().ok_or(LINUX_ENOSYS)?;
        let target_task_id = if pid == 0 { current_task_id } else { pid };
        let snapshot = multitask::linux_thread_snapshot_by_ids(current_process_id, target_task_id)
            .ok_or(LINUX_ESRCH)?;
        let head = snapshot.thread_state.robust_list_head.to_le_bytes();
        let len = snapshot.thread_state.robust_list_len.to_le_bytes();
        write_user_bytes(head_ptr_ptr, &head)?;
        write_user_bytes(len_ptr, &len)
    })())
}

/// rseq is not implemented: `ENOSYS` is the documented "unsupported" answer and
/// makes libc fall back to its non-rseq paths. syscalld used to be asked and
/// always answered `ENOSYS` without reading the request, one round trip per
/// thread start.
pub fn syscall_linux_rseq(_area_ptr: u64, _len: u64, _flags: u64, _signature: u64) -> u64 {
    linux_errno(LINUX_ENOSYS)
}

#[cfg(test)]
#[path = "futex_thread_tests.rs"]
mod tests;
