//! Socket descriptor references and lossless final-release custody.
//!
//! - **Owner:** `kernel-compat` owns the fixed `SOCKET_CUSTODY_CAPACITY` slot
//!   table and local reference counts for netd-backed socket descriptions.
//! - **Boundary:** Reserves custody before reply publication; foreground
//!   dup/fork/close update local counts and defer final CLOSE + ACK to maintenance.
//! - **Lifecycle:** `Empty -> Live -> Close/Closing -> Ack/Acking -> Empty` on
//!   the same reserved slot without post-close allocation; epoch-bound throughout.
//! - **Concurrency:** `REFERENCES` spinlock protects slot table transitions;
//!   `DRAINING` Acquire/Release claim serializes maintenance executor turns.
//! - **Failure:** Full custody table rejects new initial publication before reply;
//!   failed closes/ACKs rotate with exponential backoff without losing custody.
//! - **Forbidden:** Foreground close IPC blocking, slot reuse before ACK, or
//!   executing maintenance from forged/missing kernel task identity.
//! - **Evidence:** `service-mutation-recovery/ServiceMutationRecovery`,
//!   `netd-deferred-reply/NetdDeferredReply`, and `netd_refs::tests`.

use super::*;
use super::super::super::stream_tx::close_ring;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use nucleus_core::util::ring::RingBuffer;
use rustos_user_abi::netd_close_ring as close_ring_wire;
use rustos_user_abi::syscall::{
    NETD_IPC_OP_REF_MAINTENANCE, NETD_REF_ACK_BATCH_MAX, NETD_REF_CLOSE_MAX, NetdRefAckWire,
};

// Includes live descriptions and all pending/in-flight final releases. This
// exceeds netd's 8192 netlink + 1024 INET live socket ceilings without creating
// an unbounded post-close allocation. Admission fails before reply binding.
const SOCKET_CUSTODY_CAPACITY: usize = 16 * 1024;
const CLOSES_PER_TURN: usize = NETD_REF_CLOSE_MAX;
const TURN_BYTES: usize = NETD_REF_ACK_BATCH_MAX * size_of::<NetdRefAckWire>();
const _: () = assert!(CLOSES_PER_TURN * 2 <= NETD_REF_ACK_BATCH_MAX);
const MAX_TURNS_PER_SWEEP: usize = 8;
const ACK_BACKLOG_CONTINUE_THRESHOLD: usize = 16;
const ENFILE_BACKPRESSURE_WAIT_MS: u64 = 20;
const SOCKET_CREATE_BACKPRESSURE_WAIT_MS: u64 = 5;
const SOCKET_CREATE_BACKPRESSURE_HIGH_WATER: usize = CLOSES_PER_TURN;
const NO_SLOT: u16 = u16::MAX;
// One RPC per turn. A failed exact idempotent close/ACK
// rotates and backs off; it cannot occupy this executor for a fresh 5 s lease.
const MAINTENANCE_TURN_MS: u64 =
    rustos_user_abi::performance::IPC_INTERACTIVE_CONTROL_HARD_LIMIT_MS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase { Empty, Live, Close, Closing, Ack, Acking }

#[derive(Clone, Copy)]
struct Slot {
    token: u64,
    epoch: u64,
    operation: u64,
    references: u64,
    retry_after_ns: u64,
    wait_generation: u64,
    failures: u8,
    phase: Phase,
    next: u16,
}

impl Slot {
    const EMPTY: Self = Self {
        token: 0, epoch: 0, operation: 0, references: 0,
        retry_after_ns: 0, wait_generation: 1, failures: 0, phase: Phase::Empty, next: NO_SLOT,
    };
}

#[derive(Clone, Copy)]
struct Work {
    index: u16,
    token: u64,
    epoch: u64,
    operation: u64,
    phase: Phase,
}

impl Work {
    const EMPTY: Self = Self {
        index: 0, token: 0, epoch: 0, operation: 0, phase: Phase::Empty,
    };

    fn wire_key(self) -> NetdRefAckWire {
        NetdRefAckWire {
            operation_hi: self.epoch,
            operation_lo: self.operation,
            socket_token: self.token,
            op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE,
            ..NetdRefAckWire::default()
        }
    }

    fn sq_entry(self) -> close_ring_wire::SqEntry {
        close_ring_wire::SqEntry {
            epoch: self.epoch,
            operation: self.operation,
            socket_token: self.token,
            op: SYSCALL_OFFLOAD_OP_LINUX_CLOSE,
            flags: 0,
            reserved: 0,
        }
    }
}

struct Registry<const N: usize> {
    slots: [Slot; N],
    buckets: [u16; N],
    free_head: u16,
    next_unused: usize,
    len: usize,
    closing_in_flight: usize,
    pending_closes_total: usize,
    last_close_epoch: u64,
    mixed_close_epochs: bool,
    closes: RingBuffer<u16, N>,
    acks: RingBuffer<u16, N>,
}

impl<const N: usize> Registry<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two() && N <= u16::MAX as usize);
        Self {
            slots: [Slot::EMPTY; N], buckets: [NO_SLOT; N], free_head: NO_SLOT,
            next_unused: 0, len: 0, closing_in_flight: 0,
            pending_closes_total: 0, last_close_epoch: 0, mixed_close_epochs: false,
            closes: RingBuffer::new(), acks: RingBuffer::new(),
        }
    }

    fn note_close_queued(&mut self, epoch: u64) {
        if self.pending_closes_total == 0 {
            self.last_close_epoch = epoch;
            self.mixed_close_epochs = false;
        } else if self.last_close_epoch != epoch {
            self.mixed_close_epochs = true;
        }
        self.pending_closes_total += 1;
    }

    fn note_close_resolved(&mut self) {
        debug_assert!(self.pending_closes_total > 0);
        self.pending_closes_total -= 1;
        if self.pending_closes_total == 0 {
            self.last_close_epoch = 0;
            self.mixed_close_epochs = false;
        }
    }

    fn has_pending_for_other_epoch(&self, epoch: u64) -> bool {
        self.mixed_close_epochs
            || (self.pending_closes_total != 0 && self.last_close_epoch != epoch)
    }

    fn bucket(token: u64) -> usize {
        let mut mixed = token;
        mixed ^= mixed >> 33;
        mixed = mixed.wrapping_mul(0xff51_afd7_ed55_8ccd);
        mixed ^= mixed >> 33;
        mixed as usize & (N - 1)
    }

    fn find(&self, token: u64) -> Option<usize> {
        let mut index = self.buckets[Self::bucket(token)];
        while index != NO_SLOT {
            let slot = self.slots[index as usize];
            if slot.token == token { return Some(index as usize); }
            index = slot.next;
        }
        None
    }

    fn wait_generation(&self, token: u64, epoch: u64) -> Option<u64> {
        let slot = &self.slots[self.find(token)?];
        (slot.phase == Phase::Live && slot.epoch == epoch).then_some(slot.wait_generation)
    }

    fn note_wait_generation(&mut self, token: u64, epoch: u64, generation: u64) {
        let Some(index) = self.find(token) else { return; };
        let slot = &mut self.slots[index];
        super::super::super::broker_ops::waitset_broker_ops::advance_netd_wait_generation(
            &mut slot.wait_generation, (slot.phase == Phase::Live).then_some(slot.epoch),
            epoch, generation,
        );
    }

    fn reserve(&mut self, token: u64, epoch: u64, operation: u64) -> Result<(), i64> {
        if token == 0 || epoch == 0 || operation == 0 { return Err(LINUX_EINVAL); }
        // Old handles must never alias an equal token minted by a replacement
        // provider. Keep the old epoch's slot until its last descriptor closes.
        if self.find(token).is_some() { return Err(LINUX_EEXIST); }
        if self.len == N { return Err(LINUX_ENOSPC); }
        let index = if self.free_head != NO_SLOT {
            let index = self.free_head as usize;
            self.free_head = self.slots[index].next;
            index
        } else {
            let index = self.next_unused;
            assert!(index < N, "occupied + free slots account for fixed storage");
            self.next_unused += 1;
            index
        };
        let bucket = Self::bucket(token);
        self.slots[index] = Slot {
            token, epoch, operation, references: 1, phase: Phase::Live,
            next: self.buckets[bucket], ..Slot::EMPTY
        };
        self.buckets[bucket] = index as u16;
        self.len += 1;
        Ok(())
    }

    fn forget(&mut self, index: usize) {
        // Stable custody slots never move: queue and in-flight owners retain
        // these indices. Unlink from the separate hash chain immediately, so
        // closed-token churn cannot accumulate tombstones under this leaf.
        let bucket = Self::bucket(self.slots[index].token);
        let next = self.slots[index].next;
        if self.buckets[bucket] == index as u16 {
            self.buckets[bucket] = next;
        } else {
            let mut previous = self.buckets[bucket];
            loop {
                assert!(previous != NO_SLOT, "occupied slot belongs to its hash chain");
                if self.slots[previous as usize].next == index as u16 {
                    self.slots[previous as usize].next = next;
                    break;
                }
                previous = self.slots[previous as usize].next;
            }
        }
        self.slots[index] = Slot { next: self.free_head, ..Slot::EMPTY };
        self.free_head = index as u16;
        self.len -= 1;
    }

    fn cancel_unpublished(&mut self, token: u64, epoch: u64) {
        let Some(index) = self.find(token) else {
            panic!("unpublished socket retains its reserved slot");
        };
        let slot = self.slots[index];
        assert!(slot.epoch == epoch && slot.phase == Phase::Live && slot.references == 1,
            "only the initial unbound socket reference can be cancelled");
        self.forget(index);
    }

    fn acquire(&mut self, token: u64) -> Result<u64, i64> {
        let index = self.find(token).ok_or(LINUX_EBADF)?;
        let slot = &mut self.slots[index];
        if slot.phase != Phase::Live || slot.references == 0 { return Err(LINUX_EBADF); }
        slot.references = slot.references.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
        Ok(slot.epoch)
    }

    #[cfg(test)]
    fn release(&mut self, token: u64) -> Result<bool, i64> {
        self.release_with_epoch(token).map(|epoch| epoch.is_some())
    }

    fn release_with_epoch(&mut self, token: u64) -> Result<Option<u64>, i64> {
        let index = self.find(token).ok_or(LINUX_EBADF)?;
        let slot = &mut self.slots[index];
        if slot.phase != Phase::Live || slot.references == 0 { return Err(LINUX_EBADF); }
        slot.references -= 1;
        if slot.references != 0 { return Ok(None); }
        let epoch = slot.epoch;
        slot.phase = Phase::Close;
        // Every queue member owns one distinct occupied slot; in-flight and
        // live slots count against the same N, so this cannot run out of room.
        assert!(self.closes.push(index as u16), "reserved socket final-close capacity");
        self.note_close_queued(epoch);
        Ok(Some(epoch))
    }

    fn release_lane_clear(&self) -> bool {
        self.closes.len() < CLOSES_PER_TURN
    }

    fn pending_close_count_for_epoch(&self, epoch: u64) -> usize {
        if epoch == 0 || self.pending_closes_total == 0 {
            return 0;
        }
        if !self.mixed_close_epochs {
            return if self.last_close_epoch == epoch {
                self.pending_closes_total
            } else {
                0
            };
        }
        self.slots[..self.next_unused]
            .iter()
            .filter(|slot| {
                slot.epoch == epoch && matches!(slot.phase, Phase::Close | Phase::Closing)
            })
            .count()
    }

    fn try_claim_closes_for_epoch(
        &mut self,
        epoch: u64,
        now_ns: u64,
        out: &mut [Work; CLOSES_PER_TURN],
    ) -> usize {
        let scanned = self.closes.len();
        let mut taken = 0;
        for _ in 0..scanned {
            if taken >= CLOSES_PER_TURN {
                break;
            }
            if let Some(work) = self.try_pop_ready(Phase::Close, now_ns, Some(epoch)) {
                out[taken] = work;
                taken += 1;
            }
        }
        taken
    }

    fn requeue_unpushed(&mut self, work: Work) {
        assert!(work.phase == Phase::Closing);
        debug_assert!(self.closing_in_flight > 0);
        self.closing_in_flight -= 1;
        let slot = self.owned_slot(work);
        slot.phase = Phase::Close;
        assert!(self.closes.push(work.index), "unpushed close retains capacity at the tail");
    }

    fn complete_from_cq(&mut self, entry: close_ring_wire::CqEntry, now_ns: u64) -> bool {
        let Some(index) = self.find(entry.socket_token) else {
            return false;
        };
        let slot = self.slots[index];
        // CQ entries originate from Ring 3: ignore stale, duplicate, or forged
        // keys instead of asserting on untrusted completions.
        if slot.phase != Phase::Closing
            || slot.epoch != entry.epoch
            || slot.operation != entry.operation
        {
            return false;
        }
        let work = Work {
            index: index as u16,
            token: slot.token,
            epoch: slot.epoch,
            operation: slot.operation,
            phase: Phase::Closing,
        };
        if entry.status == 0 || i64::from(entry.status) == LINUX_EBADF {
            self.complete(work);
            true
        } else {
            self.retry(work, now_ns);
            false
        }
    }

    /// Retires queued or close-ring in-flight slots belonging to dead epochs.
    /// Caller must hold `DRAINING` so no concurrent IPC turn owns `Closing` or
    /// `Acking` slots.
    fn retire_stale_epochs(&mut self, live_epoch: u64) -> usize {
        if live_epoch == 0 {
            return 0;
        }
        let closes_may_be_stale = self.closes.len() != 0
            && (self.mixed_close_epochs || self.last_close_epoch != live_epoch);
        let closing_may_be_stale = self.closing_in_flight != 0
            && (self.mixed_close_epochs || self.last_close_epoch != live_epoch);
        let mut retired = 0;
        if closes_may_be_stale {
            let scanned = self.closes.len();
            for _ in 0..scanned {
                let Some(index) = self.closes.pop() else {
                    break;
                };
                let slot = self.slots[index as usize];
                assert!(slot.phase == Phase::Close, "queued close phase must match its lane");
                if slot.epoch != live_epoch {
                    self.forget(index as usize);
                    retired += 1;
                } else {
                    assert!(self.closes.push(index), "live close keeps its reserved slot");
                }
            }
        }
        let ack_scanned = self.acks.len();
        for _ in 0..ack_scanned {
            let Some(index) = self.acks.pop() else {
                break;
            };
            let slot = self.slots[index as usize];
            assert!(slot.phase == Phase::Ack, "queued ack phase must match its lane");
            if slot.epoch != live_epoch {
                self.forget(index as usize);
                retired += 1;
            } else {
                assert!(self.acks.push(index), "live ack keeps its reserved slot");
            }
        }
        if closing_may_be_stale {
            for index in 0..self.next_unused {
                let slot = self.slots[index];
                if slot.phase == Phase::Closing && slot.epoch != live_epoch {
                    debug_assert!(self.closing_in_flight > 0);
                    self.closing_in_flight -= 1;
                    self.forget(index);
                    retired += 1;
                }
            }
        }
        if closes_may_be_stale || closing_may_be_stale {
            self.pending_closes_total = self.closes.len() + self.closing_in_flight;
            self.mixed_close_epochs = false;
            self.last_close_epoch = if self.pending_closes_total == 0 {
                0
            } else {
                live_epoch
            };
        }
        retired
    }

    fn queue(&mut self, phase: Phase) -> &mut RingBuffer<u16, N> {
        match phase {
            Phase::Close => &mut self.closes,
            Phase::Ack => &mut self.acks,
            _ => unreachable!("only queued phases own a FIFO"),
        }
    }

    fn try_pop_ready(&mut self, phase: Phase, now_ns: u64, epoch: Option<u64>) -> Option<Work> {
        let index = self.queue(phase).pop()?;
        let slot = &mut self.slots[index as usize];
        assert!(slot.phase == phase, "queued socket phase must match its lane");
        if slot.retry_after_ns > now_ns || epoch.is_some_and(|epoch| epoch != slot.epoch) {
            assert!(self.queue(phase).push(index), "rotation keeps its reserved slot");
            return None;
        }
        slot.phase = if phase == Phase::Close {
            self.closing_in_flight += 1;
            Phase::Closing
        } else {
            Phase::Acking
        };
        Some(Work {
            index, token: slot.token, epoch: slot.epoch,
            operation: slot.operation, phase: slot.phase,
        })
    }

    #[cfg(test)]
    fn claim(&mut self, phase: Phase, now_ns: u64, epoch: Option<u64>) -> Option<Work> {
        let scanned = self.queue(phase).len();
        for _ in 0..scanned {
            if let Some(work) = self.try_pop_ready(phase, now_ns, epoch) {
                return Some(work);
            }
        }
        None
    }

    fn owned_slot(&mut self, work: Work) -> &mut Slot {
        let slot = &mut self.slots[work.index as usize];
        assert!(slot.token == work.token && slot.epoch == work.epoch
            && slot.operation == work.operation && slot.phase == work.phase,
            "exact in-flight socket custody cannot be replaced or acknowledged twice");
        slot
    }

    fn confirmed_close(&mut self, work: Work) {
        assert!(work.phase == Phase::Closing);
        let slot = self.owned_slot(work);
        slot.phase = Phase::Ack;
        slot.failures = 0;
        slot.retry_after_ns = 0;
        debug_assert!(self.closing_in_flight > 0);
        self.closing_in_flight -= 1;
        self.note_close_resolved();
        assert!(self.acks.push(work.index), "CLOSE replaces itself by ACK in reserved custody");
    }

    fn complete(&mut self, work: Work) {
        let _ = self.owned_slot(work);
        if work.phase == Phase::Closing {
            debug_assert!(self.closing_in_flight > 0);
            self.closing_in_flight -= 1;
            self.note_close_resolved();
        }
        self.forget(work.index as usize);
    }

    fn retry(&mut self, work: Work, now_ns: u64) {
        let phase = if work.phase == Phase::Closing {
            debug_assert!(self.closing_in_flight > 0);
            self.closing_in_flight -= 1;
            Phase::Close
        } else {
            Phase::Ack
        };
        let slot = self.owned_slot(work);
        slot.failures = slot.failures.saturating_add(1);
        slot.retry_after_ns = now_ns.saturating_add(retry_delay_ns(slot.failures));
        slot.phase = phase;
        assert!(self.queue(phase).push(work.index), "failed work retains capacity at the tail");
    }
}

const fn retry_delay_ns(failures: u8) -> u64 {
    let shift = if failures > 8 { 8 } else { failures };
    (4_u64 << shift) * 1_000_000
}

static REFERENCES: TrackedSpinLock<Registry<SOCKET_CUSTODY_CAPACITY>,
    { LockClass::NetdDeferredRef as u8 }> = TrackedSpinLock::new(Registry::new());
static NEXT_OPERATION: AtomicU64 = AtomicU64::new(1);
static DRAINING: AtomicBool = AtomicBool::new(false);
static PENDING_CLOSES: AtomicUsize = AtomicUsize::new(0);
static CLOSE_QUEUED: AtomicUsize = AtomicUsize::new(0);
static DRAIN_PROGRESS_EPOCH: AtomicU64 = AtomicU64::new(1);

const DRAIN_WAITER_CAPACITY: usize = 64;
const EMPTY_WAITER: u64 = u64::MAX;
const BACKPRESSURE_SLEEP_SLICE_NS: u64 = 1_000_000;
static DRAIN_WAITERS: [AtomicU64; DRAIN_WAITER_CAPACITY] =
    [const { AtomicU64::new(EMPTY_WAITER) }; DRAIN_WAITER_CAPACITY];

fn sync_global_metrics<const N: usize>(registry: &Registry<N>) {
    // ORDERING: Release publishes updated close counts after `REFERENCES` state transitions.
    PENDING_CLOSES.store(registry.pending_closes_total, Ordering::Release);
    // ORDERING: Release pairs with lock-free `CLOSE_QUEUED` Acquire reads on socket creation.
    CLOSE_QUEUED.store(registry.closes.len(), Ordering::Release);
}

struct DrainWaiterGuard {
    slot: Option<usize>,
}

impl DrainWaiterGuard {
    fn register() -> Self {
        let Some(task_id) = multitask::current_task_id().filter(|&id| id != EMPTY_WAITER) else {
            return Self { slot: None };
        };
        for (idx, slot) in DRAIN_WAITERS.iter().enumerate() {
            // ORDERING: Release publishes the waiter task ID; Relaxed suffices on contention retry.
            if slot
                .compare_exchange(EMPTY_WAITER, task_id, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                // ORDERING: SeqCst pairs with `notify_drain_progress`'s SeqCst fence after
                // advancing `DRAIN_PROGRESS_EPOCH` so wakes cannot be lost.
                fence(Ordering::SeqCst);
                return Self { slot: Some(idx) };
            }
        }
        Self { slot: None }
    }
}

impl Drop for DrainWaiterGuard {
    fn drop(&mut self) {
        if let Some(idx) = self.slot.take() {
            // ORDERING: Release returns the waiter slot after the task leaves its wait loop.
            DRAIN_WAITERS[idx].store(EMPTY_WAITER, Ordering::Release);
        }
    }
}

struct CloseRingWaiterGuard(u64);

impl CloseRingWaiterGuard {
    fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    fn arm(&self) -> bool {
        self.0 != 0 && close_ring::arm_waiter(self.0)
    }
}

impl Drop for CloseRingWaiterGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            close_ring::clear_waiter(self.0);
        }
    }
}

/// Advances `DRAIN_PROGRESS_EPOCH` and wakes registered backpressure waiters.
/// Must be called strictly outside `REFERENCES` and `CLOSE_RING`.
fn notify_drain_progress() {
    // ORDERING: Release publishes registry close completion before advancing the progress token.
    DRAIN_PROGRESS_EPOCH.fetch_add(1, Ordering::Release);
    if nucleus_core::util::lockdep::held_spin_lock_depth() != 0
        || nucleus_core::util::lockdep::irq_context_depth() != 0
    {
        return;
    }
    // ORDERING: SeqCst pairs with `DrainWaiterGuard::register`'s SeqCst fence to prevent lost wakes.
    fence(Ordering::SeqCst);
    let mut woke = false;
    for slot in &DRAIN_WAITERS {
        // ORDERING: Acquire pairs with waiter registration Release before waking the task.
        let task_id = slot.load(Ordering::Acquire);
        if task_id != EMPTY_WAITER {
            woke |= multitask::wake_task(task_id);
        }
    }
    if woke {
        multitask::request_deferred_reschedule();
    }
}

pub(in crate::user::syscall::linux) fn on_close_ring_mapped(_epoch: u64) {
    notify_drain_progress();
    multitask::kick_netd_close();
}

pub(in crate::user::syscall::linux) fn on_close_ring_wake(epoch: u64) {
    let _ = try_drain_cq_nonblocking(epoch);
    notify_drain_progress();
    multitask::kick_netd_close();
}

pub(in crate::user::syscall::linux) fn reserve_initial(token: u64, epoch: u64) -> Result<(), i64> {
    // ORDERING: Relaxed is exact for monotonic uniqueness; `REFERENCES` lock publishes lifetime.
    let operation = NEXT_OPERATION.fetch_update(Ordering::Relaxed, Ordering::Relaxed,
        |next| next.checked_add(1)).map_err(|_| LINUX_EOVERFLOW)?;
    REFERENCES.lock().reserve(token, epoch, operation)
}

pub(in crate::user::syscall::linux) fn cancel_initial(token: u64, epoch: u64) {
    REFERENCES.lock().cancel_unpublished(token, epoch);
}

pub(in crate::user::syscall::linux) fn is_live(token: u64, epoch: u64) -> bool {
    wait_generation(token, epoch).is_some()
}

/// The exact epoch-bound generation for a live attached socket. Read this
/// before the shared data level so an overlapping raise matches the waiter.
pub(in crate::user::syscall::linux) fn wait_generation(token: u64, epoch: u64) -> Option<u64> {
    REFERENCES.lock().wait_generation(token, epoch)
}

pub(in crate::user::syscall::linux) fn note_wait_generation(token: u64, epoch: u64, generation: u64) {
    REFERENCES.lock().note_wait_generation(token, epoch, generation);
}

/// Admission hint only: align direct rendezvous admission with the same
/// single-batch watermark (`CLOSES_PER_TURN`) used by socket-creation
/// backpressure so normal bursts stay on the fast lane without starving
/// `service_cleanup`. The snapshot grants neither transfer nor cleanup authority.
pub(in crate::user::syscall::linux) fn release_lane_clear() -> bool {
    REFERENCES.lock().release_lane_clear()
}

/// Bounded producer backpressure for new `socket()` creation only (never
/// called from `close()`/`dup()`/`fork()`, which remain strictly non-blocking).
///
/// When a tight create/close loop pushes unclaimed final closes to one full
/// `CLOSES_PER_TURN` batch, kick `service_cleanup` and yield briefly so dead
/// provider sockets do not pile up into `tcp_stock`/`udp_stock` exhaustion or
/// saturate the UDP RX ring slot pool.
pub(in crate::user::syscall::linux) fn throttle_socket_creation_backlog() {
    if nucleus_core::util::lockdep::preemption_disabled()
        || nucleus_core::util::lockdep::held_spin_lock_depth() != 0
    {
        return;
    }
    // ORDERING: Acquire pairs with `sync_global_metrics` Release to skip locking when below water.
    if CLOSE_QUEUED.load(Ordering::Acquire) < SOCKET_CREATE_BACKPRESSURE_HIGH_WATER {
        return;
    }
    let live_epoch = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD)
        .map(|(_, epoch)| epoch)
        .unwrap_or(0);
    if live_epoch != 0 {
        try_pump_close_ring_nonblocking(live_epoch);
        // ORDERING: Acquire observes queue updates published by `try_pump_close_ring_nonblocking`.
        if CLOSE_QUEUED.load(Ordering::Acquire) < SOCKET_CREATE_BACKPRESSURE_HIGH_WATER {
            return;
        }
    }
    multitask::kick_netd_close();
    let deadline_ns = vfs_meta::netd_deadline_after_ms(
        vfs_meta::netd_monotonic_nanos(),
        SOCKET_CREATE_BACKPRESSURE_WAIT_MS,
    );
    let _waiter = DrainWaiterGuard::register();
    let arm = CloseRingWaiterGuard::new(live_epoch);
    loop {
        // ORDERING: Acquire observes queue updates published by drainer or CQ completion.
        if CLOSE_QUEUED.load(Ordering::Acquire) < SOCKET_CREATE_BACKPRESSURE_HIGH_WATER {
            return;
        }
        let now = vfs_meta::netd_monotonic_nanos();
        if now >= deadline_ns {
            return;
        }
        if live_epoch != 0 && close_ring::cq_non_empty(live_epoch) {
            try_pump_close_ring_nonblocking(live_epoch);
            continue;
        }
        // ORDERING: Acquire captures the progress epoch before checking `DRAINING` and arming sleep.
        let progress = DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire);
        // ORDERING: pairs with `DRAINING.store(false, Release)` after clearing a
        // turn so a sleeping socket creator re-kicks close maintenance once a drainer exits.
        if !DRAINING.load(Ordering::Acquire) {
            multitask::kick_netd_close();
        }
        if !arm.arm() && live_epoch != 0 && close_ring::cq_non_empty(live_epoch) {
            try_pump_close_ring_nonblocking(live_epoch);
            continue;
        }
        let wait_ns = deadline_ns.saturating_sub(now).min(BACKPRESSURE_SLEEP_SLICE_NS);
        crate::arch::rtc::sleep_nanos_unless_with_post_arm(
            wait_ns,
            || {
                // ORDERING: Acquire observes progress or queue drop published before wake.
                DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire) != progress
                    // ORDERING: Acquire pairs with `sync_global_metrics` Release.
                    || CLOSE_QUEUED.load(Ordering::Acquire) < SOCKET_CREATE_BACKPRESSURE_HIGH_WATER
            },
            || {
                // ORDERING: Acquire rechecks progress or queue drop after arming sleep.
                DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire) != progress
                    // ORDERING: Acquire pairs with `sync_global_metrics` Release.
                    || CLOSE_QUEUED.load(Ordering::Acquire) < SOCKET_CREATE_BACKPRESSURE_HIGH_WATER
                    || (live_epoch != 0 && close_ring::cq_non_empty(live_epoch))
            },
        );
    }
}

pub(super) fn acquire(token: u64) -> Result<(), i64> {
    pin(token).map(|_| ())
}

pub(super) fn acquire_batch(tokens: &[u64]) -> Result<(), i64> {
    if tokens.is_empty() {
        return Ok(());
    }
    let mut final_releases = false;
    let result = {
        let mut registry = REFERENCES.lock();
        let mut err = None;
        for (idx, &token) in tokens.iter().enumerate() {
            if let Err(errno) = registry.acquire(token) {
                for &prev in &tokens[..idx] {
                    if let Ok(Some(_)) = registry.release_with_epoch(prev) {
                        final_releases = true;
                    }
                }
                if final_releases {
                    sync_global_metrics(&registry);
                }
                err = Some(errno);
                break;
            }
        }
        err.map_or(Ok(()), Err)
    };
    if final_releases {
        multitask::kick_netd_close();
    }
    result
}

pub(in crate::user::syscall::linux::service_ops) fn pin(token: u64) -> Result<u64, i64> {
    REFERENCES.lock().acquire(token)
}

pub(in crate::user::syscall::linux::service_ops) fn release(token: u64) {
    let final_epoch = {
        let mut registry = REFERENCES.lock();
        let res = registry.release_with_epoch(token);
        if matches!(res, Ok(Some(_))) {
            sync_global_metrics(&registry);
        }
        res
    };
    match final_epoch {
        Ok(Some(_epoch)) => {
            purge_kernel_epoll_object(WAITSET_PROVIDER_NETD, token);
            // Never pump `close_ring` or wake `netd-close-reap` synchronously on
            // foreground `close()`: `notify_owned_endpoint` preempts the caller
            // with a System-class switch (+8-9 us per close) and prevents batching.
            // `nucleus_netd_close_task` pushes coalesced batches into `close_ring`.
            multitask::kick_netd_close();
        }
        Ok(None) => {}
        Err(_) => panic!("socket reference release lost its initial publication custody"),
    }
}

struct DrainClaim;
impl Drop for DrainClaim {
    fn drop(&mut self) {
        // ORDERING: Release publishes this drainer's queue transitions to its successor.
        DRAINING.store(false, Ordering::Release);
    }
}

/// A single provider generation owns the whole turn. The ACK prefix frees
/// space in the provider log before any new CLOSE reservation. Keep space
/// for both lanes even when one has a large backlog of expired retries.
struct Turn {
    work: [Work; NETD_REF_ACK_BATCH_MAX],
    len: usize,
    acks: usize,
}

impl Turn {
    #[cfg(test)]
    fn claim<const N: usize>(registry: &mut Registry<N>, now: u64) -> Option<Self> {
        Self::claim_filtered(registry, now, true)
    }

    fn claim_filtered<const N: usize>(
        registry: &mut Registry<N>,
        now: u64,
        include_closes: bool,
    ) -> Option<Self> {
        let mut turn = Self { work: [Work::EMPTY; NETD_REF_ACK_BATCH_MAX], len: 0, acks: 0 };
        let mut epoch = None;
        for (phase, limit) in [
            (Phase::Ack, NETD_REF_ACK_BATCH_MAX - CLOSES_PER_TURN),
            (Phase::Close, CLOSES_PER_TURN),
        ] {
            if phase == Phase::Close && !include_closes {
                continue;
            }
            let mut taken = 0;
            // Single bounded pass over the full queue so a backed-off or
            // wrong-epoch prefix cannot starve ready entries behind it.
            let scanned = registry.queue(phase).len();
            for _ in 0..scanned {
                if taken >= limit {
                    break;
                }
                let Some(work) = registry.try_pop_ready(phase, now, epoch) else {
                    continue;
                };
                epoch = Some(work.epoch);
                turn.work[turn.len] = work;
                turn.len += 1;
                taken += 1;
            }
            if phase == Phase::Ack { turn.acks = turn.len; }
        }
        epoch.map(|_| turn)
    }

    fn request(&self, task: u64, deadline_ns: u64) -> NetdStagedRequest<TURN_BYTES> {
        let mut request = NetdStagedRequest::new_kernel_maintenance(
            NETD_IPC_OP_REF_MAINTENANCE, task, deadline_ns,
        );
        request.arg0 = self.len as u64;
        request.arg1 = self.acks as u64;
        request.payload_len = (self.len * size_of::<NetdRefAckWire>()) as u32;
        // Statically bounded inline storage: no allocation or fallible exit
        // between claiming the first slot and accounting for every result.
        for (dst, work) in request.inline_payload.chunks_exact_mut(size_of::<NetdRefAckWire>())
            .zip(&self.work[..self.len])
        {
            dst.copy_from_slice(as_bytes(&work.wire_key()));
        }
        request
    }

    fn settle<const N: usize>(
        self, registry: &mut Registry<N>, now: u64, result: Result<(u64, &[u8]), i64>,
    ) -> usize {
        let mut completed = 0;
        for (i, &work) in self.work[..self.len].iter().enumerate() {
            let status = match result {
                // Only the epoch-bound transport can certify retirement.
                // Never interpret an in-band provider errno as that proof.
                Err(LINUX_ESTALE) => {
                    registry.complete(work);
                    completed += 1;
                    continue;
                }
                Ok((count, bytes)) if count == self.len as u64 && bytes.len() == self.len * 4 => {
                    let Some(raw) = bytes.get(i * 4..i * 4 + 4).and_then(|s| s.try_into().ok()) else {
                        registry.retry(work, now);
                        continue;
                    };
                    i32::from_le_bytes(raw) as i64
                }
                _ => { registry.retry(work, now); continue; }
            };
            match work.phase {
                Phase::Closing if status == 0 || status == LINUX_EBADF => {
                    registry.confirmed_close(work);
                }
                Phase::Acking if status == 0 => registry.complete(work),
                _ => { registry.retry(work, now); continue; }
            }
            completed += 1;
        }
        completed
    }
}

fn drain_cq_into_registry(epoch: u64) -> usize {
    const CQ_FLUSH_BATCH: usize = 16;
    let mut batch = [close_ring_wire::CqEntry::default(); CQ_FLUSH_BATCH];
    let mut buffered = 0_usize;
    let mut completed = 0_usize;
    let flush = |entries: &[close_ring_wire::CqEntry]| -> usize {
        if entries.is_empty() {
            return 0;
        }
        let now = vfs_meta::netd_monotonic_nanos();
        let mut done = 0_usize;
        let mut registry = REFERENCES.lock();
        for &entry in entries {
            if registry.complete_from_cq(entry, now) {
                done += 1;
            }
        }
        sync_global_metrics(&registry);
        done
    };
    close_ring::drain_cq(epoch, |entry| {
        if entry.epoch != epoch {
            return;
        }
        batch[buffered] = entry;
        buffered += 1;
        if buffered == CQ_FLUSH_BATCH {
            completed += flush(&batch[..buffered]);
            buffered = 0;
        }
    });
    completed += flush(&batch[..buffered]);
    completed
}

fn try_drain_cq_nonblocking(epoch: u64) -> usize {
    if epoch == 0 || !close_ring::cq_non_empty(epoch) {
        return 0;
    }
    // ORDERING: Acquire pairs with DrainClaim's Release; a losing caller leaves CQ to the owner.
    if DRAINING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return 0;
    }
    let completed = {
        let _claim = DrainClaim;
        drain_cq_into_registry(epoch)
    };
    if completed > 0 {
        notify_drain_progress();
    }
    completed
}

/// Caller must hold `DRAINING` exclusively to guarantee single SQ producer.
/// Returns `(ring_active, need_kick)`.
fn pump_close_ring_batches(epoch: u64, max_batches: usize) -> (bool, bool) {
    if !close_ring::is_mapped_for_epoch(epoch) {
        return (false, true);
    }
    let mut need_kick = false;
    for batch_idx in 0..max_batches {
        let now = vfs_meta::netd_monotonic_nanos();
        let mut claimed = [Work::EMPTY; CLOSES_PER_TURN];
        let (claimed_len, queued_left, other_epoch) = {
            let mut registry = REFERENCES.lock();
            let count = registry.try_claim_closes_for_epoch(epoch, now, &mut claimed);
            sync_global_metrics(&registry);
            (
                count,
                registry.closes.len(),
                registry.has_pending_for_other_epoch(epoch),
            )
        };
        if claimed_len == 0 {
            if other_epoch {
                need_kick = true;
            }
            break;
        }
        let mut sq = [close_ring_wire::SqEntry::default(); CLOSES_PER_TURN];
        for (dst, work) in sq[..claimed_len].iter_mut().zip(&claimed[..claimed_len]) {
            *dst = work.sq_entry();
        }
        match close_ring::push_batch(epoch, &sq[..claimed_len]) {
            Ok(pushed) => {
                if pushed < claimed_len {
                    let mut registry = REFERENCES.lock();
                    for &work in &claimed[pushed..claimed_len] {
                        registry.requeue_unpushed(work);
                    }
                    sync_global_metrics(&registry);
                    need_kick = true;
                    break;
                }
                if queued_left >= SOCKET_CREATE_BACKPRESSURE_HIGH_WATER
                    || other_epoch
                    || (batch_idx + 1 == max_batches && queued_left > 0)
                {
                    need_kick = true;
                }
                if claimed_len < CLOSES_PER_TURN {
                    break;
                }
            }
            Err(()) => {
                let mut registry = REFERENCES.lock();
                for &work in &claimed[..claimed_len] {
                    registry.requeue_unpushed(work);
                }
                sync_global_metrics(&registry);
                return (false, true);
            }
        }
    }
    (true, need_kick)
}

fn try_pump_close_ring_nonblocking(epoch: u64) {
    if epoch == 0 {
        multitask::kick_netd_close();
        return;
    }
    // ORDERING: Acquire pairs with DrainClaim's Release; a losing caller kicks `netd_close`.
    if DRAINING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        multitask::kick_netd_close();
        return;
    }
    let (completed, need_kick) = {
        let _claim = DrainClaim;
        let completed = if close_ring::cq_non_empty(epoch) {
            drain_cq_into_registry(epoch)
        } else {
            0
        };
        let (ring_active, need_kick) = pump_close_ring_batches(epoch, 1);
        (completed, !ring_active || need_kick)
    };
    if completed > 0 {
        notify_drain_progress();
    }
    if need_kick {
        multitask::kick_netd_close();
    }
}

fn service_turns_as_kernel_task(task: u64, max_turns: usize) -> usize {
    // ORDERING: Acquire pairs with DrainClaim's Release; a losing caller touches no work.
    if DRAINING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return 0;
    }
    let mut total_completed = 0;
    let mut need_kick = false;
    {
        let _claim = DrainClaim;
        let live_epoch = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD)
            .map(|(_, epoch)| epoch);
        let mut ring_active = false;
        if let Some(epoch) = live_epoch {
            let retired = {
                let mut registry = REFERENCES.lock();
                let retired = registry.retire_stale_epochs(epoch);
                if retired > 0 {
                    sync_global_metrics(&registry);
                }
                retired
            };
            total_completed += retired;
            total_completed += drain_cq_into_registry(epoch);
            let (active, kick) = pump_close_ring_batches(epoch, max_turns);
            ring_active = active;
            need_kick = kick && active;
        }
        let include_closes = !ring_active;
        if include_closes || REFERENCES.lock().acks.len() != 0 {
            for turn_idx in 0..max_turns {
                let now = vfs_meta::netd_monotonic_nanos();
                let deadline_ns = vfs_meta::netd_deadline_after_ms(now, MAINTENANCE_TURN_MS);
                let Some(turn) = ({
                    let mut registry = REFERENCES.lock();
                    let turn = Turn::claim_filtered(&mut registry, now, include_closes);
                    sync_global_metrics(&registry);
                    turn
                }) else {
                    break;
                };
                let mut request = turn.request(task, deadline_ns);
                let result = vfs_meta::netd_deadline_remaining_ms(deadline_ns)
                    .ok_or(LINUX_ETIMEDOUT)
                    .and_then(|timeout| ipc_helpers::call_netd_ref_maintenance(
                        &mut request, turn.work[0].epoch, timeout,
                    ));
                let outcome = match &result {
                    Ok(response) if response.status == 0 => Ok((response.value, response.payload())),
                    Ok(_) => Err(LINUX_EIO),
                    Err(errno) => Err(*errno),
                };
                let now = vfs_meta::netd_monotonic_nanos();
                let (completed, has_backlog) = {
                    let mut registry = REFERENCES.lock();
                    let completed = turn.settle(&mut registry, now, outcome);
                    sync_global_metrics(&registry);
                    let has_backlog = (include_closes && registry.closes.len() >= CLOSES_PER_TURN)
                        || registry.acks.len() >= ACK_BACKLOG_CONTINUE_THRESHOLD;
                    (completed, has_backlog)
                };
                total_completed += completed;
                if completed == 0 || !has_backlog {
                    break;
                }
                if turn_idx + 1 < max_turns {
                    multitask::cond_resched();
                }
            }
        }
    }
    if total_completed > 0 {
        notify_drain_progress();
    }
    if need_kick {
        multitask::kick_netd_close();
    }
    total_completed
}

pub(super) fn service() -> usize {
    // Provider cleanup runs only on a real kernel task. Missing/stale user
    // state cannot manufacture kernel authority or a self-IPC cleanup turn.
    let Some(task) = multitask::current_task_id() else { return 0; };
    if kernel_ps::api::snapshot::ipc_sender_ids_for_task(task) != Some((0, task)) {
        return 0;
    }
    service_turns_as_kernel_task(task, MAX_TURNS_PER_SWEEP)
}

/// Foreground backpressure hook for `ENFILE` on socket creation.
///
/// Called outside all locks. Returns `true` when at least one pending close
/// for `epoch` drained (or the pending close set cleared) within the short
/// bounded window, indicating that one retry of `socket()` is warranted.
pub(crate) fn wait_for_pending_closes_on_enfile(epoch: u64) -> bool {
    // ORDERING: Acquire pairs with `sync_global_metrics` Release to skip locking when empty.
    if epoch == 0 || PENDING_CLOSES.load(Ordering::Acquire) == 0 {
        return false;
    }
    let initial = REFERENCES.lock().pending_close_count_for_epoch(epoch);
    if initial == 0 {
        return false;
    }
    multitask::kick_netd_close();
    if let Some(task) = multitask::current_task_id()
        && kernel_ps::api::snapshot::ipc_sender_ids_for_task(task) == Some((0, task))
    {
        let _ = service_turns_as_kernel_task(task, MAX_TURNS_PER_SWEEP);
        if REFERENCES.lock().pending_close_count_for_epoch(epoch) < initial {
            return true;
        }
    } else if try_drain_cq_nonblocking(epoch) > 0
        && REFERENCES.lock().pending_close_count_for_epoch(epoch) < initial
    {
        return true;
    }
    let deadline_ns = vfs_meta::netd_deadline_after_ms(
        vfs_meta::netd_monotonic_nanos(),
        ENFILE_BACKPRESSURE_WAIT_MS,
    );
    let _waiter = DrainWaiterGuard::register();
    let arm = CloseRingWaiterGuard::new(epoch);
    loop {
        // ORDERING: Acquire observes close completions published by drainer or CQ consumer.
        if PENDING_CLOSES.load(Ordering::Acquire) < initial
            || REFERENCES.lock().pending_close_count_for_epoch(epoch) < initial
        {
            return true;
        }
        let now = vfs_meta::netd_monotonic_nanos();
        if now >= deadline_ns {
            return REFERENCES.lock().pending_close_count_for_epoch(epoch) < initial;
        }
        if close_ring::cq_non_empty(epoch) {
            let _ = try_drain_cq_nonblocking(epoch);
            continue;
        }
        // ORDERING: Acquire captures the progress epoch before checking `DRAINING` and arming sleep.
        let progress = DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire);
        // ORDERING: pairs with `DRAINING.store(false, Release)` after clearing a
        // turn so a foreground ENFILE waiter re-kicks close maintenance once the
        // previous drainer exits.
        if !DRAINING.load(Ordering::Acquire) {
            multitask::kick_netd_close();
        }
        if !arm.arm() && close_ring::cq_non_empty(epoch) {
            let _ = try_drain_cq_nonblocking(epoch);
            continue;
        }
        let wait_ns = deadline_ns.saturating_sub(now).min(BACKPRESSURE_SLEEP_SLICE_NS);
        crate::arch::rtc::sleep_nanos_unless_with_post_arm(
            wait_ns,
            || {
                // ORDERING: Acquire observes progress or pending-close drop published before wake.
                DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire) != progress
                    // ORDERING: Acquire pairs with `sync_global_metrics` Release.
                    || PENDING_CLOSES.load(Ordering::Acquire) < initial
            },
            || {
                // ORDERING: Acquire rechecks progress or pending-close drop after arming sleep.
                DRAIN_PROGRESS_EPOCH.load(Ordering::Acquire) != progress
                    // ORDERING: Acquire pairs with `sync_global_metrics` Release.
                    || PENDING_CLOSES.load(Ordering::Acquire) < initial
                    || close_ring::cq_non_empty(epoch)
            },
        );
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod hol_tests {
    use super::*;

    #[test]
    fn ready_close_past_backed_off_prefix_is_claimed_without_hol_starvation() {
        let mut registry = Registry::<64>::new();
        for token in 1..=36 {
            registry.reserve(token, 7, token).unwrap();
            assert_eq!(registry.release(token), Ok(true));
        }
        for _ in 0..36 {
            let work = registry.claim(Phase::Close, 0, None).expect("ready close");
            registry.retry(work, 0);
        }
        assert_eq!(registry.closing_in_flight, 0);
        for token in 37..=40 {
            registry.reserve(token, 7, token).unwrap();
            assert_eq!(registry.release(token), Ok(true));
        }
        assert_eq!(registry.closes.len(), 40);
        assert_eq!(registry.pending_close_count_for_epoch(7), 40);
        assert_eq!(registry.pending_close_count_for_epoch(8), 0);

        let first = registry.claim(Phase::Close, 0, None).expect("ready close past prefix");
        assert_eq!(first.token, 37);
        assert_eq!(registry.closing_in_flight, 1);

        let turn = Turn::claim(&mut registry, 0).expect("remaining ready closes in one pass");
        assert_eq!((turn.len, turn.acks), (3, 0));
        assert_eq!(
            [turn.work[0].token, turn.work[1].token, turn.work[2].token],
            [38, 39, 40]
        );
        assert_eq!(registry.closing_in_flight, 4);
        assert!(Turn::claim(&mut registry, 0).is_none());

        registry.confirmed_close(first);
        assert_eq!(registry.closing_in_flight, 3);
        assert_eq!(turn.settle(&mut registry, 0, Ok((3, &[0; 12]))), 3);
        assert_eq!(registry.closing_in_flight, 0);
        assert_eq!(registry.pending_close_count_for_epoch(7), 36);
    }

    #[test]
    fn ready_close_past_wrong_epoch_prefix_is_claimed() {
        let mut registry = Registry::<64>::new();
        for token in 1..=36 {
            registry.reserve(token, 8, token).unwrap();
            assert_eq!(registry.release(token), Ok(true));
        }
        registry.reserve(37, 7, 37).unwrap();
        assert_eq!(registry.release(37), Ok(true));

        let picked = registry.claim(Phase::Close, 0, Some(7)).expect("epoch-7 close past 36 epoch-8 entries");
        assert_eq!((picked.token, picked.epoch), (37, 7));
        assert_eq!(registry.closing_in_flight, 1);
        registry.complete(picked);
        assert_eq!(registry.closing_in_flight, 0);
        assert_eq!(registry.pending_close_count_for_epoch(7), 0);
        assert_eq!(registry.pending_close_count_for_epoch(8), 36);
    }
}
