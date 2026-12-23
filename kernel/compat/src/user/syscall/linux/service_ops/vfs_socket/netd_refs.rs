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
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nucleus_core::util::ring::RingBuffer;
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
}

struct Registry<const N: usize> {
    slots: [Slot; N],
    buckets: [u16; N],
    free_head: u16,
    next_unused: usize,
    len: usize,
    closing_in_flight: usize,
    closes: RingBuffer<u16, N>,
    acks: RingBuffer<u16, N>,
}

impl<const N: usize> Registry<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two() && N <= u16::MAX as usize);
        Self {
            slots: [Slot::EMPTY; N], buckets: [NO_SLOT; N], free_head: NO_SLOT,
            next_unused: 0, len: 0, closing_in_flight: 0,
            closes: RingBuffer::new(), acks: RingBuffer::new(),
        }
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
        let index = self.find(token).expect("unpublished socket retains its reserved slot");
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

    fn release(&mut self, token: u64) -> Result<bool, i64> {
        let index = self.find(token).ok_or(LINUX_EBADF)?;
        let slot = &mut self.slots[index];
        if slot.phase != Phase::Live || slot.references == 0 { return Err(LINUX_EBADF); }
        slot.references -= 1;
        if slot.references != 0 { return Ok(false); }
        slot.phase = Phase::Close;
        // Every queue member owns one distinct occupied slot; in-flight and
        // live slots count against the same N, so this cannot run out of room.
        assert!(self.closes.push(index as u16), "reserved socket final-close capacity");
        Ok(true)
    }

    fn release_lane_clear(&self) -> bool {
        self.closes.len() < 2
    }

    fn pending_close_count_for_epoch(&self, epoch: u64) -> usize {
        if epoch == 0 || (self.closes.len() == 0 && self.closing_in_flight == 0) {
            return 0;
        }
        self.slots[..self.next_unused]
            .iter()
            .filter(|slot| {
                slot.epoch == epoch && matches!(slot.phase, Phase::Close | Phase::Closing)
            })
            .count()
    }

    fn queue(&mut self, phase: Phase) -> &mut RingBuffer<u16, N> {
        match phase {
            Phase::Close => &mut self.closes,
            Phase::Ack => &mut self.acks,
            _ => unreachable!("only queued phases own a FIFO"),
        }
    }

    fn try_pop_ready(&mut self, phase: Phase, now_ns: u64, epoch: Option<u64>) -> Option<Work> {
        let index = self.queue(phase).pop().expect("bounded queue snapshot");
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
        assert!(self.acks.push(work.index), "CLOSE replaces itself by ACK in reserved custody");
    }

    fn complete(&mut self, work: Work) {
        let _ = self.owned_slot(work);
        if work.phase == Phase::Closing {
            debug_assert!(self.closing_in_flight > 0);
            self.closing_in_flight -= 1;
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

pub(in crate::user::syscall::linux) fn reserve_initial(token: u64, epoch: u64) -> Result<(), i64> {
    // Uniqueness only; the registry lock publishes the descriptor lifetime.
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

/// Admission hint only: allow direct handoff while at most one unclaimed
/// close is queued so a caller's own just-finished close does not suppress
/// overlap. As soon as two or more closes pile up, throttle producer
/// acceleration so cleanup is not starved behind an 8-close batch cliff.
/// The snapshot grants neither transfer nor cleanup authority.
pub(in crate::user::syscall::linux) fn release_lane_clear() -> bool {
    REFERENCES.lock().release_lane_clear()
}

pub(super) fn acquire(token: u64) -> Result<(), i64> {
    pin(token).map(|_| ())
}

pub(in crate::user::syscall::linux::service_ops) fn pin(token: u64) -> Result<u64, i64> {
    REFERENCES.lock().acquire(token)
}

pub(in crate::user::syscall::linux::service_ops) fn release(token: u64) {
    let final_release = REFERENCES.lock().release(token);
    match final_release {
        Ok(true) => {
            purge_kernel_epoll_object(WAITSET_PROVIDER_NETD, token);
            multitask::kick_service_cleanup();
        }
        Ok(false) => {}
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
    fn claim<const N: usize>(registry: &mut Registry<N>, now: u64) -> Option<Self> {
        let mut turn = Self { work: [Work::EMPTY; NETD_REF_ACK_BATCH_MAX], len: 0, acks: 0 };
        let mut epoch = None;
        for (phase, limit) in [
            (Phase::Ack, NETD_REF_ACK_BATCH_MAX - CLOSES_PER_TURN),
            (Phase::Close, CLOSES_PER_TURN),
        ] {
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
                    i32::from_le_bytes(bytes[i * 4..][..4].try_into().unwrap()) as i64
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

fn service_turns_as_kernel_task(task: u64, max_turns: usize) -> usize {
    // ORDERING: Acquire pairs with DrainClaim's Release; a losing caller touches no work.
    if DRAINING.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        return 0;
    }
    let _claim = DrainClaim;
    let mut total_completed = 0;
    for turn_idx in 0..max_turns {
        let now = vfs_meta::netd_monotonic_nanos();
        let deadline_ns = vfs_meta::netd_deadline_after_ms(now, MAINTENANCE_TURN_MS);
        let Some(turn) = Turn::claim(&mut REFERENCES.lock(), now) else { break };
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
            let has_backlog = registry.closes.len() >= CLOSES_PER_TURN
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
    let initial = REFERENCES.lock().pending_close_count_for_epoch(epoch);
    if initial == 0 {
        return false;
    }
    multitask::kick_service_cleanup();
    if let Some(task) = multitask::current_task_id()
        && kernel_ps::api::snapshot::ipc_sender_ids_for_task(task) == Some((0, task))
    {
        let _ = service_turns_as_kernel_task(task, MAX_TURNS_PER_SWEEP);
        let remaining = REFERENCES.lock().pending_close_count_for_epoch(epoch);
        if remaining < initial {
            return true;
        }
    }
    let deadline_ns = vfs_meta::netd_deadline_after_ms(
        vfs_meta::netd_monotonic_nanos(),
        ENFILE_BACKPRESSURE_WAIT_MS,
    );
    loop {
        if vfs_meta::netd_monotonic_nanos() >= deadline_ns {
            return REFERENCES.lock().pending_close_count_for_epoch(epoch) < initial;
        }
        multitask::cond_resched();
        let remaining = REFERENCES.lock().pending_close_count_for_epoch(epoch);
        if remaining < initial {
            return true;
        }
        // ORDERING: pairs with `DRAINING.store(false, Release)` after clearing a
        // turn so a foreground ENFILE waiter re-kicks cleanup once the previous
        // drainer exits.
        if !DRAINING.load(Ordering::Acquire) {
            multitask::kick_service_cleanup();
        }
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
