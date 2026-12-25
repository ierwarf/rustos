//! Lock-free lease table behind `mm_request_lease`.
//!
//! - **Owner:** Compat. This is the atomic protocol of the request lease; the
//!   parent module owns the RAII wrappers, the liveness predicate and the one
//!   process-wide table.
//! - **Boundary:** an instance owns its chunks and slots; nothing here reads a
//!   process, a task, a clock or a static, so the exact shipped code is also
//!   compiled by `formal/ring-proof-kernel` (registry id `mm-lease-table`).
//! - **Lifecycle:** `try_open` claims a slot and issues a ticket; `retire` then
//!   `drain_and_free` close it; `reclaim_dead` closes a lease whose owner can no
//!   longer run. Chunks are allocated on demand and live as long as the table.
//! - **Concurrency:** an apply increments `appliers`, then re-reads the ticket;
//!   close stores the sentinel before waiting for `appliers` to reach zero, so
//!   either the applier sees the retirement or close sees the applier (a
//!   store-buffering pattern: those accesses are `SeqCst`, and loom, which
//!   models `SeqCst` as acquire/release, cannot check it; shuttle does).
//! - **Failure:** table exhaustion and the per-pid cap refuse; nothing here
//!   retries or falls back to by-PID authority.
//! - **Forbidden:** waiting for an applier while holding any lock it may need.
//! - **Evidence:** `formal/ring-proofs.d/mm.tsv` (`mm-lease-*`) and the tests in
//!   `mm_request_lease.rs`.

use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Slots per dynamically allocated lease chunk (a power of two, at most 64: the
/// claim mask is one word).
const LEASE_CHUNK_SHIFT: u32 = 6;
pub(crate) const LEASE_CHUNK_LEN: usize = 1 << LEASE_CHUNK_SHIFT;
/// Maximum number of lease chunks (262,144 concurrent in-flight requests).
pub(crate) const MAX_LEASE_CHUNKS: usize = 4096;
const LEASE_INDEX_BITS: u32 = 20;
const LEASE_INDEX_MASK: u64 = (1_u64 << LEASE_INDEX_BITS) - 1;
/// Fairness throttle: most concurrent in-flight mm requests one pid may hold so
/// a single runaway process cannot exhaust all chunks before reclaiming others.
pub(crate) const MAX_LEASES_PER_PID: usize = 256;
pub(crate) const FREE: u64 = 0;
/// A slot being filled or drained. Never equals a real ticket.
pub(crate) const BUSY_SENTINEL: u64 = u64::MAX;

const _: () = assert!(
    MAX_LEASE_CHUNKS * LEASE_CHUNK_LEN <= (1 << LEASE_INDEX_BITS)
        && LEASE_CHUNK_LEN.is_power_of_two()
        && LEASE_CHUNK_LEN <= 64
        && BUSY_SENTINEL == u64::MAX
);

/// Exact incarnation a request is bound to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MmTarget {
    pub(crate) pid: u64,
    pub(crate) process_generation: u32,
    pub(crate) mm_generation: u32,
}

/// Why a broker operation was refused before touching anything.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeaseRefusal {
    /// No live request owns this ticket (never issued, retired, or zero).
    NoRequest,
    /// The ticket is live but belongs to a different process.
    WrongProcess,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OpenRefusal {
    PerPidLimit,
    TableFull,
}

struct Slot {
    ticket: AtomicU64,
    pid: AtomicU64,
    generations: AtomicU64,
    /// Appliers between validation and completion. Balanced: every increment is
    /// matched by a decrement, including failed validations.
    appliers: AtomicU32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            ticket: AtomicU64::new(FREE),
            pid: AtomicU64::new(0),
            generations: AtomicU64::new(0),
            appliers: AtomicU32::new(0),
        }
    }
}

struct LeaseChunk {
    slots: [Slot; LEASE_CHUNK_LEN],
    claimed_mask: AtomicU64,
}

impl LeaseChunk {
    // Chunks are built at run time (boxed on demand), never in a static.
    fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| Slot::new()),
            claimed_mask: AtomicU64::new(0),
        }
    }
}

fn pack(process_generation: u32, mm_generation: u32) -> u64 {
    (u64::from(process_generation) << 32) | u64::from(mm_generation)
}

fn claim_mask_set(chunk: &LeaseChunk, offset: usize) {
    // ORDERING: SeqCst so the claim bit is in the single total order with the SeqCst
    // pid store and the holders_of_pid scan (store-then-scan, Dekker style): of two
    // same-pid openers at least one observes the other's claim.
    chunk.claimed_mask.fetch_or(1_u64 << offset, Ordering::SeqCst);
}

fn claim_mask_clear(chunk: &LeaseChunk, offset: usize) {
    // ORDERING: Release only needs to order this slot's earlier accesses before the
    // bit drops; a stale-set bit is harmless because holders_of_pid also requires a
    // non-FREE ticket, and the slot is freed only after this clear.
    chunk.claimed_mask.fetch_and(!(1_u64 << offset), Ordering::Release);
}

/// The chunk array, the chunk count and the ticket counter of one lease table.
pub(crate) struct LeaseTable {
    chunks: [AtomicPtr<LeaseChunk>; MAX_LEASE_CHUNKS],
    chunk_count: AtomicUsize,
    next_ticket: AtomicU64,
}

impl LeaseTable {
    pub(crate) const fn new() -> Self {
        Self {
            chunks: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_LEASE_CHUNKS],
            chunk_count: AtomicUsize::new(0),
            next_ticket: AtomicU64::new(1),
        }
    }

    fn chunk_ref(&self, chunk_idx: usize) -> Option<&LeaseChunk> {
        // ORDERING: Acquire pairs with AcqRel CAS chunk publication in `try_open`.
        let ptr = self.chunks.get(chunk_idx)?.load(Ordering::Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: a published chunk is freed only by `Drop for LeaseTable`, which
        // needs `&mut self`, so it outlives every `&self` borrow.
        Some(unsafe { &*ptr })
    }

    fn slot_ref(&self, index: usize) -> Option<(&LeaseChunk, &Slot, usize)> {
        let chunk = self.chunk_ref(index >> LEASE_CHUNK_SHIFT)?;
        let offset = index & (LEASE_CHUNK_LEN - 1);
        Some((chunk, &chunk.slots[offset], offset))
    }

    /// Opens a slot for `target` among the first `max_chunks` chunks and returns
    /// its `(index, ticket)`.
    pub(crate) fn try_open(
        &self,
        target: MmTarget,
        max_chunks: usize,
    ) -> Result<(usize, u64), OpenRefusal> {
        let limit = max_chunks.min(MAX_LEASE_CHUNKS);
        let mut chunk_idx = 0usize;
        while chunk_idx < limit {
            let Some(chunk) = self.chunk_ref(chunk_idx) else {
                let mut fresh = Box::new(LeaseChunk::new());
                // Reserve slot 0 while unshared before publishing the chunk pointer.
                fresh.slots[0].ticket = AtomicU64::new(BUSY_SENTINEL);
                let raw = Box::into_raw(fresh);
                // ORDERING: AcqRel publishes initialized chunk; Acquire reads concurrent winner.
                match self.chunks[chunk_idx].compare_exchange(
                    ptr::null_mut(),
                    raw,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        // ORDERING: SeqCst publishes chunk count into total order before pid check.
                        self.chunk_count.fetch_max(chunk_idx + 1, Ordering::SeqCst);
                        // SAFETY: published chunk lives as long as `self`.
                        let chunk = unsafe { &*raw };
                        let index = chunk_idx << LEASE_CHUNK_SHIFT;
                        return self.claim_opened_slot(
                            target,
                            chunk,
                            &chunk.slots[0],
                            0,
                            index,
                            limit,
                        );
                    }
                    Err(_) => {
                        // SAFETY: lost publication race before anyone could observe `raw`.
                        drop(unsafe { Box::from_raw(raw) });
                        // ORDERING: SeqCst matches winning publisher bound update.
                        self.chunk_count.fetch_max(chunk_idx + 1, Ordering::SeqCst);
                        continue;
                    }
                }
            };
            for (offset, slot) in chunk.slots.iter().enumerate() {
                if slot
                    .ticket
                    // ORDERING: Acquire on the winning CAS pairs with the Release FREE store of the
                    // previous owner (drain_and_free), so its slot writes cannot overlap ours; a
                    // failed CAS reads nothing, hence Relaxed.
                    .compare_exchange(FREE, BUSY_SENTINEL, Ordering::Acquire, Ordering::Relaxed)
                    .is_err()
                {
                    continue;
                }
                let index = (chunk_idx << LEASE_CHUNK_SHIFT) | offset;
                return self.claim_opened_slot(target, chunk, slot, offset, index, limit);
            }
            chunk_idx += 1;
        }
        Err(OpenRefusal::TableFull)
    }

    fn claim_opened_slot(
        &self,
        target: MmTarget,
        chunk: &LeaseChunk,
        slot: &Slot,
        offset: usize,
        index: usize,
        max_chunks: usize,
    ) -> Result<(usize, u64), OpenRefusal> {
        let ticket = loop {
            // Encode `index` in the low bits so `begin_apply` is O(1).
            let seq = self.next_ticket.fetch_add(1, Ordering::Relaxed);
            let candidate = (seq << LEASE_INDEX_BITS) | (index as u64);
            if candidate != FREE && candidate != BUSY_SENTINEL {
                break candidate;
            }
        };
        // ORDERING: mark bit and announce pid (SeqCst) while the slot is
        // held by the sentinel, then scan claimed slots. Two same-pid
        // openers each store then scan, so at least one sees the other.
        claim_mask_set(chunk, offset);
        slot.pid.store(target.pid, Ordering::SeqCst);
        if self.holders_of_pid(target.pid, index, max_chunks) >= MAX_LEASES_PER_PID {
            claim_mask_clear(chunk, offset);
            // ORDERING: Release returns the slot to FREE after the claim bit was cleared;
            // pairs with the Acquire CAS in try_open.
            slot.ticket.store(FREE, Ordering::Release);
            return Err(OpenRefusal::PerPidLimit);
        }
        slot.generations.store(
            pack(target.process_generation, target.mm_generation),
            Ordering::Relaxed,
        );
        // ORDERING: Release publishes pid/generations with the ticket.
        slot.ticket.store(ticket, Ordering::Release);
        Ok((index, ticket))
    }

    /// Slots other than `skip` that are claimed (live, filling or draining) and
    /// name `pid`. The pid is read before the ticket so a slot whose claimant has
    /// already announced `pid` is seen as claimed.
    fn holders_of_pid(&self, pid: u64, skip: usize, max_chunks: usize) -> usize {
        let mut count = 0_usize;
        // ORDERING: Acquire reads published chunk count paired with SeqCst publication.
        let chunks = self.chunk_count.load(Ordering::Acquire).min(max_chunks);
        for chunk_idx in 0..chunks {
            let Some(chunk) = self.chunk_ref(chunk_idx) else {
                continue;
            };
            // ORDERING: SeqCst load of the claim mask completes the store-then-scan pattern
            // documented in claim_opened_slot: the opener's SeqCst bit/pid stores precede this scan.
            let mut bits = chunk.claimed_mask.load(Ordering::SeqCst);
            while bits != 0 {
                let offset = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let index = (chunk_idx << LEASE_CHUNK_SHIFT) | offset;
                if index != skip
                    // ORDERING: SeqCst pid load is the second half of the store-then-scan in
                    // claim_opened_slot; it must be ordered after the claim-bit load above.
                    && chunk.slots[offset].pid.load(Ordering::SeqCst) == pid
                    // ORDERING: SeqCst so a slot whose claimant already announced its pid is seen
                    // as claimed in the same total order (see claim_opened_slot).
                    && chunk.slots[offset].ticket.load(Ordering::SeqCst) != FREE
                {
                    count += 1;
                }
            }
        }
        count
    }

    /// Retires exactly `ticket` in slot `index` so no apply may begin
    /// afterwards. False when the slot no longer holds that ticket (reclaimed
    /// or recycled).
    pub(crate) fn retire(&self, index: usize, ticket: u64) -> bool {
        let Some((_, slot, _)) = self.slot_ref(index) else {
            return false;
        };
        slot.ticket
            // ORDERING: SeqCst on both outcomes: the retirement store must be ordered
            // before drain_and_free's SeqCst load of appliers, pairing with begin_apply's
            // fetch_add then ticket re-read, so either the applier sees the sentinel or
            // close sees the applier.
            .compare_exchange(ticket, BUSY_SENTINEL, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Waits for appliers that validated before retirement, then frees the slot.
    /// The slot must already be retired by the caller (it holds the sentinel).
    ///
    /// Appliers run a bounded kernel mutation (no IPC, no waits on this lease), so
    /// the wait terminates. Callers must hold no IPC or process-state lock: an
    /// applier may need either to finish. `wait` runs once per empty poll and
    /// lets the applier's CPU make progress (a scheduler yield in normal
    /// syscall context, a spin hint elsewhere).
    pub(crate) fn drain_and_free(&self, index: usize, mut wait: impl FnMut()) {
        let Some((chunk, slot, offset)) = self.slot_ref(index) else {
            debug_assert!(false, "drain_and_free called on unallocated lease chunk");
            return;
        };
        // ORDERING: SeqCst load of appliers after retire's SeqCst CAS: it cannot miss an
        // applier whose fetch_add preceded that applier's ticket re-read (Dekker).
        while slot.appliers.load(Ordering::SeqCst) != 0 {
            wait();
        }
        claim_mask_clear(chunk, offset);
        // ORDERING: Release publishes the drained, unclaimed slot as FREE; pairs with
        // the Acquire CAS in try_open, and orders the preceding claim_mask_clear.
        slot.ticket.store(FREE, Ordering::Release);
    }

    /// Retire `ticket` and, if this call won the retirement, drain and free the
    /// slot. Returns false (touching nothing) when the slot was not ours to retire.
    pub(crate) fn retire_and_drain(&self, index: usize, ticket: u64, wait: impl FnMut()) -> bool {
        if !self.retire(index, ticket) {
            return false;
        }
        self.drain_and_free(index, wait);
        true
    }

    /// Frees leases whose owner can no longer run (its incarnation is gone).
    pub(crate) fn reclaim_dead(
        &self,
        is_live: &impl Fn(MmTarget) -> bool,
        pid_filter: Option<u64>,
        max_chunks: usize,
    ) {
        // ORDERING: Acquire reads published chunk count paired with SeqCst publication.
        let chunks = self.chunk_count.load(Ordering::Acquire).min(max_chunks);
        for chunk_idx in 0..chunks {
            let Some(chunk) = self.chunk_ref(chunk_idx) else {
                continue;
            };
            // ORDERING: Acquire pairs with the SeqCst/Release claim-bit updates, so the slot's
            // ticket we examine below is at least as new as the bit we observed.
            let mut bits = chunk.claimed_mask.load(Ordering::Acquire);
            while bits != 0 {
                let offset = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let slot = &chunk.slots[offset];
                // ORDERING: Acquire pairs with the Release ticket store in claim_opened_slot, making the
                // slot's pid/generations (Relaxed reads below) visible. A slot recycled
                // meanwhile has another ticket, so retire_and_drain's exact-ticket CAS fails.
                let ticket = slot.ticket.load(Ordering::Acquire);
                if ticket == FREE || ticket == BUSY_SENTINEL {
                    continue;
                }
                let pid = slot.pid.load(Ordering::Relaxed);
                if let Some(target_pid) = pid_filter
                    && pid != target_pid
                {
                    continue;
                }
                let generations = slot.generations.load(Ordering::Relaxed);
                let target = MmTarget {
                    pid,
                    process_generation: (generations >> 32) as u32,
                    mm_generation: generations as u32,
                };
                if is_live(target) {
                    continue;
                }
                // Retire only the lease observed above: a slot recycled meanwhile
                // carries a different ticket and is left alone.
                self.retire_and_drain(
                    (chunk_idx << LEASE_CHUNK_SHIFT) | offset,
                    ticket,
                    core::hint::spin_loop,
                );
            }
        }
    }

    /// Validates `ticket` for `target_pid` and begins one effect. On success the
    /// slot's `appliers` count holds this effect until [`Self::end_apply`].
    pub(crate) fn begin_apply(
        &self,
        ticket: u64,
        target_pid: u64,
    ) -> Result<(usize, MmTarget), LeaseRefusal> {
        if ticket == FREE || ticket == BUSY_SENTINEL {
            return Err(LeaseRefusal::NoRequest);
        }
        let index = (ticket & LEASE_INDEX_MASK) as usize;
        let Some((_, slot, _)) = self.slot_ref(index) else {
            return Err(LeaseRefusal::NoRequest);
        };
        // ORDERING: Acquire pairs with try_open's Release ticket store, so pid and
        // generations are visible; a retired or recycled ticket fails the compare.
        if slot.ticket.load(Ordering::Acquire) != ticket {
            return Err(LeaseRefusal::NoRequest);
        }
        // ORDERING: SeqCst announcement of the applier before the ticket re-read below;
        // pairs with retire's SeqCst CAS and drain_and_free's SeqCst load.
        slot.appliers.fetch_add(1, Ordering::SeqCst);
        // Re-read after announcing: close stores the sentinel before waiting on
        // `appliers`, so either this read sees the retirement or close sees us.
        // ORDERING: SeqCst re-read: either it sees retire's sentinel or the closer's
        // appliers load sees our increment (no applier escapes close).
        if slot.ticket.load(Ordering::SeqCst) != ticket {
            // ORDERING: SeqCst undo of the announce on refusal; keeps the counter balanced.
            slot.appliers.fetch_sub(1, Ordering::SeqCst);
            return Err(LeaseRefusal::NoRequest);
        }
        let generations = slot.generations.load(Ordering::Relaxed);
        let target = MmTarget {
            pid: slot.pid.load(Ordering::Relaxed),
            process_generation: (generations >> 32) as u32,
            mm_generation: generations as u32,
        };
        if target.pid != target_pid {
            // ORDERING: SeqCst undo of the announce on refusal; keeps the counter balanced.
            slot.appliers.fetch_sub(1, Ordering::SeqCst);
            return Err(LeaseRefusal::WrongProcess);
        }
        Ok((index, target))
    }

    /// Ends the effect `begin_apply` admitted on slot `index`.
    pub(crate) fn end_apply(&self, index: usize) {
        let Some((_, slot, _)) = self.slot_ref(index) else {
            debug_assert!(false, "end_apply called on unallocated lease chunk");
            return;
        };
        // ORDERING: SeqCst decrement pairs with drain_and_free's SeqCst load; it also
        // releases the effect's memory writes to the closer that frees the slot.
        slot.appliers.fetch_sub(1, Ordering::SeqCst);
    }

    /// Appliers that validated and have not finished, for tests and proofs.
    #[cfg(test)]
    pub(crate) fn active_appliers(&self, index: usize) -> u32 {
        let (_, slot, _) = self.slot_ref(index).expect("live lease chunk");
        // ORDERING: test-only observation of the applier count; SeqCst matches the
        // protocol's own accesses to this counter.
        slot.appliers.load(Ordering::SeqCst)
    }
}

impl Drop for LeaseTable {
    fn drop(&mut self) {
        for chunk in &self.chunks {
            // ORDERING: `&mut self` makes this the only access; Acquire is the
            // protocol's own read of a published chunk pointer.
            let raw = chunk.load(Ordering::Acquire);
            if !raw.is_null() {
                // SAFETY: `&mut self` excludes every borrow of a chunk, and each
                // published pointer came from `Box::into_raw` exactly once.
                drop(unsafe { Box::from_raw(raw) });
            }
        }
    }
}
