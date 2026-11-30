//! Registry of one-shot frame grants and the wired fault-frame reserve.
//!
//! - **Owner:** `kernel-mm`; `frame_capability.rs` owns the process-wide
//!   instances and the physical allocator calls, this file owns the protocols.
//! - **Boundary:** pure atomic state over frame *numbers* (`u64`): no
//!   allocator, no direct map, no scheduler. The one outward hook is
//!   `super::note_fault_reserve_empty`, a diagnostic that carries no authority.
//!   The exact shipped code is also compiled by `formal/ring-proof-kernel`
//!   (registry ids `mm_grant_registry`).
//! - **Lifecycle:** a grant slot goes Free -> Publishing -> Live -> Claimed ->
//!   Free with a generation that only grows; a reserve frame goes
//!   Ready -> reserved (bit cleared, slot swapped empty) -> republished.
//! - **Concurrency:** slot word = `generation << 8 | state`, so a claim names the
//!   generation it validated; reserve bits grant exactly one claim per frame.
//! - **Failure:** malformed, stale, exhausted or mismatched requests fail closed.
//! - **Forbidden:** generation wrap, a claim that is not bound to the validated
//!   generation, and a reserve slot reused before its claimant swapped it empty.
//! - **Evidence:** the unit tests below and `formal/ring-proofs.d/mm.tsv`.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

/// Opaque grant slots. One per ring0 fault slot.
///
/// `kernel-compat` static-asserts this against `PAGER_MAX_FRAME_GRANTS` in the
/// shared ABI; `kernel-mm` stays free of the user ABI on purpose.
pub const MAX_PAGER_FRAME_GRANTS: usize = 128;
/// Wired, pre-zeroed frames the fault path may consume without allocating.
///
/// The pool covers at least one frame per pager grant slot, but direct ring0
/// anonymous faults and table creation also consume it without grant slots.
/// It is a latency fast path, not proof that a later reserve succeeds. Those
/// direct faults have an IRQ-safe allocator fallback; optional anonymous
/// fault-around uses its own user-frame batch and does not draw from this pool.
pub const MAX_PREALLOCATED_PAGER_FAULT_FRAMES: usize = 2048;

const _: () = assert!(
    MAX_PREALLOCATED_PAGER_FAULT_FRAMES >= MAX_PAGER_FRAME_GRANTS,
    "the wired reserve must cover at least one frame per pager grant slot"
);
pub(crate) const FRAME_BYTES: usize = 4096;
pub(crate) const HANDLE_INDEX_BITS: u32 = 16;
pub(crate) const HANDLE_INDEX_MASK: u64 = (1_u64 << HANDLE_INDEX_BITS) - 1;
pub(crate) const HANDLE_MAX_GENERATION: u64 = u64::MAX >> HANDLE_INDEX_BITS;
pub(crate) const FRAME_RIGHT_READ: u64 = 1 << 0;
pub(crate) const FRAME_RIGHT_WRITE: u64 = 1 << 1;
pub(crate) const FRAME_RIGHT_EXECUTE: u64 = 1 << 2;
pub(crate) const FRAME_RIGHT_KNOWN: u64 = FRAME_RIGHT_READ | FRAME_RIGHT_WRITE | FRAME_RIGHT_EXECUTE;
const PAGER_FAULT_REFILL_LOW_WATERMARK: usize = MAX_PREALLOCATED_PAGER_FAULT_FRAMES * 3 / 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameGrantBinding {
    pub fault_token: u64,
    pub process_generation: u64,
    pub mm_generation: u64,
    pub vma_generation: u64,
    pub pager_epoch: u64,
}

impl FrameGrantBinding {
    const fn is_canonical(self) -> bool {
        self.fault_token != 0
            && self.process_generation != 0
            && self.mm_generation != 0
            && self.vma_generation != 0
            && self.pager_epoch != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameGrantError {
    Malformed,
    Pressure,
    Stale,
    OutOfFrames,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameGrant {
    pub(crate) frame_phys: u64,
    pub(crate) binding: FrameGrantBinding,
    pub(crate) rights: u64,
    pub(crate) from_fault_pool: bool,
}

struct FrameGrantSlot {
    /// Generation and lifecycle state in one word: `generation << 8 | state`.
    ///
    /// They share a word so a claim's compare-exchange names the generation it
    /// validated. With a separate state byte, a stale claimer could pass its
    /// checks against grant A, lose the slot to a consumer and a republisher,
    /// and then win `Live -> Claimed` on grant B in the same slot.
    word: AtomicU64,
    frame_phys: AtomicU64,
    fault_token: AtomicU64,
    process_generation: AtomicU64,
    mm_generation: AtomicU64,
    vma_generation: AtomicU64,
    pager_epoch: AtomicU64,
    rights: AtomicU64,
    from_fault_pool: AtomicU8,
}

impl FrameGrantSlot {
    const fn empty() -> Self {
        Self {
            word: AtomicU64::new(slot_word(0, FRAME_GRANT_FREE)),
            frame_phys: AtomicU64::new(0),
            fault_token: AtomicU64::new(0),
            process_generation: AtomicU64::new(0),
            mm_generation: AtomicU64::new(0),
            vma_generation: AtomicU64::new(0),
            pager_epoch: AtomicU64::new(0),
            rights: AtomicU64::new(0),
            from_fault_pool: AtomicU8::new(0),
        }
    }
}

pub(crate) const FRAME_GRANT_FREE: u8 = 0;
const FRAME_GRANT_PUBLISHING: u8 = 1;
pub(crate) const FRAME_GRANT_LIVE: u8 = 2;
const FRAME_GRANT_CLAIMED: u8 = 3;
const SLOT_STATE_BITS: u32 = 8;
const SLOT_STATE_MASK: u64 = (1_u64 << SLOT_STATE_BITS) - 1;
// A generation up to `HANDLE_MAX_GENERATION` (48 bits) must fit above the state.
const _: () = assert!(HANDLE_MAX_GENERATION.leading_zeros() >= SLOT_STATE_BITS);

pub(crate) const fn slot_word(generation: u64, state: u8) -> u64 {
    (generation << SLOT_STATE_BITS) | state as u64
}

pub(crate) const fn slot_generation(word: u64) -> u64 {
    word >> SLOT_STATE_BITS
}

pub(crate) const fn slot_state(word: u64) -> u8 {
    (word & SLOT_STATE_MASK) as u8
}

const FAULT_FRAME_POOL_COLD: u8 = 0;
const FAULT_FRAME_POOL_FILLING: u8 = 1;
const FAULT_FRAME_POOL_READY: u8 = 2;
const FAULT_FRAME_POOL_WORDS: usize = MAX_PREALLOCATED_PAGER_FAULT_FRAMES / 64;
const _: () = assert!(MAX_PREALLOCATED_PAGER_FAULT_FRAMES.is_multiple_of(64));

pub(crate) struct FaultFramePool {
    state: AtomicU8,
    frames: [AtomicU64; MAX_PREALLOCATED_PAGER_FAULT_FRAMES],
    /// Each bit grants exactly one claim on its frame slot. A producer may
    /// reuse a slot only after the successful claimant zeroes it.
    ready: [AtomicU64; FAULT_FRAME_POOL_WORDS],
    /// Census for refill and diagnostics, never used to authorize a claim.
    available: AtomicUsize,
    /// Rotating scan origin, so concurrent claimers start on different words.
    cursor: AtomicUsize,
    /// Rotating word origin for producers, independent of consumer reservations.
    publish_cursor: AtomicUsize,
    /// Frames left at the most recent reservation, the lowest depth any
    /// reservation has observed, and reservations refused for want of a frame.
    ///
    /// The low-water mark is the point: a reserve that reaches zero once has
    /// already failed a fault, and an average hides that. `usize::MAX` means
    /// no reservation has happened yet. These live on the pool rather than in
    /// statics so a test owns its own census.
    depth: AtomicUsize,
    low_watermark: AtomicUsize,
    exhaustions: AtomicU64,
    /// Set by the IRQ-off consumer once the wired reserve crosses its low-water
    /// mark.  The producer consumes this at an ordinary scheduled kernel-task
    /// boundary; the bit is only a wake reason, never fault authority.
    refill_requested: AtomicBool,
}

impl FaultFramePool {
    pub(crate) const fn new() -> Self {
        Self {
            state: AtomicU8::new(FAULT_FRAME_POOL_COLD),
            frames: [const { AtomicU64::new(0) }; MAX_PREALLOCATED_PAGER_FAULT_FRAMES],
            ready: [const { AtomicU64::new(0) }; FAULT_FRAME_POOL_WORDS],
            available: AtomicUsize::new(0),
            cursor: AtomicUsize::new(0),
            publish_cursor: AtomicUsize::new(0),
            depth: AtomicUsize::new(usize::MAX),
            low_watermark: AtomicUsize::new(usize::MAX),
            exhaustions: AtomicU64::new(0),
            refill_requested: AtomicBool::new(false),
        }
    }

    /// Fills and seals the boot reserve as one publication transaction.
    ///
    /// The allocator returns an exclusively owned, already-zeroed frame. Keeping
    /// allocation behind callbacks lets host tests exercise the real boot state
    /// machine, including partial failure, rather than filling through publish().
    pub(crate) fn initialize(
        &self,
        mut allocate: impl FnMut() -> Option<u64>,
        mut release: impl FnMut(u64),
    ) -> Result<(), FrameGrantError> {
        if self
            .state
            .compare_exchange(
                FAULT_FRAME_POOL_COLD,
                FAULT_FRAME_POOL_FILLING,
                // ORDERING: one initializer acquires the completed failed-fill
                // rollback before privately populating the slots.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            // ORDERING: observe a completed Ready publication or refuse an
            // initializer still holding private Filling ownership.
            return (self.state.load(Ordering::Acquire) == FAULT_FRAME_POOL_READY)
                .then_some(())
                .ok_or(FrameGrantError::Pressure);
        }
        for slot in &self.frames {
            let Some(frame_phys) = allocate().and_then(|frame| {
                if frame != 0 && frame.is_multiple_of(FRAME_BYTES as u64) {
                    Some(frame)
                } else {
                    release(frame);
                    None
                }
            }) else {
                for allocated in &self.frames {
                    // ORDERING: withdraw only the private Filling owner's
                    // frames; no reserve operation may consume them yet.
                    let frame_phys = allocated.swap(0, Ordering::AcqRel);
                    if frame_phys != 0 {
                        release(frame_phys);
                    }
                }
                // ORDERING: a later initializer acquires the empty slot array.
                self.state.store(FAULT_FRAME_POOL_COLD, Ordering::Release);
                return Err(FrameGrantError::OutOfFrames);
            };
            // ORDERING: Filling excludes consumers; Ready seals these stores.
            slot.store(frame_phys, Ordering::Release);
        }
        for word in &self.ready {
            word.store(u64::MAX, Ordering::Relaxed);
        }
        self.available
            .store(MAX_PREALLOCATED_PAGER_FAULT_FRAMES, Ordering::Relaxed);
        // ORDERING: Ready publishes the complete slot array, bitmap and census.
        self.state.store(FAULT_FRAME_POOL_READY, Ordering::Release);
        Ok(())
    }

    pub(crate) fn publish(&self, frame_phys: u64) -> Result<(), FrameGrantError> {
        if frame_phys == 0 || !frame_phys.is_multiple_of(FRAME_BYTES as u64) {
            return Err(FrameGrantError::Malformed);
        }
        let start = self.publish_cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..FAULT_FRAME_POOL_WORDS {
            let word_index = start.wrapping_add(offset) % FAULT_FRAME_POOL_WORDS;
            // ORDERING: Relaxed is a vacancy filter only. A cleared ready bit
            // can still belong to a consumer taking its frame or a producer
            // not yet publishing; only the frame-slot CAS may claim it.
            let mut vacancies = !self.ready[word_index].load(Ordering::Relaxed);
            while vacancies != 0 {
                let bit = vacancies.trailing_zeros() as usize;
                vacancies &= vacancies - 1;
                let index = word_index * 64 + bit;
                let slot = &self.frames[index];
                if slot.load(Ordering::Relaxed) != 0 {
                    continue;
                }
                // ORDERING: a Release publication makes a fully zeroed physical
                // page visible before an exception-time AcqRel reservation reads it.
                if slot
                    .compare_exchange(0, frame_phys, Ordering::Release, Ordering::Relaxed)
                    .is_ok()
                {
                    self.available.fetch_add(1, Ordering::Relaxed);
                    // ORDERING: Release publishes the frame and accounts for it
                    // before a claimant acquires its exact bit.
                    self.ready[word_index].fetch_or(1 << bit, Ordering::Release);
                    return Ok(());
                }
            }
        }
        Err(FrameGrantError::Pressure)
    }

    /// Claims one wired frame, or reports the pool empty.
    ///
    /// Runs with interrupts disabled during fault handling. Visit each bitmap
    /// word at most once; only contend on bits advertised in its snapshot.
    pub(crate) fn reserve(&self) -> Result<u64, FrameGrantError> {
        // ORDERING: Ready acquires the completed boot fill before any fault
        // can observe a slot; a cold or filling pool is not usable authority.
        if self.state.load(Ordering::Acquire) != FAULT_FRAME_POOL_READY {
            return Err(FrameGrantError::Pressure);
        }
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        for offset in 0..FAULT_FRAME_POOL_WORDS {
            let word_index = start.wrapping_add(offset) % FAULT_FRAME_POOL_WORDS;
            let word = &self.ready[word_index];
            let mut snapshot = word.load(Ordering::Relaxed);
            while snapshot != 0 {
                let bit = snapshot.trailing_zeros() as usize;
                let mask = 1_u64 << bit;
                snapshot &= !mask;
                // ORDERING: Acquire observes publication of the exact slot;
                // AcqRel removes its availability before releasing the slot.
                if word.fetch_and(!mask, Ordering::AcqRel) & mask == 0 {
                    continue;
                }
                let index = word_index * 64 + bit;
                // ORDERING: Release opens the empty slot to the next producer.
                let frame = self.frames[index].swap(0, Ordering::AcqRel);
                assert_ne!(frame, 0, "published fault frame slot must be filled");
                let remaining = self.available.fetch_sub(1, Ordering::Relaxed) - 1;
                self.record_depth(remaining);
                if remaining <= PAGER_FAULT_REFILL_LOW_WATERMARK {
                    // ORDERING: Publish the demand signal after reservation.
                    self.refill_requested.store(true, Ordering::Release);
                }
                return Ok(frame);
            }
        }
        let empty = self.exhaustions.fetch_add(1, Ordering::Relaxed) + 1;
        if empty.is_multiple_of(1024) || empty == 1 {
            super::note_fault_reserve_empty(empty);
        }
        // ORDERING: Publish the demand signal before returning out of frames.
        self.refill_requested.store(true, Ordering::Release);
        Err(FrameGrantError::OutOfFrames)
    }

    /// Whether the boot fill sealed the reserve (cold and filling are not usable).
    pub(crate) fn is_ready(&self) -> bool {
        // ORDERING: Acquire pairs with the boot initializer's Release seal, so a
        // caller never observes a pool that is still filling.
        self.state.load(Ordering::Acquire) == FAULT_FRAME_POOL_READY
    }

    /// Frames currently published in the reserve (census, never authority).
    pub(crate) fn available(&self) -> usize {
        // ORDERING: Acquire observes published frames and in-flight claims.
        self.available.load(Ordering::Acquire)
    }

    /// Whether an IRQ-off consumer crossed the low-water mark since the last pass.
    pub(crate) fn refill_requested(&self) -> bool {
        // ORDERING: Acquire pairs with the consumer's Release low-water publication.
        self.refill_requested.load(Ordering::Acquire)
    }

    /// Consumes one producer request while preserving a racing new one.
    pub(crate) fn take_refill_request(&self) -> bool {
        // ORDERING: AcqRel consumes one producer request while preserving a new
        // IRQ-side Release request that races with this producer pass.
        self.refill_requested.swap(false, Ordering::AcqRel)
    }

    /// Retains the producer wake reason until a later pass sees a full pool.
    pub(crate) fn request_refill(&self) {
        // ORDERING: Release retains the producer wake reason until a later
        // pass sees a fully published pool.
        self.refill_requested.store(true, Ordering::Release);
    }

    pub(crate) fn has_empty_slot(&self) -> bool {
        // ORDERING: Acquire observes either a producer's completed Release
        // increment or a consumer's AcqRel claim. Retry state only, never
        // frame authority.
        self.available.load(Ordering::Acquire) < MAX_PREALLOCATED_PAGER_FAULT_FRAMES
    }

    fn record_depth(&self, remaining: usize) {
        // ORDERING: Relaxed throughout. These are diagnostics; no authority
        // reads them, and a lost update costs one sample of a monotone floor.
        self.depth.store(remaining, Ordering::Relaxed);
        let mut low = self.low_watermark.load(Ordering::Relaxed);
        while remaining < low {
            match self.low_watermark.compare_exchange_weak(
                low,
                remaining,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(observed) => low = observed,
            }
        }
    }

    pub(crate) fn observed_depth(&self) -> Option<usize> {
        match self.depth.load(Ordering::Relaxed) {
            usize::MAX => None,
            depth => Some(depth),
        }
    }

    #[cfg(test)]
    fn observed_low_watermark(&self) -> Option<usize> {
        match self.low_watermark.load(Ordering::Relaxed) {
            usize::MAX => None,
            depth => Some(depth),
        }
    }

    pub(crate) fn return_frame(&self, frame_phys: u64) -> bool {
        // ORDERING: Acquire observes Ready only after its boot-time frame
        // publications, preventing a cancellation from racing a partial fill.
        if self.state.load(Ordering::Acquire) != FAULT_FRAME_POOL_READY {
            return false;
        }
        self.publish(frame_phys).is_ok()
    }
}

pub(crate) struct FrameGrantTable {
    slots: [FrameGrantSlot; MAX_PAGER_FRAME_GRANTS],
}

impl FrameGrantTable {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { FrameGrantSlot::empty() }; MAX_PAGER_FRAME_GRANTS],
        }
    }

    pub(crate) fn publish(
        &self,
        frame_phys: u64,
        binding: FrameGrantBinding,
        rights: u64,
        from_fault_pool: bool,
    ) -> Result<u64, FrameGrantError> {
        if frame_phys == 0
            || !frame_phys.is_multiple_of(FRAME_BYTES as u64)
            || !binding.is_canonical()
            || rights == 0
            || rights & !FRAME_RIGHT_KNOWN != 0
            || (rights & FRAME_RIGHT_WRITE != 0 && rights & FRAME_RIGHT_EXECUTE != 0)
        {
            return Err(FrameGrantError::Malformed);
        }
        for (index, slot) in self.slots.iter().enumerate() {
            // ORDERING: claiming Free with Acquire excludes a competing
            // publisher before this writer replaces the slot's payload; the
            // generation is carried unchanged through Publishing.
            let observed = slot.word.load(Ordering::Relaxed);
            if slot_state(observed) != FRAME_GRANT_FREE {
                continue;
            }
            let previous_generation = slot_generation(observed);
            if slot
                .word
                .compare_exchange(
                    observed,
                    slot_word(previous_generation, FRAME_GRANT_PUBLISHING),
                    // ORDERING: this acquire owns the free slot before the
                    // publisher writes any payload field.
                    Ordering::Acquire,
                    // ORDERING: a losing publisher observes no payload and
                    // retries another bounded slot without synchronization.
                    Ordering::Relaxed,
                )
                .is_err()
            {
                continue;
            }
            let generation = previous_generation + 1;
            if generation > HANDLE_MAX_GENERATION {
                // ORDERING: Release makes this exhausted attempt visible as
                // Free while its non-wrapping generation remains retained.
                slot.word.store(
                    slot_word(previous_generation, FRAME_GRANT_FREE),
                    Ordering::Release,
                );
                continue;
            }
            let Some(handle) = encode_handle(index, generation) else {
                // ORDERING: Release abandons only this unpublished slot;
                // callers cannot observe an invalid handle or payload.
                slot.word.store(
                    slot_word(previous_generation, FRAME_GRANT_FREE),
                    Ordering::Release,
                );
                continue;
            };
            slot.frame_phys.store(frame_phys, Ordering::Relaxed);
            slot.fault_token
                .store(binding.fault_token, Ordering::Relaxed);
            slot.process_generation
                .store(binding.process_generation, Ordering::Relaxed);
            slot.mm_generation
                .store(binding.mm_generation, Ordering::Relaxed);
            slot.vma_generation
                .store(binding.vma_generation, Ordering::Relaxed);
            slot.pager_epoch
                .store(binding.pager_epoch, Ordering::Relaxed);
            slot.rights.store(rights, Ordering::Relaxed);
            slot.from_fault_pool
                .store(u8::from(from_fault_pool), Ordering::Relaxed);
            // ORDERING: the live Release publishes every grant field and the
            // new generation; a claim acquires this word before it compares any
            // authority field.
            slot.word
                .store(slot_word(generation, FRAME_GRANT_LIVE), Ordering::Release);
            return Ok(handle);
        }
        Err(FrameGrantError::Pressure)
    }

    pub(crate) fn take(
        &self,
        handle: u64,
        binding: FrameGrantBinding,
        required_rights: u64,
    ) -> Result<FrameGrant, FrameGrantError> {
        let (index, generation) = decode_handle(handle).ok_or(FrameGrantError::Stale)?;
        let slot = self.slots.get(index).ok_or(FrameGrantError::Stale)?;
        // ORDERING: acquiring Live pairs with publication's final Release so
        // all following relaxed payload observations describe one grant.
        let observed = slot.word.load(Ordering::Acquire);
        if slot_state(observed) != FRAME_GRANT_LIVE
            || slot_generation(observed) != generation
            || slot.fault_token.load(Ordering::Relaxed) != binding.fault_token
            || slot.process_generation.load(Ordering::Relaxed) != binding.process_generation
            || slot.mm_generation.load(Ordering::Relaxed) != binding.mm_generation
            || slot.vma_generation.load(Ordering::Relaxed) != binding.vma_generation
            || slot.pager_epoch.load(Ordering::Relaxed) != binding.pager_epoch
            || required_rights & !FRAME_RIGHT_KNOWN != 0
            || required_rights & !slot.rights.load(Ordering::Relaxed) != 0
        {
            return Err(FrameGrantError::Stale);
        }
        // ORDERING: the AcqRel claim is the single consume linearization
        // point; a concurrent cancel or reply observes Claimed and fails. It
        // expects the exact word validated above, so a slot consumed and
        // republished since then (a different generation) cannot be claimed.
        if slot
            .word
            .compare_exchange(
                observed,
                slot_word(generation, FRAME_GRANT_CLAIMED),
                // ORDERING: AcqRel both sees the published payload and makes
                // this one-shot claimant visible before it consumes the page.
                Ordering::AcqRel,
                // ORDERING: acquiring the losing state distinguishes an
                // already-consumed/cancelled grant from a valid live one.
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(FrameGrantError::Stale);
        }
        let grant = FrameGrant {
            frame_phys: slot.frame_phys.load(Ordering::Relaxed),
            binding,
            rights: slot.rights.load(Ordering::Relaxed),
            from_fault_pool: slot.from_fault_pool.load(Ordering::Relaxed) != 0,
        };
        // ORDERING: consuming a grant is terminal for this generation; only
        // after its exact frame copy is local may a new publisher reuse slot.
        slot.word
            .store(slot_word(generation, FRAME_GRANT_FREE), Ordering::Release);
        Ok(grant)
    }
}

pub(crate) fn encode_handle(index: usize, generation: u64) -> Option<u64> {
    let encoded_index = u64::try_from(index).ok()?.checked_add(1)?;
    if encoded_index > HANDLE_INDEX_MASK || generation == 0 || generation > HANDLE_MAX_GENERATION {
        return None;
    }
    generation
        .checked_shl(HANDLE_INDEX_BITS)
        .map(|value| value | encoded_index)
}

pub(crate) fn decode_handle(handle: u64) -> Option<(usize, u64)> {
    let encoded_index = handle & HANDLE_INDEX_MASK;
    let generation = handle >> HANDLE_INDEX_BITS;
    if encoded_index == 0 || generation == 0 {
        return None;
    }
    let index = usize::try_from(encoded_index - 1).ok()?;
    (index < MAX_PAGER_FRAME_GRANTS).then_some((index, generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(fault_token: u64) -> FrameGrantBinding {
        FrameGrantBinding {
            fault_token,
            process_generation: 3,
            mm_generation: 5,
            vma_generation: 7,
            pager_epoch: 11,
        }
    }

    #[test]
    fn exact_binding_consumes_frame_grant_once() {
        let table = FrameGrantTable::new();
        let exact = binding(13);
        let handle = table
            .publish(0x2000, exact, FRAME_RIGHT_READ, false)
            .unwrap();
        assert_eq!(
            table.take(handle, binding(14), FRAME_RIGHT_READ),
            Err(FrameGrantError::Stale)
        );
        assert_eq!(
            table
                .take(handle, exact, FRAME_RIGHT_READ)
                .map(|grant| grant.frame_phys),
            Ok(0x2000)
        );
        assert_eq!(
            table.take(handle, exact, FRAME_RIGHT_READ),
            Err(FrameGrantError::Stale)
        );
    }

    #[test]
    fn reused_slot_never_accepts_stale_frame_handle() {
        let table = FrameGrantTable::new();
        let binding = binding(17);
        let stale = table
            .publish(0x3000, binding, FRAME_RIGHT_READ, false)
            .unwrap();
        table.take(stale, binding, FRAME_RIGHT_READ).unwrap();
        let current = table
            .publish(0x4000, binding, FRAME_RIGHT_READ, false)
            .unwrap();
        assert_ne!(stale, current);
        assert_eq!(
            table.take(stale, binding, FRAME_RIGHT_READ),
            Err(FrameGrantError::Stale)
        );
    }

    #[test]
    fn claim_is_bound_to_the_validated_generation() {
        let table = FrameGrantTable::new();
        let binding = binding(23);
        let first = table
            .publish(0x7000, binding, FRAME_RIGHT_READ, false)
            .unwrap();
        let (index, generation) = decode_handle(first).unwrap();
        // ORDERING: single-threaded model of a claimer's validating load.
        let word = table.slots[index].word.load(Ordering::Acquire);
        assert_eq!(slot_state(word), FRAME_GRANT_LIVE);
        assert_eq!(slot_generation(word), generation);
        table.take(first, binding, FRAME_RIGHT_READ).unwrap();
        let second = table
            .publish(0x8000, binding, FRAME_RIGHT_READ, false)
            .unwrap();
        // A claimer that validated `word` (generation 1) must not be able to
        // claim the republished grant: the packed word no longer matches.
        assert!(
            table.slots[index]
                .word
                .compare_exchange(
                    word,
                    slot_word(generation, FRAME_GRANT_CLAIMED),
                    // ORDERING: same orderings as the production claim.
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        );
        assert_eq!(
            table
                .take(second, binding, FRAME_RIGHT_READ)
                .map(|grant| grant.frame_phys),
            Ok(0x8000)
        );
    }

    #[test]
    fn rights_are_subset_checked_and_wx_is_never_published() {
        let table = FrameGrantTable::new();
        let binding = binding(19);
        assert_eq!(
            table.publish(
                0x5000,
                binding,
                FRAME_RIGHT_READ | FRAME_RIGHT_WRITE | FRAME_RIGHT_EXECUTE,
                false,
            ),
            Err(FrameGrantError::Malformed)
        );
        let handle = table
            .publish(0x6000, binding, FRAME_RIGHT_READ | FRAME_RIGHT_WRITE, false)
            .unwrap();
        assert_eq!(
            table.take(handle, binding, FRAME_RIGHT_EXECUTE),
            Err(FrameGrantError::Stale)
        );
    }

    #[test]
    fn wired_fault_pool_is_bounded_and_reserves_each_frame_once() {
        let pool = FaultFramePool::new();
        assert_eq!(pool.reserve(), Err(FrameGrantError::Pressure));
        pool.publish(0x8000).unwrap();
        pool.publish(0x9000).unwrap();
        // ORDERING: this test models the final boot Ready publication after
        // both frame slots have received their zeroed physical identities.
        pool.state.store(FAULT_FRAME_POOL_READY, Ordering::Release);
        let first = pool.reserve().unwrap();
        let second = pool.reserve().unwrap();
        assert_ne!(first, second);
        assert!(matches!(first, 0x8000 | 0x9000));
        assert!(matches!(second, 0x8000 | 0x9000));
        assert_eq!(pool.reserve(), Err(FrameGrantError::OutOfFrames));
        assert!(pool.return_frame(first));
        assert_eq!(pool.reserve(), Ok(first));
    }

    #[test]
    fn producer_bitmap_filter_cannot_overwrite_an_inflight_consumer_slot() {
        let pool = ready_pool(MAX_PREALLOCATED_PAGER_FAULT_FRAMES);
        let index = MAX_PREALLOCATED_PAGER_FAULT_FRAMES - 1;
        let mask = 1_u64 << (index % 64);
        // Model a consumer after it claimed readiness but before extracting
        // the frame. The zero ready bit alone is not producer authority.
        // ORDERING: unit test models AcqRel consumer claim of ready bitmap bit.
        assert_ne!(pool.ready[index / 64].fetch_and(!mask, Ordering::AcqRel) & mask, 0);
        let original = pool.frames[index].load(Ordering::Relaxed);
        let replacement = 0x1000_0000;
        assert_eq!(pool.publish(replacement), Err(FrameGrantError::Pressure));
        assert_eq!(pool.frames[index].load(Ordering::Relaxed), original);
        assert_eq!(pool.available.load(Ordering::Relaxed), MAX_PREALLOCATED_PAGER_FAULT_FRAMES);

        // ORDERING: unit test models AcqRel frame slot extraction.
        assert_eq!(pool.frames[index].swap(0, Ordering::AcqRel), original);
        pool.available.fetch_sub(1, Ordering::Relaxed);
        assert_eq!(pool.publish(replacement), Ok(()));
        assert_eq!(pool.frames[index].load(Ordering::Relaxed), replacement);
        // ORDERING: unit test observes republished ready bit via Acquire.
        assert_ne!(pool.ready[index / 64].load(Ordering::Acquire) & mask, 0);
        assert_eq!(pool.available.load(Ordering::Relaxed), MAX_PREALLOCATED_PAGER_FAULT_FRAMES);
    }

    /// Fills a pool the way boot does, without touching the physical allocator.
    fn ready_pool(frames: usize) -> FaultFramePool {
        let pool = FaultFramePool::new();
        for index in 0..frames {
            pool.publish(0x10_000 + index as u64 * FRAME_BYTES as u64)
                .unwrap();
        }
        // ORDERING: models the final boot Ready publication, after every slot
        // has received its zeroed physical identity.
        pool.state.store(FAULT_FRAME_POOL_READY, Ordering::Release);
        pool
    }

    /// Boot uses direct slot stores, unlike replenishment. Its Ready seal must
    /// publish matching claim authority, not merely a nonempty backing array.
    #[test]
    fn boot_filled_reserve_publishes_every_frame_before_ready() {
        let pool = FaultFramePool::new();
        let mut allocated = 0;
        pool.initialize(
            || {
                allocated += 1;
                Some(allocated as u64 * FRAME_BYTES as u64)
            },
            |_| panic!("successful fill must not release a frame"),
        )
        .unwrap();
        assert_eq!(allocated, MAX_PREALLOCATED_PAGER_FAULT_FRAMES);
        assert_eq!(pool.available.load(Ordering::Relaxed), allocated);
        assert!(!pool.has_empty_slot());
        pool.initialize(
            || panic!("Ready must not allocate twice"),
            |_| panic!("Ready must not release"),
        )
        .unwrap();
        let mut seen = alloc::collections::BTreeSet::new();
        for _ in 0..allocated {
            assert!(seen.insert(pool.reserve().expect("boot-published claim")));
        }
        assert_eq!(seen.len(), allocated);
        assert_eq!(pool.reserve(), Err(FrameGrantError::OutOfFrames));
        assert_eq!(pool.available.load(Ordering::Relaxed), 0);
    }

    /// A failed fill returns every private frame exactly once and exposes no
    /// claim authority; retry must publish the same full capacity as cold boot.
    #[test]
    fn failed_boot_fill_releases_frames_and_retries_without_phantom_claims() {
        let pool = FaultFramePool::new();
        let mut allocated = 0;
        let mut released = alloc::collections::BTreeSet::new();
        assert_eq!(
            pool.initialize(
                || {
                    allocated += 1;
                    (allocated <= 7).then_some(allocated as u64 * FRAME_BYTES as u64)
                },
                |frame| {
                    assert!(released.insert(frame));
                },
            ),
            Err(FrameGrantError::OutOfFrames)
        );
        assert_eq!(released.len(), 7);
        assert!(
            pool.frames
                .iter()
                .all(|frame| frame.load(Ordering::Relaxed) == 0)
        );
        assert_eq!(pool.available.load(Ordering::Relaxed), 0);
        assert_eq!(pool.reserve(), Err(FrameGrantError::Pressure));
        let mut next_frame = 0;
        pool.initialize(
            || {
                next_frame += FRAME_BYTES as u64;
                Some(next_frame)
            },
            |_| panic!("retry must complete"),
        )
        .unwrap();
        assert_eq!(
            pool.available.load(Ordering::Relaxed),
            MAX_PREALLOCATED_PAGER_FAULT_FRAMES
        );
        assert!(pool.reserve().is_ok());
    }

    /// The progress condition for demand paging, stated as a test.
    ///
    /// A fault consumes one wired frame permanently - the frame becomes the
    /// target address space's page - so the completion path must replace it
    /// *before* it hands execution back to the fault owner. When replacement
    /// was left to a housekeeping task instead, a sustained fault-owner to
    /// pagerd handoff chain never yielded to housekeeping, drained the reserve,
    /// and turned a valid non-present fault into a dead thread several layers
    /// away from the actual cause.
    #[test]
    fn a_reserve_replenished_at_each_completion_never_runs_dry() {
        const FRAMES: usize = 8;
        let pool = ready_pool(FRAMES);
        for round in 0..FRAMES * 16 {
            let frame = pool
                .reserve()
                .unwrap_or_else(|error| panic!("round {round} must reserve: {error:?}"));
            // The fault maps the frame into the process, so it never returns.
            // Replenishment is what closes the lifecycle.
            assert!(pool.publish(frame).is_ok(), "round {round} must replenish");
        }
        assert_eq!(pool.exhaustions.load(Ordering::Relaxed), 0);
        assert_eq!(pool.observed_low_watermark(), Some(FRAMES - 1));
        assert!(
            pool.observed_low_watermark().is_some_and(|low| low > 0),
            "the reserve must never reach zero while faults are completing"
        );
    }

    /// The control, and the diagnostic this class of failure was missing. With
    /// no replenishment the reserve drains after exactly its own size, and the
    /// refusal is *counted* under its own cause rather than surfacing as an
    /// unexplained fault several layers away.
    #[test]
    fn an_unreplenished_reserve_drains_after_exactly_its_size_and_says_so() {
        const FRAMES: usize = 8;
        let pool = ready_pool(FRAMES);
        for round in 0..FRAMES {
            assert!(
                pool.reserve().is_ok(),
                "round {round} is within the reserve"
            );
        }
        assert_eq!(pool.observed_low_watermark(), Some(0));
        assert_eq!(pool.reserve(), Err(FrameGrantError::OutOfFrames));
        assert_eq!(pool.exhaustions.load(Ordering::Relaxed), 1);
        assert_eq!(pool.reserve(), Err(FrameGrantError::OutOfFrames));
        assert_eq!(pool.exhaustions.load(Ordering::Relaxed), 2);
    }

    /// The ring0-served anonymous path takes a reserve frame outright instead
    /// of minting a grant it would immediately claim back. A fault it cannot
    /// map must therefore return that exact frame to the same pool, or every
    /// rejected mapping would permanently shrink the reserve - the failure
    /// mode a wired reserve exists to make impossible.
    #[test]
    fn a_frame_taken_for_a_ring0_fault_and_not_mapped_returns_to_the_reserve() {
        const FRAMES: usize = 4;
        let pool = ready_pool(FRAMES);
        for round in 0..FRAMES * 8 {
            let frame = pool
                .reserve()
                .unwrap_or_else(|error| panic!("round {round} must reserve: {error:?}"));
            assert!(
                pool.return_frame(frame),
                "round {round} must return the exact unmapped frame"
            );
        }
        assert_eq!(pool.exhaustions.load(Ordering::Relaxed), 0);
        assert_eq!(
            pool.observed_low_watermark(),
            Some(FRAMES - 1),
            "a returned frame must leave the reserve exactly as deep as it was"
        );
        // And the reserve is still whole: every frame is reservable again.
        for round in 0..FRAMES {
            assert!(
                pool.reserve().is_ok(),
                "round {round} is within the reserve"
            );
        }
        assert_eq!(pool.reserve(), Err(FrameGrantError::OutOfFrames));
    }

    /// A full burst of external grants fits the wired pool. Direct anonymous
    /// consumption is independent of grant admission and may still empty it.
    #[test]
    fn the_reserve_is_never_smaller_than_the_fault_slot_table() {
        assert!(MAX_PREALLOCATED_PAGER_FAULT_FRAMES >= MAX_PAGER_FRAME_GRANTS);
        assert_eq!(MAX_PREALLOCATED_PAGER_FAULT_FRAMES, 2048);
    }

    #[test]
    fn concurrent_reserve_and_publish_never_drops_available_frames() {
        extern crate std;
        use std::sync::{Arc, Barrier};
        use std::thread;

        let pool = Arc::new(ready_pool(64));
        let barrier = Arc::new(Barrier::new(4));
        let mut threads = std::vec::Vec::new();
        for _ in 0..4 {
            let pool = pool.clone();
            let barrier = barrier.clone();
            threads.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..1000 {
                    if let Ok(frame) = pool.reserve() {
                        assert!(pool.publish(frame).is_ok());
                    }
                }
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        // Thread joins already synchronize the final counter read.
        assert_eq!(pool.available.load(Ordering::Relaxed), 64);
    }
}
