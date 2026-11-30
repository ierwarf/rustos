//! Packed generation/reference slot table behind the frame-source capabilities.
//!
//! - **Owner:** `frame_source` owns the one static table; this module owns the
//!   slot state machine and holds no physical-memory, charge or descriptor
//!   authority (the supplier closure and the reclaim callback carry them).
//! - **Boundary:** a token is `(generation << 17) | (index + 1)`; owner, key
//!   and rights are compared against fields published before the slot went
//!   live.
//! - **Lifecycle:** FREE -> PUBLISHING -> LIVE (one owner reference) ->
//!   RETIRING (owner reference dropped) -> last pin enqueues -> cold reclaim
//!   returns the slot to FREE under the same generation.
//! - **Concurrency:** one packed word per slot (generation, 16-bit reference
//!   count, 2-bit state); publication and revoke serialize on it, the ready
//!   stack is single-producer-per-node and consumed by one reclaimer.
//! - **Failure:** stale generation, owner or key yields no pin; overflow of the
//!   reference count or generation refuses instead of wrapping.
//! - **Forbidden:** allocation, locking, or reclamation work in pin Drop.
//! - **Evidence:** `frame_source::tests` and the `lane_mm2` ring proofs.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::frame_capability;

/// Sized for the pager's warmed libraries (12,288 pages) plus the MM broker's
/// demand objects (65,536 pages), with headroom for other suppliers.
pub const MAX_FRAME_SOURCES: usize = 81_920;
pub(super) const FRAME_BYTES: u64 = 4096;
pub(super) const INDEX_BITS: u32 = 17;
pub(super) const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;
pub(super) const STATE_MASK: u64 = 3;
pub(super) const FREE: u64 = 0;
pub(super) const PUBLISHING: u64 = 1;
pub(super) const LIVE: u64 = 2;
pub(super) const RETIRING: u64 = 3;
pub(super) const REF_SHIFT: u32 = 2;
pub(super) const REF_ONE: u64 = 1 << REF_SHIFT;
pub(super) const REF_MAX: u64 = (1 << 16) - 1;
pub(super) const GEN_SHIFT: u32 = REF_SHIFT + 16;
pub(super) const GEN_MAX: u64 = u64::MAX >> GEN_SHIFT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSourceOwner {
    pub service_slot: u64,
    pub service_generation: u64,
}
impl FrameSourceOwner {
    pub const fn is_valid(self) -> bool {
        self.service_slot != 0 && self.service_generation != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSourceKey {
    pub namespace: u64,
    pub object: u64,
    pub object_generation: u64,
    pub content_generation: u64,
    pub page_offset: u64,
}
impl FrameSourceKey {
    pub const fn is_valid(self) -> bool {
        self.namespace != 0
            && self.object != 0
            && self.object_generation != 0
            && self.content_generation != 0
            && self.page_offset.is_multiple_of(FRAME_BYTES)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameSourceError {
    Invalid,
    NoSlots,
    NoMemory,
    Quota,
    Stale,
    Authority,
    Mismatch,
    RefOverflow,
}

#[derive(Clone, Copy)]
pub(super) struct Source {
    pub(super) owner: FrameSourceOwner,
    pub(super) key: FrameSourceKey,
    pub(super) frame: u64,
    pub(super) rights: u64,
    pub(super) group: usize,
}

pub(super) struct Slot {
    pub(super) word: AtomicU64,
    pub(super) owner_slot: AtomicU64,
    pub(super) owner_generation: AtomicU64,
    pub(super) namespace: AtomicU64,
    pub(super) object: AtomicU64,
    pub(super) object_generation: AtomicU64,
    pub(super) content_generation: AtomicU64,
    pub(super) page_offset: AtomicU64,
    pub(super) frame: AtomicU64,
    pub(super) rights: AtomicU64,
    pub(super) group: AtomicUsize,
    pub(super) next_ready: AtomicUsize,
}
impl Slot {
    pub(super) const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
            owner_slot: AtomicU64::new(0),
            owner_generation: AtomicU64::new(0),
            namespace: AtomicU64::new(0),
            object: AtomicU64::new(0),
            object_generation: AtomicU64::new(0),
            content_generation: AtomicU64::new(0),
            page_offset: AtomicU64::new(0),
            frame: AtomicU64::new(0),
            rights: AtomicU64::new(0),
            group: AtomicUsize::new(0),
            next_ready: AtomicUsize::new(0),
        }
    }
    pub(super) fn write(&self, source: Source) {
        self.owner_slot
            .store(source.owner.service_slot, Ordering::Relaxed);
        self.owner_generation
            .store(source.owner.service_generation, Ordering::Relaxed);
        self.namespace
            .store(source.key.namespace, Ordering::Relaxed);
        self.object.store(source.key.object, Ordering::Relaxed);
        self.object_generation
            .store(source.key.object_generation, Ordering::Relaxed);
        self.content_generation
            .store(source.key.content_generation, Ordering::Relaxed);
        self.page_offset
            .store(source.key.page_offset, Ordering::Relaxed);
        self.frame.store(source.frame, Ordering::Relaxed);
        self.rights.store(source.rights, Ordering::Relaxed);
        self.group.store(source.group, Ordering::Relaxed);
    }
    pub(super) fn read(&self) -> Source {
        Source {
            owner: FrameSourceOwner {
                service_slot: self.owner_slot.load(Ordering::Relaxed),
                service_generation: self.owner_generation.load(Ordering::Relaxed),
            },
            key: FrameSourceKey {
                namespace: self.namespace.load(Ordering::Relaxed),
                object: self.object.load(Ordering::Relaxed),
                object_generation: self.object_generation.load(Ordering::Relaxed),
                content_generation: self.content_generation.load(Ordering::Relaxed),
                page_offset: self.page_offset.load(Ordering::Relaxed),
            },
            frame: self.frame.load(Ordering::Relaxed),
            rights: self.rights.load(Ordering::Relaxed),
            group: self.group.load(Ordering::Relaxed),
        }
    }
}

pub(super) const fn word(generation: u64, refs: u64, state: u64) -> u64 {
    (generation << GEN_SHIFT) | (refs << REF_SHIFT) | state
}
pub(super) const fn generation(value: u64) -> u64 {
    value >> GEN_SHIFT
}
pub(super) const fn references(value: u64) -> u64 {
    (value >> REF_SHIFT) & REF_MAX
}
pub(super) const fn handle(index: usize, generation: u64) -> u64 {
    (generation << INDEX_BITS) | (index as u64 + 1)
}

pub(super) struct Table<const N: usize> {
    pub(super) slots: [Slot; N],
    pub(super) cursor: AtomicUsize,
    pub(super) ready: AtomicUsize,
    pub(super) backlog: AtomicUsize,
    pub(super) reclaiming: AtomicBool,
}
impl<const N: usize> Table<N> {
    pub(super) const fn new() -> Self {
        assert!(N > 0 && N < INDEX_MASK as usize);
        Self {
            slots: [const { Slot::new() }; N],
            cursor: AtomicUsize::new(0),
            ready: AtomicUsize::new(0),
            backlog: AtomicUsize::new(0),
            reclaiming: AtomicBool::new(false),
        }
    }
    pub(super) fn decode(token: u64) -> Result<(usize, u64), FrameSourceError> {
        let index = token & INDEX_MASK;
        let generation = token >> INDEX_BITS;
        if index == 0 || index > N as u64 || generation == 0 || generation > GEN_MAX {
            return Err(FrameSourceError::Stale);
        }
        Ok((index as usize - 1, generation))
    }
    pub(super) fn publish(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        rights: u64,
        group: usize,
        allocate: impl FnOnce(u64) -> Result<u64, FrameSourceError>,
    ) -> Result<u64, FrameSourceError> {
        if !owner.is_valid()
            || !key.is_valid()
            || rights & frame_capability::FRAME_RIGHT_READ == 0
            || rights & !frame_capability::FRAME_RIGHT_KNOWN != 0
            || rights & frame_capability::FRAME_RIGHT_WRITE != 0
        {
            return Err(FrameSourceError::Invalid);
        }
        // ORDERING: Relaxed; cursor affects fairness only, never authority.
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % N;
        for offset in 0..N {
            let index = (start + offset) % N;
            let slot = &self.slots[index];
            // ORDERING: Acquire pairs with final release before slot reuse.
            let old = slot.word.load(Ordering::Acquire);
            if old & STATE_MASK != FREE || generation(old) == GEN_MAX {
                continue;
            }
            let next = generation(old) + 1;
            // ORDERING: AcqRel claims the unique publishing owner.
            if slot
                .word
                .compare_exchange(
                    old,
                    word(next, 0, PUBLISHING),
                    // ORDERING: AcqRel on success makes this CPU the sole PUBLISHING owner and
                    // orders after the previous owner's Release-to-FREE; Acquire on failure
                    // re-reads the slot that a racing publisher or pin changed.
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                continue;
            }
            let token = handle(index, next);
            let frame = match allocate(token) {
                Ok(frame) => frame,
                Err(error) => {
                    // ORDERING: Release permits reuse, but never reuse of token.
                    slot.word.store(word(next, 0, FREE), Ordering::Release);
                    return Err(error);
                }
            };
            assert!(
                frame != 0 && frame.is_multiple_of(FRAME_BYTES),
                "invalid allocated source frame"
            );
            slot.write(Source {
                owner,
                key,
                frame,
                rights,
                group,
            });
            // ORDERING: Release publishes immutable fields and source custody.
            slot.word.store(word(next, 1, LIVE), Ordering::Release);
            return Ok(token);
        }
        Err(FrameSourceError::NoSlots)
    }
    pub(super) fn pin_raw(&self, token: u64) -> Result<Pin<'_, N>, FrameSourceError> {
        let (index, expected) = Self::decode(token)?;
        let slot = &self.slots[index];
        loop {
            // ORDERING: Acquire observes source publication or withdrawal.
            let value = slot.word.load(Ordering::Acquire);
            if generation(value) != expected || value & STATE_MASK != LIVE {
                return Err(FrameSourceError::Stale);
            }
            if references(value) == REF_MAX {
                return Err(FrameSourceError::RefOverflow);
            }
            // ORDERING: AcqRel pins immutable fields before a withdraw can free.
            if slot
                .word
                .compare_exchange_weak(value, value + REF_ONE, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(Pin {
                    table: self,
                    index,
                    generation: expected,
                    source: slot.read(),
                });
            }
        }
    }
    pub(super) fn pin(
        &self,
        token: u64,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        rights: u64,
    ) -> Result<Pin<'_, N>, FrameSourceError> {
        let pin = self.pin_raw(token)?;
        if pin.source.owner != owner {
            return Err(FrameSourceError::Authority);
        }
        if pin.source.key != key || rights == 0 || rights & !pin.source.rights != 0 {
            return Err(FrameSourceError::Mismatch);
        }
        Ok(pin)
    }
    pub(super) fn retire(&self, token: u64, owner: FrameSourceOwner) -> Result<(), FrameSourceError> {
        let pin = self.pin_raw(token)?;
        if pin.source.owner != owner {
            return Err(FrameSourceError::Authority);
        }
        let slot = &self.slots[pin.index];
        loop {
            // ORDERING: Acquire sees competing pins and withdrawals.
            let value = slot.word.load(Ordering::Acquire);
            if generation(value) != pin.generation || value & STATE_MASK != LIVE {
                return Err(FrameSourceError::Stale);
            }
            // ORDERING: AcqRel closes admission before the owner reference drops.
            if slot
                .word
                .compare_exchange_weak(
                    value,
                    (value & !STATE_MASK) | RETIRING,
                    // ORDERING: AcqRel on success closes admission (LIVE -> RETIRING) after every
                    // earlier pin's AcqRel increment; Acquire on failure re-reads a racing pin.
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                self.release_pin(pin.index, pin.generation); // source-owner reference
                return Ok(()); // local pin Drop releases the final control borrow
            }
        }
    }
    pub(super) fn release_pin(&self, index: usize, expected: u64) {
        let slot = &self.slots[index];
        // ORDERING: AcqRel makes the last pin observe all earlier installers.
        let old = slot.word.fetch_sub(REF_ONE, Ordering::AcqRel);
        assert_eq!(generation(old), expected, "source pin crossed generation");
        assert!(references(old) > 0, "source reference underflow");
        if references(old) != 1 {
            return;
        }
        assert_eq!(old & STATE_MASK, RETIRING, "live source lost owner custody");
        // One producer per node: only the last reference can enqueue it, and
        // that slot cannot be reused before the cold consumer finishes.
        // ORDERING: Acquire/Release publish the intrusive link before its head.
        let mut head = self.ready.load(Ordering::Acquire);
        loop {
            slot.next_ready.store(head, Ordering::Relaxed);
            match self.ready.compare_exchange_weak(
                head,
                index + 1,
                // ORDERING: Release on success publishes the `next_ready` link written above
                // before the head becomes visible to the `ready.swap(AcqRel)` consumer;
                // Acquire on failure takes the new head so the link chains correctly.
                Ordering::Release,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(current) => head = current,
            }
        }
    }
    pub(super) fn reclaim(&self, budget: usize, mut release: impl FnMut(u64, u64, usize)) -> usize {
        if budget == 0 {
            return 0;
        }
        // ORDERING: Acquire/Release serialize consumers; contention never waits.
        if self
            .reclaiming
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return 0;
        }
        // Only this consumer touches backlog. Producers publish to ready.
        let mut next = self.backlog.swap(0, Ordering::Relaxed);
        let mut reclaimed = 0;
        while reclaimed < budget {
            if next == 0 {
                // ORDERING: Acquire takes the complete producer-published list.
                next = self.ready.swap(0, Ordering::AcqRel);
                if next == 0 {
                    break;
                }
            }
            let index = next - 1;
            let slot = &self.slots[index];
            next = slot.next_ready.load(Ordering::Relaxed);
            // ORDERING: Acquire pairs with final pin release before reclamation.
            let value = slot.word.load(Ordering::Acquire);
            assert_eq!(
                value & STATE_MASK,
                RETIRING,
                "source queue contains live slot"
            );
            assert_eq!(references(value), 0, "source queue contains borrowed slot");
            let source = slot.read();
            release(source.frame, handle(index, generation(value)), source.group);
            // ORDERING: Release permits reuse after descriptor/charge cleanup.
            slot.word
                .store(word(generation(value), 0, FREE), Ordering::Release);
            reclaimed += 1;
        }
        self.backlog.store(next, Ordering::Relaxed);
        // ORDERING: Release hands the reclaim lock back, publishing the backlog store
        // and every slot's FREE transition to the next Acquire CAS winner above.
        self.reclaiming.store(false, Ordering::Release);
        reclaimed
    }
    pub(super) fn retire_owner(&self, owner: FrameSourceOwner) -> usize {
        let mut retired = 0;
        for (index, slot) in self.slots.iter().enumerate() {
            // ORDERING: Acquire samples only; retire revalidates exact authority.
            let value = slot.word.load(Ordering::Acquire);
            if value & STATE_MASK == LIVE
                && self.retire(handle(index, generation(value)), owner).is_ok()
            {
                retired += 1;
            }
        }
        retired
    }
}

pub(super) struct Pin<'a, const N: usize> {
    pub(super) table: &'a Table<N>,
    pub(super) index: usize,
    pub(super) generation: u64,
    pub(super) source: Source,
}
impl<const N: usize> Drop for Pin<'_, N> {
    fn drop(&mut self) {
        self.table.release_pin(self.index, self.generation);
    }
}

