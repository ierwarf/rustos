//! Slot ownership and publication for the executable snapshot pipeline.
use core::marker::PhantomData;
use core::slice;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use super::RingGeometry;

/// Outcome of asking a ring handle for work.
pub enum Poll<T> {
    Ready(T),
    /// Nothing can be done until another stage moves.
    Pending,
    /// No further work will ever come (all windows done, or the ring aborted).
    Finished,
}

/// The ring: slot storage plus the three window counters (see module docs).
pub struct Ring<'b> {
    base: *mut u8,
    geometry: RingGeometry,
    hash_enabled: bool,
    read_done: AtomicU64,
    written: AtomicU64,
    hashed: AtomicU64,
    aborted: AtomicBool,
    events: AtomicU32,
    taken: [AtomicBool; 3],
    _buffer: PhantomData<&'b mut [u8]>,
}

// SAFETY: `base` points into a buffer exclusively borrowed for `'b`. Slot
// access is arbitrated by the counters (module docs): a slot has one mutable
// accessor (the unique `RingReader`) only while no consumer may touch it, and
// shared readers only after the reader's Release publication. The handles are
// handed out once each (`taken`), so no two threads share a role.
unsafe impl Sync for Ring<'_> {}

const READER: usize = 0;
const WRITER: usize = 1;
const HASHER: usize = 2;

impl<'b> Ring<'b> {
    /// `None` if `buffer` is smaller than the geometry needs.
    pub fn new(buffer: &'b mut [u8], geometry: RingGeometry, hash_enabled: bool) -> Option<Self> {
        if buffer.len() < geometry.buffer_bytes()? {
            return None;
        }
        Some(Self {
            base: buffer.as_mut_ptr(),
            geometry,
            hash_enabled,
            read_done: AtomicU64::new(0),
            written: AtomicU64::new(0),
            hashed: AtomicU64::new(0),
            aborted: AtomicBool::new(false),
            events: AtomicU32::new(0),
            taken: [const { AtomicBool::new(false) }; 3],
            _buffer: PhantomData,
        })
    }

    pub fn geometry(&self) -> RingGeometry {
        self.geometry
    }

    /// The event word every state change bumps.
    pub fn events(&self) -> &AtomicU32 {
        &self.events
    }

    pub fn is_aborted(&self) -> bool {
        self.aborted.load(Ordering::Acquire)
    }

    /// Stops every stage at its next step.
    pub fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.bump();
    }

    fn bump(&self) {
        self.events.fetch_add(1, Ordering::Release);
    }

    /// Publishes a state change that is not a counter move (a stage's done
    /// flag): a thread that already sampled the event word and checked that
    /// flag must see the word differ when it parks. A wake alone is lost when
    /// it lands between that check and the park.
    pub fn notify(&self) {
        self.bump();
    }

    fn take(&self, role: usize) -> bool {
        !self.taken[role].swap(true, Ordering::AcqRel)
    }

    /// The unique producer handle; `None` if already handed out.
    pub fn reader(&self) -> Option<RingReader<'_, 'b>> {
        self.take(READER)
            .then_some(RingReader { ring: self, next: 0, begun: false })
    }

    /// The unique writer-stage handle.
    pub fn writer(&self) -> Option<RingConsumer<'_, 'b>> {
        self.take(WRITER)
            .then_some(RingConsumer { ring: self, stage: WRITER, next: 0, begun: false })
    }

    /// The unique hasher-stage handle; `None` when hashing is disabled or the
    /// handle was already handed out.
    pub fn hasher(&self) -> Option<RingConsumer<'_, 'b>> {
        (self.hash_enabled && self.take(HASHER))
            .then_some(RingConsumer { ring: self, stage: HASHER, next: 0, begun: false })
    }

    /// Windows whose slot every consumer has released.
    fn released(&self) -> u64 {
        let written = self.written.load(Ordering::Acquire);
        if self.hash_enabled {
            written.min(self.hashed.load(Ordering::Acquire))
        } else {
            written
        }
    }

    fn slot_ptr(&self, window: u64) -> *mut u8 {
        let slot = (window % self.geometry.slots as u64) as usize;
        // SAFETY: `slot < slots` and the constructor checked that the buffer
        // holds `slots * window` bytes.
        unsafe { self.base.add(slot * self.geometry.window) }
    }
}

/// The producer end of the ring.
pub struct RingReader<'r, 'b> {
    ring: &'r Ring<'b>,
    next: u64,
    begun: bool,
}

impl RingReader<'_, '_> {
    /// The next window to fill, if its slot has been released by both consumers.
    /// Repeats the same window until [`Self::commit`].
    pub fn begin(&mut self) -> Poll<(u64, &mut [u8])> {
        let ring = self.ring;
        if ring.is_aborted() || self.next >= ring.geometry.windows() {
            return Poll::Finished;
        }
        if self.next - ring.released() >= ring.geometry.slots as u64 {
            return Poll::Pending;
        }
        let (_, len) = ring.geometry.span(self.next);
        // SAFETY: `next - released < slots`, so the window that last used this
        // slot (`next - slots`) was fully consumed and released with Release
        // stores that `released()` Acquired. `read_done == next`, so no
        // consumer may touch this slot, and this unique handle is the only
        // writer. The borrow of `self` keeps it from outliving `commit`.
        let buffer = unsafe { slice::from_raw_parts_mut(ring.slot_ptr(self.next), len) };
        self.begun = true;
        Poll::Ready((self.next, buffer))
    }

    /// Publishes the window returned by `begin` as fully read.
    pub fn commit(&mut self) {
        assert!(self.begun, "commit without begin");
        self.begun = false;
        self.next += 1;
        // ORDERING: Release publishes every byte written into the slot.
        self.ring.read_done.store(self.next, Ordering::Release);
        self.ring.bump();
    }
}

/// A consuming stage (writer or hasher): sees every filled window once, in order.
pub struct RingConsumer<'r, 'b> {
    ring: &'r Ring<'b>,
    stage: usize,
    next: u64,
    begun: bool,
}

impl RingConsumer<'_, '_> {
    /// The next filled window, borrowed read-only until [`Self::finish`].
    pub fn begin(&mut self) -> Poll<(u64, &[u8])> {
        let ring = self.ring;
        if ring.is_aborted() || self.next >= ring.geometry.windows() {
            return Poll::Finished;
        }
        // ORDERING: pairs with the reader's Release in `commit`.
        if self.next >= ring.read_done.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        let (_, len) = ring.geometry.span(self.next);
        // SAFETY: `next < read_done`, so the reader finished writing this slot
        // and will not touch it again until this stage's counter passes `next`
        // (see `Ring::released`); consumers only read.
        let data = unsafe { slice::from_raw_parts(ring.slot_ptr(self.next), len) };
        self.begun = true;
        Poll::Ready((self.next, data))
    }

    /// Releases the window returned by `begin` to the reader.
    pub fn finish(&mut self) {
        assert!(self.begun, "finish without begin");
        self.begun = false;
        self.next += 1;
        let counter = if self.stage == WRITER {
            &self.ring.written
        } else {
            &self.ring.hashed
        };
        // ORDERING: Release orders this stage's reads of the slot before the
        // reader's Acquire in `released`.
        counter.store(self.next, Ordering::Release);
        self.ring.bump();
    }
}
