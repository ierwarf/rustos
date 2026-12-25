//! Library object storage, handle encoding, warm-object lifecycle, and pinning.
//!
//! - **Owner:** `kernel-compat::library_cache` owns slot lifetimes, generation
//!   checks, token arrays, and Job memory charging (`Class::LibraryObject`).
//! - **Boundary:** Operates on validated `FrameSourceOwner`, canonical
//!   `LibraryIdentityWire`, and `PageSources` callbacks; no path or VFS I/O.
//! - **Lifecycle:** Warm objects progress `Building -> Sealed -> retired`.
//!   Slot handles encode `(generation << SLOT_BITS) | (slot + 1)` so retired
//!   slots never alias a live generation.
//! - **Concurrency:** Callers hold `REGISTRY` for mutation/lookup; `tick` and
//!   `last_used` are `Relaxed` recency hints only.
//! - **Failure:** Invalid handles/ranges, authority mismatches, quota refusals,
//!   or missing tokens return typed `LibraryError` values without panicking or
//!   publishing partial state.
//! - **Forbidden:** Panicking on slot/chunk lookup, publishing a frame source
//!   before its token word is allocated, or holding `REGISTRY` across IPC.
//! - **Evidence:** `formal/run-source-conformance.sh` (`frame-source-lifecycle`)
//!   and `library_cache::tests::*`.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_mm::api::frame_source::{FrameSourceKey, FrameSourceOwner};
use kernel_mm::api::kmem_charge::{Class, Meter};
use rustos_user_abi::syscall::{
    LIBRARY_DEMAND_MAX_OBJECTS, LIBRARY_DEMAND_MAX_RESIDENT_PAGES,
    LIBRARY_OBJECT_BACKING_NAMESPACE, LIBRARY_OBJECT_MAX_OBJECTS, LIBRARY_OBJECT_MAX_PAGES,
    LibraryIdentityWire, VfsFileIdentityWire,
};

use super::{
    CHUNK_BYTES, CHUNK_PAGES, CLAIMED, LibraryError, MAX_RESERVED_PAGES, PAGE, PageSources,
    SLOT_BITS, SLOT_MASK,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    Building,
    Sealed,
    /// Demand object: servable page by page once every page of a range is
    /// resident; never sealed and never filled by pagerd.
    Demand,
}

/// Frame-source token per page. Warm objects are small and dense; a demand
/// object may describe a file of hundreds of MiB of which only the mapped
/// ranges are resident, so its token words are allocated per 512-page chunk.
pub(super) enum Tokens {
    Dense(Vec<u64>),
    Sparse {
        pages: u64,
        chunks: Vec<Option<Box<[u64]>>>,
    },
}

impl Tokens {
    pub(super) fn len(&self) -> u64 {
        match self {
            Tokens::Dense(tokens) => tokens.len() as u64,
            Tokens::Sparse { pages, .. } => *pages,
        }
    }

    pub(super) fn get(&self, page: u64) -> u64 {
        match self {
            Tokens::Dense(tokens) => tokens.get(page as usize).copied().unwrap_or(0),
            Tokens::Sparse { chunks, .. } => chunks
                .get((page / CHUNK_PAGES) as usize)
                .and_then(Option::as_ref)
                .and_then(|chunk| chunk.get((page % CHUNK_PAGES) as usize))
                .copied()
                .unwrap_or(0),
        }
    }

    /// Live frame-source tokens (neither empty nor merely claimed).
    pub(super) fn live(&self) -> Vec<u64> {
        let mut out = Vec::new();
        match self {
            Tokens::Dense(tokens) => out.extend(
                tokens
                    .iter()
                    .copied()
                    .filter(|token| *token != 0 && *token != CLAIMED),
            ),
            Tokens::Sparse { chunks, .. } => {
                for chunk in chunks.iter().flatten() {
                    out.extend(
                        chunk
                            .iter()
                            .copied()
                            .filter(|token| *token != 0 && *token != CLAIMED),
                    );
                }
            }
        }
        out
    }
}

pub(super) struct Object {
    pub(super) generation: u64,
    pub(super) owner: FrameSourceOwner,
    pub(super) identity: LibraryIdentityWire,
    /// Locator only. Every post-close read must re-attest `identity.file`.
    pub(super) locator: Option<alloc::string::String>,
    /// Frame-source token per page; zero until supplied.
    pub(super) tokens: Tokens,
    pub(super) supplied: u64,
    /// Demand objects: pages that are supplied or claimed (resident or about
    /// to be). Counted against the registry's demand residency bound.
    pub(super) resident: u64,
    /// Registry tick of the last lookup, for least-recently-used eviction.
    pub(super) last_used: AtomicU64,
    pub(super) state: State,
    /// Registry heap (`tokens`) billed to the creating service's Job. The
    /// meter refunds on drop, and an object is dropped exactly once when it
    /// leaves its slot (retire or a replaced pager lease). Meter drop is
    /// lock-free, so it is legal under the registry lock.
    pub(super) meter: Meter,
}

impl Object {
    /// Ensures the backing token word for `page` exists (allocating and billing
    /// a sparse chunk on first use) and returns a mutable reference to it.
    ///
    /// Calling this before transferring a frame source guarantees token
    /// publication cannot fail or orphan an already-transferred physical frame.
    pub(super) fn prepare_token_slot(&mut self, page: u64) -> Result<&mut u64, LibraryError> {
        match &mut self.tokens {
            Tokens::Dense(tokens) => tokens.get_mut(page as usize).ok_or(LibraryError::Invalid),
            Tokens::Sparse { chunks, .. } => {
                let index = (page / CHUNK_PAGES) as usize;
                let chunk_slot = chunks.get_mut(index).ok_or(LibraryError::Invalid)?;
                let chunk = match chunk_slot {
                    Some(existing) => existing,
                    None => {
                        let new_total = self
                            .meter
                            .charged()
                            .checked_add(CHUNK_BYTES)
                            .ok_or(LibraryError::Budget)?;
                        if !self.meter.set_total(new_total) {
                            return Err(LibraryError::Budget);
                        }
                        let mut buf = Vec::new();
                        if buf.try_reserve_exact(CHUNK_PAGES as usize).is_err() {
                            self.meter.set_total(new_total - CHUNK_BYTES);
                            return Err(LibraryError::Budget);
                        }
                        buf.resize(CHUNK_PAGES as usize, 0);
                        chunk_slot.insert(buf.into_boxed_slice())
                    }
                };
                chunk
                    .get_mut((page % CHUNK_PAGES) as usize)
                    .ok_or(LibraryError::Invalid)
            }
        }
    }

    /// Clears `page`'s token back to `0` if and only if it is currently
    /// `CLAIMED`, without allocating or altering the Job charge meter.
    pub(super) fn clear_token_if_claimed(&mut self, page: u64) -> bool {
        let word = match &mut self.tokens {
            Tokens::Dense(tokens) => tokens.get_mut(page as usize),
            Tokens::Sparse { chunks, .. } => chunks
                .get_mut((page / CHUNK_PAGES) as usize)
                .and_then(Option::as_mut)
                .and_then(|chunk| chunk.get_mut((page % CHUNK_PAGES) as usize)),
        };
        if let Some(slot) = word {
            if *slot == CLAIMED {
                *slot = 0;
                return true;
            }
        }
        false
    }
}

pub(crate) struct Registry {
    pub(super) slots: [Option<Object>; LIBRARY_OBJECT_MAX_OBJECTS],
    pub(super) next_generation: [u64; LIBRARY_OBJECT_MAX_OBJECTS],
    pub(super) reserved_pages: u64,
    /// Pages resident or claimed across demand objects, and the bounds on them.
    pub(super) demand_resident: u64,
    pub(super) demand_resident_limit: u64,
    pub(super) demand_object_limit: usize,
    tick: AtomicU64,
    /// Advances whenever an object is sealed or retired. A guest binding that
    /// recorded "no object for this file" is only valid for the epoch it saw.
    pub(super) epoch: u64,
}

/// What a sealed object contributes to a guest VMA.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ObjectView {
    pub handle: u64,
    pub len: u64,
    pub backing_service: u64,
    pub slot: u64,
    pub generation: u64,
    pub backing_generation: u64,
    pub owner_generation: u64,
}

pub(crate) const fn handle_slot(handle: u64) -> Option<usize> {
    let slot = handle & SLOT_MASK;
    if slot == 0 || slot > LIBRARY_OBJECT_MAX_OBJECTS as u64 {
        None
    } else {
        Some(slot as usize - 1)
    }
}

const fn handle_generation(handle: u64) -> u64 {
    handle >> SLOT_BITS
}

pub(super) const fn make_handle(slot: usize, generation: u64) -> u64 {
    (generation << SLOT_BITS) | (slot as u64 + 1)
}

pub(super) fn page_key(slot: usize, generation: u64, page: u64) -> FrameSourceKey {
    FrameSourceKey {
        namespace: LIBRARY_OBJECT_BACKING_NAMESPACE,
        object: slot as u64 + 1,
        object_generation: generation,
        content_generation: 1,
        page_offset: page * PAGE,
    }
}

pub(super) fn view(slot: usize, object: &Object) -> ObjectView {
    ObjectView {
        handle: make_handle(slot, object.generation),
        len: object.identity.file.len,
        backing_service: LIBRARY_OBJECT_BACKING_NAMESPACE,
        slot: slot as u64 + 1,
        generation: object.generation,
        backing_generation: 1,
        owner_generation: object.owner.service_generation,
    }
}

impl Registry {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [const { None }; LIBRARY_OBJECT_MAX_OBJECTS],
            next_generation: [1; LIBRARY_OBJECT_MAX_OBJECTS],
            reserved_pages: 0,
            demand_resident: 0,
            demand_resident_limit: LIBRARY_DEMAND_MAX_RESIDENT_PAGES,
            demand_object_limit: LIBRARY_DEMAND_MAX_OBJECTS,
            tick: AtomicU64::new(0),
            epoch: 1,
        }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether any object could possibly serve a guest mapping. Lets the broker
    /// skip vfsd attestation entirely on a system whose pager never warmed.
    pub(crate) fn has_sealed_objects(&self) -> bool {
        self.slots
            .iter()
            .flatten()
            .any(|object| matches!(object.state, State::Sealed | State::Demand))
    }

    pub(crate) fn is_demand(&self, handle: u64) -> bool {
        self.object(handle)
            .is_ok_and(|(_, object)| object.state == State::Demand)
    }

    pub(super) fn object(&self, handle: u64) -> Result<(usize, &Object), LibraryError> {
        let slot = handle_slot(handle).ok_or(LibraryError::Invalid)?;
        match self.slots.get(slot).and_then(Option::as_ref) {
            Some(object) if object.generation == handle_generation(handle) => Ok((slot, object)),
            _ => Err(LibraryError::Stale),
        }
    }

    pub(super) fn object_mut(&mut self, handle: u64) -> Result<(usize, &mut Object), LibraryError> {
        let slot = handle_slot(handle).ok_or(LibraryError::Invalid)?;
        match self.slots.get_mut(slot).and_then(Option::as_mut) {
            Some(object) if object.generation == handle_generation(handle) => Ok((slot, object)),
            _ => Err(LibraryError::Stale),
        }
    }

    pub(super) fn next_tick(&self) -> u64 {
        // ORDERING: recency is a heuristic; nothing synchronizes through it.
        self.tick.fetch_add(1, Ordering::Relaxed) + 1
    }

    pub(super) fn touch(&self, object: &Object) {
        let tick = self.next_tick();
        object.last_used.store(tick, Ordering::Relaxed);
    }

    /// Reserves an object for `identity`. Objects of a previous pager lease are
    /// dropped first: their sources were withdrawn with that lease, so nothing
    /// of theirs can ever be pinned again.
    pub(crate) fn create(
        &mut self,
        owner: FrameSourceOwner,
        group: usize,
        identity: LibraryIdentityWire,
    ) -> Result<u64, LibraryError> {
        if !owner.is_valid() || !identity.is_canonical() {
            return Err(LibraryError::Invalid);
        }
        self.drop_foreign_owner(owner);
        if self
            .slots
            .iter()
            .flatten()
            .any(|object| object.state != State::Demand && object.identity.file == identity.file)
        {
            return Err(LibraryError::Exists);
        }
        let pages = identity.page_count();
        if pages == 0 || pages > LIBRARY_OBJECT_MAX_PAGES {
            return Err(LibraryError::Invalid);
        }
        if self.reserved_pages + pages > MAX_RESERVED_PAGES {
            return Err(LibraryError::Budget);
        }
        let Some(slot) = self.slots.iter().position(Option::is_none) else {
            return Err(LibraryError::NoSlots);
        };
        let generation = self.next_generation[slot];
        let Some(next) = generation.checked_add(1) else {
            return Err(LibraryError::NoSlots);
        };
        // Bill the owning service's Job before allocating; a refusal leaves
        // nothing charged and nothing published. If the allocation then fails
        // the dropped meter refunds.
        let mut meter = Meter::new(Class::LibraryObject);
        if !meter.bind(group, pages * core::mem::size_of::<u64>() as u64) {
            return Err(LibraryError::Budget);
        }
        let mut tokens = Vec::new();
        tokens
            .try_reserve_exact(pages as usize)
            .map_err(|_| LibraryError::Budget)?;
        tokens.resize(pages as usize, 0);
        self.next_generation[slot] = next;
        self.reserved_pages += pages;
        self.slots[slot] = Some(Object {
            generation,
            owner,
            identity,
            locator: None,
            tokens: Tokens::Dense(tokens),
            supplied: 0,
            resident: 0,
            last_used: AtomicU64::new(0),
            state: State::Building,
            meter,
        });
        Ok(make_handle(slot, generation))
    }

    pub(crate) fn retire_owner(&mut self, owner: FrameSourceOwner) {
        self.drop_matching_owners(|object| object.owner == owner);
    }

    pub(super) fn drop_foreign_owner(&mut self, owner: FrameSourceOwner) {
        self.drop_matching_owners(|object| object.owner != owner);
    }

    fn drop_matching_owners(&mut self, mut predicate: impl FnMut(&Object) -> bool) {
        let mut dropped = false;
        for slot in 0..LIBRARY_OBJECT_MAX_OBJECTS {
            if self.slots[slot].as_ref().is_some_and(&mut predicate) {
                if let Some(object) = self.slots[slot].take() {
                    self.release_accounting(&object);
                    dropped = true;
                }
            }
        }
        if dropped {
            self.epoch += 1;
        }
    }

    /// Supplies page `page` of an unsealed object. The payload must be exactly
    /// the bytes of that page that exist in the file; the kernel zero-fills the
    /// tail of the last page, so a pager cannot place a non-zero byte beyond EOF.
    pub(crate) fn supply_page<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        owner: FrameSourceOwner,
        page: u64,
        group: usize,
        bytes: &[u8],
    ) -> Result<u64, LibraryError> {
        let (slot, object) = self.object_mut(handle)?;
        if object.owner != owner {
            return Err(LibraryError::Authority);
        }
        if object.state != State::Building {
            return Err(LibraryError::Sealed);
        }
        let pages = object.tokens.len();
        if page >= pages || object.tokens.get(page) != 0 {
            return Err(LibraryError::Invalid);
        }
        let expected = (object.identity.file.len - page * PAGE).min(PAGE);
        if bytes.len() as u64 != expected {
            return Err(LibraryError::Invalid);
        }
        let key = page_key(slot, object.generation, page);
        let token_slot = object.prepare_token_slot(page)?;
        let token = sources
            .supply(owner, key, group, bytes)
            .map_err(LibraryError::Source)?;
        *token_slot = token;
        object.supplied += 1;
        Ok(token)
    }

    pub(crate) fn seal(&mut self, handle: u64, owner: FrameSourceOwner) -> Result<(), LibraryError> {
        let (_, object) = self.object_mut(handle)?;
        if object.owner != owner {
            return Err(LibraryError::Authority);
        }
        if object.state != State::Building {
            return Err(LibraryError::Sealed);
        }
        if object.supplied != object.tokens.len() {
            return Err(LibraryError::Incomplete);
        }
        object.state = State::Sealed;
        self.epoch += 1;
        Ok(())
    }

    pub(crate) fn retire<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        owner: FrameSourceOwner,
    ) -> Result<(), LibraryError> {
        let (slot, object) = self.object(handle)?;
        if object.owner != owner {
            return Err(LibraryError::Authority);
        }
        if object.state == State::Demand && kernel_ps::api::FileVmaPins::held(slot) {
            return Err(LibraryError::Incomplete);
        }
        let Some(object) = self.slots[slot].take() else {
            return Err(LibraryError::Stale);
        };
        for token in object.tokens.live() {
            sources.retire(token, owner);
        }
        self.release_accounting(&object);
        self.epoch += 1;
        Ok(())
    }

    /// Returns what a dropped object had reserved (warm pages) or held (demand
    /// residency). Frame sources are retired separately by the caller.
    pub(super) fn release_accounting(&mut self, object: &Object) {
        if object.state == State::Demand {
            self.demand_resident -= object.resident;
        } else {
            self.reserved_pages -= object.tokens.len();
        }
    }

    /// The sealed object that holds exactly this attested file, if any. Every
    /// identity field participates; a different generation, mount, storage
    /// epoch or length is a different file.
    pub(crate) fn find(&self, file: &VfsFileIdentityWire) -> Option<ObjectView> {
        let mut demand = None;
        for (slot, object) in self.slots.iter().enumerate() {
            let Some(object) = object.as_ref() else {
                continue;
            };
            if object.identity.file != *file {
                continue;
            }
            if object.state == State::Sealed {
                self.touch(object);
                return Some(view(slot, object));
            }
            if object.state == State::Demand && demand.is_none() {
                demand = Some((slot, object));
            }
        }
        demand.map(|(slot, object)| {
            self.touch(object);
            view(slot, object)
        })
    }

    /// Revalidates a previously bound handle.
    pub(crate) fn view(&self, handle: u64) -> Result<ObjectView, LibraryError> {
        let (slot, object) = self.object(handle)?;
        if object.state == State::Building {
            return Err(LibraryError::Stale);
        }
        self.touch(object);
        Ok(view(slot, object))
    }

    /// Pins `count` consecutive pages starting at `first_page`. All or nothing.
    pub(crate) fn pin_range<S: PageSources>(
        &self,
        sources: &S,
        handle: u64,
        first_page: u64,
        count: u64,
    ) -> Result<Vec<S::Pin>, LibraryError> {
        let (slot, object) = self.object(handle)?;
        if object.state == State::Building {
            return Err(LibraryError::Stale);
        }
        let end = first_page.checked_add(count).ok_or(LibraryError::Invalid)?;
        if count == 0 || end > object.tokens.len() {
            return Err(LibraryError::Invalid);
        }
        self.touch(object);
        let mut pins = Vec::new();
        pins.try_reserve_exact(count as usize)
            .map_err(|_| LibraryError::Budget)?;
        for page in first_page..end {
            let token = object.tokens.get(page);
            if token == 0 || token == CLAIMED {
                // A demand page that is not resident yet: the broker fills the
                // gap before it pins, so this is a race with eviction.
                return Err(LibraryError::Incomplete);
            }
            let pin = sources
                .pin(token, object.owner, page_key(slot, object.generation, page))
                .map_err(LibraryError::Source)?;
            pins.push(pin);
        }
        Ok(pins)
    }

    /// Pins the maximal contiguous resident prefix starting at `first_page`
    /// (up to `max_count` pages, clamped to the file length). Stops cleanly at
    /// EOF or the first missing/claimed page so fault-around never collapses to
    /// a single page near EOF or an already-sparse tail.
    pub(crate) fn pin_resident_prefix<S: PageSources>(
        &self,
        sources: &S,
        handle: u64,
        first_page: u64,
        max_count: u64,
    ) -> Result<Vec<S::Pin>, LibraryError> {
        let (slot, object) = self.object(handle)?;
        if object.state == State::Building {
            return Err(LibraryError::Stale);
        }
        if max_count == 0 || first_page >= object.tokens.len() {
            return Err(LibraryError::Invalid);
        }
        let end = first_page
            .saturating_add(max_count)
            .min(object.tokens.len());
        self.touch(object);
        let mut pins = Vec::new();
        pins.try_reserve_exact((end - first_page) as usize)
            .map_err(|_| LibraryError::Budget)?;
        for page in first_page..end {
            let token = object.tokens.get(page);
            if token == 0 || token == CLAIMED {
                break;
            }
            let pin = match sources.pin(token, object.owner, page_key(slot, object.generation, page))
            {
                Ok(pin) => pin,
                Err(_) if !pins.is_empty() => break,
                Err(error) => return Err(LibraryError::Source(error)),
            };
            pins.push(pin);
        }
        if pins.is_empty() {
            return Err(LibraryError::Incomplete);
        }
        Ok(pins)
    }

    /// Allocation-free stack-buffer variant of `pin_resident_prefix` for the
    /// fault-time cache-hit fast path. Returns the number of contiguous
    /// resident pages pinned into `out` starting at `req.object_offset`, or
    /// zero on miss / mismatch.
    pub(crate) fn try_pin_resident_prefix_stack<S: PageSources>(
        &self,
        sources: &S,
        req: &rustos_user_abi::pager::PagerFaultRequestWire,
        owner_service: u64,
        max_pages: usize,
        out: &mut [Option<S::Pin>],
    ) -> usize {
        let key = req.object;
        let Some(slot) = key.slot.checked_sub(1).and_then(|s| usize::try_from(s).ok()) else {
            return 0;
        };
        let Some(obj) = self.slots.get(slot).and_then(Option::as_ref) else {
            return 0;
        };
        if key.object_type != rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE
            || key.backing_service != LIBRARY_OBJECT_BACKING_NAMESPACE
            || obj.owner.service_slot != owner_service
            || key.pager_epoch != obj.owner.service_generation
            || key.generation != obj.generation
            || key.backing_generation != 1
            || !matches!(obj.state, State::Demand | State::Sealed)
            || req.object_offset % PAGE != 0
            || req.object_offset >= obj.identity.file.len
        {
            return 0;
        }
        let first_page = req.object_offset / PAGE;
        let first_token = obj.tokens.get(first_page);
        if first_token == 0 || first_token == CLAIMED {
            return 0;
        }
        self.touch(obj);
        let limit = max_pages.min(out.len()).min(
            usize::try_from(obj.tokens.len().saturating_sub(first_page)).unwrap_or(usize::MAX),
        );
        let mut pinned = 0_usize;
        while pinned < limit {
            let page = first_page + pinned as u64;
            let token = obj.tokens.get(page);
            if token == 0 || token == CLAIMED {
                break;
            }
            match sources.pin(token, obj.owner, page_key(slot, obj.generation, page)) {
                Ok(pin) => {
                    out[pinned] = Some(pin);
                    pinned += 1;
                }
                Err(_) => break,
            }
        }
        pinned
    }

    /// `(sealed objects, reserved pages)` for diagnostics.
    pub(crate) fn census(&self) -> (u64, u64) {
        let sealed = self
            .slots
            .iter()
            .flatten()
            .filter(|object| object.state == State::Sealed)
            .count() as u64;
        (sealed, self.reserved_pages)
    }
}
