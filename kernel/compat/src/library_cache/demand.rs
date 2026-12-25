//! Demand-mapped library objects: sparse allocation, gap claiming, LRU eviction, and bridge supply.
//!
//! - **Owner:** `kernel-compat::library_cache` owns demand-object residency
//!   bounds, locator storage, and per-page claim state; callers perform file I/O.
//! - **Boundary:** Accepts `vfsd`-attested `VfsFileIdentityWire` values that
//!   allow demand mapping, locator strings (never authority), and frame sources.
//! - **Lifecycle:** `create_demand_with_locator -> claim_gap -> supply_claimed[_owned]`
//!   (or `unclaim` on failure) `->` fault/pin `->` LRU eviction or retire when
//!   no `FileVmaPins` are held.
//! - **Concurrency:** Executed under `REGISTRY`; sparse token words are
//!   pre-allocated and Job-billed before any frame-source transfer commits.
//! - **Failure:** Budget exhaustion, invalid identity/length, stale handles, or
//!   competing claims return typed errors or `GapClaim::Wait`/`Ok(false)` and
//!   leave unconsumed frames and unclaimed slots clean.
//! - **Forbidden:** Evicting pinned demand objects (`FileVmaPins::held`),
//!   transferring owned frames before chunk allocation, or panicking on slot lookup.
//! - **Evidence:** `library_cache::tests::a_demand_object_serves_a_range_only_when_every_page_is_resident`,
//!   `concurrent_fillers_never_claim_the_same_page_twice`, and
//!   `budget_refusal_before_chunk_alloc_never_orphans_frame_source_token`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_mm::api::frame_source::FrameSourceOwner;
use kernel_mm::api::kmem_charge::{Class, Meter};
use rustos_user_abi::syscall::{
    LIBRARY_DEMAND_MAX_OBJECT_PAGES, LIBRARY_OBJECT_BACKING_NAMESPACE, LibraryIdentityWire,
    VfsFileIdentityWire,
};

use super::registry::{Object, ObjectView, Registry, State, Tokens, make_handle, page_key, view};
use super::{CHUNK_PAGES, CLAIMED, LibraryError, PAGE, PageSources};

/// What `claim_gap` found in a range of a demand object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GapClaim {
    /// Every page of the range is resident.
    Done,
    /// The remaining gaps are claimed by other fillers; try again shortly.
    Wait { resume: u64 },
    /// The caller now owns `[start, start + pages)` and must supply or unclaim it.
    Run { start: u64, pages: u64, resume: u64 },
}

impl Registry {
    #[cfg(test)]
    pub(super) fn touch_for_test(&self, handle: u64) {
        if let Ok((_, object)) = self.object(handle) {
            self.touch(object);
        }
    }

    /// Whether any object could serve a mapping after a fill (demand objects
    /// exist or may be created), as opposed to only already-sealed ones.
    pub(crate) fn demand_object_count(&self) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|object| object.state == State::Demand)
            .count()
    }

    /// `(demand objects, resident or claimed demand pages)` for tests.
    #[cfg(test)]
    pub(crate) fn demand_census(&self) -> (u64, u64) {
        (self.demand_object_count() as u64, self.demand_resident)
    }

    pub(crate) fn set_locator(&mut self, handle: u64, path: alloc::string::String) {
        if !path.starts_with('/') || path.len() > rustos_user_abi::syscall::VFS_IPC_PATH_CAPACITY {
            return;
        }
        let Ok((_, obj)) = self.object_mut(handle) else {
            return;
        };
        if obj.state == State::Demand && obj.locator.is_none() {
            obj.locator = Some(path);
        }
    }

    pub(crate) fn lazy_view(
        &self,
        handle: u64,
        len: u64,
    ) -> Option<(ObjectView, kernel_ps::api::FileVmaPins)> {
        let (slot, object) = self.object(handle).ok()?;
        if object.state != State::Demand
            || object.identity.file.len != len
            || object.locator.is_none()
        {
            return None;
        }
        Some((view(slot, object), kernel_ps::api::FileVmaPins::acquire(slot)?))
    }

    pub(crate) fn fault_source(
        &self,
        req: &rustos_user_abi::pager::PagerFaultRequestWire,
        owner: FrameSourceOwner,
    ) -> Result<(u64, u64, VfsFileIdentityWire, &str), LibraryError> {
        let key = req.object;
        let slot = usize::try_from(key.slot.checked_sub(1).ok_or(LibraryError::Invalid)?)
            .map_err(|_| LibraryError::Invalid)?;
        let obj = self
            .slots
            .get(slot)
            .and_then(Option::as_ref)
            .ok_or(LibraryError::Stale)?;
        if key.object_type != rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE
            || key.backing_service != LIBRARY_OBJECT_BACKING_NAMESPACE
            || obj.owner != owner
            || key.pager_epoch != owner.service_generation
            || key.generation != obj.generation
            || key.backing_generation != 1
            || obj.state != State::Demand
            || req.object_offset % PAGE != 0
            || req.object_offset >= obj.identity.file.len
        {
            return Err(LibraryError::Stale);
        }
        self.touch(obj);
        let token = obj.tokens.get(req.object_offset / PAGE);
        if token == CLAIMED {
            return Err(LibraryError::Incomplete);
        }
        Ok((
            make_handle(slot, obj.generation),
            token,
            obj.identity.file,
            obj.locator.as_deref().ok_or(LibraryError::Stale)?,
        ))
    }

    /// Retires the least recently used demand object other than `keep`.
    fn evict_one_demand<S: PageSources>(&mut self, sources: &S, keep: Option<u64>) -> bool {
        let victim = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(slot, object)| {
                let object = object.as_ref()?;
                (object.state == State::Demand
                    && keep != Some(make_handle(slot, object.generation))
                    && !kernel_ps::api::FileVmaPins::held(slot))
                .then(|| (object.last_used.load(Ordering::Relaxed), slot))
            })
            .min();
        let Some((_, slot)) = victim else {
            return false;
        };
        let Some(object) = self.slots[slot].take() else {
            return false;
        };
        for token in object.tokens.live() {
            sources.retire(token, object.owner);
        }
        self.release_accounting(&object);
        self.epoch += 1;
        true
    }

    /// Creates the demand object of one attested file that allows demand
    /// mapping (`is_immutable()` or generation-guarded `DEMAND_MAP`). Evicts
    /// least recently used demand objects when the object bound is reached.
    #[cfg(test)]
    pub(crate) fn create_demand<S: PageSources>(
        &mut self,
        sources: &S,
        owner: FrameSourceOwner,
        group: usize,
        file: &VfsFileIdentityWire,
    ) -> Result<u64, LibraryError> {
        self.create_demand_with_locator(sources, owner, group, file, None)
    }

    /// Creates a demand object and publishes its locator atomically under the
    /// same registry lock so concurrent mappers never observe a `locator: None`
    /// window and reject a valid fault with `Stale`.
    pub(crate) fn create_demand_with_locator<S: PageSources>(
        &mut self,
        sources: &S,
        owner: FrameSourceOwner,
        group: usize,
        file: &VfsFileIdentityWire,
        locator: Option<&str>,
    ) -> Result<u64, LibraryError> {
        if !owner.is_valid() || !file.is_canonical() || !file.allows_demand_map() {
            return Err(LibraryError::Invalid);
        }
        self.drop_foreign_owner(owner);
        if self
            .slots
            .iter()
            .flatten()
            .any(|object| object.identity.file == *file)
        {
            return Err(LibraryError::Exists);
        }
        let pages = file.len.div_ceil(PAGE);
        if pages == 0 || pages > LIBRARY_DEMAND_MAX_OBJECT_PAGES {
            return Err(LibraryError::Invalid);
        }
        while self.demand_object_count() >= self.demand_object_limit {
            if !self.evict_one_demand(sources, None) {
                return Err(LibraryError::NoSlots);
            }
        }
        let slot = loop {
            if let Some(slot) = self.slots.iter().position(Option::is_none) {
                break slot;
            }
            if !self.evict_one_demand(sources, None) {
                return Err(LibraryError::NoSlots);
            }
        };
        let generation = self.next_generation[slot];
        let Some(next) = generation.checked_add(1) else {
            return Err(LibraryError::NoSlots);
        };
        let chunk_count = pages.div_ceil(CHUNK_PAGES) as usize;
        let mut meter = Meter::new(Class::LibraryObject);
        if !meter.bind(
            group,
            chunk_count as u64 * core::mem::size_of::<Option<alloc::boxed::Box<[u64]>>>() as u64,
        ) {
            return Err(LibraryError::Budget);
        }
        let mut chunks = Vec::new();
        chunks
            .try_reserve_exact(chunk_count)
            .map_err(|_| LibraryError::Budget)?;
        chunks.resize_with(chunk_count, || None);
        let stored_locator = locator.and_then(|path| {
            (path.starts_with('/') && path.len() <= rustos_user_abi::syscall::VFS_IPC_PATH_CAPACITY)
                .then(|| alloc::string::String::from(path))
        });
        let tick = self.next_tick();
        self.next_generation[slot] = next;
        self.slots[slot] = Some(Object {
            generation,
            owner,
            identity: LibraryIdentityWire {
                file: *file,
                content_hash: [0; 32],
            },
            locator: stored_locator,
            tokens: Tokens::Sparse { pages, chunks },
            supplied: 0,
            resident: 0,
            last_used: AtomicU64::new(tick),
            state: State::Demand,
            meter,
        });
        self.epoch += 1;
        Ok(make_handle(slot, generation))
    }

    /// Reserves the next run of missing pages of `[from, end)` for the caller to
    /// read and supply. `resume` is the first page that was not yet resident
    /// when the scan ran; pages never leave residency while the object lives, so
    /// the next call may start there.
    pub(crate) fn claim_gap<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        from: u64,
        end: u64,
        max_run: u64,
    ) -> Result<GapClaim, LibraryError> {
        let (_, object) = self.object(handle)?;
        if object.state != State::Demand || from > end || end > object.tokens.len() || max_run == 0
        {
            return Err(LibraryError::Invalid);
        }
        self.touch(object);
        let mut resume = None;
        let mut start = None;
        let mut page = from;
        while page < end {
            let token = object.tokens.get(page);
            if token == 0 {
                resume.get_or_insert(page);
                start = Some(page);
                break;
            }
            if token == CLAIMED {
                resume.get_or_insert(page);
            }
            page += 1;
        }
        let Some(start) = start else {
            return Ok(match resume {
                Some(resume) => GapClaim::Wait { resume },
                None => GapClaim::Done,
            });
        };
        let mut run = 0;
        while start + run < end && run < max_run && object.tokens.get(start + run) == 0 {
            run += 1;
        }
        // Residency bound: make room by retiring other demand objects.
        while self.demand_resident + run > self.demand_resident_limit {
            if !self.evict_one_demand(sources, Some(handle)) {
                return Err(LibraryError::Budget);
            }
        }
        let (_, object) = self.object_mut(handle)?;
        for index in 0..run {
            let slot_word = match object.prepare_token_slot(start + index) {
                Ok(slot_word) => slot_word,
                Err(error) => {
                    for undo in 0..index {
                        object.clear_token_if_claimed(start + undo);
                    }
                    return Err(error);
                }
            };
            *slot_word = CLAIMED;
        }
        object.resident += run;
        self.demand_resident += run;
        Ok(GapClaim::Run {
            start,
            pages: run,
            resume: resume.unwrap_or(start),
        })
    }

    /// Supplies one claimed page of a demand object, exactly the bytes of the
    /// file that exist in it (the kernel zero-fills a short last page).
    pub(crate) fn supply_claimed<S: PageSources>(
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
        if object.state != State::Demand
            || page >= object.tokens.len()
            || object.tokens.get(page) != CLAIMED
        {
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

    /// Supplies one claimed demand page by transferring exclusive ownership of
    /// an already-finalized 4 KiB physical frame (`frame_phys`) without copying
    /// or allocating.
    ///
    /// On `Ok(token)`, `sources` owns `frame_phys`. On `Err(_)`, `frame_phys`
    /// was NOT consumed and the caller retains exclusive ownership.
    pub(crate) fn supply_claimed_owned<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        owner: FrameSourceOwner,
        page: u64,
        group: usize,
        frame_phys: u64,
        valid_bytes: usize,
    ) -> Result<u64, LibraryError> {
        let (slot, object) = self.object_mut(handle)?;
        if object.owner != owner {
            return Err(LibraryError::Authority);
        }
        if object.state != State::Demand
            || page >= object.tokens.len()
            || object.tokens.get(page) != CLAIMED
        {
            return Err(LibraryError::Invalid);
        }
        let expected = (object.identity.file.len - page * PAGE).min(PAGE);
        if valid_bytes as u64 != expected {
            return Err(LibraryError::Invalid);
        }
        let key = page_key(slot, object.generation, page);
        // Reserve the sparse token word before transferring frame ownership so
        // insertion cannot fail after `supply_owned` commits.
        let token_slot = object.prepare_token_slot(page)?;
        let token = sources
            .supply_owned(owner, key, group, frame_phys)
            .map_err(LibraryError::Source)?;
        *token_slot = token;
        object.supplied += 1;
        Ok(token)
    }

    /// Returns a bitmask of pages in `[first_page, first_page + min(count, 8))`
    /// that are currently missing (`token == 0`) inside a demand object.
    pub(crate) fn missing_page_mask(&self, handle: u64, first_page: u64, count: usize) -> u8 {
        let Ok((_, object)) = self.object(handle) else {
            return 0;
        };
        if object.state != State::Demand {
            return 0;
        }
        let limit = count.min(8);
        let mut mask = 0_u8;
        for i in 0..limit {
            let Some(page) = first_page.checked_add(i as u64) else {
                break;
            };
            if page >= object.tokens.len() {
                break;
            }
            if object.tokens.get(page) == 0 {
                mask |= 1_u8 << i;
            }
        }
        mask
    }

    /// Claims and supplies a single demand page by zero-copy physical frame
    /// ownership transfer if it is currently missing.
    ///
    /// On `Ok(true)`, `sources` now owns `frame_phys`. On `Ok(false)` or
    /// `Err(_)`, `frame_phys` was NOT consumed and nothing was left claimed.
    pub(crate) fn supply_demand_page_owned_if_missing<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        owner: FrameSourceOwner,
        page: u64,
        group: usize,
        frame_phys: u64,
        valid_bytes: usize,
    ) -> Result<bool, LibraryError> {
        let end = page.checked_add(1).ok_or(LibraryError::Invalid)?;
        match self.claim_gap(sources, handle, page, end, 1)? {
            GapClaim::Done | GapClaim::Wait { .. } => Ok(false),
            GapClaim::Run {
                start, pages: 1, ..
            } => {
                match self.supply_claimed_owned(
                    sources,
                    handle,
                    owner,
                    start,
                    group,
                    frame_phys,
                    valid_bytes,
                ) {
                    Ok(_) => Ok(true),
                    Err(err) => {
                        self.unclaim(handle, start, 1);
                        Err(err)
                    }
                }
            }
            GapClaim::Run { start, pages, .. } => {
                self.unclaim(handle, start, pages);
                Err(LibraryError::Invalid)
            }
        }
    }

    /// Releases the still-claimed pages of `[start, start + pages)` after a
    /// failed or abandoned fill. A retired object has nothing to release.
    pub(crate) fn unclaim(&mut self, handle: u64, start: u64, pages: u64) {
        let Ok((_, object)) = self.object_mut(handle) else {
            return;
        };
        if object.state != State::Demand {
            return;
        }
        let mut released = 0;
        let end = start.saturating_add(pages).min(object.tokens.len());
        for page in start..end {
            if object.clear_token_if_claimed(page) {
                released += 1;
            }
        }
        object.resident -= released;
        self.demand_resident -= released;
    }

    /// Claims and supplies a single demand page if it is currently missing.
    /// Used by the Ring 0 clean-cache bridge on cold `FAULT_QUERY` misses.
    /// Returns `Ok(true)` when this call supplied the page, `Ok(false)` when
    /// another filler already supplied or claimed it, and `Err` on failure
    /// (leaving nothing claimed).
    pub(crate) fn supply_demand_page_if_missing<S: PageSources>(
        &mut self,
        sources: &S,
        handle: u64,
        owner: FrameSourceOwner,
        page: u64,
        group: usize,
        bytes: &[u8],
    ) -> Result<bool, LibraryError> {
        let end = page.checked_add(1).ok_or(LibraryError::Invalid)?;
        match self.claim_gap(sources, handle, page, end, 1)? {
            GapClaim::Done | GapClaim::Wait { .. } => Ok(false),
            GapClaim::Run {
                start, pages: 1, ..
            } => match self.supply_claimed(sources, handle, owner, start, group, bytes) {
                Ok(_) => Ok(true),
                Err(err) => {
                    self.unclaim(handle, start, 1);
                    Err(err)
                }
            },
            GapClaim::Run { start, pages, .. } => {
                self.unclaim(handle, start, pages);
                Err(LibraryError::Invalid)
            }
        }
    }
}
