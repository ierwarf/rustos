//! Lease custody of DVM-owned GPU pool pages mapped into applications.
//!
//! - **Owner:** `kernel-ps` mechanism; the DVM driver domain owns the GPU
//!   memory and Ring0 only decides whether its report may be mapped.
//! - **Model:** the pool is a fixed physical window (a host file seen through
//!   virtio-pmem). The DVM pins pages of a buffer object and reports them as
//!   extents; [`GpuPool::claim`] validates the report, claims every page
//!   exclusively and returns a *lease*. An application mapping is admitted
//!   against a lease and is represented by a [`PoolMappingHold`].
//! - **Release rule:** a lease ends only when its mapping count is zero. Every
//!   hold must therefore be dropped after PTE removal and the synchronous TLB
//!   shootdown (the post-unmap callback, or retirement of the whole process
//!   state). Only then does [`GpuPool::take_reclaimable`] hand the share back
//!   to the DVM (`BO_UNSHARE`) and free its page claims.
//! - **Forced revoke:** a provider generation change marks every older lease
//!   revoked (no new mappings) and exposes its live holders so the compat
//!   executor can unmap them. [`GpuPool::try_finish_barrier`] succeeds only
//!   when none of those leases remains; the caller then publishes
//!   `WINDOW_QUIESCENT`, the DVM's licence to share again.
//! - **Locking:** [`pool`] is a leaf lock. It is never held while taking a
//!   process-state, scheduler or channel lock; [`PoolMappingHold::drop`] is
//!   lock-free and runs under process-state locks.
//! - **Not here:** no sleeping, no IPC, no page-table work.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use driver_domain_protocol::{
    validate_extent_bytes, GpuPoolExtent, GpuPoolExtentError, GpuPoolWindow,
    DVM_GPU_POOL_CACHE_WB, DVM_GPU_POOL_CACHE_WC, DVM_GPU_POOL_EXTENT_BYTES,
    DVM_GPU_POOL_PAGE_BYTES,
};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinGuard, TrackedSpinLock};

const REVOKED: usize = 1 << (usize::BITS - 1);
const MAP_COUNT: usize = REVOKED - 1;
/// Live mapping holders one lease may have (processes times mappings).
pub const MAX_HOLDERS_PER_LEASE: usize = 64;
/// Concurrent leases (one per shared buffer object).
pub const MAX_LEASES: usize = 4096;

pub type LeaseId = u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PoolError {
    /// No verified window is installed.
    NoWindow,
    /// The window geometry changed while leases exist, or is malformed.
    WindowChanged,
    /// The provider generation is not the admitted one or the barrier for it
    /// has not completed.
    NotQuiescent,
    Extents(GpuPoolExtentError),
    /// A reported page is already claimed, or the share id is already live.
    Overlap,
    /// Unknown or mismatched CPU cache attribute (must be WB or WC).
    CacheMismatch,
    Exhausted,
    /// Unknown lease.
    Stale,
    /// The lease is revoked; no new mapping may be admitted.
    Revoked,
    /// Offset/length are not page aligned or leave the buffer.
    Range,
    Holders,
}

/// Process identity a mapping was installed under, for forced revoke.
#[derive(Debug)]
struct HolderSlot {
    pid: u64,
    process_generation: u32,
    mm_generation: u32,
    live: AtomicBool,
}

#[derive(Debug)]
struct LeaseCore {
    id: LeaseId,
    /// [`REVOKED`] bit plus the number of admitted mappings.
    state: AtomicUsize,
}

/// One admitted application mapping. Dropping it is the release, so every drop
/// site must run after PTE removal and the synchronous TLB shootdown. A
/// forgotten (leaked) hold keeps the lease and its pages claimed forever,
/// which fails closed.
#[derive(Debug)]
pub struct PoolMappingHold {
    core: Arc<LeaseCore>,
    slot: Arc<HolderSlot>,
}

impl PoolMappingHold {
    pub fn lease(&self) -> LeaseId {
        self.core.id
    }
}

impl Drop for PoolMappingHold {
    fn drop(&mut self) {
        self.slot.live.store(false, Ordering::Release);
        let previous = self.core.state.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous & MAP_COUNT != 0);
    }
}

#[derive(Debug)]
struct Lease {
    core: Arc<LeaseCore>,
    share_id: u64,
    generation: u64,
    bytes: u64,
    cache: u64,
    extents: Vec<GpuPoolExtent>,
    holders: Vec<Arc<HolderSlot>>,
    /// Revoked because its provider generation ended: the DVM no longer holds
    /// the pins in the way `BO_UNSHARE` could undo, so no unshare is sent.
    stale: bool,
}

impl Lease {
    fn revoke(&self) {
        self.core.state.fetch_or(REVOKED, Ordering::AcqRel);
    }

    fn state(&self) -> usize {
        self.core.state.load(Ordering::Acquire)
    }
}

/// A live mapping that must be unmapped for a forced revoke.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HolderTarget {
    pub lease: LeaseId,
    pub pid: u64,
    pub process_generation: u32,
    pub mm_generation: u32,
}

/// A lease that ended. `unshare` tells whether the DVM must be told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reclaimed {
    pub share_id: u64,
    pub generation: u64,
    pub unshare: bool,
}

#[derive(Debug)]
pub struct GpuPool {
    window: Option<GpuPoolWindow>,
    claimed: Vec<u64>,
    claimed_pages: u64,
    /// Provider generation leases are admitted for (`0`: none).
    generation: u64,
    quiescent: bool,
    next_id: LeaseId,
    leases: BTreeMap<LeaseId, Lease>,
    /// Generations the DVM share module must still be told to drop.
    retired_generations: Vec<u64>,
}

impl GpuPool {
    pub const fn new() -> Self {
        Self {
            window: None,
            claimed: Vec::new(),
            claimed_pages: 0,
            generation: 0,
            quiescent: false,
            next_id: 1,
            leases: BTreeMap::new(),
            retired_generations: Vec::new(),
        }
    }

    pub fn window(&self) -> Option<GpuPoolWindow> {
        self.window
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn quiescent_generation(&self) -> Option<u64> {
        (self.quiescent && self.generation != 0).then_some(self.generation)
    }

    pub fn lease_count(&self) -> usize {
        self.leases.len()
    }

    pub fn claimed_pages(&self) -> u64 {
        self.claimed_pages
    }

    /// Adopt the verified window. The caller has already proved that `window`
    /// is the virtio-pmem function range and not allocatable RAM. A different
    /// window replaces the old one only while nothing is claimed.
    pub fn install_window(&mut self, window: GpuPoolWindow) -> Result<(), PoolError> {
        if window.bytes == 0 || window.base % DVM_GPU_POOL_PAGE_BYTES != 0 || window.base.checked_add(window.bytes).is_none() {
            return Err(PoolError::WindowChanged);
        }
        match self.window {
            Some(existing) if existing == window => return Ok(()),
            Some(_) if !self.leases.is_empty() || self.claimed_pages != 0 => return Err(PoolError::WindowChanged),
            _ => {}
        }
        let words = window.pages().div_ceil(64) as usize;
        let mut claimed = Vec::new();
        claimed.try_reserve_exact(words).map_err(|_| PoolError::Exhausted)?;
        claimed.resize(words, 0);
        self.claimed = claimed;
        self.window = Some(window);
        Ok(())
    }

    /// Record the provider generation. A change revokes every older lease and
    /// reopens the barrier; `0` (provider gone) revokes everything. Returns
    /// true when the generation changed.
    pub fn observe_provider(&mut self, active: u64) -> bool {
        if active == self.generation {
            return false;
        }
        for lease in self.leases.values_mut() {
            lease.revoke();
            lease.stale = true;
        }
        if self.generation != 0 && !self.retired_generations.contains(&self.generation) {
            if self.retired_generations.len() >= 8 {
                self.retired_generations.remove(0);
            }
            self.retired_generations.push(self.generation);
        }
        self.generation = active;
        self.quiescent = false;
        true
    }

    /// Live mappings of leases that must disappear before the barrier opens.
    pub fn stale_holders(&mut self) -> Vec<HolderTarget> {
        let mut targets = Vec::new();
        for lease in self.leases.values_mut().filter(|lease| lease.stale) {
            lease.holders.retain(|slot| slot.live.load(Ordering::Acquire));
            for slot in &lease.holders {
                targets.push(HolderTarget {
                    lease: lease.core.id,
                    pid: slot.pid,
                    process_generation: slot.process_generation,
                    mm_generation: slot.mm_generation,
                });
            }
        }
        targets
    }

    /// Open the barrier once no stale lease remains. Returns the generation to
    /// publish in `WINDOW_QUIESCENT`.
    pub fn try_finish_barrier(&mut self) -> Option<u64> {
        if self.quiescent || self.generation == 0 || self.leases.values().any(|lease| lease.stale) {
            return None;
        }
        self.quiescent = true;
        Some(self.generation)
    }

    /// Older generations whose pins the DVM share module should drop. Only
    /// meaningful after the barrier opened; the caller sends one
    /// `POOL_RELEASE_GENERATION` per entry.
    pub fn take_retired_generations(&mut self) -> Vec<u64> {
        if !self.quiescent {
            return Vec::new();
        }
        core::mem::take(&mut self.retired_generations)
    }

    fn page_index_of(window: GpuPoolWindow, extent: &GpuPoolExtent) -> u64 {
        // validate_extent_bytes proved the first page is inside the window.
        extent.pfn - window.base / DVM_GPU_POOL_PAGE_BYTES
    }

    fn set_claim(&mut self, index: u64) -> bool {
        let (word, bit) = ((index / 64) as usize, index % 64);
        let mask = 1u64 << bit;
        if self.claimed[word] & mask != 0 {
            return false;
        }
        self.claimed[word] |= mask;
        self.claimed_pages += 1;
        true
    }

    fn clear_claim(&mut self, index: u64) {
        let (word, bit) = ((index / 64) as usize, index % 64);
        let mask = 1u64 << bit;
        if self.claimed[word] & mask != 0 {
            self.claimed[word] &= !mask;
            self.claimed_pages -= 1;
        }
    }

    fn release_claims(&mut self, window: GpuPoolWindow, extents: &[GpuPoolExtent]) {
        for extent in extents {
            let first = Self::page_index_of(window, extent);
            for index in first..first + extent.pages {
                self.clear_claim(index);
            }
        }
    }

    /// Validate a DVM `BO_SHARE` report and claim its pages with the exact
    /// CPU cache attribute (`WB` or `WC`). `extent_bytes` is the untrusted
    /// response payload. The exclusive `claimed` bitmap guarantees a live
    /// physical page never carries two conflicting memory types simultaneously.
    pub fn claim(
        &mut self,
        generation: u64,
        share_id: u64,
        bytes: u64,
        cache: u64,
        extent_bytes: &[u8],
    ) -> Result<LeaseId, PoolError> {
        let window = self.window.ok_or(PoolError::NoWindow)?;
        if !matches!(cache, DVM_GPU_POOL_CACHE_WB | DVM_GPU_POOL_CACHE_WC) {
            return Err(PoolError::CacheMismatch);
        }
        if generation == 0 || generation != self.generation || !self.quiescent {
            return Err(PoolError::NotQuiescent);
        }
        validate_extent_bytes(window, bytes, extent_bytes).map_err(PoolError::Extents)?;
        if self.leases.len() >= MAX_LEASES {
            return Err(PoolError::Exhausted);
        }
        if share_id == 0
            || self.leases.values().any(|lease| lease.share_id == share_id && lease.generation == generation)
        {
            return Err(PoolError::Overlap);
        }
        let mut extents = Vec::new();
        extents
            .try_reserve_exact(extent_bytes.len() / DVM_GPU_POOL_EXTENT_BYTES)
            .map_err(|_| PoolError::Exhausted)?;
        for record in extent_bytes.chunks_exact(DVM_GPU_POOL_EXTENT_BYTES) {
            // validate_extent_bytes already decoded every record.
            extents.push(GpuPoolExtent::decode(record).ok_or(PoolError::Extents(GpuPoolExtentError::Length))?);
        }
        for (done, extent) in extents.iter().enumerate() {
            let first = Self::page_index_of(window, extent);
            for index in first..first + extent.pages {
                if !self.set_claim(index) {
                    // Roll back exactly what this call set: the extents before
                    // `done` and the prefix of this one.
                    for taken in first..index {
                        self.clear_claim(taken);
                    }
                    let claimed: Vec<GpuPoolExtent> = extents[..done].to_vec();
                    self.release_claims(window, &claimed);
                    return Err(PoolError::Overlap);
                }
            }
        }
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(PoolError::Exhausted)?;
        self.leases.insert(
            id,
            Lease {
                core: Arc::new(LeaseCore { id, state: AtomicUsize::new(0) }),
                share_id,
                generation,
                bytes,
                cache,
                extents,
                holders: Vec::new(),
                stale: false,
            },
        );
        Ok(id)
    }

    pub fn lease_bytes(&self, id: LeaseId) -> Option<u64> {
        self.leases.get(&id).map(|lease| lease.bytes)
    }

    pub fn lease_identity(&self, id: LeaseId) -> Option<(u64, u64)> {
        self.leases.get(&id).map(|lease| (lease.share_id, lease.generation))
    }

    pub fn lease_cache(&self, id: LeaseId) -> Option<u64> {
        self.leases.get(&id).map(|lease| lease.cache)
    }

    /// Admit one application mapping of `[offset, offset + len)` and return
    /// its physical frames. `offset` and `len` must be page multiples.
    pub fn admit_mapping(
        &mut self,
        id: LeaseId,
        offset: u64,
        len: u64,
        pid: u64,
        process_generation: u32,
        mm_generation: u32,
    ) -> Result<(Vec<u64>, PoolMappingHold), PoolError> {
        let lease = self.leases.get_mut(&id).ok_or(PoolError::Stale)?;
        if len == 0
            || offset % DVM_GPU_POOL_PAGE_BYTES != 0
            || len % DVM_GPU_POOL_PAGE_BYTES != 0
            || offset.checked_add(len).is_none_or(|end| end > lease.bytes)
        {
            return Err(PoolError::Range);
        }
        lease.holders.retain(|slot| slot.live.load(Ordering::Acquire));
        if lease.holders.len() >= MAX_HOLDERS_PER_LEASE {
            return Err(PoolError::Holders);
        }
        let mut frames = Vec::new();
        frames.try_reserve_exact((len / DVM_GPU_POOL_PAGE_BYTES) as usize).map_err(|_| PoolError::Exhausted)?;
        let (mut skip, mut want) = (offset / DVM_GPU_POOL_PAGE_BYTES, len / DVM_GPU_POOL_PAGE_BYTES);
        'walk: for extent in &lease.extents {
            for page in 0..extent.pages {
                if skip != 0 {
                    skip -= 1;
                    continue;
                }
                frames.push((extent.pfn + page) * DVM_GPU_POOL_PAGE_BYTES);
                want -= 1;
                if want == 0 {
                    break 'walk;
                }
            }
        }
        if want != 0 {
            return Err(PoolError::Range);
        }
        // Admit last: this CAS is the only step with an effect to undo.
        let mut state = lease.core.state.load(Ordering::Acquire);
        loop {
            if state & REVOKED != 0 {
                return Err(PoolError::Revoked);
            }
            if state & MAP_COUNT == MAP_COUNT - 1 {
                return Err(PoolError::Exhausted);
            }
            match lease.core.state.compare_exchange(state, state + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(current) => state = current,
            }
        }
        let slot = Arc::new(HolderSlot { pid, process_generation, mm_generation, live: AtomicBool::new(true) });
        lease.holders.push(slot.clone());
        Ok((frames, PoolMappingHold { core: lease.core.clone(), slot }))
    }

    /// The application dropped its buffer object. No new mapping is admitted;
    /// existing ones stay valid until they are unmapped.
    pub fn release(&mut self, id: LeaseId) {
        if let Some(lease) = self.leases.get(&id) {
            lease.revoke();
        }
    }

    /// Remove every revoked lease without mappings and free its page claims.
    /// Freeing at this point is safe even though `BO_UNSHARE` is still to be
    /// delivered: the DVM cannot report a page again before it unpinned it.
    pub fn take_reclaimable(&mut self) -> Vec<Reclaimed> {
        let ended: Vec<LeaseId> = self
            .leases
            .iter()
            .filter(|(_, lease)| lease.state() == REVOKED)
            .map(|(id, _)| *id)
            .collect();
        let mut out = Vec::with_capacity(ended.len());
        for id in ended {
            let Some(lease) = self.leases.remove(&id) else { continue };
            if let Some(window) = self.window {
                self.release_claims(window, &lease.extents);
            }
            out.push(Reclaimed { share_id: lease.share_id, generation: lease.generation, unshare: !lease.stale });
        }
        out
    }
}

impl Default for GpuPool {
    fn default() -> Self {
        Self::new()
    }
}

static POOL: TrackedSpinLock<GpuPool, { LockClass::PoolLease as u8 }> =
    TrackedSpinLock::new(GpuPool::new());

/// The process-wide pool. Leaf lock: see the module documentation.
pub fn pool() -> TrackedSpinGuard<'static, GpuPool, { LockClass::PoolLease as u8 }> {
    POOL.lock()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x2_0000_0000;
    const WINDOW: GpuPoolWindow = GpuPoolWindow { base: BASE, bytes: 8 * 1024 * 1024 };

    fn pfn(page: u64) -> u64 {
        BASE / DVM_GPU_POOL_PAGE_BYTES + page
    }

    fn list(extents: &[(u64, u64)]) -> Vec<u8> {
        extents
            .iter()
            .flat_map(|(first, pages)| GpuPoolExtent { pfn: pfn(*first), pages: *pages }.encode())
            .collect()
    }

    fn ready_pool() -> GpuPool {
        let mut pool = GpuPool::new();
        pool.install_window(WINDOW).unwrap();
        pool.observe_provider(7);
        assert_eq!(pool.try_finish_barrier(), Some(7));
        pool
    }

    fn claim(pool: &mut GpuPool, share: u64, extents: &[(u64, u64)]) -> Result<LeaseId, PoolError> {
        let pages: u64 = extents.iter().map(|(_, pages)| pages).sum();
        pool.claim(7, share, pages * DVM_GPU_POOL_PAGE_BYTES, DVM_GPU_POOL_CACHE_WB, &list(extents))
    }

    #[test]
    fn claims_are_refused_before_the_barrier_and_for_other_generations() {
        let mut pool = GpuPool::new();
        pool.install_window(WINDOW).unwrap();
        assert_eq!(pool.claim(7, 1, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])), Err(PoolError::NotQuiescent));
        pool.observe_provider(7);
        assert_eq!(pool.claim(7, 1, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])), Err(PoolError::NotQuiescent));
        assert_eq!(pool.try_finish_barrier(), Some(7));
        assert_eq!(pool.claim(8, 1, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])), Err(PoolError::NotQuiescent));
        assert!(pool.claim(7, 1, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])).is_ok());
        assert_eq!(pool.claim(7, 2, 4096, 99, &list(&[(1, 1)])), Err(PoolError::CacheMismatch));
        let wc_lease = pool.claim(7, 3, 4096, DVM_GPU_POOL_CACHE_WC, &list(&[(2, 1)])).unwrap();
        assert_eq!(pool.lease_cache(wc_lease), Some(DVM_GPU_POOL_CACHE_WC));
        // Same physical page cannot be double-claimed with a conflicting cache type.
        assert_eq!(pool.claim(7, 4, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(2, 1)])), Err(PoolError::Overlap));
    }

    #[test]
    fn a_page_belongs_to_one_live_lease() {
        let mut pool = ready_pool();
        let first = claim(&mut pool, 1, &[(10, 4)]).unwrap();
        assert_eq!(claim(&mut pool, 2, &[(12, 4)]), Err(PoolError::Overlap));
        // The refused claim must not leak partial bits.
        assert_eq!(pool.claimed_pages(), 4);
        assert!(claim(&mut pool, 2, &[(14, 2)]).is_ok());
        pool.release(first);
        let reclaimed = pool.take_reclaimable();
        assert_eq!(reclaimed.len(), 1);
        assert!(claim(&mut pool, 3, &[(10, 4)]).is_ok());
    }

    #[test]
    fn duplicate_page_inside_one_report_is_refused_and_rolled_back() {
        let mut pool = ready_pool();
        assert_eq!(claim(&mut pool, 1, &[(5, 2), (6, 2)]), Err(PoolError::Overlap));
        assert_eq!(pool.claimed_pages(), 0);
        assert_eq!(pool.lease_count(), 0);
    }

    #[test]
    fn duplicate_share_id_is_refused() {
        let mut pool = ready_pool();
        claim(&mut pool, 9, &[(0, 1)]).unwrap();
        assert_eq!(claim(&mut pool, 9, &[(1, 1)]), Err(PoolError::Overlap));
        assert_eq!(claim(&mut pool, 0, &[(1, 1)]), Err(PoolError::Overlap));
    }

    #[test]
    fn forged_extents_are_refused_without_a_claim() {
        let mut pool = ready_pool();
        let past_end = GpuPoolExtent { pfn: pfn(WINDOW.pages()), pages: 1 }.encode();
        assert!(matches!(pool.claim(7, 1, 4096, DVM_GPU_POOL_CACHE_WB, &past_end), Err(PoolError::Extents(GpuPoolExtentError::OutOfWindow))));
        assert!(matches!(
            pool.claim(7, 1, 8192, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])),
            Err(PoolError::Extents(GpuPoolExtentError::SizeMismatch))
        ));
        assert_eq!(pool.claimed_pages(), 0);
    }

    #[test]
    fn mapping_frames_follow_extent_order_and_offset() {
        let mut pool = ready_pool();
        let lease = claim(&mut pool, 1, &[(100, 2), (20, 3)]).unwrap();
        let (frames, hold) = pool.admit_mapping(lease, 4096, 3 * 4096, 1, 1, 1).unwrap();
        let page = |index: u64| BASE + index * 4096;
        assert_eq!(frames, [page(101), page(20), page(21)]);
        assert_eq!(pool.admit_mapping(lease, 4 * 4096, 2 * 4096, 1, 1, 1).map(|_| ()), Err(PoolError::Range));
        assert_eq!(pool.admit_mapping(lease, 1, 4096, 1, 1, 1).map(|_| ()), Err(PoolError::Range));
        drop(hold);
    }

    #[test]
    fn lease_survives_release_until_the_last_hold_drops() {
        let mut pool = ready_pool();
        let lease = claim(&mut pool, 1, &[(0, 2)]).unwrap();
        let (_, hold) = pool.admit_mapping(lease, 0, 8192, 4, 1, 1).unwrap();
        pool.release(lease);
        assert_eq!(pool.admit_mapping(lease, 0, 4096, 4, 1, 1).map(|_| ()), Err(PoolError::Revoked));
        assert!(pool.take_reclaimable().is_empty());
        assert_eq!(pool.claimed_pages(), 2);
        drop(hold);
        assert_eq!(
            pool.take_reclaimable(),
            [Reclaimed { share_id: 1, generation: 7, unshare: true }]
        );
        assert_eq!(pool.claimed_pages(), 0);
    }

    #[test]
    fn generation_change_revokes_and_gates_the_barrier_on_live_holds() {
        let mut pool = ready_pool();
        let lease = claim(&mut pool, 1, &[(0, 2)]).unwrap();
        let (_, hold) = pool.admit_mapping(lease, 0, 8192, 11, 3, 5).unwrap();
        assert!(pool.observe_provider(8));
        assert_eq!(pool.quiescent_generation(), None);
        assert_eq!(pool.claim(8, 2, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(4, 1)])), Err(PoolError::NotQuiescent));
        assert_eq!(
            pool.stale_holders(),
            [HolderTarget { lease, pid: 11, process_generation: 3, mm_generation: 5 }]
        );
        assert_eq!(pool.admit_mapping(lease, 0, 4096, 11, 3, 5).map(|_| ()), Err(PoolError::Revoked));
        assert_eq!(pool.try_finish_barrier(), None);
        drop(hold);
        assert_eq!(pool.try_finish_barrier(), None, "the stale lease is still owned until reaped");
        assert_eq!(
            pool.take_reclaimable(),
            [Reclaimed { share_id: 1, generation: 7, unshare: false }]
        );
        assert_eq!(pool.try_finish_barrier(), Some(8));
        assert_eq!(pool.take_retired_generations(), [7]);
        assert!(pool.stale_holders().is_empty());
        // The old pages are claimable again, but only for the new generation.
        assert_eq!(pool.claim(7, 3, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])), Err(PoolError::NotQuiescent));
        assert!(pool.claim(8, 3, 4096, DVM_GPU_POOL_CACHE_WB, &list(&[(0, 1)])).is_ok());
    }

    #[test]
    fn provider_loss_revokes_everything_and_never_reports_quiescent() {
        let mut pool = ready_pool();
        let lease = claim(&mut pool, 1, &[(0, 1)]).unwrap();
        assert!(pool.observe_provider(0));
        assert_eq!(pool.try_finish_barrier(), None);
        assert_eq!(pool.take_reclaimable().len(), 1);
        assert_eq!(pool.try_finish_barrier(), None);
        assert_eq!(pool.admit_mapping(lease, 0, 4096, 1, 1, 1).map(|_| ()), Err(PoolError::Stale));
    }

    #[test]
    fn holder_registry_is_bounded_and_prunes_dead_holds() {
        let mut pool = ready_pool();
        let lease = claim(&mut pool, 1, &[(0, 1)]).unwrap();
        let mut holds = Vec::new();
        for _ in 0..MAX_HOLDERS_PER_LEASE {
            holds.push(pool.admit_mapping(lease, 0, 4096, 1, 1, 1).unwrap().1);
        }
        assert_eq!(pool.admit_mapping(lease, 0, 4096, 1, 1, 1).map(|_| ()), Err(PoolError::Holders));
        holds.pop();
        assert!(pool.admit_mapping(lease, 0, 4096, 1, 1, 1).is_ok());
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next() % bound
        }
    }

    /// Whole-state invariants that must hold between any two operations.
    fn check_invariants(pool: &GpuPool, holds: &[(LeaseId, PoolMappingHold)]) {
        let window = pool.window.unwrap();
        let mut union = alloc::vec![0u64; pool.claimed.len()];
        let mut pages = 0u64;
        for lease in pool.leases.values() {
            for extent in &lease.extents {
                let first = GpuPool::page_index_of(window, extent);
                for index in first..first + extent.pages {
                    let (word, mask) = ((index / 64) as usize, 1u64 << (index % 64));
                    assert_eq!(union[word] & mask, 0, "page {index} is in two live leases");
                    union[word] |= mask;
                    pages += 1;
                }
            }
            let live = holds.iter().filter(|(id, _)| *id == lease.core.id).count();
            assert_eq!(lease.state() & MAP_COUNT, live, "mapping count drifted from the live holds");
        }
        assert_eq!(union, pool.claimed, "claimed bitmap differs from the pages of the live leases");
        assert_eq!(pool.claimed_pages, pages);
        assert_eq!(pool.claimed.iter().map(|word| u64::from(word.count_ones())).sum::<u64>(), pages);
        if pool.quiescent {
            assert_ne!(pool.generation, 0);
            assert!(pool.leases.values().all(|lease| !lease.stale), "quiescent with a stale lease");
        }
    }

    #[test]
    fn random_operation_sequences_keep_the_pool_consistent() {
        for seed in 1..=24u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let mut pool = GpuPool::new();
            pool.install_window(WINDOW).unwrap();
            let mut holds: Vec<(LeaseId, PoolMappingHold)> = Vec::new();
            let mut generation = 0u64;
            let (mut claims, mut mappings, mut forced, mut reclaimed) = (0u32, 0u32, 0u32, 0u32);
            for _ in 0..4000 {
                match rng.below(16) {
                    0..=3 => {
                        let mut bytes = Vec::new();
                        let mut total = 0;
                        for _ in 0..=rng.below(3) {
                            let (first, pages) = (rng.below(48), 1 + rng.below(5));
                            bytes.extend(GpuPoolExtent { pfn: pfn(first), pages }.encode());
                            total += pages;
                        }
                        let claim_generation = if rng.below(8) == 0 { generation + 1 } else { generation };
                        let admitted = claim_generation == pool.generation && pool.quiescent;
                        let before = pool.claimed_pages;
                        match pool.claim(claim_generation, 1 + rng.below(40), total * 4096, DVM_GPU_POOL_CACHE_WB, &bytes) {
                            Ok(_) => {
                                assert!(admitted, "claim admitted outside the quiescent generation");
                                claims += 1;
                            }
                            Err(_) => assert_eq!(pool.claimed_pages, before, "refused claim leaked pages"),
                        }
                    }
                    4..=8 => {
                        let live: Vec<LeaseId> = pool.leases.keys().copied().collect();
                        let id = if live.is_empty() || rng.below(16) == 0 {
                            1 + rng.below(pool.next_id + 1)
                        } else {
                            live[rng.below(live.len() as u64) as usize]
                        };
                        let (offset, len) = (rng.below(4) * 4096, (1 + rng.below(4)) * 4096);
                        let revoked = pool.leases.get(&id).map(|lease| lease.state() & REVOKED != 0);
                        match pool.admit_mapping(id, offset, len, rng.below(4), 1, 1) {
                            Ok((frames, hold)) => {
                                assert_eq!(revoked, Some(false), "mapping admitted on a revoked or unknown lease");
                                assert_eq!(frames.len() as u64 * 4096, len);
                                holds.push((id, hold));
                                mappings += 1;
                            }
                            Err(_) => {}
                        }
                    }
                    9 | 10 => {
                        if !holds.is_empty() {
                            let at = rng.below(holds.len() as u64) as usize;
                            drop(holds.swap_remove(at));
                        }
                    }
                    11 => {
                        let ids: Vec<LeaseId> = pool.leases.keys().copied().collect();
                        if !ids.is_empty() {
                            pool.release(ids[rng.below(ids.len() as u64) as usize]);
                        }
                    }
                    12 => {
                        generation = match rng.below(12) {
                            0 | 1 => generation + 1,
                            2 => 0,
                            _ => generation,
                        };
                        pool.observe_provider(generation);
                    }
                    13 => {
                        // Forced revoke: every live hold of a stale lease must be
                        // reported, and the compat side then drops them.
                        let targets = pool.stale_holders();
                        forced += targets.len() as u32;
                        for lease in pool.leases.values().filter(|lease| lease.stale) {
                            let live = holds.iter().filter(|(id, _)| *id == lease.core.id).count();
                            let reported = targets.iter().filter(|target| target.lease == lease.core.id).count();
                            assert_eq!(live, reported, "stale lease holder not reported for unmap");
                        }
                        if rng.below(2) == 0 {
                            let stale: Vec<LeaseId> = targets.iter().map(|target| target.lease).collect();
                            holds.retain(|(id, _)| !stale.contains(id));
                        }
                    }
                    14 => {
                        reclaimed += pool.take_reclaimable().len() as u32;
                        assert!(pool.leases.values().all(|lease| lease.state() != REVOKED), "reclaimable lease kept");
                    }
                    _ => {
                        let _ = pool.try_finish_barrier();
                        let _ = pool.take_retired_generations();
                    }
                }
                check_invariants(&pool, &holds);
            }
            assert!(claims > 20 && mappings > 20 && forced > 0 && reclaimed > 20, "seed {seed} did not reach the interesting states: {claims} {mappings} {forced} {reclaimed}");
        }
    }

    #[test]
    fn window_cannot_change_while_pages_are_claimed() {
        let mut pool = ready_pool();
        claim(&mut pool, 1, &[(0, 1)]).unwrap();
        assert_eq!(
            pool.install_window(GpuPoolWindow { base: BASE, bytes: WINDOW.bytes * 2 }),
            Err(PoolError::WindowChanged)
        );
        assert_eq!(pool.install_window(WINDOW), Ok(()));
    }
}
