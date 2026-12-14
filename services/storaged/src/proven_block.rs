//! Published DVM block readiness proof and its lock-free read side.
//!
//! - **Owner:** The readiness supervisor thread is the only publisher and
//!   revoker; receive threads read and may refresh the stored geometry.
//! - **Boundary:** Geometry comes from the signed DVM aperture through the
//!   injected `live` observation; a generation is trusted only after the
//!   supervisor proved it with a media barrier.
//! - **Lifecycle:** `publish` (geometry, sequence, generation) then `revoke`
//!   (generation, sequence, geometry) on every revoke or successor generation.
//! - **Concurrency:** `ready` and `seq` are Release/Acquire words; the geometry
//!   slot is an `RwLock`. A reader trusts a cached copy only while `ready` is
//!   the cached generation and `seq` did not move around that observation.
//! - **Failure:** A revoked or unproven generation answers `EAGAIN`, never a
//!   stale geometry; a refused observation is the caller's error.
//! - **Forbidden:** Returning geometry whose generation is not the published
//!   one, or a cache proof that survives a revoke.
//! - **Evidence:** `storaged-proven-*` ring proofs and the `main` tests.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Geometry that names the DVM generation it was signed for.
pub(crate) trait Generation: Copy {
    fn generation(&self) -> u64;
}

pub(crate) const fn e2e_generation_matches(proven_generation: u64, live_generation: u64) -> bool {
    proven_generation != 0 && proven_generation == live_generation
}

pub(crate) struct ProvenCell<I> {
    /// Generation proven by the media barrier; zero when unproven or revoked.
    ready: AtomicU64,
    /// Read by every request, written only on a readiness transition: a reader
    /// lock keeps the receive threads from serializing on it.
    info: RwLock<Option<I>>,
    /// Monotonic write sequence: a receive thread reuses its local copy while
    /// it is unchanged, with no RMW on the shared lock cache line.
    seq: AtomicU64,
}

impl<I: Generation> ProvenCell<I> {
    pub(crate) const fn new() -> Self {
        Self {
            ready: AtomicU64::new(0),
            info: RwLock::new(None),
            seq: AtomicU64::new(0),
        }
    }

    /// Supervisor only: geometry first, then the sequence, then the generation.
    pub(crate) fn publish(&self, info: I) {
        let generation = info.generation();
        if let Ok(mut slot) = self.info.write() {
            *slot = Some(info);
        }
        self.seq.fetch_add(1, Ordering::Release);
        self.ready.store(generation, Ordering::Release);
    }

    /// Supervisor only: withdraw the generation before anything else, so no
    /// reader can validate against it once the sequence has moved.
    pub(crate) fn revoke(&self) {
        self.ready.store(0, Ordering::Release);
        self.seq.fetch_add(1, Ordering::Release);
        if let Ok(mut slot) = self.info.write() {
            *slot = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn ready_generation(&self) -> u64 {
        self.ready.load(Ordering::Acquire)
    }

    /// Sequence a cache-proof validation starts from.
    pub(crate) fn proof_sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Whether a proof begun at `seq` for `generation` still names the
    /// published, unrevoked generation.
    pub(crate) fn proof_holds(&self, seq: u64, generation: u64) -> bool {
        seq != 0
            && self.ready.load(Ordering::Acquire) == generation
            && self.seq.load(Ordering::Acquire) == seq
    }

    /// Geometry of the proven generation, rebound to the live observation.
    pub(crate) fn current(&self, live: impl FnOnce() -> Result<I, i32>) -> Result<I, i32> {
        let proven = self.ready.load(Ordering::Acquire);
        if proven != 0 {
            if let Ok(slot) = self.info.read() {
                if let Some(info) = *slot {
                    if info.generation() == proven {
                        return Ok(info);
                    }
                }
            }
        }
        // The observation can be older than a revoke and same-generation
        // reproof that finishes before it is stored. Remember the sequence it
        // began under and store it only if nothing was published since.
        let observed_at = self.seq.load(Ordering::Acquire);
        let info = live()?;
        if !e2e_generation_matches(self.ready.load(Ordering::Acquire), info.generation()) {
            return Err(libc::EAGAIN);
        }
        if let Ok(mut slot) = self.info.write() {
            if self.unchanged_since(observed_at, info.generation()) {
                *slot = Some(info);
                self.seq.fetch_add(1, Ordering::Release);
            }
        }
        Ok(info)
    }

    /// No publish, revoke or refresh happened since `tag` was read, and
    /// `generation` is the proven one.
    fn cache_tag_holds(&self, tag: u64, generation: u64) -> bool {
        self.seq.load(Ordering::Acquire) == tag && self.ready.load(Ordering::Acquire) == generation
    }

    /// Nothing was published or revoked since `observed_at`, and `generation`
    /// is still the proven one. Checked under the geometry write lock.
    fn unchanged_since(&self, observed_at: u64, generation: u64) -> bool {
        self.seq.load(Ordering::Acquire) == observed_at
            && self.ready.load(Ordering::Acquire) == generation
    }

    /// Lock-free read side for the receive threads: validates both the
    /// published readiness generation and the monotonic write sequence so hot
    /// bulk reads never bounce the shared lock cache line.
    pub(crate) fn cached(
        &self,
        cache: &mut Option<(u64, I)>,
        live: impl FnOnce() -> Result<I, i32>,
    ) -> Result<I, i32> {
        let seq1 = self.seq.load(Ordering::Acquire);
        let proven = self.ready.load(Ordering::Acquire);
        let seq2 = self.seq.load(Ordering::Acquire);
        if proven != 0 && seq1 == seq2 {
            if let Some((cached_seq, info)) = *cache {
                if cached_seq == seq1 && info.generation() == proven {
                    return Ok(info);
                }
            }
        }
        let info = self.current(live)?;
        // Tag the copy with the sequence read before the observation: a
        // sequence read afterwards could already name a reproof the
        // observation predates, and would then vouch for stale geometry.
        if self.cache_tag_holds(seq1, info.generation()) {
            *cache = Some((seq1, info));
        } else {
            *cache = None;
        }
        Ok(info)
    }
}
