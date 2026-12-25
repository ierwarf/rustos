//! Lock-free reader protocols over the service-endpoint registry words.
//!
//! Writers (publish, revoke, exit cleanup) are serialized by
//! `SERVICE_ENDPOINT_REGISTRY_MUTATION`; this file holds only the atomic
//! orderings that the lock-free readers depend on, so that the real code is
//! exercised by the ring-proof lane
//! (`formal/ring-proofs.d/compat_service_publication.tsv`).
//!
//! - **Slot protocol.** Publication advances the epoch first, then stores
//!   caps, owner, and the endpoint last (the commit point). Revocation clears
//!   the endpoint first, then owner and caps, and advances the epoch last.
//!   [`PublicationWords::read_stable`] double-reads `epoch`/`endpoint` around
//!   the owner load, so a tuple that spans a revoke/republish is rejected.
//! - **Pair protocol.** [`PublicationSeq`] is a seqlock over *all* slots for
//!   readers that need two services from one publication generation.
use core::sync::atomic::{compiler_fence, fence, AtomicU64, Ordering};

/// The four registry words of one service slot.
#[derive(Clone, Copy)]
pub(in crate::user::syscall::linux) struct PublicationWords<'a> {
    pub(in crate::user::syscall::linux) endpoint: &'a AtomicU64,
    pub(in crate::user::syscall::linux) owner: &'a AtomicU64,
    pub(in crate::user::syscall::linux) caps: &'a AtomicU64,
    pub(in crate::user::syscall::linux) epoch: &'a AtomicU64,
}

/// One stable `(endpoint, owner, epoch)` tuple observed by a lock-free reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::user::syscall::linux) struct RawPublication {
    pub(in crate::user::syscall::linux) endpoint: u64,
    pub(in crate::user::syscall::linux) owner: u64,
    pub(in crate::user::syscall::linux) epoch: u64,
}

impl<'a> PublicationWords<'a> {
    /// Reads one tuple that no publication or revocation overlapped, or
    /// `None` when the slot is empty or `attempts` reads were all disturbed.
    pub(in crate::user::syscall::linux) fn read_stable(&self, attempts: usize) -> Option<RawPublication> {
        for _ in 0..attempts {
            let epoch_before = self.epoch.load(Ordering::Acquire);
            let endpoint_before = self.endpoint.load(Ordering::Acquire);
            if endpoint_before == 0 {
                return None;
            }
            let owner = self.owner.load(Ordering::Acquire);
            let endpoint_after = self.endpoint.load(Ordering::Acquire);
            let epoch_after = self.epoch.load(Ordering::Acquire);
            if endpoint_before == endpoint_after && epoch_before == epoch_after {
                return Some(RawPublication {
                    endpoint: endpoint_before,
                    owner,
                    epoch: epoch_before,
                });
            }
            core::hint::spin_loop();
        }
        None
    }

    /// One unvalidated load of the slot. Only meaningful inside a
    /// [`PublicationSeq`] read section: the caller must `read_validate` the
    /// sequence it sampled before trusting the tuple.
    #[inline]
    pub(in crate::user::syscall::linux) fn load_raw(&self) -> RawPublication {
        // ORDERING: Acquire data loads synchronize with the Release stores of
        // the writer that produced them, so the final sequence re-read cannot
        // still name the pre-mutation generation.
        let endpoint = self.endpoint.load(Ordering::Acquire);
        let owner = self.owner.load(Ordering::Acquire);
        let epoch = self.epoch.load(Ordering::Acquire);
        RawPublication { endpoint, owner, epoch }
    }

    /// Advances the epoch; `None` on exhaustion (zero is never a valid epoch).
    /// Returns `(previous, next)`. Registry lock held by the caller.
    pub(in crate::user::syscall::linux) fn advance_epoch(&self) -> Option<(u64, u64)> {
        let current = self.epoch.load(Ordering::Relaxed);
        let next = current.checked_add(1).filter(|next| *next != 0)?;
        // ORDERING: Release pairs with the Acquire epoch loads of the lock-free
        // readers; the Relaxed read above is safe because the registry lock
        // serializes every writer of this slot.
        self.epoch.store(next, Ordering::Release);
        Some((current, next))
    }

    /// Publishes `(caps, owner, endpoint)`; the endpoint store is the commit
    /// point. `before_commit` runs after the owner store and before the commit.
    pub(in crate::user::syscall::linux) fn commit(&self, caps: u64, owner: u64, endpoint: u64, before_commit: impl FnOnce()) {
        // ORDERING: caps then owner Release stores precede the endpoint commit.
        self.caps.store(caps, Ordering::Release);
        self.owner.store(owner, Ordering::Release);
        before_commit();
        // ORDERING: Release endpoint store is the commit point for the writes above.
        self.endpoint.store(endpoint, Ordering::Release);
    }

    /// Revokes the slot: the endpoint (reader-visible commit point) first,
    /// then owner and caps. The caller advances the epoch afterwards.
    pub(in crate::user::syscall::linux) fn clear(&self) {
        self.endpoint.store(0, Ordering::Release);
        self.owner.store(0, Ordering::Release);
        self.caps.store(0, Ordering::Release);
    }
}

/// Seqlock word: even = idle, odd = a publication mutation is in progress.
pub(in crate::user::syscall::linux) struct PublicationSeq(AtomicU64);

pub(in crate::user::syscall::linux) struct PublicationSeqWriteGuard<'a>(&'a PublicationSeq);

impl PublicationSeq {
    pub(in crate::user::syscall::linux) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// Marks a mutation in progress. The registry lock must be held.
    #[inline]
    pub(in crate::user::syscall::linux) fn begin(&self) -> PublicationSeqWriteGuard<'_> {
        let prev = self.0.load(Ordering::Relaxed);
        self.0.store(prev + 1, Ordering::Release);
        fence(Ordering::Release);
        PublicationSeqWriteGuard(self)
    }

    /// First sample for a lock-free reader; `None` while a mutation is open.
    #[inline]
    pub(in crate::user::syscall::linux) fn read_begin(&self) -> Option<u64> {
        let seq = self.0.load(Ordering::Acquire);
        (seq & 1 == 0).then_some(seq)
    }

    /// Whether no mutation began or ran since `read_begin` returned `seq`.
    #[inline]
    pub(in crate::user::syscall::linux) fn read_validate(&self, seq: u64) -> bool {
        compiler_fence(Ordering::AcqRel);
        self.0.load(Ordering::Acquire) == seq
    }
}

impl Drop for PublicationSeqWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let prev = (self.0).0.load(Ordering::Relaxed);
        (self.0).0.store(prev + 1, Ordering::Release);
    }
}

/// Three `u64` words published as one tuple under a [`PublicationSeq`]: the
/// read-proof fast path (`block_broker_ops::read_proof`) keeps the live
/// `(epoch, generation, serial)` here. One writer at a time (the caller's lock);
/// readers are lock-free and either return a tuple no mutation overlapped or
/// `None`, in which case they fall back to the locked state.
pub(crate) struct SeqTriple {
    seq: PublicationSeq,
    words: [AtomicU64; 3],
}

impl SeqTriple {
    pub(crate) const fn new() -> Self {
        Self {
            seq: PublicationSeq::new(),
            words: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
        }
    }

    /// Runs `mutate` (which updates the locked source of truth) inside one open
    /// sequence window and publishes the tuple it returns before closing it. The
    /// caller holds the lock that serializes writers.
    pub(crate) fn write<R>(&self, mutate: impl FnOnce() -> (R, [u64; 3])) -> R {
        let guard = self.seq.begin();
        let (result, words) = mutate();
        // ORDERING: Release stores inside the odd window; the guard's closing Release store
        // publishes them to a reader whose final sequence read matches its first.
        self.words[0].store(words[0], Ordering::Release);
        self.words[1].store(words[1], Ordering::Release);
        self.words[2].store(words[2], Ordering::Release);
        drop(guard);
        result
    }

    /// One lock-free attempt: the tuple, or `None` while a write is open or when a
    /// write began or ran during the read.
    pub(crate) fn read(&self) -> Option<[u64; 3]> {
        let seq = self.seq.read_begin()?;
        // ORDERING: Acquire data loads keep the validating sequence read after them.
        let words = [
            self.words[0].load(Ordering::Acquire),
            self.words[1].load(Ordering::Acquire),
            self.words[2].load(Ordering::Acquire),
        ];
        self.seq.read_validate(seq).then_some(words)
    }

    /// The third word alone; an advisory pre-filter that is not validated.
    pub(crate) fn peek_last(&self) -> u64 {
        // ORDERING: Acquire pairs with the Release store of the word.
        self.words[2].load(Ordering::Acquire)
    }
}
