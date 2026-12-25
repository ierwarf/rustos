//! Owner: compat records shared immutable-file objects that `pagerd` supplies.
//! Boundary: pagerd names an identity and supplies bytes; vfsd attests which
//! open description is that file. Neither a path nor a basename is authority.
//! Lifecycle: create -> supply every page exactly once -> seal -> serve ->
//! retire. A retired or never-sealed object serves nothing; a guest binding to
//! it fails closed and falls back to the eager copy path.
//! Concurrency: one registry lock, never held across VFS IPC, a process-state
//! lock or any user copy. Page pins are atomic frame-source references.
//! Failure: a pagerd lease change withdraws every frame source, so pinning a
//! page fails and the whole mapping falls back; there is no partial serve.
//! Forbidden: cache policy (what to warm, what to evict), file I/O, paths.
//!
//! Two object kinds share the slot table and the frame-source namespace:
//! *warm* objects are built whole by pagerd (create, supply every page, seal);
//! *demand* objects are created by the MM broker for one exact vfsd-attested
//! immutable file and hold only the pages some mapping has needed so far. A page
//! of a demand object is first *claimed* (so concurrent mappers never read the
//! same range twice), then supplied exactly once. A demand object serves a
//! mapping only when every page of the range is resident; the broker fills the
//! gaps before it pins. Demand residency is bounded and evicted least recently
//! used first; eviction only withdraws the cache's own reference, so mapped
//! leaves keep their frames until their own release.
//! Evidence: the registry model tests below and the mm-broker alias tests.
//!
//! Submodule map:
//! - `registry`: `Object`, `Tokens`, `ObjectView`, handle encoding, and warm/pin
//!   operations on `Registry`.
//! - `demand`: `GapClaim` and demand-object creation, eviction, fault lookup,
//!   gap claiming, and clean-cache bridge supply on `Registry`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use kernel_mm::api::frame_source::{FrameSourceError, FrameSourceKey, FrameSourceOwner};
use rustos_user_abi::syscall::{LIBRARY_OBJECT_BACKING_NAMESPACE, VfsFileIdentityWire};

mod demand;
mod registry;
#[cfg(test)]
mod tests;

pub(crate) use demand::GapClaim;
#[cfg(test)]
use registry::page_key;
pub(crate) use registry::{ObjectView, Registry, handle_slot};

const PAGE: u64 = 4096;
const SLOT_BITS: u32 = 16;
const SLOT_MASK: u64 = (1 << SLOT_BITS) - 1;
/// Pages that may be reserved by live objects at once. Leaves room for the
/// frame-source table to also serve other suppliers.
pub(crate) const MAX_RESERVED_PAGES: u64 = 12_288;
/// A demand page reserved by one filler and not yet supplied. Never a valid
/// frame-source token (tokens are `generation << index_bits | index + 1`).
const CLAIMED: u64 = u64::MAX;
const CHUNK_PAGES: u64 = 512;
const CHUNK_BYTES: u64 = CHUNK_PAGES * core::mem::size_of::<u64>() as u64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LibraryError {
    Invalid,
    Exists,
    NoSlots,
    Budget,
    Stale,
    Authority,
    Incomplete,
    Sealed,
    Source(FrameSourceError),
}

/// The frame-source operations the registry needs. The kernel implementation
/// forwards to `kernel_mm`; tests substitute a model.
pub(crate) trait PageSources {
    type Pin;
    fn supply(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        group: usize,
        bytes: &[u8],
    ) -> Result<u64, FrameSourceError>;
    fn supply_owned(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        group: usize,
        frame_phys: u64,
    ) -> Result<u64, FrameSourceError>;
    fn pin(
        &self,
        token: u64,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
    ) -> Result<Self::Pin, FrameSourceError>;
    fn retire(&self, token: u64, owner: FrameSourceOwner);
}

/// What the MM broker's bind learned about one descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BindDecision {
    Bound(u64),
    NotEligible { registry_epoch: u64 },
}

/// Pure decision core of the bind: which registry object, if any, a vfsd
/// attestation selects. Every identity field and demand-mapping eligibility
/// must agree, and the length vfsd attested must be the length the guest sees.
pub(crate) fn decide_bind(
    registry: &Registry,
    file: &VfsFileIdentityWire,
    guest_len: u64,
) -> BindDecision {
    let registry_epoch = registry.epoch();
    if !file.is_canonical() || !file.allows_demand_map() || file.len != guest_len {
        return BindDecision::NotEligible { registry_epoch };
    }
    match registry.find(file) {
        Some(view) if view.len == guest_len => BindDecision::Bound(view.handle),
        _ => BindDecision::NotEligible { registry_epoch },
    }
}

pub(crate) static REGISTRY: nucleus_core::util::lockdep::TrackedSpinLock<
    Registry,
    { nucleus_core::util::lockdep::LockClass::CompatLibraryCache as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(Registry::new());

/// Guest mappings served by aliasing a sealed object, and the pages they hold.
/// Monotonic diagnostics only; no decision reads them.
static ALIAS_MAPS: AtomicU64 = AtomicU64::new(0);
static ALIAS_PAGES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn note_alias_map(pages: u64) {
    // ORDERING: independent statistics; nothing synchronizes through them.
    ALIAS_MAPS.fetch_add(1, Ordering::Relaxed);
    ALIAS_PAGES.fetch_add(pages, Ordering::Relaxed);
}

/// Why a bound or candidate mapping was not served from the cache. Each
/// distinct reason is reported once per boot (a milestone), so a cache that
/// never hits names its cause without a per-mmap log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Decline {
    /// Registry holds no sealed object, so no attestation was attempted.
    NothingSealed = 0,
    /// vfsd could not attest the descriptor (detail: errno).
    AttestFailed = 1,
    /// vfsd attested a file that matches no sealed object (detail: length).
    NoMatchingObject = 2,
    /// The descriptor carries no usable binding at map time.
    Unbound = 3,
    /// The range reaches past the object's pages.
    OutOfRange = 4,
    /// A page could not be pinned (detail: frame-source error ordinal).
    PinFailed = 5,
    /// The VMA could not be published as a pager VMA (detail: 0 transport, 1 capacity, 2 overlap).
    AdmissionUnavailable = 6,
    /// A demand object could not be created or filled (detail: stage << 32 | code).
    DemandUnavailable = 7,
}

static DECLINES_REPORTED: AtomicU32 = AtomicU32::new(0);
const DECLINE_KINDS: usize = 8;
static DECLINE_COUNT: [AtomicU64; DECLINE_KINDS] = [const { AtomicU64::new(0) }; DECLINE_KINDS];
static DECLINE_LAST_DETAIL: [AtomicU64; DECLINE_KINDS] =
    [const { AtomicU64::new(0) }; DECLINE_KINDS];

/// Per-reason `(count, last detail)` since boot, for the probe diagnostic.
pub(crate) fn decline_counters() -> ([u64; DECLINE_KINDS], [u64; DECLINE_KINDS]) {
    let mut counts = [0; DECLINE_KINDS];
    let mut details = [0; DECLINE_KINDS];
    for index in 0..DECLINE_KINDS {
        counts[index] = DECLINE_COUNT[index].load(Ordering::Relaxed);
        details[index] = DECLINE_LAST_DETAIL[index].load(Ordering::Relaxed);
    }
    (counts, details)
}

pub(crate) fn note_decline(reason: Decline, detail: u64) {
    // ORDERING: statistics only; the detail is the latest writer's.
    DECLINE_COUNT[reason as usize].fetch_add(1, Ordering::Relaxed);
    DECLINE_LAST_DETAIL[reason as usize].store(detail, Ordering::Relaxed);
    let bit = 1_u32 << reason as u8;
    // ORDERING: elects exactly one reporter per reason; nothing else rides on it.
    if DECLINES_REPORTED.fetch_or(bit, Ordering::Relaxed) & bit == 0 {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "library-alias-declined",
            reason as u64,
            detail,
        );
    }
}

/// `(alias maps, alias pages)` served since boot.
pub(crate) fn alias_counters() -> (u64, u64) {
    (
        ALIAS_MAPS.load(Ordering::Relaxed),
        ALIAS_PAGES.load(Ordering::Relaxed),
    )
}

/// Frame-source operations against the real kernel table.
pub(crate) struct KernelSources;
impl PageSources for KernelSources {
    type Pin = kernel_mm::api::frame_source::FrameSourcePin;
    fn supply(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        group: usize,
        bytes: &[u8],
    ) -> Result<u64, FrameSourceError> {
        kernel_mm::api::frame_source::supply_frame_source(
            owner,
            key,
            u64::from(rustos_user_abi::pager::VM_PROT_READ | rustos_user_abi::pager::VM_PROT_EXECUTE),
            group,
            bytes,
        )
    }
    fn supply_owned(
        &self,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
        group: usize,
        frame_phys: u64,
    ) -> Result<u64, FrameSourceError> {
        kernel_mm::api::frame_source::supply_frame_source_owned(
            owner,
            key,
            u64::from(rustos_user_abi::pager::VM_PROT_READ | rustos_user_abi::pager::VM_PROT_EXECUTE),
            group,
            frame_phys,
        )
    }
    fn pin(
        &self,
        token: u64,
        owner: FrameSourceOwner,
        key: FrameSourceKey,
    ) -> Result<Self::Pin, FrameSourceError> {
        kernel_mm::api::frame_source::pin_frame_source(
            token,
            owner,
            key,
            u64::from(rustos_user_abi::pager::VM_PROT_READ),
        )
    }
    fn retire(&self, token: u64, owner: FrameSourceOwner) {
        let _ = kernel_mm::api::frame_source::retire_frame_source(token, owner);
    }
}
