//! Ring 0 clean file-page cache data plane.
//!
//! - **Owner:** `vfsd` (`VfsPolicy`) owns namespace lookup, permissions, FAT
//!   extent planning, writes, and invalidation policy. `kernel-compat` owns
//!   this bounded clean frame pool, `remote_id -> file` bindings, pin/copyout,
//!   and failover on DVM or service epoch changes.
//! - **Boundary:** All callers, offsets, lengths, file/volume IDs, and page
//!   generations come from `VfsPolicy`-authenticated `vfsd` or Ring 0 VFS read
//!   paths. No paths or filesystem semantics live here.
//! - **Lifecycle:** Frames grow on demand in 64-frame batches up to a dynamic
//!   ceiling derived from usable physical RAM (8 MiB on tiny guests, 256 MiB at
//!   4 GiB, capped at 512 MiB), and shrink via `reclaim_clean_pages` /
//!   `reclaim_under_pressure` when `memory_pressure` or free-frame watermarks
//!   report low memory. Hash buckets grow dynamically (power of 2, load <= 0.5).
//!   A pinned frame cannot be evicted, reclaimed, or overwritten until its
//!   copyout finishes.
//! - **Concurrency:** One `spin::Mutex<CacheState>`; never held across frame
//!   allocation/free, bucket allocation, `memory_pressure` checks, user
//!   copyin/copyout, DVM checks, or service lease lookups.
//! - **Failure:** Allocation pressure caps growth cleanly and reclaims unpinned
//!   clean pages without touching dirty or pinned pages; stale proof/epoch,
//!   active `inotify` watches, dirty files, or retired generations fail closed
//!   to `Miss` so reads fall back to `vfsd` / `pagerd`.
//! - **Forbidden:** Pathnames or filesystem policy in Ring 0, holding `CACHE`
//!   across frame alloc/free or user copies, and acknowledging unvalidated dirty
//!   routes.
//! - **Evidence:** `formal/contracts.toml`, `formal/vfs-clean-cache-audit.md`,
//!   `formal/ring-proofs.d/vfs_dirty_identity.tsv`, and `vfs_clean_cache::tests`.
//!
//! Submodule map:
//! - `identity` (`vfs_clean_cache_identity.rs`): dirty-identity rebind guard.
//! - `backing`: dynamic capacity/watermark policy and `FrameBacking`.
//! - `state`: `CacheState`, slot/file/tombstone tables, hash index, pin guard.
//! - `pool`: `inotify` barrier, retirement, remote binding, growth, reclaim.
//! - `supply`: `supply_pages` and zero-copy bridge to `library_cache`.
//! - `io`: `try_read_range`, `try_write_range`, `drain_dirty`, `ack_dirty`.

use core::sync::atomic::{AtomicBool, AtomicUsize};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

#[path = "vfs_clean_cache_identity.rs"]
mod identity;
use identity::{DirtyIdentity, dirty_identity_allows_rebind};

mod backing;
mod io;
mod pool;
mod state;
mod supply;
#[cfg(test)]
mod tests;

pub(crate) use backing::{
    FrameBacking, compute_additional_growth_pages, is_under_pressure, max_clean_pages,
    max_clean_pages_for_usable,
};
#[cfg(test)]
use backing::{TEST_MEM_OVERRIDE, bucket_count_for};
pub(crate) use io::{ack_dirty, drain_dirty, try_read_range, try_write_range};
#[cfg(test)]
pub(crate) use pool::bind_remote;
pub(crate) use pool::{
    bind_remote_with_mode, inotify_active, prewarm, reclaim_clean_pages, reclaim_under_pressure,
    retire, set_inotify_active, unbind_remote,
};
use state::CacheState;
#[cfg(test)]
use state::{SlotState, hash_lookup};
pub(crate) use supply::{
    BridgedCleanPage, CLEAN_BRIDGE_MAX_PAGES, CleanBridgeBatch, prepare_clean_bridge_batch,
    restore_unbacked_frames, supply_pages,
};

pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const MIN_CLEAN_PAGES: usize = 2048; // 8 MiB floor for tiny RAM guests.
pub(crate) const DEFAULT_CLEAN_PAGES: usize = 8192; // 32 MiB fallback when usable RAM is unknown/tests.
pub(crate) const HARD_MAX_CLEAN_PAGES: usize = 131_072; // 512 MiB hard ceiling.
pub(crate) const MAX_DIRTY_PAGES: usize = 2048;
const SLAB_ALLOC_PAGES: usize = 64;
const RECLAIM_BATCH: usize = 256;
const INITIAL_BUCKET_COUNT: usize = 1024; // Power of 2; grows dynamically to keep load <= 0.5.
const EMPTY_BUCKET: u32 = u32::MAX;
const NO_SLOT: u32 = u32::MAX;
const PIN_BATCH: usize = 64;
const DRAIN_BATCH: usize = rustos_user_abi::syscall::VFS_CLEAN_CACHE_MAX_DRAIN_PAGES;
const MAX_RETIRED_TOMBSTONES: usize = 1024;

static POOL_AT_CAPACITY: AtomicBool = AtomicBool::new(false);
static CACHED_MAX_CLEAN_PAGES: AtomicUsize = AtomicUsize::new(0);
static INOTIFY_WATCHES_ACTIVE: AtomicBool = AtomicBool::new(false);
static CACHE: TrackedSpinLock<CacheState, { LockClass::CompatVfsCleanCache as u8 }> =
    TrackedSpinLock::new(CacheState::new());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CleanCacheError {
    Invalid,
    Fault(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheReadOutcome {
    Miss,
    Hit { copied: usize, eof: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CacheWriteOutcome {
    Miss,
    Hit { written: usize },
}

/// Canonical identity for read-only demand-map lookups into Ring 0 clean pages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct CleanFileKey {
    pub volume: u64,
    pub object: u64,
    pub generation: u64,
    pub storage_epoch: u64,
    pub file_len: u64,
}

impl CleanFileKey {
    pub(crate) const fn from_vfs_identity(
        file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    ) -> Option<Self> {
        if !file.is_canonical() || !file.allows_demand_map() || file.volume == 0 {
            return None;
        }
        Some(Self {
            volume: file.volume,
            object: file.object,
            generation: file.generation,
            storage_epoch: file.storage_epoch,
            file_len: file.len,
        })
    }
}
