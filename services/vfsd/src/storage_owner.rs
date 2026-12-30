//! The mount-generation namespace/cache table and per-mount I/O coordination.
//!
//! - **Owner:** this module owns the mount table and every cache derived from
//!   mounted volumes. `VfsState` owns namespace, descriptor, and checkpoint
//!   state and never holds storage. Each `MountEntry` owns its own `Send + Sync`
//!   `Arc<dyn FsVolume>` (which carries its own internal per-volume `ParkMutex`).
//! - **Boundary:** the endpoint receive owner, `lookup_lane`, `read_lane`,
//!   `library_read`, `fsync_lane`, `bulk_read_worker`, `snapshot_worker`, and
//!   `volume_watch` are threads of one address space; they access the shared
//!   mount/cache tables through [`lock_vfs_storage`] and execute blocking media
//!   I/O on per-mount `Arc<dyn FsVolume>` handles outside [`VFS_STORAGE`].
//! - **Lock order (Phase 4 per-mount decoupling):**
//!   1. `DRAIN_GATE` (outermost dirty-writeback serializer)
//!   2. Either `VFS_STORAGE` (short in-memory mount table & cache operations)
//!      **or** a per-mount `FsVolume` / `ReadMapSupport` lock (`storaged` IPC).
//!   A thread holding a per-mount `FsVolume` lock MUST NEVER acquire
//!   `VFS_STORAGE` or `DRAIN_GATE`, and blocking media I/O (`metadata`,
//!   `readlink`, `read_dir`, `statfs`, `open_prepare`, `write_at`, `truncate`,
//!   `mkdir`, `symlink`, `chmod`, `mknod`, `flush`, mapped reads) releases
//!   `VFS_STORAGE` first and rechecks `(mount_generation, cache_generation)` on
//!   commit.
//! - **Lifecycle:** a snapshot is planned while storage is held, read in
//!   bounded chunks while it is not, and committed under a fresh acquisition.
//! - **Concurrency:** no holder ever retains `VFS_STORAGE` across a bulk read
//!   or decoupled media call. Waiters park on a futex word and releases wake
//!   one waiter; this service must not use yield or a timed poll as a progress
//!   mechanism.
//! - **Failure:** a short or over-long chunk read fails the snapshot rather
//!   than sealing a partial image.
//! - **Forbidden:** no second `FatVolume` over the same device, no `VFS_STORAGE`
//!   held across a bulk read or decoupled media IPC, and no re-entrant
//!   acquisition.
//! - **Evidence:** `vfs-open-description` and the vfsd recovery scenarios.

use super::*;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use sha2::{Digest, Sha256};
use storage_core::file_io::{FileIdentity, ReadAt, TransferControl, TransferError, TransferFailure};
use vfsd::snapshot_pipeline::{PipelineControl, WindowDigest};

static NEXT_EXECUTABLE_SNAPSHOT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Mint one nonzero, never-reused-in-process snapshot transaction identity.
/// Exhaustion fails closed rather than wrapping and making an old evidence
/// record ambiguous with a new seal.
pub(crate) fn next_executable_snapshot_request_id() -> Result<u64, i32> {
    loop {
        let current = NEXT_EXECUTABLE_SNAPSHOT_REQUEST_ID.load(Ordering::Acquire);
        if current == 0 || current == u64::MAX {
            return Err(EOVERFLOW);
        }
        if NEXT_EXECUTABLE_SNAPSHOT_REQUEST_ID
            .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(current);
        }
    }
}

/// Mount-generation storage: the FAT volume and every cache derived from it.
///
/// This is deliberately separate from `VfsState`. The endpoint receive owner
/// owns namespace and descriptor state, while bulk executable-snapshot reads
/// run on a separate worker. Giving each of them its own `VfsState` gave each
/// its own `FatVolume` over the same device and its own caches, so the worker
/// could never hit a warm entry and two independent mutable views of one
/// device existed at once. Storage is therefore a single shared owner, and a
/// namespace-only request never has to wait behind a bulk read.
pub(crate) use vfsd::lru::LruIndex;

pub(crate) struct ReadResolveEntry {
    pub(crate) mount_id: u64,
    pub(crate) path: String,
    pub(crate) rel_path: String,
    pub(crate) key: CacheKey,
    pub(crate) parent_key: Option<CacheKey>,
    pub(crate) caps: storage_core::fs::FsCapabilities,
    pub(crate) is_immutable: bool,
    pub(crate) volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    pub(crate) read_map_source: Option<alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>>,
}

/// Exact lease on an already-mounted read-only FAT source. No media lock
/// is acquired when admitting or revalidating this namespace witness.
pub(super) struct ImmutableFatReadLease {
    pub(super) path: String,
    pub(super) key: CacheKey,
    pub(super) mount_id: u64,
    pub(super) mount_generation: u64,
    pub(super) storage_epoch: u64,
    relative_path: String,
    proof: Option<u64>,
    volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    source: alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
}

impl ImmutableFatReadLease {
    pub(super) fn admit(storage: &VfsStorage, path: &str) -> Result<Self, i32> {
        if immutable_detach_path_shadowed(path) {
            return Err(EOPNOTSUPP);
        }
        let resolved = storage.resolve_cold_library_mount(path)?;
        if !resolved.is_immutable || !resolved.caps.read_only || resolved.caps.posix_nodes() {
            return Err(EOPNOTSUPP);
        }
        if storage.dvm_storage_epoch == 0 {
            return Err(EAGAIN);
        }
        let ReadResolveEntry { path, key, mount_id, rel_path, volume, read_map_source, .. } = resolved;
        Ok(Self {
            path, key, mount_id, relative_path: rel_path, volume,
            source: read_map_source.ok_or(EOPNOTSUPP)?,
            mount_generation: storage.mount_generation,
            storage_epoch: storage.dvm_storage_epoch,
            proof: storage.dvm_cache_proof,
        })
    }

    pub(super) fn validate(&self, storage: &VfsStorage) -> Result<(), i32> {
        let mount = storage.mounts.resolve(self.path.as_str()).map(|(mount, _)| mount);
        storage.validate_detached_read_source(
            mount, self.mount_id, self.mount_generation, self.storage_epoch, &self.source,
        )?;
        if storage.dvm_cache_proof != self.proof {
            return Err(EAGAIN);
        }
        Ok(())
    }

    pub(super) fn source(&self) -> &dyn vfsd::mount_table::ReadMapSupport {
        &*self.source
    }

    pub(super) fn prepare_map(
        &self, max_bytes: u64, require_nonempty: bool,
    ) -> Result<alloc::sync::Arc<storage_core::file_io::FileReadMap>, i32> {
        let rel = self.relative_path.as_str();
        let metadata = self.volume.metadata(rel).map_err(vfsd::map_fs_error)?;
        if metadata.kind != storage_core::fs::FsNodeKind::File {
            return Err(EISDIR);
        }
        if metadata.len == 0 && require_nonempty {
            return Err(ENOEXEC);
        }
        if metadata.len > max_bytes {
            return Err(EOVERFLOW);
        }
        let map = self.source.plan_read(rel, vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
            .map_err(map_range_error)?;
        if map.len() != metadata.len {
            return Err(EIO);
        }
        Ok(alloc::sync::Arc::new(map))
    }
}

/// Never send a virtual or synthetic name directly to the mounted FAT.
/// The shared component-boundary check is exercised in the VFS host suite.
fn immutable_detach_path_shadowed(path: &str) -> bool {
    path == "/" || vfsd::path::path_has_virtual_metadata(path)
}

pub(crate) struct VfsStorage {
    pub(crate) mounts: MountTable,
    /// Positive + negative metadata cache. `Ok(_)` is a resolved entry;
    /// `Err(errno)` is a negative cache (e.g. ENOENT) so back-to-back stat()s
    /// of common missing libc paths return without touching the volume.
    pub(crate) metadata_cache: BTreeMap<CacheKey, Result<Metadata, i32>>,
    pub(crate) metadata_cache_lru: LruIndex<CacheKey>,
    /// Over-approximation of slash-delimited ancestors with negative entries in
    /// `metadata_cache`, letting file mutations skip `descendant_keys` scans.
    pub(crate) metadata_neg_ancestors: vfsd::mount_table::NegativeAncestorFilter,
    /// Cached directory listings, keyed by `(mount_id, canonical_rel_path)`.
    pub(crate) dir_entries_cache: BTreeMap<CacheKey, vfsd::directory::CachedDirectory<DirEntry>>,
    pub(crate) dir_entries_cache_lru: LruIndex<CacheKey>,
    /// Complete bytes for bounded files on the current mount generation,
    /// invalidated on any mutation or remount.
    pub(crate) file_bytes_cache: BTreeMap<CacheKey, Vec<u8>>,
    pub(crate) file_bytes_cache_lru: LruIndex<CacheKey>,
    pub(crate) file_bytes_cache_bytes: usize,
    pub(crate) read_maps: BTreeMap<CacheKey, alloc::sync::Arc<storage_core::file_io::FileReadMap>>,
    pub(crate) read_maps_lru: LruIndex<CacheKey>,
    pub(crate) read_map_bytes: usize,
    pub(crate) write_maps: BTreeMap<CacheKey, alloc::sync::Arc<storage_core::file_io::FileReadMap>>,
    pub(crate) write_maps_lru: LruIndex<CacheKey>,
    /// Terminally sealed executable images owned by the current mount
    /// generation. Handle transfer duplicates the descriptor into loaderd;
    /// keeping one vfsd reference lets common interpreters/DLLs be reused
    /// without re-reading the storage DVM on every process launch.
    pub(crate) executable_snapshot_cache: BTreeMap<CacheKey, ExecutableSnapshot>,
    pub(crate) executable_snapshot_cache_bytes: usize,
    pub(crate) executable_snapshot_cache_seq: u64,
    retired_snapshot_fds: vfsd::snapshot_retire::RetiredSnapshotFds,
    /// Per-canonical-node open reference count, live length, and deferred
    /// unlink state for backends where `!supports_unlink_while_open`.
    pub(crate) open_nodes: BTreeMap<CacheKey, OpenNodeState>,
    /// Exact count of entries in `open_nodes` with `pending_unlink == true`.
    pub(crate) pending_unlink_count: usize,
    /// Bounded retry custody for deferred close-time flushes, dirty drains, and
    /// orphan unlinks whose immediate attempt failed or contended.
    pub(crate) pending_orphan_reclaims:
        vfsd::orphan_reclaim::OrphanReclaimQueue<alloc::sync::Arc<dyn storage_core::fs::FsVolume>>,
    pub(crate) mount_generation: u64,
    /// Exact storaged DVM block-provider generation that backs `mounts`.
    pub(crate) dvm_storage_epoch: u64,
    pub(crate) dvm_cache_proof: Option<u64>,
    pub(crate) cache_generation: u64,
    /// Whether the boot-time memory filesystems are mounted.
    pub(crate) tmpfs_ready: bool,
    pub(crate) read_resolve_cache: [Option<alloc::sync::Arc<ReadResolveEntry>>; 16],
    pub(crate) read_resolve_next: usize,
    pub(crate) last_read_map_key: Option<CacheKey>,
    pub(crate) readahead_buf: Vec<u8>,
    pub(crate) dirty_drain_buf: Vec<u8>,
    /// `(volume, object) -> (mount_id, rel_path, key)` for draining Ring 0 dirty pages.
    pub(crate) dirty_targets: BTreeMap<(u64, u64), (u64, String, CacheKey)>,
    pub(crate) dirty_keys: BTreeMap<CacheKey, (u64, u64)>,
}

impl VfsStorage {
    pub(crate) const fn new() -> Self {
        Self {
            mounts: MountTable::new(),
            metadata_cache: BTreeMap::new(),
            metadata_cache_lru: LruIndex::new(),
            metadata_neg_ancestors: vfsd::mount_table::NegativeAncestorFilter::new(),
            dir_entries_cache: BTreeMap::new(),
            dir_entries_cache_lru: LruIndex::new(),
            file_bytes_cache: BTreeMap::new(),
            file_bytes_cache_lru: LruIndex::new(),
            file_bytes_cache_bytes: 0,
            read_maps: BTreeMap::new(),
            read_maps_lru: LruIndex::new(),
            read_map_bytes: 0,
            write_maps: BTreeMap::new(),
            write_maps_lru: LruIndex::new(),
            executable_snapshot_cache: BTreeMap::new(),
            executable_snapshot_cache_bytes: 0,
            executable_snapshot_cache_seq: 0,
            retired_snapshot_fds: vfsd::snapshot_retire::RetiredSnapshotFds::new(),
            open_nodes: BTreeMap::new(),
            pending_unlink_count: 0,
            pending_orphan_reclaims: vfsd::orphan_reclaim::OrphanReclaimQueue::new(),
            mount_generation: 1,
            dvm_storage_epoch: 0,
            dvm_cache_proof: None,
            cache_generation: 1,
            tmpfs_ready: false,
            read_resolve_cache: [const { None }; 16],
            read_resolve_next: 0,
            last_read_map_key: None,
            readahead_buf: Vec::new(),
            dirty_drain_buf: Vec::new(),
            dirty_targets: BTreeMap::new(),
            dirty_keys: BTreeMap::new(),
        }
    }
}

/// The single storage owner, shared by the receive owner and the snapshot
/// worker, which run as threads of one address space.
pub(crate) struct SharedVfsStorage {
    gate: vfsd::storage_gate::Gate,
    storage: UnsafeCell<VfsStorage>,
}

// SAFETY: `gate` is the sole admission gate. A caller enters the cell only
// after `Gate::lock` succeeds and leaves before `Gate::unlock`, so exactly one
// thread ever holds a reference to the storage.
unsafe impl Sync for SharedVfsStorage {}

static VFS_STORAGE: SharedVfsStorage = SharedVfsStorage {
    gate: vfsd::storage_gate::Gate::new(),
    storage: UnsafeCell::new(VfsStorage::new()),
};

/// Upper bound for one storage acquisition.
///
/// No holder retains storage across a bulk read, so a legitimate wait is one
/// short phase or one chunk, far inside one bulk-data call. Exceeding this means
/// the owner will never be released, which is a lock-discipline bug rather than
/// contention. Failing loudly is mandatory: a silent wait here strands every
/// filesystem request in the system with no diagnostic.
const STORAGE_ACQUIRE_LIMIT_NS: u64 =
    rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS * 1_000_000;

pub(crate) struct VfsStorageGuard;

/// Parks on `word` while it still equals `expected`, for at most `timeout_ns`.
/// Spurious wakes, `EAGAIN` and the timeout all return; the gate re-checks.
fn park_on(word: &AtomicU32, expected: u32, timeout_ns: u64) {
    let timeout = linux_abi::LinuxTimespec {
        tv_sec: (timeout_ns / 1_000_000_000) as i64,
        tv_nsec: (timeout_ns % 1_000_000_000) as i64,
    };
    // SAFETY: `word` is static shared process memory and `timeout` stays live
    // for the synchronous futex wait, which only reads both.
    let status = unsafe {
        rustos_svc_runtime::syscall::syscall6(
            linux_abi::SYS_FUTEX,
            word.as_ptr() as u64,
            (linux_abi::FUTEX_WAIT | linux_abi::FUTEX_PRIVATE_FLAG) as u64,
            u64::from(expected),
            (&timeout as *const linux_abi::LinuxTimespec) as u64,
            0,
            0,
        )
    };
    if !matches!(status, 0 | -11 | -4 | -110) {
        // timing(backoff): refused futex wait must not degenerate into a busy spin.
        rustos_svc_runtime::syscall::sleep_millis(1);
    }
}

/// Acquires the single storage owner.
///
/// A waiter spins briefly, then parks on the gate's word until the holder's
/// release wakes it; nothing polls on a timer. Parking is admissible because no
/// holder ever retains storage across a bulk read: a snapshot takes it for its
/// plan, releases it for the chunked read, and re-takes it to commit, so the
/// longest wait is one chunk. The bound comes from that hold discipline, and
/// [`STORAGE_ACQUIRE_LIMIT_NS`] turns a violation into a loud failure.
pub(crate) fn lock_vfs_storage() -> VfsStorageGuard {
    let acquired = VFS_STORAGE.gate.lock(
        STORAGE_ACQUIRE_LIMIT_NS,
        rustos_svc_runtime::syscall::monotonic_nanos,
        park_on,
    );
    assert!(
        acquired.is_ok(),
        "vfsd storage owner was not released within its bounded hold; the \
         usual cause is two live guards in one expression or a re-entrant \
         acquisition, which this owner does not support"
    );
    VfsStorageGuard
}

/// Serializes Ring 0 dirty-page drains across the receive owner and the fsync
/// lane without holding [`VFS_STORAGE`] across broker syscalls or storage I/O.
///
/// Strict lock order: `DRAIN_GATE` -> `VFS_STORAGE`. A caller that already
/// holds `VFS_STORAGE` may call [`try_lock_drain_gate`], never
/// [`lock_drain_gate`]; on contention it must drop `VFS_STORAGE` first.
static DRAIN_GATE: vfsd::storage_gate::Gate = vfsd::storage_gate::Gate::new();

pub(crate) struct DrainGateGuard;

impl Drop for DrainGateGuard {
    fn drop(&mut self) {
        DRAIN_GATE.unlock(|word| {
            futex_park::futex_wake(word, 1);
        });
    }
}

pub(crate) fn try_lock_drain_gate() -> Option<DrainGateGuard> {
    DRAIN_GATE.try_lock().then_some(DrainGateGuard)
}

pub(crate) fn lock_drain_gate() -> DrainGateGuard {
    let acquired = DRAIN_GATE.lock(
        STORAGE_ACQUIRE_LIMIT_NS,
        rustos_svc_runtime::syscall::monotonic_nanos,
        park_on,
    );
    assert!(
        acquired.is_ok(),
        "vfsd dirty drain gate was not released within its bounded hold"
    );
    DrainGateGuard
}

/// Runs `f` under [`VFS_STORAGE`]; if `f` returns `Ok(None)` because a dirty
/// drain contended on [`DRAIN_GATE`], drops `VFS_STORAGE`, waits on
/// [`DRAIN_GATE`] (preserving strict `DRAIN_GATE -> VFS_STORAGE` order), and
/// retries once with `drain_held = true`.
pub(crate) fn run_with_drain_retry<R>(
    mut f: impl FnMut(&mut VfsStorage, bool) -> Result<Option<R>, i32>,
) -> Result<R, i32> {
    if let Some(value) = {
        let mut storage = lock_vfs_storage();
        f(&mut storage, false)?
    } {
        return Ok(value);
    }
    let _drain = lock_drain_gate();
    let mut storage = lock_vfs_storage();
    match f(&mut storage, true)? {
        Some(value) => Ok(value),
        None => unreachable!("drain_held=true must never request drain retry"),
    }
}

/// Everything the fsync lane (or inline fallback) needs to complete an fsync
/// after releasing [`VFS_STORAGE`].
pub(crate) struct FsyncTarget {
    pub(crate) key: CacheKey,
    pub(crate) volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
    pub(crate) mount_generation: u64,
    pub(crate) memory_only: bool,
}

/// A fault's caller may run out of time while another worker owns storage;
/// that is an ordinary refusal, not a fatal violation of the lock invariant.
pub(crate) fn lock_vfs_storage_before(end_ns: u64) -> Result<VfsStorageGuard, i32> {
    let clock = rustos_svc_runtime::syscall::try_monotonic_nanos;
    let now = clock().map_err(|_| EIO)?;
    let remaining = end_ns.saturating_sub(now);
    if remaining == 0 {
        return Err(ETIMEDOUT);
    }
    let first = core::cell::Cell::new(Some(now));
    VFS_STORAGE
        .gate
        .lock(
            remaining.min(STORAGE_ACQUIRE_LIMIT_NS),
            // Gate's relative calculation starts at this operation's
            // preflight sample, before its fast-path spins. A failed later
            // sample exhausts the wait, not the caller's authority.
            || first.take().unwrap_or_else(|| clock().unwrap_or(end_ns)),
            park_on,
        )
        .map_err(|_| ETIMEDOUT)?;
    let guard = VfsStorageGuard;
    if clock().map_err(|_| EIO)? >= end_ns {
        return Err(ETIMEDOUT); // The acquired guard releases on this path.
    }
    Ok(guard)
}

impl core::ops::Deref for VfsStorageGuard {
    type Target = VfsStorage;

    fn deref(&self) -> &VfsStorage {
        // SAFETY: this guard exists only for the exclusive admitted holder.
        unsafe { &*VFS_STORAGE.storage.get() }
    }
}

impl core::ops::DerefMut for VfsStorageGuard {
    fn deref_mut(&mut self) -> &mut VfsStorage {
        // SAFETY: see `Deref`; the guard is the exclusive admission token.
        unsafe { &mut *VFS_STORAGE.storage.get() }
    }
}

impl Drop for VfsStorageGuard {
    fn drop(&mut self) {
        let retired = core::mem::replace(
            &mut self.retired_snapshot_fds,
            vfsd::snapshot_retire::RetiredSnapshotFds::new(),
        );
        retired.release_then_close(
            || VFS_STORAGE.gate.unlock(|word| {
                // SAFETY: the word is static shared process memory; WAKE only reads
                // its address.
                let _ = unsafe { rustos_svc_runtime::syscall::futex_wake_private(word.as_ptr(), 1) };
            }),
            close_fd,
        );
    }
}

impl VfsStorage {
    pub(crate) fn retire_snapshot_fd(&mut self, fd: i32) {
        if let Err(fd) = self.retired_snapshot_fds.try_push(fd) {
            // Heap exhaustion must not leak a detached descriptor.
            close_fd(fd);
        }
    }
}

/// Immutable description of one executable-snapshot read.
///
/// Produced while storage is held, consumed without it. Nothing in here is a
/// live borrow of storage, which is what lets the bulk read run in bounded
/// chunks that other requests can interleave with.
pub(crate) struct ExecutableSnapshotPlan {
    pub(crate) path: String,
    pub(crate) mount_id: u64,
    pub(crate) cache_key: CacheKey,
    pub(crate) file_len: usize,
    pub(crate) read_map: Option<alloc::sync::Arc<storage_core::file_io::FileReadMap>>,
    pub(super) immutable_lease: Option<ImmutableFatReadLease>,
    pub(crate) metadata_len: u64,
    pub(crate) verbose: bool,
    /// The immutable bootstrap image and the DVM-mounted volume are distinct
    /// evidence sources. A sealed memfd proves bytes, not which source
    /// supplied them, so retain that source through commit and publication.
    pub(crate) backing: ExecutableSnapshotBacking,
    /// Storaged's nonzero block-provider generation, or zero for bootstrap.
    pub(crate) storage_epoch: u64,
    /// Vfsd-local transaction identity for one fresh source read and seal.
    pub(crate) request_id: u64,
    /// The mount generation the plan was resolved against.
    ///
    /// The bulk read runs without storage held, so a remount can land between
    /// the plan and the commit. Sealing then would admit an image read from the
    /// previous volume into the new generation's cache, where nothing would
    /// ever invalidate it. The completion re-checks this before it seals.
    pub(crate) mount_generation: u64,
}

pub(crate) enum ExecutableSnapshotAdmission {
    Cached(ExecutableSnapshotOpen),
    Read(ExecutableSnapshotPlan),
    Immutable {
        lease: ImmutableFatReadLease,
        request_id: u64,
        max_bytes: u64,
    },
    DvmProbe {
        path: String,
        rel_path: String,
        mount_id: u64,
        cache_key: CacheKey,
        volume: alloc::sync::Arc<dyn storage_core::fs::FsVolume>,
        read_map_source: alloc::sync::Arc<dyn vfsd::mount_table::ReadMapSupport>,
        storage_epoch: u64,
        mount_generation: u64,
        request_id: u64,
        max_bytes: u64,
    },
}


/// A source lease has no live FAT borrow. Every bounded read revalidates the
/// exact mount/provider/map generations, then releases storage before user
/// copy, hashing, memfd writes, sealing, or reply publication.
enum SnapshotSource<'a> {
    Early(early_system::File<'a>),
    Mapped(alloc::boxed::Box<dyn ReadAt<Error = storage_core::file_io::RangeError> + Send>),
}

struct SnapshotReader<'a> {
    plan: &'a ExecutableSnapshotPlan,
    source: SnapshotSource<'a>,
    end_ns: u64,
    read_ns: u64,
}
impl ReadAt for SnapshotReader<'_> {
    type Error = i32;
    fn identity(&self) -> FileIdentity {
        self.plan.read_map.as_ref().map(|map| map.identity()).unwrap_or(FileIdentity {
            volume: u64::MAX, object: self.plan.request_id, generation: self.plan.mount_generation,
        })
    }
    fn len(&self) -> u64 { self.plan.metadata_len }
    fn read_at(&mut self, offset: u64, output: &mut [u8]) -> Result<usize, i32> {
        // Check namespace/provider epochs briefly, then release that owner
        // before device IPC. The data lease contains no FAT namespace borrow.
        let started = monotonic_nanos();
        let result = (|| {
            let (valid, mount_gen, storage_epoch) = {
                let mut storage = lock_snapshot_storage(self.end_ns)?;
                let res = storage.validate_executable_snapshot_plan(self.plan);
                (res, storage.mount_generation, storage.dvm_storage_epoch)
            };
            if valid.is_err() {
                snapshot_cache::invalidate_if_stale(mount_gen, storage_epoch);
            }
            valid?;
            match &mut self.source {
                SnapshotSource::Mapped(source) => source.read_at(offset, output).map_err(map_range_error),
                SnapshotSource::Early(file) => file.read_before(offset, output, 0),
            }
        })();
        self.read_ns = self.read_ns.saturating_add(monotonic_nanos().saturating_sub(started));
        result
    }
}

/// Adapts the snapshot session and deadline to the pipeline's control hooks.
struct SnapshotPipelineControl<'a> {
    control: &'a vfsd::snapshot_sessions::SnapshotControl,
    deadline: Option<AbsoluteDeadline>,
}
impl PipelineControl for SnapshotPipelineControl<'_> {
    fn check(&self) -> Result<(), TransferControl> {
        if self.control.cancelled() { Err(TransferControl::Cancelled) }
        else if budget_expired(self.deadline, monotonic_nanos()) { Err(TransferControl::Expired) }
        else { Ok(()) }
    }
    fn progress(&self, bytes: u64) { self.control.progress(bytes); }
}

/// SHA-256 of the image, with the time the hasher stage was busy.
struct SnapshotDigest {
    sha: Sha256,
    ns: u64,
}
impl SnapshotDigest {
    fn new() -> Self { Self { sha: Sha256::new(), ns: 0 } }
    fn finalize(self) -> [u8; 32] {
        let mut bytes = [0; 32];
        bytes.copy_from_slice(&self.sha.finalize());
        bytes
    }
}
impl WindowDigest for SnapshotDigest {
    fn update(&mut self, bytes: &[u8]) {
        let started = monotonic_nanos();
        self.sha.update(bytes);
        self.ns = self.ns.saturating_add(monotonic_nanos().saturating_sub(started));
    }
}

fn transfer_errno(error: &TransferFailure<i32, i32>) -> i32 {
    match &error.error {
        TransferError::Read(errno) | TransferError::Write(errno) => *errno,
        TransferError::Control(TransferControl::Expired) => ETIMEDOUT,
        TransferError::Control(TransferControl::Cancelled) => 125,
        TransferError::SourceChanged => EAGAIN,
        _ => EIO,
    }
}

/// Plans, reads, and commits one executable snapshot.
///
/// Storage is acquired for the plan, released for the chunked bulk read, and
/// re-acquired to seal and cache the image. The image is never sealed from a
/// stale plan: `commit_executable_snapshot` runs against the storage state at
/// commit time and a remount between the phases invalidates the cache it
/// writes into.
/// The caller's absolute deadline, or `None` when it set none.
///
/// ABI v3 admission requires a nonzero, bounded absolute job lease.
fn request_deadline(request: &VfsExecutableSnapshotRequest) -> Option<AbsoluteDeadline> {
    (request.deadline_ns != 0).then(|| AbsoluteDeadline::at(request.deadline_ns))
}

fn lock_snapshot_storage(end_ns: u64) -> Result<VfsStorageGuard, i32> {
    if end_ns == 0 {
        Ok(lock_vfs_storage())
    } else {
        lock_vfs_storage_before(end_ns)
    }
}

/// Whether the caller's budget is already gone.
///
/// Declining here is not a shortcut. A reply produced after the caller
/// abandoned its reply capability is rejected by the kernel, and the caller
/// surfaces that as a permission failure rather than as the timeout it is —
/// exactly the misdiagnosis `V5-DEADLINE-012` exists to prevent. Refusing to
/// start work the caller can no longer accept is the correct terminal.
fn budget_expired(deadline: Option<AbsoluteDeadline>, now_ns: u64) -> bool {
    deadline.is_some_and(|deadline| deadline.remaining_ns(now_ns).is_none())
}

pub(crate) fn open_executable_snapshot(
    request: &VfsExecutableSnapshotRequest,
    control: &vfsd::snapshot_sessions::SnapshotControl,
) -> Result<ExecutableSnapshotOpen, i32> {
    let deadline = request_deadline(request);
    let started_ns = monotonic_nanos();
    if control.cancelled() { return Err(125); }
    if budget_expired(deadline, started_ns) {
        return Err(ETIMEDOUT);
    }
    let (admission, current_mount_gen, current_storage_epoch) = {
        let mut storage = lock_snapshot_storage(request.deadline_ns)?;
        let res = storage.plan_executable_snapshot(request);
        (res, storage.mount_generation, storage.dvm_storage_epoch)
    };
    snapshot_cache::invalidate_if_stale(current_mount_gen, current_storage_epoch);
    let plan = match admission? {
        ExecutableSnapshotAdmission::Cached(open) => {
            control.set_total(open.file_bytes());
            control.progress(open.file_bytes());
            return Ok(open);
        },
        ExecutableSnapshotAdmission::Read(plan) => plan,
        ExecutableSnapshotAdmission::DvmProbe {
            path,
            rel_path,
            mount_id,
            cache_key,
            volume,
            read_map_source,
            storage_epoch,
            mount_generation,
            request_id,
            max_bytes,
        } => {
            if control.cancelled() { return Err(125); }
            if budget_expired(deadline, monotonic_nanos()) { return Err(ETIMEDOUT); }
            let meta = volume.metadata(rel_path.as_str()).map_err(vfsd::map_fs_error)?;
            if meta.kind != storage_core::FsNodeKind::File {
                return Err(super::EISDIR);
            }
            if meta.len == 0 || meta.len > max_bytes {
                return Err(if meta.len == 0 { super::ENOEXEC } else { EOVERFLOW });
            }
            let file_len = usize::try_from(meta.len).map_err(|_| EOVERFLOW)?;
            let map = read_map_source
                .plan_read(rel_path.as_str(), vfsd::snapshot_budget::SNAPSHOT_MAP_BYTES)
                .map_err(super::state_storage::map_range_error)?;
            if map.len() != meta.len {
                return Err(EIO);
            }
            ExecutableSnapshotPlan {
                path,
                mount_id,
                cache_key,
                file_len,
                read_map: Some(alloc::sync::Arc::new(map)),
                immutable_lease: None,
                metadata_len: meta.len,
                verbose: true,
                backing: ExecutableSnapshotBacking::DvmVolume,
                storage_epoch,
                request_id,
                mount_generation,
            }
        }
        ExecutableSnapshotAdmission::Immutable { lease, request_id, max_bytes } => {
            if control.cancelled() { return Err(125); }
            if budget_expired(deadline, monotonic_nanos()) { return Err(ETIMEDOUT); }
            let map = lease.prepare_map(max_bytes, true)?;
            let metadata_len = map.len();
            ExecutableSnapshotPlan {
                path: lease.path.clone(),
                mount_id: lease.mount_id,
                cache_key: lease.key.clone(),
                file_len: usize::try_from(metadata_len).map_err(|_| EOVERFLOW)?,
                read_map: Some(map),
                metadata_len,
                verbose: true,
                backing: ExecutableSnapshotBacking::DvmVolume,
                storage_epoch: lease.storage_epoch,
                request_id,
                mount_generation: lease.mount_generation,
                immutable_lease: Some(lease),
            }
        }
    };
    let planned_ns = monotonic_nanos();
    // The whole bulk read is ahead; starting it with no budget left only
    // produces a reply nobody is waiting for.
    if budget_expired(deadline, planned_ns) {
        return Err(ETIMEDOUT);
    }
    if plan.verbose {
        ipc::debug_line(
            format!(
                "vfsd: executable snapshot volume-read begin path={} bytes={}",
                plan.path.as_str(),
                plan.file_len
            )
            .as_str(),
        );
    }
    control.set_total(plan.metadata_len);
    let path = plan.path.clone();
    let file_len = plan.file_len;
    let mut writer = SnapshotWriter::new(plan.metadata_len)?;
    let source = match plan.read_map.as_ref() {
        Some(map) => {
            let source = if let Some(lease) = plan.immutable_lease.as_ref() {
                {
                    let storage = lock_snapshot_storage(request.deadline_ns)?;
                    lease.validate(&storage)?;
                }
                lease.source().read_source(map.clone())
            } else {
                let read_map_source = {
                    let mut storage = lock_snapshot_storage(request.deadline_ns)?;
                    storage.validate_executable_snapshot_plan(&plan)?;
                    let mount = storage.mounts.by_id(plan.mount_id).ok_or(ENODEV)?;
                    mount.read_map_source.clone().ok_or(EOPNOTSUPP)?
                };
                // read_source acquires the FAT device, not VFS_STORAGE.
                read_map_source.read_source(map.clone())
            };
            SnapshotSource::Mapped(source.map_err(map_range_error)?)
        }
        None => {
            let file = early_system::open(plan.path.as_str())?.ok_or(EIO)?;
            if file.len() != plan.metadata_len {
                return Err(EIO);
            }
            SnapshotSource::Early(file)
        }
    };
    let mut reader = SnapshotReader { plan: &plan, source, end_ns: request.deadline_ns, read_ns: 0 };
    // The ring is allocated once for this snapshot (billed by the writer's
    // reservation, `snapshot_reservation_bytes`) and freed as soon as the
    // transfer has stopped, before sealing and commit.
    let geometry = vfsd::snapshot_budget::snapshot_ring_geometry(reader.len()).ok_or(EIO)?;
    let mut ring = Vec::new();
    ring.try_reserve_exact(geometry.buffer_bytes().ok_or(EOVERFLOW)?).map_err(|_| ENOMEM)?;
    ring.resize(geometry.buffer_bytes().ok_or(EOVERFLOW)?, 0);
    // The digest is product evidence only for a verbose plan
    // (`commit_executable_snapshot`), so other plans do not pay for it.
    let mut digest = plan.verbose.then(SnapshotDigest::new);
    let hooks = SnapshotPipelineControl { control, deadline };
    let transfer_started = monotonic_nanos();
    let bulk_before = crate::block::bulk_read_counters();
    let _ = crate::block::take_bulk_read_max_nanos();
    let transfer = vfsd::snapshot_pipeline::run(
        &mut reader, &mut writer, digest.as_mut(), &mut ring, geometry, &hooks,
        &crate::bulk_lanes::StageThreads,
    );
    drop(ring);
    if let Err(error) = &transfer { control.progress(error.completed_bytes); }
    if file_len > 128 * 1024 * 1024 {
        let bulk = crate::block::bulk_read_counters().since(bulk_before);
        let stats = transfer.as_ref().copied().unwrap_or_default();
        // `total_us` is wall time. `read_us`/`write_us`/`hash_us` are the busy
        // time of each stage (they overlap, so they no longer sum to the
        // wall); `*_stall_us` is how long a stage waited on another one.
        ipc::debug_line(&format!("vfsd: snapshot transfer path={path} completed={} total_us={} read_us={} write_us={} hash_us={} storaged_calls={} storaged_us={} storaged_max_us={} windows={} helper_stages={} read_stall_us={} write_stall_us={} hash_stall_us={} status={}",
            control.completed_bytes(),
            monotonic_nanos().saturating_sub(transfer_started) / 1000, reader.read_ns / 1000, writer.write_ns() / 1000,
            digest.as_ref().map_or(0, |digest| digest.ns) / 1000, bulk.calls, bulk.nanos / 1000,
            crate::block::take_bulk_read_max_nanos() / 1000,
            stats.windows, stats.helper_stages, stats.reader_stall_ns / 1000,
            stats.writer_stall_ns / 1000, stats.hasher_stall_ns / 1000,
            transfer.as_ref().err().map_or(0, transfer_errno)));
    }
    transfer.map_err(|error| transfer_errno(&error))?;
    let snapshot = writer.seal(plan.mount_generation)?;
    if budget_expired(deadline, monotonic_nanos()) { return Err(ETIMEDOUT); }
    let digest_bytes = digest.map(SnapshotDigest::finalize);
    if let Some(lease) = plan.immutable_lease.as_ref() {
        let map = plan.read_map.as_ref().ok_or(EIO)?;
        // Immutable backing has no local writer. Check exact file map
        // currency outside the namespace, then validate mount/source/proof
        // under the same guard as publication. The mutable path below
        // still checks under that guard because it can race a local writer.
        if !lease.source().read_map_is_current(map) {
            return Err(EAGAIN);
        }
        if control.cancelled() { return Err(125); }
        if budget_expired(deadline, monotonic_nanos()) { return Err(ETIMEDOUT); }
    }
    let read_ns = monotonic_nanos();
    let (publication, cache_key, current_mount_gen, current_storage_epoch) = {
        let mut storage = lock_snapshot_storage(request.deadline_ns)?;
        if control.cancelled() { return Err(125); }
        let pub_res = storage.commit_executable_snapshot(&plan, &snapshot, digest_bytes);
        // Retain in the 1-entry sealed snapshot cache only when the image is
        // small enough not to pin multi-hundred-MiB physical RAM across the boot
        // (<= 32 MiB; the 300 MiB Chrome binary is already backed by the kernel
        // demand-paged shared library object on first `mmap`).
        let is_immutable_dvm = plan.backing == ExecutableSnapshotBacking::DvmVolume
            && plan.storage_epoch != 0
            && plan.metadata_len <= 32 * 1024 * 1024
            && storage
                .mounts
                .by_id(plan.mount_id)
                .is_some_and(|mount| mount.volume.is_immutable());
        let key = (pub_res.is_ok() && is_immutable_dvm).then(|| snapshot_cache::SnapshotCacheKey {
            path: plan.path.clone(),
            mount_id: plan.mount_id,
            file_identity: plan.read_map.as_ref().map(|map| map.identity()),
            file_len: plan.metadata_len,
            mount_generation: plan.mount_generation,
            dvm_storage_epoch: plan.storage_epoch,
        });
        (pub_res, key, storage.mount_generation, storage.dvm_storage_epoch)
    };
    snapshot_cache::invalidate_if_stale(current_mount_gen, current_storage_epoch);
    // The old object (including hundreds of MiB of frames on error) must be
    // destroyed only after the storage owner has been released.
    let result = publication.map(|cached| cached.unwrap_or(snapshot));
    if let (Ok(ref open), Some(key)) = (&result, cache_key) {
        snapshot_cache::register(key, open.fd());
    }
    let committed_ns = monotonic_nanos();
    let total_us = (committed_ns.saturating_sub(started_ns)) / 1_000;
    let status = match &result {
        Ok(_) => 0,
        Err(errno) => *errno,
    };
    // Keep the provider-side split of plan, read, and commit for failures and
    // slow snapshots (`V5-VFSD-HOL-007`) without logging every fast boot load.
    // timing(pace): diagnostic slow-snapshot log threshold; never waits or gates progress.
    const SLOW_SNAPSHOT_LOG_US: u64 = 50_000;
    if status != 0 || total_us >= SLOW_SNAPSHOT_LOG_US {
        ipc::debug_line(
            format!(
                "vfsd: executable snapshot phases path={path} bytes={file_len} plan_us={} read_us={} commit_us={} total_us={total_us} status={status}",
                (planned_ns.saturating_sub(started_ns)) / 1_000,
                (read_ns.saturating_sub(planned_ns)) / 1_000,
                (committed_ns.saturating_sub(read_ns)) / 1_000,
            )
            .as_str(),
        );
    }
    result
}
