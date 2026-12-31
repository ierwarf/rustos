use crate::io::device::DeviceHandle;
use crate::user::epoll::EpollHandle;
use crate::user::eventfd::EventFdHandle;
use crate::user::sync_file::SyncFileHandle;
use crate::user::linux as linux_abi;
use crate::user::kcov::KcovHandle;
use crate::user::memfd::MemfdHandle;
use crate::user::pipe::PipeHandle;
use crate::user::timerfd::TimerFdHandle;
use crate::user::unix_socket::UnixSocketHandle;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kernel_ipc_runtime::api::{
    ChannelIdentity, KernelTransferTicket, KernelTransferredHandle, ProcessIdentity,
    ServiceIdentity, TransferContext,
};
use kernel_object::api::handle::{
    DeviceHandleRights, FileHandleRights, HandleOwner, HandleRights, HandleToken,
    JobHandleRights, SharedRegionRights, SocketHandleRights,
};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

#[path = "handles/console_registry.rs"]
mod console_registry;
#[path = "handles/display_surface.rs"]
mod display_surface;
#[path = "handles/device_buffer.rs"]
mod device_buffer;
#[path = "handles/teardown_gate.rs"]
mod teardown_gate;
#[path = "handles/table.rs"]
mod table;
mod transfer_registry;
#[path = "handles/vfs.rs"]
mod vfs;
#[path = "handles/virtgpu_prime.rs"]
mod virtgpu_prime;

pub use transfer_registry::*;

pub use display_surface::DisplaySurfaceHandle;
pub use virtgpu_prime::VirtgpuPrimeCapability;
pub use device_buffer::{app_buffer_pool, TEARDOWN_EPOCH_MASK, arm_teardown_waiter, disarm_teardown_waiter, notify_teardown_owner_revoked, teardown_epoch, BufferCapability, BufferError, BufferIdentity, BufferMappingHold, BufferOwner, BufferPool, BufferRights};
pub use table::{
    HandleEntry, HandleReleaseReport, HandleTable, SingleHandleRelease, TransferredHandleEntry,
};
pub use vfs::{
    FileHandleSeekError, FileHandleSeekWhence, VfsDirectoryEntry, VfsDirectoryEntryKind,
    VfsDirectoryHandle,
};

pub const FIRST_DYNAMIC_FD: u32 = 3;
/// Per-process descriptor ceiling. This prevents sparse descriptor requests
/// from turning a Linux ABI integer into an unbounded ring-0 `Vec` resize.
pub const MAX_DYNAMIC_FD: u64 = 65_535;
pub const FD_CLOEXEC: u32 = 0x1;
const MAX_PENDING_IPC_TRANSFER_OBJECTS: usize = 1024;
/// `O_PATH` is a status flag fixed at open: it marks a descriptor that names a
/// location only, and `file_rights_from_status_flags` strips every right but
/// transfer from it.
const STATUS_FLAG_MASK: u64 = linux_abi::O_ACCMODE
    | linux_abi::O_APPEND
    | linux_abi::O_NONBLOCK
    | linux_abi::O_NOCTTY
    | linux_abi::O_PATH;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConsoleStreamKind {
    Input,
    Output,
    Error,
}

#[derive(Debug)]
struct ConsoleOpenDescription {
    token: u64,
    stream: ConsoleStreamKind,
}

/// One Linux console open description. Cloning this handle models dup/fork;
/// the token remains stable until the last descriptor reference is dropped.
#[derive(Clone, Debug)]
pub struct ConsoleHandle {
    description: Arc<ConsoleOpenDescription>,
}

/// Live console open descriptions, keyed by their generation-tagged token.
static CONSOLE_OPEN_DESCRIPTIONS: TrackedSpinLock<
    console_registry::ConsoleRegistry,
    { LockClass::ConsoleRegistry as u8 },
> = TrackedSpinLock::new(console_registry::ConsoleRegistry::new());

impl ConsoleHandle {
    pub fn new(stream: ConsoleStreamKind) -> Self {
        let token = loop {
            let reserved = CONSOLE_OPEN_DESCRIPTIONS.lock().reserve();
            if let Some(token) = reserved {
                break token;
            }
            // No free slot: reclaim descriptions that vanished without a final
            // release, and only then grow. The chunk is built with no lock
            // held and installed without allocating; a racing creator may
            // install first, in which case the loop just finds its free slot.
            let mut descriptions = CONSOLE_OPEN_DESCRIPTIONS.lock();
            descriptions.reclaim_orphans();
            if let Some(token) = descriptions.reserve() {
                break token;
            }
            drop(descriptions);
            let Some(chunk) = console_registry::build_chunk() else {
                panic!("user::handles: console open-description registry could not grow");
            };
            assert!(
                CONSOLE_OPEN_DESCRIPTIONS.lock().grow(chunk),
                "console open-description registry exhausted its ceiling"
            );
        };
        let description = Arc::new(ConsoleOpenDescription { token, stream });
        CONSOLE_OPEN_DESCRIPTIONS
            .lock()
            .install(token, &description, stream);
        Self { description }
    }

    pub fn token_id(&self) -> u64 {
        self.description.token
    }

    pub fn stream(&self) -> ConsoleStreamKind {
        self.description.stream
    }

    /// True after the final descriptor-table reference has been removed.
    /// Transient syscall snapshots deliberately do not affect this count.
    pub fn is_last_reference(&self) -> bool {
        CONSOLE_OPEN_DESCRIPTIONS
            .lock()
            .is_last_reference(self.token_id())
    }

    // TEST-HARNESS: production paths use the fallible variant so a stale
    // description is refused rather than asserted on.
    #[cfg(test)]
    pub(crate) fn acquire_descriptor_reference(&self) {
        assert!(
            self.try_acquire_descriptor_reference(),
            "live console description missing from registry"
        );
    }

    /// Pins one still-live descriptor-table reference for a cross-service
    /// transaction. Returns false after final close and never resurrects a
    /// zero-reference console description.
    pub fn try_acquire_descriptor_reference(&self) -> bool {
        CONSOLE_OPEN_DESCRIPTIONS.lock().try_acquire(self.token_id())
    }

    /// Drops one fd-table reference and reports whether it was the final one.
    pub fn release_descriptor_reference(&self) -> bool {
        CONSOLE_OPEN_DESCRIPTIONS.lock().release(self.token_id())
    }

    pub fn token_is_live(token: u64) -> bool {
        Self::stream_for_token(token).is_some()
    }

    pub fn stream_for_token(token: u64) -> Option<ConsoleStreamKind> {
        if token == 0 {
            return None;
        }
        CONSOLE_OPEN_DESCRIPTIONS.lock().stream(token)
    }
}

fn fresh_ipc_transfer_nonce() -> u64 {
    loop {
        let mut bytes = [0_u8; core::mem::size_of::<u64>()];
        nucleus_core::util::random::Random::new().fill_bytes(&mut bytes);
        let nonce = u64::from_le_bytes(bytes);
        if nonce != 0 {
            return nonce;
        }
    }
}

fn allocate_nonwrapping_identity(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            (current != 0).then(|| current.checked_add(1)).flatten()
        })
        .ok()
}

pub trait KernelVfsObject: core::fmt::Debug + Send + Sync {
    fn token_id(&self) -> u64;
    fn kind(&self) -> RemoteVfsHandleKind;
    fn path(&self) -> &str;
    fn mount_id(&self) -> u64;
    fn node_id(&self) -> u64;
    fn is_read_only(&self) -> bool;
    fn len(&self) -> u64;
    fn as_any(&self) -> &dyn core::any::Any;
}

#[derive(Debug, Clone)]
pub struct KernelVfsHandle(pub Arc<dyn KernelVfsObject>);

impl KernelVfsHandle {
    pub fn new(object: Arc<dyn KernelVfsObject>) -> Self {
        Self(object)
    }

    pub fn token_id(&self) -> u64 {
        self.0.token_id()
    }

    pub fn kind(&self) -> RemoteVfsHandleKind {
        self.0.kind()
    }

    pub fn path(&self) -> &str {
        self.0.path()
    }

    pub fn mount_id(&self) -> u64 {
        self.0.mount_id()
    }

    pub fn node_id(&self) -> u64 {
        self.0.node_id()
    }

    pub fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }

    pub fn len(&self) -> u64 {
        self.0.len()
    }

    pub fn as_any(&self) -> &dyn core::any::Any {
        self.0.as_any()
    }
}

#[derive(Debug, Clone)]
pub enum KernelHandle {
    /// An identity, not ambient authority: install with explicit Job rights.
    Job(crate::multitask::JobId),
    Console(ConsoleHandle),
    Device(DeviceHandle),
    Epoll(EpollHandle),
    EventFd(EventFdHandle),
    SyncFile(SyncFileHandle),
    TimerFd(TimerFdHandle),
    InetSocket(InetSocketHandle),
    Kcov(KcovHandle),
    Memfd(MemfdHandle),
    Pipe(PipeHandle),
    RemoteVfs(RemoteVfsHandle),
    KernelVfs(KernelVfsHandle),
    UnixSocket(UnixSocketHandle),
    VfsDirectory(VfsDirectoryHandle),
    DisplaySurface(DisplaySurfaceHandle),
    DeviceBuffer(BufferCapability),
    VirtgpuPrime(VirtgpuPrimeCapability),
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct InetSocketHandle {
    token: u64,
    domain: u64,
    type_: u64,
    protocol: u64,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct RemoteVfsCursorState {
    cursor: u64,
    durable_cursor: u64,
    durable_epoch: u64,
}

/// Kernel-owned open-description cursor state for regular remote VFS files.
/// Shared across `dup`/`fork`/`SCM_RIGHTS` clones of one [`RemoteVfsHandle`].
pub struct RemoteVfsOpenDescription {
    cursor_state: TrackedSpinLock<RemoteVfsCursorState, { LockClass::LocalFdObject as u8 }>,
    /// Per-open-description state owned by the compat device that the vfsd
    /// route selected (for example a render node's context and objects). It
    /// is shared by every dup/fork/transfer clone and dropped with the last
    /// close, exec-cloexec or process exit, so the device needs no fd-keyed
    /// registry that could go stale.
    device_state: TrackedSpinLock<
        Option<Arc<dyn core::any::Any + Send + Sync>>,
        { LockClass::RemoteVfsDeviceState as u8 },
    >,
    /// Provider attribute replies for this description, each valid only for
    /// the compat coherence stamp it was fetched under. A leaf lock: held for
    /// a copy, never across IPC or user copy.
    attr_cache: TrackedSpinLock<RemoteVfsAttrCache, { LockClass::RemoteVfsAttrCache as u8 }>,
}

/// The compat VFS mutation generation and provider endpoint epoch that were
/// stable when an attribute reply was requested. Equal stamps mean no
/// attribute-changing request has started since, against the same provider.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct RemoteVfsAttrStamp {
    /// Moves on a mutation whose volume compat could not name.
    pub generation: u64,
    /// Moves on a mutation of the reply's own volume (or equals
    /// `generation` for a reply outside any named volume).
    pub scope_generation: u64,
    pub provider_epoch: u64,
}

struct RemoteVfsAttrCache {
    stat: Option<(RemoteVfsAttrStamp, [u8; rustos_user_abi::syscall::LINUX_STAT_SIZE])>,
    statfs: Option<(RemoteVfsAttrStamp, rustos_user_abi::syscall::VfsStatFsWire)>,
}

impl core::fmt::Debug for RemoteVfsOpenDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RemoteVfsOpenDescription")
            .finish_non_exhaustive()
    }
}

impl RemoteVfsOpenDescription {
    pub const fn new(durable_epoch: u64) -> Self {
        Self {
            cursor_state: TrackedSpinLock::new(RemoteVfsCursorState {
                cursor: 0,
                durable_cursor: 0,
                durable_epoch,
            }),
            device_state: TrackedSpinLock::new(None),
            attr_cache: TrackedSpinLock::new(RemoteVfsAttrCache { stat: None, statfs: None }),
        }
    }

    /// The cached `fstat` reply, if it was fetched under exactly `stamp`.
    pub fn cached_stat(&self, stamp: RemoteVfsAttrStamp) -> Option<[u8; rustos_user_abi::syscall::LINUX_STAT_SIZE]> {
        match self.attr_cache.lock().stat {
            Some((stored, bytes)) if stored == stamp => Some(bytes),
            _ => None,
        }
    }

    pub fn store_stat(&self, stamp: RemoteVfsAttrStamp, bytes: [u8; rustos_user_abi::syscall::LINUX_STAT_SIZE]) {
        self.attr_cache.lock().stat = Some((stamp, bytes));
    }

    /// The cached `fstatfs` reply, if it was fetched under exactly `stamp`.
    pub fn cached_statfs(&self, stamp: RemoteVfsAttrStamp) -> Option<rustos_user_abi::syscall::VfsStatFsWire> {
        match self.attr_cache.lock().statfs {
            Some((stored, wire)) if stored == stamp => Some(wire),
            _ => None,
        }
    }

    pub fn store_statfs(&self, stamp: RemoteVfsAttrStamp, wire: rustos_user_abi::syscall::VfsStatFsWire) {
        self.attr_cache.lock().statfs = Some((stamp, wire));
    }

    /// Install exactly once before publishing a device fd. An existing state
    /// must never be confused with a newly admitted lease of the same type.
    pub fn install_device_state<T: Send + Sync + 'static>(&self, state: T) -> bool {
        let mut slot = self.device_state.lock();
        if slot.is_some() {
            drop(slot);
            return false;
        }
        *slot = Some(Arc::new(state));
        true
    }

    /// The existing device state of type `T`, if any.
    pub fn device_state<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.device_state.lock().as_ref().cloned().and_then(|state| state.downcast::<T>().ok())
    }

    pub fn cursor(&self) -> u64 {
        self.cursor_state.lock().cursor
    }

    pub fn durable_cursor(&self) -> u64 {
        self.cursor_state.lock().durable_cursor
    }

    pub fn durable_epoch(&self) -> u64 {
        self.cursor_state.lock().durable_epoch
    }

    pub fn advance_cursor(&self, delta: usize) -> u64 {
        let mut state = self.cursor_state.lock();
        let next = state
            .cursor
            .saturating_add(delta as u64)
            .min(i64::MAX as u64);
        state.cursor = next;
        next
    }

    /// Change only the live offset under the existing compat cursor gate.
    /// A checkpoint/epoch is never advanced by a local observation or seek.
    pub fn update_live_cursor<E>(&self, update: impl FnOnce(u64) -> Result<u64, E>) -> Result<u64, E> {
        let mut state = self.cursor_state.lock();
        let next = update(state.cursor)?;
        assert!(next <= i64::MAX as u64, "invalid regular-file cursor");
        state.cursor = next;
        Ok(next)
    }

    pub fn set_synced_cursor(&self, cursor: u64, durable_epoch: u64) {
        let bounded = cursor.min(i64::MAX as u64);
        let mut state = self.cursor_state.lock();
        state.cursor = bounded;
        state.durable_cursor = bounded;
        state.durable_epoch = durable_epoch;
    }

    pub fn is_dirty(&self, current_epoch: u64) -> bool {
        let state = self.cursor_state.lock();
        state.cursor != state.durable_cursor || state.durable_epoch != current_epoch
    }

    pub fn mark_settled(&self, settled_cursor: u64, durable_epoch: u64) {
        let bounded = settled_cursor.min(i64::MAX as u64);
        let mut state = self.cursor_state.lock();
        state.durable_cursor = bounded;
        state.durable_epoch = durable_epoch;
    }
}

#[derive(Debug, Clone)]
pub struct RemoteVfsHandle {
    token: u64,
    remote_id: u64,
    kind: RemoteVfsHandleKind,
    /// Shared by every dup/fork/transfer clone of the description, so a
    /// descriptor copy does not duplicate (up to `PATH_MAX`) the path.
    path: Arc<str>,
    len: u64,
    device_access: u16,
    library: LibraryBinding,
    local_seek_epoch: u64,
    immutable_seek_len: bool,
    /// The provider marked this regular file's `fstat`/`fstatfs` replies as
    /// independent of the caller, so compat may cache them per description.
    attr_cache: bool,
    description: Arc<RemoteVfsOpenDescription>,
}

impl PartialEq for RemoteVfsHandle {
    fn eq(&self, other: &Self) -> bool {
        self.token == other.token
            && self.remote_id == other.remote_id
            && self.kind == other.kind
            && self.path == other.path
            && self.len == other.len
            && self.device_access == other.device_access
            && self.library == other.library
            && self.local_seek_epoch == other.local_seek_epoch
            && self.immutable_seek_len == other.immutable_seek_len
            && self.attr_cache == other.attr_cache
            && Arc::ptr_eq(&self.description, &other.description)
    }
}

impl Eq for RemoteVfsHandle {}

/// Whether this open file description is known to be a sealed shared library
/// object. The record lives in the description's handle, so it follows
/// dup/fork and dies with the last close, exec-cloexec or process exit; no
/// separate revocation list exists to go stale. It is only ever written by the
/// MM broker after vfsd attested the file identity, and every use revalidates
/// the object generation against the registry.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum LibraryBinding {
    /// Not yet attested.
    Unknown,
    /// Attested equal to the sealed library object `object` (registry handle).
    Bound { object: u64 },
    /// No sealed object matched at registry epoch `registry_epoch`. Valid only
    /// until the registry changes.
    Ineligible { registry_epoch: u64 },
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum RemoteVfsHandleKind {
    File,
    Directory,
    Device,
    Inotify,
}

impl RemoteVfsHandle {
    pub fn new(
        remote_id: u64,
        kind: RemoteVfsHandleKind,
        path: String,
        len: u64,
        device_access: u16,
    ) -> Option<Self> {
        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
        Some(Self {
            token: allocate_nonwrapping_identity(&NEXT_TOKEN)?,
            remote_id,
            kind,
            path: Arc::from(path),
            len,
            device_access,
            library: LibraryBinding::Unknown,
            local_seek_epoch: 0,
            immutable_seek_len: false,
            attr_cache: false,
            description: Arc::new(RemoteVfsOpenDescription::new(0)),
        })
    }

    pub fn new_with_epoch(
        remote_id: u64,
        kind: RemoteVfsHandleKind,
        path: String,
        len: u64,
        device_access: u16,
        durable_epoch: u64,
    ) -> Option<Self> {
        let handle = Self::new(remote_id, kind, path, len, device_access)?;
        handle.description.mark_settled(0, durable_epoch);
        Some(handle)
    }

    /// Install the provider's explicit seek grant before the handle is
    /// published. Dup/fork/transfer preserve it, not a later provider epoch.
    pub fn with_local_seek_epoch(mut self, epoch: u64) -> Self {
        assert_eq!(self.kind, RemoteVfsHandleKind::File);
        self.local_seek_epoch = epoch;
        self
    }

    pub fn with_positioned_directory(mut self, epoch: u64) -> Self {
        assert_eq!(self.kind, RemoteVfsHandleKind::Directory);
        self.local_seek_epoch = epoch;
        self
    }

    pub fn uses_positioned_directory(&self) -> bool {
        self.kind == RemoteVfsHandleKind::Directory && self.local_seek_epoch != 0
    }

    pub fn with_immutable_seek_len(mut self, epoch: u64) -> Self {
        self = self.with_local_seek_epoch(epoch);
        self.immutable_seek_len = true;
        self
    }

    /// Admit per-description attribute caching before the handle is
    /// published; only provider-backed regular files qualify.
    pub fn with_attr_cache(mut self) -> Self {
        assert_eq!(self.kind, RemoteVfsHandleKind::File);
        self.attr_cache = true;
        self
    }

    pub const fn attr_cacheable(&self) -> bool {
        self.attr_cache
    }

    pub fn allows_local_seek(&self, live_epoch: Option<u64>) -> bool {
        self.local_seek_epoch != 0 && live_epoch == Some(self.local_seek_epoch)
    }

    pub fn immutable_seek_len(&self, live_epoch: Option<u64>) -> Option<u64> {
        (self.immutable_seek_len && self.allows_local_seek(live_epoch)).then_some(self.len)
    }

    pub fn description(&self) -> &Arc<RemoteVfsOpenDescription> {
        &self.description
    }

    pub fn cursor(&self) -> u64 {
        self.description.cursor()
    }

    pub fn durable_cursor(&self) -> u64 {
        self.description.durable_cursor()
    }

    pub fn durable_epoch(&self) -> u64 {
        self.description.durable_epoch()
    }

    pub fn advance_cursor(&self, delta: usize) -> u64 {
        self.description.advance_cursor(delta)
    }

    pub fn set_synced_cursor(&self, cursor: u64, durable_epoch: u64) {
        self.description.set_synced_cursor(cursor, durable_epoch);
    }

    pub fn is_dirty(&self, current_epoch: u64) -> bool {
        self.description.is_dirty(current_epoch)
    }

    pub fn mark_settled(&self, settled_cursor: u64, durable_epoch: u64) {
        self.description.mark_settled(settled_cursor, durable_epoch);
    }

    pub const fn token_id(&self) -> u64 {
        self.token
    }

    pub const fn library_binding(&self) -> LibraryBinding {
        self.library
    }

    pub fn set_library_binding(&mut self, binding: LibraryBinding) {
        self.library = binding;
    }

    pub const fn remote_id(&self) -> u64 {
        self.remote_id
    }

    pub const fn kind(&self) -> RemoteVfsHandleKind {
        self.kind
    }

    pub fn path(&self) -> String {
        String::from(&*self.path)
    }

    /// The provider path, borrowed (no copy).
    pub fn path_str(&self) -> &str {
        &self.path
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn device_access(&self) -> u16 {
        self.device_access
    }
}

impl InetSocketHandle {
    pub fn new(domain: u64, type_: u64, protocol: u64) -> Option<Self> {
        static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);
        Some(Self {
            token: allocate_nonwrapping_identity(&NEXT_TOKEN)?,
            domain,
            type_,
            protocol,
        })
    }

    pub const fn from_token(token: u64, domain: u64, type_: u64, protocol: u64) -> Self {
        Self {
            token,
            domain,
            type_,
            protocol,
        }
    }

    pub const fn token_id(self) -> u64 {
        self.token
    }

    pub const fn domain(self) -> u64 {
        self.domain
    }

    pub const fn type_(self) -> u64 {
        self.type_
    }

    pub const fn protocol(self) -> u64 {
        self.protocol
    }
}

impl KernelHandle {
    pub(crate) fn token(&self) -> HandleToken {
        match self {
            Self::Job(job) => {
                let Some(token) = job.handle_token() else {
                    panic!(
                        "user::handles: job descriptor {:?} requires a nonzero generation",
                        job
                    );
                };
                token
            }
            Self::Console(console) => {
                let id = console.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: console open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::Device(device) => HandleToken::new(HandleOwner::Io, device.token_id()),
            Self::Epoll(epoll) => HandleToken::new(HandleOwner::Compat, epoll.token_id()),
            Self::EventFd(eventfd) => {
                let id = eventfd.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: eventfd open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::SyncFile(fence) => {
                let id = fence.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: sync_file open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::TimerFd(timerfd) => {
                let id = timerfd.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: timerfd open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::Pipe(pipe) => {
                let id = pipe.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: pipe open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::InetSocket(socket) => HandleToken::from_nonreusable_open_description(
                HandleOwner::Compat,
                socket.token_id(),
            )
            .unwrap_or_else(|| HandleToken::new(HandleOwner::Compat, socket.token_id())),
            Self::Kcov(kcov) => HandleToken::new(HandleOwner::Compat, kcov.token_id()),
            Self::Memfd(memfd) => HandleToken::new(HandleOwner::Compat, memfd.token_id()),
            Self::RemoteVfs(remote) => {
                let id = remote.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Io, id)
                else {
                    panic!(
                        "user::handles: remote VFS open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::KernelVfs(kv) => {
                HandleToken::from_nonreusable_open_description(HandleOwner::Compat, kv.token_id())
                    .unwrap_or_else(|| HandleToken::new(HandleOwner::Compat, kv.token_id()))
            }
            Self::UnixSocket(socket) => {
                let id = socket.token_id();
                let Some(token) =
                    HandleToken::from_nonreusable_open_description(HandleOwner::Ps, id)
                else {
                    panic!(
                        "user::handles: unix socket open-description token {id} must be nonzero and nonreusable"
                    );
                };
                token
            }
            Self::VfsDirectory(directory) => {
                HandleToken::new(HandleOwner::Io, directory.token_id())
            }
            Self::DisplaySurface(surface) => {
                HandleToken::new(HandleOwner::Io, surface.generation())
            }
            Self::DeviceBuffer(buffer) => HandleToken::new(HandleOwner::DeviceBuffer, buffer.identity().allocation),
            Self::VirtgpuPrime(prime) => HandleToken::new(HandleOwner::Io, prime.token_id()),
        }
    }

    /// Canonical, non-pointer open-file-description identity key for Linux
    /// `kcmp(KCMP_FILE)`. Clones created by `dup`/`dup2`/`dup3`/`F_DUPFD` or
    /// `SCM_RIGHTS` share the exact same key; independent opens differ.
    pub fn open_description_key(&self) -> (u8, u8, u64) {
        let variant = match self {
            Self::Job(_) => 1,
            Self::Console(_) => 2,
            Self::Device(_) => 3,
            Self::Epoll(_) => 4,
            Self::EventFd(_) => 5,
            Self::SyncFile(_) => 6,
            Self::TimerFd(_) => 7,
            Self::InetSocket(_) => 8,
            Self::Kcov(_) => 9,
            Self::Memfd(_) => 10,
            Self::Pipe(_) => 11,
            Self::RemoteVfs(_) => 12,
            Self::KernelVfs(_) => 13,
            Self::UnixSocket(_) => 14,
            Self::VfsDirectory(_) => 15,
            Self::DisplaySurface(_) => 16,
            Self::DeviceBuffer(_) => 17,
            Self::VirtgpuPrime(_) => 18,
        };
        let token = self.token();
        (variant, token.owner() as u8, token.object_id())
    }

    #[cfg(test)]
    pub fn console_stream(&self) -> Option<ConsoleStreamKind> {
        match self {
            Self::Console(console) => Some(console.stream()),
            _ => None,
        }
    }

    pub const fn device_handle(&self) -> Option<DeviceHandle> {
        match self {
            Self::Device(handle) => Some(*handle),
            _ => None,
        }
    }

    pub fn default_rights(&self, status_flags: u64) -> HandleRights {
        match self {
            // Rewrapping a raw object must not recreate attenuated authority.
            Self::Job(_) => HandleRights::Job(JobHandleRights::empty()),
            Self::Console(_) => HandleRights::Console,
            Self::Device(device) => {
                let mut rights = DeviceHandleRights::READ
                    .union(DeviceHandleRights::IOCTL)
                    .union(DeviceHandleRights::MAP)
                    .union(DeviceHandleRights::TRANSFER);
                if matches!(
                    device.access_kind(),
                    crate::io::device::DeviceAccessKind::Native
                ) {
                    rights = rights
                        .union(DeviceHandleRights::WRITE)
                        .union(DeviceHandleRights::ADMIN);
                }
                HandleRights::Device(rights)
            }
            Self::Epoll(_) => HandleRights::Epoll,
            Self::EventFd(_) => HandleRights::File(
                FileHandleRights::READ.union(FileHandleRights::WRITE),
            ),
            Self::TimerFd(_) => HandleRights::File(FileHandleRights::READ),
            Self::SyncFile(_) => HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER)),
            Self::Pipe(pipe) => {
                let access = match pipe.role() {
                    crate::user::pipe::PipeRole::Read => FileHandleRights::READ,
                    crate::user::pipe::PipeRole::Write => FileHandleRights::WRITE,
                };
                HandleRights::File(access.union(FileHandleRights::TRANSFER))
            },
            Self::InetSocket(_) => HandleRights::Socket(
                SocketHandleRights::SEND
                    .union(SocketHandleRights::RECV)
                    .union(SocketHandleRights::TRANSFER),
            ),
            Self::Kcov(_) => HandleRights::Memfd(file_rights_from_status_flags(status_flags)),
            Self::Memfd(_) => HandleRights::Memfd(file_rights_from_status_flags(status_flags)),
            Self::RemoteVfs(remote) => match remote.kind() {
                RemoteVfsHandleKind::File => {
                    HandleRights::File(file_rights_from_status_flags(status_flags))
                }
                RemoteVfsHandleKind::Directory if status_flags & linux_abi::O_PATH != 0 => {
                    HandleRights::File(FileHandleRights::TRANSFER)
                }
                RemoteVfsHandleKind::Directory => {
                    HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER))
                }
                RemoteVfsHandleKind::Device if status_flags & linux_abi::O_PATH != 0 => {
                    HandleRights::File(FileHandleRights::TRANSFER)
                }
                RemoteVfsHandleKind::Device => HandleRights::File(
                    FileHandleRights::READ
                        .union(FileHandleRights::WRITE)
                        .union(FileHandleRights::TRANSFER),
                ),
                RemoteVfsHandleKind::Inotify => {
                    HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER))
                }
            },
            Self::KernelVfs(kv) => match kv.kind() {
                RemoteVfsHandleKind::File => {
                    HandleRights::File(file_rights_from_status_flags(status_flags))
                }
                RemoteVfsHandleKind::Directory if status_flags & linux_abi::O_PATH != 0 => {
                    HandleRights::File(FileHandleRights::TRANSFER)
                }
                RemoteVfsHandleKind::Directory => {
                    HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER))
                }
                RemoteVfsHandleKind::Device if status_flags & linux_abi::O_PATH != 0 => {
                    HandleRights::File(FileHandleRights::TRANSFER)
                }
                RemoteVfsHandleKind::Device => HandleRights::File(
                    FileHandleRights::READ
                        .union(FileHandleRights::WRITE)
                        .union(FileHandleRights::TRANSFER),
                ),
                RemoteVfsHandleKind::Inotify => {
                    HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER))
                }
            },
            Self::UnixSocket(_) => HandleRights::Socket(
                SocketHandleRights::SEND
                    .union(SocketHandleRights::RECV)
                    .union(SocketHandleRights::PASS_FD)
                    .union(SocketHandleRights::TRANSFER),
            ),
            Self::VfsDirectory(_) => {
                HandleRights::File(FileHandleRights::READ.union(FileHandleRights::TRANSFER))
            }
            Self::DeviceBuffer(buffer) => {
                let mut rights = SharedRegionRights::empty();
                if buffer.rights().contains(BufferRights::READ) {
                    rights = rights.union(SharedRegionRights::READ).union(SharedRegionRights::MAP);
                }
                if buffer.rights().contains(BufferRights::WRITE) {
                    rights = rights.union(SharedRegionRights::WRITE);
                }
                if buffer.rights().contains(BufferRights::TRANSFER) {
                    rights = rights.union(SharedRegionRights::TRANSFER);
                }
                HandleRights::DeviceBuffer(rights)
            },
            Self::DisplaySurface(_) => HandleRights::DisplaySurface(
                SharedRegionRights::READ
                    .union(SharedRegionRights::WRITE)
                    .union(SharedRegionRights::MAP),
            ),
            Self::VirtgpuPrime(_) => HandleRights::VirtgpuPrime(
                SharedRegionRights::READ.union(SharedRegionRights::TRANSFER),
            ),
        }
    }

    /// Returns `true` if this handle owns a kernel-local
    /// [`crate::user::local_wait::LocalDescription`] reference count (`Pipe`,
    /// `EventFd`, `TimerFd`, `SyncFile`, `UnixSocket`, or `Epoll`).
    pub const fn is_local_descriptor_ref_kind(&self) -> bool {
        matches!(
            self,
            Self::Pipe(_)
                | Self::EventFd(_)
                | Self::TimerFd(_)
                | Self::SyncFile(_)
                | Self::UnixSocket(_)
                | Self::Epoll(_)
        )
    }

    /// Attempts to retain one fd-table reference for a kernel-local open
    /// description.
    ///
    /// Returns `None` when this handle is not a local-ref kind, `Some(true)`
    /// when a live reference was retained, and `Some(false)` when the
    /// description has already reached its closed zero-reference state.
    pub fn try_acquire_local_descriptor_ref(&self) -> Option<bool> {
        match self {
            Self::Pipe(pipe) => Some(pipe.try_acquire_descriptor_reference()),
            Self::EventFd(eventfd) => Some(eventfd.try_acquire_descriptor_reference()),
            Self::TimerFd(timerfd) => Some(timerfd.try_acquire_descriptor_reference()),
            Self::SyncFile(fence) => Some(fence.try_acquire_descriptor_reference()),
            Self::UnixSocket(sock) => Some(sock.try_acquire_descriptor_reference()),
            Self::Epoll(epoll) => Some(epoll.try_acquire_descriptor_reference()),
            _ => None,
        }
    }

    /// Releases one fd-table reference for a kernel-local open description and
    /// returns the wake, epoll-purge, and drained-handle effects to execute
    /// outside all locks.
    ///
    /// Returns `None` when this handle is not a local-ref kind. For
    /// `UnixSocket`, unread `SCM_RIGHTS` and unaccepted sockets are returned in
    /// `Final::drained` for iterative (non-recursive) release by the caller.
    pub fn release_local_descriptor_ref(
        &self,
    ) -> Option<crate::user::local_wait::LocalReleaseEffects> {
        match self {
            Self::Pipe(pipe) => Some(pipe.release_descriptor_reference_effects()),
            Self::EventFd(eventfd) => Some(eventfd.release_descriptor_reference_effects()),
            Self::TimerFd(timerfd) => Some(timerfd.release_descriptor_reference_effects()),
            Self::SyncFile(fence) => Some(fence.release_descriptor_reference_effects()),
            Self::UnixSocket(sock) => Some(sock.release_descriptor_reference_effects()),
            Self::Epoll(epoll) => Some(epoll.release_descriptor_reference_effects()),
            _ => None,
        }
    }

    pub fn supports_descriptor_transfer(&self, rights: HandleRights) -> bool {
        matches!(
            self,
            Self::Job(_)
                | Self::UnixSocket(_)
                | Self::Memfd(_)
                | Self::Pipe(_)
                | Self::VfsDirectory(_)
                | Self::Device(_)
                | Self::RemoteVfs(_)
                | Self::KernelVfs(_)
                | Self::DeviceBuffer(_)
                | Self::VirtgpuPrime(_)
                | Self::SyncFile(_)
        ) && rights.allows_transfer()
    }
}

fn file_rights_from_status_flags(status_flags: u64) -> FileHandleRights {
    let mut rights = FileHandleRights::TRANSFER;
    if status_flags & linux_abi::O_PATH != 0 {
        return rights;
    }
    match status_flags & linux_abi::O_ACCMODE {
        linux_abi::O_WRONLY => rights = rights.union(FileHandleRights::WRITE),
        linux_abi::O_RDWR => {
            rights = rights
                .union(FileHandleRights::READ)
                .union(FileHandleRights::WRITE);
        }
        _ => rights = rights.union(FileHandleRights::READ),
    }
    if status_flags & linux_abi::O_APPEND != 0 {
        rights = rights.union(FileHandleRights::APPEND);
    }
    if status_flags & linux_abi::O_NONBLOCK != 0 {
        rights = rights.union(FileHandleRights::NONBLOCK);
    }
    rights
}

#[cfg(test)]
mod local_ref_tests {
    use super::*;
    use crate::user::local_wait::LocalReleaseEffects;
    use rustos_user_abi::syscall::WAITSET_PROVIDER_KERNEL;

    #[test]
    fn kernel_handle_local_descriptor_ref_helpers_cover_all_six_local_and_non_local_kinds() {
        let (pipe_r, pipe_w) = PipeHandle::new_pair(None, false).unwrap();
        pipe_r.mark_epoll_registered();
        let eventfd = EventFdHandle::new(0, false, false).unwrap();
        eventfd.mark_epoll_registered();
        let timerfd =
            TimerFdHandle::new_in_group(linux_abi::CLOCK_MONOTONIC as u32, false, None).unwrap();
        timerfd.mark_epoll_registered();
        let sync_file = SyncFileHandle::completed([0; 32], 1, None).unwrap();
        sync_file.mark_epoll_registered();
        let unix = UnixSocketHandle::new(
            crate::user::unix_socket::UnixSocketType::Stream,
            false,
            crate::user::socket::SocketCredentials::new(1, 0, 0),
            None,
        )
        .unwrap();
        unix.mark_epoll_registered();
        let epoll = EpollHandle::create(None).unwrap();

        let local_handles = [
            (KernelHandle::Pipe(pipe_r.clone()), Some((WAITSET_PROVIDER_KERNEL, pipe_r.token_id()))),
            (KernelHandle::EventFd(eventfd.clone()), Some((WAITSET_PROVIDER_KERNEL, eventfd.token_id()))),
            (KernelHandle::TimerFd(timerfd.clone()), Some((WAITSET_PROVIDER_KERNEL, timerfd.token_id()))),
            (KernelHandle::SyncFile(sync_file.clone()), Some((WAITSET_PROVIDER_KERNEL, sync_file.token_id()))),
            (KernelHandle::UnixSocket(unix.clone()), Some((WAITSET_PROVIDER_KERNEL, unix.token_id()))),
            (KernelHandle::Epoll(epoll.clone()), None),
        ];

        for (handle, expected_purge) in local_handles {
            assert!(handle.is_local_descriptor_ref_kind());
            assert_eq!(handle.try_acquire_local_descriptor_ref(), Some(true));
            assert!(matches!(
                handle.release_local_descriptor_ref(),
                Some(LocalReleaseEffects::StillOpen)
            ));
            match handle.release_local_descriptor_ref() {
                Some(LocalReleaseEffects::Final { epoll_purge, drained, .. }) => {
                    assert_eq!(epoll_purge, expected_purge);
                    assert!(drained.is_empty());
                }
                other => panic!("expected final local release, got {other:?}"),
            }
            assert_eq!(handle.try_acquire_local_descriptor_ref(), Some(false));
        }

        assert!(pipe_w.release_descriptor_reference().last);

        let console = ConsoleHandle::new(ConsoleStreamKind::Input);
        let non_local_handles = [
            KernelHandle::Job(crate::multitask::ROOT_JOB),
            KernelHandle::Console(console.clone()),
            KernelHandle::Device(DeviceHandle::with_access(
                kernel_object::api::device::DeviceId::Display,
                crate::io::device::DeviceAccessKind::Native,
            )),
            KernelHandle::InetSocket(InetSocketHandle::new(2, 1, 0).unwrap()),
            KernelHandle::VfsDirectory(VfsDirectoryHandle::new("/nonlocal".into(), alloc::vec![])),
            KernelHandle::RemoteVfs(
                RemoteVfsHandle::new(1, RemoteVfsHandleKind::File, "/nonlocal".into(), 0, 0)
                    .unwrap(),
            ),
        ];
        for handle in non_local_handles {
            assert!(!handle.is_local_descriptor_ref_kind());
            assert_eq!(handle.try_acquire_local_descriptor_ref(), None);
            assert!(handle.release_local_descriptor_ref().is_none());
        }
        assert!(console.release_descriptor_reference());
    }
}
