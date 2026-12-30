//! Per-open-file render state, policy accounting, request ownership guard,
//! dead-context reaping, `mmap` lookup, and ioctl dispatch.
//!
//! - **Owner:** `virtgpu_render` holds one [`RenderFile`] per open description,
//!   charging GPU/visible bytes and submit rate against its `RenderPolicyGrant`.
//! - **Boundary:** Serializes requests per file via [`Busy`]; `map_buffer_object`
//!   pins shadow pages via `MemfdMappingHold` without taking `busy`.
//! - **Lifecycle:** `allocate_context_id` issues monotonic non-zero IDs; `Drop`
//!   enqueues teardown work into `DEAD_CONTEXTS` because drop cannot sleep;
//!   [`reap_dead_contexts`] sends `CONTEXT_DESTROY` and releases the `devmgrd`
//!   lease.
//! - **Concurrency:** `Busy` uses Acquire/Release CAS and spin-pause; `inner`
//!   and `profile` mutexes are never held across blocking channel RPCs.
//! - **Failure:** Lost contexts reject non-close ioctls and `mmap` with `EIO`;
//!   unsupported ioctls return `ENOTTY`; policy caps return `ENOMEM`/`EAGAIN`.
//! - **Forbidden:** Never sleep in `RenderFile::drop`; never recycle context
//!   IDs or mmap offsets after `GEM_CLOSE`.
//! - **Evidence:** Map-offset non-aliasing and policy-grant caps are unit-tested
//!   in `virtgpu_render/tests.rs`.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc;
use kernel_ps::api::MemfdMappingHold;
use kernel_ps::api::pool_lease::{self, LeaseId};

use super::profile;
use super::uapi::{
    DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_GET_CAP, DRM_IOCTL_PRIME_FD_TO_HANDLE,
    DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_VERSION, DRM_IOCTL_VIRTGPU_CONTEXT_INIT,
    DRM_IOCTL_VIRTGPU_EXECBUFFER, DRM_IOCTL_VIRTGPU_GETPARAM, DRM_IOCTL_VIRTGPU_GET_CAPS,
    DRM_IOCTL_VIRTGPU_MAP, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, DRM_IOCTL_VIRTGPU_RESOURCE_INFO,
    DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST,
    DRM_IOCTL_VIRTGPU_WAIT, EAGAIN, EBUSY, EINVAL, EIO, ENOMEM, ENOTTY, NANOS_PER_SECOND, PAGE,
    backing_errno, errno, ioctl_get_cap, ioctl_version, now_ns, round_up_page,
};
use super::super::amdgpu_render::pool_errno;
use super::super::device::DeviceSysopError;
use super::super::render_node::{RenderMapTarget, RenderMapping, RenderMappingHold, RenderPolicyGrant};
use crate::multitask::MemfdHandle;

/// Fixed-size guest backing. The memfd is internal, never installed as an fd.
#[derive(Clone)]
pub(super) struct Shadow {
    pub(super) backing: MemfdHandle,
    pub(super) len: usize,
}

/// CPU-visible backing of a buffer object: either a direct DVM pool lease
/// (`BO_SHARE`, zero shadow copy) or a private Ring0 shadow memfd fallback
/// when no GPU pool is active.
#[derive(Clone)]
pub(super) enum ObjectBacking {
    Shadow(Shadow),
    Pool(LeaseId),
}

/// One published channel call of this file and when it was published.
pub(super) struct PendingRpc {
    pub(super) call: gpu_rpc::GpuRpcCall,
    pub(super) started_ns: u64,
    pub(super) payload_bytes: usize,
}

pub(super) struct PendingExec {
    pub(super) fence: Arc<super::rpc::SharedGpuFence>,
    pub(super) handles: Vec<u32>,
}

pub(super) struct ExecShadowChunk {
    pub(super) shadow: Shadow,
    pub(super) args: [u64; 12],
    pub(super) uploaded: Option<Vec<u8>>,
}

#[derive(Clone)]
pub(super) struct BufferObject {
    pub(super) res_handle: u32,
    /// `VIRGL_BIND_*` from creation; `None` for an imported object.
    pub(super) bind: Option<u32>,
    /// True once exported or imported via PRIME; disables EXECBUFFER upload
    /// pipelining so a failed upload cannot run a submit on shared backing.
    pub(super) shared_prime: bool,
    pub(super) map_offset: u64,
    pub(super) size: u64,
    pub(super) target: u32,
    pub(super) format: u32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) stride: u32,
    pub(super) backing: Option<ObjectBacking>,
}

pub(super) struct Inner {
    pub(super) context_initialized: bool,
    pub(super) lost: bool,
    pub(super) faulted: bool,
    pub(super) provider_generation: Option<u64>,
    pub(super) grant: RenderPolicyGrant,
    pub(super) gpu_bytes: u64,
    pub(super) visible_bytes: u64,
    pub(super) submit_window_start_ns: u64,
    pub(super) submit_window_count: u32,
    pub(super) next_map_offset: u64,
    pub(super) objects: BTreeMap<u32, BufferObject>,
    pub(super) pending_execs: VecDeque<PendingExec>,
}

impl Inner {
    pub(super) fn reserve_map_offset(&mut self) -> Result<u64, DeviceSysopError> {
        let offset = self.next_map_offset;
        self.next_map_offset = offset
            .checked_add(PAGE)
            .filter(|next| *next <= i64::MAX as u64)
            .ok_or_else(|| {
                log_quota_refusal("map_offset", offset, i64::MAX as u64, PAGE);
                errno(ENOMEM)
            })?;
        Ok(offset)
    }

    pub(super) fn admit_resource(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        if self.objects.len() >= self.grant.max_buffer_objects {
            log_quota_refusal(
                "objects",
                self.objects.len() as u64,
                self.grant.max_buffer_objects as u64,
                1,
            );
            return Err(errno(ENOMEM));
        }
        let next = self
            .gpu_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_gpu_bytes)
            .ok_or_else(|| {
                log_quota_refusal("gpu_bytes", self.gpu_bytes, self.grant.max_gpu_bytes, bytes);
                errno(ENOMEM)
            })?;
        self.gpu_bytes = next;
        Ok(())
    }

    pub(super) fn refund_resource(&mut self, bytes: u64) {
        self.gpu_bytes = self.gpu_bytes.saturating_sub(bytes);
    }

    pub(super) fn admit_visible(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        let next = self
            .visible_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_visible_bytes)
            .ok_or_else(|| {
                log_quota_refusal(
                    "visible_bytes",
                    self.visible_bytes,
                    self.grant.max_visible_bytes,
                    bytes,
                );
                errno(ENOMEM)
            })?;
        self.visible_bytes = next;
        Ok(())
    }

    pub(super) fn admit_submit(&mut self, now_ns: u64) -> Result<(), DeviceSysopError> {
        if self.submit_window_count == 0 && self.submit_window_start_ns == 0 {
            self.submit_window_start_ns = now_ns;
        } else if now_ns.saturating_sub(self.submit_window_start_ns) >= NANOS_PER_SECOND {
            self.submit_window_start_ns = now_ns;
            self.submit_window_count = 0;
        }
        if self.submit_window_count >= self.grant.max_submits_per_sec {
            return Err(errno(EAGAIN));
        }
        self.submit_window_count = self.submit_window_count.saturating_add(1);
        Ok(())
    }
}

/// Per-open-file render state (see the module documentation).
pub(crate) struct RenderFile {
    pub(super) context: u32,
    pub(super) busy: AtomicBool,
    pub(super) inner: nucleus_core::util::lockdep::TrackedSpinLock<
        Inner,
        { nucleus_core::util::lockdep::LockClass::CompatGpuRenderState as u8 },
    >,
    pub(super) profile: nucleus_core::util::lockdep::TrackedSpinLock<
        profile::Profile,
        { nucleus_core::util::lockdep::LockClass::CompatGpuRenderProfile as u8 },
    >,
}

struct DeadRenderContext {
    context: u32,
    lease_token: u64,
    devmgrd_epoch: u64,
    faulted: bool,
    ctx_ring_slot: Option<u32>,
}

const MAX_DEAD_CONTEXTS: usize = 4096;

/// DVM contexts whose owning file was dropped and still need `CONTEXT_DESTROY`
/// plus Ring3 lease/strike accounting in `devmgrd`.
static DEAD_CONTEXTS: nucleus_core::util::lockdep::TrackedSpinLock<
    Vec<DeadRenderContext>,
    { nucleus_core::util::lockdep::LockClass::CompatGpuDeadContexts as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(Vec::new());
static DEAD_CONTEXT_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static NEXT_CONTEXT: AtomicU32 = AtomicU32::new(1);
static RENDER_IOCTL_ERROR_LOGS: AtomicU32 = AtomicU32::new(0);
static RENDER_QUOTA_ERROR_LOGS: AtomicU32 = AtomicU32::new(0);

fn log_quota_refusal(kind: &str, current: u64, limit: u64, requested: u64) {
    if RENDER_QUOTA_ERROR_LOGS.fetch_add(1, Ordering::Relaxed) < 24 {
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!(
                "virtgpu-render: quota refused kind={kind} current={current} limit={limit} requested={requested}"
            )
            .as_bytes(),
        );
    }
}

/// Queue a closed render file of another backend for `CONTEXT_DESTROY` and
/// the Ring3 lease/strike accounting [`reap_dead_contexts`] performs.
pub(in crate::user::sysops) fn queue_dead_context(
    context: u32,
    lease_token: u64,
    devmgrd_epoch: u64,
    faulted: bool,
) {
    queue_dead_context_with_ring(context, lease_token, devmgrd_epoch, faulted, None);
}

pub(in crate::user::sysops) fn queue_dead_context_with_ring(
    context: u32,
    lease_token: u64,
    devmgrd_epoch: u64,
    faulted: bool,
    ctx_ring_slot: Option<u32>,
) {
    if context != 0 || lease_token != 0 || ctx_ring_slot.is_some() {
        let item = DeadRenderContext {
            context,
            lease_token,
            devmgrd_epoch,
            faulted,
            ctx_ring_slot,
        };
        let mut spare: Vec<DeadRenderContext> = Vec::new();
        let mut item = Some(item);
        let mut dropped_reason: Option<(&'static str, u64)> = None;
        loop {
            let needed = {
                let mut queue = DEAD_CONTEXTS.lock();
                if queue.len() >= MAX_DEAD_CONTEXTS {
                    dropped_reason = Some(("dead_contexts_cap", queue.len() as u64));
                    0
                } else if queue.len() == queue.capacity() {
                    if spare.capacity() <= queue.len() {
                        queue.len().saturating_mul(2).clamp(16, MAX_DEAD_CONTEXTS)
                    } else {
                        spare.clear();
                        spare.append(&mut queue);
                        core::mem::swap(&mut spare, &mut queue);
                        queue.push(item.take().expect("dead context item"));
                        DEAD_CONTEXT_COUNT.store(queue.len(), Ordering::Release);
                        0
                    }
                } else {
                    queue.push(item.take().expect("dead context item"));
                    DEAD_CONTEXT_COUNT.store(queue.len(), Ordering::Release);
                    0
                }
            };
            if needed == 0 {
                break;
            }
            if spare.try_reserve_exact(needed.saturating_sub(spare.len())).is_err() {
                dropped_reason = Some(("dead_contexts_oom", needed as u64));
                break;
            }
        }
        drop(spare);
        if let Some((kind, current)) = dropped_reason {
            log_quota_refusal(kind, current, MAX_DEAD_CONTEXTS as u64, 1);
        }
        crate::multitask::kick_service_cleanup();
    }
}

/// Reserve a monotonic non-zero context identifier for a new render open.
pub(crate) fn allocate_context_id() -> Option<u32> {
    // Do not recycle an ID: the worker may still hold a timed-out or
    // closing context.
    NEXT_CONTEXT
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
        .ok()
}

impl RenderFile {
    pub(in crate::user::sysops) fn new_with_grant(context: u32, grant: RenderPolicyGrant) -> Self {
        Self {
            context,
            busy: AtomicBool::new(false),
            inner: nucleus_core::util::lockdep::TrackedSpinLock::new(Inner {
                context_initialized: false,
                lost: context == 0,
                faulted: false,
                provider_generation: None,
                grant,
                gpu_bytes: 0,
                visible_bytes: 0,
                submit_window_start_ns: 0,
                submit_window_count: 0,
                next_map_offset: PAGE,
                objects: BTreeMap::new(),
                pending_execs: VecDeque::new(),
            }),
            profile: nucleus_core::util::lockdep::TrackedSpinLock::new(profile::Profile::default()),
        }
    }
}

impl Drop for RenderFile {
    fn drop(&mut self) {
        let inner = self.inner.get_mut();
        {
            // Leaf lock; dropping a file runs under handle-table locks.
            let mut pool = pool_lease::pool();
            for object in core::mem::take(&mut inner.objects).into_values() {
                if let Some(ObjectBacking::Pool(lease)) = object.backing {
                    pool.release(lease);
                }
            }
        }
        inner.gpu_bytes = 0;
        inner.visible_bytes = 0;
        queue_dead_context(
            self.context,
            inner.grant.lease_token,
            inner.grant.devmgrd_epoch,
            inner.faulted,
        );
        // Any live mmap independently retains and accounts its pages through
        // its MemfdMappingHold or PoolMappingHold.
    }
}

/// Holds the per-file request slot; released on drop on every path.
pub(in crate::user::sysops) struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    pub(in crate::user::sysops) fn acquire(flag: &'a AtomicBool) -> Self {
        // ORDERING: Acquire pairs with Release in `Drop::drop` so the next
        // request observes all prior per-file state updates before proceeding.
        while flag
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            gpu_rpc::pause();
        }
        Self(flag)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        // ORDERING: Release publishes completed operation state before clearing
        // the busy flag for the next contender in `Busy::acquire`.
        self.0.store(false, Ordering::Release);
    }
}

/// Sends `CONTEXT_DESTROY` and notifies `devmgrd` for at most `max_items`
/// closed render files, returning how many were drained.
pub(crate) fn reap_dead_contexts_bounded(max_items: usize) -> usize {
    if max_items == 0 || DEAD_CONTEXT_COUNT.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let mut reaped = 0usize;
    while reaped < max_items {
        let Some(dead) = ({
            let mut queue = DEAD_CONTEXTS.lock();
            let item = queue.pop();
            DEAD_CONTEXT_COUNT.store(queue.len(), Ordering::Release);
            item
        }) else {
            return reaped;
        };
        if dead.context != 0 {
            // The worker lazily opened a render fd for this context; a failure
            // (channel gone) leaves nothing more to release on this side.
            let _ = gpu_rpc::call(
                dead.context,
                wire::DVM_GPU_RPC_OP_CONTEXT_DESTROY,
                [0; 12],
                &[],
                &mut [],
            );
            gpu_rpc::fence_release_context(dead.context);
        }
        if let Some(slot) = dead.ctx_ring_slot {
            gpu_rpc::release_ctx_ring_slot(slot);
        }
        crate::user::syscall::linux::release_render_lease_via_devmgrd(
            dead.lease_token,
            dead.devmgrd_epoch,
            dead.context,
            dead.faulted,
        );
        reaped += 1;
    }
    reaped
}

/// Handle the virtio UAPI for an already pinned, admitted render description.
pub(in crate::user::sysops) fn ioctl(
    file: &RenderFile,
    process_id: u64,
    request: u64,
    arg: u64,
) -> Result<u64, DeviceSysopError> {
    if request == DRM_IOCTL_VERSION {
        return ioctl_version(arg);
    }
    if request == DRM_IOCTL_GET_CAP {
        return ioctl_get_cap(arg);
    }
    // A logical operation can span multiple RPCs. Context and GEM custody
    // cover the whole operation, including mapped-shadow upload/readback.
    let requested_ns = now_ns();
    let _operation = Busy::acquire(&file.busy);
    let started_ns = now_ns();
    if file.inner.lock().lost && request != DRM_IOCTL_GEM_CLOSE {
        return Err(errno(EIO));
    }
    let result = match request {
        DRM_IOCTL_GEM_CLOSE => file.gem_close(arg),
        DRM_IOCTL_VIRTGPU_GETPARAM => file.getparam(arg),
        DRM_IOCTL_VIRTGPU_GET_CAPS => file.get_caps(arg),
        DRM_IOCTL_VIRTGPU_CONTEXT_INIT => file.context_init(arg),
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE => file.resource_create(arg),
        DRM_IOCTL_VIRTGPU_RESOURCE_INFO => file.resource_info(arg),
        DRM_IOCTL_VIRTGPU_MAP => file.map(process_id, arg),
        DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST => file.transfer(process_id, true, arg),
        DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST => file.transfer(process_id, false, arg),
        DRM_IOCTL_VIRTGPU_EXECBUFFER => file.execbuffer(arg),
        DRM_IOCTL_VIRTGPU_WAIT => file.wait(arg),
        DRM_IOCTL_PRIME_HANDLE_TO_FD => file.prime_handle_to_fd(arg),
        DRM_IOCTL_PRIME_FD_TO_HANDLE => file.prime_fd_to_handle(arg),
        // Everything else (syncobj, blob ioctls) is not implemented by this node.
        _ => Err(errno(ENOTTY)),
    };
    drop(_operation);
    let finished_ns = now_ns();
    let op = match request {
        DRM_IOCTL_VIRTGPU_EXECBUFFER => profile::Op::Exec,
        DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST => profile::Op::TransferUp,
        DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST => profile::Op::TransferDown,
        DRM_IOCTL_VIRTGPU_MAP => profile::Op::Map,
        DRM_IOCTL_VIRTGPU_WAIT => profile::Op::Wait,
        DRM_IOCTL_VIRTGPU_RESOURCE_CREATE => profile::Op::Create,
        DRM_IOCTL_GEM_CLOSE => profile::Op::Close,
        DRM_IOCTL_PRIME_HANDLE_TO_FD => profile::Op::PrimeExport,
        DRM_IOCTL_PRIME_FD_TO_HANDLE => profile::Op::PrimeImport,
        _ => profile::Op::Other,
    };
    let line = {
        let mut profile = file.profile.lock();
        profile.record_op(
            op,
            process_id,
            started_ns.saturating_sub(requested_ns),
            finished_ns.saturating_sub(started_ns),
        );
        profile.take_due(file.context, finished_ns)
    };
    if let Some(line) = line {
        nucleus_core::debug::write_debugcon_only_line(line.as_bytes());
    }
    if let Err(err) = result {
        // Routine non-blocking fence polls (`VIRTGPU_WAIT_NOWAIT`) return EBUSY;
        // do not let them exhaust the diagnostic cap and hide real failures.
        let expected_wait_busy =
            request == DRM_IOCTL_VIRTGPU_WAIT && matches!(err, DeviceSysopError::Errno(EBUSY));
        // Keep capability probes from crowding out actual frame failures.
        if !expected_wait_busy
            && matches!(
                request,
                DRM_IOCTL_VIRTGPU_RESOURCE_CREATE
                    | DRM_IOCTL_VIRTGPU_RESOURCE_INFO
                    | DRM_IOCTL_VIRTGPU_MAP
                    | DRM_IOCTL_VIRTGPU_EXECBUFFER
                    | DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST
                    | DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST
                    | DRM_IOCTL_VIRTGPU_WAIT
                    | DRM_IOCTL_PRIME_HANDLE_TO_FD
                    | DRM_IOCTL_PRIME_FD_TO_HANDLE
            )
            && RENDER_IOCTL_ERROR_LOGS.fetch_add(1, Ordering::Relaxed) < 24
        {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!(
                    "virtgpu-render: ioctl failed pid={process_id} request={request:#x} error={err:?}"
                )
                .as_bytes(),
            );
        }
    }
    result
}

/// Frames and a mapping hold for `mmap` of a buffer object at the offset a
/// previous `VIRTGPU_MAP` returned. The caller maps the frames and records
/// the hold with the mapping.
pub(in crate::user::sysops) fn map_buffer_object(
    file: &RenderFile,
    target: RenderMapTarget,
    offset: u64,
    len: u64,
    writable: bool,
) -> Result<RenderMapping, i64> {
    if !offset.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let backing = {
        let inner = file.inner.lock();
        if inner.lost {
            return Err(EIO);
        }
        let object = inner
            .objects
            .values()
            .find(|object| object.map_offset == offset)
            .ok_or(EINVAL)?;
        if len != round_up_page(object.size) {
            return Err(EINVAL);
        }
        // Pin before close can remove the object, without taking the ioctl
        // owner lock. mmap already holds the process mapping transaction.
        object.backing.clone().ok_or(EINVAL)?
    };
    match backing {
        ObjectBacking::Shadow(shadow) => {
            let (frames, hold) = shadow
                .backing
                .acquire_mapping(0, shadow.len, writable)
                .map_err(backing_errno)?;
            Ok(RenderMapping {
                frames,
                write_combine: false,
                hold: RenderMappingHold::Shadow(hold),
            })
        }
        ObjectBacking::Pool(lease) => {
            let mut pool = pool_lease::pool();
            let write_combine =
                pool.lease_cache(lease) == Some(driver_domain_protocol::DVM_GPU_POOL_CACHE_WC);
            let (frames, hold) = pool
                .admit_mapping(
                    lease,
                    0,
                    len,
                    target.pid,
                    target.process_generation,
                    target.mm_generation,
                )
                .map_err(pool_errno)?;
            Ok(RenderMapping {
                frames,
                write_combine,
                hold: RenderMappingHold::Pool(hold),
            })
        }
    }
}
