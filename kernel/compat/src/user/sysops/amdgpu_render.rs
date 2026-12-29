//! Compat Linux native render node (`/dev/dri/renderD128`) over DVM-owned GPU
//! memory.
//!
//! The Linux driver domain's amdgpu (or, in a test image, the pool simulator)
//! owns every buffer object: placement, tiling and GPU address spaces stay
//! native. RustOS exposes only the buffer-object subset an application needs
//! to reach CPU-visible memory and treats the DVM's description of that memory
//! as untrusted. See `docs/ai/chrome-gpu-amdgpu-tunnel-design.md` and
//! `docs/ai/chrome-gpu-a0v-pool-window.md`.
//!
//! - **Owner:** Ring0 compat mechanism; admission is `devmgrd` policy exactly
//!   as for the virtio backend.
//! - **State:** one [`RenderFile`] per open file description. It holds the DVM
//!   context id, a table of buffer objects and, per shared object, a lease in
//!   [`kernel_ps::api::pool_lease`].
//! - **Cost model:** `GEM_CREATE` is billed against the grant (object count and
//!   bytes) before the DVM is asked; only `GEM_MMAP` pins pages
//!   (`BO_SHARE`), validates the report, claims the pages and issues the mmap
//!   offset. `mmap` itself never calls the DVM, so it may run under the
//!   process-state lock.
//! - **Lease:** a mapping holds its lease until the unmap's TLB shootdown has
//!   completed. `GEM_CLOSE` or the last close of the file only stops *new*
//!   mappings; the DVM keeps the pages pinned until [`pump`] sends
//!   `BO_UNSHARE` after the last mapping is gone.
//! - **Provider restart:** [`pump`] revokes every lease of an older provider
//!   generation, force-unmaps the applications' mappings, and only then
//!   publishes `WINDOW_QUIESCENT` for the new generation.
//! - **Concurrency:** Fine-grained per-file locking replaces the old global
//!   `busy: AtomicBool` serializer. `inner` guards only the object table and
//!   accounting; `ring` guards only the lock-free per-context SPSC ring push /
//!   completion drain. Blocking waits (`WAIT_CS`, `SYNCOBJ_WAIT`) never stall
//!   concurrent submissions (`GEM_CREATE`, `VA`, `CS`, `GEM_MMAP`) on the same
//!   open DRM file.
//! - **UAPI & USWC:** Admits `GEM_CREATE` (including `CPU_GTT_USWC`),
//!   `GEM_MMAP`, `GEM_CLOSE`, `CTX`, `VA`, pointer-free `CS`, `WAIT_CS`,
//!   allowlisted `INFO`, and `SYNCOBJ_{CREATE,DESTROY,WAIT,RESET,SIGNAL}` with
//!   bounded inline handle-list marshaling (never forwarding user pointers).
//!   `BO_SHARE` reuses a per-file extent scratch buffer and threads the exact
//!   `WB`/`WC` cache attribute into `pool_lease` and `kernel-mm`.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, Ordering};

use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::{self, CtxInlineIoctl, CtxRing, GpuRpcError};
use kernel_ps::api::pool_lease::{self, LeaseId, PoolError};

use super::device::DeviceSysopError;
use super::render_node::{RenderMapTarget, RenderMapping, RenderMappingHold, RenderPolicyGrant};
use super::usermem;
use super::virtgpu_render::{errno, queue_dead_context_with_ring, rpc_error};

const EIO: i64 = 5;
const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
const ENODEV: i64 = 19;
const EINVAL: i64 = 22;
const ENOTTY: i64 = 25;
const ESTALE: i64 = 116;
const EOPNOTSUPP: i64 = 95;

const PAGE: u64 = wire::DVM_GPU_POOL_PAGE_BYTES;
/// Each handle owns a 256 MiB slice of the mmap offset space (the largest
/// shareable buffer), so an offset names `(handle, byte offset)` without a table.
const MAP_OFFSET_SHIFT: u32 = 28;
const MAP_OFFSET_MASK: u64 = (1 << MAP_OFFSET_SHIFT) - 1;
const GEM_CREATE_BYTES: usize = 32;
const GEM_HANDLE_BYTES: usize = 8;
const AMDGPU_CTX_BYTES: usize = 16;
const AMDGPU_GEM_VA_BYTES: usize = 64;
const AMDGPU_CS_BYTES: usize = 24;
const AMDGPU_WAIT_CS_BYTES: usize = 32;
const AMDGPU_INFO_BYTES: usize = 32;
const SYNCOBJ_CREATE_BYTES: usize = 8;
const SYNCOBJ_DESTROY_BYTES: usize = 8;
const SYNCOBJ_WAIT_BYTES: usize = 40;
const SYNCOBJ_ARRAY_BYTES: usize = 16;
const MAX_FORWARDED_BYTES: usize = 64;
const MAX_CACHED_SHARE_BUF: usize = 256 * 1024;
const MAX_STASHED_REPLIES: usize = wire::DVM_GPU_RPC_CTX_RING_DEPTH as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ContextInit {
    Absent,
    Creating,
    Ready,
}

struct BufferObject {
    bytes: u64,
    lease: Option<LeaseId>,
    sharing: bool,
}

struct Inner {
    context_init: ContextInit,
    lost: bool,
    faulted: bool,
    provider_generation: Option<u64>,
    grant: RenderPolicyGrant,
    gpu_bytes: u64,
    visible_bytes: u64,
    objects: BTreeMap<u32, BufferObject>,
    /// Reusable extent scratch buffer for `BO_SHARE` (avoids per-call alloc).
    share_buf: Vec<u8>,
}

struct RingState {
    ring: Option<CtxRing>,
    replies: BTreeMap<u64, wire::DvmGpuRpcInlineCompletion>,
}

impl Inner {
    fn admit_resource(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        if self.objects.len() >= self.grant.max_buffer_objects {
            return Err(errno(ENOMEM));
        }
        self.gpu_bytes = self
            .gpu_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_gpu_bytes)
            .ok_or(errno(ENOMEM))?;
        Ok(())
    }

    fn admit_visible(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        self.visible_bytes = self
            .visible_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_visible_bytes)
            .ok_or(errno(ENOMEM))?;
        Ok(())
    }
}

/// Per-open-file render state (see the module documentation).
pub(crate) struct RenderFile {
    context: u32,
    inner: nucleus_core::util::lockdep::TrackedSpinLock<
        Inner,
        { nucleus_core::util::lockdep::LockClass::CompatGpuRenderState as u8 },
    >,
    ring: nucleus_core::util::lockdep::TrackedSpinLock<
        RingState,
        { nucleus_core::util::lockdep::LockClass::CompatGpuRenderProfile as u8 },
    >,
    /// Lock-free completion-producer pointer and drain sequence so polling
    /// spins avoid `self.ring.lock()` until a completion actually arrives.
    cmp_prod_ptr: AtomicPtr<u64>,
    ctx_drain_seq: AtomicU64,
}

impl RenderFile {
    pub(super) fn new_with_grant(context: u32, grant: RenderPolicyGrant) -> Self {
        Self {
            context,
            inner: nucleus_core::util::lockdep::TrackedSpinLock::new(Inner {
                context_init: ContextInit::Absent,
                lost: context == 0,
                faulted: false,
                provider_generation: None,
                grant,
                gpu_bytes: 0,
                visible_bytes: 0,
                objects: BTreeMap::new(),
                share_buf: Vec::new(),
            }),
            ring: nucleus_core::util::lockdep::TrackedSpinLock::new(RingState {
                ring: None,
                replies: BTreeMap::new(),
            }),
            cmp_prod_ptr: AtomicPtr::new(core::ptr::null_mut()),
            ctx_drain_seq: AtomicU64::new(0),
        }
    }
}

impl Drop for RenderFile {
    fn drop(&mut self) {
        let ctx_ring_slot = self.ring.get_mut().ring.take().map(|ring| ring.slot());
        let inner = self.inner.get_mut();
        {
            // Leaf lock; dropping a file runs under handle-table locks.
            let mut pool = pool_lease::pool();
            for object in core::mem::take(&mut inner.objects).into_values() {
                if let Some(lease) = object.lease {
                    pool.release(lease);
                }
            }
        }
        inner.gpu_bytes = 0;
        inner.visible_bytes = 0;
        queue_dead_context_with_ring(
            self.context,
            inner.grant.lease_token,
            inner.grant.devmgrd_epoch,
            inner.faulted,
            ctx_ring_slot,
        );
    }
}

/// True when the worker serves the native/sim render-node backend (no virgl capsets).
pub(super) fn backend_selected() -> bool {
    gpu_rpc::pool_ready() && gpu_rpc::capset_mask() == 0
}

fn round_up_page(value: u64) -> Option<u64> {
    value.checked_add(PAGE - 1).map(|value| value & !(PAGE - 1))
}

fn user_error(_: crate::memory::paging::AddressSpaceError) -> DeviceSysopError {
    errno(EFAULT)
}

fn read_user_bytes(arg: u64, bytes: &mut [u8]) -> Result<(), DeviceSysopError> {
    if arg == 0 {
        return Err(DeviceSysopError::InvalidArgument);
    }
    usermem::copy_from_current_user_exact(arg, bytes).map_err(user_error)
}

fn write_user_bytes(arg: u64, bytes: &[u8]) -> Result<(), DeviceSysopError> {
    if arg == 0 {
        return Err(DeviceSysopError::InvalidArgument);
    }
    usermem::write_current_user_bytes(arg, bytes).map_err(user_error)
}

pub(super) fn pool_errno(error: PoolError) -> i64 {
    match error {
        PoolError::NotQuiescent => EAGAIN,
        PoolError::Exhausted | PoolError::Holders => ENOMEM,
        PoolError::Range => EINVAL,
        PoolError::Revoked | PoolError::Stale => ESTALE,
        PoolError::NoWindow
        | PoolError::WindowChanged
        | PoolError::Extents(_)
        | PoolError::Overlap
        | PoolError::CacheMismatch => EIO,
    }
}

/// Handle the native UAPI subset for an already pinned, admitted description.
/// No coarse per-file serializer is held: waits and submissions run concurrently.
pub(super) fn ioctl(file: &RenderFile, _process_id: u64, request: u64, arg: u64) -> Result<u64, DeviceSysopError> {
    let Ok(code) = u32::try_from(request) else {
        return Err(errno(ENOTTY));
    };
    if file.inner.lock().lost && code != wire::DRM_IOCTL_GEM_CLOSE {
        return Err(errno(EIO));
    }
    match code {
        wire::DRM_IOCTL_GEM_CLOSE => file.gem_close(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_CREATE => file.gem_create(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_MMAP => file.gem_mmap(arg),
        wire::DRM_IOCTL_AMDGPU_CTX => file.forward_value_ioctl(code, arg, AMDGPU_CTX_BYTES, true),
        wire::DRM_IOCTL_AMDGPU_GEM_VA => file.amdgpu_gem_va(arg),
        wire::DRM_IOCTL_AMDGPU_CS => file.amdgpu_cs(arg),
        wire::DRM_IOCTL_AMDGPU_WAIT_CS => file.forward_value_ioctl(code, arg, AMDGPU_WAIT_CS_BYTES, true),
        wire::DRM_IOCTL_AMDGPU_INFO => file.amdgpu_info(arg),
        wire::DRM_IOCTL_SYNCOBJ_CREATE => file.forward_value_ioctl(code, arg, SYNCOBJ_CREATE_BYTES, true),
        wire::DRM_IOCTL_SYNCOBJ_DESTROY => file.forward_value_ioctl(code, arg, SYNCOBJ_DESTROY_BYTES, true),
        wire::DRM_IOCTL_SYNCOBJ_WAIT => file.syncobj_wait(arg),
        wire::DRM_IOCTL_SYNCOBJ_RESET => file.syncobj_array(code, arg),
        wire::DRM_IOCTL_SYNCOBJ_SIGNAL => file.syncobj_array(code, arg),
        wire::DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD | wire::DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE => {
            Err(errno(EOPNOTSUPP))
        }
        code if is_sim_ioctl(code) && gpu_rpc::pool_sim() => file.forward_sim(code, arg),
        _ => Err(errno(ENOTTY)),
    }
}

fn is_sim_ioctl(code: u32) -> bool {
    matches!(
        code,
        wire::DVM_GPU_POOL_SIM_IOCTL_FILL
            | wire::DVM_GPU_POOL_SIM_IOCTL_VERIFY
            | wire::DVM_GPU_POOL_SIM_IOCTL_INFO
            | wire::DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER
            | wire::DVM_GPU_POOL_SIM_IOCTL_POISON_FREED
            | wire::DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT
            | wire::DVM_GPU_POOL_SIM_IOCTL_CACHE_INFO
    )
}

fn is_allowed_info_query(query: u32) -> bool {
    matches!(
        query,
        wire::AMDGPU_INFO_ACCEL_WORKING
            | wire::AMDGPU_INFO_HW_IP_INFO
            | wire::AMDGPU_INFO_FW_VERSION_QUERY
            | wire::AMDGPU_INFO_DEV_INFO
            | wire::AMDGPU_INFO_MEMORY
    )
}

impl RenderFile {
    fn lose(&self, faulted: bool) {
        let mut inner = self.inner.lock();
        inner.lost = true;
        if faulted {
            inner.faulted = true;
        }
    }

    /// One channel call under the enclosing ioctl's operation ownership.
    /// Returns the provider generation the reply was produced under.
    fn rpc(
        &self,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<(gpu_rpc::GpuRpcReply, u64), DeviceSysopError> {
        let expected_generation = {
            let inner = self.inner.lock();
            if inner.lost {
                return Err(errno(EIO));
            }
            inner.provider_generation.unwrap_or(0)
        };
        let (reply, observed) =
            match gpu_rpc::call_for_generation(expected_generation, self.context, op, args, payload, response) {
                Ok(result) => result,
                Err(error) => {
                    match error {
                        GpuRpcError::Invalid | GpuRpcError::NoFenceCredit => {}
                        GpuRpcError::Unavailable => self.lose(false),
                        GpuRpcError::Timeout | GpuRpcError::Protocol => self.lose(true),
                    }
                    return Err(rpc_error(error));
                }
            };
        {
            let mut inner = self.inner.lock();
            match inner.provider_generation {
                None => inner.provider_generation = Some(observed),
                Some(generation) if generation != observed => {
                    inner.lost = true;
                    return Err(errno(ENODEV));
                }
                Some(_) => {}
            }
        }
        if reply.status != wire::DVM_GPU_RPC_STATUS_OK {
            return Err(errno(i64::from(reply.status).saturating_abs()));
        }
        Ok((reply, observed))
    }

    fn ensure_context(&self) -> Result<(), DeviceSysopError> {
        loop {
            let state = {
                let mut inner = self.inner.lock();
                if inner.lost {
                    return Err(errno(EIO));
                }
                match inner.context_init {
                    ContextInit::Ready => return Ok(()),
                    ContextInit::Creating => ContextInit::Creating,
                    ContextInit::Absent => {
                        inner.context_init = ContextInit::Creating;
                        ContextInit::Absent
                    }
                }
            };
            if state == ContextInit::Creating {
                gpu_rpc::pause();
                continue;
            }
            // Piggyback a lock-free per-context SPSC ring slot on
            // `OP_CONTEXT_CREATE` (`args[1] = slot + 1`) so native `open()`
            // completes in one control-ring RPC instead of two. If the DVM
            // declines or all 64 slots are busy, calls fall back cleanly to
            // the global ring.
            let piggyback_slot = gpu_rpc::alloc_ctx_ring_slot();
            let mut args = [0; 12];
            args[0] = wire::DVM_GPU_RPC_CONTEXT_NATIVE;
            if let Some(slot) = piggyback_slot {
                args[1] = u64::from(slot) + 1;
            }
            let created = self.rpc(wire::DVM_GPU_RPC_OP_CONTEXT_CREATE, args, &[], &mut []);
            let (reply, generation) = match created {
                Ok(res) => res,
                Err(error) => {
                    if let Some(slot) = piggyback_slot {
                        gpu_rpc::release_ctx_ring_slot(slot);
                    }
                    self.inner.lock().context_init = ContextInit::Absent;
                    return Err(error);
                }
            };
            if let Some(slot) = piggyback_slot {
                if reply.results[0] != 0
                    && let Ok(ctx_ring) = gpu_rpc::ctx_ring_from_attach_reply(
                        slot,
                        self.context,
                        generation,
                        reply.results[0],
                        reply.results[1],
                    )
                {
                    let ptr = ctx_ring.cmp_producer_ptr().cast_mut();
                    let mut ring_state = self.ring.lock();
                    ring_state.replies.clear();
                    ring_state.ring = Some(ctx_ring);
                    self.cmp_prod_ptr.store(ptr, Ordering::Release);
                } else {
                    gpu_rpc::release_ctx_ring_slot(slot);
                }
            }
            self.inner.lock().context_init = ContextInit::Ready;
            return Ok(());
        }
    }

    fn take_reply_from_ctx_ring(
        &self,
        ticket: u64,
    ) -> Result<Option<wire::DvmGpuRpcInlineCompletion>, DeviceSysopError> {
        let mut ring_state = self.ring.lock();
        if let Some(reply) = ring_state.replies.remove(&ticket) {
            return Ok(Some(reply));
        }
        let RingState { ring, replies } = &mut *ring_state;
        let Some(ctx_ring) = ring.as_mut() else {
            return Err(errno(ENODEV));
        };
        let mut found = None;
        let drained = ctx_ring.drain_completions_while(|completion| {
            if completion.ticket == ticket {
                found = Some(completion);
                true
            } else if replies.len() < MAX_STASHED_REPLIES {
                replies.insert(completion.ticket, completion);
                true
            } else {
                false
            }
        });
        match drained {
            Ok(n) => {
                if n != 0 {
                    self.ctx_drain_seq.fetch_add(1, Ordering::Release);
                }
                Ok(found)
            }
            Err(error) => {
                drop(ring_state);
                match error {
                    GpuRpcError::Unavailable => self.lose(false),
                    GpuRpcError::Protocol | GpuRpcError::Timeout => self.lose(true),
                    _ => {}
                }
                Err(rpc_error(error))
            }
        }
    }

    /// Execute one inline `DRM_IOCTL` over the context's lock-free SPSC ring
    /// (bypassing global `STATE.lock()` and 1 MiB heap slot allocation).
    /// Returns `Ok(None)` when no context ring is attached.
    fn try_drm_ioctl_ctx_ring(
        &self,
        code: u32,
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<Option<usize>, DeviceSysopError> {
        if payload.len() > wire::DVM_GPU_RPC_INLINE_REQ_MAX_BYTES
            || response.len() > wire::DVM_GPU_RPC_INLINE_CMP_MAX_BYTES
        {
            return Ok(None);
        }
        let ticket = loop {
            let submitted = {
                let mut ring_state = self.ring.lock();
                let Some(ctx_ring) = ring_state.ring.as_mut() else {
                    return Ok(None);
                };
                if !ctx_ring.is_active() {
                    return Ok(None);
                }
                let mut tickets = [0u64; 1];
                match ctx_ring.submit_inline_batch(
                    &[CtxInlineIoctl {
                        cmd: code,
                        payload,
                        response_capacity: response.len() as u32,
                    }],
                    &mut tickets,
                    gpu_rpc::ring_doorbell_lockfree,
                ) {
                    Ok(1) => Ok(Some(tickets[0])),
                    Ok(_) => Ok(None),
                    Err(err) => Err(err),
                }
            };
            match submitted {
                Ok(Some(ticket)) => break ticket,
                Ok(None) => {
                    // Drain any completions that freed ring space, then yield.
                    let _ = self.take_reply_from_ctx_ring(0);
                    gpu_rpc::wait_ctx_ring_slice(|| {
                        let ring_state = self.ring.lock();
                        ring_state
                            .ring
                            .as_ref()
                            .is_none_or(|r| !r.is_active() || r.free_space().unwrap_or(1) > 0)
                    });
                }
                Err(GpuRpcError::Unavailable) => return Ok(None),
                Err(err) => {
                    self.lose(matches!(err, GpuRpcError::Protocol | GpuRpcError::Timeout));
                    return Err(rpc_error(err));
                }
            }
        };

        // Adaptive spin before parking on the shared IRQ wake epoch.
        // The wakeup predicate must never discard a matching completion:
        // store it in `reply_cell` so the caller observes it on return.
        let poll_start = crate::arch::rtc::monotonic_nanos();
        let deadline_ns = poll_start.saturating_add(30_000_000_000);
        let poll_deadline_ns = poll_start.saturating_add(gpu_rpc::rpc_poll_budget_ns());
        let cmp_ptr = self.cmp_prod_ptr.load(Ordering::Acquire);
        let load_cmp_prod = || -> Option<u64> {
            (!cmp_ptr.is_null()).then(|| {
                // SAFETY: permanent aperture mapping; cursor is 8-aligned.
                unsafe { core::sync::atomic::AtomicU64::from_ptr(cmp_ptr).load(Ordering::Acquire) }
            })
        };
        let mut last_prod = load_cmp_prod();
        let mut last_drain = self.ctx_drain_seq.load(Ordering::Acquire);
        let reply = {
            let mut got = self.take_reply_from_ctx_ring(ticket)?;
            if got.is_none() {
                let mut spin_iter = 0u32;
                let mut now_ns = poll_start;
                while now_ns < poll_deadline_ns {
                    for _ in 0..4 {
                        core::hint::spin_loop();
                    }
                    spin_iter = spin_iter.wrapping_add(1);
                    let cur_prod = load_cmp_prod();
                    let cur_drain = self.ctx_drain_seq.load(Ordering::Acquire);
                    if cur_prod != last_prod || cur_drain != last_drain || cur_prod.is_none() {
                        got = self.take_reply_from_ctx_ring(ticket)?;
                        if got.is_some() {
                            if spin_iter & 3 != 0 {
                                now_ns = crate::arch::rtc::monotonic_nanos();
                            }
                            gpu_rpc::record_rpc_poll_hit(now_ns.saturating_sub(poll_start));
                            break;
                        }
                        last_prod = cur_prod;
                        last_drain = self.ctx_drain_seq.load(Ordering::Acquire);
                    }
                    if spin_iter & 3 == 0 {
                        now_ns = crate::arch::rtc::monotonic_nanos();
                    }
                }
            }
            if got.is_none() {
                gpu_rpc::record_rpc_poll_miss();
            }
            let reply_cell: core::cell::Cell<
                Option<Result<wire::DvmGpuRpcInlineCompletion, DeviceSysopError>>,
            > = core::cell::Cell::new(None);
            while got.is_none() {
                if self.inner.lock().lost {
                    return Err(errno(EIO));
                }
                if self.ring.lock().ring.as_ref().is_none_or(|r| !r.is_active()) {
                    return Err(errno(EIO));
                }
                if crate::arch::rtc::monotonic_nanos() >= deadline_ns {
                    self.lose(true);
                    return Err(rpc_error(GpuRpcError::Timeout));
                }
                gpu_rpc::wait_ctx_ring_slice(|| {
                    if let Some(done) = reply_cell.take() {
                        reply_cell.set(Some(done));
                        return true;
                    }
                    if self.inner.lock().lost {
                        reply_cell.set(Some(Err(errno(EIO))));
                        return true;
                    }
                    if crate::arch::rtc::monotonic_nanos() >= deadline_ns {
                        reply_cell.set(Some(Err(rpc_error(GpuRpcError::Timeout))));
                        return true;
                    }
                    match self.take_reply_from_ctx_ring(ticket) {
                        Ok(Some(done)) => {
                            reply_cell.set(Some(Ok(done)));
                            true
                        }
                        Ok(None) => false,
                        Err(err) => {
                            reply_cell.set(Some(Err(err)));
                            true
                        }
                    }
                });
                if let Some(done) = reply_cell.take() {
                    got = Some(done?);
                } else {
                    got = self.take_reply_from_ctx_ring(ticket)?;
                }
            }
            got.unwrap()
        };
        if reply.status != wire::DVM_GPU_RPC_STATUS_OK {
            return Err(errno(i64::from(reply.status).saturating_abs()));
        }
        let produced = (reply.payload_bytes as usize).min(response.len());
        response[..produced].copy_from_slice(&reply.inline_data[..produced]);
        Ok(Some(produced))
    }

    /// Forward one whitelisted ioctl as its flattened struct. Uses the
    /// lock-free per-context SPSC inline ring whenever attached and in bounds.
    fn drm_ioctl(&self, code: u32, payload: &[u8], response: &mut [u8]) -> Result<usize, DeviceSysopError> {
        self.ensure_context()?;
        if let Some(produced) = self.try_drm_ioctl_ctx_ring(code, payload, response)? {
            return Ok(produced);
        }
        let mut args = [0; 12];
        args[0] = u64::from(code);
        let (reply, _) = self.rpc(wire::DVM_GPU_RPC_OP_DRM_IOCTL, args, payload, response)?;
        Ok(reply.payload_bytes.min(response.len()))
    }

    fn forward_value_ioctl(
        &self,
        code: u32,
        arg: u64,
        size: usize,
        has_reply: bool,
    ) -> Result<u64, DeviceSysopError> {
        let mut input = [0u8; MAX_FORWARDED_BYTES];
        read_user_bytes(arg, &mut input[..size])?;
        if has_reply {
            let mut output = [0u8; MAX_FORWARDED_BYTES];
            let produced = self.drm_ioctl(code, &input[..size], &mut output[..size])?;
            write_user_bytes(arg, &output[..produced])?;
        } else {
            let _ = self.drm_ioctl(code, &input[..size], &mut [])?;
        }
        Ok(0)
    }

    /// `AMDGPU_GEM_VA`: rejects non-zero user pointer arrays (`input_fence_syncobj_handles`).
    fn amdgpu_gem_va(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_GEM_VA_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let num_handles = u32::from_le_bytes(raw[52..56].try_into().unwrap());
        let handles_ptr = u64::from_le_bytes(raw[56..64].try_into().unwrap());
        if num_handles != 0 || handles_ptr != 0 {
            return Err(errno(EINVAL));
        }
        let _ = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_VA, &raw, &mut [])?;
        Ok(0)
    }

    /// `AMDGPU_CS`: only pointer-free (`num_chunks == 0 && chunks == 0`)
    /// submissions are admitted here; non-zero user pointers are refused.
    fn amdgpu_cs(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_CS_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let num_chunks = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let chunks_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if num_chunks != 0 || chunks_ptr != 0 {
            return Err(errno(EINVAL));
        }
        let mut out = [0u8; AMDGPU_CS_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_CS, &raw, &mut out)?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_INFO`: allowlists non-register queries, zeroes `return_pointer`
    /// on the wire, and copies the bounded DVM response back to user memory.
    fn amdgpu_info(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_INFO_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let return_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let return_size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let query = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if !is_allowed_info_query(query) {
            return Err(errno(EOPNOTSUPP));
        }
        if return_ptr == 0 || return_size == 0 || return_size > wire::DVM_GPU_POOL_MAX_INLINE_INFO_BYTES {
            return Err(errno(EINVAL));
        }
        raw[0..8].fill(0);
        let mut out = [0u8; wire::DVM_GPU_POOL_MAX_INLINE_INFO_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_INFO, &raw, &mut out[..return_size])?;
        write_user_bytes(return_ptr, &out[..produced])?;
        Ok(0)
    }

    /// `SYNCOBJ_WAIT`: packs the caller's `u32` handle array inline right
    /// after the 40-byte header with `handles = 0` on the wire.
    fn syncobj_wait(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; SYNCOBJ_WAIT_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let handles_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let count = u32::from_le_bytes(raw[16..20].try_into().unwrap()) as usize;
        if count == 0 || count > wire::DVM_GPU_POOL_MAX_SYNCOBJ_WAIT_HANDLES || handles_ptr == 0 {
            return Err(errno(EINVAL));
        }
        let handle_bytes = count * 4;
        let mut wire_req = [0u8; wire::DVM_GPU_RPC_INLINE_REQ_MAX_BYTES];
        wire_req[..SYNCOBJ_WAIT_BYTES].copy_from_slice(&raw);
        wire_req[0..8].fill(0);
        read_user_bytes(handles_ptr, &mut wire_req[SYNCOBJ_WAIT_BYTES..SYNCOBJ_WAIT_BYTES + handle_bytes])?;
        let mut out = [0u8; SYNCOBJ_WAIT_BYTES];
        let produced = self.drm_ioctl(
            wire::DRM_IOCTL_SYNCOBJ_WAIT,
            &wire_req[..SYNCOBJ_WAIT_BYTES + handle_bytes],
            &mut out,
        )?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `SYNCOBJ_RESET` / `SYNCOBJ_SIGNAL`: packs the caller's `u32` handle
    /// array inline after the 16-byte header with `handles = 0` on the wire.
    fn syncobj_array(&self, code: u32, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; SYNCOBJ_ARRAY_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let handles_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        if count == 0 || count > wire::DVM_GPU_POOL_MAX_SYNCOBJ_ARRAY_HANDLES || handles_ptr == 0 {
            return Err(errno(EINVAL));
        }
        let handle_bytes = count * 4;
        let mut wire_req = [0u8; wire::DVM_GPU_RPC_INLINE_REQ_MAX_BYTES];
        wire_req[..SYNCOBJ_ARRAY_BYTES].copy_from_slice(&raw);
        wire_req[0..8].fill(0);
        read_user_bytes(handles_ptr, &mut wire_req[SYNCOBJ_ARRAY_BYTES..SYNCOBJ_ARRAY_BYTES + handle_bytes])?;
        let _ = self.drm_ioctl(code, &wire_req[..SYNCOBJ_ARRAY_BYTES + handle_bytes], &mut [])?;
        Ok(0)
    }

    fn gem_create(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; GEM_CREATE_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let requested_bytes: [u8; 8] = raw
            .get(0..8)
            .and_then(|s| s.try_into().ok())
            .ok_or(errno(EINVAL))?;
        let requested = u64::from_le_bytes(requested_bytes);
        let bytes = round_up_page(requested)
            .filter(|bytes| *bytes != 0 && *bytes <= wire::DVM_GPU_POOL_MAX_BO_BYTES)
            .ok_or(errno(EINVAL))?;
        // Bill before the DVM allocates: an object nobody ever maps is still
        // memory the driver domain holds on this application's behalf.
        self.inner.lock().admit_resource(bytes)?;
        let created = (|| {
            let mut out = [0u8; GEM_CREATE_BYTES];
            let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_CREATE, &raw, &mut out)?;
            if produced != GEM_CREATE_BYTES {
                self.lose(false);
                return Err(errno(EIO));
            }
            let handle_bytes: [u8; 4] = out
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| {
                    self.lose(false);
                    errno(EIO)
                })?;
            let handle = u32::from_le_bytes(handle_bytes);
            if handle == 0 || u64::from(handle) << MAP_OFFSET_SHIFT > i64::MAX as u64 {
                self.lose(false);
                return Err(errno(EIO));
            }
            Ok((handle, out))
        })();
        let (handle, out) = match created {
            Ok(created) => created,
            Err(error) => {
                let mut inner = self.inner.lock();
                inner.gpu_bytes = inner.gpu_bytes.saturating_sub(bytes);
                return Err(error);
            }
        };
        {
            let mut inner = self.inner.lock();
            if inner.objects.insert(handle, BufferObject { bytes, lease: None, sharing: false }).is_some() {
                // The DVM reported a handle that is already live: a provider
                // bug, and the earlier object's accounting is now ambiguous.
                inner.lost = true;
                return Err(errno(EIO));
            }
        }
        write_user_bytes(arg, &out)?;
        Ok(0)
    }

    fn gem_mmap(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; GEM_HANDLE_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let handle_bytes: [u8; 4] = raw
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(errno(EINVAL))?;
        let handle = u32::from_le_bytes(handle_bytes);
        let (bytes, already_shared) = loop {
            let mut inner = self.inner.lock();
            let object = inner.objects.get_mut(&handle).ok_or(errno(EINVAL))?;
            if object.lease.is_some() {
                break (object.bytes, true);
            }
            if !object.sharing {
                object.sharing = true;
                break (object.bytes, false);
            }
            drop(inner);
            gpu_rpc::pause();
        };
        if !already_shared {
            let share_result = self.share(handle, bytes);
            if let Some(object) = self.inner.lock().objects.get_mut(&handle) {
                object.sharing = false;
            }
            share_result?;
        }
        write_user_bytes(arg, &(u64::from(handle) << MAP_OFFSET_SHIFT).to_le_bytes())?;
        Ok(0)
    }

    /// `BO_SHARE`: the only step that makes DVM memory visible to RustOS.
    /// Reuses a per-file extent buffer and accepts both `WB` and `WC` (`USWC`).
    fn share(&self, handle: u32, bytes: u64) -> Result<(), DeviceSysopError> {
        self.ensure_context()?;
        self.inner.lock().admit_visible(bytes)?;
        let refund = |file: &Self| {
            let mut inner = file.inner.lock();
            inner.visible_bytes = inner.visible_bytes.saturating_sub(bytes);
        };
        let extents_capacity = (bytes / PAGE).min(wire::DVM_GPU_POOL_MAX_EXTENTS as u64) as usize * wire::DVM_GPU_POOL_EXTENT_BYTES;
        let mut response = core::mem::take(&mut self.inner.lock().share_buf);
        if response.len() < extents_capacity {
            if response.try_reserve_exact(extents_capacity - response.len()).is_err() {
                refund(self);
                return Err(errno(ENOMEM));
            }
            response.resize(extents_capacity, 0);
        }
        let return_buf = |file: &Self, mut buf: Vec<u8>| {
            if buf.capacity() <= MAX_CACHED_SHARE_BUF {
                let mut inner = file.inner.lock();
                if inner.share_buf.capacity() < buf.capacity() {
                    buf.truncate(buf.len());
                    inner.share_buf = buf;
                }
            }
        };
        let mut args = [0; 12];
        args[0] = u64::from(handle);
        args[1] = bytes;
        let (reply, generation) = match self.rpc(
            wire::DVM_GPU_RPC_OP_BO_SHARE,
            args,
            &[],
            &mut response[..extents_capacity],
        ) {
            Ok(result) => result,
            Err(error) => {
                return_buf(self, response);
                refund(self);
                return Err(error);
            }
        };
        let Some(share) = wire::DvmGpuPoolShareReply::from_results(&reply.results, bytes, reply.payload_bytes) else {
            if reply.results[0] != 0 {
                gpu_rpc::enqueue_pool_unshare(generation, reply.results[0]);
            }
            return_buf(self, response);
            refund(self);
            return Err(errno(EIO));
        };
        let claimed = pool_lease::pool().claim(
            generation,
            share.share_id,
            bytes,
            share.cache,
            &response[..reply.payload_bytes],
        );
        return_buf(self, response);
        match claimed {
            Ok(lease) => {
                let mut inner = self.inner.lock();
                match inner.objects.get_mut(&handle) {
                    Some(object) => object.lease = Some(lease),
                    None => {
                        drop(inner);
                        pool_lease::pool().release(lease);
                        refund(self);
                        return Err(errno(EINVAL));
                    }
                }
                Ok(())
            }
            Err(error) => {
                gpu_rpc::enqueue_pool_unshare(generation, share.share_id);
                refund(self);
                if matches!(error, PoolError::Extents(_) | PoolError::Overlap | PoolError::NoWindow | PoolError::CacheMismatch) {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "gpu-pool-share-refused",
                        u64::from(handle),
                        match error {
                            PoolError::Extents(_) => 1,
                            PoolError::Overlap => 2,
                            PoolError::CacheMismatch => 4,
                            _ => 3,
                        },
                    );
                }
                Err(errno(pool_errno(error)))
            }
        }
    }

    fn gem_close(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; GEM_HANDLE_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let handle_bytes: [u8; 4] = raw
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .ok_or(errno(EINVAL))?;
        let handle = u32::from_le_bytes(handle_bytes);
        let known = loop {
            let inner = self.inner.lock();
            match inner.objects.get(&handle) {
                None => break false,
                Some(object) if object.sharing => {
                    drop(inner);
                    gpu_rpc::pause();
                }
                Some(_) => break true,
            }
        };
        if !known {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "gpu-pool-gem-close-unknown-handle",
                u64::from(handle),
                self.inner.lock().objects.len() as u64,
            );
            return Err(errno(EINVAL));
        }
        // Best effort at the DVM: the object is gone for this application
        // either way, and a lost channel is cleaned up by generation release.
        // GEM_CLOSE is write-only: the worker refuses a request that reserves
        // response space for an ioctl with no reply.
        let forwarded = self.drm_ioctl(wire::DRM_IOCTL_GEM_CLOSE, &raw, &mut []);
        if let Err(error) = &forwarded {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "gpu-pool-gem-close-dvm-refused",
                u64::from(handle),
                match error {
                    DeviceSysopError::Errno(value) => *value as u64,
                    _ => u64::MAX,
                },
            );
        }
        let object = self.inner.lock().objects.remove(&handle);
        if let Some(object) = object {
            if let Some(lease) = object.lease {
                // Existing mappings stay valid; no new one is admitted, and the
                // pages are unshared once the last mapping is unmapped.
                pool_lease::pool().release(lease);
                let mut inner = self.inner.lock();
                inner.visible_bytes = inner.visible_bytes.saturating_sub(object.bytes);
            }
            let mut inner = self.inner.lock();
            inner.gpu_bytes = inner.gpu_bytes.saturating_sub(object.bytes);
        }
        pump();
        forwarded.map(|_| 0)
    }

    /// Test images only: replay a simulator ioctl as its flattened struct.
    fn forward_sim(&self, code: u32, arg: u64) -> Result<u64, DeviceSysopError> {
        let size = ((code >> 16) & 0x3fff) as usize;
        if size == 0 || size > MAX_FORWARDED_BYTES {
            return Err(errno(EINVAL));
        }
        let mut input = [0u8; MAX_FORWARDED_BYTES];
        read_user_bytes(arg, &mut input[..size])?;
        let mut output = [0u8; MAX_FORWARDED_BYTES];
        let produced = self.drm_ioctl(code, &input[..size], &mut output[..size])?;
        write_user_bytes(arg, &output[..produced])?;
        Ok(0)
    }
}

/// Frames and a lease hold for `mmap` of the offset a previous `GEM_MMAP`
/// returned. Called under the process mapping transaction: no DVM call and no
/// sleeping lock here, only the leaf pool lock.
pub(super) fn map_buffer_object(
    file: &RenderFile,
    target: RenderMapTarget,
    offset: u64,
    len: u64,
) -> Result<RenderMapping, i64> {
    if offset % PAGE != 0 || len == 0 {
        return Err(EINVAL);
    }
    let handle = u32::try_from(offset >> MAP_OFFSET_SHIFT).map_err(|_| EINVAL)?;
    let within = offset & MAP_OFFSET_MASK;
    let len = round_up_page(len).ok_or(EINVAL)?;
    let lease = {
        let inner = file.inner.lock();
        if inner.lost {
            return Err(EIO);
        }
        inner.objects.get(&handle).and_then(|object| object.lease).ok_or(EINVAL)?
    };
    let (frames, hold, write_combine) = {
        let mut pool = pool_lease::pool();
        let write_combine = pool.lease_cache(lease) == Some(wire::DVM_GPU_POOL_CACHE_WC);
        let (frames, hold) = pool
            .admit_mapping(lease, within, len, target.pid, target.process_generation, target.mm_generation)
            .map_err(pool_errno)?;
        (frames, hold, write_combine)
    };
    Ok(RenderMapping { frames, write_combine, hold: RenderMappingHold::Pool(hold) })
}

static PUMP_BUSY: AtomicBool = AtomicBool::new(false);
static VERIFY_TRIED_GENERATION: AtomicU64 = AtomicU64::new(0);

struct PumpBusyGuard;

impl Drop for PumpBusyGuard {
    fn drop(&mut self) {
        PUMP_BUSY.store(false, Ordering::Release);
    }
}

/// Lease housekeeping: adopt the verified window, revoke and force-unmap
/// leases of an ended provider generation, open the barrier, hand finished
/// shares back to the DVM. Non-blocking; concurrent callers skip.
pub(crate) fn pump() {
    if PUMP_BUSY.swap(true, Ordering::Acquire) {
        return;
    }
    let _guard = PumpBusyGuard;
    pump_once();
}

/// Like [`pump`], but waits boundedly for an in-flight pump on another CPU
/// before running one pass itself. Callers hold no render-file or pool locks.
pub(crate) fn pump_wait() {
    const MAX_SPINS: usize = 64;
    const MAX_PAUSES: usize = 16;
    let mut spins = 0usize;
    let mut pauses = 0usize;
    while PUMP_BUSY.swap(true, Ordering::Acquire) {
        if spins < MAX_SPINS {
            core::hint::spin_loop();
            spins += 1;
        } else if pauses < MAX_PAUSES {
            gpu_rpc::pause();
            pauses += 1;
        } else {
            return;
        }
    }
    let _guard = PumpBusyGuard;
    pump_once();
}

fn pump_once() {
    let generation = if gpu_rpc::pool_ready() { gpu_rpc::generation().unwrap_or(0) } else { 0 };
    if generation == 0
        && !gpu_rpc::has_pending_pool_releases()
        && !gpu_rpc::has_pending_prime_releases()
    {
        return;
    }
    if generation != 0
        && pool_lease::pool().window().is_none()
        && gpu_rpc::has_pool_window()
        && VERIFY_TRIED_GENERATION.swap(generation, Ordering::AcqRel) != generation
        && let Some(window) = gpu_rpc::verified_pool_window()
    {
        let _ = pool_lease::pool().install_window(window);
    }
    // Without a verified window the DVM is told nothing is quiescent, so it
    // cannot pin pages RustOS would refuse anyway.
    let admitted = if pool_lease::pool().window().is_some() { generation } else { 0 };
    let targets = {
        let mut pool = pool_lease::pool();
        pool.observe_provider(admitted);
        pool.stale_holders()
    };
    for target in targets {
        super::super::syscall::linux::unmap_pool_holder(
            target.pid,
            target.process_generation,
            target.mm_generation,
            target.lease,
        );
    }
    let (reclaimed, opened, retired) = {
        let mut pool = pool_lease::pool();
        let reclaimed = pool.take_reclaimable();
        let opened = pool.try_finish_barrier();
        let retired = if opened.is_some() { pool.take_retired_generations() } else { Vec::new() };
        (reclaimed, opened, retired)
    };
    if let Some(generation) = opened {
        gpu_rpc::publish_window_quiescent(generation);
        for old in retired {
            gpu_rpc::enqueue_pool_generation_release(old);
        }
    }
    for lease in reclaimed {
        if lease.unshare {
            gpu_rpc::enqueue_pool_unshare(lease.generation, lease.share_id);
        }
    }
    gpu_rpc::flush_pool_releases();
    gpu_rpc::flush_prime_releases();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmap_offsets_name_handle_and_byte_offset_without_wrapping() {
        let handle = u32::MAX >> 4;
        let offset = (u64::from(handle) << MAP_OFFSET_SHIFT) | 0x3000;
        assert_eq!(u32::try_from(offset >> MAP_OFFSET_SHIFT), Ok(handle));
        assert_eq!(offset & MAP_OFFSET_MASK, 0x3000);
        assert!(u64::from(handle) << MAP_OFFSET_SHIFT <= i64::MAX as u64);
        assert_eq!(1u64 << MAP_OFFSET_SHIFT, wire::DVM_GPU_POOL_MAX_BO_BYTES);
    }

    #[test]
    fn sizes_round_up_to_pages_and_overflow_is_refused() {
        assert_eq!(round_up_page(1), Some(PAGE));
        assert_eq!(round_up_page(PAGE), Some(PAGE));
        assert_eq!(round_up_page(u64::MAX), None);
    }

    #[test]
    fn only_the_documented_simulator_requests_are_forwardable() {
        for code in [
            wire::DVM_GPU_POOL_SIM_IOCTL_FILL,
            wire::DVM_GPU_POOL_SIM_IOCTL_VERIFY,
            wire::DVM_GPU_POOL_SIM_IOCTL_INFO,
            wire::DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER,
            wire::DVM_GPU_POOL_SIM_IOCTL_POISON_FREED,
            wire::DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT,
            wire::DVM_GPU_POOL_SIM_IOCTL_CACHE_INFO,
        ] {
            assert!(is_sim_ioctl(code));
            assert!(((code >> 16) & 0x3fff) as usize <= MAX_FORWARDED_BYTES);
        }
        assert!(!is_sim_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_CREATE));
        assert!(!is_sim_ioctl(0xc040_6444));
        assert!(is_allowed_info_query(wire::AMDGPU_INFO_DEV_INFO));
        assert!(is_allowed_info_query(wire::AMDGPU_INFO_MEMORY));
        assert!(!is_allowed_info_query(0x09)); // READ_MMR_REG refused
    }

    fn grant(max_objects: usize, gpu: u64, visible: u64) -> RenderPolicyGrant {
        RenderPolicyGrant {
            lease_token: 0,
            devmgrd_epoch: 0,
            rights: 0,
            max_buffer_objects: max_objects,
            max_inflight: 1,
            max_submits_per_sec: 1,
            max_gpu_bytes: gpu,
            max_visible_bytes: visible,
        }
    }

    #[test]
    fn creation_and_visibility_are_billed_against_the_grant() {
        let file = RenderFile::new_with_grant(0, grant(2, 8192, 4096));
        let mut inner = file.inner.lock();
        assert!(inner.admit_resource(4096).is_ok());
        assert!(inner.admit_resource(4096).is_ok());
        assert!(inner.admit_resource(4096).is_err(), "over the byte limit");
        assert!(inner.admit_visible(4096).is_ok());
        assert!(inner.admit_visible(4096).is_err());
        inner.objects.insert(1, BufferObject { bytes: 4096, lease: None, sharing: false });
        inner.objects.insert(2, BufferObject { bytes: 4096, lease: None, sharing: false });
        inner.gpu_bytes = 0;
        assert!(inner.admit_resource(4096).is_err(), "over the object count");
    }

    #[test]
    fn unshared_or_unknown_objects_cannot_be_mapped() {
        let file = RenderFile::new_with_grant(1, grant(4, 1 << 20, 1 << 20));
        let target = RenderMapTarget { pid: 1, process_generation: 1, mm_generation: 1 };
        assert_eq!(map_buffer_object(&file, target, 1 << MAP_OFFSET_SHIFT, PAGE).err(), Some(EINVAL));
        file.inner.lock().objects.insert(1, BufferObject { bytes: PAGE, lease: None, sharing: false });
        assert_eq!(map_buffer_object(&file, target, 1 << MAP_OFFSET_SHIFT, PAGE).err(), Some(EINVAL));
        assert_eq!(map_buffer_object(&file, target, 0, PAGE).err(), Some(EINVAL));
        assert_eq!(map_buffer_object(&file, target, 1, PAGE).err(), Some(EINVAL));
    }
}
