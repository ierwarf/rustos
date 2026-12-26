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
//! - **Refused, not emulated:** every ioctl other than the subset below,
//!   `GEM_USERPTR` and command submission included. The worker enforces the
//!   same whitelist; RustOS never forwards a user pointer.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::{self, GpuRpcError};
use kernel_ps::api::pool_lease::{self, LeaseId, PoolError};

use super::device::DeviceSysopError;
use super::render_node::{RenderMapTarget, RenderMapping, RenderMappingHold, RenderPolicyGrant};
use super::usermem;
use super::virtgpu_render::{Busy, errno, queue_dead_context, rpc_error};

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
const MAX_FORWARDED_BYTES: usize = 64;

struct BufferObject {
    bytes: u64,
    lease: Option<LeaseId>,
}

struct Inner {
    context_created: bool,
    lost: bool,
    faulted: bool,
    provider_generation: Option<u64>,
    grant: RenderPolicyGrant,
    gpu_bytes: u64,
    visible_bytes: u64,
    objects: BTreeMap<u32, BufferObject>,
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
    busy: AtomicBool,
    inner: nucleus_core::util::lockdep::TrackedSpinLock<
        Inner,
        { nucleus_core::util::lockdep::LockClass::CompatGpuRenderState as u8 },
    >,
}

impl RenderFile {
    pub(super) fn new_with_grant(context: u32, grant: RenderPolicyGrant) -> Self {
        Self {
            context,
            busy: AtomicBool::new(false),
            inner: nucleus_core::util::lockdep::TrackedSpinLock::new(Inner {
                context_created: false,
                lost: context == 0,
                faulted: false,
                provider_generation: None,
                grant,
                gpu_bytes: 0,
                visible_bytes: 0,
                objects: BTreeMap::new(),
            }),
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
                if let Some(lease) = object.lease {
                    pool.release(lease);
                }
            }
        }
        inner.gpu_bytes = 0;
        inner.visible_bytes = 0;
        queue_dead_context(self.context, inner.grant.lease_token, inner.grant.devmgrd_epoch, inner.faulted);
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
        PoolError::NoWindow | PoolError::WindowChanged | PoolError::Extents(_) | PoolError::Overlap => EIO,
    }
}

/// Handle the native UAPI subset for an already pinned, admitted description.
pub(super) fn ioctl(file: &RenderFile, _process_id: u64, request: u64, arg: u64) -> Result<u64, DeviceSysopError> {
    let Ok(code) = u32::try_from(request) else {
        return Err(errno(ENOTTY));
    };
    let _operation = Busy::acquire(&file.busy);
    if file.inner.lock().lost && code != wire::DRM_IOCTL_GEM_CLOSE {
        return Err(errno(EIO));
    }
    match code {
        wire::DRM_IOCTL_GEM_CLOSE => file.gem_close(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_CREATE => file.gem_create(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_MMAP => file.gem_mmap(arg),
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
        if self.inner.lock().context_created {
            return Ok(());
        }
        let mut args = [0; 12];
        args[0] = wire::DVM_GPU_RPC_CONTEXT_NATIVE;
        self.rpc(wire::DVM_GPU_RPC_OP_CONTEXT_CREATE, args, &[], &mut [])?;
        self.inner.lock().context_created = true;
        Ok(())
    }

    /// Forward one whitelisted ioctl as its flattened struct.
    fn drm_ioctl(&self, code: u32, payload: &[u8], response: &mut [u8]) -> Result<usize, DeviceSysopError> {
        self.ensure_context()?;
        let mut args = [0; 12];
        args[0] = u64::from(code);
        let (reply, _) = self.rpc(wire::DVM_GPU_RPC_OP_DRM_IOCTL, args, payload, response)?;
        Ok(reply.payload_bytes.min(response.len()))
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
            if inner.objects.insert(handle, BufferObject { bytes, lease: None }).is_some() {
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
        let (bytes, shared) = {
            let inner = self.inner.lock();
            let object = inner.objects.get(&handle).ok_or(errno(EINVAL))?;
            (object.bytes, object.lease.is_some())
        };
        if !shared {
            self.share(handle, bytes)?;
        }
        write_user_bytes(arg, &(u64::from(handle) << MAP_OFFSET_SHIFT).to_le_bytes())?;
        Ok(0)
    }

    /// `BO_SHARE`: the only step that makes DVM memory visible to RustOS.
    fn share(&self, handle: u32, bytes: u64) -> Result<(), DeviceSysopError> {
        self.ensure_context()?;
        self.inner.lock().admit_visible(bytes)?;
        let refund = |file: &Self| {
            let mut inner = file.inner.lock();
            inner.visible_bytes = inner.visible_bytes.saturating_sub(bytes);
        };
        let extents_capacity = (bytes / PAGE).min(wire::DVM_GPU_POOL_MAX_EXTENTS as u64) as usize * wire::DVM_GPU_POOL_EXTENT_BYTES;
        let mut response = Vec::new();
        if response.try_reserve_exact(extents_capacity).is_err() {
            refund(self);
            return Err(errno(ENOMEM));
        }
        response.resize(extents_capacity, 0);
        let mut args = [0; 12];
        args[0] = u64::from(handle);
        args[1] = bytes;
        let (reply, generation) = match self.rpc(wire::DVM_GPU_RPC_OP_BO_SHARE, args, &[], &mut response) {
            Ok(result) => result,
            Err(error) => {
                refund(self);
                return Err(error);
            }
        };
        let Some(share) = wire::DvmGpuPoolShareReply::from_results(&reply.results, bytes, reply.payload_bytes) else {
            // Malformed report: the pin (if any) is undone best-effort and the
            // provider is held responsible.
            if reply.results[0] != 0 {
                gpu_rpc::enqueue_pool_unshare(generation, reply.results[0]);
            }
            // A provider fault, not the client's: refuse this mapping but keep
            // the file usable and never strike the application for it.
            refund(self);
            return Err(errno(EIO));
        };
        let claimed = if share.cache != wire::DVM_GPU_POOL_CACHE_WB {
            // One memory type per physical page: A0v maps WB only.
            Err(PoolError::Overlap)
        } else {
            pool_lease::pool().claim(generation, share.share_id, bytes, &response[..reply.payload_bytes])
        };
        match claimed {
            Ok(lease) => {
                let mut inner = self.inner.lock();
                match inner.objects.get_mut(&handle) {
                    Some(object) => object.lease = Some(lease),
                    None => {
                        // Closed while the call was in flight (impossible under
                        // the per-file operation lock); release defensively.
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
                if matches!(error, PoolError::Extents(_) | PoolError::Overlap | PoolError::NoWindow) {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "gpu-pool-share-refused",
                        u64::from(handle),
                        match error {
                            PoolError::Extents(_) => 1,
                            PoolError::Overlap => 2,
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
        let known = self.inner.lock().objects.contains_key(&handle);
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
    let (frames, hold) = pool_lease::pool()
        .admit_mapping(lease, within, len, target.pid, target.process_generation, target.mm_generation)
        .map_err(pool_errno)?;
    Ok(RenderMapping { frames, hold: RenderMappingHold::Pool(hold) })
}

static PUMP_BUSY: AtomicBool = AtomicBool::new(false);
static VERIFY_TRIED_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Lease housekeeping: adopt the verified window, revoke and force-unmap
/// leases of an ended provider generation, open the barrier, hand finished
/// shares back to the DVM. Non-blocking; concurrent callers skip.
pub(crate) fn pump() {
    if PUMP_BUSY.swap(true, Ordering::Acquire) {
        return;
    }
    pump_once();
    PUMP_BUSY.store(false, Ordering::Release);
}

fn pump_once() {
    let generation = if gpu_rpc::pool_ready() { gpu_rpc::generation().unwrap_or(0) } else { 0 };
    if generation != 0
        && pool_lease::pool().window().is_none()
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
        ] {
            assert!(is_sim_ioctl(code));
            assert!(((code >> 16) & 0x3fff) as usize <= MAX_FORWARDED_BYTES);
        }
        assert!(!is_sim_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_CREATE));
        assert!(!is_sim_ioctl(0xc040_6444));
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
        inner.objects.insert(1, BufferObject { bytes: 4096, lease: None });
        inner.objects.insert(2, BufferObject { bytes: 4096, lease: None });
        inner.gpu_bytes = 0;
        assert!(inner.admit_resource(4096).is_err(), "over the object count");
    }

    #[test]
    fn unshared_or_unknown_objects_cannot_be_mapped() {
        let file = RenderFile::new_with_grant(1, grant(4, 1 << 20, 1 << 20));
        let target = RenderMapTarget { pid: 1, process_generation: 1, mm_generation: 1 };
        assert_eq!(map_buffer_object(&file, target, 1 << MAP_OFFSET_SHIFT, PAGE).err(), Some(EINVAL));
        file.inner.lock().objects.insert(1, BufferObject { bytes: PAGE, lease: None });
        assert_eq!(map_buffer_object(&file, target, 1 << MAP_OFFSET_SHIFT, PAGE).err(), Some(EINVAL));
        assert_eq!(map_buffer_object(&file, target, 0, PAGE).err(), Some(EINVAL));
        assert_eq!(map_buffer_object(&file, target, 1, PAGE).err(), Some(EINVAL));
    }
}
