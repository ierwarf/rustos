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
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::{self, CtxInlineIoctl, CtxRing, GpuRpcError};
use kernel_ps::api::pool_lease::{self, LeaseId, PoolError};

use crate::multitask;
use crate::user::handles::{KernelHandle, VirtgpuPrimeCapability};
use crate::user::linux as linux_abi;

use super::device::{DeviceSysopError, read_current_struct, write_current_struct};
use super::render_node::{RenderMapTarget, RenderMapping, RenderMappingHold, RenderPolicyGrant};
use super::usermem;
use super::virtgpu_render::{SharedGpuFence, errno, queue_dead_context_with_ring, rpc_error};

const EIO: i64 = 5;
const EAGAIN: i64 = 11;
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
const ENODEV: i64 = 19;
const EINVAL: i64 = 22;
const EMFILE: i64 = 24;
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
const AMDGPU_BO_LIST_BYTES: usize = 24;
const AMDGPU_BO_LIST_ENTRY_BYTES: usize = 8;
const AMDGPU_GEM_METADATA_BYTES: usize = 288;
const AMDGPU_GEM_WAIT_IDLE_BYTES: usize = 16;
const AMDGPU_GEM_VA_BYTES: usize = 64;
const AMDGPU_CS_BYTES: usize = 24;
const AMDGPU_CS_CHUNK_BYTES: usize = 16;
const AMDGPU_WIRE_CHUNK_HDR_BYTES: usize = 8;
const AMDGPU_WAIT_CS_BYTES: usize = 32;
const AMDGPU_INFO_BYTES: usize = 32;
const AMDGPU_GEM_OP_BYTES: usize = 16;
const AMDGPU_FENCE_BYTES: usize = 24;
const AMDGPU_WAIT_FENCES_BYTES: usize = 24;
const AMDGPU_VM_BYTES: usize = 8;
const AMDGPU_FENCE_TO_HANDLE_BYTES: usize = 32;
const SYNCOBJ_CREATE_BYTES: usize = 8;
const SYNCOBJ_DESTROY_BYTES: usize = 8;
const SYNCOBJ_HANDLE_V1_BYTES: usize = 16;
const SYNCOBJ_HANDLE_V2_BYTES: usize = 24;
const SYNCOBJ_WAIT_BYTES: usize = 40;
const SYNCOBJ_ARRAY_BYTES: usize = 16;
const SYNCOBJ_TRANSFER_BYTES: usize = 32;
const DRM_CLIENT_BYTES: usize = 40;
const MAX_FORWARDED_BYTES: usize = 64;
const MAX_CACHED_SHARE_BUF: usize = 256 * 1024;
const MAX_STASHED_REPLIES: usize = wire::DVM_GPU_RPC_CTX_RING_DEPTH as usize;

const DRM_CAP_PRIME: u64 = 0x05;
const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x06;
const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
const DRM_CAP_SYNCOBJ: u64 = 0x13;
const DRM_PRIME_CAP_IMPORT: u64 = 0x01;
const DRM_PRIME_CAP_EXPORT: u64 = 0x02;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    name_len: u64,
    name: u64,
    date_len: u64,
    date: u64,
    desc_len: u64,
    desc: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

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

static REFUSED_IOCTL_LOGS: AtomicU32 = AtomicU32::new(0);
const MAX_REFUSED_IOCTL_LOGS: u32 = 16;

fn log_refused_ioctl(code: u32, detail: u64, err: &DeviceSysopError) {
    if REFUSED_IOCTL_LOGS.fetch_add(1, Ordering::Relaxed) < MAX_REFUSED_IOCTL_LOGS {
        let code_errno = match err {
            DeviceSysopError::Errno(e) => *e,
            DeviceSysopError::InvalidArgument => EINVAL,
            DeviceSysopError::Unsupported => ENOTTY,
            _ => EIO,
        };
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!(
                "amdgpu-render: ioctl failed code={code:#010x} detail={detail:#x} errno={code_errno}"
            )
            .as_bytes(),
        );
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
    let result = match code {
        wire::DRM_IOCTL_VERSION_QUERY => ioctl_version(arg),
        wire::DRM_IOCTL_GET_CLIENT => ioctl_get_client(arg),
        wire::DRM_IOCTL_GET_CAP => ioctl_get_cap(arg),
        wire::DRM_IOCTL_GEM_CLOSE => file.gem_close(arg),
        wire::DRM_IOCTL_PRIME_HANDLE_TO_FD => file.prime_handle_to_fd(arg),
        wire::DRM_IOCTL_PRIME_FD_TO_HANDLE => file.prime_fd_to_handle(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_CREATE => file.gem_create(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_MMAP => file.gem_mmap(arg),
        wire::DRM_IOCTL_AMDGPU_CTX => file.forward_value_ioctl(code, arg, AMDGPU_CTX_BYTES, true),
        wire::DRM_IOCTL_AMDGPU_BO_LIST => file.amdgpu_bo_list(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_METADATA => file.amdgpu_gem_metadata(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_WAIT_IDLE => {
            file.forward_value_ioctl(code, arg, AMDGPU_GEM_WAIT_IDLE_BYTES, true)
        }
        wire::DRM_IOCTL_AMDGPU_GEM_VA | wire::DRM_IOCTL_AMDGPU_GEM_VA_IOWR => file.amdgpu_gem_va(arg),
        wire::DRM_IOCTL_AMDGPU_CS => file.amdgpu_cs(arg),
        wire::DRM_IOCTL_AMDGPU_WAIT_CS => file.forward_value_ioctl(code, arg, AMDGPU_WAIT_CS_BYTES, true),
        wire::DRM_IOCTL_AMDGPU_INFO => file.amdgpu_info(arg),
        wire::DRM_IOCTL_AMDGPU_GEM_OP => file.amdgpu_gem_op(arg),
        wire::DRM_IOCTL_AMDGPU_WAIT_FENCES => file.amdgpu_wait_fences(arg),
        wire::DRM_IOCTL_AMDGPU_VM => file.forward_value_ioctl(code, arg, AMDGPU_VM_BYTES, true),
        wire::DRM_IOCTL_AMDGPU_FENCE_TO_HANDLE => file.amdgpu_fence_to_handle(arg),
        wire::DRM_IOCTL_SYNCOBJ_CREATE => file.forward_value_ioctl(code, arg, SYNCOBJ_CREATE_BYTES, true),
        wire::DRM_IOCTL_SYNCOBJ_DESTROY => file.forward_value_ioctl(code, arg, SYNCOBJ_DESTROY_BYTES, true),
        wire::DRM_IOCTL_SYNCOBJ_WAIT => file.syncobj_wait(arg),
        wire::DRM_IOCTL_SYNCOBJ_RESET => file.syncobj_array(code, arg),
        wire::DRM_IOCTL_SYNCOBJ_SIGNAL => file.syncobj_array(code, arg),
        wire::DRM_IOCTL_SYNCOBJ_TRANSFER => {
            file.forward_value_ioctl(code, arg, SYNCOBJ_TRANSFER_BYTES, true)
        }
        wire::DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD => file.syncobj_handle_to_fd(arg, SYNCOBJ_HANDLE_V2_BYTES),
        wire::DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_V1 => file.syncobj_handle_to_fd(arg, SYNCOBJ_HANDLE_V1_BYTES),
        wire::DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE => file.syncobj_fd_to_handle(arg, SYNCOBJ_HANDLE_V2_BYTES),
        wire::DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_V1 => file.syncobj_fd_to_handle(arg, SYNCOBJ_HANDLE_V1_BYTES),
        code if is_sim_ioctl(code) && gpu_rpc::pool_sim() => file.forward_sim(code, arg),
        _ => Err(errno(ENOTTY)),
    };
    if let Err(ref err) = result {
        // Ignore expected wait timeouts (`ETIME`/`EAGAIN`) and simulator fault-injection probes.
        if !gpu_rpc::pool_sim() && !matches!(err, DeviceSysopError::Errno(62 | 11)) {
            log_refused_ioctl(code, 0, err);
        }
    }
    result
}

fn ioctl_version(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut version = read_current_struct::<DrmVersion>(arg)?;
    let (major, minor, patch, name, date, desc): (i32, i32, i32, &[u8], &[u8], &[u8]) =
        if gpu_rpc::pool_sim() {
            (1, 0, 0, b"rustos_gpu_pool_sim", b"20260101", b"RustOS GPU pool simulator")
        } else {
            (3, 61, 0, b"amdgpu", b"20150101", b"AMD GPU")
        };
    version.version_major = major;
    version.version_minor = minor;
    version.version_patchlevel = patch;
    for (ptr, len, value) in [
        (version.name, version.name_len, name),
        (version.date, version.date_len, date),
        (version.desc, version.desc_len, desc),
    ] {
        let count = usize::try_from(len).unwrap_or(usize::MAX).min(value.len());
        if ptr != 0 && count != 0 {
            usermem::write_current_user_bytes(ptr, &value[..count]).map_err(user_error)?;
        }
    }
    version.name_len = name.len() as u64;
    version.date_len = date.len() as u64;
    version.desc_len = desc.len() as u64;
    write_current_struct(arg, &version)?;
    Ok(0)
}

fn ioctl_get_client(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut raw = [0u8; DRM_CLIENT_BYTES];
    read_user_bytes(arg, &mut raw)?;
    // Preserve `idx` at offset 0..4; mark render-node client authenticated (`auth = 1`).
    raw[4..].fill(0);
    raw[4..8].copy_from_slice(&1i32.to_le_bytes());
    write_user_bytes(arg, &raw)?;
    Ok(0)
}

fn ioctl_get_cap(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut cap = read_current_struct::<DrmGetCap>(arg)?;
    cap.value = match cap.capability {
        DRM_CAP_PRIME if gpu_rpc::pool_ready() => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        DRM_CAP_TIMESTAMP_MONOTONIC | DRM_CAP_ADDFB2_MODIFIERS | DRM_CAP_SYNCOBJ => 1,
        // Timeline syncobjs stay disabled so Mesa winsys uses binary syncobjs.
        _ => 0,
    };
    write_current_struct(arg, &cap)?;
    Ok(0)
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
            | wire::AMDGPU_INFO_TIMESTAMP
            | wire::AMDGPU_INFO_HW_IP_INFO
            | wire::AMDGPU_INFO_HW_IP_COUNT
            | wire::AMDGPU_INFO_FW_VERSION_QUERY
            | wire::AMDGPU_INFO_NUM_BYTES_MOVED
            | wire::AMDGPU_INFO_VRAM_USAGE
            | wire::AMDGPU_INFO_GTT_USAGE
            | wire::AMDGPU_INFO_GDS_CONFIG
            | wire::AMDGPU_INFO_VRAM_GTT
            | wire::AMDGPU_INFO_READ_MMR_REG
            | wire::AMDGPU_INFO_DEV_INFO
            | wire::AMDGPU_INFO_VIS_VRAM_USAGE
            | wire::AMDGPU_INFO_NUM_EVICTIONS
            | wire::AMDGPU_INFO_MEMORY
            | wire::AMDGPU_INFO_SENSOR
            | wire::AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS
            | wire::AMDGPU_INFO_VRAM_LOST_COUNTER
            | wire::AMDGPU_INFO_VIDEO_CAPS
            | wire::AMDGPU_INFO_MAX_IBS
            | wire::AMDGPU_INFO_GPUVM_FAULT
            | wire::AMDGPU_INFO_UQ_FW_AREAS
    )
}

fn is_allowed_cs_chunk_id(chunk_id: u32) -> bool {
    matches!(
        chunk_id,
        wire::AMDGPU_CHUNK_ID_IB
            | wire::AMDGPU_CHUNK_ID_FENCE
            | wire::AMDGPU_CHUNK_ID_DEPENDENCIES
            | wire::AMDGPU_CHUNK_ID_SYNCOBJ_IN
            | wire::AMDGPU_CHUNK_ID_SYNCOBJ_OUT
            | wire::AMDGPU_CHUNK_ID_BO_HANDLES
            | wire::AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES
            | wire::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT
            | wire::AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL
            | wire::AMDGPU_CHUNK_ID_CP_GFX_SHADOW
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

    /// One channel call returning `(reply, observed_generation, ticket)` for
    /// fence-granting ops such as `OP_SYNCOBJ_EXPORT_SYNC_FILE`.
    fn rpc_with_ticket(
        &self,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<(gpu_rpc::GpuRpcReply, u64, u64), DeviceSysopError> {
        let expected_generation = {
            let inner = self.inner.lock();
            if inner.lost {
                return Err(errno(EIO));
            }
            inner.provider_generation.unwrap_or(0)
        };
        let call = match gpu_rpc::submit_for_generation(
            expected_generation,
            self.context,
            op,
            args,
            payload,
            response.len(),
        ) {
            Ok(call) => call,
            Err(error) => {
                match error {
                    GpuRpcError::Invalid | GpuRpcError::NoFenceCredit => {}
                    GpuRpcError::Unavailable => self.lose(false),
                    GpuRpcError::Timeout | GpuRpcError::Protocol => self.lose(true),
                }
                return Err(rpc_error(error));
            }
        };
        let ticket = call.ticket();
        let (reply, observed) = match gpu_rpc::wait_for_generation(call, response) {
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
                    drop(inner);
                    if reply.status == wire::DVM_GPU_RPC_STATUS_OK
                        && op == wire::DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE
                        && reply.results[0] == 1
                    {
                        gpu_rpc::fence_release(ticket);
                    }
                    return Err(errno(ENODEV));
                }
                Some(_) => {}
            }
        }
        if reply.status != wire::DVM_GPU_RPC_STATUS_OK {
            return Err(errno(i64::from(reply.status).saturating_abs()));
        }
        Ok((reply, observed, ticket))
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
        let (reply, observed, _) = self.rpc_with_ticket(op, args, payload, response)?;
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

    /// `AMDGPU_CS`: marshals up to `DVM_GPU_POOL_MAX_CS_CHUNKS` pointer-free
    /// chunks (including two-level `BO_HANDLES` entry tables) into a flat wire
    /// payload; user pointers are never forwarded to the DVM.
    fn amdgpu_cs(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_CS_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let num_chunks = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let chunks_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if num_chunks == 0 {
            if chunks_ptr != 0 {
                return Err(errno(EINVAL));
            }
            let mut out = [0u8; AMDGPU_CS_BYTES];
            let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_CS, &raw, &mut out)?;
            write_user_bytes(arg, &out[..produced])?;
            return Ok(0);
        }
        if num_chunks > wire::DVM_GPU_POOL_MAX_CS_CHUNKS || chunks_ptr == 0 {
            return Err(errno(EINVAL));
        }
        let mut ptr_bytes = [0u8; wire::DVM_GPU_POOL_MAX_CS_CHUNKS * 8];
        read_user_bytes(chunks_ptr, &mut ptr_bytes[..num_chunks * 8])?;

        let mut wire_req = Vec::new();
        wire_req.try_reserve(AMDGPU_CS_BYTES + num_chunks * 64).map_err(|_| errno(ENOMEM))?;
        let mut hdr = raw;
        hdr[16..24].fill(0);
        wire_req.extend_from_slice(&hdr);

        for i in 0..num_chunks {
            let chunk_ptr = u64::from_le_bytes(ptr_bytes[i * 8..(i + 1) * 8].try_into().unwrap());
            if chunk_ptr == 0 {
                return Err(errno(EINVAL));
            }
            let mut chunk = [0u8; AMDGPU_CS_CHUNK_BYTES];
            read_user_bytes(chunk_ptr, &mut chunk)?;
            let chunk_id = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let length_dw = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            let chunk_data_ptr = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            if !is_allowed_cs_chunk_id(chunk_id) || length_dw == 0 || chunk_data_ptr == 0 {
                return Err(errno(EINVAL));
            }
            let chunk_bytes = usize::try_from(u64::from(length_dw).checked_mul(4).ok_or(errno(EINVAL))?)
                .map_err(|_| errno(EINVAL))?;
            if chunk_bytes > wire::DVM_GPU_POOL_MAX_CS_BYTES {
                return Err(errno(EINVAL));
            }
            if chunk_id == wire::AMDGPU_CHUNK_ID_BO_HANDLES {
                if chunk_bytes != AMDGPU_BO_LIST_BYTES {
                    return Err(errno(EINVAL));
                }
                let mut bo_list = [0u8; AMDGPU_BO_LIST_BYTES];
                read_user_bytes(chunk_data_ptr, &mut bo_list)?;
                let bo_number = u32::from_le_bytes(bo_list[8..12].try_into().unwrap()) as usize;
                let bo_info_size = u32::from_le_bytes(bo_list[12..16].try_into().unwrap()) as usize;
                let bo_info_ptr = u64::from_le_bytes(bo_list[16..24].try_into().unwrap());
                if bo_info_size != AMDGPU_BO_LIST_ENTRY_BYTES
                    || bo_number > wire::DVM_GPU_POOL_MAX_BO_LIST_ENTRIES
                    || (bo_number != 0 && bo_info_ptr == 0)
                {
                    return Err(errno(EINVAL));
                }
                let entries_bytes = bo_number
                    .checked_mul(AMDGPU_BO_LIST_ENTRY_BYTES)
                    .ok_or(errno(EINVAL))?;
                let payload_bytes = AMDGPU_BO_LIST_BYTES
                    .checked_add(entries_bytes)
                    .ok_or(errno(EINVAL))?;
                let aligned_payload = (payload_bytes + 7) & !7;
                let new_len = wire_req
                    .len()
                    .checked_add(AMDGPU_WIRE_CHUNK_HDR_BYTES)
                    .and_then(|v| v.checked_add(aligned_payload))
                    .ok_or(errno(EINVAL))?;
                if new_len > wire::DVM_GPU_POOL_MAX_CS_BYTES {
                    return Err(errno(EINVAL));
                }
                wire_req.try_reserve(new_len - wire_req.len()).map_err(|_| errno(ENOMEM))?;
                wire_req.extend_from_slice(&chunk_id.to_le_bytes());
                wire_req.extend_from_slice(&(payload_bytes as u32).to_le_bytes());
                bo_list[16..24].fill(0);
                wire_req.extend_from_slice(&bo_list);
                let start = wire_req.len();
                wire_req.resize(start + aligned_payload - AMDGPU_BO_LIST_BYTES, 0);
                if entries_bytes != 0 {
                    read_user_bytes(bo_info_ptr, &mut wire_req[start..start + entries_bytes])?;
                }
            } else {
                let aligned_payload = (chunk_bytes + 7) & !7;
                let new_len = wire_req
                    .len()
                    .checked_add(AMDGPU_WIRE_CHUNK_HDR_BYTES)
                    .and_then(|v| v.checked_add(aligned_payload))
                    .ok_or(errno(EINVAL))?;
                if new_len > wire::DVM_GPU_POOL_MAX_CS_BYTES {
                    return Err(errno(EINVAL));
                }
                wire_req.try_reserve(new_len - wire_req.len()).map_err(|_| errno(ENOMEM))?;
                wire_req.extend_from_slice(&chunk_id.to_le_bytes());
                wire_req.extend_from_slice(&(chunk_bytes as u32).to_le_bytes());
                let start = wire_req.len();
                wire_req.resize(start + aligned_payload, 0);
                read_user_bytes(chunk_data_ptr, &mut wire_req[start..start + chunk_bytes])?;
            }
        }
        let mut out = [0u8; AMDGPU_CS_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_CS, &wire_req, &mut out)?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_BO_LIST`: flattens `bo_info_ptr` entries inline behind the
    /// 24-byte header (`bo_info_ptr = 0` on the wire).
    fn amdgpu_bo_list(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_BO_LIST_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let op = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let bo_number = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let bo_info_size = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
        let bo_info_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let mut wire_req = Vec::new();
        let mut hdr = raw;
        hdr[16..24].fill(0);
        match op {
            wire::AMDGPU_BO_LIST_OP_DESTROY => {
                wire_req.extend_from_slice(&hdr);
            }
            wire::AMDGPU_BO_LIST_OP_CREATE | wire::AMDGPU_BO_LIST_OP_UPDATE => {
                if bo_info_size != AMDGPU_BO_LIST_ENTRY_BYTES
                    || bo_number > wire::DVM_GPU_POOL_MAX_BO_LIST_ENTRIES
                    || (bo_number != 0 && bo_info_ptr == 0)
                {
                    return Err(errno(EINVAL));
                }
                let entries_bytes = bo_number
                    .checked_mul(AMDGPU_BO_LIST_ENTRY_BYTES)
                    .ok_or(errno(EINVAL))?;
                let total = AMDGPU_BO_LIST_BYTES + entries_bytes;
                if total > wire::DVM_GPU_POOL_MAX_CS_BYTES {
                    return Err(errno(EINVAL));
                }
                wire_req.try_reserve_exact(total).map_err(|_| errno(ENOMEM))?;
                wire_req.extend_from_slice(&hdr);
                wire_req.resize(total, 0);
                if entries_bytes != 0 {
                    read_user_bytes(bo_info_ptr, &mut wire_req[AMDGPU_BO_LIST_BYTES..total])?;
                }
            }
            _ => return Err(errno(EINVAL)),
        }
        let mut out = [0u8; AMDGPU_BO_LIST_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_BO_LIST, &wire_req, &mut out)?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_GEM_METADATA`: 288-byte value struct (uses heap slot).
    fn amdgpu_gem_metadata(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut input = [0u8; AMDGPU_GEM_METADATA_BYTES];
        read_user_bytes(arg, &mut input)?;
        let mut output = [0u8; AMDGPU_GEM_METADATA_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_METADATA, &input, &mut output)?;
        write_user_bytes(arg, &output[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_GEM_OP`: `GET_GEM_CREATE_INFO` reads 32 bytes into user `value`
    /// pointer; `SET_PLACEMENT` passes a domain bitmask value directly.
    fn amdgpu_gem_op(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_GEM_OP_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let op = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let value = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        match op {
            wire::AMDGPU_GEM_OP_GET_GEM_CREATE_INFO => {
                if value == 0 {
                    return Err(errno(EINVAL));
                }
                let mut wire_req = raw;
                wire_req[8..16].fill(0);
                let mut out = [0u8; GEM_CREATE_BYTES];
                let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_OP, &wire_req, &mut out)?;
                write_user_bytes(value, &out[..produced])?;
                Ok(0)
            }
            wire::AMDGPU_GEM_OP_SET_PLACEMENT => {
                let _ = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_GEM_OP, &raw, &mut [])?;
                Ok(0)
            }
            _ => Err(errno(EINVAL)),
        }
    }

    /// `AMDGPU_WAIT_FENCES`: flattens up to `DVM_GPU_POOL_MAX_WAIT_FENCES`
    /// 24-byte `drm_amdgpu_fence` structs inline after the 24-byte header.
    fn amdgpu_wait_fences(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_WAIT_FENCES_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let fences_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let fence_count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        if fence_count == 0 || fence_count > wire::DVM_GPU_POOL_MAX_WAIT_FENCES || fences_ptr == 0 {
            return Err(errno(EINVAL));
        }
        let array_bytes = fence_count * AMDGPU_FENCE_BYTES;
        let total = AMDGPU_WAIT_FENCES_BYTES + array_bytes;
        let mut wire_req = Vec::new();
        wire_req.try_reserve_exact(total).map_err(|_| errno(ENOMEM))?;
        let mut hdr = raw;
        hdr[0..8].fill(0);
        wire_req.extend_from_slice(&hdr);
        wire_req.resize(total, 0);
        read_user_bytes(fences_ptr, &mut wire_req[AMDGPU_WAIT_FENCES_BYTES..total])?;
        let mut out = [0u8; AMDGPU_WAIT_FENCES_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_WAIT_FENCES, &wire_req, &mut out)?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_FENCE_TO_HANDLE`: admits `GET_SYNCOBJ` (handle-only, no fd).
    fn amdgpu_fence_to_handle(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_FENCE_TO_HANDLE_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let what = u32::from_le_bytes(raw[24..28].try_into().unwrap());
        let pad = u32::from_le_bytes(raw[28..32].try_into().unwrap());
        if pad != 0 {
            return Err(errno(EINVAL));
        }
        if what != wire::AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ {
            return Err(errno(EOPNOTSUPP));
        }
        let mut out = [0u8; AMDGPU_FENCE_TO_HANDLE_BYTES];
        let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_FENCE_TO_HANDLE, &raw, &mut out)?;
        write_user_bytes(arg, &out[..produced])?;
        Ok(0)
    }

    /// `AMDGPU_INFO`: allowlists admitted queries (up to 4 KiB via heap slot,
    /// fast inline ctx ring for `<= 96` B), zeroes `return_pointer` on the
    /// wire, and copies the bounded DVM response back to user memory.
    fn amdgpu_info(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; AMDGPU_INFO_BYTES];
        read_user_bytes(arg, &mut raw)?;
        let return_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let return_size = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
        let query = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if !is_allowed_info_query(query) {
            return Err(errno(EOPNOTSUPP));
        }
        if return_ptr == 0 || return_size == 0 || return_size > wire::DVM_GPU_POOL_MAX_INFO_BYTES {
            return Err(errno(EINVAL));
        }
        if query == wire::AMDGPU_INFO_READ_MMR_REG {
            let count = u32::from_le_bytes(raw[20..24].try_into().unwrap());
            let flags = u32::from_le_bytes(raw[28..32].try_into().unwrap());
            if count == 0
                || count > wire::DVM_GPU_POOL_MAX_MMR_COUNT
                || flags != 0
                || return_size != (count as usize) * 4
            {
                return Err(errno(EINVAL));
            }
        }
        raw[0..8].fill(0);
        if return_size <= wire::DVM_GPU_POOL_MAX_INLINE_INFO_BYTES {
            let mut out = [0u8; wire::DVM_GPU_POOL_MAX_INLINE_INFO_BYTES];
            let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_INFO, &raw, &mut out[..return_size])?;
            write_user_bytes(return_ptr, &out[..produced])?;
        } else {
            let mut out = Vec::new();
            out.try_reserve_exact(return_size).map_err(|_| errno(ENOMEM))?;
            out.resize(return_size, 0);
            let produced = self.drm_ioctl(wire::DRM_IOCTL_AMDGPU_INFO, &raw, &mut out[..return_size])?;
            write_user_bytes(return_ptr, &out[..produced])?;
        }
        Ok(0)
    }

    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD` (A2): exports a DVM-owned `amdgpu` BO as
    /// an unforgeable `VirtgpuPrimeCapability` fd (`zwp_linux_dmabuf_v1` + DVM
    /// compositor import on the same physical GPU).
    fn prime_handle_to_fd(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut req = read_current_struct::<DrmPrimeHandle>(arg)?;
        let allowed_flags = linux_abi::O_CLOEXEC | linux_abi::O_RDWR;
        if req.handle == 0 || (u64::from(req.flags) & !allowed_flags) != 0 {
            return Err(errno(EINVAL));
        }
        let bo_bytes = self
            .inner
            .lock()
            .objects
            .get(&req.handle)
            .map(|o| o.bytes)
            .ok_or(errno(EINVAL))?;
        self.ensure_context()?;
        let mut args = [0; 12];
        args[0] = u64::from(req.handle);
        args[1] = u64::from(req.flags);
        let (reply, provider_generation) =
            self.rpc(wire::DVM_GPU_RPC_OP_PRIME_EXPORT, args, &[], &mut [])?;
        let export_id = reply.results[0];
        let size_bytes = reply.results[1];
        if export_id == 0 || size_bytes < bo_bytes {
            if export_id != 0 {
                gpu_rpc::enqueue_prime_release(provider_generation, export_id);
            }
            return Err(errno(EIO));
        }
        let Some(capability) = VirtgpuPrimeCapability::new(
            provider_generation,
            export_id,
            size_bytes,
            0,
            0,
            0,
            0,
            gpu_rpc::enqueue_prime_release,
        ) else {
            gpu_rpc::enqueue_prime_release(provider_generation, export_id);
            return Err(errno(EIO));
        };
        let open_flags = linux_abi::O_RDWR | (u64::from(req.flags) & linux_abi::O_CLOEXEC);
        let installed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state
                .handles_mut()
                .install_with_open_flags(KernelHandle::VirtgpuPrime(capability), open_flags)
        });
        let fd = match installed {
            Some(Some(fd)) => fd,
            Some(None) => return Err(errno(EMFILE)),
            None => return Err(DeviceSysopError::Unsupported),
        };
        let result = i32::try_from(fd).map_err(|_| errno(EMFILE)).and_then(|fd| {
            req.fd = fd;
            write_current_struct(arg, &req)
        });
        if let Err(err) = result {
            let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                let _ = process_state.handles_mut().close(fd);
            });
            return Err(err);
        }
        Ok(0)
    }

    /// `DRM_IOCTL_PRIME_FD_TO_HANDLE` (A2): imports a `VirtgpuPrimeCapability`
    /// fd back into this `amdgpu` DRM file context.
    fn prime_fd_to_handle(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut req = read_current_struct::<DrmPrimeHandle>(arg)?;
        if req.fd < 0 {
            return Err(errno(EINVAL));
        }
        let prime = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            match process_state.handles().get(req.fd as u64) {
                Some(KernelHandle::VirtgpuPrime(prime)) => Some(prime.clone()),
                _ => None,
            }
        })
        .flatten()
        .ok_or(errno(EINVAL))?;
        self.ensure_context()?;
        {
            let inner = self.inner.lock();
            if let Some(expected) = inner.provider_generation
                && expected != prime.provider_generation()
            {
                return Err(errno(ESTALE));
            }
        }
        let mut args = [0; 12];
        args[0] = prime.export_id();
        args[1] = prime.provider_generation();
        let (reply, _) = self.rpc(wire::DVM_GPU_RPC_OP_PRIME_IMPORT, args, &[], &mut [])?;
        let bo_handle = u32::try_from(reply.results[0]).map_err(|_| errno(EIO))?;
        let size_bytes = reply.results[1];
        let bytes = round_up_page(size_bytes)
            .filter(|b| *b != 0 && *b <= wire::DVM_GPU_POOL_MAX_BO_BYTES)
            .ok_or(errno(EIO))?;
        if bo_handle == 0 || u64::from(bo_handle) << MAP_OFFSET_SHIFT > i64::MAX as u64 {
            return Err(errno(EIO));
        }
        // Linux `drm_gem_prime_fd_to_handle` returns the existing per-file GEM
        // handle without incrementing `handle_count` when the BO is already
        // open on this DRM file (userspace `libdrm` shares one device via
        // `SYS_kcmp(KCMP_FILE)`). Do not invent an extra kernel refcount that
        // would outlive the DVM's single `DRM_IOCTL_GEM_CLOSE`.
        let already_known = self.inner.lock().objects.contains_key(&bo_handle);
        if !already_known {
            let mut inner = self.inner.lock();
            if let Err(err) = inner.admit_resource(bytes) {
                drop(inner);
                let mut close_raw = [0u8; GEM_HANDLE_BYTES];
                close_raw[0..4].copy_from_slice(&bo_handle.to_le_bytes());
                let _ = self.drm_ioctl(wire::DRM_IOCTL_GEM_CLOSE, &close_raw, &mut []);
                return Err(err);
            }
            inner.objects.insert(bo_handle, BufferObject { bytes, lease: None, sharing: false });
        }
        req.handle = bo_handle;
        if let Err(err) = write_current_struct(arg, &req) {
            if !already_known {
                let mut close_raw = [0u8; GEM_HANDLE_BYTES];
                close_raw[0..4].copy_from_slice(&bo_handle.to_le_bytes());
                let _ = self.drm_ioctl(wire::DRM_IOCTL_GEM_CLOSE, &close_raw, &mut []);
                let mut inner = self.inner.lock();
                if inner.objects.remove(&bo_handle).is_some() {
                    inner.gpu_bytes = inner.gpu_bytes.saturating_sub(bytes);
                }
            }
            return Err(err);
        }
        Ok(0)
    }

    /// `DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD`: exports a binary syncobj's fence as an
    /// async `sync_file` fd (`EXPORT_SYNC_FILE`), backed by the DVM fence
    /// watcher (`OP_SYNCOBJ_EXPORT_SYNC_FILE` + `OP_FENCE_SIGNAL`). Accepts both
    /// 16-byte (Linux <= 6.12) and 24-byte (Linux 6.13+ with `point == 0`) UAPI.
    fn syncobj_handle_to_fd(&self, arg: u64, struct_bytes: usize) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; SYNCOBJ_HANDLE_V2_BYTES];
        read_user_bytes(arg, &mut raw[..struct_bytes])?;
        let handle = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let pad = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let point = if struct_bytes >= SYNCOBJ_HANDLE_V2_BYTES {
            u64::from_le_bytes(raw[16..24].try_into().unwrap())
        } else {
            0
        };
        if handle == 0 || pad != 0 || point != 0 {
            return Err(errno(EINVAL));
        }
        if flags != wire::DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE {
            return Err(errno(if flags == 0 { EOPNOTSUPP } else { EINVAL }));
        }
        self.ensure_context()?;
        let mut args = [0u64; 12];
        args[0] = u64::from(handle);
        let (reply, observed, ticket) = self.rpc_with_ticket(
            wire::DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE,
            args,
            &[],
            &mut [],
        )?;
        if reply.results[0] != 1 {
            self.lose(true);
            return Err(errno(EIO));
        }
        let fence = alloc::sync::Arc::new(SharedGpuFence::new(observed, ticket));
        crate::user::syscall::linux::export_pending_virtgpu_fence(fence, |fd| {
            raw[8..12].copy_from_slice(&fd.to_le_bytes());
            write_user_bytes(arg, &raw[..struct_bytes]).map_err(|_| EFAULT)
        })
        .map_err(errno)?;
        Ok(0)
    }

    /// `DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE`: imports a `sync_file` fd into a binary
    /// syncobj (`IMPORT_SYNC_FILE`) by waiting for the fence to signal and then
    /// signaling the DVM syncobj handle.
    fn syncobj_fd_to_handle(&self, arg: u64, struct_bytes: usize) -> Result<u64, DeviceSysopError> {
        let mut raw = [0u8; SYNCOBJ_HANDLE_V2_BYTES];
        read_user_bytes(arg, &mut raw[..struct_bytes])?;
        let handle = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let flags = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let fd = i32::from_le_bytes(raw[8..12].try_into().unwrap());
        let pad = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let point = if struct_bytes >= SYNCOBJ_HANDLE_V2_BYTES {
            u64::from_le_bytes(raw[16..24].try_into().unwrap())
        } else {
            0
        };
        if handle == 0 || fd < 0 || pad != 0 || point != 0 {
            return Err(errno(EINVAL));
        }
        if flags != wire::DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE {
            return Err(errno(if flags == 0 { EOPNOTSUPP } else { EINVAL }));
        }
        let is_sync = crate::user::syscall::linux::wait_virtgpu_sync_file(fd).map_err(errno)?;
        if !is_sync {
            return Err(errno(EINVAL));
        }
        let mut signal_wire = [0u8; SYNCOBJ_ARRAY_BYTES + 4];
        signal_wire[8..12].copy_from_slice(&1u32.to_le_bytes());
        signal_wire[SYNCOBJ_ARRAY_BYTES..SYNCOBJ_ARRAY_BYTES + 4]
            .copy_from_slice(&handle.to_le_bytes());
        let _ = self.drm_ioctl(wire::DRM_IOCTL_SYNCOBJ_SIGNAL, &signal_wire, &mut [])?;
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
        assert!(is_allowed_info_query(wire::AMDGPU_INFO_READ_MMR_REG));
        assert!(is_allowed_info_query(wire::AMDGPU_INFO_VIDEO_CAPS));
        assert!(!is_allowed_info_query(0x1b)); // VBIOS image query stays refused
        assert!(is_allowed_cs_chunk_id(wire::AMDGPU_CHUNK_ID_IB));
        assert!(is_allowed_cs_chunk_id(wire::AMDGPU_CHUNK_ID_BO_HANDLES));
        assert!(!is_allowed_cs_chunk_id(0xff));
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
