//! Compat Linux virtio-gpu render node (`/dev/dri/renderD128`).
//!
//! An unmodified Mesa virgl winsys speaks `DRM_IOCTL_VIRTGPU_*` to this node.
//! RustOS owns no GPU: every operation is validated here and forwarded over
//! the `RSDVMGR1` render channel ([`kernel_io_manager::api::gpu_rpc`]) to a
//! render worker in the Linux driver domain that replays it on a real
//! virtio-gpu render fd. See `docs/ai/abi/gpu-rpc.md`.
//!
//! - **Owner:** Ring0 compat mechanism. Admission (who may open the node) is
//!   `devmgrd` policy; the `vfsd` route only classifies the path.
//! - **State:** one [`RenderFile`] per open file description, stored in the
//!   description's `device_state` slot, so `dup`/`fork` clones share it and the
//!   last close drops it. It holds the DVM context id and a table of buffer
//!   objects. A buffer object's guest memory ("shadow") is fixed-size,
//!   Job-charged backing created on first `MAP` or transfer; user space maps
//!   those same pages. Shadows do not consume IPC region slots.
//!   The DVM holds the real object, so transfers copy the touched bytes across
//!   the channel (`TRANSFER_COPY`) and the worker performs the real transfer.
//! - **Blocking:** channel calls sleep. No process-state or object lock is
//!   held across one; a per-file `busy` flag serializes the file's requests
//!   because the worker serializes one context. `WAIT` only waits for the
//!   provider; it does not copy into an existing mapping.
//! - **Teardown:** dropping a file cannot sleep (it runs under handle-table
//!   locks), so it releases shadow memory and queues the context id;
//!   [`reap_dead_contexts`] sends `CONTEXT_DESTROY` from the next ioctl.
//! - **Failure:** nothing is faked. A worker error is reported as the same
//!   errno the real ioctl returned; an unavailable channel is `ENODEV`.
//! - **Not supported (refused, not emulated):** blob resources, in-fence
//!   fds, syncobjs, `NUM_RINGS` contexts.
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::{self, GpuRpcError};
use kernel_ps::api::handles::VirtgpuPrimeCapability;

use super::device::{DeviceSysopError, read_current_struct, write_current_struct};
use super::render_node::RenderPolicyGrant;
use super::usermem;
use crate::multitask::{self, MemfdError, MemfdHandle};
use kernel_ps::api::MemfdMappingHold;
use crate::user::handles::KernelHandle;
use crate::user::linux as linux_abi;
use rustos_user_abi::ioctl::{iow, iowr};

mod exec_sync;
mod profile;
mod shadow_delta;

fn now_ns() -> u64 {
    crate::arch::rtc::monotonic_nanos()
}

const ESRCH: i64 = 3;
const E2BIG: i64 = 7;
const EAGAIN: i64 = 11;
const ENOBUFS: i64 = 105;
const ENOMEM: i64 = 12;
const EBUSY: i64 = 16;
const EEXIST: i64 = 17;
const ENODEV: i64 = 19;
const EINVAL: i64 = 22;
const ENOTTY: i64 = 25;
const EIO: i64 = 5;
const ETIMEDOUT: i64 = 110;
const ESTALE: i64 = 116;
const EMFILE: i64 = 24;

const PAGE: u64 = 4096;
/// The fence wait mirrors the channel's own bound on one call.
const FENCE_TIMEOUT_NANOS: u64 = 30_000_000_000;
const NANOS_PER_SECOND: u64 = 1_000_000_000;
const MAX_CONTEXT_PARAMS: u32 = 64;

const DRM_BASE: u8 = b'd';
const DRM_COMMAND_BASE: u8 = 0x40;
const DRM_CAP_PRIME: u64 = 0x05;
const DRM_PRIME_CAP_IMPORT: u64 = 0x01;
const DRM_PRIME_CAP_EXPORT: u64 = 0x02;
const DRM_IOCTL_VERSION: u64 = iowr::<DrmVersion>(DRM_BASE, 0x00);
const DRM_IOCTL_GET_CAP: u64 = iowr::<DrmGetCap>(DRM_BASE, 0x0c);
const DRM_IOCTL_GEM_CLOSE: u64 = iow::<DrmGemClose>(DRM_BASE, 0x09);
const DRM_IOCTL_PRIME_HANDLE_TO_FD: u64 = iowr::<DrmPrimeHandle>(DRM_BASE, 0x2d);
const DRM_IOCTL_PRIME_FD_TO_HANDLE: u64 = iowr::<DrmPrimeHandle>(DRM_BASE, 0x2e);
const DRM_IOCTL_VIRTGPU_MAP: u64 = iowr::<VirtgpuMap>(DRM_BASE, DRM_COMMAND_BASE + 0x01);
const DRM_IOCTL_VIRTGPU_EXECBUFFER: u64 = iowr::<VirtgpuExecbuffer>(DRM_BASE, DRM_COMMAND_BASE + 0x02);
const DRM_IOCTL_VIRTGPU_GETPARAM: u64 = iowr::<VirtgpuGetparam>(DRM_BASE, DRM_COMMAND_BASE + 0x03);
const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE: u64 =
    iowr::<VirtgpuResourceCreate>(DRM_BASE, DRM_COMMAND_BASE + 0x04);
const DRM_IOCTL_VIRTGPU_RESOURCE_INFO: u64 =
    iowr::<VirtgpuResourceInfo>(DRM_BASE, DRM_COMMAND_BASE + 0x05);
const DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST: u64 =
    iowr::<VirtgpuTransfer>(DRM_BASE, DRM_COMMAND_BASE + 0x06);
const DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST: u64 =
    iowr::<VirtgpuTransfer>(DRM_BASE, DRM_COMMAND_BASE + 0x07);
const DRM_IOCTL_VIRTGPU_WAIT: u64 = iowr::<VirtgpuWait>(DRM_BASE, DRM_COMMAND_BASE + 0x08);
const DRM_IOCTL_VIRTGPU_GET_CAPS: u64 = iowr::<VirtgpuGetCaps>(DRM_BASE, DRM_COMMAND_BASE + 0x09);
const DRM_IOCTL_VIRTGPU_CONTEXT_INIT: u64 =
    iowr::<VirtgpuContextInit>(DRM_BASE, DRM_COMMAND_BASE + 0x0b);

const VIRTGPU_EXECBUF_FENCE_FD_IN: u32 = 0x01;
const VIRTGPU_EXECBUF_FENCE_FD_OUT: u32 = 0x02;
const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
const VIRTGPU_CONTEXT_PARAM_CAPSET_ID: u64 = 0x0001;
const VIRTGPU_CONTEXT_PARAM_DEBUG_NAME: u64 = 0x0004;
const VIRTGPU_WAIT_NOWAIT: u32 = 1;

/// virtio-gpu `PIPE_BUFFER` resource target.
const PIPE_BUFFER: u32 = 0;

const DRIVER_NAME: &[u8] = b"virtio_gpu";
const DRIVER_DATE: &[u8] = b"0";
const DRIVER_DESC: &[u8] = b"virtio GPU";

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
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuMap {
    offset: u64,
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuExecbuffer {
    flags: u32,
    size: u32,
    command: u64,
    bo_handles: u64,
    num_bo_handles: u32,
    fence_fd: i32,
    ring_idx: u32,
    syncobj_stride: u32,
    num_in_syncobjs: u32,
    num_out_syncobjs: u32,
    in_syncobjs: u64,
    out_syncobjs: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuGetparam {
    param: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuResourceCreate {
    target: u32,
    format: u32,
    bind: u32,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    last_level: u32,
    nr_samples: u32,
    flags: u32,
    bo_handle: u32,
    res_handle: u32,
    size: u32,
    stride: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuResourceInfo {
    bo_handle: u32,
    res_handle: u32,
    size: u32,
    blob_mem: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuBox {
    x: u32,
    y: u32,
    z: u32,
    w: u32,
    h: u32,
    d: u32,
}

/// `drm_virtgpu_3d_transfer_to_host` and `..._from_host` share one layout.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuTransfer {
    bo_handle: u32,
    box_: VirtgpuBox,
    level: u32,
    offset: u32,
    stride: u32,
    layer_stride: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuWait {
    handle: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuGetCaps {
    cap_set_id: u32,
    cap_set_ver: u32,
    addr: u64,
    size: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuContextInit {
    num_params: u32,
    pad: u32,
    ctx_set_params: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtgpuContextParam {
    param: u64,
    value: u64,
}

/// Fixed-size guest backing. The memfd is internal, never installed as an fd.
#[derive(Clone)]
struct Shadow {
    backing: MemfdHandle,
    len: usize,
}

fn backing_errno(error: MemfdError) -> i64 {
    match error {
        MemfdError::NoMemory => ENOMEM,
        MemfdError::PermissionDenied => 13, // EACCES
        MemfdError::InvalidArgument => EINVAL,
        MemfdError::Busy => EAGAIN,
    }
}

/// One published channel call of this file and when it was published.
struct PendingRpc {
    call: gpu_rpc::GpuRpcCall,
    started_ns: u64,
    payload_bytes: usize,
}

/// Copy-only shadow uploads of one submission kept in flight at once, so the
/// next chunk's copy into the transport overlaps the worker's copy of the last.
const EXEC_UPLOAD_DEPTH: usize = 4;
/// Copy-only post-fence reads can overlap guest publication of the prior
/// response with the provider staging the next. Uses the same bounded credit
/// footprint as the transmit path; no new operation or wire capability.
const EXEC_READBACK_DEPTH: usize = 4;
/// Maximum asynchronous `EXECBUFFER` fences kept in flight per open render
/// file, keeping per-context scoreboard usage well below the 256-entry cap.
const MAX_IN_FLIGHT_EXECS: usize = 8;

struct PendingExec {
    ticket: u64,
    generation: u64,
    handles: Vec<u32>,
}

struct ExecShadowChunk {
    shadow: Shadow,
    args: [u64; 12],
    uploaded: Option<Vec<u8>>,
}

#[derive(Clone)]
struct BufferObject {
    res_handle: u32,
    /// `VIRGL_BIND_*` from creation; `None` for an imported object.
    bind: Option<u32>,
    /// True once exported or imported via PRIME; disables EXECBUFFER upload
    /// pipelining so a failed upload cannot run a submit on shared backing.
    shared_prime: bool,
    map_offset: u64,
    size: u64,
    target: u32,
    format: u32,
    width: u32,
    height: u32,
    stride: u32,
    shadow: Option<Shadow>,
}

struct Inner {
    context_initialized: bool,
    lost: bool,
    faulted: bool,
    provider_generation: Option<u64>,
    grant: RenderPolicyGrant,
    gpu_bytes: u64,
    visible_bytes: u64,
    submit_window_start_ns: u64,
    submit_window_count: u32,
    next_map_offset: u64,
    objects: BTreeMap<u32, BufferObject>,
    pending_execs: VecDeque<PendingExec>,
}

impl Inner {
    fn reserve_map_offset(&mut self) -> Result<u64, DeviceSysopError> {
        let offset = self.next_map_offset;
        self.next_map_offset = offset.checked_add(PAGE)
            .filter(|next| *next <= i64::MAX as u64)
            .ok_or(errno(ENOMEM))?;
        Ok(offset)
    }

    fn admit_resource(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        if self.objects.len() >= self.grant.max_buffer_objects {
            return Err(errno(ENOMEM));
        }
        let next = self
            .gpu_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_gpu_bytes)
            .ok_or(errno(ENOMEM))?;
        self.gpu_bytes = next;
        Ok(())
    }

    fn refund_resource(&mut self, bytes: u64) {
        self.gpu_bytes = self.gpu_bytes.saturating_sub(bytes);
    }

    fn admit_visible(&mut self, bytes: u64) -> Result<(), DeviceSysopError> {
        let next = self
            .visible_bytes
            .checked_add(bytes)
            .filter(|total| *total <= self.grant.max_visible_bytes)
            .ok_or(errno(ENOMEM))?;
        self.visible_bytes = next;
        Ok(())
    }

    fn admit_submit(&mut self, now_ns: u64) -> Result<(), DeviceSysopError> {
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
    context: u32,
    busy: AtomicBool,
    inner: spin::Mutex<Inner>,
    profile: spin::Mutex<profile::Profile>,
}

struct DeadRenderContext {
    context: u32,
    lease_token: u64,
    devmgrd_epoch: u64,
    faulted: bool,
}

/// DVM contexts whose owning file was dropped and still need `CONTEXT_DESTROY`
/// plus Ring3 lease/strike accounting in `devmgrd`.
static DEAD_CONTEXTS: spin::Mutex<Vec<DeadRenderContext>> = spin::Mutex::new(Vec::new());
static NEXT_CONTEXT: AtomicU32 = AtomicU32::new(1);
static RENDER_IOCTL_ERROR_LOGS: AtomicU32 = AtomicU32::new(0);
static RENDER_EXEC_IN_FENCE_LOGS: AtomicU32 = AtomicU32::new(0);

/// Queue a closed render file of another backend for `CONTEXT_DESTROY` and
/// the Ring3 lease/strike accounting [`reap_dead_contexts`] performs.
pub(super) fn queue_dead_context(context: u32, lease_token: u64, devmgrd_epoch: u64, faulted: bool) {
    if context != 0 || lease_token != 0 {
        DEAD_CONTEXTS.lock().push(DeadRenderContext { context, lease_token, devmgrd_epoch, faulted });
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
    pub(super) fn new_with_grant(context: u32, grant: RenderPolicyGrant) -> Self {
        Self {
            context,
            busy: AtomicBool::new(false),
            inner: spin::Mutex::new(Inner {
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
            profile: spin::Mutex::new(profile::Profile::default()),
        }
    }
}

impl Drop for RenderFile {
    fn drop(&mut self) {
        let inner = self.inner.get_mut();
        queue_dead_context(self.context, inner.grant.lease_token, inner.grant.devmgrd_epoch, inner.faulted);
        // Objects release their backing below. Any live mmap independently
        // retains and accounts its pages through its MemfdMappingHold.
    }
}

/// Holds the per-file request slot; released on drop on every path.
pub(super) struct Busy<'a>(&'a AtomicBool);

impl<'a> Busy<'a> {
    pub(super) fn acquire(flag: &'a AtomicBool) -> Self {
        while flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            gpu_rpc::pause();
        }
        Self(flag)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub(super) fn errno(value: i64) -> DeviceSysopError {
    DeviceSysopError::Errno(value)
}

pub(super) fn rpc_error(error: GpuRpcError) -> DeviceSysopError {
    errno(match error {
        GpuRpcError::Unavailable => ENODEV,
        GpuRpcError::Invalid => EINVAL,
        GpuRpcError::Timeout => ETIMEDOUT,
        GpuRpcError::Protocol => EIO,
        GpuRpcError::NoFenceCredit => EAGAIN,
    })
}

fn user_error(_: crate::memory::paging::AddressSpaceError) -> DeviceSysopError {
    // A bad user pointer is the only way a user copy fails here.
    errno(14)
}

/// Sends `CONTEXT_DESTROY` and notifies `devmgrd` for every closed render file.
pub(crate) fn reap_dead_contexts() {
    loop {
        let Some(dead) = DEAD_CONTEXTS.lock().pop() else {
            return;
        };
        if dead.context != 0 {
            // The worker lazily opened a render fd for this context; a failure
            // (channel gone) leaves nothing more to release on this side.
            let _ = gpu_rpc::call(dead.context, wire::DVM_GPU_RPC_OP_CONTEXT_DESTROY, [0; 12], &[], &mut []);
            gpu_rpc::fence_release_context(dead.context);
        }
        crate::user::syscall::linux::release_render_lease_via_devmgrd(
            dead.lease_token,
            dead.devmgrd_epoch,
            dead.context,
            dead.faulted,
        );
    }
}

/// Handle the virtio UAPI for an already pinned, admitted render description.
pub(super) fn ioctl(file: &RenderFile, process_id: u64, request: u64, arg: u64) -> Result<u64, DeviceSysopError> {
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
        // Keep capability probes from crowding out actual frame failures.
        if matches!(request,
            DRM_IOCTL_VIRTGPU_RESOURCE_CREATE | DRM_IOCTL_VIRTGPU_RESOURCE_INFO
                | DRM_IOCTL_VIRTGPU_MAP | DRM_IOCTL_VIRTGPU_EXECBUFFER
                | DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST | DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST
                | DRM_IOCTL_VIRTGPU_WAIT | DRM_IOCTL_PRIME_HANDLE_TO_FD | DRM_IOCTL_PRIME_FD_TO_HANDLE
        ) && RENDER_IOCTL_ERROR_LOGS.fetch_add(1, Ordering::Relaxed) < 24 {
            nucleus_core::debug::write_debugcon_only_line(alloc::format!(
                "virtgpu-render: ioctl failed pid={process_id} request={request:#x} error={err:?}"
            ).as_bytes());
        }
    }
    result
}

/// Frames and a mapping hold for `mmap` of a buffer object at the offset a
/// previous `VIRTGPU_MAP` returned. The caller maps the frames and records
/// the hold with the mapping.
pub(super) fn map_buffer_object(
    file: &RenderFile,
    offset: u64,
    len: u64,
    writable: bool,
) -> Result<(Vec<u64>, MemfdMappingHold), i64> {
    if !offset.is_multiple_of(PAGE) {
        return Err(EINVAL);
    }
    let shadow = {
        let inner = file.inner.lock();
        if inner.lost {
            return Err(EIO);
        }
        let object = inner.objects.values().find(|object| object.map_offset == offset).ok_or(EINVAL)?;
        if len != round_up_page(object.size) {
            return Err(EINVAL);
        }
        // Pin before close can remove the object, without taking the ioctl
        // owner lock. mmap already holds the process mapping transaction.
        object.shadow.clone().ok_or(EINVAL)?
    };
    shadow.backing.acquire_mapping(0, shadow.len, writable).map_err(backing_errno)
}

fn shadow_chunks(len: usize) -> impl Iterator<Item = (usize, usize)> {
    let chunk = wire::DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as usize;
    (0..len).step_by(chunk).map(move |start| (start, (len - start).min(chunk)))
}

fn shadow_copy_args(handle: u32, start: usize, count: usize) -> [u64; 12] {
    let mut args = [0u64; 12];
    args[0] = u64::from(handle);
    args[8] = start as u64;
    args[9] = count as u64;
    args[10] = wire::DVM_GPU_RPC_TRANSFER_COPY;
    args
}

fn round_up_page(value: u64) -> u64 {
    value.div_ceil(PAGE) * PAGE
}

fn ioctl_version(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut version = read_current_struct::<DrmVersion>(arg)?;
    version.version_major = 0;
    version.version_minor = 1;
    version.version_patchlevel = 0;
    for (ptr, len, value) in [
        (version.name, version.name_len, DRIVER_NAME),
        (version.date, version.date_len, DRIVER_DATE),
        (version.desc, version.desc_len, DRIVER_DESC),
    ] {
        let count = usize::try_from(len).unwrap_or(usize::MAX).min(value.len());
        if ptr != 0 && count != 0 {
            usermem::write_current_user_bytes(ptr, &value[..count]).map_err(user_error)?;
        }
    }
    version.name_len = DRIVER_NAME.len() as u64;
    version.date_len = DRIVER_DATE.len() as u64;
    version.desc_len = DRIVER_DESC.len() as u64;
    write_current_struct(arg, &version)?;
    Ok(0)
}

fn ioctl_get_cap(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut cap = read_current_struct::<DrmGetCap>(arg)?;
    cap.value = match cap.capability {
        DRM_CAP_PRIME if gpu_rpc::ready() => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        // KMS, dumb buffers, and syncobj emulation are not provided on a render node.
        _ => 0,
    };
    write_current_struct(arg, &cap)?;
    Ok(0)
}

impl RenderFile {
    fn lose(&self, faulted: bool) {
        let pending = {
            let mut inner = self.inner.lock();
            inner.lost = true;
            if faulted {
                inner.faulted = true;
            }
            core::mem::take(&mut inner.pending_execs)
        };
        for exec in pending {
            gpu_rpc::fence_release(exec.ticket);
        }
    }

    /// Waits for one issued `EXECBUFFER` fence, records blocking fence time,
    /// and marks the context lost (releasing any remaining pending fences) on
    /// GPU fault, timeout, or provider loss.
    fn wait_exec_fence(
        &self,
        expected_generation: u64,
        ticket: u64,
    ) -> Result<u64, DeviceSysopError> {
        let fence_started_ns = now_ns();
        let status = gpu_rpc::fence_wait_for_generation(
            expected_generation,
            ticket,
            FENCE_TIMEOUT_NANOS,
        );
        if status.is_err() {
            gpu_rpc::fence_release(ticket);
        }
        match status {
            Ok(0) => {
                let fence_timestamp_ns = now_ns();
                self.profile.lock().record_fence(fence_timestamp_ns.saturating_sub(fence_started_ns));
                Ok(fence_timestamp_ns)
            }
            Ok(failed) => {
                self.lose(true);
                Err(errno(i64::from(failed).saturating_abs()))
            }
            Err(error) => {
                self.lose(!matches!(error, gpu_rpc::GpuRpcError::Unavailable));
                Err(rpc_error(error))
            }
        }
    }

    /// Non-blockingly retires any already-signaled `EXECBUFFER` fences from
    /// the front of the per-file FIFO queue.
    fn reap_completed_execs(&self) -> Result<(), DeviceSysopError> {
        loop {
            let front = {
                let inner = self.inner.lock();
                inner.pending_execs.front().map(|exec| (exec.generation, exec.ticket))
            };
            let Some((generation, ticket)) = front else {
                return Ok(());
            };
            match gpu_rpc::fence_poll_for_generation(generation, ticket) {
                Ok(None) => return Ok(()),
                Ok(Some(0)) => {
                    let _ = self.inner.lock().pending_execs.pop_front();
                }
                Ok(Some(failed)) => {
                    let _ = self.inner.lock().pending_execs.pop_front();
                    self.lose(true);
                    return Err(errno(i64::from(failed).saturating_abs()));
                }
                Err(error) => {
                    let _ = self.inner.lock().pending_execs.pop_front();
                    gpu_rpc::fence_release(ticket);
                    self.lose(!matches!(error, gpu_rpc::GpuRpcError::Unavailable));
                    return Err(rpc_error(error));
                }
            }
        }
    }

    fn drain_pending_exec_count(&self, count: usize) -> Result<(), DeviceSysopError> {
        for _ in 0..count {
            let next = self.inner.lock().pending_execs.pop_front();
            let Some(exec) = next else { break };
            self.wait_exec_fence(exec.generation, exec.ticket)?;
        }
        Ok(())
    }

    fn drain_pending_execs_for_handles(&self, handles: &[u32]) -> Result<bool, DeviceSysopError> {
        self.reap_completed_execs()?;
        if handles.is_empty() {
            return Ok(false);
        }
        let drain_count = {
            let inner = self.inner.lock();
            inner
                .pending_execs
                .iter()
                .rposition(|exec| exec.handles.iter().any(|h| handles.contains(h)))
                .map(|idx| idx + 1)
                .unwrap_or(0)
        };
        if drain_count == 0 {
            return Ok(false);
        }
        self.drain_pending_exec_count(drain_count)?;
        Ok(true)
    }

    fn drain_pending_execs_for_handle(&self, handle: u32) -> Result<bool, DeviceSysopError> {
        self.drain_pending_execs_for_handles(&[handle])
    }

    fn drain_all_pending_execs(&self) -> Result<(), DeviceSysopError> {
        self.reap_completed_execs()?;
        let count = self.inner.lock().pending_execs.len();
        if count != 0 {
            self.drain_pending_exec_count(count)?;
        }
        Ok(())
    }

    /// One channel call under the enclosing ioctl's operation ownership.
    fn rpc(
        &self,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response: &mut [u8],
    ) -> Result<gpu_rpc::GpuRpcReply, DeviceSysopError> {
        let pending = self.rpc_submit(op, args, payload, response.len())?;
        self.rpc_finish(op, pending, response)
    }

    /// Publish one channel call; [`Self::rpc_finish`] settles it.
    fn rpc_submit(
        &self,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<PendingRpc, DeviceSysopError> {
        let expected_generation = {
            let inner = self.inner.lock();
            if inner.lost {
                return Err(errno(EIO));
            }
            inner.provider_generation.unwrap_or(0)
        };
        let started_ns = now_ns();
        match gpu_rpc::submit_for_generation(expected_generation, self.context, op, args, payload, response_capacity) {
            Ok(call) => Ok(PendingRpc { call, started_ns, payload_bytes: payload.len() }),
            Err(error) => {
                self.profile.lock().record_rpc(now_ns().saturating_sub(started_ns), payload.len(), 0);
                Err(self.submission_failed(error))
            }
        }
    }

    /// Non-blocking publish; `Ok(None)` means transport credit is saturated.
    fn rpc_try_submit(
        &self,
        op: u16,
        args: [u64; 12],
        payload: &[u8],
        response_capacity: usize,
    ) -> Result<Option<PendingRpc>, DeviceSysopError> {
        let expected_generation = {
            let inner = self.inner.lock();
            if inner.lost {
                return Err(errno(EIO));
            }
            inner.provider_generation.unwrap_or(0)
        };
        let started_ns = now_ns();
        match gpu_rpc::try_submit_for_generation(expected_generation, self.context, op, args, payload, response_capacity) {
            Ok(Some(call)) => Ok(Some(PendingRpc { call, started_ns, payload_bytes: payload.len() })),
            Ok(None) => Ok(None),
            Err(error) => {
                self.profile.lock().record_rpc(now_ns().saturating_sub(started_ns), payload.len(), 0);
                Err(self.submission_failed(error))
            }
        }
    }

    /// Publish one channel call whose payload is written directly into the
    /// transport slot outside the global transport spin lock.
    fn rpc_submit_fill(
        &self,
        op: u16,
        args: [u64; 12],
        payload_bytes: usize,
        response_capacity: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), DeviceSysopError>,
    ) -> Result<PendingRpc, DeviceSysopError> {
        let expected_generation = {
            let inner = self.inner.lock();
            if inner.lost {
                return Err(errno(EIO));
            }
            inner.provider_generation.unwrap_or(0)
        };
        let started_ns = now_ns();
        match gpu_rpc::submit_with_fill_for_generation(
            expected_generation, self.context, op, args, payload_bytes, response_capacity, fill,
        ) {
            Ok(call) => Ok(PendingRpc { call, started_ns, payload_bytes }),
            Err(gpu_rpc::GpuRpcClosureError::Rpc(error)) => {
                self.profile.lock().record_rpc(now_ns().saturating_sub(started_ns), payload_bytes, 0);
                Err(self.submission_failed(error))
            }
            Err(gpu_rpc::GpuRpcClosureError::Caller(error)) => {
                self.profile.lock().record_rpc(now_ns().saturating_sub(started_ns), payload_bytes, 0);
                Err(error)
            }
        }
    }

    fn rpc_finish(
        &self,
        op: u16,
        pending: PendingRpc,
        response: &mut [u8],
    ) -> Result<gpu_rpc::GpuRpcReply, DeviceSysopError> {
        let called = gpu_rpc::wait_for_generation(pending.call, response);
        self.profile.lock().record_rpc(
            now_ns().saturating_sub(pending.started_ns),
            pending.payload_bytes,
            called.as_ref().map_or(0, |(reply, _)| reply.payload_bytes),
        );
        self.settle_rpc_result(op, called)
    }

    /// Wait for a published call and consume its response slot directly
    /// outside the global transport spin lock.
    fn rpc_finish_consume(
        &self,
        op: u16,
        pending: PendingRpc,
        consume: impl FnOnce(&[u8]) -> Result<(), DeviceSysopError>,
    ) -> Result<gpu_rpc::GpuRpcReply, DeviceSysopError> {
        let called = match gpu_rpc::wait_with_consume_for_generation(pending.call, consume) {
            Ok(result) => Ok(result),
            Err(gpu_rpc::GpuRpcClosureError::Rpc(error)) => Err(self.rpc_failed(error)),
            Err(gpu_rpc::GpuRpcClosureError::Caller(error)) => Err(error),
        };
        self.profile.lock().record_rpc(
            now_ns().saturating_sub(pending.started_ns),
            pending.payload_bytes,
            called.as_ref().map_or(0, |(reply, _)| reply.payload_bytes),
        );
        let (reply, observed_generation) = called?;
        self.check_reply_status(op, reply, observed_generation)
    }

    fn settle_rpc_result(
        &self,
        op: u16,
        called: Result<(gpu_rpc::GpuRpcReply, u64), GpuRpcError>,
    ) -> Result<gpu_rpc::GpuRpcReply, DeviceSysopError> {
        let (reply, observed_generation) = called.map_err(|error| self.rpc_failed(error))?;
        self.check_reply_status(op, reply, observed_generation)
    }

    fn check_reply_status(
        &self,
        op: u16,
        reply: gpu_rpc::GpuRpcReply,
        observed_generation: u64,
    ) -> Result<gpu_rpc::GpuRpcReply, DeviceSysopError> {
        {
            let mut inner = self.inner.lock();
            match inner.provider_generation {
                None => inner.provider_generation = Some(observed_generation),
                Some(generation) if generation != observed_generation => {
                    inner.lost = true;
                    return Err(errno(ENODEV));
                }
                Some(_) => {}
            }
        }
        if reply.status != wire::DVM_GPU_RPC_STATUS_OK {
            if op == wire::DVM_GPU_RPC_OP_EXECBUFFER {
                if i64::from(reply.status) == -ENOBUFS {
                    // The worker could not reserve a watcher before issuing
                    // the ioctl. This is backpressure, not GPU/context loss.
                    return Err(errno(EAGAIN));
                }
                self.lose(true);
            }
            return Err(errno(i64::from(reply.status).saturating_abs()));
        }
        Ok(reply)
    }

    /// An unavailable provider before publication cannot have accepted this
    /// operation. Only a never-bound fd can retry discovery. After publication
    /// even the first request may have created context state: fail closed.
    fn submission_failed(&self, error: GpuRpcError) -> DeviceSysopError {
        if matches!(error, GpuRpcError::Unavailable)
            && self.inner.lock().provider_generation.is_none()
        {
            return rpc_error(error);
        }
        self.rpc_failed(error)
    }

    fn rpc_failed(&self, error: gpu_rpc::GpuRpcError) -> DeviceSysopError {
        // Timeout/protocol loss counts as a client fault strike;
        // DVM unavailability/restart does not strike the client.
        match error {
            gpu_rpc::GpuRpcError::Invalid | gpu_rpc::GpuRpcError::NoFenceCredit => {}
            gpu_rpc::GpuRpcError::Unavailable => self.lose(false),
            gpu_rpc::GpuRpcError::Timeout | gpu_rpc::GpuRpcError::Protocol => self.lose(true),
        }
        rpc_error(error)
    }

    /// Settle every outstanding upload, oldest first, and report the first
    /// failure. Never returns with an upload still in flight: a later
    /// submission must not race a stale copy into the same range.
    fn drain_uploads(&self, in_flight: &mut VecDeque<PendingRpc>) -> Result<(), DeviceSysopError> {
        let mut result = Ok(());
        while let Some(pending) = in_flight.pop_front() {
            let settled = self.rpc_finish(wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST, pending, &mut []);
            if result.is_ok() {
                result = settled.map(|_| ());
            }
        }
        result
    }

    fn getparam(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let param = read_current_struct::<VirtgpuGetparam>(arg)?;
        let mut args = [0; 12];
        args[0] = param.param;
        let reply = self.rpc(wire::DVM_GPU_RPC_OP_GETPARAM, args, &[], &mut [])?;
        // `value` is a user pointer to an `int`, as in the Linux driver.
        usermem::write_current_user_bytes(param.value, &(reply.results[0] as i32).to_ne_bytes())
            .map_err(user_error)?;
        Ok(0)
    }

    fn get_caps(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let caps = read_current_struct::<VirtgpuGetCaps>(arg)?;
        let want = (caps.size).min(wire::DVM_GPU_RPC_MAX_CAPS_BYTES) as usize;
        if want == 0 {
            return Err(errno(EINVAL));
        }
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(want).map_err(|_| errno(ENOMEM))?;
        buffer.resize(want, 0);
        let mut args = [0; 12];
        args[0] = u64::from(caps.cap_set_id);
        args[1] = u64::from(caps.cap_set_ver);
        let reply = self.rpc(wire::DVM_GPU_RPC_OP_GET_CAPS, args, &[], &mut buffer)?;
        let produced = reply.payload_bytes.min(want);
        usermem::write_current_user_bytes(caps.addr, &buffer[..produced]).map_err(user_error)?;
        Ok(0)
    }

    fn context_init(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let init = read_current_struct::<VirtgpuContextInit>(arg)?;
        if init.num_params > MAX_CONTEXT_PARAMS {
            return Err(errno(EINVAL));
        }
        let mut capset = 0u64;
        for index in 0..u64::from(init.num_params) {
            let param_ptr = init
                .ctx_set_params
                .checked_add(index * size_of::<VirtgpuContextParam>() as u64)
                .ok_or(errno(EINVAL))?;
            let param = read_current_struct::<VirtgpuContextParam>(param_ptr)?;
            match param.param {
                VIRTGPU_CONTEXT_PARAM_CAPSET_ID => capset = param.value,
                // The name is a debugging label only.
                VIRTGPU_CONTEXT_PARAM_DEBUG_NAME => {}
                // NUM_RINGS / POLL_RINGS_MASK need a ring-aware worker.
                _ => return Err(errno(EINVAL)),
            }
        }
        {
            let mut inner = self.inner.lock();
            if inner.context_initialized {
                return Err(errno(EEXIST));
            }
            inner.context_initialized = true;
        }
        let mut args = [0; 12];
        args[0] = capset;
        if let Err(error) = self.rpc(wire::DVM_GPU_RPC_OP_CONTEXT_CREATE, args, &[], &mut []) {
            self.inner.lock().context_initialized = false;
            return Err(error);
        }
        Ok(0)
    }

    fn resource_create(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut create = read_current_struct::<VirtgpuResourceCreate>(arg)?;
        if create.bo_handle != 0 || create.size == 0 {
            return Err(errno(EINVAL));
        }
        let map_offset = {
            let mut inner = self.inner.lock();
            inner.admit_resource(u64::from(create.size))?;
            match inner.reserve_map_offset() {
                Ok(offset) => offset,
                Err(err) => {
                    inner.refund_resource(u64::from(create.size));
                    return Err(err);
                }
            }
        };
        let args = [
            u64::from(create.target),
            u64::from(create.format),
            u64::from(create.bind),
            u64::from(create.width),
            u64::from(create.height),
            u64::from(create.depth),
            u64::from(create.array_size),
            u64::from(create.last_level),
            u64::from(create.nr_samples),
            u64::from(create.flags),
            u64::from(create.size),
            u64::from(create.stride),
        ];
        let reply = match self.rpc(wire::DVM_GPU_RPC_OP_RESOURCE_CREATE, args, &[], &mut []) {
            Ok(reply) => reply,
            Err(err) => {
                self.inner.lock().refund_resource(u64::from(create.size));
                return Err(err);
            }
        };
        let (Ok(bo_handle), Ok(res_handle)) = (u32::try_from(reply.results[0]), u32::try_from(reply.results[1])) else {
            self.inner.lock().refund_resource(u64::from(create.size));
            self.lose(true);
            return Err(errno(EIO));
        };
        if bo_handle == 0 || res_handle == 0 {
            self.inner.lock().refund_resource(u64::from(create.size));
            self.lose(true);
            return Err(errno(EIO));
        }
        let object = BufferObject {
            res_handle,
            bind: Some(create.bind),
            shared_prime: false,
            map_offset,
            size: u64::from(create.size),
            target: create.target,
            format: create.format,
            width: create.width,
            height: create.height,
            stride: create.stride,
            shadow: None,
        };
        {
            let mut inner = self.inner.lock();
            if let alloc::collections::btree_map::Entry::Vacant(slot) = inner.objects.entry(bo_handle) {
                slot.insert(object);
            } else {
                // Preserve the old mapping descriptor for exact cleanup.
                inner.refund_resource(u64::from(create.size));
                inner.lost = true;
                inner.faulted = true;
                return Err(errno(EIO));
            }
        }
        create.bo_handle = bo_handle;
        create.res_handle = res_handle;
        if let Err(error) = write_current_struct(arg, &create) {
            let _ = self.destroy_object(bo_handle);
            return Err(error);
        }
        Ok(0)
    }

    fn resource_info(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut info = read_current_struct::<VirtgpuResourceInfo>(arg)?;
        let object = self.inner.lock().objects.get(&info.bo_handle).cloned().ok_or(errno(EINVAL))?;
        info.res_handle = object.res_handle;
        info.size = u32::try_from(object.size).map_err(|_| errno(EIO))?;
        info.blob_mem = 0;
        write_current_struct(arg, &info)?;
        Ok(0)
    }

    fn gem_close(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let close = read_current_struct::<DrmGemClose>(arg)?;
        self.destroy_object(close.handle)?;
        Ok(0)
    }

    /// Forgets a buffer object, then destroys it in the DVM. The table entry
    /// goes first so no later ioctl can name it; user mappings keep the shadow
    /// memory alive through their own mapping holds.
    fn destroy_object(&self, handle: u32) -> Result<(), DeviceSysopError> {
        let (exists, lost_before) = {
            let inner = self.inner.lock();
            (inner.objects.contains_key(&handle), inner.lost)
        };
        if !exists {
            return Err(errno(EINVAL));
        }
        if !lost_before {
            // If draining observes a GPU fault, `lose()` marks `inner.lost = true`
            // so the local object cleanup below still frees accounting cleanly.
            let _ = self.drain_pending_execs_for_handle(handle);
        }
        let (object, lost) = {
            let mut inner = self.inner.lock();
            let object = inner.objects.remove(&handle).ok_or(errno(EINVAL))?;
            inner.refund_resource(object.size);
            if let Some(shadow) = &object.shadow {
                inner.visible_bytes -= shadow.len as u64;
            }
            (object, inner.lost)
        };
        drop(object);
        if lost {
            // Context teardown still owns all provider objects. Local
            // close can release its backing without another RPC.
            return Ok(());
        }
        let mut args = [0; 12];
        args[0] = u64::from(handle);
        self.rpc(wire::DVM_GPU_RPC_OP_RESOURCE_DESTROY, args, &[], &mut [])?;
        Ok(())
    }

    fn prime_handle_to_fd(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut req = read_current_struct::<DrmPrimeHandle>(arg)?;
        let allowed_flags = linux_abi::O_CLOEXEC | linux_abi::O_RDWR;
        if req.handle == 0 || (u64::from(req.flags) & !allowed_flags) != 0 {
            return Err(errno(EINVAL));
        }
        let object = {
            let mut inner = self.inner.lock();
            let object = inner.objects.get_mut(&req.handle).ok_or(errno(EINVAL))?;
            object.shared_prime = true;
            object.clone()
        };
        self.drain_pending_execs_for_handle(req.handle)?;
        let mut args = [0; 12];
        args[0] = u64::from(req.handle);
        args[1] = u64::from(req.flags);
        let reply = self.rpc(wire::DVM_GPU_RPC_OP_PRIME_EXPORT, args, &[], &mut [])?;
        let provider_generation = self
            .inner
            .lock()
            .provider_generation
            .ok_or(errno(ENODEV))?;
        let export_id = reply.results[0];
        let size_bytes = reply.results[1];
        if size_bytes < object.size
            || reply.results[2..6] != [object.width, object.height, object.stride, object.format].map(u64::from)
        {
            gpu_rpc::enqueue_prime_release(provider_generation, export_id);
            return Err(errno(EIO));
        }
        let Some(capability) = VirtgpuPrimeCapability::new(
            provider_generation,
            export_id,
            size_bytes,
            object.width,
            object.height,
            object.stride,
            object.format,
            gpu_rpc::enqueue_prime_release,
        ) else {
            gpu_rpc::enqueue_prime_release(provider_generation, export_id);
            return Err(errno(EIO));
        };
        let open_flags =
            linux_abi::O_RDWR | (u64::from(req.flags) & linux_abi::O_CLOEXEC);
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
        let reply = self.rpc(wire::DVM_GPU_RPC_OP_PRIME_IMPORT, args, &[], &mut [])?;
        let bo_handle = u32::try_from(reply.results[0]).map_err(|_| errno(EIO))?;
        if bo_handle == 0 {
            return Err(errno(EIO));
        }
        let existing = self.inner.lock().objects.get(&bo_handle).map(|object| object.res_handle);
        let inserted = (|| {
            let res_handle = u32::try_from(reply.results[6]).map_err(|_| errno(EIO))?;
            if res_handle == 0
                || reply.results[1..6] != [
                    prime.size_bytes(),
                    u64::from(prime.width()),
                    u64::from(prime.height()),
                    u64::from(prime.stride()),
                    u64::from(prime.virgl_format()),
                ]
            {
                return Err(errno(EIO));
            }
            // Linux PRIME returns the same file-local GEM handle on repeated
            // import. It is still owned once and a single GEM_CLOSE closes it.
            if let Some(existing) = existing {
                return (existing == res_handle).then_some(false).ok_or(errno(EIO));
            }
            let mut inner = self.inner.lock();
            inner.admit_resource(prime.size_bytes())?;
            let map_offset = match inner.reserve_map_offset() {
                Ok(offset) => offset,
                Err(err) => {
                    inner.refund_resource(prime.size_bytes());
                    return Err(err);
                }
            };
            inner.objects.insert(bo_handle, BufferObject {
                res_handle,
                bind: None,
                shared_prime: true,
                map_offset,
                size: prime.size_bytes(),
                target: 2,
                format: prime.virgl_format(),
                width: prime.width(),
                height: prime.height(),
                stride: prime.stride(),
                shadow: None,
            });
            Ok(true)
        })();
        let inserted = match inserted {
            Ok(inserted) => inserted,
            Err(err) => {
                if existing.is_none() {
                    let mut close_args = [0; 12];
                    close_args[0] = u64::from(bo_handle);
                    let _ = self.rpc(wire::DVM_GPU_RPC_OP_RESOURCE_DESTROY, close_args, &[], &mut []);
                }
                return Err(err);
            }
        };
        req.handle = bo_handle;
        if let Err(err) = write_current_struct(arg, &req) {
            if inserted {
                let _ = self.destroy_object(bo_handle);
            }
            return Err(err);
        }
        Ok(0)
    }

    fn ensure_shadow(&self, process_id: u64, handle: u32) -> Result<Shadow, DeviceSysopError> {
        let len = {
            let mut inner = self.inner.lock();
            let object = inner.objects.get(&handle).ok_or(errno(EINVAL))?;
            if let Some(shadow) = &object.shadow {
                return Ok(shadow.clone());
            }
            let len = usize::try_from(round_up_page(object.size)).map_err(|_| errno(ENOMEM))?;
            inner.admit_visible(len as u64)?;
            len
        };
        let result = (|| {
            // A live caller always has a Job. Do not silently substitute an
            // uncharged allocation if it has already left the process table.
            let job = multitask::process_job(process_id).ok_or(errno(ESRCH))?;
            let backing = MemfdHandle::new("virtgpu-shadow".into(), true, Some(job.charge_group()));
            backing.truncate(len).map_err(|err| errno(backing_errno(err)))?;
            backing.add_seals((linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW | linux_abi::F_SEAL_SEAL) as u32)
                .map_err(|err| errno(backing_errno(err)))?;
            let shadow = Shadow { backing, len };
            // Ensure any in-flight GPU writes to `handle` complete before initial download.
            self.drain_pending_execs_for_handle(handle)?;
            // A failed download must not publish a successful zero-filled MAP.
            self.sync_shadow(handle, &shadow)?;
            self.profile.lock().record_shadow_sync(len);
            Ok(shadow)
        })();
        let mut inner = self.inner.lock();
        let lost = inner.lost;
        if let (Ok(shadow), Some(object)) = (&result, inner.objects.get_mut(&handle))
            && !lost
        {
            object.shadow = Some(shadow.clone());
            return result;
        }
        inner.visible_bytes -= len as u64;
        drop(inner);
        result.and_then(|_| Err(errno(EIO)))
    }

    /// Initialize an unpublished shadow; there are no CPU writes to preserve.
    fn sync_shadow(&self, handle: u32, shadow: &Shadow) -> Result<(), DeviceSysopError> {
        for (start, count) in shadow_chunks(shadow.len) {
            let args = shadow_copy_args(handle, start, count);
            self.transfer_shadow_chunk(shadow, args, false, None)?;
        }
        Ok(())
    }

    /// Publish the bytes the host will read while running this submission
    /// ([`exec_sync`]). Preserving reads keep the exact uploaded bytes for
    /// the fenced delta. Exact overwrites stage only a download descriptor.
    /// Uploads stay in `in_flight` (disjoint, copy-only, so they may run in
    /// parallel in the DVM worker); the caller either pipelines `EXECBUFFER`
    /// behind them (strict per-context FIFO barrier in the worker) or drains
    /// them first before submitting.
    fn stage_exec_shadow(
        &self,
        handle: u32,
        shadow: &Shadow,
        sync: &exec_sync::Sync,
        staged: &mut Vec<ExecShadowChunk>,
        in_flight: &mut VecDeque<PendingRpc>,
    ) -> Result<usize, DeviceSysopError> {
        let chunk = wire::DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as usize;
        let mut uploaded_bytes = 0;
        for &(start, end) in &sync.direct_readback {
            let mut start = usize::try_from(start).map_err(|_| errno(EINVAL))?;
            let end = usize::try_from(end).map_err(|_| errno(EINVAL))?;
            if end > shadow.len {
                return Err(errno(EINVAL));
            }
            while start < end {
                let count = (end - start).min(chunk);
                staged.try_reserve(1).map_err(|_| errno(ENOMEM))?;
                staged.push(ExecShadowChunk {
                    shadow: shadow.clone(), args: shadow_copy_args(handle, start, count), uploaded: None,
                });
                start += count;
            }
        }
        for &(range_start, range_end) in &sync.upload {
            let range_start = usize::try_from(range_start).map_err(|_| errno(EINVAL))?;
            let range_end = usize::try_from(range_end).map_err(|_| errno(EINVAL))?.min(shadow.len);
            let mut start = range_start;
            while start < range_end {
                let count = (range_end - start).min(chunk);
                let args = shadow_copy_args(handle, start, count);
                let keep = sync.readback.iter().any(|&(begin, end)| {
                    begin < (start + count) as u64 && end > start as u64
                });
                if in_flight.len() == EXEC_UPLOAD_DEPTH {
                    let oldest = in_flight.pop_front().ok_or(errno(EIO))?;
                    self.rpc_finish(wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST, oldest, &mut [])?;
                }
                in_flight.try_reserve(1).map_err(|_| errno(ENOMEM))?;
                if keep {
                    let mut uploaded = Vec::<u8>::new();
                    uploaded.try_reserve_exact(count).map_err(|_| errno(ENOMEM))?;
                    uploaded.resize(count, 0);
                    if !self.read_shadow(shadow, start, &mut uploaded) {
                        return Err(errno(EIO));
                    }
                    staged.try_reserve(1).map_err(|_| errno(ENOMEM))?;
                    let pending = self.rpc_submit_fill(
                        wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST,
                        args,
                        count,
                        0,
                        |slot| {
                            slot.copy_from_slice(&uploaded);
                            Ok(())
                        },
                    )?;
                    in_flight.push_back(pending);
                    staged.push(ExecShadowChunk { shadow: shadow.clone(), args, uploaded: Some(uploaded) });
                } else {
                    // Fill the transport slot directly from shadow pages with
                    // zero bounce buffer and without holding the STATE lock.
                    let pending = self.rpc_submit_fill(
                        wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST,
                        args,
                        count,
                        0,
                        |slot| {
                            if self.read_shadow(shadow, start, slot) {
                                Ok(())
                            } else {
                                Err(errno(EIO))
                            }
                        },
                    )?;
                    in_flight.push_back(pending);
                }
                uploaded_bytes += count;
                start += count;
            }
        }
        Ok(uploaded_bytes)
    }

    /// Ring0 copy out of a shadow directly into the transport slot (or snapshot
    /// buffer), accounted in the profile.
    fn read_shadow(&self, shadow: &Shadow, offset: usize, buffer: &mut [u8]) -> bool {
        let started_ns = now_ns();
        let ok = shadow.backing.read_exact_at(offset, buffer);
        self.profile.lock().record_shadow_copy(false, now_ns().saturating_sub(started_ns));
        ok
    }

    /// Transfers an exact wire slice directly between shadow backing and the
    /// transport slot without a Ring0 bounce buffer or holding the STATE lock.
    fn transfer_shadow_chunk(
        &self,
        shadow: &Shadow,
        args: [u64; 12],
        to_host: bool,
        uploaded: Option<&[u8]>,
    ) -> Result<(), DeviceSysopError> {
        let offset = usize::try_from(args[8]).map_err(|_| errno(EINVAL))?;
        let count = usize::try_from(args[9]).map_err(|_| errno(EINVAL))?;
        if offset.checked_add(count).is_none_or(|end| end > shadow.len) {
            return Err(errno(EINVAL));
        }
        if to_host {
            let pending = self.rpc_submit_fill(
                wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST,
                args,
                count,
                0,
                |slot| {
                    if self.read_shadow(shadow, offset, slot) {
                        Ok(())
                    } else {
                        Err(errno(EIO))
                    }
                },
            )?;
            self.rpc_finish(wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST, pending, &mut [])?;
        } else {
            let pending = self.rpc_submit(wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST, args, &[], count)?;
            self.finish_shadow_readback(shadow, offset, count, uploaded, pending, true)?;
        }
        Ok(())
    }

    fn finish_shadow_readback(
        &self,
        shadow: &Shadow,
        offset: usize,
        expected_bytes: usize,
        uploaded: Option<&[u8]>,
        pending: PendingRpc,
        publish: bool,
    ) -> Result<(), DeviceSysopError> {
        let mut short_or_bad = false;
        let reply = self.rpc_finish_consume(
            wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST,
            pending,
            |bytes| {
                if bytes.len() != expected_bytes {
                    short_or_bad = true;
                    return Err(errno(EIO));
                }
                if !publish {
                    return Ok(());
                }
                let put = |start: usize, run: &[u8]| {
                    let started_ns = now_ns();
                    let result = shadow.backing.write_exact_at(offset + start, run).map_err(|_| errno(EIO));
                    self.profile.lock().record_shadow_copy(true, now_ns().saturating_sub(started_ns));
                    result
                };
                if let Some(uploaded) = uploaded {
                    if uploaded.len() != bytes.len() {
                        return Err(errno(EIO));
                    }
                    shadow_delta::try_for_each_changed_run(uploaded, bytes, put)
                } else {
                    put(0, bytes)
                }
            },
        );
        if short_or_bad {
            self.lose(true);
        }
        let reply = reply?;
        if reply.payload_bytes != expected_bytes {
            self.lose(true);
            return Err(errno(EIO));
        }
        Ok(())
    }

    /// The original submit fence has already retired, so these COPY-only
    /// reads cannot invoke a second GPU transfer or observe a pending write.
    /// Settle every issued ticket before releasing operation custody, even
    /// when staging or publishing one of the responses fails.
    fn readback_exec_shadows(
        &self,
        staged: &[ExecShadowChunk],
    ) -> Result<(), DeviceSysopError> {
        let op = wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST;
        let mut next = 0;
        while next < staged.len() {
            let start_index = next;
            let generation = self.inner.lock().provider_generation.unwrap_or(0);
            let mut pending: [Option<PendingRpc>; EXEC_READBACK_DEPTH] =
                core::array::from_fn(|_| None);
            let mut error = None;
            for slot in &mut pending {
                let Some(entry) = staged.get(next) else { break; };
                let count = entry.args[9] as usize;
                let start = entry.args[8] as usize;
                if start.checked_add(count).is_none_or(|end| end > entry.shadow.len) {
                    error = Some(errno(EINVAL));
                    break;
                }
                let queued = if next == start_index {
                    // With no outstanding ticket this file may wait for one.
                    self.rpc_submit(op, entry.args, &[], count).map(Some)
                } else {
                    // Never wait for credit while holding a completed slot.
                    // Concurrent contexts can fill the transport; settle this
                    // prefix and continue rather than timing out in a cycle.
                    let started_ns = now_ns();
                    gpu_rpc::try_submit_for_generation(generation, self.context, op, entry.args, &[], count)
                        .map(|call| call.map(|call| PendingRpc { call, started_ns, payload_bytes: 0 }))
                        .map_err(|error| self.rpc_failed(error))
                };
                match queued {
                    Ok(Some(call)) => {
                        *slot = Some(call);
                        next += 1;
                    }
                    Ok(None) => break,
                    Err(cause) => {
                        error = Some(cause);
                        break;
                    }
                }
            }
            for (entry, slot) in staged[start_index..next].iter().zip(pending) {
                if let Some(call) = slot {
                    let result = self.finish_shadow_readback(
                        &entry.shadow, entry.args[8] as usize, entry.args[9] as usize,
                        entry.uploaded.as_deref(), call, error.is_none(),
                    );
                    if error.is_none() {
                        error = result.err();
                    }
                }
            }
            if let Some(error) = error {
                return Err(error);
            }
        }
        Ok(())
    }

    fn map(&self, process_id: u64, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut map = read_current_struct::<VirtgpuMap>(arg)?;
        self.ensure_shadow(process_id, map.handle)?;
        // Linux can recycle a GEM handle after close. The mmap offset is an
        // independent, never-reused token for this file's object lifetime.
        map.offset = self.inner.lock().objects.get(&map.handle).ok_or(errno(EINVAL))?.map_offset;
        map.pad = 0;
        write_current_struct(arg, &map)?;
        Ok(0)
    }

    fn wait(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let wait = read_current_struct::<VirtgpuWait>(arg)?;
        if wait.flags & !VIRTGPU_WAIT_NOWAIT != 0 {
            return Err(errno(EINVAL));
        }
        let shared_prime = {
            let inner = self.inner.lock();
            let object = inner.objects.get(&wait.handle).ok_or(errno(EINVAL))?;
            object.shared_prime || object.bind.is_none()
        };
        if wait.flags & VIRTGPU_WAIT_NOWAIT != 0 {
            self.reap_completed_execs()?;
            if self.inner.lock().pending_execs.iter().any(|exec| exec.handles.contains(&wait.handle)) {
                return Err(errno(EBUSY));
            }
        } else {
            let drained = self.drain_pending_execs_for_handle(wait.handle)?;
            if drained && !shared_prime {
                return Ok(0);
            }
        }
        let mut args = [0; 12];
        args[0] = u64::from(wait.handle);
        args[1] = u64::from(wait.flags);
        self.rpc(wire::DVM_GPU_RPC_OP_WAIT, args, &[], &mut [])?;
        // EXECBUFFER and explicit downloads already publish their readback
        // before returning. WAIT must never overwrite unsent CPU data.
        Ok(0)
    }

    fn transfer(&self, process_id: u64, to_host: bool, arg: u64) -> Result<u64, DeviceSysopError> {
        let transfer = read_current_struct::<VirtgpuTransfer>(arg)?;
        // The pinned guest kernel rejects strides for non-blob transfers, and
        // the host derives them from the resource, so this node does too.
        if transfer.stride != 0 || transfer.layer_stride != 0 {
            return Err(errno(EINVAL));
        }
        let object = self.inner.lock().objects.get(&transfer.bo_handle).cloned().ok_or(errno(EINVAL))?;
        let bytes = transfer_extent(&object, &transfer)?;
        let shadow = self.ensure_shadow(process_id, transfer.bo_handle)?;
        self.drain_pending_execs_for_handle(transfer.bo_handle)?;
        let base = u64::from(transfer.offset);
        let chunk = u64::from(wire::DVM_GPU_RPC_TRANSPORT_SLOT_BYTES);
        let mut args = [0u64; 12];
        args[0] = u64::from(transfer.bo_handle);
        args[1] = u64::from(transfer.box_.x);
        args[2] = u64::from(transfer.box_.y);
        args[3] = u64::from(transfer.box_.z);
        args[4] = u64::from(transfer.box_.w);
        args[5] = u64::from(transfer.box_.h);
        args[6] = u64::from(transfer.box_.d);
        args[7] = u64::from(transfer.level);
        let chunk_count = bytes.div_ceil(chunk);
        for step in 0..chunk_count {
            let index = shadow_transfer_index(step, chunk_count, to_host);
            let start = index * chunk;
            let count = (bytes - start).min(chunk);
            args[8] = base + start;
            args[9] = count;
            args[10] = wire::DVM_GPU_RPC_TRANSFER_COPY
                | if index == 0 { wire::DVM_GPU_RPC_TRANSFER_IOCTL } else { 0 };
            self.transfer_shadow_chunk(&shadow, args, to_host, None)?;
        }
        Ok(0)
    }

    fn execbuffer(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut exec = read_current_struct::<VirtgpuExecbuffer>(arg)?;
        let known = VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX;
        if exec.flags & VIRTGPU_EXECBUF_FENCE_FD_IN != 0
            && !crate::user::syscall::linux::is_completed_sync_file(exec.fence_fd)
        {
            if RENDER_EXEC_IN_FENCE_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                nucleus_core::debug::write_debugcon_only_line(alloc::format!(
                    "virtgpu-render: EXECBUFFER input is not a completed sync_file pid={:?} flags={:#x}",
                    multitask::current_user_process_id(), exec.flags,
                ).as_bytes());
            }
            return Err(errno(EINVAL));
        }
        if exec.flags & !known != 0
            || exec.num_in_syncobjs != 0
            || exec.num_out_syncobjs != 0
            || exec.size == 0
            || !exec.size.is_multiple_of(4)
            || exec.num_bo_handles > wire::DVM_GPU_RPC_MAX_EXEC_HANDLES
        {
            return Err(errno(EINVAL));
        }
        let total = u64::from(exec.size) + u64::from(exec.num_bo_handles) * 4;
        if total > u64::from(wire::DVM_GPU_RPC_TRANSPORT_SLOT_BYTES) {
            return Err(errno(E2BIG));
        }
        let mut payload = usermem::copy_from_current_user_to_vec(exec.command, exec.size as usize).map_err(user_error)?;
        let mut listed: Vec<u32> = Vec::new();
        if exec.num_bo_handles != 0 {
            let handles = usermem::copy_from_current_user_to_vec(exec.bo_handles, exec.num_bo_handles as usize * 4)
                .map_err(user_error)?;
            {
                let inner = self.inner.lock();
                for chunk in handles.chunks_exact(4) {
                    let handle = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    if !inner.objects.contains_key(&handle) {
                        return Err(errno(EINVAL));
                    }
                    if !listed.contains(&handle) {
                        listed.push(handle);
                    }
                }
            }
            payload.extend_from_slice(&handles);
        }
        self.inner.lock().admit_submit(crate::arch::rtc::monotonic_nanos())?;
        // The host reads (and for a few commands writes) a listed object's
        // guest pages while it runs the commands, so it must see the
        // application's bytes for exactly those ranges.
        let mut mapped: Vec<(u32, Shadow, exec_sync::Listed)> = Vec::new();
        let mut known: Vec<exec_sync::Known> = Vec::new();
        let mut has_shared_prime = false;
        {
            let inner = self.inner.lock();
            for &handle in &listed {
                let Some(object) = inner.objects.get(&handle) else { continue };
                let Some(shadow) = object.shadow.clone() else { continue };
                has_shared_prime |= object.shared_prime || object.bind.is_none();
                mapped.try_reserve(1).map_err(|_| errno(ENOMEM))?;
                mapped.push((handle, shadow.clone(), exec_sync::Listed {
                    res_handle: object.res_handle,
                    bind: object.bind,
                    size: shadow.len as u64,
                    mapped: true,
                }));
            }
            if !mapped.is_empty() {
                known.try_reserve_exact(inner.objects.len()).map_err(|_| errno(ENOMEM))?;
                for object in inner.objects.values() {
                    // PIPE_TEXTURE_2D plus the pinned virgl 32-bit UNORM
                    // RGBA/BGRA render targets (including X8 variants).
                    let tight_rgba_2d = if object.target == 2
                        && matches!(object.format, 1 | 2 | 67 | 134)
                        && object.bind.is_some_and(|bind| {
                            const RENDER_TARGET: u32 = 1 << 1;
                            const EXTERNAL_STORAGE: u32 = (1 << 7) | (1 << 18) | (1 << 20);
                            bind & (RENDER_TARGET | EXTERNAL_STORAGE | exec_sync::VIRGL_BIND_STAGING
                                | exec_sync::VIRGL_BIND_CUSTOM) == RENDER_TARGET
                        }) {
                        (u64::from(object.width) << 32) | u64::from(object.height)
                    } else {
                        0
                    };
                    known.push(exec_sync::Known {
                        res_handle: object.res_handle,
                        target: object.target,
                        bytes_per_element: virgl_format_bytes(object.format),
                        tight_rgba_2d,
                    });
                }
            }
        }
        let mut args = [0; 12];
        args[0] = u64::from(exec.size);
        args[1] = u64::from(exec.num_bo_handles);
        // Even without a requested fd, do not release per-file operation
        // ownership until the actual GPU result is known. A subsequent ioctl
        // can modify the DVM-side staging pages of these same resources.
        // The only accepted input is a completed sync_file. No dependency
        // remains to install in the DVM; a guest fd is never a DVM fd.
        args[2] = u64::from((exec.flags & !VIRTGPU_EXECBUF_FENCE_FD_IN) | VIRTGPU_EXECBUF_FENCE_FD_OUT);
        args[3] = u64::from(exec.ring_idx);

        // Reap finished fences and enforce per-context depth before claiming
        // any upload transport slots, so fence waits never hold RPC credits.
        self.reap_completed_execs()?;
        if self.inner.lock().pending_execs.len() >= MAX_IN_FLIGHT_EXECS {
            self.drain_pending_exec_count(1)?;
        }
        let mut staged = Vec::new();
        let mut in_flight = VecDeque::new();
        let stage_started_ns = now_ns();
        let mut staging_error = None;
        if !mapped.is_empty() {
            let listed_meta: Vec<exec_sync::Listed> = mapped.iter().map(|(_, _, meta)| *meta).collect();
            let plan = exec_sync::plan(&payload[..exec.size as usize], &listed_meta, &known);
            // Any mapped BO whose DVM staging pages are about to be overwritten
            // must finish prior in-flight GPU reads first.
            let upload_handles: Vec<u32> = mapped
                .iter()
                .zip(plan.iter())
                .filter_map(|((handle, _, _), sync)| (!sync.upload.is_empty()).then_some(*handle))
                .collect();
            self.drain_pending_execs_for_handles(&upload_handles)?;
            let mut uploaded = 0;
            let mut whole = 0;
            for ((handle, shadow, meta), sync) in mapped.iter().zip(plan.iter()) {
                if sync.readback.first() == Some(&(0, meta.size)) {
                    whole += 1;
                }
                match self.stage_exec_shadow(*handle, shadow, sync, &mut staged, &mut in_flight) {
                    Ok(bytes) => uploaded += bytes,
                    Err(error) => {
                        staging_error = Some(error);
                        break;
                    }
                }
            }
            let kept = staged.iter().map(|entry| entry.args[9] as usize).sum::<usize>();
            if staging_error.is_none() {
                self.profile.lock().record_exec_shadow(mapped.len(), whole, uploaded, kept);
            }
        }
        let rpc_started_ns = now_ns();
        self.profile.lock().record_exec_phase(profile::ExecPhase::Stage, rpc_started_ns.saturating_sub(stage_started_ns));
        // Ordering guarantee (see libs/driver-domain-protocol/src/gpu_rpc.rs):
        // The DVM worker executes consecutive disjoint copy-only uploads in
        // parallel, and treats EXECBUFFER as a strict per-context FIFO barrier
        // that waits for every earlier queued/active upload on this context.
        // We pipeline EXECBUFFER behind `in_flight` only when:
        //   - all upload chunks staged cleanly,
        //   - no listed mapped object is PRIME-shared (so an upload error
        //     cannot let EXECBUFFER touch shared backing), and
        //   - non-blocking `try_submit` succeeds immediately (avoiding any
        //     credit deadlock while holding upload slots).
        // Every in-flight upload completion is always drained and checked
        // before accepting the EXECBUFFER result or publishing readbacks.
        let reply = if let Some(error) = staging_error {
            let _ = self.drain_uploads(&mut in_flight);
            return Err(error);
        } else {
            let pipelined = if !in_flight.is_empty() && !has_shared_prime {
                match self.rpc_try_submit(wire::DVM_GPU_RPC_OP_EXECBUFFER, args, &payload, 0) {
                    Ok(Some(pending)) => Some(pending),
                    Ok(None) => None,
                    Err(error) => {
                        let _ = self.drain_uploads(&mut in_flight);
                        return Err(error);
                    }
                }
            } else {
                None
            };
            let drained = self.drain_uploads(&mut in_flight);
            if let Some(exec_pending) = pipelined {
                if let Err(upload_err) = drained {
                    if let Ok(settled) = self.rpc_finish(wire::DVM_GPU_RPC_OP_EXECBUFFER, exec_pending, &mut [])
                        && settled.results[0] == 1
                    {
                        gpu_rpc::fence_release(settled.ticket);
                    }
                    self.lose(true);
                    return Err(upload_err);
                }
                self.rpc_finish(wire::DVM_GPU_RPC_OP_EXECBUFFER, exec_pending, &mut [])?
            } else {
                drained?;
                self.rpc(wire::DVM_GPU_RPC_OP_EXECBUFFER, args, &payload, &mut [])?
            }
        };
        let fence_started_ns = now_ns();
        self.profile.lock().record_exec_phase(profile::ExecPhase::Rpc, fence_started_ns.saturating_sub(rpc_started_ns));
        if reply.results[0] != 1 {
            self.lose(true);
            return Err(errno(EIO));
        }
        let expected_generation = self.inner.lock().provider_generation.unwrap_or(0);
        // Asynchronous submission is safe whenever the caller did not ask for
        // an already-signaled out-fence fd and no shadow readback is staged.
        // Dependent ioctls (WAIT, TRANSFER, overlapping shadow upload,
        // PRIME_EXPORT, GEM_CLOSE) drain matching fences before touching DVM state.
        let must_sync = (exec.flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0) || !staged.is_empty();
        if !must_sync {
            let queued = {
                let mut inner = self.inner.lock();
                if inner.pending_execs.try_reserve(1).is_ok() {
                    inner.pending_execs.push_back(PendingExec {
                        ticket: reply.ticket,
                        generation: expected_generation,
                        handles: listed,
                    });
                    true
                } else {
                    false
                }
            };
            if queued {
                self.profile.lock().record_exec_phase(profile::ExecPhase::Publish, 0);
                return Ok(0);
            }
        }
        let fence_timestamp_ns = self.wait_exec_fence(expected_generation, reply.ticket)?;
        // Per-context EXECBUFFERs complete in FIFO order; retire any older
        // pending entries now that a newer fence on this context has signaled.
        self.drain_all_pending_execs()?;
        // Publish actual provider changes, not the original upload. An
        // independent CPU write after staging belongs to the next submission.
        let publish_result = self.readback_exec_shadows(&staged);
        self.profile.lock().record_exec_phase(profile::ExecPhase::Publish, now_ns().saturating_sub(fence_timestamp_ns));
        if let Err(error) = publish_result {
            // The GPU ran, but not all of its writes are safely reflected in
            // the shadows. Reject later submissions on the stale context.
            self.lose(false);
            return Err(error);
        }
        if exec.flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 {
            // The fd is typed, non-consuming, and transferable, not an
            // eventfd counter that happens to be readable.
            crate::user::syscall::linux::export_completed_virtgpu_fence(fence_timestamp_ns, |fd| {
                exec.fence_fd = fd;
                write_current_struct(arg, &exec).map_err(|_| 14) // EFAULT
            }).map_err(errno)?;
        }
        Ok(0)
    }
}

/// Chunk zero carries the real DVM ioctl at the user's offset. Uploads
/// stage other chunks before it; downloads run it before fetching more chunks.
fn shadow_transfer_index(step: u64, chunks: u64, to_host: bool) -> u64 {
    if !to_host {
        step
    } else if step + 1 == chunks {
        0
    } else {
        step + 1
    }
}

/// Bytes of shadow memory a transfer touches, from `offset`.
///
/// For a non-blob resource the host derives the guest layout itself: rows are
/// the level's full width, layers the full level height. Whether the box origin
/// is applied inside that layout or to the offset is the host's choice, so the
/// range covers both readings: from `offset` through the box's far corner in
/// the full-level layout. Copying the larger range is harmless for to-host and
/// only re-reads host-owned staging bytes for from-host.
fn transfer_extent(object: &BufferObject, transfer: &VirtgpuTransfer) -> Result<u64, DeviceSysopError> {
    let VirtgpuBox { x, y, z, w, h, d } = transfer.box_;
    if w == 0 || h == 0 || d == 0 {
        return Err(errno(EINVAL));
    }
    let offset = u64::from(transfer.offset);
    let upper: u128 = if object.target == PIPE_BUFFER {
        u128::from(w)
    } else {
        let bytes_per_pixel = u128::from(virgl_format_bytes(object.format).ok_or(errno(EINVAL))?);
        let level_width = u128::from((object.width >> transfer.level.min(31)).max(1));
        let level_height = u128::from((object.height >> transfer.level.min(31)).max(1));
        let pitch = level_width * bytes_per_pixel;
        let layer = pitch * level_height;
        // Far corner of the box with its origin applied inside the level's
        // full-width layout: the last row of the last layer, `x + w` pixels in.
        (u128::from(z) + u128::from(d) - 1) * layer
            + (u128::from(y) + u128::from(h) - 1) * pitch
            + (u128::from(x) + u128::from(w)) * bytes_per_pixel
    };
    let available = round_up_page(object.size);
    if offset >= available {
        return Err(errno(EINVAL));
    }
    Ok(upper.min(u128::from(available - offset)).max(1) as u64)
}

/// Bytes per element of the uncompressed virgl formats Mesa's virgl driver
/// uses for resources it transfers. Block-compressed and planar formats are
/// refused rather than guessed.
fn virgl_format_bytes(format: u32) -> Option<u32> {
    Some(match format {
        9..=11 | 23 | 64 | 69 | 74 | 82 | 95 | 130 | 139 | 147 | 148 | 150 | 177 | 181 | 201..=203 | 205..=207
        | 312 | 318 | 326 => 1,
        5..=7 | 12..=16 | 65 | 70 | 75 | 83 | 91 | 96 | 120 | 122 | 133 | 135 | 141 | 142 | 149 | 151 | 152 | 155
        | 156 | 178 | 182 | 185 | 189 | 204 | 208 | 209..=211 | 213..=215 | 242 | 247 | 248 | 254 | 263 | 264
        | 311 | 313 | 319..=321 => 2,
        66 | 71 | 76 | 84 | 97 | 179 | 183 | 317 => 3,
        1..=4 | 8 | 17..=22 | 28 | 32 | 36 | 40 | 44 | 48 | 49 | 52 | 53 | 56 | 57 | 60 | 61 | 67 | 68 | 72 | 77
        | 85 | 87 | 92 | 98..=104 | 119 | 121 | 123 | 124 | 125 | 128 | 129 | 131 | 132 | 134 | 136 | 137 | 140
        | 153 | 154 | 157 | 158 | 159 | 160 | 162 | 180 | 184 | 186 | 190 | 193 | 197 | 212 | 216..=219 | 221..=223
        | 225 | 229..=233 | 243..=245 | 249 | 250 | 253 | 265..=268 | 308 | 329 => 4,
        50 | 54 | 58 | 62 | 93 | 187 | 191 => 6,
        24 | 29 | 33 | 37 | 41 | 45 | 51 | 55 | 59 | 63 | 88 | 94 | 126 | 138 | 161 | 188 | 192 | 194 | 198 | 220
        | 224 | 234..=238 | 246 | 251 | 252 => 8,
        30 | 34 | 38 | 42 | 46 | 89 | 195 | 199 => 12,
        25 | 31 | 35 | 39 | 43 | 47 | 90 | 196 | 200 | 239..=241 => 16,
        26 => 24,
        27 => 32,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_transfer_keeps_the_ioctl_chunk_last_on_upload_and_first_on_download() {
        let order = |chunks, to_host| (0..chunks)
            .map(|step| shadow_transfer_index(step, chunks, to_host))
            .collect::<Vec<_>>();
        assert_eq!(order(0, true).len(), 0);
        assert_eq!(order(1, true), [0]);
        assert_eq!(order(4, true), [1, 2, 3, 0]);
        assert_eq!(order(4, false), [0, 1, 2, 3]);
    }

    fn test_grant() -> RenderPolicyGrant {
        RenderPolicyGrant {
            lease_token: 42,
            devmgrd_epoch: 1,
            rights: 0x17,
            max_buffer_objects: 64,
            max_inflight: 16,
            max_submits_per_sec: 128,
            max_gpu_bytes: 16 * 1024 * 1024,
            max_visible_bytes: 8 * 1024 * 1024,
        }
    }

    #[test]
    fn only_unbound_unpublished_operations_can_retry_provider_discovery() {
        let file = RenderFile::new_with_grant(1, test_grant());
        for _ in 0..2 {
            assert!(matches!(file.submission_failed(GpuRpcError::Unavailable),
                             DeviceSysopError::Errno(ENODEV)));
            assert!(!file.inner.lock().lost);
        }
        file.inner.lock().provider_generation = Some(2);
        let _ = file.submission_failed(GpuRpcError::Unavailable);
        assert!(file.inner.lock().lost);

        let first = RenderFile::new_with_grant(2, test_grant());
        let _ = first.settle_rpc_result(wire::DVM_GPU_RPC_OP_GETPARAM, Err(GpuRpcError::Unavailable));
        assert!(first.inner.lock().lost);
        let timed_out = RenderFile::new_with_grant(3, test_grant());
        let _ = timed_out.submission_failed(GpuRpcError::Timeout);
        assert!(timed_out.inner.lock().faulted);
    }

    #[test]
    fn gpu_map_offsets_do_not_alias_reused_gem_handles_or_wrap() {
        let file = RenderFile::new_with_grant(1, test_grant());
        let mut inner = file.inner.lock();
        let first = inner.reserve_map_offset().unwrap();
        let mut object = texture(1, 64, 64);
        object.map_offset = first;
        inner.objects.insert(1, object);
        inner.objects.remove(&1).unwrap();
        let mut replacement = texture(1, 64, 64);
        replacement.map_offset = inner.reserve_map_offset().unwrap();
        inner.objects.insert(1, replacement);
        assert_eq!(inner.objects.get(&1).unwrap().map_offset, first + PAGE);
        assert!(!inner.objects.values().any(|object| object.map_offset == first));
        inner.next_map_offset = (i64::MAX as u64) & !(PAGE - 1);
        let limit = inner.next_map_offset;
        assert!(inner.reserve_map_offset().is_err());
        assert_eq!(inner.next_map_offset, limit);
    }

    #[test]
    fn common_virgl_formats_have_expected_element_sizes() {
        assert_eq!(virgl_format_bytes(1), Some(4)); // B8G8R8A8_UNORM
        assert_eq!(virgl_format_bytes(67), Some(4)); // R8G8B8A8_UNORM
        assert_eq!(virgl_format_bytes(64), Some(1)); // R8_UNORM
        assert_eq!(virgl_format_bytes(7), Some(2)); // B5G6R5_UNORM
        assert_eq!(virgl_format_bytes(94), Some(8)); // R16G16B16A16_FLOAT
        assert_eq!(virgl_format_bytes(31), Some(16)); // R32G32B32A32_FLOAT
        assert_eq!(virgl_format_bytes(105), None); // DXT1: block compressed
        assert_eq!(virgl_format_bytes(0), None);
    }

    fn texture(format: u32, width: u32, height: u32) -> BufferObject {
        BufferObject {
            res_handle: 1,
            bind: None,
            shared_prime: false,
            map_offset: PAGE,
            size: u64::from(width) * u64::from(height) * 4,
            target: 2,
            format,
            width,
            height,
            stride: width * 4,
            shadow: None,
        }
    }

    fn transfer(x: u32, y: u32, w: u32, h: u32, offset: u32) -> VirtgpuTransfer {
        VirtgpuTransfer {
            bo_handle: 1,
            box_: VirtgpuBox { x, y, z: 0, w, h, d: 1 },
            level: 0,
            offset,
            stride: 0,
            layer_stride: 0,
        }
    }

    #[test]
    fn full_texture_transfer_covers_the_whole_object() {
        let object = texture(1, 64, 32);
        assert_eq!(transfer_extent(&object, &transfer(0, 0, 64, 32, 0)).unwrap(), 64 * 32 * 4);
    }

    #[test]
    fn partial_box_covers_both_layout_readings() {
        let object = texture(1, 64, 32);
        // Box origin applied inside the level layout: reaches (y+h) rows.
        let extent = transfer_extent(&object, &transfer(8, 4, 16, 8, 0)).unwrap();
        assert_eq!(extent, (4 + 8 - 1) * 64 * 4 + (8 + 16) * 4);
    }

    #[test]
    fn transfer_past_the_object_is_refused() {
        let object = texture(1, 8, 8);
        assert!(transfer_extent(&object, &transfer(0, 0, 8, 8, 1 << 20)).is_err());
        assert!(transfer_extent(&object, &transfer(0, 0, 0, 8, 0)).is_err());
    }

    #[test]
    fn huge_transfer_dimensions_do_not_overflow() {
        let object = BufferObject {
            res_handle: 1,
            bind: None,
            shared_prime: false,
            map_offset: PAGE,
            size: 4096,
            target: 2,
            format: 1,
            width: u32::MAX,
            height: u32::MAX,
            stride: 0,
            shadow: None,
        };
        let mut req = transfer(u32::MAX, u32::MAX, u32::MAX, u32::MAX, 0);
        req.box_.z = u32::MAX;
        req.box_.d = u32::MAX;
        assert_eq!(transfer_extent(&object, &req).unwrap(), 4096);
    }

    #[test]
    fn buffer_transfer_is_a_byte_range() {
        let object = BufferObject {
            res_handle: 1,
            bind: None,
            shared_prime: false,
            map_offset: PAGE,
            size: 8192,
            target: PIPE_BUFFER,
            format: 0,
            width: 8192,
            height: 1,
            stride: 8192,
            shadow: None,
        };
        let mut request = transfer(100, 0, 256, 1, 512);
        request.box_.y = 0;
        assert_eq!(transfer_extent(&object, &request).unwrap(), 256);
        assert_eq!(transfer_extent(&object, &transfer(0, 0, 1 << 20, 1, 512)).unwrap(), 8192 - 512);
    }

    #[test]
    fn ioctl_numbers_match_the_linux_uapi() {
        // _IOWR('d', 0x40 + n, struct) sizes are part of the numbers.
        assert_eq!(DRM_IOCTL_VIRTGPU_MAP & 0xffff, 0x6441);
        assert_eq!(DRM_IOCTL_VIRTGPU_EXECBUFFER & 0xffff, 0x6442);
        assert_eq!(DRM_IOCTL_VIRTGPU_GETPARAM & 0xffff, 0x6443);
        assert_eq!(DRM_IOCTL_VIRTGPU_CONTEXT_INIT & 0xffff, 0x644b);
        assert_eq!(DRM_IOCTL_PRIME_HANDLE_TO_FD & 0xffff, 0x642d);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE & 0xffff, 0x642e);
        assert_eq!(size_of::<DrmPrimeHandle>(), 12);
        assert_eq!(size_of::<VirtgpuExecbuffer>(), 64);
        assert_eq!(size_of::<VirtgpuResourceCreate>(), 56);
        assert_eq!(size_of::<VirtgpuTransfer>(), 44);
    }

    #[test]
    fn policy_grant_enforces_gpu_visible_and_submit_rate_bounds() {
        let grant = RenderPolicyGrant {
            lease_token: 42,
            devmgrd_epoch: 1,
            rights: 0x17,
            max_buffer_objects: 2,
            max_inflight: 4,
            max_submits_per_sec: 2,
            max_gpu_bytes: 8192,
            max_visible_bytes: 4096,
        };
        let file = RenderFile::new_with_grant(1, grant);
        let mut inner = file.inner.lock();

        // GPU byte and buffer-object caps bind.
        assert!(inner.admit_resource(4096).is_ok());
        assert!(inner.admit_resource(4096).is_ok());
        assert!(inner.admit_resource(1).is_err());
        inner.refund_resource(4096);
        assert!(inner.admit_resource(4096).is_ok());

        // Visible aperture cap binds.
        assert!(inner.admit_visible(4096).is_ok());
        assert!(inner.admit_visible(1).is_err());

        // Per-second submit cap resets cleanly across second boundaries.
        assert!(inner.admit_submit(0).is_ok());
        assert!(inner.admit_submit(100).is_ok());
        assert!(matches!(inner.admit_submit(200), Err(DeviceSysopError::Errno(EAGAIN))));
        assert!(inner.admit_submit(NANOS_PER_SECOND).is_ok());
    }
}
