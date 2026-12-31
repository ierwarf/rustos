// SPDX-License-Identifier: MIT
//! RustOS-to-DVM application GPU render transport (`RSDVMGR1`).
//!
//! One fixed ivshmem aperture carries a request ring, a completion ring and a
//! bounded data heap between the RustOS GPU policy service and a render worker
//! in the Linux driver domain. The vocabulary is the Linux virtio-gpu render
//! node surface (`DRM_IOCTL_VIRTGPU_*`), so an unmodified Mesa virgl winsys sees
//! the semantics it expects, but nothing here is an application ABI: the
//! aperture is private to those two peers.
//!
//! No record or header field is authority. Records contain no pointer and no
//! guest-selected DMA address; payload bytes live in fixed host-owned heap
//! slots selected by index. The producer publishes a record and its Release
//! cursor before ringing the peer; doorbells coalesce, so a consumer rechecks
//! the cursor after arming and drains until the cursors are equal.
//!
//! RustOS writes: `request_producer`, `completion_consumer`, `FLAG_RUSTOS_READY`,
//! the request ring and data slots it owns. The DVM writes: `request_consumer`,
//! `completion_producer`, `FLAG_DVM_READY`, the capability words and the
//! completion ring. Every value read from the peer is untrusted.
//!
//! # Operation words
//!
//! `context` names one RustOS DRM file session; the worker lazily opens one
//! virtio-gpu render fd per context id and closes it on `CONTEXT_DESTROY`
//! (RustOS also destroys it when the owning process dies). GEM handles are the
//! worker's per-fd handles and are used verbatim as RustOS `bo_handle`s.
//! Every operation is synchronous from the requester's point of view except
//! the fence signal that follows an `EXECBUFFER`. Within one context,
//! consecutive copy-only `TRANSFER_*` requests (`TRANSFER_COPY` without
//! `TRANSFER_IOCTL`) covering disjoint byte ranges may execute concurrently
//! across worker threads; every other operation on that context (except
//! `WAIT`) is a strict FIFO barrier: it runs only after all earlier queued and
//! active non-`WAIT` operations on the same context have finished, and blocks
//! later queued operations on that context until it completes. This allows
//! `EXECBUFFER` to be pipelined immediately behind in-flight copy-only
//! uploads in ring order without racing the uploads.
//!
//! | op | request `args` | request payload (slot) | completion `results` / payload |
//! |----|----------------|------------------------|--------------------------------|
//! | GETPARAM | 0 param id | - | 0 value |
//! | GET_CAPS | 0 capset id, 1 capset version | - | payload = caps bytes (<= `response_capacity`) |
//! | CONTEXT_CREATE | 0 capset id (`CONTEXT_INIT`), or `CONTEXT_NATIVE` (0) for the native render-node backend | - | - |
//! | CONTEXT_DESTROY | - | - | - |
//! | RESOURCE_CREATE | 0 target, 1 format, 2 bind, 3 width, 4 height, 5 depth, 6 array_size, 7 last_level, 8 nr_samples, 9 flags, 10 size, 11 stride | - | 0 bo_handle, 1 res_handle |
//! | RESOURCE_DESTROY | 0 bo_handle | - | - |
//! | TRANSFER_TO_HOST | 0 bo_handle, 1..=6 box x,y,z,w,h,d, 7 level, 8 byte offset (32-bit) in the object, 9 byte count, 10 `TRANSFER_IOCTL`/`TRANSFER_COPY` | with `COPY`: bytes copied into the object at `args[8]` before any ioctl | - |
//! | TRANSFER_FROM_HOST | same words | - | with `COPY`: payload = `args[9]` bytes read from the object at `args[8]` after any ioctl |
//! | EXECBUFFER | 0 command bytes, 1 handle count, 2 `VIRTGPU_EXECBUF_*` flags, 3 ring index | commands, then `u32` bo handles | 0 = 1 when `FENCE_FD_OUT` was granted; the fence is named by this request's own ticket |
//! | WAIT | 0 bo_handle, 1 flags (`VIRTGPU_WAIT_NOWAIT`) | - | - |
//! | FENCE_SIGNAL (DVM -> RustOS) | - (completion only) | - | `ticket` = the EXECBUFFER ticket; `status` 0 signaled, negative errno if the fence errored |
//! | PRIME_EXPORT | 0 bo_handle, 1 flags | - | 0 export_id, 1 size_bytes, 2 width, 3 height, 4 stride, 5 format |
//! | PRIME_RELEASE | 0 export_id, 1 expected_generation | - | - |
//! | PRIME_IMPORT | 0 export_id, 1 expected_generation | - | 0 bo_handle, 1 size_bytes, 2 width, 3 height, 4 stride, 5 format, 6 res_handle |
//!
//! Non-blob transfers never carry a stride or layer stride (the pinned guest
//! kernel rejects both); the requester computes byte ranges and chunks them
//! to the slot size. `TRANSFER_*` complete only after the host consumed or
//! produced the bytes (the worker waits on the object), so the requester may
//! reuse its shadow memory as soon as the completion arrives.

pub const DVM_GPU_RPC_TRANSPORT_MAGIC: [u8; 8] = *b"RSDVMGR1";
pub const DVM_GPU_RPC_TRANSPORT_VERSION: u32 = 1;
pub const DVM_GPU_RPC_TRANSPORT_HEADER_BYTES: u32 = 4096;
pub const DVM_GPU_RPC_TRANSPORT_RECORD_BYTES: usize = 128;
pub const DVM_GPU_RPC_TRANSPORT_RING_DEPTH: u32 = 64;
pub const DVM_GPU_RPC_TRANSPORT_SLOT_BYTES: u32 = 1024 * 1024;
pub const DVM_GPU_RPC_TRANSPORT_SLOT_COUNT: u32 = 48;
pub const DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET: u64 =
    DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as u64;
pub const DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET: u64 =
    DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET
        + DVM_GPU_RPC_TRANSPORT_RING_DEPTH as u64
            * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64;
/// Heap slots start on a 64 KiB boundary after both rings.
pub const DVM_GPU_RPC_TRANSPORT_DATA_OFFSET: u64 = 64 * 1024;
pub const DVM_GPU_RPC_TRANSPORT_USED_BYTES: u64 = DVM_GPU_RPC_TRANSPORT_DATA_OFFSET
    + DVM_GPU_RPC_TRANSPORT_SLOT_COUNT as u64 * DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as u64;
/// PCI BARs, including QEMU ivshmem BAR2, require a power-of-two aperture.
pub const DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES: u64 = 64 * 1024 * 1024;

const _: () = assert!(
    DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET
        + DVM_GPU_RPC_TRANSPORT_RING_DEPTH as u64
            * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
        <= DVM_GPU_RPC_TRANSPORT_DATA_OFFSET
);
const _: () = assert!(
    DVM_GPU_RPC_TRANSPORT_USED_BYTES <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
);
const _: () = assert!(DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES.is_power_of_two());
const _: () = assert!(DVM_GPU_RPC_TRANSPORT_RING_DEPTH.is_power_of_two());

// Header byte offsets. Each cursor owns a cache line so the two peers do not
// false-share; all are little-endian u64 and 8-byte aligned.
pub const DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET: usize = 40;
pub const DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET: usize = 48;
pub const DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET: usize = 56;
/// 16-byte [`DvmGpuRpcIdentity`] block, published before `DVM_READY`.
pub const DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET: usize = 64;
pub const DVM_GPU_RPC_TRANSPORT_REQUEST_PRODUCER_OFFSET: usize = 0x100;
pub const DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET: usize = 0x140;
pub const DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET: usize = 0x180;
pub const DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET: usize = 0x1c0;
/// Advisory request-doorbell suppression hint (DVM writes `1` while polling/
/// draining the control ring, `0` before sleeping). Any value other than `1`
/// rings the doorbell.
pub const DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET: usize = 0x280;
/// Advisory completion-doorbell suppression hint (RustOS writes `1` when zero
/// waiters are parked on the GPU RPC IRQ, `0` while any waiter sleeps). Any
/// value other than `1` rings the doorbell.
pub const DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET: usize = 0x2c0;
const _: () = assert!(
    DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET % 64 == 0
        && DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET % 64 == 0
        && DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET
            != DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET
        && DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET + 4
            <= DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize
);

pub const DVM_GPU_RPC_FLAG_RUSTOS_READY: u32 = 1 << 0;
pub const DVM_GPU_RPC_FLAG_DVM_READY: u32 = 1 << 1;
/// The DVM published a valid `DvmGpuPoolDescriptor` and serves the DRM ioctl
/// and `BO_SHARE` operations of the native-UAPI (amdgpu) backend.
pub const DVM_GPU_RPC_FLAG_POOL_READY: u32 = 1 << 2;
/// Test images only: the DRM backend behind the render fd is the pool
/// simulator, not amdgpu, and the `DVM_GPU_POOL_SIM_*` ioctls are admitted.
/// A production image never sets this bit.
pub const DVM_GPU_RPC_FLAG_POOL_SIM: u32 = 1 << 3;
/// The DVM supports per-context lock-free SPSC submit/completion rings in the
/// aperture tail (`DVM_GPU_RPC_CTX_RINGS_OFFSET`).
pub const DVM_GPU_RPC_FLAG_CTX_RINGS: u32 = 1 << 4;
pub const DVM_GPU_RPC_KNOWN_FLAGS: u32 = DVM_GPU_RPC_FLAG_RUSTOS_READY
    | DVM_GPU_RPC_FLAG_DVM_READY
    | DVM_GPU_RPC_FLAG_POOL_READY
    | DVM_GPU_RPC_FLAG_POOL_SIM
    | DVM_GPU_RPC_FLAG_CTX_RINGS;

// Per-context lock-free SPSC rings live in the free tail above the 48 MiB heap
// (`0x0301_0000 .. 0x0400_0000`). Each context gets one 128 KiB slot:
//   [0x0000..0x1000) header (cache-line separated cursors + suppression flag)
//   [0x1000..0x9000) 256 × 128-byte request ring
//   [0x9000..0x11000) 256 × 128-byte completion ring
pub const DVM_GPU_RPC_CTX_RINGS_OFFSET: u64 = 0x0310_0000;
pub const DVM_GPU_RPC_CTX_RING_COUNT: u32 = 64;
pub const DVM_GPU_RPC_CTX_RING_DEPTH: u32 = 256;
pub const DVM_GPU_RPC_CTX_RING_HEADER_BYTES: u32 = 4096;
pub const DVM_GPU_RPC_CTX_RING_STRIDE: u64 = 128 * 1024;
pub const DVM_GPU_RPC_CTX_RING_REQ_OFFSET: u64 = DVM_GPU_RPC_CTX_RING_HEADER_BYTES as u64;
pub const DVM_GPU_RPC_CTX_RING_CMP_OFFSET: u64 =
    DVM_GPU_RPC_CTX_RING_REQ_OFFSET
        + DVM_GPU_RPC_CTX_RING_DEPTH as u64 * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64;
pub const DVM_GPU_RPC_CTX_RINGS_END: u64 =
    DVM_GPU_RPC_CTX_RINGS_OFFSET
        + DVM_GPU_RPC_CTX_RING_COUNT as u64 * DVM_GPU_RPC_CTX_RING_STRIDE;

const _: () = assert!(DVM_GPU_RPC_CTX_RINGS_OFFSET >= DVM_GPU_RPC_TRANSPORT_USED_BYTES);
const _: () = assert!(DVM_GPU_RPC_CTX_RINGS_END <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES);
const _: () = assert!(DVM_GPU_RPC_CTX_RING_DEPTH.is_power_of_two());
const _: () = assert!(
    DVM_GPU_RPC_CTX_RING_CMP_OFFSET
        + DVM_GPU_RPC_CTX_RING_DEPTH as u64 * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
        <= DVM_GPU_RPC_CTX_RING_STRIDE
);

pub const DVM_GPU_RPC_CTX_HDR_GENERATION: usize = 0x00;
pub const DVM_GPU_RPC_CTX_HDR_CONTEXT_ID: usize = 0x08;
pub const DVM_GPU_RPC_CTX_HDR_STATE: usize = 0x0c;
pub const DVM_GPU_RPC_CTX_HDR_REQ_PRODUCER: usize = 0x40;
pub const DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER: usize = 0x80;
pub const DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER: usize = 0xc0;
pub const DVM_GPU_RPC_CTX_HDR_CMP_CONSUMER: usize = 0x100;
pub const DVM_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED: usize = 0x140;

pub const DVM_GPU_RPC_CTX_RING_STATE_FREE: u32 = 0;
pub const DVM_GPU_RPC_CTX_RING_STATE_ACTIVE: u32 = 1;
pub const DVM_GPU_RPC_CTX_RING_STATE_REVOKED: u32 = 2;

/// Record flag valid only on per-context SPSC rings: payload bytes live inline
/// inside the 128-byte record (bytes 40..128 for requests with `args[0]`=cmd,
/// bytes 32..128 for completions) instead of a 1 MiB heap slot.
pub const DVM_GPU_RPC_REC_FLAG_INLINE: u16 = 1 << 0;
pub const DVM_GPU_RPC_INLINE_REQ_MAX_BYTES: usize = 88;
pub const DVM_GPU_RPC_INLINE_CMP_MAX_BYTES: usize = 96;

pub const fn dvm_gpu_rpc_ctx_ring_offset(ring_slot: u32) -> u64 {
    DVM_GPU_RPC_CTX_RINGS_OFFSET + ring_slot as u64 * DVM_GPU_RPC_CTX_RING_STRIDE
}

pub const fn dvm_gpu_rpc_ctx_entry_offset(ring_base: u64, cursor: u64) -> u64 {
    ring_base
        + (cursor % DVM_GPU_RPC_CTX_RING_DEPTH as u64)
            * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
}

/// virtio-gpu capset ids (`include/uapi/linux/virtio_gpu.h`) the worker may
/// advertise: virgl and virgl2 (GL/GLES through a host renderer).
pub const DVM_GPU_RPC_CAPSET_VIRGL: u32 = 1;
pub const DVM_GPU_RPC_CAPSET_VIRGL2: u32 = 2;
pub const DVM_GPU_RPC_ADMITTED_CAPSET_MASK: u64 =
    (1 << DVM_GPU_RPC_CAPSET_VIRGL) | (1 << DVM_GPU_RPC_CAPSET_VIRGL2);

/// `CONTEXT_CREATE` argument 0 selecting the native render-node backend
/// (amdgpu, or the pool simulator in a test image) instead of a virtio-gpu
/// capset. Capset id 0 is not a virtio-gpu capset, so the value is free. The
/// worker opens one DRM render fd for the context and serves `DRM_IOCTL`,
/// `BO_SHARE` and `BO_UNSHARE` on it; it is valid only once `POOL_READY` is set.
pub const DVM_GPU_RPC_CONTEXT_NATIVE: u64 = 0;

/// Largest command stream one EXECBUFFER may carry (one data slot).
pub const DVM_GPU_RPC_MAX_EXEC_BYTES: u32 = DVM_GPU_RPC_TRANSPORT_SLOT_BYTES;
pub const DVM_GPU_RPC_MAX_EXEC_HANDLES: u32 = 4096;
/// Largest capset blob GET_CAPS may return.
pub const DVM_GPU_RPC_MAX_CAPS_BYTES: u32 = 64 * 1024;

pub const DVM_GPU_RPC_OP_GETPARAM: u16 = 1;
pub const DVM_GPU_RPC_OP_GET_CAPS: u16 = 2;
pub const DVM_GPU_RPC_OP_CONTEXT_CREATE: u16 = 3;
pub const DVM_GPU_RPC_OP_CONTEXT_DESTROY: u16 = 4;
pub const DVM_GPU_RPC_OP_RESOURCE_CREATE: u16 = 5;
pub const DVM_GPU_RPC_OP_RESOURCE_DESTROY: u16 = 6;
pub const DVM_GPU_RPC_OP_TRANSFER_TO_HOST: u16 = 7;
pub const DVM_GPU_RPC_OP_TRANSFER_FROM_HOST: u16 = 8;
pub const DVM_GPU_RPC_OP_EXECBUFFER: u16 = 9;
pub const DVM_GPU_RPC_OP_WAIT: u16 = 10;
/// DVM -> RustOS only: an EXECBUFFER fence signaled (or the context was lost).
pub const DVM_GPU_RPC_OP_FENCE_SIGNAL: u16 = 11;
/// Export a GEM buffer object in `context` as a DVM-retained DMA-BUF export id.
pub const DVM_GPU_RPC_OP_PRIME_EXPORT: u16 = 12;
/// Retire a DVM-retained DMA-BUF export id created under `expected_generation`.
pub const DVM_GPU_RPC_OP_PRIME_RELEASE: u16 = 13;
/// Import a DVM-retained DMA-BUF export id into `context`, yielding a GEM handle.
pub const DVM_GPU_RPC_OP_PRIME_IMPORT: u16 = 14;
/// Replay one whitelisted DRM ioctl on the context's render fd. `args[0]` is
/// the full ioctl request code, the request payload is the flattened argument
/// struct (the worker re-validates it), the response payload is the same
/// struct after the ioctl, and `results[0]` is the ioctl return value.
pub const DVM_GPU_RPC_OP_DRM_IOCTL: u16 = 15;
/// Pin a buffer object's pages and report them as extents (see `gpu_pool`).
/// `args[0]` GEM handle, `args[1]` expected byte size; the response payload is
/// the extent list.
pub const DVM_GPU_RPC_OP_BO_SHARE: u16 = 16;
/// Release a share after RustOS finished unmapping it. `args[0]` share id,
/// `args[1]` the provider generation the share was created under.
pub const DVM_GPU_RPC_OP_BO_UNSHARE: u16 = 17;
/// Release every share created under `args[0]` (an older provider
/// generation). Sent only after RustOS unmapped all of them.
pub const DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION: u16 = 18;
/// Attach a per-context lock-free SPSC ring slot (`args[0]` = slot index).
/// Returns `results[0]` = aperture offset, `results[1]` = ring depth.
pub const DVM_GPU_RPC_OP_CTX_RING_ATTACH: u16 = 19;
/// Detach a per-context lock-free SPSC ring slot (`args[0]` = slot index).
pub const DVM_GPU_RPC_OP_CTX_RING_DETACH: u16 = 20;
/// Export a binary DRM syncobj handle (`args[0]`) as an async Linux `sync_file`
/// watched by the DVM fence thread (`results[0] == 1` grants `OP_FENCE_SIGNAL`
/// for this request's `ticket`).
pub const DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE: u16 = 21;

/// A completion `status` is a negated Linux errno (0 = success).
pub const DVM_GPU_RPC_STATUS_OK: i32 = 0;

pub const DVM_GPU_RPC_NO_SLOT: u32 = u32::MAX;

/// `TRANSFER_*` word 10. A transfer larger than one heap slot is one real
/// ioctl plus several byte copies: `TO_HOST` sends `COPY` chunks and finishes
/// with `IOCTL` (or `COPY | IOCTL`); `FROM_HOST` starts with `IOCTL` and then
/// reads `COPY` chunks. The ioctl takes only the box and a 32-bit offset.
pub const DVM_GPU_RPC_TRANSFER_IOCTL: u64 = 1 << 0;
pub const DVM_GPU_RPC_TRANSFER_COPY: u64 = 1 << 1;

/// One fixed 128-byte request: 32 header bytes plus 12 operation words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGpuRpcRequest {
    pub op: u16,
    pub flags: u16,
    /// RustOS-chosen DRM-file session id; the worker keeps one render fd per id.
    pub context: u32,
    /// Unique per outstanding request; echoed by the completion.
    pub ticket: u64,
    /// Heap slot carrying request payload and receiving response payload.
    pub slot: u32,
    /// Valid request payload bytes in `slot`.
    pub payload_bytes: u32,
    /// Response payload bytes the requester can accept in `slot`.
    pub response_capacity: u32,
    pub args: [u64; 12],
}

/// One fixed 128-byte completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGpuRpcCompletion {
    pub op: u16,
    pub flags: u16,
    pub context: u32,
    pub ticket: u64,
    pub status: i32,
    /// Response payload bytes written into the request's slot.
    pub payload_bytes: u32,
    pub results: [u64; 12],
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
fn get_u16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}
fn get_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}
fn get_u64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn known_request_op(op: u16) -> bool {
    matches!(
        op,
        DVM_GPU_RPC_OP_GETPARAM..=DVM_GPU_RPC_OP_WAIT
            | DVM_GPU_RPC_OP_PRIME_EXPORT..=DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE
    )
}

impl DvmGpuRpcRequest {
    pub fn is_valid(&self) -> bool {
        if !known_request_op(self.op) || self.flags != 0 || self.context == 0 || self.ticket == 0 {
            return false;
        }
        let uses_slot = self.slot != DVM_GPU_RPC_NO_SLOT;
        if uses_slot {
            if self.slot >= DVM_GPU_RPC_TRANSPORT_SLOT_COUNT
                || self.payload_bytes > DVM_GPU_RPC_TRANSPORT_SLOT_BYTES
                || self.response_capacity > DVM_GPU_RPC_TRANSPORT_SLOT_BYTES
            {
                return false;
            }
        } else if self.payload_bytes != 0 || self.response_capacity != 0 {
            return false;
        }
        match self.op {
            // The command stream and handle list live in the slot; the arguments
            // say how it splits. Bounded so a corrupt record cannot ask the
            // worker to read past the slot.
            DVM_GPU_RPC_OP_EXECBUFFER => {
                let command_bytes = self.args[0];
                let handles = self.args[1];
                uses_slot
                    && command_bytes != 0
                    && command_bytes <= u64::from(DVM_GPU_RPC_MAX_EXEC_BYTES)
                    && handles <= u64::from(DVM_GPU_RPC_MAX_EXEC_HANDLES)
                    && command_bytes
                        .checked_add(handles * 4)
                        .is_some_and(|total| total == u64::from(self.payload_bytes))
            }
            DVM_GPU_RPC_OP_GET_CAPS => {
                uses_slot
                    && self.response_capacity != 0
                    && self.response_capacity <= DVM_GPU_RPC_MAX_CAPS_BYTES
                    && self.args[0] < 64
                    && (1u64 << self.args[0]) & DVM_GPU_RPC_ADMITTED_CAPSET_MASK != 0
            }
            DVM_GPU_RPC_OP_TRANSFER_TO_HOST | DVM_GPU_RPC_OP_TRANSFER_FROM_HOST => {
                let (flags, offset, bytes) = (self.args[10], self.args[8], self.args[9]);
                let to_host = self.op == DVM_GPU_RPC_OP_TRANSFER_TO_HOST;
                // The guest kernel's transfer ioctls carry a 32-bit offset.
                let range_ok = offset <= u64::from(u32::MAX) && offset.checked_add(bytes).is_some();
                let copy_ok = if flags & DVM_GPU_RPC_TRANSFER_COPY == 0 {
                    bytes == 0 && self.payload_bytes == 0
                } else if to_host {
                    uses_slot && bytes != 0 && bytes == u64::from(self.payload_bytes)
                } else {
                    uses_slot && bytes != 0 && bytes <= u64::from(self.response_capacity)
                };
                flags != 0
                    && flags & !(DVM_GPU_RPC_TRANSFER_IOCTL | DVM_GPU_RPC_TRANSFER_COPY) == 0
                    && range_ok
                    && copy_ok
            }
            DVM_GPU_RPC_OP_CONTEXT_CREATE => {
                (self.args[0] == DVM_GPU_RPC_CONTEXT_NATIVE
                    && self.args[1] <= u64::from(DVM_GPU_RPC_CTX_RING_COUNT))
                    || (self.args[0] < 64 && (1u64 << self.args[0]) & DVM_GPU_RPC_ADMITTED_CAPSET_MASK != 0)
            }
            DVM_GPU_RPC_OP_PRIME_EXPORT => {
                !uses_slot
                    && self.args[0] != 0
                    && self.args[0] <= u64::from(u32::MAX)
                    && self.args[1] <= u64::from(u32::MAX)
            }
            DVM_GPU_RPC_OP_PRIME_RELEASE | DVM_GPU_RPC_OP_PRIME_IMPORT => {
                !uses_slot && self.args[0] != 0 && self.args[1] != 0
            }
            DVM_GPU_RPC_OP_DRM_IOCTL => {
                self.args[0] != 0
                    && self.args[0] <= u64::from(u32::MAX)
                    && self.args[1..].iter().all(|word| *word == 0)
                    // A response without a request body (or the reverse) is a
                    // legal ioctl shape; either side needs the slot.
                    && (self.payload_bytes == 0 || uses_slot)
            }
            DVM_GPU_RPC_OP_BO_SHARE => {
                let size = self.args[1];
                uses_slot
                    && self.payload_bytes == 0
                    && self.args[0] != 0
                    && self.args[0] <= u64::from(u32::MAX)
                    && size != 0
                    && size % crate::gpu_pool::DVM_GPU_POOL_PAGE_BYTES == 0
                    && size <= crate::gpu_pool::DVM_GPU_POOL_MAX_BO_BYTES
                    && self.response_capacity as usize >= crate::gpu_pool::DVM_GPU_POOL_EXTENT_BYTES
                    && self.response_capacity as usize % crate::gpu_pool::DVM_GPU_POOL_EXTENT_BYTES == 0
                    && self.args[2..].iter().all(|word| *word == 0)
            }
            DVM_GPU_RPC_OP_BO_UNSHARE => {
                !uses_slot && self.args[0] != 0 && self.args[1] != 0 && self.args[2..].iter().all(|word| *word == 0)
            }
            DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION => {
                !uses_slot && self.args[0] != 0 && self.args[1..].iter().all(|word| *word == 0)
            }
            DVM_GPU_RPC_OP_CTX_RING_ATTACH | DVM_GPU_RPC_OP_CTX_RING_DETACH => {
                !uses_slot
                    && self.args[0] < u64::from(DVM_GPU_RPC_CTX_RING_COUNT)
                    && self.args[1..].iter().all(|word| *word == 0)
            }
            DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE => {
                !uses_slot
                    && self.args[0] != 0
                    && self.args[0] <= u64::from(u32::MAX)
                    && self.args[1..].iter().all(|word| *word == 0)
            }
            _ => true,
        }
    }

    pub fn encode(&self) -> Option<[u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]> {
        if !self.is_valid() {
            return None;
        }
        let mut bytes = [0; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
        put_u16(&mut bytes, 0, self.op);
        put_u16(&mut bytes, 2, self.flags);
        put_u32(&mut bytes, 4, self.context);
        put_u64(&mut bytes, 8, self.ticket);
        put_u32(&mut bytes, 16, self.slot);
        put_u32(&mut bytes, 20, self.payload_bytes);
        put_u32(&mut bytes, 24, self.response_capacity);
        for (index, word) in self.args.iter().enumerate() {
            put_u64(&mut bytes, 32 + index * 8, *word);
        }
        Some(bytes)
    }

    /// Canonical decode: reserved bytes must be zero and the record valid.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DVM_GPU_RPC_TRANSPORT_RECORD_BYTES || bytes[28..32] != [0; 4] {
            return None;
        }
        let mut args = [0; 12];
        for (index, word) in args.iter_mut().enumerate() {
            *word = get_u64(bytes, 32 + index * 8)?;
        }
        let request = Self {
            op: get_u16(bytes, 0)?,
            flags: get_u16(bytes, 2)?,
            context: get_u32(bytes, 4)?,
            ticket: get_u64(bytes, 8)?,
            slot: get_u32(bytes, 16)?,
            payload_bytes: get_u32(bytes, 20)?,
            response_capacity: get_u32(bytes, 24)?,
            args,
        };
        request.is_valid().then_some(request)
    }
}

impl DvmGpuRpcCompletion {
    pub fn is_valid(&self) -> bool {
        let known = matches!(
            self.op,
            DVM_GPU_RPC_OP_GETPARAM..=DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE
        );
        known
            && self.flags == 0
            && self.context != 0
            && self.ticket != 0
            && self.status <= 0
            && self.status > -4096
            && self.payload_bytes <= DVM_GPU_RPC_TRANSPORT_SLOT_BYTES
    }

    pub fn encode(&self) -> Option<[u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]> {
        if !self.is_valid() {
            return None;
        }
        let mut bytes = [0; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
        put_u16(&mut bytes, 0, self.op);
        put_u16(&mut bytes, 2, self.flags);
        put_u32(&mut bytes, 4, self.context);
        put_u64(&mut bytes, 8, self.ticket);
        put_u32(&mut bytes, 16, self.status as u32);
        put_u32(&mut bytes, 20, self.payload_bytes);
        for (index, word) in self.results.iter().enumerate() {
            put_u64(&mut bytes, 32 + index * 8, *word);
        }
        Some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DVM_GPU_RPC_TRANSPORT_RECORD_BYTES
            || bytes[24..32] != [0; 8]
        {
            return None;
        }
        let mut results = [0; 12];
        for (index, word) in results.iter_mut().enumerate() {
            *word = get_u64(bytes, 32 + index * 8)?;
        }
        let completion = Self {
            op: get_u16(bytes, 0)?,
            flags: get_u16(bytes, 2)?,
            context: get_u32(bytes, 4)?,
            ticket: get_u64(bytes, 8)?,
            status: get_u32(bytes, 16)? as i32,
            payload_bytes: get_u32(bytes, 20)?,
            results,
        };
        completion.is_valid().then_some(completion)
    }
}

/// PCI identity of the DVM's real virtio-gpu device, read by the render
/// worker from the device it opened. RustOS serves it as the sysfs identity
/// files that libdrm needs to classify the render node; nothing else about the
/// DVM's PCI topology is exposed. All-zero means "not published yet".
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmGpuRpcIdentity {
    pub vendor_id: u16,
    pub device_id: u16,
    pub subvendor_id: u16,
    pub subdevice_id: u16,
    pub domain: u16,
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
    pub revision: u8,
}

impl DvmGpuRpcIdentity {
    pub const ENCODED_BYTES: usize = 16;

    pub const fn is_unpublished(&self) -> bool {
        self.vendor_id == 0
            && self.device_id == 0
            && self.subvendor_id == 0
            && self.subdevice_id == 0
            && self.domain == 0
            && self.bus == 0
            && self.dev == 0
            && self.func == 0
            && self.revision == 0
    }

    /// A usable identity names a real PCI function.
    pub const fn is_valid(&self) -> bool {
        self.vendor_id != 0 && self.vendor_id != 0xffff && self.dev < 32 && self.func < 8
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut bytes = [0u8; Self::ENCODED_BYTES];
        put_u16(&mut bytes, 0, self.vendor_id);
        put_u16(&mut bytes, 2, self.device_id);
        put_u16(&mut bytes, 4, self.subvendor_id);
        put_u16(&mut bytes, 6, self.subdevice_id);
        put_u16(&mut bytes, 8, self.domain);
        bytes[10] = self.bus;
        bytes[11] = self.dev;
        bytes[12] = self.func;
        bytes[13] = self.revision;
        bytes
    }

    /// Canonical decode: the two pad bytes must be zero and the identity must
    /// be valid or entirely unpublished.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_BYTES || bytes[14] != 0 || bytes[15] != 0 {
            return None;
        }
        let identity = Self {
            vendor_id: get_u16(bytes, 0)?,
            device_id: get_u16(bytes, 2)?,
            subvendor_id: get_u16(bytes, 4)?,
            subdevice_id: get_u16(bytes, 6)?,
            domain: get_u16(bytes, 8)?,
            bus: bytes[10],
            dev: bytes[11],
            func: bytes[12],
            revision: bytes[13],
        };
        (identity.is_valid() || identity.is_unpublished()).then_some(identity)
    }
}

/// Immutable launch geometry and the cursors/flags both peers publish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGpuRpcTransportHeader {
    pub flags: u32,
    pub generation: u64,
    pub capset_mask: u64,
    pub identity: DvmGpuRpcIdentity,
    /// GPU pool geometry, published by the DVM before `POOL_READY`.
    pub pool: crate::gpu_pool::DvmGpuPoolDescriptor,
    /// RustOS-written: highest provider generation whose older mappings are gone.
    pub window_quiescent: u64,
    /// RustOS-written: names one RustOS boot.
    pub rustos_epoch: u64,
    /// DVM-written advisory request-doorbell suppression hint (`0` or `1`).
    pub req_doorbell_suppressed: u32,
    /// RustOS-written advisory completion-doorbell suppression hint (`0` or `1`).
    pub cmp_doorbell_suppressed: u32,
    pub request_producer: u64,
    pub request_consumer: u64,
    pub completion_producer: u64,
    pub completion_consumer: u64,
}

impl DvmGpuRpcTransportHeader {
    pub const fn new(generation: u64) -> Self {
        Self {
            flags: 0,
            generation,
            capset_mask: 0,
            identity: DvmGpuRpcIdentity {
                vendor_id: 0,
                device_id: 0,
                subvendor_id: 0,
                subdevice_id: 0,
                domain: 0,
                bus: 0,
                dev: 0,
                func: 0,
                revision: 0,
            },
            pool: crate::gpu_pool::DvmGpuPoolDescriptor { gpa: 0, bytes: 0, dvm_gpa: 0, node: 0 },
            window_quiescent: 0,
            rustos_epoch: 0,
            req_doorbell_suppressed: 0,
            cmp_doorbell_suppressed: 0,
            request_producer: 0,
            request_consumer: 0,
            completion_producer: 0,
            completion_consumer: 0,
        }
    }

    /// Cursor pairs are monotonically increasing counters; an unconsumed
    /// span is bounded by the ring depth.
    pub fn cursors_valid(&self) -> bool {
        let depth = u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH);
        self.request_producer >= self.request_consumer
            && self.request_producer - self.request_consumer <= depth
            && self.completion_producer >= self.completion_consumer
            && self.completion_producer - self.completion_consumer <= depth
    }

    pub fn is_valid(&self) -> bool {
        self.generation != 0
            && self.flags & !DVM_GPU_RPC_KNOWN_FLAGS == 0
            && self.capset_mask & !DVM_GPU_RPC_ADMITTED_CAPSET_MASK == 0
            && (self.identity.is_valid() || self.identity.is_unpublished())
            && (self.pool.is_valid() || self.pool.is_unpublished())
            && (self.flags & DVM_GPU_RPC_FLAG_POOL_READY == 0 || self.pool.is_valid())
            // A ready DVM must have advertised at least one capset (or the
            // GPU pool, for the native render-node provider) and the identity
            // of the device behind it.
            && (self.flags & DVM_GPU_RPC_FLAG_DVM_READY == 0
                || ((self.capset_mask != 0 || self.flags & DVM_GPU_RPC_FLAG_POOL_READY != 0)
                    && self.identity.is_valid()))
            && self.req_doorbell_suppressed <= 1
            && self.cmp_doorbell_suppressed <= 1
            && self.cursors_valid()
    }

    pub fn encode(&self) -> Option<[u8; DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize]> {
        if !self.is_valid() {
            return None;
        }
        let mut bytes = [0; DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize];
        bytes[0..8].copy_from_slice(&DVM_GPU_RPC_TRANSPORT_MAGIC);
        put_u32(&mut bytes, 8, DVM_GPU_RPC_TRANSPORT_VERSION);
        put_u32(&mut bytes, 12, DVM_GPU_RPC_TRANSPORT_HEADER_BYTES);
        put_u64(&mut bytes, 16, DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES);
        put_u32(&mut bytes, 24, DVM_GPU_RPC_TRANSPORT_RING_DEPTH);
        put_u32(&mut bytes, 28, DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u32);
        put_u32(&mut bytes, 32, DVM_GPU_RPC_TRANSPORT_SLOT_BYTES);
        put_u32(&mut bytes, 36, DVM_GPU_RPC_TRANSPORT_SLOT_COUNT);
        put_u32(&mut bytes, DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET, self.flags);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET, self.generation);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET, self.capset_mask);
        bytes[DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET
            ..DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET + DvmGpuRpcIdentity::ENCODED_BYTES]
            .copy_from_slice(&self.identity.encode());
        if !self.pool.is_unpublished() {
            bytes[crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET
                ..crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + crate::gpu_pool::DvmGpuPoolDescriptor::ENCODED_BYTES]
                .copy_from_slice(&self.pool.encode());
        }
        put_u64(&mut bytes, crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET, self.window_quiescent);
        put_u64(&mut bytes, crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_RUSTOS_EPOCH_OFFSET, self.rustos_epoch);
        put_u32(&mut bytes, DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET, self.req_doorbell_suppressed);
        put_u32(&mut bytes, DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET, self.cmp_doorbell_suppressed);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_REQUEST_PRODUCER_OFFSET, self.request_producer);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET, self.request_consumer);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET, self.completion_producer);
        put_u64(&mut bytes, DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET, self.completion_consumer);
        Some(bytes)
    }

    /// Validates the full immutable geometry as well as the mutable words.
    /// Padding and every unlisted header byte must be zero so the header
    /// carries no covert channel or unreviewed field.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize
            || bytes[0..8] != DVM_GPU_RPC_TRANSPORT_MAGIC
            || get_u32(bytes, 8)? != DVM_GPU_RPC_TRANSPORT_VERSION
            || get_u32(bytes, 12)? != DVM_GPU_RPC_TRANSPORT_HEADER_BYTES
            || get_u64(bytes, 16)? != DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
            || get_u32(bytes, 24)? != DVM_GPU_RPC_TRANSPORT_RING_DEPTH
            || get_u32(bytes, 28)? != DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u32
            || get_u32(bytes, 32)? != DVM_GPU_RPC_TRANSPORT_SLOT_BYTES
            || get_u32(bytes, 36)? != DVM_GPU_RPC_TRANSPORT_SLOT_COUNT
        {
            return None;
        }
        let header = Self {
            flags: get_u32(bytes, DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET)?,
            generation: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET)?,
            capset_mask: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET)?,
            identity: DvmGpuRpcIdentity::decode(
                &bytes[DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET
                    ..DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET + DvmGpuRpcIdentity::ENCODED_BYTES],
            )?,
            pool: {
                let raw = &bytes[crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET
                    ..crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + crate::gpu_pool::DvmGpuPoolDescriptor::ENCODED_BYTES];
                if raw.iter().all(|byte| *byte == 0) {
                    crate::gpu_pool::DvmGpuPoolDescriptor::default()
                } else {
                    crate::gpu_pool::DvmGpuPoolDescriptor::decode(raw)?
                }
            },
            window_quiescent: get_u64(bytes, crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET)?,
            rustos_epoch: get_u64(bytes, crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_RUSTOS_EPOCH_OFFSET)?,
            req_doorbell_suppressed: get_u32(bytes, DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET)?,
            cmp_doorbell_suppressed: get_u32(bytes, DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET)?,
            request_producer: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_REQUEST_PRODUCER_OFFSET)?,
            request_consumer: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET)?,
            completion_producer: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)?,
            completion_consumer: get_u64(bytes, DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET)?,
        };
        let mut canonical = [0u8; DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize];
        canonical.copy_from_slice(&bytes[..DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize]);
        (header.is_valid() && header.encode()?[..] == canonical[..]).then_some(header)
    }
}

/// Encode a per-context SPSC inline `DRM_IOCTL` request (no heap slot).
pub fn encode_ctx_inline_ioctl(
    context: u32,
    ticket: u64,
    ioctl_cmd: u32,
    payload: &[u8],
    response_capacity: u32,
) -> Option<[u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]> {
    if context == 0
        || ticket == 0
        || ioctl_cmd == 0
        || payload.len() > DVM_GPU_RPC_INLINE_REQ_MAX_BYTES
        || response_capacity as usize > DVM_GPU_RPC_INLINE_CMP_MAX_BYTES
    {
        return None;
    }
    let mut bytes = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
    put_u16(&mut bytes, 0, DVM_GPU_RPC_OP_DRM_IOCTL);
    put_u16(&mut bytes, 2, DVM_GPU_RPC_REC_FLAG_INLINE);
    put_u32(&mut bytes, 4, context);
    put_u64(&mut bytes, 8, ticket);
    put_u32(&mut bytes, 16, DVM_GPU_RPC_NO_SLOT);
    put_u32(&mut bytes, 20, payload.len() as u32);
    put_u32(&mut bytes, 24, response_capacity);
    put_u64(&mut bytes, 32, u64::from(ioctl_cmd));
    bytes[40..40 + payload.len()].copy_from_slice(payload);
    Some(bytes)
}

/// Decoded completion from a per-context SPSC ring (supports inline payload).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGpuRpcInlineCompletion {
    pub op: u16,
    pub flags: u16,
    pub context: u32,
    pub ticket: u64,
    pub status: i32,
    pub payload_bytes: u32,
    pub inline_data: [u8; DVM_GPU_RPC_INLINE_CMP_MAX_BYTES],
}

impl DvmGpuRpcInlineCompletion {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DVM_GPU_RPC_TRANSPORT_RECORD_BYTES || bytes[24..32] != [0; 8] {
            return None;
        }
        let op = get_u16(bytes, 0)?;
        let flags = get_u16(bytes, 2)?;
        let context = get_u32(bytes, 4)?;
        let ticket = get_u64(bytes, 8)?;
        let status = get_u32(bytes, 16)? as i32;
        let payload_bytes = get_u32(bytes, 20)?;
        let known = matches!(op, DVM_GPU_RPC_OP_GETPARAM..=DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE);
        if !known
            || (flags & !DVM_GPU_RPC_REC_FLAG_INLINE) != 0
            || context == 0
            || ticket == 0
            || status > 0
            || status <= -4096
            || payload_bytes as usize > DVM_GPU_RPC_INLINE_CMP_MAX_BYTES
        {
            return None;
        }
        let mut inline_data = [0u8; DVM_GPU_RPC_INLINE_CMP_MAX_BYTES];
        inline_data.copy_from_slice(&bytes[32..32 + DVM_GPU_RPC_INLINE_CMP_MAX_BYTES]);
        Some(Self { op, flags, context, ticket, status, payload_bytes, inline_data })
    }
}

/// Byte offset of request/completion ring entry `cursor` in the aperture.
pub const fn dvm_gpu_rpc_ring_entry_offset(ring_base: u64, cursor: u64) -> u64 {
    ring_base
        + (cursor % DVM_GPU_RPC_TRANSPORT_RING_DEPTH as u64)
            * DVM_GPU_RPC_TRANSPORT_RECORD_BYTES as u64
}

/// Byte offset of data slot `slot` in the aperture.
pub const fn dvm_gpu_rpc_slot_offset(slot: u32) -> u64 {
    DVM_GPU_RPC_TRANSPORT_DATA_OFFSET + slot as u64 * DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(op: u16) -> DvmGpuRpcRequest {
        DvmGpuRpcRequest {
            op,
            flags: 0,
            context: 3,
            ticket: 9,
            slot: DVM_GPU_RPC_NO_SLOT,
            payload_bytes: 0,
            response_capacity: 0,
            args: [0; 12],
        }
    }

    fn exec(command_bytes: u64, handles: u64) -> DvmGpuRpcRequest {
        let mut record = request(DVM_GPU_RPC_OP_EXECBUFFER);
        record.slot = 5;
        record.payload_bytes = (command_bytes + handles * 4) as u32;
        record.args[0] = command_bytes;
        record.args[1] = handles;
        record
    }

    #[test]
    fn request_round_trips_and_is_canonical() {
        let mut record = request(DVM_GPU_RPC_OP_RESOURCE_CREATE);
        record.args[0] = 0x1122_3344_5566_7788;
        record.args[11] = u64::MAX;
        let bytes = record.encode().unwrap();
        assert_eq!(DvmGpuRpcRequest::decode(&bytes), Some(record));
        for reserved in 28..32 {
            let mut dirty = bytes;
            dirty[reserved] = 1;
            assert_eq!(DvmGpuRpcRequest::decode(&dirty), None, "reserved byte {reserved}");
        }
        assert_eq!(DvmGpuRpcRequest::decode(&bytes[..127]), None);
    }

    #[test]
    fn transfer_byte_ranges_must_match_the_slot() {
        let mut to_host = request(DVM_GPU_RPC_OP_TRANSFER_TO_HOST);
        to_host.slot = 1;
        to_host.payload_bytes = 4096;
        to_host.args[9] = 4096;
        to_host.args[10] = DVM_GPU_RPC_TRANSFER_COPY | DVM_GPU_RPC_TRANSFER_IOCTL;
        assert!(to_host.encode().is_some());
        to_host.args[9] = 4095;
        assert!(to_host.encode().is_none(), "count must equal the payload");
        to_host.args[9] = 4096;
        to_host.args[8] = u64::from(u32::MAX) + 1;
        assert!(to_host.encode().is_none(), "offset is 32-bit");
        to_host.args[8] = 0;
        to_host.args[10] = 0;
        assert!(to_host.encode().is_none(), "a transfer must do something");
        to_host.args[10] = 4;
        assert!(to_host.encode().is_none(), "unknown flag");
        // Ioctl-only transfers carry no bytes.
        let mut ioctl_only = request(DVM_GPU_RPC_OP_TRANSFER_FROM_HOST);
        ioctl_only.args[10] = DVM_GPU_RPC_TRANSFER_IOCTL;
        assert!(ioctl_only.encode().is_some());
        ioctl_only.args[9] = 16;
        assert!(ioctl_only.encode().is_none(), "bytes without COPY");
        let mut from_host = request(DVM_GPU_RPC_OP_TRANSFER_FROM_HOST);
        from_host.slot = 2;
        from_host.response_capacity = 8192;
        from_host.args[9] = 8192;
        from_host.args[10] = DVM_GPU_RPC_TRANSFER_COPY;
        assert!(from_host.encode().is_some());
        from_host.args[9] = 8193;
        assert!(from_host.encode().is_none(), "response must fit the slot");
        from_host.args[9] = 0;
        assert!(from_host.encode().is_none(), "empty copy");
        from_host.slot = DVM_GPU_RPC_NO_SLOT;
        from_host.response_capacity = 0;
        from_host.args[9] = 4;
        assert!(from_host.encode().is_none(), "copy needs a slot");
    }

    #[test]
    fn request_rejects_unknown_ops_zero_identity_and_flags() {
        for op in [0, DVM_GPU_RPC_OP_FENCE_SIGNAL, 12, u16::MAX] {
            assert!(request(op).encode().is_none(), "op {op}");
        }
        let mut record = request(DVM_GPU_RPC_OP_WAIT);
        record.context = 0;
        assert!(record.encode().is_none());
        record = request(DVM_GPU_RPC_OP_WAIT);
        record.ticket = 0;
        assert!(record.encode().is_none());
        record = request(DVM_GPU_RPC_OP_WAIT);
        record.flags = 1;
        assert!(record.encode().is_none());
    }

    #[test]
    fn slot_bounds_cannot_reach_past_the_slot_or_the_heap() {
        let mut record = exec(64, 2);
        assert!(record.encode().is_some());
        record.slot = DVM_GPU_RPC_TRANSPORT_SLOT_COUNT;
        assert!(record.encode().is_none());
        record = exec(64, 2);
        record.payload_bytes = DVM_GPU_RPC_TRANSPORT_SLOT_BYTES + 1;
        assert!(record.encode().is_none());
        // Without a slot there can be neither payload nor response capacity.
        let mut no_slot = request(DVM_GPU_RPC_OP_WAIT);
        no_slot.payload_bytes = 4;
        assert!(no_slot.encode().is_none());
        no_slot = request(DVM_GPU_RPC_OP_WAIT);
        no_slot.response_capacity = 4;
        assert!(no_slot.encode().is_none());
    }

    #[test]
    fn execbuffer_split_must_account_for_every_payload_byte() {
        assert!(exec(256, 0).encode().is_some());
        assert!(exec(256, 4096).encode().is_some());
        assert!(exec(0, 0).encode().is_none());
        assert!(exec(256, 4097).encode().is_none());
        let mut short = exec(256, 2);
        short.payload_bytes -= 1;
        assert!(short.encode().is_none());
        let mut huge = exec(256, 2);
        huge.args[1] = u64::MAX / 2;
        assert!(huge.encode().is_none());
        let mut oversized = exec(u64::from(DVM_GPU_RPC_MAX_EXEC_BYTES), 0);
        assert!(oversized.encode().is_some());
        oversized.args[0] += 1;
        oversized.payload_bytes = DVM_GPU_RPC_TRANSPORT_SLOT_BYTES;
        assert!(oversized.encode().is_none());
    }

    #[test]
    fn only_virgl_capsets_are_admitted() {
        let mut caps = request(DVM_GPU_RPC_OP_GET_CAPS);
        caps.slot = 0;
        caps.response_capacity = 4096;
        for capset in [DVM_GPU_RPC_CAPSET_VIRGL, DVM_GPU_RPC_CAPSET_VIRGL2] {
            caps.args[0] = u64::from(capset);
            assert!(caps.encode().is_some(), "capset {capset}");
        }
        for capset in [0, 3, 4, 6, 63, 64, u64::MAX] {
            caps.args[0] = capset;
            assert!(caps.encode().is_none(), "capset {capset}");
        }
        caps.args[0] = 1;
        caps.response_capacity = DVM_GPU_RPC_MAX_CAPS_BYTES + 1;
        assert!(caps.encode().is_none());
        caps.response_capacity = 0;
        assert!(caps.encode().is_none());
        let mut create = request(DVM_GPU_RPC_OP_CONTEXT_CREATE);
        create.args[0] = 6;
        assert!(create.encode().is_none());
        create.args[0] = 2;
        assert!(create.encode().is_some());
    }

    fn completion(op: u16, status: i32) -> DvmGpuRpcCompletion {
        DvmGpuRpcCompletion {
            op,
            flags: 0,
            context: 3,
            ticket: 9,
            status,
            payload_bytes: 16,
            results: [7; 12],
        }
    }

    #[test]
    fn completion_round_trips_with_negative_errno() {
        for status in [0, -1, -22, -4095] {
            let record = completion(DVM_GPU_RPC_OP_TRANSFER_FROM_HOST, status);
            let bytes = record.encode().unwrap();
            assert_eq!(DvmGpuRpcCompletion::decode(&bytes), Some(record));
        }
        let fence = completion(DVM_GPU_RPC_OP_FENCE_SIGNAL, 0);
        assert_eq!(DvmGpuRpcCompletion::decode(&fence.encode().unwrap()), Some(fence));
    }

    #[test]
    fn completion_rejects_positive_or_out_of_range_status_and_dirty_reserved() {
        assert!(completion(DVM_GPU_RPC_OP_WAIT, 1).encode().is_none());
        assert!(completion(DVM_GPU_RPC_OP_WAIT, -4096).encode().is_none());
        assert!(completion(DVM_GPU_RPC_OP_WAIT, i32::MIN).encode().is_none());
        assert!(completion(0, 0).encode().is_none());
        assert!(completion(DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE + 1, 0).encode().is_none());
        let syncobj_export = DvmGpuRpcRequest {
            op: DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE,
            flags: 0,
            context: 1,
            ticket: 78,
            slot: DVM_GPU_RPC_NO_SLOT,
            payload_bytes: 0,
            response_capacity: 0,
            args: [5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            DvmGpuRpcRequest::decode(&syncobj_export.encode().unwrap()),
            Some(syncobj_export)
        );
        assert!(DvmGpuRpcRequest { args: [0; 12], ..syncobj_export }.encode().is_none());
        assert!(DvmGpuRpcRequest { args: [u64::from(u32::MAX) + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ..syncobj_export }.encode().is_none());
        let prime_export = DvmGpuRpcRequest {
            op: DVM_GPU_RPC_OP_PRIME_EXPORT,
            flags: 0,
            context: 1,
            ticket: 77,
            slot: DVM_GPU_RPC_NO_SLOT,
            payload_bytes: 0,
            response_capacity: 0,
            args: [9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        assert_eq!(
            DvmGpuRpcRequest::decode(&prime_export.encode().unwrap()),
            Some(prime_export)
        );
        let prime_release = DvmGpuRpcRequest {
            op: DVM_GPU_RPC_OP_PRIME_RELEASE,
            args: [42, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..prime_export
        };
        assert_eq!(
            DvmGpuRpcRequest::decode(&prime_release.encode().unwrap()),
            Some(prime_release)
        );
        assert!(DvmGpuRpcRequest { args: [0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ..prime_release }.encode().is_none());
        assert!(DvmGpuRpcRequest { args: [42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ..prime_release }.encode().is_none());
        let mut over = completion(DVM_GPU_RPC_OP_WAIT, 0);
        over.payload_bytes = DVM_GPU_RPC_TRANSPORT_SLOT_BYTES + 1;
        assert!(over.encode().is_none());
        let bytes = completion(DVM_GPU_RPC_OP_WAIT, 0).encode().unwrap();
        for reserved in 24..32 {
            let mut dirty = bytes;
            dirty[reserved] = 1;
            assert_eq!(DvmGpuRpcCompletion::decode(&dirty), None, "reserved byte {reserved}");
        }
    }

    fn test_identity() -> DvmGpuRpcIdentity {
        DvmGpuRpcIdentity {
            vendor_id: 0x1af4,
            device_id: 0x1050,
            subvendor_id: 0x1af4,
            subdevice_id: 0x1100,
            domain: 0,
            bus: 0,
            dev: 3,
            func: 0,
            revision: 1,
        }
    }

    #[test]
    fn identity_round_trips_and_refuses_dirty_or_bogus_values() {
        let identity = test_identity();
        assert_eq!(DvmGpuRpcIdentity::decode(&identity.encode()), Some(identity));
        assert_eq!(
            DvmGpuRpcIdentity::decode(&DvmGpuRpcIdentity::default().encode()),
            Some(DvmGpuRpcIdentity::default())
        );
        for pad in [14, 15] {
            let mut dirty = identity.encode();
            dirty[pad] = 1;
            assert_eq!(DvmGpuRpcIdentity::decode(&dirty), None, "pad byte {pad}");
        }
        for bogus in [
            DvmGpuRpcIdentity { vendor_id: 0xffff, ..identity },
            DvmGpuRpcIdentity { dev: 32, ..identity },
            DvmGpuRpcIdentity { func: 8, ..identity },
            DvmGpuRpcIdentity { vendor_id: 0, device_id: 1, ..DvmGpuRpcIdentity::default() },
        ] {
            assert_eq!(DvmGpuRpcIdentity::decode(&bogus.encode()), None, "{bogus:?}");
        }
        assert_eq!(DvmGpuRpcIdentity::decode(&[0; 8]), None);
    }

    #[test]
    fn header_round_trips_and_pins_every_geometry_word() {
        let mut header = DvmGpuRpcTransportHeader::new(7);
        header.capset_mask = DVM_GPU_RPC_ADMITTED_CAPSET_MASK;
        header.identity = test_identity();
        header.flags = DVM_GPU_RPC_FLAG_RUSTOS_READY | DVM_GPU_RPC_FLAG_DVM_READY;
        header.request_producer = 100;
        header.request_consumer = 70;
        header.completion_producer = 40;
        header.completion_consumer = 39;
        let bytes = header.encode().unwrap();
        assert_eq!(DvmGpuRpcTransportHeader::decode(&bytes), Some(header));
        // Flipping any geometry byte, or setting any unlisted byte, is refused.
        for index in 0..64 {
            if (40..64).contains(&index) {
                continue; // mutable words are covered separately below
            }
            let mut dirty = bytes;
            dirty[index] ^= 0x80;
            assert_eq!(DvmGpuRpcTransportHeader::decode(&dirty), None, "header byte {index}");
        }
        for index in [80, 100, 0x0ff, 0x108, 0x13f, 0x148, 0x1c8, 0x208, 0x248, 0x284, 0x2c4, 4095] {
            let mut dirty = bytes;
            dirty[index] = 1;
            assert_eq!(DvmGpuRpcTransportHeader::decode(&dirty), None, "unlisted byte {index}");
        }
        header.req_doorbell_suppressed = 1;
        header.cmp_doorbell_suppressed = 1;
        assert_eq!(DvmGpuRpcTransportHeader::decode(&header.encode().unwrap()), Some(header));
        let mut bad_suppress = header.encode().unwrap();
        bad_suppress[DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET] = 2;
        assert_eq!(DvmGpuRpcTransportHeader::decode(&bad_suppress), None);
    }

    #[test]
    fn header_carries_the_pool_descriptor_and_the_rustos_words() {
        let mut header = DvmGpuRpcTransportHeader::new(3);
        header.identity = test_identity();
        header.pool = crate::gpu_pool::DvmGpuPoolDescriptor {
            gpa: 0x2_0000_0000,
            bytes: 64 << 20,
            dvm_gpa: 0x1_0000_0000,
            node: 1,
        };
        header.window_quiescent = 3;
        header.rustos_epoch = 0x1234_5678_9abc;
        // A native-only worker: no capset, ready through the pool.
        header.flags = DVM_GPU_RPC_FLAG_RUSTOS_READY | DVM_GPU_RPC_FLAG_DVM_READY | DVM_GPU_RPC_FLAG_POOL_READY;
        let bytes = header.encode().unwrap();
        assert_eq!(DvmGpuRpcTransportHeader::decode(&bytes), Some(header));
        // POOL_READY needs a valid descriptor, and a ready DVM needs a capset or the pool.
        let mut unpublished = header;
        unpublished.pool = Default::default();
        assert!(!unpublished.is_valid());
        let mut without_pool_flag = header;
        without_pool_flag.flags &= !DVM_GPU_RPC_FLAG_POOL_READY;
        assert!(!without_pool_flag.is_valid());
        // A malformed descriptor poisons the whole header.
        let mut dirty = bytes;
        dirty[crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + 28] = 1;
        assert_eq!(DvmGpuRpcTransportHeader::decode(&dirty), None);
        dirty = bytes;
        dirty[crate::gpu_pool::DVM_GPU_RPC_TRANSPORT_POOL_OFFSET] ^= 1;
        assert_eq!(DvmGpuRpcTransportHeader::decode(&dirty), None, "unaligned gpa");
    }

    #[test]
    fn native_context_is_a_distinct_selector_from_every_capset() {
        let mut create = request(DVM_GPU_RPC_OP_CONTEXT_CREATE);
        create.args[0] = DVM_GPU_RPC_CONTEXT_NATIVE;
        assert!(create.encode().is_some());
        assert_eq!(DVM_GPU_RPC_ADMITTED_CAPSET_MASK & 1, 0, "capset 0 must stay unadmitted");
    }

    #[test]
    fn header_cursor_and_capability_invariants() {
        let mut header = DvmGpuRpcTransportHeader::new(1);
        assert!(header.is_valid());
        header.request_producer = 64;
        assert!(header.is_valid());
        header.request_producer = 65;
        assert!(!header.is_valid());
        header.request_producer = 0;
        header.request_consumer = 1;
        assert!(!header.is_valid());
        header = DvmGpuRpcTransportHeader::new(1);
        header.flags = DVM_GPU_RPC_FLAG_DVM_READY;
        assert!(!header.is_valid(), "a ready DVM with no capset");
        header.capset_mask = 1 << 6;
        assert!(!header.is_valid(), "an unadmitted capset");
        header.capset_mask = 1 << DVM_GPU_RPC_CAPSET_VIRGL;
        assert!(!header.is_valid(), "a ready DVM with no device identity");
        header.identity = test_identity();
        assert!(header.is_valid());
        header.flags |= 1 << 5;
        assert!(!header.is_valid(), "an unknown flag");
        assert!(DvmGpuRpcTransportHeader::new(0).encode().is_none());
        assert!(DvmGpuRpcTransportHeader::decode(&[0; 100]).is_none());
    }

    #[test]
    fn ring_and_slot_offsets_stay_inside_the_aperture() {
        assert_eq!(
            dvm_gpu_rpc_ring_entry_offset(DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET, 0),
            4096
        );
        assert_eq!(
            dvm_gpu_rpc_ring_entry_offset(DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET, 64),
            4096,
            "a cursor wraps at the ring depth"
        );
        let last_request = dvm_gpu_rpc_ring_entry_offset(
            DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET,
            u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH) - 1,
        );
        assert!(last_request + 128 <= DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET);
        let last_completion = dvm_gpu_rpc_ring_entry_offset(
            DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET,
            u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH) - 1,
        );
        assert!(last_completion + 128 <= DVM_GPU_RPC_TRANSPORT_DATA_OFFSET);
        let last_slot = dvm_gpu_rpc_slot_offset(DVM_GPU_RPC_TRANSPORT_SLOT_COUNT - 1);
        assert_eq!(
            last_slot + u64::from(DVM_GPU_RPC_TRANSPORT_SLOT_BYTES),
            DVM_GPU_RPC_TRANSPORT_USED_BYTES
        );
        assert!(DVM_GPU_RPC_TRANSPORT_USED_BYTES <= DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES);
    }
}
