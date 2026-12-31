// SPDX-License-Identifier: MIT
//! GPU pool: DVM-owned GPU memory that RustOS maps into applications under a
//! lease (`RSDVMGR1` operations `BO_SHARE`, `BO_UNSHARE`,
//! `POOL_RELEASE_GENERATION`).
//!
//! The Linux driver domain (DVM) allocates and owns every GPU buffer object.
//! A host-owned shared file (the *pool*) is the only memory the DVM's GPU
//! driver is steered to allocate CPU-shareable pages from, and RustOS sees the
//! same file as a fixed *window*. When an application maps a buffer object the
//! DVM pins its pages and reports them as page extents. RustOS treats every
//! extent as untrusted: it must lie inside the window, be page aligned, add up
//! to exactly the buffer size and never claim a page that another live lease
//! holds. Nothing here is authority; the DVM's report only describes pages
//! RustOS then validates and maps.
//!
//! Ordering rule (the lease): the DVM keeps a share pinned until RustOS has
//! finished a TLB-synchronous unmap of every application mapping of it and
//! sends `BO_UNSHARE`. After a provider generation change RustOS first unmaps
//! every mapping of the old generation, then publishes the new generation in
//! `WINDOW_QUIESCENT`; the DVM must not accept `BO_SHARE` or reuse a pinned
//! page for the new generation before it reads that value.
//!
//! Header words (little-endian `u64`, 8-byte aligned, inside the 4 KiB
//! `RSDVMGR1` header):
//!
//! | offset | word | writer |
//! |--------|------|--------|
//! | 128 (`POOL_OFFSET`) | [`DvmGpuPoolDescriptor`], 32 bytes | DVM, before `POOL_READY` |
//! | 0x200 | `WINDOW_QUIESCENT`: highest provider generation whose old-generation mappings RustOS has fully unmapped | RustOS |
//! | 0x240 | `RUSTOS_EPOCH`: changes every RustOS boot, never reused | RustOS |

use crate::gpu_rpc::{DVM_GPU_RPC_TRANSPORT_SLOT_BYTES};

pub const DVM_GPU_POOL_PAGE_BYTES: u64 = 4096;
/// One extent: `pfn` (guest physical page frame number in the RustOS window's
/// address space, i.e. the physical address shifted by 12) and `pages`.
pub const DVM_GPU_POOL_EXTENT_BYTES: usize = 16;
/// An extent list is carried in one heap slot.
pub const DVM_GPU_POOL_MAX_EXTENTS: usize =
    DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as usize / DVM_GPU_POOL_EXTENT_BYTES;
/// Largest buffer object one `BO_SHARE` can describe.
pub const DVM_GPU_POOL_MAX_BO_BYTES: u64 = 256 * 1024 * 1024;
pub const DVM_GPU_POOL_MIN_BYTES: u64 = 4 * 1024 * 1024;
pub const DVM_GPU_POOL_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// CPU mapping attribute the DVM's pages carry. RustOS maps exactly this
/// attribute so a physical page is never mapped with two memory types.
pub const DVM_GPU_POOL_CACHE_WB: u64 = 0;
pub const DVM_GPU_POOL_CACHE_WC: u64 = 1;

pub const DVM_GPU_RPC_TRANSPORT_POOL_OFFSET: usize = 128;
pub const DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET: usize = 0x200;
pub const DVM_GPU_RPC_TRANSPORT_RUSTOS_EPOCH_OFFSET: usize = 0x240;

/// `DRM_IOW('d', nr, size)` as a Linux request code.
pub const fn drm_iow(nr: u8, size: u32) -> u32 {
    (1u32 << 30) | (size << 16) | ((b'd' as u32) << 8) | (nr as u32)
}
/// `DRM_IOWR('d', nr, size)` as a Linux request code.
pub const fn drm_iowr(nr: u8, size: u32) -> u32 {
    (3u32 << 30) | (size << 16) | ((b'd' as u32) << 8) | (nr as u32)
}
/// `DRM_IOW('d', DRM_COMMAND_BASE + nr, size)` as a Linux request code.
pub const fn drm_command_iow(nr: u8, size: u32) -> u32 {
    drm_iow(0x40 + nr, size)
}
/// `DRM_IOWR('d', DRM_COMMAND_BASE + nr, size)` as a Linux request code.
pub const fn drm_command_iowr(nr: u8, size: u32) -> u32 {
    drm_iowr(0x40 + nr, size)
}
/// `DRM_IOW('d', 0x09, struct drm_gem_close)`.
pub const DRM_IOCTL_VERSION_QUERY: u32 = drm_iowr(0x00, 64);
pub const DRM_IOCTL_GET_CLIENT: u32 = drm_iowr(0x05, 40);
pub const DRM_IOCTL_GEM_CLOSE: u32 = drm_iow(0x09, 8);
pub const DRM_IOCTL_GET_CAP: u32 = drm_iowr(0x0c, 16);
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: u32 = drm_iowr(0x2d, 12);
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u32 = drm_iowr(0x2e, 12);
/// amdgpu UAPI subset (exact codes verified against Linux `include/uapi/drm/amdgpu_drm.h`).
pub const DRM_IOCTL_AMDGPU_GEM_CREATE: u32 = drm_command_iowr(0x00, 32);
pub const DRM_IOCTL_AMDGPU_GEM_MMAP: u32 = drm_command_iowr(0x01, 8);
pub const DRM_IOCTL_AMDGPU_CTX: u32 = drm_command_iowr(0x02, 16);
pub const DRM_IOCTL_AMDGPU_BO_LIST: u32 = drm_command_iowr(0x03, 24);
pub const DRM_IOCTL_AMDGPU_CS: u32 = drm_command_iowr(0x04, 24);
pub const DRM_IOCTL_AMDGPU_INFO: u32 = drm_command_iow(0x05, 32);
pub const DRM_IOCTL_AMDGPU_GEM_METADATA: u32 = drm_command_iowr(0x06, 288);
pub const DRM_IOCTL_AMDGPU_GEM_WAIT_IDLE: u32 = drm_command_iowr(0x07, 16);
pub const DRM_IOCTL_AMDGPU_GEM_VA: u32 = drm_command_iow(0x08, 64);
/// `libdrm_amdgpu` (`amdgpu_bo_va_op_raw2`) issues `drmCommandWriteRead`
/// (`_IOWR`) for `DRM_AMDGPU_GEM_VA`; Linux `drm_ioctl()` accepts both.
pub const DRM_IOCTL_AMDGPU_GEM_VA_IOWR: u32 = drm_command_iowr(0x08, 64);
pub const DRM_IOCTL_AMDGPU_WAIT_CS: u32 = drm_command_iowr(0x09, 32);
pub const DRM_IOCTL_AMDGPU_GEM_OP: u32 = drm_command_iowr(0x10, 16);
pub const DRM_IOCTL_AMDGPU_WAIT_FENCES: u32 = drm_command_iowr(0x12, 24);
pub const DRM_IOCTL_AMDGPU_VM: u32 = drm_command_iowr(0x13, 8);
pub const DRM_IOCTL_AMDGPU_FENCE_TO_HANDLE: u32 = drm_command_iowr(0x14, 32);

/// DRM syncobj UAPI subset (verified against Linux `include/uapi/drm/drm.h`).
pub const DRM_IOCTL_SYNCOBJ_CREATE: u32 = drm_iowr(0xbf, 8);
pub const DRM_IOCTL_SYNCOBJ_DESTROY: u32 = drm_iowr(0xc0, 8);
/// Linux 6.13+ `struct drm_syncobj_handle` (24 bytes, adds trailing `u64 point`).
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: u32 = drm_iowr(0xc1, 24);
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE: u32 = drm_iowr(0xc2, 24);
/// Linux <= 6.12 `struct drm_syncobj_handle` (16 bytes, no `point` field).
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_V1: u32 = drm_iowr(0xc1, 16);
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_V1: u32 = drm_iowr(0xc2, 16);
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
pub const DRM_IOCTL_SYNCOBJ_WAIT: u32 = drm_iowr(0xc3, 40);
pub const DRM_IOCTL_SYNCOBJ_RESET: u32 = drm_iowr(0xc4, 16);
pub const DRM_IOCTL_SYNCOBJ_SIGNAL: u32 = drm_iowr(0xc5, 16);
pub const DRM_IOCTL_SYNCOBJ_TRANSFER: u32 = drm_iowr(0xcc, 32);

/// `AMDGPU_GEM_CREATE_CPU_GTT_USWC` flag bit (requests write-combining CPU alias).
pub const AMDGPU_GEM_CREATE_CPU_GTT_USWC: u64 = 1 << 2;

/// Explicitly admitted `AMDGPU_INFO` subqueries (exact values from Linux
/// `include/uapi/drm/amdgpu_drm.h`; `READ_MMR_REG` is separately bounded to
/// `count <= 32, flags == 0` and Linux's kernel read-only allowlist).
pub const AMDGPU_INFO_ACCEL_WORKING: u32 = 0x00;
pub const AMDGPU_INFO_HW_IP_INFO: u32 = 0x02;
pub const AMDGPU_INFO_HW_IP_COUNT: u32 = 0x03;
pub const AMDGPU_INFO_TIMESTAMP: u32 = 0x05;
pub const AMDGPU_INFO_FW_VERSION_QUERY: u32 = 0x0e;
pub const AMDGPU_INFO_NUM_BYTES_MOVED: u32 = 0x0f;
pub const AMDGPU_INFO_VRAM_USAGE: u32 = 0x10;
pub const AMDGPU_INFO_GTT_USAGE: u32 = 0x11;
pub const AMDGPU_INFO_GDS_CONFIG: u32 = 0x13;
pub const AMDGPU_INFO_VRAM_GTT: u32 = 0x14;
pub const AMDGPU_INFO_READ_MMR_REG: u32 = 0x15;
pub const AMDGPU_INFO_DEV_INFO: u32 = 0x16;
pub const AMDGPU_INFO_VIS_VRAM_USAGE: u32 = 0x17;
pub const AMDGPU_INFO_NUM_EVICTIONS: u32 = 0x18;
pub const AMDGPU_INFO_MEMORY: u32 = 0x19;
pub const AMDGPU_INFO_SENSOR: u32 = 0x1d;
pub const AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS: u32 = 0x1e;
pub const AMDGPU_INFO_VRAM_LOST_COUNTER: u32 = 0x1f;
pub const AMDGPU_INFO_VIDEO_CAPS: u32 = 0x21;
pub const AMDGPU_INFO_MAX_IBS: u32 = 0x22;
pub const AMDGPU_INFO_GPUVM_FAULT: u32 = 0x23;
pub const AMDGPU_INFO_UQ_FW_AREAS: u32 = 0x24;

/// `AMDGPU_CHUNK_ID_*` values admitted in flattened `AMDGPU_CS` submissions.
pub const AMDGPU_CHUNK_ID_IB: u32 = 0x01;
pub const AMDGPU_CHUNK_ID_FENCE: u32 = 0x02;
pub const AMDGPU_CHUNK_ID_DEPENDENCIES: u32 = 0x03;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_IN: u32 = 0x04;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_OUT: u32 = 0x05;
pub const AMDGPU_CHUNK_ID_BO_HANDLES: u32 = 0x06;
pub const AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES: u32 = 0x07;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT: u32 = 0x08;
pub const AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL: u32 = 0x09;
pub const AMDGPU_CHUNK_ID_CP_GFX_SHADOW: u32 = 0x0a;

/// `AMDGPU_BO_LIST_OP_*`, `AMDGPU_GEM_OP_*`, `AMDGPU_VA_OP_*`, `AMDGPU_FENCE_TO_HANDLE_*`.
pub const AMDGPU_BO_LIST_OP_CREATE: u32 = 0;
pub const AMDGPU_BO_LIST_OP_DESTROY: u32 = 1;
pub const AMDGPU_BO_LIST_OP_UPDATE: u32 = 2;
pub const AMDGPU_GEM_OP_GET_GEM_CREATE_INFO: u32 = 0;
pub const AMDGPU_GEM_OP_SET_PLACEMENT: u32 = 1;
pub const AMDGPU_VA_OP_CLEAR: u32 = 3;
pub const AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ: u32 = 0;

/// Bounded pointer-free wire trailer limits for native AMDGPU & syncobj ioctls.
pub const DVM_GPU_POOL_MAX_SYNCOBJ_WAIT_HANDLES: usize = 12;
pub const DVM_GPU_POOL_MAX_SYNCOBJ_ARRAY_HANDLES: usize = 16;
pub const DVM_GPU_POOL_MAX_INLINE_INFO_BYTES: usize = 96;
pub const DVM_GPU_POOL_MAX_INFO_BYTES: usize = 4096;
pub const DVM_GPU_POOL_MAX_MMR_COUNT: u32 = 32;
pub const DVM_GPU_POOL_MAX_CS_CHUNKS: usize = 32;
pub const DVM_GPU_POOL_MAX_CS_BYTES: usize = 256 * 1024;
pub const DVM_GPU_POOL_MAX_BO_LIST_ENTRIES: usize = 4096;
pub const DVM_GPU_POOL_MAX_WAIT_FENCES: usize = 64;

/// Pool-simulator ioctls (test images only, `DVM_GPU_RPC_FLAG_POOL_SIM`).
/// All words little-endian. They are replayed on the simulator's render fd and
/// may be called by the RustOS probe through `DRM_IOCTL`.
///
/// * `FILL` (24 bytes): `handle:u32, pattern:u32, offset:u64, bytes:u64`.
///   Writes `pattern` (repeated as little-endian `u32`) through the DVM's own
///   kernel mapping of the buffer.
/// * `VERIFY` (32 bytes): `handle:u32, pattern:u32, offset:u64, bytes:u64,
///   mismatches:u64`. Counts differing `u32` words (output).
/// * `INFO` (32 bytes): `handle:u32, pad:u32, pages:u64, pages_in_pool:u64,
///   node_fallbacks:u64`. `pages_in_pool` counts pages whose PFN lies inside
///   the pool; `node_fallbacks` is the simulator's running count of pages it
///   had to take from another NUMA node.
/// * `RESTART_WORKER` (8 bytes): `reason:u64`. The worker re-executes itself
///   so the provider generation increases while the DVM kernel, the share
///   module and every pin stay alive.
/// * `POISON_FREED` (8 bytes): `pattern:u64` (low 32 bits). Selects the pattern
///   the simulator writes into pages when it frees an object (default
///   `0xdeadbeef`), so a stale mapping can be told apart from valid data.
/// * `FAULT_INJECT` (8 bytes): `mode:u64`. The worker corrupts the extent list
///   of the **next** `BO_SHARE` reply (one-shot): 1 = first extent moved past
///   the window end, 2 = last extent dropped (short sum), 3 = first page
///   reported twice (the sum is restored by trimming the tail), 4 = pfn of the
///   first extent shifted by half a page is impossible so the page count is
///   inflated by one (sum mismatch), 0 = disarm. Used to prove that RustOS
///   refuses a forged report without creating a mapping.
pub const DVM_GPU_POOL_SIM_FAULT_OUT_OF_WINDOW: u64 = 1;
pub const DVM_GPU_POOL_SIM_FAULT_SHORT_SUM: u64 = 2;
pub const DVM_GPU_POOL_SIM_FAULT_DUPLICATE_PAGE: u64 = 3;
pub const DVM_GPU_POOL_SIM_FAULT_INFLATED_COUNT: u64 = 4;
pub const DVM_GPU_POOL_SIM_IOCTL_FILL: u32 = drm_command_iowr(0x30, 24);
pub const DVM_GPU_POOL_SIM_IOCTL_VERIFY: u32 = drm_command_iowr(0x31, 32);
pub const DVM_GPU_POOL_SIM_IOCTL_INFO: u32 = drm_command_iowr(0x32, 32);
pub const DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER: u32 = drm_command_iowr(0x33, 8);
pub const DVM_GPU_POOL_SIM_IOCTL_POISON_FREED: u32 = drm_command_iowr(0x34, 8);
pub const DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT: u32 = drm_command_iowr(0x35, 8);
/// Test images only: `CACHE_INFO` (16 bytes): `handle:u32, cache:u32, flags:u64`.
/// Reports the cache attribute (`WB`/`WC`) and flags stored for the BO.
pub const DVM_GPU_POOL_SIM_IOCTL_CACHE_INFO: u32 = drm_command_iowr(0x36, 16);

/// Pool geometry published by the DVM. `gpa` is the window's physical address
/// as RustOS sees it (extent PFNs are expressed in this address space);
/// `dvm_gpa` is where the DVM's own kernel sees the same bytes. The two differ
/// because each VMM places the shared file independently, and the DVM
/// translates every page it reports. Ring0 verifies `gpa` against the
/// virtio-pmem function and refuses any overlap with allocatable RAM before
/// trusting the descriptor; `dvm_gpa` and `node` are diagnostic to RustOS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DvmGpuPoolDescriptor {
    pub gpa: u64,
    pub bytes: u64,
    pub dvm_gpa: u64,
    /// DVM NUMA node whose memory backs the pool.
    pub node: u32,
}

impl DvmGpuPoolDescriptor {
    pub const ENCODED_BYTES: usize = 32;

    pub const fn is_unpublished(&self) -> bool {
        self.gpa == 0 && self.bytes == 0 && self.dvm_gpa == 0 && self.node == 0
    }

    pub fn is_valid(&self) -> bool {
        self.gpa % DVM_GPU_POOL_PAGE_BYTES == 0
            && self.dvm_gpa % DVM_GPU_POOL_PAGE_BYTES == 0
            && self.bytes % DVM_GPU_POOL_PAGE_BYTES == 0
            && (DVM_GPU_POOL_MIN_BYTES..=DVM_GPU_POOL_MAX_BYTES).contains(&self.bytes)
            && self.gpa != 0
            && self.dvm_gpa != 0
            && self.gpa.checked_add(self.bytes).is_some()
            && self.dvm_gpa.checked_add(self.bytes).is_some()
    }

    pub fn window(&self) -> Option<GpuPoolWindow> {
        self.is_valid().then_some(GpuPoolWindow { base: self.gpa, bytes: self.bytes })
    }

    pub fn encode(&self) -> [u8; Self::ENCODED_BYTES] {
        let mut bytes = [0u8; Self::ENCODED_BYTES];
        bytes[0..8].copy_from_slice(&self.gpa.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.bytes.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.dvm_gpa.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.node.to_le_bytes());
        bytes
    }

    /// Canonical decode: reserved bytes zero and the descriptor valid.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_BYTES || bytes[28..32] != [0; 4] {
            return None;
        }
        let descriptor = Self {
            gpa: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            bytes: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            dvm_gpa: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            node: u32::from_le_bytes(bytes[24..28].try_into().ok()?),
        };
        descriptor.is_valid().then_some(descriptor)
    }
}

/// The RustOS-visible physical range of the pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuPoolWindow {
    pub base: u64,
    pub bytes: u64,
}

impl GpuPoolWindow {
    pub const fn pages(&self) -> u64 {
        self.bytes / DVM_GPU_POOL_PAGE_BYTES
    }

    /// Index of a pool page for `pfn`, or `None` outside the window.
    pub fn page_index(&self, pfn: u64) -> Option<u64> {
        let phys = pfn.checked_mul(DVM_GPU_POOL_PAGE_BYTES)?;
        let offset = phys.checked_sub(self.base)?;
        (offset < self.bytes).then_some(offset / DVM_GPU_POOL_PAGE_BYTES)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GpuPoolExtent {
    pub pfn: u64,
    pub pages: u64,
}

impl GpuPoolExtent {
    pub fn encode(&self) -> [u8; DVM_GPU_POOL_EXTENT_BYTES] {
        let mut bytes = [0u8; DVM_GPU_POOL_EXTENT_BYTES];
        bytes[0..8].copy_from_slice(&self.pfn.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.pages.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DVM_GPU_POOL_EXTENT_BYTES {
            return None;
        }
        Some(Self {
            pfn: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            pages: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuPoolExtentError {
    /// Not a whole number of 16-byte records, or no record at all.
    Length,
    TooManyExtents,
    /// A BO size that is zero, unaligned or above the limit.
    BufferSize,
    ZeroPages,
    OutOfWindow,
    Overflow,
    /// The extents do not add up to exactly the buffer size.
    SizeMismatch,
}

/// Structural validation of a DVM-reported extent list. This is stateless: it
/// cannot see other leases, so the caller must additionally claim each page
/// exclusively (a page can belong to one live lease only). Returns the page
/// count.
pub fn validate_extent_bytes(
    window: GpuPoolWindow,
    bo_bytes: u64,
    extent_bytes: &[u8],
) -> Result<u64, GpuPoolExtentError> {
    if bo_bytes == 0 || bo_bytes % DVM_GPU_POOL_PAGE_BYTES != 0 || bo_bytes > DVM_GPU_POOL_MAX_BO_BYTES {
        return Err(GpuPoolExtentError::BufferSize);
    }
    if extent_bytes.is_empty() || extent_bytes.len() % DVM_GPU_POOL_EXTENT_BYTES != 0 {
        return Err(GpuPoolExtentError::Length);
    }
    if extent_bytes.len() / DVM_GPU_POOL_EXTENT_BYTES > DVM_GPU_POOL_MAX_EXTENTS {
        return Err(GpuPoolExtentError::TooManyExtents);
    }
    let mut total_pages = 0u64;
    for record in extent_bytes.chunks_exact(DVM_GPU_POOL_EXTENT_BYTES) {
        let extent = GpuPoolExtent::decode(record).ok_or(GpuPoolExtentError::Length)?;
        if extent.pages == 0 {
            return Err(GpuPoolExtentError::ZeroPages);
        }
        let first = window.page_index(extent.pfn).ok_or(GpuPoolExtentError::OutOfWindow)?;
        let last = first.checked_add(extent.pages - 1).ok_or(GpuPoolExtentError::Overflow)?;
        if last >= window.pages() {
            return Err(GpuPoolExtentError::OutOfWindow);
        }
        total_pages = total_pages.checked_add(extent.pages).ok_or(GpuPoolExtentError::Overflow)?;
    }
    if total_pages.checked_mul(DVM_GPU_POOL_PAGE_BYTES) != Some(bo_bytes) {
        return Err(GpuPoolExtentError::SizeMismatch);
    }
    Ok(total_pages)
}

/// Reply words of a successful `BO_SHARE`: `results[0]` share id,
/// `results[1]` cache attribute, `results[2]` extent count, `results[3]`
/// buffer bytes; the extent list is the response payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DvmGpuPoolShareReply {
    pub share_id: u64,
    pub cache: u64,
    pub extent_count: u64,
    pub bytes: u64,
}

impl DvmGpuPoolShareReply {
    pub fn from_results(
        results: &[u64; 12],
        expected_bytes: u64,
        payload_bytes: usize,
    ) -> Option<Self> {
        let reply = Self {
            share_id: results[0],
            cache: results[1],
            extent_count: results[2],
            bytes: results[3],
        };
        let cache_known = matches!(reply.cache, DVM_GPU_POOL_CACHE_WB | DVM_GPU_POOL_CACHE_WC);
        let list_ok = reply
            .extent_count
            .checked_mul(DVM_GPU_POOL_EXTENT_BYTES as u64)
            .is_some_and(|bytes| bytes == payload_bytes as u64);
        (reply.share_id != 0
            && cache_known
            && reply.extent_count != 0
            && reply.extent_count <= DVM_GPU_POOL_MAX_EXTENTS as u64
            && list_ok
            && reply.bytes == expected_bytes
            && results[4..].iter().all(|word| *word == 0))
        .then_some(reply)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    const BASE: u64 = 0x2_0000_0000;
    const WINDOW: GpuPoolWindow = GpuPoolWindow { base: BASE, bytes: 16 * 1024 * 1024 };

    fn pfn(page: u64) -> u64 {
        BASE / DVM_GPU_POOL_PAGE_BYTES + page
    }

    fn list(extents: &[(u64, u64)]) -> std::vec::Vec<u8> {
        extents
            .iter()
            .flat_map(|(first, pages)| GpuPoolExtent { pfn: pfn(*first), pages: *pages }.encode())
            .collect()
    }

    #[test]
    fn ioctl_request_codes_are_pinned() {
        assert_eq!(DRM_IOCTL_VERSION_QUERY, 0xc040_6400);
        assert_eq!(DRM_IOCTL_GET_CLIENT, 0xc028_6405);
        assert_eq!(DRM_IOCTL_GET_CAP, 0xc010_640c);
        assert_eq!(DRM_IOCTL_PRIME_HANDLE_TO_FD, 0xc00c_642d);
        assert_eq!(DRM_IOCTL_PRIME_FD_TO_HANDLE, 0xc00c_642e);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_CREATE, 0xc020_6440);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_MMAP, 0xc008_6441);
        assert_eq!(DRM_IOCTL_AMDGPU_CTX, 0xc010_6442);
        assert_eq!(DRM_IOCTL_AMDGPU_BO_LIST, 0xc018_6443);
        assert_eq!(DRM_IOCTL_AMDGPU_CS, 0xc018_6444);
        assert_eq!(DRM_IOCTL_AMDGPU_INFO, 0x4020_6445);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_METADATA, 0xc120_6446);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_WAIT_IDLE, 0xc010_6447);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_VA, 0x4040_6448);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_VA_IOWR, 0xc040_6448);
        assert_eq!(DRM_IOCTL_AMDGPU_WAIT_CS, 0xc020_6449);
        assert_eq!(AMDGPU_INFO_ACCEL_WORKING, 0x00);
        assert_eq!(AMDGPU_INFO_HW_IP_INFO, 0x02);
        assert_eq!(AMDGPU_INFO_HW_IP_COUNT, 0x03);
        assert_eq!(AMDGPU_INFO_TIMESTAMP, 0x05);
        assert_eq!(DRM_IOCTL_AMDGPU_GEM_OP, 0xc010_6450);
        assert_eq!(DRM_IOCTL_AMDGPU_WAIT_FENCES, 0xc018_6452);
        assert_eq!(DRM_IOCTL_AMDGPU_VM, 0xc008_6453);
        assert_eq!(DRM_IOCTL_AMDGPU_FENCE_TO_HANDLE, 0xc020_6454);
        assert_eq!(DRM_IOCTL_SYNCOBJ_CREATE, 0xc008_64bf);
        assert_eq!(DRM_IOCTL_SYNCOBJ_DESTROY, 0xc008_64c0);
        assert_eq!(DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD, 0xc018_64c1);
        assert_eq!(DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE, 0xc018_64c2);
        assert_eq!(DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD_V1, 0xc010_64c1);
        assert_eq!(DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE_V1, 0xc010_64c2);
        assert_eq!(DRM_IOCTL_SYNCOBJ_WAIT, 0xc028_64c3);
        assert_eq!(DRM_IOCTL_SYNCOBJ_RESET, 0xc010_64c4);
        assert_eq!(DRM_IOCTL_SYNCOBJ_SIGNAL, 0xc010_64c5);
        assert_eq!(DRM_IOCTL_SYNCOBJ_TRANSFER, 0xc020_64cc);
        assert_eq!(DRM_IOCTL_GEM_CLOSE, 0x4008_6409);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_FILL, 0xc018_6470);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_VERIFY, 0xc020_6471);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_INFO, 0xc020_6472);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_RESTART_WORKER, 0xc008_6473);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_POISON_FREED, 0xc008_6474);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_FAULT_INJECT, 0xc008_6475);
        assert_eq!(DVM_GPU_POOL_SIM_IOCTL_CACHE_INFO, 0xc010_6476);
    }

    #[test]
    fn descriptor_round_trips_and_rejects_bad_geometry() {
        let good = DvmGpuPoolDescriptor { gpa: BASE, bytes: 256 << 20, dvm_gpa: 0x1_8000_0000, node: 1 };
        assert_eq!(DvmGpuPoolDescriptor::decode(&good.encode()), Some(good));
        for bad in [
            DvmGpuPoolDescriptor { gpa: BASE + 1, ..good },
            DvmGpuPoolDescriptor { bytes: good.bytes + 1, ..good },
            DvmGpuPoolDescriptor { bytes: 0, ..good },
            DvmGpuPoolDescriptor { bytes: DVM_GPU_POOL_MIN_BYTES - 4096, ..good },
            DvmGpuPoolDescriptor { bytes: DVM_GPU_POOL_MAX_BYTES + 4096, ..good },
            DvmGpuPoolDescriptor { gpa: 0, ..good },
            DvmGpuPoolDescriptor { dvm_gpa: 0, ..good },
            DvmGpuPoolDescriptor { dvm_gpa: good.dvm_gpa + 1, ..good },
            DvmGpuPoolDescriptor { gpa: u64::MAX & !4095, ..good },
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
            assert_eq!(DvmGpuPoolDescriptor::decode(&bad.encode()), None);
        }
        let mut reserved = good.encode();
        reserved[28] = 1;
        assert_eq!(DvmGpuPoolDescriptor::decode(&reserved), None);
        assert!(DvmGpuPoolDescriptor::default().is_unpublished());
    }

    #[test]
    fn accepts_scattered_extents_in_buffer_order() {
        // Buffer order is not address order: page 9 may precede page 2.
        let bytes = list(&[(9, 2), (2, 1), (100, 1)]);
        assert_eq!(validate_extent_bytes(WINDOW, 4 * 4096, &bytes), Ok(4));
    }

    #[test]
    fn rejects_malformed_lists() {
        assert_eq!(validate_extent_bytes(WINDOW, 4096, &[]), Err(GpuPoolExtentError::Length));
        assert_eq!(validate_extent_bytes(WINDOW, 4096, &[0; 15]), Err(GpuPoolExtentError::Length));
        assert_eq!(
            validate_extent_bytes(WINDOW, 4096, &list(&[(0, 0), (1, 1)])),
            Err(GpuPoolExtentError::ZeroPages)
        );
        for size in [0, 4095, DVM_GPU_POOL_MAX_BO_BYTES + 4096] {
            assert_eq!(
                validate_extent_bytes(WINDOW, size, &list(&[(0, 1)])),
                Err(GpuPoolExtentError::BufferSize)
            );
        }
        let too_many = std::vec![0u8; (DVM_GPU_POOL_MAX_EXTENTS + 1) * DVM_GPU_POOL_EXTENT_BYTES];
        assert_eq!(
            validate_extent_bytes(WINDOW, 4096, &too_many),
            Err(GpuPoolExtentError::TooManyExtents)
        );
    }

    #[test]
    fn rejects_pages_outside_the_window() {
        let last = WINDOW.pages();
        for extents in [
            std::vec![(last, 1)],
            std::vec![(last - 1, 2)],
            std::vec![(0, 1), (last + 5, 1)],
        ] {
            assert_eq!(
                validate_extent_bytes(WINDOW, 2 * 4096, &list(&extents)),
                Err(GpuPoolExtentError::OutOfWindow),
                "{extents:?}"
            );
        }
        // One page below the window base.
        let below = GpuPoolExtent { pfn: pfn(0) - 1, pages: 1 }.encode();
        assert_eq!(validate_extent_bytes(WINDOW, 4096, &below), Err(GpuPoolExtentError::OutOfWindow));
        // pfn * 4096 overflows.
        let huge = GpuPoolExtent { pfn: u64::MAX, pages: 1 }.encode();
        assert_eq!(validate_extent_bytes(WINDOW, 4096, &huge), Err(GpuPoolExtentError::OutOfWindow));
        // pages overflows the running index.
        let wrap = GpuPoolExtent { pfn: pfn(2), pages: u64::MAX }.encode();
        assert_eq!(validate_extent_bytes(WINDOW, 4096, &wrap), Err(GpuPoolExtentError::Overflow));
    }

    #[test]
    fn requires_exact_size() {
        assert_eq!(
            validate_extent_bytes(WINDOW, 3 * 4096, &list(&[(0, 2)])),
            Err(GpuPoolExtentError::SizeMismatch)
        );
        assert_eq!(
            validate_extent_bytes(WINDOW, 4096, &list(&[(0, 2)])),
            Err(GpuPoolExtentError::SizeMismatch)
        );
    }

    #[test]
    fn share_reply_must_agree_with_the_payload() {
        let mut results = [0u64; 12];
        results[0] = 7;
        results[1] = DVM_GPU_POOL_CACHE_WB;
        results[2] = 2;
        results[3] = 8192;
        assert!(DvmGpuPoolShareReply::from_results(&results, 8192, 32).is_some());
        assert!(DvmGpuPoolShareReply::from_results(&results, 8192, 16).is_none());
        assert!(DvmGpuPoolShareReply::from_results(&results, 4096, 32).is_none());
        for (index, value) in [(0, 0), (1, 9), (2, 0), (2, DVM_GPU_POOL_MAX_EXTENTS as u64 + 1), (5, 1)] {
            let mut bad = results;
            bad[index] = value;
            assert!(DvmGpuPoolShareReply::from_results(&bad, 8192, 32).is_none(), "{index}");
        }
    }

    fn request(op: u16, slot: u32, payload: u32, response: u32, args: [u64; 12]) -> crate::DvmGpuRpcRequest {
        crate::DvmGpuRpcRequest { op, flags: 0, context: 3, ticket: 9, slot, payload_bytes: payload, response_capacity: response, args }
    }

    fn words(first: &[u64]) -> [u64; 12] {
        let mut args = [0u64; 12];
        args[..first.len()].copy_from_slice(first);
        args
    }

    #[test]
    fn pool_operations_validate_their_arguments() {
        use crate::*;
        let none = DVM_GPU_RPC_NO_SLOT;
        assert!(request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 4096, words(&[5, 8192])).is_valid());
        for bad in [
            request(DVM_GPU_RPC_OP_BO_SHARE, none, 0, 0, words(&[5, 8192])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 4096, words(&[0, 8192])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 4096, words(&[5, 100])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 4096, words(&[5, DVM_GPU_POOL_MAX_BO_BYTES + 4096])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 20, words(&[5, 8192])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 16, 4096, words(&[5, 8192])),
            request(DVM_GPU_RPC_OP_BO_SHARE, 0, 0, 4096, words(&[5, 8192, 1])),
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
        }
        assert!(request(DVM_GPU_RPC_OP_BO_UNSHARE, none, 0, 0, words(&[4, 2])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_BO_UNSHARE, none, 0, 0, words(&[4, 0])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_BO_UNSHARE, 0, 0, 0, words(&[4, 2])).is_valid());
        assert!(request(DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION, none, 0, 0, words(&[3])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION, none, 0, 0, words(&[0])).is_valid());
        assert!(request(DVM_GPU_RPC_OP_DRM_IOCTL, 0, 32, 32, words(&[0xc020_6440])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_DRM_IOCTL, none, 32, 0, words(&[0xc020_6440])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_DRM_IOCTL, 0, 0, 0, words(&[0])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_DRM_IOCTL, 0, 0, 0, words(&[1 << 33])).is_valid());
        assert!(!request(DVM_GPU_RPC_OP_DRM_IOCTL, 0, 0, 0, words(&[0xc020_6440, 1])).is_valid());
        // Every new request survives an encode/decode round trip.
        let ok = request(DVM_GPU_RPC_OP_BO_SHARE, 2, 0, 4096, words(&[5, 8192]));
        assert_eq!(DvmGpuRpcRequest::decode(&ok.encode().unwrap()), Some(ok));
        let completion = DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION, flags: 0, context: 1, ticket: 1,
            status: 0, payload_bytes: 0, results: [0; 12],
        };
        assert!(completion.is_valid());
        assert!(DVM_GPU_RPC_KNOWN_FLAGS & DVM_GPU_RPC_FLAG_POOL_READY != 0);
    }
}
