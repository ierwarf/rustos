//! Linux DRM / virtio-gpu UAPI constants, `#[repr(C)]` ioctl structs, errno
//! mappers, `VERSION`/`GET_CAP` handlers, and transfer-extent geometry helpers.
//!
//! - **Owner:** `virtgpu_render` defines the exact Linux UAPI wire contract
//!   shared with Mesa's virgl winsys.
//! - **Boundary:** Copies `DrmVersion` and `DrmGetCap` via checked `device`
//!   helpers and truncates driver strings to caller buffer lengths.
//! - **Lifecycle:** Stateless pure constants, value types, and helper functions.
//! - **Concurrency:** Lock-free; `ioctl_get_cap` reads `gpu_rpc::ready()`.
//! - **Failure:** Maps `MemfdError`, `GpuRpcError`, and `AddressSpaceError` to
//!   exact Linux errnos; refuses unknown/compressed formats and zero/overflowing
//!   transfer boxes with `EINVAL`.
//! - **Forbidden:** Never guess element sizes for compressed or planar formats;
//!   never advertise KMS, dumb-buffer, or syncobj capabilities on a render node.
//! - **Evidence:** Ioctl numbers, struct sizes, format sizes, and transfer
//!   bounds are unit-tested in `virtgpu_render/tests.rs`.

use kernel_io_manager::api::gpu_rpc::{self, GpuRpcError};
use rustos_user_abi::ioctl::{iow, iowr};

use super::state::BufferObject;
use super::super::device::{DeviceSysopError, read_current_struct, write_current_struct};
use super::super::usermem;
use crate::multitask::MemfdError;

pub(super) fn now_ns() -> u64 {
    crate::arch::rtc::monotonic_nanos()
}

pub(super) const ESRCH: i64 = 3;
pub(super) const E2BIG: i64 = 7;
pub(super) const EAGAIN: i64 = 11;
pub(super) const ENOBUFS: i64 = 105;
pub(super) const ENOMEM: i64 = 12;
pub(super) const EBUSY: i64 = 16;
pub(super) const EEXIST: i64 = 17;
pub(super) const ENODEV: i64 = 19;
pub(super) const EINVAL: i64 = 22;
pub(super) const ENOTTY: i64 = 25;
pub(super) const EIO: i64 = 5;
pub(super) const ETIMEDOUT: i64 = 110;
pub(super) const ESTALE: i64 = 116;
pub(super) const EMFILE: i64 = 24;

pub(super) const PAGE: u64 = 4096;
/// The fence wait mirrors the channel's own bound on one call.
pub(super) const FENCE_TIMEOUT_NANOS: u64 = 30_000_000_000;
pub(super) const NANOS_PER_SECOND: u64 = 1_000_000_000;
pub(super) const MAX_CONTEXT_PARAMS: u32 = 64;

const DRM_BASE: u8 = b'd';
const DRM_COMMAND_BASE: u8 = 0x40;
const DRM_CAP_PRIME: u64 = 0x05;
const DRM_PRIME_CAP_IMPORT: u64 = 0x01;
const DRM_PRIME_CAP_EXPORT: u64 = 0x02;
pub(super) const DRM_IOCTL_VERSION: u64 = iowr::<DrmVersion>(DRM_BASE, 0x00);
pub(super) const DRM_IOCTL_GET_CAP: u64 = iowr::<DrmGetCap>(DRM_BASE, 0x0c);
pub(super) const DRM_IOCTL_GEM_CLOSE: u64 = iow::<DrmGemClose>(DRM_BASE, 0x09);
pub(super) const DRM_IOCTL_PRIME_HANDLE_TO_FD: u64 = iowr::<DrmPrimeHandle>(DRM_BASE, 0x2d);
pub(super) const DRM_IOCTL_PRIME_FD_TO_HANDLE: u64 = iowr::<DrmPrimeHandle>(DRM_BASE, 0x2e);
pub(super) const DRM_IOCTL_VIRTGPU_MAP: u64 = iowr::<VirtgpuMap>(DRM_BASE, DRM_COMMAND_BASE + 0x01);
pub(super) const DRM_IOCTL_VIRTGPU_EXECBUFFER: u64 =
    iowr::<VirtgpuExecbuffer>(DRM_BASE, DRM_COMMAND_BASE + 0x02);
pub(super) const DRM_IOCTL_VIRTGPU_GETPARAM: u64 =
    iowr::<VirtgpuGetparam>(DRM_BASE, DRM_COMMAND_BASE + 0x03);
pub(super) const DRM_IOCTL_VIRTGPU_RESOURCE_CREATE: u64 =
    iowr::<VirtgpuResourceCreate>(DRM_BASE, DRM_COMMAND_BASE + 0x04);
pub(super) const DRM_IOCTL_VIRTGPU_RESOURCE_INFO: u64 =
    iowr::<VirtgpuResourceInfo>(DRM_BASE, DRM_COMMAND_BASE + 0x05);
pub(super) const DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST: u64 =
    iowr::<VirtgpuTransfer>(DRM_BASE, DRM_COMMAND_BASE + 0x06);
pub(super) const DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST: u64 =
    iowr::<VirtgpuTransfer>(DRM_BASE, DRM_COMMAND_BASE + 0x07);
pub(super) const DRM_IOCTL_VIRTGPU_WAIT: u64 = iowr::<VirtgpuWait>(DRM_BASE, DRM_COMMAND_BASE + 0x08);
pub(super) const DRM_IOCTL_VIRTGPU_GET_CAPS: u64 =
    iowr::<VirtgpuGetCaps>(DRM_BASE, DRM_COMMAND_BASE + 0x09);
pub(super) const DRM_IOCTL_VIRTGPU_CONTEXT_INIT: u64 =
    iowr::<VirtgpuContextInit>(DRM_BASE, DRM_COMMAND_BASE + 0x0b);

pub(super) const VIRTGPU_EXECBUF_FENCE_FD_IN: u32 = 0x01;
pub(super) const VIRTGPU_EXECBUF_FENCE_FD_OUT: u32 = 0x02;
pub(super) const VIRTGPU_EXECBUF_RING_IDX: u32 = 0x04;
pub(super) const VIRTGPU_CONTEXT_PARAM_CAPSET_ID: u64 = 0x0001;
pub(super) const VIRTGPU_CONTEXT_PARAM_DEBUG_NAME: u64 = 0x0004;
pub(super) const VIRTGPU_WAIT_NOWAIT: u32 = 1;

/// virtio-gpu `PIPE_BUFFER` resource target.
pub(super) const PIPE_BUFFER: u32 = 0;

const DRIVER_NAME: &[u8] = b"virtio_gpu";
const DRIVER_DATE: &[u8] = b"0";
const DRIVER_DESC: &[u8] = b"virtio GPU";

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct DrmVersion {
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
pub(super) struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct DrmGemClose {
    pub(super) handle: u32,
    pub(super) pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct DrmPrimeHandle {
    pub(super) handle: u32,
    pub(super) flags: u32,
    pub(super) fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuMap {
    pub(super) offset: u64,
    pub(super) handle: u32,
    pub(super) pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuExecbuffer {
    pub(super) flags: u32,
    pub(super) size: u32,
    pub(super) command: u64,
    pub(super) bo_handles: u64,
    pub(super) num_bo_handles: u32,
    pub(super) fence_fd: i32,
    pub(super) ring_idx: u32,
    pub(super) syncobj_stride: u32,
    pub(super) num_in_syncobjs: u32,
    pub(super) num_out_syncobjs: u32,
    pub(super) in_syncobjs: u64,
    pub(super) out_syncobjs: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuGetparam {
    pub(super) param: u64,
    pub(super) value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuResourceCreate {
    pub(super) target: u32,
    pub(super) format: u32,
    pub(super) bind: u32,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) depth: u32,
    pub(super) array_size: u32,
    pub(super) last_level: u32,
    pub(super) nr_samples: u32,
    pub(super) flags: u32,
    pub(super) bo_handle: u32,
    pub(super) res_handle: u32,
    pub(super) size: u32,
    pub(super) stride: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuResourceInfo {
    pub(super) bo_handle: u32,
    pub(super) res_handle: u32,
    pub(super) size: u32,
    pub(super) blob_mem: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuBox {
    pub(super) x: u32,
    pub(super) y: u32,
    pub(super) z: u32,
    pub(super) w: u32,
    pub(super) h: u32,
    pub(super) d: u32,
}

/// `drm_virtgpu_3d_transfer_to_host` and `..._from_host` share one layout.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuTransfer {
    pub(super) bo_handle: u32,
    pub(super) box_: VirtgpuBox,
    pub(super) level: u32,
    pub(super) offset: u32,
    pub(super) stride: u32,
    pub(super) layer_stride: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuWait {
    pub(super) handle: u32,
    pub(super) flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuGetCaps {
    pub(super) cap_set_id: u32,
    pub(super) cap_set_ver: u32,
    pub(super) addr: u64,
    pub(super) size: u32,
    pub(super) pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuContextInit {
    pub(super) num_params: u32,
    pub(super) pad: u32,
    pub(super) ctx_set_params: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct VirtgpuContextParam {
    pub(super) param: u64,
    pub(super) value: u64,
}

pub(super) fn backing_errno(error: MemfdError) -> i64 {
    match error {
        MemfdError::NoMemory => ENOMEM,
        MemfdError::PermissionDenied => 13, // EACCES
        MemfdError::InvalidArgument => EINVAL,
        MemfdError::Busy => EAGAIN,
    }
}

pub(in crate::user::sysops) fn errno(value: i64) -> DeviceSysopError {
    DeviceSysopError::Errno(value)
}

pub(in crate::user::sysops) fn rpc_error(error: GpuRpcError) -> DeviceSysopError {
    errno(match error {
        GpuRpcError::Unavailable => ENODEV,
        GpuRpcError::Invalid => EINVAL,
        GpuRpcError::Timeout => ETIMEDOUT,
        GpuRpcError::Protocol => EIO,
        GpuRpcError::NoFenceCredit => EAGAIN,
    })
}

pub(super) fn user_error(_: crate::memory::paging::AddressSpaceError) -> DeviceSysopError {
    // A bad user pointer is the only way a user copy fails here.
    errno(14)
}

pub(super) fn round_up_page(value: u64) -> u64 {
    value.div_ceil(PAGE) * PAGE
}

pub(super) fn ioctl_version(arg: u64) -> Result<u64, DeviceSysopError> {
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

pub(super) fn ioctl_get_cap(arg: u64) -> Result<u64, DeviceSysopError> {
    let mut cap = read_current_struct::<DrmGetCap>(arg)?;
    cap.value = match cap.capability {
        DRM_CAP_PRIME if gpu_rpc::ready() => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        // KMS, dumb buffers, and syncobj emulation are not provided on a render node.
        _ => 0,
    };
    write_current_struct(arg, &cap)?;
    Ok(0)
}

/// Bytes of shadow memory a transfer touches, from `offset`.
///
/// For a non-blob resource the host derives the guest layout itself: rows are
/// the level's full width, layers the full level height. Whether the box origin
/// is applied inside that layout or to the offset is the host's choice, so the
/// range covers both readings: from `offset` through the box's far corner in
/// the full-level layout. Copying the larger range is harmless for to-host and
/// only re-reads host-owned staging bytes for from-host.
pub(super) fn transfer_extent(
    object: &BufferObject,
    transfer: &VirtgpuTransfer,
) -> Result<u64, DeviceSysopError> {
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
pub(super) fn virgl_format_bytes(format: u32) -> Option<u32> {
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
