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

/// Rejects malformed `RESOURCE_CREATE` geometry before spending a DVM RPC or
/// triggering asynchronous `virtio_gpu` host errors (`INVALID_RESOURCE_ID` /
/// `OUT_OF_MEMORY`) in the driver domain kernel log.
pub(super) fn validate_resource_create(c: &VirtgpuResourceCreate) -> Result<(), DeviceSysopError> {
    const VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP: u32 = 1;
    const MAX_TEXELS: u64 = 16_384 * 16_384;
    const MAX_TEXTURE_3D_DIM: u32 = 2_048;
    // Matches `virgl_hw.h` and `virglrenderer` `check_resource_valid()` /
    // `vrend_resource_alloc_buffer()`.
    const VIRGL_BIND_DEPTH_STENCIL: u32 = 1 << 0;
    const VIRGL_BIND_RENDER_TARGET: u32 = 1 << 1;
    const VIRGL_BIND_SAMPLER_VIEW: u32 = 1 << 3;
    const VIRGL_BIND_VERTEX_BUFFER: u32 = 1 << 4;
    const VIRGL_BIND_INDEX_BUFFER: u32 = 1 << 5;
    const VIRGL_BIND_CONSTANT_BUFFER: u32 = 1 << 6;
    const VIRGL_BIND_COMMAND_ARGS: u32 = 1 << 8;
    const VIRGL_BIND_STREAM_OUTPUT: u32 = 1 << 11;
    const VIRGL_BIND_SHADER_BUFFER: u32 = 1 << 14;
    const VIRGL_BIND_QUERY_BUFFER: u32 = 1 << 15;
    const VIRGL_BIND_CURSOR: u32 = 1 << 16;
    const VIRGL_BIND_CUSTOM: u32 = 1 << 17;
    const VIRGL_BIND_STAGING: u32 = 1 << 19;
    const VIRGL_BIND_SHARED: u32 = 1 << 20;
    const VIRGL_BIND_LINEAR: u32 = 1 << 22;
    const VIRGL_BIND_BUFFER_ONLY: u32 = VIRGL_BIND_VERTEX_BUFFER
        | VIRGL_BIND_INDEX_BUFFER
        | VIRGL_BIND_CONSTANT_BUFFER
        | VIRGL_BIND_COMMAND_ARGS
        | VIRGL_BIND_STREAM_OUTPUT
        | VIRGL_BIND_SHADER_BUFFER
        | VIRGL_BIND_QUERY_BUFFER
        | VIRGL_BIND_CUSTOM
        | VIRGL_BIND_STAGING;
    const VIRGL_BIND_TEXTURE_ANY: u32 = VIRGL_BIND_SAMPLER_VIEW
        | VIRGL_BIND_DEPTH_STENCIL
        | VIRGL_BIND_RENDER_TARGET
        | VIRGL_BIND_CURSOR
        | VIRGL_BIND_SHARED
        | VIRGL_BIND_LINEAR;
    let buffer_bind_ok = matches!(
        c.bind,
        0 | VIRGL_BIND_CUSTOM
            | VIRGL_BIND_STAGING
            | VIRGL_BIND_INDEX_BUFFER
            | VIRGL_BIND_STREAM_OUTPUT
            | VIRGL_BIND_VERTEX_BUFFER
            | VIRGL_BIND_CONSTANT_BUFFER
            | VIRGL_BIND_QUERY_BUFFER
            | VIRGL_BIND_COMMAND_ARGS
            | VIRGL_BIND_SHADER_BUFFER
    ) || (c.bind & VIRGL_BIND_SAMPLER_VIEW) != 0;
    let bind_ok = if c.target == PIPE_BUFFER {
        buffer_bind_ok
    } else {
        c.bind != 0
            && (c.bind & VIRGL_BIND_BUFFER_ONLY) == 0
            && (c.bind & VIRGL_BIND_TEXTURE_ANY) != 0
    };
    let y0_top_ok = (c.flags & VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP) == 0
        || matches!(c.target, 2 /* PIPE_TEXTURE_2D */ | 5 /* PIPE_TEXTURE_RECT */);

    // Matches `virgl_hw.h`: 24-bit packed RGB formats are not valid
    // renderable/sampled texture formats in virglrenderer and fail with
    // `Unknown format` / `0x1203` + cascading `0x1201`.
    let packed_rgb_texture = c.target != PIPE_BUFFER && matches!(c.format, 66 | 71 | 76 | 84 | 97);

    if c.bo_handle != 0
        || c.size == 0
        || c.target > 8
        || c.format == 0
        || c.format > 330
        || c.width == 0
        || c.height == 0
        || c.depth == 0
        || c.array_size == 0
        || (c.flags & !VIRTIO_GPU_RESOURCE_FLAG_Y_0_TOP) != 0
        || !y0_top_ok
        || !bind_ok
        || packed_rgb_texture
    {
        return Err(errno(EINVAL));
    }
    if c.nr_samples > 1 && (c.nr_samples > 16 || !c.nr_samples.is_power_of_two()) {
        return Err(errno(EINVAL));
    }
    let max_dim = c.width.max(c.height).max(c.depth);
    let max_level = 31 - max_dim.leading_zeros();
    if c.last_level > max_level {
        return Err(errno(EINVAL));
    }
    let geometry_ok = match c.target {
        0 /* PIPE_BUFFER */ => {
            c.height == 1 && c.depth == 1 && c.array_size == 1 && c.last_level == 0 && c.nr_samples <= 1
        }
        1 /* PIPE_TEXTURE_1D */ => {
            c.height == 1 && c.depth == 1 && c.array_size == 1 && c.nr_samples <= 1
        }
        2 /* PIPE_TEXTURE_2D */ => {
            c.depth == 1 && c.array_size == 1 && (c.nr_samples <= 1 || c.last_level == 0)
        }
        3 /* PIPE_TEXTURE_3D */ => {
            c.array_size == 1
                && c.nr_samples <= 1
                && c.width <= MAX_TEXTURE_3D_DIM
                && c.height <= MAX_TEXTURE_3D_DIM
                && c.depth <= MAX_TEXTURE_3D_DIM
        }
        4 /* PIPE_TEXTURE_CUBE */ => {
            c.depth == 1 && c.array_size == 6 && c.width == c.height && c.nr_samples <= 1
        }
        5 /* PIPE_TEXTURE_RECT */ => {
            c.depth == 1 && c.array_size == 1 && c.last_level == 0 && c.nr_samples <= 1
        }
        6 /* PIPE_TEXTURE_1D_ARRAY */ => {
            c.height == 1 && c.depth == 1 && c.nr_samples <= 1
        }
        7 /* PIPE_TEXTURE_2D_ARRAY */ => c.depth == 1 && (c.nr_samples <= 1 || c.last_level == 0),
        8 /* PIPE_TEXTURE_CUBE_ARRAY */ => {
            c.depth == 1 && c.array_size >= 6 && c.array_size % 6 == 0 && c.width == c.height && c.nr_samples <= 1
        }
        _ => false,
    };
    if !geometry_ok {
        return Err(errno(EINVAL));
    }
    let texels = u64::from(c.width)
        .checked_mul(u64::from(c.height))
        .and_then(|v| v.checked_mul(u64::from(c.depth)))
        .and_then(|v| v.checked_mul(u64::from(c.array_size)))
        .ok_or(errno(EINVAL))?;
    if texels > MAX_TEXELS {
        return Err(errno(EINVAL));
    }
    Ok(())
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_resource_create_rejects_buffer_binds_on_textures() {
        let base_2d = VirtgpuResourceCreate {
            target: 2,
            format: 1,
            bind: (1 << 1) | (1 << 3),
            width: 64,
            height: 64,
            depth: 1,
            array_size: 1,
            last_level: 0,
            nr_samples: 0,
            flags: 0,
            bo_handle: 0,
            res_handle: 0,
            size: 16_384,
            stride: 256,
        };
        assert!(validate_resource_create(&base_2d).is_ok());

        for bit in [4u32, 5, 6, 8, 11, 14, 15, 17, 19] {
            let mut bad = base_2d;
            bad.bind |= 1 << bit;
            assert!(
                matches!(validate_resource_create(&bad), Err(DeviceSysopError::Errno(code)) if code == EINVAL),
                "expected EINVAL for buffer bind bit {bit} on PIPE_TEXTURE_2D",
            );

            let mut ok_buf = base_2d;
            ok_buf.target = PIPE_BUFFER;
            ok_buf.height = 1;
            ok_buf.bind = 1 << bit;
            assert!(
                validate_resource_create(&ok_buf).is_ok(),
                "expected buffer bind bit {bit} to be allowed on PIPE_BUFFER",
            );
        }
        let mut zero_tex = base_2d;
        zero_tex.bind = 0;
        assert!(matches!(validate_resource_create(&zero_tex), Err(DeviceSysopError::Errno(code)) if code == EINVAL));
        let mut scanout_only_tex = base_2d;
        scanout_only_tex.bind = 1 << 18;
        assert!(matches!(validate_resource_create(&scanout_only_tex), Err(DeviceSysopError::Errno(code)) if code == EINVAL));
        let mut bad_buf = base_2d;
        bad_buf.target = PIPE_BUFFER;
        bad_buf.height = 1;
        bad_buf.bind = 1 << 1;
        assert!(matches!(validate_resource_create(&bad_buf), Err(DeviceSysopError::Errno(code)) if code == EINVAL));
        let mut bad_y0 = base_2d;
        bad_y0.target = 3;
        bad_y0.flags = 1;
        assert!(matches!(validate_resource_create(&bad_y0), Err(DeviceSysopError::Errno(code)) if code == EINVAL));
        let mut big_3d = base_2d;
        big_3d.target = 3;
        big_3d.width = 4096;
        big_3d.height = 1;
        assert!(matches!(validate_resource_create(&big_3d), Err(DeviceSysopError::Errno(code)) if code == EINVAL));
        for format in [66u32, 71, 76, 84, 97] {
            let mut bad = base_2d;
            bad.format = format;
            assert!(
                matches!(validate_resource_create(&bad), Err(DeviceSysopError::Errno(code)) if code == EINVAL),
                "expected EINVAL for packed 24-bit RGB format {format} on PIPE_TEXTURE_2D",
            );
        }
    }
}
