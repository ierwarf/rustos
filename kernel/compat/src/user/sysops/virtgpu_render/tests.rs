//! Unit tests for `virtgpu_render` UAPI sizes, transfer extents, chunk order,
//! provider discovery retries, map-offset monotonicity, and policy-grant caps.
//!
//! - **Owner:** Test-only module verifying `uapi`, `state`, `rpc`, and
//!   `shadow_exec` invariants.
//! - **Boundary:** Host-runnable pure logic tests without DVM channel I/O.
//! - **Lifecycle:** Stateless per-test `RenderFile` fixtures.
//! - **Concurrency:** No shared global mutable state.
//! - **Failure:** Panics only on test assertion failure.
//! - **Forbidden:** Compiled only under `#[cfg(test)]`; never linked into prod.
//! - **Evidence:** Directly asserts Linux UAPI ioctl encodings and core
//!   virtgpu-render safety bounds.

use alloc::vec::Vec;
use core::mem::size_of;
use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::GpuRpcError;

use super::shadow_exec::shadow_transfer_index;
use super::state::{BufferObject, RenderFile};
use super::uapi::{
    DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_VIRTGPU_CONTEXT_INIT,
    DRM_IOCTL_VIRTGPU_EXECBUFFER, DRM_IOCTL_VIRTGPU_GETPARAM, DRM_IOCTL_VIRTGPU_MAP,
    DrmPrimeHandle, EAGAIN, ENODEV, NANOS_PER_SECOND, PAGE, PIPE_BUFFER, VirtgpuBox,
    VirtgpuExecbuffer, VirtgpuResourceCreate, VirtgpuTransfer, transfer_extent, virgl_format_bytes,
};
use super::super::device::DeviceSysopError;
use super::super::render_node::RenderPolicyGrant;

#[test]
fn explicit_transfer_keeps_the_ioctl_chunk_last_on_upload_and_first_on_download() {
    let order = |chunks, to_host| {
        (0..chunks)
            .map(|step| shadow_transfer_index(step, chunks, to_host))
            .collect::<Vec<_>>()
    };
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
        assert!(matches!(
            file.submission_failed(GpuRpcError::Unavailable),
            DeviceSysopError::Errno(ENODEV)
        ));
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
        backing: None,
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
    assert_eq!(
        transfer_extent(&object, &transfer(0, 0, 64, 32, 0)).unwrap(),
        64 * 32 * 4
    );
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
        backing: None,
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
        backing: None,
    };
    let mut request = transfer(100, 0, 256, 1, 512);
    request.box_.y = 0;
    assert_eq!(transfer_extent(&object, &request).unwrap(), 256);
    assert_eq!(
        transfer_extent(&object, &transfer(0, 0, 1 << 20, 1, 512)).unwrap(),
        8192 - 512
    );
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
    assert!(matches!(
        inner.admit_submit(200),
        Err(DeviceSysopError::Errno(EAGAIN))
    ));
    assert!(inner.admit_submit(NANOS_PER_SECOND).is_ok());
}
