//! Shared Linux render-node admission and open-description dispatch.
//! Vfsd classifies the device; devmgrd grants the lease. The selected backend
//! owns its driver-specific UAPI and buffer objects, not the process fd table.
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_ps::api::MemfdMappingHold;
use crate::multitask::RemoteVfsHandle;
use crate::user::handles::{HandleEntry, KernelHandle, RemoteVfsHandleKind};
use crate::user::syscall::linux::{
    authorize_render_open_via_devmgrd, release_render_lease_via_devmgrd,
};
use rustos_user_abi::syscall::{DEVMGRD_DEVICE_RIGHT_IOCTL, VFS_DEVICE_ACCESS_DRM_RENDER};

use super::{amdgpu_render, device::DeviceSysopError, virtgpu_render};
use kernel_ps::api::pool_lease::PoolMappingHold;

const EACCES: i64 = 13;
const ENOMEM: i64 = 12;
const EINVAL: i64 = 22;
const ENODEV: i64 = 19;

/// Ring3-authorized limits and lease issued by devmgrd for one render open.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RenderPolicyGrant {
    pub(crate) lease_token: u64,
    pub(crate) devmgrd_epoch: u64,
    pub(crate) rights: u64,
    pub(crate) max_buffer_objects: usize,
    pub(crate) max_inflight: u32,
    pub(crate) max_submits_per_sec: u32,
    pub(crate) max_gpu_bytes: u64,
    pub(crate) max_visible_bytes: u64,
}

pub(crate) fn is_render_route(kind: RemoteVfsHandleKind, access: u16) -> bool {
    kind == RemoteVfsHandleKind::Device && access == VFS_DEVICE_ACCESS_DRM_RENDER
}

pub(crate) fn is_render_handle(remote: &RemoteVfsHandle) -> bool {
    is_render_route(remote.kind(), remote.device_access())
}

/// Backend dispatch point. The worker advertises exactly one: a virtio-gpu
/// render node (virgl replay) or the native node whose buffers live in the GPU
/// pool (`amdgpu_render`).
pub(crate) enum RenderNode {
    Virtio(virtgpu_render::RenderFile),
    Amdgpu(amdgpu_render::RenderFile),
}

/// The exact address-space incarnation a mapping is being installed into.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RenderMapTarget {
    pub(crate) pid: u64,
    pub(crate) process_generation: u32,
    pub(crate) mm_generation: u32,
}

/// What keeps a mapped buffer object alive.
pub(crate) enum RenderMappingHold {
    Shadow(MemfdMappingHold),
    Pool(PoolMappingHold),
}

/// Frames to map and the hold to record with the mapping.
pub(crate) struct RenderMapping {
    pub(crate) frames: Vec<u64>,
    pub(crate) write_combine: bool,
    pub(crate) hold: RenderMappingHold,
}

/// Attach a fresh admitted description before the fd is installed. If fd
/// installation later fails, dropping the description retires the whole lease.
pub(crate) fn admit(remote: &RemoteVfsHandle, flags: u64) -> Result<(), i64> {
    if !is_render_handle(remote) {
        return Err(ENODEV);
    }
    reap_closed();
    if amdgpu_render::backend_selected() {
        // Wait for window verification & WINDOW_QUIESCENT publication so a
        // concurrent first render open never hits transient BO_SHARE -EAGAIN.
        amdgpu_render::pump_wait();
    }
    let context = virtgpu_render::allocate_context_id().ok_or(ENOMEM)?;
    let grant = authorize_render_open_via_devmgrd(flags, context)?;
    if grant.rights & DEVMGRD_DEVICE_RIGHT_IOCTL == 0 {
        release_render_lease_via_devmgrd(grant.lease_token, grant.devmgrd_epoch, context, false);
        return Err(EACCES);
    }
    let node = if amdgpu_render::backend_selected() {
        RenderNode::Amdgpu(amdgpu_render::RenderFile::new_with_grant(context, grant))
    } else {
        RenderNode::Virtio(virtgpu_render::RenderFile::new_with_grant(context, grant))
    };
    if !remote.description().install_device_state(node) {
        reap_closed();
        return Err(EINVAL);
    }
    Ok(())
}

pub(crate) fn reap_closed() {
    virtgpu_render::reap_dead_contexts_bounded(1);
    amdgpu_render::pump();
}

/// Resolve once while the fd table is pinned. The returned Arc identifies
/// the original admitted open even if the fd number is reused during ioctl.
pub(crate) fn resolve(entry: &HandleEntry) -> Option<Result<Arc<RenderNode>, i64>> {
    let KernelHandle::RemoteVfs(remote) = entry.handle() else {
        return None;
    };
    if !is_render_handle(remote) {
        return None;
    }
    if !entry.rights().allows_read() && !entry.rights().allows_write() {
        return Some(Err(EACCES));
    }
    Some(
        remote
            .description()
            .device_state::<RenderNode>()
            .ok_or(EACCES),
    )
}

impl RenderNode {
    pub(crate) fn ioctl(
        &self,
        process_id: u64,
        request: u64,
        arg: u64,
    ) -> Result<u64, DeviceSysopError> {
        match self {
            Self::Virtio(file) => virtgpu_render::ioctl(file, process_id, request, arg),
            Self::Amdgpu(file) => amdgpu_render::ioctl(file, process_id, request, arg),
        }
    }

    /// Called with a pinned process mapping transaction. No backend may sleep.
    pub(crate) fn map_buffer(
        &self,
        target: RenderMapTarget,
        offset: u64,
        len: u64,
        writable: bool,
    ) -> Result<RenderMapping, i64> {
        match self {
            Self::Virtio(file) => virtgpu_render::map_buffer_object(file, target, offset, len, writable),
            Self::Amdgpu(file) => amdgpu_render::map_buffer_object(file, target, offset, len),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user::linux::{O_PATH, O_RDWR};
    use rustos_user_abi::syscall::VFS_DEVICE_ACCESS_DRM_COMPAT;

    fn remote(id: u64, route: u16) -> RemoteVfsHandle {
        RemoteVfsHandle::new_with_epoch(
            id,
            RemoteVfsHandleKind::Device,
            "/dev/dri/renderD128".into(),
            0,
            route,
            1,
        )
        .unwrap()
    }

    fn backend() -> RenderNode {
        // No provider context or lease to reap in a host-only fixture.
        RenderNode::Virtio(virtgpu_render::RenderFile::new_with_grant(
            0,
            RenderPolicyGrant {
                lease_token: 0,
                devmgrd_epoch: 0,
                rights: DEVMGRD_DEVICE_RIGHT_IOCTL,
                max_buffer_objects: 1,
                max_inflight: 1,
                max_submits_per_sec: 1,
                max_gpu_bytes: 4096,
                max_visible_bytes: 4096,
            },
        ))
    }

    #[test]
    fn render_route_needs_admission_and_is_not_kms() {
        let unadmitted = remote(1, VFS_DEVICE_ACCESS_DRM_RENDER);
        let entry = HandleEntry::new(KernelHandle::RemoteVfs(unadmitted.clone()), 0, O_RDWR);
        assert!(matches!(resolve(&entry), Some(Err(EACCES))));
        assert!(unadmitted.description().install_device_state(backend()));
        let path_only = HandleEntry::new(KernelHandle::RemoteVfs(unadmitted), 0, O_PATH);
        assert!(matches!(resolve(&path_only), Some(Err(EACCES))));
        let kms = HandleEntry::new(
            KernelHandle::RemoteVfs(remote(2, VFS_DEVICE_ACCESS_DRM_COMPAT)),
            0,
            O_RDWR,
        );
        assert!(resolve(&kms).is_none());
    }

    #[test]
    fn pinned_open_survives_replacement_and_rejects_a_second_admission() {
        let open = remote(3, VFS_DEVICE_ACCESS_DRM_RENDER);
        assert!(open.description().install_device_state(backend()));
        assert!(!open.description().install_device_state(backend()));
        let mut entry = HandleEntry::new(KernelHandle::RemoteVfs(open.clone()), 0, O_RDWR);
        let duplicate = entry.clone();
        let pinned = resolve(&entry).unwrap().unwrap();
        let replacement = remote(4, VFS_DEVICE_ACCESS_DRM_RENDER);
        assert!(replacement.description().install_device_state(backend()));
        entry = HandleEntry::new(KernelHandle::RemoteVfs(replacement), 0, O_RDWR);
        assert!(!Arc::ptr_eq(&pinned, &resolve(&entry).unwrap().unwrap()));
        assert!(Arc::ptr_eq(&pinned, &resolve(&duplicate).unwrap().unwrap()));
    }
}
