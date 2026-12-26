//! Non-execution virtio-gpu ioctl handlers (`GETPARAM`, `GET_CAPS`,
//! `CONTEXT_INIT`, `RESOURCE_CREATE`, `RESOURCE_INFO`, `GEM_CLOSE`, `MAP`,
//! `WAIT`, and PRIME export/import).
//!
//! - **Owner:** `virtgpu_render` validates resource/context/PRIME requests and
//!   keeps file-local GEM metadata synchronized with the DVM worker.
//! - **Boundary:** Copies UAPI structs via checked `device` helpers; checks
//!   `VirtgpuPrimeCapability` generation and metadata against worker replies.
//! - **Lifecycle:** Removes GEM entries from `inner.objects` before sending
//!   `RESOURCE_DESTROY` and refunds quota; repeated PRIME imports share one
//!   file-local GEM handle.
//! - **Concurrency:** Called under `Busy`; releases `inner` before RPCs and
//!   drains pending `EXECBUFFER` fences before `PRIME_EXPORT` or `GEM_CLOSE`.
//! - **Failure:** Returns Linux errnos; rolls back local/remote state when
//!   copy-out to user space fails after object creation or PRIME install.
//! - **Forbidden:** Never accept `NUM_RINGS`/unknown context params; never
//!   overwrite unsent CPU writes during `WAIT`.
//! - **Evidence:** Resource admission, PRIME sizing, and ioctl dispatch are
//!   covered by `virtgpu_render/tests.rs`.

use alloc::vec::Vec;
use core::mem::size_of;
use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc;
use kernel_ps::api::handles::VirtgpuPrimeCapability;
use kernel_ps::api::pool_lease;

use super::state::{BufferObject, ObjectBacking, RenderFile};
use super::uapi::{
    DrmGemClose, DrmPrimeHandle, EBUSY, EEXIST, EINVAL, EIO, EMFILE, ENODEV, ENOMEM, ESTALE,
    MAX_CONTEXT_PARAMS, VIRTGPU_CONTEXT_PARAM_CAPSET_ID, VIRTGPU_CONTEXT_PARAM_DEBUG_NAME,
    VIRTGPU_WAIT_NOWAIT, VirtgpuContextInit, VirtgpuContextParam, VirtgpuGetCaps, VirtgpuGetparam,
    VirtgpuMap, VirtgpuResourceCreate, VirtgpuResourceInfo, VirtgpuWait, errno, round_up_page,
    user_error, validate_resource_create,
};
use super::super::amdgpu_render;
use super::super::device::{DeviceSysopError, read_current_struct, write_current_struct};
use super::super::usermem;
use crate::multitask;
use crate::user::handles::KernelHandle;
use crate::user::linux as linux_abi;

impl RenderFile {
    pub(super) fn getparam(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let param = read_current_struct::<VirtgpuGetparam>(arg)?;
        let mut args = [0; 12];
        args[0] = param.param;
        let reply = self.rpc(wire::DVM_GPU_RPC_OP_GETPARAM, args, &[], &mut [])?;
        // `value` is a user pointer to an `int`, as in the Linux driver.
        usermem::write_current_user_bytes(param.value, &(reply.results[0] as i32).to_ne_bytes())
            .map_err(user_error)?;
        Ok(0)
    }

    pub(super) fn get_caps(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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

    pub(super) fn context_init(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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

    pub(super) fn resource_create(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut create = read_current_struct::<VirtgpuResourceCreate>(arg)?;
        validate_resource_create(&create)?;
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
        let (Ok(bo_handle), Ok(res_handle)) = (
            u32::try_from(reply.results[0]),
            u32::try_from(reply.results[1]),
        ) else {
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
            backing: None,
        };
        {
            let mut inner = self.inner.lock();
            if let alloc::collections::btree_map::Entry::Vacant(slot) =
                inner.objects.entry(bo_handle)
            {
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

    pub(super) fn resource_info(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut info = read_current_struct::<VirtgpuResourceInfo>(arg)?;
        let object = self
            .inner
            .lock()
            .objects
            .get(&info.bo_handle)
            .cloned()
            .ok_or(errno(EINVAL))?;
        info.res_handle = object.res_handle;
        info.size = u32::try_from(object.size).map_err(|_| errno(EIO))?;
        info.blob_mem = 0;
        write_current_struct(arg, &info)?;
        Ok(0)
    }

    pub(super) fn gem_close(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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
            match &object.backing {
                Some(ObjectBacking::Shadow(shadow)) => {
                    inner.visible_bytes = inner.visible_bytes.saturating_sub(shadow.len as u64);
                }
                Some(ObjectBacking::Pool(_)) => {
                    inner.visible_bytes =
                        inner.visible_bytes.saturating_sub(round_up_page(object.size));
                }
                None => {}
            }
            (object, inner.lost)
        };
        if let Some(ObjectBacking::Pool(lease)) = &object.backing {
            // Existing mappings stay valid until TLB-synchronous unmap; the
            // DVM keeps the dma-buf pinned until `pump()` sends `BO_UNSHARE`.
            pool_lease::pool().release(*lease);
        }
        let had_pool = matches!(object.backing, Some(ObjectBacking::Pool(_)));
        drop(object);
        if had_pool {
            amdgpu_render::pump();
        }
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

    pub(super) fn prime_handle_to_fd(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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
            || reply.results[2..6]
                != [object.width, object.height, object.stride, object.format].map(u64::from)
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

    pub(super) fn prime_fd_to_handle(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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
        let existing = self
            .inner
            .lock()
            .objects
            .get(&bo_handle)
            .map(|object| object.res_handle);
        let inserted = (|| {
            let res_handle = u32::try_from(reply.results[6]).map_err(|_| errno(EIO))?;
            if res_handle == 0
                || reply.results[1..6]
                    != [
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
            inner.objects.insert(
                bo_handle,
                BufferObject {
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
                    backing: None,
                },
            );
            Ok(true)
        })();
        let inserted = match inserted {
            Ok(inserted) => inserted,
            Err(err) => {
                if existing.is_none() {
                    let mut close_args = [0; 12];
                    close_args[0] = u64::from(bo_handle);
                    let _ = self.rpc(
                        wire::DVM_GPU_RPC_OP_RESOURCE_DESTROY,
                        close_args,
                        &[],
                        &mut [],
                    );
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

    pub(super) fn map(&self, process_id: u64, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut map = read_current_struct::<VirtgpuMap>(arg)?;
        if gpu_rpc::pool_ready() {
            self.ensure_pool_share(map.handle)?;
        } else {
            self.ensure_shadow(process_id, map.handle)?;
        }
        // Linux can recycle a GEM handle after close. The mmap offset is an
        // independent, never-reused token for this file's object lifetime.
        map.offset = self
            .inner
            .lock()
            .objects
            .get(&map.handle)
            .ok_or(errno(EINVAL))?
            .map_offset;
        map.pad = 0;
        write_current_struct(arg, &map)?;
        Ok(0)
    }

    pub(super) fn wait(&self, arg: u64) -> Result<u64, DeviceSysopError> {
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
            if self
                .inner
                .lock()
                .pending_execs
                .iter()
                .any(|exec| exec.handles.contains(&wait.handle))
            {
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
}
