//! Shadow-backing creation, explicit `TRANSFER_{TO,FROM}_HOST`, and
//! `EXECBUFFER` staging, pipelining, fence sync, and delta readback.
//!
//! - **Owner:** `virtgpu_render` mirrors touched guest shadow bytes across the
//!   `RSDVMGR1` channel per [`exec_sync`] while charging shadows to the owning
//!   process Job.
//! - **Boundary:** Rejects non-completed input sync files, syncobjs, zero/odd
//!   command sizes, oversized payloads (`> DVM_GPU_RPC_TRANSPORT_SLOT_BYTES`),
//!   non-zero transfer strides, and unknown GEM handles.
//! - **Lifecycle:** Shadows are created sealed on first `MAP` or transfer and
//!   published only after initial download succeeds; `EXECBUFFER` settles every
//!   staged upload and readback ticket before releasing `Busy`.
//! - **Concurrency:** Pipelines disjoint copy-only uploads before `EXECBUFFER`
//!   only when no mapped BO is PRIME-shared; drains conflicting pending fences
//!   before overwriting DVM staging pages.
//! - **Failure:** Failed initial downloads refund `visible_bytes` without
//!   publishing zero-filled backing; failed readbacks call `lose(false)`.
//! - **Forbidden:** Never skip draining uploads before accepting `EXECBUFFER`;
//!   never pipeline `EXECBUFFER` ahead of PRIME-shared uploads or hold transport
//!   credits while blocking for credit.
//! - **Evidence:** Chunk ordering is unit-tested in `virtgpu_render/tests.rs`;
//!   planning and delta runs are tested in `exec_sync.rs` and `shadow_delta.rs`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc;
use kernel_ps::api::pool_lease::{self, PoolError};

use super::exec_sync;
use super::profile;
use super::shadow_delta;
use super::state::{ExecShadowChunk, ObjectBacking, PendingExec, PendingRpc, RenderFile, Shadow};
use super::uapi::{
    E2BIG, EAGAIN, EINVAL, EIO, ENOMEM, ESRCH, VIRTGPU_EXECBUF_FENCE_FD_IN,
    VIRTGPU_EXECBUF_FENCE_FD_OUT, VIRTGPU_EXECBUF_RING_IDX, VirtgpuExecbuffer, VirtgpuTransfer,
    backing_errno, errno, now_ns, round_up_page, transfer_extent, user_error, virgl_format_bytes,
};
use super::super::amdgpu_render;
use super::super::device::{DeviceSysopError, read_current_struct, write_current_struct};
use super::super::usermem;
use crate::multitask::{self, MemfdHandle};
use crate::user::linux as linux_abi;

/// Copy-only shadow uploads of one submission kept in flight at once, so the
/// next chunk's copy into the transport overlaps the worker's copy of the last.
const EXEC_UPLOAD_DEPTH: usize = 4;
/// Copy-only post-fence reads can overlap guest publication of the prior
/// response with the provider staging the next. Uses the same bounded credit
/// footprint as the transmit path; no new operation or wire capability.
const EXEC_READBACK_DEPTH: usize = 4;
/// Maximum asynchronous `EXECBUFFER` fences kept in flight per open render
/// file: enough for triple-buffered overlap while preventing one busy app
/// context from saturating the single host virgl queue ahead of the compositor.
const MAX_IN_FLIGHT_EXECS: usize = 3;

static RENDER_EXEC_IN_FENCE_LOGS: AtomicU32 = AtomicU32::new(0);

fn shadow_chunks(len: usize) -> impl Iterator<Item = (usize, usize)> {
    let chunk = wire::DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as usize;
    (0..len)
        .step_by(chunk)
        .map(move |start| (start, (len - start).min(chunk)))
}

fn shadow_copy_args(handle: u32, start: usize, count: usize) -> [u64; 12] {
    let mut args = [0u64; 12];
    args[0] = u64::from(handle);
    args[8] = start as u64;
    args[9] = count as u64;
    args[10] = wire::DVM_GPU_RPC_TRANSFER_COPY;
    args
}

/// Chunk zero carries the real DVM ioctl at the user's offset. Uploads
/// stage other chunks before it; downloads run it before fetching more chunks.
pub(super) fn shadow_transfer_index(step: u64, chunks: u64, to_host: bool) -> u64 {
    if !to_host {
        step
    } else if step + 1 == chunks {
        0
    } else {
        step + 1
    }
}

impl RenderFile {
    /// Pin a virtio-gpu buffer object's pool pages directly via `BO_SHARE` so
    /// user space maps them without a Ring0 shadow memfd or `TRANSFER_COPY`.
    pub(super) fn ensure_pool_share(&self, handle: u32) -> Result<(), DeviceSysopError> {
        let bytes = {
            let mut inner = self.inner.lock();
            let object = inner.objects.get(&handle).ok_or(errno(EINVAL))?;
            match &object.backing {
                Some(ObjectBacking::Pool(_)) => return Ok(()),
                Some(ObjectBacking::Shadow(_)) => return Err(errno(EINVAL)),
                None => {}
            }
            let bytes = round_up_page(object.size);
            if bytes == 0 || bytes > wire::DVM_GPU_POOL_MAX_BO_BYTES {
                return Err(errno(EINVAL));
            }
            inner.admit_visible(bytes)?;
            bytes
        };
        let refund = |file: &Self| {
            let mut inner = file.inner.lock();
            inner.visible_bytes = inner.visible_bytes.saturating_sub(bytes);
        };
        // Ensure the verified window is installed and `WINDOW_QUIESCENT` is
        // published for the current provider generation before `BO_SHARE`.
        amdgpu_render::pump_wait();
        let extents_capacity = (bytes / wire::DVM_GPU_POOL_PAGE_BYTES)
            .min(wire::DVM_GPU_POOL_MAX_EXTENTS as u64) as usize
            * wire::DVM_GPU_POOL_EXTENT_BYTES;
        let mut response = Vec::new();
        if response.try_reserve_exact(extents_capacity).is_err() {
            refund(self);
            return Err(errno(ENOMEM));
        }
        response.resize(extents_capacity, 0);
        let mut args = [0u64; 12];
        args[0] = u64::from(handle);
        args[1] = bytes;
        let mut reply = self.rpc(wire::DVM_GPU_RPC_OP_BO_SHARE, args, &[], &mut response);
        for retry in 0..3 {
            if !matches!(reply, Err(DeviceSysopError::Errno(code)) if code == EAGAIN) {
                break;
            }
            if retry > 0 {
                gpu_rpc::pause();
            }
            amdgpu_render::pump_wait();
            reply = self.rpc(wire::DVM_GPU_RPC_OP_BO_SHARE, args, &[], &mut response);
        }
        let reply = match reply {
            Ok(reply) => reply,
            Err(error) => {
                if matches!(error, DeviceSysopError::Errno(code) if code == EAGAIN) {
                    static COUNT: core::sync::atomic::AtomicU32 =
                        core::sync::atomic::AtomicU32::new(0);
                    if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "fuzz-oracle: BO_SHARE EAGAIN stage=rpc pool_ready={} gen={:?} has_window={}",
                                gpu_rpc::pool_ready(),
                                gpu_rpc::generation(),
                                pool_lease::pool().window().is_some(),
                            )
                            .as_bytes(),
                        );
                    }
                }
                refund(self);
                return Err(error);
            }
        };
        let Some(generation) = self.inner.lock().provider_generation else {
            refund(self);
            return Err(errno(EIO));
        };
        let Some(share) = wire::DvmGpuPoolShareReply::from_results(
            &reply.results,
            bytes,
            reply.payload_bytes,
        ) else {
            if reply.results[0] != 0 {
                gpu_rpc::enqueue_pool_unshare(generation, reply.results[0]);
            }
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
        match claimed {
            Ok(lease) => {
                let mut inner = self.inner.lock();
                if !inner.lost
                    && let Some(object) = inner.objects.get_mut(&handle)
                    && object.backing.is_none()
                {
                    object.backing = Some(ObjectBacking::Pool(lease));
                    return Ok(());
                }
                drop(inner);
                pool_lease::pool().release(lease);
                refund(self);
                Err(errno(EIO))
            }
            Err(error) => {
                gpu_rpc::enqueue_pool_unshare(generation, share.share_id);
                refund(self);
                Err(errno(amdgpu_render::pool_errno(error)))
            }
        }
    }

    pub(super) fn ensure_shadow(
        &self,
        process_id: u64,
        handle: u32,
    ) -> Result<Shadow, DeviceSysopError> {
        let len = {
            let mut inner = self.inner.lock();
            let object = inner.objects.get(&handle).ok_or(errno(EINVAL))?;
            match &object.backing {
                Some(ObjectBacking::Shadow(shadow)) => return Ok(shadow.clone()),
                Some(ObjectBacking::Pool(_)) => return Err(errno(EINVAL)),
                None => {}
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
            backing
                .truncate(len)
                .map_err(|err| errno(backing_errno(err)))?;
            backing
                .add_seals(
                    (linux_abi::F_SEAL_SHRINK | linux_abi::F_SEAL_GROW | linux_abi::F_SEAL_SEAL)
                        as u32,
                )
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
            object.backing = Some(ObjectBacking::Shadow(shadow.clone()));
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
                    shadow: shadow.clone(),
                    args: shadow_copy_args(handle, start, count),
                    uploaded: None,
                });
                start += count;
            }
        }
        for &(range_start, range_end) in &sync.upload {
            let range_start = usize::try_from(range_start).map_err(|_| errno(EINVAL))?;
            let range_end = usize::try_from(range_end)
                .map_err(|_| errno(EINVAL))?
                .min(shadow.len);
            let mut start = range_start;
            while start < range_end {
                let count = (range_end - start).min(chunk);
                let args = shadow_copy_args(handle, start, count);
                let keep = sync
                    .readback
                    .iter()
                    .any(|&(begin, end)| begin < (start + count) as u64 && end > start as u64);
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
                    staged.push(ExecShadowChunk {
                        shadow: shadow.clone(),
                        args,
                        uploaded: Some(uploaded),
                    });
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
        self.profile
            .lock()
            .record_shadow_copy(false, now_ns().saturating_sub(started_ns));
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
            let pending =
                self.rpc_submit(wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST, args, &[], count)?;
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
                    let result = shadow
                        .backing
                        .write_exact_at(offset + start, run)
                        .map_err(|_| errno(EIO));
                    self.profile
                        .lock()
                        .record_shadow_copy(true, now_ns().saturating_sub(started_ns));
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
    fn readback_exec_shadows(&self, staged: &[ExecShadowChunk]) -> Result<(), DeviceSysopError> {
        let op = wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST;
        let mut next = 0;
        while next < staged.len() {
            let start_index = next;
            let generation = self.inner.lock().provider_generation.unwrap_or(0);
            let mut pending: [Option<PendingRpc>; EXEC_READBACK_DEPTH] =
                core::array::from_fn(|_| None);
            let mut error = None;
            for slot in &mut pending {
                let Some(entry) = staged.get(next) else {
                    break;
                };
                let count = entry.args[9] as usize;
                let start = entry.args[8] as usize;
                if start
                    .checked_add(count)
                    .is_none_or(|end| end > entry.shadow.len)
                {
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
                    gpu_rpc::try_submit_for_generation(
                        generation,
                        self.context,
                        op,
                        entry.args,
                        &[],
                        count,
                    )
                    .map(|call| {
                        call.map(|call| PendingRpc {
                            call,
                            started_ns,
                            payload_bytes: 0,
                        })
                    })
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
                        &entry.shadow,
                        entry.args[8] as usize,
                        entry.args[9] as usize,
                        entry.uploaded.as_deref(),
                        call,
                        error.is_none(),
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

    pub(super) fn transfer(
        &self,
        process_id: u64,
        to_host: bool,
        arg: u64,
    ) -> Result<u64, DeviceSysopError> {
        let transfer = read_current_struct::<VirtgpuTransfer>(arg)?;
        // The pinned guest kernel rejects strides for non-blob transfers, and
        // the host derives them from the resource, so this node does too.
        if transfer.stride != 0 || transfer.layer_stride != 0 {
            return Err(errno(EINVAL));
        }
        let (object, has_shadow) = {
            let inner = self.inner.lock();
            let object = inner
                .objects
                .get(&transfer.bo_handle)
                .cloned()
                .ok_or(errno(EINVAL))?;
            let has_shadow = matches!(object.backing, Some(ObjectBacking::Shadow(_)));
            (object, has_shadow)
        };
        let bytes = transfer_extent(&object, &transfer)?;
        if !has_shadow && gpu_rpc::pool_ready() {
            // Pool-backed (and unmapped pool-mode) BOs live directly in the
            // DVM's shared pool pages; only the metadata ioctl crosses RSDVMGR1.
            self.drain_pending_execs_for_handle(transfer.bo_handle)?;
            let mut args = [0u64; 12];
            args[0] = u64::from(transfer.bo_handle);
            args[1] = u64::from(transfer.box_.x);
            args[2] = u64::from(transfer.box_.y);
            args[3] = u64::from(transfer.box_.z);
            args[4] = u64::from(transfer.box_.w);
            args[5] = u64::from(transfer.box_.h);
            args[6] = u64::from(transfer.box_.d);
            args[7] = u64::from(transfer.level);
            args[8] = u64::from(transfer.offset);
            args[9] = 0;
            args[10] = wire::DVM_GPU_RPC_TRANSFER_IOCTL;
            let op = if to_host {
                wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST
            } else {
                wire::DVM_GPU_RPC_OP_TRANSFER_FROM_HOST
            };
            self.rpc(op, args, &[], &mut [])?;
            return Ok(0);
        }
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
                | if index == 0 {
                    wire::DVM_GPU_RPC_TRANSFER_IOCTL
                } else {
                    0
                };
            self.transfer_shadow_chunk(&shadow, args, to_host, None)?;
        }
        Ok(0)
    }

    pub(super) fn execbuffer(&self, arg: u64) -> Result<u64, DeviceSysopError> {
        let mut exec = read_current_struct::<VirtgpuExecbuffer>(arg)?;
        let known =
            VIRTGPU_EXECBUF_FENCE_FD_IN | VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX;
        if exec.flags & VIRTGPU_EXECBUF_FENCE_FD_IN != 0 {
            match crate::user::syscall::linux::wait_virtgpu_sync_file(exec.fence_fd) {
                Ok(true) => {}
                Ok(false) => {
                    if RENDER_EXEC_IN_FENCE_LOGS.fetch_add(1, Ordering::Relaxed) < 8 {
                        nucleus_core::debug::write_debugcon_only_line(
                            alloc::format!(
                                "virtgpu-render: EXECBUFFER input is not a sync_file pid={:?} flags={:#x}",
                                multitask::current_user_process_id(),
                                exec.flags,
                            )
                            .as_bytes(),
                        );
                    }
                    return Err(errno(EINVAL));
                }
                Err(err) => return Err(errno(err)),
            }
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
        let mut payload =
            usermem::copy_from_current_user_to_vec(exec.command, exec.size as usize)
                .map_err(user_error)?;
        let mut listed: Vec<u32> = Vec::new();
        if exec.num_bo_handles != 0 {
            let handles = usermem::copy_from_current_user_to_vec(
                exec.bo_handles,
                exec.num_bo_handles as usize * 4,
            )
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
        self.inner
            .lock()
            .admit_submit(crate::arch::rtc::monotonic_nanos())?;
        // The host reads (and for a few commands writes) a listed object's
        // guest pages while it runs the commands, so it must see the
        // application's bytes for exactly those ranges.
        let mut mapped: Vec<(u32, Shadow, exec_sync::Listed)> = Vec::new();
        let mut known: Vec<exec_sync::Known> = Vec::new();
        let mut has_shared_prime = false;
        {
            let inner = self.inner.lock();
            for &handle in &listed {
                let Some(object) = inner.objects.get(&handle) else {
                    continue;
                };
                let Some(ObjectBacking::Shadow(shadow)) = object.backing.clone() else {
                    continue;
                };
                has_shared_prime |= object.shared_prime || object.bind.is_none();
                mapped.try_reserve(1).map_err(|_| errno(ENOMEM))?;
                mapped.push((
                    handle,
                    shadow.clone(),
                    exec_sync::Listed {
                        res_handle: object.res_handle,
                        bind: object.bind,
                        size: shadow.len as u64,
                        mapped: true,
                    },
                ));
            }
            if !mapped.is_empty() {
                known
                    .try_reserve_exact(inner.objects.len())
                    .map_err(|_| errno(ENOMEM))?;
                for object in inner.objects.values() {
                    // PIPE_TEXTURE_2D plus the pinned virgl 32-bit UNORM
                    // RGBA/BGRA render targets (including X8 variants).
                    let tight_rgba_2d = if object.target == 2
                        && matches!(object.format, 1 | 2 | 67 | 134)
                        && object.bind.is_some_and(|bind| {
                            const RENDER_TARGET: u32 = 1 << 1;
                            const EXTERNAL_STORAGE: u32 = (1 << 7) | (1 << 18) | (1 << 20);
                            bind & (RENDER_TARGET
                                | EXTERNAL_STORAGE
                                | exec_sync::VIRGL_BIND_STAGING
                                | exec_sync::VIRGL_BIND_CUSTOM)
                                == RENDER_TARGET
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
        args[2] =
            u64::from((exec.flags & !VIRTGPU_EXECBUF_FENCE_FD_IN) | VIRTGPU_EXECBUF_FENCE_FD_OUT);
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
            let listed_meta: Vec<exec_sync::Listed> =
                mapped.iter().map(|(_, _, meta)| *meta).collect();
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
            let kept = staged
                .iter()
                .map(|entry| entry.args[9] as usize)
                .sum::<usize>();
            if staging_error.is_none() {
                self.profile
                    .lock()
                    .record_exec_shadow(mapped.len(), whole, uploaded, kept);
            }
        }
        let rpc_started_ns = now_ns();
        self.profile.lock().record_exec_phase(
            profile::ExecPhase::Stage,
            rpc_started_ns.saturating_sub(stage_started_ns),
        );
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
                    if let Ok(settled) =
                        self.rpc_finish(wire::DVM_GPU_RPC_OP_EXECBUFFER, exec_pending, &mut [])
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
        self.profile.lock().record_exec_phase(
            profile::ExecPhase::Rpc,
            fence_started_ns.saturating_sub(rpc_started_ns),
        );
        if reply.results[0] != 1 {
            self.lose(true);
            return Err(errno(EIO));
        }
        let expected_generation = self.inner.lock().provider_generation.unwrap_or(0);
        let fence = Arc::new(super::rpc::SharedGpuFence::new(
            expected_generation,
            reply.ticket,
        ));
        // Asynchronous submission is safe whenever no shadow readback is
        // staged — including when the caller requested an out-fence fd.
        // The exported `sync_file` wraps `fence` directly so triple-buffered
        // EGL/Mesa apps overlap CPU submission and GPU execution without
        // stalling inside `EXECBUFFER`. Dependent ioctls drain matching fences.
        let must_sync = !staged.is_empty();
        if !must_sync {
            let queued = {
                let mut inner = self.inner.lock();
                if inner.pending_execs.try_reserve(1).is_ok() {
                    inner.pending_execs.push_back(PendingExec {
                        fence: fence.clone(),
                        handles: listed,
                    });
                    true
                } else {
                    false
                }
            };
            if queued {
                if exec.flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 {
                    crate::user::syscall::linux::export_pending_virtgpu_fence(
                        fence,
                        |fd| {
                            exec.fence_fd = fd;
                            write_current_struct(arg, &exec).map_err(|_| 14) // EFAULT
                        },
                    )
                    .map_err(errno)?;
                }
                self.profile
                    .lock()
                    .record_exec_phase(profile::ExecPhase::Publish, 0);
                return Ok(0);
            }
        }
        let fence_timestamp_ns = self.wait_exec_fence(&fence)?;
        // Per-context EXECBUFFERs complete in FIFO order; retire any older
        // pending entries now that a newer fence on this context has signaled.
        self.drain_all_pending_execs()?;
        // Publish actual provider changes, not the original upload. An
        // independent CPU write after staging belongs to the next submission.
        let publish_result = self.readback_exec_shadows(&staged);
        self.profile.lock().record_exec_phase(
            profile::ExecPhase::Publish,
            now_ns().saturating_sub(fence_timestamp_ns),
        );
        if let Err(error) = publish_result {
            // The GPU ran, but not all of its writes are safely reflected in
            // the shadows. Reject later submissions on the stale context.
            self.lose(false);
            return Err(error);
        }
        if exec.flags & VIRTGPU_EXECBUF_FENCE_FD_OUT != 0 {
            // The fd is typed, non-consuming, and transferable, not an
            // eventfd counter that happens to be readable.
            crate::user::syscall::linux::export_completed_virtgpu_fence(
                fence_timestamp_ns,
                |fd| {
                    exec.fence_fd = fd;
                    write_current_struct(arg, &exec).map_err(|_| 14) // EFAULT
                },
            )
            .map_err(errno)?;
        }
        Ok(0)
    }
}
