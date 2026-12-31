//! `RSDVMGR1` GPU RPC submission, completion, provider-generation pinning,
//! fault-loss transitions, and FIFO `EXECBUFFER` fence draining.
//!
//! - **Owner:** `virtgpu_render` owns per-file context loss state and the
//!   outstanding `pending_execs` fence queue.
//! - **Boundary:** All calls cross into `kernel_io_manager::api::gpu_rpc`
//!   pinned to `provider_generation` once bound.
//! - **Lifecycle:** Every published RPC ticket is settled via `rpc_finish` /
//!   `rpc_finish_consume` / `drain_uploads`; `lose` releases all pending fences.
//! - **Concurrency:** Called under the enclosing ioctl's `Busy` guard; never
//!   holds `self.inner` or `self.profile` across blocking channel waits.
//! - **Failure:** Provider generation mismatch or post-publication errors fail
//!   closed (`lose`); `ENOBUFS` on `EXECBUFFER` maps to `EAGAIN` backpressure.
//! - **Forbidden:** Never strike the client for `Unavailable` DVM loss; never
//!   return with an upload still in flight.
//! - **Evidence:** Unbound discovery retry and loss transitions are unit-tested
//!   in `virtgpu_render/tests.rs`.

use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicU8, Ordering};
use driver_domain_protocol as wire;
use kernel_io_manager::api::gpu_rpc::{self, GpuRpcError};
use kernel_ps::api::{FenceSource, FenceState};

use super::state::{PendingRpc, RenderFile};
use super::uapi::{
    EAGAIN, EINVAL, EIO, ENOBUFS, ENODEV, ETIMEDOUT, FENCE_TIMEOUT_NANOS, errno, now_ns,
    rpc_error,
};
use super::super::device::DeviceSysopError;

const FENCE_PENDING: u8 = 0;
const FENCE_LATCHING: u8 = 1;
const FENCE_SIGNALED: u8 = 2;
const FENCE_FAILED: u8 = 3;

/// Shared handle to one issued `EXECBUFFER` fence ticket.
///
/// Multiple observers (`PendingExec`, `dup()`ed `sync_file` fds, `SYNC_IOC_MERGE`,
/// `poll`/`epoll`) share this object. It polls/waits non-retiringly and releases
/// the kernel scoreboard slot exactly once when the terminal state is latched
/// (or on `Drop` if never latched).
pub(in crate::user::sysops) struct SharedGpuFence {
    generation: u64,
    ticket: u64,
    state: AtomicU8,
    timestamp_ns: AtomicU64,
    errno: AtomicI32,
    unavailable: AtomicBool,
}

impl SharedGpuFence {
    pub(in crate::user::sysops) fn new(generation: u64, ticket: u64) -> Self {
        Self {
            generation,
            ticket,
            state: AtomicU8::new(FENCE_PENDING),
            timestamp_ns: AtomicU64::new(0),
            errno: AtomicI32::new(0),
            unavailable: AtomicBool::new(false),
        }
    }

    pub(super) fn is_unavailable(&self) -> bool {
        self.unavailable.load(Ordering::Acquire)
    }

    fn load_terminal(&self) -> Option<FenceState> {
        loop {
            match self.state.load(Ordering::Acquire) {
                FENCE_PENDING => return None,
                FENCE_LATCHING => core::hint::spin_loop(),
                FENCE_SIGNALED => {
                    return Some(FenceState::Signaled {
                        timestamp_ns: self.timestamp_ns.load(Ordering::Relaxed),
                    });
                }
                FENCE_FAILED => {
                    return Some(FenceState::Failed {
                        errno: self.errno.load(Ordering::Relaxed),
                    });
                }
                _ => return Some(FenceState::Failed { errno: EIO as i32 }),
            }
        }
    }

    fn latch(&self, state: FenceState, unavailable: bool) -> FenceState {
        if self
            .state
            .compare_exchange(
                FENCE_PENDING,
                FENCE_LATCHING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return self.load_terminal().unwrap_or(state);
        }
        let next = match state {
            FenceState::Signaled { timestamp_ns } => {
                self.timestamp_ns.store(timestamp_ns, Ordering::Relaxed);
                FENCE_SIGNALED
            }
            FenceState::Failed { errno } => {
                self.errno.store(errno, Ordering::Relaxed);
                self.unavailable.store(unavailable, Ordering::Relaxed);
                FENCE_FAILED
            }
            FenceState::Pending => FENCE_PENDING,
        };
        self.state.store(next, Ordering::Release);
        if next != FENCE_PENDING {
            gpu_rpc::fence_release(self.ticket);
        }
        state
    }

    fn map_rpc_error(error: GpuRpcError) -> (i32, bool) {
        match error {
            GpuRpcError::Unavailable => (ENODEV as i32, true),
            GpuRpcError::Invalid => (EINVAL as i32, false),
            GpuRpcError::Timeout => (ETIMEDOUT as i32, false),
            GpuRpcError::Protocol => (EIO as i32, false),
            GpuRpcError::NoFenceCredit => (EAGAIN as i32, false),
        }
    }

    pub(super) fn poll(&self) -> FenceState {
        if let Some(done) = self.load_terminal() {
            return done;
        }
        match gpu_rpc::fence_peek_for_generation(self.generation, self.ticket) {
            Ok(None) => FenceState::Pending,
            Ok(Some(0)) => self.latch(
                FenceState::Signaled {
                    timestamp_ns: now_ns(),
                },
                false,
            ),
            Ok(Some(failed)) => self.latch(
                FenceState::Failed {
                    errno: failed.saturating_abs().max(1),
                },
                false,
            ),
            Err(err) => {
                let (errno, unavailable) = Self::map_rpc_error(err);
                self.latch(FenceState::Failed { errno }, unavailable)
            }
        }
    }

    pub(super) fn wait(&self) -> FenceState {
        if let Some(done) = self.load_terminal() {
            return done;
        }
        match gpu_rpc::fence_wait_peek_for_generation(
            self.generation,
            self.ticket,
            FENCE_TIMEOUT_NANOS,
        ) {
            Ok(0) => self.latch(
                FenceState::Signaled {
                    timestamp_ns: now_ns(),
                },
                false,
            ),
            Ok(failed) => self.latch(
                FenceState::Failed {
                    errno: failed.saturating_abs().max(1),
                },
                false,
            ),
            Err(err) => {
                let (errno, unavailable) = Self::map_rpc_error(err);
                self.latch(FenceState::Failed { errno }, unavailable)
            }
        }
    }
}

impl FenceSource for SharedGpuFence {
    fn poll_state(&self) -> FenceState {
        self.poll()
    }

    fn wait_state(&self) -> FenceState {
        self.wait()
    }
}

impl Drop for SharedGpuFence {
    fn drop(&mut self) {
        if *self.state.get_mut() == FENCE_PENDING {
            gpu_rpc::fence_release(self.ticket);
        }
    }
}

impl RenderFile {
    pub(super) fn lose(&self, faulted: bool) {
        let _pending = {
            let mut inner = self.inner.lock();
            inner.lost = true;
            if faulted {
                inner.faulted = true;
            }
            core::mem::take(&mut inner.pending_execs)
        };
    }

    /// Waits for one issued `EXECBUFFER` fence, records blocking fence time,
    /// and marks the context lost (releasing any remaining pending fences) on
    /// GPU fault, timeout, or provider loss.
    pub(super) fn wait_exec_fence(&self, fence: &SharedGpuFence) -> Result<u64, DeviceSysopError> {
        let fence_started_ns = now_ns();
        match fence.wait() {
            FenceState::Signaled { timestamp_ns } => {
                self.profile
                    .lock()
                    .record_fence(timestamp_ns.saturating_sub(fence_started_ns));
                Ok(timestamp_ns)
            }
            FenceState::Failed { errno: code } => {
                self.lose(!fence.is_unavailable());
                Err(errno(i64::from(code).saturating_abs().max(1)))
            }
            FenceState::Pending => {
                self.lose(true);
                Err(errno(EIO))
            }
        }
    }

    /// Non-blockingly retires any already-signaled `EXECBUFFER` fences from
    /// the front of the per-file FIFO queue.
    pub(super) fn reap_completed_execs(&self) -> Result<(), DeviceSysopError> {
        loop {
            let front = self
                .inner
                .lock()
                .pending_execs
                .front()
                .map(|exec| exec.fence.clone());
            let Some(fence) = front else {
                return Ok(());
            };
            match fence.poll() {
                FenceState::Pending => return Ok(()),
                FenceState::Signaled { .. } => {
                    let popped = self.inner.lock().pending_execs.pop_front();
                    drop(popped);
                }
                FenceState::Failed { errno: code } => {
                    let popped = self.inner.lock().pending_execs.pop_front();
                    drop(popped);
                    self.lose(!fence.is_unavailable());
                    return Err(errno(i64::from(code).saturating_abs().max(1)));
                }
            }
        }
    }

    pub(super) fn drain_pending_exec_count(&self, count: usize) -> Result<(), DeviceSysopError> {
        for _ in 0..count {
            let next = self.inner.lock().pending_execs.pop_front();
            let Some(exec) = next else { break };
            self.wait_exec_fence(&exec.fence)?;
        }
        Ok(())
    }

    pub(super) fn drain_pending_execs_for_handles(
        &self,
        handles: &[u32],
    ) -> Result<bool, DeviceSysopError> {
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

    pub(super) fn drain_pending_execs_for_handle(
        &self,
        handle: u32,
    ) -> Result<bool, DeviceSysopError> {
        self.drain_pending_execs_for_handles(&[handle])
    }

    pub(super) fn drain_all_pending_execs(&self) -> Result<(), DeviceSysopError> {
        self.reap_completed_execs()?;
        let count = self.inner.lock().pending_execs.len();
        if count != 0 {
            self.drain_pending_exec_count(count)?;
        }
        Ok(())
    }

    /// One channel call under the enclosing ioctl's operation ownership.
    pub(super) fn rpc(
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
    pub(super) fn rpc_submit(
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
        match gpu_rpc::submit_for_generation(
            expected_generation,
            self.context,
            op,
            args,
            payload,
            response_capacity,
        ) {
            Ok(call) => Ok(PendingRpc {
                call,
                started_ns,
                payload_bytes: payload.len(),
            }),
            Err(error) => {
                self.profile
                    .lock()
                    .record_rpc(now_ns().saturating_sub(started_ns), payload.len(), 0);
                Err(self.submission_failed(error))
            }
        }
    }

    /// Non-blocking publish; `Ok(None)` means transport credit is saturated.
    pub(super) fn rpc_try_submit(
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
        match gpu_rpc::try_submit_for_generation(
            expected_generation,
            self.context,
            op,
            args,
            payload,
            response_capacity,
        ) {
            Ok(Some(call)) => Ok(Some(PendingRpc {
                call,
                started_ns,
                payload_bytes: payload.len(),
            })),
            Ok(None) => Ok(None),
            Err(error) => {
                self.profile
                    .lock()
                    .record_rpc(now_ns().saturating_sub(started_ns), payload.len(), 0);
                Err(self.submission_failed(error))
            }
        }
    }

    /// Publish one channel call whose payload is written directly into the
    /// transport slot outside the global transport spin lock.
    pub(super) fn rpc_submit_fill(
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
            expected_generation,
            self.context,
            op,
            args,
            payload_bytes,
            response_capacity,
            fill,
        ) {
            Ok(call) => Ok(PendingRpc {
                call,
                started_ns,
                payload_bytes,
            }),
            Err(gpu_rpc::GpuRpcClosureError::Rpc(error)) => {
                self.profile
                    .lock()
                    .record_rpc(now_ns().saturating_sub(started_ns), payload_bytes, 0);
                Err(self.submission_failed(error))
            }
            Err(gpu_rpc::GpuRpcClosureError::Caller(error)) => {
                self.profile
                    .lock()
                    .record_rpc(now_ns().saturating_sub(started_ns), payload_bytes, 0);
                Err(error)
            }
        }
    }

    pub(super) fn rpc_finish(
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
    pub(super) fn rpc_finish_consume(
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

    pub(super) fn settle_rpc_result(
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
    pub(super) fn submission_failed(&self, error: GpuRpcError) -> DeviceSysopError {
        if matches!(error, GpuRpcError::Unavailable)
            && self.inner.lock().provider_generation.is_none()
        {
            return rpc_error(error);
        }
        self.rpc_failed(error)
    }

    pub(super) fn rpc_failed(&self, error: gpu_rpc::GpuRpcError) -> DeviceSysopError {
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
    pub(super) fn drain_uploads(
        &self,
        in_flight: &mut VecDeque<PendingRpc>,
    ) -> Result<(), DeviceSysopError> {
        let mut result = Ok(());
        while let Some(pending) = in_flight.pop_front() {
            let settled =
                self.rpc_finish(wire::DVM_GPU_RPC_OP_TRANSFER_TO_HOST, pending, &mut []);
            if result.is_ok() {
                result = settled.map(|_| ());
            }
        }
        result
    }
}
