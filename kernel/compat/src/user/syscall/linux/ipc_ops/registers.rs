//! Pointer-free short IPC over the existing authenticated transport/custody.
//! No new scheduler state: receive uses the same arm/register/recheck/commit,
//! call uses the same reservation rollback and deadline, and reply consumes
//! the same generation-bound one-shot capability. Slow/remote paths stay live.

mod buffer;

use super::*;
use rustos_user_abi::syscall::{
    IPC_REGISTER_BYTES, IPC_REGISTER_NET_MODE, NET_RECV_EVENT_PENDING, NET_RECV_SPILL_FLAG,
    NET_REGISTER_RECV_BOUNDED, NET_REGISTER_RECV_TRY, NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY,
    NET_REGISTER_RECV_WAIT_TX_SPACE, NET_REGISTER_RECV_WITH_NET, NetdIpcRequest,
    SYS_RUSTOS_IPC_REGISTER_CALL, SYS_RUSTOS_IPC_REGISTER_RECV, SYS_RUSTOS_IPC_REGISTER_REPLY,
    SYS_RUSTOS_IPC_REGISTER_REPLY_RECV, ServiceCapability, ipc_register_pack,
    ipc_register_shape_valid, ipc_register_unpack,
};

#[derive(Clone, Copy)]
struct NetRxSpillSlot {
    task_id: u64,
    process_id: u64,
    epoch: u64,
    ptr: u64,
    cap: usize,
}

const NET_RX_SPILL_SLOTS: usize = 16;

static NET_RX_BUFFERS: nucleus_core::util::lockdep::TrackedSpinLock<
    [Option<NetRxSpillSlot>; NET_RX_SPILL_SLOTS],
    { nucleus_core::util::lockdep::LockClass::NetdStreamTx as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new([const { None }; NET_RX_SPILL_SLOTS]);

pub(in crate::user::syscall::linux) fn register_net_rx_buffer(
    buf_ptr: u64,
    buf_len: u64,
) -> Result<u64, i64> {
    let cap = usize::try_from(buf_len).map_err(|_| LINUX_EINVAL)?;
    if cap < size_of::<NetdIpcRequest>() || cap > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    let task_id = multitask::current_task_id().filter(|&id| id != 0).ok_or(LINUX_ESRCH)?;
    let process_id = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
    let (_, epoch) = live_service_endpoint_owner_and_epoch(linux_abi::IPC_SERVICE_NETD)
        .filter(|&(owner, _)| owner == process_id)
        .ok_or(LINUX_EPERM)?;
    usermem::validate_current_user_write_buffer(buf_ptr, cap)
        .map_err(user_pointer_error_to_linux_errno)?;
    with_service_publication(linux_abi::IPC_SERVICE_NETD, |pub_opt| {
        let Some((_, owner, live_epoch)) = pub_opt else {
            return Err(LINUX_EPERM);
        };
        if owner != process_id || live_epoch != epoch {
            return Err(LINUX_ESTALE);
        }
        let mut slots = NET_RX_BUFFERS.lock();
        let mut free_idx = None;
        for (idx, slot) in slots.iter_mut().enumerate() {
            if let Some(existing) = *slot {
                if existing.epoch != live_epoch || !multitask::is_user_task_alive(existing.task_id) {
                    *slot = None;
                } else if existing.task_id == task_id {
                    *slot = Some(NetRxSpillSlot {
                        task_id,
                        process_id,
                        epoch: live_epoch,
                        ptr: buf_ptr,
                        cap,
                    });
                    return Ok(0);
                }
            }
            if slot.is_none() && free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = free_idx.ok_or(LINUX_ENOSPC)?;
        slots[idx] = Some(NetRxSpillSlot {
            task_id,
            process_id,
            epoch: live_epoch,
            ptr: buf_ptr,
            cap,
        });
        Ok(0)
    })
}

fn lookup_net_rx_spill_buffer(process_id: u64, task_id: u64) -> Option<(u64, usize)> {
    with_service_publication(linux_abi::IPC_SERVICE_NETD, |pub_opt| {
        let (_, owner, live_epoch) = pub_opt?;
        if owner != process_id {
            return None;
        }
        let slots = NET_RX_BUFFERS.lock();
        slots.iter().flatten().find_map(|slot| {
            (slot.task_id == task_id && slot.process_id == process_id && slot.epoch == live_epoch)
                .then_some((slot.ptr, slot.cap))
        })
    })
}

pub(in crate::user::syscall::linux) fn retire_unpublished_net_rx_buffers() {
    with_service_publication(linux_abi::IPC_SERVICE_NETD, |pub_opt| {
        let live_epoch = pub_opt.map(|(_, _, epoch)| epoch);
        let mut slots = NET_RX_BUFFERS.lock();
        for slot in slots.iter_mut() {
            if let Some(existing) = *slot
                && live_epoch != Some(existing.epoch)
            {
                *slot = None;
            }
        }
    });
}

pub(in crate::user::syscall::linux) enum ReceiveDestination<'a> {
    User {
        retained_mm: &'a multitask::RetainedCurrentUserAddressSpace,
        request_ptr: u64,
        reply_cap_ptr: u64,
        sender_pid_ptr: u64,
        sender_tid_ptr: u64,
        net_wait: Option<&'a kernel_io_manager::api::network::EndpointNetWait>,
        tx_epoch: Option<(u64, u64)>,
    },
    Registers(&'a mut SyscallFrame),
    NetRegister {
        frame: &'a mut SyscallFrame,
        spill_ptr: u64,
        spill_cap: usize,
        net_wait: &'a mut Option<kernel_io_manager::api::network::EndpointNetWait>,
        tx_epoch: Option<(u64, u64)>,
        with_net: bool,
        try_only: bool,
        spilled: &'a mut bool,
    },
    UserWithHandles(super::handle_receive::ReceiveOutputs<'a>),
}

impl ReceiveDestination<'_> {
    pub(in crate::user::syscall::linux) fn net_wait(&self) -> Option<&kernel_io_manager::api::network::EndpointNetWait> {
        match self {
            Self::User { net_wait, .. } => *net_wait,
            Self::NetRegister { net_wait, .. } => net_wait.as_ref(),
            _ => None,
        }
    }

    pub(in crate::user::syscall::linux) fn stream_tx_ready(&self) -> bool {
        match self {
            Self::User { tx_epoch, .. } | Self::NetRegister { tx_epoch, .. } => {
                tx_epoch.is_some_and(|(epoch, ep)| {
                    super::super::stream_tx::has_ready_for_endpoint(epoch, ep)
                })
            }
            _ => false,
        }
    }

    pub(in crate::user::syscall::linux) fn is_try_only(&self) -> bool {
        matches!(self, Self::NetRegister { try_only: true, .. })
    }

    pub(in crate::user::syscall::linux) fn is_net_register(&self) -> bool {
        matches!(self, Self::NetRegister { .. })
    }

    pub(in crate::user::syscall::linux) fn direct_frame(&mut self) -> Option<*mut SyscallFrame> {
        match self {
            Self::Registers(frame) | Self::NetRegister { frame, .. } => {
                Some(core::ptr::from_mut::<SyscallFrame>(*frame))
            }
            _ => None,
        }
    }

    pub(in crate::user::syscall::linux) fn arm_parked_net_wait(
        &mut self,
    ) -> kernel_io_manager::api::network::ParkedNetWait {
        match self {
            Self::NetRegister { net_wait, .. } => net_wait
                .take()
                .map(kernel_io_manager::api::network::arm_parked_net_wait)
                .unwrap_or_else(kernel_io_manager::api::network::ParkedNetWait::empty),
            _ => kernel_io_manager::api::network::ParkedNetWait::empty(),
        }
    }

    pub(in crate::user::syscall::linux) fn restore_parked_net_wait(
        &mut self,
        task_id: u64,
        parked: kernel_io_manager::api::network::ParkedNetWait,
    ) {
        if let Self::NetRegister { net_wait, .. } = self
            && net_wait.is_none()
        {
            **net_wait = kernel_io_manager::api::network::take_parked_net_wait(parked, task_id);
        }
    }

    pub(in crate::user::syscall::linux) fn net_park_params(&self) -> Option<(u64, bool)> {
        match self {
            Self::NetRegister {
                tx_epoch, with_net, ..
            } => Some((tx_epoch.map_or(0, |(epoch, _)| epoch), *with_net)),
            _ => None,
        }
    }

    pub(in crate::user::syscall::linux) fn handle_capacity(&self) -> usize {
        match self {
            Self::UserWithHandles(outputs) => outputs.handles.capacity,
            _ => 0,
        }
    }

    pub(in crate::user::syscall::linux) fn write_queued_handles(
        &mut self,
        reply: KernelReplyHandle,
        request: &[u8],
        handles: &[KernelTransferredHandle],
        caller: u64,
    ) -> Result<usize, i64> {
        match self {
            Self::UserWithHandles(outputs) => outputs.write_queued(reply, request, handles, caller),
            _ if handles.is_empty() => self.write_queued(reply, request, caller),
            _ => Err(LINUX_EINVAL),
        }
    }

    pub(in crate::user::syscall::linux) fn write_fast<const N: usize>(
        &mut self,
        received: kernel_ipc_runtime::api::FastEndpointReceived<N>,
    ) -> Result<usize, i64> {
        match self {
            Self::UserWithHandles(outputs) => outputs.write_fast(received),
            Self::User {
                retained_mm,
                request_ptr,
                reply_cap_ptr,
                sender_pid_ptr,
                sender_tid_ptr,
                ..
            } => write_fast_endpoint_request_with_sender(
                received,
                retained_mm,
                *request_ptr,
                *reply_cap_ptr,
                *sender_pid_ptr,
                *sender_tid_ptr,
            ),
            Self::Registers(frame) => write_register_result(
                frame,
                received.bytes(),
                received.reply.raw(),
                received.caller_process_id,
                received.caller_task_id,
            ),
            Self::NetRegister {
                frame,
                spill_ptr,
                spill_cap,
                spilled,
                ..
            } => write_net_register_or_spill(
                frame,
                *spill_ptr,
                *spill_cap,
                received.bytes(),
                received.reply.raw(),
                received.caller_process_id,
                received.caller_task_id,
                spilled,
            ),
        }
    }

    pub(in crate::user::syscall::linux) fn write_queued(
        &mut self,
        reply: KernelReplyHandle,
        request: &[u8],
        caller: u64,
    ) -> Result<usize, i64> {
        let (pid, tid) = kernel_ps::api::snapshot::ipc_sender_ids_for_task(caller).unwrap_or((0, 0));
        match self {
            Self::UserWithHandles(outputs) => outputs.write_queued(reply, request, &[], caller),
            Self::Registers(frame) => write_register_result(frame, request, reply.raw(), pid, tid),
            Self::NetRegister {
                frame,
                spill_ptr,
                spill_cap,
                spilled,
                ..
            } => write_net_register_or_spill(
                frame,
                *spill_ptr,
                *spill_cap,
                request,
                reply.raw(),
                pid,
                tid,
                spilled,
            ),
            Self::User {
                retained_mm,
                request_ptr,
                reply_cap_ptr,
                sender_pid_ptr,
                sender_tid_ptr,
                ..
            } => {
                let (cap, pid, tid) = (
                    reply.raw().to_ne_bytes(),
                    pid.to_ne_bytes(),
                    tid.to_ne_bytes(),
                );
                usermem::write_retained_user_bytes_batch(
                    retained_mm,
                    &[
                        (*request_ptr, request),
                        (*reply_cap_ptr, &cap),
                        (*sender_pid_ptr, &pid),
                        (*sender_tid_ptr, &tid),
                    ],
                )
                .map_err(address_space_error_to_linux_errno)?;
                Ok(request.len())
            }
        }
    }
}

fn clear_register_result(frame: &mut SyscallFrame) {
    frame.rdx = 0;
    frame.r10 = 0;
    frame.r8 = 0;
    frame.r9 = 0;
    frame.rsi = 0;
}

fn write_register_result(
    frame: &mut SyscallFrame,
    bytes: &[u8],
    reply: u64,
    pid: u64,
    tid: u64,
) -> Result<usize, i64> {
    let words = ipc_register_pack(bytes).ok_or(LINUX_EOVERFLOW)?;
    frame.rdx = words[0];
    frame.r10 = words[1];
    frame.r8 = reply;
    frame.r9 = pid;
    frame.rsi = tid;
    Ok(bytes.len())
}

#[allow(clippy::too_many_arguments)]
fn write_net_register_or_spill(
    frame: &mut SyscallFrame,
    spill_ptr: u64,
    spill_cap: usize,
    bytes: &[u8],
    reply: u64,
    pid: u64,
    tid: u64,
    spilled: &mut bool,
) -> Result<usize, i64> {
    if bytes.len() <= IPC_REGISTER_BYTES {
        *spilled = false;
        return write_register_result(frame, bytes, reply, pid, tid);
    }
    if bytes.len() > spill_cap {
        return Err(LINUX_EOVERFLOW);
    }
    usermem::write_current_user_bytes(spill_ptr, bytes).map_err(address_space_error_to_linux_errno)?;
    frame.rdx = 0;
    frame.r10 = 0;
    frame.r8 = reply;
    frame.r9 = pid;
    frame.rsi = tid;
    *spilled = true;
    Ok(bytes.len())
}

pub(in crate::user::syscall::linux) fn dispatch(frame: &mut SyscallFrame) -> u64 {
    dispatch_with(frame, None)
}

/// The identity the entry already observed (together with the pending-signal
/// hint) for the register operation's own authentication, so it is not read twice.
pub(in crate::user::syscall::linux) type EntryIdentity = (u64, multitask::ProcessIdentity);

fn entry_or_current(entry: Option<EntryIdentity>) -> Result<EntryIdentity, i64> {
    match entry {
        Some(entry) => Ok(entry),
        None => multitask::current_user_ipc_identity().ok_or(LINUX_EINVAL),
    }
}

pub(in crate::user::syscall::linux) fn dispatch_with(frame: &mut SyscallFrame, entry: Option<EntryIdentity>) -> u64 {
    let (operation, endpoint, len, word0, word1, reply, reserved) = (
        frame.rax, frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
    );
    clear_register_result(frame);
    // Shape validation precedes any authority consumption. Unused payload bytes
    // are never delivered; outputs are padded with zeros, including on failure.
    if !ipc_register_shape_valid(operation, len, word0, word1, reply, reserved) {
        return linux_errno(LINUX_EINVAL);
    }
    if reserved == rustos_user_abi::syscall::IPC_REGISTER_BUFFER_MODE {
        return buffer::dispatch(frame, operation, endpoint);
    }
    if reserved & IPC_REGISTER_NET_MODE != 0 {
        let bytes = ipc_register_unpack([word0, word1]);
        let payload = &bytes[..len as usize];
        let result = match operation {
            SYS_RUSTOS_IPC_REGISTER_RECV => net_receive(frame, endpoint, reserved, entry),
            SYS_RUSTOS_IPC_REGISTER_REPLY_RECV => {
                net_reply_receive(frame, endpoint, reply, payload, reserved, entry)
            }
            _ => Err(LINUX_EINVAL),
        };
        return result.unwrap_or_else(linux_errno);
    }
    let bytes = ipc_register_unpack([word0, word1]);
    let payload = &bytes[..len as usize];
    let result = match operation {
        SYS_RUSTOS_IPC_REGISTER_CALL => call(frame, endpoint, payload, entry),
        SYS_RUSTOS_IPC_REGISTER_RECV => receive(frame, endpoint, None, entry),
        SYS_RUSTOS_IPC_REGISTER_REPLY_RECV => reply_receive(frame, endpoint, reply, payload, entry),
        SYS_RUSTOS_IPC_REGISTER_REPLY => reply_only(endpoint, payload, entry),
        _ => unreachable!(),
    };
    result.unwrap_or_else(linux_errno)
}

fn call(
    frame: &mut SyscallFrame, raw: u64, request: &[u8], entry: Option<EntryIdentity>,
) -> Result<u64, i64> {
    let auth_mark = phase_mark();
    let (task_id, identity) = entry_or_current(entry)?;
    let service = authorize_ipc_call_for_process(raw, identity.process_id())?;
    let endpoint = KernelEndpointHandle::from_raw(raw);
    let deadline = service_reply_deadline_for_authorized_service(
        service, request, SERVICE_IPC_TIMEOUT_MS,
    );
    let _ = charge_phase(IpcCallPhase::FastAuthority, auth_mark);
    let admits_rendezvous =
        service.is_none_or(|service_id| user_service_call_admits_rendezvous(service_id, request));
    if admits_rendezvous
        && let Some(response) = try_fast_ipc_call_bytes::<IPC_REGISTER_BYTES>(
        endpoint,
        identity.process_id(),
        task_id,
        FastBytes::Borrowed(request),
        IPC_REGISTER_BYTES,
        0,
        deadline,
        // The call may block through the direct schedule: its continuation is
        // this syscall frame plus a park record, see `complete_parked_register_ipc`.
        Some(core::ptr::from_mut::<SyscallFrame>(frame)),
    )? {
        return write_register_result(frame, response.data(), 0, 0, 0)
            .map(|len| len as u64);
    }
    // A declined reservation was rolled back by the existing helper. Enqueue
    // exactly once; lack of a parked receiver is not an ABI-level failure.
    if reply_deadline_expired(deadline) {
        return Err(LINUX_ETIMEDOUT);
    }
    let reply = enqueue_call_and_wake(endpoint, request, deadline)?;
    let response = collect_inline_reply::<IPC_REGISTER_BYTES>(
        reply, task_id, deadline, IPC_REGISTER_BYTES, 0, phase_mark(),
        InlineReplyTransport::Queued, Some(core::ptr::from_mut(frame)),
    )?;
    write_register_result(frame, response.data(), 0, 0, 0).map(|len| len as u64)
}

/// Finish a register `CALL` or `REPLY_RECV` that blocked through the direct
/// schedule. Entered from `fast_ipc_parked_tail` when the scheduler resumes the
/// task at its syscall frame; every Rust frame the call had is gone, and `record`
/// is what it left behind. Does what the in-place code would have done after
/// waking, then the generic syscall epilogue for pending signals.
pub(in crate::user::syscall) fn complete_parked_register_ipc(
    frame: &mut SyscallFrame,
    record: &crate::user::syscall::ParkRecord,
) -> u64 {
    use crate::user::syscall::park_kind;
    let result = match record.kind {
        park_kind::CALL | park_kind::CALL_QUEUED => complete_parked_call(frame, record),
        park_kind::RECV
        | park_kind::RECV_INITIAL
        | park_kind::NET_RECV
        | park_kind::NET_RECV_INITIAL => complete_parked_recv(frame, record),
        other => panic!("parked register IPC resumed with unknown record kind {other}"),
    };
    // `dispatch_linux_syscall` runs this after every syscall body, with the
    // result (not the syscall number) saved in any signal frame.
    complete_syscall_with_signals(frame, result, None).0
}

fn complete_parked_call(frame: &mut SyscallFrame, record: &crate::user::syscall::ParkRecord) -> u64 {
    let resume_mark = phase_mark();
    let Some(task_id) = multitask::current_task_id() else {
        let _ = charge_phase(IpcCallPhase::FastResumeReturn, resume_mark);
        return linux_errno(LINUX_EINVAL);
    };
    let reply = KernelReplyHandle::from_raw(record.reply);
    disarm_reply_deadline_waiter(task_id);
    nucleus_core::debug::ipc_tail::record_task_tail_event(
        nucleus_core::debug::ipc_tail::IpcTailEventKind::WaitResume,
        record.kind as u8,
        task_id as u32,
        record.endpoint,
        record.reply,
    );
    let transport = if record.kind == crate::user::syscall::park_kind::CALL_QUEUED {
        InlineReplyTransport::Queued
    } else {
        note_fast_ipc(IpcFastCounter::HandoffCommitted);
        InlineReplyTransport::Rendezvous
    };
    let take_mark = phase_mark();
    let mut reply_handles = Vec::new();
    let result = match take_inline_reply::<IPC_REGISTER_BYTES>(
        reply, task_id, IPC_REGISTER_BYTES, 0, transport, &mut reply_handles,
    ) {
        Ok(Some(response)) => {
            let _ = charge_phase(IpcCallPhase::FastTake, take_mark);
            write_register_result(frame, response.data(), 0, 0, 0).map(|len| len as u64)
        }
        Ok(None) => collect_inline_reply::<IPC_REGISTER_BYTES>(
            reply,
            task_id,
            record.deadline_at,
            IPC_REGISTER_BYTES,
            0,
            take_mark,
            transport,
            Some(core::ptr::from_mut(frame)),
        )
        .and_then(|response| {
            write_register_result(frame, response.data(), 0, 0, 0).map(|len| len as u64)
        }),
        Err(errno) => Err(errno),
    };
    let out = result.unwrap_or_else(linux_errno);
    let _ = charge_phase(IpcCallPhase::FastResumeReturn, resume_mark);
    out
}

fn complete_parked_recv(frame: &mut SyscallFrame, record: &crate::user::syscall::ParkRecord) -> u64 {
    use crate::user::syscall::{NET_PARK_FLAG_HAS_DEADLINE, NET_PARK_FLAG_WITH_NET, park_kind};

    let take_mark = server_phase_mark();
    let endpoint = KernelEndpointHandle::from_raw(record.endpoint);
    let is_reply_recv = matches!(record.kind, park_kind::RECV | park_kind::NET_RECV);
    let error = |errno| {
        if is_reply_recv {
            ipc_reply_recv::ipc_reply_recv_committed_error(errno)
        } else {
            linux_errno(errno)
        }
    };
    let Some(task_id) = multitask::current_task_id() else {
        return error(LINUX_EINVAL);
    };
    if matches!(record.kind, park_kind::NET_RECV | park_kind::NET_RECV_INITIAL) {
        let has_deadline = record.net_flags & NET_PARK_FLAG_HAS_DEADLINE != 0;
        let with_net = record.net_flags & NET_PARK_FLAG_WITH_NET != 0;
        if has_deadline {
            crate::arch::rtc::disarm_sleep_waiter(task_id);
            kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
        }
        let mut net_wait =
            kernel_io_manager::api::network::take_parked_net_wait(record.net_wait, task_id);
        if let Some(wait) = net_wait.as_ref() {
            wait.note_parked_wake();
        }
        let tx_epoch = (record.tx_epoch != 0).then_some((record.tx_epoch, record.endpoint));
        let Some((spill_ptr, spill_cap)) = multitask::current_user_process_id()
            .and_then(|pid| lookup_net_rx_spill_buffer(pid, task_id))
        else {
            return error(LINUX_EINVAL);
        };
        let mut spilled = false;
        let deadline_at = has_deadline.then_some(record.deadline_at);
        if let Ok(Some(received)) = kernel_ipc_runtime::api::endpoint::take_fast_request_inline::<
            { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
        >(endpoint, task_id, spill_cap)
        {
            note_fast_ipc(IpcFastCounter::ReceiverTaken);
            let net_pending = with_net
                && (net_wait.as_ref().is_some_and(|w| w.ready())
                    || tx_epoch.is_some_and(|(epoch, ep)| {
                        super::super::stream_tx::has_ready_for_endpoint(epoch, ep)
                    }));
            let mut destination = ReceiveDestination::NetRegister {
                frame,
                spill_ptr,
                spill_cap,
                net_wait: &mut net_wait,
                tx_epoch,
                with_net,
                try_only: false,
                spilled: &mut spilled,
            };
            let out = match destination.write_fast(received) {
                Ok(len) => format_net_register_return(len, spilled, net_pending),
                Err(errno) => error(errno),
            };
            let _ = charge_server_phase(IpcServerPhase::RegisterRecvTake, take_mark);
            return out;
        }
        let result = recv_with_sender_blocking_prepared_inner::<
            { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
        >(
            endpoint,
            task_id,
            spill_cap,
            deadline_at,
            None,
            ReceiveDestination::NetRegister {
                frame,
                spill_ptr,
                spill_cap,
                net_wait: &mut net_wait,
                tx_epoch,
                with_net,
                try_only: false,
                spilled: &mut spilled,
            },
        );
        let net_pending = with_net
            && (net_wait.as_ref().is_some_and(|w| w.ready())
                || tx_epoch.is_some_and(|(epoch, ep)| {
                    super::super::stream_tx::has_ready_for_endpoint(epoch, ep)
                }));
        return match result {
            Ok((len, _)) => format_net_register_return(len, spilled, net_pending),
            Err((errno, _)) => error(errno),
        };
    }
    // Woken by the handoff: the sender's request is already addressed to this
    // task, so take it directly, as the in-place receive loop does first.
    if let Ok(Some(received)) = kernel_ipc_runtime::api::endpoint::take_fast_request_inline::<
        IPC_REGISTER_BYTES,
    >(endpoint, task_id, IPC_REGISTER_BYTES)
    {
        note_fast_ipc(IpcFastCounter::ReceiverTaken);
        let out = match (ReceiveDestination::Registers(frame)).write_fast(received) {
            Ok(len) => len as u64,
            Err(errno) => error(errno),
        };
        let _ = charge_server_phase(IpcServerPhase::RegisterRecvTake, take_mark);
        return out;
    }
    // Anything else (a wake that carried no request) takes the full receive.
    match recv_with_sender_blocking_prepared_inner::<IPC_REGISTER_BYTES>(
        endpoint,
        task_id,
        IPC_REGISTER_BYTES,
        None,
        None,
        ReceiveDestination::Registers(frame),
    ) {
        Ok((len, _)) => len as u64,
        Err((errno, _)) => error(errno),
    }
}

#[inline]
fn format_net_register_return(len: usize, spilled: bool, net_pending: bool) -> u64 {
    (len as u64)
        | if spilled { NET_RECV_SPILL_FLAG } else { 0 }
        | if net_pending { NET_RECV_EVENT_PENDING } else { 0 }
}

struct NetReceiveConfig {
    deadline_at: Option<Deadline>,
    try_only: bool,
    with_net: bool,
    tx_epoch: Option<(u64, u64)>,
    net_wait: Option<kernel_io_manager::api::network::EndpointNetWait>,
    spill_ptr: u64,
    spill_cap: usize,
}

fn prepare_net_register_receive(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    process_id: u64,
    reserved: u64,
) -> Result<NetReceiveConfig, i64> {
    use kernel_io_manager::api::network::PacketProgress;

    let with_net = reserved & NET_REGISTER_RECV_WITH_NET != 0;
    let tx_space = reserved & NET_REGISTER_RECV_WAIT_TX_SPACE != 0;
    let stream_only = reserved & NET_REGISTER_RECV_WAIT_STREAM_TX_ONLY != 0;
    let bounded = reserved & NET_REGISTER_RECV_BOUNDED != 0;
    let try_only = reserved & NET_REGISTER_RECV_TRY != 0;
    let timeout_ms = reserved & (u32::MAX as u64);
    if bounded && !bounded_ipc_call_timeout_is_valid(timeout_ms) {
        return Err(LINUX_EINVAL);
    }
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(endpoint, process_id)
        .map_err(ipc_error_to_linux_errno)?;
    let (spill_ptr, spill_cap) =
        lookup_net_rx_spill_buffer(process_id, task_id).ok_or(LINUX_EINVAL)?;
    let (tx_epoch, net_wait) = if with_net {
        super::super::marshal::require_service_capability(ServiceCapability::NetPolicy)?;
        let expected = service_publication(linux_abi::IPC_SERVICE_NETD)
            .filter(|&(raw, owner, _)| raw == endpoint.raw() && owner == process_id)
            .ok_or(LINUX_EPERM)?;
        let tx_epoch = (super::super::stream_tx::enabled()
            || super::super::stream_tx::udp::enabled())
        .then_some((expected.2, endpoint.raw()));
        let net_wait = if !stream_only && !try_only {
            let progress = if tx_space {
                PacketProgress::TransmitSpace
            } else {
                PacketProgress::Receive
            };
            kernel_io_manager::api::network::prepare_endpoint_net_wait(progress, || {
                service_publication(linux_abi::IPC_SERVICE_NETD) == Some(expected)
                    && !multitask::is_user_process_exiting(process_id)
            })
            .map_err(|err| match err {
                kernel_io_manager::api::network::PacketError::Busy => LINUX_EBUSY,
                _ => super::super::broker_ops::packet_error_to_linux_errno(err),
            })?
        } else {
            None
        };
        (tx_epoch, net_wait)
    } else {
        (None, None)
    };
    let deadline_at = bounded.then(|| service_ipc_deadline_after(timeout_ms));
    Ok(NetReceiveConfig {
        deadline_at,
        try_only,
        with_net,
        tx_epoch,
        net_wait,
        spill_ptr,
        spill_cap,
    })
}

fn net_receive(
    frame: &mut SyscallFrame,
    raw: u64,
    reserved: u64,
    entry: Option<EntryIdentity>,
) -> Result<u64, i64> {
    let (task_id, identity) = entry_or_current(entry)?;
    let endpoint = KernelEndpointHandle::from_raw(raw);
    let mut cfg = prepare_net_register_receive(endpoint, task_id, identity.process_id(), reserved)?;
    let mut spilled = false;
    let result = recv_with_sender_blocking_prepared_inner::<
        { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
    >(
        endpoint,
        task_id,
        cfg.spill_cap,
        cfg.deadline_at,
        None,
        ReceiveDestination::NetRegister {
            frame,
            spill_ptr: cfg.spill_ptr,
            spill_cap: cfg.spill_cap,
            net_wait: &mut cfg.net_wait,
            tx_epoch: cfg.tx_epoch,
            with_net: cfg.with_net,
            try_only: cfg.try_only,
            spilled: &mut spilled,
        },
    );
    let net_pending = cfg.with_net
        && (cfg.net_wait.as_ref().is_some_and(|w| w.ready())
            || cfg.tx_epoch.is_some_and(|(epoch, ep)| {
                super::super::stream_tx::has_ready_for_endpoint(epoch, ep)
            }));
    result
        .map(|(len, _)| format_net_register_return(len, spilled, net_pending))
        .map_err(|(errno, _)| errno)
}

fn net_reply_receive(
    frame: &mut SyscallFrame,
    raw: u64,
    reply: u64,
    response: &[u8],
    reserved: u64,
    entry: Option<EntryIdentity>,
) -> Result<u64, i64> {
    let (task_id, identity) = entry_or_current(entry)?;
    let process_id = identity.process_id();
    let endpoint = KernelEndpointHandle::from_raw(raw);
    let mut cfg = prepare_net_register_receive(endpoint, task_id, process_id, reserved)?;
    let handle = KernelReplyHandle::from_raw(reply);
    let reply_mark = server_phase_mark();
    let deferred = match kernel_ipc_runtime::api::endpoint::complete_fast_reply_for_task(
        handle, task_id, response,
    ) {
        Ok(published) => {
            let _ = charge_server_phase(IpcServerPhase::RegisterReplyPublish, reply_mark);
            let deferred = fast_reply::DeferredFastReply::new(reply, published.completion);
            if let Some(error) = published.terminal_error {
                drop(deferred);
                return Ok(ipc_reply_recv::ipc_reply_recv_committed_error(
                    ipc_error_to_linux_errno(error),
                ));
            }
            deferred
        }
        Err(kernel_ipc_runtime::api::IpcError::InvalidHandle) => {
            let completion =
                kernel_ipc_runtime::api::complete_endpoint_reply_for_process_with_custody(
                    handle,
                    process_id,
                    response,
                )
                .map_err(|err| {
                    record_ipc_reply_rejection(reply, process_id, err);
                    ipc_error_to_linux_errno(err)
                })?;
            fast_reply::DeferredFastReply::new(reply, completion)
        }
        Err(error) => {
            record_ipc_reply_rejection(reply, process_id, error);
            return Err(ipc_error_to_linux_errno(error));
        }
    };
    let mut spilled = false;
    let result = recv_with_sender_blocking_prepared_inner::<
        { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
    >(
        endpoint,
        task_id,
        cfg.spill_cap,
        cfg.deadline_at,
        Some(deferred),
        ReceiveDestination::NetRegister {
            frame,
            spill_ptr: cfg.spill_ptr,
            spill_cap: cfg.spill_cap,
            net_wait: &mut cfg.net_wait,
            tx_epoch: cfg.tx_epoch,
            with_net: cfg.with_net,
            try_only: cfg.try_only,
            spilled: &mut spilled,
        },
    );
    let net_pending = cfg.with_net
        && (cfg.net_wait.as_ref().is_some_and(|w| w.ready())
            || cfg.tx_epoch.is_some_and(|(epoch, ep)| {
                super::super::stream_tx::has_ready_for_endpoint(epoch, ep)
            }));
    Ok(match result {
        Ok((len, _)) => format_net_register_return(len, spilled, net_pending),
        Err((errno, _)) => ipc_reply_recv::ipc_reply_recv_committed_error(errno),
    })
}

fn receive(
    frame: &mut SyscallFrame,
    raw: u64,
    deferred: Option<fast_reply::DeferredFastReply>,
    entry: Option<EntryIdentity>,
) -> Result<u64, i64> {
    let (task_id, identity) = entry_or_current(entry)?;
    let endpoint = KernelEndpointHandle::from_raw(raw);
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(
        endpoint,
        identity.process_id(),
    )
    .map_err(ipc_error_to_linux_errno)?;
    recv_with_sender_blocking_prepared_inner::<IPC_REGISTER_BYTES>(
        endpoint,
        task_id,
        IPC_REGISTER_BYTES,
        None,
        deferred,
        ReceiveDestination::Registers(frame),
    )
    .map(|(len, _)| len as u64)
    .map_err(|(errno, _)| errno)
}

fn reply_receive(
    frame: &mut SyscallFrame,
    raw: u64,
    reply: u64,
    response: &[u8],
    entry: Option<EntryIdentity>,
) -> Result<u64, i64> {
    // Authenticate the next endpoint BEFORE consuming the old reply. The
    // post-commit tagged error range is identical to the buffer ABI.
    let (task_id, identity) = entry_or_current(entry)?;
    let endpoint = KernelEndpointHandle::from_raw(raw);
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(
        endpoint,
        identity.process_id(),
    )
    .map_err(ipc_error_to_linux_errno)?;
    let handle = KernelReplyHandle::from_raw(reply);
    let reply_mark = server_phase_mark();
    let deferred = match kernel_ipc_runtime::api::endpoint::complete_fast_reply_for_task(
        handle, task_id, response,
    ) {
        Ok(published) => {
            let _ = charge_server_phase(IpcServerPhase::RegisterReplyPublish, reply_mark);
            let deferred = fast_reply::DeferredFastReply::new(reply, published.completion);
            if let Some(error) = published.terminal_error {
                drop(deferred);
                return Ok(ipc_reply_recv::ipc_reply_recv_committed_error(
                    ipc_error_to_linux_errno(error),
                ));
            }
            deferred
        }
        Err(kernel_ipc_runtime::api::IpcError::InvalidHandle) => {
            let completion =
                kernel_ipc_runtime::api::complete_endpoint_reply_for_process_with_custody(
                    handle,
                    identity.process_id(),
                    response,
                )
                .map_err(|err| {
                    record_ipc_reply_rejection(reply, identity.process_id(), err);
                    ipc_error_to_linux_errno(err)
                })?;
            // Queued calls carry the same exact caller/context custody. Fuse
            // settlement with receive's park just as for a rendezvous reply.
            fast_reply::DeferredFastReply::new(reply, completion)
        }
        Err(error) => {
            record_ipc_reply_rejection(reply, identity.process_id(), error);
            return Err(ipc_error_to_linux_errno(error));
        }
    };
    let result = recv_with_sender_blocking_prepared_inner::<IPC_REGISTER_BYTES>(
        endpoint,
        task_id,
        IPC_REGISTER_BYTES,
        None,
        Some(deferred),
        ReceiveDestination::Registers(frame),
    );
    Ok(match result {
        Ok((len, _)) => len as u64,
        Err((errno, _)) => ipc_reply_recv::ipc_reply_recv_committed_error(errno),
    })
}

fn reply_only(raw: u64, response: &[u8], entry: Option<EntryIdentity>) -> Result<u64, i64> {
    let (task_id, identity) = entry_or_current(entry)?;
    let handle = KernelReplyHandle::from_raw(raw);
    match kernel_ipc_runtime::api::endpoint::complete_fast_reply_for_task(handle, task_id, response)
    {
        Ok(published) => {
            if multitask::publish_fast_ipc_reply(raw, published.completion) {
                multitask::request_deferred_reschedule();
            }
            published
                .terminal_error
                .map_or(Ok(0), |error| Err(ipc_error_to_linux_errno(error)))
        }
        Err(kernel_ipc_runtime::api::IpcError::InvalidHandle) => {
            let completion =
                kernel_ipc_runtime::api::complete_endpoint_reply_for_process_with_custody(
                    handle,
                    identity.process_id(),
                    response,
                )
                .map_err(|err| {
                    record_ipc_reply_rejection(raw, identity.process_id(), err);
                    ipc_error_to_linux_errno(err)
                })?;
            if multitask::publish_ipc_reply(raw, completion) {
                multitask::request_deferred_reschedule();
            }
            Ok(0)
        }
        Err(error) => {
            record_ipc_reply_rejection(raw, identity.process_id(), error);
            Err(ipc_error_to_linux_errno(error))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_blocks_describe_themselves_before_they_can_abandon_their_frames() {
        // The pre-handoff witness at the end of fast_call.rs quotes the
        // direct commit symbol. Count production calls, not test literals.
        let (fast_call_source, _) = include_str!("fast_call.rs")
            .split_once("#[cfg(test)]\nmod fast_call_pre_handoff_tests {")
            .expect("end of production fast-call IPC code");
        let source = include_str!("receive_ops.rs");
        let call = fast_call_source
            .find("park_register_call(frame, endpoint.raw(), reply.raw(), deadline_at);")
            .expect("call park record");
        let commit = fast_call_source
            .find("multitask::commit_fast_ipc_call_handoff_direct(")
            .expect("direct call commit");
        assert!(call < commit, "the park record must exist before the call can commit");
        let recv = source.find("park_register_recv(frame, endpoint.raw());").expect("receive park record");
        let block = source.find("deferred.commit_block_and_yield_direct(").expect("direct receive commit");
        assert!(recv < block, "the park record must exist before the receive can commit");
        // Only register ABI operations may block directly: the buffer wrappers and
        // the legacy handlers keep their in-place continuation.
        assert_eq!(
            fast_call_source.matches("commit_fast_ipc_call_handoff_direct(").count()
                + source.matches("commit_fast_ipc_call_handoff_direct(").count(),
            1
        );
        assert_eq!(
            fast_call_source.matches("commit_block_and_yield_direct(").count()
                + source.matches("commit_block_and_yield_direct(").count(),
            1
        );
    }

    #[test]
    fn invalid_register_shape_rejects_before_identity_and_clears_outputs() {
        for operation in [
            SYS_RUSTOS_IPC_REGISTER_CALL,
            SYS_RUSTOS_IPC_REGISTER_RECV,
            SYS_RUSTOS_IPC_REGISTER_REPLY_RECV,
            SYS_RUSTOS_IPC_REGISTER_REPLY,
        ] {
            // SAFETY: SyscallFrame is plain u64 words; all-zero is a valid initial image.
            let mut frame: SyscallFrame = unsafe { core::mem::zeroed() };
            frame.rax = operation;
            frame.rsi = 17;
            frame.rdx = u64::MAX;
            frame.r10 = u64::MAX;
            frame.r8 = u64::MAX;
            frame.r9 = u64::MAX;
            assert_eq!(dispatch(&mut frame) as i64, -LINUX_EINVAL);
            assert_eq!(
                (frame.rdx, frame.r10, frame.r8, frame.r9, frame.rsi),
                (0, 0, 0, 0, 0)
            );
        }
    }

    #[test]
    fn register_output_has_exact_bytes_metadata_and_no_stale_tail() {
        // SAFETY: SyscallFrame is all u64 words, so zero is a valid initial image.
        let mut frame: SyscallFrame = unsafe { core::mem::zeroed() };
        assert_eq!(
            write_register_result(&mut frame, &[0xaa; 9], 17, 23, 42),
            Ok(9)
        );
        assert_eq!(frame.rdx, 0xaaaa_aaaa_aaaa_aaaa);
        assert_eq!(frame.r10, 0xaa);
        assert_eq!((frame.r8, frame.r9, frame.rsi), (17, 23, 42));
        clear_register_result(&mut frame);
        assert_eq!(
            (frame.rdx, frame.r10, frame.r8, frame.r9, frame.rsi),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(
            write_register_result(&mut frame, &[0; 17], 1, 2, 3),
            Err(LINUX_EOVERFLOW)
        );
        assert_eq!(frame.r8, 0);
    }

    #[test]
    fn register_reply_paths_record_rejected_replies() {
        let source = include_str!("registers.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap();
        let reply_recv = source.split_once("fn reply_receive(").unwrap().1
            .split_once("fn reply_only(").unwrap().0;
        let reply_only = source.split_once("fn reply_only(").unwrap().1;
        assert_eq!(
            reply_recv.matches("record_ipc_reply_rejection(").count(),
            2,
            "both fast and queued rejection branches in register reply-recv must record rejections"
        );
        assert_eq!(
            reply_only.matches("record_ipc_reply_rejection(").count(),
            2,
            "both fast and queued rejection branches in register reply-only must record rejections"
        );
    }
}
