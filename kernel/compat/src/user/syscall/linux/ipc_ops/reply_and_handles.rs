//! Reply completion and handle-bearing IPC call/receive/reply syscalls.
//!
//! - **Owner:** `kernel-compat` owns syscall envelopes for reply publication
//!   and handle-bearing call/receive/reply operations; transfer custody lives
//!   in `transfer_handles` and queue/reply mechanics in the IPC runtime.
//! - **Boundary:** user descriptor arrays, output pointers, lengths, and
//!   reply capabilities are untrusted and validated before descriptor export
//!   or request publication.
//! - **Lifecycle:** validate output ranges before exporting handles or
//!   publishing requests; on any failure after export or receive, return
//!   uninstalled descriptors to the deferred-drop owner.
//! - **Concurrency:** fast replies publish completion before deferred
//!   reschedule; queued replies transfer custody once and record rejections.
//! - **Failure:** invalid shapes, foreign reply handles, capacity overflow,
//!   or timeout return typed errnos without leaking exported descriptors.
//! - **Forbidden:** no descriptor publication before output copyout and no
//!   leaked handle on copy/publish error.
//! - **Evidence:** `ipc-call`, `endpoint-lifecycle`, and
//!   `commercial-envelope`.

use super::*;
use super::handle_receive;


pub(in crate::user::syscall::linux) fn validate_call_shape(request_len: u64, reply_capacity: u64) -> LinuxResult<(usize, usize)> {
    let request_len = usize::try_from(request_len).map_err(|_| LINUX_EINVAL)?;
    if request_len == 0 || request_len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    let reply_capacity = usize::try_from(reply_capacity).map_err(|_| LINUX_EINVAL)?;
    Ok((request_len, reply_capacity))
}

#[allow(clippy::too_many_arguments)]
pub(in crate::user::syscall::linux) fn finish_ipc_call_response(
    kind: &str,
    endpoint: u64,
    request_len: usize,
    response: &[u8],
    reply_handles: &[KernelTransferredHandle],
    reply_ptr: u64,
    reply_capacity: usize,
    handle_outputs: Option<(u64, u64, usize)>,
    start_ticks: u64,
    copy_ticks: u64,
    export_ticks: u64,
    send_ticks: u64,
    wait_ticks: u64,
) -> LinuxResult<u64> {
    let write_mark = phase_mark();
    if response.len() > reply_capacity {
        drop_transfer_descriptors(reply_handles);
        return Err(LINUX_EOVERFLOW);
    }
    if let Some((recv_fds_ptr, recv_fd_count_ptr, recv_fd_capacity)) = handle_outputs {
        if recv_fd_capacity < reply_handles.len() {
            drop_transfer_descriptors(reply_handles);
            return Err(LINUX_EOVERFLOW);
        }
        if reply_handles.is_empty() {
            let zero = 0_u16.to_ne_bytes();
            let mut writes = [(recv_fd_count_ptr, zero.as_slice()), (0, &[])];
            let count = if response.is_empty() {
                1
            } else {
                writes[1] = (reply_ptr, response);
                2
            };
            usermem::write_current_user_bytes_batch(&writes[..count])
                .map_err(user_pointer_error_to_linux_errno)?;
        } else {
            validate_received_handle_outputs(recv_fds_ptr, recv_fd_count_ptr, reply_handles.len())
                .inspect_err(|_| drop_transfer_descriptors(reply_handles))?;
            if let Err(errno) =
                install_received_handles_with_copyout(reply_handles, |fds, count| {
                    let count_bytes = count.to_ne_bytes();
                    let mut writes = [
                        (recv_fds_ptr, received_fd_bytes(fds)),
                        (recv_fd_count_ptr, count_bytes.as_slice()),
                        (0, &[]),
                    ];
                    let write_count = if response.is_empty() {
                        2
                    } else {
                        writes[2] = (reply_ptr, response);
                        3
                    };
                    usermem::write_current_user_bytes_batch(&writes[..write_count])
                        .map_err(user_pointer_error_to_linux_errno)
                })
            {
                drop_transfer_descriptors(reply_handles);
                return Err(errno);
            }
        }
    } else if !response.is_empty() {
        write_user_bytes_as(reply_ptr, response)?;
    }
    let write_ticks = crate::arch::rtc::ticks();
    if handle_outputs.is_none() {
        let _ = charge_phase(IpcCallPhase::WriteResponse, write_mark);
    }
    log_slow_ipc_call(
        kind,
        endpoint,
        start_ticks,
        copy_ticks,
        export_ticks,
        send_ticks,
        wait_ticks,
        write_ticks,
        request_len,
        response.len(),
    );
    Ok(response.len() as u64)
}



pub(in crate::user::syscall::linux) fn complete_and_publish_queued_reply(
    kind: &str,
    reply: u64,
    receiver_process_id: u64,
    response_len: usize,
    start_ticks: u64,
    copy_ticks: u64,
    publish_mark: u64,
    complete: impl FnOnce() -> Result<kernel_ipc_runtime::api::ReplyCompletion, kernel_ipc_runtime::api::IpcError>,
    publish_wake: impl FnOnce(kernel_ipc_runtime::api::ReplyCompletion) -> bool,
) -> LinuxResult<()> {
    let completion = complete().map_err(|err| {
        record_ipc_reply_rejection(reply, receiver_process_id, err);
        ipc_error_to_linux_errno(err)
    })?;
    let reply_ticks = crate::arch::rtc::ticks();
    let wake_mark = charge_server_phase(IpcServerPhase::ReplyPublish, publish_mark);
    // Direct hand-back to the caller: the service is about to wait on its
    // endpoint again, so donate the remaining quantum to the original caller
    // instead of round-robining away from a freshly-completed reply.
    if publish_wake(completion) {
        // The common syscall tail consumes this request with IF enabled. The
        // shared synchronous IPC FIFO is burst-bounded, so direct hand-back
        // cannot erase the scheduler's overdue-task fairness turn.
        multitask::request_deferred_reschedule();
    }
    #[cfg(rustos_ipc_phase_profile)]
    kernel_ipc_runtime::api::endpoint::note_queued_reply_wake_returned(KernelReplyHandle::from_raw(reply));
    let _ = charge_server_phase(IpcServerPhase::ReplyWake, wake_mark);
    log_slow_ipc_reply(kind, reply, start_ticks, copy_ticks, reply_ticks, response_len);
    Ok(())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_reply(
    reply: u64,
    response_ptr: u64,
    response_len: u64,
) -> u64 {
    linux_unit_result((|| {
        let start_ticks = crate::arch::rtc::ticks();
        let publish_mark = server_phase_mark();
        let receiver_task_id = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        // A larger-than-inline response is staged once; a fast frame takes it into its
        // spill, and a queued reply object below reuses the same bytes.
        let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES];
        let mut inline_len: Option<usize> = None;
        let mut large_response = None;
        if let Ok(response_len) = usize::try_from(response_len)
            && response_len <= kernel_ipc_runtime::api::IPC_FAST_MAX_BYTES
        {
            let reply_handle = KernelReplyHandle::from_raw(reply);
            let completed = if response_len <= inline.len() {
                if response_len != 0 {
                    read_user_bytes_as(response_ptr, &mut inline[..response_len])?;
                }
                inline_len = Some(response_len);
                kernel_ipc_runtime::api::endpoint::complete_fast_reply_for_task(
                    reply_handle,
                    receiver_task_id,
                    &inline[..response_len],
                )
            } else {
                let bytes = large_response
                    .insert(copy_payload_from_user(response_ptr, response_len as u64)?);
                // The large response moves into the frame spill: no second
                // allocation or copy. On rejection it stays in `large_response`
                // for the queued path below.
                kernel_ipc_runtime::api::endpoint::complete_fast_reply_moving(
                    reply_handle,
                    receiver_task_id,
                    bytes,
                )
            };
        match completed {
                Ok(published) => {
                    note_fast_ipc(IpcFastCounter::ReplyPublished);
                    let wake_mark = charge_server_phase(IpcServerPhase::ReplyPublish, publish_mark);
                    if multitask::publish_fast_ipc_reply(reply, published.completion) {
                        multitask::request_deferred_reschedule();
                    }
                    let _ = charge_server_phase(IpcServerPhase::ReplyWake, wake_mark);
                    return published
                        .terminal_error
                        .map_or(Ok(()), |error| Err(ipc_error_to_linux_errno(error)));
                }
                Err(kernel_ipc_runtime::api::IpcError::InvalidHandle) => {}
                Err(error) => {
                    let receiver_process_id = multitask::current_user_process_id().unwrap_or(0);
                    record_ipc_reply_rejection(reply, receiver_process_id, error);
                    return Err(ipc_error_to_linux_errno(error));
                }
            }
        }
        if response_len != 0 && inline_len.is_none() && large_response.is_none() {
            large_response = Some(copy_payload_from_user(response_ptr, response_len)?);
        }
        let response_len_bytes = if let Some(len) = inline_len {
            len
        } else if let Some(ref bytes) = large_response {
            bytes.len()
        } else {
            0
        };
        let response_payload = if let Some(len) = inline_len {
            kernel_ipc_runtime::api::EndpointPayload::try_from_slice(&inline[..len])
                .map_err(ipc_error_to_linux_errno)?
        } else if let Some(bytes) = large_response {
            bytes
        } else {
            kernel_ipc_runtime::api::EndpointPayload::empty()
        };
        let copy_ticks = crate::arch::rtc::ticks();
        let receiver_process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        complete_and_publish_queued_reply(
            "reply",
            reply,
            receiver_process_id,
            response_len_bytes,
            start_ticks,
            copy_ticks,
            publish_mark,
            || {
                kernel_ipc_runtime::api::complete_endpoint_reply_payload_for_process_with_custody(
                    KernelReplyHandle::from_raw(reply),
                    receiver_process_id,
                    response_payload,
                )
            },
            |completion| multitask::publish_ipc_reply(reply, completion),
        )
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_call_with_handles(args_ptr: u64) -> u64 {
    syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr, SERVICE_IPC_TIMEOUT_MS)
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_call_with_handles_bounded(
    args_ptr: u64,
    timeout_ms: u64,
) -> u64 {
    if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
        return linux_errno(LINUX_EINVAL);
    }
    syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr, timeout_ms)
}

fn syscall_linux_rustos_ipc_call_with_handles_timeout(args_ptr: u64, timeout_ms: u64) -> u64 {
    linux_result((|| {
        let args: rustos_user_abi::syscall::IpcCallWithHandlesArgs = read_user_struct_as(args_ptr)?;
        if args.reserved0 != 0 {
            return Err(LINUX_EINVAL);
        }
        let (retained_mm, authorized_service_id) =
            authorize_current_process_ipc_call(args.endpoint)?;
        let (_request_len, declared_reply_capacity) =
            validate_call_shape(args.request_len, args.reply_capacity)?;
        let recv_fd_capacity = usize::from(args.recv_fd_capacity);
        if recv_fd_capacity > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
            || args.recv_fd_count_ptr == 0
            || (recv_fd_capacity != 0 && args.recv_fds_ptr == 0)
        {
            return Err(LINUX_EINVAL);
        }
        let call_deadline = service_ipc_deadline_after(timeout_ms);
        let start_ticks = crate::arch::rtc::ticks();
        let copy_mark = phase_mark();
        let request = copy_payload_from_user(args.request_ptr, args.request_len)?;
        let request_len_bytes = request.len();
        let copy_ticks = crate::arch::rtc::ticks();
        // Reject unusable reply outputs before any descriptor is exported or the
        // request is published; a published request cannot be un-executed.
        let val_mark = charge_phase(IpcCallPhase::CallHandlesCopyRequest, copy_mark);
        let output_buffers = [
            (args.reply_ptr, declared_reply_capacity),
            (args.recv_fd_count_ptr, size_of::<u16>()),
            (args.recv_fds_ptr, recv_fd_capacity * size_of::<i32>()),
        ];
        usermem::validate_retained_user_write_buffers(&retained_mm, &output_buffers)
            .map_err(user_pointer_error_to_linux_errno)?;
        // Reject incompatible attachments before exporting descriptors. The
        // runtime enqueue enforces the same immutable bound for kernel producers.
        let endpoint = KernelEndpointHandle::from_raw(args.endpoint);
        kernel_ipc_runtime::api::endpoint::validate_request_shape(
            endpoint,
            request_len_bytes,
            usize::from(args.send_fd_count),
        )
        .map_err(ipc_error_to_linux_errno)?;
        let export_mark = charge_phase(IpcCallPhase::CallValidateOutputs, val_mark);
        let reply_deadline = service_reply_deadline_for_authorized_service(
            authorized_service_id,
            request.as_slice(),
            timeout_ms,
        )
        .min(call_deadline);
        if reply_deadline_expired(reply_deadline) {
            return Err(LINUX_ETIMEDOUT);
        }
        let send_handles = if args.send_fd_count == 0 {
            Vec::new()
        } else {
            export_current_fds_for_ipc(args.send_fds_ptr, args.send_fd_count)?
        };
        let export_ticks = crate::arch::rtc::ticks();
        let enqueue_mark = charge_phase(IpcCallPhase::CallExportHandles, export_mark);
        let QueuedReply { response, handles: reply_handles, send_ticks } = match call_queued_and_wait_payload(
            endpoint,
            request,
            send_handles.as_slice(),
            recv_fd_capacity,
            reply_deadline,
            QueuedOrigin::Timed(timeout_ms),
        ) {
            Ok(done) => done,
            Err(errno) => {
                drop_transfer_descriptors(send_handles.as_slice());
                return Err(errno);
            }
        };
        let wait_ticks = crate::arch::rtc::ticks();
        let _ = charge_phase(IpcCallPhase::CallHandlesEnqueue, enqueue_mark);
        let install_mark = phase_mark();
        let finished = finish_ipc_call_response(
            "call-with-handles",
            args.endpoint,
            request_len_bytes,
            response.as_slice(),
            reply_handles.as_slice(),
            args.reply_ptr,
            declared_reply_capacity,
            Some((args.recv_fds_ptr, args.recv_fd_count_ptr, recv_fd_capacity)),
            start_ticks,
            copy_ticks,
            export_ticks,
            send_ticks,
            wait_ticks,
        );
        let _ = charge_phase(IpcCallPhase::CallInstallHandles, install_mark);
        finished
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_recv_with_handles(args_ptr: u64) -> u64 {
    linux_result((|| {
        let retained_mm =
            usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
        let args: rustos_user_abi::syscall::IpcRecvWithHandlesArgs =
            read_retained_user_struct_as(&retained_mm, args_ptr)?;
        if args.reserved0 != 0 || args.reserved1 != 0 {
            return Err(LINUX_EINVAL);
        }
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) = prepare_recv_buffers(
            args.endpoint,
            args.request_ptr,
            args.request_capacity,
            args.reply_cap_ptr,
            None,
            Some(retained_mm),
        )?;
        let handles = handle_receive::HandleOutputs {
            fds_ptr: args.recv_fds_ptr,
            count_ptr: args.recv_fd_count_ptr,
            capacity: usize::from(args.recv_fd_capacity),
        };
        handles.validate(&retained_mm)?;
        let outputs = handle_receive::ReceiveOutputs::new(
            &retained_mm,
            args.request_ptr,
            args.reply_cap_ptr,
            None,
            Some(handles),
        );
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            task_id,
            request_capacity,
            None,
            None,
            ReceiveDestination::UserWithHandles(outputs),
        )
        .map(|(len, _yielded)| len as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_reply_with_handles(args_ptr: u64) -> u64 {
    linux_unit_result((|| {
        let start_ticks = crate::arch::rtc::ticks();
        let publish_mark = server_phase_mark();
        let args: rustos_user_abi::syscall::IpcReplyWithHandlesArgs =
            read_user_struct_as(args_ptr)?;
        if args.reserved0 != 0 || args.reserved1 != 0 {
            return Err(LINUX_EINVAL);
        }
        let receiver_process_id = multitask::current_user_process_id().ok_or(LINUX_EINVAL)?;
        let response_len = usize::try_from(args.response_len).map_err(|_| LINUX_EINVAL)?;
        if response_len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES
            || usize::from(args.send_fd_count) > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES
            || (args.send_fd_count != 0 && args.send_fds_ptr == 0)
        {
            return Err(LINUX_EINVAL);
        }
        let response_payload = if response_len == 0 {
            kernel_ipc_runtime::api::EndpointPayload::empty()
        } else {
            copy_payload_from_user(args.response_ptr, args.response_len)?
        };
        let response_len_bytes = response_payload.len();
        let send_handles = if args.send_fd_count == 0 {
            Vec::new()
        } else {
            export_current_fds_for_ipc(args.send_fds_ptr, args.send_fd_count)?
        };
        let copy_ticks = crate::arch::rtc::ticks();
        if let Err(errno) = complete_and_publish_queued_reply(
            "reply-with-handles",
            args.reply_cap,
            receiver_process_id,
            response_len_bytes,
            start_ticks,
            copy_ticks,
            publish_mark,
            || {
                kernel_ipc_runtime::api::complete_endpoint_reply_with_handles_payload_for_process_with_custody(
                    KernelReplyHandle::from_raw(args.reply_cap),
                    receiver_process_id,
                    response_payload,
                    send_handles.as_slice(),
                )
            },
            |completion| multitask::publish_ipc_reply(args.reply_cap, completion),
        ) {
            drop_transfer_descriptors(send_handles.as_slice());
            return Err(errno);
        }
        Ok(())
    })())
}
