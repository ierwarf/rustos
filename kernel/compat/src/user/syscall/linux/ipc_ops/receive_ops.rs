//! Synchronous and non-blocking IPC receive paths and kernel notify endpoint waits.
//!
//! - **Owner:** `kernel-compat` owns receive buffer preparation, blocking
//!   wait loops, deferred fast-reply forwarding into receives, and kernel
//!   notify-endpoint wait custody; the IPC runtime owns endpoint queues.
//! - **Boundary:** endpoint handles, user output buffers, capacities, and
//!   bounded deadlines come from untrusted callers and are validated before
//!   dequeuing or arming.
//! - **Lifecycle:** arm the scheduler block before publishing the receive
//!   waiter, consume any deferred fast reply at most once per block commit,
//!   and withdraw sleep/endpoint waiters on every non-committed exit.
//! - **Concurrency:** a wake-before-commit retry clears `deferred_fast_reply`
//!   so a single reply wake is never consumed twice; net-register parks save
//!   and restore `RX_WAITER` custody across direct blocks.
//! - **Failure:** invalid buffers, foreign owners, exhausted slots, or
//!   expired bounds return typed errnos without dropping caller descriptors.
//! - **Forbidden:** no unbounded waiter leak on timeout/abort, no double
//!   consumption of a deferred fast reply, and no unvalidated output copyout.
//! - **Evidence:** `ipc-call`, `endpoint-lifecycle`, and
//!   `synchronous-ipc-handoff`.

use super::*;
use super::fast_reply;
use super::handle_receive;


pub(in crate::user::syscall::linux) fn read_retained_user_struct_as<T: Copy + Default>(
    retained: &multitask::RetainedCurrentUserAddressSpace,
    ptr: u64,
) -> LinuxResult<T> {
    usermem::with_retained_user_access(retained, |user| user.read_struct::<T>(ptr))
        .map_err(address_space_error_to_linux_errno)?
        .map_err(user_pointer_error_to_linux_errno)
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_recv(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> u64 {
    ipc_trace!(
        "ipc recv start: endpoint={} request_ptr={:#x} request_capacity={} reply_cap_ptr={:#x}",
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr
    );
    linux_result((|| {
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) =
            prepare_recv_buffers(endpoint, request_ptr, request_capacity, reply_cap_ptr, None, None)?;
        let outputs = handle_receive::ReceiveOutputs::new(
            &retained_mm,
            request_ptr,
            reply_cap_ptr,
            None,
            None,
        );
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint,
            task_id,
            request_capacity,
            None,
            None,
            ReceiveDestination::UserWithHandles(outputs),
        )
        .map(|(received, _yielded)| received as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_try_recv(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> u64 {
    ipc_trace!(
        "ipc try recv start: endpoint={} request_ptr={:#x} request_capacity={} reply_cap_ptr={:#x}",
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr
    );
    linux_result(
        recv_endpoint_once(endpoint, request_ptr, request_capacity, reply_cap_ptr)
            .map(|received| received as u64),
    )
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_try_recv_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> u64 {
    // Sender identity is metadata on a receive capability, not rootd policy.
    // `recv_endpoint_once_with_sender` re-authorizes the exact endpoint owner
    // before exposing either request bytes or kernel-stamped caller identity.
    linux_result(
        recv_endpoint_once_with_sender(
            endpoint,
            request_ptr,
            request_capacity,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
        )
        .map(|received| received as u64),
    )
}

pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_recv_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> u64 {
    linux_result((|| {
        let (endpoint, task_id, _process_id, request_capacity, retained_mm) =
            prepare_recv_buffers(
                endpoint,
                request_ptr,
                request_capacity,
                reply_cap_ptr,
                Some((sender_pid_ptr, sender_tid_ptr)),
                None,
            )?;
        recv_with_sender_blocking_prepared(
            endpoint,
            task_id,
            &retained_mm,
            request_ptr,
            request_capacity,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
            None,
        )
        .map(|(received, _yielded)| received as u64)
        .map_err(|(errno, _yielded)| errno)
    })())
}

/// Receive one request, or give up once `timeout_ms` has passed.
///
/// # Why `EAGAIN` and not `ETIMEDOUT`
/// An expired budget here means precisely what an empty `IPC_TRY_RECV` means:
/// nothing was queued. Callers of this syscall are supervisors that alternate
/// between draining an endpoint and servicing other sources, so the empty
/// answer has to be the same errno they already handle, or every one of them
/// grows a second "nothing happened" branch that is easy to get wrong.
/// `ETIMEDOUT` stays reserved for the *call* side, where a deadline means a
/// peer failed to answer and the reply identity had to be cancelled.
pub(in crate::user::syscall::linux) fn syscall_linux_rustos_ipc_recv_with_sender_bounded(
    args_ptr: u64,
    timeout_ms: u64,
    with_net: bool,
) -> u64 {
    use kernel_io_manager::api::network::PacketProgress;
    use rustos_user_abi::syscall::{NET_RECV_EVENT_PENDING, NET_RECV_WAIT_STREAM_TX_ONLY, NET_RECV_WAIT_TX_SPACE};

    linux_result((|| {
        let tx_space = with_net && timeout_ms & NET_RECV_WAIT_TX_SPACE != 0;
        let stream_only = with_net && timeout_ms & NET_RECV_WAIT_STREAM_TX_ONLY != 0;
        if stream_only && tx_space { return Err(LINUX_EINVAL); }
        let timeout_ms = if with_net {
            timeout_ms & !(NET_RECV_WAIT_TX_SPACE | NET_RECV_WAIT_STREAM_TX_ONLY)
        } else { timeout_ms };
        if !bounded_ipc_call_timeout_is_valid(timeout_ms) {
            return Err(LINUX_EINVAL);
        }
        if with_net {
            super::marshal::require_service_capability(rustos_user_abi::syscall::ServiceCapability::NetPolicy)?;
        }
        let retained_mm =
            usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?;
        let args: rustos_user_abi::syscall::IpcRecvWithSenderArgs =
            read_retained_user_struct_as(&retained_mm, args_ptr)?;
        let (endpoint, task_id, process_id, request_capacity, retained_mm) =
            prepare_recv_with_sender_retained(
                args.endpoint,
                args.request_ptr,
                args.request_capacity,
                args.reply_cap_ptr,
                args.sender_pid_ptr,
                args.sender_tid_ptr,
                retained_mm,
            )?;
        let deadline_at = service_ipc_deadline_after(timeout_ms);
        let net_publication = if with_net {
            let publication = service_publication(linux_abi::IPC_SERVICE_NETD)
                .filter(|&(_, owner, _)| owner == process_id)
                .ok_or(LINUX_EPERM)?;
            if publication.0 != endpoint.raw() && !stream_only {
                return Err(LINUX_EPERM);
            }
            Some(publication)
        } else { None };
        let tx_epoch = net_publication
            .filter(|_| super::stream_tx::enabled() || super::stream_tx::udp::enabled())
            .map(|(_, _, epoch)| (epoch, endpoint.raw()));
        let net_wait = if let Some(expected) = net_publication.filter(|_| !stream_only) {
            let progress = if tx_space { PacketProgress::TransmitSpace } else { PacketProgress::Receive };
            kernel_io_manager::api::network::prepare_endpoint_net_wait(progress, || {
                service_publication(linux_abi::IPC_SERVICE_NETD) == Some(expected)
                    && !multitask::is_user_process_exiting(process_id)
            }).map_err(|err| match err {
                // A live predecessor's claim is not a progress/expiry event.
                kernel_io_manager::api::network::PacketError::Busy => LINUX_EBUSY,
                _ => super::broker_ops::packet_error_to_linux_errno(err),
            })?
        } else {
            None
        };
        recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
            endpoint, task_id, request_capacity, Some(deadline_at), None,
            ReceiveDestination::User {
                retained_mm: &retained_mm,
                request_ptr: args.request_ptr,
                reply_cap_ptr: args.reply_cap_ptr,
                sender_pid_ptr: args.sender_pid_ptr,
                sender_tid_ptr: args.sender_tid_ptr,
                net_wait: net_wait.as_ref(),
                tx_epoch,
            },
        )
        .map(|(received, _yielded)| {
            let net_pending = net_wait.as_ref().is_some_and(|wait| wait.ready())
                || tx_epoch.is_some_and(|(epoch, ep)| {
                    super::stream_tx::has_ready_for_endpoint(epoch, ep)
                });
            received as u64 | if net_pending { NET_RECV_EVENT_PENDING } else { 0 }
        })
        .map_err(|(errno, _yielded)| errno)
    })())
}

pub(in crate::user::syscall::linux) fn prepare_recv_with_sender_retained(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
    retained_mm: multitask::RetainedCurrentUserAddressSpace,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    prepare_recv_buffers(
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr,
        Some((sender_pid_ptr, sender_tid_ptr)),
        Some(retained_mm),
    )
}

pub(in crate::user::syscall::linux) fn prepare_recv_buffers(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender: Option<(u64, u64)>,
    retained_mm: Option<multitask::RetainedCurrentUserAddressSpace>,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    let retained_mm = match retained_mm {
        Some(mm) => mm,
        None => usermem::current_user_address_space().map_err(address_space_error_to_linux_errno)?,
    };
    let (endpoint, task_id, process_id, request_capacity, retained_mm) =
        prepare_recv_identity(endpoint, request_capacity, retained_mm)?;
    let mut buffers = [
        (request_ptr, request_capacity),
        (reply_cap_ptr, size_of::<u64>()),
        (0, 0),
        (0, 0),
    ];
    let count = if let Some((sender_pid_ptr, sender_tid_ptr)) = sender {
        buffers[2] = (sender_pid_ptr, size_of::<u64>());
        buffers[3] = (sender_tid_ptr, size_of::<u64>());
        4
    } else {
        2
    };
    usermem::validate_retained_user_write_buffers(&retained_mm, &buffers[..count])
        .map_err(user_pointer_error_to_linux_errno)?;
    Ok((endpoint, task_id, process_id, request_capacity, retained_mm))
}

fn prepare_recv_identity(
    endpoint: u64,
    request_capacity: u64,
    retained_mm: multitask::RetainedCurrentUserAddressSpace,
) -> Result<
    (
        KernelEndpointHandle,
        u64,
        u64,
        usize,
        multitask::RetainedCurrentUserAddressSpace,
    ),
    i64,
> {
    let endpoint = KernelEndpointHandle::from_raw(endpoint);
    let task_id = retained_mm.thread_id();
    let process_id = retained_mm.process_id();
    kernel_ipc_runtime::api::authorize_endpoint_receiver_for_process(endpoint, process_id)
        .map_err(ipc_error_to_linux_errno)?;
    let request_capacity = usize::try_from(request_capacity).map_err(|_| LINUX_EINVAL)?;
    if request_capacity > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    Ok((endpoint, task_id, process_id, request_capacity, retained_mm))
}

#[allow(clippy::too_many_arguments)]
fn recv_with_sender_blocking_prepared(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    request_ptr: u64,
    request_capacity: usize,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
    deadline_at: Option<Deadline>,
) -> Result<(usize, bool), (i64, bool)> {
    recv_with_sender_blocking_prepared_inner::<{ kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES }>(
        endpoint,
        task_id,
        request_capacity,
        deadline_at,
        None,
        ReceiveDestination::User {
            retained_mm,
            request_ptr,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
            net_wait: None,
            tx_epoch: None,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::user::syscall::linux) fn recv_with_sender_blocking_prepared_inner<const N: usize>(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    request_capacity: usize,
    deadline_at: Option<Deadline>,
    mut deferred_fast_reply: Option<fast_reply::DeferredFastReply>,
    mut destination: ReceiveDestination<'_>,
) -> Result<(usize, bool), (i64, bool)> {
    // An unfused `REPLY` left its caller wake for this task's next receive: it rides
    // this receive's block exactly as a fused `REPLY_RECV`'s reply does.
    if deferred_fast_reply.is_none()
        && let Some((reply, completion)) = multitask::take_deferred_fast_ipc_reply()
    {
        deferred_fast_reply = Some(fast_reply::DeferredFastReply::new(reply, completion));
    }

    #[cfg(rustos_kcov)]
    kernel_ps::api::detach_proxy_kcov_current_task();

    let mut yielded = false;
    let take_mark = server_phase_mark();
    loop {
        use kernel_ipc_runtime::api::endpoint::{self, EndpointReceivePayload};
        // After a handoff, check BOTH the addressed frame and the ordinary
        // priority queue under one endpoint guard. No enrollment or latch
        // consumption here. A miss still requires arm + atomic recheck.
        let ready = yielded.then(|| {
            endpoint::receive_or_wait_inline_payload::<N>(
                endpoint, task_id, request_capacity, destination.handle_capacity(), false,
            )
        });
        let received = if let Some(result) = ready.filter(|r| !matches!(r, Ok(EndpointReceivePayload::Empty))) {
            result
        } else {
            if !multitask::arm_block_current_task_on_endpoint(endpoint.raw()) {
                if endpoint.raw() == 0 || multitask::current_task_id() != Some(task_id) {
                    return Err((LINUX_EINVAL, yielded));
                }
                multitask::yield_now();
                yielded = true;
                continue;
            }
            let may_wait = !destination.is_try_only()
                && deadline_at.is_none_or(|deadline| !deadline.reached())
                && !destination.net_wait().is_some_and(|wait| wait.arm_and_check())
                && !destination.stream_tx_ready();
            // Only bounded receives may return EAGAIN on owner notification.
            let result = if deadline_at.is_some() {
                endpoint::receive_or_wait_notifiable_inline_payload::<N>(
                    endpoint, task_id, request_capacity, destination.handle_capacity(), may_wait,
                )
            } else {
                endpoint::receive_or_wait_inline_payload::<N>(
                    endpoint, task_id, request_capacity, destination.handle_capacity(), may_wait,
                )
            };
            if !matches!(result, Ok(EndpointReceivePayload::Waiting)) {
                let _ = multitask::cancel_block_current_task();
            }
            result
        };
        match received {
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Fast(received)) => {
                note_fast_ipc(IpcFastCounter::ReceiverTaken);
                let caller_task_id = received.caller_task_id;
                let write_mark = charge_server_phase(IpcServerPhase::RecvTake, take_mark);
                let result = destination
                    .write_fast(received)
                    .map_err(|errno| (errno, yielded));
                let _ = charge_server_phase(IpcServerPhase::RecvWrite, write_mark);
                if result.is_ok() {
                    #[cfg(rustos_kcov)]
                    kernel_ps::api::attach_proxy_kcov_for_ipc(caller_task_id, task_id);
                }
                return result.map(|received| (received, yielded));
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Queued((
                reply,
                request,
                handles,
                caller_task_id,
            ))) => {
                let write_mark = charge_server_phase(IpcServerPhase::RecvTake, take_mark);
                if let Err(errno) = destination.write_queued_handles(reply, &request, &handles, caller_task_id) {
                    drop_transfer_descriptors(handles.as_slice());
                    return Err((errno, yielded));
                }
                let _ = charge_server_phase(IpcServerPhase::RecvWrite, write_mark);
                #[cfg(rustos_kcov)]
                kernel_ps::api::attach_proxy_kcov_for_ipc(caller_task_id, task_id);
                let _ = multitask::inherit_ipc_priority(reply.raw(), caller_task_id, task_id);
                return Ok((request.len(), yielded));
            }
            // Expiry disables waiter publication, not delivery of a request
            // already queued. The non-waiting branch above withdrew the arm.
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Empty) => {
                return Err((LINUX_EAGAIN, yielded));
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting) => {
                if let Some(deadline) = deadline_at {
                    if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
                        // Leaving the receiver waiter published while abandoning
                        // the block would let a sender hand this endpoint's next
                        // request to a task that is not waiting for it, and no
                        // other receiver would be woken. Withdraw it first.
                        kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                        let _ = multitask::cancel_block_current_task();
                        return Err((LINUX_EBUSY, yielded));
                    }
                }
                let committed = match destination.direct_frame() {
                    Some(frame) => {
                        let parked_wait = destination.arm_parked_net_wait();
                        if let Some((tx_epoch, with_net)) = destination.net_park_params() {
                            // SAFETY: `net_receive`/`net_reply_receive` own no guards
                            // below the syscall frame; `parked_wait` retains `RX_WAITER`
                            // custody if the direct block commits.
                            unsafe {
                                park_register_net_recv(
                                    frame,
                                    endpoint.raw(),
                                    deadline_at,
                                    tx_epoch,
                                    with_net,
                                    parked_wait,
                                );
                            }
                        } else {
                            // SAFETY: `receive`/`reply_receive` own no guards below the frame.
                            unsafe {
                                park_register_recv(frame, endpoint.raw());
                            }
                        }
                        let outcome = if let Some(deferred) = deferred_fast_reply.as_mut() {
                            // SAFETY: `deferred` was just taken out once for this direct commit.
                            unsafe {
                                deferred.commit_block_and_yield_direct(
                                    crate::user::syscall::fast_ipc_parked_resume_address(),
                                    crate::user::syscall::register_ipc_frame_address(&*frame),
                                )
                            }
                        } else {
                            assert!(
                                destination.is_net_register() || deadline_at.is_none(),
                                "register receive park needs an unbounded or net-register receive"
                            );
                            // SAFETY: register receive owns only scalar state here.
                            unsafe {
                                multitask::commit_block_current_task_direct(
                                    crate::user::syscall::fast_ipc_parked_resume_address(),
                                    crate::user::syscall::register_ipc_frame_address(&*frame),
                                )
                            }
                        };
                        destination.restore_parked_net_wait(task_id, parked_wait);
                        outcome
                    }
                    None => {
                        if let Some(deferred) = deferred_fast_reply.as_mut() {
                            deferred.commit_block_and_yield()
                        } else {
                            multitask::commit_block_current_task_and_yield()
                        }
                    }
                };
                // The commit consumed (or immediately settled) the deferred
                // reply. A wake-before-commit retry must not consume it twice.
                deferred_fast_reply = None;
                if deadline_at.is_some() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    // A sender that woke this task already popped it from the
                    // endpoint's receiver list; a timer wake did not. Withdraw
                    // unconditionally - the second removal is a no-op, while a
                    // missed one is a permanently misrouted wake.
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                }
                match committed {
                    Some(true) => {
                        yielded = true;
                        if let Some(wait) = destination.net_wait() {
                            wait.note_parked_wake();
                        }
                    }
                    Some(false) => {
                        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'c', 0, task_id);
                        continue;
                    }
                    None => {
                        kernel_ipc_runtime::api::endpoint::note_endpoint_event(endpoint, b'N', 0, task_id);
                        kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                        let _ = multitask::cancel_block_current_task();
                        return Err((LINUX_EINVAL, yielded));
                    }
                }
            }
            Err(err) => return Err((ipc_error_to_linux_errno(err), yielded)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::user::syscall::linux) enum NotifyWaitOutcome {
    Notified,
    TimedOut,
    Aborted,
}

/// RAII owner for a kernel-created `EndpointOwner::KernelNotify` endpoint.
///
/// Destroys the endpoint on drop and wakes any waiting receivers strictly
/// after the endpoint table lock is released.
pub(in crate::user::syscall::linux) struct KernelNotifyEndpointGuard {
    endpoint: KernelEndpointHandle,
    process_id: u64,
}

impl KernelNotifyEndpointGuard {
    pub(in crate::user::syscall::linux) fn new(
        process_id: u64,
        allowed_services: &[u64],
    ) -> Result<Self, kernel_ipc_runtime::api::IpcError> {
        let endpoint = kernel_ipc_runtime::api::create_kernel_notify_endpoint(process_id)?;
        let guard = Self {
            endpoint,
            process_id,
        };
        for &service_id in allowed_services {
            kernel_ipc_runtime::api::allow_notify_service_for_kernel_notify(
                guard.endpoint,
                process_id,
                service_id,
            )?;
        }
        Ok(guard)
    }

    pub(in crate::user::syscall::linux) fn handle(&self) -> KernelEndpointHandle {
        self.endpoint
    }

    pub(in crate::user::syscall::linux) fn endpoint_handle(&self) -> u64 {
        self.endpoint.raw()
    }
}

impl Drop for KernelNotifyEndpointGuard {
    fn drop(&mut self) {
        if let Ok(wake_set) = kernel_ipc_runtime::api::destroy_endpoint(
            self.endpoint,
            kernel_ipc_runtime::api::EndpointOwner::KernelNotify {
                process_id: self.process_id,
            },
        ) {
            for &receiver_task_id in wake_set.receivers() {
                let _ = multitask::wake_task(receiver_task_id);
            }
        }
    }
}

/// Waits on a kernel-owned notify endpoint until a provider latches a
/// notification, `deadline_ns` is reached, or `should_abort()` returns `true`.
///
/// Reuses the scheduler-arm-before-waiter-publication order from
/// `recv_with_sender_blocking_prepared_inner` so a concurrent notification is
/// never lost, and withdraws both the sleep timer and endpoint waiter on every
/// exit path.
pub(in crate::user::syscall::linux) fn wait_for_endpoint_notify_until(
    endpoint: KernelEndpointHandle,
    deadline_ns: u64,
    mut should_abort: impl FnMut() -> bool,
) -> NotifyWaitOutcome {
    let deadline = Deadline::at_monotonic_nanos(deadline_ns);
    if should_abort() {
        return NotifyWaitOutcome::Aborted;
    }
    if deadline.reached() {
        return NotifyWaitOutcome::TimedOut;
    }
    let Some(task_id) = multitask::current_task_id() else {
        return NotifyWaitOutcome::Aborted;
    };
    loop {
        if should_abort() {
            return NotifyWaitOutcome::Aborted;
        }
        if deadline.reached() {
            return NotifyWaitOutcome::TimedOut;
        }
        if !multitask::arm_block_current_task_on_endpoint(endpoint.raw()) {
            if endpoint.raw() == 0 || multitask::current_task_id() != Some(task_id) {
                return NotifyWaitOutcome::Aborted;
            }
            multitask::yield_now();
            continue;
        }
        let received = kernel_ipc_runtime::api::endpoint::receive_or_wait_notifiable_inline_payload::<
            { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
        >(endpoint, task_id, 0, 0, true);
        if !matches!(
            &received,
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting)
        ) {
            let _ = multitask::cancel_block_current_task();
        }
        match received {
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Empty) => {
                // `may_wait` was true, so `Empty` means the latched
                // notification was consumed under the endpoint slot guard.
                return NotifyWaitOutcome::Notified;
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Waiting) => {
                if should_abort() {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::Aborted;
                }
                if deadline.reached() {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::TimedOut;
                }
                if !crate::arch::rtc::arm_sleep_waiter_until(task_id, deadline) {
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return if should_abort() {
                        NotifyWaitOutcome::Aborted
                    } else {
                        NotifyWaitOutcome::TimedOut
                    };
                }
                if should_abort() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::Aborted;
                }
                if deadline.reached() {
                    crate::arch::rtc::disarm_sleep_waiter(task_id);
                    kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                    let _ = multitask::cancel_block_current_task();
                    return NotifyWaitOutcome::TimedOut;
                }
                let committed = multitask::commit_block_current_task_and_yield();
                crate::arch::rtc::disarm_sleep_waiter(task_id);
                kernel_ipc_runtime::api::remove_endpoint_waiter_for_task(endpoint, task_id);
                match committed {
                    Some(true) | Some(false) => continue,
                    None => {
                        let _ = multitask::cancel_block_current_task();
                        return NotifyWaitOutcome::Aborted;
                    }
                }
            }
            Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Fast(_))
            | Ok(kernel_ipc_runtime::api::endpoint::EndpointReceivePayload::Queued(_)) => {
                // KernelNotify endpoints carry no messages; treat any unexpected
                // delivery as a wake hint so the caller re-polls.
                return NotifyWaitOutcome::Notified;
            }
            Err(_) => return NotifyWaitOutcome::Aborted,
        }
    }
}

fn recv_endpoint_once(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
) -> Result<usize, i64> {
    recv_endpoint_once_inner(endpoint, request_ptr, request_capacity, reply_cap_ptr, None)
}

pub(in crate::user::syscall::linux) fn write_fast_endpoint_request_with_sender<const N: usize>(
    received: kernel_ipc_runtime::api::FastEndpointReceived<N>,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    request_ptr: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> Result<usize, i64> {
    let (sender_pid, sender_tid) = (received.caller_process_id, received.caller_task_id);
    let request = received.bytes();
    let reply = received.reply.raw().to_ne_bytes();
    let pid = sender_pid.to_ne_bytes();
    let tid = sender_tid.to_ne_bytes();
    usermem::write_retained_user_bytes_batch(
        retained_mm,
        &[
            (request_ptr, request),
            (reply_cap_ptr, &reply),
            (sender_pid_ptr, &pid),
            (sender_tid_ptr, &tid),
        ],
    )
    .map_err(user_pointer_error_to_linux_errno)?;
    Ok(received.request_len)
}

fn recv_endpoint_once_with_sender(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
) -> Result<usize, i64> {
    recv_endpoint_once_inner(
        endpoint,
        request_ptr,
        request_capacity,
        reply_cap_ptr,
        Some((sender_pid_ptr, sender_tid_ptr)),
    )
}

fn recv_endpoint_once_inner(
    endpoint: u64,
    request_ptr: u64,
    request_capacity: u64,
    reply_cap_ptr: u64,
    sender: Option<(u64, u64)>,
) -> Result<usize, i64> {
    use kernel_ipc_runtime::api::endpoint::EndpointReceive;

    // Admit output ranges once, write them once; see `MAX_RECEIVE_BINDS`.
    let _bind_budget = work_budget::declare(LockClass::ProcessState, MAX_RECEIVE_BINDS);
    let (endpoint, receiver_task_id, _process_id, request_capacity, retained_mm) =
        prepare_recv_buffers(endpoint, request_ptr, request_capacity, reply_cap_ptr, sender, None)?;
    let outputs = handle_receive::ReceiveOutputs::new(
        &retained_mm,
        request_ptr,
        reply_cap_ptr,
        sender,
        None,
    );
    #[cfg(rustos_kcov)]
    kernel_ps::api::detach_proxy_kcov_current_task();
    match kernel_ipc_runtime::api::endpoint::receive_or_wait_inline::<
        { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
    >(endpoint, receiver_task_id, request_capacity, 0, false)
    {
        Ok(EndpointReceive::Fast(received)) => {
            note_fast_ipc(IpcFastCounter::ReceiverTaken);
            let caller_task_id = received.caller_task_id;
            let len = outputs.write_fast(received)?;
            #[cfg(rustos_kcov)]
            kernel_ps::api::attach_proxy_kcov_for_ipc(caller_task_id, receiver_task_id);
            Ok(len)
        }
        Ok(EndpointReceive::Queued((reply, request, _handles, caller_task_id))) => {
            let len = outputs.write_queued(reply, &request, &[], caller_task_id)?;
            #[cfg(rustos_kcov)]
            kernel_ps::api::attach_proxy_kcov_for_ipc(caller_task_id, receiver_task_id);
            let _ = multitask::inherit_ipc_priority(reply.raw(), caller_task_id, receiver_task_id);
            Ok(len)
        }
        Ok(EndpointReceive::Empty) => Err(LINUX_EAGAIN),
        Ok(EndpointReceive::Waiting) => unreachable!("non-blocking receive never waits"),
        Err(err) => Err(ipc_error_to_linux_errno(err)),
    }
}
