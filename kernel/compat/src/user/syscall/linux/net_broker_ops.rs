use super::*;

use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_BUFFER_BYTES, NET_BROKER_BATCH_MAX_FRAMES, NET_BROKER_BATCH_RX_OFFSET,
    NET_BROKER_BATCH_TX_OFFSET, NET_BROKER_OP_CLOSE_RING_MAP, NET_BROKER_OP_CLOSE_RING_WAKE,
    NET_BROKER_OP_JOB_SESSION_CHARGE, NET_BROKER_OP_JOB_SESSION_RELEASE,
    NET_BROKER_OP_PACKET_BATCH_MAP, NET_BROKER_OP_PACKET_LEASE_GRANT,
    NET_BROKER_OP_PACKET_LEASE_RESET, NET_BROKER_OP_PACKET_LEASE_REVOKE,
    NET_BROKER_OP_PACKET_RX_BATCH, NET_BROKER_OP_PACKET_RX_MODE, NET_BROKER_OP_PACKET_STATUS,
    NET_BROKER_OP_PACKET_TX_BATCH, NET_BROKER_OP_PACKET_TX_CAPS, NET_BROKER_OP_PACKET_HOST_SESSION,
    NET_BROKER_OP_PREPARE_SOCKET_CHARGED, NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION,
    NET_BROKER_OP_READINESS_MAP, NET_BROKER_OP_REGISTER_RX_BUFFER,
    NET_BROKER_OP_REGISTER_TX_BUFFER, NET_BROKER_OP_SOCKET_OPTIONS_MAP,
    NET_BROKER_OP_PREPARE_SOCKET_SEEDED, NET_BROKER_OP_STREAM_ATTACH, NET_BROKER_OP_STREAM_DETACH,
    NET_BROKER_OP_STREAM_SLOT_MAP, NET_BROKER_OP_STREAM_FUSE, NET_BROKER_OP_STREAM_UNFUSE,
    NET_BROKER_OP_STREAM_WAKE, NET_BROKER_OP_UDP_LOCAL_ROUTE, NET_BROKER_OP_UDP_RX_ATTACH,
    NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE, NET_BROKER_OP_UDP_RX_CONTROL, NET_BROKER_OP_UDP_RX_MAP,
    NetBrokerPrepareSocketPublication, RustosNetBrokerArgs, ServiceCapability, UdpLocalRouteWire,
    net_broker_socket_publication_shape_valid, net_broker_socket_seed_valid,
};

pub(super) fn syscall_linux_rustos_net_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let args: RustosNetBrokerArgs =
            require_capability_and_read_args(ServiceCapability::NetPolicy, args_ptr)?;
        if args.process_id == 0 || args.reserved0 != 0 || args.reserved1 != 0 {
            return Err(LINUX_EINVAL);
        }
        dispatch_net_broker(&args)
    })())
}

fn dispatch_net_broker(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    match args.op {
        NET_BROKER_OP_JOB_SESSION_CHARGE => broker_job_session_charge(args),
        NET_BROKER_OP_JOB_SESSION_RELEASE => broker_job_session_release(args),
        NET_BROKER_OP_PREPARE_SOCKET_PUBLICATION
        | NET_BROKER_OP_PREPARE_SOCKET_SEEDED
        | NET_BROKER_OP_PREPARE_SOCKET_CHARGED => broker_prepare_socket_publication(args),
        NET_BROKER_OP_CLOSE_RING_MAP if [args.arg2, args.arg3, args.arg4, args.arg5] == [0; 4] =>
            stream_tx::close_ring::map(args.arg0, args.arg1),
        NET_BROKER_OP_CLOSE_RING_WAKE if [args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 6] =>
            stream_tx::close_ring::wake(),
        NET_BROKER_OP_READINESS_MAP if [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 5] =>
            stream_tx::readiness::map(args.arg0),
        NET_BROKER_OP_SOCKET_OPTIONS_MAP if [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 5] =>
            stream_tx::socket_options::map(args.arg0),
        NET_BROKER_OP_UDP_RX_MAP if [args.arg2, args.arg3, args.arg4, args.arg5] == [0; 4] =>
            super::stream_tx::udp::map(args.arg0 as usize, args.arg1),
        NET_BROKER_OP_UDP_RX_ATTACH if [args.arg4, args.arg5] == [0; 2] =>
            super::stream_tx::udp::attach(args.arg0 as usize, args.arg1,
                u32::try_from(args.arg2).map_err(|_| LINUX_EINVAL)?, args.arg3),
        NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE => {
            if args.arg4 == 0 {
                return Err(LINUX_EINVAL);
            }
            let rx_flags = u32::try_from(args.arg2).map_err(|_| LINUX_EINVAL)?;
            let tx_flags = u32::try_from(args.arg5).map_err(|_| LINUX_EINVAL)?;
            let route = usermem::read_current_user_struct::<UdpLocalRouteWire>(args.arg4)
                .map_err(user_pointer_error_to_linux_errno)?;
            super::stream_tx::udp::attach_and_route(
                args.arg0 as usize,
                args.arg1,
                rx_flags,
                args.arg3,
                route,
                tx_flags,
            )
        }
        NET_BROKER_OP_UDP_RX_CONTROL if [args.arg4, args.arg5] == [0; 2] =>
            super::stream_tx::udp::control(args.arg0 as usize, args.arg1, args.arg2, args.arg3),
        NET_BROKER_OP_UDP_LOCAL_ROUTE if [args.arg4, args.arg5] == [0; 2] => {
            if args.arg2 == 0 {
                return Err(LINUX_EINVAL);
            }
            let route = usermem::read_current_user_struct::<UdpLocalRouteWire>(args.arg2)
                .map_err(user_pointer_error_to_linux_errno)?;
            let tx_flags = u32::try_from(args.arg3).map_err(|_| LINUX_EINVAL)?;
            super::stream_tx::udp::set_local_route(args.arg0 as usize, args.arg1, route, tx_flags)
        }
        NET_BROKER_OP_STREAM_SLOT_MAP if [args.arg2, args.arg3, args.arg4, args.arg5] == [0; 4] =>
            stream_tx::slot_map(args.arg0 as usize, args.arg1),
        NET_BROKER_OP_STREAM_ATTACH if [args.arg3, args.arg4, args.arg5] == [0; 3] =>
            stream_tx::attach(args.arg0 as usize, args.arg1, args.arg2),
        NET_BROKER_OP_STREAM_DETACH if [args.arg3, args.arg4, args.arg5] == [0; 3] =>
            stream_tx::detach(args.arg0 as usize, args.arg1, args.arg2),
        NET_BROKER_OP_STREAM_WAKE if [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 5] =>
            stream_tx::wake(args.arg0),
        NET_BROKER_OP_STREAM_FUSE if [args.arg4, args.arg5] == [0; 2] =>
            stream_tx::fuse(args.arg0 as usize, args.arg1, args.arg2 as usize, args.arg3),
        NET_BROKER_OP_STREAM_UNFUSE if [args.arg4, args.arg5] == [0; 2] =>
            stream_tx::unfuse(args.arg0 as usize, args.arg1, args.arg2 as usize, args.arg3),
        NET_BROKER_OP_PACKET_BATCH_MAP if [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 5] =>
            stream_tx::packet_batch_map(args.arg0),
        NET_BROKER_OP_REGISTER_RX_BUFFER if [args.arg2, args.arg3, args.arg4, args.arg5] == [0; 4] =>
            ipc_ops::register_net_rx_buffer(args.arg0, args.arg1),
        NET_BROKER_OP_REGISTER_TX_BUFFER if [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 5] =>
            stream_tx::udp_tx::map(args.arg0),
        NET_BROKER_OP_PACKET_STATUS => broker_packet_status(),
        NET_BROKER_OP_PACKET_HOST_SESSION if [args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] == [0; 6] => {
            let still_owner = packet_authority()?;
            let observation = kernel_io_manager::api::network::host_session_observation_word();
            if !still_owner() { return Err(LINUX_ESTALE); }
            Ok(observation.unwrap_or(0))
        },
        NET_BROKER_OP_PACKET_TX_BATCH => broker_packet_tx_batch(args),
        NET_BROKER_OP_PACKET_RX_BATCH => broker_packet_rx_batch(args),
        NET_BROKER_OP_PACKET_RX_MODE => broker_packet_rx_mode(args),
        NET_BROKER_OP_PACKET_TX_CAPS => broker_packet_tx_caps(args),
        NET_BROKER_OP_PACKET_LEASE_GRANT => broker_packet_lease(args, true),
        NET_BROKER_OP_PACKET_LEASE_REVOKE => broker_packet_lease(args, false),
        NET_BROKER_OP_PACKET_LEASE_RESET => broker_packet_lease_reset(args),
        _ => Err(LINUX_EINVAL),
    }
}

/// Per-boot monotonic nonce generator for direct `netd` Job session charges.
/// Serializes only the fast `job_charge_client_session_token` call so
/// concurrent `netd` RPC workers can never arrive out of nonce order and trip
/// `token <= owner.high_watermark`. Reuses `PROCESS_TABLE.session_tokens`, so
/// `rootd`'s existing `job_drain_client_session_tokens` reclaims every charge
/// on `netd` exit or restart.
static NET_DIRECT_CHARGE_NONCE: nucleus_core::util::lockdep::TrackedSpinLock<
    u64,
    { nucleus_core::util::lockdep::LockClass::CompatDirectChargeNonce as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(0);

fn charge_client_session(
    netd_pid: u64,
    client_pid: u64,
) -> Result<(u64, multitask::JobId), i64> {
    let job = multitask::process_job(client_pid).ok_or(LINUX_ESRCH)?;
    let mut nonce_guard = NET_DIRECT_CHARGE_NONCE.lock();
    let nonce = nonce_guard.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
    multitask::job_charge_client_session_token(netd_pid, nonce, client_pid, job)
        .map_err(super::job_ops::job_error_errno)?;
    *nonce_guard = nonce;
    Ok((nonce, job))
}

fn broker_job_session_charge(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if args.arg0 == 0 || [args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] != [0; 5] {
        return Err(LINUX_EINVAL);
    }
    let client_pid = args.process_id;
    let netd_pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    let _ = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD)
        .filter(|(owner, _)| *owner == netd_pid)
        .ok_or(LINUX_EPERM)?;
    let (nonce, _) = charge_client_session(netd_pid, client_pid)?;
    Ok(nonce)
}

fn broker_job_session_release(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if args.arg0 == 0 || [args.arg2, args.arg3, args.arg4, args.arg5] != [0; 4] {
        return Err(LINUX_EINVAL);
    }
    let netd_pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    let _ = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD)
        .filter(|(owner, _)| *owner == netd_pid)
        .ok_or(LINUX_EPERM)?;
    if args.process_id != netd_pid {
        return Err(LINUX_EPERM);
    }
    let expected_job = (args.arg1 != 0).then(|| multitask::JobId::from_raw(args.arg1));
    let released = multitask::job_release_client_session_token(netd_pid, args.arg0, expected_job)
        .map_err(super::job_ops::job_error_errno)?;
    Ok(u64::from(released.is_some()))
}

/// Moves initial netd socket references into the exact reply message.
/// There is intentionally no target-process fd installation in this broker
/// path: only the caller-side timely reply take publishes a descriptor.
fn broker_prepare_socket_publication(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    let charged = args.op == NET_BROKER_OP_PREPARE_SOCKET_CHARGED;
    let seeded = args.op == NET_BROKER_OP_PREPARE_SOCKET_SEEDED
        || (charged && args.arg1 != 0);
    if args.arg0 == 0
        || (!seeded && args.arg1 != 0)
        || args.arg2 != 0
        || args.arg3 != 0
        || args.arg4 != 0
        || args.arg5 != 0
    {
        return Err(LINUX_EINVAL);
    }
    let publication =
        usermem::read_current_user_struct::<NetBrokerPrepareSocketPublication>(args.arg0)
            .map_err(user_pointer_error_to_linux_errno)?;
    if !net_broker_socket_publication_shape_valid(&publication)
        || (seeded && !net_broker_socket_seed_valid(&publication, args.arg1))
        || publication.caller_pid != args.process_id
    {
        return Err(LINUX_EINVAL);
    }
    let netd_process_id = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    let (_, epoch) = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_NETD)
        .filter(|(owner, _)| *owner == netd_process_id).ok_or(LINUX_EPERM)?;
    let charge = if charged {
        Some(charge_client_session(netd_process_id, args.process_id)?)
    } else {
        None
    };
    let refund_charge = || {
        if let Some((nonce, job)) = charge {
            let _ = multitask::job_release_client_session_token(
                netd_process_id,
                nonce,
                Some(job),
            );
        }
    };
    if let Err(errno) =
        service_ops::vfs_socket::reserve_initial_netd_socket_ref(publication.socket_token, epoch)
    {
        refund_charge();
        return Err(errno);
    }
    let descriptor = match multitask::register_new_inet_socket_transfer(
            publication.socket_token,
            publication.domain,
            publication.socket_type,
            publication.protocol,
        ) {
        Ok(descriptor) => descriptor,
        Err(error) => {
            service_ops::vfs_socket::cancel_initial_netd_socket_ref(publication.socket_token, epoch);
            refund_charge();
            return Err(transfer_registry_error_to_linux_errno(error));
        }
    };
    let descriptors = alloc::vec![descriptor];
    let reply = kernel_ipc_runtime::api::KernelReplyHandle::from_raw(publication.reply_cap);
    if let Err(error) = kernel_ipc_runtime::api::endpoint::bind_prepared_reply_handles_for_process(
        reply,
        netd_process_id,
        descriptors,
    ) {
        // LIFECYCLE: This only removes the non-visible registry entry.  Netd
        // still owns the provider's initial reference and performs the sole
        // unpublished-token discard after this broker call fails.
        multitask::reclaim_unbound_socket_transfers(&error.handles);
        service_ops::vfs_socket::cancel_initial_netd_socket_ref(publication.socket_token, epoch);
        refund_charge();
        return Err(ipc_error_to_linux_errno(error.error));
    }
    if seeded {
        // Binding transferred custody; don't introduce a failure after it.
        // Only the exact live publication can seed readiness, and netd
        // cannot submit the reply (installing an fd) before this call returns.
        super::broker_ops::waitset_broker_ops::publish_netd_initial_socket_generation(
            netd_process_id, epoch, publication.socket_token, args.arg1,
        );
    }
    Ok(charge.map_or(0, |(nonce, _)| nonce))
}

fn transfer_registry_error_to_linux_errno(error: multitask::IpcTransferRegistryError) -> i64 {
    match error {
        multitask::IpcTransferRegistryError::Exhausted => LINUX_ENOMEM,
        multitask::IpcTransferRegistryError::BindingMismatch
        | multitask::IpcTransferRegistryError::InvalidDescriptor => LINUX_EINVAL,
        multitask::IpcTransferRegistryError::InvalidState
        | multitask::IpcTransferRegistryError::StaleDescriptor => LINUX_ESTALE,
    }
}

fn ipc_error_to_linux_errno(error: kernel_ipc_runtime::api::IpcError) -> i64 {
    match error {
        kernel_ipc_runtime::api::IpcError::InvalidHandle
        | kernel_ipc_runtime::api::IpcError::InvalidArgument => LINUX_EINVAL,
        kernel_ipc_runtime::api::IpcError::PermissionDenied => LINUX_EPERM,
        kernel_ipc_runtime::api::IpcError::PeerClosed => LINUX_EPIPE,
        kernel_ipc_runtime::api::IpcError::BufferTooSmall => LINUX_EOVERFLOW,
        kernel_ipc_runtime::api::IpcError::NoMemory => LINUX_ENOMEM,
    }
}

/// Snapshot authority before waiting for the transport lock, then revalidate
/// its exact owner/epoch inside that lock. The entry capability check alone
/// cannot authorize an operation that sleeps across netd replacement.
fn packet_authority() -> Result<impl Fn() -> bool, i64> {
    let pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
    let expected = ipc_ops::live_service_endpoint_owner_and_epoch(linux_abi::IPC_SERVICE_NETD)
        .filter(|(owner, _)| *owner == pid)
        .ok_or(LINUX_EPERM)?;
    Ok(move || ipc_ops::live_service_endpoint_owner_and_epoch(linux_abi::IPC_SERVICE_NETD) == Some(expected))
}

fn broker_packet_lease_reset(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if args.arg0 != 0
        || args.arg1 != 0
        || args.arg2 != 0
        || args.arg3 != 0
        || args.arg4 != 0
        || args.arg5 != 0
    {
        return Err(LINUX_EINVAL);
    }
    kernel_io_manager::api::network::reset_dvm_transport_lease(packet_authority()?)
        .then_some(0).ok_or(LINUX_ESTALE)
}

fn broker_packet_lease(args: &RustosNetBrokerArgs, grant: bool) -> Result<u64, i64> {
    let generation = u32::try_from(args.arg0).map_err(|_| LINUX_EINVAL)?;
    if generation == 0
        || args.arg1 != 0
        || args.arg2 != 0
        || args.arg3 != 0
        || args.arg4 != 0
        || args.arg5 != 0
    {
        return Err(LINUX_EINVAL);
    }
    let authority = packet_authority()?;
    let changed = if grant {
        kernel_io_manager::api::network::grant_dvm_transport_lease(generation, authority)
    } else {
        kernel_io_manager::api::network::revoke_dvm_transport_lease(generation, authority)
    };
    if changed { Ok(1) } else { Err(LINUX_ESTALE) }
}

fn broker_packet_status() -> Result<u64, i64> {
    kernel_io_manager::api::network::transport_status(packet_authority()?)
        .map(|status| status as u64).map_err(packet_error_to_linux_errno)
}

struct BrokerScratchGuard {
    slot: Option<(usize, Vec<u8>)>,
}

static BROKER_SCRATCH_POOL: nucleus_core::util::lockdep::TrackedSpinLock<
    [Option<Vec<u8>>; 2],
    { nucleus_core::util::lockdep::LockClass::CompatBrokerScratch as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new([None, None]);

impl BrokerScratchGuard {
    fn acquire(len: usize) -> Result<(Self, Vec<u8>), i64> {
        let taken = {
            let mut pool = BROKER_SCRATCH_POOL.lock();
            pool.iter_mut()
                .enumerate()
                .find_map(|(idx, slot)| slot.take().map(|buf| (idx, buf)))
        };
        if let Some((idx, mut buf)) = taken {
            if buf.len() < len {
                buf.try_reserve(len - buf.len()).map_err(|_| LINUX_ENOMEM)?;
                buf.resize(len, 0);
            }
            return Ok((Self { slot: Some((idx, Vec::new())) }, buf));
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(NET_BROKER_BATCH_BUFFER_BYTES.max(len))
            .map_err(|_| LINUX_ENOMEM)?;
        buf.resize(NET_BROKER_BATCH_BUFFER_BYTES.max(len), 0);
        Ok((Self { slot: Some((0, Vec::new())) }, buf))
    }

    fn release(mut self, buf: Vec<u8>) {
        if let Some((idx, _)) = self.slot.take() {
            let overflow = {
                let mut pool = BROKER_SCRATCH_POOL.lock();
                if pool[idx].is_none() {
                    pool[idx] = Some(buf);
                    None
                } else if let Some(free) = pool.iter_mut().find(|s| s.is_none()) {
                    *free = Some(buf);
                    None
                } else {
                    Some(buf)
                }
            };
            drop(overflow);
        }
    }
}

fn broker_packet_tx_batch(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if [args.arg3, args.arg4, args.arg5] != [0; 3] {
        return Err(LINUX_EINVAL);
    }
    let bytes = usize::try_from(args.arg1).map_err(|_| LINUX_EINVAL)?;
    let frames = usize::try_from(args.arg2).map_err(|_| LINUX_EINVAL)?;
    if bytes == 0 || bytes > NET_BROKER_BATCH_BUFFER_BYTES || frames == 0 || frames > NET_BROKER_BATCH_MAX_FRAMES {
        return Err(LINUX_EINVAL);
    }
    if args.arg0 == 0 {
        let backing = stream_tx::packet_batch_backing()?;
        return kernel_io_manager::api::network::transmit_batch_pages(
            &backing.pages,
            NET_BROKER_BATCH_TX_OFFSET,
            bytes,
            frames,
            packet_authority()?,
        )
        .map(|accepted| accepted as u64)
        .map_err(packet_error_to_linux_errno);
    }
    let (guard, mut records) = BrokerScratchGuard::acquire(bytes)?;
    let result = (|| {
        read_user_bytes(args.arg0, &mut records[..bytes])?;
        kernel_io_manager::api::network::transmit_batch(&records[..bytes], frames, packet_authority()?)
            .map(|accepted| accepted as u64)
            .map_err(packet_error_to_linux_errno)
    })();
    guard.release(records);
    result
}

fn broker_packet_rx_mode(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if [args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] != [0; 6] {
        return Err(LINUX_EINVAL);
    }
    kernel_io_manager::api::network::receive_mode(packet_authority()?)
        .map(|mode| mode as u64)
        .map_err(packet_error_to_linux_errno)
}

fn broker_packet_tx_caps(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if [args.arg0, args.arg1, args.arg2, args.arg3, args.arg4, args.arg5] != [0; 6] {
        return Err(LINUX_EINVAL);
    }
    kernel_io_manager::api::network::tx_caps(packet_authority()?)
        .map_err(packet_error_to_linux_errno)
}

fn broker_packet_rx_batch(args: &RustosNetBrokerArgs) -> Result<u64, i64> {
    if [args.arg3, args.arg4, args.arg5] != [0; 3] {
        return Err(LINUX_EINVAL);
    }
    let cap = usize::try_from(args.arg1).map_err(|_| LINUX_EINVAL)?;
    let max_frames = usize::try_from(args.arg2).map_err(|_| LINUX_EINVAL)?;
    if cap == 0 || cap > NET_BROKER_BATCH_BUFFER_BYTES || max_frames == 0 || max_frames > NET_BROKER_BATCH_MAX_FRAMES {
        return Err(LINUX_EINVAL);
    }
    if args.arg0 == 0 {
        let backing = stream_tx::packet_batch_backing()?;
        let (frames, used) = kernel_io_manager::api::network::receive_batch_pages(
            &backing.pages,
            NET_BROKER_BATCH_RX_OFFSET,
            cap,
            max_frames,
            packet_authority()?,
        )
        .map_err(packet_error_to_linux_errno)?;
        return Ok(((used as u64) << 32) | frames as u64);
    }
    // receive_batch dequeues; refuse a bad destination before frames are lost.
    validate_user_write(args.arg0, cap)?;
    let (guard, mut records) = BrokerScratchGuard::acquire(cap)?;
    let result = (|| {
        let (frames, used) = kernel_io_manager::api::network::receive_batch(
            &mut records[..cap],
            max_frames,
            packet_authority()?,
        )
        .map_err(packet_error_to_linux_errno)?;
        write_user_bytes(args.arg0, records.get(..used).ok_or(LINUX_EIO)?)?;
        Ok(((used as u64) << 32) | frames as u64)
    })();
    guard.release(records);
    result
}

pub(in crate::user::syscall::linux) fn packet_error_to_linux_errno(
    err: kernel_io_manager::api::network::PacketError,
) -> i64 {
    match err {
        kernel_io_manager::api::network::PacketError::Unsupported => LINUX_EOPNOTSUPP,
        kernel_io_manager::api::network::PacketError::NoDevice => LINUX_ENODEV,
        kernel_io_manager::api::network::PacketError::Invalid => LINUX_EINVAL,
        kernel_io_manager::api::network::PacketError::Busy => LINUX_EAGAIN,
        kernel_io_manager::api::network::PacketError::TooLarge => LINUX_EMSGSIZE,
        kernel_io_manager::api::network::PacketError::WouldBlock => LINUX_EAGAIN,
        kernel_io_manager::api::network::PacketError::Revoked => LINUX_ESTALE,
    }
}
