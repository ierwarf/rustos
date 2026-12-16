//! DVM packet provider access through the net broker.

use super::*;

pub(super) fn packet_status() -> Result<u64, i32> {
    call_packet_broker(NET_BROKER_OP_PACKET_STATUS, 0, 0)
}

pub(super) fn packet_provider_state() -> Result<PacketProviderState, i32> {
    packet_provider_state_from_wire(packet_status()?)
}

pub(super) fn packet_provider_state_from_wire(value: u64) -> Result<PacketProviderState, i32> {
    match value {
        NET_BROKER_PACKET_STATUS_UNAVAILABLE => Ok(PacketProviderState::Unavailable),
        NET_BROKER_PACKET_STATUS_AWAITING_AUTHENTICATED_CONTROL => {
            Ok(PacketProviderState::AwaitingAuthenticatedControl)
        }
        NET_BROKER_PACKET_STATUS_ACTIVE => Ok(PacketProviderState::Active),
        _ => Err(libc::EPROTO),
    }
}

pub(super) fn await_authenticated_packet_provider_with<ProviderState, Now, LifecycleRemaining, Snapshot, Wait>(
    request: &NetdIpcRequest,
    mut provider_state: ProviderState,
    mut now_ns: Now,
    mut lifecycle_remaining: LifecycleRemaining,
    mut snapshot: Snapshot,
    mut wait: Wait,
) -> Result<(), i32>
where
    ProviderState: FnMut() -> Result<PacketProviderState, i32>,
    Now: FnMut() -> u64,
    LifecycleRemaining: FnMut() -> Option<Duration>,
    Snapshot: FnMut() -> u64,
    Wait: FnMut(u64, Duration),
{
    let mut logged_wait = false;
    loop {
        // Check the request and lifecycle before every status transaction.
        // In particular an already expired request cannot issue a status
        // query and then publish a socket from a stale successful result.
        request_deadline_remaining_ns_at(request, now_ns())?;
        if lifecycle_remaining()
            .filter(|remaining| !remaining.is_zero())
            .is_none()
        {
            debug_line("netd: authenticated DVM network control timed out");
            return Err(libc::ENODEV);
        }

        // Snapshot before querying: an authenticated transition racing the
        // query must remain visible when the waiter enrolls.
        let seen = snapshot();
        match provider_state()? {
            PacketProviderState::Active => {
                // A status result is not a publication permit by itself: the
                // request may have expired while the broker handled the query.
                request_deadline_remaining_ns_at(request, now_ns())?;
                if lifecycle_remaining()
                    .filter(|remaining| !remaining.is_zero())
                    .is_none()
                {
                    debug_line("netd: authenticated DVM network control timed out");
                    return Err(libc::ENODEV);
                }
                if logged_wait {
                    debug_line("netd: authenticated DVM network control active");
                }
                return Ok(());
            }
            PacketProviderState::Unavailable => {
                debug_line("netd: DVM network transport unavailable");
                return Err(libc::ENODEV);
            }
            PacketProviderState::AwaitingAuthenticatedControl => {
                if !logged_wait {
                    debug_line("netd: waiting for authenticated DVM network control");
                    logged_wait = true;
                }
            }
        }

        // Both the original request and lifecycle deadline bound enrollment.
        let request_wait = capped_request_wait_at(request, now_ns(), AUTHENTICATED_CONTROL_WAIT)?;
        let lifecycle_left = lifecycle_remaining()
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| {
                debug_line("netd: authenticated DVM network control timed out");
                libc::ENODEV
            })?;
        wait(seen, request_wait.min(lifecycle_left));
    }
}

pub(super) fn await_authenticated_packet_provider(request: &NetdIpcRequest) -> Result<(), i32> {
    let deadline = StdInstant::now() + AUTHENTICATED_CONTROL_WAIT;
    await_authenticated_packet_provider_with(
        request,
        packet_provider_state,
        rustos_svc_runtime::syscall::monotonic_nanos,
        || deadline.checked_duration_since(StdInstant::now()),
        state_waiter_epoch,
        |seen, duration| { wait_state_change(seen, duration); },
    )
}

/// How the kernel declares the attached transport signals receive progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PacketReceiveMode {
    Doorbell,
    PollingOnly,
}

pub(super) fn packet_receive_mode_from_wire(value: u64) -> Result<PacketReceiveMode, i32> {
    match value {
        rustos_user_abi::syscall::NET_BROKER_PACKET_RX_MODE_DOORBELL => Ok(PacketReceiveMode::Doorbell),
        rustos_user_abi::syscall::NET_BROKER_PACKET_RX_MODE_POLLING_ONLY => Ok(PacketReceiveMode::PollingOnly),
        // An unknown declaration is refused, never defaulted to either mode.
        _ => Err(libc::EPROTO),
    }
}

pub(super) fn packet_receive_mode() -> Result<PacketReceiveMode, i32> {
    packet_receive_mode_from_wire(call_packet_broker(
        rustos_user_abi::syscall::NET_BROKER_OP_PACKET_RX_MODE,
        0,
        0,
    )?)
}

pub(super) fn packet_tx_caps() -> Result<u64, i32> {
    call_packet_broker(
        rustos_user_abi::syscall::NET_BROKER_OP_PACKET_TX_CAPS,
        0,
        0,
    )
}

static TX_GSO_ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(super) fn tx_gso_enabled() -> bool {
    // ORDERING: Acquire pairs with Release stores in refresh_tx_caps and retire_packet_batches.
    TX_GSO_ENABLED.load(std::sync::atomic::Ordering::Acquire)
}

pub(super) fn refresh_tx_caps() -> bool {
    let enabled = packet_tx_caps().is_ok_and(|caps| {
        (caps & rustos_user_abi::syscall::NET_BROKER_TX_CAP_GSO_TCPV4) != 0
    });
    // ORDERING: Release publishes the probed capability to tx_gso_enabled readers.
    TX_GSO_ENABLED.store(enabled, std::sync::atomic::Ordering::Release);
    enabled
}

/// Bumped under the network state lock on every DVM session transition.
/// An RX batch or retained TX suffix belongs to the old transport and must
/// never be submitted to or consumed as part of the new session.
static PACKET_BATCH_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(super) fn packet_batch_generation() -> u64 {
    PACKET_BATCH_GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

pub(super) fn retire_packet_batches() {
    // ORDERING: Release resets cached GSO capability before bumping batch generation.
    TX_GSO_ENABLED.store(false, std::sync::atomic::Ordering::Release);
    PACKET_BATCH_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

/// Queues `frames` batch records; returns how many the ring accepted.
pub(super) fn packet_tx_batch(records: &[u8], frames: usize) -> Result<usize, i32> {
    call_packet_broker_args(NET_BROKER_OP_PACKET_TX_BATCH, records.as_ptr() as u64, records.len() as u64, frames as u64)
        .map(|value| value as usize)
}

/// Queues `frames` batch records from the mapped packet batch arena (`TX` half).
pub(super) fn packet_tx_batch_mapped(bytes: usize, frames: usize) -> Result<usize, i32> {
    call_packet_broker_args(NET_BROKER_OP_PACKET_TX_BATCH, 0, bytes as u64, frames as u64)
        .map(|value| value as usize)
}

/// Dequeues up to `max_frames` records into `out`; returns `(frames, bytes)`.
pub(super) fn packet_rx_batch(out: &mut [u8], max_frames: usize) -> Result<(usize, usize), i32> {
    call_packet_broker_args(NET_BROKER_OP_PACKET_RX_BATCH, out.as_mut_ptr() as u64, out.len() as u64, max_frames as u64)
        .map(|value| ((value & 0xffff_ffff) as usize, (value >> 32) as usize))
}

/// Dequeues up to `max_frames` records into the mapped packet batch arena (`RX` half).
pub(super) fn packet_rx_batch_mapped(cap: usize, max_frames: usize) -> Result<(usize, usize), i32> {
    call_packet_broker_args(NET_BROKER_OP_PACKET_RX_BATCH, 0, cap as u64, max_frames as u64)
        .map(|value| ((value & 0xffff_ffff) as usize, (value >> 32) as usize))
}

#[cfg(not(test))]
pub(super) fn alloc_sealed_memfd_mapping(
    name: &core::ffi::CStr,
    region_bytes: usize,
    register: impl FnOnce(libc::c_int) -> Result<(), i32>,
) -> Option<*mut u8> {
    // SAFETY: NUL-terminated name, bounded size, standard sealed memfd + mmap lifecycle.
    let fd = unsafe {
        libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if fd < 0 {
        return None;
    }
    if unsafe { libc::ftruncate(fd, region_bytes as libc::off_t) } != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK | libc::F_SEAL_GROW) } != 0 {
        unsafe { libc::close(fd) };
        return None;
    }
    let ptr = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            region_bytes,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        unsafe { libc::close(fd) };
        return None;
    }
    let reg = register(fd);
    unsafe { libc::close(fd) };
    if reg.is_err() {
        unsafe { libc::munmap(ptr, region_bytes) };
        return None;
    }
    Some(ptr.cast::<u8>())
}

#[cfg(test)]
pub(super) fn alloc_sealed_memfd_mapping(
    _name: &core::ffi::CStr,
    _region_bytes: usize,
    _register: impl FnOnce(libc::c_int) -> Result<(), i32>,
) -> Option<*mut u8> {
    None
}

pub(crate) struct MappedPacketBatchArena {
    base: *mut u8,
}

// SAFETY: `base` points to netd's process-wide `MAP_SHARED` packet batch memfd
// unmapped only on final `Arc` drop; access is serialized under `NetState`.
unsafe impl Send for MappedPacketBatchArena {}
unsafe impl Sync for MappedPacketBatchArena {}

impl MappedPacketBatchArena {
    #[inline]
    pub(crate) fn ptr_at(&self, offset: usize) -> *mut u8 {
        debug_assert!(offset <= rustos_user_abi::syscall::NET_BROKER_BATCH_REGION_BYTES);
        // SAFETY: `offset <= NET_BROKER_BATCH_REGION_BYTES` lies inside the mapping.
        unsafe { self.base.add(offset) }
    }
}

impl Drop for MappedPacketBatchArena {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `base` came from `alloc_sealed_memfd_mapping` with `NET_BROKER_BATCH_REGION_BYTES`.
            unsafe {
                let _ = libc::munmap(
                    self.base.cast(),
                    rustos_user_abi::syscall::NET_BROKER_BATCH_REGION_BYTES,
                );
            }
        }
    }
}

pub(super) fn map_packet_batch_arena() -> Option<std::sync::Arc<MappedPacketBatchArena>> {
    use rustos_user_abi::syscall::{NET_BROKER_BATCH_REGION_BYTES, NET_BROKER_OP_PACKET_BATCH_MAP};
    let base = alloc_sealed_memfd_mapping(c"netd-pkt-batch", NET_BROKER_BATCH_REGION_BYTES, |fd| {
        call_packet_broker(NET_BROKER_OP_PACKET_BATCH_MAP, fd as u64, 0).map(|_| ())
    })?;
    Some(std::sync::Arc::new(MappedPacketBatchArena { base }))
}

pub(super) fn call_packet_broker(op: u16, arg0: u64, arg1: u64) -> Result<u64, i32> {
    call_packet_broker_args(op, arg0, arg1, 0)
}

fn call_packet_broker_args(op: u16, arg0: u64, arg1: u64, arg2: u64) -> Result<u64, i32> {
    let args = RustosNetBrokerArgs {
        process_id: 1,
        op,
        reserved0: 0,
        reserved1: 0,
        arg0,
        arg1,
        arg2,
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    let result = syscall1(
        SYS_RUSTOS_NET_BROKER,
        (&args as *const RustosNetBrokerArgs) as u64,
    );
    if result < 0 {
        Err(last_errno())
    } else {
        Ok(result as u64)
    }
}
