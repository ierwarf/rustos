//! UDP record custody. Policy, producer cursors and address admission stay
//! in netd. Ring 0 owns the RX consumer cursor and TX producer cursor,
//! serializes description aliases, and executes netd-authorized local loopback
//! delivery directly between attached rings.

use super::*;
use rustos_user_abi::syscall::{
    UDP_LOCAL_FLAG_HAS_PEER, UDP_LOCAL_FLAG_IPV6_ONLY, UDP_LOCAL_FLAG_LOOPBACK,
    UDP_LOCAL_FLAG_RX_FUSED, UDP_LOCAL_FLAG_WILDCARD, UDP_RX_FREEZE, UDP_RX_LOCAL_OFF,
    UDP_RX_LOCAL_ON, UDP_RX_RETIRE, UDP_RX_THAW, UDP_TX_PAUSE, UDP_TX_RESUME, UdpLocalRouteWire,
};
use rustos_user_abi::{stream_wait, udp_rx_ring as wire};

#[derive(Clone, Copy, Default)]
struct LocalRoute {
    family: u8,
    local_port: u16,
    local_ip: [u8; 16],
    is_loopback: bool,
    is_wildcard: bool,
    rx_local_fused: bool,
    ipv6_only: bool,
    peer: Option<(u8, [u8; 16], u16)>,
}

impl LocalRoute {
    fn from_wire(w: UdpLocalRouteWire) -> Option<Self> {
        if w.family == 0 {
            return Some(Self::default());
        }
        if !matches!(w.family as u64, linux_abi::AF_INET | linux_abi::AF_INET6) || w.local_port == 0
        {
            return None;
        }
        let has_peer = w.flags & UDP_LOCAL_FLAG_HAS_PEER != 0;
        let peer = if has_peer {
            if w.peer_port == 0 {
                return None;
            }
            Some((w.family, w.peer_ip, w.peer_port))
        } else {
            None
        };
        Some(Self {
            family: w.family,
            local_port: w.local_port,
            local_ip: w.local_ip,
            is_loopback: w.flags & UDP_LOCAL_FLAG_LOOPBACK != 0,
            is_wildcard: w.flags & UDP_LOCAL_FLAG_WILDCARD != 0,
            rx_local_fused: w.flags & UDP_LOCAL_FLAG_RX_FUSED != 0,
            ipv6_only: w.flags & UDP_LOCAL_FLAG_IPV6_ONLY != 0,
            peer,
        })
    }

    fn loopback_src_sockaddr(&self) -> Option<([u8; wire::ADDRESS_BYTES], usize)> {
        if !self.is_loopback && !self.is_wildcard {
            return None;
        }
        if self.local_port == 0 {
            return None;
        }
        let mut out = [0_u8; wire::ADDRESS_BYTES];
        match u64::from(self.family) {
            linux_abi::AF_INET => {
                out[..2].copy_from_slice(&(linux_abi::AF_INET as u16).to_ne_bytes());
                out[2..4].copy_from_slice(&self.local_port.to_be_bytes());
                out[4..8].copy_from_slice(&[127, 0, 0, 1]);
                Some((out, 16))
            }
            linux_abi::AF_INET6 => {
                out[..2].copy_from_slice(&(linux_abi::AF_INET6 as u16).to_ne_bytes());
                out[2..4].copy_from_slice(&self.local_port.to_be_bytes());
                out[23] = 1;
                Some((out, 28))
            }
            _ => None,
        }
    }

    fn matches_local_rx(
        &self,
        dst_family: u8,
        dst_ip: &[u8; 16],
        dst_port: u16,
        src_family: u8,
        src_ip: &[u8; 16],
        src_port: u16,
    ) -> bool {
        if !self.rx_local_fused || self.family != dst_family || self.local_port != dst_port {
            return false;
        }
        let ip_ok = self.is_wildcard
            || (self.is_loopback
                && match u64::from(dst_family) {
                    linux_abi::AF_INET => dst_ip[..4] == [127, 0, 0, 1],
                    linux_abi::AF_INET6 => *dst_ip == IPV6_LOOPBACK,
                    _ => false,
                })
            || self.local_ip == *dst_ip;
        if !ip_ok {
            return false;
        }
        match self.peer {
            None => true,
            Some((pf, pip, pport)) => pf == src_family && pport == src_port && pip == *src_ip,
        }
    }
}

const IPV4_LOOPBACK: [u8; 16] = [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
const IPV6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

struct Slot {
    backing: Arc<SlotBacking>,
    epoch: u64,
    token: u64,
    notify_endpoint: u64,
    tail: u32,
    tx_head: u32,
    busy: bool,
    frozen: bool,
    tx_busy: bool,
    tx_paused: bool,
    rx_fill_busy: bool,
    local_closing: bool,
    local_route: LocalRoute,
}

type Slots = [Option<Slot>; wire::SLOTS];
// Never nested with STREAM; both locks are at the same netd transport rank.
static UDP: nucleus_core::util::lockdep::TrackedSpinLock<
    Slots,
    { nucleus_core::util::lockdep::LockClass::NetdStreamTx as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new([const { None }; wire::SLOTS]);

pub(in crate::user::syscall::linux) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_UDP_RING") != Some("0")
}

fn header(backing: &SlotBacking) -> &wire::Header {
    // SAFETY: the pinned first page contains the aligned header, disjoint from
    // the cells. After attach the header is accessed only through atomics.
    unsafe { &*backing.pages[0].cast::<wire::Header>() }
}

fn tx_header(backing: &SlotBacking) -> &wire::TxHeader {
    // SAFETY: `TX_HEADER_OFFSET + size_of::<TxHeader>() <= PAGE_BYTES` is
    // asserted at compile time and `TX_HEADER_OFFSET` is 64-byte aligned.
    unsafe { &*backing.pages[0].add(wire::TX_HEADER_OFFSET).cast::<wire::TxHeader>() }
}

fn bound<T>(binding: Binding, f: impl FnOnce(&mut Slots) -> LinuxResult<T>) -> LinuxResult<T> {
    with_publication(|current| {
        if current != Some(binding) {
            return Err(LINUX_ESTALE);
        }
        f(&mut UDP.lock())
    })
}

fn find(slots: &mut Slots, epoch: u64, token: u64) -> Option<&mut Slot> {
    slots
        .iter_mut()
        .flatten()
        .find(|s| s.epoch == epoch && s.token == token && token != 0)
}

pub(super) fn retire_unpublished() {
    for idx in 0..wire::SLOTS {
        let old = with_publication(|current| {
            let mut slots = UDP.lock();
            if slots[idx]
                .as_ref()
                .is_some_and(|slot| current.is_none_or(|(_, _, epoch)| epoch != slot.epoch))
            {
                if let Some(slot) = slots[idx].as_ref() {
                    tx_header(&slot.backing)
                        .flags
                        .fetch_or(wire::TX_FLAG_RETIRED, Ordering::Release);
                }
                slots[idx].take()
            } else {
                None
            }
        });
        drop(old);
    }
}

pub(in crate::user::syscall::linux) fn map(idx: usize, fd: u64) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    if !enabled() || idx >= wire::SLOTS {
        return Err(LINUX_EINVAL);
    }
    let mut backing = Some(sealed_memfd_backing(fd, wire::REGION_BYTES)?);
    let old = bound(binding, |slots| {
        let slot = &mut slots[idx];
        if slot
            .as_ref()
            .is_some_and(|s| s.epoch == binding.2 && s.token != 0)
        {
            return Err(LINUX_EBUSY);
        }
        Ok(slot.replace(Slot {
            backing: backing.take().ok_or(LINUX_EINVAL)?,
            epoch: binding.2,
            token: 0,
            notify_endpoint: 0,
            tail: 0,
            tx_head: 0,
            frozen: false,
            busy: false,
            tx_busy: false,
            tx_paused: false,
            rx_fill_busy: false,
            local_closing: false,
            local_route: LocalRoute::default(),
        }))
    })?;
    drop(old);
    Ok(0)
}

const VALID_TX_FLAGS: u32 =
    wire::TX_FLAG_POLICY | wire::TX_FLAG_CONNECTED | wire::TX_FLAG_SND_TIMEOUT;

fn validate_attach(
    binding: Binding,
    idx: usize,
    token: u64,
    flags: u32,
    notify_endpoint: u64,
) -> LinuxResult<u64> {
    if idx >= wire::SLOTS || token == 0 || flags & !(wire::FLAG_POLICY | wire::FLAG_RECV_TIMEOUT) != 0
    {
        return Err(LINUX_EINVAL);
    }
    if notify_endpoint != 0
        && notify_endpoint != binding.0
        && !kernel_ipc_runtime::api::endpoint::is_owned_by_process(
            kernel_ipc_runtime::api::KernelEndpointHandle::from_raw(notify_endpoint),
            binding.1,
        )
    {
        return Err(LINUX_EPERM);
    }
    if !service_ops::vfs_socket::live_netd_socket_ref(token, binding.2) {
        return Err(LINUX_ESTALE);
    }
    Ok(if notify_endpoint != 0 {
        notify_endpoint
    } else {
        binding.0
    })
}

fn init_attached_slot(
    slot: &mut Slot,
    token: u64,
    flags: u32,
    effective_endpoint: u64,
    initial_route: Option<(LocalRoute, u32)>,
) {
    let h = header(&slot.backing);
    h.publish_head(0);
    h.release_tail(0);
    h.flags.store(flags, Ordering::Relaxed);
    h.space_armed.store(0, Ordering::Relaxed);
    let txh = tx_header(&slot.backing);
    txh.publish_head(0);
    txh.release_tail(0);
    let (local_route, tx_flags) = match initial_route {
        Some((route, tx_flags)) => (route, tx_flags),
        None => (
            LocalRoute::default(),
            if flags & wire::FLAG_POLICY != 0 {
                wire::TX_FLAG_POLICY
            } else {
                0
            },
        ),
    };
    txh.flags.store(tx_flags, Ordering::Release);
    txh.work_armed.store(0, Ordering::Relaxed);
    txh.wait_armed.store(0, Ordering::Relaxed);
    slot.tail = 0;
    slot.tx_head = 0;
    slot.tx_busy = false;
    slot.tx_paused = false;
    slot.rx_fill_busy = false;
    slot.local_closing = false;
    slot.local_route = local_route;
    slot.token = token;
    slot.notify_endpoint = effective_endpoint;
}

pub(in crate::user::syscall::linux) fn attach(
    idx: usize,
    token: u64,
    flags: u32,
    notify_endpoint: u64,
) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    let effective_endpoint = validate_attach(binding, idx, token, flags, notify_endpoint)?;
    bound(binding, |slots| {
        if find(slots, binding.2, token).is_some() {
            return Err(LINUX_EEXIST);
        }
        let slot = slots[idx]
            .as_mut()
            .filter(|s| s.epoch == binding.2)
            .ok_or(LINUX_ENOENT)?;
        if slot.token != 0 || slot.busy || slot.frozen || slot.tx_busy || slot.rx_fill_busy {
            return Err(LINUX_EBUSY);
        }
        init_attached_slot(slot, token, flags, effective_endpoint, None);
        Ok(0)
    })
}

pub(in crate::user::syscall::linux) fn attach_and_route(
    idx: usize,
    token: u64,
    rx_flags: u32,
    notify_endpoint: u64,
    wire_route: UdpLocalRouteWire,
    tx_flags: u32,
) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    let effective_endpoint = validate_attach(binding, idx, token, rx_flags, notify_endpoint)?;
    if tx_flags & !VALID_TX_FLAGS != 0 {
        return Err(LINUX_EINVAL);
    }
    let parsed = LocalRoute::from_wire(wire_route).ok_or(LINUX_EINVAL)?;
    for attempt in 0..=4096 {
        let done = bound(binding, |slots| {
            if find(slots, binding.2, token).is_some() {
                return Err(LINUX_EEXIST);
            }
            let slot = slots[idx]
                .as_mut()
                .filter(|s| s.epoch == binding.2)
                .ok_or(LINUX_ENOENT)?;
            if slot.token != 0 || slot.busy || slot.frozen || slot.tx_busy {
                return Err(LINUX_EBUSY);
            }
            if slot.rx_fill_busy {
                if attempt == 4096 {
                    return Err(LINUX_EBUSY);
                }
                return Ok(false);
            }
            init_attached_slot(slot, token, rx_flags, effective_endpoint, Some((parsed, tx_flags)));
            Ok(true)
        })?;
        if done {
            return Ok(0);
        }
        multitask::yield_now();
    }
    Err(LINUX_EBUSY)
}

pub(in crate::user::syscall::linux) fn set_local_route(
    idx: usize,
    token: u64,
    wire_route: UdpLocalRouteWire,
    tx_flags: u32,
) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    if idx >= wire::SLOTS || token == 0 || tx_flags & !VALID_TX_FLAGS != 0 {
        return Err(LINUX_EINVAL);
    }
    let parsed = LocalRoute::from_wire(wire_route).ok_or(LINUX_EINVAL)?;
    for attempt in 0..=4096 {
        let done = bound(binding, |slots| {
            let slot = slots[idx]
                .as_mut()
                .filter(|s| s.epoch == binding.2 && s.token == token)
                .ok_or(LINUX_ENOENT)?;
            if slot.rx_fill_busy {
                if attempt == 4096 {
                    slot.local_closing = false;
                    return Err(LINUX_EBUSY);
                }
                slot.local_closing = true;
                return Ok(false);
            }
            slot.local_closing = false;
            slot.local_route = parsed;
            let txh = tx_header(&slot.backing);
            let retired = txh.flags.load(Ordering::Relaxed) & wire::TX_FLAG_RETIRED;
            txh.flags.store(tx_flags | retired, Ordering::Release);
            Ok(true)
        })?;
        if done {
            return Ok(0);
        }
        multitask::yield_now();
    }
    Err(LINUX_EBUSY)
}

/// Freeze makes the fast path step aside while netd reads one fallback record
/// or compacts the queue during a policy change. No lock spans the in-flight
/// copy; the bounded retry has a rollback, so a failed freeze cannot strand RX.
pub(in crate::user::syscall::linux) fn control(
    idx: usize,
    token: u64,
    op: u64,
    advance: u64,
) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    if idx >= wire::SLOTS
        || token == 0
        || !matches!(
            (op, advance),
            (
                UDP_RX_FREEZE | UDP_RX_RETIRE | UDP_TX_PAUSE | UDP_TX_RESUME | UDP_RX_LOCAL_ON
                    | UDP_RX_LOCAL_OFF,
                0
            ) | (UDP_RX_THAW, 0 | 1)
        )
    {
        return Err(LINUX_EINVAL);
    }
    let mut owns_freeze = false;
    let mut owns_local_close = false;
    let mut notify_work = false;
    let mut notify_ep = binding.0;
    for attempt in 0..=4096 {
        let outcome = bound(binding, |slots| {
            let slot = slots[idx]
                .as_mut()
                .filter(|s| s.epoch == binding.2 && s.token == token)
                .ok_or(LINUX_ENOENT)?;
            match op {
                UDP_RX_FREEZE => {
                    if !owns_freeze && slot.frozen {
                        return Err(LINUX_EBUSY);
                    }
                    if !slot.busy && !slot.rx_fill_busy {
                        slot.frozen = true;
                        slot.local_closing = false;
                        return Ok(Some(slot.tail as u64));
                    }
                    if attempt == 4096 {
                        slot.frozen = false;
                        slot.local_closing = false;
                        return Err(LINUX_EBUSY);
                    }
                    slot.frozen = true;
                    slot.local_closing = true;
                    owns_freeze = true;
                    Ok(None)
                }
                UDP_RX_THAW => {
                    if !slot.frozen || slot.busy || slot.rx_fill_busy {
                        return Err(LINUX_EBUSY);
                    }
                    slot.frozen = false;
                    slot.local_closing = false;
                    let h = header(&slot.backing);
                    if advance != 0 {
                        let count =
                            wire::used(h.published_head(), slot.tail).ok_or(LINUX_EPROTO)?;
                        if count == 0 {
                            return Err(LINUX_EINVAL);
                        }
                        slot.tail = slot.tail.wrapping_add(1);
                        h.release_tail(slot.tail);
                        stream_wait::publication_barrier();
                        notify_work = stream_wait::take(&h.space_armed);
                        notify_ep = slot.notify_endpoint;
                    }
                    Ok(Some(0))
                }
                UDP_TX_PAUSE => {
                    if !slot.tx_busy {
                        slot.tx_paused = true;
                        return Ok(Some(slot.tx_head as u64));
                    }
                    if attempt == 4096 {
                        return Err(LINUX_EBUSY);
                    }
                    slot.tx_paused = true;
                    Ok(None)
                }
                UDP_TX_RESUME => {
                    if slot.tx_busy {
                        return Err(LINUX_EBUSY);
                    }
                    slot.tx_paused = false;
                    Ok(Some(0))
                }
                UDP_RX_LOCAL_ON => {
                    if slot.frozen || slot.rx_fill_busy {
                        return Err(LINUX_EBUSY);
                    }
                    slot.local_closing = false;
                    slot.local_route.rx_local_fused = true;
                    Ok(Some(0))
                }
                UDP_RX_LOCAL_OFF => {
                    if !slot.rx_fill_busy {
                        slot.local_route.rx_local_fused = false;
                        slot.local_closing = false;
                        return Ok(Some(header(&slot.backing).published_head() as u64));
                    }
                    if attempt == 4096 {
                        if owns_local_close {
                            slot.local_closing = false;
                        }
                        return Err(LINUX_EBUSY);
                    }
                    slot.local_closing = true;
                    owns_local_close = true;
                    Ok(None)
                }
                _ => {
                    if slot.busy || slot.frozen || slot.tx_busy || slot.rx_fill_busy {
                        return Err(LINUX_EBUSY);
                    }
                    tx_header(&slot.backing)
                        .flags
                        .fetch_or(wire::TX_FLAG_RETIRED, Ordering::Release);
                    slot.local_route = LocalRoute::default();
                    slot.token = 0;
                    Ok(Some(0))
                }
            }
        })?;
        if let Some(ret) = outcome {
            if !matches!(op, UDP_RX_FREEZE | UDP_TX_PAUSE | UDP_RX_LOCAL_OFF) {
                broker_ops::waitset_broker_ops::wake_netd_credit_waiters(token);
            }
            if notify_work {
                let _ = ipc_ops::notify_owned_endpoint(notify_ep, binding.1);
            }
            return Ok(ret);
        }
        multitask::yield_now();
    }
    Err(LINUX_EBUSY)
}

/// Caller holds the exact netd publication but not the TCP stream lock.
pub(super) fn immediate_read_level(epoch: u64, token: u64, attached: bool) -> Option<bool> {
    let mut slots = UDP.lock();
    let slot = match (find(&mut slots, epoch, token), attached) {
        (None, false) => return Some(false),
        (Some(slot), true) if !slot.frozen => slot,
        _ => return None,
    };
    let hdr = header(&slot.backing);
    let tail = hdr.released_tail();
    if wire::used(hdr.published_head(), tail)? == 0 {
        return Some(false);
    }
    let offset = wire::cell_offset(tail);
    let mut meta = [0; wire::META_BYTES];
    // SAFETY: Acquire of the published head observes the complete record.
    // The UDP lock prevents a kernel consumer from releasing this cell;
    // netd may only consume after FREEZE, which also takes this lock.
    unsafe {
        core::ptr::copy_nonoverlapping(
            slot.backing.pages[offset / wire::PAGE_BYTES].add(offset % wire::PAGE_BYTES),
            meta.as_mut_ptr(), meta.len(),
        );
    }
    Some(wire::decode_meta(&meta).is_some())
}

pub(super) fn space_ready_for_endpoint(epoch: u64, endpoint: u64) -> bool {
    UDP.lock().iter().flatten().any(|slot| {
        if slot.epoch != epoch || slot.token == 0 || slot.frozen {
            return false;
        }
        if endpoint != 0 && slot.notify_endpoint != endpoint {
            return false;
        }
        let h = header(&slot.backing);
        let rx_space = h.space_armed.load(Ordering::Acquire) != 0
            && wire::used(h.published_head(), slot.tail).is_some_and(|n| n < wire::CELLS);
        let txh = tx_header(&slot.backing);
        let tx_work = !slot.tx_paused
            && txh.work_armed.load(Ordering::Acquire) != 0
            && txh.released_tail() != slot.tx_head;
        rx_space || tx_work
    })
}

pub(in crate::user::syscall::linux) fn poll_read(token: u64, events: u32) -> Option<(u32, u64)> {
    const RW_DATA_EVENTS: u32 = READ_DATA_EVENTS | WRITE_DATA_EVENTS;
    if !enabled() || events == 0 || events & !RW_DATA_EVENTS != 0 {
        return None;
    }
    let binding = with_publication(|p| p)?;
    let generation = service_ops::vfs_socket::netd_wait_generation(token, binding.2)?;
    bound(binding, |slots| {
        let slot = find(slots, binding.2, token)
            .filter(|s| !s.frozen)
            .ok_or(LINUX_EAGAIN)?;
        let mut revents = 0_u32;
        if events & READ_DATA_EVENTS != 0 {
            let h = header(&slot.backing);
            if h.flags.load(Ordering::Acquire) & wire::FLAG_POLICY != 0 {
                return Err(LINUX_EAGAIN);
            }
            // Generic poll arms against the service generation and rechecks
            // the ring. Netd publishes a generation whenever the head changes,
            // even if another reader emptied the ring before the observation.
            let count = wire::used(h.published_head(), slot.tail).ok_or(LINUX_EPROTO)?;
            if count != 0 {
                revents |= events & READ_DATA_EVENTS;
            }
        }
        if events & WRITE_DATA_EVENTS != 0 {
            if slot.tx_paused {
                return Err(LINUX_EAGAIN);
            }
            let txh = tx_header(&slot.backing);
            if txh.flags.load(Ordering::Acquire) & (wire::TX_FLAG_POLICY | wire::TX_FLAG_RETIRED)
                != 0
            {
                return Err(LINUX_EAGAIN);
            }
            let used = wire::tx_used(slot.tx_head, txh.released_tail()).ok_or(LINUX_EPROTO)?;
            if used < wire::TX_CELLS {
                revents |= events & WRITE_DATA_EVENTS;
            }
        }
        Ok((revents, generation))
    })
    .ok()
}

fn wait_for_udp_event(
    token: u64,
    epoch: u64,
    want_rx: bool,
    want_tx: bool,
) -> LinuxResult<bool> {
    use broker_ops::waitset_broker_ops::{
        ProviderObservation, register_waitset_waiters, remove_waitset_waiters,
        waitset_waiters_match,
    };
    use rustos_user_abi::syscall::WAITSET_PROVIDER_NETD;

    let Some(task_id) = multitask::current_task_id() else {
        return Err(LINUX_EINVAL);
    };
    let Some(process_id) = multitask::current_user_process_id() else {
        return Err(LINUX_EINVAL);
    };
    let generation = service_ops::vfs_socket::netd_wait_generation(token, epoch).unwrap_or(1);
    let observation = [ProviderObservation {
        provider: WAITSET_PROVIDER_NETD,
        object_id: token,
        generation,
    }];
    register_waitset_waiters(task_id, process_id, &observation)?;
    if !multitask::arm_block_current_task() {
        remove_waitset_waiters(task_id);
        if multitask::current_task_id() != Some(task_id) {
            return Err(LINUX_EINVAL);
        }
        multitask::cond_resched();
        return Ok(true);
    }
    let still_waiting = with_publication(|current| {
        if !current.is_some_and(|(_, _, live)| live == epoch) {
            return false;
        }
        let mut slots = UDP.lock();
        let Some(slot) = find(&mut slots, epoch, token) else {
            return false;
        };
        if want_rx {
            let h = header(&slot.backing);
            let flags = h.flags.load(Ordering::Acquire);
            if slot.frozen || flags & (wire::FLAG_POLICY | wire::FLAG_RECV_TIMEOUT) != 0 {
                return false;
            }
            wire::used(h.published_head(), slot.tail).is_none_or(|n| n == 0)
        } else if want_tx {
            let txh = tx_header(&slot.backing);
            let flags = txh.flags.load(Ordering::Acquire);
            if slot.tx_paused
                || flags & (wire::TX_FLAG_POLICY | wire::TX_FLAG_SND_TIMEOUT | wire::TX_FLAG_RETIRED)
                    != 0
            {
                return false;
            }
            stream_wait::arm([Some(&txh.wait_armed)]);
            wire::tx_used(slot.tx_head, txh.released_tail())
                .is_some_and(|used| used == wire::TX_CELLS)
        } else {
            false
        }
    });
    if !still_waiting || !waitset_waiters_match(task_id, process_id, &observation) {
        remove_waitset_waiters(task_id);
        let _ = multitask::cancel_block_current_task();
        return Ok(true);
    }
    if service_ops::poll_epoll::has_unmasked_pending_signal() {
        remove_waitset_waiters(task_id);
        let _ = multitask::cancel_block_current_task();
        multitask::cond_resched();
        return if current_wait_interrupted() {
            Err(LINUX_EINTR)
        } else {
            Ok(true)
        };
    }
    let committed = multitask::commit_block_current_task_and_yield();
    remove_waitset_waiters(task_id);
    if committed.is_none() {
        return Err(LINUX_EINVAL);
    }
    if current_wait_interrupted() {
        return Err(LINUX_EINTR);
    }
    Ok(true)
}

/// A ready record can be consumed even by a blocking caller. An empty
/// blocking receive waits in Ring 0 unless `IP_RECVERR` or `SO_RCVTIMEO` is active.
pub(in crate::user::syscall::linux) fn try_read(
    token: u64,
    epoch: u64,
    nonblocking: bool,
    peek: bool,
    copy: impl FnOnce(&[u8], &[u8]) -> LinuxResult<u64>,
) -> Option<LinuxResult<u64>> {
    let mut copy = Some(copy);
    loop {
        let binding = with_publication(|p| p.filter(|&(_, _, live)| live == epoch))?;
        enum Action {
            Fallback,
            Yield,
            Wait,
            Copy {
                tail: u32,
                backing: Arc<SlotBacking>,
            },
        }
        let claim = bound(binding, |slots| {
            let Some(slot) = find(slots, epoch, token) else {
                return Ok(Action::Fallback);
            };
            if slot.frozen {
                return Ok(Action::Fallback);
            }
            let h = header(&slot.backing);
            let flags = h.flags.load(Ordering::Acquire);
            if flags & wire::FLAG_POLICY != 0 {
                return Ok(Action::Fallback);
            }
            if slot.busy {
                return Ok(Action::Yield);
            }
            let count = wire::used(h.published_head(), slot.tail).ok_or(LINUX_EPROTO)?;
            if count == 0 {
                return if nonblocking {
                    Err(LINUX_EAGAIN)
                } else if flags & wire::FLAG_RECV_TIMEOUT != 0 {
                    Ok(Action::Fallback)
                } else {
                    Ok(Action::Wait)
                };
            }
            slot.busy = true;
            Ok(Action::Copy {
                tail: slot.tail,
                backing: slot.backing.clone(),
            })
        });
        let (tail, backing) = match claim {
            Ok(Action::Copy { tail, backing }) => (tail, backing),
            Ok(Action::Fallback) | Err(LINUX_ESTALE) => return None,
            Ok(Action::Yield) => {
                if current_wait_interrupted() {
                    return Some(Err(LINUX_EINTR));
                }
                multitask::yield_now();
                continue;
            }
            Ok(Action::Wait) => match wait_for_udp_event(token, epoch, true, false) {
                Ok(true) => continue,
                Ok(false) => return None,
                Err(errno) => return Some(Err(errno)),
            },
            Err(errno) => return Some(Err(errno)),
        };
        let result = (|| {
            let off = wire::cell_offset(tail);
            let mut meta = [0; wire::META_BYTES];
            // SAFETY: the claimed record lies within one pinned page. The producer
            // cannot reuse the cell until our consumer cursor is released.
            let cell = unsafe { backing.pages[off / wire::PAGE_BYTES].add(off % wire::PAGE_BYTES) };
            // SAFETY: the metadata is within the live cell and local buffer.
            unsafe { core::ptr::copy_nonoverlapping(cell, meta.as_mut_ptr(), meta.len()) };
            let (len, address) = wire::decode_meta(&meta).ok_or(LINUX_EPROTO)?;
            // SAFETY: `off % PAGE_BYTES` is 0 or 2048 and `META_BYTES + len <= 2048`,
            // so the entire payload lies within one pinned direct-map page.
            let payload = unsafe { core::slice::from_raw_parts(cell.add(wire::META_BYTES), len) };
            let f = copy.take().ok_or(LINUX_EINVAL)?;
            f(payload, address)
        })();
        let mut wake_ep = binding.0;
        let more = bound(binding, |slots| {
            let slot = find(slots, epoch, token)
                .filter(|s| Arc::ptr_eq(&s.backing, &backing))
                .ok_or(LINUX_ESTALE)?;
            slot.busy = false;
            if result.is_err() || peek {
                return Ok(false);
            }
            wake_ep = slot.notify_endpoint;
            let h = header(&slot.backing);
            slot.tail = tail.wrapping_add(1);
            h.release_tail(slot.tail);
            stream_wait::publication_barrier();
            Ok(stream_wait::take(&h.space_armed))
        });
        if more == Ok(true) {
            let _ = ipc_ops::notify_owned_endpoint(wake_ep, binding.1);
        }
        return Some(result);
    }
}

fn parse_sockaddr_dst(address: &[u8], expected_family: u8, ipv6_only: bool) -> Option<(u8, [u8; 16], u16, bool)> {
    match address {
        [2, 0, p0, p1, a, b, c, d, ..] if address.len() == 16 && u64::from(expected_family) == linux_abi::AF_INET => {
            let port = u16::from_be_bytes([*p0, *p1]);
            if port == 0 {
                return None;
            }
            let ip = [*a, *b, *c, *d];
            // Reject unspecified, multicast, broadcast/subnet-broadcast to let netd apply exact policy.
            if ip == [0, 0, 0, 0] || ip[0] >= 224 || ip[3] == 255 {
                return None;
            }
            let mut ip16 = [0_u8; 16];
            ip16[..4].copy_from_slice(&ip);
            let is_loopback = ip == [127, 0, 0, 1];
            Some((linux_abi::AF_INET as u8, ip16, port, is_loopback))
        }
        [10, 0, p0, p1, ..] if address.len() == 28 && u64::from(expected_family) == linux_abi::AF_INET6 => {
            let port = u16::from_be_bytes([*p0, *p1]);
            if port == 0 {
                return None;
            }
            let mut ip16 = [0_u8; 16];
            ip16.copy_from_slice(&address[8..24]);
            if ip16 == [0; 16] || ip16[0] == 0xff {
                return None;
            }
            if ipv6_only && ip16[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                return None;
            }
            let is_loopback = ip16 == IPV6_LOOPBACK;
            Some((linux_abi::AF_INET6 as u8, ip16, port, is_loopback))
        }
        _ => None,
    }
}

fn find_local_rx_slot(
    slots: &mut Slots,
    epoch: u64,
    src_idx: usize,
    dst_family: u8,
    dst_ip: &[u8; 16],
    dst_port: u16,
    src_family: u8,
    src_ip: &[u8; 16],
    src_port: u16,
) -> Option<(usize, u64, u32, Arc<SlotBacking>)> {
    for (idx, maybe_slot) in slots.iter_mut().enumerate() {
        if idx == src_idx {
            continue;
        }
        let Some(dst) = maybe_slot.as_mut() else {
            continue;
        };
        if dst.epoch != epoch || dst.token == 0 || dst.frozen || dst.local_closing || dst.rx_fill_busy
        {
            continue;
        }
        if !dst
            .local_route
            .matches_local_rx(dst_family, dst_ip, dst_port, src_family, src_ip, src_port)
        {
            continue;
        }
        let h = header(&dst.backing);
        if h.flags.load(Ordering::Acquire) & wire::FLAG_POLICY != 0 {
            continue;
        }
        let head = h.published_head();
        let tail = h.released_tail();
        if wire::used(head, tail).is_some_and(|n| n < wire::CELLS) {
            dst.rx_fill_busy = true;
            return Some((idx, dst.token, head, dst.backing.clone()));
        }
    }
    None
}

pub(in crate::user::syscall::linux) fn try_send_with(
    token: u64,
    epoch: u64,
    data_len: usize,
    msg_flags: u32,
    address: &[u8],
    nonblocking: bool,
    copy_payload: impl FnOnce(&mut [u8]) -> LinuxResult<()>,
) -> Option<LinuxResult<u64>> {
    if data_len > wire::PAYLOAD_MAX {
        return None;
    }
    let mut copy_payload = Some(copy_payload);
    loop {
        let binding = with_publication(|p| p.filter(|&(_, _, live)| live == epoch))?;
        enum Action {
            Fallback,
            Yield,
            Wait,
            DirectLocal {
                dst_idx: usize,
                dst_token: u64,
                dst_backing: Arc<SlotBacking>,
                dst_head: u32,
                src_addr: [u8; wire::ADDRESS_BYTES],
                src_addr_len: usize,
            },
            TxRing {
                src_idx: usize,
                src_backing: Arc<SlotBacking>,
                tx_head: u32,
            },
        }
        let plan = bound(binding, |slots| {
            let Some(src_idx) = slots
                .iter()
                .position(|s| s.as_ref().is_some_and(|slot| slot.epoch == epoch && slot.token == token))
            else {
                return Ok(Action::Fallback);
            };
            let Some(src) = slots.get(src_idx).and_then(Option::as_ref) else {
                return Ok(Action::Fallback);
            };
            if src.tx_paused {
                return Ok(Action::Fallback);
            }
            let txh = tx_header(&src.backing);
            let txf = txh.flags.load(Ordering::Acquire);
            if txf & (wire::TX_FLAG_POLICY | wire::TX_FLAG_RETIRED) != 0 {
                return Ok(Action::Fallback);
            }
            if src.tx_busy {
                return Ok(Action::Yield);
            }
            let local_route = src.local_route;
            if local_route.family == 0 {
                return Ok(Action::Fallback);
            }
            let tx_head = src.tx_head;
            let tx_tail = txh.released_tail();
            let tx_used = wire::tx_used(tx_head, tx_tail).ok_or(LINUX_EPROTO)?;

            let dst_parsed = if address.is_empty() {
                let Some((pf, pip, pport)) = local_route.peer else {
                    return Ok(Action::Fallback);
                };
                let is_loopback = match u64::from(pf) {
                    linux_abi::AF_INET => pip[..4] == [127, 0, 0, 1],
                    linux_abi::AF_INET6 => pip == IPV6_LOOPBACK,
                    _ => false,
                };
                (pf, pip, pport, is_loopback)
            } else {
                let Some(parsed) = parse_sockaddr_dst(address, local_route.family, local_route.ipv6_only) else {
                    return Ok(Action::Fallback);
                };
                parsed
            };

            // Direct local loopback delivery when the TX ring is empty (FIFO)
            // and the destination is an attached local-fused slot with space.
            if tx_used == 0 && dst_parsed.3 {
                if let Some((src_sockaddr, src_addr_len)) = local_route.loopback_src_sockaddr() {
                    let src_ip = if u64::from(local_route.family) == linux_abi::AF_INET {
                        IPV4_LOOPBACK
                    } else {
                        IPV6_LOOPBACK
                    };
                    if let Some((dst_idx, dst_token, dst_head, dst_backing)) = find_local_rx_slot(
                        slots,
                        epoch,
                        src_idx,
                        dst_parsed.0,
                        &dst_parsed.1,
                        dst_parsed.2,
                        local_route.family,
                        &src_ip,
                        local_route.local_port,
                    ) {
                        return Ok(Action::DirectLocal {
                            dst_idx,
                            dst_token,
                            dst_backing,
                            dst_head,
                            src_addr: src_sockaddr,
                            src_addr_len,
                        });
                    }
                }
            }

            if tx_used < wire::TX_CELLS {
                let Some(src_mut) = slots.get_mut(src_idx).and_then(Option::as_mut) else {
                    return Ok(Action::Fallback);
                };
                src_mut.tx_busy = true;
                return Ok(Action::TxRing {
                    src_idx,
                    src_backing: src_mut.backing.clone(),
                    tx_head,
                });
            }
            if nonblocking {
                return Err(LINUX_EAGAIN);
            }
            if txf & wire::TX_FLAG_SND_TIMEOUT != 0 {
                return Ok(Action::Fallback);
            }
            Ok(Action::Wait)
        });

        match plan {
            Ok(Action::Fallback) | Err(LINUX_ESTALE) => return None,
            Ok(Action::Yield) => {
                if current_wait_interrupted() {
                    return Some(Err(LINUX_EINTR));
                }
                multitask::yield_now();
            }
            Ok(Action::Wait) => match wait_for_udp_event(token, epoch, false, true) {
                Ok(true) => continue,
                Ok(false) => return None,
                Err(errno) => return Some(Err(errno)),
            },
            Ok(Action::DirectLocal {
                dst_idx,
                dst_token,
                dst_backing,
                dst_head,
                src_addr,
                src_addr_len,
            }) => {
                let Some(meta) = wire::encode_meta(data_len, &src_addr[..src_addr_len]) else {
                    let _ = bound(binding, |slots| {
                        if let Some(dst) = slots[dst_idx]
                            .as_mut()
                            .filter(|s| s.epoch == epoch && Arc::ptr_eq(&s.backing, &dst_backing))
                        {
                            dst.rx_fill_busy = false;
                        }
                        Ok(())
                    });
                    return None;
                };
                let off = wire::cell_offset(dst_head);
                // SAFETY: `rx_fill_busy` owns the unpublished cell at `dst_head` within one pinned page.
                let cell = unsafe {
                    dst_backing.pages[off / wire::PAGE_BYTES].add(off % wire::PAGE_BYTES)
                };
                let copy_res = (|| {
                    if data_len != 0 {
                        // SAFETY: `META_BYTES + data_len <= CELL_BYTES` within one pinned page.
                        let dst_slice = unsafe {
                            core::slice::from_raw_parts_mut(cell.add(wire::META_BYTES), data_len)
                        };
                        let f = copy_payload.take().ok_or(LINUX_EINVAL)?;
                        f(dst_slice)?;
                    }
                    // SAFETY: `meta.len() == META_BYTES` within the cell header.
                    unsafe {
                        core::ptr::copy_nonoverlapping(meta.as_ptr(), cell, meta.len());
                    }
                    Ok(())
                })();
                let committed = bound(binding, |slots| {
                    let Some(dst) = slots[dst_idx]
                        .as_mut()
                        .filter(|s| s.epoch == epoch && Arc::ptr_eq(&s.backing, &dst_backing))
                    else {
                        return Ok(false);
                    };
                    dst.rx_fill_busy = false;
                    if copy_res.is_ok() && dst.token == dst_token && !dst.frozen {
                        let new_head = dst_head.wrapping_add(1);
                        header(&dst.backing).publish_head(new_head);
                        return Ok(true);
                    }
                    Ok(false)
                });
                if copy_res.is_ok() && committed == Ok(true) {
                    broker_ops::waitset_broker_ops::wake_netd_credit_waiters(dst_token);
                    return Some(Ok(data_len as u64));
                }
                return Some(copy_res.map(|()| data_len as u64));
            }
            Ok(Action::TxRing {
                src_idx,
                src_backing,
                tx_head,
            }) => {
                let Some(meta) = wire::encode_tx_meta(data_len, address, msg_flags) else {
                    let _ = bound(binding, |slots| {
                        if let Some(src) = slots[src_idx]
                            .as_mut()
                            .filter(|s| s.epoch == epoch && Arc::ptr_eq(&s.backing, &src_backing))
                        {
                            src.tx_busy = false;
                        }
                        Ok(())
                    });
                    return None;
                };
                let off = wire::tx_cell_offset(tx_head);
                // SAFETY: `tx_busy` owns the unpublished TX cell at `tx_head` within one pinned page.
                let cell = unsafe {
                    src_backing.pages[off / wire::PAGE_BYTES].add(off % wire::PAGE_BYTES)
                };
                let copy_res = (|| {
                    if data_len != 0 {
                        // SAFETY: `TX_META_BYTES + data_len <= CELL_BYTES` within one pinned page.
                        let dst_slice = unsafe {
                            core::slice::from_raw_parts_mut(cell.add(wire::TX_META_BYTES), data_len)
                        };
                        let f = copy_payload.take().ok_or(LINUX_EINVAL)?;
                        f(dst_slice)?;
                    }
                    // SAFETY: `meta.len() == TX_META_BYTES` within the cell header.
                    unsafe {
                        core::ptr::copy_nonoverlapping(meta.as_ptr(), cell, meta.len());
                    }
                    Ok(())
                })();
                let mut wake_ep = 0_u64;
                let _ = bound(binding, |slots| {
                    let Some(src) = slots[src_idx]
                        .as_mut()
                        .filter(|s| s.epoch == epoch && Arc::ptr_eq(&s.backing, &src_backing))
                    else {
                        return Ok(());
                    };
                    src.tx_busy = false;
                    if copy_res.is_ok() {
                        let new_head = tx_head.wrapping_add(1);
                        src.tx_head = new_head;
                        let txh = tx_header(&src.backing);
                        txh.publish_head(new_head);
                        stream_wait::publication_barrier();
                        let cur_tail = txh.released_tail();
                        if cur_tail == tx_head || stream_wait::take(&txh.work_armed) {
                            wake_ep = src.notify_endpoint;
                        }
                    }
                    Ok(())
                });
                if wake_ep != 0 {
                    let _ = ipc_ops::notify_owned_endpoint(wake_ep, binding.1);
                }
                return Some(copy_res.map(|()| data_len as u64));
            }
            Err(errno) => return Some(Err(errno)),
        }
    }
}
