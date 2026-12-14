//! Shared-memory TCP stream ring custody. `netd` owns all TCP/socket policy;
//! Ring 0 validates sealed memfd-backed pages, serializes per-description user
//! copies, and wakes waiters on producer/consumer transitions.

use super::marshal::LINUX_EPROTO;
use super::*;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustos_user_abi::stream_wait;
use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_REGION_BYTES, NET_STREAM_DETACH_PAUSE_RX, NET_STREAM_DETACH_PAUSE_TX,
    NET_STREAM_DETACH_RESUME_RX, NET_STREAM_DETACH_RESUME_TX, NET_STREAM_DETACH_RETIRE,
    STREAM_RING_REGION_BYTES, STREAM_RING_RX_BYTES, STREAM_RING_SLOTS, STREAM_RING_TX_BYTES,
    STREAM_RX_FLAG_EOF, STREAM_RX_FLAG_RESET, STREAM_RX_FLAG_RETIRED, STREAM_TX_FLAG_CLOSED,
    STREAM_TX_FLAG_RESET, STREAM_TX_FLAG_RETIRED, StreamRingHeader,
};

pub(super) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_STREAM_RING") != Some("0")
}

pub(super) struct SlotBacking {
    _memfd: multitask::MemfdHandle,
    pub(super) pages: Vec<*mut u8>,
}

// SAFETY: `SlotBacking` owns a sealed `MemfdHandle` whose backing frames remain
// pinned in the permanent kernel direct map until `SlotBacking` drops.
unsafe impl Send for SlotBacking {}
unsafe impl Sync for SlotBacking {}

impl SlotBacking {
    #[inline]
    fn header(&self) -> &StreamRingHeader {
        // SAFETY: `pages[0]` is a complete 4 KiB page >= `size_of::<StreamRingHeader>()`,
        // page-aligned, and live while `self` is retained.
        unsafe { &*(self.pages[0].cast::<StreamRingHeader>()) }
    }
}

struct Slot {
    backing: Arc<SlotBacking>,
    token: u64,
    rx_busy: bool,
    tx_busy: bool,
    rx_paused: bool,
    tx_paused: bool,
    rx_tail_shadow: u32,
    tx_head_shadow: u32,
}

struct Registry {
    epoch: u64,
    slots: [Option<Slot>; STREAM_RING_SLOTS],
    packet_batch: Option<Arc<SlotBacking>>,
}

impl Registry {
    const fn new() -> Self {
        Self {
            epoch: 0,
            slots: [const { None }; STREAM_RING_SLOTS],
            packet_batch: None,
        }
    }

    fn find(&self, token: u64) -> Option<usize> {
        if token == 0 {
            return None;
        }
        self.slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|slot| slot.token == token))
    }
}

// Leaf lock taken under the exact netd service publication guard when both are
// needed. Never held across allocations, user copies, or scheduler wakes.
static STREAM: nucleus_core::util::lockdep::TrackedSpinLock<
    Registry,
    { nucleus_core::util::lockdep::LockClass::NetdStreamTx as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(Registry::new());

type Binding = (u64, u64, u64);

fn with_publication<T>(f: impl FnOnce(Option<Binding>) -> T) -> T {
    ipc_ops::with_service_publication(linux_abi::IPC_SERVICE_NETD, f)
}

fn with_binding<T>(binding: Binding, f: impl FnOnce(&mut Registry) -> T) -> Result<T, i64> {
    with_publication(|current| {
        if current != Some(binding) {
            return Err(LINUX_ESTALE);
        }
        Ok(f(&mut STREAM.lock()))
    })
}

fn owned_publication() -> Result<Binding, i64> {
    let caller = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
    with_publication(|p| p.filter(|&(_, owner, _)| owner == caller)).ok_or(LINUX_EPERM)
}

pub(super) fn retire_unpublished() {
    for i in 0..STREAM_RING_SLOTS {
        let old = with_publication(|current| {
            let mut reg = STREAM.lock();
            if current.is_some_and(|(_, _, epoch)| epoch == reg.epoch) {
                return None;
            }
            if let Some(slot) = reg.slots[i].as_mut() {
                let hdr = slot.backing.header();
                hdr.rx_flags.fetch_or(STREAM_RX_FLAG_RETIRED, Ordering::Release);
                hdr.tx_flags.fetch_or(STREAM_TX_FLAG_RETIRED, Ordering::Release);
            }
            reg.slots[i].take()
        });
        drop(old);
    }
    let old_batch = with_publication(|current| {
        let mut reg = STREAM.lock();
        if current.is_some_and(|(_, _, epoch)| epoch == reg.epoch) {
            return None;
        }
        reg.packet_batch.take()
    });
    drop(old_batch);
}

fn sealed_memfd_backing(fd: u64, expected_bytes: usize) -> Result<Arc<SlotBacking>, i64> {
    let expected_pages = expected_bytes.div_ceil(4096);
    let memfd = multitask::with_current_user_process_state(|_, _, state| {
        let entry = state.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::Memfd(memfd) => Some(memfd.clone()),
            _ => None,
        }
    })
    .flatten()
    .ok_or(LINUX_EBADF)?;
    let pages = memfd
        .sealed_direct_pages(expected_bytes)
        .filter(|p| p.len() == expected_pages)
        .ok_or(LINUX_EINVAL)?;
    Ok(Arc::new(SlotBacking { _memfd: memfd, pages }))
}

fn advance_epoch_if_stale(reg: &mut Registry, epoch: u64) -> Option<Arc<SlotBacking>> {
    if reg.epoch == epoch {
        return None;
    }
    for s in reg.slots.iter_mut() {
        if let Some(old) = s.take() {
            let hdr = old.backing.header();
            hdr.rx_flags.fetch_or(STREAM_RX_FLAG_RETIRED, Ordering::Release);
            hdr.tx_flags.fetch_or(STREAM_TX_FLAG_RETIRED, Ordering::Release);
        }
    }
    reg.epoch = epoch;
    reg.packet_batch.take()
}

pub(super) fn packet_batch_map(fd: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    let backing = sealed_memfd_backing(fd, NET_BROKER_BATCH_REGION_BYTES)?;
    let (old_epoch_batch, old_batch) = with_binding(binding, |reg| {
        let old_epoch_batch = advance_epoch_if_stale(reg, binding.2);
        let old_batch = reg.packet_batch.replace(backing);
        (old_epoch_batch, old_batch)
    })?;
    drop((old_epoch_batch, old_batch));
    Ok(0)
}

pub(super) fn packet_batch_backing() -> Result<Arc<SlotBacking>, i64> {
    let binding = owned_publication()?;
    with_binding(binding, |reg| {
        if reg.epoch != binding.2 {
            return Err(LINUX_ESTALE);
        }
        reg.packet_batch.clone().ok_or(LINUX_EFAULT)
    })?
}

/// Maps a sealed `STREAM_RING_REGION_BYTES` memfd into kernel slot `slot_idx`.
pub(super) fn slot_map(slot_idx: usize, fd: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if slot_idx >= STREAM_RING_SLOTS {
        return Err(LINUX_EINVAL);
    }
    let backing = sealed_memfd_backing(fd, STREAM_RING_REGION_BYTES)?;
    let mut dropped_old = None;
    let mut dropped_batch = None;
    with_binding(binding, |reg| {
        dropped_batch = advance_epoch_if_stale(reg, binding.2);
        if reg.slots[slot_idx]
            .as_ref()
            .is_some_and(|s| s.token != 0 || s.rx_busy || s.tx_busy)
        {
            return Err(LINUX_EBUSY);
        }
        dropped_old = reg.slots[slot_idx].replace(Slot {
            backing,
            token: 0,
            rx_busy: false,
            tx_busy: false,
            rx_paused: false,
            tx_paused: false,
            rx_tail_shadow: 0,
            tx_head_shadow: 0,
        });
        Ok(())
    })??;
    drop((dropped_old, dropped_batch));
    Ok(0)
}

pub(super) fn attach(slot_idx: usize, token: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if slot_idx >= STREAM_RING_SLOTS || token == 0 {
        return Err(LINUX_EINVAL);
    }
    if !service_ops::vfs_socket::live_netd_socket_ref(token, binding.2) {
        return Err(LINUX_ESTALE);
    }
    with_binding(binding, |reg| {
        if reg.epoch != binding.2 {
            return Err(LINUX_ESTALE);
        }
        if reg.find(token).is_some() {
            return Err(LINUX_EEXIST);
        }
        let slot = reg.slots[slot_idx].as_mut().ok_or(LINUX_ENOENT)?;
        if slot.token != 0 || slot.rx_busy || slot.tx_busy {
            return Err(LINUX_EBUSY);
        }
        // Reset header atomics cleanly before publishing the token.
        // SAFETY: `pages[0]` is a live 4 KiB page and no consumer/producer owns `slot`.
        unsafe {
            core::ptr::write_bytes(
                slot.backing.pages[0],
                0,
                core::mem::size_of::<StreamRingHeader>(),
            );
        }
        fence(Ordering::Release);
        slot.token = token;
        slot.rx_paused = false;
        slot.tx_paused = false;
        slot.rx_tail_shadow = 0;
        slot.tx_head_shadow = 0;
        Ok(0)
    })?
}

pub(super) fn detach(slot_idx: usize, token: u64, mode: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if slot_idx >= STREAM_RING_SLOTS || token == 0 || mode > NET_STREAM_DETACH_RESUME_RX {
        return Err(LINUX_EINVAL);
    }
    let mut spins = 0_usize;
    let wake_waiters = loop {
        enum Step {
            Done(bool),
            Yield,
        }
        let step = with_binding(binding, |reg| {
            if reg.epoch != binding.2 {
                return Err(LINUX_ESTALE);
            }
            let slot = reg.slots[slot_idx].as_mut().ok_or(LINUX_ENOENT)?;
            if slot.token != token {
                return Err(LINUX_ENOENT);
            }
            match mode {
                NET_STREAM_DETACH_PAUSE_TX => {
                    slot.tx_paused = true;
                    if slot.tx_busy {
                        return Ok(Step::Yield);
                    }
                    Ok(Step::Done(false))
                }
                NET_STREAM_DETACH_RESUME_TX => {
                    slot.tx_paused = false;
                    Ok(Step::Done(true))
                }
                NET_STREAM_DETACH_PAUSE_RX => {
                    slot.rx_paused = true;
                    if slot.rx_busy {
                        return Ok(Step::Yield);
                    }
                    Ok(Step::Done(false))
                }
                NET_STREAM_DETACH_RESUME_RX => {
                    slot.rx_paused = false;
                    Ok(Step::Done(true))
                }
                NET_STREAM_DETACH_RETIRE => {
                    slot.rx_paused = true;
                    slot.tx_paused = true;
                    let hdr = slot.backing.header();
                    hdr.rx_flags.fetch_or(STREAM_RX_FLAG_RETIRED, Ordering::Release);
                    hdr.tx_flags.fetch_or(STREAM_TX_FLAG_RETIRED, Ordering::Release);
                    if slot.rx_busy || slot.tx_busy {
                        return Ok(Step::Yield);
                    }
                    slot.token = 0;
                    Ok(Step::Done(true))
                }
                _ => Err(LINUX_EINVAL),
            }
        })??;
        match step {
            Step::Done(wake) => break wake,
            Step::Yield => {
                spins += 1;
                if spins > 4096 {
                    return Err(LINUX_EBUSY);
                }
                multitask::cond_resched();
            }
        }
    };
    if wake_waiters {
        broker_ops::waitset_broker_ops::wake_netd_credit_waiters(token);
    }
    Ok(0)
}

pub(super) fn wake(token: u64) -> Result<u64, i64> {
    let _binding = owned_publication()?;
    if token == 0 {
        return Err(LINUX_EINVAL);
    }
    broker_ops::waitset_broker_ops::wake_netd_credit_waiters(token);
    Ok(0)
}

/// Level check used before parking netd on `SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED`.
pub(super) fn has_ready_for(epoch: u64) -> bool {
    let reg = STREAM.lock();
    if reg.epoch != epoch {
        return false;
    }
    for slot in reg.slots.iter().flatten() {
        if slot.token == 0 {
            continue;
        }
        let hdr = slot.backing.header();
        if !slot.tx_paused
            && hdr.tx_work_armed.load(Ordering::Acquire) == 1
            && slot.tx_head_shadow != hdr.tx_tail.load(Ordering::Acquire)
        {
            return true;
        }
        if !slot.rx_paused && hdr.rx_space_armed.load(Ordering::Acquire) == 1 {
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            if (rx_head.wrapping_sub(slot.rx_tail_shadow) as usize) < STREAM_RING_RX_BYTES {
                return true;
            }
        }
    }
    false
}

pub(super) fn rx_avail(token: u64) -> Option<usize> {
    let binding = with_publication(|p| p)?;
    let reg = STREAM.lock();
    if reg.epoch != binding.2 {
        return None;
    }
    let idx = reg.find(token)?;
    let slot = reg.slots[idx].as_ref()?;
    if slot.rx_paused {
        return None;
    }
    let hdr = slot.backing.header();
    if hdr.rx_flags.load(Ordering::Acquire) & STREAM_RX_FLAG_RETIRED != 0 {
        return None;
    }
    let avail = hdr.rx_head.load(Ordering::Acquire).wrapping_sub(slot.rx_tail_shadow) as usize;
    (avail <= STREAM_RING_RX_BYTES).then_some(avail)
}

const READ_DATA_EVENTS: u32 = linux_abi::POLLIN as u32 | linux_abi::POLLRDNORM as u32;
const WRITE_DATA_EVENTS: u32 = linux_abi::POLLOUT as u32 | linux_abi::POLLWRNORM as u32;

fn ring_data_readiness(
    events: u32, rx_flags: u32, tx_flags: u32, rx_avail: usize, tx_used: usize,
) -> Option<u32> {
    // FIN, reset, urgent data and hangup are stack state. Never infer
    // terminal events by combining half-close flags in the byte ring.
    if events == 0 || events & !(READ_DATA_EVENTS | WRITE_DATA_EVENTS) != 0
        || rx_flags != 0 || tx_flags != 0
        || rx_avail > STREAM_RING_RX_BYTES || tx_used > STREAM_RING_TX_BYTES
    {
        return None;
    }
    let read = if rx_avail > 0 { READ_DATA_EVENTS } else { 0 };
    let write = if tx_used < STREAM_RING_TX_BYTES { WRITE_DATA_EVENTS } else { 0 };
    Some(events & (read | write))
}

pub(super) fn poll_attached(token: u64, events: u32) -> Option<(u32, u64)> {
    attached_readiness(token, events, None)
}

pub(super) fn epoll_ready_attached(token: u64, events: u32, epoch: u64) -> Option<(u32, u64)> {
    attached_readiness(token, events, Some(epoch))
}

fn attached_readiness(token: u64, events: u32, epoll_epoch: Option<u64>) -> Option<(u32, u64)> {
    let binding = with_publication(|p| p)?;
    if epoll_epoch.is_some_and(|epoch| epoch != binding.2)
        || !service_ops::vfs_socket::live_netd_socket_ref(token, binding.2)
    {
        return None;
    }
    // Sample before reading readiness: a transition between checking an
    // empty ring and arming the wait set must publish a newer generation.
    let generation = broker_ops::waitset_broker_ops::published_provider_readiness(
        rustos_user_abi::syscall::WAITSET_PROVIDER_NETD,
        token,
    )
    .map_or(1, |(_, generation)| generation);
    let revents = with_binding(binding, |reg| {
        if reg.epoch != binding.2 {
            return None;
        }
        let idx = reg.find(token)?;
        let slot = reg.slots[idx].as_ref()?;
        if slot.rx_paused || slot.tx_paused {
            return None;
        }
        let hdr = slot.backing.header();
        let compute = || {
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let tx_tail = hdr.tx_tail.load(Ordering::Acquire);
            ring_data_readiness(
                events, hdr.rx_flags.load(Ordering::Acquire), hdr.tx_flags.load(Ordering::Acquire),
                rx_head.wrapping_sub(slot.rx_tail_shadow) as usize,
                slot.tx_head_shadow.wrapping_sub(tx_tail) as usize,
            )
        };
        let ready = compute()?;
        if epoll_epoch.is_some() {
            // Ring RX can lag bytes still in the stack. Only an immediately
            // returnable, complete data mask substitutes for the batch.
            return (ready == events).then_some(ready);
        }
        if ready != 0 {
            return Some(ready);
        }
        // Preserve poll's ring-empty arm/recheck.
        stream_wait::arm([
            (events & READ_DATA_EVENTS != 0).then_some(&hdr.rx_wait_armed),
            (events & WRITE_DATA_EVENTS != 0).then_some(&hdr.tx_wait_armed),
        ]);
        compute()
    })
    .ok()??;
    Some((revents, generation))
}

#[cfg(test)]
mod readiness_tests {
    use super::*;

    #[test]
    fn stream_ring_reports_only_ordinary_data_levels() {
        let read = linux_abi::POLLIN as u32;
        let write = linux_abi::POLLOUT as u32;
        assert_eq!(ring_data_readiness(read | write, 0, 0, 1, STREAM_RING_TX_BYTES - 1), Some(read | write));
        assert_eq!(ring_data_readiness(read | write, 0, 0, 0, 0), Some(write));
        assert_eq!(ring_data_readiness(write, 0, 0, 1, STREAM_RING_TX_BYTES), Some(0));
        for mask in [0, linux_abi::POLLPRI as u32, linux_abi::POLLRDHUP as u32] {
            assert_eq!(ring_data_readiness(mask, 0, 0, 1, 0), None);
        }
        assert_eq!(ring_data_readiness(read, STREAM_RX_FLAG_EOF, 0, 1, 0), None);
        assert_eq!(ring_data_readiness(write, 0, STREAM_TX_FLAG_CLOSED, 1, 0), None);
        assert_eq!(ring_data_readiness(write, STREAM_RX_FLAG_RESET, 0, 1, 0), None);
    }
}

/// SAFETY: Caller must hold `rx_busy == true` (for RX) or `tx_busy == true` (for TX)
/// on `backing` so the producer/consumer cursors do not overlap `start_pos..+len`.
unsafe fn copy_rx_to_user(
    pages: &[*mut u8],
    start_pos: u32,
    len: usize,
    user_ptr: u64,
) -> LinuxResult<()> {
    let mut done = 0_usize;
    let mut ring_off = (start_pos as usize) & (STREAM_RING_RX_BYTES - 1);
    while done < len {
        let page_idx = 1 + (ring_off >> 12);
        let page_off = ring_off & 4095;
        let chunk = (len - done)
            .min(4096 - page_off)
            .min(STREAM_RING_RX_BYTES - ring_off);
        // SAFETY: `pages` holds `STREAM_RING_PAGES` sealed direct-map pages.
        let src = unsafe { core::slice::from_raw_parts(pages[page_idx].add(page_off), chunk) };
        write_user_bytes(user_ptr + done as u64, src)?;
        done += chunk;
        ring_off = (ring_off + chunk) & (STREAM_RING_RX_BYTES - 1);
    }
    Ok(())
}

unsafe fn copy_tx_from_user(
    pages: &[*mut u8],
    start_pos: u32,
    len: usize,
    user_ptr: u64,
) -> LinuxResult<()> {
    let mut done = 0_usize;
    let mut ring_off = (start_pos as usize) & (STREAM_RING_TX_BYTES - 1);
    while done < len {
        let page_idx = 129 + (ring_off >> 12);
        let page_off = ring_off & 4095;
        let chunk = (len - done)
            .min(4096 - page_off)
            .min(STREAM_RING_TX_BYTES - ring_off);
        // SAFETY: `pages` holds `STREAM_RING_PAGES` sealed direct-map pages.
        let dst = unsafe { core::slice::from_raw_parts_mut(pages[page_idx].add(page_off), chunk) };
        read_user_bytes(user_ptr + done as u64, dst)?;
        done += chunk;
        ring_off = (ring_off + chunk) & (STREAM_RING_TX_BYTES - 1);
    }
    Ok(())
}

fn wait_for_stream_event(
    token: u64,
    epoch: u64,
    want_rx: bool,
    want_tx: bool,
) -> Result<bool, i64> {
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
    let generation =
        broker_ops::waitset_broker_ops::published_provider_readiness(WAITSET_PROVIDER_NETD, token)
            .map_or(1, |(_, generation)| generation);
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
        let reg = STREAM.lock();
        if reg.epoch != epoch {
            return false;
        }
        let Some(idx) = reg.find(token) else {
            return false;
        };
        let Some(slot) = reg.slots[idx].as_ref() else {
            return false;
        };
        if (want_rx && slot.rx_paused) || (want_tx && slot.tx_paused) {
            return false;
        }
        let hdr = slot.backing.header();
        stream_wait::arm([
            want_rx.then_some(&hdr.rx_wait_armed),
            want_tx.then_some(&hdr.tx_wait_armed),
        ]);
        let ready = if want_rx {
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
            rx_head != slot.rx_tail_shadow
                || (rx_flags & (STREAM_RX_FLAG_EOF | STREAM_RX_FLAG_RESET | STREAM_RX_FLAG_RETIRED)
                    != 0)
        } else {
            let tx_tail = hdr.tx_tail.load(Ordering::Acquire);
            let tx_flags = hdr.tx_flags.load(Ordering::Acquire);
            (slot.tx_head_shadow.wrapping_sub(tx_tail) as usize) < STREAM_RING_TX_BYTES
                || (tx_flags
                    & (STREAM_TX_FLAG_CLOSED | STREAM_TX_FLAG_RESET | STREAM_TX_FLAG_RETIRED)
                    != 0)
        };
        !ready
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

pub(super) fn try_recv(
    token: u64,
    epoch: u64,
    ptr: u64,
    len: usize,
    flags: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
    nonblocking: bool,
) -> Option<LinuxResult<u64>> {
    if len == 0 {
        return None;
    }
    let peek = flags & linux_abi::MSG_PEEK != 0;
    loop {
        let binding = with_publication(|p| p.filter(|&(_, _, live)| live == epoch))?;
        enum Action {
            Yield,
            Fallback,
            Wait,
            Eof,
            Copy {
                idx: usize,
                backing: Arc<SlotBacking>,
                tail: u32,
                take: usize,
            },
        }
        let action = with_binding(binding, |reg| {
            if reg.epoch != binding.2 {
                return Ok(Action::Fallback);
            }
            let Some(idx) = reg.find(token) else {
                return Ok(Action::Fallback);
            };
            let slot = reg.slots[idx].as_mut().unwrap();
            if slot.rx_paused {
                return Ok(Action::Fallback);
            }
            if slot.rx_busy {
                return Ok(Action::Yield);
            }
            let hdr = slot.backing.header();
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
            if rx_flags & STREAM_RX_FLAG_RETIRED != 0 {
                return Ok(Action::Fallback);
            }
            let avail = rx_head.wrapping_sub(slot.rx_tail_shadow) as usize;
            if avail > STREAM_RING_RX_BYTES {
                return Err(LINUX_EPROTO);
            }
            if avail > 0 {
                let take = avail.min(len);
                slot.rx_busy = true;
                return Ok(Action::Copy {
                    idx,
                    backing: slot.backing.clone(),
                    tail: slot.rx_tail_shadow,
                    take,
                });
            }
            if rx_flags & STREAM_RX_FLAG_RESET != 0 {
                return Ok(Action::Fallback);
            }
            if rx_flags & STREAM_RX_FLAG_EOF != 0 {
                return Ok(Action::Eof);
            }
            Ok(Action::Wait)
        });
        let action = match action {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Some(Err(e)),
            Err(_) => return None,
        };
        match action {
            Action::Fallback => return None,
            Action::Yield => {
                if current_wait_interrupted() {
                    return Some(Err(LINUX_EINTR));
                }
                multitask::cond_resched();
            }
            Action::Eof => {
                if addr_ptr != 0 && addrlen_ptr != 0 {
                    let _ = write_user_struct(addrlen_ptr, &0_u32);
                }
                return Some(Ok(0));
            }
            Action::Copy {
                idx,
                backing,
                tail,
                take,
            } => {
                let copied = unsafe { copy_rx_to_user(&backing.pages, tail, take, ptr) };
                if copied.is_ok() && addr_ptr != 0 && addrlen_ptr != 0 {
                    let _ = write_user_struct(addrlen_ptr, &0_u32);
                }
                let mut wake_netd = false;
                let _ = with_binding(binding, |reg| {
                    if let Some(slot) = reg.slots[idx].as_mut()
                        && Arc::ptr_eq(&slot.backing, &backing)
                    {
                        slot.rx_busy = false;
                        if copied.is_ok() && !peek {
                            let new_tail = tail.wrapping_add(take as u32);
                            slot.rx_tail_shadow = new_tail;
                            let hdr = slot.backing.header();
                            hdr.rx_tail.store(new_tail, Ordering::Release);
                            stream_wait::publication_barrier();
                            wake_netd = stream_wait::take(&hdr.rx_space_armed);
                        }
                    }
                });
                if wake_netd {
                    let _ = ipc_ops::notify_owned_endpoint(binding.0, binding.1);
                }
                return Some(copied.map(|()| take as u64));
            }
            Action::Wait => {
                if nonblocking {
                    return Some(Err(LINUX_EAGAIN));
                }
                match wait_for_stream_event(token, epoch, true, false) {
                    Ok(true) => continue,
                    Ok(false) => return None,
                    Err(errno) => return Some(Err(errno)),
                }
            }
        }
    }
}

pub(super) fn try_send(
    token: u64,
    epoch: u64,
    ptr: u64,
    len: usize,
    nonblocking: bool,
) -> Option<LinuxResult<u64>> {
    if len == 0 {
        return None;
    }
    loop {
        let binding = with_publication(|p| p.filter(|&(_, _, live)| live == epoch))?;
        enum Action {
            Yield,
            Fallback,
            Wait,
            Copy {
                idx: usize,
                backing: Arc<SlotBacking>,
                head: u32,
                put: usize,
            },
        }
        let action = with_binding(binding, |reg| {
            if reg.epoch != binding.2 {
                return Ok(Action::Fallback);
            }
            let Some(idx) = reg.find(token) else {
                return Ok(Action::Fallback);
            };
            let slot = reg.slots[idx].as_mut().unwrap();
            if slot.tx_paused {
                return Ok(Action::Fallback);
            }
            if slot.tx_busy {
                return Ok(Action::Yield);
            }
            let hdr = slot.backing.header();
            let tx_tail = hdr.tx_tail.load(Ordering::Acquire);
            let tx_flags = hdr.tx_flags.load(Ordering::Acquire);
            if tx_flags & (STREAM_TX_FLAG_CLOSED | STREAM_TX_FLAG_RESET | STREAM_TX_FLAG_RETIRED)
                != 0
            {
                return Ok(Action::Fallback);
            }
            let used = slot.tx_head_shadow.wrapping_sub(tx_tail) as usize;
            if used > STREAM_RING_TX_BYTES {
                return Err(LINUX_EPROTO);
            }
            let free = STREAM_RING_TX_BYTES - used;
            if free > 0 {
                let put = free.min(len);
                slot.tx_busy = true;
                return Ok(Action::Copy {
                    idx,
                    backing: slot.backing.clone(),
                    head: slot.tx_head_shadow,
                    put,
                });
            }
            Ok(Action::Wait)
        });
        let action = match action {
            Ok(Ok(a)) => a,
            Ok(Err(e)) => return Some(Err(e)),
            Err(_) => return None,
        };
        match action {
            Action::Fallback => return None,
            Action::Yield => {
                if current_wait_interrupted() {
                    return Some(Err(LINUX_EINTR));
                }
                multitask::cond_resched();
            }
            Action::Copy {
                idx,
                backing,
                head,
                put,
            } => {
                let copied = unsafe { copy_tx_from_user(&backing.pages, head, put, ptr) };
                let mut wake_netd = false;
                let _ = with_binding(binding, |reg| {
                    if let Some(slot) = reg.slots[idx].as_mut()
                        && Arc::ptr_eq(&slot.backing, &backing)
                    {
                        slot.tx_busy = false;
                        if copied.is_ok() {
                            let new_head = head.wrapping_add(put as u32);
                            slot.tx_head_shadow = new_head;
                            let hdr = slot.backing.header();
                            hdr.tx_head.store(new_head, Ordering::Release);
                            stream_wait::publication_barrier();
                            let cur_tail = hdr.tx_tail.load(Ordering::Acquire);
                            wake_netd =
                                cur_tail == head || stream_wait::take(&hdr.tx_work_armed);
                        }
                    }
                });
                if wake_netd {
                    let _ = ipc_ops::notify_owned_endpoint(binding.0, binding.1);
                }
                return Some(copied.map(|()| put as u64));
            }
            Action::Wait => {
                if nonblocking {
                    return Some(Err(LINUX_EAGAIN));
                }
                match wait_for_stream_event(token, epoch, false, true) {
                    Ok(true) => continue,
                    Ok(false) => return None,
                    Err(errno) => return Some(Err(errno)),
                }
            }
        }
    }
}
