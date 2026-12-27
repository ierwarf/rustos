//! Shared-memory TCP stream ring custody. `netd` owns all TCP/socket policy;
//! Ring 0 validates sealed memfd-backed pages, serializes per-description user
//! copies, and wakes waiters on producer/consumer transitions.

use super::marshal::LINUX_EPROTO;
use super::*;
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{Ordering, fence};
use rustos_user_abi::stream_fuse::{self, FuseEnd};
use rustos_user_abi::stream_wait;
use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_REGION_BYTES, NET_STREAM_DETACH_PAUSE_RX, NET_STREAM_DETACH_PAUSE_TX,
    NET_STREAM_DETACH_RESUME_RX, NET_STREAM_DETACH_RESUME_TX, NET_STREAM_DETACH_RETIRE,
    STREAM_RING_REGION_BYTES, STREAM_RING_RX_BYTES, STREAM_RING_SLOTS, STREAM_RING_TX_BYTES,
    STREAM_RX_FLAG_EOF, STREAM_RX_FLAG_RESET, STREAM_RX_FLAG_RETIRED, STREAM_TX_FLAG_CLOSED,
    STREAM_TX_FLAG_RESET, STREAM_TX_FLAG_RETIRED, StreamRingHeader,
};

pub(super) mod close_ring;
pub(super) mod readiness;
pub(super) mod socket_options;
pub(super) mod udp;
pub(super) mod udp_tx;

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
    notify_endpoint: u64,
    rx_busy: bool,
    tx_busy: bool,
    rx_paused: bool,
    tx_paused: bool,
    rx_tail_shadow: u32,
    tx_head_shadow: u32,
    /// Local-connection fusion with another slot; see `stream_fuse`.
    fuse: FuseEnd,
}

struct Registry {
    epoch: u64,
    slots: [Option<Slot>; STREAM_RING_SLOTS],
    packet_batch: Option<Arc<SlotBacking>>,
    readiness: Option<(u64, Arc<SlotBacking>)>,
    socket_options: Option<(u64, Arc<SlotBacking>)>,
}

impl Registry {
    const fn new() -> Self {
        Self {
            epoch: 0,
            slots: [const { None }; STREAM_RING_SLOTS],
            packet_batch: None,
            readiness: None,
            socket_options: None,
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

    /// Both live slots of a pair, mutably. `None` for equal or empty indices.
    fn pair_mut(&mut self, a: usize, b: usize) -> Option<(&mut Slot, &mut Slot)> {
        if a == b || a >= STREAM_RING_SLOTS || b >= STREAM_RING_SLOTS {
            return None;
        }
        let (low, high) = self.slots.split_at_mut(a.max(b));
        let (first, second) = (low[a.min(b)].as_mut()?, high[0].as_mut()?);
        Some(if a < b { (first, second) } else { (second, first) })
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
    close_ring::retire_unpublished();
    udp::retire_unpublished();
    udp_tx::retire_unpublished();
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
            let taken = reg.slots[i].take();
            if taken.as_ref().is_some_and(|s| s.token != 0) {
                BOUND_SLOT_MASK.fetch_and(!(1u64 << i), Ordering::AcqRel);
            }
            taken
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
    let old_readiness = with_publication(|current| {
        let mut reg = STREAM.lock();
        match (&reg.readiness, current) {
            (Some((epoch, _)), Some((_, _, live))) if *epoch == live => None,
            _ => reg.readiness.take(),
        }
    });
    drop(old_readiness);
    let old_options = with_publication(|current| {
        let mut reg = STREAM.lock();
        match (&reg.socket_options, current) {
            (Some((epoch, _)), Some((_, _, live))) if *epoch == live => None,
            _ => reg.socket_options.take(),
        }
    });
    drop(old_options);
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
    for (i, s) in reg.slots.iter_mut().enumerate() {
        if let Some(old) = s.take() {
            if old.token != 0 {
                BOUND_SLOT_MASK.fetch_and(!(1u64 << i), Ordering::AcqRel);
            }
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
            notify_endpoint: 0,
            rx_busy: false,
            tx_busy: false,
            rx_paused: false,
            tx_paused: false,
            rx_tail_shadow: 0,
            tx_head_shadow: 0,
            fuse: FuseEnd::UNFUSED,
        });
        Ok(())
    })??;
    drop((dropped_old, dropped_batch));
    Ok(0)
}

pub(super) fn attach(slot_idx: usize, token: u64, notify_endpoint: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if slot_idx >= STREAM_RING_SLOTS || token == 0 {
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
    let effective_endpoint = if notify_endpoint != 0 {
        notify_endpoint
    } else {
        binding.0
    };
    with_binding(binding, |reg| {
        if reg.epoch != binding.2 {
            return Err(LINUX_ESTALE);
        }
        if reg.find(token).is_some() {
            return Err(LINUX_EEXIST);
        }
        let slot = reg.slots[slot_idx].as_mut().ok_or(LINUX_ENOENT)?;
        if slot.token != 0 || slot.rx_busy || slot.tx_busy || slot.fuse != FuseEnd::UNFUSED {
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
        if slot.token == 0 {
            BOUND_SLOT_MASK.fetch_or(1u64 << slot_idx, Ordering::AcqRel);
        }
        slot.token = token;
        slot.notify_endpoint = effective_endpoint;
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
            // netd unfuses before it pauses or retires an end: a fused ring's
            // cursors belong to Ring 0 transfers until then.
            if slot.fuse.is_fused() {
                return Err(LINUX_EBUSY);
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
                    if slot.token != 0 {
                        BOUND_SLOT_MASK.fetch_and(!(1u64 << slot_idx), Ordering::AcqRel);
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
                // The other party holds the slot only for one bounded copy; give it
                // the CPU (a conditional reschedule spins out the whole time slice
                // on a single vCPU when that party was preempted mid-copy).
                multitask::yield_now();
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

fn rx_terminal(flags: u32) -> bool {
    flags & (STREAM_RX_FLAG_EOF | STREAM_RX_FLAG_RESET | STREAM_RX_FLAG_RETIRED) != 0
}

fn tx_terminal(flags: u32) -> bool {
    flags & (STREAM_TX_FLAG_CLOSED | STREAM_TX_FLAG_RESET | STREAM_TX_FLAG_RETIRED) != 0
}

/// Fuses the slots of both ends of one local TCP connection (netd policy).
/// netd has stopped consuming both TX rings and delivered everything it took
/// from them; Ring 0 continues from the current TX cursors, behind the bytes
/// already in either RX ring. Both ends must be live and unpaused with no
/// copy in flight and no terminal flag. Queued bytes are pumped at once: the
/// writer and the reader may both be parked when fusion happens.
pub(super) fn fuse(slot_a: usize, token_a: u64, slot_b: usize, token_b: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if token_a == 0 || token_b == 0 || token_a == token_b {
        return Err(LINUX_EINVAL);
    }
    with_binding(binding, |reg| {
        if reg.epoch != binding.2 {
            return Err(LINUX_ESTALE);
        }
        let (a, b) = reg.pair_mut(slot_a, slot_b).ok_or(LINUX_EINVAL)?;
        if a.token != token_a || b.token != token_b {
            return Err(LINUX_ENOENT);
        }
        let quiescent = |slot: &Slot| {
            let hdr = slot.backing.header();
            !slot.rx_busy
                && !slot.tx_busy
                && !slot.rx_paused
                && !slot.tx_paused
                && !rx_terminal(hdr.rx_flags.load(Ordering::Acquire))
                && !tx_terminal(hdr.tx_flags.load(Ordering::Acquire))
        };
        if !quiescent(a) || !quiescent(b) || !stream_fuse::fuse(&mut a.fuse, slot_a, &mut b.fuse, slot_b) {
            return Err(LINUX_EBUSY);
        }
        Ok(())
    })??;
    pump(binding, slot_a);
    pump(binding, slot_b);
    Ok(0)
}

/// Unlinks a fused pair once no Ring 0 transfer holds either end's cursors.
/// On success netd owns both rings' netd-side cursors again.
pub(super) fn unfuse(slot_a: usize, token_a: u64, slot_b: usize, token_b: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    let mut spins = 0_usize;
    let mut started = false;
    loop {
        let done = with_binding(binding, |reg| {
            if reg.epoch != binding.2 {
                return Err(LINUX_ESTALE);
            }
            let (a, b) = reg.pair_mut(slot_a, slot_b).ok_or(LINUX_EINVAL)?;
            if a.token != token_a || b.token != token_b || a.fuse.peer != Some(slot_b) {
                return Err(LINUX_ENOENT);
            }
            // Refuse new transfers first; only the one already copying can
            // still hold a claim, and it releases after one bounded copy.
            if !started {
                stream_fuse::begin_unfuse(&mut a.fuse, slot_a, &mut b.fuse, slot_b);
                started = true;
            }
            if stream_fuse::unfuse(&mut a.fuse, slot_a, &mut b.fuse, slot_b) {
                return Ok(true);
            }
            spins += 1;
            if spins > 4096 {
                stream_fuse::abort_unfuse(&mut a.fuse, &mut b.fuse);
                return Err(LINUX_EBUSY);
            }
            Ok(false)
        })??;
        if done {
            return Ok(0);
        }
        // The other party holds the slot only for one bounded copy; give it
        // the CPU (a conditional reschedule spins out the whole time slice
        // on a single vCPU when that party was preempted mid-copy).
        multitask::yield_now();
    }
}

/// One claimed `src -> dst` transfer, planned under the registry lock.
struct Transfer {
    src: usize,
    dst: usize,
    src_backing: Arc<SlotBacking>,
    dst_backing: Arc<SlotBacking>,
    tx_tail: u32,
    rx_head: u32,
    len: usize,
}

/// Plans and claims the next transfer from `src`'s TX ring into its fused
/// peer's RX ring. Must run in the same critical section that published the
/// progress (bytes written, space freed) which makes the transfer possible, so
/// a transfer already holding the claim re-plans after it and moves them.
fn plan_transfer(reg: &mut Registry, src: usize) -> Option<Transfer> {
    let dst = reg.slots.get(src)?.as_ref()?.fuse.peer?;
    let (s, d) = reg.pair_mut(src, dst)?;
    if s.tx_paused || d.rx_paused {
        return None;
    }
    let (s_hdr, d_hdr) = (s.backing.header(), d.backing.header());
    if rx_terminal(d_hdr.rx_flags.load(Ordering::Acquire)) {
        return None;
    }
    let tx_tail = s_hdr.tx_tail.load(Ordering::Acquire);
    let available = s.tx_head_shadow.wrapping_sub(tx_tail) as usize;
    let rx_head = d_hdr.rx_head.load(Ordering::Acquire);
    let used = rx_head.wrapping_sub(d.rx_tail_shadow) as usize;
    let len = stream_fuse::transfer_len(available.min(STREAM_RING_TX_BYTES), used, STREAM_RING_RX_BYTES);
    if len == 0 || !stream_fuse::claim(&mut s.fuse, src, &mut d.fuse, dst) {
        return None;
    }
    Some(Transfer {
        src,
        dst,
        src_backing: s.backing.clone(),
        dst_backing: d.backing.clone(),
        tx_tail,
        rx_head,
        len,
    })
}

/// Publishes a finished transfer, returns its claim, and names the tokens whose
/// waiters must be woken (destination readers, source writers).
fn finish_transfer(reg: &mut Registry, t: &Transfer) -> [Option<u64>; 2] {
    let Some((s, d)) = reg.pair_mut(t.src, t.dst) else {
        return [None, None];
    };
    if !Arc::ptr_eq(&s.backing, &t.src_backing) || !Arc::ptr_eq(&d.backing, &t.dst_backing) {
        return [None, None];
    }
    stream_fuse::release(&mut s.fuse, &mut d.fuse);
    let (s_hdr, d_hdr) = (s.backing.header(), d.backing.header());
    // An app may drain RX or fill TX while the copy owns only its range.
    // Compute the edges at commit, under the lock that updates the shadows.
    let dst_was_empty = d.rx_tail_shadow == t.rx_head;
    let src_was_full = s.tx_head_shadow.wrapping_sub(t.tx_tail) as usize == STREAM_RING_TX_BYTES;
    d_hdr.rx_head.store(t.rx_head.wrapping_add(t.len as u32), Ordering::Release);
    s_hdr.tx_tail.store(t.tx_tail.wrapping_add(t.len as u32), Ordering::Release);
    stream_wait::publication_barrier();
    let wake_reader = stream_wait::take(&d_hdr.rx_wait_armed) | dst_was_empty;
    let wake_writer = stream_wait::take(&s_hdr.tx_wait_armed) | src_was_full;
    [wake_reader.then_some(d.token), wake_writer.then_some(s.token)]
}

/// Moves `src`'s TX bytes into its fused peer until nothing more fits or
/// another transfer owns the direction (that one re-plans after releasing).
fn pump(binding: Binding, src: usize) {
    let Ok(mut next) = with_binding(binding, |reg| plan_transfer(reg, src)) else {
        return;
    };
    while let Some(t) = next {
        // SAFETY: the claim gives this transfer exclusive use of the source TX
        // range `[tx_tail, tx_tail + len)` and the destination RX range
        // `[rx_head, rx_head + len)`; both backings are pinned by `Arc`.
        unsafe {
            copy_tx_to_rx(&t.src_backing.pages, t.tx_tail, &t.dst_backing.pages, t.rx_head, t.len);
        }
        let Ok((wakes, again)) = with_binding(binding, |reg| {
            let wakes = finish_transfer(reg, &t);
            (wakes, plan_transfer(reg, src))
        }) else {
            return;
        };
        for token in wakes.into_iter().flatten() {
            broker_ops::waitset_broker_ops::wake_netd_credit_waiters(token);
        }
        next = again;
    }
}

/// A writer's claimed copy straight into its fused peer's RX ring.
struct Direct {
    dst: usize,
    dst_backing: Arc<SlotBacking>,
    rx_head: u32,
    len: usize,
}

/// Claims the `src -> dst` direction for a writer whose own TX ring is empty,
/// and the writer slot itself (`tx_busy`), for up to `len` bytes.
fn plan_direct(reg: &mut Registry, src: usize, dst: usize, len: usize) -> Option<Direct> {
    let (s, d) = reg.pair_mut(src, dst)?;
    if s.tx_busy || s.tx_paused || d.rx_paused {
        return None;
    }
    let d_hdr = d.backing.header();
    if rx_terminal(d_hdr.rx_flags.load(Ordering::Acquire)) {
        return None;
    }
    let rx_head = d_hdr.rx_head.load(Ordering::Acquire);
    let used = rx_head.wrapping_sub(d.rx_tail_shadow) as usize;
    let len = stream_fuse::transfer_len(len, used, STREAM_RING_RX_BYTES);
    if len == 0 || !stream_fuse::claim(&mut s.fuse, src, &mut d.fuse, dst) {
        return None;
    }
    s.tx_busy = true;
    Some(Direct { dst, dst_backing: d.backing.clone(), rx_head, len })
}

/// Returns the writer and transfer claims of a direct copy, publishing the
/// bytes when the copy succeeded. Yields the peer token to wake, if any.
fn finish_direct(reg: &mut Registry, src: usize, direct: &Direct, copied: bool) -> Option<u64> {
    let (s, d) = reg.pair_mut(src, direct.dst)?;
    if !Arc::ptr_eq(&d.backing, &direct.dst_backing) {
        return None;
    }
    s.tx_busy = false;
    stream_fuse::release(&mut s.fuse, &mut d.fuse);
    if !copied {
        return None;
    }
    let d_hdr = d.backing.header();
    let dst_was_empty = d.rx_tail_shadow == direct.rx_head;
    d_hdr.rx_head.store(direct.rx_head.wrapping_add(direct.len as u32), Ordering::Release);
    stream_wait::publication_barrier();
    (stream_wait::take(&d_hdr.rx_wait_armed) | dst_was_empty).then_some(d.token)
}

/// Level check used before parking netd on `SYS_RUSTOS_NET_RECV_WITH_SENDER_BOUNDED`.
static BOUND_SLOT_MASK: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

pub(super) fn has_ready_for_endpoint(epoch: u64, endpoint: u64) -> bool {
    if udp::enabled() && udp::space_ready_for_endpoint(epoch, endpoint) {
        return true;
    }
    // ORDERING: Acquire pairs with AcqRel bit updates on bind/retire so
    // an empty slot table never takes STREAM.lock() and active calls scan
    // only bound slots.
    let mut mask = BOUND_SLOT_MASK.load(Ordering::Acquire);
    if mask == 0 {
        return false;
    }
    let reg = STREAM.lock();
    if reg.epoch != epoch {
        return false;
    }
    while mask != 0 {
        let idx = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let Some(slot) = reg.slots[idx].as_ref() else {
            continue;
        };
        // A fused ring is moved by Ring 0, never by netd.
        if slot.token == 0 || slot.fuse.is_fused() {
            continue;
        }
        if endpoint != 0 && slot.notify_endpoint != endpoint {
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
    if epoll_epoch.is_some_and(|epoch| epoch != binding.2) {
        return None;
    }
    // Sample before reading readiness: a transition between checking an
    // empty ring and arming the wait set must publish a newer generation.
    let generation = service_ops::vfs_socket::netd_wait_generation(token, binding.2)?;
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
            // Flags before cursors, as in `try_recv`.
            let (rx_flags, tx_flags) =
                (hdr.rx_flags.load(Ordering::Acquire), hdr.tx_flags.load(Ordering::Acquire));
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
            let tx_tail = hdr.tx_tail.load(Ordering::Acquire);
            ring_data_readiness(
                events, rx_flags, tx_flags,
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

/// SAFETY: the caller owns `[start_pos, start_pos + len)` of the RX ring as its
/// producer (a fused transfer claim), so no reader observes it before publication.
unsafe fn copy_rx_from_user(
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
        let dst = unsafe { core::slice::from_raw_parts_mut(pages[page_idx].add(page_off), chunk) };
        read_user_bytes(user_ptr + done as u64, dst)?;
        done += chunk;
        ring_off = (ring_off + chunk) & (STREAM_RING_RX_BYTES - 1);
    }
    Ok(())
}

/// SAFETY: the caller holds the fused transfer claim for both ranges:
/// `[tx_pos, tx_pos + len)` is published TX data nobody else consumes, and
/// `[rx_pos, rx_pos + len)` is free RX space nobody else fills or reads.
unsafe fn copy_tx_to_rx(
    src_pages: &[*mut u8],
    tx_pos: u32,
    dst_pages: &[*mut u8],
    rx_pos: u32,
    len: usize,
) {
    let mut done = 0_usize;
    let mut tx_off = (tx_pos as usize) & (STREAM_RING_TX_BYTES - 1);
    let mut rx_off = (rx_pos as usize) & (STREAM_RING_RX_BYTES - 1);
    while done < len {
        let chunk = (len - done)
            .min(4096 - (tx_off & 4095))
            .min(4096 - (rx_off & 4095))
            .min(STREAM_RING_TX_BYTES - tx_off)
            .min(STREAM_RING_RX_BYTES - rx_off);
        // SAFETY: both page indices lie within the ring pages of live backings;
        // the source and destination are different slots' memfds.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src_pages[129 + (tx_off >> 12)].add(tx_off & 4095),
                dst_pages[1 + (rx_off >> 12)].add(rx_off & 4095),
                chunk,
            );
        }
        done += chunk;
        tx_off = (tx_off + chunk) & (STREAM_RING_TX_BYTES - 1);
        rx_off = (rx_off + chunk) & (STREAM_RING_RX_BYTES - 1);
    }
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
            let Some(slot) = reg.slots.get_mut(idx).and_then(Option::as_mut) else {
                return Ok(Action::Fallback);
            };
            if slot.rx_paused {
                return Ok(Action::Fallback);
            }
            if slot.rx_busy {
                return Ok(Action::Yield);
            }
            let hdr = slot.backing.header();
            // ORDERING: the producer publishes the final `rx_head` before EOF
            // or RESET (both Release). Acquire the flags first so an observed
            // terminal flag carries the final head; reading the head first
            // could pair a stale head with EOF and drop the last bytes.
            let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
            let rx_head = hdr.rx_head.load(Ordering::Acquire);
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
                // The other party holds the slot only for one bounded copy; give it
                // the CPU (a conditional reschedule spins out the whole time slice
                // on a single vCPU when that party was preempted mid-copy).
                multitask::yield_now();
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
                let mut wake_ep = binding.0;
                let mut refill_from = None;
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
                            // A fused ring is refilled from the peer's TX ring
                            // by Ring 0, not by netd.
                            refill_from = slot.fuse.peer;
                            if refill_from.is_none() {
                                wake_netd = stream_wait::take(&hdr.rx_space_armed);
                                wake_ep = slot.notify_endpoint;
                            }
                        }
                    }
                });
                if wake_netd {
                    let _ = ipc_ops::notify_owned_endpoint(wake_ep, binding.1);
                }
                if let Some(peer) = refill_from {
                    pump(binding, peer);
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
            Direct {
                idx: usize,
                direct: Direct,
            },
        }
        let action = with_binding(binding, |reg| {
            if reg.epoch != binding.2 {
                return Ok(Action::Fallback);
            }
            let Some(idx) = reg.find(token) else {
                return Ok(Action::Fallback);
            };
            let Some(slot) = reg.slots.get_mut(idx).and_then(Option::as_mut) else {
                return Ok(Action::Fallback);
            };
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
            // A fused end with nothing queued writes straight into its peer's
            // RX ring: no earlier byte can be overtaken.
            if used == 0
                && let Some(peer) = slot.fuse.peer
                && let Some(direct) = plan_direct(reg, idx, peer, len)
            {
                return Ok(Action::Direct { idx, direct });
            }
            let Some(slot) = reg.slots.get_mut(idx).and_then(Option::as_mut) else {
                return Ok(Action::Fallback);
            };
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
                // The other party holds the slot only for one bounded copy; give it
                // the CPU (a conditional reschedule spins out the whole time slice
                // on a single vCPU when that party was preempted mid-copy).
                multitask::yield_now();
            }
            Action::Copy {
                idx,
                backing,
                head,
                put,
            } => {
                let copied = unsafe { copy_tx_from_user(&backing.pages, head, put, ptr) };
                let mut wake_ep = 0_u64;
                let mut fused = false;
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
                            fused = slot.fuse.is_fused();
                            if !fused {
                                let cur_tail = hdr.tx_tail.load(Ordering::Acquire);
                                if cur_tail == head || stream_wait::take(&hdr.tx_work_armed) {
                                    wake_ep = slot.notify_endpoint;
                                }
                            }
                        }
                    }
                });
                if wake_ep != 0 {
                    let _ = ipc_ops::notify_owned_endpoint(wake_ep, binding.1);
                }
                if fused {
                    pump(binding, idx);
                }
                return Some(copied.map(|()| put as u64));
            }
            Action::Direct { idx, direct } => {
                // SAFETY: the claim owns the peer RX range `[rx_head, +len)`.
                let copied = unsafe {
                    copy_rx_from_user(&direct.dst_backing.pages, direct.rx_head, direct.len, ptr)
                };
                let wake = with_binding(binding, |reg| finish_direct(reg, idx, &direct, copied.is_ok()))
                    .ok()
                    .flatten();
                if let Some(peer_token) = wake {
                    broker_ops::waitset_broker_ops::wake_netd_credit_waiters(peer_token);
                }
                return Some(copied.map(|()| direct.len as u64));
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
