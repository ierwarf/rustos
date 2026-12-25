//! Bounded sealed-memfd SPSC close ring between Ring 0 `netd_refs` and
//! `netd`'s dedicated close-reap worker. Bound strictly to `(netd_pid, epoch)`.
//!
//! Lock ordering: `CLOSE_RING` is a strict leaf `spin::Mutex`. It is never
//! held together with `STREAM`, `UDP`, or `REFERENCES`, and never held across
//! allocations, endpoint notifications, or caller callbacks (`on_entry`).
//! When both `ServiceEndpointRegistry` and `CLOSE_RING` are acquired (`map`
//! and `retire_unpublished`), `ServiceEndpointRegistry` always precedes
//! `CLOSE_RING`.

use super::*;
use rustos_user_abi::netd_close_ring as wire;

const _: () = assert!(wire::SQ_OFFSET == 4096);
const _: () = assert!(wire::CQ_OFFSET == wire::SQ_OFFSET + wire::SQ_BYTES);
const _: () = assert!(size_of::<wire::SqEntry>() == 32);
const _: () = assert!(size_of::<wire::CqEntry>() == 32);
const _: () = assert!(4096 % size_of::<wire::SqEntry>() == 0);
const _: () = assert!(4096 % size_of::<wire::CqEntry>() == 0);
const _: () = assert!(wire::REGION_BYTES.is_multiple_of(4096));

const DRAIN_BATCH: usize = 32;

struct CloseRingState {
    epoch: u64,
    owner_pid: u64,
    notify_endpoint: u64,
    backing: Arc<SlotBacking>,
}

static CLOSE_RING: nucleus_core::util::lockdep::TrackedSpinLock<
    Option<CloseRingState>,
    { nucleus_core::util::lockdep::LockClass::CompatCloseRing as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(None);

#[inline]
fn header(backing: &SlotBacking) -> &wire::Header {
    // SAFETY: `sealed_memfd_backing` validated `wire::REGION_BYTES` (5 pinned
    // 4 KiB pages) and `size_of::<wire::Header>() <= 4096`.
    unsafe { &*backing.pages[0].cast::<wire::Header>() }
}

#[inline]
fn sq_entry_ptr(backing: &SlotBacking, idx: usize) -> *mut wire::SqEntry {
    debug_assert!(idx < wire::SLOTS);
    let off = wire::SQ_OFFSET + idx * size_of::<wire::SqEntry>();
    // SAFETY: `idx < SLOTS`, `SQ_OFFSET` is page-aligned, and 32-byte entries
    // divide 4096 evenly so each entry sits aligned inside one pinned page.
    unsafe { backing.pages[off / 4096].add(off % 4096).cast::<wire::SqEntry>() }
}

#[inline]
fn cq_entry_ptr(backing: &SlotBacking, idx: usize) -> *const wire::CqEntry {
    debug_assert!(idx < wire::SLOTS);
    let off = wire::CQ_OFFSET + idx * size_of::<wire::CqEntry>();
    // SAFETY: `idx < SLOTS`, `CQ_OFFSET` is page-aligned, and 32-byte entries
    // divide 4096 evenly so each entry sits aligned inside one pinned page.
    unsafe { backing.pages[off / 4096].add(off % 4096).cast::<wire::CqEntry>() }
}

pub(in crate::user::syscall::linux) fn map(fd: u64, notify_endpoint: u64) -> Result<u64, i64> {
    let binding = owned_publication()?;
    if notify_endpoint == 0 {
        return Err(LINUX_EINVAL);
    }
    if notify_endpoint != binding.0
        && !kernel_ipc_runtime::api::endpoint::is_owned_by_process(
            kernel_ipc_runtime::api::KernelEndpointHandle::from_raw(notify_endpoint),
            binding.1,
        )
    {
        return Err(LINUX_EPERM);
    }
    let backing = sealed_memfd_backing(fd, wire::REGION_BYTES)?;
    let replaced = with_publication(|current| {
        if current != Some(binding) {
            return Err(LINUX_ESTALE);
        }
        let mut state = CLOSE_RING.lock();
        if state.as_ref().is_some_and(|s| s.epoch == binding.2) {
            return Err(LINUX_EBUSY);
        }
        // SAFETY: `pages[0]` is a live 4 KiB sealed direct-map page and no
        // producer/consumer owns this epoch's ring before publication below.
        unsafe {
            core::ptr::write_bytes(backing.pages[0], 0, size_of::<wire::Header>());
        }
        header(&backing).ring_epoch.store(binding.2, Ordering::Release);
        Ok(state.replace(CloseRingState {
            epoch: binding.2,
            owner_pid: binding.1,
            notify_endpoint,
            backing,
        }))
    })?;
    drop(replaced);
    service_ops::vfs_socket::on_netd_close_ring_mapped(binding.2);
    Ok(0)
}

pub(in crate::user::syscall::linux) fn wake() -> Result<u64, i64> {
    let binding = owned_publication()?;
    let mapped = CLOSE_RING
        .lock()
        .as_ref()
        .is_some_and(|s| s.epoch == binding.2);
    if !mapped {
        return Err(LINUX_ESTALE);
    }
    service_ops::vfs_socket::on_netd_close_ring_wake(binding.2);
    Ok(0)
}

pub(in crate::user::syscall::linux) fn is_mapped_for_epoch(epoch: u64) -> bool {
    if epoch == 0 {
        return false;
    }
    CLOSE_RING
        .lock()
        .as_ref()
        .is_some_and(|s| s.epoch == epoch)
}

pub(in crate::user::syscall::linux) fn cq_non_empty(epoch: u64) -> bool {
    if epoch == 0 {
        return false;
    }
    let guard = CLOSE_RING.lock();
    let Some(state) = guard.as_ref().filter(|s| s.epoch == epoch) else {
        return false;
    };
    let hdr = header(&state.backing);
    hdr.cq_head.load(Ordering::Acquire) != hdr.cq_tail.load(Ordering::Acquire)
}

/// Pushes one close entry into the active epoch's SQ.
///
/// Returns `Err(())` if no ring is mapped for `epoch` (caller uses IPC
/// fallback), `Ok(false)` if the SQ is full, and `Ok(true)` if published
/// (notifying `netd`'s registered endpoint outside `CLOSE_RING` when armed).
pub(in crate::user::syscall::linux) fn try_push_close(
    epoch: u64,
    operation: u64,
    token: u64,
    op: u16,
) -> Result<bool, ()> {
    let entry = wire::SqEntry {
        epoch,
        operation,
        socket_token: token,
        op,
        flags: 0,
        reserved: 0,
    };
    push_batch(epoch, &[entry]).map(|pushed| pushed == 1)
}

/// Pushes as many entries from `entries` as fit in the active epoch's SQ under
/// a single leaf lock acquisition and coalesces the `netd` wake to one call
/// strictly outside `CLOSE_RING`.
///
/// Callers must serialize concurrent SQ producers (via `netd_refs`'s
/// `DRAINING` claim). Returns `Err(())` if the ring is absent or stale.
pub(in crate::user::syscall::linux) fn push_batch(
    epoch: u64,
    entries: &[wire::SqEntry],
) -> Result<usize, ()> {
    if epoch == 0 {
        return Err(());
    }
    let (pushed, notify) = {
        let guard = CLOSE_RING.lock();
        let Some(state) = guard.as_ref().filter(|s| s.epoch == epoch) else {
            return Err(());
        };
        if entries.is_empty() {
            return Ok(0);
        }
        let hdr = header(&state.backing);
        let tail0 = hdr.sq_tail.load(Ordering::Relaxed);
        let head = hdr.sq_head.load(Ordering::Acquire);
        let used = tail0.wrapping_sub(head);
        let free = (wire::SLOTS as u64).saturating_sub(used) as usize;
        let count = entries.len().min(free);
        if count == 0 {
            return Ok(0);
        }
        for (i, entry) in entries[..count].iter().enumerate() {
            debug_assert_eq!(entry.epoch, epoch);
            let idx = (tail0.wrapping_add(i as u64) as usize) & wire::SLOT_MASK;
            // SAFETY: `count <= free` gives this sole kernel producer
            // exclusive access to `[tail0, tail0 + count)` until `sq_publish`.
            unsafe {
                sq_entry_ptr(&state.backing, idx).write_volatile(*entry);
            }
        }
        let wake_netd = hdr.sq_publish(tail0.wrapping_add(count as u64 - 1));
        let notify = wake_netd.then_some((state.notify_endpoint, state.owner_pid));
        (count, notify)
    };
    if let Some((endpoint, owner_pid)) = notify {
        let _ = ipc_ops::notify_owned_endpoint(endpoint, owner_pid);
    }
    Ok(pushed)
}

/// Drains up to `wire::SLOTS` completions from the active epoch's CQ in
/// bounded local batches, invoking `on_entry` strictly outside `CLOSE_RING`
/// so callers may lock `REFERENCES` with zero lock nesting.
///
/// Callers must serialize concurrent CQ consumers (via `netd_refs`'s
/// `DRAINING` claim).
pub(in crate::user::syscall::linux) fn drain_cq(
    epoch: u64,
    mut on_entry: impl FnMut(wire::CqEntry),
) -> usize {
    if epoch == 0 {
        return 0;
    }
    let mut total = 0_usize;
    let mut batch = [wire::CqEntry::default(); DRAIN_BATCH];
    while total < wire::SLOTS {
        let limit = (wire::SLOTS - total).min(DRAIN_BATCH);
        let count = {
            let guard = CLOSE_RING.lock();
            let Some(state) = guard.as_ref().filter(|s| s.epoch == epoch) else {
                break;
            };
            let hdr = header(&state.backing);
            let head0 = hdr.cq_head.load(Ordering::Relaxed);
            let tail = hdr.cq_tail.load(Ordering::Acquire);
            let avail = tail.wrapping_sub(head0);
            if avail == 0 {
                0
            } else {
                // Clamp against `SLOTS` so a forged `cq_tail` cannot spin past
                // one ring wrap or read outside the ring bounds.
                let n = (avail.min(limit as u64)) as usize;
                for (i, dst) in batch[..n].iter_mut().enumerate() {
                    let idx = (head0.wrapping_add(i as u64) as usize) & wire::SLOT_MASK;
                    // SAFETY: `Acquire` load of `cq_tail` synchronizes with
                    // `netd`'s `Release` publication; slot is untouched until
                    // `cq_consume` below.
                    *dst = unsafe { cq_entry_ptr(&state.backing, idx).read_volatile() };
                }
                hdr.cq_consume(head0.wrapping_add(n as u64 - 1));
                n
            }
        };
        if count == 0 {
            break;
        }
        for &entry in &batch[..count] {
            on_entry(entry);
        }
        total += count;
    }
    total
}

/// Arms `kernel_waiter_armed` with Dekker recheck against `CQ`.
/// Returns `true` only when the ring is mapped for `epoch`, armed, and `CQ`
/// remained empty after the `SeqCst` fence.
pub(in crate::user::syscall::linux) fn arm_waiter(epoch: u64) -> bool {
    if epoch == 0 {
        return false;
    }
    let guard = CLOSE_RING.lock();
    let Some(state) = guard.as_ref().filter(|s| s.epoch == epoch) else {
        return false;
    };
    header(&state.backing).arm_kernel_waiter()
}

pub(in crate::user::syscall::linux) fn clear_waiter(epoch: u64) {
    if epoch == 0 {
        return;
    }
    let guard = CLOSE_RING.lock();
    if let Some(state) = guard.as_ref().filter(|s| s.epoch == epoch) {
        header(&state.backing).clear_kernel_waiter();
    }
}

pub(super) fn retire_unpublished() {
    let old = with_publication(|current| {
        let mut state = CLOSE_RING.lock();
        match (&*state, current) {
            (Some(s), Some((_, _, live))) if s.epoch == live => None,
            _ => state.take(),
        }
    });
    drop(old);
}
