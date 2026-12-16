//! UDP record custody. Policy, producer cursors and address admission stay
//! in netd. Ring 0 owns the consumer cursor and serializes description aliases.

use super::*;
use rustos_user_abi::syscall::{UDP_RX_FREEZE, UDP_RX_RETIRE, UDP_RX_THAW};
use rustos_user_abi::udp_rx_ring as wire;

struct Slot {
    backing: Arc<SlotBacking>,
    epoch: u64,
    token: u64,
    notify_endpoint: u64,
    tail: u32,
    busy: bool,
    frozen: bool,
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
            frozen: false,
            busy: false,
        }))
    })?;
    drop(old);
    Ok(0)
}

pub(in crate::user::syscall::linux) fn attach(
    idx: usize,
    token: u64,
    flags: u32,
    notify_endpoint: u64,
) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    if idx >= wire::SLOTS || token == 0 || flags & !wire::FLAG_POLICY != 0 {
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
    bound(binding, |slots| {
        if find(slots, binding.2, token).is_some() {
            return Err(LINUX_EEXIST);
        }
        let slot = slots[idx]
            .as_mut()
            .filter(|s| s.epoch == binding.2)
            .ok_or(LINUX_ENOENT)?;
        if slot.token != 0 || slot.busy || slot.frozen {
            return Err(LINUX_EBUSY);
        }
        let h = header(&slot.backing);
        h.publish_head(0);
        h.release_tail(0);
        h.flags.store(flags, Ordering::Relaxed);
        h.space_armed.store(0, Ordering::Relaxed);
        slot.tail = 0;
        slot.token = token;
        slot.notify_endpoint = effective_endpoint;
        Ok(0)
    })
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
            (UDP_RX_FREEZE | UDP_RX_RETIRE, 0) | (UDP_RX_THAW, 0 | 1)
        )
    {
        return Err(LINUX_EINVAL);
    }
    let mut owns_freeze = false;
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
                    if !slot.busy {
                        slot.frozen = true;
                        return Ok(Some(slot.tail as u64));
                    }
                    if attempt == 4096 {
                        slot.frozen = false;
                        return Err(LINUX_EBUSY);
                    }
                    slot.frozen = true;
                    owns_freeze = true;
                    Ok(None)
                }
                UDP_RX_THAW => {
                    if !slot.frozen || slot.busy {
                        return Err(LINUX_EBUSY);
                    }
                    slot.frozen = false;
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
                _ => {
                    if slot.busy || slot.frozen {
                        return Err(LINUX_EBUSY);
                    }
                    slot.token = 0;
                    Ok(Some(0))
                }
            }
        })?;
        if let Some(ret) = outcome {
            if op != UDP_RX_FREEZE {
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

pub(super) fn space_ready_for_endpoint(epoch: u64, endpoint: u64) -> bool {
    UDP.lock().iter().flatten().any(|slot| {
        if slot.epoch != epoch || slot.token == 0 || slot.frozen {
            return false;
        }
        if endpoint != 0 && slot.notify_endpoint != endpoint {
            return false;
        }
        let h = header(&slot.backing);
        h.space_armed.load(Ordering::Acquire) != 0
            && wire::used(h.published_head(), slot.tail).is_some_and(|n| n < wire::CELLS)
    })
}

pub(in crate::user::syscall::linux) fn poll_read(token: u64, events: u32) -> Option<(u32, u64)> {
    if !enabled() || events == 0 || events & !READ_DATA_EVENTS != 0 {
        return None;
    }
    let binding = with_publication(|p| p)?;
    if !service_ops::vfs_socket::live_netd_socket_ref(token, binding.2) {
        return None;
    }
    let generation = broker_ops::waitset_broker_ops::published_provider_readiness(
        rustos_user_abi::syscall::WAITSET_PROVIDER_NETD,
        token,
    )
    .map_or(1, |(_, generation)| generation);
    bound(binding, |slots| {
        let slot = find(slots, binding.2, token)
            .filter(|s| !s.frozen)
            .ok_or(LINUX_EAGAIN)?;
        let h = header(&slot.backing);
        if h.flags.load(Ordering::Acquire) != 0 {
            return Err(LINUX_EAGAIN);
        }
        // Generic poll arms against the service generation and rechecks
        // the ring. Netd publishes a generation whenever the head changes,
        // even if another reader emptied the ring before the observation.
        let count = wire::used(h.published_head(), slot.tail).ok_or(LINUX_EPROTO)?;
        Ok((if count == 0 { 0 } else { events }, generation))
    })
    .ok()
}

/// A ready record can be consumed even by a blocking caller. An empty
/// blocking receive keeps using netd's existing timeout and signal machinery.
pub(in crate::user::syscall::linux) fn try_read(
    token: u64,
    epoch: u64,
    nonblocking: bool,
    peek: bool,
    copy: impl FnOnce(&[u8], &[u8]) -> LinuxResult<u64>,
) -> Option<LinuxResult<u64>> {
    let binding = with_publication(|p| p.filter(|&(_, _, live)| live == epoch))?;
    let claim = bound(binding, |slots| {
        let Some(slot) = find(slots, epoch, token).filter(|s| !s.frozen && !s.busy) else {
            return Ok(None);
        };
        let h = header(&slot.backing);
        if h.flags.load(Ordering::Acquire) != 0 {
            return Ok(None);
        }
        let count = wire::used(h.published_head(), slot.tail).ok_or(LINUX_EPROTO)?;
        if count == 0 {
            return if nonblocking {
                Err(LINUX_EAGAIN)
            } else {
                Ok(None)
            };
        }
        slot.busy = true;
        Ok(Some((slot.tail, slot.backing.clone())))
    });
    let (tail, backing) = match claim {
        Ok(Some(claim)) => claim,
        Ok(None) | Err(LINUX_ESTALE) => return None,
        Err(errno) => return Some(Err(errno)),
    };
    let result = (|| {
        let off = wire::cell_offset(tail);
        let mut meta = [0; wire::META_BYTES];
        let mut bytes = [0; wire::PAYLOAD_MAX];
        // SAFETY: the claimed record lies within one pinned page. The netd
        // writer cannot reuse the cell until our consumer cursor is released.
        let cell = unsafe { backing.pages[off / wire::PAGE_BYTES].add(off % wire::PAGE_BYTES) };
        // SAFETY: the metadata is within the live cell and local buffer.
        unsafe { core::ptr::copy_nonoverlapping(cell, meta.as_mut_ptr(), meta.len()) };
        let (len, address) = wire::decode_meta(&meta).ok_or(LINUX_EPROTO)?;
        // SAFETY: decode bounded the copied payload by the cell and buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(cell.add(wire::META_BYTES), bytes.as_mut_ptr(), len)
        };
        copy(&bytes[..len], address)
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
    Some(result)
}
