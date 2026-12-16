//! Compact synchronous UDP TX slot staging over a `netd`-owned sealed memfd.
//!
//! `netd` maps a `NETD_UDP_TX_REGION_BYTES` sealed memfd at startup via
//! `NET_BROKER_OP_REGISTER_TX_BUFFER`. Ring 0 claims one free 4 KiB slot,
//! copies user address + datagram bytes into it without holding locks, stamps
//! caller identity and sequence, and sends a 16-byte `NetdCompactRequest` over
//! the `VirtualTable` rendezvous.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering, fence};
use rustos_user_abi::syscall::{
    NETD_COMPACT_ABI_VERSION, NETD_UDP_TX_CONSUMED_SEQ_OFFSET, NETD_UDP_TX_HEADER_BYTES,
    NETD_UDP_TX_MAX_ADDR_BYTES, NETD_UDP_TX_MAX_DATA_BYTES, NETD_UDP_TX_REGION_BYTES,
    NETD_UDP_TX_SLOTS, NetdUdpTxSlotHeader,
};

#[derive(Clone, Copy)]
struct UdpTxSlotState {
    busy: bool,
    staged_seq: u64,
    pending_timeout_seq: u64,
}

impl UdpTxSlotState {
    const fn new() -> Self {
        Self {
            busy: false,
            staged_seq: 0,
            pending_timeout_seq: 0,
        }
    }
}

struct UdpTxRegistry {
    epoch: u64,
    backing: Option<Arc<SlotBacking>>,
    slots: [UdpTxSlotState; NETD_UDP_TX_SLOTS],
}

impl UdpTxRegistry {
    const fn new() -> Self {
        Self {
            epoch: 0,
            backing: None,
            slots: [UdpTxSlotState::new(); NETD_UDP_TX_SLOTS],
        }
    }

    fn reset(&mut self) {
        self.epoch = 0;
        self.backing = None;
        self.slots = [UdpTxSlotState::new(); NETD_UDP_TX_SLOTS];
    }
}

static UDP_TX: nucleus_core::util::lockdep::TrackedSpinLock<
    UdpTxRegistry,
    { nucleus_core::util::lockdep::LockClass::NetdStreamTx as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(UdpTxRegistry::new());

fn slot_consumed_seq(backing: &SlotBacking, slot_idx: usize) -> &AtomicU64 {
    // SAFETY: `backing.pages[slot_idx]` is a valid pinned 4 KiB page and
    // `NETD_UDP_TX_CONSUMED_SEQ_OFFSET` is 8-byte aligned within the header.
    unsafe {
        &*backing.pages[slot_idx]
            .add(NETD_UDP_TX_CONSUMED_SEQ_OFFSET)
            .cast::<AtomicU64>()
    }
}

pub(in crate::user::syscall::linux) fn map(fd: u64) -> LinuxResult<u64> {
    let binding = owned_publication()?;
    let backing = sealed_memfd_backing(fd, NETD_UDP_TX_REGION_BYTES)?;
    for page in &backing.pages {
        // SAFETY: `page` is a valid pinned 4 KiB direct-map page.
        unsafe {
            core::ptr::write_bytes(*page, 0, NETD_UDP_TX_HEADER_BYTES);
        }
    }
    fence(Ordering::Release);
    with_binding(binding, |stream_reg| {
        let _ = advance_epoch_if_stale(stream_reg, binding.2);
    })?;
    let old = with_publication(|current| {
        if current != Some(binding) {
            return Err(LINUX_ESTALE);
        }
        let mut reg = UDP_TX.lock();
        let prev = reg.backing.take();
        reg.epoch = binding.2;
        reg.backing = Some(backing);
        reg.slots = [UdpTxSlotState::new(); NETD_UDP_TX_SLOTS];
        Ok(prev)
    })?;
    drop(old);
    Ok(0)
}

pub(super) fn retire_unpublished() {
    let old = with_publication(|current| {
        let mut reg = UDP_TX.lock();
        if reg.backing.is_some() && current.is_none_or(|(_, _, epoch)| epoch != reg.epoch) {
            let prev = reg.backing.take();
            reg.reset();
            prev
        } else {
            None
        }
    });
    drop(old);
}

pub(in crate::user::syscall::linux) struct ClaimedUdpTxSlot {
    pub(in crate::user::syscall::linux) slot_idx: usize,
    seq: u64,
    backing: Arc<SlotBacking>,
    epoch: u64,
    settled: bool,
}

impl ClaimedUdpTxSlot {
    pub(in crate::user::syscall::linux) fn claim() -> Option<Self> {
        let binding = with_publication(|p| p)?;
        with_publication(|current| {
            if current != Some(binding) {
                return None;
            }
            let mut reg = UDP_TX.lock();
            if reg.epoch != binding.2 {
                return None;
            }
            let backing = reg.backing.clone()?;
            let mut chosen = None;
            for (idx, slot) in reg.slots.iter_mut().enumerate() {
                if slot.busy {
                    continue;
                }
                if slot.pending_timeout_seq != 0
                    && slot_consumed_seq(&backing, idx).load(Ordering::Acquire)
                        < slot.pending_timeout_seq
                {
                    continue;
                }
                slot.pending_timeout_seq = 0;
                slot.busy = true;
                slot.staged_seq = slot.staged_seq.wrapping_add(1).max(1);
                chosen = Some((idx, slot.staged_seq));
                break;
            }
            let (slot_idx, seq) = chosen?;
            Some(Self {
                slot_idx,
                seq,
                backing,
                epoch: binding.2,
                settled: false,
            })
        })
    }

    pub(in crate::user::syscall::linux) fn write_from_user(
        &self,
        pid: u64,
        tid: u64,
        socket_token: u64,
        msg_flags: u32,
        addr_ptr: u64,
        addr_len: usize,
        data_ptr: u64,
        data_len: usize,
    ) -> LinuxResult<()> {
        if addr_len > NETD_UDP_TX_MAX_ADDR_BYTES || data_len > NETD_UDP_TX_MAX_DATA_BYTES {
            return Err(LINUX_EMSGSIZE);
        }
        let page = self.backing.pages[self.slot_idx];
        if addr_len != 0 {
            // SAFETY: `addr_len <= NETD_UDP_TX_MAX_ADDR_BYTES`, fits inside the 4 KiB page.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(page.add(NETD_UDP_TX_HEADER_BYTES), addr_len)
            };
            super::super::marshal::read_user_bytes(addr_ptr, dst)?;
        }
        if data_len != 0 {
            // SAFETY: `NETD_UDP_TX_HEADER_BYTES + addr_len + data_len <= 2140 < 4096`.
            let dst = unsafe {
                core::slice::from_raw_parts_mut(
                    page.add(NETD_UDP_TX_HEADER_BYTES + addr_len),
                    data_len,
                )
            };
            super::super::marshal::read_user_bytes(data_ptr, dst)?;
        }
        let header = NetdUdpTxSlotHeader {
            version: NETD_COMPACT_ABI_VERSION as u16,
            flags: 0,
            data_len: data_len as u32,
            addr_len: addr_len as u32,
            msg_flags,
            seq: self.seq,
            pid,
            tid,
            socket_token,
            consumed_seq: slot_consumed_seq(&self.backing, self.slot_idx).load(Ordering::Relaxed),
            reserved: 0,
        };
        // SAFETY: `page` is a valid aligned 4 KiB direct-map page.
        unsafe {
            core::ptr::write(page.cast::<NetdUdpTxSlotHeader>(), header);
        }
        fence(Ordering::Release);
        Ok(())
    }

    pub(in crate::user::syscall::linux) fn finish(mut self, keep_busy_until_consumed: bool) {
        self.settled = true;
        let mut reg = UDP_TX.lock();
        if reg.epoch == self.epoch {
            let slot = &mut reg.slots[self.slot_idx];
            slot.busy = false;
            if keep_busy_until_consumed {
                slot.pending_timeout_seq = self.seq;
            }
        }
    }
}

impl Drop for ClaimedUdpTxSlot {
    fn drop(&mut self) {
        if !self.settled {
            let mut reg = UDP_TX.lock();
            if reg.epoch == self.epoch {
                reg.slots[self.slot_idx].busy = false;
            }
        }
    }
}
