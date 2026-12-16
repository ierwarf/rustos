//! Bounded UDP receive arena. NetState owns filtering and publication; an
//! attached socket has one FIFO shared by fast reads and ordinary IPC reads.

use super::*;
use core::sync::atomic::Ordering;
use rustos_user_abi::syscall::{
    NET_BROKER_OP_UDP_RX_ATTACH, NET_BROKER_OP_UDP_RX_CONTROL, NET_BROKER_OP_UDP_RX_MAP,
    UDP_RX_FREEZE, UDP_RX_RETIRE, UDP_RX_THAW,
};
use rustos_user_abi::{stream_wait, udp_rx_ring as wire};

pub(super) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_UDP_RING") != Some("0")
}

pub(super) struct SlotPool {
    inner: Mutex<SlotPoolInner>,
}

struct SlotPoolInner {
    in_use: [bool; wire::SLOTS],
    regions: [Option<std::sync::Arc<stream_tx::MappedRegion>>; wire::SLOTS],
}

impl SlotPool {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(SlotPoolInner {
                in_use: [false; wire::SLOTS],
                regions: [const { None }; wire::SLOTS],
            }),
        }
    }

    pub(super) fn acquire(&self) -> Option<(usize, std::sync::Arc<stream_tx::MappedRegion>)> {
        let (idx, existing) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let idx = guard.in_use.iter().position(|used| !*used)?;
            guard.in_use[idx] = true;
            (idx, guard.regions[idx].clone())
        };
        if let Some(region) = existing {
            return Some((idx, region));
        }
        let Some(base) = crate::packet_provider::alloc_sealed_memfd_mapping(
            c"netd-udp-rx",
            wire::REGION_BYTES,
            |fd| {
                stream_tx::broker(NET_BROKER_OP_UDP_RX_MAP, idx as u64, fd as u64, 0, 0)
                    .map(|_| ())
            },
        ) else {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_use[idx] = false;
            return None;
        };
        let region = std::sync::Arc::new(stream_tx::MappedRegion::from_raw(base, wire::REGION_BYTES));
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.regions[idx] = Some(std::sync::Arc::clone(&region));
        Some((idx, region))
    }

    pub(super) fn release(&self, idx: usize) {
        if idx < wire::SLOTS {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_use[idx] = false;
        }
    }

    #[cfg(test)]
    pub(super) fn in_use_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.in_use.iter().filter(|used| **used).count()
    }
}

struct Mapped {
    base: *mut u8,
    region: Option<std::sync::Arc<stream_tx::MappedRegion>>,
    global_idx: usize,
    token: u64,
    oversized: bool,
}

// SAFETY: the mapping belongs exclusively to NetState as producer; the other
// side may only read published cells and advances the shared consumer cursor.
unsafe impl Send for Mapped {}

impl Mapped {
    fn header(&self) -> &wire::Header {
        // SAFETY: the first aligned page is always mapped for the slot lifetime.
        unsafe { &*self.base.cast::<wire::Header>() }
    }

    fn cell(&self, seq: u32) -> *mut u8 {
        // SAFETY: the wire offset is within the live mapping, even after wrap.
        unsafe { self.base.add(wire::cell_offset(seq)) }
    }

    fn write_cell(&self, seq: u32, meta: &[u8; wire::META_BYTES], bytes: &[u8]) {
        assert!(bytes.len() <= wire::PAYLOAD_MAX);
        let cell = self.cell(seq);
        // SAFETY: the producer acquired consumer credit before writing this
        // unpublished record. The header and payload are disjoint and bounded.
        unsafe {
            core::ptr::copy_nonoverlapping(meta.as_ptr(), cell, meta.len());
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), cell.add(wire::META_BYTES), bytes.len());
        }
    }

    fn meta(&self, seq: u32) -> [u8; wire::META_BYTES] {
        let mut meta = [0; wire::META_BYTES];
        // SAFETY: a published record's contents cannot change while NetState
        // excludes any publisher, even if another reader retires its cursor.
        unsafe { core::ptr::copy_nonoverlapping(self.cell(seq), meta.as_mut_ptr(), meta.len()) };
        meta
    }

    fn flags(&self, policy: bool) {
        let flags = if policy || self.oversized {
            wire::FLAG_POLICY
        } else {
            0
        };
        if self.header().flags.swap(flags, Ordering::AcqRel) != flags {
            stream_tx::wake_waiters(self.token);
        }
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        if self.region.is_none() && !self.base.is_null() {
            // SAFETY: this is the exact mapping acquired by alloc_sealed_memfd_mapping.
            unsafe { libc::munmap(self.base.cast(), wire::REGION_BYTES) };
        }
    }
}

#[derive(Default)]
pub(super) struct RxRings {
    pool: Option<std::sync::Arc<SlotPool>>,
    shard_endpoint: u64,
    slots: Vec<Mapped>,
    attached: BTreeMap<u64, usize>,
}

impl Drop for RxRings {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.as_ref() {
            for slot in &self.slots {
                if slot.token != 0 && slot.region.is_some() {
                    pool.release(slot.global_idx);
                }
            }
        }
    }
}

impl RxRings {
    pub(super) fn with_pool(pool: std::sync::Arc<SlotPool>) -> Self {
        let mut s = Self::default();
        s.pool = Some(pool);
        s
    }

    pub(super) fn contains(&self, token: u64) -> bool {
        self.attached.contains_key(&token)
    }

    pub(super) fn set_shard_endpoint(&mut self, endpoint: u64) {
        self.shard_endpoint = endpoint;
    }

    #[cfg(test)]
    pub(super) fn test_pool_alloc(&self) -> Option<usize> {
        let pool = self.pool.as_ref()?;
        let mut guard = pool.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.in_use.iter().position(|used| !*used)?;
        guard.in_use[idx] = true;
        Some(idx)
    }

    #[cfg(test)]
    pub(super) fn test_pool_release(&self, idx: usize) {
        if let Some(pool) = self.pool.as_ref() {
            pool.release(idx);
        }
    }

    #[cfg(test)]
    pub(super) fn test_pool_in_use(&self) -> usize {
        self.pool.as_ref().map_or(0, |p| p.in_use_count())
    }

    fn alloc_local_slot(
        &mut self,
        global_idx: usize,
        region: Option<std::sync::Arc<stream_tx::MappedRegion>>,
        base: *mut u8,
    ) -> usize {
        if let Some(vec_idx) = self.slots.iter().position(|s| s.token == 0) {
            self.slots[vec_idx] = Mapped {
                base,
                region,
                global_idx,
                token: 0,
                oversized: false,
            };
            vec_idx
        } else {
            self.slots.push(Mapped {
                base,
                region,
                global_idx,
                token: 0,
                oversized: false,
            });
            self.slots.len() - 1
        }
    }

    pub(super) fn try_attach(&mut self, token: u64, policy: bool) {
        if !enabled() || self.attached.contains_key(&token) {
            return;
        }
        let vec_idx = if let Some(pool) = self.pool.clone() {
            let Some((global_idx, region)) = pool.acquire() else {
                return;
            };
            let base = region.raw_ptr();
            self.alloc_local_slot(global_idx, Some(region), base)
        } else if let Some(idx) = self.slots.iter().position(|s| s.token == 0) {
            idx
        } else {
            let idx = self.slots.len();
            if idx == wire::SLOTS {
                return;
            }
            let Some(base) = crate::packet_provider::alloc_sealed_memfd_mapping(
                c"netd-udp-rx",
                wire::REGION_BYTES,
                |fd| {
                    stream_tx::broker(NET_BROKER_OP_UDP_RX_MAP, idx as u64, fd as u64, 0, 0)
                        .map(|_| ())
                },
            ) else {
                return;
            };
            self.slots.push(Mapped {
                base,
                region: None,
                global_idx: idx,
                token: 0,
                oversized: false,
            });
            idx
        };
        let global_idx = self.slots[vec_idx].global_idx;
        let flags = if policy { wire::FLAG_POLICY } else { 0 };
        if stream_tx::broker(
            NET_BROKER_OP_UDP_RX_ATTACH,
            global_idx as u64,
            token,
            flags as u64,
            self.shard_endpoint,
        )
        .is_ok()
        {
            self.slots[vec_idx].token = token;
            self.slots[vec_idx].oversized = false;
            self.attached.insert(token, vec_idx);
        } else {
            let had_region = self.slots[vec_idx].region.take().is_some();
            self.slots[vec_idx].token = 0;
            if had_region {
                self.slots[vec_idx].base = core::ptr::null_mut();
                if let Some(pool) = self.pool.as_ref() {
                    pool.release(global_idx);
                }
            }
        }
    }

    fn control(&self, vec_idx: usize, op: u64, advance: bool) -> Result<u32, i32> {
        let global_idx = self.slots[vec_idx].global_idx;
        stream_tx::broker(
            NET_BROKER_OP_UDP_RX_CONTROL,
            global_idx as u64,
            self.slots[vec_idx].token,
            op,
            advance as u64,
        )
        .and_then(|tail| u32::try_from(tail).map_err(|_| libc::EPROTO))
    }

    pub(super) fn retire(&mut self, token: u64) -> Result<(), i32> {
        if let Some(&vec_idx) = self.attached.get(&token) {
            self.control(vec_idx, UDP_RX_RETIRE, false)?;
            let global_idx = self.slots[vec_idx].global_idx;
            let had_region = self.slots[vec_idx].region.take().is_some();
            self.slots[vec_idx].token = 0;
            if had_region {
                self.slots[vec_idx].base = core::ptr::null_mut();
                if let Some(pool) = self.pool.as_ref() {
                    pool.release(global_idx);
                }
            }
            self.attached.remove(&token);
        }
        Ok(())
    }

    pub(super) fn sync_policy(&self, token: u64, policy: bool) {
        if let Some(&idx) = self.attached.get(&token) {
            self.slots[idx].flags(policy);
        }
    }

    pub(super) fn front_len(&self, token: u64) -> Option<usize> {
        let slot = &self.slots[*self.attached.get(&token)?];
        let h = slot.header();
        let tail = h.released_tail();
        if wire::used(h.published_head(), tail)? == 0 {
            return None;
        }
        let meta = slot.meta(tail);
        wire::decode_meta(&meta).map(|(len, _)| len)
    }

    pub(super) fn progress(&self, token: u64) -> u64 {
        self.attached.get(&token).map_or(0, |&idx| {
            u64::from(self.slots[idx].header().published_head())
        })
    }

    /// The kernel normally consumes directly. For IPC (including timed or
    /// error-policy receives), take that same consumer cursor exclusively.
    pub(super) fn receive(
        &self,
        token: u64,
        peek: bool,
        encode: impl FnOnce(&[u8], &[u8]) -> i32,
    ) -> Option<i32> {
        let idx = *self.attached.get(&token)?;
        self.front_len(token)?;
        let tail = match self.control(idx, UDP_RX_FREEZE, false) {
            Ok(tail) => tail,
            Err(errno) => return Some(errno),
        };
        let slot = &self.slots[idx];
        let result = (|| {
            match wire::used(slot.header().published_head(), tail) {
                Some(0) => return None, // a kernel reader won the race before FREEZE
                None => return Some(libc::EPROTO),
                Some(_) => {}
            }
            let meta = slot.meta(tail);
            let Some((len, address)) = wire::decode_meta(&meta) else {
                return Some(libc::EPROTO);
            };
            // SAFETY: decode bounds the slice in the frozen cell for this call.
            let bytes =
                unsafe { core::slice::from_raw_parts(slot.cell(tail).add(wire::META_BYTES), len) };
            Some(encode(bytes, address))
        })();
        match self.control(idx, UDP_RX_THAW, !peek && result == Some(0)) {
            Ok(_) => result,
            Err(errno) => Some(errno),
        }
    }

    /// Apply a new connected peer to records already moved out of smoltcp.
    /// Keep the surviving FIFO subsequence, and release the reader only after
    /// the compacted records' new head is published.
    pub(super) fn keep_peer(&self, token: u64, peer: &[u8]) -> Result<(), i32> {
        let Some(&idx) = self.attached.get(&token) else {
            return Ok(());
        };
        if self.front_len(token).is_none() {
            return Ok(());
        }
        let tail = self.control(idx, UDP_RX_FREEZE, false)?;
        let result = compact_peer(&self.slots[idx], tail, peer);
        self.control(idx, UDP_RX_THAW, false)?;
        result
    }
}

/// Only called with exclusive consumer custody from a successful FREEZE.
fn compact_peer(slot: &Mapped, tail: u32, peer: &[u8]) -> Result<(), i32> {
    let h = slot.header();
    let count = wire::used(h.published_head(), tail).ok_or(libc::EPROTO)?;
    let mut kept = 0_u32;
    for offset in 0..count as u32 {
        let seq = tail.wrapping_add(offset);
        let meta = slot.meta(seq);
        if wire::decode_meta(&meta).is_some_and(|(_, addr)| addr == peer) {
            if kept != offset {
                // SAFETY: the queue is frozen, and compaction within
                // at most CELLS distinct records never overwrites a
                // record that still has to be inspected.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        slot.cell(seq),
                        slot.cell(tail.wrapping_add(kept)),
                        wire::CELL_BYTES,
                    )
                };
            }
            kept += 1;
        }
    }
    h.publish_head(tail.wrapping_add(kept));
    Ok(())
}

impl NetState {
    /// The owner publishes at most one arena's worth of datagrams per turn.
    /// Returns data progress and an owed refill detected by arm/recheck.
    pub(super) fn drain_udp_rx(&mut self) -> (bool, bool) {
        let Some(stack) = self.inet.as_mut() else {
            return (false, false);
        };
        let mut progress = false;
        let mut retry = false;
        for slot in &mut self.udp_rx.slots {
            let token = slot.token;
            let Some(socket) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Udp(handle) = socket.transport else {
                continue;
            };
            let policy = socket.errors.is_some();
            if socket.received.is_some() {
                continue;
            }
            let queue = stack.sockets.get_mut::<udp::Socket>(handle);
            let h = slot.header();
            let original = h.published_head();
            let tail = h.released_tail();
            let Some(count) = wire::used(original, tail) else {
                continue;
            };
            let mut head = original;
            let mut oversized = false;
            for _ in count..wire::CELLS {
                let Some(len) = inet_datagram::udp_front(queue, socket) else {
                    break;
                };
                if len > wire::PAYLOAD_MAX {
                    oversized = true;
                    break;
                }
                let Ok((bytes, meta)) = queue.peek() else {
                    break;
                };
                let address = inet_datagram::encode_inet_endpoint(meta.endpoint, socket.domain);
                let Some(meta) = wire::encode_meta(len, address.as_slice()) else {
                    break;
                };
                slot.write_cell(head, &meta, bytes);
                // NetState is still the sole owner: the peeked record is next.
                let _record = queue.recv();
                head = head.wrapping_add(1);
            }
            if head != original {
                h.publish_head(head);
            }
            if wire::used(head, tail) == Some(wire::CELLS) && queue.can_recv() {
                stream_wait::arm([Some(&h.space_armed)]);
                retry |= wire::used(head, h.released_tail()).is_some_and(|n| n < wire::CELLS);
            } else {
                h.space_armed.store(0, Ordering::Relaxed);
            }
            if head != original {
                // Even when another reader consumes the batch immediately,
                // the head change makes the next observation publish a newer
                // generation. That wake covers waiters arming against the old
                // generation; a second per-datagram notification is redundant.
                self.inet_sockets.mark_dirty(token);
                progress = true;
            }
            if slot.oversized != oversized {
                slot.oversized = oversized;
                slot.flags(policy);
            }
        }
        (progress, retry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_change_keeps_the_fifo_subsequence_across_wrap() {
        // SAFETY: anonymous test mapping, not shared with any other owner.
        let base = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                wire::REGION_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        let slot = Mapped {
            base: base.cast(),
            region: None,
            global_idx: 0,
            token: 7,
            oversized: false,
        };
        let tail = u32::MAX;
        let peer = inet_datagram::encode_inet_endpoint(
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 3000),
            linux_abi::AF_INET,
        );
        let other = inet_datagram::encode_inet_endpoint(
            IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), 3001),
            linux_abi::AF_INET,
        );
        for (seq, addr, value) in [
            (tail, other.as_slice(), 1),
            (0, peer.as_slice(), 2),
            (1, peer.as_slice(), 3),
        ] {
            slot.write_cell(seq, &wire::encode_meta(1, addr).unwrap(), &[value]);
        }
        slot.header().release_tail(tail);
        slot.header().publish_head(2);
        assert_eq!(compact_peer(&slot, tail, peer.as_slice()), Ok(()));
        assert_eq!(slot.header().released_tail(), tail);
        assert_eq!(wire::used(slot.header().published_head(), tail), Some(2));
        for (seq, value) in [(tail, 2), (0, 3)] {
            assert_eq!(
                wire::decode_meta(&slot.meta(seq)).unwrap().1,
                peer.as_slice()
            );
            // SAFETY: each retained cell above has a one-byte payload.
            assert_eq!(unsafe { *slot.cell(seq).add(wire::META_BYTES) }, value);
        }
    }
}
