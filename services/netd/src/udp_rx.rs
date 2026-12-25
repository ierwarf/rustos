//! Bounded UDP receive & transmit arena. NetState owns filtering and
//! publication; an attached socket has shared RX and TX record FIFOs.

use super::*;
use core::sync::atomic::Ordering;
use rustos_user_abi::syscall::{
    NET_BROKER_OP_UDP_LOCAL_ROUTE, NET_BROKER_OP_UDP_RX_ATTACH, NET_BROKER_OP_UDP_RX_CONTROL,
    NET_BROKER_OP_UDP_RX_MAP, UDP_LOCAL_FLAG_RX_FUSED, UDP_RX_FREEZE, UDP_RX_LOCAL_OFF,
    UDP_RX_LOCAL_ON, UDP_RX_RETIRE, UDP_RX_THAW, UDP_TX_PAUSE, UDP_TX_RESUME, UdpLocalRouteWire,
};
use rustos_user_abi::{stream_wait, udp_rx_ring as wire};

pub(super) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_UDP_RING") != Some("0")
}

pub(super) struct SlotPool {
    inner: Mutex<SlotPoolInner>,
}

/// RAII lease for a pre-acquired UDP RX ring slot (mapped outside shard locks).
pub(super) struct PreparedSlot<'a> {
    pool: &'a SlotPool,
    idx: usize,
    region: core::mem::ManuallyDrop<std::sync::Arc<stream_tx::MappedRegion>>,
    taken: bool,
}

impl<'a> PreparedSlot<'a> {
    fn take(mut self) -> (usize, std::sync::Arc<stream_tx::MappedRegion>) {
        self.taken = true;
        // SAFETY: `self.taken` prevents `Drop` from taking or releasing `region` again.
        let region = unsafe { core::mem::ManuallyDrop::take(&mut self.region) };
        (self.idx, region)
    }
}

impl Drop for PreparedSlot<'_> {
    fn drop(&mut self) {
        if !self.taken {
            // SAFETY: `Drop` runs once and `self.taken` is false so `region` is live.
            unsafe { core::mem::ManuallyDrop::drop(&mut self.region) };
            self.pool.release(self.idx);
        }
    }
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

    pub(super) fn prepare(&self) -> Option<PreparedSlot<'_>> {
        let (idx, region) = self.acquire()?;
        Some(PreparedSlot {
            pool: self,
            idx,
            region: core::mem::ManuallyDrop::new(region),
            taken: false,
        })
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
    policy: bool,
    recv_timeout: bool,
    local_fused: bool,
    last_route: Option<(UdpLocalRouteWire, u32)>,
}

// SAFETY: the mapping belongs exclusively to NetState as RX producer and TX
// consumer; Ring 0 accesses RX consumer and TX producer cursors atomically.
unsafe impl Send for Mapped {}

impl Mapped {
    fn header(&self) -> &wire::Header {
        // SAFETY: the first aligned page is always mapped for the slot lifetime.
        unsafe { &*self.base.cast::<wire::Header>() }
    }

    fn tx_header(&self) -> &wire::TxHeader {
        // SAFETY: `TX_HEADER_OFFSET + size_of::<TxHeader>() <= PAGE_BYTES`.
        unsafe { &*self.base.add(wire::TX_HEADER_OFFSET).cast::<wire::TxHeader>() }
    }

    fn cell(&self, seq: u32) -> *mut u8 {
        // SAFETY: the wire offset is within the live mapping, even after wrap.
        unsafe { self.base.add(wire::cell_offset(seq)) }
    }

    fn tx_cell(&self, seq: u32) -> *const u8 {
        // SAFETY: the TX wire offset is within the live mapping, even after wrap.
        unsafe { self.base.add(wire::tx_cell_offset(seq)) }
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

    fn tx_meta(&self, seq: u32) -> [u8; wire::TX_META_BYTES] {
        let mut meta = [0; wire::TX_META_BYTES];
        // SAFETY: a published TX record stays immutable until `tx_tail` advances.
        unsafe { core::ptr::copy_nonoverlapping(self.tx_cell(seq), meta.as_mut_ptr(), meta.len()) };
        meta
    }

    fn apply_rx_flags(&self) {
        let flags = (if self.policy || self.oversized {
            wire::FLAG_POLICY
        } else {
            0
        }) | (if self.recv_timeout {
            wire::FLAG_RECV_TIMEOUT
        } else {
            0
        });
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
                policy: false,
                recv_timeout: false,
                local_fused: false,
                last_route: None,
            };
            vec_idx
        } else {
            self.slots.push(Mapped {
                base,
                region,
                global_idx,
                token: 0,
                oversized: false,
                policy: false,
                recv_timeout: false,
                local_fused: false,
                last_route: None,
            });
            self.slots.len() - 1
        }
    }

    pub(super) fn try_attach_with_flags(&mut self, token: u64, policy: bool, recv_timeout: bool) {
        self.try_attach_prepared(token, policy, recv_timeout, None);
    }

    pub(super) fn try_attach_prepared(
        &mut self,
        token: u64,
        policy: bool,
        recv_timeout: bool,
        prepared: Option<PreparedSlot<'_>>,
    ) {
        if !enabled() || self.attached.contains_key(&token) {
            return;
        }
        let vec_idx = if let Some(slot) = prepared {
            let (global_idx, region) = slot.take();
            let base = region.raw_ptr();
            self.alloc_local_slot(global_idx, Some(region), base)
        } else if let Some(pool) = self.pool.clone() {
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
                policy: false,
                recv_timeout: false,
                local_fused: false,
                last_route: None,
            });
            idx
        };
        let global_idx = self.slots[vec_idx].global_idx;
        let flags = (if policy { wire::FLAG_POLICY } else { 0 })
            | (if recv_timeout { wire::FLAG_RECV_TIMEOUT } else { 0 });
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
            self.slots[vec_idx].policy = policy;
            self.slots[vec_idx].recv_timeout = recv_timeout;
            self.slots[vec_idx].local_fused = false;
            self.slots[vec_idx].last_route = None;
            self.attached.insert(token, vec_idx);
        } else {
            let had_region = self.slots[vec_idx].region.take().is_some();
            self.slots[vec_idx].token = 0;
            self.slots[vec_idx].last_route = None;
            if had_region {
                self.slots[vec_idx].base = core::ptr::null_mut();
                if let Some(pool) = self.pool.as_ref() {
                    pool.release(global_idx);
                }
            }
        }
    }

    /// Atomically attaches a prepared UDP RX ring slot and publishes its local
    /// route via `NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE`. Releases any pooled
    /// slot cleanly on failure so no ring capacity leaks.
    pub(super) fn try_attach_prepared_and_route(
        &mut self,
        token: u64,
        policy: bool,
        recv_timeout: bool,
        prepared: Option<PreparedSlot<'_>>,
        route: UdpLocalRouteWire,
        tx_flags: u32,
    ) -> bool {
        if !enabled() || self.attached.contains_key(&token) {
            return false;
        }
        let vec_idx = if let Some(slot) = prepared {
            let (global_idx, region) = slot.take();
            let base = region.raw_ptr();
            self.alloc_local_slot(global_idx, Some(region), base)
        } else if let Some(pool) = self.pool.clone() {
            let Some((global_idx, region)) = pool.acquire() else {
                return false;
            };
            let base = region.raw_ptr();
            self.alloc_local_slot(global_idx, Some(region), base)
        } else if let Some(idx) = self.slots.iter().position(|s| s.token == 0) {
            idx
        } else {
            let idx = self.slots.len();
            if idx == wire::SLOTS {
                return false;
            }
            let Some(base) = crate::packet_provider::alloc_sealed_memfd_mapping(
                c"netd-udp-rx",
                wire::REGION_BYTES,
                |fd| {
                    stream_tx::broker(NET_BROKER_OP_UDP_RX_MAP, idx as u64, fd as u64, 0, 0)
                        .map(|_| ())
                },
            ) else {
                return false;
            };
            self.slots.push(Mapped {
                base,
                region: None,
                global_idx: idx,
                token: 0,
                oversized: false,
                policy: false,
                recv_timeout: false,
                local_fused: false,
                last_route: None,
            });
            idx
        };
        let global_idx = self.slots[vec_idx].global_idx;
        let rx_flags = (if policy { wire::FLAG_POLICY } else { 0 })
            | (if recv_timeout { wire::FLAG_RECV_TIMEOUT } else { 0 });
        let args = RustosNetBrokerArgs {
            process_id: 1,
            op: rustos_user_abi::syscall::NET_BROKER_OP_UDP_RX_ATTACH_AND_ROUTE,
            reserved0: 0,
            reserved1: 0,
            arg0: global_idx as u64,
            arg1: token,
            arg2: rx_flags as u64,
            arg3: self.shard_endpoint,
            arg4: (&route as *const UdpLocalRouteWire) as u64,
            arg5: u64::from(tx_flags),
        };
        let status = crate::sys::syscall1(
            SYS_RUSTOS_NET_BROKER,
            (&args as *const RustosNetBrokerArgs) as u64,
        );
        if status >= 0 {
            self.slots[vec_idx].token = token;
            self.slots[vec_idx].oversized = false;
            self.slots[vec_idx].policy = policy;
            self.slots[vec_idx].recv_timeout = recv_timeout;
            self.slots[vec_idx].local_fused =
                route.family != 0 && (route.flags & UDP_LOCAL_FLAG_RX_FUSED != 0);
            self.slots[vec_idx].last_route = Some((route, tx_flags));
            self.attached.insert(token, vec_idx);
            true
        } else {
            let had_region = self.slots[vec_idx].region.take().is_some();
            self.slots[vec_idx].token = 0;
            self.slots[vec_idx].local_fused = false;
            self.slots[vec_idx].last_route = None;
            if had_region {
                self.slots[vec_idx].base = core::ptr::null_mut();
                if let Some(pool) = self.pool.as_ref() {
                    pool.release(global_idx);
                }
            }
            false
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

    pub(super) fn sync_local_route(
        &mut self,
        token: u64,
        policy: bool,
        recv_timeout: bool,
        route: UdpLocalRouteWire,
        tx_flags: u32,
    ) {
        let Some(&vec_idx) = self.attached.get(&token) else {
            return;
        };
        self.slots[vec_idx].policy = policy;
        self.slots[vec_idx].recv_timeout = recv_timeout;
        self.slots[vec_idx].apply_rx_flags();
        if self.slots[vec_idx].last_route == Some((route, tx_flags)) {
            return;
        }
        let global_idx = self.slots[vec_idx].global_idx;
        if stream_tx::broker(
            NET_BROKER_OP_UDP_LOCAL_ROUTE,
            global_idx as u64,
            token,
            (&route as *const UdpLocalRouteWire) as u64,
            u64::from(tx_flags),
        )
        .is_ok()
        {
            self.slots[vec_idx].last_route = Some((route, tx_flags));
            self.slots[vec_idx].local_fused =
                route.family != 0 && (route.flags & UDP_LOCAL_FLAG_RX_FUSED != 0);
        }
    }

    fn set_local_fused(&mut self, vec_idx: usize, enabled: bool) -> Result<(), i32> {
        if self.slots[vec_idx].local_fused == enabled {
            return Ok(());
        }
        let op = if enabled {
            UDP_RX_LOCAL_ON
        } else {
            UDP_RX_LOCAL_OFF
        };
        self.control(vec_idx, op, false)?;
        self.slots[vec_idx].local_fused = enabled;
        self.slots[vec_idx].last_route = None;
        Ok(())
    }

    pub(super) fn retire(&mut self, token: u64) -> Result<(), i32> {
        if let Some(&vec_idx) = self.attached.get(&token) {
            self.control(vec_idx, UDP_RX_RETIRE, false)?;
            let global_idx = self.slots[vec_idx].global_idx;
            let had_region = self.slots[vec_idx].region.take().is_some();
            self.slots[vec_idx].token = 0;
            self.slots[vec_idx].local_fused = false;
            self.slots[vec_idx].last_route = None;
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

    pub(super) fn sync_policy(&mut self, token: u64, policy: bool) {
        if let Some(&idx) = self.attached.get(&token) {
            self.slots[idx].policy = policy;
            self.slots[idx].apply_rx_flags();
            if policy && self.slots[idx].local_fused {
                let _ = self.set_local_fused(idx, false);
            }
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
    fn drain_one_udp_tx_slot(
        stack: &mut InetStack,
        socket: &mut InetSocket,
        slot: &Mapped,
        limit_head: Option<u32>,
    ) -> (bool, bool, bool) {
        let InetTransport::Udp(_handle) = socket.transport else {
            return (false, false, false);
        };
        let txh = slot.tx_header();
        let head = limit_head.unwrap_or_else(|| txh.published_head());
        let original = txh.released_tail();
        let Some(count) = wire::tx_used(head, original) else {
            return (false, false, false);
        };
        if count == 0 {
            if limit_head.is_none() {
                stream_wait::arm([Some(&txh.work_armed)]);
                let retry = txh.published_head() != original;
                return (false, retry, false);
            }
            return (false, false, false);
        }
        let mut tail = original;
        let mut blocked = false;
        let mut wake_waiters = false;
        for _ in 0..count {
            let meta = slot.tx_meta(tail);
            let Some((len, address, _flags)) = wire::decode_tx_meta(&meta) else {
                tail = tail.wrapping_add(1);
                continue;
            };
            // SAFETY: decode_tx_meta validated `len <= PAYLOAD_MAX` within the live cell.
            let payload =
                unsafe { core::slice::from_raw_parts(slot.tx_cell(tail).add(wire::TX_META_BYTES), len) };
            match inet_datagram::send_ring_udp_datagram(stack, socket, address, payload) {
                Ok(()) => {
                    tail = tail.wrapping_add(1);
                }
                Err(libc::EAGAIN) => {
                    blocked = true;
                    break;
                }
                Err(_) => {
                    // Errors other than BufferFull were validated or recorded on socket.errors.
                    tail = tail.wrapping_add(1);
                }
            }
        }
        let moved = tail != original;
        if moved {
            txh.release_tail(tail);
            stream_wait::publication_barrier();
            if stream_wait::take(&txh.wait_armed) {
                wake_waiters = true;
            }
        }
        let mut retry = blocked;
        if !blocked && limit_head.is_none() {
            stream_wait::arm([Some(&txh.work_armed)]);
            retry |= txh.published_head() != tail;
        }
        (moved, retry, wake_waiters)
    }

    /// Drains attached UDP TX rings into `smoltcp`.
    pub(super) fn drain_udp_tx(&mut self) -> (bool, bool) {
        let Some(stack) = self.inet.as_mut() else {
            return (false, false);
        };
        let mut moved_any = false;
        let mut retry_any = false;
        let mut to_wake: Vec<u64> = Vec::new();
        for slot in &self.udp_rx.slots {
            let token = slot.token;
            if token == 0 {
                continue;
            }
            let Some(socket) = self.inet_sockets.get_mut(&token) else {
                continue;
            };
            let (moved, retry, wake) = Self::drain_one_udp_tx_slot(stack, socket, slot, None);
            moved_any |= moved;
            retry_any |= retry;
            if wake {
                to_wake.push(token);
            }
        }
        for token in to_wake {
            stream_tx::wake_waiters(token);
        }
        (moved_any, retry_any)
    }

    /// Pauses Ring 0 UDP TX on `token`, drains any queued TX cells in FIFO order,
    /// and invokes `f` before optionally resuming TX (or retiring on close).
    pub(super) fn with_paused_udp_tx<R>(
        &mut self,
        token: u64,
        resume: bool,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let vec_idx = self.udp_rx.attached.get(&token).copied();
        let paused_head = vec_idx.and_then(|idx| self.udp_rx.control(idx, UDP_TX_PAUSE, false).ok());
        if let (Some(idx), Some(head)) = (vec_idx, paused_head) {
            let mut wake = false;
            if let (Some(stack), Some(socket)) =
                (self.inet.as_mut(), self.inet_sockets.get_mut(&token))
            {
                let (_, _, w) = Self::drain_one_udp_tx_slot(
                    stack,
                    socket,
                    &self.udp_rx.slots[idx],
                    Some(head),
                );
                wake = w;
            }
            if wake {
                stream_tx::wake_waiters(token);
            }
        }
        let result = f(self);
        if resume {
            if let Some(idx) = self.udp_rx.attached.get(&token).copied() {
                if paused_head.is_some() {
                    let _ = self.udp_rx.control(idx, UDP_TX_RESUME, false);
                }
            }
        }
        result
    }

    /// The owner publishes at most one arena's worth of datagrams per turn.
    /// Returns data progress and an owed refill detected by arm/recheck.
    pub(super) fn drain_udp_rx(&mut self) -> (bool, bool) {
        let Some(stack) = self.inet.as_mut() else {
            return (false, false);
        };
        let mut progress = false;
        let mut retry = false;
        let mut restore_local: Vec<usize> = Vec::new();
        for vec_idx in 0..self.udp_rx.slots.len() {
            let token = self.udp_rx.slots[vec_idx].token;
            if token == 0 {
                continue;
            }
            let Some(socket) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Udp(handle) = socket.transport else {
                continue;
            };
            if socket.received.is_some() {
                continue;
            }
            let queue = stack.sockets.get_mut::<udp::Socket>(handle);
            let was_local_fused = self.udp_rx.slots[vec_idx].local_fused;
            if was_local_fused {
                if !queue.can_recv() {
                    continue;
                }
                if self.udp_rx.set_local_fused(vec_idx, false).is_err() {
                    retry = true;
                    continue;
                }
                restore_local.push(vec_idx);
            }
            let slot = &mut self.udp_rx.slots[vec_idx];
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
                slot.apply_rx_flags();
            }
            if was_local_fused && queue.can_recv() {
                // Keep local_fused off until smoltcp drains completely.
                restore_local.pop();
            }
        }
        for vec_idx in restore_local {
            let _ = self.udp_rx.set_local_fused(vec_idx, true);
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
            policy: false,
            recv_timeout: false,
            local_fused: false,
            last_route: None,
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
