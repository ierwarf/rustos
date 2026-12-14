//! Shared-memory TCP stream ring side in `netd`. Called only while holding
//! `NetState`; `netd` owns all TCP/socket policy and `smoltcp` buffering.

use super::*;
use core::sync::atomic::Ordering;
use rustos_user_abi::stream_wait;
use rustos_user_abi::syscall::{
    NET_BROKER_OP_STREAM_ATTACH, NET_BROKER_OP_STREAM_DETACH, NET_BROKER_OP_STREAM_SLOT_MAP,
    NET_BROKER_OP_STREAM_WAKE, NET_STREAM_DETACH_PAUSE_TX, NET_STREAM_DETACH_RESUME_TX,
    NET_STREAM_DETACH_RETIRE, STREAM_RING_HEADER_BYTES, STREAM_RING_REGION_BYTES,
    STREAM_RING_RX_BYTES, STREAM_RING_SLOTS, STREAM_RING_TX_BYTES, STREAM_RX_FLAG_EOF,
    STREAM_RX_FLAG_RESET, STREAM_TX_FLAG_CLOSED, STREAM_TX_FLAG_RETIRED, StreamRingHeader,
};

pub(super) fn enabled() -> bool {
    option_env!("RUSTOS_NETD_STREAM_RING") != Some("0")
}

struct MappedSlot {
    base: *mut u8,
    token: u64,
    rx_tail_seen: u32,
}

// SAFETY: `base` points to `netd`'s own `mmap(MAP_SHARED)` memfd region and is
// owned solely by `NetState` under its mutex.
unsafe impl Send for MappedSlot {}

impl MappedSlot {
    #[inline]
    fn header(&self) -> &StreamRingHeader {
        // SAFETY: page 0 is page-aligned and >= `size_of::<StreamRingHeader>()`.
        unsafe { &*(self.base.cast::<StreamRingHeader>()) }
    }

    #[inline]
    fn rx_ptr(&self) -> *mut u8 {
        // SAFETY: offset `STREAM_RING_HEADER_BYTES` lies within the mapped region.
        unsafe { self.base.add(STREAM_RING_HEADER_BYTES) }
    }

    #[inline]
    fn tx_ptr(&self) -> *const u8 {
        // SAFETY: offset `STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES` lies within the mapped region.
        unsafe { self.base.add(STREAM_RING_HEADER_BYTES + STREAM_RING_RX_BYTES) }
    }

    fn write_rx(&self, start_pos: u32, src: &[u8]) {
        let len = src.len();
        if len == 0 {
            return;
        }
        let off = (start_pos as usize) & (STREAM_RING_RX_BYTES - 1);
        let first = len.min(STREAM_RING_RX_BYTES - off);
        // SAFETY: `[start_pos..+len]` does not overlap `[rx_tail..rx_head]` because
        // callers bound `len <= STREAM_RING_RX_BYTES - (rx_head - rx_tail)`.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.rx_ptr().add(off), first);
            if first < len {
                core::ptr::copy_nonoverlapping(src[first..].as_ptr(), self.rx_ptr(), len - first);
            }
        }
    }

    fn read_tx_slices(&self, start_pos: u32, len: usize) -> (&[u8], &[u8]) {
        let off = (start_pos as usize) & (STREAM_RING_TX_BYTES - 1);
        let first = len.min(STREAM_RING_TX_BYTES - off);
        // SAFETY: kernel producer never overwrites `[tx_tail..tx_head)`.
        unsafe {
            let s1 = core::slice::from_raw_parts(self.tx_ptr().add(off), first);
            let s2 = if first < len {
                core::slice::from_raw_parts(self.tx_ptr(), len - first)
            } else {
                &[]
            };
            (s1, s2)
        }
    }
}

impl Drop for MappedSlot {
    fn drop(&mut self) {
        if !self.base.is_null() {
            // SAFETY: `self.base` was returned by `libc::mmap` with `STREAM_RING_REGION_BYTES`.
            unsafe {
                let _ = libc::munmap(self.base.cast(), STREAM_RING_REGION_BYTES);
            }
        }
    }
}

#[derive(Default)]
pub(super) struct StreamTx {
    slots: Vec<MappedSlot>,
    attached: BTreeMap<u64, usize>,
    pending_shutdown: BTreeMap<u64, VecDeque<u8>>,
    // Bytes captured after PAUSE but before a successful RETIRE are not a
    // committed shutdown. An empty entry still blocks periodic draining.
    retry_tx: BTreeMap<u64, VecDeque<u8>>,
}

fn broker(op: u16, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> Result<u64, i32> {
    let args = RustosNetBrokerArgs {
        process_id: 1,
        op,
        reserved0: 0,
        reserved1: 0,
        arg0,
        arg1,
        arg2,
        arg3,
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

fn wake_waiters(token: u64) {
    let _ = broker(NET_BROKER_OP_STREAM_WAKE, token, 0, 0, 0);
}

impl StreamTx {
    fn ensure_free_slot(&mut self) -> Option<usize> {
        if let Some(idx) = self.slots.iter().position(|s| s.token == 0) {
            return Some(idx);
        }
        if self.slots.len() >= STREAM_RING_SLOTS {
            return None;
        }
        let slot_idx = self.slots.len();
        let ptr = crate::packet_provider::alloc_sealed_memfd_mapping(
            c"netd-stream",
            STREAM_RING_REGION_BYTES,
            |fd| broker(NET_BROKER_OP_STREAM_SLOT_MAP, slot_idx as u64, fd as u64, 0, 0).map(|_| ()),
        )?;
        self.slots.push(MappedSlot {
            base: ptr,
            token: 0,
            rx_tail_seen: 0,
        });
        Some(slot_idx)
    }

    pub(super) fn contains(&self, token: u64) -> bool {
        self.attached.contains_key(&token)
    }

    pub(super) fn try_attach(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
    ) {
        if !enabled()
            || self.attached.contains_key(&token)
            || options.recv_timeout != (0, 0)
            || options.snd_timeout != (0, 0)
            || (!socket.may_send() && !socket.can_recv() && !inet_tcp::tcp_receive_closed(socket))
        {
            return;
        }
        let Some(slot_idx) = self.ensure_free_slot() else {
            return;
        };
        if broker(NET_BROKER_OP_STREAM_ATTACH, slot_idx as u64, token, 0, 0).is_err() {
            return;
        }
        self.slots[slot_idx].token = token;
        self.slots[slot_idx].rx_tail_seen = 0;
        self.attached.insert(token, slot_idx);
        let _ = Self::drain_slot_rx(&mut self.slots[slot_idx], token, socket, handle);
    }

    pub(super) fn after_send(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
        options: &SocketOptions,
        sent: usize,
    ) {
        if !enabled() || !socket.may_send() {
            return;
        }
        if let Some(&slot_idx) = self.attached.get(&token) {
            let _ = broker(
                NET_BROKER_OP_STREAM_DETACH,
                slot_idx as u64,
                token,
                NET_STREAM_DETACH_RESUME_TX,
                0,
            );
        } else if sent != 0 {
            self.try_attach(token, socket, handle, options);
        }
    }

    pub(super) fn rx_has_data_or_eof(&self, token: u64) -> bool {
        let Some(&slot_idx) = self.attached.get(&token) else {
            return false;
        };
        let slot = &self.slots[slot_idx];
        let hdr = slot.header();
        let rx_head = hdr.rx_head.load(Ordering::Relaxed);
        let rx_tail = hdr.rx_tail.load(Ordering::Acquire);
        let rx_flags = hdr.rx_flags.load(Ordering::Acquire);
        rx_head != rx_tail || (rx_flags & (STREAM_RX_FLAG_EOF | STREAM_RX_FLAG_RESET) != 0)
    }

    pub(super) fn tx_has_space(&self, token: u64, socket: &tcp::Socket) -> bool {
        let Some(&slot_idx) = self.attached.get(&token) else {
            return socket.can_send();
        };
        let slot = &self.slots[slot_idx];
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let tx_flags = hdr.tx_flags.load(Ordering::Relaxed);
        (tx_head.wrapping_sub(tx_tail) as usize) < STREAM_RING_TX_BYTES
            && (tx_flags & (STREAM_TX_FLAG_CLOSED | STREAM_TX_FLAG_RETIRED) == 0)
    }

    pub(super) fn observe_tx(&mut self, token: u64, socket: &tcp::Socket) -> bool {
        if !self.attached.contains_key(&token) {
            return socket.can_send();
        }
        if !socket.may_send() {
            let slot_idx = self.attached[&token];
            let hdr = self.slots[slot_idx].header();
            if hdr.tx_flags.fetch_or(STREAM_TX_FLAG_CLOSED, Ordering::Release) & STREAM_TX_FLAG_CLOSED == 0 {
                stream_wait::publication_barrier();
                if stream_wait::take(&hdr.tx_wait_armed) {
                    wake_waiters(token);
                }
            }
            false
        } else {
            self.tx_has_space(token, socket)
        }
    }

    fn drain_slot_tx(slot: &mut MappedSlot, token: u64, socket: &mut tcp::Socket) -> (bool, bool, bool) {
        let hdr = slot.header();
        let mut tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let mut moved = 0_usize;
        let mut dirty = false;
        loop {
            let tx_head = hdr.tx_head.load(Ordering::Acquire);
            let avail = tx_head.wrapping_sub(tx_tail) as usize;
            if avail == 0 || !socket.can_send() {
                break;
            }
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            let sent1 = match socket.send_slice(s1) {
                Ok(n) => n,
                Err(_) => break,
            };
            let mut sent = sent1;
            if sent1 == s1.len() && !s2.is_empty() {
                if let Ok(sent2) = socket.send_slice(s2) {
                    sent += sent2;
                }
            }
            if sent == 0 {
                break;
            }
            tx_tail = tx_tail.wrapping_add(sent as u32);
            moved += sent;
            dirty = true;
            if sent < avail {
                break;
            }
        }
        if moved > 0 {
            hdr.tx_tail.store(tx_tail, Ordering::Release);
        }
        if !socket.may_send() {
            if hdr.tx_flags.fetch_or(STREAM_TX_FLAG_CLOSED, Ordering::Release)
                & STREAM_TX_FLAG_CLOSED
                == 0
            {
                dirty = true;
            }
        }
        let mut more = false;
        let tx_head_now = hdr.tx_head.load(Ordering::Acquire);
        let avail_after = tx_head_now.wrapping_sub(tx_tail) as usize;
        if avail_after == 0 {
            stream_wait::arm([Some(&hdr.tx_work_armed)]);
            if hdr.tx_head.load(Ordering::Acquire) != tx_tail && socket.can_send() {
                more = true;
            }
        } else {
            stream_wait::publication_barrier();
            more = socket.can_send();
        }
        if stream_wait::notify_tx_space(&hdr.tx_wait_armed, moved, !socket.may_send()) {
            wake_waiters(token);
        }
        (moved > 0, more, dirty)
    }

    fn drain_slot_rx(
        slot: &mut MappedSlot,
        token: u64,
        socket: &mut tcp::Socket,
        handle: SocketHandle,
    ) -> (bool, bool, bool) {
        let hdr = slot.header();
        let before_queue = socket.recv_queue();
        let cap = socket.recv_capacity();
        let mut rx_head = hdr.rx_head.load(Ordering::Relaxed);
        let mut rx_tail = hdr.rx_tail.load(Ordering::Acquire);
        let mut free = STREAM_RING_RX_BYTES.saturating_sub(rx_head.wrapping_sub(rx_tail) as usize);
        let mut moved = 0_usize;
        while free > 0 && socket.can_recv() {
            let copied = socket.recv(|smol_bytes| {
                let take = smol_bytes.len().min(free);
                slot.write_rx(rx_head, &smol_bytes[..take]);
                (take, take)
            });
            let Ok(take) = copied else {
                break;
            };
            if take == 0 {
                break;
            }
            rx_head = rx_head.wrapping_add(take as u32);
            free -= take;
            moved += take;
        }
        let mut flags_added = 0_u32;
        if !socket.can_recv() && inet_tcp::tcp_receive_closed(socket) {
            if hdr.rx_flags.load(Ordering::Relaxed) & STREAM_RX_FLAG_EOF == 0 {
                flags_added |= STREAM_RX_FLAG_EOF;
            }
        }
        if !socket.can_recv() && inet_tcp::tcp_reset_pending(socket, handle) {
            if hdr.rx_flags.load(Ordering::Relaxed) & STREAM_RX_FLAG_RESET == 0 {
                flags_added |= STREAM_RX_FLAG_RESET;
            }
        }
        if moved > 0 {
            hdr.rx_head.store(rx_head, Ordering::Release);
        }
        if flags_added != 0 {
            hdr.rx_flags.fetch_or(flags_added, Ordering::Release);
        }
        let mut more = false;
        if socket.can_recv() && free == 0 {
            stream_wait::arm([Some(&hdr.rx_space_armed)]);
            rx_tail = hdr.rx_tail.load(Ordering::Acquire);
            if (rx_head.wrapping_sub(rx_tail) as usize) < STREAM_RING_RX_BYTES {
                more = true;
            }
        } else {
            stream_wait::publication_barrier();
        }
        if moved > 0 || flags_added != 0 {
            if stream_wait::take(&hdr.rx_wait_armed) {
                wake_waiters(token);
            }
        }
        slot.rx_tail_seen = rx_tail;
        let after_queue = socket.recv_queue();
        let before_free = cap.saturating_sub(before_queue);
        let after_free = cap.saturating_sub(after_queue);
        let wake_egress =
            moved > 0 && (before_queue > cap / 3 || after_free >= 2 * before_free.max(1));
        (moved > 0 || flags_added != 0, wake_egress, more)
    }

    fn retire_with(
        &mut self,
        token: u64,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        if let Some(&slot_idx) = self.attached.get(&token) {
            call(NET_BROKER_OP_STREAM_DETACH, slot_idx as u64, token, NET_STREAM_DETACH_RETIRE, 0)?;
            self.slots[slot_idx].token = 0;
            self.attached.remove(&token);
        }
        Ok(())
    }

    pub(super) fn retire(&mut self, token: u64) -> Result<(), i32> {
        self.retire_with(token, &mut broker)?;
        self.retry_tx.remove(&token);
        self.pending_shutdown.remove(&token);
        Ok(())
    }

    /// Fence synchronous IPC `send`/`sendmsg` behind bytes in `tx_ring`.
    pub(super) fn fence(&mut self, token: u64, socket: &mut tcp::Socket) -> Result<(), i32> {
        if self.retry_tx.contains_key(&token) {
            return Err(libc::EAGAIN);
        }
        let Some(&slot_idx) = self.attached.get(&token) else {
            return Ok(());
        };
        if !socket.may_send() {
            return self.retire(token);
        }
        broker(
            NET_BROKER_OP_STREAM_DETACH,
            slot_idx as u64,
            token,
            NET_STREAM_DETACH_PAUSE_TX,
            0,
        )?;
        let slot = &mut self.slots[slot_idx];
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let mut tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let mut avail = tx_head.wrapping_sub(tx_tail) as usize;
        if avail > 0 {
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            let mut sent = socket.send_slice(s1).unwrap_or(0);
            if sent == s1.len() && !s2.is_empty() {
                sent += socket.send_slice(s2).unwrap_or(0);
            }
            if sent > 0 {
                tx_tail = tx_tail.wrapping_add(sent as u32);
                hdr.tx_tail.store(tx_tail, Ordering::Release);
                avail -= sent;
            }
        }
        if avail > 0 {
            let _ = broker(
                NET_BROKER_OP_STREAM_DETACH,
                slot_idx as u64,
                token,
                NET_STREAM_DETACH_RESUME_TX,
                0,
            );
            return Err(libc::EAGAIN);
        }
        Ok(())
    }

    // The caller must have completed PAUSE_TX. Capture the whole suffix
    // without sending it: a committed shutdown queue, if present, precedes it.
    fn capture_paused_tx(slot: &mut MappedSlot, socket: &tcp::Socket, queue: &mut VecDeque<u8>) {
        let hdr = slot.header();
        let tx_head = hdr.tx_head.load(Ordering::Acquire);
        let tx_tail = hdr.tx_tail.load(Ordering::Relaxed);
        let avail = tx_head.wrapping_sub(tx_tail) as usize;
        if avail > 0 && socket.may_send() {
            let (s1, s2) = slot.read_tx_slices(tx_tail, avail);
            queue.reserve_exact(avail);
            queue.extend(s1);
            queue.extend(s2);
            hdr.tx_tail.store(tx_head, Ordering::Release);
        }
    }

    fn pause_capture_retire_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<(), i32> {
        if let Some(&slot_idx) = self.attached.get(&token) {
            call(NET_BROKER_OP_STREAM_DETACH, slot_idx as u64, token, NET_STREAM_DETACH_PAUSE_TX, 0)?;
            let queue = self.retry_tx.entry(token).or_default();
            Self::capture_paused_tx(&mut self.slots[slot_idx], socket, queue);
            self.retire_with(token, call)?;
        }
        Ok(())
    }

    pub(super) fn fence_and_retire_for_shutdown(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
    ) -> Result<bool, i32> {
        self.shutdown_with(token, socket, &mut broker)
    }

    fn shutdown_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<bool, i32> {
        self.pause_capture_retire_with(token, socket, call)?;
        if let Some(retry) = self.retry_tx.remove(&token) {
            if !retry.is_empty() {
                self.pending_shutdown.entry(token).or_default().extend(retry);
            }
        }
        Ok(self.pending_shutdown.contains_key(&token))
    }

    pub(super) fn fence_and_retire_for_close(
        &mut self,
        token: u64,
        socket: &mut tcp::Socket,
    ) -> Result<VecDeque<u8>, i32> {
        self.close_with(token, socket, &mut broker)
    }

    fn close_with(
        &mut self,
        token: u64,
        socket: &tcp::Socket,
        call: &mut impl FnMut(u16, u64, u64, u64, u64) -> Result<u64, i32>,
    ) -> Result<VecDeque<u8>, i32> {
        self.pause_capture_retire_with(token, socket, call)?;
        let mut pending = self.pending_shutdown.remove(&token).unwrap_or_default();
        if let Some(retry) = self.retry_tx.remove(&token) {
            pending.extend(retry);
        }
        Ok(pending)
    }

}

impl NetState {
    pub(super) fn drain_stream_tx(&mut self) -> (bool, bool) {
        let mut any_moved = false;
        let mut more = false;
        let Some(stack) = self.inet.as_mut() else {
            return (false, false);
        };
        // First drain any pending shutdown tail bytes before closing.
        if !self.stream_tx.pending_shutdown.is_empty() {
            let tokens: Vec<u64> = self.stream_tx.pending_shutdown.keys().copied().collect();
            for token in tokens {
                if self.stream_tx.retry_tx.contains_key(&token) {
                    continue;
                }
                let Some(inet) = self.inet_sockets.get(&token) else {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                };
                let InetTransport::Tcp(handle) = inet.transport else {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                };
                let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.may_send() {
                    self.stream_tx.pending_shutdown.remove(&token);
                    continue;
                }
                if let Some(q) = self.stream_tx.pending_shutdown.get_mut(&token) {
                    let (s1, s2) = q.as_slices();
                    let mut sent = socket.send_slice(s1).unwrap_or(0);
                    if sent == s1.len() && !s2.is_empty() {
                        sent += socket.send_slice(s2).unwrap_or(0);
                    }
                    any_moved |= sent > 0;
                    q.drain(..sent);
                    if q.is_empty() {
                        self.stream_tx.pending_shutdown.remove(&token);
                        socket.close();
                        self.inet_sockets.mark_dirty(token);
                    } else {
                        more = true;
                    }
                }
            }
        }
        if self.stream_tx.attached.is_empty() {
            return (any_moved, more);
        }
        for i in 0..self.stream_tx.slots.len() {
            let token = self.stream_tx.slots[i].token;
            if token == 0 || self.stream_tx.pending_shutdown.contains_key(&token)
                || self.stream_tx.retry_tx.contains_key(&token) {
                continue;
            }
            let Some(inet) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Tcp(handle) = inet.transport else {
                continue;
            };
            let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
            let (slot_moved, slot_more, dirty) =
                StreamTx::drain_slot_tx(&mut self.stream_tx.slots[i], token, socket);
            any_moved |= slot_moved;
            more |= slot_more;
            if dirty {
                self.inet_sockets.mark_dirty(token);
            }
        }
        (any_moved, more)
    }

    pub(super) fn drain_stream_rx(&mut self) -> (bool, bool, bool) {
        if self.stream_tx.attached.is_empty() {
            return (false, false, false);
        }
        let Some(stack) = self.inet.as_mut() else {
            return (false, false, false);
        };
        let mut any_moved = false;
        let mut any_egress = false;
        let mut any_more = false;
        for i in 0..self.stream_tx.slots.len() {
            let token = self.stream_tx.slots[i].token;
            if token == 0 {
                continue;
            }
            let Some(inet) = self.inet_sockets.get(&token) else {
                continue;
            };
            let InetTransport::Tcp(handle) = inet.transport else {
                continue;
            };
            let socket = stack.sockets.get_mut::<tcp::Socket>(handle);
            let (moved, wake_egress, more) =
                StreamTx::drain_slot_rx(&mut self.stream_tx.slots[i], token, socket, handle);
            if moved {
                self.inet_sockets.mark_dirty(token);
            }
            any_moved |= moved;
            any_egress |= wake_egress;
            any_more |= more;
        }
        (any_moved, any_egress, any_more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_ring() -> (NetState, SocketHandle) {
        let (iface, _, sockets, _, client, _) =
            crate::inet_tcp::tests::established_with_capacity(16);
        let mut state = crate::inet_tcp::tests::state_with_tcp(iface, sockets, client);
        let base = unsafe {
            libc::mmap(core::ptr::null_mut(), STREAM_RING_REGION_BYTES,
                libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(base, libc::MAP_FAILED);
        let slot = MappedSlot { base: base.cast(), token: 7, rx_tail_seen: 0 };
        unsafe { core::ptr::copy_nonoverlapping(b"ring".as_ptr(), slot.tx_ptr() as *mut u8, 4) };
        slot.header().tx_head.store(4, Ordering::Release);
        state.stream_tx.slots.push(slot);
        state.stream_tx.attached.insert(7, 0);
        (state, client)
    }

    /// Isolated measurement of the shipping POLL_BATCH handler, using an
    /// attached connection observed through duplicated descriptors.
    #[test]
    #[ignore]
    fn attached_tcp_poll_batch_bench() {
        let (state, _) = state_with_ring();
        *lock_net_state() = state;
        const STRIDE: usize = size_of::<NetdPollQueryWire>();
        const TURNS: usize = 30_000;
        for entries in [1, 16, 64] {
            let mut request = NetdIpcRequest::default();
            request.payload_len = (entries * STRIDE) as u32;
            for query in request.payload[..entries * STRIDE].chunks_exact_mut(STRIDE) {
                query[..8].copy_from_slice(&7_u64.to_le_bytes());
                query[8..12].copy_from_slice(&(linux_abi::POLLOUT as u32).to_le_bytes());
            }
            let mut response = NetdIpcResponse::default();
            let mut run = |turns| {
                let at = std::time::Instant::now();
                for _ in 0..turns {
                    assert_eq!(handle_poll_batch(std::hint::black_box(&request), &mut response), 0);
                    std::hint::black_box(&response);
                }
                at.elapsed().as_nanos() as f64 / turns as f64
            };
            run(TURNS / 10);
            let mut samples = (0..7).map(|_| run(TURNS)).collect::<Vec<_>>();
            samples.sort_by(f64::total_cmp);
            assert_eq!(response.value, entries as u64);
            for result in response.payload[..response.payload_len as usize].chunks_exact(size_of::<NetdPollResultWire>()) {
                assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), linux_abi::POLLOUT as u32);
            }
            println!("attached_tcp_poll_batch_bench entries={entries} ns_per_batch={samples:?}");
        }
    }

    #[test]
    fn empty_ring_rx_query_records_the_transition_before_waiting() {
        let (mut state, _) = state_with_ring();
        let token = 7;
        let netlink = 8;
        state.netlink_sockets.insert(netlink, crate::netlink_tests::netlink_socket(libc::SOCK_RAW as u64));
        state.stream_tx.slots[0].header().rx_head.store(1, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        state.record_readiness_changes();
        let readable = state.socket_readiness_generation(token);
        // Consuming the byte writes only the shared cursor, not NetState.
        state.stream_tx.slots[0].header().rx_tail.store(1, Ordering::Release);
        crate::netlink_tests::make_readable(&mut state, netlink);
        const QUERY: usize = size_of::<NetdPollQueryWire>();
        const RESULT: usize = size_of::<NetdPollResultWire>();
        let mut queries = [0; 4 * QUERY];
        for (query, id) in queries.chunks_exact_mut(QUERY).zip([token, 90, netlink, token]) {
            query[..8].copy_from_slice(&id.to_le_bytes());
            query[8..12].copy_from_slice(&(linux_abi::POLLIN as u32).to_le_bytes());
        }
        let mut results = [0; 4 * RESULT];
        let state_lock = Mutex::new(state);
        let mut state = NetStateGuard::new(state_lock.lock().unwrap());
        crate::poll::evaluate_poll_batch(&mut state, &queries, &mut results);
        assert!(!state.will_publish_local_work(), "TCP and unicast netlink snapshots owe no stack turn");
        let observed = state.observed_readiness_generation(token);
        assert!(observed > readable);
        for (result, (generation, events, status)) in results.chunks_exact(RESULT).zip([
            (observed, 0, 0), (0, 0, libc::EBADF), (observed, linux_abi::POLLIN as u32, 0), (observed, 0, 0),
        ]) {
            assert_eq!(u64::from_le_bytes(result[..8].try_into().unwrap()), generation);
            assert_eq!(u32::from_le_bytes(result[8..12].try_into().unwrap()), events);
            assert_eq!(i32::from_le_bytes(result[12..].try_into().unwrap()), status);
        }
        state.stream_tx.slots[0].header().rx_head.store(2, Ordering::Release);
        state.inet_sockets.mark_dirty(token);
        state.record_readiness_changes();
        assert!(state.socket_readiness_generation(token) > observed);
    }

    fn attempt(state: &mut NetState, handle: SocketHandle, shutdown: bool, fail: u64) -> Result<VecDeque<u8>, i32> {
        let socket = state.inet.as_mut().unwrap().sockets.get_mut::<tcp::Socket>(handle);
        let mut call = |_: u16, _: u64, _: u64, mode: u64, _: u64| {
            if mode == fail { Err(libc::EBUSY) } else { Ok(0) }
        };
        if shutdown {
            state.stream_tx.shutdown_with(7, socket, &mut call).map(|_| VecDeque::new())
        } else {
            state.stream_tx.close_with(7, socket, &mut call)
        }
    }

    #[test]
    fn failed_pause_keeps_ring_owned_and_does_not_close() {
        for shutdown in [false, true] {
            let (mut state, handle) = state_with_ring();
            assert_eq!(attempt(&mut state, handle, shutdown, NET_STREAM_DETACH_PAUSE_TX), Err(libc::EBUSY));
            assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 0);
            // No copied remainder or new shutdown intent exists after failed PAUSE.
            assert!(!state.stream_tx.retry_tx.contains_key(&7));
            assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
            state.drain_stream_tx();
            let socket = state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle);
            assert!(socket.may_send());
            assert_eq!(socket.send_queue(), 4);
            assert!(attempt(&mut state, handle, shutdown, u64::MAX).unwrap().is_empty());
            assert!(!state.stream_tx.attached.contains_key(&7));
            assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
        }
    }

    #[test]
    fn failed_retire_without_prior_shutdown_does_not_close() {
        for shutdown in [false, true] {
            let (mut state, handle) = state_with_ring();
            assert_eq!(attempt(&mut state, handle, shutdown, NET_STREAM_DETACH_RETIRE), Err(libc::EBUSY));
            assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
            state.drain_stream_tx();
            assert!(state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).may_send());
            let result = attempt(&mut state, handle, shutdown, u64::MAX).unwrap();
            if shutdown {
                assert_eq!(state.stream_tx.pending_shutdown[&7].iter().copied().collect::<Vec<_>>(), b"ring");
            } else {
                assert_eq!(result.iter().copied().collect::<Vec<_>>(), b"ring");
            }
        }
    }

    #[test]
    fn failed_retire_preserves_order_and_does_not_commit_shutdown() {
        for shutdown in [false, true] {
            let (mut state, handle) = state_with_ring();
            state.stream_tx.pending_shutdown.insert(7, VecDeque::from(b"old".to_vec()));
            assert_eq!(attempt(&mut state, handle, shutdown, NET_STREAM_DETACH_RETIRE), Err(libc::EBUSY));
            assert_eq!(state.stream_tx.slots[0].header().tx_tail.load(Ordering::Acquire), 4);
            assert_eq!(state.stream_tx.retry_tx[&7].iter().copied().collect::<Vec<_>>(), b"ring");
            state.drain_stream_tx();
            assert!(state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).may_send());
            assert_eq!(state.stream_tx.pending_shutdown[&7].iter().copied().collect::<Vec<_>>(), b"old");
            let result = attempt(&mut state, handle, shutdown, u64::MAX).unwrap();
            assert!(!state.stream_tx.retry_tx.contains_key(&7));
            assert!(!state.stream_tx.attached.contains_key(&7));
            if shutdown {
                assert_eq!(state.stream_tx.pending_shutdown[&7].iter().copied().collect::<Vec<_>>(), b"oldring");
                state.drain_stream_tx();
                assert!(!state.inet.as_ref().unwrap().sockets.get::<tcp::Socket>(handle).may_send());
            } else {
                assert_eq!(result.iter().copied().collect::<Vec<_>>(), b"oldring");
                assert!(!state.stream_tx.pending_shutdown.contains_key(&7));
            }
        }
    }
}
