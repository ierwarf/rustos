//! Bounded FIFO between a smoltcp transmit token and the DVM transport.
//!
//! Owned by the stack state lock. Only an accepted prefix transfers custody;
//! full/partial TX retains the exact suffix, and lease replacement retires it.

use std::sync::Arc;

use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_BUFFER_BYTES, NET_BROKER_BATCH_FLAG_GSO, NET_BROKER_BATCH_MAX_FRAMES,
    NET_BROKER_BATCH_RECORD_HEADER, NET_BROKER_PACKET_GSO_MAX_BYTES, NET_BROKER_PACKET_MTU,
    NET_BROKER_TX_GSO_FLAG_TCPV4, NET_BROKER_TX_GSO_HEADER_BYTES, NetBrokerTxGsoHeader,
    net_broker_batch_record_len, net_broker_tx_batch_record, net_broker_tx_gso_record_len,
};

pub(crate) enum BatchBuffer {
    Heap(Vec<u8>),
    Mapped {
        ptr: *mut u8,
        cap: usize,
        len: usize,
        _backing: Arc<dyn core::any::Any + Send + Sync>,
    },
}

// SAFETY: `Mapped` points into `netd`'s sealed `MAP_SHARED` arena retained by `_backing`
// and accessed exclusively under the stack state lock.
unsafe impl Send for BatchBuffer {}

impl BatchBuffer {
    pub(crate) fn new_heap(cap: usize, initial_len: usize) -> Self {
        let mut buf = vec![0_u8; cap];
        buf.truncate(initial_len);
        Self::Heap(buf)
    }

    pub(crate) fn new_mapped(
        ptr: *mut u8,
        cap: usize,
        initial_len: usize,
        backing: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        assert!(!ptr.is_null() && initial_len <= cap);
        Self::Mapped {
            ptr,
            cap,
            len: initial_len,
            _backing: backing,
        }
    }

    #[inline]
    pub(crate) fn is_mapped(&self) -> bool {
        matches!(self, Self::Mapped { .. })
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.truncate(0);
    }

    #[inline]
    pub(crate) fn truncate(&mut self, new_len: usize) {
        match self {
            Self::Heap(v) => v.truncate(new_len),
            Self::Mapped { len, .. } => {
                if new_len < *len {
                    *len = new_len;
                }
            }
        }
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        match self {
            Self::Heap(v) => v.capacity(),
            Self::Mapped { cap, .. } => *cap,
        }
    }

    #[inline]
    pub(crate) unsafe fn set_len(&mut self, new_len: usize) {
        match self {
            // SAFETY: caller guarantees `new_len <= capacity()` and initialized bytes.
            Self::Heap(v) => unsafe { v.set_len(new_len) },
            Self::Mapped { cap, len, .. } => {
                debug_assert!(new_len <= *cap);
                *len = new_len;
            }
        }
    }

    #[inline]
    pub(crate) fn copy_within(&mut self, src: core::ops::RangeFrom<usize>, dest: usize) {
        match self {
            Self::Heap(v) => v.copy_within(src, dest),
            Self::Mapped { ptr, len, .. } => {
                assert!(src.start <= *len);
                let count = *len - src.start;
                assert!(dest + count <= *len);
                // SAFETY: `src.start + count == *len` and `dest + count <= *len` within mapping.
                unsafe {
                    core::ptr::copy(ptr.add(src.start), ptr.add(dest), count);
                }
            }
        }
    }

    #[inline]
    pub(crate) fn copy_range_within(&mut self, src: core::ops::Range<usize>, dest: usize) {
        match self {
            Self::Heap(v) => v.copy_within(src, dest),
            Self::Mapped { ptr, len, .. } => {
                assert!(src.start <= src.end && src.end <= *len);
                let count = src.end - src.start;
                assert!(dest + count <= *len);
                // SAFETY: `src.end <= *len` and `dest + count <= *len` within mapping.
                unsafe {
                    core::ptr::copy(ptr.add(src.start), ptr.add(dest), count);
                }
            }
        }
    }
}

impl core::ops::Deref for BatchBuffer {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Heap(v) => v,
            Self::Mapped { ptr, len, .. } => unsafe { core::slice::from_raw_parts(*ptr, *len) },
        }
    }
}

impl core::ops::DerefMut for BatchBuffer {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Heap(v) => v,
            Self::Mapped { ptr, len, .. } => unsafe {
                core::slice::from_raw_parts_mut(*ptr, *len)
            },
        }
    }
}

#[inline(always)]
pub(crate) fn csum_add_bytes(data: &[u8]) -> u64 {
    let mut s0 = 0_u64;
    let mut s1 = 0_u64;
    let mut s2 = 0_u64;
    let mut s3 = 0_u64;
    let mut blocks = data.chunks_exact(16);
    for blk in blocks.by_ref() {
        s0 = s0.wrapping_add(u64::from(u32::from_ne_bytes([blk[0], blk[1], blk[2], blk[3]])));
        s1 = s1.wrapping_add(u64::from(u32::from_ne_bytes([blk[4], blk[5], blk[6], blk[7]])));
        s2 = s2.wrapping_add(u64::from(u32::from_ne_bytes([blk[8], blk[9], blk[10], blk[11]])));
        s3 = s3.wrapping_add(u64::from(u32::from_ne_bytes([blk[12], blk[13], blk[14], blk[15]])));
    }
    let mut sum = s0.wrapping_add(s1).wrapping_add(s2).wrapping_add(s3);
    let mut words = blocks.remainder().chunks_exact(4);
    for w in words.by_ref() {
        sum = sum.wrapping_add(u64::from(u32::from_ne_bytes([w[0], w[1], w[2], w[3]])));
    }
    let mut pairs = words.remainder().chunks_exact(2);
    for p in pairs.by_ref() {
        sum = sum.wrapping_add(u64::from(u16::from_ne_bytes([p[0], p[1]])));
    }
    if let Some(&last) = pairs.remainder().first() {
        sum = sum.wrapping_add(u64::from(u16::from_ne_bytes([last, 0])));
    }
    sum
}

#[inline(always)]
pub(crate) fn csum_finish(acc: u64) -> u16 {
    let mut s = (acc & 0xffff_ffff) + (acc >> 32);
    s = (s & 0xffff) + ((s >> 16) & 0xffff) + (s >> 32);
    s = (s & 0xffff) + (s >> 16);
    s = (s & 0xffff) + (s >> 16);
    (s as u16).to_be()
}

#[inline(always)]
pub(crate) fn ipv4_pseudo_sum(ip_addrs: &[u8], proto: u8, l4_len: u16) -> u64 {
    u64::from(u32::from_ne_bytes([ip_addrs[0], ip_addrs[1], ip_addrs[2], ip_addrs[3]]))
        + u64::from(u32::from_ne_bytes([ip_addrs[4], ip_addrs[5], ip_addrs[6], ip_addrs[7]]))
        + u64::from(u16::from_ne_bytes([0, proto]))
        + u64::from(u16::from_ne_bytes(l4_len.to_be_bytes()))
}

#[inline(always)]
pub(crate) fn ipv4_l4_csum(ip_addrs: &[u8], proto: u8, l4: &[u8]) -> u16 {
    csum_finish(ipv4_pseudo_sum(ip_addrs, proto, l4.len() as u16) + csum_add_bytes(l4))
}

#[derive(Clone, Copy)]
struct ParsedGsoSegment {
    ihl: usize,
    hdr_len: usize,
    csum_start: usize,
    payload_len: usize,
    tcp_seq: u32,
    tcp_flags: u8,
}

fn parse_gso_candidate(frame: &[u8]) -> Option<ParsedGsoSegment> {
    if frame.len() < 54 || frame.len() > NET_BROKER_PACKET_MTU {
        return None;
    }
    if frame[12] != 0x08 || frame[13] != 0x00 {
        return None;
    }
    let ip = &frame[14..];
    if ip[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if ihl < 20 || 14 + ihl + 20 > frame.len() {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len != frame.len() - 14 {
        return None;
    }
    if (u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff) != 0 || ip[9] != 6 {
        return None;
    }
    let csum_start = 14 + ihl;
    let tcp = &frame[csum_start..];
    let tcp_doff = usize::from(tcp[12] >> 4) * 4;
    let hdr_len = csum_start + tcp_doff;
    if tcp_doff < 20 || hdr_len > frame.len() {
        return None;
    }
    let payload_len = frame.len() - hdr_len;
    if payload_len == 0 {
        return None;
    }
    let tcp_flags = tcp[13];
    // Never GSO-coalesce SYN, RST, or URG segments.
    if tcp_flags & (0x02 | 0x04 | 0x20) != 0 {
        return None;
    }
    let tcp_seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    Some(ParsedGsoSegment {
        ihl,
        hdr_len,
        csum_start,
        payload_len,
        tcp_seq,
        tcp_flags,
    })
}

pub(crate) fn is_gso_candidate(frame: &[u8]) -> bool {
    parse_gso_candidate(frame).is_some()
}

fn fill_ipv4_tcp_checksum(frame: &mut [u8]) {
    if frame.len() < 54 {
        return;
    }
    let ip = &mut frame[14..];
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    let tot = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if ihl < 20 || tot < ihl + 20 || tot > ip.len() {
        return;
    }
    ip[10..12].fill(0);
    let hdr_csum = !csum_finish(csum_add_bytes(&ip[..ihl]));
    ip[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
    let mut addrs = [0_u8; 8];
    addrs.copy_from_slice(&ip[12..20]);
    let l4 = &mut ip[ihl..tot];
    l4[16..18].fill(0);
    let sum = !ipv4_l4_csum(&addrs, 6, l4);
    l4[16..18].copy_from_slice(&sum.to_be_bytes());
}

fn can_coalesce(first: &[u8], run: &OpenGsoRun, next: &[u8], seg: &ParsedGsoSegment) -> bool {
    if seg.hdr_len != run.hdr_len
        || seg.ihl != run.ihl
        || seg.csum_start != run.csum_start
        || seg.payload_len == 0
        || seg.payload_len > run.gso_size
        || seg.tcp_seq != run.next_seq
        || run.frame_len + seg.payload_len > NET_BROKER_PACKET_GSO_MAX_BYTES
    {
        return false;
    }
    if first[..14] != next[..14] {
        return false;
    }
    if first[14..16] != next[14..16]
        || first[20..24] != next[20..24]
        || first[26..14 + run.ihl] != next[26..14 + run.ihl]
    {
        return false;
    }
    let t0 = &first[run.csum_start..run.hdr_len];
    let t1 = &next[run.csum_start..run.hdr_len];
    t0[0..4] == t1[0..4]
        && t0[8..13] == t1[8..13]
        && (t0[13] & !0x09) == (t1[13] & !0x09)
        && t0[14..16] == t1[14..16]
        && t0[18..] == t1[18..]
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpenGsoRun {
    record_start: usize,
    frame_start: usize,
    frame_len: usize,
    ihl: usize,
    hdr_len: usize,
    csum_start: usize,
    gso_size: usize,
    next_seq: u32,
    segments: usize,
    tail_flags: u8,
}

pub(crate) struct TxStaging {
    pub(crate) records: BatchBuffer,
    pub(crate) frames: usize,
    pub(crate) generation: u64,
    pub(crate) blocked: bool,
    pub(crate) gso_enabled: bool,
    pub(crate) open_gso: Option<OpenGsoRun>,
}

impl TxStaging {
    pub(crate) fn new(generation: u64) -> Self {
        Self {
            records: BatchBuffer::new_heap(NET_BROKER_BATCH_BUFFER_BYTES, 0),
            frames: 0,
            generation,
            blocked: false,
            gso_enabled: false,
            open_gso: None,
        }
    }

    pub(crate) fn new_mapped(
        generation: u64,
        ptr: *mut u8,
        backing: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        Self {
            records: BatchBuffer::new_mapped(ptr, NET_BROKER_BATCH_BUFFER_BYTES, 0, backing),
            frames: 0,
            generation,
            blocked: false,
            gso_enabled: false,
            open_gso: None,
        }
    }

    fn clear(&mut self) {
        self.records.clear();
        self.frames = 0;
        self.blocked = false;
        self.open_gso = None;
    }

    fn retire_stale(&mut self, generation: u64) {
        if self.generation != generation {
            self.clear();
            self.generation = generation;
        }
    }

    pub(crate) fn seal_open_gso(&mut self) {
        let Some(run) = self.open_gso.take() else {
            return;
        };
        if run.segments <= 1 {
            fill_ipv4_tcp_checksum(&mut self.records[run.frame_start..run.frame_start + run.frame_len]);
            return;
        }
        let gso_hdr = NetBrokerTxGsoHeader {
            gso_size: run.gso_size as u16,
            hdr_len: run.hdr_len as u16,
            csum_start: run.csum_start as u16,
            csum_offset: 16,
            flags: NET_BROKER_TX_GSO_FLAG_TCPV4,
            reserved: 0,
        };
        self.records[run.record_start..run.record_start + NET_BROKER_BATCH_RECORD_HEADER]
            .copy_from_slice(&((run.frame_len as u32) | NET_BROKER_BATCH_FLAG_GSO).to_le_bytes());
        let gso_off = run.record_start + NET_BROKER_BATCH_RECORD_HEADER;
        self.records[gso_off..gso_off + NET_BROKER_TX_GSO_HEADER_BYTES]
            .copy_from_slice(&gso_hdr.encode());
        let frame = &mut self.records[run.frame_start..run.frame_start + run.frame_len];
        let ip_total_len = (run.frame_len - 14) as u16;
        let ip = &mut frame[14..];
        ip[2..4].copy_from_slice(&ip_total_len.to_be_bytes());
        ip[10..12].fill(0);
        let hdr_csum = !csum_finish(csum_add_bytes(&ip[..run.ihl]));
        ip[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        let mut addrs = [0_u8; 8];
        addrs.copy_from_slice(&ip[12..20]);
        let tcp_len = (run.frame_len - run.csum_start) as u16;
        let tcp = &mut frame[run.csum_start..];
        tcp[13] = (tcp[13] & !0x09) | run.tail_flags;
        let pseudo = csum_finish(ipv4_pseudo_sum(&addrs, 6, tcp_len));
        tcp[16..18].copy_from_slice(&pseudo.to_be_bytes());
    }

    /// `Some(0)` means backpressure; `None` is a permanent refusal, which
    /// cannot be resolved by waiting for cursor movement.
    pub(crate) fn flush(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) {
        self.retire_stale(generation);
        self.seal_open_gso();
        if self.frames == 0 { return; }
        match submit(&self.records, self.frames) {
            Some(accepted) if accepted < self.frames => {
                if accepted != 0 {
                    let mut offset = 0;
                    for _ in 0..accepted {
                        let Some((_, next_offset)) = net_broker_tx_batch_record(&self.records, offset) else {
                            // Never leave `blocked = true` after clearing `frames`,
                            // or `flush()` returns early forever and stalls RX/TX.
                            self.clear();
                            return;
                        };
                        offset = next_offset;
                    }
                    self.records.copy_within(offset.., 0);
                    self.records.truncate(self.records.len() - offset);
                    self.frames -= accepted;
                }
                self.blocked = true;
            }
            _ => self.clear(),
        }
    }

    pub(crate) fn offer(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) -> bool {
        self.retire_stale(generation);
        if self.blocked { return false; }
        let slack = net_broker_tx_gso_record_len(NET_BROKER_PACKET_MTU) + 16;
        if self.frames == NET_BROKER_BATCH_MAX_FRAMES
            || self.records.len() + slack > self.records.capacity()
        {
            self.flush(generation, submit);
        }
        !self.blocked
    }

    fn append_normal_record(&mut self, frame: &[u8]) {
        let len = frame.len();
        let start = self.records.len();
        let body = start + NET_BROKER_BATCH_RECORD_HEADER;
        let end = start + net_broker_batch_record_len(len);
        assert!(end <= NET_BROKER_BATCH_BUFFER_BYTES && end <= self.records.capacity());
        // SAFETY: `end <= self.records.capacity()` and bytes in `0..capacity` are initialized.
        unsafe { self.records.set_len(end); }
        self.records[start..body].copy_from_slice(&(len as u32).to_le_bytes());
        self.records[body..body + len].copy_from_slice(frame);
        self.records[body + len..end].fill(0);
        self.frames += 1;
        self.maybe_open_gso(start, body, len);
    }

    fn maybe_open_gso(&mut self, record_start: usize, frame_start: usize, len: usize) {
        if !self.gso_enabled {
            return;
        }
        let Some(seg) = parse_gso_candidate(&self.records[frame_start..frame_start + len]) else {
            return;
        };
        if (seg.tcp_flags & 0x09) == 0 {
            self.open_gso = Some(OpenGsoRun {
                record_start,
                frame_start,
                frame_len: len,
                ihl: seg.ihl,
                hdr_len: seg.hdr_len,
                csum_start: seg.csum_start,
                gso_size: seg.payload_len,
                next_seq: seg.tcp_seq.wrapping_add(seg.payload_len as u32),
                segments: 1,
                tail_flags: 0,
            });
        } else {
            fill_ipv4_tcp_checksum(&mut self.records[frame_start..frame_start + len]);
        }
    }

    /// `build` reflects a loopback frame in-process by returning `false` for
    /// retention. The same reserved staging slot is used for that scratch.
    pub(crate) fn stage<R>(&mut self, len: usize, build: impl FnOnce(&mut [u8]) -> (R, bool)) -> R {
        assert!(!self.blocked && self.frames < NET_BROKER_BATCH_MAX_FRAMES);
        if let Some(mut run) = self.open_gso.take() {
            let mut scratch = [0_u8; NET_BROKER_PACKET_MTU];
            let (result, retain) = build(&mut scratch[..len]);
            if !retain {
                self.open_gso = Some(run);
                return result;
            }
            if let Some(seg) = parse_gso_candidate(&scratch[..len]) {
                let gso_header_end =
                    run.record_start + NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES;
                let new_frame_len = run.frame_len + seg.payload_len;
                let new_end = run.record_start + net_broker_tx_gso_record_len(new_frame_len);
                if self.gso_enabled
                    && new_end <= NET_BROKER_BATCH_BUFFER_BYTES
                    && new_end <= self.records.capacity()
                    && can_coalesce(
                        &self.records[run.frame_start..run.frame_start + run.frame_len],
                        &run,
                        &scratch[..len],
                        &seg,
                    )
                {
                    // SAFETY: `new_end <= self.records.capacity()` checked above and all bytes are initialized.
                    unsafe { self.records.set_len(new_end); }
                    if run.segments == 1 {
                        self.records.copy_range_within(
                            run.frame_start..run.frame_start + run.frame_len,
                            gso_header_end,
                        );
                        run.frame_start = gso_header_end;
                    }
                    let payload_dest = run.frame_start + run.frame_len;
                    self.records[payload_dest..payload_dest + seg.payload_len]
                        .copy_from_slice(&scratch[seg.hdr_len..len]);
                    self.records[payload_dest + seg.payload_len..new_end].fill(0);
                    run.frame_len = new_frame_len;
                    run.segments += 1;
                    run.next_seq = seg.tcp_seq.wrapping_add(seg.payload_len as u32);
                    run.tail_flags |= seg.tcp_flags & 0x09;
                    let close_now = seg.payload_len < run.gso_size
                        || (run.tail_flags & 0x09) != 0
                        || run.frame_len + run.gso_size > NET_BROKER_PACKET_GSO_MAX_BYTES;
                    self.open_gso = Some(run);
                    if close_now {
                        self.seal_open_gso();
                    }
                    return result;
                }
            }
            self.open_gso = Some(run);
            self.seal_open_gso();
            self.append_normal_record(&scratch[..len]);
            return result;
        }
        let start = self.records.len();
        let body = start + NET_BROKER_BATCH_RECORD_HEADER;
        let end = start + net_broker_batch_record_len(len);
        assert!(end <= NET_BROKER_BATCH_BUFFER_BYTES && end <= self.records.capacity());
        // `new()` initialized the whole backing allocation; set length directly so
        // staging does not re-zero the full frame body before `build` writes it,
        // and explicitly clear only the header + 0..3 trailing alignment pad bytes.
        // SAFETY: `end <= self.records.capacity()` and all bytes in `0..capacity`
        // were initialized to 0 in `new()` and never uninitialized since `u8` has no drop.
        unsafe { self.records.set_len(end); }
        self.records[start..body].copy_from_slice(&(len as u32).to_le_bytes());
        self.records[body + len..end].fill(0);
        let (result, retain) = build(&mut self.records[body..body + len]);
        if retain {
            self.frames += 1;
            self.maybe_open_gso(start, body, len);
        } else {
            self.records.truncate(start);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::NetBrokerTxRecord;

    fn tcp_seg(seq: u32, payload: &[u8], flags: u8, ip_id: u16) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut frame = vec![0_u8; 14 + total];
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        let ip = &mut frame[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 2, 15]);
        ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
        let tcp = &mut frame[34..54];
        tcp[0..2].copy_from_slice(&40000_u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80_u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = flags;
        frame[54..].copy_from_slice(payload);
        frame
    }

    #[test]
    fn coalesces_consecutive_tcp_segments_and_computes_gso_checksums() {
        let mut tx = TxStaging::new(1);
        tx.gso_enabled = true;
        let p0 = [0x11_u8; 1460];
        let p1 = [0x22_u8; 1460];
        let p2 = [0x33_u8; 500];
        for (idx, (seq, payload, flags)) in [
            (1000_u32, &p0[..], 0x10_u8),
            (2460, &p1[..], 0x10),
            (3920, &p2[..], 0x18),
        ]
        .into_iter()
        .enumerate()
        {
            let seg = tcp_seg(seq, payload, flags, idx as u16);
            tx.stage(seg.len(), |buf| {
                buf.copy_from_slice(&seg);
                ((), true)
            });
        }
        assert_eq!(tx.frames, 1);
        assert!(tx.open_gso.is_none(), "trailing PSH/short segment seals run");
        let (rec, end) = net_broker_tx_batch_record(&tx.records, 0).unwrap();
        assert_eq!(end, tx.records.len());
        let NetBrokerTxRecord::Gso { header, frame } = rec else {
            panic!("expected GSO record");
        };
        assert_eq!(header.gso_size, 1460);
        assert_eq!(header.hdr_len, 54);
        assert_eq!(header.csum_start, 34);
        assert_eq!(header.csum_offset, 16);
        assert_eq!(header.flags, NET_BROKER_TX_GSO_FLAG_TCPV4);
        let superpkt = &tx.records[frame];
        assert_eq!(superpkt.len(), 54 + 1460 + 1460 + 500);
        assert_eq!(u16::from_be_bytes([superpkt[16], superpkt[17]]) as usize, superpkt.len() - 14);
        assert_eq!(csum_finish(csum_add_bytes(&superpkt[14..34])), 0xffff);
        assert_eq!(superpkt[34 + 13], 0x18);
        let expected_pseudo = csum_finish(ipv4_pseudo_sum(
            &superpkt[26..34],
            6,
            (superpkt.len() - 34) as u16,
        ));
        assert_eq!(&superpkt[34 + 16..34 + 18], &expected_pseudo.to_be_bytes());
        assert_eq!(&superpkt[54..54 + 1460], &p0);
        assert_eq!(&superpkt[54 + 1460..54 + 2920], &p1);
        assert_eq!(&superpkt[54 + 2920..], &p2);
    }

    #[test]
    fn loopback_rejection_never_coalesces_or_breaks_open_gso_run() {
        let mut tx = TxStaging::new(1);
        tx.gso_enabled = true;
        let s0 = tcp_seg(100, &[0xaa; 1460], 0x10, 1);
        let loop_seg = tcp_seg(100 + 1460, &[0xbb; 1460], 0x10, 2);
        let s1 = tcp_seg(100 + 1460, &[0xcc; 1460], 0x10, 3);
        tx.stage(s0.len(), |buf| {
            buf.copy_from_slice(&s0);
            ((), true)
        });
        tx.stage(loop_seg.len(), |buf| {
            buf.copy_from_slice(&loop_seg);
            ((), false)
        });
        tx.stage(s1.len(), |buf| {
            buf.copy_from_slice(&s1);
            ((), true)
        });
        let mut seen = Vec::new();
        tx.flush(1, |records, frames| {
            assert_eq!(frames, 1);
            let (rec, end) = net_broker_tx_batch_record(records, 0).unwrap();
            assert_eq!(end, records.len());
            if let NetBrokerTxRecord::Gso { frame, .. } = rec {
                seen.extend_from_slice(&records[frame]);
            }
            Some(1)
        });
        assert_eq!(seen.len(), 54 + 2 * 1460);
        assert_eq!(&seen[54..54 + 1460], &[0xaa; 1460]);
        assert_eq!(&seen[54 + 1460..], &[0xcc; 1460]);
    }

    #[test]
    fn single_segment_gso_falls_back_to_normal_record_with_full_checksum_and_retires_on_gen() {
        let mut tx = TxStaging::new(1);
        tx.gso_enabled = true;
        let s0 = tcp_seg(100, &[0x44; 1460], 0x10, 1);
        tx.stage(s0.len(), |buf| {
            buf.copy_from_slice(&s0);
            ((), true)
        });
        tx.flush(1, |records, frames| {
            assert_eq!(frames, 1);
            let (rec, end) = net_broker_tx_batch_record(records, 0).unwrap();
            assert_eq!(end, records.len());
            let NetBrokerTxRecord::Frame(range) = rec else {
                panic!("single segment must stay normal record");
            };
            let pkt = &records[range];
            assert_eq!(csum_finish(csum_add_bytes(&pkt[14..34])), 0xffff);
            assert_eq!(ipv4_l4_csum(&pkt[26..34], 6, &pkt[34..]), 0xffff);
            Some(0)
        });
        assert!(tx.blocked);
        assert!(tx.open_gso.is_none());
        tx.retire_stale(2);
        assert!(!tx.blocked && tx.frames == 0 && tx.records.is_empty());
    }
}
