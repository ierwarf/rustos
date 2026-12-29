//! Per-context lock-free SPSC submit/completion rings inside the `RSDVMGR1`
//! aperture tail.
//!
//! Each attached render context owns one 128 KiB slot (`CTX_RINGS_OFFSET + slot * 128 KiB`)
//! carrying:
//! - a 4 KiB header with cache-line-separated producer/consumer cursors and
//!   the peer's `doorbell_suppressed` hint,
//! - a 256-entry request ring of 128-byte inline records (zero heap-slot
//!   allocation and zero global `STATE.lock()` on the fast path),
//! - a 256-entry completion ring of 128-byte inline records.
//!
//! Ordering protocol (Dekker-style doorbell suppression):
//! - Submit: write record(s) -> `req_producer.store(next, Release)` ->
//!   `fence(SeqCst)` -> if `doorbell_suppressed.load(Acquire) == 0`, ring MMIO
//!   doorbell once for the whole batch.
//! - DVM poll: sets `doorbell_suppressed = 1`, `fence(SeqCst)`, rechecks
//!   `req_producer`; before sleeping sets `doorbell_suppressed = 0`,
//!   `fence(SeqCst)`, rechecks `req_producer`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use driver_domain_protocol::{
    DVM_GPU_RPC_CTX_HDR_CMP_CONSUMER, DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER,
    DVM_GPU_RPC_CTX_HDR_CONTEXT_ID, DVM_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED,
    DVM_GPU_RPC_CTX_HDR_GENERATION, DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER,
    DVM_GPU_RPC_CTX_HDR_REQ_PRODUCER, DVM_GPU_RPC_CTX_HDR_STATE,
    DVM_GPU_RPC_CTX_RING_DEPTH, DVM_GPU_RPC_CTX_RING_CMP_OFFSET,
    DVM_GPU_RPC_CTX_RING_REQ_OFFSET, DVM_GPU_RPC_CTX_RING_STATE_ACTIVE,
    DVM_GPU_RPC_TRANSPORT_RECORD_BYTES, DvmGpuRpcInlineCompletion,
    dvm_gpu_rpc_ctx_entry_offset, encode_ctx_inline_ioctl,
};

use super::GpuRpcError;
use super::custody::{observe_cursor, publish_cursor};
use super::super::dvm_cursor::{outstanding_u64, ring_has_space_u64};

/// Inline `DRM_IOCTL` request item for batched submission on a context ring.
#[derive(Clone, Copy)]
pub struct CtxInlineIoctl<'a> {
    pub cmd: u32,
    pub payload: &'a [u8],
    pub response_capacity: u32,
}

/// Lock-free single-producer / single-consumer endpoint for one attached
/// context ring slot. Callers synchronize concurrent producers (and concurrent
/// consumers) per context with a tiny leaf mutex; nothing here ever acquires
/// the global `dvm_gpu_rpc::STATE` lock.
pub struct CtxRing {
    slot: u32,
    context: u32,
    generation: u64,
    base: *mut u8,
    req_producer: u64,
    cmp_consumer: u64,
    next_ticket: u64,
}

// SAFETY: `base` points to a kernel-lifetime aperture mapping; shared words
// are accessed exclusively through atomics and cursor-guarded record copies.
unsafe impl Send for CtxRing {}

impl CtxRing {
    /// Construct from a verified `OP_CTX_RING_ATTACH` slot base.
    pub(super) unsafe fn from_raw(slot: u32, context: u32, generation: u64, base: *mut u8) -> Self {
        let mut ring = Self {
            slot,
            context,
            generation,
            base,
            req_producer: 0,
            cmp_consumer: 0,
            next_ticket: 1,
        };
        ring.req_producer = observe_cursor(ring.word64(DVM_GPU_RPC_CTX_HDR_REQ_PRODUCER));
        ring.cmp_consumer = observe_cursor(ring.word64(DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER));
        publish_cursor(ring.word64(DVM_GPU_RPC_CTX_HDR_CMP_CONSUMER), ring.cmp_consumer);
        ring
    }

    pub fn slot(&self) -> u32 {
        self.slot
    }

    pub fn context(&self) -> u32 {
        self.context
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    fn word32(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: offsets are 4-aligned inside the 4 KiB context ring header.
        unsafe { &*self.base.add(offset).cast::<AtomicU32>() }
    }

    fn word64(&self, offset: usize) -> &AtomicU64 {
        // SAFETY: offsets are 8-aligned inside the 4 KiB context ring header.
        unsafe { &*self.base.add(offset).cast::<AtomicU64>() }
    }

    fn req_entry(&self, cursor: u64) -> *mut u8 {
        let offset = dvm_gpu_rpc_ctx_entry_offset(DVM_GPU_RPC_CTX_RING_REQ_OFFSET, cursor);
        // SAFETY: offset stays within the 128 KiB context ring slot.
        unsafe { self.base.add(offset as usize) }
    }

    fn cmp_entry(&self, cursor: u64) -> *const u8 {
        let offset = dvm_gpu_rpc_ctx_entry_offset(DVM_GPU_RPC_CTX_RING_CMP_OFFSET, cursor);
        // SAFETY: offset stays within the 128 KiB context ring slot.
        unsafe { self.base.add(offset as usize) }
    }

    /// Lock-free pointer to the permanent `cmp_producer` cursor word so
    /// callers can spin without taking their per-context ring lock.
    pub fn cmp_producer_ptr(&self) -> *const u64 {
        // SAFETY: offset is 8-aligned inside the 4 KiB header.
        unsafe { self.base.add(DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER).cast::<u64>() }
    }

    /// True if the peer still reports this ring active for the attached
    /// `(generation, context)`.
    pub fn is_active(&self) -> bool {
        self.word32(DVM_GPU_RPC_CTX_HDR_STATE).load(Ordering::Acquire)
            == DVM_GPU_RPC_CTX_RING_STATE_ACTIVE
            && self.word64(DVM_GPU_RPC_CTX_HDR_GENERATION).load(Ordering::Acquire)
                == self.generation
            && self.word32(DVM_GPU_RPC_CTX_HDR_CONTEXT_ID).load(Ordering::Acquire)
                == self.context
    }

    /// Available request slots before blocking, rejecting a forged consumer
    /// cursor.
    pub fn free_space(&self) -> Result<usize, GpuRpcError> {
        if !self.is_active() {
            return Err(GpuRpcError::Unavailable);
        }
        let consumer = observe_cursor(self.word64(DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER));
        let depth = u64::from(DVM_GPU_RPC_CTX_RING_DEPTH);
        let used = outstanding_u64(self.req_producer, consumer, depth)
            .ok_or(GpuRpcError::Protocol)?;
        Ok((depth - used) as usize)
    }

    /// Submit one inline `DRM_IOCTL` request on this context's SPSC ring.
    pub fn submit_inline(
        &mut self,
        item: CtxInlineIoctl<'_>,
        ring_doorbell: impl FnOnce(),
    ) -> Result<u64, GpuRpcError> {
        let mut ticket = [0u64; 1];
        let sent = self.submit_inline_batch(&[item], &mut ticket, ring_doorbell)?;
        if sent != 1 {
            return Err(GpuRpcError::NoFenceCredit);
        }
        Ok(ticket[0])
    }

    /// Submit up to `items.len()` inline `DRM_IOCTL` requests in one batch:
    /// writes all admitted records, publishes `req_producer` **once** with
    /// Release ordering, and calls `ring_doorbell` **at most once** (skipped
    /// if the DVM currently advertises `doorbell_suppressed != 0`).
    pub fn submit_inline_batch(
        &mut self,
        items: &[CtxInlineIoctl<'_>],
        tickets_out: &mut [u64],
        ring_doorbell: impl FnOnce(),
    ) -> Result<usize, GpuRpcError> {
        if items.is_empty() {
            return Ok(0);
        }
        if tickets_out.len() < items.len() {
            return Err(GpuRpcError::Invalid);
        }
        let space = self.free_space()?;
        if space == 0 {
            return Ok(0);
        }
        let count = items.len().min(space);
        let consumer = observe_cursor(self.word64(DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER));
        let depth = u64::from(DVM_GPU_RPC_CTX_RING_DEPTH);
        if !ring_has_space_u64(self.req_producer, consumer, depth) {
            return Err(GpuRpcError::Protocol);
        }
        let mut cursor = self.req_producer;
        for (i, item) in items[..count].iter().enumerate() {
            let ticket = self.next_ticket;
            let next_ticket = ticket.checked_add(1).ok_or(GpuRpcError::Protocol)?;
            let record = encode_ctx_inline_ioctl(
                self.context,
                ticket,
                item.cmd,
                item.payload,
                item.response_capacity,
            )
            .ok_or(GpuRpcError::Invalid)?;
            // SAFETY: `cursor` is strictly below `consumer + depth`, so the
            // peer cannot read this slot until `req_producer` advances below.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    record.as_ptr(),
                    self.req_entry(cursor),
                    DVM_GPU_RPC_TRANSPORT_RECORD_BYTES,
                );
            }
            self.next_ticket = next_ticket;
            tickets_out[i] = ticket;
            cursor += 1;
        }
        self.req_producer = cursor;
        // ORDERING: Release publishes every record in the batch before the
        // peer Acquire-loads `req_producer`.
        publish_cursor(self.word64(DVM_GPU_RPC_CTX_HDR_REQ_PRODUCER), cursor);
        if super::super::dvm_doorbell::should_ring_after_publish(
            self.word32(DVM_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED),
        ) {
            ring_doorbell();
        }
        Ok(count)
    }

    /// Drain all currently published completions into `on_completion`.
    /// Returns the number of records consumed.
    pub fn drain_completions(
        &mut self,
        mut on_completion: impl FnMut(DvmGpuRpcInlineCompletion),
    ) -> Result<usize, GpuRpcError> {
        self.drain_completions_while(|completion| {
            on_completion(completion);
            true
        })
    }

    /// Drain published completions until the ring is empty or `on_completion`
    /// returns `false` (leaving the unconsumed record in the ring for a later
    /// drain so a full caller stash never drops a live waiter's reply).
    pub fn drain_completions_while(
        &mut self,
        mut on_completion: impl FnMut(DvmGpuRpcInlineCompletion) -> bool,
    ) -> Result<usize, GpuRpcError> {
        let producer = observe_cursor(self.word64(DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER));
        let depth = u64::from(DVM_GPU_RPC_CTX_RING_DEPTH);
        let pending = outstanding_u64(producer, self.cmp_consumer, depth)
            .ok_or(GpuRpcError::Protocol)?;
        if pending == 0 {
            return Ok(0);
        }
        let mut drained = 0usize;
        while self.cmp_consumer != producer {
            let mut record = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
            // SAFETY: record is published by `producer` (Acquire above).
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.cmp_entry(self.cmp_consumer),
                    record.as_mut_ptr(),
                    DVM_GPU_RPC_TRANSPORT_RECORD_BYTES,
                );
            }
            if let Some(completion) = DvmGpuRpcInlineCompletion::decode(&record)
                && completion.context == self.context
            {
                if !on_completion(completion) {
                    break;
                }
            }
            self.cmp_consumer += 1;
            drained += 1;
        }
        if drained != 0 {
            // ORDERING: publish `cmp_consumer` once for the drained batch so
            // the peer may reuse those completion slots.
            publish_cursor(self.word64(DVM_GPU_RPC_CTX_HDR_CMP_CONSUMER), self.cmp_consumer);
        }
        Ok(drained)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;
    use driver_domain_protocol::{
        DVM_GPU_RPC_CTX_RING_STRIDE, DVM_GPU_RPC_OP_DRM_IOCTL, DVM_GPU_RPC_REC_FLAG_INLINE,
    };
    use std::vec;
    use std::vec::Vec;

    struct MockCtxSlot {
        mem: Vec<u8>,
    }

    impl MockCtxSlot {
        fn new(context: u32, generation: u64) -> (Self, CtxRing) {
            let mut mem = vec![0u8; DVM_GPU_RPC_CTX_RING_STRIDE as usize];
            let base = mem.as_mut_ptr();
            // SAFETY: `mem` is zero-initialized and covers the full 128 KiB slot.
            unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_GENERATION).cast::<AtomicU64>())
                    .store(generation, Ordering::Release);
                (*base.add(DVM_GPU_RPC_CTX_HDR_CONTEXT_ID).cast::<AtomicU32>())
                    .store(context, Ordering::Release);
                (*base.add(DVM_GPU_RPC_CTX_HDR_STATE).cast::<AtomicU32>())
                    .store(DVM_GPU_RPC_CTX_RING_STATE_ACTIVE, Ordering::Release);
            }
            let ring = unsafe { CtxRing::from_raw(0, context, generation, base) };
            (Self { mem }, ring)
        }

        fn peer_set_suppressed(&self, suppressed: u32) {
            unsafe {
                (*self.mem.as_ptr().add(DVM_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED).cast::<AtomicU32>())
                    .store(suppressed, Ordering::Release);
            }
        }

        fn peer_take_all(&self) -> Vec<[u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]> {
            let base = self.mem.as_ptr();
            let producer = unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_REQ_PRODUCER).cast::<AtomicU64>())
                    .load(Ordering::Acquire)
            };
            let mut consumer = unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER).cast::<AtomicU64>())
                    .load(Ordering::Acquire)
            };
            let mut out = Vec::new();
            while consumer != producer {
                let mut rec = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
                let off = dvm_gpu_rpc_ctx_entry_offset(DVM_GPU_RPC_CTX_RING_REQ_OFFSET, consumer)
                    as usize;
                rec.copy_from_slice(&self.mem[off..off + DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]);
                out.push(rec);
                consumer += 1;
            }
            unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER).cast::<AtomicU64>())
                    .store(consumer, Ordering::Release);
            }
            out
        }

        fn peer_push_completion(&mut self, context: u32, ticket: u64, status: i32, payload: &[u8]) {
            let base = self.mem.as_mut_ptr();
            let producer = unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER).cast::<AtomicU64>())
                    .load(Ordering::Acquire)
            };
            let mut rec = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
            rec[0..2].copy_from_slice(&DVM_GPU_RPC_OP_DRM_IOCTL.to_le_bytes());
            rec[2..4].copy_from_slice(&DVM_GPU_RPC_REC_FLAG_INLINE.to_le_bytes());
            rec[4..8].copy_from_slice(&context.to_le_bytes());
            rec[8..16].copy_from_slice(&ticket.to_le_bytes());
            rec[16..20].copy_from_slice(&(status as u32).to_le_bytes());
            rec[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            rec[32..32 + payload.len()].copy_from_slice(payload);
            let off =
                dvm_gpu_rpc_ctx_entry_offset(DVM_GPU_RPC_CTX_RING_CMP_OFFSET, producer) as usize;
            self.mem[off..off + DVM_GPU_RPC_TRANSPORT_RECORD_BYTES].copy_from_slice(&rec);
            unsafe {
                (*base.add(DVM_GPU_RPC_CTX_HDR_CMP_PRODUCER).cast::<AtomicU64>())
                    .store(producer + 1, Ordering::Release);
            }
        }
    }

    #[test]
    fn batch_submit_rings_doorbell_once_and_skips_when_suppressed() {
        let (mut slot, mut ring) = MockCtxSlot::new(7, 3);
        let doorbells = AtomicUsize::new(0);
        let payload = [0x11u8; 16];
        let items = [
            CtxInlineIoctl { cmd: 0xc010_6442, payload: &payload, response_capacity: 16 },
            CtxInlineIoctl { cmd: 0xc010_6442, payload: &payload, response_capacity: 16 },
            CtxInlineIoctl { cmd: 0xc010_6442, payload: &payload, response_capacity: 16 },
        ];
        let mut tickets = [0u64; 3];
        let sent = ring
            .submit_inline_batch(&items, &mut tickets, || {
                doorbells.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();
        assert_eq!(sent, 3);
        assert_eq!(doorbells.load(Ordering::SeqCst), 1);
        assert_eq!(tickets, [1, 2, 3]);
        let reqs = slot.peer_take_all();
        assert_eq!(reqs.len(), 3);
        for (i, rec) in reqs.iter().enumerate() {
            let ticket = u64::from_le_bytes(rec[8..16].try_into().unwrap());
            assert_eq!(ticket, (i + 1) as u64);
            slot.peer_push_completion(7, ticket, 0, &[0xaa; 16]);
        }
        let mut seen = Vec::new();
        let drained = ring.drain_completions(|c| seen.push((c.ticket, c.inline_data[0]))).unwrap();
        assert_eq!(drained, 3);
        assert_eq!(seen, [(1, 0xaa), (2, 0xaa), (3, 0xaa)]);

        // Doorbell suppression skips MMIO write completely.
        slot.peer_set_suppressed(1);
        let t4 = ring
            .submit_inline(items[0], || {
                doorbells.fetch_add(1, Ordering::SeqCst);
            })
            .unwrap();
        assert_eq!(t4, 4);
        assert_eq!(doorbells.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn ring_wraps_past_depth_and_rejects_forged_cursors() {
        let (slot, mut ring) = MockCtxSlot::new(9, 1);
        let item = CtxInlineIoctl { cmd: 0xc008_64bf, payload: &[0u8; 8], response_capacity: 8 };
        for round in 0..300u64 {
            let t = ring.submit_inline(item, || {}).unwrap();
            assert_eq!(t, round + 1);
            let reqs = slot.peer_take_all();
            assert_eq!(reqs.len(), 1);
        }
        // Forged consumer ahead of producer must fail closed.
        unsafe {
            (*slot.mem.as_ptr().add(DVM_GPU_RPC_CTX_HDR_REQ_CONSUMER).cast::<AtomicU64>())
                .store(99999, Ordering::Release);
        }
        assert_eq!(ring.free_space(), Err(GpuRpcError::Protocol));
    }

    #[test]
    fn full_ring_backpressures_without_overwriting() {
        let (_slot, mut ring) = MockCtxSlot::new(5, 2);
        let item = CtxInlineIoctl { cmd: 0xc008_64bf, payload: &[0u8; 8], response_capacity: 8 };
        for _ in 0..DVM_GPU_RPC_CTX_RING_DEPTH {
            assert!(ring.submit_inline(item, || {}).is_ok());
        }
        assert_eq!(ring.free_space().unwrap(), 0);
        let mut t = [0u64; 1];
        assert_eq!(ring.submit_inline_batch(&[item], &mut t, || {}).unwrap(), 0);
    }
}
