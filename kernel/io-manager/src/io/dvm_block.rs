//! Fixed-aperture DVM block ring, ticket, durability, and revoke substrate.
//!
//! - **Owner:** `kernel-io-manager` owns shared-ring mechanics; `storaged` owns
//!   storage policy and the Linux DVM owns device drivers.
//! - **Boundary:** Shared headers, cursors, completions, geometry, epoch
//!   signatures, and device status are untrusted.
//! - **Lifecycle:** Install signed zero-cursor epoch, reserve slot/ticket,
//!   publish request, accept exact completion, finish/reclaim, revoke, and
//!   rebind only a newer signed epoch.
//! - **Concurrency:** Slot ownership and producer/consumer publication use
//!   explicit ordering; IRQ work only records progress.
//! - **Failure:** Timeout/cancel retains the slot until exact completion or
//!   revoke; stale/malformed/short completion revokes instead of reusing data.
//! - **Forbidden:** No raw AHCI/NVMe driver, ring0 retry/cache policy,
//!   unsigned restart, premature slot reuse, or false flush success.
//! - **Evidence:** `dvm-block-ingress`, `dvm-block-startup`,
//!   `dvm-volume-io`, and `durable-block-mutation`.
// RING3-MIGRATION-REFERENCE START: storage-DVM block transport substrate.
// Ring0 owns only the fixed address-free queue, immutable transfer-slot
// geometry, and launch-generation revocation. Controller policy, filesystem
// policy, retry, timeout, and recovery remain in storaged/hostd.
use alloc::boxed::Box;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use driver_domain_protocol::{
    DVM_BLOCK_APERTURE_BYTES, DVM_BLOCK_COMPLETION_RING_OFFSET, DVM_BLOCK_DATA_OFFSET,
    DVM_BLOCK_FLAG_DVM_READY, DVM_BLOCK_FLAG_RUSTOS_READY, DVM_BLOCK_HEADER_BYTES,
    DVM_BLOCK_HEADER_RECORD_BYTES, DVM_BLOCK_KNOWN_FLAGS, DVM_BLOCK_MAGIC, DVM_BLOCK_QUEUE_DEPTH,
    DVM_BLOCK_RECORD_BYTES, DVM_BLOCK_REQUEST_FLAG_FUA, DVM_BLOCK_REQUEST_RING_OFFSET,
    DVM_BLOCK_VERSION, DvmBlockCompletion, DvmBlockCompletionStatus, DvmBlockHeader,
    DvmBlockOperation, DvmBlockRequest,
};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::sync::KernelWaitLock;

#[path = "dvm_block/revoke.rs"]
mod revoke;
use super::ivshmem_interrupt::{SingleVectorInstall, arm_single_ring_interrupt};
use revoke::DvmBlockRevokeReason;

const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_DEVICE_ID: u16 = 0x1110;
const IVSHMEM_REGISTERS_BAR: usize = 0;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
const IVSHMEM_DOORBELL_OFFSET: usize = 12;
const BLOCK_DVM_PEER_ID: u16 = 1;
const BLOCK_DVM_REQUEST_VECTOR_INDEX: u16 = 0;
const WAITER_CHUNK_LEN: usize = 64;
const MAX_WAITER_CHUNKS: usize = 4096;
type WaiterChunk = [AtomicU64; WAITER_CHUNK_LEN];
const REGION_BYTES_OFFSET: usize = 16;
const QUEUE_DEPTH_OFFSET: usize = 24;
const DATA_SLOT_BYTES_OFFSET: usize = 28;
const FEATURES_OFFSET: usize = 32;
const GENERATION_OFFSET: usize = 40;
const CAPACITY_SECTORS_OFFSET: usize = 48;
const LOGICAL_BLOCK_SIZE_OFFSET: usize = 56;
const PHYSICAL_BLOCK_SIZE_OFFSET: usize = 60;
const FLAGS_OFFSET: usize = 64;
const RESERVED_OFFSET: usize = 68;
const REQUEST_PRODUCER_OFFSET: usize = 72;
const REQUEST_CONSUMER_OFFSET: usize = 80;
const COMPLETION_PRODUCER_OFFSET: usize = 88;
const COMPLETION_CONSUMER_OFFSET: usize = 96;
const EPOCH_SIGNATURE_OFFSET: usize = 104;
const QUEUE_DEPTH: usize = DVM_BLOCK_QUEUE_DEPTH as usize;

static INSTALLED: AtomicBool = AtomicBool::new(false);
// PCI transport topology is fixed before user services start. Once another
// ivshmem function proves enumeration is complete but none has the exact block
// aperture shape, repeated storaged probes must not rescan every PCI function
// or flood debugcon. A correctly shaped but not-yet-ready block aperture is
// deliberately not cached here and remains retryable.
static TOPOLOGY_ABSENT: AtomicBool = AtomicBool::new(false);
static IRQ_PENDING: AtomicBool = AtomicBool::new(false);
static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static IRQ_VECTOR: AtomicU8 = AtomicU8::new(0);
static FIRST_COMPLETION_REPORTED: AtomicBool = AtomicBool::new(false);
struct WaiterTable {
    chunks: [AtomicPtr<WaiterChunk>; MAX_WAITER_CHUNKS],
    chunk_count: AtomicUsize,
}

impl WaiterTable {
    const fn new() -> Self {
        Self {
            chunks: [const { AtomicPtr::new(ptr::null_mut()) }; MAX_WAITER_CHUNKS],
            chunk_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn chunk_count(&self) -> usize {
        // ORDERING: Acquire pairs with AcqRel CAS chunk publication in `arm_waiter_with`.
        self.chunk_count.load(Ordering::Acquire).min(MAX_WAITER_CHUNKS)
    }

    #[inline]
    fn chunk(&self, idx: usize) -> Option<&WaiterChunk> {
        // ORDERING: Acquire pairs with AcqRel chunk pointer publication in `arm_waiter_with`.
        let ptr = self.chunks.get(idx)?.load(Ordering::Acquire);
        if ptr.is_null() {
            return None;
        }
        // SAFETY: chunks remain live for at least the lifetime of `&self`.
        Some(unsafe { &*ptr })
    }

    fn arm(&self, task_id: u64, is_alive: impl Fn(u64) -> bool) -> bool {
        if task_id == 0 {
            return false;
        }
        loop {
            let chunks = self.chunk_count();
            for idx in 0..chunks {
                let Some(chunk) = self.chunk(idx) else {
                    continue;
                };
                for slot in chunk.iter() {
                    // ORDERING: Acquire/AcqRel on waiter slots. A slot holds only a task id;
                    // arm's CAS precedes the caller's recheck of the ring, and
                    // block_ring_interrupt stores IRQ_PENDING (Release) before swapping slots.
                    let existing = slot.load(Ordering::Acquire);
                    if existing == task_id {
                        return true;
                    }
                    if existing != 0 && !is_alive(existing) {
                        // ORDERING: AcqRel CAS frees a slot whose task died.
                        let _ = slot.compare_exchange(
                            existing,
                            0,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                    }
                }
            }
            for idx in 0..chunks {
                let Some(chunk) = self.chunk(idx) else {
                    continue;
                };
                for slot in chunk.iter() {
                    // ORDERING: AcqRel CAS claims a free waiter slot before ring recheck.
                    if slot
                        .compare_exchange(0, task_id, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        return true;
                    }
                }
            }
            if chunks >= MAX_WAITER_CHUNKS {
                return false;
            }
            let fresh: Box<WaiterChunk> =
                Box::new([const { AtomicU64::new(0) }; WAITER_CHUNK_LEN]);
            // ORDERING: Relaxed initialization inside uniquely owned chunk before publication.
            fresh[0].store(task_id, Ordering::Relaxed);
            let raw = Box::into_raw(fresh);
            // ORDERING: AcqRel publishes initialized chunk pointer; Acquire reads concurrent winner.
            if self.chunks[chunks]
                .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // ORDERING: AcqRel raises published chunk bound so scanners/wakers see this chunk.
                self.chunk_count.fetch_max(chunks + 1, Ordering::AcqRel);
                return true;
            }
            // SAFETY: lost chunk-publication race before publishing `raw`; reclaim unique allocation.
            drop(unsafe { Box::from_raw(raw) });
        }
    }

    fn disarm(&self, task_id: u64) -> bool {
        let mut removed = false;
        for idx in 0..self.chunk_count() {
            let Some(chunk) = self.chunk(idx) else {
                continue;
            };
            for slot in chunk.iter() {
                removed |= slot
                    // ORDERING: AcqRel CAS removes this task's registration.
                    .compare_exchange(task_id, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok();
            }
        }
        removed
    }

    fn wake_all(&self) -> bool {
        let mut woke = false;
        for idx in 0..self.chunk_count() {
            let Some(chunk) = self.chunk(idx) else {
                continue;
            };
            for slot in chunk.iter() {
                // ORDERING: AcqRel swap takes each waiter registration once.
                let task_id = slot.swap(0, Ordering::AcqRel);
                if task_id != 0 {
                    woke |= crate::multitask::wake_task(task_id);
                }
            }
        }
        woke
    }
}

#[cfg(test)]
impl Drop for WaiterTable {
    fn drop(&mut self) {
        let count = (*self.chunk_count.get_mut()).min(MAX_WAITER_CHUNKS);
        for idx in 0..count {
            let ptr = *self.chunks[idx].get_mut();
            if !ptr.is_null() {
                // SAFETY: `&mut self` owns all chunks allocated into this local table.
                drop(unsafe { Box::from_raw(ptr) });
            }
        }
    }
}

static STATE: KernelWaitLock<
    Option<DvmBlockState>,
    { nucleus_core::util::lockdep::LockClass::DvmBlockWait as u8 },
> = KernelWaitLock::new(None);
static WAITERS: WaiterTable = WaiterTable::new();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DvmBlockTicket {
    pub(crate) generation: u64,
    pub(crate) request_id: u64,
    pub(crate) data_slot: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DvmBlockInfo {
    pub(crate) generation: u64,
    pub(crate) capacity_sectors: u64,
    pub(crate) logical_block_size: u32,
    pub(crate) physical_block_size: u32,
    pub(crate) features: u64,
    pub(crate) read_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DvmBlockPoll {
    Pending,
    Completed(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DvmBlockError {
    Unavailable,
    Busy,
    Invalid,
    Protocol,
    Revoked,
    DeviceFault,
    Unsupported,
    Cancelled,
}

#[derive(Clone, Copy)]
struct PendingRequest {
    request: DvmBlockRequest,
    completion: Option<DvmBlockCompletion>,
    cancelled: bool,
    inject_device_fault: bool,
}

struct DvmBlockState {
    base: *mut u8,
    doorbell: *mut u8,
    geometry: DvmBlockHeader,
    request_producer: u64,
    completion_consumer: u64,
    next_request_id: u64,
    next_operation_id: u64,
    pending: [Option<PendingRequest>; QUEUE_DEPTH],
    revoked: bool,
    ready_observed: bool,
}

// SAFETY: STATE serializes the kernel-lifetime mapping, so moving it cannot create an alias.
unsafe impl Send for DvmBlockState {}

impl DvmBlockState {
    fn new(base: *mut u8, doorbell: *mut u8, header: DvmBlockHeader) -> Self {
        Self {
            base,
            doorbell,
            geometry: header,
            request_producer: header.request_producer,
            completion_consumer: header.completion_consumer,
            next_request_id: 1,
            next_operation_id: 1,
            pending: [None; QUEUE_DEPTH],
            revoked: false,
            ready_observed: header.flags & DVM_BLOCK_FLAG_DVM_READY != 0,
        }
    }

    fn current_header(&mut self) -> Result<DvmBlockHeader, DvmBlockError> {
        let flags = self.check_live_flags()?;
        Ok(DvmBlockHeader { flags, ..self.geometry })
    }

    fn check_live_flags(&mut self) -> Result<u32, DvmBlockError> {
        if self.revoked {
            return Err(DvmBlockError::Revoked);
        }
        // ORDERING: Acquire loads of the shared header words, which the DVM writes. FLAGS carries DVM_READY, which the DVM
        // publishes with release semantics (wire contract) after finishing its setup, so observing it also observes that setup. The immutable words
        // are re-checked against the signed geometry on every admission.
        let flags = load_u32(self.base, FLAGS_OFFSET, Ordering::Acquire);
        let expected_fixed_flags = self.geometry.flags & !DVM_BLOCK_FLAG_DVM_READY;
        // ORDERING: Acquire load of the immutable magic word; same pairing as the flags load above.
        let immutable_header_matches = load_u64(self.base, 0, Ordering::Acquire)
            == u64::from_le_bytes(DVM_BLOCK_MAGIC)
            // ORDERING: Acquire loads of immutable header words, same pairing as the flags load above; any change revokes.
            && load_u32(self.base, 8, Ordering::Acquire) == DVM_BLOCK_VERSION
            && load_u32(self.base, 12, Ordering::Acquire) == DVM_BLOCK_HEADER_BYTES
            && load_u64(self.base, REGION_BYTES_OFFSET, Ordering::Acquire)
                == self.geometry.region_bytes
            // ORDERING: Acquire loads of immutable geometry words (queue depth, data slot size), same pairing.
            && load_u32(self.base, QUEUE_DEPTH_OFFSET, Ordering::Acquire)
                == self.geometry.queue_depth
            && load_u32(self.base, DATA_SLOT_BYTES_OFFSET, Ordering::Acquire)
                == self.geometry.data_slot_bytes
            // ORDERING: Acquire loads of immutable features, generation and capacity words, same pairing.
            && load_u64(self.base, FEATURES_OFFSET, Ordering::Acquire) == self.geometry.features
            && load_u64(self.base, GENERATION_OFFSET, Ordering::Acquire)
                == self.geometry.generation
            && load_u64(self.base, CAPACITY_SECTORS_OFFSET, Ordering::Acquire)
                == self.geometry.capacity_sectors
            // ORDERING: Acquire loads of immutable block-size words, same pairing.
            && load_u32(self.base, LOGICAL_BLOCK_SIZE_OFFSET, Ordering::Acquire)
                == self.geometry.logical_block_size
            && load_u32(self.base, PHYSICAL_BLOCK_SIZE_OFFSET, Ordering::Acquire)
                == self.geometry.physical_block_size
            // ORDERING: Acquire load of the reserved word, which must stay zero.
            && load_u32(self.base, RESERVED_OFFSET, Ordering::Acquire) == 0;
        if !immutable_header_matches {
            self.revoke(DvmBlockRevokeReason::HeaderImmutableMismatch);
            return Err(DvmBlockError::Revoked);
        }
        if !epoch_signature_matches(self.base, &self.geometry.epoch_signature) {
            self.revoke(DvmBlockRevokeReason::EpochSignatureMismatch);
            return Err(DvmBlockError::Revoked);
        }
        if flags & !DVM_BLOCK_KNOWN_FLAGS != 0 {
            self.revoke(DvmBlockRevokeReason::UnknownFlags);
            return Err(DvmBlockError::Revoked);
        }
        if flags & DVM_BLOCK_FLAG_RUSTOS_READY == 0 {
            self.revoke(DvmBlockRevokeReason::RustosReadyLost);
            return Err(DvmBlockError::Revoked);
        }
        if flags & !DVM_BLOCK_FLAG_DVM_READY != expected_fixed_flags {
            self.revoke(DvmBlockRevokeReason::StaticFlagsChanged);
            return Err(DvmBlockError::Revoked);
        }
        if flags & DVM_BLOCK_FLAG_DVM_READY == 0 {
            if self.ready_observed {
                self.revoke(DvmBlockRevokeReason::DvmReadyWithdrawn);
                return Err(DvmBlockError::Revoked);
            }
            return Err(DvmBlockError::Busy);
        }
        if !self.ready_observed {
            report_peer_ready_observation(self.geometry.generation);
        }
        self.ready_observed = true;
        Ok(flags)
    }

    fn submit(
        &mut self,
        expected_generation: u64,
        operation: DvmBlockOperation,
        sector: u64,
        data: &[u8],
        data_len: u32,
        fua: bool,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        self.submit_with_fault_decision(expected_generation, operation, sector, data, data_len, fua, |operation| {
            nucleus_core::util::fault_injection::should_fail(fault_point_for_operation(operation))
        })
    }

    fn submit_with_fault_decision(
        &mut self,
        expected_generation: u64,
        operation: DvmBlockOperation,
        sector: u64,
        data: &[u8],
        data_len: u32,
        fua: bool,
        inject_fault: impl FnOnce(DvmBlockOperation) -> bool,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        let header = self.current_header()?;
        // STATE keeps signed rebind and this admission mutually exclusive.
        // Refuse stale/zero epochs before touching IDs, slots, data or doorbells.
        if expected_generation == 0 || expected_generation != header.generation {
            return Err(DvmBlockError::Revoked);
        }
        let inject_device_fault = inject_fault(operation);
        // ORDERING: Acquire pairs with the DVM's Release store of the request consumer cursor, issued after it finished
        // reading that ring record and data slot, so the slot may be overwritten once the cursor passed it.
        let consumer = load_u64(self.base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire);
        if self.request_producer < consumer
            || self.request_producer.saturating_sub(consumer) >= u64::from(DVM_BLOCK_QUEUE_DEPTH)
        {
            return Err(DvmBlockError::Busy);
        }
        let slot = (self.request_producer % u64::from(DVM_BLOCK_QUEUE_DEPTH)) as usize;
        if self.pending[slot].is_some() {
            return Err(DvmBlockError::Busy);
        }
        let request_id = self.next_request_id;
        let next_request_id = self
            .next_request_id
            .checked_add(1)
            .ok_or(DvmBlockError::Revoked)?;
        let (operation_id, next_operation_id) = if matches!(operation, DvmBlockOperation::Read) {
            (0, self.next_operation_id)
        } else {
            let operation_id = self.next_operation_id;
            (
                operation_id,
                self.next_operation_id
                    .checked_add(1)
                    .ok_or(DvmBlockError::Revoked)?,
            )
        };
        let request = DvmBlockRequest {
            generation: header.generation,
            request_id,
            operation_id,
            operation,
            flags: if fua { DVM_BLOCK_REQUEST_FLAG_FUA } else { 0 },
            data_slot: slot as u32,
            sector,
            data_len,
        };
        if !request.is_valid_for(header)
            || (matches!(operation, DvmBlockOperation::Write) && data.len() != data_len as usize)
            || (!matches!(operation, DvmBlockOperation::Write) && !data.is_empty())
        {
            return Err(DvmBlockError::Invalid);
        }

        // Read/mutation failure injection models admission failure and must not
        // consume an ID, slot, cursor, ring record, data slot, or doorbell.
        // Flush is the one deliberate exception: its negative KVM gate proves
        // a real generation-bound completion before reporting durability loss.
        if inject_device_fault && !matches!(operation, DvmBlockOperation::Flush) {
            return Err(DvmBlockError::DeviceFault);
        }
        let data_destination = if data.is_empty() {
            None
        } else {
            Some(data_slot(self, slot).ok_or(DvmBlockError::Protocol)?)
        };
        let request_destination =
            request_record(self, self.request_producer).ok_or(DvmBlockError::Protocol)?;

        self.next_request_id = next_request_id;
        self.next_operation_id = next_operation_id;
        if let Some(destination) = data_destination {
            // SAFETY: `destination` came from data_slot(), which bounds the slot (data_slot_bytes) inside the 8 MiB aperture, and
            // request.is_valid_for(header) bounded data_len by it. STATE is held, the slot is free (pending[slot] was None and the
            // ring has room), and the DVM only reads it after the producer cursor is published; `data` is a distinct kernel slice.
            unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), destination, data.len()) };
        }
        self.pending[slot] = Some(PendingRequest {
            request,
            completion: None,
            cancelled: false,
            inject_device_fault,
        });
        let record = request.encode();
        write_record(request_destination, &record);
        self.request_producer += 1;
        store_u64(
            self.base,
            REQUEST_PRODUCER_OFFSET,
            self.request_producer,
            // ORDERING: Release publishes the data slot bytes and request record written above to the DVM's Acquire load of
            // the request producer cursor; the single producer (this STATE holder) writes it.
            Ordering::Release,
        );
        self.signal_request();
        Ok(DvmBlockTicket {
            generation: header.generation,
            request_id,
            data_slot: slot as u32,
        })
    }

    fn signal_request(&self) {
        debug_assert!(!self.doorbell.is_null());
        // ORDERING: SeqCst fence orders the producer-cursor store ahead of the doorbell MMIO write that wakes the DVM.
        core::sync::atomic::fence(Ordering::SeqCst);
        let value =
            ivshmem_doorbell_value(BLOCK_DVM_PEER_ID, BLOCK_DVM_REQUEST_VECTOR_INDEX).to_le();
        // SAFETY: `doorbell` is the uncached BAR0 register mapping admitted at install (registers.size covers the 4-byte
        // write at IVSHMEM_DOORBELL_OFFSET), kept for the kernel lifetime and aligned by the page-aligned mapping; volatile MMIO.
        unsafe {
            self.doorbell
                .add(IVSHMEM_DOORBELL_OFFSET)
                .cast::<u32>()
                .write_volatile(value);
        }
    }

    fn drain_completions(&mut self) -> Result<(), DvmBlockError> {
        // ORDERING: AcqRel swap consumes the interrupt hint before the completion cursor is read, so an edge arriving after
        // the swap leaves the hint set for the next drain; Release partner is block_ring_interrupt.
        let irq_was_pending = IRQ_PENDING.swap(false, Ordering::AcqRel);
        let _ = self.current_header()?;
        // ORDERING: Acquire pairs with the DVM's Release store of the completion producer cursor, issued after it wrote the
        // completion record and any read data into its data slot.
        let producer = load_u64(self.base, COMPLETION_PRODUCER_OFFSET, Ordering::Acquire);
        if producer < self.completion_consumer
            || producer.saturating_sub(self.completion_consumer) > u64::from(DVM_BLOCK_QUEUE_DEPTH)
        {
            self.revoke(DvmBlockRevokeReason::CursorInvalid);
            return Err(DvmBlockError::Protocol);
        }
        if producer > self.completion_consumer
            && FIRST_COMPLETION_REPORTED
                // ORDERING: once-only diagnostic latch. No data is published through it; AcqRel is stronger than needed.
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            report_first_completion_observation(
                self.geometry.generation,
                producer,
                self.completion_consumer,
                irq_was_pending,
            );
        }
        while self.completion_consumer < producer {
            let source =
                completion_record(self, self.completion_consumer).ok_or(DvmBlockError::Protocol)?;
            let record = read_record(source);
            let Some(completion) = DvmBlockCompletion::decode(&record) else {
                self.revoke(DvmBlockRevokeReason::Decode);
                return Err(DvmBlockError::Protocol);
            };
            let Some(pending) = self.pending.get_mut(completion.data_slot as usize) else {
                self.revoke(DvmBlockRevokeReason::SlotInvalid);
                return Err(DvmBlockError::Protocol);
            };
            let Some(pending) = pending.as_mut() else {
                self.revoke(DvmBlockRevokeReason::NoPending);
                return Err(DvmBlockError::Protocol);
            };
            if pending.completion.is_some() {
                self.revoke(DvmBlockRevokeReason::Duplicate);
                return Err(DvmBlockError::Protocol);
            }
            if !completion.is_valid_for(self.geometry, pending.request) {
                self.revoke(DvmBlockRevokeReason::Mismatch);
                return Err(DvmBlockError::Protocol);
            }
            let completion = if pending.inject_device_fault {
                report_injected_fault(pending.request.operation, self.geometry.generation);
                DvmBlockCompletion {
                    status: DvmBlockCompletionStatus::IoError,
                    ..completion
                }
            } else {
                completion
            };
            pending.completion = Some(completion);
            let cancelled = pending.cancelled;
            self.completion_consumer += 1;
            store_u64(
                self.base,
                COMPLETION_CONSUMER_OFFSET,
                self.completion_consumer,
                // ORDERING: Release publishes that the completion record was consumed, so the DVM may reuse the ring slot; the data
                // slot is not freed by this cursor (it stays reserved by `pending` until finish).
                Ordering::Release,
            );
            if cancelled {
                self.pending[completion.data_slot as usize] = None;
            }
        }
        Ok(())
    }

    /// Report a wait event only after the peer becomes ready, a completion is
    /// visible, or the transport has entered a terminal fault.  The initial
    /// `DVM_READY=0` state is an ordinary asynchronous startup phase: treating
    /// it as a fault makes the broker's check-arm-recheck loop spin and lets
    /// early VFS callers exhaust their bounded launch retries before the
    /// storage DVM can publish readiness.
    fn completion_or_fault_pending(&mut self) -> bool {
        if self.revoked {
            return true;
        }
        let readiness_was_observed = self.ready_observed;
        match self.current_header() {
            Ok(_) if !readiness_was_observed => true,
            Ok(_) => {
                // ORDERING: Acquire pairs with the DVM's Release store of the completion producer cursor.
                let producer = load_u64(self.base, COMPLETION_PRODUCER_OFFSET, Ordering::Acquire);
                // A prior poll of a different ticket can drain completions from the
                // shared ring into `self.pending[slot].completion`, advancing
                // `completion_consumer == producer`. Any uncollected non-cancelled
                // completion still queued in `self.pending` must keep `DVM_WAIT`
                // immediately ready so callers never sleep for a full wait slice.
                producer != self.completion_consumer
                    || self.pending.iter().any(|entry| {
                        matches!(entry, Some(pending) if !pending.cancelled && pending.completion.is_some())
                    })
            }
            Err(DvmBlockError::Busy) => false,
            Err(_) => true,
        }
    }

    // Observe without consuming the collect right, including completions drained
    // by a different waiter. All three ticket fields protect against slot reuse.
    fn ticket_pending(&mut self, ticket: DvmBlockTicket) -> Result<bool, DvmBlockError> {
        if ticket.generation != self.geometry.generation || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let pending = self.pending[ticket.data_slot as usize].ok_or(DvmBlockError::Revoked)?;
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        Ok(pending.completion.is_none())
    }

    fn poll_ready(
        &mut self,
        ticket: DvmBlockTicket,
        expected_len: usize,
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        let Some(completion) = pending.completion else {
            return Ok(DvmBlockPoll::Pending);
        };
        match completion.status {
            DvmBlockCompletionStatus::IoError => Err(DvmBlockError::DeviceFault),
            DvmBlockCompletionStatus::Unsupported => Err(DvmBlockError::Unsupported),
            DvmBlockCompletionStatus::Success => {
                if matches!(pending.request.operation, DvmBlockOperation::Read) {
                    let len = pending.request.data_len as usize;
                    if expected_len != len {
                        return Err(DvmBlockError::Invalid);
                    }
                    Ok(DvmBlockPoll::Completed(len))
                } else if expected_len == 0 {
                    Ok(DvmBlockPoll::Completed(0))
                } else {
                    Err(DvmBlockError::Invalid)
                }
            }
        }
    }

    fn poll(
        &mut self,
        ticket: DvmBlockTicket,
        out: &mut [u8],
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        let Some(completion) = pending.completion else {
            return Ok(DvmBlockPoll::Pending);
        };
        match completion.status {
            DvmBlockCompletionStatus::IoError => Err(DvmBlockError::DeviceFault),
            DvmBlockCompletionStatus::Unsupported => Err(DvmBlockError::Unsupported),
            DvmBlockCompletionStatus::Success => {
                if matches!(pending.request.operation, DvmBlockOperation::Read) {
                    let len = pending.request.data_len as usize;
                    if out.len() != len {
                        return Err(DvmBlockError::Invalid);
                    }
                    let source = data_slot(self, slot).ok_or(DvmBlockError::Protocol)?;
                    // SAFETY: `source` came from data_slot() (bounded inside the aperture), len == request.data_len <= data_slot_bytes and
                    // out.len() == len was checked. The completion for this ticket was accepted after an Acquire of the producer cursor, so the
                    // DVM finished writing the slot, and `pending[slot]` keeps it reserved until finish; `out` is a distinct kernel buffer.
                    unsafe { core::ptr::copy_nonoverlapping(source, out.as_mut_ptr(), len) };
                    Ok(DvmBlockPoll::Completed(len))
                } else if out.is_empty() {
                    Ok(DvmBlockPoll::Completed(0))
                } else {
                    Err(DvmBlockError::Invalid)
                }
            }
        }
    }

    fn finish(&mut self, ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id || pending.completion.is_none() {
            return Err(DvmBlockError::Invalid);
        }
        self.pending[slot] = None;
        Ok(())
    }

    fn cancel(&mut self, ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot].as_mut() else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        pending.cancelled = true;
        if pending.completion.is_some() {
            self.pending[slot] = None;
        }
        Ok(())
    }
}

fn fault_point_for_operation(operation: DvmBlockOperation) -> &'static str {
    match operation {
        DvmBlockOperation::Read => "block.read",
        DvmBlockOperation::Flush => "block.flush",
        DvmBlockOperation::Write | DvmBlockOperation::Discard | DvmBlockOperation::WriteZeroes => {
            "block.write"
        }
    }
}

#[cfg(not(test))]
fn report_injected_fault(operation: DvmBlockOperation, generation: u64) {
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: injected device fault operation={} generation={generation}",
            fault_point_for_operation(operation)
        )
        .as_bytes(),
    );
}

#[cfg(test)]
fn report_injected_fault(_operation: DvmBlockOperation, _generation: u64) {}

#[cfg(not(test))]
fn report_peer_ready_observation(generation: u64) {
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Storage,
        "dvm-block-peer-ready",
        generation,
        // ORDERING: diagnostic-only Acquire loads of the interrupt statistics; they pair with the stores in install and
        // block_ring_interrupt but no decision depends on them.
        IRQ_COUNT.load(Ordering::Acquire),
    );
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: peer ready observed irq_count={} irq_pending={} vector={:#x}",
            // ORDERING: diagnostic-only Acquire loads of the interrupt statistics.
            IRQ_COUNT.load(Ordering::Acquire),
            IRQ_PENDING.load(Ordering::Acquire),
            IRQ_VECTOR.load(Ordering::Acquire),
        )
        .as_bytes(),
    );
}

#[cfg(test)]
fn report_peer_ready_observation(_generation: u64) {}

#[cfg(not(test))]
fn report_first_completion_observation(
    generation: u64,
    producer: u64,
    consumer: u64,
    irq_was_pending: bool,
) {
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Storage,
        "dvm-block-first-completion",
        generation,
        producer,
    );
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: first completion observed producer={} consumer={} irq_count={} irq_was_pending={}",
            producer,
            consumer,
            // ORDERING: diagnostic-only Acquire load of the interrupt count.
            IRQ_COUNT.load(Ordering::Acquire),
            irq_was_pending,
        )
        .as_bytes(),
    );
}

#[cfg(test)]
fn report_first_completion_observation(
    _generation: u64,
    _producer: u64,
    _consumer: u64,
    _irq_was_pending: bool,
) {
}

pub(crate) fn try_install() -> bool {
    // ORDERING: Acquire pairs with the Release store of INSTALLED; STATE is taken under its lock for any use.
    if INSTALLED.load(Ordering::Acquire) {
        let mut guard = STATE.lock();
        return guard.as_mut().is_some_and(|state| {
            if state.revoked {
                try_rebind_signed_epoch(state)
            } else {
                true
            }
        });
    }
    // ORDERING: Acquire pairs with the Release store of the sticky TOPOLOGY_ABSENT verdict.
    if TOPOLOGY_ABSENT.load(Ordering::Acquire) {
        return false;
    }
    let mut guard = STATE.lock();
    if guard.is_some() {
        // ORDERING: Release republishes INSTALLED for a racing installer that populated STATE first.
        INSTALLED.store(true, Ordering::Release);
        return true;
    }
    let mut installed: Option<(
        DvmBlockState,
        crate::arch::pci::PciDevice,
        crate::arch::pci::PciResource,
    )> = None;
    let mut ambiguous = false;
    let mut candidate_count = 0_u32;
    let mut matching_shape_count = 0_u32;
    let mut reject_stage = "no-matching-ivshmem";
    let mut rejected_shared_bar = None;
    crate::arch::pci::visit_devices(|device| {
        if device.vendor_id() != IVSHMEM_VENDOR_ID || device.device_id() != IVSHMEM_DEVICE_ID {
            return false;
        }
        candidate_count = candidate_count.saturating_add(1);
        let Some(resource) = device.resource(IVSHMEM_SHARED_MEMORY_BAR) else {
            reject_stage = "shared-bar-missing";
            return false;
        };
        let Some(registers) = device.resource(IVSHMEM_REGISTERS_BAR) else {
            reject_stage = "register-bar-missing";
            return false;
        };
        if !fixed_block_shared_bar_shape(resource.is_io, resource.prefetchable, resource.size) {
            reject_stage = "shared-bar-shape";
            rejected_shared_bar = Some((
                resource.start,
                resource.size,
                resource.is_io,
                resource.prefetchable,
                resource.is_64bit,
            ));
            return false;
        }
        matching_shape_count = matching_shape_count.saturating_add(1);
        if registers.is_io
            || registers.size
                < u64::try_from(IVSHMEM_DOORBELL_OFFSET + core::mem::size_of::<u32>())
                    .unwrap_or(u64::MAX)
        {
            reject_stage = "register-bar-shape";
            return false;
        }
        let Ok(resource_len) = usize::try_from(resource.size) else {
            reject_stage = "shared-bar-host-width";
            return false;
        };
        // BAR2 is QEMU RAM shared with the Linux relay, whose UIO mapping is
        // explicitly WB. The cursor/ready fields are Rust/C atomics, so WC or
        // UC aliases are not an admissible implementation of this protocol.
        let mapped =
            crate::driver::mmio::map_shared_write_back(resource.start, resource_len).cast::<u8>();
        if mapped.is_null() {
            reject_stage = "shared-bar-map";
            return false;
        }
        let Some(header) = read_header(mapped) else {
            reject_stage = "header";
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        };
        if header.region_bytes != resource.size
            || header.flags & (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY) != 0
            || !verify_epoch_signature(header)
        {
            reject_stage = "header-state";
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        }
        let Ok(registers_len) = usize::try_from(registers.size) else {
            reject_stage = "register-bar-host-width";
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        };
        let doorbell =
            crate::driver::mmio::map_uncached(registers.start, registers_len).cast::<u8>();
        if doorbell.is_null() {
            reject_stage = "register-bar-map";
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        }
        if let Some((previous, _, _)) = installed.take() {
            release_state_mappings(&previous);
            crate::driver::mmio::unmap(mapped.cast());
            crate::driver::mmio::unmap(doorbell.cast());
            ambiguous = true;
            reject_stage = "ambiguous";
            return false;
        }
        if ambiguous {
            crate::driver::mmio::unmap(mapped.cast());
            crate::driver::mmio::unmap(doorbell.cast());
            return false;
        }
        installed = Some((
            DvmBlockState::new(mapped, doorbell, header),
            device,
            resource,
        ));
        false
    });
    let Some((mut state, device, shared_bar)) = installed else {
        let topology_absent =
            fixed_pci_topology_lacks_block_aperture(candidate_count, matching_shape_count);
        if topology_absent {
            // ORDERING: Release publishes the sticky topology verdict; no data depends on it.
            TOPOLOGY_ABSENT.store(true, Ordering::Release);
        }
        let diagnostic = if let Some((start, size, is_io, prefetchable, is_64bit)) =
            rejected_shared_bar
        {
            alloc::format!(
                "dvm-block: install rejected stage={} ivshmem_candidates={} shared_start={:#x} shared_size={:#x} shared_io={} shared_prefetchable={} shared_64={}",
                reject_stage,
                candidate_count,
                start,
                size,
                is_io,
                prefetchable,
                is_64bit,
            )
        } else {
            alloc::format!(
                "dvm-block: install rejected stage={} ivshmem_candidates={}",
                reject_stage,
                candidate_count,
            )
        };
        nucleus_core::debug::write_debugcon_only_line(diagnostic.as_bytes());
        return false;
    };
    if ambiguous {
        release_state_mappings(&state);
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!(
                "dvm-block: install rejected stage=ambiguous ivshmem_candidates={}",
                candidate_count,
            )
            .as_bytes(),
        );
        return false;
    }
    let Some(interrupt_install) = arm_block_ring_interrupt(device) else {
        release_state_mappings(&state);
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!(
                "dvm-block: install rejected stage=msix-arm ivshmem_candidates={}",
                candidate_count,
            )
            .as_bytes(),
        );
        return false;
    };
    if !publish_rustos_ready(state.base, state.geometry.flags) {
        release_state_mappings(&state);
        return false;
    }
    state.geometry.flags |= DVM_BLOCK_FLAG_RUSTOS_READY;
    state.signal_request();
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: transport installed generation={} sectors={} logical={} physical={} shared_start={:#x} shared_size={:#x} shared_prefetchable={} shared_64={} cache=wb",
            state.geometry.generation,
            state.geometry.capacity_sectors,
            state.geometry.logical_block_size,
            state.geometry.physical_block_size,
            shared_bar.start,
            shared_bar.size,
            shared_bar.prefetchable,
            shared_bar.is_64bit,
        )
        .as_bytes(),
    );
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Storage,
        "dvm-block-transport-installed",
        state.geometry.generation,
        state.geometry.capacity_sectors,
    );
    *guard = Some(state);
    // ORDERING: Release publishes INSTALLED after STATE was populated (the guard is released after this store).
    INSTALLED.store(true, Ordering::Release);
    IRQ_VECTOR.store(interrupt_install.retain_permanent(), Ordering::Release);
    true
}

const fn fixed_pci_topology_lacks_block_aperture(
    ivshmem_candidates: u32,
    matching_shapes: u32,
) -> bool {
    ivshmem_candidates != 0 && matching_shapes == 0
}

const fn fixed_block_shared_bar_shape(is_io: bool, prefetchable: bool, size: u64) -> bool {
    !is_io && prefetchable && size == DVM_BLOCK_APERTURE_BYTES
}

fn try_rebind_signed_epoch(state: &mut DvmBlockState) -> bool {
    let Ok(key_bytes) = crate::storage::boot_volume::storage_epoch_verifying_key() else {
        return false;
    };
    try_rebind_signed_epoch_with_key(state, key_bytes)
}

fn try_rebind_signed_epoch_with_key(state: &mut DvmBlockState, key_bytes: [u8; 32]) -> bool {
    let Some(header) = read_header(state.base) else {
        return false;
    };
    if header.generation <= state.geometry.generation
        || header.flags & (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY) != 0
        || header.request_producer != 0
        || header.request_consumer != 0
        || header.completion_producer != 0
        || header.completion_consumer != 0
        || !verify_epoch_signature_with_key(header, key_bytes)
    {
        return false;
    }
    let base = state.base;
    let doorbell = state.doorbell;
    if !publish_rustos_ready(base, header.flags) {
        return false;
    }
    let mut replacement = DvmBlockState::new(base, doorbell, header);
    replacement.geometry.flags |= DVM_BLOCK_FLAG_RUSTOS_READY;
    // ORDERING: Release clears the stale interrupt hint of the previous epoch before the new epoch is signalled.
    IRQ_PENDING.store(false, Ordering::Release);
    replacement.signal_request();
    #[cfg(not(test))]
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: signed transport epoch rebound generation={} previous={}",
            header.generation,
            state.geometry.generation,
        )
        .as_bytes(),
    );
    *state = replacement;
    true
}

fn verify_epoch_signature(header: DvmBlockHeader) -> bool {
    let Ok(key_bytes) = crate::storage::boot_volume::storage_epoch_verifying_key() else {
        return false;
    };
    verify_epoch_signature_with_key(header, key_bytes)
}

fn verify_epoch_signature_with_key(header: DvmBlockHeader, key_bytes: [u8; 32]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
        return false;
    };
    let signature = Signature::from_bytes(&header.epoch_signature);
    // `curve25519-dalek` selects an AVX2 or AVX512-IFMA field backend, and
    // ed25519 hashes with `sha2`, whose SHA-512 compression has an AVX2 path.
    // Together they are the kernel's largest body of wide SIMD -- roughly three
    // thousand VEX instructions -- and this verification runs from block I/O with
    // a user task's registers live. Neither kernel entry path saves the `ymm`
    // upper halves, so the custody is this bracket's.
    let _wide_simd = crate::arch::simd::wide_simd_section();
    key.verify_strict(&header.epoch_signing_bytes(), &signature)
        .is_ok()
}

fn epoch_signature_matches(base: *mut u8, expected: &[u8; 64]) -> bool {
    let sig_ptr = unsafe { base.add(EPOCH_SIGNATURE_OFFSET) };
    if (sig_ptr as usize).is_multiple_of(8) {
        let words = sig_ptr.cast::<u64>();
        for (idx, chunk) in expected.chunks_exact(8).enumerate() {
            let expected_word = u64::from_ne_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            // SAFETY: `EPOCH_SIGNATURE_OFFSET + 64 <= header size`, pointer is 8-byte aligned,
            // and `words.add(idx)` is valid for one 8-byte volatile read across the DVM aperture.
            if (unsafe { core::ptr::read_volatile(words.add(idx)) }) != expected_word {
                return false;
            }
        }
        return true;
    }
    expected.iter().enumerate().all(|(offset, expected)| {
        // SAFETY: `offset < 64` lies inside the header (EPOCH_SIGNATURE_OFFSET + 64 <= header size) of the admitted aperture;
        // the bytes are DVM-writable, so the read is volatile and compared, never trusted.
        (unsafe { core::ptr::read_volatile(base.add(EPOCH_SIGNATURE_OFFSET + offset)) })
            == *expected
    })
}

fn release_state_mappings(state: &DvmBlockState) {
    crate::driver::mmio::unmap(state.base.cast());
    crate::driver::mmio::unmap(state.doorbell.cast());
}

const fn ivshmem_doorbell_value(peer_id: u16, vector_index: u16) -> u32 {
    ((peer_id as u32) << 16) | vector_index as u32
}

pub(crate) fn submit_read(expected_generation: u64, sector: u64, data_len: u32) -> Result<DvmBlockTicket, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    let result = STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .submit(expected_generation, DvmBlockOperation::Read, sector, &[], data_len, false);
    if result.is_ok() {
        // Pending read custody is now visible. A pump awaiting an older set
        // needs to re-snapshot even if this request's completion IRQ is late.
        wake_waiters();
    }
    result
}

/// Cache admission is a read of the installed transport, not a driver probe.
/// Keep the same shared header/signature checks and sticky revoke as I/O.
fn generation_is_live_for_state(state: &mut DvmBlockState, expected: u64) -> bool {
    expected != 0 && state.geometry.generation == expected && state.check_live_flags().is_ok()
}

pub(crate) fn generation_is_live(expected: u64) -> bool {
    STATE.lock().as_mut().is_some_and(|state| generation_is_live_for_state(state, expected))
}

pub(crate) fn info() -> Result<DvmBlockInfo, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    let mut guard = STATE.lock();
    let state = guard.as_mut().ok_or(DvmBlockError::Unavailable)?;
    let header = state.current_header()?;
    Ok(DvmBlockInfo {
        generation: header.generation,
        capacity_sectors: header.capacity_sectors,
        logical_block_size: header.logical_block_size,
        physical_block_size: header.physical_block_size,
        features: header.features,
        read_only: header.flags & driver_domain_protocol::DVM_BLOCK_FLAG_READ_ONLY != 0,
    })
}

/// Compare only transport readiness, never completion cursors. An absent or
/// unsigned aperture has no IRQ producer and must not be parked on.
pub(crate) fn readiness_changed(expected: u64) -> Result<bool, DvmBlockError> {
    if !try_install() {
        return if expected == 0 { Err(DvmBlockError::Unavailable) } else { Ok(true) };
    }
    let mut guard = STATE.lock();
    let state = guard.as_mut().ok_or(DvmBlockError::Unavailable)?;
    readiness_changed_for_state(state, expected)
}

fn readiness_changed_for_state(state: &mut DvmBlockState, expected: u64) -> Result<bool, DvmBlockError> {
    match state.current_header() {
        Ok(header) => Ok(header.generation != expected),
        Err(DvmBlockError::Busy) => Ok(expected != 0),
        Err(DvmBlockError::Revoked) if expected != 0 => Ok(true),
        Err(error) => Err(error),
    }
}

pub(crate) fn submit_write(
    expected_generation: u64,
    sector: u64,
    data: &[u8],
    fua: bool,
) -> Result<DvmBlockTicket, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    let data_len = u32::try_from(data.len()).map_err(|_| DvmBlockError::Invalid)?;
    STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .submit(expected_generation, DvmBlockOperation::Write, sector, data, data_len, fua)
}

pub(crate) fn submit_flush(expected_generation: u64) -> Result<DvmBlockTicket, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .submit(expected_generation, DvmBlockOperation::Flush, 0, &[], 0, false)
}

pub(crate) fn poll_ready(
    ticket: DvmBlockTicket,
    expected_len: usize,
) -> Result<DvmBlockPoll, DvmBlockError> {
    STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .poll_ready(ticket, expected_len)
}

pub(crate) fn poll(ticket: DvmBlockTicket, out: &mut [u8]) -> Result<DvmBlockPoll, DvmBlockError> {
    STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .poll(ticket, out)
}

pub(crate) fn cancel(ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
    let result = STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .cancel(ticket);
    if result.is_ok() {
        wake_waiters();
    }
    result
}

pub(crate) fn newer_read_pending(generation: u64, last: u64) -> bool {
    STATE.lock().as_ref().is_some_and(|state| {
        state.geometry.generation == generation && state.pending.iter().flatten().any(|entry| {
            !entry.cancelled && entry.request.operation == DvmBlockOperation::Read
                && entry.request.request_id > last
        })
    })
}

pub(crate) fn ticket_pending(ticket: DvmBlockTicket) -> Result<bool, DvmBlockError> {
    STATE.lock().as_mut().ok_or(DvmBlockError::Unavailable)?.ticket_pending(ticket)
}

pub(crate) fn finish(ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
    let result = STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .finish(ticket);
    if result.is_ok() {
        wake_waiters();
    }
    result
}

pub(crate) fn completion_or_fault_pending() -> bool {
    // ORDERING: Acquire pairs with the Release store in block_ring_interrupt. The interrupt carries no data; completion
    // data is read through the Acquire cursor loads under STATE.
    if IRQ_PENDING.load(Ordering::Acquire) {
        return true;
    }
    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return false;
    };
    state.completion_or_fault_pending()
}

pub(crate) fn arm_waiter(task_id: u64) -> bool {
    WAITERS.arm(task_id, crate::multitask::is_user_task_alive)
}

pub(crate) fn disarm_waiter(task_id: u64) -> bool {
    WAITERS.disarm(task_id)
}

fn wake_waiters() {
    WAITERS.wake_all();
}

fn block_ring_interrupt(_vector: u8) {
    IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    // ORDERING: Release sets the interrupt hint; see arm_waiter for the check-arm-recheck pairing.
    IRQ_PENDING.store(true, Ordering::Release);
    if WAITERS.wake_all() {
        crate::multitask::expedite_pending_device_irq_reschedule();
    }
}

fn request_record(state: &DvmBlockState, sequence: u64) -> Option<*mut u8> {
    ring_record(state, DVM_BLOCK_REQUEST_RING_OFFSET, sequence)
}

fn completion_record(state: &DvmBlockState, sequence: u64) -> Option<*mut u8> {
    ring_record(state, DVM_BLOCK_COMPLETION_RING_OFFSET, sequence)
}

fn ring_record(state: &DvmBlockState, offset: u64, sequence: u64) -> Option<*mut u8> {
    let index = sequence % u64::from(DVM_BLOCK_QUEUE_DEPTH);
    let start = offset.checked_add(index.checked_mul(DVM_BLOCK_RECORD_BYTES as u64)?)?;
    let end = start.checked_add(DVM_BLOCK_RECORD_BYTES as u64)?;
    if end > state.geometry.region_bytes {
        return None;
    }
    // SAFETY: pointer arithmetic only; `end <= region_bytes` (== the 8 MiB mapping size, enforced by header decode) was checked.
    Some(unsafe { state.base.add(start as usize) })
}

fn data_slot(state: &DvmBlockState, slot: usize) -> Option<*mut u8> {
    if slot >= QUEUE_DEPTH {
        return None;
    }
    let start = DVM_BLOCK_DATA_OFFSET
        .checked_add((slot as u64).checked_mul(u64::from(state.geometry.data_slot_bytes))?)?;
    let end = start.checked_add(u64::from(state.geometry.data_slot_bytes))?;
    if end > state.geometry.region_bytes {
        return None;
    }
    // SAFETY: pointer arithmetic only; `end <= region_bytes` (== the 8 MiB mapping size) was checked.
    Some(unsafe { state.base.add(start as usize) })
}

fn read_header(base: *mut u8) -> Option<DvmBlockHeader> {
    let mut bytes = [0_u8; DVM_BLOCK_HEADER_RECORD_BYTES];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: `offset < DVM_BLOCK_HEADER_RECORD_BYTES`, inside the admitted aperture header; volatile because the DVM may write it.
        *byte = unsafe { core::ptr::read_volatile(base.add(offset)) };
    }
    // Both rings are single-producer/single-consumer. Reading the consumer
    // first and producer second yields a valid snapshot while either peer is
    // advancing its own cursor. All four fields are naturally aligned and
    // single-copy atomic by the wire contract.
    bytes[REQUEST_CONSUMER_OFFSET..REQUEST_CONSUMER_OFFSET + 8]
        // ORDERING: Acquire loads of the cursors, consumer first then producer, so the snapshot satisfies the monotonic
        // bounds; they pair with the DVM's and our Release cursor stores.
        .copy_from_slice(&load_u64(base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire).to_le_bytes());
    bytes[COMPLETION_CONSUMER_OFFSET..COMPLETION_CONSUMER_OFFSET + 8].copy_from_slice(
        &load_u64(base, COMPLETION_CONSUMER_OFFSET, Ordering::Acquire).to_le_bytes(),
    );
    bytes[REQUEST_PRODUCER_OFFSET..REQUEST_PRODUCER_OFFSET + 8]
        // ORDERING: Acquire loads of the request-side cursors; they pair with the Release cursor stores of both sides.
        .copy_from_slice(&load_u64(base, REQUEST_PRODUCER_OFFSET, Ordering::Acquire).to_le_bytes());
    bytes[COMPLETION_PRODUCER_OFFSET..COMPLETION_PRODUCER_OFFSET + 8].copy_from_slice(
        // ORDERING: Acquire loads of the completion-side cursors; they pair with the DVM's and our Release cursor stores.
        &load_u64(base, COMPLETION_PRODUCER_OFFSET, Ordering::Acquire).to_le_bytes(),
    );
    DvmBlockHeader::decode(&bytes)
}

fn read_record(base: *mut u8) -> [u8; DVM_BLOCK_RECORD_BYTES] {
    let mut bytes = [0_u8; DVM_BLOCK_RECORD_BYTES];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: `base` is a ring_record() pointer and `offset < DVM_BLOCK_RECORD_BYTES`, so the read stays inside the 64-byte
        // record within the aperture; volatile because the DVM writes completion records.
        *byte = unsafe { core::ptr::read_volatile(base.add(offset)) };
    }
    bytes
}

fn write_record(base: *mut u8, bytes: &[u8; DVM_BLOCK_RECORD_BYTES]) {
    for (offset, byte) in bytes.iter().copied().enumerate() {
        // SAFETY: `base` is a ring_record() pointer and `offset < DVM_BLOCK_RECORD_BYTES`; the record slot is free (ring has room)
        // and only this STATE holder writes request records, before the Release producer publication.
        unsafe { core::ptr::write_volatile(base.add(offset), byte) };
    }
}

fn arm_block_ring_interrupt(device: crate::arch::pci::PciDevice) -> Option<SingleVectorInstall> {
    arm_single_ring_interrupt(device, block_ring_interrupt)
}

fn load_u32(base: *mut u8, offset: usize, ordering: Ordering) -> u32 {
    // SAFETY: pointer arithmetic only; every caller passes a fixed header-word offset inside the admitted aperture.
    let address = unsafe { base.add(offset) };
    debug_assert_eq!(address.align_offset(core::mem::align_of::<AtomicU32>()), 0);
    // SAFETY: The ABI fixes every u32 field at a naturally aligned offset in a
    // page-aligned, kernel-lifetime shared-memory aperture. The peer accesses
    // these fields atomically under the same wire contract.
    unsafe { AtomicU32::from_ptr(address.cast::<u32>()).load(ordering) }
}

fn fetch_and_u32(base: *mut u8, offset: usize, value: u32, ordering: Ordering) -> u32 {
    // SAFETY: pointer arithmetic only; callers pass a fixed header-word offset inside the admitted aperture.
    let address = unsafe { base.add(offset) };
    debug_assert_eq!(address.align_offset(core::mem::align_of::<AtomicU32>()), 0);
    // SAFETY: See load_u32. Readiness has one RustOS writer and the peer may
    // only update its own DVM-ready bit through an atomic read/modify/write.
    unsafe { AtomicU32::from_ptr(address.cast::<u32>()).fetch_and(value, ordering) }
}

fn publish_rustos_ready(base: *mut u8, expected_flags: u32) -> bool {
    // SAFETY: pointer arithmetic only; FLAGS_OFFSET (64) is a fixed header offset inside the admitted aperture.
    let address = unsafe { base.add(FLAGS_OFFSET) };
    debug_assert_eq!(address.align_offset(core::mem::align_of::<AtomicU32>()), 0);
    // SAFETY: The shared header contract naturally aligns the flags field and
    // every participant updates readiness atomically. A failed publication
    // must not leave RustOS-ready behind: the peer may have changed its epoch
    // state after signature verification but before this linearization point.
    unsafe {
        AtomicU32::from_ptr(address.cast::<u32>())
            .compare_exchange(
                expected_flags,
                expected_flags | DVM_BLOCK_FLAG_RUSTOS_READY,
                // ORDERING: AcqRel CAS linearizes RustOS-ready against the peer's flag updates: Acquire sees its latest flags (a change
                // fails the CAS and aborts install), Release makes our verification visible before the DVM can observe RUSTOS_READY.
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

fn load_u64(base: *mut u8, offset: usize, ordering: Ordering) -> u64 {
    // SAFETY: pointer arithmetic only; every caller passes a fixed 8-byte aligned header cursor offset inside the aperture.
    let address = unsafe { base.add(offset) };
    debug_assert_eq!(address.align_offset(core::mem::align_of::<AtomicU64>()), 0);
    // SAFETY: See load_u32. RustOS supports this transport only on little-
    // endian x86_64, so the native atomic representation is the wire value.
    unsafe { AtomicU64::from_ptr(address.cast::<u64>()).load(ordering) }
}

fn store_u64(base: *mut u8, offset: usize, value: u64, ordering: Ordering) {
    // SAFETY: pointer arithmetic only; callers pass the fixed request-producer or completion-consumer offset inside the aperture.
    let address = unsafe { base.add(offset) };
    debug_assert_eq!(address.align_offset(core::mem::align_of::<AtomicU64>()), 0);
    // SAFETY: See load_u64. Each cursor has exactly one writer.
    unsafe { AtomicU64::from_ptr(address.cast::<u64>()).store(value, ordering) };
}

#[cfg(test)]
#[path = "dvm_block/tests.rs"]
mod tests;
// RING3-MIGRATION-REFERENCE END: storage-DVM block transport substrate.
