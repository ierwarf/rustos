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
#[cfg(test)]
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, Ordering, fence};

use driver_domain_protocol::{
    DVM_BLOCK_APERTURE_BYTES, DVM_BLOCK_CMP_DOORBELL_SUPPRESSED_OFFSET,
    DVM_BLOCK_COMPLETION_RING_OFFSET, DVM_BLOCK_DATA_OFFSET,
    DVM_BLOCK_DISK_RECORD_BYTES, DVM_BLOCK_DISK_TABLE_OFFSET, DVM_BLOCK_MAX_EXTRA_DISKS,
    DVM_BLOCK_FLAG_DVM_READY, DVM_BLOCK_FLAG_RUSTOS_READY, DVM_BLOCK_HEADER_BYTES,
    DVM_BLOCK_HEADER_RECORD_BYTES, DVM_BLOCK_KNOWN_FLAGS, DVM_BLOCK_MAGIC, DVM_BLOCK_QUEUE_DEPTH,
    DVM_BLOCK_RECORD_BYTES, DVM_BLOCK_REQ_DOORBELL_SUPPRESSED_OFFSET,
    DVM_BLOCK_REQUEST_FLAG_FUA, DVM_BLOCK_REQUEST_RING_OFFSET,
    DVM_BLOCK_VERSION, DvmBlockCompletion, DvmBlockCompletionStatus, DvmBlockHeader,
    DvmBlockDisk, DvmBlockOperation, DvmBlockRequest,
};
use ed25519_dalek::{Signature, VerifyingKey};

use crate::sync::KernelWaitLock;

#[path = "dvm_block/revoke.rs"]
mod revoke;
use super::dvm_cursor::{outstanding_u64, ring_entry_start, ring_has_space_u64};
use super::ivshmem_interrupt::{SingleVectorInstall, arm_single_ring_interrupt};
use revoke::DvmBlockRevokeReason;

use crate::io::ivshmem::visit_ivshmem_devices;
const IVSHMEM_REGISTERS_BAR: usize = 0;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
const IVSHMEM_DOORBELL_OFFSET: usize = 12;
const BLOCK_DVM_PEER_ID: u16 = 1;
const BLOCK_DVM_REQUEST_VECTOR_INDEX: u16 = 0;
const REGION_BYTES_OFFSET: usize = 16;
const QUEUE_DEPTH_OFFSET: usize = 24;
const DATA_SLOT_BYTES_OFFSET: usize = 28;
const FEATURES_OFFSET: usize = 32;
const GENERATION_OFFSET: usize = 40;
const CAPACITY_SECTORS_OFFSET: usize = 48;
const LOGICAL_BLOCK_SIZE_OFFSET: usize = 56;
const PHYSICAL_BLOCK_SIZE_OFFSET: usize = 60;
const FLAGS_OFFSET: usize = 64;
const EXTRA_DISKS_OFFSET: usize = 68;
const MAX_EXTRA_DISKS: usize = DVM_BLOCK_MAX_EXTRA_DISKS as usize;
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
static APERTURE_BASE: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());
static CMP_SLEEPERS: nucleus_core::util::lockdep::TrackedSpinLock<
    u32,
    { nucleus_core::util::lockdep::LockClass::DvmBlockCmpSuppress as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new(0);
const BLOCK_POLL_MIN_NANOS: u64 = 16_000;
const BLOCK_POLL_INITIAL_NANOS: u64 = 64_000;
const BLOCK_POLL_MAX_NANOS: u64 = 180_000;
static BLOCK_POLL_BUDGET_NS: AtomicU64 = AtomicU64::new(BLOCK_POLL_INITIAL_NANOS);

pub(crate) struct CmpSleepGuard {
    armed: bool,
}

#[inline]
fn cmp_suppress_word<'a>() -> Option<&'a AtomicU32> {
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    // SAFETY: permanent aperture mapping; offset is 64-byte aligned inside header page.
    Some(unsafe {
        AtomicU32::from_ptr(base.add(DVM_BLOCK_CMP_DOORBELL_SUPPRESSED_OFFSET).cast::<u32>())
    })
}

#[inline]
fn write_cmp_doorbell_suppressed(value: u32) {
    if let Some(word) = cmp_suppress_word() {
        word.store(value, Ordering::Release);
    }
}

pub(crate) fn arm_cmp_sleep() -> CmpSleepGuard {
    let mut sleepers = CMP_SLEEPERS.lock();
    super::dvm_doorbell::enter_cmp_sleep(
        &mut sleepers,
        cmp_suppress_word(),
        &IRQ_COUNT,
        "dvm-block: cmp sleeper overflow",
    );
    drop(sleepers);
    CmpSleepGuard { armed: true }
}

impl Drop for CmpSleepGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut sleepers = CMP_SLEEPERS.lock();
        super::dvm_doorbell::exit_cmp_sleep(&mut sleepers, cmp_suppress_word());
    }
}

pub(crate) fn completion_producer_hint() -> Option<u64> {
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    Some(load_u64(base, COMPLETION_PRODUCER_OFFSET, Ordering::Acquire))
}

pub(crate) fn poll_budget_ns() -> u64 {
    BLOCK_POLL_BUDGET_NS
        .load(Ordering::Relaxed)
        .clamp(BLOCK_POLL_MIN_NANOS, BLOCK_POLL_MAX_NANOS)
}

pub(crate) fn record_poll_hit(elapsed_ns: u64) {
    let current = poll_budget_ns();
    let target = elapsed_ns.saturating_add(16_000);
    let next = if target >= current {
        target
    } else {
        (current.saturating_mul(3).saturating_add(target)) / 4
    };
    BLOCK_POLL_BUDGET_NS.store(
        next.clamp(BLOCK_POLL_MIN_NANOS, BLOCK_POLL_MAX_NANOS),
        Ordering::Relaxed,
    );
}

pub(crate) fn record_poll_miss() {
    let next = (poll_budget_ns() / 2).clamp(BLOCK_POLL_MIN_NANOS, BLOCK_POLL_MAX_NANOS);
    BLOCK_POLL_BUDGET_NS.store(next, Ordering::Relaxed);
}
#[path = "dvm_block/ticket.rs"]
mod ticket;
mod waiters;
use waiters::WaiterTable;

#[cfg(test)]
impl Drop for WaiterTable {
    fn drop(&mut self) {
        let count = (*self.chunk_count.get_mut()).min(waiters::MAX_WAITER_CHUNKS);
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

#[derive(Clone, Copy, Debug)]
pub(crate) struct DvmBlockBatchRequest<'a> {
    pub(crate) disk: u32,
    pub(crate) expected_generation: u64,
    pub(crate) operation: DvmBlockOperation,
    pub(crate) sector: u64,
    pub(crate) data: &'a [u8],
    pub(crate) data_len: u32,
    pub(crate) fua: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DvmBlockInfo {
    pub(crate) generation: u64,
    /// Disks behind the aperture, disk 0 included.
    pub(crate) disk_count: u32,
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
    /// Signed records of disks `1..=geometry.extra_disks`; slots past that are `EMPTY`.
    disks: [DvmBlockDisk; MAX_EXTRA_DISKS],
    request_producer: u64,
    completion_consumer: u64,
    next_request_id: u64,
    next_operation_id: u64,
    pending: [Option<PendingRequest>; QUEUE_DEPTH],
    /// Slots whose data buffer is currently borrowed outside `STATE` by a
    /// zero-copy read copy-out (`collect_with`). `cancel`, `finish`, and
    /// `try_rebind_signed_epoch_with_key` must wait until clear.
    borrowing_mask: u64,
    /// Slots reserved outside `STATE` by a zero-copy write copy-in
    /// (`submit_write_with`). `pending[slot]` stays `None` until commit.
    staging_mask: u64,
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
            disks: [DvmBlockDisk::EMPTY; MAX_EXTRA_DISKS],
            request_producer: header.request_producer,
            completion_consumer: header.completion_consumer,
            next_request_id: 1,
            next_operation_id: 1,
            pending: [None; QUEUE_DEPTH],
            borrowing_mask: 0,
            staging_mask: 0,
            revoked: false,
            ready_observed: header.flags & DVM_BLOCK_FLAG_DVM_READY != 0,
        }
    }

    /// The aperture header as the named disk sees it: geometry, features and
    /// read-only flag of that disk, everything else aperture-wide.
    fn disk_header(&mut self, disk: u32) -> Result<DvmBlockHeader, DvmBlockError> {
        let header = self.current_header()?;
        let count = self.geometry.extra_disks as usize;
        header.disk_view(&self.disks[..count], disk).ok_or(DvmBlockError::Invalid)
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
            // ORDERING: Acquire load of the signed disk count, same pairing as the other immutable words.
            && load_u32(self.base, EXTRA_DISKS_OFFSET, Ordering::Acquire)
                == self.geometry.extra_disks
            && self.disk_table_matches();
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

    /// Every signed disk record still reads back exactly as admitted. The DVM
    /// can write the header page, so a changed byte is a revoke, not an input.
    fn disk_table_matches(&self) -> bool {
        self.disks[..self.geometry.extra_disks as usize]
            .iter()
            .enumerate()
            .all(|(index, disk)| read_disk_record(self.base, index) == disk.encode())
    }

    fn submit(
        &mut self,
        disk: u32,
        expected_generation: u64,
        operation: DvmBlockOperation,
        sector: u64,
        data: &[u8],
        data_len: u32,
        fua: bool,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        self.submit_with_fault_decision(disk, expected_generation, operation, sector, data, data_len, fua, |operation| {
            nucleus_core::util::fault_injection::should_fail(fault_point_for_operation(operation))
        })
    }

    fn submit_with_fault_decision(
        &mut self,
        disk: u32,
        expected_generation: u64,
        operation: DvmBlockOperation,
        sector: u64,
        data: &[u8],
        data_len: u32,
        fua: bool,
        inject_fault: impl FnOnce(DvmBlockOperation) -> bool,
    ) -> Result<DvmBlockTicket, DvmBlockError> {
        let header = self.disk_header(disk)?;
        // STATE keeps signed rebind and this admission mutually exclusive.
        // Refuse stale/zero epochs before touching IDs, slots, data or doorbells.
        if expected_generation == 0 || expected_generation != header.generation {
            return Err(DvmBlockError::Revoked);
        }
        let inject_device_fault = inject_fault(operation);
        // ORDERING: Acquire pairs with the DVM's Release store of the request consumer cursor, issued after it finished
        // reading that ring record and data slot, so the slot may be overwritten once the cursor passed it.
        let consumer = load_u64(self.base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire);
        if !ring_has_space_u64(self.request_producer, consumer, u64::from(DVM_BLOCK_QUEUE_DEPTH)) {
            return Err(DvmBlockError::Busy);
        }
        let slot = (self.request_producer % u64::from(DVM_BLOCK_QUEUE_DEPTH)) as usize;
        if self.staging_mask != 0
            || self.pending[slot].is_some()
            || (self.borrowing_mask & (1u64 << slot)) != 0
        {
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
            disk,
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

    /// Submit a batch of ABI-v2 requests atomically (all-or-nothing) with a
    /// single live-header/signature check, one `REQUEST_CONSUMER_OFFSET`
    /// acquire load, one `REQUEST_PRODUCER_OFFSET` release store, and one
    /// doorbell write so the DVM sees contiguous reads together for `io_uring`
    /// coalescing.
    fn submit_batch(
        &mut self,
        requests: &[DvmBlockBatchRequest<'_>],
        out_tickets: &mut [DvmBlockTicket],
    ) -> Result<usize, DvmBlockError> {
        self.submit_batch_with_fault_decision(requests, out_tickets, |operation| {
            nucleus_core::util::fault_injection::should_fail(fault_point_for_operation(operation))
        })
    }

    fn submit_batch_with_fault_decision(
        &mut self,
        requests: &[DvmBlockBatchRequest<'_>],
        out_tickets: &mut [DvmBlockTicket],
        mut inject_fault: impl FnMut(DvmBlockOperation) -> bool,
    ) -> Result<usize, DvmBlockError> {
        if out_tickets.len() != requests.len() {
            return Err(DvmBlockError::Invalid);
        }
        if requests.is_empty() {
            return Ok(0);
        }
        if requests.len() > QUEUE_DEPTH {
            return Err(DvmBlockError::Busy);
        }

        let live_flags = self.check_live_flags()?;
        let live_header = DvmBlockHeader { flags: live_flags, ..self.geometry };
        // ORDERING: Acquire pairs with the DVM's Release store of the request
        // consumer cursor, issued after it finished reading those ring records
        // and data slots.
        let consumer = load_u64(self.base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire);
        let extra = self.geometry.extra_disks as usize;

        let mut next_producer = self.request_producer;
        let mut next_request_id = self.next_request_id;
        let mut next_operation_id = self.next_operation_id;
        let mut prepared = [const {
            None::<(DvmBlockRequest, usize, bool)>
        }; QUEUE_DEPTH];

        if self.staging_mask != 0 {
            return Err(DvmBlockError::Busy);
        }

        // Validate every entry and reserve capacity logically before mutating
        // IDs, slots, ring records, cursors, or the doorbell.
        for (idx, item) in requests.iter().enumerate() {
            let header = live_header
                .disk_view(&self.disks[..extra], item.disk)
                .ok_or(DvmBlockError::Invalid)?;
            if item.expected_generation == 0 || item.expected_generation != header.generation {
                return Err(DvmBlockError::Revoked);
            }
            let inject_device_fault = inject_fault(item.operation);
            if !ring_has_space_u64(next_producer, consumer, u64::from(DVM_BLOCK_QUEUE_DEPTH)) {
                return Err(DvmBlockError::Busy);
            }
            let slot = (next_producer % u64::from(DVM_BLOCK_QUEUE_DEPTH)) as usize;
            if self.pending[slot].is_some()
                || (self.borrowing_mask | self.staging_mask) & (1u64 << slot) != 0
            {
                return Err(DvmBlockError::Busy);
            }
            let request_id = next_request_id;
            next_request_id = next_request_id
                .checked_add(1)
                .ok_or(DvmBlockError::Revoked)?;
            let operation_id = if matches!(item.operation, DvmBlockOperation::Read) {
                0
            } else {
                let id = next_operation_id;
                next_operation_id = next_operation_id
                    .checked_add(1)
                    .ok_or(DvmBlockError::Revoked)?;
                id
            };
            let request = DvmBlockRequest {
                generation: header.generation,
                request_id,
                operation_id,
                operation: item.operation,
                flags: if item.fua { DVM_BLOCK_REQUEST_FLAG_FUA } else { 0 },
                data_slot: slot as u32,
                disk: item.disk,
                sector: item.sector,
                data_len: item.data_len,
            };
            if !request.is_valid_for(header)
                || (matches!(item.operation, DvmBlockOperation::Write)
                    && item.data.len() != item.data_len as usize)
                || (!matches!(item.operation, DvmBlockOperation::Write) && !item.data.is_empty())
            {
                return Err(DvmBlockError::Invalid);
            }
            if inject_device_fault && !matches!(item.operation, DvmBlockOperation::Flush) {
                return Err(DvmBlockError::DeviceFault);
            }
            if !item.data.is_empty() && data_slot(self, slot).is_none() {
                return Err(DvmBlockError::Protocol);
            }
            if request_record(self, next_producer).is_none() {
                return Err(DvmBlockError::Protocol);
            }
            prepared[idx] = Some((request, slot, inject_device_fault));
            next_producer += 1;
        }

        // Commit phase: every check succeeded, so publish records/data slots
        // sequentially and advance REQUEST_PRODUCER once with Release ordering.
        let mut publish_producer = self.request_producer;
        for (idx, item) in requests.iter().enumerate() {
            let Some((request, slot, inject_device_fault)) = prepared[idx] else {
                panic!("dvm_block: prepared entry {idx} missing after validation");
            };
            if !item.data.is_empty() {
                let destination = data_slot(self, slot).ok_or(DvmBlockError::Protocol)?;
                // SAFETY: `destination` was bounds-checked by `data_slot` inside
                // the aperture and `request.is_valid_for(header)` bounded
                // `data_len` by `data_slot_bytes`. STATE is held, each slot in
                // the batch is unique and free, and `item.data` is disjoint.
                unsafe {
                    core::ptr::copy_nonoverlapping(item.data.as_ptr(), destination, item.data.len());
                }
            }
            let request_destination =
                request_record(self, publish_producer).ok_or(DvmBlockError::Protocol)?;
            self.pending[slot] = Some(PendingRequest {
                request,
                completion: None,
                cancelled: false,
                inject_device_fault,
            });
            let record = request.encode();
            write_record(request_destination, &record);
            publish_producer += 1;
            out_tickets[idx] = DvmBlockTicket {
                generation: request.generation,
                request_id: request.request_id,
                data_slot: request.data_slot,
            };
        }

        self.next_request_id = next_request_id;
        self.next_operation_id = next_operation_id;
        self.request_producer = publish_producer;
        store_u64(
            self.base,
            REQUEST_PRODUCER_OFFSET,
            self.request_producer,
            // ORDERING: Release publishes all data-slot payloads and request
            // records written above to the DVM's Acquire load of the request
            // producer cursor; this STATE holder is the single producer.
            Ordering::Release,
        );
        self.signal_request();
        Ok(requests.len())
    }

    fn signal_request(&self) {
        debug_assert!(!self.doorbell.is_null());
        // SAFETY: permanent aperture mapping; offset is 64-byte aligned inside header page.
        let suppressed = unsafe {
            AtomicU32::from_ptr(self.base.add(DVM_BLOCK_REQ_DOORBELL_SUPPRESSED_OFFSET).cast::<u32>())
        };
        if !super::dvm_doorbell::should_ring_after_publish(suppressed) {
            return;
        }
        self.write_doorbell();
    }

    fn signal_request_always(&self) {
        debug_assert!(!self.doorbell.is_null());
        // ORDERING: SeqCst orders readiness publication ahead of the doorbell write.
        fence(Ordering::SeqCst);
        self.write_doorbell();
    }

    fn write_doorbell(&self) {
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
        if outstanding_u64(producer, self.completion_consumer, u64::from(DVM_BLOCK_QUEUE_DEPTH)).is_none() {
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
        let start_consumer = self.completion_consumer;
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
            let extra = self.geometry.extra_disks as usize;
            let Some(view) = self.geometry.disk_view(&self.disks[..extra], pending.request.disk)
            else {
                self.revoke(DvmBlockRevokeReason::Mismatch);
                return Err(DvmBlockError::Protocol);
            };
            if !ticket::completion_matches(view, pending.request, completion) {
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
            let cancelled = ticket::accept_completion(pending, completion);
            self.completion_consumer += 1;
            if cancelled {
                self.pending[completion.data_slot as usize] = None;
            }
        }
        if self.completion_consumer != start_consumer {
            store_u64(
                self.base,
                COMPLETION_CONSUMER_OFFSET,
                self.completion_consumer,
                // ORDERING: Release publishes that all consumed completion records were read, so the DVM may reuse those ring slots;
                // each data slot remains reserved by `pending` until finish.
                Ordering::Release,
            );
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
    let storage_epoch_key = crate::storage::boot_volume::storage_epoch_verifying_key().ok();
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
    visit_ivshmem_devices(|device| {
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
        let Some(disks) = read_signed_disks(mapped, header, storage_epoch_key) else {
            reject_stage = "disk-table";
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        };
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
        let mut candidate = DvmBlockState::new(mapped, doorbell, header);
        candidate.disks = disks;
        installed = Some((candidate, device, resource));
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
    APERTURE_BASE.store(state.base, Ordering::Release);
    {
        let sleepers = CMP_SLEEPERS.lock();
        write_cmp_doorbell_suppressed(if *sleepers == 0 { 1 } else { 0 });
    }
    state.geometry.flags |= DVM_BLOCK_FLAG_RUSTOS_READY;
    state.signal_request_always();
    nucleus_core::debug::write_debugcon_only_line(
        alloc::format!(
            "dvm-block: transport installed generation={} disks={} sectors={} logical={} physical={} shared_start={:#x} shared_size={:#x} shared_prefetchable={} shared_64={} cache=wb",
            state.geometry.generation,
            state.geometry.disk_count(),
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
    if state.borrowing_mask != 0 || state.staging_mask != 0 {
        return false;
    }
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
    let Some(disks) = read_signed_disks(state.base, header, Some(key_bytes)) else {
        return false;
    };
    let base = state.base;
    let doorbell = state.doorbell;
    if !publish_rustos_ready(base, header.flags) {
        return false;
    }
    let mut replacement = DvmBlockState::new(base, doorbell, header);
    replacement.disks = disks;
    replacement.geometry.flags |= DVM_BLOCK_FLAG_RUSTOS_READY;
    // ORDERING: Release clears the stale interrupt hint of the previous epoch before the new epoch is signalled.
    IRQ_PENDING.store(false, Ordering::Release);
    replacement.signal_request_always();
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
    // Both dalek and SHA-512 can run wide SIMD with user registers live.
    // Cover key decoding as well as signature verification.
    crate::arch::simd::wide_simd_section(|| {
        let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
            return false;
        };
        let signature = Signature::from_bytes(&header.epoch_signature);
        key.verify_strict(&header.epoch_signing_bytes(), &signature)
            .is_ok()
    })
}

/// Volatile snapshot of table record `index` (disk `index + 1`).
fn read_disk_record(base: *mut u8, index: usize) -> [u8; DVM_BLOCK_DISK_RECORD_BYTES] {
    let start = DVM_BLOCK_DISK_TABLE_OFFSET + index * DVM_BLOCK_DISK_RECORD_BYTES;
    let mut bytes = [0_u8; DVM_BLOCK_DISK_RECORD_BYTES];
    // SAFETY: `index < MAX_EXTRA_DISKS` at every caller, so `start + DVM_BLOCK_DISK_RECORD_BYTES`
    // stays inside the header page; volatile because the DVM may write the page.
    let ptr = unsafe { base.add(start) };
    if (ptr as usize).is_multiple_of(8) {
        let words = ptr.cast::<u64>();
        for (idx, chunk) in bytes.chunks_exact_mut(8).enumerate() {
            // SAFETY: `ptr` is 8-byte aligned and each word lies inside the 128-byte table record.
            let word = unsafe { core::ptr::read_volatile(words.add(idx)) };
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        return bytes;
    }
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: `offset < DVM_BLOCK_DISK_RECORD_BYTES` stays inside the header page.
        *byte = unsafe { core::ptr::read_volatile(ptr.add(offset)) };
    }
    bytes
}

/// Decode and verify every table record of `header` against the L0 key. A
/// record that is malformed, unsigned, signed for another epoch or slot, or a
/// non-empty slot past the signed count refuses the whole aperture.
fn read_signed_disks(
    base: *mut u8,
    header: DvmBlockHeader,
    key_bytes: Option<[u8; 32]>,
) -> Option<[DvmBlockDisk; MAX_EXTRA_DISKS]> {
    let mut disks = [DvmBlockDisk::EMPTY; MAX_EXTRA_DISKS];
    let count = header.extra_disks as usize;
    if count > MAX_EXTRA_DISKS {
        return None;
    }
    for index in 0..MAX_EXTRA_DISKS {
        let bytes = read_disk_record(base, index);
        if index >= count {
            if bytes.iter().any(|byte| *byte != 0) {
                return None;
            }
            continue;
        }
        let disk = DvmBlockDisk::decode(&bytes)?;
        if !verify_disk_signature_with_key(disk, header.generation, index as u32 + 1, key_bytes?) {
            return None;
        }
        disks[index] = disk;
    }
    Some(disks)
}

fn verify_disk_signature_with_key(
    disk: DvmBlockDisk,
    generation: u64,
    index: u32,
    key_bytes: [u8; 32],
) -> bool {
    crate::arch::simd::wide_simd_section(|| {
        let Ok(key) = VerifyingKey::from_bytes(&key_bytes) else {
            return false;
        };
        let signature = Signature::from_bytes(&disk.signature);
        key.verify_strict(&disk.signing_bytes(generation, index), &signature)
            .is_ok()
    })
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

pub(crate) fn submit_read(
    disk: u32,
    expected_generation: u64,
    sector: u64,
    data_len: u32,
) -> Result<DvmBlockTicket, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    let result = STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .submit(disk, expected_generation, DvmBlockOperation::Read, sector, &[], data_len, false);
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

pub(crate) fn info(disk: u32) -> Result<DvmBlockInfo, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    let mut guard = STATE.lock();
    let state = guard.as_mut().ok_or(DvmBlockError::Unavailable)?;
    let header = state.disk_header(disk)?;
    Ok(DvmBlockInfo {
        generation: header.generation,
        disk_count: header.disk_count(),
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
    disk: u32,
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
        .submit(disk, expected_generation, DvmBlockOperation::Write, sector, data, data_len, fua)
}

pub(crate) fn submit_flush(disk: u32, expected_generation: u64) -> Result<DvmBlockTicket, DvmBlockError> {
    if !try_install() {
        return Err(DvmBlockError::Unavailable);
    }
    STATE
        .lock()
        .as_mut()
        .ok_or(DvmBlockError::Unavailable)?
        .submit(disk, expected_generation, DvmBlockOperation::Flush, 0, &[], 0, false)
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

pub(crate) fn submit_write_with<E>(
    disk: u32,
    expected_generation: u64,
    sector: u64,
    data_len: usize,
    fua: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<Result<DvmBlockTicket, DvmBlockError>, E> {
    if !try_install() {
        return Ok(Err(DvmBlockError::Unavailable));
    }
    let Ok(data_len_u32) = u32::try_from(data_len) else {
        return Ok(Err(DvmBlockError::Invalid));
    };
    let (slot, ptr, generation) = {
        let mut guard = STATE.lock();
        let Some(state) = guard.as_mut() else {
            return Ok(Err(DvmBlockError::Unavailable));
        };
        let header = match state.disk_header(disk) {
            Ok(header) => header,
            Err(err) => return Ok(Err(err)),
        };
        if expected_generation == 0 || expected_generation != header.generation {
            return Ok(Err(DvmBlockError::Revoked));
        }
        let probe = DvmBlockRequest {
            generation: header.generation,
            request_id: 1,
            operation_id: 1,
            operation: DvmBlockOperation::Write,
            flags: if fua { DVM_BLOCK_REQUEST_FLAG_FUA } else { 0 },
            data_slot: 0,
            disk,
            sector,
            data_len: data_len_u32,
        };
        if data_len == 0 || !probe.is_valid_for(header) {
            return Ok(Err(DvmBlockError::Invalid));
        }
        let consumer = load_u64(state.base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire);
        if state.staging_mask != 0
            || !ring_has_space_u64(state.request_producer, consumer, u64::from(DVM_BLOCK_QUEUE_DEPTH))
        {
            return Ok(Err(DvmBlockError::Busy));
        }
        // DVM `valid_request()` requires `request->data_slot == sequence % QUEUE_DEPTH`.
        // Reserve that exact producer slot via `staging_mask`, which blocks other
        // submissions from advancing `request_producer` until this stage ends.
        let slot = (state.request_producer % u64::from(DVM_BLOCK_QUEUE_DEPTH)) as usize;
        if state.pending[slot].is_some() || (state.borrowing_mask & (1u64 << slot)) != 0 {
            return Ok(Err(DvmBlockError::Busy));
        }
        let Some(ptr) = data_slot(state, slot) else {
            return Ok(Err(DvmBlockError::Protocol));
        };
        state.staging_mask |= 1u64 << slot;
        (slot, ptr, header.generation)
    };

    struct WriteStageGuard {
        slot: usize,
        armed: bool,
    }
    impl Drop for WriteStageGuard {
        fn drop(&mut self) {
            if self.armed {
                if let Some(state) = STATE.lock().as_mut() {
                    state.staging_mask &= !(1u64 << self.slot);
                }
            }
        }
    }

    let mut stage = WriteStageGuard { slot, armed: true };
    // SAFETY: `slot` is exclusively reserved by `staging_mask` (neither
    // `submit`, `submit_batch`, nor `try_rebind_signed_epoch_with_key` can
    // touch it) and `data_len <= data_slot_bytes`. `STATE` is not held, so
    // `fill` may safely copy from user memory.
    let slice = unsafe { core::slice::from_raw_parts_mut(ptr, data_len) };
    if let Err(err) = fill(slice) {
        return Err(err);
    }
    stage.armed = false;

    let mut guard = STATE.lock();
    let Some(state) = guard.as_mut() else {
        return Ok(Err(DvmBlockError::Unavailable));
    };
    state.staging_mask &= !(1u64 << slot);
    let header = match state.disk_header(disk) {
        Ok(header) => header,
        Err(err) => return Ok(Err(err)),
    };
    if generation != header.generation {
        return Ok(Err(DvmBlockError::Revoked));
    }
    if nucleus_core::util::fault_injection::should_fail(fault_point_for_operation(
        DvmBlockOperation::Write,
    )) {
        return Ok(Err(DvmBlockError::DeviceFault));
    }
    let consumer = load_u64(state.base, REQUEST_CONSUMER_OFFSET, Ordering::Acquire);
    if !ring_has_space_u64(state.request_producer, consumer, u64::from(DVM_BLOCK_QUEUE_DEPTH))
        || slot != (state.request_producer % u64::from(DVM_BLOCK_QUEUE_DEPTH)) as usize
        || state.pending[slot].is_some()
        || (state.borrowing_mask & (1u64 << slot)) != 0
    {
        return Ok(Err(DvmBlockError::Busy));
    }
    let request_id = state.next_request_id;
    let Some(next_request_id) = request_id.checked_add(1) else {
        return Ok(Err(DvmBlockError::Revoked));
    };
    let operation_id = state.next_operation_id;
    let Some(next_operation_id) = operation_id.checked_add(1) else {
        return Ok(Err(DvmBlockError::Revoked));
    };
    let request = DvmBlockRequest {
        generation: header.generation,
        request_id,
        operation_id,
        operation: DvmBlockOperation::Write,
        flags: if fua { DVM_BLOCK_REQUEST_FLAG_FUA } else { 0 },
        data_slot: slot as u32,
        disk,
        sector,
        data_len: data_len_u32,
    };
    if !request.is_valid_for(header) {
        return Ok(Err(DvmBlockError::Invalid));
    }
    let Some(request_destination) = request_record(state, state.request_producer) else {
        return Ok(Err(DvmBlockError::Protocol));
    };
    state.next_request_id = next_request_id;
    state.next_operation_id = next_operation_id;
    state.pending[slot] = Some(PendingRequest {
        request,
        completion: None,
        cancelled: false,
        inject_device_fault: false,
    });
    let record = request.encode();
    write_record(request_destination, &record);
    state.request_producer += 1;
    store_u64(
        state.base,
        REQUEST_PRODUCER_OFFSET,
        state.request_producer,
        // ORDERING: Release publishes data-slot bytes (written during staging)
        // and request record ahead of the DVM's Acquire load of producer.
        Ordering::Release,
    );
    state.signal_request();
    Ok(Ok(DvmBlockTicket {
        generation: header.generation,
        request_id,
        data_slot: slot as u32,
    }))
}

/// Drain completions once, borrow the completed data slot outside `STATE` so
/// the caller can copy directly to userspace with no staging `Vec` or zero-fill,
/// and release the slot on success. On `DeviceFault`/`Unsupported`/`Completed(0)`
/// the slot is finished inside the single initial lock trip.
pub(crate) fn collect_with<E>(
    ticket: DvmBlockTicket,
    expected_len: usize,
    consume: impl FnOnce(&[u8]) -> Result<(), E>,
) -> Result<Result<DvmBlockPoll, DvmBlockError>, E> {
    enum Plan {
        CompletedZero,
        CopyRead { slot: usize, ptr: *const u8, len: usize },
    }
    let plan = {
        let mut guard = STATE.lock();
        let Some(state) = guard.as_mut() else {
            return Ok(Err(DvmBlockError::Unavailable));
        };
        if ticket.generation != state.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Ok(Err(DvmBlockError::Revoked));
        }
        if let Err(err) = state.drain_completions() {
            return Ok(Err(err));
        }
        let slot = ticket.data_slot as usize;
        let Some(pending) = state.pending[slot] else {
            return Ok(Err(DvmBlockError::Revoked));
        };
        if pending.request.request_id != ticket.request_id {
            return Ok(Err(DvmBlockError::Revoked));
        }
        if pending.cancelled {
            return Ok(Err(DvmBlockError::Cancelled));
        }
        if (state.borrowing_mask & (1u64 << slot)) != 0 {
            return Ok(Err(DvmBlockError::Busy));
        }
        let Some(completion) = pending.completion else {
            return Ok(Ok(DvmBlockPoll::Pending));
        };
        match completion.status {
            DvmBlockCompletionStatus::IoError => {
                state.pending[slot] = None;
                drop(guard);
                wake_waiters();
                return Ok(Err(DvmBlockError::DeviceFault));
            }
            DvmBlockCompletionStatus::Unsupported => {
                state.pending[slot] = None;
                drop(guard);
                wake_waiters();
                return Ok(Err(DvmBlockError::Unsupported));
            }
            DvmBlockCompletionStatus::Success => {
                if matches!(pending.request.operation, DvmBlockOperation::Read) {
                    let len = pending.request.data_len as usize;
                    if expected_len != len {
                        return Ok(Err(DvmBlockError::Invalid));
                    }
                    let Some(ptr) = data_slot(state, slot) else {
                        return Ok(Err(DvmBlockError::Protocol));
                    };
                    state.borrowing_mask |= 1u64 << slot;
                    Plan::CopyRead { slot, ptr: ptr.cast_const(), len }
                } else if expected_len == 0 {
                    state.pending[slot] = None;
                    Plan::CompletedZero
                } else {
                    return Ok(Err(DvmBlockError::Invalid));
                }
            }
        }
    };

    match plan {
        Plan::CompletedZero => {
            wake_waiters();
            Ok(Ok(DvmBlockPoll::Completed(0)))
        }
        Plan::CopyRead { slot, ptr, len } => {
            struct CollectBorrowGuard {
                slot: usize,
                armed: bool,
            }
            impl Drop for CollectBorrowGuard {
                fn drop(&mut self) {
                    if self.armed {
                        if let Some(state) = STATE.lock().as_mut() {
                            state.borrowing_mask &= !(1u64 << self.slot);
                        }
                    }
                }
            }
            let mut borrow = CollectBorrowGuard { slot, armed: true };
            // SAFETY: `slot` is pinned by `borrowing_mask` (`cancel`, `finish`,
            // and `try_rebind_signed_epoch_with_key` refuse to drop/reuse it),
            // and `len == pending.request.data_len <= data_slot_bytes`.
            let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
            if let Err(err) = consume(slice) {
                return Err(err);
            }
            borrow.armed = false;
            let released = {
                let mut guard = STATE.lock();
                if let Some(state) = guard.as_mut() {
                    state.borrowing_mask &= !(1u64 << slot);
                    if let Some(pending) = state.pending[slot]
                        && state.geometry.generation == ticket.generation
                        && pending.request.request_id == ticket.request_id
                    {
                        state.pending[slot] = None;
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            };
            if released {
                wake_waiters();
            }
            Ok(Ok(DvmBlockPoll::Completed(len)))
        }
    }
}

pub(crate) fn cancel(ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
    let result = {
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(DvmBlockError::Unavailable)?;
        if ticket.generation == state.geometry.generation
            && ticket.data_slot < DVM_BLOCK_QUEUE_DEPTH
            && state.borrowing_mask & (1u64 << ticket.data_slot) != 0
            && state.pending[ticket.data_slot as usize]
                .is_some_and(|pending| pending.request.request_id == ticket.request_id)
        {
            return Err(DvmBlockError::Busy);
        }
        state.cancel(ticket)
    };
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
    let result = {
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(DvmBlockError::Unavailable)?;
        if ticket.generation == state.geometry.generation
            && ticket.data_slot < DVM_BLOCK_QUEUE_DEPTH
            && state.borrowing_mask & (1u64 << ticket.data_slot) != 0
            && state.pending[ticket.data_slot as usize]
                .is_some_and(|pending| pending.request.request_id == ticket.request_id)
        {
            return Err(DvmBlockError::Busy);
        }
        state.finish(ticket)
    };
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
    WAITERS.wake_all(crate::multitask::wake_task);
}

fn block_ring_interrupt(_vector: u8) {
    IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    // ORDERING: Release sets the hint before wake_all's paired fence and waiter sweep.
    IRQ_PENDING.store(true, Ordering::Release);
    if WAITERS.wake_all(crate::multitask::wake_task) {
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
    let start = ring_entry_start(
        offset,
        sequence,
        u64::from(DVM_BLOCK_QUEUE_DEPTH),
        DVM_BLOCK_RECORD_BYTES as u64,
        state.geometry.region_bytes,
    )?;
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
    if (base as usize).is_multiple_of(8) {
        let words = base.cast::<u64>();
        for (idx, chunk) in bytes.chunks_exact_mut(8).enumerate() {
            // SAFETY: `base` is an 8-byte aligned ring_record() pointer and each word lies inside the 64-byte record.
            let word = unsafe { core::ptr::read_volatile(words.add(idx)) };
            chunk.copy_from_slice(&word.to_ne_bytes());
        }
        return bytes;
    }
    for (offset, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: `base` is a ring_record() pointer and `offset < DVM_BLOCK_RECORD_BYTES`, so the read stays inside the 64-byte
        // record within the aperture; volatile because the DVM writes completion records.
        *byte = unsafe { core::ptr::read_volatile(base.add(offset)) };
    }
    bytes
}

fn write_record(base: *mut u8, bytes: &[u8; DVM_BLOCK_RECORD_BYTES]) {
    if (base as usize).is_multiple_of(8) {
        let words = base.cast::<u64>();
        for (idx, chunk) in bytes.chunks_exact(8).enumerate() {
            let word = u64::from_ne_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            // SAFETY: `base` is an 8-byte aligned ring_record() pointer; the record slot is free and only this STATE holder
            // writes request records, before the Release producer publication.
            unsafe { core::ptr::write_volatile(words.add(idx), word) };
        }
        return;
    }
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
#[cfg(test)]
#[path = "dvm_block/ticket_reuse_tests.rs"]
mod ticket_reuse_tests;
#[cfg(test)]
mod batch_tests {
    use super::*;
    use alloc::vec;
    use driver_domain_protocol::{
        DVM_BLOCK_FEATURE_FLUSH, DVM_BLOCK_FEATURE_FUA, DVM_BLOCK_FLAG_DVM_READY,
    };

    fn batch_test_state() -> (alloc::vec::Vec<u64>, alloc::vec::Vec<u32>, DvmBlockState) {
        let mut aperture = vec![0_u64; DVM_BLOCK_APERTURE_BYTES as usize / 8];
        let mut registers = vec![0_u32; (IVSHMEM_DOORBELL_OFFSET + core::mem::size_of::<u32>()) / 4];
        let mut header = DvmBlockHeader::new(
            7,
            1024 * 1024,
            4096,
            4096,
            DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA,
        )
        .with_epoch_signature([0x5a; 64]);
        header.flags |= DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                aperture.as_mut_ptr().cast::<u8>(),
                core::mem::size_of_val(aperture.as_slice()),
            )
        };
        bytes[..DVM_BLOCK_HEADER_RECORD_BYTES].copy_from_slice(&header.encode());
        let state = DvmBlockState::new(
            aperture.as_mut_ptr().cast::<u8>(),
            registers.as_mut_ptr().cast::<u8>(),
            header,
        );
        (aperture, registers, state)
    }

    fn read_req(sector: u64, data_len: u32) -> DvmBlockBatchRequest<'static> {
        DvmBlockBatchRequest {
            disk: 0,
            expected_generation: 7,
            operation: DvmBlockOperation::Read,
            sector,
            data: &[],
            data_len,
            fua: false,
        }
    }

    #[test]
    fn submit_batch_empty_and_len_mismatch_are_non_mutating() {
        let (aperture, registers, mut state) = batch_test_state();
        let before = aperture.clone();
        let mut empty = [];
        assert_eq!(state.submit_batch(&[], &mut empty), Ok(0));
        assert_eq!(state.request_producer, 0);
        assert_eq!(registers[IVSHMEM_DOORBELL_OFFSET / 4], 0);
        assert_eq!(aperture, before);

        let reqs = [read_req(8, 4096)];
        assert_eq!(state.submit_batch(&reqs, &mut empty), Err(DvmBlockError::Invalid));
        assert_eq!(state.request_producer, 0);
        assert_eq!(state.next_request_id, 1);
        assert_eq!(registers[IVSHMEM_DOORBELL_OFFSET / 4], 0);
        assert_eq!(aperture, before);
    }

    #[test]
    fn zero_copy_stage_and_borrow_guard_slot_lifetime() {
        let (_aperture, _registers, mut state) = batch_test_state();
        state.staging_mask |= 1u64 << 0;
        // Staged slot cannot be claimed by submit/submit_batch or rebound.
        assert_eq!(
            state.submit(0, 7, DvmBlockOperation::Read, 0, &[], 4096, false),
            Err(DvmBlockError::Busy)
        );
        assert!(!try_rebind_signed_epoch_with_key(&mut state, [0u8; 32]));
        state.staging_mask = 0;

        // Read completion pinned in borrowing_mask blocks cancel/finish/rebind.
        let ticket = state
            .submit(0, 7, DvmBlockOperation::Read, 0, &[], 4096, false)
            .unwrap();
        let completion = DvmBlockCompletion {
            generation: 7,
            request_id: ticket.request_id,
            operation_id: 0,
            status: DvmBlockCompletionStatus::Success,
            data_slot: ticket.data_slot,
            completed_bytes: 4096,
            durable_through_operation_id: 0,
        };
        let slot = ticket.data_slot as usize;
        assert!(!ticket::accept_completion(state.pending[slot].as_mut().unwrap(), completion));
        state.borrowing_mask |= 1u64 << slot;
        assert!(!try_rebind_signed_epoch_with_key(&mut state, [0u8; 32]));
        let prev = STATE.lock().replace(state);
        assert_eq!(cancel(ticket), Err(DvmBlockError::Busy));
        assert_eq!(finish(ticket), Err(DvmBlockError::Busy));
        assert_eq!(
            collect_with::<()>(ticket, 4096, |_| Ok(())),
            Ok(Err(DvmBlockError::Busy))
        );
        // Clearing borrowing_mask lets a failed consume keep pending intact,
        // and a subsequent successful consume releases the slot.
        STATE.lock().as_mut().unwrap().borrowing_mask = 0;
        assert_eq!(collect_with(ticket, 4096, |_| Err(42i32)), Err(42));
        assert_eq!(STATE.lock().as_ref().unwrap().borrowing_mask, 0);
        assert!(STATE.lock().as_ref().unwrap().pending[slot].is_some());
        assert_eq!(
            collect_with::<()>(ticket, 4096, |bytes| {
                assert_eq!(bytes.len(), 4096);
                Ok(())
            }),
            Ok(Ok(DvmBlockPoll::Completed(4096)))
        );
        assert!(STATE.lock().as_ref().unwrap().pending[slot].is_none());
        // Verify write staging pins the exact producer slot and refuses busy slots
        // instead of allocating an out-of-sequence `data_slot` (which DVM rejects).
        STATE.lock().as_mut().unwrap().pending[1] = Some(PendingRequest {
            request: DvmBlockRequest {
                generation: 7,
                request_id: 99,
                operation_id: 0,
                operation: DvmBlockOperation::Read,
                flags: 0,
                data_slot: 1,
                disk: 0,
                sector: 0,
                data_len: 4096,
            },
            completion: None,
            cancelled: false,
            inject_device_fault: false,
        });
        assert_eq!(
            submit_write_with::<()>(0, 7, 0, 4096, false, |_| Ok(())),
            Ok(Err(DvmBlockError::Busy))
        );
        STATE.lock().as_mut().unwrap().pending[1] = None;
        *STATE.lock() = prev;
    }

    #[test]
    fn submit_batch_publishes_mixed_ops_with_one_producer_advance_and_doorbell() {
        let (_aperture, registers, mut state) = batch_test_state();
        let payload = [0xab_u8; 4096];
        let reqs = [
            read_req(0, 4096),
            read_req(8, 4096),
            DvmBlockBatchRequest {
                disk: 0,
                expected_generation: 7,
                operation: DvmBlockOperation::Write,
                sector: 16,
                data: &payload,
                data_len: 4096,
                fua: true,
            },
            DvmBlockBatchRequest {
                disk: 0,
                expected_generation: 7,
                operation: DvmBlockOperation::Flush,
                sector: 0,
                data: &[],
                data_len: 0,
                fua: false,
            },
        ];
        let mut tickets = [DvmBlockTicket { generation: 0, request_id: 0, data_slot: 0 }; 4];
        assert_eq!(state.submit_batch(&reqs, &mut tickets), Ok(4));
        assert_eq!(state.request_producer, 4);
        assert_eq!(load_u64(state.base, REQUEST_PRODUCER_OFFSET, Ordering::Acquire), 4);
        assert_eq!(
            registers[IVSHMEM_DOORBELL_OFFSET / 4],
            ivshmem_doorbell_value(BLOCK_DVM_PEER_ID, BLOCK_DVM_REQUEST_VECTOR_INDEX).to_le()
        );
        assert_eq!(state.next_request_id, 5);
        assert_eq!(state.next_operation_id, 3);

        for idx in 0..4_u64 {
            assert_eq!(tickets[idx as usize].generation, 7);
            assert_eq!(tickets[idx as usize].request_id, idx + 1);
            assert_eq!(tickets[idx as usize].data_slot, idx as u32);
            let rec_ptr = request_record(&state, idx).expect("record pointer");
            let decoded = DvmBlockRequest::decode(&read_record(rec_ptr)).expect("valid wire record");
            assert_eq!(decoded.request_id, idx + 1);
            assert_eq!(decoded.data_slot, idx as u32);
            match idx {
                0 => {
                    assert_eq!(decoded.operation, DvmBlockOperation::Read);
                    assert_eq!(decoded.operation_id, 0);
                    assert_eq!(decoded.sector, 0);
                }
                1 => {
                    assert_eq!(decoded.operation, DvmBlockOperation::Read);
                    assert_eq!(decoded.operation_id, 0);
                    assert_eq!(decoded.sector, 8);
                }
                2 => {
                    assert_eq!(decoded.operation, DvmBlockOperation::Write);
                    assert_eq!(decoded.operation_id, 1);
                    assert_eq!(decoded.flags, DVM_BLOCK_REQUEST_FLAG_FUA);
                    let slot_ptr = data_slot(&state, 2).expect("write data slot");
                    let written = unsafe { core::slice::from_raw_parts(slot_ptr, 4096) };
                    assert_eq!(written, &payload);
                }
                3 => {
                    assert_eq!(decoded.operation, DvmBlockOperation::Flush);
                    assert_eq!(decoded.operation_id, 2);
                    assert_eq!(decoded.data_len, 0);
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn submit_batch_is_atomic_on_error_and_respects_fault_injection() {
        let (aperture, registers, mut state) = batch_test_state();
        let before = aperture.clone();
        let mut tickets = [DvmBlockTicket { generation: 0, request_id: 0, data_slot: 0 }; 2];

        // Second item has a stale generation: zero side effects.
        let mut stale = [read_req(0, 4096), read_req(8, 4096)];
        stale[1].expected_generation = 6;
        assert_eq!(state.submit_batch(&stale, &mut tickets), Err(DvmBlockError::Revoked));
        assert_eq!(state.request_producer, 0);
        assert_eq!(state.next_request_id, 1);
        assert_eq!(registers[IVSHMEM_DOORBELL_OFFSET / 4], 0);
        assert_eq!(aperture, before);

        // Non-flush fault injection rejects the entire batch without mutation.
        let valid = [read_req(0, 4096), read_req(8, 4096)];
        let mut calls = 0;
        let err = state.submit_batch_with_fault_decision(&valid, &mut tickets, |op| {
            calls += 1;
            matches!(op, DvmBlockOperation::Read) && calls == 2
        });
        assert_eq!(err, Err(DvmBlockError::DeviceFault));
        assert_eq!(state.request_producer, 0);
        assert_eq!(state.next_request_id, 1);
        assert_eq!(registers[IVSHMEM_DOORBELL_OFFSET / 4], 0);
        assert_eq!(aperture, before);

        // Flush fault injection still submits so completion observes IoError.
        let flush_batch = [
            read_req(0, 4096),
            DvmBlockBatchRequest {
                disk: 0,
                expected_generation: 7,
                operation: DvmBlockOperation::Flush,
                sector: 0,
                data: &[],
                data_len: 0,
                fua: false,
            },
        ];
        assert_eq!(
            state.submit_batch_with_fault_decision(&flush_batch, &mut tickets, |op| {
                matches!(op, DvmBlockOperation::Flush)
            }),
            Ok(2)
        );
        assert_eq!(state.request_producer, 2);
        assert!(state.pending[1].as_ref().expect("pending flush").inject_device_fault);
        assert!(!state.pending[0].as_ref().expect("pending read").inject_device_fault);

        // Insufficient ring space (depth - 1 free slots after consumer at 0).
        let big_reqs = [read_req(0, 4096); QUEUE_DEPTH];
        let mut big_tickets = [DvmBlockTicket { generation: 0, request_id: 0, data_slot: 0 }; QUEUE_DEPTH];
        assert_eq!(state.submit_batch(&big_reqs, &mut big_tickets), Err(DvmBlockError::Busy));
        assert_eq!(state.request_producer, 2);
        assert_eq!(state.next_request_id, 3);
    }

    #[test]
    fn req_doorbell_suppressed_only_skips_for_exact_one() {
        let (_aperture, mut registers, state) = batch_test_state();
        state.signal_request();
        assert_eq!(
            registers[IVSHMEM_DOORBELL_OFFSET / 4],
            ivshmem_doorbell_value(BLOCK_DVM_PEER_ID, BLOCK_DVM_REQUEST_VECTOR_INDEX).to_le()
        );
        registers[IVSHMEM_DOORBELL_OFFSET / 4] = 0;
        unsafe {
            AtomicU32::from_ptr(
                state.base.add(DVM_BLOCK_REQ_DOORBELL_SUPPRESSED_OFFSET).cast::<u32>(),
            )
            .store(1, Ordering::Release);
        }
        state.signal_request();
        assert_eq!(registers[IVSHMEM_DOORBELL_OFFSET / 4], 0);
        unsafe {
            AtomicU32::from_ptr(
                state.base.add(DVM_BLOCK_REQ_DOORBELL_SUPPRESSED_OFFSET).cast::<u32>(),
            )
            .store(2, Ordering::Release);
        }
        state.signal_request();
        assert_eq!(
            registers[IVSHMEM_DOORBELL_OFFSET / 4],
            ivshmem_doorbell_value(BLOCK_DVM_PEER_ID, BLOCK_DVM_REQUEST_VECTOR_INDEX).to_le()
        );
        registers[IVSHMEM_DOORBELL_OFFSET / 4] = 0;
        state.signal_request_always();
        assert_eq!(
            registers[IVSHMEM_DOORBELL_OFFSET / 4],
            ivshmem_doorbell_value(BLOCK_DVM_PEER_ID, BLOCK_DVM_REQUEST_VECTOR_INDEX).to_le()
        );
    }

    #[test]
    fn cmp_sleep_guard_tracks_nested_waiters() {
        let (_aperture, _registers, state) = batch_test_state();
        let prev = APERTURE_BASE.swap(state.base, Ordering::AcqRel);
        write_cmp_doorbell_suppressed(1);
        let g1 = arm_cmp_sleep();
        assert_eq!(load_u32(state.base, DVM_BLOCK_CMP_DOORBELL_SUPPRESSED_OFFSET, Ordering::Acquire), 0);
        let g2 = arm_cmp_sleep();
        drop(g1);
        assert_eq!(load_u32(state.base, DVM_BLOCK_CMP_DOORBELL_SUPPRESSED_OFFSET, Ordering::Acquire), 0);
        drop(g2);
        assert_eq!(load_u32(state.base, DVM_BLOCK_CMP_DOORBELL_SUPPRESSED_OFFSET, Ordering::Acquire), 1);
        APERTURE_BASE.store(prev, Ordering::Release);
    }
}
// RING3-MIGRATION-REFERENCE END: storage-DVM block transport substrate.
