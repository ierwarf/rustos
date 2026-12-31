//! Bounded DVM GPU render RPC transport (`RSDVMGR1`).
//!
//! - **Owner:** `kernel-io-manager` owns ring mechanics and slot custody; the
//!   Linux DVM render worker owns the virtio-gpu device; the compat render node
//!   owns the application-visible ioctl surface.
//! - **Boundary:** every header, cursor, completion record and response byte
//!   the DVM writes is untrusted. RustOS never gives the DVM a pointer.
//! - **Lifecycle:** install maps the fixed aperture and publishes
//!   `RUSTOS_READY`; each call owns one heap slot and one pending entry until
//!   its completion (or, after a timeout, until the late completion) arrives.
//! - **Concurrency:** one spin lock guards cursors, slots and tables with no
//!   sleeping under it. Request payload fills and response consumption (at
//!   most one 1 MiB slot each) run through caller closures outside the spin
//!   lock while the slot stays exclusively reserved (`PendingState::Staging`
//!   before publication, `PendingState::Done` before release). The interrupt
//!   only counts and wakes registered waiters; completions are drained by the
//!   waiting tasks. A submitter may keep several calls outstanding
//!   (`submit_for_generation`/`wait_for_generation`).
//! - **Failure:** a timed-out call keeps its slot reserved so a late worker
//!   write can never land in a reused slot; malformed or unmatched completions
//!   are dropped and counted, never trusted.
//! - **Forbidden:** policy (which process may open a render node, how many
//!   contexts) belongs to Ring3; this module admits any caller of its API.
//! - **Evidence:** unit tests below and `kvm-smoke --dvm-gpu-rpc`.
use alloc::collections::VecDeque;
#[cfg(not(test))]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use driver_domain_protocol::{
    DVM_GPU_RPC_CTX_RING_COUNT, DVM_GPU_RPC_CTX_RING_DEPTH, DVM_GPU_RPC_FLAG_CTX_RINGS,
    DVM_GPU_RPC_FLAG_DVM_READY, DVM_GPU_RPC_FLAG_POOL_READY, DVM_GPU_RPC_FLAG_POOL_SIM,
    DVM_GPU_RPC_FLAG_RUSTOS_READY, DVM_GPU_RPC_OP_BO_UNSHARE, DVM_GPU_RPC_OP_CTX_RING_ATTACH,
    DVM_GPU_RPC_OP_CTX_RING_DETACH, DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION,
    DVM_GPU_RPC_TRANSPORT_POOL_OFFSET, DVM_GPU_RPC_TRANSPORT_RUSTOS_EPOCH_OFFSET,
    DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET, DvmGpuPoolDescriptor, DVM_GPU_RPC_NO_SLOT,
    DVM_GPU_RPC_OP_EXECBUFFER, DVM_GPU_RPC_OP_FENCE_SIGNAL, DVM_GPU_RPC_OP_PRIME_EXPORT,
    DVM_GPU_RPC_OP_PRIME_RELEASE, DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE,
    DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES,
    DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET, DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET,
    DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET,
    DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET,
    DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET, DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET,
    DVM_GPU_RPC_TRANSPORT_HEADER_BYTES, DVM_GPU_RPC_TRANSPORT_RECORD_BYTES,
    DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET,
    DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET, DVM_GPU_RPC_TRANSPORT_REQUEST_PRODUCER_OFFSET,
    DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET, DVM_GPU_RPC_TRANSPORT_RING_DEPTH,
    DVM_GPU_RPC_TRANSPORT_SLOT_BYTES, DVM_GPU_RPC_TRANSPORT_SLOT_COUNT, DvmGpuRpcCompletion,
    DvmGpuRpcRequest, DvmGpuRpcTransportHeader, dvm_gpu_rpc_ctx_ring_offset,
    dvm_gpu_rpc_ring_entry_offset, dvm_gpu_rpc_slot_offset,
};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

mod ctx_ring;
mod custody;
mod wait;
pub use ctx_ring::{CtxInlineIoctl, CtxRing};
use super::dvm_cursor::{outstanding_u64, ring_has_space_u64};
use custody::{FenceEntry, FenceState, PendingState, ReplyKey, observe_cursor, publish_cursor};
use wait::{AdaptivePoll, FenceWaiters, publish_irq, with_irq_recheck};

use crate::io::ivshmem::visit_ivshmem_devices;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
const DOORBELL_REGISTER: usize = 12;
const POSITION_REGISTER: usize = 8;
const REGISTER_BYTES: usize = DOORBELL_REGISTER + size_of::<u32>();
/// ivshmem doorbell value: peer 1 (the DVM), vector 0.
const PEER_1_VECTOR_0: u32 = 1 << 16;

const PENDING_ENTRIES: usize = DVM_GPU_RPC_TRANSPORT_RING_DEPTH as usize;
const _: () = assert!(PENDING_ENTRIES == 64);
const FENCE_ENTRIES: usize = 256;
const FENCE_WORDS: usize = FENCE_ENTRIES / 64;
const _: () = assert!(FENCE_ENTRIES.is_multiple_of(64));
const ALL_SLOTS: u64 = (1u64 << DVM_GPU_RPC_TRANSPORT_SLOT_COUNT) - 1;
/// Ordinary operations finish in microseconds to milliseconds; the bound only
/// stops a dead worker from wedging an application thread forever.
pub(crate) const CALL_TIMEOUT_NANOS: u64 = 30_000_000_000;
/// Bounded adaptive poll windows before parking in `sleep_slice`.
/// Fast RPCs and short fences avoid scheduler block/RTC/HLT round-trips and
/// 4 ms quantum reschedule tails, while slow waits decay back to `min_ns` and
/// park immediately.
const POLL_PAUSE_ITERS: usize = 4;
const ADAPTIVE_POLL_MIN_NANOS: u64 = 16_000;
const ADAPTIVE_POLL_INITIAL_NANOS: u64 = 64_000;
const RPC_POLL_MAX_NANOS: u64 = 180_000;
const FENCE_POLL_MAX_NANOS: u64 = 240_000;

static RPC_POLL: AdaptivePoll =
    AdaptivePoll::new(ADAPTIVE_POLL_INITIAL_NANOS, ADAPTIVE_POLL_MIN_NANOS, RPC_POLL_MAX_NANOS);
static FENCE_POLL: AdaptivePoll =
    AdaptivePoll::new(ADAPTIVE_POLL_INITIAL_NANOS, ADAPTIVE_POLL_MIN_NANOS, FENCE_POLL_MAX_NANOS);
/// Linux `EPROTO`, an impossible grant for a live exact request.
const EPROTO_STATUS: i32 = 71;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuRpcError {
    /// No installed aperture, or the worker has not published readiness.
    Unavailable,
    /// The request is outside the protocol's bounds.
    Invalid,
    /// The call did not complete in time; its slot stays reserved.
    Timeout,
    /// Peer state violated the protocol.
    Protocol,
    /// No fence credit; no submit was published.
    NoFenceCredit,
}

/// Error returned by zero-bounce slot fill/consume transport calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuRpcClosureError<E> {
    Rpc(GpuRpcError),
    Caller(E),
}

/// One completed operation. `status` is the negated Linux errno the DVM's
/// real ioctl returned (0 = success).
#[derive(Clone, Copy, Debug)]
pub struct GpuRpcReply {
    pub ticket: u64,
    pub status: i32,
    pub payload_bytes: usize,
    pub results: [u64; 12],
}

#[derive(Clone, Copy)]
struct Pending {
    state: PendingState,
    ticket: u64,
    op: u16,
    context: u32,
    slot: u32,
    generation: u64,
    fence: Option<usize>,
    completion: Option<DvmGpuRpcCompletion>,
}

impl Pending {
    const FREE: Self =
        Self { state: PendingState::Free, ticket: 0, op: 0, context: 0, slot: DVM_GPU_RPC_NO_SLOT, generation: 0, fence: None, completion: None };
}

/// Cross-domain aperture access. Production uses a mapped BAR; tests use host
/// memory with a scripted peer.
struct Aperture {
    base: *mut u8,
}

// SAFETY: the pointer names a kernel-lifetime mapping; all shared words are
// accessed through atomics or under the state lock.
unsafe impl Send for Aperture {}

impl Aperture {
    fn word32(&self, offset: usize) -> &AtomicU32 {
        // SAFETY: header offsets are 4-aligned and inside the 4 KiB header.
        unsafe { &*self.base.add(offset).cast::<AtomicU32>() }
    }

    fn word64(&self, offset: usize) -> &AtomicU64 {
        // SAFETY: header offsets are 8-aligned and inside the 4 KiB header.
        unsafe { &*self.base.add(offset).cast::<AtomicU64>() }
    }

    fn slot_ptr(&self, slot: u32) -> *mut u8 {
        debug_assert!(slot < DVM_GPU_RPC_TRANSPORT_SLOT_COUNT);
        // SAFETY: slot < SLOT_COUNT, and the data heap lies inside the aperture.
        unsafe { self.base.add(dvm_gpu_rpc_slot_offset(slot) as usize) }
    }

    fn request_entry(&self, cursor: u64) -> *mut u8 {
        let offset = dvm_gpu_rpc_ring_entry_offset(DVM_GPU_RPC_TRANSPORT_REQUEST_RING_OFFSET, cursor);
        // SAFETY: entry offsets are bounded by the ring geometry.
        unsafe { self.base.add(offset as usize) }
    }

    fn completion_entry(&self, cursor: u64) -> *const u8 {
        let offset = dvm_gpu_rpc_ring_entry_offset(DVM_GPU_RPC_TRANSPORT_COMPLETION_RING_OFFSET, cursor);
        // SAFETY: entry offsets are bounded by the ring geometry.
        unsafe { self.base.add(offset as usize) }
    }
}

struct Doorbell {
    registers: *mut u8,
}

// SAFETY: permanent uncached BAR0 mapping used only through volatile writes.
unsafe impl Send for Doorbell {}

impl Doorbell {
    fn ring_if_needed(&self, aperture: &Aperture) {
        if !super::dvm_doorbell::should_ring_after_publish(
            aperture.word32(DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET),
        ) {
            return;
        }
        // SAFETY: fixed aligned peer/vector register inside the mapped BAR0.
        unsafe { self.registers.add(DOORBELL_REGISTER).cast::<u32>().write_volatile(PEER_1_VECTOR_0.to_le()) };
    }
}

struct Inner {
    aperture: Aperture,
    doorbell: Option<Doorbell>,
    request_producer: u64,
    completion_consumer: u64,
    free_slots: u64,
    next_ticket: u64,
    pending: [Pending; PENDING_ENTRIES],
    /// Occupied-slot bitmap mirroring `pending[i].state != PendingState::Free`
    /// so `free_pending()` is O(1) and `accept()` scans only live entries.
    pending_used: u64,
    fences: [FenceEntry; FENCE_ENTRIES],
    /// Occupied-slot bitmap mirroring `fences[i].state != FenceState::Free` so
    /// reserve is O(1) and signal/retire/poll/context-release are O(active).
    fence_used: [u64; FENCE_WORDS],
    active_fences: usize,
    dropped_completions: u64,
}

static STATE: TrackedSpinLock<Option<Inner>, { LockClass::DvmGpuRpcState as u8 }> =
    TrackedSpinLock::new(None);
static INSTALLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Lock-free copies of the permanent BAR0 doorbell and BAR2 aperture pointers
/// so per-context SPSC rings never acquire the global `STATE` lock.
static DOORBELL_REGS: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static APERTURE_BASE: core::sync::atomic::AtomicPtr<u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());
static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
/// Task ids parked in `wait`, one per pending entry; the interrupt wakes them.
static WAITERS: [AtomicU64; PENDING_ENTRIES] = [const { AtomicU64::new(0) }; PENDING_ENTRIES];
/// Bitmap of `WAITERS` slots with a potentially non-zero task id.
static WAITERS_MASK: AtomicU64 = AtomicU64::new(0);
/// Lock-free mirrors of completion consumption so adaptive poll loops avoid
/// acquiring `STATE.try_lock()` until a completion arrives or another waiter
/// drains the ring.
static COMPLETION_CONSUMER: AtomicU64 = AtomicU64::new(0);
static DRAIN_SEQ: AtomicU64 = AtomicU64::new(0);
/// Lock-free mirror of `Inner::active_fences` on the global `STATE` so
/// `fence_release` and `fence_release_context` skip `STATE.lock()` when no
/// fences are active (e.g., closing thousands of render contexts with zero
/// pending execbuffers).
#[cfg(not(test))]
static ACTIVE_FENCES: AtomicUsize = AtomicUsize::new(0);
static FENCE_WAITERS: FenceWaiters<64> = FenceWaiters::new();
static FENCE_WAITERS_SATURATED: AtomicU64 = AtomicU64::new(0);

fn record_fence_waiter_saturated() {
    let total = FENCE_WAITERS_SATURATED.fetch_add(1, Ordering::Relaxed) + 1;
    if total == 1 || (total.is_power_of_two() && total <= 1024) {
        nucleus_core::debug::write_debugcon_only_line(
            alloc::format!("dvm-gpu-rpc: fence waiters saturated total={total}").as_bytes(),
        );
    }
}

const WAIT_SLICE_NANOS: u64 = 20_000_000;
const SATURATED_WAIT_SLICE_NANOS: u64 = 250_000;

#[inline]
const fn fence_wait_slice_nanos(armed: bool) -> u64 {
    if armed {
        WAIT_SLICE_NANOS
    } else {
        SATURATED_WAIT_SLICE_NANOS
    }
}
/// Count of tasks parked in `sleep_slice()` or holding a `FenceWaitGuard`
/// awaiting a GPU RPC MSI-X interrupt. While zero, RustOS publishes `1` to
/// `CMP_DOORBELL_SUPPRESSED_OFFSET` so the DVM skips `write(uio_fd)` doorbells
/// for both control-ring and per-context-ring completions.
static CMP_SLEEPERS: TrackedSpinLock<u32, { LockClass::DvmGpuRpcCmpSuppress as u8 }> =
    TrackedSpinLock::new(0);

#[inline]
fn cmp_suppress_word<'a>() -> Option<&'a AtomicU32> {
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    // SAFETY: permanent aperture mapping; offset is 4-aligned inside header.
    Some(unsafe {
        &*base
            .add(DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET)
            .cast::<AtomicU32>()
    })
}

#[inline]
fn write_cmp_doorbell_suppressed(value: u32) {
    if let Some(word) = cmp_suppress_word() {
        word.store(value, Ordering::Release);
    }
}

struct CmpSleepGuard {
    armed: bool,
}

impl CmpSleepGuard {
    const fn empty() -> Self {
        Self { armed: false }
    }
}

fn arm_cmp_sleep() -> CmpSleepGuard {
    let mut sleepers = CMP_SLEEPERS.lock();
    super::dvm_doorbell::enter_cmp_sleep(
        &mut sleepers,
        cmp_suppress_word(),
        &IRQ_COUNT,
        "dvm-gpu-rpc: cmp sleeper overflow",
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

const fn fixed_shared_bar_shape(is_io: bool, prefetchable: bool, size: u64) -> bool {
    !is_io && prefetchable && size == DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES
}

impl Inner {
    fn new(aperture: Aperture, doorbell: Option<Doorbell>, header: &DvmGpuRpcTransportHeader) -> Self {
        Self {
            aperture,
            doorbell,
            // The DVM may already have run; start from the kernel-validated
            // cursors so a backlog from a prior generation is never replayed.
            request_producer: header.request_producer,
            completion_consumer: header.completion_producer,
            free_slots: ALL_SLOTS,
            next_ticket: 1,
            pending: [Pending::FREE;
                PENDING_ENTRIES],
            pending_used: 0,
            fences: [FenceEntry::FREE; FENCE_ENTRIES],
            fence_used: [0; FENCE_WORDS],
            active_fences: 0,
            dropped_completions: 0,
        }
    }

    fn flags(&self) -> u32 {
        self.aperture.word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET).load(Ordering::Acquire)
    }

    fn dvm_ready(&self) -> bool {
        let flags = self.flags();
        flags & DVM_GPU_RPC_FLAG_DVM_READY != 0 && (self.capset_mask() != 0 || flags & DVM_GPU_RPC_FLAG_POOL_READY != 0)
    }

    /// The GPU pool the worker published, once `POOL_READY` was observed with
    /// Acquire. A malformed descriptor reads as "no pool".
    #[cfg(test)]
    fn pool_descriptor(&self) -> Option<DvmGpuPoolDescriptor> {
        read_pool_descriptor(&self.aperture)
    }

    fn capset_mask(&self) -> u64 {
        self.aperture.word64(DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET).load(Ordering::Acquire)
            & driver_domain_protocol::DVM_GPU_RPC_ADMITTED_CAPSET_MASK
    }

    fn generation(&self) -> Option<u64> {
        if !self.dvm_ready() {
            return None;
        }
        let generation = self
            .aperture
            .word64(driver_domain_protocol::DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET)
            .load(Ordering::Acquire);
        (generation != 0).then_some(generation)
    }

    /// The worker publishes the identity before `DVM_READY`; it is read only
    /// after readiness was observed with Acquire, and a malformed block (a
    /// forged peer word) reads as "no identity".
    #[cfg(test)]
    fn identity(&self) -> Option<driver_domain_protocol::DvmGpuRpcIdentity> {
        read_identity(&self.aperture)
    }

    fn completion_headroom(&self, limit: u64) -> bool {
        // `completion_consumer` is RustOS-owned and can exceed
        // `request_producer` after asynchronous `FENCE_SIGNAL` or dropped
        // malformed completions; that means zero owed request completions.
        self.request_producer.saturating_sub(self.completion_consumer) < limit
    }

    fn ring_space(&self) -> bool {
        let consumer = observe_cursor(self.aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET));
        let depth = u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH);
        // A forged consumer outside [producer - depth, producer] reads as "no
        // space"; it can stall calls but never rewind RustOS-owned state.
        // Also bound outstanding requests against our completion consumer so
        // requests that already left the request ring cannot overflow the
        // peer's fixed-depth completion ring before we drain it.
        ring_has_space_u64(self.request_producer, consumer, depth)
            && self.completion_headroom(depth)
    }

    fn release_ring_space(&self) -> bool {
        let consumer = observe_cursor(self.aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET));
        let depth = u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH);
        // Fire-and-forget releases (`BO_UNSHARE`, `PRIME_RELEASE`,
        // `POOL_RELEASE_GENERATION`) have no waiter calling
        // `drain_completions()`. Reserve completion-ring headroom for ordinary
        // RPC replies and asynchronous `FENCE_SIGNAL` completions so a burst
        // of closes (e.g. a process releasing >64 BOs) can never stall every
        // DVM worker inside `post_completion()`.
        const RELEASE_COMPLETION_RESERVE: u64 = 16;
        let limit = depth - RELEASE_COMPLETION_RESERVE;
        ring_has_space_u64(self.request_producer, consumer, limit)
            && self.completion_headroom(limit)
    }

    fn take_slot(&mut self) -> Option<u32> {
        if self.free_slots == 0 {
            return None;
        }
        let slot = self.free_slots.trailing_zeros();
        self.free_slots &= !(1u64 << slot);
        Some(slot)
    }

    fn give_slot(&mut self, slot: u32) {
        debug_assert!(slot < DVM_GPU_RPC_TRANSPORT_SLOT_COUNT);
        self.free_slots |= 1u64 << slot;
    }

    #[inline]
    fn set_pending(&mut self, index: usize, entry: Pending) {
        if entry.state == PendingState::Free {
            self.pending_used &= !(1u64 << index);
        } else {
            self.pending_used |= 1u64 << index;
        }
        self.pending[index] = entry;
    }

    #[inline]
    fn free_pending(&self) -> Option<usize> {
        let free = !self.pending_used;
        (free != 0).then(|| free.trailing_zeros() as usize)
    }

    fn publish_request(&mut self, record: &[u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES]) {
        let entry = self.aperture.request_entry(self.request_producer);
        // SAFETY: `entry` is one 128-byte ring record RustOS owns while the
        // consumer cursor has not passed it (space was checked by the caller).
        unsafe { core::ptr::copy_nonoverlapping(record.as_ptr(), entry, record.len()) };
        self.request_producer += 1;
        // ORDERING: Release publishes the record bytes before the producer
        // cursor the DVM Acquire-loads.
        publish_cursor(self.aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_PRODUCER_OFFSET), self.request_producer);
        if let Some(doorbell) = &self.doorbell {
            doorbell.ring_if_needed(&self.aperture);
        }
    }

    /// Consume every published completion. Returns tasks to wake.
    fn set_active_fences(&mut self, next: usize) {
        self.active_fences = next;
        publish_active_fences(next);
    }

    fn drain_completions(&mut self, mut wake: impl FnMut(usize)) -> Result<(), GpuRpcError> {
        let producer = observe_cursor(self.aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET));
        if outstanding_u64(producer, self.completion_consumer, u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH)).is_none() {
            return Err(GpuRpcError::Protocol);
        }
        let mut consumed = false;
        while self.completion_consumer != producer {
            let mut record = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
            // SAFETY: the record is inside the ring and published (cursor
            // Acquire above); the DVM must not rewrite it until we consume.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.aperture.completion_entry(self.completion_consumer),
                    record.as_mut_ptr(),
                    record.len(),
                )
            };
            self.completion_consumer += 1;
            consumed = true;
            let Some(completion) = DvmGpuRpcCompletion::decode(&record) else {
                self.dropped_completions += 1;
                continue;
            };
            self.accept(completion, &mut wake);
        }
        if consumed {
            publish_cursor(self.aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET), self.completion_consumer);
            COMPLETION_CONSUMER.store(self.completion_consumer, Ordering::Release);
            DRAIN_SEQ.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    #[inline]
    fn set_fence_used(&mut self, slot: usize) {
        self.fence_used[slot / 64] |= 1u64 << (slot % 64);
    }

    fn accept(&mut self, completion: DvmGpuRpcCompletion, wake: &mut impl FnMut(usize)) {
        if completion.op == DVM_GPU_RPC_OP_FENCE_SIGNAL {
            let mut signaled = false;
            if self.active_fences != 0 {
                'words: for (word_idx, &word_val) in self.fence_used.iter().enumerate() {
                    let mut bits = word_val;
                    while bits != 0 {
                        let bit = bits.trailing_zeros() as usize;
                        bits &= bits - 1;
                        let slot = word_idx * 64 + bit;
                        if self.fences[slot].signal(completion.ticket, completion.context, completion.status) {
                            signaled = true;
                            break 'words;
                        }
                    }
                }
            }
            if !signaled {
                self.dropped_completions += 1;
            }
            return;
        }
        let key = ReplyKey { ticket: completion.ticket, context: completion.context, op: completion.op };
        let mut matched = None;
        let mut bits = self.pending_used;
        while bits != 0 {
            let index = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let entry = &self.pending[index];
            if entry.state.admits_reply(
                ReplyKey { ticket: entry.ticket, context: entry.context, op: entry.op },
                key,
            ) {
                matched = Some(index);
                break;
            }
        }
        let Some(index) = matched else {
            if matches!(
                completion.op,
                DVM_GPU_RPC_OP_PRIME_RELEASE
                    | DVM_GPU_RPC_OP_BO_UNSHARE
                    | DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION
            ) {
                if completion.status != 0
                    && RELEASE_ERROR_LOGS.fetch_add(1, Ordering::Relaxed) < 16
                {
                    // Format on the stack so `STATE` never invokes the kernel
                    // heap allocator while held.
                    struct StackBuf {
                        buf: [u8; 96],
                        len: usize,
                    }
                    impl core::fmt::Write for StackBuf {
                        fn write_str(&mut self, s: &str) -> core::fmt::Result {
                            let bytes = s.as_bytes();
                            let take = bytes.len().min(self.buf.len().saturating_sub(self.len));
                            self.buf[self.len..self.len + take].copy_from_slice(&bytes[..take]);
                            self.len += take;
                            Ok(())
                        }
                    }
                    let mut out = StackBuf { buf: [0u8; 96], len: 0 };
                    let _ = core::fmt::Write::write_fmt(
                        &mut out,
                        format_args!(
                            "dvm-gpu-rpc: release op failed op={} status={} ticket={}",
                            completion.op,
                            completion.status,
                            completion.ticket
                        ),
                    );
                    nucleus_core::debug::write_debugcon_only_line(&out.buf[..out.len]);
                }
            } else {
                self.dropped_completions += 1;
            }
            return;
        };
        let entry = &mut self.pending[index];
        // The completion must describe the request it answers; a worker that
        // answers with another op or context is violating the protocol.
        match entry.state {
            PendingState::Abandoned => {
                let Pending { slot, generation, .. } = *entry;
                self.set_pending(index, Pending::FREE);
                if slot != DVM_GPU_RPC_NO_SLOT {
                    self.give_slot(slot);
                }
                let export_id = completion.results[0];
                if completion.op == DVM_GPU_RPC_OP_PRIME_EXPORT && completion.status == 0
                    && export_id != 0 && self.generation() == Some(generation)
                    && !enqueue_prime_release_into(self, generation, export_id)
                {
                    // No capability was installed, but the late reply created
                    // an export. Keep release custody even if the ring is full.
                    queue_prime_release(generation, export_id);
                }
            }
            _ => {
                let mut completion = completion;
                // Grant in ring order, before a following FENCE_SIGNAL is
                // drained. Credit was reserved before the worker could submit.
                if let Some(slot) = entry.fence.take() {
                    let fence = &mut self.fences[slot];
                    if completion.status == 0 && completion.results[0] == 1 {
                        if !fence.grant(entry.ticket, entry.context) {
                            completion.status = -EPROTO_STATUS;
                        }
                    } else {
                        if fence.state != FenceState::Free && fence.ticket == entry.ticket {
                            fence.retire_ticket(entry.ticket);
                            self.fence_used[slot / 64] &= !(1u64 << (slot % 64));
                            self.active_fences = self.active_fences.saturating_sub(1);
                            publish_active_fences(self.active_fences);
                        }
                    }
                }
                entry.state = PendingState::Done;
                entry.completion = Some(completion);
                wake(index);
            }
        }
    }

    fn reserve_fence(&mut self, ticket: u64, context: u32) -> Result<usize, GpuRpcError> {
        if self.active_fences >= FENCE_ENTRIES {
            return Err(GpuRpcError::NoFenceCredit);
        }
        let mut slot = None;
        for (word_idx, &word_val) in self.fence_used.iter().enumerate() {
            if word_val != u64::MAX {
                let bit = (!word_val).trailing_zeros() as usize;
                slot = Some(word_idx * 64 + bit);
                break;
            }
        }
        let slot = slot.ok_or(GpuRpcError::NoFenceCredit)?;
        if !self.fences[slot].reserve(ticket, context) {
            return Err(GpuRpcError::NoFenceCredit);
        }
        self.set_fence_used(slot);
        let next = self.active_fences + 1;
        self.set_active_fences(next);
        Ok(slot)
    }

    fn abandon(&mut self, index: usize) {
        let entry = &mut self.pending[index];
        entry.state = PendingState::Abandoned;
        if let Some(slot) = entry.fence.take() {
            // This is only local observation credit: the DVM owns the real
            // fence. The distinct payload slot stays in custody for its reply.
            if self.fences[slot].state != FenceState::Free && self.fences[slot].ticket == entry.ticket {
                self.fences[slot].retire_ticket(entry.ticket);
                self.fence_used[slot / 64] &= !(1u64 << (slot % 64));
                let next = self.active_fences.saturating_sub(1);
                self.set_active_fences(next);
            }
        }
    }

    fn retire_fence(&mut self, ticket: u64) {
        if self.active_fences == 0 {
            return;
        }
        for word_idx in 0..FENCE_WORDS {
            let mut bits = self.fence_used[word_idx];
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let slot = word_idx * 64 + bit;
                let fence = &mut self.fences[slot];
                if fence.ticket == ticket && fence.state != FenceState::Free {
                    fence.retire_ticket(ticket);
                    if fence.state == FenceState::Free {
                        self.fence_used[slot / 64] &= !(1u64 << (slot % 64));
                        let next = self.active_fences.saturating_sub(1);
                        self.set_active_fences(next);
                    }
                    return;
                }
            }
        }
    }

    fn finish_call(&mut self, index: usize, slot: u32) {
        self.set_pending(index, Pending::FREE);
        if slot != DVM_GPU_RPC_NO_SLOT {
            self.give_slot(slot);
        }
    }
}

#[inline]
fn set_waiter(index: usize, task: u64) {
    if WAITERS[index].load(Ordering::Relaxed) == task {
        return;
    }
    WAITERS[index].store(task, Ordering::Release);
    if task != 0 {
        WAITERS_MASK.fetch_or(1u64 << index, Ordering::Release);
    } else {
        WAITERS_MASK.fetch_and(!(1u64 << index), Ordering::Release);
    }
}

#[inline]
fn clear_waiter(index: usize) {
    if WAITERS[index].load(Ordering::Relaxed) == 0 {
        return;
    }
    WAITERS[index].store(0, Ordering::Release);
    WAITERS_MASK.fetch_and(!(1u64 << index), Ordering::Release);
}

/// Deferred wake bitmask declared BEFORE `STATE.lock()` so LIFO drop order
/// guarantees `STATE` is released before any scheduler `wake_task` runs.
struct DeferredWakeBatch(u64);

impl DeferredWakeBatch {
    const fn new() -> Self {
        Self(0)
    }

    #[inline]
    fn record(&mut self, index: usize) {
        if index < 64 {
            self.0 |= 1u64 << index;
        }
    }
}

impl Drop for DeferredWakeBatch {
    fn drop(&mut self) {
        let mut mask = self.0;
        while mask != 0 {
            let index = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            wake_waiter(index);
        }
    }
}

fn wake_waiter(index: usize) {
    let task = WAITERS[index].load(Ordering::Acquire);
    if task != 0 && crate::multitask::wake_task(task) {
        kernel_ps::api::request_deferred_reschedule();
    }
}

fn gpu_rpc_interrupt(_vector: u8) {
    // No transport locks or parsing in interrupt context.
    publish_irq(&IRQ_COUNT);
    let mut mask = WAITERS_MASK.load(Ordering::Acquire);
    while mask != 0 {
        let index = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        wake_waiter(index);
    }
    FENCE_WAITERS.wake(|task| {
        if crate::multitask::wake_task(task) {
            kernel_ps::api::request_deferred_reschedule();
        }
    });
}

fn install_doorbell(device: crate::arch::pci::PciDevice) -> Result<Doorbell, &'static str> {
    if device.msix_capability().is_none() {
        return Err("no-msix");
    }
    let resource = device.resource(0).ok_or("missing-registers")?;
    if resource.is_io || resource.prefetchable || resource.size < REGISTER_BYTES as u64 {
        return Err("invalid-registers");
    }
    let registers = crate::driver::mmio::map_uncached(resource.start, REGISTER_BYTES).cast::<u8>();
    if registers.is_null() {
        return Err("map-registers");
    }
    // SAFETY: BAR0's aligned position register is inside the admitted mapping.
    let peer = unsafe { registers.add(POSITION_REGISTER).cast::<u32>().read_volatile() };
    if peer != 0 {
        crate::driver::mmio::unmap(registers.cast());
        return Err("wrong-peer");
    }
    let Some(install) = super::ivshmem_interrupt::arm_single_ring_interrupt(device, gpu_rpc_interrupt) else {
        crate::driver::mmio::unmap(registers.cast());
        return Err("invalid-msix");
    };
    let _vector = install.retain_permanent();
    Ok(Doorbell { registers })
}

/// Probe for the optional fifth channel. Absence is a normal configuration
/// (the host did not attach the aperture) and is reported only as `false`.
pub(crate) fn try_install() -> bool {
    if INSTALLED.load(Ordering::Acquire) {
        return true;
    }
    if STATE.lock().is_some() {
        INSTALLED.store(true, Ordering::Release);
        return true;
    }
    // Probe devices, map shared WB memory, and register MSI-X outside STATE:
    // the MMIO registry uses a sleepable `KernelWaitLock` and must never be
    // acquired under the raw `DvmGpuRpcState` spinlock.
    let mut installed = None;
    visit_ivshmem_devices(|device| {
        if installed.is_some() {
            return false;
        }
        let Some(resource) = device.resource(IVSHMEM_SHARED_MEMORY_BAR) else { return false };
        if !fixed_shared_bar_shape(resource.is_io, resource.prefetchable, resource.size) {
            return false;
        }
        let Ok(len) = usize::try_from(resource.size) else { return false };
        // Cursors and flags are cross-domain atomics: WB on both sides.
        let mapped = crate::driver::mmio::map_shared_write_back(resource.start, len).cast::<u8>();
        if mapped.is_null() {
            return false;
        }
        let mut header_bytes = [0u8; DVM_GPU_RPC_TRANSPORT_HEADER_BYTES as usize];
        // SAFETY: the mapping covers at least the 4 KiB header.
        unsafe { core::ptr::copy_nonoverlapping(mapped, header_bytes.as_mut_ptr(), header_bytes.len()) };
        let Some(header) = DvmGpuRpcTransportHeader::decode(&header_bytes) else {
            crate::driver::mmio::unmap(mapped.cast());
            return false;
        };
        let doorbell = match install_doorbell(device) {
            Ok(doorbell) => doorbell,
            Err(_) => {
                crate::driver::mmio::unmap(mapped.cast());
                return false;
            }
        };
        let inner = Inner::new(Aperture { base: mapped }, Some(doorbell), &header);
        // Adopt the producer-side cursor the DVM would see; RustOS-owned words
        // are republished so a stale mapping state cannot survive.
        inner
            .aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_CONSUMER_OFFSET)
            .store(inner.completion_consumer, Ordering::Release);
        // A DVM that outlives this RustOS must not read the previous boot's
        // quiescence: zero it and name this boot before announcing readiness.
        inner.aperture.word64(DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET).store(0, Ordering::Release);
        inner.aperture.word64(DVM_GPU_RPC_TRANSPORT_RUSTOS_EPOCH_OFFSET).store(boot_epoch(), Ordering::Release);
        installed = Some(inner);
        true
    });
    let Some(inner) = installed else { return false };
    let mut state = STATE.lock();
    if state.is_some() {
        let mapped = inner.aperture.base;
        let registers = inner.doorbell.map(|doorbell| doorbell.registers);
        drop(state);
        if let Some(registers) = registers {
            crate::driver::mmio::unmap(registers.cast());
        }
        crate::driver::mmio::unmap(mapped.cast());
        INSTALLED.store(true, Ordering::Release);
        return true;
    }
    // Announce readiness only after STATE owns `inner`, so an immediate
    // completion IRQ always observes the installed transport.
    APERTURE_BASE.store(inner.aperture.base, Ordering::Release);
    COMPLETION_CONSUMER.store(inner.completion_consumer, Ordering::Release);
    DRAIN_SEQ.store(0, Ordering::Release);
    {
        let sleepers = CMP_SLEEPERS.lock();
        write_cmp_doorbell_suppressed(if *sleepers == 0 { 1 } else { 0 });
    }
    if let Some(doorbell) = &inner.doorbell {
        DOORBELL_REGS.store(doorbell.registers, Ordering::Release);
    }
    inner
        .aperture
        .word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET)
        .fetch_or(DVM_GPU_RPC_FLAG_RUSTOS_READY, Ordering::AcqRel);
    *state = Some(inner);
    INSTALLED.store(true, Ordering::Release);
    drop(state);
    crate::debug::println!("dvm-gpu-rpc: shared render transport installed");
    true
}

/// Lock-free read of the shared header flags word (`0` if not installed).
fn header_flags_lockfree() -> u32 {
    if !INSTALLED.load(Ordering::Acquire) {
        return 0;
    }
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return 0;
    }
    // SAFETY: permanent aperture mapping; flags offset is 4-aligned inside header.
    unsafe { (*base.add(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET).cast::<AtomicU32>()).load(Ordering::Acquire) }
}

fn dvm_ready_lockfree() -> bool {
    let flags = header_flags_lockfree();
    if flags & DVM_GPU_RPC_FLAG_DVM_READY == 0 {
        return false;
    }
    if flags & DVM_GPU_RPC_FLAG_POOL_READY != 0 {
        return true;
    }
    capset_mask_lockfree() != 0
}

fn capset_mask_lockfree() -> u64 {
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return 0;
    }
    // SAFETY: permanent aperture mapping; offset is 8-aligned inside header.
    unsafe {
        (*base.add(DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET).cast::<AtomicU64>())
            .load(Ordering::Acquire)
            & driver_domain_protocol::DVM_GPU_RPC_ADMITTED_CAPSET_MASK
    }
}

/// True when the aperture is installed and the DVM worker published readiness.
pub(crate) fn ready() -> bool {
    dvm_ready_lockfree()
}

/// virtio-gpu capset ids the worker advertised (bit `n` = capset `n`).
pub(crate) fn capset_mask() -> u64 {
    if !INSTALLED.load(Ordering::Acquire) {
        return 0;
    }
    capset_mask_lockfree()
}

fn aperture_lockfree() -> Option<Aperture> {
    if !INSTALLED.load(Ordering::Acquire) {
        return None;
    }
    let base = APERTURE_BASE.load(Ordering::Acquire);
    (!base.is_null()).then_some(Aperture { base })
}

fn aperture_ready(aperture: &Aperture) -> bool {
    let flags = aperture
        .word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET)
        .load(Ordering::Acquire);
    if flags & DVM_GPU_RPC_FLAG_DVM_READY == 0 {
        return false;
    }
    if flags & DVM_GPU_RPC_FLAG_POOL_READY != 0 {
        return true;
    }
    aperture
        .word64(DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET)
        .load(Ordering::Acquire)
        & driver_domain_protocol::DVM_GPU_RPC_ADMITTED_CAPSET_MASK
        != 0
}

fn read_pool_descriptor(aperture: &Aperture) -> Option<DvmGpuPoolDescriptor> {
    let flags = aperture
        .word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET)
        .load(Ordering::Acquire);
    if !aperture_ready(aperture) || flags & DVM_GPU_RPC_FLAG_POOL_READY == 0 {
        return None;
    }
    let mut bytes = [0u8; DvmGpuPoolDescriptor::ENCODED_BYTES];
    for (index, chunk) in bytes.chunks_exact_mut(8).enumerate() {
        let word = aperture
            .word64(DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + index * 8)
            .load(Ordering::Acquire);
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    DvmGpuPoolDescriptor::decode(&bytes)
}

fn read_identity(aperture: &Aperture) -> Option<driver_domain_protocol::DvmGpuRpcIdentity> {
    if !aperture_ready(aperture) {
        return None;
    }
    let mut bytes = [0u8; driver_domain_protocol::DvmGpuRpcIdentity::ENCODED_BYTES];
    for (index, chunk) in bytes.chunks_exact_mut(8).enumerate() {
        let word = aperture
            .word64(driver_domain_protocol::DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET + index * 8)
            .load(Ordering::Acquire);
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    driver_domain_protocol::DvmGpuRpcIdentity::decode(&bytes).filter(|identity| identity.is_valid())
}

/// PCI identity of the virtio-gpu device behind the worker, once it is ready.
pub(crate) fn identity() -> Option<driver_domain_protocol::DvmGpuRpcIdentity> {
    read_identity(&aperture_lockfree()?)
}

#[inline]
fn completion_producer_lockfree() -> Option<u64> {
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    // SAFETY: permanent aperture mapping; offset is 8-aligned inside header.
    Some(unsafe {
        observe_cursor(
            &*base
                .add(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
                .cast::<AtomicU64>(),
        )
    })
}

#[inline]
fn completion_poll_snapshot() -> (u64, u64) {
    (
        COMPLETION_CONSUMER.load(Ordering::Acquire),
        DRAIN_SEQ.load(Ordering::Acquire),
    )
}

#[inline]
fn completion_poll_changed(
    expected_generation: u64,
    last_prod: u64,
    last_drain: u64,
    check_gen: bool,
) -> bool {
    if DRAIN_SEQ.load(Ordering::Acquire) != last_drain {
        return true;
    }
    if completion_producer_lockfree().is_none_or(|prod| prod != last_prod) {
        return true;
    }
    check_gen && generation() != Some(expected_generation)
}

/// Active DVM provider generation once `DVM_READY` is published (`None` when unavailable).
pub(crate) fn generation() -> Option<u64> {
    if !dvm_ready_lockfree() {
        return None;
    }
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        return None;
    }
    // SAFETY: permanent aperture mapping; offset is 8-aligned inside header.
    let generation = unsafe {
        (*base
            .add(driver_domain_protocol::DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET)
            .cast::<AtomicU64>())
        .load(Ordering::Acquire)
    };
    (generation != 0).then_some(generation)
}

/// Non-zero value that differs between boots: the TSC keeps running across a
/// RustOS reboot inside one VM or host session, the monotonic clock does not.
fn boot_epoch() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: RDTSC has no memory effects and is available on every x86_64 CPU.
    let tsc = unsafe { core::arch::x86_64::_rdtsc() };
    #[cfg(not(target_arch = "x86_64"))]
    let tsc = 0;
    (tsc ^ crate::arch::clock::monotonic_nanos().rotate_left(32)).max(1)
}

/// True when the worker serves the native render-node backend.
pub(crate) fn pool_ready() -> bool {
    dvm_ready_lockfree() && (header_flags_lockfree() & DVM_GPU_RPC_FLAG_POOL_READY != 0)
}

/// Test images only: the render backend is the pool simulator.
pub(crate) fn pool_sim() -> bool {
    dvm_ready_lockfree() && (header_flags_lockfree() & DVM_GPU_RPC_FLAG_POOL_SIM != 0)
}

/// True when the worker advertises per-context lock-free SPSC rings.
pub(crate) fn ctx_rings_ready() -> bool {
    dvm_ready_lockfree() && (header_flags_lockfree() & DVM_GPU_RPC_FLAG_CTX_RINGS != 0)
}

pub(crate) fn rpc_poll_budget_ns() -> u64 {
    RPC_POLL.budget_ns()
}

pub(crate) fn record_rpc_poll_hit(elapsed_ns: u64) {
    RPC_POLL.record_hit(elapsed_ns);
}

pub(crate) fn record_rpc_poll_miss() {
    RPC_POLL.record_miss();
}

/// Lock-free bitmap of free per-context SPSC ring slots (`0..64`).
static FREE_CTX_RINGS: AtomicU64 = AtomicU64::new(u64::MAX);

/// Lock-free allocation of one per-context SPSC ring slot (`0..64`).
pub(crate) fn alloc_ctx_ring_slot() -> Option<u32> {
    if !ctx_rings_ready() {
        return None;
    }
    let mut cur = FREE_CTX_RINGS.load(Ordering::Acquire);
    loop {
        if cur == 0 {
            return None;
        }
        let bit = cur.trailing_zeros();
        if bit >= DVM_GPU_RPC_CTX_RING_COUNT {
            return None;
        }
        let next = cur & !(1u64 << bit);
        match FREE_CTX_RINGS.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(bit),
            Err(observed) => cur = observed,
        }
    }
}

/// Return a context ring slot bit to `FREE_CTX_RINGS` after DVM confirmed
/// `OP_CONTEXT_DESTROY` (or after a failed/declined attach).
pub(crate) fn release_ctx_ring_slot(slot: u32) {
    if slot < DVM_GPU_RPC_CTX_RING_COUNT {
        FREE_CTX_RINGS.fetch_or(1u64 << slot, Ordering::Release);
    }
}

/// Validate a DVM ring-attach reply (`OP_CTX_RING_ATTACH` or piggybacked on
/// `OP_CONTEXT_CREATE`) and construct the [`CtxRing`] handle. On error, the
/// caller's slot is returned cleanly (and detached if the reply was malformed).
pub(crate) fn ctx_ring_from_attach_reply(
    slot: u32,
    context: u32,
    active_gen: u64,
    offset: u64,
    depth: u64,
) -> Result<CtxRing, GpuRpcError> {
    let expected_offset = dvm_gpu_rpc_ctx_ring_offset(slot);
    if offset != expected_offset || depth != u64::from(DVM_GPU_RPC_CTX_RING_DEPTH) {
        let mut detach_args = [0u64; 12];
        detach_args[0] = u64::from(slot);
        let _ = call_for_generation(active_gen, context, DVM_GPU_RPC_OP_CTX_RING_DETACH, detach_args, &[], &mut []);
        release_ctx_ring_slot(slot);
        return Err(GpuRpcError::Protocol);
    }
    let base = APERTURE_BASE.load(Ordering::Acquire);
    if base.is_null() {
        release_ctx_ring_slot(slot);
        return Err(GpuRpcError::Unavailable);
    }
    // SAFETY: `expected_offset + STRIDE <= APERTURE_BYTES`, verified at compile
    // time in `driver_domain_protocol::gpu_rpc`.
    let ring = unsafe { CtxRing::from_raw(slot, context, active_gen, base.add(expected_offset as usize)) };
    if !ring.is_active() {
        release_ctx_ring_slot(slot);
        return Err(GpuRpcError::Protocol);
    }
    Ok(ring)
}

/// Lock-free MMIO doorbell ring for per-context SPSC rings.
pub(crate) fn ring_doorbell_lockfree() {
    let regs = DOORBELL_REGS.load(Ordering::Acquire);
    if !regs.is_null() {
        // ORDERING: caller already published the record + Release cursor and
        // checked `doorbell_suppressed` across a SeqCst fence.
        // SAFETY: permanent uncached BAR0 mapping stored once during install.
        unsafe {
            regs.add(DOORBELL_REGISTER)
                .cast::<u32>()
                .write_volatile(PEER_1_VECTOR_0.to_le());
        }
    }
}

/// Attach a dedicated 128 KiB per-context SPSC ring slot via the control ring.
pub(crate) fn attach_ctx_ring(expected_generation: u64, context: u32) -> Result<CtxRing, GpuRpcError> {
    if !ctx_rings_ready() || context == 0 {
        return Err(GpuRpcError::Unavailable);
    }
    let slot = alloc_ctx_ring_slot().ok_or(GpuRpcError::NoFenceCredit)?;
    let mut args = [0u64; 12];
    args[0] = u64::from(slot);
    let reply = call_for_generation(
        expected_generation,
        context,
        DVM_GPU_RPC_OP_CTX_RING_ATTACH,
        args,
        &[],
        &mut [],
    );
    let (reply, active_gen) = match reply {
        Ok(res) if res.0.status == 0 => res,
        Ok(_) => {
            release_ctx_ring_slot(slot);
            return Err(GpuRpcError::Unavailable);
        }
        Err(err) => {
            release_ctx_ring_slot(slot);
            return Err(err);
        }
    };
    ctx_ring_from_attach_reply(slot, context, active_gen, reply.results[0], reply.results[1])
}

/// Detach a previously attached per-context SPSC ring slot and return its bit.
pub(crate) fn detach_ctx_ring(ring: CtxRing) {
    let slot = ring.slot();
    let mut args = [0u64; 12];
    args[0] = u64::from(slot);
    let _ = call_for_generation(
        ring.generation(),
        ring.context(),
        DVM_GPU_RPC_OP_CTX_RING_DETACH,
        args,
        &[],
        &mut [],
    );
    release_ctx_ring_slot(slot);
}

/// Short adaptive sleep for per-context SPSC ring waiters with IRQ arm/recheck.
/// Registers in `FENCE_WAITERS` so `gpu_rpc_interrupt()` wakes immediately when
/// the DVM posts a completion doorbell; falls back to a short timer slice when
/// the 64-slot table is saturated instead of sleeping the full 20 ms slice.
pub(crate) fn wait_ctx_ring_slice(ready: impl Fn() -> bool) {
    let task_id = crate::multitask::current_task_id().unwrap_or(0);
    match FENCE_WAITERS.arm(task_id) {
        Some(_armed) => sleep_slice(ready),
        None => {
            if task_id != 0 {
                record_fence_waiter_saturated();
            }
            sleep_slice_with_timeout(ready, SATURATED_WAIT_SLICE_NANOS);
        }
    }
}

pub(crate) fn pool_descriptor() -> Option<DvmGpuPoolDescriptor> {
    read_pool_descriptor(&aperture_lockfree()?)
}

/// Tell the worker that every mapping of older provider generations is gone.
/// The worker must not accept `BO_SHARE` for `generation` before it reads this.
pub(crate) fn publish_window_quiescent(generation: u64) {
    if let Some(aperture) = aperture_lockfree() {
        aperture
            .word64(DVM_GPU_RPC_TRANSPORT_WINDOW_QUIESCENT_OFFSET)
            .store(generation, Ordering::Release);
    }
}

fn deadline_after(nanos: u64) -> crate::arch::rtc::Deadline {
    crate::arch::rtc::Deadline::after_nanos(nanos)
}

fn sleep_slice(ready: impl Fn() -> bool) {
    sleep_slice_with_timeout(ready, WAIT_SLICE_NANOS);
}

fn sleep_slice_with_timeout(ready: impl Fn() -> bool, slice_nanos: u64) {
    let _cmp_armed = arm_cmp_sleep();
    with_irq_recheck(&IRQ_COUNT, ready, |abort, post_arm_abort| {
        crate::arch::rtc::sleep_nanos_unless_with_post_arm(slice_nanos, abort, post_arm_abort);
    });
}

/// Sleep about a millisecond. A requester that finds another thread's call on
/// the same render context in flight waits here instead of spinning, because
/// the worker serializes one context and a second concurrent request of it
/// would be a protocol violation.
pub(crate) fn pause() {
    crate::arch::rtc::sleep_nanos_unless_with_post_arm(1_000_000, || false, || false);
}

/// Run one operation. `payload` is copied into the request's heap slot and the
/// reply's `payload_bytes` of response data are copied into `response`.
pub(crate) fn call(
    context: u32,
    op: u16,
    args: [u64; 12],
    payload: &[u8],
    response: &mut [u8],
) -> Result<GpuRpcReply, GpuRpcError> {
    call_for_generation(0, context, op, args, payload, response).map(|(reply, _)| reply)
}

/// Sentinel non-zero context used for generation-scoped PRIME_RELEASE records
/// whose originating render context may already have closed.
const PRIME_RELEASE_SENTINEL_CONTEXT: u32 = 1;
const MAX_PENDING_PRIME_RELEASES: usize = 1024;

static PENDING_PRIME_RELEASES: TrackedSpinLock<VecDeque<(u64, u64)>, { LockClass::DvmGpuRpcReleaseQueue as u8 }> =
    TrackedSpinLock::new(VecDeque::new());
/// Mirrors `PENDING_PRIME_RELEASES.len()` so steady-state RPC submits skip the
/// release queue spinlock when no cross-context PRIME exports await release.
static PENDING_PRIME_RELEASE_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
static DROPPED_PRIME_RELEASES: AtomicU64 = AtomicU64::new(0);
static RELEASE_ERROR_LOGS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

pub(crate) fn has_pending_prime_releases() -> bool {
    PENDING_PRIME_RELEASE_COUNT.load(Ordering::Acquire) != 0
}

pub(crate) fn flush_prime_releases() {
    if PENDING_PRIME_RELEASE_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    // Do not hold the release queue while taking STATE: completion handling
    // can queue release custody while holding STATE.
    for _ in 0..8 {
        let Some((expected_generation, export_id)) = ({
            let mut queue = PENDING_PRIME_RELEASES.lock();
            let item = queue.pop_front();
            if item.is_some() {
                PENDING_PRIME_RELEASE_COUNT.store(queue.len(), Ordering::Release);
            }
            item
        }) else {
            break;
        };
        let mut requeue = false;
        {
            let mut wakes = DeferredWakeBatch::new();
            if let Some(mut guard) = STATE.try_lock()
                && let Some(inner) = guard.as_mut()
                && let Some(active_generation) = inner.generation()
            {
                if inner.drain_completions(|idx| wakes.record(idx)).is_err() {
                    requeue = true;
                } else if active_generation == expected_generation
                    && !enqueue_prime_release_into(inner, expected_generation, export_id)
                {
                    requeue = true;
                }
            } else {
                requeue = true;
            }
        }
        if requeue {
            push_release_deque_no_alloc(
                &PENDING_PRIME_RELEASES,
                &PENDING_PRIME_RELEASE_COUNT,
                MAX_PENDING_PRIME_RELEASES,
                (expected_generation, export_id),
                true,
            );
            break;
        }
    }
}

/// Pushes `item` into a bounded `VecDeque` guarded by a raw `TrackedSpinLock`
/// without allocating inside the lock (grows a spare `VecDeque` outside and
/// swaps under lock when full). Returns `false` if already at `max_len` or OOM.
fn push_release_deque_no_alloc<T: Copy, const CLASS: u8>(
    lock: &TrackedSpinLock<VecDeque<T>, CLASS>,
    count: &core::sync::atomic::AtomicUsize,
    max_len: usize,
    item: T,
    front: bool,
) -> bool {
    let mut spare: VecDeque<T> = VecDeque::new();
    let pushed = loop {
        let needed = {
            let mut queue = lock.lock();
            if queue.len() >= max_len {
                break false;
            }
            if queue.len() == queue.capacity() {
                if spare.capacity() <= queue.len() {
                    queue.len().saturating_mul(2).clamp(16, max_len)
                } else {
                    spare.clear();
                    spare.append(&mut queue);
                    core::mem::swap(&mut spare, &mut queue);
                    if front {
                        queue.push_front(item);
                    } else {
                        queue.push_back(item);
                    }
                    count.store(queue.len(), Ordering::Release);
                    break true;
                }
            } else {
                if front {
                    queue.push_front(item);
                } else {
                    queue.push_back(item);
                }
                count.store(queue.len(), Ordering::Release);
                break true;
            }
        };
        if spare
            .try_reserve_exact(needed.saturating_sub(spare.len()))
            .is_err()
        {
            break false;
        }
    };
    drop(spare);
    pushed
}

fn enqueue_prime_release_into(
    inner: &mut Inner,
    expected_generation: u64,
    export_id: u64,
) -> bool {
    if !inner.release_ring_space() {
        return false;
    }
    let ticket = inner.next_ticket;
    let Some(next_ticket) = ticket.checked_add(1) else {
        return false;
    };
    let mut args = [0u64; 12];
    args[0] = export_id;
    args[1] = expected_generation;
    let request = DvmGpuRpcRequest {
        op: DVM_GPU_RPC_OP_PRIME_RELEASE,
        flags: 0,
        context: PRIME_RELEASE_SENTINEL_CONTEXT,
        ticket,
        slot: DVM_GPU_RPC_NO_SLOT,
        payload_bytes: 0,
        response_capacity: 0,
        args,
    };
    let Some(record) = request.encode() else {
        return false;
    };
    inner.next_ticket = next_ticket;
    inner.publish_request(&record);
    true
}

fn queue_prime_release(provider_generation: u64, export_id: u64) {
    if !push_release_deque_no_alloc(
        &PENDING_PRIME_RELEASES,
        &PENDING_PRIME_RELEASE_COUNT,
        MAX_PENDING_PRIME_RELEASES,
        (provider_generation, export_id),
        false,
    ) {
        let dropped = DROPPED_PRIME_RELEASES.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped <= 16 {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!(
                    "dvm-gpu-rpc: dropped PRIME_RELEASE gen={provider_generation} export={export_id} total={dropped}"
                )
                .as_bytes(),
            );
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PoolRelease {
    /// `BO_UNSHARE` of `share_id` issued under `generation`.
    Share { generation: u64, share_id: u64 },
    /// `POOL_RELEASE_GENERATION` of an older provider generation.
    Generation { old_generation: u64 },
}

const MAX_PENDING_POOL_RELEASES: usize = 4096;
static PENDING_POOL_RELEASES: TrackedSpinLock<VecDeque<PoolRelease>, { LockClass::DvmGpuRpcReleaseQueue as u8 }> =
    TrackedSpinLock::new(VecDeque::new());
static PENDING_POOL_RELEASE_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);
/// Releases dropped because the queue was full: a DVM pin leaks until its
/// generation ends. Never a RustOS safety condition.
static DROPPED_POOL_RELEASES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn has_pending_pool_releases() -> bool {
    PENDING_POOL_RELEASE_COUNT.load(Ordering::Acquire) != 0
}

fn enqueue_pool_release_into(inner: &mut Inner, release: PoolRelease) -> bool {
    if !inner.release_ring_space() {
        return false;
    }
    let ticket = inner.next_ticket;
    let Some(next_ticket) = ticket.checked_add(1) else {
        return false;
    };
    let mut args = [0u64; 12];
    let op = match release {
        PoolRelease::Share { generation, share_id } => {
            args[0] = share_id;
            args[1] = generation;
            DVM_GPU_RPC_OP_BO_UNSHARE
        }
        PoolRelease::Generation { old_generation } => {
            args[0] = old_generation;
            DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION
        }
    };
    let request = DvmGpuRpcRequest {
        op,
        flags: 0,
        context: PRIME_RELEASE_SENTINEL_CONTEXT,
        ticket,
        slot: DVM_GPU_RPC_NO_SLOT,
        payload_bytes: 0,
        response_capacity: 0,
        args,
    };
    let Some(record) = request.encode() else {
        return false;
    };
    inner.next_ticket = next_ticket;
    inner.publish_request(&record);
    true
}

/// Send queued pool releases. A share release for a generation that is no
/// longer active is dropped (the generation release covers its pin); a
/// generation release waits for the next worker incarnation to exist.
pub(crate) fn flush_pool_releases() {
    if PENDING_POOL_RELEASE_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    // Always reclaim already-finished completions (including prior fire-and-
    // forget releases) even when no new release is queued.
    {
        let mut wakes = DeferredWakeBatch::new();
        if let Some(mut guard) = STATE.try_lock()
            && let Some(inner) = guard.as_mut()
        {
            let _ = inner.drain_completions(|idx| wakes.record(idx));
        }
    }
    for _ in 0..16 {
        let Some(release) = ({
            let mut queue = PENDING_POOL_RELEASES.lock();
            let item = queue.pop_front();
            PENDING_POOL_RELEASE_COUNT.store(queue.len(), Ordering::Release);
            item
        }) else { break };
        let mut requeue = false;
        {
            let mut wakes = DeferredWakeBatch::new();
            if let Some(mut guard) = STATE.try_lock()
                && let Some(inner) = guard.as_mut()
            {
                if inner.drain_completions(|idx| wakes.record(idx)).is_err() {
                    requeue = true;
                } else {
                    match (inner.generation(), release) {
                        (Some(active), PoolRelease::Share { generation, .. }) if active == generation => {
                            requeue = !enqueue_pool_release_into(inner, release);
                        }
                        (Some(active), PoolRelease::Generation { old_generation }) if active != old_generation => {
                            requeue = !enqueue_pool_release_into(inner, release);
                        }
                        (None, PoolRelease::Generation { .. }) => requeue = true,
                        _ => {}
                    }
                }
            } else {
                requeue = true;
            }
        }
        if requeue {
            push_release_deque_no_alloc(
                &PENDING_POOL_RELEASES,
                &PENDING_POOL_RELEASE_COUNT,
                MAX_PENDING_POOL_RELEASES,
                release,
                true,
            );
            break;
        }
    }
}

/// Queue a non-blocking pool release. Safe to invoke from any context that
/// may take a spin lock.
pub(crate) fn enqueue_pool_release(release: PoolRelease) {
    if !push_release_deque_no_alloc(
        &PENDING_POOL_RELEASES,
        &PENDING_POOL_RELEASE_COUNT,
        MAX_PENDING_POOL_RELEASES,
        release,
        false,
    ) {
        let dropped = DROPPED_POOL_RELEASES.fetch_add(1, Ordering::Relaxed) + 1;
        if dropped <= 16 {
            nucleus_core::debug::write_debugcon_only_line(
                alloc::format!("dvm-gpu-rpc: dropped pool release total={dropped}").as_bytes(),
            );
        }
        return;
    }
    flush_pool_releases();
}

pub(crate) fn dropped_pool_releases() -> u64 {
    DROPPED_POOL_RELEASES.load(Ordering::Relaxed)
}

/// Queue a non-blocking `PRIME_RELEASE` for `(provider_generation, export_id)`.
/// Safe to invoke from `Drop`.
pub(crate) fn enqueue_prime_release(provider_generation: u64, export_id: u64) {
    if provider_generation != 0 && export_id != 0 {
        queue_prime_release(provider_generation, export_id);
        flush_prime_releases();
    }
}

/// Run one operation bound to a specific DVM provider generation (`0` binds to
/// whichever non-zero generation is currently active and returns it).
pub(crate) fn call_for_generation(
    expected_generation: u64,
    context: u32,
    op: u16,
    args: [u64; 12],
    payload: &[u8],
    response: &mut [u8],
) -> Result<(GpuRpcReply, u64), GpuRpcError> {
    let call = submit_for_generation(expected_generation, context, op, args, payload, response.len())?;
    wait_for_generation(call, response)
}

/// Operations whose successful reply (`results[0] == 1`) grants an async
/// `OP_FENCE_SIGNAL` completion on the kernel scoreboard.
const fn op_uses_fence(op: u16) -> bool {
    matches!(op, DVM_GPU_RPC_OP_EXECBUFFER | DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE)
}

/// A published request whose completion its submitter still owns. Waiting
/// consumes it; dropping it unwaited abandons the entry, which keeps its slot
/// until the exact late completion, as for a timed-out call.
#[must_use]
pub struct GpuRpcCall {
    index: usize,
    ticket: u64,
    slot: u32,
    op: u16,
    response_capacity: u32,
    generation: u64,
    deadline: crate::arch::rtc::Deadline,
    owned: bool,
}

impl GpuRpcCall {
    pub fn ticket(&self) -> u64 {
        self.ticket
    }
}

struct StagingGuard {
    index: usize,
    ticket: u64,
    slot: u32,
    op: u16,
    armed: bool,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut guard = STATE.lock();
        let Some(inner) = guard.as_mut() else { return };
        if inner.pending[self.index].ticket == self.ticket
            && inner.pending[self.index].state == PendingState::Staging
        {
            if op_uses_fence(self.op) {
                inner.retire_fence(self.ticket);
            }
            inner.finish_call(self.index, self.slot);
        }
    }
}

struct FinishGuard {
    index: usize,
    slot: u32,
    armed: bool,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Some(inner) = STATE.lock().as_mut() {
            inner.finish_call(self.index, self.slot);
        }
    }
}

impl Drop for GpuRpcCall {
    fn drop(&mut self) {
        if !self.owned {
            return;
        }
        clear_waiter(self.index);
        let mut guard = STATE.lock();
        let Some(inner) = guard.as_mut() else { return };
        let entry = inner.pending[self.index];
        if entry.ticket != self.ticket {
            return;
        }
        match entry.state {
            PendingState::Done => {
                if op_uses_fence(self.op) {
                    inner.retire_fence(self.ticket);
                }
                inner.finish_call(self.index, self.slot);
            }
            PendingState::Waiting => inner.abandon(self.index),
            _ => {}
        }
    }
}

/// Publish one operation bound to a provider generation without waiting for
/// it. The payload is in the request's slot on return, so the caller may
/// reuse its buffer. Consecutive copy-only shadow transfers of disjoint ranges
/// may execute concurrently in the worker; every non-copy operation (including
/// `EXECBUFFER`) is a strict per-context FIFO barrier.
pub(crate) fn submit_for_generation(
    expected_generation: u64,
    context: u32,
    op: u16,
    args: [u64; 12],
    payload: &[u8],
    response_capacity: usize,
) -> Result<GpuRpcCall, GpuRpcError> {
    match submit_with_fill_policy(
        expected_generation,
        context,
        op,
        args,
        payload.len(),
        response_capacity,
        true,
        |slot| {
            slot.copy_from_slice(payload);
            Ok::<(), core::convert::Infallible>(())
        },
    ) {
        Ok(Some(call)) => Ok(call),
        Ok(None) => Err(GpuRpcError::Protocol),
        Err(GpuRpcClosureError::Rpc(err)) => Err(err),
        Err(GpuRpcClosureError::Caller(never)) => match never {},
    }
}

pub(crate) fn try_submit_for_generation(
    expected_generation: u64,
    context: u32,
    op: u16,
    args: [u64; 12],
    payload: &[u8],
    response_capacity: usize,
) -> Result<Option<GpuRpcCall>, GpuRpcError> {
    match submit_with_fill_policy(
        expected_generation,
        context,
        op,
        args,
        payload.len(),
        response_capacity,
        false,
        |slot| {
            slot.copy_from_slice(payload);
            Ok::<(), core::convert::Infallible>(())
        },
    ) {
        Ok(call) => Ok(call),
        Err(GpuRpcClosureError::Rpc(err)) => Err(err),
        Err(GpuRpcClosureError::Caller(never)) => match never {},
    }
}

/// Publish one operation whose payload is written directly into the reserved
/// transport slot by `fill` without holding the global transport spin lock.
pub(crate) fn submit_with_fill_for_generation<E>(
    expected_generation: u64,
    context: u32,
    op: u16,
    args: [u64; 12],
    payload_bytes: usize,
    response_capacity: usize,
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<GpuRpcCall, GpuRpcClosureError<E>> {
    match submit_with_fill_policy(
        expected_generation,
        context,
        op,
        args,
        payload_bytes,
        response_capacity,
        true,
        fill,
    )? {
        Some(call) => Ok(call),
        None => Err(GpuRpcClosureError::Rpc(GpuRpcError::Protocol)),
    }
}

#[allow(clippy::too_many_arguments)]
fn submit_with_fill_policy<E>(
    expected_generation: u64,
    context: u32,
    op: u16,
    args: [u64; 12],
    payload_bytes: usize,
    response_capacity: usize,
    wait_for_credit: bool,
    fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<Option<GpuRpcCall>, GpuRpcClosureError<E>> {
    flush_prime_releases();
    let slot_bytes = DVM_GPU_RPC_TRANSPORT_SLOT_BYTES as usize;
    if context == 0 || payload_bytes > slot_bytes || response_capacity > slot_bytes {
        return Err(GpuRpcClosureError::Rpc(GpuRpcError::Invalid));
    }
    let needs_slot = payload_bytes != 0 || response_capacity != 0;
    let deadline = deadline_after(CALL_TIMEOUT_NANOS);

    // Phase 1: reserve pending entry, slot, ticket (and fence credit) under
    // STATE. When there is no request payload, publish in this same critical
    // section to avoid a second lock acquisition.
    let (index, ticket, slot, active_generation, record, slot_ptr, published) = loop {
        {
            let mut wakes = DeferredWakeBatch::new();
            let mut guard = STATE.lock();
            let inner = guard.as_mut().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
            let active_generation = inner.generation().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
            if expected_generation != 0 && active_generation != expected_generation {
                return Err(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable));
            }
            inner.drain_completions(|idx| wakes.record(idx)).map_err(GpuRpcClosureError::Rpc)?;
            if inner.ring_space()
                && let Some(index) = inner.free_pending()
                && (!needs_slot || inner.free_slots != 0)
            {
                let ticket = inner.next_ticket;
                let next_ticket = ticket.checked_add(1).ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Protocol))?;
                let slot = if needs_slot { inner.take_slot().unwrap_or(DVM_GPU_RPC_NO_SLOT) } else { DVM_GPU_RPC_NO_SLOT };
                let request = DvmGpuRpcRequest {
                    op, flags: 0, context, ticket, slot,
                    payload_bytes: payload_bytes as u32,
                    response_capacity: response_capacity as u32,
                    args,
                };
                let Some(record) = request.encode() else {
                    if slot != DVM_GPU_RPC_NO_SLOT {
                        inner.give_slot(slot);
                    }
                    return Err(GpuRpcClosureError::Rpc(GpuRpcError::Invalid));
                };
                let fence = if op_uses_fence(op) {
                    match inner.reserve_fence(ticket, context) {
                        Ok(index) => Some(index),
                        Err(error) => {
                            if slot != DVM_GPU_RPC_NO_SLOT {
                                inner.give_slot(slot);
                            }
                            return Err(GpuRpcClosureError::Rpc(error));
                        }
                    }
                } else {
                    None
                };
                inner.next_ticket = next_ticket;
                if payload_bytes == 0 {
                    inner.set_pending(index, Pending {
                        state: PendingState::Waiting,
                        ticket, op, context, slot,
                        generation: active_generation,
                        fence,
                        completion: None,
                    });
                    inner.publish_request(&record);
                    break (index, ticket, slot, active_generation, record, core::ptr::null_mut(), true);
                } else {
                    // Hold slot custody in Staging so the peer cannot observe
                    // it and no completion can match while `fill` runs unlocked.
                    inner.set_pending(index, Pending {
                        state: PendingState::Staging,
                        ticket, op, context, slot,
                        generation: active_generation,
                        fence,
                        completion: None,
                    });
                    let slot_ptr = inner.aperture.slot_ptr(slot);
                    break (index, ticket, slot, active_generation, record, slot_ptr, false);
                }
            }
        }
        if !wait_for_credit {
            return Ok(None);
        }
        if deadline.reached() {
            return Err(GpuRpcClosureError::Rpc(GpuRpcError::Timeout));
        }
        sleep_slice(|| {
            let mut wakes = DeferredWakeBatch::new();
            let mut guard = STATE.lock();
            let Some(inner) = guard.as_mut() else {
                return true;
            };
            if expected_generation != 0 && inner.generation() != Some(expected_generation) {
                return true;
            }
            if inner.drain_completions(|idx| wakes.record(idx)).is_err() {
                return true;
            }
            inner.ring_space()
                && inner.free_pending().is_some()
                && (!needs_slot || inner.free_slots != 0)
        });
    };

    if !published {
        let mut staging = StagingGuard { index, ticket, slot, op, armed: true };
        // SAFETY: `slot` is exclusively owned by this `PendingState::Staging`
        // entry, `payload_bytes <= DVM_GPU_RPC_TRANSPORT_SLOT_BYTES`, and no
        // request record references it until `publish_request` below.
        let slot_slice = unsafe { core::slice::from_raw_parts_mut(slot_ptr, payload_bytes) };
        fill(slot_slice).map_err(GpuRpcClosureError::Caller)?;

        // Phase 2: re-check generation and ring space, then publish.
        loop {
            {
                let mut wakes = DeferredWakeBatch::new();
                let mut guard = STATE.lock();
                let inner = guard.as_mut().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
                if inner.generation() != Some(active_generation) {
                    return Err(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable));
                }
                inner.drain_completions(|idx| wakes.record(idx)).map_err(GpuRpcClosureError::Rpc)?;
                if inner.ring_space() {
                    inner.pending[index].state = PendingState::Waiting;
                    inner.publish_request(&record);
                    staging.armed = false;
                    break;
                }
            }
            if !wait_for_credit {
                return Ok(None);
            }
            if deadline.reached() {
                return Err(GpuRpcClosureError::Rpc(GpuRpcError::Timeout));
            }
            sleep_slice(|| {
                let mut wakes = DeferredWakeBatch::new();
                let mut guard = STATE.lock();
                let Some(inner) = guard.as_mut() else {
                    return true;
                };
                if inner.generation() != Some(active_generation) {
                    return true;
                }
                if inner.drain_completions(|idx| wakes.record(idx)).is_err() {
                    return true;
                }
                inner.ring_space()
            });
        }
    }

    Ok(Some(GpuRpcCall {
        index,
        ticket,
        slot,
        op,
        response_capacity: response_capacity as u32,
        generation: active_generation,
        deadline,
        owned: true,
    }))
}

/// Wait for a submitted operation and copy its response.
pub(crate) fn wait_for_generation(
    call: GpuRpcCall,
    response: &mut [u8],
) -> Result<(GpuRpcReply, u64), GpuRpcError> {
    match wait_with_consume_for_generation(call, |bytes| {
        if bytes.len() > response.len() {
            return Err(GpuRpcError::Protocol);
        }
        response[..bytes.len()].copy_from_slice(bytes);
        Ok(())
    }) {
        Ok(result) => Ok(result),
        Err(GpuRpcClosureError::Rpc(err)) | Err(GpuRpcClosureError::Caller(err)) => Err(err),
    }
}

enum SettledReply {
    Finished { status: i32, results: [u64; 12] },
    Consume { status: i32, results: [u64; 12], ptr: *mut u8, bytes: usize },
}

#[allow(clippy::too_many_arguments)]
fn try_take_settled<E>(
    inner: &mut Inner,
    wakes: &mut DeferredWakeBatch,
    index: usize,
    ticket: u64,
    slot: u32,
    op: u16,
    response_capacity: u32,
    active_generation: u64,
    deadline: crate::arch::rtc::Deadline,
) -> Result<Option<SettledReply>, GpuRpcClosureError<E>> {
    if let Err(error) = inner.drain_completions(|idx| wakes.record(idx)) {
        inner.abandon(index);
        clear_waiter(index);
        return Err(GpuRpcClosureError::Rpc(error));
    }
    if inner.generation() != Some(active_generation) {
        if inner.pending[index].state == PendingState::Done {
            clear_waiter(index);
            if op_uses_fence(op) {
                inner.retire_fence(ticket);
            }
            inner.finish_call(index, slot);
        } else {
            inner.abandon(index);
            clear_waiter(index);
        }
        return Err(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable));
    }
    if inner.pending[index].state != PendingState::Done {
        if deadline.reached() {
            inner.abandon(index);
            clear_waiter(index);
            return Err(GpuRpcClosureError::Rpc(GpuRpcError::Timeout));
        }
        return Ok(None);
    }
    let completion = inner.pending[index]
        .completion
        .take()
        .ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Protocol))?;
    clear_waiter(index);
    if completion.status == 0 && completion.payload_bytes != 0 {
        let bytes = completion.payload_bytes as usize;
        if slot == DVM_GPU_RPC_NO_SLOT || bytes > response_capacity as usize {
            if op_uses_fence(op) {
                inner.retire_fence(ticket);
            }
            inner.finish_call(index, slot);
            return Err(GpuRpcClosureError::Rpc(GpuRpcError::Protocol));
        }
        // Leave the slot reserved (`PendingState::Done`) while `consume`
        // reads it outside the global lock; `FinishGuard` releases it.
        Ok(Some(SettledReply::Consume {
            status: completion.status,
            results: completion.results,
            ptr: inner.aperture.slot_ptr(slot),
            bytes,
        }))
    } else {
        inner.finish_call(index, slot);
        Ok(Some(SettledReply::Finished { status: completion.status, results: completion.results }))
    }
}

/// Wait for a submitted operation and invoke `consume` directly on the
/// completed response slot slice outside the global transport spin lock.
pub(crate) fn wait_with_consume_for_generation<E>(
    mut call: GpuRpcCall,
    consume: impl FnOnce(&[u8]) -> Result<(), E>,
) -> Result<(GpuRpcReply, u64), GpuRpcClosureError<E>> {
    // Every path below settles the entry itself.
    call.owned = false;
    let GpuRpcCall { index, ticket, slot, op, response_capacity, generation: active_generation, deadline, .. } = call;

    // Snapshot before the initial check so a drain on another CPU cannot slip
    // past the lock-free poll guard undetected.
    let (mut last_prod, mut last_drain) = completion_poll_snapshot();
    // Fast path: check immediately once before polling or parking.
    let initial = {
        let mut wakes = DeferredWakeBatch::new();
        let mut guard = STATE.lock();
        let inner = guard.as_mut().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
        try_take_settled(inner, &mut wakes, index, ticket, slot, op, response_capacity, active_generation, deadline)?
    };
    let settled = if let Some(done) = initial {
        done
    } else {
        // Bounded adaptive poll before yielding the CPU to `sleep_slice`.
        let poll_start = crate::arch::rtc::monotonic_nanos();
        let poll_deadline_ns = poll_start.saturating_add(RPC_POLL.budget_ns());
        let mut now_ns = poll_start;
        let mut spin_iter = 0u32;
        let mut polled = None;
        while now_ns < poll_deadline_ns && !deadline.reached() {
            for _ in 0..POLL_PAUSE_ITERS {
                core::hint::spin_loop();
            }
            spin_iter = spin_iter.wrapping_add(1);
            if completion_poll_changed(active_generation, last_prod, last_drain, spin_iter & 15 == 0)
            {
                let mut wakes = DeferredWakeBatch::new();
                if let Some(mut guard) = STATE.try_lock() {
                    let inner = guard.as_mut().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
                    if let Some(done) =
                        try_take_settled(inner, &mut wakes, index, ticket, slot, op, response_capacity, active_generation, deadline)?
                    {
                        if spin_iter & 3 != 0 {
                            now_ns = crate::arch::rtc::monotonic_nanos();
                        }
                        RPC_POLL.record_hit(now_ns.saturating_sub(poll_start));
                        polled = Some(done);
                        break;
                    }
                    (last_prod, last_drain) = completion_poll_snapshot();
                }
            }
            if spin_iter & 3 == 0 {
                now_ns = crate::arch::rtc::monotonic_nanos();
            }
        }
        if let Some(done) = polled {
            done
        } else {
            RPC_POLL.record_miss();
            let task = crate::multitask::current_task_id().unwrap_or(0);
            let result_cell: core::cell::Cell<Option<Result<SettledReply, GpuRpcClosureError<E>>>> =
                core::cell::Cell::new(None);
            loop {
                {
                    let mut wakes = DeferredWakeBatch::new();
                    let mut guard = STATE.lock();
                    let inner = guard.as_mut().ok_or(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))?;
                    if let Some(done) =
                        try_take_settled(inner, &mut wakes, index, ticket, slot, op, response_capacity, active_generation, deadline)?
                    {
                        break done;
                    }
                    set_waiter(index, task);
                }
                sleep_slice(|| {
                    if let Some(done) = result_cell.take() {
                        result_cell.set(Some(done));
                        return true;
                    }
                    let mut wakes = DeferredWakeBatch::new();
                    let mut guard = STATE.lock();
                    match guard.as_mut() {
                        Some(inner) => match try_take_settled(
                            inner, &mut wakes, index, ticket, slot, op, response_capacity, active_generation, deadline,
                        ) {
                            Ok(Some(done)) => {
                                result_cell.set(Some(Ok(done)));
                                true
                            }
                            Ok(None) => false,
                            Err(err) => {
                                result_cell.set(Some(Err(err)));
                                true
                            }
                        },
                        None => {
                            result_cell.set(Some(Err(GpuRpcClosureError::Rpc(GpuRpcError::Unavailable))));
                            true
                        }
                    }
                });
                if let Some(settled) = result_cell.take() {
                    break settled?;
                }
            }
        }
    };

    let (status, results, slot_ptr) = match settled {
        SettledReply::Finished { status, results } => (status, results, None),
        SettledReply::Consume { status, results, ptr, bytes } => (status, results, Some((ptr, bytes))),
    };
    let mut reply = GpuRpcReply {
        ticket,
        status,
        payload_bytes: 0,
        results,
    };
    if let Some((ptr, bytes)) = slot_ptr {
        let _finish = FinishGuard { index, slot, armed: true };
        // SAFETY: the worker published `bytes` into our exclusive slot before
        // advancing the completion cursor (Acquire above); `FinishGuard` holds
        // slot ownership until `consume` returns or unwinds.
        let slice = unsafe { core::slice::from_raw_parts(ptr, bytes) };
        consume(slice).map_err(GpuRpcClosureError::Caller)?;
        reply.payload_bytes = bytes;
    }
    Ok((reply, active_generation))
}

/// A pending fence yields `None`; unknown tickets, malformed ring cursors
/// and a withdrawn provider are errors, not pending work. When `retire` is
/// true, a signaled fence is retired atomically under the same lock.
fn fence_status(expected_generation: u64, ticket: u64, retire: bool) -> Result<Option<i32>, GpuRpcError> {
    let mut wakes = DeferredWakeBatch::new();
    let mut guard = STATE.lock();
    let inner = guard.as_mut().ok_or(GpuRpcError::Unavailable)?;
    inner.drain_completions(|idx| wakes.record(idx))?;
    let result = inner.fence_result(expected_generation, ticket)?;
    if retire && result.is_some() {
        inner.retire_fence(ticket);
    }
    Ok(result)
}

fn try_fence_status(expected_generation: u64, ticket: u64, retire: bool) -> Option<Result<Option<i32>, GpuRpcError>> {
    let mut wakes = DeferredWakeBatch::new();
    let mut guard = STATE.try_lock()?;
    let Some(inner) = guard.as_mut() else {
        return Some(Err(GpuRpcError::Unavailable));
    };
    if let Err(err) = inner.drain_completions(|idx| wakes.record(idx)) {
        return Some(Err(err));
    }
    let result = match inner.fence_result(expected_generation, ticket) {
        Ok(res) => res,
        Err(err) => return Some(Err(err)),
    };
    if retire && result.is_some() {
        inner.retire_fence(ticket);
    }
    Some(Ok(result))
}

impl Inner {
    fn fence_result(&self, expected_generation: u64, ticket: u64) -> Result<Option<i32>, GpuRpcError> {
        if expected_generation == 0 || self.generation() != Some(expected_generation) {
            return Err(GpuRpcError::Unavailable);
        }
        let mut state = None;
        if self.active_fences != 0 {
            'words: for (word_idx, &word_val) in self.fence_used.iter().enumerate() {
                let mut bits = word_val;
                while bits != 0 {
                    let bit = bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let fence = &self.fences[word_idx * 64 + bit];
                    if fence.ticket == ticket {
                        state = Some(fence.state);
                        break 'words;
                    }
                }
            }
        }
        match state {
            Some(FenceState::Signaled(status)) => Ok(Some(status)),
            Some(FenceState::Pending) => Ok(None),
            _ => Err(GpuRpcError::Protocol),
        }
    }
}

/// Poll whether `ticket`'s fence has already signaled without blocking.
/// Returns `Ok(None)` while still pending; atomically retires the scoreboard
/// entry before returning `Ok(Some(status))`.
pub(crate) fn fence_poll_for_generation(
    expected_generation: u64,
    ticket: u64,
) -> Result<Option<i32>, GpuRpcError> {
    fence_status(expected_generation, ticket, true)
}

/// Non-retiring poll for shared fence objects whose owner calls
/// [`fence_release`] exactly once after latching the terminal outcome.
pub(crate) fn fence_peek_for_generation(
    expected_generation: u64,
    ticket: u64,
) -> Result<Option<i32>, GpuRpcError> {
    fence_status(expected_generation, ticket, false)
}

/// Wait until the fence signals, `timeout_nanos` passes, or the provider
/// leaves `expected_generation` (crash/restart). Retires the signaled entry
/// atomically before returning `Ok`.
pub(crate) fn fence_wait_for_generation(
    expected_generation: u64,
    ticket: u64,
    timeout_nanos: u64,
) -> Result<i32, GpuRpcError> {
    fence_wait_inner(expected_generation, ticket, timeout_nanos, true)
}

/// Non-retiring wait for shared fence objects whose owner calls
/// [`fence_release`] exactly once after latching the terminal outcome.
pub(crate) fn fence_wait_peek_for_generation(
    expected_generation: u64,
    ticket: u64,
    timeout_nanos: u64,
) -> Result<i32, GpuRpcError> {
    fence_wait_inner(expected_generation, ticket, timeout_nanos, false)
}

/// Monotonic hint counter bumped on every GPU RPC doorbell interrupt before
/// waking [`FENCE_WAITERS`].
pub(crate) fn fence_irq_epoch() -> u64 {
    IRQ_COUNT.load(Ordering::Acquire)
}

/// RAII registration of `task_id` for wakeups on GPU RPC doorbell interrupts.
pub struct FenceWaitGuard {
    inner: Option<wait::FenceWait<'static, 64>>,
    _cmp_armed: CmpSleepGuard,
}

impl FenceWaitGuard {
    pub const fn empty() -> Self {
        Self { inner: None, _cmp_armed: CmpSleepGuard::empty() }
    }

    /// True if armed (or empty) and no GPU RPC interrupt arrived since `seen_epoch`.
    pub fn still_matches(&self, seen_epoch: u64) -> bool {
        if self.inner.is_none() {
            return true;
        }
        !wait::irq_after_arm(&IRQ_COUNT, seen_epoch)
    }
}

pub(crate) fn arm_fence_waiter(task_id: u64) -> (FenceWaitGuard, bool) {
    match FENCE_WAITERS.arm(task_id) {
        Some(wait) => (FenceWaitGuard { inner: Some(wait), _cmp_armed: arm_cmp_sleep() }, false),
        None => {
            if task_id != 0 {
                record_fence_waiter_saturated();
            }
            (FenceWaitGuard::empty(), true)
        }
    }
}

fn fence_wait_inner(
    expected_generation: u64,
    ticket: u64,
    timeout_nanos: u64,
    retire: bool,
) -> Result<i32, GpuRpcError> {
    let deadline = deadline_after(timeout_nanos);
    let (mut last_prod, mut last_drain) = completion_poll_snapshot();
    if let Some(status) = fence_status(expected_generation, ticket, retire)? {
        return Ok(status);
    }
    // Bounded adaptive poll before parking in `sleep_slice`.
    let poll_start = crate::arch::rtc::monotonic_nanos();
    let poll_deadline_ns = poll_start.saturating_add(FENCE_POLL.budget_ns());
    let mut now_ns = poll_start;
    let mut spin_iter = 0u32;
    while now_ns < poll_deadline_ns && !deadline.reached() {
        for _ in 0..POLL_PAUSE_ITERS {
            core::hint::spin_loop();
        }
        spin_iter = spin_iter.wrapping_add(1);
        if completion_poll_changed(expected_generation, last_prod, last_drain, spin_iter & 15 == 0) {
            match try_fence_status(expected_generation, ticket, retire) {
                None => {}
                Some(Ok(Some(status))) => {
                    if spin_iter & 3 != 0 {
                        now_ns = crate::arch::rtc::monotonic_nanos();
                    }
                    FENCE_POLL.record_hit(now_ns.saturating_sub(poll_start));
                    return Ok(status);
                }
                Some(Ok(None)) => (last_prod, last_drain) = completion_poll_snapshot(),
                Some(Err(err)) => return Err(err),
            }
        }
        if spin_iter & 3 == 0 {
            now_ns = crate::arch::rtc::monotonic_nanos();
        }
    }
    FENCE_POLL.record_miss();
    // A saturated IRQ waiter table falls back to `SATURATED_WAIT_SLICE_NANOS`
    // and retries registration each iteration so an already-issued job never
    // stalls for a full 20 ms slice.
    let task_id = crate::multitask::current_task_id().unwrap_or(0);
    let mut armed = FENCE_WAITERS.arm(task_id);
    if armed.is_none() && task_id != 0 {
        record_fence_waiter_saturated();
    }
    let terminal: core::cell::Cell<Option<Result<i32, GpuRpcError>>> = core::cell::Cell::new(None);
    loop {
        if deadline.reached() {
            return Err(GpuRpcError::Timeout);
        }
        if armed.is_none() {
            armed = FENCE_WAITERS.arm(task_id);
        }
        let slice_nanos = fence_wait_slice_nanos(armed.is_some());
        sleep_slice_with_timeout(|| {
            if let Some(done) = terminal.take() {
                terminal.set(Some(done));
                return true;
            }
            match fence_status(expected_generation, ticket, retire) {
                Ok(None) => false,
                Ok(Some(status)) => {
                    terminal.set(Some(Ok(status)));
                    true
                }
                Err(err) => {
                    terminal.set(Some(Err(err)));
                    true
                }
            }
        }, slice_nanos);
        if let Some(result) = terminal.take() {
            return result;
        }
        if let Some(status) = fence_status(expected_generation, ticket, retire)? {
            return Ok(status);
        }
    }
}

#[inline]
fn publish_active_fences(next: usize) {
    #[cfg(not(test))]
    ACTIVE_FENCES.store(next, Ordering::Release);
    #[cfg(test)]
    let _ = next;
}

/// Forget a fence the caller no longer needs.
pub(crate) fn fence_release(ticket: u64) {
    #[cfg(not(test))]
    if ACTIVE_FENCES.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(inner) = STATE.lock().as_mut() {
        inner.retire_fence(ticket);
    }
}

/// Discard a closed context's scoreboard entries. The peer owns the actual
/// fences and any late signal is ignored by exact (ticket, context) matching.
pub(crate) fn fence_release_context(context: u32) {
    #[cfg(not(test))]
    if ACTIVE_FENCES.load(Ordering::Acquire) == 0 {
        return;
    }
    if let Some(inner) = STATE.lock().as_mut() {
        if inner.active_fences == 0 {
            return;
        }
        let mut active = 0usize;
        for word_idx in 0..FENCE_WORDS {
            let mut bits = inner.fence_used[word_idx];
            let mut next_word = bits;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let slot = word_idx * 64 + bit;
                let fence = &mut inner.fences[slot];
                fence.retire_context(context);
                if fence.state != FenceState::Free {
                    active += 1;
                } else {
                    next_word &= !(1u64 << bit);
                }
            }
            inner.fence_used[word_idx] = next_word;
        }
        inner.set_active_fences(active);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use driver_domain_protocol::{
        DVM_GPU_RPC_OP_EXECBUFFER as DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST, DVM_GPU_RPC_OP_GETPARAM,
        DVM_GPU_RPC_OP_TRANSFER_FROM_HOST,
        DVM_GPU_RPC_TRANSPORT_USED_BYTES,
    };
    use std::vec;
    use std::vec::Vec;

    /// Host memory standing in for the BAR, with a scripted DVM peer.
    struct Harness {
        memory: Vec<u8>,
    }

    impl Harness {
        fn new() -> (Self, Inner) {
            let mut memory = vec![0u8; DVM_GPU_RPC_TRANSPORT_USED_BYTES as usize];
            let header = DvmGpuRpcTransportHeader::new(1).encode().unwrap();
            memory[..header.len()].copy_from_slice(&header);
            let base = memory.as_mut_ptr();
            let inner = Inner::new(Aperture { base }, None, &DvmGpuRpcTransportHeader::new(1));
            (Self { memory }, inner)
        }

        fn base(&mut self) -> Aperture {
            Aperture { base: self.memory.as_mut_ptr() }
        }

        fn peer_mark_ready(&mut self, mask: u64) {
            let aperture = self.base();
            aperture.word64(DVM_GPU_RPC_TRANSPORT_CAPSET_MASK_OFFSET).store(mask, Ordering::Release);
            aperture.word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET).fetch_or(DVM_GPU_RPC_FLAG_DVM_READY, Ordering::AcqRel);
        }

        /// The DVM consumes the oldest request and returns it decoded.
        fn peer_take_request(&mut self) -> DvmGpuRpcRequest {
            let aperture = self.base();
            let consumer = aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET).load(Ordering::Acquire);
            let mut record = [0u8; DVM_GPU_RPC_TRANSPORT_RECORD_BYTES];
            // SAFETY: test-owned memory, in bounds.
            unsafe { core::ptr::copy_nonoverlapping(aperture.request_entry(consumer), record.as_mut_ptr(), record.len()) };
            aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET).store(consumer + 1, Ordering::Release);
            DvmGpuRpcRequest::decode(&record).unwrap()
        }

        fn peer_complete(&mut self, completion: DvmGpuRpcCompletion) {
            let aperture = self.base();
            let producer = aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET).load(Ordering::Acquire);
            let bytes = completion.encode().unwrap();
            // SAFETY: test-owned memory, in bounds.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), aperture.completion_entry(producer) as *mut u8, bytes.len()) };
            aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET).store(producer + 1, Ordering::Release);
        }
    }

    fn reply_for(request: &DvmGpuRpcRequest, status: i32, results: [u64; 12]) -> DvmGpuRpcCompletion {
        DvmGpuRpcCompletion {
            op: request.op,
            flags: 0,
            context: request.context,
            ticket: request.ticket,
            status,
            payload_bytes: 0,
            results,
        }
    }

    fn submit(inner: &mut Inner, op: u16, slot: u32) -> (usize, u64) {
        let index = inner.free_pending().unwrap();
        let ticket = inner.next_ticket;
        inner.next_ticket += 1;
        let fence = (op == DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST).then(|| inner.reserve_fence(ticket, 7).unwrap());
        inner.set_pending(index, Pending { state: PendingState::Waiting, ticket, op, context: 7, slot, generation: inner.generation().unwrap_or(0), fence, completion: None });
        let request = DvmGpuRpcRequest {
            op,
            flags: 0,
            context: 7,
            ticket,
            slot,
            payload_bytes: if op == DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST { 16 } else { 0 },
            response_capacity: if slot == DVM_GPU_RPC_NO_SLOT { 0 } else { 16 },
            args: {
                let mut args = [0; 12];
                if op == DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST {
                    args[0] = 16;
                }
                if op == DVM_GPU_RPC_OP_PRIME_EXPORT {
                    args[0] = 1;
                }
                if op == DVM_GPU_RPC_OP_TRANSFER_FROM_HOST {
                    args[9] = 16;
                    args[10] = driver_domain_protocol::DVM_GPU_RPC_TRANSFER_COPY;
                }
                args
            },
        };
        inner.publish_request(&request.encode().unwrap());
        (index, ticket)
    }

    #[test]
    fn identity_is_visible_only_after_readiness_and_only_when_well_formed() {
        use driver_domain_protocol::{DvmGpuRpcIdentity, DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET};
        let (mut harness, inner) = Harness::new();
        let published = DvmGpuRpcIdentity {
            vendor_id: 0x1af4,
            device_id: 0x1050,
            subvendor_id: 0x1af4,
            subdevice_id: 0x1100,
            domain: 0,
            bus: 0,
            dev: 3,
            func: 0,
            revision: 1,
        };
        let aperture = harness.base();
        for (index, chunk) in published.encode().chunks_exact(8).enumerate() {
            aperture
                .word64(DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET + index * 8)
                .store(u64::from_le_bytes(chunk.try_into().unwrap()), Ordering::Release);
        }
        assert_eq!(inner.identity(), None, "not ready yet");
        harness.peer_mark_ready(0x6);
        assert_eq!(inner.identity(), Some(published));
        // A forged word (bad pad byte) reads as "no identity", not as garbage.
        harness.base().word64(DVM_GPU_RPC_TRANSPORT_IDENTITY_OFFSET + 8).fetch_or(1 << 56, Ordering::AcqRel);
        assert_eq!(inner.identity(), None);
    }

    #[test]
    fn pool_descriptor_is_visible_only_after_pool_ready_flag() {
        let (mut harness, inner) = Harness::new();
        let published = DvmGpuPoolDescriptor {
            gpa: 0x1_8000_0000,
            bytes: 0x1000_0000,
            dvm_gpa: 0x8000_0000,
            node: 1,
        };
        let aperture = harness.base();
        for (index, chunk) in published.encode().chunks_exact(8).enumerate() {
            aperture
                .word64(DVM_GPU_RPC_TRANSPORT_POOL_OFFSET + index * 8)
                .store(u64::from_le_bytes(chunk.try_into().unwrap()), Ordering::Release);
        }
        assert_eq!(inner.pool_descriptor(), None, "not ready yet");
        harness.peer_mark_ready(0x6);
        assert_eq!(inner.pool_descriptor(), None, "POOL_READY not set");
        harness
            .base()
            .word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET)
            .fetch_or(DVM_GPU_RPC_FLAG_POOL_READY, Ordering::AcqRel);
        assert_eq!(inner.pool_descriptor(), Some(published));
    }

    #[test]
    fn request_reaches_the_peer_and_its_completion_matches_by_ticket() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        assert!(inner.dvm_ready());
        assert_eq!(inner.capset_mask(), 0x6);
        let (index, ticket) = submit(&mut inner, DVM_GPU_RPC_OP_GETPARAM, DVM_GPU_RPC_NO_SLOT);
        let request = harness.peer_take_request();
        assert_eq!(request.ticket, ticket);
        let mut results = [0; 12];
        results[0] = 1;
        harness.peer_complete(reply_for(&request, 0, results));
        let mut woken = Vec::new();
        inner.drain_completions(|i| woken.push(i)).unwrap();
        assert_eq!(woken, [index]);
        assert_eq!(inner.pending[index].state, PendingState::Done);
        assert_eq!(inner.pending[index].completion.unwrap().results[0], 1);
    }

    #[test]
    fn unmatched_and_malformed_completions_are_dropped_not_trusted() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let (index, _) = submit(&mut inner, DVM_GPU_RPC_OP_GETPARAM, DVM_GPU_RPC_NO_SLOT);
        let request = harness.peer_take_request();
        let mut stale = reply_for(&request, 0, [0; 12]);
        stale.ticket += 1000;
        harness.peer_complete(stale);
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Waiting);
        assert_eq!(inner.dropped_completions, 1);
        // A garbage record (undecodable) is counted and skipped.
        let aperture = harness.base();
        let producer = aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET).load(Ordering::Acquire);
        // SAFETY: test-owned memory, in bounds.
        unsafe { core::ptr::write_bytes(aperture.completion_entry(producer) as *mut u8, 0xff, DVM_GPU_RPC_TRANSPORT_RECORD_BYTES) };
        aperture.word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET).store(producer + 1, Ordering::Release);
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 2);
    }

    #[test]
    fn forged_completion_cursor_is_a_protocol_error() {
        let (mut harness, mut inner) = Harness::new();
        let aperture = harness.base();
        aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
            .store(u64::from(DVM_GPU_RPC_TRANSPORT_RING_DEPTH) + 5, Ordering::Release);
        assert_eq!(inner.drain_completions(|_| {}), Err(GpuRpcError::Protocol));
    }

    #[test]
    fn abandoned_prime_releases_exact_export_in_original_generation() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        for active in [true, false] {
            let generation = inner.generation().unwrap();
            let (index, _) = submit(&mut inner, DVM_GPU_RPC_OP_PRIME_EXPORT, DVM_GPU_RPC_NO_SLOT);
            inner.pending[index].state = PendingState::Abandoned;
            let request = harness.peer_take_request();
            let mut results = [0; 12];
            results[0] = 42;
            let exact = reply_for(&request, 0, results);
            harness.peer_complete(DvmGpuRpcCompletion { context: request.context + 1, ..exact });
            inner.drain_completions(|_| panic!("abandoned operation woke a waiter")).unwrap();
            assert_eq!(inner.pending[index].state, PendingState::Abandoned);
            if !active {
                harness.base().word64(driver_domain_protocol::DVM_GPU_RPC_TRANSPORT_GENERATION_OFFSET)
                    .store(generation + 1, Ordering::Release);
            }
            harness.peer_complete(exact);
            inner.drain_completions(|_| panic!("abandoned operation woke a waiter")).unwrap();
            assert_eq!(inner.pending[index].state, PendingState::Free);
            if active {
                let release = harness.peer_take_request();
                assert_eq!((release.op, release.args[0], release.args[1]),
                    (DVM_GPU_RPC_OP_PRIME_RELEASE, 42, generation));
            }
            assert_eq!(inner.request_producer, if active { 2 } else { 3 });
        }
    }

    #[test]
    fn abandoned_entry_keeps_its_slot_until_the_late_completion() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let slot = inner.take_slot().unwrap();
        let (index, _) = submit(&mut inner, DVM_GPU_RPC_OP_TRANSFER_FROM_HOST, slot);
        let free_before = inner.free_slots;
        inner.pending[index].state = PendingState::Abandoned;
        assert_eq!(inner.free_slots, free_before, "timeout must not release the slot");
        let request = harness.peer_take_request();
        let exact = reply_for(&request, 0, [0; 12]);
        harness.peer_complete(DvmGpuRpcCompletion { context: request.context + 1, ..exact });
        harness.peer_complete(DvmGpuRpcCompletion { op: DVM_GPU_RPC_OP_GETPARAM, ..exact });
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Abandoned);
        assert_eq!(inner.free_slots, free_before, "foreign replies must not release the slot");
        harness.peer_complete(exact);
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Free);
        assert_eq!(inner.free_slots & (1 << slot), 1 << slot, "late completion releases the slot");
    }

    #[test]
    fn fence_signal_marks_only_the_registered_ticket() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let slot = inner.reserve_fence(42, 7).unwrap();
        assert!(inner.fences[slot].grant(42, 7));
        let mut completion = DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_FENCE_SIGNAL,
            flags: 0,
            context: 7,
            ticket: 43,
            status: 0,
            payload_bytes: 0,
            results: [0; 12],
        };
        harness.peer_complete(completion);
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 1);
        completion.ticket = 42;
        harness.peer_complete(DvmGpuRpcCompletion { context: 8, ..completion });
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 2);
        assert_eq!(inner.fences[0].state, FenceState::Pending);
        completion.status = -5;
        harness.peer_complete(completion);
        inner.drain_completions(|_| {}).unwrap();
        assert!(inner.fences.iter().any(|fence| fence.ticket == 42 && fence.state == FenceState::Signaled(-5)));
    }

    #[test]
    fn granted_out_fence_is_registered_before_its_signal_can_be_drained() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let exec_slot = inner.take_slot().unwrap();
        let (index, ticket) = submit(&mut inner, DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST, exec_slot);
        let request = harness.peer_take_request();
        let mut granted = [0; 12];
        granted[0] = 1;
        harness.peer_complete(reply_for(&request, 0, granted));
        // The signal follows in the same drain batch, before the caller ran.
        harness.peer_complete(DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_FENCE_SIGNAL,
            flags: 0,
            context: 7,
            ticket,
            status: 0,
            payload_bytes: 0,
            results: [0; 12],
        });
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Done);
        assert_eq!(inner.dropped_completions, 0);
        assert!(inner.fences.iter().any(|fence| fence.ticket == ticket && fence.state == FenceState::Signaled(0)));
    }

    #[test]
    fn late_submit_reply_cannot_grant_reused_fence_credit() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let slot = inner.take_slot().unwrap();
        let (index, _) = submit(&mut inner, DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST, slot);
        let request = harness.peer_take_request();
        let credit = inner.pending[index].fence.unwrap();
        inner.abandon(index);
        assert_eq!(inner.free_slots & (1 << slot), 0);
        assert_eq!(inner.reserve_fence(request.ticket + 1, 8), Ok(credit));
        let mut granted = [0; 12];
        granted[0] = 1;
        harness.peer_complete(reply_for(&request, 0, granted));
        harness.peer_complete(DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_FENCE_SIGNAL,
            ..reply_for(&request, 0, [0; 12])
        });
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.fences[credit].state, FenceState::Reserved);
        assert_eq!(inner.fences[credit].ticket, request.ticket + 1);
        assert_eq!(inner.free_slots & (1 << slot), 1 << slot);
        assert_eq!(inner.dropped_completions, 1);
    }

    #[test]
    fn ungranted_submit_and_withdrawn_generation_do_not_yield_a_success_fence() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let slot = inner.take_slot().unwrap();
        let (index, ticket) = submit(&mut inner, DVM_GPU_RPC_OP_EXECBUFFER_FOR_TEST, slot);
        let request = harness.peer_take_request();
        let credit = inner.pending[index].fence.unwrap();
        harness.peer_complete(reply_for(&request, -12, [0; 12]));
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.fences[credit].state, FenceState::Free);
        assert_eq!(inner.reserve_fence(ticket + 1, 7), Ok(credit));
        assert!(inner.fences[credit].grant(ticket + 1, 7));
        assert!(inner.fences[credit].signal(ticket + 1, 7, 0));
        let generation = inner.generation().unwrap();
        assert_eq!(inner.fence_result(generation, ticket + 1), Ok(Some(0)));
        harness.base().word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET).store(0, Ordering::Release);
        assert_eq!(inner.fence_result(generation, ticket + 1), Err(GpuRpcError::Unavailable));
    }

    #[test]
    fn syncobj_export_sync_file_grants_and_signals_async_fence() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0);
        harness.base().word32(DVM_GPU_RPC_TRANSPORT_FLAGS_OFFSET).store(
            DVM_GPU_RPC_FLAG_DVM_READY | DVM_GPU_RPC_FLAG_POOL_READY,
            Ordering::Release,
        );
        let generation = inner.generation().unwrap();
        let ticket = inner.next_ticket;
        inner.next_ticket += 1;
        let index = inner.free_pending().unwrap();
        let fence_slot = inner.reserve_fence(ticket, 7).unwrap();
        let mut args = [0u64; 12];
        args[0] = 9;
        let request = DvmGpuRpcRequest {
            op: DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE,
            flags: 0,
            context: 7,
            ticket,
            slot: DVM_GPU_RPC_NO_SLOT,
            payload_bytes: 0,
            response_capacity: 0,
            args,
        };
        inner.set_pending(index, Pending {
            state: PendingState::Waiting,
            ticket,
            op: DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE,
            context: 7,
            slot: DVM_GPU_RPC_NO_SLOT,
            generation,
            fence: Some(fence_slot),
            completion: None,
        });
        inner.publish_request(&request.encode().unwrap());
        let peer_req = harness.peer_take_request();
        assert_eq!(peer_req.op, DVM_GPU_RPC_OP_SYNCOBJ_EXPORT_SYNC_FILE);
        let mut granted = [0u64; 12];
        granted[0] = 1;
        harness.peer_complete(reply_for(&peer_req, 0, granted));
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.fence_result(generation, ticket), Ok(None));
        harness.peer_complete(DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_FENCE_SIGNAL,
            ..reply_for(&peer_req, 0, [0; 12])
        });
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.fence_result(generation, ticket), Ok(Some(0)));
        inner.retire_fence(ticket);
        assert_eq!(inner.fences[fence_slot].state, FenceState::Free);
    }

    #[test]
    fn completion_that_does_not_echo_the_request_is_not_accepted() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let (index, _) = submit(&mut inner, DVM_GPU_RPC_OP_GETPARAM, DVM_GPU_RPC_NO_SLOT);
        let request = harness.peer_take_request();
        let mut wrong = reply_for(&request, 0, [0; 12]);
        wrong.context += 1;
        harness.peer_complete(wrong);
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Waiting);
        assert_eq!(inner.dropped_completions, 1);
    }

    #[test]
    fn ring_space_refuses_a_forged_consumer_and_a_full_ring() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let aperture = harness.base();
        assert!(inner.ring_space());
        aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET).store(9, Ordering::Release);
        assert!(!inner.ring_space(), "consumer ahead of the producer");
        aperture.word64(DVM_GPU_RPC_TRANSPORT_REQUEST_CONSUMER_OFFSET).store(0, Ordering::Release);
        for _ in 0..DVM_GPU_RPC_TRANSPORT_RING_DEPTH {
            assert!(inner.ring_space());
            inner.request_producer += 1;
        }
        assert!(!inner.ring_space(), "full ring");
    }

    #[test]
    fn slots_are_exclusive_and_bounded() {
        let (_harness, mut inner) = Harness::new();
        let mut taken = Vec::new();
        while let Some(slot) = inner.take_slot() {
            taken.push(slot);
        }
        assert_eq!(taken.len(), DVM_GPU_RPC_TRANSPORT_SLOT_COUNT as usize);
        taken.sort_unstable();
        taken.dedup();
        assert_eq!(taken.len(), DVM_GPU_RPC_TRANSPORT_SLOT_COUNT as usize);
        inner.give_slot(5);
        assert_eq!(inner.take_slot(), Some(5));
        assert!(fixed_shared_bar_shape(false, true, DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES));
        assert!(!fixed_shared_bar_shape(false, true, DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES / 2));
        assert!(!fixed_shared_bar_shape(true, true, DVM_GPU_RPC_TRANSPORT_APERTURE_BYTES));
    }

    #[test]
    fn staging_state_rejects_replies_and_is_not_free() {
        let key = ReplyKey { ticket: 1, context: 7, op: DVM_GPU_RPC_OP_GETPARAM };
        assert!(!PendingState::Staging.admits_reply(key, key));
        assert_ne!(PendingState::Staging, PendingState::Free);
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let slot = inner.take_slot().unwrap();
        let index = inner.free_pending().unwrap();
        let ticket = inner.next_ticket;
        inner.next_ticket += 1;
        inner.set_pending(index, Pending {
            state: PendingState::Staging,
            ticket,
            op: DVM_GPU_RPC_OP_TRANSFER_FROM_HOST,
            context: 7,
            slot,
            generation: inner.generation().unwrap(),
            fence: None,
            completion: None,
        });
        assert_ne!(inner.free_pending(), Some(index));
        harness.peer_complete(DvmGpuRpcCompletion {
            op: DVM_GPU_RPC_OP_TRANSFER_FROM_HOST,
            flags: 0,
            context: 7,
            ticket,
            status: 0,
            payload_bytes: 0,
            results: [0; 12],
        });
        inner.drain_completions(|_| panic!("staging entry must not wake")).unwrap();
        assert_eq!(inner.pending[index].state, PendingState::Staging);
        assert_eq!(inner.dropped_completions, 1);
        inner.finish_call(index, slot);
        assert_eq!(inner.pending[index].state, PendingState::Free);
        assert_ne!(inner.free_slots & (1 << slot), 0);
    }

    #[test]
    fn prime_release_fire_and_forget_completion_does_not_count_as_dropped() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        assert!(enqueue_prime_release_into(&mut inner, 1, 77));
        let request = harness.peer_take_request();
        assert_eq!(request.op, DVM_GPU_RPC_OP_PRIME_RELEASE);
        assert_eq!(request.args[0], 77);
        assert_eq!(request.args[1], 1);
        harness.peer_complete(reply_for(&request, 0, [0; 12]));
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 0);
    }

    #[test]
    fn pool_release_fire_and_forget_respects_completion_headroom() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        // Simulate a burst of >48 BO_UNSHARE releases while no RPC waiter is
        // draining completions: enqueue must stop at `RING_DEPTH - 16` so the
        // peer's 64-entry completion ring can never fill up and stall workers.
        for share_id in 1..=48u64 {
            assert!(
                enqueue_pool_release_into(&mut inner, PoolRelease::Share { generation: 1, share_id }),
                "share_id={share_id}"
            );
            let request = harness.peer_take_request();
            assert_eq!(request.op, DVM_GPU_RPC_OP_BO_UNSHARE);
            harness.peer_complete(reply_for(&request, 0, [0; 12]));
        }
        assert!(
            !enqueue_pool_release_into(&mut inner, PoolRelease::Share { generation: 1, share_id: 49 }),
            "49th undrained BO_UNSHARE must defer before filling completion ring"
        );
        // Ordinary RPC calls still retain reserved headroom.
        assert!(inner.ring_space());
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 0);
        assert!(enqueue_pool_release_into(&mut inner, PoolRelease::Share { generation: 1, share_id: 49 }));
        let request = harness.peer_take_request();
        harness.peer_complete(reply_for(&request, 0, [0; 12]));
        assert!(enqueue_pool_release_into(&mut inner, PoolRelease::Generation { old_generation: 1 }));
        let gen_req = harness.peer_take_request();
        assert_eq!(gen_req.op, DVM_GPU_RPC_OP_POOL_RELEASE_GENERATION);
        harness.peer_complete(reply_for(&gen_req, 0, [0; 12]));
        inner.drain_completions(|_| {}).unwrap();
        assert_eq!(inner.dropped_completions, 0);
    }

    #[test]
    fn untrusted_peer_corrupt_completions_and_cursors_fail_closed_without_panic() {
        let (mut harness, mut inner) = Harness::new();
        harness.peer_mark_ready(0x6);
        let (_idx, _ticket) = submit(&mut inner, DVM_GPU_RPC_OP_GETPARAM, DVM_GPU_RPC_NO_SLOT);
        let request = harness.peer_take_request();

        // Duplicate/stale ticket + bogus status must never panic.
        harness.peer_complete(DvmGpuRpcCompletion {
            op: request.op,
            flags: 0,
            context: request.context ^ 0x55,
            ticket: request.ticket.wrapping_add(999),
            status: -22,
            payload_bytes: 0,
            results: [u64::MAX; 12],
        });
        let _ = inner.drain_completions(|_| {});

        // Corrupt raw completion bytes (including bogus payload_bytes) in the ring.
        let aperture = harness.base();
        let prod = aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
            .load(Ordering::Acquire);
        // SAFETY: test-owned aperture memory, entry is in bounds.
        unsafe {
            core::ptr::write_bytes(
                aperture.completion_entry(prod) as *mut u8,
                0xA5,
                DVM_GPU_RPC_TRANSPORT_RECORD_BYTES,
            );
        }
        aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
            .store(prod + 1, Ordering::Release);
        let _ = inner.drain_completions(|_| {});

        // Absurdly jumped producer cursor (more than ring depth ahead) must return Err(Protocol).
        aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
            .store(prod.wrapping_add(1_000_000), Ordering::Release);
        assert!(inner.drain_completions(|_| {}).is_err());

        // Backwards producer cursor (< consumer) must also fail closed without panic.
        aperture
            .word64(DVM_GPU_RPC_TRANSPORT_COMPLETION_PRODUCER_OFFSET)
            .store(0, Ordering::Release);
        let _ = inner.drain_completions(|_| {});
    }

    #[test]
    fn req_doorbell_suppressed_only_skips_for_exact_one() {
        let (mut harness, _inner) = Harness::new();
        let mut regs = vec![0u32; REGISTER_BYTES / 4];
        let doorbell = Doorbell { registers: regs.as_mut_ptr().cast::<u8>() };
        let aperture = harness.base();

        doorbell.ring_if_needed(&aperture);
        assert_eq!(regs[DOORBELL_REGISTER / 4], PEER_1_VECTOR_0.to_le());

        regs[DOORBELL_REGISTER / 4] = 0;
        aperture
            .word32(DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET)
            .store(1, Ordering::Release);
        doorbell.ring_if_needed(&aperture);
        assert_eq!(regs[DOORBELL_REGISTER / 4], 0);

        aperture
            .word32(DVM_GPU_RPC_TRANSPORT_REQ_DOORBELL_SUPPRESSED_OFFSET)
            .store(2, Ordering::Release);
        doorbell.ring_if_needed(&aperture);
        assert_eq!(regs[DOORBELL_REGISTER / 4], PEER_1_VECTOR_0.to_le());
    }

    #[test]
    fn cmp_sleep_guard_tracks_nested_waiters() {
        let (mut harness, _inner) = Harness::new();
        let prev_base = APERTURE_BASE.swap(harness.base().base, Ordering::AcqRel);
        let irq_before = IRQ_COUNT.load(Ordering::Acquire);
        write_cmp_doorbell_suppressed(1);
        let g1 = arm_cmp_sleep();
        assert_eq!(
            harness
                .base()
                .word32(DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET)
                .load(Ordering::Acquire),
            0
        );
        assert_eq!(IRQ_COUNT.load(Ordering::Acquire), irq_before + 1);
        let g2 = arm_cmp_sleep();
        assert_eq!(IRQ_COUNT.load(Ordering::Acquire), irq_before + 1);
        drop(g1);
        assert_eq!(
            harness
                .base()
                .word32(DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET)
                .load(Ordering::Acquire),
            0
        );
        drop(g2);
        assert_eq!(
            harness
                .base()
                .word32(DVM_GPU_RPC_TRANSPORT_CMP_DOORBELL_SUPPRESSED_OFFSET)
                .load(Ordering::Acquire),
            1
        );
        APERTURE_BASE.store(prev_base, Ordering::Release);
    }

    #[test]
    fn saturated_fence_wait_uses_short_fallback_slice() {
        assert_eq!(fence_wait_slice_nanos(true), WAIT_SLICE_NANOS);
        assert_eq!(fence_wait_slice_nanos(false), SATURATED_WAIT_SLICE_NANOS);
        assert_eq!(SATURATED_WAIT_SLICE_NANOS, 250_000);
    }
}
