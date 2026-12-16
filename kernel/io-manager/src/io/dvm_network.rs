//! Bounded DVM Ethernet shared-ring transport.
//!
//! - **Owner:** `kernel-io-manager` owns ring mechanics; `netd` owns socket and
//!   packet policy and the Linux DVM owns the device driver.
//! - **Boundary:** Shared headers, cursors, lengths, frames, and control epochs
//!   are untrusted.
//! - **Lifecycle:** Install an admitted aperture/epoch, publish bounded slots,
//!   consume exact sequence, and revoke all stale records on owner loss.
//! - **Concurrency:** Producer/consumer ordering is explicit; IRQ leaves signal
//!   progress and perform no packet parsing.
//! - **Failure:** Arithmetic overflow, malformed frame, cursor corruption,
//!   capacity, and generation mismatch fail without out-of-bounds access.
//! - **Forbidden:** No socket policy, native NIC fallback, guest pointer, or
//!   stale slot replay in ring0.
//! - **Evidence:** `dvm-network-ingress`.
// RING3-MIGRATION-REFERENCE START: DVM Ethernet transport substrate.
// Ring0 owns only fixed ivshmem mapping and bounded SPSC ring access. Linux
// networking and RustOS socket/TCP policy remain in their respective user
// services; a DVM never supplies a pointer or descriptor chain to RustOS.
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

use driver_domain_protocol::{
    DVM_NET_APERTURE_BYTES, DVM_NET_FLAG_DVM_READY, DVM_NET_FRAME_VALIDATE_PREFIX_BYTES,
    DVM_NET_GSO_VALIDATE_PREFIX_BYTES, DVM_NET_RECORD_BYTES, DVM_NET_RX_WAIT_ARMED_OFFSET,
    DVM_NET_SLOT_BYTES, DVM_NET_TX_CAP_GSO_TCPV4, DVM_NET_TX_CAPS_OFFSET,
    DVM_NET_TX_GSO_FLAG_TCPV4, DVM_NET_TX_GSO_POOL_SLOTS, DVM_NET_TX_GSO_SLOT_DESC_BYTES,
    DVM_NET_TX_KNOWN_CAPS, DVM_NET_TX_SLOT_GSO_BIT, DVM_NET_TX_SPACE_ARMED_OFFSET,
    DVM_NET_TX_WAIT_ARMED_OFFSET, DvmNetHeader, DvmNetTxGsoMeta, DvmNetTxGsoSlotDesc,
    dvm_net_tx_gso_pool_slot_offset, validate_dvm_ethernet_frame_prefix,
    validate_dvm_tx_gso_record_prefix,
};

use super::dvm_cursor::{
    outstanding_wrapping_u32, ring_entry_start, ring_has_space_wrapping_u32,
};
use crate::input::ingestion_waiter::IngestionWaiter;
use crate::network::{PacketError, PacketReceiveMode, PacketTransportStatus};
use crate::sync::{KernelWaitGuard, KernelWaitLock};

const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_DEVICE_ID: u16 = 0x1110;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
#[path = "network_lease.rs"]
mod network_lease;
use network_lease::TransportLease;
#[path = "network_tx_ring.rs"]
mod tx_ring;
#[path = "network_notification.rs"]
mod notification;
const FLAGS_OFFSET: usize = 36;
const TX_PRODUCER_OFFSET: usize = 40;
const TX_CONSUMER_OFFSET: usize = 44;
const RX_PRODUCER_OFFSET: usize = 48;
const RX_CONSUMER_OFFSET: usize = 52;
const SLOT_LEN_BYTES: usize = 4;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static UNAVAILABLE_LOGGED: AtomicBool = AtomicBool::new(false);
static RX_WAITER: IngestionWaiter = IngestionWaiter::new();
static RX_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static RX_LEASE_EVENT: AtomicU64 = AtomicU64::new(0);
static RX_IRQ_WAKE_LOGGED: AtomicBool = AtomicBool::new(false);
static TX_SPACE_IRQ_WAKE_LOGGED: AtomicBool = AtomicBool::new(false);
static STATE: KernelWaitLock<
    Option<DvmNetworkState>,
    { nucleus_core::util::lockdep::LockClass::DvmNetworkStateWait as u8 },
> = KernelWaitLock::new(None);
// The fixed ivshmem header and counters are DVM-writable after installation.
// They can describe bounded frame state, but cannot attest that the L0-vetted
// DVM control session is still alive. netd selects the generation through its
// capability-gated broker after validating the service-owned lifecycle.
static TRANSPORT_LEASE: KernelWaitLock<
    TransportLease,
    { nucleus_core::util::lockdep::LockClass::DvmNetworkLeaseWait as u8 },
> = KernelWaitLock::new(TransportLease::inactive());

struct DvmNetworkState {
    base: *mut u8,
    notification: Option<notification::Doorbell>,
    header: DvmNetHeader,
    tx_producer: u32,
    rx_consumer: u32,
    gso_pool_owner_seq: [Option<u32>; DVM_NET_TX_GSO_POOL_SLOTS as usize],
}

/// Pins the predecessor lease while a rootd-authorized netd publication is
/// validated and committed. Acquire before the service-registry spinlock;
/// resetting through this guard never acquires a sleepable lock under it.
/// Packet and session operations cannot observe the publication with the old
/// lease: they share this lock and proceed only after the reset is committed.
pub struct DvmTransportPublicationGuard<'a> {
    lease: Option<KernelWaitGuard<
        'a,
        TransportLease,
        { nucleus_core::util::lockdep::LockClass::DvmNetworkLeaseWait as u8 },
    >>,
    retired: bool,
}

impl DvmTransportPublicationGuard<'_> {
    /// Call only after exact service publication authority has been validated.
    /// Dropping an uncommitted guard leaves the current lease unchanged.
    pub fn reset_predecessor(&mut self) {
        let lease = self.lease.as_mut().expect("publication guard owns lease");
        self.retired |= lease.is_active();
        lease.clear();
    }
}

impl Drop for DvmTransportPublicationGuard<'_> {
    fn drop(&mut self) {
        // Publication callers drop this guard after releasing the registry lock.
        drop(self.lease.take());
        if self.retired {
            wake_receive_waiter();
        }
    }
}

pub(crate) fn begin_transport_publication() -> DvmTransportPublicationGuard<'static> {
    DvmTransportPublicationGuard {
        lease: Some(TRANSPORT_LEASE.lock()),
        retired: false,
    }
}

// SAFETY: the state is accessed only while STATE is held. The aperture
// lifetime is the kernel lifetime after a successful install.
unsafe impl Send for DvmNetworkState {}

pub(crate) fn try_install() -> bool {
    // ORDERING: Acquire pairs with the Release stores of INSTALLED (below and in
    // the install path) that follow the `*state_guard = Some(..)` publication;
    // seeing true means the mapped aperture state is complete. STATE is still
    // taken under its lock for every real use, so this is a fast-path hint.
    if INSTALLED.load(Ordering::Acquire) {
        return true;
    }
    // The first boot-time probe can run before a firmware/PCI path has made
    // every ivshmem function visible. Serialize both boot and demand probes so
    // the first netd packet-status request can safely retry without creating a
    // second mapping or racing ring ownership.
    let mut state_guard = STATE.lock();
    if state_guard.is_some() {
        // ORDERING: Release republishes INSTALLED for a racing installer that filled
        // STATE first; the Some(state) written under this STATE lock happens-before
        // any reader whose Acquire load of INSTALLED observes true.
        INSTALLED.store(true, Ordering::Release);
        return true;
    }
    let mut installed = None;
    let mut candidates = 0_u32;
    let mut last_rejection = "none";
    crate::arch::pci::visit_devices(|device| {
        if device.vendor_id() != IVSHMEM_VENDOR_ID || device.device_id() != IVSHMEM_DEVICE_ID {
            return false;
        }
        candidates = candidates.saturating_add(1);
        let Some(resource) = device.resource(IVSHMEM_SHARED_MEMORY_BAR) else {
            last_rejection = "missing-bar";
            return false;
        };
        if !fixed_network_shared_bar_shape(resource.is_io, resource.prefetchable, resource.size) {
            last_rejection = "invalid-bar";
            return false;
        }
        let Ok(resource_len) = usize::try_from(resource.size) else {
            last_rejection = "bar-too-large";
            return false;
        };
        // BAR2 is QEMU RAM shared with the Linux relay's custom WB UIO map.
        // Header/cursor words are cross-domain atomics, so WC/UC aliases are
        // forbidden even though payload bytes themselves are single-owner.
        let mapped =
            crate::driver::mmio::map_shared_write_back(resource.start, resource_len).cast::<u8>();
        if mapped.is_null() {
            last_rejection = "map-failed";
            return false;
        }
        let Some(header) = read_header(mapped) else {
            crate::driver::mmio::unmap(mapped.cast());
            last_rejection = "invalid-header";
            return false;
        };
        if header.region_bytes != DVM_NET_APERTURE_BYTES {
            crate::driver::mmio::unmap(mapped.cast());
            last_rejection = "header-outside-bar";
            return false;
        }
        let notification = match notification::Doorbell::install(device) {
            Ok(notification) => notification,
            Err(reason) => {
                crate::driver::mmio::unmap(mapped.cast());
                last_rejection = reason;
                return false;
            }
        };
        let tx_producer = read_u32(mapped, TX_PRODUCER_OFFSET);
        let initial_rx_consumer = read_u32(mapped, RX_CONSUMER_OFFSET);
        let initial_rx_producer = read_u32(mapped, RX_PRODUCER_OFFSET);
        let rx_consumer =
            if outstanding_wrapping_u32(initial_rx_producer, initial_rx_consumer, header.slot_count).is_some() {
                // The host may map the aperture after the DVM is already running.
                // A bounded backlog from before this kernel control lease is not
                // delivered into netd. A forged producer cannot advance the
                // RustOS-owned consumer because this distance was validated first.
                write_u32(mapped, RX_CONSUMER_OFFSET, initial_rx_producer);
                initial_rx_producer
            } else {
                // Preserve the last kernel cursor so every receive fails Invalid
                // until the DVM restores a valid fixed-ring relation.
                initial_rx_consumer
            };
        installed = Some(DvmNetworkState {
            base: mapped,
            notification,
            header,
            // A ring mapped after the DVM has started must not replay frames
            // which predate the current transport generation lease. Do not
            // rewind the DVM-visible TX producer; begin at its observed value.
            tx_producer,
            // RX is RustOS-owned state.  It may move only after the producer
            // distance is bounded; a forged producer leaves the queue fail
            // closed until the DVM restores a valid fixed-ring state.
            rx_consumer,
            gso_pool_owner_seq: [None; DVM_NET_TX_GSO_POOL_SLOTS as usize],
        });
        true
    });
    let Some(state) = installed else {
        // ORDERING: once-only log gate. No data is published or consumed through
        // this flag; AcqRel is stronger than the diagnostic needs and orders
        // nothing else. Failure to log twice is the only race it prevents.
        if !UNAVAILABLE_LOGGED.swap(true, Ordering::AcqRel) {
            crate::debug::println!(
                "dvm-network: shared transport unavailable candidates={} last_rejection={}",
                candidates,
                last_rejection
            );
        }
        return false;
    };
    let slots = state.header.slot_count;
    let mtu = state.header.mtu;
    let region = state.header.region_bytes;
    let vector = state.notification.as_ref().map_or(0, notification::Doorbell::vector);
    let _ = vector; // Diagnostics may be compiled out.
    *state_guard = Some(state);
    // ORDERING: Release publishes the completed `*state_guard = Some(state)`
    // (mapped base, validated header, seeded cursors) to the Acquire loads of
    // INSTALLED in transport_status/grant_transport_lease/try_install.
    INSTALLED.store(true, Ordering::Release);
    // ORDERING: re-arms the unavailable log after a successful install; pure
    // diagnostic flag with no dependent data, Release is merely conservative.
    UNAVAILABLE_LOGGED.store(false, Ordering::Release);
    crate::debug::println!(
        "dvm-network: shared transport installed slots={} mtu={} region={} msix={}",
        slots,
        mtu,
        region,
        vector
    );
    true
}

fn network_interrupt(_vector: u8) {
    // No IPC/transport locks, packet work, or peer-controlled addresses here.
    RX_IRQ_COUNT.fetch_add(1, Ordering::Release);
    wake_enrolled_receiver();
}

pub(crate) fn wake_receive_waiter() {
    RX_LEASE_EVENT.fetch_add(1, Ordering::Release);
    // Pair with the enrolling task's arm/recheck fence. If this event
    // races claim and finds no holder, the recheck observes the event.
    fence(Ordering::SeqCst);
    wake_enrolled_receiver();
}

fn wake_enrolled_receiver() {
    let task = RX_WAITER.holder();
    if task != 0 && crate::multitask::wake_task(task) {
        kernel_ps::api::request_deferred_reschedule();
    }
}

fn wait_arm(base: *mut u8, offset: usize) -> &'static AtomicU32 {
    debug_assert!(matches!(offset, DVM_NET_RX_WAIT_ARMED_OFFSET | DVM_NET_TX_WAIT_ARMED_OFFSET | DVM_NET_TX_SPACE_ARMED_OFFSET));
    // SAFETY: callers supply a kernel-lifetime WB network aperture and one
    // of the ABI's aligned atomic words within the header page.
    unsafe { &*base.add(offset).cast::<AtomicU32>() }
}

const fn fixed_network_shared_bar_shape(is_io: bool, prefetchable: bool, size: u64) -> bool {
    !is_io && prefetchable && size == DVM_NET_APERTURE_BYTES
}

type TransportLeaseLock = KernelWaitLock<
    TransportLease, { nucleus_core::util::lockdep::LockClass::DvmNetworkLeaseWait as u8 },
>;
type TransportLeaseGuard<'a> = KernelWaitGuard<
    'a, TransportLease, { nucleus_core::util::lockdep::LockClass::DvmNetworkLeaseWait as u8 },
>;

fn authorized_lease(
    lock: &TransportLeaseLock,
    authorize: impl FnOnce() -> bool,
) -> Result<TransportLeaseGuard<'_>, PacketError> {
    let lease = lock.lock();
    // Revalidate after any wait, in publication's lease -> registry order.
    // A predecessor syscall cannot restore or revoke successor authority.
    if !authorize() {
        return Err(PacketError::Revoked);
    }
    Ok(lease)
}

pub(crate) fn transport_status(authorize: impl FnOnce() -> bool) -> Result<PacketTransportStatus, PacketError> {
    // ORDERING: Acquire pairs with the Release store of INSTALLED in
    // try_install, so a true result implies STATE was populated; the
    // STATE.lock() below remains the authority.
    if !INSTALLED.load(Ordering::Acquire) && !try_install() {
        return Ok(PacketTransportStatus::Unavailable);
    }
    // The aperture is host-created and header-validated, but mapping it does
    // not make a DVM live.  A guest-writable ready bit could be forged.  Hold
    // the lease across the state check so SESSION_END cannot race a reported
    // available transport with a later packet submission.
    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if STATE.lock().is_none() {
        return Ok(PacketTransportStatus::Unavailable);
    }
    Ok(if lease.is_active() {
        PacketTransportStatus::Active
    } else {
        PacketTransportStatus::AwaitingAuthenticatedControl
    })
}

/// Wait for input normally, or for credits when netd cannot take any more
/// frames (the device needs a TX token even to accept ingress).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketProgress {
    Receive,
    TransmitSpace,
}

/// One syscall-scoped progress source for the scheduler arm of netd's IPC
/// receive. No IPC object lock, lease lock or ring-state lock in IRQ context.
/// This guard never grants authority to access frame data.
pub struct EndpointNetWait {
    task: u64,
    progress: PacketProgress,
    peer_cursor: &'static AtomicU32,
    armed: &'static AtomicU32,
    local_cursor: u32,
    slots: u32,
    lease_event: u64,
    irq: u64,
}

fn rx_level_valid(producer: u32, consumer: u32, slots: u32) -> bool {
    matches!(outstanding_wrapping_u32(producer, consumer, slots), Some(available) if available != 0)
}

fn tx_space_available(producer: u32, consumer: u32, slots: u32) -> bool {
    ring_has_space_wrapping_u32(producer, consumer, slots)
}

impl EndpointNetWait {
    fn level_ready(&self) -> bool {
        let peer = u32::from_le(self.peer_cursor.load(Ordering::Acquire));
        match self.progress {
            PacketProgress::Receive => rx_level_valid(peer, self.local_cursor, self.slots),
            PacketProgress::TransmitSpace => tx_space_available(self.local_cursor, peer, self.slots),
        }
    }

    pub fn ready(&self) -> bool {
        RX_LEASE_EVENT.load(Ordering::Acquire) != self.lease_event
            || RX_IRQ_COUNT.load(Ordering::Acquire) != self.irq
            || self.level_ready()
    }

    /// Called after scheduler arm and before IPC receiver publication. The
    /// shared arm's fence pairs with the peer's cursor/fence/consume-arm.
    /// Progress either prevents the block from committing, wakes the task,
    /// or is already visible as a level (including freed TX slots).
    pub fn arm_and_check(&self) -> bool {
        if self.ready() {
            return true;
        }
        super::doorbell_arm::publish_wait_arm(self.armed);
        self.ready()
    }

    pub fn note_parked_wake(&self) {
        if RX_IRQ_COUNT.load(Ordering::Acquire) == self.irq || !self.level_ready() {
            return;
        }
        let (logged, _line): (&AtomicBool, &[u8]) = match self.progress {
            PacketProgress::Receive => (&RX_IRQ_WAKE_LOGGED, b"dvm-network: RX doorbell woke packet waiter"),
            PacketProgress::TransmitSpace => (&TX_SPACE_IRQ_WAKE_LOGGED, b"dvm-network: TX space doorbell woke packet waiter"),
        };
        if !logged.swap(true, Ordering::Relaxed) {
            #[cfg(not(test))]
            nucleus_core::debug::write_debugcon_only_line(_line);
        }
    }
}

/// Parked custody snapshot of [`EndpointNetWait`], transferring ownership of
/// the armed `RX_WAITER` claim across a direct register-IPC schedule park.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParkedNetWait {
    task: u64,
    peer_cursor: usize,
    armed: usize,
    lease_event: u64,
    irq: u64,
    local_cursor: u32,
    slots: u32,
    progress: u8,
    _pad: [u8; 7],
}

impl ParkedNetWait {
    pub const fn empty() -> Self {
        Self {
            task: 0,
            peer_cursor: 0,
            armed: 0,
            lease_event: 0,
            irq: 0,
            local_cursor: 0,
            slots: 0,
            progress: 0,
            _pad: [0; 7],
        }
    }
}

/// Transfers `RX_WAITER` custody from `EndpointNetWait` into a `Copy` park record
/// without disarming `RX_WAITER`, so the waiter stays enrolled across a direct park.
pub(crate) fn arm_parked_net_wait(wait: EndpointNetWait) -> ParkedNetWait {
    let parked = ParkedNetWait {
        task: wait.task,
        peer_cursor: core::ptr::from_ref(wait.peer_cursor) as usize,
        armed: core::ptr::from_ref(wait.armed) as usize,
        lease_event: wait.lease_event,
        irq: wait.irq,
        local_cursor: wait.local_cursor,
        slots: wait.slots,
        progress: match wait.progress {
            PacketProgress::Receive => 0,
            PacketProgress::TransmitSpace => 1,
        },
        _pad: [0; 7],
    };
    core::mem::forget(wait);
    parked
}

/// Reclaims `RX_WAITER` custody from a parked snapshot when the exact owning task
/// resumes (or after a refused direct commit), returning an `EndpointNetWait`
/// whose `Drop` disarms `RX_WAITER`.
pub(crate) fn take_parked_net_wait(
    parked: ParkedNetWait,
    expected_task: u64,
) -> Option<EndpointNetWait> {
    if parked.task == 0 || parked.task != expected_task || parked.peer_cursor == 0 || parked.armed == 0 {
        return None;
    }
    let progress = match parked.progress {
        0 => PacketProgress::Receive,
        1 => PacketProgress::TransmitSpace,
        _ => return None,
    };
    // SAFETY: `ParkedNetWait` is only constructed by `arm_parked_net_wait` from a
    // valid `EndpointNetWait` whose references point into the permanent kernel
    // WB network aperture.
    let (peer_cursor, armed) = unsafe {
        (
            &*(parked.peer_cursor as *const AtomicU32),
            &*(parked.armed as *const AtomicU32),
        )
    };
    Some(EndpointNetWait {
        task: parked.task,
        progress,
        peer_cursor,
        armed,
        local_cursor: parked.local_cursor,
        slots: parked.slots,
        lease_event: parked.lease_event,
        irq: parked.irq,
    })
}

impl Drop for EndpointNetWait {
    fn drop(&mut self) {
        // Release only our exact claim. An unconsumed one-shot arm may send
        // a harmless extra IRQ; the next claim resets it. Touching the shared
        // word here would let a late predecessor clear its successor's arm.
        let _ = RX_WAITER.disarm(self.task);
    }
}

/// Declares how this attachment signals receive progress. Mapping alone never
/// implies a doorbell: a polling-only attachment is reported as such so the
/// consumer must choose its own declared cadence instead of discovering it from
/// a failed wait.
pub(crate) fn receive_mode(authorize: impl FnOnce() -> bool) -> Result<PacketReceiveMode, PacketError> {
    // ORDERING: Acquire pairs with the Release store of INSTALLED in try_install.
    if !INSTALLED.load(Ordering::Acquire) && !try_install() {
        return Err(PacketError::NoDevice);
    }
    let _lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    let state = STATE.lock();
    let state = state.as_ref().ok_or(PacketError::NoDevice)?;
    Ok(receive_mode_of(state.notification.is_some()))
}

fn receive_mode_of(has_doorbell: bool) -> PacketReceiveMode {
    if has_doorbell { PacketReceiveMode::Doorbell } else { PacketReceiveMode::PollingOnly }
}

fn read_tx_caps_from_base(base: *const u8) -> u64 {
    let flags = read_u32(base, FLAGS_OFFSET);
    if flags & DVM_NET_FLAG_DVM_READY == 0 {
        return 0;
    }
    let caps = read_u32(base, DVM_NET_TX_CAPS_OFFSET);
    u64::from(caps & DVM_NET_TX_KNOWN_CAPS)
}

pub(crate) fn tx_caps(authorize: impl FnOnce() -> bool) -> Result<u64, PacketError> {
    // ORDERING: Acquire pairs with the Release store of INSTALLED in try_install.
    if !INSTALLED.load(Ordering::Acquire) && !try_install() {
        return Err(PacketError::NoDevice);
    }
    let _lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    let state = STATE.lock();
    let state = state.as_ref().ok_or(PacketError::NoDevice)?;
    Ok(read_tx_caps_from_base(state.base))
}

/// Snapshot the selected ring source before IPC arms its scheduler block;
/// sleepable transport/registry admission must never run inside that arm.
/// Inactive leases add no event source. A polling attachment is not silently
/// treated as a doorbell; netd chooses its declared polling cadence.
pub(crate) fn prepare_endpoint_net_wait(
    progress: PacketProgress,
    authorize: impl FnOnce() -> bool,
) -> Result<Option<EndpointNetWait>, PacketError> {
    let task = crate::multitask::current_task_id().filter(|id| *id != 0).ok_or(PacketError::Invalid)?;
    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if !lease.is_active() {
        return Ok(None);
    }
    let state = STATE.lock();
    let state = state.as_ref().ok_or(PacketError::NoDevice)?;
    if state.notification.is_none() {
        return Err(PacketError::Unsupported);
    }
    let lease_event = RX_LEASE_EVENT.load(Ordering::Acquire);
    let irq = RX_IRQ_COUNT.load(Ordering::Acquire);
    if !RX_WAITER.arm(task, crate::multitask::is_user_task_alive) {
        return Err(PacketError::Busy);
    }
    let (arm_offset, peer_offset, local_cursor) = match progress {
        PacketProgress::Receive => (DVM_NET_RX_WAIT_ARMED_OFFSET, RX_PRODUCER_OFFSET, state.rx_consumer),
        PacketProgress::TransmitSpace => (DVM_NET_TX_SPACE_ARMED_OFFSET, TX_CONSUMER_OFFSET, state.tx_producer),
    };
    let armed = wait_arm(state.base, arm_offset);
    // One task owns this enrolment. Cancel stale arms from either previous
    // mode; a racing kick is harmless and is covered by the IRQ sequence.
    wait_arm(state.base, DVM_NET_RX_WAIT_ARMED_OFFSET).store(0, Ordering::Release);
    wait_arm(state.base, DVM_NET_TX_SPACE_ARMED_OFFSET).store(0, Ordering::Release);
    // SAFETY: both aligned peer words are in this kernel-lifetime WB aperture.
    // Check only a bounded distance from the trusted, kernel-owned cursor.
    let peer_cursor = unsafe { &*state.base.add(peer_offset).cast::<AtomicU32>() };
    Ok(Some(EndpointNetWait {
        task, progress, peer_cursor, armed, local_cursor, slots: state.header.slot_count,
        lease_event, irq,
    }))
}

const BATCH_PAGE_SIZE: usize = 4096;

#[derive(Clone, Copy)]
enum BatchSource<'a> {
    Slice(&'a [u8]),
    Pages { pages: &'a [*mut u8], base: usize, len: usize },
}

enum BatchSink<'a> {
    Slice(&'a mut [u8]),
    Pages { pages: &'a [*mut u8], base: usize, len: usize },
}

fn validate_batch_pages(pages: &[*mut u8], base: usize, len: usize) -> Result<(), PacketError> {
    let end = base.checked_add(len).ok_or(PacketError::Invalid)?;
    let region_bytes = pages.len().checked_mul(BATCH_PAGE_SIZE).ok_or(PacketError::Invalid)?;
    if len == 0 || end > region_bytes {
        return Err(PacketError::Invalid);
    }
    Ok(())
}

/// SAFETY: caller guarantees `base + off + len <= pages.len() * BATCH_PAGE_SIZE`.
#[inline]
unsafe fn for_each_page_chunk(
    pages: &[*mut u8],
    base: usize,
    off: usize,
    len: usize,
    mut f: impl FnMut(*mut u8, usize, usize),
) {
    let mut done = 0;
    while done < len {
        let abs = base + off + done;
        let page_off = abs & (BATCH_PAGE_SIZE - 1);
        // SAFETY: `abs >> 12 < pages.len()` and `page_off + chunk <= BATCH_PAGE_SIZE`.
        let ptr = unsafe { pages[abs >> 12].add(page_off) };
        let chunk = (len - done).min(BATCH_PAGE_SIZE - page_off);
        f(ptr, done, chunk);
        done += chunk;
    }
}

impl BatchSource<'_> {
    fn len(self) -> usize {
        match self {
            Self::Slice(s) => s.len(),
            Self::Pages { len, .. } => len,
        }
    }

    fn read_bytes(self, off: usize, dst: &mut [u8]) -> Option<()> {
        if off.checked_add(dst.len())? > self.len() {
            return None;
        }
        match self {
            Self::Slice(s) => dst.copy_from_slice(&s[off..off + dst.len()]),
            Self::Pages { pages, base, .. } => {
                // SAFETY: bounds checked above against `base + len <= pages.len() * 4096`.
                unsafe {
                    for_each_page_chunk(pages, base, off, dst.len(), |ptr, done, chunk| {
                        rep_movsb(dst.as_mut_ptr().add(done), ptr, chunk);
                    });
                }
            }
        }
        Some(())
    }

    /// SAFETY: caller guarantees `dst` spans `len` bytes inside the TX aperture
    /// and `off + len <= self.len()`.
    unsafe fn copy_to_shared(self, off: usize, len: usize, dst: *mut u8) {
        match self {
            Self::Slice(s) => unsafe { rep_movsb(dst, s[off..off + len].as_ptr(), len) },
            Self::Pages { pages, base, .. } => unsafe {
                for_each_page_chunk(pages, base, off, len, |ptr, done, chunk| {
                    rep_movsb(dst.add(done), ptr, chunk);
                });
            },
        }
    }
}

impl BatchSink<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Slice(s) => s.len(),
            Self::Pages { len, .. } => *len,
        }
    }

    fn write_bytes(&mut self, off: usize, src: &[u8]) {
        debug_assert!(off + src.len() <= self.len());
        match self {
            Self::Slice(s) => s[off..off + src.len()].copy_from_slice(src),
            Self::Pages { pages, base, .. } => {
                // SAFETY: caller guarantees `off + src.len() <= self.len()`.
                unsafe {
                    for_each_page_chunk(pages, *base, off, src.len(), |ptr, done, chunk| {
                        rep_movsb(ptr, src.as_ptr().add(done), chunk);
                    });
                }
            }
        }
    }

    /// SAFETY: caller guarantees `src` spans `len` bytes inside the RX aperture
    /// and `off + len <= self.len()`.
    unsafe fn copy_from_shared(&mut self, off: usize, src: *const u8, len: usize) {
        match self {
            Self::Slice(s) => unsafe { rep_movsb(s[off..off + len].as_mut_ptr(), src, len) },
            Self::Pages { pages, base, .. } => unsafe {
                for_each_page_chunk(pages, *base, off, len, |ptr, done, chunk| {
                    rep_movsb(ptr, src.add(done), chunk);
                });
            },
        }
    }
}

/// Publishes the accepted prefix of a validated batch of frames with one
/// producer store and one doorbell. `records` is the user batch buffer; every
/// record is parsed and its frame validated before any lock is taken, so a
/// malformed batch changes nothing. Returns how many frames the TX ring took.
pub(crate) fn transmit_batch(
    records: &[u8],
    frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<usize, PacketError> {
    transmit_batch_from(BatchSource::Slice(records), frames, authorize)
}

pub(crate) fn transmit_batch_pages(
    pages: &[*mut u8],
    base: usize,
    bytes: usize,
    frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<usize, PacketError> {
    validate_batch_pages(pages, base, bytes)?;
    transmit_batch_from(BatchSource::Pages { pages, base, len: bytes }, frames, authorize)
}

#[derive(Clone, Copy)]
struct ParsedTxRecord {
    body: u32,
    len: u32,
    meta: DvmNetTxGsoMeta,
}

fn reclaim_retired_gso_slots(
    owners: &mut [Option<u32>; DVM_NET_TX_GSO_POOL_SLOTS as usize],
    tx_producer: u32,
    tx_consumer: u32,
    slot_count: u32,
) -> Option<usize> {
    let used = outstanding_wrapping_u32(tx_producer, tx_consumer, slot_count)?;
    let mut free = 0_usize;
    for entry in owners.iter_mut() {
        if let Some(owner_seq) = *entry {
            if owner_seq.wrapping_sub(tx_consumer) >= used {
                *entry = None;
                free += 1;
            }
        } else {
            free += 1;
        }
    }
    Some(free)
}

fn parse_tx_batch_records(
    source: BatchSource<'_>,
    frames: usize,
    records: &mut [ParsedTxRecord; rustos_user_abi::syscall::NET_BROKER_BATCH_MAX_FRAMES],
) -> Result<(), PacketError> {
    use rustos_user_abi::syscall::{
        NET_BROKER_BATCH_FLAG_GSO, NET_BROKER_BATCH_MAX_FRAMES, NET_BROKER_BATCH_RECORD_HEADER,
        NET_BROKER_PACKET_GSO_MAX_BYTES, NET_BROKER_PACKET_MTU, NET_BROKER_TX_GSO_FLAG_TCPV4,
        NET_BROKER_TX_GSO_HEADER_BYTES, NetBrokerTxGsoHeader, net_broker_batch_record_len,
        net_broker_tx_gso_record_len,
    };

    if frames == 0 || frames > NET_BROKER_BATCH_MAX_FRAMES {
        return Err(PacketError::Invalid);
    }
    let mut offset = 0;
    let mut prefix = [0_u8; DVM_NET_GSO_VALIDATE_PREFIX_BYTES];
    for slot in records.iter_mut().take(frames) {
        let mut hdr = [0_u8; NET_BROKER_BATCH_RECORD_HEADER];
        source.read_bytes(offset, &mut hdr).ok_or(PacketError::Invalid)?;
        let raw_len = u32::from_le_bytes(hdr);
        if raw_len & NET_BROKER_BATCH_FLAG_GSO == 0 {
            let len = raw_len as usize;
            if len == 0 || len > NET_BROKER_PACKET_MTU {
                return Err(PacketError::Invalid);
            }
            let body = offset + NET_BROKER_BATCH_RECORD_HEADER;
            let next = offset
                .checked_add(net_broker_batch_record_len(len))
                .ok_or(PacketError::Invalid)?;
            if body + len > source.len() || next > source.len() {
                return Err(PacketError::Invalid);
            }
            let prefix_len = len.min(DVM_NET_FRAME_VALIDATE_PREFIX_BYTES);
            source
                .read_bytes(body, &mut prefix[..prefix_len])
                .ok_or(PacketError::Invalid)?;
            if validate_dvm_ethernet_frame_prefix(&prefix[..prefix_len], len).is_err() {
                return Err(PacketError::Invalid);
            }
            *slot = ParsedTxRecord {
                body: body as u32,
                len: len as u32,
                meta: DvmNetTxGsoMeta::default(),
            };
            offset = next;
        } else {
            let len = (raw_len & !NET_BROKER_BATCH_FLAG_GSO) as usize;
            if len == 0 || len > NET_BROKER_PACKET_GSO_MAX_BYTES {
                return Err(PacketError::Invalid);
            }
            let mut gso_bytes = [0_u8; NET_BROKER_TX_GSO_HEADER_BYTES];
            source
                .read_bytes(offset + NET_BROKER_BATCH_RECORD_HEADER, &mut gso_bytes)
                .ok_or(PacketError::Invalid)?;
            let gso_hdr = NetBrokerTxGsoHeader::decode(&gso_bytes);
            if gso_hdr.flags != NET_BROKER_TX_GSO_FLAG_TCPV4 {
                return Err(PacketError::Invalid);
            }
            let meta = DvmNetTxGsoMeta {
                gso_size: gso_hdr.gso_size,
                hdr_len: gso_hdr.hdr_len,
                csum_start: gso_hdr.csum_start,
                csum_offset: gso_hdr.csum_offset,
                flags: DVM_NET_TX_GSO_FLAG_TCPV4,
                reserved: gso_hdr.reserved,
            };
            let body = offset + NET_BROKER_BATCH_RECORD_HEADER + NET_BROKER_TX_GSO_HEADER_BYTES;
            let next = offset
                .checked_add(net_broker_tx_gso_record_len(len))
                .ok_or(PacketError::Invalid)?;
            if body.checked_add(len).is_none_or(|end| end > source.len()) || next > source.len() {
                return Err(PacketError::Invalid);
            }
            let prefix_len = len.min(DVM_NET_GSO_VALIDATE_PREFIX_BYTES);
            source
                .read_bytes(body, &mut prefix[..prefix_len])
                .ok_or(PacketError::Invalid)?;
            if validate_dvm_tx_gso_record_prefix(&prefix[..prefix_len], len, meta).is_err() {
                return Err(PacketError::Invalid);
            }
            *slot = ParsedTxRecord {
                body: body as u32,
                len: len as u32,
                meta,
            };
            offset = next;
        }
    }
    Ok(())
}

fn publish_tx_batch_into_state(
    state: &mut DvmNetworkState,
    source: BatchSource<'_>,
    records: &[ParsedTxRecord],
) -> Result<usize, PacketError> {
    let mtu = state.header.mtu as usize;
    let tx_consumer_val = read_u32(state.base, TX_CONSUMER_OFFSET);
    let free_gso = reclaim_retired_gso_slots(
        &mut state.gso_pool_owner_seq,
        state.tx_producer,
        tx_consumer_val,
        state.header.slot_count,
    )
    .ok_or(PacketError::Invalid)?;
    let mut admit_frames = 0_usize;
    let mut gso_needed = 0_usize;
    for rec in records {
        if rec.meta.flags != 0 {
            if gso_needed == free_gso {
                if admit_frames == 0 {
                    return Err(PacketError::Busy);
                }
                break;
            }
            gso_needed += 1;
        }
        admit_frames += 1;
    }
    if gso_needed > 0
        && (read_tx_caps_from_base(state.base) & u64::from(DVM_NET_TX_CAP_GSO_TCPV4)) == 0
    {
        return Err(PacketError::Unsupported);
    }
    let mut free_slots = [0_u8; DVM_NET_TX_GSO_POOL_SLOTS as usize];
    let mut free_count = 0_usize;
    for (idx, owner) in state.gso_pool_owner_seq.iter().enumerate() {
        if owner.is_none() {
            free_slots[free_count] = idx as u8;
            free_count += 1;
        }
    }
    let mut next_gso_pick = 0_usize;
    let mut assigned = [(0_u8, 0_u32); DVM_NET_TX_GSO_POOL_SLOTS as usize];
    let mut assigned_count = 0_usize;
    // SAFETY: the admitted aperture has aligned, live atomic control words.
    let consumer = unsafe { &*state.base.add(TX_CONSUMER_OFFSET).cast::<AtomicU32>() };
    let producer = unsafe { &*state.base.add(TX_PRODUCER_OFFSET).cast::<AtomicU32>() };
    let mut tx_producer = state.tx_producer;
    let accepted = tx_ring::publish_batch(
        consumer, producer, &mut tx_producer, state.header.slot_count, admit_frames,
        |sequence, index| {
            let rec = records[index];
            let len = rec.len as usize;
            let slot = tx_slot(state, sequence).ok_or(PacketError::Invalid)?;
            if rec.meta.flags == 0 {
                if len > mtu {
                    return Err(PacketError::TooLarge);
                }
                write_u32(slot, 0, rec.len);
                // SAFETY: the admitted slot spans the validated frame.
                unsafe { source.copy_to_shared(rec.body as usize, len, slot.add(SLOT_LEN_BYTES)) };
            } else {
                let pool_slot = u32::from(free_slots[next_gso_pick]);
                next_gso_pick += 1;
                let pool_off = dvm_net_tx_gso_pool_slot_offset(pool_slot)
                    .and_then(|o| usize::try_from(o).ok())
                    .ok_or(PacketError::Invalid)?;
                // SAFETY: `pool_off + DVM_NET_TX_GSO_SLOT_BYTES <= DVM_NET_APERTURE_BYTES`,
                // and `pool_slot` is currently unowned so Linux DVM cannot read it yet.
                let pool_ptr = unsafe { state.base.add(pool_off) };
                // SAFETY: `len <= DVM_NET_TX_GSO_SLOT_BYTES` was validated above.
                unsafe { source.copy_to_shared(rec.body as usize, len, pool_ptr) };
                let desc = DvmNetTxGsoSlotDesc {
                    pool_slot,
                    frame_len: rec.len,
                    meta: rec.meta,
                }
                .encode();
                // SAFETY: `SLOT_LEN_BYTES + DVM_NET_TX_GSO_SLOT_DESC_BYTES <= DVM_NET_SLOT_BYTES`.
                unsafe { rep_movsb(slot.add(SLOT_LEN_BYTES), desc.as_ptr(), desc.len()) };
                write_u32(slot, 0, DVM_NET_TX_SLOT_GSO_BIT | (DVM_NET_TX_GSO_SLOT_DESC_BYTES as u32));
                assigned[assigned_count] = (pool_slot as u8, sequence);
                assigned_count += 1;
            }
            Ok(())
        },
    ).map_err(|error| match error {
        tx_ring::PublishError::Corrupt => PacketError::Invalid,
        tx_ring::PublishError::Full => PacketError::Busy,
        tx_ring::PublishError::Copy(error) => error,
    })?;
    state.tx_producer = tx_producer;
    for &(pool_slot, seq) in &assigned[..assigned_count] {
        state.gso_pool_owner_seq[pool_slot as usize] = Some(seq);
    }
    if let Some(doorbell) = &state.notification {
        doorbell.after_transmit(wait_arm(state.base, DVM_NET_TX_WAIT_ARMED_OFFSET));
    }
    Ok(accepted)
}

fn transmit_batch_from(
    source: BatchSource<'_>,
    frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<usize, PacketError> {
    let mut records = [ParsedTxRecord {
        body: 0,
        len: 0,
        meta: DvmNetTxGsoMeta::default(),
    }; rustos_user_abi::syscall::NET_BROKER_BATCH_MAX_FRAMES];
    parse_tx_batch_records(source, frames, &mut records)?;
    // Lock ordering is always control lease, then ring state.  Revocation
    // waits for an already-started bounded packet operation, then makes every
    // later operation fail as NoDevice rather than using an untrusted aperture.
    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if !lease.is_active() {
        return Err(PacketError::NoDevice);
    }
    let mut state = STATE.lock();
    let state = state.as_mut().ok_or(PacketError::NoDevice)?;
    publish_tx_batch_into_state(state, source, &records[..frames])
}

/// Copies up to `max_frames` validated frames out of the RX ring into `out` as
/// batch records and releases their slots with one consumer store. Returns the
/// frame count and the bytes used. A slot that fails validation is consumed
/// and dropped, exactly as a single-frame receive consumed it before.
pub(crate) fn receive_batch(
    out: &mut [u8],
    max_frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<(usize, usize), PacketError> {
    let mut sink = BatchSink::Slice(out);
    receive_batch_into(&mut sink, max_frames, authorize)
}

pub(crate) fn receive_batch_pages(
    pages: &[*mut u8],
    base: usize,
    cap: usize,
    max_frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<(usize, usize), PacketError> {
    validate_batch_pages(pages, base, cap)?;
    let mut sink = BatchSink::Pages { pages, base, len: cap };
    receive_batch_into(&mut sink, max_frames, authorize)
}

fn receive_batch_into(
    sink: &mut BatchSink<'_>,
    max_frames: usize,
    authorize: impl FnOnce() -> bool,
) -> Result<(usize, usize), PacketError> {
    use rustos_user_abi::syscall::{NET_BROKER_BATCH_RECORD_HEADER, net_broker_batch_record_len};

    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if !lease.is_active() {
        return Err(PacketError::NoDevice);
    }
    let mut state = STATE.lock();
    let state = state.as_mut().ok_or(PacketError::NoDevice)?;
    let producer = read_u32(state.base, RX_PRODUCER_OFFSET);
    let Some(available) = outstanding_wrapping_u32(producer, state.rx_consumer, state.header.slot_count) else {
        return Err(PacketError::Invalid);
    };
    if available == 0 {
        return Err(PacketError::WouldBlock);
    }
    // ORDERING: Acquire fence follows the Acquire producer load in read_u32
    // and orders the slot length and payload reads after observing the
    // producer; pairs with the DVM's Release store of the RX producer after
    // it filled the slot.
    fence(Ordering::Acquire);
    let mtu = state.header.mtu as usize;
    let out_len = sink.len();
    let mut consumed = 0_u32;
    let (mut frames, mut used) = (0_usize, 0_usize);
    let mut prefix = [0_u8; DVM_NET_FRAME_VALIDATE_PREFIX_BYTES];
    while consumed < available && frames < max_frames {
        let slot = rx_slot(state, state.rx_consumer.wrapping_add(consumed)).ok_or(PacketError::Invalid)?;
        // One read of the untrusted length; every later check uses this copy.
        let len = read_u32(slot, 0) as usize;
        let record = if len == 0 || len > mtu { 0 } else { net_broker_batch_record_len(len) };
        if record != 0 && used + record > out_len {
            if frames != 0 {
                break; // the frame stays queued for the next batch
            }
            // Not even an empty buffer would hold it: consume and drop.
        } else if record != 0 {
            let prefix_len = len.min(DVM_NET_FRAME_VALIDATE_PREFIX_BYTES);
            // SAFETY: `len <= mtu <= DVM_NET_SLOT_BYTES - SLOT_LEN_BYTES` and `prefix_len <= len`.
            unsafe { rep_movsb(prefix.as_mut_ptr(), slot.add(SLOT_LEN_BYTES), prefix_len) };
            if validate_dvm_ethernet_frame_prefix(&prefix[..prefix_len], len).is_ok() {
                let body = used + NET_BROKER_BATCH_RECORD_HEADER;
                sink.write_bytes(used, &(len as u32).to_le_bytes());
                sink.write_bytes(body, &prefix[..prefix_len]);
                if len > prefix_len {
                    // SAFETY: `body + len <= used + record <= out_len` checked above.
                    unsafe {
                        sink.copy_from_shared(
                            body + prefix_len,
                            slot.add(SLOT_LEN_BYTES + prefix_len),
                            len - prefix_len,
                        );
                    }
                }
                used += record;
                frames += 1;
            }
        }
        consumed += 1;
    }
    // ORDERING: Release fence orders every earlier volatile read of the RX
    // slots before the consumer store below, so the DVM cannot reuse and
    // overwrite a slot while the kernel is still copying it. Pairs with the
    // DVM's Acquire read of the RX consumer.
    fence(Ordering::Release);
    state.rx_consumer = state.rx_consumer.wrapping_add(consumed);
    write_u32(state.base, RX_CONSUMER_OFFSET, state.rx_consumer);
    if available == state.header.slot_count && consumed != 0 {
        if let Some(doorbell) = &state.notification {
            doorbell.after_transmit(wait_arm(state.base, DVM_NET_TX_WAIT_ARMED_OFFSET));
        }
    }
    if frames == 0 {
        return Err(PacketError::WouldBlock);
    }
    Ok((frames, used))
}

/// Copy `len` bytes with one `rep movsb`. Used for write-back shared memory
/// and mapped user buffers so the compiler cannot assume stable bytes.
///
/// # Safety
/// `dst` and `src` must be valid, non-overlapping regions of `len` bytes.
unsafe fn rep_movsb(dst: *mut u8, src: *const u8, len: usize) {
    if len == 0 {
        return;
    }
    // SAFETY: caller guarantees valid non-overlapping `dst`/`src` for `len`; DF
    // is clear in kernel code and `rep movsb` moves `len` bytes once.
    unsafe {
        core::arch::asm!(
            "rep movsb",
            inout("rcx") len => _,
            inout("rdi") dst => _,
            inout("rsi") src => _,
            options(nostack, preserves_flags),
        );
    }
}

/// Enforce a netd-selected transport generation. The kernel validates only
/// non-zero generation and exact-revoke semantics; input-session ownership and
/// recovery policy remain entirely in inputd/netd.
pub(crate) fn grant_transport_lease(epoch: u32, authorize: impl FnOnce() -> bool) -> bool {
    if epoch == 0 {
        return false;
    }

    // ORDERING: Acquire pairs with the Release store of INSTALLED in
    // try_install; it only selects whether to attempt an install, and STATE
    // is re-examined under its lock before any ring access.
    let installed = INSTALLED.load(Ordering::Acquire) || try_install();
    let Ok(mut lease) = authorized_lease(&TRANSPORT_LEASE, authorize) else { return false; };
    // An idempotent grant is not a session change. In particular it must
    // not advance the cursor under an enrolled receiver's snapshot.
    if lease.epoch == epoch { return true; }
    if !installed {
        // Only the still-current policy owner may retain an early generation.
        return lease.activate(epoch);
    }

    // Readers hold TRANSPORT_LEASE before STATE, so reset the receive cursor
    // before publishing the new lease. This drops only a bounded, validated
    // backlog from a retired session. A forged producer never advances a
    // RustOS-owned cursor during this reset.
    let retired = lease.is_active() && lease.epoch != epoch;
    let (activated, discarded) = {
        let mut state = STATE.lock();
        let Some(state) = state.as_mut() else {
            return false;
        };
        let discarded = state.discard_retired_receive_backlog();
        (lease.activate(epoch), discarded)
    };
    drop(lease);
    if retired && activated {
        wake_receive_waiter();
    }
    if activated {
        // Do not call the logging path while either transport lock is held.
        crate::debug::println!(
            "dvm-network: transport generation lease active discarded_rx={}",
            discarded
        );
    }
    activated
}

/// Revoke exactly the netd-selected transport generation. An old cleanup
/// cannot tear down a newer lease.
pub(crate) fn revoke_transport_lease(epoch: u32, authorize: impl FnOnce() -> bool) -> bool {
    let revoked = {
        let Ok(mut lease) = authorized_lease(&TRANSPORT_LEASE, authorize) else { return false; };
        lease.revoke_exact(epoch)
    };
    if revoked {
        wake_receive_waiter();
        crate::debug::println!("dvm-network: transport generation lease revoked");
    }
    revoked
}

/// Clear any generation when netd starts or loses its service-owned state.
/// This is capability-gated by the net broker and carries no device policy.
pub(crate) fn reset_transport_lease(authorize: impl FnOnce() -> bool) -> bool {
    let Ok(mut lease) = authorized_lease(&TRANSPORT_LEASE, authorize) else { return false; };
    let retired = lease.is_active();
    lease.clear();
    drop(lease);
    if retired {
        wake_receive_waiter();
    }
    true
}

impl DvmNetworkState {
    fn discard_retired_receive_backlog(&mut self) -> bool {
        let producer = read_u32(self.base, RX_PRODUCER_OFFSET);
        if outstanding_wrapping_u32(producer, self.rx_consumer, self.header.slot_count).is_none() {
            return false;
        }
        self.rx_consumer = producer;
        write_u32(self.base, RX_CONSUMER_OFFSET, self.rx_consumer);
        true
    }
}

fn tx_slot(state: &DvmNetworkState, sequence: u32) -> Option<*mut u8> {
    slot_at(state, DvmNetHeader::tx_ring_offset(), sequence)
}

fn rx_slot(state: &DvmNetworkState, sequence: u32) -> Option<*mut u8> {
    slot_at(state, state.header.rx_ring_offset()?, sequence)
}

fn slot_at(state: &DvmNetworkState, offset: u64, sequence: u32) -> Option<*mut u8> {
    let start = ring_entry_start(
        offset,
        u64::from(sequence),
        u64::from(state.header.slot_count),
        u64::from(DVM_NET_SLOT_BYTES),
        state.header.region_bytes,
    )?;
    let start = usize::try_from(start).ok()?;
    // SAFETY: pointer arithmetic only. `start + DVM_NET_SLOT_BYTES <=
    // region_bytes` was checked above, and region_bytes equals the fixed
    // DVM_NET_APERTURE_BYTES the BAR shape check proved was mapped at
    // `base` for the kernel lifetime, so the result stays in the allocation.
    Some(unsafe { state.base.add(start) })
}

fn read_header(mapped: *const u8) -> Option<DvmNetHeader> {
    let mut bytes = [0_u8; DVM_NET_RECORD_BYTES];
    // The flags and four cursor words at 36..56 remain live cross-domain
    // atomics.  A bytewise volatile snapshot of those words would race their
    // atomic writers.  Snapshot only immutable fields, then insert the flags
    // through the same Acquire load used by the steady-state protocol.  The
    // decoder intentionally ignores the zeroed cursor bytes.
    for index in 0..36 {
        // SAFETY: the admitted fixed aperture spans the complete 64-byte
        // header and these immutable bytes are never rewritten after READY.
        bytes[index] = unsafe { mapped.add(index).read_volatile() };
    }
    bytes[36..40].copy_from_slice(&read_u32(mapped, 36).to_le_bytes());
    for index in 56..DVM_NET_RECORD_BYTES {
        // SAFETY: generation is immutable for the admitted aperture lifetime.
        bytes[index] = unsafe { mapped.add(index).read_volatile() };
    }
    DvmNetHeader::decode(&bytes)
}

fn read_u32(base: *const u8, offset: usize) -> u32 {
    // The runner owns an aligned page and all counter offsets are 4-byte
    // aligned. The aperture is ordinary shared RAM, not MMIO, so an atomic
    // load provides the producer/consumer acquire edge without torn bytes.
    // SAFETY: the admitted aperture is page-aligned WB RAM mapped for the kernel
    // lifetime; fixed 4-byte aligned in-aperture offsets make the AtomicU32 view valid.
    // ORDERING: Acquire pairs with the producer's Release control-word store.
    unsafe { (&*base.add(offset).cast::<AtomicU32>()).load(Ordering::Acquire) }.to_le()
}

fn write_u32(base: *mut u8, offset: usize, value: u32) {
    // See `read_u32`: fixed aligned offsets are part of the transport ABI.
    // SAFETY: same aligned, in-aperture AtomicU32 argument as `read_u32`.
    // ORDERING: Release publishes all earlier slot writes (or slot reads for
    // the consumer cursor) to the DVM's Acquire load of this word.
    unsafe {
        (&*base.add(offset).cast::<AtomicU32>()).store(u32::from_le(value), Ordering::Release)
    };
}

#[cfg(test)]
mod tests {
    use super::{DVM_NET_APERTURE_BYTES, DvmTransportPublicationGuard, TransportLease, fixed_network_shared_bar_shape};

    #[test]
    fn receive_mode_is_declared_from_the_doorbell_not_inferred_from_a_failed_wait() {
        use crate::network::PacketReceiveMode;
        assert_eq!(super::receive_mode_of(true), PacketReceiveMode::Doorbell);
        assert_eq!(super::receive_mode_of(false), PacketReceiveMode::PollingOnly);
    }

    #[test]
    fn netd_publication_serializes_reset_and_preserves_rejected_admission() {
        let lease = crate::sync::KernelWaitLock::<
            _, { nucleus_core::util::lockdep::LockClass::DvmNetworkLeaseWait as u8 },
        >::new(TransportLease { epoch: 7, revision: 0 });
        {
            let rejected = DvmTransportPublicationGuard { lease: Some(lease.lock()), retired: false };
            assert!(lease.try_lock().is_none(), "packet operations must await publication");
            drop(rejected);
        }
        assert_eq!(lease.lock().epoch, 7, "denied registration cannot revoke a live lease");
        {
            let mut admitted = DvmTransportPublicationGuard { lease: Some(lease.lock()), retired: false };
            admitted.reset_predecessor();
            assert_eq!(admitted.lease.as_ref().unwrap().epoch, 0);
            assert!(admitted.retired);
            assert!(lease.try_lock().is_none(), "reset and publication retain one guard");
        }
        assert_eq!(lease.lock().epoch, 0, "new owner begins without predecessor authority");
    }

    #[test]
    fn a_predecessor_operation_cannot_mutate_the_successor_after_waiting() {
        use core::sync::atomic::{AtomicU64, Ordering};
        let lease = super::TransportLeaseLock::new(TransportLease { epoch: 7, revision: 0 });
        let publication_epoch = AtomicU64::new(41);
        // ORDERING: Test models Acquire/Release publication epoch handoff.
        let captured = publication_epoch.load(Ordering::Acquire);
        {
            let mut replacement = DvmTransportPublicationGuard { lease: Some(lease.lock()), retired: false };
            replacement.reset_predecessor();
            // ORDERING: Release publishes the successor epoch under the lease guard.
            publication_epoch.store(42, Ordering::Release);
        }
        lease.lock().activate(9);
        let stale = super::authorized_lease(&lease, || {
            assert!(lease.try_lock().is_none(), "authority must be rechecked under the transport lock");
            // ORDERING: Acquire observes the successor publication epoch.
            publication_epoch.load(Ordering::Acquire) == captured
        });
        assert!(matches!(stale, Err(crate::network::PacketError::Revoked)));
        assert_eq!(lease.lock().epoch, 9, "late grant/reset/revoke cannot touch the successor");
        // ORDERING: Acquire validates the current owner epoch under the lease lock.
        let mut live = super::authorized_lease(&lease, || publication_epoch.load(Ordering::Acquire) == 42).unwrap();
        assert!(live.revoke_exact(9));
    }

    #[test]
    fn network_shared_ring_requires_exact_prefetchable_write_back_memory() {
        assert!(fixed_network_shared_bar_shape(
            false,
            true,
            DVM_NET_APERTURE_BYTES
        ));
        assert!(!fixed_network_shared_bar_shape(
            false,
            false,
            DVM_NET_APERTURE_BYTES
        ));
        assert!(!fixed_network_shared_bar_shape(
            true,
            true,
            DVM_NET_APERTURE_BYTES
        ));
        assert!(!fixed_network_shared_bar_shape(
            false,
            true,
            DVM_NET_APERTURE_BYTES / 2
        ));
        let production = include_str!("dvm_network.rs")
            .split_once("#[cfg(test)]")
            .expect("network tests must remain below production")
            .0;
        assert_eq!(
            production.matches("mmio::map_shared_write_back(").count(),
            1
        );
        assert!(!production.contains("mmio::map_write_combining(resource.start, resource_len)"));
    }

    #[test]
    fn network_header_snapshot_excludes_live_atomic_cursor_bytes() {
        let production = include_str!("dvm_network.rs")
            .split_once("#[cfg(test)]")
            .expect("network tests must remain below production")
            .0;
        assert!(production.contains("for index in 0..36"));
        assert!(production.contains("read_u32(mapped, 36)"));
        assert!(production.contains("for index in 56..DVM_NET_RECORD_BYTES"));
        assert!(!production.contains("bytes.iter_mut().enumerate()"));
    }

    #[test]
    fn endpoint_wait_level_uses_bounded_wrapping_distance() {
        assert!(!super::rx_level_valid(17, 17, 64));
        assert!(super::rx_level_valid(1, u32::MAX, 64));
        assert!(super::rx_level_valid(81, 17, 64));
        assert!(!super::rx_level_valid(82, 17, 64));
        assert!(!super::rx_level_valid(16, 17, 64));
        assert!(super::tx_space_available(17, 17, 64));
        assert!(super::tx_space_available(1, u32::MAX, 64));
        assert!(super::tx_space_available(80, 17, 64));
        assert!(!super::tx_space_available(81, 17, 64));
        assert!(!super::tx_space_available(82, 17, 64));
        assert!(!super::tx_space_available(16, 17, 64));
    }

    #[test]
    fn receive_wait_revision_detects_revoke_and_same_epoch_regrant() {
        let mut lease = TransportLease::inactive();
        assert!(lease.activate(7));
        let snapshot = (lease.epoch, lease.revision);
        assert!(lease.activate(7));
        assert_eq!((lease.epoch, lease.revision), snapshot);
        assert!(!lease.revoke_exact(8));
        assert_eq!((lease.epoch, lease.revision), snapshot);
        assert!(lease.revoke_exact(7));
        assert!(lease.activate(7));
        assert_ne!((lease.epoch, lease.revision), snapshot);
        let regranted = lease.revision;
        lease.clear();
        assert_ne!(lease.revision, regranted);
    }

    #[test]
    fn control_lease_requires_nonzero_epoch_and_exact_revocation() {
        let mut lease = TransportLease::inactive();
        assert!(!lease.is_active());
        assert!(!lease.activate(0));
        assert!(lease.activate(7));
        assert!(lease.is_active());
        assert!(!lease.revoke_exact(6));
        assert!(lease.is_active());
        assert!(lease.revoke_exact(7));
        assert!(!lease.is_active());
    }

    #[test]
    fn stale_cleanup_cannot_revoke_replaced_control_lease() {
        let mut lease = TransportLease::inactive();
        assert!(lease.activate(7));
        assert!(lease.activate(11));
        assert!(!lease.revoke_exact(7));
        assert!(lease.is_active());
        assert!(lease.revoke_exact(11));
    }

    fn make_gso_test_record(payload_len: usize, gso_size: u16, tcp_flags: u8) -> alloc::vec::Vec<u8> {
        use rustos_user_abi::syscall::{
            NET_BROKER_BATCH_FLAG_GSO, NET_BROKER_TX_GSO_FLAG_TCPV4, NetBrokerTxGsoHeader,
            net_broker_tx_gso_record_len,
        };
        let frame_len = 54 + payload_len;
        let mut out = alloc::vec![0_u8; net_broker_tx_gso_record_len(frame_len)];
        out[0..4].copy_from_slice(&((frame_len as u32) | NET_BROKER_BATCH_FLAG_GSO).to_le_bytes());
        let gso = NetBrokerTxGsoHeader {
            gso_size,
            hdr_len: 54,
            csum_start: 34,
            csum_offset: 16,
            flags: NET_BROKER_TX_GSO_FLAG_TCPV4,
            reserved: 0,
        };
        out[4..16].copy_from_slice(&gso.encode());
        let frame = &mut out[16..16 + frame_len];
        frame[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        {
            let ip = &mut frame[14..34];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + 20 + payload_len) as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&[10, 0, 2, 15]);
            ip[16..20].copy_from_slice(&[10, 0, 2, 2]);
            let mut sum = 0_u32;
            for chunk in ip.chunks_exact(2) {
                sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
                sum = (sum & 0xffff) + (sum >> 16);
            }
            ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        }
        frame[34 + 12] = 0x50;
        frame[34 + 13] = tcp_flags;
        out
    }

    #[test]
    fn tx_caps_and_gso_pool_reclaim_respect_dvm_ready_and_wrapping_tx_tail() {
        let mut mem = alloc::vec![0_u8; DVM_NET_APERTURE_BYTES as usize];
        let header = driver_domain_protocol::DvmNetHeader::new(DVM_NET_APERTURE_BYTES, 1);
        mem[..64].copy_from_slice(&header.encode());
        let base = mem.as_mut_ptr();
        super::write_u32(base, driver_domain_protocol::DVM_NET_TX_CAPS_OFFSET, u32::MAX);
        assert_eq!(super::read_tx_caps_from_base(base), 0, "requires FLAG_DVM_READY");
        super::write_u32(
            base,
            super::FLAGS_OFFSET,
            header.flags | driver_domain_protocol::DVM_NET_FLAG_DVM_READY,
        );
        assert_eq!(
            super::read_tx_caps_from_base(base),
            u64::from(driver_domain_protocol::DVM_NET_TX_CAP_GSO_TCPV4)
        );

        let mut owners = [None; driver_domain_protocol::DVM_NET_TX_GSO_POOL_SLOTS as usize];
        owners[0] = Some(u32::MAX - 1);
        owners[1] = Some(u32::MAX);
        owners[2] = Some(0);
        // Consumer at u32::MAX - 1, producer at 1 => in-flight are u32::MAX - 1, u32::MAX, 0.
        assert_eq!(super::reclaim_retired_gso_slots(&mut owners, 1, u32::MAX - 1, 256), Some(12));
        // Advance consumer to 0 => u32::MAX - 1 and u32::MAX retired.
        assert_eq!(super::reclaim_retired_gso_slots(&mut owners, 1, 0, 256), Some(14));
        assert_eq!((owners[0], owners[1], owners[2]), (None, None, Some(0)));
        // Corrupt consumer rejected.
        assert_eq!(super::reclaim_retired_gso_slots(&mut owners, 300, 0, 256), None);
    }

    #[test]
    fn tx_gso_prevalidation_and_pool_allocation_enforce_bounds_and_backpressure() {
        let mut mem = alloc::vec![0_u8; DVM_NET_APERTURE_BYTES as usize];
        let header = driver_domain_protocol::DvmNetHeader {
            flags: driver_domain_protocol::DVM_NET_FLAG_READY
                | driver_domain_protocol::DVM_NET_FLAG_DVM_READY,
            ..driver_domain_protocol::DvmNetHeader::new(DVM_NET_APERTURE_BYTES, 1)
        };
        mem[..64].copy_from_slice(&header.encode());
        let base = mem.as_mut_ptr();
        super::write_u32(
            base,
            driver_domain_protocol::DVM_NET_TX_CAPS_OFFSET,
            driver_domain_protocol::DVM_NET_TX_CAP_GSO_TCPV4,
        );
        let mut state = super::DvmNetworkState {
            base,
            notification: None,
            header,
            tx_producer: 0,
            rx_consumer: 0,
            gso_pool_owner_seq: [None; driver_domain_protocol::DVM_NET_TX_GSO_POOL_SLOTS as usize],
        };

        let mut parsed = [super::ParsedTxRecord {
            body: 0,
            len: 0,
            meta: driver_domain_protocol::DvmNetTxGsoMeta::default(),
        }; rustos_user_abi::syscall::NET_BROKER_BATCH_MAX_FRAMES];

        // Invalid TCP SYN inside GSO fails prevalidation.
        let syn_gso = make_gso_test_record(2 * 1460, 1460, 0x02);
        assert_eq!(
            super::parse_tx_batch_records(super::BatchSource::Slice(&syn_gso), 1, &mut parsed),
            Err(crate::network::PacketError::Invalid)
        );

        // 16 valid GSO records: pool has 15 slots, so first 15 succeed and 16th waits.
        let one = make_gso_test_record(2 * 1460, 1460, 0x10);
        let mut batch = alloc::vec::Vec::new();
        for _ in 0..16 {
            batch.extend_from_slice(&one);
        }
        super::parse_tx_batch_records(super::BatchSource::Slice(&batch), 16, &mut parsed).unwrap();
        let accepted = super::publish_tx_batch_into_state(
            &mut state,
            super::BatchSource::Slice(&batch),
            &parsed[..16],
        )
        .unwrap();
        assert_eq!(accepted, 15);
        assert_eq!(state.tx_producer, 15);
        // 16th GSO record gets Busy until TX_TAIL advances.
        assert_eq!(
            super::publish_tx_batch_into_state(
                &mut state,
                super::BatchSource::Slice(&batch),
                &parsed[15..16],
            ),
            Err(crate::network::PacketError::Busy)
        );
        // Advance TX_TAIL by 1 and verify pool slot 0 is reclaimed and reused.
        super::write_u32(base, super::TX_CONSUMER_OFFSET, 1);
        let accepted2 = super::publish_tx_batch_into_state(
            &mut state,
            super::BatchSource::Slice(&batch),
            &parsed[15..16],
        )
        .unwrap();
        assert_eq!(accepted2, 1);
        assert_eq!(state.tx_producer, 16);
        assert_eq!(state.gso_pool_owner_seq[0], Some(15));
    }

    #[test]
    fn parked_net_wait_preserves_and_disarms_rx_waiter_custody() {
        use super::{
            AtomicU32, EndpointNetWait, PacketProgress, RX_WAITER, arm_parked_net_wait,
            take_parked_net_wait,
        };
        static PEER: AtomicU32 = AtomicU32::new(0);
        static ARMED: AtomicU32 = AtomicU32::new(0);
        let task = 99_u64;
        assert!(RX_WAITER.arm(task, |_| true));
        assert_eq!(RX_WAITER.holder(), task);
        let wait = EndpointNetWait {
            task,
            progress: PacketProgress::Receive,
            peer_cursor: &PEER,
            armed: &ARMED,
            local_cursor: 0,
            slots: 64,
            lease_event: 0,
            irq: 0,
        };
        let parked = arm_parked_net_wait(wait);
        // Moving into ParkedNetWait keeps RX_WAITER armed while parked.
        assert_eq!(RX_WAITER.holder(), task);
        // Wrong task cannot steal custody.
        assert!(take_parked_net_wait(parked, task + 1).is_none());
        assert_eq!(RX_WAITER.holder(), task);
        let reclaimed = take_parked_net_wait(parked, task).expect("exact task reclaims custody");
        assert_eq!(RX_WAITER.holder(), task);
        drop(reclaimed);
        assert_eq!(RX_WAITER.holder(), 0);
    }
}
// RING3-MIGRATION-REFERENCE END: DVM Ethernet transport substrate.
