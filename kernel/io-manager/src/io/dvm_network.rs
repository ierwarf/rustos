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
    DVM_NET_APERTURE_BYTES, DVM_NET_RECORD_BYTES, DVM_NET_RX_WAIT_ARMED_OFFSET,
    DVM_NET_SLOT_BYTES, DVM_NET_TX_WAIT_ARMED_OFFSET, DvmNetHeader, validate_dvm_ethernet_frame,
};

use crate::input::ingestion_waiter::IngestionWaiter;
use crate::network::{PacketError, PacketReceiveMode, PacketTransportStatus};
use crate::sync::{KernelWaitGuard, KernelWaitLock};

const IVSHMEM_VENDOR_ID: u16 = 0x1af4;
const IVSHMEM_DEVICE_ID: u16 = 0x1110;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
#[path = "network_notification.rs"]
mod notification;
const TX_PRODUCER_OFFSET: usize = 40;
const TX_CONSUMER_OFFSET: usize = 44;
const RX_PRODUCER_OFFSET: usize = 48;
const RX_CONSUMER_OFFSET: usize = 52;
const SLOT_LEN_BYTES: usize = 4;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static UNAVAILABLE_LOGGED: AtomicBool = AtomicBool::new(false);
static RX_WAITER: IngestionWaiter = IngestionWaiter::new();
static RX_IRQ_COUNT: AtomicU64 = AtomicU64::new(0);
static RX_IRQ_WAKE_LOGGED: AtomicBool = AtomicBool::new(false);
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
}

#[derive(Clone, Copy)]
struct TransportLease {
    epoch: u32,
    revision: u64,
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

impl TransportLease {
    const fn inactive() -> Self {
        Self { epoch: 0, revision: 0 }
    }

    fn activate(&mut self, epoch: u32) -> bool {
        if epoch == 0 {
            return false;
        }
        if self.epoch != epoch {
            self.epoch = epoch;
            self.revision = self.revision.wrapping_add(1);
        }
        true
    }

    fn clear(&mut self) {
        if self.is_active() {
            self.epoch = 0;
            self.revision = self.revision.wrapping_add(1);
        }
    }

    fn revoke_exact(&mut self, epoch: u32) -> bool {
        if epoch == 0 || self.epoch != epoch {
            return false;
        }
        self.clear();
        true
    }

    const fn is_active(self) -> bool {
        self.epoch != 0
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
            if initial_rx_producer.wrapping_sub(initial_rx_consumer) <= header.slot_count {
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
    // No locks, packet work, or peer-controlled addresses in IRQ context.
    RX_IRQ_COUNT.fetch_add(1, Ordering::Release);
    wake_receive_waiter();
}

pub(crate) fn wake_receive_waiter() {
    let task = RX_WAITER.holder();
    if task != 0 {
        let _ = crate::multitask::wake_task(task);
    }
}

fn wait_arm(base: *mut u8, offset: usize) -> &'static AtomicU32 {
    debug_assert!(matches!(offset, DVM_NET_RX_WAIT_ARMED_OFFSET | DVM_NET_TX_WAIT_ARMED_OFFSET));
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

struct ReceiveWaiter(u64);

impl ReceiveWaiter {
    fn claim(task: u64) -> Result<Self, PacketError> {
        let state = STATE.lock();
        let state = state.as_ref().ok_or(PacketError::NoDevice)?;
        if state.notification.is_none() {
            return Err(PacketError::Unsupported);
        }
        // The slot's compare-exchange claim (a dead predecessor is reclaimed by
        // exact-value CAS) no longer relies on the STATE lock for exclusivity;
        // the lock only keeps the aperture base valid for the arm reset.
        if !RX_WAITER.arm(task, crate::multitask::is_user_task_alive) {
            return Err(PacketError::Busy);
        }
        wait_arm(state.base, DVM_NET_RX_WAIT_ARMED_OFFSET).store(0, Ordering::Release);
        Ok(Self(task))
    }
}

impl Drop for ReceiveWaiter {
    fn drop(&mut self) {
        let state = STATE.lock();
        if RX_WAITER.disarm(self.0) {
            if let Some(state) = state.as_ref() {
                wait_arm(state.base, DVM_NET_RX_WAIT_ARMED_OFFSET).store(0, Ordering::Release);
            }
        }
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

/// Parks until the RX ring has a record, the doorbell fires, or the transport
/// lease changes; there is no timer. A wake never advances a cursor.
/// Check the active epoch and actual ring before and after scheduler arming.
pub(crate) fn wait_receive(authorize: impl Fn() -> bool) -> Result<(), PacketError> {
    use crate::multitask;

    let task = multitask::current_task_id().filter(|id| *id != 0).ok_or(PacketError::Invalid)?;
    let (epoch, revision) = {
        let lease = authorized_lease(&TRANSPORT_LEASE, &authorize)?;
        if !lease.is_active() {
            return Err(PacketError::NoDevice);
        }
        (lease.epoch, lease.revision)
    };
    let _waiter = ReceiveWaiter::claim(task)?;
    let check = |arm: bool| {
        let lease = authorized_lease(&TRANSPORT_LEASE, &authorize)?;
        if lease.epoch != epoch || lease.revision != revision {
            return Err(PacketError::Revoked);
        }
        let state = STATE.lock();
        let state = state.as_ref().ok_or(PacketError::NoDevice)?;
        if arm {
            super::doorbell_arm::publish_wait_arm(wait_arm(state.base, DVM_NET_RX_WAIT_ARMED_OFFSET));
        }
        // ORDERING: Acquire observes published records; the arm helper's
        // fence before this recheck pairs with the relay's fence before it
        // consumes our arm. This holds even for a Release cursor store.
        let producer = read_u32(state.base, RX_PRODUCER_OFFSET);
        let available = producer.wrapping_sub(state.rx_consumer);
        if available > state.header.slot_count {
            return Err(PacketError::Invalid);
        }
        Ok(available != 0)
    };
    let initial_irq = RX_IRQ_COUNT.load(Ordering::Acquire);
    let mut parked = false;
    loop {
        if check(false)? {
            if parked && RX_IRQ_COUNT.load(Ordering::Acquire) != initial_irq
                && !RX_IRQ_WAKE_LOGGED.swap(true, Ordering::Relaxed)
            {
                #[cfg(not(test))]
                nucleus_core::debug::write_debugcon_only_line(
                    b"dvm-network: RX doorbell woke packet waiter",
                );
            }
            return Ok(());
        }
        if !multitask::arm_block_current_task() {
            return Err(PacketError::Busy);
        }
        match check(true) {
            Ok(false) => {}
            outcome => {
                let _ = multitask::cancel_block_current_task();
                return outcome.map(|_| ());
            }
        }
        let blocked = multitask::commit_block_current_task_and_yield();
        parked |= blocked == Some(true);
        if blocked.is_none() {
            return Err(PacketError::Invalid);
        }
    }
}

pub(crate) fn transmit(frame: &[u8], authorize: impl FnOnce() -> bool) -> Result<usize, PacketError> {
    // Lock ordering is always control lease, then ring state.  Revocation
    // waits for an already-started bounded packet operation, then makes every
    // later operation fail as NoDevice rather than using an untrusted aperture.
    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if !lease.is_active() {
        return Err(PacketError::NoDevice);
    }
    let mut state = STATE.lock();
    let state = state.as_mut().ok_or(PacketError::NoDevice)?;
    if frame.len() > state.header.mtu as usize {
        return Err(PacketError::TooLarge);
    }
    if validate_dvm_ethernet_frame(frame).is_err() {
        return Err(PacketError::Invalid);
    }
    let consumer = read_u32(state.base, TX_CONSUMER_OFFSET);
    let used = state.tx_producer.wrapping_sub(consumer);
    if used > state.header.slot_count {
        return Err(PacketError::Invalid);
    }
    if used == state.header.slot_count {
        return Err(PacketError::Busy);
    }
    let slot = tx_slot(state, state.tx_producer).ok_or(PacketError::Invalid)?;
    write_u32(slot, 0, frame.len() as u32);
    // SAFETY: `slot` spans DVM_NET_SLOT_BYTES inside the admitted aperture and
    // `frame.len() <= mtu` was checked above.
    unsafe { copy_to_shared(slot.add(SLOT_LEN_BYTES), frame) };
    // ORDERING: Release fence orders the volatile slot length and payload
    // writes before the TX producer store below (itself a Release store); it
    // pairs with the Linux relay's Acquire read of the TX producer, so the
    // DVM never sees the new producer before the slot bytes.
    fence(Ordering::Release);
    state.tx_producer = state.tx_producer.wrapping_add(1);
    write_u32(state.base, TX_PRODUCER_OFFSET, state.tx_producer);
    if let Some(doorbell) = &state.notification {
        doorbell.after_transmit(wait_arm(state.base, DVM_NET_TX_WAIT_ARMED_OFFSET));
    }
    Ok(frame.len())
}

pub(crate) fn receive(out: &mut [u8], authorize: impl FnOnce() -> bool) -> Result<usize, PacketError> {
    let lease = authorized_lease(&TRANSPORT_LEASE, authorize)?;
    if !lease.is_active() {
        return Err(PacketError::NoDevice);
    }
    let mut state = STATE.lock();
    let state = state.as_mut().ok_or(PacketError::NoDevice)?;
    let producer = read_u32(state.base, RX_PRODUCER_OFFSET);
    let available = producer.wrapping_sub(state.rx_consumer);
    if available > state.header.slot_count {
        return Err(PacketError::Invalid);
    }
    if available == 0 {
        return Err(PacketError::WouldBlock);
    }
    // ORDERING: Acquire fence follows the Acquire producer load in read_u32
    // and orders the slot length and payload reads after observing the
    // producer; pairs with the DVM's Release store of the RX producer after
    // it filled the slot.
    fence(Ordering::Acquire);
    let slot = rx_slot(state, state.rx_consumer).ok_or(PacketError::Invalid)?;
    let len = read_u32(slot, 0) as usize;
    if len == 0 || len > state.header.mtu as usize || len > out.len() {
        advance_rx_consumer(state);
        return Err(PacketError::Invalid);
    }
    // SAFETY: `len <= mtu` and `len <= out.len()` were checked above; the slot
    // spans DVM_NET_SLOT_BYTES inside the admitted aperture.
    unsafe { copy_from_shared(slot.add(SLOT_LEN_BYTES), &mut out[..len]) };
    if validate_dvm_ethernet_frame(&out[..len]).is_err() {
        advance_rx_consumer(state);
        return Err(PacketError::Invalid);
    }
    advance_rx_consumer(state);
    Ok(len)
}

/// Volatile copy into the shared aperture in 4-byte words (slots are 4-byte
/// aligned: the length word at offset 0 is already accessed as `AtomicU32`)
/// with a byte tail. Volatile keeps a hostile peer's concurrent writes from
/// being assumed stable by the compiler; word width cuts the access count 4x.
///
/// # Safety
/// `dst` must be valid for `src.len()` bytes and 4-byte aligned.
unsafe fn copy_to_shared(dst: *mut u8, src: &[u8]) {
    let words = src.len() / 4;
    for word in 0..words {
        let value = u32::from_ne_bytes([
            src[word * 4],
            src[word * 4 + 1],
            src[word * 4 + 2],
            src[word * 4 + 3],
        ]);
        // SAFETY: word < len / 4, so the 4 bytes lie inside `dst`'s validated span.
        unsafe { dst.add(word * 4).cast::<u32>().write_volatile(value) };
    }
    for index in words * 4..src.len() {
        // SAFETY: index < src.len(), inside `dst`'s validated span.
        unsafe { dst.add(index).write_volatile(src[index]) };
    }
}

/// Counterpart of [`copy_to_shared`].
///
/// # Safety
/// `src` must be valid for `dst.len()` bytes and 4-byte aligned.
unsafe fn copy_from_shared(src: *const u8, dst: &mut [u8]) {
    let words = dst.len() / 4;
    for word in 0..words {
        // SAFETY: word < len / 4, so the 4 bytes lie inside `src`'s validated span.
        let value = unsafe { src.add(word * 4).cast::<u32>().read_volatile() };
        dst[word * 4..word * 4 + 4].copy_from_slice(&value.to_ne_bytes());
    }
    for index in words * 4..dst.len() {
        // SAFETY: index < dst.len(), inside `src`'s validated span.
        dst[index] = unsafe { src.add(index).read_volatile() };
    }
}

fn advance_rx_consumer(state: &mut DvmNetworkState) {
    // ORDERING: Release fence orders every earlier volatile read of the RX slot
    // before the consumer store below, so the DVM cannot reuse and overwrite
    // the slot while the kernel is still copying it. Pairs with the DVM's
    // Acquire read of the RX consumer.
    fence(Ordering::Release);
    state.rx_consumer = state.rx_consumer.wrapping_add(1);
    write_u32(state.base, RX_CONSUMER_OFFSET, state.rx_consumer);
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
        let available = producer.wrapping_sub(self.rx_consumer);
        if available > self.header.slot_count {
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
    let index = u64::from(sequence % state.header.slot_count);
    let start = offset.checked_add(index.checked_mul(u64::from(DVM_NET_SLOT_BYTES))?)?;
    let end = start.checked_add(u64::from(DVM_NET_SLOT_BYTES))?;
    if end > state.header.region_bytes {
        return None;
    }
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
}
// RING3-MIGRATION-REFERENCE END: DVM Ethernet transport substrate.
