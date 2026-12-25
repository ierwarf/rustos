//! PCI/ivshmem aperture discovery, write-back mapping, MSI-X arming, and
//! sticky install-rejection diagnostics for the DVM input ring.
//!
//! - **Owner:** `kernel-io-manager::input::dvm_ring` owns aperture admission
//!   and permanent MSI-X vector setup for the fixed input ring.
//! - **Boundary:** PCI BAR geometry, MSI-X table metadata, and header bytes
//!   are untrusted until exact-shape and alignment checks pass.
//! - **Lifecycle:** Bounded per-boot attach attempts claim one exact PCI
//!   function, arm one leaf MSI-X vector while masked, commit permanently, and
//!   unmap any rejected aperture mapping before returning.
//! - **Concurrency:** Invoked only under `INSTALLING` (except diagnostic
//!   reads and sticky rejection publication, which use Acquire/Release).
//! - **Failure:** Malformed BAR, header, or MSI-X state releases temporary
//!   leases/mappings and fails closed with a sticky rejection code.
//! - **Forbidden:** No WC alias for the shared atomic ring, no leaked MSI
//!   vector on partial setup, and no unbounded PCI probe loop.
//! - **Evidence:** `dvm-input-ingress`, `msi-vector-lifecycle`, and
//!   `input_shared_ring_requires_prefetchable_write_back_atomic_memory`.

use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};

use driver_domain_protocol::{DVM_INPUT_RING_APERTURE_BYTES, DvmInputRingHeader};

use crate::io::ivshmem::visit_ivshmem_devices;

use super::shared_control::{read_header, shared_control_words_are_aligned};
use super::{REVERSE_DOORBELL, input_ring_interrupt, publish_admission_change};

const IVSHMEM_REGISTERS_BAR: usize = 0;
const IVSHMEM_SHARED_MEMORY_BAR: usize = 2;
pub(super) const IVSHMEM_DOORBELL_OFFSET: usize = 12;
const INPUT_RING_MSIX_VECTOR_COUNT: u16 = 1;
const MSIX_ENTRY_BYTES: usize = 16;
const MSIX_ENTRY_ADDRESS_LOW_OFFSET: usize = 0;
const MSIX_ENTRY_ADDRESS_HIGH_OFFSET: usize = 4;
const MSIX_ENTRY_DATA_OFFSET: usize = 8;
const MSIX_ENTRY_VECTOR_CONTROL_OFFSET: usize = 12;
const MSIX_ENTRY_VECTOR_MASKED: u32 = 1;
const MAX_ATTACH_ATTEMPTS_PER_BOOT: u8 = 8;

// MSI vectors are deliberately permanent once allocated. If a discovered ring
// fails exact MSI-X arming, retrying the same malformed topology would only
// leak vectors; hold it fail-closed until the next boot instead.
pub(super) static INSTALL_REJECTED: AtomicBool = AtomicBool::new(false);
pub(super) static INSTALL_REJECTION: AtomicU8 = AtomicU8::new(INSTALL_REJECTION_NONE);
static INSTALL_REJECTION_REPORTED: AtomicBool = AtomicBool::new(false);
pub(super) static DISCOVERY_REJECTION: AtomicU8 = AtomicU8::new(DISCOVERY_REJECTION_NONE);
pub(super) static DISCOVERY_IVSHMEM_CANDIDATES: AtomicUsize = AtomicUsize::new(0);
static DISCOVERY_EXACT_APERTURES: AtomicUsize = AtomicUsize::new(0);
static DISCOVERY_EXACT_APERTURE_START: AtomicU64 = AtomicU64::new(0);
/// Both first attach and post-revoke recovery are bounded per boot. A missing
/// or malformed provider must not turn every input poll into a PCI/MMIO probe.
static ATTACH_ATTEMPTS: AtomicU8 = AtomicU8::new(0);

pub(super) const INSTALL_REJECTION_NONE: u8 = 0;
pub(super) const INSTALL_REJECTION_ATTACH_BUDGET: u8 = 1;
pub(super) const INSTALL_REJECTION_APERTURE_CHANGED: u8 = 2;
const INSTALL_REJECTION_MSIX_CAPABILITY: u8 = 3;
const INSTALL_REJECTION_MSIX_VECTOR_COUNT: u8 = 4;
const INSTALL_REJECTION_MSIX_TABLE_RESOURCE: u8 = 5;
const INSTALL_REJECTION_MSIX_TABLE_LENGTH: u8 = 6;
const INSTALL_REJECTION_MSIX_TABLE_OFFSET: u8 = 7;
const INSTALL_REJECTION_MSIX_TABLE_BOUNDS: u8 = 8;
const INSTALL_REJECTION_VECTOR_ALLOCATION: u8 = 9;
const INSTALL_REJECTION_HANDLER_REGISTRATION: u8 = 10;
const INSTALL_REJECTION_MESSAGE: u8 = 11;
const INSTALL_REJECTION_TABLE_MAPPING: u8 = 12;
const INSTALL_REJECTION_DEVICE_CLAIM: u8 = 13;
pub(super) const INSTALL_REJECTION_NO_DEVICE: u8 = 14;

const DISCOVERY_REJECTION_NONE: u8 = 0;
pub(super) const DISCOVERY_REJECTION_NO_IVSHMEM: u8 = 1;
const DISCOVERY_REJECTION_SHARED_BAR: u8 = 2;
const DISCOVERY_REJECTION_REGISTER_BAR: u8 = 3;
const DISCOVERY_REJECTION_APERTURE_GEOMETRY: u8 = 4;
const DISCOVERY_REJECTION_REGISTER_GEOMETRY: u8 = 5;
const DISCOVERY_REJECTION_LENGTH: u8 = 6;
const DISCOVERY_REJECTION_MAPPING: u8 = 7;
pub(super) const DISCOVERY_REJECTION_HEADER: u8 = 8;
const DISCOVERY_REJECTION_REGION: u8 = 9;

pub(super) struct MappedInputRing {
    pub(super) device: crate::arch::pci::PciDevice,
    pub(super) resource_start: u64,
    pub(super) mapped: *mut u8,
    pub(super) header: DvmInputRingHeader,
}

pub(super) fn no_ivshmem_device_discovered() -> bool {
    // ORDERING: Acquire pairs with the Release stores of the discovery diagnostics in find_input_ring, written by the same installer under INSTALLING.
    DISCOVERY_IVSHMEM_CANDIDATES.load(Ordering::Acquire) == 0
        && DISCOVERY_REJECTION.load(Ordering::Acquire) == DISCOVERY_REJECTION_NO_IVSHMEM
}

pub(super) fn reject_install(reason: u8) {
    // ORDERING: Release stores publish the rejection reason before the sticky rejected flag; readers Acquire the flag, then the reason.
    INSTALL_REJECTION.store(reason, Ordering::Release);
    INSTALL_REJECTED.store(true, Ordering::Release);
    // A parked admission waiter must observe the sticky refusal and fail closed.
    publish_admission_change();
    crate::debug::warn!(
        input,
        "dvm-input-ring: transport rejected reason={}",
        install_rejection_name(reason)
    );
}

pub(super) fn report_install_rejection_once() {
    // ORDERING: AcqRel swap reports the sticky rejection once; the Acquire loads below pair with the Release stores in reject_install and find_input_ring.
    if INSTALL_REJECTION_REPORTED.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::debug::println_serialized(format_args!(
        "DVM input ring rejected: reason={} discovery={} ivshmem_candidates={} exact_apertures={} aperture_start={:#x}",
        // ORDERING: these Acquire loads pair with Release stores of the rejection and discovery diagnostics; they are report-only.
        install_rejection_name(INSTALL_REJECTION.load(Ordering::Acquire)),
        discovery_rejection_name(DISCOVERY_REJECTION.load(Ordering::Acquire)),
        DISCOVERY_IVSHMEM_CANDIDATES.load(Ordering::Acquire),
        DISCOVERY_EXACT_APERTURES.load(Ordering::Acquire),
        // ORDERING: Acquire pairs with the Release store of the exact-aperture start in find_input_ring; report-only.
        DISCOVERY_EXACT_APERTURE_START.load(Ordering::Acquire),
    ));
    crate::debug::warn!(
        input,
        "dvm-input-ring: persistent rejection reported to runtime"
    );
}

fn discovery_rejection_name(reason: u8) -> &'static str {
    match reason {
        DISCOVERY_REJECTION_NO_IVSHMEM => "no-ivshmem-device",
        DISCOVERY_REJECTION_SHARED_BAR => "missing-shared-memory-bar",
        DISCOVERY_REJECTION_REGISTER_BAR => "missing-register-bar",
        DISCOVERY_REJECTION_APERTURE_GEOMETRY => "aperture-geometry-mismatch",
        DISCOVERY_REJECTION_REGISTER_GEOMETRY => "register-bar-geometry-mismatch",
        DISCOVERY_REJECTION_LENGTH => "aperture-length-overflow",
        DISCOVERY_REJECTION_MAPPING => "aperture-map-failed",
        DISCOVERY_REJECTION_HEADER => "header-invalid",
        DISCOVERY_REJECTION_REGION => "header-region-mismatch",
        _ => "unknown-discovery-rejection",
    }
}

pub(super) fn install_rejection_name(reason: u8) -> &'static str {
    match reason {
        INSTALL_REJECTION_ATTACH_BUDGET => "attach-retry-budget-exhausted",
        INSTALL_REJECTION_APERTURE_CHANGED => "recovery-aperture-changed",
        INSTALL_REJECTION_MSIX_CAPABILITY => "msix-capability-missing",
        INSTALL_REJECTION_MSIX_VECTOR_COUNT => "msix-vector-count-mismatch",
        INSTALL_REJECTION_MSIX_TABLE_RESOURCE => "msix-table-resource-invalid",
        INSTALL_REJECTION_MSIX_TABLE_LENGTH => "msix-table-length-overflow",
        INSTALL_REJECTION_MSIX_TABLE_OFFSET => "msix-table-offset-overflow",
        INSTALL_REJECTION_MSIX_TABLE_BOUNDS => "msix-table-out-of-bounds",
        INSTALL_REJECTION_VECTOR_ALLOCATION => "msi-vector-allocation-failed",
        INSTALL_REJECTION_HANDLER_REGISTRATION => "msi-handler-registration-failed",
        INSTALL_REJECTION_MESSAGE => "msi-message-unavailable",
        INSTALL_REJECTION_TABLE_MAPPING => "msix-table-map-failed",
        INSTALL_REJECTION_DEVICE_CLAIM => "device-already-claimed",
        INSTALL_REJECTION_NO_DEVICE => "no-ivshmem-device",
        _ => "unknown-install-rejection",
    }
}

pub(super) fn consume_attach_attempt() -> bool {
    // ORDERING: AcqRel bounded attach-attempt budget; the counter publishes no data, atomicity of the budget decrement is what matters.
    ATTACH_ATTEMPTS
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |attempts| {
            if attempts >= MAX_ATTACH_ATTEMPTS_PER_BOOT {
                return None;
            }
            Some(attempts + 1)
        })
        .is_ok()
}

pub(super) fn release_mapping(mapped: *mut u8) {
    if !mapped.is_null() {
        crate::driver::mmio::unmap(mapped.cast());
    }
}

pub(super) const fn fixed_input_shared_bar_shape(
    is_io: bool,
    prefetchable: bool,
    size: u64,
) -> bool {
    !is_io && prefetchable && size == DVM_INPUT_RING_APERTURE_BYTES
}

pub(super) fn find_input_ring() -> Option<MappedInputRing> {
    let mut found = None;
    let mut ivshmem_candidates = 0_u32;
    let mut exact_aperture_candidates = 0_u32;
    let mut last_rejection = DISCOVERY_REJECTION_NO_IVSHMEM;
    let mut exact_aperture_rejection = DISCOVERY_REJECTION_NONE;
    visit_ivshmem_devices(|device| {
        ivshmem_candidates = ivshmem_candidates.saturating_add(1);
        let Some(resource) = device.resource(IVSHMEM_SHARED_MEMORY_BAR) else {
            last_rejection = DISCOVERY_REJECTION_SHARED_BAR;
            return false;
        };
        let Some(registers) = device.resource(IVSHMEM_REGISTERS_BAR) else {
            last_rejection = DISCOVERY_REJECTION_REGISTER_BAR;
            return false;
        };
        if !fixed_input_shared_bar_shape(resource.is_io, resource.prefetchable, resource.size) {
            last_rejection = DISCOVERY_REJECTION_APERTURE_GEOMETRY;
            return false;
        }
        exact_aperture_candidates = exact_aperture_candidates.saturating_add(1);
        // ORDERING: Release store of the aperture start for the diagnostic report and later recovery identity check.
        DISCOVERY_EXACT_APERTURE_START.store(resource.start, Ordering::Release);
        if registers.is_io || registers.size < (IVSHMEM_DOORBELL_OFFSET + size_of::<u32>()) as u64 {
            last_rejection = DISCOVERY_REJECTION_REGISTER_GEOMETRY;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        let Ok(resource_len) = usize::try_from(resource.size) else {
            last_rejection = DISCOVERY_REJECTION_LENGTH;
            exact_aperture_rejection = last_rejection;
            return false;
        };
        // The L0 producer maps the launch-owned file as ordinary shared RAM.
        // Match it with WB here: this ring uses acquire/release atomics, not a
        // write-mostly framebuffer contract.
        let mapped =
            crate::driver::mmio::map_shared_write_back(resource.start, resource_len).cast::<u8>();
        if mapped.is_null() {
            last_rejection = DISCOVERY_REJECTION_MAPPING;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        if !shared_control_words_are_aligned(mapped) {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_MAPPING;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        let Ok(header) = read_header(mapped) else {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_HEADER;
            exact_aperture_rejection = last_rejection;
            return false;
        };
        if header.region_bytes != resource.size {
            release_mapping(mapped);
            last_rejection = DISCOVERY_REJECTION_REGION;
            exact_aperture_rejection = last_rejection;
            return false;
        }
        found = Some(MappedInputRing {
            device,
            resource_start: resource.start,
            mapped,
            header,
        });
        true
    });
    if found.is_none() {
        let rejection = if exact_aperture_candidates == 0 {
            last_rejection
        } else {
            exact_aperture_rejection
        };
        // ORDERING: Release stores of the discovery diagnostics, read with Acquire by report_install_rejection_once; report-only.
        DISCOVERY_REJECTION.store(rejection, Ordering::Release);
        DISCOVERY_IVSHMEM_CANDIDATES.store(ivshmem_candidates as usize, Ordering::Release);
        DISCOVERY_EXACT_APERTURES.store(exact_aperture_candidates as usize, Ordering::Release);
        crate::debug::warn!(
            input,
            "DVM input ring unavailable: ivshmem_candidates={} exact_apertures={} reason={}",
            ivshmem_candidates,
            exact_aperture_candidates,
            discovery_rejection_name(rejection),
        );
    }
    found
}

pub(super) fn arm_input_ring_interrupt(device: crate::arch::pci::PciDevice) -> Result<(), u8> {
    let registers = device
        .resource(IVSHMEM_REGISTERS_BAR)
        .ok_or(INSTALL_REJECTION_DEVICE_CLAIM)?;
    let register_len =
        usize::try_from(registers.size).map_err(|_| INSTALL_REJECTION_DEVICE_CLAIM)?;
    // Claim the function before the first configuration write; this transport
    // owns its ivshmem function outright for the rest of the boot.
    let attach = crate::arch::pci::attach(device, crate::arch::pci::PciAttachMode::Exclusive)
        .ok_or(INSTALL_REJECTION_DEVICE_CLAIM)?;
    let capability = device
        .msix_capability()
        .ok_or(INSTALL_REJECTION_MSIX_CAPABILITY)?;
    if capability.table_entries() != INPUT_RING_MSIX_VECTOR_COUNT {
        return Err(INSTALL_REJECTION_MSIX_VECTOR_COUNT);
    }
    let table_resource = capability
        .table_resource(device)
        .ok_or(INSTALL_REJECTION_MSIX_TABLE_RESOURCE)?;
    let table_len =
        usize::try_from(table_resource.size).map_err(|_| INSTALL_REJECTION_MSIX_TABLE_LENGTH)?;
    let table_offset = usize::try_from(capability.table_offset())
        .map_err(|_| INSTALL_REJECTION_MSIX_TABLE_OFFSET)?;
    if table_offset
        .checked_add(MSIX_ENTRY_BYTES)
        .is_none_or(|end| end > table_len)
    {
        return Err(INSTALL_REJECTION_MSIX_TABLE_BOUNDS);
    }
    capability.set_function_masked(&attach, true);
    capability.set_enabled(&attach, false);
    let mut vector_lease =
        crate::arch::msi::MsiVectorLease::allocate().ok_or(INSTALL_REJECTION_VECTOR_ALLOCATION)?;
    if !vector_lease.register_handler(input_ring_interrupt) {
        return Err(INSTALL_REJECTION_HANDLER_REGISTRATION);
    }
    let message = vector_lease.message().ok_or(INSTALL_REJECTION_MESSAGE)?;
    let table = crate::driver::mmio::map_uncached(table_resource.start, table_len).cast::<u8>();
    if table.is_null() {
        return Err(INSTALL_REJECTION_TABLE_MAPPING);
    }
    // SAFETY: `table` maps `table_len` bytes of uncached MSI-X table and table_offset + MSIX_ENTRY_BYTES <= table_len was
    // checked above; the entry offsets are 4-byte aligned, volatile MMIO, and the mapping outlives the block.
    unsafe {
        program_msix_entry(table.add(table_offset), message);
        // ORDERING: SeqCst fence completes programming the entry before it is unmasked.
        fence(Ordering::SeqCst);
        table
            .add(table_offset + MSIX_ENTRY_VECTOR_CONTROL_OFFSET)
            .cast::<u32>()
            .write_volatile(0);
    }
    // ORDERING: SeqCst fence completes the unmask before MSI-X is enabled in PCI config space.
    fence(Ordering::SeqCst);
    let doorbell = crate::driver::mmio::map_uncached(registers.start, register_len).cast::<u8>();
    if doorbell.is_null() {
        crate::driver::mmio::unmap(table.cast());
        return Err(INSTALL_REJECTION_TABLE_MAPPING);
    }
    // Permanent mapping accompanies the permanent device and vector leases.
    REVERSE_DOORBELL.store(doorbell as usize, Ordering::Release);
    capability.set_enabled(&attach, true);
    capability.set_function_masked(&attach, false);
    crate::driver::mmio::unmap(table.cast());
    vector_lease.commit().retain_permanent();
    attach.retain_permanent();
    Ok(())
}

unsafe fn program_msix_entry(entry: *mut u8, message: crate::arch::msi::MsiMessage) {
    // SAFETY: `entry` is a 16-byte, 4-byte aligned MSI-X table entry in uncached MMIO (see the call site's bounds check).
    unsafe {
        entry
            .add(MSIX_ENTRY_VECTOR_CONTROL_OFFSET)
            .cast::<u32>()
            .write_volatile(MSIX_ENTRY_VECTOR_MASKED.to_le());
        entry
            .add(MSIX_ENTRY_ADDRESS_LOW_OFFSET)
            .cast::<u32>()
            .write_volatile((message.address as u32).to_le());
        entry
            .add(MSIX_ENTRY_ADDRESS_HIGH_OFFSET)
            .cast::<u32>()
            .write_volatile(((message.address >> 32) as u32).to_le());
        entry
            .add(MSIX_ENTRY_DATA_OFFSET)
            .cast::<u32>()
            .write_volatile(message.data.to_le());
    }
}
