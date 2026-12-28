//! Narrow x86 MSI/MSI-X receive substrate.
//!
//! Device policy stays with the owning driver domain. This module only owns a
//! bounded interrupt-vector allocator, IDT dispatch, and the local-APIC EOI
//! required for a PCI device to signal a fixed event queue. It deliberately
//! exposes function pointers rather than a general IRQ object graph so an IRQ
//! handler cannot allocate, block, or acquire a policy-service lock.
//!
//! - **Owner:** `kernel-hal` owns vector reservation, handler publication, and
//!   local-APIC acknowledgement mechanics; the driver domain owns device policy.
//! - **Boundary:** CPUID/MSR state, MMIO addresses, vector numbers, and handler
//!   publication are admitted before an interrupt can become observable.
//! - **Lifecycle:** Reserve an unpublished vector, program the masked device,
//!   publish the handler, unmask, then mask/revoke before returning the slot.
//! - **Concurrency:** Allocation and handler slots are atomic; IRQ dispatch is
//!   non-blocking and allocation-free.
//! - **Failure:** Unsupported APIC modes, exhausted vectors, invalid vectors,
//!   and partial setup fail closed without a live handler.
//! - **Forbidden:** No policy call, heap allocation, blocking, or vector reuse
//!   while the prior generation can still signal.
//! - **Evidence:** `msi-vector-lifecycle`, `irq-resource-accounting`, and
//!   `interrupt-return`.

use core::arch::x86_64::__cpuid;
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};

use x86_64::instructions::interrupts;
use x86_64::registers::model_specific::Msr;

use super::acpi::MAX_SUPPORTED_CPUS;
use super::local_apic_state::{LocalApicMode, MmioBinding};
pub use super::msi_vector_pool::{
    CommittedMsiVector, MSI_VECTOR_FIRST, MSI_VECTOR_LAST, MsiHandler, MsiVectorLease,
    MsiVectorPool,
};

const IA32_APIC_BASE: u32 = 0x1b;
// IA32_APIC_BASE[51:12]; the base may legally sit above 4 GiB.
const APIC_BASE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const APIC_BASE_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC: u64 = 1 << 10;
const APIC_SPURIOUS_VECTOR_OFFSET: usize = 0x0f0;
const APIC_EOI_OFFSET: usize = 0x0b0;
const APIC_LVT_TIMER_OFFSET: usize = 0x320;
const APIC_ICR_LOW_OFFSET: usize = 0x300;
const APIC_ICR_HIGH_OFFSET: usize = 0x310;
const APIC_SPURIOUS_ENABLE: u32 = 1 << 8;
const APIC_SPURIOUS_VECTOR: u32 = 0xff;
const APIC_ICR_DELIVERY_STATUS: u32 = 1 << 12;
const APIC_ICR_LEVEL_ASSERT: u32 = 1 << 14;
const APIC_ICR_TRIGGER_LEVEL: u32 = 1 << 15;
const APIC_DELIVERY_MODE_FIXED: u32 = 0b000 << 8;
const APIC_DELIVERY_MODE_NMI: u32 = 0b100 << 8;
const APIC_DELIVERY_MODE_INIT: u32 = 0b101 << 8;
const APIC_DELIVERY_MODE_STARTUP: u32 = 0b110 << 8;
const CPUID_FEATURE_APIC: u32 = 1 << 9;
const CPUID_FEATURE_X2APIC: u32 = 1 << 21;
const X2APIC_MSR_ID: u32 = 0x802;
const X2APIC_MSR_VERSION: u32 = 0x803;
const X2APIC_MSR_TPR: u32 = 0x808;
const X2APIC_MSR_EOI: u32 = 0x80b;
const X2APIC_MSR_SPURIOUS_VECTOR: u32 = 0x80f;
const X2APIC_MSR_ICR: u32 = 0x830;
const X2APIC_MSR_LVT_TIMER: u32 = 0x832;
// Local-vector-table entries this kernel never services. Firmware can leave
// them unmasked and pointed at a vector with no handler, which a real LAPIC
// then delivers (thermal throttling, performance-counter overflow, corrected
// machine-check, error). Each entry is (xAPIC MMIO offset, x2APIC MSR, the
// lowest "maximum LVT entry" value at which the entry exists).
const LVT_ENTRIES_TO_MASK: [(usize, u32, u32); 4] = [
    (0x370, 0x837, 3), // error
    (0x340, 0x834, 4), // performance counter
    (0x330, 0x833, 5), // thermal sensor
    (0x2f0, 0x82f, 6), // corrected machine check
];
const APIC_VERSION_OFFSET: usize = 0x030;
const APIC_TPR_OFFSET: usize = 0x080;
const APIC_LVT_MASKED: u32 = 1 << 16;
/// Legacy INIT settle wait, required only by pre-P4 era parts.
const LEGACY_INIT_SETTLE_NS: u64 = 10_000_000;
const CPUID_VENDOR_INTEL: [u32; 3] = [0x756e_6547, 0x4965_6e69, 0x6c65_746e];
const CPUID_VENDOR_AMD: [u32; 3] = [0x6874_7541, 0x6974_6e65, 0x444d_4163];
const CPUID_VENDOR_HYGON: [u32; 3] = [0x6f72_7948, 0x6e65_6748, 0x3638_6f6e];
const SIPI_SETTLE_NS: u64 = 200_000;
const ICR_DELIVERY_TIMEOUT_NS: u64 = 100_000_000;

/// Whether this CPU needs the legacy 10 ms wait between INIT de-assert and the
/// first SIPI.
///
/// The MP specification's 10 ms is a property of pre-P4 era parts. Linux
/// encodes exactly that in `smp_quirk_init_udelay()`: Intel family 6, AMD
/// family 0xf or newer, and Hygon family 0x18 or newer use no delay at all,
/// and only anything older keeps the legacy value. Every 64-bit part and every
/// virtual CPU falls in the first set, where the wait is 10 ms of dead boot
/// time per application processor - 70 ms at the supported eight-CPU maximum.
const fn legacy_init_settle_required(vendor: [u32; 3], family: u32) -> bool {
    if vendor[0] == CPUID_VENDOR_INTEL[0]
        && vendor[1] == CPUID_VENDOR_INTEL[1]
        && vendor[2] == CPUID_VENDOR_INTEL[2]
    {
        return family != 6;
    }
    if vendor[0] == CPUID_VENDOR_AMD[0]
        && vendor[1] == CPUID_VENDOR_AMD[1]
        && vendor[2] == CPUID_VENDOR_AMD[2]
    {
        return family < 0xf;
    }
    if vendor[0] == CPUID_VENDOR_HYGON[0]
        && vendor[1] == CPUID_VENDOR_HYGON[1]
        && vendor[2] == CPUID_VENDOR_HYGON[2]
    {
        return family < 0x18;
    }
    // An unrecognized vendor keeps the conservative wait: a boot that is 70 ms
    // slower is a cost, and an application processor that never starts is not.
    true
}

/// Display family, assembled the way the architecture specifies.
const fn cpuid_display_family(leaf1_eax: u32) -> u32 {
    let base = (leaf1_eax >> 8) & 0xf;
    if base == 0xf {
        base + ((leaf1_eax >> 20) & 0xff)
    } else {
        base
    }
}

fn init_settle_ns() -> u64 {
    let vendor_leaf = __cpuid(0);
    let vendor = [vendor_leaf.ebx, vendor_leaf.edx, vendor_leaf.ecx];
    let family = cpuid_display_family(__cpuid(1).eax);
    if legacy_init_settle_required(vendor, family) {
        LEGACY_INIT_SETTLE_NS
    } else {
        0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsiMessage {
    pub address: u64,
    pub data: u32,
}

/// The system MSI vector pool. Its claim, handler and in-flight protocol is
/// the core-only `msi_vector_pool` file, which the ring-proof lane checks.
static MSI_VECTORS: MsiVectorPool = MsiVectorPool::new();
static LOCAL_APIC_MMIO: MmioBinding = MmioBinding::new();
static LOCAL_APIC_READY: [AtomicBool; MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SUPPORTED_CPUS];
/// Register interface chosen by the first CPU to initialize its local APIC and
/// followed by every later one. x2APIC turns EOI, ICR and LVT accesses into
/// MSR writes: no ICR delivery-status polling, and one write per IPI instead
/// of a high/low MMIO pair, each of which is a VM exit under KVM without full
/// APIC virtualization.
static LOCAL_APIC_MODE: LocalApicMode = LocalApicMode::new();

fn x2apic_mode() -> bool {
    LOCAL_APIC_MODE.is_x2apic()
}

/// Chooses the register interface for this CPU. The first caller decides for
/// the whole system: x2APIC when CPUID advertises it (or firmware already
/// enabled it), otherwise xAPIC. A later CPU that cannot follow fails closed.
fn select_local_apic_mode(cpu_supports_x2apic: bool, already_x2apic: bool) -> Option<bool> {
    LOCAL_APIC_MODE.select(cpu_supports_x2apic, already_x2apic)
}

/// `mfence; lfence`: WRMSR to an x2APIC register is not serializing, so a
/// store that publishes work for the IPI target must be globally visible
/// before the ICR write can deliver the interrupt (Linux `weak_wrmsr_fence`).
#[inline(always)]
fn x2apic_wrmsr_fence() {
    // SAFETY: fences have no operands and no side effects beyond ordering.
    unsafe { core::arch::asm!("mfence", "lfence", options(nostack, preserves_flags)) };
}

fn x2apic_write(msr: u32, value: u64) {
    // SAFETY: callers use only architectural x2APIC registers after this CPU
    // switched its local APIC into x2APIC mode.
    unsafe { Msr::new(msr).write(value) };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupIpiError {
    InterruptsEnabled,
    LocalApicUnavailable,
    UnsupportedDestination,
    InvalidVector,
    DeliveryTimeout,
}

pub fn physical_base() -> Option<u64> {
    let leaf1 = __cpuid(1);
    if leaf1.edx & CPUID_FEATURE_APIC == 0 {
        return None;
    }
    // SAFETY: CPUID.1:EDX.APIC was just checked, so IA32_APIC_BASE exists; a
    // ring-0 RDMSR of it has no side effects and touches only this CPU's state.
    let apic_base = unsafe { Msr::new(IA32_APIC_BASE).read() };
    // The base field stays architecturally valid in x2APIC mode; the MMIO
    // mapping is then simply unused.
    let physical_base = apic_base & APIC_BASE_ADDRESS_MASK;
    (physical_base != 0).then_some(physical_base)
}

/// Bind the admitted local-APIC physical page to one kernel-mm-owned,
/// uncacheable MMIO mapping before any CPU accesses APIC registers.
pub fn configure_mmio(expected_physical_base: u64, virtual_base: u64) -> bool {
    if expected_physical_base == 0
        || virtual_base == 0
        || !expected_physical_base.is_multiple_of(4096)
        || !virtual_base.is_multiple_of(4096)
        || physical_base() != Some(expected_physical_base)
    {
        return false;
    }
    let Ok(virtual_base) = usize::try_from(virtual_base) else {
        return false;
    };
    // One CAS claims the physical page and the virtual address follows it;
    // an identical repeat succeeds, anything else is refused.
    LOCAL_APIC_MMIO.bind(expected_physical_base, virtual_base)
}

/// Enable the local xAPIC path on the executing logical CPU. Extended x2APIC
/// destinations remain outside the release envelope until interrupt remapping
/// and MSI destination ownership are introduced together.
pub fn init() -> bool {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    if logical_index >= MAX_SUPPORTED_CPUS {
        return false;
    }
    // ORDERING: Acquire pairs with this CPU's completed SVR publication.
    if LOCAL_APIC_READY[logical_index].load(Ordering::Acquire) {
        return true;
    }
    let leaf1 = __cpuid(1);
    if leaf1.edx & CPUID_FEATURE_APIC == 0 {
        return false;
    }

    let mut apic_base_msr = Msr::new(IA32_APIC_BASE);
    // SAFETY: CPUID.1:EDX.APIC was checked above, so IA32_APIC_BASE exists; the
    // read is side-effect free and per-CPU, and `init` runs on the owning CPU.
    let mut apic_base = unsafe { apic_base_msr.read() };
    let physical_base = apic_base & APIC_BASE_ADDRESS_MASK;
    // ORDERING: Acquire observes the admitted physical/virtual mapping pair
    // before this CPU accesses the local register page.
    if physical_base == 0 || LOCAL_APIC_MMIO.physical() != physical_base {
        return false;
    }
    let already_x2apic = apic_base & APIC_BASE_X2APIC != 0;
    let Some(use_x2apic) =
        select_local_apic_mode(leaf1.ecx & CPUID_FEATURE_X2APIC != 0, already_x2apic)
    else {
        return false;
    };
    if apic_base & APIC_BASE_ENABLE == 0 {
        // xAPIC must be enabled first; disabled -> x2APIC is an invalid step.
        apic_base |= APIC_BASE_ENABLE;
        // SAFETY: APIC support was checked and the base address matches the admitted
        // page; the value is the MSR just read with only ENABLE added, so reserved bits
        // and this CPU's own mode bits are preserved. Only this CPU runs its `init`.
        unsafe {
            apic_base_msr.write(apic_base);
        }
    }
    if use_x2apic {
        if !already_x2apic {
            apic_base |= APIC_BASE_X2APIC;
            // SAFETY: CPUID advertised x2APIC and the APIC is enabled, so the
            // xAPIC -> x2APIC transition is architecturally valid.
            unsafe {
                apic_base_msr.write(apic_base);
            }
        }
        // Without interrupt remapping, MSI and the 8-bit IPI destinations used
        // here can address only IDs below 256 (x2APIC physical mode, as Linux
        // runs it without IR). Fail closed on any CPU outside that range.
        // SAFETY: this CPU's local APIC is now in x2APIC mode.
        let x2apic_id = unsafe { Msr::new(X2APIC_MSR_ID).read() };
        if x2apic_id > u64::from(u8::MAX) {
            return false;
        }
        // SAFETY: this CPU's local APIC is now in x2APIC mode.
        let current = unsafe { Msr::new(X2APIC_MSR_SPURIOUS_VECTOR).read() } as u32;
        x2apic_write(
            X2APIC_MSR_SPURIOUS_VECTOR,
            u64::from((current & !0xff) | APIC_SPURIOUS_ENABLE | APIC_SPURIOUS_VECTOR),
        );
    } else {
        // ORDERING: Acquire pairs with the Release publication of the MMIO binding in
        // `configure_mmio`, so the admitted uncacheable mapping is visible before use.
        let base = LOCAL_APIC_MMIO.virt();
        if base == 0 {
            return false;
        }
        // SAFETY: kernel-mm admitted this exact uncacheable page, and this CPU
        // has architectural ownership of its local APIC register view.
        unsafe {
            let spurious = (base + APIC_SPURIOUS_VECTOR_OFFSET) as *mut u32;
            let current = spurious.read_volatile();
            spurious
                .write_volatile((current & !0xff) | APIC_SPURIOUS_ENABLE | APIC_SPURIOUS_VECTOR);
        }
    }
    quiesce_local_vectors(use_x2apic);
    if logical_index == 0 {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Boot,
            "local-apic-mode",
            u64::from(LOCAL_APIC_MODE.raw()),
            0,
        );
    }
    // ORDERING: Release publishes completed SVR programming for this CPU.
    LOCAL_APIC_READY[logical_index].store(true, Ordering::Release);
    true
}

/// Opens the task-priority gate and masks the LVT entries nobody services.
///
/// Linux does the same in `setup_local_APIC()`: a TPR left non-zero by firmware
/// silently blocks every vector below its class, and an unmasked LVT entry
/// fires into the default fault handler. Virtual machines reset both to the
/// architectural defaults, so only real hardware can show the difference.
/// LINT0/LINT1 stay untouched: LINT1 is the platform NMI route.
fn quiesce_local_vectors(x2apic: bool) {
    // ORDERING: Acquire observes the admitted xAPIC mapping, as in `init`.
    let base = LOCAL_APIC_MMIO.virt();
    if !x2apic && base == 0 {
        return;
    }
    // SAFETY: this CPU's local APIC is enabled in the selected mode; the xAPIC
    // page was admitted uncacheable by kernel-mm, and every register touched
    // here is architectural for the maximum LVT entry read from the version.
    unsafe {
        let version = if x2apic {
            Msr::new(X2APIC_MSR_VERSION).read() as u32
        } else {
            ((base + APIC_VERSION_OFFSET) as *const u32).read_volatile()
        };
        let max_lvt = (version >> 16) & 0xff;
        if x2apic {
            x2apic_write(X2APIC_MSR_TPR, 0);
        } else {
            ((base + APIC_TPR_OFFSET) as *mut u32).write_volatile(0);
        }
        for (offset, msr, first_max_lvt) in LVT_ENTRIES_TO_MASK {
            if max_lvt < first_max_lvt {
                continue;
            }
            if x2apic {
                x2apic_write(msr, u64::from(APIC_LVT_MASKED));
            } else {
                ((base + offset) as *mut u32).write_volatile(APIC_LVT_MASKED);
            }
        }
    }
}

/// Programs this CPU's LVT timer register. False when the local APIC is not
/// initialized here.
pub(super) fn write_lvt_timer_for_current_cpu(value: u32) -> bool {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    if logical_index >= MAX_SUPPORTED_CPUS
        // ORDERING: Acquire pairs with this CPU's Release store of READY in `init`, so
        // the SVR programming is complete before LVT timer writes.
        || !LOCAL_APIC_READY[logical_index].load(Ordering::Acquire)
    {
        return false;
    }
    if x2apic_mode() {
        x2apic_write(X2APIC_MSR_LVT_TIMER, u64::from(value));
        return true;
    }
    // ORDERING: Acquire pairs with the Release in `configure_mmio` publishing the
    // mapped APIC page; READY above already implies it, this orders the base read.
    let base = LOCAL_APIC_MMIO.virt();
    if base == 0 {
        return false;
    }
    // SAFETY: local APIC admission owns this executing CPU's MMIO view.
    unsafe { ((base + APIC_LVT_TIMER_OFFSET) as *mut u32).write_volatile(value) };
    true
}

/// Send the architected INIT-SIPI-SIPI sequence from the BSP to one admitted
/// xAPIC destination. The single mailbox is safe because callers wait for the
/// exact AP generation to acknowledge before targeting another CPU.
pub fn start_application_processor(
    apic_id: u32,
    startup_vector: u8,
) -> Result<(), StartupIpiError> {
    if interrupts::are_enabled() {
        return Err(StartupIpiError::InterruptsEnabled);
    }
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    // ORDERING: Acquire forbids ICR writes until this BSP's complete local
    // APIC programming is visible.
    if logical_index >= MAX_SUPPORTED_CPUS
        || !LOCAL_APIC_READY[logical_index].load(Ordering::Acquire)
    {
        return Err(StartupIpiError::LocalApicUnavailable);
    }
    if apic_id > u32::from(u8::MAX) || apic_id == nucleus_core::util::lockdep::hardware_apic_id() {
        return Err(StartupIpiError::UnsupportedDestination);
    }
    if startup_vector == 0 {
        return Err(StartupIpiError::InvalidVector);
    }

    let Some((destination, init_assert, init_deassert, startup_command)) =
        startup_icr_words(apic_id, startup_vector)
    else {
        return Err(if apic_id > u32::from(u8::MAX) {
            StartupIpiError::UnsupportedDestination
        } else {
            StartupIpiError::InvalidVector
        });
    };
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-init-assert-begin",
        u64::from(apic_id),
        u64::from(init_assert),
    );
    write_icr(destination, init_assert)?;
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-init-assert-complete",
        u64::from(apic_id),
        0,
    );
    // INIT level de-assert is not supported in x2APIC mode (SDM 10.12.10).
    if !x2apic_mode() {
        write_icr(destination, init_deassert)?;
    }
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-init-deassert-complete",
        u64::from(apic_id),
        0,
    );
    busy_wait_ns(init_settle_ns());
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-init-settled",
        u64::from(apic_id),
        0,
    );
    write_icr(destination, startup_command)?;
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-first-sipi-complete",
        u64::from(apic_id),
        u64::from(startup_vector),
    );
    busy_wait_ns(SIPI_SETTLE_NS);
    write_icr(destination, startup_command)?;
    crate::debug::record_milestone(
        crate::debug::LogCategory::Boot,
        "smp-second-sipi-complete",
        u64::from(apic_id),
        u64::from(startup_vector),
    );
    Ok(())
}

/// Deliver the private reschedule vector to one already-online xAPIC CPU.
///
/// Runtime callers may invoke this with interrupts enabled. The ICR high/low
/// pair is serialized locally with interrupts excluded; the scheduler's
/// per-CPU request flag provides the cross-CPU work publication.
pub fn send_reschedule_ipi(apic_id: u32) -> Result<(), StartupIpiError> {
    send_private_fixed_ipi(apic_id, super::idt::RESCHEDULE_IPI_VECTOR)
}

/// Asks the BSP to reread the sleeper registry and reprogram its one-shot edge.
pub fn send_timer_kick_ipi(apic_id: u32) -> Result<(), StartupIpiError> {
    send_private_fixed_ipi(apic_id, super::idt::TIMER_KICK_IPI_VECTOR)
}

pub fn send_tlb_shootdown_ipi(apic_id: u32) -> Result<(), StartupIpiError> {
    send_private_fixed_ipi(apic_id, super::idt::TLB_SHOOTDOWN_IPI_VECTOR)
}

/// Send a one-shot non-maskable interrupt to capture a wedged CPU's RIP/RFLAGS
/// from the fatal TLB liveness watchdog. Never used on healthy runtime paths.
pub fn send_nmi_ipi(apic_id: u32) -> Result<(), StartupIpiError> {
    interrupts::without_interrupts(|| {
        let logical_index = nucleus_core::util::lockdep::current_cpu_index();
        if logical_index >= MAX_SUPPORTED_CPUS
            || !LOCAL_APIC_READY[logical_index].load(Ordering::Acquire)
        {
            return Err(StartupIpiError::LocalApicUnavailable);
        }
        if apic_id > u32::from(u8::MAX) || apic_id == nucleus_core::util::lockdep::current_apic_id()
        {
            return Err(StartupIpiError::UnsupportedDestination);
        }
        write_icr(apic_id << 24, APIC_DELIVERY_MODE_NMI | APIC_ICR_LEVEL_ASSERT)
    })
}

/// Lock-free snapshot of local APIC delivery registers (`id, tpr, ppr, svr, isr7, irr7, cr8`)
/// for the NMI diagnostic path. Safe inside NMI: pure MSR/control-register reads.
pub fn read_nmi_apic_snapshot() -> [u64; 7] {
    let cr8: u64;
    // SAFETY: reading CR8 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr8", out(reg) cr8, options(nomem, nostack, preserves_flags));
    }
    if x2apic_mode() {
        // SAFETY: x2APIC MSR reads are side-effect free once x2APIC mode is active.
        unsafe {
            [
                Msr::new(X2APIC_MSR_ID).read(),
                Msr::new(X2APIC_MSR_TPR).read(),
                Msr::new(0x80a).read(), // PPR
                Msr::new(X2APIC_MSR_SPURIOUS_VECTOR).read(),
                Msr::new(0x817).read(), // ISR 255:224 (0xe0..=0xff)
                Msr::new(0x827).read(), // IRR 255:224 (0xe0..=0xff)
                cr8,
            ]
        }
    } else {
        let base = LOCAL_APIC_MMIO.virt();
        if base == 0 {
            return [0, 0, 0, 0, 0, 0, cr8];
        }
        // SAFETY: admitted xAPIC MMIO page.
        unsafe {
            [
                u64::from(((base + 0x020) as *const u32).read_volatile()),
                u64::from(((base + APIC_TPR_OFFSET) as *const u32).read_volatile()),
                u64::from(((base + 0x0a0) as *const u32).read_volatile()),
                u64::from(((base + 0x0f0) as *const u32).read_volatile()),
                u64::from(((base + 0x170) as *const u32).read_volatile()),
                u64::from(((base + 0x270) as *const u32).read_volatile()),
                cr8,
            ]
        }
    }
}

fn send_private_fixed_ipi(apic_id: u32, vector: u8) -> Result<(), StartupIpiError> {
    interrupts::without_interrupts(|| {
        let logical_index = nucleus_core::util::lockdep::current_cpu_index();
        // ORDERING: Acquire forbids an ICR write until this CPU's local APIC has
        // completed SVR programming.
        if logical_index >= MAX_SUPPORTED_CPUS
            || !LOCAL_APIC_READY[logical_index].load(Ordering::Acquire)
        {
            return Err(StartupIpiError::LocalApicUnavailable);
        }
        // `hardware_apic_id` derives the identity with CPUID, which is three
        // unconditional VM exits on a virtualized topology. This runs on every
        // reschedule and every TLB shootdown, and at eight vCPUs it was the single
        // most expensive thing either path did. The dense identity map answers the
        // same question -- "is this destination me" -- without leaving the guest.
        if apic_id > u32::from(u8::MAX) || apic_id == nucleus_core::util::lockdep::current_apic_id()
        {
            return Err(StartupIpiError::UnsupportedDestination);
        }

        let (destination, command) =
            fixed_icr_words(apic_id, vector).ok_or(StartupIpiError::InvalidVector)?;
        write_icr(destination, command)
    })
}

fn startup_icr_words(apic_id: u32, startup_vector: u8) -> Option<(u32, u32, u32, u32)> {
    if apic_id > u32::from(u8::MAX) || startup_vector == 0 {
        return None;
    }
    Some((
        apic_id << 24,
        APIC_DELIVERY_MODE_INIT | APIC_ICR_LEVEL_ASSERT | APIC_ICR_TRIGGER_LEVEL,
        APIC_DELIVERY_MODE_INIT | APIC_ICR_TRIGGER_LEVEL,
        APIC_DELIVERY_MODE_STARTUP | u32::from(startup_vector),
    ))
}

fn fixed_icr_words(apic_id: u32, vector: u8) -> Option<(u32, u32)> {
    if apic_id > u32::from(u8::MAX)
        || vector < 32
        || u32::from(vector) == APIC_SPURIOUS_VECTOR
        || (MSI_VECTOR_FIRST..=MSI_VECTOR_LAST).contains(&vector)
    {
        return None;
    }
    Some((
        apic_id << 24,
        APIC_DELIVERY_MODE_FIXED | APIC_ICR_LEVEL_ASSERT | u32::from(vector),
    ))
}

fn write_icr(destination: u32, command: u32) -> Result<(), StartupIpiError> {
    if x2apic_mode() {
        // xAPIC destination field (ICR-high bits 31:24) -> x2APIC ID in ICR
        // bits 63:32. Callers admit only 8-bit IDs. No delivery-status wait:
        // x2APIC ICR writes have none.
        let apic_id = u64::from(destination >> 24);
        x2apic_wrmsr_fence();
        x2apic_write(X2APIC_MSR_ICR, (apic_id << 32) | u64::from(command));
        return Ok(());
    }
    wait_for_icr_idle()?;
    // ORDERING: Acquire observes the immutable admitted MMIO base before the
    // volatile high/low ICR transaction.
    let base = LOCAL_APIC_MMIO.virt();
    if base == 0 {
        return Err(StartupIpiError::LocalApicUnavailable);
    }
    // SAFETY: only the BSP boot owner sends startup IPIs with interrupts
    // excluded, and both pointers address the admitted local-APIC MMIO page.
    unsafe {
        ((base + APIC_ICR_HIGH_OFFSET) as *mut u32).write_volatile(destination);
        ((base + APIC_ICR_LOW_OFFSET) as *mut u32).write_volatile(command);
    }
    wait_for_icr_idle()
}

fn wait_for_icr_idle() -> Result<(), StartupIpiError> {
    // ORDERING: Acquire observes the immutable admitted MMIO base before
    // polling hardware delivery state.
    let base = LOCAL_APIC_MMIO.virt();
    if base == 0 {
        return Err(StartupIpiError::LocalApicUnavailable);
    }
    // Interrupt delivery is idle on the first observation for every ordinary
    // reschedule, shootdown, and device IPI. Start the bounded deadline only
    // after an actual busy observation so the common path reads no clocksource
    // at all, and sample it in batches once it does exist.
    let mut deadline: Option<super::clock::SpinDeadline> = None;
    loop {
        // SAFETY: the configured mapping owns the complete local-APIC page.
        let command = unsafe { ((base + APIC_ICR_LOW_OFFSET) as *const u32).read_volatile() };
        if command & APIC_ICR_DELIVERY_STATUS == 0 {
            return Ok(());
        }
        if deadline
            .get_or_insert_with(super::clock::SpinDeadline::start)
            .elapsed_nanos()
            >= ICR_DELIVERY_TIMEOUT_NS
        {
            return Err(StartupIpiError::DeliveryTimeout);
        }
        spin_loop();
    }
}

fn busy_wait_ns(duration_ns: u64) {
    let start = super::clock::monotonic_nanos();
    while super::clock::monotonic_nanos().saturating_sub(start) < duration_ns {
        spin_loop();
    }
}

impl MsiVectorLease {
    /// Reserve one vector from the system pool without publishing any
    /// registration authority.
    pub fn allocate() -> Option<Self> {
        Self::allocate_from(&MSI_VECTORS)
    }

    /// Return the exact xAPIC MSI tuple only for this lease's live handler.
    pub fn message(&self) -> Option<MsiMessage> {
        if !self.is_live()
            || !LOCAL_APIC_READY[nucleus_core::util::lockdep::current_cpu_index()]
                // ORDERING: Acquire loads pair with the AcqRel handler CAS and the claim CAS,
                // so the message is returned only for this lease's live handler and slot.
                .load(Ordering::Acquire)
        {
            return None;
        }
        let leaf1 = __cpuid(1);
        let apic_id = (leaf1.ebx >> 24) as u64;
        Some(MsiMessage {
            address: 0xfee0_0000 | (apic_id << 12),
            data: u32::from(self.vector()),
        })
    }
}

/// Called only from the generic MSI IDT entries. The callback must only set a
/// lock-free pending flag or acknowledge a bounded device register; policy and
/// buffer work run later in the owning service/broker turn.
pub fn dispatch(vector: u8) {
    MSI_VECTORS.dispatch(vector, |raw| {
        // SAFETY: non-zero handler words are only ever stored by
        // `MsiVectorPool::install_handler` from a valid `MsiHandler` fn pointer.
        let handler: MsiHandler = unsafe { core::mem::transmute(raw) };
        handler(vector);
    });
    end_of_interrupt();
}

pub fn local_apic_eoi() {
    let logical_index = nucleus_core::util::lockdep::current_cpu_index();
    // ORDERING: Acquire proves this CPU completed SVR initialization before
    // acknowledging any published MSI handler.
    assert!(
        logical_index < MAX_SUPPORTED_CPUS
            && LOCAL_APIC_READY[logical_index].load(Ordering::Acquire),
        "local APIC EOI attempted before per-CPU initialization"
    );
    if x2apic_mode() {
        x2apic_write(X2APIC_MSR_EOI, 0);
        return;
    }
    // ORDERING: Acquire observes the immutable MMIO mapping paired with the
    // per-CPU readiness publication.
    let base = LOCAL_APIC_MMIO.virt();
    assert_ne!(base, 0, "local APIC EOI has no admitted MMIO mapping");
    // SAFETY: the executing CPU initialized its local APIC against the admitted
    // mapping before any MSI vector could be published.
    unsafe {
        ((base + APIC_EOI_OFFSET) as *mut u32).write_volatile(0);
    }
}

fn end_of_interrupt() {
    local_apic_eoi();
}

#[cfg(test)]
mod tests {
    use super::{
        CPUID_VENDOR_AMD, CPUID_VENDOR_HYGON, CPUID_VENDOR_INTEL, cpuid_display_family,
        legacy_init_settle_required,
    };

    #[test]
    fn only_pre_p4_era_parts_keep_the_legacy_init_settle_wait() {
        // Every 64-bit part and every virtual CPU is in the no-delay set, which
        // is what makes the wait pure boot latency at eight CPUs.
        assert!(!legacy_init_settle_required(CPUID_VENDOR_INTEL, 6));
        assert!(!legacy_init_settle_required(CPUID_VENDOR_AMD, 0xf));
        assert!(!legacy_init_settle_required(CPUID_VENDOR_AMD, 0x19));
        assert!(!legacy_init_settle_required(CPUID_VENDOR_HYGON, 0x18));

        assert!(legacy_init_settle_required(CPUID_VENDOR_INTEL, 5));
        assert!(legacy_init_settle_required(CPUID_VENDOR_INTEL, 15));
        assert!(legacy_init_settle_required(CPUID_VENDOR_AMD, 6));
        assert!(legacy_init_settle_required(CPUID_VENDOR_HYGON, 0x17));
        // An unknown vendor must not be given the fast path.
        assert!(legacy_init_settle_required([0, 0, 0], 6));
    }

    #[test]
    fn local_apic_mode_is_chosen_once_and_followed_or_refused() {
        use super::{LOCAL_APIC_MODE, select_local_apic_mode};
        let reset = || LOCAL_APIC_MODE.reset_for_test();
        reset();
        assert_eq!(select_local_apic_mode(true, false), Some(true));
        // A later CPU must follow; one without x2APIC fails closed.
        assert_eq!(select_local_apic_mode(true, false), Some(true));
        assert_eq!(select_local_apic_mode(false, false), None);
        reset();
        assert_eq!(select_local_apic_mode(false, false), Some(false));
        assert_eq!(select_local_apic_mode(true, false), Some(false));
        // Firmware-enabled x2APIC cannot return to xAPIC.
        assert_eq!(select_local_apic_mode(false, true), None);
        reset();
    }

    #[test]
    fn display_family_extends_only_when_the_base_field_is_saturated() {
        assert_eq!(cpuid_display_family(0x0000_0600), 6);
        assert_eq!(cpuid_display_family(0x0000_0f00), 0xf);
        assert_eq!(cpuid_display_family(0x00a0_0f00), 0xf + 0xa);
    }

    use super::{
        APIC_DELIVERY_MODE_FIXED, APIC_DELIVERY_MODE_INIT, APIC_DELIVERY_MODE_STARTUP,
        APIC_ICR_LEVEL_ASSERT, APIC_ICR_TRIGGER_LEVEL, MSI_VECTOR_FIRST, fixed_icr_words,
        startup_icr_words,
    };

    #[test]
    fn startup_ipi_sequence_uses_exact_destination_and_vector() {
        let (destination, init_assert, init_deassert, sipi) =
            startup_icr_words(7, 8).expect("valid xAPIC startup");
        assert_eq!(destination, 7 << 24);
        assert_eq!(
            init_assert,
            APIC_DELIVERY_MODE_INIT | APIC_ICR_LEVEL_ASSERT | APIC_ICR_TRIGGER_LEVEL
        );
        assert_eq!(
            init_deassert,
            APIC_DELIVERY_MODE_INIT | APIC_ICR_TRIGGER_LEVEL
        );
        assert_eq!(sipi, APIC_DELIVERY_MODE_STARTUP | 8);
        assert!(startup_icr_words(256, 8).is_none());
        assert!(startup_icr_words(7, 0).is_none());
    }

    #[test]
    fn fixed_reschedule_ipi_uses_exact_destination_and_private_vector() {
        let vector = super::super::idt::RESCHEDULE_IPI_VECTOR;
        let (destination, command) = fixed_icr_words(0x5a, vector).expect("valid reschedule IPI");
        assert_eq!(destination, 0x5a00_0000);
        assert_eq!(
            command,
            APIC_DELIVERY_MODE_FIXED | APIC_ICR_LEVEL_ASSERT | u32::from(vector)
        );
        assert!(fixed_icr_words(0x100, vector).is_none());
        assert!(fixed_icr_words(1, MSI_VECTOR_FIRST).is_none());
        assert!(fixed_icr_words(1, 0xff).is_none());
        assert!(fixed_icr_words(1, super::super::idt::TLB_SHOOTDOWN_IPI_VECTOR).is_some());
    }
}
