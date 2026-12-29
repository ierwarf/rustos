//! BSP/AP bootstrap and terminal kernel-failure orchestration.
//!
//! - **Owner:** `kernel-executive` owns boot phase transitions; HAL, MM, PS,
//!   and compatibility crates retain their narrow mechanism ownership.
//! - **Boundary:** Boot protocol records, firmware topology, AP identities,
//!   PAT state, and early service images are validated before publication.
//! - **Lifecycle:** Establish BSP memory/interrupt state, launch each exact AP,
//!   verify its CPU-local cache contract, publish OnlineParked, then enter the
//!   service bootstrap and supervisor lifecycle.
//! - **Concurrency:** BSP admission and per-AP startup records serialize shared
//!   page-table use; each CPU programs and reads back its own PAT MSR.
//! - **Failure:** Identity, timeout, PAT, mapping, image, or service admission
//!   failures stop publication and retain allocation-free panic evidence.
//! - **Forbidden:** No AP private-ready before PAT verification, no mixed-cache
//!   APIC alias, and no fabricated service or CPU readiness.
//! - **Evidence:** CPU-online TLC, AP cache-order tests, and bounded KVM gates.

use boot_protocol::{BootInfo, BootVolumeTransport};
use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};
use kernel_compat::api as compat_api;
use kernel_compat::api::console_host::{self, ConsoleProgramSpec};
use kernel_hal::api as hal_api;
use kernel_mm::api as mm_api;
use kernel_ps::api as ps_api;
use nucleus_core::util::fault_injection;

use crate::{announce_ready, debug, fatal, flow_debug, flow_info, hal_hooks, io_services, tasks};

/// Set once kernel-mm removed the fixed AP startup pages from the allocator,
/// which is only possible when the firmware map calls them usable RAM.
static AP_TRAMPOLINE_RANGE_OWNED: AtomicBool = AtomicBool::new(false);

const ROOTD_EXEC_PATH: &str = "services/rootd/rootd.elf";
const ROOTD_BOOTSTRAP_WEIGHT_MICROS: u64 = 4_000;
const ROOTD_BOOTSTRAP_DOMAIN: u64 = 10;
const ROOTD_BOOTSTRAP_BUDGET_NS: u64 = 4_000_000;
const ROOTD_BOOTSTRAP_PERIOD_NS: u64 = 10_000_000;
const AP_ONLINE_PARKED_TIMEOUT_NS: u64 = 2_000_000_000;
static PANIC_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

macro_rules! boot_log {
    ($level:expr, $event_id:expr, $object_id:expr, $($arg:tt)+) => {{
        debug::record_milestone(
            debug::LogCategory::Boot,
            "boot",
            ($event_id) as u64,
            ($object_id) as u64,
        );
        match $level {
            debug::LogLevel::Trace => debug::trace!(boot, $($arg)+),
            debug::LogLevel::Debug => debug::debug!(boot, $($arg)+),
            debug::LogLevel::Info => debug::info!(boot, $($arg)+),
            debug::LogLevel::Warn => debug::warn!(boot, $($arg)+),
            debug::LogLevel::Error | debug::LogLevel::Fatal => debug::error!(boot, $($arg)+),
        }
    }};
}

pub fn handle_kernel_panic(info: &PanicInfo<'_>) -> ! {
    x86_64::instructions::interrupts::disable();
    // Every CPU must publish its allocation-free source marker before racing
    // for the verbose panic reporter. Otherwise a nested winner can halt the
    // only CPU whose site explains the original corruption.
    write_panic_site_marker(info);
    // ORDERING: AcqRel swap on a one-shot election flag: exactly one CPU sees
    // `false` and reports; the rest park. No data is published through the flag
    // (the site marker goes straight to debugcon), so this is a conservative
    // strength for a cold path, never weakened.
    if PANIC_IN_PROGRESS.swap(true, Ordering::AcqRel) {
        debug::println_emergency(format_args!("[NESTED PANIC]"));
        loop {
            x86_64::instructions::hlt();
        }
    }
    // The first panic evidence must not acquire a display, allocator, or
    // scheduler-dependent lock. A lock-contract panic can occur while any of
    // those are inconsistent; trying to paint first recursively panics and
    // turns a diagnosable failure into an x86 triple fault.
    debug::println_emergency(format_args!("[PANIC]"));
    // Print the allocation-free static location before formatting arbitrary
    // panic arguments. Corrupted argument state must not hide the source site
    // behind a nested exception.
    if let Some(location) = info.location() {
        debug::println_emergency(format_args!(
            "location: {}:{}:{}",
            location.file(),
            location.line(),
            location.column()
        ));
    } else {
        debug::println_emergency(format_args!("location: <unknown>"));
    }
    debug::println_emergency(format_args!("message: {}", info.message()));
    loop {
        x86_64::instructions::hlt();
    }
}

/// Print the first panic site without formatting, locks, or allocation.
///
/// A second CPU can fault while the first panic is being rendered. Emitting
/// the static file and fixed-width hexadecimal line first preserves the
/// initiating site even when later diagnostics interleave or fault.
fn write_panic_site_marker(info: &PanicInfo<'_>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let Some(location) = info.location() else {
        emergency_debugcon_bytes(b"\n!PANIC-SITE:<unknown>\n");
        return;
    };
    let mut prefix = *b"\n!PANIC-SITE:00000000:";
    for (shift, digit) in prefix[13..21].iter_mut().rev().enumerate() {
        *digit = HEX[((location.line() >> (shift * 4)) & 0xf) as usize];
    }
    emergency_debugcon_bytes(&prefix);
    emergency_debugcon_bytes(location.file().as_bytes());
    emergency_debugcon_bytes(b"\n");
}

fn emergency_debugcon_bytes(bytes: &[u8]) {
    // SAFETY: same byte port as the normal sink; RSI/RCX cover this live
    // slice, DF is clear by ABI. Keep the panic path lock- and queue-free.
    unsafe {
        core::arch::asm!(
            "rep outsb",
            in("dx") 0x00e9_u16,
            inout("rsi") bytes.as_ptr() => _,
            inout("rcx") bytes.len() => _,
            options(nostack, preserves_flags)
        );
    }
}

/// Initializes the kernel from the immutable boot-protocol handoff.
///
/// # Safety
///
/// `boot_info_ptr` must name a readable, boot-protocol-validated [`BootInfo`]
/// that remains valid through early kernel initialization.
pub(crate) unsafe fn initialize_kernel(boot_info_ptr: *const BootInfo) {
    flow_info(1, "kernel initialize begin");
    // SAFETY: this function's contract requires a readable, validated
    // `BootInfo` that outlives early initialization.
    let boot_info = match unsafe { BootInfo::from_ptr(boot_info_ptr) } {
        Ok(boot_info) => boot_info,
        Err(error) => panic!("{}", error.as_str()),
    };

    io_services::gui_init(boot_info_ptr);
    debug::init(mm_api::paging::kernel_virtual_to_physical_addr);
    boot_log!(
        debug::LogLevel::Info,
        100,
        0,
        "kernel higher-half entry rip={:#x}",
        hal_api::current_rip(),
    );
    boot_log!(debug::LogLevel::Info, 101, 0, "gdt initialized");
    boot_log!(debug::LogLevel::Info, 102, 0, "idt initialized");
    boot_log!(debug::LogLevel::Info, 103, 0, "paging initialized");
    boot_log!(
        debug::LogLevel::Info,
        118,
        0,
        "boot framebuffer addr={:#x} size={} width={} height={} stride={} bpp={}",
        boot_info.framebuffer.addr,
        boot_info.framebuffer.size,
        boot_info.framebuffer.width,
        boot_info.framebuffer.height,
        boot_info.framebuffer.stride,
        boot_info.framebuffer.bytes_per_pixel,
    );
    mm_api::boot::init_phys(boot_info_ptr);
    // Reserve the AP startup pages before anything can allocate, and without
    // consulting the CPU count.
    //
    // This used to be guarded by `discovered_count() > 1`, but the topology
    // registry is not published until `init_acpi` below, and `cpu_count()`
    // reports 0 until then - so the guard was always false and the range was
    // never claimed on any boot. Physical 0x8000..0xA000 therefore stayed in
    // the free set while `ap_trampoline::install` wrote the trampoline into
    // it, and `ap_trampoline::seal` later made both pages read-only in the
    // direct map. Whichever allocation next received one of those frames
    // panicked the kernel on its first write: an `Unhandled exception:
    // vector = 14, error code = Some(3)` inside `memcpy`, with `cr2` always
    // inside 0xffff_8000_0000_8000..0xA000. It was intermittent because it
    // needed the allocator to hand out exactly those two frames.
    //
    // The reservation is unconditional because the range is fixed low memory
    // that only SMP startup may own; costing 8 KiB on a uniprocessor boot is
    // cheaper than an ordering hazard. `OutsideUsableMemory` is the one benign
    // outcome - firmware already withheld the range, so it was never
    // allocatable - while an `AlreadyOwned` range means something took the
    // trampoline before SMP could, which must fail loudly.
    match mm_api::phys::claim_fixed_range(
        nucleus_core::ap_trampoline::TRAMPOLINE_PHYS,
        nucleus_core::ap_trampoline::RESERVED_BYTES,
    ) {
        // ORDERING: Release publishes the completed allocator claim to the
        // later SMP bring-up on this same BSP; no other CPU reads the flag.
        Ok(()) => AP_TRAMPOLINE_RANGE_OWNED.store(true, Ordering::Release),
        // Firmware withheld the range. That is fine for a uniprocessor boot,
        // but SMP startup must not write a trampoline into memory the
        // firmware map did not hand us; see `initialize_application_processors`.
        Err(mm_api::phys::FixedRangeClaimError::OutsideUsableMemory) => {}
        Err(error) => panic!("AP trampoline low-memory range is unavailable: {error:?}"),
    }
    if let Err(error) = mm_api::frame_capability::preallocate_pager_fault_frames() {
        panic!(
            "kernel-mm could not wire the bounded pager fault-frame reserve: {error:?}"
        );
    }
    boot_log!(
        debug::LogLevel::Info,
        104,
        0,
        "physical memory usable_kib={} free_kib={}",
        mm_api::phys::usable_bytes() / 1024,
        mm_api::phys::free_bytes() / 1024,
    );
    mm_api::alloc::init_heap();
    boot_log!(debug::LogLevel::Info, 105, 0, "heap initialized");
    hal_api::init_simd();
    boot_log!(
        debug::LogLevel::Info,
        106,
        0,
        "simd initialized mode={}",
        hal_api::simd_mode_name(),
    );
    let (simd_bits, cpuid7_ebx) = hal_api::simd_feature_summary();
    // arg0: enabled AVX, AVX2, XSAVEOPT, AVX-512 (bits 0..=3);
    // arg1: the CPU's raw CPUID.7.0:EBX capabilities.
    debug::record_milestone(debug::LogCategory::Boot, "simd-profile", simd_bits, cpuid7_ebx);
    io_services::init_boot_info(boot_info_ptr);
    let transport_hint =
        io_services::boot_volume_transport_hint().unwrap_or(BootVolumeTransport::Unknown);
    match io_services::boot_volume_identity() {
        Some(identity) => boot_log!(
            debug::LogLevel::Info,
            107,
            identity.fat_volume_id as u64,
            "boot volume transport={:?} serial={:#010x} start_lba={} sectors={}",
            identity.transport(),
            identity.fat_volume_id,
            identity.volume_start_lba,
            identity.volume_sector_count,
        ),
        None if transport_hint != BootVolumeTransport::Unknown => boot_log!(
            debug::LogLevel::Warn,
            108,
            0,
            "boot volume identity unavailable transport_hint={:?}",
            transport_hint,
        ),
        None => boot_log!(
            debug::LogLevel::Warn,
            109,
            0,
            "boot volume identity unavailable",
        ),
    }
    boot_log!(
        debug::LogLevel::Info,
        110,
        0,
        "native block providers absent; early-system bootstrap and storage DVM required",
    );
    boot_log!(debug::LogLevel::Debug, 114, 0, "block descriptor scan done");
    hal_hooks::register();

    announce_ready("GUI", b"GUI initialized.\r\n");
    announce_ready("Heap", b"Heap initialized.\r\n");

    hal_api::init_acpi(boot_info_ptr);
    announce_ready("ACPI", b"ACPI initialized.\r\n");

    let clocksource = hal_api::init_clocksource().unwrap_or_else(|| {
        // Name the reason, not the absent value. `acpi_hpet=None` was true of
        // four different causes - no RSDP, an unreadable root table, firmware
        // that emits no HPET, and an HPET this parser rejected - and told a
        // reader nothing about which. It cost a full session to distinguish
        // them, on a machine where the answer is one line of firmware state.
        let acpi = hal_api::arch::acpi::discovery();
        let tsc = hal_api::arch::clock::tsc_admission_facts();
        panic!(
            "no validated monotonic clocksource; \
             rsdp={:#x} sig={} sum={} rev={} rsdt={:#x} xsdt={:#x} root_hdr={} \
             acpi_rsdp={} root={} entries={} readable={} null={} hpet={} \
             tsc_invariant={} tsc_cpuid_hz={:?} tsc_calibrated_hz={:?}",
            acpi.rsdp_addr,
            acpi.rsdp_signature_ok,
            acpi.rsdp_checksum_ok,
            acpi.rsdp_revision,
            acpi.rsdt_addr,
            acpi.xsdt_addr,
            acpi.root_header_readable,
            acpi.rsdp_present,
            match acpi.root_entry_size {
                4 => "RSDT",
                8 => "XSDT",
                _ => "none",
            },
            acpi.root_entries,
            acpi.tables_readable,
            acpi.null_entries,
            match (acpi.hpet_present, acpi.hpet_admitted) {
                (false, _) => "absent",
                (true, false) => "rejected",
                (true, true) => "admitted",
            },
            tsc.invariant_supported,
            tsc.cpuid_frequency_hz,
            tsc.calibrated_frequency_hz,
        )
    });
    boot_log!(
        debug::LogLevel::Info,
        104,
        clocksource.frequency_hz,
        "monotonic clocksource={} frequency_hz={}",
        clocksource.name,
        clocksource.frequency_hz,
    );
    debug::record_milestone(
        debug::LogCategory::Boot,
        "clocksource-ready",
        clocksource.frequency_hz,
        u64::from(clocksource.name == "invariant-tsc"),
    );
    announce_ready("Clocksource", b"Monotonic clocksource initialized.\r\n");

    let Some(local_apic_phys) = hal_api::cpu::local_apic_physical_base() else {
        panic!("CPUID/MSR did not expose a supported xAPIC physical page");
    };
    if let Some(topology) = hal_api::cpu::topology() {
        assert_eq!(
            topology.local_apic_address(),
            local_apic_phys,
            "ACPI MADT and IA32_APIC_BASE disagree on the local APIC page"
        );
    }
    let local_apic_virt =
        match mm_api::paging::map_permanent_boot_mmio_uncached(local_apic_phys, 4096) {
            Some(virt) => virt,
            None => panic!(
                "kernel-mm could not admit the local APIC MMIO page (phys={local_apic_phys:#x})"
            ),
        };
    assert!(
        hal_api::cpu::configure_local_apic_mmio(local_apic_phys, local_apic_virt),
        "kernel-hal rejected the admitted local APIC MMIO mapping"
    );

    // The DVM display receiver programs a masked MSI-X table entry. Its
    // bounded xAPIC/MSI substrate must therefore exist before PCI probing;
    // probing after ACPI but before `init_pic` would correctly fail closed on
    // every otherwise valid ivshmem function.
    hal_api::init_pic();
    announce_ready("PIC", b"PIC initialized.\r\n");

    // Size every BAR once here, while no driver owns a function, then seal the
    // probe away. A size probe disables the function's decode and writes all
    // ones into the BAR, so repeating it from a later driver scan makes a
    // concurrent CPU read another driver's live aperture as undecoded zeros.
    // This is the single point at which that operation is safe.
    let sized_bars = hal_api::arch::pci::enumerate_and_seal_resources();
    assert!(
        hal_api::arch::pci::resource_enumeration_is_sealed(),
        "PCI resource enumeration must be sealed before the first driver probe"
    );
    debug::record_milestone(
        debug::LogCategory::Boot,
        "pci-resources-sealed",
        sized_bars as u64,
        1,
    );

    // ivshmem is a PCI function. The DVM providers must be probed only after
    // ACPI has published the PCI bus regions; probing earlier silently sees no
    // device and can make a firmware framebuffer look like a live DVM path.
    if io_services::init_dvm_display_provider() {
        boot_log!(
            debug::LogLevel::Info,
            105,
            0,
            "DVM shared display transport initialized"
        );
    } else {
        boot_log!(
            debug::LogLevel::Warn,
            105,
            0,
            "DVM shared display transport unavailable; UI remains disabled"
        );
    }
    if io_services::init_dvm_network_provider() {
        boot_log!(
            debug::LogLevel::Info,
            106,
            0,
            "DVM shared network transport initialized"
        );
    } else {
        boot_log!(
            debug::LogLevel::Warn,
            106,
            0,
            "DVM shared network transport unavailable; network remains disabled"
        );
    }
    if io_services::init_dvm_block_provider() {
        boot_log!(
            debug::LogLevel::Info,
            107,
            0,
            "DVM shared block transport initialized"
        );
    } else {
        boot_log!(
            debug::LogLevel::Warn,
            107,
            0,
            "DVM shared block transport unavailable; persistent storage remains disabled"
        );
    }

    // Optional: only the paired KVM profile with a render worker attaches it.
    if io_services::init_dvm_gpu_rpc_provider() {
        boot_log!(
            debug::LogLevel::Info,
            108,
            0,
            "DVM shared GPU render transport initialized"
        );
    }

    io_services::init_input();
    announce_ready("DVM input", b"DVM input transport initialized.\r\n");

    io_services::tty_init();
    hal_api::init_rtc();
    announce_ready("RTC", b"RTC initialized.\r\n");
    mm_api::boot::paging_smoke_test();

    // The BSP entry initialized boot-random before choosing the kernel image
    // alias; never reseed or reset the master stream here.
    announce_ready("Random", b"Random initialized.\r\n");

    compat_api::init_syscalls();
    announce_ready("Syscall", b"Syscall initialized.\r\n");
    initialize_application_processors();

    flow_info(2, "kernel initialize complete");
}

fn initialize_application_processors() {
    use hal_api::cpu::CpuLifecycleState;
    use nucleus_core::ap_trampoline::{
        self, ApStartupMailbox, MAILBOX_PHYS, PAGE_SIZE, RESERVED_BYTES, STARTUP_VECTOR,
        TRAMPOLINE_PHYS,
    };

    let cpu_count = hal_api::cpu::discovered_count();
    assert!(
        (1..=hal_api::cpu::MAX_SUPPORTED_CPUS).contains(&cpu_count),
        "commercial boot requires one completely admitted CPU topology"
    );
    debug::record_milestone(
        debug::LogCategory::Boot,
        "smp-bringup-begin",
        cpu_count as u64,
        0,
    );
    let Some(bsp) = hal_api::cpu::lifecycle_snapshot(0) else {
        panic!("admitted CPU topology omitted the logical BSP (cpu_count={cpu_count})");
    };
    assert_eq!(
        bsp.state,
        CpuLifecycleState::Starting,
        "BSP private publication occurred outside Starting"
    );
    hal_api::cpu::transition_lifecycle(0, bsp.generation, CpuLifecycleState::OnlineParked);
    if cpu_count == 1 {
        return;
    }

    // Real firmware may type the fixed low pages as reserved (SMM, option ROM,
    // or boot-services scratch). The trampoline would overwrite them, which
    // corrupts firmware state silently and shows up later as an unrelated
    // hang. Fail here, with the cause, instead.
    // ORDERING: Acquire pairs with the Release store made after the claim.
    assert!(
        AP_TRAMPOLINE_RANGE_OWNED.load(Ordering::Acquire),
        "AP startup pages {TRAMPOLINE_PHYS:#x}+{RESERVED_BYTES:#x} are not usable memory in the firmware map; \
         refusing to write the SMP trampoline over firmware-owned memory"
    );
    ap_trampoline::install();
    debug::record_milestone(
        debug::LogCategory::Boot,
        "smp-trampoline-installed",
        TRAMPOLINE_PHYS,
        RESERVED_BYTES,
    );
    assert!(
        mm_api::paging::mark_direct_map_range_executable(TRAMPOLINE_PHYS, PAGE_SIZE),
        "kernel-mm could not publish the AP trampoline RX page"
    );
    assert!(
        mm_api::paging::mark_direct_map_range_writable_noexec(MAILBOX_PHYS, PAGE_SIZE),
        "kernel-mm could not preserve the AP mailbox RW/NX page"
    );

    let entry = mm_api::higher_half_addr(rustos_ap_entry as *const () as usize as u64);
    let cr3 = mm_api::paging::kernel_root_phys().as_u64();
    // Worst cross-CPU TSC warp observed while admitting the application
    // processors. `None` means at least one rendezvous did not complete and the
    // multiprocessor monotonic source stays on the validated MMIO counter.
    let mut worst_tsc_warp_nanos: Option<u64> = Some(0);
    for logical_index in 1..cpu_count {
        let Ok(logical_index) = u8::try_from(logical_index) else {
            panic!("logical CPU index exceeds u8 capacity (logical_index={logical_index})");
        };
        let Some(discovered) = hal_api::cpu::lifecycle_snapshot(logical_index) else {
            panic!("admitted AP lacks a lifecycle slot (logical_cpu={logical_index})");
        };
        assert_eq!(
            discovered.state,
            CpuLifecycleState::Discovered,
            "AP startup began outside Discovered"
        );
        hal_api::cpu::transition_lifecycle(
            logical_index,
            discovered.generation,
            CpuLifecycleState::Starting,
        );
        let stack_top = hal_api::cpu::ap_bootstrap_stack_top(logical_index, discovered.generation);
        ap_trampoline::publish_mailbox(ApStartupMailbox::new(
            discovered.generation,
            stack_top,
            entry,
            cr3,
            logical_index,
            discovered.apic_id,
        ));
        hal_api::cpu::start_application_processor(discovered.apic_id, STARTUP_VECTOR)
            .unwrap_or_else(|error| {
                panic!(
                    "AP startup IPI failed: logical_cpu={} apic_id={:#x} error={:?}",
                    logical_index, discovered.apic_id, error
                )
            });
        debug::record_milestone(
            debug::LogCategory::Boot,
            "smp-startup-ipi-sent",
            u64::from(logical_index),
            u64::from(discovered.apic_id),
        );

        let started_at = hal_api::arch::clock::monotonic_nanos();
        loop {
            let Some(ap_snapshot) = hal_api::cpu::lifecycle_snapshot(logical_index) else {
                panic!(
                    "starting AP lost its lifecycle slot (logical_cpu={logical_index}, apic_id={:#x})",
                    discovered.apic_id
                );
            };
            let state = ap_snapshot.state;
            if state == CpuLifecycleState::OnlineParked {
                debug::record_milestone(
                    debug::LogCategory::Boot,
                    "smp-ap-online-parked",
                    u64::from(logical_index),
                    u64::from(discovered.apic_id),
                );
                // This AP is parked in its admission loop and is the only other
                // running CPU, which makes it the exact bounded window in which
                // the boot processor can prove the pair never observes time
                // moving backwards. A rejected or incomplete rendezvous is
                // fail-closed: the topology simply keeps the MMIO clocksource.
                let measured =
                    hal_api::arch::clock::measure_ap_tsc_warp_nanos(u32::from(logical_index));
                debug::record_milestone(
                    debug::LogCategory::Boot,
                    "smp-ap-tsc-warp",
                    u64::from(logical_index),
                    measured.unwrap_or(u64::MAX),
                );
                worst_tsc_warp_nanos = match (worst_tsc_warp_nanos, measured) {
                    (Some(worst), Some(observed)) => Some(worst.max(observed)),
                    _ => None,
                };
                break;
            }
            if hal_api::arch::clock::monotonic_nanos().saturating_sub(started_at)
                >= AP_ONLINE_PARKED_TIMEOUT_NS
            {
                hal_api::cpu::transition_lifecycle(
                    logical_index,
                    discovered.generation,
                    CpuLifecycleState::Failed,
                );
                panic!(
                    "AP did not publish OnlineParked before deadline: logical_cpu={} apic_id={:#x}",
                    logical_index, discovered.apic_id
                );
            }
            spin_loop();
        }
    }

    ap_trampoline::seal();
    // Removing write permission from a range the allocator still hands out is
    // how a boot-time ordering slip becomes an intermittent kernel write fault
    // in whatever code happens to receive one of these frames, minutes later
    // and with nothing pointing back here. Prove ownership at the point the
    // permission is removed, so the two facts cannot drift apart again.
    assert!(
        mm_api::phys::range_is_withheld_from_allocation(TRAMPOLINE_PHYS, RESERVED_BYTES),
        "AP startup pages are still allocatable at seal time; retiring them R/NX          would hand a read-only frame to the next allocation"
    );
    assert!(
        mm_api::paging::mark_direct_map_range_readonly_noexec(
            TRAMPOLINE_PHYS,
            RESERVED_BYTES as usize,
        ),
        "kernel-mm could not retire AP startup pages R/NX"
    );

    // Every AP is still parked before `SchedulerReady`, so the boot processor is
    // the only CPU that can read the monotonic source. That makes this the one
    // point where the global time domain can be replaced without any CPU
    // observing the two domains out of order.
    let promoted = worst_tsc_warp_nanos.and_then(hal_api::arch::clock::promote_smp_tsc_clocksource);
    match promoted {
        Some(clocksource) => debug::record_milestone(
            debug::LogCategory::Boot,
            "smp-clocksource-promoted",
            clocksource.frequency_hz,
            worst_tsc_warp_nanos.unwrap_or(u64::MAX),
        ),
        None => debug::record_milestone(
            debug::LogCategory::Boot,
            "smp-clocksource-retained",
            hal_api::arch::clock::current_source()
                .map(|clocksource| clocksource.frequency_hz)
                .unwrap_or(0),
            worst_tsc_warp_nanos.unwrap_or(u64::MAX),
        ),
    }
}

extern "C" fn rustos_ap_entry(
    logical_index: u64,
    generation: u64,
    expected_apic_id: u64,
    mailbox_magic: u64,
) -> ! {
    use hal_api::cpu::CpuLifecycleState;

    hal_api::disable_interrupts();
    assert_eq!(
        mailbox_magic,
        nucleus_core::ap_trampoline::MAILBOX_MAGIC,
        "AP observed a stale or torn startup mailbox"
    );
    let Ok(logical_index) = u8::try_from(logical_index) else {
        panic!("AP mailbox logical index exceeds u8 capacity (logical_index={logical_index})");
    };
    let Ok(expected_apic_id) = u32::try_from(expected_apic_id) else {
        panic!("AP mailbox APIC ID exceeds u32 capacity (expected_apic_id={expected_apic_id})");
    };
    assert_eq!(
        nucleus_core::util::lockdep::hardware_apic_id(),
        expected_apic_id,
        "AP startup mailbox targeted the wrong hardware CPU"
    );
    assert_eq!(
        nucleus_core::util::lockdep::current_cpu_index(),
        usize::from(logical_index),
        "AP startup mailbox targeted the wrong logical CPU"
    );
    nucleus_core::util::lockdep::bind_current_cpu_identity(logical_index, expected_apic_id);
    hal_api::boot::init_clocksource_ap(logical_index);
    let Some(snapshot) = hal_api::cpu::lifecycle_snapshot(logical_index) else {
        panic!(
            "AP startup has no published lifecycle slot (logical_cpu={logical_index}, apic_id={expected_apic_id:#x})"
        );
    };
    assert_eq!(
        snapshot.generation, generation,
        "AP startup used a stale CPU generation"
    );
    assert_eq!(
        snapshot.state,
        CpuLifecycleState::Starting,
        "AP startup entered outside Starting"
    );
    assert!(
        mm_api::boot::initialize_application_processor_cache_attributes(),
        "AP could not restore its BSP MTRR/PAT/cache baseline"
    );
    debug::record_milestone(
        debug::LogCategory::Boot,
        "smp-ap-rust-entry",
        u64::from(logical_index),
        u64::from(expected_apic_id),
    );

    hal_api::boot::init_gdt_for_cpu(usize::from(logical_index));
    hal_api::init_idt();
    #[cfg(rustos_boot_image)]
    hal_api::boot::init_kernel_ibt();
    hal_api::init_simd();
    assert!(
        hal_api::cpu::init_local_apic(),
        "AP could not initialize its local APIC"
    );
    compat_api::init_syscalls();
    hal_api::cpu::transition_lifecycle(logical_index, generation, CpuLifecycleState::OnlineParked);
    debug::record_milestone(
        debug::LogCategory::Boot,
        "smp-ap-private-ready",
        u64::from(logical_index),
        generation,
    );

    loop {
        let Some(snapshot) = hal_api::cpu::lifecycle_snapshot(logical_index) else {
            panic!(
                "AP scheduler admission lost its lifecycle slot (logical_cpu={logical_index}, generation={generation})"
            );
        };
        assert_eq!(
            snapshot.generation, generation,
            "AP scheduler admission observed a stale CPU generation"
        );
        match snapshot.state {
            CpuLifecycleState::OnlineParked => {
                // Parked admission is also the bounded window in which the boot
                // processor proves this CPU never observes time moving
                // backwards. Participation owns no lock and returns as soon as
                // the source closes the window.
                hal_api::arch::clock::tsc_sync_participate(u32::from(logical_index));
                spin_loop();
            }
            CpuLifecycleState::SchedulerReady => ps_api::boot::start_secondary_cpu(),
            unexpected => {
                panic!("AP scheduler admission observed invalid lifecycle state {unexpected:?}")
            }
        }
    }
}

pub(crate) fn kernel_initialization_complete() -> bool {
    matches!(
        io_services::bootstrap_phase(),
        io_services::BootstrapPhase::KernelVfsReady | io_services::BootstrapPhase::UserspaceReady
    )
}

pub(crate) fn userspace_start_allowed() -> bool {
    io_services::userspace_ready()
}

pub(crate) fn finalize_kernel_initialization() {
    flow_info(10, "kernel finalize begin");
    boot_log!(debug::LogLevel::Info, 130, 0, "kernel finalize begin");
    boot_log!(debug::LogLevel::Debug, 131, 0, "vfs init begin");
    flow_debug(11, "kernel finalize: vfs init begin");
    io_services::init_vfs();
    boot_log!(debug::LogLevel::Info, 132, 0, "vfs init done");
    flow_info(12, "kernel finalize: vfs init done");
    io_services::enter_kernel_vfs_runtime();
    flow_info(13, "kernel finalize: kernel vfs runtime active");
    flow_info(14, "kernel finalize: DVM-only driver topology active");

    if debug::background_debugcon_supported() {
        // Lowest useful fair share (load ~88 of 1024): port output can cause a VM
        // exit, so a full-weight drain took ~40% of a vCPU from the services it
        // reports on. It still gets all idle time.
        ps_api::Thread::new(tasks::nucleus_debugcon_task, 10).start();
    }

    // Fair class on purpose: a System-class housekeeping task starved thread
    // exit/join behind its own strict-band turns (p50 1.5M -> 127M ticks).
    // Slot shortage is handled by the spawner, which kicks this task and sleeps
    // so that it gets the CPU (see `reserve_spawn_after_reclaim`).
    let service_thread = ps_api::Thread::new(tasks::nucleus_housekeeping_task, 100);
    service_thread.start();
    flow_info(21, "kernel finalize: housekeeping task started");
    boot_log!(debug::LogLevel::Info, 135, 0, "housekeeping task started");

    // Blocking Ring3 service cleanup/reconciliation runs in its own kernel
    // task so a stalled service (e.g. vfsd/netd) can never block the pure
    // kernel housekeeping executor that materializes user threads and
    // completes retirement fences.
    let service_cleanup_thread = ps_api::Thread::new(tasks::nucleus_service_cleanup_task, 100);
    service_cleanup_thread.start();
    flow_info(212, "kernel finalize: service cleanup task started");
    boot_log!(
        debug::LogLevel::Info,
        138,
        0,
        "service cleanup task started"
    );

    // Deferred `netd` reference releases run on their own kernel task so a
    // slow or stalled `netd` can never stall VFS mutations, transfer drops, or
    // retired-task reconciliation.
    let netd_close_thread = ps_api::Thread::new(tasks::nucleus_netd_close_task, 100);
    netd_close_thread.start();
    flow_info(213, "kernel finalize: netd close task started");
    boot_log!(debug::LogLevel::Info, 139, 0, "netd close task started");

    let pager_refill_thread = ps_api::Thread::new(tasks::nucleus_pager_fault_refill_task, 50);
    pager_refill_thread.start();
    flow_info(211, "kernel finalize: pager fault refill task started");
    boot_log!(
        debug::LogLevel::Info,
        137,
        0,
        "pager fault refill task started"
    );

    let init_thread = ps_api::Thread::new(tasks::init_bootstrap_task, 90);
    init_thread.start();
    flow_info(22, "kernel finalize: init bootstrap task started");
    boot_log!(debug::LogLevel::Info, 136, 0, "init bootstrap task started");
}

pub(crate) fn bootstrap_init_process() {
    debug::record_milestone(debug::LogCategory::Boot, "init-bootstrap-enter", 0, 0);
    if !userspace_start_allowed() {
        debug::record_milestone(debug::LogCategory::Boot, "init-bootstrap-blocked", 0, 0);
        flow_debug(30, "init bootstrap blocked until userspace runtime ready");
        boot_log!(
            debug::LogLevel::Debug,
            140,
            0,
            "init bootstrap blocked phase={:?}",
            io_services::bootstrap_phase(),
        );
        return;
    }
    debug::record_milestone(debug::LogCategory::Boot, "init-bootstrap-allowed", 0, 0);
    flow_info(31, "root bootstrap begin");
    boot_log!(debug::LogLevel::Info, 141, 0, "root bootstrap begin");
    io_services::console_write(b"Bootstrapping root process...\r\n");
    boot_log!(
        debug::LogLevel::Debug,
        142,
        0,
        "init bootstrap console line written",
    );
    flow_debug(32, "init bootstrap loading rootd");
    debug::record_milestone(debug::LogCategory::Boot, "init-bootstrap-load-begin", 0, 0);
    boot_log!(
        debug::LogLevel::Info,
        143,
        0,
        "init bootstrap loading path={ROOTD_EXEC_PATH}",
    );
    let loaded = match console_host::load_executable_image_by_path(ROOTD_EXEC_PATH) {
        Ok(loaded) => loaded,
        Err(err) => fatal::fatal_init_bootstrap_load(err),
    };
    debug::record_milestone(
        debug::LogCategory::Boot,
        "init-bootstrap-load-done",
        loaded.bytes.len() as u64,
        0,
    );
    boot_log!(
        debug::LogLevel::Info,
        144,
        loaded.bytes.len() as u64,
        "init bootstrap image loaded path={} bytes={}",
        loaded.path,
        loaded.bytes.len(),
    );
    flow_debug(33, "init bootstrap image loaded");
    let program = ConsoleProgramSpec::new(
        &loaded.bytes,
        ROOTD_EXEC_PATH,
        ROOTD_BOOTSTRAP_WEIGHT_MICROS,
    )
    .with_logical_admin(true)
    .with_root_job_authority()
    .with_bootstrap_scheduling_context(
        ROOTD_BOOTSTRAP_DOMAIN,
        ROOTD_BOOTSTRAP_BUDGET_NS,
        ROOTD_BOOTSTRAP_PERIOD_NS,
        1,
    );
    // Arm runtime fault-injection rules only after kernel boot self-tests
    // (paging smoke, immutable private-mapping smoke, SMP bringup) finish so
    // `alloc.frame=rate:P` fuzzes live execution instead of panicking deterministic
    // boot assertions. Userspace probes (`rootd.memory.census`,
    // `kernel.stack.guard_fault`, `display.present`) still run after `rootd`.
    let fault_report = fault_injection::init_from_qemu_fw_cfg();
    boot_log!(
        debug::LogLevel::Info,
        119,
        fault_report.rule_count as u64,
        "fault injection status={:?} rules={} spec_len={}",
        fault_report.status,
        fault_report.rule_count,
        fault_report.spec_len,
    );
    match console_host::spawn_program_in_session(io_services::system_console_session_raw(), program)
    {
        Ok(_spawned) => {}
        Err(err) => fatal::fatal_init_bootstrap_spawn(err),
    }
    flow_info(34, "root bootstrap spawn complete");
    boot_log!(
        debug::LogLevel::Info,
        145,
        0,
        "root bootstrap spawn complete",
    );
    io_services::console_write(b"Root process ready.\r\n");
}

pub(crate) fn run_nucleus_loop() -> ! {
    flow_info(40, "kernel run loop entered");
    boot_log!(
        debug::LogLevel::Info,
        150,
        0,
        "nucleus loop enter init_complete={} phase={:?}",
        kernel_initialization_complete(),
        io_services::bootstrap_phase(),
    );
    ps_api::mark_root_idle();
    loop {
        ps_api::idle_wait_iteration();
    }
}

/// Pure non-blocking kernel housekeeping pass.
///
/// Must NEVER issue blocking IPC to a Ring3 service: user thread creation
/// (`spawn.rs`) and retirement fences (`current.rs`) wait on this executor to
/// run `ps_api::service_deferred_work()`. Any blocking service call here would
/// form a circular deadlock whenever that service spawns a thread or waits on
/// retirement.
pub(crate) fn housekeeping_once() -> usize {
    let mut work = 0;

    trace_service_phase("reap");
    work += ps_api::service_deferred_work();
    work += ps_api::alarm::service();
    if ps_api::take_capacity_release_pending() {
        compat_api::syscall::notify_application_capacity_release();
    }
    work += compat_api::pager::service_deferred_work();
    compat_api::syscall::service_gpu_pool();
    // Shared display mappings may own large contiguous frame sets. Reclaim a
    // bounded page quantum outside process/handle locks so close, exec, and
    // exit cannot turn into a multi-megabyte allocator critical section.
    work += ps_api::service_deferred_shared_region_reclaims(64);
    work += ps_api::drain_scheduler_runtime_profile();
    work += ps_api::drain_user_copy_profile();
    work += mm_api::phys::drain_frame_batch_profile(
        hal_api::arch::rtc::ticks(),
        hal_api::arch::rtc::ticks_per_second(),
    );
    work += compat_api::syscall::drain_ipc_call_profile();
    work += compat_api::syscall::drain_ipc_server_profile();
    work += compat_api::syscall::drain_syscall_profile();
    // lockdep owns no clock, so the window comes from here.
    work += nucleus_core::util::lockdep::drain_lock_profile(
        hal_api::arch::rtc::ticks(),
        hal_api::arch::rtc::ticks_per_second(),
    );
    #[cfg(debug_assertions)]
    {
        work += drain_debug_leak_oracle(
            hal_api::arch::rtc::ticks(),
            hal_api::arch::rtc::ticks_per_second(),
        );
    }

    trace_service_phase("heartbeat");
    // Emit the once-per-second wall-clock heartbeat outside IRQ context. The
    // RTC interrupt only marks the second as pending; the actual snapshot +
    // format + debugcon write happens here so a 700-byte log line full of
    // single-byte outb VMExits doesn't drop frames inside the IRQ handler.
    work += hal_api::arch::rtc::drain_pending_heartbeat();

    work
}

/// Full-debug (Tier 3 / fuzz) periodic leak-census and conservation oracle.
/// Disabled in `release` and normal `debug` profiles (`debug_assertions = false`).
#[cfg(debug_assertions)]
fn drain_debug_leak_oracle(now_ticks: u64, ticks_per_sec: u64) -> usize {
    use core::sync::atomic::AtomicU64;
    use mm_api::kmem_charge::{self, Class};

    static NEXT_ORACLE_TICK: AtomicU64 = AtomicU64::new(0);
    if ticks_per_sec == 0 {
        return 0;
    }
    let interval = ticks_per_sec.saturating_mul(30);
    let due = NEXT_ORACLE_TICK.load(Ordering::Relaxed);
    if due != 0 && now_ticks < due {
        return 0;
    }
    if NEXT_ORACLE_TICK
        .compare_exchange(
            due,
            now_ticks.saturating_add(interval),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_err()
    {
        return 0;
    }

    let phys_usable = mm_api::phys::usable_bytes();
    let phys_free = mm_api::phys::free_bytes();
    assert!(
        phys_free <= phys_usable,
        "debug-oracle: phys_free ({phys_free}) > phys_usable ({phys_usable})"
    );
    let (heap_live, heap_slots) = mm_api::heap::tracked_allocations();
    let (heap_total, heap_used) = mm_api::heap::usage_bytes().unwrap_or((0, 0));
    if heap_total != 0 {
        assert!(
            heap_used <= heap_total,
            "debug-oracle: heap_used ({heap_used}) > heap_total ({heap_total})"
        );
    }
    let tasks = ps_api::active_task_count();
    let procs = ps_api::live_process_count();
    let b = mm_api::heap::debug_size_buckets();
    let line = alloc::format!(
        "debug-oracle: heap_live={} heap_slots={} heap_used={} heap_total={} phys_free={} phys_usable={} tasks={} procs={} kmem_ht={} kmem_ep={} kmem_pt={} kmem_th={} kmem_vm={} kmem_msg={} kmem_db={} kmem_lo={} hsz={},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
        heap_live,
        heap_slots,
        heap_used,
        heap_total,
        phys_free,
        phys_usable,
        tasks,
        procs,
        kmem_charge::class_total_usage(Class::HandleTable),
        kmem_charge::class_total_usage(Class::IpcEndpoint),
        kmem_charge::class_total_usage(Class::PageTable),
        kmem_charge::class_total_usage(Class::Thread),
        kmem_charge::class_total_usage(Class::Vma),
        kmem_charge::class_total_usage(Class::IpcMessage),
        kmem_charge::class_total_usage(Class::DeviceBuffer),
        kmem_charge::class_total_usage(Class::LibraryObject),
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
    );
    debug::write_debugcon_only_line(line.as_bytes());
    1
}

/// Dedicated Ring3 service cleanup and deferred reconciliation pass.
///
/// Runs on its own kernel task (`nucleus_service_cleanup_task`) so bounded
/// blocking IPC to `vfsd`/`netd`/`procd` (handle close, pending VFS/netd
/// mutation replay, deferred transfer drops) never stalls pure kernel
/// housekeeping (`ps_api::service_deferred_work()`, thread materialization,
/// scheduler profiles, or heartbeats).
pub(crate) fn service_cleanup_once() -> usize {
    let mut work = 0;

    trace_service_phase("service-reap");
    // Drain bounded deferred releases (VFS mutations, transfer drops) before
    // retired-task reconciliation so a fresh kick or an exit storm never
    // leaves VFS release work behind up to `RETIRED_TASK_CLEANUP_BUDGET`
    // blocking transactions; worst-case gap between consecutive deferred
    // drains stays bounded at one batch.
    work += compat_api::syscall::service_deferred_transfer_releases();
    work += compat_api::syscall::service_deferred_render_contexts();
    // Retirement can include bounded service reconciliation. Bound the number
    // of complete lifecycle transactions per scheduler turn so a process-exit
    // storm cannot concatenate individually bounded waits into an unbounded UI
    // or input stall. Unacknowledged records remain owned by the scheduler.
    work += compat_api::syscall::service_retired_task_runtime_cleanup(
        compat_api::syscall::RETIRED_TASK_CLEANUP_BUDGET,
    );

    work
}

/// Dedicated deferred `netd` reference release pass.
///
/// Runs on its own kernel task (`nucleus_netd_close_task`) so a slow or
/// stalled `netd` never blocks VFS mutations, deferred IPC transfer drops, or
/// retired-task reconciliation in `service_cleanup_once()`.
pub(crate) fn netd_close_once() -> usize {
    let mut work = 0;

    trace_service_phase("netd-close");
    work += compat_api::syscall::service_deferred_netd_refs();

    work
}

/// Transfers the validated architecture handoff into scheduled kernel startup.
///
/// # Safety
///
/// `boot_info_ptr` must satisfy [`initialize_kernel`]'s boot handoff contract.
pub unsafe fn kernel_main_bootstrap(boot_info_ptr: *const BootInfo) -> ! {
    x86_64::instructions::interrupts::disable();
    debug::boot_trace::println_fmt(format_args!("kernel: higher half entry"));
    flow_info(3, "kernel bootstrap higher-half entry");
    // SAFETY: the architecture entry preserves the boot-protocol handoff
    // pointer until scheduled bootstrap has copied all required metadata.
    unsafe { initialize_kernel(boot_info_ptr) };
    ps_api::boot::start(scheduled_kernel_main)
}

fn scheduled_kernel_main(_id: u64) {
    flow_info(4, "multitask initialized");
    finalize_kernel_initialization();
    announce_ready("Multitask", b"Multitask initialized.\r\n");
    run_nucleus_loop()
}

fn trace_service_phase(_phase: &'static str) {
    if debug::enabled!(heartbeat, debug) {
        debug::debug!(heartbeat, "service loop phase: {}", _phase);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn local_apic_uses_one_permanent_uncached_direct_map_alias() {
        let production = include_str!("boot.rs")
            .split_once("#[cfg(test)]")
            .expect("boot tests must remain below production")
            .0;
        assert!(
            production.contains(
                "mm_api::paging::map_permanent_boot_mmio_uncached(local_apic_phys, 4096)"
            )
        );
        assert!(!production.contains("mm_api::paging::map_mmio_range(local_apic_phys, 4096)"));
    }

    #[test]
    fn ap_cache_attributes_are_verified_before_private_ready_publication() {
        let source = include_str!("boot.rs");
        let ap_entry = source
            .split_once("extern \"C\" fn rustos_ap_entry(")
            .expect("AP entry must remain source-visible")
            .1;
        let cache_init = ap_entry
            .find("mm_api::boot::initialize_application_processor_cache_attributes()")
            .expect("AP entry must restore its local MTRR/PAT/cache baseline");
        let online_parked = ap_entry
            .find("CpuLifecycleState::OnlineParked")
            .expect("AP entry must publish OnlineParked");
        let private_ready = ap_entry
            .find("\"smp-ap-private-ready\"")
            .expect("AP entry must publish private readiness");
        assert!(cache_init < online_parked);
        assert!(cache_init < private_ready);
    }

    #[test]
    fn rootd_bootstrap_is_published_with_a_bounded_scheduling_context() {
        let source = include_str!("boot.rs")
            .split_once("#[cfg(test)]")
            .expect("boot tests must remain below production")
            .0;
        let spawn = source
            .split_once("let program = ConsoleProgramSpec::new(")
            .expect("rootd bootstrap program")
            .1;
        let root_job = spawn.find(".with_root_job_authority()")
            .expect("initial rootd must receive explicit root job authority");
        assert_eq!(source.matches(".with_root_job_authority()").count(), 1);
        let admission = spawn
            .find(".with_bootstrap_scheduling_context(")
            .expect("rootd bootstrap scheduling context");
        let publication = spawn
            .find("console_host::spawn_program_in_session")
            .expect("rootd bootstrap publication");
        assert!(admission < publication);
        assert!(root_job < publication);
        assert!(source.contains("const ROOTD_BOOTSTRAP_BUDGET_NS: u64 = 4_000_000"));
        assert!(source.contains("const ROOTD_BOOTSTRAP_PERIOD_NS: u64 = 10_000_000"));
    }

    #[test]
    fn housekeeping_once_never_blocks_on_ring3_service_cleanup() {
        let production = include_str!("boot.rs")
            .split_once("#[cfg(test)]")
            .expect("boot tests must remain below production")
            .0;
        let housekeeping_body = production
            .split_once("pub(crate) fn housekeeping_once() -> usize {")
            .expect("housekeeping_once must exist")
            .1
            .split_once("pub(crate) fn service_cleanup_once() -> usize {")
            .expect("service_cleanup_once must be separated from housekeeping_once")
            .0;
        assert!(
            housekeeping_body.contains("ps_api::service_deferred_work()"),
            "housekeeping_once must drive pure kernel deferred work"
        );
        assert!(
            !housekeeping_body.contains("service_retired_task_runtime_cleanup"),
            "housekeeping_once must not block on Ring3 retired-task service cleanup"
        );
        assert!(
            !housekeeping_body.contains("service_deferred_transfer_releases"),
            "housekeeping_once must not block on Ring3 deferred VFS/netd IPC replay"
        );
        assert!(
            !housekeeping_body.contains("service_deferred_netd_refs"),
            "housekeeping_once must not block on deferred netd ref releases"
        );
        let cleanup_body = production
            .split_once("pub(crate) fn service_cleanup_once() -> usize {")
            .expect("service_cleanup_once must exist")
            .1
            .split_once("pub(crate) fn netd_close_once() -> usize {")
            .expect("netd_close_once must be separated from service_cleanup_once")
            .0;
        assert!(cleanup_body.contains("service_retired_task_runtime_cleanup"));
        assert!(cleanup_body.contains("service_deferred_transfer_releases"));
        assert!(!cleanup_body.contains("service_deferred_netd_refs"));
        let netd_close_body = production
            .split_once("pub(crate) fn netd_close_once() -> usize {")
            .expect("netd_close_once must exist")
            .1
            .split_once("pub unsafe fn kernel_main_bootstrap(")
            .expect("kernel_main_bootstrap follows netd_close_once")
            .0;
        assert!(netd_close_body.contains("service_deferred_netd_refs"));
        assert!(production.contains("tasks::nucleus_service_cleanup_task"));
        assert!(production.contains("tasks::nucleus_netd_close_task"));
    }
}
