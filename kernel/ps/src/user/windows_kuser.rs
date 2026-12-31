//! The live `KUSER_SHARED_DATA` page every Windows process maps read-only.
//!
//! - **Owner:** this module owns one kernel frame, allocated on first use and
//!   never freed. It is the only writer. Processes map the frame through the
//!   process-commit path (`proc_broker_ops`) at the address their loader
//!   publishes in `PEB.SharedData`; teardown of a mapping never frees it.
//! - **Content:** the static identity fields (version, system root, processor
//!   features) are written once at creation. The clock fields (`InterruptTime`,
//!   `SystemTime`, `TickCount`) are refreshed from [`tick`], called from the BSP
//!   clock event, and from every [`ensure`] so a fresh process never reads a
//!   stale value.
//! - **Concurrency:** a `KSYSTEM_TIME` is published with the Windows protocol
//!   (`High2Time`, `LowPart`, `High1Time`); readers retry until `High1Time ==
//!   High2Time`. Writers serialise on `WRITING`; a loser skips its refresh,
//!   because the winner stores a value at least as new. [`tick`] runs in IRQ
//!   context: it takes no lock and allocates nothing.
//! - **Limit:** the page is not at the fixed Windows address `0x7ffe0000`
//!   (outside the single user PML4 slot); only code that follows
//!   `PEB.SharedData` sees it.
use core::sync::atomic::{compiler_fence, Ordering};

mod publication;
use publication::PagePublication;

static PAGE: PagePublication = PagePublication::new();

pub const PAGE_BYTES: usize = 4096;

mod layout {
    //! `offsetof(KUSER_SHARED_DATA, ...)`, checked against Wine's `ddk/wdm.h`.
    pub const TICK_COUNT_LOW_DEPRECATED: usize = 0x000;
    pub const TICK_COUNT_MULTIPLIER: usize = 0x004;
    pub const INTERRUPT_TIME: usize = 0x008;
    pub const SYSTEM_TIME: usize = 0x014;
    pub const NT_SYSTEM_ROOT: usize = 0x030;
    pub const LARGE_PAGE_MINIMUM: usize = 0x244;
    pub const NT_BUILD_NUMBER: usize = 0x260;
    pub const NT_PRODUCT_TYPE: usize = 0x264;
    pub const PRODUCT_TYPE_IS_VALID: usize = 0x268;
    pub const NATIVE_PROCESSOR_ARCHITECTURE: usize = 0x26a;
    pub const NT_MAJOR_VERSION: usize = 0x26c;
    pub const NT_MINOR_VERSION: usize = 0x270;
    pub const PROCESSOR_FEATURES: usize = 0x274;
    pub const ACTIVE_CONSOLE_ID: usize = 0x2d8;
    pub const TICK_COUNT: usize = 0x320;
    pub const ACTIVE_PROCESSOR_COUNT: usize = 0x3c0;
    // RustOS extension in the unused tail of the page (Windows defines nothing
    // past ~0x720): the invariant-TSC origin and scale for a syscall-free QPC.
    pub const RUSTOS_QPC_VALID: usize = 0xf00;
    pub const RUSTOS_QPC_MULT: usize = 0xf08;
    pub const RUSTOS_QPC_TSC_BASE: usize = 0xf10;
}

/// `TickCountMultiplier` for a tick count in milliseconds (`ms = ticks * m >> 24`).
const TICK_COUNT_MULTIPLIER: u32 = 0x0100_0000;
const NT_BUILD_NUMBER: u32 = 19045;
const SYSTEM_ROOT: &str = "C:\\windows";
const PAGE_BYTES_U64: u64 = PAGE_BYTES as u64;
/// `PF_*` indices reported as supported (SSE2/3, NX, CMPXCHG128, XSAVE, ...).
const PROCESSOR_FEATURES: [usize; 11] = [2, 3, 6, 8, 9, 10, 12, 13, 14, 17, 23];

fn page_ptr(frame: u64) -> *mut u8 {
    crate::memory::kernel_vm::higher_half_addr(frame) as *mut u8
}

/// Stores a `KSYSTEM_TIME` with the Windows publication order.
///
/// # Safety
/// `at` is a 12-byte, 4-aligned field inside the live page and the caller holds
/// `WRITING`.
unsafe fn store_ksystem_time(page: *mut u8, at: usize, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as i32;
    // SAFETY: the caller guarantees `at` is a 12-byte, 4-aligned field inside
    // the live page and that it holds `WRITING`.
    unsafe {
        let field = page.add(at);
        field.add(8).cast::<i32>().write_volatile(high);
        compiler_fence(Ordering::SeqCst);
        field.cast::<u32>().write_volatile(low);
        compiler_fence(Ordering::SeqCst);
        field.add(4).cast::<i32>().write_volatile(high);
    }
}

/// Publishes the QPC parameters once the invariant TSC is the clocksource.
/// They never change afterwards, so a reader that sees `VALID` reads a stable
/// pair; the release fence orders the pair before the flag.
fn publish_qpc_locked(page: *mut u8) {
    // SAFETY: in-bounds, aligned offsets of the live frame; `WRITING` is held.
    unsafe {
        let valid = page.add(layout::RUSTOS_QPC_VALID).cast::<u32>();
        if valid.read_volatile() != 0 {
            return;
        }
        let Some(params) = crate::arch::clock::qpc_params() else {
            return;
        };
        page.add(layout::RUSTOS_QPC_MULT).cast::<u64>().write_volatile(params.mult);
        page.add(layout::RUSTOS_QPC_TSC_BASE).cast::<u64>().write_volatile(params.tsc_base);
        compiler_fence(Ordering::SeqCst);
        valid.write_volatile(1);
    }
}

fn refresh_locked(frame: u64, wall_bias: u64) {
    let page = page_ptr(frame);
    publish_qpc_locked(page);
    let now_ns = crate::arch::clock::monotonic_nanos_coarse();
    let interrupt_100ns = now_ns / 100;
    let system_100ns = wall_bias.wrapping_add(interrupt_100ns);
    let tick_ms = now_ns / 1_000_000;
    // SAFETY: `page` is the live frame and `WRITING` is held by the caller.
    unsafe {
        store_ksystem_time(page, layout::INTERRUPT_TIME, interrupt_100ns);
        store_ksystem_time(page, layout::SYSTEM_TIME, system_100ns);
        store_ksystem_time(page, layout::TICK_COUNT, tick_ms);
        page.add(layout::TICK_COUNT_LOW_DEPRECATED).cast::<u32>().write_volatile(tick_ms as u32);
    }
}

fn refresh() {
    // IRQs stay off while the update is held: a holder preempted by the
    // scheduler would make every BSP tick skip and freeze the shared clock.
    x86_64::instructions::interrupts::without_interrupts(|| PAGE.try_refresh(refresh_locked));
}

fn write_static_fields(page: *mut u8) {
    let put32 = |at: usize, value: u32| {
        // SAFETY: in-bounds, aligned offset of the frame being initialised.
        unsafe { page.add(at).cast::<u32>().write_volatile(value) }
    };
    put32(layout::TICK_COUNT_MULTIPLIER, TICK_COUNT_MULTIPLIER);
    for (index, unit) in SYSTEM_ROOT.encode_utf16().enumerate() {
        // SAFETY: the system root is far shorter than the 260-unit field.
        unsafe {
            page.add(layout::NT_SYSTEM_ROOT + index * 2).cast::<u16>().write_volatile(unit)
        }
    }
    put32(layout::LARGE_PAGE_MINIMUM, 0x0020_0000);
    put32(layout::NT_BUILD_NUMBER, NT_BUILD_NUMBER);
    put32(layout::NT_PRODUCT_TYPE, 1); // NtProductWinNt
    // SAFETY: byte and u16 fields inside the frame.
    unsafe {
        page.add(layout::PRODUCT_TYPE_IS_VALID).write_volatile(1);
        page.add(layout::NATIVE_PROCESSOR_ARCHITECTURE).cast::<u16>().write_volatile(9); // AMD64
        for feature in PROCESSOR_FEATURES {
            page.add(layout::PROCESSOR_FEATURES + feature).write_volatile(1);
        }
    }
    put32(layout::NT_MAJOR_VERSION, 10);
    put32(layout::NT_MINOR_VERSION, 0);
    put32(layout::ACTIVE_CONSOLE_ID, 1);
    put32(layout::ACTIVE_PROCESSOR_COUNT, 1);
}

/// The physical frame of the page, creating and filling it on first use.
///
/// `wall_100ns_now` is the current `FILETIME`; it fixes the offset between
/// monotonic and wall time the first time the page is created. `None` means the
/// kernel is out of frames.
pub fn ensure(wall_100ns_now: u64) -> Option<u64> {
    let frame = if let Some(frame) = PAGE.frame() {
        frame
    } else if let Some(fresh) = crate::memory::frame_capability::allocate_zeroed_frame() {
        let fresh = fresh.as_u64();
        write_static_fields(page_ptr(fresh));
        let bias = wall_100ns_now.wrapping_sub(crate::arch::clock::monotonic_nanos_coarse() / 100);
        // No allocation or lock while INSTALLING is visible. The winner's
        // two stores cannot be delayed by a local interrupt or preemption.
        if x86_64::instructions::interrupts::without_interrupts(|| PAGE.publish(fresh, bias)) {
            fresh
        } else {
            crate::memory::phys::free_frame(x86_64::PhysAddr::new(fresh));
            loop {
                if let Some(winner) = PAGE.frame() {
                    break winner;
                }
                core::hint::spin_loop();
            }
        }
    } else {
        PAGE.frame()?
    };
    debug_assert_eq!(frame % PAGE_BYTES_U64, 0);
    refresh();
    Some(frame)
}

/// Refreshes the clock fields if the page exists. Safe in IRQ context.
pub fn tick() {
    refresh();
}

/// Whether any Windows process has materialized `KUSER_SHARED_DATA`.
/// Used by BSP tickless idle to keep standard 15.6 ms `TickCount` cadence
/// only when a Windows consumer actually exists.
#[cfg(not(test))]
pub(crate) fn is_active() -> bool {
    PAGE.frame().is_some()
}

/// Identity token of the page for `ImmutableBacking`: the mapping holds nothing
/// to release because the frame lives for the life of the kernel.
pub struct PageHold;
