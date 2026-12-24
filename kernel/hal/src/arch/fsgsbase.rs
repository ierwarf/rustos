//! Per-CPU `CR4.FSGSBASE` admission and fast `FS.base` updates.
//!
//! - **Owner:** `kernel-hal` owns `CR4.FSGSBASE` enablement and the `wrfsbase`
//!   hardware primitive; `kernel-ps` owns which task TLS base is installed.
//! - **Boundary:** enabled once per CPU inside `tlb_shootdown::admit_current_cpu_online`
//!   only when `CPUID.(EAX=7, ECX=0):EBX[0]` reports `FSGSBASE`.
//! - **Concurrency:** each CPU writes only its own `ENABLED[cpu]` slot under
//!   disabled interrupts before returning to dispatch.
//! - **Failure:** CPUs without `FSGSBASE` fall back to `IA32_FS_BASE` WRMSR.
//! - **Forbidden:** calling `write_fs_base` with an unvalidated non-canonical
//!   address or reading another CPU's `ENABLED` slot for fast-path selection.

#[cfg(rustos_boot_image)]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(rustos_boot_image)]
use super::acpi::MAX_SUPPORTED_CPUS;

#[cfg(rustos_boot_image)]
const CR4_FSGSBASE_BIT: u64 = 1 << 16;

#[cfg(rustos_boot_image)]
static ENABLED: [AtomicBool; MAX_SUPPORTED_CPUS] =
    [const { AtomicBool::new(false) }; MAX_SUPPORTED_CPUS];

#[cfg(rustos_boot_image)]
fn supported() -> bool {
    // SAFETY: CPUID is unprivileged and side-effect free.
    #[allow(unused_unsafe)]
    let leaf7 = unsafe { core::arch::x86_64::__cpuid_count(7, 0) };
    leaf7.ebx & (1 << 0) != 0
}

/// Enable `CR4.FSGSBASE` on `logical_index` if hardware supports it.
/// Caller must run on `logical_index` with interrupts disabled.
#[cfg(rustos_boot_image)]
pub(super) fn enable_for_cpu(logical_index: usize) {
    if !supported() {
        return;
    }
    let cr4: u64;
    // SAFETY: reading/writing CR4 at CPL0 with interrupts disabled.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if cr4 & CR4_FSGSBASE_BIT == 0 {
            core::arch::asm!(
                "mov cr4, {value}",
                value = in(reg) cr4 | CR4_FSGSBASE_BIT,
                options(nostack, preserves_flags),
            );
        }
    }
    // ORDERING: Release pairs with Relaxed/Acquire reads on the same CPU.
    ENABLED[logical_index].store(true, Ordering::Release);
}

/// Write `IA32_FS_BASE` on `cpu` using `wrfsbase` when admitted, else WRMSR.
/// Caller must execute on `cpu` with interrupts disabled and a canonical `base`.
#[inline]
pub fn write_fs_base(cpu: usize, base: u64) {
    #[cfg(rustos_boot_image)]
    {
        if cpu < MAX_SUPPORTED_CPUS && ENABLED[cpu].load(Ordering::Relaxed) {
            // SAFETY: `CR4.FSGSBASE` is set on `cpu` and caller supplies a
            // canonical task TLS base under masked execution on `cpu`.
            unsafe {
                core::arch::asm!(
                    "wrfsbase {}",
                    in(reg) base,
                    options(nostack, preserves_flags),
                );
            }
            return;
        }
        x86_64::registers::model_specific::FsBase::write(x86_64::VirtAddr::new(base));
    }
    #[cfg(not(rustos_boot_image))]
    {
        let _ = (cpu, base);
    }
}
