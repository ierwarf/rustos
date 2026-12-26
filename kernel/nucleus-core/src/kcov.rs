//! Kernel code-coverage (KCOV) lock-free trace runtime.
//!
//! - **Owner:** `nucleus-core` owns the per-CPU active trace slot table and the
//!   `__sanitizer_cov_trace_pc` entry stub; `kernel-ps` owns `KcovHandle` and
//!   the backing `MemfdHandle` frames.
//! - **Boundary:** `KcovBufferView` holds immutable higher-half direct-map page
//!   pointers for a sealed `MemfdHandle`. Userspace may read all pages and
//!   write page 0's count word; the kernel never dereferences user pointers.
//! - **Lifecycle:** `enable_on_cpu` publishes a view pointer; `deactivate_view`
//!   clears every CPU referencing it and waits for `in_trace == 0` before the
//!   backing memory can be freed.
//! - **Concurrency:** `__sanitizer_cov_trace_pc` runs in `global_asm!` so LLVM
//!   never instruments it, skips IRQ contexts (`irq_depth != 0`), and uses a
//!   per-CPU `xchg` guard (`in_trace`) against re-entrancy and concurrent drop.
//! - **Failure:** full buffers drop new PCs silently; early boot before
//!   `IA32_TSC_AUX` admission returns immediately.
//! - **Forbidden:** no locks, no heap allocations, no Rust calls, and no
//!   user-pointer dereferences inside `__sanitizer_cov_trace_pc`.

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::util::lockdep::MAX_TRACKED_CPUS;

/// Immutable descriptor of one initialized KCOV trace buffer.
///
/// Layout is shared with `__sanitizer_cov_trace_pc` in `global_asm!`:
/// - offset `0`: `pages_ptr` (`*const u64`, array of higher-half 4 KiB page VAs)
/// - offset `8`: `max_entries` (total `u64` entries including slot `0` count)
#[repr(C)]
pub struct KcovBufferView {
    pub pages_ptr: *const u64,
    pub max_entries: u64,
}

// SAFETY: `pages_ptr` and `max_entries` are immutable after construction, and
// backing physical frames remain sealed and pinned until `deactivate_view`
// finishes across all CPUs.
unsafe impl Send for KcovBufferView {}
unsafe impl Sync for KcovBufferView {}

/// Per-CPU KCOV state read by `__sanitizer_cov_trace_pc`.
///
/// Layout is shared with `global_asm!` (`size == 64`):
/// - offset `0`: `buf` (`*mut KcovBufferView`)
/// - offset `8`: `in_trace` (`u32`)
/// - offset `12`: `irq_depth` (`u32`)
#[repr(C, align(64))]
pub struct KcovCpuSlot {
    pub buf: AtomicPtr<KcovBufferView>,
    pub in_trace: AtomicU32,
    pub irq_depth: AtomicU32,
}

impl KcovCpuSlot {
    const fn new() -> Self {
        Self {
            buf: AtomicPtr::new(ptr::null_mut()),
            in_trace: AtomicU32::new(0),
            irq_depth: AtomicU32::new(0),
        }
    }
}

const _: () = assert!(core::mem::size_of::<KcovCpuSlot>() == 64);
const _: () = assert!(core::mem::offset_of!(KcovCpuSlot, buf) == 0);
const _: () = assert!(core::mem::offset_of!(KcovCpuSlot, in_trace) == 8);
const _: () = assert!(core::mem::offset_of!(KcovCpuSlot, irq_depth) == 12);
const _: () = assert!(core::mem::offset_of!(KcovBufferView, pages_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(KcovBufferView, max_entries) == 8);

#[unsafe(no_mangle)]
pub static KCOV_GLOBAL_ENABLED: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static KCOV_CPU_TOKEN_READY: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static KCOV_TEXT_SLIDE: AtomicU64 = AtomicU64::new(0);
#[unsafe(no_mangle)]
pub static KCOV_CPU_SLOTS: [KcovCpuSlot; MAX_TRACKED_CPUS] =
    [const { KcovCpuSlot::new() }; MAX_TRACKED_CPUS];

#[cfg(all(rustos_kcov, rustos_boot_image, not(test)))]
core::arch::global_asm!(
    ".text",
    ".globl __sanitizer_cov_trace_pc",
    ".type __sanitizer_cov_trace_pc, @function",
    ".align 16",
    "__sanitizer_cov_trace_pc:",
    "    endbr64",
    "    mov eax, dword ptr [rip + {global_en}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov eax, dword ptr [rip + {token_ready}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov rdi, qword ptr [rsp]",
    "    pushfq",
    "    cli",
    "    rdtscp",
    "    sub ecx, 1",
    "    cmp ecx, {max_cpus}",
    "    jae 7f",
    "    lea r8, [rip + {slots}]",
    "    mov eax, ecx",
    "    shl rax, 6",
    "    add r8, rax",
    "    cmp dword ptr [r8 + 12], 0",
    "    jne 7f",
    "    mov eax, 1",
    "    xchg eax, dword ptr [r8 + 8]",
    "    test eax, eax",
    "    jnz 7f",
    "    mov r9, qword ptr [r8]",
    "    test r9, r9",
    "    jz 8f",
    "    mov r10, qword ptr [r9]",
    "    mov r11, qword ptr [r9 + 8]",
    "    mov rax, qword ptr [r10]",
    "    mov rcx, qword ptr [rax]",
    "    add rcx, 1",
    "    jc 8f",
    "    cmp rcx, r11",
    "    jae 8f",
    "    mov rsi, rcx",
    "    mov rdx, rcx",
    "    shr rdx, 9",
    "    mov rdx, qword ptr [r10 + rdx * 8]",
    "    and rcx, 511",
    "    sub rdi, qword ptr [rip + {slide}]",
    "    mov qword ptr [rdx + rcx * 8], rdi",
    "    mov qword ptr [rax], rsi",
    "8:",
    "    mov dword ptr [r8 + 8], 0",
    "7:",
    "    popfq",
    "9:",
    "    ret",
    ".size __sanitizer_cov_trace_pc, . - __sanitizer_cov_trace_pc",
    global_en = sym KCOV_GLOBAL_ENABLED,
    token_ready = sym KCOV_CPU_TOKEN_READY,
    max_cpus = const MAX_TRACKED_CPUS,
    slots = sym KCOV_CPU_SLOTS,
    slide = sym KCOV_TEXT_SLIDE,
);

#[inline]
pub fn is_globally_enabled() -> bool {
    // ORDERING: Relaxed fast-path check; context switch and enable synchronize via Release/Acquire.
    KCOV_GLOBAL_ENABLED.load(Ordering::Relaxed) != 0
}

#[inline]
pub fn mark_cpu_token_ready() {
    // ORDERING: Release ensures IA32_TSC_AUX is published before `__sanitizer_cov_trace_pc` uses `rdtscp`.
    KCOV_CPU_TOKEN_READY.store(1, Ordering::Release);
}

#[inline]
pub fn set_text_slide(load_bias: u64) {
    // ORDERING: Release publishes the boot-time KASLR slide once.
    KCOV_TEXT_SLIDE.store(load_bias, Ordering::Release);
}

#[inline]
pub fn irq_enter(cpu: usize) {
    if let Some(slot) = KCOV_CPU_SLOTS.get(cpu) {
        // ORDERING: CPU-local nesting counter; observed on same CPU by `global_asm!`.
        slot.irq_depth.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn irq_exit(cpu: usize) {
    if let Some(slot) = KCOV_CPU_SLOTS.get(cpu) {
        // ORDERING: CPU-local nesting counter; matches `irq_enter`.
        slot.irq_depth.fetch_sub(1, Ordering::Relaxed);
    }
}

#[inline]
pub fn set_cpu_view(cpu: usize, view: *mut KcovBufferView) {
    if let Some(slot) = KCOV_CPU_SLOTS.get(cpu) {
        // ORDERING: Release publishes the view pointer before `__sanitizer_cov_trace_pc` reads it.
        slot.buf.store(view, Ordering::Release);
    }
}

#[inline]
pub fn note_enabled() {
    // ORDERING: Release publishes non-zero count after task/CPU slot pointer is stored.
    KCOV_GLOBAL_ENABLED.fetch_add(1, Ordering::Release);
}

#[inline]
pub fn note_disabled() {
    // ORDERING: Release updates count after view deactivation completes.
    KCOV_GLOBAL_ENABLED.fetch_sub(1, Ordering::Release);
}

/// Removes `view` from every CPU slot and waits until no CPU is currently
/// executing inside `__sanitizer_cov_trace_pc` for that slot.
///
/// Must be called before freeing `view` or its backing physical frames.
pub fn deactivate_view(view: *mut KcovBufferView) {
    if view.is_null() {
        return;
    }
    for slot in &KCOV_CPU_SLOTS {
        // ORDERING: AcqRel guarantees prior clear is visible before observing `in_trace`.
        let _ = slot
            .buf
            .compare_exchange(view, ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire);
        // ORDERING: Acquire pairs with `__sanitizer_cov_trace_pc`'s release store of `in_trace = 0`.
        while slot.in_trace.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }
}
