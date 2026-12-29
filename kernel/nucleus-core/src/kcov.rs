//! Kernel code-coverage (KCOV) lock-free trace runtime.
//!
//! - **Owner:** `nucleus-core` owns the per-CPU active trace slot table and the
//!   `__sanitizer_cov_trace_{pc,cmp*,const_cmp*,switch}` entry stubs;
//!   `kernel-ps` owns `KcovHandle` and the backing `MemfdHandle` frames.
//! - **Boundary:** `KcovBufferView` holds immutable higher-half direct-map page
//!   pointers for a sealed `MemfdHandle` plus the active mode (`TRACE_PC` or
//!   `TRACE_CMP`). Userspace may read all pages and write page 0's count word;
//!   the kernel never dereferences user pointers.
//! - **Lifecycle:** `enable_on_cpu` publishes a view pointer; `deactivate_view`
//!   clears every CPU referencing it and waits for `in_trace == 0` before the
//!   backing memory can be freed.
//! - **Concurrency:** All sanitizer callbacks run in `global_asm!` so LLVM
//!   never instruments them, skip IRQ contexts (`irq_depth != 0`), guard
//!   re-entrancy with `pushfq; cli` + per-CPU `xchg` (`in_trace`), and honor
//!   `mode` so PC traces never corrupt a CMP buffer or vice versa.
//! - **Failure:** full buffers drop new entries silently; early boot before
//!   `IA32_TSC_AUX` admission returns immediately.
//! - **Forbidden:** no locks, no heap allocations, no Rust calls, and no
//!   user-pointer dereferences inside `__sanitizer_cov_trace_*`.

use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::util::lockdep::MAX_TRACKED_CPUS;

pub const KCOV_MODE_TRACE_PC: u64 = 0;
pub const KCOV_MODE_TRACE_CMP: u64 = 1;

/// Immutable page descriptor plus active mode of one initialized KCOV buffer.
///
/// Layout is shared with `__sanitizer_cov_trace_*` in `global_asm!`:
/// - offset `0`: `pages_ptr` (`*const u64`, array of higher-half 4 KiB page VAs)
/// - offset `8`: `max_entries` (total `u64` entries including slot `0` count)
/// - offset `16`: `mode` (`0 = KCOV_MODE_TRACE_PC`, `1 = KCOV_MODE_TRACE_CMP`)
#[repr(C)]
pub struct KcovBufferView {
    pub pages_ptr: *const u64,
    pub max_entries: u64,
    pub mode: AtomicU64,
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
const _: () = assert!(core::mem::offset_of!(KcovBufferView, mode) == 16);

#[unsafe(no_mangle)]
pub static KCOV_GLOBAL_ENABLED: AtomicU32 = AtomicU32::new(0);
#[unsafe(no_mangle)]
pub static KCOV_ACTIVE_CMP_COUNT: AtomicU32 = AtomicU32::new(0);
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
    "    cmp qword ptr [r9 + 16], 0",
    "    jne 8f",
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
    // Comparison callbacks (`KCOV_TRACE_CMP = 1`).
    // ABI: type = (size_bits) | (is_const ? 1 : 0), where size_bits is
    // 0 (1B), 2 (2B), 4 (4B), 6 (8B). Buffer layout:
    //   u64[0] = ncomps, then ncomps records of [type, arg1, arg2, pc].
    // All callbacks clobber only caller-saved rax,rcx,rdx,rsi,rdi,r8-r11.
    ".globl __sanitizer_cov_trace_cmp1",
    ".type __sanitizer_cov_trace_cmp1, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp1:",
    "    endbr64",
    "    movzx rdi, dil",
    "    movzx rsi, sil",
    "    mov r11d, 0",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp1, . - __sanitizer_cov_trace_cmp1",
    ".globl __sanitizer_cov_trace_cmp2",
    ".type __sanitizer_cov_trace_cmp2, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp2:",
    "    endbr64",
    "    movzx rdi, di",
    "    movzx rsi, si",
    "    mov r11d, 2",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp2, . - __sanitizer_cov_trace_cmp2",
    ".globl __sanitizer_cov_trace_cmp4",
    ".type __sanitizer_cov_trace_cmp4, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp4:",
    "    endbr64",
    "    mov edi, edi",
    "    mov esi, esi",
    "    mov r11d, 4",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp4, . - __sanitizer_cov_trace_cmp4",
    ".globl __sanitizer_cov_trace_cmp8",
    ".type __sanitizer_cov_trace_cmp8, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp8:",
    "    endbr64",
    "    mov r11d, 6",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp8, . - __sanitizer_cov_trace_cmp8",
    ".globl __sanitizer_cov_trace_const_cmp1",
    ".type __sanitizer_cov_trace_const_cmp1, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp1:",
    "    endbr64",
    "    movzx rdi, dil",
    "    movzx rsi, sil",
    "    mov r11d, 1",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp1, . - __sanitizer_cov_trace_const_cmp1",
    ".globl __sanitizer_cov_trace_const_cmp2",
    ".type __sanitizer_cov_trace_const_cmp2, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp2:",
    "    endbr64",
    "    movzx rdi, di",
    "    movzx rsi, si",
    "    mov r11d, 3",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp2, . - __sanitizer_cov_trace_const_cmp2",
    ".globl __sanitizer_cov_trace_const_cmp4",
    ".type __sanitizer_cov_trace_const_cmp4, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp4:",
    "    endbr64",
    "    mov edi, edi",
    "    mov esi, esi",
    "    mov r11d, 5",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp4, . - __sanitizer_cov_trace_const_cmp4",
    ".globl __sanitizer_cov_trace_const_cmp8",
    ".type __sanitizer_cov_trace_const_cmp8, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp8:",
    "    endbr64",
    "    mov r11d, 7",
    "    jmp .Lkcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp8, . - __sanitizer_cov_trace_const_cmp8",
    ".align 16",
    ".Lkcov_cmp_common:",
    "    mov eax, dword ptr [rip + {global_en}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov eax, dword ptr [rip + {token_ready}]",
    "    test eax, eax",
    "    jz 9f",
    "    cmp rdi, rsi",
    "    je 9f",
    "    test rdi, rdi",
    "    jnz 1f",
    "    test rsi, rsi",
    "    jz 9f",
    "    test r11d, 1",
    "    jnz 9f",
    "1:",
    "    mov r10, qword ptr [rsp]",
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
    "    push r8",
    "    mov r9, qword ptr [r8]",
    "    test r9, r9",
    "    jz 8f",
    "    cmp qword ptr [r9 + 16], 1",
    "    jne 8f",
    "    mov r8, qword ptr [r9]",
    "    mov rcx, qword ptr [r9 + 8]",
    "    cmp rcx, 5",
    "    jb 8f",
    "    sub rcx, 1",
    "    shr rcx, 2",
    "    mov rax, qword ptr [r8]",
    "    mov rdx, qword ptr [rax]",
    "    cmp rdx, rcx",
    "    jae 8f",
    "    lea r9, [rdx + 1]",
    "    lea rcx, [rdx * 4 + 1]",
    "    sub r10, qword ptr [rip + {slide}]",
    // Write word 0: type (r11)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], r11",
    "    add rcx, 1",
    // Write word 1: arg1 (rdi)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], rdi",
    "    add rcx, 1",
    // Write word 2: arg2 (rsi)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], rsi",
    "    add rcx, 1",
    // Write word 3: pc (r10)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], r10",
    // Publish incremented ncomps only after all 4 words are stored.
    "    mov rax, qword ptr [r8]",
    "    mov qword ptr [rax], r9",
    "8:",
    "    pop r8",
    "    mov dword ptr [r8 + 8], 0",
    "7:",
    "    popfq",
    "9:",
    "    ret",
    ".globl __sanitizer_cov_trace_switch",
    ".type __sanitizer_cov_trace_switch, @function",
    ".align 16",
    "__sanitizer_cov_trace_switch:",
    "    endbr64",
    "    mov eax, dword ptr [rip + {global_en}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov eax, dword ptr [rip + {token_ready}]",
    "    test eax, eax",
    "    jz 9f",
    "    test rsi, rsi",
    "    jz 9f",
    "    mov r9, qword ptr [rsi]",
    "    test r9, r9",
    "    jz 9f",
    "    mov r10, qword ptr [rsi + 8]",
    "    cmp r10, 8",
    "    jne 2f",
    "    mov r11d, 1",
    "    movzx rdi, dil",
    "    jmp 5f",
    "2:",
    "    cmp r10, 16",
    "    jne 3f",
    "    mov r11d, 3",
    "    movzx rdi, di",
    "    jmp 5f",
    "3:",
    "    cmp r10, 32",
    "    jne 4f",
    "    mov r11d, 5",
    "    mov edi, edi",
    "    jmp 5f",
    "4:",
    "    cmp r10, 64",
    "    jne 9f",
    "    mov r11d, 7",
    "5:",
    "    mov r10, qword ptr [rsp]",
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
    "    push r8",
    "    push r9",
    "    push rsi",
    "    push r10",
    "    mov r9, qword ptr [r8]",
    "    test r9, r9",
    "    jz 8f",
    "    cmp qword ptr [r9 + 16], 1",
    "    jne 8f",
    "    mov r8, qword ptr [r9]",
    "    mov rcx, qword ptr [r9 + 8]",
    "    cmp rcx, 5",
    "    jb 8f",
    "    sub rcx, 1",
    "    shr rcx, 2",
    "    mov r10, qword ptr [rsp]",
    "    sub r10, qword ptr [rip + {slide}]",
    "    mov qword ptr [rsp], r10",
    "    mov rsi, qword ptr [rsp + 8]",
    "    add rsi, 16",
    "    mov r9, qword ptr [rsp + 16]",
    "    mov rax, qword ptr [r8]",
    "    mov rdx, qword ptr [rax]",
    // Stack: [rsp]=slid_pc, [rsp+8]=cases, [rsp+16]=remaining, [rsp+24]=cpu_slot
    // Loop regs: r8=pages_ptr, rsi=&cases[2+j], r9=remaining, r11=type, rdi=val, rdx=ncomps, rcx=max_comps
    "6:",
    "    test r9, r9",
    "    jz 8f",
    "    cmp rdx, rcx",
    "    jae 8f",
    "    mov r10, qword ptr [rsi]",
    "    add rsi, 8",
    "    dec r9",
    "    test r10, r10",
    "    jz 6b",
    "    cmp r10, rdi",
    "    je 6b",
    // Save remaining/cases/ncomps/max_comps briefly on stack.
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push r9",
    // Stack: [0]=rem [8]=cases [16]=ncomps [24]=max [32]=slid_pc [40]=orig_cases [48]=orig_rem [56]=cpu_slot
    "    lea rcx, [rdx * 4 + 1]",
    // word 0: type (r11)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], r11",
    "    add rcx, 1",
    // word 1: case const (r10)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], r10",
    "    add rcx, 1",
    // word 2: val (rdi)
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], rdi",
    "    add rcx, 1",
    // word 3: slid_pc ([rsp + 32])
    "    mov r10, qword ptr [rsp + 32]",
    "    mov rax, rcx",
    "    shr rax, 9",
    "    mov rax, qword ptr [r8 + rax * 8]",
    "    mov rdx, rcx",
    "    and rdx, 511",
    "    mov qword ptr [rax + rdx * 8], r10",
    "    pop r9",
    "    pop rsi",
    "    pop rdx",
    "    pop rcx",
    "    add rdx, 1",
    "    mov rax, qword ptr [r8]",
    "    mov qword ptr [rax], rdx",
    "    jmp 6b",
    "8:",
    "    add rsp, 24",
    "    pop r8",
    "    mov dword ptr [r8 + 8], 0",
    "7:",
    "    popfq",
    "9:",
    "    ret",
    ".size __sanitizer_cov_trace_switch, . - __sanitizer_cov_trace_switch",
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

#[inline]
pub fn note_cmp_enabled() {
    // ORDERING: Release publishes active `KCOV_TRACE_CMP` count after view publication.
    KCOV_ACTIVE_CMP_COUNT.fetch_add(1, Ordering::Release);
}

#[inline]
pub fn note_cmp_disabled() {
    // ORDERING: Release updates active `KCOV_TRACE_CMP` count after view deactivation.
    KCOV_ACTIVE_CMP_COUNT.fetch_sub(1, Ordering::Release);
}

#[inline]
pub fn has_active_cmp() -> bool {
    // ORDERING: Relaxed hint surfaced to Ring 3 services on `SYS_RUSTOS_KCOV_SUBMIT`.
    KCOV_ACTIVE_CMP_COUNT.load(Ordering::Relaxed) != 0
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

/// Clears `view` only from `cpu`'s active slot and waits for any in-flight
/// trace callback on that CPU to finish (used when detaching a proxy task).
pub fn clear_cpu_view_if_matches(cpu: usize, view: *mut KcovBufferView) {
    if view.is_null() {
        return;
    }
    if let Some(slot) = KCOV_CPU_SLOTS.get(cpu) {
        let _ = slot
            .buf
            .compare_exchange(view, ptr::null_mut(), Ordering::AcqRel, Ordering::Acquire);
        while slot.in_trace.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }
}

/// Appends a bounded batch of Ring 3 tagged PCs into `view` (must be in
/// `KCOV_MODE_TRACE_PC`). Bit 31 is forced on every PC so Ring 3 services can
/// never spoof Ring 0 kernel PCs.
///
/// # Safety
/// Caller must keep `view` and its backing `MemfdHandle` frames alive and
/// pinned for the duration of this call.
pub unsafe fn append_ring3_pc_batch(view: *mut KcovBufferView, pcs: &[u64]) -> usize {
    if view.is_null() || pcs.is_empty() {
        return 0;
    }
    #[cfg(not(test))]
    let _guard = x86_64::instructions::interrupts::without_interrupts(|| {
        // SAFETY: caller pins `view` and interrupts are masked on this CPU.
        unsafe { append_ring3_pc_batch_masked(view, pcs) }
    });
    #[cfg(test)]
    let _guard = unsafe { append_ring3_pc_batch_masked(view, pcs) };
    _guard
}

unsafe fn append_ring3_pc_batch_masked(view: *mut KcovBufferView, pcs: &[u64]) -> usize {
    let view_ref = unsafe { &*view };
    if view_ref.mode.load(Ordering::Acquire) != KCOV_MODE_TRACE_PC {
        return 0;
    }
    let pages_ptr = view_ref.pages_ptr;
    let max_entries = view_ref.max_entries;
    if pages_ptr.is_null() || max_entries < 2 {
        return 0;
    }
    let page0 = unsafe { *pages_ptr } as *mut u64;
    if page0.is_null() {
        return 0;
    }
    let mut written = 0usize;
    let mut count = unsafe { core::ptr::read_volatile(page0) };
    for &raw_pc in pcs {
        let Some(next) = count.checked_add(1) else {
            break;
        };
        if next >= max_entries {
            break;
        }
        let page_idx = (next >> 9) as usize;
        let word_idx = (next & 511) as usize;
        let page = unsafe { *pages_ptr.add(page_idx) } as *mut u64;
        if page.is_null() {
            break;
        }
        // Force bit 31 so Ring 3 PCs stay strictly disjoint from Ring 0 text.
        let tagged_pc = raw_pc | 0x8000_0000;
        unsafe { core::ptr::write_volatile(page.add(word_idx), tagged_pc) };
        count = next;
        written += 1;
    }
    if written != 0 {
        unsafe { core::ptr::write_volatile(page0, count) };
    }
    written
}

/// Appends a bounded batch of Ring 3 comparison records (`[type, arg1, arg2, pc]`)
/// into `view` (must be in `KCOV_MODE_TRACE_CMP`). Bit 31 is forced on every PC
/// so Ring 3 services can never spoof Ring 0 kernel PCs. Returns the number of
/// 4-word comparison records appended.
///
/// # Safety
/// Caller must keep `view` and its backing `MemfdHandle` frames alive and
/// pinned for the duration of this call.
pub unsafe fn append_ring3_cmp_batch(view: *mut KcovBufferView, words: &[u64]) -> usize {
    if view.is_null() || words.len() < 4 {
        return 0;
    }
    #[cfg(not(test))]
    let _guard = x86_64::instructions::interrupts::without_interrupts(|| {
        // SAFETY: caller pins `view` and interrupts are masked on this CPU.
        unsafe { append_ring3_cmp_batch_masked(view, words) }
    });
    #[cfg(test)]
    let _guard = unsafe { append_ring3_cmp_batch_masked(view, words) };
    _guard
}

unsafe fn append_ring3_cmp_batch_masked(view: *mut KcovBufferView, words: &[u64]) -> usize {
    let view_ref = unsafe { &*view };
    if view_ref.mode.load(Ordering::Acquire) != KCOV_MODE_TRACE_CMP {
        return 0;
    }
    let pages_ptr = view_ref.pages_ptr;
    let max_entries = view_ref.max_entries;
    if pages_ptr.is_null() || max_entries < 5 {
        return 0;
    }
    let max_comps = (max_entries - 1) >> 2;
    let page0 = unsafe { *pages_ptr } as *mut u64;
    if page0.is_null() {
        return 0;
    }
    let mut written = 0usize;
    let mut count = unsafe { core::ptr::read_volatile(page0) };
    for rec in words.chunks_exact(4) {
        if count >= max_comps {
            break;
        }
        let cmp_type = rec[0];
        if cmp_type > 7 {
            continue;
        }
        let Some(base) = count.checked_mul(4).and_then(|v| v.checked_add(1)) else {
            break;
        };
        let Some(last) = base.checked_add(3) else {
            break;
        };
        if last >= max_entries {
            break;
        }
        let p0 = unsafe { *pages_ptr.add((base >> 9) as usize) } as *mut u64;
        let p3 = unsafe { *pages_ptr.add((last >> 9) as usize) } as *mut u64;
        if p0.is_null() || p3.is_null() {
            break;
        }
        // Force bit 31 so Ring 3 PCs stay strictly disjoint from Ring 0 text.
        let record = [cmp_type, rec[1], rec[2], rec[3] | 0x8000_0000];
        let mut all_written = true;
        for (offset, value) in record.into_iter().enumerate() {
            let idx = base + offset as u64;
            let page = unsafe { *pages_ptr.add((idx >> 9) as usize) } as *mut u64;
            if page.is_null() {
                all_written = false;
                break;
            }
            unsafe { core::ptr::write_volatile(page.add((idx & 511) as usize), value) };
        }
        if !all_written {
            break;
        }
        count += 1;
        written += 1;
    }
    if written != 0 {
        unsafe { core::ptr::write_volatile(page0, count) };
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ring3_pc_batch_forces_bit31_and_crosses_pages() {
        let mut p0 = vec![0u64; 512];
        let mut p1 = vec![0u64; 512];
        // Pre-fill near the end of page 0 so the batch spans page 0 -> page 1.
        p0[0] = 510;
        let pages = [p0.as_mut_ptr() as u64, p1.as_mut_ptr() as u64];
        let mut view = KcovBufferView {
            pages_ptr: pages.as_ptr(),
            max_entries: 1024,
            mode: AtomicU64::new(KCOV_MODE_TRACE_PC),
        };
        let pcs = [0x1234, 0x8100_0050, 0x2000];
        let written = unsafe { append_ring3_pc_batch(&mut view, &pcs) };
        assert_eq!(written, 3);
        assert_eq!(p0[0], 513);
        assert_eq!(p0[511], 0x8000_1234);
        assert_eq!(p1[0], 0x8100_0050);
        assert_eq!(p1[1], 0x8000_2000);
    }

    #[test]
    fn ring3_cmp_batch_validates_mode_types_bounds_and_forces_bit31() {
        let mut p0 = vec![0u64; 512];
        let mut p1 = vec![0u64; 512];
        // Record 127 occupies slots 509..=512 (spanning page 0 -> page 1).
        p0[0] = 127;
        let pages = [p0.as_mut_ptr() as u64, p1.as_mut_ptr() as u64];
        let mut view = KcovBufferView {
            pages_ptr: pages.as_ptr(),
            max_entries: 1024,
            mode: AtomicU64::new(KCOV_MODE_TRACE_PC),
        };
        let words = [
            5, 0xdead, 0xbeef, 0x0100_0040, // valid const_cmp4, crosses page boundary
            9, 1, 2, 0x0100_0044, // invalid cmp_type (> 7), skipped
            6, 11, 22, 0x8200_0088, // valid cmp8, bit 31 already set
            7, 33, // truncated tail (< 4 words), ignored
        ];
        // Wrong mode rejects all writes.
        assert_eq!(unsafe { append_ring3_cmp_batch(&mut view, &words) }, 0);
        assert_eq!(p0[0], 127);

        view.mode.store(KCOV_MODE_TRACE_CMP, Ordering::Release);
        let written = unsafe { append_ring3_cmp_batch(&mut view, &words) };
        assert_eq!(written, 2);
        assert_eq!(p0[0], 129);
        assert_eq!(p0[509], 5);
        assert_eq!(p0[510], 0xdead);
        assert_eq!(p0[511], 0xbeef);
        assert_eq!(p1[0], 0x8100_0040);
        assert_eq!(p1[1], 6);
        assert_eq!(p1[2], 11);
        assert_eq!(p1[3], 22);
        assert_eq!(p1[4], 0x8200_0088);

        // Corrupt/overflowing user count in page 0 must stop safely.
        p0[0] = u64::MAX;
        assert_eq!(unsafe { append_ring3_cmp_batch(&mut view, &words[..4]) }, 0);
    }

    #[test]
    fn cmp_active_counter_tracks_enable_and_disable() {
        let before = KCOV_ACTIVE_CMP_COUNT.load(Ordering::Acquire);
        note_cmp_enabled();
        assert!(has_active_cmp());
        assert_eq!(KCOV_ACTIVE_CMP_COUNT.load(Ordering::Acquire), before + 1);
        note_cmp_disabled();
        assert_eq!(KCOV_ACTIVE_CMP_COUNT.load(Ordering::Acquire), before);
    }
}
