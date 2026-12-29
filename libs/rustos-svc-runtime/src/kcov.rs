//! Ring 3 service code-coverage (KCOV) collector for static-PIE services.
//!
//! - **Owner:** `rustos-svc-runtime` owns the bounded per-service PC and CMP
//!   rings plus the `__sanitizer_cov_trace_{pc,cmp*,const_cmp*,switch}` entry
//!   stubs; Ring 0 owns the caller's `KcovBufferView` and proxy attachment
//!   across IPC calls and pager-fault rendezvous.
//! - **Boundary:** Flushes bounded batches (<= 512 `u64` words) via
//!   `SYS_RUSTOS_KCOV_SUBMIT`. Ring 0 enforces bit 31 so Ring 3 PCs stay
//!   strictly disjoint from Ring 0 text, and signals active `KCOV_TRACE_CMP`
//!   via bit 62 of the return value so CMP recording stays off during ordinary
//!   `TRACE_PC` runs.
//! - **Lifecycle:** `init_tag` runs once in `entry!` after relocation;
//!   `reset_local` clears stale PCs/CMPs on IPC/fault receive; `flush_to_kernel`
//!   drains recorded entries immediately before IPC/fault reply.
//! - **Concurrency:** Lock-free `xchg` try-guard drops a single sample under
//!   contention instead of spinning, so multi-threaded services (`vfsd`) can
//!   never deadlock.
//! - **Failure:** Full buffer drops new samples silently; unattached callers
//!   cause Ring 0 to ignore the batch as a no-op.
//! - **Forbidden:** No heap allocations, no blocking locks, and no syscalls
//!   inside `__sanitizer_cov_trace_*`.

#[cfg(rustos_kcov)]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[cfg(rustos_kcov)]
const SHARD_COUNT: usize = 16;
#[cfg(rustos_kcov)]
const SHARD_MASK: usize = SHARD_COUNT - 1;
#[cfg(rustos_kcov)]
const RING_CAP: usize = 512;
#[cfg(rustos_kcov)]
const FLUSH_CHUNK: usize = 512;
#[cfg(rustos_kcov)]
const CMP_CAP: usize = 64;
#[cfg(rustos_kcov)]
const CMP_WORDS: usize = 4;
#[cfg(rustos_kcov)]
const CMP_FLUSH_RECORDS: usize = CMP_CAP;
#[cfg(rustos_kcov)]
const KCOV_MODE_TRACE_PC: u64 = 0;
#[cfg(rustos_kcov)]
const KCOV_MODE_TRACE_CMP: u64 = 1;
#[cfg(rustos_kcov)]
const KCOV_SUBMIT_CMP_HINT: u64 = 1u64 << 62;

#[cfg(rustos_kcov)]
#[repr(C, align(64))]
pub struct KcovPcHdr {
    pub lock: AtomicU32,
    pub len: AtomicU32,
    pub last_pc: AtomicU64,
    _pad: [u8; 48],
}

#[cfg(rustos_kcov)]
impl KcovPcHdr {
    const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            len: AtomicU32::new(0),
            last_pc: AtomicU64::new(0),
            _pad: [0; 48],
        }
    }
}

#[cfg(rustos_kcov)]
#[repr(C, align(64))]
pub struct KcovCmpHdr {
    pub lock: AtomicU32,
    pub len: AtomicU32,
    _pad: [u8; 56],
}

#[cfg(rustos_kcov)]
impl KcovCmpHdr {
    const fn new() -> Self {
        Self {
            lock: AtomicU32::new(0),
            len: AtomicU32::new(0),
            _pad: [0; 56],
        }
    }
}

#[cfg(rustos_kcov)]
const _: () = assert!(core::mem::size_of::<KcovPcHdr>() == 64);
#[cfg(rustos_kcov)]
const _: () = assert!(core::mem::size_of::<KcovCmpHdr>() == 64);
#[cfg(rustos_kcov)]
const _: () = assert!(RING_CAP * core::mem::size_of::<AtomicU64>() == 1 << 12);
#[cfg(rustos_kcov)]
const _: () = assert!(CMP_CAP * CMP_WORDS * core::mem::size_of::<AtomicU64>() == 1 << 11);

#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_SVC_TAG: AtomicU32 = AtomicU32::new(0);
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_CMP_ENABLED: AtomicU32 = AtomicU32::new(0);
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_PC_HDRS: [KcovPcHdr; SHARD_COUNT] = [const { KcovPcHdr::new() }; SHARD_COUNT];
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_PC_BUFS: [AtomicU64; SHARD_COUNT * RING_CAP] =
    [const { AtomicU64::new(0) }; SHARD_COUNT * RING_CAP];
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_CMP_HDRS: [KcovCmpHdr; SHARD_COUNT] = [const { KcovCmpHdr::new() }; SHARD_COUNT];
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_CMP_BUFS: [AtomicU64; SHARD_COUNT * CMP_CAP * CMP_WORDS] =
    [const { AtomicU64::new(0) }; SHARD_COUNT * CMP_CAP * CMP_WORDS];

/// Deterministic non-zero 7-bit tag (`1..=127`) distinguishing each static-PIE
/// service inside the shared KCOV PC space (`0x8000_0000 | (tag << 24) | off`).
pub const fn tag_for_name(name: &str) -> u32 {
    let bytes = name.as_bytes();
    let mut hash: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    (hash % 127) + 1
}

/// Initializes this service's 7-bit coverage tag once at startup.
#[inline]
pub fn init_tag(service_name: &str) {
    #[cfg(rustos_kcov)]
    KCOV_SVC_TAG.store(tag_for_name(service_name), Ordering::Release);
    #[cfg(not(rustos_kcov))]
    let _ = service_name;
}

/// Clears any stale PCs or CMP records recorded before a new IPC/fault arrived.
#[inline]
pub fn reset_local() {
    #[cfg(rustos_kcov)]
    {
        for hdr in KCOV_PC_HDRS.iter() {
            if hdr.len.load(Ordering::Relaxed) != 0
                && hdr
                    .lock
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                hdr.len.store(0, Ordering::Release);
                hdr.last_pc.store(0, Ordering::Relaxed);
                hdr.lock.store(0, Ordering::Release);
            }
        }
        for hdr in KCOV_CMP_HDRS.iter() {
            if hdr.len.load(Ordering::Relaxed) != 0
                && hdr
                    .lock
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                hdr.len.store(0, Ordering::Release);
                hdr.lock.store(0, Ordering::Release);
            }
        }
    }
}

#[cfg(rustos_kcov)]
#[inline]
fn update_cmp_hint(ret: i64) {
    if ret >= 0 {
        let active = ((ret as u64) & KCOV_SUBMIT_CMP_HINT) != 0;
        KCOV_CMP_ENABLED.store(u32::from(active), Ordering::Release);
    }
}

/// Drains buffered Ring 3 PCs (and CMP records when active) into the calling
/// thread's proxy `KCOV` buffer.
#[inline]
pub fn flush_to_kernel() {
    #[cfg(rustos_kcov)]
    {
        if KCOV_SVC_TAG.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut chunk = [0u64; FLUSH_CHUNK];
        for shard in 0..SHARD_COUNT {
            let hdr = &KCOV_PC_HDRS[shard];
            if hdr.len.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if hdr
                .lock
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            let len = (hdr.len.load(Ordering::Relaxed) as usize).min(RING_CAP);
            if len == 0 {
                hdr.last_pc.store(0, Ordering::Relaxed);
                hdr.lock.store(0, Ordering::Release);
                continue;
            }
            let take = len.min(FLUSH_CHUNK);
            let base = shard * RING_CAP;
            for (dst, slot) in chunk[..take]
                .iter_mut()
                .zip(KCOV_PC_BUFS[base..base + take].iter())
            {
                *dst = slot.load(Ordering::Relaxed);
            }
            hdr.len.store(0, Ordering::Release);
            hdr.last_pc.store(0, Ordering::Relaxed);
            hdr.lock.store(0, Ordering::Release);
            // SAFETY: `chunk` is valid for `take` initialized `u64` words.
            let ret = unsafe {
                crate::syscall::syscall3(
                    rustos_user_abi::syscall::SYS_RUSTOS_KCOV_SUBMIT,
                    KCOV_MODE_TRACE_PC,
                    chunk.as_ptr() as u64,
                    take as u64,
                )
            };
            update_cmp_hint(ret);
        }
        for shard in 0..SHARD_COUNT {
            let hdr = &KCOV_CMP_HDRS[shard];
            if hdr.len.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if hdr
                .lock
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            let len = (hdr.len.load(Ordering::Relaxed) as usize).min(CMP_CAP);
            if len == 0 {
                hdr.lock.store(0, Ordering::Release);
                continue;
            }
            let take = len.min(CMP_FLUSH_RECORDS);
            let word_len = take * CMP_WORDS;
            let base = shard * CMP_CAP * CMP_WORDS;
            for (dst, slot) in chunk[..word_len]
                .iter_mut()
                .zip(KCOV_CMP_BUFS[base..base + word_len].iter())
            {
                *dst = slot.load(Ordering::Relaxed);
            }
            hdr.len.store(0, Ordering::Release);
            hdr.lock.store(0, Ordering::Release);
            // SAFETY: `chunk` is valid for `word_len` initialized `u64` words.
            let ret = unsafe {
                crate::syscall::syscall3(
                    rustos_user_abi::syscall::SYS_RUSTOS_KCOV_SUBMIT,
                    KCOV_MODE_TRACE_CMP,
                    chunk.as_ptr() as u64,
                    word_len as u64,
                )
            };
            update_cmp_hint(ret);
        }
    }
}

#[cfg(all(rustos_kcov, not(test), target_arch = "x86_64"))]
core::arch::global_asm!(
    ".text",
    ".globl __sanitizer_cov_trace_pc",
    ".type __sanitizer_cov_trace_pc, @function",
    ".align 16",
    "__sanitizer_cov_trace_pc:",
    "    endbr64",
    "    mov r8d, dword ptr [rip + {svc_tag}]",
    "    test r8d, r8d",
    "    jz 9f",
    "    rdtscp",
    "    sub ecx, 1",
    "    and ecx, {shard_mask}",
    "    mov r9d, ecx",
    "    shl ecx, 6",
    "    lea r11, [rip + {pc_hdrs}]",
    "    add r11, rcx",
    "    mov ecx, dword ptr [r11 + 4]",
    "    cmp ecx, {ring_cap}",
    "    jae 9f",
    "    mov rdi, qword ptr [rsp]",
    "    lea rsi, [rip + __ehdr_start]",
    "    sub rdi, rsi",
    "    and rdi, 0x00ffffff",
    "    and r8d, 0x7f",
    "    shl r8d, 24",
    "    or rdi, r8",
    "    mov eax, 0x80000000",
    "    or rdi, rax",
    "    cmp rdi, qword ptr [r11 + 8]",
    "    je 9f",
    "    mov eax, 1",
    "    xchg eax, dword ptr [r11]",
    "    test eax, eax",
    "    jnz 9f",
    "    mov ecx, dword ptr [r11 + 4]",
    "    cmp ecx, {ring_cap}",
    "    jae 8f",
    "    mov qword ptr [r11 + 8], rdi",
    "    shl r9, 12",
    "    lea rsi, [rip + {pc_bufs}]",
    "    add rsi, r9",
    "    mov eax, ecx",
    "    mov qword ptr [rsi + rax * 8], rdi",
    "    add ecx, 1",
    "    mov dword ptr [r11 + 4], ecx",
    "8:",
    "    mov dword ptr [r11], 0",
    "9:",
    "    ret",
    ".size __sanitizer_cov_trace_pc, . - __sanitizer_cov_trace_pc",
    // Comparison callbacks (`KCOV_TRACE_CMP = 1`). Active only when Ring 0
    // hints via `KCOV_SUBMIT_CMP_HINT` that at least one task enabled CMP.
    ".globl __sanitizer_cov_trace_cmp1",
    ".type __sanitizer_cov_trace_cmp1, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp1:",
    "    endbr64",
    "    movzx rdi, dil",
    "    movzx rsi, sil",
    "    mov r11d, 0",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp1, . - __sanitizer_cov_trace_cmp1",
    ".globl __sanitizer_cov_trace_cmp2",
    ".type __sanitizer_cov_trace_cmp2, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp2:",
    "    endbr64",
    "    movzx rdi, di",
    "    movzx rsi, si",
    "    mov r11d, 2",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp2, . - __sanitizer_cov_trace_cmp2",
    ".globl __sanitizer_cov_trace_cmp4",
    ".type __sanitizer_cov_trace_cmp4, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp4:",
    "    endbr64",
    "    mov edi, edi",
    "    mov esi, esi",
    "    mov r11d, 4",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp4, . - __sanitizer_cov_trace_cmp4",
    ".globl __sanitizer_cov_trace_cmp8",
    ".type __sanitizer_cov_trace_cmp8, @function",
    ".align 16",
    "__sanitizer_cov_trace_cmp8:",
    "    endbr64",
    "    mov r11d, 6",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_cmp8, . - __sanitizer_cov_trace_cmp8",
    ".globl __sanitizer_cov_trace_const_cmp1",
    ".type __sanitizer_cov_trace_const_cmp1, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp1:",
    "    endbr64",
    "    movzx rdi, dil",
    "    movzx rsi, sil",
    "    mov r11d, 1",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp1, . - __sanitizer_cov_trace_const_cmp1",
    ".globl __sanitizer_cov_trace_const_cmp2",
    ".type __sanitizer_cov_trace_const_cmp2, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp2:",
    "    endbr64",
    "    movzx rdi, di",
    "    movzx rsi, si",
    "    mov r11d, 3",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp2, . - __sanitizer_cov_trace_const_cmp2",
    ".globl __sanitizer_cov_trace_const_cmp4",
    ".type __sanitizer_cov_trace_const_cmp4, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp4:",
    "    endbr64",
    "    mov edi, edi",
    "    mov esi, esi",
    "    mov r11d, 5",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp4, . - __sanitizer_cov_trace_const_cmp4",
    ".globl __sanitizer_cov_trace_const_cmp8",
    ".type __sanitizer_cov_trace_const_cmp8, @function",
    ".align 16",
    "__sanitizer_cov_trace_const_cmp8:",
    "    endbr64",
    "    mov r11d, 7",
    "    jmp .Lr3_kcov_cmp_common",
    ".size __sanitizer_cov_trace_const_cmp8, . - __sanitizer_cov_trace_const_cmp8",
    ".align 16",
    ".Lr3_kcov_cmp_common:",
    "    mov eax, dword ptr [rip + {cmp_en}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov r8d, dword ptr [rip + {svc_tag}]",
    "    test r8d, r8d",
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
    "    rdtscp",
    "    sub ecx, 1",
    "    and ecx, {shard_mask}",
    "    mov r9d, ecx",
    "    shl ecx, 6",
    "    lea rdx, [rip + {cmp_hdrs}]",
    "    add rdx, rcx",
    "    mov ecx, dword ptr [rdx + 4]",
    "    cmp ecx, {cmp_cap}",
    "    jae 9f",
    "    mov r10, qword ptr [rsp]",
    "    lea rax, [rip + __ehdr_start]",
    "    sub r10, rax",
    "    and r10, 0x00ffffff",
    "    and r8d, 0x7f",
    "    shl r8d, 24",
    "    or r10, r8",
    "    mov eax, 0x80000000",
    "    or r10, rax",
    "    mov eax, 1",
    "    xchg eax, dword ptr [rdx]",
    "    test eax, eax",
    "    jnz 9f",
    "    mov ecx, dword ptr [rdx + 4]",
    "    cmp ecx, {cmp_cap}",
    "    jae 8f",
    "    shl r9, 11",
    "    lea rax, [rip + {cmp_bufs}]",
    "    add rax, r9",
    "    mov r8d, ecx",
    "    shl r8, 5",
    "    add r8, rax",
    "    mov qword ptr [r8], r11",
    "    mov qword ptr [r8 + 8], rdi",
    "    mov qword ptr [r8 + 16], rsi",
    "    mov qword ptr [r8 + 24], r10",
    "    add ecx, 1",
    "    mov dword ptr [rdx + 4], ecx",
    "8:",
    "    mov dword ptr [rdx], 0",
    "9:",
    "    ret",
    ".globl __sanitizer_cov_trace_switch",
    ".type __sanitizer_cov_trace_switch, @function",
    ".align 16",
    "__sanitizer_cov_trace_switch:",
    "    endbr64",
    "    mov eax, dword ptr [rip + {cmp_en}]",
    "    test eax, eax",
    "    jz 9f",
    "    mov r8d, dword ptr [rip + {svc_tag}]",
    "    test r8d, r8d",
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
    "    rdtscp",
    "    sub ecx, 1",
    "    and ecx, {shard_mask}",
    "    mov r9d, ecx",
    "    shl r9, 11",
    "    lea rdx, [rip + {cmp_hdrs}]",
    "    shl ecx, 6",
    "    add rdx, rcx",
    "    mov r10, qword ptr [rsp]",
    "    lea rax, [rip + __ehdr_start]",
    "    sub r10, rax",
    "    and r10, 0x00ffffff",
    "    and r8d, 0x7f",
    "    shl r8d, 24",
    "    or r10, r8",
    "    mov eax, 0x80000000",
    "    or r10, rax",
    "    mov eax, 1",
    "    xchg eax, dword ptr [rdx]",
    "    test eax, eax",
    "    jnz 9f",
    "    lea rax, [rip + {cmp_bufs}]",
    "    add rax, r9",
    "    mov ecx, dword ptr [rdx + 4]",
    "    mov r9, qword ptr [rsi]",
    "    add rsi, 16",
    "    push rdx",
    "6:",
    "    test r9, r9",
    "    jz 8f",
    "    cmp ecx, {cmp_cap}",
    "    jae 8f",
    "    mov rdx, qword ptr [rsi]",
    "    add rsi, 8",
    "    dec r9",
    "    test rdx, rdx",
    "    jz 6b",
    "    cmp rdx, rdi",
    "    je 6b",
    "    mov r8d, ecx",
    "    shl r8, 5",
    "    add r8, rax",
    "    mov qword ptr [r8], r11",
    "    mov qword ptr [r8 + 8], rdx",
    "    mov qword ptr [r8 + 16], rdi",
    "    mov qword ptr [r8 + 24], r10",
    "    add ecx, 1",
    "    jmp 6b",
    "8:",
    "    pop rdx",
    "    mov dword ptr [rdx + 4], ecx",
    "    mov dword ptr [rdx], 0",
    "9:",
    "    ret",
    ".size __sanitizer_cov_trace_switch, . - __sanitizer_cov_trace_switch",
    svc_tag = sym KCOV_SVC_TAG,
    cmp_en = sym KCOV_CMP_ENABLED,
    pc_hdrs = sym KCOV_PC_HDRS,
    pc_bufs = sym KCOV_PC_BUFS,
    ring_cap = const RING_CAP,
    cmp_hdrs = sym KCOV_CMP_HDRS,
    cmp_bufs = sym KCOV_CMP_BUFS,
    cmp_cap = const CMP_CAP,
    shard_mask = const SHARD_MASK,
);

#[cfg(test)]
mod tests {
    use super::tag_for_name;

    #[test]
    fn all_ring3_services_get_distinct_nonzero_tags() {
        let names = [
            "devmgrd", "initd", "inputd", "loaderd", "netd", "pagerd", "rootd",
            "runtimed", "storaged", "syscalld", "uiserver", "vfsd", "winsrvd",
        ];
        let tags: [u32; 13] = core::array::from_fn(|i| tag_for_name(names[i]));
        for (i, &tag) in tags.iter().enumerate() {
            assert!((1..=127).contains(&tag), "tag out of range for {}", names[i]);
            for (j, &other) in tags.iter().enumerate() {
                if i != j {
                    assert_ne!(tag, other, "collision between {} and {}", names[i], names[j]);
                }
            }
        }
    }
}
