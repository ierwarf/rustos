//! Ring 3 service code-coverage (KCOV) collector for static-PIE services.
//!
//! - **Owner:** `rustos-svc-runtime` owns the bounded per-service PC ring and
//!   the `__sanitizer_cov_trace_pc` entry stub; Ring 0 owns the caller's
//!   `KcovBufferView` and proxy attachment across IPC calls.
//! - **Boundary:** Flushes bounded batches (<= 256 PCs) via
//!   `SYS_RUSTOS_KCOV_SUBMIT`. Ring 0 enforces bit 31 so Ring 3 PCs stay
//!   strictly disjoint from Ring 0 text.
//! - **Lifecycle:** `init_tag` runs once in `entry!` after relocation;
//!   `reset_local` clears stale PCs on IPC receive; `flush_to_kernel` drains
//!   recorded PCs immediately before IPC reply.
//! - **Concurrency:** Lock-free `xchg` try-guard drops a single PC under
//!   contention instead of spinning, so multi-threaded services (`vfsd`) can
//!   never deadlock.
//! - **Failure:** Full buffer drops new PCs silently; unattached callers cause
//!   Ring 0 to ignore the batch as a no-op.
//! - **Forbidden:** No heap allocations, no blocking locks, and no syscalls
//!   inside `__sanitizer_cov_trace_pc`.

#[cfg(rustos_kcov)]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

#[cfg(rustos_kcov)]
const RING_CAP: usize = 1024;
#[cfg(rustos_kcov)]
const FLUSH_CHUNK: usize = 256;

#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_SVC_TAG: AtomicU32 = AtomicU32::new(0);
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_RING_LOCK: AtomicU32 = AtomicU32::new(0);
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_RING_LEN: AtomicU32 = AtomicU32::new(0);
#[cfg(rustos_kcov)]
#[unsafe(no_mangle)]
pub static KCOV_RING_BUF: [AtomicU64; RING_CAP] = [const { AtomicU64::new(0) }; RING_CAP];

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

/// Clears any stale PCs recorded before a new IPC request arrived.
#[inline]
pub fn reset_local() {
    #[cfg(rustos_kcov)]
    {
        if KCOV_RING_LOCK
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            KCOV_RING_LEN.store(0, Ordering::Release);
            KCOV_RING_LOCK.store(0, Ordering::Release);
        }
    }
}

/// Drains buffered Ring 3 PCs into the calling thread's proxy `KCOV` buffer.
#[inline]
pub fn flush_to_kernel() {
    #[cfg(rustos_kcov)]
    {
        if KCOV_SVC_TAG.load(Ordering::Acquire) == 0 || KCOV_RING_LEN.load(Ordering::Relaxed) == 0 {
            return;
        }
        // Try-lock avoids spinning or deadlocking if another service thread is
        // currently draining; the next RPC reply flushes remaining PCs.
        if KCOV_RING_LOCK
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let len = (KCOV_RING_LEN.load(Ordering::Relaxed) as usize).min(RING_CAP);
        let mut chunk = [0u64; FLUSH_CHUNK];
        let mut offset = 0usize;
        if len <= FLUSH_CHUNK {
            for (dst, slot) in chunk[..len].iter_mut().zip(KCOV_RING_BUF[..len].iter()) {
                *dst = slot.load(Ordering::Relaxed);
            }
            KCOV_RING_LEN.store(0, Ordering::Release);
            KCOV_RING_LOCK.store(0, Ordering::Release);
            if len != 0 {
                // SAFETY: `chunk` is valid for `len` initialized `u64` words.
                unsafe {
                    let _ = crate::syscall::syscall3(
                        rustos_user_abi::syscall::SYS_RUSTOS_KCOV_SUBMIT,
                        0,
                        chunk.as_ptr() as u64,
                        len as u64,
                    );
                }
            }
            return;
        }
        // Drain up to FLUSH_CHUNK entries per call, keeping remainder compacted.
        while offset < len {
            let take = (len - offset).min(FLUSH_CHUNK);
            for i in 0..take {
                chunk[i] = KCOV_RING_BUF[offset + i].load(Ordering::Relaxed);
            }
            offset += take;
            if offset >= len {
                KCOV_RING_LEN.store(0, Ordering::Release);
                KCOV_RING_LOCK.store(0, Ordering::Release);
                // SAFETY: `chunk` holds `take` initialized `u64` words.
                unsafe {
                    let _ = crate::syscall::syscall3(
                        rustos_user_abi::syscall::SYS_RUSTOS_KCOV_SUBMIT,
                        0,
                        chunk.as_ptr() as u64,
                        take as u64,
                    );
                }
                return;
            }
            // Temporarily release lock around the syscall while remembering
            // progress is impossible without dropping; flush first chunk then
            // keep remaining entries shifted to index 0 for the next reply.
            let remaining = len - offset;
            for i in 0..remaining {
                let val = KCOV_RING_BUF[offset + i].load(Ordering::Relaxed);
                KCOV_RING_BUF[i].store(val, Ordering::Relaxed);
            }
            KCOV_RING_LEN.store(remaining as u32, Ordering::Release);
            KCOV_RING_LOCK.store(0, Ordering::Release);
            // SAFETY: `chunk` holds `take` initialized `u64` words.
            unsafe {
                let _ = crate::syscall::syscall3(
                    rustos_user_abi::syscall::SYS_RUSTOS_KCOV_SUBMIT,
                    0,
                    chunk.as_ptr() as u64,
                    take as u64,
                );
            }
            return;
        }
        KCOV_RING_LOCK.store(0, Ordering::Release);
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
    "    mov eax, 1",
    "    xchg eax, dword ptr [rip + {ring_lock}]",
    "    test eax, eax",
    "    jnz 9f",
    "    mov ecx, dword ptr [rip + {ring_len}]",
    "    cmp ecx, {ring_cap}",
    "    jae 8f",
    "    mov rdi, qword ptr [rsp]",
    "    lea rsi, [rip + __ehdr_start]",
    "    sub rdi, rsi",
    "    and rdi, 0x00ffffff",
    "    and r8d, 0x7f",
    "    shl r8d, 24",
    "    or rdi, r8",
    "    mov eax, 0x80000000",
    "    or rdi, rax",
    "    lea rsi, [rip + {ring_buf}]",
    "    mov eax, ecx",
    "    mov qword ptr [rsi + rax * 8], rdi",
    "    add ecx, 1",
    "    mov dword ptr [rip + {ring_len}], ecx",
    "8:",
    "    mov dword ptr [rip + {ring_lock}], 0",
    "9:",
    "    ret",
    ".size __sanitizer_cov_trace_pc, . - __sanitizer_cov_trace_pc",
    svc_tag = sym KCOV_SVC_TAG,
    ring_lock = sym KCOV_RING_LOCK,
    ring_len = sym KCOV_RING_LEN,
    ring_buf = sym KCOV_RING_BUF,
    ring_cap = const RING_CAP,
);

#[cfg(test)]
mod tests {
    use super::tag_for_name;

    #[test]
    fn core_static_pie_services_get_distinct_nonzero_tags() {
        let names = ["vfsd", "syscalld", "loaderd", "pagerd", "rootd", "netd"];
        let tags: [u32; 6] = core::array::from_fn(|i| tag_for_name(names[i]));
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
