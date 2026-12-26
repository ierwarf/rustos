#![no_std]
#![allow(clippy::missing_safety_doc)]

extern crate alloc;

pub mod admission;
mod admission_registry;
pub mod class_limit;
#[cfg(feature = "global-allocator")]
mod alloc_lock;
pub mod allocator;
pub mod completion_wait;
mod slot_pool;
pub mod ipc;
pub mod kcov;
pub mod notify_wait;
pub mod pager;
pub mod park_mutex;
pub mod provider_client;
pub mod retry_backoff;
mod drain_ack;
pub mod loader_client;
pub mod loader_wire;
pub mod mount_ready;
pub mod lifecycle;
pub mod checkpoint_idl;
pub mod heartbeat;
mod heartbeat_start;
pub mod static_storage;
pub mod worker;
pub mod syscall;

use core::ptr;

use rustos_user_abi::syscall::{AT_RUSTOS_BOOTSTRAP_HEAP_BASE, AT_RUSTOS_BOOTSTRAP_HEAP_LEN};

// Linux x86_64 auxv terminator code. Defined here to avoid pulling in linux-raw-sys.
const AT_NULL: u64 = 0;

/// Emit the allocation-free, GOT-free static-PIE relocation leaf. It runs
/// before any Rust code can dereference a vtable, static slice, or GOT slot.
/// Service images use a zero link base and only RELA/RELATIVE relocations;
/// unsupported formats fail closed. Reapplying an already-relocated bootstrap
/// image is harmless because RELA carries the original addend.
#[macro_export]
macro_rules! relocation_trampoline {
    () => {
        ::core::arch::global_asm!(
            ".hidden __rustos_svc_relocate",
            ".global __rustos_svc_relocate",
            ".type __rustos_svc_relocate, @function",
            "__rustos_svc_relocate:",
            "    endbr64",
            "    lea rdi, [rip + __ehdr_start]",
            "    lea r8, [rip + _DYNAMIC]",
            "    xor r9d, r9d",
            "    xor r10d, r10d",
            "    mov r11d, 24",
            "2:",
            "    mov rax, [r8]",
            "    test rax, rax",
            "    jz 6f",
            "    cmp rax, 7", // DT_RELA
            "    jne 3f",
            "    mov r9, [r8 + 8]",
            "3:",
            "    cmp rax, 8", // DT_RELASZ
            "    jne 4f",
            "    mov r10, [r8 + 8]",
            "4:",
            "    cmp rax, 9", // DT_RELAENT
            "    jne 5f",
            "    mov r11, [r8 + 8]",
            "5:",
            "    cmp rax, 35", // DT_RELRSZ: packed relocations unsupported
            "    je 9f",
            "    add r8, 16",
            "    jmp 2b",
            "6:",
            "    cmp r11, 24",
            "    jne 9f",
            "    test r10, r10",
            "    jz 8f",
            "    test r9, r9",
            "    jz 9f",
            "    add r9, rdi",
            "7:",
            "    cmp r10, 24",
            "    jb 9f",
            "    cmp qword ptr [r9 + 8], 8", // R_X86_64_RELATIVE, symbol=0
            "    jne 9f",
            "    mov rax, [r9]",
            "    add rax, rdi",
            "    mov rcx, [r9 + 16]",
            "    add rcx, rdi",
            "    mov [rax], rcx",
            "    add r9, 24",
            "    sub r10, 24",
            "    jnz 7b",
            "8:",
            "    ret",
            "9:",
            "    mov eax, 231", // exit_group(127), no policy/runtime needed
            "    mov edi, 127",
            "    syscall",
            "    ud2",
            ".size __rustos_svc_relocate, .-__rustos_svc_relocate",
        );
    };
}

/// The native ABI revision stamp macro lives in `rustos-user-abi` (every
/// binary using the native surface expands it); `entry!` expands it for
/// static-PIE services.
pub use rustos_user_abi::native_abi_note;

/// Declare the entry point of a static-PIE RustOS service.
///
/// Generates `_start` (raw assembly trampoline) plus the
/// `__rustos_svc_rt_start` Rust shim that parses the initial stack, brings up
/// the bootstrap heap allocator, and finally invokes `$main`.
///
/// The macro must be expanded in the binary crate so that `_start` ends up in
/// the final ELF (rlib symbols are otherwise stripped).
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        $crate::relocation_trampoline!();
        $crate::native_abi_note!();
        ::core::arch::global_asm!(
            ".global _start",
            ".type _start, @function",
            "_start:",
            "    endbr64",
            "    xor rbp, rbp",
            "    call __rustos_svc_relocate",
            "    mov rdi, rsp",
            "    and rsp, -16",
            "    call __rustos_svc_rt_start",
            "    ud2",
        );

        #[no_mangle]
        pub unsafe extern "C" fn __rustos_svc_rt_start(stack_ptr: *const u64) -> ! {
            $crate::kcov::init_tag(env!("CARGO_PKG_NAME"));
            let main_fn: fn() = $main;
            $crate::__runtime_entry(stack_ptr, main_fn)
        }
    };
}

/// Internal trampoline invoked by the `entry!` macro. Pub-but-hidden so the
/// macro can resolve the path; not part of the stable API.
#[doc(hidden)]
pub unsafe fn __runtime_entry(stack_ptr: *const u64, main: fn()) -> ! {
    let bootstrap = parse_initial_stack(stack_ptr);
    allocator::init(bootstrap);
    main();
    syscall::exit_group(0)
}

#[no_mangle]
pub unsafe extern "C" fn memset(dest: *mut u8, value: i32, len: usize) -> *mut u8 {
    if !dest.is_null() && len != 0 {
        let byte = value as u8;
        #[cfg(target_arch = "x86_64")]
        if len >= 32 {
            // Exact byte bounds, no SIMD state or alignment requirement. The
            // C ABI enters with DF clear; STOS does not change flags. Assembly
            // also prevents LLVM from lowering this implementation to itself.
            core::arch::asm!(
                "rep stosb",
                inout("rdi") dest => _,
                inout("rcx") len => _,
                in("al") byte,
                options(nostack, preserves_flags),
            );
            return dest;
        }
        let mut index = 0;
        while index < len {
            ptr::write_volatile(dest.add(index), byte);
            index += 1;
        }
    }
    dest
}

/// Unaligned 8-byte load/store as single `mov`s. `ptr::read_unaligned` is not
/// usable here: in an unoptimised build it lowers to `copy_nonoverlapping`,
/// i.e. a call to the very `memcpy` being implemented.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn load8(src: *const u8) -> u64 {
    let value: u64;
    core::arch::asm!(
        "mov {value}, [{src}]",
        value = out(reg) value,
        src = in(reg) src,
        options(nostack, readonly, preserves_flags),
    );
    value
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn store8(dest: *mut u8, value: u64) {
    core::arch::asm!(
        "mov [{dest}], {value}",
        dest = in(reg) dest,
        value = in(reg) value,
        options(nostack, preserves_flags),
    );
}

/// Copies `8 <= len < 32` bytes with every load issued before any store, so it
/// is exact for overlapping ranges in either direction (memmove) as well as for
/// disjoint ones (memcpy).
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn copy_8_to_31(dest: *mut u8, src: *const u8, len: usize) {
    debug_assert!((8..32).contains(&len));
    if len <= 16 {
        let head = load8(src);
        let tail = load8(src.add(len - 8));
        store8(dest, head);
        store8(dest.add(len - 8), tail);
    } else {
        let a = load8(src);
        let b = load8(src.add(8));
        let c = load8(src.add(len - 16));
        let d = load8(src.add(len - 8));
        store8(dest, a);
        store8(dest.add(8), b);
        store8(dest.add(len - 16), c);
        store8(dest.add(len - 8), d);
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
unsafe fn copy_8_to_31(_dest: *mut u8, _src: *const u8, _len: usize) {
    unreachable!("only reached through the x86_64 small-copy paths")
}

#[no_mangle]
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    if !dest.is_null() && !src.is_null() && len != 0 {
        #[cfg(target_arch = "x86_64")]
        if len >= 32 {
            // Same exact-bound/DF contract as memset. Keep the small byte path
            // below: short IPC envelopes should not pay REP's startup cost.
            core::arch::asm!(
                "rep movsb",
                inout("rdi") dest => _,
                inout("rsi") src => _,
                inout("rcx") len => _,
                options(nostack, preserves_flags),
            );
            return dest;
        }
        if cfg!(target_arch = "x86_64") && (8..32).contains(&len) {
            copy_8_to_31(dest, src, len);
            return dest;
        }
        let mut index = 0;
        while index < len {
            let byte = ptr::read_volatile(src.add(index));
            ptr::write_volatile(dest.add(index), byte);
            index += 1;
        }
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    if !dest.is_null() && !src.is_null() && len != 0 {
        if (dest as usize) <= (src as usize) {
            #[cfg(target_arch = "x86_64")]
            if len >= 32 {
                // Ascending copy is the architectural REP MOVSB order, so it is
                // exact for any forward overlap (dest <= src). DF is clear per
                // the C ABI. Large moves (Vec::remove, buffer shifts) no longer
                // pay one volatile load/store pair per byte.
                core::arch::asm!(
                    "rep movsb",
                    inout("rdi") dest => _,
                    inout("rsi") src => _,
                    inout("rcx") len => _,
                    options(nostack, preserves_flags),
                );
                return dest;
            }
            if cfg!(target_arch = "x86_64") && (8..32).contains(&len) {
                copy_8_to_31(dest, src, len);
                return dest;
            }
            let mut index = 0;
            while index < len {
                let byte = ptr::read_volatile(src.add(index));
                ptr::write_volatile(dest.add(index), byte);
                index += 1;
            }
        } else {
            if cfg!(target_arch = "x86_64") && (8..32).contains(&len) {
                copy_8_to_31(dest, src, len);
                return dest;
            }
            let mut index = len;
            while index != 0 {
                index -= 1;
                let byte = ptr::read_volatile(src.add(index));
                ptr::write_volatile(dest.add(index), byte);
            }
        }
    }
    dest
}

#[no_mangle]
pub unsafe extern "C" fn memcmp(lhs: *const u8, rhs: *const u8, len: usize) -> i32 {
    if lhs == rhs || len == 0 || lhs.is_null() || rhs.is_null() {
        return 0;
    }
    let mut offset = 0;
    while len - offset >= 8 {
        let a = ptr::read_unaligned(lhs.add(offset).cast::<u64>());
        let b = ptr::read_unaligned(rhs.add(offset).cast::<u64>());
        if a != b {
            #[cfg(target_endian = "little")]
            {
                let byte_idx = ((a ^ b).trailing_zeros() >> 3) as usize;
                let la = *lhs.add(offset + byte_idx);
                let rb = *rhs.add(offset + byte_idx);
                return (la as i32) - (rb as i32);
            }
            #[cfg(target_endian = "big")]
            {
                break;
            }
        }
        offset += 8;
    }
    while offset < len {
        let left = *lhs.add(offset);
        let right = *rhs.add(offset);
        if left != right {
            return (left as i32) - (right as i32);
        }
        offset += 1;
    }
    0
}

#[no_mangle]
pub extern "C" fn _Unwind_Resume() -> ! {
    syscall::exit_group(101)
}

/// Parsed view of the bootstrap heap auxv pair handed to the service by the
/// kernel. `base == 0` means the kernel did not pre-map a heap (e.g. a normal
/// dynamic-linked service that happened to depend on this crate); the
/// allocator falls back to lazy `mmap` in that case.
#[derive(Clone, Copy, Debug, Default)]
pub struct BootstrapHeap {
    pub base: usize,
    pub len: usize,
}

unsafe fn parse_initial_stack(stack_ptr: *const u64) -> BootstrapHeap {
    // SystemV AMD64 ABI initial stack layout (per Linux):
    //   [rsp]      = argc
    //   [rsp+8..]  = argv[0..argc], NULL
    //                envp[..], NULL
    //                auxv[..], { AT_NULL, 0 }
    let argc = ptr::read(stack_ptr) as usize;
    let mut cursor = stack_ptr.add(1 + argc + 1);
    // Skip envp until NULL.
    while ptr::read(cursor) != 0 {
        cursor = cursor.add(1);
    }
    cursor = cursor.add(1);

    let mut bootstrap = BootstrapHeap::default();
    loop {
        let key = ptr::read(cursor);
        let value = ptr::read(cursor.add(1));
        if key == AT_NULL {
            break;
        }
        if key == AT_RUSTOS_BOOTSTRAP_HEAP_BASE {
            bootstrap.base = value as usize;
        } else if key == AT_RUSTOS_BOOTSTRAP_HEAP_LEN {
            bootstrap.len = value as usize;
        }
        cursor = cursor.add(2);
    }
    bootstrap
}

#[cfg(test)]
mod tests {
    #[test]
    fn small_copies_are_exact_for_disjoint_and_overlapping_ranges() {
        for len in 0..40_usize {
            for dst_off in 0..12_usize {
                for src_off in 0..12_usize {
                    // Overlapping move inside one buffer, both directions.
                    let mut buf: [u8; 96] = core::array::from_fn(|i| i as u8 ^ 0x5a);
                    let mut expected = buf;
                    expected.copy_within(src_off..src_off + len, dst_off);
                    let base = buf.as_mut_ptr();
                    unsafe { super::memmove(base.add(dst_off), base.add(src_off), len) };
                    assert_eq!(buf, expected, "memmove len={len} {src_off}->{dst_off}");

                    // Disjoint copy: guard bytes around the destination survive.
                    let src: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1));
                    let mut dst = [0xee_u8; 64];
                    unsafe { super::memcpy(dst.as_mut_ptr().add(dst_off), src.as_ptr().add(src_off), len) };
                    let mut want = [0xee_u8; 64];
                    want[dst_off..dst_off + len].copy_from_slice(&src[src_off..src_off + len]);
                    assert_eq!(dst, want, "memcpy len={len} {src_off}->{dst_off}");
                }
            }
        }
    }

    #[test]
    fn memcmp_handles_unaligned_and_multiword_differences() {
        let a = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
        let mut b = a;
        assert_eq!(unsafe { super::memcmp(a.as_ptr(), b.as_ptr(), a.len()) }, 0);
        assert_eq!(unsafe { super::memcmp(a.as_ptr(), b.as_ptr(), 0) }, 0);
        for diff_idx in [0, 3, 7, 8, 12, 15, 16] {
            b[diff_idx] = a[diff_idx] + 5;
            assert!(unsafe { super::memcmp(a.as_ptr(), b.as_ptr(), a.len()) } < 0);
            assert!(unsafe { super::memcmp(b.as_ptr(), a.as_ptr(), a.len()) } > 0);
            // Unaligned offset +1
            if diff_idx >= 1 {
                assert!(
                    unsafe { super::memcmp(a[1..].as_ptr(), b[1..].as_ptr(), a.len() - 1) } < 0
                );
            }
            b[diff_idx] = a[diff_idx];
        }
    }
}
