//! Linux memory and signal-stack entrypoints plus the bootstrap heap placer.
//!
//! - **Owner:** `kernel-compat` validates the Linux envelope, `mm_direct_ops`
//!   executes direct mapping operations, and `kernel-mm` owns the page tables.
//! - **Boundary:** Caller protections are untrusted, including W+X requests.
//! - **Lifecycle:** Direct syscalls use the current MM; the core-service heap
//!   placer remains used by the bootstrap offload dispatcher.
//! - **Concurrency:** Mapping edits and bootstrap reservation checks use the
//!   corresponding MM transaction or process-state guard.
//! - **Failure:** Propagate range, protection, and mapping errors to the caller.
//! - **Forbidden:** No reintroduction of a synchronous syscalld call during its
//!   own heap growth, nor a bypass of the address-space W+X policy.
//! - **Evidence:** `memory-map` and the bootstrap stack-guard test below.

use x86_64::VirtAddr;

use super::*;

const PAGE_SIZE: u64 = 4096;
const LINUX_MINSIGSTKSZ: u64 = 2048;

pub(super) fn syscall_linux_madvise(start: u64, user_len: u64, advice: u64) -> u64 {
    mm_direct_ops::direct_madvise(start, user_len, advice)
}

pub(super) fn syscall_linux_sigaltstack(stack_ptr: u64, old_stack_ptr: u64) -> u64 {
    const SIGALTSTACK_WIRE_SIZE: usize = 24; // ss_sp + ss_flags + (pad) + ss_size
    linux_unit_result((|| {
        // sigaltstack is per Linux thread. Treating a missing thread state as
        // a disabled stack would manufacture a valid-looking ABI response.
        let old_stack = multitask::current_linux_thread_state()
            .map(|state| state.signal_stack)
            .ok_or(LINUX_EINVAL)?;
        let new_stack = if stack_ptr != 0 {
            if old_stack.flags & linux_abi::SS_ONSTACK != 0 {
                return Err(LINUX_EPERM);
            }
            let mut buf = [0_u8; SIGALTSTACK_WIRE_SIZE];
            read_user_bytes(stack_ptr, &mut buf)?;
            let ss_sp_bytes: [u8; 8] = buf
                .get(0..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let ss_flags_bytes: [u8; 4] = buf
                .get(8..12)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let ss_size_bytes: [u8; 8] = buf
                .get(16..24)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let ss_sp = u64::from_le_bytes(ss_sp_bytes);
            let ss_flags = i32::from_le_bytes(ss_flags_bytes) as u32;
            let ss_size = u64::from_le_bytes(ss_size_bytes);
            let mode = ss_flags & !linux_abi::SS_AUTODISARM;
            if !matches!(mode, 0 | linux_abi::SS_ONSTACK | linux_abi::SS_DISABLE)
                || (mode == linux_abi::SS_DISABLE && ss_flags & linux_abi::SS_AUTODISARM != 0)
            {
                return Err(LINUX_EINVAL);
            }
            if mode != linux_abi::SS_DISABLE && ss_size < LINUX_MINSIGSTKSZ {
                return Err(LINUX_ENOMEM);
            }
            Some(if ss_flags & linux_abi::SS_DISABLE != 0 {
                linux_abi::LinuxSignalStack {
                    sp: 0,
                    flags: linux_abi::SS_DISABLE,
                    _pad: 0,
                    size: 0,
                }
            } else {
                linux_abi::LinuxSignalStack {
                    sp: ss_sp,
                    // SS_ONSTACK is a report-only bit that only the kernel knows.
                    flags: ss_flags & linux_abi::SS_AUTODISARM,
                    _pad: 0,
                    size: ss_size,
                }
            })
        } else {
            None
        };
        if old_stack_ptr != 0 {
            validate_user_write(old_stack_ptr, SIGALTSTACK_WIRE_SIZE)?;
        }
        if let Some(stack) = new_stack {
            let _ = multitask::with_current_user_process_and_linux_thread_state_mut(
                |_, _, _, _, linux_thread_state| {
                    if let Some(state) = linux_thread_state.as_mut() {
                        state.signal_stack = stack;
                    }
                },
            );
        }
        if old_stack_ptr != 0 {
            let mut out = [0_u8; SIGALTSTACK_WIRE_SIZE];
            let old_flags = if old_stack.size == 0 {
                linux_abi::SS_DISABLE
            } else {
                old_stack.flags
            };
            out[0..8].copy_from_slice(&old_stack.sp.to_le_bytes());
            out[8..12].copy_from_slice(&old_flags.to_le_bytes());
            out[16..24].copy_from_slice(&old_stack.size.to_le_bytes());
            write_user_bytes(old_stack_ptr, &out)?;
        }
        Ok(())
    })())
}

pub(super) fn syscall_linux_brk(addr: u64) -> u64 {
    mm_direct_ops::direct_brk(addr)
}

fn validate_current_exec_prot(prot: u64) -> Result<(), i64> {
    if prot & !(linux_abi::PROT_READ | linux_abi::PROT_WRITE | linux_abi::PROT_EXEC) != 0 {
        return Err(LINUX_EINVAL);
    }
    if prot & linux_abi::PROT_WRITE != 0 && prot & linux_abi::PROT_EXEC != 0 {
        let allowed = multitask::with_current_user_process_state_mut(|_, _, state| {
            state.address_space().exec_memory_policy().permits(true, true)
        }).ok_or(LINUX_ESRCH)?;
        if !allowed { return Err(LINUX_EACCES); }
    }
    Ok(())
}

pub(super) fn syscall_linux_mmap(
    requested_addr: u64,
    user_len: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> u64 {
    linux_result((|| {
        validate_current_exec_prot(prot)?;
        if prot & linux_abi::PROT_WRITE != 0
            && prot & linux_abi::PROT_EXEC != 0
            && linux_mmap_mapping_type(linux_mmap_effective_flags(flags)) != linux_abi::MAP_PRIVATE
        {
            return Err(LINUX_EACCES);
        }
        mm_direct_ops::direct_mmap(requested_addr, user_len, prot, flags, fd, offset)
    })())
}

pub(super) fn syscall_linux_mprotect(start: u64, user_len: u64, prot: u64) -> u64 {
    if let Err(errno) = validate_current_exec_prot(prot) {
        return linux_errno(errno);
    }
    linux_unit_result(mm_direct_ops::direct_mprotect(start, user_len, prot))
}

pub(super) fn syscall_linux_munmap(start: u64, user_len: u64) -> u64 {
    linux_unit_result(mm_direct_ops::direct_munmap(start, user_len))
}

pub(super) fn find_bootstrap_mmap_start(
    address_space: &paging::ProcessAddressSpace,
    state: &linux_abi::LinuxProcessState,
    requested_addr: u64,
    len: u64,
) -> Result<u64, i64> {
    let mut start = if requested_addr == 0 {
        checked_align_up(state.mmap_next, PAGE_SIZE).ok_or(LINUX_ENOMEM)?
    } else {
        checked_align_up(requested_addr, PAGE_SIZE).ok_or(LINUX_ENOMEM)?
    };
    loop {
        let end = checked_bootstrap_mapping_end(state, start, len)?;
        let page_count = usize::try_from(len / PAGE_SIZE).map_err(|_| LINUX_ENOMEM)?;
        let overlaps_mapped = !address_space
            .user_range_is_unmapped(VirtAddr::new(start), page_count)
            .map_err(address_space_error_to_linux_errno)?;
        if !overlaps_mapped && !state.has_reserved_overlap(start, end) {
            return Ok(start);
        }
        start = checked_align_up(end, PAGE_SIZE).ok_or(LINUX_ENOMEM)?;
    }
}

fn checked_bootstrap_mapping_end(
    state: &linux_abi::LinuxProcessState,
    start: u64,
    len: u64,
) -> Result<u64, i64> {
    let end = start.checked_add(len).ok_or(LINUX_ENOMEM)?;
    if end > state.brk_limit() {
        return Err(LINUX_ENOMEM);
    }
    Ok(end)
}

fn linux_mmap_effective_flags(flags: u64) -> u64 {
    flags & !(linux_abi::MAP_DENYWRITE | linux_abi::MAP_EXECUTABLE)
}

fn linux_mmap_mapping_type(flags: u64) -> u64 {
    flags & linux_abi::MAP_TYPE
}

fn checked_align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let mask = align.checked_sub(1)?;
    Some(value.checked_add(mask)? & !mask)
}

#[cfg(test)]
mod aslr_tests {
    use super::*;

    #[test]
    fn bootstrap_mmap_refuses_the_randomized_permanent_stack_guard() {
        let stack_top = paging::USER_SPACE_END_EXCLUSIVE - 128 * 1024 * 1024;
        let guard = stack_top - rustos_user_abi::syscall::PROC_BROKER_STACK_RESERVE_BYTES;
        let state = linux_abi::LinuxProcessState {
            mapping_limit: guard,
            ..linux_abi::LinuxProcessState::default()
        };
        // Even though the guard has no present PTE, the bootstrap placer must
        // reject any range that extends beyond the layout's mapping limit.
        assert_eq!(
            checked_bootstrap_mapping_end(&state, guard, PAGE_SIZE),
            Err(LINUX_ENOMEM)
        );
        assert_eq!(
            checked_bootstrap_mapping_end(&state, guard - PAGE_SIZE, PAGE_SIZE),
            Ok(guard)
        );
        assert_eq!(
            checked_bootstrap_mapping_end(&state, guard - PAGE_SIZE, PAGE_SIZE * 2),
            Err(LINUX_ENOMEM)
        );
        assert!(!state.can_grow_brk_to(guard + PAGE_SIZE));
    }
}
