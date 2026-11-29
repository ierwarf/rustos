//! Bootstrap Linux memory syscalls before the MM broker is reachable.
//!
//! - **Owner:** `kernel-compat` owns the bootstrap `mmap`/`mprotect`/`munmap`/
//!   `brk` envelope; `kernel-mm` owns the page-table mechanism it calls.
//! - **Boundary:** Addresses, lengths, protections, and flags arrive from an
//!   untrusted guest and are canonicalized before any address-space call.
//! - **Lifecycle:** Validate and align the request, resolve or reserve the
//!   range, replace an existing `MAP_FIXED` range by unmapping it first, then
//!   publish the mapping and advance the cursor.
//! - **Concurrency:** Every address-space edit runs inside the current
//!   process-state critical section; no mapping decision is made outside it.
//! - **Failure:** A refused unmap, a reservation conflict, or an allocation
//!   shortfall returns a Linux errno and leaves the prior address space intact.
//! - **Forbidden:** No discarded address-space result, no guest-selected
//!   frame, no unauthorized W+X protection, and no partial range left published on error.
//! - **Service heap growth:** vfsd's hint-free anonymous RW `mmap` (the service
//!   allocator's only growth request) is mapped here directly, never through
//!   syscalld: syscalld's mapping broker blocks on vfsd (`FILE_IDENTITY`,
//!   `PREAD64`) while vfsd's single receiver may be growing its heap, a cycle
//!   with no timeout that stalled every Chrome thread.
//! - **Evidence:** `memory-map`.

use core::mem::size_of;

use x86_64::VirtAddr;

use crate::memory::PageTableFlags;
use crate::user::handles::{KernelHandle, RemoteVfsHandleKind};

use super::*;

const PAGE_SIZE: u64 = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SigaltstackRequestExtra {
    has_new: u8,
    _pad: [u8; 7],
    new_ss_sp: u64,
    new_ss_size: u64,
    new_ss_flags: u32,
    _pad2: [u8; 4],
}

pub(super) fn syscall_linux_madvise(start: u64, user_len: u64, advice: u64) -> u64 {
    match advice {
        linux_abi::MADV_POPULATE_READ => {
            return mm_query_ops::syscall_linux_madvise_populate(start, user_len, false);
        }
        linux_abi::MADV_POPULATE_WRITE => {
            return mm_query_ops::syscall_linux_madvise_populate(start, user_len, true);
        }
        linux_abi::MADV_DONTNEED => {
            return mm_query_ops::syscall_linux_madvise_dontneed(start, user_len, false);
        }
        linux_abi::MADV_DONTNEED_LOCKED => {
            return mm_query_ops::syscall_linux_madvise_dontneed(start, user_len, true);
        }
        linux_abi::MADV_FREE => {
            return mm_query_ops::syscall_linux_madvise_free(start, user_len);
        }
        _ => {}
    }
    let mut request = new_syscalld_request(SYSCALL_OFFLOAD_OP_LINUX_MADVISE);
    request.arg0 = start;
    request.arg1 = user_len;
    request.flags = advice;
    linux_unit_result(call_syscalld_empty(&request))
}

pub(super) fn syscall_linux_sigaltstack(stack_ptr: u64, old_stack_ptr: u64) -> u64 {
    const SIGALTSTACK_WIRE_SIZE: usize = 24; // ss_sp + ss_flags + (pad) + ss_size
    linux_unit_result((|| {
        let mut request = new_procd_request(rustos_user_abi::syscall::PROCD_OP_SIGALTSTACK);
        let mut extra = SigaltstackRequestExtra::default();
        // sigaltstack is per Linux thread. Treating a missing thread state as
        // a disabled stack would manufacture a valid-looking ABI response.
        let old_stack = multitask::current_linux_thread_state()
            .map(|state| state.signal_stack)
            .ok_or(LINUX_EINVAL)?;
        if stack_ptr != 0 {
            if old_stack.flags & linux_abi::SS_ONSTACK != 0 {
                return Err(LINUX_EPERM);
            }
            let mut buf = [0_u8; SIGALTSTACK_WIRE_SIZE];
            read_user_bytes(stack_ptr, &mut buf)?;
            let ss_sp = u64::from_le_bytes(buf[0..8].try_into().unwrap());
            let ss_flags = i32::from_le_bytes(buf[8..12].try_into().unwrap());
            let ss_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
            extra.has_new = 1;
            extra.new_ss_sp = ss_sp;
            extra.new_ss_flags = ss_flags as u32;
            extra.new_ss_size = ss_size;
        }
        if old_stack_ptr != 0 {
            validate_user_write(old_stack_ptr, SIGALTSTACK_WIRE_SIZE)?;
            request.flags |= 0x1;
        }
        // SAFETY: `SigaltstackRequestExtra` is `repr(C)` and spells out both of its
        // padding runs as `_pad` fields, so every byte in `size_of` is a named
        // field that `Default` and the assignments above initialized. The slice
        // borrows `extra`, which outlives `copy_struct_into_payload` below.
        let _ = core::mem::size_of::<SigaltstackRequestExtra>();
        copy_struct_into_payload(&mut request.payload, &mut request.payload_len, &extra)?;

        let response = call_procd(&request)?;
        if response.status != 0 {
            return Err(response.status.unsigned_abs() as i64);
        }
        if extra.has_new != 0 {
            let _ = multitask::with_current_user_process_and_linux_thread_state_mut(
                |_, _, _, _, linux_thread_state| {
                    let Some(state) = linux_thread_state.as_mut() else {
                        return;
                    };
                    state.signal_stack = if extra.new_ss_flags & linux_abi::SS_DISABLE != 0 {
                        linux_abi::LinuxSignalStack {
                            sp: 0,
                            flags: linux_abi::SS_DISABLE,
                            _pad: 0,
                            size: 0,
                        }
                    } else {
                        linux_abi::LinuxSignalStack {
                            sp: extra.new_ss_sp,
                            // SS_ONSTACK is a kernel-reported status bit, never stored from input.
                            flags: extra.new_ss_flags & !linux_abi::SS_ONSTACK,
                            _pad: 0,
                            size: extra.new_ss_size,
                        }
                    };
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
        } else if response.payload_len != 0 {
            return Err(LINUX_EINVAL);
        }
        Ok(())
    })())
}

pub(super) fn syscall_linux_brk(addr: u64) -> u64 {
    let response = match call_syscalld_fast_mem(SYSCALL_OFFLOAD_OP_LINUX_BRK, addr, 0, 0, 0, 0, 0) {
        Ok(response) => response,
        Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_LINUX_SYSCALLD) => {
            return bootstrap_brk(addr);
        }
        Err(_) => return 0,
    };
    if response.payload_len as usize != size_of::<u64>() {
        return 0;
    }
    let mut bytes = [0_u8; size_of::<u64>()];
    bytes.copy_from_slice(&response.payload[..size_of::<u64>()]);
    u64::from_le_bytes(bytes)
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

/// Whether this `mmap` may wait on vfsd/storaged inside syscalld (a descriptor
/// naming a remote file) and so travels as the deadline-bearing frame that
/// syscalld runs on a SLOW executor instead of its policy receive thread.
///
/// A process holding vfsd's policy capability keeps the compact frame: vfsd must
/// never wait on syscalld for a mapping that syscalld would resolve through
/// vfsd. The classification is only a routing hint; syscalld describes the
/// descriptor itself and the commit re-validates it.
fn mmap_waits_on_storage(flags: u64, fd: u64) -> bool {
    if flags & linux_abi::MAP_ANONYMOUS != 0 {
        return false;
    }
    if ipc_ops::current_process_has_service_capability(ServiceCapability::VfsPolicy) {
        return false;
    }
    multitask::with_current_user_process_state_mut(|_, _, state| {
        state.handles().get_entry(fd).is_some_and(|entry| {
            matches!(
                entry.handle(),
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File
            )
        })
    })
    .unwrap_or(false)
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
        if prot & linux_abi::PROT_WRITE != 0 && prot & linux_abi::PROT_EXEC != 0
            && linux_mmap_mapping_type(linux_mmap_effective_flags(flags)) != linux_abi::MAP_PRIVATE {
            return Err(LINUX_EACCES);
        }
        if is_plain_anonymous_heap_growth(requested_addr, prot, flags, fd, offset)
            && ipc_ops::current_process_has_service_capability(ServiceCapability::VfsPolicy)
        {
            // vfsd's single receive thread grows its heap while serving a request,
            // and syscalld's single receive thread can be inside a vfsd call (the
            // mapping broker's FILE_IDENTITY / PREAD64) at that moment. Routing this
            // `mmap` through syscalld would leave each waiting on the other forever,
            // so vfsd's plain anonymous heap growth is mapped by the kernel
            // directly; every other mapping vfsd makes still goes to syscalld.
            return bootstrap_mmap(requested_addr, user_len, prot, flags, fd, offset);
        }
        let response = match if mmap_waits_on_storage(flags, fd) {
            call_syscalld_file_map(requested_addr, user_len, prot as u32, flags, fd, offset)
        } else {
            call_syscalld_fast_mem(
                SYSCALL_OFFLOAD_OP_LINUX_MMAP,
                requested_addr,
                user_len,
                prot as u32,
                flags,
                fd,
                offset,
            )
        } {
            Ok(response) => response,
            Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_LINUX_SYSCALLD) => {
                return bootstrap_mmap(requested_addr, user_len, prot, flags, fd, offset);
            }
            Err(errno) => return Err(errno),
        };
        decode_exact_payload::<u64>(&response.payload, response.payload_len)
    })())
}

pub(super) fn syscall_linux_mprotect(start: u64, user_len: u64, prot: u64) -> u64 {
    if let Err(errno) = validate_current_exec_prot(prot) { return linux_errno(errno); }
    linux_unit_result(
        match call_syscalld_fast_mem(
            SYSCALL_OFFLOAD_OP_LINUX_MPROTECT,
            start,
            user_len,
            prot as u32,
            0,
            0,
            0,
        )
        .and_then(ensure_empty_fast_response)
        {
            Ok(()) => Ok(()),
            Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_LINUX_SYSCALLD) => {
                bootstrap_mprotect(start, user_len, prot)
            }
            Err(errno) => Err(errno),
        },
    )
}

pub(super) fn syscall_linux_munmap(start: u64, user_len: u64) -> u64 {
    linux_unit_result(
        match call_syscalld_fast_mem(SYSCALL_OFFLOAD_OP_LINUX_MUNMAP, start, user_len, 0, 0, 0, 0)
            .and_then(ensure_empty_fast_response)
        {
            Ok(()) => Ok(()),
            Err(_) if !ipc_ops::service_registered(linux_abi::IPC_SERVICE_LINUX_SYSCALLD) => {
                bootstrap_munmap(start, user_len)
            }
            Err(errno) => Err(errno),
        },
    )
}

// RING3-MIGRATION-REFERENCE START: syscalld/pagerd should own bootstrap Linux
// mmap/brk policy. Ring0 keeps pre-syscalld page-table mutation and initial
// user address-space substrate only.
fn bootstrap_brk(addr: u64) -> u64 {
    let Some(result) = multitask::with_current_user_process_state_mut(|_, abi, process_state| {
        if abi != crate::user::abi::UserAbi::Linux {
            return 0;
        }
        let (brk_start, brk_mapped_end) = {
            let (address_space, linux_process_state) =
                process_state.address_space_and_linux_process_state_mut();
            let Some(state) = linux_process_state.as_mut() else {
                return 0;
            };
            if addr == 0 || addr < state.brk_start {
                return state.brk_current;
            }
            let Some(requested_mapped_end) = checked_align_up(addr, PAGE_SIZE) else {
                return state.brk_current;
            };
            if !state.can_grow_brk_to(requested_mapped_end) {
                return state.brk_current;
            }
            if requested_mapped_end > state.brk_mapped_end {
                let delta = requested_mapped_end - state.brk_mapped_end;
                let page_count = (delta / PAGE_SIZE) as usize;
                let flags = PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
                if address_space
                    .map_zeroed_user_pages_at(
                        VirtAddr::new(state.brk_mapped_end),
                        page_count,
                        flags,
                    )
                    .is_err()
                {
                    return state.brk_current;
                }
                state.brk_mapped_end = requested_mapped_end;
            }
            state.brk_current = addr;
            (state.brk_start, state.brk_mapped_end)
        };
        if let Some(memory_map) = process_state.linux_memory_map_mut() {
            memory_map.set_heap_range(brk_start, brk_mapped_end);
        }
        addr
    }) else {
        return 0;
    };
    result
}

fn bootstrap_mmap(
    requested_addr: u64,
    user_len: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> Result<u64, i64> {
    let flags = linux_mmap_effective_flags(flags);
    if offset != 0 || !linux_mmap_fd_is_anonymous(fd) {
        return Err(LINUX_EINVAL);
    }
    if flags & linux_abi::MAP_ANONYMOUS == 0
        || linux_mmap_mapping_type(flags) != linux_abi::MAP_PRIVATE
    {
        return Err(LINUX_EINVAL);
    }
    if prot & !(linux_abi::PROT_READ | linux_abi::PROT_WRITE | linux_abi::PROT_EXEC) != 0 {
        return Err(LINUX_EINVAL);
    }
    let fixed = flags & linux_abi::MAP_FIXED != 0;
    if fixed && (requested_addr == 0 || requested_addr & (PAGE_SIZE - 1) != 0) {
        return Err(LINUX_EINVAL);
    }
    let len = checked_align_up(user_len, PAGE_SIZE).ok_or(LINUX_ENOMEM)?;
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    let page_count = usize::try_from(len / PAGE_SIZE).map_err(|_| LINUX_EINVAL)?;
    let page_flags = linux_mmap_page_flags(prot);

    let Some(result) = multitask::with_current_user_process_state_mut(|_, abi, process_state| {
        if abi != crate::user::abi::UserAbi::Linux {
            return Err(LINUX_ENOSYS);
        }
        let mapped = {
            let (address_space, linux_process_state) =
                process_state.address_space_and_linux_process_state_mut();
            if !address_space.exec_memory_policy().permits(prot & linux_abi::PROT_WRITE != 0, prot & linux_abi::PROT_EXEC != 0) {
                return Err(LINUX_EACCES);
            }
            let Some(state) = linux_process_state.as_mut() else {
                return Err(LINUX_ENOSYS);
            };
            let start = if fixed {
                requested_addr
            } else {
                find_bootstrap_mmap_start(address_space, state, requested_addr, len)?
            };
            let end = checked_bootstrap_mapping_end(state, start, len)?;
            // The bootstrap mmap area lies wholly above the heap. A range that
            // starts inside the mapped heap would, for `MAP_FIXED`, unmap live
            // heap pages the brk state still counts as mapped (a straddling
            // range passed the old `end <=` test), so refuse any overlap.
            if start < state.brk_mapped_end {
                return Err(LINUX_ENOMEM);
            }
            if fixed {
                // `MAP_FIXED` is an implicit unmap of the target range, so a
                // refusal here means the range is still mapped and the mapping
                // below would either fail as an overlap or replace a leaf whose
                // frame nothing released. Discarding the result turned that
                // into a silent leak.
                // The all-or-nothing `unmap_user_bytes` answers `NotMapped` for
                // any hole in the range, and accepting that as success unmapped
                // nothing, so the mapping below then failed as an overlap. The
                // present-leaf form tolerates holes and still preflights
                // ownership before mutating.
                address_space
                    .unmap_present_user_pages_at(VirtAddr::new(start), (len / PAGE_SIZE) as usize)
                    .map_err(address_space_error_to_linux_errno)?;
                let _ = state.release_reserved_range(start, end);
            } else if state.has_reserved_overlap(start, end)
                || !address_space
                    .user_range_is_unmapped(VirtAddr::new(start), page_count)
                    .map_err(address_space_error_to_linux_errno)?
            {
                return Err(LINUX_ENOMEM);
            }
            let region = address_space
                .map_zeroed_user_pages_at(VirtAddr::new(start), page_count, page_flags)
                .map_err(address_space_error_to_linux_errno)?;
            state.mmap_next = state.mmap_next.max(region.end().as_u64());
            region.start.as_u64()
        };
        process_state.set_mapping_cursor(mapped.checked_add(len).ok_or(LINUX_ENOMEM)?);
        Ok(mapped)
    }) else {
        return Err(LINUX_ENOSYS);
    };
    result
}

fn bootstrap_mprotect(start: u64, user_len: u64, prot: u64) -> Result<(), i64> {
    if start & (PAGE_SIZE - 1) != 0 {
        return Err(LINUX_EINVAL);
    }
    let len = checked_align_up(user_len, PAGE_SIZE).ok_or(LINUX_EINVAL)?;
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    let flags = linux_mmap_page_flags(prot);
    let Some(result) = multitask::with_current_user_process_state_mut(|_, abi, process_state| {
        if abi != crate::user::abi::UserAbi::Linux {
            return Err(LINUX_ENOSYS);
        }
        process_state
            .address_space_mut()
            .protect_user_bytes(VirtAddr::new(start), len as usize, flags)
            .map_err(address_space_error_to_linux_errno)
    }) else {
        return Err(LINUX_ENOSYS);
    };
    result
}

fn bootstrap_munmap(start: u64, user_len: u64) -> Result<(), i64> {
    if start & (PAGE_SIZE - 1) != 0 {
        return Err(LINUX_EINVAL);
    }
    let len = checked_align_up(user_len, PAGE_SIZE).ok_or(LINUX_EINVAL)?;
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    let Some(result) = multitask::with_current_user_process_state_mut(|_, abi, process_state| {
        if abi != crate::user::abi::UserAbi::Linux {
            return Err(LINUX_ENOSYS);
        }
        // munmap of a range with holes is legal and unmaps the present pages;
        // the all-or-nothing `unmap_user_bytes` reported `NotMapped` for any
        // hole, which was then treated as success with nothing unmapped.
        process_state
            .address_space_mut()
            .unmap_present_user_pages_at(VirtAddr::new(start), (len / PAGE_SIZE) as usize)
            .map(|_| ())
            .map_err(address_space_error_to_linux_errno)
    }) else {
        return Err(LINUX_ENOSYS);
    };
    result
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

#[cfg(test)]
mod heap_growth_bypass_tests {
    use super::*;

    const RW: u64 = linux_abi::PROT_READ | linux_abi::PROT_WRITE;
    const ANON: u64 = linux_abi::MAP_PRIVATE | linux_abi::MAP_ANONYMOUS;

    #[test]
    fn only_the_service_allocator_request_shape_bypasses_syscalld() {
        assert!(is_plain_anonymous_heap_growth(0, RW, ANON, u64::MAX, 0));
        assert!(is_plain_anonymous_heap_growth(0, RW, ANON, u32::MAX as u64, 0));
        // A hint, a fixed address, a file, a shared mapping, executable or
        // read-only protections each keep syscalld's policy in the path.
        assert!(!is_plain_anonymous_heap_growth(0x1000, RW, ANON, u64::MAX, 0));
        assert!(!is_plain_anonymous_heap_growth(0, RW, ANON | linux_abi::MAP_FIXED, u64::MAX, 0));
        assert!(!is_plain_anonymous_heap_growth(0, RW, ANON, 3, 0));
        assert!(!is_plain_anonymous_heap_growth(0, RW, ANON, u64::MAX, 4096));
        assert!(!is_plain_anonymous_heap_growth(
            0,
            RW,
            linux_abi::MAP_SHARED | linux_abi::MAP_ANONYMOUS,
            u64::MAX,
            0
        ));
        assert!(!is_plain_anonymous_heap_growth(
            0,
            RW | linux_abi::PROT_EXEC,
            ANON,
            u64::MAX,
            0
        ));
        assert!(!is_plain_anonymous_heap_growth(0, linux_abi::PROT_READ, ANON, u64::MAX, 0));
    }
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
        // Both MAP_FIXED and nonfixed hint admission use this before touching
        // page tables, even though the guard itself has no present PTE.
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

/// The exact request shape `rustos_svc_runtime::syscall::mmap_anonymous` issues:
/// a hint-free, private, anonymous, read-write mapping. Nothing else may take
/// the syscalld bypass.
fn is_plain_anonymous_heap_growth(
    requested_addr: u64,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: u64,
) -> bool {
    requested_addr == 0
        && offset == 0
        && linux_mmap_fd_is_anonymous(fd)
        && prot == linux_abi::PROT_READ | linux_abi::PROT_WRITE
        && linux_mmap_effective_flags(flags) == linux_abi::MAP_PRIVATE | linux_abi::MAP_ANONYMOUS
}

fn linux_mmap_fd_is_anonymous(fd: u64) -> bool {
    fd == u64::MAX || fd == u32::MAX as u64
}

fn linux_mmap_effective_flags(flags: u64) -> u64 {
    flags & !(linux_abi::MAP_DENYWRITE | linux_abi::MAP_EXECUTABLE)
}

fn linux_mmap_mapping_type(flags: u64) -> u64 {
    flags & linux_abi::MAP_TYPE
}

fn linux_mmap_page_flags(prot: u64) -> PageTableFlags {
    let mut flags = PageTableFlags::empty();
    if prot & linux_abi::PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if prot & linux_abi::PROT_EXEC == 0 {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

fn checked_align_up(value: u64, align: u64) -> Option<u64> {
    debug_assert!(align.is_power_of_two());
    let mask = align.checked_sub(1)?;
    Some(value.checked_add(mask)? & !mask)
}
// RING3-MIGRATION-REFERENCE END: syscalld/pagerd-owned bootstrap memory policy.
