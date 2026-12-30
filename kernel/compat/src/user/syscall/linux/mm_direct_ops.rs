//! Direct Linux MM adapter (`mmap`, `mprotect`, `munmap`, `brk`, `mremap`, `madvise`).
//!
//! - **Owner:** compat owns the Linux envelope; kernel-ps/mm own VMA and PTE effects.
//! - **Boundary:** Retain exact process/MM authority before effects. Remote file
//!   identity, page-in and provider metadata remain subject to their owners.
//! - **Lifecycle:** Direct VMA edits use `MmOpGuard`; publish accounting and
//!   metadata for accepted effects and retire the guard. Advice and queries
//!   delegate to `mm_query_ops`.
//! - **Concurrency:** Do not carry the process-state lock across provider IPC;
//!   broker effects revalidate the process/MM generation at their commit edge.
//! - **Failure:** Reject stale targets, invalid flags and unsatisfied ranges;
//!   propagate checked broker errors and release the guard on every exit.
//! - **Forbidden:** No untrusted frame identity or writable-executable upgrade
//!   that bypasses address-space policy or backing protections.
//! - **Evidence:** `page-table-lifecycle`, `pager-vma-publication`, `core_memory`.

use alloc::vec::Vec;
use kernel_ps::api::{
    UserVma, UserVmaKind, MAX_USER_VMA_RECORDS, USER_VMA_SPLIT_HEADROOM,
};
use rustos_user_abi::syscall::{
    MM_BROKER_ABI_VERSION, MM_BROKER_FLAG_NO_STORAGE_WAIT, MM_BROKER_OP_MAP_ANON,
    MM_BROKER_OP_MAP_DEVICE_SHARED, MM_BROKER_OP_MAP_FILE_PRIVATE, MM_BROKER_OP_MAP_FILE_SHARED,
    MM_BROKER_OP_MAP_MEMFD_SHARED, MM_BROKER_OP_MOVE, MM_BROKER_OP_PREPARE_RESIDENT,
    MM_BROKER_OP_PROTECT, MM_BROKER_OP_UNMAP, MM_BROKER_STATUS_NOT_RESIDENT,
    MREMAP_SOURCE_ANON_PRIVATE, MREMAP_SOURCE_HAS_HOLES, RustosMmBrokerArgs,
};

use crate::user::handles::{KernelHandle, RemoteVfsHandleKind};

use super::mm_broker_ops::{execute_mm_bind_library, execute_mm_broker_op};
use super::mm_query_ops::{source_hint, validate_madvise_range, InlineList, MremapRequest, Span};
use super::mm_request_lease::MmTarget;
use super::*;

const PAGE_SIZE: u64 = 4096;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const MMAP_NEAR_ELF_RESERVE: u64 = 2 * 1024 * 1024 * 1024;
const LIBRARY_DEMAND_MIN_MAP_BYTES: u64 = PAGE_SIZE;
const FILE_MAP_REPREPARE_LIMIT: usize = 2;

struct MmOpGuard {
    retained: core::mem::ManuallyDrop<multitask::RetainedCurrentUserProcessState>,
    target: MmTarget,
}

fn wake_mm_op_waiters(retained: &multitask::RetainedCurrentUserProcessState) {
    let mut batch = [0_u64; 16];
    loop {
        let count = retained
            .try_with_process_state_mut(|state| state.drain_mm_op_waiters(&mut batch))
            .unwrap_or(0);
        if count == 0 {
            break;
        }
        for &tid in &batch[..count] {
            let _ = multitask::wake_task(tid);
        }
    }
}

impl MmOpGuard {
    fn acquire_with<R>(
        f: impl FnOnce(MmTarget, &mut multitask::UserProcessState) -> Result<R, i64>,
    ) -> Result<(Self, R), i64> {
        let retained = multitask::retain_current_user_process_state().ok_or(LINUX_ESRCH)?;
        // abi(guard): the operation exists for one personality only
        if retained.abi() != crate::user::abi::UserAbi::Linux {
            return Err(LINUX_ENOSYS);
        }
        let mut f = Some(f);
        loop {
            #[cfg(not(test))]
            let task_id = multitask::current_task_id();
            #[cfg(not(test))]
            let armed = task_id.is_some() && multitask::arm_block_current_task();

            let mut need_wake_waiters = false;
            let attempt = retained
                .try_with_process_state_mut(|state| {
                    if !state.try_begin_mm_op() {
                        #[cfg(not(test))]
                        if armed {
                            if let Some(tid) = task_id {
                                state.register_mm_op_waiter(tid);
                            }
                        }
                        return Ok(None);
                    }
                    #[cfg(not(test))]
                    if let Some(tid) = task_id {
                        state.unregister_mm_op_waiter(tid);
                    }
                    state.ensure_mmap_layout_initialized();
                    let Some((process_generation, mm_generation)) =
                        retained.live_identity_generations()
                    else {
                        state.finish_mm_op();
                        need_wake_waiters = true;
                        return Err(LINUX_ESRCH);
                    };
                    let target = MmTarget {
                        pid: retained.process_id(),
                        process_generation,
                        mm_generation,
                    };
                    let Some(callback) = f.take() else {
                        state.finish_mm_op();
                        need_wake_waiters = true;
                        return Err(LINUX_EIO);
                    };
                    match callback(target, state) {
                        Ok(value) => Ok(Some((target, value))),
                        Err(errno) => {
                            state.finish_mm_op();
                            need_wake_waiters = true;
                            Err(errno)
                        }
                    }
                });
            if need_wake_waiters {
                wake_mm_op_waiters(&retained);
            }
            let attempt = match attempt {
                Some(Ok(val)) => val,
                Some(Err(errno)) => {
                    #[cfg(not(test))]
                    if armed {
                        let _ = multitask::cancel_block_current_task();
                    }
                    return Err(errno);
                }
                None => {
                    #[cfg(not(test))]
                    if armed {
                        let _ = multitask::cancel_block_current_task();
                    }
                    return Err(LINUX_ESRCH);
                }
            };
            if let Some((target, value)) = attempt {
                #[cfg(not(test))]
                if armed {
                    let _ = multitask::cancel_block_current_task();
                }
                return Ok((
                    Self {
                        retained: core::mem::ManuallyDrop::new(retained),
                        target,
                    },
                    value,
                ));
            }
            #[cfg(not(test))]
            if armed {
                let res = multitask::commit_block_current_task_and_yield();
                if let Some(tid) = task_id {
                    let _ = retained.try_with_process_state_mut(|state| {
                        state.unregister_mm_op_waiter(tid);
                    });
                }
                if res.is_none() {
                    let _ = multitask::cancel_block_current_task();
                    return Err(LINUX_ESRCH);
                }
                continue;
            }
            multitask::yield_now();
        }
    }

    fn acquire() -> Result<Self, i64> {
        let (guard, ()) = Self::acquire_with(|_, _| Ok(()))?;
        Ok(guard)
    }

    fn target(&self) -> MmTarget {
        self.target
    }

    fn with_state<R>(&self, f: impl FnOnce(&multitask::UserProcessState) -> R) -> Result<R, i64> {
        self.retained.try_with_process_state(f).ok_or(LINUX_ESRCH)
    }

    fn with_state_mut<R>(
        &self,
        f: impl FnOnce(&mut multitask::UserProcessState) -> R,
    ) -> Result<R, i64> {
        self.retained
            .try_with_process_state_mut(f)
            .ok_or(LINUX_ESRCH)
    }

    fn finish_with(self, f: impl FnOnce(&mut multitask::UserProcessState)) {
        let mut this = core::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is wrapped in `ManuallyDrop` so `Drop` will not run,
        // and `this.retained` is taken exactly once here.
        let retained = unsafe { core::mem::ManuallyDrop::take(&mut this.retained) };
        let _ = retained.try_with_process_state_mut(|state| {
            f(state);
            state.finish_mm_op();
        });
        wake_mm_op_waiters(&retained);
    }
}

impl Drop for MmOpGuard {
    fn drop(&mut self) {
        // SAFETY: `drop` runs at most once, and `finish_with` suppresses `Drop`
        // via `ManuallyDrop::new(self)` before taking `self.retained`.
        let retained = unsafe { core::mem::ManuallyDrop::take(&mut self.retained) };
        let _ = retained.try_with_process_state_mut(|state| {
            state.finish_mm_op();
        });
        wake_mm_op_waiters(&retained);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MmapFdKind {
    File,
    Memfd,
    DisplaySurface,
    Device,
    DeviceBuffer,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MmapPlan {
    Reserved,
    Anonymous,
    AnonShared,
    FilePrivate,
    FileShared,
    MemfdShared,
    DeviceShared,
}

fn align_up_page(len: u64) -> Result<u64, i64> {
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    len.checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or(LINUX_ENOMEM)
}

fn validate_prot(prot: u64) -> Result<(), i64> {
    let allowed = linux_abi::PROT_READ | linux_abi::PROT_WRITE | linux_abi::PROT_EXEC;
    if prot & !allowed != 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

fn parse_mmap_sharing(flags: u64) -> Result<bool, i64> {
    match flags & linux_abi::MAP_TYPE {
        linux_abi::MAP_PRIVATE => Ok(false),
        linux_abi::MAP_SHARED => Ok(true),
        _ => Err(LINUX_EINVAL),
    }
}

fn classify_mmap_plan(
    anonymous: bool,
    shared: bool,
    prot_none: bool,
    writable: bool,
    fd_kind: Option<MmapFdKind>,
) -> Result<MmapPlan, i64> {
    match (anonymous, shared, fd_kind) {
        (true, _, None) if prot_none => Ok(MmapPlan::Reserved),
        (true, false, None) => Ok(MmapPlan::Anonymous),
        (true, true, None) => Ok(MmapPlan::AnonShared),
        (false, false, Some(MmapFdKind::File)) => Ok(MmapPlan::FilePrivate),
        (false, true, Some(MmapFdKind::File)) => Ok(MmapPlan::FileShared),
        (false, false, Some(MmapFdKind::Memfd)) if !writable => Ok(MmapPlan::MemfdShared),
        (false, false, Some(_)) => Err(LINUX_EINVAL),
        (false, true, Some(MmapFdKind::Memfd)) => Ok(MmapPlan::MemfdShared),
        (
            false,
            true,
            Some(MmapFdKind::DisplaySurface | MmapFdKind::Device | MmapFdKind::DeviceBuffer),
        ) => Ok(MmapPlan::DeviceShared),
        (false, true, Some(_)) => Err(LINUX_EACCES),
        _ => Err(LINUX_EINVAL),
    }
}

fn in_hint_window(user_range_end: u64, requested: u64) -> bool {
    requested != 0
        && requested >= paging::USER_SPACE_BASE.saturating_sub(MMAP_NEAR_ELF_RESERVE)
        && requested < user_range_end
}

fn range_below_ceiling(limit: u64, start: u64, len: u64) -> bool {
    start
        .checked_add(len)
        .is_some_and(|end| start >= paging::USER_SPACE_BASE && end <= limit)
}

fn broker_args(
    target: MmTarget,
    op: u16,
    addr: u64,
    len: u64,
    prot: u64,
    flags: u32,
    fd: u64,
    offset: u64,
) -> RustosMmBrokerArgs {
    RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op,
        target_pid: target.pid,
        addr,
        len,
        prot,
        flags,
        fd,
        offset,
        deadline_ns: 0,
        ..RustosMmBrokerArgs::default()
    }
}

fn find_free_region(
    guard: &MmOpGuard,
    target: MmTarget,
    requested: u64,
    len: u64,
    brk_mapped_end: u64,
    user_range_end: u64,
    first_candidate: Option<u64>,
) -> Result<u64, i64> {
    let lower_bound = if in_hint_window(user_range_end, requested) {
        paging::USER_SPACE_BASE
    } else {
        brk_mapped_end
            .max(paging::USER_SPACE_BASE)
            .checked_add(PAGE_SIZE - 1)
            .map(|v| v & !(PAGE_SIZE - 1))
            .ok_or(LINUX_ENOMEM)?
    };
    let expected = Some(target.expected());
    let first = match first_candidate {
        Some(addr) => Some(addr),
        None => guard.with_state(|ps| {
            ps.vmas()
                .next_fit_with_wrap(lower_bound, user_range_end, requested.max(lower_bound), len, PAGE_SIZE)
        })?,
    }
    .ok_or(LINUX_ENOMEM)?;
    let mut candidate = first;
    let mut wrapped = false;
    loop {
        let end = candidate.checked_add(len).ok_or(LINUX_ENOMEM)?;
        let conflict = multitask::first_user_mapping_conflict(target.pid, expected, candidate, end)
            .map_err(|_| LINUX_ENOMEM)?;
        let Some((c_start, c_end)) = conflict else {
            return Ok(candidate);
        };
        if c_start >= c_end
            || c_end <= candidate
            || c_start >= end
            || !c_start.is_multiple_of(PAGE_SIZE)
            || !c_end.is_multiple_of(PAGE_SIZE)
        {
            return Err(LINUX_EIO);
        }
        let next = guard
            .with_state(|ps| {
                ps.vmas()
                    .next_fit_with_wrap(lower_bound, user_range_end, c_end, len, PAGE_SIZE)
            })?
            .ok_or(LINUX_ENOMEM)?;
        if next <= candidate {
            if wrapped {
                return Err(LINUX_ENOMEM);
            }
            wrapped = true;
        }
        if wrapped && next >= first {
            return Err(LINUX_ENOMEM);
        }
        candidate = next;
    }
}

fn replace_fixed_range_after_prevalidation(
    guard: &MmOpGuard,
    target: MmTarget,
    start: u64,
    end: u64,
    new_kind: UserVmaKind,
) -> Result<(), i64> {
    let has_non_reserved = guard.with_state(|ps| {
        let vmas = ps.vmas();
        !vmas.is_covered(start, end)
            || vmas
                .overlapping(start, end)
                .any(|vma| vma.kind != UserVmaKind::Reserved)
    })?;
    if !has_non_reserved && new_kind == UserVmaKind::Reserved {
        guard.with_state_mut(|ps| {
            ps.vmas_mut().remove_range(start, end);
        })?;
        return Ok(());
    }
    if has_non_reserved {
        let args = broker_args(target, MM_BROKER_OP_UNMAP, start, end - start, 0, 0, u64::MAX, 0);
        execute_mm_broker_op(&args, target)?;
    }
    guard.with_state_mut(|ps| {
        ps.vmas_mut().remove_range(start, end);
    })?;
    Ok(())
}

pub(super) fn direct_brk(addr: u64) -> u64 {
    let Ok((guard, (brk_start, brk_current, brk_mapped_end, mmap_next, limit, has_overlap))) =
        MmOpGuard::acquire_with(|_, ps| {
            let linux = ps.linux_process_state().ok_or(LINUX_EINVAL)?;
            let requested_end = addr.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1));
            let has_overlap = requested_end.is_some_and(|end| {
                end > linux.brk_mapped_end
                    && ps.vmas().overlapping(linux.brk_mapped_end, end).next().is_some()
            });
            Ok((
                linux.brk_start,
                linux.brk_current,
                linux.brk_mapped_end,
                linux.mmap_next,
                linux.brk_limit(),
                has_overlap,
            ))
        })
    else {
        return 0;
    };
    let target = guard.target();
    if addr == 0 || addr < brk_start {
        return brk_current;
    }
    let Some(requested_end) = addr.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1)) else {
        return brk_current;
    };
    let brk_limit = limit.saturating_sub(0x20_0000);
    if requested_end > brk_limit || requested_end > mmap_next {
        return brk_current;
    }
    if requested_end > brk_mapped_end {
        if has_overlap {
            return brk_current;
        }
        let delta = requested_end - brk_mapped_end;
        if multitask::first_user_mapping_conflict(
            target.pid,
            Some(target.expected()),
            brk_mapped_end,
            requested_end,
        )
        .ok()
        .flatten()
        .is_some()
        {
            return brk_current;
        }
        let args = broker_args(
            target,
            MM_BROKER_OP_MAP_ANON,
            brk_mapped_end,
            delta,
            linux_abi::PROT_READ | linux_abi::PROT_WRITE,
            0,
            u64::MAX,
            0,
        );
        if execute_mm_broker_op(&args, target).is_err() {
            return brk_current;
        }
        guard.finish_with(|ps| {
            if let Some(linux) = ps.address_space_and_linux_process_state_mut().1.as_mut() {
                linux.brk_mapped_end = requested_end;
                linux.brk_current = addr;
                linux.mmap_next = mmap_next;
            }
            ps.upsert_linux_heap_vma();
            if let Some(map) = ps.linux_memory_map_mut() {
                map.set_heap_range(brk_start, requested_end);
            }
        });
        addr
    } else {
        if requested_end < brk_mapped_end {
            let args = broker_args(
                target,
                MM_BROKER_OP_UNMAP,
                requested_end,
                brk_mapped_end - requested_end,
                0,
                0,
                u64::MAX,
                0,
            );
            if execute_mm_broker_op(&args, target).is_err() {
                return brk_current;
            }
        }
        guard.finish_with(|ps| {
            ps.vmas_mut().remove_range(requested_end, brk_mapped_end);
            if let Some(linux) = ps.address_space_and_linux_process_state_mut().1.as_mut() {
                linux.brk_mapped_end = requested_end;
                linux.brk_current = addr;
                linux.mmap_next = mmap_next;
            }
            ps.upsert_linux_heap_vma();
            if let Some(map) = ps.linux_memory_map_mut() {
                map.set_heap_range(brk_start, requested_end);
            }
        });
        addr
    }
}

pub(super) fn direct_mmap(
    requested_addr: u64,
    user_len: u64,
    prot: u64,
    raw_flags: u64,
    fd: u64,
    offset: u64,
) -> Result<u64, i64> {
    let flags = raw_flags & !(linux_abi::MAP_DENYWRITE | linux_abi::MAP_EXECUTABLE);
    if flags & linux_abi::MAP_ANONYMOUS == 0 && !offset.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    let map_len = align_up_page(user_len)?;
    validate_prot(prot)?;
    let shared = parse_mmap_sharing(flags)?;
    let anonymous = flags & linux_abi::MAP_ANONYMOUS != 0;
    let fixed = flags & linux_abi::MAP_FIXED != 0;
    let noreplace = !fixed && flags & MAP_FIXED_NOREPLACE != 0;
    if (fixed || noreplace) && (requested_addr == 0 || !requested_addr.is_multiple_of(PAGE_SIZE)) {
        return Err(LINUX_EINVAL);
    }

    let (
        guard,
        (brk_mapped_end, mmap_next, user_range_end, fd_info, noreplace_overlap, free_candidate),
    ) = MmOpGuard::acquire_with(|_, ps| {
        let linux = ps.linux_process_state().ok_or(LINUX_EINVAL)?;
        if ps.vmas().len().saturating_add(1 + USER_VMA_SPLIT_HEADROOM) > MAX_USER_VMA_RECORDS {
            return Err(LINUX_ENOMEM);
        }
        let fd_info = if !anonymous {
            let entry = ps.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
            let kind = match entry.handle() {
                KernelHandle::RemoteVfs(r) if r.kind() == RemoteVfsHandleKind::File => {
                    MmapFdKind::File
                }
                KernelHandle::KernelVfs(r) if r.kind() == RemoteVfsHandleKind::File => {
                    MmapFdKind::File
                }
                KernelHandle::Kcov(k) if k.memfd().is_some() => MmapFdKind::Memfd,
                KernelHandle::Memfd(_) => MmapFdKind::Memfd,
                KernelHandle::DisplaySurface(_) => MmapFdKind::DisplaySurface,
                KernelHandle::DeviceBuffer(_) => MmapFdKind::DeviceBuffer,
                KernelHandle::Device(_) => MmapFdKind::Device,
                // A render node maps its buffer objects as device memory.
                KernelHandle::RemoteVfs(r) if crate::user::sysops::render_node::is_render_handle(r) =>
                {
                    MmapFdKind::Device
                }
                _ => MmapFdKind::Other,
            };
            Some((
                kind,
                entry.rights().allows_read(),
                entry.rights().allows_write(),
            ))
        } else {
            None
        };
        let noreplace_overlap = if noreplace {
            let end = requested_addr.checked_add(map_len).ok_or(LINUX_EEXIST)?;
            ps.vmas().overlapping(requested_addr, end).next().is_some()
        } else {
            false
        };
        let user_range_end = linux.brk_limit();
        let free_candidate = if !fixed && !noreplace {
            let (lower_bound, hint) = if in_hint_window(user_range_end, requested_addr) {
                let lower = paging::USER_SPACE_BASE;
                (lower, requested_addr.max(lower))
            } else {
                let lower = linux
                    .brk_mapped_end
                    .max(paging::USER_SPACE_BASE)
                    .checked_add(PAGE_SIZE - 1)
                    .map(|v| v & !(PAGE_SIZE - 1))
                    .ok_or(LINUX_ENOMEM)?;
                // A stream of mmap/munmap pairs otherwise leaves a growing
                // trail of empty page tables for every subsequent fork to scan.
                // This is a search hint only, never MAP_FIXED or VMA authority.
                let hint = if requested_addr == 0 && anonymous && !shared && prot != 0 {
                    ps.vacant_anonymous_hint().unwrap_or(linux.mmap_next)
                } else {
                    linux.mmap_next
                };
                (lower, hint)
            };
            ps.vmas()
                .next_fit_with_wrap(lower_bound, user_range_end, hint, map_len, PAGE_SIZE)
        } else {
            None
        };
        Ok((
            linux.brk_mapped_end,
            linux.mmap_next,
            user_range_end,
            fd_info,
            noreplace_overlap,
            free_candidate,
        ))
    })?;
    let target = guard.target();

    let fd_kind = fd_info.map(|(k, _, _)| k);
    let plan = classify_mmap_plan(
        anonymous,
        shared,
        prot == 0,
        prot & linux_abi::PROT_WRITE != 0,
        fd_kind,
    )?;
    if prot & linux_abi::PROT_WRITE != 0
        && prot & linux_abi::PROT_EXEC != 0
        && !matches!(plan, MmapPlan::Anonymous | MmapPlan::FilePrivate)
    {
        return Err(LINUX_EACCES);
    }
    if let Some((_, can_read, can_write)) = fd_info
        && matches!(
            plan,
            MmapPlan::FilePrivate | MmapPlan::FileShared | MmapPlan::MemfdShared
        )
        && (!can_read
            || (matches!(plan, MmapPlan::FileShared | MmapPlan::MemfdShared)
                && prot & linux_abi::PROT_WRITE != 0
                && !can_write))
    {
        return Err(LINUX_EACCES);
    }

    let addr = if fixed || noreplace {
        if noreplace {
            if noreplace_overlap {
                return Err(LINUX_EEXIST);
            }
            let end = requested_addr.checked_add(map_len).ok_or(LINUX_EEXIST)?;
            if multitask::first_user_mapping_conflict(
                target.pid,
                Some(target.expected()),
                requested_addr,
                end,
            )
            .map_err(|_| LINUX_ENOMEM)?
            .is_some()
            {
                return Err(LINUX_EEXIST);
            }
        }
        requested_addr
    } else {
        find_free_region(
            &guard,
            target,
            requested_addr,
            map_len,
            brk_mapped_end,
            user_range_end,
            Some(free_candidate.ok_or(LINUX_ENOMEM)?),
        )?
    };
    if !range_below_ceiling(user_range_end, addr, map_len) {
        return Err(LINUX_ENOMEM);
    }

    let (op, kind) = match plan {
        MmapPlan::Reserved => (0_u16, UserVmaKind::Reserved),
        MmapPlan::Anonymous => (MM_BROKER_OP_MAP_ANON, UserVmaKind::Anonymous),
        MmapPlan::AnonShared => (MM_BROKER_OP_MAP_MEMFD_SHARED, UserVmaKind::MemfdShared),
        MmapPlan::FilePrivate => (MM_BROKER_OP_MAP_FILE_PRIVATE, UserVmaKind::FilePrivate),
        MmapPlan::FileShared => (MM_BROKER_OP_MAP_FILE_SHARED, UserVmaKind::MemfdShared),
        MmapPlan::MemfdShared => (MM_BROKER_OP_MAP_MEMFD_SHARED, UserVmaKind::MemfdShared),
        MmapPlan::DeviceShared => (MM_BROKER_OP_MAP_DEVICE_SHARED, UserVmaKind::DeviceShared),
    };

    if fixed {
        replace_fixed_range_after_prevalidation(&guard, target, addr, addr + map_len, kind)?;
    }

    let use_cursor = !fixed && !noreplace && !in_hint_window(user_range_end, requested_addr);
    if plan == MmapPlan::Reserved {
        guard.finish_with(|ps| {
            ps.vmas_mut().insert_replacing(UserVma {
                start: addr,
                end: addr + map_len,
                prot,
                mmap_flags: flags,
                kind: UserVmaKind::Reserved,
            });
            if use_cursor {
                ps.advance_linux_mmap_next(addr + map_len);
            }
        });
        return Ok(addr);
    }

    let deadline_ns = if matches!(plan, MmapPlan::FilePrivate | MmapPlan::FileShared) {
        crate::arch::clock::monotonic_nanos().saturating_add(
            rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS.saturating_mul(1_000_000),
        )
    } else {
        0
    };

    if plan == MmapPlan::FilePrivate && prot & linux_abi::PROT_READ != 0 && offset.is_multiple_of(PAGE_SIZE) {
        let demand_len = if map_len >= LIBRARY_DEMAND_MIN_MAP_BYTES {
            map_len
        } else {
            0
        };
        let mut prepared = false;
        let mut outcome: Result<(), i64> = Err(LINUX_EIO);
        for attempt in 0..=FILE_MAP_REPREPARE_LIMIT {
            if attempt < FILE_MAP_REPREPARE_LIMIT {
                if let Ok(true) = execute_mm_bind_library(target, fd, demand_len, deadline_ns) {
                    let mut prep = broker_args(
                        target,
                        MM_BROKER_OP_PREPARE_RESIDENT,
                        0,
                        map_len,
                        0,
                        0,
                        fd,
                        offset,
                    );
                    prep.deadline_ns = deadline_ns;
                    prepared = execute_mm_broker_op(&prep, target).is_ok();
                }
            } else {
                prepared = false;
            }
            let mut commit_args = broker_args(target, op, addr, map_len, prot, 0, fd, offset);
            commit_args.deadline_ns = deadline_ns;
            if prepared {
                commit_args.flags |= MM_BROKER_FLAG_NO_STORAGE_WAIT;
            }
            match execute_mm_broker_op(&commit_args, target) {
                Ok(()) => {
                    outcome = Ok(());
                    break;
                }
                Err(errno)
                    if prepared && errno == i64::from(MM_BROKER_STATUS_NOT_RESIDENT) =>
                {
                    continue;
                }
                Err(errno) => {
                    outcome = Err(errno);
                    break;
                }
            }
        }
        if let Err(errno) = outcome {
            guard.finish_with(|ps| restore_mmap_next_in(ps, mmap_next));
            return Err(errno);
        }
    } else if plan == MmapPlan::AnonShared {
        let mut args = broker_args(target, op, addr, map_len, prot, 0, u64::MAX, 0);
        args.deadline_ns = deadline_ns;
        if let Err(errno) = super::mm_broker_ops::execute_mm_map_anon_shared(&args, target) {
            guard.finish_with(|ps| restore_mmap_next_in(ps, mmap_next));
            return Err(errno);
        }
    } else {
        let mut args = broker_args(target, op, addr, map_len, prot, 0, fd, offset);
        args.deadline_ns = deadline_ns;
        if let Err(errno) = execute_mm_broker_op(&args, target) {
            guard.finish_with(|ps| restore_mmap_next_in(ps, mmap_next));
            return Err(errno);
        }
    }

    guard.finish_with(|ps| {
        ps.vmas_mut().insert_replacing(UserVma {
            start: addr,
            end: addr + map_len,
            prot,
            mmap_flags: flags,
            kind,
        });
        if use_cursor {
            // The broker sets its cursor to the installed end. A reused gap
            // must not lower the high-water mark used by brk and other maps.
            ps.advance_linux_mmap_next(mmap_next.max(addr + map_len));
            if requested_addr == 0 && plan == MmapPlan::Anonymous {
                ps.note_automatic_anonymous_mapping(addr);
            }
        } else {
            ps.set_mapping_cursor(mmap_next);
        }
    });
    Ok(addr)
}

fn restore_mmap_next_in(ps: &mut multitask::UserProcessState, mmap_next: u64) {
    ps.set_mapping_cursor(mmap_next);
}

type ProtectSegments = InlineList<(u64, u64), 8>;

/// One ordered scan of the Linux record map. The broker still owns the
/// generation-bound PTE/VMA edits and authoritative backing/exec checks.
fn mprotect_plan<'a>(
    overlapping: impl Iterator<Item = &'a UserVma>,
    start: u64,
    end: u64,
    prot: u64,
) -> Result<(bool, ProtectSegments, ProtectSegments), i64> {
    let writable = prot & linux_abi::PROT_WRITE != 0;
    let executable = prot & linux_abi::PROT_EXEC != 0;
    let mut reserved = ProtectSegments::new((0, 0));
    let mut protect = ProtectSegments::new((0, 0));
    let mut covered = true;
    let mut cursor = start;
    for vma in overlapping {
        let sharing = vma.mmap_flags & linux_abi::MAP_TYPE;
        if writable
            && ((executable
                && (!matches!(
                    vma.kind,
                    UserVmaKind::Anonymous | UserVmaKind::Reserved | UserVmaKind::FilePrivate
                ) || sharing == linux_abi::MAP_SHARED))
                || (vma.kind == UserVmaKind::FilePrivate && sharing == linux_abi::MAP_SHARED)
                || (vma.kind == UserVmaKind::MemfdShared && sharing == linux_abi::MAP_PRIVATE))
        {
            return Err(LINUX_EACCES);
        }
        covered &= vma.start <= cursor;
        cursor = cursor.max(vma.end);
        let segment = (vma.start.max(start), vma.end.min(end));
        if vma.kind == UserVmaKind::Reserved {
            if prot != 0 {
                reserved.push(segment);
            }
        } else if covered {
            protect.push(segment);
        }
    }
    Ok((covered && cursor >= end, reserved, protect))
}

pub(super) fn direct_mprotect(start: u64, user_len: u64, prot: u64) -> Result<(), i64> {
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    let map_len = align_up_page(user_len)?;
    validate_prot(prot)?;
    let end = start.checked_add(map_len).ok_or(LINUX_EINVAL)?;

    let (guard, (covered, reserved_segments, protect_segments)) =
        MmOpGuard::acquire_with(|_, ps| {
            let vmas = ps.vmas();
            if vmas.len().saturating_add(USER_VMA_SPLIT_HEADROOM) > MAX_USER_VMA_RECORDS {
                return Err(LINUX_ENOMEM);
            }
            mprotect_plan(vmas.overlapping(start, end), start, end, prot)
        })?;
    let target = guard.target();

    for &(seg_start, seg_end) in reserved_segments.as_slice() {
        let args = broker_args(
            target,
            MM_BROKER_OP_MAP_ANON,
            seg_start,
            seg_end - seg_start,
            prot,
            0,
            u64::MAX,
            0,
        );
        execute_mm_broker_op(&args, target)?;
    }

    if covered {
        for &(seg_start, seg_end) in protect_segments.as_slice() {
            let args = broker_args(
                target,
                MM_BROKER_OP_PROTECT,
                seg_start,
                seg_end - seg_start,
                prot,
                0,
                u64::MAX,
                0,
            );
            execute_mm_broker_op(&args, target)?;
        }
    } else {
        let args = broker_args(target, MM_BROKER_OP_PROTECT, start, map_len, prot, 0, u64::MAX, 0);
        execute_mm_broker_op(&args, target)?;
    }

    guard.finish_with(|ps| {
        ps.vmas_mut().modify_range(start, end, |vma| {
            if vma.kind == UserVmaKind::Reserved && prot != 0 {
                vma.kind = UserVmaKind::Anonymous;
            }
            vma.prot = prot;
        });
    });
    Ok(())
}

pub(super) fn direct_munmap(start: u64, user_len: u64) -> Result<(), i64> {
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    let map_len = align_up_page(user_len)?;
    let end = start.checked_add(map_len).ok_or(LINUX_EINVAL)?;

    let guard = MmOpGuard::acquire()?;
    let target = guard.target();
    let args = broker_args(target, MM_BROKER_OP_UNMAP, start, map_len, 0, 0, u64::MAX, 0);
    execute_mm_broker_op(&args, target)?;
    guard.finish_with(|ps| {
        ps.vmas_mut().remove_range(start, end);
    });
    Ok(())
}

pub(super) fn direct_madvise(start: u64, user_len: u64, advice: u64) -> u64 {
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
        linux_abi::MADV_NORMAL
        | linux_abi::MADV_RANDOM
        | linux_abi::MADV_SEQUENTIAL
        | linux_abi::MADV_WILLNEED
        | linux_abi::MADV_HUGEPAGE
        | linux_abi::MADV_NOHUGEPAGE
        | linux_abi::MADV_DONTDUMP
        | linux_abi::MADV_DODUMP
        | linux_abi::MADV_COLD
        | linux_abi::MADV_PAGEOUT => {
            return match validate_madvise_range(start, user_len) {
                Ok(_) => 0,
                Err(errno) => linux_errno(errno),
            };
        }
        _ => return linux_errno(LINUX_EINVAL),
    }
}

pub(super) fn execute_direct_mremap(
    request: &MremapRequest,
    spans: &[Span],
) -> Result<u64, i64> {
    let hint = source_hint(spans, request.old_addr, request.old_addr + request.old_len);
    let guard = MmOpGuard::acquire()?;
    let target = guard.target();

    let (
        vma_count,
        brk_mapped_end,
        mmap_next,
        user_range_end,
        has_heap,
        recorded_anon,
        gaps,
        recorded_covered,
        ext_vma_overlap,
        ext_prot,
    ) = guard.with_state(|ps| {
        let linux = ps.linux_process_state().ok_or(LINUX_EINVAL)?;
        let vmas = ps.vmas();
        let old_addr = request.old_addr;
        let old_end = old_addr + request.old_len;
        let mut has_heap = false;
        let mut recorded_anon = true;
        let mut gaps = Vec::new();
        let mut cursor = old_addr;
        for vma in vmas.overlapping(old_addr, old_end) {
            if vma.start > cursor {
                gaps.push((cursor, vma.start));
            }
            cursor = cursor.max(vma.end);
            match vma.kind {
                UserVmaKind::Heap => has_heap = true,
                UserVmaKind::Anonymous | UserVmaKind::Reserved => {}
                _ => recorded_anon = false,
            }
        }
        if cursor < old_end {
            gaps.push((cursor, old_end));
        }
        let recorded_covered = vmas.is_covered(old_addr, old_end);
        let ext_vma_overlap = if request.new_len > request.old_len && request.fixed.is_none() {
            let ext_end = old_addr + request.new_len;
            vmas.overlapping(old_end, ext_end).next().is_some()
        } else {
            false
        };
        let ext_prot = match vmas.overlapping(old_end - 1, old_end).next() {
            Some(vma) => (vma.prot, vma.kind == UserVmaKind::Reserved),
            None => {
                let p = u64::from(hint & 7);
                (p, p == 0)
            }
        };
        Ok::<_, i64>((
            vmas.len(),
            linux.brk_mapped_end,
            linux.mmap_next,
            linux.brk_limit(),
            has_heap,
            recorded_anon,
            gaps,
            recorded_covered,
            ext_vma_overlap,
            ext_prot,
        ))
    })??;

    if vma_count.saturating_add(2 + USER_VMA_SPLIT_HEADROOM) > MAX_USER_VMA_RECORDS {
        return Err(LINUX_ENOMEM);
    }
    let old_addr = request.old_addr;
    let old_end = old_addr + request.old_len;

    for (gap_start, gap_end) in gaps {
        let mut c = gap_start;
        while c < gap_end {
            match multitask::first_user_mapping_conflict(target.pid, Some(target.expected()), c, gap_end) {
                Ok(Some((s, e))) if s <= c && e > c => c = e,
                Ok(_) => return Err(LINUX_EFAULT),
                Err(_) => return Err(LINUX_EFAULT),
            }
        }
    }

    let kernel_vouches =
        hint & MREMAP_SOURCE_ANON_PRIVATE != 0 && hint & MREMAP_SOURCE_HAS_HOLES == 0;
    let anonymous = recorded_anon && (recorded_covered || kernel_vouches);

    if request.fixed.is_none() && request.new_len == request.old_len {
        return Ok(old_addr);
    }
    if has_heap {
        return Err(LINUX_ENOMEM);
    }

    let (prot, reserved) = ext_prot;
    let ext_kind = if reserved {
        UserVmaKind::Reserved
    } else {
        UserVmaKind::Anonymous
    };

    if request.fixed.is_none() && request.new_len < request.old_len {
        let drop_start = old_addr + request.new_len;
        let args = broker_args(
            target,
            MM_BROKER_OP_UNMAP,
            drop_start,
            old_end - drop_start,
            0,
            0,
            u64::MAX,
            0,
        );
        execute_mm_broker_op(&args, target)?;
        let _ = multitask::with_current_user_process_state_mut(|_, _, ps| {
            ps.vmas_mut().remove_range(drop_start, old_end);
        });
        return Ok(old_addr);
    }

    if let None = request.fixed {
        if !anonymous {
            return Err(LINUX_ENOMEM);
        }
        let extension_free = !ext_vma_overlap
            && range_below_ceiling(user_range_end, old_addr, request.new_len)
            && matches!(
                multitask::first_user_mapping_conflict(
                    target.pid,
                    Some(target.expected()),
                    old_end,
                    old_addr + request.new_len,
                ),
                Ok(None)
            );
        if extension_free {
            let ext_len = request.new_len - request.old_len;
            if !reserved {
                let args = broker_args(
                    target,
                    MM_BROKER_OP_MAP_ANON,
                    old_end,
                    ext_len,
                    prot,
                    0,
                    u64::MAX,
                    0,
                );
                execute_mm_broker_op(&args, target).inspect_err(|_| {
                    let _ = guard.with_state_mut(|ps| restore_mmap_next_in(ps, mmap_next));
                })?;
            }
            guard.with_state_mut(|ps| {
                ps.vmas_mut().insert_replacing(UserVma {
                    start: old_end,
                    end: old_end + ext_len,
                    prot,
                    mmap_flags: linux_abi::MAP_PRIVATE | linux_abi::MAP_ANONYMOUS,
                    kind: ext_kind,
                });
                ps.advance_linux_mmap_next(old_end + ext_len);
            })?;
            return Ok(old_addr);
        }
        if !request.may_move {
            return Err(LINUX_ENOMEM);
        }
    }

    if request.new_len > request.old_len && !anonymous {
        return Err(LINUX_ENOMEM);
    }

    let moved_len = request.old_len.min(request.new_len);
    let extension_len = request.new_len.saturating_sub(request.old_len);
    let total = moved_len + extension_len;
    let destination = match request.fixed {
        Some(dest) => dest,
        None => {
            let candidate = guard.with_state(|ps| {
                let lower = brk_mapped_end
                    .max(paging::USER_SPACE_BASE)
                    .checked_add(PAGE_SIZE - 1)
                    .map(|v| v & !(PAGE_SIZE - 1))?;
                ps.vmas()
                    .next_fit_with_wrap(lower, user_range_end, mmap_next, total, PAGE_SIZE)
            })?;
            find_free_region(
                &guard,
                target,
                0,
                total,
                brk_mapped_end,
                user_range_end,
                candidate,
            )?
        }
    };
    if !range_below_ceiling(user_range_end, destination, total) {
        return Err(LINUX_ENOMEM);
    }
    if request.fixed.is_some() {
        let args = broker_args(target, MM_BROKER_OP_UNMAP, destination, total, 0, 0, u64::MAX, 0);
        execute_mm_broker_op(&args, target)?;
        guard.with_state_mut(|ps| {
            ps.vmas_mut().remove_range(destination, destination + total);
        })?;
    }
    if request.old_len > request.new_len {
        let drop_start = old_addr + request.new_len;
        let args = broker_args(
            target,
            MM_BROKER_OP_UNMAP,
            drop_start,
            old_end - drop_start,
            0,
            0,
            u64::MAX,
            0,
        );
        execute_mm_broker_op(&args, target)?;
        guard.with_state_mut(|ps| {
            ps.vmas_mut().remove_range(drop_start, old_end);
        })?;
    }
    if extension_len != 0 {
        if !reserved {
            let args = broker_args(
                target,
                MM_BROKER_OP_MAP_ANON,
                destination + moved_len,
                extension_len,
                prot,
                0,
                u64::MAX,
                0,
            );
            execute_mm_broker_op(&args, target).inspect_err(|_| {
                let _ = guard.with_state_mut(|ps| restore_mmap_next_in(ps, mmap_next));
            })?;
        }
        guard.with_state_mut(|ps| {
            ps.vmas_mut().insert_replacing(UserVma {
                start: destination + moved_len,
                end: destination + total,
                prot,
                mmap_flags: linux_abi::MAP_PRIVATE | linux_abi::MAP_ANONYMOUS,
                kind: ext_kind,
            });
        })?;
    }
    let move_args = broker_args(
        target,
        MM_BROKER_OP_MOVE,
        old_addr,
        moved_len,
        0,
        0,
        u64::MAX,
        destination,
    );
    if let Err(errno) = execute_mm_broker_op(&move_args, target) {
        if extension_len != 0 {
            if !reserved {
                let undo = broker_args(
                    target,
                    MM_BROKER_OP_UNMAP,
                    destination + moved_len,
                    extension_len,
                    0,
                    0,
                    u64::MAX,
                    0,
                );
                let _ = execute_mm_broker_op(&undo, target);
            }
            guard.finish_with(|ps| {
                ps.vmas_mut()
                    .remove_range(destination + moved_len, destination + total);
                restore_mmap_next_in(ps, mmap_next);
            });
        } else {
            guard.finish_with(|ps| restore_mmap_next_in(ps, mmap_next));
        }
        return Err(errno);
    }

    guard.finish_with(|ps| {
        let moved: Vec<UserVma> = ps
            .vmas()
            .overlapping(old_addr, old_addr + moved_len)
            .map(|vma| {
                let mut clipped = *vma;
                clipped.start = vma.start.max(old_addr) - old_addr + destination;
                clipped.end = vma.end.min(old_addr + moved_len) - old_addr + destination;
                clipped
            })
            .collect();
        ps.vmas_mut().remove_range(old_addr, old_addr + moved_len);
        for vma in moved {
            ps.vmas_mut().insert_replacing(vma);
        }
        ps.advance_linux_mmap_next(destination + total);
    });
    Ok(destination)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn vma(start: u64, end: u64, kind: UserVmaKind, mmap_flags: u64) -> UserVma {
        UserVma { start, end, kind, mmap_flags, prot: linux_abi::PROT_READ }
    }

    #[test]
    fn protect_plan_clips_and_partitions_contiguous_records() {
        let vm = [
            vma(4096, 8192, UserVmaKind::Anonymous, linux_abi::MAP_PRIVATE),
            vma(8192, 12288, UserVmaKind::Reserved, linux_abi::MAP_PRIVATE),
            vma(12288, 16384, UserVmaKind::FilePrivate, linux_abi::MAP_PRIVATE),
        ];
        let (covered, reserved, protect) =
            mprotect_plan(vm.iter(), 6144, 14336, linux_abi::PROT_READ).unwrap();
        assert!(covered);
        assert_eq!(reserved.as_slice(), &[(8192, 12288)]);
        assert_eq!(protect.as_slice(), &[(6144, 8192), (12288, 14336)]);
        let (covered, reserved, _) = mprotect_plan(vm.iter(), 6144, 14336, 0).unwrap();
        assert!(covered);
        assert!(reserved.as_slice().is_empty(), "PROT_NONE does not materialize a reservation");
    }

    #[test]
    fn protect_plan_preserves_hole_fallback_and_checks_later_rights() {
        let vm = [
            vma(4096, 8192, UserVmaKind::Anonymous, linux_abi::MAP_PRIVATE),
            vma(12288, 16384, UserVmaKind::Reserved, linux_abi::MAP_PRIVATE),
            vma(16384, 20480, UserVmaKind::MemfdShared, linux_abi::MAP_PRIVATE),
        ];
        let (covered, reserved, _) =
            mprotect_plan(vm.iter(), 4096, 20480, linux_abi::PROT_READ).unwrap();
        assert!(!covered);
        assert_eq!(reserved.as_slice(), &[(12288, 16384)]);
        assert_eq!(mprotect_plan(vm.iter(), 4096, 20480, linux_abi::PROT_WRITE).err(), Some(LINUX_EACCES));
        let rwx = linux_abi::PROT_WRITE | linux_abi::PROT_EXEC;
        assert_eq!(mprotect_plan(vm.iter(), 4096, 20480, rwx).err(), Some(LINUX_EACCES));
    }

    #[test]
    fn classify_mmap_plan_accepts_anonymous_shared() {
        assert_eq!(
            classify_mmap_plan(true, true, false, true, None),
            Ok(MmapPlan::AnonShared)
        );
        assert_eq!(
            classify_mmap_plan(true, true, true, false, None),
            Ok(MmapPlan::Reserved)
        );
        assert_eq!(
            classify_mmap_plan(true, false, false, true, None),
            Ok(MmapPlan::Anonymous)
        );
    }
}
