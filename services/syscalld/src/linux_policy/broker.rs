//! Narrow MM broker transport, range validation, and free-region selection for `syscalld`.
//!
//! - **Owner:** `syscalld` chooses addresses and validates requests; Ring0
//!   validates the process ticket, page tables, and descriptor rights.
//! - **Boundary:** Every `RustosMmBrokerArgs` call passes user addresses that
//!   Ring0 validates; broker results are checked before updating policy state.
//! - **Lifecycle:** Stateless helpers invoked while holding an `MmLease` (except
//!   `broker_prepare_resident` / `broker_bind_library` / `describe_fd` during
//!   SLOW-lane PREPARE).
//! - **Concurrency:** No global lock is held across `SYS_RUSTOS_MM_BROKER`.
//! - **Failure:** Malformed lengths, protections, offsets, or conflicting
//!   kernel geometry return explicit errno without modifying `VmaMap`.
//! - **Forbidden:** No raw kernel pointer, implicit fallback on error, or
//!   unbounded conflict-skipping loops.
//! - **Evidence:** `mm-broker`, `linux-syscall-offload`.

use super::*;

pub(super) fn broker_prepare_resident(target: MmTarget, fd: u64, offset: u64, len: u64) -> Result<(), i32> {
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_PREPARE_RESIDENT,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        offset,
        len,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)
}


pub(super) fn mmap_range_below_ceiling(state: &MmPolicyState, addr: u64, len: u64) -> bool {
    addr.checked_add(len)
        .is_some_and(|end| end <= state.user_range_end)
}


/// `demand_len` is the length of the large private mapping about to be made, or
/// zero when this mapping should only join an object that already exists.
pub(super) fn broker_bind_library(target: MmTarget, fd: u64, demand_len: u64) -> Result<bool, i32> {
    let mut result = RustosMmLibraryBindBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_BIND_LIBRARY,
        flags: if demand_len != 0 { MM_BROKER_BIND_FLAG_DEMAND } else { 0 },
        len: demand_len,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        out_ptr: (&mut result as *mut RustosMmLibraryBindBrokerResult) as u64,
        out_len: size_of::<RustosMmLibraryBindBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(result.bound != 0)
}

pub(super) fn describe_fd(target: MmTarget, fd: u64) -> Result<RustosMmFdBrokerResult, i32> {
    let mut info = RustosMmFdBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_DESCRIBE_FD,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        fd,
        out_ptr: (&mut info as *mut RustosMmFdBrokerResult) as u64,
        out_len: size_of::<RustosMmFdBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(info)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn broker_simple(
    target: MmTarget,
    op: u16,
    addr: u64,
    len: u64,
    prot: u64,
    mmap_flags: u64,
    fd: u64,
    offset: u64,
) -> Result<(), i32> {
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr,
        len,
        prot,
        mmap_flags,
        fd,
        offset,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn broker_map(
    target: MmTarget,
    op: u16,
    addr: u64,
    len: u64,
    prot: u64,
    mmap_flags: u64,
    fd: u64,
    offset: u64,
) -> Result<u64, i32> {
    let mut result = RustosMmMapBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op,
        flags: target.map_flags,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr,
        len,
        prot,
        mmap_flags,
        fd,
        offset,
        out_ptr: (&mut result as *mut RustosMmMapBrokerResult) as u64,
        out_len: size_of::<RustosMmMapBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    Ok(result.addr)
}

pub(super) fn unmap_populated_range(
    target: MmTarget,
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
) -> Result<(), i32> {
    unmap_range_with(state, start, end, |start, end| {
        // One complete sparse/mixed interval, not one mutation per VMA.
        // Ring0 preflights every present leaf before removing any prefix.
        broker_simple(
            target,
            MM_BROKER_OP_UNMAP,
            start,
            end - start,
            0,
            0,
            u64::MAX,
            0,
        )
    })
}

pub(super) fn unmap_range_with(
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
    revoke: impl FnOnce(u64, u64) -> Result<(), i32>,
) -> Result<(), i32> {
    // Even a policy-table hole is valid munmap and may contain legacy leaves.
    // Commit policy removal only after the whole kernel transaction succeeds.
    crate::vma_policy::unmap_range_with(state, start, end, revoke, remove_vma_range)
}

pub(super) fn replace_fixed_range_after_prevalidation(
    target: MmTarget,
    state: &mut MmPolicyState,
    start: u64,
    end: u64,
    _validated_plan: MmapPlan,
) -> Result<(), i32> {
    // `state` is the request's lease: a completed unmap that is followed by a
    // refused replacement mapping is stored as a hole when the lease drops.
    unmap_populated_range(target, state, start, end)
}

pub(super) fn mm_broker_call(args: &RustosMmBrokerArgs) -> Result<(), i32> {
    // SAFETY: `args` is borrowed for the whole call, so the pointer stays valid and
    // aligned; the kernel copies the struct by value (read_current_user_struct)
    // and keeps no reference. Output pointers inside it are user addresses the
    // kernel validates, so a bad one yields an errno, not a fault.
    let ret = unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_MM_BROKER,
            (args as *const RustosMmBrokerArgs) as u64,
        )
    };
    if ret < 0 { Err((-ret) as i32) } else { Ok(()) }
}


pub(super) fn mmap_offset(request: &LinuxSyscallOffloadRequest) -> u64 {
    if request.path_len as usize >= size_of::<u64>() {
        let mut bytes = [0_u8; 8];
        bytes.copy_from_slice(&request.path[..8]);
        u64::from_ne_bytes(bytes)
    } else {
        request.arg2
    }
}

pub(super) fn validate_mmap_len(len: u64) -> Result<u64, i32> {
    if len == 0 {
        return Err(errno::EINVAL);
    }
    align_up(len).ok_or(errno::ENOMEM)
}

pub(super) fn validate_prot(prot: u64) -> Result<(), i32> {
    let supported = PROT_READ | PROT_WRITE | PROT_EXEC;
    if prot & !supported != 0 {
        return Err(errno::EINVAL);
    }
    Ok(())
}

pub(super) fn align_up(value: u64) -> Option<u64> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
}

pub(super) fn query_conflict(target: MmTarget, address: u64, len: u64) -> Result<Option<(u64, u64)>, i32> {
    let mut result = RustosMmConflictBrokerResult::default();
    let args = RustosMmBrokerArgs {
        abi_version: MM_BROKER_ABI_VERSION,
        op: MM_BROKER_OP_QUERY_CONFLICT,
        target_pid: target.pid,
        ticket: target.ticket,
        deadline_ns: target.deadline_ns,
        addr: address,
        len,
        out_ptr: (&mut result as *mut RustosMmConflictBrokerResult) as u64,
        out_len: size_of::<RustosMmConflictBrokerResult>() as u64,
        ..RustosMmBrokerArgs::default()
    };
    mm_broker_call(&args)?;
    if result.start == 0 && result.end == 0 {
        Ok(None)
    } else {
        Ok(Some((result.start, result.end)))
    }
}

pub(super) fn in_hint_window(state: &MmPolicyState, requested: u64) -> bool {
    requested != 0
        && requested >= state.user_range_start.saturating_sub(MMAP_NEAR_ELF_RESERVE)
        && requested < state.user_range_end
}

pub(super) fn free_region_bounds(state: &MmPolicyState, requested: u64) -> Result<(u64, u64), i32> {
    if in_hint_window(state, requested) {
        let lower_bound = align_up(state.user_range_start).ok_or(errno::ENOMEM)?;
        Ok((lower_bound, requested.max(lower_bound)))
    } else {
        let lower_bound =
            align_up(state.brk_mapped_end.max(state.user_range_start)).ok_or(errno::ENOMEM)?;
        Ok((lower_bound, state.mmap_next))
    }
}

pub(super) fn find_current_free_region(target: MmTarget, state: &MmPolicyState, requested: u64, len: u64) -> Result<u64, i32> {
    choose_free_region_with_conflicts(state, requested, len, |address| {
        query_conflict(target, address, len)
    })
}

/// Policy remains here. Native queries report geometry only; they do not
/// reserve this selection or replace the installer's final overlap check.
pub(super) fn choose_free_region_with_conflicts(
    state: &MmPolicyState,
    requested: u64,
    len: u64,
    mut query: impl FnMut(u64) -> Result<Option<(u64, u64)>, i32>,
) -> Result<u64, i32> {
    let (lower_bound, hint) = free_region_bounds(state, requested)?;
    let first = next_fit_with_wrap(
        &state.vmas,
        lower_bound,
        state.user_range_end,
        hint,
        len,
        PAGE_SIZE,
    )
    .ok_or(errno::ENOMEM)?;
    let mut candidate = first;
    let mut wrapped = false;
    loop {
        let Some((start, end)) = query(candidate)? else { return Ok(candidate); };
        let limit = candidate.checked_add(len).ok_or(errno::ENOMEM)?;
        if start >= end || end <= candidate || start >= limit
            || !start.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE)
        { return Err(errno::EIO); }
        let next = next_fit_with_wrap(
            &state.vmas,
            lower_bound,
            state.user_range_end,
            end,
            len,
            PAGE_SIZE,
        )
        .ok_or(errno::ENOMEM)?;
        if next <= candidate {
            if wrapped { return Err(errno::ENOMEM); }
            wrapped = true;
        }
        if wrapped && next >= first { return Err(errno::ENOMEM); }
        candidate = next;
    }
}

