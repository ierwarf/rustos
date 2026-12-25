//! Linux memory-management syscall handlers (`madvise`, `brk`, `mmap`, `mprotect`, `munmap`).
//!
//! - **Owner:** `syscalld` owns mapping policy, validation precedence, and
//!   `VmaMap` updates; Ring0 owns page tables, tickets, and backing storage.
//! - **Boundary:** Addresses, lengths, protections, flags, descriptors, and
//!   file offsets are untrusted until validated and accepted by the broker.
//! - **Lifecycle:** Validate request, acquire `MmLease` (except SLOW-lane
//!   PREPARE), execute broker operations, update `VmaMap` only on success.
//! - **Concurrency:** One `MmLease` serializes mutations per process; SLOW-lane
//!   PREPARE runs without holding the lease.
//! - **Failure:** Explicit errno on invalid arguments, permission denial,
//!   capacity exhaustion, or broker refusal; completed `MAP_FIXED` unmaps are
//!   persisted when the lease drops.
//! - **Forbidden:** No silent success for unsupported advices/mappings, no
//!   holding `MM_POLICY` across broker syscalls, no W+X on shared mappings.
//! - **Evidence:** `linux-syscall-offload`, `mm-broker`, `process-lifecycle`.

use super::*;

// Linux madvise constants used by the service-side policy subset.
pub(super) const MADV_NORMAL: u64 = 0;
pub(super) const MADV_RANDOM: u64 = 1;
pub(super) const MADV_SEQUENTIAL: u64 = 2;
pub(super) const MADV_WILLNEED: u64 = 3;
pub(super) const MADV_DONTNEED: u64 = 4;
pub(super) const MADV_FREE: u64 = 8;
pub(super) const MADV_REMOVE: u64 = 9;
pub(super) const MADV_DONTFORK: u64 = 10;
pub(super) const MADV_DOFORK: u64 = 11;
pub(super) const MADV_MERGEABLE: u64 = 12;
pub(super) const MADV_UNMERGEABLE: u64 = 13;
pub(super) const MADV_HUGEPAGE: u64 = 14;
pub(super) const MADV_NOHUGEPAGE: u64 = 15;
pub(super) const MADV_DONTDUMP: u64 = 16;
pub(super) const MADV_DODUMP: u64 = 17;
pub(super) const MADV_WIPEONFORK: u64 = 18;
pub(super) const MADV_KEEPONFORK: u64 = 19;
pub(super) const MADV_COLD: u64 = 20;
pub(super) const MADV_PAGEOUT: u64 = 21;
pub(super) const MADV_POPULATE_READ: u64 = 22;
pub(super) const MADV_POPULATE_WRITE: u64 = 23;
pub(super) const MADV_DONTNEED_LOCKED: u64 = 24;

pub fn handle_madvise(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let user_len = request.arg1;
    let advice = request.flags;
    if start & (PAGE_SIZE - 1) != 0 {
        response.status = errno::EINVAL;
        return;
    }
    let Some(aligned) = align_up(user_len) else {
        response.status = errno::EINVAL;
        return;
    };
    if user_len != 0 && aligned == 0 {
        response.status = errno::EINVAL;
        return;
    }
    let Some(end) = start.checked_add(aligned) else {
        response.status = errno::EINVAL;
        return;
    };
    match advice {
        // Purely advisory paging/dump/THP hints: no semantic side effect on
        // mapping contents or fork behavior, so returning 0 on a valid user
        // range is honest.
        MADV_NORMAL
        | MADV_RANDOM
        | MADV_SEQUENTIAL
        | MADV_WILLNEED
        | MADV_HUGEPAGE
        | MADV_NOHUGEPAGE
        | MADV_DONTDUMP
        | MADV_DODUMP
        | MADV_COLD
        | MADV_PAGEOUT => {
            if end != start && end > LINUX_USER_SPACE_END {
                response.status = errno::ENOMEM;
                return;
            }
            response.status = 0;
            response.payload_len = 0;
        }
        // Kernel-compat queries whether `[start, end)` is covered by syscalld's
        // VMA map (including `MmVmaKind::Reserved` `PROT_NONE` cages that have
        // no Ring0 `pager_vma` entry) before failing `MADV_DONTNEED`/`MADV_FREE`
        // with `ENOMEM`.
        advice if advice == (MADV_DONTNEED | (1_u64 << 63)) => {
            let state = match mm_state_for(MmTarget::of(request)) {
                Ok(state) => state,
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            };
            response.status = if range_is_covered(&state, start, end) {
                0
            } else {
                errno::ENOMEM
            };
            response.payload_len = 0;
        }
        // Handled directly in caller context (kernel-compat `mm_query_ops`)
        // because they mutate/fault caller page tables and check MemlockLedger.
        MADV_DONTNEED
        | MADV_DONTNEED_LOCKED
        | MADV_FREE
        | MADV_POPULATE_READ
        | MADV_POPULATE_WRITE => {
            response.status = errno::ENOSYS;
        }
        // Advices whose semantics cannot be silently faked (fork-inheritance
        // exclusions/wiping, shared hole punching, KSM) or unknown values.
        MADV_REMOVE
        | MADV_DONTFORK
        | MADV_DOFORK
        | MADV_MERGEABLE
        | MADV_UNMERGEABLE
        | MADV_WIPEONFORK
        | MADV_KEEPONFORK
        | _ => {
            response.status = errno::EINVAL;
        }
    }
}

pub fn handle_brk(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };

    let requested = request.arg0;
    if requested == 0 {
        copy_payload(response, &state.brk_current);
        return;
    }
    if requested < state.brk_start {
        copy_payload(response, &state.brk_current);
        return;
    }

    let requested_end = align_up(requested).unwrap_or(u64::MAX);
    let brk_limit = state.user_range_end.saturating_sub(0x20_0000);
    if requested_end > brk_limit || requested_end > state.mmap_next {
        copy_payload(response, &state.brk_current);
        return;
    }

    if requested_end > state.brk_mapped_end {
        let delta = requested_end - state.brk_mapped_end;
        let overlaps_kernel = match query_conflict(MmTarget::of(request), state.brk_mapped_end, delta) {
            Ok(conflict) => conflict.is_some(),
            Err(_) => true,
        };
        if state.vmas.overlapping(state.brk_mapped_end, requested_end).next().is_some()
            || overlaps_kernel
        {
            copy_payload(response, &state.brk_current);
            return;
        }
        if broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_MAP_ANON,
            state.brk_mapped_end,
            delta,
            PROT_READ | PROT_WRITE,
            0,
            u64::MAX,
            0,
        )
        .is_err()
        {
            copy_payload(response, &state.brk_current);
            return;
        }
        state.brk_mapped_end = requested_end;
        state.brk_current = requested;
        upsert_heap_vma(&mut state);
    } else {
        // Pages above the new break are released, as in Linux: a later grow
        // must hand out fresh zero pages, never the previous heap contents
        // (glibc `calloc` relies on that for memory extended with `brk`).
        let target = MmTarget::of(request);
        let shrunk = shrink_brk_mapping(&mut state, requested_end, |start, end| {
            broker_simple(target, MM_BROKER_OP_UNMAP, start, end - start, 0, 0, u64::MAX, 0)
        });
        if shrunk.is_err() {
            copy_payload(response, &state.brk_current);
            return;
        }
        state.brk_current = requested;
    }
    copy_payload(response, &state.brk_current);
}

/// Releases `[new_end, brk_mapped_end)` through `revoke`; policy records and
/// `brk_mapped_end` change only after the revocation succeeded.
pub(super) fn shrink_brk_mapping(
    state: &mut MmPolicyState,
    new_end: u64,
    revoke: impl FnOnce(u64, u64) -> Result<(), i32>,
) -> Result<(), i32> {
    if new_end >= state.brk_mapped_end {
        return Ok(());
    }
    let old_end = state.brk_mapped_end;
    unmap_range_with(state, new_end, old_end, revoke)?;
    state.brk_mapped_end = new_end;
    upsert_heap_vma(state);
    Ok(())
}

pub fn handle_mmap(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    handle_mmap_with(request, response, MmTarget::of(request));
}

/// One `mmap` attempt against a fixed request target (deadline and commit
/// flags included). SHORT requests use `MmTarget::of`; the SLOW file-map lane
/// uses `handle_file_map`, which owns the PREPARE/COMMIT sequence.
pub(super) fn handle_mmap_with(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
    target: MmTarget,
) {
    let requested_addr = request.arg0;
    let len = request.arg1;
    let prot = request.mask as u64;
    let flags = request.flags & !(MAP_DENYWRITE | MAP_EXECUTABLE);
    let fd = request.dirfd;
    let offset = mmap_offset(request);
    if flags & MAP_ANONYMOUS == 0 && !offset.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }

    let mut state = match mm_state_for(target) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    if let Err(errno) = validate_prot(prot) {
        response.status = errno;
        return;
    }
    // A MAP_FIXED replacement can split two boundary records and add one.
    if state.vmas.len().saturating_add(1 + VMA_SPLIT_HEADROOM) > MAX_VMA_RECORDS {
        response.status = errno::ENOMEM;
        return;
    }
    let fixed = flags & MAP_FIXED != 0;
    // MAP_FIXED_NOREPLACE: the address is mandatory like MAP_FIXED, but an
    // existing mapping in the range is an error (EEXIST), never replaced.
    // MAP_FIXED wins when both are given, as in Linux.
    let noreplace = !fixed && flags & MAP_FIXED_NOREPLACE != 0;
    let addr = if fixed || noreplace {
        if requested_addr == 0 || !requested_addr.is_multiple_of(PAGE_SIZE) {
            response.status = errno::EINVAL;
            return;
        }
        if noreplace {
            let Some(end) = requested_addr.checked_add(map_len) else {
                response.status = errno::EEXIST;
                return;
            };
            if state.vmas.overlapping(requested_addr, end).next().is_some() {
                response.status = errno::EEXIST;
                return;
            }
            match query_conflict(target, requested_addr, map_len) {
                Ok(None) => {}
                Ok(Some(_)) => {
                    response.status = errno::EEXIST;
                    return;
                }
                Err(errno) => {
                    response.status = errno;
                    return;
                }
            }
        }
        requested_addr
    } else {
        match find_current_free_region(target, &state, requested_addr, map_len) {
            Ok(addr) => addr,
            Err(errno) => {
                response.status = errno;
                return;
            }
        }
    };
    if !mmap_range_below_ceiling(&state, addr, map_len) {
        response.status = errno::ENOMEM;
        return;
    }

    let anonymous = flags & MAP_ANONYMOUS != 0;
    let sharing = match parse_mmap_sharing(flags) {
        Ok(sharing) => sharing,
        Err(_) => {
            response.status = errno::EINVAL;
            return;
        }
    };
    let (fd_kind, fd_rights) = if !anonymous {
        let fd_info = match describe_fd(target, fd) {
            Ok(info) => info,
            Err(errno) => {
                response.status = errno;
                return;
            }
        };
        (Some(mmap_fd_kind(fd_info.kind)), fd_info.rights)
    } else {
        (None, 0)
    };
    let plan = match plan_mmap_with_write(
        anonymous,
        sharing,
        prot == 0,
        prot & PROT_WRITE != 0,
        fd_kind,
    ) {
        Ok(plan) => plan,
        Err(MmapPlanError::AccessDenied) => {
            response.status = errno::EACCES;
            return;
        }
        Err(MmapPlanError::InvalidFlags | MmapPlanError::InvalidBacking) => {
            response.status = errno::EINVAL;
            return;
        }
    };
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0
        && !matches!(plan, MmapPlan::Anonymous | MmapPlan::FilePrivate) {
        response.status = errno::EACCES;
        return;
    }
    if matches!(plan, MmapPlan::FilePrivate | MmapPlan::FileShared | MmapPlan::MemfdShared)
        && (fd_rights & MM_BROKER_FD_RIGHT_READ == 0
            || (matches!(plan, MmapPlan::FileShared | MmapPlan::MemfdShared)
                && prot & PROT_WRITE != 0
                && fd_rights & MM_BROKER_FD_RIGHT_WRITE == 0))
    {
        response.status = errno::EACCES;
        return;
    }

    if fixed {
        if let Err(errno) = replace_fixed_range_after_prevalidation(
            target,
            &mut state,
            addr,
            addr + map_len,
            plan,
        ) {
            response.status = errno;
            return;
        }
    }

    let use_cursor = !fixed
        && !noreplace
        && !in_hint_window(&state, requested_addr);
    let (op, kind) = match plan {
        MmapPlan::Reserved => {
            insert_vma(
                &mut state,
                MmVma {
                    start: addr,
                    end: addr + map_len,
                    prot,
                    mmap_flags: flags,
                    kind: MmVmaKind::Reserved,
                },
            );
            if use_cursor {
                state.mmap_next = state.mmap_next.max(addr + map_len);
            }
            copy_payload(response, &addr);
            return;
        }
        MmapPlan::Anonymous => (MM_BROKER_OP_MAP_ANON, MmVmaKind::Anonymous),
        MmapPlan::FilePrivate => (MM_BROKER_OP_MAP_FILE_PRIVATE, MmVmaKind::FilePrivate),
        MmapPlan::FileShared => (MM_BROKER_OP_MAP_FILE_SHARED, MmVmaKind::MemfdShared),
        MmapPlan::MemfdShared => (MM_BROKER_OP_MAP_MEMFD_SHARED, MmVmaKind::MemfdShared),
        MmapPlan::DeviceShared => (MM_BROKER_OP_MAP_DEVICE_SHARED, MmVmaKind::DeviceShared),
    };

    if library_bind_candidate(plan, prot, offset) {
        // Advisory: the kernel binds this description to a sealed shared
        // library object only after vfsd attests its backing file, and the map
        // below aliases that object's frames. Any refusal or failure here is
        // "not eligible", never an mmap error; the eager copy path is exact.
        let demand_len = if library_demand_candidate(plan, prot, offset, map_len) {
            map_len
        } else {
            0
        };
        let _ = broker_bind_library(target, fd, demand_len);
    }

    match broker_map(target, op, addr, map_len, prot, flags, fd, offset) {
        Ok(mapped_addr) => {
            insert_vma(
                &mut state,
                MmVma {
                    start: mapped_addr,
                    end: mapped_addr.saturating_add(map_len),
                    prot,
                    mmap_flags: flags,
                    kind,
                },
            );
            if use_cursor {
                state.mmap_next = state.mmap_next.max(mapped_addr.saturating_add(map_len));
            }
            copy_payload(response, &mapped_addr);
        }
        Err(errno) => {
            response.status = errno;
        }
    }
}

pub(super) fn mmap_fd_kind(kind: u16) -> MmapFdKind {
    match kind {
        MM_BROKER_FD_KIND_FILE => MmapFdKind::File,
        MM_BROKER_FD_KIND_MEMFD => MmapFdKind::Memfd,
        MM_BROKER_FD_KIND_DISPLAY_SURFACE => MmapFdKind::DisplaySurface,
        MM_BROKER_FD_KIND_DEVICE => MmapFdKind::Device,
        MM_BROKER_FD_KIND_DEVICE_BUFFER => MmapFdKind::DeviceBuffer,
        _ => MmapFdKind::Other,
    }
}



/// SLOW-lane `mmap` of a descriptor: PREPARE, then COMMIT.
///
/// - PREPARE holds no process-policy lease: it attests the file with vfsd and
///   makes the library pages the mapping will alias resident, every wait bounded
///   by `deadline_ns`. It maps nothing, so abandoning it (caller timeout, exit,
///   exec) needs no undo: the residue is shared cache fill.
/// - COMMIT is the ordinary `mmap` under the process lease with
///   `MM_BROKER_FLAG_NO_STORAGE_WAIT`: it re-validates the descriptor, the
///   library binding, the lease ticket's process/MM generations and the
///   residency, and refuses with `MM_BROKER_STATUS_NOT_RESIDENT` before any
///   side effect when the range was evicted, which re-prepares.
/// - A mapping that cannot be prepared (not a bound library: eager private
///   copy, shared TmpFs backing, declined fill) commits with the waiting path.
///   That wait is on this executor, never the policy receive thread, but it
///   holds the process lease: see docs/ai/address-space-lifecycle-contract.md.
pub fn handle_file_map(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
    deadline_ns: u64,
) {
    let target = MmTarget::of(request).bounded(deadline_ns);
    let attempt = drive_file_map(
        deadline_ns,
        rustos_svc_runtime::syscall::monotonic_nanos,
        || prepare_file_map(target, request),
        |no_storage_wait| {
            let commit = if no_storage_wait { target.committing_without_storage_wait() } else { target };
            let mut attempt =
                LinuxSyscallOffloadResponse { op: request.op, ..LinuxSyscallOffloadResponse::default() };
            handle_mmap_with(request, &mut attempt, commit);
            attempt
        },
    );
    match attempt {
        Ok(done) => *response = done,
        Err(status) => response.status = status,
    }
}

/// A declined optimization is distinct from a failed broker operation.
pub(super) fn prepare_file_map(target: MmTarget, request: &LinuxSyscallOffloadRequest) -> Result<FileMapPreparation, i32> {
    let flags = request.flags & !(MAP_DENYWRITE | MAP_EXECUTABLE);
    let prot = request.mask as u64;
    let offset = mmap_offset(request);
    if flags & MAP_ANONYMOUS != 0 || !offset.is_multiple_of(PAGE_SIZE) {
        return Ok(FileMapPreparation::NotPrepared);
    }
    // Leave ordinary request validation to COMMIT so its error precedence is
    // unchanged; these are only eligibility checks for the optimization.
    let Ok(map_len) = validate_mmap_len(request.arg1) else { return Ok(FileMapPreparation::NotPrepared) };
    if validate_prot(prot).is_err() { return Ok(FileMapPreparation::NotPrepared); }
    let Ok(sharing) = parse_mmap_sharing(flags) else { return Ok(FileMapPreparation::NotPrepared) };
    let fd_info = describe_fd(target, request.dirfd)?;
    if fd_info.rights & MM_BROKER_FD_RIGHT_READ == 0 {
        return Ok(FileMapPreparation::NotPrepared);
    }
    let Ok(plan) = plan_mmap_with_write(
        false,
        sharing,
        prot == 0,
        prot & PROT_WRITE != 0,
        Some(mmap_fd_kind(fd_info.kind)),
    ) else { return Ok(FileMapPreparation::NotPrepared) };
    if !library_bind_candidate(plan, prot, offset) {
        return Ok(FileMapPreparation::NotPrepared);
    }
    let demand_len = if library_demand_candidate(plan, prot, offset, map_len) { map_len } else { 0 };
    if !broker_bind_library(target, request.dirfd, demand_len)? {
        return Ok(FileMapPreparation::NotPrepared);
    }
    match broker_prepare_resident(target, request.dirfd, offset, map_len) {
        Ok(()) => Ok(FileMapPreparation::Prepared),
        Err(NOT_ACCEPTED) => Ok(FileMapPreparation::NotPrepared),
        Err(status) => Err(status),
    }
}


pub fn handle_mprotect(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let len = request.arg1;
    let prot = request.mask as u64;
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    if let Err(errno) = validate_prot(prot) {
        response.status = errno;
        return;
    }
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let end = match start.checked_add(map_len) {
        Some(end) => end,
        None => {
            response.status = errno::EINVAL;
            return;
        }
    };
    if state.vmas.len().saturating_add(VMA_SPLIT_HEADROOM) > MAX_VMA_RECORDS {
        response.status = errno::ENOMEM;
        return;
    }
    if prot & PROT_WRITE != 0 && prot & PROT_EXEC != 0
        && state.vmas.overlapping(start, end).any(|vma| {
            !matches!(vma.kind, MmVmaKind::Anonymous | MmVmaKind::Reserved | MmVmaKind::FilePrivate)
                || (vma.mmap_flags & MAP_TYPE) == MAP_SHARED
        }) {
        response.status = errno::EACCES;
        return;
    }
    if prot & PROT_WRITE != 0
        && state
            .vmas
            .overlapping(start, end)
            .any(|vma| vma.kind == MmVmaKind::FilePrivate && (vma.mmap_flags & MAP_TYPE) == MAP_SHARED)
    {
        response.status = errno::EACCES;
        return;
    }
    // A MAP_PRIVATE memfd view is admitted read-only and aliases the memfd
    // frames: adding PROT_WRITE would write through to the memfd, not copy.
    if prot & PROT_WRITE != 0
        && state
            .vmas
            .overlapping(start, end)
            .any(|vma| vma.kind == MmVmaKind::MemfdShared && (vma.mmap_flags & MAP_TYPE) == MAP_PRIVATE)
    {
        response.status = errno::EACCES;
        return;
    }
    if prot != 0 {
        for vma in state
            .vmas
            .overlapping(start, end)
            .filter(|vma| vma.kind == MmVmaKind::Reserved)
        {
            let seg_start = vma.start.max(start);
            let seg_end = vma.end.min(end);
            if let Err(errno) = broker_simple(
                MmTarget::of(request),
                MM_BROKER_OP_MAP_ANON,
                seg_start,
                seg_end - seg_start,
                prot,
                0,
                u64::MAX,
                0,
            ) {
                response.status = errno;
                return;
            }
        }
    }
    if !range_is_covered(&state, start, end) {
        // The range may have been mapped directly by the kernel (e.g. the main
        // ELF binary's PT_LOAD segments, possibly adjacent to tracked VMAs).
        // Materialized any Reserved sub-segments above first; now protect the
        // live page tables and synchronize any tracked VMA records on success.
        if let Err(errno) = broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_PROTECT,
            start,
            map_len,
            prot,
            0,
            u64::MAX,
            0,
        ) {
            response.status = errno;
            return;
        }
        set_vma_prot(&mut state, start, end, prot);
        response.status = 0;
        response.payload_len = 0;
        return;
    }

    // Only non-Reserved segments exist in Ring0's `pager_vma` table and page
    // tables: if `prot != 0`, any Reserved segments in `[start, end)` were
    // materialized by `MM_BROKER_OP_MAP_ANON` above (with `prot` already set),
    // and if `prot == 0`, Reserved segments are already inaccessible holes in
    // Ring0. Calling `MM_BROKER_OP_PROTECT` across a span that still contains
    // a `Reserved` hole would fail in Ring0 (`PagerVmaError::Stale` -> `EFAULT`)
    // because `pager_vma::rewrite_range` requires contiguous Ring0 VMA coverage.
    for vma in state
        .vmas
        .overlapping(start, end)
        .filter(|vma| vma.kind != MmVmaKind::Reserved)
    {
        let seg_start = vma.start.max(start);
        let seg_end = vma.end.min(end);
        if let Err(errno) = broker_simple(
            MmTarget::of(request),
            MM_BROKER_OP_PROTECT,
            seg_start,
            seg_end - seg_start,
            prot,
            0,
            u64::MAX,
            0,
        ) {
            response.status = errno;
            return;
        }
    }
    set_vma_prot(&mut state, start, end, prot);
    response.status = 0;
    response.payload_len = 0;
}

pub fn handle_munmap(
    request: &LinuxSyscallOffloadRequest,
    response: &mut LinuxSyscallOffloadResponse,
) {
    let start = request.arg0;
    let len = request.arg1;
    if start == 0 || !start.is_multiple_of(PAGE_SIZE) {
        response.status = errno::EINVAL;
        return;
    }
    let map_len = match validate_mmap_len(len) {
        Ok(len) => len,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let mut state = match mm_state_for(MmTarget::of(request)) {
        Ok(state) => state,
        Err(errno) => {
            response.status = errno;
            return;
        }
    };
    let end = match start.checked_add(map_len) {
        Some(end) => end,
        None => {
            response.status = errno::EINVAL;
            return;
        }
    };
    match unmap_populated_range(MmTarget::of(request), &mut state, start, end) {
        Ok(()) => {
            response.status = 0;
            response.payload_len = 0;
        }
        Err(errno) => response.status = errno,
    }
}

