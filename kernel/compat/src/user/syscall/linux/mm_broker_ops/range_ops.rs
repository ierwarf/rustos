//! Range protection, unmapping, relocation, and `mlockall` settlement.
//!
//! - **Owner:** `kernel-compat` sequences broker range edits; `kernel-ps` owns
//!   VMA publication and `mlock` ledgers; `kernel-mm` owns PTE/TLB updates.
//! - **Boundary:** Addresses, lengths, destinations, and protections are
//!   untrusted and validated against the lease-bound process/MM generations.
//! - **Lifecycle:** Preflight rights/external backing/memlock capacity → edit
//!   VMA publication and PTEs atomically → shoot down TLB → release or
//!   relocate custody records.
//! - **Concurrency:** Bounded spin retries absorb transient `Unstable`
//!   publication contention; custody records are released only under the same
//!   process-state lock after leaf removal and TLB shootdown.
//! - **Failure:** Contention exhaustion, VMA ceiling pressure, `F_SEAL_WRITE`
//!   upgrades, and external-backing moves fail closed with prior state intact;
//!   `move_process_range` rolls back leaves if `memlock.relocate` ever refuses.
//! - **Forbidden:** No partial `mprotect`, no dropping surface records on
//!   partial unmap, no moving externally backed/labelled ranges, and no by-PID
//!   mutation primitives.
//! - **Evidence:** `memory-map` and `mm_broker_ops/tests.rs`.

use super::*;

pub(super) fn broker_protect(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_count = page_count(len)?;
    let end = checked_mapping_end(start, page_count)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;
    let pager_prot = pager_admission::pager_protection(args.prot).ok_or(LINUX_EINVAL)?;

    // A shared memfd mapping admitted read-only was never counted as writable
    // nor checked against F_SEAL_WRITE; granting write later would bypass both.
    // Refuse before any pager-VMA rewrite so a mixed range changes nothing.
    if page_flags.contains(PageTableFlags::WRITABLE) {
        let Some(forbidden) = multitask::with_process_state_by_generation_mut(
            t.pid,
            t.process_generation,
            t.mm_generation,
            |state| state.shared_memfd_range_forbids_write_upgrade(start, end),
        ) else {
            return Err(LINUX_ESRCH);
        };
        if forbidden {
            return Err(LINUX_EACCES);
        }
    }

    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    match retry_transient_range_edit("mprotect", || {
        multitask::protect_pager_vma_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            start,
            end,
            pager_prot,
            page_flags,
            vma_ceiling,
        )
    }) {
        // Ring0 holds the only map of an anonymous range and has already
        // rewritten it under the exact process-state lock, publishing new VMA
        // generations for every surviving fragment. There is no second replica
        // to notify and therefore nothing that can disagree with it: the whole
        // class of "the pager kept granting the old rights" defects is gone
        // with the second copy, not merely reconciled faster.
        Ok(Some(_)) => return Ok(()),
        Ok(None) => {}
        Err(multitask::PagerVmaError::Denied) => return Err(LINUX_EACCES),
        // The per-process VMA table cannot hold this edit's fragments. This is
        // a declared ring0 bound, not a memory shortage, and `ENOMEM` is the
        // closest errno `mprotect` is allowed to return for it - so name it in
        // the log, because "out of memory" with gigabytes free sends the next
        // investigation to the wrong subsystem every time.
        Err(multitask::PagerVmaError::Pressure) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-protect-vma-capacity",
                start,
                end,
            );
            return Err(LINUX_ENOMEM);
        }
        Err(multitask::PagerVmaError::Malformed) => return Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-unmap-refused",
                args.target_pid,
                refusal as u64,
            );
            return Err(LINUX_EFAULT);
        }
    }

    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            // Atomically reserve writable holds against F_SEAL_WRITE under the
            // lock that performs the PTE rewrite. If `protect_user_bytes` fails,
            // `upgraded` drops and releases the provisional writable counts.
            let upgraded = if page_flags.contains(PageTableFlags::WRITABLE) {
                process_state
                    .prepare_shared_memfd_write_upgrade(start, end)
                    .ok_or(LINUX_EACCES)?
            } else {
                alloc::vec::Vec::new()
            };
            if !process_state.admit_immutable_mapping_edit(start, end) {
                return Err(LINUX_ENOMEM);
            }
            let result = process_state
                .address_space_mut()
                .protect_user_bytes(VirtAddr::new(start), len, page_flags)
                .map_err(address_space_error_to_linux_errno);
            if result.is_ok() {
                process_state.update_shared_memfd_page_flags_with_upgrades(
                    start,
                    end,
                    page_flags,
                    upgraded,
                );
            }
            process_state.sync_mapping_kmem();
            result
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    result
}

/// Retries one pager range edit while it reports transient contention.
///
/// `PagerVmaError::Unstable` means a writer held the publication, or an
/// exception-time installer had not yet dropped its permit - both bounded,
/// both about *this instant*. Reporting it to userspace as a hard error is the
/// mistake this whole class keeps making: `EFAULT` names a bad address, and
/// the address is fine. `mprotect` and `munmap` run in ordinary syscall
/// context, so a retry here is free and is what the condition actually calls
/// for. Exhausting the retries is a real anomaly, so it is counted and named
/// rather than folded into an ordinary errno.
fn retry_transient_range_edit<T>(
    operation: &'static str,
    mut edit: impl FnMut() -> Result<T, multitask::PagerVmaError>,
) -> Result<T, multitask::PagerVmaError> {
    const TRANSIENT_RANGE_EDIT_ATTEMPTS: usize = 8;
    let mut last = multitask::PagerVmaError::Unstable;
    for _ in 0..TRANSIENT_RANGE_EDIT_ATTEMPTS {
        match edit() {
            Err(multitask::PagerVmaError::Unstable) => {
                last = multitask::PagerVmaError::Unstable;
                core::hint::spin_loop();
            }
            other => return other,
        }
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-range-edit-contended-out",
        TRANSIENT_RANGE_EDIT_ATTEMPTS as u64,
        operation.len() as u64,
    );
    Err(last)
}

pub(super) fn broker_unmap(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let end = checked_mapping_end(start, page_count(len)?)?;
    unmap_user_range(t, start, end)
}

/// Unmap `[start, end)` of `t` and release every external custody record of
/// the range after the TLB shootdown. Shared by `munmap` and the forced revoke
/// of GPU pool mappings.
pub(in crate::user::syscall::linux) fn unmap_user_range(
    t: MmTarget,
    start: u64,
    end: u64,
) -> Result<(), i64> {
    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    let mut mutation_errno = None;
    let result = retry_transient_range_edit("munmap", || {
        multitask::unmap_pager_vma_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            start,
            end,
            vma_ceiling,
            |state| {
                unmap_process_range(state, start, end).map_err(|errno| {
                    mutation_errno = Some(errno);
                    if errno == LINUX_ENOMEM {
                        multitask::PagerVmaError::Pressure
                    } else {
                        multitask::PagerVmaError::Stale
                    }
                })
            },
            |state| {
                // A lock never outlives its mapping: dropped under the same
                // process-state lock that removed the leaves.
                state.memlock_mut().release_mapping(start, end);
                state.release_shared_memfd_mappings_in_range(start, end);
                state.release_shared_region_mappings_in_range(start, end);
                state.release_device_buffer_mappings_in_range(start, end);
                state.release_pool_mappings_in_range(start, end);
                state.release_external_physical_mappings_in_range(start, end);
                // Drop a surface's mapping record only when this munmap
                // covers its whole region. A partial unmap leaves PTEs of the
                // rest present; dropping the record then would hide them from
                // `unmap_process_range`'s external-segment list, and every later
                // munmap of the remainder is refused as a foreign leaf.
                state.handles_mut().clear_covered_surface_mappings(start, end);
            },
        )
    });
    if let Some(errno) = mutation_errno {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mm-unmap-leaf-refused",
            start,
            errno as u64,
        );
        return Err(errno);
    }
    match result {
        Ok(_) => Ok(()),
        Err(multitask::PagerVmaError::Pressure) => Err(LINUX_ENOMEM),
        Err(multitask::PagerVmaError::Malformed) => Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-unmap-refused",
                t.pid,
                refusal as u64,
            );
            Err(LINUX_EFAULT)
        }
    }
}

/// Forced revoke of GPU pool mappings: unmap every range `pid` maps from
/// `lease`. Each unmap is TLB-synchronous and releases the lease hold only
/// after the shootdown, so the pool barrier can open once the last hold is
/// gone. A refusal (memory pressure, contention) leaves the hold in place and
/// the next pump retries.
pub(crate) fn unmap_pool_holder(
    pid: u64,
    process_generation: u32,
    mm_generation: u32,
    lease: kernel_ps::api::pool_lease::LeaseId,
) {
    let target = MmTarget {
        pid,
        process_generation,
        mm_generation,
    };
    let segments = multitask::with_process_state_by_generation_mut(
        pid,
        process_generation,
        mm_generation,
        |state| state.pool_segments_for_lease(lease),
    )
    .unwrap_or_default();
    for (start, end) in segments {
        if let Err(errno) = unmap_user_range(target, start, end) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "gpu-pool-forced-unmap-refused",
                start,
                errno as u64,
            );
        }
    }
}

/// `MM_BROKER_OP_MOVE`: relocate `[addr, addr + len)` to `offset` with no copy.
///
/// The direct MM adapter chose the destination and already unmapped whatever
/// `MREMAP_FIXED` replaces. This broker rechecks vacancy and refuses backing
/// it cannot re-key before moving any page-table leaves.
///
/// Invariant (see `kernel_ps::pager_vma::move_for_process_with_ceiling`): under the process
/// state lock the source publications are withdrawn, the leaves, their frame
/// claims and any `mlock` ranges move together, the TLB shootdown completes,
/// and only then are the destination publications made. A concurrent thread
/// therefore faults on the old range until the move starts, restarts during it,
/// and finds the finished mapping afterwards; a store that raced through a stale
/// translation hit the frame that is now the destination.
pub(super) fn broker_move(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let old_start = checked_page_addr(args.addr)?;
    let pages = page_count(len)?;
    let old_end = checked_mapping_end(old_start, pages)?;
    let new_start = checked_page_addr(args.offset)?;
    let new_end = checked_mapping_end(new_start, pages)?;
    let vma_ceiling = crate::pager_policy::anonymous_policy().process_vma_ceiling as usize;
    let mut refusal = None;
    let result = retry_transient_range_edit("mremap", || {
        multitask::move_pager_vma_range_for_process_with_ceiling(
            t.pid,
            Some(t.expected()),
            old_start,
            old_end,
            new_start,
            vma_ceiling,
            |state| {
                move_process_range(state, old_start, old_end, new_start, new_end).map_err(
                    |errno| {
                        refusal = Some(errno);
                        multitask::PagerVmaError::Stale
                    },
                )
            },
        )
    });
    if let Some(errno) = refusal {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mm-move-refused",
            old_start,
            errno as u64,
        );
        return Err(errno);
    }
    match result {
        Ok(_) => Ok(()),
        Err(multitask::PagerVmaError::Overlap | multitask::PagerVmaError::Pressure) => {
            Err(LINUX_ENOMEM)
        }
        Err(multitask::PagerVmaError::Malformed) => Err(LINUX_EINVAL),
        Err(refusal) => {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-vma-move-refused",
                args.target_pid,
                refusal as u64,
            );
            Err(LINUX_EFAULT)
        }
    }
}

/// The page-table half of [`broker_move`], run under the process-state lock
/// with the source publications already withdrawn.
fn move_process_range(
    process_state: &mut multitask::UserProcessState,
    old_start: u64,
    old_end: u64,
    new_start: u64,
    new_end: u64,
) -> Result<(), i64> {
    if !process_state.mapping_below_stack_guard(new_start, new_end) {
        return Err(LINUX_ENOMEM);
    }
    // Shared memfd/region, DMA-BUF, fixed physical and surface mappings are
    // owned by records keyed on their address and released by their own owner;
    // image/heap/stack areas are labelled by address in /proc maps. None of
    // those has a claim this transaction can re-key, so they never move.
    if process_state.has_external_backing_in(old_start, old_end)
        || process_state.has_external_backing_in(new_start, new_end)
        || process_state.overlaps_labelled_area(old_start, old_end)
        || process_state.overlaps_labelled_area(new_start, new_end)
    {
        return Err(LINUX_ENOMEM);
    }
    // Reserve every record the lock ledger will need before any leaf moves, so
    // the relocation below cannot fail after the page tables changed.
    process_state
        .memlock_mut()
        .reserve_relocation(old_start, old_end)
        .map_err(|_| LINUX_ENOMEM)?;
    let pages = ((old_end - old_start) / PAGE_SIZE) as usize;
    process_state
        .address_space_mut()
        .move_present_user_leaves_at(VirtAddr::new(old_start), VirtAddr::new(new_start), pages)
        .map_err(|_| LINUX_ENOMEM)?;
    if let Err(_refusal) = process_state
        .memlock_mut()
        .relocate(old_start, old_end, new_start)
    {
        // Defensive rollback: `reserve_relocation` already preflighted capacity,
        // so restore the moved leaves and keep the ledger and PTEs consistent.
        let _ = process_state.address_space_mut().move_present_user_leaves_at(
            VirtAddr::new(new_start),
            VirtAddr::new(old_start),
            pages,
        );
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mm-move-memlock-relocate-refused",
            old_start,
            new_start,
        );
        return Err(LINUX_ENOMEM);
    }
    process_state.sync_mapping_kmem();
    Ok(())
}

/// `mlockall(MCL_FUTURE)`: lock a mapping the broker just created, charging
/// the limit recorded by `mlockall`. A mapping that does not fit is retired and
/// `mmap` fails with `ENOMEM`, exactly as Linux refuses it.
pub(super) fn lock_new_mapping_for_mlockall(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
) -> Result<(), i64> {
    let start = args.addr;
    let Some(end) = args
        .len
        .checked_add(PAGE_SIZE - 1)
        .map(|len| start.saturating_add(len & !(PAGE_SIZE - 1)))
    else {
        return Ok(());
    };
    let Some(locked) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |state| match state.memlock().future() {
            None => Ok(()),
            Some(future) => state
                .memlock_mut()
                .lock(start, end, future.limit_bytes)
                .map(|_| ()),
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    if locked.is_ok() {
        return Ok(());
    }
    // Nothing was recorded on refusal; retire the mapping that does not fit.
    let _ = broker_unmap(args, t);
    Err(LINUX_ENOMEM)
}

fn unmap_process_range(
    process_state: &mut multitask::UserProcessState,
    start: u64,
    end: u64,
) -> Result<(), i64> {
    let pages = page_count(usize::try_from(end - start).map_err(|_| LINUX_EINVAL)?)?;
    if !process_state.admit_immutable_mapping_edit(start, end) {
        return Err(LINUX_ENOMEM);
    }
    let mut external_segments = Vec::new();
    if process_state.has_external_backing_in(start, end) {
        external_segments.extend(process_state.shared_memfd_overlap_segments(start, end));
        external_segments.extend(process_state.shared_region_overlap_segments(start, end));
        external_segments.extend(process_state.external_physical_overlap_segments(start, end));
        external_segments.extend(process_state.device_buffer_overlap_segments(start, end));
        external_segments.extend(process_state.pool_overlap_segments(start, end));
        external_segments.extend(process_state.handles().surface_overlap_segments(start, end));
    }
    // One preflight/commit over the ENTIRE range: per-segment mutation
    // could remove a pager prefix, then fail allocation/ownership checks
    // on a later borrowed segment and restore misleading VMA authority.
    let result = process_state
        .address_space_mut()
        .unmap_present_user_pages_with_external_at(VirtAddr::new(start), pages, &external_segments)
        .map(|_| ())
        .map_err(address_space_error_to_linux_errno);
    process_state.sync_mapping_kmem();
    result
}
