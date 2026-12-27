//! Anonymous, private-file, and shared-memfd mapping handlers for MM broker.
//!
//! - **Owner:** `syscalld` owns mapping policy; `kernel-compat` sequences VMA
//!   admission and backing copy; `kernel-mm` owns page-table leaves and holds.
//! - **Boundary:** All addresses, lengths, protections, offsets, and FDs come
//!   from untrusted broker arguments and are checked under the exact lease
//!   process/MM generation before any mutation.
//! - **Lifecycle:** Validate range/prot/rights → admit VMA (or lock memfd) →
//!   install leaves → advance cursor and write broker result, rolling back on
//!   any failure.
//! - **Concurrency:** Memfd mappings run under `memfd.with_reconcile_lock`;
//!   file reads happen outside process-state locks so no lock spans IPC.
//! - **Failure:** VMA pressure, stack-guard overlap, short file reads, or bad
//!   result buffers withdraw any newly installed VMA or mapping leaves.
//! - **Forbidden:** No by-PID mutation, no storage wait when
//!   `MM_BROKER_FLAG_NO_STORAGE_WAIT` is set, and no W+X unless admitted by the
//!   target Job execution-memory policy.
//! - **Evidence:** `memory-map` and `mm_broker_ops/tests.rs`.

use super::*;

pub(super) fn broker_map_anon(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let page_count = page_count(len)?;
    let mapping_end = checked_mapping_end(start, page_count)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;

    // Every post-bootstrap anonymous mapping is first represented in the
    // process VMA authority. Policy decides only whether committed pages are
    // populated eagerly or on first touch.
    let mut admission = pager_admission::admit_anonymous_region(t, start, mapping_end, args.prot);
    if matches!(
        admission,
        pager_admission::AnonymousAdmission::Eager(
            pager_admission::EagerByContract::StaleRegionOverlap
        )
    ) {
        // MAP_FIXED replacement withdraws the old reservation and its present
        // leaves, then makes exactly one fresh admission attempt.
        let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        admission = pager_admission::admit_anonymous_region(t, start, mapping_end, args.prot);
        if matches!(
            admission,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::StaleRegionOverlap
            )
        ) {
            return Err(LINUX_ENOMEM);
        }
    }

    match admission {
        pager_admission::AnonymousAdmission::Demand => {
            let Some(result) = multitask::with_process_state_by_generation_mut(
                t.pid,
                t.process_generation,
                t.mm_generation,
                |process_state| {
                    if !process_state.mapping_below_stack_guard(start, mapping_end) {
                        return Err(LINUX_ENOMEM);
                    }
                    process_state.set_mapping_cursor(mapping_end);
                    Ok::<_, i64>(RustosMmMapBrokerResult {
                        addr: start,
                        len: args.len,
                    })
                },
            ) else {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    mapping_end,
                );
                return Err(LINUX_ESRCH);
            };
            let result = match result {
                Ok(result) => result,
                Err(errno) => {
                    let _ = multitask::unmap_pager_vma_for_process(
                        t.pid,
                        Some(t.expected()),
                        start,
                        mapping_end,
                    );
                    return Err(errno);
                }
            };
            return publish_map_result(args, t, &result);
        }
        pager_admission::AnonymousAdmission::Eager(_) => {}
        pager_admission::AnonymousAdmission::Failed(errno) => return Err(errno),
    }

    let Some(result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            if !process_state.mapping_below_stack_guard(start, mapping_end) {
                return Err(LINUX_ENOMEM);
            }
            if args.prot != 0 {
                process_state
                    .address_space_mut()
                    .map_zeroed_user_pages_at(VirtAddr::new(start), page_count, page_flags)
                    .map_err(address_space_error_to_linux_errno)?;
            }
            process_state.set_mapping_cursor(mapping_end);
            Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
                addr: start,
                len: args.len,
            })
        },
    ) else {
        let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        return Err(LINUX_ESRCH);
    };
    let mapped = match result {
        Ok(mapped) => mapped,
        Err(errno) => {
            let _ =
                multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
            return Err(errno);
        }
    };
    publish_map_result(args, t, &mapped)
}

/// Publishes the VMA of an eagerly copied private file mapping. Returns whether
/// a region now covers `[start, end)`; `false` leaves the range unpublished.
fn admit_eager_private_file_region(t: MmTarget, start: u64, end: u64, prot: u64) -> bool {
    use pager_admission::{AnonymousAdmission, EagerByContract};
    let published = |admission| match admission {
        AnonymousAdmission::Demand
        | AnonymousAdmission::Eager(
            EagerByContract::PagerControlGraph | EagerByContract::PolicyDisabled,
        ) => Some(true),
        AnonymousAdmission::Eager(EagerByContract::StaleRegionOverlap) => None,
        AnonymousAdmission::Eager(EagerByContract::PagerTransportAbsent)
        | AnonymousAdmission::Failed(_) => Some(false),
    };
    let first = pager_admission::admit_anonymous_region(t, start, end, prot);
    match published(first) {
        Some(done) => done,
        None => {
            // MAP_FIXED over a stale publication: withdraw and admit once more.
            let _ = multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, end);
            published(pager_admission::admit_anonymous_region(t, start, end, prot)).unwrap_or(false)
        }
    }
}

pub(super) fn broker_map_file_private(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let mapping_end = checked_mapping_end(start, page_count(len)?)?;
    let page_flags = owned_protection_to_page_flags(args.prot)?;
    validate_target_exec_policy(t, args.prot)?;
    let source = file_mapping_source(t, args.fd)?;

    // A description bound to a sealed shared library object is served by
    // aliasing the object's immutable frames copy-on-write. Anything that
    // cannot be served completely falls through to the eager copy below.
    if let Some(result) =
        library_map::map_library_alias(args, t, start, len, mapping_end, &source)?
    {
        return publish_map_result(args, t, &result);
    }
    // A COMMIT that promised not to wait on storage must not turn into the
    // eager copy below. Nothing has changed yet, so the refusal is exact and the
    // service re-prepares (or commits with the waiting path).
    if library_map::wants_no_storage_wait(args) {
        return Err(i64::from(MM_BROKER_STATUS_NOT_RESIDENT));
    }

    // The eager copy below is a private, fully resident, writable-by-contract
    // range exactly like an eagerly wired anonymous mapping, so it is published
    // in the process VMA table the same way. Without a VMA a later `fork` could
    // not share these pages copy-on-write (a COW write fault resolves only
    // against a VMA) and had to copy every resident page into each child; that
    // was ~70 MiB per Chrome zygote child. Publication is best effort: a
    // process at its VMA ceiling or without a pager transport keeps the old
    // unpublished eager mapping.
    let vma_published = admit_eager_private_file_region(t, start, mapping_end, args.prot);

    let Some(map_result) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            if !process_state.mapping_below_stack_guard(start, mapping_end) {
                return Err(LINUX_ENOMEM);
            }
            process_state
                .address_space_mut()
                .map_zeroed_user_bytes_at(VirtAddr::new(start), len, page_flags)
                .map_err(address_space_error_to_linux_errno)?;
            process_state.set_mapping_cursor(mapping_end);
            Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
                addr: start,
                len: args.len,
            })
        },
    ) else {
        if vma_published {
            let _ = multitask::unmap_pager_vma_for_process(
                t.pid,
                Some(t.expected()),
                start,
                mapping_end,
            );
        }
        return Err(LINUX_ESRCH);
    };
    let map_result = match map_result {
        Ok(result) => result,
        Err(errno) => {
            if vma_published {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    mapping_end,
                );
            }
            return Err(errno);
        }
    };

    if let Err(errno) = copy_file_mapping(
        t,
        start,
        len,
        args.offset,
        &source,
        CallerDeadline::from_wire(args.deadline_ns),
    ) {
        let _ = broker_unmap(args, t);
        return Err(errno);
    }
    publish_map_result(args, t, &map_result)
}

pub(super) fn broker_map_memfd_shared(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let writable = args.prot & linux_abi::PROT_WRITE != 0;
    let (memfd, may_write) = memfd_source_with_may_write(t, args.fd, writable)?;
    map_memfd_handle_shared(args, t, &memfd, may_write)
}

/// Maps a freshly created anonymous `MemfdHandle` with `MAP_SHARED | MAP_ANONYMOUS`
/// semantics so subsequent `fork`/`clone` callers share the exact same frames.
pub(super) fn map_anon_shared_memfd(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let memfd = multitask::MemfdHandle::new(
        alloc::string::String::from("anon_shared"),
        false,
        multitask::current_user_job_charge_group(),
    );
    memfd.truncate(len).map_err(memfd_error_to_errno)?;
    map_memfd_handle_shared(args, t, &memfd, true)
}

fn map_memfd_handle_shared(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
    memfd: &multitask::MemfdHandle,
    may_write: bool,
) -> Result<(), i64> {
    let len = checked_len(args.len)?;
    let start = checked_page_addr(args.addr)?;
    let mapping_end = checked_mapping_end(start, page_count(len)?)?;
    let writable = args.prot & linux_abi::PROT_WRITE != 0;
    let offset = usize::try_from(args.offset).map_err(|_| LINUX_EINVAL)?;
    let page_flags = protection_to_page_flags(args.prot)?;

    let result = memfd.with_reconcile_lock(|| {
        let (frames, page_count, hold) = memfd
            .acquire_mapping_with_eof_guard_may_write(offset, len, writable, may_write)
            .map_err(memfd_error_to_errno)?;
        multitask::with_process_state_by_generation_mut(
            t.pid,
            t.process_generation,
            t.mm_generation,
            |process_state| {
                if !process_state.mapping_below_stack_guard(start, mapping_end) {
                    return Err(LINUX_ENOMEM);
                }
                // The Job's mapping-record budget refuses before any page is mapped.
                if !process_state.admit_mapping_records(1) {
                    return Err(LINUX_ENOMEM);
                }
                process_state
                    .address_space_mut()
                    .map_external_user_pages_with_eof_guard(
                        VirtAddr::new(start),
                        &frames,
                        page_count,
                        page_flags,
                    )
                    .map_err(address_space_error_to_linux_errno)?;
                process_state.record_shared_memfd_mapping(
                    start,
                    args.len,
                    args.offset,
                    page_flags,
                    hold,
                );
                process_state.set_mapping_cursor(mapping_end);
                Ok::<RustosMmMapBrokerResult, i64>(RustosMmMapBrokerResult {
                    addr: start,
                    len: args.len,
                })
            },
        )
        .ok_or(LINUX_ESRCH)?
    })?;
    publish_map_result(args, t, &result)
}
