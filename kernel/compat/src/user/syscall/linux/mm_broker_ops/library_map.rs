//! Shared library cache binding, COW aliasing, and demand-object filling.
//!
//! - **Owner:** `vfsd` attests immutable file identities; `kernel-compat`
//!   coordinates cache binding and demand fill; `kernel-mm` owns frame-source
//!   pins and `library_cache` owns sealed/demand object slots.
//! - **Boundary:** File descriptors, offsets, lengths, and caller deadlines
//!   are untrusted; object identities come strictly from kernel/vfsd
//!   attestation, never from guest or `syscalld` arguments.
//! - **Lifecycle:** Attest descriptor → bind open description → claim missing
//!   demand runs or pin sealed frames → publish VMA before leaves → unmap both
//!   on any post-admission failure.
//! - **Concurrency:** `vfsd` attestation and reads execute with no process or
//!   registry lock held; handle token and `remote_id` are re-verified before
//!   recording bindings, and retired frame sources are drained outside locks.
//! - **Failure:** Unavailable cache bindings, timeouts, budget exhaustion, and
//!   no-wait refusal leave the target address space untouched so callers fall
//!   back or return an exact errno.
//! - **Forbidden:** No guest-supplied object IDs, no storage wait when
//!   `MM_BROKER_FLAG_NO_STORAGE_WAIT` is set, no PTE installation before pins,
//!   and no registry lock held across `vfsd` IPC or slot reclamation.
//! - **Evidence:** `memory-map` and `mm_broker_ops/tests.rs`.

use super::*;

/// The registry object a file descriptor is currently bound to, if the
/// descriptor is an immutable-mount file that vfsd attested equal to a sealed
/// object. Verification happens here, under no lock but the registry's own and
/// without any IPC; the binding itself was created by `broker_bind_library`.
fn bound_library_object(t: MmTarget, fd: u64) -> Option<(u64, u64)> {
    multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd)?;
            if !entry.rights().allows_read() {
                return None;
            }
            match entry.handle() {
                KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv)?;
                    match desc.library_binding() {
                        LibraryBinding::Bound { object } => Some((object, kv.len())),
                        _ => None,
                    }
                }
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                    match remote.library_binding() {
                        LibraryBinding::Bound { object } => Some((object, remote.len())),
                        _ => None,
                    }
                }
                _ => None,
            }
        },
    )?
}

/// Binds a descriptor's open description to a sealed library object.
///
/// Only syscalld's mapping-policy capability reaches this, and the identity
/// comes from vfsd, asked about the descriptor's own `remote_id`; neither the
/// guest nor syscalld names an object. The vfsd round trip happens with no
/// process-state lock held, so the handle is re-checked (same handle token,
/// same remote id) before the binding is recorded.
pub(super) fn broker_bind_library(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let demand_len = if args.flags & MM_BROKER_BIND_FLAG_DEMAND != 0 {
        args.len
    } else {
        0
    };
    let result = match broker_bind_library_inner(t, args.fd, demand_len, args.deadline_ns)? {
        Some((object, len)) => RustosMmLibraryBindBrokerResult {
            bound: 1,
            object,
            len,
        },
        None => RustosMmLibraryBindBrokerResult::default(),
    };
    write_out(args, &result)
}

pub(in crate::user::syscall::linux) fn execute_mm_bind_library(
    t: MmTarget,
    fd: u64,
    demand_len: u64,
    deadline_ns: u64,
) -> Result<bool, i64> {
    Ok(broker_bind_library_inner(t, fd, demand_len, deadline_ns)?.is_some())
}

fn broker_bind_library_inner(
    t: MmTarget,
    fd: u64,
    demand_len: u64,
    deadline_ns: u64,
) -> Result<Option<(u64, u64)>, i64> {
    struct Snapshot {
        token: u64,
        remote_id: u64,
        len: u64,
        binding: LibraryBinding,
        path: String,
        local_identity: Option<Option<rustos_user_abi::syscall::VfsFileIdentityWire>>,
    }
    let Some(snapshot) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
            if !entry.rights().allows_read() {
                return Err(LINUX_EACCES);
            }
            match entry.handle() {
                KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                    let desc = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv)
                        .ok_or(LINUX_EBADF)?;
                    Ok(Snapshot {
                        token: kv.token_id(),
                        remote_id: 0,
                        len: kv.len(),
                        binding: desc.library_binding(),
                        path: String::from(kv.path()),
                        local_identity: Some(desc.early_file_identity()),
                    })
                }
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                    Ok(Snapshot {
                        token: remote.token_id(),
                        remote_id: remote.remote_id(),
                        len: remote.len(),
                        binding: remote.library_binding(),
                        path: remote.path(),
                        local_identity: None,
                    })
                }
                _ => Err(LINUX_EINVAL),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    let snapshot = snapshot?;
    let demand_requested = demand_len != 0;

    // Already attested: revalidate the generation and answer without IPC.
    match snapshot.binding {
        LibraryBinding::Bound { object } => {
            if let Ok(view) = REGISTRY.lock().view(object) {
                if view.len == snapshot.len {
                    return Ok(Some((object, view.len)));
                }
            }
        }
        LibraryBinding::Ineligible { registry_epoch } => {
            // A verdict recorded for a small mapping said "no object", not "no
            // object may ever be created"; a demand request re-attests once.
            if registry_epoch == REGISTRY.lock().epoch() && !demand_requested {
                return Ok(None);
            }
        }
        LibraryBinding::Unknown => {}
    }
    // Nothing servable means nothing can match, and without a demand request
    // nothing will be created; do not spend a vfsd round trip.
    if !demand_requested && !REGISTRY.lock().has_sealed_objects() {
        crate::library_cache::note_decline(crate::library_cache::Decline::NothingSealed, 0);
        return Ok(None);
    }

    // vfsd attestation failing (timeout, ENOENT, a non-volume file) is "not
    // eligible", never an error for the mmap that follows.
    let attested;
    let decision = match snapshot.local_identity {
        Some(Some(file)) => {
            let decision = decide_bind(&REGISTRY.lock(), &file, snapshot.len);
            attested = file;
            decision
        }
        Some(None) => return Ok(None),
        None => match offload_ops::call_remote_vfs_file_identity(
            snapshot.remote_id,
            t.pid,
            CallerDeadline::from_wire(deadline_ns),
        ) {
            Ok(file) => {
                let decision = decide_bind(&REGISTRY.lock(), &file, snapshot.len);
                attested = file;
                decision
            }
            Err(errno) => {
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AttestFailed,
                    errno as u64,
                );
                return Ok(None);
            }
        },
    };
    // No pager-warmed object matches. For a large private mapping of an exactly
    // attested file allowing demand mapping, create the file's demand object
    // instead; the map that follows fills it and every later mapping aliases it.
    let decision = match (decision, attested) {
        (BindDecision::NotEligible { .. }, file)
            if demand_requested && file.allows_demand_map() && file.len == snapshot.len =>
        {
            match create_demand_object(&file, snapshot.path.as_str()) {
                Some(object) => BindDecision::Bound(object),
                None => decision,
            }
        }
        _ => decision,
    };
    if matches!(decision, BindDecision::NotEligible { .. }) {
        if attested.allows_demand_map() {
            record_library_bind_mismatch(&attested, snapshot.len);
        }
        crate::library_cache::note_decline(
            crate::library_cache::Decline::NoMatchingObject,
            snapshot.len,
        );
    }
    let binding = match decision {
        BindDecision::Bound(object) => {
            REGISTRY.lock().set_locator(object, snapshot.path);
            LibraryBinding::Bound { object }
        }
        BindDecision::NotEligible { registry_epoch } => {
            LibraryBinding::Ineligible { registry_epoch }
        }
    };
    let Some(recorded) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let slot = process_state.handles_mut().get_mut(fd).ok_or(LINUX_EBADF)?;
            match slot {
                KernelHandle::KernelVfs(kv) if kv.token_id() == snapshot.token => {
                    if let Some(desc) = super::super::kernel_vfs::KernelVfsDescription::as_desc(kv) {
                        desc.set_library_binding(binding);
                    }
                    Ok(())
                }
                KernelHandle::RemoteVfs(remote)
                    if remote.token_id() == snapshot.token
                        && remote.remote_id() == snapshot.remote_id =>
                {
                    remote.set_library_binding(binding);
                    Ok(())
                }
                // The descriptor was closed or replaced while vfsd answered.
                _ => Err(LINUX_EBADF),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    recorded?;
    match decision {
        BindDecision::Bound(object) => Ok(Some((object, snapshot.len))),
        BindDecision::NotEligible { .. } => Ok(None),
    }
}

/// Throttled diagnostic for immutable files that failed both warm-object
/// binding and demand-object creation, avoiding milestone ringbuffer drops.
fn record_library_bind_mismatch(
    file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    guest_len: u64,
) {
    static SEEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    // ORDERING: Relaxed; monotonic telemetry throttle only.
    let count = SEEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if count <= 16 || count.is_power_of_two() {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "library-bind-mismatch",
            file.object,
            file.len ^ (guest_len << 32),
        );
    }
}

/// Splits a page-aligned file mapping `[first_page, first_page + pages)` into
/// the prefix of pages backed by `file_len` and any zero-filled tail pages
/// completely beyond EOF's page (e.g., an ELF `.bss` span mapped by `ld.so`).
/// Returns `None` if `first_page` starts at or beyond EOF's page or overflows.
pub(super) fn library_alias_page_split(
    first_page: u64,
    pages: u64,
    file_len: u64,
) -> Option<(u64, u64)> {
    let _ = first_page.checked_add(pages)?;
    let file_pages = file_len.div_ceil(PAGE_SIZE);
    if first_page >= file_pages {
        return None;
    }
    let alias_pages = pages.min(file_pages - first_page);
    Some((alias_pages, pages - alias_pages))
}

fn library_error_detail(error: crate::library_cache::LibraryError) -> u64 {
    use crate::library_cache::LibraryError;
    match error {
        LibraryError::Invalid => 1,
        LibraryError::Exists => 2,
        LibraryError::NoSlots => 3,
        LibraryError::Budget => 4,
        LibraryError::Stale => 5,
        LibraryError::Authority => 6,
        LibraryError::Incomplete => 7,
        LibraryError::Sealed => 8,
        LibraryError::Source(_) => 9,
    }
}

/// Whether this map COMMIT promised not to wait on vfsd/storaged.
pub(super) fn wants_no_storage_wait(args: &RustosMmBrokerArgs) -> bool {
    args.flags & MM_BROKER_FLAG_NO_STORAGE_WAIT != 0
}

pub(in crate::user::syscall) struct PreparedLibraryMapping {
    pub(in crate::user::syscall) view: crate::library_cache::ObjectView,
    pub(in crate::user::syscall) pins: Vec<kernel_mm::api::frame_source::FrameSourcePin>,
    pub(in crate::user::syscall) pages: u64,
    pub(in crate::user::syscall) lazy: Option<multitask::FileVmaPins>,
}

fn lazy_library_view(
    pid: u64,
    object: u64,
    len: u64,
) -> Option<(crate::library_cache::ObjectView, multitask::FileVmaPins)> {
    if pager_admission::in_pager_control_graph(pid, crate::pager_policy::anonymous_policy()) {
        return None;
    }
    let epoch = pager_frame_owner()?.service_generation;
    REGISTRY
        .lock()
        .lazy_view(object, len)
        .filter(|(view, _)| view.owner_generation == epoch)
}

fn pin_library_range(
    object: u64,
    file_len: u64,
    first_page: u64,
    alias_pages: u64,
) -> Option<(
    crate::library_cache::ObjectView,
    Vec<kernel_mm::api::frame_source::FrameSourcePin>,
)> {
    let registry = REGISTRY.lock();
    let Ok(view) = registry.view(object) else {
        return None;
    };
    if view.len != file_len {
        return None;
    }
    let pins = match registry.pin_range(&KernelSources, object, first_page, alias_pages) {
        Ok(pins) => pins,
        Err(error) => {
            drop(registry);
            crate::library_cache::note_decline(
                crate::library_cache::Decline::PinFailed,
                library_error_detail(error),
            );
            return None;
        }
    };
    Some((view, pins))
}

/// Shared ELF/Win32 helper: binds `fd` to a `library_cache` object, demand-fills
/// `[first_page, first_page + requested_pages)` bounded by EOF, and returns the
/// pinned cached frames together with the `ObjectView` for `PagerVma` admission.
pub(in crate::user::syscall) fn prepare_shared_file_mapping(
    pid: u64,
    expected: multitask::ExpectedMm,
    fd: u64,
    first_page: u64,
    requested_pages: u64,
) -> Result<Option<PreparedLibraryMapping>, i64> {
    if requested_pages == 0 {
        return Ok(None);
    }
    let t = MmTarget {
        pid,
        process_generation: expected.process_generation,
        mm_generation: expected.mm_generation,
    };
    let Some((object, file_len)) =
        broker_bind_library_inner(t, fd, requested_pages.saturating_mul(PAGE_SIZE), 0)?
    else {
        return Ok(None);
    };
    let Some((alias_pages, _)) = library_alias_page_split(first_page, requested_pages, file_len)
    else {
        return Ok(None);
    };
    if let Some((view, hold)) = lazy_library_view(pid, object, file_len) {
        return Ok(Some(PreparedLibraryMapping {
            view,
            pins: Vec::new(),
            pages: alias_pages,
            lazy: Some(hold),
        }));
    }
    let source = file_mapping_source(t, fd)?;
    if REGISTRY.lock().is_demand(object)
        && !fill_demand_pages(
            t,
            &source,
            object,
            file_len,
            first_page,
            alias_pages,
            CallerDeadline::NONE,
        )
    {
        return Ok(None);
    }
    let Some((view, pins)) = pin_library_range(object, file_len, first_page, alias_pages) else {
        return Ok(None);
    };
    Ok(Some(PreparedLibraryMapping {
        view,
        pins,
        pages: alias_pages,
        lazy: None,
    }))
}

/// `MM_BROKER_OP_PREPARE_RESIDENT`: the PREPARE half of a file-backed `mmap`.
///
/// Makes the library pages that `[offset, offset + len)` of a bound description
/// would alias resident, spending only what remains of `args.deadline_ns`. It
/// maps nothing and publishes nothing, so abandoning it (caller timeout, exit,
/// exec, a refused COMMIT) needs no undo: the residue is shared cache fill that
/// every later mapper reuses. The lease guard around it keeps the caller's
/// process/MM generations exact, and the COMMIT re-validates them.
///
/// Refusals are typed and side-effect free: `SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED`
/// when the range is not a bound library range or could not be made resident
/// (the mapping then commits through the waiting path), `ETIMEDOUT` when the
/// caller's budget ended first.
pub(super) fn broker_prepare_resident(args: &RustosMmBrokerArgs, t: MmTarget) -> Result<(), i64> {
    let not_accepted = i64::from(SYSCALL_OFFLOAD_STATUS_NOT_ACCEPTED);
    let deadline = CallerDeadline::from_wire(args.deadline_ns);
    let len = checked_len(args.len)?;
    if len == 0 || !args.offset.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    deadline.remaining_ms()?;
    let source = file_mapping_source(t, args.fd)?;
    let Some((object, file_len)) = bound_library_object(t, args.fd) else {
        return Err(not_accepted);
    };
    let pages = page_count(len)? as u64;
    let first_page = args.offset / PAGE_SIZE;
    let Some((alias_pages, _)) = library_alias_page_split(first_page, pages, file_len) else {
        return Err(not_accepted);
    };
    if lazy_library_view(t.pid, object, file_len).is_some() || !REGISTRY.lock().is_demand(object) {
        // A faultable object needs no storage for COMMIT; a sealed object
        // is already resident. COMMIT repeats the check under a fresh pin.
        return Ok(());
    }
    if fill_demand_pages(t, &source, object, file_len, first_page, alias_pages, deadline) {
        return Ok(());
    }
    // A fill that ended because the budget ended is a timeout, not a refusal.
    deadline.remaining_ms()?;
    Err(not_accepted)
}

/// Maps a bound description by aliasing the sealed object's immutable frames.
///
/// `Ok(None)` means "not served here" and nothing was changed: the caller then
/// performs the ordinary eager copy. `Ok(Some(_))` is a complete mapping with
/// its VMA published. All pages are pinned before the first PTE is written, the
/// VMA is published before any leaf exists, and a failure after that point
/// withdraws both, so no partial range survives. When a mapping (such as an ELF
/// whole-span `mmap` including `.bss`) extends past EOF's page, the file-backed
/// prefix is aliased COW and the past-EOF tail is published as a contiguous
/// anonymous zeroed VMA.
pub(super) fn map_library_alias(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
    start: u64,
    len: usize,
    mapping_end: u64,
    source: &FileMappingSource,
) -> Result<Option<RustosMmMapBrokerResult>, i64> {
    // Only read-capable, page-aligned private mappings are served; PROT_NONE
    // reservations and unaligned offsets use the existing path.
    if linux_prot_is_rwx(args.prot)
        || args.prot & linux_abi::PROT_READ == 0
        || !args.offset.is_multiple_of(PAGE_SIZE)
    {
        return Ok(None);
    }
    let Some((object, file_len)) = bound_library_object(t, args.fd) else {
        crate::library_cache::note_decline(crate::library_cache::Decline::Unbound, 0);
        return Ok(None);
    };
    let pages = page_count(len)? as u64;
    let first_page = args.offset / PAGE_SIZE;
    let Some((alias_pages, tail_pages)) = library_alias_page_split(first_page, pages, file_len)
    else {
        let end_byte = first_page
            .checked_add(pages)
            .and_then(|p| p.checked_mul(PAGE_SIZE))
            .unwrap_or(u64::MAX);
        crate::library_cache::note_decline(crate::library_cache::Decline::OutOfRange, end_byte);
        return Ok(None);
    };
    let alias_end = start
        .checked_add(alias_pages.checked_mul(PAGE_SIZE).ok_or(LINUX_EOVERFLOW)?)
        .ok_or(LINUX_EOVERFLOW)?;
    let page_flags = protection_to_page_flags(args.prot)?;
    let lazy = lazy_library_view(t.pid, object, file_len);
    if lazy.is_none()
        && !wants_no_storage_wait(args)
        && REGISTRY.lock().is_demand(object)
        && !fill_demand_pages(
            t,
            source,
            object,
            file_len,
            first_page,
            alias_pages,
            CallerDeadline::from_wire(args.deadline_ns),
        )
    {
        return Ok(None);
    }
    let (view, pins) = if let Some((view, _)) = &lazy {
        (*view, Vec::new())
    } else if let Some(resident) = pin_library_range(object, file_len, first_page, alias_pages) {
        resident
    } else {
        return Ok(None);
    };

    match pager_admission::admit_library_region(t, start, alias_end, args.prot, &view, args.offset) {
        Ok(()) => {}
        Err(pager_admission::LibraryAdmission::Unavailable) => {
            crate::library_cache::note_decline(
                crate::library_cache::Decline::AdmissionUnavailable,
                0,
            );
            return Ok(None);
        }
        Err(pager_admission::LibraryAdmission::Refused(errno)) => return Err(errno),
    }

    let eager_tail = if tail_pages > 0 {
        match pager_admission::admit_anonymous_region(t, alias_end, mapping_end, args.prot) {
            pager_admission::AnonymousAdmission::Demand => false,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::PagerControlGraph
                | pager_admission::EagerByContract::PolicyDisabled,
            ) => true,
            pager_admission::AnonymousAdmission::Eager(
                pager_admission::EagerByContract::PagerTransportAbsent
                | pager_admission::EagerByContract::StaleRegionOverlap,
            ) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AdmissionUnavailable,
                    0,
                );
                return Ok(None);
            }
            pager_admission::AnonymousAdmission::Failed(LINUX_ENOMEM) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                crate::library_cache::note_decline(
                    crate::library_cache::Decline::AdmissionUnavailable,
                    1,
                );
                return Ok(None);
            }
            pager_admission::AnonymousAdmission::Failed(errno) => {
                let _ = multitask::unmap_pager_vma_for_process(
                    t.pid,
                    Some(t.expected()),
                    start,
                    alias_end,
                );
                return Err(errno);
            }
        }
    } else {
        false
    };

    let Some(mapped) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            if !process_state.mapping_below_stack_guard(start, mapping_end) {
                return Err(LINUX_ENOMEM);
            }
            if lazy.is_none() {
                process_state
                    .address_space_mut()
                    .map_cached_private_file_cow_batch_at(
                        VirtAddr::new(start),
                        page_flags,
                        &pins,
                    )
                    .map_err(address_space_error_to_linux_errno)?;
            }
            if tail_pages > 0 && eager_tail && args.prot != 0 {
                if let Err(err) = process_state
                    .address_space_mut()
                    .map_zeroed_user_pages_at(
                        VirtAddr::new(alias_end),
                        tail_pages as usize,
                        page_flags,
                    )
                {
                    let _ = process_state
                        .address_space_mut()
                        .unmap_present_user_pages_at(VirtAddr::new(start), alias_pages as usize);
                    return Err(address_space_error_to_linux_errno(err));
                }
            }
            process_state.set_mapping_cursor(mapping_end);
            Ok(RustosMmMapBrokerResult {
                addr: start,
                len: args.len,
            })
        },
    ) else {
        let _ =
            multitask::unmap_pager_vma_for_process(t.pid, Some(t.expected()), start, mapping_end);
        return Err(LINUX_ESRCH);
    };
    match mapped {
        Ok(result) => {
            if lazy.is_none() {
                crate::library_cache::note_alias_map(alias_pages);
            }
            Ok(Some(result))
        }
        Err(errno) => {
            // Withdraw ONLY the newly installed VMA records; any preflighted
            // failure leaves prior mappings untouched.
            let _ = multitask::unmap_pager_vma_for_process(
                t.pid,
                Some(t.expected()),
                start,
                mapping_end,
            );
            Err(errno)
        }
    }
}

/// The frame-source owner identity of the live pager lease. Demand objects are
/// filed under it so a pager restart withdraws them together with its own
/// objects; they are not pager policy, the broker creates and fills them.
fn pager_frame_owner() -> Option<FrameSourceOwner> {
    let epoch = ipc_ops::service_endpoint_epoch(IPC_SERVICE_PAGERD)?;
    Some(FrameSourceOwner {
        service_slot: IPC_SERVICE_PAGERD,
        service_generation: epoch,
    })
}

/// Free memory the system keeps untouched by demand growth.
const DEMAND_FREE_RESERVE_BYTES: u64 = 128 * 1024 * 1024;
/// Pages one vfsd read run fills; also the granule of claims (1 MiB so large
/// demand-filled libraries transfer via `VFS_IPC_OP_BULK_READ` instead of
/// many sequential 64 KiB `PREAD64` IPCs).
const DEMAND_FILL_RUN_PAGES: u64 = 256;
/// Longest a mapper waits for another process's in-flight fill of the pages it
/// needs before it copies privately instead.
const DEMAND_FILL_WAIT_NS: u64 = 3_000_000_000;

fn demand_decline(stage: u64, detail: u64) {
    crate::library_cache::note_decline(
        crate::library_cache::Decline::DemandUnavailable,
        stage << 32 | detail & 0xffff_ffff,
    );
}

fn drain_retired_frame_sources(max_batches: usize) {
    const BATCH: usize = 256;
    for _ in 0..max_batches {
        if kernel_mm::api::frame_source::reclaim_frame_sources(BATCH) < BATCH {
            break;
        }
    }
}

/// Creates (or finds) the demand object of an attested immutable file.
/// `None` leaves the description unbound and the eager copy in force.
fn create_demand_object(
    file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    locator: &str,
) -> Option<u64> {
    let Some(owner) = pager_frame_owner() else {
        demand_decline(1, 0);
        return None;
    };
    let Some(group) = multitask::current_user_job_charge_group() else {
        demand_decline(2, 0);
        return None;
    };
    let created = REGISTRY.lock().create_demand_with_locator(
        &KernelSources,
        owner,
        group,
        file,
        Some(locator),
    );
    // Eviction inside create may have withdrawn up to a full demand object;
    // drain retired slots outside any registry lock so frames/slots return promptly.
    drain_retired_frame_sources(16);
    match created {
        Ok(object) => Some(object),
        // Another mapper of the same file won the race.
        Err(crate::library_cache::LibraryError::Exists) => {
            let mut owned_locator = Some(alloc::string::String::from(locator));
            let handle = {
                let mut registry = REGISTRY.lock();
                if let Some(handle) = registry.find(file).map(|view| view.handle) {
                    if let Some(loc) = owned_locator.take() {
                        registry.set_locator(handle, loc);
                    }
                    Some(handle)
                } else {
                    None
                }
            };
            drop(owned_locator);
            handle
        }
        Err(error) => {
            demand_decline(3, library_error_detail(error));
            None
        }
    }
}

static DEMAND_FILL_WAITERS: nucleus_core::util::lockdep::TrackedSpinLock<
    [u64; 64],
    { nucleus_core::util::lockdep::LockClass::CompatWaitset as u8 },
> = nucleus_core::util::lockdep::TrackedSpinLock::new([0; 64]);
static DEMAND_FILL_WAITER_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn register_demand_waiter(task_id: u64) -> bool {
    let mut slots = DEMAND_FILL_WAITERS.lock();
    if slots.contains(&task_id) {
        return true;
    }
    if let Some(slot) = slots.iter_mut().find(|id| **id == 0) {
        *slot = task_id;
        let count = slots.iter().filter(|&&id| id != 0).count();
        DEMAND_FILL_WAITER_COUNT.store(count, core::sync::atomic::Ordering::Release);
        true
    } else {
        false
    }
}

fn unregister_demand_waiter(task_id: u64) {
    if DEMAND_FILL_WAITER_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let mut slots = DEMAND_FILL_WAITERS.lock();
    let mut changed = false;
    for slot in slots.iter_mut() {
        if *slot == task_id {
            *slot = 0;
            changed = true;
        }
    }
    if changed {
        let count = slots.iter().filter(|&&id| id != 0).count();
        DEMAND_FILL_WAITER_COUNT.store(count, core::sync::atomic::Ordering::Release);
    }
}

fn wake_demand_fill_waiters() {
    if DEMAND_FILL_WAITER_COUNT.load(core::sync::atomic::Ordering::Acquire) == 0 {
        return;
    }
    let to_wake = {
        let mut slots = DEMAND_FILL_WAITERS.lock();
        let taken = *slots;
        slots.fill(0);
        DEMAND_FILL_WAITER_COUNT.store(0, core::sync::atomic::Ordering::Release);
        taken
    };
    for tid in to_wake {
        if tid != 0 {
            let _ = multitask::wake_task(tid);
        }
    }
}

fn wait_for_demand_fill_progress(
    object: u64,
    from: u64,
    end: u64,
    started_ns: u64,
    deadline: CallerDeadline,
) -> Option<Result<GapClaim, crate::library_cache::LibraryError>> {
    let elapsed_ns = crate::arch::clock::monotonic_nanos().saturating_sub(started_ns);
    if elapsed_ns > DEMAND_FILL_WAIT_NS {
        return None;
    }
    let caller_rem_ms = deadline.remaining_ms().ok()?;
    let fill_rem_ms = (DEMAND_FILL_WAIT_NS - elapsed_ns).div_ceil(1_000_000).max(1);
    let wait_ms = caller_rem_ms.map_or(fill_rem_ms, |c| c.min(fill_rem_ms)).max(1);

    let Some(task_id) = multitask::current_task_id() else {
        multitask::yield_now();
        return Some(
            REGISTRY
                .lock()
                .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES),
        );
    };
    if !multitask::arm_block_current_task() {
        return None;
    }
    if !register_demand_waiter(task_id) {
        let _ = multitask::cancel_block_current_task();
        crate::arch::rtc::sleep(1);
        return Some(
            REGISTRY
                .lock()
                .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES),
        );
    }
    // Recheck after registering as waiter so a concurrent fill completion
    // cannot slip between `claim_gap` and parking.
    let recheck = REGISTRY
        .lock()
        .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES);
    drain_retired_frame_sources(16);
    if !matches!(recheck, Ok(GapClaim::Wait { .. })) {
        unregister_demand_waiter(task_id);
        let _ = multitask::cancel_block_current_task();
        return Some(recheck);
    }
    let sleep_deadline = crate::arch::rtc::Deadline::after_millis(wait_ms);
    if !crate::arch::rtc::arm_sleep_waiter_until(task_id, sleep_deadline) {
        unregister_demand_waiter(task_id);
        let _ = multitask::cancel_block_current_task();
        multitask::yield_now();
        return Some(
            REGISTRY
                .lock()
                .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES),
        );
    }
    let _ = multitask::commit_block_current_task_and_yield();
    crate::arch::rtc::disarm_sleep_waiter(task_id);
    unregister_demand_waiter(task_id);
    Some(
        REGISTRY
            .lock()
            .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES),
    )
}

/// Makes pages `[first_page, first_page + pages)` of a demand object resident.
///
/// Missing pages are claimed in runs, read from vfsd into a scratch buffer and
/// supplied one by one, so a file range is read once no matter how many
/// processes map it. A range another process is already filling is waited for
/// (bounded); any failure releases this caller's claims and returns `false`,
/// leaving the object consistent for the next mapper.
fn fill_demand_pages(
    t: MmTarget,
    source: &FileMappingSource,
    object: u64,
    file_len: u64,
    first_page: u64,
    pages: u64,
    deadline: CallerDeadline,
) -> bool {
    let Some(owner) = pager_frame_owner() else {
        demand_decline(4, 0);
        return false;
    };
    let Some(group) = multitask::current_user_job_charge_group() else {
        demand_decline(5, 0);
        return false;
    };
    let end = first_page + pages;
    let mut from = first_page;
    let mut buffer: Vec<u8> = Vec::new();
    let started = crate::arch::clock::monotonic_nanos();
    let mut claim = REGISTRY
        .lock()
        .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES);
    loop {
        // A claim may have evicted another demand object; drain retired slots
        // outside the lock before checking free memory or supplying new frames.
        drain_retired_frame_sources(16);
        match claim {
            Ok(GapClaim::Done) => return true,
            Ok(GapClaim::Wait { resume }) => {
                from = resume;
                let Some(next_claim) =
                    wait_for_demand_fill_progress(object, from, end, started, deadline)
                else {
                    demand_decline(6, 0);
                    return false;
                };
                claim = next_claim;
            }
            Ok(GapClaim::Run {
                start,
                pages: run,
                resume,
            }) => {
                from = resume;
                let admitted = crate::memory::phys::free_bytes()
                    >= DEMAND_FREE_RESERVE_BYTES + run * PAGE_SIZE;
                let filled = admitted
                    && fill_demand_run(
                        t, source, object, owner, group, file_len, start, run, &mut buffer,
                        deadline,
                    );
                if !filled {
                    REGISTRY.lock().unclaim(object, start, run);
                    wake_demand_fill_waiters();
                    if !admitted {
                        demand_decline(7, 0);
                    }
                    return false;
                }
                wake_demand_fill_waiters();
                claim = REGISTRY
                    .lock()
                    .claim_gap(&KernelSources, object, from, end, DEMAND_FILL_RUN_PAGES);
            }
            Err(error) => {
                demand_decline(8, library_error_detail(error));
                return false;
            }
        }
    }
}

fn fill_demand_run(
    t: MmTarget,
    source: &FileMappingSource,
    object: u64,
    owner: FrameSourceOwner,
    group: usize,
    file_len: u64,
    start: u64,
    run: u64,
    buffer: &mut Vec<u8>,
    deadline: CallerDeadline,
) -> bool {
    let offset = start * PAGE_SIZE;
    let want = (run * PAGE_SIZE).min(file_len.saturating_sub(offset)) as usize;
    // A successful read overwrites every supplied byte. Preserve capacity
    // and initialized length across adjacent runs instead of zeroing 1 MiB
    // before every read; a short fill never publishes any of this buffer.
    buffer.resize(want, 0);
    match read_source_range(t, source, offset, buffer, deadline) {
        Ok(read) if read == want => {}
        Ok(read) => {
            demand_decline(9, read as u64);
            return false;
        }
        Err(errno) => {
            demand_decline(10, errno as u64);
            return false;
        }
    }
    for (index, bytes) in buffer.chunks(PAGE_SIZE as usize).enumerate() {
        let page = start + index as u64;
        let mut supplied =
            REGISTRY
                .lock()
                .supply_claimed(&KernelSources, object, owner, page, group, bytes);
        if matches!(
            supplied,
            Err(crate::library_cache::LibraryError::Source(
                kernel_mm::api::frame_source::FrameSourceError::NoSlots
                    | kernel_mm::api::frame_source::FrameSourceError::NoMemory
            ))
        ) {
            drain_retired_frame_sources(32);
            supplied =
                REGISTRY
                    .lock()
                    .supply_claimed(&KernelSources, object, owner, page, group, bytes);
        }
        if let Err(error) = supplied {
            demand_decline(11, library_error_detail(error));
            return false;
        }
    }
    true
}
