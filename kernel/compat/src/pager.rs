//! Owner: compat owns normal-time adoption; pagerd owns mapping policy.
//! Boundary: one worker-bound reply consumes one fixed fault and frame grant.
//! Lifecycle: claim, validate, map or reject, release donation, then wake.
//! Concurrency: token generation, worker identity, and charge token are exact.
//! Failure: stale grants or failed maps revoke authority before owner wakeup.
//! Forbidden: housekeeping dispatch, generic reply caps, and retained grants.
//! Evidence: PagerFaultSlotLifecycle, PagerFrameGrantLifecycle, focused tests.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::memory as mm_api;
use crate::multitask as ps_api;
use rustos_user_abi::pager::{
    PagerFaultDispatchWire, PagerFaultReplyWire, PagerFaultRequestWire, PagerVmRegionWire,
};
use x86_64::{PhysAddr, VirtAddr, structures::paging::PageTableFlags};

static FIRST_ANONYMOUS_FAULT_COMPLETED: AtomicBool = AtomicBool::new(false);
static COMPLETED_ANONYMOUS_FAULTS: AtomicU64 = AtomicU64::new(0);
static LAST_CENSUS_FINGERPRINT: AtomicU64 = AtomicU64::new(0);
static CENSUS_QUIET_CALLS: AtomicU64 = AtomicU64::new(0);
/// Quiet census calls between forced emissions (one call per 256 refill passes).
const CENSUS_QUIET_STRIDE: u64 = 64;
static REJECTED_ANONYMOUS_FAULT_GRANTS: AtomicU64 = AtomicU64::new(0);
static REJECTED_ANONYMOUS_FAULT_MAPS: AtomicU64 = AtomicU64::new(0);
/// Pages populated around a fault rather than by a fault of their own.
static POPULATED_RUN_PAGES: AtomicU64 = AtomicU64::new(0);
static ANON_FOLIO_FAULTS: AtomicU64 = AtomicU64::new(0);
/// Newly published hardware 2 MiB leaves, excluding races won by another CPU.
static ANON_HUGE_FAULTS: AtomicU64 = AtomicU64::new(0);
/// Anonymous faults ring0 could not serve because the wired reserve was empty.
static RING0_FAULTS_WITHOUT_FRAME: AtomicU64 = AtomicU64::new(0);
/// Anonymous faults restarted because a VMA writer held the publication.
static CONTENDED_ANONYMOUS_FAULTS: AtomicU64 = AtomicU64::new(0);
/// Intermediate page tables published by the fault path itself.
///
/// `mmap` no longer builds page tables for the range it reserves, so this is
/// the whole page-table cost of anonymous memory: one table per 2 MiB actually
/// touched, rather than one per 2 MiB reserved.
static LAZY_TABLES_PUBLISHED: AtomicU64 = AtomicU64::new(0);
/// Table frames returned because another installer won the same directory entry.
static LAZY_TABLE_CAS_LOST: AtomicU64 = AtomicU64::new(0);
/// Faults refused because no frame was available to hold a page table.
static LAZY_TABLE_SUPPLY_EXHAUSTED: AtomicU64 = AtomicU64::new(0);
/// Anonymous first touches whose access was a *read*.
///
/// Counted because it decides whether a shared zero page is worth building. A
/// read first touch is the only case a zero page helps, and Linux's own answer
/// there (map the shared page read-only, copy on the later write) needs a COW
/// path this fault context cannot perform. Measure the case before paying for
/// the machinery.
static READ_FIRST_TOUCHES: AtomicU64 = AtomicU64::new(0);
/// Present-write COW faults completed in the faulting task.
static COMPLETED_COW_WRITES: AtomicU64 = AtomicU64::new(0);
/// COW faults restarted because a VMA, frame, or TLB mutation was busy.
static CONTENDED_COW_WRITES: AtomicU64 = AtomicU64::new(0);
/// Present-write candidates rejected after exact PTE/ledger validation.
static REJECTED_COW_WRITES: AtomicU64 = AtomicU64::new(0);

static SHORTAGE: ShortageEpisode = ShortageEpisode::new();
static SHORTAGE_RETRIES: AtomicU64 = AtomicU64::new(0);

/// The outcome of a fault that found no frame anywhere.
fn frame_shortage_outcome() -> AnonymousFaultOutcome {
    let now = crate::arch::clock::monotonic_nanos().max(1);
    let (since, within_grace) = SHORTAGE.record_empty_supply(now);
    if !within_grace {
        return AnonymousFaultOutcome::Refused;
    }
    // Keep the ring0 watchdog's fallback informed of who is asking, exactly as
    // an outright refusal would.
    if let Some(process_id) = ps_api::current_user_process_id() {
        crate::oom_watchdog::note_refused_fault(process_id, now / 1_000_000);
    }
    let retries = SHORTAGE_RETRIES.fetch_add(1, Ordering::Relaxed) + 1;
    if retries == 1 || retries.is_multiple_of(4096) {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-frame-shortage-retry",
            retries,
            now.saturating_sub(since) / 1_000_000,
        );
    }
    AnonymousFaultOutcome::Retry
}

/// A fault found a frame: the episode, if any, is over.
fn frame_supply_recovered() {
    SHORTAGE.recovered();
}

/// Pages ring0 offers to populate for this fault, including the faulting page.
///
/// Bounded by the VMA's own remaining extent, so a run never crosses into a
/// range this fault carries no authority for, and by
/// `PAGER_FAULT_RUN_PAGES_MAX`. An unresolvable region offers exactly the
/// faulting page: the guaranteed one.
fn offered_run_pages(request: PagerFaultRequestWire) -> u32 {
    use rustos_user_abi::pager::PAGER_PAGE_BYTES;

    let Ok(snapshot) = ps_api::validate_fault_request(request) else {
        return 1;
    };
    let Some(remaining) = snapshot.region.end.checked_sub(request.virtual_address) else {
        return 1;
    };
    // The published run length, which the validator keeps at or below
    // `PAGER_FAULT_RUN_PAGES_MAX`, so the offer stays a canonical wire value.
    let run_pages = u64::from(crate::pager_policy::anonymous_policy().fault_run_pages);
    let pages = remaining / PAGER_PAGE_BYTES;
    u32::try_from(pages.min(run_pages)).unwrap_or(1).max(1)
}

fn offered_run_pages_for_reply(request: PagerFaultRequestWire) -> u32 {
    use rustos_user_abi::pager::PAGER_PAGE_BYTES;

    let run_pages = u64::from(crate::pager_policy::anonymous_policy().fault_run_pages);
    match ps_api::validate_fault_request(request) {
        Ok(snapshot) => {
            let Some(remaining) = snapshot.region.end.checked_sub(request.virtual_address) else {
                return 1;
            };
            u32::try_from((remaining / PAGER_PAGE_BYTES).min(run_pages))
                .unwrap_or(1)
                .max(1)
        }
        // On a concurrent VMA seqlock retry (`Unstable`) or rewrite (`Stale`),
        // never collapse the offer to 1 and falsely accuse `pagerd` of sending
        // a malformed multi-page reply; `complete_cached_file_reply` revalidates
        // the exact extent under the process-state lock before mapping any page.
        Err(ps_api::PagerVmaError::Unstable | ps_api::PagerVmaError::Stale) => {
            u32::try_from(run_pages)
                .unwrap_or(1)
                .clamp(1, rustos_user_abi::pager::PAGER_FAULT_RUN_PAGES_MAX)
        }
        Err(_) => 1,
    }
}

pub(crate) fn dispatch_wire(reservation: ps_api::PagerFaultReservation) -> PagerFaultDispatchWire {
    PagerFaultDispatchWire {
        request: reservation.request,
        zeroed_frame_capability: reservation.zeroed_frame_capability,
        granted_frame_rights: reservation.granted_frame_rights,
        map_run_pages_offered: offered_run_pages(reservation.request),
        reserved1: [0; 2],
    }
}

fn reply_dispatch_wire(reservation: ps_api::PagerFaultReservation) -> PagerFaultDispatchWire {
    PagerFaultDispatchWire {
        request: reservation.request,
        zeroed_frame_capability: reservation.zeroed_frame_capability,
        granted_frame_rights: reservation.granted_frame_rights,
        map_run_pages_offered: offered_run_pages_for_reply(reservation.request),
        reserved1: [0; 2],
    }
}

fn frame_binding(
    reservation: ps_api::PagerFaultReservation,
) -> mm_api::frame_capability::FrameGrantBinding {
    mm_api::frame_capability::FrameGrantBinding {
        fault_token: reservation.token,
        process_generation: reservation.request.process_generation,
        mm_generation: reservation.request.mm_generation,
        vma_generation: reservation.request.vma_generation,
        pager_epoch: reservation.request.object.pager_epoch,
    }
}

fn cancel_grant(reservation: ps_api::PagerFaultReservation) {
    if reservation.zeroed_frame_capability == 0 {
        return;
    }
    let _ = mm_api::frame_capability::cancel_frame_grant(
        reservation.zeroed_frame_capability,
        frame_binding(reservation),
    );
}

/// Wakes only the task still blocked on this exact fault token and publishes a
/// real reply-handoff token. A delayed pager reply cannot wake a later wait.
fn wake_fault_owner(fault_token: u64, task_id: u64) -> bool {
    ps_api::complete_pager_fault_wake_handoff(fault_token, task_id)
}

fn finish_without_mapping(reservation: ps_api::PagerFaultReservation) {
    cancel_grant(reservation);
    let _ = ps_api::consume_pager_fault_reply(reservation.token);
    let _ = wake_fault_owner(reservation.token, reservation.request.task_id);
}

fn anonymous_fault_exec_policy(region: PagerVmRegionWire) -> mm_api::address_space::ExecMemoryPolicy {
    use mm_api::address_space::ExecMemoryPolicy;
    use rustos_user_abi::pager::{VM_OBJECT_ANONYMOUS, VM_SHARING_PRIVATE, VM_PROT_WRITE, VM_PROT_EXECUTE};
    // Only called while the exact VMA install permit is held. RWX publication
    // already required the target address space's immutable execution policy.
    if region.object.object_type == VM_OBJECT_ANONYMOUS && region.object.backing_service == 0
        && region.sharing == VM_SHARING_PRIVATE && region.prot & VM_PROT_WRITE != 0
        && region.prot & VM_PROT_EXECUTE != 0 {
        ExecMemoryPolicy::AllowRwx
    } else {
        ExecMemoryPolicy::StrictWx
    }
}

fn page_flags(rights: u32) -> PageTableFlags {
    use rustos_user_abi::pager::{VM_PROT_EXECUTE, VM_PROT_WRITE};

    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if rights & VM_PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if rights & VM_PROT_EXECUTE == 0 {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

/// Serves one anonymous first-touch fault entirely inside ring0.
///
/// This is the Zircon split. An anonymous page has no backing store and no
/// external owner, so supplying a zeroed frame for it is a *mechanism*, not a
/// policy: every input the decision needs - process, MM and VMA generations,
/// object identity, and the access against `region.prot` - is already held and
/// already validated by ring0's own `lookup`. Routing it through a user pager
/// only asked another process to recompute an answer ring0 had, and then
/// revalidated the whole thing again on the way back. Zircon resolves
/// anonymous VMOs in the kernel for the same reason and keeps its user pager
/// for VMOs created by `zx_pager_create_vmo`; RustOS keeps pagerd for the same
/// pager-backed cases, which is where `page_cache.rs` policy - load ownership,
/// COW, dirty writeback, eviction, provider restart - actually lives.
///
/// The faulting task never blocks: it returns straight to the instruction that
/// faulted. There is no fault slot, no frame grant, no donation, and no reply
/// custody, so none of those resources can be exhausted by anonymous paging,
/// and no other process has to be scheduled for this fault to make progress.
///
/// `prot` comes from the snapshot the caller already took. The exact VMA
/// publication permit below prevents an unmap/protect writer from changing the
/// prepared leaf until its one atomic install has completed, so a stale `prot`
/// can never reach a PTE.
/// Outcome of resolving a `PAGE_GUARD` page fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuardFaultOutcome {
    /// The one-shot guard was triggered and cleared; caller should deliver `STATUS_GUARD_PAGE_VIOLATION`.
    GuardTriggered,
    /// Contended with a writer or concurrent installer; restart the instruction.
    Retry,
    /// The page is not a valid guarded page.
    NotGuard,
}

/// Resolves a `PRESENT` `GUARD_USER_LEAF` fault under `IF=0`.
pub fn serve_present_guard_page_fault(
    request: PagerFaultRequestWire,
    _region: PagerVmRegionWire,
) -> GuardFaultOutcome {
    let (permit, region) = match ps_api::current_pager_fault_install_permit(request) {
        Ok(held) => held,
        Err(ps_api::PagerVmaError::Unstable) => return GuardFaultOutcome::Retry,
        Err(_) => return GuardFaultOutcome::NotGuard,
    };
    let res = mm_api::paging::try_clear_current_guard_leaf_at(
        VirtAddr::new(request.virtual_address),
        page_flags(region.prot),
        anonymous_fault_exec_policy(region),
    );
    drop(permit);
    match res {
        Ok(Some(true)) => {
            let _ = ps_api::consume_current_guard_page(request.virtual_address);
            GuardFaultOutcome::GuardTriggered
        }
        Ok(None) => GuardFaultOutcome::Retry,
        Ok(Some(false)) | Err(_) => GuardFaultOutcome::NotGuard,
    }
}

/// Resolves a `!PRESENT` lazy `PAGE_GUARD` fault under `IF=0`, mapping only the
/// single 4 KiB page (without huge pages or fault-around) and consuming its guard bit.
pub fn serve_lazy_guard_page_fault(
    request: PagerFaultRequestWire,
    _region: PagerVmRegionWire,
) -> GuardFaultOutcome {
    let (permit, region) = match ps_api::current_pager_fault_install_permit(request) {
        Ok(held) => held,
        Err(ps_api::PagerVmaError::Unstable) => return GuardFaultOutcome::Retry,
        Err(_) => return GuardFaultOutcome::NotGuard,
    };
    match ps_api::current_has_guard_page(request.virtual_address) {
        None => return GuardFaultOutcome::Retry,
        Some(false) => return GuardFaultOutcome::NotGuard,
        Some(true) => {}
    }
    if ensure_fault_tables(request, false).is_err() {
        return GuardFaultOutcome::Retry;
    }
    let Some(frame) = mm_api::frame_capability::take_pager_fault_frame()
        .or_else(mm_api::frame_capability::allocate_zeroed_frame)
    else {
        drop(permit);
        return match frame_shortage_outcome() {
            AnonymousFaultOutcome::Retry => GuardFaultOutcome::Retry,
            _ => GuardFaultOutcome::NotGuard,
        };
    };
    frame_supply_recovered();
    let installed = mm_api::paging::map_current_prepared_pager_fault_frame_at(
        VirtAddr::new(request.virtual_address),
        frame.as_u64(),
        page_flags(region.prot),
        anonymous_fault_exec_policy(region),
    );
    drop(permit);
    match installed {
        Ok(true) => {
            let _ = ps_api::consume_current_guard_page(request.virtual_address);
            GuardFaultOutcome::GuardTriggered
        }
        Ok(false) => {
            if !mm_api::frame_capability::return_pager_fault_frame(frame) {
                mm_api::phys::free_frame(frame);
            }
            GuardFaultOutcome::Retry
        }
        Err(_) => {
            if !mm_api::frame_capability::return_pager_fault_frame(frame) {
                mm_api::phys::free_frame(frame);
            }
            GuardFaultOutcome::NotGuard
        }
    }
}

pub fn serve_anonymous_first_touch(
    request: PagerFaultRequestWire,
    prot: u32,
) -> AnonymousFaultOutcome {
    serve_anonymous_first_touch_enabled(request, prot)
}

/// What populating one page of the caller's own anonymous memory did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PopulateOutcome {
    /// The page is resident (mapped now, or already was).
    Resident,
    /// A VMA writer held the publication or a frame/table was transiently
    /// unavailable; the caller may try the same page again.
    Retry,
    /// No published anonymous region grants this access to the page, so there
    /// is nothing ring0 could make resident (hole, `PROT_NONE`, read-only
    /// target of a write, or a backing that is not anonymous).
    NotPopulatable,
    /// Memory is exhausted: no frame could be found for the page.
    NoMemory,
}

/// Makes one page of the *calling task's own* anonymous mapping resident, by
/// running exactly the fault path a first touch would, from syscall context.
///
/// This is what `mlock` and `MADV_POPULATE_*` need and nothing else can supply:
/// the request is built from the caller's own published VMA snapshot, so the
/// same process, MM and VMA generations authorize it as authorize a real fault,
/// and `serve_anonymous_first_touch` re-validates them under its install permit.
/// It runs with interrupts disabled so it executes in the environment that body
/// was written for (the fault gate). A page another thread already mapped
/// resolves as `Resident` (the leaf CAS loses and the frame is returned).
/// Private-file and COW-shared leaves are never touched: they are resident by
/// construction, and a missing one has no ring0 source of bytes.
pub fn populate_current_anonymous_page(page: u64, write: bool) -> PopulateOutcome {
    use rustos_user_abi::pager::{
        PAGER_FAULT_ABI_VERSION, PAGER_PAGE_BYTES, VM_ACCESS_READ, VM_ACCESS_WRITE,
        VM_OBJECT_ANONYMOUS,
    };

    let page = page & !(PAGER_PAGE_BYTES - 1);
    let access = if write { VM_ACCESS_WRITE } else { VM_ACCESS_READ };
    let can_park = x86_64::instructions::interrupts::are_enabled()
        && !nucleus_core::util::lockdep::preemption_disabled();
    x86_64::instructions::interrupts::without_interrupts(|| {
        match ps_api::current_has_guard_page(page) {
            Some(true) => return PopulateOutcome::NotPopulatable,
            None => return PopulateOutcome::Retry,
            Some(false) => {}
        }
        let vma = match ps_api::current_pager_vma_snapshot(page, access) {
            Ok(vma) => vma,
            Err(ps_api::PagerVmaError::Unstable) => return PopulateOutcome::Retry,
            Err(_) => return PopulateOutcome::NotPopulatable,
        };
        let file = vma.region.object.object_type == rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE;
        if vma.task_id == 0 || !(vma.region.object.object_type == VM_OBJECT_ANONYMOUS || file && can_park) {
            return PopulateOutcome::NotPopulatable;
        }
        let Some(task_generation) = vma.task_id.checked_add(1) else {
            return PopulateOutcome::NotPopulatable;
        };
        let Some(object_offset) = page
            .checked_sub(vma.region.start)
            .and_then(|delta| vma.region.object_offset.checked_add(delta))
        else {
            return PopulateOutcome::NotPopulatable;
        };
        let request = PagerFaultRequestWire {
            version: PAGER_FAULT_ABI_VERSION,
            access,
            fault_flags: 0,
            reserved0: 0,
            fault_token: 0,
            process_handle: vma.region.process_handle,
            process_generation: vma.region.process_generation,
            task_id: vma.task_id,
            task_generation,
            mm_generation: vma.region.mm_generation,
            vma_generation: vma.region.vma_generation,
            virtual_address: page,
            object_offset,
            deadline_ns: 0,
            scheduling_domain: 0,
            charge_token: 0,
            object: vma.region.object,
            reserved1: [0; 2],
        };
        if file {
            return dispatch_file_fault(request, vma.region, ps_api::PagerContinuation::Syscall);
        }
        match serve_anonymous_first_touch_enabled(request, vma.region.prot) {
            AnonymousFaultOutcome::Mapped => PopulateOutcome::Resident,
            AnonymousFaultOutcome::Retry => PopulateOutcome::Retry,
            AnonymousFaultOutcome::Refused => PopulateOutcome::NoMemory,
        }
    })
}

static DENIED_FILE_FAULT_TOKENS: denial::FileFaultDenialTable =
    denial::FileFaultDenialTable::new();

fn note_file_fault_denied(token: u64) {
    DENIED_FILE_FAULT_TOKENS.note_denied(token);
}

fn file_fault_was_denied(token: u64) -> bool {
    DENIED_FILE_FAULT_TOKENS.was_denied(token)
}

/// Identical first touch for user instructions and syscall copies. Called
/// with interrupts masked and no locks. Only the fixed wait crosses the
/// scheduler trap. All I/O runs in the worker, never on this stack.
pub fn serve_private_file_fault(request: PagerFaultRequestWire, region: PagerVmRegionWire) -> PopulateOutcome {
    dispatch_file_fault(request, region, ps_api::PagerContinuation::UserException)
}

fn try_serve_cached_file_hit_fast(
    request: PagerFaultRequestWire,
) -> Option<PopulateOutcome> {
    let max_run = offered_run_pages(request).min(16) as usize;
    let mut pins: [Option<mm_api::frame_source::FrameSourcePin>; 16] = [const { None }; 16];
    let pinned = {
        let registry = crate::library_cache::REGISTRY.try_lock()?;
        registry.try_pin_resident_prefix_stack(
            &crate::library_cache::KernelSources,
            &request,
            rustos_user_abi::syscall::IPC_SERVICE_PAGERD,
            max_run,
            &mut pins,
        )
    };
    if pinned == 0 {
        return None;
    }
    let (permit, live_region) = match ps_api::current_pager_fault_install_permit(request) {
        Ok(held) => held,
        Err(ps_api::PagerVmaError::Unstable | ps_api::PagerVmaError::Stale) => {
            return Some(PopulateOutcome::Retry);
        }
        Err(_) => return Some(PopulateOutcome::NotPopulatable),
    };
    let flags = page_flags(live_region.prot);
    let exec_policy = anonymous_fault_exec_policy(live_region);
    let mut page0_resident = false;
    for (index, slot) in pins.iter().take(pinned).enumerate() {
        let Some(va) = request.virtual_address.checked_add(index as u64 * 4096) else {
            break;
        };
        if va >= live_region.end {
            break;
        }
        let page_req = PagerFaultRequestWire {
            virtual_address: va,
            ..request
        };
        if ensure_fault_tables(page_req, false).is_err() {
            if index == 0 {
                drop(permit);
                return None;
            }
            break;
        }
        let Some(pin) = slot.as_ref() else { break };
        match mm_api::paging::map_current_prepared_cached_file_cow_at(
            VirtAddr::new(va),
            flags,
            exec_policy,
            pin,
        ) {
            Ok(true) => {
                if index == 0 {
                    page0_resident = true;
                }
            }
            Ok(false) => {
                if index == 0 {
                    page0_resident = true;
                } else {
                    break;
                }
            }
            Err(_) => {
                if index == 0 {
                    drop(permit);
                    return None;
                }
                break;
            }
        }
    }
    drop(permit);
    page0_resident.then_some(PopulateOutcome::Resident)
}

/// End-to-end fault/I/O deadline budget for external pager faults.
/// Decoupled from the CPU scheduler period (`charge.period_ns`, e.g. 10 ms)
/// because a cold file fault traverses `pagerd -> vfsd -> storaged -> DVM`.
const PAGER_FAULT_DEADLINE_BUDGET_NS: u64 =
    rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS.saturating_mul(1_000_000);
const _: () = assert!(PAGER_FAULT_DEADLINE_BUDGET_NS > 0);
const _: () = assert!(
    rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS
        <= rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS
);

#[inline]
const fn fault_deadline_ns(now_ns: u64) -> u64 {
    now_ns.saturating_add(PAGER_FAULT_DEADLINE_BUDGET_NS)
}

fn dispatch_file_fault(mut request: PagerFaultRequestWire, region: PagerVmRegionWire, continuation: ps_api::PagerContinuation) -> PopulateOutcome {
    let page = VirtAddr::new(request.virtual_address);
    if mm_api::paging::current_user_leaf_flags_at(page).is_some() {
        return PopulateOutcome::Resident;
    }
    if let Some(outcome) = try_serve_cached_file_hit_fast(request) {
        return outcome;
    }
    let Some(charge) = ps_api::current_pager_charge_snapshot() else { return PopulateOutcome::NotPopulatable };
    request.deadline_ns = fault_deadline_ns(crate::arch::clock::monotonic_nanos());
    request.scheduling_domain = charge.scheduling_domain;
    request.charge_token = charge.charge_token;
    let res = match ps_api::reserve_pager_fault_with_dispatch_grant(request, region.fault_endpoint, |_, _| Ok((0, region.prot))) {
        Ok(res) => res,
        Err(ps_api::PagerFaultSlotError::Pressure | ps_api::PagerFaultSlotError::Stale) => {
            return PopulateOutcome::Retry;
        }
        Err(_) => return PopulateOutcome::NotPopulatable,
    };
    if !ps_api::arm_block_current_task_on_pager_fault(res.token)
        || ps_api::commit_pager_fault_block_and_yield(res.token, continuation) != Some(true) {
        let _ = ps_api::cancel_block_current_task();
        let _ = ps_api::cancel_pager_fault(res.token, ps_api::PagerFaultState::FaultPending);
        return PopulateOutcome::NotPopulatable;
    }
    // Waking is not proof of supply. Only an explicit pager denial on an
    // unchanged live VMA reaches the fault policy; `RETRY_AFTER`, cancellation,
    // deadline expiry, and concurrent VMA rewrites remain restartable.
    if mm_api::paging::current_user_leaf_flags_at(page).is_some() {
        PopulateOutcome::Resident
    } else if ps_api::validate_fault_request(res.request).is_err() {
        PopulateOutcome::Retry
    } else if file_fault_was_denied(res.token) {
        PopulateOutcome::NotPopulatable
    } else {
        PopulateOutcome::Retry
    }
}

/// Resolves one exact private COW write without leaving exception context.
///
/// The VMA permit prevents unmap/protect from invalidating the fault request.
/// The MM layer then validates the read-only COW PTE and its exact shared-frame
/// record, copies into an unpublished reserve frame, and uses a try-only TLB
/// transaction to replace the leaf. No IRQ-off path waits for another CPU.
pub fn serve_private_cow_write(
    request: PagerFaultRequestWire,
    kind: mm_api::phys::CowFrameKind,
) -> AnonymousFaultOutcome {
    let (permit, _) = match ps_api::current_pager_fault_install_permit(request) {
        Ok(held) => held,
        Err(ps_api::PagerVmaError::Unstable) => {
            CONTENDED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            return AnonymousFaultOutcome::Retry;
        }
        Err(_) => {
            REJECTED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            return AnonymousFaultOutcome::Refused;
        }
    };
    // A sole anonymous survivor can become writable even at the watermark.
    // Keep allocation outside the TLB and descriptor critical sections.
    let frame = mm_api::frame_capability::take_pager_fault_frame()
        .or_else(mm_api::frame_capability::allocate_zeroed_frame);
    if frame.is_some() { frame_supply_recovered(); }
    let outcome = mm_api::paging::resolve_current_cow_write_at(
        VirtAddr::new(request.virtual_address),
        frame,
        kind,
    );
    drop(permit);
    if !matches!(outcome, Ok(mm_api::paging::CowWriteResult::Replaced))
        && let Some(frame) = frame
        && !mm_api::frame_capability::return_pager_fault_frame(frame)
    {
        mm_api::phys::free_frame(frame);
    }
    match outcome {
        Ok(mm_api::paging::CowWriteResult::Replaced) => {
            let completed = COMPLETED_COW_WRITES.fetch_add(1, Ordering::Relaxed) + 1;
            if completed == 1 || completed.is_multiple_of(4096) {
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "pager-cow-write-complete",
                    request.process_handle,
                    request.virtual_address,
                );
            }
            AnonymousFaultOutcome::Mapped
        }
        Ok(mm_api::paging::CowWriteResult::PromotedInPlace) => {
            COMPLETED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            AnonymousFaultOutcome::Mapped
        }
        Ok(mm_api::paging::CowWriteResult::Retry) => {
            CONTENDED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            AnonymousFaultOutcome::Retry
        }
        Err(mm_api::paging::AddressSpaceError::OutOfFrames) if frame.is_none() => {
            let outcome = frame_shortage_outcome();
            if outcome == AnonymousFaultOutcome::Refused {
                REJECTED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            }
            outcome
        }
        Ok(mm_api::paging::CowWriteResult::NotCow) | Err(_) => {
            REJECTED_COW_WRITES.fetch_add(1, Ordering::Relaxed);
            AnonymousFaultOutcome::Refused
        }
    }
}

/// What ring0 did with one anonymous fault.
///
/// `Retry` is the case that must not be folded into `Refused`. A page fault is
/// restartable: when the only thing in the way is another thread editing this
/// process's VMA table, the correct answer is to resume the faulting
/// instruction and let it fault again, not to retire the thread. Returning to
/// user mode also restores the interrupt flag the fault gate cleared, so the
/// re-fault is a real backoff - the writer gets to finish, and this CPU can be
/// preempted in between.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AnonymousFaultOutcome {
    /// The page is mapped; resume the faulting instruction.
    Mapped,
    /// Transient contention with a VMA writer. Resume and re-fault.
    Retry,
    /// This fault carries no authority ring0 can satisfy. Retire the thread.
    Refused,
}

/// The IRQ-off body of `serve_anonymous_first_touch`.
///
/// Its permitted work is a lock-free VMA permit, IRQ-safe frame supply and
/// zero-to-present table/leaf publications. Huge-page and fault-around work
/// remain bounded by the published pager policy. It never takes a process-state
/// lock, enters the global TLB protocol, or enables interrupts.
fn serve_anonymous_first_touch_enabled(
    request: PagerFaultRequestWire,
    _prot: u32,
) -> AnonymousFaultOutcome {
    // Acquire before taking a reserve frame.  A writer that has withdrawn this
    // exact VMA wins cleanly; no frame is removed from the reserve in that
    // case, and no sleepable process-state validation runs with IF clear.
    let (permit, region) = match ps_api::current_pager_fault_install_permit(request) {
        Ok(held) => held,
        // The range is published but a writer holds it. Restarting the
        // instruction is the whole answer: it is cheaper than any wait we
        // could do here, it releases the interrupt flag on the way out, and
        // it re-validates from scratch. Counted separately from a refusal
        // because a rising retry rate is contention, not a defect.
        Err(ps_api::PagerVmaError::Unstable) => {
            let contended = CONTENDED_ANONYMOUS_FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
            if contended == 1 || contended.is_multiple_of(4096) {
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "pager-anon-install-contended",
                    contended,
                    request.virtual_address,
                );
            }
            return AnonymousFaultOutcome::Retry;
        }
        Err(_) => {
            let rejected = REJECTED_ANONYMOUS_FAULT_MAPS.fetch_add(1, Ordering::Relaxed) + 1;
            if rejected == 1 || rejected.is_multiple_of(16) {
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "pager-anon-publication-rejected",
                    rejected,
                    request.virtual_address,
                );
            }
            return AnonymousFaultOutcome::Refused;
        }
    };

    // The permit supplies the authoritative protection for every page this
    // fault may publish. Do not carry an independently supplied protection
    // value into a speculative 2 MiB install.
    let prot = region.prot;
    let policy = crate::pager_policy::anonymous_fault_policy_irq_off();
    if let Some(start) = anon_huge_start(
        region,
        request.virtual_address,
        request.access,
        request.fault_flags,
        policy.huge_page_enabled,
    )
    .filter(|&start| {
        !ps_api::current_process_has_write_watch()
            && ps_api::current_range_has_guard_page(start, start + 2 * 1024 * 1024) == Some(false)
    }) {
        // Only prepare the PD: installing a PT here would consume the empty
        // directory entry that the huge leaf must claim. The mapper reserves
        // an unpublished PT for future split before exposing any huge leaf.
        if let Err(outcome) = ensure_fault_tables(request, true) {
            return outcome;
        }
        if let Some(populated) = mm_api::paging::try_map_current_anon_huge_at(
            VirtAddr::new(start),
            page_flags(prot),
            supply_fault_table_frame,
            release_fault_table_frame,
        ) {
            drop(permit);
            frame_supply_recovered();
            // Some(0) means a concurrent fault already installed the matching
            // huge leaf; it resolves this fault without claiming a new install.
            if populated != 0 {
                let total = ANON_HUGE_FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
                if total == 1 || total.is_multiple_of(256) {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "pager-anon-huge-installed",
                        total,
                        populated,
                    );
                }
            }
            return complete_anonymous_install(request, Ok(populated != 0), populated, None);
        }
    }

    // Intermediate tables, before any data frame is drawn.
    //
    // `mmap` reserves address space and nothing else, so the tables that hold
    // this leaf may not exist yet. Publishing them here is the same
    // not-present-to-present transition as the leaf below and owes no
    // shootdown; what it must not do is consume a data frame first and then
    // discover it has nowhere to put it.
    if let Err(outcome) = ensure_fault_tables(request, false) {
        return outcome;
    }

    let run_pages = policy.fault_run_pages;
    let folio = anon_folio_start(region, request.virtual_address, request.access, run_pages)
    .filter(|&start| {
        ps_api::current_range_has_guard_page(
            start,
            start + mm_api::paging::ANON_FOLIO_BYTES as u64,
        ) == Some(false)
    })
    .and_then(|start| {
        mm_api::paging::try_map_current_prepared_anon_folio(
            VirtAddr::new(start),
            VirtAddr::new(request.virtual_address),
            page_flags(prot),
            anonymous_fault_exec_policy(region),
        )
    });
    let (installed, populated, single_frame) = if let Some(populated) = folio {
        (Ok(true), populated, None)
    } else {
        match install_single_anonymous_fault(request, prot, region, run_pages) {
            Ok(result) => result,
            Err(outcome) => return outcome,
        }
    };
    // This is the writer/installer handoff point. Bookkeeping and single-page
    // rollback must not delay the VMA writer once publication has ended.
    drop(permit);
    if folio.is_some() {
        frame_supply_recovered();
        let total = ANON_FOLIO_FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
        if total == 1 || total.is_multiple_of(1024) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-anon-folio-installed",
                total,
                populated,
            );
        }
    }
    complete_anonymous_install(request, installed, populated, single_frame)
}

type FaultInstall = (Result<bool, mm_api::paging::AddressSpaceError>, u64, Option<PhysAddr>);

fn install_single_anonymous_fault(
    request: PagerFaultRequestWire,
    prot: u32,
    region: PagerVmRegionWire,
    run_pages: u32,
) -> Result<FaultInstall, AnonymousFaultOutcome> {
    // Frame supply, fast path first.
    //
    // The wired reserve is a *latency* device, not the supply: it is lock-free
    // and already zeroed, so the common fault never touches the physical
    // allocator. What it cannot be is the only source. It holds 128 frames and
    // its producer is a scheduled task, so making every anonymous page draw
    // from it caps sustained first-touch throughput at one producer turn per
    // 128 pages - against a boot that faults roughly twelve thousand pages in
    // its first two seconds. Measured that way it emptied 11,888 times before
    // `uiserver` died allocating a stack guard page.
    //
    // Falling back to the ordinary allocator here is sound, and the lock order
    // is why. `phys::alloc_frame` takes one IRQ-safe leaf spinlock and makes no
    // cross-CPU handshake. Every holder of that lock reaches it *after* the TLB
    // protocol - `unmap_prepared_pager_fault_pages_at` frees its frames only
    // once `flush_for_reclaim` has completed the shootdown - so no CPU can hold
    // it while waiting for an acknowledgement this interrupt-disabled CPU owes
    // it. That is exactly the property `ProcessStateLock` and the TLB protocol
    // lack, and it is why those two remain forbidden here.
    let frame = match mm_api::frame_capability::take_pager_fault_frame() {
        Some(frame) => frame,
        None => {
            let refused = RING0_FAULTS_WITHOUT_FRAME.fetch_add(1, Ordering::Relaxed) + 1;
            if refused.is_multiple_of(1024) || refused == 1 {
                nucleus_core::debug::record_milestone(
                    nucleus_core::debug::LogCategory::Compat,
                    "pager-ring0-anon-reserve-empty",
                    refused,
                    request.task_id,
                );
            }
            match mm_api::frame_capability::allocate_zeroed_frame() {
                Some(frame) => frame,
                // Both sources are empty: memory exhaustion. The governor gets
                // a bounded window to free the largest holder before this
                // thread is the one that dies (see `frame_shortage_outcome`).
                None => return Err(frame_shortage_outcome()),
            }
        }
    };
    frame_supply_recovered();
    let installed = mm_api::paging::map_current_prepared_pager_fault_frame_at(
        VirtAddr::new(request.virtual_address),
        frame.as_u64(),
        page_flags(prot),
        anonymous_fault_exec_policy(region),
    );
    // Fault-around, while the permit is still held.
    //
    // Anonymous first touch is overwhelmingly sequential, and the expensive
    // part of serving one page is no longer the mapping - it is the exception
    // entry itself. Populating the run the VMA can support turns roughly
    // twelve thousand boot faults into a few hundred. Every page past the
    // faulting one is best effort and shares this fault's exact authority: the
    // same permit, the same protection, and a run `offered_run_pages` has
    // already clipped to this VMA's own extent, so no page outside the region
    // that raised the fault can be touched.
    let populated = match installed {
        Ok(_) => populate_run_under_permit(request, prot, region.start, region.end, run_pages, anonymous_fault_exec_policy(region)),
        Err(_) => 0,
    };
    Ok((installed, populated, Some(frame)))
}

fn complete_anonymous_install(
    request: PagerFaultRequestWire,
    installed: Result<bool, mm_api::paging::AddressSpaceError>,
    populated: u64,
    single_frame: Option<PhysAddr>,
) -> AnonymousFaultOutcome {
    if populated != 0 {
        let before = POPULATED_RUN_PAGES.fetch_add(populated, Ordering::Relaxed);
        let total = before + populated;
        if crosses_report_boundary(before, total, 4096) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-fault-around-pages",
                total,
                populated,
            );
        }
    }
    // The ordinary path may have an unpublished frame after a CAS loss or
    // rejection. The folio path already returned all unpublished frames.
    if !matches!(installed, Ok(true))
        && let Some(frame) = single_frame
        && !mm_api::frame_capability::return_pager_fault_frame(frame)
    {
        mm_api::phys::free_frame(frame);
    }
    if installed.is_err() {
        // First occurrence *and* every 16th. A rejected mapping stalls exactly
        // the thread that faulted, so the one that matters most is the first;
        // reporting only every 16th is how this class stayed invisible until a
        // service failed to register several layers away.
        let rejected = REJECTED_ANONYMOUS_FAULT_MAPS.fetch_add(1, Ordering::Relaxed) + 1;
        if rejected == 1 || rejected.is_multiple_of(16) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-anon-map-rejected",
                rejected,
                request.virtual_address,
            );
        }
        return AnonymousFaultOutcome::Refused;
    }

    if request.access == rustos_user_abi::pager::VM_ACCESS_READ {
        READ_FIRST_TOUCHES.fetch_add(1, Ordering::Relaxed);
    }
    let completed = COMPLETED_ANONYMOUS_FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
    if completed.is_multiple_of(1024) || completed == 1 {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-anon-fault-progress",
            request.process_handle,
            request.virtual_address,
        );
    }
    if FIRST_ANONYMOUS_FAULT_COMPLETED
        // ORDERING: AcqRel publishes exactly one first-touch milestone;
        // failed Acquire observes the CPU that already published it.
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-anon-first-touch-complete",
            request.virtual_address,
            request.task_id,
        );
    }
    AnonymousFaultOutcome::Mapped
}

/// Whether a running total just crossed a reporting boundary.
///
/// `total.is_multiple_of(step)` is the usual gate here, and it is wrong for any
/// counter that advances by more than one: a fault publishes up to three tables
/// at once, so the total can step over the multiple and the counter goes silent
/// after its first line. That is exactly how a measurement stops measuring
/// without saying so.
fn crosses_report_boundary(before: u64, after: u64, step: u64) -> bool {
    before == 0 || before / step != after / step
}

/// A zeroed frame to hold a page table, from the same chain as a data leaf.
///
/// Reserve frames are already zeroed, which is exactly what an empty page table
/// is, so the common case publishes a table without touching the allocator.
fn supply_fault_table_frame() -> Option<u64> {
    mm_api::frame_capability::take_pager_fault_frame()
        .or_else(mm_api::frame_capability::allocate_zeroed_frame)
        .map(|frame| frame.as_u64())
}

/// Returns a table frame that never won its publication CAS.
fn release_fault_table_frame(frame: u64) {
    let frame = PhysAddr::new(frame);
    if !mm_api::frame_capability::return_pager_fault_frame(frame) {
        mm_api::phys::free_frame(frame);
    }
}

/// Publishes the intermediate tables this fault needs, before any data frame is
/// drawn.
///
/// Ordering it first means a table shortage refuses without also pulling a data
/// frame out of the reserve, and it leaves the leaf CAS the pure
/// not-present-to-present transition its contract describes.
fn ensure_fault_tables(
    request: PagerFaultRequestWire,
    directory_only: bool,
) -> Result<(), AnonymousFaultOutcome> {
    let mut exhausted = false;
    let mut released = 0_u64;
    let mut supply = || {
        let frame = supply_fault_table_frame();
        exhausted |= frame.is_none();
        frame
    };
    let mut release = |frame| {
        released += 1;
        release_fault_table_frame(frame);
    };
    let address = VirtAddr::new(if directory_only {
        request.virtual_address & !(mm_api::paging::ANON_HUGE_BYTES - 1)
    } else {
        request.virtual_address
    });
    let outcome = if directory_only {
        mm_api::paging::ensure_current_fault_directory_at(address, &mut supply, &mut release)
    } else {
        mm_api::paging::ensure_current_fault_tables_at(address, &mut supply, &mut release)
    };
    if released != 0 {
        let before = LAZY_TABLE_CAS_LOST.fetch_add(released, Ordering::Relaxed);
        let lost = before + released;
        if crosses_report_boundary(before, lost, 64) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-fault-table-cas-lost",
                lost,
                request.virtual_address,
            );
        }
    }
    match outcome {
        Ok(published) => {
            let published = published as u64;
            if published != 0 {
                let before = LAZY_TABLES_PUBLISHED.fetch_add(published, Ordering::Relaxed);
                let total = before + published;
                if crosses_report_boundary(before, total, 256) {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "pager-fault-table-installed",
                        total,
                        request.virtual_address,
                    );
                }
            }
            Ok(())
        }
        Err(_) => {
            if exhausted {
                let starved = LAZY_TABLE_SUPPLY_EXHAUSTED.fetch_add(1, Ordering::Relaxed) + 1;
                if starved == 1 || starved.is_multiple_of(64) {
                    nucleus_core::debug::record_milestone(
                        nucleus_core::debug::LogCategory::Compat,
                        "pager-fault-table-supply-exhausted",
                        starved,
                        request.virtual_address,
                    );
                }
            }
            if exhausted {
                return Err(frame_shortage_outcome());
            }
            Err(AnonymousFaultOutcome::Refused)
        }
    }
}

/// Installs the pages after the faulting one, up to the run this VMA can
/// support, and reports how many were published.
///
/// Called with the fault's own publication permit still held, so every page
/// here carries exactly the authority the faulting page did. It is strictly
/// best effort: the fault is already answered, so a page it cannot serve costs
/// a future fault and nothing else. It stops at the first page that is already
/// mapped, cannot be backed, or whose prepared leaf is gone - a run that keeps
/// going past a refusal would be spending frames on a range it has stopped
/// proving anything about.
fn populate_run_under_permit(
    request: PagerFaultRequestWire,
    prot: u32,
    region_start: u64,
    region_end: u64,
    run_pages: u32,
    exec_policy: mm_api::address_space::ExecMemoryPolicy,
) -> u64 {
    use rustos_user_abi::pager::{PAGER_FAULT_RUN_PAGES_MAX, PAGER_PAGE_BYTES};

    // Align the run down to its own size, the way Linux picks an mTHP folio:
    // `ALIGN_DOWN(address, PAGE_SIZE << order)`. Running forward from wherever
    // the fault happened makes consecutive runs overlap and re-probe pages a
    // neighbouring run already installed; aligned blocks tile the region
    // instead, so a sequential walk touches each block exactly once and a
    // re-fault inside a populated block finds it whole.
    //
    // How long the run is comes from the published policy rather than a ring0
    // constant: it trades zeroing latency against amplification under sparse
    // access, which is a workload judgement the pager owns. Reading it here is
    // a bounded sequence snapshot. If a writer overlaps both attempts, the
    // IRQ-off reader uses the compiled-in default; that changes only this
    // best-effort fault-around run. The policy validator keeps it a power of
    // two, which is what makes the alignment below tile rather than straddle.
    let run_pages = u64::from(run_pages);
    let block_bytes = run_pages * PAGER_PAGE_BYTES;
    let block_start = (request.virtual_address / block_bytes) * block_bytes;
    let Some(block_end) = block_start.checked_add(block_bytes) else {
        return 0;
    };
    // The run may never leave the region that raised this fault: outside it
    // this fault carries no authority. The block is aligned to its own size and
    // 512 is a multiple of it, so the whole run lives in the one page table
    // this fault already published.
    let first = block_start.max(region_start);
    let last = block_end.min(region_end);
    if last <= first {
        return 0;
    }

    // Surplus pages must keep working when the reserve is low, but consuming
    // that reserve for every neighbour makes a 16-page run drain it sixteen
    // times faster than demand alone. Supply the same policy-bounded run with
    // one user-class batch; the wired pool remains for demand and table pages.
    const MAX: usize = PAGER_FAULT_RUN_PAGES_MAX as usize;
    let wanted = (((last - first) / PAGER_PAGE_BYTES) as usize).saturating_sub(1).min(MAX - 1);
    if wanted == 0 {
        return 0;
    }
    let mut frames = [PhysAddr::new(0); MAX];
    let supplied = mm_api::frame_capability::allocate_zeroed_frames_batch(&mut frames[..wanted]);
    let mut unused = [PhysAddr::new(0); MAX];
    let mut unused_len = 0;
    let flags = page_flags(prot);
    let populated = install_fault_around_batch(
        first,
        last,
        request.virtual_address,
        &frames[..supplied],
        |address, frame| {
            if ps_api::current_has_guard_page(address) != Some(false) {
                return Err(());
            }
            mm_api::paging::map_current_prepared_pager_fault_frame_at(
                VirtAddr::new(address), frame.as_u64(), flags, exec_policy,
            ).map_err(|_| ())
        },
        |frame| {
            unused[unused_len] = frame;
            unused_len += 1;
        },
    );
    if unused_len != 0 {
        let mut failures = [(PhysAddr::new(0), mm_api::phys::FreeFrameError::AlreadyFree); MAX];
        assert_eq!(mm_api::phys::try_free_frames_batch(&unused[..unused_len], &mut failures), 0,
            "anonymous fault-around lost an unpublished frame");
    }
    populated
}

/// Every supplied frame is either installed once or returned once, including
/// an unattempted suffix after a map refusal. An already-present neighbour is
/// an ordinary CAS loss, so the rest of the admitted block may still populate.
fn install_fault_around_batch(
    first: u64,
    last: u64,
    fault: u64,
    frames: &[PhysAddr],
    mut install: impl FnMut(u64, PhysAddr) -> Result<bool, ()>,
    mut release: impl FnMut(PhysAddr),
) -> u64 {
    use rustos_user_abi::pager::PAGER_PAGE_BYTES;
    let mut consumed = 0;
    let mut populated = 0;
    let mut address = first;
    while address < last && consumed < frames.len() {
        if address != fault {
            let frame = frames[consumed];
            consumed += 1;
            match install(address, frame) {
                Ok(true) => populated += 1,
                Ok(false) => release(frame),
                Err(()) => {
                    release(frame);
                    break;
                }
            }
        }
        address += PAGER_PAGE_BYTES;
    }
    for &frame in &frames[consumed..] {
        release(frame);
    }
    populated
}

/// Publishes one census of the ring0 anonymous fault path.
///
/// Every counter here is otherwise only reported on its own first occurrence
/// and then at a stride, which is exactly wrong for diagnosing a boot: a run
/// where nothing completes and nothing is refused looks identical to a run
/// where the path was never entered. One periodic line that carries all of
/// them together is what distinguishes those two, and it is cheap because the
/// caller is a scheduled task, not the fault path.
pub fn record_anonymous_fault_census() {
    let completed = COMPLETED_ANONYMOUS_FAULTS.load(Ordering::Relaxed);
    let contended = CONTENDED_ANONYMOUS_FAULTS.load(Ordering::Relaxed);
    let refused = REJECTED_ANONYMOUS_FAULT_MAPS.load(Ordering::Relaxed);
    let reserve_misses = RING0_FAULTS_WITHOUT_FRAME.load(Ordering::Relaxed);
    let run_pages = POPULATED_RUN_PAGES.load(Ordering::Relaxed);
    // An unchanged fault path says nothing new, and every debugcon byte is a
    // VM exit (~40-100 us each under KVM): the seven rows below were ~9 KB/s on
    // an idle system. Emit when a counter moved, and otherwise only every
    // CENSUS_QUIET_STRIDE-th call so "never entered" stays distinguishable.
    let fingerprint = completed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(contended.rotate_left(13))
        .wrapping_add(refused.rotate_left(27))
        .wrapping_add(reserve_misses.rotate_left(41))
        .wrapping_add(run_pages.rotate_left(7))
        .wrapping_add(LAZY_TABLES_PUBLISHED.load(Ordering::Relaxed).rotate_left(19));
    let quiet_calls = CENSUS_QUIET_CALLS.fetch_add(1, Ordering::Relaxed);
    if LAST_CENSUS_FINGERPRINT.swap(fingerprint, Ordering::Relaxed) == fingerprint
        && !quiet_calls.is_multiple_of(CENSUS_QUIET_STRIDE)
    {
        return;
    }
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-served",
        completed,
        run_pages,
    );
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-stalled",
        contended,
        (refused << 32) | (reserve_misses & u64::from(u32::MAX)),
    );
    // Free physical memory alongside the fault counts, in one line, because
    // the two are only meaningful together. A boot that fails allocating a GPU
    // atlas and a boot that fails serving faults look identical from either
    // number on its own, and telling them apart by inference cost a full
    // debugging pass.
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-supply",
        mm_api::phys::free_bytes() / rustos_user_abi::pager::PAGER_PAGE_BYTES,
        mm_api::frame_capability::pager_fault_reserve_depth().unwrap_or(usize::MAX) as u64,
    );
    // The watermark beside the supply it gates: free pages above this reserve
    // are all user-class allocation may take, and the denial count is how many
    // times it was refused or cut short. Free pages at or below the reserve
    // with a rising count is memory pressure, not a fault-path defect.
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-watermark",
        mm_api::phys::min_free_bytes() / rustos_user_abi::pager::PAGER_PAGE_BYTES,
        mm_api::phys::user_watermark_denials(),
    );
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-access",
        READ_FIRST_TOUCHES.load(Ordering::Relaxed),
        COMPLETED_ANONYMOUS_FAULTS.load(Ordering::Relaxed),
    );
    // The page tables this path built, on the repeating census rather than on a
    // threshold milestone. A threshold line can be dropped by the log ring, and
    // a dropped line and a zero count are indistinguishable afterwards - which
    // is the difference between "reservation stopped building tables" and "no
    // measurement was taken".
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "pager-anon-census-tables",
        LAZY_TABLES_PUBLISHED.load(Ordering::Relaxed),
        (LAZY_TABLE_CAS_LOST.load(Ordering::Relaxed) << 32)
            | (LAZY_TABLE_SUPPLY_EXHAUSTED.load(Ordering::Relaxed) & u64::from(u32::MAX)),
    );
    record_memory_account();
}

/// Where used frames sit, in one bounded group of lines.
///
/// `mem-account-total`: arg0 = used pages, arg1 = `private << 32 | shared`
/// summed over every live process leaf ledger. `mem-account-kernel`: arg0 =
/// page-table pages charged to jobs, arg1 = pages of the largest private
/// holder. `mem-account-heap`: arg0/arg1 = heap pages total/used.
/// `mem-account-heap-spans`: arg0 = live heap allocations, arg1 = provenance
/// table slots. `mem-account-top-N`: arg0 = pid, arg1 = `private << 32 | shared`.
/// All but `mem-account-heap-spans` are emitted only while free memory is
/// under a quarter of usable, so a healthy boot is not charged for them.
fn record_memory_account() {
    use rustos_user_abi::pager::PAGER_PAGE_BYTES;
    // The live-span count is the only heap signal that predicts the provenance
    // table's growth, so it is reported on every census, not only under pressure.
    let (live_spans, tracker_slots) = mm_api::heap::tracked_allocations();
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "mem-account-heap-spans",
        live_spans as u64,
        tracker_slots as u64,
    );
    let usable = mm_api::phys::usable_bytes() / PAGER_PAGE_BYTES;
    let free = mm_api::phys::free_bytes() / PAGER_PAGE_BYTES;
    if free.saturating_mul(4) > usable {
        return;
    }
    let mut top = [ps_api::MemoryCensusEntry::default(); 6];
    let (total, count) = ps_api::memory_account(&mut top);
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "mem-account-total",
        usable.saturating_sub(free),
        (total.private_pages << 32) | (total.shared_pages & u64::from(u32::MAX)),
    );
    nucleus_core::debug::record_milestone(
        nucleus_core::debug::LogCategory::Compat,
        "mem-account-kernel",
        mm_api::kmem_charge::class_total_usage(mm_api::kmem_charge::Class::PageTable)
            / PAGER_PAGE_BYTES,
        total.processes,
    );
    if let Some((heap_total, heap_used)) = mm_api::heap::usage_bytes() {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "mem-account-heap",
            heap_total as u64 / PAGER_PAGE_BYTES,
            heap_used as u64 / PAGER_PAGE_BYTES,
        );
    }

    for (index, entry) in top[..count].iter().enumerate() {
        let name = [
            "mem-account-top-0",
            "mem-account-top-1",
            "mem-account-top-2",
            "mem-account-top-3",
            "mem-account-top-4",
            "mem-account-top-5",
        ][index];
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            name,
            entry.process_id,
            (entry.private_pages << 32) | (entry.shared_pages & u64::from(u32::MAX)),
        );
    }
}

/// Completes a reply received through the fixed pagerd rendezvous. The worker
/// identity check happens before this function claims any mapping authority;
/// generic IPC reply handles are intentionally not accepted here.
pub(crate) fn adopt_rendezvous_reply(
    reservation: ps_api::PagerFaultReservation,
    reply: PagerFaultReplyWire,
    pager_task_id: u64,
) -> Result<(), ps_api::PagerFaultSlotError> {
    let dispatch = reply_dispatch_wire(reservation);
    if reply.is_canonical_file_for(dispatch) {
        let claimed = ps_api::claim_pager_fault_reply_from_pager(reservation.token, pager_task_id)?;
        return complete_cached_file_reply(claimed, reply);
    }
    if dispatch.request.object.object_type == rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE
        && reply.is_canonical_for(dispatch.request)
        && matches!(
            reply.action,
            rustos_user_abi::pager::PAGER_ACTION_DENY | rustos_user_abi::pager::PAGER_ACTION_RETRY_AFTER
        )
    {
        let claimed = ps_api::claim_pager_fault_reply_from_pager(reservation.token, pager_task_id)?;
        if reply.action == rustos_user_abi::pager::PAGER_ACTION_DENY {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-file-refusal",
                reservation.request.virtual_address,
                reply.disposition,
            );
            note_file_fault_denied(reservation.token);
        }
        finish_without_mapping(claimed);
        return Ok(());
    }
    if !reply.is_canonical_zeroed_for(dispatch) {
        let claimed = ps_api::claim_pager_fault_reply_from_pager(reservation.token, pager_task_id)?;
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-file-malformed-reply",
            reservation.request.virtual_address,
            u64::from(reply.action) | (reply.map_run_pages << 16) | (u64::from(dispatch.map_run_pages_offered) << 32),
        );
        if dispatch.request.object.object_type == rustos_user_abi::pager::VM_OBJECT_FILE_PRIVATE {
            note_file_fault_denied(reservation.token);
        }
        finish_without_mapping(claimed);
        return Err(ps_api::PagerFaultSlotError::Malformed);
    }
    let claimed = ps_api::claim_pager_fault_reply_from_pager(reservation.token, pager_task_id)?;
    complete_claimed_reply(claimed, reply);
    Ok(())
}

/// Rejects a dispatched rendezvous request when pagerd's prevalidated output
/// buffer became unusable. Releasing the exact owner-bound slot wakes the
/// faulting task without mapping a frame, rather than leaving it stranded.
pub(crate) fn reject_rendezvous_dispatch(
    reservation: ps_api::PagerFaultReservation,
    pager_task_id: u64,
) -> Result<(), ps_api::PagerFaultSlotError> {
    let claimed = ps_api::claim_pager_fault_reply_from_pager(reservation.token, pager_task_id)?;
    finish_without_mapping(claimed);
    Ok(())
}

#[path = "pager/denial.rs"]
mod denial;
#[path = "pager/file_source.rs"]
mod file_source;
mod geometry;
mod shortage;
#[cfg(test)]
use geometry::{FRAME_SHORTAGE_GRACE_NS, SHORTAGE_EPISODE_GAP_NS};
use geometry::{anon_folio_start, anon_huge_start};
use shortage::ShortageEpisode;
use file_source::complete_cached_file_reply;

fn complete_claimed_reply(claimed: ps_api::PagerFaultReservation, reply: PagerFaultReplyWire) {
    let Ok(frame) = mm_api::frame_capability::take_frame_grant(
        reply.frame_capability,
        frame_binding(claimed),
        u64::from(reply.frame_rights),
    ) else {
        let rejected = REJECTED_ANONYMOUS_FAULT_GRANTS.fetch_add(1, Ordering::Relaxed) + 1;
        if rejected == 1 || rejected.is_multiple_of(16) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-anon-grant-rejected",
                rejected,
                claimed.request.task_id,
            );
        }
        // The reservation still owns its preallocated grant when pagerd's
        // reply cannot claim it. Return that exact authority to the reserve;
        // otherwise a malformed reply would leak both a grant slot and one of
        // the bounded exception-time frames.
        cancel_grant(claimed);
        let _ = ps_api::consume_pager_fault_reply(claimed.token);
        let _ = wake_fault_owner(claimed.token, claimed.request.task_id);
        return;
    };
    let mapped =
        ps_api::with_validated_fault_address_space(claimed.request, |_, extent, address_space| {
            address_space.map_prepared_pager_fault_frame_at(
                VirtAddr::new(claimed.request.virtual_address),
                frame.as_u64(),
                page_flags(reply.frame_rights),
                extent,
            )
        })
        .is_ok_and(|result| result.is_ok());
    if !mapped {
        let rejected = REJECTED_ANONYMOUS_FAULT_MAPS.fetch_add(1, Ordering::Relaxed) + 1;
        if rejected == 1 || rejected.is_multiple_of(16) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-anon-map-rejected",
                rejected,
                claimed.request.task_id,
            );
        }
        mm_api::phys::free_frame(frame);
    }
    if mapped {
        // Fault-around. The faulting page is served; populate the short run
        // pagerd asked for while we are still in ordinary syscall context.
        //
        // The wire validator only bounds `map_run_pages` by the global run
        // maximum. Clip it here to the run the VMA itself can still support,
        // so a pager cannot extend the run past the faulting region into a
        // guard or hole whose unused leaf this loop would otherwise fill with
        // a page carrying the faulting VMA's rights.
        let run_pages = reply
            .map_run_pages
            .min(u64::from(offered_run_pages(claimed.request)));
        populate_run(claimed.request, reply.frame_rights, run_pages);
    }
    let _ = ps_api::consume_pager_fault_reply(claimed.token);
    // A successful grant claim permanently transfers one wired reserve frame
    // into the target address space (or frees it after a rejected mapping).
    // Replace exactly that consumed frame before handing execution back to the
    // fault owner. This is ordinary pager syscall context, not exception
    // entry, and it closes the reserve lifecycle without running unrelated
    // housekeeping on either handoff path. Deferring this solely to the
    // housekeeping task lets a sustained fault-owner <-> pagerd handoff chain
    // consume all 64 frames and turn a valid non-present fault into SIGSEGV.
    let _ = mm_api::frame_capability::replenish_pager_fault_frames(1);
    let woke = wake_fault_owner(claimed.token, claimed.request.task_id);
    if mapped && woke {
        let completed = COMPLETED_ANONYMOUS_FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
        if completed.is_multiple_of(16) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-anon-fault-progress",
                claimed.request.process_handle,
                claimed.request.virtual_address,
            );
        }
    }
    if mapped
        && woke
        && FIRST_ANONYMOUS_FAULT_COMPLETED
            // ORDERING: AcqRel publishes exactly one first-touch milestone;
            // failed Acquire observes the worker that already published it.
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        nucleus_core::debug::record_milestone(
            nucleus_core::debug::LogCategory::Compat,
            "pager-anon-first-touch-complete",
            claimed.token,
            claimed.request.task_id,
        );
    }
}

/// Populates the pages after the faulting one, up to the run this fault asked
/// for. Shared by ring0's own anonymous resolution and by a pager reply.
///
/// Strictly best effort, and deliberately so. The faulting page is already
/// mapped; every page here only saves a *future* fault. So this allocates from
/// the ordinary allocator rather than the wired reserve, stops at the first
/// page it cannot serve, and never reports failure - a short allocator or a
/// racing mapping costs throughput, not correctness.
///
/// Authority comes from the same request: same region, same rights, and
/// `with_validated_fault_address_space` revalidates process, MM, VMA and object
/// generations for every page. A page whose leaf is already present is skipped
/// by `map_prepared_pager_fault_frame_at` returning `AlreadyMapped`, which ends
/// the run.
fn populate_run(request: PagerFaultRequestWire, rights: u32, run_pages: u64) {
    use rustos_user_abi::pager::{PAGER_FAULT_RUN_PAGES_MAX, PAGER_PAGE_BYTES};

    let requested = run_pages.min(u64::from(PAGER_FAULT_RUN_PAGES_MAX));
    if requested <= 1 {
        return;
    }
    let flags = page_flags(rights);
    let mut populated = 0_u64;
    for index in 1..requested {
        let Some(offset) = index.checked_mul(PAGER_PAGE_BYTES) else {
            break;
        };
        let Some(address) = request.virtual_address.checked_add(offset) else {
            break;
        };
        let Some(frame) = mm_api::frame_capability::allocate_zeroed_frame() else {
            break;
        };
        // Each page revalidates independently. A concurrent unmap or exec
        // between two pages of the same run must stop the run, not map into an
        // address space that no longer owns the range.
        let mapped = ps_api::with_validated_fault_address_space(request, |_, extent, space| {
            space.map_prepared_pager_fault_frame_at(
                VirtAddr::new(address),
                frame.as_u64(),
                flags,
                extent,
            )
        })
        .is_ok_and(|result| result.is_ok());
        if !mapped {
            mm_api::phys::free_frame(frame);
            break;
        }
        populated += 1;
    }
    if populated != 0 {
        let total = POPULATED_RUN_PAGES.fetch_add(populated, Ordering::Relaxed) + populated;
        if total.is_multiple_of(1024) {
            nucleus_core::debug::record_milestone(
                nucleus_core::debug::LogCategory::Compat,
                "pager-fault-around-pages",
                total,
                requested,
            );
        }
    }
}

/// Anonymous paging needs no housekeeping at all.
///
/// Ring0 answers an anonymous fault in the faulting task's own context and
/// holds the only map of the range, so there is no dispatch to drive, no reply
/// to adopt on a later turn, and no second replica to reconcile. Pager-backed
/// objects drain their own fixed rendezvous from pagerd directly. The hook
/// is also the normal-time reclamation boundary for withdrawn immutable source
/// capabilities. Last-pin Drop only queues; this hook may wait for an MM leaf
/// transition to finish before releasing descriptor custody and source charges.
pub fn service_deferred_work() -> usize {
    mm_api::frame_source::reclaim_frame_sources(64)
}

#[cfg(test)]
mod tests {
    use super::{
        FRAME_SHORTAGE_GRACE_NS, SHORTAGE_EPISODE_GAP_NS, crosses_report_boundary, dispatch_wire,
    };
    use super::geometry::shortage_window;
    use crate::multitask::{PagerFaultReservation, PagerFaultState};
    use rustos_user_abi::pager::{
        PAGER_FAULT_ABI_VERSION, PagerEndpointCapabilityWire, PagerFaultRequestWire,
        PagerObjectIdentityWire, VM_ACCESS_READ, VM_OBJECT_ANONYMOUS, VM_PROT_READ,
    };

    #[test]
    fn fault_around_batch_returns_cas_losers_and_the_unattempted_suffix_once() {
        use x86_64::PhysAddr;
        const PAGE: u64 = rustos_user_abi::pager::PAGER_PAGE_BYTES;
        let frames = [10, 11, 12, 13].map(|frame| PhysAddr::new(frame * PAGE));
        let mut attempted = alloc::vec::Vec::new();
        let mut released = alloc::vec::Vec::new();
        let installed = super::install_fault_around_batch(
            PAGE, 6 * PAGE, 3 * PAGE, &frames,
            |address, frame| {
                attempted.push((address, frame));
                match attempted.len() {
                    1 => Ok(true),
                    2 => Ok(false),
                    _ => Err(()),
                }
            },
            |frame| released.push(frame),
        );
        assert_eq!(installed, 1);
        assert_eq!(attempted, [(PAGE, frames[0]), (2 * PAGE, frames[1]), (4 * PAGE, frames[2])]);
        assert_eq!(released, frames[1..]);
    }

    #[test]
    fn fault_around_batch_accepts_short_supply_and_skips_the_demand_page() {
        use x86_64::PhysAddr;
        const PAGE: u64 = rustos_user_abi::pager::PAGER_PAGE_BYTES;
        let frames = [PhysAddr::new(10 * PAGE), PhysAddr::new(11 * PAGE)];
        let mut attempted = alloc::vec::Vec::new();
        let installed = super::install_fault_around_batch(
            PAGE, 17 * PAGE, PAGE, &frames,
            |address, frame| {
                attempted.push((address, frame));
                Ok(true)
            },
            |_| panic!("an installed frame must not be returned"),
        );
        assert_eq!(installed, 2);
        assert_eq!(attempted, [(2 * PAGE, frames[0]), (3 * PAGE, frames[1])]);
        assert_eq!(super::install_fault_around_batch(
            PAGE, 17 * PAGE, PAGE, &[],
            |_, _| panic!("empty supply cannot install"),
            |_| panic!("empty supply cannot release"),
        ), 0);
    }

    #[test]
    fn anon_huge_requires_one_complete_writable_private_committed_block() {
        use rustos_user_abi::pager::{
            PagerVmRegionWire, VM_ACCESS_WRITE, VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED,
            VM_FAULT_COW, VM_FAULT_PRESENT, VM_FAULT_PROTECTION, VM_OBJECT_FILE_PRIVATE,
            VM_PROT_EXECUTE, VM_PROT_WRITE, VM_SHARING_PRIVATE, VM_SHARING_SHARED,
        };
        const BYTES: u64 = super::mm_api::paging::ANON_HUGE_BYTES;
        let base = BYTES;
        let region = PagerVmRegionWire {
            start: base,
            end: base + BYTES,
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_ANONYMOUS,
                rights: VM_PROT_READ | VM_PROT_WRITE,
                ..Default::default()
            },
            sharing: VM_SHARING_PRIVATE,
            prot: VM_PROT_READ | VM_PROT_WRITE,
            commit_state: VM_COMMIT_COMMITTED,
            ..Default::default()
        };
        let check = |r, fault, access, flags, enabled| {
            super::anon_huge_start(r, fault, access, flags, enabled)
        };
        for offset in [0, 4096, BYTES - 4096] {
            assert_eq!(check(region, base + offset, VM_ACCESS_WRITE, 0, 1), Some(base));
        }
        assert_eq!(check(region, base, VM_ACCESS_WRITE, 0, 0), None);
        assert_eq!(check(region, base, VM_ACCESS_WRITE, 0, 2), None);
        assert_eq!(check(region, base, VM_ACCESS_READ, 0, 1), None);
        assert_eq!(check(region, base + 1, VM_ACCESS_WRITE, 0, 1), None);
        assert_eq!(check(region, base + BYTES, VM_ACCESS_WRITE, 0, 1), None);
        for flags in [VM_FAULT_PRESENT, VM_FAULT_PROTECTION, VM_FAULT_COW] {
            assert_eq!(check(region, base, VM_ACCESS_WRITE, flags, 1), None);
        }
        for ineligible in [
            PagerVmRegionWire { start: base + 4096, ..region },
            PagerVmRegionWire { end: base + BYTES - 4096, ..region },
            PagerVmRegionWire { sharing: VM_SHARING_SHARED, ..region },
            PagerVmRegionWire { commit_state: VM_COMMIT_RESERVED, ..region },
            PagerVmRegionWire { prot: VM_PROT_READ, ..region },
            PagerVmRegionWire { prot: VM_PROT_WRITE | VM_PROT_EXECUTE, ..region },
            PagerVmRegionWire {
                object: PagerObjectIdentityWire {
                    object_type: VM_OBJECT_FILE_PRIVATE,
                    ..region.object
                },
                ..region
            },
        ] {
            assert_eq!(check(ineligible, base + 4096, VM_ACCESS_WRITE, 0, 1), None);
        }
        // An unaligned region may still authorize complete interior blocks.
        let fringed = PagerVmRegionWire {
            start: base + 4096,
            end: base + 3 * BYTES - 4096,
            ..region
        };
        assert_eq!(check(fringed, base + BYTES, VM_ACCESS_WRITE, 0, 1), Some(base + BYTES));
        assert_eq!(check(fringed, fringed.start, VM_ACCESS_WRITE, 0, 1), None);
        assert_eq!(check(fringed, fringed.end - 4096, VM_ACCESS_WRITE, 0, 1), None);
        let overflow = PagerVmRegionWire {
            start: u64::MAX & !(BYTES - 1),
            end: u64::MAX,
            ..region
        };
        assert_eq!(check(overflow, overflow.start, VM_ACCESS_WRITE, 0, 1), None);
    }

    #[test]
    fn anon_folio_never_crosses_vma_or_exceeds_policy() {
        use rustos_user_abi::pager::{
            PagerVmRegionWire, VM_ACCESS_WRITE, VM_COMMIT_COMMITTED, VM_OBJECT_FILE_PRIVATE,
            VM_PROT_WRITE, VM_SHARING_PRIVATE, VM_SHARING_SHARED,
        };
        let base = 0x20_0000;
        let mut region = PagerVmRegionWire {
            start: base + 4096,
            end: base + 0x20_0000 + 8192,
            object: PagerObjectIdentityWire {
                object_type: VM_OBJECT_ANONYMOUS,
                ..Default::default()
            },
            sharing: VM_SHARING_PRIVATE,
            prot: VM_PROT_READ | VM_PROT_WRITE,
            commit_state: VM_COMMIT_COMMITTED,
            ..Default::default()
        };
        let interior = base + 0x10000;
        let check = |r, address, access, pages| super::anon_folio_start(r, address, access, pages);
        assert_eq!(check(region, interior + 4096, VM_ACCESS_WRITE, 16), Some(interior));
        assert_eq!(check(region, interior + 1, VM_ACCESS_WRITE, 16), None);
        assert_eq!(check(region, region.start, VM_ACCESS_WRITE, 16), None);
        assert_eq!(check(region, region.end - 4096, VM_ACCESS_WRITE, 16), None);
        assert_eq!(check(region, interior, VM_ACCESS_READ, 16), None);
        assert_eq!(check(region, interior, VM_ACCESS_WRITE, 4), None);
        region.sharing = VM_SHARING_SHARED;
        assert_eq!(check(region, interior, VM_ACCESS_WRITE, 16), None);
        region.sharing = VM_SHARING_PRIVATE;
        region.object.object_type = VM_OBJECT_FILE_PRIVATE;
        assert_eq!(check(region, interior, VM_ACCESS_WRITE, 16), None);
    }

    #[test]
    fn an_empty_frame_supply_is_retried_for_the_grace_and_then_refused() {
        let (since, retry) = shortage_window(0, 0, 1_000);
        assert_eq!((since, retry), (1_000, true));
        // Same episode: the start is kept and the window runs out.
        let step = SHORTAGE_EPISODE_GAP_NS / 2;
        let mut now = 1_000;
        let mut last = 1_000;
        while now - since < FRAME_SHORTAGE_GRACE_NS {
            let (kept, retry) = shortage_window(since, last, now);
            assert_eq!((kept, retry), (since, true));
            last = now;
            now += step;
        }
        assert_eq!(shortage_window(since, last, now), (since, false));
    }

    #[test]
    fn a_quiet_gap_starts_a_new_shortage_episode() {
        let since = 5_000;
        let last = 6_000;
        let later = last + SHORTAGE_EPISODE_GAP_NS + 1;
        // Long past the old window, but the supply was found again in between.
        let now = later + FRAME_SHORTAGE_GRACE_NS * 3;
        assert_eq!(shortage_window(since, now - SHORTAGE_EPISODE_GAP_NS - 1, now), (now, true));
    }

    fn reservation() -> PagerFaultReservation {
        PagerFaultReservation {
            token: 19,
            state: PagerFaultState::DispatchedToPager,
            request: PagerFaultRequestWire {
                version: PAGER_FAULT_ABI_VERSION,
                access: VM_ACCESS_READ,
                fault_token: 19,
                process_handle: 3,
                process_generation: 5,
                task_id: 7,
                task_generation: 8,
                mm_generation: 11,
                vma_generation: 13,
                virtual_address: 0x4000,
                deadline_ns: 17,
                scheduling_domain: 23,
                charge_token: 29,
                object: PagerObjectIdentityWire {
                    object_type: VM_OBJECT_ANONYMOUS,
                    rights: VM_PROT_READ,
                    slot: 31,
                    generation: 37,
                    pager_epoch: 41,
                    backing_generation: 43,
                    ..PagerObjectIdentityWire::default()
                },
                ..PagerFaultRequestWire::default()
            },
            endpoint: PagerEndpointCapabilityWire {
                slot: 43,
                generation: 47,
                rights: 1,
            },
            zeroed_frame_capability: 53,
            granted_frame_rights: VM_PROT_READ,
            dispatch_owner_task_id: 71,
        }
    }

    #[test]
    fn pager_rendezvous_wire_binds_exact_fault_subject_and_ticket() {
        let reservation = reservation();
        let wire = dispatch_wire(reservation);
        assert!(wire.is_canonical());
        assert_eq!(wire.request.fault_token, reservation.token);
        assert_eq!(wire.request.task_id, reservation.request.task_id);
        assert_eq!(
            wire.zeroed_frame_capability,
            reservation.zeroed_frame_capability
        );
        assert_eq!(wire.granted_frame_rights, reservation.granted_frame_rights);
    }

    #[test]
    fn a_counter_that_advances_by_more_than_one_still_reports() {
        // The first line always appears.
        assert!(crosses_report_boundary(0, 3, 256));
        // Stepping over the exact multiple must still report: a fault can add
        // three tables at once, and 255 -> 258 never equals a multiple of 256.
        assert!(crosses_report_boundary(255, 258, 256));
        assert!(!crosses_report_boundary(258, 260, 256));
        // Landing exactly on the boundary reports once, not twice.
        assert!(crosses_report_boundary(255, 256, 256));
        assert!(!crosses_report_boundary(256, 258, 256));
    }

    #[test]
    fn fault_deadline_uses_bounded_io_budget_not_scheduler_period() {
        let now = 1_000_000_000_u64;
        let expected_budget =
            rustos_user_abi::timeouts::PAGER_LIBRARY_READ_CALL_LIMIT_MS * 1_000_000;
        let deadline = super::fault_deadline_ns(now);
        assert_eq!(deadline, now + expected_budget);
        assert!(deadline - now >= 1_000_000_000, "disk fault deadline must far exceed 10ms scheduler period");
        assert!(deadline - now <= rustos_user_abi::performance::IPC_BULK_DATA_HARD_LIMIT_MS * 1_000_000);
        assert_eq!(super::fault_deadline_ns(u64::MAX - 1), u64::MAX);
        assert!(super::fault_deadline_ns(0) > 0);
    }

    #[test]
    fn denied_file_fault_tokens_are_generation_exact() {
        let slot_bits = rustos_user_abi::pager::PAGER_FAULT_TOKEN_SLOT_BITS;
        let gen1 = (1_u64 << slot_bits) | 1;
        let gen2 = (2_u64 << slot_bits) | 1;
        super::note_file_fault_denied(gen1);
        assert!(super::file_fault_was_denied(gen1));
        assert!(!super::file_fault_was_denied(gen2));
        super::note_file_fault_denied(gen2);
        assert!(!super::file_fault_was_denied(gen1));
        assert!(super::file_fault_was_denied(gen2));
    }
}
