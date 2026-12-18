//! Current-task pager authority and normal-context VMA publication.
//!
//! Exception entry uses CPU-local identity and atomic VMA publication, with
//! original Current-bank metadata as the fallback for an overlapping identity
//! publication. It never takes ProcessStateLock. Mapping publication and
//! revocation retain the target process
//! in normal syscall context, but publication no longer builds page tables:
//! it reserves address space and proves the range is free.

use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::{VirtAddr, instructions::interrupts};

use super::{owned_current_user_binding, published_current_identity};
use crate::multitask::{cpu_local, process_table};

/// Anonymous pages admitted by reservation, and the intermediate page-table
/// frames reservation-time preparation would have had to build for them.
///
/// The second number is the whole point of the change and is otherwise
/// invisible: preparation allocated one table frame per 2 MiB of *reserved*
/// address space before a byte was touched, so it is what a boot stops paying.
/// It is an upper bound - preparation reused a table that already existed -
/// and it is reported against `pager-fault-table-installed`, which counts the
/// tables the fault path actually builds for the memory a process touches.
static RESERVED_ANONYMOUS_PAGES: AtomicU64 = AtomicU64::new(0);
static AVOIDED_PREPARATION_TABLES: AtomicU64 = AtomicU64::new(0);

/// The tables reservation-time preparation would have built for `page_count`:
/// one per block at each level, plus one per level for the partial ends.
fn preparation_table_cost(page_count: u64) -> u64 {
    const PT_SPAN: u64 = 512;
    const PD_SPAN: u64 = PT_SPAN * 512;
    const PDPT_SPAN: u64 = PD_SPAN * 512;
    page_count.div_ceil(PT_SPAN) + page_count.div_ceil(PD_SPAN) + page_count.div_ceil(PDPT_SPAN)
}

fn record_reservation(page_count: u64) {
    let pages = RESERVED_ANONYMOUS_PAGES.fetch_add(page_count, Ordering::Relaxed) + page_count;
    let cost = preparation_table_cost(page_count);
    let before = AVOIDED_PREPARATION_TABLES.fetch_add(cost, Ordering::Relaxed);
    let avoided = before + cost;
    // A reservation adds more than one table, so an exact-multiple gate would
    // step over its boundary and stop reporting after the first line. Report
    // when the running total crosses a power of two: the stream still shows the
    // count growing, in O(log n) lines. The previous gate (every 256 tables)
    // fired about once per 85 four-kilobyte mappings, and each line is a
    // synchronous console frame of about 3.5 ms, so a loop of small mmaps
    // measured the console: p99 3.4 ms and a mean four times its median.
    if before == 0 || before.ilog2() != avoided.ilog2() {
        crate::debug::record_milestone(
            crate::debug::LogCategory::Memory,
            "pager-anon-reservation",
            pages,
            avoided,
        );
    }
}

pub(in crate::multitask) fn published_current_pager_binding() -> Option<(
    u64,
    process_table::ProcessHandle,
    process_table::ProcessIdentity,
)> {
    let (task_id, _, handle, _) = if let Some(identity) = published_current_identity() {
        identity.user_binding()?
    } else {
        // Caller retains this CPU's masked exception/Current scope. An odd
        // metadata publication is not absence: only the original physical bank
        // may supply the same joined task/process binding, never a catalog or
        // scalar slot fallback. A missing/foreign bank still refuses.
        owned_current_user_binding()?
    };
    let (owner_handle, owner_identity) = process_table::published_mm_vma_target(handle)?;
    Some((task_id, owner_handle, owner_identity))
}

/// Lock-free authority used to bill one pager fault to the exact native or
/// IPC-donated scheduling context that was executing at exception entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagerChargeSnapshot {
    pub context_slot: u64,
    pub context_generation: u64,
    pub scheduling_domain: u64,
    pub policy_epoch: u64,
    pub period_ns: u64,
    pub charge_token: u64,
}

/// Resolve pager billing without acquiring the scheduler lock.
pub fn current_pager_charge_snapshot() -> Option<PagerChargeSnapshot> {
    interrupts::without_interrupts(|| {
        let current_slot = cpu_local::current_cpu_task_slot()?;
        let (owner_slot, donated_reply) =
            crate::multitask::scheduler::borrowed_context_charge_token(current_slot)
                .unwrap_or((current_slot, 0));
        let stamp = crate::multitask::current_identity::read(owner_slot)?.pager_charge?;
        let expected_context_slot = u64::try_from(owner_slot).ok()?.checked_add(1)?;
        if stamp.context_slot != expected_context_slot
            || stamp.context_generation == 0
            || stamp.scheduling_domain == 0
            || stamp.policy_epoch == 0
            || stamp.period_ns == 0
        {
            return None;
        }
        Some(PagerChargeSnapshot {
            context_slot: stamp.context_slot,
            context_generation: stamp.context_generation,
            scheduling_domain: stamp.scheduling_domain,
            policy_epoch: stamp.policy_epoch,
            period_ns: stamp.period_ns,
            charge_token: if donated_reply != 0 {
                donated_reply
            } else {
                stamp.context_generation
            },
        })
    })
}

/// Admit a range and publish a VMA for one retained process.
///
/// No page table is built here. Reservation-time preparation made `mmap` cost
/// one frame per 2 MiB of *reserved* address space, so a large reservation paid
/// for memory it might never touch; the fault path now publishes the tables it
/// needs, and this admission only has to prove the range is free.
pub fn publish_pager_vma_for_process(
    process_id: u64,
    expected: Option<crate::multitask::pager_vma::ExpectedMm>,
    template: rustos_user_abi::pager::PagerVmRegionWire,
    ceiling: usize,
) -> Result<rustos_user_abi::pager::PagerVmRegionWire, crate::multitask::pager_vma::PagerVmaError> {
    publish_pager_vma_inner(process_id, expected, template, ceiling, true)
}

/// Publishes one private anonymous VMA over leaves that the caller has already
/// materialized in the page table (for example, eager PE section streaming or
/// privatized file views). Preserves stack-guard, `ExpectedMm`, VMA non-overlap,
/// ceiling, and `ExecMemoryPolicy` checks without requiring empty PTEs.
pub fn publish_resident_pager_vma_for_process(
    process_id: u64,
    expected: Option<crate::multitask::pager_vma::ExpectedMm>,
    template: rustos_user_abi::pager::PagerVmRegionWire,
    ceiling: usize,
) -> Result<rustos_user_abi::pager::PagerVmRegionWire, crate::multitask::pager_vma::PagerVmaError> {
    publish_pager_vma_inner(process_id, expected, template, ceiling, false)
}

fn publish_pager_vma_inner(
    process_id: u64,
    expected: Option<crate::multitask::pager_vma::ExpectedMm>,
    template: rustos_user_abi::pager::PagerVmRegionWire,
    ceiling: usize,
    require_vacant: bool,
) -> Result<rustos_user_abi::pager::PagerVmRegionWire, crate::multitask::pager_vma::PagerVmaError> {
    let retained = process_table::retain_process_by_pid(process_id)
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    let page_count = usize::try_from(
        (template.end.saturating_sub(template.start)) / rustos_user_abi::pager::PAGER_PAGE_BYTES,
    )
    .map_err(|_| crate::multitask::pager_vma::PagerVmaError::Pressure)?;
    retained.with_state_mut(|_, state| {
        // The current MM's immutable guard, vacancy proof and publication must
        // share state authority: exec can replace the ceiling between locks.
        if !state.mapping_below_stack_guard(template.start, template.end) {
            return Err(crate::multitask::pager_vma::PagerVmaError::Denied);
        }
        if require_vacant {
            let vacant = state
                .address_space()
                .user_range_is_unmapped(VirtAddr::new(template.start), page_count)
                .map_err(|_| crate::multitask::pager_vma::PagerVmaError::Pressure)?;
            if !vacant {
                return Err(crate::multitask::pager_vma::PagerVmaError::Overlap);
            }
        }
        let identity = retained
            .live_identity()
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
        crate::multitask::pager_vma::ExpectedMm::check(expected, identity)?;
        let (vma_handle, vma_identity) = retained
            .vma_owner()
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
        let published = crate::multitask::pager_vma::publish_for_policy(
            vma_handle,
            vma_identity,
            template,
            ceiling,
            state.address_space().exec_memory_policy(),
        )?;
        record_reservation(page_count as u64);
        Ok(published)
    })
}

/// Publishes one inherited VMA over a suspended fork child's cloned leaves.
///
/// Unlike ordinary mmap admission, fork is not reserving an empty page-table
/// range: `clone_user_space_cow` has already installed the child's resident
/// subset. The caller owns the child's suspended publication window and must
/// destroy the child if this publication fails. The VMA table still rejects
/// overlap, stale identity, and ceiling exhaustion before publishing.
pub fn publish_inherited_pager_vma_for_process(
    process_id: u64,
    template: rustos_user_abi::pager::PagerVmRegionWire,
    ceiling: usize,
) -> Result<rustos_user_abi::pager::PagerVmRegionWire, crate::multitask::pager_vma::PagerVmaError> {
    let retained = process_table::retain_process_by_pid(process_id)
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    let page_count = usize::try_from(
        (template.end.saturating_sub(template.start)) / rustos_user_abi::pager::PAGER_PAGE_BYTES,
    )
    .map_err(|_| crate::multitask::pager_vma::PagerVmaError::Pressure)?;
    if page_count == 0 {
        return Err(crate::multitask::pager_vma::PagerVmaError::Pressure);
    }
    let identity = retained
        .live_identity()
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    // Count only publications that actually reserved address space; a refused
    // overlap/ceiling/stale publication must not inflate the telemetry.
    let published = retained.with_state_mut(|_, state| {
        if process_table::published_live_process_identity(retained.handle()) != Some(identity) {
            return Err(crate::multitask::pager_vma::PagerVmaError::Stale);
        }
        crate::multitask::pager_vma::publish_for_policy(retained.handle(), identity, template, ceiling, state.address_space().exec_memory_policy())
    })?;
    record_reservation(page_count as u64);
    Ok(published)
}

/// Publishes a slice of inherited VMAs for a suspended fork child under one
/// process-state lock and one VMA writer lock.
pub fn publish_inherited_pager_vmas_for_process(
    process_id: u64,
    templates: &[rustos_user_abi::pager::PagerVmRegionWire],
    ceiling: usize,
) -> Result<(), crate::multitask::pager_vma::PagerVmaError> {
    if templates.is_empty() {
        return Ok(());
    }
    let mut total_pages = 0_usize;
    for template in templates {
        let page_count = usize::try_from(
            (template.end.saturating_sub(template.start)) / rustos_user_abi::pager::PAGER_PAGE_BYTES,
        )
        .map_err(|_| crate::multitask::pager_vma::PagerVmaError::Pressure)?;
        if page_count == 0 {
            return Err(crate::multitask::pager_vma::PagerVmaError::Pressure);
        }
        total_pages = total_pages
            .checked_add(page_count)
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Pressure)?;
    }
    let retained = process_table::retain_process_by_pid(process_id)
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    let identity = retained
        .live_identity()
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    retained.with_state_mut(|_, state| {
        if process_table::published_live_process_identity(retained.handle()) != Some(identity) {
            return Err(crate::multitask::pager_vma::PagerVmaError::Stale);
        }
        crate::multitask::pager_vma::publish_batch_for_policy(
            retained.handle(),
            identity,
            templates,
            ceiling,
            state.address_space().exec_memory_policy(),
        )
    })?;
    record_reservation(total_pages as u64);
    Ok(())
}

/// Resolve one current-task fault without scheduler or process-state locks.
pub fn current_pager_vma_snapshot(
    address: u64,
    access: u16,
) -> Result<crate::multitask::pager_vma::PagerVmaSnapshot, crate::multitask::pager_vma::PagerVmaError>
{
    interrupts::without_interrupts(|| {
        let (task_id, handle, process) = published_current_pager_binding()
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
        let region = crate::multitask::pager_vma::lookup(handle, process, address, access)?;
        Ok(crate::multitask::pager_vma::PagerVmaSnapshot {
            task_id,
            process_id: process.process_id(),
            region,
        })
    })
}

/// Resolve one current-task committed region without access-mask denial (for `PAGE_GUARD` faults).
pub fn current_pager_committed_vma_snapshot(
    address: u64,
) -> Result<crate::multitask::pager_vma::PagerVmaSnapshot, crate::multitask::pager_vma::PagerVmaError>
{
    interrupts::without_interrupts(|| {
        let (task_id, handle, process) = published_current_pager_binding()
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
        let region = crate::multitask::pager_vma::lookup_committed(handle, process, address)?;
        Ok(crate::multitask::pager_vma::PagerVmaSnapshot {
            task_id,
            process_id: process.process_id(),
            region,
        })
    })
}

/// Acquires an exact current-task publication permit for the one IRQ-off leaf
/// CAS that resolves an anonymous first-touch fault.  The permit proves that a
/// concurrent VMA writer has either not started, or will wait for this CAS to
/// finish after withdrawing the publication.
pub fn current_pager_fault_install_permit(
    request: rustos_user_abi::pager::PagerFaultRequestWire,
) -> Result<
    (
        crate::multitask::pager_vma::PagerFaultInstallPermit,
        rustos_user_abi::pager::PagerVmRegionWire,
    ),
    crate::multitask::pager_vma::PagerVmaError,
> {
    interrupts::without_interrupts(|| {
        let (task_id, handle, process) = published_current_pager_binding()
            .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
        if request.task_id != task_id {
            return Err(crate::multitask::pager_vma::PagerVmaError::Stale);
        }
        crate::multitask::pager_vma::acquire_fault_install(handle, process, request)
    })
}

/// Every pager VMA a non-current process has published, as one reading.
///
/// Fork's child inherits the parent's reservation, so it needs the whole set
/// rather than the region covering one address. The caller must not hold the
/// process state lock; see `pager_vma::snapshot_regions` for why.
pub fn pager_vma_regions_for_process(
    process_id: u64,
) -> Result<
    alloc::vec::Vec<rustos_user_abi::pager::PagerVmRegionWire>,
    crate::multitask::pager_vma::PagerVmaError,
> {
    let retained = process_table::retain_process_by_pid(process_id)
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    let (vma_handle, vma_identity) = retained
        .vma_owner()
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    crate::multitask::pager_vma::snapshot_regions(vma_handle, vma_identity)
}

/// Withdraw one exact non-current pager VMA before its PTEs are removed.
pub fn revoke_pager_vma_for_process(
    process_id: u64,
    start: u64,
    vma_generation: u64,
) -> Result<rustos_user_abi::pager::PagerVmRegionWire, crate::multitask::pager_vma::PagerVmaError> {
    let retained = process_table::retain_process_by_pid(process_id)
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    let (vma_handle, vma_identity) = retained
        .vma_owner()
        .ok_or(crate::multitask::pager_vma::PagerVmaError::Stale)?;
    crate::multitask::pager_vma::revoke(vma_handle, vma_identity, start, vma_generation)
}
