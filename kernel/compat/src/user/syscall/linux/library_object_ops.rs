//! Pager-only control of shared immutable-file cache objects.
//!
//! - **Owner:** pagerd owns what is cached and when it is evicted; this file
//!   only admits its create/supply/seal/retire requests into the registry.
//! - **Boundary:** the caller must hold PagerPolicy and the live pagerd lease;
//!   identity, page index and payload are untrusted until validated.
//! - **Lifecycle:** payloads are copied before any lock; registry mutation is
//!   bounded and performs no IPC; cold frame reclamation runs after the lock.
//! - **Failure:** every refusal publishes nothing; a partially built object is
//!   invisible to guests until sealed.
//! - **Concurrency:** one registry lock guards mutation and is never held across
//!   a payload copy, IPC or frame reclamation; the service lease is taken first.
//! - **Forbidden:** paths, policy, and guest-facing authority.
//! - **Evidence:** `kvm-smoke --library-map-probe` and the registry tests in
//!   `library_cache.rs`.
use super::*;
use crate::library_cache::{KernelSources, LibraryError, REGISTRY};
use kernel_mm::api::frame_source::{self, FrameSourceOwner};
use rustos_user_abi::syscall::{
    LibraryPressureWire, LIBRARY_OBJECT_OP_CREATE, LIBRARY_OBJECT_OP_PRESSURE,
    LIBRARY_OBJECT_OP_PRESSURE_SUBSCRIBE,
    LIBRARY_OBJECT_OP_RETIRE, LIBRARY_OBJECT_OP_SEAL,
    LIBRARY_OBJECT_OP_SUPPLY_PAGE, IPC_SERVICE_PAGERD, RustosLibraryObjectArgs, ServiceCapability,
};

const PAGE_BYTES: u64 = 4096;
const CLEAN_CACHE_BRIDGE_MAX_PAGES: usize = crate::vfs_clean_cache::CLEAN_BRIDGE_MAX_PAGES;

pub(super) fn library_errno(error: LibraryError) -> i64 {
    match error {
        LibraryError::Invalid => LINUX_EINVAL,
        LibraryError::Exists => LINUX_EEXIST,
        LibraryError::NoSlots | LibraryError::Incomplete | LibraryError::Sealed => LINUX_EBUSY,
        LibraryError::Budget => LINUX_ENOMEM,
        LibraryError::Stale => LINUX_ESTALE,
        LibraryError::Authority => LINUX_EPERM,
        LibraryError::Source(source) => frame_source_ops::source_errno(source),
    }
}

pub(super) fn control(args_ptr: u64) -> u64 {
    linux_result((|| {
        require_service_capability(ServiceCapability::PagerPolicy)?;
        let pid = current_user_pid()?;
        let args = read_user_struct::<RustosLibraryObjectArgs>(args_ptr)?;
        if !args.is_canonical() {
            return Err(LINUX_EINVAL);
        }
        if matches!(args.op, rustos_user_abi::syscall::LIBRARY_OBJECT_OP_FAULT_QUERY | rustos_user_abi::syscall::LIBRARY_OBJECT_OP_FAULT_SUPPLY) {
            return fault_control(pid, &args);
        }
        if args.op == LIBRARY_OBJECT_OP_PRESSURE {
            // Read-only counters for the pager's retention policy; no registry
            // mutation and no lease closure, so nothing to unwind.
            // `low` first: a crossing after this read leaves the endpoint
            // latched, so the pager's next wait returns at once.
            let pressure_low = crate::memory_pressure::is_low(
                crate::memory_pressure::Subscriber::Pager,
            );
            let wire = LibraryPressureWire {
                free_pages: crate::memory::phys::free_bytes() / PAGE_BYTES,
                min_free_pages: crate::memory::phys::min_free_bytes() / PAGE_BYTES,
                watermark_denials: crate::memory::phys::user_watermark_denials(),
                reserved_pages: REGISTRY.lock().census().1,
                pressure_low: u64::from(pressure_low),
            };
            write_user_struct(args.payload_ptr, &wire)?;
            return Ok(0);
        }
        if args.op == LIBRARY_OBJECT_OP_PRESSURE_SUBSCRIBE {
            // `object` is an endpoint the pager owns; `subscribe` proves that.
            crate::memory_pressure::subscribe(
                crate::memory_pressure::Subscriber::Pager,
                pid,
                args.object,
                args.page_index,
            )?;
            return Ok(0);
        }
        if args.op == LIBRARY_OBJECT_OP_SUPPLY_PAGE {
            let mut payload = [0_u8; 4096];
            let len = args.payload_len as usize; // canonicality bounds it by one page
            read_user_bytes(args.payload_ptr, &mut payload[..len])?;
            return control_op(pid, &args, &payload[..len]);
        }
        control_op(pid, &args, &[])
    })())
}

/// The token names one live worker assignment, not a free-standing right to
/// add pages to any file. No cache lock spans a copy or the pager's VFS call.
fn fault_control(pid: u64, args: &RustosLibraryObjectArgs) -> LinuxResult<u64> {
    use rustos_user_abi::syscall::{LibraryFaultReadWire, LIBRARY_OBJECT_OP_FAULT_QUERY, VFS_IPC_PATH_CAPACITY};
    use crate::library_cache::GapClaim;
    let fault = multitask::pager_fault_snapshot(args.object).map_err(|_| LINUX_ESTALE)?;
    if fault.state != multitask::PagerFaultState::DispatchedToPager
        || Some(fault.dispatch_owner_task_id) != multitask::current_task_id() {
        return Err(LINUX_EPERM);
    }
    let req = fault.request;
    let expired = || crate::arch::clock::monotonic_nanos() >= req.deadline_ns;
    if expired() {
        return Err(LINUX_ETIMEDOUT);
    }
    let group = multitask::fault_charge_group(req).map_err(|error| match error {
        multitask::PagerVmaError::Unstable => LINUX_EAGAIN,
        _ => LINUX_ESTALE,
    })?;
    let query = args.op == LIBRARY_OBJECT_OP_FAULT_QUERY;
    let mut plan = LibraryFaultReadWire {
        file: Default::default(), path_len: 0, path: [0; VFS_IPC_PATH_CAPACITY],
    };
    let mut bytes = alloc::vec::Vec::new();
    if !query {
        let count = args.payload_len as usize;
        bytes.try_reserve_exact(count).map_err(|_| LINUX_ENOMEM)?;
        bytes.resize(count, 0);
        read_user_bytes(args.payload_ptr, &mut bytes)?;
        if expired() {
            return Err(LINUX_ETIMEDOUT);
        }
        frame_source::reclaim_frame_sources(32);
    }
    // Snapshot the live pager lease briefly, then drop the global service
    // registry lock before acquiring `REGISTRY` and allocating/copying pages so
    // concurrent pagerd workers never stall unrelated IPC callers on class=21.
    let owner = ipc_ops::with_owned_service_lease(pid, IPC_SERVICE_PAGERD, |slot, generation| {
        FrameSourceOwner { service_slot: slot, service_generation: generation }
    })
    .ok_or(LINUX_EPERM)?;
    let query_miss = if query {
        let max_pages = if crate::vfs_clean_cache::is_under_pressure() {
            1
        } else {
            CLEAN_CACHE_BRIDGE_MAX_PAGES
        };
        let lookup = {
            let registry = REGISTRY.lock();
            if expired() {
                return Err(LINUX_ETIMEDOUT);
            }
            registry
                .fault_source(&req, owner)
                .map(|(object, hit, file, path)| {
                    let missing_mask = if hit == 0 {
                        plan.file = file;
                        plan.path_len = path.len() as u64;
                        plan.path[..path.len()].copy_from_slice(path.as_bytes());
                        registry.missing_page_mask(object, req.object_offset / PAGE_BYTES, max_pages)
                    } else {
                        0
                    };
                    (object, hit, file, missing_mask)
                })
        };
        let (object, hit, file, missing_mask) = lookup.map_err(library_errno)?;
        if hit != 0 {
            if expired() {
                return Err(LINUX_ETIMEDOUT);
            }
            return Ok(hit);
        }
        Some((object, file, max_pages, missing_mask))
    } else {
        None
    };
    if let Some((object, file, max_pages, missing_mask)) = query_miss {
        if let Some(resolved) = try_bridge_fault_from_clean_cache(
            &req,
            owner,
            group,
            object,
            &file,
            max_pages,
            missing_mask,
            &expired,
        )? {
            if expired() {
                return Err(LINUX_ETIMEDOUT);
            }
            return Ok(resolved);
        }
        if expired() {
            return Err(LINUX_ETIMEDOUT);
        }
        write_user_struct(args.payload_ptr, &plan)?;
        return Ok(0);
    }
    let token = {
        let mut registry = REGISTRY.lock();
        if expired() {
            return Err(LINUX_ETIMEDOUT);
        }
        (|| {
        let (object, hit, file, _path) = registry.fault_source(&req, owner)?;
        let fault_page = req.object_offset / PAGE_BYTES;
        let supply_first = args.page_index;
        let start_offset = supply_first.checked_mul(PAGE_BYTES).ok_or(LibraryError::Invalid)?;
        let end = start_offset.checked_add(args.payload_len).ok_or(LibraryError::Invalid)?;
        let supply_pages = args.payload_len.div_ceil(PAGE_BYTES);
        if args.identity.file != file
            || end > file.len
            || (end != file.len && end % PAGE_BYTES != 0)
            || fault_page < supply_first
            || fault_page >= supply_first.saturating_add(supply_pages)
        {
            return Err(LibraryError::Invalid);
        }
        if hit != 0 { return Ok(hit); }
        let mut cursor = supply_first;
        let limit = supply_first + supply_pages;
        while cursor < limit && !expired() {
            match registry.claim_gap(&KernelSources, object, cursor, limit, limit - cursor)? {
                GapClaim::Done => break,
                GapClaim::Wait { .. } => break,
                GapClaim::Run { start, pages, .. } => {
                    let mut filled_all = true;
                    for i in 0..pages {
                        if expired() {
                            // Keep completed shared pages, but never strand
                            // the remainder of the run in claimed state.
                            registry.unclaim(object, start + i, pages - i);
                            filled_all = false;
                            break;
                        }
                        let rel_page = (start + i - supply_first) as usize;
                        let byte_start = rel_page * PAGE_BYTES as usize;
                        let byte_end = (byte_start + PAGE_BYTES as usize).min(bytes.len());
                        let page = &bytes[byte_start..byte_end];
                        match registry.supply_claimed(&KernelSources, object, owner, start + i, group, page) {
                            Ok(_) => {}
                            Err(error) => {
                                registry.unclaim(object, start + i, pages - i);
                                if start + i <= fault_page {
                                    return Err(error);
                                }
                                filled_all = false;
                                break;
                            }
                        }
                    }
                    if !filled_all {
                        break;
                    }
                    cursor = start + pages;
                }
            }
        }
        let (_, resolved, _, _) = registry.fault_source(&req, owner)?;
        if resolved == 0 {
            return Err(LibraryError::Incomplete);
        }
        Ok(resolved)
        })()
    };
    if expired() {
        return Err(LINUX_ETIMEDOUT);
    }
    let token = token.map_err(library_errno)?;
    Ok(token)
}

/// Attempts to satisfy a cold `LIBRARY_OBJECT_OP_FAULT_QUERY` miss directly
/// from already-resident clean Ring 0 `vfs_clean_cache` frames (zero
/// `pagerd -> vfsd -> storaged -> DVM` IPC round-trip).
///
/// Uncontended clean frames (`pin_count == 1`) transfer exclusive ownership
/// directly into `frame_source::supply_frame_source_owned` (zero 4 KiB memcpy,
/// zero `alloc_frame()`), and the entire batch is published under a single
/// `REGISTRY.lock()` hold. Concurrently pinned frames fall back cleanly to
/// copying. Never holds `REGISTRY` and `vfs_clean_cache::CACHE` simultaneously;
/// fails closed to `Ok(None)` on any miss, stale proof, dirty file, active
/// `inotify`, or resource refusal.
#[allow(clippy::too_many_arguments)]
fn try_bridge_fault_from_clean_cache(
    req: &rustos_user_abi::pager::PagerFaultRequestWire,
    owner: FrameSourceOwner,
    group: usize,
    object: u64,
    file: &rustos_user_abi::syscall::VfsFileIdentityWire,
    max_pages: usize,
    missing_mask: u8,
    expired: &impl Fn() -> bool,
) -> LinuxResult<Option<u64>> {
    use crate::vfs_clean_cache::{self, BridgedCleanPage, CleanFileKey, FrameBacking};

    let Some(key) = CleanFileKey::from_vfs_identity(file) else {
        return Ok(None);
    };
    let fault_page = req.object_offset / PAGE_BYTES;
    let Some(mut batch) = vfs_clean_cache::prepare_clean_bridge_batch(
        key,
        fault_page,
        max_pages,
        missing_mask,
        block_broker_ops::read_proof::verify_live_clean_cache,
    ) else {
        return Ok(None);
    };
    if expired() {
        return Err(LINUX_ETIMEDOUT);
    }
    frame_source::reclaim_frame_sources(16);

    let mut returned = [const { None::<FrameBacking> }; CLEAN_CACHE_BRIDGE_MAX_PAGES];
    let mut returned_len = 0_usize;
    let mut timed_out = false;

    let resolved = {
        let mut registry = REGISTRY.lock();
        for i in 0..batch.len() {
            if expired() {
                timed_out = true;
                break;
            }
            let Some(page) = batch.take(i) else {
                continue;
            };
            match page {
                BridgedCleanPage::Owned {
                    page_index,
                    valid_bytes,
                    frame,
                } => {
                    #[cfg(not(test))]
                    {
                        let phys = frame.into_phys().as_u64();
                        match registry.supply_demand_page_owned_if_missing(
                            &KernelSources,
                            object,
                            owner,
                            page_index,
                            group,
                            phys,
                            valid_bytes,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                returned[returned_len] =
                                    Some(FrameBacking::from_phys(x86_64::PhysAddr::new(phys)));
                                returned_len += 1;
                            }
                            Err(_) => {
                                returned[returned_len] =
                                    Some(FrameBacking::from_phys(x86_64::PhysAddr::new(phys)));
                                returned_len += 1;
                                break;
                            }
                        }
                    }
                    #[cfg(test)]
                    {
                        returned[returned_len] = Some(frame);
                        returned_len += 1;
                        let _ = (page_index, valid_bytes);
                    }
                }
                BridgedCleanPage::Copy {
                    page_index,
                    frame_token,
                    valid_bytes,
                } => {
                    // SAFETY: `batch` holds a pin on this slot until dropped after
                    // `REGISTRY.lock()` is released.
                    let page_bytes = unsafe { FrameBacking::slice_from_token(frame_token) };
                    match registry.supply_demand_page_if_missing(
                        &KernelSources,
                        object,
                        owner,
                        page_index,
                        group,
                        &page_bytes[..valid_bytes],
                    ) {
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        registry
            .fault_source(req, owner)
            .ok()
            .map_or(0, |(_, token, _, _)| token)
    };

    if returned_len > 0 {
        vfs_clean_cache::restore_unbacked_frames(&mut returned[..returned_len]);
    }
    drop(batch);

    if timed_out {
        return Err(LINUX_ETIMEDOUT);
    }
    if resolved == 0 {
        return Ok(None);
    }
    Ok(Some(resolved))
}

fn control_op(pid: u64, args: &RustosLibraryObjectArgs, payload: &[u8]) -> LinuxResult<u64> {
    let group = match args.op {
        LIBRARY_OBJECT_OP_CREATE | LIBRARY_OBJECT_OP_SUPPLY_PAGE => {
            multitask::current_user_job_charge_group().ok_or(LINUX_ESRCH)?
        }
        _ => 0,
    };
    if args.op == LIBRARY_OBJECT_OP_SUPPLY_PAGE {
        // Never reclaim under the registry lock; see frame_source_ops.
        frame_source::reclaim_frame_sources(16);
    }
    // The lease closure is bounded: no IPC, user copy, or process-state lock.
    let value = ipc_ops::with_owned_service_lease(pid, IPC_SERVICE_PAGERD, |slot, generation| {
        let owner = FrameSourceOwner { service_slot: slot, service_generation: generation };
        let mut registry = REGISTRY.lock();
        match args.op {
            LIBRARY_OBJECT_OP_CREATE => registry.create(owner, group, args.identity),
            LIBRARY_OBJECT_OP_SUPPLY_PAGE => registry.supply_page(
                &KernelSources,
                args.object,
                owner,
                args.page_index,
                group,
                payload,
            ),
            LIBRARY_OBJECT_OP_SEAL => registry.seal(args.object, owner).map(|()| 0),
            LIBRARY_OBJECT_OP_RETIRE => {
                registry.retire(&KernelSources, args.object, owner).map(|()| 0)
            }
            _ => Err(LibraryError::Invalid),
        }
    })
    .ok_or(LINUX_EPERM)?
    .map_err(library_errno)?;
    if args.op == LIBRARY_OBJECT_OP_RETIRE {
        frame_source::reclaim_frame_sources(64);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_has_a_distinct_actionable_errno() {
        assert_eq!(library_errno(LibraryError::Exists), LINUX_EEXIST);
        assert_eq!(library_errno(LibraryError::Authority), LINUX_EPERM);
        assert_eq!(library_errno(LibraryError::Stale), LINUX_ESTALE);
        assert_eq!(library_errno(LibraryError::Budget), LINUX_ENOMEM);
        assert_eq!(library_errno(LibraryError::Invalid), LINUX_EINVAL);
        assert_eq!(library_errno(LibraryError::Incomplete), LINUX_EBUSY);
    }
}
