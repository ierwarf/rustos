use super::*;

/// Releases an in-flight Win32 VA reservation on every early return/retry.
struct PendingWin32VaGuard {
    start: u64,
    end: u64,
    active: bool,
}

impl PendingWin32VaGuard {
    fn new(start: u64, end: u64) -> Self {
        Self { start, end, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for PendingWin32VaGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                st.win32_objects_mut()
                    .vmas
                    .release_pending(self.start, self.end);
            });
        }
    }
}

pub(in crate::user::syscall::windows) fn alloc_win32_private_range(
    len: u64,
    protect: u64,
    commit: bool,
    top_down: bool,
) -> Result<u64, u64> {
    let identity = multitask::current_user_process_identity().ok_or(STATUS_INVALID_HANDLE)?;
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };
    let pager_prot = protect_to_pager_rights(protect).ok_or(STATUS_INVALID_PARAMETER)?;
    let pte_flags = protect_to_effective_pte_flags(protect).ok_or(STATUS_INVALID_PARAMETER)?;
    let pages = usize::try_from(len / PAGE_SIZE).map_err(|_| STATUS_NO_MEMORY)?;
    let is_guard = (protect & PAGE_GUARD) != 0;
    let commit_state = if commit {
        VM_COMMIT_COMMITTED
    } else {
        VM_COMMIT_RESERVED
    };
    let max_rights = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;

    for _ in 0..8 {
        let candidate = multitask::with_current_user_process_state_mut(|_, _, st| {
            let base = find_free_win32_va(
                st.address_space(),
                &st.win32_objects().vmas,
                len,
                top_down,
            )?;
            let end = base.checked_add(len)?;
            st.win32_objects_mut()
                .vmas
                .try_reserve_pending(base, end)
                .then_some(base)
        })
        .flatten()
        .ok_or(STATUS_NO_MEMORY)?;
        let mut pending = PendingWin32VaGuard::new(candidate, candidate + len);

        let demand_published = match admit_private_anonymous_vma(
            pid,
            expected,
            candidate,
            candidate + len,
            pager_prot,
            max_rights,
            commit_state,
        ) {
            Ok(published) => published,
            Err(multitask::PagerVmaError::Overlap) => continue,
            Err(_) => return Err(STATUS_NO_MEMORY),
        };

        let committed = multitask::with_current_user_process_state_mut(|_, _, st| {
            let end = candidate + len;
            st.win32_objects_mut().vmas.release_pending(candidate, end);
            pending.disarm();
            if st.win32_objects().vmas.overlaps(candidate, end)
                || !st
                    .address_space()
                    .user_range_is_unmapped(VirtAddr::new(candidate), pages)
                    .unwrap_or(false)
            {
                return Err(STATUS_NO_MEMORY);
            }
            if !demand_published && commit {
                st.address_space_mut()
                    .map_zeroed_user_pages_at(VirtAddr::new(candidate), pages, pte_flags)
                    .map_err(|_| STATUS_NO_MEMORY)?;
            }
            if commit && is_guard
                && !multitask::update_guard_pages_for_process(pid, candidate, end, true)
            {
                if !demand_published {
                    let _ = st
                        .address_space_mut()
                        .unmap_present_user_pages_at(VirtAddr::new(candidate), pages);
                }
                return Err(STATUS_NO_MEMORY);
            }
            st.win32_objects_mut().vmas.insert(Win32MappedView {
                base: candidate,
                size: len,
                allocation_base: candidate,
                allocation_protect: protect as u32,
                state: if commit {
                    MEM_COMMIT as u32
                } else {
                    MEM_RESERVE as u32
                },
                protect: if commit { protect as u32 } else { 0 },
                mem_type: MEM_PRIVATE as u32,
            });
            Ok(candidate)
        });
        match committed {
            Some(Ok(base)) => return Ok(base),
            Some(Err(_)) => {
                if demand_published {
                    let _ = multitask::unmap_pager_vma_for_process(
                        pid,
                        Some(expected),
                        candidate,
                        candidate + len,
                    );
                }
            }
            None => return Err(STATUS_NO_MEMORY),
        }
    }
    Err(STATUS_NO_MEMORY)
}

pub(in crate::user::syscall) fn find_ntdll_export_in_address_space(
    rt: &crate::user::process_state::WindowsProcessRuntimeState,
    aspace: &crate::memory::paging::ProcessAddressSpace,
    export_name: &str,
) -> Option<u64> {
    if rt.loader_module_array_address == 0 || rt.loader_module_count == 0 {
        return None;
    }
    let count = rt.loader_module_count.min(32) as usize;
    for idx in 0..count {
        let entry_va =
            rt.loader_module_array_address + (idx * size_of::<LdrDataTableEntryLite64>()) as u64;
        let mut entry_bytes = [0_u8; size_of::<LdrDataTableEntryLite64>()];
        if aspace
            .copy_from_user(VirtAddr::new(entry_va), &mut entry_bytes)
            .is_err()
        {
            continue;
        }
        let entry = read_unaligned::<LdrDataTableEntryLite64>(&entry_bytes);
        if entry.dll_base == 0 || entry.base_dll_name_a == 0 {
            continue;
        }
        let mut name_buf = [0_u8; 32];
        if aspace
            .copy_from_user(VirtAddr::new(entry.base_dll_name_a), &mut name_buf)
            .is_err()
        {
            continue;
        }
        let name_len = name_buf.iter().position(|&b| b == 0).unwrap_or(name_buf.len());
        let Ok(mod_name) = core::str::from_utf8(&name_buf[..name_len]) else {
            continue;
        };
        if !mod_name.eq_ignore_ascii_case("ntdll.dll") && !mod_name.eq_ignore_ascii_case("ntdll") {
            continue;
        }

        let mut dos = [0_u8; 0x40];
        aspace
            .copy_from_user(VirtAddr::new(entry.dll_base), &mut dos)
            .ok()?;
        if &dos[0..2] != b"MZ" {
            return None;
        }
        let pe_off = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?) as u64;
        let mut export_dir_entry = [0_u8; 8];
        aspace
            .copy_from_user(VirtAddr::new(entry.dll_base + pe_off + 0x88), &mut export_dir_entry)
            .ok()?;
        let exp_rva = u32::from_le_bytes(export_dir_entry[0..4].try_into().ok()?) as u64;
        if exp_rva == 0 {
            return None;
        }
        let mut exp_hdr = [0_u8; 40];
        aspace
            .copy_from_user(VirtAddr::new(entry.dll_base + exp_rva), &mut exp_hdr)
            .ok()?;
        let num_names = u32::from_le_bytes(exp_hdr[24..28].try_into().ok()?) as usize;
        let funcs_rva = u32::from_le_bytes(exp_hdr[28..32].try_into().ok()?) as u64;
        let names_rva = u32::from_le_bytes(exp_hdr[32..36].try_into().ok()?) as u64;
        let ords_rva = u32::from_le_bytes(exp_hdr[36..40].try_into().ok()?) as u64;
        let capped = num_names.min(4096);
        if capped == 0 {
            return None;
        }
        // Batch-read the entire AddressOfNames table once instead of issuing
        // up to 4096 individual 4-byte copy_from_user calls.
        let mut name_rva_bytes = alloc::vec![0_u8; capped * 4];
        aspace
            .copy_from_user(VirtAddr::new(entry.dll_base + names_rva), &mut name_rva_bytes)
            .ok()?;
        let read_name = |idx: usize| -> Option<[u8; 64]> {
            let nrva = u32::from_le_bytes(
                name_rva_bytes[idx * 4..idx * 4 + 4].try_into().ok()?,
            ) as u64;
            let mut fn_buf = [0_u8; 64];
            aspace
                .copy_from_user(VirtAddr::new(entry.dll_base + nrva), &mut fn_buf)
                .ok()?;
            Some(fn_buf)
        };
        let target = export_name.as_bytes();
        // PE AddressOfNames is lexicographically sorted; binary search first,
        // falling back to linear scan only if a module violates ordering.
        let mut matched_idx = None;
        let (mut lo, mut hi) = (0_usize, capped);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let Some(fn_buf) = read_name(mid) else {
                break;
            };
            let flen = fn_buf.iter().position(|&b| b == 0).unwrap_or(fn_buf.len());
            match fn_buf[..flen].cmp(target) {
                core::cmp::Ordering::Equal => {
                    matched_idx = Some(mid);
                    break;
                }
                core::cmp::Ordering::Less => lo = mid + 1,
                core::cmp::Ordering::Greater => hi = mid,
            }
        }
        if matched_idx.is_none() {
            for i in 0..capped {
                let Some(fn_buf) = read_name(i) else {
                    continue;
                };
                let flen = fn_buf.iter().position(|&b| b == 0).unwrap_or(fn_buf.len());
                if &fn_buf[..flen] == target {
                    matched_idx = Some(i);
                    break;
                }
            }
        }
        if let Some(i) = matched_idx {
            let mut ord_b = [0_u8; 2];
            aspace
                .copy_from_user(
                    VirtAddr::new(entry.dll_base + ords_rva + (i as u64) * 2),
                    &mut ord_b,
                )
                .ok()?;
            let ord = u16::from_le_bytes(ord_b) as u64;
            let mut fn_rva_b = [0_u8; 4];
            aspace
                .copy_from_user(
                    VirtAddr::new(entry.dll_base + funcs_rva + ord * 4),
                    &mut fn_rva_b,
                )
                .ok()?;
            let fn_rva = u32::from_le_bytes(fn_rva_b) as u64;
            return (fn_rva != 0).then_some(entry.dll_base + fn_rva);
        }
        return None;
    }
    None
}

pub(in crate::user::syscall::windows) fn find_ntdll_export_address(
    st: &crate::user::process_state::UserProcessState,
    export_name: &str,
) -> Option<u64> {
    let rt = st.windows_runtime()?;
    find_ntdll_export_in_address_space(&rt, st.address_space(), export_name)
}

pub(super) fn nt_allocate_virtual_memory(
    frame: &SyscallFrame,
    api: WineNtApi,
    current: &multitask::CurrentUserSnapshot,
) -> u64 {
    let (process_handle, base_ptr, region_size_ptr, alloc_type, protect) = match api {
        WineNtApi::NtAllocateVirtualMemory => {
            let Ok(alloc_type) = read_stack_arg(frame, 4) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Ok(protect) = read_stack_arg(frame, 5) else {
                return STATUS_INVALID_PARAMETER;
            };
            (
                frame.r10,
                frame.rdx,
                frame.r9,
                (alloc_type as u32) as u64,
                (protect as u32) as u64,
            )
        }
        _ => {
            let Ok(alloc_type) = read_stack_arg(frame, 4) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Ok(protect) = read_stack_arg(frame, 5) else {
                return STATUS_INVALID_PARAMETER;
            };
            (
                frame.r10,
                frame.rdx,
                frame.r8,
                (alloc_type as u32) as u64,
                (protect as u32) as u64,
            )
        }
    };
    if process_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    let Ok(requested_base) = read_user_u64(base_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(requested_size) = read_user_u64(region_size_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if requested_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let top_down = (alloc_type & MEM_TOP_DOWN) != 0;
    let write_watch = (alloc_type & MEM_WRITE_WATCH) != 0;
    let clean_type = alloc_type & !(MEM_TOP_DOWN | MEM_WRITE_WATCH);
    let request = Win32SyscallOffloadRequest {
        version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY,
        arg0: align_down_page(requested_base),
        arg1: requested_size,
        arg2: alloc_type & !MEM_TOP_DOWN,
        arg3: protect,
        pid: current.process_id(),
        tid: current.thread_id(),
        session_handle: current.console_session().raw(),
        ..Win32SyscallOffloadRequest::default()
    };
    if let Err(err) = admit_syscalld(&request) {
        return err;
    }
    let Some(page_flags) = protect_to_effective_pte_flags(protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(pager_prot) = protect_to_pager_rights(protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let is_guard = (protect & PAGE_GUARD) != 0;
    let commit = (clean_type & MEM_COMMIT) != 0;
    let reserve = (clean_type & MEM_RESERVE) != 0;
    let reset = (clean_type & MEM_RESET) != 0;
    if !commit && !reserve && !reset {
        return STATUS_INVALID_PARAMETER;
    }
    if write_watch && (!reserve || reset) {
        return STATUS_INVALID_PARAMETER;
    }

    let aligned_base = if requested_base != 0 {
        align_down_page(requested_base)
    } else {
        0
    };
    let end_raw = if requested_base != 0 {
        requested_base
            .checked_add(requested_size)
            .and_then(align_up_page)
    } else {
        align_up_page(requested_size)
    };
    let Some(end_or_len) = end_raw else {
        return STATUS_INVALID_PARAMETER;
    };
    let len = if requested_base != 0 {
        end_or_len - aligned_base
    } else {
        end_or_len
    };
    let Ok(page_count) = usize::try_from(len / PAGE_SIZE) else {
        return STATUS_NO_MEMORY;
    };

    if reset && !commit && !reserve {
        if aligned_base == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let target_end = aligned_base.saturating_add(len);
        let covered = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects().vmas.allocation_covering(aligned_base, target_end).is_some()
        })
        .unwrap_or(false);
        if !covered {
            return STATUS_INVALID_PARAMETER;
        }
        let _ = write_user_u64(base_ptr, aligned_base);
        let _ = write_user_u64(region_size_ptr, len);
        return STATUS_SUCCESS;
    }

    let Some(identity) = multitask::current_user_process_identity() else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };

    if aligned_base != 0 && !reserve && commit {
        let target_end = aligned_base + len;
        let in_reserved = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state
                .win32_objects()
                .vmas
                .allocation_covering(aligned_base, target_end)
                .filter(|_| {
                    process_state
                        .win32_objects()
                        .vmas
                        .containing(aligned_base)
                        .is_some_and(|v| v.mem_type == MEM_PRIVATE as u32)
                })
                .is_some()
        })
        .unwrap_or(false);
        if in_reserved {
            let pager_updated = match multitask::commit_and_protect_pager_vma_for_process_with_ceiling(
                pid,
                Some(expected),
                aligned_base,
                target_end,
                Some(pager_prot),
                Some(page_flags),
                VM_COMMIT_COMMITTED,
                win32_vma_ceiling(),
            ) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(_) => return STATUS_NO_MEMORY,
            };
            let outcome = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                if !pager_updated {
                    for page_idx in 0..page_count {
                        let page_va = VirtAddr::new(aligned_base + (page_idx as u64) * PAGE_SIZE);
                        if process_state.address_space().translate_user(page_va).is_none() {
                            process_state
                                .address_space_mut()
                                .map_zeroed_user_pages_at(page_va, 1, page_flags)
                                .map_err(|_| STATUS_NO_MEMORY)?;
                        } else {
                            process_state
                                .address_space_mut()
                                .protect_user_pages_at(page_va, 1, page_flags)
                                .map_err(|_| STATUS_NO_MEMORY)?;
                        }
                    }
                }
                if !multitask::update_guard_pages_for_process(
                    pid,
                    aligned_base,
                    target_end,
                    is_guard,
                ) {
                    return Err(STATUS_NO_MEMORY);
                }
                process_state
                    .win32_objects_mut()
                    .vmas
                    .update_range(aligned_base, target_end, |v| {
                        v.state = MEM_COMMIT as u32;
                        v.protect = protect as u32;
                    });
                Ok((aligned_base, len))
            });
            return match outcome {
                Some(Ok((out_base, out_size))) => {
                    if write_user_u64(base_ptr, out_base) != STATUS_SUCCESS
                        || write_user_u64(region_size_ptr, out_size) != STATUS_SUCCESS
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    STATUS_SUCCESS
                }
                Some(Err(e)) => e,
                None => STATUS_NO_MEMORY,
            };
        }
    }

    if aligned_base != 0 {
        let end = match aligned_base.checked_add(len) {
            Some(end)
                if end <= paging::USER_SPACE_END_EXCLUSIVE
                    && aligned_base >= paging::USER_SPACE_BASE =>
            {
                end
            }
            _ => return STATUS_INVALID_PARAMETER,
        };
        let free = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            if !process_state
                .address_space()
                .user_range_is_unmapped(VirtAddr::new(aligned_base), page_count)
                .unwrap_or(false)
            {
                return false;
            }
            process_state
                .win32_objects_mut()
                .vmas
                .try_reserve_pending(aligned_base, end)
        })
        .unwrap_or(false);
        if !free {
            return STATUS_NO_MEMORY;
        }
        let mut pending = PendingWin32VaGuard::new(aligned_base, end);
        if write_watch {
            let _ = multitask::mark_current_process_write_watch();
        }
        let commit_state = if commit {
            VM_COMMIT_COMMITTED
        } else {
            VM_COMMIT_RESERVED
        };
        let demand_published = match admit_private_anonymous_vma(
            pid,
            expected,
            aligned_base,
            end,
            pager_prot,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            commit_state,
        ) {
            Ok(published) => published,
            Err(_) => return STATUS_NO_MEMORY,
        };
        let outcome = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state
                .win32_objects_mut()
                .vmas
                .release_pending(aligned_base, end);
            pending.disarm();
            if process_state.win32_objects().vmas.overlaps(aligned_base, end)
                || !process_state
                    .address_space()
                    .user_range_is_unmapped(VirtAddr::new(aligned_base), page_count)
                    .unwrap_or(false)
            {
                return Err(STATUS_NO_MEMORY);
            }
            if !demand_published && commit {
                process_state
                    .address_space_mut()
                    .map_zeroed_user_pages_at(VirtAddr::new(aligned_base), page_count, page_flags)
                    .map_err(|_| STATUS_NO_MEMORY)?;
            }
            if commit && is_guard
                && !multitask::update_guard_pages_for_process(pid, aligned_base, end, true)
            {
                if !demand_published {
                    let _ = process_state
                        .address_space_mut()
                        .unmap_present_user_pages_at(VirtAddr::new(aligned_base), page_count);
                }
                return Err(STATUS_NO_MEMORY);
            }
            process_state.win32_objects_mut().vmas.insert(Win32MappedView {
                base: aligned_base,
                size: len,
                allocation_base: aligned_base,
                allocation_protect: protect as u32,
                state: if commit {
                    MEM_COMMIT as u32
                } else {
                    MEM_RESERVE as u32
                },
                protect: if commit { protect as u32 } else { 0 },
                mem_type: MEM_PRIVATE as u32,
            });
            if write_watch {
                process_state
                    .win32_objects_mut()
                    .write_watch_regions
                    .push((aligned_base, end));
            }
            Ok((aligned_base, len))
        });
        return match outcome {
            Some(Ok((out_base, out_size))) => {
                if write_user_u64(base_ptr, out_base) != STATUS_SUCCESS
                    || write_user_u64(region_size_ptr, out_size) != STATUS_SUCCESS
                {
                    return STATUS_INVALID_PARAMETER;
                }
                STATUS_SUCCESS
            }
            Some(Err(e)) => {
                if demand_published {
                    let _ = multitask::unmap_pager_vma_for_process(
                        pid,
                        Some(expected),
                        aligned_base,
                        end,
                    );
                }
                e
            }
            None => STATUS_NO_MEMORY,
        };
    }

    if write_watch {
        let _ = multitask::mark_current_process_write_watch();
    }
    match alloc_win32_private_range(len, protect, commit, top_down) {
        Ok(out_base) => {
            if write_watch {
                let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
                    process_state
                        .win32_objects_mut()
                        .write_watch_regions
                        .push((out_base, out_base + len));
                });
            }
            if write_user_u64(base_ptr, out_base) != STATUS_SUCCESS
                || write_user_u64(region_size_ptr, len) != STATUS_SUCCESS
            {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

pub(super) fn nt_get_write_watch(frame: &SyscallFrame) -> u64 {
    let (proc_handle, flags, base_addr, region_size) =
        (frame.r10, (frame.rdx as u32) as u64, frame.r8, frame.r9);
    let Ok(out_array_ptr) = read_stack_arg(frame, 4) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(entries_ptr) = read_stack_arg(frame, 5) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(granularity_ptr) = read_stack_arg(frame, 6) else {
        return STATUS_INVALID_PARAMETER;
    };
    let cur_pid = multitask::current_user_process_id().unwrap_or(0);
    if proc_handle != HANDLE_CURRENT_PROCESS
        && process_thread::resolve_process_id(proc_handle) != Some(cur_pid)
    {
        return STATUS_INVALID_HANDLE;
    }
    if (flags & !WRITE_WATCH_FLAG_RESET) != 0
        || region_size == 0
        || out_array_ptr == 0
        || entries_ptr == 0
        || granularity_ptr == 0
    {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned_base = align_down_page(base_addr);
    let Some(end) = base_addr.checked_add(region_size).and_then(align_up_page) else {
        return STATUS_INVALID_PARAMETER;
    };
    if aligned_base < paging::USER_SPACE_BASE
        || end > paging::USER_SPACE_END_EXCLUSIVE
        || end <= aligned_base
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(page_count) = usize::try_from((end - aligned_base) / PAGE_SIZE) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(max_entries_u64) = read_user_u64(entries_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(max_entries) = usize::try_from(max_entries_u64) else {
        return STATUS_INVALID_PARAMETER;
    };
    let reset = (flags & WRITE_WATCH_FLAG_RESET) != 0;
    let mut collected = Vec::new();
    let res = multitask::with_current_user_process_state_mut(|_, _, st| {
        let covered = st
            .win32_objects()
            .write_watch_regions
            .iter()
            .any(|&(rb, re)| aligned_base >= rb && end <= re);
        if !covered {
            return Err(STATUS_INVALID_PARAMETER);
        }
        st.address_space_mut()
            .collect_and_maybe_reset_dirty_user_pages_at(
                VirtAddr::new(aligned_base),
                page_count,
                reset,
                Some(&mut collected),
                max_entries,
            )
            .map_err(|_| STATUS_INVALID_PARAMETER)
    });
    match res {
        Some(Ok(())) => {}
        Some(Err(status)) => return status,
        None => return STATUS_INVALID_HANDLE,
    }
    for (idx, addr) in collected.iter().enumerate() {
        let Some(dst) = out_array_ptr.checked_add((idx as u64) * 8) else {
            return STATUS_INVALID_PARAMETER;
        };
        if write_user_u64(dst, *addr) != STATUS_SUCCESS {
            return STATUS_INVALID_PARAMETER;
        }
    }
    if write_user_u64(entries_ptr, collected.len() as u64) != STATUS_SUCCESS {
        return STATUS_INVALID_PARAMETER;
    }
    write_user_u32_checked(granularity_ptr, PAGE_SIZE as u32)
}

pub(super) fn nt_reset_write_watch(frame: &SyscallFrame) -> u64 {
    let (proc_handle, base_addr, region_size) = (frame.r10, frame.rdx, frame.r8);
    let cur_pid = multitask::current_user_process_id().unwrap_or(0);
    if proc_handle != HANDLE_CURRENT_PROCESS
        && process_thread::resolve_process_id(proc_handle) != Some(cur_pid)
    {
        return STATUS_INVALID_HANDLE;
    }
    if region_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned_base = align_down_page(base_addr);
    let Some(end) = base_addr.checked_add(region_size).and_then(align_up_page) else {
        return STATUS_INVALID_PARAMETER;
    };
    if aligned_base < paging::USER_SPACE_BASE
        || end > paging::USER_SPACE_END_EXCLUSIVE
        || end <= aligned_base
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(page_count) = usize::try_from((end - aligned_base) / PAGE_SIZE) else {
        return STATUS_INVALID_PARAMETER;
    };
    match multitask::with_current_user_process_state_mut(|_, _, st| {
        let covered = st
            .win32_objects()
            .write_watch_regions
            .iter()
            .any(|&(rb, re)| aligned_base >= rb && end <= re);
        if !covered {
            return Err(STATUS_INVALID_PARAMETER);
        }
        st.address_space_mut()
            .collect_and_maybe_reset_dirty_user_pages_at(
                VirtAddr::new(aligned_base),
                page_count,
                true,
                None,
                usize::MAX,
            )
            .map_err(|_| STATUS_INVALID_PARAMETER)
    }) {
        Some(Ok(())) => STATUS_SUCCESS,
        Some(Err(status)) => status,
        None => STATUS_INVALID_HANDLE,
    }
}

pub(super) fn nt_free_virtual_memory(
    frame: &SyscallFrame,
    current: &multitask::CurrentUserSnapshot,
) -> u64 {
    let (process_handle, base_ptr, region_size_ptr, free_type) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    if process_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    let Ok(base) = read_user_u64(base_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(size) = read_user_u64(region_size_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let request = Win32SyscallOffloadRequest {
        version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY,
        arg0: base,
        arg1: size,
        arg2: free_type,
        pid: current.process_id(),
        tid: current.thread_id(),
        session_handle: current.console_session().raw(),
        ..Win32SyscallOffloadRequest::default()
    };
    if let Err(err) = admit_syscalld(&request) {
        return err;
    }

    let aligned_base = align_down_page(base);
    if aligned_base < paging::USER_SPACE_BASE || aligned_base >= paging::USER_SPACE_END_EXCLUSIVE {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(identity) = multitask::current_user_process_identity() else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };

    if free_type == MEM_RELEASE {
        if size != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let preflight = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let alloc_end = process_state
                .win32_objects()
                .vmas
                .allocation_end(aligned_base);
            if let Some(end) = alloc_end {
                return Ok((end, true));
            }
            if process_state.win32_objects().vmas.containing(aligned_base).is_some() {
                return Err(STATUS_FREE_VM_NOT_AT_BASE);
            }
            if process_state
                .windows_runtime()
                .is_none_or(|rt| rt.process_parameters_address != aligned_base)
            {
                return Err(STATUS_MEMORY_NOT_ALLOCATED);
            }
            let mut pages = 0usize;
            while process_state
                .address_space()
                .translate_user(VirtAddr::new(aligned_base + (pages as u64) * PAGE_SIZE))
                .is_some()
            {
                pages += 1;
                if pages >= 1024 {
                    break;
                }
            }
            if pages == 0 {
                return Err(STATUS_MEMORY_NOT_ALLOCATED);
            }
            Ok((aligned_base + (pages as u64) * PAGE_SIZE, false))
        });
        let (alloc_end, from_vmas) = match preflight {
            Some(Ok(v)) => v,
            Some(Err(e)) => return e,
            None => return STATUS_INVALID_PARAMETER,
        };
        let release_size = alloc_end.saturating_sub(aligned_base);
        let unmap_res = multitask::unmap_pager_vma_for_process_with_ceiling(
            pid,
            Some(expected),
            aligned_base,
            alloc_end,
            win32_vma_ceiling(),
            |state| {
                if from_vmas {
                    for m in state
                        .win32_objects()
                        .vmas
                        .iter()
                        .filter(|r| r.allocation_base == aligned_base)
                        .cloned()
                        .collect::<Vec<_>>()
                    {
                        let pages = usize::try_from(m.size / PAGE_SIZE).unwrap_or(0);
                        if pages > 0 {
                            state
                                .address_space_mut()
                                .unmap_present_user_pages_at(VirtAddr::new(m.base), pages)
                                .map_err(|_| multitask::PagerVmaError::Malformed)?;
                        }
                    }
                } else {
                    let pages = usize::try_from(release_size / PAGE_SIZE).unwrap_or(0);
                    if pages > 0 {
                        state
                            .address_space_mut()
                            .unmap_present_user_pages_at(VirtAddr::new(aligned_base), pages)
                            .map_err(|_| multitask::PagerVmaError::Malformed)?;
                    }
                }
                Ok(())
            },
            |state| {
                if from_vmas {
                    let _ = state.win32_objects_mut().vmas.remove_allocation(aligned_base);
                    state
                        .win32_objects_mut()
                        .write_watch_regions
                        .retain(|&(b, _)| b != aligned_base);
                }
                let _ = multitask::update_guard_pages_for_process(pid, aligned_base, alloc_end, false);
            },
        );
        if unmap_res.is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        if write_user_u64(base_ptr, aligned_base) != STATUS_SUCCESS
            || write_user_u64(region_size_ptr, release_size) != STATUS_SUCCESS
        {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }

    if free_type == MEM_DECOMMIT {
        let Some(aligned_size) = align_up_page(size.max(PAGE_SIZE)) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Ok(pages) = usize::try_from(aligned_size / PAGE_SIZE) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Some(decommit_end) = decommit_range_end(aligned_base, aligned_size) else {
            return STATUS_INVALID_PARAMETER;
        };
        if decommit_end > paging::USER_SPACE_END_EXCLUSIVE {
            return STATUS_INVALID_PARAMETER;
        }
        let pager_decommit = multitask::set_pager_vma_commit_state_for_process(
            pid,
            aligned_base,
            decommit_end,
            VM_COMMIT_RESERVED,
        );
        let pager_had_region = match pager_decommit {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(_) => return STATUS_INVALID_PARAMETER,
        };
        let ok = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            if !pager_had_region {
                process_state
                    .address_space_mut()
                    .unmap_present_user_pages_at(VirtAddr::new(aligned_base), pages)
                    .map_err(|_| STATUS_INVALID_PARAMETER)?;
            }
            let _ = multitask::update_guard_pages_for_process(pid, aligned_base, decommit_end, false);
            process_state
                .win32_objects_mut()
                .vmas
                .update_range(aligned_base, decommit_end, |v| {
                    v.state = MEM_RESERVE as u32;
                    v.protect = 0;
                });
            Ok::<(), u64>(())
        });
        if !matches!(ok, Some(Ok(()))) {
            return STATUS_INVALID_PARAMETER;
        }
        if write_user_u64(base_ptr, aligned_base) != STATUS_SUCCESS
            || write_user_u64(region_size_ptr, aligned_size) != STATUS_SUCCESS
        {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }
    STATUS_INVALID_PARAMETER
}

pub(super) fn nt_protect_virtual_memory(
    frame: &SyscallFrame,
    current: &multitask::CurrentUserSnapshot,
) -> u64 {
    let (process_handle, base_ptr, size_ptr, new_protect) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let Ok(old_protect_ptr) = read_stack_arg(frame, 4) else {
        return STATUS_INVALID_PARAMETER;
    };
    if process_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    let Ok(base) = read_user_u64(base_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(size) = read_user_u64(size_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let request = Win32SyscallOffloadRequest {
        version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
        op: SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY,
        arg0: base,
        arg1: size,
        arg2: new_protect,
        arg3: old_protect_ptr,
        pid: current.process_id(),
        tid: current.thread_id(),
        session_handle: current.console_session().raw(),
        ..Win32SyscallOffloadRequest::default()
    };
    if let Err(err) = admit_syscalld(&request) {
        return err;
    }
    let Some(flags) = protect_to_effective_pte_flags(new_protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(pager_prot) = protect_to_pager_rights(new_protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let is_guard = (new_protect & PAGE_GUARD) != 0;
    let aligned_base = align_down_page(base);
    let Some(end_aligned) = base.checked_add(size).and_then(align_up_page) else {
        return STATUS_INVALID_PARAMETER;
    };
    let aligned_size = end_aligned.saturating_sub(aligned_base);
    if aligned_size == 0
        || aligned_base < paging::USER_SPACE_BASE
        || end_aligned > paging::USER_SPACE_END_EXCLUSIVE
    {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(pages) = usize::try_from(aligned_size / PAGE_SIZE) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(identity) = multitask::current_user_process_identity() else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };

    let precheck = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        if let Some(vma) = process_state.win32_objects().vmas.containing(aligned_base) {
            if vma.state == MEM_RESERVE as u32 {
                return Err(STATUS_NOT_COMMITTED);
            }
            let mut prev = vma.protect;
            if prev & (PAGE_GUARD as u32) != 0 {
                let pte_guard = process_state
                    .address_space()
                    .translate_user_with_flags(VirtAddr::new(aligned_base))
                    .is_some_and(|(_, f)| f.contains(paging::GUARD_USER_LEAF));
                let armed =
                    pte_guard || multitask::is_guard_page_armed_for_process(pid, aligned_base);
                if !armed {
                    prev &= !(PAGE_GUARD as u32);
                }
            }
            return Ok(prev);
        }
        let prev = process_state
            .address_space()
            .translate_user_with_flags(VirtAddr::new(aligned_base))
            .map(|(_, f)| page_flags_to_protect(f))
            .unwrap_or(PAGE_READWRITE as u32);
        Ok(prev)
    });
    let prev_protect = match precheck {
        Some(Ok(p)) => p,
        Some(Err(e)) => return e,
        None => return STATUS_INVALID_PARAMETER,
    };

    let pager_applied = match multitask::protect_pager_vma_for_process_with_ceiling(
        pid,
        Some(expected),
        aligned_base,
        end_aligned,
        pager_prot,
        flags,
        win32_vma_ceiling(),
    ) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(multitask::PagerVmaError::Denied) => {
            // Shared `library_cache` (`VM_OBJECT_FILE_PRIVATE`) aliases admit either
            // `R|X` or `R|W`. When a Win32 `MEM_IMAGE` or `MEM_MAPPED` view upgrades
            // beyond its backing object's rights (e.g. `.text` -> `RW` or `RWX`),
            // privatize those frames and convert the subrange to anonymous storage.
            // A missing leaf is still file data. Materialize it before
            // detaching the file VMA; otherwise the new anonymous VMA would
            // zero-fill untouched instructions or relocation targets.
            for index in 0..pages {
                let page = aligned_base + index as u64 * PAGE_SIZE;
                let mut backoff = usermem::PopulateRetryBackoff::new();
                loop {
                    match multitask::current_pager_committed_vma_snapshot(page) {
                        Ok(vma) if vma.region.object.object_type == VM_OBJECT_FILE_PRIVATE => {}
                        Err(multitask::PagerVmaError::Unstable) if backoff.wait() => continue,
                        Err(multitask::PagerVmaError::Unstable) => return STATUS_NO_MEMORY,
                        _ => break,
                    }
                    match crate::pager::populate_current_anonymous_page(page, false) {
                        crate::pager::PopulateOutcome::Resident => break,
                        crate::pager::PopulateOutcome::Retry if backoff.wait() => continue,
                        _ => return STATUS_NO_MEMORY,
                    }
                }
            }
            let can_privatize = multitask::with_current_user_process_state_mut(|_, _, st| {
                let is_file_view = st
                    .win32_objects()
                    .vmas
                    .containing(aligned_base)
                    .is_some_and(|v| {
                        v.mem_type == MEM_IMAGE as u32 || v.mem_type == MEM_MAPPED as u32
                    });
                if !is_file_view {
                    return Err(STATUS_ACCESS_DENIED);
                }
                st.address_space_mut()
                    .privatize_cow_range_at(VirtAddr::new(aligned_base), pages)
                    .map_err(|_| STATUS_NO_MEMORY)
            })
            .unwrap_or(Err(STATUS_ACCESS_DENIED));
            if let Err(status) = can_privatize {
                return status;
            }
            if let Err(err) = multitask::unmap_pager_vma_for_process_with_ceiling(
                pid,
                Some(expected),
                aligned_base,
                end_aligned,
                win32_vma_ceiling(),
                |_| Ok(()),
                |_| {},
            ) {
                return match err {
                    multitask::PagerVmaError::Denied => STATUS_ACCESS_DENIED,
                    _ => STATUS_INVALID_PARAMETER,
                };
            }
            let readmitted = match admit_private_anonymous_vma_with_residency(
                pid,
                expected,
                aligned_base,
                end_aligned,
                pager_prot,
                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
                VM_COMMIT_COMMITTED,
                true,
            ) {
                Ok(v) => v,
                Err(_) => return STATUS_NO_MEMORY,
            };
            if readmitted {
                match multitask::protect_pager_vma_for_process_with_ceiling(
                    pid,
                    Some(expected),
                    aligned_base,
                    end_aligned,
                    pager_prot,
                    flags,
                    win32_vma_ceiling(),
                ) {
                    Ok(Some(_)) => true,
                    Ok(None) => false,
                    Err(multitask::PagerVmaError::Denied) => return STATUS_ACCESS_DENIED,
                    Err(_) => return STATUS_INVALID_PARAMETER,
                }
            } else {
                false
            }
        }
        Err(_) => return STATUS_INVALID_PARAMETER,
    };

    let outcome = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        if !pager_applied {
            process_state
                .address_space_mut()
                .protect_user_pages_at(VirtAddr::new(aligned_base), pages, flags)
                .map_err(|_| STATUS_INVALID_PARAMETER)?;
        }
        if !multitask::update_guard_pages_for_process(pid, aligned_base, end_aligned, is_guard) {
            return Err(STATUS_NO_MEMORY);
        }
        process_state
            .win32_objects_mut()
            .vmas
            .update_range(aligned_base, end_aligned, |v| {
                if v.state == MEM_COMMIT as u32 {
                    v.protect = new_protect as u32;
                }
            });
        Ok(prev_protect)
    });
    let Some(inner) = outcome else {
        return STATUS_INVALID_PARAMETER;
    };
    match inner {
        Ok(prev) => {
            if write_user_u64(base_ptr, aligned_base) != STATUS_SUCCESS
                || write_user_u64(size_ptr, aligned_size) != STATUS_SUCCESS
                || (old_protect_ptr != 0
                    && write_user_u32_checked(old_protect_ptr, prev) != STATUS_SUCCESS)
            {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

pub(super) fn nt_query_virtual_memory(frame: &SyscallFrame) -> u64 {
    let (process_handle, query_addr, info_class, buf_ptr) = (
        frame.r10,
        frame.rdx,
        (frame.r8 as u32) as u64,
        frame.r9,
    );
    let buf_len = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    let ret_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    if process_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    if info_class == 6 /* MemoryImageInformation */ {
        if ret_len_ptr != 0 {
            let _ = write_user_u64(ret_len_ptr, 24);
        }
        if buf_len < 24 || buf_ptr == 0 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let page_addr = align_down_page(query_addr);
        if page_addr >= paging::USER_SPACE_END_EXCLUSIVE || VirtAddr::try_new(page_addr).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        let found = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            if let Some(vma) = process_state
                .win32_objects()
                .vmas
                .containing(query_addr)
                .filter(|v| v.mem_type == MEM_IMAGE as u32)
                .cloned()
            {
                let alloc_base = vma.allocation_base;
                let max_end = process_state
                    .win32_objects()
                    .vmas
                    .allocation_end(alloc_base)
                    .unwrap_or(alloc_base + vma.size);
                return Some((alloc_base, max_end.saturating_sub(alloc_base)));
            }
            if let Some(rt) = process_state.windows_runtime() {
                if rt.loader_module_array_address != 0 && rt.loader_module_count > 0 {
                    let count = rt.loader_module_count.min(32) as usize;
                    for idx in 0..count {
                        let entry_va = rt.loader_module_array_address
                            + (idx * size_of::<LdrDataTableEntryLite64>()) as u64;
                        let mut entry_bytes = [0_u8; size_of::<LdrDataTableEntryLite64>()];
                        if process_state
                            .address_space()
                            .copy_from_user(VirtAddr::new(entry_va), &mut entry_bytes)
                            .is_ok()
                        {
                            let entry = read_unaligned::<LdrDataTableEntryLite64>(&entry_bytes);
                            let img_end = entry.dll_base.saturating_add(entry.size_of_image as u64);
                            if page_addr >= entry.dll_base && page_addr < img_end {
                                return Some((entry.dll_base, entry.size_of_image as u64));
                            }
                        }
                    }
                }
            }
            None
        })
        .flatten();
        let Some((img_base, img_size)) = found else {
            return STATUS_INVALID_PARAMETER;
        };
        let mut out = [0_u8; 24];
        out[0..8].copy_from_slice(&img_base.to_le_bytes());
        out[8..16].copy_from_slice(&img_size.to_le_bytes());
        if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }
    if info_class != 0 {
        return STATUS_INVALID_INFO_CLASS;
    }
    let mbi_size = size_of::<MemoryBasicInformation64>() as u64;
    if buf_len < mbi_size {
        if ret_len_ptr != 0 {
            let _ = write_user_u64(ret_len_ptr, mbi_size);
        }
        return STATUS_INFO_LENGTH_MISMATCH;
    }

    let page_addr = align_down_page(query_addr);
    let Some(page_va) = VirtAddr::try_new(page_addr)
        .ok()
        .filter(|v| v.as_u64() < paging::USER_SPACE_END_EXCLUSIVE)
    else {
        return STATUS_INVALID_PARAMETER;
    };
    let pid = multitask::current_user_process_id().unwrap_or(0);
    let mbi = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        if let Some(vma) = process_state.win32_objects().vmas.containing(page_addr).cloned() {
            let region_end = vma.base.saturating_add(vma.size);
            let effective_protect = |addr: u64| -> u32 {
                if vma.state != MEM_COMMIT as u32 {
                    return 0;
                }
                if vma.protect & (PAGE_GUARD as u32) == 0 {
                    return vma.protect;
                }
                let pte_guard = process_state
                    .address_space()
                    .translate_user_with_flags(VirtAddr::new(addr))
                    .is_some_and(|(_, f)| f.contains(paging::GUARD_USER_LEAF));
                if pte_guard || multitask::is_guard_page_armed_for_process(pid, addr) {
                    vma.protect
                } else {
                    vma.protect & !(PAGE_GUARD as u32)
                }
            };
            let protect = effective_protect(page_addr);
            let mut end = region_end;
            if vma.state == MEM_COMMIT as u32 && (vma.protect & (PAGE_GUARD as u32)) != 0 {
                let mut cursor = page_addr + PAGE_SIZE;
                while cursor < region_end && cursor - page_addr < 64 * 1024 * 1024 {
                    if effective_protect(cursor) != protect {
                        break;
                    }
                    cursor += PAGE_SIZE;
                }
                end = cursor;
            }
            return MemoryBasicInformation64 {
                base_address: page_addr,
                allocation_base: vma.allocation_base,
                allocation_protect: vma.allocation_protect,
                partition_id: 0,
                _pad0: 0,
                region_size: end.saturating_sub(page_addr),
                state: vma.state,
                protect,
                mem_type: vma.mem_type,
                _pad1: 0,
            };
        }
        if let Some(rt) = process_state.windows_runtime() {
            // Check preloaded module table (main.exe + ntdll.dll) written by loaderd.
            if rt.loader_module_array_address != 0 && rt.loader_module_count > 0 {
                let count = rt.loader_module_count.min(32) as usize;
                for idx in 0..count {
                    let entry_va = rt.loader_module_array_address
                        + (idx * size_of::<LdrDataTableEntryLite64>()) as u64;
                    let mut entry_bytes = [0_u8; size_of::<LdrDataTableEntryLite64>()];
                    if process_state
                        .address_space()
                        .copy_from_user(VirtAddr::new(entry_va), &mut entry_bytes)
                        .is_ok()
                    {
                        let entry = read_unaligned::<LdrDataTableEntryLite64>(&entry_bytes);
                        let img_end = entry.dll_base.saturating_add(entry.size_of_image as u64);
                        if page_addr >= entry.dll_base && page_addr < img_end {
                            let protect = process_state
                                .address_space()
                                .translate_user_with_flags(VirtAddr::new(page_addr))
                                .map(|(_, f)| page_flags_to_protect(f))
                                .unwrap_or(PAGE_EXECUTE_READ as u32);
                            return MemoryBasicInformation64 {
                                base_address: page_addr,
                                allocation_base: entry.dll_base,
                                allocation_protect: PAGE_EXECUTE_READ as u32,
                                partition_id: 0,
                                _pad0: 0,
                                region_size: align_up_page(img_end).unwrap_or(img_end) - page_addr,
                                state: MEM_COMMIT as u32,
                                protect,
                                mem_type: MEM_IMAGE as u32,
                                _pad1: 0,
                            };
                        }
                    }
                }
            }
            // Check TEB stack range (+0x08 StackBase, +0x10 StackLimit, +0x1478 DeallocationStack).
            if rt.teb_address != 0 {
                let mut stack_buf = [0_u8; 24];
                let mut dealloc_buf = [0_u8; 8];
                if process_state
                    .address_space()
                    .copy_from_user(VirtAddr::new(rt.teb_address), &mut stack_buf)
                    .is_ok()
                    && let (Some(base_bytes), Some(limit_bytes)) = (
                        stack_buf.get(8..16).and_then(|s| s.try_into().ok()),
                        stack_buf.get(16..24).and_then(|s| s.try_into().ok()),
                    )
                {
                    let stack_base = u64::from_le_bytes(base_bytes);
                    let stack_limit = u64::from_le_bytes(limit_bytes);
                    let dealloc_stack = if process_state
                        .address_space()
                        .copy_from_user(VirtAddr::new(rt.teb_address + 0x1478), &mut dealloc_buf)
                        .is_ok()
                    {
                        u64::from_le_bytes(dealloc_buf)
                    } else {
                        stack_limit
                    };
                    if page_addr >= dealloc_stack && page_addr < stack_base {
                        return MemoryBasicInformation64 {
                            base_address: page_addr,
                            allocation_base: dealloc_stack,
                            allocation_protect: PAGE_READWRITE as u32,
                            partition_id: 0,
                            _pad0: 0,
                            region_size: stack_base - page_addr,
                            state: MEM_COMMIT as u32,
                            protect: PAGE_READWRITE as u32,
                            mem_type: MEM_PRIVATE as u32,
                            _pad1: 0,
                        };
                    }
                }
            }
        }
        if let Some((_, flags)) = process_state
            .address_space()
            .translate_user_with_flags(page_va)
        {
            let prot = page_flags_to_protect(flags);
            let mut end = page_addr + PAGE_SIZE;
            for _ in 0..256 {
                let Some(end_va) = VirtAddr::try_new(end)
                    .ok()
                    .filter(|v| v.as_u64() < paging::USER_SPACE_END_EXCLUSIVE)
                else {
                    break;
                };
                if let Some((_, f2)) = process_state
                    .address_space()
                    .translate_user_with_flags(end_va)
                    && f2 == flags
                {
                    end += PAGE_SIZE;
                } else {
                    break;
                }
            }
            return MemoryBasicInformation64 {
                base_address: page_addr,
                allocation_base: page_addr,
                allocation_protect: prot,
                partition_id: 0,
                _pad0: 0,
                region_size: end - page_addr,
                state: MEM_COMMIT as u32,
                protect: prot,
                mem_type: MEM_PRIVATE as u32,
                _pad1: 0,
            };
        }
        let next_vma = process_state
            .win32_objects()
            .vmas
            .next_run_after(page_addr)
            .map(|r| r.base)
            .unwrap_or(paging::USER_SPACE_END_EXCLUSIVE);
        let free_end = next_vma.min(paging::USER_SPACE_END_EXCLUSIVE);
        MemoryBasicInformation64 {
            base_address: page_addr,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            _pad0: 0,
            region_size: free_end.saturating_sub(page_addr).max(PAGE_SIZE),
            state: MEM_FREE as u32,
            protect: PAGE_NOACCESS as u32,
            mem_type: 0,
            _pad1: 0,
        }
    });
    let Some(info) = mbi else {
        return STATUS_INVALID_PARAMETER;
    };
    if usermem::write_current_user_struct(buf_ptr, &info).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if ret_len_ptr != 0 {
        let _ = write_user_u64(ret_len_ptr, mbi_size);
    }
    STATUS_SUCCESS
}


pub(super) fn nt_lock_or_unlock_virtual_memory(
    proc_handle: u64,
    base_addr_ptr: u64,
    region_size_ptr: u64,
) -> u64 {
    if process_thread::resolve_process_id(proc_handle).is_none() {
        return STATUS_INVALID_HANDLE;
    }
    if base_addr_ptr == 0 || region_size_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(base) = read_user_u64(base_addr_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(size) = read_user_u64(region_size_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if base == 0 || size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned_base = align_down_page(base);
    let Some(end) = base.checked_add(size).and_then(align_up_page) else {
        return STATUS_INVALID_PARAMETER;
    };
    let aligned_size = end.saturating_sub(aligned_base);
    if write_user_u64(base_addr_ptr, aligned_base) != STATUS_SUCCESS
        || write_user_u64(region_size_ptr, aligned_size) != STATUS_SUCCESS
    {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
