use super::*;

pub(super) fn nt_create_section(frame: &SyscallFrame) -> u64 {
    let (sec_handle_ptr, _access, oa_ptr, max_size_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let page_protect = (read_stack_arg(frame, 4).unwrap_or(PAGE_READONLY) as u32) as u64;
    let alloc_attrs = (read_stack_arg(frame, 5).unwrap_or(0) as u32) as u64;
    let file_handle = read_stack_arg(frame, 6).unwrap_or(0);
    if sec_handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let sec_name = if oa_ptr != 0 {
        read_object_attributes_unicode(oa_ptr)
            .ok()
            .map(|(_, s)| s)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let is_image = (alloc_attrs & SEC_IMAGE) != 0;
    let mut size = if max_size_ptr != 0 {
        usermem::read_current_user_struct::<u64>(max_size_ptr).unwrap_or(0)
    } else {
        0
    };
    if size == 0 && file_handle == 0 && sec_name.is_none() {
        size = PAGE_SIZE;
    }

    if let Some(ref name) = sec_name && file_handle == 0 {
        if size == 0 {
            size = PAGE_SIZE;
        }
        let (fd, sec_size, sec_prot) =
            match fs_object::register_or_open_named_section(name, size, page_protect, true) {
                Ok(v) => v,
                Err(status) => return status,
            };
        let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            let h = WIN32_SECTION_HANDLE_BASE + objs.next_section_seq + 1;
            objs.next_section_seq += 1;
            objs.sections.push(Win32SectionObject {
                handle: h,
                fd: Some(fd),
                size: sec_size,
                protect: sec_prot,
                is_image: false,
                name: Some(name.clone()),
            });
            h
        });
        let Some(handle) = handle else {
            let _ = vfs_socket::syscall_linux_vfs_close(fd);
            return STATUS_NO_MEMORY;
        };
        if write_user_u64(sec_handle_ptr, handle) != STATUS_SUCCESS {
            let _ = nt_close(handle);
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }

    let dup_fd = if file_handle != 0 {
        let Some(fd) = map_win32_file_handle(file_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        match vfs_socket::kernel_vfs_dup(fd) {
            Ok(d) => Some(d),
            Err(errno) => return linux_errno_to_ntstatus(errno),
        }
    } else if (alloc_attrs & SEC_RESERVE) == 0 && !is_image {
        // Back unnamed committed pagefile sections with a real memfd so
        // multiple views (and duplicated handles) alias the same pages.
        match fs_object::create_anonymous_section_memfd(size) {
            Ok(fd) => Some(fd),
            Err(status) => return status,
        }
    } else {
        None
    };

    if size == 0
        && let Some(fd) = dup_fd
        && let Ok(stat) = vfs_meta::kernel_vfs_fstat(fd)
    {
        size = stat.st_size.max(0) as u64;
    }
    if size == 0 {
        size = PAGE_SIZE;
    }

    let handle = multitask::with_current_user_process_state_mut(|_, _, st| {
        let objs = st.win32_objects_mut();
        let h = WIN32_SECTION_HANDLE_BASE + objs.next_section_seq + 1;
        objs.next_section_seq += 1;
        objs.sections.push(Win32SectionObject {
            handle: h,
            fd: dup_fd,
            size,
            protect: page_protect,
            is_image,
            name: sec_name.clone(),
        });
        h
    });
    let Some(handle) = handle else {
        if let Some(fd) = dup_fd {
            let _ = vfs_socket::syscall_linux_vfs_close(fd);
        }
        return STATUS_NO_MEMORY;
    };
    if write_user_u64(sec_handle_ptr, handle) != STATUS_SUCCESS {
        let _ = nt_close(handle);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) struct ParsedPeHeader {
    image_base: u64,
    size_of_image: u32,
    entry_rva: u32,
    stack_reserve: u64,
    stack_commit: u64,
    subsystem: u16,
    minor_subsys: u16,
    major_subsys: u16,
    major_os: u16,
    minor_os: u16,
    characteristics: u16,
    dll_characteristics: u16,
    machine: u16,
    checksum: u32,
    size_of_headers: u32,
    sections: Vec<PeSectionHeader>,
}

#[derive(Clone, Copy)]
pub(super) struct PeSectionHeader {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

pub(super) fn parse_pe64_headers(hdr: &[u8]) -> Option<ParsedPeHeader> {
    if hdr.len() < 0x100 || &hdr[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(hdr[0x3c..0x40].try_into().ok()?) as usize;
    if e_lfanew.checked_add(0x108)? > hdr.len() || &hdr[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return None;
    }
    let coff = e_lfanew + 4;
    let machine = u16::from_le_bytes(hdr[coff..coff + 2].try_into().ok()?);
    let num_sections = u16::from_le_bytes(hdr[coff + 2..coff + 4].try_into().ok()?) as usize;
    let size_opt = u16::from_le_bytes(hdr[coff + 16..coff + 18].try_into().ok()?) as usize;
    let characteristics = u16::from_le_bytes(hdr[coff + 18..coff + 20].try_into().ok()?);
    let opt = coff + 20;
    if opt.checked_add(size_opt)? > hdr.len() || size_opt < 0x70 {
        return None;
    }
    let magic = u16::from_le_bytes(hdr[opt..opt + 2].try_into().ok()?);
    if magic != 0x020b {
        return None;
    }
    let entry_rva = u32::from_le_bytes(hdr[opt + 16..opt + 20].try_into().ok()?);
    let image_base = u64::from_le_bytes(hdr[opt + 24..opt + 32].try_into().ok()?);
    let major_os = u16::from_le_bytes(hdr[opt + 40..opt + 42].try_into().ok()?);
    let minor_os = u16::from_le_bytes(hdr[opt + 42..opt + 44].try_into().ok()?);
    let major_subsys = u16::from_le_bytes(hdr[opt + 48..opt + 50].try_into().ok()?);
    let minor_subsys = u16::from_le_bytes(hdr[opt + 50..opt + 52].try_into().ok()?);
    let size_of_image = u32::from_le_bytes(hdr[opt + 56..opt + 60].try_into().ok()?);
    let size_of_headers = u32::from_le_bytes(hdr[opt + 60..opt + 64].try_into().ok()?);
    let checksum = u32::from_le_bytes(hdr[opt + 64..opt + 68].try_into().ok()?);
    let subsystem = u16::from_le_bytes(hdr[opt + 68..opt + 70].try_into().ok()?);
    let dll_characteristics = u16::from_le_bytes(hdr[opt + 70..opt + 72].try_into().ok()?);
    let stack_reserve = u64::from_le_bytes(hdr[opt + 72..opt + 80].try_into().ok()?);
    let stack_commit = u64::from_le_bytes(hdr[opt + 80..opt + 88].try_into().ok()?);

    let sec_table = opt + size_opt;
    let mut sections = Vec::new();
    for i in 0..num_sections.min(64) {
        let off = sec_table + i * 40;
        if off + 40 > hdr.len() {
            break;
        }
        sections.push(PeSectionHeader {
            virtual_size: u32::from_le_bytes(hdr[off + 8..off + 12].try_into().ok()?),
            virtual_address: u32::from_le_bytes(hdr[off + 12..off + 16].try_into().ok()?),
            size_of_raw_data: u32::from_le_bytes(hdr[off + 16..off + 20].try_into().ok()?),
            pointer_to_raw_data: u32::from_le_bytes(hdr[off + 20..off + 24].try_into().ok()?),
            characteristics: u32::from_le_bytes(hdr[off + 36..off + 40].try_into().ok()?),
        });
    }

    Some(ParsedPeHeader {
        image_base,
        size_of_image,
        entry_rva,
        stack_reserve,
        stack_commit,
        subsystem,
        minor_subsys,
        major_subsys,
        major_os,
        minor_os,
        characteristics,
        dll_characteristics,
        machine,
        checksum,
        size_of_headers,
        sections,
    })
}

pub(super) fn nt_query_section(frame: &SyscallFrame) -> u64 {
    let (sec_handle, info_class, info_ptr, length) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let section = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .sections
            .iter()
            .find(|s| s.handle == sec_handle)
            .cloned()
    })
    .flatten();
    let Some(section) = section else {
        return STATUS_INVALID_HANDLE;
    };
    match info_class {
        0 /* SectionBasicInformation */ => {
            let need = size_of::<SectionBasicInformation64>() as u64;
            if length < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = SectionBasicInformation64 {
                base_address: 0,
                attributes: if section.is_image { SEC_IMAGE as u32 } else { 0 },
                _pad: 0,
                size: section.size as i64,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            if ret_len_ptr != 0 {
                let _ = write_user_u64(ret_len_ptr, need);
            }
            STATUS_SUCCESS
        }
        1 /* SectionImageInformation */ => {
            let need = size_of::<SectionImageInformation64>() as u64;
            if length < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Some(fd) = section.fd else {
                return STATUS_INVALID_PARAMETER;
            };
            let mut hdr = vec![0_u8; 4096];
            let Ok(read) = vfs_socket::kernel_vfs_pread_bytes(fd, 0, &mut hdr) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some(pe) = parse_pe64_headers(&hdr[..read]) else {
                return STATUS_INVALID_PARAMETER;
            };
            let info = SectionImageInformation64 {
                transfer_address: pe.image_base.saturating_add(pe.entry_rva as u64),
                zero_bits: 0,
                _pad0: 0,
                maximum_stack_size: pe.stack_reserve,
                committed_stack_size: pe.stack_commit,
                subsystem_type: pe.subsystem as u32,
                minor_subsystem_version: pe.minor_subsys,
                major_subsystem_version: pe.major_subsys,
                major_os_version: pe.major_os,
                minor_os_version: pe.minor_os,
                image_characteristics: pe.characteristics,
                dll_characteristics: pe.dll_characteristics,
                machine: pe.machine,
                image_contains_code: 1,
                image_flags: 0,
                loader_flags: 0,
                image_file_size: section.size.min(u32::MAX as u64) as u32,
                check_sum: pe.checksum,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            if ret_len_ptr != 0 {
                let _ = write_user_u64(ret_len_ptr, need);
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn win32_prot_is_rwx(protect: u64) -> bool {
    matches!(
        protect & 0xff,
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

/// Atomically claims `[base, base + mapped_len)` in `win32_objects().vmas` before
/// performing VFS/library-cache I/O outside `ProcessStateLock`.
pub(super) fn reserve_win32_view_range(
    preferred_base: u64,
    fallback_any_va: bool,
    mapped_len: u64,
    alloc_protect: u32,
    protect: u32,
    mem_type: u32,
) -> Result<u64, u64> {
    let Ok(pages) = usize::try_from(mapped_len / PAGE_SIZE) else {
        return Err(STATUS_NO_MEMORY);
    };
    multitask::with_current_user_process_state_mut(|_, _, st| {
        let base = if preferred_base != 0 {
            let b = align_down_page(preferred_base);
            let Some(b_end) = b.checked_add(mapped_len) else {
                return Err(if fallback_any_va {
                    STATUS_NO_MEMORY
                } else {
                    STATUS_INVALID_PARAMETER
                });
            };
            if b < paging::USER_SPACE_BASE || b_end > paging::USER_SPACE_END_EXCLUSIVE {
                if !fallback_any_va {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                find_free_win32_va(
                    st.address_space(),
                    &st.win32_objects().vmas,
                    mapped_len,
                    false,
                )
                .ok_or(STATUS_NO_MEMORY)?
            } else if st.win32_objects().vmas.overlaps(b, b_end)
                || !st
                    .address_space()
                    .user_range_is_unmapped(VirtAddr::new(b), pages)
                    .unwrap_or(false)
            {
                if !fallback_any_va {
                    return Err(STATUS_NO_MEMORY);
                }
                find_free_win32_va(
                    st.address_space(),
                    &st.win32_objects().vmas,
                    mapped_len,
                    false,
                )
                .ok_or(STATUS_NO_MEMORY)?
            } else {
                b
            }
        } else {
            find_free_win32_va(
                st.address_space(),
                &st.win32_objects().vmas,
                mapped_len,
                false,
            )
            .ok_or(STATUS_NO_MEMORY)?
        };
        st.win32_objects_mut().vmas.insert(Win32MappedView {
            base,
            size: mapped_len,
            allocation_base: base,
            allocation_protect: alloc_protect,
            state: MEM_COMMIT as u32,
            protect,
            mem_type,
        });
        Ok(base)
    })
    .unwrap_or(Err(STATUS_NO_MEMORY))
}

pub(super) fn rollback_win32_view_range(
    pid: u64,
    expected: multitask::ExpectedMm,
    base: u64,
    mapped_len: u64,
) {
    let end = base.saturating_add(mapped_len);
    let _ = multitask::unmap_pager_vma_for_process(pid, Some(expected), base, end);
    let pages = usize::try_from(mapped_len / PAGE_SIZE).unwrap_or(0);
    let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
        if pages > 0 {
            let _ = st
                .address_space_mut()
                .unmap_present_user_pages_at(VirtAddr::new(base), pages);
        }
        let _ = st.win32_objects_mut().vmas.remove_allocation(base);
    });
    let _ = multitask::update_guard_pages_for_process(pid, base, end, false);
}

pub(super) fn ensure_win32_committed_anonymous_vma_or_eager(
    pid: u64,
    expected: multitask::ExpectedMm,
    start: u64,
    end: u64,
    vma_prot: u32,
    page_flags: PageTableFlags,
    pages_already_mapped: bool,
) -> Result<(), u64> {
    if start >= end {
        return Ok(());
    }
    let published = match admit_private_anonymous_vma_with_residency(
        pid,
        expected,
        start,
        end,
        vma_prot,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        VM_COMMIT_COMMITTED,
        pages_already_mapped,
    ) {
        Ok(v) => v,
        Err(_) => return Err(STATUS_NO_MEMORY),
    };
    if !published && !pages_already_mapped {
        let pages = usize::try_from((end - start) / PAGE_SIZE).map_err(|_| STATUS_NO_MEMORY)?;
        multitask::with_current_user_process_state_mut(|_, _, st| {
            st.address_space_mut()
                .map_zeroed_user_pages_at(VirtAddr::new(start), pages, page_flags)
                .map_err(|_| STATUS_NO_MEMORY)
        })
        .unwrap_or(Err(STATUS_NO_MEMORY))?;
    }
    Ok(())
}

// A partial pread may have stopped at a cache/transport boundary, not EOF.
// Never skip the rest of that page or copy stale bytes from a previous run.
pub(super) fn fill_section_window(
    mut pos: u64,
    mut dest: &mut [u8],
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, i64>,
) -> Result<usize, u64> {
    let requested = dest.len();
    while !dest.is_empty() {
        let n = read(pos, dest).map_err(|_| STATUS_INVALID_PARAMETER)?;
        if n == 0 { break; }
        dest = dest.get_mut(n..).ok_or(STATUS_INVALID_PARAMETER)?;
        pos = pos.checked_add(n as u64).ok_or(STATUS_INVALID_PARAMETER)?;
    }
    Ok(requested - dest.len())
}

pub(super) fn stream_fd_into_user_range(
    fd: u64,
    target_va: u64,
    file_offset: u64,
    copy_bytes: u64,
    map_bytes: u64,
    final_flags: PageTableFlags,
) -> Result<(), u64> {
    if map_bytes == 0 {
        return Ok(());
    }
    let mut chunk_buf = Vec::new();
    let capacity = copy_bytes.min(STREAM_READ_BYTES as u64) as usize;
    chunk_buf.try_reserve_exact(capacity).map_err(|_| STATUS_NO_MEMORY)?;
    chunk_buf.resize(capacity, 0);
    let mut buffered = 0usize;
    let mut cursor = 0usize;
    let mut offset_in_span = 0_u64;
    while offset_in_span < map_bytes {
        let step_bytes = (map_bytes - offset_in_span).min(STREAM_COPY_CHUNK_BYTES as u64);
        let step_pages =
            usize::try_from(step_bytes / PAGE_SIZE).map_err(|_| STATUS_NO_MEMORY)?;
        let chunk_va = target_va + offset_in_span;
        let copy_here = copy_bytes
            .saturating_sub(offset_in_span)
            .min(step_bytes) as usize;

        if copy_here > 0 {
            if cursor == buffered {
                let want = (copy_bytes - offset_in_span).min(capacity as u64) as usize;
                let pos = file_offset.checked_add(offset_in_span).ok_or(STATUS_INVALID_PARAMETER)?;
                buffered = fill_section_window(pos, &mut chunk_buf[..want], |at, out| {
                    vfs_socket::kernel_vfs_pread_bytes(fd, at, out)
                })?;
                cursor = 0;
            }
            let read_len = copy_here.min(buffered - cursor);
            let bytes = &chunk_buf[cursor..cursor + read_len];
            cursor += read_len;
            multitask::with_current_user_process_state_mut(|_, _, st| {
                let temp_flags = PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
                st.address_space_mut()
                    .map_zeroed_user_pages_at(VirtAddr::new(chunk_va), step_pages, temp_flags)
                    .map_err(|_| STATUS_NO_MEMORY)?;
                if read_len > 0 {
                    st.address_space()
                        .copy_into_user(VirtAddr::new(chunk_va), bytes)
                        .map_err(|_| STATUS_NO_MEMORY)?;
                }
                if temp_flags != final_flags {
                    st.address_space_mut()
                        .protect_user_pages_at(VirtAddr::new(chunk_va), step_pages, final_flags)
                        .map_err(|_| STATUS_NO_MEMORY)?;
                }
                Ok(())
            })
            .unwrap_or(Err(STATUS_NO_MEMORY))?;
        } else {
            multitask::with_current_user_process_state_mut(|_, _, st| {
                st.address_space_mut()
                    .map_zeroed_user_pages_at(VirtAddr::new(chunk_va), step_pages, final_flags)
                    .map_err(|_| STATUS_NO_MEMORY)
            })
            .unwrap_or(Err(STATUS_NO_MEMORY))?;
        }
        offset_in_span += step_bytes;
    }
    Ok(())
}

/// Maps `[target_va, target_va + total_mapped_bytes)` from `fd` using the shared
/// `library_cache` + `PagerVma` path when possible, bounded streaming for
/// unaligned/RWX/partial-tail pages, and lazy `PagerVma` zero-fill for trailing
/// `.bss`/EOF pages. Keeps `PagerVma` coverage contiguous across the span.
pub(super) fn map_win32_file_slice_shared_or_stream(
    pid: u64,
    expected: multitask::ExpectedMm,
    fd: u64,
    target_va: u64,
    file_offset: u64,
    copy_bytes: u64,
    total_mapped_bytes: u64,
    win32_protect: u64,
    page_flags: PageTableFlags,
    vma_prot: u32,
    alias_partial_eof_page: bool,
) -> Result<(), u64> {
    if total_mapped_bytes == 0 {
        return Ok(());
    }
    let copy_clamped = copy_bytes.min(total_mapped_bytes);
    let mut cursor_va = target_va;
    let mut cursor_file = file_offset;

    let candidate_alias_pages = if copy_clamped > 0
        && file_offset % PAGE_SIZE == 0
        && !win32_prot_is_rwx(win32_protect)
        && (win32_protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0
    {
        if alias_partial_eof_page {
            align_up_page(copy_clamped).unwrap_or(total_mapped_bytes) / PAGE_SIZE
        } else {
            copy_clamped / PAGE_SIZE
        }
    } else {
        0
    };

    if candidate_alias_pages > 0 {
        let mut remaining_pages = candidate_alias_pages;
        while remaining_pages > 0 {
            let chunk_pages = remaining_pages.min(LIBRARY_MAP_CHUNK_PAGES);
            let file_page = cursor_file / PAGE_SIZE;
            let Ok(Some(prepared)) =
                prepare_shared_file_mapping(pid, expected, fd, file_page, chunk_pages)
            else {
                break;
            };
            let aliased_here = prepared.pages.min(chunk_pages);
            if aliased_here == 0 {
                break;
            }
            let chunk_bytes = aliased_here * PAGE_SIZE;
            let chunk_end = cursor_va + chunk_bytes;
            let admitted = admit_library_region_vma_prot(
                pid,
                expected,
                cursor_va,
                chunk_end,
                vma_prot,
                &prepared.view,
                cursor_file,
                win32_vma_ceiling(),
            );
            match admitted {
                Ok(()) if prepared.lazy.is_some() => {
                    cursor_va = chunk_end;
                    cursor_file += chunk_bytes;
                    remaining_pages -= aliased_here;
                }
                Ok(()) => {
                    let cow_res =
                        multitask::with_current_user_process_state_mut(|_, _, st| {
                            st.address_space_mut()
                                .map_cached_private_file_cow_batch_at(
                                    VirtAddr::new(cursor_va),
                                    page_flags,
                                    &prepared.pins,
                                )
                                .map_err(|_| STATUS_NO_MEMORY)
                        })
                        .unwrap_or(Err(STATUS_NO_MEMORY));
                    if let Err(err) = cow_res {
                        let _ = multitask::unmap_pager_vma_for_process(
                            pid,
                            Some(expected),
                            cursor_va,
                            chunk_end,
                        );
                        return Err(err);
                    }
                    cursor_va = chunk_end;
                    cursor_file += chunk_bytes;
                    remaining_pages -= aliased_here;
                }
                Err(LibraryAdmission::Unavailable) => break,
                Err(LibraryAdmission::Refused(_)) => return Err(STATUS_NO_MEMORY),
            }
        }
    }

    let copied_so_far = cursor_va - target_va;
    let remaining_copy = copy_clamped.saturating_sub(copied_so_far);
    let copy_end_aligned = if remaining_copy > 0 {
        let step_map = align_up_page(remaining_copy).ok_or(STATUS_NO_MEMORY)?;
        let span_end = cursor_va + step_map;
        stream_fd_into_user_range(
            fd,
            cursor_va,
            cursor_file,
            remaining_copy,
            step_map,
            page_flags,
        )?;
        ensure_win32_committed_anonymous_vma_or_eager(
            pid,
            expected,
            cursor_va,
            span_end,
            vma_prot,
            page_flags,
            true,
        )?;
        span_end
    } else {
        cursor_va
    };

    let end_va = target_va + total_mapped_bytes;
    if copy_end_aligned < end_va {
        ensure_win32_committed_anonymous_vma_or_eager(
            pid,
            expected,
            copy_end_aligned,
            end_va,
            vma_prot,
            page_flags,
            false,
        )?;
    }
    Ok(())
}

pub(super) fn nt_map_view_of_section(frame: &SyscallFrame, is_ex: bool) -> u64 {
    let (sec_handle, proc_handle, base_ptr) = (frame.r10, frame.rdx, frame.r8);
    if proc_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    if base_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let (offset_ptr, view_size_ptr, win32_protect) = if is_ex {
        let offset_ptr = frame.r9;
        let view_size_ptr = read_stack_arg(frame, 4).unwrap_or(0);
        let protect = (read_stack_arg(frame, 6).unwrap_or(PAGE_READONLY) as u32) as u64;
        (offset_ptr, view_size_ptr, protect)
    } else {
        let offset_ptr = read_stack_arg(frame, 5).unwrap_or(0);
        let view_size_ptr = read_stack_arg(frame, 6).unwrap_or(0);
        let protect = (read_stack_arg(frame, 9).unwrap_or(PAGE_READONLY) as u32) as u64;
        (offset_ptr, view_size_ptr, protect)
    };
    if view_size_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }

    let section = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects()
            .sections
            .iter()
            .find(|s| s.handle == sec_handle)
            .cloned()
    })
    .flatten();
    let Some(section) = section else {
        return STATUS_INVALID_HANDLE;
    };

    let requested_base = read_user_u64(base_ptr).unwrap_or(0);
    let requested_view_size = read_user_u64(view_size_ptr).unwrap_or(0);
    let offset = if offset_ptr != 0 {
        usermem::read_current_user_struct::<u64>(offset_ptr).unwrap_or(0)
    } else {
        0
    };

    if section.is_image {
        return map_pe_image_section(
            section,
            requested_base,
            base_ptr,
            view_size_ptr,
        );
    }

    // A section backed by a memfd (every named, non-file section) is shared
    // memory: the view aliases the memfd's frames, so a write by one mapper is
    // visible to every other. Copy-on-write views stay private copies below.
    let base_protect = win32_protect & 0xff;
    if base_protect != PAGE_WRITECOPY
        && base_protect != PAGE_EXECUTE_WRITECOPY
        && let Some(memfd) = section.fd.and_then(current_process_memfd)
    {
        return map_shared_memfd_view(
            &section,
            memfd,
            SharedViewRequest {
                offset,
                requested_base,
                requested_view_size,
                win32_protect,
                base_ptr,
                view_size_ptr,
            },
        );
    }

    let avail = section.size.saturating_sub(offset);
    let view_bytes = if requested_view_size == 0 {
        avail
    } else {
        requested_view_size.min(avail)
    }
    .max(1);
    let Some(mapped_len) = align_up_page(view_bytes) else {
        return STATUS_NO_MEMORY;
    };
    let Some(final_flags) = protect_to_effective_pte_flags(win32_protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(vma_prot) = protect_to_pager_rights(win32_protect) else {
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

    let base = match reserve_win32_view_range(
        requested_base,
        false,
        mapped_len,
        win32_protect as u32,
        win32_protect as u32,
        MEM_MAPPED as u32,
    ) {
        Ok(b) => b,
        Err(status) => return status,
    };

    let map_res = if let Some(fd) = section.fd {
        map_win32_file_slice_shared_or_stream(
            pid,
            expected,
            fd,
            base,
            offset,
            view_bytes,
            mapped_len,
            win32_protect,
            final_flags,
            vma_prot,
            true,
        )
    } else {
        ensure_win32_committed_anonymous_vma_or_eager(
            pid,
            expected,
            base,
            base + mapped_len,
            vma_prot,
            final_flags,
            false,
        )
    };
    if let Err(status) = map_res {
        rollback_win32_view_range(pid, expected, base, mapped_len);
        return status;
    }
    if win32_protect & PAGE_GUARD != 0
        && !multitask::update_guard_pages_for_process(pid, base, base + mapped_len, true)
    {
        rollback_win32_view_range(pid, expected, base, mapped_len);
        return STATUS_NO_MEMORY;
    }
    // Remember which file this view shows: a volume-backed view is a private
    // copy, so the address alone cannot say two views are of one file.
    if let Some(fd) = section.fd
        && let Ok(stat) = vfs_meta::kernel_vfs_fstat(fd)
    {
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects_mut().view_backing.insert(base, (stat.st_dev, stat.st_ino));
        });
    }

    if write_user_u64(base_ptr, base) != STATUS_SUCCESS
        || write_user_u64(view_size_ptr, mapped_len) != STATUS_SUCCESS
    {
        rollback_win32_view_range(pid, expected, base, mapped_len);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// Returns a shared memfd backing descriptor `fd` when present (`Memfd` or a
/// writable `KernelVfs` `TmpFs` file promoted in-place via `ensure_shared_memfd`).
pub(super) fn current_process_memfd(fd: u64) -> Option<multitask::MemfdHandle> {
    let kvfs = multitask::with_current_user_process_state_mut(|_, _, st| {
        match st.handles().get_entry(fd)?.handle() {
            multitask::KernelHandle::Memfd(memfd) => Some(Ok(memfd.clone())),
            multitask::KernelHandle::KernelVfs(kv)
                if kv.kind() == multitask::RemoteVfsHandleKind::File =>
            {
                Some(Err(kv.clone()))
            }
            _ => None,
        }
    })
    .flatten()?;
    match kvfs {
        Ok(memfd) => Some(memfd),
        Err(kv) => vfs_meta::kernel_vfs_ensure_shared_memfd(&kv),
    }
}

pub(super) struct SharedViewRequest {
    offset: u64,
    requested_base: u64,
    requested_view_size: u64,
    win32_protect: u64,
    base_ptr: u64,
    view_size_ptr: u64,
}

/// Maps `memfd`'s own frames into the caller. The view is writable only when
/// both the requested protection and the section's protection allow it, so a
/// section the server published `PAGE_READONLY` can never be mapped writable.
pub(super) fn map_shared_memfd_view(
    section: &Win32SectionObject,
    memfd: multitask::MemfdHandle,
    request: SharedViewRequest,
) -> u64 {
    let Some(page_flags) = protect_to_page_flags(request.win32_protect) else {
        return STATUS_INVALID_PARAMETER;
    };
    let writable = page_flags.contains(PageTableFlags::WRITABLE);
    let section_writable = matches!(
        section.protect & 0xff,
        PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY
    );
    if writable && !section_writable {
        return STATUS_SECTION_PROTECTION;
    }
    if request.offset % PAGE_SIZE != 0 {
        return STATUS_MAPPED_ALIGNMENT;
    }
    let avail = section.size.saturating_sub(request.offset);
    if avail == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let view_bytes = if request.requested_view_size == 0 {
        avail
    } else {
        request.requested_view_size.min(avail)
    };
    let Some(mapped_len) = align_up_page(view_bytes) else {
        return STATUS_NO_MEMORY;
    };
    let (Ok(pages), Ok(len), Ok(file_offset)) = (
        usize::try_from(mapped_len / PAGE_SIZE),
        usize::try_from(mapped_len),
        usize::try_from(request.offset),
    ) else {
        return STATUS_NO_MEMORY;
    };

    if section_writable
        && let Ok(sec_len) = usize::try_from(section.size)
        && memfd.len() < sec_len
    {
        let _ = memfd.truncate(sec_len);
    }

    let mapped = memfd.with_reconcile_lock(|| {
        let (frames, page_count, hold) = memfd
            .acquire_mapping_with_eof_guard(file_offset, len, writable)
            .map_err(|_| STATUS_NO_MEMORY)?;
        multitask::with_current_user_process_state_mut(|_, _, st| {
            let base = if request.requested_base != 0 {
                let b = align_down_page(request.requested_base);
                let Some(b_end) = b.checked_add(mapped_len) else {
                    return Err(STATUS_INVALID_PARAMETER);
                };
                if b < paging::USER_SPACE_BASE || b_end > paging::USER_SPACE_END_EXCLUSIVE {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                if st.win32_objects().vmas.overlaps(b, b_end)
                    || !st
                        .address_space()
                        .user_range_is_unmapped(VirtAddr::new(b), pages)
                        .unwrap_or(false)
                {
                    return Err(STATUS_NO_MEMORY);
                }
                b
            } else {
                find_free_win32_va(st.address_space(), &st.win32_objects().vmas, mapped_len, false)
                    .ok_or(STATUS_NO_MEMORY)?
            };
            if !st.admit_mapping_records(1) {
                return Err(STATUS_NO_MEMORY);
            }
            st.address_space_mut()
                .map_external_user_pages_with_eof_guard(
                    VirtAddr::new(base),
                    &frames,
                    page_count,
                    page_flags,
                )
                .map_err(|_| STATUS_NO_MEMORY)?;
            st.record_shared_memfd_mapping(base, mapped_len, request.offset, page_flags, hold);
            st.win32_objects_mut().vmas.insert(Win32MappedView {
                base,
                size: mapped_len,
                allocation_base: base,
                allocation_protect: request.win32_protect as u32,
                state: MEM_COMMIT as u32,
                protect: request.win32_protect as u32,
                mem_type: MEM_MAPPED as u32,
            });
            Ok(base)
        })
        .unwrap_or(Err(STATUS_NO_MEMORY))
    });

    match mapped {
        Ok(base) => {
            let _ = write_user_u64(request.base_ptr, base);
            let _ = write_user_u64(request.view_size_ptr, mapped_len);
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

pub(super) fn map_pe_image_section(
    section: Win32SectionObject,
    requested_base: u64,
    base_ptr: u64,
    view_size_ptr: u64,
) -> u64 {
    let Some(fd) = section.fd else {
        return STATUS_INVALID_PARAMETER;
    };
    let file_len_u64 = vfs_meta::kernel_vfs_fstat(fd)
        .ok()
        .and_then(|s| u64::try_from(s.st_size).ok())
        .filter(|&len| len > 0)
        .unwrap_or(section.size);
    if file_len_u64 == 0 {
        return STATUS_NO_MEMORY;
    }
    let profiling = option_env!("RUSTOS_PE_STARTUP_PROFILE").is_some();
    let start = if profiling { crate::arch::rtc::monotonic_nanos() } else { 0 };
    let initial_hdr_len = (file_len_u64.min(64 * 1024)) as usize;
    let mut hdr_buf = vec![0_u8; initial_hdr_len];
    let allocated = if profiling { crate::arch::rtc::monotonic_nanos() } else { 0 };
    let Ok(hdr_read) = vfs_socket::kernel_vfs_pread_bytes(fd, 0, &mut hdr_buf) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut loaded = if profiling { crate::arch::rtc::monotonic_nanos() } else { 0 };
    let Some(mut pe) = parse_pe64_headers(&hdr_buf[..hdr_read]) else {
        return STATUS_INVALID_PARAMETER;
    };
    let hdr_bytes_needed = (pe.size_of_headers as usize).min(file_len_u64 as usize).min(1024 * 1024);
    if hdr_bytes_needed > hdr_read {
        hdr_buf.resize(hdr_bytes_needed, 0);
        let Ok(extra_read) = vfs_socket::kernel_vfs_pread_bytes(fd, 0, &mut hdr_buf) else {
            return STATUS_INVALID_PARAMETER;
        };
        loaded = if profiling { crate::arch::rtc::monotonic_nanos() } else { 0 };
        if let Some(reparsed) = parse_pe64_headers(&hdr_buf[..extra_read]) {
            pe = reparsed;
        }
    }
    let Some(map_size) = align_up_page(pe.size_of_image as u64) else {
        return STATUS_NO_MEMORY;
    };
    if map_size == 0 || usize::try_from(map_size / PAGE_SIZE).is_err() {
        return STATUS_NO_MEMORY;
    }
    let Some(identity) = multitask::current_user_process_identity() else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };

    let preferred = align_down_page(if requested_base != 0 {
        requested_base
    } else {
        pe.image_base
    });
    let target_base = match reserve_win32_view_range(
        preferred,
        true,
        map_size,
        PAGE_EXECUTE_WRITECOPY as u32,
        PAGE_EXECUTE_READ as u32,
        MEM_IMAGE as u32,
    ) {
        Ok(base) => base,
        Err(status) => return status,
    };

    let hdr_len = (pe.size_of_headers as u64)
        .min(file_len_u64)
        .min(map_size);
    let hdr_end = align_up_page(hdr_len.max(1)).unwrap_or(PAGE_SIZE).min(map_size);
    let first_section_raw = pe
        .sections
        .iter()
        .filter(|s| s.virtual_address != 0 && s.size_of_raw_data != 0)
        .map(|s| s.pointer_to_raw_data as u64)
        .min()
        .unwrap_or(u64::MAX);
    let sections_page_aligned = {
        let mut prev_end = hdr_end;
        let mut ok = true;
        for sec in &pe.sections {
            let va = sec.virtual_address as u64;
            let span = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
            if va == 0 || span == 0 || va >= map_size {
                continue;
            }
            if va % PAGE_SIZE != 0 || va < prev_end {
                ok = false;
                break;
            }
            prev_end = align_up_page(va + span.min(map_size - va)).unwrap_or(map_size);
        }
        ok
    };

    let map_res: Result<(), u64> = (|| {
        if sections_page_aligned {
            if hdr_end > 0 {
                let alias_headers = first_section_raw >= hdr_end && hdr_len > 0;
                if alias_headers {
                    map_win32_file_slice_shared_or_stream(
                        pid,
                        expected,
                        fd,
                        target_base,
                        0,
                        hdr_len,
                        hdr_end,
                        PAGE_READONLY,
                        PageTableFlags::NO_EXECUTE,
                        VM_PROT_READ,
                        false,
                    )?;
                } else {
                    stream_fd_into_user_range(
                        fd,
                        target_base,
                        0,
                        hdr_len,
                        hdr_end,
                        PageTableFlags::NO_EXECUTE,
                    )?;
                    ensure_win32_committed_anonymous_vma_or_eager(
                        pid,
                        expected,
                        target_base,
                        target_base + hdr_end,
                        VM_PROT_READ,
                        PageTableFlags::NO_EXECUTE,
                        true,
                    )?;
                }
            }

            let mut cursor_rva = hdr_end;
            for sec in &pe.sections {
                let va = sec.virtual_address as u64;
                let span = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
                if va == 0 || span == 0 || va >= map_size {
                    continue;
                }
                if va > cursor_rva {
                    ensure_win32_committed_anonymous_vma_or_eager(
                        pid,
                        expected,
                        target_base + cursor_rva,
                        target_base + va,
                        VM_PROT_READ,
                        PageTableFlags::NO_EXECUTE,
                        false,
                    )?;
                }
                let sec_mapped = align_up_page(span.min(map_size - va)).unwrap_or(PAGE_SIZE);
                let raw_start = sec.pointer_to_raw_data as u64;
                let copy_len = (sec.size_of_raw_data as u64)
                    .min(file_len_u64.saturating_sub(raw_start))
                    .min(map_size - va);
                let is_exec = (sec.characteristics & 0x2000_0000) != 0;
                let is_write = (sec.characteristics & 0x8000_0000) != 0;
                let sec_win32_prot = match (is_write, is_exec) {
                    (true, true) => PAGE_EXECUTE_READWRITE,
                    (true, false) => PAGE_READWRITE,
                    (false, true) => PAGE_EXECUTE_READ,
                    (false, false) => PAGE_READONLY,
                };
                let mut sec_flags = PageTableFlags::empty();
                let mut sec_vma_prot = VM_PROT_READ;
                if is_write {
                    sec_flags |= PageTableFlags::WRITABLE;
                    sec_vma_prot |= VM_PROT_WRITE;
                }
                if is_exec {
                    sec_vma_prot |= VM_PROT_EXECUTE;
                } else {
                    sec_flags |= PageTableFlags::NO_EXECUTE;
                }
                map_win32_file_slice_shared_or_stream(
                    pid,
                    expected,
                    fd,
                    target_base + va,
                    raw_start,
                    copy_len,
                    sec_mapped,
                    sec_win32_prot,
                    sec_flags,
                    sec_vma_prot,
                    false,
                )?;
                cursor_rva = va + sec_mapped;
            }
            if cursor_rva < map_size {
                ensure_win32_committed_anonymous_vma_or_eager(
                    pid,
                    expected,
                    target_base + cursor_rva,
                    target_base + map_size,
                    VM_PROT_READ,
                    PageTableFlags::NO_EXECUTE,
                    false,
                )?;
            }
            Ok(())
        } else {
            let pages = usize::try_from(map_size / PAGE_SIZE).map_err(|_| STATUS_NO_MEMORY)?;
            multitask::with_current_user_process_state_mut(|_, _, st| {
                st.address_space_mut()
                    .map_zeroed_user_pages_at(
                        VirtAddr::new(target_base),
                        pages,
                        PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
                    )
                    .map_err(|_| STATUS_NO_MEMORY)
            })
            .unwrap_or(Err(STATUS_NO_MEMORY))?;
            if hdr_len > 0 {
                let copy_hdr = &hdr_buf[..(hdr_len as usize).min(hdr_buf.len())];
                multitask::with_current_user_process_state_mut(|_, _, st| {
                    st.address_space()
                        .copy_into_user(VirtAddr::new(target_base), copy_hdr)
                        .map_err(|_| STATUS_NO_MEMORY)?;
                    let hdr_pages = usize::try_from(hdr_end / PAGE_SIZE).unwrap_or(1);
                    let _ = st.address_space_mut().protect_user_pages_at(
                        VirtAddr::new(target_base),
                        hdr_pages,
                        PageTableFlags::NO_EXECUTE,
                    );
                    Ok(())
                })
                .unwrap_or(Err(STATUS_NO_MEMORY))?;
            }
            let mut chunk_buf = vec![0_u8; STREAM_COPY_CHUNK_BYTES];
            for sec in &pe.sections {
                let va = sec.virtual_address as u64;
                let span = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
                if va == 0 || span == 0 || va >= map_size {
                    continue;
                }
                let raw_start = sec.pointer_to_raw_data as u64;
                let copy_len = (sec.size_of_raw_data as u64)
                    .min(file_len_u64.saturating_sub(raw_start))
                    .min(map_size - va);
                let mut done = 0_u64;
                while done < copy_len {
                    let want = (copy_len - done).min(STREAM_COPY_CHUNK_BYTES as u64) as usize;
                    let n = vfs_socket::kernel_vfs_pread_bytes(
                        fd,
                        raw_start + done,
                        &mut chunk_buf[..want],
                    )
                    .map_err(|_| STATUS_INVALID_PARAMETER)?;
                    if n > 0 {
                        multitask::with_current_user_process_state_mut(|_, _, st| {
                            st.address_space()
                                .copy_into_user(VirtAddr::new(target_base + va + done), &chunk_buf[..n])
                                .map_err(|_| STATUS_NO_MEMORY)
                        })
                        .unwrap_or(Err(STATUS_NO_MEMORY))?;
                    }
                    done += want as u64;
                }
                let aligned_span = align_up_page(span.min(map_size - va)).unwrap_or(PAGE_SIZE);
                let sec_pages = usize::try_from(aligned_span / PAGE_SIZE).unwrap_or(0);
                if sec_pages > 0 {
                    let is_exec = (sec.characteristics & 0x2000_0000) != 0;
                    let is_write = (sec.characteristics & 0x8000_0000) != 0;
                    let mut sec_flags = PageTableFlags::empty();
                    if is_write {
                        sec_flags |= PageTableFlags::WRITABLE;
                    }
                    if !is_exec {
                        sec_flags |= PageTableFlags::NO_EXECUTE;
                    }
                    multitask::with_current_user_process_state_mut(|_, _, st| {
                        let _ = st.address_space_mut().protect_user_pages_at(
                            VirtAddr::new(target_base + align_down_page(va)),
                            sec_pages,
                            sec_flags,
                        );
                    });
                }
            }
            ensure_win32_committed_anonymous_vma_or_eager(
                pid,
                expected,
                target_base,
                target_base + map_size,
                VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
                PageTableFlags::WRITABLE,
                true,
            )
        }
    })();

    if let Err(status) = map_res {
        rollback_win32_view_range(pid, expected, target_base, map_size);
        return status;
    }

    multitask::with_current_user_process_state_mut(|_, _, st| {
        let vmas = &mut st.win32_objects_mut().vmas;
        vmas.update_range(target_base, target_base + map_size, |v| {
            v.protect = PAGE_READONLY as u32;
        });
        for sec in &pe.sections {
            let va = sec.virtual_address as u64;
            let span = (sec.virtual_size.max(sec.size_of_raw_data)) as u64;
            if va == 0 || span == 0 || va >= map_size {
                continue;
            }
            let aligned_va = align_down_page(va);
            let sec_end = align_up_page(va.saturating_add(span.min(map_size - va)))
                .unwrap_or(map_size)
                .min(map_size);
            if sec_end <= aligned_va {
                continue;
            }
            let is_exec = (sec.characteristics & 0x2000_0000) != 0;
            let is_write = (sec.characteristics & 0x8000_0000) != 0;
            let sec_win32_prot = match (is_write, is_exec) {
                (true, true) => PAGE_EXECUTE_READWRITE,
                (true, false) => PAGE_READWRITE,
                (false, true) => PAGE_EXECUTE_READ,
                (false, false) => PAGE_READONLY,
            };
            vmas.update_range(target_base + aligned_va, target_base + sec_end, |v| {
                v.protect = sec_win32_prot as u32;
            });
        }
    });

    if profiling {
        let mapped = crate::arch::rtc::monotonic_nanos();
        crate::debug::write_debugcon_only_line(alloc::format!(
            "pe-startup: image bytes={file_len_u64} alloc_us={} read_us={} map_us={}",
            allocated.saturating_sub(start) / 1000,
            loaded.saturating_sub(allocated) / 1000,
            mapped.saturating_sub(loaded) / 1000,
        ).as_bytes());
    }
    let _ = write_user_u64(base_ptr, target_base);
    let _ = write_user_u64(view_size_ptr, map_size);
    if target_base != pe.image_base {
        STATUS_IMAGE_NOT_AT_BASE
    } else {
        STATUS_SUCCESS
    }
}

pub(super) fn nt_unmap_view_of_section(proc_handle: u64, base_addr: u64) -> u64 {
    if proc_handle != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    let aligned = align_down_page(base_addr);
    let Some(identity) = multitask::current_user_process_identity() else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };
    let preflight = multitask::with_current_user_process_state_mut(|_, _, st| {
        let is_view = st.win32_objects().vmas.containing(aligned).is_some_and(|v| {
            v.base == aligned && v.allocation_base == aligned && v.mem_type != MEM_PRIVATE as u32
        });
        if !is_view {
            return None;
        }
        let size: u64 = st
            .win32_objects()
            .vmas
            .iter()
            .filter(|r| r.allocation_base == aligned)
            .map(|r| r.size)
            .sum();
        Some(size)
    })
    .flatten();
    let Some(size) = preflight else {
        return STATUS_NOT_MAPPED_VIEW;
    };
    let end = aligned.saturating_add(size);
    let pages = usize::try_from(size / PAGE_SIZE).unwrap_or(0);
    let unmap_res = multitask::unmap_pager_vma_for_process_with_ceiling(
        pid,
        Some(expected),
        aligned,
        end,
        win32_vma_ceiling(),
        |state| {
            if pages > 0 {
                let shared = !state.shared_memfd_object_ids_in_range(aligned, end).is_empty();
                if shared {
                    let _ = state.address_space_mut().unmap_present_user_pages_with_external_at(
                        VirtAddr::new(aligned),
                        pages,
                        &[(aligned, end)],
                    );
                    state.release_shared_memfd_mappings_in_range(aligned, end);
                } else {
                    let _ = state
                        .address_space_mut()
                        .unmap_present_user_pages_at(VirtAddr::new(aligned), pages);
                }
            }
            Ok(())
        },
        |state| {
            let _ = state.win32_objects_mut().vmas.remove_allocation(aligned);
            state.win32_objects_mut().view_backing.remove(&aligned);
            let _ = multitask::update_guard_pages_for_process(pid, aligned, end, false);
        },
    );
    if unmap_res.is_ok() {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_MAPPED_VIEW
    }
}

pub(super) fn nt_are_mapped_files_the_same(addr1: u64, addr2: u64) -> u64 {
    let a1 = align_down_page(addr1);
    let a2 = align_down_page(addr2);
    if a1 == a2 {
        return STATUS_SUCCESS;
    }
    let Some(pid) = multitask::current_user_process_id() else {
        return 0xC000_00D4;
    };
    let same_vma_or_memfd = multitask::with_current_user_process_state_mut(|_, _, st| {
        if let (Some(v1), Some(v2)) = (
            st.win32_objects().vmas.containing(a1),
            st.win32_objects().vmas.containing(a2),
        ) && v1.allocation_base == v2.allocation_base
            && v1.mem_type != MEM_PRIVATE as u32
        {
            return true;
        }
        let m1 = st.shared_memfd_object_ids_in_range(a1, a1.saturating_add(PAGE_SIZE));
        let m2 = st.shared_memfd_object_ids_in_range(a2, a2.saturating_add(PAGE_SIZE));
        if m1.iter().any(|id| m2.contains(id)) {
            return true;
        }
        // Two views of one volume-backed file: same file identity recorded at map time.
        let backing = |addr: u64| {
            let base = st.win32_objects().vmas.containing(addr)?.allocation_base;
            st.win32_objects().view_backing.get(&base).copied()
        };
        matches!((backing(a1), backing(a2)), (Some(x), Some(y)) if x == y)
    })
    .unwrap_or(false);
    if same_vma_or_memfd {
        return STATUS_SUCCESS;
    }
    if let Ok(regions) = multitask::pager_vma_regions_for_process(pid) {
        let f1 = regions
            .iter()
            .find(|r| r.start <= a1 && a1 < r.end && r.object.object_type == VM_OBJECT_FILE_PRIVATE);
        let f2 = regions
            .iter()
            .find(|r| r.start <= a2 && a2 < r.end && r.object.object_type == VM_OBJECT_FILE_PRIVATE);
        if let (Some(r1), Some(r2)) = (f1, f2)
            && r1.object.backing_service == r2.object.backing_service
            && r1.object.slot == r2.object.slot
            && r1.object.generation == r2.object.generation
            && r1.object.pager_epoch == r2.object.pager_epoch
            && r1.object.backing_generation == r2.object.backing_generation
        {
            return STATUS_SUCCESS;
        }
    }
    0xC000_00D4 // STATUS_NOT_SAME_DEVICE
}

pub(super) fn map_nls_file_readonly(path: &str) -> Result<(u64, usize), u64> {
    let fd = vfs_socket::syscall_linux_vfs_openat_str(
        linux_abi::AT_FDCWD as u64,
        path,
        linux_abi::O_RDONLY,
        0,
    )
    .map_err(linux_errno_to_ntstatus)?;
    let stat = match vfs_meta::kernel_vfs_fstat(fd) {
        Ok(s) => s,
        Err(e) => {
            let _ = vfs_socket::syscall_linux_vfs_close(fd);
            return Err(linux_errno_to_ntstatus(e));
        }
    };
    let len = usize::try_from(stat.st_size.max(0)).unwrap_or(0);
    if len == 0 {
        let _ = vfs_socket::syscall_linux_vfs_close(fd);
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let Some(identity) = multitask::current_user_process_identity() else {
        let _ = vfs_socket::syscall_linux_vfs_close(fd);
        return Err(STATUS_INVALID_HANDLE);
    };
    let pid = identity.process_id();
    let expected = multitask::ExpectedMm {
        process_generation: identity.process_generation(),
        mm_generation: identity.mm_generation(),
    };
    let profiling = option_env!("RUSTOS_PE_STARTUP_PROFILE").is_some();
    let start = if profiling { crate::arch::rtc::monotonic_nanos() } else { 0 };
    let map_len = align_up_page(len as u64).ok_or(STATUS_NO_MEMORY)?;
    let base = match reserve_win32_view_range(
        0,
        false,
        map_len,
        PAGE_READONLY as u32,
        PAGE_READONLY as u32,
        MEM_MAPPED as u32,
    ) {
        Ok(b) => b,
        Err(e) => {
            let _ = vfs_socket::syscall_linux_vfs_close(fd);
            return Err(e);
        }
    };
    let res = map_win32_file_slice_shared_or_stream(
        pid,
        expected,
        fd,
        base,
        0,
        len as u64,
        map_len,
        PAGE_READONLY,
        PageTableFlags::NO_EXECUTE,
        VM_PROT_READ,
        true,
    );
    let _ = vfs_socket::syscall_linux_vfs_close(fd);
    if let Err(status) = res {
        rollback_win32_view_range(pid, expected, base, map_len);
        return Err(status);
    }
    if profiling {
        let finished = crate::arch::rtc::monotonic_nanos();
        crate::debug::write_debugcon_only_line(alloc::format!(
            "pe-startup: nls bytes={len} map_us={}",
            finished.saturating_sub(start) / 1000,
        ).as_bytes());
    }
    Ok((base, len))
}

pub(super) fn nt_initialize_nls_files(addr_ptr: u64, lcid_ptr: u64, size_ptr: u64) -> u64 {
    if addr_ptr == 0 || lcid_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // No published platform profile means no locale: refuse before mapping.
    let lcid = match platform::lcid() {
        Ok(lcid) => lcid,
        Err(status) => return status,
    };
    let (base, len) = match map_nls_file_readonly(&format!("{SYSTEM_IMAGE_ROOT}/System32/locale.nls")) {
        Ok(v) => v,
        Err(status) => return status,
    };
    if write_user_u64(addr_ptr, base) != STATUS_SUCCESS
        || write_user_u32_checked(lcid_ptr, u32::from(lcid)) != STATUS_SUCCESS
    {
        return STATUS_INVALID_PARAMETER;
    }
    if size_ptr != 0 {
        let _ = write_user_u64(size_ptr, len as u64);
    }
    STATUS_SUCCESS
}

pub(super) fn nt_get_nls_section_ptr(frame: &SyscallFrame) -> u64 {
    let (sec_type, sec_id, _unk, ptr_out) = (
        (frame.r10 as u32) as u64,
        (frame.rdx as u32) as u64,
        frame.r8,
        frame.r9,
    );
    let size_out = read_stack_arg(frame, 4).unwrap_or(0);
    if ptr_out == 0 || size_out == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let path = match sec_type {
        9 => format!("{SYSTEM_IMAGE_ROOT}/System32/sortdefault.nls"),
        10 => format!("{SYSTEM_IMAGE_ROOT}/System32/l_intl.nls"),
        11 => format!("{SYSTEM_IMAGE_ROOT}/System32/c_{:03}.nls", sec_id as u32),
        12 => {
            let name = match sec_id {
                1 => "normnfc.nls",
                2 => "normnfd.nls",
                5 => "normnfkc.nls",
                6 => "normnfkd.nls",
                13 => "normidna.nls",
                _ => return STATUS_INVALID_PARAMETER,
            };
            format!("{SYSTEM_IMAGE_ROOT}/System32/{name}")
        }
        _ => return STATUS_INVALID_PARAMETER,
    };
    let (base, len) = match map_nls_file_readonly(&path) {
        Ok(v) => v,
        Err(status) => return status,
    };
    if write_user_u64(ptr_out, base) != STATUS_SUCCESS
        || write_user_u64(size_out, len as u64) != STATUS_SUCCESS
    {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

