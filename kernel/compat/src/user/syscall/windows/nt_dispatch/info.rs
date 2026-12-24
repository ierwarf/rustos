use super::*;

pub(super) fn nt_query_system_information(
    info_class: u64,
    buf_ptr: u64,
    buf_len: u64,
    ret_len_ptr: u64,
    online_mask: u64,
) -> u64 {
    let info_class = (info_class as u32) as u64;
    let buf_len = (buf_len as u32) as u64;
    let online_count = online_mask.count_ones() as u8;
    match info_class {
        0 /* SystemBasicInformation */ => {
            let info = WindowsSystemBasicInformation::from_online_count(online_count);
            let need = WindowsSystemBasicInformation::BYTES as u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if buf_len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if usermem::write_current_user_bytes(buf_ptr, as_bytes(&info)).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        1 /* SystemProcessorInformation */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 12);
            }
            if buf_len < 12 || buf_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut rec = [0_u8; 12];
            rec[0..2].copy_from_slice(&9_u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
            rec[2..4].copy_from_slice(&6_u16.to_le_bytes()); // ProcessorLevel
            rec[4..6].copy_from_slice(&0x0f01_u16.to_le_bytes()); // ProcessorRevision
            rec[6..8].copy_from_slice(&(online_count.max(1) as u16).to_le_bytes());
            rec[8..12].copy_from_slice(&0x2ffc_u32.to_le_bytes()); // ProcessorFeatureBits
            if usermem::write_current_user_bytes(buf_ptr, &rec).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        3 /* SystemTimeOfDayInformation */ => {
            let need = size_of::<SystemTimeOfDayInformation64>() as u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if buf_len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // Local time is UTC minus this bias (Windows sign); the zone is the
            // published platform profile, so the shell clock and Windows
            // applications cannot disagree.
            let Some(platform) = platform::get() else {
                return STATUS_NOT_FOUND;
            };
            let info = SystemTimeOfDayInformation64 {
                boot_time: FILE_EPOCH_BIAS_100NS,
                current_time: current_filetime_100ns(),
                time_zone_bias: -i64::from(platform.utc_offset_minutes) * 60 * 10_000_000,
                time_zone_id: 1, // TIME_ZONE_ID_STANDARD
                ..SystemTimeOfDayInformation64::default()
            };
            if usermem::write_current_user_struct(buf_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        11 /* SystemModuleInformation */ => {
            // RTL_PROCESS_MODULES header (16 bytes on x64) + entries (296 bytes each).
            let mut mods: Vec<(u64, u32, String)> = Vec::new();
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                if let Some(rt) = st.windows_runtime() {
                    let count = rt.loader_module_count.min(32) as usize;
                    for idx in 0..count {
                        let entry_va = rt.loader_module_array_address
                            + (idx * size_of::<LdrDataTableEntryLite64>()) as u64;
                        let mut entry_bytes = [0_u8; size_of::<LdrDataTableEntryLite64>()];
                        if st
                            .address_space()
                            .copy_from_user(VirtAddr::new(entry_va), &mut entry_bytes)
                            .is_ok()
                        {
                            let entry = read_unaligned::<LdrDataTableEntryLite64>(&entry_bytes);
                            if entry.dll_base == 0 {
                                continue;
                            }
                            let mut nbuf = [0_u8; 64];
                            let name = if entry.base_dll_name_a != 0
                                && st
                                    .address_space()
                                    .copy_from_user(VirtAddr::new(entry.base_dll_name_a), &mut nbuf)
                                    .is_ok()
                            {
                                let l = nbuf.iter().position(|&b| b == 0).unwrap_or(nbuf.len());
                                String::from(core::str::from_utf8(&nbuf[..l]).unwrap_or("module"))
                            } else {
                                String::from("module")
                            };
                            mods.push((entry.dll_base, entry.size_of_image, name));
                        }
                    }
                }
                for v in st.win32_objects().vmas.iter() {
                    if v.mem_type == MEM_IMAGE as u32
                        && v.allocation_base != 0
                        && !mods.iter().any(|(b, _, _)| *b == v.allocation_base)
                    {
                        let end = st
                            .win32_objects()
                            .vmas
                            .allocation_end(v.allocation_base)
                            .unwrap_or(v.base + v.size);
                        let sz = end.saturating_sub(v.allocation_base).min(u32::MAX as u64) as u32;
                        mods.push((v.allocation_base, sz, alloc::format!("img_{:x}.dll", v.allocation_base)));
                    }
                }
            });
            let need = 16_u64 + (mods.len() as u64) * 296;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if buf_len < need || buf_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut out = vec![0_u8; need as usize];
            out[0..4].copy_from_slice(&(mods.len() as u32).to_le_bytes());
            for (idx, (base, size, name)) in mods.iter().enumerate() {
                let off = 16 + idx * 296;
                out[off + 16..off + 24].copy_from_slice(&base.to_le_bytes()); // ImageBase
                out[off + 24..off + 28].copy_from_slice(&size.to_le_bytes()); // ImageSize
                out[off + 28..off + 32].copy_from_slice(&0x0800_4000_u32.to_le_bytes()); // Flags
                out[off + 32..off + 34].copy_from_slice(&(idx as u16).to_le_bytes()); // LoadOrderIndex
                out[off + 34..off + 36].copy_from_slice(&(idx as u16).to_le_bytes()); // InitOrderIndex
                out[off + 36..off + 38].copy_from_slice(&1_u16.to_le_bytes()); // LoadCount
                let full = alloc::format!("C:\\windows\\system32\\{name}");
                let bytes = full.as_bytes();
                let copy_len = bytes.len().min(255);
                let base_off = full.rfind('\\').map(|p| (p + 1) as u16).unwrap_or(0);
                out[off + 38..off + 40].copy_from_slice(&base_off.to_le_bytes());
                out[off + 40..off + 40 + copy_len].copy_from_slice(&bytes[..copy_len]);
            }
            if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        23 /* SystemInterruptInformation */ => {
            const RECORD_BYTES: u64 = 24;
            let cpu_cap = u64::from(online_count.max(1));
            if buf_len < RECORD_BYTES {
                if ret_len_ptr != 0 {
                    let _ = write_user_u32_checked(ret_len_ptr, RECORD_BYTES as u32);
                }
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if buf_ptr == 0 {
                return STATUS_INVALID_PARAMETER;
            }
            let fill = (buf_len as usize).min((RECORD_BYTES * cpu_cap) as usize);
            let mut out = vec![0_u8; fill];
            let mut rng = nucleus_core::util::random::Random::new();
            rng.fill_bytes(&mut out);
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, fill as u32);
            }
            if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        73 /* SystemLogicalProcessorInformation */ => {
            // Single RelationProcessorCore record (32 bytes on x64).
            let need = 32_u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if buf_len < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut rec = [0_u8; 32];
            rec[0..8].copy_from_slice(&online_mask.to_le_bytes());
            // relationship = 0 (RelationProcessorCore), rest = 0
            if usermem::write_current_user_bytes(buf_ptr, &rec).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        76 /* SystemFirmwareTableInformation */ => {
            nt_query_firmware_table_information(buf_ptr, buf_len, ret_len_ptr)
        }
        44 /* SystemCurrentTimeZoneInformation */
        | 102 /* SystemDynamicTimeZoneInformation */ => {
            let need = if info_class == 44 { 172_u64 } else { 432_u64 };
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if buf_len < need || buf_ptr == 0 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // The zone is published policy (platform profile); Ring0 only lays
            // out RTL_(DYNAMIC_)TIME_ZONE_INFORMATION. No daylight rules.
            let Some(platform) = platform::get() else {
                return STATUS_NOT_FOUND;
            };
            let zone = platform.zone();
            let mut out = vec![0_u8; need as usize];
            let write_wstr = |dst: &mut [u8], s: &str| {
                for (idx, unit) in s.encode_utf16().take(dst.len() / 2).enumerate() {
                    dst[idx * 2..idx * 2 + 2].copy_from_slice(&unit.to_le_bytes());
                }
            };
            let bias = -i32::from(platform.utc_offset_minutes);
            out[0..4].copy_from_slice(&bias.to_le_bytes());
            write_wstr(&mut out[4..68], zone);
            write_wstr(&mut out[88..152], zone);
            if info_class == 102 {
                write_wstr(&mut out[172..428], zone);
                out[428] = 1; // DynamicDaylightTimeDisabled = TRUE
            }
            if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        107 /* SystemLogicalProcessorInformationEx */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 0);
            }
            let _ = size_of::<SystemLogicalProcessorInfoExHeader>();
            STATUS_NOT_IMPLEMENTED
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn nt_query_firmware_table_information(buf_ptr: u64, buf_len: u64, ret_len_ptr: u64) -> u64 {
    const HEADER_SIZE: u64 = 16;
    const RSMB_SIGNATURE: u32 = 0x5253_4d42; // 'RSMB'
    if buf_len < HEADER_SIZE || buf_ptr == 0 {
        if ret_len_ptr != 0 {
            let _ = write_user_u32_checked(ret_len_ptr, HEADER_SIZE as u32);
        }
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    let mut hdr = [0_u8; 16];
    if usermem::copy_from_current_user_exact(buf_ptr, &mut hdr).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let provider = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let action = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    if provider != RSMB_SIGNATURE {
        return STATUS_NOT_IMPLEMENTED;
    }
    let rsmb_storage;
    let payload: &[u8] = if action == 0 {
        &[0_u8; 4]
    } else if action == 1 {
        let (_hdr, data) = match super::super::dispatch::call_win32_compat_bulk(
            rustos_user_abi::syscall::WIN32_COMPAT_OP_QUERY_FIRMWARE_RSMB,
            0,
            0,
            0,
            &[],
        ) {
            Ok(r) if r.0.ntstatus == STATUS_SUCCESS => r,
            Ok((hdr, _)) => return hdr.ntstatus,
            Err(status) => return status,
        };
        rsmb_storage = data;
        &rsmb_storage
    } else {
        return STATUS_INVALID_PARAMETER;
    };
    let needed = HEADER_SIZE + payload.len() as u64;
    hdr[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    if usermem::write_current_user_bytes(buf_ptr, &hdr).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, needed as u32);
    }
    if buf_len < needed {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let Some(payload_ptr) = buf_ptr.checked_add(HEADER_SIZE) else {
        return STATUS_INVALID_PARAMETER;
    };
    if usermem::write_current_user_bytes(payload_ptr, payload).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_query_system_information_ex(frame: &SyscallFrame, online_mask: u64) -> u64 {
    let info_class = (frame.r10 as u32) as u64;
    let query_ptr = frame.rdx;
    let query_len = (frame.r8 as u32) as u64;
    let buf_ptr = frame.r9;
    let buf_len = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    let ret_len_ptr = read_stack_arg(frame, 5).unwrap_or(0);

    match info_class {
        181 /* SystemSupportedProcessorArchitectures */
        | 230 /* SystemSupportedProcessorArchitectures2 */ => {
            if query_ptr == 0 || query_len < 8 {
                return STATUS_INVALID_PARAMETER;
            }
            let Ok(proc_handle) = read_user_u64(query_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if process_thread::resolve_process_id(proc_handle).is_none() {
                return STATUS_INVALID_HANDLE;
            }
            const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;
            let entry = IMAGE_FILE_MACHINE_AMD64
                | (1 << 16) // KernelMode
                | (1 << 17) // UserMode
                | (1 << 18) // Native
                | (1 << 19); // Process
            let mut out = [0_u8; 8];
            out[0..4].copy_from_slice(&entry.to_le_bytes());
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 8);
            }
            if buf_len < 8 || buf_ptr == 0 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            if usermem::write_current_user_bytes(buf_ptr, &out).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        _ => nt_query_system_information(info_class, buf_ptr, buf_len, ret_len_ptr, online_mask),
    }
}

/// Writes a fixed-size information-class result: the required length goes to
/// `ret_len_ptr`, and a buffer that is too small is `STATUS_INFO_LENGTH_MISMATCH`.
pub(super) fn write_info_class_result(info_ptr: u64, length: u64, ret_len_ptr: u64, bytes: &[u8]) -> u64 {
    if ret_len_ptr != 0 {
        let _ = write_user_u32_checked(ret_len_ptr, bytes.len() as u32);
    }
    if length < bytes.len() as u64 {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if usermem::write_current_user_bytes(info_ptr, bytes).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// Reads the NUL-terminated UTF-16 string at `ptr` (at most `max_units` units),
/// never touching the page after the one holding the terminator.
pub(super) fn read_user_wide_cstr(ptr: u64, max_units: usize) -> Option<Vec<u16>> {
    let mut units = Vec::new();
    let mut cursor = ptr;
    while units.len() < max_units {
        let to_page_end = (PAGE_SIZE - (cursor & (PAGE_SIZE - 1))) as usize;
        let chunk = to_page_end.min((max_units - units.len()) * 2) & !1;
        if chunk == 0 {
            return None; // a unit straddles a page boundary; no path starts at an odd edge
        }
        let mut raw = alloc::vec![0_u8; chunk];
        usermem::copy_from_current_user_exact(cursor, &mut raw).ok()?;
        for pair in raw.chunks_exact(2) {
            let unit = u16::from_le_bytes([pair[0], pair[1]]);
            if unit == 0 {
                return Some(units);
            }
            units.push(unit);
        }
        cursor += chunk as u64;
    }
    None
}

/// `UNICODE_STRING` followed by its characters, laid out for `base` in the
/// caller's buffer: the answer of `ProcessImageFileName[Win32]`.
pub(super) fn unicode_string_result(base: u64, text: &[u16]) -> Vec<u8> {
    let bytes = text.len() * 2;
    let mut out = Vec::with_capacity(16 + bytes + 2);
    out.extend_from_slice(&(bytes as u16).to_le_bytes());
    out.extend_from_slice(&((bytes + 2) as u16).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(base + 16).to_le_bytes());
    text.iter().for_each(|unit| out.extend_from_slice(&unit.to_le_bytes()));
    out.extend_from_slice(&[0, 0]);
    out
}

/// `VM_COUNTERS` / `VM_COUNTERS_EX` of the calling process. Virtual size is the
/// sum of its tracked views; the working set and pagefile usage are the committed
/// part. Peaks are not tracked, so they equal the current values.
pub(super) fn process_vm_counters(length: u64) -> Option<Vec<u8>> {
    let (virtual_size, committed) = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects().vmas.iter().fold((0_u64, 0_u64), |(total, committed), view| {
            (
                total.saturating_add(view.size),
                committed.saturating_add(if view.state == MEM_COMMIT as u32 { view.size } else { 0 }),
            )
        })
    })?;
    let size = match length {
        0x58 => 0x58,
        _ if length >= 0x60 => 0x60,
        _ => return None,
    };
    let mut out = alloc::vec![0_u8; size];
    let fields = [
        virtual_size, // PeakVirtualSize
        virtual_size, // VirtualSize
        0,            // PageFaultCount
        committed,    // PeakWorkingSetSize
        committed,    // WorkingSetSize
        0,            // QuotaPeakPagedPoolUsage
        0,            // QuotaPagedPoolUsage
        0,            // QuotaPeakNonPagedPoolUsage
        0,            // QuotaNonPagedPoolUsage
        committed,    // PagefileUsage
        committed,    // PeakPagefileUsage
        committed,    // PrivateUsage (EX only)
    ];
    for (index, field) in fields.iter().enumerate().take(size / 8) {
        out[index * 8..index * 8 + 8].copy_from_slice(&field.to_le_bytes());
    }
    Some(out)
}

pub(super) fn nt_query_information_process(frame: &SyscallFrame) -> u64 {
    let (proc_handle, info_class, info_ptr, length) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(target_pid) = process_thread::resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let cur_pid = multitask::current_user_process_id().unwrap_or(1);
    if target_pid != cur_pid {
        if info_class == 0 /* ProcessBasicInformation */ {
            let need = size_of::<ProcessBasicInformation64>() as u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if length < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // As for threads: the status is recorded and process waiters are
            // released before the process retires, so a recorded status wins.
            let exit_status = job::lookup_process_exit_status(target_pid).unwrap_or(
                if multitask::user_target_abi_if_alive(target_pid, 0).is_some() { 259 } else { 0 },
            );
            let pbi = ProcessBasicInformation64 {
                exit_status: u64::from(exit_status),
                affinity_mask: kernel_hal::api::cpu::admitted_online_mask(),
                base_priority: 8,
                unique_process_id: target_pid,
                inherited_from_unique_process_id: 1,
                ..ProcessBasicInformation64::default()
            };
            if usermem::write_current_user_struct(info_ptr, &pbi).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            return STATUS_SUCCESS;
        }
        return STATUS_INVALID_INFO_CLASS;
    }
    let pid = cur_pid;
    let rt = multitask::with_current_user_process_state_mut(|_, _, st| st.windows_runtime())
        .flatten();
    let Some(rt) = rt else {
        return STATUS_INVALID_HANDLE;
    };

    match info_class {
        0 /* ProcessBasicInformation */ => {
            let need = size_of::<ProcessBasicInformation64>() as u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if length < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let pbi = ProcessBasicInformation64 {
                exit_status: 259, // STILL_ACTIVE
                peb_base_address: rt.peb_address,
                affinity_mask: kernel_hal::api::cpu::admitted_online_mask(),
                base_priority: 8,
                unique_process_id: pid,
                inherited_from_unique_process_id: 1,
            };
            if usermem::write_current_user_struct(info_ptr, &pbi).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        23 /* ProcessDeviceMap: PROCESS_DEVICEMAP_INFORMATION.Query */ => {
            let map = drive_map::mounted_drive_map();
            let bytes = drive_map::encode_device_map(map);
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, bytes.len() as u32);
            }
            if (length as usize) < bytes.len() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        7 /* ProcessDebugPort */ | 26 /* ProcessWow64Information */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 8);
            }
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_user_u64(info_ptr, 0)
        }
        30 /* ProcessDebugObjectHandle */ => 0xC000_0353, // STATUS_PORT_NOT_SET
        31 /* ProcessDebugFlags */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_user_u32_checked(info_ptr, 1)
        }
        36 /* ProcessCookie */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let cookie = ((pid ^ 0x5255_5354) as u32).max(1);
            write_user_u32_checked(info_ptr, cookie)
        }
        37 /* ProcessImageInformation */ => {
            let need = size_of::<SectionImageInformation64>() as u64;
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, need as u32);
            }
            if length < need {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = SectionImageInformation64 {
                transfer_address: rt.main_module_entry_address,
                maximum_stack_size: 1024 * 1024,
                committed_stack_size: 64 * 1024,
                subsystem_type: 3, // IMAGE_SUBSYSTEM_WINDOWS_CUI
                major_subsystem_version: 10,
                major_os_version: 10,
                machine: 0x8664,
                image_contains_code: 1,
                image_file_size: rt.image_size.min(u32::MAX as u64) as u32,
                ..SectionImageInformation64::default()
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        18 /* ProcessPriorityClass: PROCESS_PRIORITY_CLASS { BOOLEAN Foreground; UCHAR PriorityClass } */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 2);
            }
            if length < 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // PROCESS_PRIORITY_CLASS_NORMAL; the scheduler has no per-process class to report.
            if usermem::write_current_user_bytes(info_ptr, &[0, 2]).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        20 /* ProcessHandleCount */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let handles = multitask::with_current_user_process_state_mut(|_, _, st| {
                let objs = st.win32_objects();
                objs.sync.len() + objs.threads.len() + objs.processes.len() + objs.jobs.len()
            })
            .unwrap_or(0);
            write_user_u32_checked(info_ptr, handles.min(u32::MAX as usize) as u32)
        }
        24 /* ProcessSessionInformation: ULONG SessionId */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 4);
            }
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            // The interactive session, as `KUSER_SHARED_DATA.ActiveConsoleId`.
            write_user_u32_checked(info_ptr, 1)
        }
        3 /* ProcessVmCounters */ => match process_vm_counters(length) {
            Some(bytes) => write_info_class_result(info_ptr, length, ret_len_ptr, &bytes),
            None => {
                if ret_len_ptr != 0 {
                    let _ = write_user_u32_checked(ret_len_ptr, 0x60);
                }
                STATUS_INFO_LENGTH_MISMATCH
            }
        },
        12 /* ProcessDefaultHardErrorMode */ => {
            let mode = multitask::with_current_user_process_state_mut(|_, _, st| {
                st.win32_objects().default_hard_error_mode
            })
            .unwrap_or(0);
            write_info_class_result(info_ptr, length, ret_len_ptr, &mode.to_le_bytes())
        }
        21 /* ProcessAffinityMask */ => {
            let online = kernel_hal::api::cpu::admitted_online_mask();
            let mask = multitask::windows_process_affinity(online)
                .map_or(online, |snapshot| snapshot.process_mask);
            write_info_class_result(info_ptr, length, ret_len_ptr, &mask.to_le_bytes())
        }
        22 /* ProcessPriorityBoost: boosting is disabled */
        | 29 /* ProcessBreakOnTermination */ => {
            write_info_class_result(info_ptr, length, ret_len_ptr, &0_u32.to_le_bytes())
        }
        33 /* ProcessIoPriority: IoPriorityNormal */ => {
            write_info_class_result(info_ptr, length, ret_len_ptr, &2_u32.to_le_bytes())
        }
        27 /* ProcessImageFileName */ | 43 /* ProcessImageFileNameWin32 */ => {
            let path = read_user_wide_cstr(rt.module_path_w_ptr, 520);
            let Some(mut text) = path.filter(|text| !text.is_empty()) else {
                return STATUS_INVALID_HANDLE;
            };
            if text.first().copied() == Some(b'/' as u16) {
                let mut win_z: Vec<u16> = "Z:".encode_utf16().collect();
                for ch in text {
                    win_z.push(if ch == b'/' as u16 { b'\\' as u16 } else { ch });
                }
                text = win_z;
            }
            if info_class == 27 {
                // The NT object path of the Win32 path, as `\??\C:\...`.
                let mut nt: Vec<u16> = "\\??\\".encode_utf16().collect();
                nt.append(&mut text);
                text = nt;
            }
            let bytes = unicode_string_result(info_ptr, &text);
            write_info_class_result(info_ptr, length, ret_len_ptr, &bytes)
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn nt_set_information_process(
    proc_handle: u64,
    info_class: u64,
    info_ptr: u64,
    length: u64,
) -> u64 {
    let info_class = (info_class as u32) as u64;
    let length = (length as u32) as u64;
    let Some(target_pid) = process_thread::resolve_process_id(proc_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if target_pid != multitask::current_user_process_id().unwrap_or(1) {
        return STATUS_INVALID_HANDLE;
    }
    if info_class == 21 /* ProcessAffinityMask */ && length >= 8 {
        let Ok(mask) = read_user_u64(info_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        let online = kernel_hal::api::cpu::admitted_online_mask();
        return match multitask::set_windows_process_affinity(mask, online) {
            Ok(_) => STATUS_SUCCESS,
            Err(e) => affinity_error_to_ntstatus(e),
        };
    }
    if info_class == 41 /* ProcessThreadStackAllocation */ {
        let info_off = if length == 24 {
            0_u64
        } else if length == 40 {
            16_u64
        } else {
            return STATUS_INFO_LENGTH_MISMATCH;
        };
        let Some(reserve_ptr) = info_ptr.checked_add(info_off) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Ok(reserve_size) = read_user_u64(reserve_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        if reserve_size == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let Some(aligned) = align_up_page(reserve_size) else {
            return STATUS_INVALID_PARAMETER;
        };
        let Ok(stack_base) = alloc_win32_private_range(aligned, PAGE_READWRITE, false, false) else {
            return STATUS_NO_MEMORY;
        };
        let Some(stack_base_ptr) = reserve_ptr.checked_add(16) else {
            return STATUS_INVALID_PARAMETER;
        };
        if write_user_u64(stack_base_ptr, stack_base) != STATUS_SUCCESS {
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }
    if info_class == 12 /* ProcessDefaultHardErrorMode */ {
        if length < 4 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let Ok(mode) = usermem::read_current_user_struct::<u32>(info_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects_mut().default_hard_error_mode = mode;
        });
        return STATUS_SUCCESS;
    }
    // Scheduling classes are advisory: the scheduler has no
    // Windows priority classes to map them to, so they are validated and
    // accepted without changing state.  Everything else is refused rather
    // than reported as applied.
    let min_len = match info_class {
        5 /* ProcessBasePriority */ | 22 /* PriorityBoost */
        | 29 /* BreakOnTermination */ | 33 /* IoPriority */ | 34 /* ExecuteFlags */ => 4,
        18 /* PriorityClass */ => 2,
        77 /* PowerThrottlingState */ => 12,
        _ => return STATUS_INVALID_INFO_CLASS,
    };
    if length < min_len {
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    if info_ptr == 0 || usermem::read_current_user_struct::<u8>(info_ptr).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(super) fn nt_query_information_thread(frame: &SyscallFrame) -> u64 {
    let (thread_handle, info_class, info_ptr, length) = (
        frame.r10,
        (frame.rdx as u32) as u64,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let ret_len_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let Some(tid) = process_thread::resolve_thread_id(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let pid = multitask::current_user_process_id().unwrap_or(1);
    let cur_tid = multitask::current_user_thread_id().unwrap_or(1);
    let teb_override = if tid != cur_tid {
        multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects()
                .threads
                .iter()
                .find(|t| t.tid == tid)
                .map(|t| t.teb_address)
        })
        .flatten()
    } else {
        None
    };
    match info_class {
        0 /* ThreadBasicInformation (48 bytes on x64) */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 48);
            }
            if length < 48 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let teb = teb_override.unwrap_or_else(|| {
                multitask::with_current_user_process_state_mut(|_, _, st| {
                    st.windows_runtime().map(|r| r.teb_address).unwrap_or(0)
                })
                .unwrap_or(0)
            });
            // A recorded exit code wins over liveness: the code is recorded and
            // the thread's waiters released before the task retires, and a
            // released waiter must read the final code, not STILL_ACTIVE.
            let recorded = (tid != cur_tid)
                .then(|| {
                    multitask::with_current_user_process_state_mut(|_, _, st| {
                        st.win32_objects().thread_exit_codes.get(&tid).copied()
                    })
                    .flatten()
                })
                .flatten();
            let alive = tid == cur_tid || multitask::is_user_task_alive(tid);
            let exit_status: u32 = recorded.unwrap_or(if alive { 259 } else { 0 });
            let mut buf = [0_u8; 48];
            buf[0..4].copy_from_slice(&exit_status.to_le_bytes()); // STILL_ACTIVE if alive
            buf[8..16].copy_from_slice(&teb.to_le_bytes());
            buf[16..24].copy_from_slice(&pid.to_le_bytes());
            buf[24..32].copy_from_slice(&tid.to_le_bytes());
            buf[32..40].copy_from_slice(&kernel_hal::api::cpu::admitted_online_mask().to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        9 /* ThreadQuerySetWin32StartAddress */ => {
            if ret_len_ptr != 0 {
                let _ = write_user_u32_checked(ret_len_ptr, 8);
            }
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let entry = multitask::with_current_user_process_state_mut(|_, _, st| {
                st.windows_runtime()
                    .map(|r| r.main_module_entry_address)
                    .unwrap_or(0)
            })
            .unwrap_or(0);
            write_user_u64(info_ptr, entry)
        }
        12 /* ThreadAmILastThread */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let last = (multitask::current_user_process_thread_count().unwrap_or(1) <= 1) as u32;
            write_user_u32_checked(info_ptr, last)
        }
        // The scheduler has no Windows priority levels: every thread reports
        // the normal level, no pending I/O and no priority boost.
        2 /* Priority */ | 3 /* BasePriority */ | 13 /* IdealProcessor */ | 14 /* PriorityBoost */
        | 16 /* IsIoPending */ => {
            write_info_class_result(info_ptr, length, ret_len_ptr, &0_u32.to_le_bytes())
        }
        17 /* HideFromDebugger */ => write_info_class_result(info_ptr, length, ret_len_ptr, &[0]),
        20 /* IsTerminated */ => {
            let terminated = !(tid == cur_tid || multitask::is_user_task_alive(tid));
            write_info_class_result(info_ptr, length, ret_len_ptr, &u32::from(terminated).to_le_bytes())
        }
        22 /* IoPriority: IoPriorityNormal */ => {
            write_info_class_result(info_ptr, length, ret_len_ptr, &2_u32.to_le_bytes())
        }
        24 /* PagePriority: MEMORY_PRIORITY_NORMAL */ => {
            write_info_class_result(info_ptr, length, ret_len_ptr, &5_u32.to_le_bytes())
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

pub(super) fn nt_set_information_thread(
    thread_handle: u64,
    info_class: u64,
    info_ptr: u64,
    length: u64,
) -> u64 {
    let Some(target_tid) = process_thread::resolve_thread_id(thread_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let cur_tid = multitask::current_user_thread_id().unwrap_or(1);
    if target_tid == cur_tid && info_class == 4 /* ThreadAffinityMask */ && length >= 8 {
        let Ok(mask) = read_user_u64(info_ptr) else {
            return STATUS_INVALID_PARAMETER;
        };
        let online = kernel_hal::api::cpu::admitted_online_mask();
        return match multitask::set_windows_current_thread_affinity(mask, online) {
            Ok(_) => STATUS_SUCCESS,
            Err(e) => affinity_error_to_ntstatus(e),
        };
    }
    match info_class {
        4 /* ThreadAffinityMask of another thread */ => STATUS_NOT_SUPPORTED,
        10 /* ThreadZeroTlsCell */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(index) = usermem::read_current_user_struct::<u32>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            zero_tls_cell(index)
        }
        // Advisory classes (priority, ideal processor, debugger hiding, name):
        // validated and accepted without scheduler state to update.
        2 /* Priority */ | 3 /* BasePriority */ | 13 /* IdealProcessor */ | 14 /* PriorityBoost */
        | 22 /* IoPriority */ | 24 /* PagePriority */ | 38 /* NameInformation */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            if info_ptr == 0 || usermem::read_current_user_struct::<u8>(info_ptr).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            STATUS_SUCCESS
        }
        17 /* HideFromDebugger */ => STATUS_SUCCESS,
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `ThreadZeroTlsCell`: clears TLS slot `index` in every thread of the process,
/// so a later `TlsAlloc` that reuses the index never observes a stale value.
pub(super) fn zero_tls_cell(index: u32) -> u64 {
    // TEB.TlsSlots[64] and TEB.TlsExpansionSlots (x64).
    const TEB_TLS_SLOTS: u64 = 0x1480;
    const TEB_TLS_EXPANSION_SLOTS: u64 = 0x1780;
    let mut tebs: Vec<u64> = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects().threads.iter().map(|t| t.teb_address).collect()
    })
    .unwrap_or_default();
    if let Some(own) = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.windows_runtime().map(|r| r.teb_address)
    })
    .flatten()
    {
        if !tebs.contains(&own) {
            tebs.push(own);
        }
    }
    for teb in tebs.into_iter().filter(|teb| *teb != 0) {
        let slot = if index < 64 {
            let Some(addr) = teb
                .checked_add(TEB_TLS_SLOTS)
                .and_then(|base| base.checked_add(u64::from(index) * 8))
            else {
                return STATUS_INVALID_PARAMETER;
            };
            addr
        } else {
            let Some(exp_ptr) = teb.checked_add(TEB_TLS_EXPANSION_SLOTS) else {
                continue;
            };
            let Ok(expansion) = read_user_u64(exp_ptr) else {
                continue;
            };
            if expansion == 0 {
                continue;
            }
            let Some(addr) = expansion.checked_add(u64::from(index - 64) * 8) else {
                return STATUS_INVALID_PARAMETER;
            };
            addr
        };
        if usermem::write_current_user_bytes(slot, &0_u64.to_le_bytes()).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

pub(super) fn nt_terminate_process(proc_handle: u64, exit_status: u64) -> u64 {
    if proc_handle == 0 {
        // Wine RtlExitUserProcess calls NtTerminateProcess(0, status) first before
        // running LdrShutdownProcess(), then calls NtTerminateProcess(-1, status).
        return STATUS_SUCCESS;
    }
    if let Some(pid) = process_thread::resolve_process_id(proc_handle) {
        let cur_pid = multitask::current_user_process_id().unwrap_or(0);
        if pid == cur_pid {
            let tid = multitask::current_user_thread_id().unwrap_or(0);
            job::record_process_exit_status(pid, exit_status as u32);
            sync::notify_task_exited(pid, tid, true);
            let code = ((exit_status as u32) & 0xff) << 8;
            super::super::super::linux::record_linux_process_termination(pid, code as i32);
            multitask::exit_current_user_process()
        }
        job::terminate_foreign_process(pid, exit_status);
        return STATUS_SUCCESS;
    }
    STATUS_INVALID_HANDLE
}

pub(super) fn nt_terminate_thread(thread_handle: u64, exit_status: u64) -> u64 {
    let record_exit_code = |tid: u64| {
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects_mut().thread_exit_codes.insert(tid, exit_status as u32);
        });
    };
    let linux_wait_status = (((exit_status as u32) & 0xff) << 8) as i32;
    if thread_handle == 0 {
        if let (Some(pid), Some(tid)) = (
            multitask::current_user_process_id(),
            multitask::current_user_thread_id(),
        ) {
            record_exit_code(tid);
            sync::notify_task_exited(pid, tid, false);
        }
        multitask::exit_current_user_task_with_status(linux_wait_status);
    }
    if let Some(tid) = process_thread::resolve_thread_id(thread_handle) {
        let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
        if tid == cur_tid {
            record_exit_code(tid);
            if let Some(pid) = multitask::current_user_process_id() {
                sync::notify_task_exited(pid, tid, false);
            }
            multitask::exit_current_user_task_with_status(linux_wait_status);
        }
    }
    STATUS_INVALID_HANDLE
}

/// The coarsest and finest timer resolution (100 ns units) a process can ask
/// for, and the default: Windows' 15.625 ms tick down to 0.5 ms.
pub(super) const TIMER_RESOLUTION_COARSEST: u32 = 156_250;
pub(super) const TIMER_RESOLUTION_FINEST: u32 = 5_000;

/// `NtQueryTimerResolution(Min, Max, Current)` and
/// `NtSetTimerResolution(Desired, Set, Actual)`. Sleeps and timers here are
/// armed against the monotonic clock rather than a periodic tick, so a request
/// only needs to be remembered and reported back.
pub(super) fn nt_timer_resolution(frame: &SyscallFrame, set: bool) -> u64 {
    let current = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects().timer_resolution_request
    })
    .unwrap_or(0);
    if set {
        let (desired, set_request, actual_ptr) = (frame.r10 as u32, (frame.rdx as u8) != 0, frame.r8);
        if actual_ptr == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let request = if set_request {
            desired.clamp(TIMER_RESOLUTION_FINEST, TIMER_RESOLUTION_COARSEST)
        } else {
            0
        };
        multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects_mut().timer_resolution_request = request;
        });
        let actual = if request == 0 { TIMER_RESOLUTION_COARSEST } else { request };
        return write_user_u32_checked(actual_ptr, actual);
    }
    let (min_ptr, max_ptr, current_ptr) = (frame.r10, frame.rdx, frame.r8);
    if min_ptr == 0 || max_ptr == 0 || current_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let actual = if current == 0 { TIMER_RESOLUTION_COARSEST } else { current };
    for (ptr, value) in [
        (min_ptr, TIMER_RESOLUTION_COARSEST),
        (max_ptr, TIMER_RESOLUTION_FINEST),
        (current_ptr, actual),
    ] {
        let status = write_user_u32_checked(ptr, value);
        if status != STATUS_SUCCESS {
            return status;
        }
    }
    STATUS_SUCCESS
}

/// `NtCancelIoFile` / `NtCancelIoFileEx`. Every I/O the executive runs completes
/// before its syscall returns or blocks the calling thread, so there is never a
/// pending request to cancel: the classic form succeeds (Windows reports success
/// when nothing was pending) and the `Ex` form reports `STATUS_NOT_FOUND`.
/// A blocking read or recv of another thread is not interrupted.
pub(super) fn nt_cancel_io_file(frame: &SyscallFrame, ex: bool) -> u64 {
    let handle = frame.r10;
    let io_status_ptr = if ex { frame.r8 } else { frame.rdx };
    let valid = map_win32_file_handle(handle).is_some()
        || net_socket::is_afd_handle(handle)
        || net_socket::is_nsi_handle(handle);
    if !valid {
        return STATUS_INVALID_HANDLE;
    }
    let io_filter = if ex { frame.rdx } else { 0 };
    let cancelled = dir_notify::cancel_for_handle(current_win32_pid(), handle, io_filter);
    let status = if cancelled > 0 || !ex {
        STATUS_SUCCESS
    } else {
        STATUS_NOT_FOUND
    };
    write_io_status(io_status_ptr, status, 0);
    status
}

pub(super) fn nt_delay_execution(alertable: u64, interval_ptr: u64) -> u64 {
    if (alertable as u8) != 0 {
        return sync::nt_delay_alertable(interval_ptr);
    }
    let Ok(interval) = usermem::read_current_user_struct::<i64>(interval_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let rel_100ns = if interval < 0 {
        interval.saturating_neg() as u64
    } else {
        let now = current_filetime_100ns();
        interval.saturating_sub(now).max(0) as u64
    };
    if rel_100ns == 0 {
        multitask::request_yield_reschedule();
        return STATUS_SUCCESS;
    }
    let nanos = rel_100ns.saturating_mul(100);
    let ts = LinuxTimespecWire {
        tv_sec: (nanos / 1_000_000_000) as i64,
        tv_nsec: (nanos % 1_000_000_000) as i64,
    };
    process_time::sleep_relative_timespec_substrate(ts);
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn current_filetime_100ns() -> i64 {
    let ts = process_time::realtime_timespec();
    FILE_EPOCH_BIAS_100NS
        .saturating_add(ts.tv_sec.saturating_mul(10_000_000))
        .saturating_add(ts.tv_nsec / 100)
}

pub(super) fn nt_query_performance_counter(counter_ptr: u64, freq_ptr: u64) -> u64 {
    if counter_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // The TSC clocksource computes the counter exactly as the user-mode
    // shared-data fast path does, so mixing both never steps backwards.
    let ticks_10mhz = kernel_hal::api::arch::clock::qpc_ticks().unwrap_or_else(|| {
        let ts = process_time::monotonic_timespec();
        ts.tv_sec
            .saturating_mul(10_000_000)
            .saturating_add(ts.tv_nsec / 100) as u64
    });
    if write_user_i64(counter_ptr, ticks_10mhz as i64) != STATUS_SUCCESS {
        return STATUS_INVALID_PARAMETER;
    }
    if freq_ptr != 0 && write_user_i64(freq_ptr, 10_000_000) != STATUS_SUCCESS {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

pub(in crate::user::syscall::windows) fn nt_continue(frame: &mut SyscallFrame, context_ptr: u64) -> u64 {
    if context_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // Windows x64 CONTEXT struct is 1232 bytes; integer + RIP fields span 0x030..0x100.
    let mut ctx = [0_u8; 0x100];
    if usermem::copy_from_current_user_exact(context_ptr, &mut ctx).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    let rflags_raw = u32::from_le_bytes(ctx[0x44..0x48].try_into().unwrap()) as u64;
    let candidate = SyscallFrame {
        user_rsp: u64::from_le_bytes(ctx[0x98..0xa0].try_into().unwrap()),
        rax: u64::from_le_bytes(ctx[0x78..0x80].try_into().unwrap()),
        rbx: u64::from_le_bytes(ctx[0x90..0x98].try_into().unwrap()),
        user_rip: u64::from_le_bytes(ctx[0xf8..0x100].try_into().unwrap()),
        rdx: u64::from_le_bytes(ctx[0x88..0x90].try_into().unwrap()),
        rsi: u64::from_le_bytes(ctx[0xa8..0xb0].try_into().unwrap()),
        rdi: u64::from_le_bytes(ctx[0xb0..0xb8].try_into().unwrap()),
        rbp: u64::from_le_bytes(ctx[0xa0..0xa8].try_into().unwrap()),
        r8: u64::from_le_bytes(ctx[0xb8..0xc0].try_into().unwrap()),
        r9: u64::from_le_bytes(ctx[0xc0..0xc8].try_into().unwrap()),
        r10: u64::from_le_bytes(ctx[0xc8..0xd0].try_into().unwrap()),
        user_rflags: (rflags_raw & !USER_RFLAGS_FORBIDDEN_MASK)
            | USER_RFLAGS_RESERVED_BIT_1
            | (1 << 9),
        r12: u64::from_le_bytes(ctx[0xd8..0xe0].try_into().unwrap()),
        r13: u64::from_le_bytes(ctx[0xe0..0xe8].try_into().unwrap()),
        r14: u64::from_le_bytes(ctx[0xe8..0xf0].try_into().unwrap()),
        r15: u64::from_le_bytes(ctx[0xf0..0xf8].try_into().unwrap()),
    };
    if syscall_return_contract(&candidate).is_none() {
        return STATUS_INVALID_PARAMETER;
    }
    *frame = candidate;
    frame.rax
}

pub(in crate::user::syscall::windows) fn linux_errno_to_ntstatus(errno: i64) -> u64 {
    match errno {
        LINUX_ENOENT | LINUX_ENOTDIR => STATUS_OBJECT_NAME_NOT_FOUND,
        LINUX_EACCES | LINUX_EPERM => STATUS_ACCESS_DENIED,
        LINUX_ENOMEM => STATUS_NO_MEMORY,
        LINUX_EBADF => STATUS_INVALID_HANDLE,
        // Linux x86-64 errno values; these have no shared constants here.
        16 /* EBUSY */ => 0xc000_0043,          // STATUS_SHARING_VIOLATION
        17 /* EEXIST */ => 0xc000_0035,         // STATUS_OBJECT_NAME_COLLISION
        18 /* EXDEV */ => 0xc000_00d4,          // STATUS_NOT_SAME_DEVICE
        21 /* EISDIR */ => 0xc000_00ba,         // STATUS_FILE_IS_A_DIRECTORY
        22 /* EINVAL */ => STATUS_INVALID_PARAMETER,
        23 | 24 /* ENFILE | EMFILE */ => 0xc000_011f, // STATUS_TOO_MANY_OPENED_FILES
        28 /* ENOSPC */ => 0xc000_007f,         // STATUS_DISK_FULL
        30 /* EROFS */ => 0xc000_00a2,          // STATUS_MEDIA_WRITE_PROTECTED
        32 /* EPIPE */ => 0xc000_014b,          // STATUS_PIPE_BROKEN
        36 /* ENAMETOOLONG */ => 0xc000_0033,   // STATUS_OBJECT_NAME_INVALID
        39 /* ENOTEMPTY */ => 0xc000_0101,      // STATUS_DIRECTORY_NOT_EMPTY
        _ => STATUS_OBJECT_PATH_NOT_FOUND,
    }
}

