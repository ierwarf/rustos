//! Wine 11.22 Windows x64 NT system call substrate for RustOS Ring0 + syscalld.
//!
//! Translates genuine Windows NT x64 `syscall` frames (`0x0000..0x02ff`) using
//! Ring3 admission policy (`syscalld`) and Ring0 mechanisms (`vfsd` VFS, VM,
//! PE section mapping, NLS tables, time/topology, synchronization objects).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;
use core::slice;

use rustos_user_abi::linux as linux_abi;
use rustos_user_abi::platform::layout::{self, SYSTEM_IMAGE_ROOT};
use rustos_user_abi::syscall::{
    LinuxTimespecWire, Win32OffloadPolicy, win32_offload_policy, SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_CLOSE, SYSCALL_OFFLOAD_OP_WIN32_CONTINUE,
    SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT, SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION,
    SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION, SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL,
    SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT, SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS,
    SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER,
    SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION, SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS,
    SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW, SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE,
    SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY, SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE, SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD, SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION, SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY, SYSCALL_OFFLOAD_OP_WIN32_READ_FILE,
    SYSCALL_OFFLOAD_OP_WIN32_SET_FILE, SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS,
    SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD, SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD,
    SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW, SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT,
    SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE, SYSCALL_OFFLOAD_OP_WIN32_YIELD,
    WIN32_SYSCALL_OFFLOAD_ABI_VERSION, Win32SyscallOffloadRequest,
};
use rustos_user_abi::pager::{
    VM_COMMIT_COMMITTED, VM_COMMIT_RESERVED, VM_OBJECT_FILE_PRIVATE, VM_PROT_EXECUTE,
    VM_PROT_READ, VM_PROT_WRITE,
};
use rustos_user_abi::windows::{
    HANDLE_CURRENT_PROCESS, HANDLE_CURRENT_THREAD, HANDLE_STDERR, HANDLE_STDIN, HANDLE_STDOUT,
    MEM_COMMIT, MEM_DECOMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE,
    MEM_RESERVE, MEM_RESET, MEM_TOP_DOWN, MEM_WRITE_WATCH, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_NOCACHE,
    PAGE_READONLY, PAGE_READWRITE, PAGE_SIZE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
    STATUS_ACCESS_DENIED, STATUS_BUFFER_TOO_SMALL, STATUS_END_OF_FILE, STATUS_IMAGE_NOT_AT_BASE,
    STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_PARAMETER, STATUS_INVALID_SYSTEM_SERVICE, STATUS_MAPPED_ALIGNMENT,
    STATUS_NO_MEMORY, STATUS_NOT_COMMITTED, STATUS_NOT_FOUND, STATUS_NOT_IMPLEMENTED,
    STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_SECTION_PROTECTION, STATUS_SUCCESS, STATUS_USER_APC, WIN32_AFD_HANDLE_BASE,
    WIN32_EVENT_HANDLE_BASE, WIN32_FD_HANDLE_BASE, WIN32_HANDLE_ALLOCATED_END,
    WIN32_JOB_HANDLE_BASE, WIN32_KEY_HANDLE_BASE, WIN32_MUTANT_HANDLE_BASE, WIN32_NSI_HANDLE_BASE,
    WIN32_OBJ_DIR_HANDLE_BASE, WIN32_PROCESS_HANDLE_BASE, WIN32_SECTION_HANDLE_BASE,
    WIN32_SYMLINK_HANDLE_BASE, WIN32_THREAD_HANDLE_BASE, WRITE_WATCH_FLAG_RESET,
    WindowsSystemBasicInformation,
};
use x86_64::VirtAddr;
use x86_64::structures::paging::PageTableFlags;

use super::super::linux::error_ops::{
    LINUX_EACCES, LINUX_EBADF, LINUX_ENOENT, LINUX_ENOMEM, LINUX_ENOTDIR, LINUX_EPERM,
};
use super::super::linux::mm_broker_ops::{
    LibraryAdmission, admit_library_region_vma_prot, admit_private_anonymous_vma,
    admit_private_anonymous_vma_with_residency,
    prepare_shared_file_mapping,
};
use super::super::linux::service_ops::{process_time, vfs_meta, vfs_socket};
use super::super::{
    SyscallFrame, USER_RFLAGS_FORBIDDEN_MASK, USER_RFLAGS_RESERVED_BIT_1, syscall_return_contract,
};
use super::api::WineNtApi;
use super::token;
use super::dispatch::{
    affinity_error_to_ntstatus, current_processor_number, policy_status_to_ntstatus,
    stamp_windows_topology,
};
use super::{
    dir_notify, drive_map, fs_object, job, net_socket, platform, process_thread, registry, sync,
};
use crate::memory::paging;
use crate::multitask;
use crate::user::process_state::{Win32MappedView, Win32SectionObject, Win32VmaMap};
use crate::user::sysops::usermem;


mod file_io;
mod info;
mod memory;
mod section;
#[cfg(test)]
mod tests;

use file_io::*;
use info::*;
use memory::*;
use section::*;
pub(in crate::user::syscall) use memory::find_ntdll_export_in_address_space;
pub(in crate::user::syscall::windows) use memory::{
    alloc_win32_private_range, find_ntdll_export_address,
};
pub(in crate::user::syscall::windows) use file_io::{
    current_win32_pid, forget_delete_on_close_process, map_win32_file_handle,
    read_object_attributes_unicode, translate_dos_path,
};
pub(in crate::user::syscall::windows) use info::{
    current_filetime_100ns, linux_errno_to_ntstatus, nt_continue,
};

pub(super) const STATUS_NOT_MAPPED_VIEW: u64 = 0xc000_0019;
pub(super) const STATUS_FREE_VM_NOT_AT_BASE: u64 = 0xc000_009f;
pub(super) const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
pub(super) const WIN32_ALLOCATION_GRANULARITY: u64 = 64 * 1024;
pub(super) const SEC_IMAGE: u64 = 0x0100_0000;
pub(super) const SEC_RESERVE: u64 = 0x0400_0000;
pub(super) const LIBRARY_MAP_CHUNK_PAGES: u64 = 16_384;
// Cross the bulk transport threshold without increasing the amount of work
// under the address-space lock (including page protection and TLB work).
pub(super) const STREAM_READ_BYTES: usize = 1024 * 1024;
pub(super) const STREAM_COPY_CHUNK_BYTES: usize = 64 * 1024;
const _: () = assert!(STREAM_READ_BYTES.is_multiple_of(STREAM_COPY_CHUNK_BYTES));
pub(super) const FILE_EPOCH_BIAS_100NS: i64 = 116_444_736_000_000_000;
pub(super) const STDIN_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff6;
pub(super) const STDOUT_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff5;
pub(super) const STDERR_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff4;
pub(super) const STDIN_32_PSEUDO: u64 = 0xffff_fff6;
pub(super) const STDOUT_32_PSEUDO: u64 = 0xffff_fff5;
pub(super) const STDERR_32_PSEUDO: u64 = 0xffff_fff4;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct UnicodeString64 {
    pub(super) length: u16,
    pub(super) maximum_length: u16,
    _pad: u32,
    pub(super) buffer: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ObjectAttributes64 {
    pub(super) length: u32,
    _pad0: u32,
    pub(super) root_directory: u64,
    pub(super) object_name: u64,
    pub(super) attributes: u32,
    _pad1: u32,
    pub(super) security_descriptor: u64,
    pub(super) security_qos: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct IoStatusBlock64 {
    status: u64,
    information: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct MemoryBasicInformation64 {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u16,
    _pad0: u16,
    region_size: u64,
    state: u32,
    protect: u32,
    mem_type: u32,
    _pad1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct ProcessBasicInformation64 {
    exit_status: u64,
    peb_base_address: u64,
    affinity_mask: u64,
    base_priority: i64,
    unique_process_id: u64,
    inherited_from_unique_process_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SectionImageInformation64 {
    transfer_address: u64,
    zero_bits: u32,
    _pad0: u32,
    maximum_stack_size: u64,
    committed_stack_size: u64,
    subsystem_type: u32,
    minor_subsystem_version: u16,
    major_subsystem_version: u16,
    major_os_version: u16,
    minor_os_version: u16,
    image_characteristics: u16,
    dll_characteristics: u16,
    machine: u16,
    image_contains_code: u8,
    image_flags: u8,
    loader_flags: u32,
    image_file_size: u32,
    check_sum: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SectionBasicInformation64 {
    base_address: u64,
    attributes: u32,
    _pad: u32,
    size: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct FileStandardInformation64 {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct FileBasicInformation64 {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct FileNetworkOpenInformation64 {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    allocation_size: i64,
    end_of_file: i64,
    file_attributes: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct LdrDataTableEntryLite64 {
    pub(super) dll_base: u64,
    pub(super) entry_point: u64,
    pub(super) size_of_image: u32,
    pub(super) reserved: u32,
    pub(super) full_dll_name_w: u64,
    pub(super) base_dll_name_w: u64,
    pub(super) full_dll_name_a: u64,
    pub(super) base_dll_name_a: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SystemTimeOfDayInformation64 {
    boot_time: i64,
    current_time: i64,
    time_zone_bias: i64,
    time_zone_id: u32,
    reserved: u32,
    boot_time_bias: u64,
    sleep_time_bias: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct SystemLogicalProcessorInfoExHeader {
    relationship: u32,
    size: u32,
}

rustos_user_abi::user_wire!(IoStatusBlock64 { status: u64, information: u64 });
rustos_user_abi::user_wire!(MemoryBasicInformation64 {
    base_address: u64,
    allocation_base: u64,
    allocation_protect: u32,
    partition_id: u16,
    _pad0: u16,
    region_size: u64,
    state: u32,
    protect: u32,
    mem_type: u32,
    _pad1: u32,
});
rustos_user_abi::user_wire!(ProcessBasicInformation64 {
    exit_status: u64,
    peb_base_address: u64,
    affinity_mask: u64,
    base_priority: i64,
    unique_process_id: u64,
    inherited_from_unique_process_id: u64,
});
rustos_user_abi::user_wire!(SectionImageInformation64 {
    transfer_address: u64,
    zero_bits: u32,
    _pad0: u32,
    maximum_stack_size: u64,
    committed_stack_size: u64,
    subsystem_type: u32,
    minor_subsystem_version: u16,
    major_subsystem_version: u16,
    major_os_version: u16,
    minor_os_version: u16,
    image_characteristics: u16,
    dll_characteristics: u16,
    machine: u16,
    image_contains_code: u8,
    image_flags: u8,
    loader_flags: u32,
    image_file_size: u32,
    check_sum: u32,
});
rustos_user_abi::user_wire!(SectionBasicInformation64 {
    base_address: u64,
    attributes: u32,
    _pad: u32,
    size: i64,
});
rustos_user_abi::user_wire!(FileStandardInformation64 {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
    _pad: u16,
});
rustos_user_abi::user_wire!(FileBasicInformation64 {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
    _pad: u32,
});
rustos_user_abi::user_wire!(FileNetworkOpenInformation64 {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    allocation_size: i64,
    end_of_file: i64,
    file_attributes: u32,
    _pad: u32,
});
rustos_user_abi::user_wire!(SystemTimeOfDayInformation64 {
    boot_time: i64,
    current_time: i64,
    time_zone_bias: i64,
    time_zone_id: u32,
    reserved: u32,
    boot_time_bias: u64,
    sleep_time_bias: u64,
});

pub(super) fn dispatch_wine_nt_syscall(frame: &mut SyscallFrame, api: WineNtApi) -> u64 {
    let status = dispatch_wine_nt_syscall_inner(frame, api);
    if status == STATUS_USER_APC {
        // An alertable wait ended because an APC is queued: run it before the
        // wait returns, with `STATUS_USER_APC` as the wait's result.
        process_thread::deliver_pending_user_apc(frame, status);
        return status;
    }
    if status >= 0x8000_0000
        && !matches!(
            status,
            STATUS_OBJECT_NAME_NOT_FOUND
                | STATUS_OBJECT_PATH_NOT_FOUND
                | 0xC000_0035 /* STATUS_OBJECT_NAME_COLLISION */
                | 0x8000_0005 /* STATUS_BUFFER_OVERFLOW */
                | 0x8000_001A /* STATUS_NO_MORE_ENTRIES */
                | 0xC000_0023 /* STATUS_BUFFER_TOO_SMALL: size probe */
                | 0xC000_007C /* STATUS_NO_TOKEN: thread does not impersonate */
                | STATUS_END_OF_FILE
        )
    {
        use core::sync::atomic::{AtomicU32, Ordering};
        static FAIL_OTHER_LOG: AtomicU32 = AtomicU32::new(0);
        static FAIL_PV_LOG: AtomicU32 = AtomicU32::new(0);
        static FAIL_FSC_LOG: AtomicU32 = AtomicU32::new(0);
        let pid = multitask::current_user_process_id().unwrap_or(0);
        if pid >= 120 {
            let count = match api {
                WineNtApi::NtProtectVirtualMemory => FAIL_PV_LOG.fetch_add(1, Ordering::Relaxed),
                WineNtApi::NtFsControlFile => FAIL_FSC_LOG.fetch_add(1, Ordering::Relaxed),
                _ => FAIL_OTHER_LOG.fetch_add(1, Ordering::Relaxed),
            };
            let cap = if matches!(api, WineNtApi::NtProtectVirtualMemory | WineNtApi::NtFsControlFile) {
                4
            } else if matches!(
                api,
                WineNtApi::NtQueryVirtualMemory | WineNtApi::NtQuerySystemInformation
            ) {
                12
            } else {
                64
            };
            if count < cap {
                nucleus_core::debug::println_serialized(format_args!(
                    "WIN_NT_FAIL pid={pid} api={api:?} status={status:#x} arg0={:#x} arg1={:#x} arg2={:#x} arg4={:#x} arg5={:#x} rip={:#x}",
                    frame.r10,
                    frame.rdx,
                    frame.r8,
                    read_stack_arg(frame, 4).unwrap_or(0),
                    read_stack_arg(frame, 5).unwrap_or(0),
                    frame.user_rip
                ));
            }
        }
    }
    status
}

pub(super) fn dispatch_wine_nt_syscall_inner(frame: &mut SyscallFrame, api: WineNtApi) -> u64 {
    let Some(current) = multitask::current_user_snapshot() else {
        return STATUS_INVALID_PARAMETER;
    };
    let (arg0, arg1, arg2, arg3) = (frame.r10, frame.rdx, frame.r8, frame.r9);
    let mut request = Win32SyscallOffloadRequest {
        version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
        op: offload_op_for(api),
        arg0,
        arg1,
        arg2,
        arg3,
        arg4: 0,
        arg5: 0,
        pid: current.process_id(),
        tid: current.thread_id(),
        session_handle: current.console_session().raw(),
        ..Win32SyscallOffloadRequest::default()
    };

    match api {
        WineNtApi::NtQuerySystemInformation => {
            let online_mask = kernel_hal::api::cpu::admitted_online_mask();
            stamp_windows_topology(&mut request, online_mask);
            if arg0 == 0 {
                // Keep exact formal topology check path for SystemBasicInformation.
                if let Err(err) = admit_syscalld(&request) {
                    return err;
                }
                return nt_query_system_information(arg0, arg1, arg2, arg3, online_mask);
            }
            request.op = SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE;
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_system_information(arg0, arg1, arg2, arg3, online_mask)
        }
        WineNtApi::NtQuerySystemInformationEx => {
            let online_mask = kernel_hal::api::cpu::admitted_online_mask();
            stamp_windows_topology(&mut request, online_mask);
            request.op = SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE;
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_system_information_ex(frame, online_mask)
        }
        WineNtApi::NtGetCurrentProcessorNumber => {
            let online_mask = kernel_hal::api::cpu::admitted_online_mask();
            request.arg0 = 0;
            request.arg1 = 0;
            request.arg2 = 0;
            request.arg3 = 0;
            stamp_windows_topology(&mut request, online_mask);
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            current_processor_number(
                kernel_hal::api::cpu::admitted_online_mask() | request.arg4,
                nucleus_core::util::lockdep::current_cpu_index(),
            )
        }
        WineNtApi::NtAllocateVirtualMemory | WineNtApi::NtAllocateVirtualMemoryEx => {
            nt_allocate_virtual_memory(frame, api, &current)
        }
        WineNtApi::NtFreeVirtualMemory => nt_free_virtual_memory(frame, &current),
        WineNtApi::NtProtectVirtualMemory => nt_protect_virtual_memory(frame, &current),
        WineNtApi::NtQueryVirtualMemory => {
            request.arg0 = arg1;
            request.arg1 = arg3;
            request.arg2 = read_stack_arg(frame, 4).unwrap_or(0);
            request.arg3 = arg2;
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_virtual_memory(frame)
        }
        WineNtApi::NtLockVirtualMemory | WineNtApi::NtUnlockVirtualMemory => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_lock_or_unlock_virtual_memory(arg0, arg1, arg2)
        }
        WineNtApi::NtFlushVirtualMemory | WineNtApi::NtFlushInstructionCache => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            STATUS_SUCCESS
        }
        WineNtApi::NtOpenFile | WineNtApi::NtCreateFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_open_or_create_file(frame, api == WineNtApi::NtCreateFile)
        }
        WineNtApi::NtReadFile | WineNtApi::NtWriteFile => {
            let is_write = api == WineNtApi::NtWriteFile;
            let buffer = read_stack_arg(frame, 5).unwrap_or(0);
            let length = (read_stack_arg(frame, 6).unwrap_or(0) as u32) as u64;
            request.arg1 = buffer;
            request.arg2 = length;
            request.arg4 = 0;
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            // Execute with the exact buffer and length admitted above.
            nt_read_or_write_file(frame, is_write, buffer, length)
        }
        WineNtApi::NtLockFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_lock_file(frame)
        }
        WineNtApi::NtUnlockFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_unlock_file(frame)
        }
        WineNtApi::NtClose => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_close(arg0)
        }
        WineNtApi::NtDuplicateObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_duplicate_object(frame)
        }
        WineNtApi::NtQueryInformationFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_information_file(frame)
        }
        WineNtApi::NtSetInformationFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_set_information_file(frame)
        }
        WineNtApi::NtQueryVolumeInformationFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_volume_information_file(frame)
        }
        WineNtApi::NtQueryAttributesFile | WineNtApi::NtQueryFullAttributesFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_attributes_file(arg0, arg1, api == WineNtApi::NtQueryFullAttributesFile)
        }
        WineNtApi::NtQueryDirectoryFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            fs_object::nt_query_directory_file(frame)
        }
        WineNtApi::NtFlushBuffersFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_flush_buffers_file(frame)
        }
        WineNtApi::NtCreateNamedPipeFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            fs_object::nt_create_named_pipe_file(frame)
        }
        WineNtApi::NtDeviceIoControlFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            net_socket::nt_device_io_control_file(frame)
        }
        WineNtApi::NtFsControlFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            fs_object::nt_fs_control_file(frame)
        }
        WineNtApi::NtCreateSection | WineNtApi::NtCreateSectionEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_create_section(frame)
        }
        WineNtApi::NtOpenSection => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            fs_object::nt_open_section(frame)
        }
        WineNtApi::NtQuerySection => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_section(frame)
        }
        WineNtApi::NtMapViewOfSection | WineNtApi::NtMapViewOfSectionEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_map_view_of_section(frame, api == WineNtApi::NtMapViewOfSectionEx)
        }
        WineNtApi::NtUnmapViewOfSection | WineNtApi::NtUnmapViewOfSectionEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_unmap_view_of_section(arg0, arg1)
        }
        WineNtApi::NtAreMappedFilesTheSame => {
            let _ = admit_syscalld(&request);
            nt_are_mapped_files_the_same(arg0, arg1)
        }
        WineNtApi::NtInitializeNlsFiles => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_initialize_nls_files(arg0, arg1, arg2)
        }
        WineNtApi::NtGetNlsSectionPtr => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_get_nls_section_ptr(frame)
        }
        WineNtApi::NtQueryInformationProcess => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_information_process(frame)
        }
        WineNtApi::NtSetInformationProcess => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_set_information_process(arg0, arg1, arg2, arg3)
        }
        WineNtApi::NtQueryInformationThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_information_thread(frame)
        }
        WineNtApi::NtSetInformationThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_set_information_thread(arg0, arg1, arg2, arg3)
        }
        WineNtApi::NtTerminateProcess => {
            let _ = admit_syscalld(&request);
            nt_terminate_process(arg0, arg1)
        }
        WineNtApi::NtTerminateThread => {
            let _ = admit_syscalld(&request);
            nt_terminate_thread(arg0, arg1)
        }
        WineNtApi::NtDelayExecution => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_delay_execution(arg0, arg1)
        }
        WineNtApi::NtQueryTimerResolution | WineNtApi::NtSetTimerResolution => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_timer_resolution(frame, api == WineNtApi::NtSetTimerResolution)
        }
        WineNtApi::NtYieldExecution => {
            let _ = admit_syscalld(&request);
            multitask::request_yield_reschedule();
            STATUS_SUCCESS
        }
        WineNtApi::NtQuerySystemTime => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            write_user_i64(arg0, current_filetime_100ns())
        }
        WineNtApi::NtQueryPerformanceCounter => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_query_performance_counter(arg0, arg1)
        }
        WineNtApi::NtQueryDefaultLocale => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            match super::platform::lcid() {
                Ok(lcid) => write_user_u32_checked(arg1, u32::from(lcid)),
                Err(status) => status,
            }
        }
        WineNtApi::NtQueryDefaultUILanguage | WineNtApi::NtQueryInstallUILanguage => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            match super::platform::lcid() {
                Ok(lcid) => {
                    let _ = usermem::write_current_user_bytes(arg0, &lcid.to_le_bytes());
                    STATUS_SUCCESS
                }
                Err(status) => status,
            }
        }
        WineNtApi::NtSetDefaultLocale | WineNtApi::NtSetDefaultUILanguage => {
            let _ = admit_syscalld(&request);
            STATUS_NOT_IMPLEMENTED
        }
        WineNtApi::NtContinue | WineNtApi::NtContinueEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_continue(frame, arg0)
        }
        WineNtApi::NtCreateEvent | WineNtApi::NtOpenEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_create_event(frame, api == WineNtApi::NtCreateEvent)
        }
        WineNtApi::NtSetEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_modify_event(arg0, arg1, true, false)
        }
        WineNtApi::NtResetEvent | WineNtApi::NtClearEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_modify_event(arg0, arg1, false, false)
        }
        WineNtApi::NtPulseEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_modify_event(arg0, arg1, true, true)
        }
        WineNtApi::NtQueryEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_query_event(arg0, arg1, arg2, arg3)
        }
        WineNtApi::NtCreateMutant | WineNtApi::NtOpenMutant => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_create_or_open_mutant(frame, api == WineNtApi::NtCreateMutant)
        }
        WineNtApi::NtReleaseMutant => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_release_mutant(arg0, arg1)
        }
        WineNtApi::NtQueryMutant => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_query_mutant(frame)
        }
        WineNtApi::NtCreateSemaphore | WineNtApi::NtOpenSemaphore => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_create_or_open_semaphore(frame, api == WineNtApi::NtCreateSemaphore)
        }
        WineNtApi::NtReleaseSemaphore => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_release_semaphore(arg0, (arg1 as u32) as i32, arg2)
        }
        WineNtApi::NtQuerySemaphore => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_query_semaphore(frame)
        }
        WineNtApi::NtCreateIoCompletion | WineNtApi::NtOpenIoCompletion => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_create_io_completion(frame, api == WineNtApi::NtCreateIoCompletion)
        }
        WineNtApi::NtQueryIoCompletion => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_query_io_completion(frame)
        }
        WineNtApi::NtSetIoCompletion | WineNtApi::NtSetIoCompletionEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_set_io_completion(frame, api == WineNtApi::NtSetIoCompletionEx)
        }
        WineNtApi::NtRemoveIoCompletion => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_remove_io_completion(frame)
        }
        WineNtApi::NtRemoveIoCompletionEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_remove_io_completion_ex(frame)
        }
        WineNtApi::NtWaitForSingleObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_wait_for_single_object(arg0, (arg1 as u8) != 0, arg2)
        }
        WineNtApi::NtWaitForMultipleObjects => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            let timeout_ptr = read_stack_arg(frame, 4).unwrap_or(0);
            sync::nt_wait_for_multiple_objects(
                (arg0 as u32) as u64,
                arg1,
                (arg2 as u32) as u64,
                (arg3 as u8) != 0,
                timeout_ptr,
            )
        }
        WineNtApi::NtWaitForAlertByThreadId => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_wait_for_alert_by_thread_id(arg0, arg1)
        }
        WineNtApi::NtAlertThreadByThreadId => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_alert_thread_by_thread_id(arg0)
        }
        WineNtApi::NtAlertMultipleThreadByThreadId => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_alert_multiple_thread_by_thread_id(arg0, arg1 as u32)
        }
        WineNtApi::NtTestAlert => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            let status = sync::nt_test_alert();
            process_thread::deliver_pending_user_apc(frame, status);
            status
        }
        WineNtApi::NtQueueApcThread
        | WineNtApi::NtQueueApcThreadEx
        | WineNtApi::NtQueueApcThreadEx2 => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_queue_apc_thread(frame, api)
        }
        WineNtApi::NtCancelIoFile | WineNtApi::NtCancelIoFileEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_cancel_io_file(frame, api == WineNtApi::NtCancelIoFileEx)
        }
        WineNtApi::NtCreateTimer | WineNtApi::NtOpenTimer => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_create_timer(frame, api == WineNtApi::NtCreateTimer)
        }
        WineNtApi::NtSetTimer => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_set_timer(frame)
        }
        WineNtApi::NtCancelTimer => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_cancel_timer(arg0, arg1)
        }
        WineNtApi::NtQueryTimer => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_query_timer(frame)
        }
        WineNtApi::NtOpenKeyedEvent | WineNtApi::NtCreateKeyedEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_open_keyed_event(arg0)
        }
        WineNtApi::NtSignalAndWaitForSingleObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_signal_and_wait(arg0, arg1, (arg2 as u8) != 0, arg3)
        }
        WineNtApi::NtWaitForKeyedEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_keyed_event_op(arg1, arg3, false)
        }
        WineNtApi::NtReleaseKeyedEvent => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            sync::nt_keyed_event_op(arg1, arg3, true)
        }
        WineNtApi::NtCreateThreadEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_create_thread_ex(frame)
        }
        WineNtApi::NtCreateThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_create_thread(frame)
        }
        WineNtApi::NtResumeThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_resume_thread(arg0, arg1)
        }
        WineNtApi::NtSuspendThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_suspend_thread(arg0, arg1)
        }
        WineNtApi::NtOpenThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_open_thread(frame)
        }
        WineNtApi::NtOpenProcess => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_open_process(frame)
        }
        WineNtApi::NtReadVirtualMemory | WineNtApi::NtWriteVirtualMemory => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_read_or_write_virtual_memory(
                frame,
                api == WineNtApi::NtWriteVirtualMemory,
            )
        }
        WineNtApi::NtGetContextThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_get_context_thread(frame, arg0, arg1)
        }
        WineNtApi::NtSetContextThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_set_context_thread(frame, arg0, arg1)
        }
        WineNtApi::NtRaiseException => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_raise_exception(frame, arg0, arg1, arg2)
        }
        WineNtApi::NtOpenKey | WineNtApi::NtOpenKeyEx | WineNtApi::NtCreateKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_open_or_create_key(
                frame,
                api == WineNtApi::NtCreateKey,
                api == WineNtApi::NtOpenKeyEx,
            )
        }
        WineNtApi::NtSetValueKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_set_value_key(frame)
        }
        WineNtApi::NtQueryValueKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_query_value_key(frame)
        }
        WineNtApi::NtQueryKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_query_key(frame)
        }
        WineNtApi::NtEnumerateKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_enumerate_key(frame)
        }
        WineNtApi::NtEnumerateValueKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_enumerate_value_key(frame)
        }
        WineNtApi::NtDeleteKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_delete_key(arg0)
        }
        WineNtApi::NtDeleteValueKey => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_delete_value_key(arg0, arg1)
        }
        WineNtApi::NtFlushKey => {
            let _ = admit_syscalld(&request);
            STATUS_SUCCESS
        }
        WineNtApi::NtOpenDirectoryObject | WineNtApi::NtCreateDirectoryObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_open_or_create_directory_object(
                frame,
                api == WineNtApi::NtCreateDirectoryObject,
            )
        }
        WineNtApi::NtQueryDirectoryObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_query_directory_object(frame)
        }
        WineNtApi::NtOpenSymbolicLinkObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_open_symbolic_link_object(frame)
        }
        WineNtApi::NtQuerySymbolicLinkObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            registry::nt_query_symbolic_link_object(arg0, arg1, arg2)
        }
        WineNtApi::NtQueryObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            fs_object::nt_query_object(frame)
        }
        WineNtApi::NtSetInformationObject => {
            let _ = admit_syscalld(&request);
            STATUS_SUCCESS
        }
        WineNtApi::NtAllocateLocallyUniqueId => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_allocate_locally_unique_id(arg0)
        }
        WineNtApi::NtOpenProcessToken
        | WineNtApi::NtOpenProcessTokenEx
        | WineNtApi::NtOpenThreadToken
        | WineNtApi::NtOpenThreadTokenEx => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            token::nt_open_token(frame, api)
        }
        WineNtApi::NtQueryInformationToken => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            token::nt_query_information_token(frame)
        }
        WineNtApi::NtAdjustPrivilegesToken => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            token::nt_adjust_privileges_token(frame)
        }
        WineNtApi::NtDuplicateToken => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            token::nt_duplicate_token(frame)
        }
        WineNtApi::NtQuerySecurityObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_query_security_object(frame)
        }
        WineNtApi::NtGetNextThread => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_get_next_thread(frame)
        }
        WineNtApi::NtAddAtom => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_add_atom(arg0, arg1, arg2)
        }
        WineNtApi::NtFindAtom => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_find_atom(arg0, arg1, arg2)
        }
        WineNtApi::NtDeleteAtom => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_delete_atom(arg0)
        }
        WineNtApi::NtQueryInformationAtom => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_query_information_atom(frame)
        }
        WineNtApi::NtGetWriteWatch => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_get_write_watch(frame)
        }
        WineNtApi::NtResetWriteWatch => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            nt_reset_write_watch(frame)
        }
        WineNtApi::NtCreateJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_create_job_object(frame)
        }
        WineNtApi::NtOpenJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_open_job_object(frame)
        }
        WineNtApi::NtAssignProcessToJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_assign_process_to_job_object(frame)
        }
        WineNtApi::NtIsProcessInJob => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_is_process_in_job(frame)
        }
        WineNtApi::NtQueryInformationJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_query_information_job_object(frame)
        }
        WineNtApi::NtSetInformationJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_set_information_job_object(frame)
        }
        WineNtApi::NtTerminateJobObject => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            job::nt_terminate_job_object(frame)
        }
        WineNtApi::NtNotifyChangeDirectoryFile => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            dir_notify::nt_notify_change_directory_file(frame)
        }
        WineNtApi::NtCreateUserProcess => {
            if let Err(err) = admit_syscalld(&request) {
                return err;
            }
            process_thread::nt_create_user_process(frame)
        }
    }
}

pub(super) fn offload_op_for(api: WineNtApi) -> u16 {
    match api {
        WineNtApi::NtAllocateVirtualMemory | WineNtApi::NtAllocateVirtualMemoryEx => {
            SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY
        }
        WineNtApi::NtGetWriteWatch | WineNtApi::NtResetWriteWatch => {
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS
        }
        WineNtApi::NtFreeVirtualMemory => SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY,
        WineNtApi::NtProtectVirtualMemory => SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY,
        WineNtApi::NtQueryVirtualMemory
        | WineNtApi::NtReadVirtualMemory
        | WineNtApi::NtWriteVirtualMemory
        | WineNtApi::NtLockVirtualMemory
        | WineNtApi::NtUnlockVirtualMemory
        | WineNtApi::NtFlushVirtualMemory
        | WineNtApi::NtFlushInstructionCache => SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY,
        WineNtApi::NtOpenFile
        | WineNtApi::NtCreateFile
        | WineNtApi::NtCreateNamedPipeFile
        | WineNtApi::NtQueryAttributesFile
        | WineNtApi::NtQueryFullAttributesFile => SYSCALL_OFFLOAD_OP_WIN32_OPEN_FILE,
        WineNtApi::NtReadFile => SYSCALL_OFFLOAD_OP_WIN32_READ_FILE,
        WineNtApi::NtWriteFile => SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE,
        WineNtApi::NtClose => SYSCALL_OFFLOAD_OP_WIN32_CLOSE,
        WineNtApi::NtDuplicateObject => SYSCALL_OFFLOAD_OP_WIN32_DUPLICATE_OBJECT,
        WineNtApi::NtQueryInformationFile
        | WineNtApi::NtQueryVolumeInformationFile
        | WineNtApi::NtQueryDirectoryFile
        | WineNtApi::NtNotifyChangeDirectoryFile => SYSCALL_OFFLOAD_OP_WIN32_QUERY_FILE,
        WineNtApi::NtSetInformationFile
        | WineNtApi::NtFlushBuffersFile
        | WineNtApi::NtLockFile
        | WineNtApi::NtUnlockFile => SYSCALL_OFFLOAD_OP_WIN32_SET_FILE,
        WineNtApi::NtDeviceIoControlFile | WineNtApi::NtFsControlFile => {
            SYSCALL_OFFLOAD_OP_WIN32_DEVICE_IOCTL
        }
        WineNtApi::NtCreateSection
        | WineNtApi::NtCreateSectionEx
        | WineNtApi::NtOpenSection
        | WineNtApi::NtQuerySection => SYSCALL_OFFLOAD_OP_WIN32_CREATE_SECTION,
        WineNtApi::NtMapViewOfSection | WineNtApi::NtMapViewOfSectionEx => {
            SYSCALL_OFFLOAD_OP_WIN32_MAP_VIEW
        }
        WineNtApi::NtUnmapViewOfSection
        | WineNtApi::NtUnmapViewOfSectionEx
        | WineNtApi::NtAreMappedFilesTheSame => SYSCALL_OFFLOAD_OP_WIN32_UNMAP_VIEW,
        WineNtApi::NtInitializeNlsFiles => SYSCALL_OFFLOAD_OP_WIN32_INIT_NLS,
        WineNtApi::NtGetNlsSectionPtr => SYSCALL_OFFLOAD_OP_WIN32_GET_NLS_SECTION,
        WineNtApi::NtQuerySystemInformation | WineNtApi::NtQuerySystemInformationEx => {
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION
        }
        WineNtApi::NtGetCurrentProcessorNumber => {
            SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER
        }
        WineNtApi::NtQueryInformationProcess
        | WineNtApi::NtOpenProcess
        | WineNtApi::NtIsProcessInJob
        | WineNtApi::NtQueryInformationJobObject => {
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_PROCESS
        }
        WineNtApi::NtSetInformationProcess
        | WineNtApi::NtCreateJobObject
        | WineNtApi::NtOpenJobObject
        | WineNtApi::NtAssignProcessToJobObject
        | WineNtApi::NtSetInformationJobObject
        | WineNtApi::NtTerminateJobObject
        | WineNtApi::NtCreateUserProcess => SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_PROCESS,
        WineNtApi::NtQueryInformationThread
        | WineNtApi::NtOpenThread
        | WineNtApi::NtGetContextThread => SYSCALL_OFFLOAD_OP_WIN32_QUERY_INFO_THREAD,
        WineNtApi::NtSetInformationThread
        | WineNtApi::NtCreateThread
        | WineNtApi::NtCreateThreadEx
        | WineNtApi::NtResumeThread
        | WineNtApi::NtSuspendThread
        | WineNtApi::NtSetContextThread
        | WineNtApi::NtGetNextThread
        | WineNtApi::NtQueueApcThread
        | WineNtApi::NtQueueApcThreadEx
        | WineNtApi::NtQueueApcThreadEx2 => SYSCALL_OFFLOAD_OP_WIN32_SET_INFO_THREAD,
        WineNtApi::NtCancelIoFile | WineNtApi::NtCancelIoFileEx => {
            SYSCALL_OFFLOAD_OP_WIN32_SET_FILE
        }
        WineNtApi::NtTerminateProcess => SYSCALL_OFFLOAD_OP_WIN32_EXIT_PROCESS,
        WineNtApi::NtTerminateThread => SYSCALL_OFFLOAD_OP_WIN32_TERMINATE_THREAD,
        WineNtApi::NtDelayExecution
        | WineNtApi::NtQueryTimerResolution
        | WineNtApi::NtSetTimerResolution => SYSCALL_OFFLOAD_OP_WIN32_DELAY_EXECUTION,
        WineNtApi::NtYieldExecution => SYSCALL_OFFLOAD_OP_WIN32_YIELD,
        WineNtApi::NtQuerySystemTime | WineNtApi::NtQueryPerformanceCounter => {
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_TIME
        }
        WineNtApi::NtQueryDefaultLocale
        | WineNtApi::NtQueryDefaultUILanguage
        | WineNtApi::NtQueryInstallUILanguage
        | WineNtApi::NtSetDefaultLocale
        | WineNtApi::NtSetDefaultUILanguage
        | WineNtApi::NtAddAtom
        | WineNtApi::NtFindAtom
        | WineNtApi::NtDeleteAtom
        | WineNtApi::NtQueryInformationAtom => SYSCALL_OFFLOAD_OP_WIN32_QUERY_LOCALE,
        WineNtApi::NtContinue | WineNtApi::NtContinueEx | WineNtApi::NtRaiseException => {
            SYSCALL_OFFLOAD_OP_WIN32_CONTINUE
        }
        WineNtApi::NtCreateEvent
        | WineNtApi::NtOpenEvent
        | WineNtApi::NtSetEvent
        | WineNtApi::NtResetEvent
        | WineNtApi::NtClearEvent
        | WineNtApi::NtPulseEvent
        | WineNtApi::NtQueryEvent
        | WineNtApi::NtCreateMutant
        | WineNtApi::NtOpenMutant
        | WineNtApi::NtReleaseMutant
        | WineNtApi::NtQueryMutant
        | WineNtApi::NtCreateSemaphore
        | WineNtApi::NtOpenSemaphore
        | WineNtApi::NtReleaseSemaphore
        | WineNtApi::NtQuerySemaphore
        | WineNtApi::NtCreateIoCompletion
        | WineNtApi::NtCreateTimer
        | WineNtApi::NtOpenTimer
        | WineNtApi::NtSetTimer
        | WineNtApi::NtCancelTimer
        | WineNtApi::NtQueryTimer
        | WineNtApi::NtOpenIoCompletion
        | WineNtApi::NtQueryIoCompletion
        | WineNtApi::NtSetIoCompletion
        | WineNtApi::NtSetIoCompletionEx => SYSCALL_OFFLOAD_OP_WIN32_CREATE_EVENT,
        WineNtApi::NtWaitForSingleObject
        | WineNtApi::NtWaitForMultipleObjects
        | WineNtApi::NtWaitForAlertByThreadId
        | WineNtApi::NtAlertThreadByThreadId
        | WineNtApi::NtAlertMultipleThreadByThreadId
        | WineNtApi::NtWaitForKeyedEvent
        | WineNtApi::NtReleaseKeyedEvent
        | WineNtApi::NtTestAlert
        | WineNtApi::NtOpenKeyedEvent
        | WineNtApi::NtCreateKeyedEvent
        | WineNtApi::NtSignalAndWaitForSingleObject
        | WineNtApi::NtRemoveIoCompletion
        | WineNtApi::NtRemoveIoCompletionEx => SYSCALL_OFFLOAD_OP_WIN32_WAIT_OBJECT,
        WineNtApi::NtOpenKey
        | WineNtApi::NtOpenKeyEx
        | WineNtApi::NtCreateKey
        | WineNtApi::NtSetValueKey
        | WineNtApi::NtQueryValueKey
        | WineNtApi::NtQueryKey
        | WineNtApi::NtEnumerateKey
        | WineNtApi::NtEnumerateValueKey
        | WineNtApi::NtDeleteKey
        | WineNtApi::NtDeleteValueKey
        | WineNtApi::NtFlushKey
        | WineNtApi::NtOpenDirectoryObject
        | WineNtApi::NtQueryDirectoryObject
        | WineNtApi::NtOpenSymbolicLinkObject
        | WineNtApi::NtQuerySymbolicLinkObject
        | WineNtApi::NtCreateDirectoryObject
        | WineNtApi::NtQueryObject
        | WineNtApi::NtSetInformationObject
        | WineNtApi::NtAllocateLocallyUniqueId
        | WineNtApi::NtOpenProcessToken
        | WineNtApi::NtOpenProcessTokenEx
        | WineNtApi::NtOpenThreadToken
        | WineNtApi::NtOpenThreadTokenEx
        | WineNtApi::NtQueryInformationToken
        | WineNtApi::NtAdjustPrivilegesToken
        | WineNtApi::NtDuplicateToken
        | WineNtApi::NtQuerySecurityObject => SYSCALL_OFFLOAD_OP_WIN32_OPEN_KEY,
    }
}

/// Asks `syscalld` to admit `request`. Ops that `syscalld` admits without
/// looking at the request ([`Win32OffloadPolicy::Unconditional`]) skip the
/// Ring0 -> Ring3 -> Ring0 round trip: the identity fields come from the
/// kernel's own snapshot, so there is nothing for the service to decide.
pub(super) fn admit_syscalld(request: &Win32SyscallOffloadRequest) -> Result<u64, u64> {
    match win32_offload_policy(request.op) {
        Win32OffloadPolicy::Unconditional => Ok(0),
        // Pure functions of the request/kernel-stamped fields, shared with
        // `syscalld`: evaluate inline rather than paying a Ring0 -> Ring3 ->
        // Ring0 round trip per call.
        Win32OffloadPolicy::Static => rustos_user_abi::win32_admission::win32_static_admission(request)
            .map(|()| 0)
            .map_err(policy_status_to_ntstatus),
        Win32OffloadPolicy::Validated => {
            rustos_user_abi::win32_admission::win32_validated_admission(request)
                .map(|()| 0)
                .map_err(policy_status_to_ntstatus)
        }
        Win32OffloadPolicy::Unknown => Err(STATUS_INVALID_SYSTEM_SERVICE),
    }
}

pub(super) fn read_stack_arg(frame: &SyscallFrame, index: u64) -> Result<u64, u64> {
    // At `syscall` inside `call NtFoo`: `[rsp] = return RIP`, `[rsp+0x28] = arg4`, `[rsp+0x30] = arg5`.
    let offset = 8_u64
        .checked_add(index.checked_mul(8).ok_or(STATUS_INVALID_PARAMETER)?)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    let addr = frame
        .user_rsp
        .checked_add(offset)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    usermem::read_current_user_struct::<u64>(addr).map_err(|_| STATUS_INVALID_PARAMETER)
}

pub(super) fn read_user_u64(ptr: u64) -> Result<u64, u64> {
    if ptr == 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    usermem::read_current_user_struct::<u64>(ptr).map_err(|_| STATUS_INVALID_PARAMETER)
}

pub(super) fn write_user_u64(ptr: u64, val: u64) -> u64 {
    if ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match usermem::write_current_user_bytes(ptr, &val.to_le_bytes()) {
        Ok(()) => STATUS_SUCCESS,
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

pub(super) fn write_user_i64(ptr: u64, val: i64) -> u64 {
    if ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match usermem::write_current_user_bytes(ptr, &val.to_le_bytes()) {
        Ok(()) => STATUS_SUCCESS,
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

pub(super) fn write_user_u32_checked(ptr: u64, val: u32) -> u64 {
    if ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    match usermem::write_current_user_u32(ptr, val) {
        Ok(()) => STATUS_SUCCESS,
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

pub(super) fn write_io_status(ptr: u64, status: u64, information: u64) {
    if ptr != 0 {
        let iosb = IoStatusBlock64 {
            status,
            information,
        };
        let _ = usermem::write_current_user_struct(ptr, &iosb);
    }
}

pub(super) fn align_down_page(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

pub(super) fn align_up_page(size: u64) -> Option<u64> {
    let mask = PAGE_SIZE - 1;
    Some(size.checked_add(mask)? & !mask)
}

pub(super) fn protect_to_page_flags(protect: u64) -> Option<PageTableFlags> {
    let modifiers = protect & !0xff;
    if modifiers & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0 {
        return None;
    }
    if modifiers & PAGE_NOCACHE != 0 && modifiers & PAGE_WRITECOMBINE != 0 {
        return None;
    }
    let base = protect & 0xff;
    if base == PAGE_NOACCESS && modifiers != 0 {
        return None;
    }
    match base {
        PAGE_NOACCESS => Some(paging::USER_INACCESSIBLE_LEAF | PageTableFlags::NO_EXECUTE),
        PAGE_READONLY => Some(PageTableFlags::NO_EXECUTE),
        PAGE_READWRITE | PAGE_WRITECOPY => {
            Some(PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
        }
        PAGE_EXECUTE | PAGE_EXECUTE_READ => Some(PageTableFlags::empty()),
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => Some(PageTableFlags::WRITABLE),
        _ => None,
    }
}

pub(super) fn protect_to_effective_pte_flags(protect: u64) -> Option<PageTableFlags> {
    let base = protect_to_page_flags(protect)?;
    if protect & PAGE_GUARD != 0 {
        Some(paging::USER_INACCESSIBLE_LEAF | paging::GUARD_USER_LEAF | PageTableFlags::NO_EXECUTE)
    } else {
        Some(base)
    }
}

pub(super) fn protect_to_pager_rights(protect: u64) -> Option<u32> {
    let _ = protect_to_page_flags(protect)?;
    let base = protect & 0xff;
    match base {
        PAGE_NOACCESS => Some(0),
        PAGE_READONLY => Some(VM_PROT_READ),
        PAGE_READWRITE | PAGE_WRITECOPY => Some(VM_PROT_READ | VM_PROT_WRITE),
        PAGE_EXECUTE | PAGE_EXECUTE_READ => Some(VM_PROT_READ | VM_PROT_EXECUTE),
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY => {
            Some(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE)
        }
        _ => None,
    }
}

pub(super) fn page_flags_to_protect(flags: PageTableFlags) -> u32 {
    if flags.contains(paging::USER_INACCESSIBLE_LEAF) {
        return PAGE_NOACCESS as u32;
    }
    let writable = flags.contains(PageTableFlags::WRITABLE);
    let no_exec = flags.contains(PageTableFlags::NO_EXECUTE);
    match (writable, no_exec) {
        (true, false) => PAGE_EXECUTE_READWRITE as u32,
        (false, false) => PAGE_EXECUTE_READ as u32,
        (true, true) => PAGE_READWRITE as u32,
        (false, true) => PAGE_READONLY as u32,
    }
}

pub(super) fn win32_vma_ceiling() -> usize {
    crate::pager_policy::anonymous_policy().process_vma_ceiling as usize
}

/// End of a user-supplied decommit range, or `None` if it wraps or leaves user space.
pub(super) fn decommit_range_end(base: u64, size: u64) -> Option<u64> {
    base.checked_add(size)
        .filter(|end| *end <= paging::USER_SPACE_END_EXCLUSIVE)
}

/// First-fit search of the admitted user aperture shared by PE startup and
/// Win32 VM; the arithmetic lives in the core-only `va_search` (Kani-proved).
pub(super) fn search_win32_va(
    len: u64,
    top_down: bool,
    conflict: impl FnMut(u64, u64) -> Result<Option<core::ops::Range<u64>>, paging::AddressSpaceError>,
) -> Option<u64> {
    super::va_search::search_va(
        super::va_search::VaAperture {
            user_base: paging::USER_SPACE_BASE,
            user_end: paging::USER_SPACE_END_EXCLUSIVE,
            page_size: PAGE_SIZE,
            granularity: WIN32_ALLOCATION_GRANULARITY,
        },
        len,
        top_down,
        conflict,
    )
}

pub(super) fn find_free_win32_va(
    address_space: &paging::ProcessAddressSpace,
    vmas: &Win32VmaMap,
    len: u64,
    top_down: bool,
) -> Option<u64> {
    let pages = usize::try_from(len / PAGE_SIZE).ok()?;
    search_win32_va(len, top_down, |start, end| {
        if let Some(occupied) = vmas.first_overlap(start, end) {
            return Ok(Some(occupied));
        }
        // Image/stack/runtime pages installed by loaderd need not have a
        // Win32 VMA record. Ask the page tables for the exact conflict.
        address_space
            .first_mapped_user_page(VirtAddr::new(start), pages)
            .map(|page| page.map(|va| va.as_u64()..va.as_u64() + PAGE_SIZE))
    })
}

pub(in crate::user::syscall::windows) fn alloc_win32_zeroed_pages(
    size: u64,
    protect: u32,
    _page_flags: PageTableFlags,
) -> Option<u64> {
    let map_len = align_up_page(size.max(PAGE_SIZE))?;
    alloc_win32_private_range(map_len, u64::from(protect), true, false).ok()
}


pub(super) fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

pub(super) fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}
