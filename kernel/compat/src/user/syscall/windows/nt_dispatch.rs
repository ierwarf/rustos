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
    Win32SyscallOffloadResponse,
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

const STATUS_NOT_MAPPED_VIEW: u64 = 0xc000_0019;
const STATUS_FREE_VM_NOT_AT_BASE: u64 = 0xc000_009f;
const STATUS_MEMORY_NOT_ALLOCATED: u64 = 0xc000_00a0;
const WIN32_ALLOCATION_GRANULARITY: u64 = 64 * 1024;
const SEC_IMAGE: u64 = 0x0100_0000;
const LIBRARY_MAP_CHUNK_PAGES: u64 = 16_384;
// Cross the bulk transport threshold without increasing the amount of work
// under the address-space lock (including page protection and TLB work).
const STREAM_READ_BYTES: usize = 1024 * 1024;
const STREAM_COPY_CHUNK_BYTES: usize = 64 * 1024;
const _: () = assert!(STREAM_READ_BYTES.is_multiple_of(STREAM_COPY_CHUNK_BYTES));
const FILE_EPOCH_BIAS_100NS: i64 = 116_444_736_000_000_000;
const STDIN_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff6;
const STDOUT_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff5;
const STDERR_RAW_PSEUDO: u64 = 0xffff_ffff_ffff_fff4;
const STDIN_32_PSEUDO: u64 = 0xffff_fff6;
const STDOUT_32_PSEUDO: u64 = 0xffff_fff5;
const STDERR_32_PSEUDO: u64 = 0xffff_fff4;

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
struct IoStatusBlock64 {
    status: u64,
    information: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct MemoryBasicInformation64 {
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
struct ProcessBasicInformation64 {
    exit_status: u64,
    peb_base_address: u64,
    affinity_mask: u64,
    base_priority: i64,
    unique_process_id: u64,
    inherited_from_unique_process_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SectionImageInformation64 {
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
struct SectionBasicInformation64 {
    base_address: u64,
    attributes: u32,
    _pad: u32,
    size: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileStandardInformation64 {
    allocation_size: i64,
    end_of_file: i64,
    number_of_links: u32,
    delete_pending: u8,
    directory: u8,
    _pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileBasicInformation64 {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileNetworkOpenInformation64 {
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
struct SystemTimeOfDayInformation64 {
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
struct SystemLogicalProcessorInfoExHeader {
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

fn dispatch_wine_nt_syscall_inner(frame: &mut SyscallFrame, api: WineNtApi) -> u64 {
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
            let _ = admit_syscalld(&request);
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

fn offload_op_for(api: WineNtApi) -> u16 {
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
fn admit_syscalld(request: &Win32SyscallOffloadRequest) -> Result<u64, u64> {
    match win32_offload_policy(request.op) {
        Win32OffloadPolicy::Unconditional => return Ok(0),
        // A pure function of the request, shared with `syscalld`: evaluate it
        // here rather than paying a Ring0 -> Ring3 -> Ring0 round trip per call.
        Win32OffloadPolicy::Static => {
            return rustos_user_abi::win32_admission::win32_static_admission(request)
                .map(|()| 0)
                .map_err(policy_status_to_ntstatus);
        }
        Win32OffloadPolicy::Validated | Win32OffloadPolicy::Unknown => {}
    }
    match super::super::linux::call_syscalld_raw(as_bytes(request)) {
        Ok(bytes) if bytes.len() == size_of::<Win32SyscallOffloadResponse>() => {
            let response = read_unaligned::<Win32SyscallOffloadResponse>(bytes.as_slice());
            if response.version != WIN32_SYSCALL_OFFLOAD_ABI_VERSION
                || response.op != request.op
                || response.reserved0 != 0
            {
                return Err(STATUS_INVALID_SYSTEM_SERVICE);
            }
            if response.status == 0 {
                Ok(response.result)
            } else {
                Err(policy_status_to_ntstatus(response.status))
            }
        }
        _ => Err(STATUS_INVALID_SYSTEM_SERVICE),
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

fn align_down_page(addr: u64) -> u64 {
    addr & !(PAGE_SIZE - 1)
}

fn align_up_page(size: u64) -> Option<u64> {
    let mask = PAGE_SIZE - 1;
    Some(size.checked_add(mask)? & !mask)
}

fn protect_to_page_flags(protect: u64) -> Option<PageTableFlags> {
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

fn protect_to_effective_pte_flags(protect: u64) -> Option<PageTableFlags> {
    let base = protect_to_page_flags(protect)?;
    if protect & PAGE_GUARD != 0 {
        Some(paging::USER_INACCESSIBLE_LEAF | paging::GUARD_USER_LEAF | PageTableFlags::NO_EXECUTE)
    } else {
        Some(base)
    }
}

fn protect_to_pager_rights(protect: u64) -> Option<u32> {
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

fn page_flags_to_protect(flags: PageTableFlags) -> u32 {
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

fn win32_vma_ceiling() -> usize {
    crate::pager_policy::anonymous_policy().process_vma_ceiling as usize
}

/// End of a user-supplied decommit range, or `None` if it wraps or leaves user space.
fn decommit_range_end(base: u64, size: u64) -> Option<u64> {
    base.checked_add(size)
        .filter(|end| *end <= paging::USER_SPACE_END_EXCLUSIVE)
}

/// First-fit search of the admitted user aperture shared by PE startup and
/// Win32 VM; the arithmetic lives in the core-only `va_search` (Kani-proved).
fn search_win32_va(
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

fn find_free_win32_va(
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

pub(super) fn alloc_win32_zeroed_pages(
    size: u64,
    protect: u32,
    _page_flags: PageTableFlags,
) -> Option<u64> {
    let map_len = align_up_page(size.max(PAGE_SIZE))?;
    alloc_win32_private_range(map_len, u64::from(protect), true, false).ok()
}

pub(super) fn alloc_win32_private_range(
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
            find_free_win32_va(st.address_space(), &st.win32_objects().vmas, len, top_down)
        })
        .flatten()
        .ok_or(STATUS_NO_MEMORY)?;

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
            if commit && is_guard {
                let _ = multitask::update_guard_pages_for_process(pid, candidate, end, true);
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
        for i in 0..num_names.min(4096) {
            let mut nrva_b = [0_u8; 4];
            if aspace
                .copy_from_user(VirtAddr::new(entry.dll_base + names_rva + (i as u64) * 4), &mut nrva_b)
                .is_err()
            {
                break;
            }
            let nrva = u32::from_le_bytes(nrva_b) as u64;
            let mut fn_buf = [0_u8; 64];
            if aspace
                .copy_from_user(VirtAddr::new(entry.dll_base + nrva), &mut fn_buf)
                .is_err()
            {
                continue;
            }
            let flen = fn_buf.iter().position(|&b| b == 0).unwrap_or(fn_buf.len());
            if core::str::from_utf8(&fn_buf[..flen]).ok() == Some(export_name) {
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
        }
        return None;
    }
    None
}

pub(super) fn find_ntdll_export_address(
    st: &crate::user::process_state::UserProcessState,
    export_name: &str,
) -> Option<u64> {
    let rt = st.windows_runtime()?;
    find_ntdll_export_in_address_space(&rt, st.address_space(), export_name)
}

fn nt_allocate_virtual_memory(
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
                let _ = multitask::update_guard_pages_for_process(
                    pid,
                    aligned_base,
                    target_end,
                    is_guard,
                );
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
            !process_state.win32_objects().vmas.overlaps(aligned_base, end)
                && process_state
                    .address_space()
                    .user_range_is_unmapped(VirtAddr::new(aligned_base), page_count)
                    .unwrap_or(false)
        })
        .unwrap_or(false);
        if !free {
            return STATUS_NO_MEMORY;
        }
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
            if commit && is_guard {
                let _ = multitask::update_guard_pages_for_process(pid, aligned_base, end, true);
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

fn nt_get_write_watch(frame: &SyscallFrame) -> u64 {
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

fn nt_reset_write_watch(frame: &SyscallFrame) -> u64 {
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

fn nt_free_virtual_memory(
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
                            let _ = state
                                .address_space_mut()
                                .unmap_present_user_pages_at(VirtAddr::new(m.base), pages);
                        }
                    }
                } else {
                    let pages = usize::try_from(release_size / PAGE_SIZE).unwrap_or(0);
                    if pages > 0 {
                        let _ = state
                            .address_space_mut()
                            .unmap_present_user_pages_at(VirtAddr::new(aligned_base), pages);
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
        let _ = write_user_u64(base_ptr, aligned_base);
        let _ = write_user_u64(region_size_ptr, release_size);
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
                let _ = process_state
                    .address_space_mut()
                    .unmap_present_user_pages_at(VirtAddr::new(aligned_base), pages);
            }
            let _ = multitask::update_guard_pages_for_process(pid, aligned_base, decommit_end, false);
            process_state
                .win32_objects_mut()
                .vmas
                .update_range(aligned_base, decommit_end, |v| {
                    v.state = MEM_RESERVE as u32;
                    v.protect = 0;
                });
        })
        .is_some();
        if !ok {
            return STATUS_INVALID_PARAMETER;
        }
        let _ = write_user_u64(base_ptr, aligned_base);
        let _ = write_user_u64(region_size_ptr, aligned_size);
        return STATUS_SUCCESS;
    }
    STATUS_INVALID_PARAMETER
}

fn nt_protect_virtual_memory(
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
        let _ = multitask::update_guard_pages_for_process(pid, aligned_base, end_aligned, is_guard);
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
            let _ = write_user_u64(base_ptr, aligned_base);
            let _ = write_user_u64(size_ptr, aligned_size);
            if old_protect_ptr != 0 {
                let _ = write_user_u32_checked(old_protect_ptr, prev);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

fn nt_query_virtual_memory(frame: &SyscallFrame) -> u64 {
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
                {
                    let stack_base = u64::from_le_bytes(stack_buf[8..16].try_into().unwrap());
                    let stack_limit = u64::from_le_bytes(stack_buf[16..24].try_into().unwrap());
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

fn nt_desired_access_wants_write(desired_access: u32) -> bool {
    // GENERIC_WRITE (0x4000_0000) | GENERIC_ALL (0x1000_0000) |
    // DELETE (0x0001_0000) | FILE_WRITE_DATA (0x2) | FILE_APPEND_DATA (0x4)
    desired_access & 0x5001_0006 != 0
}

fn nt_open_or_create_file(frame: &SyscallFrame, is_create: bool) -> u64 {
    let (file_handle_ptr, desired_access, oa_ptr, io_status_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    if file_handle_ptr == 0 || oa_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let (root_dir, raw_name) = match read_object_attributes_unicode(oa_ptr) {
        Ok(name) => name,
        Err(status) => return status,
    };
    const AFD_PREFIX: &str = "\\device\\afd";
    if raw_name.as_bytes().get(..AFD_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(AFD_PREFIX.as_bytes()))
    {
        return net_socket::open_afd_device(file_handle_ptr, io_status_ptr);
    }
    if raw_name.eq_ignore_ascii_case("\\??\\nsi") || raw_name.eq_ignore_ascii_case("\\device\\nsi") {
        return net_socket::open_nsi_device(file_handle_ptr, io_status_ptr);
    }
    const FILE_DIRECTORY_FILE: u64 = 0x0000_0001;
    const FILE_NON_DIRECTORY_FILE: u64 = 0x0000_0040;
    let (create_disposition, create_options) = if is_create {
        (
            (read_stack_arg(frame, 7).unwrap_or(1) as u32) as u64,
            (read_stack_arg(frame, 8).unwrap_or(0) as u32) as u64,
        )
    } else {
        (
            1, // FILE_OPEN
            (read_stack_arg(frame, 5).unwrap_or(0) as u32) as u64,
        )
    };
    let (primary, fallback) = resolve_nt_path_to_posix(root_dir, &raw_name);
    if platform::is_drive_c_path(&primary) {
        ensure_win_c_tree();
    }

    let is_dir_request = (create_options & FILE_DIRECTORY_FILE) != 0;
    let is_non_dir_request = (create_options & FILE_NON_DIRECTORY_FILE) != 0;
    let mut created_entry = false;
    if is_dir_request && is_create && matches!(create_disposition, 0 | 2 | 3 | 5) {
        const LINUX_EEXIST: i64 = 17;
        match vfs_meta::kernel_vfs_mkdir_path(&primary, 0o755) {
            Ok(()) => created_entry = true,
            Err(LINUX_EEXIST) if create_disposition != 2 => {}
            Err(errno) => {
                let status = linux_errno_to_ntstatus(errno);
                if errno != LINUX_EEXIST && multitask::current_user_process_id().unwrap_or(0) >= 120 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_MKDIR_FAIL errno={errno} status={status:#x} path={primary}"
                    ));
                }
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
        }
    }

    let wants_write = !is_dir_request && nt_desired_access_wants_write(desired_access as u32);
    let mut open_flags = if wants_write {
        linux_abi::O_RDWR
    } else {
        linux_abi::O_RDONLY
    };
    const LINUX_O_EXCL: u64 = 0o200;
    if !is_dir_request {
        match create_disposition {
            0 => open_flags |= linux_abi::O_CREAT | linux_abi::O_TRUNC, // FILE_SUPERSEDE
            2 => open_flags |= linux_abi::O_CREAT | LINUX_O_EXCL,       // FILE_CREATE
            3 => open_flags |= linux_abi::O_CREAT,                      // FILE_OPEN_IF
            4 => open_flags |= linux_abi::O_TRUNC,                      // FILE_OVERWRITE
            5 => open_flags |= linux_abi::O_CREAT | linux_abi::O_TRUNC, // FILE_OVERWRITE_IF
            _ => {}
        }
    }

    let existed_before = if !is_dir_request && create_disposition == 3 {
        vfs_meta::kernel_vfs_statx_path(&primary).is_ok()
            || fallback
                .as_deref()
                .is_some_and(|alt| vfs_meta::kernel_vfs_statx_path(alt).is_ok())
    } else {
        true
    };

    let opened = open_vfs_with_fallback(&primary, fallback.as_deref(), open_flags);
    match opened {
        Ok((fd, used_path)) => {
            let is_dir = vfs_meta::kernel_vfs_is_directory(fd);
            if is_dir_request && !is_dir {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                let status = 0xc000_0103; // STATUS_NOT_A_DIRECTORY
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
            if is_non_dir_request && is_dir {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                let status = 0xc000_00ba; // STATUS_FILE_IS_A_DIRECTORY
                write_io_status(io_status_ptr, status, 0);
                return status;
            }
            if is_dir {
                let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                    let paths = &mut st.win32_objects_mut().dir_paths;
                    paths.retain(|(f, _)| *f != fd);
                    paths.push((fd, String::from(used_path)));
                });
            }
            let win_handle = WIN32_FD_HANDLE_BASE + fd;
            if write_user_u64(file_handle_ptr, win_handle) != STATUS_SUCCESS {
                let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                    st.win32_objects_mut().dir_paths.retain(|(f, _)| *f != fd);
                });
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                return STATUS_INVALID_PARAMETER;
            }
            let io_info = if created_entry
                || create_disposition == 2
                || (create_disposition == 3 && !existed_before)
            {
                2 // FILE_CREATED
            } else if matches!(create_disposition, 4 | 5) && !is_dir_request {
                3 // FILE_OVERWRITTEN
            } else if create_disposition == 0 && !is_dir_request {
                4 // FILE_SUPERSEDED
            } else {
                1 // FILE_OPENED
            };
            write_io_status(io_status_ptr, STATUS_SUCCESS, io_info);
            STATUS_SUCCESS
        }
        Err(status) => {
            if (primary.ends_with(".dll") || primary.ends_with(".DLL") || primary.ends_with(".drv"))
                && !primary.starts_with("/apps/")
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static MISSING_DLL_LOG: AtomicU32 = AtomicU32::new(0);
                if MISSING_DLL_LOG.fetch_add(1, Ordering::Relaxed) < 48 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_MISSING_DLL status={status:#x} path={primary}"
                    ));
                }
            } else if multitask::current_user_process_id().unwrap_or(0) >= 120
                && !primary.starts_with("/apps/")
                && !primary.ends_with(".manifest")
                && !primary.starts_with("/unix/bin")
                && !primary.ends_with(".cpl")
                && !primary.ends_with(".DRV")
            {
                use core::sync::atomic::{AtomicU32, Ordering};
                static FAIL_OPEN_LOG: AtomicU32 = AtomicU32::new(0);
                if FAIL_OPEN_LOG.fetch_add(1, Ordering::Relaxed) < 64 {
                    nucleus_core::debug::println_serialized(format_args!(
                        "WIN_FILE_FAIL status={status:#x} disp={create_disposition} opt={create_options:#x} path={primary}"
                    ));
                }
            }
            write_io_status(io_status_ptr, status, 0);
            status
        }
    }
}

fn open_vfs_with_fallback<'a>(
    primary: &'a str,
    fallback: Option<&'a str>,
    flags: u64,
) -> Result<(u64, &'a str), u64> {
    match vfs_socket::syscall_linux_vfs_openat_str(linux_abi::AT_FDCWD as u64, primary, flags, 0o644)
    {
        Ok(fd) => Ok((fd, primary)),
        Err(errno) => {
            if let Some(alt) = fallback
                && let Ok(fd) = vfs_socket::syscall_linux_vfs_openat_str(
                    linux_abi::AT_FDCWD as u64,
                    alt,
                    flags,
                    0o644,
                )
            {
                return Ok((fd, alt));
            }
            Err(linux_errno_to_ntstatus(errno))
        }
    }
}

pub(super) fn read_object_attributes_unicode(oa_ptr: u64) -> Result<(u64, String), u64> {
    let oa = usermem::read_current_user_struct::<ObjectAttributes64>(oa_ptr)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    if oa.object_name == 0 {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let us = usermem::read_current_user_struct::<UnicodeString64>(oa.object_name)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let byte_len = usize::from(us.length);
    if byte_len == 0 || us.buffer == 0 || (byte_len & 1) != 0 || byte_len > 2048 {
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    }
    let mut raw = vec![0_u8; byte_len];
    usermem::copy_from_current_user_exact(us.buffer, &mut raw)
        .map_err(|_| STATUS_INVALID_PARAMETER)?;
    let u16s: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok((oa.root_directory, String::from_utf16_lossy(&u16s)))
}

fn resolve_object_attributes_posix_path(oa_ptr: u64) -> Result<(String, Option<String>), u64> {
    let (root_dir, raw_name) = read_object_attributes_unicode(oa_ptr)?;
    Ok(resolve_nt_path_to_posix(root_dir, &raw_name))
}

fn resolve_nt_path_to_posix(root_dir: u64, raw_name: &str) -> (String, Option<String>) {
    let mut normalized = raw_name.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();

    if let Some(rest) = lower
        .strip_prefix("/??/")
        .or_else(|| lower.strip_prefix("/dosdevices/"))
    {
        let tail = &normalized[normalized.len() - rest.len()..];
        return translate_dos_path(tail);
    }
    if lower.starts_with("/systemroot/") || lower == "/systemroot" {
        let tail = &normalized["/systemroot".len()..];
        return translate_systemroot_subpath(tail);
    }
    if root_dir >= WIN32_FD_HANDLE_BASE && root_dir < WIN32_SECTION_HANDLE_BASE {
        let dir_fd = root_dir - WIN32_FD_HANDLE_BASE;
        if let Some(base_dir) = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.handles()
                .get(dir_fd)
                .and_then(|h| match h {
                    multitask::KernelHandle::RemoteVfs(r) => Some(String::from(r.path())),
                    multitask::KernelHandle::KernelVfs(k) => Some(String::from(k.path())),
                    _ => None,
                })
        })
        .flatten()
        {
            let trimmed = normalized.trim_start_matches('/');
            let base = base_dir.trim_end_matches('/');
            if trimmed.is_empty() {
                return (String::from(base), None);
            }
            if platform::is_drive_c_path(base) {
                return (format!("{base}/{}", trimmed.to_ascii_lowercase()), None);
            }
            let combined = format!("{base}/{trimmed}");
            let combined_lower = format!("{base}/{}", trimmed.to_ascii_lowercase());
            return (
                combined.clone(),
                (combined_lower != combined).then_some(combined_lower),
            );
        }
    }
    if !normalized.starts_with('/') {
        normalized.insert(0, '/');
    }
    let alt = format!(
        "{SYSTEM_IMAGE_ROOT}/System32/{}",
        normalized.trim_start_matches('/').to_ascii_lowercase()
    );
    (normalized, Some(alt))
}

/// Creates the directories of the published layout under the host root of
/// `C:` once (`layout::DRIVE_C_DIRS`, parents first).
fn ensure_win_c_tree() {
    use core::sync::atomic::{AtomicBool, Ordering};
    static INITIALIZED: AtomicBool = AtomicBool::new(false);
    if INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let Some(published) = platform::get() else {
        return;
    };
    const LINUX_EEXIST: i64 = 17;
    let root = String::from(published.drive_c());
    let mut ready = true;
    let mut dirs = vec![root.clone()];
    for template in layout::DRIVE_C_DIRS {
        let mut rel = String::new();
        // Writing into a `String` cannot fail.
        let _ = published.expand(template, &mut rel);
        dirs.push(format!("{root}/{rel}"));
    }
    for dir in &dirs {
        match vfs_meta::kernel_vfs_mkdir_path(dir, 0o755) {
            Ok(()) | Err(LINUX_EEXIST) => {}
            // The drive root is a mount point vfsd owns (`/partitions/C`); a
            // filesystem refuses to create its own root, so its existence is
            // what counts.
            Err(_) if *dir == root && vfs_meta::kernel_vfs_statx_path(dir).is_ok() => {}
            Err(errno) => {
                // One line per failed attempt: a `C:` that never becomes
                // usable otherwise shows only as unrelated "not found" errors.
                nucleus_core::debug::println_serialized(format_args!(
                    "WIN_C_TREE_FAIL errno={errno} dir={dir}"
                ));
                ready = false;
                break;
            }
        }
    }
    if ready {
        INITIALIZED.store(true, Ordering::Release);
    }
}

pub(super) fn translate_dos_path(dos_path: &str) -> (String, Option<String>) {
    let drive_c = platform::drive_c();
    let lower = dos_path.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("c:/") {
        let orig_rest = &dos_path[3..];
        let trimmed = orig_rest.trim_start_matches('/');
        if trimmed.eq_ignore_ascii_case("windows/system32") {
            return (format!("{SYSTEM_IMAGE_ROOT}/System32"), None);
        }
        if rest.starts_with("windows/system32/") {
            let file_tail = &orig_rest["windows/system32/".len()..];
            let primary = format!("{SYSTEM_IMAGE_ROOT}/System32/{file_tail}");
            let lower_path = format!(
                "{SYSTEM_IMAGE_ROOT}/System32/{}",
                file_tail.to_ascii_lowercase()
            );
            return (
                primary.clone(),
                (lower_path != primary).then_some(lower_path),
            );
        }
        if trimmed.is_empty() {
            return (drive_c, None);
        }
        let writable = format!("{drive_c}/{}", trimmed.to_ascii_lowercase());
        if rest.starts_with("windows/")
            && !rest.starts_with("windows/temp")
            && !trimmed.eq_ignore_ascii_case("windows")
        {
            let tail = &orig_rest["windows/".len()..];
            let ro_alt = format!("{SYSTEM_IMAGE_ROOT}/{}", tail.to_ascii_lowercase());
            return (writable, Some(ro_alt));
        }
        return (writable, None);
    }
    if lower == "c:" {
        return (drive_c, None);
    }
    if lower.starts_with("z:/") {
        let orig_rest = &dos_path[2..];
        return (String::from(orig_rest), None);
    }
    // `D:` and later: the partitions vfsd mounts under `/partitions/<X>`. Which
    // volume a letter names is vfsd's decision; the kernel only rewrites the
    // syntax. FAT folds case itself, so the tail keeps the caller's spelling.
    if let Some((letter, tail)) = drive_letter_split(dos_path) {
        let root = layout::DRIVES_ROOT;
        let upper = letter.to_ascii_uppercase();
        let tail = tail.trim_start_matches('/');
        return (
            if tail.is_empty() { format!("{root}/{upper}") } else { format!("{root}/{upper}/{tail}") },
            None,
        );
    }
    let prefixed = format!("/{}", dos_path.trim_start_matches('/'));
    (prefixed, None)
}

/// `(lower-case letter, rest)` of a DOS path that starts with `X:` followed by
/// the end of the path or a `/`.
fn drive_letter_split(dos_path: &str) -> Option<(char, &str)> {
    let bytes = dos_path.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes.len() > 2 && bytes[2] != b'/' {
        return None;
    }
    Some((char::from(bytes[0].to_ascii_lowercase()), &dos_path[2..]))
}

fn translate_systemroot_subpath(tail: &str) -> (String, Option<String>) {
    let drive_c = platform::drive_c();
    let clean = tail.trim_start_matches('/');
    let lower = clean.to_ascii_lowercase();
    if lower == "system32" {
        return (format!("{SYSTEM_IMAGE_ROOT}/System32"), None);
    }
    if lower.starts_with("system32/") {
        let rest = &clean["system32/".len()..];
        let primary = format!("{SYSTEM_IMAGE_ROOT}/System32/{rest}");
        let lower_path = format!("{SYSTEM_IMAGE_ROOT}/System32/{}", rest.to_ascii_lowercase());
        return (
            primary.clone(),
            (lower_path != primary).then_some(lower_path),
        );
    }
    if clean.is_empty() {
        return (
            format!("{drive_c}/windows"),
            Some(String::from(SYSTEM_IMAGE_ROOT)),
        );
    }
    let writable = format!("{drive_c}/windows/{lower}");
    if lower == "temp" || lower.starts_with("temp/") {
        return (writable, None);
    }
    (writable, Some(format!("{SYSTEM_IMAGE_ROOT}/{lower}")))
}

pub(super) fn map_win32_file_handle(handle: u64) -> Option<u64> {
    match handle {
        HANDLE_STDIN | STDIN_RAW_PSEUDO | STDIN_32_PSEUDO => Some(0),
        HANDLE_STDOUT | STDOUT_RAW_PSEUDO | STDOUT_32_PSEUDO => Some(1),
        HANDLE_STDERR | STDERR_RAW_PSEUDO | STDERR_32_PSEUDO => Some(2),
        h if h >= WIN32_FD_HANDLE_BASE && h < WIN32_SECTION_HANDLE_BASE => {
            Some(h - WIN32_FD_HANDLE_BASE)
        }
        _ => None,
    }
}

fn nt_read_or_write_file(
    frame: &SyscallFrame,
    is_write: bool,
    buffer_ptr: u64,
    length: u64,
) -> u64 {
    let (file_handle, event_handle) = (frame.r10, frame.rdx);
    let io_status_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let byte_offset_ptr = read_stack_arg(frame, 7).unwrap_or(0);

    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let offset = if byte_offset_ptr != 0 {
        match usermem::read_current_user_struct::<i64>(byte_offset_ptr) {
            Ok(v) if v >= 0 => Some(v as u64),
            Ok(_) => None,
            Err(_) => return STATUS_INVALID_PARAMETER,
        }
    } else {
        None
    };

    let io_res = if is_write {
        vfs_socket::kernel_vfs_write_user(fd, buffer_ptr, length, offset)
    } else {
        vfs_socket::kernel_vfs_read_user(fd, buffer_ptr, length, offset)
    };
    if event_handle >= WIN32_EVENT_HANDLE_BASE && event_handle < WIN32_MUTANT_HANDLE_BASE {
        let _ = sync::nt_modify_event(event_handle, 0, true, false);
    }
    match io_res {
        Ok(0) if !is_write && length > 0 => {
            write_io_status(io_status_ptr, STATUS_END_OF_FILE, 0);
            STATUS_END_OF_FILE
        }
        Ok(bytes) => {
            write_io_status(io_status_ptr, STATUS_SUCCESS, bytes);
            STATUS_SUCCESS
        }
        Err(errno) => {
            let status = linux_errno_to_ntstatus(errno);
            // Unknown errnos all become STATUS_OBJECT_PATH_NOT_FOUND; the log
            // line is the only place the real cause survives.
            nucleus_core::debug::println_serialized(format_args!(
                "WIN_RW_FAIL write={is_write} errno={errno} status={status:#x} len={length}"
            ));
            write_io_status(io_status_ptr, status, 0);
            status
        }
    }
}

fn nt_close(handle: u64) -> u64 {
    if matches!(
        handle,
        HANDLE_CURRENT_PROCESS
            | HANDLE_CURRENT_THREAD
            | HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
            | STDIN_RAW_PSEUDO
            | STDOUT_RAW_PSEUDO
            | STDERR_RAW_PSEUDO
            | STDIN_32_PSEUDO
            | STDOUT_32_PSEUDO
            | STDERR_32_PSEUDO
    ) {
        return STATUS_SUCCESS;
    }
    if token::is_token_handle(handle) {
        return token::close_token(handle);
    }
    if net_socket::is_afd_handle(handle) || net_socket::is_nsi_handle(handle) {
        return net_socket::close_afd_or_nsi_handle(handle);
    }
    if handle >= WIN32_SECTION_HANDLE_BASE && handle < WIN32_EVENT_HANDLE_BASE {
        let removed_fd = multitask::with_current_user_process_state_mut(|_, _, st| {
            let secs = &mut st.win32_objects_mut().sections;
            let idx = secs.iter().position(|s| s.handle == handle)?;
            Some(secs.remove(idx).fd)
        })
        .flatten();
        return match removed_fd {
            Some(Some(fd)) => {
                let _ = vfs_socket::syscall_linux_vfs_close(fd);
                STATUS_SUCCESS
            }
            Some(None) => STATUS_SUCCESS,
            None => STATUS_INVALID_HANDLE,
        };
    }
    if handle >= WIN32_JOB_HANDLE_BASE && handle < WIN32_KEY_HANDLE_BASE {
        let closed_job_id = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            let idx = objs.jobs.iter().position(|j| j.handle == handle)?;
            Some(objs.jobs.remove(idx).job_id)
        })
        .flatten();
        return match closed_job_id {
            Some(job_id) => {
                job::release_job_handle_ref(job_id);
                STATUS_SUCCESS
            }
            None => STATUS_INVALID_HANDLE,
        };
    }
    if handle >= WIN32_EVENT_HANDLE_BASE && handle < WIN32_HANDLE_ALLOCATED_END {
        let removed = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            if handle < WIN32_THREAD_HANDLE_BASE {
                sync::close_sync_handle(objs, handle)?;
            } else if handle < WIN32_PROCESS_HANDLE_BASE {
                let idx = objs.threads.iter().position(|t| t.handle == handle)?;
                let closed = objs.threads.remove(idx);
                if !objs.threads.iter().any(|t| t.tid == closed.tid) {
                    objs.thread_exit_codes.remove(&closed.tid);
                }
            } else if handle < WIN32_JOB_HANDLE_BASE {
                let idx = objs.processes.iter().position(|p| p.handle == handle)?;
                objs.processes.remove(idx);
            } else if handle < WIN32_KEY_HANDLE_BASE {
                return None;
            } else if handle < WIN32_OBJ_DIR_HANDLE_BASE {
                let idx = objs.keys.iter().position(|k| k.handle == handle)?;
                objs.keys.remove(idx);
            } else if handle < WIN32_SYMLINK_HANDLE_BASE {
                let idx = objs.obj_dirs.iter().position(|d| d.handle == handle)?;
                objs.obj_dirs.remove(idx);
            } else if handle < WIN32_AFD_HANDLE_BASE {
                let idx = objs.symlinks.iter().position(|s| s.handle == handle)?;
                objs.symlinks.remove(idx);
            } else {
                return None;
            }
            Some(())
        })
        .flatten();
        return if removed.is_some() {
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        };
    }
    if let Some(fd) = map_win32_file_handle(handle) {
        let delete_target = take_delete_on_close_target(fd);
        release_all_file_range_locks_for_fd(current_win32_pid(), fd);
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            objs.dir_cursors.retain(|c| c.fd != fd);
            objs.dir_paths.retain(|(f, _)| *f != fd);
        });
        return if vfs_socket::kernel_vfs_result(vfs_socket::syscall_linux_vfs_close(fd)).is_ok() {
            if let Some((path, is_dir)) = delete_target {
                let flags = if is_dir {
                    linux_abi::AT_REMOVEDIR as u64
                } else {
                    0
                };
                let _ = vfs_meta::kernel_vfs_unlink_path(&path, flags);
            }
            STATUS_SUCCESS
        } else {
            STATUS_INVALID_HANDLE
        };
    }
    STATUS_INVALID_HANDLE
}

fn nt_duplicate_object(frame: &SyscallFrame) -> u64 {
    let (src_proc, src_handle, dst_proc, dst_handle_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    if src_proc != HANDLE_CURRENT_PROCESS || dst_proc != HANDLE_CURRENT_PROCESS {
        return STATUS_INVALID_HANDLE;
    }
    if dst_handle_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if matches!(
        src_handle,
        HANDLE_CURRENT_PROCESS
            | HANDLE_CURRENT_THREAD
            | HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
    ) {
        return write_user_u64(dst_handle_ptr, src_handle);
    }
    if let Some(fd) = map_win32_file_handle(src_handle) {
        return match vfs_socket::kernel_vfs_dup(fd) {
            Ok(new_fd) => write_user_u64(dst_handle_ptr, WIN32_FD_HANDLE_BASE + new_fd),
            Err(errno) => linux_errno_to_ntstatus(errno),
        };
    }
    if src_handle >= WIN32_SECTION_HANDLE_BASE && src_handle < WIN32_EVENT_HANDLE_BASE {
        let cloned = multitask::with_current_user_process_state_mut(|_, _, st| {
            let obj = st
                .win32_objects()
                .sections
                .iter()
                .find(|s| s.handle == src_handle)?
                .clone();
            Some(obj)
        })
        .flatten();
        let Some(mut obj) = cloned else {
            return STATUS_INVALID_HANDLE;
        };
        if let Some(fd) = obj.fd {
            match vfs_socket::kernel_vfs_dup(fd) {
                Ok(new_fd) => obj.fd = Some(new_fd),
                Err(errno) => return linux_errno_to_ntstatus(errno),
            }
        }
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            let h = WIN32_SECTION_HANDLE_BASE + objs.next_section_seq + 1;
            objs.next_section_seq += 1;
            obj.handle = h;
            objs.sections.push(obj);
            h
        });
        return match new_h {
            Some(h) => write_user_u64(dst_handle_ptr, h),
            None => STATUS_NO_MEMORY,
        };
    }
    if src_handle >= WIN32_JOB_HANDLE_BASE && src_handle < WIN32_KEY_HANDLE_BASE {
        let Some(job_id) = job::resolve_job_id(src_handle) else {
            return STATUS_INVALID_HANDLE;
        };
        if !job::retain_job_handle_ref(job_id) {
            return STATUS_INVALID_HANDLE;
        }
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            objs.next_job_seq = objs.next_job_seq.saturating_add(1);
            let h = WIN32_JOB_HANDLE_BASE + objs.next_job_seq;
            objs.jobs.push(crate::user::process_state::Win32JobHandleObject { handle: h, job_id });
            h
        });
        let Some(h) = new_h else {
            job::release_job_handle_ref(job_id);
            return STATUS_NO_MEMORY;
        };
        if write_user_u64(dst_handle_ptr, h) != STATUS_SUCCESS {
            let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
                let objs = st.win32_objects_mut();
                if let Some(pos) = objs.jobs.iter().position(|j| j.handle == h) {
                    objs.jobs.remove(pos);
                }
            });
            job::release_job_handle_ref(job_id);
            return STATUS_INVALID_PARAMETER;
        }
        return STATUS_SUCCESS;
    }
    if src_handle >= WIN32_EVENT_HANDLE_BASE && src_handle < WIN32_AFD_HANDLE_BASE {
        let new_h = multitask::with_current_user_process_state_mut(|_, _, st| {
            let objs = st.win32_objects_mut();
            if src_handle < WIN32_THREAD_HANDLE_BASE {
                sync::duplicate_sync_handle(objs, src_handle)
            } else if src_handle < WIN32_PROCESS_HANDLE_BASE {
                let mut obj = objs.threads.iter().find(|t| t.handle == src_handle)?.clone();
                let h = WIN32_THREAD_HANDLE_BASE + objs.next_thread_seq + 1;
                objs.next_thread_seq += 1;
                obj.handle = h;
                objs.threads.push(obj);
                Some(h)
            } else if src_handle < WIN32_JOB_HANDLE_BASE {
                let mut obj = objs.processes.iter().find(|p| p.handle == src_handle)?.clone();
                let h = WIN32_PROCESS_HANDLE_BASE + objs.next_process_seq + 1;
                objs.next_process_seq += 1;
                obj.handle = h;
                objs.processes.push(obj);
                Some(h)
            } else if src_handle < WIN32_KEY_HANDLE_BASE {
                None
            } else if src_handle < WIN32_OBJ_DIR_HANDLE_BASE {
                let mut obj = objs.keys.iter().find(|k| k.handle == src_handle)?.clone();
                let h = WIN32_KEY_HANDLE_BASE + objs.next_key_seq + 1;
                objs.next_key_seq += 1;
                obj.handle = h;
                objs.keys.push(obj);
                Some(h)
            } else if src_handle < WIN32_SYMLINK_HANDLE_BASE {
                let mut obj = objs.obj_dirs.iter().find(|d| d.handle == src_handle)?.clone();
                let h = WIN32_OBJ_DIR_HANDLE_BASE + objs.next_obj_dir_seq + 1;
                objs.next_obj_dir_seq += 1;
                obj.handle = h;
                objs.obj_dirs.push(obj);
                Some(h)
            } else {
                let mut obj = objs.symlinks.iter().find(|s| s.handle == src_handle)?.clone();
                let h = WIN32_SYMLINK_HANDLE_BASE + objs.next_symlink_seq + 1;
                objs.next_symlink_seq += 1;
                obj.handle = h;
                objs.symlinks.push(obj);
                Some(h)
            }
        })
        .flatten();
        return match new_h {
            Some(h) => write_user_u64(dst_handle_ptr, h),
            None => STATUS_INVALID_HANDLE,
        };
    }
    let _ = WIN32_NSI_HANDLE_BASE;
    STATUS_INVALID_HANDLE
}

/// 100 ns ticks since 1601 for a Linux timestamp.
fn timespec_to_filetime(ts: &linux_abi::LinuxTimespec) -> i64 {
    ts.tv_sec
        .saturating_mul(10_000_000)
        .saturating_add(ts.tv_nsec / 100)
        .saturating_add(FILE_EPOCH_BIAS_100NS)
}

/// What `FileAllInformation` reports about an open file.
struct FileAllInfo {
    times: [i64; 4], // creation, last access, last write, change
    attributes: u32,
    allocation_size: i64,
    end_of_file: i64,
    links: u32,
    directory: bool,
    index_number: i64,
    position: i64,
}

/// `FILE_ALL_INFORMATION` without a name: Basic (0), Standard (40), Internal
/// (64), Ea (72), Access (76), Position (80), Mode (88), Alignment (92), then a
/// `FILE_NAME_INFORMATION` (96) whose length is zero. The executive keeps no
/// path per open file, so the name part stays empty.
fn encode_file_all_information(info: &FileAllInfo) -> [u8; 104] {
    let mut out = [0_u8; 104];
    for (index, time) in info.times.iter().enumerate() {
        out[index * 8..index * 8 + 8].copy_from_slice(&time.to_le_bytes());
    }
    out[32..36].copy_from_slice(&info.attributes.to_le_bytes());
    out[40..48].copy_from_slice(&info.allocation_size.to_le_bytes());
    out[48..56].copy_from_slice(&info.end_of_file.to_le_bytes());
    out[56..60].copy_from_slice(&info.links.to_le_bytes());
    out[61] = u8::from(info.directory);
    out[64..72].copy_from_slice(&info.index_number.to_le_bytes());
    // EaInformation (72) stays zero.
    out[76..80].copy_from_slice(&0x001f_01ff_u32.to_le_bytes()); // FILE_ALL_ACCESS
    out[80..88].copy_from_slice(&info.position.to_le_bytes());
    out[88..92].copy_from_slice(&0x20_u32.to_le_bytes()); // FILE_SYNCHRONOUS_IO_NONALERT
    // AlignmentInformation (92) is FILE_BYTE_ALIGNMENT, zero.
    out
}

fn nt_query_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 30 /* FileCompletionInformation */ && net_socket::is_afd_handle(file_handle) {
        if length < 16 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let stat = match vfs_meta::kernel_vfs_fstat(fd) {
        Ok(stat) => stat,
        Err(_) if fd <= 2 && multitask::current_user_snapshot().is_some_and(|s| s.console_session().raw() != 0) => {
            let mut stat = linux_abi::LinuxStat::default();
            stat.st_mode = 0o020_666;
            stat.st_nlink = 1;
            stat
        }
        Err(_) => return STATUS_INVALID_HANDLE,
    };
    let is_dir = ((stat.st_mode & 0o170_000) == 0o040_000) as u8;
    let file_size = stat.st_size.max(0);
    let alloc_size = file_size.min(i64::MAX - 4095).saturating_add(4095) & !4095;
    let mtime = timespec_to_filetime(&stat.st_mtim);
    let atime = timespec_to_filetime(&stat.st_atim);
    let ctime = timespec_to_filetime(&stat.st_ctim);
    let file_attributes: u32 = if is_dir != 0 { 0x10 } else { 0x80 };

    match info_class {
        4 /* FileBasicInformation */ => {
            if (length as usize) < size_of::<FileBasicInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileBasicInformation64 {
                creation_time: mtime,
                last_access_time: atime,
                last_write_time: mtime,
                change_time: ctime,
                file_attributes: if is_dir != 0 { 0x10 } else { 0x80 },
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileBasicInformation64>() as u64);
            STATUS_SUCCESS
        }
        5 /* FileStandardInformation */ => {
            if (length as usize) < size_of::<FileStandardInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileStandardInformation64 {
                allocation_size: alloc_size,
                end_of_file: file_size,
                number_of_links: 1,
                delete_pending: 0,
                directory: is_dir,
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileStandardInformation64>() as u64);
            STATUS_SUCCESS
        }
        14 /* FilePositionInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let pos = vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                0,
                linux_abi::SEEK_CUR,
            ))
            .unwrap_or(0) as i64;
            let status = write_user_i64(info_ptr, pos);
            if status == STATUS_SUCCESS {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            }
            status
        }
        34 /* FileNetworkOpenInformation */ => {
            if (length as usize) < size_of::<FileNetworkOpenInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = FileNetworkOpenInformation64 {
                creation_time: mtime,
                last_access_time: atime,
                last_write_time: mtime,
                change_time: ctime,
                allocation_size: alloc_size,
                end_of_file: file_size,
                file_attributes,
                _pad: 0,
            };
            if usermem::write_current_user_struct(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, size_of::<FileNetworkOpenInformation64>() as u64);
            STATUS_SUCCESS
        }
        18 /* FileAllInformation */ => {
            if length < 96 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let position = vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                0,
                linux_abi::SEEK_CUR,
            ))
            .unwrap_or(0) as i64;
            let bytes = encode_file_all_information(&FileAllInfo {
                times: [mtime, atime, mtime, ctime],
                attributes: file_attributes,
                allocation_size: alloc_size,
                end_of_file: file_size,
                links: stat.st_nlink.clamp(1, u64::from(u32::MAX)) as u32,
                directory: is_dir != 0,
                index_number: stat.st_ino as i64,
                position,
            });
            let written = (length as usize).min(bytes.len());
            if usermem::write_current_user_bytes(info_ptr, &bytes[..written]).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, written as u64);
            STATUS_SUCCESS
        }
        7 /* FileEaInformation */ | 8 /* FileAccessInformation */ | 16 /* FileModeInformation */
        | 17 /* FileAlignmentInformation */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let value: u32 = match info_class {
                8 => 0x001f_01ff, // FILE_ALL_ACCESS
                16 => 0x20,       // FILE_SYNCHRONOUS_IO_NONALERT
                _ => 0,           // no EAs; byte alignment
            };
            if usermem::write_current_user_bytes(info_ptr, &value.to_le_bytes()).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 4);
            STATUS_SUCCESS
        }
        6 /* FileInternalInformation: LARGE_INTEGER IndexNumber */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let status = write_user_i64(info_ptr, stat.st_ino as i64);
            if status == STATUS_SUCCESS {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            }
            status
        }
        35 /* FileAttributeTagInformation: FileAttributes, ReparseTag */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut info = [0_u8; 8];
            info[0..4].copy_from_slice(&file_attributes.to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            STATUS_SUCCESS
        }
        59 /* FileIdInformation: VolumeSerialNumber, 128-bit FileId */ => {
            if length < 24 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut info = [0_u8; 24];
            info[0..8].copy_from_slice(&(stat.st_dev as u64).to_le_bytes());
            info[8..16].copy_from_slice(&(stat.st_ino as u64).to_le_bytes());
            if usermem::write_current_user_bytes(info_ptr, &info).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 24);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

static DELETE_ON_CLOSE_FDS: spin::Mutex<Vec<(u64, u64)>> = spin::Mutex::new(Vec::new());

pub(super) fn current_win32_pid() -> u64 {
    multitask::current_user_snapshot()
        .map(|s| s.process_id())
        .unwrap_or(0)
}

fn set_delete_on_close_fd(fd: u64, delete: bool) {
    let pid = current_win32_pid();
    let mut guard = DELETE_ON_CLOSE_FDS.lock();
    guard.retain(|&(p, f)| !(p == pid && f == fd));
    if delete {
        guard.push((pid, fd));
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Win32FileRangeLock {
    path: String,
    pid: u64,
    fd: u64,
    start: u64,
    end: u64,
    exclusive: bool,
}

static FILE_RANGE_LOCKS: spin::Mutex<Vec<Win32FileRangeLock>> = spin::Mutex::new(Vec::new());

fn acquire_file_range_lock(
    path: &str,
    pid: u64,
    fd: u64,
    start: u64,
    length: u64,
    exclusive: bool,
) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    let end = start.saturating_add(length);
    let mut guard = FILE_RANGE_LOCKS.lock();
    let conflict = guard.iter().any(|lock| {
        lock.path == path
            && (lock.pid != pid || lock.fd != fd)
            && (exclusive || lock.exclusive)
            && lock.start < end
            && start < lock.end
    });
    if conflict {
        return Err(0xC000_0055); // STATUS_LOCK_NOT_GRANTED
    }
    guard.retain(|lock| !(lock.pid == pid && lock.fd == fd && lock.start == start && lock.end == end));
    guard.push(Win32FileRangeLock {
        path: String::from(path),
        pid,
        fd,
        start,
        end,
        exclusive,
    });
    Ok(())
}

fn release_file_range_lock(pid: u64, fd: u64, start: u64, length: u64) -> Result<(), u64> {
    if length == 0 {
        return Ok(());
    }
    let end = start.saturating_add(length);
    let mut guard = FILE_RANGE_LOCKS.lock();
    let Some(idx) = guard
        .iter()
        .position(|lock| lock.pid == pid && lock.fd == fd && lock.start == start && lock.end == end)
    else {
        return Err(0xC000_007E); // STATUS_RANGE_NOT_LOCKED
    };
    guard.remove(idx);
    Ok(())
}

fn release_all_file_range_locks_for_fd(pid: u64, fd: u64) {
    FILE_RANGE_LOCKS
        .lock()
        .retain(|lock| !(lock.pid == pid && lock.fd == fd));
}

fn nt_lock_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, event_handle) = (frame.r10, frame.rdx);
    let io_status_ptr = read_stack_arg(frame, 4).unwrap_or(0);
    let byte_offset_ptr = read_stack_arg(frame, 5).unwrap_or(0);
    let length_ptr = read_stack_arg(frame, 6).unwrap_or(0);
    let exclusive = read_stack_arg(frame, 9).unwrap_or(0) != 0;
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    let Some((path, _)) = current_vfs_path_and_is_dir(fd) else {
        return STATUS_INVALID_HANDLE;
    };
    if byte_offset_ptr == 0 || length_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(offset) = usermem::read_current_user_struct::<i64>(byte_offset_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(length) = usermem::read_current_user_struct::<i64>(length_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if offset < 0 || length < 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let status = match acquire_file_range_lock(
        &path,
        current_win32_pid(),
        fd,
        offset as u64,
        length as u64,
        exclusive,
    ) {
        Ok(()) => {
            if event_handle >= WIN32_EVENT_HANDLE_BASE && event_handle < WIN32_MUTANT_HANDLE_BASE {
                let _ = sync::nt_modify_event(event_handle, 0, true, false);
            }
            STATUS_SUCCESS
        }
        Err(status) => status,
    };
    write_io_status(io_status_ptr, status, 0);
    status
}

fn nt_unlock_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, byte_offset_ptr, length_ptr) =
        (frame.r10, frame.rdx, frame.r8, frame.r9);
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    if byte_offset_ptr == 0 || length_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok(offset) = usermem::read_current_user_struct::<i64>(byte_offset_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(length) = usermem::read_current_user_struct::<i64>(length_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    if offset < 0 || length < 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let status = match release_file_range_lock(current_win32_pid(), fd, offset as u64, length as u64) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status,
    };
    write_io_status(io_status_ptr, status, 0);
    status
}

fn nt_lock_or_unlock_virtual_memory(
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

/// Drops every delete-on-close mark of an exiting process. A process that
/// exits without closing the marked descriptor (or is killed) never reaches
/// `take_delete_on_close_target`, so its entries would otherwise accumulate.
pub(super) fn forget_delete_on_close_process(pid: u64) {
    DELETE_ON_CLOSE_FDS.lock().retain(|&(p, _)| p != pid);
    FILE_RANGE_LOCKS.lock().retain(|lock| lock.pid != pid);
}

fn current_vfs_path_and_is_dir(fd: u64) -> Option<(String, bool)> {
    let path = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.handles().get(fd).and_then(|h| match h {
            multitask::KernelHandle::RemoteVfs(r) => Some(String::from(r.path())),
            multitask::KernelHandle::KernelVfs(k) => Some(String::from(k.path())),
            _ => None,
        })
    })
    .flatten()?;
    let is_dir = vfs_meta::kernel_vfs_fstat(fd)
        .is_ok_and(|stat| (stat.st_mode & 0o170_000) == 0o040_000);
    Some((path, is_dir))
}

fn take_delete_on_close_target(fd: u64) -> Option<(String, bool)> {
    let pid = current_win32_pid();
    let marked = {
        let mut guard = DELETE_ON_CLOSE_FDS.lock();
        let pos = guard.iter().position(|&(p, f)| p == pid && f == fd);
        if let Some(idx) = pos {
            guard.remove(idx);
            true
        } else {
            false
        }
    };
    if !marked {
        return None;
    }
    current_vfs_path_and_is_dir(fd)
}

fn nt_flush_buffers_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr) = (frame.r10, frame.rdx);
    if matches!(
        file_handle,
        HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
            | STDIN_RAW_PSEUDO
            | STDOUT_RAW_PSEUDO
            | STDERR_RAW_PSEUDO
            | STDIN_32_PSEUDO
            | STDOUT_32_PSEUDO
            | STDERR_32_PSEUDO
    ) {
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    match vfs_socket::kernel_vfs_result(vfs_socket::syscall_linux_vfs_fsync(fd)) {
        Ok(_) => {
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        Err(e) => linux_errno_to_ntstatus(e),
    }
}

fn parse_file_rename_info(bytes: &[u8]) -> Option<(bool, u64, String)> {
    if bytes.len() < 20 {
        return None;
    }
    let replace_if_exists = bytes[0] != 0;
    let root_dir = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    let name_len = u32::from_le_bytes(bytes[16..20].try_into().ok()?) as usize;
    if name_len == 0 || name_len % 2 != 0 || 20usize.checked_add(name_len)? > bytes.len() {
        return None;
    }
    let mut u16s = Vec::with_capacity(name_len / 2);
    for chunk in bytes[20..20 + name_len].chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    let name = String::from_utf16_lossy(&u16s);
    Some((replace_if_exists, root_dir, name))
}

fn resolve_rename_target_posix(old_path: &str, root_dir: u64, raw_name: &str) -> String {
    let trimmed = raw_name.trim_matches('\0');
    let normalized = trimmed.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    if root_dir == 0
        && !lower.starts_with("/??/")
        && !lower.starts_with("/dosdevices/")
        && !lower.starts_with("/systemroot")
        && !normalized.starts_with('/')
        && !(normalized.len() >= 2 && normalized.as_bytes()[1] == b':')
    {
        let rel = if platform::is_drive_c_path(old_path) {
            normalized.to_ascii_lowercase()
        } else {
            normalized
        };
        let parent = old_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        if parent.is_empty() {
            format!("/{rel}")
        } else {
            format!("{parent}/{rel}")
        }
    } else {
        resolve_nt_path_to_posix(root_dir, trimmed).0
    }
}

fn nt_set_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 30 /* FileCompletionInformation */ && net_socket::is_afd_handle(file_handle) {
        if length < 16 {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
        return STATUS_SUCCESS;
    }
    let Some(fd) = map_win32_file_handle(file_handle) else {
        return STATUS_INVALID_HANDLE;
    };
    match info_class {
        10 /* FileRenameInformation */ => {
            if info_ptr == 0 || length < 20 || length > 4096 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut buf = alloc::vec![0u8; length as usize];
            if usermem::copy_from_current_user_exact(info_ptr, &mut buf).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            let Some((replace_if_exists, root_dir, raw_name)) = parse_file_rename_info(&buf) else {
                return STATUS_INVALID_PARAMETER;
            };
            let Some((old_path, _)) = current_vfs_path_and_is_dir(fd) else {
                return STATUS_INVALID_HANDLE;
            };
            let new_path = resolve_rename_target_posix(&old_path, root_dir, &raw_name);
            let flags = if replace_if_exists {
                0
            } else {
                linux_abi::RENAME_NOREPLACE as u64
            };
            match vfs_meta::kernel_vfs_rename_paths(&old_path, &new_path, flags) {
                Ok(()) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        13 /* FileDispositionInformation */ => {
            if info_ptr == 0 || length < 1 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(delete_file) = usermem::read_current_user_struct::<u8>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if current_vfs_path_and_is_dir(fd).is_none() {
                return STATUS_INVALID_HANDLE;
            }
            set_delete_on_close_fd(fd, delete_file != 0);
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        14 /* FilePositionInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(pos) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if pos < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            match vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_lseek(
                fd,
                pos,
                linux_abi::SEEK_SET,
            )) {
                Ok(_) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        19 /* FileEndOfFileInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(eof) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if eof < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            match vfs_socket::kernel_vfs_result(vfs_meta::syscall_linux_vfs_ftruncate(
                fd,
                eof as u64,
            )) {
                Ok(_) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        20 /* FileAllocationInformation */ => {
            if length < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(alloc_size) = usermem::read_current_user_struct::<i64>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if alloc_size < 0 {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        4 /* FileBasicInformation */ => {
            if (length as usize) < size_of::<FileBasicInformation64>() {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(info) = usermem::read_current_user_struct::<FileBasicInformation64>(info_ptr)
            else {
                return STATUS_INVALID_PARAMETER;
            };
            // Zero and -1 mean "leave unchanged". The VFS stores no creation time
            // or DOS attribute bits, so those fields are accepted but not kept.
            let to_unix = |ft: i64| -> Option<(i64, u32)> {
                if ft == 0 || ft == -1 {
                    return None;
                }
                let since_unix = ft.saturating_sub(FILE_EPOCH_BIAS_100NS);
                Some((
                    since_unix.div_euclid(10_000_000),
                    (since_unix.rem_euclid(10_000_000) as u32) * 100,
                ))
            };
            let atime = to_unix(info.last_access_time);
            let mtime = to_unix(info.last_write_time);
            if atime.is_none() && mtime.is_none() {
                write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                return STATUS_SUCCESS;
            }
            match super::super::linux::service_ops::file_ops::vfs_set_fd_times(fd, atime, mtime) {
                Ok(()) => {
                    write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
                    STATUS_SUCCESS
                }
                Err(e) => linux_errno_to_ntstatus(e),
            }
        }
        16 /* FileModeInformation */ | 41 /* FileIoCompletionNotificationInformation */ => {
            // Both only tune completion behaviour; every operation here completes
            // synchronously, so there is no per-handle state to update.
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        64 /* FileDispositionInformationEx */ => {
            if length < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let Ok(flags) = usermem::read_current_user_struct::<u32>(info_ptr) else {
                return STATUS_INVALID_PARAMETER;
            };
            if current_vfs_path_and_is_dir(fd).is_none() {
                return STATUS_INVALID_HANDLE;
            }
            set_delete_on_close_fd(fd, flags & 1 != 0);
            write_io_status(io_status_ptr, STATUS_SUCCESS, 0);
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_INFO_CLASS,
    }
}

/// `FILE_FS_VOLUME_INFORMATION` with an empty label: creation time, serial,
/// label length, `SupportsObjects`.
fn encode_file_fs_volume_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 24] {
    let mut out = [0_u8; 24];
    let serial = (statfs.f_fsid[0] as u32) ^ (statfs.f_fsid[1] as u32);
    out[8..12].copy_from_slice(&serial.to_le_bytes());
    out
}

/// `FILE_FS_FULL_SIZE_INFORMATION`: total, caller-available and actually
/// available allocation units, then sectors per unit and bytes per sector.
fn encode_file_fs_full_size_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 32] {
    let bsize = statfs.f_bsize.max(512) as u64;
    let bytes_per_sector = 512_u32;
    let sectors_per_unit = (bsize / u64::from(bytes_per_sector)).max(1) as u32;
    let mut out = [0_u8; 32];
    out[0..8].copy_from_slice(&statfs.f_blocks.to_le_bytes());
    out[8..16].copy_from_slice(&statfs.f_bavail.to_le_bytes());
    out[16..24].copy_from_slice(&statfs.f_bfree.to_le_bytes());
    out[24..28].copy_from_slice(&sectors_per_unit.to_le_bytes());
    out[28..32].copy_from_slice(&bytes_per_sector.to_le_bytes());
    out
}

fn encode_file_fs_size_info(statfs: &rustos_user_abi::syscall::VfsStatFsWire) -> [u8; 24] {
    let bsize = statfs.f_bsize.max(512) as u64;
    let bytes_per_sector = 512_u32;
    let sectors_per_unit = (bsize / u64::from(bytes_per_sector)).max(1) as u32;
    let mut out = [0_u8; 24];
    out[0..8].copy_from_slice(&statfs.f_blocks.to_le_bytes());
    out[8..16].copy_from_slice(&statfs.f_bavail.to_le_bytes());
    out[16..20].copy_from_slice(&sectors_per_unit.to_le_bytes());
    out[20..24].copy_from_slice(&bytes_per_sector.to_le_bytes());
    out
}

fn encode_file_fs_attribute_info(
    statfs: &rustos_user_abi::syscall::VfsStatFsWire,
    max_len: usize,
) -> Result<(Vec<u8>, bool), u64> {
    if max_len < 12 {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    const MSDOS_SUPER_MAGIC: i64 = 0x4d44;
    let (fs_name, attrs): (&str, u32) = if statfs.f_type == MSDOS_SUPER_MAGIC {
        ("FAT32", 0x0000_0006) // FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
    } else {
        ("VFS", 0x0000_0007) // FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK
    };
    let name_bytes_len = fs_name.len() * 2;
    let max_comp = if statfs.f_namelen > 0 {
        statfs.f_namelen.min(i32::MAX as i64) as i32
    } else {
        255
    };
    let total_needed = 12 + name_bytes_len;
    let copy_len = total_needed.min(max_len);
    let mut out = alloc::vec![0_u8; copy_len];
    out[0..4].copy_from_slice(&attrs.to_le_bytes());
    out[4..8].copy_from_slice(&max_comp.to_le_bytes());
    out[8..12].copy_from_slice(&(name_bytes_len as u32).to_le_bytes());
    let mut idx = 12;
    for ch in fs_name.encode_utf16() {
        let le = ch.to_le_bytes();
        if idx + 2 <= copy_len {
            out[idx..idx + 2].copy_from_slice(&le);
            idx += 2;
        } else {
            break;
        }
    }
    Ok((out, copy_len < total_needed))
}

fn nt_query_volume_information_file(frame: &SyscallFrame) -> u64 {
    let (file_handle, io_status_ptr, info_ptr, length) = (
        frame.r10,
        frame.rdx,
        frame.r8,
        (frame.r9 as u32) as u64,
    );
    let info_class = (read_stack_arg(frame, 4).unwrap_or(0) as u32) as u64;
    if info_class == 4 /* FileFsDeviceInformation */ && length >= 8 {
        let is_console_or_char = map_win32_file_handle(file_handle).is_some_and(|fd| {
            // A regular file or directory cannot be a character device.
            // This common GetFileType query does not need fresh VFS metadata.
            if matches!(
                vfs_meta::kernel_vfs_remote_kind(fd),
                Some(multitask::RemoteVfsHandleKind::File | multitask::RemoteVfsHandleKind::Directory)
            ) {
                return false;
            }
            match vfs_meta::kernel_vfs_fstat(fd) {
                Ok(stat) => (stat.st_mode & 0o170_000) == 0o020_000,
                Err(_) => {
                    fd <= 2
                        && multitask::current_user_snapshot()
                            .is_some_and(|s| s.console_session().raw() != 0)
                }
            }
        });
        let (device_type, characteristics) = if is_console_or_char {
            (0x0000_0050_u32 /* FILE_DEVICE_CONSOLE */, 0_u32)
        } else {
            (0x0000_0008_u32 /* FILE_DEVICE_DISK_FILE_SYSTEM: what GetDriveType maps to DRIVE_FIXED */, 0x20_u32 /* FILE_DEVICE_IS_MOUNTED */)
        };
        let dev_info = [device_type, characteristics];
        let bytes: [u8; 8] = unsafe { core::mem::transmute(dev_info) };
        if usermem::write_current_user_bytes(info_ptr, &bytes).is_ok() {
            write_io_status(io_status_ptr, STATUS_SUCCESS, 8);
            return STATUS_SUCCESS;
        }
        return STATUS_INVALID_PARAMETER;
    }
    if matches!(info_class, 1 /* FileFsVolumeInformation */ | 7 /* FileFsFullSizeInformation */) {
        let statfs = match map_win32_file_handle(file_handle) {
            Some(fd) => vfs_meta::kernel_vfs_fstatfs(fd),
            None => return STATUS_INVALID_HANDLE,
        };
        let statfs = match statfs {
            Ok(s) => s,
            Err(e) => return linux_errno_to_ntstatus(e),
        };
        let bytes = if info_class == 1 {
            encode_file_fs_volume_info(&statfs).to_vec()
        } else {
            encode_file_fs_full_size_info(&statfs).to_vec()
        };
        // Volume information has a variable-length label tail; the fixed part
        // alone is the minimum a caller must offer.
        let minimum = if info_class == 1 { 18 } else { bytes.len() };
        if (length as usize) < minimum {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        let written = (length as usize).min(bytes.len());
        if usermem::write_current_user_bytes(info_ptr, &bytes[..written]).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        write_io_status(io_status_ptr, STATUS_SUCCESS, written as u64);
        return STATUS_SUCCESS;
    }
    if matches!(info_class, 3 /* FileFsSizeInformation */ | 5 /* FileFsAttributeInformation */) {
        let statfs = match map_win32_file_handle(file_handle) {
            Some(fd) => vfs_meta::kernel_vfs_fstatfs(fd),
            None => return STATUS_INVALID_HANDLE,
        };
        let statfs = match statfs {
            Ok(s) => s,
            Err(e) => return linux_errno_to_ntstatus(e),
        };
        if info_class == 3 {
            if length < 24 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let bytes = encode_file_fs_size_info(&statfs);
            if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
                return STATUS_INVALID_PARAMETER;
            }
            write_io_status(io_status_ptr, STATUS_SUCCESS, 24);
            return STATUS_SUCCESS;
        }
        let (bytes, overflow) = match encode_file_fs_attribute_info(&statfs, length as usize) {
            Ok(res) => res,
            Err(status) => return status,
        };
        let written = bytes.len() as u64;
        if usermem::write_current_user_bytes(info_ptr, &bytes).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
        let status = if overflow {
            rustos_user_abi::windows::STATUS_BUFFER_OVERFLOW
        } else {
            STATUS_SUCCESS
        };
        write_io_status(io_status_ptr, status, written);
        return status;
    }
    STATUS_INVALID_INFO_CLASS
}

fn nt_query_attributes_file(oa_ptr: u64, info_ptr: u64, full: bool) -> u64 {
    if oa_ptr == 0 || info_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Ok((primary, fallback)) = resolve_object_attributes_posix_path(oa_ptr) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if platform::is_drive_c_path(&primary) {
        ensure_win_c_tree();
    }
    let statx = vfs_meta::kernel_vfs_statx_path(&primary).or_else(|_| {
        if let Some(alt) = fallback.as_deref() {
            vfs_meta::kernel_vfs_statx_path(alt)
        } else {
            Err(1)
        }
    });
    let Ok(st) = statx else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let is_dir = (st.stx_mode & 0o170_000) == 0o040_000;
    let mtime = st
        .stx_mtime
        .tv_sec
        .saturating_mul(10_000_000)
        .saturating_add(FILE_EPOCH_BIAS_100NS);
    let attrs = if is_dir { 0x10 } else { 0x80 };
    if full {
        let info = FileNetworkOpenInformation64 {
            creation_time: mtime,
            last_access_time: mtime,
            last_write_time: mtime,
            change_time: mtime,
            allocation_size: (st.stx_size.min(i64::MAX as u64 - 4095) as i64 + 4095) & !4095,
            end_of_file: st.stx_size.min(i64::MAX as u64) as i64,
            file_attributes: attrs,
            _pad: 0,
        };
        if usermem::write_current_user_struct(info_ptr, &info).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    } else {
        let info = FileBasicInformation64 {
            creation_time: mtime,
            last_access_time: mtime,
            last_write_time: mtime,
            change_time: mtime,
            file_attributes: attrs,
            _pad: 0,
        };
        if usermem::write_current_user_struct(info_ptr, &info).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

fn nt_create_section(frame: &SyscallFrame) -> u64 {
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

struct ParsedPeHeader {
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
struct PeSectionHeader {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
}

fn parse_pe64_headers(hdr: &[u8]) -> Option<ParsedPeHeader> {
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

fn nt_query_section(frame: &SyscallFrame) -> u64 {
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

fn win32_prot_is_rwx(protect: u64) -> bool {
    matches!(
        protect & 0xff,
        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

/// Atomically claims `[base, base + mapped_len)` in `win32_objects().vmas` before
/// performing VFS/library-cache I/O outside `ProcessStateLock`.
fn reserve_win32_view_range(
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

fn rollback_win32_view_range(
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

fn ensure_win32_committed_anonymous_vma_or_eager(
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
fn fill_section_window(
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

fn stream_fd_into_user_range(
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
fn map_win32_file_slice_shared_or_stream(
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
                    crate::library_cache::note_lazy_map(aliased_here);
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

fn nt_map_view_of_section(frame: &SyscallFrame, is_ex: bool) -> u64 {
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
    if win32_protect & PAGE_GUARD != 0 {
        let _ = multitask::update_guard_pages_for_process(pid, base, base + mapped_len, true);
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

    let _ = write_user_u64(base_ptr, base);
    let _ = write_user_u64(view_size_ptr, mapped_len);
    STATUS_SUCCESS
}

/// Returns a shared memfd backing descriptor `fd` when present (`Memfd` or a
/// writable `KernelVfs` `TmpFs` file promoted in-place via `ensure_shared_memfd`).
fn current_process_memfd(fd: u64) -> Option<multitask::MemfdHandle> {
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

struct SharedViewRequest {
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
fn map_shared_memfd_view(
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

fn map_pe_image_section(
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

fn nt_unmap_view_of_section(proc_handle: u64, base_addr: u64) -> u64 {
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

fn nt_are_mapped_files_the_same(addr1: u64, addr2: u64) -> u64 {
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

fn map_nls_file_readonly(path: &str) -> Result<(u64, usize), u64> {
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

fn nt_initialize_nls_files(addr_ptr: u64, lcid_ptr: u64, size_ptr: u64) -> u64 {
    if addr_ptr == 0 || lcid_ptr == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // No published platform profile means no locale: refuse before mapping.
    let lcid = match super::platform::lcid() {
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

fn nt_get_nls_section_ptr(frame: &SyscallFrame) -> u64 {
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

fn nt_query_system_information(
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
            let Some(platform) = super::platform::get() else {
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
            let Some(platform) = super::platform::get() else {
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

fn push_smbios_struct(out: &mut Vec<u8>, body: &[u8], strings: &[&str]) {
    out.extend_from_slice(body);
    if strings.is_empty() {
        out.push(0);
    } else {
        for s in strings {
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
    }
    out.push(0);
}

fn build_rsmb_firmware_table() -> Vec<u8> {
    let mut table = Vec::with_capacity(256);
    // Type 0: BIOS Information (length 0x18)
    let mut bios = [0_u8; 0x18];
    bios[0] = 0; // Type 0
    bios[1] = 0x18;
    bios[2..4].copy_from_slice(&0x0000_u16.to_le_bytes());
    bios[4] = 1; // vendor string 1
    bios[5] = 2; // version string 2
    bios[6..8].copy_from_slice(&0xE800_u16.to_le_bytes());
    bios[8] = 3; // release date string 3
    bios[0x14] = 1; // system_bios_major_release
    bios[0x15] = 0; // system_bios_minor_release
    bios[0x16] = 1; // ec_firmware_major_release
    bios[0x17] = 0; // ec_firmware_minor_release
    push_smbios_struct(&mut table, &bios, &["RustOS", "1.0", "01/01/2026"]);

    // Type 1: System Information (length 0x1b, with non-0xff UUID)
    let mut sys = [0_u8; 0x1b];
    sys[0] = 1; // Type 1
    sys[1] = 0x1b;
    sys[2..4].copy_from_slice(&0x0001_u16.to_le_bytes());
    sys[4] = 1; // manufacturer
    sys[5] = 2; // product
    sys[6] = 3; // version
    sys[7] = 4; // serial
    sys[8..24].copy_from_slice(&[
        0x52, 0x55, 0x53, 0x54, 0x4f, 0x53, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ]);
    push_smbios_struct(
        &mut table,
        &sys,
        &["RustOS", "RustOS PC", "1.0", "RUSTOS-SYS-0001"],
    );

    // Type 2: Baseboard Information (length 0x08)
    let mut board = [0_u8; 8];
    board[0] = 2; // Type 2
    board[1] = 8;
    board[2..4].copy_from_slice(&0x0002_u16.to_le_bytes());
    board[4] = 1; // vendor
    board[5] = 2; // product
    board[6] = 3; // version
    board[7] = 4; // serial
    push_smbios_struct(
        &mut table,
        &board,
        &["RustOS", "VirtualBoard", "1.0", "RUSTOS-MB-0001"],
    );

    // Type 127: End of Table
    push_smbios_struct(&mut table, &[127, 4, 0x7f, 0x00], &[]);

    let table_len = table.len() as u32;
    let mut out = Vec::with_capacity(8 + table.len());
    out.push(0); // Used20CallingMethod
    out.push(2); // SMBIOSMajorVersion
    out.push(7); // SMBIOSMinorVersion
    out.push(0); // DmiRevision
    out.extend_from_slice(&table_len.to_le_bytes());
    out.extend_from_slice(&table);
    out
}

fn nt_query_firmware_table_information(buf_ptr: u64, buf_len: u64, ret_len_ptr: u64) -> u64 {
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
    let payload = if action == 0 {
        vec![0_u8; 4]
    } else if action == 1 {
        build_rsmb_firmware_table()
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
    if usermem::write_current_user_bytes(buf_ptr + HEADER_SIZE, &payload).is_err() {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

fn nt_query_system_information_ex(frame: &SyscallFrame, online_mask: u64) -> u64 {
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
fn write_info_class_result(info_ptr: u64, length: u64, ret_len_ptr: u64, bytes: &[u8]) -> u64 {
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
fn read_user_wide_cstr(ptr: u64, max_units: usize) -> Option<Vec<u16>> {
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
fn unicode_string_result(base: u64, text: &[u16]) -> Vec<u8> {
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
fn process_vm_counters(length: u64) -> Option<Vec<u8>> {
    let (virtual_size, committed) = multitask::with_current_user_process_state_mut(|_, _, st| {
        st.win32_objects().vmas.iter().fold((0_u64, 0_u64), |(total, committed), view| {
            (
                total + view.size,
                committed + if view.state == MEM_COMMIT as u32 { view.size } else { 0 },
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

fn nt_query_information_process(frame: &SyscallFrame) -> u64 {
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
            let bytes = drive_map::encode_device_map(drive_map::mounted_drive_map());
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

fn nt_set_information_process(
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
        let Ok(reserve_size) = read_user_u64(info_ptr + info_off) else {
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
        if write_user_u64(info_ptr + info_off + 16, stack_base) != STATUS_SUCCESS {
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

fn nt_query_information_thread(frame: &SyscallFrame) -> u64 {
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

fn nt_set_information_thread(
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
fn zero_tls_cell(index: u32) -> u64 {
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
            teb + TEB_TLS_SLOTS + u64::from(index) * 8
        } else {
            let Ok(expansion) = read_user_u64(teb + TEB_TLS_EXPANSION_SLOTS) else {
                continue;
            };
            if expansion == 0 {
                continue;
            }
            expansion + u64::from(index - 64) * 8
        };
        if usermem::write_current_user_bytes(slot, &0_u64.to_le_bytes()).is_err() {
            return STATUS_INVALID_PARAMETER;
        }
    }
    STATUS_SUCCESS
}

fn nt_terminate_process(proc_handle: u64, exit_status: u64) -> u64 {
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
            super::super::linux::record_linux_process_termination(pid, code as i32);
            multitask::exit_current_user_process()
        }
        job::terminate_foreign_process(pid, exit_status);
        return STATUS_SUCCESS;
    }
    STATUS_INVALID_HANDLE
}

fn nt_terminate_thread(thread_handle: u64, exit_status: u64) -> u64 {
    let record_exit_code = |tid: u64| {
        let _ = multitask::with_current_user_process_state_mut(|_, _, st| {
            st.win32_objects_mut().thread_exit_codes.insert(tid, exit_status as u32);
        });
    };
    if thread_handle == 0 {
        if let (Some(pid), Some(tid)) = (
            multitask::current_user_process_id(),
            multitask::current_user_thread_id(),
        ) {
            record_exit_code(tid);
            sync::notify_task_exited(pid, tid, false);
        }
        multitask::exit_current_user_task();
    }
    if let Some(tid) = process_thread::resolve_thread_id(thread_handle) {
        let cur_tid = multitask::current_user_thread_id().unwrap_or(0);
        if tid == cur_tid {
            record_exit_code(tid);
            if let Some(pid) = multitask::current_user_process_id() {
                sync::notify_task_exited(pid, tid, false);
            }
            multitask::exit_current_user_task();
        }
    }
    STATUS_INVALID_HANDLE
}

/// The coarsest and finest timer resolution (100 ns units) a process can ask
/// for, and the default: Windows' 15.625 ms tick down to 0.5 ms.
const TIMER_RESOLUTION_COARSEST: u32 = 156_250;
const TIMER_RESOLUTION_FINEST: u32 = 5_000;

/// `NtQueryTimerResolution(Min, Max, Current)` and
/// `NtSetTimerResolution(Desired, Set, Actual)`. Sleeps and timers here are
/// armed against the monotonic clock rather than a periodic tick, so a request
/// only needs to be remembered and reported back.
fn nt_timer_resolution(frame: &SyscallFrame, set: bool) -> u64 {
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
fn nt_cancel_io_file(frame: &SyscallFrame, ex: bool) -> u64 {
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

fn nt_delay_execution(alertable: u64, interval_ptr: u64) -> u64 {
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

pub(super) fn current_filetime_100ns() -> i64 {
    let ts = process_time::realtime_timespec();
    FILE_EPOCH_BIAS_100NS
        .saturating_add(ts.tv_sec.saturating_mul(10_000_000))
        .saturating_add(ts.tv_nsec / 100)
}

fn nt_query_performance_counter(counter_ptr: u64, freq_ptr: u64) -> u64 {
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

pub(super) fn nt_continue(frame: &mut SyscallFrame, context_ptr: u64) -> u64 {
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

pub(super) fn linux_errno_to_ntstatus(errno: i64) -> u64 {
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

fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

fn read_unaligned<T: Copy>(bytes: &[u8]) -> T {
    assert!(bytes.len() >= size_of::<T>());
    unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{encode_two_path_payload, decode_two_path_payload, VfsStatFsWire};

    #[test]
    fn section_window_joins_short_reads_and_excludes_the_stale_tail() {
        let mut buf = [0xff; 8];
        let got = super::fill_section_window(9, &mut buf, |at, out| {
            let n = (14 - at).min(2) as usize;
            out[..n].fill(at as u8);
            Ok(n)
        }).unwrap();
        assert_eq!(&buf[..got], &[9, 9, 11, 11, 13]);
        assert!(super::fill_section_window(0, &mut buf, |_, _| Ok(9)).is_err());
        assert!(super::fill_section_window(0, &mut buf, |_, _| Err(5)).is_err());
    }

    #[test]
    fn win32_va_search_starts_at_the_admitted_edge_in_both_directions() {
        for (top_down, expected) in [
            (false, paging::USER_SPACE_BASE),
            (true, paging::USER_SPACE_END_EXCLUSIVE - WIN32_ALLOCATION_GRANULARITY),
        ] {
            let mut probes = 0;
            let selected = search_win32_va(PAGE_SIZE, top_down, |start, end| {
                probes += 1;
                assert_eq!(start, expected);
                assert_eq!(end, expected + PAGE_SIZE);
                Ok(None)
            });
            assert_eq!(selected, Some(expected));
            assert_eq!(probes, 1);
        }
        let aperture = paging::USER_SPACE_END_EXCLUSIVE - paging::USER_SPACE_BASE;
        assert_eq!(
            search_win32_va(aperture, true, |_, end| {
                assert_eq!(end, paging::USER_SPACE_END_EXCLUSIVE);
                Ok(None)
            }),
            Some(paging::USER_SPACE_BASE)
        );
        for len in [0, PAGE_SIZE - 1, aperture + PAGE_SIZE] {
            assert_eq!(
                search_win32_va(len, false, |_, _| panic!("invalid span must not probe")),
                None
            );
        }
    }

    #[test]
    fn win32_va_search_skips_reserved_spans_and_independent_mapped_leaves() {
        let granule = WIN32_ALLOCATION_GRANULARITY;
        let offset = 8192 * granule;
        let low = paging::USER_SPACE_BASE;
        let high = paging::USER_SPACE_END_EXCLUSIVE;
        let lower_leaf = low + offset + PAGE_SIZE;
        let upper_leaf = high - offset - 2 * PAGE_SIZE;
        for (top_down, reservation, leaf, expected) in [
            (false, low..low + offset, lower_leaf, low + offset + granule),
            (true, high - offset..high, upper_leaf, high - offset - 2 * granule),
        ] {
            let mut probes = 0;
            let selected = search_win32_va(granule, top_down, |start, end| {
                probes += 1;
                if start < reservation.end && end > reservation.start {
                    Ok(Some(reservation.clone()))
                } else if (start..end).contains(&leaf) {
                    Ok(Some(leaf..leaf + PAGE_SIZE))
                } else {
                    Ok(None)
                }
            });
            assert_eq!(selected, Some(expected));
            assert_eq!(probes, 3);
        }
    }

    #[test]
    fn win32_va_search_stops_on_a_page_table_error() {
        let mut probes = 0;
        let selected = search_win32_va(PAGE_SIZE, false, |_, _| {
            probes += 1;
            Err(paging::AddressSpaceError::NotMapped)
        });
        assert_eq!(selected, None);
        assert_eq!(probes, 1);
    }

    #[test]
    fn exiting_process_drops_only_its_own_delete_on_close_marks() {
        const EXITING: u64 = 0x7e57_0001;
        const OTHER: u64 = 0x7e57_0002;
        {
            let mut marks = DELETE_ON_CLOSE_FDS.lock();
            marks.extend([(EXITING, 3), (EXITING, 4), (OTHER, 3)]);
        }
        forget_delete_on_close_process(EXITING);
        let marks = DELETE_ON_CLOSE_FDS.lock();
        assert!(marks.iter().all(|&(pid, _)| pid != EXITING));
        assert!(marks.contains(&(OTHER, 3)));
        drop(marks);
        forget_delete_on_close_process(OTHER);
    }

    #[test]
    fn encode_two_path_payload_roundtrip_and_bounds() {
        let mut buf = [0u8; 512];
        let len = encode_two_path_payload(b"/tmp/old.txt", b"/tmp/new.txt", &mut buf)
            .expect("should encode two short paths");
        assert_eq!(len, 4 + 12 + 12);
        let (first, second) = decode_two_path_payload(&buf[..len]).expect("should decode");
        assert_eq!(first, b"/tmp/old.txt");
        assert_eq!(second, b"/tmp/new.txt");

        let mut small = [0u8; 10];
        assert!(encode_two_path_payload(b"/tmp/a", b"/tmp/b", &mut small).is_none());
    }

    #[test]
    fn parse_file_rename_info_and_resolve_target() {
        let name: Vec<u16> = "renamed.txt".encode_utf16().collect();
        let name_bytes_len = name.len() * 2;
        let mut buf = vec![0u8; 20 + name_bytes_len];
        buf[0] = 1; // ReplaceIfExists = TRUE
        buf[8..16].copy_from_slice(&0u64.to_le_bytes());
        buf[16..20].copy_from_slice(&(name_bytes_len as u32).to_le_bytes());
        for (i, ch) in name.iter().enumerate() {
            buf[20 + i * 2..22 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        let (replace, root_dir, parsed) = parse_file_rename_info(&buf).expect("valid rename info");
        assert!(replace);
        assert_eq!(root_dir, 0);
        assert_eq!(parsed, "renamed.txt");
        assert_eq!(
            resolve_rename_target_posix("/partitions/C/dir/old.txt", root_dir, &parsed),
            "/partitions/C/dir/renamed.txt"
        );
    }

    #[test]
    fn encode_volume_size_and_attribute_info() {
        let statfs = VfsStatFsWire {
            f_type: 0x4d44, // MSDOS_SUPER_MAGIC
            f_bsize: 4096,
            f_blocks: 1024,
            f_bfree: 512,
            f_bavail: 500,
            f_namelen: 255,
            f_frsize: 4096,
            ..Default::default()
        };
        let size_bytes = encode_file_fs_size_info(&statfs);
        assert_eq!(u64::from_le_bytes(size_bytes[0..8].try_into().unwrap()), 1024);
        assert_eq!(u64::from_le_bytes(size_bytes[8..16].try_into().unwrap()), 500);
        assert_eq!(u32::from_le_bytes(size_bytes[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(size_bytes[20..24].try_into().unwrap()), 512);

        let (attr_bytes, overflow) =
            encode_file_fs_attribute_info(&statfs, 64).expect("attribute info");
        assert!(!overflow);
        assert_eq!(u32::from_le_bytes(attr_bytes[0..4].try_into().unwrap()), 6);
        assert_eq!(i32::from_le_bytes(attr_bytes[4..8].try_into().unwrap()), 255);
        assert_eq!(u32::from_le_bytes(attr_bytes[8..12].try_into().unwrap()), 10);
        assert_eq!(attr_bytes.len(), 22);
    }

    #[test]
    fn desired_access_wants_write_includes_generic_all() {
        assert!(nt_desired_access_wants_write(0x1000_0000)); // GENERIC_ALL
        assert!(nt_desired_access_wants_write(0x4000_0000)); // GENERIC_WRITE
        assert!(nt_desired_access_wants_write(0x0000_0002)); // FILE_WRITE_DATA
        assert!(nt_desired_access_wants_write(0x0000_0004)); // FILE_APPEND_DATA
        assert!(nt_desired_access_wants_write(0x0001_0000)); // DELETE
        assert!(!nt_desired_access_wants_write(0x8000_0000)); // GENERIC_READ
        assert!(!nt_desired_access_wants_write(0x0000_0001)); // FILE_READ_DATA
    }

    #[test]
    fn translate_dos_path_routes_writable_c_paths_to_the_published_root_and_keeps_system32_ro() {
        let shipped = platform_profile::parse_text(include_str!(
            "../../../../../../assets/ui/bundle/ui.conf"
        ))
        .expect("shipped ui.conf parses")
        .to_windows()
        .expect("shipped platform is representable");
        // Identical republication is accepted, so tests may share the slot.
        platform::publish(shipped).expect("shipped platform publishes");
        let root = shipped.drive_c();
        let user = shipped.user().to_ascii_lowercase();
        assert_eq!(
            translate_dos_path("c:/windows/system32/kernel32.dll"),
            (format!("{SYSTEM_IMAGE_ROOT}/System32/kernel32.dll"), None)
        );
        assert_eq!(
            translate_dos_path(&format!("c:/users/{user}/AppData/Local/Kakao/KakaoTalk/pref.ini")),
            (format!("{root}/users/{user}/appdata/local/kakao/kakaotalk/pref.ini"), None)
        );
        assert_eq!(
            translate_dos_path("C:/ProgramData/Kakao"),
            (format!("{root}/programdata/kakao"), None)
        );
        assert_eq!(
            translate_dos_path("C:/windows/temp/test.tmp"),
            (format!("{root}/windows/temp/test.tmp"), None)
        );
        assert_eq!(
            translate_dos_path("C:/windows/win.ini"),
            (format!("{root}/windows/win.ini"), Some(format!("{SYSTEM_IMAGE_ROOT}/win.ini")))
        );
        assert_eq!(translate_dos_path("C:"), (String::from(root), None));
        assert_eq!(
            resolve_rename_target_posix(
                &format!("{root}/users/{user}/appdata/local/pref.tmp"),
                0,
                "Pref.ini"
            ),
            format!("{root}/users/{user}/appdata/local/pref.ini")
        );
        assert!(platform::is_drive_c_path(root));
        assert!(platform::is_drive_c_path(&format!("{root}/x")));
        assert!(!platform::is_drive_c_path(&format!("{root}x")));
    }

    #[test]
    fn later_drive_letters_map_to_the_vfsd_drive_namespace() {
        assert_eq!(translate_dos_path("d:/Games/save.dat"), (String::from("/partitions/D/Games/save.dat"), None));
        assert_eq!(translate_dos_path("E:"), (String::from("/partitions/E"), None));
        assert_eq!(translate_dos_path("e:/"), (String::from("/partitions/E"), None));
        // `Z:` stays the POSIX root; a relative name that merely starts like a
        // drive ("d:file") is not a drive-rooted path.
        assert_eq!(translate_dos_path("z:/etc/passwd"), (String::from("/etc/passwd"), None));
        assert_eq!(translate_dos_path("d:file"), (String::from("/d:file"), None));
        assert_eq!(drive_letter_split("9:/x"), None);
        assert_eq!(drive_letter_split("dd:/x"), None);
    }

    #[test]
    fn build_rsmb_firmware_table_is_well_formed() {
        let rsmb = build_rsmb_firmware_table();
        assert!(rsmb.len() > 8);
        let declared_len = u32::from_le_bytes(rsmb[4..8].try_into().unwrap()) as usize;
        assert_eq!(declared_len + 8, rsmb.len());
        assert_eq!(rsmb[8], 0); // Type 0 BIOS
        assert_eq!(rsmb[9], 0x18);
        assert_eq!(&rsmb[rsmb.len() - 6..], &[127, 4, 0x7f, 0x00, 0, 0]);
    }

    #[test]
    fn file_range_locks_track_shared_exclusive_and_cleanup() {
        const PID1: u64 = 900_001;
        const PID2: u64 = 900_002;
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID1, 3, 0, 10, false), Ok(()));
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID2, 4, 0, 10, false), Ok(()));
        assert_eq!(
            acquire_file_range_lock("/tmp/lock.db", PID2, 5, 5, 4, true),
            Err(0xC000_0055)
        );
        assert_eq!(release_file_range_lock(PID2, 4, 0, 10), Ok(()));
        assert_eq!(
            acquire_file_range_lock("/tmp/lock.db", PID1, 3, 0, 10, true),
            Ok(())
        );
        assert_eq!(
            acquire_file_range_lock("/tmp/lock.db", PID2, 5, 0, 10, false),
            Err(0xC000_0055)
        );
        forget_delete_on_close_process(PID1);
        assert_eq!(acquire_file_range_lock("/tmp/lock.db", PID2, 5, 0, 10, true), Ok(()));
        forget_delete_on_close_process(PID2);
    }

    #[test]
    fn file_all_information_places_each_part_at_its_offset() {
        let bytes = encode_file_all_information(&FileAllInfo {
            times: [1, 2, 3, 4],
            attributes: 0x10,
            allocation_size: 8192,
            end_of_file: 5000,
            links: 3,
            directory: true,
            index_number: 77,
            position: 9,
        });
        let at = |offset: usize| i64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        assert_eq!((at(0), at(8), at(16), at(24)), (1, 2, 3, 4));
        assert_eq!(u32::from_le_bytes(bytes[32..36].try_into().unwrap()), 0x10);
        assert_eq!((at(40), at(48)), (8192, 5000));
        assert_eq!(u32::from_le_bytes(bytes[56..60].try_into().unwrap()), 3);
        assert_eq!(bytes[61], 1, "Directory");
        assert_eq!((at(64), at(80)), (77, 9));
        assert_eq!(u32::from_le_bytes(bytes[96..100].try_into().unwrap()), 0, "empty name");
    }

    #[test]
    fn volume_information_encoders_follow_the_windows_layouts() {
        let statfs = rustos_user_abi::syscall::VfsStatFsWire {
            f_bsize: 4096,
            f_blocks: 1000,
            f_bfree: 400,
            f_bavail: 300,
            f_fsid: [0x1234, 0x10000],
            ..Default::default()
        };
        let full = encode_file_fs_full_size_info(&statfs);
        assert_eq!(u64::from_le_bytes(full[0..8].try_into().unwrap()), 1000);
        assert_eq!(u64::from_le_bytes(full[8..16].try_into().unwrap()), 300, "caller-available");
        assert_eq!(u64::from_le_bytes(full[16..24].try_into().unwrap()), 400, "actually available");
        assert_eq!(u32::from_le_bytes(full[24..28].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(full[28..32].try_into().unwrap()), 512);
        let volume = encode_file_fs_volume_info(&statfs);
        assert_eq!(u32::from_le_bytes(volume[8..12].try_into().unwrap()), 0x11234);
        assert_eq!(u32::from_le_bytes(volume[12..16].try_into().unwrap()), 0, "no label");
    }

    #[test]
    fn image_name_results_point_into_their_own_buffer() {
        let text: Vec<u16> = "C:\\a.exe".encode_utf16().collect();
        let bytes = unicode_string_result(0x5000, &text);
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]) as usize, text.len() * 2);
        assert_eq!(u16::from_le_bytes([bytes[2], bytes[3]]) as usize, text.len() * 2 + 2);
        assert_eq!(u64::from_le_bytes(bytes[8..16].try_into().unwrap()), 0x5010);
        assert_eq!(bytes.len(), 16 + text.len() * 2 + 2);
    }
}
