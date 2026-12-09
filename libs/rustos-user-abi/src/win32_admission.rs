//! Request-shape admission for Win32 offload ops, evaluated by whichever side
//! asks. The checks are pure functions of the request (handle ranges, size
//! caps, flag sets), so they live next to `win32_offload_policy`: the kernel
//! runs them inline instead of paying a Ring0 -> `syscalld` -> Ring0 round trip
//! per file read or virtual-memory call, and `syscalld` runs the same code for
//! every request it does receive. An op cannot be checked differently on the two
//! sides because there is only one implementation.
//!
//! Anything that needs state (the online CPU mask stamp of the affinity ops, a
//! per-process decision) is not `Static`; it stays `Validated` in `syscalld`.

use crate::syscall::{
    Win32SyscallOffloadRequest, SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_CLOSE, SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE, SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY, SYSCALL_OFFLOAD_OP_WIN32_READ_FILE,
    SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE, SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE,
};
use crate::windows::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, HANDLE_CURRENT_PROCESS,
    HANDLE_CURRENT_THREAD, HANDLE_STDERR, HANDLE_STDIN, HANDLE_STDOUT, MEM_COMMIT, MEM_DECOMMIT,
    MEM_RELEASE, MEM_RESERVE, MEM_RESET, MEM_TOP_DOWN, MEM_WRITE_WATCH, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_NOCACHE, PAGE_READONLY, PAGE_READWRITE, PAGE_SIZE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
    WIN32_FD_HANDLE_BASE, WIN32_HANDLE_ALLOCATED_END, WIN32_SECTION_HANDLE_BASE,
};

const MAX_WIN32_IO_BYTES: u64 = 16 * 1024 * 1024;

/// Admits or refuses `request` for a `Win32OffloadPolicy::Static` op. The error
/// is the Win32 error code `syscalld` has always answered with. A non-static op
/// is refused, never admitted.
pub fn win32_static_admission(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    match request.op {
        SYSCALL_OFFLOAD_OP_WIN32_WRITE_FILE => validate_write_file(request),
        SYSCALL_OFFLOAD_OP_WIN32_READ_FILE => validate_read_file(request),
        SYSCALL_OFFLOAD_OP_WIN32_CLOSE => validate_close(request),
        SYSCALL_OFFLOAD_OP_WIN32_GET_CONSOLE_MODE => validate_get_console_mode(request),
        SYSCALL_OFFLOAD_OP_WIN32_SET_CONSOLE_MODE => validate_set_console_mode(request),
        SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY => validate_virtual_alloc(request),
        SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY => validate_virtual_free(request),
        SYSCALL_OFFLOAD_OP_WIN32_PROTECT_VIRTUAL_MEMORY => validate_virtual_protect(request),
        SYSCALL_OFFLOAD_OP_WIN32_QUERY_VIRTUAL_MEMORY => validate_virtual_query(request),
        _ => Err(ERROR_INVALID_FUNCTION),
    }
}

fn is_win32_fd_or_pseudo(handle: u64, std_handle: u64, raw32: u64, raw64: u64) -> bool {
    handle == std_handle
        || handle == raw32
        || handle == raw64
        || (WIN32_FD_HANDLE_BASE..WIN32_SECTION_HANDLE_BASE).contains(&handle)
}

fn validate_write_file(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if !is_win32_fd_or_pseudo(request.arg0, HANDLE_STDOUT, 0xffff_fff5, 0xffff_ffff_ffff_fff5)
        && !is_win32_fd_or_pseudo(request.arg0, HANDLE_STDERR, 0xffff_fff4, 0xffff_ffff_ffff_fff4)
    {
        return Err(ERROR_INVALID_HANDLE);
    }
    validate_console_io(request.arg1, request.arg2, request.arg4)
}

fn validate_read_file(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if !is_win32_fd_or_pseudo(request.arg0, HANDLE_STDIN, 0xffff_fff6, 0xffff_ffff_ffff_fff6) {
        return Err(ERROR_INVALID_HANDLE);
    }
    validate_console_io(request.arg1, request.arg2, request.arg4)
}

fn validate_console_io(buffer: u64, len: u64, overlapped: u64) -> Result<(), u32> {
    if overlapped != 0 || len > MAX_WIN32_IO_BYTES || (len != 0 && buffer == 0) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(())
}

fn validate_close(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if matches!(
        request.arg0,
        HANDLE_STDIN
            | HANDLE_STDOUT
            | HANDLE_STDERR
            | HANDLE_CURRENT_PROCESS
            | HANDLE_CURRENT_THREAD
            | 0xffff_fff6
            | 0xffff_fff5
            | 0xffff_fff4
            | 0xffff_ffff_ffff_fff6
            | 0xffff_ffff_ffff_fff5
            | 0xffff_ffff_ffff_fff4
    ) || (WIN32_FD_HANDLE_BASE..WIN32_HANDLE_ALLOCATED_END).contains(&request.arg0)
    {
        Ok(())
    } else {
        Err(ERROR_INVALID_HANDLE)
    }
}

fn validate_get_console_mode(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if !matches!(request.arg0, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR) {
        return Err(ERROR_INVALID_HANDLE);
    }
    if request.arg1 == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(())
}

fn validate_set_console_mode(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if matches!(request.arg0, HANDLE_STDIN | HANDLE_STDOUT | HANDLE_STDERR) {
        Ok(())
    } else {
        Err(ERROR_INVALID_HANDLE)
    }
}

fn validate_virtual_alloc(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    let allocation_type = request.arg2;
    let protect = request.arg3;
    let allowed = MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_RESET;
    if request.arg1 == 0
        || allocation_type & !allowed != 0
        || allocation_type & (MEM_COMMIT | MEM_RESERVE | MEM_RESET) == 0
        || (allocation_type & MEM_WRITE_WATCH != 0 && allocation_type & MEM_RESERVE == 0)
        || !valid_protect(protect)
        || request.arg0 != 0 && request.arg0 & (PAGE_SIZE - 1) != 0
    {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(())
}

fn validate_virtual_free(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if request.arg0 == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if (request.arg2 == MEM_RELEASE && request.arg1 == 0)
        || (request.arg2 == MEM_DECOMMIT && request.arg1 != 0)
    {
        Ok(())
    } else {
        Err(ERROR_INVALID_PARAMETER)
    }
}

fn validate_virtual_protect(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if request.arg0 == 0 || request.arg1 == 0 || !valid_protect(request.arg2) || request.arg3 == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(())
}

fn validate_virtual_query(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if request.arg1 == 0 || request.arg2 == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    Ok(())
}

fn valid_protect(protect: u64) -> bool {
    let base = protect & 0xff;
    let modifiers = protect & !0xff;
    if modifiers & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0 {
        return false;
    }
    if modifiers & PAGE_NOCACHE != 0 && modifiers & PAGE_WRITECOMBINE != 0 {
        return false;
    }
    if base == PAGE_NOACCESS && modifiers != 0 {
        return false;
    }
    matches!(
        base,
        PAGE_NOACCESS
            | PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{win32_offload_policy, Win32OffloadPolicy, WIN32_SYSCALL_OFFLOAD_ABI_VERSION};

    fn request(op: u16, args: [u64; 5]) -> Win32SyscallOffloadRequest {
        Win32SyscallOffloadRequest {
            version: WIN32_SYSCALL_OFFLOAD_ABI_VERSION,
            op,
            arg0: args[0],
            arg1: args[1],
            arg2: args[2],
            arg3: args[3],
            arg4: args[4],
            ..Win32SyscallOffloadRequest::default()
        }
    }

    #[test]
    fn every_static_op_has_a_validator_and_no_other_op_does() {
        for op in 0_u16..=200 {
            let admitted_as_function = win32_static_admission(&request(op, [0; 5]))
                != Err(ERROR_INVALID_FUNCTION);
            assert_eq!(
                win32_offload_policy(op) == Win32OffloadPolicy::Static,
                admitted_as_function,
                "op {op}"
            );
        }
    }

    #[test]
    fn file_reads_admit_file_handles_and_refuse_everything_else() {
        let file = WIN32_FD_HANDLE_BASE + 7;
        assert_eq!(
            win32_static_admission(&request(SYSCALL_OFFLOAD_OP_WIN32_READ_FILE, [file, 0x1000, 64, 0, 0])),
            Ok(())
        );
        assert_eq!(
            win32_static_admission(&request(SYSCALL_OFFLOAD_OP_WIN32_READ_FILE, [WIN32_SECTION_HANDLE_BASE, 0x1000, 64, 0, 0])),
            Err(ERROR_INVALID_HANDLE)
        );
        for args in [[file, 0, 64, 0, 0], [file, 0x1000, MAX_WIN32_IO_BYTES + 1, 0, 0], [file, 0x1000, 64, 0, 1]] {
            assert_eq!(
                win32_static_admission(&request(SYSCALL_OFFLOAD_OP_WIN32_READ_FILE, args)),
                Err(ERROR_INVALID_PARAMETER),
                "{args:x?}"
            );
        }
    }

    #[test]
    fn virtual_memory_shapes_match_what_syscalld_always_enforced() {
        let op = SYSCALL_OFFLOAD_OP_WIN32_ALLOC_VIRTUAL_MEMORY;
        assert_eq!(win32_static_admission(&request(op, [0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE, 0])), Ok(()));
        assert_eq!(win32_static_admission(&request(op, [1, 4096, MEM_COMMIT, PAGE_READWRITE, 0])), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(win32_static_admission(&request(op, [0, 4096, MEM_COMMIT, 0x1234, 0])), Err(ERROR_INVALID_PARAMETER));
        let free = SYSCALL_OFFLOAD_OP_WIN32_FREE_VIRTUAL_MEMORY;
        assert_eq!(win32_static_admission(&request(free, [0x10000, 0, MEM_RELEASE, 0, 0])), Ok(()));
        assert_eq!(win32_static_admission(&request(free, [0x10000, 4096, MEM_RELEASE, 0, 0])), Err(ERROR_INVALID_PARAMETER));
    }
}
