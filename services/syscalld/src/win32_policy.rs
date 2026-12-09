use rustos_user_abi::syscall::{
    win32_offload_policy, Win32OffloadPolicy, Win32SyscallOffloadRequest,
    Win32SyscallOffloadResponse, SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_PROCESS_AFFINITY,
    SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION,
    SYSCALL_OFFLOAD_OP_WIN32_SET_PROCESS_AFFINITY, SYSCALL_OFFLOAD_OP_WIN32_SET_THREAD_AFFINITY,
};
use rustos_user_abi::win32_admission::win32_static_admission;
use rustos_user_abi::windows::{
    BOOL_FALSE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION, ERROR_INVALID_LEVEL,
    ERROR_INVALID_PARAMETER,
};

pub(crate) fn handle_request(
    request: &Win32SyscallOffloadRequest,
    response: &mut Win32SyscallOffloadResponse,
) {
    let denied = match win32_offload_policy(request.op) {
        Win32OffloadPolicy::Unconditional => Ok(()),
        Win32OffloadPolicy::Unknown => Err(ERROR_INVALID_FUNCTION),
        // The same function the kernel evaluates inline.
        Win32OffloadPolicy::Static => win32_static_admission(request),
        Win32OffloadPolicy::Validated => match request.op {
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_SYSTEM_INFORMATION => {
                validate_query_system_information(request)
            }
            SYSCALL_OFFLOAD_OP_WIN32_QUERY_PROCESS_AFFINITY => {
                validate_query_process_affinity(request)
            }
            SYSCALL_OFFLOAD_OP_WIN32_SET_PROCESS_AFFINITY => {
                validate_set_process_affinity(request)
            }
            SYSCALL_OFFLOAD_OP_WIN32_SET_THREAD_AFFINITY => validate_set_thread_affinity(request),
            SYSCALL_OFFLOAD_OP_WIN32_GET_CURRENT_PROCESSOR_NUMBER => {
                validate_get_current_processor_number(request)
            }
            // `win32_offload_policy` classified the op as validated but no
            // validator exists: refuse instead of admitting it.
            _ => Err(ERROR_INVALID_FUNCTION),
        },
    };
    if let Err(error) = denied {
        response.status = error;
        response.result = BOOL_FALSE;
    }
}

fn validate_query_process_affinity(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    syscalld::affinity_policy::admit_windows_query_process_affinity(request)
        .map(|_| ())
        .ok_or(ERROR_INVALID_PARAMETER)
}

fn validate_set_process_affinity(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    syscalld::affinity_policy::admit_windows_set_process_affinity(request)
        .map(|_| ())
        .ok_or(ERROR_INVALID_PARAMETER)
}

fn validate_set_thread_affinity(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    syscalld::affinity_policy::admit_windows_set_thread_affinity(request)
        .map(|_| ())
        .ok_or(ERROR_INVALID_PARAMETER)
}

fn validate_get_current_processor_number(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    if request.arg0 != 0 || request.arg1 != 0 || request.arg2 != 0 || request.arg3 != 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    syscalld::affinity_policy::admit_windows_online_mask(request)
        .map(|_| ())
        .ok_or(ERROR_INVALID_PARAMETER)
}

fn validate_query_system_information(request: &Win32SyscallOffloadRequest) -> Result<(), u32> {
    use syscalld::affinity_policy::WindowsTopologyError;

    syscalld::affinity_policy::admit_windows_basic_information(request)
        .map(|_| ())
        .map_err(|error| match error {
            WindowsTopologyError::InvalidClass => ERROR_INVALID_LEVEL,
            WindowsTopologyError::InvalidPointerOrStamp => ERROR_INVALID_PARAMETER,
            WindowsTopologyError::BufferTooSmall => ERROR_INSUFFICIENT_BUFFER,
        })
}
