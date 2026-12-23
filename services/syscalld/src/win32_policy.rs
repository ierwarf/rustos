use rustos_user_abi::syscall::{
    win32_offload_policy, Win32OffloadPolicy, Win32SyscallOffloadRequest,
    Win32SyscallOffloadResponse,
};
use rustos_user_abi::win32_admission::{win32_static_admission, win32_validated_admission};
use rustos_user_abi::windows::{BOOL_FALSE, ERROR_INVALID_FUNCTION};

pub(crate) fn handle_win32_policy_request(
    request: &Win32SyscallOffloadRequest,
    response: &mut Win32SyscallOffloadResponse,
) {
    let denied = match win32_offload_policy(request.op) {
        Win32OffloadPolicy::Unconditional => Ok(()),
        Win32OffloadPolicy::Unknown => Err(ERROR_INVALID_FUNCTION),
        // The same pure admission functions the kernel evaluates inline.
        Win32OffloadPolicy::Static => win32_static_admission(request),
        Win32OffloadPolicy::Validated => win32_validated_admission(request),
    };
    if let Err(error) = denied {
        response.status = error;
        response.result = BOOL_FALSE;
    }
}
