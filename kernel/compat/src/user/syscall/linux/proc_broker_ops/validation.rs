//! Process-broker capability gates, range checks, user-vector reads, and errnos.
//!
//! - **Owner:** `kernel-compat` enforces uniform input validation and error
//!   translation shared by spawn, prepare, exec, fork, and scheduling grants.
//! - **Boundary:** Every user pointer, string vector, TLS span, mapping flag,
//!   and claimed spawn requester is untrusted and validated before use.
//! - **Lifecycle:** Pure validation and bounded user-memory reads executed
//!   before acquiring broker registry locks or constructing address spaces.
//! - **Concurrency:** Lock-free helpers; live service-endpoint checks sample
//!   current IPC publications outside process-broker locks.
//! - **Failure:** Non-canonical, overflowing, NUL-containing, non-UTF-8, or
//!   unaligned inputs return explicit Linux errnos without partial effects.
//! - **Forbidden:** No silent truncation, no collapsing quota limits into
//!   `ESRCH`, no trusting stale spawn roles, and no panics on user input.
//! - **Evidence:** `loader-request-authority` and `proc_broker_ops/tests.rs`.

use super::*;

pub(super) struct ExecVectors {
    pub(super) exec_path: String,
    pub(super) argv: Vec<String>,
    pub(super) env: Vec<String>,
}

pub(super) fn read_exec_vectors(
    exec_path_ptr: u64,
    exec_path_len: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> LinuxResult<ExecVectors> {
    let exec_path = read_user_text(exec_path_ptr, exec_path_len)?;
    let argv = read_user_string_vector(
        argv_ptr,
        LOADER_SPAWN_MAX_ARG_COUNT,
        LOADER_SPAWN_ARG_BYTES,
    )?;
    let env = read_user_string_vector(
        envp_ptr,
        LOADER_SPAWN_MAX_ENV_COUNT,
        LOADER_SPAWN_ENV_BYTES,
    )?;
    Ok(ExecVectors {
        exec_path,
        argv,
        env,
    })
}

pub(super) fn current_process_can_load() -> bool {
    ipc_ops::current_process_has_service_capability(ServiceCapability::ProcessLoader)
}

/// Revalidate the original loader client at the terminal ring0 commit. This
/// closes the long image-load window: a service restart or revoke after
/// loaderd's admission check withdraws authority before any process is born.
pub(super) fn requester_owns_live_spawn_role(requester_pid: u64) -> bool {
    [IPC_SERVICE_ROOTD, IPC_SERVICE_INITD, IPC_SERVICE_SESSIOND]
        .into_iter()
        .any(|service_id| {
            loader_service_role_allows_operation(
                rustos_user_abi::syscall::LOADER_OP_SPAWN_EXEC,
                service_id,
            ) && ipc_ops::process_owns_live_service_endpoint(requester_pid, service_id)
        })
}

pub(super) fn current_process_can_policy() -> bool {
    ipc_ops::current_process_has_service_capability(ServiceCapability::LinuxSyscallPolicy)
}

pub(super) fn user_registers_to_task_registers(
    registers: RustosUserRegisters,
) -> multitask::UserTaskRegisters {
    multitask::UserTaskRegisters {
        rax: registers.rax,
        rbx: registers.rbx,
        rcx: registers.rcx,
        rdx: registers.rdx,
        rsi: registers.rsi,
        rdi: registers.rdi,
        rbp: registers.rbp,
        r8: registers.r8,
        r9: registers.r9,
        r10: registers.r10,
        r11: registers.r11,
        r12: registers.r12,
        r13: registers.r13,
        r14: registers.r14,
        r15: registers.r15,
    }
}

pub(super) fn validate_mapping_region(
    target_addr: u64,
    mem_len: u64,
    flags: u64,
) -> Result<(), i64> {
    validate_user_range(target_addr, mem_len)?;
    let supported = PROC_BROKER_MAP_READ
        | PROC_BROKER_MAP_WRITE
        | PROC_BROKER_MAP_EXEC
        | PROC_BROKER_MAP_PRIVATE;
    if flags & !supported != 0 || flags & PROC_BROKER_MAP_PRIVATE == 0 {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub(super) fn validate_user_range(start: u64, len: u64) -> Result<(), i64> {
    if len == 0
        || !start.is_multiple_of(PAGE_SIZE)
        || !len.is_multiple_of(PAGE_SIZE)
        || start < PROC_BROKER_USER_SPACE_BASE
        || start
            .checked_add(len)
            .is_none_or(|end| end > PROC_BROKER_USER_SPACE_END_EXCLUSIVE)
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

/// Whether `[addr, addr + len)` lies wholly inside the broker user window.
pub(super) fn user_span_in_window(addr: u64, len: u64) -> bool {
    addr >= PROC_BROKER_USER_SPACE_BASE
        && addr
            .checked_add(len)
            .is_some_and(|end| end <= PROC_BROKER_USER_SPACE_END_EXCLUSIVE)
}

pub(super) fn linux_tls_fields_valid(args: &RustosProcSetLinuxRuntimeBrokerArgs) -> bool {
    if args.has_tls == 0 {
        return true;
    }
    // The template is copied into a kernel buffer sized by `tls_template_size`,
    // so bound it by the mapping that must hold the block.
    args.tls_template_size <= args.tls_mapping_size
        && user_span_in_window(args.tls_mapping_base, args.tls_mapping_size)
        && user_span_in_window(args.tls_template_addr, args.tls_template_size)
        && user_span_in_window(args.tls_block_base, args.tls_template_size)
        && user_span_in_window(args.tls_tcb_base, 24)
}

pub(super) fn range_contains(base: u64, len: u64, ptr: u64, access_len: u64) -> bool {
    base.checked_add(len).is_some_and(|range_end| {
        ptr >= base
            && ptr
                .checked_add(access_len)
                .is_some_and(|end| end <= range_end)
    })
}

pub(super) fn process_load_error_to_linux_errno(
    error: crate::user::process::ProcessLoadError,
) -> i64 {
    match error {
        crate::user::process::ProcessLoadError::MissingSchedulingContext => LINUX_EPERM,
        crate::user::process::ProcessLoadError::AddressSpace(err) => {
            address_space_error_to_linux_errno(err)
        }
        crate::user::process::ProcessLoadError::Spawn(err) => {
            process_spawn_error_to_linux_errno(err)
        }
        crate::user::process::ProcessLoadError::InterpreterLoad { .. } => LINUX_ENOEXEC,
        crate::user::process::ProcessLoadError::InvalidElf(_)
        | crate::user::process::ProcessLoadError::InvalidPe(_)
        | crate::user::process::ProcessLoadError::UnsupportedImport { .. } => LINUX_ENOEXEC,
    }
}

/// The one `SpawnTaskError` -> Linux errno table, shared by fork/exec spawns
/// and `clone(CLONE_THREAD)`.
///
/// Memory and kernel-stack/charge failures are `ENOMEM`. Count limits (task
/// table, per-process ceiling, Job `threads.max`) are `EAGAIN`, the errno
/// `clone`/`fork` document for RLIMIT_NPROC, the pids cgroup and the system
/// thread limit. A process that is exiting or running exec is also `EAGAIN`:
/// Linux `copy_process` refuses `CLONE_THREAD` with `-EAGAIN` once the signal
/// group is exiting. A refused creator or publication is a transient race, so
/// `EAGAIN` as well; none of these are programming errors of the caller.
pub(in crate::user::syscall::linux) fn process_spawn_error_to_linux_errno(
    error: multitask::SpawnTaskError,
) -> i64 {
    use multitask::SpawnTaskError as E;
    match error {
        E::InvalidWeightMicros => LINUX_EINVAL,
        E::MemoryQuota | E::ThreadStackAllocation | E::JobThreadMemory => LINUX_ENOMEM,
        E::NoFreeTaskSlot
        | E::ProcessLimit
        | E::JobThreadLimit
        | E::ProcessExiting
        | E::ProcessExecInProgress
        | E::ThreadCreatorUnavailable
        | E::ThreadPublicationRefused
        | E::ThreadMaterializationFailed => LINUX_EAGAIN,
    }
}

pub(super) fn read_user_text(ptr: u64, len: u64) -> Result<String, i64> {
    let len = usize::try_from(len).map_err(|_| LINUX_EINVAL)?;
    if ptr == 0 || len == 0 || len > 4096 {
        return Err(LINUX_EINVAL);
    }
    let mut bytes = alloc::vec![0_u8; len];
    read_user_bytes_as(ptr, &mut bytes)?;
    if bytes.contains(&0) {
        return Err(LINUX_EINVAL);
    }
    String::from_utf8(bytes).map_err(|_| LINUX_EINVAL)
}

fn read_user_string_vector(
    vector_ptr: u64,
    max_count: usize,
    max_bytes: usize,
) -> Result<Vec<String>, i64> {
    let mut bytes = alloc::vec![0_u8; max_bytes];
    let mut bytes_len = 0_u32;
    let mut count = 0_u16;
    copy_string_vector(
        vector_ptr,
        max_count,
        &mut bytes,
        &mut bytes_len,
        &mut count,
    )?;

    let bytes_len = bytes_len as usize;
    let mut offset = 0usize;
    let mut values = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let Some(relative_end) = bytes[offset..bytes_len]
            .iter()
            .position(|byte| *byte == 0)
        else {
            return Err(LINUX_EINVAL);
        };
        let end = offset + relative_end;
        let value = core::str::from_utf8(&bytes[offset..end]).map_err(|_| LINUX_EINVAL)?;
        values.push(String::from(value));
        offset = end.checked_add(1).ok_or(LINUX_EINVAL)?;
    }
    if offset != bytes_len {
        return Err(LINUX_EINVAL);
    }
    Ok(values)
}
