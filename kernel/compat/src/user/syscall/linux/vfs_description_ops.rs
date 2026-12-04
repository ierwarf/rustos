//! Wire, lease and copy boundary for delegated VFS description custody.
//!
//! - Owner: vfsd owns record contents; kernel-ps owns exact client Job usage.
//! - Boundary: live VFS endpoint, rootd's installed positive grant and the
//!   provider's effective JobPolicy. Record and path payloads are opaque.
//! - Lifecycle: replacement vfsd replays live rows; compat ACKs exact CLOSE
//!   receipts only after validated completion.
//! - Concurrency: capture the endpoint generation before copyin and pin the
//!   installed policy, endpoint and process table at commit in that order.
//! - Failure: malformed or stale requests commit nothing. Mutations never
//!   copy out; a scan copyout failure changes no ledger row.
//! - Forbidden: do not allocate or touch userspace inside the commit, inspect
//!   path policy, or accept a provider-selected JobId.
//! - Evidence: VfsDelegatedDescription and the native Job + framing witnesses.
use super::*;
use rustos_user_abi::syscall::*;

fn error_errno(error: multitask::DescriptionError) -> i64 {
    use multitask::DescriptionError::*;
    match error {
        Denied => LINUX_EACCES,
        Missing => LINUX_ENOENT,
        Conflict => LINUX_ESTALE,
        NoMemory => LINUX_ENOMEM,
        Full => LINUX_EAGAIN,
        Accounting(error) => job_ops::job_error_errno(error),
    }
}

fn valid(args: &RustosVfsDescriptionArgs) -> bool {
    if args.abi_version != VFS_DESCRIPTION_ABI_VERSION {
        return false;
    }
    let r = &args.record;
    if args.op == VFS_DESCRIPTION_SCAN {
        return args.path_len == 0
            && args.client_pid == 0
            && *r == ServiceCheckpointRecordWire::default();
    }
    if args.cursor != 0
        || r.version != SERVICE_CHECKPOINT_ABI_VERSION
        || r.key_hi == 0
        || r.key_lo == 0
        || r.parent_hi != 0
        || r.parent_lo != 0
        || (r.operation_hi, r.operation_lo) == (0, 0)
        || r.value_len as usize > r.value.len()
    {
        return false;
    }
    match args.op {
        VFS_DESCRIPTION_OPEN => {
            args.client_pid != 0
                && r.flags == 0
                && r.value_len != 0
                && (1..=args.path.len()).contains(&(args.path_len as usize))
                && r.revision == 1
        }
        VFS_DESCRIPTION_UPDATE => {
            args.path_len == 0
                && args.client_pid == 0
                && r.flags == 0
                && r.value_len != 0
                && r.revision > 1
        }
        VFS_DESCRIPTION_CLOSE => {
            args.path_len == 0
                && args.client_pid == 0
                && r.flags == SERVICE_CHECKPOINT_FLAG_TOMBSTONE
                && r.value_len == 0
        }
        _ => false,
    }
}

pub(super) fn syscall_linux_rustos_vfs_description(ptr: u64) -> u64 {
    linux_result((|| {
        let pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
        let expected = ipc_ops::with_service_publication(IPC_SERVICE_VFSD, |publication| {
            publication.filter(|&(_, owner, _)| owner == pid)
        })
        .ok_or(LINUX_EPERM)?;
        let mut args: RustosVfsDescriptionArgs = read_user_struct_as(ptr)?;
        if !valid(&args) {
            return Err(LINUX_EINVAL);
        }
        if args.op == VFS_DESCRIPTION_SCAN && args.cursor == 0 {
            require_service_capability(ServiceCapability::VfsDescriptionCustody)?;
            multitask::reserve_vfs_description_slots().map_err(error_errno)?;
        }
        let scan = args.op == VFS_DESCRIPTION_SCAN;
        let result = service_policy_ops::with_registration_capability(
            pid,
            IPC_SERVICE_VFSD,
            ServiceCapability::VfsDescriptionCustody,
            || {
                ipc_ops::with_service_publication(IPC_SERVICE_VFSD, |publication| {
                    if publication != Some(expected) {
                        return Err(LINUX_EPERM);
                    }
                    multitask::transact_vfs_description(pid, &mut args).map_err(error_errno)
                })
            },
        )
        .ok_or(LINUX_EPERM)??;
        if scan && result != 0 {
            write_user_struct_as(ptr, &args)?;
        }
        Ok(result)
    })())
}
