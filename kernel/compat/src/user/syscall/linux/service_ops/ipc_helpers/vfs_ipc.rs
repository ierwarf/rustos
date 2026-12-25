//! VFS request construction, path/dirfd resolution, reply decoding, and RPC exchange.
//!
//! - **Owner:** Compat owns request framing, reply-envelope validation, path
//!   cache coordination, and handoff to deferred settlement; `vfsd` owns remote
//!   open descriptions and namespace policy.
//! - **Boundary:** All wire headers, reply flags, payload lengths, and exact
//!   short-reply sizes are verified before exposing payload slices or caching.
//! - **Lifecycle:** Build request with nonzero operation ID and sender identity,
//!   optionally satisfy pure path queries from cache, execute bounded exchange
//!   under attribute-coherence guards, decode reply, then trigger reconciliation
//!   or checkpoint ACK when required.
//! - **Concurrency:** Coherence guards span IPC until reply decode completes;
//!   no deferred-queue lock is held across service calls.
//! - **Failure:** Transport errors on replay-safe ops retry within one bounded
//!   class rail; deferred-reconcile ops capture ownership into `vfs_deferred`;
//!   malformed envelopes fail closed with `EINVAL`.
//! - **Forbidden:** No unvalidated header reads, fabricated success, cache
//!   revalidation across unsettled mutations, or unclassified timeout literals.
//! - **Evidence:** `vfs-open-description` and `ipc-reply-deadline`.
use super::*;

pub fn new_vfs_request(op: u16) -> alloc::boxed::Box<VfsIpcRequest> {
    let mut request = alloc_box_zeroed::<VfsIpcRequest>();
    use rustos_user_abi::syscall::{VFS_METADATA_REPLY_EXACT, vfs_metadata_allows_exact_reply};
    request.version = VFS_IPC_ABI_VERSION;
    request.op = op;
    if vfs_metadata_allows_exact_reply(op) {
        request.arg3 = VFS_METADATA_REPLY_EXACT;
    }
    let mut operation = [0_u8; 16];
    nucleus_core::util::random::Random::new().fill_bytes(&mut operation);
    request.operation_hi = u64::from_le_bytes([
        operation[0], operation[1], operation[2], operation[3],
        operation[4], operation[5], operation[6], operation[7],
    ]);
    request.operation_lo = u64::from_le_bytes([
        operation[8], operation[9], operation[10], operation[11],
        operation[12], operation[13], operation[14], operation[15],
    ]);
    if request.operation_hi == 0 && request.operation_lo == 0 {
        request.operation_lo = 1;
    }
    populate_vfs_identity(&mut request);
    request
}

pub fn mint_service_object_id() -> u64 {
    let mut bytes = [0_u8; 8];
    nucleus_core::util::random::Random::new().fill_bytes(&mut bytes);
    u64::from_le_bytes(bytes).max(1)
}

pub fn populate_vfs_identity(request: &mut VfsIpcRequest) {
    // IPC receive stamps the sender from the task's log identity, which
    // remains available after the process is sealed for exit. The visible
    // process snapshot deliberately disappears at that point, but final
    // CLOSE and its checkpoint ACK must still identify their actual sender.
    set_vfs_sender_identity(request, current_ipc_sender_ids());
    let stamp = CallerStamp::current();
    request.session_handle = stamp.session_handle;
    request.uid = stamp.uid;
    request.gid = stamp.gid;
    request.euid = stamp.euid;
    request.egid = stamp.egid;
}

pub(super) fn set_vfs_sender_identity(request: &mut VfsIpcRequest, sender: Option<(u64, u64)>) {
    (request.pid, request.tid) = sender.unwrap_or((0, 0));
}

pub fn populate_vfs_path(request: &mut VfsIpcRequest, path: &str) -> Result<(), i64> {
    let bytes = path.as_bytes();
    if bytes.len() > VFS_IPC_PATH_CAPACITY {
        return Err(LINUX_ENAMETOOLONG);
    }
    request.path_len = bytes.len() as u32;
    request.path[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn check_dirfd_handle_kind(kind: multitask::RemoteVfsHandleKind, path: &str) -> Result<(), i64> {
    if !path.is_empty() && kind != multitask::RemoteVfsHandleKind::Directory {
        Err(LINUX_ENOTDIR)
    } else {
        Ok(())
    }
}

pub(in crate::user::syscall::linux::service_ops) fn resolve_vfs_dirfd_remote_id(dirfd: u64, path: &str) -> Result<u64, i64> {
    if !path.starts_with('/') && !is_linux_at_fdcwd_for_vfs(dirfd) {
        let remote = current_remote_vfs_handle(dirfd).ok_or(LINUX_EBADF)?;
        check_dirfd_handle_kind(remote.kind(), path)?;
        return Ok(remote.remote_id());
    }
    Ok(0)
}

pub fn populate_vfs_path_base(
    request: &mut VfsIpcRequest,
    dirfd: u64,
    path: &str,
) -> Result<(), i64> {
    request.dirfd = if is_linux_at_fdcwd_for_vfs(dirfd) {
        linux_abi::AT_FDCWD as u64
    } else {
        dirfd
    };
    if !path.is_empty() && !path.starts_with('/') {
        if is_linux_at_fdcwd_for_vfs(dirfd) {
            let abs = super::super::super::kernel_vfs::make_absolute_path_with_cwd(path)?;
            request.dirfd = linux_abi::AT_FDCWD as u64;
            return populate_vfs_path(request, &abs);
        }
        if let Some(memfd) = current_memfd_handle(dirfd) {
            if let Some(info) = memfd.proc_snapshot() {
                if !info.directory {
                    return Err(LINUX_ENOTDIR);
                }
                let combined = proc_directory_child_path(&info.link, path);
                request.dirfd = linux_abi::AT_FDCWD as u64;
                return populate_vfs_path(request, &combined);
            }
        }
        if let Some(kv) = multitask::with_current_user_process_state(|_, _, state| {
            match state.handles().get(dirfd) {
                Some(multitask::KernelHandle::KernelVfs(kv)) => Some(kv.clone()),
                _ => None,
            }
        })
        .flatten()
        {
            if kv.kind() != multitask::RemoteVfsHandleKind::Directory {
                return Err(LINUX_ENOTDIR);
            }
            let combined = super::super::super::kernel_vfs::types::normalize_lexical(kv.path(), path)?;
            request.dirfd = linux_abi::AT_FDCWD as u64;
            return populate_vfs_path(request, &combined);
        }
    }
    let remote_id = resolve_vfs_dirfd_remote_id(dirfd, path)?;
    if remote_id != 0 {
        request.remote_id = remote_id;
    }
    populate_vfs_path(request, path)
}

fn proc_directory_child_path(base: &str, path: &str) -> alloc::string::String {
    // Keep components intact; vfsd owns normalization and caller checks.
    alloc::format!("{}/{}", base, path)
}

#[cfg(test)]
mod proc_directory_base_tests {
    use super::{check_dirfd_handle_kind, multitask, proc_directory_child_path, LINUX_ENOTDIR};

    #[test]
    fn relative_path_retains_components_for_vfs_namespace_resolution() {
        assert_eq!(proc_directory_child_path("/proc/7/fd", "3"), "/proc/7/fd/3");
        assert_eq!(proc_directory_child_path("/proc/7/task/7", "../7/stat"), "/proc/7/task/7/../7/stat");
    }

    #[test]
    fn empty_path_allows_non_directory_remote_vfs_handles() {
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::File, ""),
            Ok(())
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::Device, ""),
            Ok(())
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::File, "child"),
            Err(LINUX_ENOTDIR)
        );
        assert_eq!(
            check_dirfd_handle_kind(multitask::RemoteVfsHandleKind::Directory, "child"),
            Ok(())
        );
    }
}


pub(in crate::user::syscall::linux::service_ops) fn is_linux_at_fdcwd_for_vfs(dirfd: u64) -> bool {
    const AT_FDCWD_I64: u64 = (-100_i64) as u64;
    const AT_FDCWD_I32: u64 = 0xffff_ff9c;
    dirfd == AT_FDCWD_I64 || dirfd == AT_FDCWD_I32 || dirfd == linux_abi::AT_FDCWD as u64
}

pub fn call_vfs_ipc_request(request: &VfsIpcRequest) -> Result<VfsServiceResponse, i64> {
    call_vfs_ipc_request_impl(request, as_bytes(request), None)
}

/// Socket inode ids are valid only in the publication that minted them.
/// In particular a rollback must never be replayed into a replacement VFS.
pub(in crate::user::syscall::linux::service_ops) fn call_vfs_socket_path_at_epoch(
    request: &VfsIpcRequest,
    epoch: u64,
) -> LinuxResult<VfsServiceResponse> {
    let class = ipc_ops::ServiceIpcClass::BulkData;
    let wire = as_bytes(request);
    let used = rustos_user_abi::syscall::vfs_short_request_len(request).unwrap_or(wire.len());
    // Socket inodes appear in path metadata, so binding one is a mutation.
    let attr_began = super::super::vfs_attr_coherence::generation();
    let mutation = (!super::super::vfs_attr_coherence::request_is_attr_pure(request))
        .then(|| super::super::vfs_attr_coherence::MutationGuard::begin(
            super::super::vfs_attr_coherence::Scope::of_request(request),
        ));
    let response = match ipc_ops::call_service_endpoint_at_epoch_with_deadline(
        IPC_SERVICE_VFSD, epoch, &wire[..used], class, class.timeout_ms(),
    ) {
        Ok(response) => {
            super::super::vfs_attr_coherence::settle_through(attr_began);
            response
        }
        Err(errno) => {
            if mutation.is_some() {
                super::super::vfs_attr_coherence::note_unsettled_mutation();
            }
            return Err(errno);
        }
    };
    let response = decode_vfs_reply(request.op, response)?;
    ensure_vfs_status(&response)?;
    if response.payload_len != 0 || response.remote_id != 0 || response.handle_kind != 0 {
        return Err(LINUX_EIO);
    }
    Ok(response)
}

/// Build the ordinary WRITE envelope plus a bounded data suffix. Copyin
/// happens before the I/O begins; callers may fall back to smaller writes
/// only when this step fails, never after submission.
pub(in crate::user::syscall::linux::service_ops) fn prepare_vfs_large_write(
    request: &VfsIpcRequest,
    wire: &mut Vec<u8>,
    user_ptr: u64,
    len: usize,
) -> LinuxResult<()> {
    if !request.large_write_shape(len) {
        return Err(LINUX_EINVAL);
    }
    wire.clear();
    let header = as_bytes(request);
    let wire_len = header.len() + len;
    wire.try_reserve_exact(wire_len).map_err(|_| LINUX_ENOMEM)?;
    wire.extend_from_slice(header);
    read_user_bytes_uninit_as(user_ptr, &mut wire.spare_capacity_mut()[..len])?;
    // SAFETY: The header and the entire copied suffix are initialized. A
    // partial/faulting copy returns above without publishing any suffix.
    unsafe { wire.set_len(wire_len) };
    Ok(())
}

pub(in crate::user::syscall::linux::service_ops) fn call_prepared_vfs_large_write(
    request: &VfsIpcRequest,
    wire: &[u8],
) -> LinuxResult<VfsServiceResponse> {
    call_vfs_ipc_request_impl(request, wire, None)
}

pub fn call_vfs_ipc_request_with_timeout(
    request: &VfsIpcRequest,
    timeout_ms: u64,
) -> Result<VfsServiceResponse, i64> {
    call_vfs_ipc_request_impl(request, as_bytes(request), Some(timeout_ms.max(1)))
}

/// A path-metadata query (`STATX`/`NEWFSTATAT`/`ACCESS`/`READLINKAT`),
/// answered from the kernel path cache when `vfsd` marked an identical earlier
/// reply cacheable and no VFS mutation has started since. Status is checked.
pub fn call_vfs_path_query(request: &VfsIpcRequest) -> LinuxResult<VfsServiceResponse> {
    debug_assert!(super::super::vfs_path_cache::op_is_path_query(request.op));
    let stamp = super::super::vfs_attr_coherence::stable_stamp(
        super::super::vfs_attr_coherence::Scope::of_request(request),
    );
    let key = stamp.map(|_| super::super::vfs_path_cache::KeyRef::from_request(request));
    if let (Some(stamp), Some(key)) = (stamp, key) {
        let mut buf = [0_u8; super::super::vfs_path_cache::INLINE_REPLY_BYTES];
        match super::super::vfs_path_cache::lookup_into(stamp, key, &mut buf) {
            Some(super::super::vfs_path_cache::LookupHit::Errno(status)) => {
                return match check_ipc_status(status) {
                    Err(errno) => Err(errno),
                    Ok(()) => Err(LINUX_EPROTO),
                };
            }
            Some(super::super::vfs_path_cache::LookupHit::Inline { len, aux, value }) => {
                let len_usize = usize::from(len);
                let mut frame = Vec::with_capacity(VFS_IPC_RESPONSE_HEADER_BYTES + len_usize);
                frame.resize(VFS_IPC_RESPONSE_HEADER_BYTES, 0);
                frame.extend_from_slice(&buf[..len_usize]);
                return Ok(VfsServiceResponse {
                    status: 0,
                    handle_kind: 0,
                    reply_flags: rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE,
                    payload_len: u32::from(len),
                    remote_id: 0,
                    value,
                    aux,
                    payload: VfsReplyPayload(frame),
                });
            }
            Some(super::super::vfs_path_cache::LookupHit::Heap(raw)) => {
                let response = decode_vfs_reply(request.op, raw)?;
                ensure_vfs_status(&response)?;
                return Ok(response);
            }
            None => {}
        }
    }
    let response = call_vfs_ipc_request(request)?;
    if let (Some(stamp), Some(key)) = (stamp, key)
        && response.reply_flags & rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE != 0
        && let Some(cached) = super::super::vfs_path_cache::CachedReply::from_response(&response)
    {
        super::super::vfs_path_cache::store(stamp, key.to_vec(), cached);
    }
    ensure_vfs_status(&response)?;
    Ok(response)
}

pub fn call_vfs_checked(request: &VfsIpcRequest) -> LinuxResult<VfsServiceResponse> {
    let response = call_pinned_remote_vfs_request(request)?;
    ensure_vfs_status(&response)?;
    Ok(response)
}

pub fn call_vfs_status(request: &VfsIpcRequest) -> LinuxResult<()> {
    let response = call_pinned_remote_vfs_request(request)?;
    ensure_vfs_status(&response)
}

pub fn call_vfs_fd_status(
    op: u16,
    fd: u64,
    remote_id: u64,
    configure: impl FnOnce(&mut VfsIpcRequest),
) -> LinuxResult<()> {
    let mut request = new_vfs_request(op);
    request.fd = fd;
    request.remote_id = remote_id;
    configure(&mut request);
    call_vfs_status(&request)
}

pub fn require_remote_vfs_with_rights(
    fd: u64,
    non_vfs_errno: i64,
) -> LinuxResult<(multitask::RemoteVfsHandle, kernel_object::api::HandleRights)> {
    current_remote_vfs_handle_with_rights(fd).ok_or_else(|| {
        if current_kernel_handle(fd).is_some() {
            non_vfs_errno
        } else {
            LINUX_EBADF
        }
    })
}

pub(super) fn vfs_request_is_replay_safe(request: &VfsIpcRequest) -> bool {
    matches!(
        request.op,
        VFS_IPC_OP_OPENAT
            | VFS_IPC_OP_CLOSE
            | VFS_IPC_OP_READ
            | VFS_IPC_OP_PREAD64
            | VFS_IPC_OP_LSEEK
            | VFS_IPC_OP_GETDENTS64
            | VFS_IPC_OP_FCNTL
            | VFS_IPC_OP_CURSOR_SETTLE
            | VFS_IPC_OP_CHECKPOINT_ACK
    ) || request.op == VFS_IPC_OP_POLL_QUERY
        && matches!(
            request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE
                | VFS_POLL_QUERY_EPOLL_CTL
                | VFS_POLL_QUERY_EPOLL_RETIRE
                | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
                | VFS_POLL_QUERY_EPOLL_SNAPSHOT
        )
}

pub(super) fn vfs_request_service_class(request: &VfsIpcRequest) -> ipc_ops::ServiceIpcClass {
    if matches!(request.op, VFS_IPC_OP_CLOSE | VFS_IPC_OP_CURSOR_SETTLE | VFS_IPC_OP_CHECKPOINT_ACK)
        || request.op == rustos_user_abi::syscall::VFS_IPC_OP_FILE_LOCK
        // Moves the inode's bytes into a vfsd-owned memfd once; the reply names
        // that memfd, so a short interactive deadline would orphan the upgrade.
        || request.op == rustos_user_abi::syscall::VFS_IPC_OP_SHARED_BACKING
        || request.op == VFS_IPC_OP_POLL_QUERY && matches!(request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE | VFS_POLL_QUERY_EPOLL_CTL |
            VFS_POLL_QUERY_EPOLL_RETIRE | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT)
    {
        ipc_ops::ServiceIpcClass::StateMutation
    } else {
        ipc_ops::ServiceIpcClass::BulkData
    }
}

pub(super) fn vfs_response_needs_reconciliation(request: &VfsIpcRequest, status: i32) -> bool {
    // The local final fd reference is already gone. Retain the exact close
    // when a prepared cursor blocks retirement, when the provider's grant was
    // withdrawn, or on any other non-terminal error (e.g. EIO, ENOMEM, EAGAIN)
    // so a failed close cannot silently orphan custody. Only success, EBADF,
    // and ESTALE are terminal.
    //
    // Keep the explicit EBUSY/EPERM/EACCES arm independent of the fallback so
    // the `vfs-close-busy-reconcile-omitted` mutation anchor stays killable.
    if request.op != VFS_IPC_OP_CLOSE {
        return false;
    }
    let errno = i64::from(status).abs();
    matches!(i64::from(status).abs(), LINUX_EBUSY | LINUX_EPERM | LINUX_EACCES)
        || !matches!(errno, 0 | LINUX_EBADF | LINUX_ESTALE | LINUX_EBUSY)
}

/// Who may complete a vfsd reply. `FSYNC` barriers and stateless `PREAD64`
/// reads may be handed to a reply lane worker and must use the queued
/// (`Detachable`) transport. Every other operation keeps vfsd's audited
/// receive-thread discipline and may rendezvous.
pub(super) fn vfs_reply_authority(op: u16) -> ipc_ops::ReplyAuthority {
    if matches!(
        op,
        rustos_user_abi::syscall::VFS_IPC_OP_FSYNC
            | rustos_user_abi::syscall::VFS_IPC_OP_PREAD64
    ) {
        ipc_ops::ReplyAuthority::Detachable
    } else {
        ipc_ops::ReplyAuthority::service_default(IPC_SERVICE_VFSD)
    }
}

#[repr(C)]
pub(super) struct VfsReplyHeader {
    version: u16,
    op: u16,
    status: i32,
    handle_kind: u16,
    reply_flags: u16,
    payload_len: u32,
    remote_id: u64,
    value: u64,
    aux: u64,
}

const _: () = assert!(size_of::<VfsReplyHeader>() == VFS_IPC_RESPONSE_HEADER_BYTES);

/// A parsed kernel reply, retaining the receive allocation rather than
/// expanding a 40-byte completion to a zero-filled 64 KiB wire struct.
pub struct VfsServiceResponse {
    pub status: i32,
    pub handle_kind: u16,
    pub reply_flags: u16,
    pub payload_len: u32,
    pub remote_id: u64,
    pub value: u64,
    pub aux: u64,
    pub payload: VfsReplyPayload,
}

pub struct VfsReplyPayload(Vec<u8>);

impl core::ops::Deref for VfsReplyPayload {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0[VFS_IPC_RESPONSE_HEADER_BYTES..]
    }
}

impl VfsReplyPayload {
    /// The whole decoded reply frame (header and payload), re-decodable.
    pub(in crate::user::syscall::linux::service_ops) fn raw(&self) -> &[u8] {
        &self.0
    }
}

/// Reply flags `op` may carry; any other bit is a malformed reply.
fn reply_flags_allowed(op: u16) -> u16 {
    if super::super::vfs_path_cache::op_is_path_query(op) {
        rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE
    } else if op == VFS_IPC_OP_GETDENTS64 {
        rustos_user_abi::syscall::VFS_REPLY_FLAG_DIR_EOF
    } else {
        0
    }
}

pub(super) fn decode_vfs_reply_header(op: u16, bytes: &[u8]) -> LinuxResult<VfsReplyHeader> {
    use rustos_user_abi::syscall::vfs_exact_control_reply_len;
    let prefix = bytes.get(..VFS_IPC_RESPONSE_HEADER_BYTES).ok_or(LINUX_EINVAL)?;
    // SAFETY: The slice covers the entire header and every field is an integer.
    let header = unsafe { prefix.as_ptr().cast::<VfsReplyHeader>().read_unaligned() };
    if header.version != VFS_IPC_ABI_VERSION
        || header.op != op
        || header.reply_flags & !reply_flags_allowed(op) != 0
        || header.payload_len as usize > bytes.len() - prefix.len()
    {
        return Err(LINUX_EINVAL);
    }
    let exact = vfs_exact_control_reply_len(op, header.payload_len) == Some(bytes.len())
        && (header.status == 0 || header.payload_len == 0);
    if bytes.len() != size_of::<VfsIpcResponse>() && !exact {
        return Err(LINUX_EINVAL);
    }
    Ok(header)
}

pub(super) fn decode_vfs_reply(op: u16, mut bytes: Vec<u8>) -> LinuxResult<VfsServiceResponse> {
    let header = decode_vfs_reply_header(op, &bytes)?;
    bytes.truncate(VFS_IPC_RESPONSE_HEADER_BYTES + header.payload_len as usize);
    Ok(VfsServiceResponse {
        status: header.status,
        handle_kind: header.handle_kind,
        reply_flags: header.reply_flags,
        payload_len: header.payload_len,
        remote_id: header.remote_id,
        value: header.value,
        aux: header.aux,
        payload: VfsReplyPayload(bytes),
    })
}

pub(super) fn decode_and_check_vfs_reply(op: u16, bytes: &[u8]) -> LinuxResult<()> {
    check_ipc_status(decode_vfs_reply_header(op, bytes)?.status)
}

pub(super) fn vfs_log_detail(request: &VfsIpcRequest) -> Option<String> {
    let detail = deadline::vfs_request_log_detail(request);
    if request.op == VFS_IPC_OP_OPENAT {
        Some(alloc::format!("operation={:016x}{:016x} {}", request.operation_hi,
            request.operation_lo, detail.as_deref().unwrap_or("path=unavailable")))
    } else {
        detail
    }
}

fn call_vfs_ipc_request_impl(
    request: &VfsIpcRequest,
    request_bytes: &[u8],
    timeout_ms: Option<u64>,
) -> Result<VfsServiceResponse, i64> {
    let start_ticks = crate::arch::rtc::ticks();
    let replay_safe_request = vfs_request_is_replay_safe(request);
    let deferred_reconcile = matches!(
        request.op,
        VFS_IPC_OP_CLOSE | VFS_IPC_OP_CURSOR_SETTLE | VFS_IPC_OP_CHECKPOINT_ACK
    ) || request.op == VFS_IPC_OP_POLL_QUERY
        && matches!(
            request.arg0,
            VFS_POLL_QUERY_EPOLL_CREATE
                | VFS_POLL_QUERY_EPOLL_CTL
                | VFS_POLL_QUERY_EPOLL_RETIRE
                | VFS_POLL_QUERY_EPOLL_PURGE_OBJECT
        );
    let id = match request.op {
        VFS_IPC_OP_OPENAT => request.arg3,
        VFS_IPC_OP_CLOSE => request.remote_id,
        _ => 0,
    };
    let sample = (option_env!("RUSTOS_VFS_CONTROL_PROFILE").is_some()
        && rustos_user_abi::syscall::vfs_sample_control_description(id))
        .then(crate::arch::rtc::monotonic_nanos);
    // Held until the reply is decoded, so a cached attribute reply cannot be
    // revalidated while the provider may already have applied this request.
    let attr_began = super::super::vfs_attr_coherence::generation();
    let mutation = (!super::super::vfs_attr_coherence::request_is_attr_pure(request))
        .then(|| super::super::vfs_attr_coherence::MutationGuard::begin(
            super::super::vfs_attr_coherence::Scope::of_request(request),
        ));
    let response = match exchange_vfs(request, request_bytes, timeout_ms, start_ticks, deferred_reconcile, replay_safe_request) {
        Ok(response) => {
            super::super::vfs_attr_coherence::settle_through(attr_began);
            response
        }
        Err(errno) => {
            if mutation.is_some() {
                super::super::vfs_attr_coherence::note_unsettled_mutation();
            }
            return Err(errno);
        }
    };
    let reply = sample.map(|_| crate::arch::rtc::monotonic_nanos());
    let response = match decode_vfs_reply(request.op, response) {
        Ok(decoded) => decoded,
        Err(errno) => {
            if deferred_reconcile { enqueue_pending_vfs_mutation(request)?; }
            return Err(errno);
        }
    };
    if vfs_response_needs_reconciliation(request, response.status) {
        enqueue_pending_vfs_mutation(request)?;
    }
    if response.status.unsigned_abs() == LINUX_EBUSY as u32 {
        diagnostics::log_failed_service_call("vfsd", request.op,
            ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()), request.pid,
            request.tid, LINUX_EBUSY, vfs_log_detail(request).as_deref());
    }
    if response.status == 0 && vfs_checkpoint_ack_required(request) {
        let before_ack = sample.map(|_| {
            (crate::arch::rtc::monotonic_nanos(), PENDING_VFS_MUTATIONS.lock().len())
        });
        let ack = acknowledge_vfs_checkpoint_mutation(request);
        if let Some((begin, backlog)) = before_ack {
            let end = crate::arch::rtc::monotonic_nanos();
            crate::debug::write_debugcon_only_line(alloc::format!(
                "vfs-turn stage=ack op={} pid={} id={id:016x} begin={begin} end={end} backlog={backlog} status={}",
                request.op, request.pid, ack.err().unwrap_or(0)).as_bytes());
        }
    }
    if let Some((begin, end)) = sample.zip(reply) {
        crate::debug::write_debugcon_only_line(alloc::format!(
            "vfs-turn stage=kernel-call op={} pid={} id={id:016x} begin={begin} end={end} status={}",
            request.op, request.pid, response.status).as_bytes());
    }
    Ok(response)
}

pub(in crate::user::syscall::linux::service_ops) fn call_vfs_small_read(request: &VfsIpcRequest) -> LinuxResult<Vec<u8>> {
    debug_assert!(request.wants_small_read_reply());
    exchange_vfs(request, as_bytes(request), None, crate::arch::rtc::ticks(), false, true)
}

pub(super) fn vfs_request_wire<'a>(request: &VfsIpcRequest, bytes: &'a [u8]) -> &'a [u8] {
    if option_env!("RUSTOS_VFS_PADDED_OPEN_CLOSE").is_none()
        && bytes.len() == core::mem::size_of::<VfsIpcRequest>()
        && let Some(len) = rustos_user_abi::syscall::vfs_short_request_len(request)
    {
        const _: () = assert!(rustos_user_abi::syscall::VFS_SHORT_REQUEST_LIMIT
            <= kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES);
        return &bytes[..len];
    }
    bytes
}

fn exchange_vfs(
    request: &VfsIpcRequest,
    request_bytes: &[u8],
    timeout_ms: Option<u64>,
    start_ticks: u64,
    deferred_reconcile: bool,
    replay_safe_request: bool,
) -> LinuxResult<Vec<u8>> {
    let service_class = vfs_request_service_class(request);
    let control_timeout_ms = matches!(service_class, ipc_ops::ServiceIpcClass::StateMutation)
        .then_some(rustos_user_abi::performance::IPC_STATE_MUTATION_HARD_LIMIT_MS);
    // A replay-safe request that is neither a state mutation nor explicitly
    // bounded spends its own class limit (`BulkData`,
    // `IPC_BULK_DATA_HARD_LIMIT_MS`); there is no unclassified literal.
    let total_timeout_ms = timeout_ms
        .or(control_timeout_ms)
        .or(replay_safe_request.then_some(service_class.timeout_ms()));
    let request_bytes = vfs_request_wire(request, request_bytes);
    let attempts = if replay_safe_request { 3 } else { 1 };
    let mut response = None;
    let mut last_errno = LINUX_ETIMEDOUT;
    for attempt in 0..attempts {
        // A dequeued request keeps executing after its caller's reply
        // capability expires. Give it the complete remaining rail: dividing a
        // 16/100 ms contract into short attempts only manufactures late
        // replies and backlog. Retry solely when the transport breaks early;
        // a real timeout transfers mutation ownership to housekeeping below.
        let attempt_timeout_ms = match total_timeout_ms {
            Some(total) => {
                let elapsed = ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks());
                let Some(remaining) = deadline::remaining_service_timeout_ms(total, elapsed) else {
                    break;
                };
                Some(remaining)
            }
            None => None,
        };
        match call_service_bytes_with_optional_deadline(
            IPC_SERVICE_VFSD,
            request_bytes,
            service_class,
            attempt_timeout_ms,
            vfs_reply_authority(request.op),
        ) {
            Ok(bytes) => {
                response = Some(bytes);
                break;
            }
            Err(errno)
                if attempt + 1 < attempts
                    && deadline::retryable_early_service_transport_error(errno) =>
            {
                last_errno = errno;
                multitask::cond_resched();
            }
            Err(errno) => {
                last_errno = errno;
                break;
            }
        }
    }
    let response = match response {
        Some(response) => response,
        None => {
            diagnostics::log_failed_service_call(
                "vfsd",
                request.op,
                ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()),
                request.pid,
                request.tid,
                last_errno,
                vfs_log_detail(request).as_deref(),
            );
            if deferred_reconcile {
                enqueue_pending_vfs_mutation(request)?;
            }
            return Err(last_errno);
        }
    };
    diagnostics::log_slow_service_call_lazy(
        "vfsd",
        request.op,
        ticks_elapsed_ms(start_ticks, crate::arch::rtc::ticks()),
        request.pid,
        request.tid,
        response.len() as i64,
        || vfs_log_detail(request),
    );
    Ok(response)
}

pub fn ensure_vfs_status(response: &VfsServiceResponse) -> Result<(), i64> {
    check_ipc_status(response.status)
}
