//! Remote `vfsd` bulk/inline file reads, clean-cache integration, and writes.
//!
//! - **Owner:** `kernel-compat` owns live cursor advancement, clean-cache proof
//!   delegation, and copyout/copyin error attribution; `vfsd` owns backing files.
//! - **Boundary:** Received bulk memfd handles, byte counts, and inline payloads
//!   from `vfsd` are untrusted and bounded against the requested length.
//! - **Lifecycle:** Hold open-description pin (and cursor gate for sequential
//!   ops), advance live cursor strictly after copyout, and settle on flush/sync.
//! - **Concurrency:** Sequential cursor updates serialize under the per-ID
//!   cursor gate; chunks yield cooperatively between transfers.
//! - **Failure:** Copyout fault at offset 0 leaves cursor untouched; mid-transfer
//!   faults return the exact copied prefix; `EOPNOTSUPP` disables bulk fallback.
//! - **Forbidden:** Never advance cursor before copyout succeeds, trust short
//!   bulk memfd chunks, or retry a submitted write via another envelope.
//! - **Evidence:** `vfs-open-description-recovery/VfsOpenDescriptionRecovery`
//!   and `vfs_socket::tests`.

use super::*;

pub fn kernel_vfs_pread_bytes(fd: u64, offset: u64, dest: &mut [u8]) -> Result<usize, i64> {
    if dest.is_empty() {
        return Ok(0);
    }
    if offset > i64::MAX as u64 {
        return Err(LINUX_EINVAL);
    }
    if let Some((memfd, rights)) = current_memfd_handle_with_rights(fd) {
        if !rights.allows_read() {
            return Err(LINUX_EBADF);
        }
        let pos = usize::try_from(offset).map_err(|_| LINUX_EINVAL)?;
        return Ok(memfd.read_at(pos, dest));
    }
    if let Some((kv, rights)) = multitask::with_current_user_process_state(|_, _, ps| {
        let entry = ps.handles().get_entry(fd)?;
        match entry.handle() {
            multitask::KernelHandle::KernelVfs(kv) => Some((kv.clone(), entry.rights())),
            _ => None,
        }
    })
    .flatten()
    {
        if !rights.allows_read() {
            return Err(LINUX_EBADF);
        }
        let desc = crate::user::syscall::linux::kernel_vfs::KernelVfsDescription::as_desc(&kv)
            .ok_or(LINUX_EBADF)?;
        return desc.pread(offset, dest);
    }
    let (remote, rights) = current_remote_vfs_handle_with_rights(fd).ok_or(LINUX_EBADF)?;
    if !rights.allows_read() {
        return Err(LINUX_EBADF);
    }
    let remote_id = remote.remote_id();
    let _pin = RemoteVfsRefGuard::acquire(fd, remote_id)?;
    if remote.kind() != multitask::RemoteVfsHandleKind::File {
        return kernel_vfs_pread_bytes_pinned(fd, remote_id, offset, dest);
    }

    // A PE image/section read is positioned and does not move the file's
    // cursor. Use the same checked bulk/inline transport as regular reads,
    // copying into kernel staging instead of a user pointer.
    let cached = crate::vfs_clean_cache::try_read_range(
        remote_id,
        offset,
        dest.len(),
        block_broker_ops::read_proof::verify_live_clean_cache,
        |at, bytes| {
            dest[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        },
    )?;
    let copied = match cached {
        crate::vfs_clean_cache::CacheReadOutcome::Miss => 0,
        crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
            if eof || copied == dest.len() {
                return Ok(copied);
            }
            copied
        }
    };
    let Some(tail_offset) = offset.checked_add(copied as u64) else {
        return Ok(copied);
    };
    let tail = &mut dest[copied..];
    let mut transport = VfsRemoteFileReadTransport { fd, remote_id, sequential: false };
    match read_remote_vfs_file_loop_inner(
        None, tail_offset, 0, tail.len(), &mut transport, RegularReadOutput::Kernel(tail),
    ) {
        Ok(bytes) => Ok(copied + bytes as usize),
        Err(_) if copied != 0 => Ok(copied),
        Err(errno) => Err(errno),
    }
}

fn read_vfs_inline_chunks(
    fd: u64,
    remote_id: u64,
    len: usize,
    offset: Option<u64>,
    yield_between_chunks: bool,
    mut deliver: impl FnMut(usize, &[u8]) -> LinuxResult<()>,
) -> LinuxResult<usize> {
    let mut copied = 0usize;
    while copied < len {
        let chunk_len = (len - copied).min(VFS_IPC_PAYLOAD_CAPACITY);
        let mut request = new_vfs_request(if offset.is_some() {
            VFS_IPC_OP_PREAD64
        } else {
            VFS_IPC_OP_READ
        });
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg1 = chunk_len as u64;
        if let Some(offset) = offset {
            let Some(chunk_offset) = offset.checked_add(copied as u64) else {
                return if copied > 0 { Ok(copied) } else { Err(LINUX_EOVERFLOW) };
            };
            if chunk_offset > i64::MAX as u64 {
                return if copied > 0 { Ok(copied) } else { Err(LINUX_EOVERFLOW) };
            }
            request.arg0 = chunk_offset;
        }
        let response = match call_vfs_ipc_request(&request).and_then(|response| {
            ensure_vfs_status(&response)?;
            Ok(response)
        }) {
            Ok(response) => response,
            Err(errno) => return if copied > 0 { Ok(copied) } else { Err(errno) },
        };
        let read = response.payload_len as usize;
        if read > chunk_len || read > response.payload.len() {
            return if copied > 0 { Ok(copied) } else { Err(LINUX_EINVAL) };
        }
        if read == 0 {
            break;
        }
        if let Err(errno) = deliver(copied, &response.payload[..read]) {
            return if copied > 0 { Ok(copied) } else { Err(errno) };
        }
        copied += read;
        if yield_between_chunks {
            multitask::cond_resched();
        }
        if read < chunk_len {
            break;
        }
    }
    Ok(copied)
}

pub(in crate::user::syscall::linux::service_ops) fn kernel_vfs_pread_bytes_pinned(
    fd: u64,
    remote_id: u64,
    offset: u64,
    dest: &mut [u8],
) -> Result<usize, i64> {
    read_vfs_inline_chunks(fd, remote_id, dest.len(), Some(offset), false, |copied, bytes| {
        dest[copied..copied + bytes.len()].copy_from_slice(bytes);
        Ok(())
    })
}

fn send_vfs_write_chunk(
    request: &mut VfsIpcRequest,
    wire: &mut Option<Vec<u8>>,
    user_ptr: u64,
    remaining: usize,
) -> LinuxResult<(usize, VfsServiceResponse)> {
    let large_len = remaining.min(VFS_LARGE_WRITE_MAX_BYTES)
        / VFS_LARGE_WRITE_GRANULE_BYTES * VFS_LARGE_WRITE_GRANULE_BYTES;
    if let Some(bytes) = wire.as_mut().filter(|_| large_len >= VFS_LARGE_WRITE_MIN_BYTES) {
        request.arg1 = large_len as u64;
        if prepare_vfs_large_write(request, bytes, user_ptr, large_len).is_ok() {
            let response = call_prepared_vfs_large_write(request, bytes)?;
            ensure_vfs_status(&response)?;
            return Ok((large_len, response));
        }
        *wire = None;
    }
    let len = remaining.min(VFS_IPC_REQUEST_PAYLOAD_CAPACITY);
    request.arg1 = if request.op == VFS_IPC_OP_PWRITE64 { len as u64 } else { 0 };
    request.payload_len = len as u32;
    read_user_bytes_as(user_ptr, &mut request.payload[..len])?;
    let response = call_vfs_ipc_request(request)?;
    ensure_vfs_status(&response)?;
    Ok((len, response))
}

pub(super) fn pwrite_remote_vfs_pinned(
    fd: u64,
    remote_id: u64,
    user_ptr: u64,
    len: usize,
    offset: u64,
    is_file: bool,
) -> LinuxResult<u64> {
    let mut written = 0usize;
    if is_file {
        // A cache hit changes size/mtime without a provider request.
        let _mutation = super::super::vfs_attr_coherence::MutationGuard::begin(
            super::super::vfs_attr_coherence::Scope::of_remote_fd(fd, remote_id),
        );
        if let crate::vfs_clean_cache::CacheWriteOutcome::Hit { written: n } =
            crate::vfs_clean_cache::try_write_range(
                remote_id,
                offset,
                len,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |src_off, dst| {
                    let src = user_ptr.checked_add(src_off as u64).ok_or(LINUX_EFAULT)?;
                    read_user_bytes_uninit_as(src, dst)
                },
            )?
        {
            written = n;
            if written >= len {
                return Ok(written as u64);
            }
        }
    }
    let mut wire = is_file.then(Vec::new);
    while written < len {
        let Some(chunk_offset) = offset.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EOVERFLOW);
        };
        if chunk_offset > i64::MAX as u64 {
            return partial_or_err(written, LINUX_EOVERFLOW);
        }
        let Some(chunk_user_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        let mut request = new_vfs_request(VFS_IPC_OP_PWRITE64);
        request.fd = fd;
        request.remote_id = remote_id;
        request.arg0 = chunk_offset;
        let (chunk_len, response) = match send_vfs_write_chunk(&mut request, &mut wire, chunk_user_ptr, len - written) {
            Ok(result) => result,
            Err(errno) => return partial_or_err(written, errno),
        };
        let chunk_written = response.value as usize;
        if chunk_written > chunk_len {
            return partial_or_err(written, LINUX_EINVAL);
        }
        written += chunk_written;
        if chunk_written == 0 || chunk_written < chunk_len {
            break;
        }
    }
    Ok(written as u64)
}

pub(super) fn read_remote_vfs_with_pin(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
    pin: Option<RemoteVfsRefGuard>,
) -> LinuxResult<u64> {
    let _pin = match pin {
        Some(guard) => guard,
        None => RemoteVfsRefGuard::acquire(fd, remote.remote_id())?,
    };
    read_remote_vfs_pinned(fd, remote, user_ptr, user_len, offset)
}

const VFS_BULK_READ_COPY_CHUNK: usize = 64 * 1024;

pub(super) enum RegularReadChunk<'a> {
    Bytes(&'a [u8]),
    Memfd { file: &'a multitask::MemfdHandle, offset: usize, len: usize },
}

impl RegularReadChunk<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Memfd { len, .. } => *len,
        }
    }
}

pub(super) enum RegularReadOutput<'a> {
    User {
        copy: &'a mut dyn FnMut(u64, &[u8]) -> LinuxResult<()>,
        bounce: Vec<u8>,
    },
    Kernel(&'a mut [u8]),
}

impl<'a> RegularReadOutput<'a> {
    fn user(copy: &'a mut dyn FnMut(u64, &[u8]) -> LinuxResult<()>) -> Self {
        Self::User { copy, bounce: Vec::new() }
    }

    pub(super) fn copy(&mut self, dest: u64, chunk: RegularReadChunk<'_>) -> LinuxResult<()> {
        match self {
            Self::User { copy, bounce } => match chunk {
                RegularReadChunk::Bytes(bytes) => copy(dest, bytes),
                RegularReadChunk::Memfd { file, offset, len } => {
                    if bounce.len() < len {
                        bounce.resize(len, 0);
                    }
                    let bytes = &mut bounce[..len];
                    if !file.read_exact_at(offset, bytes) {
                        return Err(LINUX_EIO);
                    }
                    copy(dest, bytes)
                }
            },
            Self::Kernel(buf) => {
                let start = usize::try_from(dest).map_err(|_| LINUX_EIO)?;
                let end = start.checked_add(chunk.len()).ok_or(LINUX_EIO)?;
                let dest = buf.get_mut(start..end).ok_or(LINUX_EIO)?;
                match chunk {
                    RegularReadChunk::Bytes(bytes) => dest.copy_from_slice(bytes),
                    RegularReadChunk::Memfd { file, offset, .. } => {
                        if !file.read_exact_at(offset, dest) {
                            return Err(LINUX_EIO);
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

pub(super) trait RegularFileReadTransport {
    fn bulk_read(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(RegularReadChunk<'_>) -> Result<(), i64>,
    ) -> Result<usize, i64>;

    fn pread64(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64>;

    fn yield_between_chunks(&mut self);

    fn cache_remote_id(&self) -> u64 {
        0
    }
}

struct VfsRemoteFileReadTransport {
    fd: u64,
    remote_id: u64,
    sequential: bool,
}

impl RegularFileReadTransport for VfsRemoteFileReadTransport {
    fn cache_remote_id(&self) -> u64 {
        self.remote_id
    }
    fn bulk_read(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(RegularReadChunk<'_>) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let mut request = new_vfs_request(VFS_IPC_OP_BULK_READ);
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = offset;
        request.arg1 = want as u64;
        let (response_bytes, entries) = ipc_ops::call_service_endpoint_with_received_entries(
            IPC_SERVICE_VFSD,
            as_bytes(request.as_ref()),
            1,
        )?;
        let Some(response) = VfsBulkReadResponse::from_bytes(&response_bytes) else {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        };
        if response.version != VFS_IPC_ABI_VERSION
            || response.op != VFS_IPC_OP_BULK_READ
            || response.reserved0 != 0
        {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
        if let Err(errno) = check_ipc_status(response.status) {
            ipc_ops::drop_transfer_entries(entries);
            return Err(errno);
        }
        if response.bytes_read == 0 {
            let extra_handles = !entries.is_empty();
            ipc_ops::drop_transfer_entries(entries);
            return if extra_handles { Err(LINUX_EINVAL) } else { Ok(0) };
        }
        let Ok(bytes_read) = usize::try_from(response.bytes_read) else {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        };
        if bytes_read > want || entries.len() != 1 {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
        let memfd = match entries[0].entry().handle() {
            multitask::KernelHandle::Memfd(memfd) => memfd.clone(),
            _ => {
                ipc_ops::drop_transfer_entries(entries);
                return Err(LINUX_EINVAL);
            }
        };
        ipc_ops::drop_transfer_entries(entries);

        let mut pos = 0usize;
        while pos < bytes_read {
            let step = (bytes_read - pos).min(VFS_BULK_READ_COPY_CHUNK);
            deliver(RegularReadChunk::Memfd { file: &memfd, offset: pos, len: step })?;
            pos += step;
        }
        Ok(bytes_read)
    }

    fn pread64(
        &mut self,
        offset: u64,
        want: usize,
        deliver: &mut dyn FnMut(&[u8]) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let mut request = new_vfs_request(VFS_IPC_OP_PREAD64);
        request.fd = self.fd;
        request.remote_id = self.remote_id;
        request.arg0 = offset;
        request.arg1 = want as u64;
        use rustos_user_abi::syscall::{
            VFS_PREAD_FLAG_SMALL_REPLY, VFS_PREAD_HINT_SEQUENTIAL, VFS_SMALL_READ_MAX_BYTES,
            decode_vfs_small_read,
        };
        if self.sequential {
            request.arg2 = VFS_PREAD_HINT_SEQUENTIAL;
        }
        let profiled = profile_small_read(want);
        let start = if profiled { crate::arch::rtc::monotonic_nanos() } else { 0 };
        if want <= VFS_SMALL_READ_MAX_BYTES && option_env!("RUSTOS_VFS_FIXED_READ_REPLY").is_none() {
            request.flags = VFS_PREAD_FLAG_SMALL_REPLY;
            let response = call_vfs_small_read(&request)?;
            let (status, data) = decode_vfs_small_read(&response, request.arg1).ok_or(LINUX_EINVAL)?;
            check_ipc_status(status)?;
            return deliver_profiled_read(data, response.len(), start, deliver);
        }
        let response = call_vfs_ipc_request(&request)?;
        ensure_vfs_status(&response)?;
        let read = response.payload_len as usize;
        if read > want || read > response.payload.len() {
            return Err(LINUX_EINVAL);
        }
        deliver_profiled_read(&response.payload[..read], size_of::<VfsIpcResponse>(), start, deliver)
    }

    fn yield_between_chunks(&mut self) {
        multitask::cond_resched();
    }
}

fn profile_small_read(want: usize) -> bool {
    use core::sync::atomic::{AtomicU64, Ordering};
    static READS: AtomicU64 = AtomicU64::new(0);
    option_env!("RUSTOS_VFS_READ_PROFILE").is_some() && want == 4096
        && READS.fetch_add(1, Ordering::Relaxed).is_multiple_of(32)
}

fn deliver_profiled_read(
    data: &[u8], wire: usize, start: u64,
    deliver: &mut dyn FnMut(&[u8]) -> LinuxResult<()>,
) -> LinuxResult<usize> {
    let received = if start != 0 { crate::arch::rtc::monotonic_nanos() } else { 0 };
    if !data.is_empty() { deliver(data)?; }
    if start != 0 {
        let copied = crate::arch::rtc::monotonic_nanos();
        nucleus_core::debug::write_debugcon_only_line(alloc::format!(
            "vfs-read-profile: wire={} bytes={} rpc_decode_ns={} user_copy_ns={}",
            wire, data.len(), received.saturating_sub(start), copied.saturating_sub(received),
        ).as_bytes());
    }
    Ok(data.len())
}

// Keep inline PREAD64 aligned to 4 KiB pages so FilePages stays hit-eligible,
// and reserve memfd-backed BULK_READ for >= VFS_BULK_READ_MIN_BYTES (256 KiB).
pub(super) const MAPPED_FILE_BULK_READ_MIN_BYTES: usize = rustos_user_abi::syscall::VFS_BULK_READ_MIN_BYTES;
pub(super) const INLINE_ALIGNED_READ_BYTES: usize = (VFS_IPC_PAYLOAD_CAPACITY / 4096) * 4096;

fn read_remote_vfs_file_loop_inner(
    cursor_desc: Option<&crate::user::handles::RemoteVfsOpenDescription>,
    start: u64,
    user_ptr: u64,
    user_len: usize,
    transport: &mut impl RegularFileReadTransport,
    mut output: RegularReadOutput<'_>,
) -> LinuxResult<u64> {
    let mut copied = 0usize;
    let mut bulk_eligible = true;
    let cache_remote_id = transport.cache_remote_id();
    while copied < user_len {
        let remaining = user_len - copied;
        let Some(chunk_offset) = start.checked_add(copied as u64) else {
            return partial_or_err(copied, LINUX_EOVERFLOW);
        };
        if chunk_offset > i64::MAX as u64 {
            return partial_or_err(copied, LINUX_EOVERFLOW);
        }
        if copied > 0 && cache_remote_id != 0 {
            let chunk_ptr = match user_ptr.checked_add(copied as u64) {
                Some(ptr) => ptr,
                None => return partial_or_err(copied, LINUX_EINVAL),
            };
            let hit = match crate::vfs_clean_cache::try_read_range(
                cache_remote_id,
                chunk_offset,
                remaining,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |hit_off, bytes| {
                    let dest = chunk_ptr.checked_add(hit_off as u64).ok_or(LINUX_EINVAL)?;
                    output.copy(dest, RegularReadChunk::Bytes(bytes))?;
                    copied += bytes.len();
                    if let Some(desc) = cursor_desc {
                        desc.advance_cursor(bytes.len());
                    }
                    Ok(())
                },
            ) {
                Ok(outcome) => outcome,
                Err(errno) => return partial_or_err(copied, errno),
            };
            if let crate::vfs_clean_cache::CacheReadOutcome::Hit { copied: n, eof } = hit {
                if eof || copied >= user_len {
                    break;
                }
                if n > 0 {
                    continue;
                }
            }
        }
        let bulk_want = remaining.min(VFS_BULK_READ_MAX_BYTES);
        let inline_want = if remaining > INLINE_ALIGNED_READ_BYTES {
            INLINE_ALIGNED_READ_BYTES
        } else {
            remaining
        };
        let outcome = {
            let mut deliver = |chunk: RegularReadChunk<'_>| -> Result<(), i64> {
                let dest = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
                let len = chunk.len();
                output.copy(dest, chunk)?;
                copied += len;
                if let Some(desc) = cursor_desc {
                    desc.advance_cursor(len);
                }
                Ok(())
            };
            let bulk = (bulk_eligible && remaining >= MAPPED_FILE_BULK_READ_MIN_BYTES)
                .then(|| transport.bulk_read(chunk_offset, bulk_want, &mut deliver));
            match bulk {
                Some(Ok(read)) => Ok((read, bulk_want)),
                Some(Err(errno)) if !matches!(errno, LINUX_EOPNOTSUPP | LINUX_EAGAIN) => Err(errno),
                fallback => {
                    if fallback == Some(Err(LINUX_EOPNOTSUPP)) {
                        bulk_eligible = false;
                    }
                    transport.pread64(chunk_offset, inline_want,
                        &mut |bytes| deliver(RegularReadChunk::Bytes(bytes)))
                        .map(|read| (read, inline_want))
                }
            }
        };
        match outcome {
            Ok((read, want)) => {
                if read == 0 || read < want {
                    break;
                }
                transport.yield_between_chunks();
            }
            Err(errno) => return partial_or_err(copied, errno),
        }
    }
    Ok(copied as u64)
}

#[cfg(test)]
pub(super) fn read_remote_vfs_file_loop(
    cursor_desc: Option<&crate::user::handles::RemoteVfsOpenDescription>,
    start: u64,
    user_ptr: u64,
    user_len: usize,
    transport: &mut impl RegularFileReadTransport,
    mut copy_to_user: impl FnMut(u64, &[u8]) -> Result<(), i64>,
) -> u64 {
    linux_result(read_remote_vfs_file_loop_inner(
        cursor_desc,
        start,
        user_ptr,
        user_len,
        transport,
        RegularReadOutput::user(&mut copy_to_user),
    ))
}

fn read_remote_vfs_pinned(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    offset: Option<u64>,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let direct_copy = direct_user_access_enabled();
    if !direct_copy {
        validate_user_write_as(user_ptr, user_len)?;
    }
    let remote_id = remote.remote_id();
    let _cursor = offset
        .is_none()
        .then(|| acquire_vfs_cursor_gate(remote_id))
        .transpose()?;
    if remote.kind() == multitask::RemoteVfsHandleKind::File {
        let (start, cursor_desc) = match offset {
            Some(explicit) => (explicit, None),
            None => (remote.cursor(), Some(remote.description().as_ref())),
        };
        let cache_hit = crate::vfs_clean_cache::try_read_range(
            remote_id,
            start,
            user_len,
            block_broker_ops::read_proof::verify_live_clean_cache,
            |copied_so_far, bytes| {
                let dest = user_ptr.checked_add(copied_so_far as u64).ok_or(LINUX_EINVAL)?;
                write_user_bytes_as(dest, bytes)?;
                if let Some(desc) = cursor_desc {
                    desc.advance_cursor(bytes.len());
                }
                Ok(())
            },
        )?;
        let cache_copied = match cache_hit {
            crate::vfs_clean_cache::CacheReadOutcome::Miss => 0,
            crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
                if eof || copied >= user_len {
                    if direct_copy && copied < user_len {
                        let tail_ptr = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
                        validate_user_write_as(tail_ptr, user_len - copied)?;
                    }
                    return Ok(copied as u64);
                }
                copied
            }
        };
        let tail_start = start.checked_add(cache_copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let tail_ptr = user_ptr.checked_add(cache_copied as u64).ok_or(LINUX_EINVAL)?;
        let tail_len = user_len - cache_copied;
        if direct_copy {
            validate_user_write_as(tail_ptr, tail_len)?;
        }
        let mut transport = VfsRemoteFileReadTransport {
            fd,
            remote_id,
            sequential: cursor_desc.is_some(),
        };
        return match read_remote_vfs_file_loop_inner(
            cursor_desc,
            tail_start,
            tail_ptr,
            tail_len,
            &mut transport,
            RegularReadOutput::user(&mut write_user_bytes_as),
        ) {
            Ok(tail) => Ok((cache_copied as u64).saturating_add(tail)),
            Err(errno) => partial_or_err(cache_copied, errno),
        };
    }
    if direct_copy {
        validate_user_write_as(user_ptr, user_len)?;
    }
    // Non-regular remote descriptors (devices/directories) issue inline
    // `VFS_IPC_OP_READ` / `VFS_IPC_OP_PREAD64` without prepared cursor mutations.
    read_vfs_inline_chunks(fd, remote_id, user_len, offset, true, |copied, bytes| {
        let dest = user_ptr.checked_add(copied as u64).ok_or(LINUX_EINVAL)?;
        write_user_bytes_as(dest, bytes)
    })
    .map(|copied| copied as u64)
}

pub(super) fn write_remote_vfs_with_pin(
    fd: u64,
    remote: &multitask::RemoteVfsHandle,
    user_ptr: u64,
    user_len: u64,
    pin: Option<RemoteVfsRefGuard>,
) -> LinuxResult<u64> {
    let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if user_len == 0 {
        return Ok(0);
    }
    let remote_id = remote.remote_id();
    let _pin = match pin {
        Some(guard) => guard,
        None => RemoteVfsRefGuard::acquire(fd, remote_id)?,
    };
    let _cursor = acquire_vfs_cursor_gate(remote_id)?;
    let is_file = remote.kind() == multitask::RemoteVfsHandleKind::File;
    let mut written = 0_usize;
    if is_file {
        let start = remote.cursor();
        // A cache hit changes size/mtime without a provider request.
        let _mutation = super::super::vfs_attr_coherence::MutationGuard::begin(
            super::super::vfs_attr_coherence::Scope::of_path(remote.path_str()),
        );
        if let crate::vfs_clean_cache::CacheWriteOutcome::Hit { written: n } =
            crate::vfs_clean_cache::try_write_range(
                remote_id,
                start,
                user_len,
                block_broker_ops::read_proof::verify_live_clean_cache,
                |src_off, dst| {
                    let src = user_ptr.checked_add(src_off as u64).ok_or(LINUX_EFAULT)?;
                    read_user_bytes_uninit_as(src, dst)
                },
            )?
        {
            remote.description().advance_cursor(n);
            written = n;
            if written >= user_len {
                return Ok(written as u64);
            }
        }
    }
    let mut wire = is_file.then(Vec::new);
    while written < user_len {
        let remaining = user_len - written;
        let Some(chunk_user_ptr) = user_ptr.checked_add(written as u64) else {
            return partial_or_err(written, LINUX_EFAULT);
        };
        let observed_epoch = if is_file {
            ipc_ops::service_endpoint_epoch(IPC_SERVICE_VFSD).unwrap_or(0)
        } else {
            0
        };
        let mut request = new_vfs_request(VFS_IPC_OP_WRITE);
        request.fd = fd;
        request.remote_id = remote_id;
        if is_file {
            request.flags |= VFS_WRITE_FLAG_CURSOR_SYNC;
            request.arg0 = remote.cursor();
        }
        let (chunk_len, response) = match send_vfs_write_chunk(&mut request, &mut wire, chunk_user_ptr, remaining) {
            Ok(result) => result,
            Err(errno) => return partial_or_err(written, errno),
        };
        // A provider cannot have accepted more than it was offered.
        let chunk_written = response.value as usize;
        if chunk_written > chunk_len {
            return partial_or_err(written, LINUX_EINVAL);
        }
        if is_file {
            remote.set_synced_cursor(response.aux, observed_epoch);
        }
        written += chunk_written;
        if chunk_written == 0 || chunk_written < chunk_len {
            break;
        }
        if written < user_len {
            multitask::cond_resched();
        }
    }
    Ok(written as u64)
}
