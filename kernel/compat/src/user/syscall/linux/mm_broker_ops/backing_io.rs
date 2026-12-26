//! Backing lookup, bounded VFS reads, result publication, and validation.
//!
//! - **Owner:** `kernel-compat` resolves target handles and validates broker
//!   envelope geometry; `vfsd` owns remote file bytes.
//! - **Boundary:** FD numbers, offsets, lengths, addresses, protection masks,
//!   out-buffers, and `vfsd` replies are untrusted until validated here.
//! - **Lifecycle:** Resolve FD under exact target generation → read chunks
//!   outside process-state locks within caller budget → write output or undo
//!   a newly published mapping on out-buffer failure.
//! - **Concurrency:** No process-state lock spans `vfsd` IPC; bulk-read
//!   transfer entries are released on every exit path.
//! - **Failure:** Non-canonical/wrapping ranges, unsupported protections,
//!   missing rights, short bulk replies, and deadline expiry fail with typed
//!   Linux errnos.
//! - **Forbidden:** No unbounded `vfsd` waits, no leaked transfer entries, and
//!   no silently dropped mapping result write failures.
//! - **Evidence:** `memory-map` and `mm_broker_ops/tests.rs`.

use super::*;

// Keep successive positioned reads page aligned, including fallback after
// a busy bulk worker. The inline reply header occupies part of its last page.
const FILE_COPY_CHUNK: usize = VFS_IPC_PAYLOAD_CAPACITY / PAGE_SIZE as usize * PAGE_SIZE as usize;
const _: () = assert!(FILE_COPY_CHUNK != 0);
/// Chunk size used by `copy_file_mapping` when the mapping is large enough for
/// `VFS_IPC_OP_BULK_READ` (1 MiB -> 64 IPCs for a 64 MiB file instead of ~1,000).
const FILE_COPY_BULK_CHUNK: usize = 1024 * 1024;
const LINUX_EOPNOTSUPP_ERRNO: i64 = 95;

pub(super) fn file_mapping_source(t: MmTarget, fd: u64) -> Result<FileMappingSource, i64> {
    let Some(source) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
            if !entry.rights().allows_read() {
                return Err(LINUX_EACCES);
            }
            match entry.handle() {
                KernelHandle::KernelVfs(kv) if kv.kind() == RemoteVfsHandleKind::File => {
                    Ok(FileMappingSource::KernelVfs(kv.clone()))
                }
                KernelHandle::RemoteVfs(remote) if remote.kind() == RemoteVfsHandleKind::File => {
                    Ok(FileMappingSource::Remote {
                        remote_id: remote.remote_id(),
                        path: remote.path(),
                    })
                }
                _ => Err(LINUX_EINVAL),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    source
}

pub(super) fn memfd_source(t: MmTarget, fd: u64, writable: bool) -> Result<MemfdHandle, i64> {
    memfd_source_with_may_write(t, fd, writable).map(|(memfd, _)| memfd)
}

pub(super) fn memfd_source_with_may_write(
    t: MmTarget,
    fd: u64,
    writable: bool,
) -> Result<(MemfdHandle, bool), i64> {
    let Some(source) = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |process_state| {
            let entry = process_state.handles().get_entry(fd).ok_or(LINUX_EBADF)?;
            let may_write = entry.rights().allows_write();
            match entry.handle() {
                KernelHandle::Kcov(kcov) => {
                    let memfd = kcov.memfd().ok_or(LINUX_EINVAL)?;
                    if !entry.rights().allows_read() || (writable && !may_write) {
                        return Err(LINUX_EACCES);
                    }
                    Ok((memfd, may_write))
                }
                KernelHandle::Memfd(memfd) => {
                    if !entry.rights().allows_read() || (writable && !may_write) {
                        return Err(LINUX_EACCES);
                    }
                    Ok((memfd.clone(), may_write))
                }
                _ => Err(LINUX_EINVAL),
            }
        },
    ) else {
        return Err(LINUX_ESRCH);
    };
    source
}

/// Reads up to `VFS_BULK_READ_MAX_BYTES` from `remote_id` via `VFS_IPC_OP_BULK_READ`
/// using the queued handle-receiving IPC transport (never rendezvous) so `vfsd`
/// can offload the transfer to a transient worker and return a sealed memfd.
fn call_remote_vfs_bulk_read(
    remote_id: u64,
    client_pid: u64,
    offset: u64,
    dest: &mut [u8],
    deadline: CallerDeadline,
) -> Result<usize, i64> {
    let want = dest.len().min(VFS_BULK_READ_MAX_BYTES);
    if want == 0 {
        return Ok(0);
    }
    let mut request = new_vfs_request(VFS_IPC_OP_BULK_READ);
    request.remote_id = remote_id;
    request.pid = client_pid;
    request.arg0 = offset;
    request.arg1 = want as u64;
    let request_bytes = as_bytes(request.as_ref());
    let (response_bytes, entries) =
        ipc_ops::call_service_endpoint_with_received_entries_with_timeout(
            IPC_SERVICE_VFSD,
            request_bytes,
            1,
            // The wait is the class limit or what remains of the caller's
            // budget, whichever ends first.
            deadline.cap_timeout_ms(ipc_ops::ServiceIpcClass::BulkData.timeout_ms())?,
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
    if response.status != 0 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(i64::from(response.status));
    }
    if response.bytes_read == 0 {
        let extra_handles = !entries.is_empty();
        ipc_ops::drop_transfer_entries(entries);
        return if extra_handles {
            Err(LINUX_EINVAL)
        } else {
            Ok(0)
        };
    }
    let Ok(bytes_read) = usize::try_from(response.bytes_read) else {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    };
    if bytes_read > want || entries.len() != 1 {
        ipc_ops::drop_transfer_entries(entries);
        return Err(LINUX_EINVAL);
    }
    let copied = match entries[0].entry().handle() {
        KernelHandle::Memfd(memfd) => memfd.read_at(0, &mut dest[..bytes_read]),
        _ => {
            ipc_ops::drop_transfer_entries(entries);
            return Err(LINUX_EINVAL);
        }
    };
    ipc_ops::drop_transfer_entries(entries);
    if copied != bytes_read {
        return Err(LINUX_EIO);
    }
    Ok(bytes_read)
}

/// Fills `buf` from `source` at `offset`, short only at end of file.
pub(super) fn read_source_range(
    t: MmTarget,
    source: &FileMappingSource,
    offset: u64,
    buf: &mut [u8],
    deadline: CallerDeadline,
) -> Result<usize, i64> {
    let mut filled = 0usize;
    while filled < buf.len() {
        // Every vfsd round trip starts only with budget left.
        deadline.remaining_ms()?;
        let file_offset = offset.checked_add(filled as u64).ok_or(LINUX_EOVERFLOW)?;
        let count = buf.len() - filled;
        let read = match source {
            FileMappingSource::KernelVfs(kv) => {
                let desc =
                    super::super::kernel_vfs::KernelVfsDescription::as_desc(kv).ok_or(LINUX_EBADF)?;
                desc.pread(file_offset, &mut buf[filled..])?
            }
            FileMappingSource::Remote { remote_id, path } => {
                match kernel_io_manager::api::block::read_bootstrap_file_range(
                    path,
                    file_offset,
                    &mut buf[filled..],
                ) {
                    Ok(Some(read)) => read,
                    Ok(None) => {
                        let cache_hit = crate::vfs_clean_cache::try_read_range(
                            *remote_id,
                            file_offset,
                            count,
                            block_broker_ops::read_proof::verify_live_clean_cache,
                            |copied_so_far, bytes| {
                                buf[filled + copied_so_far..filled + copied_so_far + bytes.len()]
                                    .copy_from_slice(bytes);
                                Ok(())
                            },
                        )?;
                        match cache_hit {
                            crate::vfs_clean_cache::CacheReadOutcome::Hit { copied, eof } => {
                                filled += copied;
                                if eof || filled >= buf.len() {
                                    break;
                                }
                                continue;
                            }
                            crate::vfs_clean_cache::CacheReadOutcome::Miss => {}
                        }
                        let bulk = if count >= VFS_BULK_READ_MIN_BYTES {
                            match call_remote_vfs_bulk_read(
                                *remote_id,
                                t.pid,
                                file_offset,
                                &mut buf[filled..],
                                deadline,
                            ) {
                                Ok(read) => Some(read),
                                // Transient worker saturation or unsupported virtual file:
                                // fall back seamlessly to inline `PREAD64`.
                                Err(LINUX_EAGAIN | LINUX_EOPNOTSUPP_ERRNO) => None,
                                Err(errno) => return Err(errno),
                            }
                        } else {
                            None
                        };
                        if let Some(read) = bulk {
                            read
                        } else {
                            let bytes = offload_ops::call_remote_vfs_read_bytes(
                                *remote_id,
                                t.pid,
                                file_offset,
                                // Return to the cache/proof check after every inline
                                // reply: a read-ahead fill may cover the next page.
                                count.min(FILE_COPY_CHUNK),
                                deadline,
                            )?;
                            let read = bytes.len().min(count);
                            buf[filled..filled + read].copy_from_slice(&bytes[..read]);
                            read
                        }
                    }
                    Err(_) => return Err(LINUX_EIO),
                }
            }
        };
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

pub(super) fn copy_file_mapping(
    t: MmTarget,
    start: u64,
    len: usize,
    offset: u64,
    source: &FileMappingSource,
    deadline: CallerDeadline,
) -> Result<(), i64> {
    let mut copied = 0usize;
    let chunk_cap = if len >= VFS_BULK_READ_MIN_BYTES {
        FILE_COPY_BULK_CHUNK
    } else {
        FILE_COPY_CHUNK
    };
    let mut chunk = vec![0; chunk_cap.min(len)];

    while copied < len {
        let count = (len - copied).min(chunk.len());
        let file_offset = offset.checked_add(copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let read = read_source_range(t, source, file_offset, &mut chunk[..count], deadline)?;
        if read == 0 {
            break;
        }

        let dest = start.checked_add(copied as u64).ok_or(LINUX_EOVERFLOW)?;
        let Some(result) = multitask::with_process_state_by_generation_mut(
            t.pid,
            t.process_generation,
            t.mm_generation,
            |process_state| {
                process_state
                    .address_space()
                    .initialize_user_bytes(VirtAddr::new(dest), &chunk[..read])
                    .map_err(address_space_error_to_linux_errno)
            },
        ) else {
            return Err(LINUX_ESRCH);
        };
        result?;
        copied += read;
        if read < count {
            break;
        }
    }
    Ok(())
}

/// Reports a freshly published mapping to the broker caller.
///
/// The mapping is already live in the target when the result is written, and
/// the caller only learns of it through that result. A failed write (bad or
/// short out buffer, unmapped page) would therefore leave a mapping nobody
/// knows about, so it is retired through the ordinary unmap path before the
/// error is returned.
pub(super) fn publish_map_result(
    args: &RustosMmBrokerArgs,
    t: MmTarget,
    result: &RustosMmMapBrokerResult,
) -> Result<(), i64> {
    let Err(errno) = write_out(args, result) else {
        return Ok(());
    };
    let undo = RustosMmBrokerArgs {
        addr: result.addr,
        len: args.len,
        ..*args
    };
    // `broker_unmap` names its own refusal; the write error is the one the
    // caller must see.
    let _ = broker_unmap(&undo, t);
    Err(errno)
}

pub(super) fn write_out<T: rustos_user_abi::wire::UserWire>(
    args: &RustosMmBrokerArgs,
    value: &T,
) -> Result<(), i64> {
    if args.out_ptr == 0 {
        return Ok(());
    }
    if args.out_len < core::mem::size_of::<T>() as u64 {
        return Err(LINUX_EINVAL);
    }
    write_user_struct_as(args.out_ptr, value)
}

pub(super) fn broker_rights(rights: kernel_object::api::handle::HandleRights) -> u64 {
    let mut value = 0;
    if rights.allows_read() {
        value |= MM_BROKER_FD_RIGHT_READ;
    }
    if rights.allows_write() {
        value |= MM_BROKER_FD_RIGHT_WRITE;
    }
    if rights.allows_shared_map() {
        value |= MM_BROKER_FD_RIGHT_MAP;
    }
    value
}

pub(super) fn copy_path(result: &mut RustosMmFdBrokerResult, path: &str) {
    let bytes = path.as_bytes();
    let len = bytes.len().min(MM_BROKER_PATH_CAPACITY);
    result.path[..len].copy_from_slice(&bytes[..len]);
    result.path_len = len as u32;
}

pub(super) fn checked_len(len: u64) -> Result<usize, i64> {
    if len == 0 {
        return Err(LINUX_EINVAL);
    }
    usize::try_from(len).map_err(|_| LINUX_EINVAL)
}

pub(super) fn checked_page_addr(addr: u64) -> Result<u64, i64> {
    if addr == 0 || !addr.is_multiple_of(PAGE_SIZE) {
        return Err(LINUX_EINVAL);
    }
    VirtAddr::try_new(addr).map_err(|_| LINUX_EINVAL)?;
    Ok(addr)
}

pub(super) fn checked_mapping_end(start: u64, page_count: usize) -> Result<u64, i64> {
    let span = u64::try_from(page_count)
        .ok()
        .and_then(|pages| pages.checked_mul(PAGE_SIZE))
        .ok_or(LINUX_EOVERFLOW)?;
    let end = start.checked_add(span).ok_or(LINUX_EOVERFLOW)?;
    if end == 0 {
        return Err(LINUX_EOVERFLOW);
    }
    VirtAddr::try_new(end - 1).map_err(|_| LINUX_EINVAL)?;
    Ok(end)
}

pub(super) fn page_count(len: usize) -> Result<usize, i64> {
    Ok(len
        .checked_add(PAGE_SIZE as usize - 1)
        .ok_or(LINUX_EINVAL)?
        / PAGE_SIZE as usize)
}

pub(super) fn protection_to_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    if linux_prot_is_rwx(prot) {
        return Err(LINUX_EACCES);
    }
    owned_protection_to_page_flags(prot)
}

pub(super) fn validate_target_exec_policy(t: MmTarget, prot: u64) -> Result<(), i64> {
    if !linux_prot_is_rwx(prot) {
        return Ok(());
    }
    let allowed = multitask::with_process_state_by_generation_mut(
        t.pid,
        t.process_generation,
        t.mm_generation,
        |state| {
            state
                .address_space()
                .exec_memory_policy()
                .permits(true, true)
        },
    )
    .ok_or(LINUX_ESRCH)?;
    if allowed {
        Ok(())
    } else {
        Err(LINUX_EACCES)
    }
}

pub(super) fn linux_prot_is_rwx(prot: u64) -> bool {
    prot & linux_abi::PROT_WRITE != 0 && prot & linux_abi::PROT_EXEC != 0
}

pub(super) fn owned_protection_to_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    let supported = linux_abi::PROT_READ | linux_abi::PROT_WRITE | linux_abi::PROT_EXEC;
    if prot & !supported != 0 {
        return Err(LINUX_EINVAL);
    }
    let mut flags = PageTableFlags::NO_EXECUTE;
    if prot == 0 {
        flags |= paging::USER_INACCESSIBLE_LEAF;
    }
    if prot & linux_abi::PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if prot & linux_abi::PROT_EXEC != 0 {
        flags.remove(PageTableFlags::NO_EXECUTE);
    }
    Ok(flags)
}

pub(super) fn surface_page_flags(prot: u64) -> Result<PageTableFlags, i64> {
    let supported = linux_abi::PROT_READ | linux_abi::PROT_WRITE;
    if prot & !supported != 0 || prot & linux_abi::PROT_EXEC != 0 {
        return Err(LINUX_EINVAL);
    }
    let mut flags = PageTableFlags::NO_EXECUTE;
    if prot & linux_abi::PROT_WRITE != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    Ok(flags)
}

pub(super) fn memfd_error_to_errno(err: MemfdError) -> i64 {
    match err {
        MemfdError::Busy => LINUX_EBUSY,
        MemfdError::InvalidArgument => LINUX_EINVAL,
        MemfdError::NoMemory => LINUX_ENOMEM,
        MemfdError::PermissionDenied => LINUX_EACCES,
    }
}
