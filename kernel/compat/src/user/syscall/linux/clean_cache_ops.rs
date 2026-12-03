//! `VfsPolicy`-gated custody broker for the Ring 0 clean file-page cache.
//!
//! Only `vfsd` holding a live `IPC_SERVICE_VFSD` endpoint lease may supply,
//! bind, retire, or toggle bypass flags on the cache. Proof validation always
//! delegates to `block_broker_ops::read_proof::verify_live_clean_cache`.

use super::*;

use rustos_user_abi::syscall::{
    IPC_SERVICE_VFSD, RustosVfsCleanCacheArgs, RustosVfsCleanDirtyEntry, ServiceCapability,
    VFS_CLEAN_CACHE_ABI_VERSION, VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE,
    VFS_CLEAN_CACHE_FLAG_WRITABLE, VFS_CLEAN_CACHE_MAX_DRAIN_PAGES,
    VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES, VFS_CLEAN_CACHE_OP_ACK_DIRTY, VFS_CLEAN_CACHE_OP_BIND,
    VFS_CLEAN_CACHE_OP_DRAIN_DIRTY, VFS_CLEAN_CACHE_OP_PREWARM, VFS_CLEAN_CACHE_OP_RETIRE,
    VFS_CLEAN_CACHE_OP_SET_FLAGS, VFS_CLEAN_CACHE_OP_SUPPLY,
};

use crate::vfs_clean_cache::{self, CleanCacheError};

pub(super) fn syscall_linux_rustos_vfs_clean_cache_broker(args_ptr: u64) -> u64 {
    linux_result((|| {
        let args: RustosVfsCleanCacheArgs =
            require_capability_and_read_args(ServiceCapability::VfsPolicy, args_ptr)?;
        if args.abi_version != VFS_CLEAN_CACHE_ABI_VERSION {
            return Err(LINUX_EINVAL);
        }
        let pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
        let (owner, vfsd_epoch) =
            ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_VFSD)
                .ok_or(LINUX_EPERM)?;
        if owner != pid || vfsd_epoch == 0 {
            return Err(LINUX_EPERM);
        }
        match args.op {
            VFS_CLEAN_CACHE_OP_SUPPLY => broker_supply(&args, vfsd_epoch),
            VFS_CLEAN_CACHE_OP_BIND => broker_bind(&args, vfsd_epoch),
            VFS_CLEAN_CACHE_OP_RETIRE => broker_retire(&args, vfsd_epoch),
            VFS_CLEAN_CACHE_OP_SET_FLAGS => broker_set_flags(&args),
            VFS_CLEAN_CACHE_OP_PREWARM => broker_prewarm(&args, vfsd_epoch),
            VFS_CLEAN_CACHE_OP_DRAIN_DIRTY => broker_drain_dirty(&args, vfsd_epoch),
            VFS_CLEAN_CACHE_OP_ACK_DIRTY => broker_ack_dirty(&args, vfsd_epoch),
            _ => Err(LINUX_EINVAL),
        }
    })())
}

fn map_clean_error(err: CleanCacheError) -> i64 {
    match err {
        CleanCacheError::Invalid => LINUX_EINVAL,
        CleanCacheError::Fault(errno) => errno,
    }
}

fn broker_supply(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if args.flags != 0 || args.data_ptr == 0 || args.data_len == 0 {
        return Err(LINUX_EINVAL);
    }
    let data_len = usize::try_from(args.data_len).map_err(|_| LINUX_EINVAL)?;
    if data_len > VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES {
        return Err(LINUX_EINVAL);
    }
    vfs_clean_cache::supply_pages(
        vfsd_epoch,
        args.volume,
        args.object,
        args.generation,
        args.dvm_generation,
        args.proof_serial,
        args.file_len,
        args.offset,
        data_len,
        args.remote_id,
        |src_off, dst| {
            let ptr = args
                .data_ptr
                .checked_add(src_off as u64)
                .ok_or(LINUX_EFAULT)?;
            read_user_bytes(ptr, dst)
        },
    )
    .map_err(map_clean_error)?;
    // Verify proof after publishing so any stale DVM generation retires before returning.
    if !block_broker_ops::read_proof::verify_live_clean_cache(
        vfsd_epoch,
        args.dvm_generation,
        args.proof_serial,
    ) {
        vfs_clean_cache::retire(vfsd_epoch, args.volume, args.object, args.generation);
        return Err(LINUX_ESTALE);
    }
    Ok(0)
}

fn broker_bind(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if (args.flags & !VFS_CLEAN_CACHE_FLAG_WRITABLE) != 0
        || args.offset != 0
        || args.data_ptr != 0
        || args.data_len != 0
        || args.remote_id == 0
    {
        return Err(LINUX_EINVAL);
    }
    if !block_broker_ops::read_proof::verify_live_clean_cache(
        vfsd_epoch,
        args.dvm_generation,
        args.proof_serial,
    ) {
        return Err(LINUX_ESTALE);
    }
    let writable = (args.flags & VFS_CLEAN_CACHE_FLAG_WRITABLE) != 0;
    vfs_clean_cache::bind_remote_with_mode(
        vfsd_epoch,
        args.remote_id,
        args.volume,
        args.object,
        args.generation,
        args.dvm_generation,
        args.proof_serial,
        args.file_len,
        writable,
    )
    .map_err(map_clean_error)?;
    Ok(0)
}

fn broker_retire(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if args.flags != 0
        || args.offset != 0
        || args.data_ptr != 0
        || args.data_len != 0
        || args.remote_id != 0
    {
        return Err(LINUX_EINVAL);
    }
    vfs_clean_cache::retire(vfsd_epoch, args.volume, args.object, args.generation);
    Ok(0)
}

fn broker_set_flags(args: &RustosVfsCleanCacheArgs) -> LinuxResult<u64> {
    if (args.flags & !VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE) != 0
        || args.volume != 0
        || args.object != 0
        || args.generation != 0
        || args.proof_serial != 0
        || args.file_len != 0
        || args.offset != 0
        || args.data_ptr != 0
        || args.data_len != 0
        || args.remote_id != 0
    {
        return Err(LINUX_EINVAL);
    }
    vfs_clean_cache::set_inotify_active((args.flags & VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE) != 0);
    Ok(0)
}

fn broker_prewarm(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if args.flags != 0
        || args.volume != 0
        || args.object != 0
        || args.generation != 0
        || args.dvm_generation != 0
        || args.proof_serial != 0
        || args.file_len != 0
        || args.offset != 0
        || args.data_ptr != 0
        || args.remote_id != 0
    {
        return Err(LINUX_EINVAL);
    }
    let pages = usize::try_from(args.data_len).map_err(|_| LINUX_EINVAL)?;
    vfs_clean_cache::prewarm(vfsd_epoch, pages).map_err(map_clean_error)?;
    Ok(0)
}

fn broker_drain_dirty(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if args.flags != 0 || args.offset == 0 || args.data_ptr == 0 || args.data_len == 0 {
        return Err(LINUX_EINVAL);
    }
    let max_pages = usize::try_from(args.data_len).map_err(|_| LINUX_EINVAL)?;
    if max_pages > VFS_CLEAN_CACHE_MAX_DRAIN_PAGES {
        return Err(LINUX_EINVAL);
    }
    let desc_stride = size_of::<RustosVfsCleanDirtyEntry>() as u64;
    let count = vfs_clean_cache::drain_dirty(
        vfsd_epoch,
        args.volume,
        args.object,
        max_pages,
        |idx, entry, page_bytes| {
            let desc_dst = args
                .offset
                .checked_add((idx as u64).checked_mul(desc_stride).ok_or(LINUX_EINVAL)?)
                .ok_or(LINUX_EINVAL)?;
            let desc_raw = unsafe {
                core::slice::from_raw_parts(
                    (&entry as *const RustosVfsCleanDirtyEntry).cast::<u8>(),
                    size_of::<RustosVfsCleanDirtyEntry>(),
                )
            };
            write_user_bytes(desc_dst, desc_raw)?;
            let data_dst = args
                .data_ptr
                .checked_add((idx as u64).checked_mul(4096).ok_or(LINUX_EINVAL)?)
                .ok_or(LINUX_EINVAL)?;
            write_user_bytes(data_dst, page_bytes)
        },
    )
    .map_err(map_clean_error)?;
    Ok(count as u64)
}

fn broker_ack_dirty(args: &RustosVfsCleanCacheArgs, vfsd_epoch: u64) -> LinuxResult<u64> {
    if args.flags != 0 || args.offset == 0 || args.data_ptr != 0 || args.data_len == 0 {
        return Err(LINUX_EINVAL);
    }
    let count = usize::try_from(args.data_len).map_err(|_| LINUX_EINVAL)?;
    if count > VFS_CLEAN_CACHE_MAX_DRAIN_PAGES {
        return Err(LINUX_EINVAL);
    }
    let mut entries = [RustosVfsCleanDirtyEntry::default(); VFS_CLEAN_CACHE_MAX_DRAIN_PAGES];
    let byte_len = count
        .checked_mul(size_of::<RustosVfsCleanDirtyEntry>())
        .ok_or(LINUX_EINVAL)?;
    let raw = unsafe {
        core::slice::from_raw_parts_mut(entries.as_mut_ptr().cast::<u8>(), byte_len)
    };
    read_user_bytes(args.offset, raw)?;
    vfs_clean_cache::ack_dirty(vfsd_epoch, &entries[..count]).map_err(map_clean_error)?;
    Ok(0)
}
