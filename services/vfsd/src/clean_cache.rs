//! Custody helpers for Ring 0 clean file-page cache (`SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER`).

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use rustos_user_abi::syscall::{
    RustosVfsCleanCacheArgs, RustosVfsCleanDirtyEntry, SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER,
    VFS_CLEAN_CACHE_ABI_VERSION, VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE,
    VFS_CLEAN_CACHE_FLAG_WRITABLE, VFS_CLEAN_CACHE_MAX_DRAIN_PAGES,
    VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES, VFS_CLEAN_CACHE_OP_ACK_DIRTY, VFS_CLEAN_CACHE_OP_BIND,
    VFS_CLEAN_CACHE_OP_DRAIN_DIRTY, VFS_CLEAN_CACHE_OP_PREWARM, VFS_CLEAN_CACHE_OP_RETIRE,
    VFS_CLEAN_CACHE_OP_SET_FLAGS, VFS_CLEAN_CACHE_OP_SUPPLY,
};
#[cfg(test)]
use rustos_user_abi::syscall::RustosVfsCleanDirtyEntry;

static INOTIFY_SYNCED: AtomicBool = AtomicBool::new(false);
static WRITABLE_BOUND: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn is_enabled() -> bool {
    cfg!(not(test)) && crate::block::uses_file_pages()
}

#[inline]
pub(crate) fn has_writable_bound() -> bool {
    is_enabled() && WRITABLE_BOUND.load(Ordering::Acquire)
}

#[cfg(not(test))]
#[inline]
fn call_broker(args: &RustosVfsCleanCacheArgs) -> i64 {
    unsafe {
        rustos_svc_runtime::syscall::syscall1(
            SYS_RUSTOS_VFS_CLEAN_CACHE_BROKER,
            (args as *const RustosVfsCleanCacheArgs) as u64,
        ) as i64
    }
}

pub(crate) fn retire_hook(volume: u64, object: u64, generation: u64) {
    if !is_enabled() {
        return;
    }
    #[cfg(not(test))]
    {
        let args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_RETIRE,
            volume,
            object,
            generation,
            ..RustosVfsCleanCacheArgs::default()
        };
        let _ = call_broker(&args);
    }
    #[cfg(test)]
    let _ = (volume, object, generation);
}

pub(crate) fn retire_all() {
    // Retirement preserves unacknowledged dirty pages, so later ordinary
    // drains must not be suppressed merely because bindings were retired.
    retire_hook(0, 0, 0);
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn bind(
    remote_id: u64,
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    writable: bool,
) -> bool {
    if !is_enabled() || remote_id == 0 {
        return false;
    }
    #[cfg(not(test))]
    {
        let args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_BIND,
            volume,
            object,
            generation,
            dvm_generation,
            proof_serial,
            file_len,
            remote_id,
            flags: if writable {
                VFS_CLEAN_CACHE_FLAG_WRITABLE
            } else {
                0
            },
            ..RustosVfsCleanCacheArgs::default()
        };
        if call_broker(&args) < 0 {
            return false;
        }
        if writable {
            WRITABLE_BOUND.store(true, Ordering::Release);
        }
        true
    }
    #[cfg(test)]
    let _ = (
        remote_id,
        volume,
        object,
        generation,
        dvm_generation,
        proof_serial,
        file_len,
        writable,
    );
    #[cfg(test)]
    false
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn supply(
    volume: u64,
    object: u64,
    generation: u64,
    dvm_generation: u64,
    proof_serial: u64,
    file_len: u64,
    offset: u64,
    data: &[u8],
    remote_id: u64,
) {
    let Some(end) = offset.checked_add(data.len() as u64) else {
        return;
    };
    if !is_enabled()
        || data.is_empty()
        || !offset.is_multiple_of(4096)
        || end > file_len
        || (!data.len().is_multiple_of(4096) && end != file_len)
    {
        return;
    }
    #[cfg(not(test))]
    {
        let chunk_max = VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES;
        let mut done = 0usize;
        while done < data.len() {
            let chunk_len = (data.len() - done).min(chunk_max);
            let args = RustosVfsCleanCacheArgs {
                abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
                op: VFS_CLEAN_CACHE_OP_SUPPLY,
                volume,
                object,
                generation,
                dvm_generation,
                proof_serial,
                file_len,
                offset: offset + done as u64,
                data_ptr: data[done..].as_ptr() as u64,
                data_len: chunk_len as u64,
                remote_id: if done == 0 { remote_id } else { 0 },
                flags: 0,
            };
            if call_broker(&args) < 0 {
                break;
            }
            done += chunk_len;
        }
    }
    #[cfg(test)]
    let _ = (
        volume,
        object,
        generation,
        dvm_generation,
        proof_serial,
        file_len,
        offset,
        data,
        remote_id,
    );
}

/// Called with the VFS state serialized. Cache only an acknowledged state,
/// never an attempted transition. Activation failures must prevent admission;
/// deactivation failures conservatively leave the bypass disabled.
pub(crate) fn sync_inotify(active: bool) -> Result<(), i32> {
    if !is_enabled() || INOTIFY_SYNCED.load(Ordering::Acquire) == active {
        return Ok(());
    }
    #[cfg(not(test))]
    {
        let flags = if active {
            VFS_CLEAN_CACHE_FLAG_INOTIFY_ACTIVE
        } else {
            0
        };
        let args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_SET_FLAGS,
            flags,
            ..RustosVfsCleanCacheArgs::default()
        };
        let status = call_broker(&args);
        if status < 0 {
            return Err((-status) as i32);
        }
        INOTIFY_SYNCED.store(active, Ordering::Release);
    }
    Ok(())
}

pub(crate) fn prewarm(pages: usize) {
    if !is_enabled() || pages == 0 {
        return;
    }
    #[cfg(not(test))]
    {
        let args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_PREWARM,
            data_len: pages as u64,
            ..RustosVfsCleanCacheArgs::default()
        };
        let _ = call_broker(&args);
    }
    #[cfg(test)]
    let _ = pages;
}

#[cfg(not(test))]
pub(crate) fn drain_dirty(
    volume: u64,
    object: u64,
    force: bool,
    staging: &mut alloc::vec::Vec<u8>,
    mut flush_batch: impl FnMut(&[RustosVfsCleanDirtyEntry], &[u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    if !is_enabled() || (!force && !WRITABLE_BOUND.load(Ordering::Acquire)) {
        return Ok(());
    }
    let batch_bytes = VFS_CLEAN_CACHE_MAX_DRAIN_PAGES * 4096;
    if staging.len() < batch_bytes {
        staging.resize(batch_bytes, 0);
    }
    let mut descs = [RustosVfsCleanDirtyEntry::default(); VFS_CLEAN_CACHE_MAX_DRAIN_PAGES];
    loop {
        let drain_args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_DRAIN_DIRTY,
            volume,
            object,
            offset: descs.as_mut_ptr() as u64,
            data_ptr: staging.as_mut_ptr() as u64,
            data_len: VFS_CLEAN_CACHE_MAX_DRAIN_PAGES as u64,
            ..RustosVfsCleanCacheArgs::default()
        };
        let res = call_broker(&drain_args);
        if res < 0 {
            return Err((-res) as i32);
        }
        let count = res as usize;
        if count == 0 {
            return Ok(());
        }
        if count > VFS_CLEAN_CACHE_MAX_DRAIN_PAGES {
            return Err(5);
        }
        flush_batch(&descs[..count], &staging[..count * 4096])?;
        let ack_args = RustosVfsCleanCacheArgs {
            abi_version: VFS_CLEAN_CACHE_ABI_VERSION,
            op: VFS_CLEAN_CACHE_OP_ACK_DIRTY,
            offset: descs.as_ptr() as u64,
            data_len: count as u64,
            ..RustosVfsCleanCacheArgs::default()
        };
        let ack = call_broker(&ack_args);
        if ack < 0 {
            return Err((-ack) as i32);
        }
        if count < VFS_CLEAN_CACHE_MAX_DRAIN_PAGES {
            return Ok(());
        }
    }
}

#[cfg(test)]
pub(crate) fn drain_dirty(
    _volume: u64,
    _object: u64,
    _force: bool,
    _staging: &mut alloc::vec::Vec<u8>,
    _flush_batch: impl FnMut(&[RustosVfsCleanDirtyEntry], &[u8]) -> Result<(), i32>,
) -> Result<(), i32> {
    Ok(())
}
