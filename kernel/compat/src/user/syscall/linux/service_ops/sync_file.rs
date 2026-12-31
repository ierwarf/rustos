//! Linux UAPI for `sync_file` open descriptions (completed or pending GPU RPC
//! fences backed by [`FenceSource`]).

use alloc::sync::Arc;
use core::mem::size_of;
use kernel_ps::api::{FenceSource, FenceState, SyncFileHandle, combine_fence_states};
use kernel_ps::api::handles::VirtgpuPrimeCapability;
use rustos_user_abi::ioctl::{iow, iowr};

use super::local_fd::{LocalFd, current_local_fd};
use super::*;

const LINUX_ENFILE: i64 = 23;
const SYNC_IOC_MERGE: u64 = iowr::<SyncMergeData>(b'>', 3);
const SYNC_IOC_FILE_INFO: u64 = iowr::<SyncFileInfo>(b'>', 4);
const SYNC_IOC_SET_DEADLINE: u64 = iow::<SyncSetDeadline>(b'>', 5);

const DMA_BUF_SYNC_READ: u32 = 1 << 0;
const DMA_BUF_SYNC_WRITE: u32 = 1 << 1;
const DMA_BUF_SYNC_RW: u32 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
const DMA_BUF_SYNC_END: u64 = 1 << 2;
const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = (DMA_BUF_SYNC_RW as u64) | DMA_BUF_SYNC_END;
const DMA_BUF_IOCTL_SYNC: u64 = iow::<DmaBufSync>(b'b', 0);
const DMA_BUF_IOCTL_EXPORT_SYNC_FILE: u64 = iowr::<DmaBufSyncFile>(b'b', 2);
const DMA_BUF_IOCTL_IMPORT_SYNC_FILE: u64 = iow::<DmaBufSyncFile>(b'b', 3);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DmaBufSync {
    flags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct DmaBufSyncFile {
    flags: u32,
    fd: i32,
}

rustos_user_abi::user_wire!(DmaBufSync { flags: u64 });
rustos_user_abi::user_wire!(DmaBufSyncFile { flags: u32, fd: i32 });

const _: () = {
    assert!(size_of::<DmaBufSync>() == 8);
    assert!(size_of::<DmaBufSyncFile>() == 8);
};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SyncMergeData {
    name: [u8; 32],
    fd2: i32,
    fence: i32,
    flags: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SyncFileInfo {
    name: [u8; 32],
    status: i32,
    flags: u32,
    num_fences: u32,
    pad: u32,
    sync_fence_info: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SyncFenceInfo {
    obj_name: [u8; 32],
    driver_name: [u8; 32],
    status: i32,
    flags: u32,
    timestamp_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SyncSetDeadline {
    deadline_ns: u64,
    pad: u64,
}

rustos_user_abi::user_wire!(SyncMergeData {
    name: [u8; 32],
    fd2: i32,
    fence: i32,
    flags: u32,
    pad: u32
});
rustos_user_abi::user_wire!(SyncFileInfo {
    name: [u8; 32],
    status: i32,
    flags: u32,
    num_fences: u32,
    pad: u32,
    sync_fence_info: u64
});
rustos_user_abi::user_wire!(SyncFenceInfo {
    obj_name: [u8; 32],
    driver_name: [u8; 32],
    status: i32,
    flags: u32,
    timestamp_ns: u64
});
rustos_user_abi::user_wire!(SyncSetDeadline {
    deadline_ns: u64,
    pad: u64
});

const _: () = {
    assert!(size_of::<SyncFileInfo>() == 56);
    assert!(size_of::<SyncFenceInfo>() == 80);
};

fn wire_name(bytes: &[u8]) -> [u8; 32] {
    let mut name = [0; 32];
    let len = bytes.len().min(name.len() - 1);
    name[..len].copy_from_slice(&bytes[..len]);
    name
}

fn get(fd: i32) -> Option<LocalFd> {
    let fd = u64::try_from(fd).ok()?;
    current_local_fd(fd).filter(|local| matches!(local, LocalFd::SyncFile(_)))
}

/// Check the exact descriptor's type, not readiness of an arbitrary fd. All
/// members of this type are already signaled and cannot be changed by userspace.
pub(crate) fn is_completed_sync_file(fd: i32) -> bool {
    get(fd).is_some()
}

/// Check whether `fd` is a `sync_file` and wait for it to reach a terminal
/// state if pending. Returns `Ok(false)` when `fd` is not a `sync_file`,
/// `Ok(true)` when signaled, or `Err(errno)` when the fence failed.
pub(crate) fn wait_virtgpu_sync_file(fd: i32) -> LinuxResult<bool> {
    let Some(LocalFd::SyncFile(ref fence)) = get(fd) else {
        return Ok(false);
    };
    match fence.wait_state() {
        FenceState::Signaled { .. } => Ok(true),
        FenceState::Failed { errno } => Err(i64::from(errno).saturating_abs().max(1)),
        FenceState::Pending => Err(LINUX_EIO),
    }
}

pub(crate) fn export_completed_virtgpu_fence(
    timestamp_ns: u64,
    report_fd: impl FnOnce(i32) -> LinuxResult<()>,
) -> LinuxResult<i32> {
    let fence = SyncFileHandle::completed(
        wire_name(b"rustos-virtgpu"),
        timestamp_ns,
        multitask::current_user_job_charge_group(),
    )
    .ok_or(LINUX_ENFILE)?;
    install_handle(fence, report_fd)
}

pub(crate) fn export_pending_virtgpu_fence(
    source: Arc<dyn FenceSource>,
    report_fd: impl FnOnce(i32) -> LinuxResult<()>,
) -> LinuxResult<i32> {
    let fence = SyncFileHandle::pending(
        wire_name(b"rustos-virtgpu"),
        source,
        multitask::current_user_job_charge_group(),
    )
    .ok_or(LINUX_ENFILE)?;
    install_handle(fence, report_fd)
}

/// Like fd_install in Linux: reserve a descriptor, copy the number out, then
/// publish it. A failed copy cannot leak an open fd or close someone's reused fd.
fn install_handle(
    fence: SyncFileHandle,
    report_fd: impl FnOnce(i32) -> LinuxResult<()>,
) -> LinuxResult<i32> {
    let flags = fence.status_flags();
    let entry = multitask::TransferredHandleEntry::from_initial_entry(multitask::HandleEntry::new(
        multitask::KernelHandle::SyncFile(fence),
        multitask::FD_CLOEXEC,
        flags,
    ))
    .ok_or(LINUX_EINVAL)?;
    let (reservation, slots) = multitask::with_current_user_process_state_mut(|_, _, state| {
        state.handles_mut().reserve_slots(1)
    })
    .ok_or(LINUX_EBADF)?
    .ok_or(LINUX_EMFILE)?;
    let cancel = || {
        multitask::with_current_user_process_state_mut(|_, _, state| {
            state.handles_mut().cancel_reservations(reservation, &slots);
        });
    };
    let Ok(fd) = i32::try_from(slots[0]) else {
        cancel();
        return Err(LINUX_EMFILE);
    };
    if let Err(err) = report_fd(fd) {
        cancel();
        return Err(err);
    }
    match multitask::with_current_user_process_state_mut(|_, _, state| {
        state
            .handles_mut()
            .commit_reserved_transfers(reservation, &slots, alloc::vec![entry])
    }) {
        Some(Ok(())) => Ok(fd),
        _ => {
            cancel();
            Err(LINUX_EMFILE)
        }
    }
}

struct MergedFence {
    first: SyncFileHandle,
    second: SyncFileHandle,
}

impl FenceSource for MergedFence {
    fn poll_state(&self) -> FenceState {
        combine_fence_states(self.first.poll_state(), self.second.poll_state())
    }

    fn wait_state(&self) -> FenceState {
        combine_fence_states(self.first.wait_state(), self.second.wait_state())
    }
}

fn describe(
    fence: &SyncFileHandle,
    mut info: SyncFileInfo,
) -> LinuxResult<(SyncFileInfo, Option<SyncFenceInfo>)> {
    if info.flags != 0 || info.pad != 0 {
        return Err(LINUX_EINVAL);
    }
    let (status, timestamp_ns) = match fence.poll_state() {
        FenceState::Pending => (0, 0),
        FenceState::Signaled { timestamp_ns } => {
            let ts = if timestamp_ns != 0 {
                timestamp_ns
            } else {
                crate::arch::rtc::monotonic_nanos().max(1)
            };
            (1, ts)
        }
        FenceState::Failed { errno } => (-errno.saturating_abs().max(1), 0),
    };
    let detail = (info.num_fences != 0).then(|| SyncFenceInfo {
        obj_name: fence.name(),
        driver_name: wire_name(b"rustos"),
        status,
        flags: 0,
        timestamp_ns,
    });
    info.name = fence.name();
    info.status = status;
    info.num_fences = 1;
    Ok((info, detail))
}

fn log_unexpected_dmabuf_errno(request: u64, errno: i64) {
    if matches!(errno, LINUX_ENOSYS | LINUX_EIO) {
        static COUNT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        if COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16 {
            crate::debug::write_debugcon_only_line(
                alloc::format!("fuzz-oracle: unexpected errno op=dma_buf_ioctl req={request:#x} errno={errno}")
                    .as_bytes(),
            );
        }
    }
}

pub(super) fn dma_buf_ioctl(
    prime: &VirtgpuPrimeCapability,
    request: u64,
    arg: u64,
) -> u64 {
    let result = match request {
        DMA_BUF_IOCTL_SYNC => (|| {
            let sync = read_user_struct::<DmaBufSync>(arg)?;
            if sync.flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK != 0 {
                return Err(LINUX_EINVAL);
            }
            if sync.flags & DMA_BUF_SYNC_END == 0 {
                let write = (sync.flags & u64::from(DMA_BUF_SYNC_WRITE)) != 0;
                prime
                    .wait_sync_fences(write)
                    .map_err(|errno| i64::from(errno).saturating_abs().max(1))?;
            }
            Ok(())
        })(),
        DMA_BUF_IOCTL_EXPORT_SYNC_FILE => (|| {
            let mut export = read_user_struct::<DmaBufSyncFile>(arg)?;
            if export.flags == 0 || (export.flags & !DMA_BUF_SYNC_RW) != 0 {
                return Err(LINUX_EINVAL);
            }
            let include_readers = (export.flags & DMA_BUF_SYNC_WRITE) != 0;
            let fence = prime
                .export_sync_file(
                    include_readers,
                    wire_name(b"rustos-dmabuf"),
                    multitask::current_user_job_charge_group(),
                )
                .ok_or(LINUX_ENFILE)?;
            install_handle(fence, |fd| {
                export.fd = fd;
                write_user_struct(arg, &export)
            })
            .map(|_| ())
        })(),
        DMA_BUF_IOCTL_IMPORT_SYNC_FILE => (|| {
            let import = read_user_struct::<DmaBufSyncFile>(arg)?;
            if import.flags == 0 || (import.flags & !DMA_BUF_SYNC_RW) != 0 {
                return Err(LINUX_EINVAL);
            }
            let raw_fd = u64::try_from(import.fd).map_err(|_| LINUX_EBADF)?;
            let Some(local) = current_local_fd(raw_fd) else {
                let exists = multitask::with_current_user_process_state(|_, _, state| {
                    state.handles().get_entry(raw_fd).is_some()
                })
                .unwrap_or(false);
                return Err(if exists { LINUX_EINVAL } else { LINUX_EBADF });
            };
            let LocalFd::SyncFile(ref fence) = local else {
                return Err(LINUX_EINVAL);
            };
            let read = (import.flags & DMA_BUF_SYNC_READ) != 0;
            let write = (import.flags & DMA_BUF_SYNC_WRITE) != 0;
            if !prime.import_sync_file(read, write, fence.clone()) {
                return Err(LINUX_ENOMEM);
            }
            Ok(())
        })(),
        _ => Err(LINUX_ENOTTY),
    };
    if let Err(errno) = result {
        if matches!(
            request,
            DMA_BUF_IOCTL_SYNC | DMA_BUF_IOCTL_EXPORT_SYNC_FILE | DMA_BUF_IOCTL_IMPORT_SYNC_FILE
        ) {
            log_unexpected_dmabuf_errno(request, errno);
        }
    }
    linux_unit_result(result)
}

pub(super) fn ioctl(fence: &SyncFileHandle, request: u64, arg: u64) -> LinuxResult<()> {
    match request {
        SYNC_IOC_FILE_INFO => {
            let (info, detail) = describe(fence, read_user_struct::<SyncFileInfo>(arg)?)?;
            if let Some(detail) = detail {
                write_user_struct(info.sync_fence_info, &detail)?;
            }
            write_user_struct(arg, &info)
        }
        SYNC_IOC_MERGE => {
            let mut merge = read_user_struct::<SyncMergeData>(arg)?;
            if merge.flags != 0 || merge.pad != 0 {
                return Err(LINUX_EINVAL);
            }
            let Some(other) = get(merge.fd2) else {
                return Err(LINUX_ENOENT);
            };
            let LocalFd::SyncFile(other) = &other else {
                unreachable!()
            };
            merge.name[31] = 0;
            let charge_group = multitask::current_user_job_charge_group();
            let merged = match (fence.poll_state(), other.poll_state()) {
                (
                    FenceState::Signaled { timestamp_ns: a },
                    FenceState::Signaled { timestamp_ns: b },
                ) => SyncFileHandle::completed(merge.name, a.max(b), charge_group),
                _ => SyncFileHandle::pending(
                    merge.name,
                    Arc::new(MergedFence {
                        first: fence.clone(),
                        second: other.clone(),
                    }),
                    charge_group,
                ),
            }
            .ok_or(LINUX_ENFILE)?;
            install_handle(merged, |fd| {
                merge.fence = fd;
                write_user_struct(arg, &merge)
            })
            .map(|_| ())
        }
        SYNC_IOC_SET_DEADLINE => {
            let deadline = read_user_struct::<SyncSetDeadline>(arg)?;
            if deadline.pad != 0 {
                return Err(LINUX_EINVAL);
            }
            Ok(())
        }
        _ => Err(LINUX_ENOTTY),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_sync_file_uapi_layout_and_terminal_details() {
        assert_eq!(SYNC_IOC_MERGE, 0xc030_3e03);
        assert_eq!(SYNC_IOC_FILE_INFO, 0xc038_3e04);
        assert_eq!(SYNC_IOC_SET_DEADLINE, 0x4010_3e05);
        let fence = SyncFileHandle::completed(wire_name(b"virtgpu"), 1234, None).unwrap();
        let probe = SyncFileInfo {
            name: [0; 32],
            status: 0,
            flags: 0,
            num_fences: 0,
            pad: 0,
            sync_fence_info: 0,
        };
        let (info, details) = describe(&fence, probe).unwrap();
        assert_eq!((info.num_fences, info.status), (1, 1));
        assert!(details.is_none());
        let (_, details) = describe(
            &fence,
            SyncFileInfo {
                num_fences: 1,
                ..probe
            },
        )
        .unwrap();
        let details = details.unwrap();
        assert_eq!((details.status, details.timestamp_ns), (1, 1234));
        assert!(matches!(
            describe(&fence, SyncFileInfo { pad: 1, ..probe }),
            Err(LINUX_EINVAL)
        ));
        // A signaled fence with zero timestamp must still report a non-zero
        // timestamp so Chromium's `ui/gfx/gpu_fence.cc` accepts it cleanly.
        let zero_ts = SyncFileHandle::completed(wire_name(b"dmabuf"), 0, None).unwrap();
        let (_, zero_details) = describe(
            &zero_ts,
            SyncFileInfo {
                num_fences: 1,
                ..probe
            },
        )
        .unwrap();
        let zero_details = zero_details.unwrap();
        assert_eq!(zero_details.status, 1);
        assert!(zero_details.timestamp_ns > 0);
    }

    #[test]
    fn linux_dma_buf_sync_file_ioctl_numbers_match_uapi() {
        assert_eq!(DMA_BUF_IOCTL_SYNC, 0x4008_6200);
        assert_eq!(DMA_BUF_IOCTL_EXPORT_SYNC_FILE, 0xc008_6202);
        assert_eq!(DMA_BUF_IOCTL_IMPORT_SYNC_FILE, 0x4008_6203);
    }
}
