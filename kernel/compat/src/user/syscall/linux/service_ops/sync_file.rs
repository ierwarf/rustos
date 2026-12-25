//! Linux UAPI for immutable, successfully completed sync_files. The GPU RPC
//! provider owns and waits for the real fence before constructing this fd.

use core::mem::size_of;
use kernel_ps::api::SyncFileHandle;
use rustos_user_abi::ioctl::{iow, iowr};

use super::local_fd::{LocalFd, current_local_fd};
use super::*;

const LINUX_ENFILE: i64 = 23;
const SYNC_IOC_MERGE: u64 = iowr::<SyncMergeData>(b'>', 3);
const SYNC_IOC_FILE_INFO: u64 = iowr::<SyncFileInfo>(b'>', 4);
const SYNC_IOC_SET_DEADLINE: u64 = iow::<SyncSetDeadline>(b'>', 5);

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

pub(crate) fn export_completed_virtgpu_fence(
    timestamp_ns: u64,
    report_fd: impl FnOnce(i32) -> LinuxResult<()>,
) -> LinuxResult<i32> {
    install(wire_name(b"rustos-virtgpu"), timestamp_ns, report_fd)
}

/// Like fd_install in Linux: reserve a descriptor, copy the number out, then
/// publish it. A failed copy cannot leak an open fd or close someone's reused fd.
fn install(
    name: [u8; 32],
    timestamp_ns: u64,
    report_fd: impl FnOnce(i32) -> LinuxResult<()>,
) -> LinuxResult<i32> {
    let fence = SyncFileHandle::completed(
        name,
        timestamp_ns,
        multitask::current_user_job_charge_group(),
    )
    .ok_or(LINUX_ENFILE)?;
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

fn describe(
    fence: &SyncFileHandle,
    mut info: SyncFileInfo,
) -> LinuxResult<(SyncFileInfo, Option<SyncFenceInfo>)> {
    if info.flags != 0 || info.pad != 0 {
        return Err(LINUX_EINVAL);
    }
    let detail = (info.num_fences != 0).then(|| SyncFenceInfo {
        obj_name: fence.name(),
        driver_name: wire_name(b"rustos"),
        status: 1,
        flags: 0,
        timestamp_ns: fence.timestamp_ns(),
    });
    info.name = fence.name();
    info.status = 1;
    info.num_fences = 1;
    Ok((info, detail))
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
            // Linux unwrap/merge collapses an all-signaled set to one point
            // with the timestamp of its latest member.
            let timestamp = fence.timestamp_ns().max(other.timestamp_ns());
            merge.name[31] = 0;
            install(merge.name, timestamp, |fd| {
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
            // An already completed point has no producer to accelerate.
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
    }
}
