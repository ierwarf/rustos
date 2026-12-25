//! vfsd-owned memfd frames behind shared-backed TmpFs files.
//!
//! - **Owner:** vfsd owns the descriptor; the TmpFs node owns this object and
//!   closes the descriptor when the node is freed. Mappings keep the frames
//!   alive past that through their own kernel hold.
//! - **Boundary:** all I/O is positional (`pread64`/`pwrite64`) so no cursor
//!   is shared with the kernel's view of the memfd, and vfsd never maps the
//!   memfd itself, which would make its own mapping block every shrink.
//! - **Failure:** short transfers are retried to completion; a refused
//!   shrink (`EBUSY`, extent still mapped) is reported unchanged.
//! - **Forbidden:** sealing (the file stays writable), keeping a descriptor
//!   whose creation or sizing failed.
use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::sync::Arc;

use rustos_svc_runtime::syscall::{syscall1, syscall2, syscall4};
use rustos_user_abi::linux as linux_abi;
use storage_core::fs::FsError;
use storage_core::StorageError;
use vfsd::shared_frames_io::{
    advance_transfer, checked_errno_from_status, decode_stat_ino, next_transfer_chunk,
    validate_fd_status, validate_transfer_window, TransferError, TransferStep, STAT_SIZE,
};
use vfsd::tmpfs::{SharedFrames, SharedFramesReader};

const EBUSY: i64 = 16;
const EFBIG: i64 = 27;
const EINVAL: i64 = 22;
const ENOMEM: i64 = 12;
const ENFILE: i64 = 23;
const EMFILE: i64 = 24;
const ENOSPC: i64 = 28;
const EDQUOT: i64 = 122;

fn fs_error(status: i64) -> FsError {
    match checked_errno_from_status(status) {
        EBUSY => FsError::Busy,
        EINVAL => FsError::InvalidInput,
        EFBIG => FsError::TooBig,
        ENOMEM | ENFILE | EMFILE | ENOSPC | EDQUOT => FsError::NoSpace,
        _ => FsError::Io(StorageError::DeviceFault),
    }
}

fn map_transfer_error(error: TransferError) -> FsError {
    match error {
        TransferError::TooBig => FsError::TooBig,
        TransferError::InvalidStatus => FsError::Io(StorageError::DeviceFault),
        TransferError::Syscall(status) => fs_error(status),
    }
}

struct MemfdFd(i32);

impl MemfdFd {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        validate_transfer_window(offset, out.len()).map_err(map_transfer_error)?;
        let mut done = 0usize;
        while done < out.len() {
            let (position, remaining) =
                next_transfer_chunk(offset, done, out.len()).map_err(map_transfer_error)?;
            // SAFETY: `out[done..]` is a live writable range of the stated
            // length for the duration of the call.
            let status = unsafe {
                syscall4(
                    linux_abi::SYS_PREAD64,
                    self.0 as u64,
                    out[done..].as_mut_ptr() as u64,
                    remaining as u64,
                    position,
                )
            };
            match advance_transfer(done, out.len(), status).map_err(map_transfer_error)? {
                TransferStep::Zero => break,
                TransferStep::Advanced(next) => done = next,
            }
        }
        Ok(done)
    }
}

impl SharedFramesReader for MemfdFd {
    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        MemfdFd::read_at(self, offset, out)
    }
}

impl Drop for MemfdFd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is closed only after the owning node and every
        // unlocked flush reader snapshot have been dropped.
        let _ = unsafe { syscall1(linux_abi::SYS_CLOSE, self.0 as u64) };
    }
}

pub(crate) struct MemfdFrames {
    fd: Arc<MemfdFd>,
    object: u64,
}

impl MemfdFrames {
    fn create(len: u64) -> Result<Self, FsError> {
        let name = CString::new("vfsd-tmpfs").map_err(|_| FsError::InvalidInput)?;
        // SAFETY: the NUL-terminated name outlives the call; the result is a
        // private descriptor until this function returns it.
        let status = unsafe {
            syscall2(linux_abi::SYS_MEMFD_CREATE, name.as_ptr() as u64, linux_abi::MFD_CLOEXEC)
        };
        let fd = validate_fd_status(status).map_err(map_transfer_error)?;
        // `frames` closes the descriptor on every early return below.
        let mut frames = Self { fd: Arc::new(MemfdFd(fd)), object: 0 };
        frames.set_len(len)?;
        let mut stat = [0u8; STAT_SIZE];
        // SAFETY: `stat` is a writable 144-byte buffer, the size of the
        // kernel's `struct stat`, valid for the whole call.
        let status = unsafe { syscall2(linux_abi::SYS_FSTAT, fd as u64, stat.as_mut_ptr() as u64) };
        if status < 0 {
            return Err(fs_error(status));
        }
        frames.object = decode_stat_ino(&stat).ok_or(FsError::Io(StorageError::DeviceFault))?;
        Ok(frames)
    }
}

impl SharedFrames for MemfdFrames {
    fn identity(&self) -> (u64, u64) {
        (self.fd.0 as u64, self.object)
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.fd.read_at(offset, out)
    }

    fn clone_reader(&self) -> Option<Arc<dyn SharedFramesReader>> {
        Some(self.fd.clone())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FsError> {
        validate_transfer_window(offset, data.len()).map_err(map_transfer_error)?;
        let mut done = 0usize;
        while done < data.len() {
            let (position, remaining) =
                next_transfer_chunk(offset, done, data.len()).map_err(map_transfer_error)?;
            // SAFETY: `data[done..]` is a live readable range of the stated
            // length for the duration of the call.
            let status = unsafe {
                syscall4(
                    linux_abi::SYS_PWRITE64,
                    self.fd.0 as u64,
                    data[done..].as_ptr() as u64,
                    remaining as u64,
                    position,
                )
            };
            match advance_transfer(done, data.len(), status).map_err(map_transfer_error)? {
                TransferStep::Zero => return Err(FsError::NoSpace),
                TransferStep::Advanced(next) => done = next,
            }
        }
        Ok(done)
    }

    fn set_len(&mut self, len: u64) -> Result<(), FsError> {
        // SAFETY: takes only integers; a stale descriptor yields EBADF.
        let status = unsafe { syscall2(linux_abi::SYS_FTRUNCATE, self.fd.0 as u64, len) };
        if status < 0 {
            return Err(fs_error(status));
        }
        Ok(())
    }
}

pub(crate) fn create_memfd_frames(len: u64) -> Result<Box<dyn SharedFrames>, FsError> {
    Ok(Box::new(MemfdFrames::create(len)?))
}
