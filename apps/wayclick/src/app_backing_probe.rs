//! Private G0 probe, paired with rustos-dvm-app-backing.{c,h}. The first
//! page holds pixels and the second holds a CPU-only handoff word. The DVM
//! receives each backing from the actual app DMA-BUF exporter.
use std::io;
use std::mem::size_of;
use std::sync::atomic::{AtomicU32, Ordering};

mod control;
use control::{COPY_COMPLETE, DESTINATION_READY, observe_destination, publish_ready};
use std::time::{Duration, Instant};

use rustos_app_dmabuf::{AppDmabuf, Format, KernelSource};

// One 64×16 ARGB8888 pixel page and one equally sized control page.
// The 256-byte pitch is importable on the registered RadeonSI profile.
const WIDTH: u32 = 64;
const HEIGHT: u32 = 32;
const STRIDE: u32 = WIDTH * size_of::<u32>() as u32;
const PIXEL_WORDS: usize = (WIDTH * (HEIGHT / 2)) as usize;

fn pattern(index: usize) -> u32 {
    0xff00_0000 | (0x00ff_ffff & (index as u32).wrapping_mul(0x9e37_79b1))
}

fn allocate(deadline: Instant) -> io::Result<AppDmabuf> {
    loop {
        match AppDmabuf::allocate(&KernelSource, WIDTH, HEIGHT, Format::Argb8888) {
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ENODEV | libc::EAGAIN | libc::EBUSY)
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(30));
            }
            result => return result,
        }
    }
}

pub(super) fn run() -> io::Result<()> {
    super::probe_evidence_line("wayclick: app-backing begin");
    let deadline = Instant::now() + Duration::from_secs(5);
    let (source, dest) = (allocate(deadline)?, allocate(deadline)?);
    let length = 2 * PIXEL_WORDS * size_of::<u32>();
    if source.len() != length || dest.len() != length || source.stride() != STRIDE || dest.stride() != STRIDE {
        return Err(io::Error::other("backing length or pitch mismatch"));
    }
    // Consume the buffers so raw accesses don't create Rust references to
    // externally writable pixels. Mappings/FDs are retired after checking.
    struct Mapping {
        _fd: std::os::fd::OwnedFd,
        ptr: *mut u32,
        length: usize,
    }
    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: owns the mapping from AppDmabuf::into_raw_parts.
            unsafe { libc::munmap(self.ptr.cast(), self.length) };
        }
    }
    impl From<AppDmabuf> for Mapping {
        fn from(buffer: AppDmabuf) -> Self {
            let (fd, pixels, length) = buffer.into_raw_parts();
            Self {
                _fd: fd,
                ptr: pixels,
                length,
            }
        }
    }
    let src = Mapping::from(source);
    let dst = Mapping::from(dest);
    // SAFETY: this is a separate aligned CPU-only word in each live mapping.
    // The peer uses only 32-bit atomic accesses to it (no GPU import of it).
    let (src_control, dst_control) = unsafe {
        (
            AtomicU32::from_ptr(src.ptr.add(PIXEL_WORDS)),
            AtomicU32::from_ptr(dst.ptr.add(PIXEL_WORDS)),
        )
    };
    if src_control.load(Ordering::Acquire) != 0 || dst_control.load(Ordering::Acquire) != 0 {
        return Err(io::Error::other("backing was not initially scrubbed"));
    }
    for index in 0..PIXEL_WORDS {
        // SAFETY: exact first page of each mapping; DVM cannot read/write it
        // until the role word is published. No CPU pixel writes after publish.
        unsafe {
            src.ptr.add(index).write_volatile(pattern(index));
            dst.ptr.add(index).write_volatile(!pattern(index));
        }
    }
    publish_ready(src_control, dst_control);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match observe_destination(dst_control) {
            COPY_COMPLETE => break,
            DESTINATION_READY if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10))
            }
            DESTINATION_READY => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "backing copy completion absent",
                ))
            }
            _ => return Err(io::Error::other("invalid backing completion word")),
        }
    }
    for index in 0..PIXEL_WORDS {
        // SAFETY: peer committed completion and stopped writing this page.
        if unsafe { dst.ptr.add(index).read_volatile() } != pattern(index) {
            return Err(io::Error::other(format!(
                "backing pixel mismatch at word {index}"
            )));
        }
    }
    super::probe_evidence_line("wayclick: app-backing verified bytes=4096");
    Ok(())
}
