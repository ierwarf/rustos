//! Remote regular-file seek parity, including real offset changes rather than
//! only a no-op seek to the initial offset.

use super::{contract, fd, finish, measure_stamped, sample};
use std::ffi::{CStr, CString};
use std::os::fd::AsRawFd;

fn seek(fd: i32, pos: i64, origin: i32) -> i64 {
    unsafe { libc::lseek(fd, pos, origin) }
}

fn semantics(path: &CStr, file: i32, len: i64) -> Option<()> {
    let dup = fd(unsafe { libc::dup(file) })?;
    let path_only = fd(unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) })?;
    if seek(path_only.as_raw_fd(), 0, libc::SEEK_SET) != -1 || crate::last_errno() != libc::EBADF {
        return None;
    }
    let mut expected = [0u8; 16];
    let mut bytes = [0u8; 16];
    if seek(file, 64, libc::SEEK_SET) != 64
        || seek(dup.as_raw_fd(), -16, libc::SEEK_CUR) != 48
        || unsafe { libc::pread(file, expected.as_mut_ptr().cast(), 16, 48) } != 16
        || seek(file, 0, libc::SEEK_CUR) != 48
        || unsafe { libc::read(file, bytes.as_mut_ptr().cast(), 16) } != 16
        || bytes != expected
        || seek(dup.as_raw_fd(), 0, libc::SEEK_CUR) != 64
        || seek(file, -65, libc::SEEK_CUR) != -1
        || crate::last_errno() != libc::EINVAL
        || seek(dup.as_raw_fd(), 0, libc::SEEK_CUR) != 64
        || seek(file, -1, libc::SEEK_END) != len - 1
        || seek(file, i64::MAX, libc::SEEK_CUR) != -1
        || !matches!(crate::last_errno(), libc::EOVERFLOW | libc::EINVAL)
        || seek(dup.as_raw_fd(), 0, libc::SEEK_CUR) != len - 1
    {
        return None;
    }
    Some(())
}

fn samples(path: &CStr, name: &str) -> Option<Vec<u64>> {
    let file = fd(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })?;
    let f = file.as_raw_fd();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(f, &mut st) } != 0 || st.st_size < 8192 {
        return None;
    }
    semantics(path, f, st.st_size)?;
    let mut position = if name == "seek_set_zero" { 0 } else { 4096 };
    if seek(f, position, libc::SEEK_SET) != position {
        return None;
    }
    measure_stamped(contract::ITERS, contract::WARMUP, || {
        let other = if position == 4096 { 8192 } else { 4096 };
        let (offset, origin, expected) = match name {
            "seek_set_zero" => (0, libc::SEEK_SET, 0),
            "seek_set_move" => (other, libc::SEEK_SET, other),
            "seek_cur_move" => (other - position, libc::SEEK_CUR, other),
            "seek_cur_query" => (0, libc::SEEK_CUR, position),
            "seek_end" | "seek_end_immutable" => (0, libc::SEEK_END, st.st_size),
            _ => unreachable!("closed seek vocabulary"),
        };
        let elapsed = sample(|| seek(f, offset, origin), |next| next == expected)?;
        position = expected;
        Some(elapsed)
    })
}

fn mutable_eof_samples() -> Option<Vec<u64>> {
    let mut name = b"/tmp/ipcbench-eof-XXXXXX\0".to_vec();
    let writer = fd(unsafe { libc::mkostemp(name.as_mut_ptr().cast(), libc::O_CLOEXEC) })?;
    let name = CString::from_vec_with_nul(name).ok()?;
    // Open a second description before unlinking; neither descriptor may
    // learn EOF from its initial size, pathname or the writer's own cursor.
    let reader = fd(unsafe { libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) });
    if unsafe { libc::unlink(name.as_ptr()) } != 0 {
        return None;
    }
    let reader = reader?;
    let reader = reader.as_raw_fd();
    let writer = writer.as_raw_fd();
    let mut grow = false;
    measure_stamped(contract::ITERS, contract::WARMUP, || {
        grow = !grow;
        let size = if grow {
            let byte = [0xa5u8];
            if unsafe { libc::pwrite(writer, byte.as_ptr().cast(), 1, 8191) } != 1 {
                return None;
            }
            8192
        } else {
            if unsafe { libc::ftruncate(writer, 4096) } != 0 {
                return None;
            }
            4096
        };
        let elapsed = sample(|| seek(reader, -1, libc::SEEK_END), |next| next == size - 1)?;
        (seek(reader, 0, libc::SEEK_CUR) == size - 1).then_some(elapsed)
    })
}

fn directory_page_samples() -> Option<Vec<u64>> {
    let dir = fd(unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_DIRECTORY | libc::O_RDONLY | libc::O_CLOEXEC,
        )
    })?;
    let dir = dir.as_raw_fd();
    let alias = fd(unsafe { libc::dup(dir) })?;
    let alias = alias.as_raw_fd();
    let mut first = [0u8; 24];
    let mut replay = [0u8; 24];
    let next = |fd: i32, output: *mut u8| unsafe {
        libc::syscall(libc::SYS_getdents64, fd, output, 24usize)
    };
    let first_len = next(dir, first.as_mut_ptr());
    if first_len != 24 {
        crate::emit_line(&format!(
            "ipcbench: directory-first length={first_len} errno={}",
            crate::last_errno()
        ));
        return None;
    }
    let cookie = i64::from_ne_bytes(first[8..16].try_into().ok()?);
    if cookie <= 0
        || seek(alias, 0, libc::SEEK_CUR) != cookie
        || seek(alias, 0, libc::SEEK_SET) != 0
    {
        return None;
    }
    // Linux does not promise to leave f_pos unchanged on copy fault. Our
    // existing RustOS contract does, including on the positioned route.
    if !crate::linux_output() {
        let fault = next(dir, std::ptr::null_mut());
        let errno = crate::last_errno();
        let cursor = seek(alias, 0, libc::SEEK_CUR);
        if fault != -1 || errno != libc::EFAULT || cursor != 0 {
            crate::emit_line(&format!(
                "ipcbench: directory-fault result={fault} errno={errno} cursor={cursor}"
            ));
            return None;
        }
    }
    if next(dir, replay.as_mut_ptr()) != 24
        || seek(alias, 0, libc::SEEK_CUR) != cookie
        || first != replay
        || first[19] == 0
    {
        return None;
    }
    measure_stamped(contract::ITERS, contract::WARMUP, || {
        if seek(alias, 0, libc::SEEK_SET) != 0 {
            return None;
        }
        replay.fill(0);
        let elapsed = sample(|| next(dir, replay.as_mut_ptr()), |n| n == 24)?;
        (replay == first && seek(alias, 0, libc::SEEK_CUR) == cookie).then_some(elapsed)
    })
}

/// RustOS caches provider attribute replies (`fstat`, path `stat`/`access`,
/// `SEEK_END`) for persistent-volume files. Prove a write, truncate, unlink
/// and re-create are visible through every cached route before timing it.
/// `Some(false)` means the volume is not writable here, so nothing was shown.
fn remote_attr_coherence() -> Option<bool> {
    // `C:` is the OS disk's data volume; `D:` (when attached) may sit on
    // another disk, whose clean pages are cached read-only.
    let mut shown = false;
    for path in [c"/partitions/C/ipcbench-attr.tmp", c"/partitions/D/ipcbench-attr.tmp"] {
        shown |= remote_attr_coherence_at(path)?;
    }
    Some(shown)
}

fn remote_attr_coherence_at(path: &CStr) -> Option<bool> {
    let size_of = |st: &libc::stat| st.st_size;
    let path_size = || {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::stat(path.as_ptr(), &mut st) } == 0).then(|| size_of(&st))
    };
    let fd_size = |f: i32| {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(f, &mut st) } == 0).then(|| size_of(&st))
    };
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC;
    let Some(writer) = fd(unsafe { libc::open(path.as_ptr(), flags, 0o644) }) else {
        crate::emit_line(&format!(
            "ipcbench: remote-attr-coherence skipped path={} errno={}",
            path.to_string_lossy(),
            crate::last_errno()
        ));
        return Some(false);
    };
    let w = writer.as_raw_fd();
    let reader = fd(unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) })?;
    let r = reader.as_raw_fd();
    // Prime every cache with the empty file first.
    let primed = fd_size(w) == Some(0) && fd_size(r) == Some(0) && path_size() == Some(0)
        && seek(r, 0, libc::SEEK_END) == 0;
    let byte = [0x5au8];
    let mut seen = [0u8; 1];
    let grown = unsafe { libc::pwrite(w, byte.as_ptr().cast(), 1, 4095) } == 1
        && fd_size(w) == Some(4096) && fd_size(r) == Some(4096) && path_size() == Some(4096)
        && seek(r, 0, libc::SEEK_END) == 4096
        // The reader's (possibly cached) data must show the writer's byte.
        && unsafe { libc::pread(r, seen.as_mut_ptr().cast(), 1, 4095) } == 1
        && seen == byte;
    let shrunk = unsafe { libc::ftruncate(w, 1000) } == 0
        && fd_size(r) == Some(1000) && path_size() == Some(1000)
        && seek(r, -1, libc::SEEK_END) == 999;
    drop(reader);
    drop(writer);
    let gone = unsafe { libc::unlink(path.as_ptr()) } == 0
        && path_size().is_none()
        && unsafe { libc::access(path.as_ptr(), libc::F_OK) } == -1;
    let back = fd(unsafe { libc::open(path.as_ptr(), flags, 0o644) });
    let recreated = back.is_some() && path_size() == Some(0)
        && unsafe { libc::access(path.as_ptr(), libc::F_OK) } == 0;
    drop(back);
    unsafe { libc::unlink(path.as_ptr()) };
    if primed && grown && shrunk && gone && recreated {
        Some(true)
    } else {
        crate::emit_line(&format!(
            "ipcbench: remote-attr-coherence FAILED path={} primed={primed} grown={grown} shrunk={shrunk} gone={gone} recreated={recreated}",
            path.to_string_lossy()
        ));
        None
    }
}

pub(super) fn run(khz: u64) {
    let path = crate::benchmark_executable();
    // A stale cached attribute must fail the suite, not just skew a row.
    let coherent = crate::linux_output() || remote_attr_coherence().is_some();
    for &name in contract::SEEK_PROBES {
        let result = match name {
            _ if !coherent => None,
            "seek_end_immutable" => samples(contract::SEEK_IMMUTABLE_PATH, name),
            "seek_end_mutable" => mutable_eof_samples(),
            "seek_directory_page" => directory_page_samples(),
            _ => samples(&path, name),
        };
        finish(name, result, khz);
    }
}
