//! Linux ABI microbenchmarks selected from the recorded Chrome startup trace.
//! These exercise individual operations, not Chrome startup or page loading.

use super::{contract, fd, finish, measure_stamped, pipe, sample, tsc};
use std::{
    ffi::{CStr, CString},
    os::fd::{AsRawFd, IntoRawFd},
    ptr,
};

fn repeated(operation: impl FnMut() -> Option<u64>) -> Option<Vec<u64>> {
    measure_stamped(contract::ITERS, contract::WARMUP, operation)
}

fn open(path: &CStr) -> Option<std::os::fd::OwnedFd> {
    fd(unsafe {
        libc::openat(
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    })
}

fn statx_samples(
    dirfd: i32,
    path: &CStr,
    flags: i32,
    expected_size: Option<u64>,
) -> Option<Vec<u64>> {
    repeated(|| {
        let mut stat: libc::statx = unsafe { std::mem::zeroed() };
        let start = tsc();
        // Call statx itself, not a libc fallback to newfstatat.
        let status = unsafe {
            crate::syscall6(
                libc::SYS_statx as u64,
                dirfd as u64,
                path.as_ptr() as u64,
                (flags | libc::AT_NO_AUTOMOUNT) as u64,
                libc::STATX_ALL as u64,
                &mut stat as *mut libc::statx as u64,
                0,
            )
        };
        let end = tsc();
        let valid = match expected_size {
            Some(size) => {
                let fields = libc::STATX_TYPE | libc::STATX_SIZE;
                status == 0
                    && stat.stx_mask & fields == fields
                    && stat.stx_size == size
                    && stat.stx_mode as libc::mode_t & libc::S_IFMT == libc::S_IFREG
            }
            None => status == -i64::from(libc::ENOENT),
        };
        valid.then_some(end.wrapping_sub(start))
    })
}

fn epoll_ready() -> Option<Vec<u64>> {
    let (read, write) = pipe()?;
    let epoll = fd(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
    const TOKEN: u64 = 0x1234_5678_9abc_def0;
    let mut interest = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: TOKEN,
    };
    let byte = 0x5au8;
    if unsafe {
        libc::epoll_ctl(
            epoll.as_raw_fd(),
            libc::EPOLL_CTL_ADD,
            read.as_raw_fd(),
            &mut interest,
        )
    } != 0
        || unsafe { libc::write(write.as_raw_fd(), (&byte as *const u8).cast(), 1) } != 1
    {
        return None;
    }
    // Level-triggered readiness remains present. No sleep or producer is timed.
    repeated(|| {
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        let elapsed = sample(
            || unsafe { libc::epoll_wait(epoll.as_raw_fd(), &mut event, 1, 0) as i64 },
            |n| n == 1,
        )?;
        (event.u64 == TOKEN && event.events == libc::EPOLLIN as u32).then_some(elapsed)
    })
}

fn message_samples(receiving: bool) -> Option<Vec<u64>> {
    let mut pair = [-1; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    } != 0
    {
        return None;
    }
    let (tx, rx) = (fd(pair[0])?, fd(pair[1])?);
    let mut sequence = 0u64;
    repeated(|| {
        sequence += 1;
        let data = [sequence; 8];
        let mut buffer = [0u64; 8];
        const LEN: usize = std::mem::size_of::<[u64; 8]>();
        let send = || unsafe {
            libc::sendto(
                tx.as_raw_fd(),
                data.as_ptr().cast(),
                LEN,
                libc::MSG_NOSIGNAL,
                ptr::null(),
                0,
            ) as i64
        };
        let mut io = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: LEN,
        };
        let mut header: libc::msghdr = unsafe { std::mem::zeroed() };
        header.msg_iov = &mut io;
        header.msg_iovlen = 1;
        let mut receive =
            || unsafe { libc::recvmsg(rx.as_raw_fd(), &mut header, libc::MSG_DONTWAIT) as i64 };
        let elapsed = if receiving {
            if send() != LEN as i64 {
                return None;
            }
            sample(receive, |n| n == LEN as i64)?
        } else {
            let elapsed = sample(send, |n| n == LEN as i64)?;
            if receive() != LEN as i64 {
                return None;
            }
            elapsed
        };
        (buffer == data && header.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0)
            .then_some(elapsed)
    })
}

fn probe(name: &str, path: &CStr) -> Option<Vec<u64>> {
    match name {
        "chrome_statx_path" | "chrome_statx_fd" => {
            let file = open(path)?;
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0
                || stat.st_size <= 0
                || stat.st_mode & libc::S_IFMT != libc::S_IFREG
            {
                return None;
            }
            let size = Some(stat.st_size as u64);
            if name == "chrome_statx_fd" {
                statx_samples(file.as_raw_fd(), c"", libc::AT_EMPTY_PATH, size)
            } else {
                statx_samples(libc::AT_FDCWD, path, 0, size)
            }
        }
        "chrome_statx_missing" => {
            let mut missing = path.to_bytes().to_vec();
            missing.extend_from_slice(b".chrome-bench-missing");
            statx_samples(libc::AT_FDCWD, &CString::new(missing).ok()?, 0, None)
        }
        "chrome_access" => repeated(|| {
            sample(
                || unsafe { libc::access(path.as_ptr(), libc::F_OK) as i64 },
                |n| n == 0,
            )
        }),
        "chrome_readlink_nonsymlink" => repeated(|| {
            let mut output = [0u8; 512];
            let start = tsc();
            let status =
                unsafe { libc::readlink(path.as_ptr(), output.as_mut_ptr().cast(), output.len()) };
            let end = tsc();
            (status == -1 && crate::last_errno() == libc::EINVAL).then_some(end.wrapping_sub(start))
        }),
        "chrome_close" => repeated(|| {
            let file = open(path)?.into_raw_fd();
            sample(|| unsafe { libc::close(file) as i64 }, |n| n == 0)
        }),
        "chrome_getpid" => super::identity_samples(),
        "chrome_gettid" => {
            let expected = unsafe { crate::syscall0(libc::SYS_gettid as u64) };
            if expected <= 0 {
                return None;
            }
            repeated(|| {
                sample(
                    || unsafe { crate::syscall0(libc::SYS_gettid as u64) },
                    |n| n == expected,
                )
            })
        }
        "chrome_epoll_wait_ready" => epoll_ready(),
        "chrome_recvmsg_seqpacket" => message_samples(true),
        "chrome_sendto_seqpacket" => message_samples(false),
        _ => unreachable!("closed Chrome syscall probe vocabulary"),
    }
}

pub(super) fn run(khz: u64) {
    let path = crate::benchmark_executable();
    for &name in contract::CHROME_PROBES {
        finish(name, probe(name, &path), khz);
    }
}
