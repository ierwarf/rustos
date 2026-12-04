//! Additional bounded, unprivileged Linux x86-64 syscall scenarios.
//! Syscalls are issued directly; libc is used only for untimed fixture work.

#[path = "abi_more.rs"]
mod more;

use super::{contract, fd, memfd, pipe, report, skip, summarize, tsc};
use std::{
    ffi::CStr,
    os::fd::{AsRawFd, OwnedFd},
    ptr,
};

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    Errno(i64),
    Fixture,
    Semantics,
}
type Attempt<T> = Result<T, Failure>;

fn ptr<T>(p: *const T) -> u64 {
    p as u64
}
fn mut_ptr<T>(p: *mut T) -> u64 {
    p as u64
}

fn timed(nr: libc::c_long, args: &[u64]) -> Attempt<(i64, u64)> {
    let mut a = [0; 6];
    a[..args.len()].copy_from_slice(args);
    let start = tsc();
    let result = unsafe { crate::syscall6(nr as u64, a[0], a[1], a[2], a[3], a[4], a[5]) };
    let end = tsc();
    if (-4095..0).contains(&result) {
        return Err(Failure::Errno(-result));
    }
    (end >= start)
        .then_some((result, end.wrapping_sub(start)))
        .ok_or(Failure::Semantics)
}

fn verified(row: (i64, u64), valid: bool) -> Attempt<u64> {
    valid.then_some(row.1).ok_or(Failure::Semantics)
}

fn zero(nr: libc::c_long, args: &[u64]) -> Attempt<u64> {
    let row = timed(nr, args)?;
    verified(row, row.0 == 0)
}

fn new_fd(row: (i64, u64)) -> Attempt<u64> {
    let file = i32::try_from(row.0)
        .ok()
        .and_then(fd)
        .ok_or(Failure::Semantics)?;
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    verified(row, flags >= 0 && flags & libc::FD_CLOEXEC != 0)
}

fn open(path: &CStr, flags: i32) -> Attempt<OwnedFd> {
    fd(unsafe { libc::openat(libc::AT_FDCWD, path.as_ptr(), flags | libc::O_CLOEXEC) })
        .ok_or(Failure::Fixture)
}

fn fd_metadata(name: &str, file: &OwnedFd) -> Attempt<u64> {
    let f = file.as_raw_fd() as u64;
    match name {
        "abi_fstat" => {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let row = timed(libc::SYS_fstat, &[f, mut_ptr(&mut st)])?;
            verified(
                row,
                row.0 == 0 && st.st_size > 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG,
            )
        }
        "abi_fstatfs" => {
            let mut st: libc::statfs = unsafe { std::mem::zeroed() };
            let row = timed(libc::SYS_fstatfs, &[f, mut_ptr(&mut st)])?;
            verified(row, row.0 == 0 && st.f_bsize > 0)
        }
        "abi_lseek" => zero(libc::SYS_lseek, &[f, 0, libc::SEEK_SET as u64]),
        "abi_fcntl" => {
            let row = timed(libc::SYS_fcntl, &[f, libc::F_GETFD as u64])?;
            verified(row, row.0 == i64::from(libc::FD_CLOEXEC))
        }
        "abi_fadvise64" => zero(
            libc::SYS_fadvise64,
            &[f, 0, 4096, libc::POSIX_FADV_NORMAL as u64],
        ),
        "abi_flock" => {
            let ticks = zero(
                libc::SYS_flock,
                &[f, (libc::LOCK_SH | libc::LOCK_NB) as u64],
            )?;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } != 0 {
                return Err(Failure::Fixture);
            }
            Ok(ticks)
        }
        _ => unreachable!(),
    }
}

fn io(name: &str, file: &OwnedFd, token: u64) -> Attempt<u64> {
    const LEN: usize = size_of::<u64>();
    let f = file.as_raw_fd();
    let input = token.to_ne_bytes();
    let mut output = [0u8; LEN];
    let reading = matches!(name, "abi_pread64" | "abi_readv");
    if unsafe { libc::lseek(f, 0, libc::SEEK_SET) } != 0
        || (reading && unsafe { libc::pwrite(f, input.as_ptr().cast(), LEN, 0) } != LEN as isize)
    {
        return Err(Failure::Fixture);
    }
    let row = match name {
        "abi_pread64" => timed(
            libc::SYS_pread64,
            &[f as u64, mut_ptr(output.as_mut_ptr()), LEN as u64, 0],
        ),
        "abi_pwrite64" => timed(
            libc::SYS_pwrite64,
            &[f as u64, ptr(input.as_ptr()), LEN as u64, 0],
        ),
        "abi_readv" => {
            let vec = libc::iovec {
                iov_base: output.as_mut_ptr().cast(),
                iov_len: LEN,
            };
            timed(libc::SYS_readv, &[f as u64, ptr(&vec), 1])
        }
        "abi_writev" => {
            let vec = libc::iovec {
                iov_base: input.as_ptr().cast_mut().cast(),
                iov_len: LEN,
            };
            timed(libc::SYS_writev, &[f as u64, ptr(&vec), 1])
        }
        _ => unreachable!(),
    }?;
    if !reading && unsafe { libc::pread(f, output.as_mut_ptr().cast(), LEN, 0) } != LEN as isize {
        return Err(Failure::Semantics);
    }
    verified(row, row.0 == LEN as i64 && output == input)
}

fn ready(name: &str, read: &OwnedFd, epoll: &OwnedFd) -> Attempt<u64> {
    let f = read.as_raw_fd();
    let e = epoll.as_raw_fd() as u64;
    match name {
        "abi_ioctl" => {
            let mut count = -1i32;
            let row = timed(
                libc::SYS_ioctl,
                &[f as u64, libc::FIONREAD, mut_ptr(&mut count)],
            )?;
            verified(row, row.0 == 0 && count == 1)
        }
        "abi_poll" | "abi_ppoll" => {
            let mut p = libc::pollfd {
                fd: f,
                events: libc::POLLIN,
                revents: 0,
            };
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let row = if name == "abi_poll" {
                timed(libc::SYS_poll, &[mut_ptr(&mut p), 1, 0])
            } else {
                timed(libc::SYS_ppoll, &[mut_ptr(&mut p), 1, ptr(&zero), 0, 8])
            }?;
            verified(row, row.0 == 1 && p.revents & libc::POLLIN != 0)
        }
        "abi_epoll_ctl" => {
            let ev = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: 17,
            };
            zero(
                libc::SYS_epoll_ctl,
                &[e, libc::EPOLL_CTL_MOD as u64, f as u64, ptr(&ev)],
            )
        }
        "abi_epoll_pwait" | "abi_epoll_pwait2" => {
            let mut ev = libc::epoll_event { events: 0, u64: 0 };
            let timeout = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let (nr, arg) = if name == "abi_epoll_pwait" {
                (libc::SYS_epoll_pwait, 0)
            } else {
                (libc::SYS_epoll_pwait2, ptr(&timeout))
            };
            let row = timed(nr, &[e, mut_ptr(&mut ev), 1, arg, 0, 8])?;
            verified(
                row,
                row.0 == 1 && ev.u64 == 17 && ev.events == libc::EPOLLIN as u32,
            )
        }
        _ => unreachable!(),
    }
}

fn simple(name: &str, path: &CStr) -> Attempt<u64> {
    let p = ptr(path.as_ptr());
    let cwd = libc::AT_FDCWD as u64;
    let clock = libc::CLOCK_MONOTONIC as u64;
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Kernel ABI output buffers: these are generously sized, aligned, and used
    // only by queries, not to set any signal, process or machine policy.
    let mut out = [0u64; 64];
    let o = mut_ptr(out.as_mut_ptr());
    let row = match name {
        "abi_getegid" => timed(libc::SYS_getegid, &[]),
        "abi_geteuid" => timed(libc::SYS_geteuid, &[]),
        "abi_getgid" => timed(libc::SYS_getgid, &[]),
        "abi_getgroups" => timed(libc::SYS_getgroups, &[0, 0]),
        "abi_getpgid" => timed(libc::SYS_getpgid, &[0]),
        "abi_getpgrp" => timed(libc::SYS_getpgrp, &[]),
        "abi_getppid" => timed(libc::SYS_getppid, &[]),
        "abi_getpriority" => timed(libc::SYS_getpriority, &[libc::PRIO_PROCESS as u64, 0]),
        "abi_getsid" => timed(libc::SYS_getsid, &[0]),
        "abi_sched_getscheduler" => timed(libc::SYS_sched_getscheduler, &[0]),
        "abi_membarrier" => timed(libc::SYS_membarrier, &[0, 0, 0]), // QUERY
        "abi_time" => timed(libc::SYS_time, &[0]),
        "abi_times" => timed(libc::SYS_times, &[o]),
        "abi_alarm" => return zero(libc::SYS_alarm, &[0]), // private app has no alarm
        "abi_access" => return zero(libc::SYS_access, &[p, libc::R_OK as u64]),
        "abi_faccessat2" => return zero(libc::SYS_faccessat2, &[cwd, p, libc::F_OK as u64, 0]),
        "abi_capget" => {
            let mut header = [0x2008_0522u32, 0]; // Linux capability ABI v3, self
            return zero(libc::SYS_capget, &[mut_ptr(header.as_mut_ptr()), o]);
        }
        "abi_clock_gettime" | "abi_clock_getres" => {
            let nr = if name == "abi_clock_gettime" {
                libc::SYS_clock_gettime
            } else {
                libc::SYS_clock_getres
            };
            let row = timed(nr, &[clock, mut_ptr(&mut ts)])?;
            return verified(
                row,
                row.0 == 0
                    && ts.tv_sec >= 0
                    && (0..1_000_000_000).contains(&ts.tv_nsec)
                    && (ts.tv_sec != 0 || ts.tv_nsec != 0),
            );
        }
        "abi_nanosleep" => return zero(libc::SYS_nanosleep, &[ptr(&ts), 0]),
        "abi_clock_nanosleep" => return zero(libc::SYS_clock_nanosleep, &[clock, 0, ptr(&ts), 0]),
        "abi_getcpu" => return zero(libc::SYS_getcpu, &[o, o + 4, 0]),
        "abi_getcwd" => {
            let mut bytes = [0u8; 512];
            let row = timed(
                libc::SYS_getcwd,
                &[mut_ptr(bytes.as_mut_ptr()), bytes.len() as u64],
            )?;
            return verified(
                row,
                (2..=bytes.len() as i64).contains(&row.0)
                    && bytes[0] == b'/'
                    && bytes[row.0 as usize - 1] == 0,
            );
        }
        "abi_getrandom" => {
            let row = timed(libc::SYS_getrandom, &[o, 8, libc::GRND_NONBLOCK as u64])?;
            return verified(row, row.0 == 8);
        }
        "abi_getresgid" => return zero(libc::SYS_getresgid, &[o, o + 4, o + 8]),
        "abi_getresuid" => return zero(libc::SYS_getresuid, &[o, o + 4, o + 8]),
        "abi_getrlimit" => return zero(libc::SYS_getrlimit, &[libc::RLIMIT_NOFILE as u64, o]),
        "abi_getrusage" => return zero(libc::SYS_getrusage, &[libc::RUSAGE_SELF as u64, o]),
        "abi_gettimeofday" => return zero(libc::SYS_gettimeofday, &[o, 0]),
        "abi_prctl" => {
            let row = timed(libc::SYS_prctl, &[libc::PR_GET_NAME as u64, o])?;
            return verified(row, row.0 == 0 && out[0] != 0);
        }
        "abi_prlimit64" => {
            return zero(libc::SYS_prlimit64, &[0, libc::RLIMIT_NOFILE as u64, 0, o]);
        }
        "abi_rt_sigaction" => {
            return zero(libc::SYS_rt_sigaction, &[libc::SIGUSR1 as u64, 0, o, 8]);
        }
        "abi_rt_sigpending" => return zero(libc::SYS_rt_sigpending, &[o, 8]),
        "abi_rt_sigprocmask" => {
            return zero(libc::SYS_rt_sigprocmask, &[libc::SIG_BLOCK as u64, 0, o, 8]);
        }
        "abi_sched_getaffinity" => {
            let row = timed(
                libc::SYS_sched_getaffinity,
                &[0, size_of_val(&out) as u64, o],
            )?;
            return verified(row, row.0 > 0 && out.iter().any(|&word| word != 0));
        }
        "abi_sched_getparam" => return zero(libc::SYS_sched_getparam, &[0, o]),
        "abi_sigaltstack" => return zero(libc::SYS_sigaltstack, &[0, o]),
        "abi_statfs" => {
            let row = timed(libc::SYS_statfs, &[p, o])?;
            return verified(row, row.0 == 0 && out[1] > 0);
        }
        "abi_sysinfo" => return zero(libc::SYS_sysinfo, &[o]),
        "abi_uname" => {
            let row = timed(libc::SYS_uname, &[o])?;
            return verified(row, row.0 == 0 && out[0] != 0);
        }
        "abi_epoll_create1" => {
            return new_fd(timed(
                libc::SYS_epoll_create1,
                &[libc::EPOLL_CLOEXEC as u64],
            )?);
        }
        "abi_eventfd2" => {
            return new_fd(timed(libc::SYS_eventfd2, &[0, libc::EFD_CLOEXEC as u64])?);
        }
        "abi_memfd_create" => {
            return new_fd(timed(
                libc::SYS_memfd_create,
                &[ptr(c"ipcbench-abi".as_ptr()), libc::MFD_CLOEXEC as u64],
            )?);
        }
        "abi_openat2" => {
            let how = [(libc::O_RDONLY | libc::O_CLOEXEC) as u64, 0, 0];
            return new_fd(timed(
                libc::SYS_openat2,
                &[cwd, p, ptr(&how), size_of_val(&how) as u64],
            )?);
        }
        "abi_pidfd_open" => {
            return new_fd(timed(
                libc::SYS_pidfd_open,
                &[unsafe { libc::getpid() } as u64, 0],
            )?);
        }
        "abi_signalfd4" => {
            return new_fd(timed(
                libc::SYS_signalfd4,
                &[u64::MAX, o, 8, libc::SFD_CLOEXEC as u64],
            )?);
        }
        "abi_socket" => {
            return new_fd(timed(
                libc::SYS_socket,
                &[
                    libc::AF_UNIX as u64,
                    (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                    0,
                ],
            )?);
        }
        "abi_socketpair" => {
            let mut pair = [-1; 2];
            let row = timed(
                libc::SYS_socketpair,
                &[
                    libc::AF_UNIX as u64,
                    (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64,
                    0,
                    mut_ptr(pair.as_mut_ptr()),
                ],
            )?;
            let rx = fd(pair[0]).ok_or(Failure::Semantics)?;
            if pair[0] == pair[1] {
                return Err(Failure::Semantics);
            }
            let tx = fd(pair[1]).ok_or(Failure::Semantics)?;
            let mut byte = 0u8;
            let n = unsafe { libc::write(tx.as_raw_fd(), c"A".as_ptr().cast(), 1) };
            let m = if n == 1 {
                unsafe {
                    libc::recv(
                        rx.as_raw_fd(),
                        (&mut byte as *mut u8).cast(),
                        1,
                        libc::MSG_DONTWAIT,
                    )
                }
            } else {
                -1
            };
            return verified(row, row.0 == 0 && m == 1 && byte == b'A');
        }
        "abi_timerfd_create" => {
            return new_fd(timed(
                libc::SYS_timerfd_create,
                &[clock, libc::TFD_CLOEXEC as u64],
            )?);
        }
        _ => unreachable!("unregistered ABI probe {name}"),
    }?;
    verified(row, row.0 >= 0)
}

fn exercise(name: &str, path: &CStr, mut emit: impl FnMut(u64)) -> Attempt<()> {
    let limit = contract::WARMUP + contract::ITERS;
    let mut repeat = |operation: &mut dyn FnMut(u64) -> Attempt<u64>| {
        for n in 0..limit {
            let sample = operation(n as u64 + 1)?;
            if n >= contract::WARMUP {
                emit(sample);
            }
        }
        Ok(())
    };
    match name {
        "abi_fstat" | "abi_fstatfs" | "abi_lseek" | "abi_fcntl" | "abi_fadvise64" | "abi_flock" => {
            let file = open(path, libc::O_RDONLY)?;
            repeat(&mut |_| fd_metadata(name, &file))
        }
        "abi_dup" | "abi_dup3" => {
            let source = memfd().ok_or(Failure::Fixture)?;
            let target = if name == "abi_dup3" {
                Some(memfd().ok_or(Failure::Fixture)?)
            } else {
                None
            };
            repeat(&mut |_| {
                if let Some(ref target) = target {
                    let row = timed(
                        libc::SYS_dup3,
                        &[
                            source.as_raw_fd() as u64,
                            target.as_raw_fd() as u64,
                            libc::O_CLOEXEC as u64,
                        ],
                    )?;
                    verified(row, row.0 == i64::from(target.as_raw_fd()))
                } else {
                    let row = timed(libc::SYS_dup, &[source.as_raw_fd() as u64])?;
                    if row.0 == i64::from(source.as_raw_fd()) {
                        return Err(Failure::Semantics);
                    }
                    let new = i32::try_from(row.0)
                        .ok()
                        .and_then(fd)
                        .ok_or(Failure::Semantics)?;
                    verified(
                        row,
                        unsafe { libc::fcntl(new.as_raw_fd(), libc::F_GETFD) } == 0,
                    )
                }
            })
        }
        "abi_getdents64" => {
            let dir = open(c"/", libc::O_RDONLY | libc::O_DIRECTORY)?;
            let f = dir.as_raw_fd();
            repeat(&mut |_| {
                if unsafe { libc::lseek(f, 0, libc::SEEK_SET) } != 0 {
                    return Err(Failure::Fixture);
                }
                let mut data = [0u8; 512];
                let row = timed(
                    libc::SYS_getdents64,
                    &[f as u64, mut_ptr(data.as_mut_ptr()), data.len() as u64],
                )?;
                let record = usize::from(u16::from_ne_bytes([data[16], data[17]]));
                verified(
                    row,
                    (24..=data.len() as i64).contains(&row.0)
                        && (24..=row.0 as usize).contains(&record),
                )
            })
        }
        "abi_pread64" | "abi_pwrite64" | "abi_readv" | "abi_writev" => {
            let file = memfd().ok_or(Failure::Fixture)?;
            repeat(&mut |n| io(name, &file, n))
        }
        "abi_epoll_ctl" | "abi_epoll_pwait" | "abi_epoll_pwait2" | "abi_ioctl" | "abi_poll"
        | "abi_ppoll" => {
            let (read, write) = pipe().ok_or(Failure::Fixture)?;
            let epoll =
                fd(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) }).ok_or(Failure::Fixture)?;
            let mut ev = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: 17,
            };
            if unsafe {
                libc::epoll_ctl(
                    epoll.as_raw_fd(),
                    libc::EPOLL_CTL_ADD,
                    read.as_raw_fd(),
                    &mut ev,
                )
            } != 0
                || unsafe { libc::write(write.as_raw_fd(), c"B".as_ptr().cast(), 1) } != 1
            {
                return Err(Failure::Fixture);
            }
            repeat(&mut |_| ready(name, &read, &epoll))
        }
        "abi_madvise" | "abi_mincore" => {
            let mapping = super::Mapping::new().ok_or(Failure::Fixture)?;
            let p = mapping.0.cast::<u8>();
            repeat(&mut |_| {
                unsafe { ptr::write_volatile(p, 17) };
                if name == "abi_madvise" {
                    let row = timed(
                        libc::SYS_madvise,
                        &[ptr(p), 4096, libc::MADV_DONTNEED as u64],
                    )?;
                    verified(row, row.0 == 0 && unsafe { ptr::read_volatile(p) } == 0)
                } else {
                    let mut resident = 0u8;
                    let row = timed(libc::SYS_mincore, &[ptr(p), 4096, mut_ptr(&mut resident)])?;
                    verified(row, row.0 == 0 && resident & 1 != 0)
                }
            })
        }
        _ => more::exercise(name, path, &mut repeat)
            .unwrap_or_else(|| repeat(&mut |_| simple(name, path))),
    }
}

pub(super) fn run(khz: u64) {
    let path = crate::benchmark_executable();
    for &name in contract::ABI_PROBES {
        let mut samples = Vec::with_capacity(contract::ITERS);
        match exercise(name, &path, |delta| samples.push(delta)) {
            Ok(()) => report(name, &summarize(&mut samples), khz),
            Err(Failure::Errno(n)) => skip(name, &format!("abi-errno-{n}")),
            Err(Failure::Fixture) => skip(name, "abi-fixture"),
            Err(Failure::Semantics) => skip(name, "abi-semantics"),
        }
    }
}
