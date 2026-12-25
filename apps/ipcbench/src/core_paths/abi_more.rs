//! State-changing scenarios with process-local fixtures only. No external
//! socket, file, process, mount, clock or policy is modified.

use super::{Attempt, Failure, fd, memfd, mut_ptr, new_fd, open, ptr, timed, verified, zero};
use std::{
    ffi::{CStr, CString},
    os::fd::{AsRawFd, OwnedFd},
};

fn fixture(ok: bool) -> Attempt<()> {
    ok.then_some(()).ok_or(Failure::Fixture)
}

struct Directory {
    dir: CString,
    a: CString,
    b: CString,
}
impl Directory {
    fn new() -> Attempt<Self> {
        let mut template = b"/tmp/ipcbench-extra-XXXXXX\0".to_vec();
        fixture(!unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null())?;
        let dir = CString::from_vec_with_nul(template).map_err(|_| Failure::Fixture)?;
        let child = |suffix: &[u8]| -> Attempt<CString> {
            let mut bytes = dir.to_bytes().to_vec();
            bytes.extend_from_slice(suffix);
            CString::new(bytes).map_err(|_| Failure::Fixture)
        };
        let (a, b) = (child(b"/a")?, child(b"/b")?);
        Ok(Self { dir, a, b })
    }

    fn touch(&self) -> Attempt<OwnedFd> {
        fd(unsafe {
            libc::open(
                self.a.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_CLOEXEC,
                0o600u32,
            )
        })
        .ok_or(Failure::Fixture)
    }

    fn run(&self, name: &str) -> Attempt<u64> {
        let (a, b) = (ptr(self.a.as_ptr()), ptr(self.b.as_ptr()));
        let cwd = libc::AT_FDCWD as u64;
        let ticks = match name {
            "abi_mkdir" | "abi_mkdirat" => {
                let ticks = if name == "abi_mkdir" {
                    zero(libc::SYS_mkdir, &[a, 0o700])
                } else {
                    zero(libc::SYS_mkdirat, &[cwd, a, 0o700])
                }?;
                fixture(unsafe { libc::rmdir(self.a.as_ptr()) } == 0)?;
                return Ok(ticks);
            }
            "abi_creat" => {
                let row = timed(libc::SYS_creat, &[a, 0o600])?;
                let file = i32::try_from(row.0)
                    .ok()
                    .and_then(fd)
                    .ok_or(Failure::Semantics)?;
                let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
                verified(row, flags >= 0 && flags & libc::O_ACCMODE == libc::O_WRONLY)?
            }
            "abi_rename" | "abi_renameat" | "abi_renameat2" => {
                drop(self.touch()?);
                let ticks = match name {
                    "abi_rename" => zero(libc::SYS_rename, &[a, b]),
                    "abi_renameat" => zero(libc::SYS_renameat, &[cwd, a, cwd, b]),
                    _ => zero(libc::SYS_renameat2, &[cwd, a, cwd, b, 0]),
                }?;
                fixture(unsafe { libc::unlink(self.b.as_ptr()) } == 0)?;
                return Ok(ticks);
            }
            "abi_unlink" | "abi_unlinkat" => {
                drop(self.touch()?);
                return if name == "abi_unlink" {
                    zero(libc::SYS_unlink, &[a])
                } else {
                    zero(libc::SYS_unlinkat, &[cwd, a, 0])
                };
            }
            "abi_utimensat" => {
                let file = self.touch()?;
                let time = libc::timespec {
                    tv_sec: 1_710_000_001,
                    tv_nsec: 123_456_789,
                };
                let times = [time, time];
                let ticks = zero(libc::SYS_utimensat, &[cwd, a, ptr(times.as_ptr()), 0])?;
                let st = stat_fd(&file)?;
                if st.st_mtime != time.tv_sec || st.st_mtime_nsec != time.tv_nsec {
                    return Err(Failure::Semantics);
                }
                ticks
            }
            "abi_readlinkat" | "abi_symlink" | "abi_symlinkat" => {
                let target = c"nearby-target";
                let mut buf = [0u8; 32];
                let ticks = if name == "abi_readlinkat" {
                    fixture(unsafe { libc::symlink(target.as_ptr(), self.a.as_ptr()) } == 0)?;
                    let row = timed(
                        libc::SYS_readlinkat,
                        &[cwd, a, mut_ptr(buf.as_mut_ptr()), buf.len() as u64],
                    )?;
                    verified(row, row.0 == target.to_bytes().len() as i64)?
                } else {
                    let ticks = if name == "abi_symlink" {
                        zero(libc::SYS_symlink, &[ptr(target.as_ptr()), a])
                    } else {
                        zero(libc::SYS_symlinkat, &[ptr(target.as_ptr()), cwd, a])
                    }?;
                    fixture(
                        unsafe {
                            libc::readlink(self.a.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
                        } == target.to_bytes().len() as isize,
                    )?;
                    ticks
                };
                if buf[..target.to_bytes().len()] != *target.to_bytes() {
                    return Err(Failure::Semantics);
                }
                ticks
            }
            _ => unreachable!("unknown directory scenario {name}"),
        };
        fixture(unsafe { libc::unlink(self.a.as_ptr()) } == 0)?;
        Ok(ticks)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        for path in [&self.a, &self.b] {
            unsafe {
                libc::unlink(path.as_ptr());
                libc::rmdir(path.as_ptr());
            }
        }
        unsafe {
            libc::rmdir(self.dir.as_ptr());
        }
    }
}

fn stat_fd(file: &OwnedFd) -> Attempt<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    fixture(unsafe { libc::fstat(file.as_raw_fd(), &mut st) } == 0)?;
    Ok(st)
}

fn file(name: &str, path: &CStr, token: u64) -> Attempt<u64> {
    match name {
        "abi_stat" | "abi_lstat" => {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let nr = if name == "abi_stat" {
                libc::SYS_stat
            } else {
                libc::SYS_lstat
            };
            let row = timed(nr, &[ptr(path.as_ptr()), mut_ptr(&mut st)])?;
            verified(
                row,
                row.0 == 0 && st.st_size > 0 && st.st_mode & libc::S_IFMT == libc::S_IFREG,
            )
        }
        "abi_open" => new_fd(timed(
            libc::SYS_open,
            &[
                ptr(path.as_ptr()),
                (libc::O_RDONLY | libc::O_CLOEXEC) as u64,
                0,
            ],
        )?),
        "abi_close" => {
            use std::os::fd::IntoRawFd;
            // Transfer ownership before the timed call. Never retry close:
            // Linux can release the descriptor even when close reports an error.
            let raw = open(path, libc::O_RDONLY)?.into_raw_fd();
            let ticks = zero(libc::SYS_close, &[raw as u64])?;
            if unsafe { libc::fcntl(raw, libc::F_GETFD) } != -1 || crate::last_errno() != libc::EBADF {
                return Err(Failure::Semantics);
            }
            Ok(ticks)
        }
        "abi_faccessat" => zero(
            libc::SYS_faccessat,
            &[libc::AT_FDCWD as u64, ptr(path.as_ptr()), libc::R_OK as u64],
        ),
        "abi_fsync" | "abi_fdatasync" | "abi_fallocate" | "abi_ftruncate" | "abi_fchmod" => {
            let file = memfd().ok_or(Failure::Fixture)?;
            let f = file.as_raw_fd();
            let tag = token.to_ne_bytes();
            match name {
                "abi_fsync" | "abi_fdatasync" => {
                    fixture(
                        unsafe { libc::write(f, tag.as_ptr().cast(), tag.len()) }
                            == tag.len() as isize,
                    )?;
                    let nr = if name == "abi_fsync" {
                        libc::SYS_fsync
                    } else {
                        libc::SYS_fdatasync
                    };
                    zero(nr, &[f as u64])
                }
                "abi_fallocate" | "abi_ftruncate" => {
                    let ticks = if name == "abi_fallocate" {
                        zero(libc::SYS_fallocate, &[f as u64, 0, 0, 4096])
                    } else {
                        zero(libc::SYS_ftruncate, &[f as u64, 4096])
                    }?;
                    let mut buffer = [1u8; 1];
                    if stat_fd(&file)?.st_size != 4096
                        || unsafe { libc::pread(f, buffer.as_mut_ptr().cast(), 1, 4095) } != 1
                        || buffer != [0]
                    {
                        return Err(Failure::Semantics);
                    }
                    Ok(ticks)
                }
                "abi_fchmod" => {
                    let ticks = zero(libc::SYS_fchmod, &[f as u64, 0o600])?;
                    if stat_fd(&file)?.st_mode & 0o777 != 0o600 {
                        return Err(Failure::Semantics);
                    }
                    Ok(ticks)
                }
                _ => unreachable!(),
            }
        }
        "abi_dup2" => {
            let from = memfd().ok_or(Failure::Fixture)?;
            let to = memfd().ok_or(Failure::Fixture)?;
            let row = timed(
                libc::SYS_dup2,
                &[from.as_raw_fd() as u64, to.as_raw_fd() as u64],
            )?;
            verified(
                row,
                row.0 == i64::from(to.as_raw_fd())
                    && unsafe { libc::fcntl(to.as_raw_fd(), libc::F_GETFD) } == 0,
            )
        }
        _ => unreachable!("unknown file scenario {name}"),
    }
}

fn local_pair() -> Attempt<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    fixture(
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        } == 0,
    )?;
    Ok((
        fd(fds[0]).ok_or(Failure::Fixture)?,
        fd(fds[1]).ok_or(Failure::Fixture)?,
    ))
}

fn message(name: &str, a: &OwnedFd, b: &OwnedFd, token: u64) -> Attempt<u64> {
    let tx = a.as_raw_fd();
    let rx = b.as_raw_fd();
    let bytes = token.to_ne_bytes();
    let mut output = [0u8; 8];
    let ticks = match name {
        "abi_sendmsg" | "abi_sendmmsg" => {
            let mut io = libc::iovec {
                iov_base: bytes.as_ptr().cast_mut().cast(),
                iov_len: bytes.len(),
            };
            let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
            msg.msg_hdr.msg_iov = &mut io;
            msg.msg_hdr.msg_iovlen = 1;
            let row = if name == "abi_sendmsg" {
                timed(
                    libc::SYS_sendmsg,
                    &[tx as u64, ptr(&msg.msg_hdr), libc::MSG_NOSIGNAL as u64],
                )?
            } else {
                timed(
                    libc::SYS_sendmmsg,
                    &[tx as u64, mut_ptr(&mut msg), 1, libc::MSG_NOSIGNAL as u64],
                )?
            };
            let valid = if name == "abi_sendmsg" {
                row.0 == 8
            } else {
                row.0 == 1 && msg.msg_len == 8
            };
            let ticks = verified(row, valid)?;
            fixture(
                unsafe {
                    libc::recv(
                        rx,
                        output.as_mut_ptr().cast(),
                        output.len(),
                        libc::MSG_DONTWAIT,
                    )
                } == 8,
            )?;
            ticks
        }
        "abi_recvfrom" | "abi_recvmmsg" => {
            fixture(
                unsafe { libc::send(tx, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) }
                    == 8,
            )?;
            if name == "abi_recvfrom" {
                let row = timed(
                    libc::SYS_recvfrom,
                    &[
                        rx as u64,
                        mut_ptr(output.as_mut_ptr()),
                        8,
                        libc::MSG_DONTWAIT as u64,
                        0,
                        0,
                    ],
                )?;
                verified(row, row.0 == 8)?
            } else {
                let mut io = libc::iovec {
                    iov_base: output.as_mut_ptr().cast(),
                    iov_len: output.len(),
                };
                let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
                msg.msg_hdr.msg_iov = &mut io;
                msg.msg_hdr.msg_iovlen = 1;
                let row = timed(
                    libc::SYS_recvmmsg,
                    &[
                        rx as u64,
                        mut_ptr(&mut msg),
                        1,
                        libc::MSG_DONTWAIT as u64,
                        0,
                    ],
                )?;
                verified(
                    row,
                    row.0 == 1 && msg.msg_len == 8 && msg.msg_hdr.msg_flags & libc::MSG_TRUNC == 0,
                )?
            }
        }
        _ => unreachable!("unknown message scenario {name}"),
    };
    if output != bytes {
        return Err(Failure::Semantics);
    }
    Ok(ticks)
}

fn socket() -> Attempt<OwnedFd> {
    fd(unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    })
    .ok_or(Failure::Fixture)
}

fn network(name: &str, token: u64) -> Attempt<u64> {
    let server = socket()?;
    let s = server.as_raw_fd();
    if matches!(name, "abi_getsockopt" | "abi_setsockopt") {
        let mut value = 1i32;
        let mut len = size_of::<i32>() as libc::socklen_t;
        if name == "abi_setsockopt" {
            let ticks = zero(
                libc::SYS_setsockopt,
                &[
                    s as u64,
                    libc::SOL_SOCKET as u64,
                    libc::SO_PASSCRED as u64,
                    ptr(&value),
                    len as u64,
                ],
            )?;
            value = 0;
            fixture(
                unsafe {
                    libc::getsockopt(
                        s,
                        libc::SOL_SOCKET,
                        libc::SO_PASSCRED,
                        (&mut value as *mut i32).cast(),
                        &mut len,
                    )
                } == 0,
            )?;
            return if value == 1 {
                Ok(ticks)
            } else {
                Err(Failure::Semantics)
            };
        }
        let row = timed(
            libc::SYS_getsockopt,
            &[
                s as u64,
                libc::SOL_SOCKET as u64,
                libc::SO_TYPE as u64,
                mut_ptr(&mut value),
                mut_ptr(&mut len),
            ],
        )?;
        return verified(
            row,
            row.0 == 0 && value == libc::SOCK_STREAM && len as usize == size_of::<i32>(),
        );
    }
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let id = format!("ipcbench-{}-{token}", unsafe { libc::getpid() });
    for (dest, value) in sa.sun_path.iter_mut().skip(1).zip(id.bytes()) {
        *dest = value as libc::c_char;
    }
    let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + 1 + id.len()) as libc::socklen_t;
    let address = (&sa as *const libc::sockaddr_un).cast();
    if name == "abi_bind" {
        let ticks = zero(libc::SYS_bind, &[s as u64, ptr(address), len as u64])?;
        let mut actual: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut capacity = size_of_val(&actual) as libc::socklen_t;
        fixture(
            unsafe {
                libc::getsockname(
                    s,
                    (&mut actual as *mut libc::sockaddr_un).cast(),
                    &mut capacity,
                )
            } == 0,
        )?;
        return if actual.sun_family == sa.sun_family
            && actual.sun_path == sa.sun_path
            && capacity == len
        {
            Ok(ticks)
        } else {
            Err(Failure::Semantics)
        };
    }
    fixture(unsafe { libc::bind(s, address, len) } == 0)?;
    if name == "abi_listen" {
        let ticks = zero(libc::SYS_listen, &[s as u64, 4])?;
        let client = socket()?;
        fixture(unsafe { libc::connect(client.as_raw_fd(), address, len) } == 0)?;
        return Ok(ticks);
    }
    if name == "abi_getsockname" {
        let mut actual: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut capacity = size_of_val(&actual) as libc::socklen_t;
        let row = timed(
            libc::SYS_getsockname,
            &[s as u64, mut_ptr(&mut actual), mut_ptr(&mut capacity)],
        )?;
        return verified(
            row,
            row.0 == 0
                && actual.sun_family == sa.sun_family
                && actual.sun_path == sa.sun_path
                && capacity == len,
        );
    }
    fixture(unsafe { libc::listen(s, 4) } == 0)?;
    let client = socket()?;
    let c = client.as_raw_fd();
    if name == "abi_connect" {
        let ticks = zero(libc::SYS_connect, &[c as u64, ptr(address), len as u64])?;
        let peer = fd(unsafe {
            libc::accept4(
                s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            )
        });
        fixture(peer.is_some())?;
        return Ok(ticks);
    }
    fixture(unsafe { libc::connect(c, address, len) } == 0)?;
    match name {
        "abi_accept" | "abi_accept4" => {
            let row = if name == "abi_accept" {
                timed(libc::SYS_accept, &[s as u64, 0, 0])
            } else {
                timed(
                    libc::SYS_accept4,
                    &[
                        s as u64,
                        0,
                        0,
                        (libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u64,
                    ],
                )
            }?;
            let accepted = i32::try_from(row.0)
                .ok()
                .and_then(fd)
                .ok_or(Failure::Semantics)?;
            let f = unsafe { libc::fcntl(accepted.as_raw_fd(), libc::F_GETFD) };
            verified(
                row,
                f == if name == "abi_accept" {
                    0
                } else {
                    libc::FD_CLOEXEC
                },
            )
        }
        "abi_getpeername" => {
            let mut actual: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            let mut capacity = size_of_val(&actual) as libc::socklen_t;
            let row = timed(
                libc::SYS_getpeername,
                &[c as u64, mut_ptr(&mut actual), mut_ptr(&mut capacity)],
            )?;
            verified(
                row,
                row.0 == 0
                    && actual.sun_family == sa.sun_family
                    && actual.sun_path == sa.sun_path
                    && capacity == len,
            )
        }
        "abi_shutdown" => {
            let peer = fd(unsafe {
                libc::accept4(
                    s,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            })
            .ok_or(Failure::Fixture)?;
            let ticks = zero(libc::SYS_shutdown, &[c as u64, libc::SHUT_WR as u64])?;
            let mut byte = 0u8;
            if unsafe {
                libc::recv(
                    peer.as_raw_fd(),
                    (&mut byte as *mut u8).cast(),
                    1,
                    libc::MSG_DONTWAIT,
                )
            } != 0
            {
                return Err(Failure::Semantics);
            }
            Ok(ticks)
        }
        _ => unreachable!("unknown network scenario {name}"),
    }
}

fn query(name: &str) -> Attempt<u64> {
    let pid = unsafe { libc::getpid() } as u64;
    match name {
        "abi_kill" => zero(libc::SYS_kill, &[pid, 0]),
        "abi_tkill" | "abi_tgkill" => {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u64;
            if name == "abi_tkill" {
                zero(libc::SYS_tkill, &[tid, 0])
            } else {
                zero(libc::SYS_tgkill, &[pid, tid, 0])
            }
        }
        "abi_arch_prctl" => {
            const ARCH_GET_FS: u64 = 0x1003;
            let mut fs = 0u64;
            let row = timed(libc::SYS_arch_prctl, &[ARCH_GET_FS, mut_ptr(&mut fs)])?;
            verified(row, row.0 == 0 && fs != 0)
        }
        "abi_get_robust_list" | "abi_set_robust_list" => {
            let (mut head, mut size) = (0usize, 0usize);
            let args = &[0, mut_ptr(&mut head), mut_ptr(&mut size)];
            if name == "abi_get_robust_list" {
                let row = timed(libc::SYS_get_robust_list, args)?;
                return verified(row, row.0 == 0 && size == 3 * size_of::<usize>());
            }
            fixture(
                unsafe { libc::syscall(libc::SYS_get_robust_list, 0i32, &mut head, &mut size) }
                    == 0
                    && head != 0
                    && size == 3 * size_of::<usize>(),
            )?;
            zero(libc::SYS_set_robust_list, &[head as u64, size as u64])
        }
        "abi_setpriority" => {
            let priority =
                unsafe { libc::syscall(libc::SYS_getpriority, libc::PRIO_PROCESS, 0i32) };
            fixture((1..=40).contains(&priority))?;
            zero(
                libc::SYS_setpriority,
                &[libc::PRIO_PROCESS as u64, 0, (20 - priority) as u64],
            )
        }
        "abi_sched_setaffinity" => {
            let mut mask = [0u64; 64];
            let size = unsafe {
                libc::syscall(
                    libc::SYS_sched_getaffinity,
                    0i32,
                    size_of_val(&mask),
                    mask.as_mut_ptr(),
                )
            };
            fixture(size > 0 && size as usize <= size_of_val(&mask))?;
            zero(
                libc::SYS_sched_setaffinity,
                &[0, size as u64, ptr(mask.as_ptr())],
            )
        }
        _ => unreachable!("unknown query scenario {name}"),
    }
}

pub(super) fn exercise(
    name: &str,
    path: &CStr,
    repeat: &mut impl FnMut(&mut dyn FnMut(u64) -> Attempt<u64>) -> Attempt<()>,
) -> Option<Attempt<()>> {
    Some(match name {
        "abi_mkdir" | "abi_mkdirat" | "abi_creat" | "abi_rename" | "abi_renameat"
        | "abi_renameat2" | "abi_unlink" | "abi_unlinkat" | "abi_utimensat" | "abi_readlinkat"
        | "abi_symlink" | "abi_symlinkat" => {
            Directory::new().and_then(|dir| repeat(&mut |_| dir.run(name)))
        }
        "abi_stat" | "abi_lstat" | "abi_open" | "abi_close" | "abi_faccessat" | "abi_fsync" | "abi_fdatasync"
        | "abi_fallocate" | "abi_ftruncate" | "abi_fchmod" | "abi_dup2" => {
            repeat(&mut |n| file(name, path, n))
        }
        "abi_sendmsg" | "abi_sendmmsg" | "abi_recvfrom" | "abi_recvmmsg" => {
            local_pair().and_then(|(a, b)| repeat(&mut |n| message(name, &a, &b, n)))
        }
        "abi_getsockopt" | "abi_setsockopt" | "abi_bind" | "abi_listen" | "abi_connect"
        | "abi_accept" | "abi_accept4" | "abi_getsockname" | "abi_getpeername" | "abi_shutdown" => {
            repeat(&mut |n| network(name, n))
        }
        "abi_kill"
        | "abi_tkill"
        | "abi_tgkill"
        | "abi_arch_prctl"
        | "abi_get_robust_list"
        | "abi_set_robust_list"
        | "abi_setpriority"
        | "abi_sched_setaffinity" => repeat(&mut |_| query(name)),
        _ => return None,
    })
}
