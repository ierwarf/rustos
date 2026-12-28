//! Direct Ring 0 Linux syscall metadata (`uname`, `prlimit64`, `wait4`, creds,
//! `getrandom`, `umask`) plus the shared raw `syscalld` transport used by Win32.
//!
//! Note: despite the historical filename (`syscalld_ops.rs`), only
//! [`call_syscalld_raw`] sends IPC to `syscalld`; the other functions handle
//! trivial metadata directly in Ring 0. The filename is retained because
//! formal contracts and mutation witnesses anchor on this path.
//!
//! - **Owner:** kernel-compat owns user-copy and narrow mechanism; syscalld
//!   owns Linux policy decisions.
//! - **Boundary:** user pointers/arguments, service replies, kernel-stamped
//!   caller/target identities, and CPU topology cross trust owners.
//! - **Lifecycle:** validate/copy input, resolve the live authority, then copy
//!   or commit. Win32 still uses this file's raw syscalld transport.
//! - **Concurrency:** user memory retains the current process generation and
//!   affinity commits serialize with scheduler dispatch.
//! - **Failure:** pointer, ABI, identity, mask, timeout, peer, and malformed
//!   reply failures return Linux errno without partial mutation.
//! - **Forbidden:** no service-fabricated topology, raw APIC mask, cross-process
//!   affinity shortcut, unchecked copy, or success fallback.
//! - **Evidence:** `cpu-affinity-observation`, `task-affinity-lifecycle`, and
//!   the Linux ABI differential/source-conformance tests.

use super::*;
use rustos_user_abi::syscall::{
    CPU_TOPOLOGY_MAX_LOGICAL_CPUS, CPU_TOPOLOGY_OBSERVATION_ABI_VERSION,
};

/// Shared by the live Win32 forwarding paths. Ordinary Linux syscalls now
/// use direct admission; do not remove syscalld's registered endpoint.
pub(crate) fn call_syscalld_raw(request: &[u8]) -> Result<Vec<u8>, i64> {
    ipc_ops::call_linux_syscall_endpoint(request)
}

fn write_uts_field(dst: &mut [u8; 65], value: &[u8]) {
    dst.fill(0);
    let len = value.len().min(dst.len() - 1);
    dst[..len].copy_from_slice(&value[..len]);
}

fn local_utsname() -> rustos_user_abi::syscall::LinuxUtsName {
    let mut uts = rustos_user_abi::syscall::LinuxUtsName::default();
    write_uts_field(&mut uts.sysname, b"RustOS");
    write_uts_field(&mut uts.nodename, b"rustos");
    write_uts_field(&mut uts.release, b"6.6.0-rustos");
    write_uts_field(&mut uts.version, b"RustOS 0.1");
    write_uts_field(&mut uts.machine, b"x86_64");
    write_uts_field(&mut uts.domainname, b"localdomain");
    uts
}

pub(super) fn syscall_linux_syscalld_uname(buf_ptr: u64) -> u64 {
    linux_unit_result((|| {
        validate_user_write(buf_ptr, LINUX_UTSNAME_SIZE)?;
        let uts = local_utsname();
        // SAFETY: `LinuxUtsName` is `#[repr(C)]` plain byte arrays of exact size
        // `LINUX_UTSNAME_SIZE` with no padding or uninitialized bytes.
        write_user_bytes(buf_ptr, wire_as_bytes(&uts))
    })())
}

pub(super) fn current_linux_euid() -> Option<u32> {
    multitask::with_current_user_process_state(|_, _, process_state| process_state.security().euid())
}

pub(super) fn current_linux_uid_gid_euid_egid() -> Option<(u32, u32, u32, u32)> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        let sec = process_state.security();
        (sec.uid(), sec.gid(), sec.euid(), sec.egid())
    })
}

pub(super) fn syscall_linux_syscalld_prlimit64(
    pid: u64,
    resource: u64,
    new_limit_ptr: u64,
    old_limit_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        // `resource` is validated before the target, as in Linux's `do_prlimit`.
        let resource_idx = usize::try_from(resource).map_err(|_| LINUX_EINVAL)?;
        if resource_idx >= multitask::LINUX_RLIMIT_COUNT {
            return Err(LINUX_EINVAL);
        }
        let target_pid = pid as u32 as i32;
        if target_pid < 0 {
            return Err(LINUX_EINVAL);
        }
        let own_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
        let target_pid = target_pid as u64;
        if target_pid != 0 && target_pid != own_pid {
            return Err(LINUX_EPERM);
        }
        let new_limit = if new_limit_ptr != 0 {
            let mut raw = [0_u8; LINUX_RLIMIT_SIZE];
            read_user_bytes(new_limit_ptr, &mut raw)?;
            let rlim_cur_bytes: [u8; 8] = raw
                .get(0..8)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let rlim_max_bytes: [u8; 8] = raw
                .get(8..16)
                .and_then(|s| s.try_into().ok())
                .ok_or(LINUX_EINVAL)?;
            let parsed = linux_abi::LinuxRlimit {
                rlim_cur: u64::from_le_bytes(rlim_cur_bytes),
                rlim_max: u64::from_le_bytes(rlim_max_bytes),
            };
            if parsed.rlim_cur > parsed.rlim_max {
                return Err(LINUX_EINVAL);
            }
            Some(parsed)
        } else {
            None
        };
        if old_limit_ptr != 0 {
            validate_user_write(old_limit_ptr, LINUX_RLIMIT_SIZE)?;
        }
        let old_limit = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let privileged = process_state.security().euid() == 0;
            let posix = process_state.linux_posix_mut();
            let old = posix.rlimits[resource_idx];
            if let Some(new_lim) = new_limit {
                if new_lim.rlim_max > old.rlim_max && !privileged {
                    return Err(LINUX_EPERM);
                }
                posix.rlimits[resource_idx] = new_lim;
            }
            Ok(old)
        })
        .ok_or(LINUX_ESRCH)??;
        if old_limit_ptr != 0 {
            let mut out = [0_u8; LINUX_RLIMIT_SIZE];
            out[0..8].copy_from_slice(&old_limit.rlim_cur.to_le_bytes());
            out[8..16].copy_from_slice(&old_limit.rlim_max.to_le_bytes());
            write_user_bytes(old_limit_ptr, &out)?;
        }
        Ok(())
    })())
}

/// `(soft, hard)` of `resource` for the calling process.
/// Used to render `/proc/<pid>/limits` and validate `mlock` / `RLIMIT_MEMLOCK`.
pub(super) fn current_rlimit(resource: u64) -> Result<(u64, u64), i64> {
    let resource_idx = usize::try_from(resource).map_err(|_| LINUX_EINVAL)?;
    if resource_idx >= multitask::LINUX_RLIMIT_COUNT {
        return Err(LINUX_EINVAL);
    }
    multitask::with_current_user_process_state(|_, _, process_state| {
        let lim = process_state.linux_posix().rlimits[resource_idx];
        (lim.rlim_cur, lim.rlim_max)
    })
    .ok_or(LINUX_ESRCH)
}

pub(super) fn syscall_linux_syscalld_sched_getaffinity(
    pid: u64,
    user_len: u64,
    mask_ptr: u64,
) -> u64 {
    linux_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len < LINUX_CPUSET_BYTES {
            return Err(LINUX_EINVAL);
        }
        validate_user_write(mask_ptr, LINUX_CPUSET_BYTES)?;
        let online_mask = kernel_hal::api::cpu::admitted_online_mask();
        let task_mask = multitask::linux_task_affinity(pid, online_mask)
            .map_err(affinity_error_to_linux_errno)?;
        if task_mask == 0 || task_mask & !online_mask != 0 {
            return Err(LINUX_EINVAL);
        }
        let mut payload = [0_u8; LINUX_CPUSET_BYTES];
        payload[..8].copy_from_slice(&task_mask.to_le_bytes());
        write_user_bytes(mask_ptr, &payload)?;
        Ok(LINUX_CPUSET_BYTES as u64)
    })())
}

pub(super) fn syscall_linux_syscalld_sched_setaffinity(
    pid: u64,
    user_len: u64,
    mask_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let user_len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
        if user_len < LINUX_CPUSET_BYTES {
            return Err(LINUX_EINVAL);
        }
        let mut mask_bytes = [0_u8; LINUX_CPUSET_BYTES];
        read_user_bytes(mask_ptr, &mut mask_bytes)?;
        let online_mask = kernel_hal::api::cpu::admitted_online_mask();
        let requested_mask = u64::from_le_bytes(mask_bytes);
        let effective_mask = requested_mask & online_mask;
        if effective_mask == 0 {
            return Err(LINUX_EINVAL);
        }
        multitask::set_linux_task_affinity(pid, effective_mask, online_mask)
            .map(|_| ())
            .map_err(affinity_error_to_linux_errno)
    })())
}

fn affinity_error_to_linux_errno(error: multitask::AffinityError) -> i64 {
    match error {
        multitask::AffinityError::InvalidMask => LINUX_EINVAL,
        multitask::AffinityError::MissingTask | multitask::AffinityError::WrongAbi => LINUX_ESRCH,
        multitask::AffinityError::PermissionDenied => LINUX_EPERM,
    }
}

// The offload ABI mask width must cover every CPU the kernel can admit.
const _: () =
    assert!(CPU_TOPOLOGY_MAX_LOGICAL_CPUS >= kernel_hal::api::cpu::MAX_SUPPORTED_CPUS as u64);

#[cfg(test)]
fn stamp_affinity_topology(
    request: &mut LinuxSyscallOffloadRequest,
    online_mask: u64,
    target_process_id: u64,
) {
    assert!(
        online_mask != 0 && online_mask & !((1_u64 << CPU_TOPOLOGY_MAX_LOGICAL_CPUS) - 1) == 0,
        "SMP invariant: invalid Online mask at Linux affinity boundary"
    );
    assert!(
        target_process_id != 0 && target_process_id == request.pid,
        "SMP invariant: Linux affinity target escaped the authenticated caller process"
    );
    request.arg0 = online_mask;
    request.arg1 = u64::from(online_mask.count_ones());
    request.arg2 = CPU_TOPOLOGY_OBSERVATION_ABI_VERSION;
    request.arg3 = target_process_id;
}

pub(super) fn syscall_linux_syscalld_id_getter(op: u16) -> u64 {
    let Some((uid, gid, euid, egid)) = current_linux_uid_gid_euid_egid() else {
        return linux_errno(LINUX_ESRCH);
    };
    match op {
        SYSCALL_OFFLOAD_OP_LINUX_GETUID => uid as u64,
        SYSCALL_OFFLOAD_OP_LINUX_GETGID => gid as u64,
        SYSCALL_OFFLOAD_OP_LINUX_GETEUID => euid as u64,
        SYSCALL_OFFLOAD_OP_LINUX_GETEGID => egid as u64,
        _ => linux_errno(LINUX_EINVAL),
    }
}

pub(super) fn syscall_linux_syscalld_setid(op: u16, id: u64) -> u64 {
    linux_unit_result((|| {
        let requested = u32::try_from(id).map_err(|_| LINUX_EINVAL)?;
        let is_gid = match op {
            SYSCALL_OFFLOAD_OP_LINUX_SETUID => false,
            SYSCALL_OFFLOAD_OP_LINUX_SETGID => true,
            _ => return Err(LINUX_EINVAL),
        };
        multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let [real, effective, saved] = process_state.security().ids(is_gid);
            let next = if process_state.security().euid() == 0 {
                [requested; 3]
            } else if requested == real || requested == effective {
                [real, requested, saved]
            } else {
                return Err(LINUX_EPERM);
            };
            process_state.set_ids(is_gid, next);
            Ok(())
        })
        .ok_or(LINUX_ESRCH)?
    })())
}

fn optional_linux_id(raw: u64) -> Result<Option<u32>, i64> {
    if raw == u32::MAX as u64 {
        Ok(None)
    } else {
        u32::try_from(raw).map(Some).map_err(|_| LINUX_EINVAL)
    }
}

/// `setre[ug]id`/`setres[ug]id` in Ring 0 (`LinuxPosixPolicy`). `ids` are the
/// register values after 32-bit canonicalization.
pub(super) fn syscall_linux_syscalld_set_ids(op: u16, ids: [u64; 3]) -> u64 {
    linux_unit_result((|| {
        let (is_gid, is_re) = match op {
            SYSCALL_OFFLOAD_OP_LINUX_SETRESUID => (false, false),
            SYSCALL_OFFLOAD_OP_LINUX_SETRESGID => (true, false),
            SYSCALL_OFFLOAD_OP_LINUX_SETREUID => (false, true),
            SYSCALL_OFFLOAD_OP_LINUX_SETREGID => (true, true),
            _ => return Err(LINUX_EINVAL),
        };
        let real = optional_linux_id(ids[0])?;
        let effective = optional_linux_id(ids[1])?;
        let saved = if is_re {
            if ids[2] != 0 {
                return Err(LINUX_EINVAL);
            }
            None
        } else {
            optional_linux_id(ids[2])?
        };
        multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let privileged = process_state.security().euid() == 0;
            let [old_r, old_e, old_s] = process_state.security().ids(is_gid);
            let (new_r, new_e, new_s) = if is_re {
                if !privileged {
                    if real.is_some_and(|id| id != old_r && id != old_e)
                        || effective.is_some_and(|id| id != old_r && id != old_e && id != old_s)
                    {
                        return Err(LINUX_EPERM);
                    }
                }
                let nr = real.unwrap_or(old_r);
                let ne = effective.unwrap_or(old_e);
                let ns = if real.is_some() || effective.is_some_and(|id| id != old_r) {
                    ne
                } else {
                    old_s
                };
                (nr, ne, ns)
            } else {
                let held = |id: u32| id == old_r || id == old_e || id == old_s;
                if !privileged && [real, effective, saved].into_iter().flatten().any(|id| !held(id))
                {
                    return Err(LINUX_EPERM);
                }
                (
                    real.unwrap_or(old_r),
                    effective.unwrap_or(old_e),
                    saved.unwrap_or(old_s),
                )
            };
            process_state.set_ids(is_gid, [new_r, new_e, new_s]);
            Ok(())
        })
        .ok_or(LINUX_ESRCH)?
    })())
}

/// Current process umask, read without changing it.
pub(super) fn query_umask() -> Result<u32, i64> {
    multitask::with_current_user_process_state(|_, _, process_state| {
        process_state.linux_posix().umask
    })
    .ok_or(LINUX_ESRCH)
}

pub(super) fn syscall_linux_syscalld_umask(new_mask: u64) -> u64 {
    linux_result((|| {
        let requested = (new_mask as u32) & 0o777;
        multitask::with_current_user_process_state_mut(|_, _, process_state| {
            let posix = process_state.linux_posix_mut();
            let old = posix.umask;
            posix.umask = requested;
            u64::from(old)
        })
        .ok_or(LINUX_ESRCH)
    })())
}

pub(super) fn syscall_linux_syscalld_u64_getter(op: u16, target_pid: u64) -> u64 {
    linux_result((|| {
        let own_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
        let target = if target_pid == 0 { own_pid } else { target_pid };
        match op {
            SYSCALL_OFFLOAD_OP_LINUX_GETPPID => {
                Ok(multitask::parent_process_id_of(own_pid).unwrap_or(0))
            }
            SYSCALL_OFFLOAD_OP_LINUX_GETPGID => multitask::with_process_state_by_pid(target, |ps| {
                ps.linux_posix().effective_pgid(target)
            })
            .ok_or(LINUX_ESRCH),
            SYSCALL_OFFLOAD_OP_LINUX_GETSID => multitask::with_process_state_by_pid(target, |ps| {
                ps.linux_posix().effective_sid(target)
            })
            .ok_or(LINUX_ESRCH),
            SYSCALL_OFFLOAD_OP_LINUX_SETSID => {
                let parent_pid = multitask::parent_process_id_of(own_pid).unwrap_or(0);
                let is_group_leader = multitask::with_current_user_process_state(|pid, _, ps| {
                    let posix = ps.linux_posix();
                    posix.effective_pgid(pid) == pid && posix.effective_sid(pid) == pid
                })
                .ok_or(LINUX_ESRCH)?;
                if is_group_leader
                    && (parent_pid != 0
                        || multitask::any_visible_process(|pid, _, ps| {
                            pid != own_pid
                                && ps.linux_posix().effective_pgid(pid) == own_pid
                                && ps.linux_posix().effective_sid(pid) == own_pid
                                && multitask::parent_process_id_of(pid).unwrap_or(0) != 0
                        }))
                {
                    return Err(LINUX_EPERM);
                }
                if multitask::any_visible_process(|pid, _, ps| {
                    pid != own_pid && ps.linux_posix().effective_pgid(pid) == own_pid
                }) {
                    return Err(LINUX_EPERM);
                }
                multitask::with_current_user_process_state_mut(|pid, _, ps| {
                    let posix = ps.linux_posix_mut();
                    posix.pgid = pid;
                    posix.sid = pid;
                    pid
                })
                .ok_or(LINUX_ESRCH)
            }
            _ => Err(LINUX_EINVAL),
        }
    })())
}

pub(super) fn syscall_linux_syscalld_setpgid(target_pid: u64, pgid: u64) -> u64 {
    linux_unit_result((|| {
        let target_i32 = target_pid as u32 as i32;
        let pgid_i32 = pgid as u32 as i32;
        if target_i32 < 0 || pgid_i32 < 0 {
            return Err(LINUX_EINVAL);
        }
        let own_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
        let target = if target_i32 == 0 {
            own_pid
        } else {
            target_i32 as u64
        };
        let new_pgid = if pgid_i32 == 0 {
            target
        } else {
            pgid_i32 as u64
        };
        if target != own_pid && multitask::parent_process_id_of(target) != Some(own_pid) {
            return Err(LINUX_ESRCH);
        }
        multitask::with_process_state_by_pid_mut(target, |ps| {
            ps.linux_posix_mut().pgid = new_pgid;
        })
        .ok_or(LINUX_ESRCH)
    })())
}

pub(super) fn syscall_linux_syscalld_getres_id(
    op: u16,
    ruid_ptr: u64,
    euid_ptr: u64,
    suid_ptr: u64,
) -> u64 {
    linux_unit_result((|| {
        let is_gid = match op {
            SYSCALL_OFFLOAD_OP_LINUX_GETRESUID => false,
            SYSCALL_OFFLOAD_OP_LINUX_GETRESGID => true,
            _ => return Err(LINUX_EINVAL),
        };
        let ids = multitask::with_current_user_process_state(|_, _, ps| ps.security().ids(is_gid))
        .ok_or(LINUX_ESRCH)?;
        for (ptr, val) in [(ruid_ptr, ids[0]), (euid_ptr, ids[1]), (suid_ptr, ids[2])] {
            if ptr != 0 {
                write_user_struct(ptr, &val)?;
            }
        }
        Ok(())
    })())
}

pub(super) fn syscall_linux_syscalld_getgroups(size: i64, list_ptr: u64) -> u64 {
    linux_result((|| {
        let size = i32::try_from(size as i32).unwrap_or(size as i32);
        if size < 0 {
            return Err(LINUX_EINVAL);
        }
        if size > 0 {
            validate_user_write(list_ptr, (size as usize).saturating_mul(size_of::<u32>()))?;
        }
        // Single primary-group model: zero supplementary groups.
        Ok(0)
    })())
}

pub(super) fn syscall_linux_syscalld_getpriority(which: u64, who: u64) -> u64 {
    const PRIO_PROCESS: u64 = 0;
    linux_result((|| {
        if which != PRIO_PROCESS {
            return Err(LINUX_EINVAL);
        }
        let own_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
        let target_pid = if who == 0 { own_pid } else { who };
        multitask::with_process_state_by_pid(target_pid, |ps| {
            (20 - ps.linux_posix().nice) as u64
        })
        .ok_or(LINUX_ESRCH)
    })())
}

pub(super) fn syscall_linux_syscalld_setpriority(which: u64, who: u64, prio: i64) -> u64 {
    const PRIO_PROCESS: u64 = 0;
    linux_unit_result((|| {
        if which != PRIO_PROCESS {
            return Err(LINUX_EINVAL);
        }
        let own_pid = multitask::current_user_process_id().ok_or(LINUX_ESRCH)?;
        let caller_euid = current_linux_euid().ok_or(LINUX_ESRCH)?;
        let target_pid = if who == 0 { own_pid } else { who };
        if target_pid != own_pid && caller_euid != 0 {
            return Err(LINUX_EPERM);
        }
        let requested = (prio as i32).clamp(-20, 19);
        multitask::with_process_state_by_pid_mut(target_pid, |ps| {
            let posix = ps.linux_posix_mut();
            if requested < posix.nice && caller_euid != 0 {
                return Err(LINUX_EACCES);
            }
            posix.nice = requested;
            Ok(())
        })
        .ok_or(LINUX_ESRCH)?
    })())
}

fn validate_getrandom_flags(flags: u64) -> Result<(), i64> {
    const GRND_NONBLOCK: u64 = 0x0001;
    const GRND_RANDOM: u64 = 0x0002;
    const GRND_INSECURE: u64 = 0x0004;
    const ALLOWED: u64 = GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE;
    if flags & !ALLOWED != 0 || flags & (GRND_RANDOM | GRND_INSECURE) == GRND_RANDOM | GRND_INSECURE
    {
        return Err(LINUX_EINVAL);
    }
    Ok(())
}

pub(super) fn syscall_linux_syscalld_getrandom(user_ptr: u64, user_len: u64, flags: u64) -> u64 {
    if let Err(errno) = validate_getrandom_flags(flags) {
        return linux_errno(errno);
    }
    // Linux clamps a single read-style request to MAX_RW_COUNT.
    const MAX_RW_COUNT: usize = 0x7fff_f000;
    let Ok(len) = usize::try_from(user_len).map(|len| len.min(MAX_RW_COUNT)) else {
        return linux_errno(LINUX_EINVAL);
    };
    if len == 0 {
        return 0;
    }
    // Validate the full destination range before spending ChaCha20 cycles so
    // an invalid large buffer fails with EFAULT in microseconds instead of
    // generating megabytes of randomness first.
    if let Err(err) = usermem::validate_current_user_write_buffer(user_ptr, len) {
        return linux_errno(user_pointer_error_to_linux_errno(err));
    }
    let mut chunk = [0_u8; 4096];
    let mut rng = nucleus_core::util::random::Random::new();
    let mut copied = 0usize;
    while copied < len {
        let chunk_len = (len - copied).min(chunk.len());
        rng.fill_bytes(&mut chunk[..chunk_len]);
        let Some(dest_ptr) = user_ptr.checked_add(copied as u64) else {
            return linux_errno(LINUX_EINVAL);
        };
        if let Err(err) = usermem::write_current_user_bytes(dest_ptr, &chunk[..chunk_len]) {
            return linux_errno(user_pointer_error_to_linux_errno(err));
        }
        copied += chunk_len;
    }
    copied as u64
}

pub(super) fn syscall_linux_wait4(pid: i64, status_ptr: u64, options: u64, rusage_ptr: u64) -> u64 {
    const WAIT4_SUPPORTED_OPTIONS: u64 = (linux_abi::WNOHANG
        | linux_abi::WUNTRACED
        | linux_abi::WCONTINUED
        | linux_abi::__WALL) as u64;
    if options & !WAIT4_SUPPORTED_OPTIONS != 0 || pid < -1 || pid == 0 {
        return linux_errno(LINUX_EINVAL);
    }
    if status_ptr != 0
        && let Err(err) = usermem::validate_current_user_write_buffer(status_ptr, size_of::<i32>())
    {
        return linux_errno(user_pointer_error_to_linux_errno(err));
    }
    if rusage_ptr != 0
        && let Err(err) = usermem::validate_current_user_write_buffer(
            rusage_ptr,
            size_of::<linux_abi::LinuxRusage>(),
        )
    {
        return linux_errno(user_pointer_error_to_linux_errno(err));
    }

    // `PROCD_OP_WAIT4` only repeated the exact option/pid validation above
    // without touching any service policy state; skipping that synchronous hop
    // keeps `wait4()` off `procd`'s single receive thread alongside `fork()`.

    let parent_pid = match multitask::current_user_process_id() {
        Some(pid) => pid,
        None => return linux_errno(LINUX_ENOSYS),
    };
    let nohang = options & linux_abi::WNOHANG as u64 != 0;
    let include_stopped = options & linux_abi::WUNTRACED as u64 != 0;
    let include_continued = options & linux_abi::WCONTINUED as u64 != 0;
    let mut carried = None;
    loop {
        let result = carried.take().unwrap_or_else(|| {
            multitask::wait_for_child(parent_pid, pid, include_stopped, include_continued)
        });
        match result {
            multitask::WaitChildResult::Exited {
                pid: child_pid,
                status,
            }
            | multitask::WaitChildResult::StateChanged {
                pid: child_pid,
                status,
            } => {
                if status_ptr != 0
                    && let Err(err) = usermem::write_current_user_struct(status_ptr, &status)
                {
                    return linux_errno(user_pointer_error_to_linux_errno(err));
                }
                if rusage_ptr != 0
                    && let Err(err) = usermem::write_current_user_struct(
                        rusage_ptr,
                        &linux_abi::LinuxRusage::default(),
                    )
                {
                    return linux_errno(user_pointer_error_to_linux_errno(err));
                }
                // WAIT4 consumes the status, not a retired task's cleanup
                // ticket. A killable waiter must never hold a ticket across
                // provider IPC; the dedicated cleanup task owns that work.
                return child_pid;
            }
            multitask::WaitChildResult::Pending if nohang => return 0,
            multitask::WaitChildResult::Pending => {
                let parking =
                    park_for_child_event(parent_pid, pid, include_stopped, include_continued);
                if matches!(parking, ChildParking::Unavailable) {
                    multitask::yield_now();
                }
                match child_wait_after_parking(parking, current_wait_interrupted) {
                    Ok(settled) => carried = settled,
                    Err(errno) => return linux_errno(errno),
                }
            }
            multitask::WaitChildResult::NoMatchingChild => return linux_errno(LINUX_ECHILD),
        }
    }
}

/// Outcome of one attempt to sleep until a child changes state.
enum ChildParking {
    /// Slept and was woken (child event, signal or spurious wake); re-check.
    Resumed,
    /// The child table changed between the first check and the block; the
    /// result is already consumed and must be handled by the caller.
    Settled(multitask::WaitChildResult),
    /// No wait slot or block authority; the caller polls with a yield instead.
    Unavailable,
}

fn child_wait_after_parking(
    parking: ChildParking,
    signal_pending: impl FnOnce() -> bool,
) -> Result<Option<multitask::WaitChildResult>, i64> {
    match parking {
        // The recheck already consumed this status. Deliver it before
        // considering signals, including SIGCHLD; it cannot be put back.
        ChildParking::Settled(settled) => Ok(Some(settled)),
        _ if signal_pending() => Err(LINUX_EINTR),
        _ => Ok(None),
    }
}

/// Blocks the calling thread until `ps` reports a child state change for its
/// process. Producers publish the state and then wake registered parents, so
/// the order arm -> register -> re-check -> commit cannot lose a wakeup.
fn park_for_child_event(
    parent_pid: u64,
    pid: i64,
    include_stopped: bool,
    include_continued: bool,
) -> ChildParking {
    let Some(task_id) = multitask::current_task_id() else {
        return ChildParking::Unavailable;
    };
    while !multitask::arm_block_current_task() {
        if multitask::current_task_id() != Some(task_id) {
            return ChildParking::Unavailable;
        }
        multitask::cond_resched();
    }
    if !multitask::register_child_waiter(parent_pid, task_id) {
        let _ = multitask::cancel_block_current_task();
        return ChildParking::Unavailable;
    }
    let settled = multitask::wait_for_child(parent_pid, pid, include_stopped, include_continued);
    let signal_pending = multitask::current_linux_thread_state()
        .is_some_and(|state| state.pending_signals & !state.signal_mask != 0);
    if !matches!(settled, multitask::WaitChildResult::Pending) || signal_pending {
        let _ = multitask::cancel_block_current_task();
        multitask::unregister_child_waiter(task_id);
        return if matches!(settled, multitask::WaitChildResult::Pending) {
            ChildParking::Resumed
        } else {
            ChildParking::Settled(settled)
        };
    }
    let committed = multitask::commit_block_current_task_and_yield();
    multitask::unregister_child_waiter(task_id);
    if committed.is_some() {
        ChildParking::Resumed
    } else {
        ChildParking::Unavailable
    }
}

pub(super) fn syscall_linux_memfd_create(name_ptr: u64, flags: u64) -> u64 {
    let name = match usermem::read_current_user_c_string(name_ptr, 249) {
        Ok(name) if !name.is_empty() => name,
        Ok(_) => return linux_errno(LINUX_EINVAL),
        Err(err) => return linux_errno(address_space_error_to_linux_errno(err)),
    };
    const MFD_KNOWN: u64 = linux_abi::MFD_CLOEXEC | linux_abi::MFD_ALLOW_SEALING;
    if flags & !MFD_KNOWN != 0 {
        return linux_errno(LINUX_EINVAL);
    }

    let fd_flags = if flags & linux_abi::MFD_CLOEXEC != 0 {
        multitask::FD_CLOEXEC
    } else {
        0
    };
    let handle = multitask::KernelHandle::Memfd(multitask::MemfdHandle::new(
        name,
        flags & linux_abi::MFD_ALLOW_SEALING != 0,
        // Backing frames bill the creating Job's resident-page group; no
        // published Job (kernel-internal caller) means unaccounted.
        multitask::current_user_job_charge_group(),
    ));
    match multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .install_entry(multitask::HandleEntry::new(
                handle,
                fd_flags,
                linux_abi::O_RDWR,
            ))
    }) {
        Some(Some(fd)) => fd,
        Some(None) => linux_errno(LINUX_EMFILE),
        None => linux_errno(LINUX_ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY,
    };

    #[test]
    fn local_getrandom_flag_validation_matches_linux_rules() {
        assert_eq!(validate_getrandom_flags(0), Ok(()));
        assert_eq!(validate_getrandom_flags(0x1), Ok(())); // GRND_NONBLOCK
        assert_eq!(validate_getrandom_flags(0x2), Ok(())); // GRND_RANDOM
        assert_eq!(validate_getrandom_flags(0x4), Ok(())); // GRND_INSECURE
        assert_eq!(validate_getrandom_flags(0x1 | 0x4), Ok(()));
        assert_eq!(validate_getrandom_flags(0x2 | 0x4), Err(LINUX_EINVAL));
        assert_eq!(validate_getrandom_flags(0x8), Err(LINUX_EINVAL));
    }

    #[test]
    fn local_utsname_matches_rustos_identity() {
        let uts = local_utsname();
        assert!(uts.sysname.starts_with(b"RustOS\0"));
        assert!(uts.release.starts_with(b"6.6.0-rustos\0"));
        assert!(uts.machine.starts_with(b"x86_64\0"));
    }

    #[test]
    fn affinity_topology_stamp_is_versioned_exact_and_reserved_zero() {
        let mut request = LinuxSyscallOffloadRequest {
            op: SYSCALL_OFFLOAD_OP_LINUX_SCHED_GETAFFINITY,
            pid: 42,
            ..LinuxSyscallOffloadRequest::default()
        };
        stamp_affinity_topology(&mut request, 0b1111, 42);
        assert_eq!(request.arg0, 0b1111);
        assert_eq!(request.arg1, 4);
        assert_eq!(request.arg2, CPU_TOPOLOGY_OBSERVATION_ABI_VERSION);
        assert_eq!(request.arg3, 42);
    }

    #[test]
    fn settled_child_status_is_delivered_before_eintr() {
        for result in [
            multitask::WaitChildResult::Exited {
                pid: 42,
                status: 0x2a00,
            },
            multitask::WaitChildResult::StateChanged {
                pid: 42,
                status: 0x137f,
            },
            multitask::WaitChildResult::NoMatchingChild,
        ] {
            assert!(matches!(
                child_wait_after_parking(ChildParking::Settled(result), || panic!(
                    "status owns completion"
                )),
                Ok(Some(_))
            ));
        }
        for parking in [ChildParking::Resumed, ChildParking::Unavailable] {
            assert!(matches!(
                child_wait_after_parking(parking, || true),
                Err(LINUX_EINTR)
            ));
        }
        assert!(matches!(
            child_wait_after_parking(ChildParking::Resumed, || false),
            Ok(None)
        ));
        let source = include_str!("syscalld_ops.rs")
            .split_once("#[cfg(test)]")
            .unwrap()
            .0;
        assert!(!source.contains("WaitChildResult::NoMatchingChild if nohang"));
    }

    #[test]
    fn wait4_preserves_policy_and_returns_status_without_pumping_retirement() {
        let source = include_str!("syscalld_ops.rs");
        let wait = source
            .split_once("pub(super) fn syscall_linux_wait4(")
            .expect("wait4 entry")
            .1
            .split_once("pub(super) fn syscall_linux_memfd_create(")
            .expect("wait4 boundary")
            .0;
        let shape = wait.find("options & !WAIT4_SUPPORTED_OPTIONS != 0 || pid < -1 || pid == 0")
            .expect("local ABI validation");
        let parent = wait.find("multitask::current_user_process_id()").expect("caller identity");
        let consume = wait.find("multitask::wait_for_child(parent_pid, pid, include_stopped, include_continued)")
            .expect("exact child status");
        let status = wait
            .find("usermem::write_current_user_struct(status_ptr, &status)")
            .expect("status copyout");
        let returned = wait.find("return child_pid").expect("terminal wait return");
        assert!(shape < parent && parent < consume && consume < status && status < returned);
        assert!(!wait.contains("call_syscalld_fork("));
        assert!(!wait.contains("service_retired_task_runtime_cleanup("));
        assert!(!wait.contains("multitask::service_deferred_work()"));
    }

    #[test]
    fn wait4_rejects_invalid_options_or_pgid_filters_before_procd_ipc() {
        assert_eq!(
            syscall_linux_wait4(-1, 0, u64::MAX, 0),
            linux_errno(LINUX_EINVAL)
        );
        assert_eq!(
            syscall_linux_wait4(0, 0, 0, 0),
            linux_errno(LINUX_EINVAL)
        );
        assert_eq!(
            syscall_linux_wait4(-2, 0, 0, 0),
            linux_errno(LINUX_EINVAL)
        );
    }
}
