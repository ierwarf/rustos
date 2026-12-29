//! Linux `select` and `pselect6` bitmask translation over the shared poll scan.
//!
//! - **Owner:** Compat owns fd-set decoding/encoding, timeout validation, and
//!   EBADF reporting; readiness scanning and blocking reuse `poll_scan`.
//! - **Boundary:** `nfds`, fd-set bitmaps, `timeval`/`timespec` timeouts, and
//!   `pselect6` sigmask descriptors are untrusted and bounded by `SELECT_MAX_FDS`
//!   and `MAX_POLL_FDS`.
//! - **Lifecycle:** Validate timeout and optional sigmask, copy in fd-set words,
//!   reject closed fds with `EBADF`, wait via `wait_until_poll_ready`, then copy
//!   out cleared/ready bitmaps and optional remaining timeout.
//! - **Concurrency:** Delegates waiter registration, arm/recheck, and signal
//!   mask swap/restore entirely to the hub and `poll_scan`.
//! - **Failure:** Negative `nfds`/timeout, invalid fd numbers, overflowed byte
//!   counts, and user-copy faults return explicit Linux errnos without partial
//!   bitmap writes.
//! - **Forbidden:** No unchecked slice-to-array conversions, no silent ignoring
//!   of closed fds, and no separate blocking implementation.
//! - **Evidence:** `waitset` and `service_ops/poll_epoll/tests.rs`.
use super::*;

const SELECT_MAX_FDS: usize = 4096;
pub(super) const SELECT_POLLIN_EVENTS: u32 = (linux_abi::POLLIN as u32)
    | linux_abi::EPOLLRDNORM
    | linux_abi::EPOLLRDBAND
    | (linux_abi::POLLHUP as u32)
    | (linux_abi::POLLERR as u32);
pub(super) const SELECT_POLLOUT_EVENTS: u32 = (linux_abi::POLLOUT as u32)
    | linux_abi::EPOLLWRNORM
    | linux_abi::EPOLLWRBAND
    | (linux_abi::POLLERR as u32);
pub(super) const SELECT_POLLEX_EVENTS: u32 = linux_abi::POLLPRI as u32;

fn parse_select_timeout(timeout_ptr: u64) -> LinuxResult<(bool, Option<Deadline>)> {
    let Some(tv) = read_user_optional_struct::<linux_abi::LinuxTimeval>(timeout_ptr)? else {
        return Ok((false, None));
    };
    if tv.tv_sec < 0 || tv.tv_usec < 0 {
        return Err(LINUX_EINVAL);
    }
    let total_nanos = (tv.tv_sec as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add((tv.tv_usec as u128).saturating_mul(1_000));
    if total_nanos == 0 {
        Ok((true, Some(Deadline::now())))
    } else {
        Ok((false, Some(deadline_from_nanos(total_nanos))))
    }
}

pub(super) fn remaining_timeval_from_nanos(remaining_nanos: u64) -> linux_abi::LinuxTimeval {
    let remaining_usec = u128::from(remaining_nanos) / 1_000;
    match i64::try_from(remaining_usec / 1_000_000) {
        Ok(tv_sec) => linux_abi::LinuxTimeval {
            tv_sec,
            tv_usec: (remaining_usec % 1_000_000) as i64,
        },
        Err(_) => linux_abi::LinuxTimeval {
            tv_sec: i64::MAX,
            tv_usec: 999_999,
        },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SelectRequestEntry {
    pub(super) fd: i32,
    pub(super) events: u32,
    in_read: bool,
    in_write: bool,
    in_except: bool,
}

/// Linux `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub fn syscall_linux_select(
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    timeout_ptr: u64,
) -> u64 {
    linux_result((|| {
        let (immediate, deadline_at) = parse_select_timeout(timeout_ptr)?;
        let result = execute_select(
            nfds,
            readfds_ptr,
            writefds_ptr,
            exceptfds_ptr,
            immediate,
            deadline_at,
        );
        if let Some(ns) = wait_timeout_remaining(immediate, deadline_at) {
            let _ = write_user_struct(timeout_ptr, &remaining_timeval_from_nanos(ns));
        }
        result
    })())
}

/// Linux `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask_arg)`.
pub fn syscall_linux_pselect6(
    frame: &mut SyscallFrame,
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    timeout_ptr: u64,
    sigmask_arg_ptr: u64,
) -> u64 {
    let prepared = (|| {
        let (immediate, deadline_at) = read_wait_deadline(timeout_ptr)?;
        let [ss_ptr, ss_len] =
            read_user_optional_struct::<[u64; 2]>(sigmask_arg_ptr)?.unwrap_or([0, 0]);
        Ok::<_, i64>((immediate, deadline_at, ss_ptr, ss_len))
    })();
    let (immediate, deadline_at, ss_ptr, ss_len) = match prepared {
        Ok(prepared) => prepared,
        Err(errno) => return complete_syscall_with_signals(frame, linux_errno(errno), None).0,
    };
    wait_under_signal_mask(frame, ss_ptr, ss_len, || {
        let result = execute_select(
            nfds,
            readfds_ptr,
            writefds_ptr,
            exceptfds_ptr,
            immediate,
            deadline_at,
        );
        copy_wait_timespec_timeout(timeout_ptr, if immediate { None } else { deadline_at });
        result
    })
}

fn execute_select(
    nfds: u64,
    readfds_ptr: u64,
    writefds_ptr: u64,
    exceptfds_ptr: u64,
    immediate: bool,
    deadline_at: Option<Deadline>,
) -> LinuxResult<u64> {
    let nfds_i64 = nfds as i64;
    if nfds_i64 < 0 || nfds_i64 as usize > SELECT_MAX_FDS {
        return Err(LINUX_EINVAL);
    }
    let nfds = nfds_i64 as usize;
    let word_count = nfds.div_ceil(64);
    let read_words = read_select_fd_set(readfds_ptr, word_count)?;
    let write_words = read_select_fd_set(writefds_ptr, word_count)?;
    let except_words = read_select_fd_set(exceptfds_ptr, word_count)?;

    let requests = decode_select_queries(nfds, &read_words, &write_words, &except_words);
    if requests.len() > MAX_POLL_FDS {
        return Err(LINUX_EINVAL);
    }
    for req in &requests {
        if current_kernel_handle(req.fd as u64).is_none() {
            return Err(LINUX_EBADF);
        }
    }

    let mut scan = PollScan::default();
    scan.reserve_entries(requests.len())?;
    let mut last_revents = vec![0_u32; requests.len()];
    wait_until_poll_ready(immediate, deadline_at, || {
        collect_select_readiness(&requests, deadline_at, !immediate, &mut last_revents, &mut scan)
    })?;

    let (ready_bits, out_read, out_write, out_except) = encode_select_results(
        &requests,
        &last_revents,
        word_count,
        readfds_ptr != 0,
        writefds_ptr != 0,
        exceptfds_ptr != 0,
    );
    write_select_fd_set(readfds_ptr, &out_read)?;
    write_select_fd_set(writefds_ptr, &out_write)?;
    write_select_fd_set(exceptfds_ptr, &out_except)?;
    Ok(ready_bits as u64)
}

fn read_select_fd_set(ptr: u64, word_count: usize) -> Result<Vec<u64>, i64> {
    if ptr == 0 || word_count == 0 {
        return Ok(Vec::new());
    }
    let byte_len = word_count
        .checked_mul(size_of::<u64>())
        .ok_or(LINUX_EINVAL)?;
    let mut raw = vec![0_u8; byte_len];
    read_user_bytes(ptr, &mut raw)?;
    let mut words = Vec::with_capacity(word_count);
    for chunk in raw.chunks_exact(8) {
        let word_bytes: [u8; 8] = chunk.try_into().map_err(|_| LINUX_EINVAL)?;
        words.push(u64::from_le_bytes(word_bytes));
    }
    Ok(words)
}

fn write_select_fd_set(ptr: u64, words: &[u64]) -> Result<(), i64> {
    if ptr == 0 || words.is_empty() {
        return Ok(());
    }
    let mut raw = Vec::with_capacity(words.len() * 8);
    for word in words {
        raw.extend_from_slice(&word.to_le_bytes());
    }
    write_user_bytes(ptr, &raw)
}

pub(super) fn decode_select_queries(
    nfds: usize,
    read_words: &[u64],
    write_words: &[u64],
    except_words: &[u64],
) -> Vec<SelectRequestEntry> {
    let mut requests = Vec::new();
    for fd in 0..nfds {
        let word_idx = fd / 64;
        let bit = 1_u64 << (fd % 64);
        let in_read = read_words.get(word_idx).is_some_and(|w| w & bit != 0);
        let in_write = write_words.get(word_idx).is_some_and(|w| w & bit != 0);
        let in_except = except_words.get(word_idx).is_some_and(|w| w & bit != 0);
        if !in_read && !in_write && !in_except {
            continue;
        }
        let mut events = 0_u32;
        if in_read {
            events |= SELECT_POLLIN_EVENTS;
        }
        if in_write {
            events |= SELECT_POLLOUT_EVENTS;
        }
        if in_except {
            events |= SELECT_POLLEX_EVENTS;
        }
        requests.push(SelectRequestEntry {
            fd: fd as i32,
            events,
            in_read,
            in_write,
            in_except,
        });
    }
    requests
}

fn select_matched_bit_count(req: SelectRequestEntry, revents: u32) -> usize {
    let mut bits = 0usize;
    if req.in_read && (revents & SELECT_POLLIN_EVENTS) != 0 {
        bits += 1;
    }
    if req.in_write && (revents & SELECT_POLLOUT_EVENTS) != 0 {
        bits += 1;
    }
    if req.in_except && (revents & SELECT_POLLEX_EVENTS) != 0 {
        bits += 1;
    }
    bits
}

pub(super) fn encode_select_results(
    requests: &[SelectRequestEntry],
    revents: &[u32],
    word_count: usize,
    has_read: bool,
    has_write: bool,
    has_except: bool,
) -> (usize, Vec<u64>, Vec<u64>, Vec<u64>) {
    let mut out_read = if has_read { vec![0_u64; word_count] } else { Vec::new() };
    let mut out_write = if has_write { vec![0_u64; word_count] } else { Vec::new() };
    let mut out_except = if has_except { vec![0_u64; word_count] } else { Vec::new() };
    let mut ready_bits = 0usize;
    for (req, &rev) in requests.iter().zip(revents.iter()) {
        let fd = req.fd as usize;
        let word_idx = fd / 64;
        let bit = 1_u64 << (fd % 64);
        if has_read && req.in_read && (rev & SELECT_POLLIN_EVENTS) != 0 {
            out_read[word_idx] |= bit;
            ready_bits += 1;
        }
        if has_write && req.in_write && (rev & SELECT_POLLOUT_EVENTS) != 0 {
            out_write[word_idx] |= bit;
            ready_bits += 1;
        }
        if has_except && req.in_except && (rev & SELECT_POLLEX_EVENTS) != 0 {
            out_except[word_idx] |= bit;
            ready_bits += 1;
        }
    }
    (ready_bits, out_read, out_write, out_except)
}

pub(super) fn collect_select_readiness(
    requests: &[SelectRequestEntry],
    deadline_at: Option<Deadline>,
    can_wait: bool,
    last_revents: &mut [u32],
    scan: &mut PollScan,
) -> Result<PollReadinessState, i64> {
    let mut state = PollReadinessState {
        ready: 0,
        provider_timed_out: false,
        observations: can_wait.then(|| WaitObservations::new(requests.len().min(WAITSET_MAX_INTERESTS))),
        console: ConsoleReadinessScan::default(),
        has_pending_fence: false,
    };
    scan.clear();
    for req in requests {
        let rev = scan.push(req.fd, req.events, deadline_at, &mut state)?;
        if rev & (linux_abi::POLLNVAL as u32) != 0 {
            return Err(LINUX_EBADF);
        }
    }
    scan.resolve(deadline_at, &mut state)?;
    for ((req, entry), out_rev) in requests.iter().zip(scan.entries.iter()).zip(last_revents.iter_mut()) {
        if entry.revents & (linux_abi::POLLNVAL as u32) != 0 {
            return Err(LINUX_EBADF);
        }
        *out_rev = entry.revents;
        state.ready += select_matched_bit_count(*req, entry.revents) as u64;
    }
    Ok(state)
}
