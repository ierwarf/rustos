//! New pipe readiness to an armed epoll consumer, not a poll of a pre-ready fd.
//!
//! One producer and one waiter reuse a pipe and epoll registration. A control
//! message arms each turn before the timed writer timestamp. The producer's
//! untimed delay gives the waiter a chance to park but is not a proof that the
//! kernel parked it. The same guest's ordered TSC stamps exclude control,
//! delay, drain and validation; no APIC pinning or host↔guest clock subtraction.

use super::{contract, fd, finish, measure_stamped, tsc};
use std::{
    mem::size_of,
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{RecvTimeoutError, sync_channel},
    },
    time::Duration,
};

const TOKEN: u64 = 0xead0_beef_0123_4567;
const WAIT_MS: i32 = 1_000;
const CONTROL_TIMEOUT: Duration = Duration::from_millis(WAIT_MS as u64);
const ARM_LEAD: Duration = Duration::from_micros(200);
const WARMUP: usize = 32;

/// Raw syscalls deliberately avoid libc's cached/vDSO CPU reporting. The
/// affinity mask must round-trip exactly; both pre/post observations must
/// also agree outside the timed stamps. These are *guest* vCPUs.
fn current_cpu_is(cpu: u32) -> bool {
    let mut actual = u32::MAX;
    let status = unsafe {
        libc::syscall(libc::SYS_getcpu, &mut actual as *mut u32, core::ptr::null_mut::<u32>(), 0)
    };
    status == 0 && actual == cpu
}

fn thread_affinity(mask: &mut [u64; 16]) -> Option<()> {
    mask.fill(0);
    let bytes = unsafe { libc::syscall(libc::SYS_sched_getaffinity, 0, size_of::<[u64; 16]>(), mask.as_mut_ptr()) };
    (bytes >= 8 && bytes as usize <= size_of::<[u64; 16]>()).then_some(())
}

fn set_thread_affinity(mask: &[u64; 16]) -> Option<()> {
    let status = unsafe { libc::syscall(libc::SYS_sched_setaffinity, 0, size_of::<[u64; 16]>(), mask.as_ptr()) };
    (status == 0).then_some(())
}

fn pin(cpu: u32) -> Option<()> {
    let mut want = [0_u64; 16];
    want[0] = 1_u64.checked_shl(cpu)?;
    set_thread_affinity(&want)?;
    let mut actual = [0_u64; 16];
    thread_affinity(&mut actual)?;
    (actual == want && current_cpu_is(cpu)).then_some(())
}

fn collect(iters: usize, warmup: usize) -> Option<Vec<u64>> {
    collect_on(iters, warmup, None)
}

fn collect_on(iters: usize, warmup: usize, placement: Option<(u32, u32)>) -> Option<Vec<u64>> {
    if let Some((reader, _)) = placement {
        pin(reader)?;
    }
    let rounds = iters.checked_add(warmup)?;
    let mut pipe = [-1; 2];
    // SAFETY: pipe2 initializes both descriptors on success; either operation
    // is nonblocking, including a failure path with no live counterpart.
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
        return None;
    }
    let (read, write) = (fd(pipe[0])?, fd(pipe[1])?);
    let epoll = fd(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
    let mut interest = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: TOKEN,
    };
    if unsafe {
        libc::epoll_ctl(
            epoll.as_raw_fd(),
            libc::EPOLL_CTL_ADD,
            read.as_raw_fd(),
            &mut interest,
        )
    } != 0
    {
        return None;
    }

    let stamp = Arc::new(AtomicU64::new(0));
    let producer_stamp = Arc::clone(&stamp);
    let (arm, commands) = sync_channel::<usize>(1);
    let producer = std::thread::Builder::new()
        .name("epoll-bench-producer".to_owned())
        .spawn(move || {
            if placement.is_some_and(|(_, writer)| pin(writer).is_none()) {
                return false;
            }
            for seq in 0..rounds {
                if commands.recv_timeout(CONTROL_TIMEOUT) != Ok(seq) {
                    return false;
                }
                // timing(benchmark-setup): gives epoll a chance to park;
                // deliberately excluded from the published interval.
                std::thread::sleep(ARM_LEAD);
                let payload = (seq as u64).to_le_bytes();
                if placement.is_some_and(|(_, writer)| !current_cpu_is(writer)) {
                    return false;
                }
                producer_stamp.store(tsc(), Ordering::Release);
                if unsafe { libc::write(write.as_raw_fd(), payload.as_ptr().cast(), payload.len()) }
                    != payload.len() as isize
                    || placement.is_some_and(|(_, writer)| !current_cpu_is(writer))
                {
                    return false;
                }
            }
            // Keep the write end alive until the waiter validates the
            // last EPOLLIN; closing early could race in an EPOLLHUP.
            commands.recv_timeout(CONTROL_TIMEOUT) == Err(RecvTimeoutError::Disconnected)
        })
        .ok()?;
    let mut seq = 0;
    let result = measure_stamped(iters, warmup, || {
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        // Detect a previously queued/phantom event rather than timing it.
        if unsafe { libc::epoll_wait(epoll.as_raw_fd(), &mut event, 1, 0) } != 0 {
            return None;
        }
        // Next write is not permitted until the next command; after receipt
        // the exact full pipe sequence binds this stamp to the current turn.
        stamp.store(0, Ordering::Relaxed);
        if placement.is_some_and(|(reader, _)| !current_cpu_is(reader)) {
            return None;
        }
        let armed = tsc();
        arm.try_send(seq).ok()?;
        let count = unsafe { libc::epoll_wait(epoll.as_raw_fd(), &mut event, 1, WAIT_MS) };
        let received = tsc();
        if placement.is_some_and(|(reader, _)| !current_cpu_is(reader)) {
            return None;
        }
        if count != 1 || event.events != libc::EPOLLIN as u32 || event.u64 != TOKEN {
            return None;
        }
        let mut payload = [0_u8; size_of::<u64>()];
        if unsafe { libc::read(read.as_raw_fd(), payload.as_mut_ptr().cast(), payload.len()) }
            != payload.len() as isize
            || u64::from_le_bytes(payload) != seq as u64
        {
            return None;
        }
        let written = stamp.load(Ordering::Acquire);
        let elapsed = interval(armed, written, received)?;
        seq += 1;
        Some(elapsed)
    });
    drop(arm); // Wake a producer blocked on the next command after any error.
    let producer_ok = producer.join().unwrap_or(false);
    drop(read); // Keep read side live until writer exits, even on sample failure.
    producer_ok.then_some(result).flatten()
}

fn interval(armed: u64, written: u64, received: u64) -> Option<u64> {
    if written <= armed {
        return None;
    }
    let elapsed = received.checked_sub(written)?;
    (elapsed != 0).then_some(elapsed)
}

pub(super) fn run(khz: u64) {
    finish(
        contract::READINESS_PROBES[0],
        collect(contract::READINESS_ITERS, WARMUP),
        khz,
    );
}

/// Different suite and result names: never replace the existing unpinned
/// baseline. The placement checks don't prove epoll committed a park.
pub(super) fn run_placement(khz: u64) {
    let mut original = [0_u64; 16];
    if thread_affinity(&mut original).is_none() {
        return; // Closed host report rejects a missing cohort.
    }
    for (name, placement) in contract::READINESS_PLACEMENT_PROBES
        .iter().copied().zip([(0, 0), (0, 1), (1, 0)])
    {
        let values = collect_on(contract::READINESS_ITERS, WARMUP, Some(placement));
        let mut restored = [0_u64; 16];
        let restored_exactly = set_thread_affinity(&original).is_some()
            && thread_affinity(&mut restored).is_some() && restored == original;
        finish(name, if restored_exactly { values } else { None }, khz);
        if !restored_exactly {
            return; // Do not claim later cohorts with changed task policy.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_or_reversed_tsc_samples_fail() {
        assert_eq!(interval(100, 200, 400), Some(200));
        assert_eq!(interval(100, 0, 400), None);
        assert_eq!(interval(100, 99, 400), None);
        assert_eq!(interval(100, 300, 299), None);
        assert_eq!(interval(100, 300, 300), None);
    }

    #[test]
    fn fresh_epoll_readiness_is_collected_on_a_persistent_pipe() {
        let result = collect(32, 2).expect("host Linux supports this fixture");
        assert_eq!(result.len(), 32);
        assert!(result.iter().all(|&ticks| ticks > 0));
    }
}
