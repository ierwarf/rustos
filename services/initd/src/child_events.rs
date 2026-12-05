//! Child-exit wake for the initd supervisor loop.
//!
//! - **Owner:** `initd`'s supervisor thread consumes exits; the reaper thread
//!   (started by [`ChildHub::spawn_reaper`]) is the only caller of blocking
//!   `wait4`.
//! - **Boundary:** the hub carries `(pid, status)` pairs and two epoch
//!   words. It grants no authority: the supervisor decides what an exit
//!   means for its `running` table.
//! - **Lifecycle:** the supervisor announces every spawned child with
//!   [`ChildHub::note_spawn`]; the reaper blocks in `wait4(-1)` while a child
//!   exists, parks on the hub while none does, and publishes each reaped exit
//!   before waking the supervisor.
//! - **Concurrency:** two futex epoch words (`child_signals`) carry the wakes;
//!   the exit records sit behind a mutex that only protects the queue. The
//!   supervisor reads the exit epoch before taking the records and parks only
//!   while it is unchanged; the reaper reads the spawn epoch before `wait4` and
//!   an `ECHILD` answer parks it only while that epoch is unchanged, so neither
//!   a late exit nor a spawn racing the `wait4` can be missed.
//! - **Failure:** a `wait4` error other than `ECHILD`/`EINTR` is logged once per
//!   burst and retried after a capped backoff; exits are never fabricated.
//! - **Forbidden:** polling `wait4(WNOHANG)` on a timer, consuming a status
//!   anywhere but the reaper, and waiting without a deadline in the supervisor.
//! - **Evidence:** host tests below; `formal/ring-proofs.d/p1.tsv`
//!   (`p1-child-signals-*`).

use std::sync::atomic::AtomicU32;
use std::sync::Mutex;
use std::time::Duration;

use super::child_signals::ChildSignals;

const FUTEX_WAIT_PRIVATE: libc::c_int = 128;
const FUTEX_WAKE_PRIVATE: libc::c_int = 129;

/// Sleeps while `*word == expected`, for at most `timeout_ns` (`u64::MAX` is no
/// timeout). The kernel compares and sleeps atomically with respect to a waker
/// that changed the word first. Every return (wake, timeout, EAGAIN, EINTR) is
/// handled by the caller re-reading its state.
fn futex_park(word: &AtomicU32, expected: u32, timeout_ns: u64) {
    let timespec = libc::timespec {
        tv_sec: (timeout_ns / 1_000_000_000).min(i64::MAX as u64) as libc::time_t,
        tv_nsec: (timeout_ns % 1_000_000_000) as libc::c_long,
    };
    let timeout = if timeout_ns == u64::MAX { std::ptr::null() } else { &timespec as *const libc::timespec };
    // SAFETY: `word` is a live aligned u32 for the call; FUTEX_WAIT only reads
    // it and the optional relative timeout, which outlives the call.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::c_long::from(FUTEX_WAIT_PRIVATE),
            libc::c_long::from(expected),
            timeout,
        );
    }
}

fn futex_wake(word: &AtomicU32) {
    // SAFETY: `word` is a live aligned u32; FUTEX_WAKE never writes it.
    unsafe {
        libc::syscall(
            libc::SYS_futex,
            word.as_ptr(),
            libc::c_long::from(FUTEX_WAKE_PRIVATE),
            libc::c_long::from(i32::MAX),
        );
    }
}

pub(super) struct ChildHub {
    signals: ChildSignals,
    /// Reaped `(pid, status)` pairs, pushed before the exit epoch is bumped.
    exits: Mutex<Vec<(i32, i32)>>,
}

/// What one blocking `wait4(-1)` call reported.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Wait4 {
    Exited { pid: i32, status: i32 },
    NoChildren,
    Interrupted,
    Failed(i32),
}

impl ChildHub {
    pub(super) const fn new() -> Self {
        Self { signals: ChildSignals::new(), exits: Mutex::new(Vec::new()) }
    }

    /// Announces a spawned child; call it after the child exists.
    pub(super) fn note_spawn(&self) {
        self.signals.announce_spawn(futex_wake);
    }

    /// Ends the supervisor park after rootd-watch state is published.
    pub(super) fn note_supervisor_change(&self) {
        self.note_supervisor_change_with(futex_wake);
    }

    fn note_supervisor_change_with(&self, wake: impl FnOnce(&AtomicU32)) {
        self.signals.publish_exit(wake);
    }

    /// The supervisor's pass boundary. Returns the epoch to hand to
    /// [`ChildHub::wait_for_exit`] and every exit published so far. The epoch
    /// is read first, so an exit published after it ends the next wait.
    pub(super) fn begin_pass(&self) -> (u32, Vec<(i32, i32)>) {
        let epoch = self.signals.exit_epoch();
        let exits = std::mem::take(&mut *self.exits.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
        (epoch, exits)
    }

    /// Parks until an exit was published after `epoch` or `timeout` elapses.
    pub(super) fn wait_for_exit(&self, epoch: u32, timeout: Duration) {
        self.wait_for_exit_with(epoch, timeout, futex_park);
    }

    fn wait_for_exit_with(&self, epoch: u32, timeout: Duration, park: impl FnOnce(&AtomicU32, u32, u64)) {
        let timeout_ns = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX - 1).min(u64::MAX - 1);
        self.signals.wait_exit(epoch, timeout_ns, park);
    }

    /// One reaper step. `wait4` blocks in the kernel until a child changes
    /// state or none exists.
    pub(super) fn reap_once(&self, wait4: impl FnOnce() -> Wait4) -> Wait4 {
        self.reap_once_with(wait4, futex_wake, futex_park)
    }

    fn reap_once_with(&self, wait4: impl FnOnce() -> Wait4, wake: impl FnOnce(&AtomicU32), park: impl FnOnce(&AtomicU32, u32, u64)) -> Wait4 {
        let seen_spawns = self.signals.spawn_epoch();
        let outcome = wait4();
        match outcome {
            Wait4::Exited { pid, status } => {
                self.exits.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push((pid, status));
                self.signals.publish_exit(wake);
            }
            Wait4::NoChildren => self.signals.wait_spawn(seen_spawns, u64::MAX, park),
            Wait4::Interrupted | Wait4::Failed(_) => {}
        }
        outcome
    }

    /// Starts the reaper thread over the real `wait4(-1, 0)`.
    pub(super) fn spawn_reaper(&'static self) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name("initd-reaper".into())
            .spawn(move || {
                let mut failures = 0_u32;
                loop {
                    match self.reap_once(blocking_wait4) {
                        Wait4::Failed(errno) => {
                            failures = failures.saturating_add(1);
                            if failures == 1 {
                                super::boot_line(&format!("initd: reaper wait4 failed errno={errno}"));
                            }
                            // timing(backoff): a wait4 error other than ECHILD/EINTR repeats
                            // until the kernel recovers; 20 ms doubling to 1 s keeps the
                            // reaper from spinning on a persistent failure.
                            std::thread::sleep(Duration::from_millis(10u64 << failures.min(7)).min(Duration::from_secs(1)));
                        }
                        _ => failures = 0,
                    }
                }
            })
            .map(|_| ())
    }
}

/// Blocking `wait4(-1)`: returns when a child exits, or at once with
/// `NoChildren`.
fn blocking_wait4() -> Wait4 {
    let mut status = 0_i32;
    // SAFETY: `status` is writable for the syscall duration, no option bits are
    // set so the call blocks in the kernel's child-wait rendezvous, and the
    // optional rusage pointer is null.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_wait4 as libc::c_long,
            -1_i32,
            &mut status as *mut i32,
            0,
            std::ptr::null_mut::<libc::rusage>(),
        ) as i32
    };
    if pid > 0 {
        return Wait4::Exited { pid, status };
    }
    match super::last_errno() {
        libc::ECHILD => Wait4::NoChildren,
        libc::EINTR => Wait4::Interrupted,
        errno => Wait4::Failed(errno),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Instant;

    #[test]
    fn an_exit_published_before_the_wait_ends_it_at_once() {
        let hub = ChildHub::new();
        let (epoch, exits) = hub.begin_pass();
        assert!(exits.is_empty());
        hub.reap_once(|| Wait4::Exited { pid: 7, status: 256 });
        let started = Instant::now();
        hub.wait_for_exit(epoch, Duration::from_secs(5));
        assert!(started.elapsed() < Duration::from_secs(1));
        let (_, exits) = hub.begin_pass();
        assert_eq!(exits, vec![(7, 256)]);
        assert!(hub.begin_pass().1.is_empty());
    }

    #[test]
    fn an_idle_wait_ends_at_its_deadline() {
        let hub = ChildHub::new();
        let (epoch, _) = hub.begin_pass();
        let started = Instant::now();
        hub.wait_for_exit(epoch, Duration::from_millis(30));
        let waited = started.elapsed();
        assert!(waited >= Duration::from_millis(25) && waited < Duration::from_secs(2), "{waited:?}");
    }

    #[test]
    fn a_published_exit_wakes_a_parked_supervisor() {
        let hub = Arc::new(ChildHub::new());
        let waiter = {
            let hub = hub.clone();
            std::thread::spawn(move || {
                let (epoch, _) = hub.begin_pass();
                let started = Instant::now();
                hub.wait_for_exit(epoch, Duration::from_secs(10));
                (started.elapsed(), hub.begin_pass().1)
            })
        };
        std::thread::sleep(Duration::from_millis(30));
        hub.reap_once(|| Wait4::Exited { pid: 9, status: 0 });
        let (elapsed, exits) = waiter.join().unwrap();
        assert!(elapsed < Duration::from_secs(5));
        assert_eq!(exits, vec![(9, 0)]);
    }

    #[test]
    fn a_reaper_with_no_children_parks_until_a_spawn_is_announced() {
        let hub = Arc::new(ChildHub::new());
        let reaper = {
            let hub = hub.clone();
            std::thread::spawn(move || hub.reap_once(|| Wait4::NoChildren))
        };
        std::thread::sleep(Duration::from_millis(50));
        assert!(!reaper.is_finished(), "must park, not spin");
        hub.note_spawn();
        assert_eq!(reaper.join().unwrap(), Wait4::NoChildren);
    }

    #[test]
    fn wait4_errors_do_not_fabricate_an_exit_or_wake() {
        let hub = ChildHub::new();
        let (epoch, _) = hub.begin_pass();
        for outcome in [Wait4::Interrupted, Wait4::Failed(libc::EIO)] {
            let expected = format!("{outcome:?}");
            let result = hub.reap_once_with(|| outcome, |_| panic!("unexpected wake"), |_, _, _| panic!("unexpected park"));
            assert_eq!(format!("{result:?}"), expected);
            assert_eq!(hub.begin_pass(), (epoch, Vec::new()));
        }
    }

    #[test]
    fn a_spawn_announced_during_wait4_is_not_missed() {
        let hub = ChildHub::new();
        // The spawn lands between the epoch read and the ECHILD answer: the
        // reaper must come straight back instead of parking.
        let outcome = hub.reap_once(|| {
            hub.note_spawn();
            Wait4::NoChildren
        });
        assert_eq!(outcome, Wait4::NoChildren);
    }
}
