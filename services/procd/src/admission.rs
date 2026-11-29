//! Work classes, bounded SLOW queue and admission for procd.
//!
//! - **Owner:** procd's receive thread admits; executor threads run SLOW work
//!   and reply. Compat sends SLOW operations with detachable reply authority
//!   (queued transport), so the one-shot reply capability may be completed by
//!   any thread of procd's process.
//! - **Classes:** SHORT requests are bounded and local (signal policy, wait4
//!   validation, commercial descriptors) and are answered on the receiving
//!   thread. SLOW requests (`fork`, `execve*`) wait on the kernel process broker
//!   or on loaderd for milliseconds to seconds: the receiver never executes them,
//!   it hands the request and its reply capability to the bounded SLOW queue and
//!   returns to receive.
//! - **Invariant:** the receive thread is occupied only by SHORT work.
//!   [`SLOW_QUEUE_DEPTH`] bounds accepted-but-not-started jobs and
//!   [`SLOW_EXECUTORS`] bounds running ones; a SLOW request that finds the
//!   queue full is answered at once with `NotAccepted` (no side effect).
//! - **Forbidden:** parking a receiver on another request's precondition
//!   (`NotAccepted` + caller retry instead), replying twice to one capability,
//!   and growing a class without a named limit.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rustos_svc_runtime::admission::{ClassLimit, Permit};
use rustos_user_abi::syscall::{
    procd_op_is_slow, PROCD_NOT_ACCEPTED_INHERIT_PENDING, PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL,
};
use spin::Mutex;

/// Concurrently executing fork/exec jobs (executor threads, one static stack
/// each). Zero are resident: executors exist only while jobs do.
pub const SLOW_EXECUTORS: u32 = 4;
/// Accepted SLOW jobs waiting for an executor.
pub const SLOW_QUEUE_DEPTH: u32 = 4;

/// Bounds running SLOW jobs; held by an executor for the life of one job.
pub static SLOW_EXEC: ClassLimit = ClassLimit::named("procd.slow_exec", SLOW_EXECUTORS);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkClass {
    Short,
    Slow,
}

/// Classifies a procd operation. Unknown operations are SHORT: they are
/// answered `EINVAL` without touching any peer.
pub const fn classify(op: u16) -> WorkClass {
    if procd_op_is_slow(op) {
        WorkClass::Slow
    } else {
        WorkClass::Short
    }
}

/// Executor threads wanted for `queued` waiting plus `running` executing jobs.
pub const fn executors_needed(queued: usize, running: u32) -> usize {
    let wanted = queued + running as usize;
    if wanted > SLOW_EXECUTORS as usize {
        SLOW_EXECUTORS as usize
    } else {
        wanted
    }
}

/// Bounded FIFO of accepted SLOW jobs. A job holds a queue-depth permit until
/// an executor takes it, so the depth limit is a [`ClassLimit`] like every
/// other class limit.
pub struct SlowQueue<J, const N: usize> {
    depth: ClassLimit,
    ring: Mutex<Ring<J, N>>,
}

struct Ring<J, const N: usize> {
    slots: [Option<(J, Permit<'static>)>; N],
    head: usize,
    len: usize,
}

impl<J, const N: usize> SlowQueue<J, N> {
    pub const fn new() -> Self {
        Self {
            depth: ClassLimit::new(N as u32),
            ring: Mutex::new(Ring { slots: [const { None }; N], head: 0, len: 0 }),
        }
    }

    /// Accepts `job`, or hands it back untouched so the receiver can answer
    /// `NotAccepted` on its own thread (the reply capability was never moved).
    pub fn try_push(&'static self, job: J) -> Result<(), J> {
        let Some(permit) = self.depth.try_acquire() else {
            return Err(job);
        };
        let mut ring = self.ring.lock();
        let tail = (ring.head + ring.len) % N;
        ring.slots[tail] = Some((job, permit));
        ring.len += 1;
        Ok(())
    }

    /// Oldest job; its queue slot is free again once this returns.
    pub fn pop(&self) -> Option<J> {
        let mut ring = self.ring.lock();
        if ring.len == 0 {
            return None;
        }
        let head = ring.head;
        let (job, _permit) = ring.slots[head].take()?;
        ring.head = (head + 1) % N;
        ring.len -= 1;
        Some(job)
    }

    pub fn len(&self) -> usize {
        self.ring.lock().len
    }
}

/// The fork-inheritance gate: a request whose parent is mid-fork must not run
/// before the child's policy is inherited, but must never park a receiver.
pub fn inherit_gate(parent_is_forking: bool) -> Result<(), u16> {
    if parent_is_forking {
        STATS.inherit_pending.fetch_add(1, Ordering::Relaxed);
        Err(PROCD_NOT_ACCEPTED_INHERIT_PENDING)
    } else {
        Ok(())
    }
}

/// Records and names the refusal of a SLOW request at a full queue.
pub fn slow_queue_full() -> u16 {
    STATS.refused_slow.fetch_add(1, Ordering::Relaxed);
    PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL
}

/// Bounded counters read through the commercial signal-policy descriptor; no
/// per-request logging.
pub struct Stats {
    /// SLOW requests refused because the queue was full.
    pub refused_slow: AtomicU64,
    /// Requests refused because their parent was mid-fork.
    pub inherit_pending: AtomicU64,
    /// Jobs dropped because the caller's budget ended before an executor
    /// started them.
    pub expired_in_queue: AtomicU64,
    /// Replies whose capability was already retired (caller timed out).
    pub caller_gone: AtomicU64,
    /// Replies refused for any other reason; a wiring bug if non-zero.
    pub reply_refused: AtomicU64,
    max_concurrent_slow: AtomicU32,
}

pub static STATS: Stats = Stats {
    refused_slow: AtomicU64::new(0),
    inherit_pending: AtomicU64::new(0),
    expired_in_queue: AtomicU64::new(0),
    caller_gone: AtomicU64::new(0),
    reply_refused: AtomicU64::new(0),
    max_concurrent_slow: AtomicU32::new(0),
};

impl Stats {
    pub fn note_slow_running(&self, running: u32) {
        self.max_concurrent_slow.fetch_max(running, Ordering::Relaxed);
    }

    pub fn max_concurrent_slow(&self) -> u32 {
        self.max_concurrent_slow.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::{
        PROCD_OP_EXECVE, PROCD_OP_EXECVEAT, PROCD_OP_FORK, PROCD_OP_RT_SIGACTION,
        PROCD_OP_RT_SIGPROCMASK, PROCD_OP_SELECT_SIGNAL, PROCD_OP_SIGALTSTACK, PROCD_OP_TGKILL,
        PROCD_OP_WAIT4,
    };

    const SHORT_OPS: [u16; 6] = [
        PROCD_OP_WAIT4,
        PROCD_OP_RT_SIGACTION,
        PROCD_OP_RT_SIGPROCMASK,
        PROCD_OP_SIGALTSTACK,
        PROCD_OP_TGKILL,
        PROCD_OP_SELECT_SIGNAL,
    ];

    fn leaked_queue() -> &'static SlowQueue<u32, { SLOW_QUEUE_DEPTH as usize }> {
        std::boxed::Box::leak(std::boxed::Box::new(SlowQueue::new()))
    }

    #[test]
    fn only_fork_and_exec_are_slow() {
        for op in [PROCD_OP_FORK, PROCD_OP_EXECVE, PROCD_OP_EXECVEAT] {
            assert_eq!(classify(op), WorkClass::Slow);
        }
        for op in SHORT_OPS.into_iter().chain([0, 10, 999]) {
            assert_eq!(classify(op), WorkClass::Short, "op {op}");
        }
    }

    #[test]
    fn executor_count_follows_the_load_and_stays_within_the_pool() {
        assert_eq!(executors_needed(0, 0), 0);
        assert_eq!(executors_needed(1, 0), 1);
        assert_eq!(executors_needed(1, 2), 3);
        assert_eq!(executors_needed(SLOW_QUEUE_DEPTH as usize, SLOW_EXECUTORS), SLOW_EXECUTORS as usize);
        assert_eq!(executors_needed(usize::MAX / 2, 0), SLOW_EXECUTORS as usize);
    }

    #[test]
    fn the_queue_refuses_the_next_job_without_losing_it_and_frees_a_slot_on_pop() {
        let queue = leaked_queue();
        for job in 0..SLOW_QUEUE_DEPTH {
            assert_eq!(queue.try_push(job), Ok(()));
        }
        assert_eq!(queue.len(), SLOW_QUEUE_DEPTH as usize);
        // The (N+1)th is handed back so the receiver can reply NotAccepted.
        assert_eq!(queue.try_push(99), Err(99));
        assert_eq!(queue.len(), SLOW_QUEUE_DEPTH as usize);
        // FIFO, and one pop frees exactly one slot.
        assert_eq!(queue.pop(), Some(0));
        assert_eq!(queue.try_push(100), Ok(()));
        assert_eq!(queue.try_push(101), Err(101));
        let drained: std::vec::Vec<_> = core::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(drained, [1, 2, 3, 100]);
        assert_eq!(queue.pop(), None);
        // Wrap-around keeps working after a full cycle.
        assert_eq!(queue.try_push(7), Ok(()));
        assert_eq!(queue.pop(), Some(7));
    }

    #[test]
    fn a_full_slow_queue_does_not_affect_short_classification_or_the_gate() {
        let queue = leaked_queue();
        while queue.try_push(0).is_ok() {}
        // SHORT requests never touch the queue.
        for op in SHORT_OPS {
            assert_eq!(classify(op), WorkClass::Short);
        }
        assert_eq!(inherit_gate(false), Ok(()));
        let before = STATS.refused_slow.load(Ordering::Relaxed);
        assert_eq!(slow_queue_full(), PROCD_NOT_ACCEPTED_SLOW_CLASS_FULL);
        assert_eq!(STATS.refused_slow.load(Ordering::Relaxed), before + 1);
    }

    #[test]
    fn child_before_inheritance_is_refused_then_admitted_when_inheritance_completes() {
        assert_eq!(inherit_gate(true), Err(PROCD_NOT_ACCEPTED_INHERIT_PENDING));
        assert_eq!(inherit_gate(false), Ok(()));
    }
}
