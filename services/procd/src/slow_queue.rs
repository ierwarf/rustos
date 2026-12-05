//! Bounded FIFO custody for admitted procd SLOW requests.
//! The ring mutex protects the real payload and its queue-depth permit.

use rustos_svc_runtime::admission::{ClassLimit, Permit};
use spin::Mutex;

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
