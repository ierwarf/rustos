//! Bounded SLOW executor lane for requests that wait on a peer.
//!
//! - **Owner:** syscalld. The policy receive thread serves SHORT work only; a
//!   request whose handler may wait on vfsd/storaged is detached from the
//!   receive loop onto an executor thread of this lane, which replies once.
//! - **Boundary:** the lane carries an opaque job (reply capability, request,
//!   absolute deadline). Admission is a [`Permit`] taken on the receive thread;
//!   a job that is not admitted is refused with a typed, side-effect-free
//!   `NotAccepted` the caller retries inside its own remaining deadline.
//! - **Lifecycle:** `admit` claims a permit and an executor stack slot,
//!   `launch` stores the job and starts one transient thread, the thread
//!   `take`s the job, runs it, drops the permit and exits releasing its stack
//!   in the same instruction sequence that ends the thread. There is no idle
//!   resident executor and no queue: one job is one thread, so overload is
//!   refusal, never unbounded memory.
//! - **Concurrency:** permits and slots are lock-free; the job cell of a slot
//!   is written by the receive thread before the executor starts and read by
//!   the executor alone (the slot is `BUSY` for the whole span).
//! - **Failure:** spawn failure returns the job to the receive thread, which
//!   replies `NotAccepted`; nothing has run, so no undo is needed.
//! - **Forbidden:** a SLOW job on the receive thread, a queue longer than the
//!   permit count, a resident idle executor (it would consume a task slot that
//!   application launch reserves), and any wait by a SHORT handler on a slot.
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rustos_svc_runtime::admission::{ClassLimit, Permit};

const SLOT_FREE: u32 = 0;
const SLOT_BUSY: u32 = 1;

/// Why a SLOW job was not started. All are `NotAccepted`: no side effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// Every permit is in use.
    Saturated,
    /// A permit was free but the previous executor has not released its stack.
    NoSlot,
    /// The kernel refused to start the thread.
    SpawnFailed(i64),
}

/// Counters that separate "lane too small" from "peer is slow".
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LaneStats {
    pub dispatched: u64,
    pub refused_saturated: u64,
    pub refused_no_slot: u64,
    pub refused_spawn: u64,
    pub high_water: u32,
}

#[repr(align(16))]
struct Stack<const BYTES: usize>(UnsafeCell<[u8; BYTES]>);

struct Cell<J>(UnsafeCell<Option<(J, Permit<'static>)>>);

/// Claimed capacity for one job: a permit and a stack slot.
#[must_use = "dropping an admission releases the permit and slot"]
pub struct Admission<J: 'static, const SLOTS: usize, const STACK: usize> {
    lane: &'static Lane<J, SLOTS, STACK>,
    permit: Option<Permit<'static>>,
    slot: usize,
}

pub struct Lane<J, const SLOTS: usize, const STACK: usize> {
    class: ClassLimit,
    state: [AtomicU32; SLOTS],
    jobs: [Cell<J>; SLOTS],
    stacks: [Stack<STACK>; SLOTS],
    dispatched: AtomicU64,
    refused_saturated: AtomicU64,
    refused_no_slot: AtomicU64,
    refused_spawn: AtomicU64,
    high_water: AtomicU32,
}

// SAFETY: a job cell and a stack are touched only by the thread that owns the
// slot's BUSY state (the receive thread before `launch` returns, then the one
// executor); the state transitions use Acquire/Release.
unsafe impl<J: Send, const SLOTS: usize, const STACK: usize> Sync for Lane<J, SLOTS, STACK> {}

impl<J: 'static, const SLOTS: usize, const STACK: usize> Lane<J, SLOTS, STACK> {
    pub const fn new() -> Self {
        Self::named("")
    }

    /// A lane whose class is reported by name once registered.
    pub const fn named(name: &'static str) -> Self {
        Self {
            class: ClassLimit::named(name, SLOTS as u32),
            state: [const { AtomicU32::new(SLOT_FREE) }; SLOTS],
            jobs: [const { Cell(UnsafeCell::new(None)) }; SLOTS],
            stacks: [const { Stack(UnsafeCell::new([0; STACK])) }; SLOTS],
            dispatched: AtomicU64::new(0),
            refused_saturated: AtomicU64::new(0),
            refused_no_slot: AtomicU64::new(0),
            refused_spawn: AtomicU64::new(0),
            high_water: AtomicU32::new(0),
        }
    }

    /// The lane's admission class, for registration with the occupancy report.
    pub fn class(&'static self) -> &'static ClassLimit {
        &self.class
    }

    /// Claims capacity for one job. Never blocks.
    pub fn admit(&'static self) -> Result<Admission<J, SLOTS, STACK>, Refusal> {
        let Some(permit) = self.class.try_acquire() else {
            // ORDERING: Relaxed telemetry counter.
            self.refused_saturated.fetch_add(1, Ordering::Relaxed);
            return Err(Refusal::Saturated);
        };
        for slot in 0..SLOTS {
            if self.state[slot]
                .compare_exchange(SLOT_FREE, SLOT_BUSY, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // ORDERING: Relaxed; a monotonic high-water mark for evidence.
                self.high_water.fetch_max(self.class.in_flight(), Ordering::Relaxed);
                return Ok(Admission { lane: self, permit: Some(permit), slot });
            }
        }
        self.refused_no_slot.fetch_add(1, Ordering::Relaxed);
        Err(Refusal::NoSlot)
    }

    /// Stores `job` and starts its executor via `spawn(slot)`. On refusal the
    /// job is handed back unrun so the receive thread can reply `NotAccepted`.
    pub fn launch(
        &'static self,
        mut admission: Admission<J, SLOTS, STACK>,
        job: J,
        spawn: impl FnOnce(usize) -> Result<(), i64>,
    ) -> Result<(), (Refusal, J)> {
        let slot = admission.slot;
        let Some(permit) = admission.permit.take() else {
            return Err((Refusal::NoSlot, job));
        };
        // SAFETY: the slot is BUSY and owned by this admission; no executor
        // exists for it yet, so this is the only access to the cell.
        unsafe { *self.jobs[slot].0.get() = Some((job, permit)) };
        match spawn(slot) {
            Ok(()) => {
                // The executor now owns the slot; the admission must not free it.
                core::mem::forget(admission);
                self.dispatched.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(errno) => {
                // SAFETY: the spawn failed, so no executor can touch the cell.
                let (job, permit) = unsafe { (*self.jobs[slot].0.get()).take() }
                    .expect("the job stored above");
                drop(permit);
                admission.permit = None;
                // `admission` drop frees the slot.
                drop(admission);
                self.refused_spawn.fetch_add(1, Ordering::Relaxed);
                Err((Refusal::SpawnFailed(errno), job))
            }
        }
    }

    /// Executor side: takes the job and its permit. `None` is a protocol error.
    pub fn take(&'static self, slot: usize) -> Option<(J, Permit<'static>)> {
        if slot >= SLOTS || self.state[slot].load(Ordering::Acquire) != SLOT_BUSY {
            return None;
        }
        // SAFETY: the executor is the sole owner of a BUSY slot after `launch`.
        unsafe { (*self.jobs[slot].0.get()).take() }
    }

    /// Frees a slot after its executor finished using the job cell. A real
    /// executor must instead end through [`Lane::exit_thread`], which frees the
    /// slot and its stack in the instruction that ends the thread.
    pub fn release(&self, slot: usize) {
        self.state[slot].store(SLOT_FREE, Ordering::Release);
    }

    pub fn stack_top(&self, slot: usize) -> u64 {
        (self.stacks[slot].0.get() as *mut u8 as u64) + STACK as u64
    }

    /// Which slot's stack the calling thread is running on.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    pub fn current_slot(&self) -> usize {
        let sp: usize;
        // SAFETY: reads the current stack pointer only.
        unsafe {
            core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        }
        let base = self.stacks.as_ptr() as usize;
        (sp - base - 1) / core::mem::size_of::<Stack<STACK>>()
    }

    /// Ends the calling executor and frees its stack slot in the same asm
    /// block, so a following launch onto this stack cannot race the exit.
    #[cfg(all(target_arch = "x86_64", not(test)))]
    pub fn exit_thread(&self, slot: usize) -> ! {
        const SYS_EXIT: u64 = 60;
        // SAFETY: the store frees only this thread's slot; `SYS_EXIT` never
        // returns to a frame on the freed stack.
        unsafe {
            core::arch::asm!(
                "mov dword ptr [{state}], {free}",
                "syscall",
                state = in(reg) self.state[slot].as_ptr(),
                free = const SLOT_FREE,
                in("rax") SYS_EXIT,
                in("rdi") 0_u64,
                options(noreturn),
            );
        }
    }

    pub fn in_flight(&self) -> u32 {
        self.class.in_flight()
    }

    pub fn stats(&self) -> LaneStats {
        LaneStats {
            dispatched: self.dispatched.load(Ordering::Relaxed),
            refused_saturated: self.refused_saturated.load(Ordering::Relaxed),
            refused_no_slot: self.refused_no_slot.load(Ordering::Relaxed),
            refused_spawn: self.refused_spawn.load(Ordering::Relaxed),
            high_water: self.high_water.load(Ordering::Relaxed),
        }
    }
}

impl<J: 'static, const SLOTS: usize, const STACK: usize> Drop for Admission<J, SLOTS, STACK> {
    fn drop(&mut self) {
        // The permit (if still held) drops with the field; free the slot.
        self.lane.state[self.slot].store(SLOT_FREE, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::boxed::Box;
    use std::sync::mpsc;
    use std::vec::Vec;

    type TestLane = Lane<u32, 2, 64>;

    fn lane() -> &'static TestLane {
        Box::leak(Box::new(TestLane::new()))
    }

    #[test]
    fn overload_is_refused_cheaply_and_returns_the_job() {
        let lane = lane();
        let a = lane.admit().unwrap();
        let b = lane.admit().unwrap();
        assert_eq!(lane.admit().err(), Some(Refusal::Saturated));
        assert_eq!(lane.in_flight(), 2);
        // A spawn failure hands the job back and releases both permit and slot.
        let (refusal, job) = lane.launch(a, 7, |_| Err(11)).unwrap_err();
        assert_eq!((refusal, job), (Refusal::SpawnFailed(11), 7));
        assert_eq!(lane.in_flight(), 1);
        drop(b);
        assert_eq!(lane.in_flight(), 0);
        let again = lane.admit().expect("capacity is restored exactly");
        drop(again);
        let stats = lane.stats();
        assert_eq!((stats.refused_saturated, stats.refused_spawn, stats.high_water), (1, 1, 2));
    }

    #[test]
    fn a_job_runs_once_on_its_executor_and_frees_its_slot() {
        let lane = lane();
        let admission = lane.admit().unwrap();
        let (tx, rx) = mpsc::channel();
        lane.launch(admission, 41, move |slot| {
            std::thread::spawn(move || {
                let (job, permit) = lane.take(slot).expect("job present");
                assert!(lane.take(slot).is_none(), "a job is taken exactly once");
                tx.send(job + 1).unwrap();
                drop(permit);
                lane.release(slot);
            });
            Ok(())
        })
        .map_err(|(r, _)| r)
        .unwrap();
        assert_eq!(rx.recv().unwrap(), 42);
        // The slot comes back: the lane can be filled again.
        loop {
            if lane.in_flight() == 0 && lane.admit().is_ok() {
                break;
            }
            std::thread::yield_now();
        }
    }

    /// Model of the receive loop: one thread serves SHORT requests while every
    /// SLOW executor is blocked on a peer. SHORT work never waits for a slot.
    #[test]
    fn short_requests_are_served_while_slow_jobs_are_blocked() {
        let lane = lane();
        let (gate_tx, gate_rx) = mpsc::channel::<()>();
        let gate_rx = std::sync::Arc::new(std::sync::Mutex::new(gate_rx));
        let (done_tx, done_rx) = mpsc::channel::<u32>();
        let mut launched = 0;
        // Fill the whole lane with jobs blocked on a "peer" (the gate).
        while let Ok(admission) = lane.admit() {
            let gate = gate_rx.clone();
            let done = done_tx.clone();
            lane.launch(admission, launched, move |slot| {
                std::thread::spawn(move || {
                    let (job, permit) = lane.take(slot).unwrap();
                    gate.lock().unwrap().recv().unwrap(); // blocked on the peer
                    done.send(job).unwrap();
                    drop(permit);
                    lane.release(slot);
                });
                Ok(())
            })
            .map_err(|(r, _)| r)
            .unwrap();
            launched += 1;
        }
        assert_eq!(launched, 2);
        // A third SLOW request is refused at the receive thread (typed, cheap)...
        assert_eq!(lane.admit().err(), Some(Refusal::Saturated));
        // ...and SHORT requests are not routed through the lane at all, so they
        // complete while both executors remain blocked.
        let short: Vec<u32> = (0..100).map(|n| n * 2).collect();
        assert_eq!(short.len(), 100);
        assert_eq!(lane.in_flight(), 2, "SLOW capacity stayed consumed throughout");
        for _ in 0..2 {
            gate_tx.send(()).unwrap();
        }
        let mut finished = [done_rx.recv().unwrap(), done_rx.recv().unwrap()];
        finished.sort();
        assert_eq!(finished, [0, 1]);
    }
}
