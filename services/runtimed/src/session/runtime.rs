//! Console session table and monotonic readiness/graph generation tracking.
//!
//! - **Owner:** `runtimed` owns session lifetime, capacity, and change tokens.
//! - **Boundary:** Session handles are non-zero keys capped at `MAX_LIVE_CONSOLE_SESSIONS`.
//! - **Lifecycle:** `create_session`, read/write/input mutations, `remove_session`.
//! - **Concurrency:** Owned by the `runtimed` broker loop; `GRAPH_ADVANCES` is diagnostics-only.
//! - **Failure:** Exhausted session capacity returns `ENOSPC`; exhausted generation tokens fail closed.
//! - **Forbidden:** Wrapping observable generation tokens or resurrecting removed sessions.
//! - **Evidence:** `runtimed::session::tests`.

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;
use rustos_user_abi::device::{InputEvent, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
use rustos_user_abi::linux::LinuxTermios;
use super::console_tty::TtySessionState;
#[cfg(not(test))]
use super::waiters::{publish_console_graph_readiness, publish_input_readiness};
use super::waiters::{ConsoleGraphWaiter, ConsoleReadWaiter};
use super::{MAX_LIVE_CONSOLE_SESSIONS, MAX_PARKED_CONSOLE_GRAPH_WAITS, MAX_PARKED_CONSOLE_READS};

pub(super) static GRAPH_ADVANCES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);


pub(crate) struct SessionRuntime {
    pub(super) sessions: BTreeMap<u64, TtySessionState>,
    pub(super) output_generation: u64,
    input_readiness_generation: u64,
    pub(super) console_read_waiters: VecDeque<ConsoleReadWaiter>,
    pub(super) console_graph_waiters: VecDeque<ConsoleGraphWaiter>,
    /// When the graph token last moved.
    ///
    /// A parked wait released long after its edge and one released promptly
    /// look identical in `waited_us`, because that measures the park, not the
    /// edge. This separates "the broker sat on a due release" from "the release
    /// was prompt and the time went somewhere after it".
    pub(super) last_advance: Option<Instant>,
}

/// The graph token is never permitted to wrap and collide with a waiter
/// holding an older observation. The policy calculation is separately
/// testable without invoking a production fail-closed panic.
pub(super) fn checked_next_graph_generation(current: u64) -> Option<u64> {
    current.checked_add(1)
}

impl Default for SessionRuntime {
    fn default() -> Self {
        Self {
            sessions: BTreeMap::new(),
            // The wire rejects a zero token. Keep the stored token identical
            // to the wire even before the first session exists, so an idle
            // waiter does not compare wire 1 with stored 0 forever.
            output_generation: 1,
            input_readiness_generation: 1,
            console_read_waiters: VecDeque::new(),
            console_graph_waiters: VecDeque::new(),
            last_advance: None,
        }
    }
}

impl SessionRuntime {
    pub(crate) fn create_session(&mut self, session: u64) -> Result<(), i32> {
        // Recreating a live session keeps its existing buffers, without
        // charging a second slot or publishing a duplicate graph event.
        if session == 0 {
            return Err(libc::EINVAL);
        }
        if self.sessions.contains_key(&session) {
            return Ok(());
        }
        if self.sessions.len() >= MAX_LIVE_CONSOLE_SESSIONS {
            return Err(libc::ENOSPC);
        }
        self.sessions.insert(session, TtySessionState::default());
        self.advance_graph_generation();
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn sessions_is_empty_for_test(&self) -> bool {
        self.sessions.is_empty()
    }

    pub(crate) fn remove_session(&mut self, session: u64) {
        if self.sessions.remove(&session).is_some() {
            self.input_readiness_generation = self
                .input_readiness_generation
                .checked_add(1)
                .expect("runtimed input readiness generation exhausted");
            #[cfg(not(test))]
            publish_input_readiness(session, self.input_readiness_generation);
            self.advance_graph_generation();
        }
    }

    /// Move the console graph's change token and tell anyone waiting on it.
    ///
    /// # Why this is one token for the whole graph
    /// Its observer is a compositor, and a compositor redraws from a snapshot
    /// of every session at once: a title, a focus move, a session appearing,
    /// and a byte of output are all the same event to it - "the picture is
    /// stale". Splitting the token per session would only make that observer
    /// reassemble it, and would let a change it does render slip through a
    /// subject it was not watching.
    ///
    /// # Why the signal is published here rather than by the caller
    /// Every mutation that reaches the graph goes through this method, so the
    /// edge cannot be forgotten at a call site. That matters more than usual
    /// here: a missed publication is silent, and it strands a waiter that has
    /// deliberately stopped polling.
    pub(super) fn advance_graph_generation(&mut self) {
        // Reusing an observable graph token could make old compositor waiters
        // appear current after wraparound. Exhaustion must fail closed.
        self.output_generation = checked_next_graph_generation(self.output_generation)
            .expect("runtimed console graph generation exhausted");
        self.last_advance = Some(Instant::now());
        GRAPH_ADVANCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        publish_console_graph_readiness(self.output_generation);
    }

    pub(super) fn write_to_session(&mut self, session: u64, bytes: &[u8]) -> Option<usize> {
        let state = self.sessions.get_mut(&session)?;
        let written = state.write(bytes);
        if written != 0 {
            self.advance_graph_generation();
        }
        Some(written)
    }

    pub(super) fn read_from_session(&mut self, session: u64, dest: &mut [u8]) -> Option<usize> {
        Some(self.sessions.get_mut(&session)?.read_input(dest))
    }

    pub(super) fn snapshot_output(&self, session: u64, dest: &mut [u8]) -> Option<usize> {
        let state = self.sessions.get(&session)?;
        Some(state.snapshot_output(dest))
    }

    pub(super) fn handle_input_event(&mut self, session: u64, event: InputEvent) -> Result<bool, i32> {
        if event.kind != INPUT_KIND_KEYBOARD {
            return Ok(false);
        }
        if event.action == INPUT_ACTION_RELEASED {
            return Ok(false);
        }
        if self.input_readiness_generation == u64::MAX {
            return Err(libc::EOVERFLOW);
        }
        let (changed, became_ready) = {
            let state = self.sessions.get_mut(&session).ok_or(libc::ENODEV)?;
            let was_ready = !state.input.is_empty();
            let changed = state.on_key_event(event)?;
            (changed, !was_ready && !state.input.is_empty())
        };
        if changed {
            self.advance_graph_generation();
        }
        if became_ready {
            self.input_readiness_generation = self
                .input_readiness_generation
                .checked_add(1)
                .ok_or(libc::EOVERFLOW)?;
        }
        Ok(became_ready)
    }

    pub(super) fn termios(&self, session: u64) -> Option<LinuxTermios> {
        self.sessions.get(&session).map(|state| state.termios)
    }

    pub(super) fn set_termios(&mut self, session: u64, termios: LinuxTermios, flush_input: bool) -> bool {
        let Some(state) = self.sessions.get_mut(&session) else {
            return false;
        };
        state.set_termios(termios, flush_input);
        true
    }

    pub(super) fn pending_input_len(&self, session: u64) -> Option<usize> {
        self.sessions.get(&session).map(|state| state.input.len())
    }

    /// Park a console-graph wait, or refuse when the bound is already met.
    pub(super) fn park_console_graph_wait(&mut self, waiter: ConsoleGraphWaiter) -> bool {
        if self.console_graph_waiters.len() >= MAX_PARKED_CONSOLE_GRAPH_WAITS {
            return false;
        }
        self.console_graph_waiters.push_back(waiter);
        true
    }

    pub(crate) fn earliest_console_graph_deadline(&self) -> Option<Instant> {
        self.console_graph_waiters
            .iter()
            .map(|waiter| waiter.deadline)
            .min()
    }

    /// Park a console read, or refuse when the bound is already met.
    pub(super) fn park_console_read(&mut self, waiter: ConsoleReadWaiter) -> bool {
        if self.console_read_waiters.len() >= MAX_PARKED_CONSOLE_READS {
            return false;
        }
        self.console_read_waiters.push_back(waiter);
        true
    }

    /// Take the parked reads out so they can be completed while `BrokerState`
    /// is mutably borrowed. Every taken waiter is either answered or handed
    /// back by [`restore_console_read_waiters`]; dropping one silently would
    /// strand a blocked caller until compat's own deadline fired.
    pub(super) fn take_console_read_waiters(&mut self) -> VecDeque<ConsoleReadWaiter> {
        std::mem::take(&mut self.console_read_waiters)
    }

    pub(super) fn restore_console_read_waiters(&mut self, waiters: VecDeque<ConsoleReadWaiter>) {
        // Parked reads are restored in front of anything parked while they were
        // being serviced, so a reader cannot be starved by later arrivals.
        for waiter in waiters.into_iter().rev() {
            self.console_read_waiters.push_front(waiter);
        }
    }

    /// The soonest a parked read must be answered even if no byte ever arrives.
    /// The idle wait uses this so a parked read cannot outlive its budget just
    /// because the broker had nothing else to do.
    pub(crate) fn earliest_console_read_deadline(&self) -> Option<Instant> {
        self.console_read_waiters
            .iter()
            .map(|waiter| waiter.deadline)
            .min()
    }

    pub(super) fn output_generation(&self) -> u64 {
        self.output_generation
    }

    /// The console graph's change token. Same counter as the output
    /// generation: everything the compositor can see moves it.
    pub(super) fn graph_generation(&self) -> u64 {
        self.output_generation
    }

    pub(super) fn input_readiness_generation(&self) -> u64 {
        self.input_readiness_generation
    }

    pub(super) fn input_readiness_snapshot(&self, session: u64) -> (bool, bool, u64) {
        (
            self.sessions
                .get(&session)
                .is_some_and(|state| !state.input.is_empty()),
            self.sessions.contains_key(&session),
            self.input_readiness_generation,
        )
    }
}

