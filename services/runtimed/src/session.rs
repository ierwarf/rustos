use std::collections::{BTreeMap, VecDeque};
use std::mem::size_of;
use std::time::{Duration, Instant};

use keyboard_core::KeyCode;
use runtime_control::{
    load_runtime_default_env, RuntimeEnvScope, DEFAULT_RUNTIME_ENV_REGISTRY_PATH,
};
use rustos_user_abi::console::{
    self as console_abi, ConsoleSendInputEventRequest, ConsoleSessionInfo, ConsoleSetFocusRequest,
    ConsoleSnapshotSessionOutputRequest, ConsoleSnapshotSessionsRequest, ConsoleStateInfo,
};
use rustos_user_abi::device::{InputEvent, INPUT_ACTION_RELEASED, INPUT_KIND_KEYBOARD};
use rustos_user_abi::linux::LinuxTermios;
use rustos_user_abi::syscall::{
    CommercialMaxCapabilityLeaseWire, CommercialMaxProtocolDescriptorWire,
    CommercialMaxProtocolRequest, CommercialMaxProtocolResponse, IpcRecvWithSenderArgs,
    WaitSetSignalBrokerArgs, COMMERCIAL_MAX_PROTOCOL_ABI_VERSION, COMMERCIAL_MAX_PROTOCOL_SESSIOND,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ, COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS,
    COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE, COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
    COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS, COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH,
    COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD, COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD,
    COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE, COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP,
    IPC_SERVICE_DEVMGRD, IPC_SERVICE_SESSION_RUNTIME, SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS,
    SESSIOND_CONSOLE_READINESS_LIVE, SESSIOND_CONSOLE_READINESS_READY,
    SESSIOND_CONSOLE_READ_WAIT_MAX_MS,
    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED, SYS_RUSTOS_IPC_REPLY,
    SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER, SYS_RUSTOS_WAITSET_SIGNAL_BROKER, WAITSET_ABI_VERSION,
    WAITSET_PROVIDER_SESSIOND,
};

use super::{
    boot_line, CONSOLE_SESSION_STATE_RUNNING, LINUX_FIONREAD, LINUX_TCGETS, LINUX_TCSETS,
    LINUX_TCSETSF, LINUX_TCSETSW, UI_SERVER_BOOTSTRAP_ENV, UI_SERVER_DESKTOP_FILE_ID,
    UI_SERVER_DISPLAY_NAME, UI_SERVER_EXEC_PATH, UI_SERVER_TASK_WEIGHT_MICROS,
};
use super::{BrokerState, LaunchEntry, RunningProcess};

const INPUT_BUFFER_CAPACITY: usize = 1024;
const EDIT_BUFFER_CAPACITY: usize = 256;
const OUTPUT_BUFFER_CAPACITY: usize = 4096;

/// How many console reads may sit parked at once.
///
/// # Why this is small
/// A parked read holds a reply capability, not an endpoint queue slot: the
/// request was already received, so it no longer counts against
/// `MAX_ENDPOINT_PENDING_MESSAGES`. What it does hold is broker memory - one
/// boxed request each - and a promise to answer. Real console readers are one
/// per foreground TTY session, so eight is generous. Overflow is not an error:
/// a ninth reader is answered immediately with the historical empty snapshot
/// and simply polls the way every reader did before.
/// Each live console session owns at least one input, edit and output
/// buffer. A caller must not grow this user-space service's heap without a
/// finite budget. Kernel Job resource admission remains separately
/// authoritative; this is a Ring3 defence-in-depth ceiling.
pub(crate) const MAX_LIVE_CONSOLE_SESSIONS: usize = 256;

const MAX_PARKED_CONSOLE_READS: usize = 8;

/// How many console-graph waits may sit parked at once. Its observers are
/// compositors, of which a running system has one, so this is bound-for-safety
/// rather than a working set. Overflow answers immediately, which returns that
/// caller to the interval poll it used before rather than failing it.
const MAX_PARKED_CONSOLE_GRAPH_WAITS: usize = 4;

/// One console `read()` held inside the broker instead of being answered
/// "no bytes yet".
///
/// # Why this type exists
/// A shell blocked in `read()` used to cost one IPC round trip per poll tick
/// forever. Measured at 8 vCPU that was ~14.7 ms per empty poll - ~10.9 ms of
/// it waiting for this very broker to finish an unrelated idle sleep - for a
/// keystroke that had not arrived yet. Parking the read turns the steady state
/// from "ask repeatedly until something is there" into "answer once, when
/// something is there".
///
/// # Why the whole request is retained
/// Completion re-runs the ordinary console-route handler against this stored
/// request, so the parked answer is shaped by exactly the same code as an
/// immediate answer. Kernel compat validates the response envelope field by
/// field against the request it sent; rebuilding the envelope by hand here
/// would be a second, silently diverging copy of that shaping.
struct ConsoleReadWaiter {
    /// Stored with `arg1` cleared, which is what makes the re-run above answer
    /// immediately instead of parking the request a second time.
    request: Box<CommercialMaxProtocolRequest>,
    reply_cap: u64,
    session: u64,
    deadline: Instant,
}

/// One console-graph readiness query held until it would report something the
/// caller has not already seen.
///
/// # Why this is a separate queue from parked reads
/// A parked read is owed to one session and released by bytes arriving in it.
/// A parked graph wait is owed to the compositor and released by anything at
/// all moving. They share a shape, not a readiness test, and merging them
/// would put a session handle on a waiter that is deliberately about no
/// particular session.
/// Total console graph advances, for release diagnostics only. A deadline
/// release whose generation never moved is a different fault from one that
/// moved and failed to wake the waiter, and only this separates them.
static GRAPH_ADVANCES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct ConsoleGraphWaiter {
    /// Stored with `arg1` cleared, so completion re-runs the ordinary handler
    /// and answers immediately instead of parking a second time.
    request: Box<CommercialMaxProtocolRequest>,
    reply_cap: u64,
    known_generation: u64,
    deadline: Instant,
    parked_at: Instant,
}

pub(crate) struct SessionRuntime {
    sessions: BTreeMap<u64, TtySessionState>,
    output_generation: u64,
    input_readiness_generation: u64,
    console_read_waiters: VecDeque<ConsoleReadWaiter>,
    console_graph_waiters: VecDeque<ConsoleGraphWaiter>,
    /// When the graph token last moved.
    ///
    /// A parked wait released long after its edge and one released promptly
    /// look identical in `waited_us`, because that measures the park, not the
    /// edge. This separates "the broker sat on a due release" from "the release
    /// was prompt and the time went somewhere after it".
    last_advance: Option<Instant>,
}

/// The graph token is never permitted to wrap and collide with a waiter
/// holding an older observation. The policy calculation is separately
/// testable without invoking a production fail-closed panic.
fn checked_next_graph_generation(current: u64) -> Option<u64> {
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
    fn advance_graph_generation(&mut self) {
        // Reusing an observable graph token could make old compositor waiters
        // appear current after wraparound. Exhaustion must fail closed.
        self.output_generation = checked_next_graph_generation(self.output_generation)
            .expect("runtimed console graph generation exhausted");
        self.last_advance = Some(Instant::now());
        GRAPH_ADVANCES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        publish_console_graph_readiness(self.output_generation);
    }

    fn write_to_session(&mut self, session: u64, bytes: &[u8]) -> Option<usize> {
        let state = self.sessions.get_mut(&session)?;
        let written = state.write(bytes);
        if written != 0 {
            self.advance_graph_generation();
        }
        Some(written)
    }

    fn read_from_session(&mut self, session: u64, dest: &mut [u8]) -> Option<usize> {
        Some(self.sessions.get_mut(&session)?.read_input(dest))
    }

    fn snapshot_output(&self, session: u64, dest: &mut [u8]) -> Option<usize> {
        let state = self.sessions.get(&session)?;
        Some(state.snapshot_output(dest))
    }

    fn handle_input_event(&mut self, session: u64, event: InputEvent) -> Result<bool, i32> {
        if event.kind != INPUT_KIND_KEYBOARD {
            return Ok(false);
        }
        if event.action == INPUT_ACTION_RELEASED {
            return Ok(false);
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
                .expect("runtimed input readiness generation exhausted");
        }
        Ok(became_ready)
    }

    fn termios(&self, session: u64) -> Option<LinuxTermios> {
        self.sessions.get(&session).map(|state| state.termios)
    }

    fn set_termios(&mut self, session: u64, termios: LinuxTermios, flush_input: bool) -> bool {
        let Some(state) = self.sessions.get_mut(&session) else {
            return false;
        };
        state.set_termios(termios, flush_input);
        true
    }

    fn pending_input_len(&self, session: u64) -> Option<usize> {
        self.sessions.get(&session).map(|state| state.input.len())
    }

    /// Park a console-graph wait, or refuse when the bound is already met.
    fn park_console_graph_wait(&mut self, waiter: ConsoleGraphWaiter) -> bool {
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
    fn park_console_read(&mut self, waiter: ConsoleReadWaiter) -> bool {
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
    fn take_console_read_waiters(&mut self) -> VecDeque<ConsoleReadWaiter> {
        std::mem::take(&mut self.console_read_waiters)
    }

    fn restore_console_read_waiters(&mut self, waiters: VecDeque<ConsoleReadWaiter>) {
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

    fn output_generation(&self) -> u64 {
        self.output_generation
    }

    /// The console graph's change token. Same counter as the output
    /// generation: everything the compositor can see moves it.
    fn graph_generation(&self) -> u64 {
        self.output_generation
    }

    fn input_readiness_generation(&self) -> u64 {
        self.input_readiness_generation
    }

    fn input_readiness_snapshot(&self, session: u64) -> (bool, bool, u64) {
        (
            self.sessions
                .get(&session)
                .is_some_and(|state| !state.input.is_empty()),
            self.sessions.contains_key(&session),
            self.input_readiness_generation,
        )
    }
}

struct TtySessionState {
    input: VecDeque<u8>,
    edit: Vec<u8>,
    edit_cursor: usize,
    output: VecDeque<u8>,
    /// Total bytes ever pushed into `output`, which is a fixed-capacity ring.
    ///
    /// # Why the ring's length cannot be the change token
    /// `push_output` evicts the oldest byte once the ring is full, so from that
    /// moment every further write leaves `output.len()` at exactly
    /// `OUTPUT_BUFFER_CAPACITY`. The bytes move, the snapshot the compositor
    /// fetches changes - only the number used to notice it does not.
    ///
    /// Comparing lengths across a write therefore reports "nothing happened"
    /// for every keystroke echo after the first 4096 bytes of session output,
    /// which a shell reaches in a few screens. The graph generation then stops
    /// advancing for echo, and the compositor - which has deliberately stopped
    /// polling and is parked on that generation - waits out its entire re-arm
    /// budget per keystroke. The output is not lost; it appears in a burst the
    /// next time something else moves the token. That is exactly the
    /// stall-then-burst this counter exists to prevent, and it is why the token
    /// has to be monotonic rather than derived from a saturating length.
    output_writes: u64,
    termios: LinuxTermios,
}

impl Default for TtySessionState {
    fn default() -> Self {
        Self {
            input: VecDeque::new(),
            edit: Vec::new(),
            edit_cursor: 0,
            output: VecDeque::new(),
            output_writes: 0,
            termios: LinuxTermios::default_console(),
        }
    }
}

impl TtySessionState {
    fn read_input(&mut self, dest: &mut [u8]) -> usize {
        let read = copy_ring_bytes(&self.input, 0, dest);
        self.input.drain(..read);
        read
    }

    fn write(&mut self, bytes: &[u8]) -> usize {
        if self.termios.maps_output_newline_to_crlf() {
            let mut start = 0;
            for (index, &byte) in bytes.iter().enumerate() {
                if byte == b'\n' && (index == 0 || bytes[index - 1] != b'\r') {
                    self.push_output_bytes(&bytes[start..index]);
                    self.push_output(b'\r');
                    start = index;
                }
            }
            self.push_output_bytes(&bytes[start..]);
        } else {
            self.push_output_bytes(bytes);
        }
        bytes.len()
    }

    fn snapshot_output(&self, dest: &mut [u8]) -> usize {
        let count = dest.len().min(self.output.len());
        let skip = self.output.len().saturating_sub(count);
        copy_ring_bytes(&self.output, skip, dest)
    }

    /// Apply one keystroke, reporting whether it changed what the console shows.
    ///
    /// The answer drives the console graph's change token, so it has to be
    /// "did anything reach the output buffer", not "did the output buffer get
    /// bigger". Those are the same question only until the ring saturates; see
    /// [`TtySessionState::output_writes`].
    fn on_key_event(&mut self, event: InputEvent) -> Result<bool, i32> {
        let before = self.output_writes;
        if self.termios.is_canonical() {
            self.on_canonical_key_event(event)?;
        } else {
            self.on_noncanonical_key_event(event)?;
        }
        Ok(self.output_writes != before)
    }

    fn on_canonical_key_event(&mut self, event: InputEvent) -> Result<(), i32> {
        match KeyCode::from_u32(event.code) {
            Some(KeyCode::ArrowLeft) => self.move_cursor_left(),
            Some(KeyCode::ArrowRight) => self.move_cursor_right(),
            Some(KeyCode::Backspace) => self.handle_backspace(),
            Some(KeyCode::Enter | KeyCode::NumpadEnter) => self.commit_line(),
            _ => {
                let byte = input_event_text_byte(event)?;
                self.insert_edit_byte(byte);
            }
        }
        Ok(())
    }

    fn on_noncanonical_key_event(&mut self, event: InputEvent) -> Result<(), i32> {
        let mut buf = [0_u8; 4];
        let len = noncanonical_input_bytes(self.termios, event, &mut buf)?;
        let bytes = &buf[..len];
        self.push_input_bytes(bytes);
        if self.termios.echo_enabled() {
            self.echo_noncanonical_input(bytes);
        }
        Ok(())
    }

    fn insert_edit_byte(&mut self, byte: u8) {
        if self.edit.len() == EDIT_BUFFER_CAPACITY {
            return;
        }
        let cursor = self.edit_cursor.min(self.edit.len());
        self.edit.insert(cursor, byte);
        self.edit_cursor = cursor + 1;
        if self.should_echo_canonical_input() {
            if cursor + 1 == self.edit.len() {
                self.push_output(byte);
            } else {
                for index in cursor..self.edit.len() {
                    let tail_byte = self.edit[index];
                    self.push_output(tail_byte);
                }
                self.move_visual_cursor_left(self.edit.len() - self.edit_cursor);
            }
        }
    }

    fn handle_backspace(&mut self) {
        if self.edit_cursor == 0 || self.edit.is_empty() {
            return;
        }
        let delete_at = self.edit_cursor - 1;
        self.edit.remove(delete_at);
        self.edit_cursor -= 1;
        if self.should_echo_canonical_input() {
            if delete_at == self.edit.len() {
                self.push_output_bytes(b"\x08 \x08");
            } else {
                self.move_visual_cursor_left(1);
                for index in delete_at..self.edit.len() {
                    let tail_byte = self.edit[index];
                    self.push_output(tail_byte);
                }
                self.push_output(b' ');
                self.move_visual_cursor_left(self.edit.len() - delete_at + 1);
            }
        }
    }

    fn move_cursor_left(&mut self) {
        if self.edit_cursor == 0 {
            return;
        }
        self.edit_cursor -= 1;
        if self.should_echo_canonical_input() {
            self.move_visual_cursor_left(1);
        }
    }

    fn move_cursor_right(&mut self) {
        if self.edit_cursor >= self.edit.len() {
            return;
        }
        self.edit_cursor += 1;
        if self.should_echo_canonical_input() {
            self.move_visual_cursor_right(1);
        }
    }

    fn commit_line(&mut self) {
        let required = self.edit.len().saturating_add(1);
        if self.input.len().saturating_add(required) > INPUT_BUFFER_CAPACITY {
            return;
        }
        if self.should_echo_canonical_input() {
            self.push_output_bytes(b"\r\n");
        }
        self.input.extend(self.edit.iter().copied());
        self.input.push_back(b'\n');
        self.edit.clear();
        self.edit_cursor = 0;
    }

    fn set_termios(&mut self, termios: LinuxTermios, flush_input: bool) {
        if flush_input {
            self.input.clear();
            self.edit.clear();
            self.edit_cursor = 0;
        } else if self.termios.is_canonical() && !termios.is_canonical() {
            let room = INPUT_BUFFER_CAPACITY.saturating_sub(self.input.len());
            self.input.extend(self.edit.iter().copied().take(room));
            self.edit.clear();
            self.edit_cursor = 0;
        }
        self.termios = termios;
    }

    fn should_echo_canonical_input(&self) -> bool {
        self.termios.is_canonical() && self.termios.echo_enabled()
    }

    fn echo_noncanonical_input(&mut self, bytes: &[u8]) {
        if bytes.len() != 1 {
            return;
        }
        match bytes[0] {
            b'\n' => self.push_output_bytes(b"\r\n"),
            0x08 | 0x7f => self.push_output_bytes(b"\x08 \x08"),
            b'\t' | 0x20..=0x7e => self.push_output(bytes[0]),
            byte if self.termios.echoes_control_chars() => {
                self.push_output(b'^');
                self.push_output(if byte == 0x7f {
                    b'?'
                } else {
                    byte.saturating_add(64)
                });
            }
            _ => {}
        }
    }

    fn move_visual_cursor_left(&mut self, count: usize) {
        self.write_cursor_move_sequence(count, b'D');
    }

    fn move_visual_cursor_right(&mut self, count: usize) {
        self.write_cursor_move_sequence(count, b'C');
    }

    fn write_cursor_move_sequence(&mut self, count: usize, direction: u8) {
        if count == 0 {
            return;
        }
        self.push_output_bytes(b"\x1b[");
        if count != 1 {
            let mut digits = [0_u8; 20];
            let mut pos = digits.len();
            let mut value = count;
            while value > 0 {
                pos -= 1;
                digits[pos] = b'0' + (value % 10) as u8;
                value /= 10;
            }
            self.push_output_bytes(&digits[pos..]);
        }
        self.push_output(direction);
    }

    fn push_input_bytes(&mut self, bytes: &[u8]) {
        let room = INPUT_BUFFER_CAPACITY.saturating_sub(self.input.len());
        self.input.extend(&bytes[..bytes.len().min(room)]);
    }

    fn push_output_bytes(&mut self, bytes: &[u8]) {
        // Keep only the visible suffix, evicting the old prefix once instead
        // of rotating the ring for every byte of a large write. Even bytes
        // immediately evicted by this write count toward the change token.
        let retained = bytes.len().min(OUTPUT_BUFFER_CAPACITY);
        let evicted = self.output.len().saturating_add(retained)
            .saturating_sub(OUTPUT_BUFFER_CAPACITY);
        if evicted != 0 {
            self.output.drain(..evicted);
        }
        self.output.extend(&bytes[bytes.len() - retained..]);
        self.output_writes = self.output_writes.wrapping_add(bytes.len() as u64);
    }

    fn push_output(&mut self, byte: u8) {
        if self.output.len() == OUTPUT_BUFFER_CAPACITY {
            let _ = self.output.pop_front();
        }
        self.output.push_back(byte);
        // Both byte and slice append paths advance the counter themselves;
        // callers do not have to reconstruct it from the ring's bounded size.
        self.output_writes = self.output_writes.wrapping_add(1);
    }
}

/// Copy a logical ring range with at most two contiguous copies. Neither a
/// read nor an output snapshot needs to rotate or allocate the source ring.
fn copy_ring_bytes(ring: &VecDeque<u8>, start: usize, dest: &mut [u8]) -> usize {
    let count = dest.len().min(ring.len().saturating_sub(start));
    if count == 0 {
        return 0;
    }
    let (head, tail) = ring.as_slices();
    let head_start = start.min(head.len());
    let head_count = count.min(head.len() - head_start);
    dest[..head_count].copy_from_slice(&head[head_start..head_start + head_count]);
    let tail_start = start.saturating_sub(head.len());
    dest[head_count..count].copy_from_slice(&tail[tail_start..tail_start + count - head_count]);
    count
}

fn input_event_text_byte(event: InputEvent) -> Result<u8, i32> {
    if event.text == 0 || event.text > u8::MAX as u32 {
        return Err(libc::EINVAL);
    }
    Ok(event.text as u8)
}

fn noncanonical_input_bytes(
    termios: LinuxTermios,
    event: InputEvent,
    out: &mut [u8; 4],
) -> Result<usize, i32> {
    let bytes: &[u8] = match KeyCode::from_u32(event.code) {
        Some(KeyCode::Backspace) => {
            out[0] = termios.erase_byte();
            return Ok(1);
        }
        Some(KeyCode::Enter | KeyCode::NumpadEnter) => b"\n",
        Some(KeyCode::ArrowUp) => b"\x1b[A",
        Some(KeyCode::ArrowDown) => b"\x1b[B",
        Some(KeyCode::ArrowRight) => b"\x1b[C",
        Some(KeyCode::ArrowLeft) => b"\x1b[D",
        Some(KeyCode::Home) => b"\x1b[H",
        Some(KeyCode::End) => b"\x1b[F",
        Some(KeyCode::Insert) => b"\x1b[2~",
        Some(KeyCode::Delete) => b"\x1b[3~",
        Some(KeyCode::PageUp) => b"\x1b[5~",
        Some(KeyCode::PageDown) => b"\x1b[6~",
        Some(KeyCode::Escape) => b"\x1b",
        _ => {
            out[0] = input_event_text_byte(event)?;
            return Ok(1);
        }
    };
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(bytes.len())
}

pub(super) fn bootstrap_ui_server(state: &mut BrokerState) -> Result<(), i32> {
    boot_line("runtimed: waiting for devmgrd before ui bootstrap");
    wait_for_service_endpoint(IPC_SERVICE_DEVMGRD)?;
    match spawn_ui_server_once(state) {
        Err(errno) if ui_bootstrap_may_retry_immediately(errno) => {
            // Every bounded IPC layer revokes its reply capability before it
            // reports ETIMEDOUT, so the exact retry cannot overlap the first
            // environment/VFS/loader transaction. A second failure returns
            // to the ordinary bounded retry owner.
            boot_line("runtimed: ui bootstrap timed out; one immediate retry");
            spawn_ui_server_once(state)
        }
        result => result,
    }
}

fn spawn_ui_server_once(state: &mut BrokerState) -> Result<(), i32> {
    let (args, env) = ui_server_bootstrap_args_env()?;
    let entry = LaunchEntry {
        desktop_file_id: String::from(UI_SERVER_DESKTOP_FILE_ID),
        package_id: String::from("uiserver"),
        display_name: String::from(UI_SERVER_DISPLAY_NAME),
        exec: String::from(UI_SERVER_EXEC_PATH),
        runtime_deps: Vec::new(),
        restart: true,
        weight_micros: UI_SERVER_TASK_WEIGHT_MICROS,
        logical_admin: false,
        console_hosted: false,
        args,
        env,
        application_request: crate::UI_SERVER_APPLICATION_REQUEST,
        private_smp_qualification: None,
    };
    super::spawn::spawn_tracked_process(state, entry)
}

fn ui_bootstrap_may_retry_immediately(errno: i32) -> bool {
    errno == libc::ETIMEDOUT
}

fn wait_for_service_endpoint(service_id: u64) -> Result<(), i32> {
    // Initd's deferred-start contract publishes devmgrd before it activates
    // runtimed. Repeating policy lookup here can only amplify one unavailable
    // dependency into thousands of rootd IPC turns. A transient violation is
    // retried by the existing 500 ms UI-bootstrap owner.
    let endpoint = super::spawn::lookup_service_endpoint(service_id);
    if endpoint > 0 {
        Ok(())
    } else if endpoint < 0 {
        Err((-endpoint) as i32)
    } else {
        Err(libc::ENOENT)
    }
}

pub(super) fn create_session_endpoint() -> Option<u64> {
    let started_at = Instant::now();
    super::spawn::debug_line("runtimed: session endpoint create begin");
    let endpoint = rustos_svc_runtime::ipc::endpoint_create_with_limits(size_of::<CommercialMaxProtocolRequest>() as u64, 0);
    if endpoint < 0 {
        super::spawn::debug_line("runtimed: session endpoint create failed");
        return None;
    }
    super::spawn::debug_line(
        format!(
            "runtimed: session endpoint create done elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
    super::spawn::debug_line("runtimed: session endpoint register begin");
    let register =
        rustos_svc_runtime::ipc::register_service_endpoint(IPC_SERVICE_SESSION_RUNTIME, endpoint as u64);
    if register < 0 {
        super::spawn::debug_line(
            format!(
                "runtimed: session endpoint register failed errno={}",
                -register
            )
            .as_str(),
        );
        return None;
    }
    super::spawn::debug_line(
        format!(
            "runtimed: session policy endpoint registered endpoint={endpoint} elapsed_ms={}",
            started_at.elapsed().as_millis()
        )
        .as_str(),
    );
    Some(endpoint as u64)
}

/// Longest the broker itself holds a console-graph wait before answering.
///
/// Kernel compat issues `CONSOLE_ROUTE_GRAPH_READINESS` under
/// `InteractiveControl` (100 ms hard ceiling). Because `runtimed` runs in the
/// `User` scheduling class after UI bootstrap, parking for the full 80 ms ABI
/// cap leaves only 20 ms for arrival, idle-wait wakeup, and reply
/// under 16-vCPU contention. The separate internal cap leaves reply headroom
/// while still waking immediately on every edge.
// timing(expiry): cap of a parked console graph wait; every graph edge ends the park early, the cap is the reply deadline headroom
const CONSOLE_GRAPH_PARK_BUDGET_CAP_MS: u64 = 70;

static LAST_SESSION_WAIT_NANOS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);
static PARKED_GRAPH_ABANDONED_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();
static PARKED_GRAPH_REPLY_FAILURE_DIAGNOSTICS: rustos_svc_runtime::ipc::ReplyFailureDiagnostics =
    rustos_svc_runtime::ipc::ReplyFailureDiagnostics::new();

pub(super) fn take_last_session_wait() -> Option<Duration> {
    let nanos = LAST_SESSION_WAIT_NANOS.swap(u64::MAX, std::sync::atomic::Ordering::Relaxed);
    (nanos != u64::MAX).then(|| Duration::from_nanos(nanos))
}

fn record_last_session_wait(elapsed: Duration) {
    let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX - 1);
    LAST_SESSION_WAIT_NANOS.store(nanos.min(u64::MAX - 1), std::sync::atomic::Ordering::Relaxed);
}

/// Service one session request.
///
/// `wait` is `None` for a drain pass, which must never block because the caller
/// still has other sources to visit. It is `Some(budget)` for the broker's idle
/// wait, where blocking on this endpoint *is* the idle: an arriving request
/// wakes the broker at once, and the budget still bounds how long the sources
/// that have no wake object - child exits, the control socket, retry deadlines
/// - wait for their next visit.
pub(super) fn service_session_endpoint(
    endpoint: Option<u64>,
    state: &mut BrokerState,
    wait: Option<Duration>,
) -> bool {
    let Some(endpoint) = endpoint else {
        return false;
    };
    let mut request = CommercialMaxProtocolRequest::default();
    let mut reply_cap = 0_u64;
    let mut sender_pid = 0_u64;
    let mut sender_tid = 0_u64;
    let received = match wait {
        None => unsafe {
            rustos_svc_runtime::syscall::syscall6(
                SYS_RUSTOS_IPC_TRY_RECV_WITH_SENDER,
                endpoint,
                (&mut request as *mut CommercialMaxProtocolRequest) as u64,
                size_of::<CommercialMaxProtocolRequest>() as u64,
                (&mut reply_cap as *mut u64) as u64,
                (&mut sender_pid as *mut u64) as u64,
                (&mut sender_tid as *mut u64) as u64,
            ) as i64
        },
        Some(budget) => {
            // The kernel rejects a zero budget, and a due deadline can round to
            // zero here. One millisecond is the floor that keeps an expired
            // timer from turning this wait into a spin.
            let budget_ms = u64::try_from(budget.as_millis()).unwrap_or(u64::MAX).max(1);
            let args = IpcRecvWithSenderArgs {
                endpoint,
                request_ptr: (&mut request as *mut CommercialMaxProtocolRequest) as u64,
                request_capacity: size_of::<CommercialMaxProtocolRequest>() as u64,
                reply_cap_ptr: (&mut reply_cap as *mut u64) as u64,
                sender_pid_ptr: (&mut sender_pid as *mut u64) as u64,
                sender_tid_ptr: (&mut sender_tid as *mut u64) as u64,
            };
            let wait_started = Instant::now();
            let received = unsafe {
                rustos_svc_runtime::syscall::syscall2(
                    SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
                    (&args as *const IpcRecvWithSenderArgs) as u64,
                    budget_ms,
                ) as i64
            };
            record_last_session_wait(wait_started.elapsed());
            received
        }
    };
    if received < 0 {
        return false;
    }
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let direct_sender = request.subject_is_exact_sender(sender_pid, sender_tid);
    let delegated_by_devmgrd = !direct_sender
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_DEVMGRD, sender_pid) >= 0;
    response.status = if received as usize != size_of::<CommercialMaxProtocolRequest>() {
        libc::EINVAL
    } else if !session_ingress_identity_authorized(
        &request,
        sender_pid,
        sender_tid,
        delegated_by_devmgrd,
    ) {
        libc::EACCES
    } else if matches!(
        request.header.op,
        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD
    ) {
        if !request.has_valid_envelope()
            || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_SESSIOND
        {
            libc::EINVAL
        } else {
            let spawned = std::thread::Builder::new()
                .name(String::from("win32-proc-rpc"))
                .stack_size(128 * 1024)
                .spawn(move || {
                    let mut worker_resp = CommercialMaxProtocolResponse {
                        header: request.header,
                        ..CommercialMaxProtocolResponse::default()
                    };
                    worker_resp.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
                    worker_resp.descriptor_count = 1;
                    worker_resp.descriptors[0] =
                        session_descriptor("win32-proc", request.header.op, request.arg0, 0);
                    worker_resp.capability = session_capability("win32-proc", request.header.op);
                    worker_resp.status = match request.header.op {
                        COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD => {
                            let path_len = (request.path_len as usize).min(request.path.len());
                            let payload_len =
                                (request.payload_len as usize).min(request.payload.len());
                            let Ok(exec_path) = std::str::from_utf8(&request.path[..path_len])
                            else {
                                worker_resp.status = libc::EINVAL;
                                let _ = unsafe {
                                    rustos_svc_runtime::syscall::syscall3(
                                        SYS_RUSTOS_IPC_REPLY,
                                        reply_cap,
                                        (&worker_resp as *const CommercialMaxProtocolResponse)
                                            as u64,
                                        size_of::<CommercialMaxProtocolResponse>() as u64,
                                    )
                                };
                                return;
                            };
                            let mut argv: Vec<String> = request.payload[..payload_len]
                                .split(|&b| b == 0)
                                .filter(|part| !part.is_empty())
                                .filter_map(|part| {
                                    std::str::from_utf8(part).ok().map(String::from)
                                })
                                .collect();
                            if argv.is_empty() {
                                argv.push(String::from(exec_path));
                            }
                            match super::spawn::spawn_exec_with_deadline(
                                exec_path,
                                &argv,
                                &[],
                                false,
                                super::DEFAULT_USER_TASK_WEIGHT_MICROS,
                                request.arg0,
                                request.arg1 != 0,
                                None,
                                runtime_control::ApplicationRequest::NONE,
                            ) {
                                Ok(child_pid) => {
                                    worker_resp.value0 = child_pid as u64;
                                    0
                                }
                                Err(errno) => errno,
                            }
                        }
                        COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => {
                            let Ok(child_pid) = i32::try_from(request.arg0) else {
                                worker_resp.status = libc::EINVAL;
                                let _ = unsafe {
                                    rustos_svc_runtime::syscall::syscall3(
                                        SYS_RUSTOS_IPC_REPLY,
                                        reply_cap,
                                        (&worker_resp as *const CommercialMaxProtocolResponse)
                                            as u64,
                                        size_of::<CommercialMaxProtocolResponse>() as u64,
                                    )
                                };
                                return;
                            };
                            match super::spawn::activate_spawned_process_with_deadline(
                                child_pid, None,
                            ) {
                                Ok(()) => 0,
                                Err(errno) => errno,
                            }
                        }
                        _ => libc::EINVAL,
                    };
                    let _ = unsafe {
                        rustos_svc_runtime::syscall::syscall3(
                            SYS_RUSTOS_IPC_REPLY,
                            reply_cap,
                            (&worker_resp as *const CommercialMaxProtocolResponse) as u64,
                            size_of::<CommercialMaxProtocolResponse>() as u64,
                        )
                    };
                });
            if spawned.is_ok() {
                return true;
            }
            libc::EAGAIN
        }
    } else {
        handle_session_request(&request, state, &mut response)
    };
    // A console read that succeeded, found nothing, and whose caller asked to
    // wait is held instead of answered. Everything else - refusals, failures,
    // and reads that did find bytes - is answered right here, unchanged.
    // A graph wait whose answer would repeat what the caller already holds is
    // held instead of answered - the compositor asked to be told when the
    // picture changes, and "it has not" is not that answer.
    if let Some(budget) = console_graph_wait_park_budget(&request, &response) {
        let known_generation = request.arg2;
        let mut parked = Box::new(request);
        parked.arg1 = 0;
        if state
            .session_runtime
            .park_console_graph_wait(ConsoleGraphWaiter {
                request: parked,
                reply_cap,
                known_generation,
                deadline: Instant::now() + budget,
                parked_at: Instant::now(),
            })
        {
            return true;
        }
        // The park bound is full; fall through and answer now, which returns
        // this caller to the interval poll it used before parking existed.
    } else if let Some(budget) = console_read_park_budget(&request, &response) {
        let session = request.arg2;
        let mut parked = Box::new(request);
        parked.arg1 = 0;
        if state.session_runtime.park_console_read(ConsoleReadWaiter {
            request: parked,
            reply_cap,
            session,
            deadline: Instant::now() + budget,
        }) {
            return true;
        }
        // The park bound is full. Fall through and answer the empty snapshot,
        // which is exactly what this caller would have received before reads
        // could be parked at all.
    }
    let reply = unsafe {
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        ) as i64
    };
    if reply < 0 {
        super::spawn::debug_line("runtimed: session reply failed");
    }
    true
}

/// How long this console read may wait, or `None` when it must be answered now.
///
/// # Why an empty read is the only parkable one
/// A failure carries a reason the caller needs immediately, and a read that
/// already found bytes has something to deliver. Holding either back would add
/// latency rather than remove it. Only the "nothing yet" answer is worth
/// replacing with "nothing yet, so I will tell you when".
/// How long this console-graph wait may be held, or `None` when it must be
/// answered now.
///
/// # Why only an unchanged answer is parkable
/// The caller sends the generation it already has. If the graph has moved, the
/// reply carries news and holding it would be pure latency. If it has not, the
/// reply says nothing the caller does not know, and holding it is the entire
/// point.
fn console_graph_wait_park_budget(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Option<Duration> {
    if request.header.op != COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
        || request.arg0 != COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
    {
        return None;
    }
    if response.status != 0 || response.value1 != request.arg2 {
        return None;
    }
    // Zero keeps meaning "answer now", so a caller that does not know about
    // parking never acquires a stall it did not ask for.
    if request.arg1 == 0 {
        return None;
    }
    Some(Duration::from_millis(
        request
            .arg1
            .min(SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS)
            .min(CONSOLE_GRAPH_PARK_BUDGET_CAP_MS),
    ))
}

fn console_read_park_budget(
    request: &CommercialMaxProtocolRequest,
    response: &CommercialMaxProtocolResponse,
) -> Option<Duration> {
    if request.header.op != COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE
        || request.arg0 != COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
    {
        return None;
    }
    if response.status != 0 || response.payload_len != 0 {
        return None;
    }
    // Zero is every pre-existing caller's `arg1`, and it has to keep meaning
    // "answer now" or those callers silently gain a quarter-second stall.
    if request.arg1 == 0 {
        return None;
    }
    Some(Duration::from_millis(
        request.arg1.min(SESSIOND_CONSOLE_READ_WAIT_MAX_MS),
    ))
}

/// Answer every parked console read that now has bytes, has run out of budget,
/// or has lost its session. Returns whether any caller was answered.
///
/// # Why a vanished session counts as ready
/// `pending_input_len` returns `None` for a session that no longer exists. That
/// reader must be released, not held: the bytes it is waiting for can never
/// arrive. Completing it runs the ordinary handler, which answers `ENODEV` -
/// the same error it would have received without parking.
/// Answer every parked graph wait whose graph has moved or whose budget ran
/// out. Returns whether any caller was answered.
///
/// # Why the whole queue is walked rather than one waiter
/// A graph edge is global: if it moved for one waiter it moved for all of
/// them. There is no per-waiter readiness to test beyond the token each one
/// arrived holding.
pub(super) fn service_console_graph_waiters(state: &mut BrokerState) -> bool {
    if state.session_runtime.console_graph_waiters.is_empty() {
        return false;
    }
    let generation = state.session_runtime.graph_generation();
    let now = Instant::now();
    if !state
        .session_runtime
        .console_graph_waiters
        .iter()
        .any(|waiter| generation != waiter.known_generation || now >= waiter.deadline)
    {
        return false;
    }
    let parked = std::mem::take(&mut state.session_runtime.console_graph_waiters);
    let last_advance = state.session_runtime.last_advance;
    let mut still_parked = VecDeque::new();
    let mut answered = false;
    for waiter in parked {
        if generation == waiter.known_generation && now < waiter.deadline {
            still_parked.push_back(waiter);
            continue;
        }
        // Distinguish an actual graph edge from an ordinary unchanged
        // keepalive deadline. The latter is not evidence of late UI input.
        report_console_graph_wait_release(&waiter, generation, now, last_advance);
        answer_parked_console_graph_wait(waiter, state);
        answered = true;
    }
    // Push the unanswered ones back in front of anything that arrived while
    // this ran, so a waiter cannot be starved by a busy console.
    while let Some(waiter) = still_parked.pop_back() {
        state
            .session_runtime
            .console_graph_waiters
            .push_front(waiter);
    }
    answered
}

/// Reports how a parked graph wait ended: on the console graph moving, which
/// is a real change, or on its own unchanged keepalive deadline. A deadline
/// release alone does not mean a missed edge or a stalled UI main thread.
///
/// Rate limited to the first samples plus a sparse tail, because this fires
/// once per compositor refresh for as long as the system is running.
fn report_console_graph_wait_release(
    waiter: &ConsoleGraphWaiter,
    generation: u64,
    now: Instant,
    last_advance: Option<Instant>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const EARLY_RELEASE_SAMPLES: u64 = 4;
    static RELEASES: AtomicU64 = AtomicU64::new(0);
    let total = RELEASES.fetch_add(1, Ordering::Relaxed) + 1;
    let by_deadline = generation == waiter.known_generation;
    if total > EARLY_RELEASE_SAMPLES && (by_deadline || total % 64 != 0) {
        return;
    }
    let waited_us = now
        .saturating_duration_since(waiter.parked_at)
        .as_micros()
        .min(u128::from(u64::MAX)) as u64;
    super::debug_line(&format!(
        "runtimed: console graph wait released by={} known={} now={} waited_us={} since_advance_us={} advances={} seq={}",
        if by_deadline { "deadline" } else { "edge" },
        waiter.known_generation,
        generation,
        waited_us,
        last_advance
            .map(|at| now
                .saturating_duration_since(at)
                .as_micros()
                .min(u128::from(u64::MAX)) as u64)
            .unwrap_or(u64::MAX),
        GRAPH_ADVANCES.load(Ordering::Relaxed),
        total,
    ));
}

/// Reports what one delivered keystroke did to the console graph.
///
/// # Why this is worth a line
/// The compositor's parked graph wait exists to be released by exactly this
/// event. Whether that happens turns on two facts that are only both visible
/// here: whether the keystroke moved the generation at all - it does not if the
/// line discipline had nothing to echo - and whether anyone was actually parked
/// to be told. A keystroke that advances the graph with no waiter parked is
/// invisible from either side afterwards: the compositor's next park then finds
/// the generation already equal to its own token and holds for the full budget,
/// which is indistinguishable in the compositor's own trace from a console that
/// simply had nothing to say.
struct ConsoleInputEdge {
    generation_before: u64,
    generation_after: u64,
    waiters_before: usize,
    action: u16,
    text: u32,
    termios: Option<LinuxTermios>,
}

fn report_console_input_edge(result: &Result<bool, i32>, edge: ConsoleInputEdge) {
    let ConsoleInputEdge {
        generation_before,
        generation_after,
        waiters_before,
        action,
        text,
        termios,
    } = edge;
    use std::sync::atomic::{AtomicU64, Ordering};
    const EARLY_SAMPLES: u64 = 32;
    static INPUTS: AtomicU64 = AtomicU64::new(0);
    let total = INPUTS.fetch_add(1, Ordering::Relaxed) + 1;
    if total > EARLY_SAMPLES && total % 16 != 0 {
        return;
    }
    let status = match result {
        Ok(_) => 0,
        Err(errno) => *errno,
    };
    // Whether this session echoes at all decides who is expected to move the
    // graph: the line discipline here, or the program on the other end after it
    // has been scheduled to read and write back. Those have completely
    // different latencies, and every number measured so far is blind to which
    // one is in force.
    let (canonical, echo) = match termios {
        Some(termios) => (
            u8::from(termios.is_canonical()),
            u8::from(termios.echo_enabled()),
        ),
        None => (2, 2),
    };
    super::debug_line(&format!(
        "runtimed: console input edge status={status} advanced={} gen={generation_before}->{generation_after} \
         waiters={waiters_before} action={action} text={text} canonical={canonical} echo={echo} seq={total}",
        u8::from(generation_after != generation_before),
    ));
}

/// Re-run the ordinary handler against the stored request, which now answers
/// immediately because its park budget was cleared when it was retained.
fn answer_parked_console_graph_wait(waiter: ConsoleGraphWaiter, state: &mut BrokerState) {
    let mut response = CommercialMaxProtocolResponse {
        header: waiter.request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = handle_session_request(&waiter.request, state, &mut response);
    let reply = unsafe {
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            waiter.reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    if reply < 0 {
        let errno = reply.checked_neg().unwrap_or(i64::MAX);
        if errno == i64::from(libc::EINVAL) {
            PARKED_GRAPH_ABANDONED_DIAGNOSTICS.record(
                "runtimed",
                "parked console graph abandoned-caller",
                errno,
            );
        } else {
            PARKED_GRAPH_REPLY_FAILURE_DIAGNOSTICS.record(
                "runtimed",
                "parked console graph",
                errno,
            );
        }
    }
}

pub(super) fn service_console_read_waiters(state: &mut BrokerState) -> bool {
    if state.session_runtime.console_read_waiters.is_empty() {
        return false;
    }
    let now = Instant::now();
    let any_ready = state.session_runtime.console_read_waiters.iter().any(|waiter| {
        now >= waiter.deadline
            || state
                .session_runtime
                .pending_input_len(waiter.session)
                .is_none_or(|pending| pending != 0)
    });
    if !any_ready {
        return false;
    }
    let parked = state.session_runtime.take_console_read_waiters();
    let mut still_parked = VecDeque::new();
    let mut answered = false;
    for waiter in parked {
        let ready = state
            .session_runtime
            .pending_input_len(waiter.session)
            .is_none_or(|pending| pending != 0);
        if !ready && now < waiter.deadline {
            still_parked.push_back(waiter);
            continue;
        }
        answer_parked_console_read(waiter, state);
        answered = true;
    }
    state
        .session_runtime
        .restore_console_read_waiters(still_parked);
    answered
}

/// # Why consuming before replying is safe here, and only here
/// Running the handler moves the session's input bytes into the response, and
/// nothing can put them back if the reply then fails. That is tolerable only
/// because the caller is still blocked waiting: `SESSIOND_CONSOLE_READ_WAIT_MAX_MS`
/// is statically asserted below compat's `BulkData` deadline, so compat cannot
/// have cancelled this capability while the read was parked. The one remaining
/// way to lose the reply is the caller dying, and a dead reader's keystrokes
/// are meant to be discarded. Raise that constant above the compat deadline and
/// this becomes silent input loss.
fn answer_parked_console_read(waiter: ConsoleReadWaiter, state: &mut BrokerState) {
    let mut response = CommercialMaxProtocolResponse {
        header: waiter.request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = handle_session_request(&waiter.request, state, &mut response);
    let reply = unsafe {
        rustos_svc_runtime::syscall::syscall3(
            SYS_RUSTOS_IPC_REPLY,
            waiter.reply_cap,
            (&response as *const CommercialMaxProtocolResponse) as u64,
            size_of::<CommercialMaxProtocolResponse>() as u64,
        )
    };
    if reply < 0 {
        super::spawn::debug_line("runtimed: parked console read reply failed");
    }
}

fn session_ingress_identity_authorized(
    request: &CommercialMaxProtocolRequest,
    sender_pid: u64,
    sender_tid: u64,
    delegated_by_devmgrd: bool,
) -> bool {
    request.subject_is_exact_sender(sender_pid, sender_tid)
        || delegated_by_devmgrd
            && request.header.subject_pid != 0
            && request.header.subject_tid != 0
            && request.header.op != COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP
}

fn handle_session_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_SESSIOND
    {
        return libc::EINVAL;
    }
    if !session_op_accepts_ioctl(request.header.op, request.arg0) {
        return libc::ENOTTY;
    }
    match request.header.op {
        COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH => {
            handle_session_graph_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE => {
            handle_tty_line_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE => {
            handle_console_route_request(request, state, response)
        }
        COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS => {
            let status = handle_foreground_focus_request(request, state, response);
            if status != 0 {
                return status;
            }
            response.descriptor_count = 1;
            response.descriptors[0] =
                session_descriptor("foreground-focus", request.header.op, response.value0, 0);
            response.capability = session_capability("foreground-focus", request.header.op);
            0
        }
        COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP => {
            response.value0 = u64::from(state.ui_ready);
            response.value1 = u64::from(state.launch_catalog_loaded);
            response.descriptor_count = 1;
            response.descriptors[0] = session_descriptor(
                "ui-bootstrap",
                request.header.op,
                response.value0,
                response.value1,
            );
            0
        }
        _ => libc::EINVAL,
    }
}

fn handle_foreground_focus_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    match request.arg0 {
        0 => {
            response.value0 = focused_session_handle(state);
            0
        }
        console_abi::CONSOLE_IOCTL_SET_FOCUS => {
            if request.payload_len as usize != size_of::<ConsoleSetFocusRequest>() {
                return libc::EINVAL;
            }
            let focus = super::util::read_unaligned::<ConsoleSetFocusRequest>(&request.payload);
            set_focused_session_handle(state, focus.session_handle)
        }
        _ => libc::ENOTTY,
    }
}

fn session_op_accepts_ioctl(op: u16, request_number: u64) -> bool {
    if request_number == 0 {
        return true;
    }
    match op {
        COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH => matches!(
            request_number,
            console_abi::CONSOLE_IOCTL_GET_STATE | console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS
        ),
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE => matches!(
            request_number,
            console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT
                | console_abi::CONSOLE_IOCTL_SEND_INPUT_EVENT
                | console_abi::CONSOLE_IOCTL_CREATE_SESSION
                | console_abi::CONSOLE_IOCTL_CLOSE_SESSION
                | console_abi::CONSOLE_IOCTL_BIND_CURRENT_SESSION
                | console_abi::CONSOLE_IOCTL_SET_SESSION_STATE
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS
                | COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE
        ),
        COMMERCIAL_MAX_SESSIOND_OP_FOREGROUND_FOCUS => {
            request_number == console_abi::CONSOLE_IOCTL_SET_FOCUS
        }
        COMMERCIAL_MAX_SESSIOND_OP_TTY_LINE_DISCIPLINE => matches!(
            request_number,
            LINUX_TCGETS | LINUX_TCSETS | LINUX_TCSETSW | LINUX_TCSETSF | LINUX_FIONREAD
        ),
        COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP
        | COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD
        | COMMERCIAL_MAX_SESSIOND_OP_ACTIVATE_CHILD => false,
        _ => false,
    }
}

fn handle_tty_line_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    let session = request.arg2;
    if session == 0 {
        return libc::EINVAL;
    }
    response.descriptor_count = 1;
    response.descriptors[0] = session_descriptor("tty-line", request.header.op, session, 0);
    response.capability = session_capability("tty-line", request.header.op);
    match request.arg0 {
        LINUX_TCGETS => {
            let Some(termios) = state.session_runtime.termios(session) else {
                return libc::ENODEV;
            };
            copy_payload(response, super::util::as_bytes(&termios))
        }
        LINUX_TCSETS | LINUX_TCSETSW | LINUX_TCSETSF => {
            if request.payload_len as usize != size_of::<LinuxTermios>() {
                return libc::EINVAL;
            }
            let termios = super::util::read_unaligned::<LinuxTermios>(&request.payload);
            if !state
                .session_runtime
                .set_termios(session, termios, request.arg0 == LINUX_TCSETSF)
            {
                return libc::ENODEV;
            }
            0
        }
        LINUX_FIONREAD => {
            let Some(pending) = state.session_runtime.pending_input_len(session) else {
                return libc::ENODEV;
            };
            response.value0 = pending as u64;
            0
        }
        _ => libc::ENOTTY,
    }
}

fn handle_console_route_request(
    request: &CommercialMaxProtocolRequest,
    state: &mut BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    response.descriptor_count = 1;
    response.descriptors[0] = session_descriptor(
        "console-route",
        request.header.op,
        request.arg2,
        request.arg0,
    );
    response.capability = session_capability("console-route", request.header.op);
    match request.arg0 {
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE => {
            let session = request.arg2;
            if session == 0 || request.payload_len as usize > request.payload.len() {
                return libc::EINVAL;
            }
            let payload_len = request.payload_len as usize;
            let Some(written) = state
                .session_runtime
                .write_to_session(session, &request.payload[..payload_len])
            else {
                return libc::ENODEV;
            };
            response.value0 = written as u64;
            0
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ => {
            let session = request.arg2;
            let capacity = request.arg3.min(response.payload.len() as u64) as usize;
            if session == 0 || capacity == 0 {
                return libc::EINVAL;
            }
            let Some(read) = state
                .session_runtime
                .read_from_session(session, &mut response.payload[..capacity])
            else {
                return libc::ENODEV;
            };
            response.payload_len = read as u32;
            response.value0 = read as u64;
            0
        }
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READINESS => {
            let session = request.arg2;
            if session == 0 || request.payload_len != 0 || request.arg3 != 0 {
                return libc::EINVAL;
            }
            let (ready, live, generation) = state.session_runtime.input_readiness_snapshot(session);
            response.value0 = if ready {
                SESSIOND_CONSOLE_READINESS_READY
            } else {
                0
            } | if live {
                SESSIOND_CONSOLE_READINESS_LIVE
            } else {
                0
            };
            response.value1 = generation;
            0
        }
        // The graph subject takes no session argument: its answer is about
        // every session at once, so naming one would be a lie about what
        // moved. `arg2` instead carries the generation the caller already
        // holds, which is what lets this reply be withheld until it would say
        // something new. `arg1` is the park budget, exactly as for a read.
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS => {
            if request.payload_len != 0 || request.arg3 != 0 {
                return libc::EINVAL;
            }
            // A console graph is live whenever the broker is answering, and it
            // is "ready" in the sense the compositor cares about whenever it
            // has ever produced anything to draw.
            let generation = state.session_runtime.graph_generation();
            response.value0 = SESSIOND_CONSOLE_READINESS_LIVE
                | if generation > 1 {
                    SESSIOND_CONSOLE_READINESS_READY
                } else {
                    0
                };
            response.value1 = generation;
            0
        }
        console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT => {
            if request.payload_len as usize != size_of::<ConsoleSnapshotSessionOutputRequest>() {
                return libc::EINVAL;
            }
            let mut snapshot = super::util::read_unaligned::<ConsoleSnapshotSessionOutputRequest>(
                &request.payload,
            );
            let header_len = size_of::<ConsoleSnapshotSessionOutputRequest>();
            let max_output = response.payload.len().saturating_sub(header_len);
            let capacity = snapshot.capacity.min(max_output as u64) as usize;
            let Some(count) = state.session_runtime.snapshot_output(
                snapshot.session_handle,
                &mut response.payload[header_len..header_len + capacity],
            ) else {
                return libc::EINVAL;
            };
            snapshot.count = count as u64;
            let payload_len = header_len.saturating_add(count);
            response.payload[..header_len].copy_from_slice(super::util::as_bytes(&snapshot));
            response.payload_len = payload_len as u32;
            response.value0 = count as u64;
            0
        }
        console_abi::CONSOLE_IOCTL_SEND_INPUT_EVENT => {
            if request.payload_len as usize != size_of::<ConsoleSendInputEventRequest>() {
                return libc::EINVAL;
            }
            let input =
                super::util::read_unaligned::<ConsoleSendInputEventRequest>(&request.payload);
            let generation_before = state.session_runtime.graph_generation();
            let waiters_before = state.session_runtime.console_graph_waiters.len();
            let termios_before = state.session_runtime.termios(input.session_handle);
            let result = state
                .session_runtime
                .handle_input_event(input.session_handle, input.event);
            report_console_input_edge(
                &result,
                ConsoleInputEdge {
                    generation_before,
                    generation_after: state.session_runtime.graph_generation(),
                    waiters_before,
                    action: input.event.action,
                    text: input.event.text,
                    termios: termios_before,
                },
            );
            match result {
                Ok(became_ready) => {
                    if became_ready {
                        publish_input_readiness(
                            input.session_handle,
                            state.session_runtime.input_readiness_generation(),
                        );
                    }
                    0
                }
                Err(errno) => errno,
            }
        }
        _ => {
            response.value0 = state
                .running
                .values()
                .filter(|program| program.session_handle != 0)
                .count() as u64;
            0
        }
    }
}

fn publish_input_readiness(session: u64, generation: u64) {
    publish_console_readiness(session, generation, "input readiness");
}

/// Signal the console graph's edge to whoever is blocked on it.
///
/// Published under [`SESSIOND_CONSOLE_GRAPH_OBJECT_ID`], which is the one
/// wait-set object on this provider that is not a session handle.
#[cfg(not(test))]
fn publish_console_graph_readiness(generation: u64) {
    publish_console_readiness(
        rustos_user_abi::syscall::SESSIOND_CONSOLE_GRAPH_OBJECT_ID,
        generation,
        "graph readiness",
    );
}

fn publish_console_readiness(object_id: u64, generation: u64, subject: &str) {
    let args = WaitSetSignalBrokerArgs {
        abi_version: WAITSET_ABI_VERSION,
        provider: WAITSET_PROVIDER_SESSIOND,
        flags: 0,
        object_id,
        generation,
        reserved0: 0,
    };
    let status = unsafe {
        libc::syscall(
            SYS_RUSTOS_WAITSET_SIGNAL_BROKER as libc::c_long,
            (&args as *const WaitSetSignalBrokerArgs) as u64,
        ) as i64
    };
    if status < 0 {
        boot_line(&format!("runtimed: {subject} publication failed"));
    }
}

fn handle_session_graph_request(
    request: &CommercialMaxProtocolRequest,
    state: &BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) -> i32 {
    let session_count = state
        .running
        .values()
        .filter(|program| program.session_handle != 0)
        .count();
    response.value0 = focused_session_handle(state);
    response.value1 = session_count as u64;
    fill_session_program_descriptors(state, response);

    match request.arg0 {
        0 => 0,
        console_abi::CONSOLE_IOCTL_GET_STATE => {
            let info = ConsoleStateInfo {
                focused_session_handle: response.value0,
                session_count: session_count as u32,
                reserved: 0,
            };
            copy_payload(response, super::util::as_bytes(&info))
        }
        console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS => {
            if request.payload_len as usize != size_of::<ConsoleSnapshotSessionsRequest>() {
                return libc::EINVAL;
            }
            let mut snapshot =
                super::util::read_unaligned::<ConsoleSnapshotSessionsRequest>(&request.payload);
            let capacity = snapshot
                .capacity
                .min(console_abi::MAX_CONSOLE_SESSIONS as u64) as usize;
            let mut payload_len = size_of::<ConsoleSnapshotSessionsRequest>();
            let max_payload_len = payload_len
                .saturating_add(capacity.saturating_mul(size_of::<ConsoleSessionInfo>()));
            if max_payload_len > response.payload.len() {
                return libc::EINVAL;
            }

            let focused = focused_session_handle(state);
            // The reported generation is a change token, so observing it must
            // not change it. It used to be raised to a counter incremented by
            // this very handler, which made every snapshot report a value the
            // caller had never seen: uiserver's refresh worker concluded that
            // every session had new output on every pass, re-fetched all of it,
            // woke the render loop, and skipped its idle wait entirely. Two
            // threads then spun, flooding this endpoint - the same one carrying
            // the shell's keystrokes and console reads.
            let generation = state.session_runtime.output_generation();
            let mut written = 0usize;
            for program in state.running.values() {
                if program.session_handle == 0 || written >= capacity {
                    continue;
                }
                let mut info = ConsoleSessionInfo {
                    session_handle: program.session_handle,
                    state: CONSOLE_SESSION_STATE_RUNNING,
                    focused: u16::from(program.session_handle == focused),
                    reserved: 0,
                    output_generation: generation,
                    ..ConsoleSessionInfo::default()
                };
                super::util::copy_ascii_into(&mut info.title, &program.display_name);
                let bytes = super::util::as_bytes(&info);
                response.payload[payload_len..payload_len + bytes.len()].copy_from_slice(bytes);
                payload_len += bytes.len();
                written += 1;
            }
            snapshot.count = written as u64;
            response.payload[..size_of::<ConsoleSnapshotSessionsRequest>()]
                .copy_from_slice(super::util::as_bytes(&snapshot));
            response.payload_len = payload_len as u32;
            0
        }
        _ => 0,
    }
}

/// Publish running-set membership separately from TTY buffer creation. The
/// launch worker may spend time between those operations, and a termination
/// may remove the TTY before its process record is reaped. Both changes must
/// remain visible to a compositor that no longer polls unchanged graph waits.
pub(super) fn insert_running_process(state: &mut BrokerState, process: RunningProcess) {
    let console_visible = process.session_handle != 0;
    let previous = state.running.insert(process.pid, process);
    if console_visible || previous.is_some_and(|process| process.session_handle != 0) {
        state.session_runtime.advance_graph_generation();
    }
}

pub(super) fn remove_running_process(state: &mut BrokerState, pid: i32) -> Option<RunningProcess> {
    let process = state.running.remove(&pid)?;
    if process.session_handle != 0 {
        state.session_runtime.advance_graph_generation();
    }
    Some(process)
}

fn focused_session_handle(state: &BrokerState) -> u64 {
    if state.focused_session_handle != 0 && session_exists(state, state.focused_session_handle) {
        return state.focused_session_handle;
    }
    fallback_focused_session_handle_excluding(state, 0)
}

fn set_focused_session_handle(state: &mut BrokerState, session_handle: u64) -> i32 {
    if session_handle == 0 || !session_exists(state, session_handle) {
        return libc::EINVAL;
    }
    publish_focused_session_handle(state, session_handle);
    0
}

pub(super) fn focus_session_after_spawn(state: &mut BrokerState, session_handle: u64) {
    if session_handle != 0 {
        publish_focused_session_handle(state, session_handle);
    }
}

pub(super) fn clear_focused_session_if(state: &mut BrokerState, session_handle: u64) {
    if session_handle != 0 && state.focused_session_handle == session_handle {
        let fallback = fallback_focused_session_handle_excluding(state, session_handle);
        publish_focused_session_handle(state, fallback);
    }
}

fn publish_focused_session_handle(state: &mut BrokerState, session_handle: u64) {
    if state.focused_session_handle != session_handle {
        state.focused_session_handle = session_handle;
        state.session_runtime.advance_graph_generation();
    }
}

fn session_exists(state: &BrokerState, session_handle: u64) -> bool {
    state
        .running
        .values()
        .any(|program| program.session_handle == session_handle)
}

fn fallback_focused_session_handle_excluding(state: &BrokerState, excluded_session: u64) -> u64 {
    state
        .running
        .values()
        .filter(|program| program.session_handle != 0 && program.session_handle != excluded_session)
        .map(|program| program.session_handle)
        .max()
        .unwrap_or(0)
}

fn copy_payload(response: &mut CommercialMaxProtocolResponse, bytes: &[u8]) -> i32 {
    if bytes.len() > response.payload.len() {
        return libc::EINVAL;
    }
    response.payload[..bytes.len()].copy_from_slice(bytes);
    response.payload_len = bytes.len() as u32;
    0
}

fn fill_session_program_descriptors(
    state: &BrokerState,
    response: &mut CommercialMaxProtocolResponse,
) {
    let mut count = 0usize;
    for program in state.running.values() {
        if count >= response.descriptors.len() {
            break;
        }
        response.descriptors[count] = session_descriptor(
            program.desktop_file_id.as_str(),
            COMMERCIAL_MAX_SESSIOND_OP_SESSION_GRAPH,
            program.pid as u64,
            program.session_handle,
        );
        count += 1;
    }
    response.descriptor_count = count as u16;
}

fn session_descriptor(
    label: &str,
    op: u16,
    value0: u64,
    value1: u64,
) -> CommercialMaxProtocolDescriptorWire {
    let mut descriptor = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_SESSIOND,
        op,
        flags: 0,
        service_id: IPC_SERVICE_SESSION_RUNTIME,
        value0,
        value1,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    super::util::copy_label(label, &mut descriptor.name, &mut descriptor.name_len);
    descriptor
}

fn session_capability(label: &str, op: u16) -> CommercialMaxCapabilityLeaseWire {
    let mut capability = CommercialMaxCapabilityLeaseWire {
        lease_id: ((COMMERCIAL_MAX_PROTOCOL_SESSIOND as u64) << 32) | u64::from(op),
        service_id: IPC_SERVICE_SESSION_RUNTIME,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    super::util::copy_label(label, &mut capability.label, &mut capability.label_len);
    capability
}

fn ui_server_bootstrap_args_env() -> Result<(Vec<String>, Vec<String>), i32> {
    // Bootstrap happens before the full launch catalog is needed. Keep its
    // two sealed service-local defaults in the binary and validate them
    // against the generated catalog when that catalog is admitted. Scanning
    // every desktop entry here serializes UI startup behind DVM cold reads.
    boot_line("runtimed: ui bootstrap env load begin");
    let mut env =
        load_runtime_default_env(DEFAULT_RUNTIME_ENV_REGISTRY_PATH, RuntimeEnvScope::Init)
            .map_err(runtime_registry_errno)?;
    boot_line("runtimed: ui bootstrap env load done");
    let manifest_env = UI_SERVER_BOOTSTRAP_ENV
        .iter()
        .map(|value| String::from(*value))
        .collect::<Vec<_>>();
    merge_manifest_env_into(&mut env, manifest_env.as_slice());
    Ok((Vec::new(), env))
}

fn runtime_registry_errno(error: std::io::Error) -> i32 {
    match error.raw_os_error() {
        Some(errno) if errno > 0 => errno,
        _ => libc::EIO,
    }
}

fn merge_manifest_env_into(env: &mut Vec<String>, manifest_env: &[String]) {
    for value in manifest_env {
        let Some(eq) = value.find('=') else {
            continue;
        };
        let key_prefix = &value[..=eq];
        env.retain(|existing| !existing.starts_with(key_prefix));
        env.push(value.clone());
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;

    use super::{
        console_read_park_budget, session_ingress_identity_authorized, session_op_accepts_ioctl,
        ui_bootstrap_may_retry_immediately, ConsoleReadWaiter, SessionRuntime,
        MAX_PARKED_CONSOLE_READS, OUTPUT_BUFFER_CAPACITY,
    };
    use crate::{BrokerState, RunningProcess};
    use keyboard_core::KeyCode;
    use rustos_user_abi::console::{
        self as console_abi, ConsoleSessionInfo, ConsoleSnapshotSessionsRequest,
    };
    use rustos_user_abi::device::{InputEvent, INPUT_ACTION_PRESSED, INPUT_KIND_KEYBOARD};
    use rustos_user_abi::linux::LinuxTermios;
    use rustos_user_abi::syscall::{
        CommercialMaxProtocolRequest, CommercialMaxProtocolResponse,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ, COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE,
        COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE, COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP,
        SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS, SESSIOND_CONSOLE_READ_WAIT_MAX_MS,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn session_ingress_requires_exact_sender_or_narrow_devmgrd_delegation() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.subject_pid = 11;
        request.header.subject_tid = 13;
        assert!(session_ingress_identity_authorized(&request, 11, 13, false));
        assert!(!session_ingress_identity_authorized(
            &request, 17, 19, false
        ));
        assert!(session_ingress_identity_authorized(&request, 17, 19, true));
        request.header.op = COMMERCIAL_MAX_SESSIOND_OP_UI_BOOTSTRAP;
        assert!(!session_ingress_identity_authorized(&request, 17, 19, true));
    }

    #[test]
    fn ui_bootstrap_retries_only_a_revoked_timeout_transaction_immediately() {
        assert!(ui_bootstrap_may_retry_immediately(libc::ETIMEDOUT));
        assert!(!ui_bootstrap_may_retry_immediately(libc::EAGAIN));
        assert!(!ui_bootstrap_may_retry_immediately(libc::EINVAL));
    }

    #[test]
    fn console_read_parking_is_opt_in_bounded_and_read_only() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
        request.arg0 = COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_READ;
        let response = CommercialMaxProtocolResponse::default();

        assert!(console_read_park_budget(&request, &response).is_none());
        request.arg1 = 17;
        assert_eq!(
            console_read_park_budget(&request, &response),
            Some(Duration::from_millis(17))
        );
        request.arg1 = u64::MAX;
        assert_eq!(
            console_read_park_budget(&request, &response),
            Some(Duration::from_millis(SESSIOND_CONSOLE_READ_WAIT_MAX_MS))
        );
        request.arg0 = COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_WRITE;
        assert!(console_read_park_budget(&request, &response).is_none());
    }

    #[test]
    fn parked_console_read_capacity_and_deadline_are_explicit() {
        let mut runtime = SessionRuntime::default();
        for index in 0..MAX_PARKED_CONSOLE_READS {
            assert!(runtime.park_console_read(ConsoleReadWaiter {
                request: Box::new(CommercialMaxProtocolRequest::default()),
                reply_cap: index as u64 + 1,
                session: index as u64,
                deadline: Instant::now() + Duration::from_millis(index as u64 + 1),
            }));
        }
        assert!(!runtime.park_console_read(ConsoleReadWaiter {
            request: Box::new(CommercialMaxProtocolRequest::default()),
            reply_cap: 99,
            session: 99,
            deadline: Instant::now() + Duration::from_secs(1),
        }));
        assert!(runtime.earliest_console_read_deadline().is_some());
    }

    /// A keystroke echoed into an already-full output ring still moves the
    /// console graph's change token.
    ///
    /// # Why this is the case that matters
    /// `push_output` evicts the oldest byte once the ring is full, so a session
    /// past `OUTPUT_BUFFER_CAPACITY` bytes of output - a few screens for any
    /// shell - has a permanently constant `output.len()`. Deriving the token
    /// from that length made every later echo report "nothing changed", and the
    /// compositor parked on the token then paid its whole re-arm budget for
    /// each keystroke and rendered the backlog in one burst when some unrelated
    /// event finally moved the token. The token has to come from the write, not
    /// from a length that has stopped being able to move.
    #[test]
    fn an_echo_into_a_saturated_output_ring_still_advances_the_graph() {
        let mut runtime = SessionRuntime::default();
        let session = 1;
        runtime.create_session(session).unwrap();

        // Run the session past the ring's capacity, the way ordinary shell
        // output does within the first few screens.
        let filler = vec![b'x'; OUTPUT_BUFFER_CAPACITY + 64];
        assert_eq!(
            runtime.write_to_session(session, &filler),
            Some(filler.len())
        );
        let saturated_generation = runtime.graph_generation();
        let saturated_len = runtime
            .sessions
            .get(&session)
            .expect("session exists")
            .output
            .len();
        assert_eq!(
            saturated_len, OUTPUT_BUFFER_CAPACITY,
            "the ring must actually be full, or this test proves nothing"
        );

        assert_eq!(
            runtime.handle_input_event(session, key_event(30, b'a')),
            Ok(false),
            "an echoed key adds no pending input line, only visible output"
        );

        assert_eq!(
            runtime
                .sessions
                .get(&session)
                .expect("session exists")
                .output
                .len(),
            saturated_len,
            "the ring stays exactly full - which is precisely why its length \
             cannot be the change token"
        );
        assert_ne!(
            runtime.graph_generation(),
            saturated_generation,
            "the echo changed what the compositor draws, so the token it is \
             parked on has to move; leaving it still strands that observer for \
             the entire re-arm interval, once per keystroke"
        );
    }

    fn key_event(code: u32, text: u8) -> InputEvent {
        InputEvent {
            kind: INPUT_KIND_KEYBOARD,
            action: INPUT_ACTION_PRESSED,
            code,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: text as u32,
        }
    }

    #[test]
    fn canonical_console_input_commits_text_on_enter() {
        let mut runtime = SessionRuntime::default();
        let session = 7;
        runtime.create_session(session).unwrap();

        for byte in b"pwd" {
            runtime
                .handle_input_event(session, key_event(30, *byte))
                .expect("text key should be accepted");
        }

        let mut before_enter = [0_u8; 8];
        assert_eq!(
            runtime.read_from_session(session, &mut before_enter),
            Some(0)
        );

        runtime
            .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
            .expect("enter should commit the edited line");

        let mut line = [0_u8; 8];
        let read = runtime
            .read_from_session(session, &mut line)
            .expect("live session read");
        assert_eq!(&line[..read], b"pwd\n");
    }

    #[test]
    fn console_readiness_generation_advances_only_when_input_becomes_ready() {
        let mut runtime = SessionRuntime::default();
        let session = 9;
        runtime.create_session(session).unwrap();
        let initial = runtime.input_readiness_generation();

        assert!(!runtime
            .handle_input_event(session, key_event(30, b'x'))
            .expect("canonical edit is accepted but not readable"));
        assert_eq!(runtime.input_readiness_generation(), initial);
        assert!(runtime
            .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
            .expect("enter makes the canonical line readable"));
        assert_eq!(runtime.input_readiness_generation(), initial + 1);

        assert!(!runtime
            .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
            .expect("already-ready input does not republish"));
        assert_eq!(runtime.input_readiness_generation(), initial + 1);

        let mut drained = [0_u8; 8];
        assert_ne!(runtime.read_from_session(session, &mut drained), Some(0));
        assert!(runtime
            .handle_input_event(session, key_event(KeyCode::Enter as u32, b'\n'))
            .expect("a new empty-to-ready transition republishes"));
        assert_eq!(runtime.input_readiness_generation(), initial + 2);
    }

    #[test]
    fn console_close_revokes_readiness_without_resurrecting_the_session() {
        let mut runtime = SessionRuntime::default();
        let session = 10;
        runtime.create_session(session).unwrap();
        let generation = runtime.input_readiness_generation();
        assert_eq!(
            runtime.input_readiness_snapshot(session),
            (false, true, generation)
        );

        runtime.remove_session(session);
        assert_eq!(
            runtime.input_readiness_snapshot(session),
            (false, false, generation + 1)
        );
        assert!(!runtime.sessions.contains_key(&session));

        let mut input = [0_u8; 1];
        assert_eq!(runtime.read_from_session(session, &mut input), None);
        assert_eq!(runtime.write_to_session(session, b"stale"), None);
        assert!(runtime.termios(session).is_none());
        assert!(!runtime.set_termios(session, LinuxTermios::default_console(), false));
        assert_eq!(runtime.pending_input_len(session), None);
        assert_eq!(
            runtime.handle_input_event(session, key_event(30, b'x')),
            Err(libc::ENODEV)
        );
        assert_eq!(
            runtime.input_readiness_snapshot(session),
            (false, false, generation + 1)
        );
        assert!(!runtime.sessions.contains_key(&session));
    }

    /// Everything the compositor draws has to move the one token it waits on,
    /// or it parks through a change it should have redrawn for.
    #[test]
    fn every_compositor_visible_mutation_advances_the_console_graph() {
        let mut runtime = SessionRuntime::default();
        let idle = runtime.graph_generation();

        runtime.create_session(3).unwrap();
        let after_create = runtime.graph_generation();
        assert_ne!(after_create, idle, "a new session is a new window");

        runtime.create_session(3).unwrap();
        assert_eq!(
            runtime.graph_generation(),
            after_create,
            "recreating a live session changes nothing to draw"
        );

        assert_eq!(runtime.write_to_session(3, b"hi"), Some(2));
        let after_write = runtime.graph_generation();
        assert_ne!(after_write, after_create, "output is the common case");

        runtime
            .handle_input_event(3, key_event(30, b'x'))
            .expect("an echoed key is drawn too");
        let after_key = runtime.graph_generation();
        assert_ne!(after_key, after_write);

        runtime.remove_session(3);
        assert_ne!(
            runtime.graph_generation(),
            after_key,
            "a closed session removes a window"
        );
    }

    fn console_process(pid: i32, session_handle: u64) -> RunningProcess {
        RunningProcess {
            pending_launch: None,
            pid,
            package_id: String::from("shell"),
            desktop_file_id: String::from("shell.desktop"),
            display_name: String::from("Shell"),
            exec: String::from("apps/shell/shell.elf"),
            session_handle,
            restart: false,
            logical_admin: false,
        }
    }

    #[test]
    fn an_empty_graph_uses_the_same_token_on_the_wire_and_in_parked_waiters() {
        let mut state = BrokerState::default();
        let mut request = CommercialMaxProtocolRequest {
            arg0: COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
            arg1: 1_000,
            ..CommercialMaxProtocolRequest::default()
        };
        request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
        let mut response = CommercialMaxProtocolResponse::default();
        assert_eq!(super::handle_console_route_request(&request, &mut state, &mut response), 0);
        let empty_token = response.value1;
        assert_ne!(empty_token, 0);
        assert_eq!(empty_token, state.session_runtime.graph_generation());
        request.arg2 = empty_token;
        assert!(super::console_graph_wait_park_budget(&request, &response).is_some());

        state.session_runtime.create_session(7).unwrap();
        assert_eq!(super::handle_console_route_request(&request, &mut state, &mut response), 0);
        assert_eq!(response.value1, state.session_runtime.graph_generation());
        assert_ne!(response.value1, empty_token, "the first change must not alias the idle token");
        assert!(super::console_graph_wait_park_budget(&request, &response).is_none());
    }

    #[test]
    fn running_membership_has_an_edge_even_when_tty_lifetime_has_already_moved() {
        let mut state = BrokerState::default();
        state.session_runtime.create_session(7).unwrap();
        let created_tty = state.session_runtime.graph_generation();
        super::insert_running_process(&mut state, console_process(41, 7));
        assert_ne!(state.session_runtime.graph_generation(), created_tty);

        // Termination can remove the TTY before the reaper learns the exit.
        state.session_runtime.remove_session(7);
        let removed_tty = state.session_runtime.graph_generation();
        assert!(super::remove_running_process(&mut state, 41).is_some());
        let removed_process = state.session_runtime.graph_generation();
        assert_ne!(removed_process, removed_tty, "the window must disappear without later output");
        assert!(super::remove_running_process(&mut state, 41).is_none());
        assert_eq!(state.session_runtime.graph_generation(), removed_process);

        super::insert_running_process(&mut state, console_process(42, 0));
        assert!(super::remove_running_process(&mut state, 42).is_some());
        assert_eq!(state.session_runtime.graph_generation(), removed_process,
            "non-console process changes use the separate runtime watch");
    }

    #[test]
    fn focus_changes_publish_an_edge_without_inventing_output_or_noop_edges() {
        let mut state = BrokerState::default();
        super::insert_running_process(&mut state, console_process(41, 7));
        super::insert_running_process(&mut state, console_process(42, 9));
        let before = state.session_runtime.graph_generation();
        assert_eq!(super::set_focused_session_handle(&mut state, 7), 0);
        let focused = state.session_runtime.graph_generation();
        assert_ne!(focused, before);
        assert_eq!(super::set_focused_session_handle(&mut state, 7), 0);
        assert_eq!(super::set_focused_session_handle(&mut state, 99), libc::EINVAL);
        assert_eq!(state.session_runtime.graph_generation(), focused);

        super::focus_session_after_spawn(&mut state, 9);
        let spawned = state.session_runtime.graph_generation();
        assert_ne!(spawned, focused);
        super::clear_focused_session_if(&mut state, 9);
        let cleared = state.session_runtime.graph_generation();
        assert_ne!(cleared, spawned);
        assert_eq!(state.focused_session_handle, 7);
        super::clear_focused_session_if(&mut state, 9);
        assert_eq!(state.session_runtime.graph_generation(), cleared);
        assert!(state.session_runtime.sessions_is_empty_for_test());
    }

    /// A wait is held only while its answer would repeat what the caller
    /// already has. Anything else must be answered at once, or the park adds
    /// the latency it exists to remove.
    #[test]
    fn a_graph_wait_parks_only_while_it_would_say_nothing_new() {
        let mut request = CommercialMaxProtocolRequest {
            arg0: COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
            arg1: 1_000,
            arg2: 7,
            ..CommercialMaxProtocolRequest::default()
        };
        request.header.op = COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE;
        let unchanged = CommercialMaxProtocolResponse {
            value1: 7,
            ..CommercialMaxProtocolResponse::default()
        };

        let budget = super::console_graph_wait_park_budget(&request, &unchanged)
            .expect("an unchanged graph is exactly what a wait is for");
        assert_eq!(
            budget,
            std::time::Duration::from_millis(super::CONSOLE_GRAPH_PARK_BUDGET_CAP_MS),
            "an over-long request is clamped below the InteractiveControl deadline with headroom"
        );
        assert!(super::CONSOLE_GRAPH_PARK_BUDGET_CAP_MS < SESSIOND_CONSOLE_GRAPH_WAIT_MAX_MS);

        let moved = CommercialMaxProtocolResponse {
            value1: 8,
            ..CommercialMaxProtocolResponse::default()
        };
        assert!(
            super::console_graph_wait_park_budget(&request, &moved).is_none(),
            "news must never be held"
        );

        // Zero stays the immediate answer so a caller that predates parking
        // cannot silently acquire a stall.
        let mut immediate = request;
        immediate.arg1 = 0;
        assert!(super::console_graph_wait_park_budget(&immediate, &unchanged).is_none());

        let failed = CommercialMaxProtocolResponse {
            status: libc::EINVAL,
            value1: 7,
            ..CommercialMaxProtocolResponse::default()
        };
        assert!(
            super::console_graph_wait_park_budget(&request, &failed).is_none(),
            "a failure carries a reason the caller needs now"
        );
    }

    #[test]
    fn console_route_admits_graph_readiness() {
        assert!(session_op_accepts_ioctl(
            COMMERCIAL_MAX_SESSIOND_OP_CONSOLE_ROUTE,
            COMMERCIAL_MAX_SESSIOND_CONSOLE_ROUTE_GRAPH_READINESS,
        ));
    }

    /// The reported console output generation is a change token, and observing
    /// a change token must not change it.
    ///
    /// This handler once raised the reported value to a counter it incremented
    /// itself, so two snapshots taken with nothing in between disagreed. The
    /// only consumer treats a disagreement as "this session produced output",
    /// which meant it re-fetched every session's output on every pass, woke the
    /// render loop each time, and never reached its idle wait - a spin whose
    /// traffic lands on the same endpoint that carries shell keystrokes.
    #[test]
    fn graph_generation_exhaustion_refuses_reused_compositor_token() {
        let mut state = SessionRuntime::default();
        state.output_generation = u64::MAX - 1;
        assert_eq!(
            super::checked_next_graph_generation(state.output_generation),
            Some(u64::MAX)
        );
        state.advance_graph_generation();
        assert_eq!(state.graph_generation(), u64::MAX);
        assert_eq!(super::checked_next_graph_generation(state.graph_generation()), None);
    }

    #[test]
    fn session_budget_is_bounded_idempotent_and_refunded_on_remove() {
        let mut state = SessionRuntime::default();
        assert_eq!(state.create_session(0), Err(libc::EINVAL));
        for session in 1..=super::MAX_LIVE_CONSOLE_SESSIONS as u64 {
            assert_eq!(state.create_session(session), Ok(()));
        }
        assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS);
        let observed_generation = state.graph_generation();
        assert_eq!(state.create_session(1), Ok(()));
        assert_eq!(state.graph_generation(), observed_generation);
        assert_eq!(
            state.create_session(super::MAX_LIVE_CONSOLE_SESSIONS as u64 + 1),
            Err(libc::ENOSPC)
        );
        assert_eq!(state.graph_generation(), observed_generation);
        state.remove_session(2);
        assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS - 1);
        assert_eq!(
            state.create_session(super::MAX_LIVE_CONSOLE_SESSIONS as u64 + 1),
            Ok(())
        );
        assert_eq!(state.sessions.len(), super::MAX_LIVE_CONSOLE_SESSIONS);
    }

    #[test]
    fn snapshotting_the_console_never_advances_the_generation_it_reports() {
        let mut state = BrokerState::default();
        state.running.insert(
            41,
            RunningProcess {
                pending_launch: None,
                pid: 41,
                package_id: String::from("shell"),
                desktop_file_id: String::from("shell.desktop"),
                display_name: String::from("Shell"),
                exec: String::from("apps/shell/shell.elf"),
                session_handle: 7,
                restart: false,
                logical_admin: false,
            },
        );
        state.session_runtime.create_session(7).unwrap();

        let idle = snapshot_generation(&mut state);
        assert_eq!(
            snapshot_generation(&mut state),
            idle,
            "an idle console must look idle twice in a row"
        );

        assert_eq!(state.session_runtime.write_to_session(7, b"$ "), Some(2));
        let after_output = snapshot_generation(&mut state);
        assert_ne!(
            after_output, idle,
            "real output is the one thing that must move the token"
        );
        assert_eq!(snapshot_generation(&mut state), after_output);
    }

    /// Drive the real session-graph handler and return the output generation it
    /// reports for the first session.
    fn snapshot_generation(state: &mut BrokerState) -> u64 {
        let mut request = CommercialMaxProtocolRequest {
            arg0: console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSIONS,
            ..CommercialMaxProtocolRequest::default()
        };
        let snapshot = ConsoleSnapshotSessionsRequest {
            capacity: 4,
            count: 0,
            sessions_ptr: 0,
        };
        let header = crate::util::as_bytes(&snapshot);
        request.payload[..header.len()].copy_from_slice(header);
        request.payload_len = header.len() as u32;

        let mut response = CommercialMaxProtocolResponse::default();
        assert_eq!(
            super::handle_session_graph_request(&request, state, &mut response),
            0
        );
        let header_len = size_of::<ConsoleSnapshotSessionsRequest>();
        let reported =
            crate::util::read_unaligned::<ConsoleSnapshotSessionsRequest>(&response.payload);
        assert_eq!(reported.count, 1, "one session with a handle is reported");
        crate::util::read_unaligned::<ConsoleSessionInfo>(&response.payload[header_len..])
            .output_generation
    }

    #[test]
    fn snapshot_session_output_clamps_capacity_to_remaining_response_payload() {
        let mut state = BrokerState::default();
        state.session_runtime.create_session(9).unwrap();
        let output = vec![b'x'; OUTPUT_BUFFER_CAPACITY];
        assert_eq!(
            state.session_runtime.write_to_session(9, &output),
            Some(output.len())
        );

        let mut request = CommercialMaxProtocolRequest {
            arg0: console_abi::CONSOLE_IOCTL_SNAPSHOT_SESSION_OUTPUT,
            ..CommercialMaxProtocolRequest::default()
        };
        let mut response = CommercialMaxProtocolResponse::default();
        let header_len = size_of::<super::ConsoleSnapshotSessionOutputRequest>();
        let snapshot_req = super::ConsoleSnapshotSessionOutputRequest {
            session_handle: 9,
            capacity: response.payload.len() as u64,
            count: 0,
            bytes_ptr: 0,
        };
        request.payload[..header_len].copy_from_slice(crate::util::as_bytes(&snapshot_req));
        request.payload_len = header_len as u32;

        assert_eq!(
            super::handle_console_route_request(&request, &mut state, &mut response),
            0
        );
        let expected_count = response.payload.len() - header_len;
        let reported = crate::util::read_unaligned::<super::ConsoleSnapshotSessionOutputRequest>(
            &response.payload,
        );
        assert_eq!(reported.count, expected_count as u64);
        assert_eq!(response.value0, expected_count as u64);
        assert_eq!(
            response.payload_len as usize,
            header_len + expected_count
        );
        assert!(response.payload[header_len..response.payload_len as usize]
            .iter()
            .all(|&b| b == b'x'));
    }

    #[test]
    fn tty_cursor_move_sequence_formats_without_heap_allocation() {
        let mut tty = super::TtySessionState::default();
        tty.write_cursor_move_sequence(1, b'D');
        tty.write_cursor_move_sequence(12, b'C');
        let mut out = [0_u8; 16];
        let count = tty.snapshot_output(&mut out);
        assert_eq!(&out[..count], b"\x1b[D\x1b[12C");
    }

    #[test]
    fn ring_reads_and_snapshots_preserve_wrapped_order_and_destination_tail() {
        let mut ring = std::collections::VecDeque::with_capacity(8);
        ring.extend(b"abcdefgh");
        ring.drain(..5);
        ring.extend(b"ijklm");
        for start in 0..=ring.len() + 1 {
            for capacity in 0..=ring.len() + 2 {
                let expected: Vec<u8> = ring.iter().skip(start).take(capacity).copied().collect();
                let mut dest = vec![0xa5; capacity];
                let count = super::copy_ring_bytes(&ring, start, &mut dest);
                assert_eq!(count, expected.len());
                assert_eq!(&dest[..count], expected.as_slice());
                assert!(dest[count..].iter().all(|byte| *byte == 0xa5));
            }
        }
        let mut tty = super::TtySessionState::default();
        tty.input = ring.clone();
        tty.output = ring;
        let mut dest = [0_u8; 4];
        assert_eq!(tty.read_input(&mut dest), 4);
        assert_eq!(&dest, b"fghi");
        assert_eq!(tty.read_input(&mut dest), 4);
        assert_eq!(&dest, b"jklm");
        assert_eq!(tty.read_input(&mut dest), 0);
        assert_eq!(tty.snapshot_output(&mut dest), 4);
        assert_eq!(&dest, b"jklm");
    }

    #[test]
    fn bulk_output_keeps_the_visible_suffix_and_counts_every_written_byte() {
        let mut tty = super::TtySessionState::default();
        tty.push_output_bytes(b"old output");
        tty.output_writes = u64::MAX - 1;
        let bytes: Vec<u8> = (0..OUTPUT_BUFFER_CAPACITY * 2 + 3)
            .map(|index| (index % 251) as u8).collect();
        tty.push_output_bytes(&bytes);
        let mut snapshot = vec![0; OUTPUT_BUFFER_CAPACITY];
        assert_eq!(tty.snapshot_output(&mut snapshot), OUTPUT_BUFFER_CAPACITY);
        assert_eq!(snapshot, bytes[bytes.len() - OUTPUT_BUFFER_CAPACITY..]);
        assert_eq!(tty.output_writes, (u64::MAX - 1).wrapping_add(bytes.len() as u64));
        tty.push_output_bytes(b"tail");
        tty.snapshot_output(&mut snapshot);
        assert_eq!(&snapshot[OUTPUT_BUFFER_CAPACITY - 4..], b"tail");
        assert_eq!(&snapshot[..OUTPUT_BUFFER_CAPACITY - 4],
            &bytes[bytes.len() - OUTPUT_BUFFER_CAPACITY + 4..]);
    }

    #[test]
    fn bulk_newline_mapping_preserves_crlf_and_per_write_boundaries() {
        let mut tty = super::TtySessionState::default();
        assert_eq!(tty.write(b"a\nb\r\nc\n\n"), 8);
        tty.write(b"\r");
        tty.write(b"\n");
        let mut dest = [0_u8; 32];
        let count = tty.snapshot_output(&mut dest);
        assert_eq!(&dest[..count], b"a\r\nb\r\nc\r\n\r\n\r\r\n");
        assert_eq!(tty.output_writes, count as u64);
    }

    #[test]
    fn canonical_commits_reuse_edit_storage_and_raw_transition_stays_bounded() {
        let mut tty = super::TtySessionState::default();
        tty.edit.extend_from_slice(b"command");
        tty.edit_cursor = tty.edit.len();
        let capacity = tty.edit.capacity();
        tty.commit_line();
        assert_eq!(tty.edit.capacity(), capacity);
        assert!(tty.edit.is_empty());
        let mut line = [0_u8; 8];
        assert_eq!(tty.read_input(&mut line), 8);
        assert_eq!(&line, b"command\n");

        tty.input.resize(super::INPUT_BUFFER_CAPACITY - 2, b'x');
        tty.edit.extend_from_slice(b"abcd");
        tty.edit_cursor = 4;
        let mut raw = tty.termios;
        raw.c_lflag &= !rustos_user_abi::linux::ICANON;
        tty.set_termios(raw, false);
        assert_eq!(tty.input.len(), super::INPUT_BUFFER_CAPACITY);
        assert_eq!(tty.input.pop_back(), Some(b'b'));
        assert_eq!(tty.input.pop_back(), Some(b'a'));
        assert!(tty.edit.is_empty());
        assert_eq!(tty.edit.capacity(), capacity);
        assert_eq!(tty.edit_cursor, 0);
    }
}
