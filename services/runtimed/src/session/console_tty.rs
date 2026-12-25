//! Console TTY line discipline, canonical editing, and ring-buffer I/O.
//!
//! - **Owner:** `runtimed` owns Ring3 console session line discipline.
//! - **Boundary:** Keyboard events and byte slices are bounded by fixed ring capacities.
//! - **Lifecycle:** Created per session in `SessionRuntime`, dropped on `remove_session`.
//! - **Concurrency:** Owned exclusively by the `runtimed` broker loop.
//! - **Failure:** Invalid key events return `EINVAL`; full rings drop excess or evict oldest output.
//! - **Forbidden:** Unbounded ring growth or deriving compositor change tokens from saturating lengths.
//! - **Evidence:** `runtimed::session::tests`.

use std::collections::VecDeque;
use keyboard_core::KeyCode;
use rustos_user_abi::device::InputEvent;
use rustos_user_abi::linux::LinuxTermios;
use super::{EDIT_BUFFER_CAPACITY, INPUT_BUFFER_CAPACITY, OUTPUT_BUFFER_CAPACITY};

pub(super) struct TtySessionState {
    pub(super) input: VecDeque<u8>,
    pub(super) edit: Vec<u8>,
    pub(super) edit_cursor: usize,
    pub(super) output: VecDeque<u8>,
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
    pub(super) output_writes: u64,
    pub(super) termios: LinuxTermios,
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
    pub(super) fn read_input(&mut self, dest: &mut [u8]) -> usize {
        let read = copy_ring_bytes(&self.input, 0, dest);
        self.input.drain(..read);
        read
    }

    pub(super) fn write(&mut self, bytes: &[u8]) -> usize {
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

    pub(super) fn snapshot_output(&self, dest: &mut [u8]) -> usize {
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
    pub(super) fn on_key_event(&mut self, event: InputEvent) -> Result<bool, i32> {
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

    pub(super) fn commit_line(&mut self) {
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

    pub(super) fn set_termios(&mut self, termios: LinuxTermios, flush_input: bool) {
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

    pub(super) fn write_cursor_move_sequence(&mut self, count: usize, direction: u8) {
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

    pub(super) fn push_output_bytes(&mut self, bytes: &[u8]) {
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
pub(super) fn copy_ring_bytes(ring: &VecDeque<u8>, start: usize, dest: &mut [u8]) -> usize {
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

