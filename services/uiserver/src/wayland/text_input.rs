//! `zwp_text_input_v3` and the compositor's built-in Korean input method.
//!
//! This file is language-neutral. A client that enables text input receives
//! preedit/commit events from the active [`Engine`] instead of raw keys it
//! cannot compose. Hangul (`hangul.rs`) is the only engine today; another
//! language is another `Engine`, not another protocol path. An out-of-process
//! engine (`zwp_input_method_v2`) would replace the engine slot, not this file.
//!
//! - **Mode:** the engine owns its on/off state and names its toggle key. The
//!   key is consumed only for clients that bound text input; clients that
//!   compose themselves (the Win32 backend) still see it.
//! - **Routing:** while the engine is active and the keyboard-focus client has
//!   text input enabled, keys the engine takes are consumed (press and
//!   release) and sent as `preedit_string`/`commit_string`/`done`. Any other
//!   key first flushes the preedit as a commit, then reaches `wl_keyboard`
//!   unchanged, so the client always sees the text before the key that ended
//!   the composition.
//! - **Lifetime:** a pending composition is committed before the client loses
//!   keyboard focus and dropped when the client disables or re-enables text
//!   input (it has already discarded its preedit by then).

use wayland_protocols::wp::text_input::zv3::server::{
    zwp_text_input_manager_v3, zwp_text_input_v3,
};

use keyboard_core::Modifiers;

use super::*;

const MAX_TEXT_INPUTS_PER_CLIENT: usize = 8;
const MAX_TEXT_INPUTS_TOTAL: usize = 64;
/// Highest evdev code the consumed-key table tracks (`KEY_MAX`).
const CONSUMED_KEYS: usize = 0x300;

/// What an engine did with one key press.
pub(super) enum Process {
    /// Not the engine's key and nothing pending is affected.
    Pass,
    /// The key ends the composition: commit it, then forward the key.
    Flush,
    /// The engine took the key. `commit` is text that just became final; the
    /// engine's `preedit()` is the new composition.
    Consume { commit: Option<String> },
}

/// A language input method driven by evdev keys.
pub(super) trait Engine {
    /// The key that switches this engine on and off.
    fn is_toggle_key(&self, code: u32) -> bool;
    fn toggle(&mut self);
    /// Whether the engine currently transforms keys.
    fn is_active(&self) -> bool;
    fn process(&mut self, code: u32, modifiers: Modifiers) -> Process;
    fn preedit(&self) -> Option<String>;
    /// Finalize and return the composition.
    fn commit(&mut self) -> Option<String>;
    /// Drop the composition without committing it.
    fn reset(&mut self);
}

pub(super) struct TextInputData;

pub(super) struct TextInputEntry {
    resource: zwp_text_input_v3::ZwpTextInputV3,
    client_id: ClientId,
    /// Applied by the next `commit`; the protocol double-buffers it.
    pending_enable: bool,
    enabled: bool,
    /// Number of `commit` requests received; echoed in every `done`.
    serial: u32,
}

/// Compositor-wide input-method state.
pub(super) struct ImeState {
    engine: Box<dyn Engine>,
    /// Keys whose press the input method took, so their release is taken too.
    consumed: Box<[bool; CONSUMED_KEYS]>,
    /// Remaining bounded diagnostic lines (KVM evidence; never per-key forever).
    diag_budget: std::cell::Cell<u8>,
    /// The consumed key currently held down, if any.
    repeat: Option<ImeRepeat>,
}

struct ImeRepeat {
    code: u32,
    modifiers: Modifiers,
    due: Instant,
}

impl Default for ImeState {
    fn default() -> Self {
        Self {
            engine: Box::new(super::hangul::HangulEngine::default()),
            consumed: Box::new([false; CONSUMED_KEYS]),
            diag_budget: std::cell::Cell::new(24),
            repeat: None,
        }
    }
}

impl GlobalDispatch<zwp_text_input_manager_v3::ZwpTextInputManagerV3, ()> for WaylandState {
    fn bind(
        _state: &mut Self,
        _handle: &DisplayHandle,
        _client: &Client,
        resource: New<zwp_text_input_manager_v3::ZwpTextInputManagerV3>,
        _global_data: &(),
        data_init: &mut DataInit<'_, Self>,
    ) {
        data_init.init(resource, ());
    }
}

impl Dispatch<zwp_text_input_manager_v3::ZwpTextInputManagerV3, ()> for WaylandState {
    fn request(
        state: &mut Self,
        client: &Client,
        resource: &zwp_text_input_manager_v3::ZwpTextInputManagerV3,
        request: zwp_text_input_manager_v3::Request,
        _data: &(),
        _handle: &DisplayHandle,
        data_init: &mut DataInit<'_, Self>,
    ) {
        let zwp_text_input_manager_v3::Request::GetTextInput { id, .. } = request else {
            return;
        };
        state.text_inputs.retain(|entry| entry.resource.is_alive());
        let client_id = client.id();
        let owned = state
            .text_inputs
            .iter()
            .filter(|entry| entry.client_id == client_id)
            .count();
        if owned >= MAX_TEXT_INPUTS_PER_CLIENT || state.text_inputs.len() >= MAX_TEXT_INPUTS_TOTAL {
            post_protocol_error(
                resource,
                "zwp_text_input_manager_v3: text input limit reached".into(),
            );
            return;
        }
        let input = data_init.init(id, TextInputData);
        // A text input created while its client already owns the keyboard
        // must still see `enter` before anything else.
        if let Some(focus) = state
            .keyboard_focus
            .as_ref()
            .filter(|focus| focus.client_id == client_id)
        {
            input.enter(&focus.surface);
        }
        state.text_inputs.push(TextInputEntry {
            resource: input,
            client_id,
            pending_enable: false,
            enabled: false,
            serial: 0,
        });
    }
}

impl Dispatch<zwp_text_input_v3::ZwpTextInputV3, TextInputData> for WaylandState {
    fn request(
        state: &mut Self,
        _client: &Client,
        resource: &zwp_text_input_v3::ZwpTextInputV3,
        request: zwp_text_input_v3::Request,
        _data: &TextInputData,
        _handle: &DisplayHandle,
        _data_init: &mut DataInit<'_, Self>,
    ) {
        let Some(index) = state
            .text_inputs
            .iter()
            .position(|entry| entry.resource.id() == resource.id())
        else {
            return;
        };
        match request {
            zwp_text_input_v3::Request::Enable => state.text_inputs[index].pending_enable = true,
            zwp_text_input_v3::Request::Disable => state.text_inputs[index].pending_enable = false,
            zwp_text_input_v3::Request::Commit => {
                let entry = &mut state.text_inputs[index];
                entry.serial = entry.serial.wrapping_add(1);
                let was_enabled = entry.enabled;
                entry.enabled = entry.pending_enable;
                let (enabled, serial) = (entry.enabled, entry.serial);
                state.ime_diag(&format!(
                    "text_input commit serial={serial} enabled={enabled}"
                ));
                // Only a change of state means the client dropped its preedit
                // (a new field, or text input turned off). Clients send a
                // `commit` after every edit to publish surrounding text and
                // the cursor rectangle; resetting on those would restart the
                // syllable on every key and overwrite the previous one.
                if was_enabled != enabled {
                    state.ime.engine.reset();
                    state.ime.repeat = None;
                }
            }
            // Surrounding text, content type and cursor rectangle only matter
            // to an input method that predicts or places a candidate window;
            // dubeolsik composition needs none of them.
            _ => {}
        }
    }

    fn destroyed(
        state: &mut Self,
        _client: ClientId,
        resource: &zwp_text_input_v3::ZwpTextInputV3,
        _data: &TextInputData,
    ) {
        state
            .text_inputs
            .retain(|entry| entry.resource.id() != resource.id());
    }
}

impl WaylandState {
    /// `enter` for every text input of the client that just gained keyboard
    /// focus.
    pub(super) fn text_input_enter(&self, focus: &KeyboardFocus) {
        for entry in self
            .text_inputs
            .iter()
            .filter(|entry| entry.client_id == focus.client_id && entry.resource.is_alive())
        {
            entry.resource.enter(&focus.surface);
        }
    }

    /// Commit any composition, then `leave` for the client losing focus.
    pub(super) fn text_input_leave(&mut self, focus: &KeyboardFocus) {
        self.ime_flush(&focus.client_id);
        for entry in self
            .text_inputs
            .iter_mut()
            .filter(|entry| entry.client_id == focus.client_id && entry.resource.is_alive())
        {
            entry.resource.leave(&focus.surface);
            // The next `enter` starts from a clean, disabled state.
            entry.enabled = false;
            entry.pending_enable = false;
        }
        self.ime.engine.reset();
        self.ime.repeat = None;
    }

    pub(super) fn cleanup_text_input_client(&mut self, client_id: &ClientId) {
        self.text_inputs
            .retain(|entry| entry.client_id != *client_id && entry.resource.is_alive());
        if self
            .keyboard_focus
            .as_ref()
            .is_some_and(|focus| focus.client_id == *client_id)
        {
            self.ime.engine.reset();
            self.ime.repeat = None;
        }
    }

    fn client_has_text_input(&self, client_id: &ClientId) -> bool {
        self.text_inputs
            .iter()
            .any(|entry| entry.client_id == *client_id && entry.resource.is_alive())
    }

    fn client_has_enabled_text_input(&self, client_id: &ClientId) -> bool {
        self.text_inputs.iter().any(|entry| {
            entry.client_id == *client_id && entry.enabled && entry.resource.is_alive()
        })
    }

    /// Send one atomic update (`commit` replaces the old preedit, then
    /// `preedit` is the new one) to the client's enabled text inputs.
    fn ime_send(&self, client_id: &ClientId, commit: Option<String>, preedit: Option<String>) {
        self.ime_diag(&format!(
            "text_input done preedit={preedit:?} commit={commit:?}"
        ));
        for entry in self.text_inputs.iter().filter(|entry| {
            entry.client_id == *client_id && entry.enabled && entry.resource.is_alive()
        }) {
            match &preedit {
                Some(text) => {
                    let len = text.len() as i32;
                    entry.resource.preedit_string(Some(text.clone()), len, len);
                }
                None => entry.resource.preedit_string(None, 0, 0),
            }
            entry.resource.commit_string(commit.clone());
            entry.resource.done(entry.serial);
        }
    }

    fn ime_diag(&self, line: &str) {
        let left = self.ime.diag_budget.get();
        if left > 0 {
            self.ime.diag_budget.set(left - 1);
            crate::sys::debug_line(&format!("uiserver: {line}"));
        }
    }

    /// Commit the pending composition (if any) to `client_id`.
    fn ime_flush(&mut self, client_id: &ClientId) {
        if let Some(text) = self.ime.engine.commit() {
            self.ime_send(client_id, Some(text), None);
        }
    }

    /// Decide whether the input method takes this key. `true`: consumed, do
    /// not forward to `wl_keyboard`.
    pub(super) fn ime_filter_key(
        &mut self,
        code: u32,
        pressed: bool,
        modifiers: Modifiers,
    ) -> bool {
        let Some(slot) = self.ime.consumed.get_mut(code as usize) else {
            return false;
        };
        if !pressed {
            let consumed = std::mem::take(slot);
            if self
                .ime
                .repeat
                .as_ref()
                .is_some_and(|repeat| repeat.code == code)
            {
                self.ime.repeat = None;
            }
            return consumed;
        }
        // A press forwarded after a lost release must not eat its own release.
        *slot = false;
        // The newest press owns key repeat, as on a hardware keyboard.
        self.ime.repeat = None;
        let Some(client_id) = self
            .keyboard_focus
            .as_ref()
            .map(|focus| focus.client_id.clone())
        else {
            return false;
        };
        if !self.client_has_text_input(&client_id) {
            return false;
        }
        if self.ime.engine.is_toggle_key(code) {
            self.ime_flush(&client_id);
            self.ime.engine.toggle();
            self.ime.consumed[code as usize] = true;
            return true;
        }
        if !self.ime_process(&client_id, code, modifiers) {
            return false;
        }
        self.ime.consumed[code as usize] = true;
        // Clients repeat keys they see themselves; a key the input method
        // took never reaches them, so the compositor repeats it instead.
        self.ime.repeat = Some(ImeRepeat {
            code,
            modifiers,
            due: Instant::now() + Duration::from_millis(keyboard::KEY_REPEAT_DELAY_MS as u64),
        });
        true
    }

    /// Run one key through the active engine and send the result. `true`: the
    /// engine consumed it.
    fn ime_process(&mut self, client_id: &ClientId, code: u32, modifiers: Modifiers) -> bool {
        if !self.ime.engine.is_active() || !self.client_has_enabled_text_input(client_id) {
            return false;
        }
        match self.ime.engine.process(code, modifiers) {
            Process::Pass => false,
            Process::Flush => {
                self.ime_flush(client_id);
                false
            }
            Process::Consume { commit } => {
                self.ime_send(client_id, commit, self.ime.engine.preedit());
                true
            }
        }
    }

    pub(super) fn next_ime_repeat(&self) -> Option<Instant> {
        self.ime.repeat.as_ref().map(|repeat| repeat.due)
    }

    /// Fire the held key's repeat when it is due.
    pub(super) fn ime_repeat_tick(&mut self, now: Instant) {
        let Some(repeat) = self.ime.repeat.as_ref().filter(|repeat| now >= repeat.due) else {
            return;
        };
        let (code, modifiers) = (repeat.code, repeat.modifiers);
        let focus = self
            .keyboard_focus
            .as_ref()
            .map(|focus| focus.client_id.clone());
        let fired = focus.is_some_and(|client_id| self.ime_process(&client_id, code, modifiers));
        self.ime.repeat = fired.then(|| ImeRepeat {
            code,
            modifiers,
            // timing(pace): repeat interval derived from the announced rate.
            due: now + Duration::from_millis(1000 / keyboard::KEY_REPEAT_RATE_PER_SECOND as u64),
        });
    }
}
