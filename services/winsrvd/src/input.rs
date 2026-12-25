//! Input state and hardware message routing.
//!
//! - **Owner:** `winsrvd`. State lives in `Ctx` (single threaded, unlocked):
//!   one [`ThreadInput`] per group of attached threads (focus, active,
//!   capture, caret, cursor, per-input key state, the hardware message list)
//!   and one [`DesktopState`] per desktop (foreground input, cursor position
//!   and clip, async key state, shell windows, hotkeys, hooks).
//! - **Published state:** the shared `input_shm_t` / `desktop_shm_t` objects
//!   are rewritten (inside their seqlock) by [`Ctx::sync_input_shm`] and
//!   [`Ctx::sync_desktop_shm`] after every change, so `win32u` answers
//!   `GetFocus`, `GetActiveWindow`, `GetCursorPos`, `GetKeyState`, ... without
//!   a request.
//! - **Routing (Wine `queue.c` semantics):** a hardware message is appended to
//!   the input list of the thread that currently owns its target window.
//!   Keyboard messages go to the foreground input's focus window (or its
//!   active window as `WM_SYS*` when nothing has focus); mouse messages to the
//!   capture window, else the window the driver named when it is visible and
//!   not transparent, else the top-level window under the point. The target is
//!   resolved again when the thread calls `get_message`, so focus changes
//!   between queueing and retrieval are honoured. A message leaves the list
//!   when the client sends `accept_hardware_message`.
//! - **Bounds:** at most [`MAX_INPUTS`] inputs, [`MAX_HW_MSGS`] pending
//!   hardware messages per input, [`MAX_HOTKEYS`] hotkeys per desktop and
//!   [`CURSOR_HISTORY`] cursor samples; a full list refuses the new message
//!   (`STATUS_NO_MEMORY`) except that identical consecutive mouse moves are
//!   merged. Nothing is dropped silently except messages whose target window
//!   or thread no longer exists.
use std::collections::VecDeque;

use crate::geometry::{is_visible, WS_EX_TRANSPARENT, WS_MINIMIZE, WS_VISIBLE};
use crate::queue::{
    now_ms, QS_HARDWARE, QS_KEY, QS_MOUSEBUTTON, QS_MOUSEMOVE, QS_POSTMESSAGE, QS_RAWINPUT, QS_HOTKEY,
};
use crate::region::{rect_contains, rect_is_empty};
use crate::server::{Ctx, ObjRef, Rect, UserHandle, Window};
use crate::wire;
use crate::wire::generated as g;

pub const MAX_INPUTS: usize = 4096;
pub const MAX_HW_MSGS: usize = 2048;
pub const MAX_HOTKEYS: usize = 256;
pub const CURSOR_HISTORY: usize = 64;

pub const VK_LBUTTON: u8 = 0x01;
pub const VK_RBUTTON: u8 = 0x02;
pub const VK_MBUTTON: u8 = 0x04;
pub const VK_XBUTTON1: u8 = 0x05;
pub const VK_XBUTTON2: u8 = 0x06;
pub const VK_SHIFT: u8 = 0x10;
pub const VK_CONTROL: u8 = 0x11;
pub const VK_MENU: u8 = 0x12;
pub const VK_LWIN: u8 = 0x5B;
pub const VK_RWIN: u8 = 0x5C;
pub const VK_LSHIFT: u8 = 0xA0;
pub const VK_RSHIFT: u8 = 0xA1;
pub const VK_LCONTROL: u8 = 0xA2;
pub const VK_RCONTROL: u8 = 0xA3;
pub const VK_LMENU: u8 = 0xA4;
pub const VK_RMENU: u8 = 0xA5;
pub const VK_PACKET: u8 = 0xE7;

pub const WM_INPUT_DEVICE_CHANGE: u32 = 0x00FE;
pub const WM_INPUT: u32 = 0x00FF;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MBUTTONDOWN: u32 = 0x0207;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_XBUTTONDOWN: u32 = 0x020B;
pub const WM_XBUTTONUP: u32 = 0x020C;
pub const WM_MOUSEHWHEEL: u32 = 0x020E;
pub const WM_HOTKEY: u32 = 0x0312;

pub const INPUT_MOUSE: u32 = 0;
pub const INPUT_KEYBOARD: u32 = 1;
pub const INPUT_HARDWARE: u32 = 2;

pub const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
pub const KEYEVENTF_KEYUP: u32 = 0x0002;
pub const KEYEVENTF_UNICODE: u32 = 0x0004;

pub const MOUSEEVENTF_MOVE: u32 = 0x0001;
pub const MOUSEEVENTF_ABSOLUTE: u32 = 0x8000;

pub const SEND_HWMSG_INJECTED: u32 = 0x01;

/// `hw_msg_source.device` values.
pub const IMDT_UNAVAILABLE: u32 = 0;
pub const IMDT_KEYBOARD: u32 = 1;
pub const IMDT_MOUSE: u32 = 2;
/// `hw_msg_source.origin` values.
pub const IMO_HARDWARE: u32 = 1;
pub const IMO_INJECTED: u32 = 2;

pub const MOD_ALT: u32 = 1;
pub const MOD_CONTROL: u32 = 2;
pub const MOD_SHIFT: u32 = 4;
pub const MOD_WIN: u32 = 8;

/// Messages with this bit are internal driver messages (`WM_WINE_*`).
const INTERNAL_MESSAGE: u32 = 0x8000_0000;

pub type ThreadKey = (u32, u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HwKind {
    Keyboard,
    Mouse,
    /// A message the driver injected (`INPUT_HARDWARE`), routed by window.
    Custom,
}

/// One entry of an input's hardware message list.
#[derive(Clone, Debug)]
pub struct HwMsg {
    pub id: u32,
    pub kind: HwKind,
    /// Window named by the sender (0 when it named none).
    pub win: UserHandle,
    pub msg: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub x: i32,
    pub y: i32,
    pub time: u32,
    pub info: u64,
    pub flags: u32,
    pub device: u32,
    pub origin: u32,
}

impl HwMsg {
    /// The queue wake bit this message sets on its target thread.
    pub fn queue_bit(&self) -> u32 {
        match self.msg {
            WM_INPUT | WM_INPUT_DEVICE_CHANGE => QS_RAWINPUT,
            WM_MOUSEMOVE => QS_MOUSEMOVE,
            _ => match self.kind {
                HwKind::Keyboard => QS_KEY,
                _ => QS_MOUSEBUTTON,
            },
        }
    }

    pub fn is_internal(&self) -> bool {
        self.msg & INTERNAL_MESSAGE != 0
    }
}

/// State shared by the threads attached to one another (Wine `thread_input`).
pub struct ThreadInput {
    pub shm: (u64, u64),
    pub desktop: usize,
    pub threads: Vec<ThreadKey>,
    pub active: UserHandle,
    pub focus: UserHandle,
    pub capture: UserHandle,
    pub menu_owner: UserHandle,
    pub move_size: UserHandle,
    pub caret: UserHandle,
    pub caret_rect: Rect,
    pub caret_hide: i32,
    pub caret_state: i32,
    pub cursor: UserHandle,
    pub cursor_count: i32,
    pub keystate: [u8; 256],
    /// Set by `set_key_state`; keeps the per-input state from being
    /// overwritten by the desktop state until the next accepted key message.
    pub keystate_lock: bool,
    pub keystate_serial: u64,
    pub msgs: VecDeque<HwMsg>,
}

impl ThreadInput {
    fn new(shm: (u64, u64), desktop: usize, owner: ThreadKey) -> Self {
        Self {
            shm,
            desktop,
            threads: vec![owner],
            active: 0,
            focus: 0,
            capture: 0,
            menu_owner: 0,
            move_size: 0,
            caret: 0,
            caret_rect: [0; 4],
            caret_hide: 1,
            caret_state: 0,
            cursor: 0,
            cursor_count: 0,
            keystate: [0; 256],
            keystate_lock: false,
            keystate_serial: 0,
            msgs: VecDeque::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CursorSample {
    pub x: i32,
    pub y: i32,
    pub time: u32,
    pub info: u64,
}

#[derive(Clone, Debug)]
pub struct Hotkey {
    pub win: UserHandle,
    pub thread: ThreadKey,
    pub id: i32,
    pub flags: u32,
    pub vkey: u32,
}

/// Server-side key auto-repeat (`set_keyboard_repeat`).
pub struct KeyRepeat {
    pub enable: bool,
    pub delay_ms: u32,
    pub period_ms: u32,
    /// The held key message and when its next repeat is due.
    pub held: Option<(HwMsg, u64)>,
}

pub struct DesktopState {
    /// Index into `Ctx::inputs` of the foreground input.
    pub foreground: Option<usize>,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_changed: u32,
    pub clip: Rect,
    /// True while the clip rectangle is the whole virtual screen.
    pub unclipped: bool,
    pub keystate: [u8; 256],
    pub keystate_serial: u64,
    /// shell window, shell listview, progman window, taskman window.
    pub shell: [UserHandle; 4],
    pub hotkeys: Vec<Hotkey>,
    pub hooks: Vec<crate::hook::Hook>,
    pub history: VecDeque<CursorSample>,
    pub repeat: KeyRepeat,
    pub attachments: Vec<(ThreadKey, ThreadKey)>,
    pub last_input_time: u32,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            foreground: None,
            cursor_x: 0,
            cursor_y: 0,
            cursor_changed: 0,
            clip: [0; 4],
            unclipped: true,
            keystate: [0; 256],
            keystate_serial: 1,
            shell: [0; 4],
            hotkeys: Vec::new(),
            hooks: Vec::new(),
            history: VecDeque::new(),
            repeat: KeyRepeat { enable: false, delay_ms: 500, period_ms: 33, held: None },
            attachments: Vec::new(),
            last_input_time: 0,
        }
    }
}

// ----- key state -----

/// Updates the generic Shift/Ctrl/Alt entry from its left and right keys.
fn merge_generic(ks: &mut [u8; 256], vkey: u8) {
    let (generic, left, right) = match vkey {
        VK_LSHIFT | VK_RSHIFT => (VK_SHIFT, VK_LSHIFT, VK_RSHIFT),
        VK_LCONTROL | VK_RCONTROL => (VK_CONTROL, VK_LCONTROL, VK_RCONTROL),
        VK_LMENU | VK_RMENU => (VK_MENU, VK_LMENU, VK_RMENU),
        _ => return,
    };
    let down = (ks[usize::from(left)] | ks[usize::from(right)]) & 0x80;
    ks[usize::from(generic)] = (ks[usize::from(generic)] & !0x80) | down;
}

/// Marks `vkey` pressed. A fresh press flips the toggle bit; the async state
/// also records "pressed since last read" in bit 0x40.
pub fn key_down(ks: &mut [u8; 256], vkey: u8, async_state: bool) {
    let entry = &mut ks[usize::from(vkey)];
    if *entry & 0x80 == 0 {
        *entry ^= 0x01;
    }
    *entry |= 0x80;
    if async_state {
        *entry |= 0x40;
    }
    merge_generic(ks, vkey);
}

pub fn key_up(ks: &mut [u8; 256], vkey: u8) {
    ks[usize::from(vkey)] &= !0x80;
    merge_generic(ks, vkey);
}

/// Applies a keyboard or mouse-button message to a key state array.
pub fn apply_message_to_keystate(ks: &mut [u8; 256], msg: u32, wparam: u64, async_state: bool) -> bool {
    let xbutton = if (wparam >> 16) & 0xFFFF == 2 { VK_XBUTTON2 } else { VK_XBUTTON1 };
    let (vkey, down) = match msg {
        WM_KEYDOWN | WM_SYSKEYDOWN => (wparam as u8, true),
        WM_KEYUP | WM_SYSKEYUP => (wparam as u8, false),
        WM_LBUTTONDOWN => (VK_LBUTTON, true),
        WM_LBUTTONUP => (VK_LBUTTON, false),
        WM_RBUTTONDOWN => (VK_RBUTTON, true),
        WM_RBUTTONUP => (VK_RBUTTON, false),
        WM_MBUTTONDOWN => (VK_MBUTTON, true),
        WM_MBUTTONUP => (VK_MBUTTON, false),
        WM_XBUTTONDOWN => (xbutton, true),
        WM_XBUTTONUP => (xbutton, false),
        _ => return false,
    };
    if down {
        key_down(ks, vkey, async_state);
    } else {
        key_up(ks, vkey);
    }
    true
}

/// `MK_*` flags of a mouse message from a key state.
pub fn mouse_key_flags(ks: &[u8; 256]) -> u64 {
    let down = |vk: u8| ks[usize::from(vk)] & 0x80 != 0;
    let mut flags = 0;
    for (vk, bit) in [
        (VK_LBUTTON, 0x01),
        (VK_RBUTTON, 0x02),
        (VK_SHIFT, 0x04),
        (VK_CONTROL, 0x08),
        (VK_MBUTTON, 0x10),
        (VK_XBUTTON1, 0x20),
        (VK_XBUTTON2, 0x40),
    ] {
        if down(vk) {
            flags |= bit;
        }
    }
    flags
}

/// Modifier mask (`MOD_*`) of a key state, for hotkey matching.
pub fn modifier_mask(ks: &[u8; 256]) -> u32 {
    let down = |vk: u8| ks[usize::from(vk)] & 0x80 != 0;
    let mut mask = 0;
    if down(VK_MENU) {
        mask |= MOD_ALT;
    }
    if down(VK_CONTROL) {
        mask |= MOD_CONTROL;
    }
    if down(VK_SHIFT) {
        mask |= MOD_SHIFT;
    }
    if down(VK_LWIN) || down(VK_RWIN) {
        mask |= MOD_WIN;
    }
    mask
}

pub struct KbdInput {
    pub vkey: u16,
    pub scan: u16,
    pub flags: u32,
    pub time: u32,
    pub info: u64,
}

/// Wine's choice of message, `wParam` and `lParam` for a keyboard event, given
/// the desktop's async key state (which it also updates for the Alt tracking
/// bit, as `queue_keyboard_message` does).
pub fn key_message(ks: &mut [u8; 256], kbd: &KbdInput) -> (u32, u64, u64) {
    let up = kbd.flags & KEYEVENTF_KEYUP != 0;
    let extended = kbd.flags & KEYEVENTF_EXTENDEDKEY != 0;
    let unicode = kbd.flags & KEYEVENTF_UNICODE != 0;
    let mut vkey = kbd.vkey as u8;
    if !unicode {
        vkey = match vkey {
            VK_MENU | VK_LMENU | VK_RMENU => {
                if extended {
                    VK_RMENU
                } else {
                    VK_LMENU
                }
            }
            VK_CONTROL | VK_LCONTROL | VK_RCONTROL => {
                if extended {
                    VK_RCONTROL
                } else {
                    VK_LCONTROL
                }
            }
            VK_SHIFT => {
                if kbd.scan == 0x36 {
                    VK_RSHIFT
                } else {
                    VK_LSHIFT
                }
            }
            other => other,
        };
    }
    let alt = usize::from(VK_MENU);
    let ctrl = usize::from(VK_CONTROL);
    let mut code = if up { WM_KEYUP } else { WM_KEYDOWN };
    match vkey {
        VK_LMENU | VK_RMENU if !unicode => {
            if up {
                // WM_SYSKEYUP only if Alt is still down and nothing else
                // consumed it (bit 0x02 tracks that).
                if ks[alt] & 0x82 == 0x82 {
                    code = WM_SYSKEYUP;
                    ks[alt] &= !0x02;
                }
            } else if ks[ctrl] & 0x80 == 0 {
                code = WM_SYSKEYDOWN;
                ks[alt] |= 0x02;
            }
        }
        VK_LCONTROL | VK_RCONTROL if !unicode => {
            if up && ks[alt] & 0x80 != 0 {
                code = WM_SYSKEYUP;
                ks[alt] &= !0x02;
            }
        }
        _ => {
            if ks[ctrl] & 0x80 == 0 && ks[alt] & 0x80 != 0 {
                code += WM_SYSKEYDOWN - WM_KEYDOWN;
                ks[alt] &= !0x02;
            }
        }
    }
    let (wparam, scan) = if unicode { (u64::from(VK_PACKET), kbd.scan) } else { (u64::from(vkey), kbd.scan & 0xFF) };
    let mut lparam = (u64::from(scan) << 16) | 1;
    if extended && !unicode {
        lparam |= 1 << 24;
    }
    if code == WM_SYSKEYDOWN || code == WM_SYSKEYUP {
        lparam |= 1 << 29;
    }
    if ks[usize::from(vkey)] & 0x80 != 0 || up {
        lparam |= 1 << 30;
    }
    if up {
        lparam |= 1 << 31;
    }
    (code, wparam, lparam)
}

/// The mouse messages produced by a `MOUSEEVENTF_*` mask, in Wine's order,
/// with each message's `wParam` before the key flags are added.
pub fn mouse_events(flags: u32, data: u32) -> Vec<(u32, u64)> {
    const TABLE: [Option<u32>; 13] = [
        Some(WM_MOUSEMOVE),
        Some(WM_LBUTTONDOWN),
        Some(WM_LBUTTONUP),
        Some(WM_RBUTTONDOWN),
        Some(WM_RBUTTONUP),
        Some(WM_MBUTTONDOWN),
        Some(WM_MBUTTONUP),
        Some(WM_XBUTTONDOWN),
        Some(WM_XBUTTONUP),
        None,
        None,
        Some(WM_MOUSEWHEEL),
        Some(WM_MOUSEHWHEEL),
    ];
    let mut out = Vec::new();
    for (bit, msg) in TABLE.iter().enumerate() {
        let Some(msg) = msg else { continue };
        if flags & (1 << bit) == 0 {
            continue;
        }
        let wparam = match *msg {
            WM_XBUTTONDOWN | WM_XBUTTONUP | WM_MOUSEWHEEL | WM_MOUSEHWHEEL => u64::from(data) << 16,
            _ => 0,
        };
        out.push((*msg, wparam));
    }
    out
}

/// Clamps a cursor position to the clip rectangle (an empty clip is none).
pub fn clamp_to_clip(x: i32, y: i32, clip: Rect) -> (i32, i32) {
    if rect_is_empty(clip) {
        return (x, y);
    }
    (x.clamp(clip[0], clip[2] - 1), y.clamp(clip[1], clip[3] - 1))
}

pub struct MouseInput {
    pub x: i32,
    pub y: i32,
    pub data: u32,
    pub flags: u32,
    pub time: u32,
    pub info: u64,
}

// ----- Ctx plumbing -----

fn win_ticks() -> u32 {
    now_ms() as u32
}

impl Ctx {
    /// The desktop index a thread works on, through its process handle table.
    pub fn thread_desktop(&self, key: ThreadKey) -> Option<usize> {
        let handle = self.threads.get(&key)?.desktop;
        match self.processes.get(&key.0)?.handles.get(&handle)? {
            ObjRef::Desktop(index) => Some(*index),
            ObjRef::Winsta(_) => None,
        }
    }

    pub fn input_id(&self, key: ThreadKey) -> Option<usize> {
        self.threads.get(&key)?.input
    }

    pub fn input(&self, id: usize) -> Option<&ThreadInput> {
        self.inputs.get(id)?.as_ref()
    }

    pub fn input_mut(&mut self, id: usize) -> Option<&mut ThreadInput> {
        self.inputs.get_mut(id)?.as_mut()
    }

    /// The cursor position of the desktop a thread works on, or the origin.
    pub fn cursor_pos_for(&self, key: ThreadKey) -> (i32, i32) {
        self.thread_desktop(key)
            .map_or((0, 0), |d| (self.desktops[d].state.cursor_x, self.desktops[d].state.cursor_y))
    }

    /// Creates the queue and input of a thread; a no-op when they exist.
    pub fn ensure_queue(&mut self, key: ThreadKey) -> Result<(), u32> {
        if !self.threads.contains_key(&key) {
            return Err(wire::STATUS_INVALID_HANDLE);
        }
        if self.threads[&key].queue.is_some() {
            return Ok(());
        }
        let desktop = self.thread_desktop(key).ok_or(wire::STATUS_INVALID_HANDLE)?;
        if self.inputs.iter().flatten().count() >= MAX_INPUTS {
            return Err(crate::server::win32_error(crate::server::ERROR_NOT_ENOUGH_MEMORY));
        }
        let queue_shm = self.session.create_object(g::shm::queue_shm::SIZE).ok_or(wire::STATUS_NO_MEMORY)?;
        let Some(input_shm) = self.session.create_object(g::shm::input_shm::SIZE) else {
            self.session.destroy_object(queue_shm.0, g::shm::queue_shm::SIZE);
            return Err(wire::STATUS_NO_MEMORY);
        };
        let input = ThreadInput::new(input_shm, desktop, key);
        let id = match self.inputs.iter().position(Option::is_none) {
            Some(slot) => {
                self.inputs[slot] = Some(input);
                slot
            }
            None => {
                self.inputs.push(Some(input));
                self.inputs.len() - 1
            }
        };
        let count = crate::req_paint::count_paint_windows(self, key);
        let Some(thread) = self.threads.get_mut(&key) else {
            return Err(wire::STATUS_INVALID_HANDLE);
        };
        thread.queue = Some(crate::queue::Queue {
            shm: queue_shm,
            paint_count: count,
            last_get_ms: now_ms(),
            ..crate::queue::Queue::default()
        });
        thread.input = Some(id);
        self.sync_queue_shm_pub(key);
        if count > 0 {
            self.set_queue_bits(key, crate::queue::QS_PAINT);
        }
        self.sync_input_shm(id);
        crate::hook::recount_thread(self, key);
        Ok(())
    }

    pub fn sync_queue_shm_pub(&mut self, key: ThreadKey) {
        self.touch_queue(key);
    }

    /// Allocates a new `ThreadInput` for `owner` on `desktop`.
    pub fn alloc_input(&mut self, desktop: usize, owner: ThreadKey) -> Result<usize, u32> {
        if self.inputs.iter().flatten().count() >= MAX_INPUTS {
            return Err(crate::server::win32_error(crate::server::ERROR_NOT_ENOUGH_MEMORY));
        }
        let shm = self.session.create_object(g::shm::input_shm::SIZE).ok_or(wire::STATUS_NO_MEMORY)?;
        let input = ThreadInput::new(shm, desktop, owner);
        let id = match self.inputs.iter().position(Option::is_none) {
            Some(slot) => {
                self.inputs[slot] = Some(input);
                slot
            }
            None => {
                self.inputs.push(Some(input));
                self.inputs.len() - 1
            }
        };
        self.sync_input_shm(id);
        Ok(id)
    }

    /// Synchronises an input's keystate from its desktop async keystate if
    /// unlocked and stale.
    pub fn sync_input_keystate(&mut self, id: usize) {
        let Some(input) = self.input(id) else { return };
        if input.keystate_lock {
            return;
        }
        let desktop = input.desktop;
        let desktop_serial = self.desktops[desktop].state.keystate_serial;
        if input.keystate_serial == desktop_serial {
            return;
        }
        let async_ks = self.desktops[desktop].state.keystate;
        let Some(input) = self.input_mut(id) else { return };
        for (dst, src) in input.keystate.iter_mut().zip(async_ks.iter()) {
            *dst = *src & 0x81;
        }
        input.keystate_serial = desktop_serial;
        self.sync_input_shm(id);
    }

    /// Republishes an input's fields into its shared object.
    pub fn sync_input_shm(&mut self, id: usize) {
        use g::shm::input_shm as s;
        let Some(input) = self.input(id) else { return };
        let foreground = i32::from(self.desktops[input.desktop].state.foreground == Some(id));
        let (shm, active, focus, capture, menu_owner, move_size) =
            (input.shm.0, input.active, input.focus, input.capture, input.menu_owner, input.move_size);
        let (caret, caret_rect, cursor, cursor_count) = (input.caret, input.caret_rect, input.cursor, input.cursor_count);
        let (keystate, lock, serial) = (input.keystate, i32::from(input.keystate_lock), input.keystate_serial);
        self.session.write_object(shm, |p| {
            p.i32(s::foreground, foreground);
            p.u32(s::active, active);
            p.u32(s::focus, focus);
            p.u32(s::capture, capture);
            p.u32(s::menu_owner, menu_owner);
            p.u32(s::move_size, move_size);
            p.u32(s::caret, caret);
            for (index, value) in caret_rect.iter().enumerate() {
                p.i32(s::caret_rect + index * 4, *value);
            }
            p.u32(s::cursor, cursor);
            p.i32(s::cursor_count, cursor_count);
            p.bytes(s::keystate, &keystate);
            p.i32(s::keystate_lock, lock);
            p.u64(s::keystate_serial, serial);
        });
    }

    /// Republishes a desktop's cursor, clip and async key state.
    pub fn sync_desktop_shm(&mut self, desktop: usize) {
        use g::shm::{desktop_shm as d, shared_cursor as c};
        let state = &self.desktops[desktop].state;
        let (shm, x, y, changed, clip) =
            (self.desktops[desktop].shm.0, state.cursor_x, state.cursor_y, state.cursor_changed, state.clip);
        let (keystate, serial) = (state.keystate, state.keystate_serial);
        self.session.write_object(shm, |p| {
            p.i32(d::cursor + c::x, x);
            p.i32(d::cursor + c::y, y);
            p.u32(d::cursor + c::last_change, changed);
            for (index, value) in clip.iter().enumerate() {
                p.i32(d::cursor + c::clip + index * 4, *value);
            }
            p.bytes(d::keystate, &keystate);
            p.u64(d::keystate_serial, serial);
        });
    }

    /// Moves the desktop cursor, clamped to its clip rectangle.
    pub fn set_cursor_pos(&mut self, desktop: usize, x: i32, y: i32) {
        let state = &mut self.desktops[desktop].state;
        let (x, y) = clamp_to_clip(x, y, state.clip);
        if (state.cursor_x, state.cursor_y) != (x, y) {
            state.cursor_x = x;
            state.cursor_y = y;
        }
        state.cursor_changed = win_ticks();
    }

    /// Sets (or with `None` resets to the virtual screen) the clip rectangle.
    pub fn set_cursor_clip(&mut self, desktop: usize, clip: Option<Rect>) {
        let screen = crate::req_station::virtual_screen(&self.winstations[self.desktops[desktop].winsta].monitors);
        let state = &mut self.desktops[desktop].state;
        match clip.filter(|r| !rect_is_empty(*r)) {
            Some(rect) => {
                // The clip never extends past the virtual screen.
                let bounded = if rect_is_empty(screen) {
                    rect
                } else {
                    let r = crate::region::rect_intersect(rect, screen);
                    if rect_is_empty(r) {
                        screen
                    } else {
                        r
                    }
                };
                state.clip = bounded;
                state.unclipped = bounded == screen;
            }
            None => {
                state.clip = screen;
                state.unclipped = true;
            }
        }
        let (x, y) = clamp_to_clip(state.cursor_x, state.cursor_y, state.clip);
        state.cursor_x = x;
        state.cursor_y = y;
    }

    /// The desktop's virtual screen changed: a clip that covered it follows.
    pub fn desktop_extent_changed(&mut self, desktop: usize) {
        if self.desktops[desktop].state.unclipped {
            self.set_cursor_clip(desktop, None);
            self.sync_desktop_shm(desktop);
        }
    }

    /// The input a thread queue belongs to, with its desktop.
    pub fn input_of_window_thread(&self, win: UserHandle) -> Option<usize> {
        let w = self.windows.get(&win)?;
        self.input_id((w.process, w.thread))
    }

    /// The thread of `win`, when it has a queue.
    pub fn window_queue_key(&self, win: UserHandle) -> Option<ThreadKey> {
        let w = self.windows.get(&win)?;
        let key = (w.process, w.thread);
        self.queue(key).map(|_| key)
    }

    // ----- hardware message queueing -----

    fn alloc_hw_id(&mut self) -> u32 {
        let id = self.next_hw_id;
        self.next_hw_id = self.next_hw_id.checked_add(1).unwrap_or(1);
        id
    }

    /// Queues a keyboard event as `queue_keyboard_message` does.
    pub fn queue_keyboard(&mut self, desktop: usize, win: UserHandle, kbd: &KbdInput, origin: u32) -> Result<(), u32> {
        let time = if kbd.time != 0 { kbd.time } else { win_ticks() };
        let (code, wparam, lparam) = key_message(&mut self.desktops[desktop].state.keystate, kbd);
        let id = self.alloc_hw_id();
        let (x, y) = {
            let s = &self.desktops[desktop].state;
            (s.cursor_x, s.cursor_y)
        };
        let msg = HwMsg {
            id,
            kind: HwKind::Keyboard,
            win,
            msg: code,
            wparam,
            lparam,
            x,
            y,
            time,
            info: kbd.info,
            flags: kbd.flags,
            device: IMDT_KEYBOARD,
            origin,
        };
        self.queue_hw_message(desktop, msg)
    }

    /// Queues the messages of a mouse event as `queue_mouse_message` does.
    pub fn queue_mouse(&mut self, desktop: usize, win: UserHandle, input: &MouseInput, origin: u32) -> Result<(), u32> {
        let now = win_ticks();
        self.desktops[desktop].state.cursor_changed = now;
        let time = if input.time != 0 { input.time } else { now };
        let mut flags = input.flags;
        let (cx, cy) = (self.desktops[desktop].state.cursor_x, self.desktops[desktop].state.cursor_y);
        let (x, y) = if flags & MOUSEEVENTF_MOVE != 0 {
            if flags & MOUSEEVENTF_ABSOLUTE != 0 {
                // A button event at the unchanged position carries no move.
                if flags & !(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE) != 0 && input.x == cx && input.y == cy {
                    flags &= !MOUSEEVENTF_MOVE;
                }
                (input.x, input.y)
            } else {
                (cx.saturating_add(input.x), cy.saturating_add(input.y))
            }
        } else {
            (cx, cy)
        };
        self.set_cursor_pos(desktop, x, y);
        let (x, y) = (self.desktops[desktop].state.cursor_x, self.desktops[desktop].state.cursor_y);
        if flags & MOUSEEVENTF_MOVE != 0 {
            let history = &mut self.desktops[desktop].state.history;
            history.push_front(CursorSample { x, y, time, info: input.info });
            history.truncate(CURSOR_HISTORY);
        }
        let mut result = Ok(());
        for (msg, wparam) in mouse_events(flags, input.data) {
            let id = self.alloc_hw_id();
            let hw = HwMsg {
                id,
                kind: HwKind::Mouse,
                win,
                msg,
                wparam,
                lparam: 0,
                x,
                y,
                time,
                info: input.info,
                flags: input.flags,
                device: IMDT_MOUSE,
                origin,
            };
            if let Err(status) = self.queue_hw_message(desktop, hw) {
                result = Err(status);
            }
        }
        self.sync_desktop_shm(desktop);
        result
    }

    /// Queues a driver-injected message (`INPUT_HARDWARE`).
    pub fn queue_custom(&mut self, desktop: usize, win: UserHandle, msg: u32, wparam: u64, lparam: u64, origin: u32) -> Result<(), u32> {
        let id = self.alloc_hw_id();
        let (x, y) = {
            let s = &self.desktops[desktop].state;
            (s.cursor_x, s.cursor_y)
        };
        let hw = HwMsg {
            id,
            kind: HwKind::Custom,
            win,
            msg,
            wparam,
            lparam,
            x,
            y,
            time: win_ticks(),
            info: 0,
            flags: 0,
            device: IMDT_UNAVAILABLE,
            origin,
        };
        self.queue_hw_message(desktop, hw)
    }

    /// Updates the async key state, handles hotkeys and appends the message to
    /// the input of the thread that owns its target window.
    fn queue_hw_message(&mut self, desktop: usize, mut msg: HwMsg) -> Result<(), u32> {
        let (changed, down, mk) = {
            let state = &mut self.desktops[desktop].state;
            state.last_input_time = msg.time;
            let changed = apply_message_to_keystate(&mut state.keystate, msg.msg, msg.wparam, true);
            if changed {
                state.keystate_serial += 1;
            }
            let mk = if msg.kind == HwKind::Mouse { mouse_key_flags(&state.keystate) } else { 0 };
            (changed, matches!(msg.msg, WM_KEYDOWN | WM_SYSKEYDOWN), mk)
        };
        msg.wparam |= mk;
        if changed {
            self.sync_desktop_shm(desktop);
        }
        if msg.kind == HwKind::Keyboard {
            if down && self.try_hotkey(desktop, &msg) {
                return Ok(());
            }
            self.arm_key_repeat(desktop, &msg);
        }
        let foreground = self.desktops[desktop].state.foreground;
        let Some((_, _, key)) = find_hw_target(self, desktop, foreground, &msg) else {
            return Ok(());
        };
        let Some(input_id) = self.input_id(key) else { return Ok(()) };
        let bit = msg.queue_bit();
        let internal = msg.is_internal();
        let Some(input) = self.input_mut(input_id) else {
            return Ok(());
        };
        if msg.msg == WM_MOUSEMOVE {
            // Merge identical consecutive moves into the newest position.
            if let Some(last) = input.msgs.back_mut() {
                if last.kind == HwKind::Mouse && last.msg == WM_MOUSEMOVE && last.wparam == msg.wparam && last.win == msg.win {
                    (last.x, last.y, last.time) = (msg.x, msg.y, msg.time);
                    return Ok(());
                }
            }
        }
        if input.msgs.len() >= MAX_HW_MSGS {
            return Err(wire::STATUS_NO_MEMORY);
        }
        input.msgs.push_back(msg);
        if internal {
            self.set_internal_bits(key, QS_HARDWARE, true);
        }
        self.set_queue_bits(key, bit);
        Ok(())
    }

    /// Posts `WM_HOTKEY` instead of the key message when a hotkey matches.
    fn try_hotkey(&mut self, desktop: usize, msg: &HwMsg) -> bool {
        let state = &self.desktops[desktop].state;
        let mods = modifier_mask(&state.keystate);
        let vkey = msg.wparam as u32;
        let Some(hotkey) = state.hotkeys.iter().find(|h| h.vkey == vkey && h.flags & 0xF == mods).cloned() else {
            return false;
        };
        let lparam = u64::from(mods) | (u64::from(vkey) << 16);
        let target = if hotkey.win != 0 { self.window_queue_key(hotkey.win) } else { Some(hotkey.thread) };
        let Some(key) = target else { return false };
        if self.queue(key).is_none() {
            return false;
        }
        let (x, y) = self.cursor_pos_for(key);
        let hmsg = crate::queue::Msg {
            win: hotkey.win,
            msg: WM_HOTKEY,
            wparam: hotkey.id as u32 as u64,
            lparam,
            kind: crate::queue::MSG_POSTED,
            x,
            y,
            time: win_ticks(),
            data: Vec::new(),
        };
        let Some(queue) = self.queue_mut(key) else {
            return false;
        };
        if queue.posted.len() >= crate::queue::MAX_POSTED {
            return false;
        }
        queue.posted.push_back(hmsg);
        self.set_queue_bits(key, QS_POSTMESSAGE | crate::queue::QS_ALLPOSTMESSAGE | QS_HOTKEY);
        true
    }

    fn arm_key_repeat(&mut self, desktop: usize, msg: &HwMsg) {
        let repeat = &mut self.desktops[desktop].state.repeat;
        if !repeat.enable {
            repeat.held = None;
            return;
        }
        match msg.msg {
            WM_KEYDOWN | WM_SYSKEYDOWN if msg.lparam & (1 << 30) == 0 && msg.wparam != u64::from(VK_PACKET) => {
                repeat.held = Some((msg.clone(), now_ms() + u64::from(repeat.delay_ms)));
            }
            WM_KEYUP | WM_SYSKEYUP => {
                if repeat.held.as_ref().is_some_and(|(held, _)| held.wparam == msg.wparam) {
                    repeat.held = None;
                }
            }
            _ => {}
        }
    }

    /// Emits the auto-repeat of a held key whose time has come.
    pub fn fire_key_repeats(&mut self, now: u64) {
        for desktop in 0..self.desktops.len() {
            let due = match &self.desktops[desktop].state.repeat.held {
                Some((_, at)) if *at <= now => true,
                _ => false,
            };
            if !due {
                continue;
            }
            let period = u64::from(self.desktops[desktop].state.repeat.period_ms.max(1));
            let Some((mut msg, at)) = self.desktops[desktop].state.repeat.held.take() else { continue };
            msg.id = self.alloc_hw_id();
            msg.time = win_ticks();
            msg.lparam |= 1 << 30;
            let next = at + period;
            self.desktops[desktop].state.repeat.held = Some((msg.clone(), next));
            let foreground = self.desktops[desktop].state.foreground;
            if find_hw_target(self, desktop, foreground, &msg).is_none() {
                continue;
            }
            // Replays only the routing; the async key state already holds the key.
            let _ = self.queue_routed(desktop, msg);
        }
    }

    /// Appends an already-built message to its target thread's input.
    fn queue_routed(&mut self, desktop: usize, msg: HwMsg) -> Result<(), u32> {
        let foreground = self.desktops[desktop].state.foreground;
        let Some((_, _, key)) = find_hw_target(self, desktop, foreground, &msg) else { return Ok(()) };
        let Some(input_id) = self.input_id(key) else { return Ok(()) };
        let bit = msg.queue_bit();
        let Some(input) = self.input_mut(input_id) else {
            return Ok(());
        };
        if input.msgs.len() >= MAX_HW_MSGS {
            return Err(wire::STATUS_NO_MEMORY);
        }
        input.msgs.push_back(msg);
        self.set_queue_bits(key, bit);
        Ok(())
    }

    /// Milliseconds until the next held-key repeat, if any is armed.
    pub fn next_repeat_ms(&self, now: u64) -> Option<u64> {
        self.desktops
            .iter()
            .filter_map(|d| d.state.repeat.held.as_ref())
            .map(|(_, at)| at.saturating_sub(now))
            .min()
    }

    /// Removes an accepted hardware message and applies it to the thread's
    /// own key state (`GetKeyState` shows the state as of the message).
    pub fn accept_hardware(&mut self, key: ThreadKey, hw_id: u32) -> bool {
        let Some(id) = self.input_id(key) else { return false };
        let Some(desktop) = self.inputs.get(id).and_then(Option::as_ref).map(|i| i.desktop) else {
            return false;
        };
        let desktop_serial = self.desktops[desktop].state.keystate_serial;
        let Some(input) = self.input_mut(id) else { return false };
        let Some(position) = input.msgs.iter().position(|m| m.id == hw_id) else { return false };
        let Some(msg) = input.msgs.remove(position) else { return false };
        apply_message_to_keystate(&mut input.keystate, msg.msg, msg.wparam, false);
        if msg.kind != HwKind::Custom {
            input.keystate_lock = false;
            input.keystate_serial = desktop_serial;
        }
        let empty = input.msgs.is_empty();
        let internal_left = input.msgs.iter().any(HwMsg::is_internal);
        self.sync_input_shm(id);
        if empty {
            self.clear_queue_bits(key, QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_RAWINPUT);
        }
        if !internal_left {
            self.set_internal_bits(key, QS_HARDWARE, false);
        }
        true
    }
}

/// Resolves the window, message code and thread a hardware message is for,
/// under `input` (the foreground input at queue time, the reader's own input
/// at retrieval time).
pub fn find_hw_target(ctx: &Ctx, desktop: usize, input: Option<usize>, msg: &HwMsg) -> Option<(UserHandle, u32, ThreadKey)> {
    let state = input.and_then(|id| ctx.input(id));
    let mut code = msg.msg;
    let win = match msg.kind {
        HwKind::Keyboard => {
            let state = state?;
            if state.focus != 0 {
                state.focus
            } else if state.active != 0 {
                if code < WM_SYSKEYDOWN {
                    code += WM_SYSKEYDOWN - WM_KEYDOWN;
                }
                state.active
            } else {
                return None;
            }
        }
        HwKind::Mouse => match state.map(|s| s.capture).filter(|&c| c != 0) {
            Some(capture) => capture,
            None if msg.win != 0 && is_visible(ctx, msg.win) && !is_transparent(ctx, msg.win) => msg.win,
            None => shallow_window_from_point(ctx, desktop, msg.x, msg.y)?,
        },
        HwKind::Custom => {
            if msg.win != 0 {
                msg.win
            } else {
                state?.focus
            }
        }
    };
    let window = ctx.windows.get(&win)?;
    if window.thread == 0 {
        return None;
    }
    Some((win, code, (window.process, window.thread)))
}

fn is_transparent(ctx: &Ctx, win: UserHandle) -> bool {
    ctx.windows.get(&win).is_some_and(|w| w.ex_style & WS_EX_TRANSPARENT != 0)
}

/// The top-level window of `desktop` under a screen point: the topmost visible
/// non-transparent child of the desktop window that contains it.
pub fn shallow_window_from_point(ctx: &Ctx, desktop: usize, x: i32, y: i32) -> Option<UserHandle> {
    let top = ctx.windows.get(&ctx.desktops[desktop].top_window)?;
    top.children.iter().copied().find(|child| {
        ctx.windows.get(child).is_some_and(|w| {
            w.style & WS_VISIBLE != 0
                && w.style & WS_MINIMIZE == 0
                && w.ex_style & WS_EX_TRANSPARENT == 0
                && rect_contains(w.window_rect, x, y)
                && w.paint.shape.as_ref().is_none_or(|shape| shape.contains(x - w.window_rect[0], y - w.window_rect[1]))
        })
    })
}

// ----- teardown -----

/// A thread's connection closed: leaves its input, hotkeys, hooks, clipboard.
pub fn thread_gone(ctx: &mut Ctx, key: ThreadKey) {
    if let Some(id) = ctx.threads.get(&key).and_then(|t| t.input) {
        leave_input(ctx, id, key);
    }
    for desktop in &mut ctx.desktops {
        desktop.state.hotkeys.retain(|h| h.thread != key);
        desktop.state.attachments.retain(|&(a, b)| a != key && b != key);
    }
    crate::hook::thread_gone(ctx, key);
    crate::clipboard::thread_gone(ctx, key);
    if let Some(thread) = ctx.threads.get_mut(&key) {
        if let Some(queue) = thread.queue.take() {
            ctx.session.destroy_object(queue.shm.0, g::shm::queue_shm::SIZE);
        }
        thread.input = None;
    }
}

/// Removes `key` from an input; the last thread frees it.
pub(crate) fn leave_input(ctx: &mut Ctx, id: usize, key: ThreadKey) {
    let Some(input) = ctx.input_mut(id) else { return };
    input.threads.retain(|k| *k != key);
    if !input.threads.is_empty() {
        return;
    }
    let desktop = input.desktop;
    let shm = input.shm;
    if ctx.desktops[desktop].state.foreground == Some(id) {
        ctx.desktops[desktop].state.foreground = None;
    }
    ctx.session.destroy_object(shm.0, g::shm::input_shm::SIZE);
    ctx.inputs[id] = None;
}

/// Clears every reference to a destroyed window.
pub fn window_gone(ctx: &mut Ctx, window: &Window) {
    let handle = window.handle;
    for id in 0..ctx.inputs.len() {
        let Some(input) = ctx.inputs[id].as_mut() else { continue };
        let mut changed = false;
        for field in [
            &mut input.active,
            &mut input.focus,
            &mut input.capture,
            &mut input.menu_owner,
            &mut input.move_size,
        ] {
            if *field == handle {
                *field = 0;
                changed = true;
            }
        }
        if input.caret == handle {
            input.caret = 0;
            input.caret_rect = [0; 4];
            changed = true;
        }
        if changed {
            ctx.sync_input_shm(id);
        }
    }
    for desktop in &mut ctx.desktops {
        desktop.state.hotkeys.retain(|h| h.win != handle);
        for slot in &mut desktop.state.shell {
            if *slot == handle {
                *slot = 0;
            }
        }
    }
    let key = (window.process, window.thread);
    if let Some(queue) = ctx.queue_mut(key) {
        queue.timers.retain(|t| t.win != handle);
        queue.posted.retain(|m| m.win != handle);
        ctx.reconcile_timer_readiness(key, now_ms());
    }
    crate::clipboard::window_gone(ctx, handle);
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::geometry::tests::tree;

    /// `tree()` plus a desktop, a process/thread with a queue, and window
    /// ownership: windows 0x22 and 0x24 belong to thread (1, 1).
    pub fn gui() -> (Ctx, ThreadKey) {
        let mut ctx = tree();
        ctx.winstations.push(crate::server::Winstation {
            name: Vec::new(),
            flags: 0,
            desktops: vec![0],
            monitors: Vec::new(),
            monitor_serial: 1,
            clipboard: Default::default(),
            input_desktop: None,
        });
        let shm = ctx.session.create_object(g::shm::desktop_shm::SIZE).unwrap();
        ctx.desktops.push(crate::server::Desktop {
            name: Vec::new(),
            winsta: 0,
            flags: 0,
            top_window: 0x20,
            msg_window: 0,
            shm,
            state: DesktopState::default(),
        });
        ctx.thread_attached(1, 1);
        let handle = ctx.processes.get_mut(&1).unwrap().alloc_handle(ObjRef::Desktop(0)).unwrap();
        ctx.threads.get_mut(&(1, 1)).unwrap().desktop = handle;
        ctx.ensure_queue((1, 1)).unwrap();
        (ctx, (1, 1))
    }

    fn kbd(vkey: u16, flags: u32) -> KbdInput {
        KbdInput { vkey, scan: 0x1e, flags, time: 0, info: 0 }
    }

    #[test]
    fn key_down_toggles_and_up_clears() {
        let mut ks = [0u8; 256];
        key_down(&mut ks, 0x41, true);
        assert_eq!(ks[0x41], 0xC1);
        key_up(&mut ks, 0x41);
        assert_eq!(ks[0x41] & 0x80, 0);
        key_down(&mut ks, 0x41, false);
        assert_eq!(ks[0x41] & 0x81, 0x80, "second press toggles back");
    }

    #[test]
    fn left_and_right_shift_feed_the_generic_key() {
        let mut ks = [0u8; 256];
        key_down(&mut ks, VK_LSHIFT, false);
        assert!(ks[usize::from(VK_SHIFT)] & 0x80 != 0);
        key_down(&mut ks, VK_RSHIFT, false);
        key_up(&mut ks, VK_LSHIFT);
        assert!(ks[usize::from(VK_SHIFT)] & 0x80 != 0, "right shift still down");
        key_up(&mut ks, VK_RSHIFT);
        assert_eq!(ks[usize::from(VK_SHIFT)] & 0x80, 0);
    }

    #[test]
    fn plain_key_messages_and_lparam_bits() {
        let mut ks = [0u8; 256];
        let (code, w, l) = key_message(&mut ks, &kbd(0x41, 0));
        assert_eq!((code, w), (WM_KEYDOWN, 0x41));
        assert_eq!(l, (0x1e << 16) | 1);
        key_down(&mut ks, 0x41, true);
        let (code, _, l) = key_message(&mut ks, &kbd(0x41, 0));
        assert_eq!(code, WM_KEYDOWN);
        assert!(l & (1 << 30) != 0, "key was already down");
        let (code, _, l) = key_message(&mut ks, &kbd(0x41, KEYEVENTF_KEYUP));
        assert_eq!(code, WM_KEYUP);
        assert!(l & (1 << 31) != 0 && l & (1 << 30) != 0);
        let (_, _, l) = key_message(&mut [0u8; 256], &kbd(0x25, KEYEVENTF_EXTENDEDKEY));
        assert!(l & (1 << 24) != 0);
    }

    #[test]
    fn alt_makes_syskeys_but_ctrl_alt_does_not() {
        let mut ks = [0u8; 256];
        let (code, w, _) = key_message(&mut ks, &kbd(u16::from(VK_MENU), 0));
        assert_eq!((code, w), (WM_SYSKEYDOWN, u64::from(VK_LMENU)));
        key_down(&mut ks, VK_LMENU, true);
        let (code, _, l) = key_message(&mut ks, &kbd(0x41, 0));
        assert_eq!(code, WM_SYSKEYDOWN);
        assert!(l & (1 << 29) != 0);
        // Alt up right after another key was consumed: plain keyup.
        let (code, _, _) = key_message(&mut ks, &kbd(u16::from(VK_MENU), KEYEVENTF_KEYUP));
        assert_eq!(code, WM_KEYUP);

        let mut ks = [0u8; 256];
        key_down(&mut ks, VK_LCONTROL, true);
        key_down(&mut ks, VK_LMENU, true);
        let (code, _, _) = key_message(&mut ks, &kbd(0x41, 0));
        assert_eq!(code, WM_KEYDOWN);
    }

    #[test]
    fn unicode_events_become_vk_packet() {
        let mut ks = [0u8; 256];
        let input = KbdInput { vkey: 0, scan: 0xD55C, flags: KEYEVENTF_UNICODE, time: 0, info: 0 };
        let (code, w, l) = key_message(&mut ks, &input);
        assert_eq!((code, w), (WM_KEYDOWN, u64::from(VK_PACKET)));
        assert_eq!((l >> 16) & 0xFFFF, 0xD55C);
    }

    #[test]
    fn mouse_flags_map_to_messages_in_wine_order() {
        let events = mouse_events(0x0001 | 0x0002 | 0x0800, 120);
        assert_eq!(
            events,
            vec![(WM_MOUSEMOVE, 0), (WM_LBUTTONDOWN, 0), (WM_MOUSEWHEEL, 120 << 16)]
        );
        assert_eq!(mouse_events(0x0080, 2), vec![(WM_XBUTTONDOWN, 2 << 16)]);
        assert!(mouse_events(0x0200 | 0x0400, 0).is_empty());
    }

    #[test]
    fn mouse_key_flags_follow_the_key_state() {
        let mut ks = [0u8; 256];
        key_down(&mut ks, VK_LBUTTON, false);
        key_down(&mut ks, VK_SHIFT, false);
        assert_eq!(mouse_key_flags(&ks), 0x05);
        apply_message_to_keystate(&mut ks, WM_LBUTTONUP, 0, false);
        assert_eq!(mouse_key_flags(&ks), 0x04);
        apply_message_to_keystate(&mut ks, WM_XBUTTONDOWN, 2 << 16, false);
        assert_eq!(mouse_key_flags(&ks) & 0x40, 0x40);
    }

    #[test]
    fn clip_clamps_and_empty_clip_is_none() {
        assert_eq!(clamp_to_clip(50, 50, [0, 0, 10, 10]), (9, 9));
        assert_eq!(clamp_to_clip(-5, 3, [0, 0, 10, 10]), (0, 3));
        assert_eq!(clamp_to_clip(50, 50, [0; 4]), (50, 50));
    }

    #[test]
    fn queue_creation_publishes_input_and_counts() {
        let (ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        assert_eq!(ctx.input(id).unwrap().desktop, 0);
        assert!(ctx.queue(key).is_some());
    }

    #[test]
    fn shallow_hit_test_picks_topmost_visible_toplevel() {
        let (mut ctx, _) = gui();
        let mut other = Window::for_test(0x26, 0x20);
        other.window_rect = [200, 100, 800, 700];
        ctx.windows.insert(0x26, other);
        ctx.windows.get_mut(&0x20).unwrap().children = vec![0x26, 0x22];
        assert_eq!(shallow_window_from_point(&ctx, 0, 300, 200), Some(0x26));
        assert_eq!(shallow_window_from_point(&ctx, 0, 150, 60), Some(0x22));
        assert_eq!(shallow_window_from_point(&ctx, 0, 900, 900), None);
        ctx.windows.get_mut(&0x26).unwrap().ex_style |= WS_EX_TRANSPARENT;
        assert_eq!(shallow_window_from_point(&ctx, 0, 300, 200), Some(0x22));
        ctx.windows.get_mut(&0x22).unwrap().style &= !WS_VISIBLE;
        assert_eq!(shallow_window_from_point(&ctx, 0, 300, 200), None);
    }

    #[test]
    fn shape_region_limits_hit_testing() {
        let (mut ctx, _) = gui();
        ctx.windows.get_mut(&0x22).unwrap().paint.shape =
            Some(crate::region::Region::from_rect([0, 0, 50, 50]));
        assert_eq!(shallow_window_from_point(&ctx, 0, 120, 70), Some(0x22));
        assert_eq!(shallow_window_from_point(&ctx, 0, 300, 300), None);
    }

    #[test]
    fn keyboard_goes_to_focus_or_active_as_syskey() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        let msg = HwMsg {
            id: 1,
            kind: HwKind::Keyboard,
            win: 0,
            msg: WM_KEYDOWN,
            wparam: 0x41,
            lparam: 1,
            x: 0,
            y: 0,
            time: 1,
            info: 0,
            flags: 0,
            device: IMDT_KEYBOARD,
            origin: IMO_HARDWARE,
        };
        assert!(find_hw_target(&ctx, 0, Some(id), &msg).is_none(), "no focus and no active");
        ctx.input_mut(id).unwrap().active = 0x22;
        let (win, code, _) = find_hw_target(&ctx, 0, Some(id), &msg).unwrap();
        assert_eq!((win, code), (0x22, WM_SYSKEYDOWN));
        ctx.input_mut(id).unwrap().focus = 0x24;
        let (win, code, thread) = find_hw_target(&ctx, 0, Some(id), &msg).unwrap();
        assert_eq!((win, code, thread), (0x24, WM_KEYDOWN, key));
    }

    #[test]
    fn mouse_routes_by_capture_then_named_window_then_point() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        let mut msg = HwMsg {
            id: 1,
            kind: HwKind::Mouse,
            win: 0,
            msg: WM_MOUSEMOVE,
            wparam: 0,
            lparam: 0,
            x: 150,
            y: 60,
            time: 1,
            info: 0,
            flags: 0,
            device: IMDT_MOUSE,
            origin: IMO_HARDWARE,
        };
        assert_eq!(find_hw_target(&ctx, 0, Some(id), &msg).unwrap().0, 0x22);
        msg.win = 0x24;
        assert_eq!(find_hw_target(&ctx, 0, Some(id), &msg).unwrap().0, 0x24);
        ctx.windows.get_mut(&0x24).unwrap().ex_style |= WS_EX_TRANSPARENT;
        assert_eq!(find_hw_target(&ctx, 0, Some(id), &msg).unwrap().0, 0x22);
        ctx.input_mut(id).unwrap().capture = 0x24;
        assert_eq!(find_hw_target(&ctx, 0, Some(id), &msg).unwrap().0, 0x24);
        msg.x = 5000;
        ctx.input_mut(id).unwrap().capture = 0;
        msg.win = 0;
        assert!(find_hw_target(&ctx, 0, Some(id), &msg).is_none());
    }

    #[test]
    fn queued_keyboard_message_reaches_the_focus_thread_and_accept_removes_it() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;
        ctx.queue_keyboard(0, 0, &kbd(0x41, 0), IMO_HARDWARE).unwrap();
        let queue = ctx.queue(key).unwrap();
        assert!(queue.wake_bits & QS_KEY != 0);
        assert_eq!(ctx.input(id).unwrap().msgs.len(), 1);
        // The async state moved at queue time, the per-input state at accept.
        assert!(ctx.desktops[0].state.keystate[0x41] & 0x80 != 0);
        assert_eq!(ctx.input(id).unwrap().keystate[0x41] & 0x80, 0);
        let hw_id = ctx.input(id).unwrap().msgs[0].id;
        assert!(ctx.accept_hardware(key, hw_id));
        assert!(ctx.input(id).unwrap().msgs.is_empty());
        assert!(ctx.input(id).unwrap().keystate[0x41] & 0x80 != 0);
        assert_eq!(ctx.queue(key).unwrap().wake_bits & QS_KEY, 0);
        assert!(!ctx.accept_hardware(key, hw_id), "second accept finds nothing");
    }

    #[test]
    fn mouse_event_updates_cursor_and_merges_moves() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        let input = MouseInput { x: 150, y: 60, data: 0, flags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE, time: 0, info: 0 };
        ctx.queue_mouse(0, 0x22, &input, IMO_HARDWARE).unwrap();
        let input2 = MouseInput { x: 160, y: 70, ..input };
        ctx.queue_mouse(0, 0x22, &input2, IMO_HARDWARE).unwrap();
        assert_eq!((ctx.desktops[0].state.cursor_x, ctx.desktops[0].state.cursor_y), (160, 70));
        assert_eq!(ctx.input(id).unwrap().msgs.len(), 1, "identical moves merge");
        assert_eq!((ctx.input(id).unwrap().msgs[0].x, ctx.input(id).unwrap().msgs[0].y), (160, 70));
        assert_eq!(ctx.desktops[0].state.history.len(), 2);
        // A click carries the button state in wParam.
        let click = MouseInput { x: 160, y: 70, data: 0, flags: 0x0002 | MOUSEEVENTF_ABSOLUTE, time: 0, info: 0 };
        ctx.queue_mouse(0, 0x22, &click, IMO_HARDWARE).unwrap();
        let last = ctx.input(id).unwrap().msgs.back().unwrap().clone();
        assert_eq!((last.msg, last.wparam & 0xFF), (WM_LBUTTONDOWN, 1));
        assert!(ctx.queue(key).unwrap().wake_bits & QS_MOUSEBUTTON != 0);
    }

    #[test]
    fn hardware_list_is_bounded() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;
        for _ in 0..MAX_HW_MSGS {
            ctx.queue_keyboard(0, 0, &kbd(0x41, 0), IMO_HARDWARE).unwrap();
        }
        assert_eq!(ctx.queue_keyboard(0, 0, &kbd(0x41, 0), IMO_HARDWARE), Err(wire::STATUS_NO_MEMORY));
        assert_eq!(ctx.input(id).unwrap().msgs.len(), MAX_HW_MSGS);
    }

    #[test]
    fn hotkey_replaces_the_key_message_with_wm_hotkey() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;
        ctx.desktops[0].state.hotkeys.push(Hotkey { win: 0x22, thread: key, id: 7, flags: MOD_CONTROL, vkey: 0x41 });
        key_down(&mut ctx.desktops[0].state.keystate, VK_LCONTROL, true);
        ctx.queue_keyboard(0, 0, &kbd(0x41, 0), IMO_HARDWARE).unwrap();
        assert!(ctx.input(id).unwrap().msgs.is_empty());
        let posted = &ctx.queue(key).unwrap().posted;
        assert_eq!((posted[0].msg, posted[0].wparam), (WM_HOTKEY, 7));
        assert_eq!(posted[0].lparam, u64::from(MOD_CONTROL) | (0x41 << 16));
    }

    #[test]
    fn destroying_a_window_clears_input_references() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        {
            let input = ctx.input_mut(id).unwrap();
            input.focus = 0x24;
            input.active = 0x22;
            input.capture = 0x24;
        }
        let gone = ctx.windows.remove(&0x24).unwrap();
        window_gone(&mut ctx, &gone);
        let input = ctx.input(id).unwrap();
        assert_eq!((input.focus, input.active, input.capture), (0, 0x22, 0));
    }

    #[test]
    fn key_repeat_arms_only_when_enabled_and_only_for_fresh_presses() {
        let (mut ctx, key) = gui();
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;
        ctx.queue_keyboard(0, 0, &kbd(0x41, 0), IMO_HARDWARE).unwrap();
        assert!(ctx.desktops[0].state.repeat.held.is_none(), "disabled by default");
        ctx.desktops[0].state.repeat.enable = true;
        ctx.desktops[0].state.repeat.delay_ms = 0;
        ctx.queue_keyboard(0, 0, &kbd(0x42, 0), IMO_HARDWARE).unwrap();
        assert!(ctx.desktops[0].state.repeat.held.is_some());
        ctx.fire_key_repeats(now_ms() + 1);
        let last = ctx.input(id).unwrap().msgs.back().unwrap().clone();
        assert!(last.lparam & (1 << 30) != 0, "repeat carries the previous-state bit");
        ctx.queue_keyboard(0, 0, &kbd(0x42, KEYEVENTF_KEYUP), IMO_HARDWARE).unwrap();
        assert!(ctx.desktops[0].state.repeat.held.is_none());
    }
}
