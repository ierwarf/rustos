//! Input, focus, activation, capture, caret, cursor, key state, hotkeys, and
//! hardware input request handlers.
use crate::handlers::Caller;
use crate::input::{
    leave_input, Hotkey, KbdInput, MouseInput, ThreadKey, IMO_HARDWARE, IMO_INJECTED,
    INPUT_HARDWARE, INPUT_KEYBOARD, INPUT_MOUSE, MAX_HOTKEYS, SEND_HWMSG_INJECTED,
};
use crate::queue::{now_ms, QS_HARDWARE, QS_KEY, QS_MOUSEBUTTON, QS_MOUSEMOVE, QS_RAWINPUT};
use crate::server::{
    win32_error, Ctx, ObjRef, Rect, UserHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_THREAD_ID, ERROR_INVALID_WINDOW_HANDLE, ERROR_NOT_ENOUGH_MEMORY,
};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

const ERROR_HOTKEY_ALREADY_REGISTERED: u32 = 1409;
const ERROR_HOTKEY_NOT_REGISTERED: u32 = 1419;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;

const CAPTURE_MENU: u32 = 0x01;
const CAPTURE_MOVESIZE: u32 = 0x02;

const SET_CARET_POS: u32 = 0x01;
const SET_CARET_HIDE: u32 = 0x02;
const SET_CARET_STATE: u32 = 0x04;

const CARET_STATE_OFF: u32 = 0;
const CARET_STATE_ON: u32 = 1;
const CARET_STATE_TOGGLE: u32 = 2;
const CARET_STATE_ON_IF_MOVED: u32 = 3;

const SET_CURSOR_HANDLE: u32 = 0x01;
const SET_CURSOR_COUNT: u32 = 0x02;
const SET_CURSOR_POS: u32 = 0x04;
const SET_CURSOR_CLIP: u32 = 0x08;
const SET_CURSOR_NOCLIP: u32 = 0x10;

const SET_DESKTOP_SHELL_WINDOWS: u32 = 0x01;
const SET_DESKTOP_PROGMAN_WINDOW: u32 = 0x02;
const SET_DESKTOP_TASKMAN_WINDOW: u32 = 0x04;

fn key(caller: Caller) -> ThreadKey {
    (caller.pid, caller.tid)
}

fn invalid_window() -> Reply {
    Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE))
}

fn rect_at(request: &Request<'_>, at: usize) -> Rect {
    [0, 4, 8, 12].map(|off| request.u32_at(at + off) as i32)
}

fn set_rect(reply: &mut Reply, at: usize, rect: Rect) {
    for (index, value) in rect.iter().enumerate() {
        reply.set_u32(at + index * 4, *value as u32);
    }
}

fn caller_winsta(ctx: &Ctx, caller: Caller) -> Option<usize> {
    let process = ctx.processes.get(&caller.pid)?;
    match process.handles.get(&process.winsta)? {
        ObjRef::Winsta(index) => Some(*index),
        ObjRef::Desktop(_) => None,
    }
}

/// Ensures `handle` belongs to `input_id` when non-zero.
fn check_input_window(ctx: &Ctx, input_id: usize, handle: UserHandle) -> Result<(), u32> {
    if handle == 0 {
        return Ok(());
    }
    if !ctx.windows.contains_key(&handle) {
        return Err(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    }
    if ctx.input_of_window_thread(handle) != Some(input_id) {
        return Err(win32_error(ERROR_ACCESS_DENIED));
    }
    Ok(())
}

pub fn get_thread_input(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_thread_input as f;
    let tid = request.u32_at(f::req::tid);
    let shm = if tid == 0 {
        ctx.thread_desktop(key(caller))
            .and_then(|d| ctx.desktops[d].state.foreground)
            .and_then(|id| ctx.input(id))
            .map(|input| input.shm)
    } else {
        ctx.thread_by_tid(tid)
            .and_then(|t| ctx.input_id(t))
            .and_then(|id| ctx.input(id))
            .map(|input| input.shm)
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if let Some((offset, id)) = shm {
        reply.set_u64(f::rep::locator, id);
        reply.set_u64(f::rep::locator + 8, offset);
    }
    reply
}

pub fn set_foreground_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_foreground_window as f;
    let handle = request.u32_at(f::req::handle);
    if handle != 0 && !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let me = key(caller);
    let desktop = if handle != 0 {
        let (proc_id, thread_id) = {
            let w = &ctx.windows[&handle];
            (w.process, w.thread)
        };
        if thread_id != 0 && ctx.input_id((proc_id, thread_id)).is_none() {
            let _ = ctx.ensure_queue((proc_id, thread_id));
        }
        if thread_id != 0 {
            ctx.thread_desktop((proc_id, thread_id))
        } else {
            ctx.thread_desktop(me)
        }
    } else {
        ctx.thread_desktop(me)
    };
    let Some(desktop) = desktop else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };

    let prev_input = ctx.desktops[desktop].state.foreground;
    let previous = prev_input.and_then(|id| ctx.input(id)).map_or(0, |i| i.active);
    let new_input = if handle != 0 {
        ctx.input_of_window_thread(handle)
    } else {
        None
    };
    let caller_input = ctx.input_id(me);

    ctx.desktops[desktop].state.foreground = new_input;
    if let Some(id) = prev_input {
        ctx.sync_input_shm(id);
    }
    if let Some(id) = new_input {
        if Some(id) != prev_input {
            ctx.sync_input_shm(id);
        }
    }

    let send_msg_old = u32::from(prev_input.is_some() && prev_input != caller_input && previous != 0);
    let send_msg_new = u32::from(new_input.is_some() && new_input != caller_input);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::previous, previous);
    reply.set_u32(f::rep::send_msg_old, send_msg_old);
    reply.set_u32(f::rep::send_msg_new, send_msg_new);
    reply
}

pub fn set_focus_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_focus_window as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    if let Err(status) = check_input_window(ctx, id, handle) {
        return Reply::status(status);
    }
    let Some(input) = ctx.input_mut(id) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let previous = std::mem::replace(&mut input.focus, handle);
    ctx.sync_input_shm(id);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::previous, previous);
    reply
}

pub fn set_active_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_active_window as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    if let Err(status) = check_input_window(ctx, id, handle) {
        return Reply::status(status);
    }
    let Some(input) = ctx.input_mut(id) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let previous = std::mem::replace(&mut input.active, handle);
    if handle != 0 {
        let mut at = handle;
        for _ in 0..crate::geometry::MAX_DEPTH {
            let Some(w) = ctx.windows.get_mut(&at) else { break };
            w.last_active = handle;
            if w.owner == 0 || w.owner == at {
                break;
            }
            at = w.owner;
        }
    }
    ctx.sync_input_shm(id);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::previous, previous);
    reply
}

pub fn set_capture_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_capture_window as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    let flags = request.u32_at(f::req::flags);
    if let Err(status) = check_input_window(ctx, id, handle) {
        return Reply::status(status);
    }
    let Some(input) = ctx.input_mut(id) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let previous = std::mem::replace(&mut input.capture, handle);
    if handle == 0 {
        input.menu_owner = 0;
        input.move_size = 0;
    } else {
        if flags & CAPTURE_MENU != 0 {
            input.menu_owner = handle;
        }
        if flags & CAPTURE_MOVESIZE != 0 {
            input.move_size = handle;
        }
    }
    ctx.sync_input_shm(id);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::previous, previous);
    reply.set_u32(f::rep::full_handle, handle);
    reply
}

pub fn set_caret_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_caret_window as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    let width = (request.u32_at(f::req::width) as i32).max(0);
    let height = (request.u32_at(f::req::height) as i32).max(0);
    if let Err(status) = check_input_window(ctx, id, handle) {
        return Reply::status(status);
    }
    let Some(input) = ctx.input_mut(id) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let prev = std::mem::replace(&mut input.caret, handle);
    let old_rect = std::mem::replace(&mut input.caret_rect, [0, 0, width, height]);
    let old_hide = std::mem::replace(&mut input.caret_hide, 1);
    let old_state = std::mem::replace(&mut input.caret_state, 0);
    ctx.sync_input_shm(id);

    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::previous, prev);
    set_rect(&mut reply, f::rep::old_rect, old_rect);
    reply.set_u32(f::rep::old_hide, old_hide as u32);
    reply.set_u32(f::rep::old_state, old_state as u32);
    reply
}

pub fn set_caret_info(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_caret_info as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let flags = request.u32_at(f::req::flags);
    let handle = request.u32_at(f::req::handle);
    let x = request.u32_at(f::req::x) as i32;
    let y = request.u32_at(f::req::y) as i32;
    let hide = request.u32_at(f::req::hide) as i32;
    let state = request.u32_at(f::req::state);

    let Some(input) = ctx.input_mut(id) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if handle != 0 && input.caret != handle {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }
    if flags != 0 && input.caret == 0 {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }
    let full_handle = input.caret;
    let old_rect = input.caret_rect;
    let old_hide = input.caret_hide;
    let old_state = input.caret_state;

    if flags & SET_CARET_POS != 0 {
        let w = old_rect[2].saturating_sub(old_rect[0]);
        let h = old_rect[3].saturating_sub(old_rect[1]);
        input.caret_rect = [x, y, x.saturating_add(w), y.saturating_add(h)];
    }
    if flags & SET_CARET_HIDE != 0 {
        input.caret_hide = input.caret_hide.saturating_add(hide).max(0);
    }
    if flags & SET_CARET_STATE != 0 {
        input.caret_state = match state {
            CARET_STATE_OFF => 0,
            CARET_STATE_ON => 1,
            CARET_STATE_TOGGLE => i32::from(old_state == 0),
            CARET_STATE_ON_IF_MOVED => {
                if x != old_rect[0] || y != old_rect[1] {
                    1
                } else {
                    old_state
                }
            }
            _ => return Reply::status(win32_error(ERROR_INVALID_PARAMETER)),
        };
    }
    if flags != 0 {
        ctx.sync_input_shm(id);
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::full_handle, full_handle);
    set_rect(&mut reply, f::rep::old_rect, old_rect);
    reply.set_u32(f::rep::old_hide, old_hide as u32);
    reply.set_u32(f::rep::old_state, old_state as u32);
    reply
}

pub fn set_cursor(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_cursor as f;
    let Some(id) = ctx.input_id(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let flags = request.u32_at(f::req::flags);
    let handle = request.u32_at(f::req::handle);
    let show_count = request.u32_at(f::req::show_count) as i32;
    let x = request.u32_at(f::req::x) as i32;
    let y = request.u32_at(f::req::y) as i32;
    let clip = rect_at(request, f::req::clip);

    let Some(desktop) = ctx.input(id).map(|i| i.desktop) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let (prev_handle, prev_count) = {
        let Some(input) = ctx.input_mut(id) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        let prev_handle = input.cursor;
        let prev_count = input.cursor_count;
        if flags & SET_CURSOR_HANDLE != 0 {
            input.cursor = handle;
        }
        if flags & SET_CURSOR_COUNT != 0 {
            input.cursor_count = input.cursor_count.saturating_add(show_count);
        }
        (prev_handle, prev_count)
    };
    if flags & (SET_CURSOR_HANDLE | SET_CURSOR_COUNT) != 0 {
        ctx.sync_input_shm(id);
    }

    let (prev_x, prev_y) = {
        let s = &ctx.desktops[desktop].state;
        (s.cursor_x, s.cursor_y)
    };
    if flags & SET_CURSOR_POS != 0 {
        ctx.set_cursor_pos(desktop, x, y);
    }
    if flags & SET_CURSOR_CLIP != 0 {
        ctx.set_cursor_clip(desktop, Some(clip));
    } else if flags & SET_CURSOR_NOCLIP != 0 {
        ctx.set_cursor_clip(desktop, None);
    }
    if flags & (SET_CURSOR_POS | SET_CURSOR_CLIP | SET_CURSOR_NOCLIP) != 0 {
        ctx.sync_desktop_shm(desktop);
    }

    let state = &ctx.desktops[desktop].state;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::prev_handle, prev_handle);
    reply.set_u32(f::rep::prev_count, prev_count as u32);
    reply.set_u32(f::rep::prev_x, prev_x as u32);
    reply.set_u32(f::rep::prev_y, prev_y as u32);
    reply.set_u32(f::rep::new_x, state.cursor_x as u32);
    reply.set_u32(f::rep::new_y, state.cursor_y as u32);
    set_rect(&mut reply, f::rep::new_clip, state.clip);
    reply.set_u32(f::rep::last_change, state.cursor_changed);
    reply
}

pub fn get_cursor_history(ctx: &mut Ctx, caller: Caller) -> Reply {
    use g::shm::cursor_pos as cp;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let history = &ctx.desktops[desktop].state.history;
    let mut data = vec![0u8; history.len() * cp::SIZE];
    for (idx, sample) in history.iter().enumerate() {
        let base = idx * cp::SIZE;
        data[base + cp::x..base + cp::x + 4].copy_from_slice(&sample.x.to_le_bytes());
        data[base + cp::y..base + cp::y + 4].copy_from_slice(&sample.y.to_le_bytes());
        data[base + cp::time..base + cp::time + 4].copy_from_slice(&sample.time.to_le_bytes());
        data[base + cp::info..base + cp::info + 8].copy_from_slice(&sample.info.to_le_bytes());
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.data = data;
    reply
}

pub fn get_key_state(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_key_state as f;
    let is_async = request.u32_at(f::req::r#async) != 0;
    let key_code = request.u32_at(f::req::key) as i32;
    if !(0..256).contains(&key_code) {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let idx = key_code as usize;
    let state = if is_async {
        let Some(desktop) = ctx.thread_desktop(key(caller)) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        let state_val = ctx.desktops[desktop].state.keystate[idx];
        ctx.desktops[desktop].state.keystate[idx] &= !0x40;
        ctx.desktops[desktop].state.keystate_serial += 1;
        ctx.sync_desktop_shm(desktop);
        state_val
    } else {
        let Some(id) = ctx.input_id(key(caller)) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        ctx.sync_input_keystate(id);
        let Some(input) = ctx.input(id) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        input.keystate[idx]
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::state, u32::from(state));
    reply
}

pub fn set_key_state(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_key_state as f;
    if request.data.len() != 256 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let is_async = request.u32_at(f::req::r#async) != 0;
    if is_async {
        let Some(desktop) = ctx.thread_desktop(key(caller)) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        ctx.desktops[desktop].state.keystate.copy_from_slice(request.data);
        ctx.desktops[desktop].state.keystate_serial += 1;
        ctx.sync_desktop_shm(desktop);
    } else {
        let Some(id) = ctx.input_id(key(caller)) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        let Some(input) = ctx.input_mut(id) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        input.keystate.copy_from_slice(request.data);
        input.keystate_lock = true;
        ctx.sync_input_shm(id);
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn set_keyboard_repeat(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_keyboard_repeat as f;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let enable = request.u32_at(f::req::enable) as i32;
    let delay = request.u32_at(f::req::delay) as i32;
    let period = request.u32_at(f::req::period) as i32;

    let repeat = &mut ctx.desktops[desktop].state.repeat;
    let prev = u32::from(repeat.enable);
    if enable >= 0 {
        repeat.enable = enable != 0;
        if !repeat.enable {
            repeat.held = None;
        }
    }
    if delay >= 0 {
        repeat.delay_ms = delay as u32;
    }
    if period >= 0 {
        repeat.period_ms = (period as u32).max(1);
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::enable, prev);
    reply
}

pub fn set_user_input_time(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_user_input_time as f;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if request.u32_at(f::req::set) != 0 {
        ctx.desktops[desktop].state.last_input_time = now_ms() as u32;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::time, ctx.desktops[desktop].state.last_input_time);
    reply
}

fn resolve_hw_desktop(ctx: &Ctx, caller: Caller, win: UserHandle) -> Option<usize> {
    if win != 0 {
        let w = ctx.windows.get(&win)?;
        if w.thread != 0 {
            if let Some(d) = ctx.thread_desktop((w.process, w.thread)) {
                return Some(d);
            }
        }
    }
    if let Some(d) = ctx.thread_desktop(key(caller)) {
        return Some(d);
    }
    let winsta = caller_winsta(ctx, caller)?;
    ctx.winstations[winsta]
        .input_desktop
        .or_else(|| ctx.winstations[winsta].desktops.first().copied())
}

pub fn send_hardware_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::send_hardware_message as f;
    use g::shm::hw_input as hi;

    let win = request.u32_at(f::req::win);
    if win != 0 && !ctx.windows.contains_key(&win) {
        return invalid_window();
    }
    let Some(desktop) = resolve_hw_desktop(ctx, caller, win) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let req_flags = request.u32_at(f::req::flags);
    let origin = if req_flags & SEND_HWMSG_INJECTED != 0 {
        IMO_INJECTED
    } else {
        IMO_HARDWARE
    };

    let (prev_x, prev_y) = {
        let s = &ctx.desktops[desktop].state;
        (s.cursor_x, s.cursor_y)
    };
    let base = f::req::input;
    let kind = request.u32_at(base + hi::r#type);
    let res = match kind {
        INPUT_MOUSE => {
            let input = MouseInput {
                x: request.u32_at(base + hi::mouse_x) as i32,
                y: request.u32_at(base + hi::mouse_y) as i32,
                data: request.u32_at(base + hi::mouse_data),
                flags: request.u32_at(base + hi::mouse_flags),
                time: request.u32_at(base + hi::mouse_time),
                info: request.u64_at(base + hi::mouse_info),
            };
            ctx.queue_mouse(desktop, win, &input, origin)
        }
        INPUT_KEYBOARD => {
            let vkey_scan = request.u32_at(base + hi::kbd_vkey);
            let kbd = KbdInput {
                vkey: (vkey_scan & 0xFFFF) as u16,
                scan: (vkey_scan >> 16) as u16,
                flags: request.u32_at(base + hi::kbd_flags),
                time: request.u32_at(base + hi::kbd_time),
                info: request.u64_at(base + hi::kbd_info),
            };
            ctx.queue_keyboard(desktop, win, &kbd, origin)
        }
        INPUT_HARDWARE => {
            let msg = request.u32_at(base + hi::hw_msg);
            let wparam = request.u64_at(base + hi::hw_wparam);
            let lparam = request.u64_at(base + hi::hw_lparam);
            ctx.queue_custom(desktop, win, msg, wparam, lparam, origin)
        }
        _ => return Reply::status(wire::STATUS_INVALID_PARAMETER),
    };
    if let Err(status) = res {
        return Reply::status(status);
    }

    let (new_x, new_y) = {
        let s = &ctx.desktops[desktop].state;
        (s.cursor_x, s.cursor_y)
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::wait, 0);
    reply.set_u32(f::rep::prev_x, prev_x as u32);
    reply.set_u32(f::rep::prev_y, prev_y as u32);
    reply.set_u32(f::rep::new_x, new_x as u32);
    reply.set_u32(f::rep::new_y, new_y as u32);
    reply
}

pub fn accept_hardware_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let hw_id = request.u32_at(g::accept_hardware_message::req::hw_id);
    if ctx.accept_hardware(key(caller), hw_id) {
        Reply::status(wire::STATUS_SUCCESS)
    } else {
        Reply::status(wire::STATUS_INVALID_HANDLE)
    }
}

pub fn attach_thread_input(ctx: &mut Ctx, _caller: Caller, request: &Request<'_>) -> Reply {
    use g::attach_thread_input as f;
    let tid_from = request.u32_at(f::req::tid_from);
    let tid_to = request.u32_at(f::req::tid_to);
    let attach = request.u32_at(f::req::attach) != 0;

    let Some(from) = ctx.thread_by_tid(tid_from) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    let Some(to) = ctx.thread_by_tid(tid_to) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    if from == to {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    let Some(id_from) = ctx.input_id(from) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    let Some(id_to) = ctx.input_id(to) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    let Some(desktop) = ctx.input(id_to).map(|i| i.desktop) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    let Some(from_desktop) = ctx.input(id_from).map(|i| i.desktop) else {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    };
    if from_desktop != desktop {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }

    if attach {
        let attachments = &mut ctx.desktops[desktop].state.attachments;
        if !attachments.contains(&(from, to)) {
            attachments.push((from, to));
        }
        if id_from != id_to {
            // Move pending hardware messages for `from` into `id_to`, then leave `id_from`.
            let moved: Vec<_> = {
                let Some((old_msgs, single)) = ctx.input_mut(id_from).map(|input| {
                    (std::mem::take(&mut input.msgs), input.threads.len() == 1)
                }) else {
                    return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
                };
                let mut kept = std::collections::VecDeque::new();
                let mut moved = Vec::new();
                for m in old_msgs {
                    let owned_by_from = ctx
                        .windows
                        .get(&m.win)
                        .is_some_and(|w| (w.process, w.thread) == from);
                    if owned_by_from || single {
                        moved.push(m);
                    } else {
                        kept.push_back(m);
                    }
                }
                if let Some(old_input) = ctx.input_mut(id_from) {
                    old_input.msgs = kept;
                }
                moved
            };
            let was_fg = ctx.desktops[desktop].state.foreground == Some(id_from);
            leave_input(ctx, id_from, from);
            if was_fg && ctx.input(id_from).is_none() {
                ctx.desktops[desktop].state.foreground = Some(id_to);
            }
            {
                let Some(dst) = ctx.input_mut(id_to) else {
                    return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
                };
                if !dst.threads.contains(&from) {
                    dst.threads.push(from);
                }
                for m in moved {
                    if dst.msgs.len() < crate::input::MAX_HW_MSGS {
                        dst.msgs.push_back(m);
                    }
                }
            }
            let Some(thread) = ctx.threads.get_mut(&from) else {
                return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
            };
            thread.input = Some(id_to);
            if ctx.input(id_from).is_some() {
                ctx.sync_input_shm(id_from);
            }
            ctx.sync_input_shm(id_to);
            // Refresh wake bits on `from` for any hardware messages now visible on `id_to`.
            let mut bits = 0;
            let mut has_internal = false;
            if let Some(dst) = ctx.input(id_to) {
                for m in &dst.msgs {
                    bits |= m.queue_bit();
                    has_internal |= m.is_internal();
                }
            }
            if bits != 0 {
                ctx.set_queue_bits(from, bits);
            }
            if has_internal {
                ctx.set_internal_bits(from, QS_HARDWARE, true);
            }
        }
    } else {
        {
            let attachments = &mut ctx.desktops[desktop].state.attachments;
            let before = attachments.len();
            attachments.retain(|&pair| pair != (from, to));
            if attachments.len() == before {
                return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
            }
        }
        let still_linked = ctx.desktops[desktop].state.attachments.iter().any(|&(a, b)| {
            (a == from && ctx.input_id(b) == Some(id_to))
                || (b == from && ctx.input_id(a) == Some(id_to))
        });
        let dst_thread_count = ctx.input(id_to).map_or(0, |i| i.threads.len());
        if !still_linked && id_from == id_to && dst_thread_count > 1 {
            let Ok(new_id) = ctx.alloc_input(desktop, from) else {
                return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
            };
            if let Some(dst) = ctx.input_mut(id_to) {
                dst.threads.retain(|&t| t != from);
            }
            // Transfer focus/active/capture if those windows belong to `from`.
            let owned = |ctx: &Ctx, h: UserHandle| {
                h != 0 && ctx.windows.get(&h).is_some_and(|w| (w.process, w.thread) == from)
            };
            let (move_focus, move_active, move_capture) = match ctx.input(id_to) {
                Some(dst) => (owned(ctx, dst.focus), owned(ctx, dst.active), owned(ctx, dst.capture)),
                None => (false, false, false),
            };
            if move_focus {
                let h = ctx.input_mut(id_to).map_or(0, |dst| std::mem::take(&mut dst.focus));
                if let Some(new_input) = ctx.input_mut(new_id) {
                    new_input.focus = h;
                }
            }
            if move_active {
                let h = ctx.input_mut(id_to).map_or(0, |dst| std::mem::take(&mut dst.active));
                if let Some(new_input) = ctx.input_mut(new_id) {
                    new_input.active = h;
                }
            }
            if move_capture {
                let h = ctx.input_mut(id_to).map_or(0, |dst| std::mem::take(&mut dst.capture));
                if let Some(new_input) = ctx.input_mut(new_id) {
                    new_input.capture = h;
                }
            }
            if let Some(thread) = ctx.threads.get_mut(&from) {
                thread.input = Some(new_id);
            }
            ctx.clear_queue_bits(from, QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_RAWINPUT);
            ctx.sync_input_shm(id_to);
            ctx.sync_input_shm(new_id);
        }
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn set_desktop_shell_windows(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_desktop_shell_windows as f;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let flags = request.u32_at(f::req::flags);
    let shell_win = request.u32_at(f::req::shell_window);
    let listview = request.u32_at(f::req::shell_listview);
    let progman = request.u32_at(f::req::progman_window);
    let taskman = request.u32_at(f::req::taskman_window);

    if flags & SET_DESKTOP_SHELL_WINDOWS != 0
        && ((shell_win != 0 && !ctx.windows.contains_key(&shell_win))
            || (listview != 0 && !ctx.windows.contains_key(&listview)))
    {
        return invalid_window();
    }
    if flags & SET_DESKTOP_PROGMAN_WINDOW != 0 && progman != 0 && !ctx.windows.contains_key(&progman)
    {
        return invalid_window();
    }
    if flags & SET_DESKTOP_TASKMAN_WINDOW != 0 && taskman != 0 && !ctx.windows.contains_key(&taskman)
    {
        return invalid_window();
    }

    let shell = &mut ctx.desktops[desktop].state.shell;
    let old = *shell;
    if flags & SET_DESKTOP_SHELL_WINDOWS != 0 {
        shell[0] = shell_win;
        shell[1] = listview;
    }
    if flags & SET_DESKTOP_PROGMAN_WINDOW != 0 {
        shell[2] = progman;
    }
    if flags & SET_DESKTOP_TASKMAN_WINDOW != 0 {
        shell[3] = taskman;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::old_shell_window, old[0]);
    reply.set_u32(f::rep::old_shell_listview, old[1]);
    reply.set_u32(f::rep::old_progman_window, old[2]);
    reply.set_u32(f::rep::old_taskman_window, old[3]);
    reply
}

pub fn open_input_desktop(ctx: &mut Ctx, caller: Caller, _request: &Request<'_>) -> Reply {
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let Some(desktop) = ctx.winstations[winsta]
        .input_desktop
        .or_else(|| ctx.winstations[winsta].desktops.first().copied())
    else {
        return Reply::status(STATUS_OBJECT_NAME_NOT_FOUND);
    };
    let Some(process) = ctx.processes.get_mut(&caller.pid) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let Some(handle) = process.alloc_handle(ObjRef::Desktop(desktop)) else {
        return Reply::status(wire::STATUS_NO_MEMORY);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(g::open_input_desktop::rep::handle, handle);
    reply
}

pub fn set_input_desktop(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let handle = request.u32_at(g::set_input_desktop::req::handle);
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let Some(desktop) = ctx
        .processes
        .get(&caller.pid)
        .and_then(|p| p.handles.get(&handle))
        .and_then(|obj| match obj {
            ObjRef::Desktop(index) => Some(*index),
            ObjRef::Winsta(_) => None,
        })
    else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if ctx.desktops[desktop].winsta != winsta {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }
    ctx.winstations[winsta].input_desktop = Some(desktop);
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn register_hotkey(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::register_hotkey as f;
    let me = key(caller);
    let win = request.u32_at(f::req::window);
    if win != 0 && !ctx.windows.contains_key(&win) {
        return invalid_window();
    }
    let Some(desktop) = ctx.thread_desktop(me) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let id = request.u32_at(f::req::id) as i32;
    let flags = request.u32_at(f::req::flags);
    let vkey = request.u32_at(f::req::vkey);

    let hotkeys = &mut ctx.desktops[desktop].state.hotkeys;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if let Some(existing) = hotkeys.iter_mut().find(|h| h.win == win && h.thread == me && h.id == id)
    {
        let (old_flags, old_vkey) = (existing.flags, existing.vkey);
        existing.flags = flags;
        existing.vkey = vkey;
        reply.set_u32(f::rep::replaced, 1);
        reply.set_u32(f::rep::flags, old_flags);
        reply.set_u32(f::rep::vkey, old_vkey);
        return reply;
    }
    if hotkeys
        .iter()
        .any(|h| h.vkey == vkey && (h.flags & 0xF) == (flags & 0xF))
    {
        return Reply::status(win32_error(ERROR_HOTKEY_ALREADY_REGISTERED));
    }
    if hotkeys.len() >= MAX_HOTKEYS {
        return Reply::status(wire::STATUS_NO_MEMORY);
    }
    hotkeys.push(Hotkey { win, thread: me, id, flags, vkey });
    reply
}

pub fn unregister_hotkey(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::unregister_hotkey as f;
    let me = key(caller);
    let Some(desktop) = ctx.thread_desktop(me) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let win = request.u32_at(f::req::window);
    let id = request.u32_at(f::req::id) as i32;
    let hotkeys = &mut ctx.desktops[desktop].state.hotkeys;
    let Some(pos) = hotkeys
        .iter()
        .position(|h| h.win == win && h.id == id && h.thread.0 == caller.pid)
    else {
        return Reply::status(win32_error(ERROR_HOTKEY_NOT_REGISTERED));
    };
    let removed = hotkeys.remove(pos);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::flags, removed.flags);
    reply.set_u32(f::rep::vkey, removed.vkey);
    reply
}

/// `get_process_idle_event` asks for an NT event handle inside the caller's
/// Ring0 handle table for a target process; `winsrvd` does not mint Ring0
/// kernel handles, so it returns `STATUS_NOT_IMPLEMENTED` rather than faking
/// a handle.
pub fn get_process_idle_event(_ctx: &mut Ctx, _caller: Caller, _request: &Request<'_>) -> Reply {
    Reply::status(wire::STATUS_NOT_IMPLEMENTED)
}

/// `update_rawinput_devices`: replaces the caller's `RegisterRawInputDevices`
/// registrations. Raw input is not generated, so registered devices receive
/// nothing; the list is kept so the registration state is observable.
pub fn update_rawinput_devices(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use crate::wire::generated::shm::rawinput_device as d;
    if request.data.len() % d::SIZE != 0 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let Some(devices) = request
        .data
        .chunks_exact(d::SIZE)
        .map(|c| {
            Some((
                wire::read_u32_le(c, d::usage)?,
                wire::read_u32_le(c, d::flags)?,
                wire::read_u32_le(c, d::target)?,
            ))
        })
        .collect::<Option<Vec<(u32, u32, u32)>>>()
    else {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    };
    ctx.processes.entry(caller.pid).or_default().rawinput_devices = devices;
    Reply::status(wire::STATUS_SUCCESS)
}

/// `get_rawinput_buffer`: the raw input queue is always empty (see
/// [`update_rawinput_devices`]), which is `count = 0` with nothing to read.
pub fn get_rawinput_buffer(_ctx: &mut Ctx, _caller: Caller, _request: &Request<'_>) -> Reply {
    Reply::status(wire::STATUS_SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::tests::gui;
    use crate::input::{KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_MOVE, VK_PACKET, WM_KEYDOWN, WM_LBUTTONDOWN};
    use crate::queue::{Msg, Sent, Timer, MSG_HARDWARE, MSG_POSTED, QS_PAINT, QS_SENDMESSAGE, QS_TIMER, WM_PAINT, WM_QUIT};
    use crate::wire::REQUEST_MAX_SIZE;

    fn call_c(
        ctx: &mut Ctx,
        caller: Caller,
        id: u32,
        reply_size: u32,
        data: &[u8],
        fill: impl FnOnce(&mut [u8]),
        handler: fn(&mut Ctx, Caller, &Request<'_>) -> Reply,
    ) -> Reply {
        let mut fixed = [0u8; REQUEST_MAX_SIZE];
        fill(&mut fixed);
        let request = Request { id, reply_size, fixed: &fixed, data };
        handler(ctx, caller, &request)
    }

    fn call_r(
        ctx: &mut Ctx,
        id: u32,
        reply_size: u32,
        data: &[u8],
        fill: impl FnOnce(&mut [u8]),
        handler: fn(&mut Ctx, &Request<'_>) -> Reply,
    ) -> Reply {
        let mut fixed = [0u8; REQUEST_MAX_SIZE];
        fill(&mut fixed);
        let request = Request { id, reply_size, fixed: &fixed, data };
        handler(ctx, &request)
    }

    fn u32_rep(r: &Reply, off: usize) -> u32 {
        u32::from_le_bytes(r.fixed[off..off + 4].try_into().unwrap())
    }

    fn u64_rep(r: &Reply, off: usize) -> u64 {
        u64::from_le_bytes(r.fixed[off..off + 8].try_into().unwrap())
    }

    #[test]
    fn send_hardware_message_get_message_and_accept() {
        let (mut ctx, key) = gui();
        let caller = Caller { pid: key.0, tid: key.1 };
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;

        // Send a Unicode key event (U+D55C).
        let r = call_c(&mut ctx, caller, g::REQ_send_hardware_message, 0, &[], |b| {
            let base = g::send_hardware_message::req::input;
            b[base + g::shm::hw_input::r#type..][..4].copy_from_slice(&INPUT_KEYBOARD.to_le_bytes());
            b[base + g::shm::hw_input::kbd_vkey..][..2].copy_from_slice(&0u16.to_le_bytes());
            b[base + g::shm::hw_input::kbd_scan..][..2].copy_from_slice(&0xD55Cu16.to_le_bytes());
            b[base + g::shm::hw_input::kbd_flags..][..4].copy_from_slice(&KEYEVENTF_UNICODE.to_le_bytes());
        }, send_hardware_message);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        // Send a mouse move + click at (150, 60) inside 0x22.
        let r = call_c(&mut ctx, caller, g::REQ_send_hardware_message, 0, &[], |b| {
            let base = g::send_hardware_message::req::input;
            b[base + g::shm::hw_input::r#type..][..4].copy_from_slice(&INPUT_MOUSE.to_le_bytes());
            b[base + g::shm::hw_input::mouse_x..][..4].copy_from_slice(&150i32.to_le_bytes());
            b[base + g::shm::hw_input::mouse_y..][..4].copy_from_slice(&60i32.to_le_bytes());
            b[base + g::shm::hw_input::mouse_flags..][..4]
                .copy_from_slice(&(MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | 0x0002).to_le_bytes());
        }, send_hardware_message);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(u32_rep(&r, g::send_hardware_message::rep::new_x) as i32, 150);
        assert_eq!(u32_rep(&r, g::send_hardware_message::rep::new_y) as i32, 60);

        // Retrieve first hardware message (keyboard VK_PACKET).
        let msg1 = call_c(&mut ctx, caller, g::REQ_get_message, 256, &[], |b| {
            b[g::get_message::req::flags..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, crate::req_msg::get_message);
        assert_eq!(msg1.error, wire::STATUS_SUCCESS);
        assert_eq!(u32_rep(&msg1, g::get_message::rep::r#type) as i32, MSG_HARDWARE);
        assert_eq!(u32_rep(&msg1, g::get_message::rep::msg), WM_KEYDOWN);
        assert_eq!(u64_rep(&msg1, g::get_message::rep::wparam), u64::from(VK_PACKET));
        assert_eq!((u64_rep(&msg1, g::get_message::rep::lparam) >> 16) & 0xFFFF, 0xD55C);
        assert_eq!(msg1.data.len(), g::shm::hardware_msg_data::SIZE);
        let hw_id1 = u32::from_le_bytes(msg1.data[g::shm::hardware_msg_data::hw_id..][..4].try_into().unwrap());

        // Calling get_message with hw_id = hw_id1 skips the first and yields the mouse move.
        let msg2 = call_c(&mut ctx, caller, g::REQ_get_message, 256, &[], |b| {
            b[g::get_message::req::hw_id..][..4].copy_from_slice(&hw_id1.to_le_bytes());
        }, crate::req_msg::get_message);
        assert_eq!(u32_rep(&msg2, g::get_message::rep::msg), crate::input::WM_MOUSEMOVE);
        let hw_id2 = u32::from_le_bytes(msg2.data[g::shm::hardware_msg_data::hw_id..][..4].try_into().unwrap());

        // Accept both, then third message is WM_LBUTTONDOWN.
        assert_eq!(call_c(&mut ctx, caller, g::REQ_accept_hardware_message, 0, &[], |b| {
            b[g::accept_hardware_message::req::hw_id..][..4].copy_from_slice(&hw_id1.to_le_bytes());
        }, accept_hardware_message).error, wire::STATUS_SUCCESS);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_accept_hardware_message, 0, &[], |b| {
            b[g::accept_hardware_message::req::hw_id..][..4].copy_from_slice(&hw_id2.to_le_bytes());
        }, accept_hardware_message).error, wire::STATUS_SUCCESS);

        let msg3 = call_c(&mut ctx, caller, g::REQ_get_message, 256, &[], |_| {}, crate::req_msg::get_message);
        assert_eq!(u32_rep(&msg3, g::get_message::rep::msg), WM_LBUTTONDOWN);
        assert_eq!(u64_rep(&msg3, g::get_message::rep::wparam) & 0xFF, 1);
    }

    #[test]
    fn get_message_wine_priority_with_hardware_and_paint() {
        let (mut ctx, key) = gui();
        let caller = Caller { pid: key.0, tid: key.1 };
        let id = ctx.input_id(key).unwrap();
        ctx.desktops[0].state.foreground = Some(id);
        ctx.input_mut(id).unwrap().focus = 0x22;

        // Populate all categories: timer, paint, hardware, quit, posted, sent.
        ctx.queue_mut(key).unwrap().timers.push(Timer {
            win: 0x22, msg: 0x0113, id: 1, lparam: 0, rate_ms: 10, due_ms: 0, published: false,
        });
        ctx.set_queue_bits(key, QS_TIMER);
        let r = call_r(&mut ctx, g::REQ_redraw_window, 0, &[], |b| {
            b[g::redraw_window::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::redraw_window::req::flags..][..4].copy_from_slice(&0x0405u32.to_le_bytes());
        }, crate::req_paint::redraw_window);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert!(ctx.queue(key).unwrap().wake_bits & QS_PAINT != 0);

        ctx.queue_keyboard(0, 0, &KbdInput { vkey: 0x41, scan: 0x1e, flags: 0, time: 1, info: 0 }, IMO_HARDWARE).unwrap();
        ctx.queue_mut(key).unwrap().quit = Some(42);
        ctx.post_to_window(0x22, 0x0401, 0, 0);
        ctx.queue_mut(key).unwrap().sent.push_back(Sent {
            msg: Msg { win: 0x22, msg: 0x0400, ..Msg::default() },
            send_id: None,
        });
        ctx.set_queue_bits(key, QS_SENDMESSAGE);

        let take = |ctx: &mut Ctx| {
            call_c(ctx, caller, g::REQ_get_message, 256, &[], |b| {
                b[g::get_message::req::flags..][..4].copy_from_slice(&1u32.to_le_bytes());
            }, crate::req_msg::get_message)
        };

        // 1. Sent -> 2. Posted -> 3. Quit -> 4. Hardware -> 5. Paint -> 6. Timer.
        assert_eq!(u32_rep(&take(&mut ctx), g::get_message::rep::msg), 0x0400);
        assert_eq!(u32_rep(&take(&mut ctx), g::get_message::rep::msg), 0x0401);
        assert_eq!(u32_rep(&take(&mut ctx), g::get_message::rep::msg), WM_QUIT);
        let hw = take(&mut ctx);
        assert_eq!(u32_rep(&hw, g::get_message::rep::r#type) as i32, MSG_HARDWARE);
        let hw_id = u32::from_le_bytes(hw.data[g::shm::hardware_msg_data::hw_id..][..4].try_into().unwrap());
        assert_eq!(call_c(&mut ctx, caller, g::REQ_accept_hardware_message, 0, &[], |b| {
            b[g::accept_hardware_message::req::hw_id..][..4].copy_from_slice(&hw_id.to_le_bytes());
        }, accept_hardware_message).error, wire::STATUS_SUCCESS);

        let paint = take(&mut ctx);
        assert_eq!(u32_rep(&paint, g::get_message::rep::msg), WM_PAINT);
        assert_eq!(u32_rep(&paint, g::get_message::rep::r#type) as i32, MSG_POSTED);
        // Validate the update region (client + frame) so WM_PAINT clears and timer surfaces next.
        call_r(&mut ctx, g::REQ_redraw_window, 0, &[], |b| {
            b[g::redraw_window::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::redraw_window::req::flags..][..4].copy_from_slice(&0x0408u32.to_le_bytes());
        }, crate::req_paint::redraw_window);
        assert_eq!(u32_rep(&take(&mut ctx), g::get_message::rep::msg), 0x0113);
    }

    #[test]
    fn focus_active_capture_foreground_caret_cursor_and_hotkeys() {
        let (mut ctx, key) = gui();
        let ws_h = ctx.processes.get_mut(&1).unwrap().alloc_handle(ObjRef::Winsta(0)).unwrap();
        ctx.processes.get_mut(&1).unwrap().winsta = ws_h;
        let caller = Caller { pid: key.0, tid: key.1 };

        let r = call_c(&mut ctx, caller, g::REQ_set_foreground_window, 0, &[], |b| {
            b[g::set_foreground_window::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_foreground_window);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        let id = ctx.input_id(key).unwrap();
        assert_eq!(ctx.desktops[0].state.foreground, Some(id));

        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_active_window, 0, &[], |b| {
            b[g::set_active_window::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_active_window).error, wire::STATUS_SUCCESS);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_focus_window, 0, &[], |b| {
            b[g::set_focus_window::req::handle..][..4].copy_from_slice(&0x24u32.to_le_bytes());
        }, set_focus_window).error, wire::STATUS_SUCCESS);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_capture_window, 0, &[], |b| {
            b[g::set_capture_window::req::handle..][..4].copy_from_slice(&0x24u32.to_le_bytes());
            b[g::set_capture_window::req::flags..][..4].copy_from_slice(&CAPTURE_MENU.to_le_bytes());
        }, set_capture_window).error, wire::STATUS_SUCCESS);
        let inp = ctx.input(id).unwrap();
        assert_eq!((inp.active, inp.focus, inp.capture, inp.menu_owner), (0x22, 0x24, 0x24, 0x24));

        // Caret create + move + show.
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_caret_window, 0, &[], |b| {
            b[g::set_caret_window::req::handle..][..4].copy_from_slice(&0x24u32.to_le_bytes());
            b[g::set_caret_window::req::width..][..4].copy_from_slice(&2u32.to_le_bytes());
            b[g::set_caret_window::req::height..][..4].copy_from_slice(&14u32.to_le_bytes());
        }, set_caret_window).error, wire::STATUS_SUCCESS);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_caret_info, 0, &[], |b| {
            b[g::set_caret_info::req::flags..][..4].copy_from_slice(&(SET_CARET_POS | SET_CARET_HIDE | SET_CARET_STATE).to_le_bytes());
            b[g::set_caret_info::req::handle..][..4].copy_from_slice(&0x24u32.to_le_bytes());
            b[g::set_caret_info::req::x..][..4].copy_from_slice(&10i32.to_le_bytes());
            b[g::set_caret_info::req::y..][..4].copy_from_slice(&20i32.to_le_bytes());
            b[g::set_caret_info::req::hide..][..4].copy_from_slice(&(-1i32).to_le_bytes());
            b[g::set_caret_info::req::state..][..4].copy_from_slice(&CARET_STATE_ON.to_le_bytes());
        }, set_caret_info).error, wire::STATUS_SUCCESS);
        assert_eq!(ctx.input(id).unwrap().caret_rect, [10, 20, 12, 34]);
        assert_eq!(ctx.input(id).unwrap().caret_hide, 0);

        // Cursor + key state + hotkey + shell windows + input desktop.
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_cursor, 0, &[], |b| {
            b[g::set_cursor::req::flags..][..4].copy_from_slice(&(SET_CURSOR_POS | SET_CURSOR_COUNT).to_le_bytes());
            b[g::set_cursor::req::x..][..4].copy_from_slice(&42i32.to_le_bytes());
            b[g::set_cursor::req::y..][..4].copy_from_slice(&24i32.to_le_bytes());
            b[g::set_cursor::req::show_count..][..4].copy_from_slice(&1i32.to_le_bytes());
        }, set_cursor).error, wire::STATUS_SUCCESS);
        assert_eq!((ctx.desktops[0].state.cursor_x, ctx.desktops[0].state.cursor_y), (42, 24));

        let mut ks = [0u8; 256];
        ks[0x41] = 0x81;
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_key_state, 0, &ks, |_| {}, set_key_state).error, wire::STATUS_SUCCESS);
        let kr = call_c(&mut ctx, caller, g::REQ_get_key_state, 0, &[], |b| {
            b[g::get_key_state::req::key..][..4].copy_from_slice(&0x41u32.to_le_bytes());
        }, get_key_state);
        assert_eq!(u32_rep(&kr, g::get_key_state::rep::state), 0x81);

        assert_eq!(call_c(&mut ctx, caller, g::REQ_register_hotkey, 0, &[], |b| {
            b[g::register_hotkey::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::register_hotkey::req::id..][..4].copy_from_slice(&7i32.to_le_bytes());
            b[g::register_hotkey::req::flags..][..4].copy_from_slice(&2u32.to_le_bytes());
            b[g::register_hotkey::req::vkey..][..4].copy_from_slice(&0x41u32.to_le_bytes());
        }, register_hotkey).error, wire::STATUS_SUCCESS);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_unregister_hotkey, 0, &[], |b| {
            b[g::unregister_hotkey::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::unregister_hotkey::req::id..][..4].copy_from_slice(&7i32.to_le_bytes());
        }, unregister_hotkey).error, wire::STATUS_SUCCESS);

        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_desktop_shell_windows, 0, &[], |b| {
            b[g::set_desktop_shell_windows::req::flags..][..4].copy_from_slice(&SET_DESKTOP_SHELL_WINDOWS.to_le_bytes());
            b[g::set_desktop_shell_windows::req::shell_window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_desktop_shell_windows).error, wire::STATUS_SUCCESS);
        let d_open = call_c(&mut ctx, caller, g::REQ_open_input_desktop, 0, &[], |_| {}, open_input_desktop);
        let d_h = u32_rep(&d_open, g::open_input_desktop::rep::handle);
        assert_ne!(d_h, 0);
        assert_eq!(call_c(&mut ctx, caller, g::REQ_set_input_desktop, 0, &[], |b| {
            b[g::set_input_desktop::req::handle..][..4].copy_from_slice(&d_h.to_le_bytes());
        }, set_input_desktop).error, wire::STATUS_SUCCESS);
    }

    #[test]
    fn attach_thread_input_shares_and_detaches_inputs() {
        let (mut ctx, key1) = gui();
        ctx.thread_attached(1, 2);
        let dh = ctx.processes[&1].handles.iter().find_map(|(&h, v)| matches!(v, ObjRef::Desktop(0)).then_some(h)).unwrap();
        ctx.threads.get_mut(&(1, 2)).unwrap().desktop = dh;
        ctx.ensure_queue((1, 2)).unwrap();

        let id1 = ctx.input_id(key1).unwrap();
        let id2 = ctx.input_id((1, 2)).unwrap();
        assert_ne!(id1, id2);

        let caller1 = Caller { pid: 1, tid: 1 };
        let caller2 = Caller { pid: 1, tid: 2 };
        assert_eq!(call_c(&mut ctx, caller1, g::REQ_attach_thread_input, 0, &[], |b| {
            b[g::attach_thread_input::req::tid_from..][..4].copy_from_slice(&1u32.to_le_bytes());
            b[g::attach_thread_input::req::tid_to..][..4].copy_from_slice(&2u32.to_le_bytes());
            b[g::attach_thread_input::req::attach..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, attach_thread_input).error, wire::STATUS_SUCCESS);

        assert_eq!(ctx.input_id(key1), Some(id2));
        assert!(ctx.input(id1).is_none());

        let g1 = call_c(&mut ctx, caller1, g::REQ_get_thread_input, 0, &[], |b| {
            b[g::get_thread_input::req::tid..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, get_thread_input);
        let g2 = call_c(&mut ctx, caller2, g::REQ_get_thread_input, 0, &[], |b| {
            b[g::get_thread_input::req::tid..][..4].copy_from_slice(&2u32.to_le_bytes());
        }, get_thread_input);
        assert_eq!(u64_rep(&g1, g::get_thread_input::rep::locator), u64_rep(&g2, g::get_thread_input::rep::locator));

        // Thread 1 can set focus to window 0x22 while attached to thread 2.
        assert_eq!(call_c(&mut ctx, caller1, g::REQ_set_focus_window, 0, &[], |b| {
            b[g::set_focus_window::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_focus_window).error, wire::STATUS_SUCCESS);
        assert_eq!(ctx.input(id2).unwrap().focus, 0x22);

        // Detach restores separate ThreadInputs and moves focus owned by thread 1 back.
        assert_eq!(call_c(&mut ctx, caller1, g::REQ_attach_thread_input, 0, &[], |b| {
            b[g::attach_thread_input::req::tid_from..][..4].copy_from_slice(&1u32.to_le_bytes());
            b[g::attach_thread_input::req::tid_to..][..4].copy_from_slice(&2u32.to_le_bytes());
            b[g::attach_thread_input::req::attach..][..4].copy_from_slice(&0u32.to_le_bytes());
        }, attach_thread_input).error, wire::STATUS_SUCCESS);

        let new_id1 = ctx.input_id(key1).unwrap();
        assert_ne!(new_id1, id2);
        assert_eq!(ctx.input(new_id1).unwrap().focus, 0x22);
        assert_eq!(ctx.input(id2).unwrap().focus, 0);
    }

    #[test]
    fn class_info_properties_enum_winstation_and_hung_check() {
        let (mut ctx, key) = gui();
        let caller = Caller { pid: 1, tid: 1 };

        // Class info set/get via create_class.
        let mut ci = vec![0u8; g::shm::class_info::SIZE];
        ci[g::shm::class_info::style..][..4].copy_from_slice(&0x0008u32.to_le_bytes());
        ci.extend_from_slice(&"MyCls".encode_utf16().flat_map(|u| u.to_le_bytes()).collect::<Vec<_>>());
        let cr = call_c(&mut ctx, caller, g::REQ_create_class, 0, &ci, |b| {
            b[g::create_class::req::atom..][..4].copy_from_slice(&0xC100u32.to_le_bytes());
        }, crate::req_class::create_class);
        assert_eq!(cr.error, wire::STATUS_SUCCESS);
        let cls_idx = ctx.find_class(1, 0xC100, 0).unwrap();
        ctx.windows.get_mut(&0x22).unwrap().class = cls_idx;

        let sr = call_c(&mut ctx, caller, g::REQ_set_class_info, 0, &[], |b| {
            b[g::set_class_info::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::set_class_info::req::offset..][..4].copy_from_slice(&(-26i32 as u32).to_le_bytes());
            b[g::set_class_info::req::size..][..4].copy_from_slice(&4u32.to_le_bytes());
            b[g::set_class_info::req::new_info..][..8].copy_from_slice(&0x0028u64.to_le_bytes());
        }, crate::req_class::set_class_info);
        assert_eq!(u64_rep(&sr, g::set_class_info::rep::old_info), 0x0008);
        let gr = call_r(&mut ctx, g::REQ_get_class_info, 0, &[], |b| {
            b[g::get_class_info::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::get_class_info::req::offset..][..4].copy_from_slice(&(-26i32 as u32).to_le_bytes());
            b[g::get_class_info::req::size..][..4].copy_from_slice(&4u32.to_le_bytes());
        }, crate::req_class::get_class_info);
        assert_eq!(u64_rep(&gr, g::get_class_info::rep::info), 0x0028);

        // Window properties enumeration.
        let atom = ctx.atom_for_name(&"PropA".encode_utf16().collect::<Vec<_>>()).unwrap();
        ctx.windows.get_mut(&0x22).unwrap().props.push((atom, 0x1234));
        let pr = call_r(&mut ctx, g::REQ_get_window_properties, 256, &[], |b| {
            b[g::get_window_properties::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, crate::req_window::get_window_properties);
        assert_eq!(u32_rep(&pr, g::get_window_properties::rep::total), 1);
        assert_eq!(pr.data.len(), g::shm::property_data::SIZE);

        // enum_winstation + is_window_hung.
        ctx.winstations[0].name = "WinSta0".encode_utf16().collect();
        let er = call_c(&mut ctx, caller, g::REQ_enum_winstation, 256, &[], |_| {}, crate::req_station::enum_winstation);
        assert_eq!(u32_rep(&er, g::enum_winstation::rep::count), 1);

        ctx.queue_mut(key).unwrap().last_get_ms = 0;
        let hr = call_r(&mut ctx, g::REQ_is_window_hung, 0, &[], |b| {
            b[g::is_window_hung::req::win..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, crate::req_msg::is_window_hung);
        assert_eq!(hr.error, wire::STATUS_SUCCESS);
    }
}
