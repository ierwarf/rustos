//! Message queue requests: posting, sending, retrieving and replying.
//!
//! Follows Wine's server (`queue.c`) semantics so `win32u` runs unchanged:
//! `get_message` answers sent messages first, then posted, then quit, then
//! timers, and otherwise records the caller's wake masks and answers
//! `STATUS_PENDING`.
use crate::handlers::Caller;
use crate::input::{find_hw_target, HwMsg, MAX_HW_MSGS};
use crate::queue::{
    now_ms, Msg, SendResult, SendState, Sent, Timer, MAX_POSTED, MAX_SENT, MAX_TIMERS,
    MSG_HARDWARE, MSG_POSTED, QS_ALLINPUT, QS_ALLPOSTMESSAGE, QS_HARDWARE, QS_HOTKEY, QS_INPUT,
    QS_KEY, QS_MOUSEBUTTON, QS_MOUSEMOVE, QS_PAINT, QS_POSTMESSAGE, QS_RAWINPUT, QS_SENDMESSAGE,
    QS_SMRESULT, QS_TIMER, WM_PAINT, WM_QUIT,
};
use crate::server::{win32_error, Ctx, ERROR_INVALID_THREAD_ID, ERROR_INVALID_WINDOW_HANDLE};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

const STATUS_PENDING: u32 = 0x0000_0103;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_NO_MEMORY: u32 = wire::STATUS_NO_MEMORY;

const PM_REMOVE: u32 = 1;
const HWND_TOPMOST_FILTER: u32 = 0xFFFF_FFFF;

const MSG_ASCII: i32 = 0;
const MSG_UNICODE: i32 = 1;
const MSG_NOTIFY: i32 = 2;
const MSG_OTHER_PROCESS: i32 = 5;

fn key(caller: Caller) -> (u32, u32) {
    (caller.pid, caller.tid)
}

/// `get_msg_queue`: creates the caller's queue and input and returns the
/// queue's shared object locator.
pub fn get_msg_queue(ctx: &mut Ctx, caller: Caller) -> Reply {
    use g::get_msg_queue as f;
    if let Err(status) = ctx.ensure_queue(key(caller)) {
        return Reply::status(status);
    }
    let Some(shm) = ctx.queue(key(caller)).map(|q| q.shm) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::locator, shm.1);
    reply.set_u64(f::rep::locator + 8, shm.0);
    reply
}

/// `get_msg_queue_handle`: the client `ntdll` created the wake event and wrote
/// its published token at offset 12 of the request; the server only records it.
pub fn get_msg_queue_handle(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let token = request.u32_at(12);
    if token == 0 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let Some(queue) = ctx.queue_mut(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    queue.wake_token = token;
    ctx.wake_if_signaled(key(caller));
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn set_queue_mask(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_queue_mask as f;
    if ctx.queue(key(caller)).is_none() {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    }
    ctx.set_queue_masks(key(caller), request.u32_at(f::req::wake_mask), request.u32_at(f::req::changed_mask));
    let Some(queue) = ctx.queue(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::wake_bits, queue.wake_bits);
    reply.set_u32(f::rep::changed_bits, queue.changed_bits);
    reply
}

pub fn get_queue_status(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_queue_status as f;
    let Some(queue) = ctx.queue(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let (wake, changed) = (queue.wake_bits, queue.changed_bits);
    ctx.clear_changed_bits(key(caller), request.u32_at(f::req::clear_bits));
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::wake_bits, wake);
    reply.set_u32(f::rep::changed_bits, changed);
    reply
}

pub fn post_quit_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let Some(queue) = ctx.queue_mut(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    queue.quit = Some(request.u32_at(g::post_quit_message::req::exit_code) as i32);
    ctx.set_queue_bits(key(caller), QS_POSTMESSAGE | QS_ALLPOSTMESSAGE);
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn send_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::send_message as f;
    let invalid_thread = || Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    let Some(target) = ctx.thread_by_tid(request.u32_at(f::req::id)) else { return invalid_thread() };
    if ctx.queue(target).is_none() {
        return invalid_thread();
    }
    let kind = request.u32_at(f::req::r#type) as i32;
    let msg = Msg {
        win: request.u32_at(f::req::win),
        msg: request.u32_at(f::req::msg),
        wparam: request.u64_at(f::req::wparam),
        lparam: request.u64_at(f::req::lparam),
        kind,
        time: now_ms() as u32,
        data: request.data.to_vec(),
        ..Msg::default()
    };
    match kind {
        MSG_POSTED => {
            let Some(queue) = ctx.queue_mut(target) else {
                return invalid_thread();
            };
            if queue.posted.len() >= MAX_POSTED {
                return Reply::status(win32_error(crate::server::ERROR_NOT_ENOUGH_MEMORY));
            }
            queue.posted.push_back(msg);
            ctx.set_queue_bits(target, QS_POSTMESSAGE | QS_ALLPOSTMESSAGE);
        }
        MSG_ASCII | MSG_UNICODE | MSG_OTHER_PROCESS | MSG_NOTIFY => {
            let wants_result = kind != MSG_NOTIFY;
            let Some(sent_len) = ctx.queue(target).map(|q| q.sent.len()) else {
                return invalid_thread();
            };
            if sent_len >= MAX_SENT {
                return Reply::status(win32_error(crate::server::ERROR_NOT_ENOUGH_MEMORY));
            }
            let send_id = wants_result.then(|| {
                let id = ctx.next_send_id;
                ctx.next_send_id += 1;
                ctx.sends.insert(id, SendState { sender: key(caller), receiver: target, result: None });
                id
            });
            if let (Some(id), Some(sender)) = (send_id, ctx.queue_mut(key(caller))) {
                sender.pending_send = Some(id);
            }
            let Some(queue) = ctx.queue_mut(target) else {
                if let Some(id) = send_id {
                    ctx.sends.remove(&id);
                }
                if let Some(sender) = ctx.queue_mut(key(caller)) {
                    if sender.pending_send == send_id {
                        sender.pending_send = None;
                    }
                }
                return invalid_thread();
            };
            queue.sent.push_back(Sent { msg, send_id });
            ctx.set_queue_bits(target, QS_SENDMESSAGE);
        }
        // Callback and hook messages need the sender's callback table; they are
        // refused rather than silently dropped.
        _ => return Reply::status(wire::STATUS_NOT_IMPLEMENTED),
    }
    Reply::status(wire::STATUS_SUCCESS)
}

/// Whether `msg` passes the window filter of `get_message`.
fn window_matches(ctx: &Ctx, msg_win: u32, get_win: u32) -> bool {
    match get_win {
        0 => true,
        HWND_TOPMOST_FILTER => msg_win == 0,
        1 => true,
        win => msg_win != 0 && (msg_win == win || ctx.is_child_of(msg_win, win)),
    }
}

fn in_range(msg: u32, first: u32, last: u32) -> bool {
    msg >= first && msg <= last
}

fn fill_message(reply: &mut Reply, msg: &Msg, kind: i32) {
    use g::get_message::rep as r;
    reply.set_u32(r::win, msg.win);
    reply.set_u32(r::msg, msg.msg);
    reply.set_u64(r::wparam, msg.wparam);
    reply.set_u64(r::lparam, msg.lparam);
    reply.set_u32(r::r#type, kind as u32);
    reply.set_u32(r::x, msg.x as u32);
    reply.set_u32(r::y, msg.y as u32);
    reply.set_u32(r::time, msg.time);
    reply.set_u32(r::total, msg.data.len() as u32);
}

fn pack_hardware_msg(hw: &HwMsg, win: u32, code: u32) -> Msg {
    use g::shm::{hw_msg_source as src, hardware_msg_data as hmd};
    let mut data = vec![0u8; hmd::SIZE];
    data[hmd::info..hmd::info + 8].copy_from_slice(&hw.info.to_le_bytes());
    data[hmd::size..hmd::size + 4].copy_from_slice(&(hmd::SIZE as u32).to_le_bytes());
    data[hmd::hw_id..hmd::hw_id + 4].copy_from_slice(&hw.id.to_le_bytes());
    data[hmd::flags..hmd::flags + 4].copy_from_slice(&hw.flags.to_le_bytes());
    data[hmd::source + src::device..hmd::source + src::device + 4]
        .copy_from_slice(&hw.device.to_le_bytes());
    data[hmd::source + src::origin..hmd::source + src::origin + 4]
        .copy_from_slice(&hw.origin.to_le_bytes());
    Msg {
        win,
        msg: code,
        wparam: hw.wparam,
        lparam: hw.lparam,
        kind: MSG_HARDWARE,
        x: hw.x,
        y: hw.y,
        time: hw.time,
        data,
    }
}

fn next_hardware_message(
    ctx: &mut Ctx,
    me: (u32, u32),
    hw_id: u32,
    filter: u32,
    internal_only: bool,
) -> Option<Msg> {
    let input_id = ctx.input_id(me)?;
    let desktop = ctx.input(input_id)?.desktop;
    let mut index = 0;
    loop {
        let len = ctx.input(input_id)?.msgs.len();
        if index >= len {
            return None;
        }
        let hw = ctx.input(input_id)?.msgs[index].clone();
        if hw.id <= hw_id {
            index += 1;
            continue;
        }
        if internal_only && !hw.is_internal() {
            index += 1;
            continue;
        }
        let Some((win, code, target)) = find_hw_target(ctx, desktop, Some(input_id), &hw) else {
            let (empty, has_internal) = {
                let input = ctx.input_mut(input_id)?;
                input.msgs.remove(index);
                (input.msgs.is_empty(), input.msgs.iter().any(HwMsg::is_internal))
            };
            if empty {
                ctx.clear_queue_bits(me, QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_RAWINPUT);
            }
            if !has_internal {
                ctx.set_internal_bits(me, QS_HARDWARE, false);
            }
            continue;
        };
        if target != me {
            if let Some(other_id) = ctx.input_id(target) {
                if other_id != input_id {
                    ctx.input_mut(input_id)?.msgs.remove(index);
                    let bit = hw.queue_bit();
                    let is_int = hw.is_internal();
                    let Some(other) = ctx.input_mut(other_id) else {
                        continue;
                    };
                    if other.msgs.len() < MAX_HW_MSGS {
                        other.msgs.push_back(hw);
                        ctx.set_queue_bits(target, bit);
                        if is_int {
                            ctx.set_internal_bits(target, QS_HARDWARE, true);
                        }
                    }
                    continue;
                }
            }
            index += 1;
            continue;
        }
        if !internal_only && hw.queue_bit() & filter == 0 {
            index += 1;
            continue;
        }
        return Some(pack_hardware_msg(&hw, win, code));
    }
}

pub fn get_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_message as f;
    use g::get_message::req as r;
    let me = key(caller);
    if ctx.queue(me).is_none() {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    }
    ctx.touch_queue(me);
    let flags = request.u32_at(r::flags);
    let get_win = request.u32_at(r::get_win);
    let (first, mut last) = (request.u32_at(r::get_first), request.u32_at(r::get_last));
    if first == 0 && last == 0 {
        last = u32::MAX;
    }
    let hw_id = request.u32_at(r::hw_id);
    let (wake_mask, changed_mask) = (request.u32_at(r::wake_mask), request.u32_at(r::changed_mask));
    let internal = request.u32_at(r::internal) != 0;
    let remove = flags & PM_REMOVE != 0;
    let filter = match flags >> 16 {
        0 => QS_ALLINPUT,
        bits => bits,
    };

    // Messages sent to this thread come first.
    let sent = {
        let Some(queue) = ctx.queue_mut(me) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        queue.sent.pop_front().map(|sent| {
            queue.recv_send = sent.send_id;
            let none_left = queue.sent.is_empty();
            (sent, none_left)
        })
    };
    if let Some((sent, none_left)) = sent {
        if none_left {
            ctx.clear_queue_bits(me, QS_SENDMESSAGE);
        }
        return deliver(request, &sent.msg, sent.msg.kind);
    }

    if internal {
        if let Some(msg) = next_hardware_message(ctx, me, hw_id, QS_ALLINPUT, true) {
            return deliver(request, &msg, MSG_HARDWARE);
        }
        return Reply::status(STATUS_PENDING);
    }

    // Clear the changed bits this filter is about to examine.
    let mut clear = 0;
    if filter & QS_POSTMESSAGE != 0 {
        clear |= QS_POSTMESSAGE | QS_HOTKEY | QS_TIMER;
        if first == 0 && last == u32::MAX {
            clear |= QS_ALLPOSTMESSAGE;
        }
    }
    if filter & QS_INPUT != 0 {
        clear |= QS_INPUT;
    }
    if filter & QS_PAINT != 0 {
        clear |= QS_PAINT;
    }
    ctx.clear_changed_bits(me, clear);

    if filter & (QS_POSTMESSAGE | QS_HOTKEY) != 0 {
        let only_hotkey = filter & QS_POSTMESSAGE == 0;
        let position = {
            let Some(queue) = ctx.queue(me) else {
                return Reply::status(wire::STATUS_INVALID_HANDLE);
            };
            queue.posted.iter().position(|msg| {
                (!only_hotkey || msg.msg == crate::input::WM_HOTKEY)
                    && window_matches(ctx, msg.win, get_win)
                    && in_range(msg.msg, first, last)
            })
        };
        if let Some(position) = position {
            let (msg, empty, has_hotkey) = {
                let Some(queue) = ctx.queue_mut(me) else {
                    return Reply::status(wire::STATUS_INVALID_HANDLE);
                };
                let msg = if remove {
                    let Some(msg) = queue.posted.remove(position) else {
                        return Reply::status(STATUS_PENDING);
                    };
                    msg
                } else {
                    queue.posted[position].clone()
                };
                (
                    msg,
                    queue.posted.is_empty(),
                    queue.posted.iter().any(|m| m.msg == crate::input::WM_HOTKEY),
                )
            };
            if remove && empty {
                ctx.clear_queue_bits(me, QS_POSTMESSAGE | QS_ALLPOSTMESSAGE | QS_HOTKEY);
            } else if remove && !has_hotkey {
                ctx.clear_queue_bits(me, QS_HOTKEY);
            }
            return deliver(request, &msg, MSG_POSTED);
        }
        if !only_hotkey {
            let Some(quit) = ctx.queue(me).map(|q| q.quit) else {
                return Reply::status(wire::STATUS_INVALID_HANDLE);
            };
            if let Some(code) = quit {
                if in_range(WM_QUIT, first, last) {
                    if remove {
                        let Some(queue) = ctx.queue_mut(me) else {
                            return Reply::status(wire::STATUS_INVALID_HANDLE);
                        };
                        queue.quit = None;
                        if queue.posted.is_empty() {
                            ctx.clear_queue_bits(me, QS_POSTMESSAGE | QS_ALLPOSTMESSAGE);
                        }
                    }
                    let msg = Msg { msg: WM_QUIT, wparam: code as u32 as u64, time: now_ms() as u32, ..Msg::default() };
                    return deliver(request, &msg, MSG_POSTED);
                }
            }
        }
    }

    if filter & (QS_INPUT | QS_RAWINPUT) != 0 {
        if let Some(msg) = next_hardware_message(ctx, me, hw_id, filter, false) {
            return deliver(request, &msg, MSG_HARDWARE);
        }
    }

    if filter & QS_PAINT != 0 && in_range(WM_PAINT, first, last) {
        if let Some(paint_win) = crate::req_paint::next_paint_window(ctx, me, get_win) {
            let (x, y) = ctx.cursor_pos_for(me);
            let msg = Msg {
                win: paint_win,
                msg: WM_PAINT,
                x,
                y,
                time: now_ms() as u32,
                ..Msg::default()
            };
            return deliver(request, &msg, MSG_POSTED);
        }
    }

    if filter & QS_TIMER != 0 {
        let now = now_ms();
        let Some(queue) = ctx.queue(me) else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        let found = queue
            .timers
            .iter()
            .position(|t| t.due_ms <= now && window_matches(ctx, t.win, get_win) && in_range(t.msg, first, last));
        if let Some(index) = found {
            let Some(queue) = ctx.queue_mut(me) else {
                return Reply::status(wire::STATUS_INVALID_HANDLE);
            };
            let timer = &mut queue.timers[index];
            let msg = Msg {
                win: timer.win,
                msg: timer.msg,
                wparam: timer.id,
                lparam: timer.lparam,
                time: now as u32,
                ..Msg::default()
            };
            if remove {
                timer.due_ms = now + u64::from(timer.rate_ms.max(1));
                timer.published = false;
                ctx.reconcile_timer_readiness(me, now);
            }
            return deliver(request, &msg, MSG_POSTED);
        }
    }

    let _ = f::rep::SIZE;
    ctx.set_queue_masks(me, wake_mask, changed_mask);
    Reply::status(STATUS_PENDING)
}

/// Builds the `get_message` reply for `msg`; a data block larger than the
/// client's buffer is reported through `total` with `STATUS_BUFFER_OVERFLOW`.
fn deliver(request: &Request<'_>, msg: &Msg, kind: i32) -> Reply {
    let mut reply = Reply::status(if msg.data.len() > request.reply_size as usize {
        STATUS_BUFFER_OVERFLOW
    } else {
        wire::STATUS_SUCCESS
    });
    fill_message(&mut reply, msg, kind);
    reply.data = msg.data.clone();
    reply
}

pub fn reply_message(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::reply_message as f;
    let me = key(caller);
    let Some(id) = ctx.queue_mut(me).and_then(|queue| queue.recv_send.take()) else {
        return Reply::status(STATUS_ACCESS_DENIED);
    };
    if let Some(send) = ctx.sends.get_mut(&id) {
        send.result = Some(SendResult {
            value: request.u64_at(f::req::result),
            error: 0,
            data: request.data.to_vec(),
        });
        let sender = send.sender;
        ctx.set_queue_bits(sender, QS_SMRESULT);
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn get_message_reply(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_message_reply as f;
    let me = key(caller);
    let cancel = request.u32_at(f::req::cancel) != 0;
    let Some(id) = ctx.queue(me).and_then(|queue| queue.pending_send) else {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    };
    let done = ctx.sends.get(&id).is_some_and(|send| send.result.is_some());
    if !done && !cancel {
        return Reply::status(STATUS_PENDING);
    }
    let Some(queue) = ctx.queue_mut(me) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    queue.pending_send = None;
    ctx.clear_queue_bits(me, QS_SMRESULT);
    let Some(send) = ctx.sends.remove(&id) else { return Reply::status(wire::STATUS_INVALID_PARAMETER) };
    let Some(result) = send.result else {
        // Cancelled before the receiver answered.
        return Reply::status(wire::STATUS_SUCCESS);
    };
    let mut reply = Reply::status(result.error);
    reply.set_u64(f::rep::result, result.value);
    reply.data = result.data;
    reply
}

pub fn set_win_timer(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_win_timer as f;
    let me = key(caller);
    let win = request.u32_at(f::req::win);
    let msg = request.u32_at(f::req::msg);
    let rate = request.u32_at(f::req::rate).max(1);
    let mut id = request.u64_at(f::req::id);
    let lparam = request.u64_at(f::req::lparam);
    let Some(queue) = ctx.queue_mut(me) else { return Reply::status(wire::STATUS_INVALID_HANDLE) };
    if win == 0 && id == 0 {
        // A thread timer with no id gets a fresh one.
        id = (1..=u64::from(u16::MAX)).find(|c| !queue.timers.iter().any(|t| t.win == 0 && t.id == *c)).unwrap_or(0);
        if id == 0 {
            return Reply::status(STATUS_NO_MEMORY);
        }
    }
    let now = now_ms();
    let due_ms = now + u64::from(rate);
    if let Some(timer) = queue.timers.iter_mut().find(|t| t.win == win && t.id == id && t.msg == msg) {
        (timer.rate_ms, timer.lparam, timer.due_ms) = (rate, lparam, due_ms);
        timer.published = false;
    } else {
        if queue.timers.len() >= MAX_TIMERS {
            return Reply::status(STATUS_NO_MEMORY);
        }
        queue.timers.push(Timer { win, msg, id, lparam, rate_ms: rate, due_ms, published: false });
    }
    ctx.reconcile_timer_readiness(me, now);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::id, id);
    reply
}

pub fn kill_win_timer(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::kill_win_timer as f;
    let (win, id, msg) = (request.u32_at(f::req::win), request.u64_at(f::req::id), request.u32_at(f::req::msg));
    let me = key(caller);
    let Some(queue) = ctx.queue_mut(me) else { return Reply::status(wire::STATUS_INVALID_HANDLE) };
    let before = queue.timers.len();
    queue.timers.retain(|t| !(t.win == win && t.id == id && (msg == 0 || t.msg == msg)));
    if queue.timers.len() == before {
        return Reply::status(win32_error(crate::server::ERROR_INVALID_PARAMETER));
    }
    ctx.reconcile_timer_readiness(me, now_ms());
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn is_window_hung(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::is_window_hung as f;
    let Some(w) = ctx.windows.get(&request.u32_at(f::req::win)) else {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    };
    let hung = w.thread != 0
        && ctx
            .queue((w.process, w.thread))
            .is_some_and(|q| now_ms().saturating_sub(q.last_get_ms) > 5000);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::is_hung, u32::from(hung));
    reply
}
