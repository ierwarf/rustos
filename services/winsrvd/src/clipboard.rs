//! Per-winstation clipboard state and request handlers.
//!
//! - **Owner:** `winsrvd`. Each [`Winstation`] owns one [`Clipboard`].
//! - **Bounds:** at most [`MAX_CLIPBOARD_FORMATS`] formats and
//!   [`MAX_CLIPBOARD_BYTES`] per format; exceeding either refuses the request.
use crate::handlers::Caller;
use crate::queue::ThreadKey;
use crate::server::{
    win32_error, Ctx, ObjRef, UserHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_WINDOW_HANDLE,
    STATUS_OBJECT_NAME_NOT_FOUND,
};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

pub const MAX_CLIPBOARD_FORMATS: usize = 256;
pub const MAX_CLIPBOARD_BYTES: usize = 64 << 20;
pub const MAX_CLIPBOARD_LISTENERS: usize = 256;

const ERROR_CLIPBOARD_NOT_OPEN: u32 = 1418;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_PENDING: u32 = 0x0000_0103;

const WM_CLIPBOARDUPDATE: u32 = 0x031D;

const CF_TEXT: u32 = 1;
const CF_OEMTEXT: u32 = 7;
const CF_UNICODETEXT: u32 = 13;

#[derive(Clone, Debug)]
pub struct FormatEntry {
    pub format: u32,
    pub lcid: u32,
    pub seqno: u32,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct Clipboard {
    pub open_thread: Option<ThreadKey>,
    pub open_window: UserHandle,
    pub owner: UserHandle,
    pub owner_thread: Option<ThreadKey>,
    pub viewer: UserHandle,
    pub seqno: u32,
    pub pending_redraw: bool,
    pub formats: Vec<FormatEntry>,
    pub listeners: Vec<UserHandle>,
}

fn caller_winsta(ctx: &Ctx, caller: Caller) -> Option<usize> {
    let process = ctx.processes.get(&caller.pid)?;
    match process.handles.get(&process.winsta)? {
        ObjRef::Winsta(index) => Some(*index),
        ObjRef::Desktop(_) => None,
    }
}

fn key(caller: Caller) -> ThreadKey {
    (caller.pid, caller.tid)
}

fn notify_listeners(ctx: &mut Ctx, winsta: usize) {
    let listeners = ctx.winstations[winsta].clipboard.listeners.clone();
    for hwnd in listeners {
        ctx.post_to_window(hwnd, WM_CLIPBOARDUPDATE, 0, 0);
    }
}

fn synthesized_source(formats: &[FormatEntry], format: u32) -> u32 {
    if !matches!(format, CF_TEXT | CF_OEMTEXT | CF_UNICODETEXT) {
        return 0;
    }
    for candidate in [CF_UNICODETEXT, CF_TEXT, CF_OEMTEXT] {
        if candidate != format && formats.iter().any(|e| e.format == candidate) {
            return candidate;
        }
    }
    0
}

pub fn open_clipboard(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::open_clipboard as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let window = request.u32_at(f::req::window);
    if window != 0 && !ctx.windows.contains_key(&window) {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    }
    let me = key(caller);
    let cb = &mut ctx.winstations[winsta].clipboard;
    if cb.open_thread.is_some_and(|owner| owner != me) {
        let mut reply = Reply::status(win32_error(ERROR_ACCESS_DENIED));
        reply.set_u32(f::rep::owner, cb.owner);
        return reply;
    }
    cb.open_thread = Some(me);
    cb.open_window = window;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::owner, cb.owner);
    reply
}

pub fn close_clipboard(ctx: &mut Ctx, caller: Caller) -> Reply {
    use g::close_clipboard as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let me = key(caller);
    let cb = &mut ctx.winstations[winsta].clipboard;
    if cb.open_thread != Some(me) {
        return Reply::status(win32_error(ERROR_CLIPBOARD_NOT_OPEN));
    }
    cb.open_thread = None;
    cb.open_window = 0;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if cb.pending_redraw {
        cb.pending_redraw = false;
        reply.set_u32(f::rep::viewer, cb.viewer);
        reply.set_u32(f::rep::owner, cb.owner);
        notify_listeners(ctx, winsta);
    }
    reply
}

pub fn empty_clipboard(ctx: &mut Ctx, caller: Caller) -> Reply {
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let me = key(caller);
    let cb = &mut ctx.winstations[winsta].clipboard;
    if cb.open_thread != Some(me) {
        return Reply::status(win32_error(ERROR_CLIPBOARD_NOT_OPEN));
    }
    cb.formats.clear();
    cb.owner = cb.open_window;
    cb.owner_thread = Some(me);
    cb.seqno = cb.seqno.wrapping_add(1);
    cb.pending_redraw = true;
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn set_clipboard_data(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_clipboard_data as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let format = request.u32_at(f::req::format);
    let lcid = request.u32_at(f::req::lcid);
    if format == 0 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    if request.data.len() > MAX_CLIPBOARD_BYTES {
        return Reply::status(wire::STATUS_NO_MEMORY);
    }
    let me = key(caller);
    let cb = &mut ctx.winstations[winsta].clipboard;
    let is_open = cb.open_thread == Some(me);
    if !is_open && cb.owner_thread != Some(me) {
        return Reply::status(win32_error(ERROR_CLIPBOARD_NOT_OPEN));
    }
    cb.seqno = cb.seqno.wrapping_add(1);
    let seqno = cb.seqno;
    if let Some(entry) = cb.formats.iter_mut().find(|e| e.format == format) {
        entry.lcid = lcid;
        entry.seqno = seqno;
        entry.data = request.data.to_vec();
    } else {
        if cb.formats.len() >= MAX_CLIPBOARD_FORMATS {
            return Reply::status(wire::STATUS_NO_MEMORY);
        }
        cb.formats.push(FormatEntry {
            format,
            lcid,
            seqno,
            data: request.data.to_vec(),
        });
    }
    if is_open {
        cb.pending_redraw = true;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::seqno, seqno);
    reply
}

pub fn get_clipboard_data(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_clipboard_data as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let format = request.u32_at(f::req::format);
    let render = request.u32_at(f::req::render) != 0;
    let cached = request.u32_at(f::req::cached) != 0;
    let req_seqno = request.u32_at(f::req::seqno);
    let cb = &ctx.winstations[winsta].clipboard;

    let Some(entry) = cb.formats.iter().find(|e| e.format == format) else {
        let from = if render { synthesized_source(&cb.formats, format) } else { 0 };
        if from != 0 {
            let mut reply = Reply::status(wire::STATUS_SUCCESS);
            reply.set_u32(f::rep::from, from);
            reply.set_u32(f::rep::owner, cb.owner);
            reply.set_u32(f::rep::seqno, cb.seqno);
            return reply;
        }
        return Reply::status(STATUS_OBJECT_NAME_NOT_FOUND);
    };

    if entry.data.is_empty() {
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::owner, cb.owner);
        reply.set_u32(f::rep::seqno, entry.seqno);
        return reply;
    }

    if cached && req_seqno == entry.seqno {
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::owner, cb.owner);
        reply.set_u32(f::rep::seqno, entry.seqno);
        reply.set_u32(f::rep::total, entry.data.len() as u32);
        return reply;
    }

    let status = if entry.data.len() > request.reply_size as usize {
        STATUS_BUFFER_OVERFLOW
    } else {
        wire::STATUS_SUCCESS
    };
    let mut reply = Reply::status(status);
    reply.set_u32(f::rep::owner, cb.owner);
    reply.set_u32(f::rep::seqno, entry.seqno);
    reply.set_u32(f::rep::total, entry.data.len() as u32);
    if status == wire::STATUS_SUCCESS {
        reply.data = entry.data.clone();
    }
    reply
}

pub fn get_clipboard_formats(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_clipboard_formats as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let filter = request.u32_at(f::req::format);
    let cb = &ctx.winstations[winsta].clipboard;
    if filter != 0 {
        let available = u32::from(cb.formats.iter().any(|e| e.format == filter));
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::count, available);
        return reply;
    }
    let count = cb.formats.len();
    let bytes: Vec<u8> = cb.formats.iter().flat_map(|e| e.format.to_le_bytes()).collect();
    let status = if bytes.len() > request.reply_size as usize {
        STATUS_BUFFER_OVERFLOW
    } else {
        wire::STATUS_SUCCESS
    };
    let mut reply = Reply::status(status);
    reply.set_u32(f::rep::count, count as u32);
    if status == wire::STATUS_SUCCESS {
        reply.data = bytes;
    }
    reply
}

pub fn enum_clipboard_formats(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::enum_clipboard_formats as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let previous = request.u32_at(f::req::previous);
    let cb = &ctx.winstations[winsta].clipboard;
    if cb.open_thread != Some(key(caller)) {
        return Reply::status(win32_error(ERROR_CLIPBOARD_NOT_OPEN));
    }
    let next = if previous == 0 {
        cb.formats.first().map_or(0, |e| e.format)
    } else {
        cb.formats
            .iter()
            .position(|e| e.format == previous)
            .and_then(|pos| cb.formats.get(pos + 1))
            .map_or(0, |e| e.format)
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::format, next);
    reply
}

pub fn release_clipboard(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::release_clipboard as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let owner = request.u32_at(f::req::owner);
    let cb = &mut ctx.winstations[winsta].clipboard;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if owner != 0 && cb.owner == owner {
        cb.owner = 0;
        cb.owner_thread = None;
        cb.formats.clear();
        cb.seqno = cb.seqno.wrapping_add(1);
        reply.set_u32(f::rep::viewer, cb.viewer);
        reply.set_u32(f::rep::owner, 0);
        notify_listeners(ctx, winsta);
    } else {
        reply.set_u32(f::rep::owner, cb.owner);
    }
    reply
}

pub fn get_clipboard_info(ctx: &mut Ctx, caller: Caller) -> Reply {
    use g::get_clipboard_info as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let cb = &ctx.winstations[winsta].clipboard;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::window, cb.open_window);
    reply.set_u32(f::rep::owner, cb.owner);
    reply.set_u32(f::rep::viewer, cb.viewer);
    reply.set_u32(f::rep::seqno, cb.seqno);
    reply
}

pub fn set_clipboard_viewer(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_clipboard_viewer as f;
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let viewer = request.u32_at(f::req::viewer);
    let previous = request.u32_at(f::req::previous);
    if viewer != 0 && !ctx.windows.contains_key(&viewer) {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    }
    let cb = &mut ctx.winstations[winsta].clipboard;
    if previous == 0 {
        let old = std::mem::replace(&mut cb.viewer, viewer);
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::old_viewer, old);
        reply.set_u32(f::rep::owner, cb.owner);
        reply
    } else if cb.viewer == previous {
        cb.viewer = viewer;
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::old_viewer, previous);
        reply.set_u32(f::rep::owner, cb.owner);
        reply
    } else if cb.viewer != 0 {
        let mut reply = Reply::status(STATUS_PENDING);
        reply.set_u32(f::rep::old_viewer, cb.viewer);
        reply.set_u32(f::rep::owner, cb.owner);
        reply
    } else {
        Reply::status(wire::STATUS_INVALID_PARAMETER)
    }
}

pub fn add_clipboard_listener(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let window = request.u32_at(g::add_clipboard_listener::req::window);
    if !ctx.windows.contains_key(&window) {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    }
    let listeners = &mut ctx.winstations[winsta].clipboard.listeners;
    if !listeners.contains(&window) {
        if listeners.len() >= MAX_CLIPBOARD_LISTENERS {
            return Reply::status(wire::STATUS_NO_MEMORY);
        }
        listeners.push(window);
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn remove_clipboard_listener(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let Some(winsta) = caller_winsta(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let window = request.u32_at(g::remove_clipboard_listener::req::window);
    let listeners = &mut ctx.winstations[winsta].clipboard.listeners;
    let before = listeners.len();
    listeners.retain(|&h| h != window);
    if listeners.len() == before {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn thread_gone(ctx: &mut Ctx, key: ThreadKey) {
    for winsta in &mut ctx.winstations {
        let cb = &mut winsta.clipboard;
        if cb.open_thread == Some(key) {
            cb.open_thread = None;
            cb.open_window = 0;
            cb.pending_redraw = false;
        }
        if cb.owner_thread == Some(key) {
            cb.owner_thread = None;
            cb.owner = 0;
        }
    }
}

pub fn window_gone(ctx: &mut Ctx, handle: UserHandle) {
    for winsta in &mut ctx.winstations {
        let cb = &mut winsta.clipboard;
        if cb.open_window == handle {
            cb.open_window = 0;
            cb.open_thread = None;
            cb.pending_redraw = false;
        }
        if cb.owner == handle {
            cb.owner = 0;
            cb.owner_thread = None;
        }
        if cb.viewer == handle {
            cb.viewer = 0;
        }
        cb.listeners.retain(|&h| h != handle);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::tests::gui;
    use crate::wire::REQUEST_MAX_SIZE;

    fn call<F>(
        ctx: &mut Ctx,
        caller: Caller,
        id: u32,
        reply_size: u32,
        data: &[u8],
        fill: F,
        handler: fn(&mut Ctx, Caller, &Request<'_>) -> Reply,
    ) -> Reply
    where
        F: FnOnce(&mut [u8]),
    {
        let mut fixed = [0u8; REQUEST_MAX_SIZE];
        fill(&mut fixed);
        let request = Request { id, reply_size, fixed: &fixed, data };
        handler(ctx, caller, &request)
    }

    #[test]
    fn open_empty_set_get_enum_close_and_listeners() {
        let (mut ctx, key) = gui();
        let ws_h = ctx.processes.get_mut(&1).unwrap().alloc_handle(ObjRef::Winsta(0)).unwrap();
        ctx.processes.get_mut(&1).unwrap().winsta = ws_h;
        let caller = Caller { pid: key.0, tid: key.1 };

        let r = call(&mut ctx, caller, g::REQ_add_clipboard_listener, 0, &[], |b| {
            b[g::add_clipboard_listener::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, add_clipboard_listener);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        let r = call(&mut ctx, caller, g::REQ_open_clipboard, 0, &[], |b| {
            b[g::open_clipboard::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, open_clipboard);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        // Second thread cannot open while first thread holds it.
        ctx.thread_attached(1, 2);
        let other = Caller { pid: 1, tid: 2 };
        let r = call(&mut ctx, other, g::REQ_open_clipboard, 0, &[], |b| {
            b[g::open_clipboard::req::window..][..4].copy_from_slice(&0x24u32.to_le_bytes());
        }, open_clipboard);
        assert_eq!(r.error, win32_error(ERROR_ACCESS_DENIED));

        assert_eq!(empty_clipboard(&mut ctx, caller).error, wire::STATUS_SUCCESS);
        let payload = b"h\0i\0\0\0";
        let r = call(&mut ctx, caller, g::REQ_set_clipboard_data, 0, payload, |b| {
            b[g::set_clipboard_data::req::format..][..4].copy_from_slice(&CF_UNICODETEXT.to_le_bytes());
        }, set_clipboard_data);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        // Enumerate and query formats.
        let r = call(&mut ctx, caller, g::REQ_enum_clipboard_formats, 0, &[], |_| {}, enum_clipboard_formats);
        assert_eq!(u32::from_le_bytes(r.fixed[g::enum_clipboard_formats::rep::format..][..4].try_into().unwrap()), CF_UNICODETEXT);

        let r = call(&mut ctx, caller, g::REQ_get_clipboard_formats, 0, &[], |b| {
            b[g::get_clipboard_formats::req::format..][..4].copy_from_slice(&CF_UNICODETEXT.to_le_bytes());
        }, get_clipboard_formats);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_clipboard_formats::rep::count..][..4].try_into().unwrap()), 1);

        // Buffer overflow reports total; full read returns bytes; CF_TEXT synthesizes from CF_UNICODETEXT.
        let r = call(&mut ctx, caller, g::REQ_get_clipboard_data, 2, &[], |b| {
            b[g::get_clipboard_data::req::format..][..4].copy_from_slice(&CF_UNICODETEXT.to_le_bytes());
        }, get_clipboard_data);
        assert_eq!(r.error, STATUS_BUFFER_OVERFLOW);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_clipboard_data::rep::total..][..4].try_into().unwrap()), 6);

        let r = call(&mut ctx, caller, g::REQ_get_clipboard_data, 64, &[], |b| {
            b[g::get_clipboard_data::req::format..][..4].copy_from_slice(&CF_UNICODETEXT.to_le_bytes());
        }, get_clipboard_data);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(r.data, payload);

        let r = call(&mut ctx, caller, g::REQ_get_clipboard_data, 64, &[], |b| {
            b[g::get_clipboard_data::req::format..][..4].copy_from_slice(&CF_TEXT.to_le_bytes());
            b[g::get_clipboard_data::req::render..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, get_clipboard_data);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_clipboard_data::rep::from..][..4].try_into().unwrap()), CF_UNICODETEXT);

        // Close clipboard notifies listener via WM_CLIPBOARDUPDATE.
        let r = close_clipboard(&mut ctx, caller);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(ctx.queue(key).unwrap().posted.back().unwrap().msg, WM_CLIPBOARDUPDATE);
    }

    #[test]
    fn viewer_chain_and_teardown() {
        let (mut ctx, key) = gui();
        let ws_h = ctx.processes.get_mut(&1).unwrap().alloc_handle(ObjRef::Winsta(0)).unwrap();
        ctx.processes.get_mut(&1).unwrap().winsta = ws_h;
        let caller = Caller { pid: key.0, tid: key.1 };

        let r = call(&mut ctx, caller, g::REQ_set_clipboard_viewer, 0, &[], |b| {
            b[g::set_clipboard_viewer::req::viewer..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_clipboard_viewer);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        // Mismatched previous returns STATUS_PENDING with head viewer.
        let r = call(&mut ctx, caller, g::REQ_set_clipboard_viewer, 0, &[], |b| {
            b[g::set_clipboard_viewer::req::viewer..][..4].copy_from_slice(&0u32.to_le_bytes());
            b[g::set_clipboard_viewer::req::previous..][..4].copy_from_slice(&0x24u32.to_le_bytes());
        }, set_clipboard_viewer);
        assert_eq!(r.error, STATUS_PENDING);
        assert_eq!(u32::from_le_bytes(r.fixed[g::set_clipboard_viewer::rep::old_viewer..][..4].try_into().unwrap()), 0x22);

        window_gone(&mut ctx, 0x22);
        assert_eq!(ctx.winstations[0].clipboard.viewer, 0);
        thread_gone(&mut ctx, key);
        assert!(ctx.winstations[0].clipboard.open_thread.is_none());
    }
}
