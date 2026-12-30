//! Windows and user handles.
//!
//! A window is a user-handle slot plus a shared `window_shm_t` object. The
//! desktop and message windows are server-owned (no thread): a desktop with no
//! shell process gets them on first use, as Wine does for a service desktop.
//! Window rectangles are stored as `win32u` sends them, relative to the
//! parent's client area; conversions happen on demand.
use crate::handlers::Caller;
use crate::req_station::units;
use crate::server::{
    win32_error, Ctx, Layered, ObjRef, Paint, Rect, UserHandle, Window, DESKTOP_ATOM,
    ERROR_ACCESS_DENIED, ERROR_INVALID_INDEX, ERROR_INVALID_WINDOW_HANDLE,
    ERROR_NOT_ENOUGH_MEMORY, NTUSER_OBJ_WINDOW,
};
use crate::session::Entry;
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

const WS_POPUP: u32 = 0x8000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CLIPCHILDREN: u32 = 0x0200_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;

const SWP_NOSIZE: u32 = 0x0001;
const SWP_NOMOVE: u32 = 0x0002;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SWP_HIDEWINDOW: u32 = 0x0080;

const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;
const GWLP_ID: i32 = -12;
const GWLP_HINSTANCE: i32 = -6;
const GWLP_WNDPROC: i32 = -4;
const GWLP_USERDATA: i32 = -21;

const ERROR_CANNOT_FIND_WND_CLASS: u32 = 1407;
const ERROR_INVALID_PARAMETER: u32 = 87;

const COORDS_CLIENT: u32 = 0;
const COORDS_WINDOW: u32 = 1;
const COORDS_PARENT: u32 = 2;
const COORDS_SCREEN: u32 = 3;

pub struct NewWindow {
    pub parent: UserHandle,
    pub owner: UserHandle,
    pub class: usize,
    pub process: u32,
    pub thread: u32,
    pub style: u32,
    pub ex_style: u32,
    pub instance: u64,
    pub is_message: bool,
    /// Creator's DPI awareness context and the monitor DPI the window starts
    /// on (`struct ratio`: u16 numerator, u16 denominator), as the client
    /// computed them; win32u derives every window rectangle mapping from these.
    pub dpi_context: u32,
    pub dpi: [u8; 4],
    pub raw_dpi: [u8; 4],
}

/// 96 DPI as a `struct ratio`, for the windows the server makes itself.
const DEFAULT_DPI_RATIO: [u8; 4] = [96, 0, 1, 0];

fn invalid_window() -> Reply {
    Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE))
}

fn rect_at(request: &Request<'_>, at: usize) -> Rect {
    let word = |i: usize| request.u32_at(at + i * 4) as i32;
    [word(0), word(1), word(2), word(3)]
}

fn set_rect(reply: &mut Reply, at: usize, rect: Rect) {
    for (index, value) in rect.iter().enumerate() {
        reply.set_u32(at + index * 4, *value as u32);
    }
}

/// Creates the window object, its shared memory and its handle.
pub fn make_window(ctx: &mut Ctx, new: NewWindow) -> Result<UserHandle, u32> {
    use g::shm::window_shm as w;
    let (class_shm, fnid, ansi, win_extra, wndproc) = {
        let Some(class) = ctx.classes.get(new.class).and_then(Option::as_ref) else {
            return Err(win32_error(ERROR_CANNOT_FIND_WND_CLASS));
        };
        let Some(wndproc) = wire::read_u64_le(&class.info, g::shm::class_info::wndproc) else {
            return Err(wire::STATUS_INVALID_PARAMETER);
        };
        (class.shm, class.fnid, class.ansi, class.win_extra as usize, wndproc)
    };
    let payload = w::extra + win_extra;
    let Some(shm) = ctx.session.create_object(payload) else {
        return Err(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    let Some((_, handle)) = ctx.alloc_user_handle() else {
        ctx.session.destroy_object(shm.0, payload);
        return Err(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    ctx.session.write_object(shm.0, |p| {
        p.u64(w::class, class_shm.1);
        p.u64(w::class + 8, class_shm.0);
        p.u32(w::fnid, fnid);
        p.u32(w::ansi, ansi);
        p.u32(w::dpi_context, new.dpi_context);
        p.bytes(w::dpi, &new.dpi);
        p.bytes(w::raw_dpi, &new.raw_dpi);
        p.u32(w::extra_size, win_extra as u32);
        p.u64(w::info + g::shm::window_info::instance, new.instance);
        p.u64(w::info + g::shm::window_info::wndproc, wndproc);
    });
    ctx.publish_entry(
        handle,
        Entry {
            offset: shm.0,
            tid: new.thread,
            pid: new.process,
            id: shm.1,
            kind: NTUSER_OBJ_WINDOW,
            generation: (handle >> 16) as u16,
        },
    );
    if let Some(Some(class)) = ctx.classes.get_mut(new.class) {
        class.windows += 1;
    }
    if !new.is_message {
        if let Some(parent) = ctx.windows.get_mut(&new.parent) {
            parent.children.insert(0, handle);
        }
    }
    ctx.windows.insert(
        handle,
        Window {
            handle,
            parent: new.parent,
            owner: new.owner,
            class: new.class,
            process: new.process,
            thread: new.thread,
            style: new.style,
            ex_style: new.ex_style,
            shm,
            shm_payload: payload,
            children: Vec::new(),
            is_message: new.is_message,
            window_rect: [0; 4],
            client_rect: [0; 4],
            visible_rect: [0; 4],
            text: Vec::new(),
            props: Vec::new(),
            win_extra,
            paint: Paint::default(),
            layered: Layered::default(),
            last_active: handle,
        },
    );
    Ok(handle)
}

fn desktop_index(ctx: &Ctx, caller: Caller) -> Option<usize> {
    let handle = ctx.threads.get(&(caller.pid, caller.tid))?.desktop;
    match ctx.processes.get(&caller.pid)?.handles.get(&handle)? {
        ObjRef::Desktop(index) => Some(*index),
        ObjRef::Winsta(_) => None,
    }
}

/// Creates the desktop and message windows of `desktop` if it has none.
fn ensure_desktop_windows(ctx: &mut Ctx, caller: Caller, desktop: usize) -> Result<(), u32> {
    if ctx.desktops[desktop].top_window != 0 {
        return Ok(());
    }
    let class_of = |ctx: &Ctx, atom: u16| {
        ctx.find_class(caller.pid, atom, 0)
            .ok_or(win32_error(crate::server::ERROR_CLASS_DOES_NOT_EXIST))
    };
    let desktop_class = class_of(ctx, DESKTOP_ATOM)?;
    let top = make_window(
        ctx,
        NewWindow {
            parent: 0,
            owner: 0,
            class: desktop_class,
            process: 0,
            thread: 0,
            style: WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS,
            ex_style: 0,
            instance: 0,
            is_message: false,
            dpi_context: 0,
            dpi: DEFAULT_DPI_RATIO,
            raw_dpi: DEFAULT_DPI_RATIO,
        },
    )?;
    let message_atom = ctx.atom_for_name(&"Message".encode_utf16().collect::<Vec<u16>>());
    let message = match message_atom
        .ok_or(win32_error(ERROR_NOT_ENOUGH_MEMORY))
        .and_then(|atom| class_of(ctx, atom))
        .and_then(|class| {
            make_window(
                ctx,
                NewWindow {
                    parent: top,
                    owner: 0,
                    class,
                    process: 0,
                    thread: 0,
                    style: WS_POPUP,
                    ex_style: 0,
                    instance: 0,
                    is_message: true,
                    dpi_context: 0,
                    dpi: DEFAULT_DPI_RATIO,
                    raw_dpi: DEFAULT_DPI_RATIO,
                },
            )
        }) {
        Ok(handle) => handle,
        Err(status) => {
            ctx.destroy_window_tree(top);
            return Err(status);
        }
    };
    ctx.desktops[desktop].top_window = top;
    ctx.desktops[desktop].msg_window = message;
    crate::req_station::apply_virtual_screen(ctx, desktop);
    Ok(())
}

pub fn get_desktop_window(ctx: &mut Ctx, caller: Caller, _request: &Request<'_>) -> Reply {
    use g::get_desktop_window as f;
    let Some(desktop) = desktop_index(ctx, caller) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if let Err(status) = ensure_desktop_windows(ctx, caller, desktop) {
        return Reply::status(status);
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::top_window, ctx.desktops[desktop].top_window);
    reply.set_u32(f::rep::msg_window, ctx.desktops[desktop].msg_window);
    reply
}

pub fn alloc_user_handle(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::alloc_user_handle as f;
    let Ok(kind) = u16::try_from(request.u32_at(f::req::r#type)) else {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    };
    if kind == 0 {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    let Some(handle) = ctx.alloc_client_user_handle(caller.pid, kind) else {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    ctx.publish_entry(
        handle,
        Entry {
            offset: 0,
            tid: caller.tid,
            pid: caller.pid,
            id: 0,
            kind,
            generation: (handle >> 16) as u16,
        },
    );
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::handle, handle);
    reply
}

pub fn free_user_handle(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::free_user_handle as f;
    let handle = request.u32_at(f::req::handle);
    let Ok(kind) = u16::try_from(request.u32_at(f::req::r#type)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if !ctx.free_client_user_handle(caller.pid, kind, handle) {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn create_window(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::create_window as f;
    let Some(desktop) = desktop_index(ctx, caller) else {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    };
    let name = units(request.data);
    let atom = match request.u32_at(f::req::atom) as u16 {
        0 => match ctx.atom_for_name(&name) {
            Some(atom) => atom,
            None => return Reply::status(win32_error(ERROR_CANNOT_FIND_WND_CLASS)),
        },
        atom => atom,
    };
    let Some(class) = ctx.find_class(caller.pid, atom, request.u64_at(f::req::class_instance)) else {
        return Reply::status(win32_error(ERROR_CANNOT_FIND_WND_CLASS));
    };
    let mut parent = request.u32_at(f::req::parent);
    let mut owner = request.u32_at(f::req::owner);
    let top = ctx.desktops[desktop].top_window;
    if parent == 0 {
        if atom == DESKTOP_ATOM {
            if top != 0 {
                return Reply::status(win32_error(ERROR_ACCESS_DENIED));
            }
        } else {
            parent = top;
        }
    } else if !ctx.windows.contains_key(&parent) {
        return invalid_window();
    }
    if owner != 0 {
        // The owner is always a top-level window.
        while let Some(window) = ctx.windows.get(&owner) {
            if window.parent == 0 || window.parent == top {
                break;
            }
            owner = window.parent;
        }
        if !ctx.windows.contains_key(&owner) {
            return invalid_window();
        }
    }
    let new = NewWindow {
        parent,
        owner,
        class,
        process: caller.pid,
        thread: caller.tid,
        style: request.u32_at(f::req::style),
        ex_style: request.u32_at(f::req::ex_style),
        instance: request.u64_at(f::req::instance),
        is_message: false,
        dpi_context: request.u32_at(f::req::dpi_context),
        dpi: request.u32_at(f::req::dpi).to_le_bytes(),
        raw_dpi: request.u32_at(f::req::raw_dpi).to_le_bytes(),
    };
    let handle = match make_window(ctx, new) {
        Ok(handle) => handle,
        Err(status) => return Reply::status(status),
    };
    if atom == DESKTOP_ATOM {
        ctx.desktops[desktop].top_window = handle;
    }
    let class_ptr = ctx.classes[class].as_ref().map_or(0, |class| class.client_ptr);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::handle, handle);
    reply.set_u32(f::rep::parent, parent);
    reply.set_u32(f::rep::owner, owner);
    reply.set_u64(f::rep::class_ptr, class_ptr);
    reply
}

pub fn destroy_window(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    let handle = request.u32_at(g::destroy_window::req::handle);
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    ctx.destroy_window_tree(handle);
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn init_window_info(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::init_window_info as f;
    let Some(window) = ctx.windows.get_mut(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    window.style = request.u32_at(f::req::style);
    window.ex_style = request.u32_at(f::req::ex_style);
    Reply::status(wire::STATUS_SUCCESS)
}

fn sibling_position(ctx: &Ctx, window: &Window) -> Option<(usize, usize)> {
    let siblings = &ctx.windows.get(&window.parent)?.children;
    Some((siblings.iter().position(|&h| h == window.handle)?, siblings.len()))
}

pub fn get_window_tree(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_tree as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::parent, window.parent);
    reply.set_u32(f::rep::owner, window.owner);
    if let (Some((at, len)), Some(parent)) = (sibling_position(ctx, window), ctx.windows.get(&window.parent)) {
        let siblings = &parent.children;
        reply.set_u32(f::rep::next_sibling, siblings.get(at + 1).copied().unwrap_or(0));
        reply.set_u32(f::rep::prev_sibling, if at > 0 { siblings[at - 1] } else { 0 });
        reply.set_u32(f::rep::first_sibling, siblings[0]);
        reply.set_u32(f::rep::last_sibling, siblings[len - 1]);
    }
    reply.set_u32(f::rep::first_child, window.children.first().copied().unwrap_or(0));
    reply.set_u32(f::rep::last_child, window.children.last().copied().unwrap_or(0));
    reply
}

/// Reads or writes the `info` fields kept in the window's shared object.
fn read_info(ctx: &Ctx, window: &Window, offset: i32, size: u32) -> Result<u64, u32> {
    use g::shm::{window_info as wi, window_shm as w};
    let _ = ctx;
    let value = |at: usize| ctx.session.read_u64(window.shm.0, at);
    Ok(match offset {
        GWL_STYLE => u64::from(window.style),
        GWL_EXSTYLE => u64::from(window.ex_style),
        GWLP_ID => value(w::info + wi::id),
        GWLP_HINSTANCE => value(w::info + wi::instance),
        GWLP_WNDPROC => value(w::info + wi::wndproc),
        GWLP_USERDATA => value(w::info + wi::user_data),
        offset if offset >= 0 => {
            let (offset, size) = (offset as usize, size as usize);
            if !matches!(size, 1 | 2 | 4 | 8)
                || offset.checked_add(size).is_none_or(|end| end > window.win_extra)
            {
                return Err(win32_error(ERROR_INVALID_INDEX));
            }
            ctx.session.read_bytes(window.shm.0, w::extra + offset, size)
        }
        _ => return Err(win32_error(ERROR_INVALID_INDEX)),
    })
}

pub fn get_window_info(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_info as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    let (offset, size) = (request.u32_at(f::req::offset) as i32, request.u32_at(f::req::size));
    // `GetLastActivePopup` asks only for `last_active` with no field (size 0).
    let info = match if size == 0 { Ok(0) } else { read_info(ctx, window, offset, size) } {
        Ok(info) => info,
        Err(status) => {
            let (handle, win_extra) = (window.handle, window.win_extra);
            if ctx.failure_loggable(usize::MAX, handle ^ offset as u32) {
                ctx.log.push(format!(
                    "winsrvd: get_window_info rejected handle={handle:#x} offset={offset} size={size} win_extra={win_extra}"
                ));
            }
            return Reply::status(status);
        }
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::last_active, window.last_active);
    reply.set_u64(f::rep::info, info);
    reply
}

pub fn set_window_info(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::shm::{window_info as wi, window_shm as w};
    use g::set_window_info as f;
    let handle = request.u32_at(f::req::handle);
    let (offset, size) = (request.u32_at(f::req::offset) as i32, request.u32_at(f::req::size));
    let new = request.u64_at(f::req::new_info);
    let Some(window) = ctx.windows.get(&handle) else { return invalid_window() };
    if window.process != caller.pid && window.process != 0 {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }
    let old = match read_info(ctx, window, offset, size) {
        Ok(old) => old,
        Err(status) => return Reply::status(status),
    };
    let shm = window.shm.0;
    let at = match offset {
        GWL_STYLE | GWL_EXSTYLE => None,
        GWLP_ID => Some((w::info + wi::id, 8)),
        GWLP_HINSTANCE => Some((w::info + wi::instance, 8)),
        GWLP_WNDPROC => Some((w::info + wi::wndproc, 8)),
        GWLP_USERDATA => Some((w::info + wi::user_data, 8)),
        offset => Some((w::extra + offset as usize, size as usize)),
    };
    let old_ansi = ctx.session.read_u64(shm, w::ansi) as u32;
    match offset {
        GWL_STYLE => {
            let Some(window) = ctx.windows.get_mut(&handle) else { return invalid_window() };
            window.style = new as u32;
        }
        GWL_EXSTYLE => {
            let Some(window) = ctx.windows.get_mut(&handle) else { return invalid_window() };
            window.ex_style = new as u32;
        }
        _ => {
            let Some((at, width)) = at else {
                return Reply::status(win32_error(ERROR_INVALID_INDEX));
            };
            let is_wndproc = offset == GWLP_WNDPROC;
            let ansi = request.u32_at(f::req::new_ansi);
            ctx.session.write_object(shm, |p| {
                match width {
                    1 => p.u8(at, new as u8),
                    2 => p.u16(at, new as u16),
                    4 => p.u32(at, new as u32),
                    8 => p.u64(at, new),
                    _ => unreachable!("read_info validated width in {{1, 2, 4, 8}}"),
                }
                if is_wndproc {
                    p.u32(w::ansi, ansi);
                }
            });
        }
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::old_info, old);
    reply.set_u32(f::rep::old_ansi, old_ansi);
    reply
}

pub fn set_window_fnid(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::shm::window_shm as w;
    use g::set_window_fnid as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    let fnid = request.u32_at(f::req::atom);
    ctx.session.write_object(window.shm.0, |p| p.u32(w::fnid, fnid));
    Reply::status(wire::STATUS_SUCCESS)
}

/// Moves `handle` within its parent's child list per `insert_after`
/// (`0` top, `1` bottom, `-1` topmost, `-2` not topmost, else after a sibling).
fn restack(ctx: &mut Ctx, handle: UserHandle, insert_after: u32) {
    let Some(parent) = ctx.windows.get(&handle).map(|w| w.parent) else { return };
    let Some(siblings) = ctx.windows.get_mut(&parent).map(|w| &mut w.children) else { return };
    siblings.retain(|&h| h != handle);
    match insert_after {
        1 => siblings.push(handle),
        0 | 0xFFFF_FFFF | 0xFFFF_FFFE => siblings.insert(0, handle),
        after => match siblings.iter().position(|&h| h == after) {
            Some(at) => siblings.insert(at + 1, handle),
            None => siblings.insert(0, handle),
        },
    }
}

pub fn set_window_pos(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_window_pos as f;
    let handle = request.u32_at(f::req::handle);
    let raw_flags = request.u32_at(f::req::swp_flags);
    let flags = raw_flags & 0xFFFF;
    let paint_flags = raw_flags >> 16;
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let was_visible = crate::geometry::is_visible(ctx, handle);
    let window_rect = rect_at(request, f::req::window);
    let client_rect = rect_at(request, f::req::client);
    // Extra data: visible rect, surface rect, valid rect (in that order).
    let rect_from = |start: usize| -> Option<Rect> {
        Some([
            wire::read_i32_le(request.data, start)?,
            wire::read_i32_le(request.data, start + 4)?,
            wire::read_i32_le(request.data, start + 8)?,
            wire::read_i32_le(request.data, start + 12)?,
        ])
    };
    let visible = if request.data.len() >= 16 {
        rect_from(0).unwrap_or(window_rect)
    } else {
        window_rect
    };
    let surface_rect = if request.data.len() >= 32 {
        rect_from(16).unwrap_or(visible)
    } else {
        visible
    };
    let valid_rect = if request.data.len() >= 48 { rect_from(32) } else { None };

    let old_rect = {
        let Some(window) = ctx.windows.get_mut(&handle) else {
            return invalid_window();
        };
        let old = window.window_rect;
        window.window_rect = window_rect;
        window.client_rect = client_rect;
        window.visible_rect = visible;
        window.paint.surface_rect = surface_rect;
        window.paint.winpos_flags = paint_flags;
        if flags & SWP_SHOWWINDOW != 0 {
            window.style |= WS_VISIBLE;
        }
        if flags & SWP_HIDEWINDOW != 0 {
            window.style &= !WS_VISIBLE;
        }
        old
    };
    let _ = (SWP_NOSIZE, SWP_NOMOVE);
    if flags & SWP_NOZORDER == 0 {
        restack(ctx, handle, request.u32_at(f::req::previous));
    }
    crate::req_paint::on_window_pos_changed(ctx, handle, was_visible, old_rect, flags, valid_rect);
    let Some(window) = ctx.windows.get(&handle) else {
        return invalid_window();
    };
    let (style, ex_style) = (window.style, window.ex_style);
    let surface_win = crate::req_paint::surface_owner(ctx, handle);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::new_style, style);
    reply.set_u32(f::rep::new_ex_style, ex_style);
    reply.set_u32(f::rep::surface_win, surface_win);
    reply
}

fn origin_in_screen(ctx: &Ctx, handle: UserHandle) -> (i32, i32) {
    // Sum of the client origins of every ancestor.
    let (mut x, mut y) = (0, 0);
    let mut current = ctx.windows.get(&handle).map(|w| w.parent);
    while let Some(parent) = current.filter(|&p| p != 0) {
        let Some(window) = ctx.windows.get(&parent) else { break };
        x += window.client_rect[0];
        y += window.client_rect[1];
        current = Some(window.parent);
    }
    (x, y)
}

fn offset_rect(rect: Rect, dx: i32, dy: i32) -> Rect {
    [rect[0] + dx, rect[1] + dy, rect[2] + dx, rect[3] + dy]
}

pub fn get_window_rectangles(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_rectangles as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    let (mut rects, origin) = ([window.window_rect, window.client_rect, window.visible_rect], (0, 0));
    let _ = origin;
    let (dx, dy) = match request.u32_at(f::req::relative) {
        COORDS_PARENT => (0, 0),
        COORDS_SCREEN => origin_in_screen(ctx, window.handle),
        COORDS_WINDOW => (-window.window_rect[0], -window.window_rect[1]),
        COORDS_CLIENT => (-window.client_rect[0], -window.client_rect[1]),
        _ => return Reply::status(win32_error(ERROR_INVALID_PARAMETER)),
    };
    for rect in &mut rects {
        *rect = offset_rect(*rect, dx, dy);
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    set_rect(&mut reply, f::rep::window, rects[0]);
    set_rect(&mut reply, f::rep::client, rects[1]);
    set_rect(&mut reply, f::rep::visible, rects[2]);
    reply
}

fn is_ancestor(ctx: &Ctx, ancestor: UserHandle, mut window: UserHandle) -> bool {
    while let Some(w) = ctx.windows.get(&window) {
        if w.parent == ancestor {
            return true;
        }
        window = w.parent;
        if window == 0 {
            break;
        }
    }
    false
}

pub fn set_parent(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_parent as f;
    let handle = request.u32_at(f::req::handle);
    let mut parent = request.u32_at(f::req::parent);
    let Some(window) = ctx.windows.get(&handle) else { return invalid_window() };
    let old_parent = window.parent;
    if parent == 0 {
        parent = ctx.desktops.iter().map(|d| d.top_window).find(|&top| top != 0 && top != handle).unwrap_or(0);
    }
    if !ctx.windows.contains_key(&parent) || parent == handle || is_ancestor(ctx, handle, parent) {
        return invalid_window();
    }
    if let Some(old) = ctx.windows.get_mut(&old_parent) {
        old.children.retain(|&h| h != handle);
    }
    let Some(parent_win) = ctx.windows.get_mut(&parent) else {
        return invalid_window();
    };
    parent_win.children.insert(0, handle);
    let Some(window) = ctx.windows.get_mut(&handle) else {
        if let Some(parent_win) = ctx.windows.get_mut(&parent) {
            parent_win.children.retain(|&h| h != handle);
        }
        return invalid_window();
    };
    window.parent = parent;
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::old_parent, old_parent);
    reply.set_u32(f::rep::full_parent, parent);
    reply
}

pub fn set_window_owner(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_window_owner as f;
    let handle = request.u32_at(f::req::handle);
    let owner = request.u32_at(f::req::owner);
    if owner != 0 && !ctx.windows.contains_key(&owner) {
        return invalid_window();
    }
    let Some(window) = ctx.windows.get_mut(&handle) else { return invalid_window() };
    let previous = std::mem::replace(&mut window.owner, owner);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::full_owner, owner);
    reply.set_u32(f::rep::prev_owner, previous);
    reply
}

pub fn set_window_text(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    let Some(window) = ctx.windows.get_mut(&request.u32_at(g::set_window_text::req::handle)) else {
        return invalid_window();
    };
    window.text = units(request.data);
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn get_window_text(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_text as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::length, (window.text.len() * 2) as u32);
    reply.data = window.text.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    reply
}

const MAX_WINDOW_PROPS: usize = 1024;

fn find_property_atom(ctx: &Ctx, atom: u16, name: &[u8]) -> Option<u16> {
    if atom != 0 {
        return Some(atom);
    }
    if name.len() % 2 != 0 {
        return None;
    }
    ctx.find_atom_for_name(&units(name))
}

fn alloc_property_atom(ctx: &mut Ctx, atom: u16, name: &[u8]) -> Option<u16> {
    if atom != 0 {
        return Some(atom);
    }
    if name.len() % 2 != 0 {
        return None;
    }
    ctx.atom_for_name(&units(name))
}

pub fn get_window_property(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_property as f;
    let handle = request.u32_at(f::req::window);
    let Some(window) = ctx.windows.get(&handle) else { return invalid_window() };
    let atom = find_property_atom(ctx, request.u32_at(f::req::atom) as u16, request.data);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    let data = atom.and_then(|atom| window.props.iter().find(|(a, _)| *a == atom)).map_or(0, |(_, data)| *data);
    reply.set_u64(f::rep::data, data);
    reply
}

pub fn set_window_property(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_window_property as f;
    let handle = request.u32_at(f::req::window);
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let Some(atom) = alloc_property_atom(ctx, request.u32_at(f::req::atom) as u16, request.data) else {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    let data = request.u64_at(f::req::data);
    let Some(window) = ctx.windows.get_mut(&handle) else { return invalid_window() };
    match window.props.iter_mut().find(|(a, _)| *a == atom) {
        Some(slot) => slot.1 = data,
        None => {
            if window.props.len() >= MAX_WINDOW_PROPS {
                return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
            }
            window.props.push((atom, data));
        }
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn remove_window_property(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::remove_window_property as f;
    let handle = request.u32_at(f::req::window);
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let atom = find_property_atom(ctx, request.u32_at(f::req::atom) as u16, request.data);
    let Some(window) = ctx.windows.get_mut(&handle) else { return invalid_window() };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if let Some(index) = atom.and_then(|atom| window.props.iter().position(|(a, _)| *a == atom)) {
        reply.set_u64(f::rep::data, window.props.remove(index).1);
    }
    reply
}

pub fn get_window_parents(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_parents as f;
    let mut handle = request.u32_at(f::req::handle);
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let mut parents = Vec::new();
    while let Some(parent) = ctx.windows.get(&handle).map(|w| w.parent).filter(|&p| p != 0) {
        parents.push(parent);
        handle = parent;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::count, parents.len() as u32);
    reply.data = parents.iter().flat_map(|h| h.to_le_bytes()).collect();
    reply
}

/// `get_window_list`: the children of `handle` (or of the desktop) in z-order,
/// optionally restricted to one thread and descending into children.
pub fn get_window_list(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_window_list as f;
    let handle = request.u32_at(f::req::handle);
    let tid = request.u32_at(f::req::tid);
    let descend = request.u32_at(f::req::children) != 0;
    let mut list = Vec::new();
    if handle != 0 && !descend {
        // Without `children`, `handle` is the first window of a sibling run:
        // it and every window after it under the same parent.
        let Some(parent) = ctx.windows.get(&handle).map(|w| w.parent) else {
            return invalid_window();
        };
        let Some(siblings) = ctx.windows.get(&parent).map(|w| &w.children) else {
            return invalid_window();
        };
        let start = siblings.iter().position(|&h| h == handle).unwrap_or(0);
        for &sibling in &siblings[start..] {
            if tid == 0 || ctx.windows.get(&sibling).is_some_and(|w| w.thread == tid) {
                list.push(sibling);
            }
        }
    } else {
        let parent = if handle == 0 {
            let Some(desktop) = desktop_index(ctx, caller) else {
                return Reply::status(wire::STATUS_INVALID_HANDLE);
            };
            ctx.desktops[desktop].top_window
        } else {
            handle
        };
        if !ctx.windows.contains_key(&parent) {
            return invalid_window();
        }
        collect_children(ctx, parent, tid, descend, &mut list);
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::count, list.len() as u32);
    reply.data = list.iter().flat_map(|h| h.to_le_bytes()).collect();
    reply
}

fn collect_children(ctx: &Ctx, parent: UserHandle, tid: u32, recurse: bool, out: &mut Vec<UserHandle>) {
    let Some(window) = ctx.windows.get(&parent) else { return };
    for &child in &window.children {
        if tid == 0 || ctx.windows.get(&child).is_some_and(|c| c.thread == tid) {
            out.push(child);
        }
        if recurse {
            collect_children(ctx, child, tid, true, out);
        }
    }
}

pub fn get_class_windows(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_class_windows as f;
    let parent = request.u32_at(f::req::parent);
    let child = request.u32_at(f::req::child);
    let Some(parent_window) = ctx.windows.get(&parent) else { return invalid_window() };
    let raw_atom = request.u32_at(f::req::atom) as u16;
    let filter_supplied = raw_atom != 0 || !request.data.is_empty();
    let atom = if filter_supplied {
        match find_property_atom(ctx, raw_atom, request.data) {
            Some(atom) => Some(atom),
            None => {
                let mut reply = Reply::status(wire::STATUS_SUCCESS);
                reply.set_u32(f::rep::count, 0);
                return reply;
            }
        }
    } else {
        None
    };
    let mut after = child == 0;
    let mut out = Vec::new();
    for &handle in &parent_window.children {
        if !after {
            after = handle == child;
            continue;
        }
        let class_atom = ctx
            .windows
            .get(&handle)
            .and_then(|w| ctx.classes[w.class].as_ref())
            .map(|c| c.atom);
        if atom.is_none() || class_atom == atom {
            out.push(handle);
        }
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::count, out.len() as u32);
    reply.data = out.iter().flat_map(|h| h.to_le_bytes()).collect();
    reply
}

pub fn get_window_properties(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_properties as f;
    use g::shm::property_data as pd;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::window)) else {
        return invalid_window();
    };
    let total = window.props.len();
    let mut data = vec![0u8; total * pd::SIZE];
    for (idx, &(atom, val)) in window.props.iter().enumerate() {
        let base = idx * pd::SIZE;
        let is_str = i32::from(ctx.atom_name(atom).is_some());
        data[base + pd::atom..base + pd::atom + 4].copy_from_slice(&u32::from(atom).to_le_bytes());
        data[base + pd::string..base + pd::string + 4].copy_from_slice(&is_str.to_le_bytes());
        data[base + pd::data..base + pd::data + 8].copy_from_slice(&val.to_le_bytes());
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::total, total as u32);
    reply.data = data;
    reply
}

/// Visible children of `parent` whose window rectangle contains the point
/// (parent-client coordinates), topmost first.
pub fn get_window_children_from_point(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_children_from_point as f;
    let parent = request.u32_at(f::req::parent);
    if !ctx.windows.contains_key(&parent) {
        return invalid_window();
    }
    let x = request.u32_at(f::req::x) as i32;
    let y = request.u32_at(f::req::y) as i32;
    let hits = crate::geometry::windows_from_point(ctx, parent, x, y);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::count, hits.len() as u32);
    reply.data = hits.iter().flat_map(|h| h.to_le_bytes()).collect();
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restack_orders_siblings() {
        let mut ctx = Ctx::for_test();
        let parent = 0x20;
        ctx.windows.insert(parent, test_window(parent, 0, vec![0x22, 0x24, 0x26]));
        for child in [0x22, 0x24, 0x26] {
            ctx.windows.insert(child, test_window(child, parent, vec![]));
        }
        restack(&mut ctx, 0x26, 1);
        assert_eq!(ctx.windows[&parent].children, vec![0x22, 0x24, 0x26]);
        restack(&mut ctx, 0x26, 0);
        assert_eq!(ctx.windows[&parent].children, vec![0x26, 0x22, 0x24]);
        restack(&mut ctx, 0x26, 0x22);
        assert_eq!(ctx.windows[&parent].children, vec![0x22, 0x26, 0x24]);
    }

    #[test]
    fn read_info_rejects_non_power_of_two_extra_widths() {
        let mut ctx = Ctx::for_test();
        let shm = ctx
            .session
            .create_object(g::shm::window_shm::SIZE + 16)
            .expect("window shm");
        let mut win = test_window(0x30, 0, vec![]);
        win.shm = shm;
        win.win_extra = 16;
        for bad_size in [0, 3, 5, 6, 7, 9] {
            assert!(
                read_info(&ctx, &win, 0, bad_size).is_err(),
                "width {bad_size} must be rejected to prevent SHM OOB writes"
            );
        }
        for ok_size in [1, 2, 4, 8] {
            assert!(
                read_info(&ctx, &win, 0, ok_size).is_ok(),
                "valid width {ok_size} should succeed"
            );
        }
    }

    #[test]
    fn read_only_property_queries_do_not_allocate_atoms_and_enforce_bounds() {
        let mut ctx = Ctx::for_test();
        let win = 0x40;
        ctx.windows.insert(win, test_window(win, 0, vec![]));
        let name: Vec<u16> = "PropThatDoesNotExist".encode_utf16().collect();
        let name_bytes: Vec<u8> = name.iter().flat_map(|u| u.to_le_bytes()).collect();
        assert_eq!(find_property_atom(&ctx, 0, &name_bytes), None);
        // Oversized atom names (> MAX_ATOM_LEN) must be rejected.
        let too_long = vec![b'A' as u16; Ctx::MAX_ATOM_LEN + 1];
        assert_eq!(ctx.atom_for_name(&too_long), None);
        // `failure_loggable` caps map cardinality.
        for key in 0..400_u32 {
            let _ = ctx.failure_loggable(usize::MAX, key);
        }
        assert!(!ctx.failure_loggable(usize::MAX, 9999));
    }

    fn test_window(handle: UserHandle, parent: UserHandle, children: Vec<UserHandle>) -> Window {
        Window {
            handle,
            parent,
            owner: 0,
            class: 0,
            process: 1,
            thread: 1,
            style: 0,
            ex_style: 0,
            shm: (0, 0),
            shm_payload: 0,
            children,
            is_message: false,
            window_rect: [0; 4],
            client_rect: [0; 4],
            visible_rect: [0; 4],
            text: Vec::new(),
            props: Vec::new(),
            win_extra: 0,
            paint: Paint::default(),
            layered: Layered::default(),
            last_active: handle,
        }
    }
}
