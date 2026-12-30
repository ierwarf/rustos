//! Window stations and desktops.
//!
//! Handles returned here are per-process numbers owned by the server (they are
//! not NT handles). A desktop owns the shared `desktop_shm_t` object that
//! `win32u` reads for cursor and key state.
use crate::clipboard::Clipboard;
use crate::handlers::Caller;
use crate::input::DesktopState;
use crate::server::{
    utf16_lower, Ctx, Desktop, ObjRef, Winstation, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_TYPE_MISMATCH,
};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

const OBJ_OPENIF: u32 = 0x80;
const SET_USER_OBJECT_SET_FLAGS: u32 = 1;
const SET_USER_OBJECT_GET_FULL_NAME: u32 = 2;

pub struct ObjAttr {
    pub rootdir: u32,
    pub attributes: u32,
    pub name: Vec<u16>,
}

pub fn units(bytes: &[u8]) -> Vec<u16> {
    bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect()
}

/// Decodes the `object_attributes` variable data of a create/open request.
pub fn parse_objattr(data: &[u8]) -> Option<ObjAttr> {
    use g::shm::object_attributes as oa;
    if data.len() < oa::SIZE {
        return None;
    }
    let sd_len = wire::read_u32_le(data, oa::sd_len)? as usize;
    let name_len = wire::read_u32_le(data, oa::name_len)? as usize;
    let name_at = oa::SIZE.checked_add(sd_len)?;
    let end = name_at.checked_add(name_len)?;
    if name_len % 2 != 0 || end > data.len() {
        return None;
    }
    Some(ObjAttr {
        rootdir: wire::read_u32_le(data, oa::rootdir)?,
        attributes: wire::read_u32_le(data, oa::attributes)?,
        name: units(&data[name_at..end]),
    })
}

/// The last path component: `\Windows\WindowStations\WinSta0` -> `WinSta0`.
fn leaf(name: &[u16]) -> &[u16] {
    let start = name.iter().rposition(|&unit| unit == u16::from(b'\\')).map_or(0, |at| at + 1);
    &name[start..]
}

fn nt_name_invalid() -> Reply {
    Reply::status(wire::STATUS_INVALID_PARAMETER)
}

pub fn get_process_winstation(ctx: &mut Ctx, caller: Caller) -> Reply {
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    let handle = ctx.processes.get(&caller.pid).map_or(0, |process| process.winsta);
    reply.set_u32(g::get_process_winstation::rep::handle, handle);
    reply
}

pub fn set_process_winstation(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let handle = request.u32_at(g::set_process_winstation::req::handle);
    let Some(process) = ctx.processes.get_mut(&caller.pid) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    match process.handles.get(&handle) {
        Some(ObjRef::Winsta(_)) => {
            process.winsta = handle;
            Reply::status(wire::STATUS_SUCCESS)
        }
        Some(_) => Reply::status(STATUS_OBJECT_TYPE_MISMATCH),
        None => Reply::status(wire::STATUS_INVALID_HANDLE),
    }
}

fn find_winstation(ctx: &Ctx, name: &[u16]) -> Option<usize> {
    let key = utf16_lower(leaf(name));
    ctx.winstations.iter().position(|winsta| utf16_lower(&winsta.name) == key)
}

const MAX_WINSTATIONS: usize = 64;
const MAX_DESKTOPS: usize = 64;
const MAX_STATION_NAME_UNITS: usize = 255;

pub fn create_winstation(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let Some(attr) = parse_objattr(request.data) else { return nt_name_invalid() };
    let name = leaf(&attr.name);
    if name.len() > MAX_STATION_NAME_UNITS {
        return nt_name_invalid();
    }
    let existing = find_winstation(ctx, &attr.name);
    if existing.is_some() && attr.attributes & OBJ_OPENIF == 0 {
        return Reply::status(wire::STATUS_OBJECT_NAME_COLLISION);
    }
    let index = match existing {
        Some(index) => index,
        None => {
            if ctx.winstations.len() >= MAX_WINSTATIONS {
                return Reply::status(wire::STATUS_NO_MEMORY);
            }
            ctx.winstations.push(Winstation {
                name: name.to_vec(),
                flags: 0,
                desktops: Vec::new(),
                monitors: Vec::new(),
                monitor_serial: 1,
                clipboard: Clipboard::default(),
                input_desktop: None,
            });
            ctx.winstations.len() - 1
        }
    };
    open_handle(ctx, caller, ObjRef::Winsta(index), g::create_winstation::rep::handle)
}

pub fn open_winstation(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let name = units(request.data);
    match find_winstation(ctx, &name) {
        Some(index) => open_handle(ctx, caller, ObjRef::Winsta(index), g::open_winstation::rep::handle),
        None => Reply::status(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

fn open_handle(ctx: &mut Ctx, caller: Caller, object: ObjRef, handle_offset: usize) -> Reply {
    let Some(process) = ctx.processes.get_mut(&caller.pid) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let Some(handle) = process.alloc_handle(object) else {
        return Reply::status(wire::STATUS_NO_MEMORY);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(handle_offset, handle);
    reply
}

pub fn close_handle(ctx: &mut Ctx, caller: Caller, request: &Request<'_>, winsta: bool) -> Reply {
    let handle = request.u32_at(g::close_winstation::req::handle);
    let Some(process) = ctx.processes.get_mut(&caller.pid) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let matches = matches!(
        (process.handles.get(&handle), winsta),
        (Some(ObjRef::Winsta(_)), true) | (Some(ObjRef::Desktop(_)), false)
    );
    if !matches {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    }
    process.handles.remove(&handle);
    if process.winsta == handle {
        process.winsta = 0;
    }
    Reply::status(wire::STATUS_SUCCESS)
}

fn desktop_of(ctx: &Ctx, pid: u32, handle: u32) -> Option<usize> {
    match ctx.processes.get(&pid)?.handles.get(&handle)? {
        ObjRef::Desktop(index) => Some(*index),
        ObjRef::Winsta(_) => None,
    }
}

fn locator(ctx: &Ctx, desktop: Option<usize>) -> (u64, u64) {
    desktop.map_or((0, 0), |index| {
        let (offset, id) = ctx.desktops[index].shm;
        (id, offset)
    })
}

pub fn get_thread_desktop(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let tid = request.u32_at(g::get_thread_desktop::req::tid);
    let tid = if tid == 0 { caller.tid } else { tid };
    // Only threads of the caller's own process are visible.
    let handle = ctx.threads.get(&(caller.pid, tid)).map_or(0, |thread| thread.desktop);
    let (id, offset) = locator(ctx, desktop_of(ctx, caller.pid, handle));
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(g::get_thread_desktop::rep::locator, id);
    reply.set_u64(g::get_thread_desktop::rep::locator + 8, offset);
    reply.set_u32(g::get_thread_desktop::rep::handle, handle);
    reply
}

pub fn set_thread_desktop(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let handle = request.u32_at(g::set_thread_desktop::req::handle);
    let Some(desktop) = desktop_of(ctx, caller.pid, handle) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if let Some(thread) = ctx.threads.get_mut(&(caller.pid, caller.tid)) {
        thread.desktop = handle;
    }
    let (id, offset) = locator(ctx, Some(desktop));
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(g::set_thread_desktop::rep::locator, id);
    reply.set_u64(g::set_thread_desktop::rep::locator + 8, offset);
    reply
}

fn new_desktop(ctx: &mut Ctx, winsta: usize, name: Vec<u16>) -> Result<usize, u32> {
    if ctx.desktops.len() >= MAX_DESKTOPS {
        return Err(wire::STATUS_NO_MEMORY);
    }
    let Some(shm) = ctx.session.create_object(g::shm::desktop_shm::SIZE) else {
        return Err(wire::STATUS_NO_MEMORY);
    };
    ctx.session.write_object(shm.0, |p| {
        p.u32(g::shm::desktop_shm::flags, 0);
        p.u64(g::shm::desktop_shm::monitor_serial, ctx.winstations[winsta].monitor_serial);
        // Same 15 ms epoch as `GetTickCount` consumers expect; the cursor starts
        // at the origin with an unclipped rectangle.
        p.i32(g::shm::desktop_shm::cursor + 12, 0);
        p.i32(g::shm::desktop_shm::cursor + 16, 0);
        p.i32(g::shm::desktop_shm::cursor + 20, 0);
        p.i32(g::shm::desktop_shm::cursor + 24, 0);
    });
    ctx.desktops.push(Desktop {
        name,
        winsta,
        flags: 0,
        top_window: 0,
        msg_window: 0,
        shm: (shm.0, shm.1),
        state: DesktopState::default(),
    });
    let index = ctx.desktops.len() - 1;
    ctx.winstations[winsta].desktops.push(index);
    ctx.set_cursor_clip(index, None);
    ctx.sync_desktop_shm(index);
    Ok(index)
}

fn find_desktop(ctx: &Ctx, winsta: usize, name: &[u16]) -> Option<usize> {
    let key = utf16_lower(leaf(name));
    ctx.winstations[winsta]
        .desktops
        .iter()
        .copied()
        .find(|&index| utf16_lower(&ctx.desktops[index].name) == key)
}

pub fn create_desktop(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let Some(attr) = parse_objattr(request.data) else { return nt_name_invalid() };
    if leaf(&attr.name).len() > MAX_STATION_NAME_UNITS {
        return nt_name_invalid();
    }
    let Some(winsta) = ctx
        .processes
        .get(&caller.pid)
        .and_then(|process| process.handles.get(&attr.rootdir))
        .and_then(|object| match object {
            ObjRef::Winsta(index) => Some(*index),
            ObjRef::Desktop(_) => None,
        })
    else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let desktop = match find_desktop(ctx, winsta, &attr.name) {
        Some(_) if attr.attributes & OBJ_OPENIF == 0 => {
            return Reply::status(wire::STATUS_OBJECT_NAME_COLLISION)
        }
        Some(index) => index,
        None => match new_desktop(ctx, winsta, leaf(&attr.name).to_vec()) {
            Ok(index) => index,
            Err(status) => return Reply::status(status),
        },
    };
    open_handle(ctx, caller, ObjRef::Desktop(desktop), g::create_desktop::rep::handle)
}

pub fn open_desktop(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    let winsta_handle = request.u32_at(g::open_desktop::req::winsta);
    let winsta = match ctx.processes.get(&caller.pid).and_then(|p| p.handles.get(&winsta_handle)) {
        Some(ObjRef::Winsta(index)) => *index,
        _ => match ctx.processes.get(&caller.pid).and_then(|p| p.handles.get(&ctx_winsta(ctx, caller))) {
            Some(ObjRef::Winsta(index)) => *index,
            _ => return Reply::status(wire::STATUS_INVALID_HANDLE),
        },
    };
    let name = units(request.data);
    match find_desktop(ctx, winsta, &name) {
        Some(index) => open_handle(ctx, caller, ObjRef::Desktop(index), g::open_desktop::rep::handle),
        None => Reply::status(STATUS_OBJECT_NAME_NOT_FOUND),
    }
}

fn ctx_winsta(ctx: &Ctx, caller: Caller) -> u32 {
    ctx.processes.get(&caller.pid).map_or(0, |process| process.winsta)
}

pub fn set_user_object_info(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_user_object_info as f;
    let handle = request.u32_at(f::req::handle);
    let flags = request.u32_at(f::req::flags);
    let new_flags = request.u32_at(f::req::obj_flags);
    let Some(object) = ctx.processes.get(&caller.pid).and_then(|p| p.handles.get(&handle)).copied()
    else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    let (is_desktop, old, name) = match object {
        ObjRef::Winsta(index) => {
            let winsta = &mut ctx.winstations[index];
            let old = winsta.flags;
            if flags & SET_USER_OBJECT_SET_FLAGS != 0 {
                winsta.flags = new_flags;
            }
            (0, old, winsta.name.clone())
        }
        ObjRef::Desktop(index) => {
            let winsta_name = ctx.winstations[ctx.desktops[index].winsta].name.clone();
            let desktop = &mut ctx.desktops[index];
            let old = desktop.flags;
            if flags & SET_USER_OBJECT_SET_FLAGS != 0 {
                desktop.flags = new_flags;
            }
            let mut name = desktop.name.clone();
            if flags & SET_USER_OBJECT_GET_FULL_NAME != 0 {
                let mut full = winsta_name;
                full.push(u16::from(b'\\'));
                full.extend_from_slice(&name);
                name = full;
            }
            (1, old, name)
        }
    };
    reply.set_u32(f::rep::is_desktop, is_desktop);
    reply.set_u32(f::rep::old_obj_flags, old);
    reply.data = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    reply
}

const MONITOR_FLAG_INACTIVE: u32 = 0x04;

/// Bounding rectangle of the active monitors (`virt` rectangles), the extent of
/// the desktop window.
pub fn virtual_screen(monitors: &[u8]) -> [i32; 4] {
    use g::shm::monitor_info as mi;
    let mut union: Option<[i32; 4]> = None;
    for entry in monitors.chunks_exact(mi::SIZE) {
        let Some(flags) = wire::read_u32_le(entry, mi::flags) else {
            continue;
        };
        if flags & MONITOR_FLAG_INACTIVE != 0 {
            continue;
        }
        let (Some(l), Some(t), Some(r), Some(b)) = (
            wire::read_i32_le(entry, mi::virt),
            wire::read_i32_le(entry, mi::virt + 4),
            wire::read_i32_le(entry, mi::virt + 8),
            wire::read_i32_le(entry, mi::virt + 12),
        ) else {
            continue;
        };
        let rect = [l, t, r, b];
        union = Some(match union {
            None => rect,
            Some(u) => [u[0].min(rect[0]), u[1].min(rect[1]), u[2].max(rect[2]), u[3].max(rect[3])],
        });
    }
    union.unwrap_or([0; 4])
}

/// Gives the desktop window of `desktop` the station's virtual screen rectangle.
pub fn apply_virtual_screen(ctx: &mut Ctx, desktop: usize) {
    let rect = virtual_screen(&ctx.winstations[ctx.desktops[desktop].winsta].monitors);
    let top = ctx.desktops[desktop].top_window;
    if let Some(window) = ctx.windows.get_mut(&top) {
        window.window_rect = rect;
        window.client_rect = rect;
        window.visible_rect = rect;
    }
    ctx.desktop_extent_changed(desktop);
}

const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

pub fn enum_winstation(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::enum_winstation as f;
    let handle = request.u32_at(f::req::handle);
    let names: Vec<&[u16]> = if handle == 0 {
        ctx.winstations.iter().map(|w| w.name.as_slice()).collect()
    } else {
        let Some(winsta) = ctx
            .processes
            .get(&caller.pid)
            .and_then(|p| p.handles.get(&handle))
            .and_then(|obj| match obj {
                ObjRef::Winsta(index) => Some(*index),
                ObjRef::Desktop(_) => None,
            })
        else {
            return Reply::status(wire::STATUS_INVALID_HANDLE);
        };
        ctx.winstations[winsta]
            .desktops
            .iter()
            .map(|&d| ctx.desktops[d].name.as_slice())
            .collect()
    };
    let count = names.len() as u32;
    let mut bytes = Vec::new();
    for name in names {
        for &unit in name {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
    }
    let total = bytes.len() as u32;
    let status = if bytes.len() > request.reply_size as usize {
        STATUS_BUFFER_TOO_SMALL
    } else {
        wire::STATUS_SUCCESS
    };
    let mut reply = Reply::status(status);
    reply.set_u32(f::rep::count, count);
    reply.set_u32(f::rep::total, total);
    reply.data = bytes;
    reply
}

pub fn set_winstation_monitors(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_winstation_monitors as f;
    use g::shm::monitor_info as mi;
    let Some(winsta) = ctx.processes.get(&caller.pid).and_then(|process| {
        match process.handles.get(&process.winsta) {
            Some(ObjRef::Winsta(index)) => Some(*index),
            _ => None,
        }
    }) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    if request.data.len() % mi::SIZE != 0 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let increment = request.u32_at(f::req::increment) != 0;
    let station = &mut ctx.winstations[winsta];
    let changed = station.monitors != request.data;
    if changed {
        station.monitors = request.data.to_vec();
    }
    if changed || increment {
        station.monitor_serial += 1;
        let serial = station.monitor_serial;
        for desktop in ctx.winstations[winsta].desktops.clone() {
            let shm = ctx.desktops[desktop].shm.0;
            ctx.session.write_object(shm, |p| p.u64(g::shm::desktop_shm::monitor_serial, serial));
            apply_virtual_screen(ctx, desktop);
        }
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::serial, ctx.winstations[winsta].monitor_serial);
    reply
}
