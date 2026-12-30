//! Window classes.
//!
//! A class is a shared `class_shm_t` object (name, info, class extra bytes)
//! plus server bookkeeping. Local classes belong to one process and are keyed
//! by `(atom, instance)`; `CS_GLOBALCLASS` classes are visible to every process.
use crate::handlers::Caller;
use crate::req_station::units;
use crate::server::{
    win32_error, Class, Ctx, ERROR_ACCESS_DENIED, ERROR_CLASS_ALREADY_EXISTS,
    ERROR_CLASS_DOES_NOT_EXIST, ERROR_INVALID_INDEX, ERROR_INVALID_WINDOW_HANDLE,
    ERROR_NOT_ENOUGH_MEMORY,
};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

const CS_GLOBALCLASS: u32 = 0x4000;
const ERROR_CLASS_HAS_WINDOWS: u32 = 1412;
/// `MAX_ATOM_LEN` WCHARs fit in the shared name array.
const NAME_UNITS: usize = 255;

fn atom_name(atom: u16) -> Vec<u16> {
    format!("#{atom}").encode_utf16().collect()
}

/// Resolves the class atom of a request: an integer atom, or the atom of the
/// name carried in `name`.
fn resolve_atom(ctx: &mut Ctx, atom: u16, name: &[u16]) -> Option<(u16, Vec<u16>)> {
    if atom != 0 {
        let shown = if name.is_empty() { atom_name(atom) } else { name.to_vec() };
        return Some((atom, shown));
    }
    if name.is_empty() || name.len() > NAME_UNITS {
        return None;
    }
    Some((ctx.atom_for_name(name)?, name.to_vec()))
}

fn write_class_shm(ctx: &mut Ctx, class: &Class, info: &[u8]) {
    use g::shm::class_shm as c;
    let name_len = class.name.len().min(NAME_UNITS) * 2;
    let name_offset = class.name_offset;
    ctx.session.write_object(class.shm.0, |p| {
        p.u32(c::name_offset, name_offset);
        p.u32(c::name_len, name_len as u32);
        for (index, unit) in class.name.iter().take(NAME_UNITS).enumerate() {
            p.u16(c::name + index * 2, *unit);
        }
        p.u16(c::local, u16::from(class.local));
        p.bytes(c::info, info);
        // The client sends the info block without the atom the server assigned.
        p.u32(c::info + g::shm::class_info::atom, u32::from(class.atom));
    });
}

pub fn create_class(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::create_class as f;
    use g::shm::class_info as ci;
    if request.data.len() < ci::SIZE {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let (info, name_bytes) = request.data.split_at(ci::SIZE);
    let (Some(style), Some(instance), Some(cls_extra), Some(win_extra)) = (
        wire::read_u32_le(info, ci::style),
        wire::read_u64_le(info, ci::instance),
        wire::read_u32_le(info, ci::cls_extra),
        wire::read_u32_le(info, ci::win_extra),
    ) else {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    };
    let fnid = request.u32_at(f::req::fnid);
    let name = units(name_bytes);
    let Some((atom, name)) = resolve_atom(ctx, request.u32_at(f::req::atom) as u16, &name) else {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    };
    // Builtin user32/win32u classes (fnid != 0) are process-wide global even
    // when their descr->style omits CS_GLOBALCLASS.
    let local = (style & CS_GLOBALCLASS == 0) && fnid == 0;
    if ctx.classes.iter().flatten().any(|class| {
        class.atom == atom && class.instance == instance && class.process == caller.pid
    }) {
        return Reply::status(win32_error(ERROR_CLASS_ALREADY_EXISTS));
    }
    let payload = g::shm::class_shm::extra + cls_extra as usize;
    let Some(shm) = ctx.session.create_object(payload) else {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    let class = Class {
        process: caller.pid,
        local,
        atom,
        instance,
        style,
        cls_extra,
        win_extra,
        fnid,
        ansi: request.u32_at(f::req::ansi),
        client_ptr: request.u64_at(f::req::client_ptr),
        name,
        name_offset: request.u32_at(f::req::name_offset),
        shm,
        windows: 0,
        info: info.to_vec(),
    };
    write_class_shm(ctx, &class, info);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::locator, shm.1);
    reply.set_u64(f::rep::locator + 8, shm.0);
    reply.set_u32(f::rep::atom, u32::from(atom));
    match ctx.classes.iter().position(Option::is_none) {
        Some(slot) => ctx.classes[slot] = Some(class),
        None => ctx.classes.push(Some(class)),
    }
    reply
}

pub fn destroy_class(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::destroy_class as f;
    let name = units(request.data);
    let Some((atom, _)) = resolve_atom(ctx, request.u32_at(f::req::atom) as u16, &name) else {
        return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
    };
    let instance = request.u64_at(f::req::instance);
    let Some(index) = ctx.find_class(caller.pid, atom, instance) else {
        return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
    };
    let Some(class) = ctx.classes.get(index).and_then(Option::as_ref) else {
        return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
    };
    if class.windows != 0 {
        return Reply::status(win32_error(ERROR_CLASS_HAS_WINDOWS));
    }
    let (Some(background), Some(menu_name)) = (
        wire::read_u32_le(&class.info, g::shm::class_info::background),
        wire::read_u64_le(&class.info, g::shm::class_info::menu_name),
    ) else {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::client_ptr, class.client_ptr);
    reply.set_u32(f::rep::background, background);
    reply.set_u64(f::rep::menu_name, menu_name);
    ctx.free_class(index);
    reply
}

const MAX_ATOM_LEN: usize = 255;
const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;

pub fn add_user_atom(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    let name = units(request.data);
    if name.is_empty() || name.len() > MAX_ATOM_LEN || request.data.len() % 2 != 0 {
        return Reply::status(wire::STATUS_INVALID_PARAMETER);
    }
    let Some(atom) = ctx.atom_for_name(&name) else {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(g::add_user_atom::rep::atom, u32::from(atom));
    reply
}

pub fn get_user_atom_name(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_user_atom_name as f;
    let atom = request.u32_at(f::req::atom) as u16;
    let Some(name) = ctx.atom_name(atom) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let bytes: Vec<u8> = name.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let mut reply =
        Reply::status(if bytes.len() > request.reply_size as usize { STATUS_BUFFER_OVERFLOW } else { wire::STATUS_SUCCESS });
    reply.set_u32(f::rep::total, bytes.len() as u32);
    reply.data = bytes;
    reply
}

const GCLP_MENUNAME: i32 = -8;
const GCLP_HBRBACKGROUND: i32 = -10;
const GCLP_HCURSOR: i32 = -12;
const GCLP_HICON: i32 = -14;
const GCLP_HMODULE: i32 = -16;
const GCL_CBWNDEXTRA: i32 = -18;
const GCL_CBCLSEXTRA: i32 = -20;
const GCLP_WNDPROC: i32 = -24;
const GCL_STYLE: i32 = -26;
const GCW_ATOM: i32 = -32;
const GCLP_HICONSM: i32 = -34;

fn class_field(offset: i32) -> Option<(usize, usize)> {
    use g::shm::class_info as ci;
    Some(match offset {
        GCLP_MENUNAME => (ci::menu_name, 8),
        GCLP_HBRBACKGROUND => (ci::background, 4),
        GCLP_HCURSOR => (ci::cursor, 4),
        GCLP_HICON => (ci::icon, 4),
        GCLP_HMODULE => (ci::instance, 8),
        GCL_CBWNDEXTRA => (ci::win_extra, 4),
        GCL_CBCLSEXTRA => (ci::cls_extra, 4),
        GCLP_WNDPROC => (ci::wndproc, 8),
        GCL_STYLE => (ci::style, 4),
        GCW_ATOM => (ci::atom, 4),
        GCLP_HICONSM => (ci::icon_small, 4),
        _ => return None,
    })
}

fn read_class_field(ctx: &Ctx, class: &Class, offset: i32, size: u32) -> Result<u64, u32> {
    use g::shm::class_shm as cs;
    if offset >= 0 {
        let (off, sz) = (offset as usize, size as usize);
        if !matches!(sz, 1 | 2 | 4 | 8)
            || off.checked_add(sz).is_none_or(|end| end > class.cls_extra as usize)
        {
            return Err(win32_error(ERROR_INVALID_INDEX));
        }
        return Ok(ctx.session.read_bytes(class.shm.0, cs::extra + off, sz));
    }
    let Some((at, width)) = class_field(offset) else {
        return Err(win32_error(ERROR_INVALID_INDEX));
    };
    if offset == GCW_ATOM {
        return Ok(u64::from(class.atom));
    }
    match width {
        4 => wire::read_u32_le(&class.info, at).map(u64::from),
        _ => wire::read_u64_le(&class.info, at),
    }
    .ok_or(win32_error(ERROR_INVALID_INDEX))
}

pub fn get_class_info(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_class_info as f;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::window)) else {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    };
    let Some(class) = ctx.classes.get(window.class).and_then(|c| c.as_ref()) else {
        return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
    };
    let offset = request.u32_at(f::req::offset) as i32;
    let size = request.u32_at(f::req::size);
    let info = match read_class_field(ctx, class, offset, size) {
        Ok(val) => val,
        Err(status) => return Reply::status(status),
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::info, info);
    reply
}

pub fn set_class_info(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_class_info as f;
    use g::shm::class_shm as cs;
    let Some(window) = ctx.windows.get(&request.u32_at(f::req::window)) else {
        return Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE));
    };
    let class_idx = window.class;
    let Some(class) = ctx.classes.get(class_idx).and_then(|c| c.as_ref()) else {
        return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
    };
    if class.process != caller.pid && class.process != 0 {
        return Reply::status(win32_error(ERROR_ACCESS_DENIED));
    }
    let offset = request.u32_at(f::req::offset) as i32;
    let size = request.u32_at(f::req::size);
    let new_info = request.u64_at(f::req::new_info);
    let old = match read_class_field(ctx, class, offset, size) {
        Ok(val) => val,
        Err(status) => return Reply::status(status),
    };

    let shm = class.shm.0;
    if offset >= 0 {
        let (off, sz) = (offset as usize, size as usize);
        ctx.session.write_object(shm, |p| match sz {
            1 => p.u8(cs::extra + off, new_info as u8),
            2 => p.u16(cs::extra + off, new_info as u16),
            4 => p.u32(cs::extra + off, new_info as u32),
            8 => p.u64(cs::extra + off, new_info),
            _ => unreachable!("read_class_field validated size in {{1, 2, 4, 8}}"),
        });
    } else {
        let Some((at, width)) = class_field(offset) else {
            return Reply::status(win32_error(ERROR_INVALID_INDEX));
        };
        let Some(class) = ctx.classes.get_mut(class_idx).and_then(Option::as_mut) else {
            return Reply::status(win32_error(ERROR_CLASS_DOES_NOT_EXIST));
        };
        if width == 4 {
            class.info[at..at + 4].copy_from_slice(&(new_info as u32).to_le_bytes());
        } else {
            class.info[at..at + 8].copy_from_slice(&new_info.to_le_bytes());
        }
        match offset {
            GCL_STYLE => class.style = new_info as u32,
            GCL_CBWNDEXTRA => class.win_extra = new_info as u32,
            GCLP_HMODULE => class.instance = new_info,
            GCLP_WNDPROC => class.ansi = request.u32_at(f::req::ansi),
            _ => {}
        }
        ctx.session.write_object(shm, |p| {
            if width == 4 {
                p.u32(cs::info + at, new_info as u32);
            } else {
                p.u64(cs::info + at, new_info);
            }
        });
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u64(f::rep::old_info, old);
    reply
}
