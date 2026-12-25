//! Update-region tracking, visible-region computation, layered info and painting.
//!
//! - **Owner:** `winsrvd`. Each window's [`Paint`] keeps its update region and
//!   optional shape region in window-local coordinates (origin at the window
//!   rectangle's top-left). Wire replies for `get_update_region` and
//!   `get_visible_region` convert to virtual-screen coordinates as `win32u`
//!   expects.
//! - **Queue sync:** any change to a window's update region, internal-paint
//!   flag or visibility recomputes `queue.paint_count` and `QS_PAINT` for the
//!   owning thread.
use crate::geometry::{
    client_origin, client_screen_rect, descendants, is_descendant, is_visible, parent_origin,
    top_level, window_screen_rect, WS_CLIPCHILDREN, WS_CLIPSIBLINGS, WS_EX_LAYERED,
    WS_EX_LAYOUTRTL, WS_EX_TRANSPARENT, WS_VISIBLE,
};
use crate::queue::{ThreadKey, QS_PAINT};
use crate::region::{rect_is_empty, rect_offset, Region};
use crate::server::{
    win32_error, Ctx, Layered, Rect, UserHandle, Window, ERROR_INVALID_PARAMETER,
    ERROR_INVALID_WINDOW_HANDLE,
};
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

pub const PAINT_INTERNAL: u32 = 0x01;
pub const PAINT_ERASE: u32 = 0x02;
pub const PAINT_NONCLIENT: u32 = 0x04;
pub const PAINT_DELAYED_ERASE: u32 = 0x08;

pub const SET_WINPOS_PAINT_SURFACE: u32 = 0x01;
pub const SET_WINPOS_PIXEL_FORMAT: u32 = 0x02;
pub const SET_WINPOS_LAYERED_WINDOW: u32 = 0x04;

const RDW_INVALIDATE: u32 = 0x0001;
const RDW_INTERNALPAINT: u32 = 0x0002;
const RDW_ERASE: u32 = 0x0004;
const RDW_VALIDATE: u32 = 0x0008;
const RDW_NOINTERNALPAINT: u32 = 0x0010;
const RDW_NOERASE: u32 = 0x0020;
const RDW_NOCHILDREN: u32 = 0x0040;
const RDW_ALLCHILDREN: u32 = 0x0080;
const RDW_FRAME: u32 = 0x0400;
const RDW_NOFRAME: u32 = 0x0800;

const UPDATE_NONCLIENT: u32 = 0x001;
const UPDATE_ERASE: u32 = 0x002;
const UPDATE_PAINT: u32 = 0x004;
const UPDATE_INTERNALPAINT: u32 = 0x008;
const UPDATE_ALLCHILDREN: u32 = 0x010;
const UPDATE_NOCHILDREN: u32 = 0x020;
const UPDATE_NOREGION: u32 = 0x040;
const UPDATE_DELAYED_ERASE: u32 = 0x080;
const UPDATE_CLIPCHILDREN: u32 = 0x100;

const DCX_WINDOW: u32 = 0x0000_0001;
const DCX_CLIPCHILDREN: u32 = 0x0000_0008;
const DCX_CLIPSIBLINGS: u32 = 0x0000_0010;
const DCX_PARENTCLIP: u32 = 0x0000_0020;
const DCX_EXCLUDEUPDATE: u32 = 0x0000_0100;
const DCX_INTERSECTUPDATE: u32 = 0x0000_0200;
const DCX_USESTYLE: u32 = 0x0001_0000;

const SWP_NOREDRAW: u32 = 0x0008;
const SWP_FRAMECHANGED: u32 = 0x0020;
const SWP_SHOWWINDOW: u32 = 0x0040;
const SWP_HIDEWINDOW: u32 = 0x0080;
const SWP_NOCOPYBITS: u32 = 0x0100;

const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const MAX_TREE_WINDOWS: usize = 8192;

fn invalid_window() -> Reply {
    Reply::status(win32_error(ERROR_INVALID_WINDOW_HANDLE))
}

fn set_rect(reply: &mut Reply, at: usize, rect: Rect) {
    for (index, value) in rect.iter().enumerate() {
        reply.set_u32(at + index * 4, *value as u32);
    }
}

fn window_local_bounds(w: &Window) -> Rect {
    [
        0,
        0,
        w.window_rect[2].saturating_sub(w.window_rect[0]),
        w.window_rect[3].saturating_sub(w.window_rect[1]),
    ]
}

fn client_local_bounds(w: &Window) -> Rect {
    [
        w.client_rect[0].saturating_sub(w.window_rect[0]),
        w.client_rect[1].saturating_sub(w.window_rect[1]),
        w.client_rect[2].saturating_sub(w.window_rect[0]),
        w.client_rect[3].saturating_sub(w.window_rect[1]),
    ]
}

/// True when `window` currently needs a `WM_PAINT` message.
pub fn needs_paint(ctx: &Ctx, window: &Window) -> bool {
    window.thread != 0
        && is_visible(ctx, window.handle)
        && (!window.paint.update.is_empty() || window.paint.flags & PAINT_INTERNAL != 0)
}

/// Number of windows owned by `key` currently needing `WM_PAINT`.
pub fn count_paint_windows(ctx: &Ctx, key: ThreadKey) -> usize {
    ctx.windows
        .values()
        .filter(|w| w.process == key.0 && w.thread == key.1 && needs_paint(ctx, w))
        .count()
}

/// Recomputes `queue.paint_count` and keeps `QS_PAINT` aligned with it.
pub fn sync_paint_count(ctx: &mut Ctx, key: ThreadKey) {
    if key.1 == 0 || ctx.queue(key).is_none() {
        return;
    }
    let count = count_paint_windows(ctx, key);
    if let Some(queue) = ctx.queue_mut(key) {
        queue.paint_count = count;
    }
    if count > 0 {
        ctx.set_queue_bits(key, QS_PAINT);
    } else {
        ctx.clear_queue_bits(key, QS_PAINT);
    }
}

/// Clears paint state on `handle` before it is removed from `Ctx::windows`.
pub fn window_removing(ctx: &mut Ctx, handle: UserHandle) {
    let Some(w) = ctx.windows.get(&handle) else { return };
    let key = (w.process, w.thread);
    let was_visible = is_visible(ctx, handle);
    let parent = w.parent;
    let old_rect = w.window_rect;
    if let Some(win) = ctx.windows.get_mut(&handle) {
        win.paint.update = Region::new();
        win.paint.flags = 0;
    }
    sync_paint_count(ctx, key);
    if was_visible && parent != 0 && !rect_is_empty(old_rect) {
        if let Some(p) = ctx.windows.get(&parent) {
            let p_key = (p.process, p.thread);
            let region = region_in_window_coords(p, old_rect);
            invalidate_tree(ctx, parent, &region, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
            sync_paint_count(ctx, p_key);
        }
    }
}

/// Returns the first window owned by `key` needing `WM_PAINT` that matches
/// `filter_win` (0 or 1 = any; otherwise self or descendant), searching in
/// pre-order from desktop roots so parents paint before children.
pub fn next_paint_window(ctx: &Ctx, key: ThreadKey, filter_win: UserHandle) -> Option<UserHandle> {
    if filter_win == 0xFFFF_FFFF {
        return None;
    }
    let matches_filter = |handle: UserHandle| -> bool {
        match filter_win {
            0 | 1 => true,
            win => handle == win || is_descendant(ctx, win, handle),
        }
    };
    let mut visited = Vec::new();
    for desktop in &ctx.desktops {
        if desktop.top_window == 0 {
            continue;
        }
        let mut candidates = vec![desktop.top_window];
        candidates.extend(descendants(ctx, desktop.top_window, MAX_TREE_WINDOWS));
        for handle in candidates {
            if let Some(w) = ctx.windows.get(&handle) {
                if w.process == key.0 && w.thread == key.1 && needs_paint(ctx, w) && matches_filter(handle) {
                    return Some(handle);
                }
            }
            visited.push(handle);
        }
    }
    // Fallback for test contexts with detached window trees.
    let mut handles: Vec<UserHandle> = ctx
        .windows
        .values()
        .filter(|w| w.process == key.0 && w.thread == key.1 && needs_paint(ctx, w) && matches_filter(w.handle))
        .map(|w| w.handle)
        .collect();
    handles.sort_unstable();
    handles.into_iter().find(|h| !visited.contains(h))
}

fn region_in_window_coords(parent: &Window, rect_in_parent_client: Rect) -> Region {
    let dx = parent.client_rect[0].saturating_sub(parent.window_rect[0]);
    let dy = parent.client_rect[1].saturating_sub(parent.window_rect[1]);
    Region::from_rect(rect_offset(rect_in_parent_client, dx, dy))
}

/// Nearest ancestor (or self) owning the surface for `handle`.
pub fn surface_owner(ctx: &Ctx, handle: UserHandle) -> UserHandle {
    let mut at = handle;
    for _ in 0..crate::geometry::MAX_DEPTH {
        let Some(w) = ctx.windows.get(&at) else { break };
        if w.paint.winpos_flags & SET_WINPOS_PAINT_SURFACE != 0 {
            return at;
        }
        if w.parent == 0 {
            break;
        }
        if ctx.windows.get(&w.parent).is_some_and(|p| p.parent == 0) {
            return at;
        }
        at = w.parent;
    }
    top_level(ctx, handle)
}

/// Invalidates or validates `region` (in `handle`'s window coordinates),
/// propagating into children according to `RDW_*` and `WS_CLIPCHILDREN`.
fn invalidate_tree(ctx: &mut Ctx, handle: UserHandle, region: &Region, flags: u32) {
    let Some(w) = ctx.windows.get(&handle) else { return };
    if !is_visible(ctx, handle) {
        return;
    }
    let bounds = window_local_bounds(w);
    let mut clipped = region.intersect_rect(bounds);
    if let Some(shape) = &w.paint.shape {
        clipped = clipped.intersect(shape);
    }
    let key = (w.process, w.thread);
    let children = w.children.clone();
    let style = w.style;
    let client_dx = w.client_rect[0].saturating_sub(w.window_rect[0]);
    let client_dy = w.client_rect[1].saturating_sub(w.window_rect[1]);

    if let Some(win) = ctx.windows.get_mut(&handle) {
        if flags & RDW_INVALIDATE != 0 {
            win.paint.update = win.paint.update.union(&clipped);
            if !win.paint.update.is_empty() {
                if flags & RDW_ERASE != 0 {
                    win.paint.flags |= PAINT_ERASE;
                }
                if flags & RDW_FRAME != 0 {
                    win.paint.flags |= PAINT_NONCLIENT;
                }
            }
            if flags & RDW_INTERNALPAINT != 0 {
                win.paint.flags |= PAINT_INTERNAL;
            }
            if flags & RDW_NOERASE != 0 {
                win.paint.flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE);
            }
            if flags & RDW_NOFRAME != 0 {
                win.paint.flags &= !PAINT_NONCLIENT;
            }
            if flags & RDW_NOINTERNALPAINT != 0 {
                win.paint.flags &= !PAINT_INTERNAL;
            }
        } else if flags & RDW_VALIDATE != 0 {
            win.paint.update = win.paint.update.subtract(&clipped);
            if win.paint.update.is_empty() {
                win.paint.flags &= !(PAINT_ERASE | PAINT_NONCLIENT | PAINT_DELAYED_ERASE);
            }
            if flags & RDW_NOERASE != 0 {
                win.paint.flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE);
            }
            if flags & RDW_NOFRAME != 0 {
                win.paint.flags &= !PAINT_NONCLIENT;
            }
            if flags & RDW_NOINTERNALPAINT != 0 {
                win.paint.flags &= !PAINT_INTERNAL;
            }
        } else {
            if flags & RDW_INTERNALPAINT != 0 {
                win.paint.flags |= PAINT_INTERNAL;
            }
            if flags & RDW_NOINTERNALPAINT != 0 {
                win.paint.flags &= !PAINT_INTERNAL;
            }
        }
    }
    sync_paint_count(ctx, key);

    let touch_children = if flags & RDW_NOCHILDREN != 0 {
        false
    } else if flags & RDW_ALLCHILDREN != 0 {
        true
    } else {
        style & WS_CLIPCHILDREN == 0
    };
    if !touch_children {
        return;
    }

    for child in children {
        let Some(c) = ctx.windows.get(&child) else { continue };
        let child_dx = client_dx.saturating_add(c.window_rect[0]);
        let child_dy = client_dy.saturating_add(c.window_rect[1]);
        let child_region = clipped.offsetted(-child_dx, -child_dy);
        if !child_region.is_empty() || flags & (RDW_INTERNALPAINT | RDW_NOINTERNALPAINT) != 0 {
            invalidate_tree(ctx, child, &child_region, flags);
        }
    }
}

/// Updates invalidation and `QS_PAINT` after `set_window_pos`.
pub fn on_window_pos_changed(
    ctx: &mut Ctx,
    handle: UserHandle,
    was_visible: bool,
    old_rect: Rect,
    flags: u32,
    valid_rect: Option<Rect>,
) {
    let Some(w) = ctx.windows.get(&handle) else { return };
    let key = (w.process, w.thread);
    let parent = w.parent;
    let new_rect = w.window_rect;
    let now_visible = is_visible(ctx, handle);

    if flags & SWP_HIDEWINDOW != 0 || !now_visible {
        if let Some(win) = ctx.windows.get_mut(&handle) {
            win.paint.update = Region::new();
            win.paint.flags = 0;
        }
        sync_paint_count(ctx, key);
        if was_visible && flags & SWP_NOREDRAW == 0 && parent != 0 && !rect_is_empty(old_rect) {
            if let Some(p) = ctx.windows.get(&parent) {
                let p_key = (p.process, p.thread);
                let region = region_in_window_coords(p, old_rect);
                invalidate_tree(ctx, parent, &region, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
                sync_paint_count(ctx, p_key);
            }
        }
        return;
    }

    if flags & SWP_NOREDRAW != 0 {
        sync_paint_count(ctx, key);
        return;
    }

    let Some(bounds) = ctx.windows.get(&handle).map(window_local_bounds) else {
        return;
    };
    let size_changed = (old_rect[2] - old_rect[0], old_rect[3] - old_rect[1])
        != (new_rect[2] - new_rect[0], new_rect[3] - new_rect[1]);

    if !was_visible
        || flags & (SWP_SHOWWINDOW | SWP_FRAMECHANGED | SWP_NOCOPYBITS) != 0
        || valid_rect.is_some_and(rect_is_empty)
    {
        invalidate_tree(
            ctx,
            handle,
            &Region::from_rect(bounds),
            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
        );
    } else if let Some(valid) = valid_rect {
        let valid_local = rect_offset(valid, -new_rect[0], -new_rect[1]);
        let invalid = Region::from_rect(bounds).subtract_rect(valid_local);
        if !invalid.is_empty() {
            invalidate_tree(ctx, handle, &invalid, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
        }
    } else if size_changed {
        invalidate_tree(
            ctx,
            handle,
            &Region::from_rect(bounds),
            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN,
        );
    }

    if was_visible && old_rect != new_rect && parent != 0 && !rect_is_empty(old_rect) {
        if let Some(p) = ctx.windows.get(&parent) {
            let p_key = (p.process, p.thread);
            let uncovered = region_in_window_coords(p, old_rect)
                .subtract(&region_in_window_coords(p, new_rect));
            if !uncovered.is_empty() {
                invalidate_tree(ctx, parent, &uncovered, RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN);
                sync_paint_count(ctx, p_key);
            }
        }
    }
    sync_paint_count(ctx, key);
}

pub fn redraw_window(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::redraw_window as f;
    let mut handle = request.u32_at(f::req::window);
    if handle == 0 {
        handle = ctx.desktops.iter().map(|d| d.top_window).find(|&t| t != 0).unwrap_or(0);
    }
    let Some(w) = ctx.windows.get(&handle) else { return invalid_window() };
    let flags = request.u32_at(f::req::flags);
    let region = if request.data.is_empty() {
        let r = if flags & RDW_FRAME != 0 {
            window_local_bounds(w)
        } else {
            client_local_bounds(w)
        };
        Region::from_rect(r)
    } else {
        let Some(mut rgn) = Region::from_wire(request.data) else {
            return Reply::status(wire::STATUS_INVALID_PARAMETER);
        };
        let dx = w.client_rect[0].saturating_sub(w.window_rect[0]);
        let dy = w.client_rect[1].saturating_sub(w.window_rect[1]);
        rgn.offset(dx, dy);
        rgn
    };
    invalidate_tree(ctx, handle, &region, flags);
    Reply::status(wire::STATUS_SUCCESS)
}

fn window_matches_update(w: &Window, req_flags: u32) -> bool {
    let has_region = !w.paint.update.is_empty();
    let has_internal = w.paint.flags & PAINT_INTERNAL != 0;
    let has_erase = w.paint.flags & (PAINT_ERASE | PAINT_DELAYED_ERASE) != 0;
    let has_nc = w.paint.flags & PAINT_NONCLIENT != 0;

    if req_flags & (UPDATE_PAINT | UPDATE_INTERNALPAINT) != 0 {
        has_region || (has_internal && req_flags & UPDATE_INTERNALPAINT != 0)
    } else if req_flags & (UPDATE_NONCLIENT | UPDATE_ERASE) != 0 {
        has_region && (has_nc || has_erase)
    } else {
        has_region || (req_flags == UPDATE_DELAYED_ERASE)
    }
}

fn update_flags_for(w: &Window) -> u32 {
    let mut out = 0;
    if !w.paint.update.is_empty() {
        out |= UPDATE_PAINT;
    }
    if w.paint.flags & PAINT_INTERNAL != 0 {
        out |= UPDATE_INTERNALPAINT;
    }
    if w.paint.flags & PAINT_NONCLIENT != 0 {
        out |= UPDATE_NONCLIENT;
    }
    if w.paint.flags & PAINT_ERASE != 0 {
        out |= UPDATE_ERASE;
    }
    if w.paint.flags & PAINT_DELAYED_ERASE != 0 {
        out |= UPDATE_DELAYED_ERASE;
    }
    out
}

pub fn get_update_region(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_update_region as f;
    let root = request.u32_at(f::req::window);
    if !ctx.windows.contains_key(&root) {
        return invalid_window();
    }
    let from_child = request.u32_at(f::req::from_child);
    let req_flags = request.u32_at(f::req::flags);

    let mut candidates = vec![root];
    if req_flags & UPDATE_NOCHILDREN == 0 {
        candidates.extend(descendants(ctx, root, MAX_TREE_WINDOWS));
    }
    let start = if from_child != 0 {
        candidates.iter().position(|&h| h == from_child).map_or(0, |i| i + 1)
    } else {
        0
    };
    let target = candidates[start..].iter().copied().find(|&h| {
        is_visible(ctx, h)
            && ctx.windows.get(&h).is_some_and(|w| {
                (req_flags & UPDATE_ALLCHILDREN != 0 || h == root || w.style & WS_VISIBLE != 0)
                    && window_matches_update(w, req_flags)
            })
    });

    let Some(target) = target else {
        return Reply::status(wire::STATUS_SUCCESS);
    };

    let (screen_rect, update_screen, out_flags, key) = {
        let w = &ctx.windows[&target];
        let screen_rect = window_screen_rect(ctx, target).unwrap_or([0; 4]);
        let mut rgn = w.paint.update.offsetted(screen_rect[0], screen_rect[1]);
        if req_flags & UPDATE_CLIPCHILDREN != 0 || (w.style & WS_CLIPCHILDREN != 0) {
            for &child in &w.children {
                if let Some(c) = ctx.windows.get(&child) {
                    if c.style & WS_VISIBLE != 0 && c.ex_style & WS_EX_TRANSPARENT == 0 {
                        if let Some(cr) = window_screen_rect(ctx, child) {
                            rgn = rgn.subtract_rect(cr);
                        }
                    }
                }
            }
        }
        (screen_rect, rgn, update_flags_for(w), (w.process, w.thread))
    };
    let _ = screen_rect;

    if req_flags & UPDATE_NOREGION != 0 {
        if req_flags & UPDATE_DELAYED_ERASE != 0 {
            let Some(win) = ctx.windows.get_mut(&target) else {
                return invalid_window();
            };
            win.paint.flags |= PAINT_DELAYED_ERASE;
        }
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        reply.set_u32(f::rep::child, target);
        reply.set_u32(f::rep::flags, out_flags);
        return reply;
    }

    let bytes = update_screen.to_wire();
    if bytes.len() > request.reply_size as usize {
        let mut reply = Reply::status(STATUS_BUFFER_OVERFLOW);
        reply.set_u32(f::rep::child, target);
        reply.set_u32(f::rep::flags, out_flags);
        reply.set_u32(f::rep::total_size, bytes.len() as u32);
        return reply;
    }

    if let Some(win) = ctx.windows.get_mut(&target) {
        if req_flags & UPDATE_DELAYED_ERASE != 0 {
            win.paint.flags |= PAINT_DELAYED_ERASE;
        }
        if req_flags & UPDATE_NONCLIENT != 0 {
            win.paint.flags &= !PAINT_NONCLIENT;
        }
        if req_flags & UPDATE_ERASE != 0 {
            win.paint.flags &= !(PAINT_ERASE | PAINT_DELAYED_ERASE);
        }
        if req_flags & UPDATE_PAINT != 0 {
            win.paint.update = Region::new();
            win.paint.flags &= !(PAINT_NONCLIENT | PAINT_ERASE | PAINT_DELAYED_ERASE);
        }
        if req_flags & UPDATE_INTERNALPAINT != 0 {
            win.paint.flags &= !PAINT_INTERNAL;
        }
    }
    sync_paint_count(ctx, key);

    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::child, target);
    reply.set_u32(f::rep::flags, out_flags);
    reply.set_u32(f::rep::total_size, bytes.len() as u32);
    reply.data = bytes;
    reply
}

fn clipped_window_region(ctx: &Ctx, handle: UserHandle, screen_rect: Rect) -> Region {
    let mut rgn = Region::from_rect(screen_rect);
    if let Some(shape) = ctx.windows.get(&handle).and_then(|w| w.paint.shape.as_ref()) {
        rgn = rgn.intersect(&shape.offsetted(screen_rect[0], screen_rect[1]));
    }
    rgn
}

pub fn get_visible_region(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_visible_region as f;
    let handle = request.u32_at(f::req::window);
    let Some(w) = ctx.windows.get(&handle) else { return invalid_window() };
    let flags = request.u32_at(f::req::flags);

    let win_rect = if flags & DCX_WINDOW != 0 {
        window_screen_rect(ctx, handle).unwrap_or([0; 4])
    } else {
        client_screen_rect(ctx, handle).unwrap_or([0; 4])
    };
    let top_win = surface_owner(ctx, handle);
    let top = ctx.windows.get(&top_win).unwrap_or(w);
    let top_rect = if !rect_is_empty(top.paint.surface_rect) {
        let (px, py) = parent_origin(ctx, top_win);
        rect_offset(top.paint.surface_rect, px, py)
    } else {
        window_screen_rect(ctx, top_win).unwrap_or([0; 4])
    };
    let paint_flags = top.paint.winpos_flags;

    let vis = if is_visible(ctx, handle) {
        let mut rgn = Region::from_rect(win_rect);
        let w_screen = window_screen_rect(ctx, handle).unwrap_or([0; 4]);
        if let Some(shape) = &w.paint.shape {
            rgn = rgn.intersect(&shape.offsetted(w_screen[0], w_screen[1]));
        }
        // Clip against ancestors' client areas and (if requested) siblings above.
        let clip_siblings = flags & DCX_PARENTCLIP == 0
            && (flags & DCX_CLIPSIBLINGS != 0 || (flags & DCX_USESTYLE != 0 && w.style & WS_CLIPSIBLINGS != 0));
        let mut cur = handle;
        for _ in 0..crate::geometry::MAX_DEPTH {
            let Some(cw) = ctx.windows.get(&cur) else { break };
            if cw.parent == 0 {
                break;
            }
            if let Some(parent) = ctx.windows.get(&cw.parent) {
                if parent.parent != 0 {
                    if let Some(pr) = client_screen_rect(ctx, parent.handle) {
                        rgn = rgn.intersect_rect(pr);
                    }
                    if let Some(ps) = &parent.paint.shape {
                        let p_win = window_screen_rect(ctx, parent.handle).unwrap_or([0; 4]);
                        rgn = rgn.intersect(&ps.offsetted(p_win[0], p_win[1]));
                    }
                }
                if clip_siblings || cur != handle {
                    for &sib in &parent.children {
                        if sib == cur {
                            break;
                        }
                        let Some(sw) = ctx.windows.get(&sib) else { continue };
                        if sw.style & WS_VISIBLE != 0
                            && sw.ex_style & WS_EX_TRANSPARENT == 0
                            && sw.paint.winpos_flags & SET_WINPOS_LAYERED_WINDOW == 0
                        {
                            if let Some(sr) = window_screen_rect(ctx, sib) {
                                rgn = rgn.subtract(&clipped_window_region(ctx, sib, sr));
                            }
                        }
                    }
                }
            }
            cur = cw.parent;
        }
        let clip_children = flags & DCX_PARENTCLIP == 0
            && (flags & DCX_CLIPCHILDREN != 0 || (flags & DCX_USESTYLE != 0 && w.style & WS_CLIPCHILDREN != 0));
        if clip_children {
            for &child in &w.children {
                let Some(cw) = ctx.windows.get(&child) else { continue };
                if cw.style & WS_VISIBLE != 0
                    && cw.ex_style & WS_EX_TRANSPARENT == 0
                    && cw.paint.winpos_flags & SET_WINPOS_LAYERED_WINDOW == 0
                {
                    if let Some(cr) = window_screen_rect(ctx, child) {
                        rgn = rgn.subtract(&clipped_window_region(ctx, child, cr));
                    }
                }
            }
        }
        if flags & DCX_INTERSECTUPDATE != 0 {
            rgn = rgn.intersect(&w.paint.update.offsetted(w_screen[0], w_screen[1]));
        } else if flags & DCX_EXCLUDEUPDATE != 0 {
            rgn = rgn.subtract(&w.paint.update.offsetted(w_screen[0], w_screen[1]));
        }
        rgn
    } else {
        Region::new()
    };

    let bytes = vis.to_wire();
    if bytes.len() > request.reply_size as usize {
        let mut reply = Reply::status(STATUS_BUFFER_OVERFLOW);
        reply.set_u32(f::rep::total_size, bytes.len() as u32);
        return reply;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::top_win, top_win);
    set_rect(&mut reply, f::rep::top_rect, top_rect);
    set_rect(&mut reply, f::rep::win_rect, win_rect);
    reply.set_u32(f::rep::paint_flags, paint_flags);
    reply.set_u32(f::rep::total_size, bytes.len() as u32);
    reply.data = bytes;
    reply
}

pub fn get_window_region(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_region as f;
    let handle = request.u32_at(f::req::window);
    let Some(w) = ctx.windows.get(&handle) else { return invalid_window() };
    let visible_rect = w.visible_rect;
    let Some(shape) = &w.paint.shape else {
        let mut reply = Reply::status(wire::STATUS_SUCCESS);
        set_rect(&mut reply, f::rep::visible_rect, visible_rect);
        return reply;
    };
    let bytes = shape.to_wire();
    if bytes.len() > request.reply_size as usize {
        let mut reply = Reply::status(STATUS_BUFFER_OVERFLOW);
        reply.set_u32(f::rep::total_size, bytes.len() as u32);
        return reply;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    set_rect(&mut reply, f::rep::visible_rect, visible_rect);
    reply.set_u32(f::rep::total_size, bytes.len() as u32);
    reply.data = bytes;
    reply
}

pub fn set_window_region(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_window_region as f;
    let handle = request.u32_at(f::req::window);
    let redraw = request.u32_at(f::req::redraw) != 0;
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let shape = if request.data.is_empty() {
        None
    } else {
        let Some(rgn) = Region::from_wire(request.data) else {
            return Reply::status(wire::STATUS_INVALID_PARAMETER);
        };
        Some(rgn)
    };
    let Some(w) = ctx.windows.get_mut(&handle) else {
        return invalid_window();
    };
    w.paint.shape = shape;
    let bounds = window_local_bounds(w);
    if redraw && is_visible(ctx, handle) {
        invalidate_tree(
            ctx,
            handle,
            &Region::from_rect(bounds),
            RDW_INVALIDATE | RDW_ERASE | RDW_FRAME,
        );
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn get_windows_offset(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_windows_offset as f;
    let from = request.u32_at(f::req::from);
    let to = request.u32_at(f::req::to);
    if (from != 0 && !ctx.windows.contains_key(&from)) || (to != 0 && !ctx.windows.contains_key(&to)) {
        return invalid_window();
    }
    let origin = |h: UserHandle| -> (i32, i32, bool) {
        if h == 0 {
            return (0, 0, false);
        }
        let w = &ctx.windows[&h];
        let mirror = w.ex_style & WS_EX_LAYOUTRTL != 0;
        let (cx, cy) = client_origin(ctx, h);
        if mirror {
            let width = w.client_rect[2].saturating_sub(w.client_rect[0]);
            (cx.saturating_add(width), cy, true)
        } else {
            (cx, cy, false)
        }
    };
    let (fx, fy, mf) = origin(from);
    let (tx, ty, mt) = origin(to);
    let mut dx = fx.saturating_sub(tx);
    let dy = fy.saturating_sub(ty);
    if mf {
        dx = -dx;
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::x, dx as u32);
    reply.set_u32(f::rep::y, dy as u32);
    reply.set_u32(f::rep::mirror, u32::from(mf ^ mt));
    reply
}

pub fn update_window_zorder(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::update_window_zorder as f;
    let handle = request.u32_at(f::req::window);
    if !ctx.windows.contains_key(&handle) {
        return invalid_window();
    }
    let rect = [0, 4, 8, 12].map(|off| request.u32_at(f::req::rect + off) as i32);
    if !rect_is_empty(rect) && is_visible(ctx, handle) {
        invalidate_tree(ctx, handle, &Region::from_rect(rect), RDW_INVALIDATE | RDW_ERASE);
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn get_window_layered_info(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::get_window_layered_info as f;
    let Some(w) = ctx.windows.get(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    if w.ex_style & WS_EX_LAYERED == 0 {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::color_key, w.layered.color_key);
    reply.set_u32(f::rep::alpha, w.layered.alpha);
    reply.set_u32(f::rep::flags, w.layered.flags);
    reply
}

pub fn set_window_layered_info(ctx: &mut Ctx, request: &Request<'_>) -> Reply {
    use g::set_window_layered_info as f;
    let Some(w) = ctx.windows.get_mut(&request.u32_at(f::req::handle)) else {
        return invalid_window();
    };
    if w.ex_style & WS_EX_LAYERED == 0 {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    w.layered = Layered {
        color_key: request.u32_at(f::req::color_key),
        alpha: request.u32_at(f::req::alpha),
        flags: request.u32_at(f::req::flags),
    };
    Reply::status(wire::STATUS_SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::tests::gui;
    use crate::wire::REQUEST_MAX_SIZE;

    fn call(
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

    #[test]
    fn redraw_and_get_update_region_clears_and_updates_qs_paint() {
        let (mut ctx, key) = gui();
        // Invalidate a 20x10 client rect on top-level 0x22 (client origin 104,80; window origin 100,50).
        let rect_bytes = Region::from_rect([0, 0, 20, 10]).to_wire();
        let r = call(&mut ctx, g::REQ_redraw_window, 0, &rect_bytes, |b| {
            b[g::redraw_window::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::redraw_window::req::flags..][..4]
                .copy_from_slice(&(RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_NOCHILDREN).to_le_bytes());
        }, redraw_window);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert!(ctx.queue(key).unwrap().wake_bits & QS_PAINT != 0);
        assert_eq!(ctx.queue(key).unwrap().paint_count, 1);

        // UPDATE_NOREGION leaves update region and QS_PAINT intact.
        let r = call(&mut ctx, g::REQ_get_update_region, 0, &[], |b| {
            b[g::get_update_region::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::get_update_region::req::flags..][..4]
                .copy_from_slice(&(UPDATE_PAINT | UPDATE_INTERNALPAINT | UPDATE_NOREGION).to_le_bytes());
        }, get_update_region);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        let flags = u32::from_le_bytes(r.fixed[g::get_update_region::rep::flags..][..4].try_into().unwrap());
        assert!(flags & (UPDATE_PAINT | UPDATE_ERASE | UPDATE_NONCLIENT) == (UPDATE_PAINT | UPDATE_ERASE | UPDATE_NONCLIENT));
        assert!(ctx.queue(key).unwrap().wake_bits & QS_PAINT != 0);

        // BeginPaint-style call returns screen coordinates [104, 80, 124, 90] and clears QS_PAINT.
        let r = call(&mut ctx, g::REQ_get_update_region, 256, &[], |b| {
            b[g::get_update_region::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::get_update_region::req::flags..][..4].copy_from_slice(
                &(UPDATE_NONCLIENT | UPDATE_ERASE | UPDATE_PAINT | UPDATE_INTERNALPAINT | UPDATE_NOCHILDREN).to_le_bytes(),
            );
        }, get_update_region);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(Region::from_wire(&r.data).unwrap().rects(), vec![[104, 80, 124, 90]]);
        assert_eq!(ctx.queue(key).unwrap().paint_count, 0);
        assert_eq!(ctx.queue(key).unwrap().wake_bits & QS_PAINT, 0);
    }

    #[test]
    fn visible_region_clips_siblings_children_and_shape() {
        let (mut ctx, _) = gui();
        // Shape restricts 0x22 to [0, 0, 200, 200] in window coords -> [100, 50, 300, 250] screen.
        let shape_bytes = Region::from_rect([0, 0, 200, 200]).to_wire();
        let r = call(&mut ctx, g::REQ_set_window_region, 0, &shape_bytes, |b| {
            b[g::set_window_region::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, set_window_region);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        let r = call(&mut ctx, g::REQ_get_window_region, 256, &[], |b| {
            b[g::get_window_region::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, get_window_region);
        assert_eq!(Region::from_wire(&r.data).unwrap().rects(), vec![[0, 0, 200, 200]]);

        // Clip children on 0x22 subtracts child 0x24 ([114, 90, 214, 140]).
        let r = call(&mut ctx, g::REQ_get_visible_region, 1024, &[], |b| {
            b[g::get_visible_region::req::window..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::get_visible_region::req::flags..][..4].copy_from_slice(&DCX_CLIPCHILDREN.to_le_bytes());
        }, get_visible_region);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        let vis = Region::from_wire(&r.data).unwrap();
        assert!(vis.contains(105, 85));
        assert!(!vis.contains(150, 100), "clipped by child 0x24");
        assert!(!vis.contains(350, 200), "clipped by window shape");
    }

    #[test]
    fn set_window_pos_invalidates_layered_and_offset() {
        let (mut ctx, key) = gui();
        ctx.windows.get_mut(&0x22).unwrap().style &= !WS_VISIBLE;
        ctx.windows.get_mut(&0x22).unwrap().ex_style |= WS_EX_LAYERED;

        let r = call(&mut ctx, g::REQ_set_window_layered_info, 0, &[], |b| {
            b[g::set_window_layered_info::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            b[g::set_window_layered_info::req::color_key..][..4].copy_from_slice(&0x112233u32.to_le_bytes());
            b[g::set_window_layered_info::req::alpha..][..4].copy_from_slice(&128u32.to_le_bytes());
            b[g::set_window_layered_info::req::flags..][..4].copy_from_slice(&0x03u32.to_le_bytes());
        }, set_window_layered_info);
        assert_eq!(r.error, wire::STATUS_SUCCESS);

        let r = call(&mut ctx, g::REQ_get_window_layered_info, 0, &[], |b| {
            b[g::get_window_layered_info::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
        }, get_window_layered_info);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_window_layered_info::rep::alpha..][..4].try_into().unwrap()), 128);

        // SWP_SHOWWINDOW triggers invalidation and sets QS_PAINT.
        let swp = SWP_SHOWWINDOW | (SET_WINPOS_PAINT_SURFACE << 16);
        let r = call(&mut ctx, g::REQ_set_window_pos, 0, &[], |b| {
            b[g::set_window_pos::req::swp_flags..][..4].copy_from_slice(&swp.to_le_bytes());
            b[g::set_window_pos::req::handle..][..4].copy_from_slice(&0x22u32.to_le_bytes());
            for (i, v) in [100i32, 50, 500, 350].iter().enumerate() {
                b[g::set_window_pos::req::window + i * 4..][..4].copy_from_slice(&v.to_le_bytes());
                b[g::set_window_pos::req::client + i * 4..][..4].copy_from_slice(&v.to_le_bytes());
            }
        }, crate::req_window::set_window_pos);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert!(ctx.queue(key).unwrap().wake_bits & QS_PAINT != 0);

        // get_windows_offset from child 0x24 to screen (0).
        let r = call(&mut ctx, g::REQ_get_windows_offset, 0, &[], |b| {
            b[g::get_windows_offset::req::from..][..4].copy_from_slice(&0x24u32.to_le_bytes());
        }, get_windows_offset);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_windows_offset::rep::x..][..4].try_into().unwrap()) as i32, 110);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_windows_offset::rep::y..][..4].try_into().unwrap()) as i32, 60);
    }
}
