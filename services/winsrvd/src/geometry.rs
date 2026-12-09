//! Window tree geometry shared by painting, hit testing and input routing.
//!
//! - **Owner:** `winsrvd`. Read-only helpers over `Ctx::windows`.
//! - **Coordinates:** `window_rect` and `client_rect` are stored relative to
//!   the parent's *client* origin, as `win32u` sends them. The root desktop
//!   window (the one with no parent) contributes no origin, so a top-level
//!   window's stored rectangle is already in virtual-screen coordinates.
//! - **Bounds:** every walk is limited to [`MAX_DEPTH`] ancestors, so a
//!   corrupted parent cycle cannot hang the service.
use crate::region::rect_offset;
use crate::server::{Ctx, Rect, UserHandle};

pub const WS_POPUP: u32 = 0x8000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_MINIMIZE: u32 = 0x2000_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_DISABLED: u32 = 0x0800_0000;
pub const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;

pub const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
pub const WS_EX_LAYERED: u32 = 0x0008_0000;
pub const WS_EX_LAYOUTRTL: u32 = 0x0040_0000;

/// Longest ancestor chain any walk follows.
pub const MAX_DEPTH: usize = 64;

/// True when the window and every ancestor have `WS_VISIBLE`.
pub fn is_visible(ctx: &Ctx, handle: UserHandle) -> bool {
    let mut at = handle;
    for _ in 0..MAX_DEPTH {
        let Some(window) = ctx.windows.get(&at) else { return false };
        if window.style & WS_VISIBLE == 0 {
            return false;
        }
        if window.parent == 0 {
            return true;
        }
        at = window.parent;
    }
    false
}

/// Screen coordinates of the client origin of `handle`.
pub fn client_origin(ctx: &Ctx, handle: UserHandle) -> (i32, i32) {
    let (mut x, mut y) = (0i32, 0i32);
    let mut at = handle;
    for _ in 0..MAX_DEPTH {
        let Some(window) = ctx.windows.get(&at) else { break };
        if window.parent == 0 {
            break;
        }
        x = x.saturating_add(window.client_rect[0]);
        y = y.saturating_add(window.client_rect[1]);
        at = window.parent;
    }
    (x, y)
}

/// Screen coordinates of the client origin of `handle`'s parent: the offset
/// that turns the window's stored rectangles into screen coordinates.
pub fn parent_origin(ctx: &Ctx, handle: UserHandle) -> (i32, i32) {
    ctx.windows.get(&handle).map_or((0, 0), |w| client_origin(ctx, w.parent))
}

/// The window rectangle in screen coordinates.
pub fn window_screen_rect(ctx: &Ctx, handle: UserHandle) -> Option<Rect> {
    let window = ctx.windows.get(&handle)?;
    let (dx, dy) = client_origin(ctx, window.parent);
    Some(rect_offset(window.window_rect, dx, dy))
}

/// The client rectangle in screen coordinates.
pub fn client_screen_rect(ctx: &Ctx, handle: UserHandle) -> Option<Rect> {
    let window = ctx.windows.get(&handle)?;
    let (dx, dy) = client_origin(ctx, window.parent);
    Some(rect_offset(window.client_rect, dx, dy))
}

/// The window whose parent is the root desktop window (the surface owner of
/// `handle`); `handle` itself when it already is one or is the desktop.
pub fn top_level(ctx: &Ctx, handle: UserHandle) -> UserHandle {
    let mut at = handle;
    for _ in 0..MAX_DEPTH {
        let Some(window) = ctx.windows.get(&at) else { return at };
        let Some(parent) = ctx.windows.get(&window.parent) else { return at };
        if parent.parent == 0 {
            return at;
        }
        at = window.parent;
    }
    at
}

/// True when `ancestor` is `child` or one of its ancestors.
pub fn is_self_or_ancestor(ctx: &Ctx, ancestor: UserHandle, child: UserHandle) -> bool {
    let mut at = child;
    for _ in 0..MAX_DEPTH {
        if at == ancestor {
            return true;
        }
        match ctx.windows.get(&at) {
            Some(window) if window.parent != 0 => at = window.parent,
            _ => return false,
        }
    }
    false
}

/// True when `child` is a proper descendant of `ancestor`.
pub fn is_descendant(ctx: &Ctx, ancestor: UserHandle, child: UserHandle) -> bool {
    child != ancestor && is_self_or_ancestor(ctx, ancestor, child)
}

/// A top-level window (child of the root desktop window).
pub fn is_top_level(ctx: &Ctx, handle: UserHandle) -> bool {
    ctx.windows
        .get(&handle)
        .and_then(|w| ctx.windows.get(&w.parent))
        .is_some_and(|parent| parent.parent == 0)
}

/// Pre-order walk of the subtree under `handle` (excluding it), topmost
/// sibling first; at most `limit` windows.
pub fn descendants(ctx: &Ctx, handle: UserHandle, limit: usize) -> Vec<UserHandle> {
    let mut out = Vec::new();
    let mut stack: Vec<UserHandle> =
        ctx.windows.get(&handle).map(|w| w.children.iter().rev().copied().collect()).unwrap_or_default();
    while let Some(next) = stack.pop() {
        if out.len() >= limit {
            break;
        }
        out.push(next);
        if let Some(window) = ctx.windows.get(&next) {
            stack.extend(window.children.iter().rev().copied());
        }
    }
    out
}

/// Most windows one point query returns.
const MAX_HIT_WINDOWS: usize = 1024;

/// Whether the point (in the parent's client coordinates) is on `win`: it is
/// visible, is not a disabled child or a click-through layered window, and the
/// point is inside its visible rectangle and window region.
fn point_on_window(ctx: &Ctx, win: UserHandle, x: i32, y: i32) -> bool {
    let Some(w) = ctx.windows.get(&win) else { return false };
    if w.style & WS_VISIBLE == 0
        || w.style & (WS_POPUP | WS_CHILD | WS_DISABLED) == WS_CHILD | WS_DISABLED
        || w.ex_style & (WS_EX_LAYERED | WS_EX_TRANSPARENT) == WS_EX_LAYERED | WS_EX_TRANSPARENT
    {
        return false;
    }
    let visible = if w.visible_rect == [0; 4] { w.window_rect } else { w.visible_rect };
    crate::region::rect_contains(visible, x, y)
        && w.paint.shape.as_ref().is_none_or(|shape| shape.contains(x - w.window_rect[0], y - w.window_rect[1]))
}

fn collect_hits(ctx: &Ctx, win: UserHandle, x: i32, y: i32, depth: usize, out: &mut Vec<UserHandle>) {
    if depth > MAX_DEPTH || out.len() >= MAX_HIT_WINDOWS || !point_on_window(ctx, win, x, y) {
        return;
    }
    let Some(w) = ctx.windows.get(&win) else { return };
    let (cx, cy) = (x - w.client_rect[0], y - w.client_rect[1]);
    for child in &w.children {
        collect_hits(ctx, *child, cx, cy, depth + 1, out);
    }
    out.push(win);
}

/// The windows under a screen point inside `parent`, as the Windows server's
/// `get_window_children_from_point` answers: every window on the point in z
/// order, a window's descendants before the window itself, and `parent` last
/// when the point is on it. `win32u` hit-tests that list (`WM_NCHITTEST`), so a
/// top-level `parent` must appear in its own answer or its clicks are dropped.
pub fn windows_from_point(ctx: &Ctx, parent: UserHandle, x: i32, y: i32) -> Vec<UserHandle> {
    let (ox, oy) = parent_origin(ctx, parent);
    let mut out = Vec::new();
    collect_hits(ctx, parent, x.saturating_sub(ox), y.saturating_sub(oy), 0, &mut out);
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::server::Window;

    /// Desktop root 0x20 with a top-level 0x22 at (100,50) whose client starts
    /// 4 px inside, and a child 0x24 at (10,10) of that client.
    pub fn tree() -> Ctx {
        let mut ctx = Ctx::for_test();
        let mut root = Window::for_test(0x20, 0);
        root.window_rect = [0, 0, 1920, 1080];
        root.client_rect = [0, 0, 1920, 1080];
        root.children = vec![0x22];
        let mut top = Window::for_test(0x22, 0x20);
        top.window_rect = [100, 50, 500, 350];
        top.client_rect = [104, 80, 496, 346];
        top.children = vec![0x24];
        let mut child = Window::for_test(0x24, 0x22);
        child.style |= WS_CHILD;
        child.window_rect = [10, 10, 110, 60];
        child.client_rect = [10, 10, 110, 60];
        ctx.windows.insert(0x20, root);
        ctx.windows.insert(0x22, top);
        ctx.windows.insert(0x24, child);
        ctx
    }

    #[test]
    fn origins_exclude_the_desktop_and_add_ancestor_clients() {
        let ctx = tree();
        assert_eq!(client_origin(&ctx, 0x20), (0, 0));
        assert_eq!(client_origin(&ctx, 0x22), (104, 80));
        assert_eq!(client_origin(&ctx, 0x24), (114, 90));
        assert_eq!(parent_origin(&ctx, 0x24), (104, 80));
        assert_eq!(window_screen_rect(&ctx, 0x22), Some([100, 50, 500, 350]));
        assert_eq!(window_screen_rect(&ctx, 0x24), Some([114, 90, 214, 140]));
        assert_eq!(client_screen_rect(&ctx, 0x24), Some([114, 90, 214, 140]));
    }

    #[test]
    fn visibility_needs_every_ancestor() {
        let mut ctx = tree();
        assert!(is_visible(&ctx, 0x24));
        ctx.windows.get_mut(&0x22).unwrap().style &= !WS_VISIBLE;
        assert!(!is_visible(&ctx, 0x24));
        assert!(!is_visible(&ctx, 0x22));
        assert!(is_visible(&ctx, 0x20));
        assert!(!is_visible(&ctx, 0x99));
    }

    #[test]
    fn hit_list_has_descendants_first_and_the_parent_itself() {
        let mut ctx = tree();
        // On the child (screen 120,100): child, its top-level, then the desktop.
        assert_eq!(windows_from_point(&ctx, 0x20, 120, 100), vec![0x24, 0x22, 0x20]);
        // On the top-level but off its child.
        assert_eq!(windows_from_point(&ctx, 0x20, 400, 300), vec![0x22, 0x20]);
        // A top-level parent answers for its own subtree and itself.
        assert_eq!(windows_from_point(&ctx, 0x22, 120, 100), vec![0x24, 0x22]);
        assert_eq!(windows_from_point(&ctx, 0x22, 400, 300), vec![0x22]);
        // Off the top-level: only the desktop; off the parent: nothing.
        assert_eq!(windows_from_point(&ctx, 0x20, 1000, 700), vec![0x20]);
        assert!(windows_from_point(&ctx, 0x22, 1000, 700).is_empty());
        // Hidden and click-through windows are skipped.
        ctx.windows.get_mut(&0x24).unwrap().style &= !WS_VISIBLE;
        assert_eq!(windows_from_point(&ctx, 0x20, 120, 100), vec![0x22, 0x20]);
        ctx.windows.get_mut(&0x22).unwrap().ex_style |= WS_EX_LAYERED | WS_EX_TRANSPARENT;
        assert_eq!(windows_from_point(&ctx, 0x20, 120, 100), vec![0x20]);
    }

    #[test]
    fn tree_relations() {
        let ctx = tree();
        assert_eq!(top_level(&ctx, 0x24), 0x22);
        assert_eq!(top_level(&ctx, 0x22), 0x22);
        assert!(is_top_level(&ctx, 0x22));
        assert!(!is_top_level(&ctx, 0x24));
        assert!(is_descendant(&ctx, 0x20, 0x24));
        assert!(!is_descendant(&ctx, 0x24, 0x22));
        assert!(!is_descendant(&ctx, 0x22, 0x22));
        assert_eq!(descendants(&ctx, 0x20, 16), vec![0x22, 0x24]);
        assert_eq!(descendants(&ctx, 0x20, 1), vec![0x22]);
    }
}
