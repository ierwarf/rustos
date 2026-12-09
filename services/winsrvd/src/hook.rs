//! Window and event hooks (`SetWindowsHookEx`, `SetWinEventHook`).
//!
//! - **Owner:** `winsrvd`. Hooks live on [`DesktopState::hooks`]; per-thread
//!   hook counts are mirrored into `queue_shm.hooks_count` so `win32u` can
//!   skip hook calls without a server request (`is_hooked`).
//! - **Bounds:** at most [`MAX_HOOKS_PER_THREAD`] hooks per thread and
//!   [`MAX_HOOKS_PER_DESKTOP`] per desktop.
use crate::handlers::Caller;
use crate::queue::ThreadKey;
use crate::server::{
    win32_error, Ctx, UserHandle, ERROR_INVALID_PARAMETER, ERROR_INVALID_THREAD_ID,
    ERROR_NOT_ENOUGH_MEMORY,
};
use crate::session::Entry;
use crate::wire::generated as g;
use crate::wire::{self, Reply, Request};

pub const MAX_HOOKS_PER_THREAD: usize = 64;
pub const MAX_HOOKS_PER_DESKTOP: usize = 512;

pub const WH_MINHOOK: i32 = -1;
pub const WH_MAXHOOK: i32 = 14;
pub const WH_KEYBOARD_LL: i32 = 13;
pub const WH_MOUSE_LL: i32 = 14;
pub const WH_WINEVENT: i32 = WH_MAXHOOK + 1;

const NTUSER_OBJ_HOOK: u16 = 0x0F;

const WINEVENT_SKIPOWNTHREAD: u32 = 0x01;
const WINEVENT_SKIPOWNPROCESS: u32 = 0x02;
const WINEVENT_INCONTEXT: u32 = 0x04;

#[derive(Clone, Debug)]
pub struct Hook {
    pub handle: UserHandle,
    pub id: i32,
    pub owner: ThreadKey,
    pub target_pid: u32,
    pub target_tid: u32,
    pub event_min: u32,
    pub event_max: u32,
    pub proc: u64,
    pub flags: u32,
    pub unicode: bool,
    pub module: Vec<u8>,
}

fn key(caller: Caller) -> ThreadKey {
    (caller.pid, caller.tid)
}

fn hook_index(id: i32) -> Option<usize> {
    if !(WH_MINHOOK..=WH_WINEVENT).contains(&id) {
        return None;
    }
    Some((id - WH_MINHOOK) as usize)
}

fn hook_applies_to_thread(hook: &Hook, thread: ThreadKey) -> bool {
    if hook.id == WH_WINEVENT {
        if hook.flags & WINEVENT_SKIPOWNTHREAD != 0 && hook.owner == thread {
            return false;
        }
        if hook.flags & WINEVENT_SKIPOWNPROCESS != 0 && hook.owner.0 == thread.0 {
            return false;
        }
    }
    (hook.target_pid == 0 || hook.target_pid == thread.0)
        && (hook.target_tid == 0 || hook.target_tid == thread.1)
}

/// Updates `queue_shm.hooks_count` for `thread` from its desktop's hooks.
pub fn recount_thread(ctx: &mut Ctx, thread: ThreadKey) {
    let Some(desktop) = ctx.thread_desktop(thread) else { return };
    let Some(shm) = ctx.queue(thread).map(|q| q.shm.0) else { return };
    let mut counts = [0i32; g::shm::NB_HOOKS];
    for hook in &ctx.desktops[desktop].state.hooks {
        if let Some(idx) = hook_index(hook.id) {
            if hook_applies_to_thread(hook, thread) {
                counts[idx] += 1;
            }
        }
    }
    ctx.session.write_object(shm, |p| {
        for (idx, count) in counts.iter().enumerate() {
            p.i32(g::shm::queue_shm::hooks_count + idx * 4, *count);
        }
    });
}

fn recount_desktop(ctx: &mut Ctx, desktop: usize) {
    let threads: Vec<ThreadKey> = ctx
        .threads
        .keys()
        .copied()
        .filter(|&k| ctx.thread_desktop(k) == Some(desktop) && ctx.queue(k).is_some())
        .collect();
    for thread in threads {
        recount_thread(ctx, thread);
    }
}

pub fn set_hook(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::set_hook as f;
    let me = key(caller);
    let Some(desktop) = ctx.thread_desktop(me) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let id = request.u32_at(f::req::id) as i32;
    if hook_index(id).is_none() {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    let target_pid = request.u32_at(f::req::pid);
    let target_tid = request.u32_at(f::req::tid);
    let event_min = request.u32_at(f::req::event_min);
    let event_max = request.u32_at(f::req::event_max);
    let proc = request.u64_at(f::req::proc);
    let flags = request.u32_at(f::req::flags);
    let unicode = request.u32_at(f::req::unicode) != 0;

    if id == WH_WINEVENT && event_min > event_max {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    if target_tid != 0 && ctx.thread_by_tid(target_tid).is_none() {
        return Reply::status(win32_error(ERROR_INVALID_THREAD_ID));
    }
    let hooks = &ctx.desktops[desktop].state.hooks;
    if hooks.len() >= MAX_HOOKS_PER_DESKTOP
        || hooks.iter().filter(|h| h.owner == me).count() >= MAX_HOOKS_PER_THREAD
    {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    }

    let Some((_, handle)) = ctx.alloc_user_handle() else {
        return Reply::status(win32_error(ERROR_NOT_ENOUGH_MEMORY));
    };
    ctx.publish_entry(
        handle,
        Entry {
            offset: 0,
            tid: caller.tid,
            pid: caller.pid,
            id: 0,
            kind: NTUSER_OBJ_HOOK,
            generation: (handle >> 16) as u16,
        },
    );
    let hook = Hook {
        handle,
        id,
        owner: me,
        target_pid,
        target_tid,
        event_min,
        event_max,
        proc,
        flags,
        unicode,
        module: request.data.to_vec(),
    };
    ctx.desktops[desktop].state.hooks.insert(0, hook);
    recount_desktop(ctx, desktop);
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    reply.set_u32(f::rep::handle, handle);
    reply
}

pub fn remove_hook(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::remove_hook as f;
    let me = key(caller);
    let Some(desktop) = ctx.thread_desktop(me) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    let proc = request.u64_at(f::req::proc);
    let id = request.u32_at(f::req::id) as i32;

    let pos = {
        let hooks = &ctx.desktops[desktop].state.hooks;
        if handle != 0 {
            hooks.iter().position(|h| h.handle == handle && h.owner.0 == caller.pid)
        } else {
            hooks
                .iter()
                .position(|h| h.id == id && h.proc == proc && h.owner.0 == caller.pid)
        }
    };
    let Some(pos) = pos else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let removed = ctx.desktops[desktop].state.hooks.remove(pos);
    ctx.free_user_handle_slot(removed.handle);
    recount_desktop(ctx, desktop);
    Reply::status(wire::STATUS_SUCCESS)
}

fn hook_matches_chain(
    ctx: &Ctx,
    hook: &Hook,
    caller: Caller,
    id: i32,
    event: u32,
    window: UserHandle,
) -> bool {
    if hook.id != id {
        return false;
    }
    if id == WH_WINEVENT {
        if event < hook.event_min || event > hook.event_max {
            return false;
        }
        let target = if window != 0 {
            ctx.windows
                .get(&window)
                .map_or((caller.pid, caller.tid), |w| (w.process, w.thread))
        } else {
            (caller.pid, caller.tid)
        };
        if hook.flags & WINEVENT_SKIPOWNTHREAD != 0 && hook.owner == (caller.pid, caller.tid) {
            return false;
        }
        if hook.flags & WINEVENT_SKIPOWNPROCESS != 0 && hook.owner.0 == caller.pid {
            return false;
        }
        return (hook.target_pid == 0 || hook.target_pid == target.0)
            && (hook.target_tid == 0 || hook.target_tid == target.1);
    }
    hook_applies_to_thread(hook, (caller.pid, caller.tid))
}

fn hook_target_ids(hook: &Hook, caller: Caller) -> (u32, u32) {
    match hook.id {
        WH_KEYBOARD_LL | WH_MOUSE_LL => (hook.owner.0, hook.owner.1),
        WH_WINEVENT if hook.flags & WINEVENT_INCONTEXT == 0 && hook.owner != (caller.pid, caller.tid) => {
            (hook.owner.0, hook.owner.1)
        }
        _ => (0, 0),
    }
}

pub fn start_hook_chain(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::start_hook_chain as f;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let id = request.u32_at(f::req::id) as i32;
    if hook_index(id).is_none() {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    let event = request.u32_at(f::req::event);
    let window = request.u32_at(f::req::window);
    let found = ctx.desktops[desktop]
        .state
        .hooks
        .iter()
        .find(|h| hook_matches_chain(ctx, h, caller, id, event, window));
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if let Some(hook) = found {
        let (pid, tid) = hook_target_ids(hook, caller);
        reply.set_u32(f::rep::handle, hook.handle);
        reply.set_u32(f::rep::pid, pid);
        reply.set_u32(f::rep::tid, tid);
        reply.set_u32(f::rep::unicode, u32::from(hook.unicode));
        reply.set_u64(f::rep::proc, hook.proc);
        reply.data = hook.module.clone();
    }
    reply
}

pub fn finish_hook_chain(_ctx: &mut Ctx, _caller: Caller, request: &Request<'_>) -> Reply {
    let id = request.u32_at(g::finish_hook_chain::req::id) as i32;
    if hook_index(id).is_none() {
        return Reply::status(win32_error(ERROR_INVALID_PARAMETER));
    }
    Reply::status(wire::STATUS_SUCCESS)
}

pub fn get_hook_info(ctx: &mut Ctx, caller: Caller, request: &Request<'_>) -> Reply {
    use g::get_hook_info as f;
    let Some(desktop) = ctx.thread_desktop(key(caller)) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let handle = request.u32_at(f::req::handle);
    let get_next = request.u32_at(f::req::get_next) != 0;
    let event = request.u32_at(f::req::event);
    let window = request.u32_at(f::req::window);

    let hooks = &ctx.desktops[desktop].state.hooks;
    let Some(pos) = hooks.iter().position(|h| h.handle == handle) else {
        return Reply::status(wire::STATUS_INVALID_HANDLE);
    };
    let hook = if get_next {
        let id = hooks[pos].id;
        hooks[pos + 1..]
            .iter()
            .find(|h| hook_matches_chain(ctx, h, caller, id, event, window))
    } else {
        Some(&hooks[pos])
    };
    let mut reply = Reply::status(wire::STATUS_SUCCESS);
    if let Some(hook) = hook {
        let (pid, tid) = hook_target_ids(hook, caller);
        reply.set_u32(f::rep::handle, hook.handle);
        reply.set_u32(f::rep::id, hook.id as u32);
        reply.set_u32(f::rep::pid, pid);
        reply.set_u32(f::rep::tid, tid);
        reply.set_u64(f::rep::proc, hook.proc);
        reply.set_u32(f::rep::unicode, u32::from(hook.unicode));
        reply.data = hook.module.clone();
    }
    reply
}

pub fn thread_gone(ctx: &mut Ctx, gone: ThreadKey) {
    for desktop in 0..ctx.desktops.len() {
        let mut removed = Vec::new();
        ctx.desktops[desktop].state.hooks.retain(|h| {
            let drop = h.owner == gone || (h.target_pid == gone.0 && h.target_tid == gone.1);
            if drop {
                removed.push(h.handle);
            }
            !drop
        });
        if !removed.is_empty() {
            for handle in removed {
                ctx.free_user_handle_slot(handle);
            }
            recount_desktop(ctx, desktop);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::tests::gui;
    use crate::wire::REQUEST_MAX_SIZE;

    fn call(
        ctx: &mut Ctx,
        caller: Caller,
        id: u32,
        data: &[u8],
        fill: impl FnOnce(&mut [u8]),
        handler: fn(&mut Ctx, Caller, &Request<'_>) -> Reply,
    ) -> Reply {
        let mut fixed = [0u8; REQUEST_MAX_SIZE];
        fill(&mut fixed);
        let request = Request { id, reply_size: 1024, fixed: &fixed, data };
        handler(ctx, caller, &request)
    }

    fn shm_hook_count(ctx: &Ctx, key: ThreadKey, id: i32) -> i32 {
        let shm = ctx.queue(key).unwrap().shm.0;
        let idx = hook_index(id).unwrap();
        ctx.session.read_bytes(shm, g::shm::queue_shm::hooks_count + idx * 4, 4) as i32
    }

    #[test]
    fn set_hook_updates_queue_shm_and_chain_order() {
        let (mut ctx, key) = gui();
        let caller = Caller { pid: key.0, tid: key.1 };
        let wh_getmessage = 3i32;

        let r1 = call(&mut ctx, caller, g::REQ_set_hook, b"m\0o\0d\0", |b| {
            b[g::set_hook::req::id..][..4].copy_from_slice(&(wh_getmessage as u32).to_le_bytes());
            b[g::set_hook::req::proc..][..8].copy_from_slice(&0x1000u64.to_le_bytes());
            b[g::set_hook::req::unicode..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, set_hook);
        assert_eq!(r1.error, wire::STATUS_SUCCESS);
        let h1 = u32::from_le_bytes(r1.fixed[g::set_hook::rep::handle..][..4].try_into().unwrap());
        assert_eq!(shm_hook_count(&ctx, key, wh_getmessage), 1);

        let r2 = call(&mut ctx, caller, g::REQ_set_hook, &[], |b| {
            b[g::set_hook::req::id..][..4].copy_from_slice(&(wh_getmessage as u32).to_le_bytes());
            b[g::set_hook::req::tid..][..4].copy_from_slice(&key.1.to_le_bytes());
            b[g::set_hook::req::proc..][..8].copy_from_slice(&0x2000u64.to_le_bytes());
        }, set_hook);
        let h2 = u32::from_le_bytes(r2.fixed[g::set_hook::rep::handle..][..4].try_into().unwrap());
        assert_eq!(shm_hook_count(&ctx, key, wh_getmessage), 2);

        // Most recently installed hook runs first.
        let r = call(&mut ctx, caller, g::REQ_start_hook_chain, &[], |b| {
            b[g::start_hook_chain::req::id..][..4].copy_from_slice(&(wh_getmessage as u32).to_le_bytes());
        }, start_hook_chain);
        assert_eq!(u32::from_le_bytes(r.fixed[g::start_hook_chain::rep::handle..][..4].try_into().unwrap()), h2);

        let r = call(&mut ctx, caller, g::REQ_get_hook_info, &[], |b| {
            b[g::get_hook_info::req::handle..][..4].copy_from_slice(&h2.to_le_bytes());
            b[g::get_hook_info::req::get_next..][..4].copy_from_slice(&1u32.to_le_bytes());
        }, get_hook_info);
        assert_eq!(u32::from_le_bytes(r.fixed[g::get_hook_info::rep::handle..][..4].try_into().unwrap()), h1);
        assert_eq!(r.data, b"m\0o\0d\0");

        assert_eq!(
            call(&mut ctx, caller, g::REQ_finish_hook_chain, &[], |b| {
                b[g::finish_hook_chain::req::id..][..4].copy_from_slice(&(wh_getmessage as u32).to_le_bytes());
            }, finish_hook_chain).error,
            wire::STATUS_SUCCESS
        );

        let r = call(&mut ctx, caller, g::REQ_remove_hook, &[], |b| {
            b[g::remove_hook::req::handle..][..4].copy_from_slice(&h1.to_le_bytes());
        }, remove_hook);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(shm_hook_count(&ctx, key, wh_getmessage), 1);
    }

    #[test]
    fn winevent_skip_flags_and_thread_gone() {
        let (mut ctx, key) = gui();
        let caller = Caller { pid: key.0, tid: key.1 };

        let r = call(&mut ctx, caller, g::REQ_set_hook, &[], |b| {
            b[g::set_hook::req::id..][..4].copy_from_slice(&(WH_WINEVENT as u32).to_le_bytes());
            b[g::set_hook::req::event_min..][..4].copy_from_slice(&1u32.to_le_bytes());
            b[g::set_hook::req::event_max..][..4].copy_from_slice(&0x10u32.to_le_bytes());
            b[g::set_hook::req::flags..][..4].copy_from_slice(&(WINEVENT_INCONTEXT | WINEVENT_SKIPOWNTHREAD).to_le_bytes());
            b[g::set_hook::req::proc..][..8].copy_from_slice(&0x3000u64.to_le_bytes());
        }, set_hook);
        assert_eq!(r.error, wire::STATUS_SUCCESS);
        assert_eq!(shm_hook_count(&ctx, key, WH_WINEVENT), 0, "own thread skipped");

        let r = call(&mut ctx, caller, g::REQ_start_hook_chain, &[], |b| {
            b[g::start_hook_chain::req::id..][..4].copy_from_slice(&(WH_WINEVENT as u32).to_le_bytes());
            b[g::start_hook_chain::req::event..][..4].copy_from_slice(&5u32.to_le_bytes());
        }, start_hook_chain);
        assert_eq!(u64::from_le_bytes(r.fixed[g::start_hook_chain::rep::proc..][..8].try_into().unwrap()), 0);

        thread_gone(&mut ctx, key);
        assert!(ctx.desktops[0].state.hooks.is_empty());
    }
}
