//! Per-thread message queues.
//!
//! - **Owner:** `winsrvd`. A queue is created by `get_msg_queue` and lives as
//!   long as its thread's connection. It holds the posted, sent and quit
//!   messages, the thread's timers and the wake/changed bit state, which is
//!   mirrored into the queue's shared object so `win32u` can test it without a
//!   request (`check_queue_bits`).
//! - **Wake:** a queue is signalled when `(wake_bits & wake_mask) |
//!   (changed_bits & changed_mask)` is non-zero after a bit is set or a mask is
//!   changed. The wake itself is an auto-reset NT event the client published
//!   (`get_msg_queue_handle`, see `docs/ai/abi/winsrvd.md` section 8); it is
//!   queued in `Ctx::wakes` and delivered by the event loop through the
//!   connection's socket. The client re-reads the shared bits before every
//!   wait, so a spurious or coalesced wake is harmless.
//! - **Never blocks:** a cross-thread send is pending state; the sender polls
//!   with `get_message_reply` after it is woken by `QS_SMRESULT`.
//! - **Bounds:** posted messages, pending sends and timers per queue are capped;
//!   a full queue refuses the request.
use std::collections::VecDeque;

use crate::server::Ctx;
use crate::wire::generated as g;

pub const QS_KEY: u32 = 0x0001;
pub const QS_MOUSEMOVE: u32 = 0x0002;
pub const QS_MOUSEBUTTON: u32 = 0x0004;
pub const QS_POSTMESSAGE: u32 = 0x0008;
pub const QS_TIMER: u32 = 0x0010;
pub const QS_PAINT: u32 = 0x0020;
pub const QS_SENDMESSAGE: u32 = 0x0040;
pub const QS_HOTKEY: u32 = 0x0080;
pub const QS_ALLPOSTMESSAGE: u32 = 0x0100;
pub const QS_RAWINPUT: u32 = 0x0400;
pub const QS_SMRESULT: u32 = 0x8000;
pub const QS_INPUT: u32 = QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_RAWINPUT;
pub const QS_ALLINPUT: u32 = 0x04FF;
/// Internal bit in `queue_shm.internal_bits`: an internal driver message
/// (`WM_WINE_*`) is waiting in the hardware list (see `win32u/message.c`).
pub const QS_HARDWARE: u32 = 0x4000_0000;

pub const MSG_POSTED: i32 = 6;
pub const MSG_HARDWARE: i32 = 7;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_TIMER: u32 = 0x0113;

pub const MAX_POSTED: usize = 10_000;
pub const MAX_SENT: usize = 1_000;
pub const MAX_TIMERS: usize = 1_000;

/// Identifies a thread: `(process id, thread id)`.
pub type ThreadKey = (u32, u32);

#[derive(Clone, Default)]
pub struct Msg {
    pub win: u32,
    pub msg: u32,
    pub wparam: u64,
    pub lparam: u64,
    pub kind: i32,
    pub x: i32,
    pub y: i32,
    pub time: u32,
    pub data: Vec<u8>,
}

/// A message sent to this thread that it has not yet taken with `get_message`.
pub struct Sent {
    pub msg: Msg,
    /// The send awaiting its result; `None` for a notify (no result wanted).
    pub send_id: Option<u64>,
}

pub struct Timer {
    pub win: u32,
    pub msg: u32,
    pub id: u64,
    pub lparam: u64,
    pub rate_ms: u32,
    /// Absolute monotonic deadline in milliseconds.
    pub due_ms: u64,
    /// This deadline has already contributed its changed edge.
    pub published: bool,
}

/// What a sender learns about its send.
pub struct SendState {
    pub sender: ThreadKey,
    pub receiver: ThreadKey,
    pub result: Option<SendResult>,
}

pub struct SendResult {
    pub value: u64,
    pub error: u32,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct Queue {
    pub shm: (u64, u64),
    pub wake_mask: u32,
    pub changed_mask: u32,
    pub wake_bits: u32,
    pub changed_bits: u32,
    pub posted: VecDeque<Msg>,
    pub sent: VecDeque<Sent>,
    pub quit: Option<i32>,
    pub timers: Vec<Timer>,
    /// The send this thread's `get_message` took and has not yet replied to.
    pub recv_send: Option<u64>,
    /// The send this thread is waiting for.
    pub pending_send: Option<u64>,
    /// Token of the published wake event (0 until `get_msg_queue_handle`).
    pub wake_token: u32,
    /// Windows of this thread that need `WM_PAINT` (non-empty update region or
    /// the internal-paint flag); `QS_PAINT` is set exactly when it is non-zero.
    pub paint_count: usize,
    /// `queue_shm.internal_bits`.
    pub internal_bits: u32,
    /// Monotonic milliseconds of the last `get_message`, for `queue_shm.access_time`.
    pub last_get_ms: u64,
}

impl Queue {
    fn unpublished_timers(&self) -> impl Iterator<Item = &Timer> {
        self.timers.iter().filter(|timer| !timer.published)
    }

    pub fn is_signaled(&self) -> bool {
        self.wake_bits & self.wake_mask != 0 || self.changed_bits & self.changed_mask != 0
    }
}

/// Monotonic milliseconds, the clock of `GetTickCount` and message times.
pub fn now_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid out-pointer for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000
}

impl Ctx {
    pub fn queue(&self, key: ThreadKey) -> Option<&Queue> {
        self.threads.get(&key)?.queue.as_ref()
    }

    pub fn queue_mut(&mut self, key: ThreadKey) -> Option<&mut Queue> {
        self.threads.get_mut(&key)?.queue.as_mut()
    }

    /// The thread with this id (ids are unique system wide).
    /// True when `child` is a descendant of `ancestor` in the window tree.
    pub fn is_child_of(&self, child: u32, ancestor: u32) -> bool {
        let mut at = self.windows.get(&child).map_or(0, |w| w.parent);
        let mut depth = 0;
        while at != 0 && depth < 64 {
            if at == ancestor {
                return true;
            }
            at = self.windows.get(&at).map_or(0, |w| w.parent);
            depth += 1;
        }
        false
    }

    pub fn thread_by_tid(&self, tid: u32) -> Option<ThreadKey> {
        self.threads.keys().copied().find(|&(_, t)| t == tid)
    }

    fn sync_queue_shm(&mut self, key: ThreadKey) {
        let Some(queue) = self.threads.get(&key).and_then(|t| t.queue.as_ref()) else { return };
        let (shm, wake_mask, wake_bits, changed_mask, changed_bits) =
            (queue.shm.0, queue.wake_mask, queue.wake_bits, queue.changed_mask, queue.changed_bits);
        let (internal, access) = (queue.internal_bits, queue.last_get_ms.saturating_mul(10_000));
        self.session.write_object(shm, |p| {
            p.u64(g::shm::queue_shm::access_time, access);
            p.u32(g::shm::queue_shm::wake_mask, wake_mask);
            p.u32(g::shm::queue_shm::wake_bits, wake_bits);
            p.u32(g::shm::queue_shm::changed_mask, changed_mask);
            p.u32(g::shm::queue_shm::changed_bits, changed_bits);
            p.u32(g::shm::queue_shm::internal_bits, internal);
        });
    }

    /// Queues a wake for the thread's event if its queue is signalled.
    pub fn wake_if_signaled(&mut self, key: ThreadKey) {
        let Some(queue) = self.queue(key) else { return };
        if queue.is_signaled() && queue.wake_token != 0 {
            let wake = (key.0, queue.wake_token);
            if !self.wakes.contains(&wake) {
                self.wakes.push(wake);
            }
        }
    }

    /// Records that the thread polled its queue now (feeds the client's
    /// "queue is alive" shortcut and `is_window_hung`).
    pub fn touch_queue(&mut self, key: ThreadKey) {
        let now = now_ms();
        if let Some(queue) = self.queue_mut(key) {
            queue.last_get_ms = now;
        }
        self.sync_queue_shm(key);
    }

    /// Sets or clears bits of `queue_shm.internal_bits` and republishes.
    pub fn set_internal_bits(&mut self, key: ThreadKey, bits: u32, on: bool) {
        let Some(queue) = self.queue_mut(key) else { return };
        if on {
            queue.internal_bits |= bits;
        } else {
            queue.internal_bits &= !bits;
        }
        self.sync_queue_shm(key);
    }

    /// Appends a posted message to the queue of `win`'s thread, as
    /// `PostMessage` would. Returns false when the window is gone, has no
    /// queue, or the queue is full.
    pub fn post_to_window(&mut self, win: u32, msg: u32, wparam: u64, lparam: u64) -> bool {
        let Some(w) = self.windows.get(&win) else { return false };
        let key = (w.process, w.thread);
        let (x, y) = self.cursor_pos_for(key);
        let Some(queue) = self.queue_mut(key) else { return false };
        if queue.posted.len() >= MAX_POSTED {
            return false;
        }
        queue.posted.push_back(Msg { win, msg, wparam, lparam, kind: MSG_POSTED, x, y, time: now_ms() as u32, data: Vec::new() });
        self.set_queue_bits(key, QS_POSTMESSAGE | QS_ALLPOSTMESSAGE);
        true
    }

    pub fn set_queue_bits(&mut self, key: ThreadKey, bits: u32) {
        let Some(queue) = self.queue_mut(key) else { return };
        queue.wake_bits |= bits;
        queue.changed_bits |= bits;
        self.sync_queue_shm(key);
        self.wake_if_signaled(key);
    }

    pub fn clear_queue_bits(&mut self, key: ThreadKey, bits: u32) {
        let Some(queue) = self.queue_mut(key) else { return };
        queue.wake_bits &= !bits;
        self.sync_queue_shm(key);
    }

    pub fn set_queue_masks(&mut self, key: ThreadKey, wake_mask: u32, changed_mask: u32) {
        let Some(queue) = self.queue_mut(key) else { return };
        queue.wake_mask = wake_mask;
        queue.changed_mask = changed_mask;
        self.sync_queue_shm(key);
        self.wake_if_signaled(key);
    }

    /// Clears changed bits (not wake bits), as `get_message` and
    /// `get_queue_status` do.
    pub fn clear_changed_bits(&mut self, key: ThreadKey, bits: u32) {
        let Some(queue) = self.queue_mut(key) else { return };
        queue.changed_bits &= !bits;
        self.sync_queue_shm(key);
    }

    /// Time until a queue can publish a new timer wake bit. An expired timer
    /// on a queue that already is readable must not turn the socket wait into
    /// a 1 ms poll loop while that client has not consumed its WM_TIMER.
    pub fn next_timer_ms(&self, now: u64) -> Option<u64> {
        self.threads
            .values()
            .filter_map(|thread| thread.queue.as_ref())
            .flat_map(Queue::unpublished_timers)
            .map(|timer| timer.due_ms.saturating_sub(now))
            .min()
    }

    /// Reconcile timer readiness after a timer is consumed, rearmed, or removed.
    /// Clearing the live wake bit must not erase the independently latched
    /// changed bit.
    pub fn reconcile_timer_readiness(&mut self, key: ThreadKey, now: u64) {
        let Some(queue) = self.queue_mut(key) else { return };
        let mut pending = false;
        let mut changed = false;
        for timer in &mut queue.timers {
            if timer.due_ms <= now {
                pending = true;
                changed |= !timer.published;
                timer.published = true;
            }
        }
        if changed {
            self.set_queue_bits(key, QS_TIMER);
        } else if !pending && queue.wake_bits & QS_TIMER != 0 {
            self.clear_queue_bits(key, QS_TIMER);
        }
    }

    /// Marks `QS_TIMER` on every queue with an unpublished expired timer.
    pub fn fire_timers(&mut self, now: u64) {
        let due: Vec<ThreadKey> = self
            .threads
            .iter()
            .filter(|(_, thread)| {
                thread
                    .queue
                    .as_ref()
                    .is_some_and(|queue| queue.unpublished_timers().any(|timer| timer.due_ms <= now))
            })
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            self.reconcile_timer_readiness(key, now);
        }
    }

    /// Completes every send involving a thread that is going away.
    pub fn abandon_sends(&mut self, gone: ThreadKey) {
        let ids: Vec<u64> = self
            .sends
            .iter()
            .filter(|(_, send)| send.receiver == gone || send.sender == gone)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let Some(send) = self.sends.get_mut(&id) else { continue };
            if send.sender == gone {
                self.sends.remove(&id);
                continue;
            }
            send.result.get_or_insert(SendResult {
                value: 0,
                error: crate::server::win32_error(crate::server::ERROR_INVALID_THREAD_ID),
                data: Vec::new(),
            });
            let sender = send.sender;
            self.set_queue_bits(sender, QS_SMRESULT);
        }
    }
}

#[cfg(test)]
mod timer_tests {
    use super::*;

    #[test]
    fn published_timer_does_not_rearm_poll_and_cancel_preserves_other_deadlines() {
        let (mut ctx, key) = crate::input::tests::gui();
        let queue = ctx.queue_mut(key).unwrap();
        queue.timers.push(Timer {
            win: 0, msg: WM_TIMER, id: 1, lparam: 0, rate_ms: 5, due_ms: 10, published: false,
        });
        queue.timers.push(Timer {
            win: 0, msg: WM_TIMER, id: 2, lparam: 0, rate_ms: 5, due_ms: 40, published: false,
        });
        assert_eq!(ctx.next_timer_ms(5), Some(5));
        ctx.fire_timers(10);
        assert_eq!(ctx.queue(key).unwrap().wake_bits & QS_TIMER, QS_TIMER);
        assert_eq!(ctx.next_timer_ms(10), Some(30));

        ctx.queue_mut(key).unwrap().timers.retain(|timer| timer.id != 1);
        ctx.reconcile_timer_readiness(key, 12);
        assert_eq!(ctx.queue(key).unwrap().wake_bits & QS_TIMER, 0);
        assert_eq!(ctx.queue(key).unwrap().changed_bits & QS_TIMER, QS_TIMER);
        assert_eq!(ctx.next_timer_ms(12), Some(28));
        ctx.clear_changed_bits(key, QS_TIMER);
        ctx.fire_timers(40);
        assert_eq!(ctx.queue(key).unwrap().changed_bits & QS_TIMER, QS_TIMER);
        assert_eq!(ctx.next_timer_ms(40), None);
        ctx.set_queue_masks(key, 0, QS_TIMER);
        ctx.clear_changed_bits(key, QS_TIMER);
        ctx.fire_timers(41);
        assert!(!ctx.queue(key).unwrap().is_signaled());
        ctx.queue_mut(key).unwrap().timers.push(Timer {
            win: 0, msg: WM_TIMER, id: 3, lparam: 0, rate_ms: 5, due_ms: 50, published: false,
        });
        assert_eq!(ctx.next_timer_ms(41), Some(9));
        ctx.fire_timers(50);
        assert!(ctx.queue(key).unwrap().is_signaled());
        assert_eq!(ctx.next_timer_ms(50), None);
    }
}
