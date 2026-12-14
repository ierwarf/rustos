//! Writer-side session publication. One winsrvd owner serializes these
//! writes; Wine readers use the x86 WB-memory read ordering plus compiler
//! barriers. The atomics here do not make arbitrary volatile Rust payload
//! aliases safe.
use core::sync::atomic::{AtomicU64, Ordering, fence};

pub(super) fn object_write(seq: &AtomicU64, write: impl FnOnce()) {
    // Odd must be visible before replacement data, and the new even
    // generation must not publish until the write closure is complete.
    seq.fetch_add(1, Ordering::Release);
    fence(Ordering::SeqCst);
    write();
    fence(Ordering::SeqCst);
    seq.fetch_add(1, Ordering::Release);
}

pub(super) fn entry_invalidate(uniq: &AtomicU64) {
    uniq.store(0, Ordering::Release);
    fence(Ordering::SeqCst);
}

pub(super) fn entry_publish(uniq: &AtomicU64, value: u64, write: impl FnOnce()) {
    debug_assert_ne!(value, 0);
    entry_invalidate(uniq);
    write();
    fence(Ordering::SeqCst);
    uniq.store(value, Ordering::Release);
}
