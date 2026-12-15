//! Lock-free per-process `PAGE_GUARD` bitset tracking for lazy and present pages.
//!
//! - **Owner:** `kernel-ps` owns per-process guard-page arming, clearing, and
//!   fault-time one-shot consumption.
//! - **Boundary:** Normal-time VM syscalls (`ProcessStateLock` held) arm/clear
//!   ranges and query guard state; exception-time `#PF` readers (`IF=0`) never
//!   acquire `ProcessStateLock` or allocate.
//! - **Concurrency:** Writers bump `epoch` odd (`SeqCst`), drain in-flight
//!   exception-time readers (`active_readers == 0`), edit 64-page slots, and
//!   publish `epoch` even (`Release`). Readers increment `active_readers`,
//!   verify `epoch` is even, and use atomic `fetch_and` to consume one page
//!   at a time.
use core::sync::atomic::Ordering;

use x86_64::instructions::interrupts;

use super::current::pager::published_current_pager_binding;
use super::process_table::{self, ProcessHandle, ProcessIdentity};
use super::slot_dir::AtomicDir;

mod table;
use self::table::{GuardOwner, PAGE_SIZE, ProcessGuardTable};

fn owner_of(identity: ProcessIdentity) -> GuardOwner {
    GuardOwner {
        process_generation: u64::from(identity.process_generation()),
        mm_generation: u64::from(identity.mm_generation()),
    }
}

static GUARD_TABLES: AtomicDir<ProcessGuardTable> = AtomicDir::new();

fn ensure_table(handle: ProcessHandle) -> Option<&'static ProcessGuardTable> {
    let index = handle.index();
    if !GUARD_TABLES.ensure(index, ProcessGuardTable::empty) {
        return None;
    }
    GUARD_TABLES.get(index)
}

/// Arms or clears `PAGE_GUARD` on `[start, end)` for `process_id`.
/// Caller must hold `ProcessStateLock` (so writers for this process are serialized).
pub fn update_guard_pages_for_process(
    process_id: u64,
    start: u64,
    end: u64,
    armed: bool,
) -> bool {
    let Some(retained) = process_table::retain_process_by_pid(process_id) else {
        return false;
    };
    let Some(identity) = retained.live_identity() else {
        return false;
    };
    let Some((vma_handle, vma_identity)) = retained.vma_owner() else {
        return false;
    };
    let _ = identity;
    if armed {
        let Some(table) = ensure_table(vma_handle) else {
            return false;
        };
        table.set_range(owner_of(vma_identity), start, end)
    } else {
        if let Some(table) = GUARD_TABLES.get(vma_handle.index()) {
            table.clear_range(owner_of(vma_identity), start, end);
        }
        true
    }
}

/// Queries whether `page` currently has `PAGE_GUARD` armed in `process_id`'s guard table.
pub fn is_guard_page_armed_for_process(process_id: u64, page: u64) -> bool {
    let Some(retained) = process_table::retain_process_by_pid(process_id) else {
        return false;
    };
    let Some((vma_handle, vma_identity)) = retained.vma_owner() else {
        return false;
    };
    let Some(table) = GUARD_TABLES.get(vma_handle.index()) else {
        return false;
    };
    table
        .check_or_consume(owner_of(vma_identity), page & !(PAGE_SIZE - 1), false)
        .unwrap_or(false)
}

/// Lock-free `#PF`-time (`IF=0`) query of whether any page in `[start, end)` is guarded.
/// Returns `None` if a writer is mid-edit.
pub fn current_range_has_guard_page(start: u64, end: u64) -> Option<bool> {
    if start >= end {
        return Some(false);
    }
    interrupts::without_interrupts(|| {
        let Some((_, handle, identity)) = published_current_pager_binding() else {
            return Some(false);
        };
        let Some(table) = GUARD_TABLES.get(handle.index()) else {
            return Some(false);
        };
        table.check_range(owner_of(identity), start, end)
    })
}

/// Lock-free `#PF`-time (`IF=0`) query of whether `page` is currently guarded.
/// Returns `None` if a writer is mid-edit (caller should retry), `Some(true)` if armed.
pub fn current_has_guard_page(page: u64) -> Option<bool> {
    interrupts::without_interrupts(|| {
        let Some((_, handle, identity)) = published_current_pager_binding() else {
            return Some(false);
        };
        let Some(table) = GUARD_TABLES.get(handle.index()) else {
            return Some(false);
        };
        table.check_or_consume(owner_of(identity), page & !(PAGE_SIZE - 1), false)
    })
}

/// Lock-free `#PF`-time (`IF=0`) one-shot consumption of `page`'s guard bit.
/// Returns `None` if a writer is mid-edit, `Some(true)` if this call consumed the bit.
pub fn consume_current_guard_page(page: u64) -> Option<bool> {
    interrupts::without_interrupts(|| {
        let Some((_, handle, identity)) = published_current_pager_binding() else {
            return Some(false);
        };
        let Some(table) = GUARD_TABLES.get(handle.index()) else {
            return Some(false);
        };
        table.check_or_consume(owner_of(identity), page & !(PAGE_SIZE - 1), true)
    })
}

#[inline]
const fn write_watch_identity_token(identity: ProcessIdentity) -> u64 {
    ((identity.process_generation() as u64) << 32) | (identity.mm_generation() as u64)
}

/// Records that the current process (exact `(process_generation, mm_generation)`)
/// has active `MEM_WRITE_WATCH` tracking so fault handlers keep 4 KiB granularity.
pub fn mark_current_process_write_watch() -> bool {
    interrupts::without_interrupts(|| {
        let Some((_, handle, identity)) = published_current_pager_binding() else {
            return false;
        };
        let Some(table) = ensure_table(handle) else {
            return false;
        };
        table
            .write_watch_token
            .store(write_watch_identity_token(identity), Ordering::Release);
        true
    })
}

/// Lock-free `#PF`-time (`IF=0`) query of whether the current process incarnation
/// has active `MEM_WRITE_WATCH` allocations and must skip 2 MiB huge-page promotion.
pub fn current_process_has_write_watch() -> bool {
    interrupts::without_interrupts(|| {
        let Some((_, handle, identity)) = published_current_pager_binding() else {
            return false;
        };
        let Some(table) = GUARD_TABLES.get(handle.index()) else {
            return false;
        };
        table.write_watch_token.load(Ordering::Acquire) == write_watch_identity_token(identity)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(proc_gen: u32, mm_gen: u32) -> GuardOwner {
        owner_of(ProcessIdentity::from_parts(1, proc_gen, mm_gen))
    }

    #[test]
    fn arm_consume_one_shot_and_clear() {
        let table = ProcessGuardTable::empty();
        let identity = id(2, 3);
        let base = 0x1000_0000_u64;
        assert!(table.set_range(identity, base, base + 4 * PAGE_SIZE));
        assert_eq!(table.check_or_consume(identity, base + PAGE_SIZE, false), Some(true));
        assert_eq!(table.check_or_consume(identity, base + PAGE_SIZE, true), Some(true));
        // Second consume on the same page returns false; sibling pages remain armed.
        assert_eq!(table.check_or_consume(identity, base + PAGE_SIZE, true), Some(false));
        assert_eq!(table.check_or_consume(identity, base, false), Some(true));
        assert_eq!(table.check_or_consume(identity, base + 2 * PAGE_SIZE, false), Some(true));

        // Clearing range disarms remaining pages and isolates across mm_generation bumps.
        table.clear_range(identity, base, base + 3 * PAGE_SIZE);
        assert_eq!(table.check_or_consume(identity, base, false), Some(false));
        assert_eq!(table.check_or_consume(identity, base + 3 * PAGE_SIZE, false), Some(true));
        assert_eq!(table.check_or_consume(id(2, 4), base + 3 * PAGE_SIZE, false), Some(false));
    }
}
