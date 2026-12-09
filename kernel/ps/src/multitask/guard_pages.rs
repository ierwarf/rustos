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
use core::sync::atomic::{AtomicU64, Ordering};

use x86_64::instructions::interrupts;

use super::current::pager::published_current_pager_binding;
use super::process_table::{self, ProcessHandle, ProcessIdentity};
use super::slot_dir::AtomicDir;

const PAGE_SIZE: u64 = 4096;
const PAGES_PER_SLOT: u64 = 64;
const SLOT_SPAN_BYTES: u64 = PAGES_PER_SLOT * PAGE_SIZE;
const SLOT_CHUNK: usize = 32;
const SLOT_DIR: usize = 32;
const MAX_GUARD_SLOTS: usize = SLOT_CHUNK * SLOT_DIR;

struct GuardSlot {
    process_generation: AtomicU64,
    mm_generation: AtomicU64,
    start: AtomicU64,
    end: AtomicU64,
    bits: AtomicU64,
}

impl GuardSlot {
    const fn empty() -> Self {
        Self {
            process_generation: AtomicU64::new(0),
            mm_generation: AtomicU64::new(0),
            start: AtomicU64::new(0),
            end: AtomicU64::new(0),
            bits: AtomicU64::new(0),
        }
    }

    fn clear(&self) {
        self.bits.store(0, Ordering::Relaxed);
        self.start.store(0, Ordering::Relaxed);
        self.end.store(0, Ordering::Relaxed);
        self.process_generation.store(0, Ordering::Relaxed);
        self.mm_generation.store(0, Ordering::Relaxed);
    }
}

struct ProcessGuardTable {
    epoch: AtomicU64,
    active_readers: AtomicU64,
    slot_bound: AtomicU64,
    write_watch_token: AtomicU64,
    slots: AtomicDir<GuardSlot, SLOT_CHUNK, SLOT_DIR>,
}

impl ProcessGuardTable {
    const fn empty() -> Self {
        Self {
            epoch: AtomicU64::new(0),
            active_readers: AtomicU64::new(0),
            slot_bound: AtomicU64::new(0),
            write_watch_token: AtomicU64::new(0),
            slots: AtomicDir::new(),
        }
    }

    fn with_reader<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let e0 = self.epoch.load(Ordering::Acquire);
        if e0 & 1 != 0 {
            return None;
        }
        self.active_readers.fetch_add(1, Ordering::SeqCst);
        let e1 = self.epoch.load(Ordering::SeqCst);
        if e1 != e0 || (e1 & 1 != 0) {
            self.active_readers.fetch_sub(1, Ordering::Release);
            return None;
        }
        let result = f();
        self.active_readers.fetch_sub(1, Ordering::Release);
        Some(result)
    }

    fn begin_write(&self) {
        let prev = self.epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(prev & 1, 0, "guard table write re-entered");
        while self.active_readers.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }

    fn end_write(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }

    fn find_or_alloc_slot(&self, identity: ProcessIdentity, chunk_base: u64) -> Option<usize> {
        let bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        let proc_gen = u64::from(identity.process_generation());
        let mm_gen = u64::from(identity.mm_generation());
        let mut first_free: Option<usize> = None;
        for idx in 0..bound {
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };
            let s_proc = slot.process_generation.load(Ordering::Relaxed);
            let s_mm = slot.mm_generation.load(Ordering::Relaxed);
            let bits = slot.bits.load(Ordering::Relaxed);
            let s_start = slot.start.load(Ordering::Relaxed);
            if s_proc == proc_gen && s_mm == mm_gen && bits != 0 && s_start == chunk_base {
                return Some(idx);
            }
            if first_free.is_none() && (bits == 0 || s_proc != proc_gen || s_mm != mm_gen) {
                first_free = Some(idx);
            }
        }
        if let Some(idx) = first_free {
            return Some(idx);
        }
        if bound >= MAX_GUARD_SLOTS {
            return None;
        }
        if !self.slots.ensure(bound, GuardSlot::empty) {
            return None;
        }
        self.slot_bound.store((bound + 1) as u64, Ordering::Release);
        Some(bound)
    }

    fn set_range(&self, identity: ProcessIdentity, start: u64, end: u64) -> bool {
        if start >= end || !start.is_multiple_of(PAGE_SIZE) || !end.is_multiple_of(PAGE_SIZE) {
            return false;
        }
        // Pre-ensure chunks for worst-case new slots before taking the write epoch.
        let chunks_needed = ((end - start) / PAGE_SIZE).div_ceil(PAGES_PER_SLOT) as usize;
        let cur_bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        for i in 0..chunks_needed {
            let idx = cur_bound + i;
            if idx < MAX_GUARD_SLOTS && !self.slots.ensure(idx, GuardSlot::empty) {
                return false;
            }
        }

        self.begin_write();
        let proc_gen = u64::from(identity.process_generation());
        let mm_gen = u64::from(identity.mm_generation());
        let mut cursor = start;
        let mut ok = true;
        while cursor < end {
            let chunk_base = cursor & !(SLOT_SPAN_BYTES - 1);
            let chunk_end = (chunk_base + SLOT_SPAN_BYTES).min(end);
            let first_bit = ((cursor - chunk_base) / PAGE_SIZE) as u32;
            let page_cnt = ((chunk_end - cursor) / PAGE_SIZE) as u32;
            let mask = if page_cnt == 64 {
                u64::MAX
            } else {
                ((1_u64 << page_cnt) - 1) << first_bit
            };
            if let Some(idx) = self.find_or_alloc_slot(identity, chunk_base)
                && let Some(slot) = self.slots.get(idx)
            {
                let same_owner = slot.process_generation.load(Ordering::Relaxed) == proc_gen
                    && slot.mm_generation.load(Ordering::Relaxed) == mm_gen
                    && slot.start.load(Ordering::Relaxed) == chunk_base
                    && slot.bits.load(Ordering::Relaxed) != 0;
                if same_owner {
                    let prev_end = slot.end.load(Ordering::Relaxed);
                    slot.end.store(prev_end.max(chunk_end), Ordering::Relaxed);
                    slot.bits.fetch_or(mask, Ordering::Relaxed);
                } else {
                    slot.process_generation.store(proc_gen, Ordering::Relaxed);
                    slot.mm_generation.store(mm_gen, Ordering::Relaxed);
                    slot.start.store(chunk_base, Ordering::Relaxed);
                    slot.end.store(chunk_end, Ordering::Relaxed);
                    slot.bits.store(mask, Ordering::Relaxed);
                }
            } else {
                ok = false;
                break;
            }
            cursor = chunk_end;
        }
        self.end_write();
        ok
    }

    fn clear_range(&self, identity: ProcessIdentity, start: u64, end: u64) {
        if start >= end {
            return;
        }
        self.begin_write();
        let bound = self.slot_bound.load(Ordering::Relaxed) as usize;
        let proc_gen = u64::from(identity.process_generation());
        let mm_gen = u64::from(identity.mm_generation());
        for idx in 0..bound {
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };
            if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
            {
                continue;
            }
            let bits = slot.bits.load(Ordering::Relaxed);
            if bits == 0 {
                continue;
            }
            let s_start = slot.start.load(Ordering::Relaxed);
            let s_end = slot.end.load(Ordering::Relaxed);
            if end <= s_start || start >= s_end {
                continue;
            }
            let lo = start.max(s_start);
            let hi = end.min(s_end);
            let first_bit = ((lo - s_start) / PAGE_SIZE) as u32;
            let page_cnt = ((hi - lo) / PAGE_SIZE) as u32;
            let mask = if page_cnt == 64 {
                u64::MAX
            } else {
                ((1_u64 << page_cnt) - 1) << first_bit
            };
            let remaining = bits & !mask;
            if remaining == 0 {
                slot.clear();
            } else {
                slot.bits.store(remaining, Ordering::Relaxed);
            }
        }
        self.end_write();
    }

    fn check_range(&self, identity: ProcessIdentity, start: u64, end: u64) -> Option<bool> {
        let bound = self.slot_bound.load(Ordering::Acquire) as usize;
        if bound == 0 {
            return Some(false);
        }
        let proc_gen = u64::from(identity.process_generation());
        let mm_gen = u64::from(identity.mm_generation());
        self.with_reader(|| {
            let bound = self.slot_bound.load(Ordering::Acquire) as usize;
            for idx in 0..bound {
                let Some(slot) = self.slots.get(idx) else {
                    continue;
                };
                if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                    || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
                {
                    continue;
                }
                let bits = slot.bits.load(Ordering::Acquire);
                if bits == 0 {
                    continue;
                }
                let s_start = slot.start.load(Ordering::Relaxed);
                let s_end = slot.end.load(Ordering::Relaxed);
                if end <= s_start || start >= s_end {
                    continue;
                }
                let lo = start.max(s_start);
                let hi = end.min(s_end);
                let first_bit = ((lo - s_start) / PAGE_SIZE) as u32;
                let page_cnt = ((hi - lo) / PAGE_SIZE) as u32;
                let mask = if page_cnt >= 64 {
                    u64::MAX
                } else {
                    ((1_u64 << page_cnt) - 1) << first_bit
                };
                if bits & mask != 0 {
                    return true;
                }
            }
            false
        })
    }

    fn check_or_consume(&self, identity: ProcessIdentity, page: u64, consume: bool) -> Option<bool> {
        let proc_gen = u64::from(identity.process_generation());
        let mm_gen = u64::from(identity.mm_generation());
        self.with_reader(|| {
            let bound = self.slot_bound.load(Ordering::Acquire) as usize;
            for idx in 0..bound {
                let Some(slot) = self.slots.get(idx) else {
                    continue;
                };
                if slot.process_generation.load(Ordering::Relaxed) != proc_gen
                    || slot.mm_generation.load(Ordering::Relaxed) != mm_gen
                {
                    continue;
                }
                let s_start = slot.start.load(Ordering::Relaxed);
                let s_end = slot.end.load(Ordering::Relaxed);
                if page < s_start || page >= s_end {
                    continue;
                }
                let bit = 1_u64 << ((page - s_start) / PAGE_SIZE);
                if consume {
                    let prev = slot.bits.fetch_and(!bit, Ordering::AcqRel);
                    if prev & bit != 0 {
                        return true;
                    }
                } else if slot.bits.load(Ordering::Acquire) & bit != 0 {
                    return true;
                }
            }
            false
        })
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
        table.set_range(vma_identity, start, end)
    } else {
        if let Some(table) = GUARD_TABLES.get(vma_handle.index()) {
            table.clear_range(vma_identity, start, end);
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
        .check_or_consume(vma_identity, page & !(PAGE_SIZE - 1), false)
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
        table.check_range(identity, start, end)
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
        table.check_or_consume(identity, page & !(PAGE_SIZE - 1), false)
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
        table.check_or_consume(identity, page & !(PAGE_SIZE - 1), true)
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

    fn id(proc_gen: u32, mm_gen: u32) -> ProcessIdentity {
        ProcessIdentity::from_parts(1, proc_gen, mm_gen)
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
