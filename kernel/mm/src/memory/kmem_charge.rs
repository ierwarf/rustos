//! Hierarchical kernel-object byte charge groups, one counter set per class.
//!
//! - **Owner:** `kernel-mm` holds the counters; `kernel-ps` maps each job to one
//!   group (the same index as `charge`) and each kernel object owner charges
//!   and refunds its own allocation.
//! - **Design:** the same lock-free shape as Linux's `page_counter`: a charge
//!   speculatively adds to the group and every ancestor and, if any limit is
//!   exceeded, subtracts what it added and fails. There is no lock, so a
//!   charge or refund is legal under any lock order and in drop glue. Admission
//!   may let concurrent charges overshoot a limit transiently by the bytes in
//!   flight (bounded by the CPU count times one object); refund never fails.
//!   Overflow refuses a speculative charge; overflow of a forced charge is a
//!   fatal invariant and never wraps the counter.
//! - **Lifecycle:** a group stays valid after its job dies until usage drains
//!   to zero, which the job layer waits for before reusing the slot, so a
//!   late refund always finds the group it charged.
//! - **Forbidden:** allocating, taking a lock, sleeping, or refunding bytes
//!   that were not charged to the same group.
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::charge::{CHARGE_GROUPS, UNLIMITED};

/// Kernel allocation classes with their own limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Class {
    /// Slots of a process's dynamic descriptor (handle) table.
    HandleTable = 0,
    /// Reserved queue storage of a process-owned IPC endpoint.
    IpcEndpoint = 1,
    /// Page-table frames (the root and every lazily published table) of a
    /// bound address space.
    PageTable = 2,
    /// Kernel stack and scheduler record of a user thread.
    Thread = 3,
    /// Per-mapping bookkeeping nodes (shared memfd and shared-region mappings).
    Vma = 4,
    /// A queued synchronous-call message and its request/handle storage,
    /// billed to the sending process's Job.
    IpcMessage = 5,
    /// App DMA-BUF aperture bytes (`kernel-ps` device-buffer custody), billed
    /// to the Job that installed the allocation until the range is reclaimed.
    DeviceBuffer = 6,
    /// Ring0 heap of the shared library-cache registry (per-object page-token
    /// arrays), billed to the owning service Job that created the object
    /// until the object is retired or dropped.
    LibraryObject = 7,
}
pub const CLASSES: usize = 8;
const NO_PARENT: u32 = u32::MAX;
const MAX_DEPTH: usize = 9;

struct Group {
    usage: AtomicU64,
    limit: AtomicU64,
    parent: AtomicU32,
}

impl Group {
    const fn new() -> Self {
        Self {
            usage: AtomicU64::new(0),
            limit: AtomicU64::new(UNLIMITED),
            parent: AtomicU32::new(NO_PARENT),
        }
    }
}

static GROUPS: [[Group; CHARGE_GROUPS]; CLASSES] =
    [const { [const { Group::new() }; CHARGE_GROUPS] }; CLASSES];

/// Unified aggregate across all kernel-object classes (`kmem.max_bytes`).
static TOTAL_GROUPS: [Group; CHARGE_GROUPS] = [const { Group::new() }; CHARGE_GROUPS];

fn group(class: Class, index: usize) -> Option<&'static Group> {
    GROUPS.get(class as usize)?.get(index)
}

fn total_group(index: usize) -> Option<&'static Group> {
    TOTAL_GROUPS.get(index)
}

/// Makes `index` a fresh group below `parent` for every class and the unified
/// total, with no limit. Usage is left alone: bytes of a previous tenant may
/// still be draining.
pub fn init_group(index: usize, parent: Option<usize>) {
    let encoded_parent = parent.map_or(NO_PARENT, |p| p as u32);
    for class in 0..CLASSES {
        let Some(cell) = GROUPS[class].get(index) else { continue };
        cell.limit.store(UNLIMITED, Ordering::Relaxed);
        cell.parent.store(encoded_parent, Ordering::Relaxed);
    }
    if let Some(cell) = TOTAL_GROUPS.get(index) {
        cell.limit.store(UNLIMITED, Ordering::Relaxed);
        cell.parent.store(encoded_parent, Ordering::Relaxed);
    }
}

pub fn set_limit(class: Class, index: usize, bytes: u64) {
    if let Some(cell) = group(class, index) {
        cell.limit.store(bytes, Ordering::Relaxed);
    }
}

pub fn set_total_limit(index: usize, bytes: u64) {
    if let Some(cell) = total_group(index) {
        cell.limit.store(bytes, Ordering::Relaxed);
    }
}

pub fn limit(class: Class, index: usize) -> u64 {
    group(class, index).map_or(UNLIMITED, |cell| cell.limit.load(Ordering::Relaxed))
}

pub fn total_limit(index: usize) -> u64 {
    total_group(index).map_or(UNLIMITED, |cell| cell.limit.load(Ordering::Relaxed))
}

pub fn usage(class: Class, index: usize) -> u64 {
    group(class, index).map_or(0, |cell| cell.usage.load(Ordering::Relaxed))
}

/// Bytes charged in `class` across every top-level group (children are already
/// included in their ancestors). Diagnostic only: a racy sum of relaxed loads.
pub fn class_total_usage(class: Class) -> u64 {
    GROUPS[class as usize]
        .iter()
        .filter(|cell| cell.parent.load(Ordering::Relaxed) == NO_PARENT)
        .map(|cell| cell.usage.load(Ordering::Relaxed))
        .fold(0, u64::saturating_add)
}

/// Total bytes charged in any class; the job layer reuses a slot only at zero.
pub fn total_usage(index: usize) -> u64 {
    total_group(index).map_or(0, |cell| cell.usage.load(Ordering::Relaxed))
}

fn try_charge_chain(
    fetch: impl Fn(usize) -> Option<&'static Group>,
    index: usize,
    bytes: u64,
    visited: &mut [Option<&'static Group>; MAX_DEPTH],
) -> (bool, usize) {
    let mut count = 0;
    let mut cursor = index;
    let mut ok = true;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = fetch(cursor) else { break };
        let charged = cell
            .usage
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
                let total = usage.checked_add(bytes)?;
                let limit = cell.limit.load(Ordering::Relaxed);
                (limit == UNLIMITED || total <= limit).then_some(total)
            });
        if charged.is_err() {
            ok = false;
            break;
        }
        visited[count] = Some(cell);
        count += 1;
        let parent = cell.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            break;
        }
        cursor = parent as usize;
    }
    if !ok {
        for cell in visited[..count].iter().flatten() {
            cell.usage.fetch_sub(bytes, Ordering::Relaxed);
        }
        return (false, 0);
    }
    (true, count)
}

/// Charges `bytes` to the class chain and the unified total chain, or charges nothing.
pub fn try_charge(class: Class, index: usize, bytes: u64) -> bool {
    if bytes == 0 {
        return true;
    }
    let mut class_visited: [Option<&'static Group>; MAX_DEPTH] = [None; MAX_DEPTH];
    let (ok_class, class_count) =
        try_charge_chain(|idx| group(class, idx), index, bytes, &mut class_visited);
    if !ok_class {
        return false;
    }
    let mut total_visited: [Option<&'static Group>; MAX_DEPTH] = [None; MAX_DEPTH];
    let (ok_total, _) = try_charge_chain(total_group, index, bytes, &mut total_visited);
    if !ok_total {
        for cell in class_visited[..class_count].iter().flatten() {
            cell.usage.fetch_sub(bytes, Ordering::Relaxed);
        }
        return false;
    }
    true
}

/// Whether `bytes` more would fit under every class and total limit on the
/// path to the root, charging nothing. Advisory, like `charge::would_admit`.
pub fn would_admit(class: Class, index: usize, bytes: u64) -> bool {
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = group(class, cursor) else { break };
        let limit = cell.limit.load(Ordering::Relaxed);
        let Some(total) = cell.usage.load(Ordering::Relaxed).checked_add(bytes) else {
            return false;
        };
        if limit != UNLIMITED && total > limit {
            return false;
        }
        if let Some(tcell) = total_group(cursor) {
            let tlimit = tcell.limit.load(Ordering::Relaxed);
            let Some(ttotal) = tcell.usage.load(Ordering::Relaxed).checked_add(bytes) else {
                return false;
            };
            if tlimit != UNLIMITED && ttotal > tlimit {
                return false;
            }
        }
        let parent = cell.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return true;
        }
        cursor = parent as usize;
    }
    true
}

/// One owner's meter shared with the physical execution root. The root's
/// clone keeps its accounting alive through delayed cold reclamation.
#[derive(Clone, Debug)]
pub struct SharedMeter(
    alloc::sync::Arc<
        nucleus_core::util::lockdep::TrackedSpinLock<
            Meter,
            { nucleus_core::util::lockdep::LockClass::KmemChargeMeter as u8 },
        >,
    >,
);
impl SharedMeter {
    pub fn new(class: Class) -> Self {
        Self(alloc::sync::Arc::new(
            nucleus_core::util::lockdep::TrackedSpinLock::new(Meter::new(class)),
        ))
    }
    pub fn charged(&self) -> u64 { self.0.lock().charged() }
    pub fn bind(&self, group: usize, total: u64) -> bool { self.0.lock().bind(group, total) }
    pub fn set_total(&self, total: u64) -> bool { self.0.lock().set_total(total) }
    pub fn set_total_forced(&self, total: u64) { self.0.lock().set_total_forced(total) }
    pub fn would_admit(&self, total: u64) -> bool { self.0.lock().would_admit(total) }
    pub fn try_peer(&self, total: u64) -> Option<Self> {
        self.0.lock().try_peer(total).map(|peer| {
            Self(alloc::sync::Arc::new(
                nucleus_core::util::lockdep::TrackedSpinLock::new(peer),
            ))
        })
    }
}

/// A kernel object owner's running charge in one class: the pattern every
/// owner of variable-size kernel state follows. The meter is bound to a Job
/// group once; `set_total`/`set_total_forced` keep the group's usage equal to
/// the owner's current byte total, and dropping the meter refunds whatever it
/// still holds. A clone starts unbound and holds nothing, so duplicating the
/// owner never double-refunds.
#[derive(Debug)]
pub struct Meter {
    class: Class,
    group: Option<u32>,
    charged: u64,
}

impl Meter {
    pub const fn new(class: Class) -> Self {
        Self { class, group: None, charged: 0 }
    }

    #[cfg(test)]
    pub fn is_bound(&self) -> bool {
        self.group.is_some()
    }

    pub fn charged(&self) -> u64 {
        self.charged
    }

    /// Binds once to `group` and charges `total` bytes against its limits;
    /// refused (nothing charged, still unbound) if they do not fit.
    pub fn bind(&mut self, group: usize, total: u64) -> bool {
        if self.group.is_some() || !try_charge(self.class, group, total) {
            return false;
        }
        self.group = Some(group as u32);
        self.charged = total;
        true
    }

    /// Whether a total of `total` bytes would be admitted. Unbound meters
    /// admit everything.
    pub fn would_admit(&self, total: u64) -> bool {
        match self.group {
            Some(group) if total > self.charged => {
                would_admit(self.class, group as usize, total - self.charged)
            }
            _ => true,
        }
    }

    /// Moves the charge to `total` bytes. Growth is checked against limits and
    /// refused without change; shrinking cannot fail.
    pub fn set_total(&mut self, total: u64) -> bool {
        let Some(group) = self.group else { return true };
        if total > self.charged {
            if !try_charge(self.class, group as usize, total - self.charged) {
                return false;
            }
        } else {
            uncharge(self.class, group as usize, self.charged - total);
        }
        self.charged = total;
        true
    }

    /// As `set_total`, but growth ignores limits (state that already exists).
    pub fn set_total_forced(&mut self, total: u64) {
        let Some(group) = self.group else { return };
        if total > self.charged {
            charge_forced(self.class, group as usize, total - self.charged);
        } else {
            uncharge(self.class, group as usize, self.charged - total);
        }
        self.charged = total;
    }

    /// Independently reserves an owner in the same group; both meters retain
    /// their charges until their own lifetimes end.
    pub fn try_peer(&self, total: u64) -> Option<Meter> {
        let mut peer = Meter::new(self.class);
        if let Some(group) = self.group {
            if !peer.bind(group as usize, total) {
                return None;
            }
        }
        Some(peer)
    }

    /// Takes over the binding and charge of `other`, leaving it unbound.
    pub fn adopt(&mut self, other: &mut Meter) {
        assert_eq!(self.class, other.class, "cannot adopt a different kmem class");
        self.release();
        self.group = other.group.take();
        self.charged = core::mem::take(&mut other.charged);
    }

    fn release(&mut self) {
        if let Some(group) = self.group.take() {
            uncharge(self.class, group as usize, self.charged);
        }
        self.charged = 0;
    }
}

impl Clone for Meter {
    fn clone(&self) -> Self {
        Self::new(self.class)
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.release();
    }
}

/// Charges `bytes` without consulting any limit, like `page_counter_charge`.
/// Only for state that already exists and cannot be refused (catching a
/// bound group up to objects built before it was bound, or a split that an
/// unmap must not fail); the matching refund is the ordinary `uncharge`.
pub fn charge_forced(class: Class, index: usize, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = group(class, cursor) else { return };
        let updated = cell.usage.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
            usage.checked_add(bytes)
        });
        assert!(updated.is_ok(), "kmem charge group usage overflow");
        if let Some(tcell) = total_group(cursor) {
            let tupdated = tcell.usage.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
                usage.checked_add(bytes)
            });
            assert!(tupdated.is_ok(), "kmem total charge group usage overflow");
        }
        let parent = cell.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return;
        }
        cursor = parent as usize;
    }
}

/// Returns `bytes` to the group and every ancestor.
pub fn uncharge(class: Class, index: usize, bytes: u64) {
    if bytes == 0 {
        return;
    }
    let mut cursor = index;
    for _ in 0..MAX_DEPTH {
        let Some(cell) = group(class, cursor) else { return };
        // Checked update: an over-refund leaves the counter intact, never wrapped.
        let updated = cell.usage.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
            usage.checked_sub(bytes)
        });
        assert!(updated.is_ok(), "kmem charge group usage underflow");
        if let Some(tcell) = total_group(cursor) {
            let tupdated = tcell.usage.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |usage| {
                usage.checked_sub(bytes)
            });
            assert!(tupdated.is_ok(), "kmem total charge group usage underflow");
        }
        let parent = cell.parent.load(Ordering::Relaxed);
        if parent == NO_PARENT {
            return;
        }
        cursor = parent as usize;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    // Process-wide statics: every test owns distinct group indices.
    const C: Class = Class::HandleTable;

    #[test]
    fn charge_propagates_and_refund_restores_every_ancestor() {
        init_group(50, None);
        init_group(51, Some(50));
        assert!(try_charge(C, 51, 96));
        assert_eq!((usage(C, 51), usage(C, 50)), (96, 96));
        assert_eq!(total_usage(50), 96);
        uncharge(C, 51, 96);
        assert_eq!((usage(C, 51), usage(C, 50), total_usage(50)), (0, 0, 0));
    }

    #[test]
    fn a_refused_charge_rolls_back_every_level_it_touched() {
        init_group(52, None);
        init_group(53, Some(52));
        init_group(54, Some(53));
        set_limit(C, 52, 100);
        assert!(try_charge(C, 54, 60));
        assert!(!try_charge(C, 54, 60), "the root's limit binds the leaf");
        assert_eq!((usage(C, 54), usage(C, 53), usage(C, 52)), (60, 60, 60));
        assert!(try_charge(C, 54, 40));
        uncharge(C, 54, 100);
        assert_eq!(total_usage(52), 0);
    }

    #[test]
    fn a_child_limit_binds_without_touching_the_parent() {
        init_group(55, None);
        init_group(56, Some(55));
        set_limit(C, 56, 10);
        assert!(!try_charge(C, 56, 11));
        assert_eq!((usage(C, 56), usage(C, 55)), (0, 0));
        assert_eq!(limit(C, 56), 10);
    }

    #[test]
    fn forced_charge_ignores_limits_and_every_class_is_summed() {
        init_group(62, None);
        init_group(63, Some(62));
        set_limit(Class::PageTable, 62, 4096);
        charge_forced(Class::PageTable, 63, 3 * 4096);
        assert_eq!((usage(Class::PageTable, 63), usage(Class::PageTable, 62)), (3 * 4096, 3 * 4096));
        assert!(!try_charge(Class::PageTable, 63, 1), "usage above the limit refuses");
        assert!(try_charge(Class::Vma, 63, 7), "classes are independent");
        assert_eq!(total_usage(62), 3 * 4096 + 7);
        uncharge(Class::PageTable, 63, 3 * 4096);
        uncharge(Class::Vma, 63, 7);
        assert_eq!(total_usage(62), 0);
    }

    #[test]
    fn unified_total_limit_caps_aggregate_across_classes_and_rolls_back() {
        init_group(70, None);
        init_group(71, Some(70));
        set_total_limit(70, 100);
        assert!(try_charge(Class::HandleTable, 71, 60));
        assert!(!try_charge(Class::Vma, 71, 50), "aggregate limit across classes binds");
        assert_eq!(usage(Class::Vma, 71), 0, "class charge rolled back when total refused");
        assert_eq!(usage(Class::HandleTable, 71), 60);
        assert_eq!(total_usage(70), 60);
        assert!(try_charge(Class::Vma, 71, 40));
        assert_eq!(total_usage(70), 100);
        assert_eq!(total_limit(70), 100);
        uncharge(Class::HandleTable, 71, 60);
        uncharge(Class::Vma, 71, 40);
        assert_eq!(total_usage(70), 0);
    }

    #[test]
    fn fuzz_kmem_charge_hierarchy_and_total_20k() {
        // Dedicated range 200..216 so parallel unit tests never collide.
        const ROOT: usize = 200;
        const CHILD_BASE: usize = 201;
        const CHILDREN: usize = 4;
        init_group(ROOT, None);
        set_total_limit(ROOT, 4096);
        for c in 0..CHILDREN {
            init_group(CHILD_BASE + c, Some(ROOT));
            set_limit(Class::HandleTable, CHILD_BASE + c, 2048);
            set_total_limit(CHILD_BASE + c, 2500);
        }
        let mut held = [[0u64; CLASSES]; CHILDREN];
        let mut seed = 0x243f_6a88_85a3_08d3_u64;
        let next = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };
        let all_classes = [
            Class::HandleTable, Class::IpcEndpoint, Class::PageTable, Class::Thread,
            Class::Vma, Class::IpcMessage, Class::DeviceBuffer, Class::LibraryObject,
        ];
        for _ in 0..20_000 {
            let c = (next(&mut seed) as usize) % CHILDREN;
            let ci = (next(&mut seed) as usize) % CLASSES;
            let class = all_classes[ci];
            let bytes = 1 + (next(&mut seed) % 512);
            if next(&mut seed) % 2 == 0 {
                if try_charge(class, CHILD_BASE + c, bytes) {
                    held[c][ci] += bytes;
                }
            } else if held[c][ci] != 0 {
                let release = bytes.min(held[c][ci]);
                uncharge(class, CHILD_BASE + c, release);
                held[c][ci] -= release;
            }
            let expected_root: u64 = held.iter().flatten().sum();
            assert_eq!(total_usage(ROOT), expected_root);
            assert!(expected_root <= 4096);
        }
        for c in 0..CHILDREN {
            for ci in 0..CLASSES {
                if held[c][ci] != 0 {
                    uncharge(all_classes[ci], CHILD_BASE + c, held[c][ci]);
                }
            }
        }
        assert_eq!(total_usage(ROOT), 0);
    }

    #[test]
    fn a_meter_tracks_its_owner_total_and_refunds_on_drop() {
        init_group(48, None);
        set_limit(Class::Vma, 48, 100);
        let mut meter = Meter::new(Class::Vma);
        assert!(meter.set_total(500), "an unbound meter charges nothing");
        assert_eq!(usage(Class::Vma, 48), 0);
        assert!(!meter.bind(48, 101), "binding is limit checked");
        assert!(!meter.is_bound());
        assert!(meter.bind(48, 60));
        assert!(!meter.bind(48, 1), "binds once");
        assert!(meter.would_admit(100));
        assert!(!meter.would_admit(101));
        assert!(!meter.set_total(101), "growth is refused unchanged");
        assert_eq!((meter.charged(), usage(Class::Vma, 48)), (60, 60));
        assert!(meter.set_total(100));
        meter.set_total_forced(130);
        assert_eq!(usage(Class::Vma, 48), 130);
        assert!(meter.set_total(10), "shrinking never fails");
        let clone = meter.clone();
        assert_eq!((clone.is_bound(), clone.charged()), (false, 0));
        drop(clone);
        assert_eq!(usage(Class::Vma, 48), 10, "a clone refunds nothing");
        let mut heir = Meter::new(Class::Vma);
        heir.adopt(&mut meter);
        assert_eq!((meter.charged(), heir.charged()), (0, 10));
        drop(meter);
        assert_eq!(usage(Class::Vma, 48), 10);
        drop(heir);
        assert_eq!(usage(Class::Vma, 48), 0);
    }

    #[test]
    fn overflowing_charge_is_refused_and_rolls_back_descendants() {
        init_group(58, None);
        init_group(59, Some(58));
        assert!(try_charge(C, 58, u64::MAX));
        assert!(!would_admit(C, 59, 1));
        assert!(!try_charge(C, 59, 1));
        let forced = std::panic::catch_unwind(|| charge_forced(C, 58, 1));
        assert!(forced.is_err());
        assert_eq!((usage(C, 59), usage(C, 58)), (0, u64::MAX));
        uncharge(C, 58, u64::MAX);
    }

    #[test]
    fn adopting_a_different_class_fails_before_releasing_either_meter() {
        init_group(60, None);
        let mut source = Meter::new(Class::Vma);
        let mut target = Meter::new(Class::Thread);
        assert!(source.bind(60, 2));
        assert!(target.bind(60, 3));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            target.adopt(&mut source)
        }));
        assert!(result.is_err());
        assert_eq!((source.charged(), target.charged()), (2, 3));
        assert_eq!((usage(Class::Vma, 60), usage(Class::Thread, 60)), (2, 3));
    }

    #[test]
    fn reinitialising_a_group_drops_its_limit_but_keeps_draining_usage() {
        init_group(57, None);
        assert!(try_charge(C, 57, 8));
        set_limit(C, 57, 4);
        init_group(57, None);
        assert_eq!(limit(C, 57), UNLIMITED);
        assert_eq!(usage(C, 57), 8);
        uncharge(C, 57, 8);
    }
}

#[cfg(test)]
mod mapping_reservation_tests {
    extern crate std;
    use super::*;
    use std::{sync::{Arc, Barrier}, thread};

    #[test]
    fn concurrent_mapping_growth_reserves_ancestor_budget_and_refunds() {
        init_group(33, None);
        init_group(34, Some(33));
        init_group(35, Some(33));
        set_limit(Class::Vma, 33, 64);
        let entered = Arc::new(Barrier::new(3));
        let release = Arc::new(Barrier::new(3));
        let mut tasks = std::vec::Vec::new();
        for group in [34, 35] {
            let entered = entered.clone();
            let release = release.clone();
            tasks.push(thread::spawn(move || {
                let mut meter = Meter::new(Class::Vma);
                assert!(meter.bind(group, 0));
                let admitted = meter.set_total(64);
                entered.wait();
                release.wait();
                // Cancellation or exact-total reconciliation returns the reservation.
                assert!(meter.set_total(0));
                admitted
            }));
        }
        entered.wait();
        assert_eq!(usage(Class::Vma, 33), 64);
        release.wait();
        assert_eq!(tasks.into_iter().map(|t| t.join().unwrap()).filter(|won| *won).count(), 1);
        assert_eq!(usage(Class::Vma, 33), 0);
    }

    #[test]
    fn failing_concurrent_try_charge_never_inflates_usage_above_limit() {
        init_group(40, None);
        init_group(41, Some(40));
        const LIMIT: u64 = 128;
        set_limit(Class::IpcMessage, 40, LIMIT);
        set_limit(Class::IpcMessage, 41, LIMIT);
        assert!(try_charge(Class::IpcMessage, 41, 96));

        let start = Arc::new(Barrier::new(5));
        let mut workers = std::vec::Vec::new();
        for _ in 0..4 {
            let start = start.clone();
            workers.push(thread::spawn(move || {
                start.wait();
                for _ in 0..2000 {
                    // 64 bytes exceeds remaining 32-byte headroom and must never
                    // transiently push usage above LIMIT.
                    assert!(!try_charge(Class::IpcMessage, 41, 64));
                    let leaf = usage(Class::IpcMessage, 41);
                    let root = usage(Class::IpcMessage, 40);
                    assert!(leaf <= LIMIT, "leaf usage {leaf} exceeded limit {LIMIT}");
                    assert!(root <= LIMIT, "root usage {root} exceeded limit {LIMIT}");
                }
            }));
        }
        start.wait();
        for worker in workers {
            worker.join().unwrap();
        }
        assert_eq!(usage(Class::IpcMessage, 41), 96);
        assert_eq!(usage(Class::IpcMessage, 40), 96);
        uncharge(Class::IpcMessage, 41, 96);
        assert_eq!(usage(Class::IpcMessage, 40), 0);
    }
}
