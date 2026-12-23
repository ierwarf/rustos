//! Free-page pressure subscriptions for Ring 3 policy services.
//!
//! - **Owner:** `kernel-compat`. Ring 0 only measures and notifies; what a
//!   crossing means (kill a victim, retire cache) is `rootd` / `pagerd` policy.
//! - **Vocabulary:** a subscription is a Linux-PSI-style trigger (a threshold
//!   with a window) reduced to a latched edge with hysteresis: the kernel
//!   latches `low` when free pages fall to `threshold_pages` and releases it
//!   at `memory_pressure_release_pages(threshold)`. Both edges latch the
//!   subscriber's endpoint; the subscriber re-reads the counters on notify.
//! - **Context:** the allocator and its IRQ/lock contexts never touch this
//!   module. `service` runs from the normal-context fault-frame producer task,
//!   which already aggregates the central and per-CPU free mirrors through
//!   `free_bytes`. It decides under a leaf lock, drops it, then notifies.
//! - **Lost wake:** the state change is published under the lock before the
//!   endpoint notification, and the notification is a latch on the endpoint
//!   (not an edge a receiver can miss). A subscriber reads the counters
//!   (including `low`) and then receives; a transition after that read leaves
//!   the latch set, so the receive returns at once.
//! - **Failure:** a stale endpoint or dead owner fails the notify closed and is
//!   counted; the registration stays until the live owner replaces it, so a
//!   restarted service re-subscribes and never inherits an old one.
//! - **Evidence:** the unit tests below (crossing, hysteresis, replacement).

use core::sync::atomic::{AtomicU64, Ordering};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::memory_pressure_release_pages;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Subscriber {
    Rootd = 0,
    Pager = 1,
}
const SUBSCRIBERS: usize = 2;
const EINVAL: i64 = 22;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Slot {
    endpoint: u64,
    owner: u64,
    threshold_pages: u64,
    low: bool,
}

impl Slot {
    /// Applies one free-page observation; true when `low` changed.
    fn observe(&mut self, free_pages: u64) -> bool {
        let next = if self.low {
            free_pages < memory_pressure_release_pages(self.threshold_pages)
        } else {
            free_pages <= self.threshold_pages
        };
        core::mem::replace(&mut self.low, next) != next
    }
}

struct Table {
    slots: [Option<Slot>; SUBSCRIBERS],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Notify {
    endpoint: u64,
    owner: u64,
}

impl Table {
    const fn new() -> Self {
        Self { slots: [None; SUBSCRIBERS] }
    }

    fn install(&mut self, subscriber: Subscriber, slot: Slot) {
        self.slots[subscriber as usize] = Some(slot);
    }

    fn is_low(&self, subscriber: Subscriber) -> bool {
        self.slots[subscriber as usize].is_some_and(|slot| slot.low)
    }

    /// Observes `free_pages` for every subscription and returns the edges to
    /// notify. Pure: the caller notifies after releasing its lock.
    fn observe(&mut self, free_pages: u64) -> [Option<Notify>; SUBSCRIBERS] {
        let mut out = [None; SUBSCRIBERS];
        for (slot, edge) in self.slots.iter_mut().zip(out.iter_mut()) {
            if let Some(slot) = slot {
                if slot.observe(free_pages) {
                    *edge = Some(Notify { endpoint: slot.endpoint, owner: slot.owner });
                }
            }
        }
        out
    }
}

static TABLE: TrackedSpinLock<Table, { LockClass::CompatLifecycle as u8 }> =
    TrackedSpinLock::new(Table::new());
/// Edges latched (diagnostic) and notifications the endpoint refused.
static EDGES: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);

fn free_pages() -> u64 {
    crate::memory::phys::free_bytes() / rustos_user_abi::pager::PAGER_PAGE_BYTES
}

/// Installs or replaces `subscriber`'s subscription. `owner` must own
/// `endpoint`; the probe notification both proves that (a stale or foreign
/// handle is refused) and latches the first wake, so the subscriber's first
/// receive returns and it samples the counters.
pub(crate) fn subscribe(
    subscriber: Subscriber,
    owner: u64,
    endpoint: u64,
    threshold_pages: u64,
) -> Result<(), i64> {
    if endpoint == 0 || threshold_pages == 0 {
        return Err(EINVAL);
    }
    crate::user::syscall::linux::ipc_ops::notify_owned_endpoint(endpoint, owner)?;
    let mut slot = Slot { endpoint, owner, threshold_pages, low: false };
    // Seeded from the truth now, so a subscription made while already low
    // reports `low` on the very first read and releases on the normal edge.
    slot.low = free_pages() <= threshold_pages;
    TABLE.lock().install(subscriber, slot);
    Ok(())
}

pub(crate) fn is_low(subscriber: Subscriber) -> bool {
    TABLE.lock().is_low(subscriber)
}

/// One observation pass from a normal-context task. Returns the edges latched.
pub(crate) fn service() -> usize {
    let free = free_pages();
    let edges = TABLE.lock().observe(free);
    let mut count = 0;
    for edge in edges.into_iter().flatten() {
        count += 1;
        EDGES.fetch_add(1, Ordering::Relaxed);
        if crate::user::syscall::linux::ipc_ops::notify_owned_endpoint(edge.endpoint, edge.owner)
            .is_err()
        {
            REFUSED.fetch_add(1, Ordering::Relaxed);
        }
    }
    if count > 0 {
        crate::vfs_clean_cache::reclaim_under_pressure(256);
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(threshold_pages: u64) -> Slot {
        Slot { endpoint: 9, owner: 4, threshold_pages, low: false }
    }

    #[test]
    fn crossing_down_then_up_past_the_band_each_report_once() {
        let mut slot = slot(1000);
        assert!(!slot.observe(5000));
        assert!(slot.observe(1000), "at the threshold is low");
        assert!(!slot.observe(500), "deeper is not a new edge");
        assert!(!slot.observe(1249), "inside the band stays low");
        assert!(slot.observe(1250), "release at threshold + quarter");
        assert!(!slot.observe(1250));
    }

    #[test]
    fn a_counter_hovering_on_the_threshold_does_not_storm() {
        let mut slot = slot(1000);
        let mut edges = 0;
        for tick in 0..10_000_u64 {
            // 990..=1010 straddles the threshold every tick.
            edges += usize::from(slot.observe(990 + (tick % 21)));
        }
        assert_eq!(edges, 1, "one downward edge, no release inside the band");
    }

    #[test]
    fn table_reports_only_changed_subscribers_and_replacement_reseeds() {
        let mut table = Table::new();
        table.install(Subscriber::Rootd, Slot { endpoint: 1, owner: 10, threshold_pages: 100, low: false });
        table.install(Subscriber::Pager, Slot { endpoint: 2, owner: 20, threshold_pages: 3200, low: false });
        let edges = table.observe(2000);
        assert_eq!(edges[0], None, "rootd threshold not reached");
        assert_eq!(edges[1], Some(Notify { endpoint: 2, owner: 20 }));
        assert!(table.is_low(Subscriber::Pager) && !table.is_low(Subscriber::Rootd));
        let edges = table.observe(50);
        assert_eq!(edges[0], Some(Notify { endpoint: 1, owner: 10 }));
        assert_eq!(edges[1], None);
        // A replacement (restarted service) targets the new endpoint and owner.
        table.install(Subscriber::Rootd, Slot { endpoint: 5, owner: 11, threshold_pages: 100, low: false });
        assert!(!table.is_low(Subscriber::Rootd));
        assert_eq!(table.observe(10)[0], Some(Notify { endpoint: 5, owner: 11 }));
    }

    #[test]
    fn unsubscribed_consumer_is_never_low() {
        let table = Table::new();
        assert!(!table.is_low(Subscriber::Rootd));
    }
}
