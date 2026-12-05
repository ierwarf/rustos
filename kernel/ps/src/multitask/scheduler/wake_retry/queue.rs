//! CPU-local retry token queue; callers provide masked, non-migrating custody.
use crate::multitask::irq_pool::{SlabPool, SlabQueue};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Token {
    pub(super) task_id: u64,
    pub(super) slot: usize,
    pub(super) serial: u64,
    pub(super) kind: u8,
    pub(super) id: u64,
    pub(super) expires_tick: u64,
}

pub(super) struct Queue {
    pub(super) tokens: SlabQueue<Token>,
}

impl Queue {
    pub(super) const fn new() -> Self {
        Self { tokens: SlabQueue::new() }
    }

    /// One token per task, but ordering is by the *wait epoch*, not by the
    /// time a producer finally acquired this CPU's retry queue. A producer
    /// can capture an old epoch, lose a race to a new refused wake, and only
    /// then enqueue its stale observation. Never replace the newer token.
    ///
    /// Repeated refusals of the same epoch also retain the original expiry
    /// (including the u64::MAX "already reported" sentinel), so an active
    /// producer cannot indefinitely postpone or repeat the prolonged-wait
    /// diagnostic by refreshing the timer on every retry.
    pub(super) fn insert(&mut self, pool: &SlabPool<Token>, mut token: Token) -> bool {
        let task_id = token.task_id;
        if self.tokens.update_first(
            pool,
            |existing| existing.task_id == task_id,
            |existing| {
                if existing.slot == token.slot {
                    if existing.serial > token.serial {
                        return;
                    }
                    if existing.serial == token.serial {
                        if (existing.kind, existing.id) != (token.kind, token.id) {
                            // One wait serial has one exact typed identity. A
                            // stale or torn observation must not replace it.
                            return;
                        }
                        token.expires_tick = existing.expires_tick;
                    }
                }
                *existing = token;
            },
        ) {
            return true;
        }
        self.tokens.push_back(pool, token)
    }

    /// Removes the oldest token, preserving the order of the rest.
    pub(super) fn pop_front(&mut self, pool: &SlabPool<Token>) -> Option<Token> {
        self.tokens.pop_front(pool)
    }
}
