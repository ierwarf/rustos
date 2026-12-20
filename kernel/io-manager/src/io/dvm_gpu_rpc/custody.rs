// Exact-ticket bookkeeping under the GPU transport state lock, and the
// acquire/release edges used for the cross-domain ring cursors.

use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PendingState {
    Free,
    /// Reserved locally while the submitter fills its exclusive payload slot
    /// outside the transport state lock. No request record exists yet.
    Staging,
    Waiting,
    Done,
    /// Keep the response slot owned until the matching reply arrives.
    Abandoned,
}

impl PendingState {
    pub(super) const fn admits_reply(self, expected: ReplyKey, actual: ReplyKey) -> bool {
        matches!(self, Self::Waiting | Self::Abandoned)
            && expected.ticket == actual.ticket
            && expected.context == actual.context
            && expected.op == actual.op
    }
}

#[derive(Clone, Copy)]
pub(super) struct ReplyKey {
    pub(super) ticket: u64,
    pub(super) context: u32,
    pub(super) op: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FenceState {
    Free,
    /// Reserved before publishing the submit; only its exact reply grants it.
    Reserved,
    Pending,
    Signaled(i32),
}

#[derive(Clone, Copy)]
pub(super) struct FenceEntry {
    pub(super) state: FenceState,
    pub(super) ticket: u64,
    pub(super) context: u32,
}

impl FenceEntry {
    pub(super) const FREE: Self = Self { state: FenceState::Free, ticket: 0, context: 0 };

    pub(super) fn reserve(&mut self, ticket: u64, context: u32) -> bool {
        if self.state != FenceState::Free {
            return false;
        }
        *self = Self { state: FenceState::Reserved, ticket, context };
        true
    }

    /// Grant requires a reservation for the exact request. A late or foreign
    /// reply cannot resurrect an observation credit that has been retired.
    pub(super) fn grant(&mut self, ticket: u64, context: u32) -> bool {
        if self.state != FenceState::Reserved || self.ticket != ticket || self.context != context {
            return false;
        }
        self.state = FenceState::Pending;
        true
    }

    pub(super) fn retire_ticket(&mut self, ticket: u64) {
        if self.ticket == ticket {
            *self = Self::FREE;
        }
    }

    pub(super) fn signal(&mut self, ticket: u64, context: u32, status: i32) -> bool {
        if self.state != FenceState::Pending || self.ticket != ticket || self.context != context {
            return false;
        }
        self.state = FenceState::Signaled(status);
        true
    }

    /// This is a kernel scoreboard entry, not a DMA hold. The DVM's sync_file
    /// still holds the real fence. The old signal can be dropped because
    /// tickets are never reused in this transport instance.
    pub(super) fn retire_context(&mut self, context: u32) {
        if self.context == context {
            *self = Self::FREE;
        }
    }
}

pub(super) fn observe_cursor(word: &AtomicU64) -> u64 {
    word.load(Ordering::Acquire)
}

pub(super) fn publish_cursor(word: &AtomicU64, value: u64) {
    word.store(value, Ordering::Release);
}
