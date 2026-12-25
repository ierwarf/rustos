//! O(1) hash index and free list over `ProcessTable::session_tokens`.
//!
//! - **Owner:** `kernel-ps`, strictly nested under `PROCESS_TABLE.lock()`.
//! - **Boundary:** `table.session_tokens` remains the single source of truth;
//!   every returned slot is verified against it and any mismatch (such as a
//!   host test swapping `PROCESS_TABLE` via `isolate_process_table`) triggers
//!   a full rebuild from `table.session_tokens`.
//! - **Concurrency:** Acquired only while holding `PROCESS_TABLE.lock()`.
//! - **Failure:** Never allocates; fixed-size `.bss` arrays matching
//!   `SESSION_TOKEN_SLOTS`.

use super::{SESSION_TOKEN_SLOTS, SessionToken};
use nucleus_core::util::lockdep::{LockClass, TrackedSpinGuard, TrackedSpinLock};

const BUCKETS: usize = 1024;
const _: () = assert!(BUCKETS.is_power_of_two());
const _: () = assert!(SESSION_TOKEN_SLOTS < u16::MAX as usize);

#[inline]
fn bucket(owner_pid: u64, token: u64) -> usize {
    let mixed = owner_pid
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ token.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let final_hash = mixed.wrapping_mul(0x94d0_49bb_1331_11eb);
    (final_hash >> (64 - BUCKETS.ilog2())) as usize
}

pub(super) struct SessionTokenIndex {
    initialized: bool,
    /// 1-based head of each hash bucket (0 = empty).
    buckets: [u16; BUCKETS],
    /// 1-based next pointer for hash chain or free list (0 = end).
    next: [u16; SESSION_TOKEN_SLOTS],
    /// 1-based head of free-slot list (0 = full).
    free_head: u16,
}

impl SessionTokenIndex {
    const fn new() -> Self {
        Self {
            initialized: false,
            buckets: [0; BUCKETS],
            next: [0; SESSION_TOKEN_SLOTS],
            free_head: 0,
        }
    }

    fn ensure_initialized(&mut self, tokens: &[SessionToken; SESSION_TOKEN_SLOTS]) {
        if !self.initialized {
            self.rebuild(tokens);
        }
    }

    pub(super) fn rebuild(&mut self, tokens: &[SessionToken; SESSION_TOKEN_SLOTS]) {
        self.buckets = [0; BUCKETS];
        self.next = [0; SESSION_TOKEN_SLOTS];
        self.free_head = 0;
        for idx in (0..SESSION_TOKEN_SLOTS).rev() {
            let entry = &tokens[idx];
            if entry.owner_pid == 0 {
                self.next[idx] = self.free_head;
                self.free_head = (idx + 1) as u16;
            } else {
                let b = bucket(entry.owner_pid, entry.token);
                self.next[idx] = self.buckets[b];
                self.buckets[b] = (idx + 1) as u16;
            }
        }
        self.initialized = true;
    }

    pub(super) fn find(
        &mut self,
        tokens: &[SessionToken; SESSION_TOKEN_SLOTS],
        owner_pid: u64,
        token: u64,
    ) -> Option<usize> {
        self.ensure_initialized(tokens);
        let b = bucket(owner_pid, token);
        let mut link = self.buckets[b];
        let mut steps = 0;
        while link != 0 {
            if steps >= SESSION_TOKEN_SLOTS {
                self.rebuild(tokens);
                return self.find_linear(tokens, owner_pid, token);
            }
            steps += 1;
            let idx = usize::from(link - 1);
            let entry = &tokens[idx];
            if entry.owner_pid == 0 {
                // `PROCESS_TABLE` changed out from under the index (e.g. test isolation).
                self.rebuild(tokens);
                return self.find_linear(tokens, owner_pid, token);
            }
            if entry.owner_pid == owner_pid && entry.token == token {
                return Some(idx);
            }
            link = self.next[idx];
        }
        None
    }

    fn find_linear(
        &self,
        tokens: &[SessionToken; SESSION_TOKEN_SLOTS],
        owner_pid: u64,
        token: u64,
    ) -> Option<usize> {
        tokens
            .iter()
            .position(|entry| entry.owner_pid == owner_pid && entry.token == token)
    }

    pub(super) fn alloc_empty(
        &mut self,
        tokens: &[SessionToken; SESSION_TOKEN_SLOTS],
    ) -> Option<usize> {
        self.ensure_initialized(tokens);
        let link = self.free_head;
        if link == 0 {
            return None;
        }
        let idx = usize::from(link - 1);
        if tokens[idx].owner_pid != 0 {
            self.rebuild(tokens);
            let link = self.free_head;
            if link == 0 {
                return None;
            }
            let idx = usize::from(link - 1);
            self.free_head = self.next[idx];
            self.next[idx] = 0;
            return Some(idx);
        }
        self.free_head = self.next[idx];
        self.next[idx] = 0;
        Some(idx)
    }

    /// Call after writing the live entry into `tokens[idx]`.
    pub(super) fn insert_allocated(&mut self, idx: usize, owner_pid: u64, token: u64) {
        let b = bucket(owner_pid, token);
        self.next[idx] = self.buckets[b];
        self.buckets[b] = (idx + 1) as u16;
    }

    /// Call after clearing `tokens[idx]` to `SessionToken::EMPTY`.
    pub(super) fn remove_cleared(
        &mut self,
        tokens: &[SessionToken; SESSION_TOKEN_SLOTS],
        idx: usize,
        owner_pid: u64,
        token: u64,
    ) {
        let b = bucket(owner_pid, token);
        let target = (idx + 1) as u16;
        let mut prev: Option<usize> = None;
        let mut link = self.buckets[b];
        while link != 0 {
            if link == target {
                if let Some(p) = prev {
                    self.next[p] = self.next[idx];
                } else {
                    self.buckets[b] = self.next[idx];
                }
                self.next[idx] = self.free_head;
                self.free_head = target;
                return;
            }
            let cur = usize::from(link - 1);
            prev = Some(cur);
            link = self.next[cur];
        }
        self.rebuild(tokens);
    }
}

static SESSION_INDEX: TrackedSpinLock<SessionTokenIndex, { LockClass::SessionIndex as u8 }> =
    TrackedSpinLock::new(SessionTokenIndex::new());

/// Must be called only while holding `PROCESS_TABLE.lock()`.
pub(super) fn lock() -> TrackedSpinGuard<'static, SessionTokenIndex, { LockClass::SessionIndex as u8 }> {
    SESSION_INDEX.lock()
}
