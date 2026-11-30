//! Blocking `vfork` parent-thread completion rendezvous.
//!
//! - **Owner:** `kernel-ps` owns the completion registry and wakeup sequencing.
//! - **Boundary:** `vfork` suspends only the calling `parent_tid` (never the
//!   whole parent process and never inside single-threaded `procd`).
//! - **Lifecycle:** `begin_vfork_wait` (registered before child activation) ->
//!   child runs sharing parent MM -> `complete_vfork` on child `exec` commit,
//!   exit status, exiting mark, or final thread detach -> parent consumes
//!   completion (`take_vfork_done`) or cleans up (`cancel_vfork_wait`).
//! - **Concurrency:** Lock-free table (`vfork_table.rs`) matching scheduler capacity with
//!   `SeqCst` fences pairing producer completion against consumer arm/recheck.

use super::vfork_table::VforkTable;
#[cfg(test)]
use super::vfork_table::{TAG_DONE, TAG_PENDING, state_gen, state_tag, state_word};
#[cfg(test)]
use core::sync::atomic::Ordering;

const CHUNK_LEN: usize = 64;
const MAX_CHUNKS: usize = 4096;

static COMPLETIONS: VforkTable<CHUNK_LEN, MAX_CHUNKS> = VforkTable::new();

/// Reserves a `vfork` completion record before child activation.
pub fn begin_vfork_wait(child_pid: u64, parent_tid: u64) -> bool {
    COMPLETIONS.begin(child_pid, parent_tid, parent_task_alive)
}

#[cfg(test)]
fn reclaim_orphaned() {
    COMPLETIONS.reclaim_orphaned(parent_task_alive);
}

#[cfg(not(test))]
fn parent_task_alive(parent_tid: u64) -> bool {
    super::is_user_task_alive(parent_tid)
}

#[cfg(test)]
fn parent_task_alive(parent_tid: u64) -> bool {
    parent_tid != 8_999
}

/// Signals completion for `child_pid` (called after `exec` commit or child
/// exit/fault/detach) and wakes only its registered `parent_tid`.
pub fn complete_vfork(child_pid: u64) {
    COMPLETIONS.complete(child_pid, |parent_tid| {
        #[cfg(not(test))]
        let _ = super::wake_task(parent_tid);
        #[cfg(test)]
        let _ = parent_tid;
    });
}

/// Returns `true` and frees the slot once `complete_vfork(child_pid)` has
/// fired (or if no matching entry exists).
pub fn take_vfork_done(child_pid: u64, parent_tid: u64) -> bool {
    COMPLETIONS.take(child_pid, parent_tid)
}

/// Removes any pending `vfork` completion record for `(child_pid, parent_tid)`
/// when the wait is abandoned (spawn rollback, fatal parent interruption).
pub fn cancel_vfork_wait(child_pid: u64, parent_tid: u64) {
    COMPLETIONS.cancel(child_pid, parent_tid);
}

#[cfg(test)]
mod tests {
    use super::*;
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn early_completion_before_wait_is_latched_and_reclaimed() {
        let _guard = TEST_LOCK.lock().unwrap();
        assert!(begin_vfork_wait(9001, 8001));
        assert!(!take_vfork_done(9001, 8001));
        complete_vfork(9001);
        assert!(take_vfork_done(9001, 8001));
        // Consumed cleanly so no stale entry remains.
        assert!(take_vfork_done(9001, 8001));
    }

    #[test]
    fn completed_record_of_dead_parent_is_reclaimed_when_table_is_full() {
        let _guard = TEST_LOCK.lock().unwrap();
        assert!(begin_vfork_wait(9003, 8_999));
        complete_vfork(9003);
        let mut filled = std::vec::Vec::new();
        for i in 0..128 {
            let pid = 70_000 + i;
            assert!(begin_vfork_wait(pid, 8004));
            filled.push(pid);
        }
        reclaim_orphaned();
        for pid in &filled {
            cancel_vfork_wait(*pid, 8004);
        }
        assert!(begin_vfork_wait(9004, 8004));
        cancel_vfork_wait(9004, 8004);
        assert!(take_vfork_done(9003, 8_999), "orphan record was swept");
    }

    #[test]
    fn cancel_frees_pending_slot_for_reuse() {
        let _guard = TEST_LOCK.lock().unwrap();
        assert!(begin_vfork_wait(9002, 8002));
        assert!(!take_vfork_done(9002, 8002));
        cancel_vfork_wait(9002, 8002);
        assert!(take_vfork_done(9002, 8002));
    }

    #[test]
    fn stale_generation_does_not_clobber_reused_slot() {
        let _guard = TEST_LOCK.lock().unwrap();
        assert!(begin_vfork_wait(9101, 8101));
        let slot = COMPLETIONS
            .iter()
            .find(|s| s.child_pid.load(Ordering::Acquire) == 9101)
            .expect("claimed slot");
        let word1 = slot.state.load(Ordering::Acquire);
        assert_eq!(state_tag(word1), TAG_PENDING);

        // Cancel first wait and immediately reuse the same slot for a new wait.
        cancel_vfork_wait(9101, 8101);
        assert!(begin_vfork_wait(9102, 8102));
        let word2 = slot.state.load(Ordering::Acquire);
        assert_eq!(state_tag(word2), TAG_PENDING);
        assert_eq!(state_gen(word2), state_gen(word1).wrapping_add(1));

        // A delayed CAS carrying the stale generation from `9101` cannot mark
        // the reused slot `DONE`.
        assert!(
            slot.state
                .compare_exchange(
                    word1,
                    state_word(state_gen(word1), TAG_DONE),
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                )
                .is_err()
        );
        complete_vfork(9101);
        assert!(!take_vfork_done(9102, 8102));

        // Only completing the current generation releases `9102`.
        complete_vfork(9102);
        assert!(take_vfork_done(9102, 8102));
    }
}
