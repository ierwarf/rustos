#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserFaultDisposition {
    Resumed,
    Retired,
    Unhandled,
}

/// Exact identity of a retired user task whose subsystem-local wait records
/// must be removed before the scheduler may recycle its slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetiredTaskCleanup {
    pub(super) task_id: u64,
    pub(super) process_id: u64,
    pub(super) process_terminal: bool,
    pub(super) user_fault_vector: Option<u8>,
    pub(super) fault_status_sealed: bool,
    pub(super) exit_wait_status: Option<i32>,
    pub(super) exec_exit_finalizer_owed: bool,
    pub(super) aborted: bool,
    pub(super) clear_child_tid: u64,
    pub(super) robust_list_head: u64,
    pub(super) robust_list_len: u64,
}

impl RetiredTaskCleanup {
    pub const fn task_id(self) -> u64 {
        self.task_id
    }

    pub const fn process_id(self) -> u64 {
        self.process_id
    }

    pub const fn process_terminal(self) -> bool {
        self.process_terminal
    }

    /// Original terminal producer's fault, not a later lookup of the task.
    pub const fn user_fault_vector(self) -> Option<u8> {
        self.user_fault_vector
    }

    /// True when this task's fault won the process's first-wins terminal seal
    /// and therefore owns publishing the process wait status exactly once.
    pub const fn fault_status_sealed(self) -> bool {
        self.fault_status_sealed
    }

    /// Ordinary exit wait status carried by the exact `Turn::last()` thread
    /// (from `exit_current_user_task_with_status` or a pending exec exit).
    /// `None` for faults, aborts, non-terminal threads, and status-less exits.
    pub const fn exit_wait_status(self) -> Option<i32> {
        self.exit_wait_status
    }

    /// True when an `exec` `exit_pending` termination won the process claim
    /// inside `kernel-ps` and owes running the unified compat finalizer once.
    pub const fn exec_exit_finalizer_owed(self) -> bool {
        self.exec_exit_finalizer_owed
    }

    /// True when this task was cancelled before activation by
    /// `abort_suspended_user_process` or `abort_suspended_user_thread`.
    pub const fn aborted(self) -> bool {
        self.aborted
    }

    pub const fn clear_child_tid(self) -> u64 {
        self.clear_child_tid
    }

    pub const fn robust_list_head(self) -> u64 {
        self.robust_list_head
    }

    pub const fn robust_list_len(self) -> u64 {
        self.robust_list_len
    }
}
