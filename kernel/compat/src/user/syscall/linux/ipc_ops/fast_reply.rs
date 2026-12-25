//! Deferred fast-reply settlement fused with the receiver's block transition.

use kernel_ipc_runtime::api::{KernelEndpointHandle, ReplyCompletion};

use crate::multitask;

pub(in crate::user::syscall::linux) struct DeferredFastReply {
    pending: Option<(u64, ReplyCompletion)>,
}

impl DeferredFastReply {
    pub(in crate::user::syscall::linux) const fn new(reply: u64, completion: ReplyCompletion) -> Self {
        Self {
            pending: Some((reply, completion)),
        }
    }

    pub(in crate::user::syscall::linux) fn settle_without_blocking(&mut self) {
        let Some((reply, completion)) = self.pending.take() else {
            return;
        };
        if multitask::complete_fast_ipc_reply_wake_handoff_with_custody(reply, completion) {
            multitask::request_deferred_reschedule();
        }
    }

    pub(in crate::user::syscall::linux) fn commit_block_and_yield(&mut self) -> Option<bool> {
        let Some((reply, completion)) = self.pending.take() else {
            return None;
        };
        let committed =
            multitask::commit_block_current_task_with_fast_reply_and_yield(reply, completion);
        if committed != Some(true)
            && multitask::complete_fast_ipc_reply_wake_handoff_with_custody(reply, completion)
        {
            multitask::request_deferred_reschedule();
        }
        committed
    }
}

impl DeferredFastReply {
    /// [`Self::commit_block_and_yield`] through the direct schedule: a committed
    /// block does not return (the task resumes at `resume_rip` on `frame`).
    ///
    /// # Safety
    /// See `multitask::commit_block_current_task_with_fast_reply_direct`.
    pub(in crate::user::syscall::linux) unsafe fn commit_block_and_yield_direct(
        &mut self,
        resume_rip: u64,
        frame: u64,
    ) -> Option<bool> {
        let Some((reply, completion)) = self.pending.take() else {
            return None;
        };
        // SAFETY: the caller contract above.
        let committed = unsafe {
            multitask::commit_block_current_task_with_fast_reply_direct(
                reply, completion, resume_rip, frame,
            )
        };
        if committed != Some(true)
            && multitask::complete_fast_ipc_reply_wake_handoff_with_custody(reply, completion)
        {
            multitask::request_deferred_reschedule();
        }
        committed
    }
}

impl Drop for DeferredFastReply {
    fn drop(&mut self) {
        self.settle_without_blocking();
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::user::syscall::linux) fn recv_with_sender_blocking_prepared_after_fast_reply(
    endpoint: KernelEndpointHandle,
    task_id: u64,
    retained_mm: &multitask::RetainedCurrentUserAddressSpace,
    request_ptr: u64,
    request_capacity: usize,
    reply_cap_ptr: u64,
    sender_pid_ptr: u64,
    sender_tid_ptr: u64,
    reply: u64,
    completion: ReplyCompletion,
) -> Result<(usize, bool), (i64, bool)> {
    super::recv_with_sender_blocking_prepared_inner::<
        { kernel_ipc_runtime::api::IPC_FAST_INLINE_BYTES },
    >(
        endpoint,
        task_id,
        request_capacity,
        None,
        Some(DeferredFastReply::new(reply, completion)),
        super::ReceiveDestination::User {
            retained_mm,
            request_ptr,
            reply_cap_ptr,
            sender_pid_ptr,
            sender_tid_ptr,
            net_wait: None,
            tx_epoch: None,
        },
    )
}
