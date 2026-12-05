// Ticket transitions; caller serializes these with STATE.
use super::*;

impl DvmBlockState {
    // Observe without consuming the collect right, including completions drained
    // by a different waiter. All three ticket fields protect against slot reuse.
    pub(super) fn ticket_pending(&mut self, ticket: DvmBlockTicket) -> Result<bool, DvmBlockError> {
        if ticket.generation != self.geometry.generation || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let pending = self.pending[ticket.data_slot as usize].ok_or(DvmBlockError::Revoked)?;
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        Ok(pending.completion.is_none())
    }

    pub(super) fn poll_ready(
        &mut self,
        ticket: DvmBlockTicket,
        expected_len: usize,
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        let Some(completion) = pending.completion else {
            return Ok(DvmBlockPoll::Pending);
        };
        match completion.status {
            DvmBlockCompletionStatus::IoError => Err(DvmBlockError::DeviceFault),
            DvmBlockCompletionStatus::Unsupported => Err(DvmBlockError::Unsupported),
            DvmBlockCompletionStatus::Success => {
                if matches!(pending.request.operation, DvmBlockOperation::Read) {
                    let len = pending.request.data_len as usize;
                    if expected_len != len {
                        return Err(DvmBlockError::Invalid);
                    }
                    Ok(DvmBlockPoll::Completed(len))
                } else if expected_len == 0 {
                    Ok(DvmBlockPoll::Completed(0))
                } else {
                    Err(DvmBlockError::Invalid)
                }
            }
        }
    }

    pub(super) fn poll(
        &mut self,
        ticket: DvmBlockTicket,
        out: &mut [u8],
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        self.poll_with_copy(ticket, out, |state, slot, out| {
            let source = data_slot(state, slot).ok_or(DvmBlockError::Protocol)?;
            // SAFETY: the ticket checks bound the length and completion preserves
            // ownership until finish; the destination is a distinct kernel buffer.
            unsafe { core::ptr::copy_nonoverlapping(source, out.as_mut_ptr(), out.len()) };
            Ok(())
        })
    }

    pub(super) fn poll_with_copy(
        &mut self,
        ticket: DvmBlockTicket,
        out: &mut [u8],
        copy: impl FnOnce(&Self, usize, &mut [u8]) -> Result<(), DvmBlockError>,
    ) -> Result<DvmBlockPoll, DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        if pending.cancelled {
            return Err(DvmBlockError::Cancelled);
        }
        let Some(completion) = pending.completion else {
            return Ok(DvmBlockPoll::Pending);
        };
        match completion.status {
            DvmBlockCompletionStatus::IoError => Err(DvmBlockError::DeviceFault),
            DvmBlockCompletionStatus::Unsupported => Err(DvmBlockError::Unsupported),
            DvmBlockCompletionStatus::Success => {
                if matches!(pending.request.operation, DvmBlockOperation::Read) {
                    let len = pending.request.data_len as usize;
                    if out.len() != len {
                        return Err(DvmBlockError::Invalid);
                    }
                    copy(self, slot, out)?;
                    Ok(DvmBlockPoll::Completed(len))
                } else if out.is_empty() {
                    Ok(DvmBlockPoll::Completed(0))
                } else {
                    Err(DvmBlockError::Invalid)
                }
            }
        }
    }

    pub(super) fn finish(&mut self, ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot] else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id || pending.completion.is_none() {
            return Err(DvmBlockError::Invalid);
        }
        self.pending[slot] = None;
        Ok(())
    }

    pub(super) fn cancel(&mut self, ticket: DvmBlockTicket) -> Result<(), DvmBlockError> {
        if ticket.generation != self.geometry.generation
            || ticket.data_slot >= DVM_BLOCK_QUEUE_DEPTH
        {
            return Err(DvmBlockError::Revoked);
        }
        self.drain_completions()?;
        let slot = ticket.data_slot as usize;
        let Some(pending) = self.pending[slot].as_mut() else {
            return Err(DvmBlockError::Revoked);
        };
        if pending.request.request_id != ticket.request_id {
            return Err(DvmBlockError::Revoked);
        }
        pending.cancelled = true;
        if pending.completion.is_some() {
            self.pending[slot] = None;
        }
        Ok(())
    }
}

// The caller has already validated the completion against the request.
pub(super) fn accept_completion(pending: &mut PendingRequest, completion: DvmBlockCompletion) -> bool {
    pending.completion = Some(completion);
    pending.cancelled
}

pub(super) fn completion_matches(header: DvmBlockHeader, request: DvmBlockRequest, completion: DvmBlockCompletion) -> bool {
    completion.is_valid_for(header, request)
}
