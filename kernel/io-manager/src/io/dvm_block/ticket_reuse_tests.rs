//! Sequential production-state regression; not a DMA or concurrency model.
use super::*;
use alloc::vec;
use driver_domain_protocol::DVM_BLOCK_FEATURE_FLUSH;

#[test]
fn cancelled_ticket_cannot_collect_or_cancel_reused_slot() {
    for complete_before_cancel in [false, true] {
        let mut aperture = vec![0_u64; DVM_BLOCK_APERTURE_BYTES as usize / 8];
        let mut registers = vec![0_u32; (IVSHMEM_DOORBELL_OFFSET + 4) / 4];
        let mut header = DvmBlockHeader::new(7, 1024 * 1024, 4096, 4096, DVM_BLOCK_FEATURE_FLUSH)
            .with_epoch_signature([0x5a; 64]);
        header.flags |= DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
        let base = aperture.as_mut_ptr().cast::<u8>();
        // SAFETY: the initialized allocation has the exact aperture size.
        unsafe {
            core::ptr::copy_nonoverlapping(
                header.encode().as_ptr(),
                base,
                DVM_BLOCK_HEADER_RECORD_BYTES,
            )
        };
        let mut state = DvmBlockState::new(base, registers.as_mut_ptr().cast(), header);
        let mut old = None;
        for sequence in 0..u64::from(DVM_BLOCK_QUEUE_DEPTH) {
            let ticket = state
                .submit(0, 7, DvmBlockOperation::Read, 8, &[], 4096, false)
                .unwrap();
            if sequence == 0 {
                old = Some(ticket);
                if !complete_before_cancel {
                    state.cancel(ticket).unwrap();
                }
            }
            let completion = DvmBlockCompletion {
                generation: ticket.generation,
                request_id: ticket.request_id,
                operation_id: 0,
                status: DvmBlockCompletionStatus::Success,
                data_slot: ticket.data_slot,
                completed_bytes: 4096,
                durable_through_operation_id: 0,
            };
            let offset = DVM_BLOCK_COMPLETION_RING_OFFSET as usize
                + (sequence as usize % QUEUE_DEPTH) * DVM_BLOCK_RECORD_BYTES;
            // SAFETY: the sequence selects a completion record within the aperture.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    completion.encode().as_ptr(),
                    base.add(offset),
                    DVM_BLOCK_RECORD_BYTES,
                )
            };
            store_u64(
                base,
                REQUEST_CONSUMER_OFFSET,
                sequence + 1,
                Ordering::Release,
            );
            store_u64(
                base,
                COMPLETION_PRODUCER_OFFSET,
                sequence + 1,
                Ordering::Release,
            );
            if sequence == 0 && !complete_before_cancel {
                assert_eq!(state.ticket_pending(ticket), Err(DvmBlockError::Revoked));
            } else if sequence == 0 {
                state.cancel(ticket).unwrap();
            } else {
                assert_eq!(
                    state.poll_ready(ticket, 4096),
                    Ok(DvmBlockPoll::Completed(4096))
                );
                state.finish(ticket).unwrap();
            }
        }
        let old = old.unwrap();
        let next = state
            .submit(0, 7, DvmBlockOperation::Read, 8, &[], 4096, false)
            .unwrap();
        assert_eq!(old.data_slot, next.data_slot);
        assert_ne!(old.request_id, next.request_id);
        assert_eq!(state.cancel(old), Err(DvmBlockError::Revoked));
        assert_eq!(state.ticket_pending(old), Err(DvmBlockError::Revoked));
        assert_eq!(state.finish(old), Err(DvmBlockError::Invalid));
        assert_eq!(state.ticket_pending(next), Ok(true));
        assert!(!state.revoked);
    }
}
