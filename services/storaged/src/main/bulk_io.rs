//! Bulk read/write IPC admission, ordered-group pipelining, and deadlines.
//!
//! - **Owner:** `storaged` owns bulk read/write execution, mutation admission
//!   permits, and request deadline enforcement.
//! - **Boundary:** Bulk request lengths, stage offsets, deadlines, and ordered
//!   write groups are untrusted until geometry and admission checks pass.
//! - **Lifecycle:** Validate request and deadline, acquire `MediaPermit` for
//!   mutations, execute bounded block I/O, and send exact request-bound replies.
//! - **Concurrency:** Mutation permits are held only for the active operation
//!   and released cleanly on return or error.
//! - **Failure:** Expired deadlines, invalid geometry, or saturated admission
//!   reject before touching DVM transport.
//! - **Forbidden:** No unbounded wait past caller deadline and no mutation
//!   bypassing `MEDIA_ADMISSION`.
//! - **Evidence:** `dvm-volume-io` and `storage-stale-generation`.

use super::*;

pub(super) fn reply_bulk_write_error(
    reply_cap: u64,
    header: rustos_user_abi::syscall::CommercialMaxProtocolHeader,
    status: i32,
) {
    send_bulk_write_reply(reply_cap, StoragedBulkWriteResponse {
        header,
        status,
        ..StoragedBulkWriteResponse::default()
    });
}

#[derive(Default)]
pub(super) struct MediaPermit {
    pub(super) _read: Option<admission::ReadTurn<'static>>,
    pub(super) _mutation: Option<admission::MutationTurn<'static>>,
}

pub(super) fn enter_mutation(
    header: &CommercialMaxProtocolHeader,
    end_ns: u64,
) -> Result<admission::MutationTurn<'static>, i32> {
    let deadline = (end_ns != 0).then(|| request_deadline(end_ns)).transpose()?;
    let turn = MEDIA_ADMISSION.mutation(header.storaged_disk(), deadline)?;
    // The receiver authenticated the exact sender before admission. Only a
    // request that parked needs to rebind that authority after the wait.
    if turn.waited
        && rustos_svc_runtime::ipc::validate_service_owner(IPC_SERVICE_VFSD, header.subject_pid) < 0
    {
        return Err(libc::EACCES);
    }
    reject_if_late(end_ns)?;
    Ok(turn)
}

pub(super) fn admit_commercial_media(request: &CommercialMaxProtocolRequest) -> Result<MediaPermit, i32> {
    let permit = match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
        | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED => MediaPermit {
            _read: Some(MEDIA_ADMISSION.try_read()?),
            ..MediaPermit::default()
        },
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
        | COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH => {
            // arg3 on legacy inline WRITE is the FUA flags, not a deadline.
            let end_ns = if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH {
                request.arg3
            } else {
                0
            };
            MediaPermit {
                _mutation: Some(enter_mutation(&request.header, end_ns)?),
                ..MediaPermit::default()
            }
        }
        // Identity, geometry and lease control never wait for a media turn.
        _ => MediaPermit::default(),
    };
    Ok(permit)
}

pub(super) fn reply_bulk_write_request(
    reply_cap: u64,
    request: &StoragedBulkWriteRequest,
    received: usize,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) {
    let mut response = StoragedBulkWriteResponse {
        header: request.header,
        ..StoragedBulkWriteResponse::default()
    };
    let mut execute = || {
        if received < STORAGED_BULK_WRITE_REQUEST_HEADER_BYTES || !request.has_valid_shape() {
            return Err(libc::EINVAL);
        }
        let payload = request.payload_of_request(received).ok_or(libc::EINVAL)?;
        let _turn = enter_mutation(&request.header, request.end_ns)?;
        // A queued request may outlive the provider it originally targeted.
        dvm_e2e_ready_cached(cached_info).and_then(|boot| {
            let info = select_disk(request.header.storaged_disk(), boot)?;
            if request.generation != info.generation {
                return Err(libc::EAGAIN);
            }
            // A write is never started for a requester that stopped waiting.
            reject_if_late(request.end_ns)?;
            response.value0 = request.generation;
            if request.flags == rustos_user_abi::syscall::storage_write_batch::FLAG
                || request.flags == rustos_user_abi::syscall::storage_write_batch::STAGED_FLAG
            {
                write_ordered_group_pipelined(request, info, payload, &mut response.value1)
            } else {
                let fua = u64::from(request.flags) & COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA != 0;
                block::write_with_info(
                    info,
                    request.generation,
                    request.lba,
                    request.block_count,
                    payload,
                    fua,
                    || reject_if_late(request.end_ns),
                )
                .map_err(|failure| {
                    // Error + nonzero count tells vfsd not to replay a write
                    // whose completion was lost after publication.
                    if failure.submitted {
                        response.value1 = request.payload_len as u64;
                    }
                    failure.errno
                })?;
                response.value1 = request.payload_len as u64;
                Ok(())
            }
        })
    };
    response.status = match execute() {
        Ok(()) => {
            note_dvm_request_ready();
            0
        }
        Err(errno) => {
            if errno != libc::EINVAL {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
            }
            errno
        }
    };
    send_bulk_write_reply(reply_cap, response);
}

pub(super) fn send_bulk_write_reply(reply_cap: u64, mut response: StoragedBulkWriteResponse) {
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const StoragedBulkWriteResponse) as u64,
        size_of::<StoragedBulkWriteResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: bulk write reply failed errno={}",
            -reply
        );
    }
}

pub(super) fn validate_ordered_group_geometry(info: block::BlockInfo) -> Result<u64, i32> {
    if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
        return Err(libc::EROFS);
    }
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    if sectors_per_block == 0 || !info.capacity_sectors.is_multiple_of(sectors_per_block) {
        return Err(libc::EINVAL);
    }
    Ok(info.capacity_sectors / sectors_per_block)
}

pub(super) fn parse_ordered_group<'a>(
    request: &StoragedBulkWriteRequest,
    info: block::BlockInfo,
    payload: &'a [u8],
) -> Result<impl Iterator<Item = rustos_user_abi::syscall::storage_write_batch::Run<'a>>, i32> {
    let total_blocks = validate_ordered_group_geometry(info)?;
    rustos_user_abi::syscall::storage_write_batch::parse(
        payload,
        request.block_count,
        info.logical_block_size as usize,
        total_blocks,
    )
    .ok_or(libc::EINVAL)
}

pub(super) fn write_ordered_group_pipelined(
    request: &StoragedBulkWriteRequest,
    info: block::BlockInfo,
    payload: &[u8],
    completed: &mut u64,
) -> Result<(), i32> {
    use rustos_user_abi::syscall::storage_write_batch::{self, Run};
    if request.flags == storage_write_batch::STAGED_FLAG {
        let total_blocks = validate_ordered_group_geometry(info)?;
        let stage = WRITE_STAGE
            .read()
            .ok()
            .and_then(|guard| guard.clone())
            .ok_or(libc::EAGAIN)?;
        let claim = stage.claim(request.header.subject_pid, request.lba)?;
        let parsed = storage_write_batch::parse_staged(
            payload,
            claim.as_slice(),
            request.block_count,
            info.logical_block_size as usize,
            total_blocks,
        )
        .ok_or(libc::EINVAL)?;
        let mut runs = [Run { lba: 0, blocks: 0, bytes: &[] }; storage_write_batch::MAX_RUNS];
        let mut count = 0;
        for run in parsed {
            runs[count] = run;
            count += 1;
        }
        return block::write_group_pipelined(
            info,
            request.generation,
            &runs[..count],
            completed,
            || reject_if_late(request.end_ns).is_err(),
        );
    }
    let parsed = parse_ordered_group(request, info, payload)?;
    let mut runs = [Run { lba: 0, blocks: 0, bytes: &[] }; storage_write_batch::MAX_RUNS];
    let mut count = 0;
    for run in parsed {
        runs[count] = run;
        count += 1;
    }
    block::write_group_pipelined(info, request.generation, &runs[..count], completed, || {
        reject_if_late(request.end_ns).is_err()
    })
}


pub(super) fn request_deadline(end_ns: u64) -> Result<Instant, i32> {
    if end_ns == 0 {
        // No end supplied: the class ceiling, with no clock read.
        return Ok(Instant::now() + read_engine::COMPLETION_TIMEOUT);
    }
    let now_ns = rustos_svc_runtime::syscall::monotonic_nanos();
    let ceiling_ns = read_engine::COMPLETION_TIMEOUT.as_nanos() as u64;
    let budget_ns = rustos_user_abi::timeouts::callee_budget_ns(now_ns, end_ns, ceiling_ns)
        .ok_or(libc::ETIMEDOUT)?;
    Ok(Instant::now() + Duration::from_nanos(budget_ns))
}

/// `ETIMEDOUT` when the requester that stamped `end_ns` has already stopped
/// waiting (0 supplies none). No device work is started for an abandoned request.
pub(super) fn reject_if_late(end_ns: u64) -> Result<(), i32> {
    if end_ns != 0 && rustos_svc_runtime::syscall::monotonic_nanos() >= end_ns {
        Err(libc::ETIMEDOUT)
    } else {
        Ok(())
    }
}

pub(super) fn reply_bulk_read(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    slot: &mut BulkReplySlot,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) -> Option<(u64, usize)> {
    let response = &mut *slot.response;
    response.header = request.header;
    response.status = 0;
    response.payload_len = 0;
    response.generation = request.arg0;
    response.lba = request.arg1;
    response.block_count = request.arg2;
    response.reserved0 = 0;

    let status = match validate_commercial_request(request) {
        Err(errno) => {
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=envelope op={} errno={errno}",
                request.header.op
            );
            errno
        }
        Ok(()) => match MEDIA_ADMISSION.try_read().and_then(|_turn| {
            let boot = dvm_e2e_ready_cached(cached_info)?;
            let info = select_disk(request.header.storaged_disk(), boot)?;
            require_request_generation(request, info)?;
            // The requester stops waiting at `arg3`; work for nobody is not
            // started, and a started read is bounded by that end.
            let deadline = request_deadline(request.arg3)?;
            block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                &mut response.payload,
                deadline,
            )
        }) {
            Ok(written) => {
                response.payload_len = written as u32;
                note_dvm_request_ready();
                0
            }
            Err(errno) => {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
                errno
            }
        },
    };
    response.status = status;
    // Header plus exactly the bytes read; an error reply is the header alone.
    // The slot's stale bytes past `payload_len` are never sent.
    let reply_len = response.reply_len().unwrap_or_else(|| {
        // Unreachable: the engine bounds `written` by the payload capacity.
        response.payload_len = 0;
        response.status = libc::EIO;
        STORAGED_BULK_READ_RESPONSE_HEADER_BYTES
    });
    if !block::needs_read_ahead_top_up() {
        // Fast path: fuse this reply with the next receive in one
        // `SYS_RUSTOS_IPC_REPLY_RECV_WITH_SENDER` syscall.
        return Some((reply_cap, reply_len));
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (response as *const StoragedBulkReadResponse) as u64,
        reply_len as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: bulk reply failed errno={}",
            -reply
        );
    }
    // Stream read-ahead runs after the reply so its submit syscalls overlap the
    // requester's work on its next request.
    block::service_read_ahead();
    None
}

