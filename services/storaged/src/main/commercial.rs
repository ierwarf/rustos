//! Commercial-max storage protocol dispatch, validation, and descriptors.
//!
//! - **Owner:** `storaged` owns request envelope validation, generation checks,
//!   staged-read dispatch, readiness watch replies, and capability descriptors.
//! - **Boundary:** All IPC request headers, payloads, disk selectors, and cache
//!   proofs are untrusted until validated against live proven generation.
//! - **Lifecycle:** Validate envelope and subject, verify generation/disk,
//!   dispatch to block/stage/readiness handlers, and serialize bounded replies.
//! - **Concurrency:** Lock-free `PROVEN` reads; `READ_STAGE` `RwLock` is cloned
//!   and dropped before blocking block I/O.
//! - **Failure:** Malformed payloads, wrong generations, or unsupported disks
//!   return explicit `EINVAL`/`EAGAIN`/`EOPNOTSUPP`/`ESTALE` errnos.
//! - **Forbidden:** No panicking slice conversion, no stale-generation I/O, and
//!   no forged descriptor or capability lease.
//! - **Evidence:** `storage-policy` boundary and `storage-stale-generation`.

use super::*;

pub(super) fn reply_commercial_error(reply_cap: u64, request: &CommercialMaxProtocolRequest, status: i32) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        status,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(
            std::io::stderr(),
            "storaged: reply failed op={} reply_cap={} errno={}",
            request.header.op,
            reply_cap,
            -reply
        );
    }
}

pub(super) fn reply_commercial_request(
    reply_cap: u64,
    request: &CommercialMaxProtocolRequest,
    bulk_slot: &mut BulkReplySlot,
    cached_info: &mut Option<(u64, block::BlockInfo)>,
) -> Option<(u64, usize)> {
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK {
        return reply_bulk_read(reply_cap, request, bulk_slot, cached_info);
    }
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH {
        reply_readiness_watch(reply_cap, request);
        return None;
    }
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    response.status = match validate_commercial_request(request) {
        Err(errno) => {
            let _ = writeln!(
                std::io::stderr(),
                "storaged: request rejected stage=envelope op={} errno={errno}",
                request.header.op
            );
            errno
        }
        Ok(()) => match admit_commercial_media(request).and_then(|_permit| {
            dvm_e2e_ready_cached(cached_info)
                .and_then(|info| dispatch_commercial(request, &mut response, info))
        }) {
            Ok(()) => {
                note_dvm_request_ready();
                0
            }
            Err(errno) => {
                log_dvm_request_rejection("dispatch", request.header.op, errno);
                errno
            }
        },
    };
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(std::io::stderr(), "storaged: reply failed errno={}", -reply);
    }
    if request.header.op == COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
        && block::needs_read_ahead_top_up()
    {
        // Refill read-ahead after replying so submits overlap vfsd's copy and next IPC.
        block::service_read_ahead();
    }
    None
}


pub(super) fn reply_readiness_watch(reply_cap: u64, request: &CommercialMaxProtocolRequest) {
    let mut response = CommercialMaxProtocolResponse {
        header: request.header,
        ..CommercialMaxProtocolResponse::default()
    };
    response.header.version = COMMERCIAL_MAX_PROTOCOL_ABI_VERSION;
    let shaped = request.has_valid_envelope()
        && request.header.protocol == COMMERCIAL_MAX_PROTOCOL_STORAGED
        && request.path_len == 0
        && request.payload_len == 0
        && request.arg0 != 0
        && request.arg1 == 0
        && request.arg2 == 0
        && request.arg3 == 0;
    if shaped {
        let proof = readiness_subscription::enrol(request.arg0);
        response.value0 = proof.generation;
        response.value1 = proof.sequence;
    } else {
        response.status = libc::EINVAL;
    }
    let reply = syscall3(
        SYS_RUSTOS_IPC_REPLY,
        reply_cap,
        (&response as *const CommercialMaxProtocolResponse) as u64,
        size_of::<CommercialMaxProtocolResponse>() as u64,
    );
    if reply < 0 {
        let _ = writeln!(std::io::stderr(), "storaged: readiness watch reply failed errno={}", -reply);
    }
}

/// The instant a read for a requester that stops waiting at `end_ns` must
/// finish by. `ETIMEDOUT` when that instant has already passed, so an abandoned
/// request costs no device work.

pub(super) fn dispatch_commercial(
    request: &CommercialMaxProtocolRequest,
    response: &mut CommercialMaxProtocolResponse,
    boot: block::BlockInfo,
) -> Result<(), i32> {
    let disk = request.header.storaged_disk();
    let info = if rustos_user_abi::syscall::storaged_op_selects_disk(
        request.header.protocol,
        request.header.op,
    ) {
        select_disk(disk, boot)?
    } else {
        boot
    };
    match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY | COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN => {
            let descriptors = list_descriptors(info)?;
            response.value0 = descriptors.len() as u64;
            fill_storage_descriptors(&descriptors, request.header.op, response);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT
        | COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA => {
            let descriptor = selected_root_descriptor(info)?;
            response.value0 = descriptor.id as u64;
            response.descriptor_count = 1;
            response.descriptors[0] = storage_descriptor(&descriptor, request.header.op);
            response.capability = storage_capability(&descriptor);
            response.payload_len = write_payload_struct(&descriptor, &mut response.payload);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO => {
            reject_if_late(request.arg3)?;
            if request.arg0 != 0 {
                if disk != 0 {
                    // Only the boot disk has a clean-cache proof.
                    return Err(libc::EINVAL);
                }
                // Cache revalidation is not a mount lookup. A proof cached
                // by a receive thread cannot authorize a hit after transport
                // withdrawal or quarantine, even before the watcher reacts.
                let proof_seq = PROVEN.proof_sequence();
                check_cache_read_proof(request, info, block::info)?;
                if !PROVEN.proof_holds(proof_seq, info.generation) {
                    return Err(libc::EAGAIN);
                }
                reject_if_late(request.arg3)?;
                // Same-generation reproof must not revive the old clean cache.
                response.value1 = proof_seq;
            } else {
                response.value1 = info.capacity_sectors;
            }
            response.value0 = info.generation;
            let wire = DvmBlockInfoWire {
                generation: info.generation,
                capacity_sectors: info.capacity_sectors,
                features: info.features,
                logical_block_size: info.logical_block_size,
                physical_block_size: info.physical_block_size,
                flags: info.flags,
                disk_count: info.disk_count,
            };
            response.payload_len = write_payload_struct(&wire, &mut response.payload);
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ => {
            require_request_generation(request, info)?;
            let written = block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                &mut response.payload,
                Instant::now() + read_engine::COMPLETION_TIMEOUT,
            )?;
            response.value0 = request.arg0;
            response.value1 = written as u64;
            response.payload_len = written as u32;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED => {
            if disk != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            require_request_generation(request, info)?;
            let deadline = request_deadline(request.arg3)?;
            let stage_gen = u64::from_le_bytes(
                request.payload[0..8]
                    .try_into()
                    .map_err(|_| libc::EINVAL)?,
            );
            let stage_offset = usize::try_from(u64::from_le_bytes(
                request.payload[8..16]
                    .try_into()
                    .map_err(|_| libc::EINVAL)?,
            ))
            .map_err(|_| libc::EINVAL)?;
            let byte_len = request
                .arg2
                .checked_mul(info.logical_block_size as u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(libc::EINVAL)?;
            let stage = READ_STAGE
                .read()
                .ok()
                .and_then(|guard| guard.clone())
                .ok_or(libc::EAGAIN)?;
            if stage.generation != stage_gen {
                return Err(libc::EAGAIN);
            }
            let mut slot_guard = stage.try_claim_slot(stage_offset, byte_len)?;
            let written = block::read_into_with_info(
                info,
                request.arg0,
                request.arg1,
                request.arg2,
                slot_guard.as_mut_slice(),
                deadline,
            )?;
            // ORDERING: Release publishes staged slot bytes before replying with
            // the completed read count to the client holding the mapping.
            core::sync::atomic::fence(Ordering::Release);
            response.value0 = request.arg0;
            response.value1 = written as u64;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE => {
            require_request_generation(request, info)?;
            if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
                return Err(libc::EROFS);
            }
            let payload = request
                .payload
                .get(..request.payload_len as usize)
                .ok_or(libc::EINVAL)?;
            let fua = request.arg3 & COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA != 0;
            block::write_with_info(info, request.arg0, request.arg1, request.arg2, payload, fua, || Ok(()))
                .map_err(|failure| failure.errno)?;
            response.value0 = request.arg0;
            response.value1 = request.payload_len as u64;
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH => {
            require_request_generation(request, info)?;
            let deadline = request_deadline(request.arg3)?;
            block::flush_with_info_before(info, request.arg0, deadline)?;
            response.value0 = request.arg0;
            Ok(())
        }
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn check_cache_read_proof(
    request: &CommercialMaxProtocolRequest,
    proven: block::BlockInfo,
    live: impl FnOnce() -> Result<block::BlockInfo, i32>,
) -> Result<(), i32> {
    require_request_generation(request, proven)?;
    if live()? != proven {
        return Err(libc::EAGAIN);
    }
    Ok(())
}

pub(super) fn require_request_generation(
    request: &CommercialMaxProtocolRequest,
    info: block::BlockInfo,
) -> Result<(), i32> {
    if request.arg0 == info.generation {
        Ok(())
    } else {
        Err(libc::EAGAIN)
    }
}

pub(super) fn selected_root_descriptor(info: block::BlockInfo) -> Result<StorageBlockDescriptorWire, i32> {
    list_descriptors(info).map(|[descriptor]| descriptor)
}

pub(super) fn list_descriptors(info: block::BlockInfo) -> Result<[StorageBlockDescriptorWire; 1], i32> {
    let sectors_per_block = u64::from(info.logical_block_size / 512);
    if sectors_per_block == 0 || !info.capacity_sectors.is_multiple_of(sectors_per_block) {
        return Err(libc::EIO);
    }
    let path = b"/dev/dvm-block0";
    let mut descriptor = StorageBlockDescriptorWire {
        id: 1,
        transport: STORAGE_TRANSPORT_DVM_BLOCK,
        flags: if info.flags & rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY != 0 {
            STORAGE_FLAG_READONLY
        } else {
            0
        },
        logical_block_size: info.logical_block_size,
        start_block: 0,
        block_count: info.capacity_sectors / sectors_per_block,
        path_len: path.len() as u32,
        reserved0: 0,
        ..StorageBlockDescriptorWire::default()
    };
    descriptor.path[..path.len()].copy_from_slice(path);
    Ok([descriptor])
}

pub(super) fn validate_commercial_request(request: &CommercialMaxProtocolRequest) -> Result<(), i32> {
    if !request.has_valid_envelope() || request.header.protocol != COMMERCIAL_MAX_PROTOCOL_STORAGED
    {
        return Err(libc::EINVAL);
    }
    match request.header.op {
        COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY
        | COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN
        | COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT
        | COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 == 0
                && request.arg1 == 0
                && request.arg2 == 0
                && request.arg3 == 0 =>
        {
            Ok(())
        }
        // INFO arg0=0 discovers a mount; nonzero revalidates that exact
        // live generation. arg3 is the requester's existing deadline.
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg1 == 0
                && request.arg2 == 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg2 != 0
                && request.arg3 == 0 =>
        {
            Ok(())
        }
        // `arg3` is the `CLOCK_MONOTONIC` instant at which the requester stops
        // waiting, or 0 for a requester that supplies none.
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg2 != 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED
            if request.path_len == 0
                && request.payload_len == 16
                && request.arg0 != 0
                && request.arg2 != 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE
            if request.path_len == 0
                && request.payload_len != 0
                && request.arg0 != 0
                && request.arg2 != 0
                && request.arg3 & !COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA == 0 =>
        {
            Ok(())
        }
        COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH
            if request.path_len == 0
                && request.payload_len == 0
                && request.arg0 != 0
                && request.arg1 == 0
                && request.arg2 == 0 =>
        {
            Ok(())
        }
        _ => Err(libc::EINVAL),
    }
}

pub(super) fn fill_storage_descriptors(
    descriptors: &[StorageBlockDescriptorWire],
    op: u16,
    response: &mut CommercialMaxProtocolResponse,
) {
    let count = descriptors
        .len()
        .min(COMMERCIAL_MAX_PROTOCOL_MAX_DESCRIPTORS);
    response.descriptor_count = count as u16;
    for (index, descriptor) in descriptors.iter().take(count).enumerate() {
        response.descriptors[index] = storage_descriptor(descriptor, op);
    }
}

pub(super) fn storage_descriptor(
    descriptor: &StorageBlockDescriptorWire,
    op: u16,
) -> CommercialMaxProtocolDescriptorWire {
    let mut wire = CommercialMaxProtocolDescriptorWire {
        protocol: COMMERCIAL_MAX_PROTOCOL_STORAGED,
        op,
        flags: descriptor.flags,
        service_id: descriptor.id as u64,
        value0: descriptor.block_count,
        value1: descriptor.start_block,
        ..CommercialMaxProtocolDescriptorWire::default()
    };
    let name_len = (descriptor.path_len as usize)
        .min(descriptor.path.len())
        .min(wire.name.len());
    wire.name_len = name_len as u16;
    wire.name[..name_len].copy_from_slice(&descriptor.path[..name_len]);
    wire
}

pub(super) fn storage_capability(descriptor: &StorageBlockDescriptorWire) -> CommercialMaxCapabilityLeaseWire {
    let mut wire = CommercialMaxCapabilityLeaseWire {
        lease_id: descriptor.id as u64,
        service_id: IPC_SERVICE_STORAGED,
        generation: descriptor.id as u64,
        ..CommercialMaxCapabilityLeaseWire::default()
    };
    let label_len = (descriptor.path_len as usize)
        .min(descriptor.path.len())
        .min(wire.label.len());
    wire.label_len = label_len as u16;
    wire.label[..label_len].copy_from_slice(&descriptor.path[..label_len]);
    wire
}

pub(super) fn write_payload_struct<T>(value: &T, dest: &mut [u8]) -> u32 {
    // SAFETY: `value` is a live `&T` viewed for exactly `size_of::<T>()` bytes
    // and copied immediately; callers pass padding-free `repr(C)` wire structs.
    let bytes = unsafe { slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
    let count = bytes.len().min(dest.len());
    dest[..count].copy_from_slice(&bytes[..count]);
    count as u32
}

