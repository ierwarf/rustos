use super::{
    DVM_BLOCK_APERTURE_BYTES, DVM_BLOCK_FEATURE_DISCARD, DVM_BLOCK_FEATURE_FLUSH,
    DVM_BLOCK_FEATURE_FUA, DVM_BLOCK_FEATURE_WRITE_ZEROES, DVM_BLOCK_FEATURE_WRITEBACK,
    DVM_BLOCK_FLAG_DVM_READY, DVM_BLOCK_FLAG_RUSTOS_READY, DVM_BLOCK_REQUEST_FLAG_FUA,
    DVM_BLOCK_DISK_RECORD_BYTES, DVM_BLOCK_DISK_TABLE_OFFSET, DVM_BLOCK_FLAG_READ_ONLY,
    DVM_BLOCK_HEADER_BYTES, DVM_BLOCK_MAX_EXTRA_DISKS, DVM_BLOCK_USED_BYTES, DvmBlockCompletion, DvmBlockDisk, DvmBlockCompletionStatus, DvmBlockHeader,
    DvmBlockOperation, DvmBlockRequest,
};

fn ready_header() -> DvmBlockHeader {
    let mut header = DvmBlockHeader::new(
        7,
        1024 * 1024,
        4096,
        4096,
        DVM_BLOCK_FEATURE_FLUSH
            | DVM_BLOCK_FEATURE_DISCARD
            | DVM_BLOCK_FEATURE_WRITE_ZEROES
            | DVM_BLOCK_FEATURE_FUA
            | DVM_BLOCK_FEATURE_WRITEBACK,
    )
    .with_epoch_signature([0x5a; 64]);
    header.flags |= DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;
    header
}

#[test]
fn block_header_is_fixed_bounded_and_reserved_zero() {
    let header = ready_header();
    assert!(DVM_BLOCK_APERTURE_BYTES.is_power_of_two());
    const {
        assert!(DVM_BLOCK_USED_BYTES <= DVM_BLOCK_APERTURE_BYTES);
    }
    assert!(header.is_valid());
    assert_eq!(DvmBlockHeader::decode(&header.encode()), Some(header));

    let mut unknown_feature = header;
    unknown_feature.features |= 1 << 63;
    assert!(!unknown_feature.is_valid());

    let mut overrun = header;
    overrun.request_producer = 65;
    assert!(!overrun.is_valid());

    let mut reserved = header.encode();
    reserved[168] = 1;
    assert!(DvmBlockHeader::decode(&reserved).is_none());

    let mut unsigned = header;
    unsigned.epoch_signature = [0; 64];
    assert!(!unsigned.is_valid());
}

#[test]
fn block_requests_are_address_free_epoch_bound_and_range_checked() {
    let header = ready_header();
    let request = DvmBlockRequest {
        generation: header.generation,
        request_id: 1,
        operation_id: 9,
        operation: DvmBlockOperation::Write,
        flags: DVM_BLOCK_REQUEST_FLAG_FUA,
        data_slot: 3, disk: 0,
        sector: 8,
        data_len: 4096,
    };
    assert!(request.is_valid_for(header));
    assert_eq!(DvmBlockRequest::decode(&request.encode()), Some(request));

    let mut stale = request;
    stale.generation -= 1;
    assert!(!stale.is_valid_for(header));

    let mut misaligned = request;
    misaligned.sector = 1;
    assert!(!misaligned.is_valid_for(header));

    let mut outside = request;
    outside.sector = header.capacity_sectors;
    assert!(!outside.is_valid_for(header));

    let flush = DvmBlockRequest {
        generation: header.generation,
        request_id: 2,
        operation_id: 10,
        operation: DvmBlockOperation::Flush,
        flags: 0,
        data_slot: 7, disk: 0,
        sector: 0,
        data_len: 0,
    };
    assert!(flush.is_valid_for(header));
}

#[test]
fn block_completion_binds_request_and_explicit_durability() {
    let header = ready_header();
    let write = DvmBlockRequest {
        generation: header.generation,
        request_id: 3,
        operation_id: 11,
        operation: DvmBlockOperation::Write,
        flags: DVM_BLOCK_REQUEST_FLAG_FUA,
        data_slot: 4, disk: 0,
        sector: 16,
        data_len: 4096,
    };
    let completion = DvmBlockCompletion {
        generation: header.generation,
        request_id: write.request_id,
        operation_id: write.operation_id,
        status: DvmBlockCompletionStatus::Success,
        data_slot: write.data_slot,
        completed_bytes: write.data_len,
        durable_through_operation_id: write.operation_id,
    };
    assert!(completion.is_valid_for(header, write));
    assert_eq!(
        DvmBlockCompletion::decode(&completion.encode()),
        Some(completion)
    );

    let mut fabricated_stability = completion;
    fabricated_stability.durable_through_operation_id = 0;
    assert!(!fabricated_stability.is_valid_for(header, write));

    let mut foreign = completion;
    foreign.request_id += 1;
    assert!(!foreign.is_valid_for(header, write));
}

fn extra_disk(capacity_sectors: u64, read_only: bool) -> DvmBlockDisk {
    DvmBlockDisk::new(capacity_sectors, 512, 4096, DVM_BLOCK_FEATURE_FLUSH, read_only)
        .with_signature([0x33; 64])
}

#[test]
fn disk_records_roundtrip_and_reject_unsigned_reserved_or_unknown_bits() {
    let disk = extra_disk(2048, true);
    assert!(disk.is_valid());
    assert_eq!(DvmBlockDisk::decode(&disk.encode()), Some(disk));

    let mut unsigned = disk;
    unsigned.signature = [0; 64];
    assert!(!unsigned.is_valid());

    let mut reserved = disk.encode();
    reserved[28] = 1;
    assert!(DvmBlockDisk::decode(&reserved).is_none());
    let mut tail = disk.encode();
    tail[96] = 1;
    assert!(DvmBlockDisk::decode(&tail).is_none());

    let mut flags = disk;
    flags.flags |= 1 << 5;
    assert!(!flags.is_valid());
    let mut no_flush = disk;
    no_flush.features = 0;
    assert!(!no_flush.is_valid());
}

#[test]
fn disk_signature_binds_generation_index_and_geometry() {
    let disk = extra_disk(2048, false);
    let base = disk.signing_bytes(7, 1);
    assert_ne!(base, disk.signing_bytes(8, 1), "replay into another epoch");
    assert_ne!(base, disk.signing_bytes(7, 2), "replay into another slot");
    assert_ne!(base, extra_disk(4096, false).signing_bytes(7, 1));
    assert_ne!(base, extra_disk(2048, true).signing_bytes(7, 1));
}

#[test]
fn header_signature_binds_the_disk_count() {
    let one = ready_header();
    let two = one.with_extra_disks(1);
    assert_ne!(one.epoch_signing_bytes(), two.epoch_signing_bytes());
    assert_eq!(DvmBlockHeader::decode(&two.encode()), Some(two));
    assert!(!one.with_extra_disks(DVM_BLOCK_MAX_EXTRA_DISKS + 1).is_valid());
    const {
        assert!(
            DVM_BLOCK_DISK_TABLE_OFFSET + DVM_BLOCK_MAX_EXTRA_DISKS as usize
                * DVM_BLOCK_DISK_RECORD_BYTES
                <= DVM_BLOCK_HEADER_BYTES as usize
        );
    }
}

#[test]
fn requests_are_checked_against_the_geometry_of_the_disk_they_name() {
    let header = ready_header().with_extra_disks(2);
    let small_ro = extra_disk(8, true);
    let big = extra_disk(1 << 20, false);
    let disks = [small_ro, big];
    assert_eq!(header.disk_count(), 3);
    assert!(header.disk_view(&disks, 3).is_none(), "no disk 3");
    assert!(header.disk_view(&disks[..1], 1).is_none(), "table length must match");

    let view1 = header.disk_view(&disks, 1).unwrap();
    assert_eq!(view1.capacity_sectors, 8);
    assert_ne!(view1.flags & DVM_BLOCK_FLAG_READ_ONLY, 0);
    assert_eq!(view1.generation, header.generation);
    let view2 = header.disk_view(&disks, 2).unwrap();
    assert_eq!(view2.flags & DVM_BLOCK_FLAG_READ_ONLY, 0);

    let read = |disk, sector| DvmBlockRequest {
        generation: header.generation,
        request_id: 1,
        operation_id: 0,
        operation: DvmBlockOperation::Read,
        flags: 0,
        data_slot: 0,
        disk,
        sector,
        data_len: 512,
    };
    assert!(read(1, 7).is_valid_for(view1));
    assert!(!read(1, 8).is_valid_for(view1), "past the small disk");
    assert!(read(2, 8).is_valid_for(view2), "same sector exists on the big disk");

    let write = DvmBlockRequest {
        operation_id: 3,
        operation: DvmBlockOperation::Write,
        ..read(1, 0)
    };
    assert!(!write.is_valid_for(view1), "disk 1 is read-only");
    assert!(DvmBlockRequest { disk: 2, ..write }.is_valid_for(view2));

    assert!(!read(3, 0).is_valid_for(view2), "disk index outside the table");
    let disk0 = header.disk_view(&disks, 0).unwrap();
    assert!(DvmBlockRequest { data_len: 4096, ..read(0, 8) }.is_valid_for(disk0));
    assert!(!read(0, 8).is_valid_for(disk0), "disk 0 has 4 KiB blocks");
    assert_eq!(DvmBlockRequest::decode(&read(2, 5).encode()), Some(read(2, 5)));
}
