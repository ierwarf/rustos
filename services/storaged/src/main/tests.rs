    use super::*;
    use proven_block::e2e_generation_matches;

    fn request(op: u16) -> CommercialMaxProtocolRequest {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_STORAGED;
        request.header.op = op;
        request
    }

    #[test]
    fn commercial_storage_operations_reject_unconsumed_fields() {
        let mut inventory = request(COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY);
        assert_eq!(validate_commercial_request(&inventory), Ok(()));
        inventory.path_len = 1;
        inventory.path[0] = b'x';
        assert_eq!(validate_commercial_request(&inventory), Err(libc::EINVAL));

        let mut info = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
        info.arg0 = 1;
        assert_eq!(validate_commercial_request(&info), Ok(()));
        info.arg1 = 1;
        assert_eq!(validate_commercial_request(&info), Err(libc::EINVAL));

        let mut bulk = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK);
        bulk.arg0 = 7;
        bulk.arg1 = 11;
        bulk.arg2 = 15;
        assert_eq!(validate_commercial_request(&bulk), Ok(()));
        bulk.payload_len = 1;
        assert_eq!(validate_commercial_request(&bulk), Err(libc::EINVAL));
    }

    #[test]
    fn read_cache_proof_requires_current_unquarantined_geometry() {
        let mut guard = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO);
        guard.arg0 = 7;
        let info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7, capacity_sectors: 1024, logical_block_size: 512,
            physical_block_size: 512, features: 0, flags: 0,
        };
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(info)), Ok(()));
        assert_eq!(check_cache_read_proof(&guard, info, || Err(libc::EIO)), Err(libc::EIO));
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(block::BlockInfo { generation: 8, ..info })), Err(libc::EAGAIN));
        assert_eq!(check_cache_read_proof(&guard, info, || Ok(block::BlockInfo { capacity_sectors: 512, ..info })), Err(libc::EAGAIN));
        guard.arg0 = 8;
        assert_eq!(check_cache_read_proof(&guard, info, || panic!("stale guard must not query live state")), Err(libc::EAGAIN));
    }

    // Exercise the real wire parser against a recording writer. Production
    // fan-out and ticket retirement instead belong to block::write_group_pipelined.
    fn write_ordered_group_fixture(
        request: &StoragedBulkWriteRequest,
        info: block::BlockInfo,
        payload: &[u8],
        completed: &mut u64,
        mut write: impl FnMut(rustos_user_abi::syscall::storage_write_batch::Run<'_>) -> Result<(), i32>,
    ) -> Result<(), i32> {
        let runs = parse_ordered_group(request, info, payload)?;
        for run in runs {
            reject_if_late(request.end_ns)?;
            write(run)?;
            *completed += 1;
        }
        Ok(())
    }

    #[test]
    fn grouped_write_validates_the_whole_plan_and_confirms_only_the_prefix() {
        use rustos_user_abi::syscall::storage_write_batch;
        let mut request = StoragedBulkWriteRequest::default();
        request.generation = 8;
        request.block_count = 3;
        request.flags = storage_write_batch::FLAG;
        let mut data = Vec::new();
        for lba in [2, 4, 6] {
            data.extend_from_slice(&storage_write_batch::header(lba, 1));
            data.extend_from_slice(&[lba as u8; 512]);
        }
        request.payload_len = data.len() as u32;
        assert!(request.has_valid_shape());
        let info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 8, capacity_sectors: 8, logical_block_size: 512,
            physical_block_size: 512, features: 0, flags: 0,
        };
        let mut completed = 0;
        let mut touched = Vec::new();
        assert_eq!(write_ordered_group_fixture(&request, info, &data, &mut completed, |run| {
            touched.push(run.lba);
            if run.lba == 4 { Err(libc::EIO) } else { Ok(()) }
        }), Err(libc::EIO));
        assert_eq!(completed, 1);
        assert_eq!(touched, [2, 4]);
        let mut rejected = 0;
        assert_eq!(write_ordered_group_fixture(&request, info, &data[..data.len() - 1], &mut rejected, |_| {
            panic!("a malformed third run must refuse before the first write")
        }), Err(libc::EINVAL));
        assert_eq!(rejected, 0);
    }

    #[test]
    fn bulk_read_reuses_read_authority_instead_of_minting_a_new_right() {
        // Authority is the service's single typed capability; an op carries no
        // right of its own. The bulk variant is therefore the same request
        // class as a plain read: identical admission and refusal, except that
        // `arg3` is the requester's end instant on the bulk form and must stay
        // zero on the plain form.
        for (arg0, arg2, payload_len) in [(7, 15, 0), (0, 15, 0), (7, 0, 0), (7, 15, 1)] {
            let shape = |op| {
                let mut r = request(op);
                r.arg0 = arg0;
                r.arg1 = 11;
                r.arg2 = arg2;
                r.payload_len = payload_len;
                validate_commercial_request(&r)
            };
            assert_eq!(
                shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK),
                shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ)
            );
        }
    }

    #[test]
    fn info_and_flush_carry_a_requester_end_and_late_requests_are_refused() {
        let shape = |op, arg0, arg3| {
            let mut r = request(op);
            r.arg0 = arg0;
            r.arg3 = arg3;
            validate_commercial_request(&r)
        };
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO, 0, 0), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO, 0, 123_456), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH, 7, 123_456), Ok(()));
        assert_eq!(reject_if_late(0), Ok(()), "no end supplied is not late");
        assert_eq!(
            reject_if_late(rustos_svc_runtime::syscall::monotonic_nanos()),
            Err(libc::ETIMEDOUT),
            "an end that has passed refuses before any device work"
        );
        assert_eq!(
            reject_if_late(rustos_svc_runtime::syscall::monotonic_nanos() + 60_000_000_000),
            Ok(())
        );
    }

    #[test]
    fn only_the_bulk_read_carries_a_requester_end_in_arg3() {
        let shape = |op, arg3| {
            let mut r = request(op);
            r.arg0 = 7;
            r.arg1 = 11;
            r.arg2 = 15;
            r.arg3 = arg3;
            validate_commercial_request(&r)
        };
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK, 0), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_BULK, 123_456), Ok(()));
        assert_eq!(shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ, 0), Ok(()));
        assert_eq!(
            shape(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ, 1),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn a_request_without_an_end_gets_the_ceiling_and_never_reads_the_clock() {
        let deadline = request_deadline(0).expect("no end is admitted");
        let budget = deadline.saturating_duration_since(Instant::now());
        assert!(budget <= read_engine::COMPLETION_TIMEOUT);
        assert!(budget > read_engine::COMPLETION_TIMEOUT / 2);
    }

    #[test]
    fn dvm_block_e2e_marker_names_the_complete_authority_path() {
        assert_eq!(
            dvm_block_e2e_marker(7),
            "storaged: dvm-block e2e media barrier completed generation=7 \
             path=vfs-policy->block-broker->shared-ring->linux-dvm->media-barrier"
        );
    }

    #[test]
    fn storage_requests_require_the_exact_proven_generation() {
        assert!(e2e_generation_matches(7, 7));
        assert!(!e2e_generation_matches(0, 7));
        assert!(!e2e_generation_matches(7, 8));
    }

    fn block_info_sample() -> block::BlockInfo {
        block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 11,
            capacity_sectors: 4096,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        }
    }

    #[test]
    fn readiness_failure_invalidates_local_and_published_proof() {
        let published = proven_block::ProvenCell::<block::BlockInfo>::new();
        published.publish(block::BlockInfo { generation: 7, ..block_info_sample() });
        assert_eq!(published.ready_generation(), 7);
        let mut proven = 7;
        invalidate_dvm_readiness(&published, &mut proven);
        assert_eq!(published.ready_generation(), 0);
        // The next observation of generation 7 must take the barrier branch.
        assert_ne!(proven, 7);
    }

    #[test]
    fn stale_io_generation_is_rejected_before_a_dvm_submission() {
        let mut read = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ);
        read.arg0 = 7;
        let live = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 8,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };
        assert_eq!(require_request_generation(&read, live), Err(libc::EAGAIN));
        read.arg0 = live.generation;
        assert_eq!(require_request_generation(&read, live), Ok(()));
    }

    #[test]
    fn only_expected_readiness_absence_is_rate_limited() {
        assert!(transient_dvm_not_ready(libc::EAGAIN));
        assert!(transient_dvm_not_ready(libc::ENODEV));
        assert!(transient_dvm_not_ready(libc::ENOSYS));
        assert!(!transient_dvm_not_ready(libc::EIO));
        assert!(!transient_dvm_not_ready(libc::EACCES));
        assert_ne!(readiness_errno_witness(libc::ENODEV), 0);
        assert_eq!(
            readiness_errno_witness(libc::ENODEV),
            readiness_errno_witness(libc::ENODEV)
        );
        assert_ne!(
            readiness_errno_witness(libc::ENODEV),
            readiness_errno_witness(libc::EIO)
        );
    }

    #[test]
    fn commercial_controls_need_no_media_turn_under_saturation() {
        // The real request classifier used by the receive/reply thread must
        // not compete for saturated read or mutation execution permits.
        let reads: Vec<_> = (0..admission::READ_LIMIT)
            .map(|_| MEDIA_ADMISSION.try_read().unwrap())
            .collect();
        let mut write = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write.arg0 = 21;
        write.arg1 = 1024;
        write.arg2 = 1;
        write.payload_len = 512;
        validate_commercial_request(&write).unwrap();
        let first = admit_commercial_media(&write).unwrap();
        // Another partition/LBA and even a different requested generation
        // must not bypass the write; a flush on a different disk can run.
        write.arg0 = 22;
        write.arg1 += write.arg2; // adjacent non-overlapping LBA, same ordering domain
        assert!(matches!(admit_commercial_media(&write), Err(libc::EAGAIN)));
        let mut flush = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH);
        flush.header.set_storaged_disk(1);
        flush.arg0 = 21;
        validate_commercial_request(&flush).unwrap();
        let second = admit_commercial_media(&flush).unwrap();
        let mut bulk = StoragedBulkWriteRequest::default();
        bulk.header.set_storaged_disk(1);
        bulk.generation = 21;
        bulk.block_count = 1;
        bulk.payload_len = 512;
        assert!(bulk.has_valid_shape());
        assert!(matches!(enter_mutation(&bulk.header, bulk.end_ns), Err(libc::EAGAIN)));
        let third = MEDIA_ADMISSION.mutation(2, None).unwrap();
        let fourth = MEDIA_ADMISSION.mutation(3, None).unwrap();
        for op in [
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_INFO,
            COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY,
            COMMERCIAL_MAX_STORAGED_OP_PARTITION_SCAN,
            COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT,
            COMMERCIAL_MAX_STORAGED_OP_VOLUME_METADATA,
            COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH,
            COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE,
            COMMERCIAL_MAX_STORAGED_OP_REGISTER_READ_STAGE,
        ] {
            assert!(admit_commercial_media(&request(op)).is_ok());
        }
        for op in [
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_READ_STAGED,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE,
            COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_FLUSH,
        ] {
            assert!(matches!(admit_commercial_media(&request(op)), Err(libc::EAGAIN)));
        }
        drop(reads);
        drop((first, second, third, fourth));
        let mut fua = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        fua.arg3 = COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA;
        assert!(admit_commercial_media(&fua).is_ok(), "FUA is not a deadline");
    }

    #[test]
    fn read_stage_slots_enforce_disjoint_bounds_and_exclusive_claims() {
        let mut backing = vec![0_u8; STORAGED_READ_STAGE_BYTES];
        let mapping = ReadStageMapping {
            base: backing.as_mut_ptr(),
            len: backing.len(),
            generation: 1,
            slot_busy: [const { AtomicBool::new(false) }; STORAGED_READ_STAGE_SLOTS],
        };
        assert_eq!(
            mapping.try_claim_slot(0, 0).err(),
            Some(libc::EINVAL),
            "zero-length staged read must be rejected"
        );
        assert_eq!(
            mapping.try_claim_slot(4096, 4096).err(),
            Some(libc::EINVAL),
            "unaligned slot offset must be rejected"
        );
        assert_eq!(
            mapping
                .try_claim_slot(0, STORAGED_READ_STAGE_SLOT_BYTES + 1)
                .err(),
            Some(libc::EINVAL),
            "read crossing slot boundary must be rejected"
        );
        assert_eq!(
            mapping.try_claim_slot(STORAGED_READ_STAGE_BYTES, 4096).err(),
            Some(libc::EINVAL),
            "out-of-range slot index must be rejected"
        );

        let mut s0 = mapping
            .try_claim_slot(0, STORAGED_READ_STAGE_SLOT_BYTES)
            .expect("slot 0 claimed");
        assert_eq!(
            mapping.try_claim_slot(0, 4096).err(),
            Some(libc::EBUSY),
            "double claim of slot 0 must fail with EBUSY"
        );
        let mut s1 = mapping
            .try_claim_slot(STORAGED_READ_STAGE_SLOT_BYTES, STORAGED_READ_STAGE_SLOT_BYTES)
            .expect("slot 1 claimed concurrently with slot 0");
        s0.as_mut_slice()[0] = 0xAA;
        s1.as_mut_slice()[0] = 0x55;
        drop(s0);
        let s0_again = mapping
            .try_claim_slot(0, 4096)
            .expect("slot 0 reusable after drop");
        drop(s0_again);
        drop(s1);
        // Prevent Drop from calling munmap on the Vec-backed test buffer.
        let mut mapping = mapping;
        mapping.base = std::ptr::null_mut();
        assert_eq!(backing[0], 0xAA);
        assert_eq!(backing[STORAGED_READ_STAGE_SLOT_BYTES], 0x55);
    }

    #[test]
    fn read_only_device_rejects_write_dispatch_with_erofs_and_marks_descriptor_readonly() {
        let ro_info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: rustos_user_abi::syscall::BLOCK_BROKER_INFO_FLAG_READ_ONLY,
        };

        let descriptors = list_descriptors(ro_info).expect("ro descriptors");
        assert_eq!(descriptors.len(), 1);
        assert_ne!(descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let root = selected_root_descriptor(ro_info).expect("ro root descriptor");
        assert_ne!(root.flags & STORAGE_FLAG_READONLY, 0);

        let mut inv_resp = CommercialMaxProtocolResponse::default();
        dispatch_commercial(
            &request(COMMERCIAL_MAX_STORAGED_OP_BLOCK_INVENTORY),
            &mut inv_resp,
            ro_info,
        )
        .expect("inventory succeeds on ro device");
        assert_eq!(inv_resp.descriptor_count, 1);
        assert_ne!(inv_resp.descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let mut write_req = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write_req.arg0 = ro_info.generation;
        write_req.arg1 = 0;
        write_req.arg2 = 1;
        write_req.payload_len = 512;
        assert_eq!(validate_commercial_request(&write_req), Ok(()));

        let mut write_resp = CommercialMaxProtocolResponse::default();
        assert_eq!(
            dispatch_commercial(&write_req, &mut write_resp, ro_info),
            Err(libc::EROFS)
        );
    }

    #[test]
    fn proven_block_info_cache_tracks_sequence_and_invalidates_cleanly() {
        let sample = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 11,
            capacity_sectors: 4096,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };
        PROVEN.publish(sample);

        let mut cache = None;
        assert_eq!(dvm_e2e_ready_cached(&mut cache), Ok(sample));
        assert!(cache.is_some());
        // Second call serves directly from the thread-local cache.
        assert_eq!(dvm_e2e_ready_cached(&mut cache), Ok(sample));

        let mut proven = sample.generation;
        invalidate_dvm_readiness(&PROVEN, &mut proven);
        assert_eq!(proven, 0);
        // After invalidation the stale local cache entry must never be returned.
        let seq1 = PROVEN.proof_sequence();
        assert_ne!(cache.unwrap().0, seq1);
        assert_eq!(PROVEN.ready_generation(), 0);
    }

    #[test]
    fn writable_device_omits_readonly_flag_and_permits_write_validation() {
        let rw_info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 7,
            capacity_sectors: 1024,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };

        let descriptors = list_descriptors(rw_info).expect("rw descriptors");
        assert_eq!(descriptors.len(), 1);
        assert_eq!(descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let root = selected_root_descriptor(rw_info).expect("rw root descriptor");
        assert_eq!(root.flags & STORAGE_FLAG_READONLY, 0);

        let mut root_resp = CommercialMaxProtocolResponse::default();
        dispatch_commercial(
            &request(COMMERCIAL_MAX_STORAGED_OP_ROOT_VOLUME_SELECT),
            &mut root_resp,
            rw_info,
        )
        .expect("root select succeeds on rw device");
        assert_eq!(root_resp.descriptor_count, 1);
        assert_eq!(root_resp.descriptors[0].flags & STORAGE_FLAG_READONLY, 0);

        let mut write_req = request(COMMERCIAL_MAX_STORAGED_OP_DVM_BLOCK_WRITE);
        write_req.arg0 = rw_info.generation;
        write_req.arg1 = 0;
        write_req.arg2 = 2;
        write_req.arg3 = COMMERCIAL_MAX_STORAGED_BLOCK_FLAG_FUA;
        write_req.payload_len = 1024;
        assert_eq!(validate_commercial_request(&write_req), Ok(()));
    }

    #[test]
    fn write_stage_registration_validates_request_and_memfd_seals() {
        let mut req = request(COMMERCIAL_MAX_STORAGED_OP_REGISTER_WRITE_STAGE);
        req.arg0 = STORAGED_WRITE_STAGE_BYTES as u64;
        assert_eq!(validate_register_write_stage_request(&req), Ok(()));
        req.arg0 = 4096;
        assert_eq!(validate_register_write_stage_request(&req), Err(libc::EINVAL));
        req.arg0 = STORAGED_WRITE_STAGE_BYTES as u64;
        req.arg1 = 1;
        assert_eq!(validate_register_write_stage_request(&req), Err(libc::EINVAL));

        // Create a real Linux memfd without shrink+grow seals -> rejected (and closed cleanly).
        let unsealed = unsafe {
            libc::memfd_create(
                b"test-unsealed\0".as_ptr().cast(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(unsealed >= 0);
        assert_eq!(unsafe { libc::ftruncate(unsealed, STORAGED_WRITE_STAGE_BYTES as i64) }, 0);
        req.arg1 = 0;
        assert_eq!(admit_write_stage(&req, Some(unsealed)), Err(libc::EINVAL));

        // Properly size-sealed memfd succeeds and installs WRITE_STAGE.
        let sealed = unsafe {
            libc::memfd_create(
                b"test-sealed\0".as_ptr().cast(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
        assert!(sealed >= 0);
        assert_eq!(unsafe { libc::ftruncate(sealed, STORAGED_WRITE_STAGE_BYTES as i64) }, 0);
        assert_eq!(
            unsafe { libc::fcntl(sealed, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL) },
            0
        );
        let (gen, size) = admit_write_stage(&req, Some(sealed)).expect("admit sealed stage");
        assert!(gen > 0);
        assert_eq!(size, STORAGED_WRITE_STAGE_BYTES);
        let stage = WRITE_STAGE.read().unwrap().clone().unwrap();
        let pid = req.header.subject_pid;
        assert!(matches!(stage.claim(pid + 1, gen), Err(libc::EAGAIN)));
        assert!(matches!(stage.claim(pid, gen + 1), Err(libc::EAGAIN)));
        let claim = stage.claim(pid, gen).unwrap();
        assert!(matches!(stage.claim(pid, gen), Err(libc::EBUSY)));
        // Replacing the registration never waits on an old disk's I/O or
        // unmaps the data still borrowed by that receiver.
        *WRITE_STAGE.try_write().unwrap() = None;
        assert_eq!(claim.as_slice()[size - 1], 0);
        drop(claim);
        assert!(stage.claim(pid, gen).is_ok());
    }

    #[test]
    fn ordered_group_and_staged_parsers_reject_malformed_and_overflow_inputs() {
        use rustos_user_abi::syscall::storage_write_batch;
        let info = block::BlockInfo {
            disk: 0,
            disk_count: 1,
            generation: 8,
            capacity_sectors: 64,
            logical_block_size: 512,
            physical_block_size: 512,
            features: 0,
            flags: 0,
        };
        let mut req = StoragedBulkWriteRequest::default();
        req.generation = 8;
        req.flags = storage_write_batch::FLAG;
        req.block_count = 2;
        for bad_count in [0, 1, storage_write_batch::MAX_RUNS as u64 + 1, u64::MAX] {
            req.block_count = bad_count;
            assert!(parse_ordered_group(&req, info, &[]).is_err());
        }
        req.block_count = 2;
        let bad_block_info = block::BlockInfo { logical_block_size: 1000, ..info };
        assert!(parse_ordered_group(&req, bad_block_info, &[]).is_err());

        // Overflowing lba + blocks, blocks == 0, unsorted runs, and huge stage offsets.
        let mut frame = Vec::new();
        frame.extend_from_slice(&storage_write_batch::header(u64::MAX - 1, 2));
        frame.extend_from_slice(&[0_u8; 512]);
        frame.extend_from_slice(&storage_write_batch::header(0, 1));
        frame.extend_from_slice(&[0_u8; 512]);
        assert!(parse_ordered_group(&req, info, &frame).is_err());

        let mut zero_blocks = Vec::new();
        zero_blocks.extend_from_slice(&storage_write_batch::header(1, 0));
        zero_blocks.extend_from_slice(&storage_write_batch::header(2, 1));
        zero_blocks.extend_from_slice(&[0_u8; 512]);
        assert!(parse_ordered_group(&req, info, &zero_blocks).is_err());

        let mut unsorted = Vec::new();
        unsorted.extend_from_slice(&storage_write_batch::header(10, 1));
        unsorted.extend_from_slice(&[0_u8; 512]);
        unsorted.extend_from_slice(&storage_write_batch::header(5, 1));
        unsorted.extend_from_slice(&[0_u8; 512]);
        assert!(parse_ordered_group(&req, info, &unsorted).is_err());

        let stage = vec![0_u8; 4096];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for _ in 0..512 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let count = (seed % 4) + 1;
            let mut descs = Vec::with_capacity(count as usize * storage_write_batch::STAGED_RUN_BYTES);
            for _ in 0..count {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let lba = seed % 128;
                let blocks = ((seed >> 8) % 16).saturating_sub(1);
                let off = (seed >> 16) % 8192;
                descs.extend_from_slice(&storage_write_batch::staged_header(lba, blocks, off));
            }
            if let Some(runs) = storage_write_batch::parse_staged(&descs, &stage, count, 512, 64) {
                let mut prev_end = 0;
                for run in runs {
                    assert!(run.blocks > 0);
                    assert!(run.lba >= prev_end);
                    prev_end = run.lba.checked_add(run.blocks).unwrap();
                    assert!(prev_end <= 64);
                    assert_eq!(run.bytes.len(), run.blocks as usize * 512);
                }
            };
        }
        let mut max_off = Vec::new();
        max_off.extend_from_slice(&storage_write_batch::staged_header(0, 1, u64::MAX));
        assert!(storage_write_batch::parse_staged(&max_off, &stage, 1, 512, 64).is_none());
    }
