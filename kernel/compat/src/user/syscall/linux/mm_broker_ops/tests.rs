use super::*;

/// The broker may act only on the incarnation its request lease captured.
/// A by-PID primitive would let a late or replayed syscalld call land in
/// whatever image `exec` installed under the same PID.
#[test]
fn mapping_effects_use_only_lease_bound_generation_exact_primitives() {
    let hub = include_str!("../mm_broker_ops.rs");
    for (name, source) in [
        ("mm_broker_ops.rs", hub),
        ("mapping_ops.rs", include_str!("mapping_ops.rs")),
        ("library_map.rs", include_str!("library_map.rs")),
        ("range_ops.rs", include_str!("range_ops.rs")),
        ("backing_io.rs", include_str!("backing_io.rs")),
        ("file_shared.rs", include_str!("file_shared.rs")),
    ] {
        let production = source.split("#[cfg(test)]").next().unwrap();
        for forbidden in [
            "with_process_state_by_pid_mut",
            "unmap_pager_vma_for_process(args.target_pid",
            "protect_pager_vma_for_process(\n            args.target_pid",
            "first_user_mapping_conflict(args.target_pid",
        ] {
            assert!(
                !production.contains(forbidden),
                "by-PID mutation primitive reintroduced in {name}: {forbidden}"
            );
        }
    }
    let dispatch = hub
        .split("let result = if args.op == MM_BROKER_OP_SET_ANON_POLICY")
        .nth(1)
        .unwrap()
        .split("match result {")
        .next()
        .unwrap();
    assert!(dispatch.contains("mm_request_lease::begin_apply(args.ticket, args.target_pid)"));
    // Every remote non-policy operation reaches the common dispatcher
    // only through the in-flight lease guard.
    assert_eq!(dispatch.matches("execute_mm_broker_op(").count(), 1);
    assert!(dispatch.contains("Ok(apply) => execute_mm_broker_op(&args, apply.target())"));
    let effects = hub
        .split_once("pub(super) fn execute_mm_broker_op")
        .unwrap()
        .1
        .split_once("/// Names a refused mapping operation")
        .unwrap()
        .0;
    for op in [
        "MM_BROKER_OP_QUERY_LAYOUT",
        "MM_BROKER_OP_QUERY_CONFLICT",
        "MM_BROKER_OP_DESCRIBE_FD",
        "MM_BROKER_OP_PREPARE_RESIDENT",
        "MM_BROKER_OP_MAP_ANON",
        "MM_BROKER_OP_MAP_FILE_PRIVATE",
        "MM_BROKER_OP_MAP_MEMFD_SHARED",
        "MM_BROKER_OP_MAP_FILE_SHARED",
        "MM_BROKER_OP_MAP_DEVICE_SHARED",
        "MM_BROKER_OP_PROTECT",
        "MM_BROKER_OP_UNMAP",
        "MM_BROKER_OP_MOVE",
    ] {
        assert!(effects.contains(op), "{op} not dispatched");
    }
}

/// PREPARE changes nothing; a no-wait COMMIT refuses before its first side
/// effect instead of falling through to the waiting eager copy.
#[test]
fn prepare_is_effect_free_and_a_no_wait_commit_refuses_before_any_effect() {
    let library = include_str!("library_map.rs");
    let prepare = library
        .split_once("pub(super) fn broker_prepare_resident(")
        .unwrap()
        .1
        .split_once("/// Maps a bound description by aliasing")
        .unwrap()
        .0;
    for effect in [
        "address_space_mut",
        "map_zeroed_user",
        "publish_map_result",
        "admit_library_region",
        "admit_anonymous_region",
        "unmap_pager_vma_for_process",
        "set_mapping_cursor",
        "copy_file_mapping",
    ] {
        assert!(!prepare.contains(effect), "PREPARE must not {effect}");
    }
    let alias = library
        .split_once("pub(super) fn map_library_alias(")
        .unwrap()
        .1
        .split_once("fn pager_frame_owner")
        .unwrap()
        .0;
    assert!(
        alias.find("wants_no_storage_wait").unwrap() < alias.find("fill_demand_pages(").unwrap(),
        "the no-wait gate must precede the fill"
    );
    let mapping = include_str!("mapping_ops.rs");
    let private = mapping
        .split_once("pub(super) fn broker_map_file_private(")
        .unwrap()
        .1
        .split_once("pub(super) fn broker_map_memfd_shared(")
        .unwrap()
        .0;
    let refusal = private.find("MM_BROKER_STATUS_NOT_RESIDENT").unwrap();
    assert!(refusal > private.find("map_library_alias(").unwrap());
    assert!(refusal < private.find("admit_eager_private_file_region(").unwrap());
    assert!(refusal < private.find("map_zeroed_user_bytes_at").unwrap());
}

/// Every nested vfsd wait of a mapping spends the caller's remaining budget.
#[test]
fn nested_vfs_waits_are_bounded_by_the_callers_remaining_budget() {
    let io = include_str!("backing_io.rs");
    let read = io
        .split_once("pub(super) fn read_source_range(")
        .unwrap()
        .1
        .split_once("pub(super) fn copy_file_mapping(")
        .unwrap()
        .0;
    assert!(
        read.contains("deadline.remaining_ms()?"),
        "budget checked before each round trip"
    );
    assert!(
        read.contains("deadline,"),
        "the budget reaches the bulk and PREAD64 calls"
    );
    let bulk = io
        .split_once("fn call_remote_vfs_bulk_read(")
        .unwrap()
        .1
        .split_once("pub(super) fn read_source_range(")
        .unwrap()
        .0;
    assert!(bulk.contains("deadline.cap_timeout_ms("));
    assert!(!bulk.contains("call_service_endpoint_with_received_entries(\n"));
}

#[test]
fn immutable_edit_reservations_are_reconciled_on_success_and_failure() {
    let range = include_str!("range_ops.rs");
    let protect = range
        .split_once("let Some(result) = multitask::with_process_state_by_generation_mut(\n        t.pid,\n        t.process_generation,\n        t.mm_generation,\n        |process_state| {")
        .unwrap()
        .1;
    let protect = protect.split_once("    result\n}").unwrap().0;
    let protect_result = protect.find("let result = process_state").unwrap();
    let protect_sync = protect.find("process_state.sync_mapping_kmem();").unwrap();
    assert!(protect_result < protect_sync);
    assert!(!protect[protect_result..protect_sync].contains("?;"));
    let unmap = range.split_once("fn unmap_process_range(").unwrap().1;
    let count = unmap.find("let pages = page_count").unwrap();
    let reserve = unmap.find("admit_immutable_mapping_edit").unwrap();
    let result = unmap.find("let result = process_state").unwrap();
    let sync = unmap.find("process_state.sync_mapping_kmem();").unwrap();
    assert!(count < reserve && reserve < result && result < sync);
    assert!(!unmap[result..sync].contains("?;"));
}

#[test]
fn mapping_range_rejects_noncanonical_and_wrapping_addresses() {
    assert_eq!(checked_page_addr(0), Err(LINUX_EINVAL));
    assert_eq!(checked_page_addr(0x0000_8000_0000_0000), Err(LINUX_EINVAL));
    assert_eq!(
        checked_mapping_end(!(PAGE_SIZE - 1), 2),
        Err(LINUX_EOVERFLOW)
    );
}

#[test]
fn mapping_cursor_advances_to_the_rounded_region_end() {
    let start = 0x4000_0000;
    let pages = page_count(PAGE_SIZE as usize + 1).expect("page count");
    assert_eq!(pages, 2);
    assert_eq!(checked_mapping_end(start, pages), Ok(start + 2 * PAGE_SIZE));
}

#[test]
fn library_alias_split_serves_file_prefix_across_elf_bss_tail() {
    // Exact libc.so.6 case from KVM logs: file_len=0x206e10 (519 pages),
    // ld.so whole-span mmap len=0x212000 (530 pages, 11-page .bss tail).
    assert_eq!(
        library_map::library_alias_page_split(0, 530, 0x206e10),
        Some((519, 11))
    );
    // Exact mapping inside file pages has no tail.
    assert_eq!(library_map::library_alias_page_split(0, 45, 183_024), Some((45, 0)));
    // Non-zero offset straddling EOF's page aliases only the live file pages.
    assert_eq!(
        library_map::library_alias_page_split(500, 30, 0x206e10),
        Some((19, 11))
    );
    // Mapping starting at or beyond EOF's page has no file pages to alias.
    assert_eq!(library_map::library_alias_page_split(519, 11, 0x206e10), None);
    assert_eq!(library_map::library_alias_page_split(0, 1, 0), None);
    assert_eq!(library_map::library_alias_page_split(u64::MAX, 1, PAGE_SIZE), None);
}
