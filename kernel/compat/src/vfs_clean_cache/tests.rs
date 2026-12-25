//! Unit tests for `vfs_clean_cache`.
//!
//! - **Owner:** `kernel-compat::vfs_clean_cache`.
//! - **Boundary:** Exercises the clean-cache broker using host `FrameBacking` allocations.
//! - **Lifecycle:** Serialized via `TEST_SERIAL`; each test resets global cache state.
//! - **Concurrency:** Tests pin/retire/reclaim/bridge interleavings synchronously.
//! - **Failure:** Verifies fail-closed rejection on overflow, stale proof, dirty pages, and inotify.
//! - **Forbidden:** Production logic or bypassing `TEST_SERIAL`.
//! - **Evidence:** Host unit test suite (`vfs_clean_cache::tests::*`).

const MIB: u64 = 1024 * 1024;

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use super::*;
use alloc::vec;

static TEST_SERIAL: spin::Mutex<()> = spin::Mutex::new(());

fn reset_test_cache() -> spin::MutexGuard<'static, ()> {
    let guard = TEST_SERIAL.lock();
    set_inotify_active(false);
    // ORDERING: test reset publishes cleared state under TEST_SERIAL.
    POOL_AT_CAPACITY.store(false, Ordering::Release);
    CACHED_MAX_CLEAN_PAGES.store(0, Ordering::Relaxed);
    TEST_MEM_OVERRIDE.active.store(false, Ordering::Release);
    TEST_MEM_OVERRIDE.usable_bytes.store(0, Ordering::Release);
    // ORDERING: test reset clears remaining override watermarks before next test.
    TEST_MEM_OVERRIDE.free_bytes.store(0, Ordering::Release);
    TEST_MEM_OVERRIDE.min_free_bytes.store(0, Ordering::Release);
    TEST_MEM_OVERRIDE.subscriber_low.store(false, Ordering::Release);
    let mut cache = CACHE.lock();
    cache.clear_all(1);
    cache.last_vfsd_epoch = 0;
    cache.slots.clear();
    cache.free_slots.clear();
    cache.unbacked_slots.clear();
    cache.buckets.clear();
    cache.indexed_count = 0;
    cache.backed_frames = 0;
    cache.clock_hand = 0;
    guard
}

fn set_test_memory(usable_bytes: u64, free_bytes: u64, min_free_bytes: u64, sub_low: bool) {
    // ORDERING: override fields are published before `active` is set.
    TEST_MEM_OVERRIDE.usable_bytes.store(usable_bytes, Ordering::Release);
    TEST_MEM_OVERRIDE.free_bytes.store(free_bytes, Ordering::Release);
    TEST_MEM_OVERRIDE.min_free_bytes.store(min_free_bytes, Ordering::Release);
    TEST_MEM_OVERRIDE.subscriber_low.store(sub_low, Ordering::Release);
    // ORDERING: pairs with Acquire load of `active` in `memory_snapshot`.
    TEST_MEM_OVERRIDE.active.store(true, Ordering::Release);
}

#[test]
fn overflowing_supply_is_rejected_before_copying_or_publishing() {
    // Saturating addition used to admit this range when file_len == MAX.
    // The copy callback must not run, and no backing allocation is needed.
    assert!(matches!(
        supply_pages(7, 10, 20, 3, 1, 5, u64::MAX,
            u64::MAX - 4095, 4096, 0, |_, _| {
                panic!("overflowing supply reached the copy callback")
            }),
        Err(CleanCacheError::Invalid)
    ));
    assert!(matches!(
        supply_pages(7, 10, 20, 3, 1, 5, u64::MAX,
            u64::MAX - 4095, 4097, 0, |_, _| {
                panic!("overflowing short EOF supply reached the copy callback")
            }),
        Err(CleanCacheError::Invalid)
    ));
}

#[test]
fn supply_bind_read_and_retire_roundtrip() {
    let _test_guard = reset_test_cache();
    let mut page0 = vec![0x11_u8; 4096];
    page0[42] = 0xab;
    let mut page1 = vec![0x22_u8; 4096];
    page1[4095] = 0xcd;
    let mut joined = Vec::with_capacity(8192);
    joined.extend_from_slice(&page0);
    joined.extend_from_slice(&page1);

    supply_pages(
        7,
        10,
        20,
        3,
        1,
        5,
        5000,
        0,
        5000,
        900,
        |off, dst| {
            dst.copy_from_slice(&joined[off..off + dst.len()]);
            Ok(())
        },
    )
    .unwrap();

    let mut out = Vec::new();
    let res = try_read_range(
        900,
        40,
        5000,
        |e, g, s| (e, g, s) == (7, 1, 5),
        |copied, bytes| {
            assert_eq!(copied, out.len());
            out.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        res,
        CacheReadOutcome::Hit {
            copied: 4960,
            eof: true
        }
    );
    assert_eq!(&out[..4960], &joined[40..5000]);

    // Unbind stops lookup for closed remote_id, while binding a fresh open sees cached pages.
    unbind_remote(900);
    let res = try_read_range(900, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
    assert_eq!(res, CacheReadOutcome::Miss);

    bind_remote(7, 901, 10, 20, 3, 5, 5000).unwrap();
    let mut out2 = Vec::new();
    let res = try_read_range(
        901,
        0,
        4096,
        |e, g, s| (e, g, s) == (7, 1, 5),
        |_, bytes| {
            out2.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        res,
        CacheReadOutcome::Hit {
            copied: 4096,
            eof: false
        }
    );
    assert_eq!(&out2[..], &page0[..]);

    // Retire blocks stale generation re-supply, but accepts a newer generation.
    retire(7, 10, 20, 3);
    supply_pages(7, 10, 20, 3, 1, 5, 5000, 0, 5000, 901, |off, dst| {
        dst.copy_from_slice(&joined[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();
    let res = try_read_range(901, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
    assert_eq!(res, CacheReadOutcome::Miss);

    // Stale proof fails closed.
    supply_pages(7, 10, 20, 4, 1, 5, 5000, 0, 5000, 901, |off, dst| {
        dst.copy_from_slice(&joined[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();
    let res = try_read_range(901, 0, 4096, |_, _, _| false, |_, _| Ok(())).unwrap();
    assert_eq!(res, CacheReadOutcome::Miss);

    // Inotify active bypasses clean cache hits.
    set_inotify_active(true);
    let res = try_read_range(901, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
    assert_eq!(res, CacheReadOutcome::Miss);
    set_inotify_active(false);
}

#[test]
fn retire_while_pinned_reclaims_frame_on_drop_without_corrupting_copyout() {
    let _test_guard = reset_test_cache();
    let data = vec![0x5a_u8; 4096];
    supply_pages(3, 1, 2, 1, 1, 9, 4096, 0, data.len(), 77, |off, dst| {
        dst.copy_from_slice(&data[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();

    let mut seen = Vec::new();
    let res = try_read_range(
        77,
        0,
        4096,
        |_, _, _| true,
        |_, bytes| {
            // Simulate concurrent write/retire while reader holds pinned frame across copyout.
            retire(3, 1, 2, 1);
            seen.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        res,
        CacheReadOutcome::Hit {
            copied: 4096,
            eof: true
        }
    );
    assert_eq!(&seen[..], &data[..]);
    let cache = CACHE.lock();
    assert_eq!(cache.free_slots.len(), cache.slots.len());
}

#[test]
fn epoch_change_and_inotify_and_hash_eviction_preserve_invariants() {
    let _test_guard = reset_test_cache();
    let page = vec![0x7c_u8; 4096];
    supply_pages(3, 1, 1, 1, 1, 1, 4096, 0, page.len(), 50, |off, dst| {
        dst.copy_from_slice(&page[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();
    // vfsd restart changes epoch -> drops prior entries cleanly.
    bind_remote(4, 51, 1, 2, 1, 1, 4096).unwrap();
    let res = try_read_range(50, 0, 4096, |_, _, _| true, |_, _| Ok(())).unwrap();
    assert_eq!(res, CacheReadOutcome::Miss);

    // Stress hash backward-shift deletions across 300 distinct pages.
    for p in 0..300_u64 {
        let buf = [p as u8; 4096];
        supply_pages(4, 9, p + 1, 1, 1, 1, 4096, 0, buf.len(), 0, |off, dst| {
            dst.copy_from_slice(&buf[off..off + dst.len()]);
            Ok(())
        })
        .unwrap();
    }
    for p in (0..300_u64).step_by(2) {
        retire(4, 9, p + 1, 1);
    }
    for p in (1..300_u64).step_by(2) {
        bind_remote(4, 1000 + p, 9, p + 1, 1, 1, 4096).unwrap();
        let mut got = Vec::new();
        let res = try_read_range(
            1000 + p,
            0,
            4096,
            |_, _, _| true,
            |_, bytes| {
                got.extend_from_slice(bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            res,
            CacheReadOutcome::Hit {
                copied: 4096,
                eof: true
            }
        );
        assert!(got.iter().all(|b| *b == p as u8));
    }
}

#[test]
fn global_retire_preserves_dirty_and_pinned_frames() {
    let _test_guard = reset_test_cache();
    let page = vec![0x5a_u8; 4096];
    bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 4096, true).unwrap();
    assert_eq!(try_write_range(88, 0, 4096, |_, _, _| true, |off, dst| {
        let len = dst.len();
        for (d, &s) in dst.iter_mut().zip(&page[off..off + len]) {
            d.write(s);
        }
        Ok(())
    }).unwrap(), CacheWriteOutcome::Hit { written: 4096 });
    let mut seen = Vec::new();
    assert_eq!(try_read_range(88, 0, 4096, |_, _, _| true, |_, bytes| {
        retire(5, 0, 0, 0);
        seen.extend_from_slice(bytes);
        Ok(())
    }).unwrap(), CacheReadOutcome::Hit { copied: 4096, eof: true });
    assert_eq!(seen, page);
    assert_eq!(try_read_range(88, 0, 1, |_, _, _| true, |_, _| Ok(())).unwrap(), CacheReadOutcome::Miss);
    let mut entries = Vec::new();
    assert_eq!(drain_dirty(5, 0, 0, 8, |_, entry, bytes| {
        assert_eq!(bytes, &page);
        entries.push(entry);
        Ok(())
    }).unwrap(), 1);
    ack_dirty(5, &entries).unwrap();
    assert_eq!(drain_dirty(5, 0, 0, 8, |_, _, _| Ok(())).unwrap(), 0);
}

#[test]
fn retired_dirty_ack_keeps_concurrent_drain_pin() {
    let _test_guard = reset_test_cache();
    bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 4096, true).unwrap();
    assert_eq!(try_write_range(88, 0, 4096, |_, _, _| true, |_, dst| {
        for byte in dst { byte.write(0x71); }
        Ok(())
    }).unwrap(), CacheWriteOutcome::Hit { written: 4096 });
    retire(5, 0, 0, 0);
    assert_eq!(drain_dirty(5, 0, 0, 8, |_, entry, bytes| {
        ack_dirty(5, &[entry]).unwrap();
        let cache = CACHE.lock();
        assert!(cache.slots.iter().any(|slot| slot.state == SlotState::RetiredPinned && slot.pin_count == 1));
        drop(cache);
        assert!(bytes.iter().all(|&byte| byte == 0x71));
        Ok(())
    }).unwrap(), 1);
    let cache = CACHE.lock();
    assert!(cache.slots.iter().all(|slot| slot.pin_count == 0));
    assert!(cache.slots.iter().all(|slot| slot.state == SlotState::Free));
}

#[test]
fn epoch_reset_keeps_a_pinned_clean_frame() {
    let _test_guard = reset_test_cache();
    let page = vec![0x3c; 4096];
    supply_pages(5, 10, 30, 42, 1, 9, 4096, 0, 4096, 88, |off, dst| {
        dst.copy_from_slice(&page[off..off + dst.len()]);
        Ok(())
    }).unwrap();
    assert_eq!(try_read_range(88, 0, 4096, |_, _, _| true, |_, bytes| {
        bind_remote(6, 89, 11, 31, 1, 9, 4096).unwrap();
        let cache = CACHE.lock();
        assert!(cache.slots.iter().any(|slot| slot.state == SlotState::RetiredPinned && slot.pin_count == 1));
        drop(cache);
        assert_eq!(bytes, &page);
        Ok(())
    }).unwrap(), CacheReadOutcome::Hit { copied: 4096, eof: true });
}

#[test]
fn dirty_write_read_drain_ack_and_epoch_recovery() {
    let _test_guard = reset_test_cache();
    // Bind writable 8 KiB file (map file_gen=42, dvm_gen=1).
    bind_remote_with_mode(5, 88, 10, 30, 42, 1, 9, 8192, true).unwrap();

    // Cold partial sub-page write misses cleanly so vfsd handles RMW.
    let miss = try_write_range(
        88,
        10,
        64,
        |_, _, _| true,
        |_, _| Ok(()),
    )
    .unwrap();
    assert_eq!(miss, CacheWriteOutcome::Miss);

    // Full 4 KiB page overwrite hits directly in Ring 0 and is readable before drain.
    let mut p1 = vec![0x33_u8; 4096];
    p1[17] = 0x7e;
    let hit = try_write_range(
        88,
        4096,
        4096,
        |_, _, _| true,
        |off, dst| {
            let src = &p1[off..off + dst.len()];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                d.write(s);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(hit, CacheWriteOutcome::Hit { written: 4096 });

    // Partial overwrite on an already-dirty page succeeds in place.
    let patch = [0x99_u8; 4];
    let hit2 = try_write_range(
        88,
        4096 + 100,
        4,
        |_, _, _| true,
        |off, dst| {
            let src = &patch[off..off + dst.len()];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                d.write(s);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(hit2, CacheWriteOutcome::Hit { written: 4 });

    let mut expected = p1.clone();
    expected[100..104].copy_from_slice(&patch);
    let mut read_back = Vec::new();
    let read_res = try_read_range(
        88,
        4096,
        4096,
        |_, _, _| true,
        |_, bytes| {
            read_back.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        read_res,
        CacheReadOutcome::Hit {
            copied: 4096,
            eof: true
        }
    );
    assert_eq!(read_back, expected);

    // Drain dirty pages, simulate a concurrent newer write before ACK, and verify ACK preserves newer dirty seq.
    let mut drained = Vec::new();
    let mut drained_bytes = Vec::new();
    let count = drain_dirty(5, 10, 30, 8, |_, entry, bytes| {
        drained.push(entry);
        drained_bytes.extend_from_slice(bytes);
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);
    assert_eq!(drained[0].page_index, 1);
    assert_eq!(drained_bytes, expected);

    let overwrite = [0x55_u8; 8];
    let hit3 = try_write_range(
        88,
        4096,
        8,
        |_, _, _| true,
        |off, dst| {
            let src = &overwrite[off..off + dst.len()];
            for (d, &s) in dst.iter_mut().zip(src.iter()) {
                d.write(s);
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(hit3, CacheWriteOutcome::Hit { written: 8 });

    // Stale write_seq ACK does not clear newer Dirty state.
    ack_dirty(5, &drained).unwrap();
    let mut after_stale_ack = Vec::new();
    let c2 = drain_dirty(5, 10, 30, 8, |_, entry, bytes| {
        after_stale_ack.push((entry, bytes.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(c2, 1);
    assert_eq!(&after_stale_ack[0].1[..8], &overwrite);

    // A restart cannot relabel dirty bytes as a different generation or proof.
    assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 43, 1, 9, 8192, true), Err(CleanCacheError::Invalid));
    assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 42, 2, 9, 8192, true), Err(CleanCacheError::Invalid));
    assert_eq!(bind_remote_with_mode(6, 99, 10, 30, 42, 1, 10, 8192, true), Err(CleanCacheError::Invalid));
    assert_eq!(supply_pages(6, 10, 30, 43, 1, 9, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
    assert_eq!(supply_pages(6, 10, 30, 42, 2, 9, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
    assert_eq!(supply_pages(6, 10, 30, 42, 1, 10, 8192, 0, 4096, 99, |_, _| Ok(())), Err(CleanCacheError::Invalid));
    bind_remote_with_mode(6, 99, 10, 30, 42, 1, 9, 8192, true).unwrap();
    let mut after_restart = Vec::new();
    let c3 = drain_dirty(6, 0, 0, 8, |_, entry, bytes| {
        after_restart.push((entry, bytes.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(c3, 1);
    assert_eq!(&after_restart[0].1[..8], &overwrite);

    let ack_entries: Vec<_> = after_restart.into_iter().map(|(e, _)| e).collect();
    ack_dirty(6, &ack_entries).unwrap();
    assert_eq!(drain_dirty(6, 0, 0, 8, |_, _, _| Ok(())).unwrap(), 0);
}

#[test]
fn dynamic_capacity_scales_with_ram_and_respects_watermarks() {
    let _test_guard = reset_test_cache();
    assert_eq!(max_clean_pages(), DEFAULT_CLEAN_PAGES);
    assert_eq!(max_clean_pages_for_usable(0), DEFAULT_CLEAN_PAGES);
    assert_eq!(max_clean_pages_for_usable(64 * MIB), MIN_CLEAN_PAGES);
    assert_eq!(max_clean_pages_for_usable(128 * MIB), MIN_CLEAN_PAGES);
    assert_eq!(max_clean_pages_for_usable(256 * MIB), 4096); // 16 MiB
    assert_eq!(max_clean_pages_for_usable(512 * MIB), 8192); // 32 MiB
    assert_eq!(max_clean_pages_for_usable(1024 * MIB), 16_384); // 64 MiB
    assert_eq!(max_clean_pages_for_usable(2048 * MIB), 32_768); // 128 MiB
    assert_eq!(max_clean_pages_for_usable(4096 * MIB), 65_536); // 256 MiB
    assert_eq!(max_clean_pages_for_usable(8192 * MIB), HARD_MAX_CLEAN_PAGES); // 512 MiB
    assert_eq!(max_clean_pages_for_usable(32_768 * MIB), HARD_MAX_CLEAN_PAGES);

    for pages in [MIN_CLEAN_PAGES, 4096, 8192, 16_384, 65_536, HARD_MAX_CLEAN_PAGES] {
        let b = bucket_count_for(pages);
        assert!(b.is_power_of_two());
        assert!(pages * 2 <= b);
    }

    // Watermark headroom prevents cache growth into 2 * min_free_bytes.
    let four_gib = 4096 * MIB;
    assert_eq!(compute_additional_growth_pages(0, four_gib, 16 * MIB, 8 * MIB), 0);
    assert_eq!(
        compute_additional_growth_pages(0, four_gib, 16 * MIB + 10 * 4096, 8 * MIB),
        10
    );
    assert_eq!(
        compute_additional_growth_pages(65_536, four_gib, 2048 * MIB, 8 * MIB),
        0
    );

    // Dynamic bucket rehash grows cleanly above INITIAL_BUCKET_COUNT (1024 -> 2048).
    set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);
    assert_eq!(max_clean_pages(), 8192);
    prewarm(1, 600).unwrap();
    {
        let cache = CACHE.lock();
        assert!(cache.backed_frames >= 600);
        assert!(cache.buckets.len() >= 2048);
        assert!(cache.buckets.len().is_power_of_two());
        assert!(cache.indexed_count * 2 <= cache.buckets.len());
    }
}

#[test]
fn low_memory_reclaim_keeps_dirty_and_pinned_pages_intact() {
    let _test_guard = reset_test_cache();
    set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);

    // Populate 2 clean pages on file (1, 10) and 1 dirty page on file (1, 20).
    let clean0 = vec![0xa1_u8; 4096];
    let clean1 = vec![0xb2_u8; 4096];
    let dirty0 = vec![0xc3_u8; 4096];
    let mut clean_joined = Vec::with_capacity(8192);
    clean_joined.extend_from_slice(&clean0);
    clean_joined.extend_from_slice(&clean1);
    supply_pages(9, 1, 10, 1, 2, 5, 8192, 0, 8192, 501, |off, dst| {
        dst.copy_from_slice(&clean_joined[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();
    bind_remote_with_mode(9, 502, 1, 20, 1, 2, 5, 4096, true).unwrap();
    assert_eq!(
        try_write_range(
            502,
            0,
            4096,
            |_, _, _| true,
            |off, dst| {
                let len = dst.len();
                for (d, &s) in dst.iter_mut().zip(&dirty0[off..off + len]) {
                    d.write(s);
                }
                Ok(())
            }
        )
        .unwrap(),
        CacheWriteOutcome::Hit { written: 4096 }
    );

    // Trigger low-memory reclaim while clean0 is pinned by an active reader.
    let mut seen_clean0 = Vec::new();
    let before_backed = CACHE.lock().backed_frames;
    assert!(before_backed >= 64);

    set_test_memory(512 * MIB, 12 * MIB, 8 * MIB, true);
    let read_res = try_read_range(
        501,
        0,
        4096,
        |_, _, _| true,
        |_, bytes| {
            // Reclaim everything possible while page 0 of file (1, 10) is pinned.
            let reclaimed = reclaim_under_pressure(512);
            assert!(reclaimed >= before_backed - 2);
            seen_clean0.extend_from_slice(bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(
        read_res,
        CacheReadOutcome::Hit {
            copied: 4096,
            eof: false
        }
    );
    assert_eq!(seen_clean0, clean0);

    // Only the dirty page and the previously pinned clean page survived.
    {
        let cache = CACHE.lock();
        assert!(cache.backed_frames <= 2, "backed={}", cache.backed_frames);
        assert_eq!(cache.dirty_index.len(), 1);
        assert_eq!(
            cache.backed_frames + cache.unbacked_slots.len(),
            cache.slots.len()
        );
    }

    // Dirty page contents remain intact and drainable.
    let mut drained = Vec::new();
    let count = drain_dirty(9, 1, 20, 4, |_, entry, bytes| {
        assert_eq!(bytes, &dirty0);
        drained.push(entry);
        Ok(())
    })
    .unwrap();
    assert_eq!(count, 1);

    // Pool does not allocate new frames while under pressure, and reclaims
    // the now-unpinned clean page while keeping the dirty page intact.
    let backed_during_pressure = CACHE.lock().backed_frames;
    assert_eq!(backed_during_pressure, 2);
    prewarm(9, 256).unwrap();
    assert_eq!(CACHE.lock().backed_frames, 1);
    assert_eq!(CACHE.lock().dirty_index.len(), 1);

    // Once pressure clears, unbacked slots are reused without inflating slots.len().
    let slots_before = CACHE.lock().slots.len();
    set_test_memory(512 * MIB, 400 * MIB, 8 * MIB, false);
    prewarm(9, 64).unwrap();
    {
        let cache = CACHE.lock();
        assert!(cache.backed_frames >= 64);
        assert_eq!(cache.slots.len(), slots_before);
        assert_eq!(
            cache.backed_frames + cache.unbacked_slots.len(),
            cache.slots.len()
        );
    }
}

#[test]
fn clean_bridge_rechecks_identity_proof_dirty_state_and_inotify() {
    let _test_guard = reset_test_cache();
    let mut p0 = vec![0x12_u8; 4096];
    p0[7] = 0xfe;
    let p1 = vec![0x34_u8; 500];
    let mut joined = Vec::with_capacity(4596);
    joined.extend_from_slice(&p0);
    joined.extend_from_slice(&p1);
    supply_pages(11, 42, 99, 7, 3, 19, 4596, 0, 4596, 0, |off, dst| {
        dst.copy_from_slice(&joined[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();

    let wire = rustos_user_abi::syscall::VfsFileIdentityWire {
        volume: 42,
        object: 99,
        generation: 7,
        storage_epoch: 3,
        mount_generation: 1,
        len: 4596,
        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_IMMUTABLE_VOLUME,
    };
    let key = CleanFileKey::from_vfs_identity(&wire).expect("immutable identity is eligible");

    // Plain mutable without DEMAND_MAP is refused.
    let mut_wire = rustos_user_abi::syscall::VfsFileIdentityWire {
        flags: rustos_user_abi::syscall::VFS_FILE_IDENTITY_FLAG_MUTABLE_VOLUME,
        ..wire
    };
    assert_eq!(CleanFileKey::from_vfs_identity(&mut_wire), None);

    // Exercise the actual transfer path, including races during its
    // off-lock proof check, rather than a second test-only lookup.
    let lookup = |key| prepare_clean_bridge_batch(key, 0, 2, 0b11, |_, _, _| true);
    for bad in [
        CleanFileKey { volume: 43, ..key },
        CleanFileKey { object: 100, ..key },
        CleanFileKey { generation: 8, ..key },
        CleanFileKey { storage_epoch: 4, ..key },
        CleanFileKey { file_len: 4595, ..key },
    ] {
        assert!(lookup(bad).is_none());
    }
    assert!(prepare_clean_bridge_batch(key, 0, 2, 0b11, |_, _, _| false).is_none());
    assert!(prepare_clean_bridge_batch(key, 0, 2, 0b11, |e, g, s| {
        assert_eq!((e, g, s), (11, 3, 19));
        set_inotify_active(true);
        true
    }).is_none());
    assert!(inotify_active());
    assert!(lookup(key).is_none());
    set_inotify_active(false);

    // A file with any dirty buffered page fails closed to Miss.
    bind_remote_with_mode(11, 600, 42, 99, 7, 3, 19, 4596, true).unwrap();
    assert_eq!(
        try_write_range(
            600,
            0,
            4,
            |_, _, _| true,
            |_, dst| {
                for b in dst {
                    b.write(0xff);
                }
                Ok(())
            }
        )
        .unwrap(),
        CacheWriteOutcome::Hit { written: 4 }
    );
    assert!(lookup(key).is_none());
    retire(11, 42, 99, 7);
    assert!(lookup(key).is_none());
}

#[test]
fn clean_bridge_batch_detaches_uncontended_pages_falls_back_when_pinned_and_restores_unused() {
    let _guard = reset_test_cache();
    let p0 = alloc::vec![0x11_u8; PAGE_SIZE];
    let p1 = alloc::vec![0x22_u8; 777];
    let mut raw = Vec::with_capacity(PAGE_SIZE + 777);
    raw.extend_from_slice(&p0);
    raw.extend_from_slice(&p1);
    supply_pages(13, 50, 100, 9, 4, 21, raw.len() as u64, 0, raw.len(), 700, |off, dst| {
        dst.copy_from_slice(&raw[off..off + dst.len()]);
        Ok(())
    })
    .unwrap();

    let key = CleanFileKey {
        volume: 50,
        object: 100,
        generation: 9,
        storage_epoch: 4,
        file_len: raw.len() as u64,
    };
    let (backed_before, unbacked_before) = {
        let c = CACHE.lock();
        (c.backed_frames, c.unbacked_slots.len())
    };

    // Hold a simulated concurrent reader pin on page 0 so page 0 must fall
    // back to `Copy`, while page 1 (pin_count == 1) detaches zero-copy!
    let p0_slot = {
        let mut c = CACHE.lock();
        let idx = hash_lookup(&c.buckets, &c.slots, 50, 100, 0).unwrap();
        c.slots[idx as usize].pin_count += 1;
        idx
    };

    let mut batch = prepare_clean_bridge_batch(key, 0, 4, 0b11, |e, g, s| {
        (e, g, s) == (13, 4, 21)
    })
    .expect("bridge batch succeeds");
    assert_eq!(batch.len(), 2);

    match batch.take(0).expect("page 0") {
        BridgedCleanPage::Copy {
            page_index,
            frame_token,
            valid_bytes,
        } => {
            assert_eq!(page_index, 0);
            assert_eq!(valid_bytes, PAGE_SIZE);
            // SAFETY: batch holds this frame pinned or exclusively detached for the assertion.
            let slice = unsafe { FrameBacking::slice_from_token(frame_token) };
            assert_eq!(&slice[..valid_bytes], &p0[..]);
        }
        BridgedCleanPage::Owned { .. } => panic!("concurrently pinned page must fall back to Copy"),
    }

    let detached_p1 = match batch.take(1).expect("page 1") {
        BridgedCleanPage::Owned {
            page_index,
            valid_bytes,
            frame,
        } => {
            assert_eq!(page_index, 1);
            assert_eq!(valid_bytes, 777);
            // SAFETY: batch holds this frame pinned or exclusively detached for the assertion.
            let slice = unsafe { FrameBacking::slice_from_token(frame.addr_token()) };
            assert_eq!(&slice[..777], &p1[..]);
            assert!(slice[777..].iter().all(|&b| b == 0), "EOF tail must stay zeroed");
            frame
        }
        BridgedCleanPage::Copy { .. } => panic!("uncontended page should detach zero-copy"),
    };

    {
        let c = CACHE.lock();
        assert_eq!(c.backed_frames, backed_before - 1);
        assert_eq!(c.unbacked_slots.len(), unbacked_before + 1);
    }

    // Dropping batch unpins page 0's copy borrow; release our extra pin.
    drop(batch);
    {
        let mut c = CACHE.lock();
        c.slots[p0_slot as usize].pin_count -= 1;
        assert_eq!(c.slots[p0_slot as usize].pin_count, 0);
    }

    // Restore the detached frame back to the pool: accounting returns exactly.
    let mut back = [Some(detached_p1)];
    restore_unbacked_frames(&mut back);
    assert!(back[0].is_none());
    {
        let c = CACHE.lock();
        assert_eq!(c.backed_frames, backed_before);
        assert_eq!(c.unbacked_slots.len(), unbacked_before);
    }

    // missing_mask = 0 skips everything cleanly and leaves page 0 resident.
    assert!(prepare_clean_bridge_batch(key, 0, 2, 0, |_, _, _| true).is_none());
    // Stale proof fails closed and leaves page 0 unpinned and resident.
    assert!(prepare_clean_bridge_batch(key, 0, 2, 1, |_, _, _| false).is_none());
    {
        let c = CACHE.lock();
        assert_eq!(c.slots[p0_slot as usize].pin_count, 0);
        assert!(hash_lookup(&c.buckets, &c.slots, 50, 100, 0).is_some());
    }

    // Uncontended page 0 now detaches zero-copy too, and dropping the
    // batch without taking it automatically restores the frame!
    let auto_batch = prepare_clean_bridge_batch(key, 0, 1, 1, |_, _, _| true)
        .expect("uncontended page 0 detaches");
    assert_eq!(auto_batch.len(), 1);
    assert_eq!(CACHE.lock().backed_frames, backed_before - 1);
    drop(auto_batch);
    assert_eq!(CACHE.lock().backed_frames, backed_before);
}
