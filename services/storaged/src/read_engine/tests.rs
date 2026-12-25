    use super::*;
    use std::collections::BTreeSet;

    const BLOCK: usize = 4096;
    const WINDOW_BLOCKS: u64 = (WINDOW_BYTES / BLOCK) as u64;

    /// In-memory transport. Every submit completes on the next `try_collect`
    /// unless `hold` is set, and the data of block `b` is `b as u8` repeated.
    #[derive(Default)]
    struct Fake {
        state: Mutex<FakeState>,
        hold: AtomicBool,
    }

    #[derive(Default)]
    struct FakeState {
        next: u64,
        submitted: Vec<(u64, u64)>,
        tickets: BTreeMap<u64, (u64, u64)>,
        cancelled: Vec<u64>,
        fail_submit: Option<i32>,
        fail_collect: Option<i32>,
        timed_out: Vec<u64>,
    }

    impl Fake {
        fn submitted(&self) -> Vec<(u64, u64)> {
            self.state.lock().unwrap().submitted.clone()
        }

        /// How many times the window starting at block `lba` was fetched.
        fn fetches_of(&self, lba: u64) -> usize {
            self.submitted()
                .iter()
                .filter(|(start, _)| *start == lba)
                .count()
        }
    }

    impl Transport for Fake {
        fn submit_read(
            &self,
            generation: u64,
            lba: u64,
            block_count: u64,
            byte_len: usize,
        ) -> Result<DvmBlockTicketWire, i32> {
            assert_eq!(byte_len, block_count as usize * BLOCK);
            let mut state = self.state.lock().unwrap();
            if let Some(errno) = state.fail_submit.take() {
                return Err(errno);
            }
            state.next += 1;
            let id = state.next;
            state.submitted.push((lba, block_count));
            state.tickets.insert(id, (lba, block_count));
            Ok(DvmBlockTicketWire {
                generation,
                request_id: id,
                data_slot: (id % 64) as u32,
                ..DvmBlockTicketWire::default()
            })
        }

        fn try_collect(&self, ticket: DvmBlockTicketWire, buf: &mut [u8]) -> Result<bool, i32> {
            if self.hold.load(Ordering::Relaxed) {
                return Ok(false);
            }
            let mut state = self.state.lock().unwrap();
            if let Some(errno) = state.fail_collect.take() {
                state.tickets.remove(&ticket.request_id);
                return Err(errno);
            }
            let (lba, count) = state.tickets.remove(&ticket.request_id).ok_or(libc::EIO)?;
            for block in 0..count as usize {
                buf[block * BLOCK..(block + 1) * BLOCK].fill((lba as usize + block) as u8);
            }
            Ok(true)
        }

        fn cancel(&self, ticket: DvmBlockTicketWire) {
            let mut state = self.state.lock().unwrap();
            state.tickets.remove(&ticket.request_id);
            state.cancelled.push(ticket.request_id);
        }

        fn timed_out(&self, ticket: DvmBlockTicketWire) {
            self.state.lock().unwrap().timed_out.push(ticket.request_id);
        }
    }

    fn geometry(capacity_blocks: u64) -> Geometry {
        Geometry::new(7, BLOCK, capacity_blocks).unwrap()
    }

    /// Runs `body` while a pump thread collects completions.
    fn with_pump<R>(engine: &Engine, fake: &Fake, body: impl FnOnce() -> R) -> R {
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut scratch = PumpScratch::default();
                while !stop.load(Ordering::Relaxed) {
                    let status = engine.pump_once(fake, &mut scratch);
                    if status.in_flight == 0 {
                        engine.park_until_work_or(|| stop.load(Ordering::Relaxed));
                    } else if status.progressed == 0 {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                }
            });
            let result = body();
            // Use the same lock as the pump predicate so shutdown cannot pass
            // between its predicate check and condvar admission.
            let _inner = engine.lock();
            stop.store(true, Ordering::Relaxed);
            engine.work.notify_one();
            result
        })
    }

    fn expect_data(out: &[u8], lba: u64, blocks: u64) {
        for block in 0..blocks as usize {
            assert!(
                out[block * BLOCK..(block + 1) * BLOCK]
                    .iter()
                    .all(|b| *b == (lba as usize + block) as u8),
                "block {} content",
                lba as usize + block
            );
        }
    }

    #[test]
    fn cold_read_fetches_one_window_and_the_next_read_hits() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; 3 * BLOCK];
            assert_eq!(engine.read(&fake, geo, 5, 3, &mut out), Ok(3 * BLOCK));
            expect_data(&out, 5, 3);
            assert_eq!(engine.read(&fake, geo, 6, 1, &mut out[..BLOCK]), Ok(BLOCK));
            expect_data(&out[..BLOCK], 6, 1);
        });
        assert_eq!(fake.submitted(), vec![(0, WINDOW_BLOCKS)]);
    }

    #[test]
    fn recycled_buffer_is_not_published_until_its_complete_successful_collect() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(4 * WINDOW_BLOCKS);
        {
            let mut inner = engine.lock();
            inner.bind(geo);
            inner.recycle(vec![0xcc; WINDOW_BYTES]);
            engine.submit(&mut inner, &fake, 0, true).unwrap();
        }
        fake.hold.store(true, Ordering::Relaxed);
        let mut scratch = PumpScratch::default();
        assert_eq!(engine.pump_once(&fake, &mut scratch).progressed, 0);
        assert!(!engine.has_ready(0));
        assert!(scratch.batch.is_empty() && scratch.expired.is_empty());
        let capacity = scratch.batch.capacity();
        fake.hold.store(false, Ordering::Relaxed);
        assert_eq!(engine.pump_once(&fake, &mut scratch).progressed, 1);
        let mut out = vec![0xff; BLOCK];
        assert_eq!(engine.read(&fake, geo, 3, 1, &mut out), Ok(BLOCK));
        expect_data(&out, 3, 1);

        engine.invalidate_range(geo.generation, 0, 1);
        {
            let mut inner = engine.lock();
            engine.submit(&mut inner, &fake, 1, true).unwrap();
        }
        fake.state.lock().unwrap().fail_collect = Some(libc::EIO);
        assert_eq!(engine.pump_once(&fake, &mut scratch).progressed, 1);
        out.fill(0xa5);
        assert_eq!(engine.read(&fake, geo, WINDOW_BLOCKS, 1, &mut out), Err(libc::EIO));
        assert!(out.iter().all(|&byte| byte == 0xa5));
        assert!(scratch.batch.is_empty() && scratch.expired.is_empty());
        assert_eq!(scratch.batch.capacity(), capacity);
    }

    #[test]
    fn read_pins_two_windows_inline_and_preserves_larger_read_order() {
        let engine = Engine::new();
        let geo = geometry(4 * WINDOW_BLOCKS);
        for index in 0..3 {
            engine.seed_ready(geo, index, vec![index as u8; WINDOW_BYTES]);
        }
        let mut inner = engine.lock();
        let two = engine.pin_segments(
            &mut inner, geo, 0, WINDOW_BLOCKS - 1, WINDOW_BLOCKS + 1, 0, 1,
        ).unwrap();
        assert_eq!(two.len(), 2);
        assert_eq!(two.overflow.capacity(), 0);
        let parts: Vec<_> = two.iter().map(|segment| (segment.src, segment.dst, segment.len)).collect();
        assert_eq!(parts, [(WINDOW_BYTES - BLOCK, 0, BLOCK), (0, BLOCK, BLOCK)]);
        let three = engine.pin_segments(
            &mut inner, geo, 0, 0, 3 * WINDOW_BLOCKS, 0, 2,
        ).unwrap();
        assert_eq!(three.len(), 3);
        assert_eq!(three.overflow.len(), 1);
        for (index, segment) in three.iter().enumerate() {
            assert_eq!(segment.dst, index * WINDOW_BYTES);
            assert_eq!(segment.len, WINDOW_BYTES);
            assert!(segment.bytes.iter().all(|&byte| byte == index as u8));
        }
    }

    #[test]
    fn read_spanning_windows_assembles_bytes_at_the_right_offsets() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        with_pump(&engine, &fake, || {
            let start = WINDOW_BLOCKS - 3;
            let mut out = vec![0_u8; 8 * BLOCK];
            assert_eq!(engine.read(&fake, geo, start, 8, &mut out), Ok(8 * BLOCK));
            expect_data(&out, start, 8);
        });
        let windows: BTreeSet<u64> = fake.submitted().iter().map(|(lba, _)| *lba).collect();
        assert!(windows.contains(&0) && windows.contains(&WINDOW_BLOCKS));
    }

    #[test]
    fn last_window_is_short_at_the_device_end() {
        let engine = Engine::new();
        let fake = Fake::default();
        let capacity = WINDOW_BLOCKS + 5;
        let geo = geometry(capacity);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; 5 * BLOCK];
            assert_eq!(
                engine.read(&fake, geo, WINDOW_BLOCKS, 5, &mut out),
                Ok(5 * BLOCK)
            );
            expect_data(&out, WINDOW_BLOCKS, 5);
            assert_eq!(
                engine.read(&fake, geo, capacity - 1, 2, &mut out),
                Err(libc::EINVAL),
                "read past the device end is rejected"
            );
        });
        assert!(fake.submitted().contains(&(WINDOW_BLOCKS, 5)));
    }

    #[test]
    fn sequential_stream_reads_ahead_and_never_fetches_a_window_twice() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(64 * WINDOW_BLOCKS);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; 13 * BLOCK];
            let mut lba = 0;
            for _ in 0..40 {
                assert_eq!(engine.read(&fake, geo, lba, 13, &mut out), Ok(13 * BLOCK));
                expect_data(&out, lba, 13);
                engine.top_up(&fake);
                lba += 13;
            }
        });
        let submitted = fake.submitted();
        let unique: BTreeSet<_> = submitted.iter().collect();
        assert_eq!(unique.len(), submitted.len(), "each window fetched once");
        let read_windows = (40 * 13) / WINDOW_BLOCKS + 1;
        assert!(
            submitted.len() as u64 > read_windows,
            "the stream must have read ahead of what it consumed"
        );
        assert!(submitted.len() as u64 <= read_windows + MAX_DEPTH + 1);
    }

    #[test]
    fn reads_that_skip_windows_ramp_the_stream_down_to_no_read_ahead() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(512 * WINDOW_BLOCKS);
        let mut last_read_window = 0;
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            // Sequential phase: the stream ramps up to its full depth.
            for window in 0..8_u64 {
                engine
                    .read(&fake, geo, window * WINDOW_BLOCKS, 1, &mut out)
                    .expect("sequential read");
                engine.top_up(&fake);
            }
            // Strided phase: every read skips one window, as a process that
            // faults every other page range of a mapped file does.
            for step in 0..40_u64 {
                let window = 8 + step * 2 + 1;
                engine
                    .read(&fake, geo, window * WINDOW_BLOCKS, 1, &mut out)
                    .expect("strided read");
                engine.top_up(&fake);
                last_read_window = window;
            }
        });
        let farthest = fake
            .submitted()
            .iter()
            .map(|(lba, _)| lba / WINDOW_BLOCKS)
            .max()
            .unwrap();
        assert!(
            farthest <= last_read_window + 8,
            "a skipping stream kept reading {} windows ahead",
            farthest - last_read_window
        );
    }

    #[test]
    fn wasted_read_ahead_lowers_the_depth_cap_and_used_read_ahead_restores_it() {
        let mut inner = Inner::new();
        assert_eq!(inner.depth_cap, MAX_DEPTH);
        // One high-waste epoch shrinks gently (25%) instead of halving sharply.
        for _ in 0..FEEDBACK_EPOCH {
            inner.resolve_ahead(0, 1);
        }
        assert_eq!(inner.depth_cap, MAX_DEPTH * 3 / 4);
        // Sustained waste walks down to INITIAL_DEPTH and never below.
        for _ in 0..10 {
            for _ in 0..FEEDBACK_EPOCH {
                inner.resolve_ahead(0, 1);
            }
        }
        assert_eq!(inner.depth_cap, INITIAL_DEPTH, "never below the initial depth");
        // Recovery is additive (DEPTH_STEP_UP per low-waste epoch), not doubling.
        for _ in 0..FEEDBACK_EPOCH {
            inner.resolve_ahead(1, 0);
        }
        assert_eq!(inner.depth_cap, INITIAL_DEPTH + DEPTH_STEP_UP);
        for _ in 0..12 {
            for _ in 0..FEEDBACK_EPOCH {
                inner.resolve_ahead(1, 0);
            }
        }
        assert_eq!(inner.depth_cap, MAX_DEPTH);
        // A mixed epoch in the hysteresis deadband (25% wasted) holds steady.
        inner.depth_cap = 20;
        for index in 0..FEEDBACK_EPOCH {
            if index % 4 == 0 {
                inner.resolve_ahead(0, 1);
            } else {
                inner.resolve_ahead(1, 0);
            }
        }
        assert_eq!(inner.depth_cap, 20);
        assert_eq!(
            inner.ahead_used_total + inner.ahead_wasted_total,
            25 * FEEDBACK_EPOCH
        );
    }

    #[test]
    fn read_ahead_reserves_demand_headroom_and_shares_across_active_streams() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(256 * WINDOW_BLOCKS);
        fake.hold.store(true, Ordering::Relaxed);
        {
            let mut inner = engine.lock();
            inner.bind(geo);
            for stream_idx in 0..4_u64 {
                let id = inner.next_stream_id;
                inner.next_stream_id += 1;
                inner.streams.push(Stream {
                    id,
                    contiguous_end: stream_idx * 64,
                    seen_ahead: 0,
                    last_window: stream_idx * 64,
                    ahead_end: stream_idx * 64,
                    depth: MAX_DEPTH,
                    run: 8,
                    stamp: stream_idx + 1,
                });
            }
            for stream_idx in 1..=4_u64 {
                engine.read_ahead(&mut inner, &fake, stream_idx, false, TOP_UP_BATCH_LIMIT);
            }
            // Four active streams each get fair share 40/4 = 10, so total in-flight
            // stays capped at AHEAD_IN_FLIGHT_LIMIT (leaving headroom for demand).
            assert_eq!(inner.in_flight, AHEAD_IN_FLIGHT_LIMIT);
            assert!(inner.in_flight < IN_FLIGHT_LIMIT);
            // A further read-ahead call cannot exceed AHEAD_IN_FLIGHT_LIMIT.
            let before = inner.in_flight;
            engine.read_ahead(&mut inner, &fake, 1, false, TOP_UP_BATCH_LIMIT);
            assert_eq!(inner.in_flight, before);
            // A demand fetch can still use the reserved headroom.
            engine.submit(&mut inner, &fake, 255, true).unwrap();
            assert_eq!(inner.in_flight, AHEAD_IN_FLIGHT_LIMIT + 1);
        }
    }

    #[test]
    fn full_stream_table_shares_speculation_even_below_initial_depth() {
        let engine = Engine::new();
        let fake = Fake::default();
        let mut inner = engine.lock();
        inner.bind(geometry(STREAM_LIMIT as u64 * 64 * WINDOW_BLOCKS));
        for n in 0..STREAM_LIMIT as u64 {
            inner.streams.push(Stream {
                id: n + 1,
                contiguous_end: n * 64,
                seen_ahead: 0,
                last_window: n * 64,
                ahead_end: n * 64,
                depth: INITIAL_DEPTH,
                run: 2,
                stamp: n + 1,
            });
        }
        for id in 1..=STREAM_LIMIT as u64 {
            engine.read_ahead(&mut inner, &fake, id, false, TOP_UP_BATCH_LIMIT);
        }
        for stream in &inner.streams {
            assert_eq!(
                stream.ahead_end - stream.last_window,
                (AHEAD_IN_FLIGHT_LIMIT / STREAM_LIMIT) as u64,
            );
        }
    }

    #[test]
    fn demand_refills_after_capacity_wake_without_using_write_slots() {
        let engine = Engine::new();
        let fake = Fake::default();
        let windows = IN_FLIGHT_LIMIT + 1;
        let blocks = windows as u64 * WINDOW_BLOCKS;
        let mut out = vec![0; windows * WINDOW_BYTES];
        with_pump(&engine, &fake, || {
            assert_eq!(engine.read(&fake, geometry(blocks), 0, blocks, &mut out), Ok(out.len()));
        });
        assert_eq!(engine.stats.in_flight_peak.load(Ordering::Relaxed), IN_FLIGHT_LIMIT as u64);
        assert_eq!(fake.submitted().len(), windows);
        expect_data(&out, 0, blocks);
    }

    #[test]
    fn random_reads_do_not_read_ahead() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(64 * WINDOW_BLOCKS);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            for window in [30_u64, 3, 51, 17, 40] {
                let lba = window * WINDOW_BLOCKS + 1;
                assert_eq!(engine.read(&fake, geo, lba, 1, &mut out), Ok(BLOCK));
                engine.top_up(&fake);
            }
        });
        assert_eq!(fake.submitted().len(), 5);
    }

    #[test]
    fn interleaved_sequential_streams_are_tracked_separately() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(256 * WINDOW_BLOCKS);
        let bases = [0_u64, 64 * WINDOW_BLOCKS, 128 * WINDOW_BLOCKS];
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; 13 * BLOCK];
            for step in 0..30 {
                for base in bases {
                    let lba = base + step * 13;
                    assert_eq!(engine.read(&fake, geo, lba, 13, &mut out), Ok(13 * BLOCK));
                    expect_data(&out, lba, 13);
                    engine.top_up(&fake);
                }
            }
        });
        let submitted = fake.submitted();
        for base in bases {
            let ahead = submitted
                .iter()
                .filter(|(lba, _)| *lba >= base && *lba < base + 64 * WINDOW_BLOCKS)
                .count() as u64;
            assert!(
                ahead > (30 * 13) / WINDOW_BLOCKS + 1,
                "stream at {base} must read ahead independently"
            );
        }
    }

    #[test]
    fn concurrent_readers_of_one_window_share_one_fetch() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        fake.hold.store(true, Ordering::Relaxed);
        with_pump(&engine, &fake, || {
            std::thread::scope(|scope| {
                let readers: Vec<_> = (0..4)
                    .map(|i| {
                        let (engine, fake) = (&engine, &fake);
                        scope.spawn(move || {
                            let mut out = vec![0_u8; BLOCK];
                            engine.read(fake, geo, i, 1, &mut out).map(|_| out)
                        })
                    })
                    .collect();
                std::thread::sleep(Duration::from_millis(30));
                fake.hold.store(false, Ordering::Relaxed);
                for (i, reader) in readers.into_iter().enumerate() {
                    let out = reader.join().unwrap().expect("read");
                    expect_data(&out, i as u64, 1);
                }
            });
        });
        assert_eq!(fake.submitted(), vec![(0, WINDOW_BLOCKS)]);
    }

    #[test]
    fn write_invalidation_drops_cached_and_in_flight_windows() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            engine.read(&fake, geo, 2, 1, &mut out).unwrap();
            engine.invalidate_range(7, 2, 1);
            engine.read(&fake, geo, 2, 1, &mut out).unwrap();
        });
        assert_eq!(fake.fetches_of(0), 2, "cached window refetched");

        let engine = Engine::new();
        let fake = Fake::default();
        fake.hold.store(true, Ordering::Relaxed);
        with_pump(&engine, &fake, || {
            std::thread::scope(|scope| {
                let reader = scope.spawn(|| {
                    let mut out = vec![0_u8; BLOCK];
                    engine.read(&fake, geo, 2, 1, &mut out).map(|_| out)
                });
                std::thread::sleep(Duration::from_millis(20));
                // The write lands while the read is in flight: its bytes are old.
                engine.invalidate_range(7, 0, WINDOW_BLOCKS);
                fake.hold.store(false, Ordering::Relaxed);
                let out = reader.join().unwrap().expect("read after stale refetch");
                expect_data(&out, 2, 1);
            });
        });
        assert_eq!(fake.fetches_of(0), 2, "stale fetch dropped, then refetched");
    }

    #[test]
    fn pinned_window_survives_invalidation_without_being_recycled() {
        let engine = Engine::new();
        let geo = geometry(4 * WINDOW_BLOCKS);
        engine.seed_ready(geo, 0, vec![0x5a; WINDOW_BYTES]);
        let segments = {
            let mut inner = engine.lock();
            engine
                .pin_segments(&mut inner, geo, 0, 0, 2, 0, 0)
                .expect("ready window pins")
        };
        engine.invalidate_range(geo.generation, 0, 1);
        assert!(!engine.has_ready(0));
        {
            let mut inner = engine.lock();
            assert!(
                inner.free_buffers.is_empty(),
                "a pinned buffer must not reach the free list"
            );
            // A new fetch taking a buffer must not be handed the pinned one.
            let mut fresh = inner.take_buffer(WINDOW_BYTES);
            fresh.fill(0xff);
        }
        assert_eq!(segments.len(), 1);
        assert!(segments.iter().next().unwrap().bytes[..2 * BLOCK].iter().all(|b| *b == 0x5a));
        // Once the last reader lets go the buffer is recyclable again.
        drop(segments);
        engine.seed_ready(geo, 1, vec![1; WINDOW_BYTES]);
        engine.invalidate_range(geo.generation, WINDOW_BLOCKS, 1);
        assert_eq!(engine.lock().free_buffers.len(), 1);
    }

    #[test]
    fn pinned_window_survives_lru_eviction() {
        let engine = Engine::new();
        let geo = geometry((WINDOW_LIMIT as u64 + 2) * WINDOW_BLOCKS);
        engine.seed_ready(geo, 0, vec![0x77; WINDOW_BYTES]);
        let segments = {
            let mut inner = engine.lock();
            engine
                .pin_segments(&mut inner, geo, 0, 0, 1, 0, 0)
                .expect("ready window pins")
        };
        for index in 1..WINDOW_LIMIT as u64 {
            engine.seed_ready(geo, index, vec![0; 1]);
        }
        {
            let mut inner = engine.lock();
            // The pinned window is the least recently used: it is the victim.
            let victim = inner.eviction_candidate(true).unwrap().expect("cache is full");
            inner.evict_window(victim);
            assert!(!inner.windows.contains_key(&0));
            assert!(inner.free_buffers.is_empty());
        }
        assert!(segments.iter().next().unwrap().bytes.iter().all(|b| *b == 0x77));
    }

    #[test]
    fn refused_speculation_preserves_the_lru_and_success_evicts_only_one_window() {
        let engine = Engine::new();
        let fake = Fake::default();
        let limit = WINDOW_LIMIT as u64;
        let geo = geometry((limit + 2) * WINDOW_BLOCKS);
        for index in 0..limit {
            engine.seed_ready(geo, index, vec![0; 1]);
        }
        let mut inner = engine.lock();
        inner.windows.get_mut(&0).unwrap().ahead = true;
        fake.state.lock().unwrap().fail_submit = Some(libc::EAGAIN);
        assert_eq!(engine.submit(&mut inner, &fake, limit, false), Err(libc::EAGAIN));
        assert!(inner.windows.contains_key(&0));
        assert_eq!(inner.ahead_wasted_total, 0);
        assert_eq!(inner.in_flight, 0);

        assert_eq!(engine.submit(&mut inner, &fake, limit, false), Ok(()));
        assert!(!inner.windows.contains_key(&0));
        assert!(inner.windows.contains_key(&1));
        assert_eq!(inner.windows.len(), WINDOW_LIMIT);
        assert_eq!(inner.ahead_wasted_total, 1);
        assert_eq!(inner.in_flight, 1);
    }

    #[test]
    fn concurrent_readers_copy_while_windows_are_invalidated() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(64 * WINDOW_BLOCKS);
        let stop = AtomicBool::new(false);
        with_pump(&engine, &fake, || {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        engine.invalidate_range(geo.generation, 0, 8 * WINDOW_BLOCKS);
                        std::thread::sleep(Duration::from_micros(100));
                    }
                });
                let mut handles = Vec::new();
                for _ in 0..3 {
                    handles.push(scope.spawn(|| {
                        let mut out = vec![0_u8; 16 * BLOCK];
                        for round in 0..64_u64 {
                            let lba = (round % 8) * WINDOW_BLOCKS + 3;
                            assert_eq!(engine.read(&fake, geo, lba, 16, &mut out), Ok(16 * BLOCK));
                            expect_data(&out, lba, 16);
                        }
                    }));
                }
                for handle in handles {
                    handle.join().unwrap();
                }
                stop.store(true, Ordering::Relaxed);
            });
        });
    }

    #[test]
    fn transport_error_fails_the_reader_and_is_not_cached() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        fake.state.lock().unwrap().fail_collect = Some(libc::EIO);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            assert_eq!(engine.read(&fake, geo, 1, 1, &mut out), Err(libc::EIO));
            assert_eq!(engine.read(&fake, geo, 1, 1, &mut out), Ok(BLOCK));
            expect_data(&out, 1, 1);
        });
        assert_eq!(fake.fetches_of(0), 2);
    }

    #[test]
    fn generation_change_drops_the_cache() {
        let engine = Engine::new();
        let fake = Fake::default();
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            engine.read(&fake, geometry(1024), 0, 1, &mut out).unwrap();
            let next = Geometry::new(8, BLOCK, 1024).unwrap();
            engine.read(&fake, next, 0, 1, &mut out).unwrap();
        });
        assert_eq!(fake.submitted().len(), 2);
    }

    #[test]
    fn streamed_windows_are_evicted_before_the_working_set() {
        let engine = Engine::new();
        let fake = Fake::default();
        let total = (WINDOW_LIMIT as u64 + 40) * WINDOW_BLOCKS;
        let geo = geometry(total);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; BLOCK];
            // A metadata block read once, far from the stream.
            let meta = total - 1;
            engine.read(&fake, geo, meta, 1, &mut out).unwrap();
            let mut chunk = vec![0_u8; 16 * BLOCK];
            let mut lba = 0;
            while lba + 16 <= (WINDOW_LIMIT as u64 + 20) * WINDOW_BLOCKS {
                engine.read(&fake, geo, lba, 16, &mut chunk).unwrap();
                engine.top_up(&fake);
                lba += 16;
            }
            let before = fake.submitted().len();
            engine.read(&fake, geo, meta, 1, &mut out).unwrap();
            assert_eq!(
                fake.submitted().len(),
                before,
                "working set survived the stream"
            );
        });
        let inner = engine.lock();
        assert!(inner.windows.len() <= WINDOW_LIMIT + IN_FLIGHT_LIMIT);
    }

    #[test]
    fn expired_ticket_is_reported_and_its_window_dropped() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(1024);
        fake.hold.store(true, Ordering::Relaxed);
        {
            let mut inner = engine.lock();
            inner.bind(geo);
            engine.submit(&mut inner, &fake, 0, true).unwrap();
            let window = inner.windows.get_mut(&0).unwrap();
            window.submitted = Instant::now() - COMPLETION_TIMEOUT - Duration::from_secs(1);
        }
        let status = engine.pump_once(&fake, &mut PumpScratch::default());
        assert_eq!(status.in_flight, 0);
        assert_eq!(fake.state.lock().unwrap().timed_out.len(), 1);
        assert!(engine.lock().windows.is_empty());
    }

    #[test]
    fn parallel_lanes_out_of_order_chunks_keep_one_stream_and_full_read_ahead() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(256 * WINDOW_BLOCKS);
        // Simulate 4 parallel lanes reading adjacent 15-block (~60 KiB) chunks
        // arriving in permuted groups of 4, plus an occasional lagging chunk
        // delayed by 12 chunks.
        with_pump(&engine, &fake, || {
            let chunk_blocks = 15_u64;
            let mut out = vec![0_u8; chunk_blocks as usize * BLOCK];
            let mut order = Vec::new();
            for group in 0..24_u64 {
                let base = group * 4;
                order.extend([base + 2, base, base + 3, base + 1]);
            }
            // Delay chunk 20 until after chunk 35 to simulate a preempted lane.
            if let Some(pos) = order.iter().position(|&c| c == 20) {
                order.remove(pos);
                order.insert(36, 20);
            }
            for chunk in order {
                let lba = chunk * chunk_blocks;
                assert_eq!(
                    engine.read(&fake, geo, lba, chunk_blocks, &mut out),
                    Ok(chunk_blocks as usize * BLOCK)
                );
                expect_data(&out, lba, chunk_blocks);
                engine.top_up(&fake);
            }
        });
        let inner = engine.lock();
        assert_eq!(
            inner.streams.len(),
            1,
            "parallel lane reordering must stay on one stream instead of fragmenting"
        );
        assert_eq!(
            inner.streams[0].depth, MAX_DEPTH,
            "reordered parallel lanes must not falsely ramp down read-ahead depth"
        );
        let submitted = fake.submitted();
        let unique: BTreeSet<_> = submitted.iter().collect();
        assert_eq!(unique.len(), submitted.len(), "each window fetched once");
    }

    #[test]
    fn wait_snapshot_includes_new_work_and_earliest_actual_expiry() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(4 * WINDOW_BLOCKS);
        let older = Instant::now() - Duration::from_secs(1);
        {
            let mut inner = engine.lock();
            inner.bind(geo);
            engine.submit(&mut inner, &fake, 0, false).unwrap();
            inner.windows.get_mut(&0).unwrap().submitted = older;
        }
        let (first, deadline) = engine.wait_snapshot();
        assert_eq!(first.len(), 1);
        assert_eq!(deadline, Some(older + COMPLETION_TIMEOUT));
        {
            let mut inner = engine.lock();
            engine.submit(&mut inner, &fake, 1, false).unwrap();
        }
        let (second, deadline) = engine.wait_snapshot();
        assert_eq!(second.len(), 2);
        assert_eq!(second[0], first[0]);
        assert_ne!(second[0], second[1]);
        assert_eq!(deadline, Some(older + COMPLETION_TIMEOUT));
    }

    #[test]
    fn bounded_pump_polls_waited_first_and_stops_early_on_pending_tail() {
        struct SelectiveTransport {
            state: Mutex<SelectiveState>,
        }
        #[derive(Default)]
        struct SelectiveState {
            next: u64,
            ready_ids: BTreeSet<u64>,
            polled_ids: Vec<u64>,
            tickets: BTreeMap<u64, (u64, u64)>,
        }
        impl Transport for SelectiveTransport {
            fn submit_read(
                &self,
                generation: u64,
                lba: u64,
                block_count: u64,
                _byte_len: usize,
            ) -> Result<DvmBlockTicketWire, i32> {
                let mut state = self.state.lock().unwrap();
                state.next += 1;
                let id = state.next;
                state.tickets.insert(id, (lba, block_count));
                Ok(DvmBlockTicketWire {
                    generation,
                    request_id: id,
                    data_slot: (id % 64) as u32,
                    ..DvmBlockTicketWire::default()
                })
            }
            fn try_collect(&self, ticket: DvmBlockTicketWire, buf: &mut [u8]) -> Result<bool, i32> {
                let mut state = self.state.lock().unwrap();
                state.polled_ids.push(ticket.request_id);
                if !state.ready_ids.contains(&ticket.request_id) {
                    return Ok(false);
                }
                let (lba, count) = state.tickets.remove(&ticket.request_id).ok_or(libc::EIO)?;
                for block in 0..count as usize {
                    buf[block * BLOCK..(block + 1) * BLOCK].fill((lba as usize + block) as u8);
                }
                Ok(true)
            }
            fn cancel(&self, _ticket: DvmBlockTicketWire) {}
            fn timed_out(&self, _ticket: DvmBlockTicketWire) {}
        }

        let engine = Engine::new();
        let transport = SelectiveTransport {
            state: Mutex::new(SelectiveState::default()),
        };
        let geo = geometry(32 * WINDOW_BLOCKS);
        {
            let mut inner = engine.lock();
            inner.bind(geo);
            for index in 0..16_u64 {
                engine.submit(&mut inner, &transport, index, false).unwrap();
            }
            // Mark window 15 (newest ticket, request_id=16) as actively waited.
            if let Some(Window {
                state: State::InFlight { waited, .. },
                ..
            }) = inner.windows.get_mut(&15)
            {
                *waited = true;
            }
        }
        {
            let mut st = transport.state.lock().unwrap();
            // Windows 0, 1, 2 (ids 1, 2, 3) and waited window 15 (id 16) are ready;
            // windows 3..14 (ids 4..15) are still pending.
            st.ready_ids.extend([1, 2, 3, 16]);
        }
        let mut scratch = PumpScratch::default();
        let status = engine.pump_once_bounded(&transport, &mut scratch, true);
        assert_eq!(status.progressed, 4);
        assert_eq!(status.in_flight, 12);
        assert!(status.truncated);
        assert!(!status.has_waited);
        let polled = transport.state.lock().unwrap().polled_ids.clone();
        // Waited window (id 16) must be polled FIRST, followed by oldest ready
        // tickets (1, 2, 3), then exactly EARLY_STOP_CONSECUTIVE_PENDING misses.
        assert_eq!(polled[0], 16);
        assert_eq!(&polled[1..4], &[1, 2, 3]);
        assert_eq!(polled.len(), 4 + EARLY_STOP_CONSECUTIVE_PENDING);
        assert!(engine.has_ready(15));
        assert!(engine.has_ready(0) && engine.has_ready(1) && engine.has_ready(2));
        // Mark remaining windows ready and verify a full sweep collects all 12.
        {
            let mut st = transport.state.lock().unwrap();
            for id in 4..=15 {
                st.ready_ids.insert(id);
            }
        }
        let status2 = engine.pump_once_bounded(&transport, &mut scratch, false);
        assert_eq!(status2.progressed, 12);
        assert_eq!(status2.in_flight, 0);
        assert!(!status2.truncated);
        for index in 0..16_u64 {
            assert!(engine.has_ready(index));
        }
    }

    #[test]
    fn top_up_bounds_each_refill_batch_and_retains_hint_until_full() {
        let engine = Engine::new();
        let fake = Fake::default();
        let geo = geometry(128 * WINDOW_BLOCKS);
        with_pump(&engine, &fake, || {
            let mut out = vec![0_u8; WINDOW_BYTES];
            // Ramp stream up to full MAX_DEPTH without calling top_up yet.
            for w in 0..8_u64 {
                engine
                    .read(&fake, geo, w * WINDOW_BLOCKS, WINDOW_BLOCKS, &mut out)
                    .unwrap();
            }
        });
        // Reset ahead_end back to last_window to force a full MAX_DEPTH refill.
        {
            let mut inner = engine.lock();
            inner.streams[0].depth = MAX_DEPTH;
            inner.streams[0].ahead_end = inner.streams[0].last_window;
            engine.topup_hint.store(true, Ordering::Relaxed);
        }
        let before = fake.submitted().len();
        engine.top_up(&fake);
        let after_first = fake.submitted().len();
        assert!(after_first - before <= TOP_UP_BATCH_LIMIT);
        assert!(
            engine.needs_top_up(),
            "top_up must retain topup_hint when more windows remain below target depth"
        );
    }

    #[test]
    fn speculative_read_ahead_reserves_demand_slots_and_protects_demand_cache() {
        let engine = Engine::new();
        let limit = WINDOW_LIMIT as u64;
        let geo = geometry((limit + 64) * WINDOW_BLOCKS);

        // Fill cache exclusively with hot demand windows (ahead = false, stamp > 0).
        for index in 0..limit {
            engine.seed_ready(geo, index, vec![0; 1]);
        }
        {
            let inner = engine.lock();
            // Speculative read-ahead must refuse to evict hot demand entries.
            assert_eq!(inner.eviction_candidate(false), Err(libc::EAGAIN));
            // Demand fetch is still allowed to evict the oldest ready entry.
            assert!(inner.eviction_candidate(true).unwrap().is_some());
        }

        // Verify a waited demand read does not globally stall sequential
        // read-ahead; slot headroom is enforced by AHEAD_IN_FLIGHT_LIMIT.
        let engine2 = Engine::new();
        let fake2 = Fake::default();
        let geo2 = geometry(128 * WINDOW_BLOCKS);
        fake2.hold.store(true, Ordering::Relaxed);
        {
            let mut inner = engine2.lock();
            inner.bind(geo2);
            engine2.submit(&mut inner, &fake2, 50, true).unwrap();
            assert_eq!(inner.in_flight, 1);
            inner.streams.push(Stream {
                id: 1,
                contiguous_end: 0,
                seen_ahead: 0,
                last_window: 0,
                ahead_end: 0,
                depth: MAX_DEPTH,
                run: 8,
                stamp: 1,
            });
            engine2.topup_hint.store(true, Ordering::Relaxed);
        }
        let before = fake2.submitted().len();
        engine2.top_up(&fake2);
        let added = fake2.submitted().len() - before;
        assert!(
            added > 0 && added <= TOP_UP_BATCH_LIMIT,
            "top_up must keep sequential read-ahead moving within batch limit (added={added})"
        );
        {
            let inner = engine2.lock();
            assert_eq!(inner.in_flight, 1 + added);
            assert!(inner.in_flight <= AHEAD_IN_FLIGHT_LIMIT);
        }
        fake2.hold.store(false, Ordering::Relaxed);
        let status = engine2.pump_once(&fake2, &mut PumpScratch::default());
        assert!(status.progressed >= 1);
        assert!(engine2.has_ready(50));
    }
