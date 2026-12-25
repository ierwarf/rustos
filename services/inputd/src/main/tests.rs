    #[test]
    fn wait_broker_errnos_never_become_a_retry_loop() {
        use super::{dvm_wait_outcome, DvmWaitOutcome};
        assert_eq!(dvm_wait_outcome(libc::EINTR), DvmWaitOutcome::Continue);
        assert_eq!(dvm_wait_outcome(libc::ETIMEDOUT), DvmWaitOutcome::Expired);
        // ENODEV (sticky refusal) and EBUSY no longer mean "sleep and retry".
        for errno in [libc::ENODEV, libc::EBUSY, libc::EPERM, libc::EINVAL] {
            assert_eq!(dvm_wait_outcome(errno), DvmWaitOutcome::Refused);
        }
    }

    #[test]
    fn admission_budget_runs_from_the_first_wait_and_expires_at_zero() {
        use super::{dvm_admission_remaining_ns, DVM_ADMISSION_TIMEOUT_NS};
        assert_eq!(dvm_admission_remaining_ns(1_000, 1_000), DVM_ADMISSION_TIMEOUT_NS);
        assert_eq!(
            dvm_admission_remaining_ns(1_000, 1_000 + DVM_ADMISSION_TIMEOUT_NS - 1),
            1
        );
        assert_eq!(dvm_admission_remaining_ns(1_000, 1_000 + DVM_ADMISSION_TIMEOUT_NS), 0);
        assert_eq!(dvm_admission_remaining_ns(5_000, 1_000), DVM_ADMISSION_TIMEOUT_NS);
    }

    #[test]
    fn wait_loop_has_no_sleep_or_backoff_between_broker_calls() {
        let source = include_str!("dvm_ingress.rs");
        let start = source.rfind("fn wait_for_dvm_ingress").unwrap();
        let end = source[start..].find("fn log_dvm_ingress_observations").unwrap();
        let body = &source[start..start + end];
        assert!(!body.contains("thread::sleep"));
        assert!(!body.contains("BACKOFF"));
    }

    use super::{
        ingest_batch_needs_immediate_retry, lock_input_queue,
        validate_commercial_request, DvmIngressLogState,
        InputQueue, SharedInputQueueState, INPUTD_INGEST_MAX_EVENTS,
    };
    use crate::dvm_session_sync;
    use rustos_user_abi::syscall::{
        CommercialMaxProtocolRequest, InputPointerPacketWire,
        InputPointerPositionWire, COMMERCIAL_MAX_INPUTD_OP_INPUT_READER,
        COMMERCIAL_MAX_PROTOCOL_INPUTD, INPUTD_ACCESS_NATIVE,
    };
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    #[test]
    fn netd_dvm_session_request_uses_one_nonzero_transaction_end() {
        let deadline = rustos_user_abi::deadline::AbsoluteDeadline::after(2_000_000, 80_000_000);
        let (request, waiter_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            deadline,
            42_000_000,
        )
        .expect("deadline still has budget");

        assert_eq!(request.deadline_ns, deadline.end_ns());
        assert_eq!(request.operation_lo, deadline.end_ns());
        assert_ne!(request.deadline_ns, 0);
        assert_eq!(waiter_ms, 40);
        let (retry, retry_waiter_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            deadline,
            81_999_999,
        )
        .expect("the final nanosecond rounds up to one bounded millisecond");
        assert_eq!(retry, request);
        assert_eq!(retry_waiter_ms, 1);
        assert_eq!(
            super::netd_dvm_session_request_with_deadline(
                7,
                rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
                41,
                43,
                deadline,
                deadline.end_ns(),
            ),
            Err(libc::ETIMEDOUT)
        );

        let transaction = rustos_user_abi::deadline::AbsoluteDeadline::after(0, 5_000_000_000);
        let (request, call_cap_ms) = super::netd_dvm_session_request_with_deadline(
            7,
            rustos_user_abi::syscall::NETD_DVM_SESSION_GRANT,
            41,
            43,
            transaction,
            0,
        )
        .expect("five-second transaction is live");
        assert_eq!(request.deadline_ns, transaction.end_ns());
        assert_eq!(call_cap_ms, dvm_session_sync::CALL_DEADLINE_MS);
        assert!(
            u64::from(call_cap_ms).saturating_mul(rustos_user_abi::deadline::NANOS_PER_MILLI)
                < transaction.end_ns(),
            "interactive call cap must not replace the immutable transaction end"
        );
    }

    fn pointer_motion(dx: i32, dy: i32) -> input_evdev::InputEvent {
        input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_MOTION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: dx,
            value1: dy,
            modifiers: 0,
            text: 0,
        }
    }

    #[test]
    fn ingestion_handoff_prevents_hot_reader_mutex_barging() {
        let queue = Arc::new(SharedInputQueueState::new());
        let held = queue.reader().unwrap();
        let (tx, rx) = mpsc::channel();
        let (announced, announcement) = mpsc::channel();

        let ingestion_queue = Arc::clone(&queue);
        let ingestion_tx = tx.clone();
        let ingestion = std::thread::spawn(move || {
            let _guard = ingestion_queue.ingress_with(|| announced.send(()).unwrap()).unwrap();
            ingestion_tx.send("ingestion").unwrap();
        });
        announcement.recv_timeout(Duration::from_secs(1))
            .expect("ingestion did not declare handoff");

        let reader_queue = Arc::clone(&queue);
        let reader = std::thread::spawn(move || {
            let _guard = lock_input_queue(&reader_queue);
            tx.send("reader").unwrap();
        });
        drop(held);

        assert_eq!(
            rx.recv_timeout(Duration::from_secs(1)).unwrap(),
            "ingestion"
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), "reader");
        ingestion.join().unwrap();
        reader.join().unwrap();
    }

    fn pointer_position(x: i32, y: i32) -> input_evdev::InputEvent {
        input_evdev::InputEvent {
            kind: input_evdev::INPUT_KIND_POINTER_POSITION,
            action: input_evdev::INPUT_ACTION_NONE,
            code: 0,
            value0: x,
            value1: y,
            modifiers: 0,
            text: 0,
        }
    }

    #[test]
    fn readiness_generation_closes_empty_queue_lost_wake_window() {
        let queue = Arc::new(SharedInputQueueState::new());
        let initial = lock_input_queue(&queue).readiness_generation;
        lock_input_queue(&queue).push(pointer_motion(1, 0));
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 1);
        lock_input_queue(&queue).push(pointer_motion(2, 0));
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 1);
        assert!(lock_input_queue(&queue).pop_front().is_some());
        assert_eq!(lock_input_queue(&queue).readiness_generation, initial + 2);
    }

    fn pointer_packet(buttons: u8, dx: i16, dy: i16) -> InputPointerPacketWire {
        InputPointerPacketWire {
            buttons,
            reserved0: [0; 3],
            dx,
            dy,
            wheel_vertical: 0,
            wheel_horizontal: 0,
        }
    }

    #[test]
    fn inputd_queue_coalesces_pointer_motion_samples() {
        let mut queue = InputQueue::default();
        queue.push(pointer_motion(3, -2));
        queue.push(pointer_motion(4, -6));

        assert_eq!(queue.len(), 1);
        let event = queue.pop_front().unwrap();
        assert_eq!(event.value0, 7);
        assert_eq!(event.value1, -8);
    }

    #[test]
    fn inputd_keeps_relative_reversals_on_either_axis() {
        let mut queue = InputQueue::default();
        for (dx, dy) in [(20, 0), (-20, 2), (-1, -2)] {
            queue.push(pointer_motion(dx, dy));
        }
        for (dx, dy) in [(20, 0), (-20, 2), (-1, -2)] {
            let event = queue.pop_front().unwrap();
            assert_eq!((event.value0, event.value1), (dx, dy));
        }
        assert!(queue.is_empty());
    }

    fn assert_pointer_position(event: input_evdev::InputEvent, x: i32, y: i32) {
        assert_eq!(event.kind, input_evdev::INPUT_KIND_POINTER_POSITION);
        assert_eq!((event.value0, event.value1), (x, y));
    }

    #[test]
    fn inputd_keeps_distinct_absolute_samples_for_desktop_validation() {
        let mut queue = InputQueue::default();
        queue.push(pointer_position(10, 20));
        queue.push(pointer_position(10, 20));
        queue.push(pointer_position(30, 40));

        assert_eq!(queue.len(), 2);
        assert_pointer_position(queue.pop_front().unwrap(), 10, 20);
        assert_pointer_position(queue.pop_front().unwrap(), 30, 40);
    }

    #[test]
    fn device_coordinates_do_not_consume_button_or_wheel_edges() {
        let mut queue = InputQueue::default();
        let position = InputPointerPositionWire {
            x: 1600,
            y: 900,
            buttons: input_evdev::POINTER_BUTTON_LEFT as u8,
            ..InputPointerPositionWire::default()
        };
        queue.push_dvm_pointer_position(position);
        assert_pointer_position(queue.pop_front().unwrap(), 1600, 900);
        assert_eq!(queue.pop_front().unwrap().action, input_evdev::INPUT_ACTION_PRESSED);

        queue.push_dvm_pointer_position(InputPointerPositionWire {
            buttons: 0,
            wheel_vertical: -1,
            ..position
        });
        assert_pointer_position(queue.pop_front().unwrap(), 1600, 900);
        let wheel = queue.pop_front().unwrap();
        assert_eq!(wheel.kind, input_evdev::INPUT_KIND_POINTER_SCROLL);
        assert_eq!(wheel.value0, -1);
        let release = queue.pop_front().unwrap();
        assert_eq!(release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(release.code, input_evdev::POINTER_BUTTON_LEFT);
        assert!(queue.is_empty());
    }

    #[test]
    fn inputd_queue_preserves_pointer_button_edges_between_positions() {
        let mut queue = InputQueue::default();
        queue.push(pointer_position(10, 20));
        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));
        queue.push(pointer_position(30, 40));

        assert_eq!(queue.len(), 3);
        assert_eq!(
            queue.pop_front().unwrap().kind,
            input_evdev::INPUT_KIND_POINTER_POSITION
        );
        let button = queue.pop_front().unwrap();
        assert_eq!(button.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(button.action, input_evdev::INPUT_ACTION_PRESSED);
        let position = queue.pop_front().unwrap();
        assert_eq!(position.kind, input_evdev::INPUT_KIND_POINTER_POSITION);
        assert_eq!(position.value0, 30);
        assert_eq!(position.value1, 40);
    }

    #[test]
    fn inputd_queue_overflow_drops_lossy_pointer_samples_before_button_edges() {
        let mut queue = InputQueue::default();
        for index in 0..super::INPUTD_QUEUE_MAX_EVENTS {
            queue
                .events
                .push_back(pointer_position(index as i32, index as i32));
        }

        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));

        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert_eq!(queue.dropped_lossy, 1);
        assert_eq!(queue.dropped_discrete, 0);
        assert!(queue.events.iter().any(|event| {
            event.kind == input_evdev::INPUT_KIND_POINTER_BUTTON
                && event.action == input_evdev::INPUT_ACTION_PRESSED
        }));
    }

    #[test]
    fn overflow_never_drops_release_while_press_or_lossy_exist() {
        use input_evdev::*;
        let key = |code: u32, action: u16| InputEvent {
            kind: INPUT_KIND_KEYBOARD,
            action,
            code,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        let mut queue = InputQueue::default();
        queue.events.push_back(key(5, INPUT_ACTION_PRESSED));
        queue.events.push_back(key(5, INPUT_ACTION_RELEASED));
        for code in 0..super::INPUTD_QUEUE_MAX_EVENTS as u32 - 2 {
            queue.events.push_back(key(100 + code % 120, INPUT_ACTION_RELEASED));
        }
        // Full of releases plus one press: a new release evicts the old press.
        queue.push(key(9, INPUT_ACTION_RELEASED));
        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert!(queue.events.iter().all(|e| e.action == INPUT_ACTION_RELEASED));
        assert!(queue.events.iter().any(|e| e.code == 9));
        assert_eq!(queue.dropped_discrete, 1);
        // Only releases left: a new press is shed, never a release.
        queue.push(key(7, INPUT_ACTION_PRESSED));
        assert!(queue.events.iter().all(|e| e.action == INPUT_ACTION_RELEASED));
        assert_eq!(queue.dropped_discrete, 2);
        // A new release replaces an older duplicate release only.
        queue.push(key(9, INPUT_ACTION_RELEASED));
        assert_eq!(queue.events.iter().filter(|e| e.code == 9).count(), 1);
        assert_eq!(queue.dropped_discrete, 3);
    }

    #[test]
    fn overflow_sheds_repeat_and_scroll_before_discrete() {
        use input_evdev::*;
        let mk = |kind, action, code| InputEvent {
            kind,
            action,
            code,
            value0: 1,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        let mut queue = InputQueue::default();
        queue.events.push_back(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_REPEATED, 4));
        queue.events.push_back(mk(INPUT_KIND_POINTER_SCROLL, INPUT_ACTION_NONE, 0));
        while queue.events.len() < super::INPUTD_QUEUE_MAX_EVENTS {
            queue
                .events
                .push_back(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 4));
        }
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 6));
        assert!(!queue.events.iter().any(|e| e.action == INPUT_ACTION_REPEATED));
        assert_eq!(queue.dropped_lossy, 1);
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_RELEASED, 7));
        assert!(!queue.events.iter().any(|e| e.kind == INPUT_KIND_POINTER_SCROLL));
        assert_eq!(queue.dropped_discrete, 0);
        // A repeat or scroll arriving at an all-discrete full queue is shed itself.
        queue.push(mk(INPUT_KIND_KEYBOARD, INPUT_ACTION_REPEATED, 4));
        queue.push(mk(INPUT_KIND_POINTER_SCROLL, INPUT_ACTION_NONE, 0));
        assert_eq!(queue.len(), super::INPUTD_QUEUE_MAX_EVENTS);
        assert_eq!(queue.dropped_lossy, 4);
    }

    #[test]
    fn evdev_read_skips_unmappable_events_instead_of_reporting_no_data() {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        let key = |code: u32, action: u16| InputEvent {
            kind: INPUT_KIND_KEYBOARD,
            action,
            code,
            value0: 0,
            value1: 0,
            modifiers: 0,
            text: 0,
        };
        queue.push(key(0xFFFF_0000, INPUT_ACTION_PRESSED));
        let mut payload = [0u8; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let want = 3 * std::mem::size_of::<LinuxInputEvent>();
        // Only an unmappable event queued: consumed, nothing to report.
        assert_eq!(super::fill_evdev_payload(&mut queue, &mut payload, want), Ok(0));
        assert!(queue.is_empty());
        // A leading unmappable event does not hide the mappable one behind it.
        queue.push(key(0xFFFF_0000, INPUT_ACTION_PRESSED));
        queue.push(key(KeyCode::A as u32, INPUT_ACTION_PRESSED));
        let n = super::fill_evdev_payload(&mut queue, &mut payload, want).unwrap();
        assert_eq!(n, 2 * std::mem::size_of::<LinuxInputEvent>());
        assert!(queue.is_empty());
    }

    #[test]
    fn rejected_read_copyout_preserves_native_prefix_and_evdev_suffix() {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        let mut payload = [0; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let motion = pointer_motion(3, -7);
        queue.push(motion);
        let native_request = super::InputdIpcRequest {
            access: super::INPUTD_ACCESS_NATIVE,
            requested_len: size_of::<InputEvent>() as u64,
            ..Default::default()
        };
        assert_eq!(super::dispatch_read(&native_request, &mut queue, &mut payload, |_, bytes| {
            let got = super::read_unaligned::<InputEvent>(bytes);
            assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
            Err(libc::EFAULT)
        }), Err(libc::EFAULT));
        assert_eq!(queue.events.len(), 1);
        let got = queue.events.front().unwrap();
        assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
        assert!(queue.evdev_tail.is_empty());

        let evdev_request = super::InputdIpcRequest {
            access: super::INPUTD_ACCESS_EVDEV,
            requested_len: size_of::<LinuxInputEvent>() as u64,
            ..Default::default()
        };
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, _| {
            Err(libc::ETIMEDOUT)
        }), Err(libc::ETIMEDOUT));
        assert_eq!(queue.events.len(), 1);
        let got = queue.events.front().unwrap();
        assert_eq!((got.kind, got.value0, got.value1), (motion.kind, motion.value0, motion.value1));
        assert!(queue.evdev_tail.is_empty());
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, _| Ok(())),
            Ok(size_of::<LinuxInputEvent>()));
        assert!(queue.events.is_empty());
        let tail = queue.evdev_tail.clone();
        assert!(!tail.is_empty());
        assert_eq!(super::dispatch_read(&evdev_request, &mut queue, &mut payload, |_, bytes| {
            assert_eq!(Some(super::read_unaligned::<LinuxInputEvent>(bytes)), tail.front().copied());
            Err(libc::EFAULT)
        }), Err(libc::EFAULT));
        assert_eq!(queue.evdev_tail, tail);
        assert_eq!(queue.levels(), [false, true]);
    }

    #[test]
    fn single_record_evdev_reads_keep_packet_suffix_readable() {
        use input_evdev::*;
        let queue = Arc::new(SharedInputQueueState::new());
        let mut payload = [0u8; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let record = size_of::<LinuxInputEvent>();
        let motion = pointer_motion(1, 2);
        let mut packet = [LinuxInputEvent::default(); MAX_EVDEV_EVENTS_PER_INPUT_EVENT];
        let count = translate_input_events_to_evdev(&[motion], &mut packet).unwrap();
        lock_input_queue(&queue).push(motion);
        for (index, expected) in packet[..count].iter().enumerate() {
            let mut shared = lock_input_queue(&queue);
            assert_eq!(super::fill_evdev_payload(&mut shared, &mut payload, record - 1), Err(libc::EINVAL));
            assert_eq!(super::fill_evdev_payload(&mut shared, &mut payload, record), Ok(record));
            assert_eq!(super::read_unaligned::<LinuxInputEvent>(&payload[..record]), *expected);
            assert_eq!(shared.levels(), [false, index + 1 < count]);
        }
        assert_eq!(lock_input_queue(&queue).levels(), [false, false]);
    }

    fn wrapped_read_queue() -> InputQueue {
        use input_evdev::*;
        let mut queue = InputQueue::default();
        queue.events = std::collections::VecDeque::with_capacity(8);
        for index in 0..queue.events.capacity() {
            let event = match index % 4 {
                0 => pointer_position(index as i32, 17),
                _ => InputEvent {
                    kind: INPUT_KIND_KEYBOARD,
                    action: if index % 4 == 1 { INPUT_ACTION_PRESSED } else { INPUT_ACTION_RELEASED },
                    code: if index % 4 == 2 { u32::MAX } else { KeyCode::A as u32 },
                    value0: 0,
                    value1: 0,
                    modifiers: index as u32,
                    text: 0,
                },
            };
            queue.events.push_back(event);
        }
        // Move the physical head without making the logical data contiguous.
        for _ in 0..3 {
            let event = queue.events.pop_front().unwrap();
            queue.events.push_back(event);
        }
        assert!(!queue.events.as_slices().1.is_empty());
        queue
    }

    #[test]
    fn native_bulk_read_preserves_wrapped_order_partial_drain_and_padding() {
        let shared = Arc::new(SharedInputQueueState::new());
        *lock_input_queue(&shared) = wrapped_read_queue();
        let mut queue = lock_input_queue(&shared);
        let mut expected = Vec::new();
        for event in &queue.events {
            expected.extend_from_slice(&event.kind.to_ne_bytes());
            expected.extend_from_slice(&event.action.to_ne_bytes());
            expected.extend_from_slice(&event.code.to_ne_bytes());
            expected.extend_from_slice(&event.value0.to_ne_bytes());
            expected.extend_from_slice(&event.value1.to_ne_bytes());
            expected.extend_from_slice(&event.modifiers.to_ne_bytes());
            expected.extend_from_slice(&event.text.to_ne_bytes());
        }
        let event_size = std::mem::size_of::<input_evdev::InputEvent>();
        let first_bytes = (queue.events.as_slices().0.len() + 1) * event_size;
        let mut payload = [0xa5; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let generation = queue.readiness_generation;
        assert_eq!(super::fill_native_payload(&mut queue, &mut payload, first_bytes + 1), Ok(first_bytes));
        assert_eq!(&payload[..first_bytes], &expected[..first_bytes]);
        assert!(payload[first_bytes..].iter().all(|&byte| byte == 0xa5));
        assert_eq!(queue.readiness_generation, generation);
        payload.fill(0xa5);
        let rest = expected.len() - first_bytes;
        assert_eq!(super::fill_native_payload(&mut queue, &mut payload, usize::MAX), Ok(rest));
        assert_eq!(&payload[..rest], &expected[first_bytes..]);
        assert!(payload[rest..].iter().all(|&byte| byte == 0xa5));
        assert!(queue.is_empty());
        drop(queue);
        assert_eq!(lock_input_queue(&shared).readiness_generation, generation + 1);
    }

    #[test]
    fn evdev_bulk_read_matches_contiguous_translation_across_deque_wrap() {
        use input_evdev::*;
        let shared = Arc::new(SharedInputQueueState::new());
        *lock_input_queue(&shared) = wrapped_read_queue();
        let mut queue = lock_input_queue(&shared);
        let input: Vec<_> = queue.events.iter().copied().collect();
        let capacity = input.len() * MAX_EVDEV_EVENTS_PER_INPUT_EVENT;
        let mut expected = vec![LinuxInputEvent::default(); capacity];
        let count = translate_input_events_to_evdev(&input, &mut expected).unwrap();
        let event_size = std::mem::size_of::<LinuxInputEvent>();
        let mut payload = [0xa5; super::INPUTD_READ_PAYLOAD_CAPACITY];
        let generation = queue.readiness_generation;
        let written = super::fill_evdev_payload(&mut queue, &mut payload, capacity * event_size).unwrap();
        assert_eq!(written, count * event_size);
        for (index, expected) in expected[..count].iter().enumerate() {
            let offset = index * event_size;
            assert_eq!(super::read_unaligned::<LinuxInputEvent>(&payload[offset..]), *expected);
        }
        assert!(payload[written..].iter().all(|&byte| byte == 0xa5));
        assert!(queue.is_empty());
        drop(queue);
        assert_eq!(lock_input_queue(&shared).readiness_generation, generation + 1);
    }

    #[test]
    fn inputd_queue_owns_pointer_button_edges_from_raw_reports() {
        let mut queue = InputQueue::default();
        queue.push_dvm_pointer_packet(pointer_packet(1, 7, -3));

        assert_eq!(queue.len(), 2);
        let motion = queue.pop_front().unwrap();
        assert_eq!(motion.kind, input_evdev::INPUT_KIND_POINTER_MOTION);
        assert_eq!(motion.value0, 7);
        assert_eq!(motion.value1, -3);
        let button = queue.pop_front().unwrap();
        assert_eq!(button.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(button.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(button.code, input_evdev::POINTER_BUTTON_LEFT);

        queue.push_dvm_pointer_packet(pointer_packet(0, 0, 0));
        let release = queue.pop_front().unwrap();
        assert_eq!(release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(release.code, input_evdev::POINTER_BUTTON_LEFT);
    }

    #[test]
    fn inputd_dvm_reset_releases_dvm_keyboard_and_pointer_state() {
        let mut queue = InputQueue::default();
        queue.push_dvm_linux_key(29, input_evdev::INPUT_ACTION_PRESSED);
        queue.push_dvm_linux_key(30, input_evdev::INPUT_ACTION_PRESSED);
        let _ = queue.pop_front();
        let _ = queue.pop_front();
        queue.push_dvm_pointer_packet(pointer_packet(1, 0, 0));
        let press = queue.pop_front().unwrap();
        assert_eq!(press.action, input_evdev::INPUT_ACTION_PRESSED);

        queue.reset_dvm_input();
        let ctrl_release = queue.pop_front().unwrap();
        assert_eq!(ctrl_release.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(ctrl_release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert_eq!(ctrl_release.modifiers, 0);
        let key_release = queue.pop_front().unwrap();
        assert_eq!(key_release.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(key_release.action, input_evdev::INPUT_ACTION_RELEASED);
        let pointer_release = queue.pop_front().unwrap();
        assert_eq!(pointer_release.kind, input_evdev::INPUT_KIND_POINTER_BUTTON);
        assert_eq!(pointer_release.action, input_evdev::INPUT_ACTION_RELEASED);
        assert!(queue.is_empty());
    }

    #[test]
    fn dvm_linux_evdev_key_preserves_text_and_modifier_policy() {
        let mut queue = InputQueue::default();
        // Linux KEY_LEFTSHIFT then KEY_A: only inputd translates the Linux
        // codes and computes the printable native event.
        queue.push_dvm_linux_key(42, input_evdev::INPUT_ACTION_PRESSED);
        queue.push_dvm_linux_key(30, input_evdev::INPUT_ACTION_PRESSED);

        let shift = queue.pop_front().unwrap();
        assert_eq!(shift.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(shift.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_ne!(shift.modifiers, 0);

        let a = queue.pop_front().unwrap();
        assert_eq!(a.kind, input_evdev::INPUT_KIND_KEYBOARD);
        assert_eq!(a.action, input_evdev::INPUT_ACTION_PRESSED);
        assert_eq!(a.text, b'A' as u32);
        assert_eq!(queue.take_dvm_ingress_observations(), (true, false));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, false));
    }

    #[test]
    fn dvm_korean_keys_are_not_alt_or_ctrl_and_keep_their_edges() {
        use input_evdev::{INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED, KeyCode};

        let mut queue = InputQueue::default();
        for (linux, key) in [(122, KeyCode::Hangul), (123, KeyCode::Hanja)] {
            for action in [INPUT_ACTION_PRESSED, INPUT_ACTION_RELEASED] {
                queue.push_dvm_linux_key(linux, action);
                let event = queue.pop_front().unwrap();
                assert_eq!((event.code, event.action), (key as u32, action));
                assert_eq!((event.modifiers, event.text), (0, 0));
            }
        }
    }

    #[test]
    fn dvm_pointer_observation_requires_a_real_packet_change() {
        let mut queue = InputQueue::default();
        queue.push_dvm_pointer_packet(pointer_packet(0, 0, 0));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, false));

        queue.push_dvm_pointer_packet(pointer_packet(1, 3, -2));
        assert_eq!(queue.take_dvm_ingress_observations(), (false, true));
    }

    #[test]
    fn dvm_ingress_lifecycle_markers_are_claimed_once_across_workers() {
        let state = DvmIngressLogState::default();
        assert_eq!(state.claim(true, false), (true, false));
        assert_eq!(state.claim(true, true), (false, true));
        assert_eq!(state.claim(true, true), (false, false));
    }

    #[test]
    fn full_dvm_ingest_batch_retries_without_requiring_another_irq() {
        assert!(!ingest_batch_needs_immediate_retry(0));
        assert!(!ingest_batch_needs_immediate_retry(
            INPUTD_INGEST_MAX_EVENTS - 1
        ));
        assert!(ingest_batch_needs_immediate_retry(INPUTD_INGEST_MAX_EVENTS));
    }

    #[test]
    fn commercial_reader_rejects_noncanonical_access_values() {
        let mut request = CommercialMaxProtocolRequest::default();
        request.header.protocol = COMMERCIAL_MAX_PROTOCOL_INPUTD;
        request.header.op = COMMERCIAL_MAX_INPUTD_OP_INPUT_READER;
        request.arg0 = u64::from(INPUTD_ACCESS_NATIVE);
        assert_eq!(validate_commercial_request(&request), Ok(()));

        request.arg0 |= 1_u64 << 32;
        assert_eq!(validate_commercial_request(&request), Err(libc::EINVAL));
    }
