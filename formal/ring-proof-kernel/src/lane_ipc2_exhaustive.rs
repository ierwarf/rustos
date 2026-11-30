//! Exhaustive-enumeration tests of lane_ipc2.
//!
//! Plain `#[test]`s over the verbatim (`kv`) modules: every operation sequence
//! up to a depth is run against a reference model written from the contract,
//! not from the code.

mod exhaustive {
    use crate::lane_ipc2::kv::ipc2_virtual_table::{
        decode_token, is_virtual_reply_token, VirtualTable, MAX_VIRTUAL_GENERATION, VIRTUAL_SLOT_COUNT,
    };
    use crate::lane_ipc2::kv::{
        CancelledCallDisposition, EndpointWakeSet, FastEndpointResponseTake, IpcError,
        ReplySchedulingContextCustody,
    };
    use std::vec::Vec;

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Reserve,
        Take(usize),
        Complete(usize),
        CompleteTooBig(usize),
        TakeResponse(usize),
        Cancel(usize),
        Rollback(usize),
        Fail,
        CancelForTask,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum State {
        Ready,
        Taken,
        Resp,
        Err,
        Gone,
    }

    #[derive(Clone, Copy, Debug)]
    struct Call {
        token: u64,
        state: State,
        used: bool,
        custody: bool,
    }

    fn ops() -> Vec<Op> {
        let mut ops = std::vec![Op::Reserve, Op::Fail, Op::CancelForTask];
        for c in 0..2 {
            ops.extend([
                Op::Take(c),
                Op::Complete(c),
                Op::CompleteTooBig(c),
                Op::TakeResponse(c),
                Op::Cancel(c),
                Op::Rollback(c),
            ]);
        }
        ops
    }

    const ENDPOINT: u64 = 5;
    const CALLER: u64 = 1;
    const RECEIVER: u64 = 9;

    /// Every sequence of up to six operations on the virtual table agrees with a
    /// per-call reference model: a token is never reissued, a retired token is
    /// dead for every operation, each operation's result and error follow the
    /// call's state, the scheduling-context custody leaves the table exactly
    /// once, and the bitmap counts exactly the live calls.
    #[test]
    fn ipc2_vr_every_sequence_matches_the_reference_model() {
        let ops = ops();
        let depth = 6;
        let mut stack = std::vec![0usize; depth];
        let mut checked = 0u64;
        'outer: loop {
            let table = VirtualTable::new();
            let mut calls: Vec<Call> = Vec::new();
            let mut ever: Vec<u64> = Vec::new();
            for &i in &stack {
                let op = ops[i];
                let call_of = |c: usize| calls.get(c).copied();
                match op {
                    Op::Reserve => {
                        let mut context = Some(ReplySchedulingContextCustody::for_test(CALLER));
                        let token = table
                            .try_reserve(ENDPOINT, None, 1, CALLER, RECEIVER, 16, 1, &[3], &mut context)
                            .expect("64 slots are never exhausted by this depth");
                        assert!(context.is_none());
                        assert!(is_virtual_reply_token(token) && token & 0xffff == 0, "{token:#x}");
                        assert!(!ever.contains(&token), "token {token:#x} reissued");
                        ever.push(token);
                        calls.push(Call { token, state: State::Ready, used: false, custody: true });
                    }
                    Op::Take(c) => {
                        let Some(call) = call_of(c) else { continue };
                        let got = table.take_request::<16>(call.token, ENDPOINT, RECEIVER, 16);
                        if call.state == State::Ready {
                            let received = got.unwrap().unwrap();
                            assert_eq!((received.reply.raw(), received.request_len), (call.token, 1));
                            calls[c].state = State::Taken;
                        } else {
                            assert_eq!(got.err(), Some(IpcError::InvalidHandle));
                        }
                    }
                    Op::Complete(c) | Op::CompleteTooBig(c) => {
                        let Some(call) = call_of(c) else { continue };
                        let big = matches!(op, Op::CompleteTooBig(_));
                        let got = table.complete_reply(call.token, RECEIVER, if big { &[1, 2] } else { &[1] });
                        match (call.state, call.used) {
                            (State::Gone, _) => assert_eq!(got.err(), Some(IpcError::InvalidHandle)),
                            (_, true) => assert_eq!(got.err(), Some(IpcError::InvalidArgument)),
                            (State::Taken, false) => {
                                let done = got.unwrap();
                                assert_eq!(done.completion.scheduling_context.is_some(), call.custody);
                                assert_eq!(done.terminal_error, big.then_some(IpcError::BufferTooSmall));
                                calls[c].custody = false;
                                calls[c].used = true;
                                calls[c].state = if big { State::Err } else { State::Resp };
                            }
                            _ => assert_eq!(got.err(), Some(IpcError::PermissionDenied)),
                        }
                    }
                    Op::TakeResponse(c) => {
                        let Some(call) = call_of(c) else { continue };
                        let got = table.take_response::<16>(call.token, CALLER);
                        match call.state {
                            State::Gone => assert_eq!(got.err(), Some(IpcError::InvalidHandle)),
                            State::Err => {
                                assert!(matches!(got, Ok(FastEndpointResponseTake::Error(_))));
                                calls[c].state = State::Gone;
                            }
                            State::Resp => {
                                assert!(matches!(
                                    got,
                                    Ok(FastEndpointResponseTake::Response { response_len: 1, .. })
                                ));
                                calls[c].state = State::Gone;
                            }
                            State::Ready | State::Taken => {
                                assert!(matches!(got, Ok(FastEndpointResponseTake::Pending)));
                            }
                        }
                    }
                    Op::Cancel(c) => {
                        let Some(call) = call_of(c) else { continue };
                        let got = table.cancel_call(call.token, CALLER, |_, _| call.state == State::Ready);
                        if call.state == State::Gone {
                            assert_eq!(got.err(), Some(IpcError::InvalidHandle));
                        } else {
                            let cancelled = got.unwrap();
                            assert_eq!(cancelled.scheduling_context.is_some(), call.custody);
                            assert_eq!(
                                cancelled.disposition,
                                if call.state == State::Ready {
                                    CancelledCallDisposition::Queued
                                } else {
                                    CancelledCallDisposition::InFlight
                                }
                            );
                            calls[c].state = State::Gone;
                            calls[c].custody = false;
                        }
                    }
                    Op::Rollback(c) => {
                        let Some(call) = call_of(c) else { continue };
                        let got = table.rollback(ENDPOINT, call.token, CALLER, RECEIVER);
                        if call.state == State::Gone {
                            assert_eq!(got.err(), Some(IpcError::InvalidHandle));
                        } else if call.used || call.state != State::Ready {
                            assert_eq!(got.err(), Some(IpcError::PermissionDenied));
                        } else {
                            let (rollback, capacity) = got.unwrap();
                            assert_eq!((rollback.scheduling_context.is_some(), capacity), (call.custody, 16));
                            calls[c].state = State::Gone;
                            calls[c].custody = false;
                        }
                    }
                    Op::Fail => {
                        let mut wake = EndpointWakeSet::default();
                        table.fail_endpoints(&|endpoint| endpoint == ENDPOINT, IpcError::PeerClosed, &mut wake);
                        let mut failed = 0;
                        let mut custodies = 0;
                        for call in calls.iter_mut() {
                            if call.state != State::Gone && !call.used {
                                call.state = State::Err;
                                call.used = true;
                                failed += 1;
                                custodies += usize::from(call.custody);
                                call.custody = false;
                            }
                        }
                        assert_eq!((wake.callers.len(), wake.contexts.len()), (failed, custodies));
                    }
                    Op::CancelForTask => {
                        let mut released = 0usize;
                        let queued: Vec<(u64, bool)> =
                            calls.iter().map(|c| (c.token, c.state == State::Ready)).collect();
                        let cancelled = table.cancel_calls_for_task(
                            CALLER,
                            &mut |_, _| released += 1,
                            &mut |_, reply| queued.iter().any(|&(t, ready)| t == reply && ready),
                        );
                        let live = calls.iter().filter(|c| c.state != State::Gone).count();
                        let custodies = calls.iter().filter(|c| c.state != State::Gone && c.custody).count();
                        assert_eq!((cancelled, released), (live, custodies));
                        for call in calls.iter_mut() {
                            call.state = State::Gone;
                            call.custody = false;
                        }
                    }
                }
            }
            let live = calls.iter().filter(|c| c.state != State::Gone).count();
            assert_eq!(table.occupied_count_estimate(), live, "bitmap vs live calls, ops {stack:?}");
            for index in 0..VIRTUAL_SLOT_COUNT {
                let bit = table.occupied[index / 64].load(std::sync::atomic::Ordering::SeqCst) >> (index % 64) & 1 == 1;
                assert_eq!(bit, table.slots[index].lock().occupied, "slot {index}, ops {stack:?}");
            }
            checked += 1;
            let mut position = depth;
            loop {
                if position == 0 {
                    break 'outer;
                }
                position -= 1;
                stack[position] += 1;
                if stack[position] < ops.len() {
                    break;
                }
                stack[position] = 0;
            }
        }
        assert_eq!(checked, (ops.len() as u64).pow(depth as u32));
    }

    /// Saturation, reuse and permanent retirement: a full table refuses and the
    /// caller keeps its custody; a freed slot comes back under a fresh token;
    /// a slot whose generation reaches the end retires for good and its token
    /// space is never reissued.
    #[test]
    fn ipc2_vr_saturation_reuse_and_generation_retirement() {
        let table = VirtualTable::new();
        let reserve = |caller: u64| {
            let mut context = Some(ReplySchedulingContextCustody::for_test(caller));
            let token = table.try_reserve(ENDPOINT, None, 1, caller, RECEIVER, 16, 16, &[1], &mut context);
            assert_eq!(token.is_none(), context.is_some(), "custody follows the reservation");
            token
        };
        let mut tokens: Vec<u64> = (0..VIRTUAL_SLOT_COUNT as u64).map(|i| reserve(10 + i).unwrap()).collect();
        let mut slots: Vec<usize> = tokens.iter().map(|t| decode_token(*t).unwrap().0).collect();
        slots.sort_unstable();
        assert_eq!(slots, (0..VIRTUAL_SLOT_COUNT).collect::<Vec<_>>(), "the scan reaches every slot once");
        assert!(reserve(99).is_none(), "a full table falls back");
        // Free one slot, reuse it under generation + 1.
        let victim = tokens.remove(7);
        let (index, generation) = decode_token(victim).unwrap();
        table.rollback(ENDPOINT, victim, 10 + 7, RECEIVER).unwrap();
        assert!(table.reply_diagnostic(victim).is_none());
        let reused = reserve(98).expect("the freed slot is the only candidate");
        assert_eq!(decode_token(reused), Some((index, generation + 1)));
        assert_ne!(reused, victim);
        assert!(table.rollback(ENDPOINT, victim, 10 + 7, RECEIVER).is_err(), "the old token stays dead");
        table.rollback(ENDPOINT, reused, 98, RECEIVER).unwrap();
        // A slot that reaches the last generation retires for good once it is freed.
        table.slots[index].lock().generation = MAX_VIRTUAL_GENERATION;
        let last = reserve(96).expect("the freed slot is still the only candidate");
        assert_eq!(decode_token(last), Some((index, MAX_VIRTUAL_GENERATION)));
        assert!(is_virtual_reply_token(last));
        table.rollback(ENDPOINT, last, 96, RECEIVER).unwrap();
        assert_eq!(table.slots[index].lock().generation, 0);
        assert!(reserve(97).is_none(), "a retired slot is never handed out again");
        assert!(table.cancel_call(last, 96, |_, _| false).is_err(), "the last token is not reissued");
        assert_eq!(table.occupied_count_estimate(), VIRTUAL_SLOT_COUNT - 1);
    }
}
