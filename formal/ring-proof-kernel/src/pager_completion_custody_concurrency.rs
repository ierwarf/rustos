//! The production slot election, with injected grant/mapper and IRQ-side
//! cancellation effects. These effects are models, not compat or hardware IRQs.
macro_rules! completion_custody {
    ($module:ident, $variant:ident, $tool:ident, $run:path) => {
        mod $module {
            use crate::lane_lf::$variant::lf_pager_fault::{PagerFaultState, PagerFaultTable};
            use $tool::sync::{Arc, Mutex};
            use $tool::thread;
            use rustos_user_abi::pager::*;

            fn request() -> PagerFaultRequestWire {
                PagerFaultRequestWire {
                    version: PAGER_FAULT_ABI_VERSION, access: VM_ACCESS_READ, fault_flags: 0,
                    reserved0: 0, fault_token: 0, process_handle: 7, process_generation: 11,
                    task_id: 13, task_generation: 17, mm_generation: 19, vma_generation: 23,
                    virtual_address: 0x4000, object_offset: 0, deadline_ns: 29,
                    scheduling_domain: 31, charge_token: 37,
                    object: PagerObjectIdentityWire { object_type: VM_OBJECT_ANONYMOUS,
                        reserved0: 0, rights: VM_PROT_READ, backing_service: 0, slot: 41,
                        generation: 43, pager_epoch: 47, backing_generation: 53 },
                    reserved1: [0; 2],
                }
            }

            // One mock frame: 0 = granted, 1 = mapped, 2 = released.
            // The mutex is tracked by each model checker; it is an injected
            // frame/mapper boundary, not a claim about the real allocator.
            fn run_case(valid: bool, mapper_succeeds: bool) {
                $run(move || {
                    let table = Arc::new(PagerFaultTable::new());
                    let endpoint = PagerEndpointCapabilityWire { slot: 59, generation: 61, rights: 1 };
                    let token = table.reserve_with_dispatch_grant(request(), endpoint, true,
                        |_, _| Ok((0xfeed, VM_PROT_READ))).unwrap().token;
                    table.mark_blocked(token).unwrap();
                    table.take_next_dispatchable_for_pager(101, endpoint).unwrap();
                    let frame = Arc::new(Mutex::new(0u8));
                    let reply = {
                        let (table, frame) = (table.clone(), frame.clone());
                        thread::spawn(move || {
                            if let Ok(claimed) = table.claim_reply_from_pager(token, 101) {
                                assert_eq!(claimed.zeroed_frame_capability, 0xfeed);
                                assert_eq!(claimed.request.object.pager_epoch, 47);
                                assert_eq!(claimed.granted_frame_rights, VM_PROT_READ);
                                let mut payload = frame.lock().unwrap();
                                assert_eq!(*payload, 0);
                                *payload = if valid && mapper_succeeds { 1 } else { 2 };
                                drop(payload);
                                table.release(token, PagerFaultState::ReplyClaimed).unwrap();
                                true
                            } else { false }
                        })
                    };
                    let irq = {
                        let (table, frame) = (table.clone(), frame.clone());
                        thread::spawn(move || {
                            if table.claim_cancellation(token, PagerFaultState::DispatchedToPager).is_ok() {
                                let mut payload = frame.lock().unwrap();
                                assert_eq!(*payload, 0);
                                *payload = 2;
                                drop(payload);
                                table.release(token, PagerFaultState::CancelClaimed).unwrap();
                                true
                            } else { false }
                        })
                    };
                    let (replied, cancelled) = (reply.join().unwrap(), irq.join().unwrap());
                    assert!(replied ^ cancelled);
                    assert_eq!(*frame.lock().unwrap(), if replied && valid && mapper_succeeds { 1 } else { 2 });
                    assert!(table.snapshot(token).is_err());
                });
            }

            #[test]
            fn slot_election_owns_mock_frame_on_map_and_rollback() {
                run_case(true, true);
                run_case(true, false);
                run_case(false, true);
            }
        }
    };
}
completion_custody!(loom_completion_custody, lv, loom, crate::ring3_concurrency::loom_run);
completion_custody!(shuttle_completion_custody, sv, shuttle, crate::ring3_concurrency::shuttle_run);
