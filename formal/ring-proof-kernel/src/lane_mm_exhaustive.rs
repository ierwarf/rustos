//! Exhaustive-enumeration tests of lane_mm.
//!
//! Every operation sequence up to a fixed depth is replayed against a fresh
//! instance of the real (verbatim) state machine and a small sequential model;
//! the two must agree after every step. The concurrency tests cover the
//! interleavings, these cover every sequential history.

use crate::lane_mm::kv::mm_grant_registry::{
    FRAME_RIGHT_EXECUTE, FRAME_RIGHT_READ, FRAME_RIGHT_WRITE, FrameGrantBinding, FrameGrantError,
    FrameGrantTable, MAX_PAGER_FRAME_GRANTS,
};
use crate::lane_mm::kv::mm_lease_table::{LeaseRefusal, LeaseTable, MmTarget, OpenRefusal};

#[derive(Clone, Copy, Debug)]
enum LeaseOp {
    Open(u64),
    Close(usize),
    Apply(usize, bool),
    EndApply,
}

const LEASE_OPS: [LeaseOp; 10] = [
    LeaseOp::Open(1),
    LeaseOp::Open(2),
    LeaseOp::Close(0),
    LeaseOp::Close(1),
    LeaseOp::Close(2),
    LeaseOp::Apply(0, true),
    LeaseOp::Apply(1, true),
    LeaseOp::Apply(0, false),
    LeaseOp::Apply(2, true),
    LeaseOp::EndApply,
];

struct Issued {
    ticket: u64,
    index: usize,
    pid: u64,
    live: bool,
    appliers: u32,
}

fn lease_target(pid: u64) -> MmTarget {
    MmTarget { pid, process_generation: 3 + pid as u32, mm_generation: 9 }
}

/// Capacity of the lowered table: two chunks of two slots, two leases per pid.
const LEASE_SLOTS: usize = 4;
const LEASE_PID_CAP: usize = 2;

fn replay_lease(sequence: &[LeaseOp]) {
    let table = LeaseTable::new();
    let mut issued: std::vec::Vec<Issued> = std::vec::Vec::new();
    for op in sequence {
        match *op {
            LeaseOp::Open(pid) => {
                let live = issued.iter().filter(|lease| lease.live).count();
                let mine = issued.iter().filter(|lease| lease.live && lease.pid == pid).count();
                match table.try_open(lease_target(pid), 2) {
                    Ok((index, ticket)) => {
                        assert!(live < LEASE_SLOTS && mine < LEASE_PID_CAP, "{sequence:?}: opened past a limit");
                        assert!(issued.iter().all(|old| old.ticket != ticket), "{sequence:?}: ticket reissued");
                        assert!(
                            issued.iter().all(|old| !old.live || old.index != index),
                            "{sequence:?}: a live slot was issued twice"
                        );
                        issued.push(Issued { ticket, index, pid, live: true, appliers: 0 });
                    }
                    Err(OpenRefusal::TableFull) => assert_eq!(live, LEASE_SLOTS, "{sequence:?}: spurious TableFull"),
                    Err(OpenRefusal::PerPidLimit) => {
                        assert!(live < LEASE_SLOTS && mine >= LEASE_PID_CAP, "{sequence:?}: spurious PerPidLimit");
                    }
                }
            }
            LeaseOp::Close(which) => {
                let Some(lease) = issued.get_mut(which) else { continue };
                if lease.live && lease.appliers != 0 {
                    continue; // close would wait for the applier; the model never blocks
                }
                let closed = table.retire_and_drain(lease.index, lease.ticket, || {
                    panic!("{sequence:?}: drain waited with no applier")
                });
                assert_eq!(closed, lease.live, "{sequence:?}: close of an already closed lease won");
                lease.live = false;
            }
            LeaseOp::Apply(which, right_pid) => {
                let Some(lease) = issued.get_mut(which) else {
                    assert_eq!(table.begin_apply(0, 1).err(), Some(LeaseRefusal::NoRequest));
                    continue;
                };
                let pid = if right_pid { lease.pid } else { lease.pid + 1 };
                match table.begin_apply(lease.ticket, pid) {
                    Ok((index, bound)) => {
                        assert!(lease.live && right_pid, "{sequence:?}: dead or foreign ticket applied");
                        assert_eq!(index, lease.index);
                        assert_eq!(bound, lease_target(lease.pid));
                        lease.appliers += 1;
                    }
                    Err(LeaseRefusal::NoRequest) => assert!(!lease.live, "{sequence:?}: live ticket refused"),
                    Err(LeaseRefusal::WrongProcess) => {
                        assert!(lease.live && !right_pid, "{sequence:?}: wrong refusal kind");
                    }
                }
            }
            LeaseOp::EndApply => {
                if let Some(lease) = issued.iter_mut().find(|lease| lease.appliers != 0) {
                    table.end_apply(lease.index);
                    lease.appliers -= 1;
                }
            }
        }
        for lease in &issued {
            assert_eq!(
                table.active_appliers(lease.index) == 0,
                issued.iter().filter(|other| other.index == lease.index).all(|other| other.appliers == 0),
                "{sequence:?}: applier count disagrees with the model"
            );
        }
    }
    for guard in [0_u64, u64::MAX, u64::MAX - 7] {
        assert_eq!(table.begin_apply(guard, 1).err(), Some(LeaseRefusal::NoRequest), "{sequence:?}");
    }
}

fn for_each_sequence<T: Copy + core::fmt::Debug>(ops: &[T], depth: usize, mut visit: impl FnMut(&[T])) {
    let mut counter = std::vec![0_usize; depth];
    loop {
        let sequence: std::vec::Vec<T> = counter.iter().map(|&i| ops[i]).collect();
        visit(&sequence);
        let mut position = 0;
        while position < depth {
            counter[position] += 1;
            if counter[position] < ops.len() {
                break;
            }
            counter[position] = 0;
            position += 1;
        }
        if position == depth {
            return;
        }
    }
}

/// Every history of up to six lease operations (open, close, apply, end) agrees
/// with the sequential model: slot and ticket uniqueness, both open limits,
/// refusal kinds, applier balance, and a closed ticket conferring nothing.
#[test]
fn lease_table_agrees_with_its_sequential_model_on_every_short_history() {
    for_each_sequence(&LEASE_OPS, 6, replay_lease);
}

#[derive(Clone, Copy, Debug)]
enum GrantOp {
    Publish { token: u64, rights: u64 },
    Take { which: usize, token: u64, required: u64 },
}

const GRANT_OPS: [GrantOp; 13] = [
    GrantOp::Publish { token: 1, rights: FRAME_RIGHT_READ },
    GrantOp::Publish { token: 2, rights: FRAME_RIGHT_READ | FRAME_RIGHT_WRITE },
    GrantOp::Publish { token: 1, rights: FRAME_RIGHT_WRITE | FRAME_RIGHT_EXECUTE },
    GrantOp::Publish { token: 1, rights: 0 },
    GrantOp::Take { which: 0, token: 1, required: FRAME_RIGHT_READ },
    GrantOp::Take { which: 0, token: 2, required: 0 },
    GrantOp::Take { which: 1, token: 2, required: FRAME_RIGHT_WRITE },
    GrantOp::Take { which: 1, token: 1, required: 0 },
    GrantOp::Take { which: 2, token: 1, required: FRAME_RIGHT_READ },
    GrantOp::Take { which: 2, token: 2, required: FRAME_RIGHT_EXECUTE },
    GrantOp::Take { which: 0, token: 1, required: 1 << 7 },
    GrantOp::Take { which: 9, token: 1, required: FRAME_RIGHT_READ },
    GrantOp::Publish { token: 2, rights: FRAME_RIGHT_READ },
];

fn grant_binding(token: u64) -> FrameGrantBinding {
    FrameGrantBinding { fault_token: token, process_generation: 3, mm_generation: 5, vma_generation: 7, pager_epoch: 11 }
}

struct Granted {
    handle: u64,
    token: u64,
    rights: u64,
    frame: u64,
    live: bool,
}

fn replay_grant(sequence: &[GrantOp]) {
    let table = FrameGrantTable::new();
    let mut granted: std::vec::Vec<Granted> = std::vec::Vec::new();
    for op in sequence {
        match *op {
            GrantOp::Publish { token, rights } => {
                let frame = 0x1000 * (granted.len() as u64 + 1);
                let live = granted.iter().filter(|grant| grant.live).count();
                let valid = rights != 0 && !(rights & FRAME_RIGHT_WRITE != 0 && rights & FRAME_RIGHT_EXECUTE != 0);
                match table.publish(frame, grant_binding(token), rights, false) {
                    Ok(handle) => {
                        assert!(valid && live < MAX_PAGER_FRAME_GRANTS, "{sequence:?}: published past a limit");
                        assert!(granted.iter().all(|old| old.handle != handle), "{sequence:?}: handle reused");
                        granted.push(Granted { handle, token, rights, frame, live: true });
                    }
                    Err(FrameGrantError::Malformed) => assert!(!valid, "{sequence:?}: valid grant refused"),
                    Err(FrameGrantError::Pressure) => {
                        assert!(valid && live == MAX_PAGER_FRAME_GRANTS, "{sequence:?}: spurious Pressure");
                    }
                    Err(other) => panic!("{sequence:?}: unexpected {other:?}"),
                }
            }
            GrantOp::Take { which, token, required } => {
                let handle = granted.get(which).map_or(0xDEAD_0001, |grant| grant.handle);
                let result = table.take(handle, grant_binding(token), required);
                let expected = granted.get(which).filter(|grant| {
                    grant.live
                        && grant.token == token
                        && required & !(FRAME_RIGHT_READ | FRAME_RIGHT_WRITE | FRAME_RIGHT_EXECUTE) == 0
                        && required & !grant.rights == 0
                });
                match (result, expected) {
                    (Ok(grant), Some(model)) => {
                        assert_eq!(grant.frame_phys, model.frame, "{sequence:?}: wrong frame");
                        granted[which].live = false;
                    }
                    (Err(FrameGrantError::Stale), None) => {}
                    (got, want) => panic!("{sequence:?}: take {got:?} but the model expected {:?}", want.map(|g| g.frame)),
                }
            }
        }
    }
}

/// Every history of up to five publish/take operations agrees with the model:
/// W+X and empty rights never publish, a handle is claimed once and only under
/// its own binding and a rights subset, and a reused slot never revives a handle.
#[test]
fn grant_table_agrees_with_its_sequential_model_on_every_short_history() {
    for_each_sequence(&GRANT_OPS, 5, replay_grant);
}
