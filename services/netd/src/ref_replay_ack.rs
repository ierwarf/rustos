//! Exact retirement of a completed reference replay record.

use super::*;

pub(super) fn acknowledge_ref_result_in(
    log: &mut HashMap<(u64, u64, u64), RefReplayEntry>, pid: u64, ack: &NetdRefAckWire,
) -> i32 {
    let key = (pid, ack.operation_hi, ack.operation_lo);
    let Some(entry) = log.get(&key) else {
        return 0;
    };
    if entry.op != ack.op || entry.socket_token != ack.socket_token {
        return libc::EPROTO;
    }
    if !entry.complete {
        return libc::EBUSY;
    }
    log.remove(&key);
    0
}
