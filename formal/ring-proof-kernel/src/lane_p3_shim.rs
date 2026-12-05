// Items the lane_p3 sources reach through `super::`. Included once per variant.

use std::collections::HashMap;
use rustos_user_abi::syscall::NetdRefAckWire;

pub(crate) struct RefReplayEntry {
    pub(crate) op: u16,
    pub(crate) socket_token: u64,
    pub(crate) complete: bool,
}

mod libc {
    pub const EPROTO: i32 = 71;
    pub const EBUSY: i32 = 16;
}
