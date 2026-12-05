// Platform boundary model: endpoint ids, grants and one latched notification per
// endpoint. The real kernel's capability enforcement and timing are not modeled.
use tool::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
pub struct Pool {
    pub busy: AtomicU32,
    pub endpoint: [AtomicU64; 32],
    pub allowed: [AtomicU64; 32],
    pub missed_wakes: AtomicU32,
    pub creates: AtomicU64,
    pub grants: AtomicU64,
    pub fail_create: AtomicBool,
    pub fail_grant: AtomicBool,
    pub latch: AtomicBool,
}
impl Pool {
    pub fn new() -> Self {
        Self { busy: AtomicU32::new(!1), endpoint: core::array::from_fn(|_| AtomicU64::new(0)),
            allowed: core::array::from_fn(|_| AtomicU64::new(0)), missed_wakes: AtomicU32::new(0),
            creates: AtomicU64::new(0), grants: AtomicU64::new(0), fail_create: AtomicBool::new(false),
            fail_grant: AtomicBool::new(false), latch: AtomicBool::new(false) }
    }
}
pub static TABLE: crate::ProofTable<Pool> = crate::ProofTable::new();
pub fn pool() -> &'static Pool { TABLE.table() }
pub mod ipc {
    use super::*;
    pub fn endpoint_create() -> i64 {
        if pool().fail_create.swap(false, Ordering::Relaxed) { return -1; }
        pool().creates.fetch_add(1, Ordering::Relaxed); 1
    }
    pub fn allow_notify_service(endpoint: u64, _: u64) -> i64 {
        assert_eq!(endpoint, 1);
        if pool().fail_grant.swap(false, Ordering::Relaxed) { return -1; }
        pool().grants.fetch_add(1, Ordering::Relaxed); 0
    }
    pub fn debug_line(_: &str) {}
}
pub mod syscall {
    use super::*;
    pub fn monotonic_nanos() -> u64 { 0 }
    pub fn sleep_millis(_: u64) {}
    pub unsafe fn syscall2(_: u64, args: u64, _: u64) -> i64 {
        let args = unsafe { &*(args as *const rustos_user_abi::syscall::IpcRecvWithSenderArgs) };
        assert_eq!(args.endpoint, 1);
        pool().latch.swap(false, Ordering::AcqRel);
        0
    }
}
