//! The service binary is not a host-test executable. Exercise the real cache
//! key/state machine here without invoking any RustOS-specific syscalls.
const EIO: i32 = 5;
const EOVERFLOW: i32 = 75;

fn close_fd(_fd: i32) {
    panic!("host test must not close a RustOS descriptor");
}

fn duplicate_snapshot_fd(_fd: i32) -> Result<i32, i32> {
    panic!("host tests must inject their own duplicators");
}

// TEST-HARNESS: include the production cache verbatim; only its host-safe paths run here.
#[allow(dead_code)]
#[path = "snapshot_cache.rs"]
mod snapshot_cache;
