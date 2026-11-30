//! Sequential stand-ins for the atomic read-modify-write operations Kani
//! mis-models.
//!
//! - **Owner:** the Kani proof lane (`formal/ring-proofs.toml`). Production code
//!   never calls this crate; only `#[cfg(kani)]` harnesses name it.
//! - **Why:** Kani 0.67.0 treats atomics as sequential, but its
//!   `compare_exchange` reports `Ok(old)` even when `old != current`
//!   (reproduced with `compare_exchange(0, 1, ..)` on a word holding 2:
//!   `is_err()` fails, the stored word is correctly unchanged). Every proof of
//!   code that branches on a CAS result would otherwise explore an impossible
//!   success path and miss the real failure path.
//! - **Contract:** each stub has the exact signature of the std method it
//!   replaces (`#[kani::stub(AtomicU32::compare_exchange, ...)]`) and the
//!   sequential semantics of the operation. Kani verifies single-threaded
//!   interleavings of these steps; real interleavings belong to loom/shuttle.
//! - **Failure:** `formal/check-ring-proofs.py` fails if a Kani harness uses an
//!   atomic CAS without the matching stub.
#![no_std]

use core::sync::atomic::Ordering;

macro_rules! cas_stubs {
    ($($atomic:ident, $int:ty, $cas:ident, $weak:ident, $update:ident;)*) => {$(
        pub fn $cas(
            this: &core::sync::atomic::$atomic,
            current: $int,
            new: $int,
            _success: Ordering,
            _failure: Ordering,
        ) -> Result<$int, $int> {
            let old = this.load(Ordering::Relaxed);
            if old == current {
                this.store(new, Ordering::Relaxed);
                Ok(old)
            } else {
                Err(old)
            }
        }

        pub fn $weak(
            this: &core::sync::atomic::$atomic,
            current: $int,
            new: $int,
            success: Ordering,
            failure: Ordering,
        ) -> Result<$int, $int> {
            $cas(this, current, new, success, failure)
        }

        pub fn $update<F: FnMut($int) -> Option<$int>>(
            this: &core::sync::atomic::$atomic,
            _set: Ordering,
            _fetch: Ordering,
            mut f: F,
        ) -> Result<$int, $int> {
            let old = this.load(Ordering::Relaxed);
            match f(old) {
                Some(new) => {
                    this.store(new, Ordering::Relaxed);
                    Ok(old)
                }
                None => Err(old),
            }
        }
    )*};
}

cas_stubs! {
    AtomicU8, u8, cas_u8, cas_weak_u8, update_u8;
    AtomicI32, i32, cas_i32, cas_weak_i32, update_i32;
    AtomicU32, u32, cas_u32, cas_weak_u32, update_u32;
    AtomicU64, u64, cas_u64, cas_weak_u64, update_u64;
    AtomicUsize, usize, cas_usize, cas_weak_usize, update_usize;
}

pub fn cas_bool(
    this: &core::sync::atomic::AtomicBool,
    current: bool,
    new: bool,
    _success: Ordering,
    _failure: Ordering,
) -> Result<bool, bool> {
    let old = this.load(Ordering::Relaxed);
    if old == current {
        this.store(new, Ordering::Relaxed);
        Ok(old)
    } else {
        Err(old)
    }
}

/// `core::hint::spin_loop` lowers to the unsupported `llvm.x86.sse2.pause`.
pub fn spin_loop() {}
