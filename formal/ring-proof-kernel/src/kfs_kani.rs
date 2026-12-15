//! Kani harnesses for the sequential filesystem / socket / wire-format
//! extractions owned by the `kfs` group (see `formal/ring-proofs.d/kfs_*.tsv`).

use crate::kani_src::kfs_lock_range::{LockRangeError, resolve_lock_range};
use crate::kani_src::locks::resolve_range;

const EINVAL: i32 = 22;
const EOVERFLOW: i32 = 75;

/// `resolve_lock_range` is an exact inclusive range (`len == 0`: to EOF) with
/// every endpoint in `0..=i64::MAX`, or a refusal whose class is `Invalid`
/// exactly when the range begins before byte 0 or `whence` is unknown. It is
/// the same function as vfsd's `resolve_range` on success and on error class.
#[kani::proof]
fn kernel_lock_range_is_exact_and_matches_vfsd_resolve_range() {
    let whence: i16 = kani::any();
    let start: i64 = kani::any();
    let len: i64 = kani::any();
    let cursor: u64 = kani::any();
    let file_size: u64 = kani::any();
    let got = resolve_lock_range(whence, start, len, cursor, file_size);

    // Independent specification in i128 (cannot overflow for these inputs).
    let base: Option<i128> = match whence {
        0 => Some(0),
        1 => Some(cursor as i128),
        2 => Some(file_size as i128),
        _ => None,
    };
    let Some(base) = base else {
        kani::cover!(true, "unknown whence");
        assert!(got == Err(LockRangeError::Invalid));
        return;
    };
    let abs = base + start as i128;
    let max = i64::MAX as i128;
    if base > max || abs > max {
        kani::cover!(base <= max && abs > max, "anchor overflows i64");
        assert!(got == Err(LockRangeError::Overflow));
    } else if abs < 0 {
        kani::cover!(true, "anchor before byte 0");
        assert!(got == Err(LockRangeError::Invalid));
    } else if len == 0 {
        kani::cover!(true, "to EOF");
        assert!(got == Ok((abs as u64, None)));
    } else if len > 0 {
        let end = abs + len as i128 - 1;
        if end > max {
            kani::cover!(true, "end overflows");
            assert!(got == Err(LockRangeError::Overflow));
        } else {
            kani::cover!(true, "forward range");
            assert!(got == Ok((abs as u64, Some(end as u64))));
        }
    } else {
        let first = abs + len as i128;
        if first < 0 {
            kani::cover!(true, "backward before byte 0");
            assert!(got == Err(LockRangeError::Invalid));
        } else {
            kani::cover!(true, "backward range");
            assert!(got == Ok((first as u64, Some((abs - 1) as u64))));
        }
    }

    // Equivalence with the Ring 3 resolver on the shared `(base, start, len)` form.
    if whence == 0 || whence == 1 || whence == 2 {
        let origin = match whence {
            0 => 0,
            1 => cursor,
            _ => file_size,
        };
        let vfsd = resolve_range(origin, start, len);
        match (got, vfsd) {
            (Ok((s, e)), Ok((vs, ve))) => {
                assert!(s == vs);
                assert!(e.unwrap_or(u64::MAX) == ve);
            }
            (Err(LockRangeError::Invalid), Err(code)) => assert!(code == EINVAL),
            (Err(LockRangeError::Overflow), Err(code)) => assert!(code == EOVERFLOW),
            _ => assert!(false),
        }
    }
}
