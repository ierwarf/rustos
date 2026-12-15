//! `struct flock` range resolution for the in-kernel VFS lock table.
//!
//! Core-only so the ring-proof lane (`formal/ring-proofs.d/kfs_lock_range.tsv`)
//! compiles this exact file under Kani. `resolve_lock_range` must stay
//! observably identical to vfsd's `locks::resolve_range` (the Ring 3 lock
//! table); the proof checks that equivalence for every input.

/// Why a `struct flock` range was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockRangeError {
    /// `whence` is unknown, or the range begins before byte 0 (`EINVAL`).
    Invalid,
    /// An endpoint does not fit in a signed 64-bit offset (`EOVERFLOW`).
    Overflow,
}

/// Resolves `whence`/`start`/`len` to an inclusive `(start, end)`; `end ==
/// None` means "to EOF" (`len == 0`). `cursor` and `file_size` are the
/// `SEEK_CUR` and `SEEK_END` origins.
///
/// `len < 0` covers `[start + len, start - 1]`. Every offset must stay within
/// `0..=i64::MAX`, as Linux's `OFFSET_MAX` requires.
pub fn resolve_lock_range(
    whence: i16,
    start: i64,
    len: i64,
    cursor: u64,
    file_size: u64,
) -> Result<(u64, Option<u64>), LockRangeError> {
    let base = match whence {
        0 => 0,
        1 => cursor,
        2 => file_size,
        _ => return Err(LockRangeError::Invalid),
    };
    let base = i64::try_from(base).map_err(|_| LockRangeError::Overflow)?;
    let abs = base.checked_add(start).ok_or(LockRangeError::Overflow)?;
    if abs < 0 {
        return Err(LockRangeError::Invalid);
    }
    match len {
        0 => Ok((abs as u64, None)),
        1.. => {
            let end = abs.checked_add(len - 1).ok_or(LockRangeError::Overflow)?;
            Ok((abs as u64, Some(end as u64)))
        }
        _ => {
            // abs >= 0 and len < 0: the sum cannot overflow.
            let first = abs + len;
            if first < 0 {
                return Err(LockRangeError::Invalid);
            }
            // first >= 0 and len < 0 imply abs >= 1.
            Ok((first as u64, Some((abs - 1) as u64)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_resolve_forward_backward_and_to_eof() {
        assert_eq!(resolve_lock_range(0, 5, 10, 0, 0), Ok((5, Some(14))));
        assert_eq!(resolve_lock_range(0, 5, 0, 0, 0), Ok((5, None)));
        assert_eq!(resolve_lock_range(1, -10, 5, 100, 0), Ok((90, Some(94))));
        assert_eq!(resolve_lock_range(1, 10, -4, 0, 0), Ok((6, Some(9))));
        assert_eq!(resolve_lock_range(2, 0, -50, 0, 50), Ok((0, Some(49))));
        assert_eq!(resolve_lock_range(1, 3, -4, 0, 0), Err(LockRangeError::Invalid));
        assert_eq!(resolve_lock_range(3, 0, 1, 0, 0), Err(LockRangeError::Invalid));
    }

    /// The old resolver accepted ranges ending past `i64::MAX` (up to
    /// `u64::MAX`); Linux and vfsd refuse them with `EOVERFLOW`.
    #[test]
    fn ranges_beyond_i64_max_overflow() {
        let top = i64::MAX as u64;
        assert_eq!(resolve_lock_range(2, 0, 1, 0, top + 1), Err(LockRangeError::Overflow));
        assert_eq!(resolve_lock_range(1, i64::MAX, 2, 1, 0), Err(LockRangeError::Overflow));
        assert_eq!(resolve_lock_range(0, i64::MAX, 1, 0, 0), Ok((top, Some(top))));
        assert_eq!(resolve_lock_range(0, i64::MAX, 2, 0, 0), Err(LockRangeError::Overflow));
    }
}
