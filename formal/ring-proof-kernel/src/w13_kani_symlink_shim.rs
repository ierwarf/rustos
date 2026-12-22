// Kani shim for `services/vfsd/src/path_normalize.rs` (byte-scan helpers avoid
// CBMC unwinding SWAR `memchr_aligned`, `next_code_point`, and recursive `slice_error_fail`).

pub const EINVAL: i32 = 22;
pub const ENAMETOOLONG: i32 = 36;

pub fn leading_slashes(s: &str) -> usize {
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i] == b'/' {
        i += 1;
    }
    i
}

pub fn find_slash_from(s: &str, start: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = start;
    while i < b.len() {
        if b[i] == b'/' {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub fn slice_str(s: &str, start: usize, end: usize) -> &str {
    // SAFETY: caller splits valid UTF-8 on ASCII b'/' boundaries.
    unsafe { core::str::from_utf8_unchecked(&s.as_bytes()[start..end]) }
}
