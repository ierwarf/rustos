//! Length and pointer arithmetic for AFD ioctl input buffers.
//!
//! Every value here comes straight from a Win32 process: the ioctl's input
//! length, a signed `sockaddr` length and record counts. The helpers are
//! core-only so `formal/ring-proofs.d/kfs_win32_afd_args.tsv` compiles this
//! exact file under Kani; `net_socket.rs` must not redo this arithmetic.

/// Bytes of the `AFD_CONNECT_INFO` header that precede the `sockaddr`
/// (`i32` address length, reserved `i32`).
pub const CONNECT_HEADER_BYTES: usize = 8;
/// Bytes of the bind request that precede the `sockaddr`.
pub const BIND_HEADER_BYTES: usize = 4;
/// Bytes of the `AFD_POLL_INFO` header (timeout, count, flags).
pub const POLL_HEADER_BYTES: usize = 16;
/// Bytes of one `AFD_POLL_HANDLE_INFO` record and of one `WSABUF`.
pub const RECORD_BYTES: usize = 16;
/// Most poll records or `WSABUF`s one request may carry.
pub const MAX_RECORDS: usize = 64;

/// The `sockaddr` length of a connect request whose header says `raw_len`
/// and whose input buffer is `in_len` bytes. `raw_len` is a signed 32-bit
/// field: a negative or zero length is refused rather than widened.
pub fn connect_addr_len(raw_len: i32, in_len: usize) -> Option<usize> {
    let len = usize::try_from(raw_len).ok().filter(|len| *len != 0)?;
    (CONNECT_HEADER_BYTES.checked_add(len)? <= in_len).then_some(len)
}

/// `(sockaddr pointer, sockaddr length)` of a bind request: the address is
/// everything after the header, and the header must be followed by at least
/// one byte.
pub fn bind_addr(in_buf: u64, in_len: usize) -> Option<(u64, u64)> {
    if in_buf == 0 || in_len <= BIND_HEADER_BYTES {
        return None;
    }
    let ptr = in_buf.checked_add(BIND_HEADER_BYTES as u64)?;
    Some((ptr, (in_len - BIND_HEADER_BYTES) as u64))
}

/// Bytes of a poll request/reply with `count` records, or `None` when the
/// count is zero, above [`MAX_RECORDS`], or does not fit either buffer.
pub fn poll_bytes(count: usize, in_len: usize, out_len: usize) -> Option<usize> {
    if count == 0 || count > MAX_RECORDS {
        return None;
    }
    let bytes = POLL_HEADER_BYTES + count * RECORD_BYTES;
    (bytes <= in_len && bytes <= out_len).then_some(bytes)
}

/// User address of record `index` after a `header`-byte prefix, without
/// wrapping past the end of the address space.
pub fn record_ptr(base: u64, header: usize, index: usize) -> Option<u64> {
    let offset = (index as u64)
        .checked_mul(RECORD_BYTES as u64)?
        .checked_add(header as u64)?;
    base.checked_add(offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The old code did `i32 as usize` then `8 + addr_len > in_len`: -1 became
    /// `usize::MAX`, `8 + usize::MAX` wrapped to 7 (release) and the bound check
    /// passed with a ~16 EiB address length.
    #[test]
    fn negative_connect_length_is_refused_not_widened() {
        let widened = (-1_i32) as usize;
        assert_eq!(8_usize.wrapping_add(widened), 7);
        assert_eq!(connect_addr_len(-1, 64), None);
        assert_eq!(connect_addr_len(i32::MIN, usize::MAX), None);
        assert_eq!(connect_addr_len(0, 64), None);
        assert_eq!(connect_addr_len(16, 24), Some(16));
        assert_eq!(connect_addr_len(17, 24), None);
    }

    #[test]
    fn pointers_never_wrap() {
        assert_eq!(bind_addr(u64::MAX - 2, 16), None);
        assert_eq!(bind_addr(0x1000, 4), None);
        assert_eq!(bind_addr(0x1000, 20), Some((0x1004, 16)));
        assert_eq!(record_ptr(u64::MAX - 8, POLL_HEADER_BYTES, 0), None);
        assert_eq!(record_ptr(0x1000, POLL_HEADER_BYTES, 3), Some(0x1000 + 16 + 48));
        assert_eq!(poll_bytes(64, 16 + 64 * 16, usize::MAX), Some(16 + 64 * 16));
        assert_eq!(poll_bytes(65, usize::MAX, usize::MAX), None);
        assert_eq!(poll_bytes(0, usize::MAX, usize::MAX), None);
    }
}
