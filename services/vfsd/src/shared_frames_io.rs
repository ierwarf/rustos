//! Pure transfer-window, step-advance, and stat-decoding bounds for vfsd's
//! memfd-backed shared frames (`services/vfsd/src/shared_frames.rs`).
//!
//! - **Owner:** `shared_frames.rs` delegates offset/length/status validation
//!   here so every positional `pread64`/`pwrite64` loop step is proved free of
//!   overflow and over-reported kernel transfer counts.
//! - **Boundary:** `core` only; proved verbatim with Kani in
//!   `formal/ring-proofs.d/w3_svc_shared_frames.tsv`.

/// Backing page size for dense shared-backed TmpFs files.
pub const PAGE_BYTES: u64 = 4096;
/// Byte offset of `st_ino` in x86-64 Linux `struct stat` (144 bytes).
pub const STAT_INO_OFFSET: usize = 8;
/// Byte size of x86-64 Linux `struct stat`.
pub const STAT_SIZE: usize = 144;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferError {
    /// Offset + length exceeds `u64::MAX`.
    TooBig,
    /// Syscall returned a non-negative count outside `[0, remaining]` or a
    /// non-representable descriptor.
    InvalidStatus,
    /// Syscall returned a negative Linux errno status.
    Syscall(i64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferStep {
    /// Kernel returned 0 bytes transferred (EOF on read, NoSpace on write).
    Zero,
    /// Total bytes transferred advanced monotonically to `new_done <= total_len`.
    Advanced(usize),
}

/// Validates that `[offset, offset + len)` fits in `u64` without wrapping and
/// returns the exclusive end offset.
pub fn validate_transfer_window(offset: u64, len: usize) -> Result<u64, TransferError> {
    let len_u64 = u64::try_from(len).map_err(|_| TransferError::TooBig)?;
    offset.checked_add(len_u64).ok_or(TransferError::TooBig)
}

/// Computes `(position, remaining)` for the next positional transfer iteration,
/// ensuring `done <= total_len` and `position + remaining` never wraps `u64`.
pub fn next_transfer_chunk(
    offset: u64,
    done: usize,
    total_len: usize,
) -> Result<(u64, usize), TransferError> {
    if done > total_len {
        return Err(TransferError::InvalidStatus);
    }
    let done_u64 = u64::try_from(done).map_err(|_| TransferError::TooBig)?;
    let position = offset.checked_add(done_u64).ok_or(TransferError::TooBig)?;
    let remaining = total_len - done;
    let remaining_u64 = u64::try_from(remaining).map_err(|_| TransferError::TooBig)?;
    position
        .checked_add(remaining_u64)
        .ok_or(TransferError::TooBig)?;
    Ok((position, remaining))
}

/// Validates a raw Linux `pread64`/`pwrite64` return status and advances `done`.
/// Refuses negative errnos (`Syscall`) and over-reported positive counts
/// (`status > total_len - done`) so `done` can never exceed `total_len` or wrap.
pub fn advance_transfer(
    done: usize,
    total_len: usize,
    status: i64,
) -> Result<TransferStep, TransferError> {
    if done > total_len {
        return Err(TransferError::InvalidStatus);
    }
    if status < 0 {
        return Err(TransferError::Syscall(status));
    }
    if status == 0 {
        return Ok(TransferStep::Zero);
    }
    let count = usize::try_from(status).map_err(|_| TransferError::InvalidStatus)?;
    let remaining = total_len - done;
    if count > remaining {
        return Err(TransferError::InvalidStatus);
    }
    Ok(TransferStep::Advanced(done + count))
}

/// Validates a raw descriptor-creating syscall return value (`memfd_create`).
pub fn validate_fd_status(status: i64) -> Result<i32, TransferError> {
    if status < 0 {
        return Err(TransferError::Syscall(status));
    }
    i32::try_from(status).map_err(|_| TransferError::InvalidStatus)
}

/// Negates a Linux syscall error status safely, mapping `i64::MIN` to `0`
/// without signed overflow.
pub fn checked_errno_from_status(status: i64) -> i64 {
    status.checked_neg().unwrap_or(0)
}

/// Decodes the non-zero object identifier (`st_ino`) from x86-64 `struct stat`.
pub fn decode_stat_ino(stat: &[u8; STAT_SIZE]) -> Option<u64> {
    let mut ino = [0u8; 8];
    ino.copy_from_slice(&stat[STAT_INO_OFFSET..STAT_INO_OFFSET + 8]);
    let object = u64::from_le_bytes(ino);
    (object != 0).then_some(object)
}

/// Number of 4 KiB pages required to densely back `len` bytes without overflow.
pub fn page_count_for_len(len: u64) -> u64 {
    len.div_ceil(PAGE_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advance_transfer_rejects_overreported_syscall_count() {
        assert_eq!(
            advance_transfer(4, 10, 7),
            Err(TransferError::InvalidStatus)
        );
        assert_eq!(
            advance_transfer(4, 10, i64::MAX),
            Err(TransferError::InvalidStatus)
        );
        assert_eq!(advance_transfer(4, 10, 6), Ok(TransferStep::Advanced(10)));
        assert_eq!(advance_transfer(4, 10, 0), Ok(TransferStep::Zero));
        assert_eq!(advance_transfer(4, 10, -28), Err(TransferError::Syscall(-28)));
    }

    #[test]
    fn transfer_window_rejects_u64_wrap() {
        assert_eq!(validate_transfer_window(u64::MAX, 1), Err(TransferError::TooBig));
        assert_eq!(validate_transfer_window(u64::MAX, 0), Ok(u64::MAX));
        assert_eq!(next_transfer_chunk(u64::MAX - 3, 0, 4), Err(TransferError::TooBig));
        assert_eq!(next_transfer_chunk(u64::MAX - 3, 0, 3), Ok((u64::MAX - 3, 3)));
    }

    #[test]
    fn stat_ino_and_page_count_handle_edges() {
        let mut stat = [0u8; STAT_SIZE];
        assert_eq!(decode_stat_ino(&stat), None);
        stat[STAT_INO_OFFSET..STAT_INO_OFFSET + 8].copy_from_slice(&0x1234_u64.to_le_bytes());
        assert_eq!(decode_stat_ino(&stat), Some(0x1234));
        assert_eq!(page_count_for_len(0), 0);
        assert_eq!(page_count_for_len(1), 1);
        assert_eq!(page_count_for_len(4096), 1);
        assert_eq!(page_count_for_len(4097), 2);
        assert_eq!(page_count_for_len(u64::MAX), 1 << 52);
        assert_eq!(checked_errno_from_status(i64::MIN), 0);
    }
}
