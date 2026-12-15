//! Kani harnesses over `services/vfsd/src/shared_frames_io.rs`.

use crate::kani_src::w3_svc_shared_frames::{
    advance_transfer, checked_errno_from_status, decode_stat_ino, next_transfer_chunk,
    page_count_for_len, validate_fd_status, validate_transfer_window, TransferError, TransferStep,
    PAGE_BYTES, STAT_INO_OFFSET, STAT_SIZE,
};

#[kani::proof]
fn w3_svc_shared_frames_transfer_window_and_chunk_never_overflow() {
    let offset: u64 = kani::any();
    let total_len: usize = kani::any();
    let done: usize = kani::any();

    let exact_end = u128::from(offset) + u128::from(total_len as u64);
    match validate_transfer_window(offset, total_len) {
        Ok(end) => {
            kani::cover!(total_len > 0 && offset > 0);
            assert!(u128::from(end) == exact_end);
            assert!(end >= offset);
        }
        Err(err) => {
            kani::cover!(exact_end > u128::from(u64::MAX));
            assert!(matches!(err, TransferError::TooBig));
            assert!(exact_end > u128::from(u64::MAX));
        }
    }

    match next_transfer_chunk(offset, done, total_len) {
        Ok((pos, remaining)) => {
            kani::cover!(done > 0 && remaining > 0);
            assert!(done <= total_len);
            assert!(remaining == total_len - done);
            assert!(u128::from(pos) == u128::from(offset) + u128::from(done as u64));
            assert!(pos.checked_add(remaining as u64).is_some());
            assert!(pos + remaining as u64 == offset + total_len as u64);
        }
        Err(TransferError::InvalidStatus) => {
            kani::cover!(done > total_len);
            assert!(done > total_len);
        }
        Err(TransferError::TooBig) => {
            kani::cover!(done <= total_len && exact_end > u128::from(u64::MAX));
            assert!(done <= total_len);
            assert!(exact_end > u128::from(u64::MAX));
        }
        Err(TransferError::Syscall(_)) => unreachable!("next_transfer_chunk emits no syscall error"),
    }
}

#[kani::proof]
fn w3_svc_shared_frames_advance_transfer_bounds_progress() {
    let done: usize = kani::any();
    let total_len: usize = kani::any();
    let status: i64 = kani::any();

    match advance_transfer(done, total_len, status) {
        Ok(TransferStep::Zero) => {
            kani::cover!(done <= total_len && status == 0);
            assert!(done <= total_len);
            assert!(status == 0);
        }
        Ok(TransferStep::Advanced(next)) => {
            kani::cover!(done < next && next < total_len);
            kani::cover!(done < next && next == total_len);
            assert!(done <= total_len);
            assert!(status > 0);
            assert!(next > done);
            assert!(next <= total_len);
            assert!((next - done) as i64 == status);
        }
        Err(TransferError::Syscall(err)) => {
            kani::cover!(done <= total_len && status < 0);
            assert!(done <= total_len);
            assert!(status < 0 && err == status);
        }
        Err(TransferError::InvalidStatus) => {
            kani::cover!(done <= total_len && status > 0 && (status as u64) > (total_len - done) as u64);
            assert!(done > total_len || (status > 0 && (status as u64) > (total_len - done) as u64));
        }
        Err(TransferError::TooBig) => unreachable!("advance_transfer emits no TooBig"),
    }
}

#[kani::proof]
fn w3_svc_shared_frames_fd_errno_stat_and_pages_are_total() {
    let status: i64 = kani::any();
    let errno = checked_errno_from_status(status);
    if status == i64::MIN {
        kani::cover!(true);
        assert!(errno == 0);
    } else {
        assert!(errno == -status);
    }

    match validate_fd_status(status) {
        Ok(fd) => {
            kani::cover!(fd > 0);
            assert!(fd >= 0);
            assert!(i64::from(fd) == status);
        }
        Err(TransferError::Syscall(s)) => {
            kani::cover!(s < 0);
            assert!(s == status && status < 0);
        }
        Err(TransferError::InvalidStatus) => {
            kani::cover!(status > i64::from(i32::MAX));
            assert!(status > i64::from(i32::MAX));
        }
        Err(TransferError::TooBig) => unreachable!(),
    }

    let len: u64 = kani::any();
    let pages = page_count_for_len(len);
    if len == 0 {
        kani::cover!(true);
        assert!(pages == 0);
    } else {
        kani::cover!(len == u64::MAX);
        kani::cover!(len > PAGE_BYTES && len % PAGE_BYTES != 0);
        let covered = u128::from(pages) * u128::from(PAGE_BYTES);
        let prev_covered = u128::from(pages - 1) * u128::from(PAGE_BYTES);
        assert!(covered >= u128::from(len));
        assert!(prev_covered < u128::from(len));
    }

    let ino: u64 = kani::any();
    let mut stat = [0u8; STAT_SIZE];
    stat[STAT_INO_OFFSET..STAT_INO_OFFSET + 8].copy_from_slice(&ino.to_le_bytes());
    match decode_stat_ino(&stat) {
        Some(decoded) => {
            kani::cover!(decoded != 0);
            assert!(decoded == ino && ino != 0);
        }
        None => {
            kani::cover!(ino == 0);
            assert!(ino == 0);
        }
    }
}
