//! Kani harnesses for the verbatim Win32 AFD ioctl argument arithmetic
//! (`windows/afd_args.rs`).

use crate::kani_src::kfs_win32_afd_args::{
    BIND_HEADER_BYTES, CONNECT_HEADER_BYTES, MAX_RECORDS, POLL_HEADER_BYTES, RECORD_BYTES,
    bind_addr, connect_addr_len, poll_bytes, record_ptr,
};

#[kani::proof]
fn afd_connect_addr_len_refuses_negative_zero_and_oversized() {
    let raw: i32 = kani::any();
    let in_len: usize = kani::any();
    let got = connect_addr_len(raw, in_len);
    kani::cover!(raw < 0, "negative length");
    kani::cover!(raw == 0, "zero length");
    kani::cover!(got.is_some(), "admitted");
    kani::cover!(raw > 0 && got.is_none(), "positive but oversized");
    match got {
        Some(len) => {
            assert!(raw > 0 && len == raw as usize);
            assert!(CONNECT_HEADER_BYTES as u128 + len as u128 <= in_len as u128);
        }
        None => {
            assert!(
                raw <= 0 || CONNECT_HEADER_BYTES as u128 + raw as u128 > in_len as u128
            );
        }
    }
}

#[kani::proof]
fn afd_bind_addr_never_wraps_the_user_pointer() {
    let in_buf: u64 = kani::any();
    let in_len: usize = kani::any();
    let got = bind_addr(in_buf, in_len);
    kani::cover!(in_buf == 0, "null buffer");
    kani::cover!(in_buf > u64::MAX - 4, "pointer would wrap");
    kani::cover!(got.is_some(), "admitted");
    match got {
        Some((ptr, len)) => {
            assert!(in_buf != 0 && in_len > BIND_HEADER_BYTES);
            assert!(ptr as u128 == in_buf as u128 + BIND_HEADER_BYTES as u128);
            assert!(len >= 1 && len as u128 == in_len as u128 - BIND_HEADER_BYTES as u128);
        }
        None => {
            assert!(
                in_buf == 0
                    || in_len <= BIND_HEADER_BYTES
                    || in_buf as u128 + BIND_HEADER_BYTES as u128 > u64::MAX as u128
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(66)]
fn afd_poll_layout_and_record_pointers_never_overflow() {
    let count: usize = kani::any();
    let in_len: usize = kani::any();
    let out_len: usize = kani::any();
    let base: u64 = kani::any();
    let index: usize = kani::any();
    kani::assume(count <= 70 && index <= 70);
    match poll_bytes(count, in_len, out_len) {
        Some(bytes) => {
            kani::cover!(count == MAX_RECORDS, "maximum records");
            assert!(count >= 1 && count <= MAX_RECORDS);
            assert!(bytes == POLL_HEADER_BYTES + count * RECORD_BYTES);
            assert!(bytes <= in_len && bytes <= out_len);
            // Whenever the whole request fits the address space, every
            // admitted record pointer exists and is exact.
            if base.checked_add(bytes as u64).is_some() && index < count {
                let ptr = record_ptr(base, POLL_HEADER_BYTES, index).unwrap();
                assert!(ptr == base + (POLL_HEADER_BYTES + index * RECORD_BYTES) as u64);
                assert!(ptr + RECORD_BYTES as u64 <= base + bytes as u64);
            }
        }
        None => {
            kani::cover!(count == 0, "zero records");
            kani::cover!(count > MAX_RECORDS, "too many records");
            assert!(
                count == 0
                    || count > MAX_RECORDS
                    || POLL_HEADER_BYTES + count * RECORD_BYTES > in_len
                    || POLL_HEADER_BYTES + count * RECORD_BYTES > out_len
            );
        }
    }
    // A record pointer is either exact or absent; it never wraps.
    if let Some(ptr) = record_ptr(base, POLL_HEADER_BYTES, index) {
        kani::cover!(true, "record pointer");
        assert!(
            ptr as u128
                == base as u128 + POLL_HEADER_BYTES as u128 + index as u128 * RECORD_BYTES as u128
        );
    }
}
