//! Wave 13 Kani harnesses (registered in `formal/ring-proofs.d/w13_kani.tsv`).
//!
//! Real compiled production sources:
//! - `services/vfsd/src/directory.rs` (`w13_kani_src::w13_kani_directory`)
//! - `kernel/compat/src/user/syscall/linux/service_ops/vfs_attr_coherence.rs` (`w13_kani_vfs_attr::kv::w13_kani_vfs_attr`)
//! - `libs/storage-fat/src/dirty_cache.rs` (`w13_kani_src::w13_kani_dirty_cache`)
//! - `services/vfsd/src/path_normalize.rs` (existing `lane_r3::kv::r3_path_normalize`)
//!
//! Mirror-anchored helpers (guarded verbatim by `mirror` rows in `w13_kani.tsv`):
//! - `libs/storage-fat/src/fs_volume.rs` (FAT32 symlink helpers)
//! - `vendor/rust-fatfs/src/dir_entry.rs` (`mask_dos_attributes`)
//! - `kernel/mm/src/memory/address_space/huge.rs` (alignment and span helpers)
//! - `services/netd/src/ref_replay.rs` + `ref_replay_ack.rs` (`decode_ref_ack_batch`, `acknowledge_ref_result_in`)
//! - `kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/netd_refs.rs` (`Registry`, `Turn::settle`, `retry_delay_ns`)
//! - `services/vfsd/src/mount_table.rs` (`NegativeAncestorFilter`)
//! - `services/uiserver/src/canvas.rs` (`cursor_motion_rotation`, `project_cursor_support`, `cursor_raster_bounds`)

// ============================================================================
// 1. FAT32 symlink helpers (libs/storage-fat/src/fs_volume.rs)
// ============================================================================
mod fat_symlink {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum FsError {
        NotFound,
        NameTooLong,
    }

    pub const FAT_SYMLINK_MAGIC: &[u8] = b"!<symlink>\x00";
    pub const FAT_SYMLINK_MAX_BYTES: usize = 4096;

    pub fn parse_fat_symlink_payload(buf: &[u8]) -> Option<&str> {
        if buf.len() <= FAT_SYMLINK_MAGIC.len()
            || buf.len() > FAT_SYMLINK_MAGIC.len() + FAT_SYMLINK_MAX_BYTES
        {
            return None;
        }
        let target_bytes = buf.strip_prefix(FAT_SYMLINK_MAGIC)?;
        if target_bytes.contains(&0) {
            return None;
        }
        core::str::from_utf8(target_bytes).ok()
    }

    pub fn validate_fat_symlink_target(target: &str) -> Result<(), FsError> {
        if target.is_empty() {
            return Err(FsError::NotFound);
        }
        if target.len() > FAT_SYMLINK_MAX_BYTES || target.contains('\0') {
            return Err(FsError::NameTooLong);
        }
        Ok(())
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn w13_kani_fat_symlink_parse_and_validate() {
        let mut raw = [0u8; 12];
        raw[..FAT_SYMLINK_MAGIC.len()].copy_from_slice(FAT_SYMLINK_MAGIC);
        let b0: u8 = kani::any();
        raw[11] = b0;

        // Short / magic-only payloads always fail.
        assert!(parse_fat_symlink_payload(&raw[..0]).is_none());
        assert!(parse_fat_symlink_payload(&raw[..10]).is_none());
        assert!(parse_fat_symlink_payload(&raw[..11]).is_none());

        // 1-byte target: accepted iff non-NUL ASCII (b0 != 0 && b0 < 0x80).
        let p1 = parse_fat_symlink_payload(&raw[..12]);
        let ok1 = b0 != 0 && b0 < 0x80;
        assert!(p1.is_some() == ok1);
        if let Some(s) = p1 {
            assert!(s.len() == 1 && validate_fat_symlink_target(s) == Ok(()));
        }

        // Corrupted magic byte is always rejected even with valid ASCII target.
        let mut bad = [0u8; 12];
        bad[..11].copy_from_slice(FAT_SYMLINK_MAGIC);
        bad[11] = b'x';
        let idx: usize = kani::any();
        kani::assume(idx < 11);
        bad[idx] ^= 1;
        assert!(parse_fat_symlink_payload(&bad).is_none());

        assert!(validate_fat_symlink_target("") == Err(FsError::NotFound));
        assert!(validate_fat_symlink_target("a\0b") == Err(FsError::NameTooLong));

        kani::cover!(ok1, "valid 1-byte payload");
        kani::cover!(b0 == 0, "embedded nul rejected");
        kani::cover!(!ok1 && b0 >= 0x80, "invalid utf8 rejected");
    }

    #[kani::proof]
    #[kani::unwind(14)]
    fn w13_kani_fat_symlink_utf8_two_byte() {
        let mut raw = [0u8; 13];
        raw[..FAT_SYMLINK_MAGIC.len()].copy_from_slice(FAT_SYMLINK_MAGIC);
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        raw[11] = b0;
        raw[12] = b1;

        let p2 = parse_fat_symlink_payload(&raw[..13]);
        let ok2 = (b0 != 0 && b1 != 0)
            && ((b0 < 0x80 && b1 < 0x80) || ((0xC2..=0xDF).contains(&b0) && (0x80..=0xBF).contains(&b1)));
        assert!(p2.is_some() == ok2);
        if let Some(s) = p2 {
            assert!(s.len() == 2 && validate_fat_symlink_target(s) == Ok(()));
        }

        kani::cover!(ok2 && b0 >= 0xC2, "valid 2-byte utf8 payload");
        kani::cover!(ok2 && b0 < 0x80, "valid 2-byte ascii payload");
        kani::cover!(!ok2 && b0 != 0 && b1 != 0, "invalid 2-byte utf8 rejected");
    }

    #[kani::proof]
    fn w13_kani_fat_symlink_length_cap() {
        let over_bytes = [b'a'; FAT_SYMLINK_MAX_BYTES + 1];
        // SAFETY: all bytes are ASCII `b'a'`.
        let over_str = unsafe { core::str::from_utf8_unchecked(&over_bytes) };
        assert!(validate_fat_symlink_target(over_str) == Err(FsError::NameTooLong));
        assert!(validate_fat_symlink_target("") == Err(FsError::NotFound));
        kani::cover!(over_str.len() == FAT_SYMLINK_MAX_BYTES + 1, "4097-byte target rejected");
    }
}

// ============================================================================
// 2. FAT DOS attribute mask (vendor/rust-fatfs/src/dir_entry.rs)
// ============================================================================
mod dos_attrs {
    const READ_ONLY: u8 = 0x01;
    const HIDDEN: u8 = 0x02;
    const SYSTEM: u8 = 0x04;
    const VOLUME_ID: u8 = 0x08;
    const DIRECTORY: u8 = 0x10;
    const ARCHIVE: u8 = 0x20;
    const LFN: u8 = READ_ONLY | HIDDEN | SYSTEM | VOLUME_ID;

    const fn mask_dos_attributes(current: u8, requested: u8) -> u8 {
        let kind_mask = DIRECTORY | VOLUME_ID;
        let mutable_mask = READ_ONLY | HIDDEN | SYSTEM | ARCHIVE;
        (current & kind_mask) | (requested & mutable_mask)
    }

    #[kani::proof]
    fn w13_kani_fat_dos_attribute_mask_preserves_kind() {
        let current: u8 = kani::any();
        let requested: u8 = kani::any();
        let kind_mask = DIRECTORY | VOLUME_ID;
        let mutable_mask = READ_ONLY | HIDDEN | SYSTEM | ARCHIVE;

        let out = mask_dos_attributes(current, requested);
        // Structural kind bits come strictly from `current`.
        assert!((out & kind_mask) == (current & kind_mask));
        // Mutable DOS flags come strictly from `requested`.
        assert!((out & mutable_mask) == (requested & mutable_mask));
        // Reserved upper bits are always cleared.
        assert!((out & 0xC0) == 0);
        // Non-volume entries can never be turned into an LFN sentinel.
        if (current & VOLUME_ID) == 0 {
            assert!((out & LFN) != LFN);
        }
        // Idempotent for a repeated request.
        assert!(mask_dos_attributes(out, requested) == out);

        kani::cover!((current & DIRECTORY) != 0 && (requested & DIRECTORY) == 0, "dir bit preserved");
        kani::cover!((current & DIRECTORY) == 0 && (requested & DIRECTORY) != 0, "cannot promote file to dir");
        kani::cover!((current & VOLUME_ID) == 0 && (requested & LFN) == LFN, "cannot forge LFN");
        kani::cover!((current & VOLUME_ID) != 0 && (requested & LFN) == LFN, "volume id keeps bit");
    }
}

// ============================================================================
// 3. Huge-page alignment & span helpers (kernel/mm/src/memory/address_space/huge.rs)
// ============================================================================
mod huge_math {
    pub const ANON_HUGE_BYTES: u64 = 2 * 1024 * 1024;

    #[inline]
    const fn align_down_huge(addr: u64) -> u64 {
        addr & !(ANON_HUGE_BYTES - 1)
    }

    #[inline]
    const fn huge_span_end(base: u64) -> Option<u64> {
        base.checked_add(ANON_HUGE_BYTES)
    }

    #[inline]
    const fn huge_span_fully_covered(
        base: u64,
        huge_end: u64,
        start: u64,
        end: u64,
    ) -> bool {
        base >= start && huge_end <= end
    }

    #[inline]
    const fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
        a_start < b_end && a_end > b_start
    }

    #[inline]
    const fn next_aligned_boundary(cursor: u64, shift: u32) -> Option<u64> {
        if shift == 0 || shift >= 64 {
            return None;
        }
        match (cursor >> shift).checked_add(1) {
            Some(next) => {
                if next < (1_u64 << (64 - shift)) {
                    Some(next << shift)
                } else {
                    None
                }
            }
            None => None,
        }
    }

    #[kani::proof]
    fn w13_kani_huge_alignment_and_span_exact() {
        let addr: u64 = kani::any();
        let aligned = align_down_huge(addr);
        assert!(aligned % ANON_HUGE_BYTES == 0);
        assert!(aligned <= addr);
        assert!(addr - aligned < ANON_HUGE_BYTES);

        let end = huge_span_end(addr);
        match end {
            Some(e) => {
                kani::cover!(addr == 0, "huge span from zero");
                assert!(e >= addr && e - addr == ANON_HUGE_BYTES);
            }
            None => {
                kani::cover!(true, "huge span overflow");
                assert!(addr > u64::MAX - ANON_HUGE_BYTES);
            }
        }

        let start: u64 = kani::any();
        let range_end: u64 = kani::any();
        let base = align_down_huge(addr);
        if let Some(h_end) = huge_span_end(base) {
            let covered = huge_span_fully_covered(base, h_end, start, range_end);
            assert!(covered == (start <= base && h_end <= range_end));
            kani::cover!(covered, "fully covered");
            kani::cover!(!covered, "not fully covered");
        }

        let a_start: u64 = kani::any();
        let a_end: u64 = kani::any();
        let b_start: u64 = kani::any();
        let b_end: u64 = kani::any();
        assert!(ranges_overlap(a_start, a_end, b_start, b_end) == ranges_overlap(b_start, b_end, a_start, a_end));
        if a_start < a_end && b_start < b_end {
            let x: u64 = kani::any();
            if a_start <= x && x < a_end && b_start <= x && x < b_end {
                assert!(ranges_overlap(a_start, a_end, b_start, b_end));
                kani::cover!(true, "overlapping ranges with witness");
            } else {
                kani::cover!(a_end == b_start, "adjacent non-overlapping");
                if a_end <= b_start || b_end <= a_start {
                    assert!(!ranges_overlap(a_start, a_end, b_start, b_end));
                }
            }
        }

        // Invalid shifts (0 or >= 64) fail closed to None without shift overflow.
        let bad_shift: u32 = kani::any();
        kani::assume(bad_shift == 0 || bad_shift >= 64);
        assert!(next_aligned_boundary(addr, bad_shift).is_none());
        kani::cover!(bad_shift == 0, "shift 0 fails closed");
        kani::cover!(bad_shift >= 64, "shift >= 64 fails closed");

        // Production calls next_aligned_boundary with shift 30 (1 GiB) and 39 (512 GiB).
        let shift: u32 = if kani::any() { 30 } else { 39 };
        let cursor: u64 = kani::any();
        match next_aligned_boundary(cursor, shift) {
            Some(next) => {
                kani::cover!(shift == 30, "1 GiB boundary");
                kani::cover!(shift == 39, "512 GiB boundary");
                assert!(next > cursor);
                assert!((next & ((1_u64 << shift) - 1)) == 0);
                assert!(((next - 1) >> shift) == (cursor >> shift));
            }
            None => {
                kani::cover!(true, "boundary overflow returns None");
                assert!((cursor >> shift) == (1_u64 << (64 - shift)) - 1);
            }
        }
    }
}

// ============================================================================
// 4. netd ABI v12 decode_ref_ack_batch & acknowledge_ref_result_in
//    (services/netd/src/ref_replay.rs, services/netd/src/ref_replay_ack.rs)
// ============================================================================
mod netd_ref_replay {
    use core::mem::size_of;
    use rustos_user_abi::syscall::{
        NETD_IPC_OP_REF_MAINTENANCE, NETD_IPC_PAYLOAD_CAPACITY, NETD_REF_ACK_BATCH_MAX,
        NETD_REF_CLOSE_MAX, NetdRefAckWire, SYSCALL_OFFLOAD_OP_LINUX_CLOSE,
        SYSCALL_OFFLOAD_OP_LINUX_DUP,
    };

    const EINVAL: i32 = 22;
    const EPROTO: i32 = 71;
    const EBUSY: i32 = 16;

    /// Header-only validation identical to `decode_ref_ack_batch`.
    fn validate_header(
        op: u16,
        pid: u64,
        tid: u64,
        uid: u32,
        euid: u32,
        gid: u32,
        egid: u32,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        arg3: u64,
        arg4: u64,
        arg5: u64,
        socket_token: u64,
        operation_hi: u64,
        operation_lo: u64,
        status_flags: u64,
        payload_len: u32,
    ) -> Result<usize, i32> {
        let count = usize::try_from(arg0).map_err(|_| EINVAL)?;
        let maintenance = op == NETD_IPC_OP_REF_MAINTENANCE;
        if maintenance && (pid != 0 || tid == 0
            || uid != 0 || euid != 0 || gid != 0 || egid != 0
            || arg1 > arg0 || arg0 - arg1 > NETD_REF_CLOSE_MAX as u64)
        {
            return Err(EINVAL);
        }
        if count == 0 || count > NETD_REF_ACK_BATCH_MAX
            || payload_len as usize != count * size_of::<NetdRefAckWire>()
            || socket_token != 0 || operation_hi != 0 || operation_lo != 0
            || (!maintenance && arg1 != 0) || arg2 != 0 || arg3 != 0
            || arg4 != 0 || arg5 != 0 || status_flags != 0
        {
            return Err(EINVAL);
        }
        Ok(count)
    }

    /// Record loop identical to `decode_ref_ack_batch`, bounded to `records.len() <= 2`.
    fn validate_records(maintenance: bool, records: &[NetdRefAckWire]) -> Result<usize, i32> {
        let mut accepted = [NetdRefAckWire::default(); 2];
        let mut len = 0usize;
        for &ack in records {
            if ack.reserved0 != 0 || ack.reserved1 != 0
                || ack.operation_hi == 0 && ack.operation_lo == 0
                || !matches!(ack.op, SYSCALL_OFFLOAD_OP_LINUX_DUP | SYSCALL_OFFLOAD_OP_LINUX_CLOSE)
            {
                return Err(EINVAL);
            }
            if maintenance && (ack.op != SYSCALL_OFFLOAD_OP_LINUX_CLOSE || ack.socket_token == 0
                || ack.operation_hi == 0 || ack.operation_lo == 0
                || accepted[..len].iter().any(|prior| prior.operation_hi != ack.operation_hi
                    || prior.operation_lo == ack.operation_lo || prior.socket_token == ack.socket_token))
            {
                return Err(EINVAL);
            }
            accepted[len] = ack;
            len += 1;
        }
        Ok(len)
    }

    #[derive(Clone, Copy)]
    struct ReplayEntry {
        op: u16,
        socket_token: u64,
        complete: bool,
    }

    /// Single-slot model of `acknowledge_ref_result_in` (services/netd/src/ref_replay_ack.rs).
    fn acknowledge_single(
        slot: &mut Option<((u64, u64, u64), ReplayEntry)>,
        pid: u64,
        ack: &NetdRefAckWire,
    ) -> i32 {
        let key = (pid, ack.operation_hi, ack.operation_lo);
        let entry = match slot.as_ref() {
            Some((k, e)) if *k == key => e,
            _ => return 0,
        };
        if entry.op != ack.op || entry.socket_token != ack.socket_token {
            return EPROTO;
        }
        if !entry.complete {
            return EBUSY;
        }
        *slot = None;
        0
    }

    #[kani::proof]
    fn w13_kani_netd_ref_ack_header_arithmetic() {
        assert!(NETD_REF_ACK_BATCH_MAX == 32);
        assert!(NETD_REF_CLOSE_MAX == 8);
        assert!(size_of::<NetdRefAckWire>() == 32);
        assert!(NETD_REF_ACK_BATCH_MAX * size_of::<NetdRefAckWire>() <= NETD_IPC_PAYLOAD_CAPACITY);
        assert!(NETD_REF_CLOSE_MAX * 2 <= NETD_REF_ACK_BATCH_MAX);

        let op: u16 = kani::any();
        let pid: u64 = kani::any();
        let tid: u64 = kani::any();
        let uid: u32 = kani::any();
        let euid: u32 = kani::any();
        let gid: u32 = kani::any();
        let egid: u32 = kani::any();
        let arg0: u64 = kani::any();
        let arg1: u64 = kani::any();
        let arg2: u64 = kani::any();
        let arg3: u64 = kani::any();
        let arg4: u64 = kani::any();
        let arg5: u64 = kani::any();
        let socket_token: u64 = kani::any();
        let operation_hi: u64 = kani::any();
        let operation_lo: u64 = kani::any();
        let status_flags: u64 = kani::any();
        let payload_len: u32 = kani::any();

        let res = validate_header(
            op, pid, tid, uid, euid, gid, egid, arg0, arg1, arg2, arg3, arg4, arg5,
            socket_token, operation_hi, operation_lo, status_flags, payload_len,
        );
        let maintenance = op == NETD_IPC_OP_REF_MAINTENANCE;
        match res {
            Ok(count) => {
                assert!(count >= 1 && count <= NETD_REF_ACK_BATCH_MAX);
                assert!(payload_len as usize == count * 32);
                assert!(payload_len as usize <= NETD_IPC_PAYLOAD_CAPACITY);
                assert!(socket_token == 0 && operation_hi == 0 && operation_lo == 0);
                assert!(arg2 == 0 && arg3 == 0 && arg4 == 0 && arg5 == 0 && status_flags == 0);
                if maintenance {
                    kani::cover!(true, "valid maintenance header");
                    assert!(pid == 0 && tid != 0 && uid == 0 && euid == 0 && gid == 0 && egid == 0);
                    assert!(arg1 <= arg0 && arg0 - arg1 <= NETD_REF_CLOSE_MAX as u64);
                } else {
                    kani::cover!(true, "valid ack batch header");
                    assert!(arg1 == 0);
                }
            }
            Err(e) => {
                assert!(e == EINVAL);
                kani::cover!(arg0 == 0, "zero count rejected");
                kani::cover!(arg0 > NETD_REF_ACK_BATCH_MAX as u64, "oversized count rejected");
                kani::cover!(maintenance && pid != 0, "forged maintenance pid rejected");
                kani::cover!(maintenance && arg0 >= arg1 && arg0 - arg1 > NETD_REF_CLOSE_MAX as u64, "too many closes rejected");
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn w13_kani_netd_ref_ack_batch_records_bounded() {
        let count: usize = if kani::any() { 1 } else { 2 };
        let maintenance: bool = kani::any();
        let make_wire = || NetdRefAckWire {
            operation_hi: kani::any(),
            operation_lo: kani::any(),
            socket_token: kani::any(),
            op: kani::any(),
            reserved0: kani::any(),
            reserved1: kani::any(),
        };
        let recs = [make_wire(), make_wire()];
        let slice = &recs[..count];

        let res = validate_records(maintenance, slice);
        match res {
            Ok(n) => {
                assert!(n == count);
                for i in 0..count {
                    let r = slice[i];
                    assert!(r.reserved0 == 0 && r.reserved1 == 0);
                    assert!(r.operation_hi != 0 || r.operation_lo != 0);
                    assert!(r.op == SYSCALL_OFFLOAD_OP_LINUX_DUP || r.op == SYSCALL_OFFLOAD_OP_LINUX_CLOSE);
                    if maintenance {
                        assert!(r.op == SYSCALL_OFFLOAD_OP_LINUX_CLOSE);
                        assert!(r.socket_token != 0 && r.operation_hi != 0 && r.operation_lo != 0);
                    }
                }
                if maintenance && count == 2 {
                    kani::cover!(true, "valid 2-record maintenance batch");
                    assert!(slice[0].operation_hi == slice[1].operation_hi);
                    assert!(slice[0].operation_lo != slice[1].operation_lo);
                    assert!(slice[0].socket_token != slice[1].socket_token);
                } else {
                    kani::cover!(true, "valid ack batch");
                }
            }
            Err(e) => {
                assert!(e == EINVAL);
                kani::cover!(maintenance && count == 2 && slice[0].operation_hi != slice[1].operation_hi, "mixed epoch rejected");
                kani::cover!(maintenance && count == 2 && slice[0].socket_token == slice[1].socket_token, "duplicate token rejected");
                kani::cover!(slice[0].reserved0 != 0, "nonzero reserved rejected");
            }
        }
    }

    #[kani::proof]
    fn w13_kani_netd_ref_ack_retire_exact() {
        let entry_pid: u64 = kani::any();
        let entry_hi: u64 = kani::any();
        let entry_lo: u64 = kani::any();
        let entry_op: u16 = kani::any();
        let entry_tok: u64 = kani::any();
        let entry_complete: bool = kani::any();

        let ack_pid: u64 = kani::any();
        let ack = NetdRefAckWire {
            operation_hi: kani::any(),
            operation_lo: kani::any(),
            socket_token: kani::any(),
            op: kani::any(),
            reserved0: 0,
            reserved1: 0,
        };

        let mut slot = Some(((entry_pid, entry_hi, entry_lo), ReplayEntry {
            op: entry_op,
            socket_token: entry_tok,
            complete: entry_complete,
        }));
        let key_match = ack_pid == entry_pid && ack.operation_hi == entry_hi && ack.operation_lo == entry_lo;
        let rc = acknowledge_single(&mut slot, ack_pid, &ack);

        if !key_match {
            assert!(rc == 0 && slot.is_some());
            kani::cover!(true, "foreign key ignored");
        } else if entry_op != ack.op || entry_tok != ack.socket_token {
            assert!(rc == EPROTO && slot.is_some());
            kani::cover!(true, "mismatched metadata rejected");
        } else if !entry_complete {
            assert!(rc == EBUSY && slot.is_some());
            kani::cover!(true, "incomplete entry kept");
        } else {
            assert!(rc == 0 && slot.is_none());
            kani::cover!(true, "exact completed entry retired");
        }
    }
}

// ============================================================================
// 5. kernel/compat netd_refs Registry / Turn / retry_delay_ns
//    (kernel/compat/src/user/syscall/linux/service_ops/vfs_socket/netd_refs.rs)
// ============================================================================
mod netd_refs {
    use rustos_user_abi::syscall::{NETD_REF_ACK_BATCH_MAX, NETD_REF_CLOSE_MAX};

    const NO_SLOT: u16 = u16::MAX;
    const LINUX_EINVAL: i64 = -22;
    const LINUX_EEXIST: i64 = -17;
    const LINUX_ENOSPC: i64 = -28;
    const LINUX_EBADF: i64 = -9;
    const LINUX_EOVERFLOW: i64 = -75;
    const LINUX_ESTALE: i64 = -116;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Phase { Empty, Live, Close, Closing, Ack, Acking }

    #[derive(Clone, Copy)]
    struct Slot {
        token: u64,
        epoch: u64,
        operation: u64,
        references: u64,
        retry_after_ns: u64,
        failures: u8,
        phase: Phase,
        next: u16,
    }

    impl Slot {
        const EMPTY: Self = Self {
            token: 0, epoch: 0, operation: 0, references: 0,
            retry_after_ns: 0, failures: 0, phase: Phase::Empty, next: NO_SLOT,
        };
    }

    #[derive(Clone, Copy)]
    struct Work {
        index: u16,
        token: u64,
        epoch: u64,
        operation: u64,
        phase: Phase,
    }

    impl Work {
        const EMPTY: Self = Self {
            index: 0, token: 0, epoch: 0, operation: 0, phase: Phase::Empty,
        };
    }

    struct MiniRing<const N: usize> {
        buf: [u16; N],
        head: usize,
        tail: usize,
        len: usize,
    }

    impl<const N: usize> MiniRing<N> {
        const fn new() -> Self {
            Self { buf: [0; N], head: 0, tail: 0, len: 0 }
        }
        fn len(&self) -> usize { self.len }
        fn push(&mut self, v: u16) -> bool {
            if self.len == N { return false; }
            self.buf[self.tail] = v;
            self.tail = (self.tail + 1) & (N - 1);
            self.len += 1;
            true
        }
        fn pop(&mut self) -> Option<u16> {
            if self.len == 0 { return None; }
            let v = self.buf[self.head];
            self.head = (self.head + 1) & (N - 1);
            self.len -= 1;
            Some(v)
        }
    }

    struct Registry<const N: usize> {
        slots: [Slot; N],
        buckets: [u16; N],
        free_head: u16,
        next_unused: usize,
        len: usize,
        closes: MiniRing<N>,
        acks: MiniRing<N>,
    }

    impl<const N: usize> Registry<N> {
        const fn new() -> Self {
            assert!(N.is_power_of_two() && N <= u16::MAX as usize);
            Self {
                slots: [Slot::EMPTY; N], buckets: [NO_SLOT; N], free_head: NO_SLOT,
                next_unused: 0, len: 0, closes: MiniRing::new(), acks: MiniRing::new(),
            }
        }
        fn bucket(token: u64) -> usize {
            let mut mixed = token;
            mixed ^= mixed >> 33;
            mixed = mixed.wrapping_mul(0xff51_afd7_ed55_8ccd);
            mixed ^= mixed >> 33;
            mixed as usize & (N - 1)
        }
        fn find(&self, token: u64) -> Option<usize> {
            let mut index = self.buckets[Self::bucket(token)];
            while index != NO_SLOT {
                let slot = self.slots[index as usize];
                if slot.token == token { return Some(index as usize); }
                index = slot.next;
            }
            None
        }
        fn reserve(&mut self, token: u64, epoch: u64, operation: u64) -> Result<(), i64> {
            if token == 0 || epoch == 0 || operation == 0 { return Err(LINUX_EINVAL); }
            if self.find(token).is_some() { return Err(LINUX_EEXIST); }
            if self.len == N { return Err(LINUX_ENOSPC); }
            let index = if self.free_head != NO_SLOT {
                let index = self.free_head as usize;
                self.free_head = self.slots[index].next;
                index
            } else {
                let index = self.next_unused;
                assert!(index < N);
                self.next_unused += 1;
                index
            };
            let bucket = Self::bucket(token);
            self.slots[index] = Slot {
                token, epoch, operation, references: 1, phase: Phase::Live,
                next: self.buckets[bucket], ..Slot::EMPTY
            };
            self.buckets[bucket] = index as u16;
            self.len += 1;
            Ok(())
        }
        fn forget(&mut self, index: usize) {
            let bucket = Self::bucket(self.slots[index].token);
            let next = self.slots[index].next;
            if self.buckets[bucket] == index as u16 {
                self.buckets[bucket] = next;
            } else {
                let mut previous = self.buckets[bucket];
                loop {
                    assert!(previous != NO_SLOT);
                    if self.slots[previous as usize].next == index as u16 {
                        self.slots[previous as usize].next = next;
                        break;
                    }
                    previous = self.slots[previous as usize].next;
                }
            }
            self.slots[index] = Slot { next: self.free_head, ..Slot::EMPTY };
            self.free_head = index as u16;
            self.len -= 1;
        }
        fn release(&mut self, token: u64) -> Result<bool, i64> {
            let index = self.find(token).ok_or(LINUX_EBADF)?;
            let slot = &mut self.slots[index];
            if slot.phase != Phase::Live || slot.references == 0 { return Err(LINUX_EBADF); }
            slot.references -= 1;
            if slot.references != 0 { return Ok(false); }
            slot.phase = Phase::Close;
            assert!(self.closes.push(index as u16));
            Ok(true)
        }
        fn queue(&mut self, phase: Phase) -> &mut MiniRing<N> {
            match phase {
                Phase::Close => &mut self.closes,
                Phase::Ack => &mut self.acks,
                _ => unreachable!(),
            }
        }
        fn claim(&mut self, phase: Phase, now_ns: u64, epoch: Option<u64>) -> Option<Work> {
            let scanned = self.queue(phase).len();
            for _ in 0..scanned {
                let index = self.queue(phase).pop().unwrap();
                let slot = &mut self.slots[index as usize];
                assert!(slot.phase == phase);
                if slot.retry_after_ns > now_ns || epoch.is_some_and(|e| e != slot.epoch) {
                    assert!(self.queue(phase).push(index));
                    continue;
                }
                slot.phase = if phase == Phase::Close { Phase::Closing } else { Phase::Acking };
                return Some(Work {
                    index, token: slot.token, epoch: slot.epoch,
                    operation: slot.operation, phase: slot.phase,
                });
            }
            None
        }
        fn owned_slot(&mut self, work: Work) -> &mut Slot {
            let slot = &mut self.slots[work.index as usize];
            assert!(slot.token == work.token && slot.epoch == work.epoch
                && slot.operation == work.operation && slot.phase == work.phase);
            slot
        }
        fn confirmed_close(&mut self, work: Work) {
            assert!(work.phase == Phase::Closing);
            let slot = self.owned_slot(work);
            slot.phase = Phase::Ack;
            slot.failures = 0;
            slot.retry_after_ns = 0;
            assert!(self.acks.push(work.index));
        }
        fn complete(&mut self, work: Work) {
            let _ = self.owned_slot(work);
            self.forget(work.index as usize);
        }
        fn retry(&mut self, work: Work, now_ns: u64) {
            let slot = self.owned_slot(work);
            slot.failures = slot.failures.saturating_add(1);
            slot.retry_after_ns = now_ns.saturating_add(retry_delay_ns(slot.failures));
            let phase = if work.phase == Phase::Closing { Phase::Close } else { Phase::Ack };
            slot.phase = phase;
            assert!(self.queue(phase).push(work.index));
        }
    }

    const fn retry_delay_ns(failures: u8) -> u64 {
        let shift = if failures > 8 { 8 } else { failures };
        (4_u64 << shift) * 1_000_000
    }

    fn settle_one<const N: usize>(
        work: Work,
        registry: &mut Registry<N>,
        now: u64,
        result: Result<(u64, &[u8]), i64>,
    ) -> usize {
        let status = match result {
            Err(LINUX_ESTALE) => {
                registry.complete(work);
                return 1;
            }
            Ok((count, bytes)) if count == 1 && bytes.len() == 4 => {
                i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64
            }
            _ => {
                registry.retry(work, now);
                return 0;
            }
        };
        match work.phase {
            Phase::Closing if status == 0 || status == LINUX_EBADF => {
                registry.confirmed_close(work);
                1
            }
            Phase::Acking if status == 0 => {
                registry.complete(work);
                1
            }
            _ => {
                registry.retry(work, now);
                0
            }
        }
    }

    #[kani::proof]
    fn w13_kani_netd_refs_retry_delay_monotonic_and_capped() {
        let f1: u8 = kani::any();
        let f2: u8 = kani::any();
        let d1 = retry_delay_ns(f1);
        let d2 = retry_delay_ns(f2);
        assert!(d1 >= 4_000_000 && d1 <= 1_024_000_000);
        if f1 <= f2 {
            assert!(d1 <= d2);
        }
        if f1 >= 8 {
            assert!(d1 == 1_024_000_000);
        }
        assert!(NETD_REF_CLOSE_MAX * 2 <= NETD_REF_ACK_BATCH_MAX);
        kani::cover!(f1 == 0, "zero failures base delay");
        kani::cover!(f1 == 8, "cap boundary");
        kani::cover!(f1 == 255, "saturated failures");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn w13_kani_netd_refs_lifecycle_and_settle() {
        let mut reg: Registry<4> = Registry::new();
        let token: u64 = kani::any();
        let epoch: u64 = kani::any();
        let op: u64 = kani::any();
        // Bound identities to keep CBMC tractable across repeated 64-bit hash multiplies
        // in Registry::bucket while still exercising collisions across 4 buckets.
        kani::assume(token >= 1 && token <= 4 && epoch >= 1 && epoch <= 2 && op >= 1 && op <= 2);

        // Empty -> Live -> Close
        assert!(reg.reserve(token, epoch, op).is_ok());
        assert!(reg.len == 1);
        assert!(reg.reserve(token, epoch + 1, op + 1) == Err(LINUX_EEXIST));
        assert!(reg.release(token) == Ok(true));
        let idx = reg.find(token).unwrap();
        assert!(reg.slots[idx].phase == Phase::Close);

        // Close -> Closing
        let work = reg.claim(Phase::Close, 100, None).unwrap();
        assert!(reg.slots[work.index as usize].phase == Phase::Closing);

        let scenario: u8 = kani::any();
        kani::assume(scenario < 5);
        match scenario {
            0 => {
                // ESTALE certifies retirement immediately from Closing.
                assert!(settle_one(work, &mut reg, 100, Err(LINUX_ESTALE)) == 1);
                assert!(reg.len == 0 && reg.find(token).is_none());
                kani::cover!(true, "ESTALE retires Closing");
            }
            1 => {
                // Mismatched reply len retries in Close without losing custody.
                let bad_bytes = [0u8; 3];
                assert!(settle_one(work, &mut reg, 100, Ok((1, &bad_bytes))) == 0);
                assert!(reg.len == 1 && reg.slots[idx].phase == Phase::Close);
                assert!(reg.slots[idx].failures == 1);
                assert!(reg.slots[idx].retry_after_ns == 100 + retry_delay_ns(1));
                kani::cover!(true, "mismatched reply retries Closing");
            }
            2 => {
                // Wrong count retries in Close.
                let bytes = 0i32.to_le_bytes();
                assert!(settle_one(work, &mut reg, 100, Ok((2, &bytes))) == 0);
                assert!(reg.len == 1 && reg.slots[idx].phase == Phase::Close);
                kani::cover!(true, "wrong count retries Closing");
            }
            3 => {
                // Closing -> Ack (via 0 or EBADF) -> Acking -> retry -> Acking -> Empty.
                let status: i32 = if kani::any() { 0 } else { LINUX_EBADF as i32 };
                let bytes = status.to_le_bytes();
                assert!(settle_one(work, &mut reg, 100, Ok((1, &bytes))) == 1);
                assert!(reg.slots[idx].phase == Phase::Ack);
                let ack_work = reg.claim(Phase::Ack, 100, Some(epoch)).unwrap();
                assert!(ack_work.phase == Phase::Acking);
                let fail_bytes = (-5i32).to_le_bytes();
                assert!(settle_one(ack_work, &mut reg, 200, Ok((1, &fail_bytes))) == 0);
                assert!(reg.slots[idx].phase == Phase::Ack);
                assert!(reg.claim(Phase::Ack, 200, Some(epoch)).is_none());
                let retry_at = reg.slots[idx].retry_after_ns;
                let ack_work2 = reg.claim(Phase::Ack, retry_at, Some(epoch)).unwrap();
                let ok_bytes = 0i32.to_le_bytes();
                assert!(settle_one(ack_work2, &mut reg, retry_at, Ok((1, &ok_bytes))) == 1);
                assert!(reg.len == 0 && reg.find(token).is_none());
                // Slot is immediately reusable after full retirement.
                assert!(reg.reserve(token, epoch.wrapping_add(1).max(1), op.wrapping_add(1).max(1)).is_ok());
                assert!(reg.len == 1);
                kani::cover!(true, "full Close->Ack->retry->Empty->reuse lifecycle");
            }
            _ => {
                // ESTALE during Acking retires cleanly.
                let ok_bytes = 0i32.to_le_bytes();
                assert!(settle_one(work, &mut reg, 100, Ok((1, &ok_bytes))) == 1);
                let ack_work = reg.claim(Phase::Ack, 100, Some(epoch)).unwrap();
                assert!(settle_one(ack_work, &mut reg, 100, Err(LINUX_ESTALE)) == 1);
                assert!(reg.len == 0);
                kani::cover!(true, "ESTALE retires Acking");
            }
        }
    }
}

// ============================================================================
// 6. vfsd NegativeAncestorFilter (services/vfsd/src/mount_table.rs:1174-1235)
// ============================================================================
mod neg_ancestor {
    pub struct NegativeAncestorFilter {
        bits: [u64; 8],
    }

    impl NegativeAncestorFilter {
        pub const fn new() -> Self {
            Self { bits: [0; 8] }
        }
        pub fn clear(&mut self) {
            self.bits = [0; 8];
        }
        fn hashes(mount_id: u64, prefix: &str) -> (usize, usize) {
            let mut h1 = 0xcbf2_9ce4_8422_2325_u64;
            let mut h2 = 0x517c_c1b7_2722_0a95_u64;
            for b in mount_id.to_le_bytes() {
                h1 ^= u64::from(b);
                h1 = h1.wrapping_mul(0x1000_0000_01b3);
                h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            for b in prefix.bytes() {
                h1 ^= u64::from(b);
                h1 = h1.wrapping_mul(0x1000_0000_01b3);
                h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            ((h1 as usize) & 511, (h2 as usize) & 511)
        }
        fn set_bit(&mut self, idx: usize) {
            self.bits[idx >> 6] |= 1_u64 << (idx & 63);
        }
        fn test_bit(&self, idx: usize) -> bool {
            (self.bits[idx >> 6] & (1_u64 << (idx & 63))) != 0
        }
        pub fn insert_ancestors(&mut self, key: &(u64, &[u8])) {
            let path = key.1;
            for (pos, &byte) in path.iter().enumerate() {
                if byte == b'/' && pos > 0 {
                    // Byte slicing avoids core::str::slice_error_fail recursion in CBMC;
                    // identical semantics for ASCII '/' boundaries.
                    let (b1, b2) = Self::hashes_bytes(key.0, &path[..pos]);
                    self.set_bit(b1);
                    self.set_bit(b2);
                }
            }
        }
        pub fn might_contain(&self, key: &(u64, &[u8])) -> bool {
            if key.1.is_empty() {
                return self.bits[0] != 0 || self.bits[1] != 0 || self.bits[2] != 0
                    || self.bits[3] != 0 || self.bits[4] != 0 || self.bits[5] != 0
                    || self.bits[6] != 0 || self.bits[7] != 0;
            }
            let (b1, b2) = Self::hashes_bytes(key.0, key.1);
            self.test_bit(b1) && self.test_bit(b2)
        }
        fn hashes_bytes(mount_id: u64, prefix: &[u8]) -> (usize, usize) {
            let mut h1 = 0xcbf2_9ce4_8422_2325_u64;
            let mut h2 = 0x517c_c1b7_2722_0a95_u64;
            for b in mount_id.to_le_bytes() {
                h1 ^= u64::from(b);
                h1 = h1.wrapping_mul(0x1000_0000_01b3);
                h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            for &b in prefix {
                h1 ^= u64::from(b);
                h1 = h1.wrapping_mul(0x1000_0000_01b3);
                h2 = h2.wrapping_add(u64::from(b)).rotate_left(11).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            ((h1 as usize) & 511, (h2 as usize) & 511)
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn w13_kani_neg_ancestor_zero_false_negatives() {
        let sel: u8 = kani::any();
        kani::assume(sel < 5);
        let path: &[u8] = match sel {
            0 => b"",
            1 => b"/",
            2 => b"a/",
            3 => b"a//b",
            _ => b"/a/b/c",
        };
        let mut filter = NegativeAncestorFilter::new();
        assert!(!filter.might_contain(&(0, b"")));
        assert!(!filter.might_contain(&(0, path)));

        filter.insert_ancestors(&(0, path));

        let mut has_anc = false;
        for pos in 1..path.len() {
            if path[pos] == b'/' {
                has_anc = true;
                let prefix = &path[..pos];
                assert!(filter.might_contain(&(0, prefix)));
            }
        }
        if has_anc {
            assert!(filter.might_contain(&(0, b"")));
            kani::cover!(true, "path with proper ancestor inserted");
        } else {
            assert!(!filter.might_contain(&(0, b"")));
            kani::cover!(true, "path without proper ancestor");
        }

        // Monotonicity across a second mount.
        let snapshot = filter.bits;
        filter.insert_ancestors(&(1, b"x/y"));
        for w in 0..8 {
            assert!((snapshot[w] & filter.bits[w]) == snapshot[w]);
        }
        assert!(filter.might_contain(&(1, b"x")));

        // clear() resets every word to zero.
        filter.clear();
        for w in 0..8 {
            assert!(filter.bits[w] == 0);
        }
        assert!(!filter.might_contain(&(0, b"")));
        assert!(!filter.might_contain(&(1, b"x")));
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn w13_kani_neg_ancestor_hash_index_bounds() {
        let sym_mount: u64 = kani::any();
        let sym_arr = [kani::any::<u8>()];
        let (sb1, sb2) = NegativeAncestorFilter::hashes_bytes(sym_mount, &sym_arr);
        assert!(sb1 < 512 && sb2 < 512);
        kani::cover!(sb1 != sb2, "distinct hash indices");
    }
}

// ============================================================================
// 7. vfsd directory.rs (REAL SOURCE via w13_kani_src::w13_kani_directory)
// ============================================================================
mod directory_proofs {
    use crate::w13_kani_src::w13_kani_directory::{
        FILE_COOKIE_BASE, backing_cookie, backing_suffix, checkpoint_reply,
        checkpoint_request_size, replay_matches, visit_merged, visit_merged_borrowed,
    };

    #[kani::proof]
    #[kani::unwind(6)]
    fn w13_kani_directory_cookies_and_suffix() {
        let pos: u64 = kani::any();
        match backing_cookie(pos) {
            Some(c) => {
                kani::cover!(pos == 1, "min valid backing pos");
                kani::cover!(pos == FILE_COOKIE_BASE - 1, "max valid backing pos");
                assert!(pos > 0 && pos < FILE_COOKIE_BASE);
                assert!(c == FILE_COOKIE_BASE + pos);
                assert!(c > FILE_COOKIE_BASE && c <= i64::MAX as u64);
            }
            None => {
                kani::cover!(pos == 0, "zero position reserved");
                kani::cover!(pos >= FILE_COOKIE_BASE, "high position rejected");
                assert!(pos == 0 || pos >= FILE_COOKIE_BASE);
            }
        }

        let e0: u64 = kani::any();
        let e1: u64 = kani::any();
        let e2: u64 = kani::any();
        let e3: u64 = kani::any();
        kani::assume(e0 < e1 && e1 < e2 && e2 < e3);
        let entries = [e0, e1, e2, e3];
        let after: u64 = kani::any();
        let suffix = backing_suffix(&entries, after, |&p| p);
        if after < FILE_COOKIE_BASE {
            assert!(suffix.len() == 4);
            kani::cover!(true, "namespace cursor yields full suffix");
        } else {
            let threshold = after - FILE_COOKIE_BASE;
            for i in 0..suffix.len() {
                assert!(suffix[i] > threshold);
            }
            let skipped = entries.len() - suffix.len();
            for i in 0..skipped {
                assert!(entries[i] <= threshold);
            }
            kani::cover!(suffix.is_empty(), "suffix at EOF");
            kani::cover!(suffix.len() > 0 && suffix.len() < 4, "partial suffix");
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn w13_kani_directory_visit_merged_equiv_and_checkpoint() {
        let after: u64 = kani::any();
        let ns: [(u64, u8); 2] = [(kani::any(), kani::any()), (kani::any(), kani::any())];
        let bk: [(u64, u8); 2] = [(kani::any(), kani::any()), (kani::any(), kani::any())];
        let stop_at: usize = kani::any();
        kani::assume(stop_at <= 5);

        let mut owned_out = [(0u64, 0u8); 4];
        let mut owned_len = 0usize;
        let _ = visit_merged(
            after,
            &ns,
            bk,
            |a, b| a == b,
            |cookie, &entry| {
                if owned_len == stop_at {
                    return Ok::<bool, ()>(false);
                }
                owned_out[owned_len] = (cookie, entry);
                owned_len += 1;
                Ok(true)
            },
        );

        let mut bor_out = [(0u64, 0u8); 4];
        let mut bor_len = 0usize;
        let _ = visit_merged_borrowed(
            after,
            &ns,
            bk.iter().map(|(p, e)| (*p, e)),
            |a, b| a == b,
            |cookie, &entry| {
                if bor_len == stop_at {
                    return Ok::<bool, ()>(false);
                }
                bor_out[bor_len] = (cookie, entry);
                bor_len += 1;
                Ok(true)
            },
        );

        assert!(owned_len == bor_len);
        for i in 0..owned_len {
            assert!(owned_out[i].0 == bor_out[i].0);
            assert!(owned_out[i].1 == bor_out[i].1);
            assert!(owned_out[i].0 > after);
        }
        kani::cover!(owned_len > 0 && stop_at < 4, "truncated visit equivalence");
        kani::cover!(owned_len == 4, "full 4-entry visit equivalence");

        // Checkpoint request/reply bounds (Sha256 body excluded by build rule).
        let requested: usize = kani::any();
        let bytes: [u8; 4] = kani::any();
        let b_len: usize = kani::any();
        kani::assume(b_len <= 4);
        match checkpoint_reply(requested, &bytes[..b_len]) {
            Some(tag) => {
                assert!(requested <= u16::MAX as usize);
                assert!(checkpoint_request_size(tag) == requested);
                let end: u64 = kani::any();
                assert!(replay_matches(tag, end, requested, end, &bytes[..b_len]));
                if end != u64::MAX {
                    assert!(!replay_matches(tag, end, requested, end + 1, &bytes[..b_len]));
                }
                if requested > 0 {
                    assert!(!replay_matches(tag, end, requested - 1, end, &bytes[..b_len]));
                }
                kani::cover!(requested == u16::MAX as usize, "max checkpoint request size");
            }
            None => {
                assert!(requested > u16::MAX as usize);
                kani::cover!(true, "oversized checkpoint request rejected");
            }
        }
    }
}

// ============================================================================
// 8. vfs_attr_coherence::Scope (REAL SOURCE via w13_kani_vfs_attr::kv)
// ============================================================================
mod vfs_attr_scope_proofs {
    use crate::w13_kani_vfs_attr::kv::{
        VfsIpcRequest,
        w13_kani_vfs_attr::Scope,
    };
    use rustos_user_abi::syscall as abi;

    #[kani::proof]
    #[kani::unwind(16)]
    fn w13_kani_vfs_attr_scope_path_and_case() {
        for (upper, lower, dot) in [
            ("/partitions/C/x", "/partitions/c/x", "/partitions/C/.."),
            ("/partitions/Z/x", "/partitions/z/x", "/partitions/Z/../D"),
        ] {
            let s_up = Scope::of_path(upper);
            let s_lo = Scope::of_path(lower);
            assert!(s_up == s_lo);
            assert!(s_up != Scope::GLOBAL);
            assert!(Scope::of_path(dot) == Scope::GLOBAL);
        }
        assert!(Scope::of_path("/partitions/") == Scope::GLOBAL);
        assert!(Scope::of_path("/partitions") == Scope::GLOBAL);
        assert!(Scope::of_path("/dev/null") == Scope::GLOBAL);
        assert!(Scope::of_path("relative/C/a") == Scope::GLOBAL);
        kani::cover!(Scope::of_path("/partitions/C/x") == Scope::of_path("/partitions/c/x"), "case-insensitive drive scope");
    }

    #[kani::proof]
    #[kani::unwind(18)]
    fn w13_kani_vfs_attr_renameat2_fails_closed() {
        // Select one branch per symbolic run so CBMC verifies one payload at a time.
        let branch: u8 = kani::any();
        kani::assume(branch < 5);
        let mut req = VfsIpcRequest::default();
        req.op = abi::VFS_IPC_OP_RENAMEAT2;
        match branch {
            0 => {
                // Valid same-drive case-insensitive rename keeps volume scope.
                req.payload_len = abi::encode_two_path_payload(b"/partitions/C/a", b"/partitions/c/b", &mut req.payload).unwrap() as u32;
                let s = Scope::of_request(&req);
                assert!(s == Scope::of_path("/partitions/C/a") && s != Scope::GLOBAL);
                kani::cover!(s != Scope::GLOBAL, "same-drive rename keeps volume scope");
            }
            1 => {
                // Cross-drive rename fails closed to GLOBAL.
                req.payload_len = abi::encode_two_path_payload(b"/partitions/C/a", b"/partitions/D/b", &mut req.payload).unwrap() as u32;
                assert!(Scope::of_request(&req) == Scope::GLOBAL);
                kani::cover!(true, "cross-drive rename is GLOBAL");
            }
            2 => {
                // Traversal in either path fails closed to GLOBAL.
                req.payload_len = abi::encode_two_path_payload(b"/partitions/C/..", b"/partitions/C/b", &mut req.payload).unwrap() as u32;
                assert!(Scope::of_request(&req) == Scope::GLOBAL);
                kani::cover!(true, "traversal rename is GLOBAL");
            }
            3 => {
                // Oversized and truncated payload_len values fail closed to GLOBAL.
                let bad_len: u32 = match kani::any::<u8>() & 3 {
                    0 => 0,
                    1 => 2,
                    2 => (req.payload.len() as u32) + 1,
                    _ => u32::MAX,
                };
                req.payload_len = bad_len;
                assert!(Scope::of_request(&req) == Scope::GLOBAL);
                kani::cover!(true, "malformed payload_len fails closed");
            }
            _ => {
                // Link/symlink/mount/umount always fail closed to GLOBAL.
                req.op = match kani::any::<u8>() & 3 {
                    0 => abi::VFS_IPC_OP_LINKAT,
                    1 => abi::VFS_IPC_OP_SYMLINKAT,
                    2 => abi::VFS_IPC_OP_MOUNT,
                    _ => abi::VFS_IPC_OP_UMOUNT2,
                };
                assert!(Scope::of_request(&req) == Scope::GLOBAL);
                kani::cover!(true, "global namespace op fails closed");
            }
        }
    }
}

// ============================================================================
// 9. uiserver project_cursor_support / cursor_raster_bounds
//    (services/uiserver/src/canvas.rs:481-494, 640-666)
// ============================================================================
mod cursor_bounds {
    const CURSOR_ROTATION_FP: i32 = 1024;
    const CURSOR_SCALE_NUM: i32 = 3;
    const CURSOR_SCALE_DEN: i32 = 2;
    const CURSOR_SUBPIXEL_FP: i32 = 256;
    const CURSOR_SPRITE_SIZE: usize = 100;
    const CURSOR_VISUAL_RADIUS: usize = 108;
    const CURSOR_TEXTURE_SIZE: usize = CURSOR_VISUAL_RADIUS * 2 + 1;
    const CURSOR_SOURCE_STEP: i32 =
        CURSOR_ROTATION_FP * CURSOR_SCALE_NUM / (CURSOR_SCALE_DEN * CURSOR_SUBPIXEL_FP);
    const CURSOR_SOURCE_HOTSPOT: i32 = (CURSOR_SPRITE_SIZE / 2) as i32 * CURSOR_SUBPIXEL_FP;

    #[derive(Clone, Copy)]
    struct Rect {
        x: usize,
        y: usize,
        width: usize,
        height: usize,
    }

    fn integer_sqrt(value: i64) -> u64 {
        if value <= 0 {
            return 0;
        }
        let mut estimate = value as u64;
        let mut next = estimate.div_ceil(2);
        while next < estimate {
            estimate = next;
            next = (estimate + value as u64 / estimate) / 2;
        }
        estimate
    }

    fn cursor_motion_rotation(dx: i32, dy: i32, sprite_index: u8) -> (i32, i32) {
        if sprite_index == 0 || (dx == 0 && dy == 0) {
            return (CURSOR_ROTATION_FP, 0);
        }
        let dx = i64::from(dx);
        let dy = i64::from(dy);
        let length_sq = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
        let length = integer_sqrt(length_sq).max(1) as i64;
        (
            ((dx * i64::from(CURSOR_ROTATION_FP)) / length) as i32,
            ((dy * i64::from(CURSOR_ROTATION_FP)) / length) as i32,
        )
    }

    fn project_cursor_support([left, top, right, bottom]: [i32; 4], cos: i32, sin: i32) -> Rect {
        let det = cos * cos + sin * sin;
        let r = CURSOR_VISUAL_RADIUS as i32;
        let mut x0 = r;
        let mut y0 = r;
        let mut x1 = -r;
        let mut y1 = -r;
        for x in [left, right] {
            for y in [top, bottom] {
                let xx = x * cos - y * sin;
                let yy = x * sin + y * cos;
                x0 = x0.min(xx.div_euclid(det));
                y0 = y0.min(yy.div_euclid(det));
                x1 = x1.max(-(-xx).div_euclid(det));
                y1 = y1.max(-(-yy).div_euclid(det));
            }
        }
        let x0 = x0.clamp(-r, r);
        let y0 = y0.clamp(-r, r);
        Rect { x: (x0 + r) as usize, y: (y0 + r) as usize,
            width: (x1.clamp(-r, r) - x0 + 1) as usize,
            height: (y1.clamp(-r, r) - y0 + 1) as usize }
    }

    #[kani::proof]
    fn w13_kani_cursor_project_support_bounds_and_det() {
        // Exact envelope of CURSOR_SUPPORT from CURSOR_SPRITE_SIZE (0..=99).
        let min_s = (((0_i32) - 1) * CURSOR_SUBPIXEL_FP - CURSOR_SOURCE_HOTSPOT)
            * CURSOR_SOURCE_STEP - CURSOR_SOURCE_STEP / 2;
        let max_s = ((((99_i32) + 1) * CURSOR_SUBPIXEL_FP - 1) - CURSOR_SOURCE_HOTSPOT)
            * CURSOR_SOURCE_STEP + CURSOR_SOURCE_STEP / 2;

        let left: i32 = kani::any();
        let top: i32 = kani::any();
        let right: i32 = kani::any();
        let bottom: i32 = kani::any();
        kani::assume(min_s <= left && left <= right && right <= max_s);
        kani::assume(min_s <= top && top <= bottom && bottom <= max_s);

        // (a) Full universal overflow check over ALL nonzero (cos, sin) in [-1024, 1024]^2.
        let cos: i32 = kani::any();
        let sin: i32 = kani::any();
        kani::assume(cos >= -CURSOR_ROTATION_FP && cos <= CURSOR_ROTATION_FP);
        kani::assume(sin >= -CURSOR_ROTATION_FP && sin <= CURSOR_ROTATION_FP);
        kani::assume(cos != 0 || sin != 0);

        let det = cos * cos + sin * sin;
        assert!(det > 0 && det <= 2 * CURSOR_ROTATION_FP * CURSOR_ROTATION_FP);
        for x in [left, right] {
            for y in [top, bottom] {
                let xx = x.checked_mul(cos).and_then(|a| y.checked_mul(sin).and_then(|b| a.checked_sub(b)));
                let yy = x.checked_mul(sin).and_then(|a| y.checked_mul(cos).and_then(|b| a.checked_add(b)));
                assert!(xx.is_some() && yy.is_some());
            }
        }
        kani::cover!(cos == CURSOR_ROTATION_FP && sin == 0, "axis aligned rotation");
        kani::cover!(cos < 0 && sin < 0, "negative quadrant rotation");

        // (b) Tight 4-angle concrete divisor grid covering axes, negative quadrant,
        // and extreme det=2 non-unit rotation without symbolic division blowup.
        let mut saw_full_width = false;
        for (gc, gs) in [(1024, 0), (0, 1024), (-724, -724), (1, -1)] {
            let rect = project_cursor_support([left, top, right, bottom], gc, gs);
            assert!(rect.width >= 1 && rect.height >= 1);
            assert!(rect.x + rect.width <= CURSOR_TEXTURE_SIZE);
            assert!(rect.y + rect.height <= CURSOR_TEXTURE_SIZE);
            if rect.width == CURSOR_TEXTURE_SIZE {
                saw_full_width = true;
            }
        }
        kani::cover!(saw_full_width, "clamped full width");
    }

    #[kani::proof]
    #[kani::unwind(38)]
    fn w13_kani_cursor_motion_rotation_extremes() {
        let sprite_index: u8 = kani::any();
        let mut hit_corner = false;
        for (dx, dy) in [
            (i32::MIN, i32::MIN),
            (i32::MIN, i32::MAX),
            (i32::MAX, i32::MAX),
            (i32::MIN, 0),
            (0, i32::MAX),
        ] {
            let (cos, sin) = cursor_motion_rotation(dx, dy, sprite_index);
            assert!(cos >= -CURSOR_ROTATION_FP && cos <= CURSOR_ROTATION_FP);
            assert!(sin >= -CURSOR_ROTATION_FP && sin <= CURSOR_ROTATION_FP);
            let det = cos * cos + sin * sin;
            assert!(det > 0);
            if sprite_index != 0 {
                hit_corner = true;
            }
        }
        kani::cover!(sprite_index == 0, "stationary sprite index");
        kani::cover!(hit_corner, "i32::MIN/MAX corners");
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn w13_kani_cursor_motion_rotation_nonzero_det() {
        let sprite_index: u8 = kani::any();
        let dx: i32 = kani::any();
        let dy: i32 = kani::any();
        kani::assume(dx >= -8 && dx <= 8 && dy >= -8 && dy <= 8);
        let (cos, sin) = cursor_motion_rotation(dx, dy, sprite_index);
        assert!(cos >= -CURSOR_ROTATION_FP && cos <= CURSOR_ROTATION_FP);
        assert!(sin >= -CURSOR_ROTATION_FP && sin <= CURSOR_ROTATION_FP);
        let det = cos * cos + sin * sin;
        assert!(det > 0);
        kani::cover!(sprite_index == 0, "stationary sprite index");
        kani::cover!(sprite_index != 0 && (dx != 0 || dy != 0), "small nonzero vector");
    }
}

// ============================================================================
// 10. storage-fat dirty_cache.rs (REAL SOURCE via w13_kani_src::w13_kani_dirty_cache)
// ============================================================================
mod dirty_cache_proofs {
    use crate::w13_kani_src::w13_kani_dirty_cache::DirtyCache;

    #[kani::proof]
    fn w13_kani_dirty_cache_window_slot_and_boundary() {
        let bs_sel: u8 = kani::any();
        kani::assume(bs_sel < 4);
        let block_size = match bs_sel {
            0 => 512,
            1 => 1024,
            2 => 2048,
            _ => 4096,
        };
        let bpw = 4096 / block_size;
        let cache = DirtyCache::new(block_size);
        let lba: u64 = kani::any();
        let (base, slot) = cache.window_slot(lba);
        assert!(slot < bpw);
        assert!(base % (bpw as u64) == 0);
        assert!(base + slot as u64 == lba);
        let rem = cache.blocks_to_boundary(lba);
        assert!(rem >= 1 && rem <= bpw);
        assert!(slot + rem == bpw);
        kani::cover!(slot == 0, "window-aligned lba");
        kani::cover!(slot == bpw - 1, "last slot in window");
        kani::cover!(lba == u64::MAX, "u64::MAX lba");
    }

    /// Single-window metadata model mirroring `DirtyCache::{discard, retire_range_if_gen_le}`
    /// (avoids CBMC pointer chasing in `alloc::collections::BTreeMap` internal nodes).
    struct SingleWindowMeta {
        base: u64,
        present: bool,
        valid: u8,
        slot_gen: [u64; 8],
        blocks_per_window: usize,
    }

    impl SingleWindowMeta {
        fn window_slot(&self, lba: u64) -> (u64, usize) {
            let blocks = self.blocks_per_window as u64;
            let slot = lba % blocks;
            (lba - slot, slot as usize)
        }
        fn discard(&mut self, range: core::ops::Range<u64>) {
            if range.is_empty() || !self.present {
                return;
            }
            let mut cursor = self.window_slot(range.start).0;
            while cursor < range.end {
                if self.base < cursor || self.base >= range.end {
                    break;
                }
                let lo = range.start.saturating_sub(self.base) as usize;
                let hi = (range.end - self.base).min(self.blocks_per_window as u64) as usize;
                self.valid &= !slot_mask_local(lo, hi);
                if self.valid == 0 {
                    self.present = false;
                }
                match self.base.checked_add(self.blocks_per_window as u64) {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        }
        fn retire_range_if_gen_le(&mut self, start_lba: u64, blocks: usize, max_gen: u64) {
            if blocks == 0 || !self.present {
                return;
            }
            let end_lba = start_lba.saturating_add(blocks as u64);
            let mut cursor = self.window_slot(start_lba).0;
            while cursor < end_lba {
                if self.base < cursor || self.base >= end_lba {
                    break;
                }
                let lo = start_lba.saturating_sub(self.base) as usize;
                let hi = (end_lba - self.base).min(self.blocks_per_window as u64) as usize;
                for slot in lo..hi {
                    let bit = 1_u8 << slot;
                    if self.valid & bit != 0 && self.slot_gen[slot] <= max_gen {
                        self.valid &= !bit;
                    }
                }
                if self.valid == 0 {
                    self.present = false;
                }
                match self.base.checked_add(self.blocks_per_window as u64) {
                    Some(next) => cursor = next,
                    None => break,
                }
            }
        }
    }

    fn slot_mask_local(lo: usize, hi: usize) -> u8 {
        debug_assert!(lo <= hi && hi <= 8);
        (((1_u16 << hi) - 1) ^ ((1_u16 << lo) - 1)) as u8
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn w13_kani_dirty_cache_discard_and_retire_gen() {
        let base_sel: bool = kani::any();
        let top_base = u64::MAX - 7;
        let base = if base_sel { 8 } else { top_base };
        let gen0: u64 = kani::any();
        let gen1: u64 = kani::any();
        let max_gen: u64 = kani::any();
        let mut meta = SingleWindowMeta {
            base,
            present: true,
            valid: 0b0000_0011,
            slot_gen: [gen0, gen1, 0, 0, 0, 0, 0, 0],
            blocks_per_window: 8,
        };

        // retire_range_if_gen_le never drops a slot whose slot_gen > max_gen.
        meta.retire_range_if_gen_le(base, 2, max_gen);
        assert!(((meta.valid & 1) != 0) == (gen0 > max_gen));
        assert!(((meta.valid & 2) != 0) == (gen1 > max_gen));
        assert!(meta.present == (meta.valid != 0));
        kani::cover!(gen0 <= max_gen && gen1 > max_gen, "retires old slot and keeps newer");

        // Reset with slot 1 live and discard with symbolic range including u64::MAX.
        meta.present = true;
        meta.valid = 0b0000_0010;
        let d_start: u64 = match kani::any::<u8>() % 3 {
            0 => base,
            1 => base + 1,
            _ => base + 2,
        };
        let d_end: u64 = match kani::any::<u8>() % 4 {
            0 => d_start,
            1 => base + 1,
            2 => base + 2,
            _ => u64::MAX,
        };
        meta.discard(d_start..d_end);
        let in_range = d_start <= base + 1 && base + 1 < d_end;
        assert!(((meta.valid & 2) == 0) == in_range);
        assert!(meta.present == !in_range);
        kani::cover!(!base_sel && d_end == u64::MAX, "discard near u64::MAX");
        kani::cover!(d_start == d_end, "empty discard range");
    }
}

// ============================================================================
// 11. vfsd path_normalize.rs SymlinkComponents
//     (REAL SOURCE via w13_kani_symlink::kv::w13_kani_symlink_components)
// ============================================================================
mod symlink_components_proofs {
    use alloc::string::String;
    use crate::w13_kani_symlink::kv::w13_kani_symlink_components::SymlinkComponents;

    #[kani::proof]
    #[kani::unwind(12)]
    fn w13_kani_symlink_components_invariants() {
        const CASES: [(&str, &str); 10] = [
            ("", ""),
            ("", "/"),
            ("/", "x"),
            ("//", "//"),
            ("a", ""),
            ("/a", "x/."),
            ("a/", "/"),
            ("a/b", "x/y"),
            ("a/b", "///"),
            ("./a//b", "../z"),
        ];
        let mut saw_prepend_suffix = false;
        let mut saw_slash_only_suffix = false;
        let mut saw_empty_path = false;
        for &(path, target_str) in &CASES {
            let mut comps = SymlinkComponents::new(path);
            let before_empty = comps.is_empty();
            let first = comps.next_component().map(|s| s.len());
            assert!(before_empty == first.is_none());
            if let Some(n) = first {
                assert!(n > 0);
            } else {
                saw_empty_path = true;
            }

            let remaining_nonempty = !comps.is_empty();
            let had_target_comp = target_str.as_bytes().iter().any(|&b| b != b'/');
            comps.prepend_target(String::from(target_str));
            assert!(comps.is_empty() == !(remaining_nonempty || had_target_comp));
            if had_target_comp && remaining_nonempty {
                saw_prepend_suffix = true;
            }
            if !had_target_comp && remaining_nonempty {
                saw_slash_only_suffix = true;
            }

            let mut yielded = 0usize;
            while let Some(part) = comps.next_component() {
                assert!(!part.is_empty());
                yielded += 1;
                assert!(yielded <= 6);
            }
            assert!(comps.is_empty());
            assert!(comps.next_component().is_none());
        }

        kani::cover!(saw_prepend_suffix, "prepend preserves suffix");
        kani::cover!(saw_slash_only_suffix, "slash-only target preserves suffix");
        kani::cover!(saw_empty_path, "empty or slash-only path");
    }
}
