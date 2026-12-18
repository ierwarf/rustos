//! Symbolic parser and in-place fold. The paired native exhaustive tests also
//! exercise the Vec allocation, sort and fallback paths of the public planner.
use crate::kani_src::w3_kern_exec_sync::{
    Effect, Known, Listed, VIRGL_BIND_CUSTOM, VIRGL_BIND_STAGING, coalesce_sorted, copy_extent,
    visit_transfers,
};

#[kani::proof]
fn w3_kern_exec_sync_copy_extent_total_and_exact() {
    let dst = Known {
        res_handle: 1,
        target: kani::any(),
        tight_rgba_2d: 0,
        bytes_per_element: match kani::any::<u8>() & 3 {
            0 => None,
            1 => Some(0),
            2 => Some(4),
            _ => Some(u32::MAX),
        },
    };
    let w: u32 = kani::any();
    let h = [0, 1, 64, u32::MAX][usize::from(kani::any::<u8>() & 3)];
    let d = [0, 1, 4, u32::MAX][usize::from(kani::any::<u8>() & 3)];
    let stride: u32 = kani::any();
    let layer: u32 = kani::any();
    let extent = copy_extent(&dst, stride, layer, w, h, d);
    if w == 0 || h == 0 || d == 0 {
        assert!(extent == Some(0));
    } else if dst.target == 0 {
        assert!(extent == Some(u64::from(w)));
    } else if let Some(bpe) = dst.bytes_per_element.filter(|&b| b != 0) {
        let row_bytes = u64::from(w) * u64::from(bpe);
        if let Some(n) = extent {
            assert!(n >= row_bytes);
            assert!(h == 1 || n >= u64::from(stride));
            assert!(d == 1 || n >= u64::from(layer));
            kani::cover!(h > 1 && d > 1);
        } else {
            kani::cover!(w == u32::MAX && d == u32::MAX);
        }
    } else {
        assert!(extent.is_none());
        kani::cover!(dst.bytes_per_element == Some(0));
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn w3_kern_exec_sync_merge_sorts_disjoints_and_preserves_coverage() {
    // sort_unstable supplies this precondition, including for empty spans.
    // The fold only copies and compares endpoints (including max). Rank
    // compression is exact: eight endpoints plus the probe have at most nine
    // distinct ranks. Also exercise the same orders next to u64::MAX.
    let base = if kani::any() { 0 } else { u64::MAX - 15 };
    let rank = || base | u64::from(kani::any::<u8>() & 15);
    let input = [
        (rank(), rank()),
        (rank(), rank()),
        (rank(), rank()),
        (rank(), rank()),
    ];
    let x = rank();
    let mut expected = false;
    for i in 0..4 {
        if i > 0 {
            kani::assume(input[i - 1].0 <= input[i].0);
        }
        expected |= input[i].0 <= x && x < input[i].1;
    }
    let mut output = input;
    let used = coalesce_sorted(&mut output);
    assert!(used <= 4);
    let mut covered = false;
    for i in 0..used {
        assert!(output[i].0 < output[i].1);
        if i > 0 {
            assert!(output[i - 1].1 < output[i].0);
        }
        covered |= output[i].0 <= x && x < output[i].1;
    }
    assert!(covered == expected);
    kani::cover!(used == 0);
    kani::cover!(used == 1 && expected);
    kani::cover!(used == 4);
}

fn any_listed() -> Listed {
    Listed {
        res_handle: kani::any(),
        bind: match kani::any::<u8>() & 3 {
            0 => None,
            1 => Some(VIRGL_BIND_CUSTOM),
            2 => Some(VIRGL_BIND_STAGING),
            _ => Some(kani::any()),
        },
        size: kani::any(),
        mapped: kani::any(),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn w3_kern_exec_sync_plan_arbitrary_small_stream_is_total_and_safe() {
    let raw: [u8; 12] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    let listed = [any_listed(), any_listed()];
    let mut emitted = false;
    let valid = visit_transfers(&raw[..len], &listed, &[], |index, effect| {
        assert!(index < listed.len());
        // No range-bearing command fits in three dwords.
        assert!(matches!(effect, Effect::Whole));
        emitted = true;
    });
    assert!(!valid || len % 4 == 0);
    kani::cover!(valid && emitted);
    kani::cover!(!valid && emitted);
    kani::cover!(valid && len == 12);
}

#[kani::proof]
#[kani::unwind(5)]
fn w3_kern_exec_sync_plan_transfer_commands_are_total_and_safe() {
    let listed = [any_listed(), any_listed()];
    let known = listed.map(|o| Known {
        res_handle: o.res_handle,
        target: if kani::any() { 0 } else { 2 },
        tight_rgba_2d: 0,
        bytes_per_element: [None, Some(0), Some(1), Some(4)][usize::from(kani::any::<u8>() & 3)],
    });
    let copy: bool = kani::any();
    let short: bool = kani::any();
    let mut bytes: [u8; 60] = kani::any();
    let header: u32 = if copy {
        45 | (14 << 16)
    } else {
        43 | (13 << 16)
    };
    bytes[..4].copy_from_slice(&header.to_le_bytes());
    // The extent harness covers wide/overflowing products separately.
    bytes[40..44].copy_from_slice(&(kani::any::<u32>() & 3).to_le_bytes());
    bytes[44..48].copy_from_slice(&(kani::any::<u32>() & 3).to_le_bytes());
    let len = (if copy { 60 } else { 56 }) - if short { 4 } else { 0 };
    let mut data = None;
    let valid = visit_transfers(&bytes[..len], &listed, &known, |index, effect| {
        assert!(index < listed.len());
        if let Effect::Range {
            start,
            end,
            from_host,
        } = effect
        {
            assert!(start < end && end <= listed[index].size);
            assert!(data.is_none());
            let direction = if copy { bytes[56] } else { bytes[52] };
            assert!(from_host == (direction & 2 != 0));
            data = Some(from_host);
        }
    });
    assert!(valid != short);
    kani::cover!(copy && data == Some(true));
    kani::cover!(!copy && data == Some(false));
    kani::cover!(!copy && data == Some(true));
}
