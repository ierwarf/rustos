//! Publication rule for mirrored virtio-gpu guest backing. The provider's
//! completed image is compared to the exact bytes it received for this submit,
//! not to the live CPU mapping (which can contain edits for a later submit).

/// Visit only contiguous runs the provider changed. In particular, a guest
/// store to a byte outside these runs must never be overwritten by readback.
/// This does not synchronize conflicting CPU and GPU access to the same bytes.
pub(super) fn try_for_each_changed_run<E>(
    before: &[u8],
    after: &[u8],
    mut publish: impl FnMut(usize, &[u8]) -> Result<(), E>,
) -> Result<(), E> {
    debug_assert_eq!(before.len(), after.len());
    const BLOCK: usize = 64;
    // Skip unchanged blocks without a byte-at-a-time scan. Within a changed
    // block, never write a whole word (or cache line) just because one byte differs.
    for (index, (old, new)) in before.chunks(BLOCK).zip(after.chunks(BLOCK)).enumerate() {
        if old == new {
            continue;
        }
        let mut end = 0;
        while end < new.len() {
            if old[end] == new[end] {
                end += 1;
                continue;
            }
            let start = end;
            end += 1;
            while end < new.len() && old[end] != new[end] {
                end += 1;
            }
            publish(index * BLOCK + start, &new[start..end])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readback_keeps_disjoint_cpu_edits_even_inside_a_changed_block() {
        let before = [0x13; 135];
        let mut after = before;
        after[1] = 0x21;
        after[3..5].fill(0x22);
        after[63..65].fill(0x23);
        after[134] = 0x24;
        let mut live = before;
        live[2] = 0x31;
        live[62] = 0x32;
        live[65] = 0x33;
        live[133] = 0x34;
        let mut expected = after;
        for index in [2, 62, 65, 133] {
            expected[index] = live[index];
        }
        try_for_each_changed_run::<()>(&before, &after, |start, bytes| {
            live[start..start + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }).unwrap();
        assert_eq!(live, expected);
    }

    #[test]
    fn upload_only_completion_has_no_copyback() {
        let before = [7; 137];
        try_for_each_changed_run::<()>(&before, &before, |_, _| panic!("unchanged bytes were published")).unwrap();
    }

    #[test]
    fn a_failed_write_stops_readback() {
        let mut calls = 0;
        let result = try_for_each_changed_run(&[0; 3], &[1, 0, 2], |at, _| {
            calls += 1;
            Err(at)
        });
        assert_eq!(result, Err(0));
        assert_eq!(calls, 1);
    }
}
