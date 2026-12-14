//! Ordered sparse writeback groups carried by the existing storaged bulk
//! mutation envelope. Validate the entire group before any device submission.

pub const MAX_RUNS: usize = 32;
pub const RUN_HEADER_BYTES: usize = 16;
pub const FLAG: u32 = 1 << 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run<'a> {
    pub lba: u64,
    pub blocks: u64,
    pub bytes: &'a [u8],
}

pub fn header(lba: u64, blocks: u64) -> [u8; RUN_HEADER_BYTES] {
    let mut bytes = [0; RUN_HEADER_BYTES];
    bytes[..8].copy_from_slice(&lba.to_le_bytes());
    bytes[8..].copy_from_slice(&blocks.to_le_bytes());
    bytes
}

pub fn parse(
    payload: &[u8],
    count: u64,
    block_bytes: usize,
    total_blocks: u64,
) -> Option<impl Iterator<Item = Run<'_>>> {
    let count = usize::try_from(count).ok()?;
    if !(2..=MAX_RUNS).contains(&count)
        || !(512..=4096).contains(&block_bytes)
        || !block_bytes.is_power_of_two()
    {
        return None;
    }
    let mut rest = payload;
    let mut previous_end = 0;
    let mut runs = [None; MAX_RUNS];
    for run in &mut runs[..count] {
        let (header, tail) = rest.split_at_checked(RUN_HEADER_BYTES)?;
        let lba = u64::from_le_bytes(header[..8].try_into().ok()?);
        let blocks = u64::from_le_bytes(header[8..].try_into().ok()?);
        let end = lba.checked_add(blocks)?;
        let bytes = usize::try_from(blocks).ok()?.checked_mul(block_bytes)?;
        if blocks == 0 || lba < previous_end || end > total_blocks || bytes > super::BLOCK_BROKER_MAX_IO_BYTES {
            return None;
        }
        let (data, next) = tail.split_at_checked(bytes)?;
        *run = Some(Run { lba, blocks, bytes: data });
        previous_end = end;
        rest = next;
    }
    rest.is_empty().then_some(runs.into_iter().flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_overlaps_truncation_and_trailing_data_before_exposing_any_run() {
        let mut frame = [0; 2 * (RUN_HEADER_BYTES + 512)];
        let second = RUN_HEADER_BYTES + 512;
        frame[..RUN_HEADER_BYTES].copy_from_slice(&header(5, 1));
        frame[second..second + RUN_HEADER_BYTES].copy_from_slice(&header(10, 1));
        let mut runs = parse(&frame, 2, 512, 11).unwrap();
        assert_eq!(runs.next().unwrap().lba, 5);
        assert_eq!(runs.next().unwrap().lba, 10);
        assert!(runs.next().is_none());
        drop(runs);
        assert!(parse(&frame, 1, 512, 11).is_none());
        assert!(parse(&frame, 2, 512, 10).is_none());
        assert!(parse(&frame[..frame.len() - 1], 2, 512, 11).is_none());
        frame[second..second + RUN_HEADER_BYTES].copy_from_slice(&header(5, 1));
        assert!(parse(&frame, 2, 512, 11).is_none());
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// Group shape is closed before any run is read: fewer than two or more
    /// than `MAX_RUNS` runs, or a block size that is not a power of two in
    /// 512..=4096, is refused for every payload.
    #[kani::proof]
    fn malformed_group_shape_is_refused_before_any_run_is_read() {
        let bytes: [u8; 8] = kani::any();
        let count: u64 = kani::any();
        let block_bytes: usize = kani::any();
        let total_blocks: u64 = kani::any();
        let bad_shape = !(2..=MAX_RUNS as u64).contains(&count)
            || !(512..=4096).contains(&block_bytes)
            || !block_bytes.is_power_of_two();
        kani::assume(bad_shape);
        kani::cover!(count < 2);
        kani::cover!(count > MAX_RUNS as u64);
        kani::cover!(block_bytes == 1000);
        assert!(parse(&bytes, count, block_bytes, total_blocks).is_none());
    }
}
