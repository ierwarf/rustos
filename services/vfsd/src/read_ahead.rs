//! Bounded FAT cache fills. The demand read still owns the result and cursor.

use rustos_user_abi::syscall::VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES;

const PAGE_BYTES: usize = 4096;
const SMALL_STREAM_BYTES: usize = 32 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct ReadAheadWindow {
    pub offset: u64,
    pub len: usize,
    demand_start: usize,
}

impl ReadAheadWindow {
    pub fn plan(
        file_len: u64,
        offset: u64,
        want: usize,
        small_immutable_stream: bool,
    ) -> Option<Self> {
        let (start, budget) = match want {
            // Do not amplify first-byte probes. A later cursor-based read can
            // reuse the whole aligned page even when it started mid-page.
            1..=PAGE_BYTES if small_immutable_stream && offset != 0 => {
                (offset & !(PAGE_BYTES as u64 - 1), SMALL_STREAM_BYTES)
            }
            SMALL_STREAM_BYTES.. if offset.is_multiple_of(PAGE_BYTES as u64) => {
                // A positioned mmap/PE tail has no sequential cursor hint.
                // Complete its final cache page, but do not turn each sparse
                // 32–64 KiB mapping into half a MiB of speculative I/O.
                let budget = if small_immutable_stream {
                    VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES
                } else {
                    want.checked_next_multiple_of(PAGE_BYTES)?.min(VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES)
                };
                (offset, budget)
            }
            _ => return None,
        };
        let len = file_len.saturating_sub(start).min(budget as u64) as usize;
        let demand_start = (offset - start) as usize;
        // Nothing to prefetch, or the aligned window cannot cover demand.
        (demand_start.checked_add(want)? < len).then_some(Self {
            offset: start,
            len,
            demand_start,
        })
    }

    /// A partial/failed or unproved speculative read must not change the
    /// requested read's result. Its caller retries the exact demand instead.
    pub fn demand<'a>(&self, staged: &'a [u8], want: usize) -> Option<&'a [u8]> {
        if staged.len() != self.len {
            return None;
        }
        staged.get(self.demand_start..self.demand_start.checked_add(want)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_cursor_reads_fill_one_aligned_window_including_an_unaligned_demand() {
        let window = ReadAheadWindow::plan(613_671, 4, 4, true).unwrap();
        assert_eq!((window.offset, window.len), (0, 32 * 1024));
        let mut staged = alloc::vec![0; window.len];
        staged[4..8].copy_from_slice(b"data");
        assert_eq!(window.demand(&staged, 4), Some(&b"data"[..]));
        assert_eq!(window.demand(&staged[..8], 4), None);

        let window = ReadAheadWindow::plan(1_000_000, 8191, 4096, true).unwrap();
        assert_eq!(
            (window.offset, window.len, window.demand_start),
            (4096, 32 * 1024, 4095)
        );
    }

    #[test]
    fn positioned_probes_first_reads_and_eof_are_not_amplified() {
        for (offset, want, stream) in [
            (0, 4, true),
            (4, 4, false),
            (65536, 4, true),
            (65532, 4, true),
            (16, 0, true),
        ] {
            assert!(ReadAheadWindow::plan(65536, offset, want, stream).is_none());
        }
        let tail = ReadAheadWindow::plan(65_001, 63_000, 4, true).unwrap();
        assert_eq!(tail.offset + tail.len as u64, 65_001);
    }

    #[test]
    fn positioned_fills_round_to_one_page_but_streams_keep_their_window() {
        assert!(ReadAheadWindow::plan(10_000_000, 4096, 65536, false).is_none());
        let tail = ReadAheadWindow::plan(10_000_000, 4096, 65500, false).unwrap();
        assert_eq!(tail.len, 65536);
        let window = ReadAheadWindow::plan(10_000_000, 4096, 65536, true).unwrap();
        assert_eq!(
            (window.offset, window.len),
            (4096, VFS_CLEAN_CACHE_MAX_SUPPLY_BYTES)
        );
        assert!(ReadAheadWindow::plan(10_000_000, 4097, 65536, false).is_none());
    }
}
