//! Exhaustive bounded enumeration over the real vfsd lock table.
//!
//! The oracle is a byte-per-owner coverage model: after every operation the
//! table's lock list, expanded to bytes, must equal the model, a conflicting
//! request must be refused and leave the table unchanged, and the list must
//! stay coalesced (no overlapping or adjacent same-kind ranges of one owner).

use crate::kani_src::locks::{LockKind, LockOp, LockTable, Owner};

const BYTES: usize = 5;
const KEY: (u64, u64) = (1, 1);
const EAGAIN: i32 = 11;

#[derive(Clone, Copy, PartialEq)]
enum Cell {
    None,
    Read,
    Write,
}

fn owner_of(index: usize) -> Owner {
    Owner::Process(index as u64 + 1)
}

fn decode(op: u64) -> (usize, LockOp, usize, usize) {
    let ranges: std::vec::Vec<(usize, usize)> =
        (0..BYTES).flat_map(|s| (s..BYTES).map(move |e| (s, e))).collect();
    let (start, end) = ranges[(op % ranges.len() as u64) as usize];
    let rest = op / ranges.len() as u64;
    let kind = match rest % 3 {
        0 => LockOp::Set(LockKind::Read),
        1 => LockOp::Set(LockKind::Write),
        _ => LockOp::Unlock,
    };
    (((rest / 3) % 2) as usize, kind, start, end)
}

fn expand(table: &LockTable) -> [[Cell; BYTES]; 2] {
    let mut cover = [[Cell::None; BYTES]; 2];
    let locks = table.locks_for(KEY);
    for lock in locks {
        let who = match lock.owner {
            Owner::Process(pid) => pid as usize - 1,
            _ => unreachable!(),
        };
        assert!(lock.start <= lock.end);
        for byte in lock.start as usize..=(lock.end as usize).min(BYTES - 1) {
            assert!(cover[who][byte] == Cell::None, "owner has overlapping locks");
            cover[who][byte] = if lock.kind == LockKind::Write { Cell::Write } else { Cell::Read };
        }
    }
    for pair in locks.iter().enumerate() {
        for other in &locks[pair.0 + 1..] {
            if pair.1.owner == other.owner && pair.1.kind == other.kind {
                let (a, b) = if pair.1.start <= other.start { (pair.1, other) } else { (other, pair.1) };
                assert!(b.start > a.end.saturating_add(1), "adjacent same-kind locks were not coalesced");
            }
        }
    }
    assert_eq!(table.total_locks(), locks.len());
    cover
}

#[test]
fn lock_table_matches_a_byte_coverage_oracle_for_every_short_operation_sequence() {
    let ops = 2 * 3 * (BYTES * (BYTES + 1) / 2) as u64;
    for code in 0..ops.pow(3) {
        let mut table = LockTable::new();
        let mut model = [[Cell::None; BYTES]; 2];
        let mut rest = code;
        for _ in 0..3 {
            let (who, op, start, end) = decode(rest % ops);
            rest /= ops;
            let other = 1 - who;
            let conflict = matches!(op, LockOp::Set(_))
                && (start..=end).any(|byte| {
                    model[other][byte] != Cell::None
                        && (model[other][byte] == Cell::Write || matches!(op, LockOp::Set(LockKind::Write)))
                });
            let result = table.set(KEY, owner_of(who), op, start as u64, end as u64);
            if conflict {
                assert_eq!(result, Err(EAGAIN), "conflict was not refused: code {code}");
            } else {
                assert_eq!(result, Ok(()), "request refused without a conflict: code {code}");
                for byte in start..=end {
                    model[who][byte] = match op {
                        LockOp::Set(LockKind::Read) => Cell::Read,
                        LockOp::Set(LockKind::Write) => Cell::Write,
                        LockOp::Unlock => Cell::None,
                    };
                }
            }
            let seen = expand(&table);
            for owner in 0..2 {
                for byte in 0..BYTES {
                    assert!(seen[owner][byte] == model[owner][byte], "coverage differs from the model: code {code}");
                }
            }
        }
    }
}

/// Chunk arithmetic over every small geometry: spans are non-empty, inside the
/// read, at most one chunk long, inner chunks are full and the last ends
/// exactly at `len`. (64-bit division is intractable for CBMC.)
#[test]
fn bulk_chunk_spans_tile_every_small_read_exactly() {
    use crate::kani_src::bulk_plan::{chunk_bytes, chunk_count, chunk_span};
    for block in 0..=5usize {
        for blocks in 0..=5u64 {
            for len in 1..=96usize {
                let Some(chunk) = chunk_bytes(block, blocks) else {
                    assert!(block == 0 || blocks == 0);
                    continue;
                };
                let count = chunk_count(len, chunk);
                assert!(count >= 1 && count * chunk >= len && (count - 1) * chunk < len);
                for index in 0..count {
                    let (offset, span) = chunk_span(index, chunk, len);
                    assert!(span >= 1 && span <= chunk && offset < len && offset + span <= len);
                    if index + 1 == count {
                        assert_eq!(offset + span, len, "the last chunk ends at len");
                    } else {
                        assert_eq!(span, chunk, "inner chunks are full");
                    }
                }
            }
        }
    }
}
