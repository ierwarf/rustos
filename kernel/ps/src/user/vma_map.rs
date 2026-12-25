use alloc::collections::BTreeMap;
use alloc::vec::Vec;

pub const MAX_USER_VMA_RECORDS: usize = 262_144;
pub const USER_VMA_SPLIT_HEADROOM: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserVmaKind {
    Heap,
    Anonymous,
    Reserved,
    FilePrivate,
    MemfdShared,
    DeviceShared,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserVma {
    pub start: u64,
    pub end: u64,
    pub prot: u64,
    pub mmap_flags: u64,
    pub kind: UserVmaKind,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserVmaMap {
    map: BTreeMap<u64, UserVma>,
}

impl UserVmaMap {
    pub const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn containing(&self, addr: u64) -> Option<&UserVma> {
        self.map
            .range(..=addr)
            .next_back()
            .map(|(_, vma)| vma)
            .filter(|vma| addr < vma.end)
    }

    pub fn contains_addr(&self, addr: u64) -> bool {
        self.containing(addr).is_some()
    }

    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = &UserVma> {
        let begin = if start >= end {
            end
        } else {
            self.map
                .range(..start)
                .next_back()
                .filter(|(_, vma)| vma.end > start)
                .map(|(k, _)| *k)
                .unwrap_or(start)
        };
        self.map
            .range(begin..end)
            .map(|(_, vma)| vma)
            .filter(move |vma| start < end && vma.end > start && vma.start < end)
    }

    pub fn is_covered(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return true;
        }
        let mut cursor = start;
        for vma in self.overlapping(start, end) {
            if vma.start > cursor {
                return false;
            }
            cursor = cursor.max(vma.end);
            if cursor >= end {
                return true;
            }
        }
        cursor >= end
    }

    pub fn first_conflict_end(&self, start: u64, end: u64) -> Option<u64> {
        self.overlapping(start, end).next().map(|vma| vma.end)
    }

    pub fn remove_range(&mut self, start: u64, end: u64) {
        self.edit_range(start, end, None::<fn(&mut UserVma)>);
    }

    pub fn remove_where(&mut self, mut pred: impl FnMut(&UserVma) -> bool) {
        let keys: Vec<u64> = self
            .map
            .iter()
            .filter_map(|(&k, vma)| pred(vma).then_some(k))
            .collect();
        for key in keys {
            self.map.remove(&key);
        }
    }

    pub fn modify_range(&mut self, start: u64, end: u64, update: impl FnMut(&mut UserVma)) {
        self.edit_range(start, end, Some(update));
    }

    pub fn insert_replacing(&mut self, vma: UserVma) {
        self.remove_range(vma.start, vma.end);
        self.map.insert(vma.start, vma);
    }

    pub fn insert_in_gaps(&mut self, vma: UserVma) {
        let (start, end) = (vma.start, vma.end);
        let mut gaps = Vec::new();
        let mut cursor = start;
        for live in self.overlapping(start, end) {
            if live.start > cursor {
                gaps.push((cursor, live.start));
            }
            cursor = cursor.max(live.end);
        }
        if cursor < end {
            gaps.push((cursor, end));
        }
        for (gap_start, gap_end) in gaps {
            let mut piece = vma;
            piece.start = gap_start;
            piece.end = gap_end;
            self.map.insert(gap_start, piece);
        }
    }

    pub fn next_fit_with_wrap(
        &self,
        lower_bound: u64,
        upper_bound: u64,
        hint: u64,
        len: u64,
        alignment: u64,
    ) -> Option<u64> {
        let lower_bound = align_up(lower_bound, alignment)?;
        let start = align_up(hint, alignment)?.max(lower_bound);
        if start >= upper_bound {
            return self.find_between(lower_bound, upper_bound, len, alignment);
        }
        self.find_between(start, upper_bound, len, alignment)
            .or_else(|| {
                (start > lower_bound)
                    // A hint is not an obstacle. The only fitting gap can
                    // straddle it when the first search ran out of space.
                    .then(|| self.find_between(lower_bound, upper_bound, len, alignment))
                    .flatten()
            })
    }

    fn find_between(
        &self,
        mut cursor: u64,
        limit: u64,
        len: u64,
        alignment: u64,
    ) -> Option<u64> {
        loop {
            let candidate = align_up(cursor, alignment)?;
            let end = candidate.checked_add(len)?;
            if end > limit {
                return None;
            }
            match self.first_conflict_end(candidate, end) {
                None => return Some(candidate),
                Some(conflict_end) => {
                    if conflict_end <= candidate {
                        return None;
                    }
                    cursor = conflict_end;
                }
            }
        }
    }

    fn edit_range<F>(&mut self, start: u64, end: u64, mut update: Option<F>)
    where
        F: FnMut(&mut UserVma),
    {
        if start >= end {
            return;
        }
        let mut cursor = start;
        while cursor < end {
            let Some(&key) = self
                .map
                .range(..cursor)
                .next_back()
                .filter(|(_, vma)| vma.end > cursor)
                .map(|(k, _)| k)
                .or_else(|| self.map.range(cursor..end).next().map(|(k, _)| k))
            else {
                break;
            };
            if let Some(update) = update.as_mut() {
                if let Some(vma) = self.map.get_mut(&key) {
                    if vma.start >= start && vma.end <= end {
                        let vma_end = vma.end;
                        update(vma);
                        cursor = vma_end;
                        continue;
                    }
                }
            }
            let Some(vma) = self.map.remove(&key) else {
                break;
            };
            let vma_end = vma.end;
            if vma.start < start {
                let mut left = vma;
                left.end = start;
                self.map.insert(left.start, left);
            }
            if vma_end > end {
                let mut right = vma;
                right.start = end;
                self.map.insert(right.start, right);
            }
            if let Some(update) = update.as_mut() {
                let mut mid = vma;
                if mid.start < start {
                    mid.start = start;
                }
                if mid.end > end {
                    mid.end = end;
                }
                update(&mut mid);
                self.map.insert(mid.start, mid);
            }
            cursor = vma_end;
        }
    }
}

fn align_up(value: u64, alignment: u64) -> Option<u64> {
    if !alignment.is_power_of_two() {
        return None;
    }
    let mask = alignment - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vma(start: u64, end: u64, kind: UserVmaKind, prot: u64) -> UserVma {
        UserVma {
            start,
            end,
            prot,
            mmap_flags: 0,
            kind,
        }
    }

    #[test]
    fn split_modify_and_remove_preserve_boundaries() {
        let mut map = UserVmaMap::new();
        map.insert_replacing(vma(0x1000, 0x5000, UserVmaKind::Reserved, 0));
        map.modify_range(0x2000, 0x4000, |entry| {
            entry.kind = UserVmaKind::Anonymous;
            entry.prot = 3;
        });
        assert!(map.is_covered(0x1000, 0x5000));
        assert!(!map.is_covered(0x1000, 0x6000));
        assert_eq!(map.containing(0x1000).unwrap().kind, UserVmaKind::Reserved);
        assert_eq!(map.containing(0x2000).unwrap().kind, UserVmaKind::Anonymous);
        assert_eq!(map.containing(0x4000).unwrap().kind, UserVmaKind::Reserved);
        map.remove_range(0x2000, 0x3000);
        assert!(!map.is_covered(0x1000, 0x5000));
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn next_fit_wrap_does_not_split_a_free_gap_at_the_hint() {
        let map = UserVmaMap::new();
        assert_eq!(map.next_fit_with_wrap(0x1000, 0x6000, 0x3000, 0x5000, 0x1000), Some(0x1000));
    }

    #[test]
    fn next_fit_wraps_around_occupied_top() {
        let mut map = UserVmaMap::new();
        map.insert_replacing(vma(0x8000, 0xa000, UserVmaKind::Anonymous, 3));
        assert_eq!(
            map.next_fit_with_wrap(0x2000, 0xa000, 0x8000, 0x2000, 0x1000),
            Some(0x2000)
        );
    }
}
