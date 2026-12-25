//! Rectangle-list regions in banded canonical form.
//!
//! - **Owner:** `winsrvd`; used for update regions, window shape regions and
//!   visible-region computation. Pure value type: no I/O, no locking.
//! - **Form:** a region is a list of *bands* sorted by `top`; a band holds the
//!   sorted, disjoint, non-adjacent x-spans that cover `[top, bottom)`. Two
//!   vertically adjacent bands with identical spans are merged, so two regions
//!   covering the same points compare equal. The wire form is the flat
//!   rectangle list `win32u` builds `RGNDATA` from (`RDH_RECTANGLES`).
//! - **Bounds:** a stored region has at most [`MAX_RECTS`] rectangles. An
//!   operation whose result would exceed that collapses to the bounding
//!   rectangle. That is a *conservative* result for every use here (an update
//!   region may only grow; a visible or clip region is bounded by the window),
//!   and it is the only approximation this module makes. Wire input larger
//!   than [`MAX_RECTS`] is refused by [`Region::from_wire`] rather than
//!   collapsed.
use crate::server::Rect;

/// Most rectangles one region may hold.
pub const MAX_RECTS: usize = 16 * 1024;

type Span = (i32, i32);

#[derive(Clone, Debug, Eq, PartialEq)]
struct Band {
    top: i32,
    bottom: i32,
    spans: Vec<Span>,
}

#[derive(Clone, Copy)]
enum Op {
    Union,
    Intersect,
    Subtract,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Region {
    bands: Vec<Band>,
}

/// True for a rectangle that covers no point.
pub fn rect_is_empty(r: Rect) -> bool {
    r[2] <= r[0] || r[3] <= r[1]
}

/// Intersection of two rectangles; an empty rectangle when they are disjoint.
pub fn rect_intersect(a: Rect, b: Rect) -> Rect {
    let r = [a[0].max(b[0]), a[1].max(b[1]), a[2].min(b[2]), a[3].min(b[3])];
    if rect_is_empty(r) {
        [0; 4]
    } else {
        r
    }
}

pub fn rect_offset(r: Rect, dx: i32, dy: i32) -> Rect {
    [r[0].saturating_add(dx), r[1].saturating_add(dy), r[2].saturating_add(dx), r[3].saturating_add(dy)]
}

pub fn rect_contains(r: Rect, x: i32, y: i32) -> bool {
    x >= r[0] && x < r[2] && y >= r[1] && y < r[3]
}

fn combine_spans(a: &[Span], b: &[Span], op: Op) -> Vec<Span> {
    let mut xs: Vec<i32> = a.iter().chain(b).flat_map(|&(l, r)| [l, r]).collect();
    xs.sort_unstable();
    xs.dedup();
    let (mut ia, mut ib) = (0, 0);
    let mut out: Vec<Span> = Vec::new();
    for pair in xs.windows(2) {
        let (x0, x1) = (pair[0], pair[1]);
        while ia < a.len() && a[ia].1 <= x0 {
            ia += 1;
        }
        while ib < b.len() && b[ib].1 <= x0 {
            ib += 1;
        }
        let in_a = ia < a.len() && a[ia].0 <= x0;
        let in_b = ib < b.len() && b[ib].0 <= x0;
        let inside = match op {
            Op::Union => in_a || in_b,
            Op::Intersect => in_a && in_b,
            Op::Subtract => in_a && !in_b,
        };
        if inside {
            match out.last_mut() {
                Some(last) if last.1 == x0 => last.1 = x1,
                _ => out.push((x0, x1)),
            }
        }
    }
    out
}

fn push_band(bands: &mut Vec<Band>, top: i32, bottom: i32, spans: Vec<Span>) {
    if spans.is_empty() {
        return;
    }
    if let Some(last) = bands.last_mut() {
        if last.bottom == top && last.spans == spans {
            last.bottom = bottom;
            return;
        }
    }
    bands.push(Band { top, bottom, spans });
}

impl Region {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_rect(r: Rect) -> Self {
        if rect_is_empty(r) {
            return Self::new();
        }
        Self { bands: vec![Band { top: r[1], bottom: r[3], spans: vec![(r[0], r[2])] }] }
    }

    /// The union of arbitrary (possibly overlapping, unsorted) rectangles.
    pub fn from_rects(rects: &[Rect]) -> Self {
        let mut list: Vec<Rect> = rects.iter().copied().filter(|r| !rect_is_empty(*r)).collect();
        if list.is_empty() {
            return Self::new();
        }
        list.sort_unstable_by_key(|r| (r[1], r[0]));
        let mut ys: Vec<i32> = list.iter().flat_map(|r| [r[1], r[3]]).collect();
        ys.sort_unstable();
        ys.dedup();
        let mut bands = Vec::new();
        let mut next = 0;
        let mut active: Vec<Rect> = Vec::new();
        for pair in ys.windows(2) {
            let (y0, y1) = (pair[0], pair[1]);
            while next < list.len() && list[next][1] <= y0 {
                active.push(list[next]);
                next += 1;
            }
            active.retain(|r| r[3] > y0);
            if active.is_empty() {
                continue;
            }
            active.sort_unstable_by_key(|r| r[0]);
            let mut spans: Vec<Span> = Vec::new();
            for r in &active {
                match spans.last_mut() {
                    Some(last) if r[0] <= last.1 => last.1 = last.1.max(r[2]),
                    _ => spans.push((r[0], r[2])),
                }
            }
            push_band(&mut bands, y0, y1, spans);
        }
        Self { bands }.bounded()
    }

    fn combine(&self, other: &Region, op: Op) -> Region {
        let mut ys: Vec<i32> =
            self.bands.iter().chain(&other.bands).flat_map(|b| [b.top, b.bottom]).collect();
        ys.sort_unstable();
        ys.dedup();
        let (mut ia, mut ib) = (0, 0);
        let mut bands = Vec::new();
        for pair in ys.windows(2) {
            let (y0, y1) = (pair[0], pair[1]);
            while ia < self.bands.len() && self.bands[ia].bottom <= y0 {
                ia += 1;
            }
            while ib < other.bands.len() && other.bands[ib].bottom <= y0 {
                ib += 1;
            }
            let sa: &[Span] = match self.bands.get(ia) {
                Some(b) if b.top <= y0 => &b.spans,
                _ => &[],
            };
            let sb: &[Span] = match other.bands.get(ib) {
                Some(b) if b.top <= y0 => &b.spans,
                _ => &[],
            };
            push_band(&mut bands, y0, y1, combine_spans(sa, sb, op));
        }
        Region { bands }.bounded()
    }

    /// Collapses to the bounding rectangle when over [`MAX_RECTS`].
    fn bounded(self) -> Region {
        if self.rect_count() > MAX_RECTS {
            if let Some(bounds) = self.bounds() {
                return Region::from_rect(bounds);
            }
        }
        self
    }

    pub fn union(&self, other: &Region) -> Region {
        self.combine(other, Op::Union)
    }

    pub fn intersect(&self, other: &Region) -> Region {
        self.combine(other, Op::Intersect)
    }

    pub fn subtract(&self, other: &Region) -> Region {
        self.combine(other, Op::Subtract)
    }

    pub fn intersect_rect(&self, r: Rect) -> Region {
        self.intersect(&Region::from_rect(r))
    }

    pub fn subtract_rect(&self, r: Rect) -> Region {
        if rect_is_empty(r) {
            return self.clone();
        }
        self.subtract(&Region::from_rect(r))
    }

    pub fn union_rect(&self, r: Rect) -> Region {
        self.union(&Region::from_rect(r))
    }

    pub fn is_empty(&self) -> bool {
        self.bands.is_empty()
    }

    pub fn rect_count(&self) -> usize {
        self.bands.iter().map(|b| b.spans.len()).sum()
    }

    /// The rectangles in band order (top to bottom, left to right).
    pub fn rects(&self) -> Vec<Rect> {
        let mut out = Vec::with_capacity(self.rect_count());
        for band in &self.bands {
            for &(l, r) in &band.spans {
                out.push([l, band.top, r, band.bottom]);
            }
        }
        out
    }

    pub fn bounds(&self) -> Option<Rect> {
        let first = self.bands.first()?;
        let last = self.bands.last()?;
        let left = self.bands.iter().map(|b| b.spans[0].0).min()?;
        let right = self.bands.iter().map(|b| b.spans[b.spans.len() - 1].1).max()?;
        Some([left, first.top, right, last.bottom])
    }

    pub fn offset(&mut self, dx: i32, dy: i32) {
        for band in &mut self.bands {
            band.top = band.top.saturating_add(dy);
            band.bottom = band.bottom.saturating_add(dy);
            for span in &mut band.spans {
                span.0 = span.0.saturating_add(dx);
                span.1 = span.1.saturating_add(dx);
            }
        }
    }

    pub fn offsetted(&self, dx: i32, dy: i32) -> Region {
        let mut copy = self.clone();
        copy.offset(dx, dy);
        copy
    }

    pub fn contains(&self, x: i32, y: i32) -> bool {
        self.bands
            .iter()
            .find(|b| y >= b.top && y < b.bottom)
            .is_some_and(|b| b.spans.iter().any(|&(l, r)| x >= l && x < r))
    }

    /// Little-endian `RECT` array, the `VARARG(region,rectangles)` payload.
    pub fn to_wire(&self) -> Vec<u8> {
        self.rects().iter().flat_map(|r| r.iter().flat_map(|v| v.to_le_bytes())).collect()
    }

    /// Decodes a `VARARG(region,rectangles)` payload; `None` when the length is
    /// not a whole number of rectangles or exceeds [`MAX_RECTS`].
    pub fn from_wire(data: &[u8]) -> Option<Region> {
        if data.len() % 16 != 0 || data.len() / 16 > MAX_RECTS {
            return None;
        }
        let rects: Vec<Rect> = data
            .chunks_exact(16)
            .map(|c| {
                Some([
                    crate::wire::read_i32_le(c, 0)?,
                    crate::wire::read_i32_le(c, 4)?,
                    crate::wire::read_i32_le(c, 8)?,
                    crate::wire::read_i32_le(c, 12)?,
                ])
            })
            .collect::<Option<Vec<Rect>>>()?;
        Some(Region::from_rects(&rects))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_degenerate_rects_make_empty_regions() {
        assert!(Region::from_rect([5, 5, 5, 9]).is_empty());
        assert!(Region::from_rect([5, 5, 2, 9]).is_empty());
        assert!(Region::from_rects(&[[0, 0, 0, 0], [3, 3, 1, 1]]).is_empty());
        assert_eq!(Region::new().bounds(), None);
    }

    #[test]
    fn overlapping_rects_normalise_to_one_canonical_form() {
        let a = Region::from_rects(&[[0, 0, 10, 10], [5, 5, 15, 15]]);
        assert_eq!(a.rects(), vec![[0, 0, 10, 5], [0, 5, 15, 10], [5, 10, 15, 15]]);
        // Adjacent rectangles merge, in both directions.
        assert_eq!(Region::from_rects(&[[0, 0, 5, 4], [5, 0, 9, 4]]).rects(), vec![[0, 0, 9, 4]]);
        assert_eq!(Region::from_rects(&[[0, 0, 4, 5], [0, 5, 4, 9]]).rects(), vec![[0, 0, 4, 9]]);
        // Order of input does not matter.
        let b = Region::from_rects(&[[5, 5, 15, 15], [0, 0, 10, 10]]);
        assert_eq!(a, b);
    }

    #[test]
    fn union_intersect_subtract_agree_with_point_membership() {
        let a = Region::from_rects(&[[0, 0, 20, 20], [30, 0, 40, 10]]);
        let b = Region::from_rects(&[[10, 10, 35, 30]]);
        let (u, i, s) = (a.union(&b), a.intersect(&b), a.subtract(&b));
        for y in -2..34 {
            for x in -2..44 {
                let (ia, ib) = (a.contains(x, y), b.contains(x, y));
                assert_eq!(u.contains(x, y), ia || ib, "union {x},{y}");
                assert_eq!(i.contains(x, y), ia && ib, "intersect {x},{y}");
                assert_eq!(s.contains(x, y), ia && !ib, "subtract {x},{y}");
            }
        }
    }

    #[test]
    fn subtracting_everything_and_nothing() {
        let a = Region::from_rect([0, 0, 10, 10]);
        assert!(a.subtract(&a).is_empty());
        assert_eq!(a.subtract(&Region::new()), a);
        assert!(a.intersect(&Region::new()).is_empty());
        assert_eq!(a.union(&Region::new()), a);
        assert_eq!(a.subtract_rect([20, 20, 30, 30]), a);
    }

    #[test]
    fn results_merge_back_into_a_single_rect() {
        let a = Region::from_rect([0, 0, 10, 10]);
        let hole = Region::from_rect([3, 3, 7, 7]);
        let ring = a.subtract(&hole);
        assert_eq!(ring.rect_count(), 4);
        assert_eq!(ring.union(&hole), a);
    }

    #[test]
    fn bounds_offset_and_contains() {
        let mut r = Region::from_rects(&[[0, 0, 4, 4], [10, 10, 12, 12]]);
        assert_eq!(r.bounds(), Some([0, 0, 12, 12]));
        r.offset(-2, 3);
        assert_eq!(r.bounds(), Some([-2, 3, 10, 15]));
        assert!(r.contains(-2, 3));
        assert!(!r.contains(2, 3 + 4));
        assert!(r.contains(8, 13));
        assert!(!r.contains(10, 13));
    }

    #[test]
    fn wire_round_trip_and_rejection() {
        let r = Region::from_rects(&[[1, 2, 3, 4], [10, 20, 30, 40]]);
        assert_eq!(Region::from_wire(&r.to_wire()), Some(r));
        assert_eq!(Region::from_wire(&[0; 15]), None);
        assert_eq!(Region::from_wire(&vec![0; 16 * (MAX_RECTS + 1)]), None);
        assert_eq!(Region::from_wire(&[]), Some(Region::new()));
    }

    #[test]
    fn rect_count_over_the_cap_collapses_to_bounds() {
        // A checkerboard of 1x1 cells: every cell is its own span.
        let mut cells = Vec::new();
        for i in 0..(MAX_RECTS as i32 + 8) {
            cells.push([i * 2, 0, i * 2 + 1, 1]);
        }
        let region = Region::from_rects(&cells);
        assert_eq!(region.rect_count(), 1);
        assert_eq!(region.bounds(), Some([0, 0, (MAX_RECTS as i32 + 7) * 2 + 1, 1]));
    }

    #[test]
    fn rect_helpers() {
        assert_eq!(rect_intersect([0, 0, 10, 10], [5, 5, 20, 20]), [5, 5, 10, 10]);
        assert_eq!(rect_intersect([0, 0, 4, 4], [5, 5, 20, 20]), [0; 4]);
        assert!(rect_contains([0, 0, 2, 2], 1, 1));
        assert!(!rect_contains([0, 0, 2, 2], 2, 1));
        assert_eq!(rect_offset([1, 2, 3, 4], 10, -1), [11, 1, 13, 3]);
    }
}
