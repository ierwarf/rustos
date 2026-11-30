//! Window and slot arithmetic of the executable-snapshot ring.
//!
//! - **Owner:** `snapshot_pipeline` re-exports it; `snapshot_budget` bills it.
//! - **Boundary:** pure integer arithmetic over a caller-chosen length, window
//!   and slot cap; no I/O, no allocation, so the ring-proof lane (`lane_r3`)
//!   runs it unmodified under Kani.
//! - **Invariant:** every window of `0..windows()` has a [`RingGeometry::span`]
//!   inside `0..len`, the spans tile the transfer exactly, and
//!   [`RingGeometry::buffer_bytes`] is `window * slots` or `None` on overflow.
//! - **Failure:** an empty transfer or a zero cap yields `None`, never a
//!   geometry with a zero divisor.

/// Window and slot arithmetic for one transfer of `len` bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RingGeometry {
    pub(crate) len: u64,
    pub(crate) window: usize,
    pub(crate) slots: usize,
}

impl RingGeometry {
    /// `window` is the window size cap and `slots` the slot count cap; a small
    /// file shrinks both so the ring never exceeds the file. `None` for an empty
    /// transfer or a zero cap.
    pub fn new(len: u64, window: usize, slots: usize) -> Option<Self> {
        if len == 0 || window == 0 || slots == 0 {
            return None;
        }
        let window = usize::try_from(len).map_or(window, |len| len.min(window));
        let windows = len.div_ceil(window as u64);
        let slots = usize::try_from(windows).map_or(slots, |windows| windows.min(slots));
        Some(Self { len, window, slots })
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    #[cfg(test)]
    pub fn window_bytes(&self) -> usize {
        self.window
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    /// Number of windows that cover the transfer.
    pub fn windows(&self) -> u64 {
        self.len.div_ceil(self.window as u64)
    }

    /// File offset and byte length of window `index` (the last may be short).
    pub fn span(&self, index: u64) -> (u64, usize) {
        let offset = index * self.window as u64;
        let remaining = self.len - offset;
        (offset, usize::try_from(remaining).map_or(self.window, |r| r.min(self.window)))
    }

    /// Bytes of ring buffer this transfer needs.
    pub fn buffer_bytes(&self) -> Option<usize> {
        self.window.checked_mul(self.slots)
    }
}
