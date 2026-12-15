//! Lock-free seqlock snapshot for uiserver display policy metadata.
//!
//! - **Owner:** the UI thread publishes display geometry/flags/generation and
//!   readiness; the separate `serve_display_policy` IPC thread reads untorn
//!   snapshots without blocking presentation.
//! - **Boundary:** `core` only so the ring-proof lane exercises the shipped
//!   seqlock directly (`formal/ring-proofs.d/w3_svc_display_policy.tsv`).
//! - **Concurrency:** writers serialize on the odd-sequence CAS window
//!   (`even -> odd`, `fence(Release)`, Relaxed payload stores, `Release` store
//!   to `even + 2`). Readers sample an even sequence (`Acquire`), load all
//!   payload words (`Relaxed`), issue `fence(Acquire)`, and revalidate the
//!   sequence (`Relaxed`). Any concurrent update forces retry so a reply never
//!   combines fields from two display generations or splits `ready` from
//!   `generation`.
//! - **Evidence:** `w3-svc-display-policy-*` Loom/Shuttle proofs and the
//!   `w3-svc-display-policy-seqlock` herd7 RC11 litmus pair.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering, fence};

/// Display geometry, pixel format, flags, and generation published together.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DisplayPolicyMetadata {
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub bytes_per_pixel: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub generation: u64,
}

/// Complete, untorn display policy snapshot observed by the policy IPC worker.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DisplayPolicySnapshot {
    pub ready: bool,
    pub width: u32,
    pub height: u32,
    pub stride_bytes: u32,
    pub bytes_per_pixel: u32,
    pub pixel_format: u32,
    pub flags: u32,
    pub generation: u64,
}

/// Seqlock-protected display policy cell shared between the UI thread and the
/// display policy IPC worker thread.
pub struct DisplayPolicyCell {
    /// Even when stable, odd while an update is in flight.
    seq: AtomicU64,
    ready: AtomicBool,
    width: AtomicU32,
    height: AtomicU32,
    stride_bytes: AtomicU32,
    bytes_per_pixel: AtomicU32,
    pixel_format: AtomicU32,
    flags: AtomicU32,
    generation: AtomicU64,
}

impl DisplayPolicyCell {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            ready: AtomicBool::new(false),
            width: AtomicU32::new(0),
            height: AtomicU32::new(0),
            stride_bytes: AtomicU32::new(0),
            bytes_per_pixel: AtomicU32::new(0),
            pixel_format: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            generation: AtomicU64::new(0),
        }
    }

    fn begin_write(&self) -> u64 {
        loop {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 != 0 {
                core::hint::spin_loop();
                continue;
            }
            if self
                .seq
                .compare_exchange_weak(seq, seq + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // ORDERING: Release fence orders the odd-sequence claim before
                // the Relaxed payload stores below so a reader that observes a
                // new payload word and runs its validating Acquire fence must
                // observe the odd (or later even) sequence.
                fence(Ordering::Release);
                return seq;
            }
            core::hint::spin_loop();
        }
    }

    /// Publishes all seven display metadata fields atomically with respect to
    /// readers, preserving `ready`.
    pub fn publish(&self, metadata: DisplayPolicyMetadata) {
        let seq = self.begin_write();
        self.width.store(metadata.width, Ordering::Relaxed);
        self.height.store(metadata.height, Ordering::Relaxed);
        self.stride_bytes.store(metadata.stride_bytes, Ordering::Relaxed);
        self.bytes_per_pixel.store(metadata.bytes_per_pixel, Ordering::Relaxed);
        self.pixel_format.store(metadata.pixel_format, Ordering::Relaxed);
        self.flags.store(metadata.flags, Ordering::Relaxed);
        self.generation.store(metadata.generation, Ordering::Relaxed);
        // ORDERING: Release publishes all payload stores before closing the
        // write window to the next even sequence.
        self.seq.store(seq + 2, Ordering::Release);
    }

    /// Marks the display policy ready atomically with respect to readers,
    /// preserving all published metadata fields.
    pub fn mark_ready(&self) {
        let seq = self.begin_write();
        self.ready.store(true, Ordering::Relaxed);
        // ORDERING: Release publishes `ready` before closing the write window.
        self.seq.store(seq + 2, Ordering::Release);
    }

    /// Single non-blocking seqlock read attempt. Returns `None` if a writer
    /// was active or intervened during the read.
    pub fn try_read(&self) -> Option<DisplayPolicySnapshot> {
        // ORDERING: Acquire pairs with the writer's closing Release store.
        let s1 = self.seq.load(Ordering::Acquire);
        if s1 & 1 != 0 {
            return None;
        }
        let snapshot = DisplayPolicySnapshot {
            ready: self.ready.load(Ordering::Relaxed),
            width: self.width.load(Ordering::Relaxed),
            height: self.height.load(Ordering::Relaxed),
            stride_bytes: self.stride_bytes.load(Ordering::Relaxed),
            bytes_per_pixel: self.bytes_per_pixel.load(Ordering::Relaxed),
            pixel_format: self.pixel_format.load(Ordering::Relaxed),
            flags: self.flags.load(Ordering::Relaxed),
            generation: self.generation.load(Ordering::Relaxed),
        };
        // ORDERING: Acquire fence orders all payload loads before the sequence
        // revalidation read, pairing with the writer's opening Release fence.
        fence(Ordering::Acquire);
        let s2 = self.seq.load(Ordering::Relaxed);
        (s1 == s2).then_some(snapshot)
    }

    /// Reads one consistent, untorn display policy snapshot.
    pub fn read(&self) -> DisplayPolicySnapshot {
        loop {
            if let Some(snapshot) = self.try_read() {
                return snapshot;
            }
            core::hint::spin_loop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_and_mark_ready_preserve_consistent_snapshots() {
        let cell = DisplayPolicyCell::new();
        assert_eq!(cell.read(), DisplayPolicySnapshot::default());

        let meta1 = DisplayPolicyMetadata {
            width: 1280,
            height: 720,
            stride_bytes: 5120,
            bytes_per_pixel: 4,
            pixel_format: 1,
            flags: 0x10,
            generation: 1,
        };
        cell.publish(meta1);
        assert_eq!(
            cell.read(),
            DisplayPolicySnapshot {
                ready: false,
                width: 1280,
                height: 720,
                stride_bytes: 5120,
                bytes_per_pixel: 4,
                pixel_format: 1,
                flags: 0x10,
                generation: 1,
            }
        );

        cell.mark_ready();
        assert_eq!(
            cell.read(),
            DisplayPolicySnapshot {
                ready: true,
                width: 1280,
                height: 720,
                stride_bytes: 5120,
                bytes_per_pixel: 4,
                pixel_format: 1,
                flags: 0x10,
                generation: 1,
            }
        );

        let meta2 = DisplayPolicyMetadata {
            width: 1920,
            height: 1080,
            stride_bytes: 7680,
            bytes_per_pixel: 4,
            pixel_format: 1,
            flags: 0x20,
            generation: 2,
        };
        cell.publish(meta2);
        assert_eq!(
            cell.read(),
            DisplayPolicySnapshot {
                ready: true,
                width: 1920,
                height: 1080,
                stride_bytes: 7680,
                bytes_per_pixel: 4,
                pixel_format: 1,
                flags: 0x20,
                generation: 2,
            }
        );
    }
}
