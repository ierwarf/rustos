use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use alloc::sync::Arc;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use crate::user::sync_file::{FenceSource, FenceState, SyncFileHandle, combine_fence_states};

static NEXT_PRIME_TOKEN_ID: AtomicU64 = AtomicU64::new(1);

const PRIME_FENCE_PRUNE_THRESHOLD: usize = 8;
const PRIME_FENCE_MAX_PER_SLOT: usize = 64;

#[derive(Default)]
struct PrimeFences {
    next_seq: u64,
    read: Vec<(u64, SyncFileHandle)>,
    write: Vec<(u64, SyncFileHandle)>,
}

struct FenceGroup(Vec<SyncFileHandle>);

impl FenceSource for FenceGroup {
    fn poll_state(&self) -> FenceState {
        let mut combined = FenceState::Signaled { timestamp_ns: 0 };
        for fence in &self.0 {
            combined = combine_fence_states(combined, fence.poll_state());
            if matches!(combined, FenceState::Failed { .. }) {
                return combined;
            }
        }
        combined
    }

    fn wait_state(&self) -> FenceState {
        let mut combined = FenceState::Signaled { timestamp_ns: 0 };
        for fence in &self.0 {
            combined = combine_fence_states(combined, fence.wait_state());
            if matches!(combined, FenceState::Failed { .. }) {
                return combined;
            }
        }
        combined
    }
}

struct VirtgpuPrimeInner {
    token_id: u64,
    provider_generation: u64,
    export_id: u64,
    size_bytes: u64,
    width: u32,
    height: u32,
    stride: u32,
    virgl_format: u32,
    on_release: fn(u64, u64),
    // Strictly a leaf lock: never call `SyncFileHandle::poll_state` or
    // `wait_state` while holding it.
    fences: TrackedSpinLock<PrimeFences, { LockClass::LocalFdObject as u8 }>,
}

impl Drop for VirtgpuPrimeInner {
    fn drop(&mut self) {
        (self.on_release)(self.provider_generation, self.export_id);
    }
}

/// Unforgeable kernel capability for an exported DVM `virtio_gpu` DMA-BUF.
///
/// Cloning shares custody of the underlying DVM export slot and implicit-sync
/// fence slots; dropping the last reference asynchronously retires
/// `(provider_generation, export_id)` on the `RSDVMGR1` channel without
/// sleeping.
#[derive(Clone)]
pub struct VirtgpuPrimeCapability {
    inner: Arc<VirtgpuPrimeInner>,
}

impl fmt::Debug for VirtgpuPrimeCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtgpuPrimeCapability")
            .field("token_id", &self.inner.token_id)
            .field("provider_generation", &self.inner.provider_generation)
            .field("export_id", &self.inner.export_id)
            .field("size_bytes", &self.inner.size_bytes)
            .field("width", &self.inner.width)
            .field("height", &self.inner.height)
            .field("stride", &self.inner.stride)
            .field("virgl_format", &self.inner.virgl_format)
            .finish()
    }
}

impl VirtgpuPrimeCapability {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        provider_generation: u64,
        export_id: u64,
        size_bytes: u64,
        width: u32,
        height: u32,
        stride: u32,
        virgl_format: u32,
        on_release: fn(u64, u64),
    ) -> Option<Self> {
        if provider_generation == 0 || export_id == 0 || size_bytes == 0 {
            return None;
        }
        let token_id = NEXT_PRIME_TOKEN_ID.fetch_add(1, Ordering::Relaxed);
        Some(Self {
            inner: Arc::new(VirtgpuPrimeInner {
                token_id: token_id.max(1),
                provider_generation,
                export_id,
                size_bytes,
                width,
                height,
                stride,
                virgl_format,
                on_release,
                fences: TrackedSpinLock::new(PrimeFences::default()),
            }),
        })
    }

    pub fn token_id(&self) -> u64 {
        self.inner.token_id
    }

    pub fn provider_generation(&self) -> u64 {
        self.inner.provider_generation
    }

    pub fn export_id(&self) -> u64 {
        self.inner.export_id
    }

    pub fn size_bytes(&self) -> u64 {
        self.inner.size_bytes
    }

    pub fn width(&self) -> u32 {
        self.inner.width
    }

    pub fn height(&self) -> u32 {
        self.inner.height
    }

    pub fn stride(&self) -> u32 {
        self.inner.stride
    }

    pub fn virgl_format(&self) -> u32 {
        self.inner.virgl_format
    }

    /// Attaches `fence` to the DMA-BUF's read and/or write implicit-sync slots.
    /// Already-signaled fences are ignored so long-lived swapchains do not
    /// accumulate stale entries; returns `false` only if both slots are empty
    /// or the slot cap is exhausted with pending fences.
    pub fn import_sync_file(&self, read: bool, write: bool, fence: SyncFileHandle) -> bool {
        if !read && !write {
            return false;
        }
        // Poll outside the leaf lock so dynamic fences never nest locks.
        if matches!(fence.poll_state(), FenceState::Signaled { .. }) {
            return true;
        }
        let needs_prune = {
            let fences = self.inner.fences.lock();
            (read && fences.read.len() >= PRIME_FENCE_PRUNE_THRESHOLD)
                || (write && fences.write.len() >= PRIME_FENCE_PRUNE_THRESHOLD)
        };
        if needs_prune {
            self.prune_signaled(read, write);
        }
        let mut fences = self.inner.fences.lock();
        if (read && fences.read.len() >= PRIME_FENCE_MAX_PER_SLOT)
            || (write && fences.write.len() >= PRIME_FENCE_MAX_PER_SLOT)
        {
            return false;
        }
        if read {
            let seq = fences.next_seq.wrapping_add(1).max(1);
            fences.next_seq = seq;
            fences.read.push((seq, fence.clone()));
        }
        if write {
            let seq = fences.next_seq.wrapping_add(1).max(1);
            fences.next_seq = seq;
            fences.write.push((seq, fence));
        }
        true
    }

    /// Snapshots and returns the implicit-sync fence(s) matching Linux
    /// `DMA_BUF_IOCTL_EXPORT_SYNC_FILE`: `write = true` includes both reader
    /// and writer fences; `write = false` includes only writer fences.
    pub fn export_sync_file(
        &self,
        include_readers: bool,
        name: [u8; 32],
        charge_group: Option<usize>,
    ) -> Option<SyncFileHandle> {
        let snapshot = self.snapshot_fences(include_readers, true);
        let mut active = Vec::new();
        let mut signaled_seqs = Vec::new();
        let mut max_ts = 0_u64;
        for (is_read, seq, fence) in snapshot {
            match fence.poll_state() {
                FenceState::Signaled { timestamp_ns } => {
                    max_ts = max_ts.max(timestamp_ns);
                    signaled_seqs.push((is_read, seq));
                }
                FenceState::Pending | FenceState::Failed { .. } => {
                    active.push(fence);
                }
            }
        }
        if !signaled_seqs.is_empty() {
            self.remove_seqs(&signaled_seqs);
        }
        match active.len() {
            0 => {
                // Linux `sync_file` callers (notably Chromium `ui/gfx/gpu_fence.cc`)
                // treat a signaled fence with `timestamp_ns == 0` as a broken
                // timestamp and spam ERROR logs on every frame. Stamp an idle
                // dma-buf export with the current monotonic clock when no prior
                // signaled fence carried a timestamp.
                let ts = if max_ts != 0 {
                    max_ts
                } else {
                    crate::arch::clock::monotonic_nanos().max(1)
                };
                SyncFileHandle::completed(name, ts, charge_group)
            }
            1 => active.pop(),
            _ => SyncFileHandle::pending(name, Arc::new(FenceGroup(active)), charge_group),
        }
    }

    /// Waits on the DMA-BUF's implicit-sync fences matching Linux
    /// `DMA_BUF_IOCTL_SYNC` start semantics (`write = true` waits on readers
    /// and writers; `write = false` waits on writers).
    pub fn wait_sync_fences(&self, include_readers: bool) -> Result<(), i32> {
        let snapshot = self.snapshot_fences(include_readers, true);
        let mut signaled_seqs = Vec::new();
        let mut first_error = None;
        for (is_read, seq, fence) in snapshot {
            match fence.wait_state() {
                FenceState::Signaled { .. } => signaled_seqs.push((is_read, seq)),
                FenceState::Failed { errno } => {
                    if first_error.is_none() {
                        first_error = Some(errno.saturating_abs().max(1));
                    }
                }
                FenceState::Pending => {
                    if first_error.is_none() {
                        first_error = Some(5); // EIO
                    }
                }
            }
        }
        if !signaled_seqs.is_empty() {
            self.remove_seqs(&signaled_seqs);
        }
        first_error.map_or(Ok(()), Err)
    }

    fn snapshot_fences(&self, read: bool, write: bool) -> Vec<(bool, u64, SyncFileHandle)> {
        let mut out = Vec::new();
        loop {
            let fences = self.inner.fences.lock();
            let needed = if read { fences.read.len() } else { 0 }
                + if write { fences.write.len() } else { 0 };
            if out.capacity() < needed {
                drop(fences);
                out.reserve(needed - out.len());
                continue;
            }
            if write {
                for (seq, fence) in &fences.write {
                    out.push((false, *seq, fence.clone()));
                }
            }
            if read {
                for (seq, fence) in &fences.read {
                    out.push((true, *seq, fence.clone()));
                }
            }
            return out;
        }
    }

    fn remove_seqs(&self, seqs: &[(bool, u64)]) {
        let mut fences = self.inner.fences.lock();
        fences
            .read
            .retain(|(seq, _)| !seqs.contains(&(true, *seq)));
        fences
            .write
            .retain(|(seq, _)| !seqs.contains(&(false, *seq)));
    }

    fn prune_signaled(&self, read: bool, write: bool) {
        let snapshot = self.snapshot_fences(read, write);
        let mut signaled_seqs = Vec::new();
        for (is_read, seq, fence) in snapshot {
            if matches!(fence.poll_state(), FenceState::Signaled { .. }) {
                signaled_seqs.push((is_read, seq));
            }
        }
        if !signaled_seqs.is_empty() {
            self.remove_seqs(&signaled_seqs);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicBool;

    struct ManualFence {
        signaled: AtomicBool,
        ts: u64,
    }

    impl FenceSource for ManualFence {
        fn poll_state(&self) -> FenceState {
            if self.signaled.load(Ordering::Acquire) {
                FenceState::Signaled {
                    timestamp_ns: self.ts,
                }
            } else {
                FenceState::Pending
            }
        }

        fn wait_state(&self) -> FenceState {
            self.poll_state()
        }
    }

    fn noop_release(_: u64, _: u64) {}

    #[test]
    fn prime_sync_file_import_export_and_pruning() {
        let prime =
            VirtgpuPrimeCapability::new(1, 1, 4096, 16, 16, 64, 1, noop_release).unwrap();
        let read_src = Arc::new(ManualFence {
            signaled: AtomicBool::new(false),
            ts: 111,
        });
        let write_src = Arc::new(ManualFence {
            signaled: AtomicBool::new(false),
            ts: 222,
        });
        let read_fence = SyncFileHandle::pending([0; 32], read_src.clone(), None).unwrap();
        let write_fence = SyncFileHandle::pending([0; 32], write_src.clone(), None).unwrap();
        assert!(prime.import_sync_file(true, false, read_fence));
        // Read-only fence does not block a reader export (writer slot is empty).
        let read_export = prime.export_sync_file(false, [0; 32], None).unwrap();
        assert!(matches!(
            read_export.poll_state(),
            FenceState::Signaled { .. }
        ));
        // Write export includes the pending reader fence.
        let write_export = prime.export_sync_file(true, [0; 32], None).unwrap();
        assert_eq!(write_export.poll_state(), FenceState::Pending);

        assert!(prime.import_sync_file(false, true, write_fence));
        let both_export = prime.export_sync_file(true, [0; 32], None).unwrap();
        assert_eq!(both_export.poll_state(), FenceState::Pending);
        let reader_sees_writer = prime.export_sync_file(false, [0; 32], None).unwrap();
        assert_eq!(reader_sees_writer.poll_state(), FenceState::Pending);

        write_src.signaled.store(true, Ordering::Release);
        assert!(matches!(
            prime.export_sync_file(false, [0; 32], None).unwrap().poll_state(),
            FenceState::Signaled { timestamp_ns: 222 }
        ));
        // Reader fence is still pending so write export remains pending.
        assert_eq!(both_export.poll_state(), FenceState::Pending);

        read_src.signaled.store(true, Ordering::Release);
        assert!(matches!(
            both_export.poll_state(),
            FenceState::Signaled { timestamp_ns: 222 }
        ));
        assert!(prime.wait_sync_fences(true).is_ok());
        assert!(prime.inner.fences.lock().read.is_empty());
        assert!(prime.inner.fences.lock().write.is_empty());
    }
}
