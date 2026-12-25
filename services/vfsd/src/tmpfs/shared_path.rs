//! Memory-backed `TmpFs` submodule: path-keyed shared-frame cache for non-tmpfs `MAP_SHARED` files.
//!
//! - **Owner:** `vfsd` owns every `TmpFs` instance and its quota/inode state.
//! - **Boundary:** Relative paths, names, offsets, lengths, and `SharedFrames`
//!   handles from callers are untrusted and checked before mutation.
//! - **Lifecycle:** Nodes live from creation until `nlink == 0` and the last
//!   pin drops; nothing survives a `vfsd` restart.
//! - **Concurrency:** One `ParkMutex<State>` serializes all node mutations;
//!   no method calls out while holding the lock.
//! - **Failure:** Exhaustion returns `FsError::NoSpace`; invalid paths or
//!   unbacked shrunken shared extents fail closed without corrupting state.
//! - **Forbidden:** Following symlinks, reusing node IDs, exceeding quotas, or
//!   exposing stale bytes after shrink-then-grow.
//! - **Evidence:** `tmpfs::tests` host unit suite and `kfs_tmpfs_span` proof.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use storage_core::fs::{FsError, FsMetadata, FsNodeKind, FsSharedBacking, FsVolume};

use super::{SharedFrames, SharedFramesFactory, SharedFramesReader, CHUNK, TMPFS_MAX_FILE_SIZE};

/// Transfer buffer size for materializing and flushing `MAP_SHARED` path
/// backings. `TMPFS_BLOCK_SIZE` (4 KiB) forces thousands of synchronous
/// `read_at`/`pwrite64` round-trips for Chrome's `.pak` and ICU files;
/// 256 KiB cuts those round-trips by 64x while staying inside
/// `LOCAL_MEMFD_WRITE_CHUNK_BYTES` (1 MiB).
const SHARED_PATH_IO_CHUNK_BYTES: usize = 256 * 1024;
const ROOT_NODE: u64 = 1;

fn alloc_shared_path_io_buf(len: u64) -> Option<Vec<u8>> {
    let want = usize::try_from(len.min(SHARED_PATH_IO_CHUNK_BYTES as u64))
        .ok()?
        .max(CHUNK);
    let mut buf = Vec::new();
    buf.try_reserve_exact(want).ok()?;
    buf.resize(want, 0);
    Some(buf)
}


pub struct SharedPathEntry {
    pub frames: Box<dyn SharedFrames>,
    pub rel_path: String,
    pub len: u64,
    /// True once a writable `MAP_SHARED` backing was granted or any
    /// `write_at`/`truncate` mutated this entry. Read-only entries never need
    /// FAT writeback on close or `fsync`.
    pub dirty: bool,
}

/// Validates volume capabilities and file metadata before creating or
/// reusing a shared backing for `rel_path`.
pub fn validate_shared_path_access(
    volume: &dyn FsVolume,
    rel_path: &str,
    writable: bool,
) -> Result<FsMetadata, FsError> {
    let caps = volume.capabilities();
    if writable && caps.read_only {
        return Err(FsError::ReadOnly);
    }
    let meta = volume.metadata(rel_path)?;
    if meta.kind != FsNodeKind::File {
        return Err(FsError::IsADirectory);
    }
    if writable && (meta.dos_attrs & storage_core::fs::dos_attrs::READONLY != 0) {
        return Err(FsError::PermissionDenied);
    }
    Ok(meta)
}

/// Allocates and populates a complete [`SharedFrames`] object of `len` bytes
/// using `read` without holding `SharedPathStore` or any filesystem lock.
/// Never returns a partially populated object.
pub fn populate_shared_frames(
    len: u64,
    factory: SharedFramesFactory,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<usize, FsError>,
) -> Result<Box<dyn SharedFrames>, FsError> {
    let mut frames = factory(len)?;
    let mut heap_buf = (len > CHUNK as u64)
        .then(|| alloc_shared_path_io_buf(len))
        .flatten();
    let mut stack_buf = [0u8; CHUNK];
    let buf: &mut [u8] = heap_buf.as_deref_mut().unwrap_or(&mut stack_buf);
    let chunk_len = buf.len();
    let mut offset = 0u64;
    while offset < len {
        let want = (len - offset).min(chunk_len as u64) as usize;
        let n = read(offset, &mut buf[..want])?;
        if n == 0 || n > want {
            // Do not publish a partially initialized mapping as a
            // complete snapshot of the metadata's declared file size.
            return Err(FsError::Io(storage_core::StorageError::DeviceFault));
        }
        let mut copied = 0usize;
        while copied < n {
            let count = frames.write_at(offset + copied as u64, &buf[copied..n])?;
            if count == 0 || count > n - copied {
                return Err(FsError::Io(storage_core::StorageError::DeviceFault));
            }
            copied += count;
        }
        offset += n as u64;
    }
    Ok(frames)
}

pub struct SharedPathStore<K: Ord + Clone> {
    entries: BTreeMap<K, SharedPathEntry>,
    mount_generation: u64,
}

impl<K: Ord + Clone> SharedPathStore<K> {
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            mount_generation: 0,
        }
    }

    pub fn sync_generation(&mut self, mount_generation: u64) {
        if self.mount_generation != mount_generation {
            self.entries.clear();
            self.mount_generation = mount_generation;
        }
    }

    pub fn len_of(&self, key: &K) -> Option<u64> {
        self.entries.get(key).map(|entry| entry.len)
    }

    pub fn contains(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn ensure_shared(
        &mut self,
        key: K,
        rel_path: &str,
        volume: &dyn FsVolume,
        factory: SharedFramesFactory,
        writable: bool,
        mount_generation: u64,
    ) -> Result<FsSharedBacking, FsError> {
        self.ensure_shared_with_reader(key, rel_path, volume, factory, writable, mount_generation,
            |offset, output| volume.read_at(rel_path, offset, output))
    }

    /// Returns an existing shared backing for `key`, marking it dirty when
    /// `writable` is requested so future closes/fsyncs flush direct page edits.
    pub fn get_shared(
        &mut self,
        key: &K,
        writable: bool,
        mount_generation: u64,
    ) -> Option<FsSharedBacking> {
        self.sync_generation(mount_generation);
        let entry = self.entries.get_mut(key)?;
        if writable {
            entry.dirty = true;
        }
        let (token, object) = entry.frames.identity();
        Some(FsSharedBacking {
            token,
            object,
            len: entry.len,
        })
    }

    /// Publishes pre-populated `frames` for `key`. If a racer already inserted
    /// an entry for `key`, returns `(winning_backing, Some(frames))` so the
    /// caller can drop the unused frames outside any storage lock.
    pub fn publish_shared(
        &mut self,
        key: K,
        rel_path: &str,
        frames: Box<dyn SharedFrames>,
        len: u64,
        writable: bool,
        mount_generation: u64,
    ) -> (FsSharedBacking, Option<Box<dyn SharedFrames>>) {
        self.sync_generation(mount_generation);
        if let Some(entry) = self.entries.get_mut(&key) {
            if writable {
                entry.dirty = true;
            }
            let (token, object) = entry.frames.identity();
            return (
                FsSharedBacking {
                    token,
                    object,
                    len: entry.len,
                },
                Some(frames),
            );
        }
        let (token, object) = frames.identity();
        self.entries.insert(
            key,
            SharedPathEntry {
                frames,
                rel_path: String::from(rel_path),
                len,
                dirty: writable,
            },
        );
        (
            FsSharedBacking {
                token,
                object,
                len,
            },
            None,
        )
    }

    /// The backing uses the caller's authoritative read path to seed the same
    /// bytes as read()/private mapping fills, before becoming the live shared
    /// backing. Never publish a partially populated memfd.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_shared_with_reader(
        &mut self,
        key: K,
        rel_path: &str,
        volume: &dyn FsVolume,
        factory: SharedFramesFactory,
        writable: bool,
        mount_generation: u64,
        read: impl FnMut(u64, &mut [u8]) -> Result<usize, FsError>,
    ) -> Result<FsSharedBacking, FsError> {
        self.sync_generation(mount_generation);
        let meta = validate_shared_path_access(volume, rel_path, writable)?;
        if let Some(existing) = self.get_shared(&key, writable, mount_generation) {
            return Ok(existing);
        }
        let frames = populate_shared_frames(meta.len, factory, read)?;
        let (backing, unused) = self.publish_shared(
            key,
            rel_path,
            frames,
            meta.len,
            writable,
            mount_generation,
        );
        drop(unused);
        Ok(backing)
    }

    pub fn read_at(&self, key: &K, offset: u64, out: &mut [u8]) -> Option<Result<usize, FsError>> {
        let entry = self.entries.get(key)?;
        if out.is_empty() || offset >= entry.len {
            return Some(Ok(0));
        }
        let want = (entry.len - offset).min(out.len() as u64) as usize;
        Some(entry.frames.read_at(offset, &mut out[..want]))
    }

    pub fn write_at(
        &mut self,
        key: &K,
        offset: u64,
        data: &[u8],
    ) -> Option<Result<(usize, u64), FsError>> {
        let entry = self.entries.get_mut(key)?;
        // A zero-byte pwrite must not extend either the file or its memfd.
        if data.is_empty() {
            return Some(Ok((0, entry.len)));
        }
        let end = match offset.checked_add(data.len() as u64) {
            Some(end) if end <= u64::from(u32::MAX) => end,
            _ => return Some(Err(FsError::TooBig)),
        };
        if end > entry.len {
            if let Err(err) = entry.frames.set_len(end) {
                return Some(Err(err));
            }
        }
        let written = match entry.frames.write_at(offset, data) {
            Ok(n) => n,
            Err(err) => {
                if end > entry.len {
                    // Keep the frame length equal to the file length.
                    let _ = entry.frames.set_len(entry.len);
                }
                return Some(Err(err));
            }
        };
        let landed = entry.len.max(offset + written as u64);
        if written > 0 {
            entry.dirty = true;
        }
        if landed < end && end > entry.len {
            // A short frame write must not leave the frames longer than the
            // file (the tmpfs path shrinks back the same way).
            if entry.frames.set_len(landed).is_err() {
                // Frames stay longer than the file; publish their length so
                // the two never disagree.
                entry.len = end;
                return Some(Ok((written, entry.len)));
            }
        }
        entry.len = landed;
        Some(Ok((written, entry.len)))
    }

    pub fn truncate(&mut self, key: &K, new_len: u64) -> Option<Result<u64, FsError>> {
        let entry = self.entries.get_mut(key)?;
        if new_len > u64::from(u32::MAX) {
            return Some(Err(FsError::TooBig));
        }
        if let Err(err) = entry.frames.set_len(new_len) {
            return Some(Err(err));
        }
        entry.len = new_len;
        entry.dirty = true;
        Some(Ok(new_len))
    }

    pub fn flush_entry(&mut self, key: &K, volume: &dyn FsVolume) -> Result<(), FsError> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(());
        };
        flush_shared_entry(entry, volume)
    }

    /// Writes any shared dirty pages into `volume` without issuing
    /// `FsVolume::flush`; callers that follow with their own volume barrier
    /// avoid a redundant second barrier.
    pub fn flush_entry_data(&mut self, key: &K, volume: &dyn FsVolume) -> Result<(), FsError> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(());
        };
        flush_shared_entry_data(entry, volume)
    }

    pub fn matching_keys_by_object_id(&self, object_id: u64) -> Vec<K> {
        let mut out = Vec::new();
        for (key, entry) in &self.entries {
            if object_id != 0 && entry.frames.identity().1 != object_id {
                continue;
            }
            out.push(key.clone());
            if object_id != 0 {
                break;
            }
        }
        out
    }

    pub fn remove(&mut self, key: &K) {
        self.entries.remove(key);
    }

}

impl SharedPathStore<(u64, String)> {
    pub fn rename(&mut self, old_key: &(u64, String), new_key: (u64, String), new_rel_path: String) {
        let mut sources = crate::mount_table::descendant_keys(&self.entries, old_key);
        if self.entries.contains_key(old_key) {
            sources.push(old_key.clone());
        }
        let mut moved = Vec::new();
        let old_components = old_key.1.split('/').count();
        for key in sources {
            let Some(mut entry) = self.entries.remove(&key) else { continue; };
            let suffix = &key.1[old_key.1.len()..];
            let destination = (new_key.0, alloc::format!("{}{}", new_key.1, suffix));
            let relative_suffix = entry.rel_path.split('/').skip(old_components).collect::<Vec<_>>().join("/");
            entry.rel_path = if relative_suffix.is_empty() {
                new_rel_path.clone()
            } else {
                alloc::format!("{}/{}", new_rel_path, relative_suffix)
            };
            moved.push((destination, entry));
        }
        // A replaced file's old backing must not remain attached to its name.
        self.entries.remove(&new_key);
        for (key, entry) in moved {
            self.entries.insert(key, entry);
        }
    }
}

/// Detached snapshot of one dirty shared-path entry so `SHARED_PATH_FILES`
/// is released before any volume metadata, truncate, writeback, or barrier IPC.
pub struct SharedPathFlushSnapshot {
    pub reader: Arc<dyn SharedFramesReader>,
    pub rel_path: String,
    pub len: u64,
}

impl<K: Ord + Clone> SharedPathStore<K> {
    /// Clones a reader snapshot for `key` if the entry exists, is dirty, and
    /// its backing supports unlocked reading.
    pub fn snapshot_for_flush(&self, key: &K) -> Option<Result<SharedPathFlushSnapshot, ()>> {
        let entry = self.entries.get(key)?;
        if !entry.dirty {
            return Some(Err(()));
        }
        entry.frames.clone_reader().map(|reader| {
            Ok(SharedPathFlushSnapshot {
                reader,
                rel_path: entry.rel_path.clone(),
                len: entry.len,
            })
        })
    }
}

/// Flushes a detached [`SharedPathFlushSnapshot`] with no store lock held.
pub fn flush_shared_snapshot(
    snapshot: &SharedPathFlushSnapshot,
    volume: &dyn FsVolume,
    include_barrier: bool,
) -> Result<(), FsError> {
    if volume.capabilities().read_only {
        return Ok(());
    }
    flush_shared_reader_data(&*snapshot.reader, &snapshot.rel_path, snapshot.len, volume)?;
    if include_barrier {
        volume.flush()?;
    }
    Ok(())
}

fn flush_shared_entry(entry: &SharedPathEntry, volume: &dyn FsVolume) -> Result<(), FsError> {
    if !entry.dirty || volume.capabilities().read_only {
        return Ok(());
    }
    flush_shared_entry_data(entry, volume)?;
    volume.flush()
}

fn flush_shared_entry_data(entry: &SharedPathEntry, volume: &dyn FsVolume) -> Result<(), FsError> {
    if !entry.dirty || volume.capabilities().read_only {
        return Ok(());
    }
    flush_shared_reader_data(entry.frames.as_ref(), &entry.rel_path, entry.len, volume)
}

trait FlushReadable {
    fn read_chunk(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError>;
}

impl FlushReadable for dyn SharedFrames + '_ {
    fn read_chunk(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.read_at(offset, out)
    }
}

impl FlushReadable for dyn SharedFramesReader + '_ {
    fn read_chunk(&self, offset: u64, out: &mut [u8]) -> Result<usize, FsError> {
        self.read_at(offset, out)
    }
}

fn flush_shared_reader_data(
    reader: &(impl FlushReadable + ?Sized),
    rel_path: &str,
    len: u64,
    volume: &dyn FsVolume,
) -> Result<(), FsError> {
    let on_disk_len = volume.metadata(rel_path)?.len;
    if len == 0 {
        if on_disk_len != 0 {
            volume.truncate(rel_path, 0)?;
        }
        return Ok(());
    }
    if on_disk_len > len {
        volume.truncate(rel_path, len)?;
    }
    let mut heap_buf = (len > CHUNK as u64).then(|| alloc_shared_path_io_buf(len)).flatten();
    let mut stack_buf = [0u8; CHUNK];
    let buf: &mut [u8] = heap_buf.as_deref_mut().unwrap_or(&mut stack_buf);
    let chunk_len = buf.len();
    let mut offset = 0u64;
    while offset < len {
        let want = (len - offset).min(chunk_len as u64) as usize;
        let n = reader.read_chunk(offset, &mut buf[..want])?;
        if n == 0 || n > want {
            // Unexpected EOF in a known-length frame object is not a
            // successful flush of the requested file contents.
            return Err(FsError::Io(storage_core::StorageError::DeviceFault));
        }
        let mut written = 0usize;
        while written < n {
            let (w, _) = volume.write_at(rel_path, offset + written as u64, &buf[written..n])?;
            if w == 0 {
                return Err(FsError::Io(storage_core::StorageError::WriteZero));
            }
            if w > n - written {
                return Err(FsError::Io(storage_core::StorageError::DeviceFault));
            }
            written += w;
        }
        offset += n as u64;
    }
    Ok(())
}
