//! The session shared memory every Windows process maps read-only.
//!
//! - **Owner:** `winsrvd` is the only writer. The kernel registers the memfd as
//!   the NT section `\KernelObjects\__wine_session` (`PAGE_READONLY`) through
//!   `SYS_RUSTOS_WINSRV_SESSION_PUBLISH`, so clients map the same frames.
//! - **Layout:** `[0, ENTRY_BYTES)` is the user-handle table (`user_entry` x
//!   `MAX_USER_HANDLES`); `[POOL_START, SIZE)` is a pool of `shared_object_t`
//!   blocks. Offset 0 is never an object (the client's block lookup is strict).
//! - **Concurrency:** readers use a seqlock per object (`seq` odd while the
//!   writer is inside). Creation, ordinary writes and retirement all use
//!   the same odd/write/even publication; an entry is invalidated, filled,
//!   then published by a release store to `uniq`.
//! - **Failure:** the pool is bounded; a full pool refuses the allocation and
//!   the request that needed it fails with `STATUS_NO_MEMORY`.
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{publication, wire::generated::shm};

const ENTRY_BYTES: usize = shm::MAX_USER_HANDLES * shm::user_entry::SIZE;
const POOL_START: usize = 1 << 20;
const POOL_BYTES: usize = 4 << 20;
pub const SIZE: usize = POOL_START + POOL_BYTES;
const ALIGN: usize = 16;

const _: () = assert!(ENTRY_BYTES <= POOL_START);

pub struct Session {
    base: *mut u8,
    next: usize,
    free: BTreeMap<usize, Vec<usize>>,
    next_id: u64,
}

fn round(size: usize) -> usize {
    (size + ALIGN - 1) & !(ALIGN - 1)
}

impl Session {
    /// Creates the memfd, maps it writable and zero-filled.
    pub fn create() -> io::Result<(Self, i32)> {
        // SAFETY: plain syscall with a NUL-terminated name.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_create, c"winsrv-session".as_ptr(), 0) } as i32;
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh memfd owned here.
        if unsafe { libc::ftruncate(fd, SIZE as libc::off_t) } != 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(error);
        }
        // SAFETY: mapping the whole memfd shared and writable; checked below.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(error);
        }
        Ok((
            Self { base: base.cast(), next: POOL_START, free: BTreeMap::new(), next_id: 1 },
            fd,
        ))
    }

    /// Hands the memfd to the kernel as the session section.
    pub fn publish(fd: i32) -> io::Result<()> {
        // SAFETY: the syscall only reads the descriptor number.
        let rc = unsafe {
            libc::syscall(rustos_user_abi::syscall::SYS_RUSTOS_WINSRV_SESSION_PUBLISH as libc::c_long, fd as libc::c_long)
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn word(&self, offset: usize) -> &AtomicU64 {
        debug_assert!(offset % 8 == 0 && offset + 8 <= SIZE);
        // SAFETY: in-bounds, 8-aligned address of the live mapping.
        unsafe { AtomicU64::from_ptr(self.base.add(offset).cast()) }
    }

    /// Allocates a zeroed shared object whose payload is `payload` bytes and
    /// gives it a fresh id. Returns `(offset, id)`.
    pub fn create_object(&mut self, payload: usize) -> Option<(u64, u64)> {
        let id = self.next_id;
        let next_id = id.checked_add(1)?;
        let total = round(shm::shared_object::shm + payload);
        let offset = match self.free.get_mut(&total).and_then(Vec::pop) {
            Some(offset) => offset,
            None => {
                let end = self.next.checked_add(total)?;
                if end > SIZE {
                    return None;
                }
                let offset = self.next;
                self.next = end;
                offset
            }
        };
        self.next_id = next_id;
        // Zero the payload and publish its new id without touching the
        // seqlock word or nonatomically zeroing its atomic id field.
        let payload_offset = shm::shared_object::shm;
        publication::object_write(self.word(offset), || {
            // SAFETY: `[offset, offset + total)` lies inside the pool.
            unsafe { std::ptr::write_bytes(self.base.add(offset + payload_offset), 0, total - payload_offset) };
            self.word(offset + shm::shared_object::id).store(id, Ordering::Relaxed);
        });
        Some((offset as u64, id))
    }

    /// Retires an object: its id becomes 0 (so stale locators fail) and the
    /// block is reused only for an object of the same size.
    pub fn destroy_object(&mut self, offset: u64, payload: usize) {
        let offset = offset as usize;
        publication::object_write(self.word(offset), || {
            self.word(offset + shm::shared_object::id).store(0, Ordering::Relaxed);
        });
        self.free.entry(round(shm::shared_object::shm + payload)).or_default().push(offset);
    }

    /// Runs `f` on the object's payload inside its seqlock.
    pub fn write_object(&self, offset: u64, f: impl FnOnce(&mut Payload)) {
        let offset = offset as usize;
        publication::object_write(self.word(offset), || {
            // SAFETY: `offset` came from `create_object`.
            f(&mut Payload { base: unsafe { self.base.add(offset + shm::shared_object::shm) } });
        });
    }

    /// Reads `size` (1..=8) payload bytes of an object as a little-endian value.
    pub fn read_bytes(&self, object: u64, at: usize, size: usize) -> u64 {
        let mut value = 0u64;
        for index in 0..size.min(8) {
            let offset = object as usize + shm::shared_object::shm + at + index;
            debug_assert!(offset < SIZE);
            // SAFETY: bounded by the object's payload, inside the mapping.
            let byte = unsafe { self.base.add(offset).read_volatile() };
            value |= u64::from(byte) << (8 * index);
        }
        value
    }

    pub fn read_u64(&self, object: u64, at: usize) -> u64 {
        self.read_bytes(object, at, 8)
    }

    /// Publishes user entry `index` (invalidate, fill, then release `uniq`).
    pub fn set_entry(&self, index: usize, entry: Option<Entry>) {
        debug_assert!(index < shm::MAX_USER_HANDLES);
        let at = index * shm::user_entry::SIZE;
        let word = self.word(at + shm::user_entry::uniq);
        let Some(entry) = entry else {
            publication::entry_invalidate(word);
            return;
        };
        let uniq = u64::from(entry.kind) | (u64::from(entry.generation) << 16);
        publication::entry_publish(word, uniq, || {
            // SAFETY: the entry lies in the table at the start of the mapping.
            unsafe {
                let base = self.base.add(at);
                base.add(shm::user_entry::offset).cast::<u64>().write_volatile(entry.offset);
                base.add(shm::user_entry::tid).cast::<u32>().write_volatile(entry.tid);
                base.add(shm::user_entry::pid).cast::<u32>().write_volatile(entry.pid);
                base.add(shm::user_entry::id).cast::<u64>().write_volatile(entry.id);
            }
        });
    }
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub offset: u64,
    pub tid: u32,
    pub pid: u32,
    pub id: u64,
    pub kind: u16,
    pub generation: u16,
}

/// Mutable view of an object's payload, handed out inside the seqlock.
pub struct Payload {
    base: *mut u8,
}

impl Payload {
    pub fn u8(&mut self, at: usize, value: u8) {
        // SAFETY: callers use offsets from the generated layout.
        unsafe { self.base.add(at).write_volatile(value) }
    }
    pub fn u16(&mut self, at: usize, value: u16) {
        unsafe { self.base.add(at).cast::<u16>().write_volatile(value) }
    }
    pub fn u32(&mut self, at: usize, value: u32) {
        unsafe { self.base.add(at).cast::<u32>().write_volatile(value) }
    }
    pub fn i32(&mut self, at: usize, value: i32) {
        self.u32(at, value as u32)
    }
    pub fn u64(&mut self, at: usize, value: u64) {
        unsafe { self.base.add(at).cast::<u64>().write_volatile(value) }
    }
    pub fn bytes(&mut self, at: usize, data: &[u8]) {
        for (index, byte) in data.iter().enumerate() {
            self.u8(at + index, *byte);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_leaves_offset_zero_and_entries_below_the_pool() {
        assert!(POOL_START > 0 && ENTRY_BYTES <= POOL_START);
        assert_eq!(round(1), ALIGN);
        assert_eq!(round(ALIGN), ALIGN);
    }

    #[test]
    fn object_retirement_and_reuse_keep_the_sequence_and_identity_distinct() {
        let (mut session, fd) = Session::create().unwrap();
        // SAFETY: the test owns the fd; the mapping remains live after close.
        unsafe { libc::close(fd) };
        let (offset, first_id) = session.create_object(16).unwrap();
        session.write_object(offset, |payload| payload.u64(0, 55));
        let seq = session.word(offset as usize).load(Ordering::Acquire);
        assert_eq!(seq & 1, 0);
        session.destroy_object(offset, 16);
        assert_eq!(session.word(offset as usize + shm::shared_object::id).load(Ordering::Acquire), 0);
        let (reused, next_id) = session.create_object(16).unwrap();
        assert_eq!(reused, offset);
        assert!(next_id > first_id);
        let next_seq = session.word(reused as usize).load(Ordering::Acquire);
        assert!(next_seq > seq && next_seq & 1 == 0);
        assert_eq!(session.read_u64(reused, 0), 0);
        // SAFETY: this test owns the only mapping and makes no further accesses.
        unsafe { libc::munmap(session.base.cast(), SIZE) };
    }
}
