//! Bounded FIFO between a smoltcp transmit token and the DVM transport.
//!
//! Owned by the stack state lock. Only an accepted prefix transfers custody;
//! full/partial TX retains the exact suffix, and lease replacement retires it.

use std::sync::Arc;

use rustos_user_abi::syscall::{
    NET_BROKER_BATCH_BUFFER_BYTES, NET_BROKER_BATCH_MAX_FRAMES, NET_BROKER_BATCH_RECORD_HEADER,
    net_broker_batch_frame, net_broker_batch_record_len,
};

pub(crate) enum BatchBuffer {
    Heap(Vec<u8>),
    Mapped {
        ptr: *mut u8,
        cap: usize,
        len: usize,
        _backing: Arc<dyn core::any::Any + Send + Sync>,
    },
}

// SAFETY: `Mapped` points into `netd`'s sealed `MAP_SHARED` arena retained by `_backing`
// and accessed exclusively under the stack state lock.
unsafe impl Send for BatchBuffer {}

impl BatchBuffer {
    pub(crate) fn new_heap(cap: usize, initial_len: usize) -> Self {
        let mut buf = vec![0_u8; cap];
        buf.truncate(initial_len);
        Self::Heap(buf)
    }

    pub(crate) fn new_mapped(
        ptr: *mut u8,
        cap: usize,
        initial_len: usize,
        backing: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        assert!(!ptr.is_null() && initial_len <= cap);
        Self::Mapped {
            ptr,
            cap,
            len: initial_len,
            _backing: backing,
        }
    }

    #[inline]
    pub(crate) fn is_mapped(&self) -> bool {
        matches!(self, Self::Mapped { .. })
    }

    #[inline]
    pub(crate) fn clear(&mut self) {
        self.truncate(0);
    }

    #[inline]
    pub(crate) fn truncate(&mut self, new_len: usize) {
        match self {
            Self::Heap(v) => v.truncate(new_len),
            Self::Mapped { len, .. } => {
                if new_len < *len {
                    *len = new_len;
                }
            }
        }
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        match self {
            Self::Heap(v) => v.capacity(),
            Self::Mapped { cap, .. } => *cap,
        }
    }

    #[inline]
    pub(crate) unsafe fn set_len(&mut self, new_len: usize) {
        match self {
            // SAFETY: caller guarantees `new_len <= capacity()` and initialized bytes.
            Self::Heap(v) => unsafe { v.set_len(new_len) },
            Self::Mapped { cap, len, .. } => {
                debug_assert!(new_len <= *cap);
                *len = new_len;
            }
        }
    }

    #[inline]
    pub(crate) fn copy_within(&mut self, src: core::ops::RangeFrom<usize>, dest: usize) {
        match self {
            Self::Heap(v) => v.copy_within(src, dest),
            Self::Mapped { ptr, len, .. } => {
                assert!(src.start <= *len);
                let count = *len - src.start;
                assert!(dest + count <= *len);
                // SAFETY: `src.start + count == *len` and `dest + count <= *len` within mapping.
                unsafe {
                    core::ptr::copy(ptr.add(src.start), ptr.add(dest), count);
                }
            }
        }
    }
}

impl core::ops::Deref for BatchBuffer {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match self {
            Self::Heap(v) => v,
            Self::Mapped { ptr, len, .. } => unsafe { core::slice::from_raw_parts(*ptr, *len) },
        }
    }
}

impl core::ops::DerefMut for BatchBuffer {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Heap(v) => v,
            Self::Mapped { ptr, len, .. } => unsafe {
                core::slice::from_raw_parts_mut(*ptr, *len)
            },
        }
    }
}

pub(crate) struct TxStaging {
    pub(crate) records: BatchBuffer,
    pub(crate) frames: usize,
    pub(crate) generation: u64,
    pub(crate) blocked: bool,
}

impl TxStaging {
    pub(crate) fn new(generation: u64) -> Self {
        Self {
            records: BatchBuffer::new_heap(NET_BROKER_BATCH_BUFFER_BYTES, 0),
            frames: 0,
            generation,
            blocked: false,
        }
    }

    pub(crate) fn new_mapped(
        generation: u64,
        ptr: *mut u8,
        backing: Arc<dyn core::any::Any + Send + Sync>,
    ) -> Self {
        Self {
            records: BatchBuffer::new_mapped(ptr, NET_BROKER_BATCH_BUFFER_BYTES, 0, backing),
            frames: 0,
            generation,
            blocked: false,
        }
    }

    fn clear(&mut self) {
        self.records.clear();
        self.frames = 0;
        self.blocked = false;
    }

    fn retire_stale(&mut self, generation: u64) {
        if self.generation != generation {
            self.clear();
            self.generation = generation;
        }
    }

    /// `Some(0)` means backpressure; `None` is a permanent refusal, which
    /// cannot be resolved by waiting for cursor movement.
    pub(crate) fn flush(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) {
        self.retire_stale(generation);
        if self.frames == 0 { return; }
        match submit(&self.records, self.frames) {
            Some(accepted) if accepted < self.frames => {
                if accepted != 0 {
                    let mut offset = 0;
                    for _ in 0..accepted {
                        offset = net_broker_batch_frame(&self.records, offset).unwrap().1;
                    }
                    self.records.copy_within(offset.., 0);
                    self.records.truncate(self.records.len() - offset);
                    self.frames -= accepted;
                }
                self.blocked = true;
            }
            _ => self.clear(),
        }
    }

    pub(crate) fn offer(&mut self, generation: u64, submit: impl FnOnce(&[u8], usize) -> Option<usize>) -> bool {
        self.retire_stale(generation);
        if self.blocked { return false; }
        if self.frames == NET_BROKER_BATCH_MAX_FRAMES { self.flush(generation, submit); }
        !self.blocked
    }

    /// `build` reflects a loopback frame in-process by returning `false` for
    /// retention. The same reserved staging slot is used for that scratch.
    pub(crate) fn stage<R>(&mut self, len: usize, build: impl FnOnce(&mut [u8]) -> (R, bool)) -> R {
        assert!(!self.blocked && self.frames < NET_BROKER_BATCH_MAX_FRAMES);
        let start = self.records.len();
        let body = start + NET_BROKER_BATCH_RECORD_HEADER;
        let end = start + net_broker_batch_record_len(len);
        assert!(end <= NET_BROKER_BATCH_BUFFER_BYTES && end <= self.records.capacity());
        // `new()` initialized the whole backing allocation; set length directly so
        // staging does not re-zero the full frame body before `build` writes it,
        // and explicitly clear only the header + 0..3 trailing alignment pad bytes.
        // SAFETY: `end <= self.records.capacity()` and all bytes in `0..capacity`
        // were initialized to 0 in `new()` and never uninitialized since `u8` has no drop.
        unsafe { self.records.set_len(end); }
        self.records[start..body].copy_from_slice(&(len as u32).to_le_bytes());
        self.records[body + len..end].fill(0);
        let (result, retain) = build(&mut self.records[body..body + len]);
        if retain { self.frames += 1; } else { self.records.truncate(start); }
        result
    }
}
