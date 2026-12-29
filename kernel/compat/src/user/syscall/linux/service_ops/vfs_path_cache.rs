//! Ring 0 cache of `vfsd` path-metadata replies.
//!
//! - **Owner:** `vfsd` marks a reply `VFS_REPLY_FLAG_PATH_CACHEABLE` when it
//!   depends only on the request fields keyed here; this module stores the
//!   decoded reply (inline for errno/stat/statx/access/statfs/short links, or
//!   the raw frame for larger payloads).
//! - **Validity:** an entry is returned only for the same
//!   [`RemoteVfsAttrStamp`](multitask::RemoteVfsAttrStamp) it was fetched
//!   under, so any VFS mutation or provider restart since misses it.
//! - **Shape:** 16 sharded, 16-set, 2-way associative table (512 entries);
//!   each shard has its own leaf lock, never held across IPC or user copy.

use alloc::sync::Arc;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};

use super::*;
use rustos_user_abi::syscall as abi;

const SHARDS: usize = 16;
const SETS_PER_SHARD: usize = 16;
const WAYS: usize = 2;
const _: () = assert!(SHARDS.is_power_of_two() && SETS_PER_SHARD.is_power_of_two());

/// Covers `LINUX_STAT_SIZE` (144), `LINUX_STATX_SIZE` (256), `VfsStatFsWire`
/// (120), `ACCESS` (0), and short `READLINKAT` targets without heap cloning.
pub(crate) const INLINE_REPLY_BYTES: usize = 256;
/// Replies larger than this are not worth holding (stat/statx/short links).
const MAX_REPLY_BYTES: usize = abi::VFS_IPC_RESPONSE_HEADER_BYTES + 512;
/// Fixed-width prefix of the canonical encoded lookup key.
const KEY_HEADER_BYTES: usize = 2 + 4 + 6 * 8 + 4 * 4 + 4;

pub(crate) enum CachedReply {
    Errno(i32),
    Inline {
        len: u16,
        aux: u64,
        value: u64,
        bytes: [u8; INLINE_REPLY_BYTES],
    },
    Heap(Arc<[u8]>),
}

impl CachedReply {
    pub(crate) fn from_response(response: &VfsServiceResponse) -> Option<Self> {
        let raw_len = response.payload.raw().len();
        if raw_len > MAX_REPLY_BYTES {
            return None;
        }
        if response.status != 0
            && response.payload_len == 0
            && response.aux == 0
            && response.value == 0
            && response.remote_id == 0
            && response.handle_kind == 0
        {
            return Some(Self::Errno(response.status));
        }
        let len = response.payload_len as usize;
        if response.status == 0
            && len <= INLINE_REPLY_BYTES
            && response.remote_id == 0
            && response.handle_kind == 0
            && len <= response.payload.len()
        {
            let mut bytes = [0_u8; INLINE_REPLY_BYTES];
            bytes[..len].copy_from_slice(&response.payload[..len]);
            return Some(Self::Inline {
                len: len as u16,
                aux: response.aux,
                value: response.value,
                bytes,
            });
        }
        Some(Self::Heap(Arc::from(response.payload.raw())))
    }
}

/// Borrowed hit copied out under the shard lock so callers never hold a lock
/// across user copies or decoding.
pub(crate) enum LookupHit {
    Errno(i32),
    Inline { len: u16, aux: u64, value: u64 },
    Heap(Arc<[u8]>),
}

/// Every request field a cacheable reply may depend on. Sender PID/TID,
/// session and operation ids are excluded: `vfsd` never marks a reply that
/// reads them.
#[derive(Clone, Copy)]
pub(crate) struct KeyRef<'a> {
    pub op: u16,
    pub flags: u32,
    pub dirfd: u64,
    pub remote_id: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub uid: u32,
    pub gid: u32,
    pub euid: u32,
    pub egid: u32,
    pub path: &'a [u8],
    pub payload: &'a [u8],
}

impl<'a> KeyRef<'a> {
    pub(crate) fn from_request(request: &'a VfsIpcRequest) -> Self {
        let path_len = (request.path_len as usize).min(request.path.len());
        let payload_len = (request.payload_len as usize).min(request.payload.len());
        Self {
            op: request.op,
            flags: request.flags,
            dirfd: request.dirfd,
            remote_id: request.remote_id,
            arg0: request.arg0,
            arg1: request.arg1,
            arg2: request.arg2,
            arg3: request.arg3,
            uid: request.uid,
            gid: request.gid,
            euid: request.euid,
            egid: request.egid,
            path: &request.path[..path_len],
            payload: &request.payload[..payload_len],
        }
    }

    fn header_bytes(&self) -> [u8; KEY_HEADER_BYTES] {
        let mut header = [0_u8; KEY_HEADER_BYTES];
        let mut off = 0;
        let mut push = |bytes: &[u8]| {
            header[off..off + bytes.len()].copy_from_slice(bytes);
            off += bytes.len();
        };
        push(&self.op.to_le_bytes());
        push(&self.flags.to_le_bytes());
        for word in [self.dirfd, self.remote_id, self.arg0, self.arg1, self.arg2, self.arg3] {
            push(&word.to_le_bytes());
        }
        for id in [self.uid, self.gid, self.euid, self.egid] {
            push(&id.to_le_bytes());
        }
        push(&(self.path.len() as u32).to_le_bytes());
        debug_assert_eq!(off, KEY_HEADER_BYTES);
        header
    }

    fn hash(&self) -> u64 {
        let header = self.header_bytes();
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for slice in [header.as_slice(), self.path, self.payload] {
            hash = fnv1a_update(hash, slice);
        }
        mix_hash(hash)
    }

    fn matches(&self, stored: &[u8]) -> bool {
        let Some(expected_len) = KEY_HEADER_BYTES
            .checked_add(self.path.len())
            .and_then(|n| n.checked_add(self.payload.len()))
        else {
            return false;
        };
        if stored.len() != expected_len {
            return false;
        }
        let header = self.header_bytes();
        let path_end = KEY_HEADER_BYTES + self.path.len();
        stored[..KEY_HEADER_BYTES] == header
            && stored[KEY_HEADER_BYTES..path_end] == *self.path
            && stored[path_end..] == *self.payload
    }

    pub(crate) fn to_vec(&self) -> Vec<u8> {
        let header = self.header_bytes();
        let mut key = Vec::with_capacity(KEY_HEADER_BYTES + self.path.len() + self.payload.len());
        key.extend_from_slice(&header);
        key.extend_from_slice(self.path);
        key.extend_from_slice(self.payload);
        key
    }
}

struct Entry {
    hash: u64,
    stamp: multitask::RemoteVfsAttrStamp,
    key: Vec<u8>,
    reply: CachedReply,
}

struct Shard {
    sets: [[Option<Entry>; WAYS]; SETS_PER_SHARD],
    next_victim: [u8; SETS_PER_SHARD],
}

impl Shard {
    const fn new() -> Self {
        Self {
            sets: [const { [const { None }; WAYS] }; SETS_PER_SHARD],
            next_victim: [0; SETS_PER_SHARD],
        }
    }
}

static TABLE: [TrackedSpinLock<Shard, { LockClass::CompatVfsPathCache as u8 }>; SHARDS] =
    [const { TrackedSpinLock::new(Shard::new()) }; SHARDS];

pub(crate) fn op_is_path_query(op: u16) -> bool {
    matches!(
        op,
        abi::VFS_IPC_OP_STATX
            | abi::VFS_IPC_OP_NEWFSTATAT
            | abi::VFS_IPC_OP_ACCESS
            | abi::VFS_IPC_OP_READLINKAT
            | abi::VFS_IPC_OP_STATFS
    )
}

#[inline]
fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    hash
}

#[inline]
fn mix_hash(mut hash: u64) -> u64 {
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash
}

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    mix_hash(fnv1a_update(0xcbf2_9ce4_8422_2325_u64, bytes))
}

#[inline]
fn shard_and_set(hash: u64) -> (usize, usize) {
    let shard = (hash as usize) & (SHARDS - 1);
    let set = ((hash >> 4) as usize) & (SETS_PER_SHARD - 1);
    (shard, set)
}

pub(crate) fn lookup_into(
    stamp: multitask::RemoteVfsAttrStamp,
    key: KeyRef<'_>,
    out: &mut [u8; INLINE_REPLY_BYTES],
) -> Option<LookupHit> {
    let hash = key.hash();
    let (shard_idx, set_idx) = shard_and_set(hash);
    let shard = TABLE[shard_idx].lock();
    for slot in &shard.sets[set_idx] {
        let Some(entry) = slot else { continue };
        if entry.hash == hash && entry.stamp == stamp && key.matches(&entry.key) {
            return Some(match &entry.reply {
                CachedReply::Errno(status) => LookupHit::Errno(*status),
                CachedReply::Inline { len, aux, value, bytes } => {
                    let n = usize::from(*len).min(INLINE_REPLY_BYTES);
                    out[..n].copy_from_slice(&bytes[..n]);
                    LookupHit::Inline { len: n as u16, aux: *aux, value: *value }
                }
                CachedReply::Heap(raw) => LookupHit::Heap(Arc::clone(raw)),
            });
        }
    }
    None
}

pub(crate) fn store(stamp: multitask::RemoteVfsAttrStamp, key: Vec<u8>, reply: CachedReply) {
    if let CachedReply::Heap(raw) = &reply
        && raw.len() > MAX_REPLY_BYTES
    {
        return;
    }
    let hash = hash_bytes(&key);
    let (shard_idx, set_idx) = shard_and_set(hash);
    let incoming = Entry { hash, stamp, key, reply };
    // Built outside the lock; the replaced entry is freed after it.
    let previous = {
        let mut shard = TABLE[shard_idx].lock();
        let target = if let Some(idx) = shard.sets[set_idx].iter().position(|slot| {
            slot.as_ref().is_some_and(|entry| entry.hash == hash && entry.key == incoming.key)
        }) {
            idx
        } else if let Some(idx) = shard.sets[set_idx].iter().position(Option::is_none) {
            idx
        } else {
            let victim = usize::from(shard.next_victim[set_idx]) % WAYS;
            shard.next_victim[set_idx] ^= 1;
            victim
        };
        shard.sets[set_idx][target].replace(incoming)
    };
    drop(previous);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(generation: u64) -> multitask::RemoteVfsAttrStamp {
        multitask::RemoteVfsAttrStamp { generation, scope_generation: generation, provider_epoch: 7 }
    }

    #[test]
    fn a_hit_needs_the_same_stamp_and_every_keyed_field() {
        let mut request = VfsIpcRequest::default();
        request.op = abi::VFS_IPC_OP_NEWFSTATAT;
        request.path[..9].copy_from_slice(b"/cache/me");
        request.path_len = 9;
        request.uid = 1000;
        let borrowed = KeyRef::from_request(&request);
        let original = borrowed.to_vec();
        assert_eq!(hash_bytes(&original), borrowed.hash());
        let mut buf = [0_u8; INLINE_REPLY_BYTES];

        store(stamp(41), original.clone(), CachedReply::Errno(-2));
        assert!(matches!(lookup_into(stamp(41), borrowed, &mut buf), Some(LookupHit::Errno(-2))));
        assert!(lookup_into(stamp(43), borrowed, &mut buf).is_none(), "a mutation intervened");

        let mut bytes = [0_u8; INLINE_REPLY_BYTES];
        bytes[..3].copy_from_slice(&[1, 2, 3]);
        store(
            stamp(42),
            original.clone(),
            CachedReply::Inline { len: 3, aux: 11, value: 22, bytes },
        );
        match lookup_into(stamp(42), borrowed, &mut buf) {
            Some(LookupHit::Inline { len: 3, aux: 11, value: 22 }) => assert_eq!(&buf[..3], &[1, 2, 3]),
            _ => panic!("expected inline hit"),
        }

        request.uid = 0;
        assert_ne!(KeyRef::from_request(&request).to_vec(), original, "credentials are keyed");
        request.uid = 1000;
        request.flags = 0x100;
        assert_ne!(KeyRef::from_request(&request).to_vec(), original, "flags are keyed");
        request.flags = 0;
        request.pid = 99;
        request.operation_lo = 5;
        assert_eq!(KeyRef::from_request(&request).to_vec(), original, "sender identity is not keyed");
    }

    #[test]
    fn oversized_replies_are_not_held() {
        let mut req = VfsIpcRequest::default();
        req.op = abi::VFS_IPC_OP_READLINKAT;
        req.path[..4].copy_from_slice(b"/big");
        req.path_len = 4;
        let borrowed = KeyRef::from_request(&req);
        store(stamp(5), borrowed.to_vec(), CachedReply::Heap(Arc::from(alloc::vec![0; MAX_REPLY_BYTES + 1])));
        let mut buf = [0_u8; INLINE_REPLY_BYTES];
        assert!(lookup_into(stamp(5), borrowed, &mut buf).is_none());
    }

    #[test]
    fn two_way_set_retains_two_colliding_keys() {
        let mut first = VfsIpcRequest::default();
        first.op = abi::VFS_IPC_OP_ACCESS;
        first.path[..10].copy_from_slice(b"/collide/0");
        first.path_len = 10;
        let target = shard_and_set(KeyRef::from_request(&first).hash());
        let mut second = first;
        let mut found = false;
        for i in 1..10_000_u32 {
            let text = alloc::format!("/collide/{i}");
            second.path[..text.len()].copy_from_slice(text.as_bytes());
            second.path_len = text.len() as u32;
            if shard_and_set(KeyRef::from_request(&second).hash()) == target {
                found = true;
                break;
            }
        }
        assert!(found);
        let k1 = KeyRef::from_request(&first);
        let k2 = KeyRef::from_request(&second);
        store(stamp(9), k1.to_vec(), CachedReply::Errno(-2));
        store(stamp(9), k2.to_vec(), CachedReply::Errno(-13));
        let mut buf = [0_u8; INLINE_REPLY_BYTES];
        assert!(matches!(lookup_into(stamp(9), k1, &mut buf), Some(LookupHit::Errno(-2))));
        assert!(matches!(lookup_into(stamp(9), k2, &mut buf), Some(LookupHit::Errno(-13))));
    }
}
