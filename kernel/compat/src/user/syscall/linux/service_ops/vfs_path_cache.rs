//! Ring 0 cache of `vfsd` path-metadata replies.
//!
//! - **Owner:** `vfsd` marks a reply `VFS_REPLY_FLAG_PATH_CACHEABLE` when it
//!   depends only on the request fields keyed here; this module stores the
//!   exact reply frame and never interprets it.
//! - **Validity:** an entry is returned only for the same
//!   [`RemoteVfsAttrStamp`](multitask::RemoteVfsAttrStamp) it was fetched
//!   under, so any VFS mutation or provider restart since misses it.
//! - **Shape:** a fixed direct-mapped table; a collision just replaces the
//!   older entry. One leaf lock, never held across IPC or user copy.

use alloc::vec::Vec;
use spin::Mutex;

use super::*;
use rustos_user_abi::syscall as abi;

const SLOTS: usize = 256;
/// Replies larger than this are not worth holding (stat/statx/short links).
const MAX_REPLY_BYTES: usize = abi::VFS_IPC_RESPONSE_HEADER_BYTES + 512;

struct Entry {
    stamp: multitask::RemoteVfsAttrStamp,
    key: Vec<u8>,
    reply: Vec<u8>,
}

static TABLE: Mutex<[Option<Entry>; SLOTS]> = Mutex::new([const { None }; SLOTS]);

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

/// Every request field a cacheable reply may depend on. Sender PID/TID,
/// session and operation ids are excluded: `vfsd` never marks a reply that
/// reads them.
pub(crate) fn key(request: &VfsIpcRequest) -> Vec<u8> {
    let path = &request.path[..(request.path_len as usize).min(request.path.len())];
    let payload =
        &request.payload[..(request.payload_len as usize).min(request.payload.len())];
    let mut key = Vec::with_capacity(80 + path.len() + payload.len());
    key.extend_from_slice(&request.op.to_le_bytes());
    key.extend_from_slice(&request.flags.to_le_bytes());
    for word in [request.dirfd, request.remote_id, request.arg0, request.arg1, request.arg2, request.arg3] {
        key.extend_from_slice(&word.to_le_bytes());
    }
    for id in [request.uid, request.gid, request.euid, request.egid] {
        key.extend_from_slice(&id.to_le_bytes());
    }
    key.extend_from_slice(&(path.len() as u32).to_le_bytes());
    key.extend_from_slice(path);
    key.extend_from_slice(payload);
    key
}

fn slot_of(key: &[u8]) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for &byte in key {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    (hash as usize) % SLOTS
}

pub(crate) fn lookup(stamp: multitask::RemoteVfsAttrStamp, key: &[u8]) -> Option<Vec<u8>> {
    let table = TABLE.lock();
    match &table[slot_of(key)] {
        Some(entry) if entry.stamp == stamp && entry.key == key => Some(entry.reply.clone()),
        _ => None,
    }
}

pub(crate) fn store(stamp: multitask::RemoteVfsAttrStamp, key: Vec<u8>, reply: Vec<u8>) {
    if reply.len() > MAX_REPLY_BYTES {
        return;
    }
    let slot = slot_of(&key);
    // Built outside the lock; the replaced entry is freed after it.
    let previous = TABLE.lock()[slot].replace(Entry { stamp, key, reply });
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
        let original = key(&request);
        store(stamp(41), original.clone(), alloc::vec![1, 2, 3]);
        assert_eq!(lookup(stamp(41), &original), Some(alloc::vec![1, 2, 3]));
        assert_eq!(lookup(stamp(43), &original), None, "a mutation intervened");

        request.uid = 0;
        assert_ne!(key(&request), original, "credentials are keyed");
        request.uid = 1000;
        request.flags = 0x100;
        assert_ne!(key(&request), original, "flags are keyed");
        request.flags = 0;
        request.pid = 99;
        request.operation_lo = 5;
        assert_eq!(key(&request), original, "sender identity is not keyed");
    }

    #[test]
    fn oversized_replies_are_not_held() {
        let key = alloc::vec![9; 16];
        store(stamp(5), key.clone(), alloc::vec![0; MAX_REPLY_BYTES + 1]);
        assert_eq!(lookup(stamp(5), &key), None);
    }
}
