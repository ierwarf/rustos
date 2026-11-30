//! Lock-free reply metadata used only to choose the authoritative lock order.

use super::reply_mirror::ReplyMirror;
use super::{MAX_REPLY_OBJECTS, REPLIES, ReplyObject, slab};

/// Exact reply-slot handle owner and publication state mirrors, indexed by the
/// reply slot. `insert_reply_object` clears the ready word and publishes the
/// owner handle before the request enters the endpoint queue; reply, error and
/// cancel set the ready word (`Release`) before dropping locks, so
/// `take_endpoint_response_for_wait` observes known-pending live replies in
/// ~10 cycles without double-slab locks. Any stale handle or published/terminal
/// reply misses this fast check cleanly and takes the authoritative
/// `ENDPOINT_MESSAGES` -> `REPLIES` lock path. The mirror is advisory: a stale
/// handle may observe a later generation's message id, so consumers still
/// validate the full handle and message id under `REPLIES`.
static REPLY_MIRROR: ReplyMirror<MAX_REPLY_OBJECTS> = ReplyMirror::new();

pub(super) fn insert_reply_object(reply_object: ReplyObject) -> Result<u64, ReplyObject> {
    let message_id = reply_object.message_id;
    // A synchronous caller has at most one outstanding fast call. Prefer its
    // stable slot instead of rotating through the reply pool and writing the
    // shared allocation cursor on every round trip. The hint is not authority:
    // collisions and exhausted generations retain the bounded full-pool scan.
    let hint = reply_object
        .fast_frame
        .as_ref()
        .map(|frame| frame.caller_task_id);
    let reply_id = match hint {
        Some(hint) => REPLIES.insert_with_hint(reply_object, hint)?,
        None => REPLIES.insert(reply_object)?,
    };
    if let Some(index) = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id) {
        REPLY_MIRROR.insert(index, reply_id, message_id);
    }
    Ok(reply_id)
}

/// Publishes a fast-call reply object (message id 0) built inside its slot, so
/// the ~600-byte frame is written once. `None` means the pool is full.
pub(super) fn insert_fast_reply_object(
    caller_task_id: u64, build: impl FnOnce() -> ReplyObject,
) -> Option<u64> {
    let reply_id = REPLIES.insert_with_hint_built(caller_task_id, build)?;
    if let Some(index) = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id) {
        REPLY_MIRROR.insert(index, reply_id, 0);
    }
    Some(reply_id)
}

#[inline]
pub(super) fn note_reply_published(reply_id: u64) {
    if let Some(index) = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id) {
        REPLY_MIRROR.note_published(index, reply_id);
    }
}

#[inline]
pub(super) fn clear_reply_publication(reply_id: u64) {
    if let Some(index) = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id) {
        REPLY_MIRROR.clear(index, reply_id);
    }
}

#[inline]
pub(super) fn reply_is_known_pending(reply_id: u64) -> bool {
    let Some(index) = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id) else {
        return false;
    };
    REPLY_MIRROR.is_known_pending(index, reply_id)
}

#[inline]
pub(super) fn published_reply_message_id(reply_id: u64) -> Option<u64> {
    let index = slab::slot_index::<MAX_REPLY_OBJECTS>(reply_id)?;
    REPLY_MIRROR.published_message_id(index)
}
