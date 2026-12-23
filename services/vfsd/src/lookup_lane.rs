//! Bounded speculative work, with reply and publication on the receive owner.
//!
//! Unlike fsync, these requests may carry task-pinned rendezvous replies.
//! Workers get only an immutable lookup. The receiver retains the one-shot
//! capability and uses a notifiable receive while it has unfinished turns.
//! Publication precedes notification; the owner drains before each wait, so
//! coalescing and notification racing with the wait cannot strand a turn.

use alloc::{sync::Arc, vec::Vec};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, Ordering};
use rustos_svc_runtime::ipc;
use rustos_user_abi::syscall::{
    IpcRecvWithSenderArgs, VfsIpcRequest, SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
    VFS_IPC_OP_OPENAT,
};
use vfsd::lookup::{candidate, Lookup, MountStamp, Prepared};
use vfsd::reply_lane::ReplyLane;

use super::lane_threads::LaneThreads;
use super::storage_owner::{lock_vfs_storage, VfsStorage};
use super::{control_profile, early_system, futex_park, snapshot_worker, VfsRecvBuffer, VfsState};

const SLOTS: usize = 8;
static THREADS: LaneThreads<2> = LaneThreads::new();
// A successful clone alone does not prove that any worker survived demotion.
static RUNNING: AtomicBool = AtomicBool::new(false);
static QUEUE: ReplyLane<Work, (), SLOTS> = ReplyLane::new();

struct Work {
    endpoint: u64,
    lookup: Arc<Lookup>,
}

struct Pending {
    reply_cap: u64,
    lookup: Arc<Lookup>,
    turn: Option<control_profile::Turn>,
}

#[derive(Default)]
pub(super) struct Owner {
    pending: Vec<Pending>,
}

impl VfsStorage {
    pub(super) fn lookup_stamp(&self) -> MountStamp {
        MountStamp {
            generation: self.mount_generation,
            epoch: self.dvm_storage_epoch,
            proof: self.dvm_cache_proof,
        }
    }
}

pub(super) fn ensure_started() -> Result<(), i64> {
    THREADS.ensure_started(entry)
}

impl Owner {
    pub(super) fn active(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Called only after the sender and flags were authenticated. Refusal,
    /// including startup or queue saturation, leaves the normal turn intact.
    pub(super) fn submit(
        &mut self,
        state: &VfsState,
        endpoint: u64,
        reply_cap: u64,
        request: &VfsIpcRequest,
        turn: &mut Option<control_profile::Turn>,
    ) -> bool {
        let Some(candidate) = candidate(request) else {
            return false;
        };
        if self.pending.len() == SLOTS
            || state.request_refusal(request).is_some()
            || (request.op == VFS_IPC_OP_OPENAT
                && (!state.delegated || state.handles.contains_key(&request.arg3)))
        {
            return false;
        }
        let plan = {
            let storage = lock_vfs_storage();
            if !storage.tmpfs_ready {
                return false;
            }
            candidate.admit(&storage.mounts, storage.lookup_stamp())
        };
        let Some(plan) = plan else {
            return false;
        };
        // ORDERING: Relaxed is a readiness hint only. A stale false runs the
        // request inline; ReplyLane owns all publication and wake ordering.
        if ensure_started().is_err() || !RUNNING.load(Ordering::Relaxed) {
            return false;
        }
        let lookup = Arc::new(plan);
        let Ok(signal) = QUEUE.submit(Work {
            endpoint,
            lookup: lookup.clone(),
        }) else {
            return false;
        };
        self.pending.push(Pending {
            reply_cap,
            lookup,
            turn: turn.take(),
        });
        futex_park::futex_wake(signal, 1);
        true
    }

    /// Retire each ready turn once. If the next request addresses a pending
    /// OPEN, the original request runs inline rather than letting a timeout
    /// CLOSE overtake it. The abandoned worker has no publication authority.
    pub(super) fn drain(&mut self, state: &mut VfsState, next: Option<&VfsIpcRequest>) {
        let mut index = 0;
        while index < self.pending.len() {
            let lookup = &self.pending[index].lookup;
            let prepared = lookup.take_ready().or_else(|| {
                next.filter(|r| lookup.conflicts(r))
                    .map(|_| Prepared::ResolveInline)
            });
            if let Some(prepared) = prepared {
                self.pending.swap_remove(index).finish(state, prepared);
            } else {
                index += 1;
            }
        }
    }
}

impl Pending {
    fn finish(self, state: &mut VfsState, prepared: Prepared) {
        let request = self.lookup.request();
        let slot = super::reset_vfs_response_slot(request.op, request.wants_exact_control_reply());
        // SAFETY: only the receive owner calls finish, outside any other use
        // of the static reply slot. It sends this reply before resetting it.
        let response = unsafe { &mut *slot };
        if !state.finish_lookup(&self.lookup, prepared, response) {
            state.handle_vfs_request(request, None, response);
        }
        let len = super::vfs_reply_len(request, response);
        let start = self.turn.as_ref().map(|_| super::monotonic_nanos());
        // SAFETY: this consumes the pending turn's unique capability on the
        // same task that received it. A cancelled reply is never retried.
        let status = unsafe { ipc::reply(self.reply_cap, slot.cast(), len) };
        if let Some((turn, start)) = self.turn.zip(start) {
            turn.finish(start, status);
        }
        if let ipc::ReplyOutcome::Refused(_) = ipc::classify_reply_result(status) {
            ipc::debug_line("vfsd: lookup reply refused");
        }
    }
}

extern "C" fn entry() -> ! {
    snapshot_worker::demote_current_thread_or_exit("lookup-worker");
    // ORDERING: Relaxed; workers never exit the following loop, and this
    // flag does not publish anything about a request.
    RUNNING.store(true, Ordering::Relaxed);
    loop {
        let Some(claim) = QUEUE.claim_or_wait(|word, seen| {
            futex_park::futex_wait(word, seen, futex_park::PARK_BACKSTOP_NS)
        }) else {
            continue;
        };
        claim.job.lookup.run(early_system::file_len);
        if ipc::notify_endpoint(claim.job.endpoint) < 0 {
            ipc::debug_line("vfsd: lookup notification refused; bounded receive will recheck");
        }
    }
}

pub(super) fn receive_notifiable(
    endpoint: u64,
    request: &mut MaybeUninit<VfsRecvBuffer>,
    reply_cap: &mut u64,
    sender_pid: &mut u64,
    sender_tid: &mut u64,
) -> i64 {
    let args = IpcRecvWithSenderArgs {
        endpoint,
        request_capacity: super::VFS_RECV_BYTES as u64,
        request_ptr: request.as_mut_ptr() as u64,
        reply_cap_ptr: reply_cap as *mut u64 as u64,
        sender_pid_ptr: sender_pid as *mut u64 as u64,
        sender_tid_ptr: sender_tid as *mut u64 as u64,
    };
    // timing(park): notify ends the wait; the futex backstop also bounds a failed endpoint notify.
    let backstop_ms = (futex_park::PARK_BACKSTOP_NS / 1_000_000) as u64;
    // SAFETY: the argument block and disjoint receive outputs live for the call.
    unsafe {
        rustos_svc_runtime::syscall::syscall2(
            SYS_RUSTOS_IPC_RECV_WITH_SENDER_BOUNDED,
            &args as *const _ as u64,
            backstop_ms,
        )
    }
}

impl VfsState {
    /// False means no effect was published: run the full original resolver.
    /// Keep the same storage observation through the delegated table commit
    /// (a local kernel operation, never rootd IPC). No worker owns a cursor,
    /// performs billing, changes watches, or publishes a cache entry.
    fn finish_lookup(
        &mut self,
        lookup: &Lookup,
        prepared: Prepared,
        response: &mut super::VfsIpcResponse,
    ) -> bool {
        use super::state_storage::OpenInotifyContext;
        use super::{Metadata, RemoteKind};
        use rustos_user_abi::syscall::{VFS_IPC_OP_ACCESS, VFS_IPC_OP_STATX};

        let request = lookup.request();
        let path = lookup.path();
        let opening = request.op == VFS_IPC_OP_OPENAT;
        if matches!(prepared, Prepared::ResolveInline)
            || (opening && (!self.delegated || self.handles.contains_key(&request.arg3)))
        {
            return false;
        }
        let mut storage = lock_vfs_storage();
        if !lookup.current(&storage.mounts, storage.lookup_stamp()) {
            return false;
        }
        // A same-generation provider replacement may be visible to the
        // local proof broker before the volume watcher sees its notification.
        if storage.dvm_cache_proof.is_some_and(|proof| {
            super::block::query_cache_proof(storage.dvm_storage_epoch) != Ok(proof)
        }) {
            response.status = super::EAGAIN;
            return true;
        }
        let Ok(resolved) = storage.resolve_cold_library_mount(path) else {
            return false;
        };
        if storage
            .open_nodes
            .get(&resolved.key)
            .is_some_and(|node| node.pending_unlink)
        {
            return false;
        }
        let mut boot_len = None;
        let mut inotify = None;
        let metadata = match prepared {
            Prepared::ResolveInline => return false,
            Prepared::Error(errno) => {
                // A definitive miss on this immutable root is cacheable,
                // unlike a failed broker call or a retired mount.
                if !opening && vfsd::cacheable_metadata_errno(errno) {
                    response.reply_flags |= rustos_user_abi::syscall::VFS_REPLY_FLAG_PATH_CACHEABLE;
                }
                response.status = errno;
                return true;
            }
            Prepared::BootFile(len) => {
                // The boot overlay has no FAT watch identity.
                if opening
                    && (self.inotify.total_watch_count() > 0 || self.win32_dir_watches.has_any())
                {
                    return false;
                }
                boot_len = Some(len);
                Metadata::plain(RemoteKind::File, len, super::path_inode(path.as_bytes()))
            }
            Prepared::Mounted { metadata, parent } => {
                let kind = RemoteKind::from_fs(metadata.kind);
                inotify = Some(OpenInotifyContext {
                    created: false,
                    mount_id: resolved.mount_id,
                    mount_generation: storage.mount_generation,
                    node: metadata.node_id,
                    parent_node: parent,
                    is_dir: kind == RemoteKind::Directory,
                });
                Metadata::mounted(
                    kind,
                    metadata.len,
                    vfsd::path::path_inode_for_policy(path.as_bytes(), resolved.caps.case_policy),
                    resolved.is_immutable,
                    metadata.mtime,
                )
            }
        };
        if opening {
            let mount_id = if boot_len.is_some() {
                0
            } else {
                resolved.mount_id
            };
            let result = self
                .publish_open_handle_inner(
                    request,
                    request.arg3,
                    path,
                    request.arg0,
                    metadata,
                    (mount_id, 0),
                    false,
                    false,
                    Some(&resolved),
                    Some(&mut storage),
                )
                .map(|id| (id, boot_len, inotify, Some(false)));
            drop(storage);
            self.finish_open(request, path, response, false, result);
        } else {
            drop(storage);
            if request.op == VFS_IPC_OP_ACCESS {
                self.finish_path_access(request, response, path, Ok(metadata));
            } else {
                self.finish_path_stat(
                    response,
                    request.op == VFS_IPC_OP_STATX,
                    request.arg2 == 1,
                    true,
                    Ok(metadata),
                );
            }
        }
        true
    }
}
