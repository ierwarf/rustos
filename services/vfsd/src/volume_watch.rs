//! Boot-volume readiness: storaged subscription in, per-mount snapshot out.
//!
//! - **Owner:** one watcher thread owns reconciliation. The receive owner only
//!   enrols consumers (`enrol`) and reads the snapshot; a request-driven mount
//!   publishes through `note_lazy_mount`.
//! - **Boundary:** storaged's notification is a content-free latch on this
//!   thread's private endpoint (only storaged may notify it). The verdict is
//!   re-read through the authenticated storaged endpoint
//!   (`COMMERCIAL_MAX_STORAGED_OP_READINESS_WATCH`), and consumers are told by
//!   latch on their own endpoints and re-read the snapshot from vfsd.
//! - **Lifecycle:** observe `(generation, sequence)` -> on a changed sequence
//!   drop every volume-backed mount (new generation, revoke and same-generation
//!   recovery alike) -> mount the proven generation -> publish the verdict only
//!   if the mount was admitted against exactly that generation -> notify the
//!   enrolled consumers with no lock held.
//! - **Failure:** a failed reconcile is retried by backoff (an actual error);
//!   the park is otherwise bounded only by an audit that re-reads storaged. A
//!   storaged that has not registered yet is waited for in the kernel.

use alloc::format;
use core::sync::atomic::{AtomicBool, Ordering};

use rustos_svc_runtime::ipc;
use rustos_svc_runtime::retry_backoff::Backoff;
use rustos_user_abi::performance::IPC_BOOT_CONTROL_HARD_LIMIT_MS;
use rustos_user_abi::syscall::IPC_SERVICE_STORAGED;
use vfsd::mount_ready::{
    ready_flags, Board, MountEvidence, Observation, Published, Reconciler,
};
use vfsd::volume_watch_state::{StartAttempt, WatchLauncher};

use super::storage_owner::{lock_vfs_storage, VfsStorage};
use super::{block, debug_line};

/// Longest park: the bounded-receive ceiling shared with the other audited
/// notify watchers (initd's rootd watch uses the same 5 s).
// timing(park): liveness audit of the storaged readiness latch; a transition found only by the audit is a lost wake
const AUDIT_MS: u64 = 5_000;
// timing(backoff): retry spacing after a failed reconcile or storaged enrolment, doubling to the cap; the readiness wait itself is event-driven
const RETRY_INITIAL_MS: u64 = 50;
// timing(backoff): cap of the reconcile retry doubling above
const RETRY_CAP_MS: u64 = 1_000;
const WATCH_STACK_BYTES: usize = 64 * 1024;

static BOARD: rustos_svc_runtime::park_mutex::ParkMutex<Board> =
    rustos_svc_runtime::park_mutex::ParkMutex::new(Board::new());
static LAUNCHER: WatchLauncher = WatchLauncher::new();

#[cfg(not(test))]
static WATCH_STACK: rustos_svc_runtime::static_storage::ThreadStacks<1, WATCH_STACK_BYTES> =
    rustos_svc_runtime::static_storage::ThreadStacks::new();

/// Register a consumer's latch endpoint and sample the verdict in one step.
pub(crate) fn enrol(owner: vfsd::mount_ready::WatchOwner, pid: u64, endpoint: u64) -> Result<Published, i32> {
    BOARD.lock().enrol(owner, pid, endpoint)
}

fn evidence(storage: &VfsStorage, storaged_generation: u64) -> MountEvidence {
    MountEvidence {
        storaged_generation,
        mounted_epoch: storage.dvm_storage_epoch,
        root_mounted: storage.mounts.has_root(),
        data: storage.mounts.data_status(),
    }
}

/// Publish the verdict for `storage` under the storage owner. Returns whether
/// the verdict changed. Never signals: the caller does that with no lock held.
fn publish(storage: &VfsStorage, storaged_generation: u64) -> bool {
    let flags = ready_flags(evidence(storage, storaged_generation));
    BOARD.lock().publish(flags, storage.mount_generation)
}

/// A request-driven mount just admitted the volume against the provider
/// generation `storage.dvm_storage_epoch`, which storaged proved when it
/// answered the block-info call. A later transition notifies the watcher, which
/// reconciles and supersedes this verdict. The signal is a non-blocking latch
/// on this process's own endpoint, not a wait or an IPC.
pub(crate) fn note_lazy_mount(storage: &VfsStorage) {
    if publish(storage, storage.dvm_storage_epoch) {
        signal();
    }
}

fn signal() {
    if let Some(endpoint) = LAUNCHER.signal_endpoint() {
        let _ = ipc::notify_endpoint(endpoint);
    }
}

/// Start the watcher as soon as the kernel permits a thread. A bootstrap
/// service can run before procd plans thread creation, in which case `clone`
/// answers `ENOSYS`; this retries from the receive loop (one relaxed load once
/// started, one attempt per 32 calls until then) and never blocks.
pub(crate) fn ensure_started() {
    if let StartAttempt::Failed(errno) = LAUNCHER.ensure_started(create_watch_endpoint, |_| spawn_watcher()) {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            debug_line(&format!("vfsd: volume readiness watcher deferred errno={errno}"));
        }
    }
}

fn create_watch_endpoint() -> Result<u64, i64> {
    let endpoint = ipc::endpoint_create_with_limits(1, 0);
    if endpoint <= 0 {
        return Err(if endpoint < 0 { -endpoint } else { 22 });
    }
    let allowed = ipc::allow_notify_service(endpoint as u64, IPC_SERVICE_STORAGED);
    if allowed < 0 {
        return Err(-allowed);
    }
    Ok(endpoint as u64)
}

#[cfg(not(test))]
fn spawn_watcher() -> Result<(), i64> {
    WATCH_STACK.try_spawn_once(0, |stack_top| {
        super::snapshot_worker::spawn_thread_on_stack(stack_top, watch_entry)
    })
}

#[cfg(test)]
fn spawn_watcher() -> Result<(), i64> {
    Err(super::ENOSYS as i64)
}

#[cfg(not(test))]
extern "C" fn watch_entry() -> ! {
    run(LAUNCHER.watcher_endpoint())
}

// TEST-HARNESS: reachable only from the non-test watcher entry thread.
#[cfg_attr(test, allow(dead_code))]
fn run(endpoint: u64) -> ! {
    let mut reconciler = Reconciler::new();
    let mut retry = Backoff::new(RETRY_INITIAL_MS, RETRY_CAP_MS);
    let mut waited_for_storaged = false;
    loop {
        let mut failed = false;
        match block::readiness_watch(endpoint) {
            Ok((generation, sequence)) => {
                waited_for_storaged = false;
                let local = block::uses_local_cache_proof();
                let (generation, sequence) = if local && generation == 0 {
                    (0, 0)
                } else if local {
                    // The storaged process-local sequence can repeat on owner
                    // restart even at the same media generation. Kernel proof
                    // tokens never do. A missing proof admits no old mount.
                    match block::query_cache_proof(generation) {
                        Ok(proof) => (generation, proof),
                        Err(_) => (0, 0),
                    }
                } else { (generation, sequence) };
                match reconciler.observe(generation, sequence) {
                    Observation::Unchanged => {}
                    Observation::Reconcile { generation, first } => {
                        if !reconcile(generation, first, (local && sequence != 0).then_some(sequence)) {
                            reconciler.forget();
                            failed = true;
                        }
                    }
                }
            }
            Err(errno) if block::is_transient_storage_not_ready(errno) && !waited_for_storaged => {
                // Storaged has not published its endpoint (or is being
                // replaced): the kernel ends this wait on registration.
                waited_for_storaged = true;
                let _ = ipc::wait_any_service_endpoint(
                    IPC_SERVICE_STORAGED,
                    IPC_BOOT_CONTROL_HARD_LIMIT_MS,
                );
                continue;
            }
            Err(_) => failed = true,
        }
        fan_out();
        let timeout_ms = if failed {
            retry.next_delay_ms()
        } else {
            retry.reset();
            AUDIT_MS
        };
        ipc::park_on_notify(endpoint, timeout_ms);
    }
}

/// Notify every enrolled consumer of the epoch published since the last call.
/// No lock is held across the notify syscalls; a refused one forgets that
/// subscriber, whose audit re-enrols it.
// TEST-HARNESS: reachable only from the non-test watcher entry thread.
#[cfg_attr(test, allow(dead_code))]
fn fan_out() {
    let targets = BOARD.lock().take_targets();
    for endpoint in targets {
        if ipc::notify_endpoint(endpoint) < 0 {
            BOARD.lock().forget(endpoint);
        }
    }
}

/// Make vfsd's mounts match the provider generation storaged proves now.
/// Returns false when the result must be retried.
// TEST-HARNESS: reachable only from the non-test watcher entry thread.
#[cfg_attr(test, allow(dead_code))]
fn reconcile(generation: u64, first: bool, proof: Option<u64>) -> bool {
    // Check adoption briefly under `VFS_STORAGE`, then probe `BootBlockDevice::open_disk(0)`
    // (`storaged` INFO IPC) OUTSIDE `VFS_STORAGE` so the single vfsd receive thread
    // and detached workers never park behind block-info IPC during volume transitions.
    let adopt = {
        let storage = lock_vfs_storage();
        first
            && generation != 0
            && storage.dvm_storage_epoch == generation
            && storage.dvm_cache_proof == proof
            && storage.mounts.has_root()
    };
    let (preopened, preopened_extra) = if !adopt && generation != 0 {
        match crate::block::BootBlockDevice::open_disk(0) {
            Ok(dev) if dev.generation == generation && dev.mount_cache_proof == proof => {
                let mut extras = alloc::vec::Vec::new();
                for disk in 1..dev.disk_count {
                    extras.push((disk, crate::block::BootBlockDevice::open_disk(disk)));
                }
                (Some(dev), extras)
            }
            Ok(_) => return false,
            Err(errno) => {
                if !crate::block::is_transient_storage_not_ready(errno) {
                    debug_line(&format!(
                        "vfsd: volume unavailable stage=block-info errno={errno}"
                    ));
                }
                return false;
            }
        }
    } else {
        (None, alloc::vec::Vec::new())
    };
    let (ok, changed, published) = {
        let mut storage = lock_vfs_storage();
        let adopt_now = first
            && generation != 0
            && storage.dvm_storage_epoch == generation
            && storage.dvm_cache_proof == proof
            && storage.mounts.has_root();
        if !adopt_now {
            storage.invalidate_volume_mounts();
        }
        let mut ok = true;
        if generation != 0 {
            match storage.ensure_mounted_with_devices(preopened, preopened_extra) {
                Ok(()) if storage.dvm_storage_epoch == generation && storage.dvm_cache_proof == proof => {}
                Ok(()) => {
                    // The mount landed on a newer provider than the proof this
                    // pass observed; storaged's pending notification re-runs
                    // the reconcile against the newer proof.
                    storage.invalidate_volume_mounts();
                    ok = false;
                }
                Err(_) => ok = false,
            }
        }
        let changed = publish(&storage, generation);
        (ok, changed, BOARD.lock().snapshot())
    };
    if changed {
        debug_line(&format!(
            "vfsd: volume readiness epoch={} root_ready={} mount_generation={} storaged_generation={generation}",
            published.epoch,
            published.flags & rustos_user_abi::syscall::VFS_MOUNT_READY_ROOT != 0,
            published.mount_generation,
        ));
    }
    ok
}
