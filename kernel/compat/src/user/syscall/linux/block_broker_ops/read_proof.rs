//! Read-only storage proof tokens. Policy (including the barrier and deciding
//! when to quarantine) stays in storaged; the kernel binds claims to a real
//! service publication and the signed transport. No data capability is granted.

use super::*;
use rustos_user_abi::syscall::{IPC_SERVICE_STORAGED, IPC_SERVICE_VFSD};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Proof {
    epoch: u64,
    generation: u64,
    serial: u64,
}

struct State {
    ready: Option<Proof>,
    next: u64,
    quarantined_through: u64,
}

impl State {
    const fn new() -> Self { Self { ready: None, next: 1, quarantined_through: 0 } }

    fn publish(&mut self, epoch: u64, generation: u64) -> LinuxResult<u64> {
        if generation <= self.quarantined_through { return Err(LINUX_EIO); }
        let serial = self.next;
        // A positive syscall result can never alias a negative errno.
        self.next = serial.checked_add(1).filter(|n| *n <= i64::MAX as u64).ok_or(LINUX_EOVERFLOW)?;
        self.ready = Some(Proof { epoch, generation, serial });
        Ok(serial)
    }

    fn withdraw(&mut self, epoch: u64, generation: u64, quarantine: bool) {
        if quarantine { self.quarantined_through = self.quarantined_through.max(generation); }
        if self.ready.is_some_and(|p| p.epoch == epoch && p.generation <= generation) {
            self.ready = None;
        }
    }
}

static PROOF: spin::Mutex<State> = spin::Mutex::new(State::new());
static PROOF_FAST_SEQ: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LIVE_PROOF_EPOCH: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LIVE_PROOF_GENERATION: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static LIVE_PROOF_SERIAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(super) fn check(generation: u64) -> LinuxResult<u64> {
    let pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    if !ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_VFSD).is_some_and(|(owner, _)| owner == pid) {
        return Err(LINUX_EPERM);
    }
    let proof = (*PROOF.lock()).ready.ok_or(LINUX_EAGAIN)?;
    if proof.generation != generation { return Err(LINUX_ESTALE); }
    let (owner, epoch) = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_STORAGED).ok_or(LINUX_EAGAIN)?;
    if epoch != proof.epoch { return Err(LINUX_EAGAIN); }
    // Never hold the proof or service registry lock while inspecting the DVM.
    if block_api::dvm_info(0).map_err(dvm_error_to_linux_errno)?.generation != generation {
        return Err(LINUX_ESTALE);
    }
    ipc_ops::with_owned_service_lease(owner, IPC_SERVICE_STORAGED, |_, live_epoch| {
        if live_epoch == proof.epoch && PROOF.lock().ready == Some(proof) {
            Ok(proof.serial)
        } else {
            Err(LINUX_EAGAIN)
        }
    }).ok_or(LINUX_EAGAIN)?
}

pub(in crate::user::syscall::linux) fn verify_live_clean_cache(
    vfsd_epoch: u64,
    generation: u64,
    expected_serial: u64,
) -> bool {
    if vfsd_epoch == 0
        || generation == 0
        || expected_serial == 0
        || LIVE_PROOF_SERIAL.load(core::sync::atomic::Ordering::Acquire) != expected_serial
    {
        return false;
    }
    if !block_api::dvm_generation_is_live(generation) {
        return false;
    }
    ipc_ops::verify_two_service_publications_with(
        IPC_SERVICE_VFSD,
        vfsd_epoch,
        IPC_SERVICE_STORAGED,
        |_, epoch| {
            use core::sync::atomic::Ordering;
            let seq1 = PROOF_FAST_SEQ.load(Ordering::Acquire);
            if seq1 & 1 == 0 {
                let live_epoch = LIVE_PROOF_EPOCH.load(Ordering::Acquire);
                let live_generation = LIVE_PROOF_GENERATION.load(Ordering::Acquire);
                let live_serial = LIVE_PROOF_SERIAL.load(Ordering::Acquire);
                core::sync::atomic::compiler_fence(Ordering::AcqRel);
                if PROOF_FAST_SEQ.load(Ordering::Acquire) == seq1 {
                    return live_epoch == epoch
                        && live_generation == generation
                        && live_serial == expected_serial;
                }
            }
            PROOF.lock().ready.is_some_and(|proof| {
                proof.epoch == epoch
                    && proof.generation == generation
                    && proof.serial == expected_serial
            })
        },
    )
    .is_some()
}

pub(super) fn change(generation: u64, publish: bool, quarantine: bool) -> LinuxResult<u64> {
    if !ipc_ops::current_process_has_service_capability(ServiceCapability::StoragePolicy) {
        return Err(LINUX_EPERM);
    }
    let pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    if publish && block_api::dvm_info(0).map_err(dvm_error_to_linux_errno)?.generation != generation {
        return Err(LINUX_ESTALE);
    }
    ipc_ops::with_owned_service_lease(pid, IPC_SERVICE_STORAGED, |_, epoch| {
        use core::sync::atomic::Ordering;
        let mut state = PROOF.lock();
        let seq = PROOF_FAST_SEQ.load(Ordering::Relaxed);
        PROOF_FAST_SEQ.store(seq + 1, Ordering::Release);
        core::sync::atomic::fence(Ordering::Release);
        let res = if publish { state.publish(epoch, generation) }
        else { state.withdraw(epoch, generation, quarantine); Ok(0) };
        let ready = state.ready;
        LIVE_PROOF_EPOCH.store(ready.map_or(0, |p| p.epoch), Ordering::Release);
        LIVE_PROOF_GENERATION.store(ready.map_or(0, |p| p.generation), Ordering::Release);
        LIVE_PROOF_SERIAL.store(ready.map_or(0, |p| p.serial), Ordering::Release);
        PROOF_FAST_SEQ.store(seq + 2, Ordering::Release);
        res
    }).ok_or(LINUX_EPERM)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_epoch_reproof_never_reuses_a_token_and_quarantine_is_monotonic() {
        let mut state = State::new();
        let a = state.publish(1, 12).unwrap();
        state.withdraw(1, 12, false);
        assert_eq!(state.ready, None);
        assert_ne!(state.publish(1, 12).unwrap(), a);
        state.withdraw(1, 12, true);
        assert_eq!(state.publish(2, 12), Err(LINUX_EIO));
        let new = state.publish(2, 13).unwrap();
        state.withdraw(2, 12, true);
        assert_eq!(state.ready.unwrap().serial, new);
    }
}
