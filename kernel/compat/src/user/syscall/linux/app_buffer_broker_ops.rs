//! Devmgrd-only allocation preparation and exact DVM export custody. No
//! userspace field selects an aperture offset. Provider failure or abandoned
//! requests quarantine ranges until the complete retirement proof exists.
//!
//! - **Owner:** devmgrd owns the aperture allocator; this file admits its
//!   begin/commit/abort requests and holds the range custody between them.
//! - **Boundary:** the caller must be the devmgrd service under its live lease;
//!   request fields, sizes and handles are untrusted until validated against
//!   the kernel capability, never taken as an offset or authority.
//! - **Lifecycle:** begin quarantines a clean range, the provider export
//!   publishes it, and commit installs a descriptor only for the exact service
//!   epoch and process/MM incarnation; every other exit leaves the range
//!   quarantined until the provider revoke acknowledgement and a scrub.
//! - **Concurrency:** the broker state mutex is taken outside the service lease
//!   and never held across IPC; the order is service registry mutation, then
//!   mailbox, then the app-buffer pool.
//! - **Failure:** a refusal, timeout or provider restart publishes no
//!   descriptor and releases no range early.
//! - **Forbidden:** guest-selected apertures, committing after a late or
//!   wrong-epoch response, and reusing a range before the scrub.
//! - **Evidence:** `formal/app-buffer-custody` and the DMA-BUF KVM probe
//!   (`kvm-smoke --app-dmabuf-probe`).
use super::*;
use alloc::vec::Vec;
use driver_domain_protocol::DvmAppBuffer;
use kernel_io_manager::api::app_buffer as transport;
use kernel_ps::api::handles::{app_buffer_pool, arm_teardown_waiter, disarm_teardown_waiter, teardown_epoch, TEARDOWN_EPOCH_MASK,
    BufferCapability, BufferOwner, BufferRights};

use rustos_user_abi::syscall::{RustosAppBufferBrokerArgs, APP_BUFFER_BROKER_BEGIN,
    APP_BUFFER_BROKER_TAKE, APP_BUFFER_BROKER_CANCEL, APP_BUFFER_BROKER_REAP, APP_BUFFER_BROKER_WAIT,
    APP_BUFFER_BROKER_WAIT_RETIRE, APP_BUFFER_BROKER_TEARDOWN_EPOCH, APP_BUFFER_BROKER_WAIT_TEARDOWN};
use spin::Mutex;

struct Active { capability: BufferCapability, record: DvmAppBuffer }
struct Pending {
    active: Active,
    owner: u64,
    /// Exact incarnation that reserved the descriptor slot; every later effect
    /// on the process revalidates it, so a reused PID or a new image is refused.
    process_generation: u32,
    mm_generation: u32,
    epoch: u64,
    /// Original client request, distinct from subsequent provider revoke sequences.
    request_sequence: Option<u64>,
    sequence: u64,
    deadline: u64,
    reservation: u64,
    fd: u64,
    cancelled: bool,
    retiring: bool,
}
struct State { pending: Option<Pending>, active: Vec<Active> }
static STATE: Mutex<State> = Mutex::new(State { pending: None, active: Vec::new() });

fn live_owner() -> Result<(u64, u64), i64> {
    let pid = multitask::current_user_process_id().ok_or(LINUX_EPERM)?;
    let (owner, epoch) = ipc_ops::live_service_endpoint_owner_and_epoch(IPC_SERVICE_DEVMGRD)
        .ok_or(LINUX_EPERM)?;
    if owner != pid { return Err(LINUX_EPERM); }
    Ok((pid, epoch))
}
fn terr(error: transport::AppBufferTransportError) -> i64 {
    match error {
        transport::AppBufferTransportError::Busy => LINUX_EBUSY,
        transport::AppBufferTransportError::Invalid => LINUX_EINVAL,
        transport::AppBufferTransportError::Stale => LINUX_ESTALE,
        transport::AppBufferTransportError::Exhausted => LINUX_EOVERFLOW,
        transport::AppBufferTransportError::Unavailable => LINUX_ENODEV,
        transport::AppBufferTransportError::Provider(_) => LINUX_EIO,
    }
}
fn cancel_slot(p: &Pending) {
    let _ = multitask::with_process_state_by_generation_mut(
        p.owner, p.process_generation, p.mm_generation, |state| {
            state.handles_mut().cancel_reservations(p.reservation, &[p.fd]);
        });
}
/// Range that was allocated but never published to the provider: nothing can
/// hold an export, so it is retired locally and reclaimed (scrubbed) by the next
/// reap instead of leaking aperture space.
fn abandon_unpublished(capability: BufferCapability) {
    let id = capability.identity();
    {
        let mut pool = app_buffer_pool();
        let _ = pool.revoke(id);
        let _ = pool.provider_retired(id);
    }
    drop(capability);
}
fn begin(args: &RustosAppBufferBrokerArgs, owner: u64, epoch: u64) -> Result<u64, i64> {
    if args.sequence != 0 || !(1..=1000).contains(&args.timeout_ms) { return Err(LINUX_EINVAL); }
    let image = u64::from(args.stride).checked_mul(u64::from(args.height)).ok_or(LINUX_EINVAL)?;
    let length = image.checked_add(4095).ok_or(LINUX_EINVAL)? & !4095;
    let (_, identity) = multitask::current_user_ipc_identity().ok_or(LINUX_ESRCH)?;
    let (process_generation, mm_generation) = (identity.process_generation(), identity.mm_generation());
    let mut state = STATE.lock();
    if state.pending.is_some() { return Err(LINUX_EBUSY); }
    state.active.try_reserve(1).map_err(|_| LINUX_ENOMEM)?;
    let owner_id = BufferOwner { service_id: IPC_SERVICE_DEVMGRD, generation: epoch };
    let cap = app_buffer_pool().allocate(owner_id, length, BufferRights::ALL).map_err(|_| LINUX_ENOMEM)?;
    let (offset, _) = app_buffer_pool().range(cap.identity()).map_err(|_| LINUX_ESTALE)?;
    let record = DvmAppBuffer { provider_generation: epoch, allocation: cap.identity().allocation,
        offset, length, width: args.width, height: args.height, stride: args.stride, format: args.format };
    if !record.is_valid() { abandon_unpublished(cap); return Err(LINUX_EINVAL); }
    let reserved = multitask::with_current_user_process_state_mut(|_, _, process| {
        let (reservation, slots) = process.handles_mut().reserve_slots(1)?;
        if !process.handles_mut().prepare_reserved_device_buffer(reservation, slots[0]) {
            process.handles_mut().cancel_reservations(reservation, &slots);
            return None;
        }
        Some((reservation, slots))
    });
    let (reservation, slots) = match reserved {
        Some(Some(reserved)) => reserved,
        failure => {
            abandon_unpublished(cap);
            return Err(if failure.is_none() { LINUX_ESRCH } else { LINUX_EMFILE });
        }
    };
    let fd = slots[0];
    let deadline = crate::arch::rtc::ticks().saturating_add(u64::from(args.timeout_ms)
        .saturating_mul(crate::arch::rtc::ticks_per_second().max(1)).div_ceil(1000).max(1));
    let published = ipc_ops::with_devmgrd_publication(owner, epoch, || transport::begin(&cap, record, false));
    let sequence = match published {
        Some(Ok(sequence)) => sequence,
        failure => {
            let _ = multitask::with_process_state_by_generation_mut(
                owner, process_generation, mm_generation, |process| {
                    process.handles_mut().cancel_reservations(reservation, &[fd]);
                });
            abandon_unpublished(cap);
            return Err(match failure { Some(Err(err)) => terr(err), _ => LINUX_EPERM });
        }
    };
    state.pending = Some(Pending { active: Active { capability: cap, record }, owner,
        process_generation, mm_generation, epoch,
        request_sequence: Some(sequence), sequence, deadline, reservation, fd, cancelled: false, retiring: false });
    Ok(sequence)
}
fn request_matches(requested: Option<u64>, original: Option<u64>) -> bool {
    requested.is_none() || requested == original
}

fn progress(owner: u64, epoch: u64, requested: Option<u64>, cancel: bool) -> Result<u64, i64> {
    let mut state = STATE.lock();
    let Some(mut pending) = state.pending.take() else { return Err(LINUX_EAGAIN); };
    if !request_matches(requested, pending.request_sequence) {
        state.pending = Some(pending);
        return Err(LINUX_ESTALE);
    }
    if pending.sequence == 0 {
        // A previous retire attempt could not publish; retry it before anything else.
        match transport::begin(&pending.active.capability, pending.active.record, true) {
            Ok(seq) => { pending.sequence = seq; pending.retiring = true; }
            Err(err) => { state.pending = Some(pending); return Err(terr(err)); }
        }
    }
    if cancel || owner != pending.owner || epoch != pending.epoch || crate::arch::rtc::ticks() >= pending.deadline {
        if !pending.cancelled { cancel_slot(&pending); }
        pending.cancelled = true;
    }
    match transport::take(pending.sequence) {
        Ok(None) => { state.pending = Some(pending); Err(LINUX_EAGAIN) }
        Err(transport::AppBufferTransportError::Unavailable) => { state.pending = Some(pending); Err(LINUX_ENODEV) }
        Err(err) => {
            // The transport transaction is gone but custody is not: the range
            // stays quarantined and a provider revoke is (re)attempted. It is
            // never treated as retired without the provider's acknowledgement.
            if !pending.cancelled { cancel_slot(&pending); }
            pending.cancelled = true;
            pending.retiring = false;
            match transport::begin(&pending.active.capability, pending.active.record, true) {
                Ok(seq) => { pending.sequence = seq; pending.retiring = true; }
                Err(_) => { pending.sequence = 0; }
            }
            state.pending = Some(pending);
            Err(terr(err))
        }
        // Retirement acknowledged: reports cancellation, never a descriptor.
        Ok(Some(cap)) if pending.retiring => { drop(cap); Err(LINUX_ECANCELED) }
        Ok(Some(cap)) if pending.cancelled => {
            match transport::begin(&cap, pending.active.record, true) {
                Ok(seq) => { pending.sequence = seq; pending.retiring = true; state.pending = Some(pending); Err(LINUX_EAGAIN) }
                Err(err) => { pending.sequence = 0; state.pending = Some(pending); Err(terr(err)) }
            }
        }
        Ok(Some(cap)) => {
            // Commit only after the timely response take, while exact service
            // publication is still live. Capacity was prepared before locking.
            let committed = ipc_ops::with_devmgrd_publication(owner, epoch, || {
                if crate::arch::rtc::ticks() >= pending.deadline { return false; }
                multitask::with_process_state_by_generation_mut(
                    pending.owner, pending.process_generation, pending.mm_generation, |process| {
                        process.handles_mut().commit_reserved_device_buffer(pending.reservation, pending.fd, cap)
                    }).unwrap_or(false)
            }).unwrap_or(false);
            if committed {
                let fd = pending.fd;
                state.active.push(pending.active);
                Ok(fd)
            } else {
                cancel_slot(&pending);
                pending.cancelled = true;
                // Preserve custody even when publication lost its lease race.
                match transport::begin(&pending.active.capability, pending.active.record, true) {
                    Ok(seq) => { pending.sequence = seq; pending.retiring = true; }
                    Err(_) => { pending.sequence = 0; }
                }
                state.pending = Some(pending);
                Err(LINUX_ETIMEDOUT)
            }
        }
    }
}
/// Scrub every retired, unreferenced range before it can be reallocated. The
/// pool lock is never held across the scrub: the slot stays occupied (and so
/// unallocatable) until `reclaim_after_scrub` after the zeroing finished.
fn reclaim_retired() -> Result<(), i64> {
    loop {
        let (id, offset, len) = {
            let pool = app_buffer_pool();
            let Some(id) = pool.next_reclaimable() else { return Ok(()); };
            let (offset, len) = pool.reclaimable_range(id).map_err(|_| LINUX_EBUSY)?;
            (id, offset, len)
        };
        if !transport::scrub_range(offset, len) { return Err(LINUX_ENODEV); }
        app_buffer_pool().reclaim_after_scrub(id).map_err(|_| LINUX_EBUSY)?;
        // Emitted only after the scrub succeeded; packed like the publish record.
        crate::debug::record_milestone(
            crate::debug::LogCategory::Compat,
            "app-dmabuf-range-reclaimed",
            0,
            ((offset / 4096) << 32) | (len / 4096),
        );
    }
}
fn reap(owner: u64, epoch: u64) -> Result<u64, i64> {
    if STATE.lock().pending.is_some() {
        match progress(owner, epoch, None, false) {
            Err(LINUX_ECANCELED) => {}
            other => return other,
        }
    }
    reclaim_retired()?;
    let mut state = STATE.lock();
    let Some(index) = state.active.iter().position(|active| {
        active.record.provider_generation != epoch || active.capability.custody_references() == 2
    }) else { return Ok(0); };
    let active = state.active.swap_remove(index);
    match transport::begin(&active.capability, active.record, true) {
        Ok(sequence) => {
            state.pending = Some(Pending { active, owner, process_generation: 1, mm_generation: 1, epoch, request_sequence: None, sequence, deadline: u64::MAX,
                reservation: 0, fd: 0, cancelled: true, retiring: true });
            // Report EAGAIN so callers keep polling until the retirement is
            // acknowledged and scrubbed back into the free pool.
            Err(LINUX_EAGAIN)
        }
        Err(err) => { state.active.push(active); Err(terr(err)) }
    }
}
/// Which producer edges can end a park.
#[derive(Clone, Copy)]
struct Wake { mailbox: bool, teardown: bool }

/// Shared check-arm-recheck park. `ready` returns `(done, limit)`: `limit` is
/// the tick at which the caller must look again (already folded with
/// `deadline`), or `None` for no clock. Never takes a response or advances
/// custody; `ready` is re-run after every registration.
fn park_until(
    deadline: Option<u64>,
    wake: Wake,
    ready: impl Fn() -> Result<(bool, Option<u64>), i64>,
) -> Result<u64, i64> {
    loop {
        let (done, _) = ready()?;
        if done {
            if deadline.is_some_and(|d| crate::arch::rtc::ticks() >= d) { return Err(LINUX_ETIMEDOUT); }
            return Ok(0);
        }
        let task = multitask::current_task_id().ok_or(LINUX_EINVAL)?;
        if !multitask::arm_block_current_task() {
            if multitask::current_task_id() != Some(task) { return Err(LINUX_EINVAL); }
            multitask::cond_resched();
            continue;
        }
        let disarm = || {
            if wake.mailbox { transport::disarm_waiter(task); }
            if wake.teardown { disarm_teardown_waiter(task); }
        };
        if (wake.mailbox && !transport::arm_waiter(task)) || (wake.teardown && !arm_teardown_waiter(task)) {
            disarm();
            let _ = multitask::cancel_block_current_task();
            return Err(LINUX_EBUSY);
        }
        let checked = ready();
        let sleep_until = match checked {
            Ok((false, next)) => next,
            other => {
                disarm();
                let _ = multitask::cancel_block_current_task();
                other?;
                continue;
            }
        };
        if let Some(until) = sleep_until {
            if !crate::arch::rtc::arm_sleep_waiter_until_tick(task, until) {
                disarm();
                let _ = multitask::cancel_block_current_task();
                return Err(LINUX_EBUSY);
            }
        }
        let blocked = multitask::commit_block_current_task_and_yield();
        disarm();
        if sleep_until.is_some() { crate::arch::rtc::disarm_sleep_waiter(task); }
        if blocked.is_none() { return Err(LINUX_EINVAL); }
    }
}

fn deadline_after(timeout_ms: u32) -> u64 {
    let ticks = crate::arch::rtc::ticks_per_second().max(1);
    crate::arch::rtc::ticks().saturating_add(u64::from(timeout_ms).saturating_mul(ticks).div_ceil(1000).max(1))
}

fn no_geometry(args: &RustosAppBufferBrokerArgs) -> bool {
    args.width == 0 && args.height == 0 && args.stride == 0 && args.format == 0
}

// WAIT never takes a response or advances custody. Recheck the exact original
// identity after arming, including when retirement has a different sequence.
fn wait(owner: u64, epoch: u64, args: &RustosAppBufferBrokerArgs) -> Result<u64, i64> {
    if args.sequence == 0 || !(1..=2500).contains(&args.timeout_ms) || !no_geometry(args) {
        return Err(LINUX_EINVAL);
    }
    let deadline = deadline_after(args.timeout_ms);
    park_until(Some(deadline), Wake { mailbox: true, teardown: false }, || {
        if live_owner()? != (owner, epoch) { return Err(LINUX_EPERM); }
        let state = STATE.lock();
        let p = state.pending.as_ref().ok_or(LINUX_ESTALE)?;
        if p.owner != owner || p.epoch != epoch || p.request_sequence != Some(args.sequence) {
            return Err(LINUX_ESTALE);
        }
        let limit = if p.cancelled { deadline } else { deadline.min(p.deadline) };
        if p.sequence == 0 || crate::arch::rtc::ticks() >= limit { return Ok((true, Some(limit))); }
        Ok((!transport::pending(p.sequence).map_err(terr)?, Some(limit)))
    })
}

/// Waits for the provider response of the retirement that REAP/CANCEL left in
/// custody (any origin). Done when nothing is pending, a retire still has to be
/// (re)published, or the response is present: the caller then re-drives REAP,
/// which alone consumes it. An unavailable provider is not an error here:
/// recovery publishes through the same display interrupt, and the caller's
/// bound limits the park.
fn wait_retire(owner: u64, epoch: u64, args: &RustosAppBufferBrokerArgs) -> Result<u64, i64> {
    if args.sequence != 0 || !(1..=2500).contains(&args.timeout_ms) || !no_geometry(args) {
        return Err(LINUX_EINVAL);
    }
    let deadline = deadline_after(args.timeout_ms);
    park_until(Some(deadline), Wake { mailbox: true, teardown: false }, || {
        if live_owner()? != (owner, epoch) { return Err(LINUX_EPERM); }
        let state = STATE.lock();
        let Some(p) = state.pending.as_ref() else { return Ok((true, Some(deadline))); };
        let limit = if p.cancelled { deadline } else { deadline.min(p.deadline) };
        if p.owner != owner || p.epoch != epoch || p.sequence == 0 || crate::arch::rtc::ticks() >= limit {
            return Ok((true, Some(limit)));
        }
        match transport::pending(p.sequence) {
            Ok(waiting) => Ok((!waiting, Some(limit))),
            Err(transport::AppBufferTransportError::Unavailable) => Ok((false, Some(limit))),
            Err(err) => Err(terr(err)),
        }
    })
}

/// Parks until a capability, descriptor or mapping reference to any app buffer
/// is released (the only edge that lets a range become reclaimable besides the
/// provider response `wait_retire` covers). `token` is an epoch the caller read
/// before inspecting custody, so a release in between ends the park at once.
fn wait_teardown(owner: u64, epoch: u64, args: &RustosAppBufferBrokerArgs) -> Result<u64, i64> {
    if args.timeout_ms > 2500 || !no_geometry(args) { return Err(LINUX_EINVAL); }
    let token = args.sequence & TEARDOWN_EPOCH_MASK;
    let deadline = (args.timeout_ms != 0).then(|| deadline_after(args.timeout_ms));
    park_until(deadline, Wake { mailbox: false, teardown: true }, || {
        if live_owner()? != (owner, epoch) { return Err(LINUX_EPERM); }
        Ok((teardown_epoch() != token, deadline))
    })
}

pub(super) fn syscall_linux_rustos_app_buffer_broker(ptr: u64) -> u64 {
    linux_result((|| {
        let args: RustosAppBufferBrokerArgs = read_user_struct(ptr)?;
        let (owner, epoch) = live_owner()?;
        match args.op {
            APP_BUFFER_BROKER_BEGIN => begin(&args, owner, epoch),
            APP_BUFFER_BROKER_TAKE => progress(owner, epoch, Some(args.sequence), false),
            APP_BUFFER_BROKER_CANCEL => progress(owner, epoch, Some(args.sequence), true),
            APP_BUFFER_BROKER_REAP => reap(owner, epoch),
            APP_BUFFER_BROKER_WAIT => wait(owner, epoch, &args),
            APP_BUFFER_BROKER_WAIT_RETIRE => wait_retire(owner, epoch, &args),
            APP_BUFFER_BROKER_TEARDOWN_EPOCH => Ok(teardown_epoch()),
            APP_BUFFER_BROKER_WAIT_TEARDOWN => wait_teardown(owner, epoch, &args),
            _ => Err(LINUX_EINVAL),
        }
    })())
}

/// Client entry: forwards one allocation to devmgrd, which owns policy and the
/// broker. The pid/tid are kernel-stamped and the received handle must be a
/// device buffer; anything else is dropped and refused.
pub(super) fn syscall_linux_rustos_app_buffer_alloc(ptr: u64) -> u64 {
    use rustos_user_abi::syscall::{
        DevmgrdAppBufferRequest, DevmgrdAppBufferResponse, RustosAppBufferAllocArgs,
        APP_BUFFER_IPC_ALLOCATE, APP_BUFFER_IPC_VERSION,
    };
    linux_result((|| {
        let args: RustosAppBufferAllocArgs = read_user_struct(ptr)?;
        if args.reserved != [0; 2] {
            return Err(LINUX_EINVAL);
        }
        // Early refusal only; the authoritative check runs atomically with the
        // install below because other threads may allocate while devmgrd works.
        let requested = u64::from(args.stride).saturating_mul(u64::from(args.height));
        let held = multitask::with_current_user_process_state_mut(|_, _, process| {
            process.handles().device_buffer_held_bytes()
        })
        .ok_or(LINUX_ESRCH)?;
        if !client_quota_admits(held, requested) {
            return Err(LINUX_ENOMEM);
        }
        let caller = CallerStamp::try_current_ids_only()?;
        let request = DevmgrdAppBufferRequest {
            version: APP_BUFFER_IPC_VERSION,
            op: APP_BUFFER_IPC_ALLOCATE,
            pid: caller.pid,
            tid: caller.tid,
            width: args.width,
            height: args.height,
            stride: args.stride,
            format: args.format,
            reserved: [0; 2],
        };
        let (raw_response, entries) = ipc_ops::call_service_endpoint_with_received_entries(
            IPC_SERVICE_DEVMGRD,
            as_bytes(&request),
            1,
        )?;
        let response = match decode_fixed_response::<DevmgrdAppBufferResponse>(&raw_response) {
            Ok(response) if response.version == APP_BUFFER_IPC_VERSION => {
                check_ipc_status(response.status).map(|()| response)
            }
            _ => Err(LINUX_EINVAL),
        };
        if let Err(errno) = response {
            ipc_ops::drop_transfer_entries(entries);
            return Err(errno);
        }
        let mut entries = entries.into_iter();
        let (Some(entry), None) = (entries.next(), entries.next()) else {
            return Err(LINUX_EINVAL);
        };
        if !matches!(entry.entry().handle(), multitask::KernelHandle::DeviceBuffer(_)) {
            ipc_ops::drop_transfer_entries(alloc::vec![entry]);
            return Err(LINUX_EINVAL);
        }
        let length = match entry.entry().handle() {
            multitask::KernelHandle::DeviceBuffer(capability) => capability.len(),
            _ => 0,
        };
        // Quota, Job charge and install are one critical section on the caller's
        // table. The charge group is read first (lock-free published-identity
        // path); `None` (kernel/unpublished caller) bills nothing, as elsewhere.
        let group = multitask::current_user_job_charge_group();
        let installed = multitask::with_current_user_process_state_mut(|_, _, process| {
            if !client_quota_admits(process.handles().device_buffer_held_bytes(), length) {
                return Err((LINUX_ENOMEM, Some(entry)));
            }
            let capability = match entry.entry().handle() {
                multitask::KernelHandle::DeviceBuffer(capability) => capability.clone(),
                _ => return Err((LINUX_EINVAL, Some(entry))),
            };
            let billed = match group {
                Some(group) => {
                    if capability.bill(group).is_err() {
                        return Err((LINUX_ENOMEM, Some(entry)));
                    }
                    true
                }
                None => false,
            };
            match process.handles_mut().install_transferred(entry) {
                Some(fd) => {
                    drop(capability);
                    Ok(fd)
                }
                None => {
                    if billed {
                        capability.unbill();
                    }
                    Err((LINUX_EMFILE, None))
                }
            }
        });
        match installed {
            Some(Ok(fd)) => {
                crate::debug::record_milestone(
                    crate::debug::LogCategory::Compat,
                    "app-dmabuf-allocation-granted",
                    fd as u64,
                    length as u64,
                );
                Ok(fd)
            }
            Some(Err((errno, refused))) => {
                if let Some(entry) = refused {
                    ipc_ops::drop_transfer_entries(alloc::vec![entry]);
                }
                Err(errno)
            }
            None => Err(LINUX_ESRCH),
        }
    })())
}

/// Per-holder admission: the caller's table may hold at most
/// `APP_BUFFER_CLIENT_QUOTA_BYTES` of distinct app DMA-BUF aperture bytes.
fn client_quota_admits(held: u64, requested: u64) -> bool {
    held.checked_add(requested).is_some_and(|total| {
        total <= rustos_user_abi::syscall::APP_BUFFER_CLIENT_QUOTA_BYTES
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustos_user_abi::syscall::APP_BUFFER_CLIENT_QUOTA_BYTES as QUOTA;

    #[test]
    fn client_quota_bounds_distinct_held_bytes_without_overflow() {
        assert!(client_quota_admits(0, QUOTA));
        assert!(!client_quota_admits(0, QUOTA + 1));
        assert!(client_quota_admits(QUOTA - 4096, 4096));
        assert!(!client_quota_admits(QUOTA - 4096, 4097));
        assert!(!client_quota_admits(u64::MAX, 1));
        assert!(!client_quota_admits(1, u64::MAX));
    }

    #[test]
    fn retirement_only_accepts_the_original_client_request() {
        assert!(request_matches(Some(41), Some(41)));
        assert!(!request_matches(Some(42), Some(41)));
        assert!(!request_matches(Some(0), None));
        assert!(request_matches(None, Some(41)));
        assert!(request_matches(None, None));
    }

    #[test]
    fn every_provider_transport_error_maps_to_a_distinct_fail_closed_errno() {
        use transport::AppBufferTransportError as E;
        assert_eq!(terr(E::Busy), LINUX_EBUSY);
        assert_eq!(terr(E::Stale), LINUX_ESTALE);
        assert_eq!(terr(E::Exhausted), LINUX_EOVERFLOW);
        assert_eq!(terr(E::Unavailable), LINUX_ENODEV);
        assert_eq!(terr(E::Invalid), LINUX_EINVAL);
        assert_eq!(terr(E::Provider(3)), LINUX_EIO);
    }
}
