//! IPC handle-transfer export, reservation, copyout-before-commit install, and cleanup.
//!
//! - **Owner:** `kernel-compat` owns user FD export, slot reservation,
//!   copyout-before-commit installation, bounded deferred release draining,
//!   user payload copy-in, and IPC/transfer error mapping.
//! - **Boundary:** user FD arrays, output pointers, counts, and payload
//!   lengths are untrusted and strictly bounded by `IPC_MAX_TRANSFER_HANDLES`
//!   and `IPC_MAX_INLINE_BYTES`.
//! - **Lifecycle:** reserve invisible FD slots before copyout, commit
//!   all-or-nothing after copyout succeeds, and reconcile reservations plus
//!   service references on every error or `Drop`.
//! - **Concurrency:** deferred transfer release drains at most one entry per
//!   housekeeping turn so drop bursts cannot stall scheduling.
//! - **Failure:** bad FDs, access errors, overflow, exhaustion, or stale
//!   descriptors fail cleanly without publishing partial handles.
//! - **Forbidden:** no handle publication before copyout succeeds, no leaked
//!   service ref on rollback, and no panic on checked length mismatch.
//! - **Evidence:** `endpoint-lifecycle` and `ipc-call`.

use super::*;


pub(in crate::user::syscall::linux) fn export_current_fds_for_ipc(
    fds_ptr: u64,
    fd_count: u16,
) -> Result<Vec<KernelTransferredHandle>, i64> {
    let fd_count = usize::from(fd_count);
    if fd_count == 0 {
        return Ok(Vec::new());
    }
    if fd_count > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES || fds_ptr == 0 {
        return Err(LINUX_EINVAL);
    }

    let mut raw_bytes =
        [0_u8; rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES * size_of::<i32>()];
    let byte_len = fd_count * size_of::<i32>();
    read_user_bytes_as(fds_ptr, &mut raw_bytes[..byte_len])?;
    let mut fds = [0_i32; rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES];
    for (fd, chunk) in fds[..fd_count]
        .iter_mut()
        .zip(raw_bytes[..byte_len].chunks_exact(size_of::<i32>()))
    {
        *fd = i32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    export_current_fds_for_transfer(&fds[..fd_count])
}

pub(in crate::user::syscall::linux) fn export_current_fds_for_transfer(
    fds: &[i32],
) -> Result<Vec<KernelTransferredHandle>, i64> {
    if fds.len() > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES {
        return Err(LINUX_EINVAL);
    }
    let Some(entries) = multitask::with_current_user_process_state(|_, _, process_state| {
        let mut entries = Vec::with_capacity(fds.len());
        for &fd in fds {
            if fd < 0 {
                return Err(LINUX_EBADF);
            }
            let fd = fd as u64;
            let Some(entry) = process_state.handles().get_entry(fd) else {
                return Err(LINUX_EBADF);
            };
            let Some(transferred) = multitask::TransferredHandleEntry::from_entry(entry.clone())
            else {
                return Err(LINUX_EACCES);
            };
            entries.push(transferred);
        }
        Ok(entries)
    }) else {
        return Err(LINUX_EINVAL);
    };
    let entries = entries?;

    let service_refs = service_transfer_refs(&entries);
    let mut acquired_refs = Vec::with_capacity(service_refs.len());
    for handle_ref in service_refs {
        if let Err(errno) = super::service_ops::acquire_service_handle_ref(&handle_ref) {
            super::service_ops::release_service_handle_refs(&acquired_refs);
            return Err(errno);
        }
        acquired_refs.push(handle_ref);
    }

    match multitask::register_ipc_transfer_entries(entries) {
        Ok(descriptors) => Ok(descriptors),
        Err(err) => {
            super::service_ops::release_service_handle_refs(&acquired_refs);
            Err(ipc_transfer_error_to_linux_errno(err))
        }
    }
}

pub(in crate::user::syscall::linux) fn validate_received_handle_outputs(
    fds_ptr: u64,
    fd_count_ptr: u64,
    fd_count: usize,
) -> Result<(), i64> {
    if fd_count > rustos_user_abi::syscall::IPC_MAX_TRANSFER_HANDLES || fd_count_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(fd_count_ptr, size_of::<u16>())?;
    if fd_count == 0 {
        return Ok(());
    }
    if fds_ptr == 0 {
        return Err(LINUX_EINVAL);
    }
    validate_user_write_as(fds_ptr, fd_count * size_of::<i32>())
}

pub(in crate::user::syscall::linux) fn received_fd_bytes(fds: &[i32]) -> &[u8] {
    // SAFETY: i32 has no padding; this shared byte view stays within the live
    // slice's allocation and cannot outlive the immutable descriptor slice.
    unsafe { core::slice::from_raw_parts(fds.as_ptr().cast::<u8>(), core::mem::size_of_val(fds)) }
}

/// The callback copies every receiver-visible output before any descriptor is
/// published. Both legacy fd-only and sender-authenticated receives share the
/// same one-shot transfer claim, exact reservation and rollback mechanism.
pub(in crate::user::syscall::linux) fn install_received_handles_with_copyout(
    descriptors: &[KernelTransferredHandle],
    copyout: impl FnOnce(&[i32], u16) -> Result<(), i64>,
) -> Result<(), i64> {
    let entries = take_transfer_entries(descriptors)?;
    let service_refs = service_transfer_refs(&entries);
    let Some(slots) = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().reserve_slots(entries.len())
    }) else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EINVAL);
    };
    let Some((reservation_id, slots)) = slots else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EMFILE);
    };
    let fds = match slots
        .iter()
        .copied()
        .map(i32::try_from)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(fds) => fds,
        Err(_) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            return Err(LINUX_EOVERFLOW);
        }
    };

    let count = match u16::try_from(fds.len()) {
        Ok(count) => count,
        Err(_) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            return Err(LINUX_EOVERFLOW);
        }
    };
    if let Err(errno) = copyout(&fds, count) {
        cancel_received_handle_reservations(reservation_id, &slots);
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(errno);
    }
    let committed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .commit_reserved_transfers(reservation_id, &slots, entries)
    });
    match committed {
        Some(Ok(())) => Ok(()),
        Some(Err(entries)) => {
            cancel_received_handle_reservations(reservation_id, &slots);
            drop(entries);
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            Err(LINUX_EBUSY)
        }
        None => {
            // The closure capture drops the uncommitted entries, including
            // their console references, when the process disappears.
            super::service_ops::release_service_handle_refs_bounded(&service_refs);
            Err(LINUX_EINVAL)
        }
    }
}

fn cancel_received_handle_reservations(reservation_id: u64, slots: &[u64]) {
    let _ = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state
            .handles_mut()
            .cancel_reservations(reservation_id, slots);
    });
}

pub(in crate::user::syscall::linux) struct PreparedTransferInstall {
    reservation_id: u64,
    slots: Vec<u64>,
    entries: Option<Vec<multitask::TransferredHandleEntry>>,
    service_refs: Vec<super::service_ops::ServiceHandleRef>,
    committed: bool,
}

impl PreparedTransferInstall {
    pub(in crate::user::syscall::linux) fn fds(&self) -> Result<Vec<i32>, i64> {
        self.slots
            .iter()
            .copied()
            .map(|fd| i32::try_from(fd).map_err(|_| LINUX_EOVERFLOW))
            .collect()
    }

    pub(in crate::user::syscall::linux) fn commit(mut self) -> Result<(), i64> {
        let entries = self.entries.take().ok_or(LINUX_ESTALE)?;
        let committed = multitask::with_current_user_process_state_mut(|_, _, process_state| {
            process_state.handles_mut().commit_reserved_transfers(
                self.reservation_id,
                self.slots.as_slice(),
                entries,
            )
        });
        match committed {
            Some(Ok(())) => {
                self.committed = true;
                self.service_refs.clear();
                Ok(())
            }
            Some(Err(entries)) => {
                self.entries = Some(entries);
                Err(LINUX_ESTALE)
            }
            None => Err(LINUX_EINVAL),
        }
    }
}

impl Drop for PreparedTransferInstall {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        cancel_received_handle_reservations(self.reservation_id, self.slots.as_slice());
        super::service_ops::release_service_handle_refs_bounded(self.service_refs.as_slice());
    }
}

/// Reserve invisible slots for an already-claimed reply batch. Copyout and
/// deadline checks precede the exact all-or-nothing commit; Drop reconciles
/// every provider reference on any failure.
pub(in crate::user::syscall::linux) fn prepare_transfer_entries_for_current_process(
    entries: Vec<multitask::TransferredHandleEntry>,
) -> Result<PreparedTransferInstall, i64> {
    let service_refs = service_transfer_refs(&entries);
    let reservation = multitask::with_current_user_process_state_mut(|_, _, process_state| {
        process_state.handles_mut().reserve_slots(entries.len())
    })
    .flatten();
    let Some((reservation_id, slots)) = reservation else {
        super::service_ops::release_service_handle_refs_bounded(&service_refs);
        return Err(LINUX_EMFILE);
    };
    Ok(PreparedTransferInstall {
        reservation_id,
        slots,
        entries: Some(entries),
        service_refs,
        committed: false,
    })
}

pub(in crate::user::syscall::linux) fn take_transfer_entries(
    descriptors: &[KernelTransferredHandle],
) -> Result<Vec<multitask::TransferredHandleEntry>, i64> {
    multitask::take_ipc_transfer_entries(descriptors).map_err(ipc_transfer_error_to_linux_errno)
}

pub(in crate::user::syscall::linux) fn drop_transfer_descriptors(descriptors: &[KernelTransferredHandle]) {
    if descriptors.is_empty() {
        return;
    }
    multitask::drop_ipc_transfer_descriptors(descriptors);
    let _ = service_deferred_transfer_releases();
}

pub(crate) fn service_deferred_transfer_releases() -> usize {
    // Every entry can trigger a bounded provider reconciliation. Keep the
    // housekeeping quantum to one entry so a transfer-drop burst cannot turn
    // dozens of individually bounded calls into a multi-frame scheduler stall.
    const MAX_RELEASES_PER_TURN: usize = 1;
    let entries = multitask::take_deferred_ipc_transfer_drops(MAX_RELEASES_PER_TURN);
    let count = entries.len();
    release_transfer_entries(&entries);
    count
}

pub(in crate::user::syscall::linux) fn drop_transfer_entries(entries: Vec<multitask::TransferredHandleEntry>) {
    release_transfer_entries(&entries);
}

fn service_transfer_refs(
    entries: &[multitask::TransferredHandleEntry],
) -> Vec<super::service_ops::ServiceHandleRef> {
    entries
        .iter()
        .filter_map(|entry| {
            super::service_ops::service_handle_ref_for_handle(entry.entry().handle())
        })
        .collect()
}

fn release_transfer_entries(entries: &[multitask::TransferredHandleEntry]) {
    let refs = service_transfer_refs(entries);
    super::service_ops::release_service_handle_refs_bounded(&refs);
}

pub(in crate::user::syscall::linux) fn release_input_transfer_token(token: u64) {
    super::service_ops::release_service_handle_refs_bounded(&[
        super::service_ops::ServiceHandleRef::Input(token),
    ]);
}

fn ipc_transfer_error_to_linux_errno(err: multitask::IpcTransferRegistryError) -> i64 {
    match err {
        multitask::IpcTransferRegistryError::Exhausted => LINUX_ENOMEM,
        multitask::IpcTransferRegistryError::BindingMismatch => LINUX_EPERM,
        multitask::IpcTransferRegistryError::InvalidDescriptor => LINUX_EINVAL,
        multitask::IpcTransferRegistryError::InvalidState => LINUX_ESTALE,
        multitask::IpcTransferRegistryError::StaleDescriptor => LINUX_ESTALE,
    }
}

pub(in crate::user::syscall::linux) fn copy_payload_from_user(
    user_ptr: u64,
    user_len: u64,
) -> Result<kernel_ipc_runtime::api::EndpointPayload, i64> {
    let len = usize::try_from(user_len).map_err(|_| LINUX_EINVAL)?;
    if len == 0 || len > rustos_user_abi::syscall::IPC_MAX_INLINE_BYTES {
        return Err(LINUX_EINVAL);
    }
    let alloc_mark = phase_mark();
    let payload = if len <= kernel_ipc_runtime::api::IPC_QUEUED_INLINE_BYTES {
        let mut inline = [0_u8; kernel_ipc_runtime::api::IPC_QUEUED_INLINE_BYTES];
        read_user_bytes_as(user_ptr, &mut inline[..len])?;
        kernel_ipc_runtime::api::EndpointPayload::from_inline(&inline[..len])
            .ok_or(LINUX_EINVAL)?
    } else if let Some(mut writer) =
        kernel_ipc_runtime::api::PooledPayloadWriter::try_reserve(len)
            .map_err(ipc_error_to_linux_errno)?
    {
        usermem::copy_from_current_user_uninit(user_ptr, writer.spare_capacity_mut())
            .map_err(user_pointer_error_to_linux_errno)?;
        // SAFETY: `copy_from_current_user_uninit` initialized every byte on `Ok`.
        kernel_ipc_runtime::api::EndpointPayload::from_pooled(unsafe { writer.finish() })
    } else {
        kernel_ipc_runtime::api::EndpointPayload::from_vec(
            usermem::copy_from_current_user_to_vec(user_ptr, len)
                .map_err(user_pointer_error_to_linux_errno)?,
        )
    };
    let _ = charge_phase(IpcCallPhase::CopyAlloc, alloc_mark);
    Ok(payload)
}

pub(in crate::user::syscall::linux) fn ipc_error_to_linux_errno(err: kernel_ipc_runtime::api::IpcError) -> i64 {
    match err {
        kernel_ipc_runtime::api::IpcError::InvalidHandle
        | kernel_ipc_runtime::api::IpcError::InvalidArgument => LINUX_EINVAL,
        kernel_ipc_runtime::api::IpcError::PermissionDenied => LINUX_EPERM,
        kernel_ipc_runtime::api::IpcError::PeerClosed => LINUX_EPIPE,
        kernel_ipc_runtime::api::IpcError::BufferTooSmall => LINUX_EOVERFLOW,
        kernel_ipc_runtime::api::IpcError::NoMemory => LINUX_ENOMEM,
    }
}
