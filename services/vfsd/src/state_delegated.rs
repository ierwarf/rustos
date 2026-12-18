// SPDX-License-Identifier: MIT
// The provider owns the VFS record and path validation. The delegated ledger
// owns exact Job accounting and atomic boot-lifetime publication.
use super::{
    checkpoint_handle_key, checkpoint_handle_record, checkpoint_handle_tombstone,
    checkpoint_revision_key, checkpoint_suboperation, RemoteHandle, VfsState, EIO,
};
use core::mem::size_of;
use rustos_user_abi::syscall::{
    ServiceCheckpointRecordWire, VfsIpcRequest, SERVICE_CHECKPOINT_VALUE_CAPACITY,
    VFS_IPC_PATH_CAPACITY,
};
use vfsd::{
    valid_checkpoint_record, OpenDescriptionCheckpointWire, VFSD_OPEN_MUTATION_OPEN,
    VFSD_OPEN_MUTATION_STAGING,
};

use rustos_user_abi::syscall::{
    RustosVfsDescriptionArgs, SYS_RUSTOS_VFS_DESCRIPTION, VFS_DESCRIPTION_CLOSE,
    VFS_DESCRIPTION_OPEN, VFS_DESCRIPTION_SCAN, VFS_DESCRIPTION_UPDATE,
};

pub(super) struct DelegatedDescription {
    pub(super) client_pid: u64,
    // A restored path is not proof of a live storage binding. Just as with
    // the legacy path, ordinary use fails closed until exact OPEN replay.
    pub(super) active: bool,
}

fn description_broker(args: &mut RustosVfsDescriptionArgs) -> Result<u64, i32> {
    #[cfg(not(test))]
    {
        // SAFETY: the repr(C) wire is initialized and uniquely borrowed;
        // only SCAN writes to it, synchronously in this syscall.
        let result = unsafe {
            rustos_svc_runtime::syscall::syscall1(
                SYS_RUSTOS_VFS_DESCRIPTION,
                (args as *mut RustosVfsDescriptionArgs) as u64,
            )
        };
        if result < 0 {
            Err((-result) as i32)
        } else {
            Ok(result as u64)
        }
    }
    #[cfg(test)]
    {
        let _ = (args, SYS_RUSTOS_VFS_DESCRIPTION);
        Err(super::ENOSYS)
    }
}

pub(super) fn decode_description_checkpoint(
    record: &ServiceCheckpointRecordWire,
) -> Result<OpenDescriptionCheckpointWire, i32> {
    if record.value_len as usize != size_of::<OpenDescriptionCheckpointWire>() {
        return Err(EIO);
    }
    // SAFETY: the integer-only wire fits entirely in the initialized value.
    let wire = unsafe {
        record
            .value
            .as_ptr()
            .cast::<OpenDescriptionCheckpointWire>()
            .read_unaligned()
    };
    if !wire.valid(VFS_IPC_PATH_CAPACITY) {
        return Err(EIO);
    }
    Ok(wire)
}

pub(super) fn delegated_update(record: ServiceCheckpointRecordWire) -> Result<(), i32> {
    description_broker(&mut RustosVfsDescriptionArgs {
        op: VFS_DESCRIPTION_UPDATE,
        record,
        ..Default::default()
    })
    .map(|_| ())
}

impl VfsState {
    pub(super) fn restore_delegated_descriptions(&mut self) -> Result<(), i32> {
        if option_env!("RUSTOS_VFS_LEGACY_CHECKPOINT").is_some() {
            return Ok(());
        }
        let mut cursor = 0;
        loop {
            let mut args = RustosVfsDescriptionArgs {
                op: VFS_DESCRIPTION_SCAN,
                cursor,
                ..Default::default()
            };
            let next = description_broker(&mut args)?;
            if next == 0 {
                self.delegated = true;
                return Ok(());
            }
            let record = args.record;
            if next <= cursor
                || args.client_pid == 0
                || !valid_checkpoint_record(&record)
                || record.flags != 0
                || checkpoint_revision_key(&record) != checkpoint_handle_key(record.key_hi)
                || self
                    .checkpoint_records
                    .contains_key(&checkpoint_handle_key(record.key_hi))
            {
                return Err(EIO);
            }
            let wire = decode_description_checkpoint(&record)?;
            if wire.last_mutation == VFSD_OPEN_MUTATION_STAGING {
                return Err(EIO);
            }
            let path = args.path.get(..args.path_len as usize).ok_or(EIO)?;
            self.restore_description_handle(record.key_hi, wire, path)?;
            self.publish_checkpoint_record(record);
            self.delegated_descriptions.insert(
                record.key_hi,
                DelegatedDescription {
                    client_pid: args.client_pid,
                    active: false,
                },
            );
            cursor = next;
        }
    }

    pub(super) fn commit_delegated_open(
        &mut self,
        request: &VfsIpcRequest,
        id: u64,
        handle: &RemoteHandle,
    ) -> Result<(), i32> {
        let path = handle.path.as_bytes();
        let mut record =
            checkpoint_handle_record(id, handle, VFSD_OPEN_MUTATION_OPEN, request.arg0, 0)?;
        let ordinal = path.len().div_ceil(SERVICE_CHECKPOINT_VALUE_CAPACITY) as u64 + 1;
        (record.operation_hi, record.operation_lo) = checkpoint_suboperation(request, ordinal);
        record.revision = 1;
        let mut args = RustosVfsDescriptionArgs {
            op: VFS_DESCRIPTION_OPEN,
            client_pid: request.pid,
            path_len: path.len() as u32,
            record,
            ..Default::default()
        };
        args.path[..path.len()].copy_from_slice(path);
        description_broker(&mut args)?;
        self.publish_checkpoint_record(record);
        self.delegated_descriptions.insert(
            id,
            DelegatedDescription {
                client_pid: request.pid,
                active: true,
            },
        );
        Ok(())
    }

    pub(super) fn close_delegated_description(&mut self, request: &VfsIpcRequest) -> Result<(), i32> {
        let id = request.remote_id;
        let tombstone = checkpoint_handle_tombstone(id)?;
        let record = if self.delegated_descriptions.contains_key(&id) {
            self.prepare_checkpoint_mutate(tombstone, request.operation_hi, request.operation_lo)?
                .map_err(|_| EIO)?
        } else {
            // A lost reply may leave only the boot-lifetime tombstone, even
            // through a vfsd restart. No live record can be closed this way.
            ServiceCheckpointRecordWire {
                operation_hi: request.operation_hi,
                operation_lo: request.operation_lo,
                ..tombstone
            }
        };
        description_broker(&mut RustosVfsDescriptionArgs {
            op: VFS_DESCRIPTION_CLOSE,
            record,
            ..Default::default()
        })?;
        self.retire_closed_handle(id);
        self.delegated_descriptions.remove(&id);
        self.forget_checkpoint_key(checkpoint_handle_key(id));
        Ok(())
    }
}
