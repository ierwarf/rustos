//! Rootd replay bridge for kernel-resident checkpoint operations.
//!
//! Every mutation accepted by the in-memory DAG is appended before the
//! service receives its ACK. On rootd process restart the same operation log
//! (exact snapshot prefix plus incremental tail) is replayed into a fresh
//! DAG. Rotation keeps the old journal readable until one exact commit. The
//! journal remains boot-lifetime state, not disk durability.
use super::service_checkpoint::ServiceCheckpointStore;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use rustos_user_abi::syscall::{
    CHECKPOINT_JOURNAL_ABI_VERSION, CHECKPOINT_JOURNAL_CAPACITY, CHECKPOINT_JOURNAL_OP_APPEND,
    CHECKPOINT_JOURNAL_OP_READ, CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN,
    CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT, CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED,
    CHECKPOINT_JOURNAL_RECORD_COMPACT, CHECKPOINT_JOURNAL_RECORD_MUTATE,
    CHECKPOINT_JOURNAL_RECORD_SEED, CHECKPOINT_JOURNAL_SNAPSHOT_THRESHOLD,
    RustosCheckpointJournalArgs, SYS_RUSTOS_CHECKPOINT_JOURNAL, ServiceCheckpointRecordWire,
};

// Accessed only by the one serialized rootd DAG owner; no cross-thread
// publication. Keeping the acknowledgement here avoids borrowing the store
// recursively from a preflight/journal/apply callback.
static HEAD_EPOCH: AtomicU64 = AtomicU64::new(0);
static HEAD_CURSOR: AtomicU64 = AtomicU64::new(0);
static RETRY_AFTER_NS: AtomicU64 = AtomicU64::new(0);

fn note_head(epoch: u64, cursor: u64) {
    HEAD_EPOCH.store(epoch, Relaxed);
    HEAD_CURSOR.store(cursor, Relaxed);
}

fn syscall(mut args: RustosCheckpointJournalArgs) -> Result<RustosCheckpointJournalArgs, i32> {
    let status = super::syscall1(
        SYS_RUSTOS_CHECKPOINT_JOURNAL,
        &mut args as *mut RustosCheckpointJournalArgs as u64,
    );
    if status < 0 {
        Err((-status) as i32)
    } else {
        Ok(args)
    }
}

pub(super) fn append(
    service: u64,
    kind: u16,
    record: ServiceCheckpointRecordWire,
) -> Result<u64, i32> {
    if service == 0
        || !matches!(
            kind,
            CHECKPOINT_JOURNAL_RECORD_MUTATE | CHECKPOINT_JOURNAL_RECORD_COMPACT
        )
    {
        return Err(22);
    }
    let reply = syscall(RustosCheckpointJournalArgs {
        abi_version: CHECKPOINT_JOURNAL_ABI_VERSION,
        op: CHECKPOINT_JOURNAL_OP_APPEND,
        service_id: service,
        record_kind: kind,
        record,
        ..RustosCheckpointJournalArgs::default()
    })?;
    if reply.service_id != service
        || reply.record_kind != kind
        || reply.record != record
        || reply.next_cursor == 0
        || reply.done != 0
        || reply.epoch == 0
        || reply.next_cursor > reply.cursor
        || reply.cursor > CHECKPOINT_JOURNAL_CAPACITY as u64
    {
        return Err(71);
    }
    note_head(reply.epoch, reply.cursor);
    Ok(reply.next_cursor)
}

pub(super) fn replay(store: &mut ServiceCheckpointStore) -> Result<u64, i32> {
    let mut cursor = 0_u64;
    let mut epoch = 0_u64;
    let mut seed_prefix = true;
    loop {
        let reply = syscall(RustosCheckpointJournalArgs {
            abi_version: CHECKPOINT_JOURNAL_ABI_VERSION,
            op: CHECKPOINT_JOURNAL_OP_READ,
            cursor,
            epoch,
            ..RustosCheckpointJournalArgs::default()
        })?;
        if reply.epoch == 0 || (epoch != 0 && reply.epoch != epoch) {
            return Err(71);
        }
        epoch = reply.epoch;
        if reply.done != 0 {
            if reply.done != 1 || reply.next_cursor != cursor {
                return Err(71);
            }
            note_head(epoch, cursor);
            return Ok(cursor);
        }
        if reply.next_cursor != cursor.checked_add(1).ok_or(75)? || reply.service_id == 0 {
            return Err(71);
        }
        match reply.record_kind {
            CHECKPOINT_JOURNAL_RECORD_SEED if seed_prefix => {
                store.restore_snapshot_row(reply.service_id, reply.record)?;
            }
            CHECKPOINT_JOURNAL_RECORD_MUTATE => {
                seed_prefix = false;
                store.mutate(reply.service_id, reply.record)?;
            }
            CHECKPOINT_JOURNAL_RECORD_COMPACT => {
                seed_prefix = false;
                store.compact(reply.service_id, reply.record)?;
            }
            _ => return Err(71),
        };
        cursor = reply.next_cursor;
    }
}

/// Called only between control turns, after the store has applied the last
/// journaled mutation. Failed attempts leave the old journal authoritative.
pub(super) fn maintain(store: &ServiceCheckpointStore) {
    let cursor = HEAD_CURSOR.load(Relaxed);
    if cursor < CHECKPOINT_JOURNAL_SNAPSHOT_THRESHOLD as u64 {
        return;
    }
    let now = rustos_svc_runtime::syscall::monotonic_nanos();
    if now < RETRY_AFTER_NS.load(Relaxed) {
        return;
    }
    match rotate(store, HEAD_EPOCH.load(Relaxed), cursor) {
        Ok(rows) => {
            RETRY_AFTER_NS.store(0, Relaxed);
            super::debug_line(
                alloc::format!("rootd: checkpoint journal rotated old={cursor} live={rows}\n")
                    .as_bytes(),
            );
        }
        Err(errno) => {
            // Do not spin on allocation failure, and retry even if the full
            // old journal cannot accept an additional append in the meantime.
            // timing(backoff): allow allocator pressure to clear before restaging.
            const ROTATION_RETRY_NS: u64 = 100_000_000;
            RETRY_AFTER_NS.store(now.saturating_add(ROTATION_RETRY_NS), Relaxed);
            super::debug_line(
                alloc::format!(
                    "rootd: checkpoint rotation refused errno={errno} cursor={cursor}\n"
                )
                .as_bytes(),
            );
        }
    }
}

fn rotate(store: &ServiceCheckpointStore, epoch: u64, cursor: u64) -> Result<u64, i32> {
    let rows = store.snapshot_rows();
    let count = rows.len() as u64;
    let header = RustosCheckpointJournalArgs {
        abi_version: CHECKPOINT_JOURNAL_ABI_VERSION,
        epoch,
        ..Default::default()
    };
    let begin = syscall(RustosCheckpointJournalArgs {
        op: CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN,
        cursor,
        snapshot_rows: count,
        ..header
    })?;
    if begin.ticket == 0
        || begin.epoch != epoch
        || begin.cursor != cursor
        || begin.snapshot_rows != count
    {
        return Err(71);
    }
    let header = RustosCheckpointJournalArgs {
        ticket: begin.ticket,
        ..header
    };
    for (i, (service_id, record)) in rows.enumerate() {
        let cursor = i as u64;
        let reply = syscall(RustosCheckpointJournalArgs {
            op: CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED,
            cursor,
            service_id,
            record_kind: CHECKPOINT_JOURNAL_RECORD_SEED,
            record,
            ..header
        })?;
        if reply.next_cursor != cursor + 1
            || reply.epoch != epoch
            || reply.ticket != header.ticket
            || reply.service_id != service_id
            || reply.record != record
        {
            return Err(71);
        }
    }
    let commit = syscall(RustosCheckpointJournalArgs {
        op: CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT,
        cursor: count,
        ..header
    })?;
    if Some(commit.epoch) != epoch.checked_add(1)
        || commit.next_cursor != count
        || commit.ticket != header.ticket
    {
        return Err(71);
    }
    note_head(commit.epoch, count);
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_journal_contract_has_distinct_mutation_and_compaction_kinds() {
        assert_ne!(
            CHECKPOINT_JOURNAL_RECORD_MUTATE,
            CHECKPOINT_JOURNAL_RECORD_COMPACT
        );
    }
}
