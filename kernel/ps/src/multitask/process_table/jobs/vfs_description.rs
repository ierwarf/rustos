//! Bounded boot-lifetime storage coupled to Job session accounting. The
//! provider owns the record contents; this ledger owns ordering and quota.
use super::*;
use alloc::vec::Vec;
use rustos_user_abi::syscall::*;

const SLOTS: usize = 4096;
const BUCKETS: usize = 1024;
const _: () = assert!(SLOTS < u16::MAX as usize);

#[derive(Clone, Copy)]
struct Row {
    wire: RustosVfsDescriptionArgs,
    /// Some for a charged description; None is a terminal replay receipt.
    job: Option<JobId>,
}

struct Slot {
    row: Option<Row>,
    // Index plus one; points into the hash chain or free list.
    next: u16,
}

pub(in crate::multitask::process_table) struct DescriptionLedger {
    slots: Vec<Slot>,
    buckets: [u16; BUCKETS],
    free: u16,
}

impl DescriptionLedger {
    pub(in crate::multitask::process_table) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            buckets: [0; BUCKETS],
            free: 0,
        }
    }

    fn bucket(id: u64) -> usize {
        (id.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - BUCKETS.ilog2())) as usize
    }

    fn find(&self, id: u64) -> Option<usize> {
        let mut link = self.buckets[Self::bucket(id)];
        while link != 0 {
            let index = usize::from(link - 1);
            let slot = &self.slots[index];
            if slot
                .row
                .as_ref()
                .is_some_and(|row| row.wire.record.key_hi == id)
            {
                return Some(index);
            }
            link = slot.next;
        }
        None
    }

    fn has_space(&self) -> bool {
        self.free != 0 || (self.slots.len() < SLOTS && self.slots.capacity() >= SLOTS)
    }

    fn insert(&mut self, row: Row) {
        let bucket = Self::bucket(row.wire.record.key_hi);
        let next = self.buckets[bucket];
        let slot = Slot {
            row: Some(row),
            next,
        };
        let index = if self.free == 0 {
            let index = self.slots.len();
            self.slots.push(slot); // pre-reserved before entering the policy/Job lock
            index
        } else {
            let index = usize::from(self.free - 1);
            self.free = core::mem::replace(&mut self.slots[index], slot).next;
            index
        };
        self.buckets[bucket] = (index + 1) as u16;
    }

    fn acknowledge(&mut self, id: u64, operation: (u64, u64)) -> bool {
        let bucket = Self::bucket(id);
        let mut prev: Option<usize> = None;
        let mut link = self.buckets[bucket];
        while link != 0 {
            let index = usize::from(link - 1);
            let slot = &self.slots[index];
            if let Some(row) = slot.row.as_ref().filter(|r| r.wire.record.key_hi == id) {
                let r = &row.wire.record;
                if row.job.is_some() || (r.operation_hi, r.operation_lo) != operation {
                    return false;
                }
                if let Some(prev) = prev {
                    self.slots[prev].next = slot.next;
                } else {
                    self.buckets[bucket] = slot.next;
                }
                self.slots[index] = Slot {
                    row: None,
                    next: self.free,
                };
                self.free = (index + 1) as u16;
                return true;
            }
            prev = Some(index);
            link = slot.next;
        }
        false
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum DescriptionError {
    Denied,
    Missing,
    Conflict,
    NoMemory,
    Full,
    Accounting(JobError),
}

/// Optional allocation is deliberately outside the service publication and
/// process-table locks. Once reserved, the ledger never allocates on a turn.
pub fn reserve_vfs_description_slots() -> Result<(), DescriptionError> {
    if PROCESS_TABLE.lock().vfs_descriptions.slots.capacity() >= SLOTS {
        return Ok(());
    }
    let mut reserve = Vec::new();
    reserve
        .try_reserve_exact(SLOTS)
        .map_err(|_| DescriptionError::NoMemory)?;
    let mut table = PROCESS_TABLE.lock();
    if table.vfs_descriptions.slots.capacity() < SLOTS {
        core::mem::swap(&mut table.vfs_descriptions.slots, &mut reserve);
    }
    Ok(())
}

/// Caller pins the live service publication and checks its positive grant.
/// The provider's live negative JobPolicy, the actual client Job and every
/// ancestor's quota are evaluated under the same lock as publication.
pub fn transact_vfs_description(
    provider: u64,
    args: &mut RustosVfsDescriptionArgs,
) -> Result<u64, DescriptionError> {
    use DescriptionError::*;
    let mut table = PROCESS_TABLE.lock();
    let provider_job = live_process_job(&table, provider).ok_or(Denied)?;
    let policy = policy::info_locked(&table, provider_job)
        .map_err(|_| Denied)?
        .effective;
    let allowed = match args.op {
        VFS_DESCRIPTION_SCAN => policy.allows(VFS_DESCRIPTION_POLICY_READ),
        VFS_DESCRIPTION_UPDATE => policy.allows(VFS_DESCRIPTION_POLICY_WRITE),
        VFS_DESCRIPTION_OPEN | VFS_DESCRIPTION_CLOSE => {
            policy.allows(VFS_DESCRIPTION_POLICY_WRITE)
                && policy.allows(VFS_DESCRIPTION_POLICY_SESSION)
        }
        _ => false,
    };
    if !allowed {
        return Err(Denied);
    }
    if args.op == VFS_DESCRIPTION_SCAN {
        let start = usize::try_from(args.cursor).unwrap_or(usize::MAX);
        if let Some(slots) = table.vfs_descriptions.slots.get(start..) {
            for (index, slot) in slots.iter().enumerate() {
                if let Some(row) = slot.row.as_ref().filter(|row| row.job.is_some()) {
                    *args = row.wire;
                    return Ok((start + index + 1) as u64);
                }
            }
        }
        return Ok(0);
    }
    let r = &args.record;
    if let Some(index) = table.vfs_descriptions.find(r.key_hi) {
        let Some(row) = table.vfs_descriptions.slots[index].row.as_ref() else {
            panic!(
                "process_table::jobs::vfs_description: indexed row missing at slot {index}"
            );
        };
        let current = &row.wire.record;
        if (r.operation_hi, r.operation_lo) == (current.operation_hi, current.operation_lo) {
            return if (r == current
                && args.op == row.wire.op
                && (args.op != VFS_DESCRIPTION_OPEN || args == &row.wire))
                || (args.op == VFS_DESCRIPTION_CLOSE
                    && r.revision == 0
                    && r.key_lo == current.key_lo
                    && row.job.is_none())
            {
                Ok(0)
            } else {
                Err(Conflict)
            };
        }
        if args.op == VFS_DESCRIPTION_CLOSE && r.revision == 0 {
            return Err(Missing);
        }
        let job = row.job.ok_or(Conflict)?;
        if args.op == VFS_DESCRIPTION_OPEN
            || r.key_lo != current.key_lo
            || current.revision.checked_add(1) != Some(r.revision)
        {
            return Err(Conflict);
        }
        if args.op == VFS_DESCRIPTION_CLOSE {
            session_refund_preflight(&table, job).map_err(Accounting)?;
            // Publish the final tombstone before refund. The two changes
            // become observable together when we release PROCESS_TABLE.
            table.vfs_descriptions.slots[index].row = Some(Row {
                wire: *args,
                job: None,
            });
            adjust_session_chain(&mut table, job, false);
            // A live job cannot have a killing ancestor (job_kill marks the
            // full subtree, and job_create_child rejects killing parents).
            if table.jobs[job.index as usize].state == JobState::Killing {
                table.release_dead_jobs();
            }
        } else {
            let Some(row) = table.vfs_descriptions.slots[index].row.as_mut() else {
                panic!(
                    "process_table::jobs::vfs_description: indexed row missing at slot {index}"
                );
            };
            row.wire.record = *r;
            row.wire.op = args.op;
        }
        return Ok(0);
    }
    if args.op != VFS_DESCRIPTION_OPEN {
        return Err(Missing);
    }
    if r.revision != 1 {
        return Err(Conflict);
    }
    if !table.vfs_descriptions.has_space() {
        return Err(Full);
    }
    let job = live_process_job(&table, args.client_pid).ok_or(Accounting(JobError::Stale))?;
    session_charge_preflight(&table, job).map_err(Accounting)?;
    adjust_session_chain(&mut table, job, true);
    table.vfs_descriptions.insert(Row {
        wire: *args,
        job: Some(job),
    });
    Ok(0)
}

fn live_process_job(table: &ProcessTable, pid: u64) -> Option<JobId> {
    let index = table.find_pid_slot(pid, |object| !object.exiting)?;
    Some(table.slots[index].object.as_deref()?.job)
}

/// Internal transport receipt, never an application/provider syscall. This
/// only erases an already-refunded tombstone after checked CLOSE completion.
pub fn acknowledge_vfs_description(id: u64, hi: u64, lo: u64) -> bool {
    PROCESS_TABLE
        .lock()
        .vfs_descriptions
        .acknowledge(id, (hi, lo))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multitask::process_table::{
        spawn,
        tests::{isolate_process_table, new_state},
    };

    fn spawn_in(pid: u64, job: JobId) {
        let reservation = reserve_spawn_in(Some(job)).unwrap();
        spawn::publish_spawn(reservation, pid, None, new_state()).unwrap();
    }

    fn args(op: u16, id: u64, revision: u64, nonce: u64) -> RustosVfsDescriptionArgs {
        RustosVfsDescriptionArgs {
            op,
            client_pid: if op == VFS_DESCRIPTION_OPEN { 501 } else { 0 },
            record: ServiceCheckpointRecordWire {
                key_hi: id,
                key_lo: 5,
                revision,
                operation_hi: 123,
                operation_lo: nonce,
                flags: if op == VFS_DESCRIPTION_CLOSE {
                    SERVICE_CHECKPOINT_FLAG_TOMBSTONE
                } else {
                    0
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn delegated_description_survives_replacement_and_refunds_original_job_once() {
        let _isolation = isolate_process_table();
        let parent = job_create_child(ROOT_JOB).unwrap();
        let payer = job_create_child(parent).unwrap();
        let provider_job = job_create_child(ROOT_JOB).unwrap();
        spawn_in(501, payer);
        spawn_in(502, provider_job);
        spawn_in(503, provider_job);
        reserve_vfs_description_slots().unwrap();
        job_set_session_limit(parent, 1).unwrap();

        let mut open = args(VFS_DESCRIPTION_OPEN, 21, 1, 11);
        open.path_len = 2;
        open.path[..2].copy_from_slice(b"/a");
        assert_eq!(transact_vfs_description(502, &mut open), Ok(0));
        assert_eq!(transact_vfs_description(502, &mut open), Ok(0));
        assert_eq!(job_session_info(payer).unwrap().usage, 1);
        assert_eq!(job_session_info(parent).unwrap().usage, 1);
        assert_eq!(job_session_info(provider_job).unwrap().usage, 0);
        assert_eq!(
            transact_vfs_description(502, &mut args(VFS_DESCRIPTION_OPEN, 22, 1, 12)),
            Err(DescriptionError::Accounting(JobError::Full))
        );
        assert!(!acknowledge_vfs_description(21, 123, 11));

        let mut update = args(VFS_DESCRIPTION_UPDATE, 21, 2, 13);
        assert_eq!(transact_vfs_description(502, &mut update), Ok(0));
        assert_eq!(transact_vfs_description(502, &mut update), Ok(0));
        let mut scan = RustosVfsDescriptionArgs {
            op: VFS_DESCRIPTION_SCAN,
            ..Default::default()
        };
        assert_eq!(transact_vfs_description(503, &mut scan), Ok(1));
        assert_eq!(scan.record, update.record);
        assert_eq!(&scan.path[..scan.path_len as usize], b"/a");
        assert_eq!(scan.client_pid, 501);

        let mut close = args(VFS_DESCRIPTION_CLOSE, 21, 3, 14);
        let deny = JobPolicy::ALL
            .with_operation(VFS_DESCRIPTION_POLICY_SESSION, false)
            .unwrap();
        job_set_policy(provider_job, deny).unwrap();
        assert_eq!(
            transact_vfs_description(503, &mut close),
            Err(DescriptionError::Denied)
        );
        assert_eq!(job_session_info(payer).unwrap().usage, 1);
        job_set_policy(provider_job, JobPolicy::ALL).unwrap();
        assert_eq!(transact_vfs_description(503, &mut close), Ok(0));
        assert_eq!(job_session_info(payer).unwrap().usage, 0);
        assert_eq!(job_session_info(parent).unwrap().usage, 0);
        close.record.revision = 0;
        assert_eq!(transact_vfs_description(503, &mut close), Ok(0));
        assert_eq!(
            transact_vfs_description(503, &mut open),
            Err(DescriptionError::Conflict)
        );
        assert!(!acknowledge_vfs_description(21, 123, 15));
        assert!(acknowledge_vfs_description(21, 123, 14));
        assert!(!acknowledge_vfs_description(21, 123, 14));
        assert_eq!(
            transact_vfs_description(503, &mut close),
            Err(DescriptionError::Missing)
        );
        assert_eq!(
            transact_vfs_description(503, &mut args(VFS_DESCRIPTION_OPEN, 22, 1, 12)),
            Ok(0)
        );
        assert_eq!(
            PROCESS_TABLE.lock().vfs_descriptions.slots.len(),
            1,
            "receipt freed its slot"
        );
    }
}
