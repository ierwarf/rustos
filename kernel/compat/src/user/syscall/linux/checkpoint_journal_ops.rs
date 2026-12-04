//! Boot-lifetime recovery journal for rootd. Only the supervisor capability
//! admits operations. The kernel owns bounded storage and atomic publication;
//! rootd owns snapshot contents and the service checkpoint DAG.

use super::*;
use alloc::vec::Vec;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{
    CHECKPOINT_JOURNAL_ABI_VERSION, CHECKPOINT_JOURNAL_CAPACITY, CHECKPOINT_JOURNAL_OP_APPEND,
    CHECKPOINT_JOURNAL_OP_READ, CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN,
    CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT, CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED,
    CHECKPOINT_JOURNAL_RECORD_COMPACT, CHECKPOINT_JOURNAL_RECORD_MUTATE,
    CHECKPOINT_JOURNAL_RECORD_SEED, RustosCheckpointJournalArgs, SERVICE_CHECKPOINT_ABI_VERSION,
    SERVICE_CHECKPOINT_MAX_RECORDS, ServiceCapability, ServiceCheckpointRecordWire,
};

const JOURNAL_INDEX_SLOTS: usize = 2 * CHECKPOINT_JOURNAL_CAPACITY.next_power_of_two();
const _: () = assert!(CHECKPOINT_JOURNAL_CAPACITY <= u16::MAX as usize);
const ENOSPC: i64 = 28;
const EPROTO: i64 = 71;
const ESTALE: i64 = 116;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JournalEntry {
    service: u64,
    kind: u16,
    record: ServiceCheckpointRecordWire,
}

struct Journal {
    entries: Vec<JournalEntry>,
    /// Open-addressed operation index. A nonzero slot is a one-based cursor.
    index: Vec<u16>,
}

impl Journal {
    const fn empty() -> Self {
        Self {
            entries: Vec::new(),
            index: Vec::new(),
        }
    }

    fn try_new() -> Result<Self, i64> {
        let mut log = Self::empty();
        log.entries
            .try_reserve_exact(CHECKPOINT_JOURNAL_CAPACITY)
            .map_err(|_| LINUX_ENOMEM)?;
        log.index
            .try_reserve_exact(JOURNAL_INDEX_SLOTS)
            .map_err(|_| LINUX_ENOMEM)?;
        log.index.resize(JOURNAL_INDEX_SLOTS, 0);
        Ok(log)
    }

    fn append(
        &mut self,
        service: u64,
        kind: u16,
        record: ServiceCheckpointRecordWire,
    ) -> Result<u64, i64> {
        let start = Self::bucket(service, kind, &record);
        for probe in 0..JOURNAL_INDEX_SLOTS {
            let cell = (start + probe) & (JOURNAL_INDEX_SLOTS - 1);
            let cursor = self.index[cell] as usize;
            if cursor == 0 {
                if self.entries.len() >= CHECKPOINT_JOURNAL_CAPACITY {
                    return Err(ENOSPC);
                }
                self.entries.push(JournalEntry {
                    service,
                    kind,
                    record,
                });
                self.index[cell] = self.entries.len() as u16;
                return Ok(self.entries.len() as u64);
            }
            let older = self.entries.get(cursor - 1).ok_or(EPROTO)?;
            if older.service == service
                && older.kind == kind
                && older.record.key_hi == record.key_hi
                && older.record.key_lo == record.key_lo
                && older.record.operation_hi == record.operation_hi
                && older.record.operation_lo == record.operation_lo
            {
                return if older.record == record {
                    Ok(cursor as u64)
                } else {
                    Err(EPROTO)
                };
            }
        }
        Err(EPROTO) // An admitted log cannot fill the index.
    }

    fn bucket(service: u64, kind: u16, record: &ServiceCheckpointRecordWire) -> usize {
        fn mix(mut x: u64) -> u64 {
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            x ^ (x >> 31)
        }
        let hash = mix(service ^ u64::from(kind).rotate_left(32))
            ^ mix(record.key_hi).rotate_left(13)
            ^ mix(record.key_lo).rotate_left(23)
            ^ mix(record.operation_hi).rotate_left(37)
            ^ mix(record.operation_lo).rotate_left(51);
        hash as usize & (JOURNAL_INDEX_SLOTS - 1)
    }

    fn read(&self, cursor: u64) -> Result<Option<(u64, JournalEntry)>, i64> {
        let index = usize::try_from(cursor).map_err(|_| LINUX_EINVAL)?;
        if index > self.entries.len() {
            return Err(LINUX_EINVAL);
        }
        Ok(self
            .entries
            .get(index)
            .copied()
            .map(|entry| (cursor + 1, entry)))
    }
}

struct Staging {
    base_epoch: u64,
    ticket: u64,
    expected_rows: u64,
    log: Journal,
}

/// A sampled rootd epoch is a change generation, not a PID or a clock. A
/// concurrent append invalidates both paged replay and the staged snapshot.
struct State {
    log: Journal,
    epoch: u64,
    last_ticket: u64,
    staging: Option<Staging>,
}

impl State {
    const fn new() -> Self {
        Self {
            log: Journal::empty(),
            epoch: 1,
            last_ticket: 0,
            staging: None,
        }
    }

    fn append(&mut self, args: &mut RustosCheckpointJournalArgs) -> Result<(), i64> {
        let old_len = self.log.entries.len();
        let next_epoch = self.epoch.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
        args.next_cursor = self
            .log
            .append(args.service_id, args.record_kind, args.record)?;
        if self.log.entries.len() != old_len {
            self.epoch = next_epoch;
        }
        args.cursor = self.log.entries.len() as u64;
        args.epoch = self.epoch;
        Ok(())
    }

    fn read(&self, args: &mut RustosCheckpointJournalArgs) -> Result<(), i64> {
        if args.epoch != 0 && args.epoch != self.epoch {
            return Err(ESTALE);
        }
        args.epoch = self.epoch;
        if let Some((next, entry)) = self.log.read(args.cursor)? {
            args.next_cursor = next;
            args.service_id = entry.service;
            args.record_kind = entry.kind;
            args.record = entry.record;
        } else {
            args.next_cursor = args.cursor;
            args.done = 1;
        }
        Ok(())
    }

    fn begin(
        &mut self,
        args: &mut RustosCheckpointJournalArgs,
        log: Journal,
    ) -> (Result<(), i64>, Option<Journal>) {
        if args.epoch != self.epoch || args.cursor != self.log.entries.len() as u64 {
            return (Err(ESTALE), Some(log));
        }
        let Some(ticket) = self.last_ticket.checked_add(1) else {
            return (Err(LINUX_EOVERFLOW), Some(log));
        };
        self.last_ticket = ticket;
        args.ticket = ticket;
        let previous = self.staging.replace(Staging {
            base_epoch: self.epoch,
            ticket,
            expected_rows: args.snapshot_rows,
            log,
        });
        (Ok(()), previous.map(|pending| pending.log))
    }

    fn pending(&mut self, args: &RustosCheckpointJournalArgs) -> Result<&mut Staging, i64> {
        let stage = self.staging.as_mut().ok_or(ESTALE)?;
        if args.epoch != self.epoch
            || stage.base_epoch != self.epoch
            || stage.ticket != args.ticket
            || stage.log.entries.len() as u64 != args.cursor
        {
            return Err(ESTALE);
        }
        Ok(stage)
    }

    fn seed(&mut self, args: &mut RustosCheckpointJournalArgs) -> Result<(), i64> {
        let stage = self.pending(args)?;
        if stage.log.entries.len() as u64 >= stage.expected_rows {
            return Err(ENOSPC);
        }
        let next =
            stage
                .log
                .append(args.service_id, CHECKPOINT_JOURNAL_RECORD_SEED, args.record)?;
        if next != args.cursor + 1 {
            return Err(EPROTO);
        }
        args.next_cursor = next;
        Ok(())
    }

    fn commit(&mut self, args: &mut RustosCheckpointJournalArgs) -> Result<Journal, i64> {
        if self.pending(args)?.expected_rows != args.cursor {
            return Err(ESTALE);
        }
        let epoch = self.epoch.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
        let stage = self.staging.take().ok_or(ESTALE)?;
        // The old log remains the only readable state until this exchange.
        let old = core::mem::replace(&mut self.log, stage.log);
        self.epoch = epoch;
        args.epoch = epoch;
        args.next_cursor = args.cursor;
        Ok(old)
    }
}

static JOURNAL: TrackedSpinLock<State, { LockClass::ProcBrokerRegistry as u8 }> =
    TrackedSpinLock::new(State::new());

fn valid_request(args: &RustosCheckpointJournalArgs) -> bool {
    if args.abi_version != CHECKPOINT_JOURNAL_ABI_VERSION
        || args.flags != 0
        || args.reserved != 0
        || args.next_cursor != 0
        || args.done != 0
        || (args.op != CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN && args.snapshot_rows != 0)
    {
        return false;
    }
    let blank_record = || {
        args.service_id == 0
            && args.record_kind == 0
            && args.record == ServiceCheckpointRecordWire::default()
    };
    let valid_record = || {
        args.service_id != 0
            && args.record.version == SERVICE_CHECKPOINT_ABI_VERSION
            && args.record.revision != 0
            && (args.record.key_hi != 0 || args.record.key_lo != 0)
            && args.record.value_len as usize <= args.record.value.len()
            && (args.record.operation_hi != 0 || args.record.operation_lo != 0)
    };
    match args.op {
        CHECKPOINT_JOURNAL_OP_APPEND => {
            args.epoch == 0
                && args.ticket == 0
                && args.cursor == 0
                && matches!(
                    args.record_kind,
                    CHECKPOINT_JOURNAL_RECORD_MUTATE | CHECKPOINT_JOURNAL_RECORD_COMPACT
                )
                && valid_record()
        }
        CHECKPOINT_JOURNAL_OP_READ => {
            args.ticket == 0 && (args.cursor == 0 || args.epoch != 0) && blank_record()
        }
        CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN => {
            args.ticket == 0
                && args.epoch != 0
                && blank_record()
                && args.snapshot_rows <= SERVICE_CHECKPOINT_MAX_RECORDS as u64
                && args.snapshot_rows <= args.cursor
        }
        CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED => {
            args.ticket != 0
                && args.epoch != 0
                && args.record_kind == CHECKPOINT_JOURNAL_RECORD_SEED
                && valid_record()
        }
        CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT => {
            args.ticket != 0 && args.epoch != 0 && blank_record()
        }
        _ => false,
    }
}

fn append_current(args: &mut RustosCheckpointJournalArgs) -> Result<(), i64> {
    {
        let mut state = JOURNAL.lock();
        if !state.log.index.is_empty() {
            return state.append(args);
        }
    }
    let fresh = Journal::try_new()?;
    let (result, old) = {
        let mut state = JOURNAL.lock();
        let old = if state.log.index.is_empty() {
            core::mem::replace(&mut state.log, fresh)
        } else {
            fresh
        };
        (state.append(args), old)
    };
    drop(old);
    result
}

pub(super) fn syscall_linux_rustos_checkpoint_journal(ptr: u64) -> u64 {
    linux_unit_result((|| {
        let mut args: RustosCheckpointJournalArgs =
            require_capability_and_read_args(ServiceCapability::RootSupervisor, ptr)?;
        if !valid_request(&args) {
            return Err(LINUX_EINVAL);
        }
        validate_user_write_struct::<RustosCheckpointJournalArgs>(ptr)?;
        match args.op {
            CHECKPOINT_JOURNAL_OP_APPEND => append_current(&mut args)?,
            CHECKPOINT_JOURNAL_OP_READ => JOURNAL.lock().read(&mut args)?,
            CHECKPOINT_JOURNAL_OP_SNAPSHOT_BEGIN => {
                let previous = {
                    let mut state = JOURNAL.lock();
                    if state.epoch != args.epoch || state.log.entries.len() as u64 != args.cursor {
                        return Err(ESTALE);
                    }
                    state.staging.take().map(|pending| pending.log)
                };
                // Crash-abandoned staging is an uncommitted buffer, not a
                // third allocation required for the next rotation attempt.
                let fresh = if let Some(mut log) = previous {
                    log.entries.clear();
                    log.index.fill(0);
                    log
                } else {
                    Journal::try_new()?
                };
                let (result, retire) = JOURNAL.lock().begin(&mut args, fresh);
                drop(retire);
                result?;
            }
            CHECKPOINT_JOURNAL_OP_SNAPSHOT_SEED => JOURNAL.lock().seed(&mut args)?,
            CHECKPOINT_JOURNAL_OP_SNAPSHOT_COMMIT => {
                let retire = JOURNAL.lock().commit(&mut args)?;
                drop(retire);
            }
            _ => return Err(LINUX_EINVAL),
        }
        write_user_struct(ptr, &args)
    })())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire() -> ServiceCheckpointRecordWire {
        ServiceCheckpointRecordWire {
            key_hi: 1,
            operation_hi: 8,
            revision: 1,
            ..ServiceCheckpointRecordWire::default()
        }
    }

    #[test]
    fn journal_append_replay_and_conflicting_duplicate() {
        let mut log = Journal::try_new().unwrap();
        let record = wire();
        assert_eq!(
            log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, record),
            Ok(1)
        );
        assert_eq!(
            log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, record),
            Ok(1)
        );
        assert_eq!(log.read(0).unwrap().unwrap().1.record, record);
        assert_eq!(log.read(1), Ok(None));
        let mut collision = record;
        collision.operation_lo = (1..2_000_000)
            .find(|&n| {
                Journal::bucket(
                    2,
                    CHECKPOINT_JOURNAL_RECORD_MUTATE,
                    &ServiceCheckpointRecordWire {
                        operation_lo: n,
                        ..record
                    },
                ) == Journal::bucket(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, &record)
            })
            .unwrap();
        assert_eq!(
            log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, collision),
            Ok(2)
        );
        assert_eq!(
            log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, collision),
            Ok(2)
        );
        assert_eq!(log.read(1).unwrap().unwrap().1.record, collision);
        assert_eq!(
            log.append(
                2,
                CHECKPOINT_JOURNAL_RECORD_MUTATE,
                ServiceCheckpointRecordWire {
                    revision: 2,
                    ..record
                }
            ),
            Err(EPROTO)
        );
        assert_eq!(log.read(2), Ok(None));
    }

    #[test]
    fn snapshot_is_invisible_until_exact_commit_and_stale_transactions_cannot_replace() {
        let mut state = State::new();
        state.log = Journal::try_new().unwrap();
        let mut append = RustosCheckpointJournalArgs {
            service_id: 2,
            record_kind: CHECKPOINT_JOURNAL_RECORD_MUTATE,
            record: wire(),
            ..Default::default()
        };
        state.append(&mut append).unwrap();
        let mut first = RustosCheckpointJournalArgs {
            cursor: 1,
            epoch: append.epoch,
            snapshot_rows: 1,
            ..Default::default()
        };
        state
            .begin(&mut first, Journal::try_new().unwrap())
            .0
            .unwrap();
        let mut seed = RustosCheckpointJournalArgs {
            service_id: 2,
            record: ServiceCheckpointRecordWire {
                revision: 5,
                ..wire()
            },
            cursor: 0,
            epoch: first.epoch,
            ticket: first.ticket,
            ..Default::default()
        };
        state.seed(&mut seed).unwrap();
        assert_eq!(state.log.read(0).unwrap().unwrap().1.record.revision, 1);
        let mut second = RustosCheckpointJournalArgs { ticket: 0, ..first };
        state
            .begin(&mut second, Journal::try_new().unwrap())
            .0
            .unwrap();
        assert!(matches!(state.commit(&mut first), Err(ESTALE)));
        let mut premature = RustosCheckpointJournalArgs {
            cursor: 0,
            snapshot_rows: 0,
            ..second
        };
        assert!(matches!(state.commit(&mut premature), Err(ESTALE)));
        seed.ticket = second.ticket;
        state.seed(&mut seed).unwrap();
        let mut wrong_count = RustosCheckpointJournalArgs {
            cursor: 0,
            ..second
        };
        assert!(matches!(state.commit(&mut wrong_count), Err(ESTALE)));
        assert_eq!(state.log.read(0).unwrap().unwrap().1.record.revision, 1);
        state.commit(&mut second).unwrap();
        let mut old_read = RustosCheckpointJournalArgs {
            epoch: first.epoch,
            ..Default::default()
        };
        assert_eq!(state.read(&mut old_read), Err(ESTALE));
        let entry = state.log.read(0).unwrap().unwrap().1;
        assert_eq!(entry.kind, CHECKPOINT_JOURNAL_RECORD_SEED);
        assert_eq!(entry.record.revision, 5);
    }

    #[test]
    fn append_after_begin_invalidates_the_snapshot_epoch() {
        let mut state = State::new();
        state.log = Journal::try_new().unwrap();
        let mut begin = RustosCheckpointJournalArgs {
            epoch: state.epoch,
            ..Default::default()
        };
        state
            .begin(&mut begin, Journal::try_new().unwrap())
            .0
            .unwrap();
        state
            .append(&mut RustosCheckpointJournalArgs {
                service_id: 2,
                record_kind: CHECKPOINT_JOURNAL_RECORD_MUTATE,
                record: wire(),
                ..Default::default()
            })
            .unwrap();
        assert!(matches!(state.commit(&mut begin), Err(ESTALE)));
        assert_eq!(state.log.entries.len(), 1);
    }
}
