//! Kernel-resident, rootd-only checkpoint operation journal.
//!
//! Ring0 is only the bounded storage and exact-once sequence substrate:
//! checkpoint format, parenting, compaction and replay policy remain in rootd.
//! It survives rootd process death but NOT reboot/power loss. The journal
//! adds no work to syscalls other than this explicit slow management call.
use super::*;
use nucleus_core::util::lockdep::{LockClass, TrackedSpinLock};
use rustos_user_abi::syscall::{ServiceCapability,
    RustosCheckpointJournalArgs, ServiceCheckpointRecordWire,
    CHECKPOINT_JOURNAL_ABI_VERSION, CHECKPOINT_JOURNAL_OP_APPEND,
    CHECKPOINT_JOURNAL_OP_READ, CHECKPOINT_JOURNAL_RECORD_COMPACT,
    CHECKPOINT_JOURNAL_RECORD_MUTATE, SERVICE_CHECKPOINT_ABI_VERSION,
    };

const MAX_JOURNAL_ENTRIES: usize = 32_768;
const JOURNAL_INDEX_SLOTS: usize = MAX_JOURNAL_ENTRIES * 2;
const _: () = {
    assert!(MAX_JOURNAL_ENTRIES <= u16::MAX as usize);
    assert!(JOURNAL_INDEX_SLOTS.is_power_of_two());
};
const ENOSPC: i64 = 28;
const EPROTO: i64 = 71;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct JournalEntry {
    service: u64,
    kind: u16,
    record: ServiceCheckpointRecordWire,
}

struct Journal {
    entries: [Option<JournalEntry>; MAX_JOURNAL_ENTRIES],
    /// Open-addressed operation index: each nonzero slot is a one-based
    /// journal position. Published under the same lock as the ordered log.
    index: [u16; JOURNAL_INDEX_SLOTS],
    len: usize,
}

impl Journal {
    const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_JOURNAL_ENTRIES],
            index: [0; JOURNAL_INDEX_SLOTS],
            len: 0,
        }
    }

    fn append(&mut self, service: u64, kind: u16, record: ServiceCheckpointRecordWire)
        -> Result<u64, i64>
    {
        // Untrusted records never change an earlier operation. Hashes only
        // select a search position; identity and content match exactly.
        let start = Self::bucket(service, kind, &record);
        for probe in 0..JOURNAL_INDEX_SLOTS {
            let cell = (start + probe) & (JOURNAL_INDEX_SLOTS - 1);
            let cursor = self.index[cell] as usize;
            if cursor == 0 {
                if self.len >= self.entries.len() {
                    return Err(ENOSPC);
                }
                self.entries[self.len] = Some(JournalEntry { service, kind, record });
                self.len += 1;
                self.index[cell] = self.len as u16;
                return Ok(self.len as u64);
            }
            let older = self.entries[cursor - 1].as_ref().ok_or(EPROTO)?;
            if older.service == service
                && older.kind == kind
                && older.record.key_hi == record.key_hi
                && older.record.key_lo == record.key_lo
                && older.record.operation_hi == record.operation_hi
                && older.record.operation_lo == record.operation_lo
            {
                return if older.record == record { Ok(cursor as u64) } else { Err(EPROTO) };
            }
        }
        // Cannot occur in a consistent index: the log caps load at 50%.
        Err(EPROTO)
    }

    fn bucket(service: u64, kind: u16, record: &ServiceCheckpointRecordWire) -> usize {
        // Mix whole identities before combining: vfsd uses correlated key and
        // operation words, and simple XOR would cluster those sequences.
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
        if index > self.len {
            return Err(LINUX_EINVAL);
        }
        if index == self.len {
            return Ok(None);
        }
        self.entries[index].map(|record| ((index + 1) as u64, record))
            .ok_or(EPROTO)
            .map(Some)
    }
}

static JOURNAL: TrackedSpinLock<Journal, { LockClass::ProcBrokerRegistry as u8 }> =
    TrackedSpinLock::new(Journal::new());

fn valid_request(args: &RustosCheckpointJournalArgs) -> bool {
    if args.abi_version != CHECKPOINT_JOURNAL_ABI_VERSION
        || args.flags != 0 || args.reserved != 0
        || args.next_cursor != 0 || args.done != 0
    {
        return false;
    }
    match args.op {
        CHECKPOINT_JOURNAL_OP_APPEND => {
            args.cursor == 0 && args.service_id != 0
                && matches!(args.record_kind,
                    CHECKPOINT_JOURNAL_RECORD_MUTATE | CHECKPOINT_JOURNAL_RECORD_COMPACT)
                && args.record.version == SERVICE_CHECKPOINT_ABI_VERSION
                && args.record.revision != 0
                && (args.record.key_hi != 0 || args.record.key_lo != 0)
                && args.record.value_len as usize <= args.record.value.len()
                && (args.record.operation_hi != 0 || args.record.operation_lo != 0)
        }
        CHECKPOINT_JOURNAL_OP_READ => {
            args.service_id == 0 && args.record_kind == 0
                && args.record == ServiceCheckpointRecordWire::default()
        }
        _ => false,
    }
}

pub(super) fn syscall_linux_rustos_checkpoint_journal(ptr: u64) -> u64 {
    linux_unit_result((|| {
        let mut args: RustosCheckpointJournalArgs =
            require_capability_and_read_args(ServiceCapability::RootSupervisor, ptr)?;
        if !valid_request(&args) {
            return Err(LINUX_EINVAL);
        }
        // Preflight copyout before any irreversible append. A subsequent copyout
        // failure can be resolved through the exact operation-ID duplicate lookup.
        validate_user_write_struct::<RustosCheckpointJournalArgs>(ptr)?;
        {
            let mut journal = JOURNAL.lock();
            match args.op {
                CHECKPOINT_JOURNAL_OP_APPEND => {
                    let next_cursor =
                        journal.append(args.service_id, args.record_kind, args.record)?;
                    args.next_cursor = next_cursor;
                    args.done = 0;
                }
                CHECKPOINT_JOURNAL_OP_READ => match journal.read(args.cursor)? {
                    Some((next_cursor, record)) => {
                        args.next_cursor = next_cursor;
                        args.service_id = record.service;
                        args.record_kind = record.kind;
                        args.record = record.record;
                        args.done = 0;
                    }
                    None => {
                        args.next_cursor = args.cursor;
                        args.done = 1;
                    }
                },
                _ => return Err(LINUX_EINVAL),
            }
        }
        write_user_struct(ptr, &args)
    })())
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;

    #[test]
    fn journal_append_replay_and_conflicting_duplicate() {
        // The production journal is a static; by value it is several MiB, far
        // above a default test thread's stack, so build and use it on a big one.
        std::thread::Builder::new()
            .stack_size(64 * 1024 * 1024)
            .spawn(journal_append_replay_and_conflicting_duplicate_body)
            .unwrap()
            .join()
            .unwrap();
    }

    fn journal_append_replay_and_conflicting_duplicate_body() {
        let mut log = Journal::new();
        let mut record = ServiceCheckpointRecordWire::default();
        record.key_hi = 1;
        record.operation_hi = 8;
        record.revision = 1;
        assert_eq!(log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, record), Ok(1));
        assert_eq!(log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, record), Ok(1));
        let (_, first) = log.read(0).unwrap().unwrap();
        assert_eq!(first.record, record);
        assert_eq!(log.read(1), Ok(None));
        let mut colliding = record;
        colliding.operation_lo = 13_704;
        assert_eq!(Journal::bucket(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, &colliding),
            Journal::bucket(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, &record));
        assert_eq!(log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, colliding), Ok(2));
        assert_eq!(log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, colliding), Ok(2));
        assert_eq!(log.read(1).unwrap().unwrap().1.record, colliding);
        record.revision = 2;
        assert_eq!(log.append(2, CHECKPOINT_JOURNAL_RECORD_MUTATE, record), Err(EPROTO));
        assert_eq!(log.read(2), Ok(None));
    }
}
