//! Win32 bulk policy execution. Only the receive thread admits work. A permit
//! covers the entire FIFO -> execution -> one detached reply, not just queue
//! occupancy. Workers start on demand, park without holding a lock and live
//! until process exit; Linux-only boot needs no extra tasks. Neither the FIFO
//! nor its workers can exceed the registered class limit.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use rustos_svc_runtime::admission::{ClassLimit, Permit};
use rustos_svc_runtime::{ipc, syscall};
use rustos_user_abi::syscall::{
    identity_is_exact_sender, Win32CompatBulkHeader, Win32CompatBulkResponseHeader,
    WIN32_COMPAT_BULK_ABI_VERSION, WIN32_COMPAT_BULK_MAGIC, WIN32_COMPAT_BULK_MAX_CHUNK,
    WIN32_COMPAT_BULK_MAX_TOTAL, WIN32_COMPAT_OP_BULK_FETCH_RESULT,
};
use rustos_user_abi::windows::{STATUS_INVALID_PARAMETER, STATUS_NO_MEMORY};
use rustos_svc_runtime::park_mutex::ParkMutex as Mutex;

use crate::{errno, win32_compat};

const WIN32_COMPAT_EXECUTORS: usize = 4;
/// Bounded total in-flight + queued jobs so bursts from multi-threaded Windows
/// apps queue cleanly behind the 4 workers instead of returning bogus
/// `STATUS_NO_MEMORY` (`ERROR_NOT_ENOUGH_MEMORY = 8`) on the 5th concurrent op.
const WIN32_COMPAT_QUEUE_LIMIT: usize = 32;
const WIN32_COMPAT_STACK_BYTES: usize = 128 * 1024;

pub static LANE: Win32BulkLane = Win32BulkLane::new();

pub struct Win32BulkLane {
    class: ClassLimit,
    // Only submitters take this lock. Workers never depend on a spawning or
    // waking thread to release it. Successful stack indices are never reused.
    residents: Mutex<usize>,
    pending: Mutex<VecDeque<Win32BulkJob>>,
    nonempty: AtomicU32,
}

struct Win32BulkJob {
    reply_cap: u64,
    header: Win32CompatBulkHeader,
    payload: Vec<u8>,
    _permit: Permit<'static>,
}

pub enum Dispatch {
    Reply(Vec<u8>),
    Detached,
}

pub fn encode_response(header: &Win32CompatBulkResponseHeader, payload: &[u8]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(core::mem::size_of::<Win32CompatBulkResponseHeader>() + payload.len());
    // SAFETY: this integer-only wire header contains no padding.
    let hdr_bytes = unsafe {
        core::slice::from_raw_parts(
            (header as *const Win32CompatBulkResponseHeader).cast::<u8>(),
            core::mem::size_of::<Win32CompatBulkResponseHeader>(),
        )
    };
    out.extend_from_slice(hdr_bytes);
    out.extend_from_slice(payload);
    out
}

pub fn status_reply(op: u16, ntstatus: u64) -> Vec<u8> {
    let hdr = Win32CompatBulkResponseHeader {
        magic: WIN32_COMPAT_BULK_MAGIC,
        version: WIN32_COMPAT_BULK_ABI_VERSION,
        op,
        ntstatus,
        ..Win32CompatBulkResponseHeader::default()
    };
    encode_response(&hdr, &[])
}

pub fn parse_bulk_frame(bytes: &[u8]) -> Option<(Win32CompatBulkHeader, &[u8])> {
    let hdr_len = core::mem::size_of::<Win32CompatBulkHeader>();
    if bytes.len() < hdr_len {
        return None;
    }
    if bytes[..4] != WIN32_COMPAT_BULK_MAGIC.to_le_bytes() {
        return None;
    }
    // SAFETY: the full integer-only header is present, possibly unaligned.
    let header =
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast::<Win32CompatBulkHeader>()) };
    if header.version != WIN32_COMPAT_BULK_ABI_VERSION {
        return None;
    }
    let chunk_len = header.chunk_len as usize;
    let total_len = header.total_len as usize;
    let offset = header.offset as usize;
    if chunk_len > WIN32_COMPAT_BULK_MAX_CHUNK
        || total_len > WIN32_COMPAT_BULK_MAX_TOTAL
        || bytes.len() != hdr_len + chunk_len
    {
        return None;
    }
    // Only a result fetch carries a download offset with an empty body.
    // A non-final upload must advance, never pin an empty pending entry.
    if header.op == WIN32_COMPAT_OP_BULK_FETCH_RESULT {
        if total_len != 0 || chunk_len != 0 || offset >= WIN32_COMPAT_BULK_MAX_TOTAL {
            return None;
        }
    } else if (chunk_len == 0 && total_len != 0) || offset.checked_add(chunk_len)? > total_len {
        return None;
    }
    Some((header, &bytes[hdr_len..]))
}

/// Validate before acquiring capacity, copying the payload or changing any
/// transfer state. The kernel uses the same predicate for pinned rendezvous.
pub fn dispatch(bytes: &[u8], sender_pid: u64, sender_tid: u64, reply_cap: u64) -> Dispatch {
    LANE.dispatch_with(
        bytes,
        sender_pid,
        sender_tid,
        reply_cap,
        spawn_worker,
        wake_one,
    )
}

fn spawn_worker(slot: usize) -> Result<(), i64> {
    static STACKS: rustos_svc_runtime::static_storage::ThreadStacks<
        WIN32_COMPAT_EXECUTORS,
        WIN32_COMPAT_STACK_BYTES,
    > = rustos_svc_runtime::static_storage::ThreadStacks::new();
    // SAFETY: `ThreadStacks::try_spawn_once` permanently pins `slot` on success
    // and releases it only if no thread was created.
    STACKS.try_spawn_once(slot, |stack_top| unsafe {
        rustos_svc_runtime::worker::spawn(stack_top, worker_entry)
    })
}

fn wake_one(word: &AtomicU32) -> i64 {
    // SAFETY: the pool's aligned futex word lives for the process lifetime.
    unsafe { syscall::futex_wake_private(word.as_ptr(), 1) }
}

extern "C" fn worker_entry() -> ! {
    loop {
        LANE.wait_for_job().execute_with(|cap, response| {
            // SAFETY: the worker owns the one-shot capability and keeps the
            // immutable response live for the whole call, including refusal.
            unsafe {
                ipc::reply_detached_logged(
                    cap,
                    response.as_ptr(),
                    response.len(),
                    "syscalld: detached win32-bulk reply refused",
                )
            }
        });
    }
}

impl Win32BulkLane {
    const fn new() -> Self {
        Self {
            class: ClassLimit::named("syscalld.win32_bulk", WIN32_COMPAT_QUEUE_LIMIT as u32),
            residents: Mutex::new(0),
            pending: Mutex::new(VecDeque::new()),
            nonempty: AtomicU32::new(0),
        }
    }

    pub fn class(&'static self) -> &'static ClassLimit {
        &self.class
    }

    fn dispatch_with(
        &'static self,
        bytes: &[u8],
        sender_pid: u64,
        sender_tid: u64,
        reply_cap: u64,
        spawn: impl FnOnce(usize) -> Result<(), i64>,
        wake: impl FnOnce(&AtomicU32) -> i64,
    ) -> Dispatch {
        let Some((header, payload)) = parse_bulk_frame(bytes) else {
            return Dispatch::Reply(status_reply(0, STATUS_INVALID_PARAMETER));
        };
        if !identity_is_exact_sender(header.pid, header.tid, sender_pid, sender_tid) {
            return Dispatch::Reply(status_reply(header.op, STATUS_INVALID_PARAMETER));
        }
        if header.receive_thread_eligible() {
            return Dispatch::Reply(win32_compat::handle_bulk_request(&header, payload));
        }
        let Some(permit) = self.class.try_acquire() else {
            return refuse(&header);
        };
        let mut residents = self.residents.lock();
        let want_workers = (self.class.in_flight() as usize).min(WIN32_COMPAT_EXECUTORS);
        if *residents < want_workers {
            match spawn(*residents) {
                Ok(()) => *residents += 1,
                // worker::spawn converts the raw clone error to positive errno.
                Err(error) if *residents == 0 => {
                    drop(residents);
                    drop(permit);
                    return if error == i64::from(errno::ENOSYS) {
                        Dispatch::Reply(win32_compat::handle_bulk_request(&header, payload))
                    } else {
                        refuse(&header)
                    };
                }
                // Growth failed, but an existing worker can drain this FIFO.
                Err(_) => {}
            }
        }
        let job = Win32BulkJob {
            reply_cap,
            header,
            payload: payload.to_vec(),
            _permit: permit,
        };
        {
            let mut pending = self.pending.lock();
            pending.push_back(job);
            // ORDERING: the mutex publishes jobs. Mirror non-emptiness before
            // unlock so a wake before FUTEX_WAIT makes its compare fail.
            self.nonempty.store(1, Ordering::Release);
        }
        if wake(&self.nonempty) < 0 {
            // Submissions are serialized. Workers only take from the front,
            // so either our job is still last, or a worker already owns it
            // and only that worker can reply.
            if let Some(unstarted) = self.pop(VecDeque::pop_back) {
                drop(unstarted);
                return refuse(&header);
            }
        }
        Dispatch::Detached
    }

    fn pop(
        &self,
        take: impl FnOnce(&mut VecDeque<Win32BulkJob>) -> Option<Win32BulkJob>,
    ) -> Option<Win32BulkJob> {
        let mut pending = self.pending.lock();
        let job = take(&mut pending);
        if pending.is_empty() {
            // ORDERING: reset under the same lock as publication. A 0 -> 1
            // -> 0 race is benign: another worker took the last job.
            self.nonempty.store(0, Ordering::Release);
        }
        job
    }

    fn wait_for_job(&self) -> Win32BulkJob {
        let mut backoff = rustos_svc_runtime::retry_backoff::Backoff::new(1, 100);
        loop {
            if let Some(job) = self.pop(VecDeque::pop_front) {
                return job;
            }
            // SAFETY: permanent aligned futex; no queue lock across the wait.
            let rc = unsafe { syscall::futex_wait_private(self.nonempty.as_ptr(), 0) };
            if rc < 0 && rc != -11 && rc != -4 {
                // timing(backoff): retry a failed park without losing a worker
                // or busy-spinning on a persistent kernel error.
                errno::sleep_millis(backoff.next_delay_ms());
            } else {
                backoff.reset();
            }
        }
    }
}

fn refuse(header: &Win32CompatBulkHeader) -> Dispatch {
    win32_compat::discard_unfinished_request(header);
    Dispatch::Reply(status_reply(header.op, STATUS_NO_MEMORY))
}

impl Win32BulkJob {
    fn execute_with(self, reply: impl FnOnce(u64, &[u8]) -> ipc::ReplyOutcome) {
        let response = win32_compat::handle_bulk_request(&self.header, &self.payload);
        let outcome = reply(self.reply_cap, &response);
        if outcome != ipc::ReplyOutcome::Delivered {
            win32_compat::discard_undelivered_response(self.header.pid, &response);
        }
        // The job owns its permit through terminal reply and transfer cleanup.
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use rustos_user_abi::syscall::{
        WIN32_COMPAT_OP_ENCODE_DEVICE_MAP, WIN32_COMPAT_OP_REG_QUERY_VALUE,
        WIN32_COMPAT_OP_REG_SET_VALUE, WIN32_COMPAT_OP_WILDCARD_MATCH,
    };
    use rustos_user_abi::windows::{STATUS_INVALID_HANDLE, STATUS_SUCCESS};
    use std::boxed::Box;
    use std::sync::mpsc;
    use std::time::Duration;

    const PID: u64 = 8101;
    const TID: u64 = 8102;
    const MATCH: &[u8] = b"\x01\0\0\0*x";

    fn lane() -> &'static Win32BulkLane {
        Box::leak(Box::new(Win32BulkLane::new()))
    }

    fn header(op: u16, total_len: usize) -> Win32CompatBulkHeader {
        Win32CompatBulkHeader {
            op,
            pid: PID,
            tid: TID,
            total_len: total_len as u32,
            ..Default::default()
        }
    }

    fn frame(mut header: Win32CompatBulkHeader, payload: &[u8]) -> Vec<u8> {
        header.chunk_len = payload.len() as u32;
        // SAFETY: the wire header has no padding and is fully initialized.
        let raw = unsafe {
            core::slice::from_raw_parts(
                core::ptr::from_ref(&header).cast::<u8>(),
                core::mem::size_of_val(&header),
            )
        };
        [raw, payload].concat()
    }

    fn heavy() -> Vec<u8> {
        frame(header(WIN32_COMPAT_OP_WILDCARD_MATCH, MATCH.len()), MATCH)
    }

    fn response(bytes: &[u8]) -> Win32CompatBulkResponseHeader {
        assert!(bytes.len() >= core::mem::size_of::<Win32CompatBulkResponseHeader>());
        // SAFETY: all header fields are integers and the whole header is present.
        unsafe { core::ptr::read_unaligned(bytes.as_ptr().cast()) }
    }

    fn inline(dispatch: Dispatch) -> Win32CompatBulkResponseHeader {
        let Dispatch::Reply(bytes) = dispatch else {
            panic!("unexpected detached reply")
        };
        response(&bytes)
    }

    fn no_spawn(_: usize) -> Result<(), i64> {
        panic!("unexpected spawn")
    }
    fn no_wake(_: &AtomicU32) -> i64 {
        panic!("unexpected publish")
    }

    #[test]
    fn bad_frames_and_sender_mismatches_do_not_admit_or_start_workers() {
        let lane = lane();
        let bytes = heavy();
        for (pid, tid, len) in [
            (PID + 1, TID, bytes.len()),
            (PID, 0, bytes.len()),
            (PID, TID, bytes.len() - 1),
        ] {
            let reply = inline(lane.dispatch_with(&bytes[..len], pid, tid, 1, no_spawn, no_wake));
            assert_eq!(reply.ntstatus, STATUS_INVALID_PARAMETER);
        }
        let stalled = frame(header(WIN32_COMPAT_OP_REG_SET_VALUE, 128), &[]);
        let overrun = frame(header(WIN32_COMPAT_OP_REG_SET_VALUE, 0), b"x");
        for malformed in [stalled, overrun] {
            let reply = inline(lane.dispatch_with(&malformed, PID, TID, 1, no_spawn, no_wake));
            assert_eq!(reply.ntstatus, STATUS_INVALID_PARAMETER);
        }
        assert_eq!(lane.class.occupancy().high_water, 0);
    }

    #[test]
    fn one_resident_reuses_the_real_futex_path_and_replies_once_per_capability() {
        let lane = lane();
        let (tx, rx) = mpsc::channel();
        let mut worker = None;
        for cap in 1..=128 {
            let result = lane.dispatch_with(
                &heavy(),
                PID,
                TID,
                cap,
                |slot| {
                    assert_eq!(slot, 0);
                    let tx = tx.clone();
                    worker = Some(std::thread::spawn(move || {
                        for expected in 1..=128 {
                            lane.wait_for_job().execute_with(|actual, bytes| {
                                assert_eq!(actual, expected);
                                assert_eq!(lane.class.in_flight(), 1, "permit covers reply");
                                let reply = response(bytes);
                                assert_eq!((reply.ntstatus, reply.value0), (STATUS_SUCCESS, 1));
                                ipc::ReplyOutcome::Delivered
                            });
                            tx.send(expected).unwrap();
                        }
                    }));
                    Ok(())
                },
                wake_one,
            );
            assert!(matches!(result, Dispatch::Detached));
            assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), cap);
            assert_eq!(lane.class.in_flight(), 0);
        }
        worker.unwrap().join().unwrap();
        assert_eq!(*lane.residents.lock(), 1);
    }

    #[test]
    fn permits_cover_queued_and_running_jobs_but_do_not_block_short_work() {
        let lane = lane();
        for slot in 0..WIN32_COMPAT_QUEUE_LIMIT {
            let result = lane.dispatch_with(
                &heavy(),
                PID,
                TID,
                slot as u64 + 1,
                |index| {
                    assert!(index < WIN32_COMPAT_EXECUTORS);
                    assert_eq!(index, slot);
                    Ok(())
                },
                |_| 0,
            );
            assert!(matches!(result, Dispatch::Detached));
        }
        assert_eq!(*lane.residents.lock(), WIN32_COMPAT_EXECUTORS);
        let running = lane.wait_for_job();
        let tiny_query = frame(header(WIN32_COMPAT_OP_REG_QUERY_VALUE, 0), &[]);
        let refused = inline(lane.dispatch_with(&tiny_query, PID, TID, 100, no_spawn, no_wake));
        assert_eq!(
            (refused.op, refused.ntstatus),
            (WIN32_COMPAT_OP_REG_QUERY_VALUE, STATUS_NO_MEMORY)
        );
        assert_eq!(lane.class.occupancy().refused, 1);
        let cheap = frame(header(WIN32_COMPAT_OP_ENCODE_DEVICE_MAP, 0), &[]);
        let reply = inline(lane.dispatch_with(&cheap, PID, TID, 101, no_spawn, no_wake));
        assert_eq!(reply.ntstatus, STATUS_SUCCESS);
        assert_eq!(lane.class.in_flight(), WIN32_COMPAT_QUEUE_LIMIT as u32);
        running.execute_with(|cap, _| {
            assert_eq!(cap, 1);
            ipc::ReplyOutcome::CallerGone
        });
        assert!(matches!(
            lane.dispatch_with(&heavy(), PID, TID, 102, no_spawn, |_| 0),
            Dispatch::Detached
        ));
        for expected in (2..=WIN32_COMPAT_QUEUE_LIMIT as u64).chain(core::iter::once(102)) {
            lane.wait_for_job().execute_with(|cap, _| {
                assert_eq!(cap, expected);
                ipc::ReplyOutcome::Delivered
            });
        }
        assert_eq!(lane.class.in_flight(), 0);
        assert_eq!(lane.nonempty.load(Ordering::Acquire), 0);
    }

    #[test]
    fn only_bootstrap_enosys_inlines_and_growth_failure_uses_existing_residents() {
        let lane = lane();
        for (error, status) in [(38, STATUS_SUCCESS), (11, STATUS_NO_MEMORY)] {
            let reply = inline(lane.dispatch_with(&heavy(), PID, TID, 1, |_| Err(error), no_wake));
            assert_eq!(reply.ntstatus, status);
            assert_eq!(lane.class.in_flight(), 0);
            assert_eq!(*lane.residents.lock(), 0);
        }
        assert!(matches!(
            lane.dispatch_with(&heavy(), PID, TID, 2, |_| Ok(()), |_| 0),
            Dispatch::Detached
        ));
        assert!(matches!(
            lane.dispatch_with(&heavy(), PID, TID, 3, |_| Err(38), |_| 0),
            Dispatch::Detached
        ));
        assert_eq!(*lane.residents.lock(), 1);
        for expected in [2, 3] {
            lane.wait_for_job().execute_with(|cap, _| {
                assert_eq!(cap, expected);
                ipc::ReplyOutcome::Delivered
            });
        }
        assert_eq!(lane.class.in_flight(), 0);
    }

    #[test]
    fn wake_failure_withdraws_only_the_unclaimed_tail() {
        let lane = lane();
        assert!(matches!(
            lane.dispatch_with(&heavy(), PID, TID, 1, |_| Ok(()), |_| 0),
            Dispatch::Detached
        ));
        let reply = inline(lane.dispatch_with(&heavy(), PID, TID, 2, |_| Ok(()), |_| -22));
        assert_eq!(reply.ntstatus, STATUS_NO_MEMORY);
        assert_eq!(lane.class.in_flight(), 1);
        lane.wait_for_job().execute_with(|cap, _| {
            assert_eq!(cap, 1);
            ipc::ReplyOutcome::Delivered
        });
        let claimed = lane.dispatch_with(&heavy(), PID, TID, 3, no_spawn, |_| {
            lane.wait_for_job().execute_with(|cap, _| {
                assert_eq!(cap, 3);
                ipc::ReplyOutcome::CallerGone
            });
            -22
        });
        assert!(matches!(claimed, Dispatch::Detached));
        assert_eq!(lane.class.in_flight(), 0);
    }

    #[test]
    fn small_registry_query_and_empty_fetch_run_detached_after_chunked_upload() {
        let lane = lane();
        let mut cap = 0;
        let mut call = |request, payload: &[u8], outcome| {
            cap += 1;
            let bytes = frame(request, payload);
            let result = lane.dispatch_with(
                &bytes,
                PID,
                TID,
                cap,
                |slot| {
                    assert_eq!((slot, cap), (0, 1), "reuse the first resident");
                    Ok(())
                },
                |_| 0,
            );
            assert!(matches!(result, Dispatch::Detached));
            let mut reply = Vec::new();
            lane.wait_for_job().execute_with(|actual, bytes| {
                assert_eq!(actual, cap);
                reply.extend_from_slice(bytes);
                outcome
            });
            assert_eq!(lane.class.in_flight(), 0);
            reply
        };
        let path = br"\Registry\Machine\Software\WorkerPoolTest";
        let mut query = (path.len() as u32).to_le_bytes().to_vec();
        query.extend_from_slice(path);
        let mut upload = query.clone();
        upload.extend_from_slice(&1_u32.to_le_bytes());
        upload.push(b'V');
        query.push(b'V');
        upload.resize(upload.len() + WIN32_COMPAT_BULK_MAX_CHUNK, 0xab);
        let (first, last) = upload.split_at(WIN32_COMPAT_BULK_MAX_CHUNK);
        let mut set = header(WIN32_COMPAT_OP_REG_SET_VALUE, upload.len());
        set.arg0 = 3; // REG_BINARY
        let delivered = ipc::ReplyOutcome::Delivered;
        let ack = response(&call(set, first, delivered));
        assert_eq!(ack.value0, first.len() as u64);
        set.arg2 = ack.value1;
        set.offset = first.len() as u32;
        assert_eq!(
            response(&call(set, last, delivered)).ntstatus,
            STATUS_SUCCESS
        );

        let mut read = header(WIN32_COMPAT_OP_REG_QUERY_VALUE, query.len());
        read.arg0 = 2; // KeyValuePartialInformation: 12-byte header + value
        let mut fetch = header(WIN32_COMPAT_OP_BULK_FETCH_RESULT, 0);
        for outcome in [delivered, ipc::ReplyOutcome::CallerGone] {
            let head = response(&call(read, &query, outcome));
            assert_eq!(head.chunk_len as usize, WIN32_COMPAT_BULK_MAX_CHUNK);
            fetch.arg0 = head.value1;
            fetch.offset = head.chunk_len;
            let tail = call(fetch, &[], delivered);
            if outcome == delivered {
                assert_eq!(response(&tail).chunk_len, 12);
                assert!(tail.ends_with(&[0xab; 12]));
            } else {
                assert_eq!(response(&tail).ntstatus, STATUS_INVALID_HANDLE);
            }
        }
        assert_eq!(
            crate::win32_registry::delete_key(core::str::from_utf8(path).unwrap()),
            STATUS_SUCCESS
        );
    }

    #[test]
    fn terminal_frame_failure_discards_only_the_owners_partial_upload() {
        let lane = lane();
        let mut request = header(WIN32_COMPAT_OP_WILDCARD_MATCH, MATCH.len());
        let first = frame(request, &MATCH[..4]);
        assert!(matches!(
            lane.dispatch_with(&first, PID, TID, 1, |_| Ok(()), |_| 0),
            Dispatch::Detached
        ));
        lane.wait_for_job().execute_with(|_, bytes| {
            request.arg2 = response(bytes).value1;
            ipc::ReplyOutcome::Delivered
        });
        request.offset = 4;
        let mut foreign = request;
        foreign.pid += 1;
        win32_compat::discard_unfinished_request(&foreign);
        assert_eq!(
            response(&win32_compat::handle_bulk_request(&foreign, &MATCH[4..])).ntstatus,
            STATUS_INVALID_PARAMETER
        );
        let last = frame(request, &MATCH[4..]);
        let refused = inline(lane.dispatch_with(&last, PID, TID, 2, no_spawn, |_| -22));
        assert_eq!(refused.ntstatus, STATUS_NO_MEMORY);
        assert_eq!(
            response(&win32_compat::handle_bulk_request(&request, &MATCH[4..])).ntstatus,
            STATUS_INVALID_HANDLE
        );
        assert!(matches!(
            lane.dispatch_with(&first, PID, TID, 3, no_spawn, |_| 0),
            Dispatch::Detached
        ));
        lane.wait_for_job().execute_with(|_, bytes| {
            request.arg2 = response(bytes).value1;
            ipc::ReplyOutcome::CallerGone
        });
        assert_eq!(
            response(&win32_compat::handle_bulk_request(&request, &MATCH[4..])).ntstatus,
            STATUS_INVALID_HANDLE
        );
        assert_eq!(lane.class.in_flight(), 0);
    }
}
