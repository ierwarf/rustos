//! Opt-in per-phase latency trace of socket creation (diagnostic images only).
//!
//! - **Owner:** `netd`; enabled only by building with `RUSTOS_NETD_SOCKET_PHASE_PROFILE=1`.
//! - **Boundary:** pure observation; no phase may change ordering, locking or admission.
//! - **Concurrency:** one thread-local record per worker; a mutex-guarded aggregate that is
//!   locked only at the end of a request, outside every netd state lock.
//! - **Failure:** a disabled build compiles every function to nothing.
//! - **Forbidden:** console output inside a lock or a measured interval; comparing traced
//!   latency with an untraced image.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Mutex;

use super::debug_line;

pub(crate) const ENABLED: bool = match option_env!("RUSTOS_NETD_SOCKET_PHASE_PROFILE") {
    Some(value) => value.len() == 1 && value.as_bytes()[0] == b'1',
    None => false,
};
const FLUSH_EVERY: usize = 256;
// timing(pace): diagnostic threshold above which one create is printed individually.
const SLOW_NS: u64 = 1_000_000;
const MAX_SLOW_LINES: usize = 24;

struct Record {
    kind: &'static str,
    last: u64,
    phases: Vec<(&'static str, u64)>,
}

thread_local! {
    static CURRENT: RefCell<Option<Record>> = const { RefCell::new(None) };
}

#[derive(Default)]
struct Aggregate {
    count: usize,
    slow_lines: usize,
    columns: BTreeMap<(&'static str, &'static str), Vec<u64>>,
}

static AGGREGATE: Mutex<Option<Aggregate>> = Mutex::new(None);

/// Starts a record. `sent_ns` is the kernel's send time (derived from the
/// request deadline) and `enqueued_ns` the moment the receiving thread handed
/// the request to this worker.
pub(crate) fn begin(kind: &'static str, sent_ns: u64, enqueued_ns: u64) {
    if !ENABLED {
        return;
    }
    let now = rustos_svc_runtime::syscall::monotonic_nanos();
    CURRENT.with(|cell| {
        let mut record = Record { kind, last: now, phases: Vec::with_capacity(24) };
        record.phases.push(("kernel_to_enqueue", enqueued_ns.saturating_sub(sent_ns)));
        record.phases.push(("handoff", now.saturating_sub(enqueued_ns)));
        *cell.borrow_mut() = Some(record);
    });
}

/// Closes the interval that ends now under `name`.
pub(crate) fn stamp(name: &'static str) {
    if !ENABLED {
        return;
    }
    let now = rustos_svc_runtime::syscall::monotonic_nanos();
    CURRENT.with(|cell| {
        if let Some(record) = cell.borrow_mut().as_mut() {
            record.phases.push((name, now.saturating_sub(record.last)));
            record.last = now;
        }
    });
}

/// Records one handler body outside any create record (bind, listen, close...).
pub(crate) fn op_sample(name: &'static str, ns: u64) {
    if !ENABLED {
        return;
    }
    let flush = {
        let mut guard = AGGREGATE.lock().unwrap_or_else(|e| e.into_inner());
        let aggregate = guard.get_or_insert_with(Aggregate::default);
        aggregate.columns.entry(("op", name)).or_default().push(ns);
        aggregate.count += 1;
        (aggregate.count >= FLUSH_EVERY).then(|| std::mem::take(aggregate))
    };
    if let Some(aggregate) = flush {
        emit(aggregate);
    }
}

pub(crate) fn end(status: i32) {
    if !ENABLED {
        return;
    }
    stamp("reply");
    let Some(record) = CURRENT.with(|cell| cell.borrow_mut().take()) else { return };
    let total: u64 = record.phases.iter().map(|(_, ns)| *ns).sum();
    let mut slow_line = None;
    let mut flush = None;
    {
        let mut guard = AGGREGATE.lock().unwrap_or_else(|e| e.into_inner());
        let aggregate = guard.get_or_insert_with(Aggregate::default);
        for (name, ns) in &record.phases {
            aggregate.columns.entry((record.kind, name)).or_default().push(*ns);
        }
        aggregate.columns.entry((record.kind, "total")).or_default().push(total);
        aggregate.count += 1;
        if total >= SLOW_NS && aggregate.slow_lines < MAX_SLOW_LINES {
            aggregate.slow_lines += 1;
            let detail = record
                .phases
                .iter()
                .map(|(name, ns)| format!("{name}={}", ns / 1000))
                .collect::<Vec<_>>()
                .join(" ");
            slow_line = Some(format!(
                "netd: socket-trace-slow kind={} status={status} total_us={} {detail}",
                record.kind, total / 1000
            ));
        }
        if aggregate.count >= FLUSH_EVERY {
            flush = Some(std::mem::take(aggregate));
        }
    }
    if let Some(line) = slow_line {
        debug_line(&line);
    }
    if let Some(aggregate) = flush {
        emit(aggregate);
    }
}

fn emit(mut aggregate: Aggregate) {
    let mut lines = Vec::new();
    for ((kind, name), values) in &mut aggregate.columns {
        if values.is_empty() {
            continue;
        }
        values.sort_unstable();
        let at = |q: usize| values[(values.len() * q / 100).min(values.len() - 1)];
        lines.push(format!(
            "netd: socket-trace kind={kind} phase={name} n={} p50_ns={} p95_ns={} p99_ns={} max_ns={}",
            values.len(), at(50), at(95), at(99), values[values.len() - 1]
        ));
    }
    for line in lines {
        debug_line(&line);
    }
}
