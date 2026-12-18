//! Opt-in input receipt-to-dequeue probe, in one RustOS monotonic clock.
//!
//! The reader publishes a stamp before sending the corresponding event. The
//! unchanged FIFO carries only InputEvents; monotonic counters on both sides
//! address the sidecar. Once the reader chooses the first sequence it records
//! every event through the measured window, with no retries/reset/overwrites.
//! Release/acquire publication is provided by OnceLock and the FIFO itself.
//! This measures receipt at epoll, the nonblocking READ (including provider
//! service), and handoff to the main UI loop. It does not time inputd queue
//! residence before readiness, dispatch, GPU completion, or physical scanout.

use std::cell::{Cell, RefCell};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const WARMUP: usize = 8;
const SAMPLES: usize = 128;
const COUNT: usize = WARMUP + SAMPLES;

#[derive(Clone, Copy)]
pub(crate) struct ReadBatch {
    pub(crate) ready: Instant,
    pub(crate) read_start: Instant,
    pub(crate) read_done: Instant,
}

#[derive(Clone, Copy)]
struct Publication {
    batch: ReadBatch,
    publish_attempt: Instant,
    kind: u16,
}

struct Series {
    first: u64,
    slots: [OnceLock<Publication>; COUNT],
}

/// The box is allocated only by the private probe, once, before publishing
/// any measurement sample. The production input queue and its layout are unchanged.
#[derive(Default)]
pub(crate) struct Publications(OnceLock<Box<Series>>);

impl Publications {
    pub(crate) fn needs_samples(&self, sequence: u64) -> bool {
        self.0
            .get()
            .is_none_or(|s| sequence - s.first < COUNT as u64)
    }

    pub(crate) fn begin(&self, sequence: u64) {
        self.0.get_or_init(|| {
            Box::new(Series {
                first: sequence,
                slots: std::array::from_fn(|_| OnceLock::new()),
            })
        });
    }

    pub(crate) fn publish(&self, sequence: u64, batch: ReadBatch, kind: u16) {
        let value = self
            .0
            .get()
            .expect("handoff reader begins once before publishing");
        if let Some(slot) = value.slots.get((sequence - value.first) as usize) {
            let value = Publication {
                batch,
                publish_attempt: Instant::now(),
                kind,
            };
            assert!(slot.set(value).is_ok(), "duplicate FIFO publication");
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Row {
    kind: u16,
    select_ns: u128,
    read_ns: u128,
    prepare_ns: u128,
    handoff_ns: u128,
    total_ns: u128,
}

impl Row {
    fn new(p: Publication, dequeued: Instant, kind: u16) -> Option<Self> {
        if p.kind != kind {
            return None;
        }
        let ns = |late: Instant, early| late.checked_duration_since(early).map(|d| d.as_nanos());
        Some(Self {
            kind,
            select_ns: ns(p.batch.read_start, p.batch.ready)?,
            read_ns: ns(p.batch.read_done, p.batch.read_start)?,
            prepare_ns: ns(p.publish_attempt, p.batch.read_done)?,
            handoff_ns: ns(dequeued, p.publish_attempt)?,
            total_ns: ns(dequeued, p.batch.ready)?,
        })
    }
}

// Only the consuming UI thread may record and export. Preallocate the
// measured slots on the first warmup dequeue, not during measured insertion.
#[derive(Default)]
pub(crate) struct Collector {
    rows: RefCell<Option<Box<[Row; SAMPLES]>>>,
    consumed: Cell<usize>,
    failed: Cell<bool>,
    exported: Cell<bool>,
}

impl Collector {
    pub(crate) fn finished(&self) -> bool {
        self.failed.get() || self.consumed.get() == COUNT
    }

    pub(crate) fn dequeue(&self, publications: &Publications, sequence: u64, kind: u16) {
        // Exclude sidecar lookup/validation time from the dequeue timestamp.
        let dequeued = Instant::now();
        let Some(series) = publications.0.get() else {
            return;
        };
        let Some(index) = sequence.checked_sub(series.first) else {
            return;
        };
        if self.finished() {
            return;
        }
        let i = self.consumed.get();
        let row = series.slots[i]
            .get()
            .and_then(|p| Row::new(*p, dequeued, kind));
        let Some(row) = row.filter(|_| index == i as u64) else {
            self.failed.set(true);
            return;
        };
        self.consumed.set(i + 1);
        if i == 0 {
            self.rows.replace(Some(Box::new([row; SAMPLES])));
        }
        if i >= WARMUP {
            self.rows.borrow_mut().as_mut().unwrap()[i - WARMUP] = row;
        }
    }

    pub(crate) fn ready(&self, errors: u64) -> bool {
        errors > 0 || self.finished()
    }

    pub(crate) fn emit(&self, errors: u64) {
        if self.exported.replace(true) {
            return;
        }
        if self.failed.get() || errors != 0 || self.consumed.get() != COUNT {
            crate::sys::debug_line("uiserver: input-handoff FAIL invalid-or-incomplete");
            return;
        }
        crate::sys::debug_line(
            "uiserver: input-handoff BEGIN v=1 samples=128 warmup=8 endpoint=epoll-return-to-ui-dequeue",
        );
        let rows = self.rows.borrow();
        for (id, row) in rows.as_ref().unwrap().iter().enumerate() {
            crate::sys::debug_line(&format!(
                "uiserver: input-handoff sample id={id} kind={} select_ns={} read_ns={} prepare_ns={} handoff_ns={} total_ns={}",
                row.kind, row.select_ns, row.read_ns, row.prepare_ns, row.handoff_ns, row.total_ns,
            ));
            if id % 8 == 7 {
                // timing(pace): this post-sample export yields to the bounded debug sink.
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        crate::sys::debug_line("uiserver: input-handoff END samples=128 failed=0");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(now: Instant) -> ReadBatch {
        ReadBatch {
            ready: now,
            read_start: now,
            read_done: now,
        }
    }

    #[test]
    fn end_to_end_is_sum_of_monotonic_stages() {
        let a = Instant::now();
        let n = |offset| a + Duration::from_nanos(offset);
        let p = Publication {
            batch: ReadBatch {
                ready: a,
                read_start: n(10),
                read_done: n(30),
            },
            publish_attempt: n(60),
            kind: 2,
        };
        assert_eq!(
            Row::new(p, n(100), 2),
            Some(Row {
                kind: 2,
                select_ns: 10,
                read_ns: 20,
                prepare_ns: 30,
                handoff_ns: 40,
                total_ns: 100,
            })
        );
        assert_eq!(Row::new(p, n(59), 2), None);
        assert_eq!(Row::new(p, n(100), 3), None);
    }

    #[test]
    fn selector_may_turn_on_with_preexisting_events_in_fifo() {
        let p = Publications::default();
        let c = Collector::default();
        c.dequeue(&p, 6, 2); // Before publishing the selector cohort.
        p.begin(9);
        c.dequeue(&p, 7, 2); // Already queued before cohort started.
        c.dequeue(&p, 8, 2);
        for seq in 9..9 + COUNT as u64 {
            p.publish(seq, batch(Instant::now()), 2);
            c.dequeue(&p, seq, 2);
        }
        assert!(!c.failed.get());
        assert!(c.ready(0));
        assert!(!p.needs_samples(9 + COUNT as u64));
    }

    #[test]
    fn missing_or_out_of_order_fifo_stamp_fails_closed() {
        let p = Publications::default();
        let c = Collector::default();
        p.begin(1);
        p.publish(2, batch(Instant::now()), 2);
        c.dequeue(&p, 2, 2);
        assert!(c.failed.get());
        assert!(c.ready(0));
    }
}
