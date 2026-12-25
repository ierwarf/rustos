//! Read completion pump, wait-set snapshot, and periodic throughput reporting.
//!
//! - **Owner:** The single `storaged` completion pump owns ticket collection,
//!   timeout quarantine reporting, and waking waiting readers.
//! - **Boundary:** Transport `try_collect` runs outside the engine mutex;
//!   buffers move out of `Window` before collection and return on completion.
//! - **Lifecycle:** Park until submitted work arrives, snapshot live tickets
//!   and earliest expiry, collect completed tickets in priority order, wake
//!   readers, and quarantine expired tickets.
//! - **Concurrency:** Never holds the engine mutex across `try_collect`,
//!   `cancel`, `timed_out`, or blocking waits.
//! - **Failure:** Collection errors fail only the affected window; expired
//!   tickets are reported to transport quarantine and dropped.
//! - **Forbidden:** No broker collection, no lock held across transport I/O,
//!   and no silent caching of stale or failed completions.
//! - **Evidence:** `dvm-read-cache` and `dvm-volume-io`.

use super::*;

impl Engine {
    pub(crate) fn park_until_work(&self) {
        self.park_until_work_or(|| false);
    }

    pub(super) fn park_until_work_or(&self, stop: impl Fn() -> bool) {
        wait_until_read_work(
            self.lock(),
            |inner| inner.in_flight != 0 || stop(),
            |guard| self.work.wait(guard).unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
    }

    /// Snapshot all in-flight identities and their earliest actual expiry under
    /// the same lock that publishes submissions. The broker never collects.
    pub(crate) fn wait_snapshot(&self) -> (Vec<DvmBlockTicketWire>, Option<Instant>) {
        let inner = self.lock();
        let mut tickets = Vec::with_capacity(inner.in_flight);
        let mut deadline: Option<Instant> = None;
        for window in inner.windows.values() {
            if let State::InFlight { ticket, .. } = &window.state {
                tickets.push(*ticket);
                let expiry = window.submitted + COMPLETION_TIMEOUT;
                deadline = Some(deadline.map_or(expiry, |old| old.min(expiry)));
            }
        }
        (tickets, deadline)
    }

    /// Collects every completed in-flight window and wakes its readers.
    #[cfg(test)]
    pub(crate) fn pump_once<T: Transport + ?Sized>(
        &self,
        transport: &T,
        scratch: &mut PumpScratch,
    ) -> PumpStatus {
        self.pump_once_bounded(transport, scratch, false)
    }

    /// Collects completed in-flight windows, polling waited windows first and
    /// then oldest-submitted windows in FIFO order. When `allow_early_stop` is
    /// set and at least one completion was collected, stops after
    /// `EARLY_STOP_CONSECUTIVE_PENDING` consecutive pending speculative tickets
    /// so still-pending read-ahead does not pay redundant kernel collect
    /// syscalls on every wakeup.
    pub(crate) fn pump_once_bounded<T: Transport + ?Sized>(
        &self,
        transport: &T,
        scratch: &mut PumpScratch,
        allow_early_stop: bool,
    ) -> PumpStatus {
        debug_assert!(scratch.batch.is_empty() && scratch.expired.is_empty());
        {
            let mut inner = self.lock();
            if inner.in_flight == 0 {
                return PumpStatus {
                    in_flight: 0,
                    progressed: 0,
                    truncated: false,
                    has_waited: false,
                };
            }
            let now = Instant::now();
            for (index, window) in inner.windows.iter_mut() {
                let State::InFlight {
                    ticket,
                    buf,
                    submitted_seq,
                    waited,
                    ..
                } = &mut window.state
                else {
                    continue;
                };
                if now.saturating_duration_since(window.submitted) >= COMPLETION_TIMEOUT {
                    scratch.expired.push((*index, *ticket));
                } else if let Some(buf) = buf.take() {
                    scratch.batch.push(Collection {
                        index: *index,
                        ticket: *ticket,
                        buf,
                        submitted_seq: *submitted_seq,
                        waited: *waited,
                        polled: false,
                        result: Ok(false),
                    });
                }
            }
        }
        // Poll waited (reader-blocked) tickets first, then oldest-submitted
        // speculative tickets in submission order. DVM completions may reorder.
        scratch
            .batch
            .sort_unstable_by_key(|c| (!c.waited, c.submitted_seq));
        for (_, ticket) in &scratch.expired {
            transport.timed_out(*ticket);
        }
        let mut collected = 0usize;
        let mut consecutive_pending = 0usize;
        let mut truncated = false;
        for collection in &mut scratch.batch {
            if allow_early_stop
                && !collection.waited
                && collected > 0
                && consecutive_pending >= EARLY_STOP_CONSECUTIVE_PENDING
            {
                truncated = true;
                break;
            }
            let res = transport.try_collect(collection.ticket, &mut collection.buf);
            collection.polled = true;
            match res {
                Ok(true) | Err(_) => {
                    collected += 1;
                    consecutive_pending = 0;
                }
                Ok(false) => {
                    if !collection.waited {
                        consecutive_pending += 1;
                    }
                }
            }
            collection.result = res;
        }

        let mut progressed = 0;
        let mut inner = self.lock();
        for (index, _) in scratch.expired.drain(..) {
            if let Some(Window {
                state: State::InFlight { buf, .. },
                ..
            }) = inner.windows.remove(&index)
            {
                inner.in_flight = inner.in_flight.saturating_sub(1);
                if let Some(buf) = buf {
                    inner.recycle(buf);
                }
                progressed += 1;
            }
        }
        for Collection {
            index,
            ticket,
            buf,
            polled,
            result,
            ..
        } in scratch.batch.drain(..)
        {
            let stamp = inner.next_stamp();
            let Some(window) = inner.windows.get_mut(&index) else {
                // Removed while the pump held the buffer: no reader owns it.
                if !polled || !matches!(result, Ok(true) | Err(_)) {
                    transport.cancel(ticket);
                }
                inner.recycle(buf);
                continue;
            };
            let State::InFlight {
                stale, buf: slot, ..
            } = &mut window.state
            else {
                inner.recycle(buf);
                continue;
            };
            let stale = *stale;
            if !polled {
                if stale {
                    transport.cancel(ticket);
                    inner.windows.remove(&index);
                    inner.in_flight = inner.in_flight.saturating_sub(1);
                    inner.recycle(buf);
                    progressed += 1;
                } else {
                    *slot = Some(buf);
                }
                continue;
            }
            match result {
                Ok(false) => {
                    if stale {
                        // Nobody can use this fetch once it lands; free the slot.
                        transport.cancel(ticket);
                        inner.windows.remove(&index);
                        inner.in_flight = inner.in_flight.saturating_sub(1);
                        inner.recycle(buf);
                        progressed += 1;
                    } else {
                        *slot = Some(buf);
                    }
                }
                Ok(true) => {
                    inner.in_flight = inner.in_flight.saturating_sub(1);
                    progressed += 1;
                    if stale {
                        inner.windows.remove(&index);
                        inner.recycle(buf);
                    } else if let Some(window) = inner.windows.get_mut(&index) {
                        window.state = State::Ready(Arc::new(buf));
                        window.stamp = stamp;
                    }
                }
                Err(errno) => {
                    inner.in_flight = inner.in_flight.saturating_sub(1);
                    progressed += 1;
                    inner.recycle(buf);
                    if stale {
                        inner.windows.remove(&index);
                    } else if let Some(window) = inner.windows.get_mut(&index) {
                        window.state = State::Failed(errno);
                    }
                }
            }
        }
        let has_waited = inner
            .windows
            .values()
            .any(|w| matches!(w.state, State::InFlight { waited: true, .. }));
        let status = PumpStatus {
            in_flight: inner.in_flight,
            progressed,
            truncated,
            has_waited,
        };
        drop(inner);
        if progressed != 0 {
            // Freed in-flight capacity may let a starved stream read ahead.
            self.topup_hint.store(true, Ordering::Relaxed);
            self.ready.notify_all();
        }
        status
    }

    pub(super) fn report_if_due(&self) {
        let reads = self.stats.reads.load(Ordering::Relaxed);
        if reads == 0 || reads % REPORT_INTERVAL_READS != 0 {
            return;
        }
        let (streams, used, wasted, cap) = {
            let inner = self.lock();
            (
                inner.streams.len(),
                inner.ahead_used_total,
                inner.ahead_wasted_total,
                inner.depth_cap,
            )
        };
        // Format into a single buffer so stderr emits one atomic write instead
        // of ~22 fragmented debugcon syscalls per telemetry report.
        let line = format!(
            "storaged: read engine reads={reads} waited={} stall_us={} demand_windows={} ahead_windows={} in_flight_peak={} streams={streams} ahead_used={used} ahead_wasted={wasted} depth_cap={cap}\n",
            self.stats.waited.load(Ordering::Relaxed),
            self.stats.stall_ns.load(Ordering::Relaxed) / 1_000,
            self.stats.demand_windows.load(Ordering::Relaxed),
            self.stats.ahead_windows.load(Ordering::Relaxed),
            self.stats.in_flight_peak.load(Ordering::Relaxed),
        );
        let _ = std::io::Write::write_all(&mut std::io::stderr(), line.as_bytes());
    }
}

