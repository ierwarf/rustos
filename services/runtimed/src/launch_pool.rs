//! The broker owns one flight per worker, from submission through Finished.
//! A lane has its own FIFO and failure boundary; a stalled or lost worker
//! cannot consume another lane's acknowledgement, PID or transaction.

use std::time::{Duration, Instant};

use crate::launch_worker::{self, LaunchCalls, LaunchId, LaunchJob, LaunchProgress, LaunchWorker};
use crate::runtime_transactions::TransactionKey;
use crate::spawn::InFlightLaunch;

// Two independent loader leases; excess RPCs stay in the bounded broker queue
// where their original deadlines, peer authority and dependencies are checked.
const LAUNCH_EXEC_LIMIT: usize = 2;
// timing(backoff): recreate only the failed lane after a thread start failure or disconnect
pub(crate) const LAUNCH_WORKER_RETRY_BACKOFF: Duration = Duration::from_millis(500);

struct Lane {
    worker: Option<LaunchWorker>,
    retry_at: Option<Instant>,
    flight: Option<(LaunchId, InFlightLaunch)>,
}

pub(crate) struct LaunchPool {
    lanes: [Lane; LAUNCH_EXEC_LIMIT],
    calls: LaunchCalls,
    last_id: u64,
}

pub(crate) enum Event {
    Progress(LaunchId, LaunchProgress),
    Disconnected(Option<LaunchId>),
    Recovered,
}

impl LaunchPool {
    pub(crate) fn new(calls: LaunchCalls) -> Self {
        Self {
            lanes: std::array::from_fn(|_| Lane {
                worker: launch_worker::start(calls),
                retry_at: None,
                flight: None,
            }),
            calls,
            last_id: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn disconnect_first_lane(&mut self) {
        self.lanes[0].worker = Some(LaunchWorker::closed_for_test());
    }

    pub(crate) fn retry_deadline(&self) -> Option<Instant> {
        self.lanes.iter().filter_map(|lane| lane.retry_at).min()
    }

    pub(crate) fn has_capacity(&self) -> bool {
        self.lanes
            .iter()
            .any(|lane| lane.worker.is_some() && lane.flight.is_none())
    }

    pub(crate) fn active(&self) -> impl Iterator<Item = &InFlightLaunch> {
        self.lanes
            .iter()
            .filter_map(|lane| lane.flight.as_ref().map(|(_, flight)| flight))
    }

    /// Serialize launches of the same package or desktop identity. In
    /// particular a suspended child is not yet evidence of policy success.
    pub(crate) fn conflicts(&self, package: &str, desktop: &str) -> bool {
        self.active()
            .any(|f| f.package_id == package || f.desktop_file_id == desktop)
    }

    pub(crate) fn owns_rpc(&self, key: TransactionKey) -> bool {
        self.active().any(|f| f.rpc_transaction == Some(key))
    }

    pub(crate) fn submit(
        &mut self,
        flight: InFlightLaunch,
        job: LaunchJob,
    ) -> Result<LaunchId, i32> {
        let lane = self
            .lanes
            .iter_mut()
            .find(|lane| lane.worker.is_some() && lane.flight.is_none())
            .ok_or(libc::EBUSY)?;
        let id = LaunchId(self.last_id.checked_add(1).ok_or(libc::EOVERFLOW)?);
        lane.worker.as_ref().ok_or(libc::EAGAIN)?.submit(id, job)?;
        self.last_id = id.0;
        lane.flight = Some((id, flight));
        Ok(id)
    }

    pub(crate) fn flight_mut(&mut self, id: LaunchId) -> Option<&mut InFlightLaunch> {
        self.lanes
            .iter_mut()
            .filter_map(|lane| lane.flight.as_mut())
            .find(|(current, _)| *current == id)
            .map(|(_, flight)| flight)
    }

    pub(crate) fn take(&mut self, id: LaunchId) -> Option<InFlightLaunch> {
        let lane = self.lanes.iter_mut().find(|lane| {
            lane.flight
                .as_ref()
                .is_some_and(|(current, _)| *current == id)
        })?;
        lane.flight.take().map(|(_, flight)| flight)
    }

    /// Each lane emits at most Started, Spawned and Finished before the
    /// broker must submit another job. Draining one cannot starve the next.
    pub(crate) fn poll(&mut self) -> Option<Event> {
        for lane in &mut self.lanes {
            let Some(worker) = &lane.worker else {
                if lane.retry_at.is_none_or(|due| Instant::now() >= due) {
                    lane.worker = launch_worker::start(self.calls);
                    if lane.worker.is_some() {
                        lane.retry_at = None;
                        return Some(Event::Recovered);
                    }
                    lane.retry_at = Some(Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
                }
                continue;
            };
            if let Some((id, progress)) = worker.poll() {
                return Some(Event::Progress(id, progress));
            }
            // Disconnection is observed only after draining the lane's FIFO.
            if worker.disconnected() {
                lane.worker = None;
                lane.retry_at = Some(Instant::now() + LAUNCH_WORKER_RETRY_BACKOFF);
                return Some(Event::Disconnected(lane.flight.as_ref().map(|(id, _)| *id)));
            }
        }
        None
    }
}
