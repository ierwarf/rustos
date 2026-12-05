//! Snapshot admission and cancellation; callers serialize transitions.
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::time::Duration;

use super::snapshot::SNAPSHOT_JOB_BUDGET;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Refused {
    ClientJobs,
    ClientBytes,
    TotalBytes,
    Resources,
    IdExhausted,
}

pub(super) type JobId = u64;

#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    pub(super) client_jobs: usize,
    pub(super) client_bytes: usize,
    pub(super) total_bytes: usize,
}

struct Entry<K, T> {
    id: JobId,
    key: K,
    payload: T,
}

struct Live<K> {
    key: K,
    bytes: usize,
    submitted_at: Duration,
    running: bool,
    cancelled: bool,
}

#[derive(Default)]
struct Load {
    jobs: usize,
    bytes: usize,
    running: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Finish {
    Wanted,
    Expired,
    Cancelled,
}

/// The scheduling and admission core, independent of threads and clocks.
pub(super) struct FairQueue<K, T> {
    queue: VecDeque<Entry<K, T>>,
    live: HashMap<JobId, Live<K>>,
    clients: HashMap<K, Load>,
    total_bytes: usize,
    /// Earliest non-cancelled submission. Readiness checks are much more
    /// frequent than job retirement, so keep their deadline query O(1).
    pub(super) oldest_submitted_at: Option<Duration>,
    next_id: JobId,
    limits: Limits,
}

impl<K: Clone + Eq + Hash, T> FairQueue<K, T> {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            queue: VecDeque::new(),
            live: HashMap::new(),
            clients: HashMap::new(),
            total_bytes: 0,
            oldest_submitted_at: None,
            next_id: 1,
            limits,
        }
    }

    pub(super) fn submit(
        &mut self,
        key: K,
        payload: T,
        bytes: usize,
        now: Duration,
    ) -> Result<JobId, Refused> {
        let load = self.clients.get(&key);
        let (jobs, held) = load.map_or((0, 0), |load| (load.jobs, load.bytes));
        if jobs >= self.limits.client_jobs {
            return Err(Refused::ClientJobs);
        }
        let new_held = held.checked_add(bytes).filter(|&n| n <= self.limits.client_bytes)
            .ok_or(Refused::ClientBytes)?;
        let new_total = self.total_bytes.checked_add(bytes).filter(|&n| n <= self.limits.total_bytes)
            .ok_or(Refused::TotalBytes)?;
        let id = self.next_id;
        let next_id = id.checked_add(1).ok_or(Refused::IdExhausted)?;
        // Reserve every backing container before transferring payload custody
        // or changing any live accounting. OOM is a refusal, not a panic.
        if load.is_none() {
            self.clients.try_reserve(1).map_err(|_| Refused::Resources)?;
        }
        self.live.try_reserve(1).map_err(|_| Refused::Resources)?;
        self.queue.try_reserve(1).map_err(|_| Refused::Resources)?;
        self.next_id = next_id;
        let load = self.clients.entry(key.clone()).or_default();
        load.jobs += 1;
        load.bytes = new_held;
        self.total_bytes = new_total;
        self.oldest_submitted_at = Some(self.oldest_submitted_at.map_or(now, |old| old.min(now)));
        self.live.insert(
            id,
            Live {
                key: key.clone(),
                bytes,
                submitted_at: now,
                running: false,
                cancelled: false,
            },
        );
        self.queue.push_back(Entry { id, key, payload });
        Ok(id)
    }

    /// The oldest queued job whose client has nothing running.
    pub(super) fn next(&mut self) -> Option<(JobId, T)> {
        let position = self.queue.iter().position(|entry| {
            self.clients
                .get(&entry.key)
                .is_none_or(|load| load.running == 0)
        })?;
        let entry = self.queue.remove(position)?;
        if let Some(load) = self.clients.get_mut(&entry.key) {
            load.running += 1;
        }
        if let Some(live) = self.live.get_mut(&entry.id) {
            live.running = true;
        }
        Some((entry.id, entry.payload))
    }

    fn release(&mut self, id: JobId) -> Option<Live<K>> {
        let live = self.live.remove(&id)?;
        if self.oldest_submitted_at == Some(live.submitted_at) {
            self.refresh_oldest_submission();
        }
        self.total_bytes = self.total_bytes.saturating_sub(live.bytes);
        if let Some(load) = self.clients.get_mut(&live.key) {
            load.jobs = load.jobs.saturating_sub(1);
            load.bytes = load.bytes.saturating_sub(live.bytes);
            if live.running {
                load.running = load.running.saturating_sub(1);
            }
            if load.jobs == 0 && load.running == 0 {
                self.clients.remove(&live.key);
            }
        }
        Some(live)
    }

    fn refresh_oldest_submission(&mut self) {
        self.oldest_submitted_at = self.live.values()
            .filter(|live| !live.cancelled)
            .map(|live| live.submitted_at)
            .min();
    }

    /// Completion publication and the expiry sweep share this lock. The
    /// worker winning the lock after the deadline cannot publish success.
    pub(super) fn finish(&mut self, id: JobId, now: Duration) -> Finish {
        // Only a worker that took the job may complete it. A stale or
        // premature completion must not uncharge a queued payload.
        if !self.live.get(&id).is_some_and(|live| live.running) {
            return Finish::Cancelled;
        }
        match self.release(id) {
            None => Finish::Cancelled,
            Some(live) if live.cancelled => Finish::Cancelled,
            Some(live) if now.saturating_sub(live.submitted_at) >= SNAPSHOT_JOB_BUDGET => Finish::Expired,
            Some(_) => Finish::Wanted,
        }
    }

    pub(super) fn has_worker_demand(&self, available: usize) -> bool {
        self.clients.values().filter(|load| load.jobs != 0 && load.running == 0)
            .nth(available).is_some()
    }

    /// Cancel a job. A queued job vanishes at once; a running one cannot be
    /// interrupted (the read is a blocking call), so it keeps its budget and its
    /// client's running slot until it returns and its result is then dropped.
    pub(super) fn cancel(&mut self, id: JobId) -> bool {
        let running = match self.live.get_mut(&id) {
            Some(live) if live.running => {
                live.cancelled = true;
                let submitted_at = live.submitted_at;
                if self.oldest_submitted_at == Some(submitted_at) {
                    self.refresh_oldest_submission();
                }
                return true;
            }
            Some(_) => false,
            None => return false,
        };
        debug_assert!(!running);
        self.queue.retain(|entry| entry.id != id);
        self.release(id);
        false
    }

    /// Jobs older than `budget` that nobody has cancelled yet.
    pub(super) fn expired(&self, now: Duration, budget: Duration) -> Vec<JobId> {
        if !self.has_expired(now, budget) {
            return Vec::new();
        }
        self.live
            .iter()
            .filter(|(_, live)| !live.cancelled && now.saturating_sub(live.submitted_at) >= budget)
            .map(|(id, _)| *id)
            .collect()
    }

    pub(super) fn has_expired(&self, now: Duration, budget: Duration) -> bool {
        self.oldest_submitted_at
            .is_some_and(|oldest| now.saturating_sub(oldest) >= budget)
    }

    pub(super) fn has_queued(&self) -> bool {
        !self.queue.is_empty()
    }

    #[cfg(test)]
    pub(super) fn held_bytes(&self) -> usize {
        self.total_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflowing_budgets_refuse_without_changing_custody() {
        let limits = Limits { client_jobs: 2, client_bytes: usize::MAX, total_bytes: usize::MAX };
        let mut queue = FairQueue::new(limits);
        let first = queue.submit(1, 11, usize::MAX, Duration::ZERO).unwrap();
        assert_eq!(queue.submit(1, 12, 1, Duration::ZERO), Err(Refused::ClientBytes));
        assert_eq!(queue.submit(2, 13, 1, Duration::ZERO), Err(Refused::TotalBytes));
        assert_eq!(queue.held_bytes(), usize::MAX);
        assert_eq!(queue.next(), Some((first, 11)));
        assert_eq!(queue.finish(first, Duration::ZERO), Finish::Wanted);
        assert_eq!(queue.held_bytes(), 0);
        assert!(!queue.has_queued());
    }

    #[test]
    fn ids_never_wrap_and_a_queued_payload_cannot_be_completed_early() {
        let limits = Limits { client_jobs: 2, client_bytes: 8, total_bytes: 8 };
        let mut queue = FairQueue::new(limits);
        queue.next_id = u64::MAX - 1;
        let last = queue.submit(1, 7, 4, Duration::ZERO).unwrap();
        assert_eq!(last, u64::MAX - 1);
        assert_eq!(queue.submit(1, 8, 1, Duration::ZERO), Err(Refused::IdExhausted));
        assert_eq!(queue.finish(last, Duration::ZERO), Finish::Cancelled);
        assert_eq!(queue.held_bytes(), 4);
        assert_eq!(queue.next(), Some((last, 7)));
        assert_eq!(queue.finish(last, Duration::ZERO), Finish::Wanted);
        assert_eq!(queue.held_bytes(), 0);
        assert_eq!(queue.submit(2, 9, 1, Duration::ZERO), Err(Refused::IdExhausted));
    }
}
