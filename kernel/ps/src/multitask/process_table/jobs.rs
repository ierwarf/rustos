//! Job tree: group lifetime and attribution for processes.
//!
//! - **Owner:** `kernel-ps`, inside the process-table lock. A job slot and the
//!   membership of the processes in it change under the same lock, so no
//!   process can join a job that is being killed.
//! - **Boundary:** a `JobId` is `(slot, generation)`; a recycled slot never
//!   aliases a stale id. The kernel knows jobs, never components or names.
//! - **Lifecycle:** `Live -> Killing -> (slot recycled)`. The root job is created
//!   at boot, is never killed, and is never recycled.
//! - **Concurrency:** one process belongs to one job for life; exec and fork keep
//!   it. Exact live/object/thread counters are maintained per job under the
//!   process-table lock via `note_job_member_*` so `subtree_stats` and `admits`
//!   run in O(1) without scanning all process slots.
//! - **Failure:** a stale id, a `Killing` job, a full slab, and excess depth all
//!   refuse; none partially applies.
//! - **Forbidden:** moving a process between jobs, killing the root job, or
//!   publishing a process into a `Killing` job.
//! - **Evidence:** `job-lifecycle`.
use super::*;
use kernel_mm::api::address_space::ExecMemoryPolicy;
mod policy;
mod session_index;
mod vfs_description;
pub(super) use vfs_description::DescriptionLedger;
pub use vfs_description::{
    acknowledge_vfs_description, reserve_vfs_description_slots, transact_vfs_description,
    DescriptionError,
};
pub use rustos_user_abi::syscall::RustosJobPolicy as JobPolicy;
pub use policy::{
    JobPolicyInfo, job_policy_allows, job_policy_check_shadow, job_policy_info,
    job_policy_info_for_process, job_policy_shadow_divergences, job_set_policy,
};

/// Slab capacity of the job table. An internal bound of this implementation, not
/// an ABI value: it moves into the root job's `jobs.max` policy when the process
/// table gets its directory (see `docs/architecture/job-model.md`, phase 2a).
pub(super) const JOB_SLOTS: usize = 256;
// One charge group per job slot, indexed the same way.
const _: () = assert!(JOB_SLOTS == kernel_mm::api::charge::CHARGE_GROUPS);
/// Deepest nesting below the root job.
pub const JOB_MAX_DEPTH: u8 = 8;

const NO_PARENT: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct JobId {
    index: u32,
    generation: u32,
}

/// The job every process belongs to until a supervisor places it elsewhere.
pub const ROOT_JOB: JobId = JobId {
    index: 0,
    generation: 1,
};

impl JobId {
    pub(super) const fn index(self) -> u32 {
        self.index
    }

    /// The Job's kernel-object charge group (the same index as its page group).
    pub const fn charge_group(self) -> usize {
        self.index as usize
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self {
            index: (raw >> 32) as u32,
            generation: raw as u32,
        }
    }

    pub const fn to_raw(self) -> u64 {
        ((self.index as u64) << 32) | self.generation as u64
    }

    /// Descriptor identity adapter only; the job table still resolves liveness.
    pub(crate) const fn handle_token(self) -> Option<kernel_object::api::handle::HandleToken> {
        kernel_object::api::handle::HandleToken::from_job(self.index, self.generation)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobState {
    Live,
    Killing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobError {
    /// The id names no live job: never existed, or recycled since.
    Stale,
    /// The job is being killed and admits no new member or child.
    Killing,
    TooDeep,
    Full,
    /// The operation would remove the root job.
    Root,
}

/// A dimension no limit applies to; the job inherits its parent's.
pub const LIMIT_UNSET: u64 = u64::MAX;

/// Counted limits of one job, `LIMIT_UNSET` meaning inherit. `memory_pages` is
/// enforced at the frame-descriptor ledger, not under the table lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobLimits {
    /// Process objects not yet reaped, in this job and every descendant.
    pub processes: u64,
    /// Threads of those processes.
    pub threads: u64,
    /// Resident user data pages (4 KiB) mapped by the job's processes and its
    /// descendants, charged where the frame-descriptor ledger counts them.
    /// Page-table frames and kernel objects are not charged.
    pub memory_pages: u64,
}

impl JobLimits {
    pub const UNSET: Self =
        Self { processes: LIMIT_UNSET, threads: LIMIT_UNSET, memory_pages: LIMIT_UNSET };
}

/// Which dimensions a `job_set_limits` call changes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LimitMask(u32);

impl LimitMask {
    pub const PROCESSES: Self = Self(1 << 0);
    pub const THREADS: Self = Self(1 << 1);
    pub const MEMORY: Self = Self(1 << 2);

    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits == 0 || bits & !(Self::PROCESSES.0 | Self::THREADS.0 | Self::MEMORY.0) != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobInfo {
    pub id: JobId,
    pub parent: Option<JobId>,
    pub depth: u8,
    pub state: JobState,
    /// Live processes directly in this job.
    pub processes: u64,
    /// Live processes in this job and every descendant.
    pub subtree_processes: u64,
    /// Live jobs directly below this one.
    pub children: u64,
    pub kills: u64,
    /// As configured on this job.
    pub limits: JobLimits,
    /// `min` of this job's and every ancestor's own limit.
    pub effective: JobLimits,
    /// Unreaped process objects and their threads in the subtree.
    pub usage_processes: u64,
    pub usage_threads: u64,
    /// Pages currently charged to the subtree.
    pub usage_memory_pages: u64,
}

#[derive(Clone, Copy)]
pub(super) struct JobSlot {
    generation: u32,
    in_use: bool,
    parent: u32,
    depth: u8,
    state: JobState,
    kills: u64,
    limits: JobLimits,
    policy: JobPolicy,
    exec_memory_policy: ExecMemoryPolicy,
    /// Exact live/object/thread membership counters for this job and its
    /// subtree, updated only under the process-table lock via
    /// `note_job_member_*` so `subtree_stats` and `admits` run in O(1).
    own_live: u64,
    subtree_live: u64,
    subtree_objects: u64,
    subtree_threads: u64,
    /// Direct live child jobs; maintained under the process-table lock so
    /// `child_count` and `job_info` run in O(1).
    children: u32,
    /// Direct + descendants; changed only under the process-table lock.
    /// The Ring3 supervisor retains exact session tokens and owns refunds.
    subtree_sessions: u64,
    session_limit: u64,
    /// Exact boxed ProcessObject allocation budget (bytes). Other kernel
    /// allocations are not yet included in this dimension.
    kmem_process_limit_bytes: u64,
    /// Direct member PID whose termination marks this Job `Killing` and raises
    /// `JOB_EVENT_CRITICAL_EXIT` up the ancestor chain (`0` = none).
    critical_pid: u64,
    /// Monotonic event sequence for `JOB_OP_WAIT_EVENTS`.
    event_seq: u64,
    /// Sticky `JOB_EVENT_*` summary bits.
    events_pending: u64,
    event_process_exits: u64,
    event_empty: u64,
    event_critical_exits: u64,
}

impl JobSlot {
    pub(super) const fn empty() -> Self {
        Self {
            generation: 1,
            in_use: false,
            parent: NO_PARENT,
            depth: 0,
            state: JobState::Live,
            kills: 0,
            limits: JobLimits::UNSET,
            policy: JobPolicy::ALL,
            exec_memory_policy: ExecMemoryPolicy::StrictWx,
            own_live: 0,
            subtree_live: 0,
            subtree_objects: 0,
            subtree_threads: 0,
            children: 0,
            subtree_sessions: 0,
            session_limit: LIMIT_UNSET,
            kmem_process_limit_bytes: LIMIT_UNSET,
            critical_pid: 0,
            event_seq: 0,
            events_pending: 0,
            event_process_exits: 0,
            event_empty: 0,
            event_critical_exits: 0,
        }
    }

    /// The root job, in use from boot.
    pub(super) const fn root() -> Self {
        Self {
            in_use: true,
            ..Self::empty()
        }
    }
}

impl ProcessTable {
    fn job_slot(&self, id: JobId) -> Option<&JobSlot> {
        let slot = self.jobs.get(id.index as usize)?;
        (slot.in_use && slot.generation == id.generation).then_some(slot)
    }

    pub(super) fn exec_memory_policy_for_job(&self, id: JobId) -> Option<ExecMemoryPolicy> {
        Some(self.job_slot(id)?.exec_memory_policy)
    }

    fn job_id_of(&self, index: u32) -> JobId {
        JobId {
            index,
            generation: self.jobs[index as usize].generation,
        }
    }

    /// `ancestor` is `job` or one of its ancestors.
    fn job_contains(&self, ancestor: u32, job: u32) -> bool {
        let mut cursor = job;
        // The depth bound makes this finite even if a slot were corrupted.
        for _ in 0..=usize::from(JOB_MAX_DEPTH) {
            if cursor == ancestor {
                return true;
            }
            let parent = self.jobs[cursor as usize].parent;
            if parent == NO_PARENT {
                return false;
            }
            cursor = parent;
        }
        false
    }

    /// Walk only occupied process slots using `self.occupied_mask` instead of
    /// scanning the full sparse slot array.
    pub(super) fn for_each_occupied_object(&self, mut f: impl FnMut(&ProcessObject)) {
        for (word_idx, &word) in self.occupied_mask.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let idx = (word_idx << 6) | bit;
                if let Some(object) = self.slots.get(idx).and_then(|s| s.object.as_deref()) {
                    f(object);
                }
            }
        }
    }

    fn adjust_job_chain(
        &mut self,
        job: u32,
        live_delta: i64,
        objects_delta: i64,
        threads_delta: i64,
    ) {
        let apply = |counter: &mut u64, delta: i64| {
            if delta >= 0 {
                *counter = counter.saturating_add(delta as u64);
            } else {
                *counter = counter.saturating_sub(delta.unsigned_abs());
            }
        };
        if (job as usize) < JOB_SLOTS {
            apply(&mut self.jobs[job as usize].own_live, live_delta);
        }
        let mut cursor = job;
        for _ in 0..=usize::from(JOB_MAX_DEPTH) {
            let Some(slot) = self.jobs.get_mut(cursor as usize) else {
                break;
            };
            apply(&mut slot.subtree_live, live_delta);
            apply(&mut slot.subtree_objects, objects_delta);
            apply(&mut slot.subtree_threads, threads_delta);
            let parent = slot.parent;
            if parent == NO_PARENT {
                break;
            }
            cursor = parent;
        }
    }

    pub(super) fn note_job_member_added(&mut self, job: u32, exiting: bool, threads: u64) {
        let live_delta = i64::from(!exiting);
        let threads_delta = i64::try_from(threads).unwrap_or(i64::MAX);
        self.adjust_job_chain(job, live_delta, 1, threads_delta);
    }

    pub(super) fn note_job_member_removed(&mut self, job: u32, was_exiting: bool, threads: u64) {
        let live_delta = -i64::from(!was_exiting);
        let threads_delta = -i64::try_from(threads).unwrap_or(i64::MAX);
        self.adjust_job_chain(job, live_delta, -1, threads_delta);
    }

    pub(super) fn note_job_member_exiting(&mut self, job: u32) {
        self.adjust_job_chain(job, -1, 0, 0);
    }

    pub(super) fn note_job_member_threads(&mut self, job: u32, delta: i64) {
        self.adjust_job_chain(job, 0, 0, delta);
    }

    #[inline]
    fn subtree_stats(&self, job: u32) -> (u64, u64, u64, u64) {
        let slot = &self.jobs[job as usize];
        (
            slot.own_live,
            slot.subtree_live,
            slot.subtree_objects,
            slot.subtree_threads,
        )
    }

    #[cfg(test)]
    pub(super) fn scan_subtree_stats_for_test(&self, job: u32) -> (u64, u64, u64, u64) {
        let mut own_live = 0_u64;
        let mut subtree_live = 0_u64;
        let mut subtree_objects = 0_u64;
        let mut subtree_threads = 0_u64;
        self.for_each_occupied_object(|object| {
            let member = object.job.index;
            let is_own = member == job;
            if is_own || self.job_contains(job, member) {
                subtree_objects += 1;
                subtree_threads += object.thread_count as u64;
                if !object.exiting {
                    subtree_live += 1;
                    if is_own {
                        own_live += 1;
                    }
                }
            }
        });
        (own_live, subtree_live, subtree_objects, subtree_threads)
    }

    fn live_member_counts(&self, job: u32) -> (u64, u64) {
        let (own, subtree, _, _) = self.subtree_stats(job);
        (own, subtree)
    }

    fn live_member_count(&self, job: u32, subtree: bool) -> u64 {
        let (own, sub) = self.live_member_counts(job);
        if subtree { sub } else { own }
    }

    /// This job's own limit in a dimension. The root's process limit is the
    /// system-wide admitted slot count, so there is one source of truth for it.
    fn own_limit(&self, index: u32, threads: bool) -> u64 {
        let slot = &self.jobs[index as usize];
        match (index, threads) {
            (0, false) => super::process_limit() as u64,
            (_, false) => slot.limits.processes,
            (_, true) => slot.limits.threads,
        }
    }

    /// The tightest limit on the chain from `index` to the root.
    fn effective_limit(&self, index: u32, threads: bool) -> u64 {
        let mut cursor = index;
        let mut effective = LIMIT_UNSET;
        for _ in 0..=usize::from(JOB_MAX_DEPTH) {
            effective = effective.min(self.own_limit(cursor, threads));
            let parent = self.jobs[cursor as usize].parent;
            if parent == NO_PARENT {
                break;
            }
            cursor = parent;
        }
        effective
    }

    /// Unreaped process objects in `job`'s subtree, exiting ones included: they
    /// still hold a slot, an address space and their threads until reaped.
    #[inline]
    fn subtree_objects(&self, job: u32) -> u64 {
        self.jobs[job as usize].subtree_objects
    }

    /// For a refused publication: how many process objects the job's subtree
    /// holds, and how many of those are already finished with (reaped by their
    /// parent, waiting only for the housekeeping pass to free them).
    pub(super) fn refusal_census(&self, job: u32) -> (u64, u64) {
        let mut all = 0;
        let mut pending_free = 0;
        self.for_each_occupied_object(|object| {
            if self.job_contains(job, object.job.index) {
                all += 1;
                pending_free += u64::from(object.queued_for_reap);
            }
        });
        (all, pending_free)
    }

    /// Whether one more process, or `extra_threads` more threads, fits under
    /// every limit on the chain. Counts include existing objects only, so the
    /// caller asks before adding.
    fn admits(&self, index: u32, new_processes: u64, new_threads: u64) -> bool {
        let mut cursor = index;
        for _ in 0..=usize::from(JOB_MAX_DEPTH) {
            let processes = self.own_limit(cursor, false);
            let limit_bytes = self.jobs[cursor as usize].kmem_process_limit_bytes;
            let threads = self.own_limit(cursor, true);
            let need_objects = new_processes != 0
                && (processes != LIMIT_UNSET || limit_bytes != LIMIT_UNSET);
            let need_threads = new_threads != 0 && threads != LIMIT_UNSET;
            if need_objects || need_threads {
                let (_, _, objects, thread_count) = self.subtree_stats(cursor);
                if new_processes != 0
                    && processes != LIMIT_UNSET
                    && objects.saturating_add(new_processes) > processes
                {
                    return false;
                }
                if new_processes != 0 && limit_bytes != LIMIT_UNSET {
                    // The process object has an exact-sized Box allocation.
                    // The publication gate rechecks under the Job table lock
                    // after reservations; no second concurrent publication can
                    // exceed this admitted object-budget dimension.
                    let object_bytes = core::mem::size_of::<ProcessObject>() as u64;
                    let needed = objects
                        .saturating_add(new_processes)
                        .saturating_mul(object_bytes);
                    if needed > limit_bytes {
                        return false;
                    }
                }
                if need_threads && thread_count.saturating_add(new_threads) > threads {
                    return false;
                }
            }
            let parent = self.jobs[cursor as usize].parent;
            if parent == NO_PARENT {
                break;
            }
            cursor = parent;
        }
        true
    }

    pub(super) fn slot_is_live(&self, job: JobId) -> bool {
        self.job_slot(job)
            .is_some_and(|slot| slot.state == JobState::Live)
    }

    /// A new process (with its first thread) fits in `job`.
    pub(super) fn admits_process(&self, job: JobId) -> bool {
        self.job_slot(job).is_some() && self.admits(job.index, 1, 1)
    }

    /// One more thread fits in the job `index`.
    pub(super) fn admits_thread(&self, index: u32) -> bool {
        self.admits(index, 0, 1)
    }

    #[inline]
    fn child_count(&self, job: u32) -> u64 {
        u64::from(self.jobs[job as usize].children)
    }

    #[cfg(test)]
    fn scan_child_count_for_test(&self, job: u32) -> u64 {
        self.jobs
            .iter()
            .enumerate()
            .filter(|(index, slot)| slot.in_use && slot.parent == job && *index as u32 != job)
            .count() as u64
    }

    /// Resolves the job a new process joins: an explicit live job, else the
    /// parent's job, else the root. A `Killing` job refuses, which is how a kill
    /// excludes a fork that races it.
    pub(super) fn resolve_new_member_job(
        &self,
        explicit: Option<JobId>,
        parent_process_id: Option<u64>,
    ) -> Result<JobId, JobError> {
        let id = match explicit {
            Some(id) => id,
            None => parent_process_id
                .and_then(|pid| {
                    let index = self.find_pid_slot(pid, |_| true)?;
                    self.slots[index].object.as_deref().map(|object| object.job)
                })
                .unwrap_or(ROOT_JOB),
        };
        match self.job_slot(id) {
            None => Err(JobError::Stale),
            Some(slot) if slot.state == JobState::Killing => Err(JobError::Killing),
            Some(_) => Ok(id),
        }
    }

    fn release_dead_jobs(&mut self) {
        if self.killing_jobs == 0 {
            return;
        }
        const JOB_WORDS: usize = JOB_SLOTS.div_ceil(64);
        let mark = |bits: &mut [u64; JOB_WORDS], idx: usize| {
            bits[idx / 64] |= 1_u64 << (idx % 64);
        };
        let is_marked = |bits: &[u64; JOB_WORDS], idx: usize| {
            (bits[idx / 64] & (1_u64 << (idx % 64))) != 0
        };
        let clear = |bits: &mut [u64; JOB_WORDS], idx: usize| {
            bits[idx / 64] &= !(1_u64 << (idx % 64));
        };
        let mut topology: Option<([u64; JOB_WORDS], [u64; JOB_WORDS])> = None;
        // A killing job with no member and no child is dead. Release leaves
        // first: repeating until nothing changes handles a chain in one call.
        loop {
            let mut dead = None;
            let mut seen_killing = 0_u32;
            for index in 1..JOB_SLOTS {
                let slot = &self.jobs[index];
                if !(slot.in_use && slot.state == JobState::Killing) {
                    continue;
                }
                seen_killing += 1;
                if !(slot.subtree_sessions == 0
                    // Pages of an already reaped process may still be draining
                    // out of a retiring address space; the slot is not reusable
                    // while any are charged to it.
                    && kernel_mm::api::charge::usage(index) == 0
                    // Empty transferrable objects (memfd/pipe) may still outlive
                    // the job and later grow against its slot.
                    && kernel_mm::api::charge::retainers(index) == 0
                    // A reaped process's descriptor table may still be dropping.
                    && kernel_mm::api::kmem_charge::total_usage(index) == 0)
                {
                    if seen_killing >= self.killing_jobs {
                        break;
                    }
                    continue;
                }
                let (has_child, has_member) = topology.get_or_insert_with(|| {
                    let mut children = [0_u64; JOB_WORDS];
                    let mut members = [0_u64; JOB_WORDS];
                    for (ci, child) in self.jobs.iter().enumerate() {
                        if child.in_use && child.parent != NO_PARENT && child.parent as usize != ci
                            && (child.parent as usize) < JOB_SLOTS
                        {
                            mark(&mut children, child.parent as usize);
                        }
                    }
                    self.for_each_occupied_object(|object| {
                        let j = object.job.index as usize;
                        if j < JOB_SLOTS {
                            mark(&mut members, j);
                        }
                    });
                    (children, members)
                });
                if is_marked(has_child, index) || is_marked(has_member, index) {
                    continue;
                }
                dead = Some(index);
                break;
            }
            let Some(index) = dead else { return };
            let parent = self.jobs[index].parent;
            policy::invalidate_job(index);
            let slot = &mut self.jobs[index];
            slot.in_use = false;
            slot.parent = NO_PARENT;
            slot.state = JobState::Live;
            self.killing_jobs = self.killing_jobs.saturating_sub(1);
            // A recycled slot must not inherit its previous tenant's limits.
            slot.limits = JobLimits::UNSET;
            slot.policy = JobPolicy::ALL;
            slot.exec_memory_policy = ExecMemoryPolicy::StrictWx;
            slot.session_limit = LIMIT_UNSET;
            slot.kmem_process_limit_bytes = LIMIT_UNSET;
            slot.own_live = 0;
            slot.subtree_live = 0;
            slot.subtree_objects = 0;
            slot.subtree_threads = 0;
            slot.children = 0;
            slot.subtree_sessions = 0;
            slot.critical_pid = 0;
            slot.event_seq = 0;
            slot.events_pending = 0;
            slot.event_process_exits = 0;
            slot.event_empty = 0;
            slot.event_critical_exits = 0;
            // Generation exhaustion retires the slot permanently, exactly like
            // a process slot: reusing generation one would alias a stale id.
            slot.generation = slot.generation.checked_add(1).unwrap_or(0);
            if parent != NO_PARENT && (parent as usize) < JOB_SLOTS && parent as usize != index {
                self.jobs[parent as usize].children =
                    self.jobs[parent as usize].children.saturating_sub(1);
            }
            if topology.is_some()
                && parent != NO_PARENT
                && (parent as usize) < JOB_SLOTS
                && self.child_count(parent) == 0
                && let Some((has_child, _)) = topology.as_mut()
            {
                clear(has_child, parent as usize);
            }
        }
    }
}

/// Creates a child job under `parent`.
pub fn job_create_child(parent: JobId) -> Result<JobId, JobError> {
    job_create_child_inner(parent, None)
}

/// Attenuates execution-memory authority without changing ancestry or limits.
pub fn job_create_strict_child(parent: JobId) -> Result<JobId, JobError> {
    job_create_child_inner(parent, Some(ExecMemoryPolicy::StrictWx))
}

/// Root-supervisor-only entry from the typed Job broker. No user-supplied
/// path, PID, or existing child Job can promote itself into this realm.
pub fn job_create_application_realm() -> Result<JobId, JobError> {
    job_create_child_inner(ROOT_JOB, Some(ExecMemoryPolicy::AllowRwx))
}

pub fn job_exec_memory_policy(id: JobId) -> Option<ExecMemoryPolicy> {
    PROCESS_TABLE.lock().exec_memory_policy_for_job(id)
}

fn job_create_child_inner(parent: JobId, requested: Option<ExecMemoryPolicy>) -> Result<JobId, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let parent_slot = *table.job_slot(parent).ok_or(JobError::Stale)?;
    if parent_slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    if parent_slot.depth >= JOB_MAX_DEPTH {
        return Err(JobError::TooDeep);
    }
    let index = table
        .jobs
        .iter()
        .position(|slot| !slot.in_use && slot.generation != 0)
        .ok_or(JobError::Full)?;
    let slot = &mut table.jobs[index];
    slot.in_use = true;
    slot.parent = parent.index;
    slot.depth = parent_slot.depth + 1;
    slot.state = JobState::Live;
    slot.kills = 0;
    slot.limits = JobLimits::UNSET;
    slot.policy = JobPolicy::ALL;
    slot.exec_memory_policy = requested.unwrap_or(parent_slot.exec_memory_policy);
    slot.own_live = 0;
    slot.subtree_live = 0;
    slot.subtree_objects = 0;
    slot.subtree_threads = 0;
    slot.children = 0;
    slot.subtree_sessions = 0;
    slot.session_limit = LIMIT_UNSET;
    slot.kmem_process_limit_bytes = LIMIT_UNSET;
    slot.critical_pid = 0;
    slot.event_seq = 0;
    slot.events_pending = 0;
    slot.event_process_exits = 0;
    slot.event_empty = 0;
    slot.event_critical_exits = 0;
    table.jobs[parent.index as usize].children =
        table.jobs[parent.index as usize].children.saturating_add(1);
    kernel_mm::api::charge::init_group(index, Some(parent.index as usize));
    kernel_mm::api::kmem_charge::init_group(index, Some(parent.index as usize));
    let job = table.job_id_of(index as u32);
    policy::publish_job(&table, job);
    Ok(job)
}

/// O(1) lifecycle state lookup without scanning member objects or memory charges.
pub fn job_state(id: JobId) -> Result<JobState, JobError> {
    let table = PROCESS_TABLE.lock();
    Ok(table.job_slot(id).ok_or(JobError::Stale)?.state)
}

pub fn job_info(id: JobId) -> Result<JobInfo, JobError> {
    let table = PROCESS_TABLE.lock();
    let slot = *table.job_slot(id).ok_or(JobError::Stale)?;
    let (processes, subtree_processes, usage_processes, usage_threads) =
        table.subtree_stats(id.index);
    Ok(JobInfo {
        id,
        parent: (slot.parent != NO_PARENT).then(|| table.job_id_of(slot.parent)),
        depth: slot.depth,
        state: slot.state,
        processes,
        subtree_processes,
        children: table.child_count(id.index),
        kills: slot.kills,
        limits: JobLimits {
            processes: table.own_limit(id.index, false),
            threads: table.own_limit(id.index, true),
            memory_pages: kernel_mm::api::charge::limit(id.index as usize),
        },
        effective: JobLimits {
            processes: table.effective_limit(id.index, false),
            threads: table.effective_limit(id.index, true),
            memory_pages: kernel_mm::api::charge::effective_limit(id.index as usize),
        },
        usage_processes,
        usage_threads,
        usage_memory_pages: kernel_mm::api::charge::usage(id.index as usize),
    })
}

/// Whether one more process would fit under every limit on `job`'s chain.
pub fn job_admits_process(job: JobId) -> bool {
    PROCESS_TABLE.lock().admits_process(job)
}

/// Sets the dimensions in `mask` on `id`. A value above what an ancestor
/// allows is accepted and clamped in the effective limit, because refusing it
/// would make the order of operations matter when a parent is later tightened.
/// Lowering a limit below current usage evicts nobody; it only stops admission.
/// The root's process limit is the system-wide slot count, clamped to the slot
/// storage ceiling.
pub fn job_set_limits(id: JobId, mask: LimitMask, limits: JobLimits) -> Result<(), JobError> {
    let mut table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    // Validate every dimension before applying any: a refused MEMORY update
    // must not leave PROCESSES/THREADS already changed.
    // Never shrink hard memory below a previously admitted minimum.
    // The charge group owns the limit; the fault path reads it lock-free.
    if mask.contains(LimitMask::MEMORY) {
        let minimum = kernel_mm::api::charge::minimum(id.index as usize);
        if limits.memory_pages != LIMIT_UNSET && limits.memory_pages < minimum {
            return Err(JobError::Full);
        }
    }
    let mut notify_process_capacity = false;
    if mask.contains(LimitMask::PROCESSES) {
        if id.index == 0 {
            let before = super::process_limit();
            let after = super::set_process_limit(limits.processes as usize);
            notify_process_capacity = after > before;
        } else {
            let before = table.jobs[id.index as usize].limits.processes;
            table.jobs[id.index as usize].limits.processes = limits.processes;
            notify_process_capacity = limits.processes > before;
        }
    }
    if mask.contains(LimitMask::THREADS) {
        table.jobs[id.index as usize].limits.threads = limits.threads;
    }
    if mask.contains(LimitMask::MEMORY) {
        kernel_mm::api::charge::set_limit(id.index as usize, limits.memory_pages);
    }
    drop(table);
    if notify_process_capacity {
        super::super::resource_wait::notify_resource(
            super::super::resource_wait::RES_PROCESS_SLOT
                | super::super::resource_wait::RES_JOB_PROCESS,
        );
    }
    Ok(())
}

/// Marks `id` and every descendant `Killing`. Idempotent. After it returns no
/// process or job can join the subtree; members are then ended by the caller
/// with `job_collect_members` until none remain.
pub fn job_kill_begin(id: JobId) -> Result<(), JobError> {
    if id == ROOT_JOB {
        return Err(JobError::Root);
    }
    let mut table = PROCESS_TABLE.lock();
    table.job_slot(id).ok_or(JobError::Stale)?;
    for index in 0..JOB_SLOTS {
        if table.jobs[index].in_use && table.job_contains(id.index, index as u32) {
            policy::invalidate_job(index);
            let newly_killing = {
                let slot = &mut table.jobs[index];
                if slot.state != JobState::Killing {
                    slot.state = JobState::Killing;
                    slot.kills = slot.kills.saturating_add(1);
                    slot.events_pending |= u64::from(rustos_user_abi::syscall::JOB_EVENT_KILLED);
                    slot.event_seq = slot.event_seq.saturating_add(1);
                    true
                } else {
                    false
                }
            };
            if newly_killing && index != 0 {
                table.killing_jobs = table.killing_jobs.saturating_add(1);
            }
        }
    }
    table.release_dead_jobs();
    drop(table);
    super::super::resource_wait::notify_resource(
        super::super::resource_wait::RES_PROCESS_SLOT
            | super::super::resource_wait::RES_JOB_PROCESS,
    );
    Ok(())
}

/// Writes the pids of live members of `id`'s subtree into `out` and returns how
/// many. Stale or released jobs have no members.
pub fn job_collect_members(id: JobId, out: &mut [u64]) -> usize {
    let mut table = PROCESS_TABLE.lock();
    let mut len = 0;
    if table.job_slot(id).is_some() {
        table.for_each_occupied_object(|object| {
            if len < out.len() && !object.exiting && table.job_contains(id.index, object.job.index) {
                out[len] = object.process_id;
                len += 1;
            }
        });
    }
    table.release_dead_jobs();
    len
}

/// The job `process_id` belongs to, while that process is live.
pub fn process_job(process_id: u64) -> Option<JobId> {
    if let Some(job) = super::identity::published_process_job_by_pid(process_id) {
        return Some(job);
    }
    let table = PROCESS_TABLE.lock();
    let index = table.find_pid_slot(process_id, |_| true)?;
    table.slots[index].object.as_deref().map(|object| object.job)
}

/// True when `process_id` lives in `id`'s subtree.
pub fn job_subtree_contains_process(id: JobId, process_id: u64) -> bool {
    let table = PROCESS_TABLE.lock();
    table.job_slot(id).is_some()
        && table
            .find_pid_slot(process_id, |_| true)
            .and_then(|index| table.slots[index].object.as_deref())
            .is_some_and(|object| table.job_contains(id.index, object.job.index))
}

/// True when `descendant` is `ancestor` or lies below it, and both are live
/// jobs of the generation named. A stale id on either side is false, so this
/// never distinguishes "recycled" from "not below".
pub fn job_is_within(ancestor: JobId, descendant: JobId) -> bool {
    let table = PROCESS_TABLE.lock();
    table.job_slot(ancestor).is_some()
        && table.job_slot(descendant).is_some()
        && table.job_contains(ancestor.index, descendant.index)
}




/// The first exact-sized kmem dimension is the boxed ProcessObject allocation.
/// Unreaped objects remain charged while their Box is still live; this is
/// independent from user data pages. Further kernel allocations (handle
/// tables, IPC endpoints, page tables, VMA nodes) need their own real
/// allocation/free custody before a *total* kmem.max_bytes claim is valid.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobKmemInfo {
    pub job: JobId,
    pub process_object_limit_bytes: u64,
    pub usage_process_object_bytes: u64,
    pub process_object_size: u64,
}

pub fn job_kmem_info(id: JobId) -> Result<JobKmemInfo, JobError> {
    let table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    let bytes = core::mem::size_of::<ProcessObject>() as u64;
    Ok(JobKmemInfo {
        job: id,
        process_object_limit_bytes: slot.kmem_process_limit_bytes,
        usage_process_object_bytes: table.subtree_objects(id.index).saturating_mul(bytes),
        process_object_size: bytes,
    })
}

/// Limit and usage, in bytes, of one hierarchical kernel-object class. The
/// counters are lock-free atomics owned by kernel-mm; the job table lock is
/// held only to prove the JobId is live.
pub fn job_kmem_class_info(id: JobId, class: kernel_mm::api::kmem_charge::Class)
    -> Result<(u64, u64), JobError>
{
    let table = PROCESS_TABLE.lock();
    table.job_slot(id).ok_or(JobError::Stale)?;
    let index = id.index as usize;
    Ok((
        kernel_mm::api::kmem_charge::limit(class, index),
        kernel_mm::api::kmem_charge::usage(class, index),
    ))
}

pub fn job_set_kmem_class_limit(
    id: JobId,
    class: kernel_mm::api::kmem_charge::Class,
    bytes: u64,
) -> Result<(u64, u64), JobError> {
    let table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    // Like memory.max, shrinking below usage only forbids the next charge.
    let index = id.index as usize;
    kernel_mm::api::kmem_charge::set_limit(class, index, bytes);
    Ok((bytes, kernel_mm::api::kmem_charge::usage(class, index)))
}

/// Limit and usage, in bytes, of the unified aggregate across all kmem classes.
pub fn job_kmem_total_info(id: JobId) -> Result<(u64, u64), JobError> {
    let table = PROCESS_TABLE.lock();
    table.job_slot(id).ok_or(JobError::Stale)?;
    let index = id.index as usize;
    Ok((
        kernel_mm::api::kmem_charge::total_limit(index),
        kernel_mm::api::kmem_charge::total_usage(index),
    ))
}

pub fn job_set_kmem_total_limit(id: JobId, bytes: u64) -> Result<(u64, u64), JobError> {
    let table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    let index = id.index as usize;
    kernel_mm::api::kmem_charge::set_total_limit(index, bytes);
    Ok((bytes, kernel_mm::api::kmem_charge::total_usage(index)))
}

/// Monotonic lifecycle and memory-pressure event snapshot for one Job.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JobEventsInfo {
    pub state: u32,
    pub events: u32,
    pub event_seq: u64,
    pub process_exits: u64,
    pub empty_events: u64,
    pub critical_exits: u64,
    pub high_crossings: u64,
    pub max_denials: u64,
}

fn job_events_info_locked(table: &ProcessTable, id: JobId) -> Result<JobEventsInfo, JobError> {
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    let idx = id.index as usize;
    let high_crossings = kernel_mm::api::charge::high_events(idx);
    let max_denials = kernel_mm::api::charge::max_events(idx);
    let mut events = slot.events_pending as u32;
    if high_crossings != 0 {
        events |= rustos_user_abi::syscall::JOB_EVENT_MEMORY_HIGH;
    }
    if max_denials != 0 {
        events |= rustos_user_abi::syscall::JOB_EVENT_MEMORY_MAX;
    }
    let event_seq = slot
        .event_seq
        .saturating_add(high_crossings)
        .saturating_add(max_denials);
    Ok(JobEventsInfo {
        state: match slot.state {
            JobState::Live => rustos_user_abi::syscall::JOB_STATE_LIVE,
            JobState::Killing => rustos_user_abi::syscall::JOB_STATE_KILLING,
        },
        events,
        event_seq,
        process_exits: slot.event_process_exits,
        empty_events: slot.event_empty,
        critical_exits: slot.event_critical_exits,
        high_crossings,
        max_denials,
    })
}

pub fn job_events_info(id: JobId) -> Result<JobEventsInfo, JobError> {
    let table = PROCESS_TABLE.lock();
    job_events_info_locked(&table, id)
}

/// Marks (or clears) a direct live member process as critical to `id`.
/// The root job cannot have a critical process.
pub fn job_set_critical(id: JobId, pid: u64, clear: bool) -> Result<(), JobError> {
    if id == ROOT_JOB {
        return Err(JobError::Root);
    }
    let mut table = PROCESS_TABLE.lock();
    let state = table.job_slot(id).ok_or(JobError::Stale)?.state;
    if state == JobState::Killing {
        return Err(JobError::Killing);
    }
    if clear {
        let slot = &mut table.jobs[id.index as usize];
        if pid == 0 || slot.critical_pid == pid {
            slot.critical_pid = 0;
        }
        return Ok(());
    }
    let member_ok = table
        .find_pid_slot(pid, |_| true)
        .and_then(|s| table.slots[s].object.as_deref())
        .is_some_and(|obj| !obj.exiting && obj.job == id);
    if !member_ok {
        return Err(JobError::Stale);
    }
    table.jobs[id.index as usize].critical_pid = pid;
    Ok(())
}

/// Called under `PROCESS_TABLE` when `pid` publishes its exit status. Records
/// lifecycle events up the ancestor chain and, if `pid` was marked critical to
/// `job`, transitions `job` and its descendants to `Killing`. Returns `true`
/// when callers should notify `RES_JOB_PROCESS` and drain killing members.
pub(super) fn job_on_process_exit_locked(table: &mut ProcessTable, job: JobId, pid: u64) -> bool {
    if table.job_slot(job).is_none() {
        return false;
    }
    let critical_hit = job != ROOT_JOB && table.jobs[job.index as usize].critical_pid == pid;
    if critical_hit {
        table.jobs[job.index as usize].critical_pid = 0;
        for index in 0..JOB_SLOTS {
            if table.jobs[index].in_use && table.job_contains(job.index, index as u32) {
                policy::invalidate_job(index);
                let newly_killing = {
                    let slot = &mut table.jobs[index];
                    let newly = if slot.state != JobState::Killing {
                        slot.state = JobState::Killing;
                        slot.kills = slot.kills.saturating_add(1);
                        true
                    } else {
                        false
                    };
                    slot.events_pending |= u64::from(rustos_user_abi::syscall::JOB_EVENT_KILLED);
                    slot.event_seq = slot.event_seq.saturating_add(1);
                    newly
                };
                if newly_killing && index != 0 {
                    table.killing_jobs = table.killing_jobs.saturating_add(1);
                }
            }
        }
    }
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        if !table.jobs[cursor as usize].in_use {
            break;
        }
        let became_empty = table.live_member_count(cursor, true) == 0;
        let slot = &mut table.jobs[cursor as usize];
        slot.event_process_exits = slot.event_process_exits.saturating_add(1);
        slot.events_pending |= u64::from(rustos_user_abi::syscall::JOB_EVENT_PROCESS_EXIT);
        if became_empty {
            slot.event_empty = slot.event_empty.saturating_add(1);
            slot.events_pending |= u64::from(rustos_user_abi::syscall::JOB_EVENT_JOB_EMPTY);
        }
        if critical_hit {
            slot.event_critical_exits = slot.event_critical_exits.saturating_add(1);
            slot.events_pending |= u64::from(rustos_user_abi::syscall::JOB_EVENT_CRITICAL_EXIT);
        }
        slot.event_seq = slot.event_seq.saturating_add(1);
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
    true
}

/// Collects up to `out.len()` live non-exiting PIDs belonging to any `Killing`
/// Job so critical-exit kills complete asynchronously outside `PROCESS_TABLE`.
pub fn job_drain_killing_pids(out: &mut [u64]) -> usize {
    let mut table = PROCESS_TABLE.lock();
    let mut count = 0usize;
    for slot in table.slots.iter() {
        if count >= out.len() {
            break;
        }
        let Some(object) = slot.object.as_deref() else { continue };
        if object.exiting {
            continue;
        }
        let jidx = object.job.index as usize;
        if table
            .jobs
            .get(jidx)
            .is_some_and(|j| j.in_use && j.state == JobState::Killing)
        {
            out[count] = object.process_id;
            count += 1;
        }
    }
    table.release_dead_jobs();
    count
}

/// Observes or waits up to `timeout_ms` for matching events on `id`.
pub fn job_wait_events(
    id: JobId,
    mask: u32,
    since_seq: u64,
    timeout_ms: u64,
) -> Result<JobEventsInfo, JobError> {
    let ready = |info: &JobEventsInfo| {
        (info.events & mask) != 0 && (since_seq == 0 || info.event_seq > since_seq)
    };
    let info = job_events_info(id)?;
    if timeout_ms == 0 || ready(&info) {
        return Ok(info);
    }
    let deadline = crate::arch::clock::monotonic_nanos()
        .saturating_add(timeout_ms.min(60_000).saturating_mul(1_000_000));
    loop {
        let epochs = super::super::resource_wait::snapshot_resource_epochs();
        let info = job_events_info(id)?;
        if ready(&info) {
            return Ok(info);
        }
        let now = crate::arch::clock::monotonic_nanos();
        if now >= deadline {
            return Ok(info);
        }
        let step_deadline = if (mask
            & (rustos_user_abi::syscall::JOB_EVENT_MEMORY_HIGH
                | rustos_user_abi::syscall::JOB_EVENT_MEMORY_MAX))
            != 0
        {
            // Fault-path charge updates are lock-free and do not wake waiters directly.
            deadline.min(now.saturating_add(10_000_000))
        } else {
            deadline
        };
        let _ = super::super::resource_wait::wait_for_resource_change(
            super::super::resource_wait::RES_JOB_PROCESS,
            &epochs,
            step_deadline,
        );
    }
}

pub fn job_set_kmem_process_limit(id: JobId, bytes: u64) -> Result<JobKmemInfo, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    // Matching memory.max behavior: shrinking below current usage does not
    // retroactively free an object. It only forbids the next publication.
    let object_size = core::mem::size_of::<ProcessObject>() as u64;
    let usage = table.subtree_objects(id.index).saturating_mul(object_size);
    table.jobs[id.index as usize].kmem_process_limit_bytes = bytes;
    Ok(JobKmemInfo {
        job: id,
        process_object_limit_bytes: bytes,
        usage_process_object_bytes: usage,
        process_object_size: object_size,
    })
}

/// Kernel-owned memory pressure policy. Memory.max keeps its existing
/// fault-path admission. Soft high emits a bounded counter and protected min
/// only affects the root supervisor's slow OOM victim policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobMemoryQos {
    pub high: u64,
    pub min: u64,
    pub effective_high: u64,
    pub high_events: u64,
    pub usage: u64,
}

pub fn job_memory_qos(id: JobId) -> Result<JobMemoryQos, JobError> {
    let table = PROCESS_TABLE.lock();
    table.job_slot(id).ok_or(JobError::Stale)?;
    Ok(JobMemoryQos {
        high: kernel_mm::api::charge::high(id.index as usize),
        min: kernel_mm::api::charge::minimum(id.index as usize),
        effective_high: kernel_mm::api::charge::effective_high(id.index as usize),
        high_events: kernel_mm::api::charge::high_events(id.index as usize),
        usage: kernel_mm::api::charge::usage(id.index as usize),
    })
}

/// Publish high/min atomically with respect to the Job tree. No memory
/// reclaim is performed while holding the table lock. Child minima are
/// admitted only into an explicit parent reserve, preventing double grants.
pub fn job_set_memory_qos(id: JobId, high: u64, min: u64) -> Result<JobMemoryQos, JobError> {
    let table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    if high != LIMIT_UNSET && min > high {
        return Err(JobError::Full);
    }
    let hard = kernel_mm::api::charge::limit(id.index as usize);
    if hard != LIMIT_UNSET && min > hard {
        return Err(JobError::Full);
    }
    if slot.parent != NO_PARENT && min != 0 {
        let parent_min = kernel_mm::api::charge::minimum(slot.parent as usize);
        let mut sibling_min = 0_u64;
        for (index, child) in table.jobs.iter().enumerate() {
            if child.in_use && child.parent == slot.parent && index != id.index as usize {
                sibling_min = sibling_min.saturating_add(kernel_mm::api::charge::minimum(index));
            }
        }
        if sibling_min.saturating_add(min) > parent_min {
            return Err(JobError::Full);
        }
    }
    let child_total = table.jobs.iter().enumerate()
        .filter(|(_, child)| child.in_use && child.parent == id.index)
        .fold(0u64, |sum, (index, _)| {
            sum.saturating_add(kernel_mm::api::charge::minimum(index))
        });
    if min < child_total {
        return Err(JobError::Full);
    }
    kernel_mm::api::charge::set_qos(id.index as usize, high, min);
    Ok(JobMemoryQos {
        high,
        min,
        effective_high: kernel_mm::api::charge::effective_high(id.index as usize),
        high_events: kernel_mm::api::charge::high_events(id.index as usize),
        usage: kernel_mm::api::charge::usage(id.index as usize),
    })
}


/// Kernel-retained rootd-crash recovery ledger. These records live inside the
/// exact same process-table lock as Job slots and process membership. Rootd
/// retains policy/rights while the kernel makes charge/refund idempotent.
pub(super) const SESSION_TOKEN_SLOTS: usize = 4096;
pub(super) const SESSION_OWNER_SLOTS: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SessionToken {
    owner_pid: u64,
    /// Kernel process-slot generation of the incarnation that charged this
    /// token. A reused PID is a different incarnation and cannot replay,
    /// adopt or collide with it.
    owner_generation: u32,
    token: u64,
    client_pid: u64,
    job: JobId,
}
impl SessionToken {
    pub(super) const EMPTY: Self = Self {
        owner_pid: 0,
        owner_generation: 0,
        token: 0,
        client_pid: 0,
        job: ROOT_JOB,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SessionOwner {
    pid: u64,
    /// Incarnation (process-slot generation) the watermark belongs to; zero
    /// only for a tombstone written by a release that never saw a charge.
    generation: u32,
    high_watermark: u64,
}
impl SessionOwner {
    pub(super) const EMPTY: Self = Self { pid: 0, generation: 0, high_watermark: 0 };
}

fn client_job_live_locked(table: &ProcessTable, pid: u64, job: JobId) -> bool {
    table
        .find_pid_slot(pid, |object| !object.exiting && object.job == job)
        .is_some()
}

fn session_charge_preflight(table: &ProcessTable, job: JobId) -> Result<(), JobError> {
    if table.job_slot(job).is_none() {
        return Err(JobError::Stale);
    }
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &table.jobs[cursor as usize];
        if slot.state != JobState::Live {
            return Err(JobError::Killing);
        }
        if slot.subtree_sessions == u64::MAX
            || (slot.session_limit != LIMIT_UNSET
                && slot.subtree_sessions >= slot.session_limit)
        {
            return Err(JobError::Full);
        }
        if slot.parent == NO_PARENT {
            return Ok(());
        }
        cursor = slot.parent;
    }
    Err(JobError::TooDeep)
}

fn session_refund_preflight(table: &ProcessTable, job: JobId) -> Result<(), JobError> {
    if table.job_slot(job).is_none() {
        return Err(JobError::Stale);
    }
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &table.jobs[cursor as usize];
        if slot.subtree_sessions == 0 {
            return Err(JobError::Stale);
        }
        if slot.parent == NO_PARENT {
            return Ok(());
        }
        cursor = slot.parent;
    }
    Err(JobError::TooDeep)
}

fn adjust_session_chain(table: &mut ProcessTable, job: JobId, charge: bool) {
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &mut table.jobs[cursor as usize];
        if charge {
            slot.subtree_sessions += 1;
        } else {
            slot.subtree_sessions -= 1;
        }
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
}

/// Exactly-one charge for (authenticated provider PID, provider-local
/// nonrepeating token). The kernel verifies the client PID/Job membership,
/// all ancestors and the provider's live process under one lock before
/// publishing any usage. Retries return the original charge without a second
/// increment even if rootd restarted and lost its user-space receipts.
pub fn job_charge_client_session_token(
    owner_pid: u64,
    token: u64,
    client_pid: u64,
    expected_job: JobId,
) -> Result<JobSessionInfo, JobError> {
    if owner_pid == 0 || token == 0 || client_pid == 0 {
        return Err(JobError::Stale);
    }
    let mut table = PROCESS_TABLE.lock();
    // The provider's kernel incarnation: its process-slot generation, which
    // advances every time the slot is reused, so a recycled PID is distinct.
    let owner_generation = table
        .find_pid_slot(owner_pid, |object| !object.exiting)
        .map(|index| table.slots[index].generation)
        .ok_or(JobError::Stale)?;
    let mut index = session_index::lock();
    if let Some(existing_idx) = index.find(&table.session_tokens, owner_pid, token) {
        let existing = table.session_tokens[existing_idx];
        if existing.owner_generation != owner_generation
            || existing.client_pid != client_pid
            || existing.job != expected_job
        {
            return Err(JobError::Stale);
        }
        return session_info_locked(&table, expected_job);
    }
    let owner_index = match table.session_owners.iter()
        .position(|entry| entry.pid == owner_pid)
    {
        Some(index) => index,
        None => table.session_owners.iter()
            .position(|entry| entry.pid == 0)
            .ok_or(JobError::Full)?,
    };
    let owner = table.session_owners[owner_index];
    // One ledger per PID: a new incarnation of a reused PID is refused until
    // the supervisor has drained the previous incarnation's tokens and
    // watermark (provider-exit reconciliation), so the two can never mix.
    if owner.pid == owner_pid && owner.generation != 0 && owner.generation != owner_generation {
        return Err(JobError::Stale);
    }
    if owner.pid == owner_pid && token <= owner.high_watermark {
        // Old refunded or canceled token, never reissued in this lifetime.
        return Err(JobError::Stale);
    }
    if !client_job_live_locked(&table, client_pid, expected_job) {
        return Err(JobError::Stale);
    }
    session_charge_preflight(&table, expected_job)?;
    let slot_index = index
        .alloc_empty(&table.session_tokens)
        .ok_or(JobError::Full)?;
    adjust_session_chain(&mut table, expected_job, true);
    table.session_tokens[slot_index] = SessionToken {
        owner_pid, owner_generation, token, client_pid, job: expected_job,
    };
    index.insert_allocated(slot_index, owner_pid, token);
    drop(index);
    table.session_owners[owner_index] = SessionOwner {
        pid: owner_pid, generation: owner_generation, high_watermark: token,
    };
    session_info_locked(&table, expected_job)
}

/// Exactly-once refund or cancellation. An unknown token is a tombstone: it
/// advances the original provider's watermark so a delayed old charge cannot
/// publish after a successful cancel ACK. A repeated release has no side
/// effects, even after the original Job was recycled.
pub fn job_release_client_session_token(
    owner_pid: u64,
    token: u64,
    expected_job: Option<JobId>,
) -> Result<Option<JobSessionInfo>, JobError> {
    if owner_pid == 0 || token == 0 {
        return Err(JobError::Stale);
    }
    let mut table = PROCESS_TABLE.lock();
    let owner_index = match table.session_owners.iter()
        .position(|entry| entry.pid == owner_pid)
    {
        Some(index) => index,
        None => table.session_owners.iter()
            .position(|entry| entry.pid == 0)
            .ok_or(JobError::Full)?,
    };
    let mut token_index = session_index::lock();
    if let Some(index) = token_index.find(&table.session_tokens, owner_pid, token) {
        let existing = table.session_tokens[index];
        if expected_job.is_some_and(|job| job != existing.job) {
            return Err(JobError::Stale);
        }
        session_refund_preflight(&table, existing.job)?;
        adjust_session_chain(&mut table, existing.job, false);
        table.session_tokens[index] = SessionToken::EMPTY;
        token_index.remove_cleared(&table.session_tokens, index, owner_pid, token);
        drop(token_index);
        let info = session_info_locked(&table, existing.job)?;
        table.release_dead_jobs();
        table.session_owners[owner_index] = SessionOwner {
            pid: owner_pid,
            generation: existing.owner_generation,
            high_watermark: table.session_owners[owner_index].high_watermark.max(token),
        };
        return Ok(Some(info));
    }
    drop(token_index);
    // If a caller claims a Job for an unknown token, do not accidentally
    // refund it; the cancellation receipt is jobless by construction.
    if expected_job.is_some() {
        // The previous release may have committed and lost copyout. Only
        // a token at or below this exact provider's watermark can be
        // acknowledged idempotently without uncharging any other Job.
        if table.session_owners[owner_index].pid == owner_pid
            && token <= table.session_owners[owner_index].high_watermark
        {
            return Ok(None);
        }
        return Err(JobError::Stale);
    }
    table.session_owners[owner_index] = SessionOwner {
        pid: owner_pid,
        generation: table.session_owners[owner_index].generation,
        high_watermark: table.session_owners[owner_index].high_watermark.max(token),
    };
    Ok(None)
}

/// Reclaim one exited provider or every provider after rootd's own crash.
/// This is slow recovery invoked only with the boot-root descriptor; it
/// atomically returns all surviving Job charges and resets old token epochs.
/// A new rootd must terminate/adopt the corresponding providers before
/// admitting fresh control IPC; draining is not permission to reuse old PIDs.
pub fn job_drain_client_session_tokens(owner_pid: Option<u64>) -> Result<u64, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let mut drained = 0_u64;
    // Every entry is a previously committed charge. Preflight aggregated
    // ancestry requirements before touching *any* Job counter. Checking
    // each token individually is insufficient if several share one Job.
    for index in 0..JOB_SLOTS {
        let job = &table.jobs[index];
        if !job.in_use {
            continue;
        }
        let required = table.session_tokens.iter().filter(|entry| {
            entry.owner_pid != 0
                && owner_pid.is_none_or(|pid| pid == entry.owner_pid)
                && table.job_slot(entry.job).is_some()
                && table.job_contains(index as u32, entry.job.index)
        }).count() as u64;
        if job.subtree_sessions < required {
            return Err(JobError::Stale);
        }
    }
    for entry in &table.session_tokens {
        if entry.owner_pid != 0 && owner_pid.is_none_or(|pid| pid == entry.owner_pid)
            && table.job_slot(entry.job).is_none()
        {
            return Err(JobError::Stale);
        }
    }
    for index in 0..table.session_tokens.len() {
        let entry = table.session_tokens[index];
        if entry.owner_pid != 0 && owner_pid.is_none_or(|pid| pid == entry.owner_pid) {
            adjust_session_chain(&mut table, entry.job, false);
            table.session_tokens[index] = SessionToken::EMPTY;
            drained += 1;
        }
    }
    for owner in &mut table.session_owners {
        if owner.pid != 0 && owner_pid.is_none_or(|pid| pid == owner.pid) {
            *owner = SessionOwner::EMPTY;
        }
    }
    session_index::lock().rebuild(&table.session_tokens);
    table.release_dead_jobs();
    Ok(drained)
}

/// Bounded, generation-aware job session-accounting snapshot. The page count
/// ledger is separate: a session token must never manufacture a mapped page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JobSessionInfo {
    pub job: JobId,
    pub limit: u64,
    pub effective_limit: u64,
    pub usage: u64,
}

fn session_info_locked(table: &ProcessTable, id: JobId) -> Result<JobSessionInfo, JobError> {
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    let mut effective = LIMIT_UNSET;
    let mut cursor = id.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let ancestor = &table.jobs[cursor as usize];
        effective = effective.min(ancestor.session_limit);
        if ancestor.parent == NO_PARENT {
            break;
        }
        cursor = ancestor.parent;
    }
    Ok(JobSessionInfo {
        job: id,
        limit: slot.session_limit,
        effective_limit: effective,
        usage: slot.subtree_sessions,
    })
}

/// Inspect a live job's session capacity, accounting and inherited ceiling.
pub fn job_session_info(id: JobId) -> Result<JobSessionInfo, JobError> {
    session_info_locked(&PROCESS_TABLE.lock(), id)
}

/// Update the soft-independent hard session ceiling for one job. Lowering it
/// refuses future sessions but does not destroy already admitted sessions.
pub fn job_set_session_limit(id: JobId, limit: u64) -> Result<JobSessionInfo, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let slot = table.job_slot(id).ok_or(JobError::Stale)?;
    if slot.state == JobState::Killing {
        return Err(JobError::Killing);
    }
    table.jobs[id.index as usize].session_limit = limit;
    session_info_locked(&table, id)
}

/// Charge one new session to the *actual* client's Job, not to sessiond.
/// Both process membership and admission are checked under the table lock,
/// closing a concurrent exit/reparent/recycled JobId race.
pub fn job_charge_client_session(
    client_pid: u64,
    expected_job: JobId,
) -> Result<JobSessionInfo, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let member = table
        .find_pid_slot(client_pid, |object| !object.exiting)
        .and_then(|index| table.slots[index].object.as_deref())
        .map(|object| object.job)
        .ok_or(JobError::Stale)?;
    if member != expected_job {
        return Err(JobError::Stale);
    }
    let job = table.job_slot(expected_job).ok_or(JobError::Stale)?;
    if job.state != JobState::Live {
        return Err(JobError::Killing);
    }
    let mut cursor = expected_job.index;
    // Preflight whole chain before incrementing any counter.
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &table.jobs[cursor as usize];
        if slot.state != JobState::Live {
            return Err(JobError::Killing);
        }
        if slot.subtree_sessions == u64::MAX
            || (slot.session_limit != LIMIT_UNSET
                && slot.subtree_sessions >= slot.session_limit)
        {
            return Err(JobError::Full);
        }
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
    let mut cursor = expected_job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &mut table.jobs[cursor as usize];
        slot.subtree_sessions += 1;
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
    session_info_locked(&table, expected_job)
}

/// Exactly one supervisor-owned session token has been retired. Callers must
/// retain the original JobId generation until release; the Job slot cannot be
/// recycled while its session counter is nonzero.
pub fn job_release_client_session(job: JobId) -> Result<JobSessionInfo, JobError> {
    let mut table = PROCESS_TABLE.lock();
    let slot = table.job_slot(job).ok_or(JobError::Stale)?;
    if slot.subtree_sessions == 0 {
        return Err(JobError::Stale);
    }
    // Never permit partial subtraction if an ancestor ledger is corrupt.
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &table.jobs[cursor as usize];
        if slot.subtree_sessions == 0 {
            return Err(JobError::Stale);
        }
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
    let mut cursor = job.index;
    for _ in 0..=usize::from(JOB_MAX_DEPTH) {
        let slot = &mut table.jobs[cursor as usize];
        slot.subtree_sessions -= 1;
        if slot.parent == NO_PARENT {
            break;
        }
        cursor = slot.parent;
    }
    // A killing job is eligible for recycling once the last exact charge
    // and all its members/pages have drained.
    let info = session_info_locked(&table, job)?;
    if table.jobs[job.index as usize].state == JobState::Killing {
        table.release_dead_jobs();
    }
    Ok(info)
}

#[cfg(test)]
pub(super) fn reset_policy_for_tests() { policy::reset_for_tests(); }

#[cfg(test)]
mod tests;
