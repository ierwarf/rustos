//! Wait-set registry storage and indexes, serialized by the broker lock.
use super::*;

pub(super) const WAITSET_NO_SLOT: u32 = u32::MAX;
const WAITSET_INDEX_BUCKETS: usize = 256;

/// Admit sixteen threads each arming the maximum poll/epoll set, including
/// epoll's own control observation. This is an observation count, not a task
/// count: smaller waits can use the rest of the same system-wide pool.
pub(super) const WAITSET_SLAB_CAPACITY: usize = 16 * WAITSET_MAX_OBSERVATIONS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct WaitSetArm {
    anchor: u32,
    nonce: u64,
    task_id: u64,
    process_id: u64,
}

pub(super) static TASK_WAITER_COUNTS: [AtomicUsize; WAITSET_INDEX_BUCKETS] =
    [const { AtomicUsize::new(0) }; WAITSET_INDEX_BUCKETS];

pub(super) fn object_bucket(provider: u16, object_id: u64) -> usize {
    let mixed = object_id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (u64::from(provider) << 48);
    ((mixed ^ (mixed >> 24) ^ (mixed >> 48)) as usize) & (WAITSET_INDEX_BUCKETS - 1)
}

pub(super) fn task_bucket(task_id: u64) -> usize {
    let mixed = task_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed ^ (mixed >> 24) ^ (mixed >> 48)) as usize) & (WAITSET_INDEX_BUCKETS - 1)
}

pub(super) struct WaiterTable {
    pub(super) slots: alloc::vec::Vec<Option<WaitSetWaiter>>,
    pub(super) active_count: usize,
    free_head: u32,
    last_arm_nonce: u64,
    next_free: alloc::vec::Vec<u32>,
    pub(super) object_heads: [u32; WAITSET_INDEX_BUCKETS],
    object_prev: alloc::vec::Vec<u32>,
    pub(super) object_next: alloc::vec::Vec<u32>,
    pub(super) task_heads: [u32; WAITSET_INDEX_BUCKETS],
    task_prev: alloc::vec::Vec<u32>,
    pub(super) task_next: alloc::vec::Vec<u32>,
    proc_heads: [u32; WAITSET_INDEX_BUCKETS],
    proc_prev: alloc::vec::Vec<u32>,
    proc_next: alloc::vec::Vec<u32>,
}

impl WaiterTable {
    pub(super) fn boxed() -> alloc::boxed::Box<Self> {
        // The lazy-static constructor runs before publishing the registry
        // lock. No reserve, allocation, or frees happen in the raw lock.
        let capacity = WAITSET_SLAB_CAPACITY;
        alloc::boxed::Box::new(Self {
            slots: alloc::vec::Vec::with_capacity(capacity),
            active_count: 0,
            free_head: WAITSET_NO_SLOT,
            last_arm_nonce: 0,
            next_free: alloc::vec::Vec::with_capacity(capacity),
            object_heads: [WAITSET_NO_SLOT; WAITSET_INDEX_BUCKETS],
            object_prev: alloc::vec::Vec::with_capacity(capacity),
            object_next: alloc::vec::Vec::with_capacity(capacity),
            task_heads: [WAITSET_NO_SLOT; WAITSET_INDEX_BUCKETS],
            task_prev: alloc::vec::Vec::with_capacity(capacity),
            task_next: alloc::vec::Vec::with_capacity(capacity),
            proc_heads: [WAITSET_NO_SLOT; WAITSET_INDEX_BUCKETS],
            proc_prev: alloc::vec::Vec::with_capacity(capacity),
            proc_next: alloc::vec::Vec::with_capacity(capacity),
        })
    }

    pub(super) fn count_for_task(&self, task_id: u64) -> usize {
        let mut count = 0;
        let mut cur = self.task_heads[task_bucket(task_id)];
        while cur != WAITSET_NO_SLOT {
            let idx = cur as usize;
            if let Some(waiter) = self.slots[idx]
                && waiter.task_id == task_id
            {
                count += 1;
            }
            cur = self.task_next[idx];
        }
        count
    }

    fn install(&mut self, waiter: WaitSetWaiter) -> u32 {
        let idx = if self.free_head != WAITSET_NO_SLOT {
            let idx = self.free_head as usize;
            self.free_head = self.next_free[idx];
            self.next_free[idx] = WAITSET_NO_SLOT;
            idx
        } else {
            let idx = self.slots.len();
            assert!(idx < WAITSET_SLAB_CAPACITY, "arm preflight owns every slot");
            self.slots.push(None);
            self.next_free.push(WAITSET_NO_SLOT);
            self.object_prev.push(WAITSET_NO_SLOT);
            self.object_next.push(WAITSET_NO_SLOT);
            self.task_prev.push(WAITSET_NO_SLOT);
            self.task_next.push(WAITSET_NO_SLOT);
            self.proc_prev.push(WAITSET_NO_SLOT);
            self.proc_next.push(WAITSET_NO_SLOT);
            idx
        };
        debug_assert!(self.slots[idx].is_none());
        self.slots[idx] = Some(waiter);
        self.active_count += 1;
        if waiter.observation.provider == WAITSET_PROVIDER_KERNEL {
            KERNEL_OBSERVERS.fetch_add(1, Ordering::Relaxed);
        }

        let ob = object_bucket(waiter.observation.provider, waiter.observation.object_id);
        let old_ob = self.object_heads[ob];
        self.object_prev[idx] = WAITSET_NO_SLOT;
        self.object_next[idx] = old_ob;
        if old_ob != WAITSET_NO_SLOT {
            self.object_prev[old_ob as usize] = idx as u32;
        }
        self.object_heads[ob] = idx as u32;

        let tb = task_bucket(waiter.task_id);
        let old_tb = self.task_heads[tb];
        self.task_prev[idx] = WAITSET_NO_SLOT;
        self.task_next[idx] = old_tb;
        if old_tb != WAITSET_NO_SLOT {
            self.task_prev[old_tb as usize] = idx as u32;
        }
        self.task_heads[tb] = idx as u32;

        let pb = task_bucket(waiter.process_id);
        let old_pb = self.proc_heads[pb];
        self.proc_prev[idx] = WAITSET_NO_SLOT;
        self.proc_next[idx] = old_pb;
        if old_pb != WAITSET_NO_SLOT {
            self.proc_prev[old_pb as usize] = idx as u32;
        }
        self.proc_heads[pb] = idx as u32;
        // ORDERING: publish occupancy only after linking the slot by task.
        TASK_WAITER_COUNTS[tb].fetch_add(1, Ordering::Release);
        idx as u32
    }

    pub(super) fn remove_slot(&mut self, idx: usize) {
        let Some(waiter) = self.slots[idx].take() else {
            return;
        };
        self.active_count -= 1;
        if waiter.observation.provider == WAITSET_PROVIDER_KERNEL {
            KERNEL_OBSERVERS.fetch_sub(1, Ordering::Relaxed);
        }

        let ob = object_bucket(waiter.observation.provider, waiter.observation.object_id);
        let op = self.object_prev[idx];
        let on = self.object_next[idx];
        if op != WAITSET_NO_SLOT {
            self.object_next[op as usize] = on;
        } else {
            self.object_heads[ob] = on;
        }
        if on != WAITSET_NO_SLOT {
            self.object_prev[on as usize] = op;
        }
        self.object_prev[idx] = WAITSET_NO_SLOT;
        self.object_next[idx] = WAITSET_NO_SLOT;

        let tb = task_bucket(waiter.task_id);
        let tp = self.task_prev[idx];
        let tn = self.task_next[idx];
        if tp != WAITSET_NO_SLOT {
            self.task_next[tp as usize] = tn;
        } else {
            self.task_heads[tb] = tn;
        }
        if tn != WAITSET_NO_SLOT {
            self.task_prev[tn as usize] = tp;
        }
        self.task_prev[idx] = WAITSET_NO_SLOT;
        self.task_next[idx] = WAITSET_NO_SLOT;

        let pb = task_bucket(waiter.process_id);
        let pp = self.proc_prev[idx];
        let pn = self.proc_next[idx];
        if pp != WAITSET_NO_SLOT {
            self.proc_next[pp as usize] = pn;
        } else {
            self.proc_heads[pb] = pn;
        }
        if pn != WAITSET_NO_SLOT {
            self.proc_prev[pn as usize] = pp;
        }
        self.proc_prev[idx] = WAITSET_NO_SLOT;
        self.proc_next[idx] = WAITSET_NO_SLOT;
        // ORDERING: publish reduced occupancy after removing the task link.
        TASK_WAITER_COUNTS[tb].fetch_sub(1, Ordering::Release);

        self.next_free[idx] = self.free_head;
        self.free_head = idx as u32;
    }

    pub(super) fn remove_for_task(&mut self, task_id: u64) -> usize {
        let mut removed = 0;
        let mut cur = self.task_heads[task_bucket(task_id)];
        while cur != WAITSET_NO_SLOT {
            let idx = cur as usize;
            let next = self.task_next[idx];
            if self.slots[idx].is_some_and(|waiter| waiter.task_id == task_id) {
                self.remove_slot(idx);
                removed += 1;
            }
            cur = next;
        }
        removed
    }

    pub(super) fn remove_for_process(&mut self, process_id: u64) {
        if self.active_count == 0 {
            return;
        }
        let mut cur = self.proc_heads[task_bucket(process_id)];
        while cur != WAITSET_NO_SLOT {
            let idx = cur as usize;
            let next = self.proc_next[idx];
            if self.slots[idx].is_some_and(|waiter| waiter.process_id == process_id) {
                self.remove_slot(idx);
            }
            cur = next;
        }
    }
    /// Whole-arm identity. Every removal route retires all observations
    /// owned by this task/process in one lock section. The anchor therefore
    /// witnesses the entire arm; its nonce prevents ABA on slot reuse.
    pub(super) fn arm_is_live(&self, arm: WaitSetArm) -> bool {
        self.slots.get(arm.anchor as usize).copied().flatten()
            .is_some_and(|waiter| {
                waiter.arm_nonce == arm.nonce && matches_owner(waiter, arm.task_id, arm.process_id)
            })
    }

    /// Older single-observation callers do not hold the registration receipt.
    /// Compare the exact registration order, including duplicates. Install
    /// pushes at the bucket head, so the owned rows are in reverse order.
    pub(super) fn matches(
        &self,
        task_id: u64,
        process_id: u64,
        observations: &[ProviderObservation],
    ) -> bool {
        let mut expected = observations.iter().rev();
        let mut cur = self.task_heads[task_bucket(task_id)];
        while cur != WAITSET_NO_SLOT {
            let idx = cur as usize;
            if let Some(waiter) = self.slots[idx]
                && matches_owner(waiter, task_id, process_id)
                && expected.next() != Some(&waiter.observation)
            {
                return false;
            }
            cur = self.task_next[idx];
        }
        expected.next().is_none()
    }

    pub(super) fn take_matching_batch(
        &mut self,
        provider: u16,
        object_id: Option<u64>,
        generation: Option<u64>,
        batch: &mut [u64],
    ) -> (usize, bool) {
        if self.active_count == 0 {
            return (0, false);
        }
        let mut count = 0;
        let mut has_more = false;
        if let Some(object) = object_id {
            let mut cur = self.object_heads[object_bucket(provider, object)];
            while cur != WAITSET_NO_SLOT {
                let idx = cur as usize;
                let next = self.object_next[idx];
                if let Some(waiter) = self.slots[idx] {
                    let observation = waiter.observation;
                    if observation.provider == provider
                        && observation.object_id == object
                        && generation
                            .is_none_or(|value| generation_advances(observation.generation, value))
                        && !batch[..count].contains(&waiter.task_id)
                    {
                        if count == batch.len() {
                            has_more = true;
                            break;
                        }
                        batch[count] = waiter.task_id;
                        count += 1;
                    }
                }
                cur = next;
            }
        } else {
            for waiter in self.slots.iter().flatten() {
                let observation = waiter.observation;
                if observation.provider == provider
                    && generation
                        .is_none_or(|value| generation_advances(observation.generation, value))
                    && !batch[..count].contains(&waiter.task_id)
                {
                    if count == batch.len() {
                        has_more = true;
                        break;
                    }
                    batch[count] = waiter.task_id;
                    count += 1;
                }
            }
        }
        for &task_id in &batch[..count] {
            self.remove_for_task(task_id);
        }
        (count, has_more)
    }

    pub(super) fn replace(
        &mut self,
        task_id: u64,
        process_id: u64,
        observations: &[ProviderObservation],
    ) -> Result<WaitSetArm, i64> {
        debug_assert!(!observations.is_empty());
        let available = WAITSET_SLAB_CAPACITY - self.active_count;
        if observations.len() > available
            && observations.len() - available > self.count_for_task(task_id)
        {
            return Err(LINUX_EBUSY);
        }
        let nonce = self.last_arm_nonce.checked_add(1).ok_or(LINUX_EOVERFLOW)?;
        self.last_arm_nonce = nonce;
        // Replacement is one bounded transaction. Capacity and identity are
        // known before the old arm is removed; installing new rows cannot
        // allocate or otherwise fail under the lock.
        self.remove_for_task(task_id);
        let mut anchor = WAITSET_NO_SLOT;
        for observation in observations.iter().copied() {
            anchor = self.install(WaitSetWaiter {
                task_id,
                process_id,
                observation,
                arm_nonce: nonce,
            });
        }
        Ok(WaitSetArm { anchor, nonce, task_id, process_id })
    }
}

fn matches_owner(waiter: WaitSetWaiter, task_id: u64, process_id: u64) -> bool {
    waiter.task_id == task_id && waiter.process_id == process_id
}

pub(super) fn generation_advances(observed: u64, published: u64) -> bool {
    observed != 0 && published > observed
}
