//! Wait-set registry storage and indexes, serialized by the broker lock.
use super::*;

pub(super) const WAITSET_NO_SLOT: u32 = u32::MAX;
const WAITSET_INDEX_BUCKETS: usize = 256;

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
    next_free: alloc::vec::Vec<u32>,
    pub(super) object_heads: [u32; WAITSET_INDEX_BUCKETS],
    object_prev: alloc::vec::Vec<u32>,
    pub(super) object_next: alloc::vec::Vec<u32>,
    pub(super) task_heads: [u32; WAITSET_INDEX_BUCKETS],
    task_prev: alloc::vec::Vec<u32>,
    pub(super) task_next: alloc::vec::Vec<u32>,
}

impl WaiterTable {
    pub(super) fn boxed() -> alloc::boxed::Box<Self> {
        alloc::boxed::Box::new(Self {
            slots: alloc::vec::Vec::new(),
            active_count: 0,
            free_head: WAITSET_NO_SLOT,
            next_free: alloc::vec::Vec::new(),
            object_heads: [WAITSET_NO_SLOT; WAITSET_INDEX_BUCKETS],
            object_prev: alloc::vec::Vec::new(),
            object_next: alloc::vec::Vec::new(),
            task_heads: [WAITSET_NO_SLOT; WAITSET_INDEX_BUCKETS],
            task_prev: alloc::vec::Vec::new(),
            task_next: alloc::vec::Vec::new(),
        })
    }

    pub(super) fn free_count(&self) -> usize {
        self.slots.len() - self.active_count
    }

    pub(super) fn try_reserve_slots(&mut self, additional: usize) -> Result<(), i64> {
        if additional == 0 {
            return Ok(());
        }
        let Some(new_total) = self.slots.len().checked_add(additional) else {
            return Err(LINUX_ENOMEM);
        };
        if u32::try_from(new_total).is_err() || new_total >= WAITSET_NO_SLOT as usize {
            return Err(LINUX_ENOMEM);
        }
        self.slots
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        self.next_free
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        self.object_prev
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        self.object_next
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        self.task_prev
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        self.task_next
            .try_reserve(additional)
            .map_err(|_| LINUX_ENOMEM)?;
        Ok(())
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

    pub(super) fn install(&mut self, waiter: WaitSetWaiter) {
        let idx = if self.free_head != WAITSET_NO_SLOT {
            let idx = self.free_head as usize;
            self.free_head = self.next_free[idx];
            self.next_free[idx] = WAITSET_NO_SLOT;
            idx
        } else {
            let idx = self.slots.len();
            self.slots.push(None);
            self.next_free.push(WAITSET_NO_SLOT);
            self.object_prev.push(WAITSET_NO_SLOT);
            self.object_next.push(WAITSET_NO_SLOT);
            self.task_prev.push(WAITSET_NO_SLOT);
            self.task_next.push(WAITSET_NO_SLOT);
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
        // ORDERING: publish occupancy only after linking the slot by task.
        TASK_WAITER_COUNTS[tb].fetch_add(1, Ordering::Release);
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
        for idx in 0..self.slots.len() {
            if self.slots[idx].is_some_and(|waiter| waiter.process_id == process_id) {
                self.remove_slot(idx);
            }
        }
    }
    pub(super) fn matches(
        &self,
        task_id: u64,
        process_id: u64,
        observations: &[ProviderObservation],
    ) -> bool {
        let mut matched = 0usize;
        let mut cur = self.task_heads[task_bucket(task_id)];
        while cur != WAITSET_NO_SLOT {
            let idx = cur as usize;
            if let Some(waiter) = self.slots[idx] {
                if matches_owner(waiter, task_id, process_id) {
                    if !observations.contains(&waiter.observation) {
                        return false;
                    }
                    matched += 1;
                }
            }
            cur = self.task_next[idx];
        }
        if matched != observations.len() {
            return false;
        }
        // `contains` plus equal lengths does not distinguish [A, A] from
        // [A, B]. Compare multiplicities, without allocating under the lock.
        for (i, observation) in observations.iter().enumerate() {
            if observations[..i].contains(observation) {
                continue;
            }
            let expected = observations
                .iter()
                .filter(|item| *item == observation)
                .count();
            let mut actual = 0;
            let mut cur = self.task_heads[task_bucket(task_id)];
            while cur != WAITSET_NO_SLOT {
                let idx = cur as usize;
                if self.slots[idx].is_some_and(|waiter| {
                    matches_owner(waiter, task_id, process_id)
                        && waiter.observation == *observation
                }) {
                    actual += 1;
                }
                cur = self.task_next[idx];
            }
            if actual != expected {
                return false;
            }
        }
        true
    }

    pub(super) fn take_matching_batch(
        &mut self,
        provider: u16,
        object_id: Option<u64>,
        generation: Option<u64>,
        batch: &mut [u64],
    ) -> (usize, bool) {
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
    ) -> Result<(), i64> {
        let existing = self.count_for_task(task_id);
        let free = self.free_count();
        let needed = observations
            .len()
            .saturating_sub(free.saturating_add(existing));
        self.try_reserve_slots(needed)?;
        // Replacement is one bounded transaction: storage is reserved first, the
        // prior set is removed, then the complete new set is installed without any
        // fallible step mid-update.
        self.remove_for_task(task_id);
        for observation in observations.iter().copied() {
            self.install(WaitSetWaiter {
                task_id,
                process_id,
                observation,
            });
        }
        Ok(())
    }
}

fn matches_owner(waiter: WaitSetWaiter, task_id: u64, process_id: u64) -> bool {
    waiter.task_id == task_id && waiter.process_id == process_id
}

pub(super) fn generation_advances(observed: u64, published: u64) -> bool {
    observed != 0 && published > observed
}
