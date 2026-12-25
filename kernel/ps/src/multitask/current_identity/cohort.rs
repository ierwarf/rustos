//! Exact binding custody and one release point for multi-slot cold publication.
//! No owner leaf spans callbacks, queues, allocation, hardware or destruction.
use super::{execution, with_writer};
use crate::multitask::task_table;
use alloc::vec::Vec;
use super::cohort_word;
#[cfg(test)]
use super::cohort_word::{COMPLETE, COOKIE_ROOT_BITS, COOKIE_ROOT_MASK};
use core::sync::atomic::{AtomicU64, Ordering};

#[inline]
fn batch_word(slot: usize) -> &'static AtomicU64 {
    &task_table::get(slot).cohort_batch
}

#[inline]
fn try_member_word(slot: usize) -> Option<&'static AtomicU64> {
    task_table::try_get(slot).map(|task| &task.cohort_member)
}

pub(in crate::multitask) struct Cohort {
    root: usize,
    epoch: u64,
    cookie: u64,
    pins: Vec<Option<execution::BindingPin>>,
    effects: bool,
    activation: bool,
    job_control: bool,
    live: bool,
}
/// Busy for mutation/lifetime, including the brief complete-but-not-unsealed phase.
pub(in crate::multitask) fn busy(slot: usize) -> bool {
    try_member_word(slot)
        .is_some_and(|word| word.load(Ordering::Acquire) != 0)
}
pub(super) fn check_unowned_gate(slot: usize, gate: super::LifecycleGate) {
    assert!(
        !matches!(gate, super::LifecycleGate::Suspended | super::LifecycleGate::JobStopped) || !busy(slot),
        "lifecycle command lacks cold cohort authority"
    );
}

pub(super) fn admission_ready(slot: usize) -> bool {
    let Some(member) = try_member_word(slot) else {
        return false;
    };
    cohort_word::admissible(member.load(Ordering::Acquire), |root| {
        task_table::try_get(root).map(|task| &task.cohort_batch)
    })
}
impl Cohort {
    pub(in crate::multitask) fn begin(members: &[(usize, u64)]) -> Option<Self> {
        Self::begin_kind(members, false)
    }
    fn begin_kind(members: &[(usize, u64)], activation: bool) -> Option<Self> {
        let &(root, _) = members.first()?;
        if task_table::try_get(root).is_none() || (root as u64 + 1) > cohort_word::COOKIE_ROOT_MASK {
            return None;
        }
        for (i, &(slot, _)) in members.iter().enumerate() {
            if task_table::try_get(slot).is_none() || members[..i].iter().any(|&(old, _)| old == slot) {
                return None;
            }
        }
        let epoch = cohort_word::begin(batch_word(root))?;
        let cookie = cohort_word::cookie(epoch, root);
        let mut owner = Self {
            root,
            epoch,
            cookie,
            pins: Vec::with_capacity(members.len()),
            effects: false,
            activation,
            job_control: false,
            live: true,
        };
        for &(slot, id) in members {
            let pin = with_writer(slot, |writer| {
                if busy(slot)
                    || writer.kernel_executors != 0
                    || writer.exec_intent.is_some()
                    || writer.lifecycle.retired
                    || (activation && !writer.lifecycle.suspended)
                    || writer.identity.and_then(|identity| identity.task_id) != Some(id)
                {
                    return None;
                }
                let pin = execution::pin_binding(slot, writer, id)?;
                cohort_word::seal(&task_table::get(slot).cohort_member, cookie);
                Some(pin)
            })??;
            owner.pins.push(Some(pin));
        }
        Some(owner)
    }
    pub(in crate::multitask) fn begin_activation(members: &[(usize, u64)]) -> Option<Self> {
        Self::begin_kind(members, true)
    }
    pub(in crate::multitask) fn begin_job_control(members: &[(usize, u64)]) -> Option<Self> {
        let mut owner = Self::begin_kind(members, false)?;
        owner.job_control = true;
        Some(owner)
    }
    pub(in crate::multitask) fn owns_affinity(&self, slot: usize, id: u64) -> bool {
        !self.activation && !self.job_control && self.owns_member(slot, id)
    }
    pub(in crate::multitask) fn owns_job_control(&self, slot: usize, id: u64) -> bool {
        self.job_control && !self.activation && self.owns_member(slot, id)
    }
    /// True while a job-control `Cohort` holds its initial pin, even before
    /// irreversible publication effects (`begin_effects`) start.
    pub(in crate::multitask) fn owns_pinned_job_control(&self, slot: usize, id: u64) -> bool {
        self.live
            && self.job_control
            && !self.activation
            && try_member_word(slot)
                .is_some_and(|word| word.load(Ordering::Acquire) == self.cookie)
            && batch_word(self.root).load(Ordering::Acquire)
                == cohort_word::phase(self.epoch, cohort_word::PENDING)
            && self.pins
                .iter()
                .flatten()
                .any(|pin| pin.slot() == slot && pin.id() == id)
    }
    /// The captured original binding survives terminal close; never resurrect it.
    pub(in crate::multitask) fn set_job_stopped(&self, slot: usize, id: u64, stopped: bool) -> Option<bool> {
        self.set_gate(slot, id, stopped, |lifecycle| &mut lifecycle.job_stopped)
    }
    /// Same custody rules as `set_job_stopped`, for the Windows suspend gate.
    pub(in crate::multitask) fn set_suspended(&self, slot: usize, id: u64, suspended: bool) -> Option<bool> {
        self.set_gate(slot, id, suspended, |lifecycle| &mut lifecycle.suspended)
    }
    fn set_gate(
        &self,
        slot: usize,
        id: u64,
        want: bool,
        gate: impl FnOnce(&mut super::DispatchLifecycle) -> &mut bool,
    ) -> Option<bool> {
        with_writer(slot, |writer| {
            if !self.owns_job_control(slot, id) || writer.bound_task_id != Some(id) {
                return None;
            }
            if writer.lifecycle.retired { return Some(false); }
            if writer.identity.and_then(|identity| identity.task_id) != Some(id) {
                return None;
            }
            let flag = gate(&mut writer.lifecycle);
            let changed = *flag != want;
            *flag = want;
            super::commit_writer(slot, writer);
            Some(changed)
        })?
    }
    pub(in crate::multitask) fn unsuspend(&self, slot: usize, id: u64) -> bool {
        with_writer(slot, |writer| {
            if !self.activation
                || !self.owns_member(slot, id)
                || writer.bound_task_id != Some(id)
                || !writer.lifecycle.suspended
            {
                return false;
            }
            // A concurrent terminal stop may hide metadata, but the captured
            // binding stays pinned. It must never be reawakened by activation.
            if writer.lifecycle.retired {
                return true;
            }
            if writer.identity.and_then(|identity| identity.task_id) != Some(id) {
                return false;
            }
            writer.lifecycle.suspended = false;
            super::commit_writer(slot, writer);
            true
        })
        .unwrap_or(false)
    }

    pub(in crate::multitask) fn owns_member(&self, slot: usize, id: u64) -> bool {
        self.live
            && self.effects
            && try_member_word(slot)
                .is_some_and(|word| word.load(Ordering::Acquire) == self.cookie)
            && batch_word(self.root).load(Ordering::Acquire) == cohort_word::phase(self.epoch, cohort_word::PENDING)
            && self.pins
                .iter()
                .flatten()
                .any(|pin| pin.slot() == slot && pin.id() == id)
    }

    /// All refusal/preflight precedes this irreversible publication boundary.
    pub(in crate::multitask) fn begin_effects(&mut self) {
        self.effects = true;
    }
    pub(in crate::multitask) fn complete(mut self) {
        self.publish_admission();
        self.unseal();
    }
    /// Pure atomic release; may join a higher-ranked process publication leaf.
    pub(in crate::multitask) fn publish_admission(&mut self) {
        assert!(self.effects, "cohort completed without owned publication");
        cohort_word::publish(batch_word(self.root), self.epoch);
    }
    pub(in crate::multitask) fn finish_published(mut self) {
        assert_eq!(
            batch_word(self.root).load(Ordering::Acquire),
            cohort_word::phase(self.epoch, cohort_word::COMPLETE)
        );
        self.unseal();
    }
    fn unseal(&mut self) {
        for pin in self.pins.iter_mut() {
            let Some(pin) = pin.take() else {
                panic!("current_identity::cohort: cohort lost binding pin (cookie={:#x})", self.cookie);
            };
            let slot = pin.slot();
            if with_writer(slot, |_| {
                cohort_word::unseal(&task_table::get(slot).cohort_member, self.cookie);
            })
            .is_none()
            {
                panic!("current_identity::cohort: cohort lost slot {slot}");
            }
            drop(pin); // outside Identity51; last release may notify reaper
        }
        // The single release point of the batch: after every member is unsealed.
        cohort_word::release(batch_word(self.root), self.epoch);
        self.live = false;
    }
}
impl Drop for Cohort {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        if !self.effects {
            self.unseal();
            return;
        }
        cohort_word::poison(batch_word(self.root), self.epoch);
        for pin in self.pins.iter_mut() {
            core::mem::forget(pin.take());
        }
        // Quarantine exact UID refs and member words. Partial effects cannot reopen.
    }
}
#[cfg(test)]
mod tests;
