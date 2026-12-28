//! Owner: one-shot BSP/AP scheduler image, exact lifecycle and initial bank producers.
//! Boundary: boot mechanism only; not a runtime directory, policy or hardware ACK.
//! Lifecycle: Vacant -> Building -> Ready; abandonment poisons, never restarts boot.
//! Concurrency: BSP non-Send custody, unique per-CPU publication before bank effects.
//! Failure: partial images/pins remain quarantined; no implicit teardown or retry.
//! Forbidden: no global scheduler guard, live reset, generation alias or ready prefix.
//! Evidence: bounded native authority witnesses and compiler/source routing; no target proof.
use super::{ROOT_TASK_SLOT, runqueue};
mod image_phase;
mod initial_tasks;
use core::{cell::Cell, marker::PhantomData, sync::atomic::Ordering};
use image_phase::{BUILDING, CPU_POISON, EFFECTS, ENTERING, PUBLISHED, PUBLISHING, READY, RESERVED};
#[cfg(test)]
use image_phase::POISON;
use kernel_hal::api::cpu::{self, CpuLifecycleState};
const CAP: usize = nucleus_core::util::lockdep::MAX_TRACKED_CPUS;
type ImageCell = image_phase::ImageCell<CAP>;
impl ImageCell {
    fn claim(&self, generations: &[u64]) -> Option<ImageKey<'_>> {
        if !self.admit_image(generations) {
            return None;
        }
        Some(ImageKey {
            cell: self,
            live: true,
            affinity: PhantomData,
        })
    }
    fn entry(&self, cpu: usize, generation: u64) -> Option<Entry<'_>> {
        if !self.admit_entry(cpu, generation) {
            return None;
        }
        Some(Entry {
            image: self,
            cpu,
            generation,
            live: true,
            affinity: PhantomData,
        })
    }
}
static IMAGE: ImageCell = ImageCell::new();
pub(in crate::multitask) struct ImageKey<'a> {
    cell: &'a ImageCell,
    live: bool,
    affinity: PhantomData<*mut ()>,
}
impl<'a> ImageKey<'a> {
    fn cpu(&self, cpu: usize, id: u64) -> Option<InitialCpu<'_>> {
        let slot = if cpu == 0 { ROOT_TASK_SLOT } else { cpu };
        let generation = self.cell.reserve_cpu(cpu, slot, id)?;
        Some(InitialCpu {
            image: self.cell,
            cpu,
            generation,
            slot,
            id,
            live: Cell::new(true),
            affinity: PhantomData,
        })
    }
    fn hardware(&self) -> HardwareScope<'_> {
        HardwareScope {
            image: self.cell,
            cpu: 0,
            phase: PUBLISHED,
        }
    }
    fn seal(&mut self) -> Option<ReadyImage<'_>> {
        if !self.cell.seal() {
            return None;
        }
        self.live = false;
        Some(ReadyImage { image: self.cell })
    }
}
impl Drop for ImageKey<'_> {
    fn drop(&mut self) {
        if self.live {
            self.cell.poison_image();
        }
    }
}
pub(in crate::multitask) struct InitialCpu<'a> {
    image: &'a ImageCell,
    cpu: usize,
    generation: u64,
    slot: usize,
    id: u64,
    live: Cell<bool>,
    affinity: PhantomData<*mut ()>,
}
impl InitialCpu<'_> {
    pub(in crate::multitask) fn cpu(&self) -> usize {
        self.cpu
    }
    pub(in crate::multitask) fn slot(&self) -> usize {
        self.slot
    }
    pub(in crate::multitask) fn id(&self) -> u64 {
        self.id
    }
    fn generation(&self) -> u64 {
        self.generation
    }
    fn check(&self, phase: u8) {
        assert!(
            self.live.get()
                // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
                && self.image.phase.load(Ordering::Acquire) == BUILDING
                && self.image.cpus[self.cpu].phase.load(Ordering::Acquire) == phase
                && self.image.cpus[self.cpu].generation.load(Ordering::Relaxed) == self.generation
                && self.image.cpus[self.cpu].slot.load(Ordering::Relaxed) == self.slot
                && self.image.cpus[self.cpu].id.load(Ordering::Relaxed) == self.id,
            "bootstrap lost exact initial producer"
        );
    }
    pub(super) fn begin_effects(&self) {
        self.check(RESERVED);
        self.image.begin_effects(self.cpu);
    }
    pub(super) fn assert_materializing(&self) {
        self.check(EFFECTS);
    }
    pub(super) fn assert_effects(&self) {
        self.assert_materializing();
        assert_parked(self.cpu, self.generation());
    }
    pub(super) fn ap_stack(&self) -> (u64, u64) {
        self.assert_effects();
        assert_ne!(self.cpu, 0);
        cpu::ap_bootstrap_stack_bounds(self.cpu as u8, self.generation())
    }
    pub(super) fn publish_current(&self) {
        self.assert_effects();
        let owner = runqueue::owner(self.slot());
        assert!(
            owner.state == runqueue::RunOwnerState::Running
                && owner.cpu == Some(self.cpu)
                && owner.generation != 0,
            "initial bank lacks exact Running owner"
        );
        self.image.cpus[self.cpu]
            .owner
            .store(owner.generation, Ordering::Relaxed);
        let Some(()) = self.begin_publication(owner.generation) else {
            panic!("scheduler::bootstrap: initial bank producer spent twice (cpu={}, gen={})", self.cpu, owner.generation);
        };
        crate::multitask::cpu_local::publish_cpu_current_task(self);
        runqueue::set_cpu_running_idle(self.cpu, runqueue::is_idle_slot(self.slot));
        self.complete_publication();
    }
    fn begin_publication(&self, owner: u64) -> Option<()> {
        if owner == 0 || !self.live.get() {
            return None;
        }
        self.image
            .begin_publication(self.cpu, self.generation, self.slot, self.id)
            .then_some(())
    }
    pub(in crate::multitask) fn assert_publication(&self) {
        self.check(PUBLISHING);
        assert_parked(self.cpu, self.generation());
        let owner = runqueue::owner(self.slot());
        assert!(
            owner.state == runqueue::RunOwnerState::Running
                && owner.cpu == Some(self.cpu)
                && owner.generation == self.image.cpus[self.cpu].owner.load(Ordering::Relaxed),
            "initial publication lost Running generation"
        );
    }
    fn complete_publication(&self) {
        self.check(PUBLISHING);
        let Ok(_) = self.image.complete_publication(self.cpu) else {
            panic!("scheduler::bootstrap: initial publication lost producer ACK (cpu={})", self.cpu);
        };
        self.live.set(false);
    }
}
impl Drop for InitialCpu<'_> {
    fn drop(&mut self) {
        if self.live.get() {
            self.image.poison_cpu(self.cpu);
            self.image.poison_image();
        }
    }
}
pub(in crate::multitask) struct ReadyImage<'a> {
    image: &'a ImageCell,
}
impl ReadyImage<'_> {
    pub(in crate::multitask) fn assert_complete(&self) {
        assert_eq!(
            // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
            self.image.phase.load(Ordering::Acquire),
            READY,
            "scheduler ready lacks complete image"
        );
        assert!(
            self.image.cpus[..self.image.count.load(Ordering::Relaxed)]
                .iter()
                // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
                .all(|c| c.phase.load(Ordering::Acquire) >= PUBLISHED
                    && c.phase.load(Ordering::Acquire) < CPU_POISON)
        );
    }
}
pub(in crate::multitask) struct Entry<'a> {
    image: &'a ImageCell,
    cpu: usize,
    generation: u64,
    live: bool,
    affinity: PhantomData<*mut ()>,
}
impl Entry<'_> {
    #[cfg(test)]
    pub(in crate::multitask) fn cpu(&self) -> usize {
        self.cpu
    }
    pub(in crate::multitask) fn slot(&self) -> usize {
        self.image.cpus[self.cpu].slot.load(Ordering::Relaxed)
    }
    pub(super) fn assert_entering(&self) {
        assert!(
            self.live
                // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
                && self.image.phase.load(Ordering::Acquire) == READY
                && self.image.cpus[self.cpu].phase.load(Ordering::Acquire) == ENTERING,
            "AP entry lost exact producer"
        );
        let Some(snapshot) = cpu::lifecycle_snapshot(self.cpu as u8) else {
            panic!("scheduler::bootstrap: AP entry lacks lifecycle (cpu={})", self.cpu);
        };
        assert!(
            snapshot.generation == self.generation
                && snapshot.state == CpuLifecycleState::SchedulerReady,
            "AP entry lost lifecycle generation"
        );
        let owner = runqueue::owner(self.slot());
        assert!(
            owner.state == runqueue::RunOwnerState::Running
                && owner.cpu == Some(self.cpu)
                && owner.generation == self.image.cpus[self.cpu].owner.load(Ordering::Relaxed),
            "AP entry lost initial Running generation"
        );
        assert_eq!(
            crate::multitask::current_identity::read_task_dispatch(self.slot())
                .and_then(|id| id.task_id),
            Some(self.image.cpus[self.cpu].id.load(Ordering::Relaxed)),
            "AP entry lost captured UID"
        );
    }
    fn hardware(&self) -> HardwareScope<'_> {
        HardwareScope {
            image: self.image,
            cpu: self.cpu,
            phase: ENTERING,
        }
    }
    fn complete(mut self) {
        self.assert_entering();
        cpu::transition_lifecycle(self.cpu as u8, self.generation, CpuLifecycleState::Online);
        let Ok(_) = self.image.complete_entry(self.cpu) else {
            panic!("scheduler::bootstrap: AP completion lost producer (cpu={})", self.cpu);
        };
        self.live = false;
    }
}
impl Drop for Entry<'_> {
    fn drop(&mut self) {
        if self.live {
            self.image.poison_cpu(self.cpu);
        }
    }
}
fn assert_parked(index: usize, generation: u64) {
    let Some(snapshot) = cpu::lifecycle_snapshot(index as u8) else {
        panic!("scheduler::bootstrap: bootstrap lacks CPU lifecycle (cpu={index})");
    };
    assert!(
        snapshot.generation == generation && snapshot.state == CpuLifecycleState::OnlineParked,
        "bootstrap lost parked CPU generation"
    );
}
pub(in crate::multitask) struct HardwareScope<'a> {
    image: &'a ImageCell,
    cpu: usize,
    phase: u8,
}
impl HardwareScope<'_> {
    pub(in crate::multitask) fn slot(&self) -> usize {
        self.image.cpus[self.cpu].slot.load(Ordering::Relaxed)
    }
    pub(in crate::multitask) fn assert_current(&self, cpu: usize) {
        assert_eq!(cpu, self.cpu, "bootstrap hardware moved CPUs");
        let root_phase = if cpu == 0 { BUILDING } else { READY };
        assert!(
            // ORDERING: Acquire observes producer admission before consuming its immutable tuple or published Current.
            self.image.phase.load(Ordering::Acquire) == root_phase
                && self.image.cpus[cpu].phase.load(Ordering::Acquire) == self.phase,
            "bootstrap hardware lost image scope"
        );
        assert_eq!(
            crate::multitask::cpu_local::published_current_slot(cpu),
            Some(self.slot()),
            "bootstrap hardware lost initial Current"
        );
    }
}
/// This facade is qualified by the one-shot image key, never runtime authority.
pub(in crate::multitask) struct Bootstrap {
    key: ImageKey<'static>,
    preemption: Option<nucleus_core::util::lockdep::DispatchPreemption<'static>>,
}
impl Bootstrap {
    pub(in crate::multitask) fn begin() -> Self {
        let mut preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
        preemption.mask_irqs();
        assert_eq!(preemption.cpu(), 0, "bootstrap executed on AP");
        assert!(
            !crate::multitask::cpu_local::scheduler_initialized(),
            "live scheduler cannot reset bootstrap"
        );
        crate::multitask::cpu_local::assert_initial_image_absent();
        let count = cpu::discovered_count();
        assert!(
            (1..=CAP).contains(&count),
            "bootstrap CPU count outside capacity"
        );
        let mut generations = [0; CAP];
        for (index, generation) in generations[..count].iter_mut().enumerate() {
            let Some(snapshot) = cpu::lifecycle_snapshot(index as u8) else {
                panic!("scheduler::bootstrap: bootstrap absent CPU {index}");
            };
            assert_eq!(snapshot.state, CpuLifecycleState::OnlineParked);
            *generation = snapshot.generation;
        }
        assert!(
            crate::multitask::task_table::bootstrap_initial_slots()
                && super::dispatch_policy::initialize_activation_limits(),
            "scheduler slot tables could not be provisioned"
        );
        let Some(key) = IMAGE.claim(&generations[..count]) else {
            panic!("scheduler::bootstrap: bootstrap image already claimed or poisoned (count={count})");
        };
        Self {
            key,
            preemption: Some(preemption),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::multitask) fn reset_root(
        &mut self,
        weight_code: u16,
        entry: fn(u64),
        cs: u64,
        ss: u64,
        flags: u64,
        rip: u64,
    ) {
        let Some(image) = self.key.cpu(0, 0) else {
            panic!("scheduler::bootstrap: BSP producer unavailable");
        };
        image.begin_effects();
        initial_tasks::initialize_owners(&image);
        initial_tasks::root(&image, weight_code, entry, cs, ss, flags, rip);
    }
    pub(in crate::multitask) fn initialize_ap(&mut self, index: u8, entry: fn(u64), id: u64) {
        let Some(image) = self.key.cpu(index as usize, id) else {
            panic!("scheduler::bootstrap: AP producer unavailable (cpu={index}, id={id})");
        };
        image.begin_effects();
        initial_tasks::idle(&image, entry);
    }
    pub(in crate::multitask) fn prepare_and_publish(mut self) -> usize {
        let Some(preemption) = self.preemption.take() else {
            panic!("scheduler::bootstrap: bootstrap lost CPU custody");
        };
        let hardware = self.key.hardware();
        let rsp = crate::multitask::cpu_local::with_bootstrap_turn(
            preemption,
            &hardware,
            false,
            |turn| {
                initial_tasks::validate_root_frame(turn);
                let Some(arch) = super::return_architecture::InitialArchitecture::capture(&hardware, turn) else {
                    panic!("scheduler::bootstrap: BSP architecture lost original image/Current");
                };
                arch.install();
                super::runqueue::saved_rsp(hardware.slot())
            },
        );
        let count = self.key.cell.count.load(Ordering::Relaxed);
        for index in 0..count {
            assert_parked(
                index,
                self.key.cell.cpus[index].generation.load(Ordering::Relaxed),
            );
        }
        let Some(ready) = self.key.seal() else {
            panic!("scheduler::bootstrap: scheduler image has incomplete CPU publication");
        };
        crate::multitask::cpu_local::publish_scheduler_initialized(&ready);
        for index in 0..count {
            let generation = ready.image.cpus[index].generation.load(Ordering::Relaxed);
            cpu::transition_lifecycle(index as u8, generation, CpuLifecycleState::SchedulerReady);
            crate::debug::record_milestone(
                crate::debug::LogCategory::Boot,
                "smp-cpu-scheduler-ready",
                index as u64,
                generation,
            );
        }
        crate::arch::tlb::enable_paravirtual_flush(crate::memory::paging::kernel_virtual_to_physical_addr);
        crate::arch::tlb::admit_current_cpu_online();
        cpu::transition_lifecycle(
            0,
            ready.image.cpus[0].generation.load(Ordering::Relaxed),
            CpuLifecycleState::Online,
        );
        crate::debug::record_milestone(
            crate::debug::LogCategory::Boot,
            "smp-cpu-online",
            0,
            ready.image.cpus[0].generation.load(Ordering::Relaxed),
        );
        rsp
    }
}
pub(in crate::multitask) fn enter_secondary() {
    let mut preemption = nucleus_core::util::lockdep::DispatchPreemption::enter();
    preemption.mask_irqs();
    let index = preemption.cpu();
    assert!(index > 0 && index < CAP, "AP entry executed on invalid CPU");
    let Some(snapshot) = cpu::lifecycle_snapshot(index as u8) else {
        panic!("scheduler::bootstrap: AP entry absent CPU {index}");
    };
    assert_eq!(snapshot.state, CpuLifecycleState::SchedulerReady);
    let Some(entry) = IMAGE.entry(index, snapshot.generation) else {
        panic!("scheduler::bootstrap: AP entry stale, duplicate or poisoned (cpu={index}, gen={})", snapshot.generation);
    };
    entry.assert_entering();
    let hardware = entry.hardware();
    crate::multitask::cpu_local::with_bootstrap_turn(preemption, &hardware, true, |turn| {
        let Some(arch) = super::return_architecture::InitialArchitecture::capture(&hardware, turn) else {
            panic!("scheduler::bootstrap: AP architecture lost original image/Current (cpu={index})");
        };
        arch.install();
        let Some(id) = crate::multitask::current_identity::read_task_dispatch(entry.slot())
            .and_then(|p| p.task_id)
        else {
            panic!("scheduler::bootstrap: AP entry lost original UID (cpu={index}, slot={})", entry.slot());
        };
        let Some(owner_token) = id.checked_add(1) else {
            panic!("scheduler::bootstrap: AP lock owner token exhausted (id={id})");
        };
        nucleus_core::util::lockdep::set_current_task_owner(owner_token);
    });
    crate::arch::tlb::enable_paravirtual_flush(crate::memory::paging::kernel_virtual_to_physical_addr);
        crate::arch::tlb::admit_current_cpu_online();
    assert!(
        crate::arch::timer::init_current_cpu(),
        "AP clockevent unavailable"
    );
    let generation = entry.generation;
    entry.complete();
    for (category, event) in [
        (crate::debug::LogCategory::Boot, "smp-ap-online"),
        (crate::debug::LogCategory::Boot, "smp-cpu-online"),
        (crate::debug::LogCategory::Sched, "smp-cpu-idle-enter"),
    ] {
        crate::debug::record_milestone(category, event, index as u64, generation);
    }
}
#[cfg(test)]
pub(super) fn initial_interval_witness() {
    initial_tasks::tests::born_initial(0, |image, backing| {
        use super::execution_interval::{ConsumedInterval, consume};
        let ConsumedInterval::Active(interval) = consume(0, image.slot(), image.id()) else {
            panic!("bootstrap lacks original execution custody");
        };
        assert_eq!(interval.elapsed_ns(1, None, |_, _| 100), 100);
        assert!(interval.charge(100, 100).is_none());
        assert!(matches!(consume(0, image.slot(), image.id()), ConsumedInterval::AlreadySettled));
        drop(backing);
    });
}

#[cfg(test)]
mod tests;
