// CPU interval custody transitions. Callers serialize access to each cell.
pub struct ExecutionInterval<F> {
    pub slot: usize,
    pub task_id: u64,
    pub running_generation: u64,
    pub start_ticks: u64,
    pub start_local_ns: u64,
    /// Where the funder's charge span begins. It equals the start above except
    /// across IPC lane hops, which forward one funding along a donation chain
    /// and let the whole span be charged once when the chain ends.
    pub charge_from_ticks: u64,
    pub charge_from_local_ns: u64,
    pub funding: Option<F>,
}

impl<F> ExecutionInterval<F> {
    pub fn elapsed_ns(
        &self,
        now_ticks: u64,
        now_local_ns: Option<u64>,
        ticks_to_ns: impl FnOnce(u64, u64) -> u64,
    ) -> u64 {
        now_local_ns
            .filter(|now| self.start_local_ns != 0 && *now >= self.start_local_ns)
            .map(|now| now - self.start_local_ns)
            .unwrap_or_else(|| {
                if now_ticks > self.start_ticks {
                    ticks_to_ns(self.start_ticks, now_ticks)
                } else {
                    0
                }
            })
    }

    /// The funding this interval holds, for a lane switch that hands it on.
    pub fn take_funding(&mut self) -> Option<F> {
        self.funding.take()
    }

    /// Elapsed time of the funder's whole charge span (see `charge_from_*`).
    pub fn charge_elapsed_ns(
        &self,
        now_ticks: u64,
        now_local_ns: Option<u64>,
        ticks_to_ns: impl FnOnce(u64, u64) -> u64,
    ) -> u64 {
        now_local_ns
            .filter(|now| self.charge_from_local_ns != 0 && *now >= self.charge_from_local_ns)
            .map(|now| now - self.charge_from_local_ns)
            .unwrap_or_else(|| {
                if now_ticks > self.charge_from_ticks {
                    ticks_to_ns(self.charge_from_ticks, now_ticks)
                } else {
                    0
                }
            })
    }


}

pub struct IntervalCell<F> {
    pub active: Option<ExecutionInterval<F>>,
    pub settled: Option<(usize, u64)>,
    pub current_borrowed: bool,
}

pub enum ConsumedInterval<F> {
    Active(ExecutionInterval<F>),
    AlreadySettled,
    Absent,
}

impl<F> IntervalCell<F> {
    pub fn install(&mut self, incoming: &mut Option<ExecutionInterval<F>>) {
        assert!(!self.current_borrowed, "interval replaced during original Current effects");
        assert!(self.active.is_none(), "execution interval overwritten before settlement");
        self.settled = None;
        self.active = incoming.take();
    }

    pub fn forward(&mut self, from: (usize, u64), to: (usize, u64, u64),
        now_ticks: u64, now_local_ns: Option<u64>, ticks_to_ns: impl FnOnce(u64, u64) -> u64,
        relabel: impl FnOnce(F) -> F) -> u64 {
        assert!(!self.current_borrowed, "interval forwarded during original Current effects");
        let Some(interval) = self.active.as_mut() else {
            panic!("scheduler::execution_interval::transition: forwarded interval vanished (from={from:?})");
        };
        assert_eq!((interval.slot, interval.task_id), from, "lane forwarded a foreign interval");
        let hop = interval.elapsed_ns(now_ticks, now_local_ns, ticks_to_ns);
        interval.slot = to.0;
        interval.task_id = to.1;
        interval.running_generation = to.2;
        interval.start_ticks = now_ticks;
        interval.start_local_ns = now_local_ns.unwrap_or(0);
        interval.funding = interval.funding.take().map(relabel);
        self.settled = None;
        hop
    }

    pub fn consume(&mut self, slot: usize, task_id: u64) -> ConsumedInterval<F> {
        assert!(!self.current_borrowed, "interval settled before last original Current effect");
        let Some(interval) = self.active.as_ref() else {
            return if self.settled == Some((slot, task_id)) {
                ConsumedInterval::AlreadySettled
            } else { ConsumedInterval::Absent };
        };
        assert_eq!(interval.slot, slot, "foreign slot consumed a CPU interval");
        assert_eq!(interval.task_id, task_id, "reused identity consumed a CPU interval");
        assert_ne!(interval.running_generation, 0, "execution interval lacked a running generation");
        let Some(interval) = self.active.take() else {
            panic!("scheduler::execution_interval::transition: checked interval vanished (slot={slot}, id={task_id})");
        };
        self.settled = Some((slot, task_id));
        ConsumedInterval::Active(interval)
    }
}
