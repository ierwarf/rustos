//! Process CPU time owned by the exact process-placement generation.
//!
//! Gate every operation with its Class55 owner. A physical reclaim marks the
//! row and retains its final charged time before the slot can be reset or
//! reused. The read floor never participates in charging and cannot cross
//! generation reset. These operations allocate nothing and borrow no CPU bank.

pub(crate) type Member = (usize, u64);

#[derive(Clone, Copy)]
pub(crate) struct MemberRow {
    pub(crate) member: Member,
    pub(crate) stopped: bool,
    pub(crate) exit_detached: bool,
    pub(crate) exec_detached: bool,
    pub(crate) terminal_detached: bool,
    pub(crate) reclaiming: Option<u64>,
}

impl MemberRow {
    fn contributes_live_time(&self) -> bool {
        self.reclaiming.is_none() && !self.exit_detached && !self.terminal_detached && !self.exec_detached
    }

    pub(crate) const fn new(member: Member) -> Self {
        Self {
            member,
            stopped: false,
            exit_detached: false,
            exec_detached: false,
            terminal_detached: false,
            reclaiming: None,
        }
    }
}

pub(crate) struct ProcessCpuTime {
    retired_cpu_ns: u64,
    cpu_read_floor_ns: u64,
}

impl ProcessCpuTime {
    pub(crate) const fn new() -> Self {
        Self { retired_cpu_ns: 0, cpu_read_floor_ns: 0 }
    }

    pub(crate) fn reserve_reclaim(&mut self, row: &mut MemberRow, nonce: u64, settled: u64) -> Option<()> {
        if !row.contributes_live_time() {
            return None;
        }
        // One class-55 turn both excludes this member from live sums and moves
        // its final settled total into the generation's retained sum.
        row.reclaiming = Some(nonce);
        self.retired_cpu_ns = self.retired_cpu_ns.saturating_add(settled);
        Some(())
    }

    pub(crate) fn read(
        &mut self, rows: &[MemberRow], current: Member, caller_ns: u64, settled_peer: impl Fn(usize) -> u64,
    ) -> Option<u64> {
        let mut saw_current = false;
        let mut total = self.retired_cpu_ns;
        for row in rows {
            if !row.contributes_live_time() {
                continue;
            }
            let sample = if row.member == current {
                saw_current = true;
                caller_ns
            } else {
                settled_peer(row.member.0)
            };
            total = total.saturating_add(sample);
        }
        if !saw_current {
            return None;
        }
        // Another querying thread can have an uncharged open interval on its
        // CPU. We do not read foreign execution banks or use a remote local
        // clock; do not let switching the reader make the aggregate go back.
        self.cpu_read_floor_ns = self.cpu_read_floor_ns.max(total);
        Some(self.cpu_read_floor_ns)
    }
}
