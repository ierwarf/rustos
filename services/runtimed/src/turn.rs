//! One bounded broker turn.
//!
//! - **Owner:** the broker loop. A turn is a fixed sequence of phases; each
//!   phase owns its own budget and reports what it left undone.
//! - **Boundary:** a phase mutates the context it is given and nothing else.
//!   It never blocks and never loops past its budget.
//! - **Lifecycle:** the loop runs a turn, and only a turn that did no work and
//!   left none queued is followed by the idle wait.
//! - **Failure:** a phase that exhausts its budget reports `more`; the loop
//!   then takes another turn *without parking*, which is the explicit requeue.
//!
//! # Why every phase is budgeted (R1, R6)
//! The loop serves three event sources that must not starve each other: IPC
//! requests, socket requests and worker completions. A source that drained
//! until empty would let a burst on it hold the others for the length of the
//! burst; a source with no budget cannot be bounded at all. Each source gets a
//! constant per-turn share and every turn visits all of them, so any source is
//! served within one turn of becoming ready, whatever the others hold.

/// What one phase did in one turn.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Served {
    /// The phase changed state or answered somebody.
    pub(crate) did_work: bool,
    /// The phase stopped at its budget with work possibly remaining.
    pub(crate) more: bool,
}

impl Served {
    pub(crate) const IDLE: Self = Self { did_work: false, more: false };
}

impl From<bool> for Served {
    fn from(did_work: bool) -> Self {
        Self { did_work, more: false }
    }
}

/// Serve up to `budget` items. `serve_one` returns whether it found one.
///
/// `more` is conservative: it is set whenever the budget was spent, even if
/// the source happens to be empty now. The cost of a false `more` is one extra
/// empty turn; the cost of a missed one would be a stranded request.
pub(crate) fn drain_budgeted(budget: usize, mut serve_one: impl FnMut() -> bool) -> Served {
    let mut served = 0;
    while served < budget {
        if !serve_one() {
            return Served { did_work: served != 0, more: false };
        }
        served += 1;
    }
    Served { did_work: served != 0, more: served != 0 }
}

/// One step of a turn.
pub(crate) struct Phase<C> {
    pub(crate) name: &'static str,
    pub(crate) run: fn(&mut C) -> Served,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct TurnReport {
    pub(crate) did_work: bool,
    /// Some phase stopped at its budget: take another turn now.
    pub(crate) requeue: bool,
}

/// Run every phase once, in order. `after_phase` receives the index of the
/// phase that just finished (the loop uses it for slow-pass attribution).
pub(crate) fn run_turn<C>(
    context: &mut C,
    phases: &[Phase<C>],
    mut after_phase: impl FnMut(usize),
) -> TurnReport {
    let mut report = TurnReport::default();
    for (index, phase) in phases.iter().enumerate() {
        let served = (phase.run)(context);
        report.did_work |= served.did_work;
        report.requeue |= served.more;
        after_phase(index);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// Three independent event sources, as the broker has them.
    struct Sources {
        ipc: VecDeque<u32>,
        completions: VecDeque<u32>,
        sockets: VecDeque<u32>,
        served_ipc: Vec<(usize, u32)>,
        served_completions: Vec<(usize, u32)>,
        served_sockets: Vec<(usize, u32)>,
        turn: usize,
    }

    const IPC_BUDGET: usize = 4;
    const COMPLETION_BUDGET: usize = 4;
    const SOCKET_BUDGET: usize = 8;

    fn serve_ipc(c: &mut Sources) -> Served {
        let turn = c.turn;
        let Sources { ipc, served_ipc, .. } = c;
        drain_budgeted(IPC_BUDGET, || {
            ipc.pop_front().map(|item| served_ipc.push((turn, item))).is_some()
        })
    }

    fn serve_completions(c: &mut Sources) -> Served {
        let turn = c.turn;
        let Sources { completions, served_completions, .. } = c;
        drain_budgeted(COMPLETION_BUDGET, || {
            completions
                .pop_front()
                .map(|item| served_completions.push((turn, item)))
                .is_some()
        })
    }

    fn serve_sockets(c: &mut Sources) -> Served {
        let turn = c.turn;
        let Sources { sockets, served_sockets, .. } = c;
        drain_budgeted(SOCKET_BUDGET, || {
            sockets.pop_front().map(|item| served_sockets.push((turn, item))).is_some()
        })
    }

    const PHASES: [Phase<Sources>; 3] = [
        Phase { name: "ipc", run: serve_ipc },
        Phase { name: "completions", run: serve_completions },
        Phase { name: "sockets", run: serve_sockets },
    ];

    /// Runs turns until nothing is queued, the way the loop does, and returns
    /// how many it took.
    fn run_to_quiescence(c: &mut Sources) -> usize {
        let mut turns = 0;
        loop {
            c.turn = turns;
            let report = run_turn(c, &PHASES, |_| {});
            turns += 1;
            assert!(turns < 1_000, "the loop never went quiet");
            if !report.did_work && !report.requeue {
                return turns;
            }
        }
    }

    #[test]
    fn a_socket_burst_cannot_delay_an_ipc_request_or_a_completion_past_one_turn() {
        // N queued socket requests, one IPC request, one completion.
        let mut c = Sources {
            ipc: VecDeque::from([1]),
            completions: VecDeque::from([1]),
            sockets: (0..100).collect(),
            served_ipc: Vec::new(),
            served_completions: Vec::new(),
            served_sockets: Vec::new(),
            turn: 0,
        };
        let turns = run_to_quiescence(&mut c);
        assert_eq!(c.served_ipc, [(0, 1)], "IPC served in the very first turn");
        assert_eq!(c.served_completions, [(0, 1)], "completion served in the first turn");
        assert_eq!(c.served_sockets.len(), 100, "every socket request is served");
        assert!(
            c.served_sockets.iter().all(|(turn, _)| *turn < 100_usize.div_ceil(SOCKET_BUDGET) + 1),
        );
        // ceil(100 / 8) = 13 turns of work, plus the quiet one that proves it.
        assert_eq!(turns, 100_usize.div_ceil(SOCKET_BUDGET) + 1);
        let per_turn_cap = c.served_sockets.iter().filter(|(turn, _)| *turn == 0).count();
        assert_eq!(per_turn_cap, SOCKET_BUDGET, "the socket budget is the per-turn cap");
    }

    #[test]
    fn an_ipc_burst_cannot_starve_sockets_and_completions_either() {
        let mut c = Sources {
            ipc: (0..40).collect(),
            completions: (0..40).collect(),
            sockets: VecDeque::from([7]),
            served_ipc: Vec::new(),
            served_completions: Vec::new(),
            served_sockets: Vec::new(),
            turn: 0,
        };
        run_to_quiescence(&mut c);
        assert_eq!(c.served_sockets, [(0, 7)], "the lone socket request waits one turn at most");
        assert_eq!(c.served_ipc.len(), 40);
        assert_eq!(c.served_completions.len(), 40);
        assert!(c.served_ipc.iter().filter(|(turn, _)| *turn == 0).count() <= IPC_BUDGET);
    }

    #[test]
    fn a_turn_that_spent_its_budget_requeues_and_an_empty_one_does_not() {
        let mut spent = 0;
        let full = drain_budgeted(3, || {
            spent += 1;
            true
        });
        assert_eq!(full, Served { did_work: true, more: true });
        assert_eq!(spent, 3, "never serves past the budget");
        let mut left = 2;
        let partial = drain_budgeted(3, || {
            if left == 0 {
                return false;
            }
            left -= 1;
            true
        });
        assert_eq!(partial, Served { did_work: true, more: false });
        assert_eq!(drain_budgeted(3, || false), Served::IDLE);
        assert_eq!(drain_budgeted(0, || true), Served::IDLE, "a zero budget serves nothing");
    }

    #[test]
    fn phases_run_in_order_and_each_is_reported() {
        let mut c = Sources {
            ipc: VecDeque::new(),
            completions: VecDeque::new(),
            sockets: VecDeque::new(),
            served_ipc: Vec::new(),
            served_completions: Vec::new(),
            served_sockets: Vec::new(),
            turn: 0,
        };
        let mut finished = Vec::new();
        let report = run_turn(&mut c, &PHASES, |index| finished.push(PHASES[index].name));
        assert_eq!(finished, ["ipc", "completions", "sockets"]);
        assert_eq!(report, TurnReport::default());
    }
}
