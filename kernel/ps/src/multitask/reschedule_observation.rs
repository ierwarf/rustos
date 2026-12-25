use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

#[cfg(test)]
use super::request_word::PENDING_BIT;
pub(super) use super::request_word::RequestPublication;
use super::request_word::RequestWord;
#[cfg(test)]
use super::request_word::request_sequence;

const CPU_CAPACITY: usize = nucleus_core::util::lockdep::MAX_TRACKED_CPUS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum RescheduleRoute {
    LocalSafePoint = 1,
    RemoteIpi = 2,
    Timer = 3,
    SyscallTail = 4,
    Rtc = 5,
}

#[repr(C, align(64))]
struct RescheduleObservation {
    lifecycle_gen: AtomicU64,
    /// Bit 0 is the durable pending edge and bits 1..63 are the monotonic
    /// request sequence. Publishing and claiming therefore cannot reproduce
    /// the old `load(goal) -> clear(bit)` lost-generation window.
    request_word: RequestWord,
    notify_seq: AtomicU64,
    consume_seq: AtomicU64,
    last_route: AtomicU8,
}

impl RescheduleObservation {
    const fn new() -> Self {
        Self {
            lifecycle_gen: AtomicU64::new(0),
            request_word: RequestWord::new(),
            notify_seq: AtomicU64::new(0),
            consume_seq: AtomicU64::new(0),
            last_route: AtomicU8::new(0),
        }
    }

    fn admit_generation(&self, generation: u64) {
        assert_ne!(
            generation, 0,
            "reschedule observation requires a live CPU generation"
        );
        // ORDERING: Acquire observes the one-time admission below. Generation
        // never resets in the supported no-hot-remove envelope, so an already
        // admitted request needs only a read, not a failed locked CAS that
        // dirties the target's line on every wake and notification.
        let admitted = self.lifecycle_gen.load(Ordering::Acquire);
        if admitted != 0 {
            assert_eq!(
                admitted, generation,
                "reschedule observation crossed a CPU lifecycle generation"
            );
            return;
        }
        settle_admission(
            self.lifecycle_gen.compare_exchange(0, generation, Ordering::AcqRel, Ordering::Acquire),
            generation,
        );
    }
}

/// Outcome of the one-time admission CAS: either this caller installed the
/// generation, or a racing caller already did and it must be the same one.
fn settle_admission(cas: Result<u64, u64>, generation: u64) {
    match cas {
        Ok(_) => {}
        Err(current) => assert_eq!(
            current, generation,
            "reschedule observation crossed a CPU lifecycle generation"
        ),
    }
}

static RESCHEDULE_OBSERVATIONS: [RescheduleObservation; CPU_CAPACITY] =
    [const { RescheduleObservation::new() }; CPU_CAPACITY];

fn observation(cpu: usize) -> &'static RescheduleObservation {
    let Some(slot) = RESCHEDULE_OBSERVATIONS.get(cpu) else {
        panic!("multitask::reschedule_observation: CPU index {cpu} out of range");
    };
    slot
}

pub(super) fn publish_request(cpu: usize, generation: u64) -> RequestPublication {
    let observation = observation(cpu);
    observation.admit_generation(generation);
    observation.request_word.publish()
}

#[cfg(not(test))]
pub(super) fn request_sequence_snapshot(cpu: usize) -> u64 {
    observation(cpu).request_word.sequence()
}

pub(super) fn request_pending(cpu: usize) -> bool {
    observation(cpu).request_word.pending()
}

/// Claim the exact sequence represented by the pending edge. A publisher that
/// races after this CAS necessarily observes pending=0 and creates a new edge;
/// a publisher that races before it is included in the returned sequence.
pub(super) fn claim_pending(cpu: usize) -> Option<u64> {
    observation(cpu).request_word.claim()
}

pub(super) fn record_notification(cpu: usize, generation: u64, sequence: u64) {
    let observation = observation(cpu);
    observation.admit_generation(generation);
    assert!(
        sequence <= observation.request_word.sequence(),
        "reschedule notification exceeds published request sequence"
    );
    observation.notify_seq.fetch_max(sequence, Ordering::AcqRel);
}

pub(super) fn record_consumption(cpu: usize, goal: u64, route: RescheduleRoute) {
    if goal == 0 {
        return;
    }
    let observation = observation(cpu);
    let request = observation.request_word.sequence();
    assert!(
        goal <= request,
        "reschedule consumer exceeded its request goal"
    );
    let previous = observation.consume_seq.fetch_max(goal, Ordering::AcqRel);
    observation.last_route.store(route as u8, Ordering::Release);
    if previous == 0 {
        #[cfg(not(test))]
        {
            let lifecycle = observation.lifecycle_gen.load(Ordering::Acquire);
            let notify = observation.notify_seq.load(Ordering::Acquire);
            // Keep the release gate on the structured milestone path used by
            // every other SMP event. arg1 retains the first route in its high
            // byte and the consumed request sequence in the remaining bits.
            crate::debug::record_milestone(
                crate::debug::LogCategory::Sched,
                "smp-resched-route",
                cpu as u64,
                ((route as u64) << 56) | (goal & ((1_u64 << 56) - 1)),
            );
            crate::debug::println!(
                "rustos: milestone name=smp-resched-route cpu={} lifecycle={} seq={} route={} notify={}",
                cpu,
                lifecycle,
                goal,
                route_name(route),
                notify
            );
        }
    }
}

#[cfg(not(test))]
const fn route_name(route: RescheduleRoute) -> &'static str {
    match route {
        RescheduleRoute::LocalSafePoint => "local-safe-point",
        RescheduleRoute::RemoteIpi => "remote-ipi",
        RescheduleRoute::Timer => "timer",
        RescheduleRoute::SyscallTail => "syscall-tail",
        RescheduleRoute::Rtc => "rtc",
    }
}

#[cfg(test)]
pub(super) fn snapshot(cpu: usize) -> (u64, u64, bool, u64, u64, u8) {
    let observation = observation(cpu);
    let request_word = observation.request_word.load();
    (
        observation.lifecycle_gen.load(Ordering::Acquire),
        request_sequence(request_word),
        request_word & PENDING_BIT != 0,
        observation.notify_seq.load(Ordering::Acquire),
        observation.consume_seq.load(Ordering::Acquire),
        observation.last_route.load(Ordering::Acquire),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_generation_admission_keeps_the_original_epoch() {
        let observation = RescheduleObservation::new();
        observation.admit_generation(17);
        observation.admit_generation(17);
        let refused = std::panic::catch_unwind(|| observation.admit_generation(18));
        assert!(refused.is_err());
        assert_eq!(observation.lifecycle_gen.load(Ordering::Acquire), 17);
        assert_eq!(observation.request_word.load(), 0);
    }

    #[test]
    fn concurrent_first_notifications_share_one_exact_lifecycle_epoch() {
        let observation = RescheduleObservation::new();
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                let observation = &observation;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    observation.admit_generation(23);
                });
            }
        });
        assert_eq!(observation.lifecycle_gen.load(Ordering::Acquire), 23);
    }

    #[test]
    fn a_lost_admission_race_accepts_only_the_same_generation() {
        settle_admission(Ok(0), 9);
        settle_admission(Err(9), 9);
        let crossed = std::panic::catch_unwind(|| settle_admission(Err(8), 9));
        assert!(crossed.is_err(), "a racing caller from another generation must be refused");
    }

    #[test]
    fn notification_may_coalesce_requests_but_consumption_reaches_the_goal() {
        let cpu = CPU_CAPACITY - 1;
        let first = publish_request(cpu, 77);
        let second = publish_request(cpu, 77);
        assert!(first.newly_pending);
        assert!(!second.newly_pending);
        assert_eq!(second.sequence, first.sequence + 1);
        let claimed = claim_pending(cpu).expect("coalesced request");
        assert_eq!(claimed, second.sequence);
        record_notification(cpu, 77, claimed);
        record_consumption(cpu, claimed, RescheduleRoute::RemoteIpi);
        assert_eq!(
            snapshot(cpu),
            (
                77,
                second.sequence,
                false,
                second.sequence,
                second.sequence,
                RescheduleRoute::RemoteIpi as u8
            )
        );
    }

    #[test]
    fn publication_after_claim_must_create_a_new_pending_edge() {
        let cpu = CPU_CAPACITY - 2;
        let first = publish_request(cpu, 88);
        assert_eq!(claim_pending(cpu), Some(first.sequence));
        let second = publish_request(cpu, 88);
        assert!(second.newly_pending);
        assert!(request_pending(cpu));
        assert_eq!(claim_pending(cpu), Some(second.sequence));
    }
}
