//! Exponential delay for retries that follow a failure, never a wait.
//!
//! - **Owner:** the loop that retries. One [`Backoff`] per loop, never shared.
//! - **Why:** a receive loop that sleeps a fixed 1 ms after every endpoint error
//!   turns a dead endpoint into a 1 kHz poll forever. The delay doubles up to a
//!   cap and drops back to the initial value after the first success, so a
//!   transient fault retries quickly and a persistent one settles to the cap.
//! - **Boundary:** pure arithmetic. The caller sleeps; this module reaches no
//!   syscall, so it runs unmodified under the ring-proof lane (`lane_p2`).
//! - **Forbidden:** using it to wait for a condition another party will change
//!   (use a wake), or for a cadence that must not grow (a heartbeat).
//! - **Evidence:** `p2-backoff-*` in `formal/ring-proofs.d/p2.tsv`.

pub struct Backoff {
    initial_ms: u64,
    cap_ms: u64,
    next_ms: u64,
}

impl Backoff {
    /// `initial_ms` is the first delay and the value restored by [`Backoff::reset`];
    /// delays double until they reach `cap_ms`. A zero `initial_ms` is raised to 1
    /// and a cap below it is raised to it, so every delay is at least 1 ms.
    pub const fn new(initial_ms: u64, cap_ms: u64) -> Self {
        let initial_ms = if initial_ms == 0 { 1 } else { initial_ms };
        let cap_ms = if cap_ms < initial_ms { initial_ms } else { cap_ms };
        Self { initial_ms, cap_ms, next_ms: initial_ms }
    }

    /// The delay for this failure; the next failure waits twice as long, up to
    /// the cap.
    pub fn next_delay_ms(&mut self) -> u64 {
        let delay = self.next_ms;
        self.next_ms = delay.saturating_mul(2).min(self.cap_ms);
        delay
    }

    /// A success ends the fault: the next failure starts from the initial delay.
    pub fn reset(&mut self) {
        self.next_ms = self.initial_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_to_the_cap_and_a_success_restarts_them() {
        let mut backoff = Backoff::new(1, 100);
        let delays: [u64; 9] = core::array::from_fn(|_| backoff.next_delay_ms());
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 64, 100, 100]);
        backoff.reset();
        assert_eq!(backoff.next_delay_ms(), 1);
    }

    #[test]
    fn degenerate_bounds_still_give_a_positive_capped_delay() {
        let mut backoff = Backoff::new(0, 0);
        assert_eq!((backoff.next_delay_ms(), backoff.next_delay_ms()), (1, 1));
        let mut big = Backoff::new(u64::MAX, u64::MAX);
        assert_eq!((big.next_delay_ms(), big.next_delay_ms()), (u64::MAX, u64::MAX));
    }
}
