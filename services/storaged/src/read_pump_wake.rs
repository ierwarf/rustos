//! Idle wait for storaged's single read completion pump.
//!
//! Submit publishes the in-flight window and increments the count while
//! holding the engine mutex, then notifies. The pump checks that same count
//! under the mutex and atomically releases the guard when parking. A submit
//! before the park is therefore visible without relying on a latched notify.

/// The caller holds the engine mutex and has installed the submitted window.
pub(crate) fn publish_submission(in_flight: &mut usize, notify: impl FnOnce()) {
    *in_flight += 1;
    notify();
}

/// `park` atomically releases the guard and reacquires it before returning;
/// this loop tolerates spurious wakes without a timer or a new pump turn.
pub(crate) fn wait_until_read_work<G>(
    mut guard: G,
    has_work: impl Fn(&G) -> bool,
    park: impl Fn(G) -> G,
) {
    while !has_work(&guard) {
        guard = park(guard);
    }
}
