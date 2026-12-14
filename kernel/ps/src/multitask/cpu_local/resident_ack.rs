//! Ordinary outgoing ACK: the transition still excludes remote reuse during
//! ticket capture, not during settlement. Keep this ordering when settling
//! an ordinary return; lane and pair ACKs already carry explicit tickets.

#[inline]
pub(super) fn capture_clear_commit<T>(
    capture: impl FnOnce() -> T,
    clear: impl FnOnce(),
    commit: impl FnOnce(T),
) {
    let ticket = capture();
    clear();
    commit(ticket);
}
