// The lockdep dependency graph (`dependency_graph.rs`) reaches `super::` for
// `MAX_LOCK_CLASSES` (used to size `ClassBits` / `AtomicClassBits`).
// Kani harnesses cover `NODES = 4`, so 1 word avoids doubling CBMC's bit-vector
// state space with an unreachable second word; Loom/Shuttle keep 128.
#[cfg(kani)]
pub const MAX_LOCK_CLASSES: usize = 64;
#[cfg(not(kani))]
pub const MAX_LOCK_CLASSES: usize = 128;
