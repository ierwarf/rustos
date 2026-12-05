# Physical allocator refill audit

The production transition in `kernel/mm/src/memory/phys/refill_transition.rs`
is shared by `PhysAllocatorState` (through `RefillBackend`) and
`formal/ring-proof-kernel/src/phys_refill_concurrency.rs`. It publishes the cached bit, changes the central
used bitmap (including production `FreeRunIndex` maintenance), and decrements
the central free count. The host test replaces the raw direct-map backing and
state adapter with Loom atomics and a mutex, runs two refills against two real
free bits, and tracks per-frame payloads with Loom `UnsafeCell`. It checks
unique frame identity, both bitmaps, payload ownership, and conservation. The
negative test omits the backend's count decrement and must panic on conservation.

Assumptions and limits: this is a bounded one-word, two-frame proof. Selection
is a test-side lowest-free-bit scan; actual hint search, `FreeRunIndex`, raw
backing lifetimes, cache-slot locking, append/publication, release, draining,
watermarks and IRQ behavior are not modeled. The mutex stands in for the
central lock. This is not a Loom retarget of `PhysAllocatorState`, the actual
bitmap adapter, or `PhysPool`, and does not prove the whole lifecycle. Full
retargeting needs backend-parametric raw bitmap and index views, and isolation
of kernel globals and tracked locks; directly pointing current raw atomic views
at Loom atomics would not instrument the production accesses. The proof is registered in
`formal/ring-proofs.d/phys_refill_audit.tsv` and runs under both Loom and
Shuttle with the rest of `formal/ring-proof-kernel`.

A separate source-level race was identified: a duplicate cache release may
claim a central-free frame's cached bit, observe `used == 0`, and delay clearing
that bit while a refill tries to claim the same frame. Refill now refuses an
existing claim before changing `used`, the free count, or the allocation hint;
the caller returns its completed prefix without spinning under the central
lock. This preserves optional refill behavior and prevents the delayed clear
from erasing a refill's custody. The new dual-backend witness exercises the
production refill transition against a modeled duplicate-release claim and
checks both bitmaps and accounting. A native allocator regression simulates a
paused release at the second refill frame and checks prefix publication,
subsequent allocation, the free-run index and conservation.

The new witness and native regression have been added but not executed in the
editing environment. They do not model all release, direct allocation, and
reuse races; raw physical addresses still have no generation.

Observed 2026-12-05: the serial ring-proof suite (520 tests) and
`cargo test -p kernel-mm` (220 tests) pass.
