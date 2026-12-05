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

A separate unresolved race deserves follow-up: a duplicate cache release may
claim a central-free frame's cached bit, observe `used == 0`, and delay clearing
that bit while a refill (which ignores the cached-bit claim result) marks the
same frame used and cached. The delayed clear can leave the refilled frame in a
magazine without its cached bit. This is a source-level interleaving, not a
modeled or reproduced result here; the refill conservation test excludes
concurrent invalid releases and does not establish duplicate-release safety.

Observed 2026-12-05: the serial ring-proof suite (520 tests) and
`cargo test -p kernel-mm` (220 tests) pass.
