# Resident-cell source-coupled audit

The registry retargets `kernel/ps/src/multitask/scheduler/resident.rs` and
`runqueue/ownership.rs`, separately for Loom and Shuttle. Both execute the
production slot-level owner transition, its row-selected resident settlement,
and production park/take/hook; LaneClaim's real ResidentTake duty and WakeLocal's
real RunQueue duty are discharged in the model. This does not use the ps2
no-op settlement. Hardware-dependent outgoing ACK/frame paths are disabled in
the retargeted resident copy only. The table is freshly installed per model;
the initial Blocked generation is assumed already published. Pin and permit
raw codecs are modeled integer identities, not the real bank or stack lifetime
implementations. Permit destruction is counted; architecture is a modeled value,
tracked with Loom's `UnsafeCell` callbacks in the Loom variant. Shuttle uses a
plain cell, because its API here has no Loom-style access tracking.

The completed-park test races LaneClaim (which retains the taken loans through
join) against WakeLocal eviction, verifies payload if taken, and checks exactly
one permit release. Loom exhaustively explores its model; Shuttle samples 1,000
schedules. The direct Loom park/take test checks payload and rejects a second
take. The separate Shuttle publication test races park with WakeLocal and checks
that revoked residency is absent and the permit released, over 1,000 sampled
schedules. The SC handshake is deliberately not claimed from Loom: Loom's SC
ordering limitation is also documented in the existing resident mirror. No
mutation or deliberately failing comparison was run; the tests do not establish
sensitivity to weakened orderings. No hardware ACK, real raw codec/lifetime,
actual CPU switching, multiple generations, or exhaustive Shuttle schedule is
covered. This does not replace the existing TLA+/native witnesses.

Observed: offline `CARGO_BUILD_JOBS=2 cargo test --offline --manifest-path
formal/ring-proof-kernel/Cargo.toml resident_custody_audit_concurrency --
--test-threads=1` passed four tests; `python3 formal/check-ring-proofs.py`
passed (112 sources, 332 proofs). Cargo emitted four existing private-interface
warnings in other lanes. Files: `formal/ring-proofs.d/resident_custody_audit.tsv`,
`formal/ring-proof-kernel/src/resident_custody_audit_concurrency.rs`,
`formal/ring-proof-kernel/src/lib.rs`, and this evidence file.
