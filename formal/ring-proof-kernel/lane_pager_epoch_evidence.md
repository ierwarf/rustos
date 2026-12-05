# Pager range rewrite model boundary

`pager-rewrite-scan` invokes the production `RangeRewrite::begin`, Drop, and
`read_rewrite_epoch` through the registry-retargeted source. A single initialized
process cell substitutes for the real directory; one relaxed atomic models a
slot or tree value being withdrawn and replaced during one serialized rewrite.
A scan that actually reads the temporary value must not return it as stable.
The modeled scan is deliberately narrower than `lookup_slot`: it does not run
its B-tree, slot sequence, permissions, installer permits, process reuse, PTE
operations, or asynchronous fault completion. It assumes the observed atomic
write is sequenced between begin and Drop. It does not establish liveness or
prove correctness of an arbitrary multi-field B-tree traversal.

The writer's SeqCst fence and reader's Acquire fence matter for relaxed scan
values. Loom exploration uses the repository's three-preemption bound and has
known limitations modeling the full SeqCst order; Shuttle samples 3,000
schedules and is not a weak-memory proof. A passing result is not a complete
hardware memory-model proof. The native `actual_*` VMA tests independently
exercise real lookup, rollback, and exhaustion, but are not concurrent model
checks. The compat fault-around native tests only check supplied frame return,
not the real asynchronous completion lifecycle.
