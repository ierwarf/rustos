# Service allocator upper-path witness

`allocator-upper-mapped-concurrent` executes the production allocator and
production `AllocLock` on a 1024-byte host-backed region. Two threads each
allocate, write/read a byte and free; the Loom variant wraps the actual backing
region in a tracked `UnsafeCell`, with the tracked mutable access spanning the
entire production locked metadata operation. Shuttle runs the same operations
with an ordinary cell. The initialization and grow callbacks do not call the
kernel. The registry's second proof name covers the same scenario as a source
closure requirement for the separately included lock.

The harness models a yielding retry in place of futex wait and has no real
futex wake, mmap, page faults, or hardware scheduling. It does not test growth,
realloc, multiple regions, arbitrary layouts, or a live-allocation overlap
assertion. Raw client payload accesses are not tracked by Loom; only the
free-list metadata critical-section lifetime is tracked. The normal Loom
preemption bound is three; Shuttle samples 3000 schedules. The backing is a
fixed host allocation, not an actual service mapping.
