# Pager grant claim/cancel boundary

`mm-grant-claim-cancel-custody` executes the production `take_frame_grant`
and `cancel_frame_grant` wrappers with the production grant registry and fault
pool, under Loom and Shuttle. It races one take against one cancellation of a
pool-origin grant, checks that exactly one succeeds, and checks that the winner
receives or returns the exact frame. The allocator is a rejecting test shim;
the test drains an initialized pool before the race and does not exercise the allocator fallback.

This does **not** model physical page bytes, PTE publication, VMA permits,
fault-slot claim/cancellation, donation release, scheduler wake, IRQ exclusion,
or hardware TLB behavior. In particular it is not an end-to-end fault
completion or wake witness. The registry's slot and frame identities are atomic;
no claim is made about tracked non-atomic page payload.
