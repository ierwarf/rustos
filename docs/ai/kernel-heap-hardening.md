# Kernel heap hardening

Owner: `kernel/mm/src/memory/heap.rs` and `heap/tracker.rs`. The module header
in `heap.rs` is the contract; this note records the threat model, what each
control answers, what is not done, and the references the design follows.

## Threat model

Ring0 heap memory-safety bugs (overflow, use-after-free, double free,
uninitialised reads) and ring3-driven exhaustion. Ring3 reaches the kernel heap
through syscall-attributable allocations; kernel code is not formally proven
memory safe, so a bug must be detected where it happens, not later where it
corrupts something else.

## Controls (implemented)

| Control | Where | Answers |
| --- | --- | --- |
| Exact-layout provenance table, quarantine of freed addresses | `tracker.rs` | invalid / double / mismatched free |
| Table grows with the live-span count (half-load doubling, backend block, retired block returned) | `HeapCore::grow_tracker` | fixed 65,536-span ceiling that panicked the kernel under a Chrome session |
| Free class blocks are zero; zero at free and when leaving the buddy | `HeapCore::scrub`, `zero_fresh` | stale kernel data leaking into new objects (`init_on_free` / `init_on_alloc` class), uninitialised reads |
| Cached block verified zero on reuse | `verify_untouched` | write after free |
| Class slack past the requested size must stay zero at free | `scrub` | linear overflow into slack without any extra metadata |
| Reuse order drawn from the newest 8 cached blocks by a per-CPU boot-seeded stream | `Magazine::pop_randomized` | predictable reuse for use-after-free grooming |
| Rejected frees and corruption panic (allocation-free path) | `GlobalAlloc::dealloc`, `heap_corruption` | continuing with a confused owner; silent release builds |
| Allocation-failure panic reports heap pages, spans and tracker slots | `handle_alloc_error` | an OOM that said only "size=4096" |
| `mem-account-heap-spans` milestone | `pager.rs` | leak vs. load question for the live-span count |

## Not done, with reason

- **Spans above 2 KiB** come straight from the buddy: not zeroed, no slack
  check. Zeroing megabyte `Vec`s on free is a real cost; a guard-page region
  for them belongs with the KFENCE-style pool below.
- **Sampling guard-page pool (KFENCE).** Needs a reserved kernel VA range, PTE
  toggling and a `#PF` hook next to `kernel_stack::handle_page_fault`. It is
  the one control that gives precise out-of-bounds / use-after-free reports on
  large objects; not started.
- **Type isolation (XNU `kalloc_type`, Linux random kmalloc caches).** The
  global allocator sees only a `Layout`. Real isolation needs typed caches for
  the hot kernel objects (task, VMA, endpoints) and is a refactor of those
  owners, not an allocator change.
- **Out-of-line buddy metadata.** `buddy_system_allocator` keeps free-list links
  in the free blocks; an overflow into a free large block is not detected.
- **Failure policy.** Kernel allocation failure is still a panic
  (`handle_alloc_error`); ring3-attributable growth is bounded by the Job
  `kmem_charge` classes, not by a heap reserve. A per-Job `Heap` class (charge
  target set at syscall entry) is the structural fix; not started.

## References

- Linux KFENCE: <https://docs.kernel.org/dev-tools/kfence.html>
- Linux SLUB hardening (`SLAB_FREELIST_HARDENED`, freelist randomisation,
  `RANDOM_KMALLOC_CACHES`, `init_on_free`):
  <https://lkml.indiana.edu/hypermail/linux/kernel/1605.3/01939.html>,
  <https://patchwork.kernel.org/project/linux-hardening/patch/20170623015010.GA137429@beast/mbox>
- Apple XNU `kalloc_type`:
  <https://security.apple.com/blog/towards-the-next-generation-of-xnu-memory-safety/>
- GrapheneOS `hardened_malloc` (zero on free, write-after-free check, slab
  canaries, out-of-band metadata, random slot selection):
  <https://github.com/GrapheneOS/hardened_malloc>
- LLVM Scudo (header checksum, quarantine, randomisation):
  <https://llvm.org/docs/ScudoHardenedAllocator.html>
- Rust fallible allocation (RFC 2116 `try_reserve`):
  <https://rust-lang.github.io/rfcs/2116-alloc-me-maybe.html>
