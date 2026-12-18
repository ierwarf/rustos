# Shared library cache and boot prewarming

## Approved direction and current boundary

Library contents, prewarm selection, I/O, read-ahead and eviction are Ring3
`pagerd`/VFS policy. Ring0 provides generic source-frame capabilities, private
COW leaf installation, generation checks, charging and TLB-safe lifetime.
The same mechanisms are intended for Windows section/views; ELF, PE, Linux
paths, and library popularity are not kernel policy.

**Current integration:** Boot prewarming and mmap-time reuse of admitted
immutable library pages are live and have bounded KVM evidence. General
fault-driven file miss I/O is a separate path and is not established by that
probe. See [live file mappings](#live-file-mappings-what-exists-and-what-does-not).

## Boot plan

`tools/xtask/src/stage/library_cache.rs` derives potential consumers from the
actual isolated final-loader selections, after linker-cache generation and
baseline libc/loader verification. It writes `/etc/pagerd/library-cache.conf`
before signing the early-system closure and before FAT serialization. This
file is in the early-system authenticated allowlist. The warm worker reads
this policy once VFS is available. Allowlist membership alone does not prove
that a particular library was selected or its contents published.

The ABI library-read decoder shares one opcode/deadline discriminator
between native request fields and exact-size frame bytes. Compat treats a
full-size library request with a nonzero deadline as queued, even when vfsd
later rejects its fields; transport is not read authority. Vfsd still owns
generic VFS framing, sender validation and backing policy. The cold payload
check rejects a wrong reserved field or declared identity length before
checking expiry, then accepts only one canonical demand-eligible identity.
A warm request has a zero deadline and stays on the receive owner.

The warm worker must send the current `VFS_IPC_ABI_VERSION` on every library
read. A zero-initialized/version-zero request is rejected by vfsd's ordinary
wire validation with `EINVAL` before the manifest or file is read; retrying
that request cannot warm the cache. The 2026-11-27 static correction sets the
shared ABI version while retaining service-owner, identity, length and digest
validation. Runtime cache residency and hit-rate improvement remain unmeasured.

`libs/rustos-library-cache-policy` is a no_std host/Ring3 dependency, not a
kernel dependency. Its versioned, bounded parser is shared by the stage producer
and the pager consumer. Selection defaults are:

- At most **32 MiB** of page-rounded boot cache residency, **4 MiB** per file,
  **128** entries and at most **16 pages** of lazy read-ahead. The accepted
  configurable budget cannot exceed the mechanical source envelope of
  **16,384 pages / 64 MiB**. Default warming leaves at least half available
  for lazy sources; eviction remains Ring3 policy.
- The small ubiquitous ABI runtimes libc/libm/libdl/libpthread/librt/libgcc_s/
  libstdc++ are initial common candidates. Other system libraries require at
  least two distinct application installations among staged dependencies.
- All helpers/shared objects within `/apps/NAME` or `/opt/NAME` count as one
  potential application. Eleven Chrome ELF roots do not imply eleven users.
- Common candidates, then larger consumer counts, then smaller files, then
  lexical paths define deterministic selection. Rejection spends no budget;
  a later small candidate can still fit. App-private, rare and large libraries
  are not prewarmed; this does not imply a lazy file-fault implementation.
- This is deliberately an **initial static policy**, not measured runtime heat.
  Runtime hit/miss/read/supply/eviction counters must inform future tuning;
  do not claim a dependency count measures frequency of execution.

The header is `rustos-library-cache-v1`, followed by tab-separated budget,
maximum file size, maximum entries, minimum application count and read-ahead.
Each subsequent line is byte length, lowercase SHA-256, and an absolute UTF-8
path. Newline termination is required; controls, CRLF, dot components, path
escapes, duplicate paths, unknown policy/version, overflow and page-rounded
budget violations fail parsing. A plan is **not mapping authority**: the pager
must independently obtain an immutable provider capability with exact backing
identity/generations and verify each warm payload before cache publication.

## Ownership invariants and future lazy behavior

Pager registration cannot wait for VFS: pagerd starts first in the bootstrap
control graph. A bounded warm worker must wait for VFS readiness without blocking
control/fault service or creating a syscalld receive-owner re-entry dependency.
Prewarm loads each eligible file once into shared clean source pages. Read-only
views alias those pages; private writes allocate their own COW replacement.
Cold/large files load only touched pages, with bounded optional read-ahead.
No file is made immutable merely because its basename resembles a library.
Mutable providers need coherent invalidation/truncate handling or remain on an
explicitly named existing eager contract, never a silent security downgrade.

Cache identity includes provider, object identity/generation, content generation
and page offset, not FD number or path alone. Service publication epochs and
backing-generation changes must invalidate old source authority. Closing the
original application FD must not destroy a live view's backing authority.
Unmap/fork/exec/restart/deadline cancellation must use the existing generation
and installer-permit rules; no late mapping into a replacement MM is permitted.
Source eviction closes new source pins, not existing private views. The MM
ledger retains their physical frame until the last TLB-safe leaf release.
Source rights allow READ and optional EXECUTE, never WRITE. A writable private
view only needs read access to the immutable source; its eventual write targets
a separately owned COW frame. This allows one R/X source to serve both code
and private writable views without incompatible source permission variants.
Warm cache must stay budgeted and reclaimable, not an unbounded permanent pin.

**Registry heap accounting.** The registry's per-object page-token arrays are
ring0 heap. They are billed to the Job of the service that creates the object
(pagerd) as `kmem_charge::Class::LibraryObject` (ABI
`JOB_KMEM_CLASS_LIBRARY_OBJECT`, 8), 8 bytes per page, charged in
`Registry::create` before the allocation. A refusal returns `ENOMEM` with no
slot, reservation or charge; pagerd's warm path already maps `ENOMEM` from
create/supply to a budget refusal (skip with a report, stop warming), not a
failure. The charge lives in a `Meter` owned by the object, so retire and
lease-replacement drops refund exactly once under the registry lock (the meter
is lock-free); a repeated retire is `Stale` and refunds nothing. The fixed slot
array is static, not heap, and is not billed; supplying pages allocates no
registry heap (frame bytes are charged through the frame-source group).
loaderd sets budgets only for application Jobs, so pagerd's class limit is
unlimited by default; the existing `MAX_RESERVED_PAGES` / object-count bounds
remain the mechanical cap until an operator sets a limit.

## Live file mappings: what exists and what does not

Implemented design (differs from the earlier memfd-record plan; no memfd exists):

1. **Identity.** vfsd attests an immutable-volume file identity
   (`VfsFileIdentityWire`: volume, object, generation, storage epoch, mount
   generation, length, immutable flag) from the storage layer's read map, never
   from a path hash. `VFS_IPC_OP_FILE_IDENTITY` (26) answers by `remote_id`;
   `VFS_IPC_OP_LIBRARY_READ` (27) is pagerd-only (`validate_service_owner`) and
   returns identity plus bytes at a page-aligned offset (at most 15 pages). Early-system
   image files (libc, libgcc_s) have no storage read map, so vfsd attests them
   as volume `VFS_EARLY_SYSTEM_VOLUME_ID`, object = SHA-256 prefix of the
   image-relative path, generation/epoch/mount_gen 1, immutable; the image
   length must equal the requested length. FILE_IDENTITY is bound to the
   client's pid: only syscalld may send it naming another pid (tid must match),
   because the mapping broker asks on behalf of the guest that owns the handle.
   rootd routes PAGERD to VFSD for the library read op only.
   Cold reads carry the exact attested identity and fault's absolute end.
   The kernel forces that wire shape onto its process-owned queued reply lane;
   vfsd validates the live pager sender and hands the one-shot reply to bounded
   file workers. No worker consumes a receive-thread rendezvous reply. The
   warm path retains its old request/reply contract. Cold workers check the
   mounted source and generation again after reading; only an exact immutable
   map may reuse the existing sealed executable snapshot, without storage IPC.
2. **Registry.** `kernel/compat/src/library_cache.rs` holds at most 128 sealed
   objects, 1024 pages each, 12288 reserved pages total, built through
   `SYS_RUSTOS_LIBRARY_OBJECT` (create / supply_page / seal / retire), which
   needs PagerPolicy and the live pagerd lease. Pages are frame-source tokens
   owned by the pager lease epoch; an object is invisible until sealed; a lease
   change drops the old owner's objects. The kernel zero-fills the EOF tail and
   does not hash: pagerd verifies sha256 against the manifest before sealing.
3. **Binding.** syscalld names only a candidate (`MM_BROKER_OP_BIND_LIBRARY`,
   advisory, errors ignored). The kernel asks vfsd for the identity of that
   handle's `remote_id`, matches it exactly against sealed objects, and stores
   the result in the `RemoteVfsHandle` (`LibraryBinding`). There is no
   revocation list: the binding dies with the handle (close/exec/exit/fork
   follow handle rules). The content hash is not part of the vfsd match; the
   immutable-volume identity is, and pagerd already bound hash to identity.
4. **Serving.** `broker_map_file_private` aliases at mmap time, not on fault:
   the fault path is IRQ-off and `map_cached_private_file_cow_at` needs normal
   context. Under the request lease it pins all pages of the range (all or
   nothing), publishes the `FILE_PRIVATE` VMA, then installs read-only COW
   leaves; any failure unmaps and falls back to the eager copy. Only
   page-aligned, read-capable mappings inside the file's pages qualify. A write
   COW-copies into a separately owned frame; fork COW-clones installed leaves
   and the child holds no pin.
5. **Policy.** pagerd reads `/etc/pagerd/library-cache.conf` on a separate warm
   thread once vfsd is up (`services/pagerd/src/library_warm.rs`): attested
   identity and manifest length must match, bytes stream through sha256, pages
   are supplied, then the object is sealed; any refusal retires it. A row read
   that answers EAGAIN/ENODEV/ENOSYS (boot volume's storage not serving yet)
   retries the whole run every 250 ms (<= 60 s); an already-published identical
   object counts as warm. The thread is created with `rustos_svc_runtime::worker`
   (raw `clone`; the entry pointer is passed in r12 because `syscall` clobbers
   rcx/r11). Every outcome logs once: `warmed`, `sealed nothing stage= code=
   refused=` (stage = `library_warm::Stage` ordinal), `manifest refused`, or
   `gave up`. 1-vCPU KVM boot: `pagerd: library cache warmed`.

**Demand objects (2026-11-23; unit-tested, not yet KVM-verified).** Large private
mappings of immutable-volume files that pagerd did not warm (Chrome's 306 MB
image, mapped ~10 times per launch at 70-95 ms each by the eager copy) are
served from a shared, page-granular object instead:

- *Policy (syscalld, `mmap_policy::library_demand_candidate`):* a readable,
  page-aligned `MAP_PRIVATE` file mapping of at least 1 MiB sets
  `MM_BROKER_BIND_FLAG_DEMAND` in `RustosMmBrokerArgs::flags` and passes its
  length in `len` on `MM_BROKER_OP_BIND_LIBRARY`. Smaller mappings still bind to
  an object that already exists but never create one.
- *Mechanism (ring0, `library_cache.rs` + `mm_broker_ops.rs`):* when vfsd's
  exact attestation matches no warm object, `Registry::create_demand` creates a
  `State::Demand` object (immutable volume only, at most 512 MiB, 32 objects,
  65,536 resident pages across all, least recently used evicted first; token
  words allocated per 512-page chunk and billed to the creating Job). It is
  filed under the live pagerd lease (`FrameSourceOwner{PAGERD, epoch}`), so a
  pager restart withdraws it, but pagerd neither creates, fills nor retires it.
  The binding then points at it like any warm object.
- *Fill:* before pinning, `map_library_alias` calls `fill_demand_pages`. Missing
  pages are *claimed* in runs of up to 64 (`claim_gap`; a concurrent mapper of
  the same range waits up to 3 s, then copies privately), read through
  `read_source_range` (same source and path as the eager copy) and supplied once
  (`supply_claimed`, kernel zero-fills the EOF tail). A failed or refused fill
  `unclaim`s its pages; free memory below 128 MiB + the run refuses growth.
  Only after the whole range is resident does `pin_range` succeed (a claimed or
  empty page is `Incomplete`, never served).
- *Serving* is the existing alias path unchanged: pager `FILE_PRIVATE` VMA,
  read-only COW leaves, write copies one page, fork clones leaves, eviction only
  withdraws the cache's own reference. Every refusal falls back to the eager copy.
- `FRAME_SOURCE_TABLE_SLOTS` (kernel table) is now 81,920; `FRAME_SOURCE_MAX_LIVE`
  stays the pager's 16,384 envelope that the boot plan is validated against.
  The kernel table starts zero-filled in `.bss`, not in the file-backed part
  of the signed boot ELF. Cold reclaim supplies the kernel release routine;
  slot capacity, storage lifetime and descriptor/charge custody are unchanged.
- Counters: any failure reports once per boot as milestone `library-alias-declined`
  reason 7 (`DemandUnavailable`, detail `stage << 32 | code`; stages 1-3 create,
  4-11 fill) and reason 2/3/5/6 as before.

Runtime-proven (KVM 1 vCPU, `cargo xtask kvm-smoke --library-map-probe`,
`apps/libmapprobe`, kernel diagnostic `SYS_RUSTOS_LIBRARY_MAP_PROBE` honoured
only for `/apps/libmapprobe/libmapprobe.elf`): libgcc_s (45 pages, 1296-byte
EOF tail) mapped through the bound-fd path is served by aliasing without a
copy, matches the manifest sha256 and an independent read() oracle; a second
independent mapping and a fork child hold the same physical frames read-only; a
parent write copies exactly that page and the child's frame is unchanged; the
EOF tail is zero; a fork child that unmaps two middle pages (splitting the
alias VMA) can fork a grandchild that reads every surviving page; a fork after
a private write works; munmap/exit return all leaves and frames. Marker:
`library-map-probe: shared frames=45 cow-isolated eof-zero exit-clean`.
The probe is off by default (needs the `libmapprobe-v1.env` contract written by
`--library-map-probe`).

Fork semantics (defined and tested): an alias VMA is fully populated at mmap,
fork clones every leaf, and no live path removes a leaf without removing its
VMA (madvise is a no-op in syscalld), so there is no demand-miss state to
inherit; the child needs no pin. A fault inside such a VMA would indicate a
broken invariant and goes to the pager rendezvous, where pagerd denies
(SIGSEGV), never to a fabricated page.

Retention policy (pagerd, `services/pagerd/src/library_custody.rs`): the kernel
exposes `LIBRARY_OBJECT_OP_PRESSURE` (free/min/denials/reserved) and does only
cold reclaim at retire. pagerd's custodian subscribes (`LIBRARY_OBJECT_OP_PRESSURE_SUBSCRIBE`:
`object` is its own endpoint, `page_index` the high-water threshold) and parks on the
kernel's edge latch; `LibraryPressureWire.pressure_low` reports the latch, and while the
cache is short or the latch is low with objects held it re-reads every 100 ms. Idle
re-reads are a 30 s backstop. When free pages
fall to 32x the minimum (~490 MiB; a hog drains the 8x margin in under one
second, measured) it retires the coldest objects (highest manifest rank,
larger first) until the shortfall is covered, logging
`pagerd: library cache reclaimed objects= pages= free= kept=`. Retirement is
permanent for the lease (no re-warm). See the bounded reclaim proof below.

**Cold demand faults (current path).** A resident page can be mapped without
VFS. On a cold file/image fault, the kernel dispatches an exact VMA/fault token;
pagerd asks for its attested file identity and reads up to 15 pages. Its request
to vfsd carries that identity and the original fault's monotonic deadline.
Neither the IPC nor downstream storage read renews it. vfsd rejects an overdue
request before read admission and requires the exact bytes before publishing.
Bootstrap-image reads are detached. FAT data reads use an owned read map outside
the global namespace lock, verifying the mounted provider, map generation, length
and absence of mutable overlays before and after I/O. A replaced source may not
fall back to a path read. Kernel supply still validates the fault token and
rights and owns frame publication; pagerd returns the COW grant, not a PTE.
The background warmer still uses its own bounded path-based request. The cold
read's receive turn is still synchronous; detaching it from the receive owner
is separate from detaching the global storage lock. Re-warming retired objects
after pressure remains unsupported.

Reclaim proof (runtime-proven, 1 vCPU; the probe maps before the hog's 3 s start delay):
`pagerd: library cache reclaimed objects=6 pages=1438 free=107552 kept=0`,
`library-map-probe: reclaim-survived sealed=6->0 checks=10 pages=45`, then
`rootd: oom killed` exactly the hog:
`cargo xtask kvm-smoke --oom-hog --library-reclaim-probe` writes the contract
with `mode=reclaim`; `libmapprobe` holds a live alias mapping, re-verifies its
sha256 and frames every 500 ms until the registry shrinks, then logs
`library-map-probe: reclaim-survived sealed=A->B checks=N pages=P`. The harness
also requires `pagerd: library cache reclaimed`. If the hog does not push free
pages under 32x the minimum, the probe fails after 90 s with
`no library object was reclaimed under pressure`.
- Mutable providers and non-volume files keep the eager copy.

## Acceptance

Host policy tests cover common/rare/large selection, full-page billing, bounded
entries, malformed input and deterministic selection. The ignored Chrome staging
test hashes every hint target and serializes/reopens every FAT file, including
the plan. This proves the producer representation, not the live consumer.

Required runtime evidence still includes warm-source hits without repeated VFS
reads, two independent views sharing actual frames, private-write isolation,
rare/large lazy reads, source/revoke/close/unmap lifetime, restart/cancel refusal,
and no retained-page leak after reclamation. Compare the same workload/profile
for timing claims; counters for aliased/copied bytes are not storage throughput.

Primary references: [Linux mmap](https://man7.org/linux/man-pages/man2/mmap.2.html),
[Windows section objects/views](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/section-objects-and-views),
and [Zircon pager page supply](https://fuchsia.dev/reference/syscalls/pager_supply_pages).
The local sources remain authoritative for which parts are actually connected.
