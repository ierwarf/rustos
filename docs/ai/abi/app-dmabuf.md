# Application DMA-BUF import (Wayland `zwp_linux_dmabuf_v1`)

Status: the verified virtual KVM lane exercises Ring0/Ring3 and the DVM C
exporter for linear single-plane ARGB8888/XRGB8888, including Wayland import
and exact range retirement. This is the CPU-produced application-buffer
path, not evidence of app GPU rendering. See [G0 backing evidence](../chrome-gpu-g0-evidence.md).

## Architecture (approved; preserves single-atlas composition)

* Authority is a RustOS kernel capability (`KernelHandle::DeviceBuffer`,
  `kernel/ps/src/user/handles/device_buffer.rs`). Nothing a client, the DVM, or
  `libs/driver-domain-protocol/src/app_buffer.rs` (`DvmAppBuffer`, 64-byte
  record) states is authority: the record only describes a range the kernel
  already holds.
* Ring0 supplies mechanisms only: one persistent aperture registry (rights,
  generation, revoke, mapping holds, reclaim), the exact devmgrd publication
  lease, the BAR2 mailbox, user mapping with TLB-synchronous teardown, `pread`,
  `fstat` identity and scrub. Policy (who may allocate, size limits, timeout
  and retirement driving) is `services/devmgrd/src/app_buffer.rs`.
* Composition splits cleanly by backing capability:
  * `APP_BUFFER_STAT_RDEV` (`KernelHandle::DeviceBuffer`): CPU-produced buffers copied into compositor-owned pixels by the bounded snapshot workers.
  * `VIRTGPU_PRIME_STAT_RDEV` (`KernelHandle::VirtgpuPrime`): DVM virgl GPU DMA-BUFs imported into `uiserver` without `pread`/pixel copies, bound as `DVM_GPU_SOURCE_FLAG_EXTERNAL_VIRGL` sources in `RSGPU001` batches (`DISPLAY_IOCTL_GPU_SUBMIT_EXT`, Ring0 stamps `export_id`/`provider_generation` and holds custody until slot retirement, deferring `wl_buffer.release` until all slot leases drop), and sampled in `rustos-dvm-display` via cached `EGLImage` textures fetched over `/run/rustos-dvm/gpu-rpc-prime.sock`.

## Aperture

512 MiB shared writable virtio-pmem, adjacent to (and disjoint from) the
read-only atlas pixel pool. Both windows sit in QEMU's device-memory region, which
starts at the first 1 GiB boundary at or above the end of guest RAM and never
below 4 GiB (`driver_domain_protocol::dvm_pmem_base`). With the default 2 GiB
RustOS guest that is the historical `0x1_0000_0000` pixel pool and
`0x1_2000_0000` app aperture; a larger guest (`KVM_RUSTOS_MEMORY_MIB`, 2048..=32768,
`cargo xtask kvm-run`/`kvm-smoke` only) moves both up. The kernel derives the base
from `phys::boot_ram_top()`, xtask from the q35 RAM split (RAM >= 2816 MiB keeps
2 GiB below 4 GiB). The DVM (Linux) guest and the physical supervisor keep 2 GiB. Display installation runs `verify_aperture()` before exposing the app pool.
The physical allocator must own no frame of the range
(`phys::range_overlaps_boot_usable`) and a modern virtio-pmem PCI function
(1af4:105b) must report that **exact base and size** through its device-specific
config capability. The separate atlas pmem function is not evidence. A
missing or mismatched config disables app-buffer exports/mappings but not
desktop output. Broker and mmap paths only read the successful verdict; they
do not map PCI registers or probe BARs. This is a guest address check, not
proof that a physical GPU IOMMU can map the same pages.

## Allocation (client -> devmgrd -> broker -> DVM)

1. Client calls `SYS_RUSTOS_APP_BUFFER_ALLOC` (`RustosAppBufferAllocArgs`:
   width, height, stride, format), normally through `libs/rustos-app-dmabuf`
   (see "Client library"). The kernel first checks the per-holder quota (below),
   stamps pid/tid and calls devmgrd (`DevmgrdAppBufferRequest`); devmgrd refuses
   a pid/tid that is not the IPC sender.
2. `devmgrd` validates (linear XRGB/ARGB, <=8192 px, stride >= 4*width, 4-byte
   aligned, <= 64 MiB) and drives the broker `SYS_RUSTOS_APP_BUFFER_BROKER`
   (devmgrd-only; the caller must own the live devmgrd endpoint). BEGIN
   allocates from the registry, reserves an invisible fd slot, and publishes
   the record to the DVM mailbox under `with_devmgrd_publication` (owner pid +
   endpoint epoch + `DevicePolicy`). Request and reply are bound by the mailbox
   sequence; only the matching acknowledged sequence is accepted.
3. TAKE commits the fd only on a timely reply and under the same live
   publication lease. Past the 500 ms deadline, owner/epoch change, provider
   error or lost lease the slot is cancelled and the range is revoked at the
   DVM; the range stays quarantined until the DVM acknowledges that its final
   dma-buf reference is gone. TAKE and CANCEL continue to identify the original
   BEGIN sequence during retirement, even when the provider revoke has a new
   mailbox sequence; a different request is rejected before retirement work.
   WAIT observes that exact original sequence without consuming a response;
   it parks on the display completion interrupt, rechecking the mailbox after
   registration and waking at the allocation deadline or its bounded caller
   timeout. Interrupts are hints: only TAKE consumes and validates a response.
   Internal REAP does not carry a client sequence. `ECANCELED` from TAKE means
   "retired, no fd". On any other unsuccessful TAKE, devmgrd issues CANCEL
   for the original sequence before abandoning the request, including when the
   provider is unavailable; otherwise a later REAP could commit an orphan fd.
   REAP is event-driven. `WAIT_RETIRE` (sequence 0, bounded 1..=2500 ms)
   parks on the same display interrupt for the response of the retirement REAP
   left in custody and never consumes it; REAP alone advances custody. Idle
   reaping parks on the kernel teardown epoch: every release of a
   `BufferCapability` or `BufferMappingHold` bumps it after the reference
   count dropped, then wakes the single registered waiter (`TEARDOWN_EPOCH`
   returns it, `WAIT_TEARDOWN` parks until it differs from the caller's
   token, `timeout_ms` 0 = unbounded). devmgrd's watcher reads the epoch
   before queueing a reap, so a release in between ends the park at once.
   Withdrawal of the exact devmgrd service publication wakes both mailbox
   and teardown waiters; they refuse the retired lease after revalidation.
   The teardown reference-count epoch is not advanced by authority changes. The
   only remaining timer is a 250 ms retry backoff after a REAP that failed or
   exhausted its budget (provider outage, scrub refused); a quiescent worker
   parks on requests and teardown events only. Reclaim also needs the
   provider response, which `WAIT_RETIRE` covers; the provider-restart edge
   is observed through the display interrupt/transport revoke publish.
4. The reply carries exactly one transferred handle; the kernel installs it
   only if it is a `DeviceBuffer`, and only if the caller's table is still under
   quota at that instant (the quota check and the install are one critical
   section on the caller's handle table; on refusal the transferred handle is
   dropped and the caller gets `ENOMEM`).

Concurrency: devmgrd fronts the broker with one worker and a bounded queue
(`QUEUE = 4`, overflow is refused with the reply capability released). The
broker intentionally holds a single pending allocation because the BAR2 mailbox
carries one outstanding record; a second `BEGIN` while one is pending or still
retiring is `EBUSY`; devmgrd drains retirement before each request (bounded
50 ms) so the client sees `EBUSY` only if a retirement outlasts that. A deeper broker queue would need a multi-slot mailbox in
the DVM exporter and is not implemented.

Per-client quota: a process may hold at most `APP_BUFFER_CLIENT_QUOTA_BYTES`
(128 MiB) of distinct app DMA-BUF allocations in its descriptor table
(`HandleTable::device_buffer_held_bytes`; duplicates of one allocation count
once, revoked capabilities still count until closed). This is a per-holder cap. Each
installed allocation is additionally billed to the caller's Job as
`kmem_charge::Class::DeviceBuffer` (ABI `JOB_KMEM_CLASS_DEVICE_BUFFER`, loaderd
budget 256 MiB), charged in the same critical section as the quota check and
install (refused as `ENOMEM`, refunded if install fails). The charge is stored
on the allocation, stays with the original Job across duplicates, forks and
transfers, and is returned only by `BufferPool::reclaim_after_scrub`, so a
revoked-but-unreclaimed range keeps counting. Passing descriptors to another
process therefore cannot cycle allocations past the Job budget; the 512 MiB
registry and devmgrd's 64 MiB per-buffer bound still hold.

## Client visibility

* `fstat`: `S_IFCHR`, `st_rdev = APP_BUFFER_STAT_RDEV`, `st_dev` = provider
  generation, `st_ino` = allocation id, `st_size` = capability length.
* `mmap(MAP_SHARED)`: syscalld plan `DeviceShared` -> `broker_map_device_buffer`.
  Offset/length/rights/revocation are checked against the capability
  (`admit_mapping`); the physical address derives only from the kernel record.
  The mapping record (`ProcessState::device_buffer_mappings`) holds the
  capability mapping count. Release happens only on `Drop` of the hold, which
  runs (a) in the munmap post-unmap callback, after the synchronous shootdown,
  and (b) with the retired execution payload after the root is reclaimed (exec
  and exit). A leaked hold quarantines the range forever (fail closed).
* `fork`: device-buffer mappings are not inherited (no child PTEs, no custody);
  the child must receive its own handle. Handles are `FD_CLOEXEC`.
* `pread`: bounded kernel copy under a whole-capability hold; `ESTALE` once
  revoked.
* Revocation does not force-unmap existing client mappings (a deliberate
  decision, not an omission): it closes new admission and keeps the range
  unreusable until every mapping, capability reference and the DVM export are
  gone, then the kernel scrubs (zeros) the range outside the registry lock and
  only then frees it for reuse. In the DVM, replaying an exact revoke with a
  newer mailbox sequence retargets the final-release ACK without closing the
  relay FD twice or acknowledging a live export. A late release may not
  replace a newer mailbox response. A nonmatching revoke overlapping a live
  export fails with `ESTALE`, rather than certifying the range as unused.
  A revoked-while-mapped client therefore keeps
  access only to its own quarantined range, never to another client's data;
  the cost is availability (a client that never unmaps holds the range until it
  exits or execs). Synchronous revoke would reuse the munmap shootdown path
  across processes and is not implemented.

## Client library

`libs/rustos-app-dmabuf` is the single client-side owner of the allocation
syscall. `AppDmabuf::allocate(&KernelSource, w, h, Format)` validates geometry
(stride = 4*w, nonzero, <= 64 MiB), calls the syscall, then refuses anything
that does not `fstat` as the genuine handle (`S_IFCHR`, `APP_BUFFER_STAT_RDEV`,
`st_size` >= image), and maps it read/write. `apps/wayclick` uses it when
`RUSTOS_WAYCLICK_DMABUF=1`: it binds `zwp_linux_dmabuf_v1` v3, allocates two
linear ARGB8888 buffers, fills pixels through the mapping and imports each with
`create_immed` (fd over SCM_RIGHTS). If requested and allocation or import
fails, wayclick stops instead of presenting through `wl_shm`.

There is no libgbm/DRM shim: Chrome's GBM path is not connected to this
syscall. The library is the intended surface for such a shim.

## Wayland import (`services/uiserver/src/wayland/dmabuf.rs`)

Advertises `modifier(ARGB8888|XRGB8888, LINEAR)` (v3). `create`/`create_immed`
require: exactly plane 0, modifier LINEAR, flags 0, supported format, fd
`fstat` identity above, geometry fitting `st_size`, and a one-byte `pread`
probe (stale/revoked -> reject). `create` failures send `failed`;
`create_immed` raises `invalid_format`/`out_of_bounds`/`invalid_wl_buffer`
after consuming the new id. The imported fd is the pool of an ordinary
`BufferData`; `wl_buffer.release` follows the `wl_shm` snapshot-complete rule.
Cancellation of a queued snapshot can release immediately, but cancellation of
an in-progress read defers release until the worker returns. Queue cancellation,
worker completion, and deferred-release custody are serialized by the snapshot
service lock. A cancelled late completion is discarded. The Loom/Shuttle
custody witness models these software transitions and a tracked read payload;
it does not model kernel `pread`, revoke, Wayland event delivery, or GPU fences.
A second use of a params object is `already_used`.

## DVM exporter (C)

`rustos_dvm_ivshmem_uio.c` consumes the mailbox, validates the record, refuses
overlapping live exports, zeroes the range, exports a real dma-buf (coherent
attach/map only, `begin/end_cpu_access` barriers, `mmap`), and on revoke
acknowledges only from the dma-buf `release` callback. The relay
(`rustos-dvm-display.c`) holds the fd until the exact revoke.

## KVM probe (`kvm-smoke --app-dmabuf-probe`)

Opt-in; implies `--gui-dvm-surfaces` (the app aperture exists only in that
topology). xtask writes the private contract
`system/registry/system/appdmabuf-probe-v1.env` (`contract=rustos-appdmabuf-probe-v1`)
on the per-run boot disk; `apps/wayclick` reads it and, only then, presents
through app DMA-BUFs, sends a forged descriptor (a pipe) with the non-immediate
`create`, and closes the Wayland connection after a frame is presented and a
buffer released, then runs the backing round trip described below. The
production image has no such file. Only the armed probe retries startup
`ENODEV` for up to five seconds while the display provider reaches readiness.
Required markers, in this order (`tools/xtask/src/kvm/app_dmabuf_probe.rs`
validates matching export and revoke acknowledgements and requires the
exported range to be scrubbed **after** its post-use revoke ACK):

Kernel markers are debug milestones (the only kernel channel that reaches
debugcon): `name=... arg0= arg1=`; ranges are packed as
`(offset pages << 32) | length pages`.

1. `name=app-dmabuf-export-published arg0=seq arg1=packed range` (kernel mailbox)
2. `name=app-dmabuf-export-ack arg0=seq arg1=0` (DVM response read by the kernel)
3. `name=app-dmabuf-allocation-granted arg0=fd arg1=length` (kernel installs the fd)
4. `wayclick: app-dmabuf allocated index=` (client mapped it)
5. `uiserver: app-dmabuf snapshot ok bytes=` (requires a successful import)
6. `uiserver: app-dmabuf buffer released`
7. negative: `uiserver: app-dmabuf import refused reason=NotAppBuffer`, then
   `wayclick: app-dmabuf probe passed proof=forged-refused,frame-presented,buffer-released`
   (only after the client receives all three actual Wayland results)
8. after the client releases its Wayland resources: `name=app-dmabuf-revoke-published`,
   `name=app-dmabuf-revoke-ack arg1=0`,
   `name=app-dmabuf-range-reclaimed arg1=packed range` (emitted only after the scrub succeeded)

Any line containing `app-dmabuf-probe: FAIL` ends the boot at once. uiserver
logs at most the first 3 lines of each import/snapshot/release kind. Stale
Wayland-fd import remains covered by host tests, not this boot path.

The separate backing round trip uses two disjoint 8 KiB exports, each with
4 KiB of pixels and a private CPU-only handoff page. Only the paired DVM boot
option activates this worker. It receives two real exporter fds from the
relay and copies the first page. Normal virtual mode uses CPU copy;
`--app-dmabuf-virtio-gpu` explicitly selects a virgl GPU blit with CPU
upload/readback and requires foreign PRIME to be refused on the pinned DVM.
Physical mode requires a fenced RadeonSI EGL blit with no CPU fallback.
RustOS checks every
byte, then both exports must produce an exact revoke ACK and scrub. For each
revoked export the relay also verifies that its still-open DVM fd rejects a
new `mmap` with `ESTALE`. No new production ABI is introduced. See
[Chrome GPU G0 evidence](../chrome-gpu-g0-evidence.md) for the validation split.

## Not done / unverified

* The virtual KVM probe passed. The virtio-pmem start/size registers are still
  not read, and physical-DVM GPU access to this aperture is not verified.
* No production app GPU producer imports these dma-bufs yet. The physical
  probe's explicit GPU fence has not been exercised.
* `APP_BUFFER_STAT_RDEV` remains the CPU-produced application-buffer probe path.
  Virgl GPU composition connects Mesa's `DRM_IOCTL_PRIME_HANDLE_TO_FD`
  (`VIRTGPU_PRIME_STAT_RDEV`) → `zwp_linux_dmabuf_v1` →
  `DISPLAY_IOCTL_GPU_SUBMIT_EXT` → `rustos-dvm-display` (`EGLImage`, with fds
  fetched from `/run/rustos-dvm/gpu-rpc-prime.sock`). The batch allows eight
  distinct external sources. If a visible PRIME scene exceeds capacity, the
  compositor keeps the last frame and retries; a CPU snapshot cannot stand in
  for pixels it never owned. End-to-end KVM Chrome playback and frame rate
  remain unverified.
* `formal/app-buffer-custody` models allocation, export, timeout, provider
  restart and scrub with one range; it does not model mappings, per-page TLB
  acknowledgement, multiple ranges or the quota.

## Verification status

Host-run: `rustos-app-dmabuf` (geometry, forged fd, mapping), uiserver
object-level import over the real Wayland wire with the kernel observations
substituted (forged fd, revoked/stale probe, out-of-bounds geometry, double
use of a params object, params and imported-buffer exhaustion, and PRIME
release only after the last attachment or in-flight snapshot), kernel-ps
registry and handle-table tests (stale/reused reservation, revoke with
mappings, exhaustion, held-byte accounting), generation-bound process access
including a reused PID, devmgrd request validation, and the broker's quota and
error mapping. The DVM C was compiled, not run: `rustos_dvm_ivshmem_uio.c`
with the buildroot GCC 14.3 against the configured linux-6.12.94 tree
(`-Wall -Wextra`, no warnings; every undefined symbol resolves to an export and
`MODULE_IMPORT_NS(DMA_BUF)` covers the three namespaced ones), and the relay
plus GPU runtime/probe with `-std=c11 -Wall -Wextra -Werror` against the
buildroot sysroot. modpost/vermagic and loading were not exercised.
