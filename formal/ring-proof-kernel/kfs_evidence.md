# kfs group: sequential-logic Kani evidence (filesystem, socket, wire formats)

Registry: `formal/ring-proofs.d/kfs_*.tsv`; harnesses `src/kfs_*_kani.rs`
(ring lane, verbatim production files) and
`libs/driver-domain-protocol/src/verification_gpu.rs` (in-crate, run by
`formal/run-kani.sh`, indexed as `driver-domain-gpu-atlas-wire`).

Kani is sequential-logic evidence only: it proves the offset/length/index
arithmetic of the extracted functions for every input, not locking or memory
ordering around them.

## What is newly covered

| id | production file | covers |
| --- | --- | --- |
| `kfs-lock-range-exact` | `kernel/compat/src/user/syscall/linux/kernel_vfs/lock_range.rs` | `struct flock` resolution for the kernel VFS lock table: exact inclusive range or typed refusal for every `whence/start/len/cursor/size`; equivalent to vfsd's `resolve_range` (success value and error class). |
| `kfs-va-search-step`, `kfs-va-search-result` | `kernel/compat/src/user/syscall/windows/va_search.rs` | Win32 first-fit VA search: candidate alignment, aperture containment, strict progress per step (a lying conflict oracle ends the search instead of spinning in the kernel), first-fit skipping. |
| `kfs-tmpfs-*` (5) | `services/vfsd/src/tmpfs_span.rs` | vfsd tmpfs page walk, read window, shared-frame write quota plan (never exceeds quota or request, cut write ends on the quota page), short-write shrink-back, fallocate page span. |
| `kfs-afd-*` (3) | `kernel/compat/src/user/syscall/windows/afd_args.rs` | AFD ioctl arithmetic (connect/bind/poll): signed sockaddr length, no pointer wrap, record bounds. |
| `driver-domain-gpu-atlas-wire` (5) | `libs/driver-domain-protocol/src/gpu.rs` | atlas pool header validity bounds every command/atlas slot inside the region (texel containment intractable for CBMC, not proved); control-page slot offsets stay in their arrays; damage-set admission is in-bounds, disjoint, initial = full atlas; quad commands stay inside the output; batch length fits the atlas command slot. |

## Boundaries (what stays uncovered)

- `kernel_vfs/tmpfs.rs` and `kernel/ps/src/user/unix_socket.rs` queue/credential logic are
  entangled with `BTreeMap`/`VecDeque`/`PageLease` kernel types; extracting their index math
  would be a mirror, not the production file. They stay covered by their native unit tests.
- The cross-header relation "atlas command region starts after the last GUI slot" lives in
  `kernel/io-manager` (`atlas_header_clears_gui_slots`), outside this crate.
