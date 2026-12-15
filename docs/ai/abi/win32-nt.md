# Win32 NT syscall surface (Wine ntdll on RustOS)

Owner: `kernel/compat/src/user/syscall/windows/` (Ring0 mechanism) with policy
admission in `syscalld` (`services/syscalld/src/win32_policy.rs`). A Windows PE
runs Wine's PE `ntdll`; each `Nt*` call is a `syscall` that
`dispatch_wine_nt_syscall` (`nt_dispatch.rs`) answers. The window and message
server is `winsrvd` (`abi/winsrvd.md`).

## Admission

`rustos_user_abi::syscall::win32_offload_policy(op)` is the single source for
which ops carry policy. `Unconditional` ops skip the Ring0 -> `syscalld` -> Ring0
round trip in `admit_syscalld` (identity fields come from the kernel snapshot);
`Static` ops (read/write/close, console mode, virtual-memory calls) are decided by
`rustos_user_abi::win32_admission::win32_static_admission`, a pure function of the
request shape that `syscalld` also calls, so the verdict has one source and the
hot path costs no IPC; `Validated` ops are checked by `syscalld` (they need its
state); `Unknown` ops fail closed. A new
`WineNtApi` is mapped to an op in `offload_op_for` and must be added to
`api.rs` (`WineNtApi` + `from_syscall_number`).

## Registry and object namespace seed

`registry.rs` keeps the NT key tree and object-namespace symlinks in Ring0 but
contains no registry literal. What is seeded is declared once in
`rustos_user_abi::registry_seed` (`KEYS`, `SYMLINKS`, `paths`, `fonts`): the
Windows version identity, CLSID/crypto provider stubs and the font name tables.
`ensure_seeded` renders `KEYS` (`Scope::Machine` once, `Scope::User` into every
user hive); `apply_platform`/`apply_identity` render the published profile into
the key paths named by `registry_seed::paths` and the `platform::layout` tables.
The per-user `Wine\Fonts\Replacements` key and the machine `FontSubstitutes` key
are both rendered from `fonts::ALIASES`, and `FontLink\SystemLink` links the Latin
families to the Korean face of the CJK collection (`fonts::CJK_SANS_LINK`) because
GDI has no per-glyph fallback otherwise. Add a value to the table, never to
`registry.rs`.

### System collection enumeration

Wine win32u reads the directory and `OS/2`, `head` and `name` tables of large
system `.ttc` files under `Z:\usr\share\fonts` using positioned NT reads.
`hhea`, bitmap and CFF presence checks require directory entries, not glyph
bytes. The same OpenType parser handles full images and a bounded reader
(4 KiB directory, 64 KiB scratch per face reused across at most 32 faces).
Validate directory, table and name extents before dereferencing; decode all
faces before registering any. On an unsupported layout or short metadata read
retry ordinary whole-file enumeration, never pass partial data to FreeType.
Selection still maps the original file and uses the original face index.

Win32 file-view streaming stages up to 1 MiB at once. The address-space lock
still covers at most 64 KiB per copy/protect step. Join positive short reads
at the next exact offset; only a zero read ends the window. Newly mapped pages
stay zero beyond the valid prefix.

## Waits, alerts and user APCs

- Waits (`sync.rs`): `wait_attempt` evaluates the objects and the APC queue under
  the `WIN32_SYNC_WAITERS` lock, then registers the waiter in the same critical
  section. `WaiterTable` keeps an occupancy bitmap; the table is bounded
  (256 waiters, 64 handles plus one slot for the APC target).
- IO completion ports (`sync/iocp.rs`): the packet queue belongs to the exact
  shared port object, not a global ID registry. Duplicate handles share it;
  the last reference frees pending packets without a registry sweep. Post,
  pop, and depth hold only that port's queue lock. It is released before the
  compat wait-table lock or any user copy. A failed dequeue copyout restores
  the packet prefix before waking a replacement waiter.
- User APCs (`sync/apc.rs`): one lock-free pool of 256 slots. `NtQueueApcThread`,
  `NtQueueApcThreadEx` and `Ex2` queue for a thread of the caller's own process
  and wake it if it sits in an alertable wait. A slot of an exited thread is
  dropped by `notify_task_exited` and reclaimed when the pool is full. Removal
  must claim the exact non-reused READY ticket; an old liveness decision cannot
  remove a later occupant. Delivery reads the routine and arguments only
  after claiming that ticket.
- Delivery (`process_thread.rs`, `deliver_pending_user_apc`): an alertable wait
  (`NtWaitForSingleObject`, `NtWaitForMultipleObjects`,
  `NtSignalAndWaitForSingleObject`, `NtDelayExecution`) that ends with
  `STATUS_USER_APC`, and `NtTestAlert`, run up to 8 queued APCs. The syscall
  returns into `ntdll!KiUserApcDispatcher` on a stack of nested Wine
  `apc_stack_layout` frames (`build_apc_stack`): each frame's `CONTEXT` returns
  into the next dispatcher; the last returns to the instruction after the
  syscall with the wait status in `rax`. `NtContinue` restores `CONTEXT` with
  `iretq`, so `SegCs`/`SegSs` must be the live selectors (`gdt::user_code_selector`,
  not 0x33/0x2b).
- A signaled object wins over a queued APC; the APC stays queued.
- Not provided: special (preemptive) user APCs (`QUEUE_USER_APC_SPECIAL_USER_APC`,
  refused with `STATUS_NOT_SUPPORTED`), kernel APCs, timer and I/O completion
  routines, APCs for threads of another process. More than 8 queued APCs finish
  on the next alertable wait.

## Thread creation, suspension and exit codes

- `NtCreateThreadEx` honors `THREAD_CREATE_FLAGS_CREATE_SUSPENDED` (`0x1`, as in
  `winternl.h`). Wine's `CreateRemoteThread` always creates with this flag and resumes
  afterwards; until 2026-12-09 the kernel tested `0x4` (`HIDE_FROM_DEBUGGER`), so every
  thread started at creation and `CREATE_SUSPENDED` was not honored.
- A thread created suspended has suspend count 1; every Windows thread uses `ThreadStopWord` (`kernel/ps/src/multitask/scheduler/thread_stop_protocol.rs`), a linearizable `0..=127` state machine (`STATUS_SUSPEND_COUNT_EXCEEDED` past 127) verified in `formal/ring-proofs.d/win32_stop.tsv`. `NtSuspendThread` raises the count, parks unstarted, ready, running (via reschedule IPI), self, or blocked threads off-CPU, and `NtResumeThread` lowers it, starting/waking the thread when the count hits 0. `NtGetContextThread` and `NtSetContextThread` read and mutate stopped Ring3 `SavedContext` or syscall-blocked `SyscallFrame` registers (GPRs, Control, Segments, FloatingPoint XMM/x87, DebugRegisters) for both self and remote threads (`nt-probe` `suspend.*`, `context.*`).
- `NtTerminateThread` records its exit status (`thread_exit_codes`); `NtQueryInformationThread`
  `ThreadBasicInformation` reports it once recorded and `STILL_ACTIVE` while it runs.
  A thread that ended any other way reports 0. The record is dropped with the last handle.
  `ProcessBasicInformation` of another process likewise prefers the status recorded by
  `NtTerminateProcess` over liveness.
- Exit waits: `NtTerminateThread`/`NtTerminateProcess` call `notify_task_exited` *before* the
  task retires, so the target still reads alive for a short span. `notify_task_exited`
  records the exit in `WaiterTable::announced_exits` (ring of 64) in the same critical
  section that collects the waiters, and a thread/process wait probe counts an announced
  exit as signaled under that lock. Before 2026-12-14 a waiter that sampled "alive" inside
  that span slept to its timeout: on 8 vCPU `WaitForSingleObject(thread, 10 s)` returned
  after exactly 10 s (`win-latency-probe` `thread_create_join`). Threads killed by a
  process exit are announced only as the process exit (tid 0), not per thread.

## Processes, Jobs, Directory Notification, and Virtual Memory

- **`NtCreateUserProcess` (`0x008f`) and Jobs (`job.rs`):** `NtCreateUserProcess` resolves DOS/NT PE64 image paths, delegates child spawn/activation to `runtimed` (`IPC_SERVICE_SESSIOND` `COMMERCIAL_MAX_SESSIOND_OP_SPAWN_WIN32_CHILD` / `ACTIVATE_CHILD` -> `loaderd`), supports `CREATE_SUSPENDED` + cross-process context/suspend/resume prior to activation, inherits transferable Ring0 stdio (`Pipe`/`Console`) handles, and propagates parent Job membership (unless `CREATE_BREAKAWAY_FROM_JOB` is allowed). Named/unnamed Job objects (`0x007f`/`0x00b5`/`0x0073`/`0x004f`/`0x00c7`/`0x00eb`/`0x00fe`) enforce limit info (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), affinity, process accounting, IOCP completion packets (`JobObjectAssociateCompletionPortInformation`), wait signaling, and clean child teardown on `NtTerminateJobObject` / `NtTerminateProcess`.
- **`NtNotifyChangeDirectoryFile` (`0x00b1`, `dir_notify.rs`):** Arms `Win32DirWatchRegistry` in `vfsd` via `VFS_IPC_OP_WIN32_DIR_NOTIFY_POLL`; supports synchronous blocking, async completion (`hEvent` / `hDir` / `SleepEx` APC) woken through `WAITSET_PROVIDER_VFSD`, `Buffer == NULL` (`STATUS_NOTIFY_ENUM_DIR`), `WatchTree`, and `NtCancelIoFile[Ex]` (`STATUS_CANCELLED`).
- **Unified Section / PE Views and Lazy Commit / `PAGE_GUARD` / Write Watch:** File sections, PE images (`map_pe_image_section`), and NLS views share `library_cache` + `PagerVma` chunked `COW_USER_LEAF` mappings with ELF shared objects (removing the prior 32 MiB/64 MiB/8 MiB private copy caps); copy-on-write privatization on permission change uses `ProcessAddressSpace::privatize_cow_range_at`. Anonymous reserves defer commit (`VM_COMMIT_RESERVED`) and lazily demand-fault via `PagerVma`. `PAGE_GUARD` arms lock-free per-process bitsets (`guard_pages.rs`), skips 2 MiB huge-page promotion, and fires one-shot `STATUS_GUARD_PAGE_VIOLATION` (`0x8000_0001`). `MEM_WRITE_WATCH` + `NtGetWriteWatch`/`NtResetWriteWatch` track 4 KiB hardware `DIRTY` bits (disabling 2 MiB huge-page promotion for watching processes and flushing TLBs on reset).

## Tokens (`token.rs`)

One fixed non-elevated interactive user (`S-1-5-21-0-0-0-1000`, medium
integrity). A handle of the process token (`NtOpenProcessToken[Ex]`, or the
pseudo handles -4/-6) shares `Win32ProcessObjects::primary_token`; a duplicate
(`NtDuplicateToken`) owns a copy and can be an impersonation token. Privileges
(`SeShutdown`, `SeChangeNotify` (enabled), `SeUndock`, `SeIncreaseWorkingSet`,
`SeTimeZone`) are adjustable and removable through `NtAdjustPrivilegesToken`.
`NtOpenThreadToken` and the thread pseudo handle report `STATUS_NO_TOKEN`
because no thread impersonates. Size probes return `STATUS_BUFFER_TOO_SMALL`
with the required length. No access check exists. Not provided:
`NtSetInformationToken`, group adjustment, filtered/restricted tokens,
`TokenGroupsAndPrivileges`/`TokenAccessInformation`.

## Information classes and other answers

- `NtCreateFile`/`NtOpenFile` use one decoded object name for device routing
  and normal path resolution. They use the directory kind already bound to a remote
  open description by `vfsd` for `FILE_DIRECTORY_FILE`/`FILE_NON_DIRECTORY_FILE`
  checks. `FileFsDeviceInformation` also uses the known disk type for remote
  regular files and directories; device handles retain the device check.
  Live `NtQueryInformationFile` queries still use `fstat` where required.
- `NtReadFile`/`NtWriteFile` use the same captured buffer and length for
  `syscalld` admission and execution; copyin/copyout still checks live memory.
- Positioned PE section reads enforce the opened file's read right. They use
  the existing proof-bound page cache and the bounded VFS bulk transport,
  falling back to inline reads for small or unsupported ranges. Bulk memfd
  chunks copy straight into the kernel staging slice; a short chunk is not
  copied or counted. User destinations keep bounded, fault-checked copyout.
  Reading a section does not change the fd cursor.
- `NtQueryInformationProcess`: 0, 3 (VM counters from the VMA map), 7, 12 (stored),
  18, 20, 21, 22, 24, 26, 27/43 (image name from the module path), 29, 30, 31, 33,
  36, 37. Process CPU times (class 4) are not provided: only per-thread CPU time exists.
- `NtQueryInformationThread`: 0, 2, 3, 9, 12, 13, 14, 16, 17, 20, 22, 24. Times (1) not provided.
- `NtQueryInformationFile`: 4, 5, 6, 7, 8, 14, 16, 17, 18 (without a name: the
  executive keeps no path per open file), 34, 35, 59. Volume: 1 (empty label), 3, 4, 5, 7.
- `NtFsControlFile` (VFS files): pipe listen/disconnect/wait, `IS_VOLUME_MOUNTED`,
  `SET_SPARSE`, `GET_COMPRESSION` (none), `GET_REPARSE_POINT`
  (`STATUS_NOT_A_REPARSE_POINT`), `GET_OBJECT_ID` (not found); anything else is
  `STATUS_INVALID_DEVICE_REQUEST`.
- `NtCancelIoFile[Ex]`: cancels any pending `NtNotifyChangeDirectoryFile` operations matching the directory handle (or specific `IoStatusBlock` for `Ex`), signals completion events / queues APCs with `STATUS_CANCELLED`, and otherwise keeps classic success / `Ex` `STATUS_NOT_FOUND`.
  A blocked read of another thread is not interrupted.
- `NtQueryTimerResolution`/`NtSetTimerResolution`: waits arm against the monotonic
  clock, so a request is remembered per process and reported back.
- `NtQueryPerformanceCounter` and the `KUSER_SHARED_DATA` fast path
  (`+0xf00..0xf18`) use the invariant-TSC origin and scale from
  `kernel_hal::api::arch::clock::qpc_ticks`; published only while the invariant
  TSC is the clocksource. The KUSER creator commits the permanent frame only
  after storing its wall-clock bias. A concurrent creator must free its own
  unused frame, and an IRQ update skips a not-yet-published frame.

## VMA bookkeeping

`Win32ProcessObjects::vmas` is `Win32VmaMap` (`kernel/ps/src/user/win32_vma.rs`):
non-overlapping coalescing runs with allocation base, state, protection and
type. `PAGE_GUARD` is tracked per page via `guard_pages.rs` (`GUARD_USER_LEAF`) and cleared one-shot on first access; `PAGE_WRITECOMBINE` is still accepted without dedicated cache attributes. `MEM_WRITE_WATCH` regions are recorded in `Win32ProcessObjects::write_watch_regions` and backed by hardware PTE `DIRTY` tracking.

## Validation

`apps/windows/nt-probe` is a Wine-hosted PE that checks the APC, token, file
information, FSCTL, timer-resolution, error-mode and process-information
behavior above in the guest and prints `ntprobe: PASS (N checks)`:

```
cargo xtask kvm-smoke --rustos-vcpus 4 --launch-desktop nt-probe.desktop --hold-seconds 20 --no-auto-verify --expect 'ntprobe: PASS'
```
