# winsrvd: Windows window/message service (design, not implemented)

Status 2026-12-07: **design only. No code, no syscall number, no service id
exists.** Wine 11.22's `user32`/`gdi32`/`imm32`/`win32u` load but cannot create
a window because `wine_server_call` is stubbed in `ntdll`
(`vendor/wine/dlls/ntdll/loader.c`, `STATUS_NOT_IMPLEMENTED`). This document
fixes what `winsrvd` owns, how clients reach it, and the pieces of kernel
mechanism it needs. State of the Windows GUI today: `winui.md`.

Numbers that do not exist yet are written as "assigned at implementation"; ABI
docs may quote only registered numbers (`docs/architecture/evolution-rules.md`
section 3, `tools/xtask/src/abi_drift.rs`).

## 1. Scope

`winsrvd` is the replacement for the **window-system half** of `wineserver`:

- window tree, window classes, window properties, user atoms, user handles
  (`HWND`, `HHOOK`, ...), regions and update state;
- per-thread message queues: posted/sent/hardware messages, wake bits, quit,
  timers, hooks, input attachment;
- input state: focus, active, capture, foreground, caret, cursor, key state,
  hotkeys, raw input registration;
- clipboard;
- winstations and desktops.

It does **not** own what Ring0 already provides as NT syscalls
(`kernel/compat/src/user/syscall/windows/`): events, mutants, semaphores,
timers, sections, files, registry, processes, threads, handle duplication. This
split is the long-term design: `wineserver` bundled both because it had to be
the only kernel; RustOS already has the kernel half.

Non-goals: `d3dkmt_*` (10 requests, answered `STATUS_NOT_IMPLEMENTED`),
anything not listed in section 6, a `wineserver` binary, Unix fd passing.

## 2. Facts this rests on

| Fact | Source |
| --- | --- |
| Wire framing is `request_header {req, request_size, reply_size}` and `reply_header {error, reply_size}`; 308 request structs | `vendor/wine/include/wine/server_protocol.h` |
| Client seam is `wine_server_call(void *req_ptr)` over `struct __server_request_info` (request union, reply union, up to 5 data iovecs, reply data pointer) | `vendor/wine/include/wine/server.h` |
| `win32u`+`user32`+`imm32`+`gdi32` issue 113 distinct requests (list in section 6) | `grep SERVER_START_REQ` over `vendor/wine/dlls/{win32u,user32,imm32,gdi32}` |
| **State is also read from shared memory, not only through requests.** `win32u` opens the NT section `\KernelObjects\__wine_session` read-only (`NtOpenSection`, `SECTION_MAP_READ`, `PAGE_READONLY`) and reads seqlock-protected `shared_object_t` entries (desktop, queue, input, class, window) located by `{id, offset}` locators that requests return | `vendor/wine/dlls/win32u/winstation.c` (`map_shared_session_block`, `find_shared_session_object`, `get_shared_desktop`, `get_shared_queue`), `server_protocol.h` (`session_shm_t`, `shared_object_t`), `ntuser.h` (`struct user_entry`) |
| The client waits on its queue with an ordinary NT wait on the handle `get_msg_queue_handle` returns (`server_queue`) plus an `idle_event`, and tests readiness from the shared queue bits | `vendor/wine/dlls/win32u/message.c` (`get_server_queue_handle`), `input.c` (`get_shared_queue_bits`) |
| Kernel events are `Arc<Win32SyncObject>` in per-process handle tables; waiters are keyed by object id in `WIN32_SYNC_WAITERS`; `current_object` resolves handles in the **current** process only; `nt_modify_event` is the signalling body | `kernel/compat/src/user/syscall/windows/sync/objects.rs`, `sync.rs` |
| Named sections are a global registry of memfds keyed by normalised name; `nt_open_section` ignores the requested access and returns protection 4 (read-write); only NT create registers a name | `kernel/compat/src/user/syscall/windows/fs_object.rs` (`register_or_open_named_section`, `nt_open_section`) |
| Service ownership check pattern | `process_owns_live_service_endpoint` in `kernel/compat/src/user/syscall/linux/ipc_ops/service_ownership.rs` |
| `SocketCredentials` carries `pid`, `uid`, `gid` only | `kernel/ps/src/user/socket.rs` |
| Highest NT handle base in use is `WIN32_NSI_HANDLE_BASE = 0x6002_0000` | `libs/rustos-user-abi/src/windows.rs` |

Consequence of the shared-memory fact: serving requests is not enough.
`winsrvd` must also **publish the session section** with the exact layout
`win32u` expects, and keep it consistent under the seqlock protocol. Two
different mechanisms are therefore required (request channel, shared state
channel), plus the wake-up (section 8).

## 3. Process model

- `services/winsrvd`: a supervised Ring3 service with a new `IPC_SERVICE_*` id
  (number assigned at implementation; 16 is the next unused value, 5 and 13 are
  permanently unassigned, 15 is `INITD`). Manifest and startup follow
  `docs/guides/add-service.md`, started like `uiserver`.
- One service instance per Windows session; the session id is its identity for
  sections 7 and 11. A prefix/desktop boundary is a winstation, not a process.
- Single-threaded event loop over the listening socket and client sockets. It
  never blocks on a client: a request either completes from service state or
  is parked as pending state (section 10).

## 4. Transport

- Request channel: an AF_UNIX stream socket per client connection, reached from
  the PE process through the existing Windows-only
  `SYS_RUSTOS_WIN32_UI_TRANSPORT` (fd-table Unix stream connect, sendmsg,
  recvmsg; inherits socket authorization, peer credentials and per-job
  accounting; cannot dispatch arbitrary Linux syscalls). The service side uses
  the ordinary socket API like `uiserver`'s Wayland listener. Path and connect
  permission follow `unix-socket.md`.
- Wire format: Wine's `request_header`/`reply_header` framing and request
  structs **unchanged**, so `win32u`/`user32` are not modified. Request data
  follows the header (`data_count` iovecs gathered in order); reply data
  follows the reply header.
- Client patch: one `__RUSTOS__` implementation of `wine_server_call` in
  `ntdll` that serialises `__server_request_info`, sends it, reads the reply
  and fills the reply union and `reply_data`. Recorded in
  `vendor/wine/RUSTOS-PATCHES.md` at implementation. The connection is opened
  lazily on the first call, **one connection per thread** (as Wine has one
  request pipe per thread), and the first message on a connection is an
  `init_thread`-style hello carrying the tid (section 5). The client fd lives in
  the process fd table and is closed explicitly when the thread ends
  (section 10). `WIN32_UI_RECVMSG_UNTIL` gives the client a deadline-bounded
  receive.
- Shared state channel: the session section (section 9).

## 5. Identity

- The security boundary is the **process**. Its identity is the pid from the
  socket's peer credentials, never a request field. Requests that name a pid,
  tid or handle are validated against that process.
- Threads inside one process are mutually trusted (as on Windows), so a thread
  claiming a sibling's tid harms only its own process. What must be prevented
  is claiming a tid of **another** process. `SocketCredentials` has no tid and
  is not extended (it mirrors `SO_PEERCRED`). Instead the hello on each
  per-thread connection is checked once with the kernel operation
  `THREAD_LIVE(pid, tid)` (section 8), which answers whether `tid` is a live
  Windows thread of `pid`. Precedent: `thread_runnable(pid, id)` in
  `kernel/ps/src/multitask/scheduler/current_observation.rs` does the same
  lookup for Linux threads (`Target::capture(id)`, `process_id == pid`, ABI
  check); the new function is the Windows-ABI counterpart.
- A hello whose tid is not live in the peer's process closes the connection.
  A later request that names another tid (`get_thread_desktop`, ...) is
  checked the same way and fails with `STATUS_INVALID_CID` otherwise.

## 6. Request catalogue and phases

All 113 requests, grouped by phase. Each phase ends with a probe on
`apps/windows/win-ui-test` or a unit-level protocol test (section 13).
A request outside this list gets `STATUS_NOT_IMPLEMENTED` through the normal
reply path, never a fake success.

- **P0 winstation and desktop:** `open_winstation`, `create_winstation`,
  `close_winstation`, `enum_winstation`, `set_process_winstation`,
  `get_process_winstation`, `set_winstation_monitors`, `open_desktop`,
  `create_desktop`, `close_desktop`, `get_thread_desktop`, `set_thread_desktop`,
  `get_desktop_window`, `set_desktop_shell_windows`, `set_input_desktop`,
  `open_input_desktop`, `set_user_object_info`.
- **P1 window tree and classes:** `alloc_user_handle`, `free_user_handle`,
  `create_class`, `destroy_class`, `set_class_info`, `get_class_windows`,
  `create_window`, `destroy_window`, `init_window_info`, `get_window_info`,
  `set_window_info`, `set_window_fnid`, `set_window_owner`, `set_parent`,
  `set_window_pos`, `get_window_rectangles`, `get_windows_offset`,
  `get_window_tree`, `get_window_parents`, `get_window_list`,
  `get_window_children_from_point`, `get_window_text`, `set_window_text`,
  `get_window_property`, `set_window_property`, `remove_window_property`,
  `get_window_properties`, `get_window_region`, `set_window_region`,
  `get_window_layered_info`, `set_window_layered_info`, `get_visible_region`,
  `get_update_region`, `redraw_window`, `is_window_hung`, `add_user_atom`,
  `get_user_atom_name`, `get_cursor_history`.
- **P2 message queue and input state:** `get_msg_queue`,
  `get_msg_queue_handle`, `get_process_idle_event`, `set_queue_mask`,
  `get_queue_status`, `send_message`, `get_message`, `reply_message`,
  `get_message_reply`, `post_quit_message`, `send_hardware_message`,
  `accept_hardware_message`, `set_win_timer`, `kill_win_timer`,
  `set_user_input_time`, `attach_thread_input`, `get_thread_input`,
  `set_focus_window`, `set_active_window`, `set_foreground_window`,
  `set_capture_window`, `set_caret_window`, `set_caret_info`, `set_cursor`,
  `get_key_state`, `set_key_state`, `set_keyboard_repeat`.
- **P3 hooks:** `set_hook`, `remove_hook`, `get_hook_info`,
  `start_hook_chain`, `finish_hook_chain`.
- **P4 clipboard, hotkeys, raw input:** `open_clipboard`,
  `close_clipboard`, `release_clipboard`, `empty_clipboard`,
  `set_clipboard_data`, `get_clipboard_data`, `get_clipboard_formats`,
  `enum_clipboard_formats`, `get_clipboard_info`, `set_clipboard_viewer`,
  `add_clipboard_listener`, `remove_clipboard_listener`, `register_hotkey`,
  `unregister_hotkey`, `update_rawinput_devices`, `get_rawinput_buffer`.
- **Refused (10):** `d3dkmt_object_create`, `d3dkmt_object_open`,
  `d3dkmt_object_open_name`, `d3dkmt_object_query`, `d3dkmt_object_update`,
  `d3dkmt_share_objects`, `d3dkmt_mutex_acquire`, `d3dkmt_mutex_release`,
  `d3dkmt_sync_signal`, `d3dkmt_sync_wait`.

The union of these lists equals the 113 names found by the grep in section 2
(checked when this document was written). The implementation derives the
authoritative list from `server_protocol.h` and a test asserts the handler
table covers exactly that set, with the refused ones answering
`STATUS_NOT_IMPLEMENTED`.

## 7. Handles and identifiers

- `HWND` and other user handles are service-allocated ids in the
  `MAX_USER_HANDLES` table of the session section (`struct user_entry`:
  offset, tid, pid, id, type, generation). The service owns the table; clients
  only read it.
- Winstation and desktop handles are service-owned numbers in the reserved
  range starting at `0x7001_0000` (just above `WIN32_HANDLE_ALLOCATED_END =
  0x7000_0000` in `libs/rustos-user-abi/src/windows.rs`; the constant name and
  exact upper bound are assigned at implementation and registered there). A
  value is meaningful only on the connection's process; the service keeps one
  table per process.
- `close_winstation`/`close_desktop` are the only closers. `NtClose` and
  `NtDuplicateObject` on this range return `STATUS_INVALID_HANDLE`
  (`nt_close` in `kernel/compat/src/user/syscall/windows/nt_dispatch.rs` has no
  branch for it today, and forwarding a kernel close to a Ring3 service would
  add a kernel-to-service call for a case Windows programs essentially never
  use: they close desktops with `CloseDesktop`/`CloseWindowStation`). Known
  consequence: a program that calls `CloseHandle` on a desktop handle gets an
  error. Revisit only if a real program needs it.
- Ids are never reused within a generation; a stale handle fails with
  `STATUS_INVALID_WINDOW_HANDLE` rather than aliasing a new window.

## 8. Queue wake-up (option A, chosen by the user 2026-12-07)

`get_msg_queue_handle` must return a handle the client can wait on with
`NtWaitForMultipleObjects`, and `winsrvd` must be able to signal it when a
message arrives. The client's wait stays an ordinary NT wait, so
`MsgWaitForMultipleObjects` needs no special case.

The kernel mechanism is **two syscalls, split by who may call**:

- A Windows-side operation `WIN32_UI_PUBLISH_EVENT`, added as a new op of the
  existing Windows-only `SYS_RUSTOS_WIN32_UI_TRANSPORT` (it already multiplexes
  `WIN32_UI_*` ops in `kernel/compat/src/user/syscall/linux/win32_ui_transport.rs`;
  no new syscall number for this side).
- A native service syscall `SYS_RUSTOS_WINSRV` (number assigned at
  implementation), callable only by the owner of the winsrvd endpoint, with
  ops `SIGNAL_EVENT`, `REGISTER_SECTION`, `THREAD_LIVE`. Windows and Linux
  personalities dispatch separately, which is why the publish side cannot
  share the service-only syscall.

The operations are:

1. **PUBLISH** (`WIN32_UI_PUBLISH_EVENT`): a Windows process passes its own unnamed queue event handle
   and receives a non-reusable token. The kernel resolves the handle in the
   caller's table and stores a `Weak<Win32SyncObject>`.
2. **SIGNAL** (`SIGNAL_EVENT`): only a process for which
   `process_owns_live_service_endpoint(pid, IPC_SERVICE_WINSRVD)` is true may
   pass a token. The kernel upgrades the `Weak`; success runs the same
   signalling body as `nt_modify_event`, refactored to take the object instead
   of a handle in the current process. A dead process makes the upgrade fail
   and SIGNAL is a no-op reporting that fact; PUBLISH prunes dead entries.

Properties:

- The service can signal only objects their owner explicitly published; it can
  never touch an arbitrary event, and a token does not reveal a handle value.
- The token table is a kernel allocation a process can cause. Each entry is
  charged to the publishing process's Job under `JOB_KMEM_CLASS_HANDLE_TABLE`
  (an entry is a handle-table-like reference; a new class is added only if
  measurement shows it distorts that class), the per-process cap is 16 tokens
  (one queue event per thread is the real need; a process with more than 16
  GUI threads gets `STATUS_QUOTA_EXCEEDED`), and entries are released on
  process teardown. Caps are constants in one module.
- The same mechanism also covers the `idle_event` and any other event
  `winsrvd` must set on a client's behalf.
- `THREAD_LIVE(pid, tid)` answers whether `tid` is a live Windows thread of
  `pid` (section 5) and also takes a bounded batch for the liveness sweep
  (section 10); it is O(batch) with the batch capped.
- New or changed lock-free state here gets a Loom/Shuttle proof
  (`docs/ai/ring-proofs.md`); lock order against `WIN32_SYNC_WAITERS` is
  recorded in the SMP contract when implemented.

## 9. Session shared memory

- `winsrvd` creates the session section and registers it under the name
  `\KernelObjects\__wine_session` so `NtOpenSection` in `win32u` finds it. The
  existing named-section registry is populated only by NT create and hands out
  read-write protection, so two kernel changes are required:
  (a) a way for the service to register a memfd under that name (authorised
  like SIGNAL, by owning the winsrvd endpoint), and (b) `nt_open_section` must
  honour read-only: a client must not be able to map the section writable,
  because it holds the user-handle table and seqlock words every process
  trusts. (a) is `REGISTER_SECTION` of section 8; (b) is a change to
  `nt_open_section`/`NtMapViewOfSection` so that a section registered
  read-only maps only `PAGE_READONLY`, independent of the requested access.
- Layout is `session_shm_t` and `shared_object_t` from `server_protocol.h`.
  The writer follows Wine's seqlock protocol exactly (odd `seq` while writing,
  even when stable; object `id` published last), and objects are allocated by
  the service only. Sizing is fixed at service start: the handle table is
  `MAX_USER_HANDLES = (0xffef - 0x20 + 1) >> 1 = 32744` entries of 32 bytes
  (`struct user_entry`: 8 + 4 + 4 + 8 + 8) = 1,047,808 bytes, followed by an
  object pool of 16 MiB of 4 KiB-aligned-page allocations, backed by a sparse
  memfd so untouched pages cost nothing. Pool exhaustion makes the creating
  request fail with `STATUS_NO_MEMORY`. These are starting values; the
  implementation asserts `sizeof(struct user_entry) == 32` against the header.
- Clients map blocks lazily at offsets returned in request replies
  (`obj_locator`); the section is therefore sized once and never moved.

## 10. Lifecycle, bounds and failure

- **Process exit** is detected by socket EOF: when the process dies the kernel
  closes its fd table, so every per-thread connection reaches EOF. The service
  then destroys that process's windows, queues, hooks, timers, clipboard
  ownership and winstation references, frees the user handles (bumping
  generations), and wakes affected waiters.
- **Thread exit inside a live process** has two paths. Normal exit: the
  patched `RtlExitUserThread` sends a thread-exit request and closes the
  thread's connection (the fd table is process-wide, so closing is explicit).
  Abnormal exit (`NtTerminateThread` from another thread, a fault that kills
  one thread): no EOF occurs, so the service runs a **liveness sweep** with
  `THREAD_LIVE` over the threads it tracks, at most once per second while it
  tracks any thread that owns a window or queue, and also before it acts on a
  window whose owner thread's liveness is unknown. A thread found dead gets the
  same teardown as a normal exit. The sweep is the one polling element in this
  design; its owner is the service, its period is a named constant, and it is
  a backstop (the kernel gives no thread-exit notification and none is added,
  because a competing service-side implementation is possible, see
  `evolution-rules.md` section 1).
- The service never waits on a client. Cross-thread `send_message` records a
  pending message in the receiver's queue and signals the receiver's queue
  event; the sender's own `get_message_reply` wait is a client-side NT wait
  with Wine's deadline, not a service wait.
- Starting bounds, constants in one module, tuned by measurement, enforced
  with named errors and never by silent truncation: request or reply data
  1 MiB; windows per process 8,192 (and 32,744 per session, the handle table);
  posted messages per queue 10,000 (the Windows default `USERPostMessageLimit`);
  hooks per thread 64; user atoms 16,384; timers per thread 256; clipboard
  data 64 MiB per format; connections per session 4,096. Exceeding a bound
  returns `STATUS_QUOTA_EXCEEDED` (counts) or `STATUS_NO_MEMORY` (bytes).
- Every wait in the service is finite and names its deadline owner
  (`docs/ai/abi/core.md`, `docs/ai/service-concurrency-contract.md`). It uses
  no blocking call into `syscalld` or `vfsd` (see the vfsd/syscalld cycle
  rule in `service-concurrency-contract.md`).
- Service death: clients see EOF on the next request and `wine_server_call`
  returns `STATUS_CONNECTION_DISCONNECTED`; they do not retry silently.
  Restart policy is the supervisor's (`rootd`); session state is not
  persisted, so windows of surviving clients are lost and clients must fail,
  not recreate fake state.

## 11. Security

- Sessions and desktops isolate windows: `get_window_list`, `get_window_tree`,
  hit-testing and hooks resolve only inside the caller's desktop; cross-desktop
  access requires the desktop handle with matching access.
- Connect permission and path ownership are inherited from the AF_UNIX policy.
  A process that is not a Windows process of the session is refused at accept.
- Request fields are untrusted: every handle, window id, tid, size and offset
  is validated against the caller before use.
- The session section is read-only to clients (section 9). A client that
  corrupts its own queue state can only hurt itself; it can never write
  another process's window, queue or the handle table.
- SIGNAL authority is endpoint ownership only; there is no unauthenticated
  signal path.

## 12. Display driver and input (next document)

A `win32u` user driver (the Wine "graphics driver" interface) maps windows to
`uiserver` Wayland surfaces: it creates an xdg toplevel per top-level window,
renders from the window's DIB into shared memory buffers, and converts
compositor input (keys, pointer, text-input commit/preedit) into
`send_hardware_message` requests to `winsrvd`. It reuses the seed in
`compat/windows/services/winsys/winui/` (`wl.c`, `wl.h`, `transport.h`,
`key_repeat.h`). Key repeat, text-input and the IME path are specified by
`input-console-device.md` and `winui.md`. This document is written before that
driver is designed; the driver's own contract will be a separate file.

## 13. Verification plan (for the later implementation)

- Protocol: decode/encode round-trip and fuzz tests for the request framing;
  a test that the handler table equals the 113-name grep result plus the
  refused set; negative tests (unlisted request, oversized data, foreign tid,
  stale handle, wrong peer).
- Seqlock: a writer/reader stress test on the session section.
- Thread liveness: a test that kills one thread (not the process) with a
  window and queue and checks the sweep tears it down within the period.
- Token table: Loom/Shuttle proof of PUBLISH/SIGNAL/teardown races
  (`docs/ai/ring-proofs.md`); negative tests for SIGNAL by a non-owner and for
  a dead token.
- Per-phase KVM probes: P0 `GetProcessWindowStation`; P1 `CreateWindowEx`,
  `GetWindowRect`; P2 `PostMessage`/`GetMessage` between two threads and two
  processes, `SendMessage` cross-thread; P3 a hook; P4 clipboard round trip.
- End-to-end: `apps/windows/win-ui-test` (window, colour change on click,
  Hangul `gksrmf` + Space -> `U+D55C U+AE00`), then KakaoTalk startup.
- Formal gates (`formal/verify-all.sh --profile pr`) before any push.

## 14. Resolved design questions and what remains

Resolved here (2026-12-07, with the evidence cited above):

1. Thread identity: per-thread connection plus one `THREAD_LIVE(pid, tid)`
   check at hello (section 5); the process is the security boundary.
2. Handle range: service-owned numbers from `0x7001_0000`; `NtClose` and
   `NtDuplicateObject` on it fail (section 7).
3. Connection granularity: per thread; thread exit by explicit request, with a
   liveness-sweep backstop (sections 4, 10).
4. Kernel mechanism shape: a Windows-side op on the existing transport syscall
   plus one native service syscall with three ops (section 8); token cap and
   kmem class stated there.
5. Section sizing: 32,744 table entries x 32 bytes plus a 16 MiB sparse pool
   (section 9).
6. Wine drift: `vendor/wine/server/` is not vendored, so
   `include/wine/server_protocol.h` is the only protocol source. A generator in
   `xtask` emits the Rust request/reply structs and request-number table from
   it, and `cargo xtask check` fails when the generated file is stale. Layout
   is cross-checked by compiling the header with the host C compiler and
   comparing `sizeof`/`offsetof` of every generated struct with the Rust
   `size_of`/`offset_of` values.

Still unverified (checked only by reading, to be proven by the implementation):
that `Target::capture` can be reused for Windows threads without a new
lock-order edge; that a sparse memfd is not charged for untouched pages under
the Job kmem accounting; that Wine's `win32u` never writes into the session
section; that `NtMapViewOfSection` can enforce a read-only registration.
