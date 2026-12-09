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

> **Correction (2026-12-07, found by a KVM boot): section 2's premise is wrong.**
> The PE `win32u.dll` Wine builds contains only `syscall` stubs
> (`NtUserGetMessage` = `mov $0x141b,%eax; syscall`); the window/message code
> (`SOURCES` in `dlls/win32u/Makefile.in`, the code that issues the 113 server
> requests) is compiled only into the Unix library `win32u.so`, which RustOS does
> not build and cannot load. So `ntdll`'s `wine_server_call` is never reached by
> `user32`/`win32u`, and `win-ui-test` fails in its message loop because Ring0
> rejects the `NtUser*` syscall. `winsrvd` and the `wine_server_call` client stay
> necessary, but they only become reachable once that code runs in-process
> (compile the `win32u` sources into the PE DLL, replacing the stubs). That port
> is a separate, large step; see `session-handoff.md`.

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

- `services/winsrvd`: an ordinary `startup = "desktop"` std service started
  like `uiserver`. It has **no `IPC_SERVICE_*` id and no rootd policy row**
  (decided 2026-12-07): the kernel service registry is
  `MAX_SERVICE_ENDPOINTS = 16` with ids 1..=15 all assigned or retired, so a
  new id would mean raising the registry, bumping the service-policy ABI and
  adding rootd manifest rows and a capability bit for a service that needs no
  endpoint authority. Every authority `winsrvd` needs is derived from its
  client connections instead (sections 5 and 8). The service binds
  `$XDG_RUNTIME_DIR/winsrvd-0` (default `/run/user/<uid>/winsrvd-0`, node mode
  0666 inside the 0700 session directory, like the Wayland socket).
  Known limitation: another process of the same uid could bind that path
  first; clients then talk to it, but it can signal only tokens published by
  processes that connected to it, and a client's own authority never widens.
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
  claiming a sibling's tid harms only its own process. The hello's tid is the
  client's claim; the server keys all thread state by `(peer pid, tid)`, so a
  process can never address another process's thread state. No kernel tid
  check exists or is needed for that guarantee. `SocketCredentials` carries no
  tid and is not extended (it mirrors `SO_PEERCRED`).
- A request that names a tid (`get_thread_desktop`, ...) is resolved inside
  the caller's own process; a tid that has no connection fails with
  `STATUS_INVALID_CID`.
- Wire hello (16 bytes, little endian): `{magic 'WSRV' = 0x56525357,
  SERVER_PROTOCOL_VERSION, tid, 0}`; reply `{status, protocol version}`. Any
  mismatch closes the connection.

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
  `get_window_children_from_point` returns every visible, hit-testable window on the point in z order
  (descendants before their window, the queried parent last, `WS_EX_LAYERED|TRANSPARENT` and disabled children
  skipped, `paint.shape` honoured) through `geometry::windows_from_point`; win32u's `window_from_point` relies on
  the parent being in the list, or `process_mouse_message` drops the message.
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

The kernel mechanism is one Windows-side op and one native syscall, with the
authority derived from the connection rather than from a service id:

- `WIN32_UI_PUBLISH_EVENT` (op 8 of `SYS_RUSTOS_WIN32_UI_TRANSPORT`): a Windows
  thread passes its own unnamed event handle and receives a non-reusable
  token (`1..=u32::MAX`). The kernel resolves the handle in the caller's table
  and stores a `Weak<Win32SyncObject>` with the caller's pid
  (`kernel/compat/src/user/syscall/windows/sync/winsrv_wake.rs`).
- `SYS_RUSTOS_WINSRV_SIGNAL (0x5255_0076)`: `(fd, token)`. `fd` is the
  caller's accepted stream socket. The kernel takes the socket's peer pid
  (the connect-time credentials) and requires it to equal the token's
  publisher; then it runs the same body as `NtSetEvent`
  (`modify_event_object`, shared with `nt_modify_event`). Errors: `EBADF` fd is
  not a connected socket, `EINVAL` unknown token, `EPERM` peer is not the
  publisher, `ESRCH` the event or its process is gone.

Properties:

- A caller can signal only an event whose owner process is connected to it
  through a socket it holds. No process can signal an arbitrary event, and a
  token does not reveal a handle value.
- The table is bounded by construction: 256 live tokens per process and 2048
  in total (`WINSRV_WAKE_*`), checked before insertion after pruning dead
  entries; a full table is `ENOSPC`. Entries hold a `Weak` reference and cost
  no kernel object lifetime; a dead event or process makes the token `ESRCH`.
- The table lock (`CompatWaitset` class) is never held together with
  `WIN32_SYNC_WAITERS`: signal upgrades the `Weak`, drops the table lock, then
  sets the event. The last strong reference is never released under the lock.
- Because `get_msg_queue_handle` must return a handle in the client, the
  client `ntdll` shim creates the event, publishes it and tells the server
  the token on the same connection (private request id `0xFFFF_0001`,
  token at offset 12) before returning the handle to `win32u`.
- The same mechanism covers `get_process_idle_event` and any other event the
  server sets on a client's behalf.
  Status: `get_process_idle_event` still replies `STATUS_NOT_IMPLEMENTED`
  (the event-token mechanism is not wired for it), so `WaitForInputIdle`
  fails instead of reporting an idle process.
- `get_window_list` follows the Wine server contract: with `children == 0` the
  request `handle` names the first window of a sibling run; with
  `children != 0` it is the parent (the desktop top window when zero) and the
  list recurses. `get_window_info` with size 0 returns only `last_active`.
- `update_rawinput_devices` stores the registrations per process;
  `get_rawinput_buffer` always reports an empty queue (no raw input source).

## 9. Session shared memory

- `winsrvd` creates the session section and registers it under the name
  `\KernelObjects\__wine_session` so `NtOpenSection` in `win32u` finds it. The
  existing named-section registry is populated only by NT create and hands out
  read-write protection, so two kernel changes are required:
  (a) a way for the service to register a memfd under that name (authorised
  by connection, like SIGNAL: not yet designed in detail, see the handoff), and (b) `nt_open_section` must
  honour read-only: a client must not be able to map the section writable,
  because it holds the user-handle table and seqlock words every process
  trusts. (b) is a change to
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
- **Thread exit inside a live process.** Normal exit: the patched
  `RtlExitUserThread` closes the thread's connection (the fd table is
  process-wide, so closing is explicit) and the server tears the thread's state
  down on EOF. Abnormal exit (`NtTerminateThread` from another thread, a fault
  that kills one thread): no EOF occurs because the descriptor stays in the
  process fd table, so the thread's windows, queue and timers persist until the
  process ends. This differs from Windows/Wine and is a **known limitation**,
  chosen over adding a kernel thread-exit notification or a polling liveness
  sweep (2026-12-07 revision; the earlier `THREAD_LIVE` sweep was dropped with
  the service-id design). Revisit if a real program terminates GUI threads.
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

1. Thread identity: per-thread connection keyed by `(peer pid, claimed tid)`
   (section 5); the process is the security boundary; no kernel tid check.
2. Handle range: service-owned numbers from `0x7001_0000`; `NtClose` and
   `NtDuplicateObject` on it fail (section 7).
3. Connection granularity: per thread; thread exit by closing the connection;
   abnormal thread death is a known limitation (sections 4, 10).
4. Kernel mechanism shape: a Windows-side publish op on the existing transport
   syscall plus one native signal syscall whose authority is the caller's own
   connected socket (section 8); caps stated there. No service id.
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
