# Win32 GUI on RustOS

## State (2026-12-07)

`user32.dll`, `gdi32.dll`, `imm32.dll` and `win32u.dll` are **Wine 11.22's own PE
DLLs** (`WINE_CORE_DLL_TARGETS` in `tools/xtask/src/build/mod.rs`). They load
and resolve, but any call that needs the window/message server fails: Wine's
`wine_server_call` is stubbed in `ntdll` (`STATUS_NOT_IMPLEMENTED`) because
`wineserver` was removed (`vendor/wine/RUSTOS-PATCHES.md`). No Windows window can
be created until the pieces below exist. `apps/windows/win-ui-test` therefore
does not run.

The earlier hand-written `user32`/`gdi32`/`imm32` (about 18/5/4 exports, one
fixed-size window per process, a local DIB, no child windows or menus) was
deleted: Wine's DLLs import 278 `user32` and 159 `gdi32` names it never
exported, and its message semantics could not be extended to match Windows.

## What still exists from that front end

In `compat/windows/services/winsys/winui/` (not built by anything now; seed
for the display driver):

- `wl.c`/`wl.h`: Wayland client over the Windows-only
  `SYS_RUSTOS_WIN32_UI_TRANSPORT` (fd-table Unix stream connect/sendmsg/recvmsg
  plus a writable memfd; it inherits socket authorization, peer credentials,
  SCM_RIGHTS handling and per-job accounting and cannot dispatch arbitrary Linux
  syscalls). The connection waits for the server-decoration event and the xdg
  configure ack before the first commit, rewrites an in-use memfd only after
  `wl_buffer.release`, and binds `zwp_text_input_manager_v3`: the compositor's
  input method (`input-console-device.md`) delivers `text_input.done`
  commit/preedit.
- `key_repeat.h`/`key_repeat_test.c`: repeat policy from
  `wl_keyboard.repeat_info` (600 ms delay, 25 Hz default on RustOS), drained
  before a due repeat; release, focus loss, unmap and keyboard removal cancel it.
- `transport.h`: the transport syscall wrapper.

## Required to replace it

1. A Ring3 window/message service (`winsrvd`) serving the ~113 server requests
   `win32u` issues and publishing the session shared memory it reads, with
   `ntdll`'s `wine_server_call` routed to it. Design: `winsrvd.md` (not
   implemented). Registry, events, files, sections and processes stay in Ring0
   NT syscalls.
2. A `win32u` user driver that maps windows to `uiserver` Wayland surfaces and
   converts compositor input (keys, pointer, text-input commit/preedit) into
   `send_hardware_message`, reusing the files above.
3. Then re-establish the probe: `apps/windows/win-ui-test` creates a window,
   changes color on click, and commits Hangul (`gksrmf` + Space -> `U+D55C U+AE00`)
   through `WM_CHAR`.

Do not substitute dummy exports for missing USER/GDI behavior.
