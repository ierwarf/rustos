# Win32 GUI on RustOS

## Architecture

`user32.dll`, `gdi32.dll`, `imm32.dll` and `win32u.dll` are **Wine 11.22's PE DLLs**
(`WINE_CORE_DLL_TARGETS` in `tools/xtask/src/build/mod.rs`), built in-process
without a Unix `.so` library or `explorer.exe`.

1. **`winsrvd`** (`services/winsrvd`, design in `docs/ai/abi/winsrvd.md`): Ring3
   window/message service serving `win32u` server requests over
   `$XDG_RUNTIME_DIR/winsrvd-0` and publishing session shared memory.
2. **Built-in `win32u` Wayland user driver**: Wine's own Wayland driver
   (`vendor/wine/dlls/win32u/wayland/*.c`, registered by
   `rustos_wayland_init_driver` in `waylanddrv_main.c` and `driver.c`
   `load_display_driver` under `RUSTOS_WIN32U_PE`, falling back to
   `null_user_driver` if the compositor connect fails). It runs in-process over
   a PE libwayland-client core (`wayland/wayland_pe_client.c`: wire protocol,
   object map, `SCM_RIGHTS` fds) on `SYS_RUSTOS_WIN32_UI_TRANSPORT`
   (`UI_SOCKET`, `UI_CONNECT`, `UI_SENDMSG`, `UI_RECVMSG`, `UI_RECVMSG_UNTIL`,
   `UI_MEMFD_*`, `UI_CLOSE`). Wine's driver sources are used as they are:
   monitors from `wl_output`, `xdg_toplevel`/`xdg_popup`, `wl_shm` surfaces,
   `wp_fractional_scale_v1`, `zwp_text_input_v3`.

## Platform profile (locale, time zone, DPI, identity)

One declarative source decides what a Windows app observes: `[display]`,
`[clock]`, `[locale]`, `[identity]` and `[windows]` in `assets/ui/bundle/ui.conf`, parsed by
`libs/platform-profile` for every consumer (uiserver, the loaderd build).
Shipped default: Korean (LCID `0412`, ACP/OEMCP 949), KST, 200% display.

- **Embedding:** `services/loaderd/build.rs` parses `SOURCE_PATH` with
  `libs/platform-profile` and embeds the encoded `WindowsPlatform` record; an invalid
  or unrepresentable profile fails the loaderd build. There is no staged copy and no
  boot-volume read at publish time (loaderd has no file client, and a read at launch
  stalled early boot).
- **Publication:** `loaderd` calls `SYS_RUSTOS_WIN32_PLATFORM_PUBLISH` (`0x5255_0078`, fixed-size
  `WindowsPlatform` v2 record in `rustos-user-abi`: locale, code pages, DPI, zone, `[identity]`
  user and computer name, `[windows] drive_c` host root) before it maps the first PE image
  (`pe_loader.rs`). Format decides the personality (`personality_gate`), so there is no
  `.exe` special case in `runtimed`. Only the registered publisher image
  (`PLATFORM_PUBLISHER_EXEC_PATH`, `/services/loaderd/loaderd.elf`) may publish; identical
  republication is accepted, different bytes are `EBUSY`. kernel-compat stores the record and
  `registry.rs` renders it (`Nls\CodePage`, `Nls\Language`, `TimeZoneInformation`,
  `Time Zones\<zone>`, `LogPixels`, `ComputerName`, `Hostname`, machine/user/volatile
  environment, shell folders). `registry.rs` holds no literal locale, zone, DPI, user or
  profile path. The NT NLS initialisation (`NtInitializeNlsFiles`, locale in the TEB) reads the
  same record.
- **Layout:** `rustos_user_abi::platform::layout` is the only list of Windows-visible
  paths and variables (`MACHINE_ENV`, `VOLATILE_ENV`, `USER_ENV`, `USER_SHELL_FOLDERS`,
  `COMMON_SHELL_FOLDERS`, `PROCESS_ENV`, `DRIVE_C_DIRS`) with `{user}`/`{computer}`/`{hostname}`
  placeholders. Ring0 renders the registry and creates the `C:` tree from them; loaderd derives
  a new process's default environment (`windows_platform.rs`) from the same tables, and a
  variable in the spawn request wins by name. Windows and Linux programs go through the same
  `runtimed` -> `loaderd` path; a PE only gains the personality-specific record above.
- **Drive letters:** `X:\path` becomes `/partitions/X/path` (`nt_dispatch.rs`
  `translate_dos_path`, uppercase drive letter `C`..`Z`); `Z:` is the POSIX root and `A:`/`B:` are unassigned. vfsd owns the
  letters (`services/vfsd/src/drive_letters.rs`, mount table): `C:` is the writable data
  partition of the boot disk when one mounted (`/partitions/C`: one mount, one
  cache, no size cap besides the partition), otherwise a 512 MiB vfsd RAM drive mounted after
  disk admission. A data partition that exists but failed to mount makes `C:` fail, never
  fall back to RAM. Later partitions are `D:`..`Y:`, then the volumes of each further
  disk of the DVM block transport in disk order (`kvm-smoke/kvm-run --disk`).
  The kernel answers drive enumeration from what vfsd has mounted
  (`windows/drive_map.rs`: a letter exists while `/partitions/<UPPER>` answers; `C:` always):
  `NtQueryInformationProcess(ProcessDeviceMap)` (`GetLogicalDrives`/`GetDriveType`),
  the `\??` and `\Device` object directories, and `NtOpenSymbolicLinkObject` of
  `\??\X:` -> `\Device\HarddiskVolumeN` (`C:` = 1, `D:` = 2, ...). The volume serial of
  `FileFsVolumeInformation` is the vfsd mount id of the drive; the volume label is
  empty (the label is not carried by `VfsStatFsWire`). The published `drive_c` (`[windows]`,
  default `/partitions/C`) is the C: root the kernel creates the `layout::DRIVE_C_DIRS` tree in.
  The read-only system image root is `layout::SYSTEM_IMAGE_ROOT` (`/compat/windows`).
- **DPI and scale are one factor:** `system_dpi = 96 x output_scale` and
  `output_scale = ceil(scale_percent / 100)` (`platform_profile::output_scale`),
  so uiserver's `wl_output.scale` / `wp_fractional_scale` factor and win32u's
  `LogPixels` cannot disagree. The Wayland driver reads the DPI through
  `NtUserGetSystemDpiForProcess` (`wayland/display.c`) and converts between
  physical Win32 pixels and Wayland logical units with the surface scale
  (`wayland_surface.c`), so it needs no profile knowledge of its own.
- **Process DPI awareness:** `sysparams_init` (win32u) reads the executable's `RT_MANIFEST`
  and applies `<dpiAwareness>` (2016, wins) or `<dpiAware>` (2005) as Windows does (`true` = system,
  `true/pm` = per-monitor); the registry `HIGHDPIAWARE`/`DPIUNAWARE` compat flags still take
  precedence. Upstream Wine ignores the manifest, which left every "dpiAware" application
  unaware: it laid out at 96 DPI (KakaoTalk's x1 skin) and was then scaled up. `winsrvd`
  stores the creator's `dpi_context` and the `dpi`/`raw_dpi` ratios from `create_window` in the window
  shm (it used constants, so `get_window_dpi_awareness_context` returned 0 and window rects were
  mapped twice, a 2x window with its content in one corner). Cross-process `get_window_rectangles` /
  `get_windows_offset` / `get_window_children_from_point` still ignore their `dpi` argument.
- **Window frame:** the title bar, borders and caption buttons of a Windows window are the compositor's
  (uiserver server-side decoration, the same as native clients). The Wayland driver requests
  `zxdg_toplevel_decoration_v1` `server_side` for windows with `WS_CAPTION` that are not child, tool-window
  or layered windows and `client_side` otherwise; `pGetWindowStyleMasks` returns the style bits the frame
  stands for, so win32u (`get_visible_rect`) sizes the surface to the area inside it. The window rectangle an
  application sees still includes Wine's own metrics for the frame, a compositor configure size is the
  undecorated area, and `wayland_configure_window` adds the difference back. The caption font's ASCII atlas is
  baked at build time; characters it lacks (Hangul titles) are rasterized at run time from the `fallback`
  face named in `ui.conf` (`fonts/ui-only/NotoSansKR-Medium-subset.otf`, kept out of `fonts/` so the image does
  not install it as a system font). Until the runtime asset loader promotes the face, those characters show `?`.
- **Owned dialogs:** a Wayland client cannot place its toplevels, so the coordinates Windows code computes for a
  dialog (a `MessageBox`, or a window centered over its owner) mean nothing to uiserver. The driver sends
  `xdg_toplevel.set_parent` for a managed window with a Windows owner (`GW_OWNER`, else `GA_ROOTOWNER`) whose owner is
  a toplevel, and uiserver applies the Windows owner/owned rules to the transient (`parent_surface_id`):
  - *Position:* when it first maps it is centered over the parent's frame (clamped to the desktop) and the parent's
    center is remembered (`parent_center`), so a later buffer of another size stays centered: a Wine popup's first
    commit is not its final size (1200x560 before 600x280). A user move or resize drops the center and is never undone.
  - *Z order:* an owned window is painted right above its owner; raising or focusing either raises the whole owner
    chain (`WindowStack::visit_draw_order`, owner groups).
  - *Minimize:* it is hidden while an owner is minimized (`owner_minimized`, applied in the window snapshot).
    Copy the dialog snapshot and release its surface mutex **before** scanning the owner chain. Focusing the
    owner can place the dialog earlier in the scan and a second lock of the dialog would stall input.
  - *Taskbar:* it has no taskbar button (`WaylandWindowSnapshot::has_taskbar_slot`).
  - *Destruction:* owned windows are destroyed with their owner by win32u itself.
  A parent cycle is `xdg_toplevel.invalid_parent`. A surface that takes a new toplevel role starts unmapped, so stale
  content from a previous role (a subsurface) no longer makes `zxdg_toplevel_decoration_v1` fail with
  `unconfigured_buffer`. Unowned popups (`WS_POPUP` without a caption) stay subsurfaces of their owner and keep the
  application's position. Not done: modal behavior (`xdg_dialog_v1`: input to the owner while a dialog is open).
  Guard: `a_transient_toplevel_is_centered_over_its_parent_once` and
  `an_owned_window_is_painted_right_above_its_owner_and_raised_with_it` (uiserver); `win-ui-test` opens a captioned
  owned dialog at an arbitrary position in the guest.
- **Pointer hit test:** `winsrvd` `get_window_children_from_point` answers like the Windows server: every window
  on the point in z order, descendants before their window, and the queried parent last when the point is on it
  (`geometry::windows_from_point`). win32u (`window_from_point`) calls it with the top-level the server picked
  as the parent, so an answer without the parent made every mouse message be dropped
  (`peek_message ... dropping msg`). `win-input-probe` (SendInput click on a system-DPI-aware window) is the guest check.
- **Guard:** `registry_renders_the_shipped_platform_profile` (kernel-compat)
  renders the shipped `ui.conf` and compares it with the profile's own view;
  `the_embedded_record_is_the_shipped_profile` (loaderd) and
  `translate_dos_path_routes_writable_c_paths_to_the_published_root_and_keeps_system32_ro`
  (kernel-compat) pin the embedding and the `C:` mapping; `nt-probe` checks ACP, OEMCP, LCIDs,
  time-zone bias, `GetDpiForSystem`, the identity environment variables, computer name and the
  profile directories in the guest.

Plan and open phases (user identity, font tables, change notifications):
`docs/ai/wine-platform-profile-plan.md`.

## Not implemented / open

The first bullet predates the switch to Wine's Wayland driver (which has
data-device, pointer and text-input sources); re-verify it before relying on it.

- Clipboard (`pUpdateClipboard` is `NULL`), cursor shape (`pSetCursor` no-op),
  pointer warping/clipping (`pSetCursorPos`/`pClipCursor` no-ops), Vulkan/OpenGL
  driver backends (`nulldrv` returns `STATUS_NOT_IMPLEMENTED`), multiple
  outputs, drag-and-drop, and system tray.
- TrueType / GDI text rendering (`TextOut`/`DrawText`): `rustos_config.h` and
  `dlfcn.h` stub out `SONAME_LIBFREETYPE` / `dlopen`, so `init_freetype_lib()`
  returns `NULL`, `font_CreateDC` skips `font_driver`, `dibdrv_SelectFont`
  leaves `pdev->font == NULL`, and `dibdrv_ExtTextOut` returns `FALSE`.
- The earlier standalone `compat/windows/services/winsys/winui/` prototype has
  been deleted after migrating its Wayland/repeat code into `win32u`.
