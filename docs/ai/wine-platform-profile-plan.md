# Wine and RustOS settings: one platform profile (plan, 2026-12-09)

Status (2026-12-09): P1-P3 and P6 are implemented (Korean default decided: LCID 0412, ACP/OEMCP 949, KST,
200% -> DPI 192). P4 is done for identity and paths: `[identity]` (user, computer) and `[windows] drive_c`
are profile values, Ring0 `registry.rs` and the DOS-path translation hold no user/path literal, and the
process environment is derived by loaderd from the same `platform::layout` tables. The `.exe` special case in
`runtimed` is gone: loaderd embeds the profile (`build.rs`) and publishes it when it first maps a PE image.
Not done: the two font alias tables (`registry.rs`), a vfsd-registered mount for `C:` (it is a profile path
today), P5 (dynamic change). Contract and guards: `docs/ai/abi/winui.md` "Platform profile". `nt-probe`
verifies the guest side (4-vCPU KVM). The original plan and inventory follow unchanged (they still say
`runtimed` publishes; that was replaced as above).

## Problem

A setting that a Windows app can observe is currently defined in several unrelated places, and nothing checks that
they agree:

| Setting | Defined in | Value today | Disagrees with |
| --- | --- | --- | --- |
| Display scale | `assets/ui/bundle/ui.conf` `[display]` (uiserver `ui_scale`) | 200% | the Wayland driver takes its DPI from `NtUserGetSystemDpiForProcess`; win32u `system_dpi` comes from `HKCU\Control Panel\Desktop\LogPixels`, which `registry.rs` never sets, so 96 |
| Local time | `ui.conf` `[clock] utc_offset_minutes` | +540 (KST) | `registry.rs` TimeZoneInformation `Bias`=0, "UTC" |
| Locale / code page | `registry.rs` (`ACP` 1252, `OEMCP` 437, `Default` 0409) | en-US | the same file substitutes Korean fonts (`Malgun Gothic`, `굴림`, ...), the Linux env has `LANG=C.UTF-8` (`runtime-env.tsv`) |
| User identity and paths | `registry.rs` (`rustos`, `C:\users\rustos`) | hard-coded | runtimed's per-uid profile root and `{profile_root}` |
| Font families | `registry.rs` (two literal alias tables) | Noto Sans / Noto Sans CJK KR | the fonts actually staged by xtask and the fonts uiserver loads from `ui.conf` |
| Environment (Linux apps) | `stage/mod.rs` `DEFAULT_RUNTIME_ENV` -> `runtime-env.tsv`, resolved per launch by runtimed | templates | this is the one place that already works as a single source |

Two consequences beyond DPI: the Korean shell clock and Windows app time differ by 9 hours, and ANSI Windows apps
get code page 1252 while the system advertises Korean fonts.

Architecture conflict: `registry.rs` (Ring0) holds policy values. Per `AGENTS.md`, Ring0 keeps the mechanism (a
registry store) and Ring3 owns policy.

## Target structure

1. **One declarative source.** Generalise `ui.conf` into the platform profile: `[display]`, `[clock]` (existing)
   plus `[locale]` (LCID, ACP/OEMCP, UI language), `[input]` (keyboard layout, IME), `[fonts]` (default families per
   script), `[identity]` (user name, profile layout). Parsed by one typed crate (`libs/session-profile` is the
   natural home, it already owns the template grammar), used by uiserver, runtimed, winsrvd and xtask.
2. **Ring3 resolves, Ring0 stores.** runtimed resolves the profile per launch, exactly as it resolves
   `runtime-env.tsv` today, and hands the Windows-visible subset to the kernel when it creates a PE process group.
   `registry.rs` renders its hives from that subset and keeps no literal policy values.
3. **The driver reads the same facts.** Wine's Wayland driver derives monitor DPI, buffer scale and logical/physical
   conversion from the profile's display scale, not from a Wine registry key.
4. **Changes propagate.** A profile change goes uiserver -> winsrvd -> processes as `WM_SETTINGCHANGE`,
   `WM_DPICHANGED`, `WM_TIMECHANGE`, `WM_INPUTLANGCHANGE`.
5. **No Wine-private configuration.** No `winecfg`, no `Software\Wine\*` value that the image does not generate.

## Phases

| Phase | Work | Done when |
| --- | --- | --- |
| P0 inventory | List every registry key and env var the vendored Wine DLLs read at startup (`rg 'Software\\\\Wine'`, `get_dword_entry`, `reg_open_*` in `vendor/wine/dlls/{win32u,ntdll,user32,gdi32,kernelbase}`) and tag each as profile / fixed in source / delete. Add an xtask check that fails if a profile-owned key is also a literal in `registry.rs`. | Table committed; check green |
| P1 profile type | Typed profile in `libs/session-profile`, parser shared with uiserver (`ui_config.rs`), defaults identical to today's values so nothing changes yet. | uiserver and runtimed parse the same file; unit tests |
| P2 DPI and time | Publish `LogPixels` (96 x scale) and the real `TimeZoneInformation` from the profile; driver sets source DPI and `set_buffer_scale`. This is the DPI work already proposed. | `nt-probe` checks `GetDpiForSystem` and local-time bias; KakaoTalk picks the `x2.0` skin |
| P3 locale and input | ACP/OEMCP/LCID/keyboard layout from the profile; Korean default decided with the user (see below). | `GetACP`, `GetUserDefaultLCID`, `GetKeyboardLayout` probe; Hangul IME path unchanged |
| P4 identity and fonts | User/profile paths from runtimed's resolved profile root; font substitution generated from the staged font set (one list in xtask) instead of two literal tables. | Registry has no literal user path or alias; font probe resolves each alias to a staged file |
| P5 dynamic change | Scale/time/layout change notifications. | Changing `scale_percent` at runtime resizes a running Windows app |
| P6 guard | Contract in `docs/ai/abi/winui.md` plus a host test that renders the registry from a profile and compares it with the uiserver view of the same profile. | Test red when the two diverge |

Order: P0 and P1 first (no behavior change), then P2 (the user-visible fix), then P3-P5.

## Decisions needed from the user

- **Default locale and time zone.** `ui.conf` already assumes KST. Recommendation: Korean (LCID 0412, ACP 949, KST)
  as the shipped default, overridable in the profile, rather than probing the host.
- **Fractional scale.** The profile rounds the percent up to an integer factor (`output_scale`); Wine's Wayland
  driver already consumes `wp_fractional_scale`, so a fractional DPI is a profile/uiserver change, not a driver one.

## Risks and unknowns

- Whether the kernel registry is per process group or global decides how P2/P5 deliver values; not yet checked.
- win32u reads `LogPixels` once at init, before the driver connects, so the value must be in the registry before
  the first Windows process runs; a late driver-side fix is too late for `system_dpi`.
- Changing ACP from 1252 can change behavior of every ANSI app; needs the `nt-probe` and KakaoTalk runs before and
  after.
- TrueType rendering under `RUSTOS_WIN32U_PE` is still unavailable (`init_freetype_lib` returns NULL, see the
  handoff), so P4's font check may only prove the registry, not rendered glyphs.
