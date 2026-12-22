# Google Chrome — local import

[English](#english) | [한국어](#한국어)

## English

Chrome is a proprietary external Linux application, not a RustOS build product.
The binary is not committed or downloaded by normal builds. Import the already
downloaded official amd64 `.deb` explicitly:

```sh
python3 tools/agent/import-chrome.py
cargo xtask build
```

The importer checks the pinned SHA-256 for Google Chrome 157.0.8103.38-1,
extracts only `opt/google/chrome` into the ignored `apps/chrome/bundle/`, and
publishes the ignored `RUSTOS.package.toml` from the checked-in example last.
The `prebuilt-app` builder installs the bundle at `/apps/chrome`. A fresh
checkout without the import has no Chrome package and no download requirement.
A changed package version requires an explicitly reviewed `--sha256` value.
Existing imports are never overwritten implicitly.

## Installing on `C:` by hand (no staging)

Chrome can also live on the writable `C:` volume instead of the system
partition. Nothing in `cargo xtask` writes `C:` or `D:` (build, `kvm-run` and
`kvm-smoke` only rewrite the system partition), so this is a manual copy onto
the disk image's `C:` partition:

- `C:\apps\chrome` (`/partitions/C/apps/chrome`) holds the whole self-contained
  folder: the `bundle/` contents, the shared libraries Chrome needs in `lib/`
  (the launch environment puts it first on `LD_LIBRARY_PATH`), and `app.tsv`,
  copied from [`app.tsv.example`](app.tsv.example).
- The runtime reads `/partitions/C/apps/*/app.tsv` when a program is requested
  (runtimed) and keeps looking while uiserver runs (launcher). An entry from
  `C:` is unsigned, so it may only be a manual, unprivileged launch of a
  program inside its own folder, and a signed entry always wins a name clash
  (`libs/runtime-control/src/external_apps.rs`).
- `kvm-smoke --chrome-gpu-launch-probe` needs `--os-disk PATH` for a disk that
  already carries the folder.

**Not proven yet.** The staged build still installs Chrome under `/apps/chrome`
because the closure it needs is larger than the library directory: on the
current image 107 shared libraries (111 MiB) lie outside the bundle, and the
build also supplies NSS dlopen modules, Qt Wayland plugins, XKB data, Noto
fonts, glibc locales and gconv modules from the system partition. Moving
Chrome to `C:` means placing all of that in the folder and pointing Chrome at
it with environment variables; none of that has been booted. Until it has,
keep the local `RUSTOS.package.toml` so Chrome stays in the system partition.

`Google Chrome` appears on uiserver's desktop with a browser glyph. Its startup
mode is **none**: no Chrome autostart file or boot/session launch is installed.
The desktop action names the real `/apps/chrome/chrome` ELF, not the host shell
wrapper, and selects Wayland. Chrome uses V8's default JIT settings. Import,
build, and ordinary boot do not run Chrome.

This is installation/discovery, not proof that Chrome runs. Shared-library,
Linux syscall, sandbox, writable-profile and Wayland compatibility still need
separate tests. The checked-in example launches Chrome with `--no-sandbox` as
an interim measure: RustOS has no user namespaces or setuid sandbox yet, and
without the flag Chrome aborts in `setuid_sandbox_host.cc`. The checked-in
examples omit `--user-data-dir` so Chrome stores its profile under
`$XDG_CONFIG_HOME/google-chrome` (`/partitions/C/config/google-chrome` when `C:`
is writable, using persistent FAT32 symlinks for `SingletonLock`/
`SingletonSocket`/`SingletonCookie`, and falling back to
`/tmp/rustos-profile-1000/config/google-chrome` when `C:` is absent or
read-only).
Do not browse untrusted content until a real sandbox exists. Turning off
background networking is not a network isolation guarantee.
No package maintenance
scripts, host installation, cron integration, or host setuid/setgid permissions
are applied; privilege bits are stripped during extraction. The recorded digest
is a local pin, not an independent verification of Google's package signature.
Locally imported payloads are not checked-in formal source evidence.

For a local startup diagnostic **without `--disable-gpu`**, use
`cargo xtask kvm-smoke --rustos-vcpus 1 --timeout 60 --chrome-gpu-launch-probe`.
This selects fixed launch arguments from a private boot contract, not a change
in the installed Chrome profile. The virtual DVM has no NIC or host network
sidecar in this run; Chrome only visits the test page on the per-run disk.
This test requires eight virgl WebGL2 draws with fences and exact pixel
readback, as well as a real committed Wayland frame. It does not prove
hardware browser compositing/raster or a sandboxed product profile. See the [GPU evidence](../../docs/ai/chrome-gpu-g0-evidence.md).

The shipped entry no longer passes `--disable-gpu`; it sets the Mesa environment
for the private virgl-only bundle `apps/mesavirgl` (build it with
`python3 tools/agent/build-mesa-virgl.py`). Chrome finds the GPU only in a
topology that attaches the render channel, so run the diagnostic as
`cargo xtask kvm-smoke --chrome-gpu-launch-probe --dvm-gpu-rpc`; without the
channel there is no render node and WebGL2 stays unavailable. `--no-sandbox`
is still required, so this is not the sandboxed product profile, and
hardware compositing is not claimed (see the handoff for what is verified).

### Startup work removed from every launch

- **Font cache.** `cargo xtask stage` runs the host `fc-cache` against the image
  and ships `/usr/share/fontconfig-cache` (first `<cachedir>` of the staged
  `/etc/fonts/fonts.conf`), one `*-le64.cache-12` per font directory, so Chrome's
  bundled fontconfig reads parsed font data instead of scanning every font file
  and failing to write the result. fontconfig accepts a cache when its recorded
  directory mtime equals the directory's mtime or the directory's mtime is `0`
  (the image's FAT directories carry the zero FAT date, which the FAT driver
  reports as unset), so the cache stays valid whatever time the host staged it.
  A guest that reports a non-zero directory mtime rejects the caches and falls
  back to scanning into the writable cache directory (the previous behaviour).
  Staging fails if `fc-cache` is missing or writes a cache format other than 12.
- **Probes and background services.** The manifest passes `--no-first-run`,
  `--no-default-browser-check`, `--password-store=basic` (no keyring D-Bus
  probe), and disables component update, sync, default apps, domain reliability,
  `MediaRouter`, `OptimizationHints` and `Translate`; `GSETTINGS_BACKEND=memory`
  and `GIO_USE_VFS=local` stop GIO looking for dconf and gvfs. None of these
  touch the sandbox policy; `--no-sandbox` remains the documented interim.

## 한국어

Chrome은 RustOS가 빌드하는 프로그램이 아니라 외부 Linux 앱입니다. 바이너리는
Git에 넣지 않으며 일반 빌드에서 자동 다운로드하지 않습니다. 이미 받은 공식
amd64 `.deb`를 다음과 같이 명시적으로 가져옵니다.

```sh
python3 tools/agent/import-chrome.py
cargo xtask build
```

가져오기는 고정 SHA-256을 확인한 뒤 Chrome 본체와 리소스만 로컬 `bundle/`에
풀고 패키지 등록 파일을 마지막에 만듭니다. 이후 이미지의 `/apps/chrome`에
포함됩니다. 가져오지 않은 checkout에는 Chrome 패키지가 없으며 기존 가져오기
결과를 자동으로 덮어쓰지 않습니다. 무샌드박스 실험 설정은 Git에서 제외된
로컬 매니페스트에만 두고, 이름에 표시하여 외부 네트워크가 차단된 테스트에서만
사용하세요. 백그라운드 네트워크 옵션만으로는 네트워크가 차단되지 않습니다.

uiserver 바탕화면에 `Google Chrome`이 표시되지만 **자동 실행하지 않습니다**.
실행 아이콘은 실제 Chrome ELF와 Wayland 옵션에 연결되며 V8의 기본 JIT 설정을
사용합니다. Chrome 실행 호환성은
아직 보장하지 않으며 라이브러리·시스템 호출·샌드박스·프로필·Wayland 시험은
별도입니다. 호스트 설치, 패키지 스크립트 실행, cron 등록, 샌드박스 우회는 하지
않고 setuid/setgid 비트도 제거합니다.
