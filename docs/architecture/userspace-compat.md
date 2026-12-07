# Userspace Compatibility

[English](#english) | [한국어](#korean)

<a id="english"></a>

## English

RustOS targets native binary compatibility for both Linux ELF and Windows
PE executables. Both paths live in userspace services and reach the kernel
only through narrow brokers.

### Linux ELF

The ELF path supports static and dynamic 64-bit Linux ELF binaries.

```text
runtimed (or initd autostart)
  -> request_launch_path or spawn_exec
  -> loaderd (IPC_SERVICE_LOADERD)
       open executable, validate ELF, read the bounded program headers with positioned I/O
       enforce the shared bounded/non-overlapping W^X + executable-entry gate
       SYS_RUSTOS_PROC_PREPARE_BROKER
       map main segments (+ interpreter if PT_INTERP)
       set Linux runtime broker on the prepared process
       commit and return pid
  -> kernel scheduler picks up the new task
  -> Linux libc syscalls trap into kernel
       syscalld owns MM/credential and selected signal policy via gated brokers
       clock_gettime/nanosleep use the local compat timer substrate
       vfsd owns VFS policy
```

Notes:

- The canonical Linux ABI surface lives in `rustos-user-abi::linux`, re-exported
  through `kernel/ps::api` and then `kernel/compat::user`. Do not reintroduce
  shadow ABI files under `kernel/compat/src/user`.
- Put new syscall policy in the owning service; keep trap routing and user
  copy in `kernel/compat`.
- Linux compatibility is partial. The local-fd guest probe covers pipe and
  eventfd behavior, not browser startup. `/data` needs a valid second FAT
  partition; a mount failure is reported separately from boot-volume access.
  Directory cookies are opaque: use `d_off` only to resume enumeration, not
  as an entry count. Overlong paths return `ENAMETOOLONG` at RustOS's 512-byte
  wire limit, which is smaller than Linux's limit.

### Windows PE

The PE path supports PE32+ amd64 consoles and an initial userspace Win32 GUI
bridge. The desktop shortcut **win ui test** runs an ordinary Unicode Win32 PE
against the staged `user32.dll`, `gdi32.dll`, and `imm32.dll`. This is not yet
general Win32 GUI or WoW64 support; see [the ABI and probe](../ai/abi/winui.md).

```text
runtimed
  -> loaderd
       open executable, validate DOS+PE+OPTIONAL_HEADER
       read the bounded section table with positioned I/O and enforce the same image gate
       map PE main image at an admitted randomized base
       load_system_dll_registry (system/registry/compat/windows-system-dlls.txt)
       preload startup system DLLs only (alias targets + apisetschema); the other
       registry DLLs (Wine advapi32/ole32/shell32/... application-compat set) are
       mapped by ntdll from disk on demand, so a process pays only for imports.
       ProcessParameters.DllPath = <exe dir>;C:\windows\system32 (app dir first)
       resolve_import_closure (imports + forwarders)
       build_windows_runtime_blob (argv/env, locale, heap, IO)
       SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER
       map main + DLL pages
       commit, return pid
  -> Win32 imports resolve to kernel32 forwarders in kernelbase.dll
  -> CRT calls land in msvcrt.dll / ucrtbase.dll
  -> Selected primitives (Heap*, Tls*, locale, console IO) are serviced by
     RtlMsvcrt* and Rtl* shims that talk to the runtime broker.
```

The UCRT runtime API-set is part of the import contract, not a compiler-version
accident. `api-ms-win-crt-runtime-l1-1-0.dll` resolves to `ucrtbase.dll`, and
both `_set_app_type` and the legacy-compatible `__set_app_type` spelling update
the same WinSys application-type state. The `userdemo2` import audit checks the
actual linked PE imports against this export surface on every fresh build.

PE failures now log a step name and errno (`loaderd: pe step failed
exec=... step=... errno=...`) so a `map executable failed errno=8` from the
runtime is easy to localize. The supported System32 inventory lives under
`build/image/compat/windows/System32/`. Add the canonical alias to
`BUILTIN_SYSTEM_DLL_ALIASES` in `services/loaderd/src/main.rs` if you stage
a new DLL with API-set names.

### Wayland

`uiserver` runs a built-in Wayland compositor on
`/run/user/1000/wayland-0`. Wayland clients connect, register surfaces,
attach buffers, and receive frame callbacks. The compositor enforces the
same dirty-rect contract as the rest of the UI so partial damage is
honored.

Native Wayland clients in the tree:

- `apps/wayclick`: pointer click smoke test.
- `apps/shell`: console-hosted shell launching surface.
- `apps/windows/win-ui-test`: PE window and GDI/IMM probe over Wayland SHM;
  the other PE samples use the console service.

### Compatibility Direction

- Prefer extending a userspace service over carving a new kernel broker.
- Manifests, registries, and brokers are stable contracts. Wire new policy
  through them; do not lean on filenames or paths.
- Software-only computational fallbacks (such as scalar blending) may be
  used behind the accelerated path. Do not revive a kernel/firmware display
  fallback: the DVM owns display hardware and a missing transport fails closed.

<a id="korean"></a>

## 한국어

RustOS는 Linux ELF와 Windows PE 실행 파일을 둘 다 native로 실행하는 것을
목표로 합니다. 두 경로 모두 userspace service에 있고, narrow broker로만
커널과 닿습니다.

### Linux ELF

ELF 경로는 static / dynamic 64-bit Linux ELF binary를 지원합니다.

```text
runtimed (또는 initd autostart)
  -> request_launch_path 또는 spawn_exec
  -> loaderd (IPC_SERVICE_LOADERD)
       executable open, ELF 검증, 범위가 제한된 program header를 위치 지정 읽기로 읽기
       공통 주소 범위/비중첩/W^X/실행 진입점 gate 적용
       SYS_RUSTOS_PROC_PREPARE_BROKER
       main segment map (필요하면 PT_INTERP interpreter 포함)
       prepared process에 Linux runtime broker set
       commit, pid 반환
  -> kernel scheduler가 새 task를 pickup
  -> Linux libc syscall이 kernel로 trap
       syscalld가 gated broker를 통해 MM/credential 및 일부 signal 정책 소유
       clock_gettime/nanosleep은 compat 내부 timer 경로 사용
       vfsd가 VFS 정책 소유
```

참고:

- canonical Linux ABI surface는 `rustos-user-abi::linux`에 있고
  `kernel/ps::api`와 `kernel/compat::user`를 통해 re-export 됩니다.
  `kernel/compat/src/user` 아래 shadow ABI/handle/user-copy 파일은 다시
  만들지 않습니다.
- 새 syscall 정책은 담당 서비스에 두고, trap 라우팅과 사용자 메모리 복사는
  `kernel/compat`에 둡니다.
- Linux 호환성은 부분 지원입니다. local-fd 게스트 프로브는 파이프와 eventfd를
  확인하지만 브라우저 실행을 확인하지는 않습니다. `/data`는 유효한 두 번째
  FAT 파티션이 필요하며, 실패하면 부팅 볼륨 접근과 별개로 오류를 반환합니다.
  디렉터리의 `d_off`는 항목 수가 아니라 열거를 재개하는 쿠키입니다. 경로가
  RustOS의 512바이트 전송 한도를 넘으면 `ENAMETOOLONG`을 반환합니다. 이 한도는
  Linux보다 작습니다.

### Windows PE

PE 경로는 amd64 PE32+ 콘솔과 초기 Win32 GUI 브리지를 지원합니다. 바탕화면의
**win ui test**는 `user32.dll`·`gdi32.dll`·`imm32.dll`을 호출하는 Unicode PE
프로그램입니다. 일반 Win32 GUI나 WoW64 호환을 의미하지는 않습니다.
[ABI와 검증 방법](../ai/abi/winui.md)을 참고하세요.

```text
runtimed
  -> loaderd
       executable open, DOS+PE+OPTIONAL_HEADER 검증
       bounded section table을 위치 지정 읽기로 읽고 동일 image gate 적용
       PE main image를 검증된 randomized base에 load
       load_system_dll_registry (system/registry/compat/windows-system-dlls.txt)
       system DLL preload (ntdll, kernel32, kernelbase, msvcrt, ucrtbase, ...)
       resolve_import_closure (import + forwarder)
       build_windows_runtime_blob (argv/env, locale, heap, IO)
       SYS_RUSTOS_PROC_SET_WINDOWS_RUNTIME_BROKER
       map main + DLL page
       commit, pid 반환
  -> Win32 import는 kernelbase.dll의 kernel32 forwarder로 해석
  -> CRT 호출은 msvcrt.dll / ucrtbase.dll로 진입
  -> 일부 primitive(Heap*, Tls*, locale, console IO)는 RtlMsvcrt*, Rtl*
     shim에서 runtime broker로 redirect.
```

UCRT runtime API-set도 import contract의 일부입니다.
`api-ms-win-crt-runtime-l1-1-0.dll`은 `ucrtbase.dll`로 resolve되고,
`_set_app_type`과 legacy 호환 spelling인 `__set_app_type`은 같은 WinSys
application-type 상태를 갱신합니다. `userdemo2` import audit은 fresh build마다
실제로 link된 PE import를 이 export surface와 대조합니다.

PE 실패는 이제 step 이름과 errno를 로그에 남깁니다 (`loaderd: pe step
failed exec=... step=... errno=...`). runtime이 보던 `map executable
failed errno=8`을 어느 단계에서 났는지 바로 식별할 수 있습니다.
지원되는 System32 inventory는 `build/image/compat/windows/System32/`
아래에 있습니다. API-set 이름을 가진 새 DLL을 stage하면
`services/loaderd/src/main.rs`의 `BUILTIN_SYSTEM_DLL_ALIASES`에 canonical
alias를 추가하세요.

### Wayland

`uiserver`는 `/run/user/1000/wayland-0`에서 내장 Wayland compositor를
운영합니다. Wayland client는 surface 등록, buffer attach, frame callback
수신을 사용합니다. compositor는 UI 나머지와 같은 dirty-rect 규약을
강제해서 partial damage가 올바르게 반영됩니다.

저장소 내 native Wayland client:

- `apps/wayclick`: pointer click smoke test.
- `apps/shell`: console-hosted shell launching surface.
- `apps/windows/*`: runtime의 console service를 통해 그리는 PE demo.

### 호환성 방향

- 새 kernel broker를 만들기보다 userspace service를 확장하는 쪽을
  우선합니다.
- manifest, registry, broker는 안정적인 contract 입니다. 새 정책은 이들을
  통해 연결하고, file name이나 path에 의존하지 않습니다.
- scalar blending 같은 계산용 software fallback은 가속 경로 뒤에 둘 수 있지만,
  kernel/firmware display fallback은 되살리지 않습니다. 화면 하드웨어 소유자는
  DVM이며, transport가 없으면 해당 경로는 fail closed 됩니다.
