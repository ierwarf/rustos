# KakaoTalk — local import

KakaoTalk is a proprietary external Windows application, not a RustOS build
product. The installer is not committed or downloaded by normal builds. Import
the official x64 installer explicitly:

```sh
mkdir -p build/external-apps/kakaotalk
curl -fLo build/external-apps/kakaotalk/KakaoTalk_Setup.exe \
  https://app-pc.kakaocdn.net/talk/win32/x64/KakaoTalk_Setup.exe
python3 tools/agent/import-kakaotalk.py
cargo xtask build
```

The importer checks the pinned SHA-256 (KakaoTalk 26.10.0.5364, the x64
`InstallerSha256` of the winget-pkgs manifest `Kakao.KakaoTalk`), reads the NSIS
installer as data, writes only the files its script installs into the ignored
`apps/kakaotalk/bundle/`, and publishes the ignored `RUSTOS.package.toml` from
the checked-in example last. Neither the installer nor any extracted file is
run. Existing imports are never overwritten.

The installer itself is an i386 NSIS stub, which RustOS cannot run (the PE
loader accepts only AMD64), so the desktop entry launches the extracted PE64
`KakaoTalk.exe` directly. `KakaoTalk` appears on uiserver's desktop; its startup
mode is **none**.

This is installation/discovery, not proof that KakaoTalk runs. `KakaoTalk.exe`
is Themida-protected (`.themida`, `.vm_sec`, `.boot` sections) and imports 36
DLLs, most of which RustOS does not provide yet. See `docs/ai/abi/winui.md`.

## On `C:` by hand

`app.tsv.example` registers a copy placed at `C:\apps\kakaotalk`
(`/partitions/C/apps/kakaotalk`); the runtime discovers it like Chrome (see
`apps/chrome/README.md`). xtask never writes `C:` or `D:`. Not booted yet: the
system partition install above is the one in use.
