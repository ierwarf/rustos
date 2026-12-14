#!/usr/bin/env python3
"""Build an LLVM-free, virgl-only Mesa for RustOS applications.

Ubuntu's `mesa-libgallium` links a 143 MB libLLVM that exceeds the noble
runtime cap, and RustOS only ever talks to a virtio-gpu render node (virgl), so
this builds the same Mesa the Linux driver domain already carries
(`driver-domains/linux`, Mesa 26.1.2) with `-Dllvm=disabled
-Dgallium-drivers=virgl` into the ignored bundle `apps/mesavirgl/bundle/`.

The bundle is a private prefix, not a replacement of the locked noble runtime:
an application that wants it sets `LD_LIBRARY_PATH` and the glvnd vendor file
(`apps/chrome/RUSTOS.package.toml.example` shows Chrome doing so). The host
toolchain is newer than noble, so the result is verified against noble's
runtime ABI (glibc 2.39, libstdc++ 3.4.33) and the script refuses a bundle
that needs anything newer or any library the noble runtime lacks.

Nothing is downloaded: pass the Mesa source tarball the Buildroot DVM build
already fetched. Publication of the manifest is last.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TARBALL = ROOT / "driver-domains/linux/out/dl/mesa3d/mesa-26.1.2.tar.xz"
# Buildroot's pin for mesa-26.1.2.tar.xz (package/mesa3d/mesa3d.hash).
DEFAULT_SHA256 = "bac2bca9121897a2b8162e79636b50ac998fca799c8e6cf914edd85962babdf0"
VERSION = "26.1.2"
BUNDLE = ROOT / "apps/mesavirgl/bundle"
MANIFEST = ROOT / "apps/mesavirgl/RUSTOS.package.toml"
MANIFEST_EXAMPLE = ROOT / "apps/mesavirgl/RUSTOS.package.toml.example"

# noble 24.04 runtime ceilings (libc6 2.39, gcc-14 libstdc++).
MAX_GLIBC = (2, 39)
MAX_GLIBCXX = (3, 4, 33)
MAX_CXXABI = (1, 3, 14)
# Libraries every noble runtime this repo stages provides (tools/xtask/src/stage/noble/lock.json).
ALLOWED_NEEDED = {
    "libc.so.6", "libm.so.6", "libgcc_s.so.1", "libstdc++.so.6", "libz.so.1", "ld-linux-x86-64.so.2",
    "libzstd.so.1", "libexpat.so.1", "libdrm.so.2",
    "libgbm.so.1", "libgallium-%s.so" % VERSION, "libEGL_mesa.so.0",
}
# Versioned symbols newer than noble that the host toolchain binds by default.
# Each is rebound to the version noble exports; the fallback is the original
# unversioned-era symbol, so the behavior is the one older glibc always had.
SYMVER_SHIMS = {"atan2f": "GLIBC_2.2.5"}

MESON_OPTIONS = [
    "-Dbuildtype=release",
    "-Dgallium-drivers=virgl",
    "-Dvulkan-drivers=",
    "-Dllvm=disabled",
    # No Wayland EGL platform: Mesa 26 needs libwayland-client 1.24 (noble ships
    # 1.22), and Chrome presents through its own Wayland protocol code, so the
    # surfaceless and GBM platforms are all an application needs here.
    "-Dplatforms=",
    "-Degl=enabled",
    "-Dgbm=enabled",
    "-Dgles1=disabled",
    "-Dgles2=enabled",
    "-Dopengl=true",
    "-Dglx=disabled",
    "-Dglvnd=enabled",
    "-Dvideo-codecs=",
    "-Dgallium-va=disabled",
    "-Dgallium-rusticl=false",
    "-Dspirv-tools=disabled",
    "-Dtools=",
    "-Dlmsensors=disabled",
    "-Dvalgrind=disabled",
    "-Dlibunwind=disabled",
    "-Dzstd=enabled",
]


def sha256_of(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def run(command: list[str], **kwargs) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True, **kwargs)


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def check_abi(library: Path) -> None:
    """Refuse symbols or sonames newer than the noble runtime provides."""
    dynamic = subprocess.run(["objdump", "-p", str(library)], check=True, capture_output=True, text=True).stdout
    needed = set(re.findall(r"NEEDED\s+(\S+)", dynamic))
    unexpected = needed - ALLOWED_NEEDED
    if unexpected:
        raise SystemExit(f"{library.name} needs libraries the noble runtime lacks: {sorted(unexpected)}")
    abi_nodes = set(re.findall(r"GLIBC_ABI_\w+", dynamic))
    if abi_nodes:
        # Newer toolchains default to TLS descriptors, which noble's libc lacks.
        raise SystemExit(f"{library.name} needs glibc ABI nodes noble lacks: {sorted(abi_nodes)}")
    symbols = subprocess.run(["objdump", "-T", str(library)], check=True, capture_output=True, text=True).stdout
    for tag, ceiling in (("GLIBC", MAX_GLIBC), ("GLIBCXX", MAX_GLIBCXX), ("CXXABI", MAX_CXXABI)):
        for match in set(re.findall(rf"{tag}_([0-9.]+)", symbols)):
            if version_tuple(match) > ceiling:
                offenders = sorted({line.split()[-1] for line in symbols.splitlines() if f"{tag}_{match}" in line})
                raise SystemExit(f"{library.name} needs {tag}_{match} (> noble): {offenders}")


def write_shim(directory: Path) -> Path:
    shim = directory / "symver.h"
    lines = [f'__asm__(".symver {name},{name}@{version}");' for name, version in SYMVER_SHIMS.items()]
    # `-include` also reaches the assembly sources, which cannot take C.
    shim.write_text("#ifndef __ASSEMBLER__\n" + "\n".join(lines) + "\n#endif\n")
    return shim


def build(tarball: Path, work: Path) -> Path:
    with tarfile.open(tarball) as archive:
        for member in archive.getmembers():
            target = Path(member.name)
            if target.is_absolute() or ".." in target.parts:
                raise SystemExit(f"unsafe path in source tarball: {member.name}")
        # The `data` filter additionally refuses links that leave the tree.
        archive.extractall(work / "src", filter="data")
    source = work / "src" / f"mesa-{VERSION}"
    shim = write_shim(work)
    env = dict(os.environ)
    # Traditional TLS: the host's default (descriptors) needs a newer libc.
    include = f"-mtls-dialect=gnu -include {shim}"
    env["CFLAGS"] = f"{env.get('CFLAGS', '')} {include}".strip()
    env["CXXFLAGS"] = f"{env.get('CXXFLAGS', '')} {include}".strip()
    # Noble's libstdc++ is older than the host's; link the C++ runtime
    # statically (nothing in the bundle's interface is a C++ type) and keep the
    # bundle small.
    # `$ORIGIN` (and `$ORIGIN/..` for the GBM backend directory) lets the
    # loader and the image's library audit resolve the bundle's own libraries.
    env["LDFLAGS"] = (
        f"{env.get('LDFLAGS', '')} -static-libstdc++ -static-libgcc -Wl,--strip-all "
        "-Wl,-rpath,$ORIGIN:$ORIGIN/.."
    ).strip()
    build_dir = work / "build"
    run(["meson", "setup", str(build_dir), str(source), "--prefix=/usr", "--libdir=lib/x86_64-linux-gnu", *MESON_OPTIONS], env=env)
    run(["ninja", "-C", str(build_dir)], env=env)
    stage = work / "stage"
    run(["meson", "install", "-C", str(build_dir), "--destdir", str(stage), "--no-rebuild"], env=env)
    return stage


def collect(stage: Path, destination: Path) -> None:
    """Copy exactly the runtime files, rebased so the vendor file names a relative-free library."""
    libdir = stage / "usr/lib/x86_64-linux-gnu"
    for library in ("libgallium-%s.so" % VERSION, "libEGL_mesa.so.0.0.0", "libgbm.so.1.0.0"):
        check_abi(libdir / library)
    (destination / "lib").mkdir(parents=True)
    for name in ("libgallium-%s.so" % VERSION, "libEGL_mesa.so.0.0.0", "libgbm.so.1.0.0"):
        shutil.copy2(libdir / name, destination / "lib" / name)
    # Symlinks are not packaged; ship real files under the sonames the loader asks for.
    shutil.copy2(libdir / "libEGL_mesa.so.0.0.0", destination / "lib/libEGL_mesa.so.0")
    shutil.copy2(libdir / "libgbm.so.1.0.0", destination / "lib/libgbm.so.1")
    (destination / "lib/libEGL_mesa.so.0.0.0").unlink()
    (destination / "lib/libgbm.so.1.0.0").unlink()
    backends = libdir / "gbm"
    if backends.is_dir():
        (destination / "lib/gbm").mkdir()
        for backend in backends.glob("*.so"):
            check_abi(backend)
            shutil.copy2(backend, destination / "lib/gbm" / backend.name)
    vendor = destination / "share/glvnd/egl_vendor.d"
    vendor.mkdir(parents=True)
    # glvnd dlopens `library_path` through the normal search path, which the
    # application's LD_LIBRARY_PATH already extends to this bundle.
    (vendor / "50_mesa.json").write_text(
        '{\n    "file_format_version" : "1.0.0",\n    "ICD" : {\n        "library_path" : "libEGL_mesa.so.0"\n    }\n}\n'
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tarball", type=Path, default=DEFAULT_TARBALL)
    parser.add_argument("--sha256", default=DEFAULT_SHA256)
    parser.add_argument("--force", action="store_true", help="replace an existing bundle")
    args = parser.parse_args()
    if not args.tarball.is_file():
        raise SystemExit(f"source tarball not found: {args.tarball} (build the Linux DVM once to fetch it)")
    actual = sha256_of(args.tarball)
    if actual != args.sha256:
        raise SystemExit(f"Mesa tarball SHA-256 mismatch: {actual}")
    if BUNDLE.exists() and not args.force:
        raise SystemExit(f"{BUNDLE} exists; pass --force to rebuild it")
    with tempfile.TemporaryDirectory(prefix="mesavirgl-") as scratch:
        work = Path(scratch)
        stage = build(args.tarball, work)
        fresh = work / "bundle"
        collect(stage, fresh)
        if BUNDLE.exists():
            shutil.rmtree(BUNDLE)
        BUNDLE.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(fresh), str(BUNDLE))
    shutil.copyfile(MANIFEST_EXAMPLE, MANIFEST)
    print(f"mesa-virgl {VERSION} imported into {BUNDLE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
