#!/usr/bin/env python3
"""Import the pinned official KakaoTalk x64 installer as a local RustOS app.

Never runs the installer or any extracted file. The NSIS installer is read as
data (solid LZMA payload plus its script header) and only the regular files it
would copy into its install directory are written. Publication of the manifest
is last, so a failed first import cannot register an incomplete application.
"""
from __future__ import annotations

import argparse
import hashlib
import lzma
import os
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
APP = ROOT / "apps/kakaotalk"
DEFAULT_PACKAGE = ROOT / "build/external-apps/kakaotalk/KakaoTalk_Setup.exe"
# Official https://app-pc.kakaocdn.net/talk/win32/x64/KakaoTalk_Setup.exe, version
# 26.10.0.5364, matching the winget-pkgs manifest Kakao.KakaoTalk (x64 InstallerSha256).
# This local pin is reproducibility evidence, not an independent vendor signature.
DEFAULT_SHA256 = "9b36a05a69b4845a91c56db4b9d88d6861d70fe8feda3118de892bdb5da2329c"
MAX_FILES = 20_000
MAX_BYTES = 1024 * 1024 * 1024
NSIS_MAGIC = b"\xef\xbe\xad\xdeNullsoftInst"

# NSIS 3 (Unicode) opcodes and variables this reader understands.
EW_ASSIGNVAR, EW_CREATEDIR, EW_EXTRACTFILE = 25, 11, 20
VAR_INSTDIR, VAR_OUTDIR, VAR_PLUGINSDIR, VAR_TEMP = 21, 22, 26, 25
NS_LANG_CODE, NS_SHELL_CODE, NS_VAR_CODE, NS_SKIP_CODE = 1, 2, 3, 4


def check_digest(package: Path, expected: str) -> None:
    if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
        raise ValueError("expected SHA-256 must be 64 lowercase hexadecimal digits")
    with package.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"KakaoTalk installer SHA-256 mismatch: {actual}")


def decompress_payload(blob: bytes) -> bytes:
    """Decode the installer's solid LZMA stream (props byte + 4-byte dictionary)."""
    at = blob.find(NSIS_MAGIC)
    if at < 4:
        raise ValueError("not an NSIS installer")
    start = at + len(NSIS_MAGIC) + 8
    props, dict_size = blob[start], struct.unpack_from("<I", blob, start + 1)[0]
    if props >= 9 * 5 * 5:
        raise ValueError("unsupported NSIS compression (not solid LZMA)")
    lc, rest = props % 9, props // 9
    decoder = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dict_size, "lc": lc,
                  "lp": rest % 5, "pb": rest // 5}],
    )
    out = bytearray()
    position, step = start + 5, 1 << 20
    while position < len(blob) and not decoder.eof:
        out += decoder.decompress(blob[position:position + step], max_length=MAX_BYTES - len(out))
        position += step
        if len(out) >= MAX_BYTES:
            raise ValueError("installer payload exceeds the import size bound")
    return bytes(out)


class Script:
    """The NSIS script header: entries and the Unicode string table."""

    def __init__(self, payload: bytes):
        self.payload = payload
        size = struct.unpack_from("<I", payload, 0)[0]
        self.header = payload[4:4 + size]
        self.data_base = 4 + size
        blocks = [struct.unpack_from("<II", self.header, 4 + 8 * i) for i in range(8)]
        self.entries_at, self.entry_count = blocks[2]
        self.strings_at = blocks[3][0]

    def entries(self):
        for index in range(self.entry_count):
            yield struct.unpack_from("<7I", self.header, self.entries_at + 28 * index)

    def string(self, offset: int) -> str:
        position, out = self.strings_at + 2 * offset, []
        while True:
            code = struct.unpack_from("<H", self.header, position)[0]
            position += 2
            if code == 0:
                return "".join(out)
            if code == NS_VAR_CODE:
                packed = struct.unpack_from("<H", self.header, position)[0]
                position += 2
                out.append(f"${(packed & 0x7F) | (((packed >> 8) & 0x7F) << 7)}")
            elif code in (NS_LANG_CODE, NS_SHELL_CODE):
                position += 2
                out.append("$?")
            elif code == NS_SKIP_CODE:
                out.append(chr(struct.unpack_from("<H", self.header, position)[0]))
                position += 2
            else:
                out.append(chr(code))

    def block(self, data_offset: int) -> bytes:
        position = self.data_base + data_offset
        length = struct.unpack_from("<I", self.payload, position)[0]
        if length & 0x80000000 or position + 4 + length > len(self.payload):
            raise ValueError("malformed installer data block")
        return self.payload[position + 4:position + 4 + length]


def install_files(script: Script):
    """Yield (relative install path, data offset) for each file copied into the
    install directory, in script order. Plugin and temp extractions are skipped."""
    install_aliases = {f"${VAR_INSTDIR}"}
    outdir = f"${VAR_INSTDIR}"
    for which, a, b, c, *_ in script.entries():
        if which == EW_ASSIGNVAR and a not in (VAR_INSTDIR, VAR_OUTDIR):
            # `StrCpy $var $OUTDIR` made while OUTDIR is the install directory
            # names another alias for it (the script re-sets the path through it).
            if script.string(b) == f"${VAR_OUTDIR}" and outdir in install_aliases:
                install_aliases.add(f"${a}")
        elif which == EW_CREATEDIR and b == 1:
            outdir = script.string(a)
        elif which == EW_EXTRACTFILE:
            name = script.string(b)
            parts = (outdir + "\\" + name).split("\\")
            # A remaining `$n` component is a plugin/temp directory or an
            # unresolved variable: not part of the installed tree.
            if parts[0] not in install_aliases or any("$" in part for part in parts[1:]):
                continue
            yield "/".join(parts[1:]), c


def safe_relative(path: str) -> str:
    parts = path.split("/")
    if not parts or any(p in ("", ".", "..") or ":" in p or "\x00" in p for p in parts):
        raise ValueError(f"unsafe installer path {path!r}")
    return path


def extract_bundle(script: Script, destination: Path) -> int:
    chosen: dict[str, int] = {}
    for path, offset in install_files(script):
        chosen[safe_relative(path)] = offset  # a later extraction replaces an earlier one
    if not chosen or "KakaoTalk.exe" not in chosen:
        raise ValueError("installer does not install KakaoTalk.exe")
    if len(chosen) > MAX_FILES:
        raise ValueError("installer has too many files")
    total = 0
    for path, offset in sorted(chosen.items()):
        data = script.block(offset)
        total += len(data)
        if total > MAX_BYTES:
            raise ValueError("installer files exceed the import size bound")
        target = destination.joinpath(*path.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
    return len(chosen)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package", type=Path, default=DEFAULT_PACKAGE)
    parser.add_argument("--sha256", default=DEFAULT_SHA256)
    parser.add_argument("--list", action="store_true", help="print the install tree and exit")
    args = parser.parse_args()

    check_digest(args.package, args.sha256)
    script = Script(decompress_payload(args.package.read_bytes()))
    if args.list:
        for path, offset in install_files(script):
            print(len(script.block(offset)), path)
        return 0

    manifest, example = APP / "RUSTOS.package.toml", APP / "RUSTOS.package.toml.example"
    bundle = APP / "bundle"
    if bundle.exists() or manifest.exists():
        print("KakaoTalk is already imported; remove apps/kakaotalk/bundle and "
              "RUSTOS.package.toml first (existing imports are never overwritten)", file=sys.stderr)
        return 1
    staging = APP / ".bundle-import"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    try:
        count = extract_bundle(script, staging)
        os.replace(staging, bundle)
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    shutil.copyfile(example, manifest)  # published last
    print(f"imported {count} files into {bundle.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
