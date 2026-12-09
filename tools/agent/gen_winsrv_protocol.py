#!/usr/bin/env python3
"""Generate the Rust wire constants of `winsrvd` from Wine's server_protocol.h.

Offsets are taken from the real C layout: a probe translation unit with one
`offsetof`/`sizeof` constant per field is compiled to assembly by the mingw
cross compiler (the same ABI as the PE `win32u` that sends the requests) and
the constants are read back, so no struct arithmetic is repeated by hand.

Usage: gen_winsrv_protocol.py [--check]
  default  rewrite services/winsrvd/src/wire/generated.rs
  --check  fail if the checked-in file differs from a fresh generation
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEADER = ROOT / "vendor/wine/include/wine/server_protocol.h"
OUT = ROOT / "services/winsrvd/src/wire/generated.rs"
CC = "x86_64-w64-mingw32-gcc"


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def parse(text: str):
    text = strip_comments(text)
    version = int(re.search(r"#define SERVER_PROTOCOL_VERSION (\d+)", text).group(1))
    enum = re.search(r"enum request\s*\{(.*?)\};", text, re.S).group(1)
    names = [m for m in re.findall(r"REQ_(\w+)", enum) if m != "NB_REQUESTS"]
    structs = {}
    for kind in ("request", "reply"):
        for m in re.finditer(r"struct (\w+)_%s\s*\{(.*?)\n\};" % kind, text, re.S):
            name, body = m.group(1), m.group(2)
            fields = []
            for line in body.split(";"):
                line = line.strip()
                if not line or line.startswith("struct %s_header" % kind):
                    continue
                mm = re.search(r"(\w+)\s*(\[[^\]]*\])?\s*$", line)
                if not mm:
                    continue
                field = mm.group(1)
                if field.startswith("__pad") or field == "__header":
                    continue
                fields.append(field)
            structs[(name, kind)] = fields
    return version, names, structs


# Shared session objects (written by the server, read by win32u through the
# session section): struct -> fields whose offsets are exported.
SHARED = {
    "desktop_shm_t": ["flags", "cursor", "keystate", "monitor_serial", "keystate_serial"],
    "queue_shm_t": ["access_time", "wake_mask", "wake_bits", "changed_mask", "changed_bits",
                    "internal_bits", "hooks_count"],
    "input_shm_t": ["foreground", "active", "focus", "capture", "menu_owner", "move_size", "caret",
                    "caret_rect", "cursor", "cursor_count", "keystate", "keystate_lock",
                    "keystate_serial"],
    "class_shm_t": ["name_offset", "name_len", "name", "local", "info", "extra"],
    "window_shm_t": ["class", "dpi_context", "fnid", "ansi", "dpi", "raw_dpi", "private_size",
                     "extra_size", "info", "extra"],
    "shared_object_t": ["seq", "id", "shm"],
    "struct user_entry": ["offset", "tid", "pid", "id", "uniq"],
    "struct class_info": ["atom", "style", "cls_extra", "win_extra", "cursor", "background", "icon",
                          "icon_small", "instance", "wndproc", "menu_name"],
    "struct window_info": ["id", "instance", "user_data", "wndproc"],
    "struct object_attributes": ["rootdir", "attributes", "sd_len", "name_len"],
    "struct monitor_info": ["raw", "virt", "flags", "dpi", "raw_dpi"],
    "struct shared_cursor": ["x", "y", "last_change", "clip"],
    "struct cursor_pos": ["x", "y", "time", "info"],
    "struct property_data": ["atom", "string", "data"],
    "struct hw_msg_source": ["device", "origin"],
    "struct rawinput": ["type", "device", "wparam", "usage"],
    "struct rawinput_device": ["usage", "flags", "target"],
    "struct hardware_msg_data": ["info", "size", "hw_id", "flags", "source", "rawinput"],
    # `union hw_input` members are reached through the anonymous structs; a
    # dotted field becomes an underscore name (`kbd.vkey` -> `kbd_vkey`).
    "union hw_input": ["type", "kbd.vkey", "kbd.scan", "kbd.flags", "kbd.time", "kbd.info",
                       "mouse.x", "mouse.y", "mouse.data", "mouse.flags", "mouse.time",
                       "mouse.info", "mouse.raw_count", "hw.msg", "hw.wparam", "hw.lparam"],
}


def shared_ident(name: str) -> str:
    return name.replace("struct ", "").replace("union ", "").replace("_t", "")


def field_ident(field: str) -> str:
    return field.replace(".", "_")


def probe(names, structs):
    lines = ['#include <stddef.h>', '#include "wine/server_protocol.h"', '#include "ntuser.h"']
    for sname, fields in SHARED.items():
        ident_ = shared_ident(sname)
        lines.append(f"const unsigned int SH_{ident_} = sizeof({sname});")
        for f in fields:
            lines.append(f"const unsigned int SHO_{ident_}_{field_ident(f)} = offsetof({sname}, {f}) + 0x10000;")  # nonzero: zero const data is not emitted
    lines.append("const unsigned int SH_MAX_USER_HANDLES = MAX_USER_HANDLES;")
    lines.append("const unsigned int SH_NB_HOOKS = NB_HOOKS;")
    for name in names:
        for kind in ("request", "reply"):
            fields = structs.get((name, kind))
            if fields is None:
                continue
            lines.append(f"const unsigned int S_{name}_{kind} = sizeof(struct {name}_{kind});")
            for f in fields:
                lines.append(
                    f"const unsigned int O_{name}_{kind}_{f} = offsetof(struct {name}_{kind}, {f});"
                )
    lines.append("const unsigned int S_generic_request = sizeof(union generic_request);")
    lines.append("const unsigned int S_generic_reply = sizeof(union generic_reply);")
    return "\n".join(lines) + "\n"


def compile_probe(source: str):
    with tempfile.TemporaryDirectory() as tmp:
        c = Path(tmp) / "probe.c"
        s = Path(tmp) / "probe.s"
        c.write_text(source)
        inc = ROOT / "vendor/wine/include"
        subprocess.run(
            [CC, "-D__WINESRC__", f"-I{inc}", f"-I{inc}/wine", f"-I{inc}/msvcrt",
             "-S", "-O0", "-o", str(s), str(c)],
            check=True, stdout=subprocess.DEVNULL,
        )
        asm = s.read_text()
    values = {}
    for m in re.finditer(r"^((?:SHO?|[SO])_\w+):\n(?:\s*\.[a-z0-9]+[^\n]*\n)*?\s*\.long\s+(\d+)", asm, re.M):
        values[m.group(1)] = int(m.group(2))
    return values


RUST_KEYWORDS = {
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "static", "struct", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "become", "box", "do", "final", "macro", "override",
    "priv", "try", "typeof", "unsized", "virtual", "yield",
}


def ident(name: str) -> str:
    if name in {"self", "super", "crate", "Self"}:
        return name + "_"
    return f"r#{name}" if name in RUST_KEYWORDS else name


def emit(version, names, structs, values):
    out = [
        "//! Generated by tools/agent/gen_winsrv_protocol.py from Wine's",
        "//! server_protocol.h; do not edit. Offsets are from the PE C layout.",
        "#![allow(non_upper_case_globals, dead_code)]",
        "",
        f"pub const SERVER_PROTOCOL_VERSION: u32 = {version};",
        f"pub const REQUEST_MAX_SIZE: usize = {values['S_generic_request']};",
        f"pub const REPLY_MAX_SIZE: usize = {values['S_generic_reply']};",
        f"pub const REQUEST_COUNT: usize = {len(names)};",
        "",
        "pub const REQUEST_NAMES: [&str; REQUEST_COUNT] = [",
    ]
    out += [f'    "{n}",' for n in names]
    out += ["];", ""]
    for i, n in enumerate(names):
        out.append(f"pub const REQ_{n}: u32 = {i};")
    out.append("")
    out.append("/// Layout of the shared session objects (see `session.rs`).")
    out.append("pub mod shm {")
    out.append(f"    pub const MAX_USER_HANDLES: usize = {values['SH_MAX_USER_HANDLES']};")
    out.append(f"    pub const NB_HOOKS: usize = {values['SH_NB_HOOKS']};")
    for sname, fields in SHARED.items():
        ident_ = shared_ident(sname)
        out.append(f"    pub mod {ident_} {{")
        out.append(f"        pub const SIZE: usize = {values['SH_' + ident_]};")
        for f in fields:
            out.append(f"        pub const {ident(field_ident(f))}: usize = {values[f'SHO_{ident_}_{field_ident(f)}'] - 0x10000};")
        out.append("    }")
    out.append("}")
    out.append("")
    for n in names:
        out.append(f"pub mod {ident(n)} {{")
        for kind in ("request", "reply"):
            fields = structs.get((n, kind))
            if fields is None:
                continue
            out.append(f"    pub mod {'req' if kind == 'request' else 'rep'} {{")
            out.append(f"        pub const SIZE: usize = {values[f'S_{n}_{kind}']};")
            for f in fields:
                out.append(f"        pub const {ident(f)}: usize = {values[f'O_{n}_{kind}_{f}']};")
            out.append("    }")
        out.append("}")
    return "\n".join(out) + "\n"


def main():
    version, names, structs = parse(HEADER.read_text())
    values = compile_probe(probe(names, structs))
    text = emit(version, names, structs, values)
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            print("services/winsrvd/src/wire/generated.rs is stale; run tools/agent/gen_winsrv_protocol.py")
            sys.exit(1)
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text)
    print(f"wrote {OUT.relative_to(ROOT)}: {len(names)} requests, protocol {version}")


main()
