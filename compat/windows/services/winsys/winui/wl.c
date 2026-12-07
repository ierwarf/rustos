/* Minimal Wayland client for the PE window backend: wl_compositor v1,
 * wl_shm v1, wl_seat v5, xdg_wm_base v1, xdg-decoration v1.
 * All messages are little-endian
 * on the admitted PE64 target, padded to a multiple of four bytes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <string.h>
#include "transport.h"
#include "wl.h"

typedef struct { void *base; uint64_t len; } Iov;
typedef struct {
    void *name; uint32_t namelen;
    Iov *iov; uint64_t iovlen;
    void *control; uint64_t controllen;
    uint32_t flags;
} MsgHdr;
typedef struct {
    uint64_t len; uint32_t level, type; int32_t fd; uint32_t pad;
} Rights;
_Static_assert(sizeof(MsgHdr) == 56 && offsetof(MsgHdr, control) == 32, "Linux msghdr");
_Static_assert(sizeof(Rights) == 24 && offsetof(Rights, fd) == 16, "SCM_RIGHTS");

#define DISPLAY 1u
#define REGISTRY 2u
#define ROUNDTRIP 3u
#define XRGB8888 1u
#define SOCKET_EINTR (-4)
#define SOCKET_EAGAIN (-11)
#define MAX_EVENT_BYTES 8192
/* UTF-16 units one text_input.done may carry; text beyond it is dropped. */
#define TEXT_UNITS 64

static struct {
    int socket;
    uint32_t compositor, shm, seat, wm, decorations, keyboard, pointer, next_id;
    uint32_t text_manager, text_input;
    WlWindow *text_window;
    uint16_t commit[TEXT_UNITS], preedit[TEXT_UNITS];
    unsigned commit_len, preedit_len;
    bool synced, first_release;
    WlWindow *windows[UI_MAX_WINDOWS];
    WlWindow *key_focus, *pointer_focus;
    int px, py;
    size_t read_at, read_end;
    unsigned char input[MAX_EVENT_BYTES];
} wl = {.socket = -1};

static void close_fd(int fd) { if (fd >= 0) transport(UI_CLOSE, fd, 0, 0); }

static uint32_t object_id(void)
{
    /* Do not reuse IDs until a new connection. Late release/configure events
     * then never name a different window. Server IDs start at 0xff000000. */
    return wl.next_id < 0xff000000u ? wl.next_id++ : 0;
}

static uint32_t word(const unsigned char *bytes)
{
    uint32_t value;
    memcpy(&value, bytes, sizeof(value));
    return value;
}

static size_t name_arg(unsigned char *dst, size_t capacity, const char *s)
{
    size_t len = strlen(s) + 1;
    size_t padded = (len + 3) & ~(size_t)3;
    if (padded + 4 > capacity) return 0;
    uint32_t len32 = (uint32_t)len;
    memcpy(dst, &len32, 4);
    memset(dst + 4, 0, padded);
    memcpy(dst + 4, s, len);
    return padded + 4;
}

static bool send_request(uint32_t id, uint16_t opcode, const void *data, size_t bytes, int fd)
{
    unsigned char packet[UI_TITLE_BYTES + 32];
    size_t len = 8 + bytes;
    if (wl.socket < 0 || !id || len > sizeof(packet) || len % 4) return false;
    uint32_t header[2] = {id, ((uint32_t)len << 16) | opcode};
    memcpy(packet, header, 8);
    if (bytes) memcpy(packet + 8, data, bytes);
    Rights ancillary = {.len = 20, .level = 1, .type = 1, .fd = fd};
    size_t sent = 0;
    while (sent < len) {
        Iov iov = {packet + sent, len - sent};
        MsgHdr msg = {.iov = &iov, .iovlen = 1};
        if (fd >= 0 && sent == 0) {
            msg.control = &ancillary;
            msg.controllen = sizeof(ancillary);
        }
        int64_t rc = transport(UI_SENDMSG, wl.socket, (uintptr_t)&msg, 0);
        if (rc == SOCKET_EINTR) continue;
        if (rc <= 0 || (uint64_t)rc > len - sent) { wl_disconnect(); return false; }
        sent += (size_t)rc;
    }
    return true;
}

#define REQ0(id, op) send_request(id, op, NULL, 0, -1)
#define REQ(id, op, ...) send_request(id, op, (uint32_t[]){__VA_ARGS__}, sizeof((uint32_t[]){__VA_ARGS__}), -1)

static bool bind_global(uint32_t name, const char *iface, uint32_t version, uint32_t *id)
{
    unsigned char args[64];
    memcpy(args, &name, 4);
    size_t len = name_arg(args + 4, sizeof(args) - 12, iface);
    uint32_t tail[2] = {version, object_id()};
    if (!len || !tail[1]) return false;
    memcpy(args + 4 + len, tail, 8);
    if (!send_request(REGISTRY, 0, args, 12 + len, -1)) return false;
    *id = tail[1];
    return true;
}

static bool handle_global(const unsigned char *data, size_t bytes)
{
    if (bytes < 16) return false;
    uint32_t name = word(data), len = word(data + 4);
    if (!len || len > bytes - 12) return false;
    size_t end = 8 + (((size_t)len + 3) & ~(size_t)3);
    if (end + 4 != bytes || data[8 + len - 1] != 0 || memchr(data + 8, 0, len - 1)) return false;
    uint32_t version = word(data + end);
    const char *iface = (const char *)data + 8;
    if (!version) return false;
    if (!wl.compositor && !strcmp(iface, "wl_compositor")) return bind_global(name, iface, 1, &wl.compositor);
    if (!wl.shm && !strcmp(iface, "wl_shm")) return bind_global(name, iface, 1, &wl.shm);
    if (!wl.wm && !strcmp(iface, "xdg_wm_base")) return bind_global(name, iface, 1, &wl.wm);
    if (!wl.decorations && !strcmp(iface, "zxdg_decoration_manager_v1"))
        return bind_global(name, iface, 1, &wl.decorations);
    if (!wl.seat && !strcmp(iface, "wl_seat") && version >= 5) return bind_global(name, iface, 5, &wl.seat);
    if (!wl.text_manager && !strcmp(iface, "zwp_text_input_manager_v3"))
        return bind_global(name, iface, 1, &wl.text_manager);
    return true;
}

static WlWindow *surface_window(uint32_t surface)
{
    for (unsigned i = 0; i < UI_MAX_WINDOWS; ++i)
        if (wl.windows[i] && wl.windows[i]->surface == surface) return wl.windows[i];
    return NULL;
}

/* Strict UTF-8 to UTF-16 for compositor text. Returns the unit count, or
 * UINT_MAX for malformed input or more than `capacity` units. */
static unsigned utf16_from_utf8(const unsigned char *s, size_t bytes, uint16_t *dst, unsigned capacity)
{
    unsigned n = 0;
    for (size_t i = 0; i < bytes;) {
        uint32_t cp = s[i];
        unsigned extra = cp < 0x80 ? 0 : (cp & 0xe0) == 0xc0 ? 1 : (cp & 0xf0) == 0xe0 ? 2 : (cp & 0xf8) == 0xf0 ? 3 : 4;
        if (extra == 4 || extra >= bytes - i) return UINT_MAX;
        if (extra) cp &= 0x3fu >> extra;
        for (unsigned k = 1; k <= extra; ++k) {
            if ((s[i + k] & 0xc0) != 0x80) return UINT_MAX;
            cp = (cp << 6) | (s[i + k] & 0x3f);
        }
        if ((extra == 1 && cp < 0x80) || (extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) return UINT_MAX;
        i += extra + 1;
        if (cp >= 0x10000) {
            if (n + 2 > capacity) return UINT_MAX;
            cp -= 0x10000;
            dst[n++] = (uint16_t)(0xd800 + (cp >> 10));
            dst[n++] = (uint16_t)(0xdc00 + (cp & 0x3ff));
        } else {
            if (n + 1 > capacity) return UINT_MAX;
            dst[n++] = (uint16_t)cp;
        }
    }
    return n;
}

/* A wire string argument (`len` counts the NUL; zero means null). Returns the
 * bytes it occupies, or 0 if it does not fit `bytes`. `*text`/`*text_len` are
 * the characters without the NUL. */
static size_t string_arg(const unsigned char *data, size_t bytes, const unsigned char **text, size_t *text_len)
{
    if (bytes < 4) return 0;
    uint32_t len = word(data);
    size_t padded = ((size_t)len + 3) & ~(size_t)3;
    if (padded > bytes - 4 || (len && data[4 + len - 1] != 0)) return 0;
    *text = data + 4;
    *text_len = len ? len - 1 : 0;
    return 4 + padded;
}

static bool handle_text_input(uint16_t op, const unsigned char *data, size_t bytes)
{
    const unsigned char *text;
    size_t text_len;
    if (op == 0 && bytes == 4) { /* enter: this surface is the text target */
        wl.text_window = surface_window(word(data));
        wl.commit_len = wl.preedit_len = 0;
        /* Every window can take text; ask for it on each enter. */
        return !wl.text_window || (REQ0(wl.text_input, 1) && REQ0(wl.text_input, 7));
    }
    if (op == 1 && bytes == 4) { /* leave */
        wl.text_window = NULL;
        wl.commit_len = wl.preedit_len = 0;
        return true;
    }
    if (op == 2) { /* preedit_string(text, cursor_begin, cursor_end) */
        size_t used = string_arg(data, bytes, &text, &text_len);
        if (!used || used + 8 != bytes) return false;
        unsigned n = utf16_from_utf8(text, text_len, wl.preedit, TEXT_UNITS);
        wl.preedit_len = n == UINT_MAX ? 0 : n;
        return true;
    }
    if (op == 3) { /* commit_string(text) */
        size_t used = string_arg(data, bytes, &text, &text_len);
        if (!used || used != bytes) return false;
        unsigned n = utf16_from_utf8(text, text_len, wl.commit, TEXT_UNITS);
        wl.commit_len = n == UINT_MAX ? 0 : n;
        return true;
    }
    if (op == 5 && bytes == 4) { /* done: apply the pending state atomically */
        if (wl.text_window) ui_text(wl.text_window, wl.commit, wl.commit_len, wl.preedit, wl.preedit_len);
        wl.commit_len = wl.preedit_len = 0;
        return true;
    }
    return true;
}

static bool handle_event(uint32_t id, uint16_t op, const unsigned char *data, size_t bytes)
{
    if (wl.text_input && id == wl.text_input) return handle_text_input(op, data, bytes);
    if (id == DISPLAY && op == 0) { UI_LOG("winui: Wayland protocol error\n"); return false; }
    if (id == REGISTRY && op == 0) return handle_global(data, bytes);
    if (id == ROUNDTRIP && op == 0) { wl.synced = true; return bytes == 4; }
    if (id == wl.wm && op == 0) return bytes == 4 && REQ(wl.wm, 3, word(data));
    if (id == wl.seat && op == 0 && bytes == 4) {
        uint32_t caps = word(data);
        if ((caps & 1) && !wl.pointer) {
            wl.pointer = object_id();
            if (!wl.pointer || !REQ(wl.seat, 0, wl.pointer)) return false;
        } else if (!(caps & 1) && wl.pointer) {
            if (!REQ0(wl.pointer, 1)) return false;
            wl.pointer = 0;
            wl.pointer_focus = NULL;
        }
        if ((caps & 2) && !wl.keyboard) {
            wl.keyboard = object_id();
            if (!wl.keyboard || !REQ(wl.seat, 1, wl.keyboard)) return false;
        } else if (!(caps & 2) && wl.keyboard) {
            if (!REQ0(wl.keyboard, 0)) return false;
            wl.keyboard = 0;
            wl.key_focus = NULL;
            ui_repeat_info(0, 0);
            ui_keyboard_focus(NULL);
        }
        return true;
    }
    if (id == wl.keyboard) {
        /* keymap fd is closed by read_more. This backend uses the compositor's
         * built-in US evdev layout; composition arrives as text_input events. */
        if (op == 1 && bytes >= 12) {
            wl.key_focus = surface_window(word(data + 4));
            ui_keyboard_focus(wl.key_focus);
        } else if (op == 2 && bytes == 8) {
            wl.key_focus = NULL;
            ui_keyboard_focus(NULL);
        } else if (op == 3 && bytes == 16 && wl.key_focus) {
            ui_key(wl.key_focus, word(data + 8), word(data + 12) == 1, word(data + 4));
        } else if (op == 5) { /* wl_keyboard.repeat_info */
            if (bytes != 8) return false;
            ui_repeat_info((int32_t)word(data), (int32_t)word(data + 4));
        }
        return true;
    }
    if (id == wl.pointer) {
        if (op == 0 && bytes == 16) {
            wl.pointer_focus = surface_window(word(data + 4));
            wl.px = (int32_t)word(data + 8) / 256;
            wl.py = (int32_t)word(data + 12) / 256;
        } else if (op == 1 && bytes == 8) {
            wl.pointer_focus = NULL;
        } else if (op == 2 && bytes == 12) {
            wl.px = (int32_t)word(data + 4) / 256;
            wl.py = (int32_t)word(data + 8) / 256;
            if (wl.pointer_focus) ui_pointer(wl.pointer_focus, 0, wl.px, wl.py, word(data));
        } else if (op == 3 && bytes == 16 && word(data + 8) == 0x110 && wl.pointer_focus) {
            ui_pointer(wl.pointer_focus, word(data + 12) ? 1 : 2, wl.px, wl.py, word(data + 4));
        }
        return true;
    }
    for (unsigned i = 0; i < UI_MAX_WINDOWS; ++i) {
        WlWindow *w = wl.windows[i];
        if (!w) continue;
        if (id == w->xdg && op == 0) {
            if (bytes != 4) return false;
            /* An early toplevel configure can precede decoration negotiation.
             * Only ack the configure that carries the server decoration (or
             * supersedes it). Otherwise the first buffer commits no title bar
             * and an unrelated repaint is needed to commit the decoration. */
            if (!w->server_decoration_received) return true;
            if (!REQ(w->xdg, 4, word(data))) return false;
            w->configured = true;
            return true;
        }
        if (id == w->toplevel && op == 1) { ui_close_requested(w); return bytes == 0; }
        /* xdg_toplevel.configure size is advisory; the frontend offers fixed
         * min/max. We require server decoration because we don't draw chrome. */
        if (id == w->decoration && op == 0) {
            if (bytes != 4 || word(data) != 2) return false;
            w->server_decoration_received = true;
            return true;
        }
        if (id == w->buffer && op == 0) {
            if (bytes || !w->busy) return false;
            w->busy = false;
            if (!wl.first_release) {
                wl.first_release = true;
                UI_LOG("winui: first buffer released\n");
            }
            return true;
        }
    }
    return true;
}

static WlPumpResult read_more(uint64_t deadline_ns)
{
    size_t len = wl.read_end - wl.read_at;
    memmove(wl.input, wl.input + wl.read_at, len);
    wl.read_at = 0;
    wl.read_end = len;
    if (len == sizeof(wl.input)) return WL_PUMP_FAILED;
    uint64_t ancillary[16];
    Iov iov = {wl.input + len, sizeof(wl.input) - len};
    MsgHdr msg;
    int64_t rc;
    do {
        msg = (MsgHdr){.iov = &iov, .iovlen = 1, .control = ancillary, .controllen = sizeof(ancillary)};
        rc = deadline_ns == UINT64_MAX
            ? transport(UI_RECVMSG, wl.socket, (uintptr_t)&msg, 0)
            : transport(UI_RECVMSG_UNTIL, wl.socket, (uintptr_t)&msg, deadline_ns);
    } while (rc == SOCKET_EINTR);
    if (rc == SOCKET_EAGAIN && deadline_ns != UINT64_MAX) return WL_PUMP_TIMEOUT;
    if (rc <= 0 || (uint64_t)rc > iov.len || msg.controllen > sizeof(ancillary)) return WL_PUMP_FAILED;
    /* No incoming resource FDs are consumed by the payload decoder. Close
     * all installed rights (keymap, or unexpected) even on MSG_CTRUNC. */
    unsigned char *ctl = (unsigned char *)ancillary;
    size_t left = (size_t)msg.controllen;
    while (left >= 16) {
        uint64_t size;
        memcpy(&size, ctl, 8);
        if (size < 16 || size > left) return WL_PUMP_FAILED;
        if (word(ctl + 8) == 1 && word(ctl + 12) == 1)
            for (size_t at = 16; at + 4 <= size; at += 4) close_fd((int)word(ctl + at));
        size_t step = ((size_t)size + 7) & ~(size_t)7;
        if (step > left) break;
        ctl += step;
        left -= step;
    }
    if (msg.flags & 8u) return WL_PUMP_FAILED; /* MSG_CTRUNC */
    wl.read_end += (size_t)rc;
    return WL_PUMP_EVENT;
}

WlPumpResult wl_pump(uint64_t deadline_ns)
{
    if (wl.socket < 0) return WL_PUMP_FAILED;
    for (;;) {
        const unsigned char *p = wl.input + wl.read_at;
        size_t available = wl.read_end - wl.read_at;
        if (available >= 8) {
            size_t size = word(p + 4) >> 16;
            if (size < 8 || size % 4 || size > sizeof(wl.input)) break;
            if (available >= size) {
                wl.read_at += size;
                if (handle_event(word(p), (uint16_t)word(p + 4), p + 8, size - 8)) return WL_PUMP_EVENT;
                break;
            }
        }
        WlPumpResult input = read_more(deadline_ns);
        if (input == WL_PUMP_TIMEOUT) return input;
        if (input == WL_PUMP_FAILED) break;
    }
    wl_disconnect();
    return WL_PUMP_FAILED;
}

void wl_disconnect(void)
{
    ui_repeat_info(0, 0);
    close_fd(wl.socket);
    wl.socket = -1;
    for (unsigned i = 0; i < UI_MAX_WINDOWS; ++i) {
        WlWindow *w = wl.windows[i];
        if (w) {
            close_fd(w->memfd);
            *w = (WlWindow){.memfd = -1, .width = w->width, .height = w->height};
        }
    }
    memset(&wl, 0, sizeof(wl));
    wl.socket = -1;
}

bool wl_open(void)
{
    if (wl.socket >= 0) return true;
    struct { uint16_t family; char path[108]; } addr = {.family = 1};
    char display[108];
    DWORD n = GetEnvironmentVariableA("WAYLAND_DISPLAY", display, sizeof(display));
    if (!n || n >= sizeof(display)) return false;
    if (display[0] == '/') {
        memcpy(addr.path, display, n + 1);
    } else {
        DWORD dir = GetEnvironmentVariableA("XDG_RUNTIME_DIR", addr.path, sizeof(addr.path));
        if (!dir || dir >= sizeof(addr.path) || dir + 1 + n >= sizeof(addr.path)) return false;
        addr.path[dir] = '/';
        memcpy(addr.path + dir + 1, display, n + 1);
    }
    int64_t fd = transport(UI_SOCKET, 0, 0, 0);
    if (fd < 0) return false;
    wl.socket = (int)fd;
    wl.next_id = ROUNDTRIP + 1;
    if (transport(UI_CONNECT, fd, (uintptr_t)&addr, 2 + strlen(addr.path) + 1) < 0 ||
        !REQ(DISPLAY, 1, REGISTRY) || !REQ(DISPLAY, 0, ROUNDTRIP)) goto fail;
    while (!wl.synced) if (wl_pump(UINT64_MAX) != WL_PUMP_EVENT) goto fail;
    if (!wl.compositor || !wl.wm || !wl.shm || !wl.seat || !wl.decorations) goto fail;
    /* Optional: without it keys arrive uncomposed. */
    if (wl.text_manager) {
        wl.text_input = object_id();
        if (!wl.text_input || !REQ(wl.text_manager, 1, wl.text_input, wl.seat)) goto fail;
    }
    return true;
fail:
    wl_disconnect();
    return false;
}

bool wl_title(WlWindow *w, const char *title)
{
    unsigned char args[UI_TITLE_BYTES + 8];
    size_t len = name_arg(args, sizeof(args), title);
    return len && send_request(w->toplevel, 2, args, len, -1);
}

bool wl_window_open(WlWindow *w, const char *title)
{
    if (!wl_open()) return false;
    unsigned i;
    for (i = 0; i < UI_MAX_WINDOWS && wl.windows[i]; ++i) {}
    if (i == UI_MAX_WINDOWS) return false;
    uint32_t surface = object_id(), xdg = object_id(), toplevel = object_id(), decoration = object_id();
    if (!surface || !xdg || !toplevel || !decoration) return false;
    w->surface = surface;
    w->xdg = xdg;
    w->toplevel = toplevel;
    w->decoration = decoration;
    wl.windows[i] = w;
    /* This initial frontend offers a fixed client size, not fake resize. */
    if (!REQ(wl.compositor, 0, surface) || !REQ(wl.wm, 2, xdg, surface) ||
        !REQ(xdg, 1, toplevel) || !REQ(wl.decorations, 1, decoration, toplevel) ||
        !REQ(decoration, 1, 2) || !wl_title(w, title) ||
        !REQ(toplevel, 7, w->width, w->height) || !REQ(toplevel, 8, w->width, w->height) ||
        !REQ0(surface, 6)) {
        wl_disconnect();
        return false;
    }
    return true;
}

void wl_window_close(WlWindow *w)
{
    for (unsigned i = 0; i < UI_MAX_WINDOWS; ++i)
        if (wl.windows[i] == w) wl.windows[i] = NULL;
    if (wl.pointer_focus == w) wl.pointer_focus = NULL;
    if (wl.key_focus == w) wl.key_focus = NULL;
    if (wl.text_window == w) wl.text_window = NULL;
    if (w->decoration) REQ0(w->decoration, 0);
    if (w->toplevel) REQ0(w->toplevel, 0);
    if (w->xdg) REQ0(w->xdg, 0);
    if (w->surface) REQ0(w->surface, 0);
    if (w->buffer) REQ0(w->buffer, 0);
    close_fd(w->memfd);
    *w = (WlWindow){.memfd = -1, .width = w->width, .height = w->height};
}

bool wl_present(WlWindow *w, const uint32_t *pixels)
{
    if (!w->configured || w->busy || !pixels || wl.socket < 0) return false;
    uint32_t size = (uint32_t)w->width * w->height * 4;
    if (w->memfd < 0) {
        int64_t fd = transport(UI_MEMFD, (uintptr_t)"win32-wl-shm", 0, 0);
        if (fd < 0) return false;
        w->memfd = (int)fd;
    }
    if (transport(UI_WRITE, w->memfd, (uintptr_t)pixels, size) != size) return false;
    if (!w->buffer) {
        uint32_t pool = object_id(), buffer = object_id();
        uint32_t args[2] = {pool, size};
        if (!pool || !buffer || !send_request(wl.shm, 0, args, sizeof(args), w->memfd) ||
            !REQ(pool, 0, buffer, 0, w->width, w->height, w->width * 4, XRGB8888) || !REQ0(pool, 1)) return false;
        w->buffer = buffer;
    }
    if (!REQ(w->surface, 1, w->buffer, 0, 0) ||
        !REQ(w->surface, 2, 0, 0, w->width, w->height) || !REQ0(w->surface, 6)) return false;
    w->busy = true;
    return true;
}
