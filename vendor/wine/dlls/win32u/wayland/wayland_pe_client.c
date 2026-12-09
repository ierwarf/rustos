/*
 * RustOS PE libwayland-client core implementation.
 *
 * Implements the Wayland client wire protocol, object/ID map, proxies,
 * wrappers, event queues, SCM_RIGHTS fd passing, and thread-safe socket I/O
 * directly over SYS_RUSTOS_WIN32_UI_TRANSPORT and NT kernel primitives so
 * Wine's win32u Wayland driver runs in-process inside a PE DLL with no libc.
 */

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "ntstatus.h"
#define WIN32_NO_STATUS
#include "windef.h"
#include "winbase.h"
#include "winternl.h"

#include "wayland-client.h"

#define SYS_RUSTOS_DEBUG_PRINT        0x52550001u
#define SYS_RUSTOS_WIN32_UI_TRANSPORT 0x52550071u

enum {
    RUSTOS_UI_SOCKET        = 0,
    RUSTOS_UI_CONNECT       = 1,
    RUSTOS_UI_SENDMSG       = 2,
    RUSTOS_UI_RECVMSG       = 3,
    RUSTOS_UI_MEMFD_CREATE  = 4,
    RUSTOS_UI_MEMFD_WRITE   = 5,
    RUSTOS_UI_CLOSE         = 6,
    RUSTOS_UI_RECVMSG_UNTIL = 7,
    RUSTOS_UI_PUBLISH_EVENT = 8,
    RUSTOS_UI_PIPE          = 9,
};

#define RUSTOS_WIN32_FD_HANDLE_BASE ((ULONG_PTR)0x10010000u)

#define LINUX_EINTR      4
#define LINUX_EAGAIN     11
#define LINUX_EPIPE      32
#define LINUX_ECONNRESET 104
#define LINUX_MSG_CTRUNC 8u
#define LINUX_SOL_SOCKET 1u
#define LINUX_SCM_RIGHTS 1u

#define WL_SERVER_ID_START  0xff000000u
#define WL_CLOSURE_MAX_ARGS 20
#define WL_MAX_WIRE_BYTES   65536u
#define WL_DEFAULT_MAX_BUF  (1024u * 1024u)
#define WL_MAX_SCM_FDS      253u
#define WL_MAX_SERVER_IDS   (1u << 20)

#define WL_PROXY_FLAG_ID_DELETED (1u << 0)
#define WL_PROXY_FLAG_DESTROYED  (1u << 1)
#define WL_PROXY_FLAG_WRAPPER    (1u << 2)

#define SLOT_OCCUPIED 1u
#define SLOT_ZOMBIE   2u

typedef struct {
    void *base;
    UINT64 len;
} rustos_iovec;

typedef struct {
    void *name;
    UINT32 namelen;
    rustos_iovec *iov;
    UINT64 iovlen;
    void *control;
    UINT64 controllen;
    UINT32 flags;
} rustos_msghdr;

struct wl_object {
    const struct wl_interface *interface;
    const void *implementation;
    uint32_t id;
};

struct wl_proxy {
    struct wl_object object;
    struct wl_display *display;
    struct wl_event_queue *queue;
    uint32_t flags;
    int refcount;
    void *user_data;
    wl_dispatcher_func_t dispatcher;
    const void *dispatcher_data;
    uint32_t version;
    const char * const *tag;
};

struct wl_event_queue {
    struct wl_list link;
    struct wl_list event_list;
    struct wl_display *display;
    char *name;
    HANDLE event;
    int waiters;
    int is_default;
};

struct wl_id_slot {
    void *data;
    const struct wl_interface *zombie_iface;
    uint32_t next_free;
    uint8_t flags;
};

struct wl_map {
    struct wl_id_slot *client_entries;
    uint32_t client_count;
    uint32_t client_cap;
    uint32_t free_head;
    struct wl_id_slot *server_entries;
    uint32_t server_count;
    uint32_t server_cap;
};

struct wl_closure {
    struct wl_list link;
    struct wl_proxy *proxy;
    uint32_t opcode;
    const struct wl_message *message;
    int nargs;
    char arg_types[WL_CLOSURE_MAX_ARGS];
    union wl_argument args[WL_CLOSURE_MAX_ARGS];
    struct wl_array arrays[WL_CLOSURE_MAX_ARGS];
    void *extra_data;
};

struct wl_display {
    struct wl_proxy proxy;
    int fd;
    pthread_mutex_t mutex;
    pthread_mutex_t send_lock;
    struct wl_map objects;
    struct wl_event_queue default_queue;
    struct wl_list queue_list;

    int last_error;
    struct {
        uint32_t code;
        const struct wl_interface *interface;
        uint32_t id;
    } protocol_error;

    /* Outgoing stream buffer, guarded by send_lock */
    unsigned char *out_buf;
    size_t out_len;
    size_t out_cap;
    int *out_fds;
    size_t out_fds_count;
    size_t out_fds_cap;

    /* Incoming stream buffer, guarded by mutex (filled by active reader) */
    unsigned char *in_buf;
    size_t in_at;
    size_t in_end;
    size_t in_cap;
    int *in_fds;
    size_t in_fds_head;
    size_t in_fds_tail;
    size_t in_fds_cap;

    size_t max_buffer_size;

    int reading;
    int reader_count;
    uint32_t read_serial;
    HANDLE read_event;
};

static wl_log_func_t g_log_handler = NULL;

static INT64 ui_syscall(UINT nr, UINT_PTR a, UINT_PTR b, UINT_PTR c, UINT_PTR d)
{
    UINT64 result = nr;
    register UINT_PTR arg4 __asm__("r10") = d;

    __asm__ volatile("syscall"
                     : "+a"(result)
                     : "D"(a), "S"(b), "d"(c), "r"(arg4)
                     : "rcx", "r11", "memory");
    return (INT64)result;
}

static INT64 ui_transport(UINT_PTR op, UINT_PTR a, UINT_PTR b, UINT_PTR c)
{
    return ui_syscall(SYS_RUSTOS_WIN32_UI_TRANSPORT, op, a, b, c);
}

static void wl_log(const char *fmt, ...)
{
    char buf[256];
    va_list args;
    int len;

    if (g_log_handler) {
        va_start(args, fmt);
        g_log_handler(fmt, args);
        va_end(args);
        return;
    }
    va_start(args, fmt);
    len = vsnprintf(buf, sizeof(buf) - 1, fmt, args);
    va_end(args);
    if (len <= 0)
        return;
    if ((size_t)len >= sizeof(buf))
        len = (int)sizeof(buf) - 1;
    ui_syscall(SYS_RUSTOS_DEBUG_PRINT, (UINT_PTR)buf, (UINT_PTR)len, 0, 0);
}

static int linux_errno_to_msvcrt(int linux_err)
{
    switch (linux_err) {
    case 1: return EPERM;
    case 2: return ENOENT;
    case 4: return EINTR;
    case 5: return EIO;
    case 9: return EBADF;
    case 11: return EAGAIN;
    case 12: return ENOMEM;
    case 13: return EACCES;
    case 14: return EFAULT;
    case 22: return EINVAL;
    case 23: return ENFILE;
    case 24: return EMFILE;
    case 28: return ENOSPC;
    case 32: return EPIPE;
    case 36: return ENAMETOOLONG;
    case 38: return ENOSYS;
    case 71: return EPROTO;
    case 90: return EMSGSIZE;
    case 103: return ECONNABORTED;
    case 104: return ECONNRESET;
    case 105: return ENOBUFS;
    case 107: return ENOTCONN;
    case 110: return ETIMEDOUT;
    case 111: return ECONNREFUSED;
    default: return EIO;
    }
}

static int ntstatus_to_msvcrt(NTSTATUS status)
{
    switch (status) {
    case STATUS_INVALID_HANDLE:
        return EBADF;
    case STATUS_INVALID_PARAMETER:
        return EINVAL;
    case STATUS_ACCESS_DENIED:
        return EACCES;
    case STATUS_NO_MEMORY:
        return ENOMEM;
    case STATUS_PIPE_BROKEN:
        return EPIPE;
    default:
        return EIO;
    }
}

static uint64_t now_ns(void)
{
    LARGE_INTEGER counter, freq;
    uint64_t c, f;

    NtQueryPerformanceCounter(&counter, &freq);
    c = (uint64_t)counter.QuadPart;
    f = (uint64_t)freq.QuadPart;
    if (!f)
        return 0;
    return (c / f) * 1000000000ULL + (c % f) * 1000000000ULL / f;
}

static int getenv_utf8(const WCHAR *name, size_t namelen_chars, char *out, size_t cap)
{
    WCHAR wide[256];
    SIZE_T len = 0;
    ULONG utf8_len = 0;

    if (!out || cap == 0)
        return 0;
    if (RtlQueryEnvironmentVariable(NULL, (WCHAR *)name, namelen_chars,
                                    wide, sizeof(wide) / sizeof(wide[0]) - 1, &len) ||
        !len || len >= sizeof(wide) / sizeof(wide[0]))
        return 0;
    if (RtlUnicodeToUTF8N(out, (ULONG)(cap - 1), &utf8_len,
                          wide, (ULONG)(len * sizeof(WCHAR))) ||
        !utf8_len || utf8_len >= cap)
        return 0;
    out[utf8_len] = '\0';
    return 1;
}

static int dup_fd_for_send(int fd)
{
    HANDLE src, dst = NULL;
    NTSTATUS status;

    if (fd < 0)
        return -1;
    src = (HANDLE)(RUSTOS_WIN32_FD_HANDLE_BASE + (ULONG_PTR)(unsigned int)fd);
    status = NtDuplicateObject(NtCurrentProcess(), src, NtCurrentProcess(),
                               &dst, 0, 0, DUPLICATE_SAME_ACCESS);
    if (status != STATUS_SUCCESS || (ULONG_PTR)dst < RUSTOS_WIN32_FD_HANDLE_BASE)
        return -1;
    return (int)((ULONG_PTR)dst - RUSTOS_WIN32_FD_HANDLE_BASE);
}

/* =========================================================================
 * RustOS Win32 UI POSIX-like descriptor helpers
 * ========================================================================= */

WL_EXPORT int
rustos_win32_ui_pipe(int pipefd[2])
{
    INT64 rc;

    if (!pipefd) {
        errno = EINVAL;
        return -1;
    }
    rc = ui_transport(RUSTOS_UI_PIPE, (UINT_PTR)pipefd, 0, 0);
    if (rc < 0) {
        errno = linux_errno_to_msvcrt((int)-rc);
        return -1;
    }
    return 0;
}

WL_EXPORT int
rustos_win32_ui_memfd_create(const char *name, unsigned int flags)
{
    const char *safe_name;
    INT64 rc;

    (void)flags;
    safe_name = (name && name[0]) ? name : "win32-wl";
    rc = ui_transport(RUSTOS_UI_MEMFD_CREATE, (UINT_PTR)safe_name, 0, 0);
    if (rc < 0) {
        errno = linux_errno_to_msvcrt((int)-rc);
        return -1;
    }
    return (int)rc;
}

WL_EXPORT int
rustos_win32_ui_close(int fd)
{
    INT64 rc;

    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    rc = ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)fd, 0, 0);
    if (rc < 0) {
        errno = linux_errno_to_msvcrt((int)-rc);
        return -1;
    }
    return 0;
}

WL_EXPORT int64_t
rustos_win32_ui_read(int fd, void *buf, size_t count)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;
    ULONG chunk;
    HANDLE h;

    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (!buf && count > 0) {
        errno = EFAULT;
        return -1;
    }
    chunk = count > 0x7fffffffU ? 0x7fffffffU : (ULONG)count;
    h = (HANDLE)(RUSTOS_WIN32_FD_HANDLE_BASE + (ULONG_PTR)(unsigned int)fd);
    memset(&iosb, 0, sizeof(iosb));
    status = NtReadFile(h, NULL, NULL, NULL, &iosb, buf, chunk, NULL, NULL);
    if (status == STATUS_SUCCESS)
        return (int64_t)iosb.Information;
    if (status == STATUS_END_OF_FILE)
        return 0;
    errno = ntstatus_to_msvcrt(status);
    return -1;
}

WL_EXPORT int64_t
rustos_win32_ui_write(int fd, const void *buf, size_t count)
{
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;
    ULONG chunk;
    HANDLE h;

    if (fd < 0) {
        errno = EBADF;
        return -1;
    }
    if (!buf && count > 0) {
        errno = EFAULT;
        return -1;
    }
    chunk = count > 0x7fffffffU ? 0x7fffffffU : (ULONG)count;
    h = (HANDLE)(RUSTOS_WIN32_FD_HANDLE_BASE + (ULONG_PTR)(unsigned int)fd);
    memset(&iosb, 0, sizeof(iosb));
    status = NtWriteFile(h, NULL, NULL, NULL, &iosb, buf, chunk, NULL, NULL);
    if (status == STATUS_SUCCESS)
        return (int64_t)iosb.Information;
    errno = ntstatus_to_msvcrt(status);
    return -1;
}

/* =========================================================================
 * wayland-util.h non-inline utilities: wl_list & wl_array
 * ========================================================================= */

WL_EXPORT void
wl_list_init(struct wl_list *list)
{
    list->prev = list;
    list->next = list;
}

WL_EXPORT void
wl_list_insert(struct wl_list *list, struct wl_list *elm)
{
    elm->prev = list;
    elm->next = list->next;
    list->next = elm;
    elm->next->prev = elm;
}

WL_EXPORT void
wl_list_remove(struct wl_list *elm)
{
    elm->prev->next = elm->next;
    elm->next->prev = elm->prev;
    elm->next = NULL;
    elm->prev = NULL;
}

WL_EXPORT int
wl_list_length(const struct wl_list *list)
{
    struct wl_list *e;
    int count = 0;

    e = list->next;
    while (e != list) {
        e = e->next;
        count++;
    }
    return count;
}

WL_EXPORT int
wl_list_empty(const struct wl_list *list)
{
    return list->next == list;
}

WL_EXPORT void
wl_list_insert_list(struct wl_list *list, struct wl_list *other)
{
    if (wl_list_empty(other))
        return;

    other->next->prev = list;
    other->prev->next = list->next;
    list->next->prev = other->prev;
    list->next = other->next;
}

WL_EXPORT void
wl_array_init(struct wl_array *array)
{
    memset(array, 0, sizeof(*array));
}

WL_EXPORT void
wl_array_release(struct wl_array *array)
{
    free(array->data);
    array->data = NULL;
    array->size = 0;
    array->alloc = 0;
}

WL_EXPORT void *
wl_array_add(struct wl_array *array, size_t size)
{
    size_t alloc;
    void *data, *p;

    if (size > SIZE_MAX - array->size) {
        errno = ENOMEM;
        return NULL;
    }

    if (array->alloc > 0 && array->alloc >= array->size + size) {
        p = (char *)array->data + array->size;
        array->size += size;
        return p;
    }

    alloc = array->alloc ? array->alloc : 16;
    while (alloc < array->size + size) {
        if (alloc > SIZE_MAX / 2) {
            alloc = array->size + size;
            break;
        }
        alloc *= 2;
    }

    data = realloc(array->data, alloc);
    if (!data)
        return NULL;

    array->data = data;
    array->alloc = alloc;
    p = (char *)array->data + array->size;
    array->size += size;
    return p;
}

WL_EXPORT int
wl_array_copy(struct wl_array *array, struct wl_array *source)
{
    if (array->size < source->size) {
        if (!wl_array_add(array, source->size - array->size))
            return -1;
    } else {
        array->size = source->size;
    }

    if (source->size > 0)
        memcpy(array->data, source->data, source->size);

    return 0;
}

/* =========================================================================
 * Object / ID Map (client IDs 2..0xfeffffff with free-list; server >= 0xff000000)
 * ========================================================================= */

static int wl_map_init(struct wl_map *map, struct wl_proxy *display_proxy)
{
    memset(map, 0, sizeof(*map));
    map->client_cap = 64;
    map->client_entries = calloc(map->client_cap, sizeof(*map->client_entries));
    if (!map->client_entries)
        return -1;
    /* Slot 0 is NULL; slot 1 is wl_display. */
    map->client_entries[1].data = display_proxy;
    map->client_entries[1].flags = SLOT_OCCUPIED;
    map->client_count = 2;
    map->free_head = 0;
    return 0;
}

static void wl_map_release(struct wl_map *map)
{
    free(map->client_entries);
    free(map->server_entries);
    memset(map, 0, sizeof(*map));
}

static uint32_t wl_map_insert_new(struct wl_map *map, void *data)
{
    uint32_t id;

    if (map->free_head != 0) {
        id = map->free_head;
        map->free_head = map->client_entries[id].next_free;
    } else {
        if (map->client_count >= WL_SERVER_ID_START) {
            errno = ENOMEM;
            return 0;
        }
        if (map->client_count >= map->client_cap) {
            uint32_t new_cap = map->client_cap * 2;
            struct wl_id_slot *grown;

            if (new_cap < map->client_cap)
                return 0;
            grown = realloc(map->client_entries, new_cap * sizeof(*grown));
            if (!grown)
                return 0;
            memset(grown + map->client_cap, 0,
                   (new_cap - map->client_cap) * sizeof(*grown));
            map->client_entries = grown;
            map->client_cap = new_cap;
        }
        id = map->client_count++;
    }

    map->client_entries[id].data = data;
    map->client_entries[id].zombie_iface = NULL;
    map->client_entries[id].next_free = 0;
    map->client_entries[id].flags = SLOT_OCCUPIED;
    return id;
}

static int wl_map_insert_at(struct wl_map *map, uint32_t id, void *data)
{
    if (id >= WL_SERVER_ID_START) {
        uint32_t idx = id - WL_SERVER_ID_START;

        if (idx >= WL_MAX_SERVER_IDS) {
            errno = EINVAL;
            return -1;
        }
        if (idx >= map->server_cap) {
            uint32_t new_cap = map->server_cap ? map->server_cap : 32;
            struct wl_id_slot *grown;

            while (new_cap <= idx)
                new_cap *= 2;
            grown = realloc(map->server_entries, new_cap * sizeof(*grown));
            if (!grown)
                return -1;
            memset(grown + map->server_cap, 0,
                   (new_cap - map->server_cap) * sizeof(*grown));
            map->server_entries = grown;
            map->server_cap = new_cap;
        }
        if (idx >= map->server_count)
            map->server_count = idx + 1;
        map->server_entries[idx].data = data;
        map->server_entries[idx].zombie_iface = NULL;
        map->server_entries[idx].flags = SLOT_OCCUPIED;
        return 0;
    }

    if (id == 0 || id >= map->client_count) {
        errno = EINVAL;
        return -1;
    }
    map->client_entries[id].data = data;
    map->client_entries[id].zombie_iface = NULL;
    map->client_entries[id].flags = SLOT_OCCUPIED;
    return 0;
}

static struct wl_id_slot *wl_map_slot(struct wl_map *map, uint32_t id)
{
    if (id >= WL_SERVER_ID_START) {
        uint32_t idx = id - WL_SERVER_ID_START;

        if (idx < map->server_count)
            return &map->server_entries[idx];
        return NULL;
    }
    if (id > 0 && id < map->client_count)
        return &map->client_entries[id];
    return NULL;
}

static struct wl_proxy *wl_map_lookup(struct wl_map *map, uint32_t id)
{
    struct wl_id_slot *slot = wl_map_slot(map, id);

    if (!slot || !(slot->flags & SLOT_OCCUPIED))
        return NULL;
    return (struct wl_proxy *)slot->data;
}

/* =========================================================================
 * Signature parsing helpers
 * ========================================================================= */

static const char *skip_leading_version(const char *sig)
{
    while (*sig >= '0' && *sig <= '9')
        sig++;
    return sig;
}

static const char *next_sig_arg(const char *sig, char *type_out, int *nullable_out)
{
    int nullable = 0;

    *type_out = 0;
    *nullable_out = 0;
    if (!sig || !*sig)
        return NULL;
    if (*sig == '?') {
        nullable = 1;
        sig++;
    }
    if (!*sig)
        return NULL;
    *type_out = *sig++;
    *nullable_out = nullable;
    return sig;
}

static int count_signature_fds(const char *sig)
{
    int fds = 0;

    if (!sig)
        return 0;
    sig = skip_leading_version(sig);
    while (*sig) {
        char type;
        int nullable;

        sig = next_sig_arg(sig, &type, &nullable);
        if (!sig)
            break;
        if (type == 'h')
            fds++;
    }
    return fds;
}

/* =========================================================================
 * Closures & Proxy lifecycle
 * ========================================================================= */

static void wl_proxy_unref_locked(struct wl_proxy *proxy)
{
    if (!proxy)
        return;
    if (--proxy->refcount > 0)
        return;
    /* wl_display embeds its proxy at offset 0 and frees it in wl_display_disconnect. */
    if (proxy == &proxy->display->proxy)
        return;
    free(proxy);
}

static void closure_destroy_locked(struct wl_closure *c, int close_fds)
{
    int i;

    if (!c)
        return;
    for (i = 0; i < c->nargs; i++) {
        if ((c->arg_types[i] == 'o' || c->arg_types[i] == 'n') && c->args[i].o) {
            wl_proxy_unref_locked((struct wl_proxy *)c->args[i].o);
        } else if (close_fds && c->arg_types[i] == 'h' && c->args[i].h >= 0) {
            ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)c->args[i].h, 0, 0);
        }
    }
    wl_proxy_unref_locked(c->proxy);
    free(c->extra_data);
    free(c);
}

static struct wl_proxy *proxy_create_internal(struct wl_display *display,
                                              const struct wl_interface *interface,
                                              struct wl_event_queue *queue,
                                              uint32_t version)
{
    struct wl_proxy *proxy;

    proxy = calloc(1, sizeof(*proxy));
    if (!proxy)
        return NULL;
    proxy->object.interface = interface;
    proxy->display = display;
    proxy->queue = queue ? queue : &display->default_queue;
    proxy->version = version;
    proxy->refcount = 1;
    return proxy;
}

static void queue_init(struct wl_event_queue *queue, struct wl_display *display,
                       const char *name, int is_default)
{
    wl_list_init(&queue->link);
    wl_list_init(&queue->event_list);
    queue->display = display;
    queue->name = name ? _strdup(name) : NULL;
    queue->waiters = 0;
    queue->is_default = is_default;
    queue->event = NULL;
    NtCreateEvent(&queue->event, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
}

static void queue_drain_locked(struct wl_event_queue *queue)
{
    struct wl_closure *c, *tmp;

    wl_list_for_each_safe(c, tmp, &queue->event_list, link) {
        wl_list_remove(&c->link);
        closure_destroy_locked(c, 1);
    }
}

static void display_wake_waiters_locked(struct wl_display *display)
{
    struct wl_event_queue *q;

    if (display->read_event)
        NtSetEvent(display->read_event, NULL);
    wl_list_for_each(q, &display->queue_list, link) {
        if (q->waiters > 0 && q->event)
            NtSetEvent(q->event, NULL);
    }
}

static void display_set_error_locked(struct wl_display *display, int err)
{
    if (!display->last_error)
        display->last_error = err ? err : EIO;
    display_wake_waiters_locked(display);
}

/* =========================================================================
 * Outgoing wire buffer & flush (guarded by send_lock)
 * ========================================================================= */

static void close_out_fds(struct wl_display *display)
{
    size_t i;

    for (i = 0; i < display->out_fds_count; i++) {
        if (display->out_fds[i] >= 0)
            ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)display->out_fds[i], 0, 0);
    }
    display->out_fds_count = 0;
}

static int flush_locked(struct wl_display *display)
{
    size_t sent = 0;
    size_t total;
    int fds_sent = 0;
    unsigned char ctrl_buf[16 + WL_MAX_SCM_FDS * 4];
    size_t ctrl_len = 0;

    total = display->out_len;
    if (total == 0)
        return 0;

    if (display->out_fds_count > 0) {
        uint64_t cmsg_len = 16u + (uint64_t)display->out_fds_count * 4u;
        uint32_t level = LINUX_SOL_SOCKET;
        uint32_t type = LINUX_SCM_RIGHTS;
        size_t i;

        memcpy(ctrl_buf, &cmsg_len, 8);
        memcpy(ctrl_buf + 8, &level, 4);
        memcpy(ctrl_buf + 12, &type, 4);
        for (i = 0; i < display->out_fds_count; i++) {
            int32_t fd = (int32_t)display->out_fds[i];
            memcpy(ctrl_buf + 16 + i * 4, &fd, 4);
        }
        ctrl_len = (size_t)cmsg_len;
    }

    while (sent < total) {
        rustos_iovec iov;
        rustos_msghdr msg;
        INT64 rc;

        iov.base = display->out_buf + sent;
        iov.len = (UINT64)(total - sent);
        memset(&msg, 0, sizeof(msg));
        msg.iov = &iov;
        msg.iovlen = 1;
        if (!fds_sent && ctrl_len > 0) {
            msg.control = ctrl_buf;
            msg.controllen = (UINT64)ctrl_len;
        }

        rc = ui_transport(RUSTOS_UI_SENDMSG, (UINT_PTR)(unsigned int)display->fd,
                          (UINT_PTR)&msg, 0);
        if (rc == -LINUX_EINTR)
            continue;
        if (rc == -LINUX_EAGAIN) {
            if (sent > 0) {
                memmove(display->out_buf, display->out_buf + sent, total - sent);
                display->out_len = total - sent;
                return (int)sent;
            }
            errno = EAGAIN;
            return -1;
        }
        if (rc <= 0 || (size_t)rc > total - sent) {
            int err = rc < 0 ? linux_errno_to_msvcrt((int)-rc) : EPIPE;

            if (sent > 0) {
                memmove(display->out_buf, display->out_buf + sent, total - sent);
                display->out_len = total - sent;
            }
            errno = err;
            return -1;
        }

        if (!fds_sent && ctrl_len > 0) {
            close_out_fds(display);
            fds_sent = 1;
        }
        sent += (size_t)rc;
    }

    display->out_len = 0;
    return (int)sent;
}

WL_EXPORT int
wl_display_flush(struct wl_display *display)
{
    int ret;
    int err = 0;

    if (!display) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&display->send_lock);
    ret = flush_locked(display);
    if (ret < 0)
        err = errno;
    pthread_mutex_unlock(&display->send_lock);

    if (ret < 0 && err != EAGAIN) {
        pthread_mutex_lock(&display->mutex);
        display_set_error_locked(display, err);
        pthread_mutex_unlock(&display->mutex);
        errno = err;
    }
    return ret;
}

static int out_buffer_append(struct wl_display *display, const unsigned char *pkt,
                             size_t pkt_len, const int *fds, size_t nfds)
{
    size_t i;
    int dup_fds[WL_CLOSURE_MAX_ARGS];
    size_t dup_count = 0;
    int flush_err = 0;

    if (nfds > WL_CLOSURE_MAX_ARGS) {
        errno = EINVAL;
        return -1;
    }

    for (i = 0; i < nfds; i++) {
        int dfd = dup_fd_for_send(fds[i]);

        if (dfd < 0) {
            size_t k;
            for (k = 0; k < dup_count; k++)
                ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)dup_fds[k], 0, 0);
            errno = EBADF;
            return -1;
        }
        dup_fds[dup_count++] = dfd;
    }

    pthread_mutex_lock(&display->send_lock);

    if ((display->out_len > 0 && display->out_len + pkt_len > display->out_cap) ||
        (display->out_fds_count > 0 && display->out_fds_count + dup_count > WL_MAX_SCM_FDS)) {
        if (flush_locked(display) < 0)
            flush_err = errno;
    }

    if (flush_err && flush_err != EAGAIN) {
        pthread_mutex_unlock(&display->send_lock);
        for (i = 0; i < dup_count; i++)
            ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)dup_fds[i], 0, 0);
        pthread_mutex_lock(&display->mutex);
        display_set_error_locked(display, flush_err);
        pthread_mutex_unlock(&display->mutex);
        errno = flush_err;
        return -1;
    }

    if (display->out_len + pkt_len > display->out_cap) {
        size_t new_cap = display->out_cap ? display->out_cap : 16384;
        unsigned char *grown;

        while (new_cap < display->out_len + pkt_len)
            new_cap *= 2;
        grown = realloc(display->out_buf, new_cap);
        if (!grown) {
            pthread_mutex_unlock(&display->send_lock);
            for (i = 0; i < dup_count; i++)
                ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)dup_fds[i], 0, 0);
            errno = ENOMEM;
            return -1;
        }
        display->out_buf = grown;
        display->out_cap = new_cap;
    }

    if (display->out_fds_count + dup_count > display->out_fds_cap) {
        size_t new_cap = display->out_fds_cap ? display->out_fds_cap : 32;
        int *grown;

        while (new_cap < display->out_fds_count + dup_count)
            new_cap *= 2;
        grown = realloc(display->out_fds, new_cap * sizeof(int));
        if (!grown) {
            pthread_mutex_unlock(&display->send_lock);
            for (i = 0; i < dup_count; i++)
                ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)dup_fds[i], 0, 0);
            errno = ENOMEM;
            return -1;
        }
        display->out_fds = grown;
        display->out_fds_cap = new_cap;
    }

    memcpy(display->out_buf + display->out_len, pkt, pkt_len);
    display->out_len += pkt_len;
    for (i = 0; i < dup_count; i++)
        display->out_fds[display->out_fds_count++] = dup_fds[i];

    pthread_mutex_unlock(&display->send_lock);
    return 0;
}

/* =========================================================================
 * Incoming buffer, SCM_RIGHTS, wire decoding & event queueing
 * ========================================================================= */

static int push_in_fd_locked(struct wl_display *display, int fd)
{
    size_t count;

    if (display->in_fds_tail >= display->in_fds_head)
        count = display->in_fds_tail - display->in_fds_head;
    else
        count = display->in_fds_cap - display->in_fds_head + display->in_fds_tail;

    if (count + 1 >= display->in_fds_cap) {
        size_t new_cap = display->in_fds_cap ? display->in_fds_cap * 2 : 64;
        int *new_arr = malloc(new_cap * sizeof(int));
        size_t i;

        if (!new_arr)
            return -1;
        for (i = 0; i < count; i++)
            new_arr[i] = display->in_fds[(display->in_fds_head + i) % display->in_fds_cap];
        free(display->in_fds);
        display->in_fds = new_arr;
        display->in_fds_cap = new_cap;
        display->in_fds_head = 0;
        display->in_fds_tail = count;
    }

    display->in_fds[display->in_fds_tail] = fd;
    display->in_fds_tail = (display->in_fds_tail + 1) % display->in_fds_cap;
    return 0;
}

static int pop_in_fd_locked(struct wl_display *display, int *out_fd)
{
    if (display->in_fds_head == display->in_fds_tail)
        return -1;
    *out_fd = display->in_fds[display->in_fds_head];
    display->in_fds_head = (display->in_fds_head + 1) % display->in_fds_cap;
    return 0;
}

static void close_all_in_fds_locked(struct wl_display *display)
{
    int fd;

    while (pop_in_fd_locked(display, &fd) == 0) {
        if (fd >= 0)
            ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)fd, 0, 0);
    }
}

static void handle_display_event_locked(struct wl_display *display, uint16_t opcode,
                                        const unsigned char *data, size_t bytes)
{
    if (opcode == 0) {
        /* wl_display.error(object_id: o, code: u, message: s) */
        uint32_t obj_id = 0, code = 0, slen = 0;
        const char *msg_str = "";
        struct wl_id_slot *slot;
        const struct wl_interface *iface = NULL;

        if (bytes >= 12) {
            memcpy(&obj_id, data, 4);
            memcpy(&code, data + 4, 4);
            memcpy(&slen, data + 8, 4);
            if (slen > 0 && 12u + slen <= bytes && data[12u + slen - 1] == '\0')
                msg_str = (const char *)(data + 12);
        }
        slot = wl_map_slot(&display->objects, obj_id);
        if (slot) {
            if (slot->flags & SLOT_OCCUPIED) {
                struct wl_proxy *p = (struct wl_proxy *)slot->data;
                iface = p ? p->object.interface : NULL;
            } else if (slot->flags & SLOT_ZOMBIE) {
                iface = slot->zombie_iface;
            }
        }
        display->protocol_error.code = code;
        display->protocol_error.id = obj_id;
        display->protocol_error.interface = iface;
        wl_log("wl_display@1: error %u on %s@%u: %s\n",
               code, iface ? iface->name : "unknown", obj_id, msg_str);
        display_set_error_locked(display, EPROTO);
    } else if (opcode == 1) {
        /* wl_display.delete_id(id: u) */
        uint32_t id = 0;
        struct wl_id_slot *slot;

        if (bytes < 4)
            return;
        memcpy(&id, data, 4);
        if (id >= 2 && id < display->objects.client_count) {
            slot = &display->objects.client_entries[id];
            if (slot->flags & SLOT_OCCUPIED) {
                struct wl_proxy *p = (struct wl_proxy *)slot->data;
                if (p)
                    p->flags |= WL_PROXY_FLAG_ID_DELETED;
            } else if (slot->flags & SLOT_ZOMBIE) {
                slot->data = NULL;
                slot->zombie_iface = NULL;
                slot->flags = 0;
                slot->next_free = display->objects.free_head;
                display->objects.free_head = id;
            }
        }
    }
}

static struct wl_closure *decode_closure_locked(struct wl_display *display,
                                                struct wl_proxy *proxy,
                                                uint16_t opcode,
                                                const struct wl_message *msg,
                                                const unsigned char *data,
                                                size_t bytes)
{
    struct wl_closure *c;
    const char *sig;
    size_t extra_bytes = 0;
    size_t off = 0;
    int nargs = 0;
    unsigned char *extra_cur;
    int i;

    /* Pass 1: validate wire payload and measure extra storage for strings/arrays. */
    sig = skip_leading_version(msg->signature ? msg->signature : "");
    while (*sig) {
        char type;
        int nullable;

        sig = next_sig_arg(sig, &type, &nullable);
        if (!sig || nargs >= WL_CLOSURE_MAX_ARGS)
            return NULL;

        switch (type) {
        case 'i':
        case 'u':
        case 'f':
        case 'o':
        case 'n':
            if (bytes - off < 4)
                return NULL;
            off += 4;
            break;
        case 's': {
            uint32_t len;
            size_t padded;

            if (bytes - off < 4)
                return NULL;
            memcpy(&len, data + off, 4);
            off += 4;
            if (len > 0) {
                padded = ((size_t)len + 3u) & ~(size_t)3u;
                if (padded > bytes - off || data[off + len - 1] != '\0')
                    return NULL;
                extra_bytes += len;
                off += padded;
            }
            break;
        }
        case 'a': {
            uint32_t len;
            size_t padded;

            if (bytes - off < 4)
                return NULL;
            memcpy(&len, data + off, 4);
            off += 4;
            padded = ((size_t)len + 3u) & ~(size_t)3u;
            if (padded > bytes - off)
                return NULL;
            extra_bytes += len;
            off += padded;
            break;
        }
        case 'h':
            break;
        default:
            return NULL;
        }
        nargs++;
    }

    c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    if (extra_bytes > 0) {
        c->extra_data = malloc(extra_bytes);
        if (!c->extra_data) {
            free(c);
            return NULL;
        }
    }

    c->proxy = proxy;
    proxy->refcount++;
    c->opcode = opcode;
    c->message = msg;
    c->nargs = nargs;

    /* Pass 2: populate arguments, objects, arrays, strings, and fds. */
    sig = skip_leading_version(msg->signature ? msg->signature : "");
    off = 0;
    extra_cur = (unsigned char *)c->extra_data;
    for (i = 0; i < nargs; i++) {
        char type;
        int nullable;

        sig = next_sig_arg(sig, &type, &nullable);
        c->arg_types[i] = type;

        switch (type) {
        case 'i': {
            int32_t v;
            memcpy(&v, data + off, 4);
            c->args[i].i = v;
            off += 4;
            break;
        }
        case 'u': {
            uint32_t v;
            memcpy(&v, data + off, 4);
            c->args[i].u = v;
            off += 4;
            break;
        }
        case 'f': {
            wl_fixed_t v;
            memcpy(&v, data + off, 4);
            c->args[i].f = v;
            off += 4;
            break;
        }
        case 'o': {
            uint32_t obj_id;
            struct wl_proxy *arg_proxy;

            memcpy(&obj_id, data + off, 4);
            off += 4;
            if (obj_id == 0) {
                c->args[i].o = NULL;
            } else {
                arg_proxy = wl_map_lookup(&display->objects, obj_id);
                if (arg_proxy && !(arg_proxy->flags & WL_PROXY_FLAG_DESTROYED)) {
                    arg_proxy->refcount++;
                    c->args[i].o = &arg_proxy->object;
                } else {
                    c->args[i].o = NULL;
                }
            }
            break;
        }
        case 'n': {
            uint32_t new_id;
            const struct wl_interface *child_iface;
            struct wl_proxy *child;

            memcpy(&new_id, data + off, 4);
            off += 4;
            child_iface = msg->types ? msg->types[i] : NULL;
            if (new_id != 0 && child_iface) {
                child = proxy_create_internal(display, child_iface, proxy->queue,
                                              proxy->version);
                if (!child) {
                    c->nargs = i;
                    closure_destroy_locked(c, 1);
                    return NULL;
                }
                child->object.id = new_id;
                if (wl_map_insert_at(&display->objects, new_id, child) < 0) {
                    free(child);
                    c->nargs = i;
                    closure_destroy_locked(c, 1);
                    return NULL;
                }
                child->refcount++;
                c->args[i].o = &child->object;
            } else {
                c->args[i].o = NULL;
            }
            break;
        }
        case 's': {
            uint32_t len;
            size_t padded;

            memcpy(&len, data + off, 4);
            off += 4;
            if (len == 0) {
                c->args[i].s = NULL;
            } else {
                padded = ((size_t)len + 3u) & ~(size_t)3u;
                memcpy(extra_cur, data + off, len);
                c->args[i].s = (const char *)extra_cur;
                extra_cur += len;
                off += padded;
            }
            break;
        }
        case 'a': {
            uint32_t len;
            size_t padded;

            memcpy(&len, data + off, 4);
            off += 4;
            padded = ((size_t)len + 3u) & ~(size_t)3u;
            c->arrays[i].size = len;
            c->arrays[i].alloc = len;
            if (len > 0) {
                memcpy(extra_cur, data + off, len);
                c->arrays[i].data = extra_cur;
                extra_cur += len;
            } else {
                c->arrays[i].data = NULL;
            }
            c->args[i].a = &c->arrays[i];
            off += padded;
            break;
        }
        case 'h': {
            int fd = -1;

            if (pop_in_fd_locked(display, &fd) < 0) {
                c->nargs = i;
                closure_destroy_locked(c, 1);
                return NULL;
            }
            c->args[i].h = fd;
            break;
        }
        }
    }

    return c;
}

static int parse_incoming_packets_locked(struct wl_display *display)
{
    while (display->in_end - display->in_at >= 8) {
        const unsigned char *p = display->in_buf + display->in_at;
        size_t avail = display->in_end - display->in_at;
        uint32_t obj_id, hdr1;
        size_t size;
        uint16_t opcode;
        struct wl_id_slot *slot;

        memcpy(&obj_id, p, 4);
        memcpy(&hdr1, p + 4, 4);
        size = hdr1 >> 16;
        opcode = (uint16_t)(hdr1 & 0xffffu);

        if (size < 8 || (size % 4u) != 0) {
            display_set_error_locked(display, EPROTO);
            return -1;
        }
        if (avail < size)
            break;

        if (obj_id == 1) {
            handle_display_event_locked(display, opcode, p + 8, size - 8);
            display->in_at += size;
            if (display->last_error)
                return -1;
            continue;
        }

        slot = wl_map_slot(&display->objects, obj_id);
        if (!slot) {
            display_set_error_locked(display, EPROTO);
            return -1;
        }

        if (slot->flags & SLOT_ZOMBIE) {
            /* Object already destroyed locally; drain any SCM_RIGHTS fds its event carried. */
            if (slot->zombie_iface && opcode < (uint16_t)slot->zombie_iface->event_count) {
                int nfds = count_signature_fds(slot->zombie_iface->events[opcode].signature);
                int k, fd;

                for (k = 0; k < nfds; k++) {
                    if (pop_in_fd_locked(display, &fd) == 0 && fd >= 0)
                        ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)fd, 0, 0);
                }
            }
            display->in_at += size;
            continue;
        }

        if (slot->flags & SLOT_OCCUPIED) {
            struct wl_proxy *proxy = (struct wl_proxy *)slot->data;

            if (proxy && proxy->object.interface &&
                opcode < (uint16_t)proxy->object.interface->event_count) {
                const struct wl_message *msg = &proxy->object.interface->events[opcode];
                struct wl_closure *c = decode_closure_locked(display, proxy, opcode,
                                                             msg, p + 8, size - 8);
                if (!c) {
                    display_set_error_locked(display, EPROTO);
                    return -1;
                }
                wl_list_insert(proxy->queue->event_list.prev, &c->link);
                if (proxy->queue->event)
                    NtSetEvent(proxy->queue->event, NULL);
            }
        }

        display->in_at += size;
    }

    if (display->in_at == display->in_end) {
        display->in_at = 0;
        display->in_end = 0;
    } else if (display->in_at > 0) {
        size_t rem = display->in_end - display->in_at;
        memmove(display->in_buf, display->in_buf + display->in_at, rem);
        display->in_at = 0;
        display->in_end = rem;
    }

    return 0;
}

/*
 * Performs one blocking/timed socket receive WITHOUT holding display->mutex.
 * Callers must enter with display->mutex held and display->reading == 0.
 * Returns: 1 on bytes read & parsed, 0 on timeout (EAGAIN), -1 on error.
 */
static int read_once_from_socket_locked(struct wl_display *display, uint64_t deadline_ns)
{
    uint64_t ancillary[128];
    unsigned char recv_chunk[16384];
    rustos_iovec iov;
    rustos_msghdr msg;
    INT64 rc;
    int fd;
    size_t left;
    const unsigned char *ctl;
    int received_fds[WL_MAX_SCM_FDS];
    size_t received_nfds = 0;
    size_t i;

    fd = display->fd;
    display->reading = 1;
    pthread_mutex_unlock(&display->mutex);

    for (;;) {
        iov.base = recv_chunk;
        iov.len = sizeof(recv_chunk);
        memset(&msg, 0, sizeof(msg));
        msg.iov = &iov;
        msg.iovlen = 1;
        msg.control = ancillary;
        msg.controllen = sizeof(ancillary);

        rc = (deadline_ns == UINT64_MAX)
                 ? ui_transport(RUSTOS_UI_RECVMSG, (UINT_PTR)(unsigned int)fd,
                                (UINT_PTR)&msg, 0)
                 : ui_transport(RUSTOS_UI_RECVMSG_UNTIL, (UINT_PTR)(unsigned int)fd,
                                (UINT_PTR)&msg, (UINT_PTR)deadline_ns);
        if (rc == -LINUX_EINTR) {
            if (deadline_ns != UINT64_MAX && now_ns() >= deadline_ns) {
                rc = -LINUX_EAGAIN;
                break;
            }
            continue;
        }
        break;
    }

    if (rc == -LINUX_EAGAIN && deadline_ns != UINT64_MAX) {
        pthread_mutex_lock(&display->mutex);
        display->reading = 0;
        display_wake_waiters_locked(display);
        return 0;
    }

    if (rc <= 0 || (size_t)rc > sizeof(recv_chunk) || msg.controllen > sizeof(ancillary)) {
        int err = (rc < 0) ? linux_errno_to_msvcrt((int)-rc) : ECONNRESET;

        pthread_mutex_lock(&display->mutex);
        display->reading = 0;
        display_set_error_locked(display, err);
        errno = err;
        return -1;
    }

    /* Extract all SCM_RIGHTS fds; close everything on truncation or malformed cmsg. */
    ctl = (const unsigned char *)ancillary;
    left = (size_t)msg.controllen;
    while (left >= 16) {
        uint64_t cmsg_len;
        uint32_t level, type;
        size_t at, step;

        memcpy(&cmsg_len, ctl, 8);
        memcpy(&level, ctl + 8, 4);
        memcpy(&type, ctl + 12, 4);
        if (cmsg_len < 16 || cmsg_len > left) {
            for (i = 0; i < received_nfds; i++)
                ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)received_fds[i], 0, 0);
            pthread_mutex_lock(&display->mutex);
            display->reading = 0;
            display_set_error_locked(display, EPROTO);
            errno = EPROTO;
            return -1;
        }
        if (level == LINUX_SOL_SOCKET && type == LINUX_SCM_RIGHTS) {
            for (at = 16; at + 4 <= (size_t)cmsg_len; at += 4) {
                int32_t rfd;
                memcpy(&rfd, ctl + at, 4);
                if (received_nfds < WL_MAX_SCM_FDS) {
                    received_fds[received_nfds++] = rfd;
                } else if (rfd >= 0) {
                    ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)rfd, 0, 0);
                }
            }
        }
        step = ((size_t)cmsg_len + 7u) & ~(size_t)7u;
        if (step > left)
            break;
        ctl += step;
        left -= step;
    }

    if (msg.flags & LINUX_MSG_CTRUNC) {
        for (i = 0; i < received_nfds; i++)
            ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)received_fds[i], 0, 0);
        pthread_mutex_lock(&display->mutex);
        display->reading = 0;
        display_set_error_locked(display, EMSGSIZE);
        errno = EMSGSIZE;
        return -1;
    }

    pthread_mutex_lock(&display->mutex);

    for (i = 0; i < received_nfds; i++) {
        if (push_in_fd_locked(display, received_fds[i]) < 0) {
            size_t k;
            for (k = i; k < received_nfds; k++)
                ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)received_fds[k], 0, 0);
            display->reading = 0;
            display_set_error_locked(display, ENOMEM);
            errno = ENOMEM;
            return -1;
        }
    }

    if (display->in_end + (size_t)rc > display->in_cap) {
        size_t new_cap = display->in_cap ? display->in_cap : 32768;
        unsigned char *grown;

        while (new_cap < display->in_end + (size_t)rc)
            new_cap *= 2;
        grown = realloc(display->in_buf, new_cap);
        if (!grown) {
            display->reading = 0;
            display_set_error_locked(display, ENOMEM);
            errno = ENOMEM;
            return -1;
        }
        display->in_buf = grown;
        display->in_cap = new_cap;
    }

    memcpy(display->in_buf + display->in_end, recv_chunk, (size_t)rc);
    display->in_end += (size_t)rc;

    if (parse_incoming_packets_locked(display) < 0) {
        display->reading = 0;
        display_wake_waiters_locked(display);
        return -1;
    }

    display->read_serial++;
    display->reading = 0;
    display_wake_waiters_locked(display);
    return 1;
}

/* =========================================================================
 * Listener callback invocation (WITHOUT holding display->mutex!)
 * ========================================================================= */

typedef void (*wl_fn_0)(void *, struct wl_proxy *);
typedef void (*wl_fn_1)(void *, struct wl_proxy *, uintptr_t);
typedef void (*wl_fn_2)(void *, struct wl_proxy *, uintptr_t, uintptr_t);
typedef void (*wl_fn_3)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_4)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_5)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_6)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_7)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_8)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_9)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_10)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_11)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);
typedef void (*wl_fn_12)(void *, struct wl_proxy *, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t);

static void invoke_listener_x64(void (*fn)(void), void *data, struct wl_proxy *proxy,
                                const uintptr_t *a, int nargs)
{
    switch (nargs) {
    case 0: ((wl_fn_0)(void *)fn)(data, proxy); break;
    case 1: ((wl_fn_1)(void *)fn)(data, proxy, a[0]); break;
    case 2: ((wl_fn_2)(void *)fn)(data, proxy, a[0], a[1]); break;
    case 3: ((wl_fn_3)(void *)fn)(data, proxy, a[0], a[1], a[2]); break;
    case 4: ((wl_fn_4)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3]); break;
    case 5: ((wl_fn_5)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4]); break;
    case 6: ((wl_fn_6)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5]); break;
    case 7: ((wl_fn_7)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6]); break;
    case 8: ((wl_fn_8)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]); break;
    case 9: ((wl_fn_9)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]); break;
    case 10: ((wl_fn_10)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9]); break;
    case 11: ((wl_fn_11)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10]); break;
    case 12: ((wl_fn_12)(void *)fn)(data, proxy, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9], a[10], a[11]); break;
    default: break;
    }
}

/*
 * Dispatches one closure. Caller enters and exits with display->mutex HELD.
 * display->mutex is released while invoking the user callback.
 */
static int dispatch_closure_locked(struct wl_display *display, struct wl_closure *c)
{
    struct wl_proxy *proxy = c->proxy;
    void (**impl)(void);
    wl_dispatcher_func_t disp;
    const void *disp_data;
    void *user_data;
    union wl_argument call_args[WL_CLOSURE_MAX_ARGS];
    uintptr_t slots[WL_CLOSURE_MAX_ARGS];
    int i;
    int close_fds = 1;

    if (!proxy || (proxy->flags & WL_PROXY_FLAG_DESTROYED)) {
        closure_destroy_locked(c, 1);
        return 0;
    }

    impl = (void (**)(void))proxy->object.implementation;
    disp = proxy->dispatcher;
    disp_data = proxy->dispatcher_data;
    user_data = proxy->user_data;

    if (!disp && (!impl || !impl[c->opcode])) {
        closure_destroy_locked(c, 1);
        return 0;
    }

    for (i = 0; i < c->nargs; i++) {
        call_args[i] = c->args[i];
        switch (c->arg_types[i]) {
        case 'i':
            slots[i] = (uintptr_t)(intptr_t)c->args[i].i;
            break;
        case 'u':
            slots[i] = (uintptr_t)c->args[i].u;
            break;
        case 'f':
            slots[i] = (uintptr_t)(intptr_t)c->args[i].f;
            break;
        case 's':
            slots[i] = (uintptr_t)c->args[i].s;
            break;
        case 'o':
        case 'n':
            if (call_args[i].o &&
                (((struct wl_proxy *)call_args[i].o)->flags & WL_PROXY_FLAG_DESTROYED))
                call_args[i].o = NULL;
            slots[i] = (uintptr_t)call_args[i].o;
            break;
        case 'a':
            slots[i] = (uintptr_t)c->args[i].a;
            break;
        case 'h':
            slots[i] = (uintptr_t)(intptr_t)c->args[i].h;
            break;
        default:
            slots[i] = 0;
            break;
        }
    }

    close_fds = 0;
    pthread_mutex_unlock(&display->mutex);

    if (disp)
        disp(disp_data, proxy, c->opcode, c->message, call_args);
    else
        invoke_listener_x64(impl[c->opcode], user_data, proxy, slots, c->nargs);

    pthread_mutex_lock(&display->mutex);
    closure_destroy_locked(c, close_fds);
    return 1;
}

static int dispatch_queue_pending_locked(struct wl_display *display,
                                         struct wl_event_queue *queue,
                                         int single)
{
    struct wl_list batch;
    struct wl_closure *c, *tmp;
    int count = 0;

    if (display->last_error) {
        errno = display->last_error;
        return -1;
    }

    if (wl_list_empty(&queue->event_list))
        return 0;

    if (single) {
        while (!wl_list_empty(&queue->event_list)) {
            c = wl_container_of(queue->event_list.next, c, link);
            wl_list_remove(&c->link);
            if (dispatch_closure_locked(display, c))
                return 1;
            if (display->last_error) {
                errno = display->last_error;
                return -1;
            }
        }
        return 0;
    }

    wl_list_init(&batch);
    wl_list_insert_list(&batch, &queue->event_list);
    wl_list_init(&queue->event_list);

    wl_list_for_each_safe(c, tmp, &batch, link) {
        wl_list_remove(&c->link);
        count += dispatch_closure_locked(display, c);
    }

    return count;
}

/* =========================================================================
 * Public Proxy API
 * ========================================================================= */

WL_EXPORT struct wl_proxy *
wl_proxy_create(struct wl_proxy *factory, const struct wl_interface *interface)
{
    struct wl_display *display;
    struct wl_proxy *proxy;
    uint32_t id;

    if (!factory || !interface) {
        errno = EINVAL;
        return NULL;
    }
    display = factory->display;
    proxy = proxy_create_internal(display, interface, factory->queue, factory->version);
    if (!proxy)
        return NULL;

    pthread_mutex_lock(&display->mutex);
    id = wl_map_insert_new(&display->objects, proxy);
    if (id == 0) {
        pthread_mutex_unlock(&display->mutex);
        free(proxy);
        return NULL;
    }
    proxy->object.id = id;
    pthread_mutex_unlock(&display->mutex);
    return proxy;
}

WL_EXPORT void *
wl_proxy_create_wrapper(void *proxy_ptr)
{
    struct wl_proxy *proxy = (struct wl_proxy *)proxy_ptr;
    struct wl_proxy *wrapper;

    if (!proxy)
        return NULL;

    wrapper = calloc(1, sizeof(*wrapper));
    if (!wrapper)
        return NULL;

    pthread_mutex_lock(&proxy->display->mutex);
    wrapper->object.interface = proxy->object.interface;
    wrapper->object.id = proxy->object.id;
    wrapper->display = proxy->display;
    wrapper->queue = proxy->queue;
    wrapper->version = proxy->version;
    wrapper->flags = WL_PROXY_FLAG_WRAPPER;
    wrapper->refcount = 1;
    pthread_mutex_unlock(&proxy->display->mutex);

    return wrapper;
}

WL_EXPORT void
wl_proxy_wrapper_destroy(void *proxy_wrapper)
{
    struct wl_proxy *wrapper = (struct wl_proxy *)proxy_wrapper;

    if (!wrapper)
        return;
    if (!(wrapper->flags & WL_PROXY_FLAG_WRAPPER)) {
        wl_log("wl_proxy_wrapper_destroy called on non-wrapper proxy\n");
        return;
    }
    free(wrapper);
}

WL_EXPORT void
wl_proxy_destroy(struct wl_proxy *proxy)
{
    struct wl_display *display;
    struct wl_id_slot *slot;
    uint32_t id;

    if (!proxy)
        return;
    if (proxy->flags & WL_PROXY_FLAG_WRAPPER) {
        wl_log("wl_proxy_destroy called on wrapper proxy\n");
        return;
    }

    display = proxy->display;
    pthread_mutex_lock(&display->mutex);
    if (proxy->flags & WL_PROXY_FLAG_DESTROYED) {
        pthread_mutex_unlock(&display->mutex);
        return;
    }

    proxy->flags |= WL_PROXY_FLAG_DESTROYED;
    id = proxy->object.id;
    if (id >= WL_SERVER_ID_START) {
        slot = wl_map_slot(&display->objects, id);
        if (slot) {
            slot->data = NULL;
            slot->zombie_iface = NULL;
            slot->flags = 0;
        }
    } else if (id >= 2 && id < display->objects.client_count) {
        slot = &display->objects.client_entries[id];
        if (proxy->flags & WL_PROXY_FLAG_ID_DELETED) {
            slot->data = NULL;
            slot->zombie_iface = NULL;
            slot->flags = 0;
            slot->next_free = display->objects.free_head;
            display->objects.free_head = id;
        } else {
            slot->data = NULL;
            slot->zombie_iface = proxy->object.interface;
            slot->flags = SLOT_ZOMBIE;
        }
    }

    wl_proxy_unref_locked(proxy);
    pthread_mutex_unlock(&display->mutex);
}

WL_EXPORT int
wl_proxy_add_listener(struct wl_proxy *proxy,
                      void (**implementation)(void), void *data)
{
    if (!proxy)
        return -1;
    if (proxy->flags & WL_PROXY_FLAG_WRAPPER)
        return -1;

    pthread_mutex_lock(&proxy->display->mutex);
    if (proxy->object.implementation || proxy->dispatcher) {
        pthread_mutex_unlock(&proxy->display->mutex);
        return -1;
    }
    proxy->object.implementation = implementation;
    proxy->user_data = data;
    pthread_mutex_unlock(&proxy->display->mutex);
    return 0;
}

WL_EXPORT const void *
wl_proxy_get_listener(struct wl_proxy *proxy)
{
    const void *impl;

    if (!proxy)
        return NULL;
    pthread_mutex_lock(&proxy->display->mutex);
    impl = proxy->object.implementation;
    pthread_mutex_unlock(&proxy->display->mutex);
    return impl;
}

WL_EXPORT int
wl_proxy_add_dispatcher(struct wl_proxy *proxy,
                        wl_dispatcher_func_t dispatcher_func,
                        const void *dispatcher_data, void *data)
{
    if (!proxy)
        return -1;
    if (proxy->flags & WL_PROXY_FLAG_WRAPPER)
        return -1;

    pthread_mutex_lock(&proxy->display->mutex);
    if (proxy->object.implementation || proxy->dispatcher) {
        pthread_mutex_unlock(&proxy->display->mutex);
        return -1;
    }
    proxy->dispatcher = dispatcher_func;
    proxy->dispatcher_data = dispatcher_data;
    proxy->user_data = data;
    pthread_mutex_unlock(&proxy->display->mutex);
    return 0;
}

WL_EXPORT void
wl_proxy_set_user_data(struct wl_proxy *proxy, void *user_data)
{
    if (!proxy)
        return;
    pthread_mutex_lock(&proxy->display->mutex);
    proxy->user_data = user_data;
    pthread_mutex_unlock(&proxy->display->mutex);
}

WL_EXPORT void *
wl_proxy_get_user_data(struct wl_proxy *proxy)
{
    void *data;

    if (!proxy)
        return NULL;
    pthread_mutex_lock(&proxy->display->mutex);
    data = proxy->user_data;
    pthread_mutex_unlock(&proxy->display->mutex);
    return data;
}

WL_EXPORT uint32_t
wl_proxy_get_version(struct wl_proxy *proxy)
{
    if (!proxy)
        return 0;
    return proxy->version;
}

WL_EXPORT uint32_t
wl_proxy_get_id(struct wl_proxy *proxy)
{
    if (!proxy)
        return 0;
    return proxy->object.id;
}

WL_EXPORT void
wl_proxy_set_tag(struct wl_proxy *proxy, const char * const *tag)
{
    if (!proxy)
        return;
    proxy->tag = tag;
}

WL_EXPORT const char * const *
wl_proxy_get_tag(struct wl_proxy *proxy)
{
    if (!proxy)
        return NULL;
    return proxy->tag;
}

WL_EXPORT const char *
wl_proxy_get_class(struct wl_proxy *proxy)
{
    if (!proxy || !proxy->object.interface)
        return NULL;
    return proxy->object.interface->name;
}

WL_EXPORT const struct wl_interface *
wl_proxy_get_interface(struct wl_proxy *proxy)
{
    if (!proxy)
        return NULL;
    return proxy->object.interface;
}

WL_EXPORT struct wl_display *
wl_proxy_get_display(struct wl_proxy *proxy)
{
    if (!proxy)
        return NULL;
    return proxy->display;
}

WL_EXPORT void
wl_proxy_set_queue(struct wl_proxy *proxy, struct wl_event_queue *queue)
{
    if (!proxy)
        return;
    pthread_mutex_lock(&proxy->display->mutex);
    proxy->queue = queue ? queue : &proxy->display->default_queue;
    pthread_mutex_unlock(&proxy->display->mutex);
}

WL_EXPORT struct wl_event_queue *
wl_proxy_get_queue(const struct wl_proxy *proxy)
{
    if (!proxy)
        return NULL;
    return proxy->queue;
}

/* =========================================================================
 * Marshalling (wl_proxy_marshal_*)
 * ========================================================================= */

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_array_flags(struct wl_proxy *proxy, uint32_t opcode,
                             const struct wl_interface *interface,
                             uint32_t version,
                             uint32_t flags,
                             union wl_argument *args)
{
    struct wl_display *display;
    const struct wl_message *msg;
    const char *sig;
    struct wl_proxy *new_proxy = NULL;
    unsigned char pkt[WL_MAX_WIRE_BYTES];
    int fds[WL_CLOSURE_MAX_ARGS];
    size_t nfds = 0;
    size_t off = 8;
    int arg_idx = 0;
    int destroy_self;
    uint32_t sender_id;
    uint32_t hdr[2];
    int new_id_arg_idx = -1;

    if (!proxy)
        return NULL;

    display = proxy->display;
    destroy_self = (flags & WL_MARSHAL_FLAG_DESTROY) != 0;

    if (destroy_self && (proxy->flags & WL_PROXY_FLAG_WRAPPER)) {
        wl_log("WL_MARSHAL_FLAG_DESTROY is invalid on a proxy wrapper\n");
        return NULL;
    }

    if (!proxy->object.interface || opcode >= (uint32_t)proxy->object.interface->method_count) {
        errno = EINVAL;
        if (destroy_self)
            wl_proxy_destroy(proxy);
        return NULL;
    }

    msg = &proxy->object.interface->methods[opcode];
    sig = skip_leading_version(msg->signature ? msg->signature : "");

    /* Check for a 'n' (new_id) slot and validate argument count. */
    {
        const char *scan = sig;
        int idx = 0;

        while (*scan) {
            char type;
            int nullable;

            scan = next_sig_arg(scan, &type, &nullable);
            if (!scan || idx >= WL_CLOSURE_MAX_ARGS) {
                errno = EINVAL;
                if (destroy_self)
                    wl_proxy_destroy(proxy);
                return NULL;
            }
            if (type == 'n')
                new_id_arg_idx = idx;
            idx++;
        }
    }

    pthread_mutex_lock(&display->mutex);
    if (display->last_error || (proxy->flags & WL_PROXY_FLAG_DESTROYED)) {
        int err = display->last_error ? display->last_error : EINVAL;
        pthread_mutex_unlock(&display->mutex);
        if (destroy_self)
            wl_proxy_destroy(proxy);
        errno = err;
        return NULL;
    }

    sender_id = proxy->object.id;

    if (new_id_arg_idx >= 0 && args && args[new_id_arg_idx].n == 0) {
        const struct wl_interface *new_iface = interface;
        uint32_t id;

        if (!new_iface && msg->types)
            new_iface = msg->types[new_id_arg_idx];
        if (!new_iface) {
            pthread_mutex_unlock(&display->mutex);
            if (destroy_self)
                wl_proxy_destroy(proxy);
            errno = EINVAL;
            return NULL;
        }
        new_proxy = proxy_create_internal(display, new_iface, proxy->queue, version);
        if (!new_proxy) {
            pthread_mutex_unlock(&display->mutex);
            if (destroy_self)
                wl_proxy_destroy(proxy);
            errno = ENOMEM;
            return NULL;
        }
        id = wl_map_insert_new(&display->objects, new_proxy);
        if (id == 0) {
            pthread_mutex_unlock(&display->mutex);
            free(new_proxy);
            if (destroy_self)
                wl_proxy_destroy(proxy);
            errno = ENOMEM;
            return NULL;
        }
        new_proxy->object.id = id;
        args[new_id_arg_idx].n = id;
    }
    pthread_mutex_unlock(&display->mutex);

    /* Encode wire message outside locks. */
    while (*sig) {
        char type;
        int nullable;

        sig = next_sig_arg(sig, &type, &nullable);
        if (!sig)
            break;

        switch (type) {
        case 'i': {
            int32_t v = args[arg_idx].i;
            if (off + 4 > sizeof(pkt))
                goto fail_encode;
            memcpy(pkt + off, &v, 4);
            off += 4;
            break;
        }
        case 'u': {
            uint32_t v = args[arg_idx].u;
            if (off + 4 > sizeof(pkt))
                goto fail_encode;
            memcpy(pkt + off, &v, 4);
            off += 4;
            break;
        }
        case 'f': {
            wl_fixed_t v = args[arg_idx].f;
            if (off + 4 > sizeof(pkt))
                goto fail_encode;
            memcpy(pkt + off, &v, 4);
            off += 4;
            break;
        }
        case 'o': {
            uint32_t oid = args[arg_idx].o ? args[arg_idx].o->id : 0;
            if (!nullable && !args[arg_idx].o)
                goto fail_encode;
            if (off + 4 > sizeof(pkt))
                goto fail_encode;
            memcpy(pkt + off, &oid, 4);
            off += 4;
            break;
        }
        case 'n': {
            uint32_t nid = args[arg_idx].n;
            if (nid == 0 || off + 4 > sizeof(pkt))
                goto fail_encode;
            memcpy(pkt + off, &nid, 4);
            off += 4;
            break;
        }
        case 's': {
            const char *s = args[arg_idx].s;
            if (!s) {
                uint32_t zero = 0;
                if (!nullable)
                    goto fail_encode;
                if (off + 4 > sizeof(pkt))
                    goto fail_encode;
                memcpy(pkt + off, &zero, 4);
                off += 4;
            } else {
                size_t slen = strlen(s) + 1;
                size_t padded = (slen + 3u) & ~(size_t)3u;
                uint32_t len32 = (uint32_t)slen;

                if (slen > 0xffffffffu || off + 4 + padded > sizeof(pkt))
                    goto fail_encode;
                memcpy(pkt + off, &len32, 4);
                memset(pkt + off + 4, 0, padded);
                memcpy(pkt + off + 4, s, slen);
                off += 4 + padded;
            }
            break;
        }
        case 'a': {
            const struct wl_array *arr = args[arg_idx].a;
            if (!arr || arr->size == 0) {
                uint32_t zero = 0;
                if (off + 4 > sizeof(pkt))
                    goto fail_encode;
                memcpy(pkt + off, &zero, 4);
                off += 4;
            } else {
                size_t padded = (arr->size + 3u) & ~(size_t)3u;
                uint32_t len32 = (uint32_t)arr->size;

                if (arr->size > 0xffffffffu || off + 4 + padded > sizeof(pkt))
                    goto fail_encode;
                memcpy(pkt + off, &len32, 4);
                memset(pkt + off + 4, 0, padded);
                memcpy(pkt + off + 4, arr->data, arr->size);
                off += 4 + padded;
            }
            break;
        }
        case 'h': {
            int hfd = args[arg_idx].h;
            if (hfd < 0 || nfds >= WL_CLOSURE_MAX_ARGS)
                goto fail_encode;
            fds[nfds++] = hfd;
            break;
        }
        default:
            goto fail_encode;
        }

        arg_idx++;
    }

    hdr[0] = sender_id;
    hdr[1] = ((uint32_t)off << 16) | (opcode & 0xffffu);
    memcpy(pkt, hdr, 8);

    if (out_buffer_append(display, pkt, off, fds, nfds) < 0) {
        if (new_proxy)
            wl_proxy_destroy(new_proxy);
        if (destroy_self)
            wl_proxy_destroy(proxy);
        return NULL;
    }

    if (destroy_self)
        wl_proxy_destroy(proxy);

    return new_proxy;

fail_encode:
    if (new_proxy)
        wl_proxy_destroy(new_proxy);
    if (destroy_self)
        wl_proxy_destroy(proxy);
    errno = EINVAL;
    return NULL;
}

static void vmarshal_args(const char *signature, va_list ap, union wl_argument *args)
{
    const char *sig = skip_leading_version(signature ? signature : "");
    int idx = 0;

    while (*sig) {
        char type;
        int nullable;

        sig = next_sig_arg(sig, &type, &nullable);
        if (!sig || idx >= WL_CLOSURE_MAX_ARGS)
            break;

        switch (type) {
        case 'i':
            args[idx].i = va_arg(ap, int32_t);
            break;
        case 'u':
            args[idx].u = va_arg(ap, uint32_t);
            break;
        case 'f':
            args[idx].f = va_arg(ap, wl_fixed_t);
            break;
        case 's':
            args[idx].s = va_arg(ap, const char *);
            break;
        case 'o':
            args[idx].o = va_arg(ap, struct wl_object *);
            break;
        case 'n': {
            struct wl_object *obj = va_arg(ap, struct wl_object *);
            args[idx].n = obj ? obj->id : 0;
            break;
        }
        case 'a':
            args[idx].a = va_arg(ap, struct wl_array *);
            break;
        case 'h':
            args[idx].h = va_arg(ap, int32_t);
            break;
        default:
            break;
        }
        idx++;
    }
}

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_flags(struct wl_proxy *proxy, uint32_t opcode,
                       const struct wl_interface *interface,
                       uint32_t version,
                       uint32_t flags, ...)
{
    union wl_argument args[WL_CLOSURE_MAX_ARGS];
    va_list ap;

    if (!proxy)
        return NULL;
    memset(args, 0, sizeof(args));
    if (proxy->object.interface && opcode < (uint32_t)proxy->object.interface->method_count) {
        va_start(ap, flags);
        vmarshal_args(proxy->object.interface->methods[opcode].signature, ap, args);
        va_end(ap);
    }
    return wl_proxy_marshal_array_flags(proxy, opcode, interface, version, flags, args);
}

WL_EXPORT void
wl_proxy_marshal(struct wl_proxy *p, uint32_t opcode, ...)
{
    union wl_argument args[WL_CLOSURE_MAX_ARGS];
    va_list ap;

    if (!p)
        return;
    memset(args, 0, sizeof(args));
    if (p->object.interface && opcode < (uint32_t)p->object.interface->method_count) {
        va_start(ap, opcode);
        vmarshal_args(p->object.interface->methods[opcode].signature, ap, args);
        va_end(ap);
    }
    wl_proxy_marshal_array_flags(p, opcode, NULL, p->version, 0, args);
}

WL_EXPORT void
wl_proxy_marshal_array(struct wl_proxy *p, uint32_t opcode, union wl_argument *args)
{
    if (!p)
        return;
    wl_proxy_marshal_array_flags(p, opcode, NULL, p->version, 0, args);
}

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_constructor(struct wl_proxy *proxy,
                             uint32_t opcode,
                             const struct wl_interface *interface,
                             ...)
{
    union wl_argument args[WL_CLOSURE_MAX_ARGS];
    va_list ap;

    if (!proxy)
        return NULL;
    memset(args, 0, sizeof(args));
    if (proxy->object.interface && opcode < (uint32_t)proxy->object.interface->method_count) {
        va_start(ap, interface);
        vmarshal_args(proxy->object.interface->methods[opcode].signature, ap, args);
        va_end(ap);
    }
    return wl_proxy_marshal_array_flags(proxy, opcode, interface, proxy->version, 0, args);
}

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_constructor_versioned(struct wl_proxy *proxy,
                                       uint32_t opcode,
                                       const struct wl_interface *interface,
                                       uint32_t version,
                                       ...)
{
    union wl_argument args[WL_CLOSURE_MAX_ARGS];
    va_list ap;

    if (!proxy)
        return NULL;
    memset(args, 0, sizeof(args));
    if (proxy->object.interface && opcode < (uint32_t)proxy->object.interface->method_count) {
        va_start(ap, version);
        vmarshal_args(proxy->object.interface->methods[opcode].signature, ap, args);
        va_end(ap);
    }
    return wl_proxy_marshal_array_flags(proxy, opcode, interface, version, 0, args);
}

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_array_constructor(struct wl_proxy *proxy,
                                   uint32_t opcode, union wl_argument *args,
                                   const struct wl_interface *interface)
{
    if (!proxy)
        return NULL;
    return wl_proxy_marshal_array_flags(proxy, opcode, interface, proxy->version, 0, args);
}

WL_EXPORT struct wl_proxy *
wl_proxy_marshal_array_constructor_versioned(struct wl_proxy *proxy,
                                             uint32_t opcode,
                                             union wl_argument *args,
                                             const struct wl_interface *interface,
                                             uint32_t version)
{
    if (!proxy)
        return NULL;
    return wl_proxy_marshal_array_flags(proxy, opcode, interface, version, 0, args);
}

/* =========================================================================
 * Event Queues & Display Dispatch / Roundtrip
 * ========================================================================= */

WL_EXPORT struct wl_event_queue *
wl_display_create_queue_with_name(struct wl_display *display, const char *name)
{
    struct wl_event_queue *queue;

    if (!display)
        return NULL;
    queue = calloc(1, sizeof(*queue));
    if (!queue)
        return NULL;

    queue_init(queue, display, name, 0);
    if (!queue->event) {
        free(queue->name);
        free(queue);
        return NULL;
    }

    pthread_mutex_lock(&display->mutex);
    wl_list_insert(display->queue_list.prev, &queue->link);
    pthread_mutex_unlock(&display->mutex);
    return queue;
}

WL_EXPORT struct wl_event_queue *
wl_display_create_queue(struct wl_display *display)
{
    return wl_display_create_queue_with_name(display, NULL);
}

WL_EXPORT void
wl_event_queue_destroy(struct wl_event_queue *queue)
{
    struct wl_display *display;

    if (!queue)
        return;
    if (queue->is_default)
        return;

    display = queue->display;
    pthread_mutex_lock(&display->mutex);
    wl_list_remove(&queue->link);
    queue_drain_locked(queue);
    pthread_mutex_unlock(&display->mutex);

    if (queue->event)
        NtClose(queue->event);
    free(queue->name);
    free(queue);
}

WL_EXPORT const char *
wl_event_queue_get_name(const struct wl_event_queue *queue)
{
    if (!queue)
        return NULL;
    return queue->name;
}

WL_EXPORT struct wl_display *
wl_display_connect_to_fd(int fd)
{
    struct wl_display *display;

    if (fd < 0) {
        errno = EBADF;
        return NULL;
    }

    display = calloc(1, sizeof(*display));
    if (!display)
        return NULL;

    display->fd = fd;
    display->max_buffer_size = WL_DEFAULT_MAX_BUF;
    pthread_mutex_init(&display->mutex, NULL);
    pthread_mutex_init(&display->send_lock, NULL);

    display->proxy.object.interface = &wl_display_interface;
    display->proxy.object.id = 1;
    display->proxy.display = display;
    display->proxy.queue = &display->default_queue;
    display->proxy.version = 1;
    display->proxy.refcount = 1;

    if (wl_map_init(&display->objects, &display->proxy) < 0) {
        free(display);
        return NULL;
    }

    wl_list_init(&display->queue_list);
    queue_init(&display->default_queue, display, "default", 1);
    wl_list_insert(&display->queue_list, &display->default_queue.link);

    NtCreateEvent(&display->read_event, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
    if (!display->default_queue.event || !display->read_event) {
        if (display->default_queue.event)
            NtClose(display->default_queue.event);
        if (display->read_event)
            NtClose(display->read_event);
        free(display->default_queue.name);
        wl_map_release(&display->objects);
        free(display);
        return NULL;
    }

    return display;
}

WL_EXPORT struct wl_display *
wl_display_connect(const char *name)
{
    static const WCHAR wayland_displayW[] = L"WAYLAND_DISPLAY";
    static const WCHAR xdg_runtime_dirW[] = L"XDG_RUNTIME_DIR";
    struct {
        UINT16 family;
        char path[108];
    } addr;
    char disp_buf[108];
    char dir_buf[108];
    INT64 fd;
    struct wl_display *display;

    memset(&addr, 0, sizeof(addr));
    addr.family = 1; /* AF_UNIX */

    if (!name) {
        if (!getenv_utf8(wayland_displayW,
                         sizeof(wayland_displayW) / sizeof(wayland_displayW[0]) - 1,
                         disp_buf, sizeof(disp_buf)))
            strcpy(disp_buf, "wayland-0");
        name = disp_buf;
    }

    if (name[0] == '/') {
        if (strlen(name) >= sizeof(addr.path)) {
            errno = ENAMETOOLONG;
            return NULL;
        }
        strcpy(addr.path, name);
    } else {
        if (!getenv_utf8(xdg_runtime_dirW,
                         sizeof(xdg_runtime_dirW) / sizeof(xdg_runtime_dirW[0]) - 1,
                         dir_buf, sizeof(dir_buf))) {
            errno = ENOENT;
            return NULL;
        }
        if (snprintf(addr.path, sizeof(addr.path), "%s/%s", dir_buf, name) >= (int)sizeof(addr.path)) {
            errno = ENAMETOOLONG;
            return NULL;
        }
    }

    fd = ui_transport(RUSTOS_UI_SOCKET, 0, 0, 0);
    if (fd < 0) {
        errno = linux_errno_to_msvcrt((int)-fd);
        return NULL;
    }

    if (ui_transport(RUSTOS_UI_CONNECT, (UINT_PTR)fd, (UINT_PTR)&addr,
                     (UINT_PTR)(2u + strlen(addr.path) + 1u)) < 0) {
        ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)fd, 0, 0);
        errno = ECONNREFUSED;
        return NULL;
    }

    display = wl_display_connect_to_fd((int)fd);
    if (!display)
        ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)fd, 0, 0);
    return display;
}

WL_EXPORT void
wl_display_disconnect(struct wl_display *display)
{
    struct wl_event_queue *q, *qtmp;
    uint32_t i;

    if (!display)
        return;

    pthread_mutex_lock(&display->send_lock);
    close_out_fds(display);
    free(display->out_buf);
    free(display->out_fds);
    display->out_buf = NULL;
    display->out_fds = NULL;
    pthread_mutex_unlock(&display->send_lock);

    pthread_mutex_lock(&display->mutex);

    if (display->fd >= 0) {
        ui_transport(RUSTOS_UI_CLOSE, (UINT_PTR)(unsigned int)display->fd, 0, 0);
        display->fd = -1;
    }

    wl_list_for_each_safe(q, qtmp, &display->queue_list, link) {
        wl_list_remove(&q->link);
        queue_drain_locked(q);
        if (q->event)
            NtClose(q->event);
        free(q->name);
        if (!q->is_default)
            free(q);
    }

    for (i = 2; i < display->objects.client_count; i++) {
        struct wl_id_slot *slot = &display->objects.client_entries[i];
        if ((slot->flags & SLOT_OCCUPIED) && slot->data)
            free(slot->data);
    }
    for (i = 0; i < display->objects.server_count; i++) {
        struct wl_id_slot *slot = &display->objects.server_entries[i];
        if ((slot->flags & SLOT_OCCUPIED) && slot->data)
            free(slot->data);
    }

    close_all_in_fds_locked(display);
    free(display->in_buf);
    free(display->in_fds);
    wl_map_release(&display->objects);

    if (display->read_event)
        NtClose(display->read_event);

    pthread_mutex_unlock(&display->mutex);

    pthread_mutex_destroy(&display->send_lock);
    pthread_mutex_destroy(&display->mutex);
    free(display);
}

WL_EXPORT int
wl_display_get_fd(struct wl_display *display)
{
    if (!display)
        return -1;
    return display->fd;
}

WL_EXPORT int
wl_display_get_error(struct wl_display *display)
{
    int err;

    if (!display)
        return EINVAL;
    pthread_mutex_lock(&display->mutex);
    err = display->last_error;
    pthread_mutex_unlock(&display->mutex);
    return err;
}

WL_EXPORT uint32_t
wl_display_get_protocol_error(struct wl_display *display,
                              const struct wl_interface **interface,
                              uint32_t *id)
{
    uint32_t code = 0;

    if (!display)
        return 0;

    pthread_mutex_lock(&display->mutex);
    if (display->last_error == EPROTO) {
        if (interface)
            *interface = display->protocol_error.interface;
        if (id)
            *id = display->protocol_error.id;
        code = display->protocol_error.code;
    }
    pthread_mutex_unlock(&display->mutex);
    return code;
}

WL_EXPORT int
wl_display_dispatch_queue_pending(struct wl_display *display,
                                  struct wl_event_queue *queue)
{
    int ret;

    if (!display) {
        errno = EINVAL;
        return -1;
    }
    if (!queue)
        queue = &display->default_queue;

    pthread_mutex_lock(&display->mutex);
    ret = dispatch_queue_pending_locked(display, queue, 0);
    pthread_mutex_unlock(&display->mutex);
    return ret;
}

WL_EXPORT int
wl_display_dispatch_queue_pending_single(struct wl_display *display,
                                         struct wl_event_queue *queue)
{
    int ret;

    if (!display) {
        errno = EINVAL;
        return -1;
    }
    if (!queue)
        queue = &display->default_queue;

    pthread_mutex_lock(&display->mutex);
    ret = dispatch_queue_pending_locked(display, queue, 1);
    pthread_mutex_unlock(&display->mutex);
    return ret;
}

WL_EXPORT int
wl_display_dispatch_pending(struct wl_display *display)
{
    if (!display)
        return -1;
    return wl_display_dispatch_queue_pending(display, &display->default_queue);
}

WL_EXPORT int
wl_display_dispatch_pending_single(struct wl_display *display)
{
    if (!display)
        return -1;
    return wl_display_dispatch_queue_pending_single(display, &display->default_queue);
}

WL_EXPORT int
rustos_wl_display_dispatch_queue_until(struct wl_display *display,
                                       struct wl_event_queue *queue,
                                       uint64_t deadline_ns)
{
    int count;

    if (!display) {
        errno = EINVAL;
        return -1;
    }
    if (!queue)
        queue = &display->default_queue;

    pthread_mutex_lock(&display->mutex);
    if (display->last_error) {
        errno = display->last_error;
        pthread_mutex_unlock(&display->mutex);
        return -1;
    }

    if (!wl_list_empty(&queue->event_list)) {
        count = dispatch_queue_pending_locked(display, queue, 0);
        pthread_mutex_unlock(&display->mutex);
        return count;
    }
    pthread_mutex_unlock(&display->mutex);

    if (wl_display_flush(display) < 0 && errno != EAGAIN)
        return -1;

    pthread_mutex_lock(&display->mutex);
    for (;;) {
        if (display->last_error) {
            errno = display->last_error;
            pthread_mutex_unlock(&display->mutex);
            return -1;
        }

        if (!wl_list_empty(&queue->event_list)) {
            count = dispatch_queue_pending_locked(display, queue, 0);
            pthread_mutex_unlock(&display->mutex);
            return count;
        }

        if (deadline_ns != UINT64_MAX && now_ns() >= deadline_ns) {
            pthread_mutex_unlock(&display->mutex);
            return 0;
        }

        if (!display->reading) {
            int r = read_once_from_socket_locked(display, deadline_ns);
            if (r < 0) {
                pthread_mutex_unlock(&display->mutex);
                return -1;
            }
            if (r == 0 && wl_list_empty(&queue->event_list)) {
                pthread_mutex_unlock(&display->mutex);
                return 0;
            }
        } else {
            LARGE_INTEGER timeout;
            const LARGE_INTEGER *timeout_ptr = NULL;

            if (deadline_ns != UINT64_MAX) {
                uint64_t now = now_ns();
                uint64_t rem_ns = deadline_ns > now ? (deadline_ns - now) : 0;

                timeout.QuadPart = -(LONGLONG)((rem_ns + 99ULL) / 100ULL);
                timeout_ptr = &timeout;
            }

            if (queue->event)
                NtResetEvent(queue->event, NULL);
            queue->waiters++;
            pthread_mutex_unlock(&display->mutex);

            if (queue->event)
                NtWaitForSingleObject(queue->event, FALSE, timeout_ptr);

            pthread_mutex_lock(&display->mutex);
            queue->waiters--;
        }
    }
}

WL_EXPORT int
wl_display_dispatch_queue(struct wl_display *display, struct wl_event_queue *queue)
{
    return rustos_wl_display_dispatch_queue_until(display, queue, UINT64_MAX);
}

WL_EXPORT int
wl_display_dispatch(struct wl_display *display)
{
    if (!display)
        return -1;
    return wl_display_dispatch_queue(display, &display->default_queue);
}

WL_EXPORT int
wl_display_dispatch_queue_timeout(struct wl_display *display,
                                  struct wl_event_queue *queue,
                                  const struct timespec *timeout)
{
    uint64_t deadline_ns;

    if (!timeout) {
        deadline_ns = UINT64_MAX;
    } else {
        uint64_t now, delta;

        if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L) {
            errno = EINVAL;
            return -1;
        }
        now = now_ns();
        delta = (uint64_t)timeout->tv_sec * 1000000000ULL + (uint64_t)timeout->tv_nsec;
        deadline_ns = (UINT64_MAX - now < delta) ? UINT64_MAX : (now + delta);
    }

    return rustos_wl_display_dispatch_queue_until(display, queue, deadline_ns);
}

WL_EXPORT int
wl_display_dispatch_timeout(struct wl_display *display, const struct timespec *timeout)
{
    if (!display)
        return -1;
    return wl_display_dispatch_queue_timeout(display, &display->default_queue, timeout);
}

static void roundtrip_sync_done(void *data, struct wl_callback *callback, uint32_t serial)
{
    int *done = data;

    (void)serial;
    *done = 1;
    wl_callback_destroy(callback);
}

static const struct wl_callback_listener roundtrip_sync_listener = {
    roundtrip_sync_done
};

WL_EXPORT int
wl_display_roundtrip_queue(struct wl_display *display, struct wl_event_queue *queue)
{
    struct wl_display *display_wrapper;
    struct wl_callback *callback;
    int done = 0;
    int ret = 0;

    if (!display) {
        errno = EINVAL;
        return -1;
    }
    if (!queue)
        queue = &display->default_queue;

    display_wrapper = wl_proxy_create_wrapper(display);
    if (!display_wrapper)
        return -1;
    wl_proxy_set_queue((struct wl_proxy *)display_wrapper, queue);
    callback = wl_display_sync(display_wrapper);
    wl_proxy_wrapper_destroy(display_wrapper);
    if (!callback)
        return -1;

    wl_callback_add_listener(callback, &roundtrip_sync_listener, &done);

    while (!done && ret >= 0)
        ret = wl_display_dispatch_queue(display, queue);

    if (ret < 0 && !done)
        wl_callback_destroy(callback);

    return ret;
}

WL_EXPORT int
wl_display_roundtrip(struct wl_display *display)
{
    if (!display)
        return -1;
    return wl_display_roundtrip_queue(display, &display->default_queue);
}

WL_EXPORT int
wl_display_prepare_read_queue(struct wl_display *display, struct wl_event_queue *queue)
{
    int ret;

    if (!display) {
        errno = EINVAL;
        return -1;
    }
    if (!queue)
        queue = &display->default_queue;

    pthread_mutex_lock(&display->mutex);
    if (!wl_list_empty(&queue->event_list)) {
        errno = EAGAIN;
        ret = -1;
    } else {
        display->reader_count++;
        ret = 0;
    }
    pthread_mutex_unlock(&display->mutex);
    return ret;
}

WL_EXPORT int
wl_display_prepare_read(struct wl_display *display)
{
    if (!display)
        return -1;
    return wl_display_prepare_read_queue(display, &display->default_queue);
}

WL_EXPORT void
wl_display_cancel_read(struct wl_display *display)
{
    if (!display)
        return;

    pthread_mutex_lock(&display->mutex);
    if (display->reader_count > 0) {
        display->reader_count--;
        if (display->reader_count == 0)
            display_wake_waiters_locked(display);
    }
    pthread_mutex_unlock(&display->mutex);
}

WL_EXPORT int
wl_display_read_events(struct wl_display *display)
{
    uint32_t serial;
    int ret = 0;

    if (!display) {
        errno = EINVAL;
        return -1;
    }

    pthread_mutex_lock(&display->mutex);
    if (display->reader_count > 0)
        display->reader_count--;

    if (display->last_error) {
        if (display->reader_count == 0)
            display_wake_waiters_locked(display);
        errno = display->last_error;
        pthread_mutex_unlock(&display->mutex);
        return -1;
    }

    serial = display->read_serial;
    for (;;) {
        if (display->last_error) {
            errno = display->last_error;
            ret = -1;
            break;
        }
        if (display->read_serial != serial)
            break;
        if (display->reader_count == 0 && !display->reading) {
            ret = read_once_from_socket_locked(display, UINT64_MAX);
            if (ret > 0)
                ret = 0;
            break;
        }
        if (display->read_event)
            NtResetEvent(display->read_event, NULL);
        pthread_mutex_unlock(&display->mutex);
        if (display->read_event)
            NtWaitForSingleObject(display->read_event, FALSE, NULL);
        pthread_mutex_lock(&display->mutex);
    }

    pthread_mutex_unlock(&display->mutex);
    return ret;
}

WL_EXPORT void
wl_log_set_handler_client(wl_log_func_t handler)
{
    g_log_handler = handler;
}

WL_EXPORT void
wl_display_set_max_buffer_size(struct wl_display *display, size_t max_buffer_size)
{
    if (!display)
        return;
    pthread_mutex_lock(&display->mutex);
    display->max_buffer_size = max_buffer_size ? max_buffer_size : WL_DEFAULT_MAX_BUF;
    pthread_mutex_unlock(&display->mutex);
}
