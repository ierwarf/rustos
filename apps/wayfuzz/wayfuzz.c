/* Multi-client Wayland compositor + malformed wire + virtio-gpu/virgl
 * EXECBUFFER + sync_file perffuzz harness.
 *
 * Exercises the exact paths missing from generic Linux syscall fuzzing:
 *   - uiserver Wayland socket accept, wl_registry, wl_compositor, wl_shm,
 *     wl_shm_pool (memfd + SCM_RIGHTS), wl_buffer, wl_surface commit/damage/
 *     frame callbacks, xdg_wm_base/xdg_surface/xdg_toplevel resize/title/
 *     minimize/maximize, wp_viewporter crop/scale, and abrupt disconnects;
 *   - malformed Wayland wire frames (invalid ids, bad opcodes, bogus lengths,
 *     overflow damage rects, fd bursts) to verify per-client isolation;
 *   - /dev/dri/renderD128 real virgl 3D commands (CREATE_OBJECT,
 *     SET_FRAMEBUFFER_STATE, CLEAR, TRANSFER_FROM_HOST, WAIT, PRIME export,
 *     SYNC_IOC_MERGE, SYNC_IOC_FILE_INFO) under concurrency.
 *
 * Emits `wayfuzz-slow` and `wayfuzz-summary` lines over debugcon (0x52550001).
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../common/rustos_debug.h"

#define RENDER_NODE "/dev/dri/renderD128"
#define DRM_IOCTL_BASE 'd'
#define DRM_COMMAND_BASE 0x40
#define DRM_IOWR(nr, type) _IOWR(DRM_IOCTL_BASE, nr, type)
#define DRM_IOW(nr, type) _IOW(DRM_IOCTL_BASE, nr, type)

struct drm_gem_close_req { uint32_t handle, pad; };
struct drm_prime_req { uint32_t handle, flags; int32_t fd; };
struct virtgpu_map { uint64_t offset; uint32_t handle, pad; };
struct virtgpu_execbuffer {
    uint32_t flags, size;
    uint64_t command, bo_handles;
    uint32_t num_bo_handles;
    int32_t fence_fd;
    uint32_t ring_idx, syncobj_stride, num_in_syncobjs, num_out_syncobjs;
    uint64_t in_syncobjs, out_syncobjs;
};
struct virtgpu_resource_create {
    uint32_t target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags;
    uint32_t bo_handle, res_handle, size, stride;
};
struct virtgpu_box { uint32_t x, y, z, w, h, d; };
struct virtgpu_transfer {
    uint32_t bo_handle;
    struct virtgpu_box box;
    uint32_t level, offset, stride, layer_stride;
};
struct virtgpu_wait { uint32_t handle, flags; };
struct virtgpu_context_set_param { uint64_t param, value; };
struct virtgpu_context_init { uint32_t num_params, pad; uint64_t ctx_set_params; };
struct sync_fence_info {
    char obj_name[32], driver_name[32];
    int32_t status;
    uint32_t flags;
    uint64_t timestamp_ns;
};
struct sync_file_info {
    char name[32];
    int32_t status;
    uint32_t flags, num_fences, pad;
    uint64_t sync_fence_info;
};
struct sync_merge_data {
    char name[32];
    int32_t fd2, fence;
    uint32_t flags, pad;
};

#define IOCTL_GEM_CLOSE DRM_IOW(0x09, struct drm_gem_close_req)
#define IOCTL_PRIME_H2F DRM_IOWR(0x2d, struct drm_prime_req)
#define IOCTL_MAP DRM_IOWR(DRM_COMMAND_BASE + 0x01, struct virtgpu_map)
#define IOCTL_EXECBUFFER DRM_IOWR(DRM_COMMAND_BASE + 0x02, struct virtgpu_execbuffer)
#define IOCTL_RESOURCE_CREATE DRM_IOWR(DRM_COMMAND_BASE + 0x04, struct virtgpu_resource_create)
#define IOCTL_TRANSFER_FROM_HOST DRM_IOWR(DRM_COMMAND_BASE + 0x06, struct virtgpu_transfer)
#define IOCTL_WAIT DRM_IOWR(DRM_COMMAND_BASE + 0x08, struct virtgpu_wait)
#define IOCTL_CONTEXT_INIT DRM_IOWR(DRM_COMMAND_BASE + 0x0b, struct virtgpu_context_init)
#define IOCTL_SYNC_MERGE _IOWR('>', 3, struct sync_merge_data)
#define IOCTL_SYNC_FILE_INFO _IOWR('>', 4, struct sync_file_info)

#define VIRGL_CMD0(cmd, obj, len) ((cmd) | ((obj) << 8) | ((len) << 16))
#define VIRGL_CCMD_CREATE_OBJECT 1U
#define VIRGL_CCMD_SET_FRAMEBUFFER_STATE 5U
#define VIRGL_CCMD_CLEAR 7U
#define VIRGL_OBJECT_SURFACE 8U
#define VIRGL_FORMAT_B8G8R8A8_UNORM 1U
#define VIRGL_BIND_RENDER_TARGET (1U << 1)
#define VIRGL_BIND_SAMPLER_VIEW (1U << 3)
#define PIPE_TEXTURE_2D 2U
#define PIPE_CLEAR_COLOR0 (1U << 2)
#define EXECBUF_FENCE_FD_OUT 2U

static uint64_t g_tsc_per_us = 2400;

static void say(const char *fmt, ...) {
    char line[256];
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(line, sizeof(line) - 2, fmt, args);
    va_end(args);
    if (n <= 0) return;
    if ((size_t)n > sizeof(line) - 2) n = (int)sizeof(line) - 2;
    line[n++] = '\n';
    line[n] = '\0';
    (void)rustos_debug_write(line, (size_t)n);
}

static inline uint64_t rdtsc_now(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void calibrate_tsc(void) {
    uint64_t t0 = mono_ns();
    uint64_t c0 = rdtsc_now();
    struct timespec req = { 0, 10000000L };
    nanosleep(&req, NULL);
    uint64_t c1 = rdtsc_now();
    uint64_t t1 = mono_ns();
    if (t1 > t0 && c1 > c0) {
        uint64_t us = (t1 - t0) / 1000ULL;
        if (us > 0) g_tsc_per_us = (c1 - c0) / us;
    }
    if (g_tsc_per_us == 0) g_tsc_per_us = 2400;
}

static uint64_t xorshift(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

enum {
    OP_WL_CONNECT = 0,
    OP_WL_SHM_SETUP,
    OP_WL_COMMIT,
    OP_WL_RESIZE,
    OP_WL_STATE,
    OP_WL_DATADEV,
    OP_WL_SEAT,
    OP_WL_SUBSURF,
    OP_WL_DND,
    OP_WL_BUF_EARLY,
    OP_WL_MULTI_FOCUS,
    OP_WL_BAD_WIRE,
    OP_GPU_CTX,
    OP_GPU_RES_CREATE,
    OP_GPU_EXEC_CLEAR,
    OP_GPU_TRANSFER,
    OP_GPU_SYNC,
    OP_GPU_PRIME,
    OP_COUNT
};

static const char *const OP_NAMES[OP_COUNT] = {
    "wl_connect", "wl_shm_setup", "wl_commit", "wl_resize", "wl_state",
    "wl_datadev", "wl_seat", "wl_subsurf", "wl_dnd", "wl_buf_early", "wl_multi_focus",
    "wl_bad_wire",
    "gpu_ctx", "gpu_res_create", "gpu_exec_clear", "gpu_transfer", "gpu_sync", "gpu_prime"
};

struct op_stat {
    uint64_t count, errs, sum_us, max_us;
};

static struct op_stat g_stats[OP_COUNT];

static void record_op(int op, uint64_t c0, int err, int worker_id, uint64_t slow_thresh_us) {
    uint64_t c1 = rdtsc_now();
    uint64_t us = (c1 > c0) ? (c1 - c0) / g_tsc_per_us : 0;
    g_stats[op].count++;
    if (err) g_stats[op].errs++;
    g_stats[op].sum_us += us;
    if (us > g_stats[op].max_us) {
        if (us >= slow_thresh_us && g_stats[op].max_us < us) {
            say("wayfuzz-slow w=%d op=%s us=%llu err=%d",
                worker_id, OP_NAMES[op], (unsigned long long)us, err);
        }
        g_stats[op].max_us = us;
    }
}

static void emit_summary(int worker_id, const char *role) {
    for (int i = 0; i < OP_COUNT; i++) {
        if (g_stats[i].count == 0) continue;
        uint64_t avg = g_stats[i].sum_us / g_stats[i].count;
        say("wayfuzz-summary w=%d role=%s op=%s n=%llu err=%llu avg_us=%llu max_us=%llu",
            worker_id, role, OP_NAMES[i],
            (unsigned long long)g_stats[i].count,
            (unsigned long long)g_stats[i].errs,
            (unsigned long long)avg,
            (unsigned long long)g_stats[i].max_us);
    }
}

/* Wayland wire helpers */
static int wl_send_msg(int fd, const void *buf, size_t len, int pass_fd) {
    struct msghdr msg;
    struct iovec iov;
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = (void *)buf;
    iov.iov_len = len;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    if (pass_fd >= 0) {
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET;
        cm->cmsg_type = SCM_RIGHTS;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cm), &pass_fd, sizeof(int));
    }
    return sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)len ? 0 : -1;
}

static size_t wl_put_u32(uint32_t *out, size_t idx, uint32_t v) { out[idx] = v; return idx + 1; }
static size_t wl_put_str(uint32_t *out, size_t idx, const char *s) {
    uint32_t len = (uint32_t)strlen(s) + 1;
    out[idx++] = len;
    uint32_t words = (len + 3U) / 4U;
    memset(&out[idx], 0, words * 4U);
    memcpy(&out[idx], s, len);
    return idx + words;
}
static size_t wl_hdr(uint32_t *out, uint32_t id, uint32_t op, uint32_t words) {
    out[0] = id;
    out[1] = (words * 4U << 16) | (op & 0xffffU);
    return 2;
}

struct wl_globals {
    uint32_t compositor_name, compositor_ver;
    uint32_t shm_name, shm_ver;
    uint32_t xdg_name, xdg_ver;
    uint32_t viewporter_name, viewporter_ver;
    uint32_t seat_name, seat_ver;
    uint32_t data_dev_mgr_name, data_dev_mgr_ver;
    uint32_t subcomp_name, subcomp_ver;
    uint32_t deco_name, deco_ver;
    uint32_t output_name, output_ver;
};

static int wl_connect(void) {
    const char *rdir = getenv("XDG_RUNTIME_DIR");
    const char *disp = getenv("WAYLAND_DISPLAY");
    if (!rdir || !rdir[0]) rdir = "/run/user/1000";
    if (!disp || !disp[0]) disp = "wayland-0";
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    int n = snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/%s", rdir, disp);
    if (n <= 0 || (size_t)n >= sizeof(addr.sun_path)) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int wl_drain_events(int fd, uint32_t reg_id, uint32_t xdg_id, uint32_t xsurf_id, struct wl_globals *g, int *configured, int wait_ms) {
    uint8_t buf[4096];
    int got_any = 0;
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    if (wait_ms > 0 && poll(&pfd, 1, wait_ms) <= 0) return 0;
    for (int iter = 0; iter < 8; iter++) {
        ssize_t got = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (got < 8) break;
        got_any = 1;
        size_t off = 0;
        while (off + 8 <= (size_t)got) {
            uint32_t id, hdr;
            memcpy(&id, buf + off, 4);
            memcpy(&hdr, buf + off + 4, 4);
            uint32_t sz = hdr >> 16;
            uint32_t op = hdr & 0xffffU;
            if (sz < 8 || off + sz > (size_t)got) break;
            if (g && id == reg_id && op == 0 && sz >= 20) {
                uint32_t name, slen, ver;
                memcpy(&name, buf + off + 8, 4);
                memcpy(&slen, buf + off + 12, 4);
                if (slen > 0 && slen < 128 && off + 16 + ((slen + 3U) & ~3U) + 4 <= off + sz) {
                    const char *iface = (const char *)(buf + off + 16);
                    memcpy(&ver, buf + off + 16 + ((slen + 3U) & ~3U), 4);
                    if (strcmp(iface, "wl_compositor") == 0) { g->compositor_name = name; g->compositor_ver = ver; }
                    else if (strcmp(iface, "wl_shm") == 0) { g->shm_name = name; g->shm_ver = ver; }
                    else if (strcmp(iface, "xdg_wm_base") == 0) { g->xdg_name = name; g->xdg_ver = ver; }
                    else if (strcmp(iface, "wp_viewporter") == 0) { g->viewporter_name = name; g->viewporter_ver = ver; }
                    else if (strcmp(iface, "wl_seat") == 0) { g->seat_name = name; g->seat_ver = ver; }
                    else if (strcmp(iface, "wl_data_device_manager") == 0) { g->data_dev_mgr_name = name; g->data_dev_mgr_ver = ver; }
                    else if (strcmp(iface, "wl_subcompositor") == 0) { g->subcomp_name = name; g->subcomp_ver = ver; }
                    else if (strcmp(iface, "zxdg_decoration_manager_v1") == 0) { g->deco_name = name; g->deco_ver = ver; }
                    else if (strcmp(iface, "wl_output") == 0) { g->output_name = name; g->output_ver = ver; }
                }
            } else if (xdg_id && id == xdg_id && op == 0 && sz >= 12) {
                /* xdg_wm_base.ping -> pong */
                uint32_t serial;
                memcpy(&serial, buf + off + 8, 4);
                uint32_t pong[3];
                wl_hdr(pong, xdg_id, 3, 3);
                pong[2] = serial;
                (void)wl_send_msg(fd, pong, sizeof(pong), -1);
            } else if (xsurf_id && id == xsurf_id && op == 0 && sz >= 12) {
                /* xdg_surface.configure -> ack_configure */
                uint32_t serial;
                memcpy(&serial, buf + off + 8, 4);
                uint32_t ack[3];
                wl_hdr(ack, id, 4, 3);
                ack[2] = serial;
                (void)wl_send_msg(fd, ack, sizeof(ack), -1);
                if (configured) *configured = 1;
            }
            off += sz;
        }
    }
    return got_any;
}

static void run_wayland_client(int worker_id, uint64_t deadline_ns, int bad_wire) {
    uint64_t seed = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)worker_id * 0xbf58476d1ce4e5b9ULL);
    while (mono_ns() < deadline_ns) {
        uint64_t c0 = rdtsc_now();
        int fd = wl_connect();
        record_op(OP_WL_CONNECT, c0, fd < 0, worker_id, 5000);
        if (fd < 0) {
            struct timespec req = { 0, 50000000L };
            nanosleep(&req, NULL);
            continue;
        }
        uint32_t next_id = 2;
        uint32_t reg_id = next_id++;
        uint32_t sync_id = next_id++;
        uint32_t m[64];
        size_t w;
        /* wl_display.get_registry (op=1), wl_display.sync (op=0) */
        w = wl_hdr(m, 1, 1, 3); m[w++] = reg_id;
        (void)wl_send_msg(fd, m, w * 4, -1);
        w = wl_hdr(m, 1, 0, 3); m[w++] = sync_id;
        (void)wl_send_msg(fd, m, w * 4, -1);

        struct wl_globals g;
        memset(&g, 0, sizeof(g));
        wl_drain_events(fd, reg_id, 0, 0, &g, NULL, 100);

        if (bad_wire) {
            /* Deliberately send invalid opcodes, bad object ids, huge/negative damage,
             * truncated messages, and SCM_RIGHTS memfd bursts to exercise parser bounds. */
            for (int i = 0; i < 64 && mono_ns() < deadline_ns; i++) {
                uint64_t b0 = rdtsc_now();
                uint64_t r = xorshift(&seed);
                uint32_t pkt[8];
                pkt[0] = (r & 3) == 0 ? 1 : (uint32_t)(r % 1024);
                uint32_t words = 2 + (uint32_t)(r % 5);
                pkt[1] = (words * 4U << 16) | ((uint32_t)(r >> 16) & 0x1fU);
                for (uint32_t k = 2; k < words; k++) pkt[k] = (uint32_t)xorshift(&seed);
                int attach_fd = -1;
                if ((i & 7) == 3) {
                    attach_fd = memfd_create("wayfuzz-badfd", MFD_CLOEXEC);
                    if (attach_fd >= 0) (void)ftruncate(attach_fd, (off_t)(4096U * (1U + (r & 3U))));
                }
                int rc = wl_send_msg(fd, pkt, words * 4U, attach_fd);
                if (attach_fd >= 0) close(attach_fd);
                record_op(OP_WL_BAD_WIRE, b0, rc != 0, worker_id, 2000);
                if (rc != 0) break;
                if ((i & 7) == 0) wl_drain_events(fd, reg_id, 0, 0, NULL, NULL, 2);
            }
            if (g.compositor_name && g.viewporter_name) {
                /* Exercise wp_viewport edge/negative coords (BadValue) right before disconnect. */
                uint32_t bc = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.compositor_name);
                w = wl_put_str(m, w, "wl_compositor");
                w = wl_put_u32(m, w, g.compositor_ver < 4 ? g.compositor_ver : 4);
                w = wl_put_u32(m, w, bc);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bvp = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.viewporter_name);
                w = wl_put_str(m, w, "wp_viewporter");
                w = wl_put_u32(m, w, 1);
                w = wl_put_u32(m, w, bvp);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bsurf = next_id++;
                w = wl_hdr(m, bc, 0, 3); m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                uint32_t bobj = next_id++;
                w = wl_hdr(m, bvp, 1, 4); m[w++] = bobj; m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                /* Negative/overflow source rect and invalid destination size. */
                w = wl_hdr(m, bobj, 1, 6);
                m[w++] = (uint32_t)(-256); m[w++] = 0; m[w++] = 0x7fffffffU; m[w++] = (uint32_t)(-256);
                (void)wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, bobj, 2, 4);
                m[w++] = (uint32_t)(-1); m[w++] = 0;
                (void)wl_send_msg(fd, m, w * 4, -1);
            }
            close(fd);
            continue;
        }

        if (!g.compositor_name || !g.shm_name || !g.xdg_name) {
            close(fd);
            struct timespec req = { 0, 20000000L };
            nanosleep(&req, NULL);
            continue;
        }

        uint64_t s0 = rdtsc_now();
        uint32_t comp_id = next_id++;
        w = wl_hdr(m, reg_id, 0, 2);
        w = wl_put_u32(m, w, g.compositor_name);
        w = wl_put_str(m, w, "wl_compositor");
        w = wl_put_u32(m, w, g.compositor_ver < 4 ? g.compositor_ver : 4);
        w = wl_put_u32(m, w, comp_id);
        m[1] = ((uint32_t)w * 4U << 16) | 0;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t shm_id = next_id++;
        w = wl_hdr(m, reg_id, 0, 2);
        w = wl_put_u32(m, w, g.shm_name);
        w = wl_put_str(m, w, "wl_shm");
        w = wl_put_u32(m, w, 1);
        w = wl_put_u32(m, w, shm_id);
        m[1] = ((uint32_t)w * 4U << 16) | 0;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t xdg_id = next_id++;
        w = wl_hdr(m, reg_id, 0, 2);
        w = wl_put_u32(m, w, g.xdg_name);
        w = wl_put_str(m, w, "xdg_wm_base");
        w = wl_put_u32(m, w, g.xdg_ver < 2 ? g.xdg_ver : 2);
        w = wl_put_u32(m, w, xdg_id);
        m[1] = ((uint32_t)w * 4U << 16) | 0;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t vp_id = 0;
        if (g.viewporter_name) {
            vp_id = next_id++;
            w = wl_hdr(m, reg_id, 0, 2);
            w = wl_put_u32(m, w, g.viewporter_name);
            w = wl_put_str(m, w, "wp_viewporter");
            w = wl_put_u32(m, w, 1);
            w = wl_put_u32(m, w, vp_id);
            m[1] = ((uint32_t)w * 4U << 16) | 0;
            (void)wl_send_msg(fd, m, w * 4, -1);
        }

        uint32_t seat_id = 0, ptr_id = 0, kbd_id = 0;
        if (g.seat_name) {
            uint64_t seat0 = rdtsc_now();
            seat_id = next_id++;
            w = wl_hdr(m, reg_id, 0, 2);
            w = wl_put_u32(m, w, g.seat_name);
            w = wl_put_str(m, w, "wl_seat");
            w = wl_put_u32(m, w, g.seat_ver < 7 ? g.seat_ver : 7);
            w = wl_put_u32(m, w, seat_id);
            m[1] = ((uint32_t)w * 4U << 16) | 0;
            int serr = wl_send_msg(fd, m, w * 4, -1);
            ptr_id = next_id++;
            w = wl_hdr(m, seat_id, 0, 3); m[w++] = ptr_id; /* wl_seat.get_pointer */
            serr |= wl_send_msg(fd, m, w * 4, -1);
            kbd_id = next_id++;
            w = wl_hdr(m, seat_id, 1, 3); m[w++] = kbd_id; /* wl_seat.get_keyboard */
            serr |= wl_send_msg(fd, m, w * 4, -1);
            record_op(OP_WL_SEAT, seat0, serr, worker_id, 5000);
        }

        uint32_t ddm_id = 0, ddev_id = 0;
        if (g.data_dev_mgr_name && seat_id) {
            uint64_t d0 = rdtsc_now();
            ddm_id = next_id++;
            w = wl_hdr(m, reg_id, 0, 2);
            w = wl_put_u32(m, w, g.data_dev_mgr_name);
            w = wl_put_str(m, w, "wl_data_device_manager");
            w = wl_put_u32(m, w, g.data_dev_mgr_ver < 3 ? g.data_dev_mgr_ver : 3);
            w = wl_put_u32(m, w, ddm_id);
            m[1] = ((uint32_t)w * 4U << 16) | 0;
            int derr = wl_send_msg(fd, m, w * 4, -1);
            ddev_id = next_id++;
            w = wl_hdr(m, ddm_id, 1, 4); m[w++] = ddev_id; m[w++] = seat_id; /* get_data_device */
            derr |= wl_send_msg(fd, m, w * 4, -1);
            record_op(OP_WL_DATADEV, d0, derr, worker_id, 5000);
        }

        uint32_t deco_mgr_id = 0;
        if (g.deco_name) {
            deco_mgr_id = next_id++;
            w = wl_hdr(m, reg_id, 0, 2);
            w = wl_put_u32(m, w, g.deco_name);
            w = wl_put_str(m, w, "zxdg_decoration_manager_v1");
            w = wl_put_u32(m, w, 1);
            w = wl_put_u32(m, w, deco_mgr_id);
            m[1] = ((uint32_t)w * 4U << 16) | 0;
            (void)wl_send_msg(fd, m, w * 4, -1);
        }

        uint32_t subcomp_id = 0;
        if (g.subcomp_name) {
            subcomp_id = next_id++;
            w = wl_hdr(m, reg_id, 0, 2);
            w = wl_put_u32(m, w, g.subcomp_name);
            w = wl_put_str(m, w, "wl_subcompositor");
            w = wl_put_u32(m, w, 1);
            w = wl_put_u32(m, w, subcomp_id);
            m[1] = ((uint32_t)w * 4U << 16) | 0;
            (void)wl_send_msg(fd, m, w * 4, -1);
        }

        uint32_t surf_id = next_id++;
        w = wl_hdr(m, comp_id, 0, 3); m[w++] = surf_id;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t xsurf_id = next_id++;
        w = wl_hdr(m, xdg_id, 2, 4); m[w++] = xsurf_id; m[w++] = surf_id;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t top_id = next_id++;
        w = wl_hdr(m, xsurf_id, 1, 3); m[w++] = top_id;
        (void)wl_send_msg(fd, m, w * 4, -1);

        uint32_t viewport_id = 0;
        if (vp_id) {
            viewport_id = next_id++;
            w = wl_hdr(m, vp_id, 1, 4); m[w++] = viewport_id; m[w++] = surf_id;
            (void)wl_send_msg(fd, m, w * 4, -1);
        }

        /* memfd-backed wl_shm_pool (256x256x4 x2 buffers = 512 KiB) */
        const uint32_t max_w = 256, max_h = 256;
        const uint32_t one_sz = max_w * max_h * 4U;
        const uint32_t pool_sz = one_sz * 2U;
        int mfd = memfd_create("wayfuzz-shm", MFD_CLOEXEC);
        int shm_err = 0;
        uint32_t *pixels = NULL;
        uint32_t pool_id = 0, buf_ids[2] = {0, 0};
        if (mfd < 0 || ftruncate(mfd, pool_sz) != 0) {
            shm_err = 1;
        } else {
            pixels = mmap(NULL, pool_sz, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
            if (pixels == MAP_FAILED) { pixels = NULL; shm_err = 1; }
        }
        if (!shm_err) {
            pool_id = next_id++;
            w = wl_hdr(m, shm_id, 0, 4); m[w++] = pool_id; m[w++] = pool_sz;
            shm_err = wl_send_msg(fd, m, w * 4, mfd);
            close(mfd);
            mfd = -1;
            for (int b = 0; b < 2 && !shm_err; b++) {
                buf_ids[b] = next_id++;
                w = wl_hdr(m, pool_id, 0, 8);
                m[w++] = buf_ids[b];
                m[w++] = (uint32_t)b * one_sz;
                m[w++] = 128; m[w++] = 128; m[w++] = 128 * 4U;
                m[w++] = 0; /* WL_SHM_FORMAT_ARGB8888 */
                shm_err = wl_send_msg(fd, m, w * 4, -1);
            }
        }
        if (mfd >= 0) close(mfd);
        record_op(OP_WL_SHM_SETUP, s0, shm_err, worker_id, 10000);
        if (shm_err) {
            if (pixels) munmap(pixels, pool_sz);
            if (g.compositor_name && g.viewporter_name) {
                /* Exercise wp_viewport edge/negative coords (BadValue) right before disconnect. */
                uint32_t bc = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.compositor_name);
                w = wl_put_str(m, w, "wl_compositor");
                w = wl_put_u32(m, w, g.compositor_ver < 4 ? g.compositor_ver : 4);
                w = wl_put_u32(m, w, bc);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bvp = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.viewporter_name);
                w = wl_put_str(m, w, "wp_viewporter");
                w = wl_put_u32(m, w, 1);
                w = wl_put_u32(m, w, bvp);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bsurf = next_id++;
                w = wl_hdr(m, bc, 0, 3); m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                uint32_t bobj = next_id++;
                w = wl_hdr(m, bvp, 1, 4); m[w++] = bobj; m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                /* Negative/overflow source rect and invalid destination size. */
                w = wl_hdr(m, bobj, 1, 6);
                m[w++] = (uint32_t)(-256); m[w++] = 0; m[w++] = 0x7fffffffU; m[w++] = (uint32_t)(-256);
                (void)wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, bobj, 2, 4);
                m[w++] = (uint32_t)(-1); m[w++] = 0;
                (void)wl_send_msg(fd, m, w * 4, -1);
            }
            close(fd);
            continue;
        }

        /* Initial commit to receive xdg_surface.configure */
        w = wl_hdr(m, surf_id, 6, 2);
        (void)wl_send_msg(fd, m, w * 4, -1);
        int configured = 0;
        for (int tries = 0; tries < 20 && !configured && mono_ns() < deadline_ns; tries++) {
            wl_drain_events(fd, reg_id, xdg_id, xsurf_id, NULL, &configured, 25);
        }
        if (!configured) {
            munmap(pixels, pool_sz);
            if (g.compositor_name && g.viewporter_name) {
                /* Exercise wp_viewport edge/negative coords (BadValue) right before disconnect. */
                uint32_t bc = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.compositor_name);
                w = wl_put_str(m, w, "wl_compositor");
                w = wl_put_u32(m, w, g.compositor_ver < 4 ? g.compositor_ver : 4);
                w = wl_put_u32(m, w, bc);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bvp = next_id++;
                w = wl_hdr(m, reg_id, 0, 2);
                w = wl_put_u32(m, w, g.viewporter_name);
                w = wl_put_str(m, w, "wp_viewporter");
                w = wl_put_u32(m, w, 1);
                w = wl_put_u32(m, w, bvp);
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                (void)wl_send_msg(fd, m, w * 4, -1);

                uint32_t bsurf = next_id++;
                w = wl_hdr(m, bc, 0, 3); m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                uint32_t bobj = next_id++;
                w = wl_hdr(m, bvp, 1, 4); m[w++] = bobj; m[w++] = bsurf;
                (void)wl_send_msg(fd, m, w * 4, -1);
                /* Negative/overflow source rect and invalid destination size. */
                w = wl_hdr(m, bobj, 1, 6);
                m[w++] = (uint32_t)(-256); m[w++] = 0; m[w++] = 0x7fffffffU; m[w++] = (uint32_t)(-256);
                (void)wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, bobj, 2, 4);
                m[w++] = (uint32_t)(-1); m[w++] = 0;
                (void)wl_send_msg(fd, m, w * 4, -1);
            }
            close(fd);
            continue;
        }

        int frames = 60 + (int)(xorshift(&seed) % 120);
        for (int f = 0; f < frames && mono_ns() < deadline_ns; f++) {
            uint64_t r = xorshift(&seed);
            int bi = f & 1;
            uint32_t col = 0xff000000U | (uint32_t)(r & 0x00ffffffU);
            uint32_t *base = pixels + (size_t)bi * (one_sz / 4U);
            for (size_t p = 0; p < 128 * 16; p++) base[p] = col;

            uint64_t k0 = rdtsc_now();
            w = wl_hdr(m, surf_id, 1, 5); /* attach */
            m[w++] = buf_ids[bi]; m[w++] = 0; m[w++] = 0;
            int err = wl_send_msg(fd, m, w * 4, -1);
            if (!err) {
                w = wl_hdr(m, surf_id, 2, 6); /* damage */
                m[w++] = (uint32_t)(r % 64);
                m[w++] = (uint32_t)((r >> 8) % 64);
                m[w++] = 64;
                m[w++] = 64;
                err = wl_send_msg(fd, m, w * 4, -1);
            }
            if (!err && (f & 3) == 0 && viewport_id) {
                uint64_t v0 = rdtsc_now();
                w = wl_hdr(m, viewport_id, 2, 4); /* set_destination */
                m[w++] = 96 + (uint32_t)(r % 160);
                m[w++] = 96 + (uint32_t)((r >> 8) % 160);
                int verr = wl_send_msg(fd, m, w * 4, -1);
                if (!verr && (f & 7) == 0) {
                    /* wp_viewport.set_source (op=1) in wl_fixed (24.8) */
                    w = wl_hdr(m, viewport_id, 1, 6);
                    m[w++] = 0; m[w++] = 0;
                    m[w++] = (64U + (uint32_t)(r % 64U)) << 8;
                    m[w++] = (64U + (uint32_t)((r >> 8) % 64U)) << 8;
                    verr = wl_send_msg(fd, m, w * 4, -1);
                }
                record_op(OP_WL_RESIZE, v0, verr, worker_id, 5000);
            }
            if (!err && (f & 7) == 1) {
                /* xdg_toplevel state machine: title, min/max size, max/full/min, region */
                uint64_t st0 = rdtsc_now();
                int st_err = 0;
                uint32_t act = (uint32_t)((r >> 16) % 7U);
                if (act == 0) {
                    w = wl_hdr(m, top_id, 2, 2); /* set_title */
                    w = wl_put_str(m, w, (r & 1) ? "wayfuzz-title" : "wf");
                    m[1] = ((uint32_t)w * 4U << 16) | 2;
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                } else if (act == 1) {
                    w = wl_hdr(m, top_id, 8, 4); /* set_min_size */
                    m[w++] = 32U + (uint32_t)(r % 128U);
                    m[w++] = 32U + (uint32_t)((r >> 8) % 128U);
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, top_id, 7, 4); /* set_max_size */
                    m[w++] = 160U + (uint32_t)(r % 256U);
                    m[w++] = 160U + (uint32_t)((r >> 8) % 256U);
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                } else if (act == 2) {
                    w = wl_hdr(m, top_id, (r & 1) ? 9 : 10, 2); /* set/unset_maximized */
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                } else if (act == 3) {
                    w = wl_hdr(m, top_id, (r & 1) ? 11 : 12, (r & 1) ? 3 : 2); /* fullscreen */
                    if (r & 1) m[w++] = 0;
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                } else if (act == 4) {
                    w = wl_hdr(m, top_id, 13, 2); /* set_minimized */
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                } else if (act == 5) {
                    uint32_t reg = next_id++;
                    w = wl_hdr(m, comp_id, 1, 3); m[w++] = reg; /* create_region */
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, reg, 1, 6); /* region.add */
                    m[w++] = 0; m[w++] = 0; m[w++] = 128; m[w++] = 128;
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, surf_id, 4, 3); m[w++] = reg; /* set_opaque_region */
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, reg, 0, 2); /* region.destroy */
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                } else if (deco_mgr_id) {
                    uint32_t deco = next_id++;
                    w = wl_hdr(m, deco_mgr_id, 1, 4); /* get_toplevel_decoration */
                    m[w++] = deco; m[w++] = top_id;
                    st_err = wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, deco, 1, 3); m[w++] = (r & 1) ? 1 : 2; /* set_mode */
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                    w = wl_hdr(m, deco, 0, 2); /* destroy */
                    st_err |= wl_send_msg(fd, m, w * 4, -1);
                }
                record_op(OP_WL_STATE, st0, st_err, worker_id, 5000);
            }
            if (!err && (f & 15) == 5 && ddm_id && ddev_id) {
                /* Clipboard data_source -> offer -> set_selection -> destroy race */
                uint64_t dd0 = rdtsc_now();
                uint32_t src_id = next_id++;
                w = wl_hdr(m, ddm_id, 0, 3); m[w++] = src_id;
                int derr = wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, src_id, 0, 2);
                w = wl_put_str(m, w, "text/plain");
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                derr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, ddev_id, 1, 4); /* set_selection(source, serial) */
                m[w++] = src_id; m[w++] = (uint32_t)f;
                derr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, src_id, 1, 2); /* wl_data_source.destroy */
                derr |= wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_DATADEV, dd0, derr, worker_id, 5000);
            }
            if (!err && (f & 31) == 12 && ptr_id) {
                /* Pointer set_cursor with bogus serial + self-surface role check */
                uint64_t p0 = rdtsc_now();
                w = wl_hdr(m, ptr_id, 0, 6);
                m[w++] = (uint32_t)f; m[w++] = 0; m[w++] = 0; m[w++] = 0;
                int perr = wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_SEAT, p0, perr, worker_id, 5000);
            }
            if (!err && (f & 15) == 3 && subcomp_id) {
                /* wl_subcompositor subsurface create, extreme clamp pos, restack, sync/desync, teardown. */
                uint64_t sb0 = rdtsc_now();
                uint32_t csurf = next_id++;
                w = wl_hdr(m, comp_id, 0, 3); m[w++] = csurf;
                int sberr = wl_send_msg(fd, m, w * 4, -1);
                uint32_t sub = next_id++;
                w = wl_hdr(m, subcomp_id, 1, 5); /* get_subsurface */
                m[w++] = sub; m[w++] = csurf; m[w++] = surf_id;
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, sub, 1, 4); /* set_position */
                m[w++] = (r & 1) ? (uint32_t)(-100000) : (uint32_t)(r % 128U);
                m[w++] = (r & 2) ? 100000U : (uint32_t)((r >> 8) % 128U);
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, sub, (r & 4) ? 2 : 3, 3); /* place_above / place_below */
                m[w++] = surf_id;
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, sub, (r & 8) ? 4 : 5, 2); /* set_sync / set_desync */
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, csurf, 1, 5); m[w++] = buf_ids[bi]; m[w++] = 0; m[w++] = 0;
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, csurf, 6, 2); /* commit child */
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, sub, 0, 2); /* wl_subsurface.destroy */
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, csurf, 0, 2); /* wl_surface.destroy */
                sberr |= wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_SUBSURF, sb0, sberr, worker_id, 5000);
            }
            if (!err && (f & 31) == 19 && ddm_id && ddev_id) {
                /* DnD start_drag with bogus serial + immediate source destroy. */
                uint64_t dg0 = rdtsc_now();
                uint32_t dsrc = next_id++;
                w = wl_hdr(m, ddm_id, 0, 3); m[w++] = dsrc;
                int dgerr = wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, dsrc, 0, 2);
                w = wl_put_str(m, w, "text/uri-list");
                m[1] = ((uint32_t)w * 4U << 16) | 0;
                dgerr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, ddev_id, 0, 6); /* start_drag(source, origin, icon=0, serial) */
                m[w++] = dsrc; m[w++] = surf_id; m[w++] = 0; m[w++] = (uint32_t)(f ^ 0x55aaU);
                dgerr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, dsrc, 1, 2); /* wl_data_source.destroy */
                dgerr |= wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_DND, dg0, dgerr, worker_id, 5000);
            }
            if (!err && (f & 15) == 9) {
                /* wl_buffer destroy-before-release after attach + commit. */
                uint64_t bf0 = rdtsc_now();
                uint32_t tmp_buf = next_id++;
                w = wl_hdr(m, pool_id, 0, 8);
                m[w++] = tmp_buf; m[w++] = 0;
                m[w++] = 64; m[w++] = 64; m[w++] = 64 * 4U; m[w++] = 0;
                int bferr = wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, surf_id, 1, 5); m[w++] = tmp_buf; m[w++] = 0; m[w++] = 0;
                bferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, surf_id, 6, 2);
                bferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, tmp_buf, 0, 2); /* wl_buffer.destroy before release */
                bferr |= wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_BUF_EARLY, bf0, bferr, worker_id, 5000);
            }
            if (!err && (f & 31) == 25) {
                /* Multi-surface focus-switch and rapid xdg teardown race. */
                uint64_t mf0 = rdtsc_now();
                uint32_t s2 = next_id++, xs2 = next_id++, t2 = next_id++;
                w = wl_hdr(m, comp_id, 0, 3); m[w++] = s2;
                int mferr = wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, xdg_id, 2, 4); m[w++] = xs2; m[w++] = s2;
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, xs2, 1, 3); m[w++] = t2;
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, s2, 6, 2);
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, t2, (r & 1) ? 9 : 13, 2); /* set_maximized / set_minimized */
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, t2, 0, 2); /* xdg_toplevel.destroy */
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, xs2, 0, 2); /* xdg_surface.destroy */
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                w = wl_hdr(m, s2, 0, 2); /* wl_surface.destroy */
                mferr |= wl_send_msg(fd, m, w * 4, -1);
                record_op(OP_WL_MULTI_FOCUS, mf0, mferr, worker_id, 5000);
            }
            if (!err && (f & 1) == 0) {
                uint32_t cb_id = next_id++;
                w = wl_hdr(m, surf_id, 3, 3); m[w++] = cb_id;
                (void)wl_send_msg(fd, m, w * 4, -1);
                if (cb_id > 0x00100000U) break;
            }
            if (!err) {
                w = wl_hdr(m, surf_id, 6, 2); /* commit */
                err = wl_send_msg(fd, m, w * 4, -1);
            }
            record_op(OP_WL_COMMIT, k0, err, worker_id, 5000);
            if (err) break;
            if ((f & 7) == 7) wl_drain_events(fd, reg_id, xdg_id, xsurf_id, NULL, &configured, 1);
        }
        munmap(pixels, pool_sz);
        close(fd); /* exercise abrupt disconnect teardown in uiserver */
    }
}

static void run_gpu_virgl_worker(int worker_id, uint64_t deadline_ns) {
    uint64_t seed = 0xd6e8feb86659fd93ULL ^ (uint64_t)worker_id;
    while (mono_ns() < deadline_ns) {
        int fd = open(RENDER_NODE, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            struct timespec req = { 0, 50000000L };
            nanosleep(&req, NULL);
            continue;
        }
        uint64_t c0 = rdtsc_now();
        struct virtgpu_context_set_param cp = { .param = 1, .value = 2 }; /* VIRGL2 */
        struct virtgpu_context_init ci = { .num_params = 1, .pad = 0, .ctx_set_params = (uint64_t)&cp };
        int rc = ioctl(fd, IOCTL_CONTEXT_INIT, &ci);
        if (rc != 0) {
            cp.value = 1; /* fallback VIRGL */
            rc = ioctl(fd, IOCTL_CONTEXT_INIT, &ci);
        }
        record_op(OP_GPU_CTX, c0, rc != 0, worker_id, 20000);
        if (rc != 0) {
            static int logged_ctx_err = 0;
            if (!logged_ctx_err) {
                logged_ctx_err = 1;
                say("wayfuzz: gpu_ctx unavailable errno=%d (needs virtio-gpu mode)", errno);
            }
            close(fd);
            struct timespec req = { 0, 100000000L };
            nanosleep(&req, NULL);
            continue;
        }

        for (int iter = 0; iter < 32 && mono_ns() < deadline_ns; iter++) {
            uint64_t r = xorshift(&seed);
            uint32_t dim = (r & 1) ? 64U : 128U;
            struct virtgpu_resource_create res;
            memset(&res, 0, sizeof(res));
            res.target = PIPE_TEXTURE_2D;
            res.format = VIRGL_FORMAT_B8G8R8A8_UNORM;
            res.bind = VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW;
            res.width = dim; res.height = dim; res.depth = 1; res.array_size = 1;
            res.size = dim * dim * 4U; res.stride = dim * 4U;
            uint64_t r0 = rdtsc_now();
            rc = ioctl(fd, IOCTL_RESOURCE_CREATE, &res);
            record_op(OP_GPU_RES_CREATE, r0, rc != 0, worker_id, 20000);
            if (rc != 0 || res.bo_handle == 0 || res.res_handle == 0) continue;

            uint32_t surf_handle = 1 + (uint32_t)(iter % 4);
            float cf[4] = {
                (float)((r >> 0) & 255) / 255.0f,
                (float)((r >> 8) & 255) / 255.0f,
                (float)((r >> 16) & 255) / 255.0f,
                1.0f
            };
            uint32_t color_u32[4];
            memcpy(color_u32, cf, sizeof(cf));
            uint32_t cmds[] = {
                VIRGL_CMD0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SURFACE, 5),
                surf_handle, res.res_handle, VIRGL_FORMAT_B8G8R8A8_UNORM, 0, 0,
                VIRGL_CMD0(VIRGL_CCMD_SET_FRAMEBUFFER_STATE, 0, 2),
                0, surf_handle,
                VIRGL_CMD0(VIRGL_CCMD_CLEAR, 0, 8),
                PIPE_CLEAR_COLOR0, color_u32[0], color_u32[1], color_u32[2], color_u32[3],
                0, 0x3ff00000U, 0,
            };
            uint32_t bo_handles[1] = { res.bo_handle };
            struct virtgpu_execbuffer eb;
            memset(&eb, 0, sizeof(eb));
            eb.flags = EXECBUF_FENCE_FD_OUT;
            eb.size = sizeof(cmds);
            eb.command = (uint64_t)cmds;
            eb.bo_handles = (uint64_t)bo_handles;
            eb.num_bo_handles = 1;
            eb.fence_fd = -1;

            uint64_t e0 = rdtsc_now();
            rc = ioctl(fd, IOCTL_EXECBUFFER, &eb);
            record_op(OP_GPU_EXEC_CLEAR, e0, rc != 0, worker_id, 20000);
            int fence1 = eb.fence_fd;

            if (fence1 >= 0) {
                uint64_t s0 = rdtsc_now();
                struct sync_fence_info sfi[4];
                memset(sfi, 0, sizeof(sfi));
                struct sync_file_info info;
                memset(&info, 0, sizeof(info));
                info.num_fences = 1;
                info.sync_fence_info = (uint64_t)sfi;
                int src = ioctl(fence1, IOCTL_SYNC_FILE_INFO, &info);
                struct sync_merge_data md1, md2;
                memset(&md1, 0, sizeof(md1));
                strcpy(md1.name, "wfz1");
                md1.fd2 = fence1;
                md1.fence = -1;
                if (ioctl(fence1, IOCTL_SYNC_MERGE, &md1) == 0 && md1.fence >= 0) {
                    /* Merge chain: merged2 = merge(merged1, fence1), query count=0 then count=4, poll. */
                    memset(&md2, 0, sizeof(md2));
                    strcpy(md2.name, "wfz2");
                    md2.fd2 = fence1;
                    md2.fence = -1;
                    if (ioctl(md1.fence, IOCTL_SYNC_MERGE, &md2) == 0 && md2.fence >= 0) {
                        struct sync_file_info qinfo;
                        memset(&qinfo, 0, sizeof(qinfo));
                        (void)ioctl(md2.fence, IOCTL_SYNC_FILE_INFO, &qinfo);
                        memset(&qinfo, 0, sizeof(qinfo));
                        qinfo.num_fences = 4;
                        qinfo.sync_fence_info = (uint64_t)sfi;
                        (void)ioctl(md2.fence, IOCTL_SYNC_FILE_INFO, &qinfo);
                        struct pollfd pfd = { .fd = md2.fence, .events = POLLIN };
                        (void)poll(&pfd, 1, 0);
                        close(md2.fence);
                    }
                    close(md1.fence);
                }
                record_op(OP_GPU_SYNC, s0, src != 0, worker_id, 10000);
                close(fence1);
            }

            uint64_t t0 = rdtsc_now();
            struct virtgpu_transfer xfer;
            memset(&xfer, 0, sizeof(xfer));
            xfer.bo_handle = res.bo_handle;
            xfer.box.w = dim; xfer.box.h = dim; xfer.box.d = 1;
            xfer.stride = 0; /* non-blob transfers derive stride from resource */
            rc = ioctl(fd, IOCTL_TRANSFER_FROM_HOST, &xfer);
            if (rc == 0) {
                struct virtgpu_wait wq = { .handle = res.bo_handle, .flags = 0 };
                rc = ioctl(fd, IOCTL_WAIT, &wq);
            }
            record_op(OP_GPU_TRANSFER, t0, rc != 0, worker_id, 20000);

            if ((iter & 3) == 0) {
                uint64_t p0 = rdtsc_now();
                struct drm_prime_req pr = { .handle = res.bo_handle, .flags = O_CLOEXEC, .fd = -1 };
                rc = ioctl(fd, IOCTL_PRIME_H2F, &pr);
                if (rc == 0 && pr.fd >= 0) close(pr.fd);
                record_op(OP_GPU_PRIME, p0, rc != 0, worker_id, 20000);
            }

            struct drm_gem_close_req gc = { .handle = res.bo_handle, .pad = 0 };
            (void)ioctl(fd, IOCTL_GEM_CLOSE, &gc);
        }
        close(fd);
    }
}

int main(int argc, char **argv) {
    unsigned secs = 30;
    const char *env = getenv("WAYFUZZ_SECS");
    if (env && env[0]) {
        unsigned v = (unsigned)strtoul(env, NULL, 10);
        if (v > 0 && v <= 3600) secs = v;
    }
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "--secs=", 7) == 0) {
            unsigned v = (unsigned)strtoul(argv[i] + 7, NULL, 10);
            if (v > 0 && v <= 3600) secs = v;
        }
    }
    calibrate_tsc();
    say("wayfuzz: init secs=%u workers=6 tsc_per_us=%llu", secs, (unsigned long long)g_tsc_per_us);

    uint64_t deadline = mono_ns() + (uint64_t)secs * 1000000000ULL;
    pid_t pids[6];
    for (int w = 0; w < 6; w++) {
        pid_t p = fork();
        if (p == 0) {
            if (w < 4) {
                run_wayland_client(w, deadline, 0);
                emit_summary(w, "wl-client");
            } else if (w == 4) {
                run_wayland_client(w, deadline, 1);
                emit_summary(w, "wl-badwire");
            } else {
                run_gpu_virgl_worker(w, deadline);
                emit_summary(w, "gpu-virgl");
            }
            _exit(0);
        }
        pids[w] = p;
    }
    int status = 0;
    for (int w = 0; w < 6; w++) {
        if (pids[w] > 0) (void)waitpid(pids[w], &status, 0);
    }
    say("wayfuzz: done secs=%u", secs);
    return 0;
}
