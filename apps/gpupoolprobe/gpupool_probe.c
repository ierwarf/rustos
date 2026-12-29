/* A0v GPU pool-window lifecycle probe (docs/ai/chrome-gpu-a0v-pool-window.md).
 *
 * Opens the RustOS amdgpu-UAPI render node (/dev/dri/renderD128) and drives
 * the production GEM_CREATE / GEM_MMAP / GEM_CLOSE ioctls. On the test image
 * the DRM backend behind the DVM render fd is a pool simulator, which also
 * accepts the DVM_GPU_POOL_SIM_* ioctls used here to fill, verify and
 * inspect buffer objects from the Linux driver domain's side.
 *
 * Every phase proves one property and prints exactly one marker line on the
 * kernel debug channel:
 *
 *   GPUPOOL_PROBE phase=Pn result=ok|fail <key=value>...
 *   GPUPOOL_PROBE done phases=8 ok=N failures=M
 *
 * RustOS terminates a process that takes a user fault (there is no signal
 * handler delivery for faults), so every check that is expected to fault runs
 * in a forked child and is judged from its wait status.
 *
 * The probe runs only when `cargo xtask kvm-smoke --gpu-pool-probe` wrote the
 * private contract file; it then carries the pool size. The xtask validator
 * (tools/xtask/src/kvm/gpu_pool_probe.rs) is the owner of the marker grammar. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../common/rustos_debug.h"

#define CONTRACT_PATH "/system/registry/system/gpupoolprobe-v1.env"
#define CONTRACT_BODY "contract=rustos-gpupool-probe-v1\n"
#define RENDER_NODE "/dev/dri/renderD128"

#define PAGE 4096ULL
#define MIB (1024ULL * 1024ULL)

/* Linux amdgpu UAPI subset (include/uapi/drm/amdgpu_drm.h), copied so the
 * probe needs no libdrm headers. */
#define DRM_IOCTL_BASE 'd'
#define DRM_COMMAND_BASE 0x40
#define AMDGPU_GEM_DOMAIN_GTT 0x2ULL
#define AMDGPU_GEM_CREATE_CPU_GTT_USWC (1ULL << 2)
#define AMDGPU_INFO_ACCEL_WORKING 0x03U
#define AMDGPU_INFO_MEMORY 0x19U
#define AMDGPU_INFO_READ_MMR_REG 0x09U

union amdgpu_gem_create {
    struct { uint64_t bo_size, alignment, domains, domain_flags; } in;
    struct { uint32_t handle, pad; } out;
};
union amdgpu_gem_mmap {
    struct { uint32_t handle, pad; } in;
    struct { uint64_t addr_ptr; } out;
};
struct amdgpu_ctx_req { uint32_t op, flags, ctx_id; int32_t priority; };
struct amdgpu_gem_va_req {
    uint32_t handle, pad, operation, flags;
    uint64_t va_address, offset_in_bo, map_size;
    uint64_t vm_timeline_point;
    uint32_t vm_timeline_syncobj_out, num_syncobj_handles;
    uint64_t input_fence_syncobj_handles;
};
struct amdgpu_cs_req { uint32_t ctx_id, bo_list_handle, num_chunks, flags; uint64_t chunks; };
struct amdgpu_wait_cs_req { uint64_t handle, timeout; uint32_t ip_type, ip_instance, ring, ctx_id; };
struct amdgpu_info_req { uint64_t return_pointer; uint32_t return_size, query; uint64_t param0, param1; };
struct syncobj_create_req { uint32_t handle, flags; };
struct syncobj_destroy_req { uint32_t handle, pad; };
struct syncobj_handle_req { uint32_t handle, flags; int32_t fd; uint32_t pad; uint64_t point; };
struct syncobj_wait_req { uint64_t handles; int64_t timeout_nsec; uint32_t count_handles, flags, first_signaled, pad; uint64_t deadline_nsec; };
struct syncobj_array_req { uint64_t handles; uint32_t count_handles, pad; };
struct drm_gem_close_req { uint32_t handle, pad; };

/* Pool-simulator ioctls (libs/driver-domain-protocol/src/gpu_pool.rs). */
struct sim_fill { uint32_t handle, pattern; uint64_t offset, bytes; };
struct sim_verify { uint32_t handle, pattern; uint64_t offset, bytes, mismatches; };
struct sim_info { uint32_t handle, pad; uint64_t pages, pages_in_pool, node_fallbacks; };
struct sim_u64 { uint64_t value; };
struct sim_cache_info { uint32_t handle, cache; uint64_t domain_flags; };

#define IOCTL_GEM_CREATE _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x00, union amdgpu_gem_create)
#define IOCTL_GEM_MMAP _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x01, union amdgpu_gem_mmap)
#define IOCTL_AMDGPU_CTX _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x02, struct amdgpu_ctx_req)
#define IOCTL_AMDGPU_CS _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x04, struct amdgpu_cs_req)
#define IOCTL_AMDGPU_INFO _IOW(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x05, struct amdgpu_info_req)
#define IOCTL_AMDGPU_GEM_VA _IOW(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x08, struct amdgpu_gem_va_req)
#define IOCTL_AMDGPU_WAIT_CS _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x09, struct amdgpu_wait_cs_req)
#define IOCTL_SYNCOBJ_CREATE _IOWR(DRM_IOCTL_BASE, 0xbf, struct syncobj_create_req)
#define IOCTL_SYNCOBJ_DESTROY _IOWR(DRM_IOCTL_BASE, 0xc0, struct syncobj_destroy_req)
#define IOCTL_SYNCOBJ_HANDLE_TO_FD _IOWR(DRM_IOCTL_BASE, 0xc1, struct syncobj_handle_req)
#define IOCTL_SYNCOBJ_WAIT _IOWR(DRM_IOCTL_BASE, 0xc3, struct syncobj_wait_req)
#define IOCTL_SYNCOBJ_RESET _IOWR(DRM_IOCTL_BASE, 0xc4, struct syncobj_array_req)
#define IOCTL_SYNCOBJ_SIGNAL _IOWR(DRM_IOCTL_BASE, 0xc5, struct syncobj_array_req)
#define IOCTL_GEM_CLOSE _IOW(DRM_IOCTL_BASE, 0x09, struct drm_gem_close_req)
#define IOCTL_SIM_FILL _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x30, struct sim_fill)
#define IOCTL_SIM_VERIFY _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x31, struct sim_verify)
#define IOCTL_SIM_INFO _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x32, struct sim_info)
#define IOCTL_SIM_RESTART_WORKER _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x33, struct sim_u64)
#define IOCTL_SIM_POISON_FREED _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x34, struct sim_u64)
#define IOCTL_SIM_FAULT_INJECT _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x35, struct sim_u64)
#define IOCTL_SIM_CACHE_INFO _IOWR(DRM_IOCTL_BASE, DRM_COMMAND_BASE + 0x36, struct sim_cache_info)

/* The request codes are an ABI shared with the DVM; a drift fails the build.
 * tools/xtask/src/kvm/gpu_pool_probe.rs pins the same literals. */
_Static_assert(sizeof(union amdgpu_gem_create) == 32, "amdgpu gem_create size");
_Static_assert(sizeof(union amdgpu_gem_mmap) == 8, "amdgpu gem_mmap size");
_Static_assert(sizeof(struct amdgpu_gem_va_req) == 64, "amdgpu gem_va size");
_Static_assert(IOCTL_GEM_CREATE == 0xc0206440u, "GEM_CREATE request code");
_Static_assert(IOCTL_GEM_MMAP == 0xc0086441u, "GEM_MMAP request code");
_Static_assert(IOCTL_AMDGPU_CTX == 0xc0106442u, "AMDGPU_CTX request code");
_Static_assert(IOCTL_AMDGPU_CS == 0xc0186444u, "AMDGPU_CS request code");
_Static_assert(IOCTL_AMDGPU_INFO == 0x40206445u, "AMDGPU_INFO request code");
_Static_assert(IOCTL_AMDGPU_GEM_VA == 0x40406448u, "AMDGPU_GEM_VA request code");
_Static_assert(IOCTL_AMDGPU_WAIT_CS == 0xc0206449u, "AMDGPU_WAIT_CS request code");
_Static_assert(IOCTL_SYNCOBJ_CREATE == 0xc00864bfu, "SYNCOBJ_CREATE request code");
_Static_assert(IOCTL_SYNCOBJ_DESTROY == 0xc00864c0u, "SYNCOBJ_DESTROY request code");
_Static_assert(IOCTL_SYNCOBJ_WAIT == 0xc02864c3u, "SYNCOBJ_WAIT request code");
_Static_assert(IOCTL_SYNCOBJ_RESET == 0xc01064c4u, "SYNCOBJ_RESET request code");
_Static_assert(IOCTL_SYNCOBJ_SIGNAL == 0xc01064c5u, "SYNCOBJ_SIGNAL request code");
_Static_assert(IOCTL_GEM_CLOSE == 0x40086409u, "GEM_CLOSE request code");
_Static_assert(IOCTL_SIM_FILL == 0xc0186470u, "SIM_FILL request code");
_Static_assert(IOCTL_SIM_VERIFY == 0xc0206471u, "SIM_VERIFY request code");
_Static_assert(IOCTL_SIM_INFO == 0xc0206472u, "SIM_INFO request code");
_Static_assert(IOCTL_SIM_RESTART_WORKER == 0xc0086473u, "SIM_RESTART_WORKER request code");
_Static_assert(IOCTL_SIM_POISON_FREED == 0xc0086474u, "SIM_POISON_FREED request code");
_Static_assert(IOCTL_SIM_FAULT_INJECT == 0xc0086475u, "SIM_FAULT_INJECT request code");
_Static_assert(IOCTL_SIM_CACHE_INFO == 0xc0106476u, "SIM_CACHE_INFO request code");

#define POISON 0xdeadbeefu
#define FAULT_MODE_COUNT 4

/* ---- reporting ---------------------------------------------------------- */

static int phases_ok;
static int phases_failed;

/* Lines go to the kernel debug channel: a session program has no console. */
static void say(const char *fmt, ...) {
    char line[240];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(line, sizeof(line) - 1, fmt, args);
    va_end(args);
    if (len <= 0) {
        return;
    }
    if ((size_t)len > sizeof(line) - 2) {
        len = (int)sizeof(line) - 2;
    }
    line[len++] = '\n';
    (void)rustos_debug_write(line, (size_t)len);
}

/* The first failure of the running phase; `FAIL` records it at the failing
 * call site, so errno is the failing call's. */
struct failure {
    const char *token;
    long long a, b;
    int err;
};
static struct failure g_fail;

#define FAIL(tok, a_, b_) \
    do { \
        g_fail.err = errno; \
        g_fail.token = (tok); \
        g_fail.a = (long long)(a_); \
        g_fail.b = (long long)(b_); \
        return -1; \
    } while (0)

static void phase_ok(const char *phase, const char *fmt, ...) {
    char detail[160];
    va_list args;
    va_start(args, fmt);
    vsnprintf(detail, sizeof(detail), fmt, args);
    va_end(args);
    phases_ok++;
    say("GPUPOOL_PROBE phase=%s result=ok %s", phase, detail);
}

static void phase_fail(const char *phase) {
    phases_failed++;
    say("GPUPOOL_PROBE phase=%s result=fail reason=%s a=%lld b=%lld errno=%d", phase,
        g_fail.token != NULL ? g_fail.token : "unknown", g_fail.a, g_fail.b, g_fail.err);
    memset(&g_fail, 0, sizeof(g_fail));
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void sleep_ms(unsigned ms) {
    struct timespec pause = { ms / 1000U, (long)(ms % 1000U) * 1000000L };
    nanosleep(&pause, NULL);
}

/* ---- contract ----------------------------------------------------------- */

/* Pool size from the private contract, or 0 when the probe is not armed. */
static uint64_t read_contract(void) {
    char body[160];
    int fd = open(CONTRACT_PATH, O_RDONLY);
    if (fd < 0) {
        return 0;
    }
    ssize_t got = read(fd, body, sizeof(body) - 1);
    close(fd);
    if (got < (ssize_t)(sizeof(CONTRACT_BODY) - 1) ||
        memcmp(body, CONTRACT_BODY, sizeof(CONTRACT_BODY) - 1) != 0) {
        return 0;
    }
    body[got] = '\0';
    const char *key = strstr(body + sizeof(CONTRACT_BODY) - 1, "pool_bytes=");
    if (key == NULL) {
        return 0;
    }
    return strtoull(key + sizeof("pool_bytes=") - 1, NULL, 10);
}

/* ---- ioctl helpers ------------------------------------------------------ */

static int open_node(void) {
    return open(RENDER_NODE, O_RDWR | O_CLOEXEC);
}

static int ioctl_retry(int fd, unsigned long request, void *arg) {
    int rc;
    do {
        rc = ioctl(fd, request, arg);
    } while (rc != 0 && errno == EINTR);
    return rc;
}

static int gem_create(int fd, uint64_t bytes, uint32_t *handle) {
    union amdgpu_gem_create req;
    memset(&req, 0, sizeof(req));
    req.in.bo_size = bytes;
    req.in.alignment = PAGE;
    req.in.domains = AMDGPU_GEM_DOMAIN_GTT;
    if (ioctl_retry(fd, IOCTL_GEM_CREATE, &req) != 0) {
        return -1;
    }
    if (req.out.handle == 0) {
        errno = EPROTO;
        return -1;
    }
    *handle = req.out.handle;
    return 0;
}

static int gem_close(int fd, uint32_t handle) {
    struct drm_gem_close_req req = { .handle = handle };
    return ioctl_retry(fd, IOCTL_GEM_CLOSE, &req);
}

static int gem_mmap_offset(int fd, uint32_t handle, uint64_t *offset) {
    union amdgpu_gem_mmap req;
    memset(&req, 0, sizeof(req));
    req.in.handle = handle;
    if (ioctl_retry(fd, IOCTL_GEM_MMAP, &req) != 0) {
        return -1;
    }
    *offset = req.out.addr_ptr;
    return 0;
}

static int sim_fill(int fd, uint32_t handle, uint32_t pattern, uint64_t offset, uint64_t bytes) {
    struct sim_fill req = { .handle = handle, .pattern = pattern, .offset = offset, .bytes = bytes };
    return ioctl_retry(fd, IOCTL_SIM_FILL, &req);
}

static int sim_verify(int fd, uint32_t handle, uint32_t pattern, uint64_t offset, uint64_t bytes,
                      uint64_t *mismatches) {
    struct sim_verify req = { .handle = handle, .pattern = pattern, .offset = offset, .bytes = bytes };
    if (ioctl_retry(fd, IOCTL_SIM_VERIFY, &req) != 0) {
        return -1;
    }
    *mismatches = req.mismatches;
    return 0;
}

static int sim_info(int fd, uint32_t handle, struct sim_info *out) {
    struct sim_info req = { .handle = handle };
    if (ioctl_retry(fd, IOCTL_SIM_INFO, &req) != 0) {
        return -1;
    }
    *out = req;
    return 0;
}

static int sim_u64(int fd, unsigned long request, uint64_t value) {
    struct sim_u64 req = { .value = value };
    return ioctl_retry(fd, request, &req);
}

/* ---- buffer objects ----------------------------------------------------- */

struct bo {
    int fd;
    uint32_t handle;
    uint64_t bytes;
    volatile uint32_t *map;
};

/* Creates and maps `bytes`. Retries any failure, including a refused mapping,
 * for `wait_ms`: right after boot or a worker restart the provider is not ready
 * (`BO_SHARE` answers EAGAIN until RustOS publishes WINDOW_QUIESCENT) and a
 * stale fd may have lost its context. When `reopen` is set the render node is
 * reopened every few attempts and `*fdp` is updated; it must be 0 whenever the
 * fd still carries other live buffer objects, which a reopen would destroy. */
static int bo_create_wait(int *fdp, struct bo *bo, uint64_t bytes, unsigned wait_ms, int do_map, int reopen) {
    uint64_t deadline = now_ms() + wait_ms;
    int attempt = 0;
    const char *stage = "create";
    int err = 0;
    for (;;) {
        if (*fdp < 0) {
            *fdp = open_node();
        }
        if (*fdp >= 0) {
            uint32_t handle = 0;
            stage = "create";
            if (gem_create(*fdp, bytes, &handle) == 0) {
                bo->fd = *fdp;
                bo->handle = handle;
                bo->bytes = bytes;
                bo->map = NULL;
                if (!do_map) {
                    return 0;
                }
                uint64_t offset = 0;
                stage = "gem-mmap";
                if (gem_mmap_offset(*fdp, handle, &offset) == 0) {
                    void *map = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, *fdp, (off_t)offset);
                    if (map != MAP_FAILED) {
                        bo->map = (volatile uint32_t *)map;
                        return 0;
                    }
                    stage = "mmap";
                }
                err = errno;
                (void)gem_close(*fdp, handle);
                bo->handle = 0;
                errno = err;
            }
        }
        err = errno;
        if (now_ms() >= deadline) {
            errno = err;
            FAIL(stage, bytes, attempt);
        }
        attempt++;
        if (reopen && attempt % 8 == 0 && *fdp >= 0) {
            close(*fdp);
            *fdp = -1;
        }
        sleep_ms(50);
    }
}

static void bo_unmap(struct bo *bo) {
    if (bo->map != NULL) {
        munmap((void *)bo->map, bo->bytes);
        bo->map = NULL;
    }
}

static void bo_release(struct bo *bo) {
    bo_unmap(bo);
    if (bo->handle != 0) {
        (void)gem_close(bo->fd, bo->handle);
        bo->handle = 0;
    }
}

/* ---- patterns ----------------------------------------------------------- */

/* A distinct, non-zero, non-poison 32-bit value per (seed, index). */
static uint32_t pat(uint32_t seed, uint64_t index) {
    uint64_t x = ((uint64_t)seed << 32 | (uint32_t)(index + 1U)) * 0x9e3779b97f4a7c15ULL;
    x ^= x >> 29;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 32;
    uint32_t value = (uint32_t)x;
    if (value == 0 || value == POISON) {
        value = 0x1badb002u;
    }
    return value;
}

static void app_fill(volatile uint32_t *p, uint64_t words, uint32_t value) {
    for (uint64_t i = 0; i < words; ++i) {
        p[i] = value;
    }
}

static uint64_t app_diff(volatile uint32_t *p, uint64_t words, uint32_t value) {
    uint64_t bad = 0;
    for (uint64_t i = 0; i < words; ++i) {
        bad += p[i] != value;
    }
    return bad;
}

static uint64_t chunk_for(uint64_t bytes) {
    return bytes <= MIB ? PAGE : 16 * PAGE;
}

/* The application writes `seed`-patterned chunks and the DVM verifies them. */
static int app_to_dvm(struct bo *bo, uint32_t seed) {
    uint64_t chunk = chunk_for(bo->bytes);
    for (uint64_t off = 0, n = 0; off < bo->bytes; off += chunk, ++n) {
        app_fill(bo->map + off / 4, chunk / 4, pat(seed, n));
    }
    for (uint64_t off = 0, n = 0; off < bo->bytes; off += chunk, ++n) {
        uint64_t bad = 0;
        if (sim_verify(bo->fd, bo->handle, pat(seed, n), off, chunk, &bad) != 0) {
            FAIL("sim-verify", bo->bytes, off);
        }
        if (bad != 0) {
            errno = 0;
            FAIL("dvm-saw-mismatch", off, bad);
        }
    }
    return 0;
}

/* The DVM fills `seed`-patterned chunks and the application verifies them. */
static int dvm_to_app(struct bo *bo, uint32_t seed) {
    uint64_t chunk = chunk_for(bo->bytes);
    for (uint64_t off = 0, n = 0; off < bo->bytes; off += chunk, ++n) {
        if (sim_fill(bo->fd, bo->handle, pat(seed, n), off, chunk) != 0) {
            FAIL("sim-fill", bo->bytes, off);
        }
    }
    for (uint64_t off = 0, n = 0; off < bo->bytes; off += chunk, ++n) {
        uint64_t bad = app_diff(bo->map + off / 4, chunk / 4, pat(seed, n));
        if (bad != 0) {
            errno = 0;
            FAIL("app-saw-mismatch", off, bad);
        }
    }
    return 0;
}

/* ---- sweeps ------------------------------------------------------------- */

#define SWEEP_MAX_BOS 1024

/* Allocates BOs of `bo_bytes` until `total` bytes are held. Each fresh BO must
 * (a) lie fully inside the pool per the simulator, (b) read as zero before
 * anything is written (a reused page never exposes an earlier owner's data or
 * a poison pattern), and (c) take a DVM fill that the application reads back.
 * The BOs stay allocated until `sweep_release`. They are spread over fresh
 * render fds, each holding at most SWEEP_FD_BUDGET bytes, because the admitted
 * grant limits the bytes one fd may have mapped at a time. */
#define SWEEP_FD_BUDGET (96ULL * MIB)
#define SWEEP_MAX_FDS 16

struct sweep {
    int fds[SWEEP_MAX_FDS];
    unsigned nfds;
    uint32_t handles[SWEEP_MAX_BOS];
    unsigned count;
    uint64_t pages;
    uint64_t in_pool;
    uint64_t fallbacks;
};

static void sweep_release(struct sweep *sweep) {
    /* Closing a render fd destroys its context and every BO on it. */
    for (unsigned i = 0; i < sweep->nfds; ++i) {
        close(sweep->fds[i]);
    }
    sweep->nfds = 0;
    sweep->count = 0;
}

static int sweep_run_inner(struct sweep *sweep, uint64_t total, uint64_t bo_bytes, uint32_t seed,
                           unsigned wait_ms) {
    memset(sweep, 0, sizeof(*sweep));
    int cur = -1;
    uint64_t cur_bytes = 0;
    for (uint64_t held = 0; held + bo_bytes <= total && sweep->count < SWEEP_MAX_BOS;) {
        if (cur < 0 || cur_bytes + bo_bytes > SWEEP_FD_BUDGET) {
            if (sweep->nfds == SWEEP_MAX_FDS) {
                errno = 0;
                FAIL("sweep-too-many-fds", total, bo_bytes);
            }
            cur = -1;
            cur_bytes = 0;
        }
        int fresh = cur_bytes == 0;
        struct bo bo;
        int rc = bo_create_wait(&cur, &bo, bo_bytes, held == 0 ? wait_ms : 10000U, 1, fresh);
        if (cur >= 0 && (sweep->nfds == 0 || sweep->fds[sweep->nfds - 1] != cur)) {
            sweep->fds[sweep->nfds++] = cur;
        }
        if (rc != 0) {
            return -1;
        }
        cur_bytes += bo_bytes;
        sweep->handles[sweep->count++] = bo.handle;
        struct sim_info info;
        if (sim_info(bo.fd, bo.handle, &info) != 0) {
            FAIL("sim-info", bo.handle, held);
        }
        sweep->pages += info.pages;
        sweep->in_pool += info.pages_in_pool;
        sweep->fallbacks = info.node_fallbacks;
        if (info.pages != bo_bytes / PAGE || info.pages_in_pool != info.pages) {
            errno = 0;
            FAIL("page-outside-pool", info.pages, info.pages_in_pool);
        }
        uint64_t words = bo_bytes / 4;
        uint64_t nonzero = app_diff(bo.map, words, 0);
        if (nonzero != 0) {
            errno = 0;
            FAIL("stale-data-in-fresh-bo", held, nonzero);
        }
        uint32_t value = pat(seed, sweep->count);
        if (sim_fill(bo.fd, bo.handle, value, 0, bo_bytes) != 0) {
            FAIL("sim-fill", held, bo_bytes);
        }
        uint64_t bad = app_diff(bo.map, words, value);
        if (bad != 0) {
            errno = 0;
            FAIL("app-saw-mismatch", held, bad);
        }
        bo_unmap(&bo);
        held += bo_bytes;
    }
    if (sweep->count == 0) {
        errno = 0;
        FAIL("sweep-empty", total, bo_bytes);
    }
    return 0;
}

/* On failure every BO taken so far is released again, keeping the failure. */
static int sweep_run(struct sweep *sweep, uint64_t total, uint64_t bo_bytes, uint32_t seed, unsigned wait_ms) {
    int rc = sweep_run_inner(sweep, total, bo_bytes, seed, wait_ms);
    if (rc != 0) {
        struct failure saved = g_fail;
        sweep_release(sweep);
        g_fail = saved;
    }
    return rc;
}

static uint64_t sweep_bo_bytes(uint64_t total) {
    uint64_t bytes = 4 * MIB;
    while (total / bytes > SWEEP_MAX_BOS - 1) {
        bytes *= 2;
    }
    return bytes;
}

/* ---- child processes ---------------------------------------------------- */

enum {
    CH_OK = 0,
    CH_SETUP = 10,   /* pipe/open/create/map before the property under test */
    CH_SIM,          /* a simulator ioctl failed */
    CH_MISMATCH,     /* DVM and application disagree on BO contents */
    CH_POISON,       /* a poison pattern became visible */
    CH_CORRUPT,      /* a value that is neither the data, zero nor poison */
    CH_NO_REVOKE,    /* a mapping was never revoked */
    CH_STALE,        /* a fresh buffer was not zero, or lay outside the pool */
    CH_TIMEOUT,      /* the child hung and was killed */
};

static const char *child_token(int code) {
    switch (code) {
    case CH_SETUP: return "child-setup";
    case CH_SIM: return "child-sim-ioctl";
    case CH_MISMATCH: return "child-dvm-app-mismatch";
    case CH_POISON: return "poison-visible-through-mapping";
    case CH_CORRUPT: return "unexpected-value-through-mapping";
    case CH_NO_REVOKE: return "mapping-never-revoked";
    case CH_STALE: return "stale-or-outside-pool";
    case CH_TIMEOUT: return "child-timeout";
    default: return "child-failed";
    }
}

struct child_result {
    int status;     /* raw wait status, or -1 when the child could not be run */
    int timed_out;
    int progress;   /* bytes the child wrote to its progress pipe */
};

static int faulted(int status) {
    return WIFSIGNALED(status) && (WTERMSIG(status) == SIGSEGV || WTERMSIG(status) == SIGBUS);
}

static int wait_child(pid_t pid, unsigned timeout_ms, struct child_result *out) {
    uint64_t deadline = now_ms() + timeout_ms;
    for (;;) {
        int status = 0;
        pid_t got = waitpid(pid, &status, WNOHANG);
        if (got == pid) {
            out->status = status;
            out->timed_out = 0;
            return 0;
        }
        if (got < 0 && errno != EINTR) {
            out->status = -1;
            return -1;
        }
        if (now_ms() >= deadline) {
            kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            out->status = status;
            out->timed_out = 1;
            return 0;
        }
        sleep_ms(10);
    }
}

/* ctx layout shared by the children */
enum { CTX_POOL = 0, CTX_PIPE = 1, CTX_WORDS = 2 };

typedef int (*child_fn)(const uint64_t *ctx, int arg);

/* `ctx[CTX_PIPE]` is set to the write end of a progress pipe: the child writes
 * one byte per milestone it reached, which tells the parent how far a child
 * got before a fault killed it. */
static void child_progress(const uint64_t *ctx) {
    char mark = 'P';
    (void)!write((int)ctx[CTX_PIPE], &mark, 1);
}

static int run_child(child_fn fn, uint64_t *ctx, int arg, unsigned timeout_ms, struct child_result *out) {
    int pipefd[2];
    out->status = -1;
    out->timed_out = 0;
    out->progress = 0;
    if (pipe(pipefd) != 0) {
        FAIL("pipe", 0, 0);
    }
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        close(pipefd[0]);
        close(pipefd[1]);
        errno = saved;
        FAIL("fork", 0, 0);
    }
    if (pid == 0) {
        close(pipefd[0]);
        ctx[CTX_PIPE] = (uint64_t)pipefd[1];
        signal(SIGSEGV, SIG_DFL);
        signal(SIGBUS, SIG_DFL);
        alarm((timeout_ms / 1000U) + 5U);
        _exit(fn(ctx, arg));
    }
    close(pipefd[1]);
    int rc = wait_child(pid, timeout_ms, out);
    char marks[8];
    ssize_t got = read(pipefd[0], marks, sizeof(marks));
    out->progress = got > 0 ? (int)got : 0;
    close(pipefd[0]);
    return rc;
}

/* A child that must exit(0): any other outcome fails with the child's reason. */
static int child_must_succeed(const struct child_result *r) {
    errno = 0;
    if (r->status < 0) {
        FAIL("wait", 0, 0);
    }
    if (r->timed_out) {
        FAIL("child-timeout", 0, 0);
    }
    if (WIFSIGNALED(r->status)) {
        FAIL("child-killed-by-signal", WTERMSIG(r->status), 0);
    }
    if (WIFEXITED(r->status) && WEXITSTATUS(r->status) != 0) {
        FAIL(child_token(WEXITSTATUS(r->status)), WEXITSTATUS(r->status), 0);
    }
    return 0;
}

/* ---- P1: bidirectional content and ping-pong ---------------------------- */

static int phase_p1(uint64_t pool, int *fdp, char *detail, size_t detail_len) {
    uint64_t big = (pool / 4) & ~(PAGE - 1);
    if (big > 64 * MIB) {
        big = 64 * MIB;
    }
    const uint64_t sizes[] = { PAGE, 16 * PAGE, MIB, 13 * PAGE, big };
    const unsigned count = sizeof(sizes) / sizeof(sizes[0]);
    uint64_t total = 0;
    for (unsigned i = 0; i < count; ++i) {
        struct bo bo;
        if (bo_create_wait(fdp, &bo, sizes[i], i == 0 ? 60000U : 10000U, 1, 1) != 0) {
            return -1;
        }
        int rc = app_to_dvm(&bo, 0x11u + i);
        if (rc == 0) {
            rc = dvm_to_app(&bo, 0x91u + i);
        }
        if (rc == 0) {
            /* The application's own earlier write must not have survived the
             * DVM overwrite, and a second application write must again reach
             * the DVM: the two views stay one memory, not two copies. */
            rc = app_to_dvm(&bo, 0x1c1u + i);
        }
        bo_release(&bo);
        if (rc != 0) {
            return -1;
        }
        total += sizes[i];
    }
    /* Ping-pong: both sides rewrite the same four pages in alternation, each
     * round with new data, so a stale copy on either side is caught at once. */
    struct bo bo;
    if (bo_create_wait(fdp, &bo, 4 * PAGE, 10000U, 1, 1) != 0) {
        return -1;
    }
    const unsigned rounds = 128;
    for (unsigned r = 0; r < rounds; ++r) {
        if (app_to_dvm(&bo, 0x2000u + 2U * r) != 0 || dvm_to_app(&bo, 0x2001u + 2U * r) != 0) {
            g_fail.b = r;
            bo_release(&bo);
            return -1;
        }
    }
    bo_release(&bo);
    snprintf(detail, detail_len, "sizes=%u bytes=%llu rounds=%u", count, (unsigned long long)total, rounds);
    return 0;
}

/* ---- P2: allocation steering -------------------------------------------- */

static int p2_check(struct bo *bos, const uint64_t *sizes, unsigned count, uint64_t *pages, uint64_t *in_pool,
                    uint64_t *fallbacks) {
    for (unsigned i = 0; i < count; ++i) {
        struct sim_info info;
        if (sim_info(bos[i].fd, bos[i].handle, &info) != 0) {
            FAIL("sim-info", i, 0);
        }
        *pages += info.pages;
        *in_pool += info.pages_in_pool;
        *fallbacks = info.node_fallbacks;
        if (info.pages != sizes[i] / PAGE || info.pages_in_pool != info.pages) {
            errno = 0;
            FAIL("page-outside-pool", info.pages, info.pages_in_pool);
        }
        if (sim_fill(bos[i].fd, bos[i].handle, pat(0x300, i), 0, sizes[i]) != 0) {
            FAIL("sim-fill", i, 0);
        }
    }
    /* Every BO holds its own pattern: overlapping extents of two leases would
     * show up as one BO reading another's value. */
    for (unsigned i = 0; i < count; ++i) {
        uint64_t bad = app_diff(bos[i].map, sizes[i] / 4, pat(0x300, i));
        if (bad != 0) {
            errno = 0;
            FAIL("bo-overlap", i, bad);
        }
    }
    return 0;
}

static int phase_p2(uint64_t pool, int *fdp, char *detail, size_t detail_len) {
    uint64_t bo_bytes = (pool / 32) & ~(PAGE - 1);
    if (bo_bytes > MIB) {
        bo_bytes = MIB;
    }
    enum { MAX_BOS = 18 };
    struct bo bos[MAX_BOS];
    uint64_t sizes[MAX_BOS];
    unsigned count = 0;
    for (; count < 16; ++count) {
        sizes[count] = bo_bytes;
    }
    sizes[count++] = 7 * PAGE;
    sizes[count++] = PAGE;
    uint64_t pages = 0, in_pool = 0, fallbacks = 0;
    unsigned created = 0;
    int rc = 0;
    while (created < count) {
        if (bo_create_wait(fdp, &bos[created], sizes[created], created == 0 ? 60000U : 10000U, 1, created == 0) != 0) {
            rc = -1;
            break;
        }
        created++;
    }
    if (rc == 0) {
        rc = p2_check(bos, sizes, count, &pages, &in_pool, &fallbacks);
    }
    struct failure saved = g_fail;
    for (unsigned i = 0; i < created; ++i) {
        bo_release(&bos[i]);
    }
    g_fail = saved;
    if (rc != 0) {
        return -1;
    }
    snprintf(detail, detail_len, "bos=%u pages=%llu in_pool=%llu fallbacks=%llu", count,
             (unsigned long long)pages, (unsigned long long)in_pool, (unsigned long long)fallbacks);
    return 0;
}

/* ---- P3: a BO closed while mapped never exposes freed memory ------------ */

enum { P3_FULL = 0, P3_ZERO_ONLY = 1 };

static int mapping_is(volatile uint32_t *map, uint64_t pages, uint32_t seed) {
    for (uint64_t page = 0; page < pages; ++page) {
        uint32_t want = pat(seed, page);
        for (uint64_t w = 0; w < PAGE / 4; ++w) {
            uint32_t got = map[page * (PAGE / 4) + w];
            if (got == want) {
                continue;
            }
            return got == POISON ? CH_POISON : CH_CORRUPT;
        }
    }
    return CH_OK;
}

static int p3_child(const uint64_t *ctx, int arg) {
    uint64_t pool = ctx[CTX_POOL];
    int fd = -1;
    uint64_t sweep_total = pool / 2 > 64 * MIB ? 64 * MIB : pool / 2;
    if (arg == P3_FULL) {
        struct bo bo;
        const uint64_t pages = 64;
        if (bo_create_wait(&fd, &bo, pages * PAGE, 60000U, 1, 1) != 0) {
            return CH_SETUP;
        }
        for (uint64_t page = 0; page < pages; ++page) {
            app_fill(bo.map + page * (PAGE / 4), PAGE / 4, pat(0x31, page));
        }
        for (uint64_t page = 0; page < pages; ++page) {
            uint64_t bad = 0;
            if (sim_verify(fd, bo.handle, pat(0x31, page), page * PAGE, PAGE, &bad) != 0) {
                return CH_SIM;
            }
            if (bad != 0) {
                return CH_MISMATCH;
            }
        }
        if (sim_u64(fd, IOCTL_SIM_POISON_FREED, POISON) != 0) {
            return CH_SIM;
        }
        /* Close the handle while the mapping is live. Either the mapping keeps
         * its data (the pages are pinned until munmap) or the process faults
         * and the parent sees a clean signal; both are admissible. */
        if (gem_close(fd, bo.handle) != 0) {
            say("GPUPOOL_PROBE child gem_close-while-mapped failed errno=%d", errno);
            return CH_SETUP;
        }
        child_progress(ctx);
        int rc = mapping_is(bo.map, pages, 0x31);
        if (rc != CH_OK) {
            return rc;
        }
        /* Memory pressure: fill the rest of the pool with new BOs holding a
         * different pattern. If the closed BO's pages were free for reuse they
         * would now be overwritten. */
        struct sweep sweep;
        if (sweep_run(&sweep, sweep_total, sweep_bo_bytes(sweep_total) / 4, 0x32, 10000U) != 0) {
            return CH_STALE;
        }
        rc = mapping_is(bo.map, pages, 0x31);
        if (rc != CH_OK) {
            return rc;
        }
        /* Freeing those BOs makes the simulator write its poison into their
         * pages: if the closed BO's pages were among them, the live mapping
         * would show it. */
        sweep_release(&sweep);
        sleep_ms(200);
        rc = mapping_is(bo.map, pages, 0x31);
        if (rc != CH_OK) {
            return rc;
        }
        munmap((void *)bo.map, bo.bytes);
    }
    /* After munmap the pages return to the pool: a new owner sees zeroes,
     * neither the old data nor the poison. */
    struct sweep sweep;
    if (sweep_run(&sweep, sweep_total, sweep_bo_bytes(sweep_total) / 4, 0x33, 60000U) != 0) {
        return CH_STALE;
    }
    sweep_release(&sweep);
    return CH_OK;
}

static int phase_p3(uint64_t pool, char *detail, size_t detail_len) {
    uint64_t ctx[CTX_WORDS] = { pool };
    struct child_result r;
    if (run_child(p3_child, ctx, P3_FULL, 120000U, &r) != 0) {
        return -1;
    }
    const char *mode = "intact";
    if (!r.timed_out && faulted(r.status)) {
        /* The mapping faulted after the close: fine, and the pages must still
         * return to the pool clean. A fault before the close is a defect. */
        if (r.progress < 1) {
            errno = 0;
            FAIL("fault-before-close", WTERMSIG(r.status), 0);
        }
        mode = "faulted";
        if (run_child(p3_child, ctx, P3_ZERO_ONLY, 120000U, &r) != 0) {
            return -1;
        }
    }
    if (child_must_succeed(&r) != 0) {
        return -1;
    }
    snprintf(detail, detail_len, "mapping=%s", mode);
    return 0;
}

/* ---- P4: process exit with a live mapping ------------------------------- */

static uint64_t p4_child_bytes(uint64_t pool) {
    /* At most half of the admitted per-fd visible limit. */
    uint64_t bytes = (pool / 2) & ~(PAGE - 1);
    return bytes > 64 * MIB ? 64 * MIB : bytes;
}

/* Maps a BO, touches every page and exits without munmap or GEM_CLOSE. */
static int p4_child(const uint64_t *ctx, int arg) {
    (void)arg;
    int fd = -1;
    struct bo bo;
    uint64_t bytes = p4_child_bytes(ctx[CTX_POOL]);
    if (bo_create_wait(&fd, &bo, bytes, 60000U, 1, 1) != 0) {
        return CH_SETUP;
    }
    for (uint64_t page = 0; page < bytes / PAGE; ++page) {
        bo.map[page * (PAGE / 4)] = pat(0x41, page);
    }
    return CH_OK;
}

static int phase_p4(uint64_t pool, char *detail, size_t detail_len) {
    uint64_t ctx[CTX_WORDS] = { pool };
    uint64_t child_bytes = p4_child_bytes(pool);
    /* Run two exiting children (2 * child_bytes cumulative) so a leak on exit
     * cannot fit alongside the reallocation sweep below, while keeping enough
     * headroom below the node's managed ceiling (~227.5 MiB on a 256 MiB zone)
     * that Linux boot/pagecache/watermark overhead cannot trigger false -EXDEV. */
    for (unsigned round = 0; round < 2; ++round) {
        struct child_result r;
        if (run_child(p4_child, ctx, 0, 120000U, &r) != 0 || child_must_succeed(&r) != 0) {
            return -1;
        }
    }
    uint64_t total = (pool / 8) * 5;
    struct sweep sweep;
    if (sweep_run(&sweep, total, sweep_bo_bytes(total), 0x42, 30000U) != 0) {
        return -1;
    }
    uint64_t held = sweep.pages * PAGE;
    unsigned bos = sweep.count;
    uint64_t fallbacks = sweep.fallbacks;
    sweep_release(&sweep);
    snprintf(detail, detail_len, "child_bytes=%llu reused_bytes=%llu bos=%u fallbacks=%llu",
             (unsigned long long)child_bytes, (unsigned long long)held, bos, (unsigned long long)fallbacks);
    return 0;
}

/* ---- P5: fork does not inherit the mapping ------------------------------ */

static int p5_check_parent(struct bo *bo, uint64_t pages) {
    for (uint64_t page = 0; page < pages; ++page) {
        if (app_diff(bo->map + page * (PAGE / 4), PAGE / 4, pat(0x51, page)) != 0) {
            errno = 0;
            FAIL("parent-mapping-corrupted", page, 0);
        }
        uint64_t bad = 0;
        if (sim_verify(bo->fd, bo->handle, pat(0x51, page), page * PAGE, PAGE, &bad) != 0) {
            FAIL("sim-verify", page, 0);
        }
        if (bad != 0) {
            errno = 0;
            FAIL("parent-dvm-view-corrupted", page, bad);
        }
    }
    return 0;
}

static int phase_p5(int *fdp, char *detail, size_t detail_len) {
    struct bo bo;
    const uint64_t pages = 16;
    if (bo_create_wait(fdp, &bo, pages * PAGE, 60000U, 1, 1) != 0) {
        return -1;
    }
    for (uint64_t page = 0; page < pages; ++page) {
        app_fill(bo.map + page * (PAGE / 4), PAGE / 4, pat(0x51, page));
    }
    pid_t pid = fork();
    if (pid < 0) {
        int saved = errno;
        bo_release(&bo);
        errno = saved;
        FAIL("fork", 0, 0);
    }
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        signal(SIGBUS, SIG_DFL);
        alarm(30);
        volatile uint32_t sink = bo.map[0];
        (void)sink;
        _exit(0); /* reached only if the child inherited access */
    }
    struct child_result r;
    int rc = 0;
    wait_child(pid, 30000U, &r);
    errno = 0;
    if (r.status < 0 || r.timed_out) {
        g_fail = (struct failure){ "child-timeout", r.status, 0, 0 };
        rc = -1;
    } else if (!faulted(r.status)) {
        g_fail = (struct failure){ "child-inherited-mapping", r.status, 0, 0 };
        rc = -1;
    }
    if (rc == 0) {
        /* The child's death must not have touched the parent's lease. */
        rc = p5_check_parent(&bo, pages);
    }
    struct failure saved = g_fail;
    bo_release(&bo);
    g_fail = saved;
    if (rc != 0) {
        return -1;
    }
    snprintf(detail, detail_len, "child=%s", WTERMSIG(r.status) == SIGBUS ? "SIGBUS" : "SIGSEGV");
    return 0;
}

/* ---- P6: forced revoke on a worker restart ------------------------------ */

#define P6_POLL_MS 10U
#define P6_POLLS_BEFORE_GIVE_UP 3000U /* 30 s */
#define P6_POLLS_AFTER_REVOKE 100U

static int classify_word(uint32_t got, uint32_t want, int *seen_zero) {
    if (got == want) {
        return *seen_zero ? CH_CORRUPT : CH_OK; /* data after a revoke is a resurrected mapping */
    }
    if (got == POISON) {
        return CH_POISON;
    }
    if (got == 0) {
        *seen_zero = 1;
        return CH_OK;
    }
    return CH_CORRUPT;
}

/* Holds two mappings, reports ready on `ctx[1]` (a pipe write end), then polls
 * them until they fault (default SIGSEGV disposition kills the child, which is
 * the clean outcome) or read as a zero placeholder. The pool's data may be read
 * only until the revoke; the poison pattern and any other value never. */
static int p6_child(const uint64_t *ctx, int arg) {
    (void)arg;
    int ready_fd = (int)ctx[CTX_PIPE];
    int fd = -1;
    struct bo bos[2];
    const uint64_t sizes[2] = { MIB < ctx[CTX_POOL] / 8 ? MIB : ctx[CTX_POOL] / 8, PAGE };
    for (unsigned i = 0; i < 2; ++i) {
        if (bo_create_wait(&fd, &bos[i], sizes[i] & ~(PAGE - 1), 60000U, 1, i == 0) != 0) {
            return CH_SETUP;
        }
        uint64_t words = bos[i].bytes / 4;
        app_fill(bos[i].map, words, pat(0x61, i));
        uint64_t bad = 0;
        if (sim_verify(fd, bos[i].handle, pat(0x61, i), 0, bos[i].bytes, &bad) != 0) {
            return CH_SIM;
        }
        if (bad != 0) {
            return CH_MISMATCH;
        }
    }
    if (sim_u64(fd, IOCTL_SIM_POISON_FREED, POISON) != 0) {
        return CH_SIM;
    }
    char ready = 'R';
    if (write(ready_fd, &ready, 1) != 1) {
        return CH_SETUP;
    }
    int seen_zero[2] = { 0, 0 };
    unsigned settled = 0;
    for (unsigned poll = 0; poll < P6_POLLS_BEFORE_GIVE_UP; ++poll) {
        for (unsigned i = 0; i < 2; ++i) {
            uint64_t words = bos[i].bytes / 4;
            const uint64_t probes[3] = { 0, words / 2, words - 1 };
            for (unsigned k = 0; k < 3; ++k) {
                int rc = classify_word(bos[i].map[probes[k]], pat(0x61, i), &seen_zero[i]);
                if (rc != CH_OK) {
                    return rc;
                }
            }
        }
        if (seen_zero[0] && seen_zero[1]) {
            if (++settled >= P6_POLLS_AFTER_REVOKE) {
                return CH_OK; /* both mappings read as a placeholder, durably */
            }
        }
        sleep_ms(P6_POLL_MS);
    }
    return CH_NO_REVOKE;
}

static int phase_p6(uint64_t pool, int *fdp, char *detail, size_t detail_len) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        FAIL("pipe", 0, 0);
    }
    uint64_t ctx[CTX_WORDS] = { pool, (uint64_t)pipefd[1] };
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        FAIL("fork", 0, 0);
    }
    if (pid == 0) {
        close(pipefd[0]);
        signal(SIGSEGV, SIG_DFL);
        signal(SIGBUS, SIG_DFL);
        alarm(120);
        _exit(p6_child(ctx, 0));
    }
    close(pipefd[1]);
    /* Wait for the child's mappings to be live and verified. */
    struct pollfd wait = { .fd = pipefd[0], .events = POLLIN };
    char ready = 0;
    int got_ready = poll(&wait, 1, 90000) == 1 && read(pipefd[0], &ready, 1) == 1 && ready == 'R';
    close(pipefd[0]);
    if (!got_ready) {
        struct child_result r;
        kill(pid, SIGKILL);
        wait_child(pid, 10000U, &r);
        if (!r.timed_out && WIFEXITED(r.status) && WEXITSTATUS(r.status) != 0) {
            errno = 0;
            FAIL(child_token(WEXITSTATUS(r.status)), WEXITSTATUS(r.status), 0);
        }
        errno = 0;
        FAIL("child-never-ready", 0, 0);
    }
    /* The restart ioctl runs on the parent's own fd; the worker re-executes
     * itself, so the call may complete or fail with a lost-context errno. Both
     * are recorded, neither is a verdict: the child's mappings are. */
    if (*fdp < 0) {
        *fdp = open_node();
    }
    int restart_rc = *fdp >= 0 ? sim_u64(*fdp, IOCTL_SIM_RESTART_WORKER, 1) : -1;
    int restart_errno = restart_rc == 0 ? 0 : errno;
    struct child_result r;
    wait_child(pid, 120000U, &r);
    const char *revoke = "placeholder";
    errno = 0;
    if (r.timed_out || r.status < 0) {
        FAIL("child-timeout", restart_rc, restart_errno);
    }
    if (faulted(r.status)) {
        revoke = WTERMSIG(r.status) == SIGBUS ? "SIGBUS" : "SIGSEGV";
    } else if (WIFSIGNALED(r.status)) {
        errno = 0;
        FAIL("child-killed-by-signal", WTERMSIG(r.status), 0);
    } else if (WEXITSTATUS(r.status) != 0) {
        errno = 0;
        FAIL(child_token(WEXITSTATUS(r.status)), restart_rc, restart_errno);
    }
    /* A new BO works afterwards, on a reopened node when the old context is
     * gone, and the pool cycled through the old pages shows only zeroes. */
    if (*fdp >= 0) {
        close(*fdp);
        *fdp = -1;
    }
    uint64_t total = pool / 4 * 3;
    struct sweep sweep;
    if (sweep_run(&sweep, total, sweep_bo_bytes(total), 0x62, 90000U) != 0) {
        return -1;
    }
    unsigned bos = sweep.count;
    sweep_release(&sweep);
    snprintf(detail, detail_len, "revoke=%s restart_errno=%d fresh_bos=%u", revoke, restart_errno, bos);
    return 0;
}

/* ---- P7: forged extent reports ------------------------------------------ */

static int phase_p7(int *fdp, char *detail, size_t detail_len) {
    int errnos[FAULT_MODE_COUNT] = { 0 };
    for (int mode = 1; mode <= FAULT_MODE_COUNT; ++mode) {
        struct bo bo;
        if (bo_create_wait(fdp, &bo, 16 * PAGE, 60000U, 0, 1) != 0) {
            return -1;
        }
        if (sim_u64(bo.fd, IOCTL_SIM_FAULT_INJECT, (uint64_t)mode) != 0) {
            FAIL("fault-inject", mode, 0);
        }
        /* The next BO_SHARE (a mapping attempt) carries a forged extent list.
         * Either the offset request or the mmap must fail; a mapping that
         * comes back is the defect. */
        int refused_errno = 0;
        uint64_t offset = 0;
        if (gem_mmap_offset(bo.fd, bo.handle, &offset) != 0) {
            refused_errno = errno;
        } else {
            void *map = mmap(NULL, bo.bytes, PROT_READ | PROT_WRITE, MAP_SHARED, bo.fd, (off_t)offset);
            if (map != MAP_FAILED) {
                munmap(map, bo.bytes);
                (void)sim_u64(bo.fd, IOCTL_SIM_FAULT_INJECT, 0);
                bo_release(&bo);
                errno = 0;
                FAIL("forged-extents-mapped", mode, 0);
            }
            refused_errno = errno;
        }
        errnos[mode - 1] = refused_errno != 0 ? refused_errno : -1;
        (void)sim_u64(bo.fd, IOCTL_SIM_FAULT_INJECT, 0);
        bo_release(&bo);
        /* The refusal must leave a usable system: a clean BO maps and takes a
         * round trip. A forged report may cost the render context, so the node
         * is reopened. */
        if (*fdp >= 0) {
            close(*fdp);
            *fdp = -1;
        }
        struct bo clean;
        if (bo_create_wait(fdp, &clean, 16 * PAGE, 60000U, 1, 1) != 0) {
            return -1;
        }
        int rc = app_to_dvm(&clean, 0x71u + (uint32_t)mode);
        if (rc == 0) {
            rc = dvm_to_app(&clean, 0x81u + (uint32_t)mode);
        }
        bo_release(&clean);
        if (rc != 0) {
            return -1;
        }
    }
    snprintf(detail, detail_len, "modes=%d errnos=%d/%d/%d/%d", FAULT_MODE_COUNT, errnos[0], errnos[1], errnos[2],
             errnos[3]);
    return 0;
}

/* ---- P8: USWC + amdgpu UAPI (CTX/VA/CS/WAIT_CS/INFO/SYNCOBJ) ------------ */

static int phase_p8(int *fdp, char *detail, size_t detail_len) {
    struct bo wc;
    if (bo_create_wait(fdp, &wc, 16 * PAGE, 60000U, 0, 1) != 0) {
        return -1;
    }
    int fd = wc.fd;
    bo_release(&wc);

    /* 1. USWC BO creation, CACHE_INFO=WC, mmap WC round trip. */
    union amdgpu_gem_create create;
    memset(&create, 0, sizeof(create));
    create.in.bo_size = 16 * PAGE;
    create.in.alignment = PAGE;
    create.in.domains = AMDGPU_GEM_DOMAIN_GTT;
    create.in.domain_flags = AMDGPU_GEM_CREATE_CPU_GTT_USWC;
    if (ioctl_retry(fd, IOCTL_GEM_CREATE, &create) != 0 || create.out.handle == 0) {
        FAIL("uswc-create", 0, 0);
    }
    uint32_t handle = create.out.handle;
    struct sim_cache_info cinfo;
    memset(&cinfo, 0, sizeof(cinfo));
    cinfo.handle = handle;
    if (ioctl_retry(fd, IOCTL_SIM_CACHE_INFO, &cinfo) != 0) {
        (void)gem_close(fd, handle);
        FAIL("uswc-cache-info", handle, 0);
    }
    if (cinfo.cache != 1U || (cinfo.domain_flags & AMDGPU_GEM_CREATE_CPU_GTT_USWC) == 0) {
        (void)gem_close(fd, handle);
        FAIL("uswc-cache-mismatch", cinfo.cache, (long long)cinfo.domain_flags);
    }
    uint64_t offset = 0;
    if (gem_mmap_offset(fd, handle, &offset) != 0) {
        (void)gem_close(fd, handle);
        FAIL("uswc-mmap-offset", handle, 0);
    }
    volatile uint32_t *map = mmap(NULL, 16 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)offset);
    if (map == MAP_FAILED) {
        (void)gem_close(fd, handle);
        FAIL("uswc-mmap", handle, 0);
    }
    const uint32_t pat_a = 0x55aa33ccu;
    for (size_t i = 0; i < (16 * PAGE) / sizeof(uint32_t); ++i) {
        map[i] = pat_a;
    }
    uint64_t bad = 0;
    if (sim_verify(fd, handle, pat_a, 0, 16 * PAGE, &bad) != 0 || bad != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("uswc-app-to-dvm", (long long)bad, 0);
    }
    const uint32_t pat_b = 0xa1b2c3d4u;
    if (sim_fill(fd, handle, pat_b, 0, 16 * PAGE) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("uswc-sim-fill", handle, 0);
    }
    for (size_t i = 0; i < (16 * PAGE) / sizeof(uint32_t); ++i) {
        if (map[i] != pat_b) {
            munmap((void *)map, 16 * PAGE);
            (void)gem_close(fd, handle);
            FAIL("uswc-dvm-to-app", (long long)i, (long long)map[i]);
        }
    }

    /* 2. AMDGPU_CTX, GEM_VA, CS, WAIT_CS, INFO (over SPSC ring). */
    struct amdgpu_ctx_req ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.op = 1; /* ALLOC_CTX */
    if (ioctl_retry(fd, IOCTL_AMDGPU_CTX, &ctx) != 0 || ctx.op == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("ctx-alloc", ctx.op, 0);
    }
    uint32_t ctx_id = ctx.op;

    struct amdgpu_gem_va_req va;
    memset(&va, 0, sizeof(va));
    va.handle = handle;
    va.operation = 1; /* MAP */
    va.va_address = 0x10000000ULL;
    va.map_size = 16 * PAGE;
    if (ioctl_retry(fd, IOCTL_AMDGPU_GEM_VA, &va) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("gem-va-map", handle, 0);
    }
    /* Non-zero user pointer array must be refused. */
    va.num_syncobj_handles = 1;
    va.input_fence_syncobj_handles = 0x1000ULL;
    if (ioctl_retry(fd, IOCTL_AMDGPU_GEM_VA, &va) == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("gem-va-ptr-accepted", 0, 0);
    }

    struct amdgpu_cs_req cs;
    memset(&cs, 0, sizeof(cs));
    cs.ctx_id = ctx_id;
    if (ioctl_retry(fd, IOCTL_AMDGPU_CS, &cs) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("cs-submit", ctx_id, 0);
    }
    uint64_t seq = 0;
    memcpy(&seq, &cs, sizeof(seq));
    if (seq == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("cs-zero-seq", ctx_id, 0);
    }
    struct amdgpu_cs_req bad_cs;
    memset(&bad_cs, 0, sizeof(bad_cs));
    bad_cs.ctx_id = ctx_id;
    bad_cs.num_chunks = 1;
    bad_cs.chunks = 0x1000ULL;
    if (ioctl_retry(fd, IOCTL_AMDGPU_CS, &bad_cs) == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("cs-ptr-accepted", ctx_id, 0);
    }

    struct amdgpu_wait_cs_req wait_cs;
    memset(&wait_cs, 0, sizeof(wait_cs));
    wait_cs.handle = seq;
    wait_cs.ctx_id = ctx_id;
    if (ioctl_retry(fd, IOCTL_AMDGPU_WAIT_CS, &wait_cs) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("wait-cs", (long long)seq, ctx_id);
    }

    uint32_t working = 0;
    struct amdgpu_info_req info;
    memset(&info, 0, sizeof(info));
    info.return_pointer = (uintptr_t)&working;
    info.return_size = sizeof(working);
    info.query = AMDGPU_INFO_ACCEL_WORKING;
    if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) != 0 || working != 1U) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("info-accel-working", working, 0);
    }
    uint64_t mem_info[2] = { 0, 0 };
    memset(&info, 0, sizeof(info));
    info.return_pointer = (uintptr_t)mem_info;
    info.return_size = sizeof(mem_info);
    info.query = AMDGPU_INFO_MEMORY;
    if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) != 0 || mem_info[0] == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("info-memory", (long long)mem_info[0], 0);
    }
    /* Register read query must be refused. */
    memset(&info, 0, sizeof(info));
    info.return_pointer = (uintptr_t)&working;
    info.return_size = sizeof(working);
    info.query = AMDGPU_INFO_READ_MMR_REG;
    if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("info-mmr-accepted", 0, 0);
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.op = 2; /* FREE_CTX */
    ctx.ctx_id = ctx_id;
    if (ioctl_retry(fd, IOCTL_AMDGPU_CTX, &ctx) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("ctx-free", ctx_id, 0);
    }

    /* 3. DRM core SYNCOBJ lifecycle via inline handle-list marshaling. */
    struct syncobj_create_req sc = { 0 };
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_CREATE, &sc) != 0 || sc.handle == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-create", sc.handle, 0);
    }
    uint32_t sh = sc.handle;
    struct syncobj_wait_req sw;
    memset(&sw, 0, sizeof(sw));
    sw.handles = (uintptr_t)&sh;
    sw.count_handles = 1;
    sw.flags = (1U << 1); /* DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT */
    sw.timeout_nsec = 0;
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_WAIT, &sw) == 0 || errno != ETIME) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-wait-unsignaled", errno, 0);
    }
    struct syncobj_array_req sa = { .handles = (uintptr_t)&sh, .count_handles = 1 };
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_SIGNAL, &sa) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-signal", sh, 0);
    }
    memset(&sw, 0, sizeof(sw));
    sw.handles = (uintptr_t)&sh;
    sw.count_handles = 1;
    sw.timeout_nsec = 0;
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_WAIT, &sw) != 0 || sw.first_signaled != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-wait-signaled", sw.first_signaled, 0);
    }
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_RESET, &sa) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-reset", sh, 0);
    }
    memset(&sw, 0, sizeof(sw));
    sw.handles = (uintptr_t)&sh;
    sw.count_handles = 1;
    sw.flags = (1U << 1); /* DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT */
    sw.timeout_nsec = 0;
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_WAIT, &sw) == 0 || errno != ETIME) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-wait-reset", errno, 0);
    }
    struct syncobj_handle_req shfd = { .handle = sh };
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_HANDLE_TO_FD, &shfd) == 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-handle-to-fd-accepted", sh, 0);
    }
    struct syncobj_destroy_req sd = { .handle = sh };
    if (ioctl_retry(fd, IOCTL_SYNCOBJ_DESTROY, &sd) != 0) {
        munmap((void *)map, 16 * PAGE);
        (void)gem_close(fd, handle);
        FAIL("syncobj-destroy", sh, 0);
    }

    munmap((void *)map, 16 * PAGE);
    (void)gem_close(fd, handle);
    snprintf(detail, detail_len, "cache=wc cs_seq=%llu working=%u syncobj=ok",
             (unsigned long long)seq, working);
    return 0;
}

/* ---- driver ------------------------------------------------------------- */

#define RUN_PHASE(name, call) \
    do { \
        char detail[160] = ""; \
        memset(&g_fail, 0, sizeof(g_fail)); \
        errno = 0; \
        if ((call) == 0) { \
            phase_ok(name, "%s", detail); \
        } else { \
            phase_fail(name); \
        } \
        /* Each phase starts on a fresh render fd and therefore a fresh grant. */ \
        if (fd >= 0) { \
            close(fd); \
            fd = -1; \
        } \
    } while (0)

static int pool_bench_cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t pool_bench_ns(struct timespec a, struct timespec b) {
    return (uint64_t)(b.tv_sec - a.tv_sec) * 1000000000ULL + (uint64_t)(b.tv_nsec - a.tv_nsec);
}

static void pool_bench_report(const char *op, uint64_t *samples, unsigned n, uint64_t sum) {
    qsort(samples, n, sizeof(uint64_t), pool_bench_cmp_u64);
    say("gpupool-bench: op=%s n=%u min_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu avg_ns=%llu",
        op, n, (unsigned long long)samples[0], (unsigned long long)samples[n / 2],
        (unsigned long long)samples[(n * 95) / 100], (unsigned long long)samples[(n * 99) / 100],
        (unsigned long long)samples[n - 1], (unsigned long long)(sum / n));
}

static void run_pool_rpc_bench(void) {
    enum { N_BURST = 2000, N_WARM = 200, N_GAP = 100, N_CTX = 500, N_SYNC = 200, N_GEM = 200, N_OPEN = 50 };
    static uint64_t samples[N_BURST];
    struct timespec t0, t1;
    uint64_t sum = 0;
    int fd = open_node();
    if (fd < 0) { say("gpupool-bench: open failed errno=%d", errno); return; }

    uint32_t working = 0;
    struct amdgpu_info_req info = { .return_pointer = (uintptr_t)&working, .return_size = sizeof(working), .query = AMDGPU_INFO_ACCEL_WORKING };
    for (unsigned i = 0; i < N_WARM; ++i)
        if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) != 0) { close(fd); say("gpupool-bench: info warmup fail"); return; }
    for (unsigned i = 0; i < N_BURST; ++i) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) != 0) { close(fd); say("gpupool-bench: info burst fail"); return; }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("info_ctx_ring", samples, N_BURST, sum);

    sum = 0;
    for (unsigned i = 0; i < 10; ++i) { usleep(1000U); (void)ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info); }
    for (unsigned i = 0; i < N_GAP; ++i) {
        usleep(1000U);
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (ioctl_retry(fd, IOCTL_AMDGPU_INFO, &info) != 0) { close(fd); say("gpupool-bench: info gap fail"); return; }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("info_ctx_gap1ms", samples, N_GAP, sum);

    sum = 0;
    for (unsigned i = 0; i < 50; ++i) {
        struct amdgpu_ctx_req c = { .op = 1 };
        if (ioctl_retry(fd, IOCTL_AMDGPU_CTX, &c) == 0) {
            struct amdgpu_ctx_req f = { .op = 2, .ctx_id = c.op };
            (void)ioctl_retry(fd, IOCTL_AMDGPU_CTX, &f);
        }
    }
    for (unsigned i = 0; i < N_CTX; ++i) {
        struct amdgpu_ctx_req c = { .op = 1 };
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (ioctl_retry(fd, IOCTL_AMDGPU_CTX, &c) != 0) { close(fd); say("gpupool-bench: ctx alloc fail"); return; }
        struct amdgpu_ctx_req f = { .op = 2, .ctx_id = c.op };
        if (ioctl_retry(fd, IOCTL_AMDGPU_CTX, &f) != 0) { close(fd); say("gpupool-bench: ctx free fail"); return; }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("ctx_alloc_free", samples, N_CTX, sum);

    sum = 0;
    for (unsigned i = 0; i < 20; ++i) {
        struct syncobj_create_req sc = { 0 };
        if (ioctl_retry(fd, IOCTL_SYNCOBJ_CREATE, &sc) == 0) {
            uint32_t sh = sc.handle;
            struct syncobj_array_req sa = { .handles = (uintptr_t)&sh, .count_handles = 1 };
            struct syncobj_wait_req sw = { .handles = (uintptr_t)&sh, .count_handles = 1 };
            struct syncobj_destroy_req sd = { .handle = sh };
            (void)ioctl_retry(fd, IOCTL_SYNCOBJ_SIGNAL, &sa);
            (void)ioctl_retry(fd, IOCTL_SYNCOBJ_WAIT, &sw);
            (void)ioctl_retry(fd, IOCTL_SYNCOBJ_DESTROY, &sd);
        }
    }
    for (unsigned i = 0; i < N_SYNC; ++i) {
        struct syncobj_create_req sc = { 0 };
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (ioctl_retry(fd, IOCTL_SYNCOBJ_CREATE, &sc) != 0) { close(fd); say("gpupool-bench: sync create fail"); return; }
        uint32_t sh = sc.handle;
        struct syncobj_array_req sa = { .handles = (uintptr_t)&sh, .count_handles = 1 };
        struct syncobj_wait_req sw = { .handles = (uintptr_t)&sh, .count_handles = 1 };
        struct syncobj_destroy_req sd = { .handle = sh };
        if (ioctl_retry(fd, IOCTL_SYNCOBJ_SIGNAL, &sa) != 0 ||
            ioctl_retry(fd, IOCTL_SYNCOBJ_WAIT, &sw) != 0 ||
            ioctl_retry(fd, IOCTL_SYNCOBJ_DESTROY, &sd) != 0) {
            close(fd); say("gpupool-bench: sync cycle fail"); return;
        }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("syncobj_cycle", samples, N_SYNC, sum);

    sum = 0;
    for (unsigned i = 0; i < 20; ++i) {
        uint32_t h = 0;
        if (gem_create(fd, PAGE, &h) == 0) (void)gem_close(fd, h);
    }
    for (unsigned i = 0; i < N_GEM; ++i) {
        uint32_t h = 0;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        if (gem_create(fd, PAGE, &h) != 0 || gem_close(fd, h) != 0) { close(fd); say("gpupool-bench: gem fail"); return; }
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("gem_create_close", samples, N_GEM, sum);
    close(fd);

    sum = 0;
    for (unsigned i = 0; i < 5; ++i) {
        int cfd = open_node();
        if (cfd >= 0) { (void)ioctl_retry(cfd, IOCTL_AMDGPU_INFO, &info); close(cfd); }
    }
    for (unsigned i = 0; i < N_OPEN; ++i) {
        clock_gettime(CLOCK_MONOTONIC, &t0);
        int cfd = open_node();
        if (cfd < 0 || ioctl_retry(cfd, IOCTL_AMDGPU_INFO, &info) != 0) { if (cfd >= 0) close(cfd); say("gpupool-bench: open fail"); return; }
        close(cfd);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        samples[i] = pool_bench_ns(t0, t1);
        sum += samples[i];
    }
    pool_bench_report("open_info_close", samples, N_OPEN, sum);
}

int main(void) {
    uint64_t pool = read_contract();
    if (pool == 0) {
        return 0;
    }
    if (pool < 16 * MIB || pool % (2 * MIB) != 0) {
        say("GPUPOOL_PROBE phase=P1 result=fail reason=bad-pool-size a=%llu b=0 errno=0", (unsigned long long)pool);
        say("GPUPOOL_PROBE done phases=8 ok=0 failures=1");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    say("GPUPOOL_PROBE start pool_bytes=%llu", (unsigned long long)pool);

    int fd = -1;
    RUN_PHASE("P1", phase_p1(pool, &fd, detail, sizeof(detail)));
    RUN_PHASE("P2", phase_p2(pool, &fd, detail, sizeof(detail)));
    RUN_PHASE("P3", phase_p3(pool, detail, sizeof(detail)));
    RUN_PHASE("P4", phase_p4(pool, detail, sizeof(detail)));
    RUN_PHASE("P5", phase_p5(&fd, detail, sizeof(detail)));
    RUN_PHASE("P6", phase_p6(pool, &fd, detail, sizeof(detail)));
    RUN_PHASE("P7", phase_p7(&fd, detail, sizeof(detail)));
    RUN_PHASE("P8", phase_p8(&fd, detail, sizeof(detail)));
    run_pool_rpc_bench();

    say("GPUPOOL_PROBE done phases=8 ok=%d failures=%d", phases_ok, phases_failed);
    return phases_failed == 0 ? 0 : 1;
}
