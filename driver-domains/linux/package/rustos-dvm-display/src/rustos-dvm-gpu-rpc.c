/* RustOS GPU render RPC worker for the Linux driver domain.
 *
 * Serves the RSDVMGR1 ivshmem channel: RustOS forwards the Linux virtio-gpu
 * render-node surface (DRM_IOCTL_VIRTGPU_*) one operation at a time and this
 * worker replays it on a real virtio-gpu render fd, one fd per RustOS DRM file
 * session. The operation words are documented in
 * libs/driver-domain-protocol/src/gpu_rpc.rs; every request is re-validated
 * here because the ring is written by the other domain.
 *
 * Threads: the main thread drains the request ring and queues jobs; a bounded
 * worker pool executes (possibly blocking) ioctls; one watcher thread polls
 * execbuffer sync_files and posts FENCE_SIGNAL completions. All completion
 * producers serialize on one mutex because the ring has a single producer
 * cursor.
 *
 * The worker advertises readiness (DVM_READY + capset mask) only after the
 * virtio-gpu render node reports 3D with a virgl capset, so RustOS never
 * admits an application to a renderer that cannot exist.
 *
 * Native render-node (GPU pool) mode: when the kernel command line carries
 * `rustos_gpu_pool_window=<hex rustos gpa>[,<hex bytes>[,<node>[,<hex dvm gpa>]]]`
 * the worker serves the amdgpu UAPI instead of virtio-gpu. A context created
 * with CONTEXT_CREATE capset 0 (CONTEXT_NATIVE) owns one render fd (amdgpu, or
 * the pool simulator in a test build) and is served by DRM_IOCTL (a four-entry
 * whitelist: GEM_CREATE, GEM_MMAP, GEM_CLOSE and, test builds only, the
 * simulator ioctls), BO_SHARE, BO_UNSHARE and POOL_RELEASE_GENERATION. Leases
 * are owned by /dev/rustos_gpu_share (rustos_dvm_gpu_share.c), not by this
 * process or by a render fd, so a worker death never unpins. The omitted
 * bytes/node/dvm-gpa fields are derived from the DVM's own NUMA topology: the
 * node is the highest-numbered node with memory (at least two must exist) and
 * the range is that node's contiguous online memory blocks.
 */
#define _GNU_SOURCE
#include <drm/virtgpu_drm.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <linux/sync_file.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <xf86drm.h>

#include "rustos-dvm-gpu-pool-abi.h"

#define TAG "rustos-dvm-gpu-rpc"
#define UIO_NAME "rustos-dvm-gpu-rpc"

#define MAGIC "RSDVMGR1"
#define VERSION 1U
#define HEADER_BYTES 4096U
#define RECORD_BYTES 128U
#define RING_DEPTH 64U
#define SLOT_BYTES (1024U * 1024U)
#define SLOT_COUNT 48U
#define APERTURE_BYTES (64ULL * 1024ULL * 1024ULL)
#define REQUEST_RING_OFFSET HEADER_BYTES
#define COMPLETION_RING_OFFSET (REQUEST_RING_OFFSET + RING_DEPTH * RECORD_BYTES)
#define DATA_OFFSET (64ULL * 1024ULL)

#define OFF_FLAGS 40U
#define OFF_GENERATION 48U
#define OFF_CAPSET_MASK 56U
#define OFF_IDENTITY 64U
#define IDENTITY_BYTES 16U
#define OFF_REQ_PRODUCER 0x100U
#define OFF_REQ_CONSUMER 0x140U
#define OFF_CMP_PRODUCER 0x180U
#define OFF_CMP_CONSUMER 0x1c0U
#define OFF_POOL 128U
#define OFF_QUIESCENT 0x200U
#define OFF_EPOCH 0x240U
#define OFF_REQ_DOORBELL_SUPPRESSED 0x280U
#define OFF_CMP_DOORBELL_SUPPRESSED 0x2c0U
#define FLAG_RUSTOS_READY 1U
#define FLAG_DVM_READY 2U
#define FLAG_POOL_READY 4U
#define FLAG_POOL_SIM 8U
#define FLAG_CTX_RINGS 16U
#define ADMITTED_CAPSETS ((1ULL << 1) | (1ULL << 2))

#define OP_GETPARAM 1U
#define OP_GET_CAPS 2U
#define OP_CONTEXT_CREATE 3U
#define OP_CONTEXT_DESTROY 4U
#define OP_RESOURCE_CREATE 5U
#define OP_RESOURCE_DESTROY 6U
#define OP_TRANSFER_TO_HOST 7U
#define OP_TRANSFER_FROM_HOST 8U
#define OP_EXECBUFFER 9U
#define OP_WAIT 10U
#define OP_FENCE_SIGNAL 11U
#define OP_PRIME_EXPORT 12U
#define OP_PRIME_RELEASE 13U
#define OP_PRIME_IMPORT 14U
#define OP_DRM_IOCTL 15U
#define OP_BO_SHARE 16U
#define OP_BO_UNSHARE 17U
#define OP_POOL_RELEASE_GENERATION 18U
#define OP_CTX_RING_ATTACH 19U
#define OP_CTX_RING_DETACH 20U
#define OP_SYNCOBJ_EXPORT_SYNC_FILE 21U
#define CONTEXT_NATIVE 0U
#define NO_SLOT 0xffffffffU
#define TRANSFER_IOCTL 1U
#define TRANSFER_COPY 2U
#define MAX_EXEC_HANDLES 4096U
#define MAX_CAPS_BYTES (64U * 1024U)

#define MAX_CONTEXTS 64U
#define MAX_CONTEXT_RESOURCES 4096U
#define MAX_PRIME_EXPORTS 512U
#define MAX_PRIME_CLIENTS 16U
#define PRIME_SOCKET_DIR "/run/rustos-dvm"
#define PRIME_SOCKET_PATH "/run/rustos-dvm/gpu-rpc-prime.sock"
/* High bit in req[0] requests a liveness probe without duping an fd; must
 * match GPU_PRIME_REQ_FLAG_CHECK_ALIVE in rustos-dvm-gpu-runtime.c. */
#define PRIME_REQ_FLAG_CHECK_ALIVE (1ULL << 63)
#define MAX_FENCES 256U
#define JOB_QUEUE 128U
#define WORKERS 8U
#define RENDER_WAIT_MS 60000
#define COMPLETION_WAIT_MS 5000

struct request {
    uint16_t op;
    uint16_t flags;
    uint32_t context;
    uint64_t ticket;
    uint32_t slot;
    uint32_t payload_bytes;
    uint32_t response_capacity;
    uint64_t args[12];
    /* Non-zero only for blocking inline requests dispatched off a ctx SPSC ring. */
    bool from_ctx_ring;
    uint8_t inline_req[RUSTOS_GPU_RPC_INLINE_REQ_MAX_BYTES];
};

struct completion {
    uint16_t op;
    uint32_t context;
    uint64_t ticket;
    int32_t status;
    uint32_t payload_bytes;
    uint64_t results[12];
};

struct context_resource {
    uint32_t bo_handle;
    uint32_t res_handle;
    uint32_t format;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t size;
    /* Native backend: page-rounded BO size, whether the BO may be shared
     * (GTT-only, CPU-accessible, within the BO limit), USWC attribute, and
     * whether VM_ALWAYS_VALID was stripped so dma-buf export succeeds. */
    uint64_t bytes;
    bool shareable;
    bool write_combine;
    bool stripped_vm_always_valid;
    /* Whole-object CPU mapping kept for TRANSFER_COPY until the handle leaves
     * the table. Remapping per chunk cost a MAP ioctl, a fresh first-touch
     * fault per page and an munmap shootdown on every 1 MiB of 4K video. */
    void *map;
    size_t map_len;
};

struct context {
    bool used;
    uint32_t id;
    int fd;
    unsigned refs;
    bool dying;
    /* Created with CONTEXT_NATIVE: DRM_IOCTL/BO_SHARE are served. */
    bool native;
    /* Attached per-context lock-free SPSC ring (NULL if not attached). */
    uint32_t ctx_ring_slot;
    uint8_t *ctx_ring_base;
    pthread_mutex_t cmp_lock;
    /* Reusable extent scratch buffer for BO_SHARE (eliminates calloc/free). */
    struct rustos_gpu_share_extent *share_extents;
    size_t share_extents_cap;
    pthread_mutex_t serial;
    struct context_resource *res_table;
    size_t res_count;
    size_t res_cap;
    /* Work this RustOS context submitted: the evidence that an application
     * (Chrome's GPU process, say) really rendered through the host GPU. */
    uint64_t execbuffers;
    uint64_t resources;
};

struct prime_export {
    bool used;
    bool write_combine;
    uint64_t export_id;
    uint64_t generation;
    int dmabuf_fd;
    uint64_t size_bytes;
    uint32_t width;
    uint32_t height;
    uint32_t stride;
    uint32_t format;
};

struct fence {
    bool used;
    int fd;
    uint32_t context;
    uint64_t ticket;
};

static volatile sig_atomic_t stop_requested;
static uint8_t *base;
static int uio_fd = -1;
static char render_path[PATH_MAX];
/* PCI identity of the virtio-gpu device behind `render_path`, published for
 * RustOS in the header (little-endian, see `DvmGpuRpcIdentity`). */
static uint8_t render_identity[IDENTITY_BYTES];

static pthread_mutex_t completion_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t context_lock = PTHREAD_MUTEX_INITIALIZER;
static struct context contexts[MAX_CONTEXTS];
static unsigned active_ctx_rings;
static uint64_t active_ctx_ring_mask;

struct job {
    struct request req;
    bool is_parallel_copy;
    bool is_wait;
    bool is_global;
    uint32_t bo_handle;
    uint64_t offset;
    uint64_t end;
};

struct active_job {
    bool used;
    uint32_t context;
    uint32_t bo_handle;
    uint64_t offset;
    uint64_t end;
    bool is_parallel_copy;
    bool is_wait;
    bool is_global;
};

#define INLINE_SLOT WORKERS

static pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t job_ready = PTHREAD_COND_INITIALIZER;
static pthread_cond_t job_space = PTHREAD_COND_INITIALIZER;
static struct job jobs[JOB_QUEUE];
static struct active_job active_jobs[WORKERS + 1U];
static unsigned job_head;
static unsigned job_count;

static pthread_mutex_t fence_lock = PTHREAD_MUTEX_INITIALIZER;
static struct fence fences[MAX_FENCES];
static int fence_wake = -1;

static uint64_t current_generation;
static pthread_mutex_t prime_lock = PTHREAD_MUTEX_INITIALIZER;
static struct prime_export prime_exports[MAX_PRIME_EXPORTS];
static uint64_t next_prime_export_id = 1ULL;
static int prime_listen_fd = -1;

static uint64_t now_ms(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

static uint64_t now_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;
}

static inline void cpu_relax(void)
{
#if defined(__x86_64__)
    __builtin_ia32_pause();
#endif
}

static void on_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

/* Shared-memory words. The aperture is a write-back mapping shared with
 * RustOS, so release/acquire atomics order the cursors; the sfence is kept for
 * the non-temporal-free memcpy stores that precede a cursor publication. */
static inline void store_fence(void)
{
#if defined(__x86_64__)
    __builtin_ia32_sfence();
#endif
    __atomic_thread_fence(__ATOMIC_RELEASE);
}

static inline uint64_t load64(uint32_t offset)
{
    return __atomic_load_n((uint64_t *)(void *)(base + offset), __ATOMIC_ACQUIRE);
}

static inline void store64(uint32_t offset, uint64_t value)
{
    store_fence();
    __atomic_store_n((uint64_t *)(void *)(base + offset), value, __ATOMIC_RELEASE);
}

static inline void store64_wb(uint32_t offset, uint64_t value)
{
    /* BAR2 is write-back on both sides; Release orders prior ring writes. */
    __atomic_store_n((uint64_t *)(void *)(base + offset), value, __ATOMIC_RELEASE);
}

static inline uint16_t get16(const uint8_t *bytes, size_t at)
{
    uint16_t value;
    memcpy(&value, bytes + at, sizeof(value));
    return value;
}

static inline uint32_t get32(const uint8_t *bytes, size_t at)
{
    uint32_t value;
    memcpy(&value, bytes + at, sizeof(value));
    return value;
}

static inline uint64_t get64(const uint8_t *bytes, size_t at)
{
    uint64_t value;
    memcpy(&value, bytes + at, sizeof(value));
    return value;
}

static inline void put32(uint8_t *bytes, size_t at, uint32_t value)
{
    memcpy(bytes + at, &value, sizeof(value));
}

static uint8_t *slot_pointer(uint32_t slot)
{
    return base + DATA_OFFSET + (uint64_t)slot * SLOT_BYTES;
}

static void ring_doorbell(void)
{
    int32_t one = 1;
    ssize_t count;

    do {
        count = write(uio_fd, &one, sizeof(one));
    } while (count < 0 && errno == EINTR);
}

static inline void ring_completion_doorbell_if_needed(void)
{
    /* ORDERING: completion record and Release cursor are published before
     * this SeqCst fence, matching RustOS's store(0, Release) + SeqCst +
     * recheck in arm_cmp_sleep(). Only exact value 1 suppresses. */
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n((uint32_t *)(void *)(base + OFF_CMP_DOORBELL_SUPPRESSED),
                        __ATOMIC_ACQUIRE) == 1U)
        return;
    ring_doorbell();
}

static inline void set_req_doorbell_suppressed(bool *state, uint32_t value)
{
    if ((*state ? 1U : 0U) == value)
        return;
    __atomic_store_n((uint32_t *)(void *)(base + OFF_REQ_DOORBELL_SUPPRESSED),
                     value, __ATOMIC_RELEASE);
    *state = (value != 0U);
}

static int checked_ioctl(int fd, unsigned long request, void *argument)
{
    int result;

    do {
        result = ioctl(fd, request, argument);
    } while (result < 0 && (errno == EINTR || errno == EAGAIN));
    return result < 0 ? -errno : 0;
}

/* ---- completion ring --------------------------------------------------- */

static int post_completion(const struct completion *completion)
{
    uint8_t record[RECORD_BYTES];
    uint64_t deadline = 0ULL;
    int result = 0;

    memset(record, 0, sizeof(record));
    memcpy(record + 0, &completion->op, sizeof(completion->op));
    memcpy(record + 4, &completion->context, sizeof(completion->context));
    memcpy(record + 8, &completion->ticket, sizeof(completion->ticket));
    memcpy(record + 16, &completion->status, sizeof(completion->status));
    put32(record, 20, completion->payload_bytes);
    memcpy(record + 32, completion->results, sizeof(completion->results));

    pthread_mutex_lock(&completion_lock);
    for (;;) {
        const uint64_t producer = load64(OFF_CMP_PRODUCER);
        const uint64_t consumer = load64(OFF_CMP_CONSUMER);

        if (consumer > producer || producer - consumer > RING_DEPTH) {
            result = -EPROTO;
            break;
        }
        if (producer - consumer < RING_DEPTH) {
            memcpy(base + COMPLETION_RING_OFFSET + (producer % RING_DEPTH) * RECORD_BYTES, record,
                   sizeof(record));
            store64_wb(OFF_CMP_PRODUCER, producer + 1U);
            break;
        }
        if (deadline == 0ULL)
            deadline = now_ms() + COMPLETION_WAIT_MS;
        if (now_ms() >= deadline || stop_requested) {
            result = -ETIMEDOUT;
            break;
        }
        pthread_mutex_unlock(&completion_lock);
        usleep(200);
        pthread_mutex_lock(&completion_lock);
    }
    pthread_mutex_unlock(&completion_lock);
    if (result == 0)
        ring_completion_doorbell_if_needed();
    else
        fprintf(stderr, TAG ": completion ring unusable (%d) op=%u ticket=%llu\n", result, completion->op,
                (unsigned long long)completion->ticket);
    return result;
}

static void complete(const struct request *request, int32_t status, uint32_t payload_bytes, const uint64_t *results,
                     size_t result_count)
{
    struct completion completion;

    memset(&completion, 0, sizeof(completion));
    completion.op = request->op;
    completion.context = request->context;
    completion.ticket = request->ticket;
    completion.status = status;
    completion.payload_bytes = payload_bytes;
    for (size_t i = 0; i < result_count && i < 12U; ++i)
        completion.results[i] = results[i];
    (void)post_completion(&completion);
}

/* ---- contexts ----------------------------------------------------------- */

static struct context *context_acquire(uint32_t id, bool create)
{
    struct context *found = NULL;
    struct context *free_slot = NULL;

    pthread_mutex_lock(&context_lock);
    for (unsigned i = 0; i < MAX_CONTEXTS; ++i) {
        if (contexts[i].used && contexts[i].id == id && !contexts[i].dying) {
            found = &contexts[i];
            break;
        }
        if (!contexts[i].used && free_slot == NULL)
            free_slot = &contexts[i];
    }
    if (found == NULL && create && free_slot != NULL) {
        const int fd = open(render_path, O_RDWR | O_CLOEXEC | O_NOFOLLOW);

        if (fd >= 0) {
            memset(free_slot, 0, sizeof(*free_slot));
            free_slot->used = true;
            free_slot->id = id;
            free_slot->fd = fd;
            pthread_mutex_init(&free_slot->serial, NULL);
            pthread_mutex_init(&free_slot->cmp_lock, NULL);
            found = free_slot;
        }
    }
    if (found != NULL)
        found->refs++;
    pthread_mutex_unlock(&context_lock);
    return found;
}

/* context_lock held with zero refs: no worker can still update the stats or
 * use the serial mutex, even when the caller abandoned an ioctl. */
static void resource_forget_map(struct context_resource *item)
{
    if (item->map_len != 0U)
        munmap(item->map, item->map_len);
    item->map = NULL;
    item->map_len = 0U;
}

struct pool_config {
    uint64_t gpa;     /* RustOS physical address of the window */
    uint64_t bytes;
    uint64_t dvm_gpa; /* DVM physical address of the same bytes */
    uint32_t node;
};

static bool pool_virtio;
static bool pool_sim;
static int share_fd = -1;
static struct pool_config pool;
static uint64_t last_epoch;
static _Atomic uint32_t pool_enomem_logs;

static unsigned prime_used_count(void);

static uint64_t read_pool_node_free_kib(uint32_t node)
{
    char path[96];
    char line[160];
    FILE *file;
    uint64_t free_kib = 0ULL;

    snprintf(path, sizeof(path), "/sys/devices/system/node/node%u/meminfo", node);
    file = fopen(path, "re");
    if (file == NULL)
        return 0ULL;
    while (fgets(line, sizeof(line), file) != NULL) {
        unsigned long long val = 0ULL;

        if (sscanf(line, "Node %*u MemFree: %llu kB", &val) == 1) {
            free_kib = (uint64_t)val;
            break;
        }
    }
    fclose(file);
    return free_kib;
}

static void log_pool_state(const char *tag, uint32_t context_id, int status, uint64_t req_bytes)
{
    struct rustos_gpu_share_stats stats;
    unsigned prime_used = 0U;
    uint64_t free_kib = 0ULL;

    if (!pool_virtio)
        return;
    memset(&stats, 0, sizeof(stats));
    if (share_fd >= 0)
        (void)checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_STATS, &stats);
    prime_used = prime_used_count();
    free_kib = read_pool_node_free_kib(pool.node);
    fprintf(stderr,
            TAG ": pool-diag reason=%s ctx=%u status=%d req=%llu share_live=%llu share_pages=%llu "
                "share_att=%llu share_rel=%llu share_ref=%llu outside=%llu prime_used=%u n%u_free_kib=%llu\n",
            tag, context_id, status, (unsigned long long)req_bytes,
            (unsigned long long)stats.live_shares, (unsigned long long)stats.live_pages,
            (unsigned long long)stats.attaches, (unsigned long long)stats.releases,
            (unsigned long long)stats.refused_attaches, (unsigned long long)stats.pages_outside_window,
            prime_used, pool.node, (unsigned long long)free_kib);
}

static void context_close_locked(struct context *context)
{
    if (pool_virtio && context->resources > 0ULL) {
        struct rustos_gpu_share_stats stats;

        memset(&stats, 0, sizeof(stats));
        if (share_fd >= 0)
            (void)checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_STATS, &stats);
        fprintf(stderr,
                TAG ": context %u closed execbuffers=%llu resources=%llu "
                    "share_live=%llu share_pages=%llu prime_used=%u n%u_free_kib=%llu\n",
                context->id, (unsigned long long)context->execbuffers,
                (unsigned long long)context->resources,
                (unsigned long long)stats.live_shares, (unsigned long long)stats.live_pages,
                prime_used_count(), pool.node, (unsigned long long)read_pool_node_free_kib(pool.node));
    } else {
        fprintf(stderr, TAG ": context %u closed execbuffers=%llu resources=%llu\n", context->id,
                (unsigned long long)context->execbuffers, (unsigned long long)context->resources);
    }
    for (size_t i = 0; i < context->res_count; ++i)
        resource_forget_map(&context->res_table[i]);
    if (context->ctx_ring_base != NULL) {
        const unsigned idx = (unsigned)(context - contexts);
        __atomic_store_n((uint32_t *)(void *)(context->ctx_ring_base + RUSTOS_GPU_RPC_CTX_HDR_STATE),
                         RUSTOS_GPU_RPC_CTX_RING_STATE_REVOKED, __ATOMIC_RELEASE);
        context->ctx_ring_base = NULL;
        if (idx < MAX_CONTEXTS)
            __atomic_fetch_and(&active_ctx_ring_mask, ~(1ULL << idx), __ATOMIC_RELEASE);
        if (active_ctx_rings > 0U)
            __atomic_fetch_sub(&active_ctx_rings, 1U, __ATOMIC_RELEASE);
    }
    free(context->share_extents);
    close(context->fd);
    free(context->res_table);
    pthread_mutex_destroy(&context->cmp_lock);
    pthread_mutex_destroy(&context->serial);
    memset(context, 0, sizeof(*context));
}

static int context_record_resource(struct context *ctx, const struct context_resource *item)
{
    for (size_t i = 0; i < ctx->res_count; ++i) {
        if (ctx->res_table[i].bo_handle == item->bo_handle) {
            resource_forget_map(&ctx->res_table[i]);
            ctx->res_table[i] = *item;
            ctx->res_table[i].map = NULL;
            ctx->res_table[i].map_len = 0U;
            return 0;
        }
    }
    if (ctx->res_count >= MAX_CONTEXT_RESOURCES)
        return -ENOSPC;
    if (ctx->res_count == ctx->res_cap) {
        const size_t new_cap = ctx->res_cap == 0U ? 32U : ctx->res_cap * 2U;
        const size_t bounded_cap = new_cap > MAX_CONTEXT_RESOURCES ? MAX_CONTEXT_RESOURCES : new_cap;
        struct context_resource *next = realloc(ctx->res_table, bounded_cap * sizeof(*next));

        if (next == NULL)
            return -ENOMEM;
        ctx->res_table = next;
        ctx->res_cap = bounded_cap;
    }
    ctx->res_table[ctx->res_count] = *item;
    ctx->res_table[ctx->res_count].map = NULL;
    ctx->res_table[ctx->res_count].map_len = 0U;
    ctx->res_count++;
    return 0;
}

static bool context_find_resource(const struct context *ctx, uint32_t bo_handle, struct context_resource *out)
{
    for (size_t i = 0; i < ctx->res_count; ++i) {
        if (ctx->res_table[i].bo_handle == bo_handle) {
            *out = ctx->res_table[i];
            return true;
        }
    }
    memset(out, 0, sizeof(*out));
    return false;
}

static void context_remove_resource(struct context *ctx, uint32_t bo_handle)
{
    for (size_t i = 0; i < ctx->res_count; ++i) {
        if (ctx->res_table[i].bo_handle == bo_handle) {
            resource_forget_map(&ctx->res_table[i]);
            ctx->res_table[i] = ctx->res_table[ctx->res_count - 1U];
            ctx->res_count--;
            return;
        }
    }
}

/* ---- PRIME DMA-BUF registry & DVM-local socket -------------------------- */

static int libdrm_err(int ret)
{
    if (ret == 0)
        return 0;
    if (ret < -1)
        return ret;
    return errno != 0 ? -errno : -EIO;
}

static int prime_register(int dmabuf_fd, uint64_t size_bytes, const struct context_resource *meta,
                          uint64_t *export_id_out)
{
    int result = -ENOSPC;

    pthread_mutex_lock(&prime_lock);
    for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i) {
        if (!prime_exports[i].used) {
            const uint64_t export_id = next_prime_export_id++;

            if (next_prime_export_id == 0ULL)
                next_prime_export_id = 1ULL;
            prime_exports[i] = (struct prime_export){
                .used = true,
                .write_combine = meta->write_combine,
                .export_id = export_id,
                .generation = current_generation,
                .dmabuf_fd = dmabuf_fd,
                .size_bytes = size_bytes,
                .width = meta->width,
                .height = meta->height,
                .stride = meta->stride,
                .format = meta->format,
            };
            *export_id_out = export_id;
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&prime_lock);
    return result;
}

static int prime_release_id(uint64_t export_id, uint64_t expected_generation)
{
    pthread_mutex_lock(&prime_lock);
    if (expected_generation == current_generation) {
        for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i) {
            if (prime_exports[i].used && prime_exports[i].export_id == export_id) {
                close(prime_exports[i].dmabuf_fd);
                memset(&prime_exports[i], 0, sizeof(prime_exports[i]));
                break;
            }
        }
    }
    pthread_mutex_unlock(&prime_lock);
    return 0;
}

static int prime_check_alive(uint64_t export_id, uint64_t expected_generation)
{
    int result = -ENOENT;

    pthread_mutex_lock(&prime_lock);
    if (expected_generation != current_generation) {
        pthread_mutex_unlock(&prime_lock);
        return -ESTALE;
    }
    for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i) {
        if (prime_exports[i].used && prime_exports[i].export_id == export_id) {
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&prime_lock);
    return result;
}

static unsigned prime_used_count(void)
{
    unsigned used = 0U;

    pthread_mutex_lock(&prime_lock);
    for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i)
        if (prime_exports[i].used)
            used++;
    pthread_mutex_unlock(&prime_lock);
    return used;
}

static int prime_dup_fd(uint64_t export_id, uint64_t expected_generation, struct prime_export *meta_out, int *fd_out)
{
    int result = -ENOENT;

    *fd_out = -1;
    pthread_mutex_lock(&prime_lock);
    if (expected_generation != current_generation) {
        pthread_mutex_unlock(&prime_lock);
        return -ESTALE;
    }
    for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i) {
        if (prime_exports[i].used && prime_exports[i].export_id == export_id) {
            const int dup_fd = fcntl(prime_exports[i].dmabuf_fd, F_DUPFD_CLOEXEC, 0);

            if (dup_fd < 0) {
                result = -errno;
            } else {
                if (meta_out != NULL)
                    *meta_out = prime_exports[i];
                *fd_out = dup_fd;
                result = 0;
            }
            break;
        }
    }
    pthread_mutex_unlock(&prime_lock);
    return result;
}

static void prime_close_all(void)
{
    pthread_mutex_lock(&prime_lock);
    for (unsigned i = 0; i < MAX_PRIME_EXPORTS; ++i) {
        if (prime_exports[i].used) {
            close(prime_exports[i].dmabuf_fd);
            memset(&prime_exports[i], 0, sizeof(prime_exports[i]));
        }
    }
    pthread_mutex_unlock(&prime_lock);
}

static int prime_send_reply(int client_fd, int32_t status, uint64_t size_bytes, int dmabuf_fd)
{
    struct {
        int32_t status;
        uint32_t reserved;
        uint64_t size_bytes;
    } resp = { .status = status, .reserved = 0U, .size_bytes = size_bytes };
    struct iovec iov = { .iov_base = &resp, .iov_len = sizeof(resp) };
    uint8_t cbuf[CMSG_SPACE(sizeof(int))];
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1U };

    if (dmabuf_fd >= 0) {
        struct cmsghdr *cmsg;

        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &dmabuf_fd, sizeof(dmabuf_fd));
    }
    ssize_t sent;
    do {
        sent = sendmsg(client_fd, &msg, MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    return sent == (ssize_t)sizeof(resp) ? 0 : -1;
}

static int read_exact(int fd, void *buf, size_t len)
{
    uint8_t *dst = buf;
    size_t done = 0U;

    while (done < len) {
        const ssize_t n = recv(fd, dst + done, len - done, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        done += (size_t)n;
    }
    return 0;
}

static void *prime_server_thread(void *argument)
{
    int clients[MAX_PRIME_CLIENTS];

    (void)argument;
    for (unsigned i = 0; i < MAX_PRIME_CLIENTS; ++i)
        clients[i] = -1;

    while (!stop_requested) {
        struct pollfd pfds[1U + MAX_PRIME_CLIENTS];
        unsigned count = 0U;

        pfds[count++] = (struct pollfd){ .fd = prime_listen_fd, .events = POLLIN };
        for (unsigned i = 0; i < MAX_PRIME_CLIENTS; ++i) {
            if (clients[i] >= 0)
                pfds[count++] = (struct pollfd){ .fd = clients[i], .events = POLLIN };
        }
        if (poll(pfds, count, 100) <= 0)
            continue;
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                const int cfd = accept4(prime_listen_fd, NULL, NULL, SOCK_CLOEXEC);

                if (cfd < 0)
                    break;
                const struct timeval io_timeout = { .tv_sec = 2, .tv_usec = 0 };
                (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout));
                (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout));
                bool placed = false;
                for (unsigned i = 0; i < MAX_PRIME_CLIENTS; ++i) {
                    if (clients[i] < 0) {
                        clients[i] = cfd;
                        placed = true;
                        break;
                    }
                }
                if (!placed)
                    close(cfd);
            }
        }
        unsigned slot_idx = 1U;
        for (unsigned i = 0; i < MAX_PRIME_CLIENTS; ++i) {
            if (clients[i] < 0)
                continue;
            const short revents = pfds[slot_idx++].revents;
            if ((revents & (POLLERR | POLLHUP | POLLNVAL)) && !(revents & POLLIN)) {
                close(clients[i]);
                clients[i] = -1;
                continue;
            }
            if (!(revents & POLLIN))
                continue;
            uint64_t req[2] = { 0 };
            if (read_exact(clients[i], req, sizeof(req)) != 0) {
                close(clients[i]);
                clients[i] = -1;
                continue;
            }
            struct prime_export meta = { 0 };
            int dup_fd = -1;
            const bool check_alive = (req[0] & PRIME_REQ_FLAG_CHECK_ALIVE) != 0ULL;
            const uint64_t req_gen = req[0] & ~PRIME_REQ_FLAG_CHECK_ALIVE;
            const int status = check_alive
                                   ? prime_check_alive(req[1], req_gen)
                                   : prime_dup_fd(req[1], req_gen, &meta, &dup_fd);
            const int send_ok = prime_send_reply(clients[i], status, meta.size_bytes, dup_fd);

            if (dup_fd >= 0)
                close(dup_fd);
            if (send_ok != 0) {
                close(clients[i]);
                clients[i] = -1;
            }
        }
    }
    for (unsigned i = 0; i < MAX_PRIME_CLIENTS; ++i)
        if (clients[i] >= 0)
            close(clients[i]);
    return NULL;
}

static int setup_prime_socket(void)
{
    struct sockaddr_un addr;
    int fd;

    if (mkdir(PRIME_SOCKET_DIR, 0700) != 0 && errno != EEXIST)
        return -1;
    unlink(PRIME_SOCKET_PATH);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", PRIME_SOCKET_PATH);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        chmod(PRIME_SOCKET_PATH, 0600) != 0 ||
        listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void context_release(struct context *context)
{
    pthread_mutex_lock(&context_lock);
    if (--context->refs == 0U && context->dying)
        context_close_locked(context);
    pthread_mutex_unlock(&context_lock);
}

static int context_destroy(uint32_t id)
{
    int result = -ENOENT;

    pthread_mutex_lock(&context_lock);
    for (unsigned i = 0; i < MAX_CONTEXTS; ++i) {
        struct context *context = &contexts[i];

        if (context->used && context->id == id && !context->dying) {
            context->dying = true;
            if (context->refs == 0U)
                context_close_locked(context);
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&context_lock);
    return result;
}

/* ---- fence watcher ------------------------------------------------------ */

/* Reserve before the ioctl, but do not let the watcher post a signal
 * until the worker has posted the submit reply on the completion ring. */
static int fence_reserve(uint32_t context, uint64_t ticket)
{
    int slot = -ENOBUFS;

    pthread_mutex_lock(&fence_lock);
    for (unsigned i = 0; i < MAX_FENCES; ++i) {
        if (!fences[i].used) {
            fences[i] = (struct fence){ .used = true, .fd = -1, .context = context, .ticket = ticket };
            slot = (int)i;
            break;
        }
    }
    pthread_mutex_unlock(&fence_lock);
    return slot;
}

static void fence_arm_or_cancel(unsigned slot, int fd)
{
    const uint64_t one = 1;

    pthread_mutex_lock(&fence_lock);
    if (fd >= 0)
        fences[slot].fd = fd;
    else
        fences[slot].used = false;
    pthread_mutex_unlock(&fence_lock);
    if (fd >= 0)
        (void)!write(fence_wake, &one, sizeof(one));
}

static int sync_file_completion_status(int fd, short revents)
{
    struct sync_file_info info = { 0 };

    if (revents & POLLNVAL)
        return -EIO;
    /* Read SYNC_IOC_FILE_INFO on readiness: Linux can report POLLIN even
     * for a failed fence, whose exact signed errno lives in info.status. */
    if (ioctl(fd, SYNC_IOC_FILE_INFO, &info) < 0)
        return (revents & (POLLERR | POLLHUP)) ? -EIO : -errno;
    if (info.status < 0)
        return info.status;
    if (info.status == 0)
        return (revents & (POLLERR | POLLHUP)) ? -EIO : -EPROTO;
    return (revents & POLLHUP) ? -EIO : 0;
}

static void post_fence_completion(uint32_t context, uint64_t ticket, int status)
{
    struct completion completion;

    if (status != 0)
        fprintf(stderr, TAG ": fence failed context=%u ticket=%llu status=%d\n", context,
                (unsigned long long)ticket, status);
    memset(&completion, 0, sizeof(completion));
    completion.op = OP_FENCE_SIGNAL;
    completion.context = context;
    completion.ticket = ticket;
    completion.status = status;
    (void)post_completion(&completion);
}

/* Fast path after the EXECBUFFER completion is already published in the ring:
 * if the sync_file is already signaled, post FENCE_SIGNAL directly from this
 * worker without an eventfd write + fence_thread wake + context switch. */
static bool fence_complete_if_signaled(unsigned slot, int fd, uint32_t context, uint64_t ticket)
{
    struct sync_file_info info = { 0 };
    int status;

    if (fd < 0 || ioctl(fd, SYNC_IOC_FILE_INFO, &info) != 0 || info.status == 0)
        return false;
    status = info.status < 0 ? info.status : 0;
    pthread_mutex_lock(&fence_lock);
    fences[slot].used = false;
    pthread_mutex_unlock(&fence_lock);
    close(fd);
    post_fence_completion(context, ticket, status);
    return true;
}

static void pin_thread_cpu(int cpu)
{
    const long nproc = sysconf(_SC_NPROCESSORS_ONLN);

    if (nproc < 4 || cpu < 0 || cpu >= nproc)
        return;
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu, &cpuset);
    (void)sched_setaffinity(0, sizeof(cpuset), &cpuset);
}

static void *fence_thread(void *argument)
{
    const uint64_t hot_poll_ns = 100000ULL;
    uint64_t poll_until_ns = 0ULL;

    (void)argument;
    /* Keep the fence watcher off worker 0's vCPU on 4+ vCPU DVMs. */
    pin_thread_cpu(3);
    while (!stop_requested) {
        struct pollfd polls[MAX_FENCES + 1U];
        unsigned index_of[MAX_FENCES + 1U];
        unsigned count = 0;

        polls[count] = (struct pollfd){ .fd = fence_wake, .events = POLLIN };
        index_of[count++] = MAX_FENCES;
        pthread_mutex_lock(&fence_lock);
        for (unsigned i = 0; i < MAX_FENCES; ++i) {
            if (fences[i].used && fences[i].fd >= 0) {
                polls[count] = (struct pollfd){ .fd = fences[i].fd, .events = POLLIN };
                index_of[count++] = i;
            }
        }
        pthread_mutex_unlock(&fence_lock);

        /* When no fences are in flight, block indefinitely on fence_wake
         * instead of waking 4 times/sec while idle. */
        int timeout_ms = (count > 1U) ? 250 : -1;
        if (count > 1U && poll_until_ns != 0ULL && now_ns() < poll_until_ns)
            timeout_ms = 0;
        const int ready = poll(polls, count, timeout_ms);
        if (ready < 0)
            continue;
        if (ready == 0) {
            if (timeout_ms == 0) {
                for (unsigned i = 0; i < 32U; ++i)
                    cpu_relax();
            } else {
                poll_until_ns = 0ULL;
            }
            continue;
        }
        poll_until_ns = now_ns() + hot_poll_ns;
        if (polls[0].revents & POLLIN) {
            uint64_t drained;

            (void)!read(fence_wake, &drained, sizeof(drained));
        }
        for (unsigned i = 1; i < count; ++i) {
            struct fence done;
            int result;

            if (!(polls[i].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)))
                continue;
            pthread_mutex_lock(&fence_lock);
            done = fences[index_of[i]];
            fences[index_of[i]].used = false;
            pthread_mutex_unlock(&fence_lock);
            if (!done.used)
                continue;
            result = sync_file_completion_status(done.fd, polls[i].revents);
            close(done.fd);
            post_fence_completion(done.context, done.ticket, result);
        }
    }
    return NULL;
}

/* ---- operations --------------------------------------------------------- */

static int map_object(struct context *context, uint32_t handle, size_t bytes, void **mapped)
{
    struct drm_virtgpu_map map = { .handle = handle };
    int result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_MAP, &map);

    if (result != 0)
        return result;
    *mapped = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, context->fd, (off_t)map.offset);
    return *mapped == MAP_FAILED ? -errno : 0;
}

/* Under the context's serial mutex. Borrow the persistent whole-object map
 * (sized by DRM's RESOURCE_INFO, not by request geometry); fall back to a
 * temporary prefix map for a handle the table does not name. */
static int borrow_transfer_map(struct context *context, uint32_t handle, size_t bytes, void **mapped,
                               bool *temporary)
{
    for (size_t i = 0; i < context->res_count; ++i) {
        struct context_resource *item = &context->res_table[i];
        struct drm_virtgpu_resource_info info = { .bo_handle = handle };

        if (item->bo_handle != handle)
            continue;
        if (item->map_len == 0U) {
            int result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &info);

            if (result != 0)
                return result;
            if (info.size == 0U)
                break;
            result = map_object(context, handle, info.size, &item->map);
            if (result != 0) {
                item->map = NULL;
                return result;
            }
            item->map_len = info.size;
        }
        if (bytes > item->map_len)
            return -EINVAL;
        *mapped = item->map;
        *temporary = false;
        return 0;
    }
    *temporary = true;
    return map_object(context, handle, bytes, mapped);
}

static int wait_object(struct context *context, uint32_t handle, uint32_t flags)
{
    struct drm_virtgpu_3d_wait wait = { .handle = handle, .flags = flags };

    return checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_WAIT, &wait);
}

static int op_transfer(struct context *context, const struct request *request, bool to_host,
                       bool parallel_copy, uint32_t *payload_bytes)
{
    const uint32_t handle = (uint32_t)request->args[0];
    const uint64_t offset = request->args[8];
    const uint64_t bytes = request->args[9];
    const uint64_t flags = request->args[10];
    uint8_t *slot = request->slot == NO_SLOT ? NULL : slot_pointer(request->slot);
    void *mapped = NULL;
    bool temporary = false;
    int result = 0;

    if (request->args[0] > UINT32_MAX || request->args[7] > UINT32_MAX || offset > UINT32_MAX ||
        flags == 0U || (flags & ~(TRANSFER_IOCTL | TRANSFER_COPY)) != 0U)
        return -EINVAL;
    for (unsigned i = 1; i <= 6U; ++i)
        if (request->args[i] > UINT32_MAX)
            return -EINVAL;
    if (offset > SIZE_MAX - bytes || (bytes == 0U && (flags & TRANSFER_COPY) != 0U))
        return -EINVAL;
    if ((flags & TRANSFER_COPY) != 0U) {
        if (parallel_copy)
            pthread_mutex_lock(&context->serial);
        result = borrow_transfer_map(context, handle, (size_t)(offset + bytes), &mapped, &temporary);
        if (parallel_copy)
            pthread_mutex_unlock(&context->serial);
        if (result != 0)
            return result;
    }
    if (to_host && mapped != NULL)
        memcpy((uint8_t *)mapped + offset, slot, (size_t)bytes);
    if ((flags & TRANSFER_IOCTL) != 0U) {
        if (to_host) {
            struct drm_virtgpu_3d_transfer_to_host transfer = {
                .bo_handle = handle,
                .box = { (uint32_t)request->args[1], (uint32_t)request->args[2], (uint32_t)request->args[3],
                         (uint32_t)request->args[4], (uint32_t)request->args[5], (uint32_t)request->args[6] },
                .level = (uint32_t)request->args[7],
                .offset = (uint32_t)offset,
            };

            result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_TRANSFER_TO_HOST, &transfer);
        } else {
            struct drm_virtgpu_3d_transfer_from_host transfer = {
                .bo_handle = handle,
                .box = { (uint32_t)request->args[1], (uint32_t)request->args[2], (uint32_t)request->args[3],
                         (uint32_t)request->args[4], (uint32_t)request->args[5], (uint32_t)request->args[6] },
                .level = (uint32_t)request->args[7],
                .offset = (uint32_t)offset,
            };

            result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_TRANSFER_FROM_HOST, &transfer);
        }
        /* The completion promises the host consumed (or produced) the bytes. */
        if (result == 0)
            result = wait_object(context, handle, 0);
    }
    if (result == 0 && !to_host && mapped != NULL) {
        memcpy(slot, (uint8_t *)mapped + offset, (size_t)bytes);
        *payload_bytes = (uint32_t)bytes;
    }
    if (temporary)
        munmap(mapped, (size_t)(offset + bytes));
    return result;
}

static int op_execbuffer(struct context *context, const struct request *request, uint64_t *results,
                         int *fence_fd_out)
{
    const uint64_t flags = request->args[2];
    const uint64_t allowed = VIRTGPU_EXECBUF_FENCE_FD_OUT | VIRTGPU_EXECBUF_RING_IDX;
    const uint32_t command_bytes = (uint32_t)request->args[0];
    const uint32_t handle_count = (uint32_t)request->args[1];
    const uint8_t *slot = slot_pointer(request->slot);
    uint8_t cmd_stack[4096];
    uint32_t handle_stack[32];
    uint8_t *command;
    uint32_t *handles = NULL;
    bool cmd_heap = false;
    bool handles_heap = false;
    struct drm_virtgpu_execbuffer exec;
    int result;

    /* An in-fence fd cannot cross the domain boundary; RustOS orders itself. */
    if ((flags & ~allowed) != 0U || request->args[3] > UINT32_MAX)
        return -EINVAL;
    if (command_bytes <= sizeof(cmd_stack)) {
        command = cmd_stack;
    } else {
        command = malloc(command_bytes);
        if (command == NULL)
            return -ENOMEM;
        cmd_heap = true;
    }
    memcpy(command, slot, command_bytes);
    if (handle_count != 0U) {
        if (handle_count <= (sizeof(handle_stack) / sizeof(handle_stack[0]))) {
            handles = handle_stack;
        } else {
            handles = malloc((size_t)handle_count * sizeof(uint32_t));
            if (handles == NULL) {
                if (cmd_heap)
                    free(command);
                return -ENOMEM;
            }
            handles_heap = true;
        }
        memcpy(handles, slot + command_bytes, (size_t)handle_count * sizeof(uint32_t));
    }
    memset(&exec, 0, sizeof(exec));
    exec.flags = (uint32_t)flags;
    exec.size = command_bytes;
    exec.command = (uintptr_t)command;
    exec.bo_handles = (uintptr_t)handles;
    exec.num_bo_handles = handle_count;
    exec.fence_fd = -1;
    exec.ring_idx = (uint32_t)request->args[3];
    result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_EXECBUFFER, &exec);
    if (cmd_heap)
        free(command);
    if (handles_heap)
        free(handles);
    /* The wire reserves ENOBUFS for definite pre-submit backpressure. */
    if (result != 0)
        return result == -ENOBUFS ? -EIO : result;
    if (flags & VIRTGPU_EXECBUF_FENCE_FD_OUT) {
        if (exec.fence_fd < 0)
            return -EPROTO;
        /* The watcher is armed only after the EXECBUFFER completion is
         * posted, so the requester always sees the completion first and then
         * exactly one FENCE_SIGNAL. */
        *fence_fd_out = exec.fence_fd;
        results[0] = 1;
    }
    return 0;
}

/* ---- native render-node backend (GPU pool) ------------------------------ */

/* The request codes are pinned by libs/driver-domain-protocol gpu_pool.rs. */
#define IOCTL_AMDGPU_GEM_CREATE 0xc0206440U
#define IOCTL_AMDGPU_GEM_MMAP 0xc0086441U
#define IOCTL_AMDGPU_CTX 0xc0106442U
#define IOCTL_AMDGPU_BO_LIST 0xc0186443U
#define IOCTL_AMDGPU_CS 0xc0186444U
#define IOCTL_AMDGPU_INFO 0x40206445U
#define IOCTL_AMDGPU_GEM_METADATA 0xc1206446U
#define IOCTL_AMDGPU_GEM_WAIT_IDLE 0xc0106447U
#define IOCTL_AMDGPU_GEM_VA 0x40406448U
#define IOCTL_AMDGPU_WAIT_CS 0xc0206449U
#define IOCTL_AMDGPU_GEM_OP 0xc0106450U
#define IOCTL_AMDGPU_WAIT_FENCES 0xc0186452U
#define IOCTL_AMDGPU_VM 0xc0086453U
#define IOCTL_AMDGPU_FENCE_TO_HANDLE 0xc0206454U
#define IOCTL_SYNCOBJ_CREATE 0xc00864bfU
#define IOCTL_SYNCOBJ_DESTROY 0xc00864c0U
#define IOCTL_SYNCOBJ_HANDLE_TO_FD 0xc01064c1U
#define IOCTL_SYNCOBJ_WAIT 0xc02864c3U
#define IOCTL_SYNCOBJ_RESET 0xc01064c4U
#define IOCTL_SYNCOBJ_SIGNAL 0xc01064c5U
#define IOCTL_SYNCOBJ_TRANSFER 0xc02064ccU
#define IOCTL_GEM_CLOSE 0x40086409U
#define IOCTL_SIM_FILL 0xc0186470U
#define IOCTL_SIM_VERIFY 0xc0206471U
#define IOCTL_SIM_INFO 0xc0206472U
#define IOCTL_SIM_RESTART_WORKER 0xc0086473U
#define IOCTL_SIM_POISON_FREED 0xc0086474U
#define IOCTL_SIM_FAULT_INJECT 0xc0086475U
#define IOCTL_SIM_CACHE_INFO 0xc0106476U

_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_CREATE, struct rustos_amdgpu_gem_create) ==
                   IOCTL_AMDGPU_GEM_CREATE,
               "GEM_CREATE request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_MMAP, struct rustos_amdgpu_gem_mmap) ==
                   IOCTL_AMDGPU_GEM_MMAP,
               "GEM_MMAP request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_CTX, struct rustos_amdgpu_ctx) ==
                   IOCTL_AMDGPU_CTX,
               "CTX request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_BO_LIST, struct rustos_amdgpu_bo_list_in) ==
                   IOCTL_AMDGPU_BO_LIST,
               "BO_LIST request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_CS, struct rustos_amdgpu_cs) ==
                   IOCTL_AMDGPU_CS,
               "CS request code");
_Static_assert(_IOW('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_INFO, struct rustos_amdgpu_info) ==
                   IOCTL_AMDGPU_INFO,
               "INFO request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_METADATA, struct rustos_amdgpu_gem_metadata) ==
                   IOCTL_AMDGPU_GEM_METADATA,
               "GEM_METADATA request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_WAIT_IDLE, struct rustos_amdgpu_gem_wait_idle) ==
                   IOCTL_AMDGPU_GEM_WAIT_IDLE,
               "GEM_WAIT_IDLE request code");
_Static_assert(_IOW('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_VA, struct rustos_amdgpu_gem_va) ==
                   IOCTL_AMDGPU_GEM_VA,
               "GEM_VA request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_WAIT_CS, struct rustos_amdgpu_wait_cs) ==
                   IOCTL_AMDGPU_WAIT_CS,
               "WAIT_CS request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_OP, struct rustos_amdgpu_gem_op) ==
                   IOCTL_AMDGPU_GEM_OP,
               "GEM_OP request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_WAIT_FENCES, struct rustos_amdgpu_wait_fences) ==
                   IOCTL_AMDGPU_WAIT_FENCES,
               "WAIT_FENCES request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_VM, struct rustos_amdgpu_vm) ==
                   IOCTL_AMDGPU_VM,
               "VM request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_FENCE_TO_HANDLE, struct rustos_amdgpu_fence_to_handle) ==
                   IOCTL_AMDGPU_FENCE_TO_HANDLE,
               "FENCE_TO_HANDLE request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_CREATE, struct rustos_syncobj_create) == IOCTL_SYNCOBJ_CREATE,
               "SYNCOBJ_CREATE request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_DESTROY, struct rustos_syncobj_destroy) == IOCTL_SYNCOBJ_DESTROY,
               "SYNCOBJ_DESTROY request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_HANDLE_TO_FD, struct rustos_syncobj_handle) == IOCTL_SYNCOBJ_HANDLE_TO_FD,
               "SYNCOBJ_HANDLE_TO_FD request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_WAIT, struct rustos_syncobj_wait) == IOCTL_SYNCOBJ_WAIT,
               "SYNCOBJ_WAIT request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_RESET, struct rustos_syncobj_array) == IOCTL_SYNCOBJ_RESET,
               "SYNCOBJ_RESET request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_SIGNAL, struct rustos_syncobj_array) == IOCTL_SYNCOBJ_SIGNAL,
               "SYNCOBJ_SIGNAL request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_SYNCOBJ_TRANSFER, struct rustos_syncobj_transfer) == IOCTL_SYNCOBJ_TRANSFER,
               "SYNCOBJ_TRANSFER request code");
_Static_assert(DRM_IOCTL_GEM_CLOSE == IOCTL_GEM_CLOSE, "GEM_CLOSE request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_FILL, struct rustos_sim_fill) == IOCTL_SIM_FILL,
               "FILL request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_VERIFY, struct rustos_sim_verify) ==
                   IOCTL_SIM_VERIFY,
               "VERIFY request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_INFO, struct rustos_sim_info) == IOCTL_SIM_INFO,
               "INFO request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_RESTART_WORKER, struct rustos_sim_u64) ==
                   IOCTL_SIM_RESTART_WORKER,
               "RESTART_WORKER request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_POISON_FREED, struct rustos_sim_u64) ==
                   IOCTL_SIM_POISON_FREED,
               "POISON_FREED request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_FAULT_INJECT, struct rustos_sim_u64) ==
                   IOCTL_SIM_FAULT_INJECT,
               "FAULT_INJECT request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_SIM_NR_CACHE_INFO, struct rustos_sim_cache_info) ==
                   IOCTL_SIM_CACHE_INFO,
               "CACHE_INFO request code");
_Static_assert(sizeof(struct rustos_gpu_share_extent) == RUSTOS_GPU_POOL_EXTENT_BYTES, "extent record");

#define POOL_CMDLINE_KEY "rustos_gpu_pool_window="
#define POOL_VIRTIO_CMDLINE_KEY "rustos_gpu_pool_virtio=1"
#ifndef MPOL_DEFAULT
#define MPOL_DEFAULT 0
#endif
#ifndef MPOL_BIND
#define MPOL_BIND 2
#endif
#define POOL_DRM_AMDGPU "amdgpu"
#define SIM_FAULT_MODES 4U
/* Synthetic PCI-style identity of the simulator: the header requires a
 * valid identity block, and a platform device has none. */
#define SIM_IDENTITY_VENDOR 0x1af4U
#define SIM_IDENTITY_DEVICE 0x1ff0U

static bool pool_mode;

static bool pool_active(void)
{
    return pool_mode || pool_virtio;
}

static int set_thread_pool_mempolicy(bool enable)
{
    if (!enable)
        return syscall(SYS_set_mempolicy, MPOL_DEFAULT, NULL, 0UL) == 0 ? 0 : -errno;
    if (pool.node >= 64U)
        return -EINVAL;
    unsigned long mask = 1UL << pool.node;
    return syscall(SYS_set_mempolicy, MPOL_BIND, &mask, sizeof(mask) * 8UL) == 0 ? 0 : -errno;
}
#ifdef RUSTOS_DVM_GPU_POOL_SIM
static volatile sig_atomic_t restart_requested;
static _Atomic uint64_t armed_fault;
#endif

static bool parse_u64(const char *text, int base, uint64_t *value)
{
    char *end = NULL;
    unsigned long long parsed;

    if (text == NULL || *text == '\0' || *text == '-')
        return false;
    errno = 0;
    parsed = strtoull(text, &end, base);
    if (errno != 0 || end == text || *end != '\0')
        return false;
    *value = parsed;
    return true;
}

static bool read_small_file(const char *path, char *buffer, size_t capacity)
{
    FILE *file = fopen(path, "re");
    size_t length;

    if (file == NULL)
        return false;
    length = fread(buffer, 1U, capacity - 1U, file);
    fclose(file);
    while (length != 0U && (buffer[length - 1U] == '\n' || buffer[length - 1U] == '\r' || buffer[length - 1U] == ' '))
        length--;
    buffer[length] = '\0';
    return true;
}

/* Highest node id in a sysfs list such as "0-1" or "0,2-3"; count of ids. */
static bool node_list_highest(const char *text, int *highest, int *count)
{
    int high = -1;
    int total = 0;
    const char *cursor = text;

    while (*cursor != '\0') {
        char *end = NULL;
        long first = strtol(cursor, &end, 10);
        long last = first;

        if (end == cursor || first < 0)
            return false;
        cursor = end;
        if (*cursor == '-') {
            cursor++;
            last = strtol(cursor, &end, 10);
            if (end == cursor || last < first)
                return false;
            cursor = end;
        }
        total += (int)(last - first + 1);
        if (last > high)
            high = (int)last;
        if (*cursor == ',')
            cursor++;
        else if (*cursor != '\0')
            return false;
    }
    if (high < 0)
        return false;
    *highest = high;
    *count = total;
    return true;
}

/* Contiguous online memory blocks of `node`: its physical start and size. */
static int derive_node_range(int node, uint64_t *start, uint64_t *bytes)
{
    char text[64];
    char path[PATH_MAX];
    uint64_t block_bytes = 0;
    uint64_t first = UINT64_MAX;
    uint64_t last = 0;
    uint64_t count = 0;
    struct dirent *entry;
    DIR *dir;

    if (!read_small_file("/sys/devices/system/memory/block_size_bytes", text, sizeof(text)) ||
        !parse_u64(text, 16, &block_bytes) || block_bytes == 0U)
        return -ENODEV;
    snprintf(path, sizeof(path), "/sys/devices/system/node/node%d", node);
    dir = opendir(path);
    if (dir == NULL)
        return -ENODEV;
    while ((entry = readdir(dir)) != NULL) {
        uint64_t block;
        char state[32];

        if (strncmp(entry->d_name, "memory", 6U) != 0 || !parse_u64(entry->d_name + 6, 10, &block))
            continue;
        snprintf(path, sizeof(path), "/sys/devices/system/memory/memory%llu/state", (unsigned long long)block);
        if (!read_small_file(path, state, sizeof(state)) || strcmp(state, "online") != 0) {
            closedir(dir);
            return -EBUSY;
        }
        if (block < first)
            first = block;
        if (block > last)
            last = block;
        count++;
    }
    closedir(dir);
    if (count == 0U || last - first + 1U != count)
        return -ENODEV; /* holes: the node is not one contiguous window */
    *start = first * block_bytes;
    *bytes = count * block_bytes;
    return 0;
}

static bool pool_config_valid(const struct pool_config *cfg)
{
    return cfg->gpa % RUSTOS_GPU_POOL_PAGE_BYTES == 0U && cfg->dvm_gpa % RUSTOS_GPU_POOL_PAGE_BYTES == 0U &&
           cfg->bytes % RUSTOS_GPU_POOL_PAGE_BYTES == 0U && cfg->bytes >= RUSTOS_GPU_POOL_MIN_BYTES &&
           cfg->bytes <= RUSTOS_GPU_POOL_MAX_BYTES && cfg->gpa != 0U && cfg->dvm_gpa != 0U &&
           cfg->gpa <= UINT64_MAX - cfg->bytes && cfg->dvm_gpa <= UINT64_MAX - cfg->bytes;
}

/* 0 = pool configured, -ENOENT = not requested, other = configuration error. */
static int pool_load_config(struct pool_config *cfg)
{
    char cmdline[4096];
    char *save = NULL;
    char *token;
    char *fields[4] = { NULL, NULL, NULL, NULL };
    uint64_t value;
    uint64_t derived_start = 0;
    uint64_t derived_bytes = 0;
    int node;
    int highest;
    int count;
    int status;

    if (!read_small_file("/proc/cmdline", cmdline, sizeof(cmdline)))
        return -EIO;
    for (token = strtok_r(cmdline, " \t\n", &save); token != NULL; token = strtok_r(NULL, " \t\n", &save))
        if (strncmp(token, POOL_CMDLINE_KEY, sizeof(POOL_CMDLINE_KEY) - 1U) == 0)
            break;
    if (token == NULL)
        return -ENOENT;
    token += sizeof(POOL_CMDLINE_KEY) - 1U;
    for (unsigned i = 0; i < 4U; ++i) {
        fields[i] = token;
        token = strchr(token, ',');
        if (token == NULL)
            break;
        *token++ = '\0';
    }
    memset(cfg, 0, sizeof(*cfg));
    if (!parse_u64(fields[0], 16, &cfg->gpa))
        return -EINVAL;
    if (fields[2] != NULL) {
        if (!parse_u64(fields[2], 10, &value) || value >= 1024U)
            return -EINVAL;
        node = (int)value;
    } else {
        char text[128];

        if (!read_small_file("/sys/devices/system/node/has_memory", text, sizeof(text)) ||
            !node_list_highest(text, &highest, &count) || count < 2) {
            fprintf(stderr, TAG ": pool node not derivable (need two NUMA nodes with memory)\n");
            return -ENODEV;
        }
        node = highest;
    }
    cfg->node = (uint32_t)node;
    if (fields[1] != NULL && !parse_u64(fields[1], 16, &cfg->bytes))
        return -EINVAL;
    if (fields[3] != NULL && !parse_u64(fields[3], 16, &cfg->dvm_gpa))
        return -EINVAL;
    if (fields[1] == NULL || fields[3] == NULL) {
        status = derive_node_range(node, &derived_start, &derived_bytes);
        if (status != 0) {
            fprintf(stderr, TAG ": cannot derive node %d memory range (%d)\n", node, status);
            return status;
        }
        if (fields[3] == NULL)
            cfg->dvm_gpa = derived_start;
        if (fields[1] == NULL)
            cfg->bytes = derived_bytes;
        else if (cfg->bytes > derived_bytes)
            return -EINVAL;
    }
    return pool_config_valid(cfg) ? 0 : -EINVAL;
}

/* A render node whose DRM driver is the pool backend. */
static int pool_find_render_node(uint8_t identity[IDENTITY_BYTES])
{
    const uint64_t deadline = now_ms() + RENDER_WAIT_MS;

    for (;;) {
        glob_t matches;

        memset(&matches, 0, sizeof(matches));
        if (glob("/dev/dri/renderD*", 0, NULL, &matches) == 0) {
            for (size_t i = 0; i < matches.gl_pathc; ++i) {
                const int fd = open(matches.gl_pathv[i], O_RDWR | O_CLOEXEC | O_NOFOLLOW);
                drmVersionPtr version;
                bool sim = false;
                bool amdgpu = false;

                if (fd < 0)
                    continue;
                version = drmGetVersion(fd);
                if (version != NULL) {
#ifdef RUSTOS_DVM_GPU_POOL_SIM
                    sim = strcmp(version->name, RUSTOS_SIM_DRIVER_NAME) == 0;
#endif
                    amdgpu = strcmp(version->name, POOL_DRM_AMDGPU) == 0;
                    drmFreeVersion(version);
                }
                if (sim) {
                    const uint16_t words[5] = { SIM_IDENTITY_VENDOR, SIM_IDENTITY_DEVICE, SIM_IDENTITY_VENDOR,
                                                SIM_IDENTITY_DEVICE, 0U };

                    memset(identity, 0, IDENTITY_BYTES);
                    memcpy(identity, words, sizeof(words));
                    identity[11] = 0x1eU; /* dev 30, func 0 */
                    pool_sim = true;
                } else if (amdgpu) {
                    drmDevicePtr device = NULL;

                    if (drmGetDevice2(fd, DRM_DEVICE_GET_PCI_REVISION, &device) != 0 || device == NULL ||
                        device->bustype != DRM_BUS_PCI) {
                        close(fd);
                        continue;
                    }
                    {
                        const drmPciBusInfoPtr bus = device->businfo.pci;
                        const drmPciDeviceInfoPtr info = device->deviceinfo.pci;
                        const uint16_t words[5] = { info->vendor_id, info->device_id, info->subvendor_id,
                                                    info->subdevice_id, bus->domain };

                        memset(identity, 0, IDENTITY_BYTES);
                        memcpy(identity, words, sizeof(words));
                        identity[10] = bus->bus;
                        identity[11] = bus->dev;
                        identity[12] = bus->func;
                        identity[13] = info->revision_id;
                    }
                    drmFreeDevice(&device);
                    pool_sim = false;
                } else {
                    close(fd);
                    continue;
                }
                snprintf(render_path, sizeof(render_path), "%s", matches.gl_pathv[i]);
                close(fd);
                globfree(&matches);
                return 0;
            }
        }
        globfree(&matches);
        if (now_ms() >= deadline || stop_requested)
            return -ENODEV;
        usleep(100 * 1000);
    }
}

static int find_render_node(uint64_t *capsets);

static bool pool_virtio_requested(void)
{
    char cmdline[4096];
    char *save = NULL;

    if (!read_small_file("/proc/cmdline", cmdline, sizeof(cmdline)))
        return false;
    for (char *token = strtok_r(cmdline, " \t\n", &save); token != NULL; token = strtok_r(NULL, " \t\n", &save))
        if (strcmp(token, POOL_VIRTIO_CMDLINE_KEY) == 0)
            return true;
    return false;
}

static int pool_setup(uint64_t *capsets)
{
    struct rustos_gpu_share_window window;
    const int status = pool_load_config(&pool);

    if (status != 0)
        return status;
    share_fd = open(RUSTOS_GPU_SHARE_PATH, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    if (share_fd < 0) {
        fprintf(stderr, TAG ": %s unavailable: %s\n", RUSTOS_GPU_SHARE_PATH, strerror(errno));
        return -ENODEV;
    }
    memset(&window, 0, sizeof(window));
    window.rustos_gpa = pool.gpa;
    window.dvm_gpa = pool.dvm_gpa;
    window.bytes = pool.bytes;
    window.node = pool.node;
    if (checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_SET_WINDOW, &window) != 0) {
        fprintf(stderr, TAG ": share module refused the pool window: %s\n", strerror(errno));
        close(share_fd);
        share_fd = -1;
        return -EINVAL;
    }
    if (pool_virtio_requested()) {
        if (find_render_node(capsets) != 0) {
            fprintf(stderr, TAG ": no virtio-gpu render node with a virgl capset for pool mode\n");
            close(share_fd);
            share_fd = -1;
            return -ENODEV;
        }
        pool_virtio = true;
        return 0;
    }
    if (pool_find_render_node(render_identity) != 0) {
        fprintf(stderr, TAG ": no pool render node (amdgpu%s)\n",
#ifdef RUSTOS_DVM_GPU_POOL_SIM
                " or simulator"
#else
                ""
#endif
        );
        close(share_fd);
        share_fd = -1;
        return -ENODEV;
    }
    pool_mode = true;
    return 0;
}

/* RustOS rebooted (RUSTOS_EPOCH changed): its mappings and contexts are gone. */
static void contexts_destroy_all(void)
{
    pthread_mutex_lock(&context_lock);
    for (unsigned i = 0; i < MAX_CONTEXTS; ++i) {
        struct context *context = &contexts[i];

        if (context->used && !context->dying) {
            context->dying = true;
            if (context->refs == 0U)
                context_close_locked(context);
        }
    }
    pthread_mutex_unlock(&context_lock);
}

static void pool_check_epoch(void)
{
    const uint64_t epoch = load64(OFF_EPOCH);
    struct rustos_gpu_share_epoch report;

    if (!pool_active() || epoch == 0U || epoch == last_epoch)
        return;
    memset(&report, 0, sizeof(report));
    report.epoch = epoch;
    if (checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_EPOCH, &report) != 0) {
        fprintf(stderr, TAG ": epoch report failed: %s\n", strerror(errno));
        return; /* retried on the next loop turn */
    }
    if (last_epoch != 0U)
        contexts_destroy_all();
    fprintf(stderr, TAG ": RustOS epoch %llu (released %llu stale shares)\n", (unsigned long long)epoch,
            (unsigned long long)report.released);
    last_epoch = epoch;
}

#ifdef RUSTOS_DVM_GPU_POOL_SIM
/* One-shot corruption of a BO_SHARE reply, used to prove RustOS refuses a
 * forged report. `list` has room for `*count + 1` records. */
static void pool_apply_fault(uint64_t mode, struct rustos_gpu_share_extent *list, uint32_t *count)
{
    uint64_t total = 0;

    for (uint32_t i = 0; i < *count; ++i)
        total += list[i].pages;
    switch (mode) {
    case 1: /* first extent starts at the window end */
        list[0].pfn = (pool.gpa + pool.bytes) / RUSTOS_GPU_POOL_PAGE_BYTES;
        break;
    case 2: /* short sum: drop the last extent (or page when only one) */
        if (*count > 1U)
            (*count)--;
        else if (list[0].pages > 1U)
            list[0].pages--;
        else
            *count = 0U;
        break;
    case 3: /* first page twice, sum restored by trimming the tail */
        memmove(&list[1], &list[0], (size_t)*count * sizeof(list[0]));
        list[0].pages = 1U;
        (*count)++;
        if (total > 1U) {
            if (list[*count - 1U].pages > 1U)
                list[*count - 1U].pages--;
            else
                (*count)--;
        }
        break;
    case 4: /* inflated count: sum mismatch */
        list[0].pages++;
        break;
    default:
        break;
    }
}
#endif

static int pool_release_share(uint64_t share_id)
{
    struct rustos_gpu_share_release release = { .share_id = share_id, .generation = share_id >> 32 };

    return checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_RELEASE, &release);
}

static int pool_bo_share(struct context *context, const struct request *request, uint64_t *results,
                         uint32_t *payload_bytes)
{
    struct context_resource meta;
    struct rustos_gpu_share_attach attach;
    struct rustos_gpu_share_extent *list;
    uint32_t capacity = request->response_capacity / RUSTOS_GPU_POOL_EXTENT_BYTES;
    uint32_t count;
    int dmabuf_fd = -1;
    int result;

    /* The DVM must not hand out pages for this generation before RustOS
     * published that it unmapped everything of older generations. */
    if (load64(OFF_QUIESCENT) < current_generation)
        return -EAGAIN;
    if (request->args[0] == 0U || request->args[0] > UINT32_MAX)
        return -EINVAL;
    if (!context_find_resource(context, (uint32_t)request->args[0], &meta))
        return -ENOENT;
    /* Only GTT-only, CPU-accessible buffers have pool pages; VRAM and
     * foreign buffers are never shared. */
    if (!meta.shareable || meta.bytes != request->args[1])
        return -EINVAL;
    /* Bound extent capacity to the BO's actual page count so a 4 KiB BO never
     * reallocs or zeroes a 1 MiB scratch array. */
    const uint64_t bo_pages = meta.bytes / RUSTOS_GPU_POOL_PAGE_BYTES;

    if (bo_pages > 0U && capacity > bo_pages)
        capacity = (uint32_t)bo_pages;
    if (capacity > RUSTOS_GPU_POOL_MAX_EXTENTS)
        capacity = RUSTOS_GPU_POOL_MAX_EXTENTS;
    /* Reuse per-context scratch extent buffer to avoid calloc/free per share. */
    if (context->share_extents_cap < (size_t)capacity + 1U) {
        size_t need = (size_t)capacity + 1U;
        struct rustos_gpu_share_extent *grown =
            realloc(context->share_extents, need * sizeof(*grown));

        if (grown == NULL)
            return -ENOMEM;
        context->share_extents = grown;
        context->share_extents_cap = need;
    }
    list = context->share_extents;
    memset(list, 0, (size_t)capacity * sizeof(*list));
    errno = 0;
    result = libdrm_err(drmPrimeHandleToFD(context->fd, (uint32_t)request->args[0], DRM_CLOEXEC | DRM_RDWR, &dmabuf_fd));
    if (result == 0 && dmabuf_fd < 0)
        result = -EIO;
    if (result != 0)
        return result;
    memset(&attach, 0, sizeof(attach));
    attach.dmabuf_fd = dmabuf_fd;
    attach.flags = meta.write_combine ? RUSTOS_GPU_SHARE_FLAG_WC : 0U;
    attach.generation = current_generation;
    attach.expected_bytes = meta.bytes;
    attach.extents_ptr = (uint64_t)(uintptr_t)list;
    attach.extents_cap = capacity;
    result = checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_ATTACH, &attach);
    /* The module holds its own dma-buf reference for the lease. */
    close(dmabuf_fd);
    if (result != 0)
        return result;
    count = attach.extent_count;
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    {
        const uint64_t mode = atomic_exchange(&armed_fault, 0U);

        if (mode != 0U && count != 0U) {
            pool_apply_fault(mode, list, &count);
            fprintf(stderr, TAG ": injected fault %llu into BO_SHARE reply (share %llu)\n",
                    (unsigned long long)mode, (unsigned long long)attach.share_id);
        }
    }
#endif
    if ((uint64_t)count * RUSTOS_GPU_POOL_EXTENT_BYTES > request->response_capacity) {
        (void)pool_release_share(attach.share_id);
        return -E2BIG;
    }
    memcpy(slot_pointer(request->slot), list, (size_t)count * RUSTOS_GPU_POOL_EXTENT_BYTES);
    results[0] = attach.share_id;
    results[1] = attach.cache;
    results[2] = count;
    results[3] = attach.bytes;
    *payload_bytes = count * RUSTOS_GPU_POOL_EXTENT_BYTES;
    return 0;
}

/* BO_UNSHARE and POOL_RELEASE_GENERATION need no context: the lease outlives
 * the render fd and even the RustOS context that created it. */
static int pool_lease_op(const struct request *request, uint64_t *results)
{
    if (!pool_active())
        return -EOPNOTSUPP;
    if (request->op == OP_BO_UNSHARE) {
        struct rustos_gpu_share_release release = { .share_id = request->args[0], .generation = request->args[1] };

        if (release.generation != (release.share_id >> 32))
            return -ESTALE;
        return checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_RELEASE, &release);
    } else {
        struct rustos_gpu_share_release_generation release = { .generation = request->args[0] };
        int result;

        /* Only an older generation: the current one's leases are live. */
        if (release.generation >= current_generation)
            return -EINVAL;
        result = checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_RELEASE_GENERATION, &release);
        if (result == 0)
            results[0] = release.released;
        return result;
    }
}

/* Rewrite an application's GEM_CREATE into what the pool can serve.
 * Any CPU-accessible BO (`NO_CPU_ACCESS == 0`) may later be mapped into RustOS
 * via `BO_SHARE` -> `drmPrimeHandleToFD` -> `rustos_dvm_gpu_share`: place it
 * in GTT (NUMA node 1 pool) and strip `AMDGPU_GEM_CREATE_VM_ALWAYS_VALID`
 * (which Linux `amdgpu_gem_prime_export` rejects with `-EPERM`), recording
 * `stripped_vm_always_valid` so `AMDGPU_CS` automatically validates it on every
 * submission. GPU-only `NO_CPU_ACCESS` BOs stay natively in VRAM with
 * `VM_ALWAYS_VALID` intact. */
static int pool_rewrite_gem_create(struct rustos_amdgpu_gem_create *create, uint64_t *bytes, bool *shareable,
                                   bool *write_combine, bool *stripped_vm_always_valid)
{
    uint64_t flags = create->domain_flags;
    uint64_t domains = create->domains;

    if (create->bo_size == 0U || create->bo_size > (1ULL << 32) ||
        (create->alignment != 0U && (create->alignment & (create->alignment - 1U)) != 0U) ||
        create->alignment > (1ULL << 30))
        return -EINVAL;
    if (domains == 0U || (domains & ~(RUSTOS_AMDGPU_GEM_DOMAIN_GTT | RUSTOS_AMDGPU_GEM_DOMAIN_VRAM)) != 0U)
        return -EINVAL;
    if ((flags & ~RUSTOS_AMDGPU_GEM_CREATE_ADMITTED_FLAGS) != 0U ||
        ((flags & RUSTOS_AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED) != 0U &&
         (flags & RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS) != 0U))
        return -EINVAL;
    *bytes = (create->bo_size + RUSTOS_GPU_POOL_PAGE_BYTES - 1U) & ~(RUSTOS_GPU_POOL_PAGE_BYTES - 1U);
    if ((flags & RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS) == 0U) {
        domains = RUSTOS_AMDGPU_GEM_DOMAIN_GTT;
        *stripped_vm_always_valid = (flags & RUSTOS_AMDGPU_GEM_CREATE_VM_ALWAYS_VALID) != 0U;
        flags &= ~(RUSTOS_AMDGPU_GEM_CREATE_VM_ALWAYS_VALID | RUSTOS_AMDGPU_GEM_CREATE_VRAM_CONTIGUOUS);
        *shareable = *bytes <= RUSTOS_GPU_POOL_MAX_BO_BYTES;
        *write_combine = *shareable && (flags & RUSTOS_AMDGPU_GEM_CREATE_CPU_GTT_USWC) != 0U;
    } else {
        *stripped_vm_always_valid = false;
        *shareable = false;
        *write_combine = false;
    }
    create->domains = domains;
    create->domain_flags = flags;
    return 0;
}

static bool pool_info_query_allowed(uint32_t query)
{
    switch (query) {
    case RUSTOS_AMDGPU_INFO_ACCEL_WORKING:
    case RUSTOS_AMDGPU_INFO_TIMESTAMP:
    case RUSTOS_AMDGPU_INFO_HW_IP_INFO:
    case RUSTOS_AMDGPU_INFO_HW_IP_COUNT:
    case RUSTOS_AMDGPU_INFO_FW_VERSION:
    case RUSTOS_AMDGPU_INFO_NUM_BYTES_MOVED:
    case RUSTOS_AMDGPU_INFO_VRAM_USAGE:
    case RUSTOS_AMDGPU_INFO_GTT_USAGE:
    case RUSTOS_AMDGPU_INFO_GDS_CONFIG:
    case RUSTOS_AMDGPU_INFO_VRAM_GTT:
    case RUSTOS_AMDGPU_INFO_READ_MMR_REG:
    case RUSTOS_AMDGPU_INFO_DEV_INFO:
    case RUSTOS_AMDGPU_INFO_VIS_VRAM_USAGE:
    case RUSTOS_AMDGPU_INFO_NUM_EVICTIONS:
    case RUSTOS_AMDGPU_INFO_MEMORY:
    case RUSTOS_AMDGPU_INFO_SENSOR:
    case RUSTOS_AMDGPU_INFO_NUM_VRAM_CPU_PAGE_FAULTS:
    case RUSTOS_AMDGPU_INFO_VRAM_LOST_COUNTER:
    case RUSTOS_AMDGPU_INFO_VIDEO_CAPS:
    case RUSTOS_AMDGPU_INFO_MAX_IBS:
    case RUSTOS_AMDGPU_INFO_GPUVM_FAULT:
    case RUSTOS_AMDGPU_INFO_UQ_FW_AREAS:
        return true;
    default:
        return false;
    }
}

static bool pool_cs_chunk_id_allowed(uint32_t chunk_id)
{
    switch (chunk_id) {
    case RUSTOS_AMDGPU_CHUNK_ID_IB:
    case RUSTOS_AMDGPU_CHUNK_ID_FENCE:
    case RUSTOS_AMDGPU_CHUNK_ID_DEPENDENCIES:
    case RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_IN:
    case RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_OUT:
    case RUSTOS_AMDGPU_CHUNK_ID_BO_HANDLES:
    case RUSTOS_AMDGPU_CHUNK_ID_SCHEDULED_DEPENDENCIES:
    case RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_WAIT:
    case RUSTOS_AMDGPU_CHUNK_ID_SYNCOBJ_TIMELINE_SIGNAL:
    case RUSTOS_AMDGPU_CHUNK_ID_CP_GFX_SHADOW:
        return true;
    default:
        return false;
    }
}

static bool pool_cmd_is_wait(uint32_t cmd)
{
    return cmd == IOCTL_AMDGPU_WAIT_CS || cmd == IOCTL_AMDGPU_GEM_WAIT_IDLE ||
           cmd == IOCTL_AMDGPU_WAIT_FENCES || cmd == IOCTL_SYNCOBJ_WAIT;
}

/* Reconstruct pointer-based Linux `DRM_IOCTL_AMDGPU_CS` from the flattened
 * pointer-free wire payload, validating all referenced BO handles and merging
 * any live `stripped_vm_always_valid` BOs of `context` into `BO_HANDLES`. */
static int pool_exec_amdgpu_cs(struct context *context, uint8_t *wire, uint32_t wire_len,
                               struct rustos_amdgpu_cs *cs_out)
{
    struct rustos_amdgpu_cs cs;
    struct rustos_amdgpu_cs_chunk chunks[RUSTOS_GPU_POOL_MAX_CS_CHUNKS + 1U];
    uint64_t chunk_ptrs[RUSTOS_GPU_POOL_MAX_CS_CHUNKS + 1U];
    struct rustos_amdgpu_bo_list_in bo_list_hdr;
    struct rustos_amdgpu_bo_list_entry *merged_bos = NULL;
    uint32_t merged_count = 0U;
    int bo_handles_chunk_idx = -1;
    uint32_t total_chunks = 0U;
    size_t cursor = sizeof(cs);
    int result;

    if (wire_len < sizeof(cs))
        return -EINVAL;
    memcpy(&cs, wire, sizeof(cs));
    if (cs.chunks != 0U || cs.num_chunks > RUSTOS_GPU_POOL_MAX_CS_CHUNKS)
        return -EINVAL;
    if (cs.num_chunks == 0U && wire_len != sizeof(cs))
        return -EINVAL;
    memset(chunks, 0, sizeof(chunks));
    memset(&bo_list_hdr, 0, sizeof(bo_list_hdr));

    for (uint32_t i = 0U; i < cs.num_chunks; ++i) {
        struct rustos_amdgpu_wire_chunk_hdr hdr;
        size_t aligned_len;
        uint8_t *payload;

        if (cursor + sizeof(hdr) > wire_len)
            return -EINVAL;
        memcpy(&hdr, wire + cursor, sizeof(hdr));
        cursor += sizeof(hdr);
        if (!pool_cs_chunk_id_allowed(hdr.chunk_id) || hdr.payload_bytes == 0U ||
            (hdr.payload_bytes & 3U) != 0U || hdr.payload_bytes > RUSTOS_GPU_POOL_MAX_CS_BYTES)
            return -EINVAL;
        aligned_len = ((size_t)hdr.payload_bytes + 7U) & ~(size_t)7U;
        if (aligned_len > wire_len - cursor)
            return -EINVAL;
        payload = wire + cursor;
        cursor += aligned_len;

        if (hdr.chunk_id == RUSTOS_AMDGPU_CHUNK_ID_BO_HANDLES) {
            if (bo_handles_chunk_idx >= 0 || hdr.payload_bytes < sizeof(struct rustos_amdgpu_bo_list_in))
                return -EINVAL;
            memcpy(&bo_list_hdr, payload, sizeof(bo_list_hdr));
            if (bo_list_hdr.bo_info_ptr != 0U ||
                bo_list_hdr.bo_info_size != sizeof(struct rustos_amdgpu_bo_list_entry) ||
                bo_list_hdr.bo_number > RUSTOS_GPU_POOL_MAX_BO_LIST_ENTRIES ||
                (size_t)hdr.payload_bytes !=
                    sizeof(bo_list_hdr) + (size_t)bo_list_hdr.bo_number * sizeof(struct rustos_amdgpu_bo_list_entry))
                return -EINVAL;
            const struct rustos_amdgpu_bo_list_entry *entries =
                (const struct rustos_amdgpu_bo_list_entry *)(const void *)(payload + sizeof(bo_list_hdr));
            for (uint32_t j = 0U; j < bo_list_hdr.bo_number; ++j) {
                struct context_resource meta;

                if (!context_find_resource(context, entries[j].bo_handle, &meta))
                    return -ENOENT;
            }
            bo_list_hdr.bo_info_ptr = (uint64_t)(uintptr_t)entries;
            chunks[i].chunk_id = hdr.chunk_id;
            chunks[i].length_dw = (uint32_t)(sizeof(bo_list_hdr) / 4U);
            chunks[i].chunk_data = (uint64_t)(uintptr_t)&bo_list_hdr;
            bo_handles_chunk_idx = (int)i;
        } else {
            if (hdr.chunk_id == RUSTOS_AMDGPU_CHUNK_ID_FENCE) {
                uint32_t fence_bo = 0U;
                struct context_resource meta;

                if (hdr.payload_bytes < 8U)
                    return -EINVAL;
                memcpy(&fence_bo, payload, sizeof(fence_bo));
                if (!context_find_resource(context, fence_bo, &meta))
                    return -ENOENT;
            }
            chunks[i].chunk_id = hdr.chunk_id;
            chunks[i].length_dw = hdr.payload_bytes / 4U;
            chunks[i].chunk_data = (uint64_t)(uintptr_t)payload;
        }
        chunk_ptrs[i] = (uint64_t)(uintptr_t)&chunks[i];
    }
    if (cursor != wire_len)
        return -EINVAL;
    total_chunks = cs.num_chunks;

    /* Merge any live BOs whose VM_ALWAYS_VALID flag was stripped so Linux
     * amdgpu validates them into the VM on every submission. */
    if (cs.bo_list_handle == 0U && cs.num_chunks > 0U) {
        size_t extra_max = 0U;

        for (size_t i = 0U; i < context->res_count; ++i)
            if (context->res_table[i].stripped_vm_always_valid)
                extra_max++;
        if (extra_max > 0U) {
            const uint32_t orig_count = bo_handles_chunk_idx >= 0 ? bo_list_hdr.bo_number : 0U;
            const struct rustos_amdgpu_bo_list_entry *orig_entries =
                orig_count > 0U ? (const struct rustos_amdgpu_bo_list_entry *)(uintptr_t)bo_list_hdr.bo_info_ptr
                                : NULL;
            const size_t cap = (size_t)orig_count + extra_max;

            if (cap > RUSTOS_GPU_POOL_MAX_BO_LIST_ENTRIES)
                return -ENOSPC;
            merged_bos = malloc(cap * sizeof(*merged_bos));
            if (merged_bos == NULL)
                return -ENOMEM;
            if (orig_count > 0U)
                memcpy(merged_bos, orig_entries, (size_t)orig_count * sizeof(*merged_bos));
            merged_count = orig_count;
            for (size_t i = 0U; i < context->res_count; ++i) {
                if (!context->res_table[i].stripped_vm_always_valid)
                    continue;
                const uint32_t h = context->res_table[i].bo_handle;
                bool dup = false;

                for (uint32_t j = 0U; j < orig_count; ++j) {
                    if (merged_bos[j].bo_handle == h) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    merged_bos[merged_count].bo_handle = h;
                    merged_bos[merged_count].bo_priority = 0U;
                    merged_count++;
                }
            }
            if (bo_handles_chunk_idx >= 0) {
                bo_list_hdr.bo_number = merged_count;
                bo_list_hdr.bo_info_ptr = (uint64_t)(uintptr_t)merged_bos;
            } else if (merged_count > 0U) {
                bo_list_hdr.operation = RUSTOS_AMDGPU_BO_LIST_OP_CREATE;
                bo_list_hdr.list_handle = 0U;
                bo_list_hdr.bo_number = merged_count;
                bo_list_hdr.bo_info_size = sizeof(struct rustos_amdgpu_bo_list_entry);
                bo_list_hdr.bo_info_ptr = (uint64_t)(uintptr_t)merged_bos;
                chunks[total_chunks].chunk_id = RUSTOS_AMDGPU_CHUNK_ID_BO_HANDLES;
                chunks[total_chunks].length_dw = (uint32_t)(sizeof(bo_list_hdr) / 4U);
                chunks[total_chunks].chunk_data = (uint64_t)(uintptr_t)&bo_list_hdr;
                chunk_ptrs[total_chunks] = (uint64_t)(uintptr_t)&chunks[total_chunks];
                total_chunks++;
            }
        }
    }

    cs.num_chunks = total_chunks;
    cs.chunks = total_chunks > 0U ? (uint64_t)(uintptr_t)chunk_ptrs : 0U;
    result = checked_ioctl(context->fd, IOCTL_AMDGPU_CS, &cs);
    free(merged_bos);
    if (result == 0) {
        const uint64_t count = ++context->execbuffers;

        if ((count & (count - 1U)) == 0U)
            fprintf(stderr, TAG ": native context %u amdgpu_cs=%llu resources=%llu\n", context->id,
                    (unsigned long long)count, (unsigned long long)context->resources);
        *cs_out = cs;
    }
    return result;
}

#ifdef RUSTOS_DVM_GPU_POOL_SIM
static bool pool_is_sim_cmd(uint32_t cmd)
{
    return cmd == IOCTL_SIM_FILL || cmd == IOCTL_SIM_VERIFY || cmd == IOCTL_SIM_INFO ||
           cmd == IOCTL_SIM_POISON_FREED || cmd == IOCTL_SIM_RESTART_WORKER ||
           cmd == IOCTL_SIM_FAULT_INJECT || cmd == IOCTL_SIM_CACHE_INFO;
}
#endif

static int pool_drm_ioctl_buf(struct context *context, uint32_t cmd, bool caller_holds_serial,
                              const uint8_t *in_buf, uint32_t in_len,
                              uint8_t *out_buf, uint32_t out_cap,
                              uint32_t *out_len)
{
    uint8_t stack_buf[RUSTOS_GPU_RPC_INLINE_CMP_MAX_BYTES];
    uint8_t *heap_buf = NULL;
    uint8_t *buffer = stack_buf;
    size_t size = 0U;
    bool reply = true;
    bool variable_in = false;
    bool needs_handle = false;
    bool custom_reply = false;
    uint32_t handle = 0U;
    int result;

    *out_len = 0U;
    memset(stack_buf, 0, sizeof(stack_buf));

    /* Explicit whitelist: GEM_USERPTR and arbitrary user pointers are refused. */
    switch (cmd) {
    case IOCTL_AMDGPU_GEM_CREATE:
        size = sizeof(struct rustos_amdgpu_gem_create);
        break;
    case IOCTL_AMDGPU_GEM_MMAP:
        size = sizeof(struct rustos_amdgpu_gem_mmap);
        needs_handle = true;
        break;
    case IOCTL_AMDGPU_CTX:
        size = sizeof(struct rustos_amdgpu_ctx);
        break;
    case IOCTL_AMDGPU_BO_LIST:
        size = sizeof(struct rustos_amdgpu_bo_list_in);
        variable_in = true;
        break;
    case IOCTL_AMDGPU_GEM_METADATA:
        size = sizeof(struct rustos_amdgpu_gem_metadata);
        needs_handle = true;
        break;
    case IOCTL_AMDGPU_GEM_WAIT_IDLE:
        size = sizeof(struct rustos_amdgpu_gem_wait_idle);
        needs_handle = true;
        break;
    case IOCTL_AMDGPU_GEM_VA:
        size = sizeof(struct rustos_amdgpu_gem_va);
        reply = false;
        break;
    case IOCTL_AMDGPU_CS:
        size = sizeof(struct rustos_amdgpu_cs);
        variable_in = true;
        break;
    case IOCTL_AMDGPU_WAIT_CS:
        size = sizeof(struct rustos_amdgpu_wait_cs);
        break;
    case IOCTL_AMDGPU_INFO:
        size = sizeof(struct rustos_amdgpu_info);
        custom_reply = true;
        break;
    case IOCTL_AMDGPU_GEM_OP:
        size = sizeof(struct rustos_amdgpu_gem_op);
        needs_handle = true;
        custom_reply = true;
        break;
    case IOCTL_AMDGPU_WAIT_FENCES:
        size = sizeof(struct rustos_amdgpu_wait_fences);
        variable_in = true;
        break;
    case IOCTL_AMDGPU_VM:
        size = sizeof(struct rustos_amdgpu_vm);
        break;
    case IOCTL_AMDGPU_FENCE_TO_HANDLE:
        size = sizeof(struct rustos_amdgpu_fence_to_handle);
        break;
    case IOCTL_SYNCOBJ_CREATE:
        size = sizeof(struct rustos_syncobj_create);
        break;
    case IOCTL_SYNCOBJ_DESTROY:
        size = sizeof(struct rustos_syncobj_destroy);
        break;
    case IOCTL_SYNCOBJ_WAIT:
        size = sizeof(struct rustos_syncobj_wait);
        variable_in = true;
        break;
    case IOCTL_SYNCOBJ_RESET:
    case IOCTL_SYNCOBJ_SIGNAL:
        size = sizeof(struct rustos_syncobj_array);
        reply = false;
        variable_in = true;
        break;
    case IOCTL_SYNCOBJ_TRANSFER:
        size = sizeof(struct rustos_syncobj_transfer);
        break;
    case IOCTL_GEM_CLOSE:
        size = 8U;
        reply = false;
        needs_handle = true;
        break;
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    case IOCTL_SIM_FILL:
        size = sizeof(struct rustos_sim_fill);
        needs_handle = true;
        break;
    case IOCTL_SIM_VERIFY:
        size = sizeof(struct rustos_sim_verify);
        needs_handle = true;
        break;
    case IOCTL_SIM_INFO:
        size = sizeof(struct rustos_sim_info);
        needs_handle = true;
        break;
    case IOCTL_SIM_CACHE_INFO:
        size = sizeof(struct rustos_sim_cache_info);
        needs_handle = true;
        break;
    case IOCTL_SIM_POISON_FREED:
    case IOCTL_SIM_RESTART_WORKER:
    case IOCTL_SIM_FAULT_INJECT:
        size = sizeof(struct rustos_sim_u64);
        break;
#endif
    default:
        return -EOPNOTSUPP;
    }
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    if (!pool_sim && pool_is_sim_cmd(cmd))
        return -EOPNOTSUPP;
#endif
    if (in_len > RUSTOS_GPU_POOL_MAX_CS_BYTES || (variable_in ? in_len < size : in_len != size))
        return -EINVAL;
    if (!custom_reply && (reply ? out_cap < size : out_cap != 0U))
        return -EINVAL;
    /* Deep copy so peer cannot mutate validated fields during ioctl. */
    if (in_len > sizeof(stack_buf)) {
        heap_buf = malloc(in_len);
        if (heap_buf == NULL)
            return -ENOMEM;
        buffer = heap_buf;
    }
    memcpy(buffer, in_buf, in_len);
    if (needs_handle) {
        struct context_resource meta;
        bool found;

        memcpy(&handle, buffer, sizeof(handle));
        if (!caller_holds_serial)
            pthread_mutex_lock(&context->serial);
        found = context_find_resource(context, handle, &meta);
        if (!caller_holds_serial)
            pthread_mutex_unlock(&context->serial);
        if (!found) {
            free(heap_buf);
            return -ENOENT;
        }
    }

    switch (cmd) {
    case IOCTL_AMDGPU_GEM_CREATE: {
        struct rustos_amdgpu_gem_create create;
        struct context_resource item;
        uint64_t bytes = 0;
        bool shareable = false;
        bool write_combine = false;
        bool stripped_vm_always_valid = false;

        memcpy(&create, buffer, sizeof(create));
        result = pool_rewrite_gem_create(&create, &bytes, &shareable, &write_combine,
                                         &stripped_vm_always_valid);
        if (result != 0)
            goto out;
        if (context->res_count >= MAX_CONTEXT_RESOURCES) {
            result = -ENOSPC;
            goto out;
        }
        memcpy(buffer, &create, sizeof(create));
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            goto out;
        memcpy(&handle, buffer, sizeof(handle));
        memset(&item, 0, sizeof(item));
        item.bo_handle = handle;
        item.size = bytes > UINT32_MAX ? UINT32_MAX : (uint32_t)bytes;
        item.bytes = bytes;
        item.shareable = shareable;
        item.write_combine = write_combine;
        item.stripped_vm_always_valid = stripped_vm_always_valid;
        if (handle == 0U || context_record_resource(context, &item) != 0) {
            struct drm_gem_close close_request = { .handle = handle };

            (void)checked_ioctl(context->fd, DRM_IOCTL_GEM_CLOSE, &close_request);
            result = handle == 0U ? -EIO : -ENOMEM;
            goto out;
        }
        context->resources++;
        break;
    }
    case IOCTL_AMDGPU_GEM_MMAP: {
        struct rustos_amdgpu_gem_mmap mmap_request;

        memcpy(&mmap_request, buffer, sizeof(mmap_request));
        if (mmap_request.pad != 0U) {
            result = -EINVAL;
            goto out;
        }
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            goto out;
        break;
    }
    case IOCTL_AMDGPU_BO_LIST: {
        struct rustos_amdgpu_bo_list_in bl;

        memcpy(&bl, buffer, sizeof(bl));
        if (bl.bo_info_ptr != 0U) {
            result = -EINVAL;
            goto out;
        }
        if (bl.operation == RUSTOS_AMDGPU_BO_LIST_OP_DESTROY) {
            if (in_len != sizeof(bl)) {
                result = -EINVAL;
                goto out;
            }
        } else if (bl.operation == RUSTOS_AMDGPU_BO_LIST_OP_CREATE ||
                   bl.operation == RUSTOS_AMDGPU_BO_LIST_OP_UPDATE) {
            if (bl.bo_info_size != sizeof(struct rustos_amdgpu_bo_list_entry) ||
                bl.bo_number > RUSTOS_GPU_POOL_MAX_BO_LIST_ENTRIES ||
                in_len != sizeof(bl) + bl.bo_number * sizeof(struct rustos_amdgpu_bo_list_entry)) {
                result = -EINVAL;
                goto out;
            }
            const struct rustos_amdgpu_bo_list_entry *entries =
                (const struct rustos_amdgpu_bo_list_entry *)(const void *)(buffer + sizeof(bl));
            for (uint32_t j = 0U; j < bl.bo_number; ++j) {
                struct context_resource meta;

                if (!context_find_resource(context, entries[j].bo_handle, &meta)) {
                    result = -ENOENT;
                    goto out;
                }
            }
            if (bl.bo_number > 0U)
                bl.bo_info_ptr = (uint64_t)(uintptr_t)entries;
        } else {
            result = -EINVAL;
            goto out;
        }
        result = checked_ioctl(context->fd, cmd, &bl);
        if (result != 0)
            goto out;
        memcpy(buffer, &bl, sizeof(bl));
        break;
    }
    case IOCTL_AMDGPU_CS: {
        struct rustos_amdgpu_cs cs_out;

        memset(&cs_out, 0, sizeof(cs_out));
        result = pool_exec_amdgpu_cs(context, buffer, in_len, &cs_out);
        if (result != 0)
            goto out;
        memcpy(buffer, &cs_out, sizeof(cs_out));
        break;
    }
    case IOCTL_AMDGPU_INFO: {
        struct rustos_amdgpu_info info;
        uint8_t info_out[RUSTOS_GPU_POOL_MAX_INFO_BYTES];

        memcpy(&info, buffer, sizeof(info));
        if (!pool_info_query_allowed(info.query)) {
            result = -EOPNOTSUPP;
            goto out;
        }
        if (info.return_pointer != 0U || info.return_size == 0U ||
            info.return_size > sizeof(info_out) || out_cap < info.return_size) {
            result = -EINVAL;
            goto out;
        }
        if (info.query == RUSTOS_AMDGPU_INFO_READ_MMR_REG) {
            const uint32_t count = (uint32_t)(info.param0 >> 32);
            const uint32_t flags = (uint32_t)(info.param1 >> 32);

            if (count == 0U || count > RUSTOS_GPU_POOL_MAX_MMR_COUNT ||
                flags != 0U || info.return_size != count * 4U) {
                result = -EINVAL;
                goto out;
            }
        }
        memset(info_out, 0, info.return_size);
        info.return_pointer = (uintptr_t)info_out;
        result = checked_ioctl(context->fd, cmd, &info);
        if (result == 0) {
            memcpy(out_buf, info_out, info.return_size);
            *out_len = info.return_size;
        }
        goto out;
    }
    case IOCTL_AMDGPU_GEM_OP: {
        struct rustos_amdgpu_gem_op gem_op;

        memcpy(&gem_op, buffer, sizeof(gem_op));
        if (gem_op.op == RUSTOS_AMDGPU_GEM_OP_GET_GEM_CREATE_INFO) {
            struct rustos_amdgpu_gem_create create_info;

            if (gem_op.value != 0U || out_cap < sizeof(create_info)) {
                result = -EINVAL;
                goto out;
            }
            memset(&create_info, 0, sizeof(create_info));
            gem_op.value = (uintptr_t)&create_info;
            result = checked_ioctl(context->fd, cmd, &gem_op);
            if (result == 0) {
                memcpy(out_buf, &create_info, sizeof(create_info));
                *out_len = (uint32_t)sizeof(create_info);
            }
            goto out;
        } else if (gem_op.op == RUSTOS_AMDGPU_GEM_OP_SET_PLACEMENT) {
            if (out_cap != 0U || gem_op.value == 0U ||
                (gem_op.value & ~(RUSTOS_AMDGPU_GEM_DOMAIN_GTT | RUSTOS_AMDGPU_GEM_DOMAIN_VRAM)) != 0U) {
                result = -EINVAL;
                goto out;
            }
            struct context_resource meta;
            if (context_find_resource(context, gem_op.handle, &meta) && meta.shareable)
                gem_op.value = RUSTOS_AMDGPU_GEM_DOMAIN_GTT;
            result = checked_ioctl(context->fd, cmd, &gem_op);
            goto out;
        } else {
            result = -EINVAL;
            goto out;
        }
    }
    case IOCTL_AMDGPU_WAIT_FENCES: {
        struct rustos_amdgpu_wait_fences wf;

        memcpy(&wf, buffer, sizeof(wf));
        if (wf.fences != 0U || wf.fence_count == 0U ||
            wf.fence_count > RUSTOS_GPU_POOL_MAX_WAIT_FENCES ||
            in_len != sizeof(wf) + wf.fence_count * sizeof(struct rustos_amdgpu_fence)) {
            result = -EINVAL;
            goto out;
        }
        wf.fences = (uint64_t)(uintptr_t)(buffer + sizeof(wf));
        result = checked_ioctl(context->fd, cmd, &wf);
        if (result != 0)
            goto out;
        memcpy(buffer, &wf, sizeof(wf));
        break;
    }
    case IOCTL_AMDGPU_FENCE_TO_HANDLE: {
        struct rustos_amdgpu_fence_to_handle fth;

        memcpy(&fth, buffer, sizeof(fth));
        if (fth.pad != 0U) {
            result = -EINVAL;
            goto out;
        }
        if (fth.what != RUSTOS_AMDGPU_FENCE_TO_HANDLE_GET_SYNCOBJ) {
            result = -EOPNOTSUPP;
            goto out;
        }
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            goto out;
        break;
    }
    case IOCTL_SYNCOBJ_WAIT: {
        struct rustos_syncobj_wait wait_req;
        uint32_t handles[RUSTOS_GPU_POOL_MAX_SYNCOBJ_WAIT_HANDLES];

        memcpy(&wait_req, buffer, sizeof(wait_req));
        if (wait_req.handles != 0U || wait_req.count_handles == 0U ||
            wait_req.count_handles > RUSTOS_GPU_POOL_MAX_SYNCOBJ_WAIT_HANDLES ||
            in_len != size + wait_req.count_handles * sizeof(uint32_t)) {
            result = -EINVAL;
            goto out;
        }
        memcpy(handles, buffer + size, wait_req.count_handles * sizeof(uint32_t));
        wait_req.handles = (uintptr_t)handles;
        result = checked_ioctl(context->fd, cmd, &wait_req);
        if (result != 0)
            goto out;
        wait_req.handles = 0U;
        memcpy(buffer, &wait_req, sizeof(wait_req));
        break;
    }
    case IOCTL_SYNCOBJ_RESET:
    case IOCTL_SYNCOBJ_SIGNAL: {
        struct rustos_syncobj_array arr;
        uint32_t handles[RUSTOS_GPU_POOL_MAX_SYNCOBJ_ARRAY_HANDLES];

        memcpy(&arr, buffer, sizeof(arr));
        if (arr.handles != 0U || arr.count_handles == 0U ||
            arr.count_handles > RUSTOS_GPU_POOL_MAX_SYNCOBJ_ARRAY_HANDLES ||
            in_len != size + arr.count_handles * sizeof(uint32_t)) {
            result = -EINVAL;
            goto out;
        }
        memcpy(handles, buffer + size, arr.count_handles * sizeof(uint32_t));
        arr.handles = (uintptr_t)handles;
        result = checked_ioctl(context->fd, cmd, &arr);
        goto out;
    }
    case IOCTL_GEM_CLOSE: {
        uint32_t pad;

        memcpy(&pad, buffer + 4, sizeof(pad));
        if (pad != 0U) {
            result = -EINVAL;
            goto out;
        }
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result == 0)
            context_remove_resource(context, handle);
        goto out;
    }
    case IOCTL_AMDGPU_CTX:
    case IOCTL_AMDGPU_GEM_METADATA:
    case IOCTL_AMDGPU_GEM_WAIT_IDLE:
    case IOCTL_AMDGPU_WAIT_CS:
    case IOCTL_AMDGPU_VM:
    case IOCTL_SYNCOBJ_CREATE:
    case IOCTL_SYNCOBJ_DESTROY:
    case IOCTL_SYNCOBJ_TRANSFER:
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            goto out;
        break;
    case IOCTL_AMDGPU_GEM_VA: {
        struct rustos_amdgpu_gem_va va;

        memcpy(&va, buffer, sizeof(va));
        if (va.num_syncobj_handles != 0U || va.input_fence_syncobj_handles != 0U) {
            result = -EINVAL;
            goto out;
        }
        if (va.handle != 0U || va.operation != RUSTOS_AMDGPU_VA_OP_CLEAR) {
            struct context_resource meta;

            if (!context_find_resource(context, va.handle, &meta)) {
                result = -ENOENT;
                goto out;
            }
        }
        result = checked_ioctl(context->fd, cmd, buffer);
        goto out;
    }
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    case IOCTL_SIM_RESTART_WORKER: {
        struct rustos_sim_u64 reason;

        memcpy(&reason, buffer, sizeof(reason));
        fprintf(stderr, TAG ": RESTART_WORKER requested (reason %llu)\n", (unsigned long long)reason.value);
        restart_requested = 1;
        break;
    }
    case IOCTL_SIM_FAULT_INJECT: {
        struct rustos_sim_u64 mode;

        memcpy(&mode, buffer, sizeof(mode));
        if (mode.value > SIM_FAULT_MODES) {
            result = -EINVAL;
            goto out;
        }
        atomic_store(&armed_fault, mode.value);
        break;
    }
    case IOCTL_SIM_FILL:
    case IOCTL_SIM_VERIFY:
    case IOCTL_SIM_INFO:
    case IOCTL_SIM_CACHE_INFO:
    case IOCTL_SIM_POISON_FREED:
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            goto out;
        break;
#endif
    default:
        result = -EOPNOTSUPP;
        goto out;
    }
    if (reply) {
        memcpy(out_buf, buffer, size);
        *out_len = (uint32_t)size;
    }
    result = 0;
out:
    if (result != 0 && !pool_sim && result != -ETIME && result != -EAGAIN) {
        static _Atomic unsigned pool_err_logs = 0U;
        if (atomic_fetch_add(&pool_err_logs, 1U) < 16U)
            fprintf(stderr, TAG ": pool_drm_ioctl cmd=0x%08x err=%d\n", cmd, result);
    }
    free(heap_buf);
    return result;
}

static int pool_drm_ioctl(struct context *context, bool caller_holds_serial,
                          const struct request *request, uint32_t *payload_bytes)
{
    const uint32_t cmd = (uint32_t)request->args[0];

    if (request->slot == NO_SLOT)
        return -EINVAL;
    uint8_t *slot = slot_pointer(request->slot);
    return pool_drm_ioctl_buf(context, cmd, caller_holds_serial, slot, request->payload_bytes,
                              slot, request->response_capacity, payload_bytes);
}

/* Post one inline completion record into `context`'s ring if still attached
 * (and, when `expected_base` is non-NULL, still pointing to the same slot).
 * Lock order: callers may hold `context_lock` outside `cmp_lock`, never reverse. */
static bool ctx_ring_post_completion(struct context *context, uint8_t *expected_base,
                                     const uint8_t *rsp)
{
    bool posted = false;

    pthread_mutex_lock(&context->cmp_lock);
    uint8_t *ring_base = context->ctx_ring_base;
    if (ring_base != NULL && (expected_base == NULL || ring_base == expected_base)) {
        const uint64_t cmp_prod = __atomic_load_n(
            (uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CMP_PRODUCER), __ATOMIC_ACQUIRE);
        const uint64_t cmp_cons = __atomic_load_n(
            (uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CMP_CONSUMER), __ATOMIC_ACQUIRE);
        if (cmp_prod >= cmp_cons && cmp_prod - cmp_cons < RUSTOS_GPU_RPC_CTX_RING_DEPTH) {
            const uint64_t cmp_off = RUSTOS_GPU_RPC_CTX_RING_CMP_OFFSET +
                                     (cmp_prod % RUSTOS_GPU_RPC_CTX_RING_DEPTH) * RECORD_BYTES;

            memcpy(ring_base + cmp_off, rsp, RECORD_BYTES);
            store_fence();
            __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CMP_PRODUCER),
                             cmp_prod + 1U, __ATOMIC_RELEASE);
            posted = true;
        }
    }
    pthread_mutex_unlock(&context->cmp_lock);
    return posted;
}

static int op_ctx_ring_attach(struct context *context, const struct request *request, uint64_t *results)
{
    const uint64_t slot = request->args[0];

    if (slot >= RUSTOS_GPU_RPC_CTX_RING_COUNT)
        return -EINVAL;
    const uint64_t offset = RUSTOS_GPU_RPC_CTX_RINGS_OFFSET + slot * RUSTOS_GPU_RPC_CTX_RING_STRIDE;
    uint8_t *ring_base = base + offset;

    pthread_mutex_lock(&context_lock);
    for (unsigned i = 0; i < MAX_CONTEXTS; ++i) {
        if (contexts[i].used && !contexts[i].dying && &contexts[i] != context &&
            contexts[i].ctx_ring_base != NULL && contexts[i].ctx_ring_slot == (uint32_t)slot) {
            pthread_mutex_unlock(&context_lock);
            return -EBUSY;
        }
    }
    pthread_mutex_lock(&context->cmp_lock);
    if (context->ctx_ring_base != NULL) {
        pthread_mutex_unlock(&context->cmp_lock);
        pthread_mutex_unlock(&context_lock);
        return -EBUSY;
    }
    memset(ring_base, 0, RUSTOS_GPU_RPC_CTX_RING_HEADER_BYTES);
    __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_GENERATION),
                     current_generation, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CONTEXT_ID),
                     context->id, __ATOMIC_RELEASE);
    __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_REQ_PRODUCER),
                     0ULL, __ATOMIC_RELEASE);
    __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_REQ_CONSUMER),
                     0ULL, __ATOMIC_RELEASE);
    __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CMP_PRODUCER),
                     0ULL, __ATOMIC_RELEASE);
    __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_CMP_CONSUMER),
                     0ULL, __ATOMIC_RELEASE);
    __atomic_store_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED),
                     0U, __ATOMIC_RELEASE);
    store_fence();
    __atomic_store_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_STATE),
                     RUSTOS_GPU_RPC_CTX_RING_STATE_ACTIVE, __ATOMIC_RELEASE);
    context->ctx_ring_slot = (uint32_t)slot;
    context->ctx_ring_base = ring_base;
    {
        const unsigned idx = (unsigned)(context - contexts);
        if (idx < MAX_CONTEXTS)
            __atomic_fetch_or(&active_ctx_ring_mask, (1ULL << idx), __ATOMIC_RELEASE);
    }
    __atomic_fetch_add(&active_ctx_rings, 1U, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&context->cmp_lock);
    pthread_mutex_unlock(&context_lock);
    results[0] = offset;
    results[1] = RUSTOS_GPU_RPC_CTX_RING_DEPTH;
    return 0;
}

static int op_ctx_ring_detach(struct context *context, const struct request *request)
{
    int status = -ENOENT;

    pthread_mutex_lock(&context_lock);
    pthread_mutex_lock(&context->cmp_lock);
    if (context->ctx_ring_base != NULL && context->ctx_ring_slot == (uint32_t)request->args[0]) {
        const unsigned idx = (unsigned)(context - contexts);
        __atomic_store_n((uint32_t *)(void *)(context->ctx_ring_base + RUSTOS_GPU_RPC_CTX_HDR_STATE),
                         RUSTOS_GPU_RPC_CTX_RING_STATE_REVOKED, __ATOMIC_RELEASE);
        context->ctx_ring_base = NULL;
        context->ctx_ring_slot = 0U;
        if (idx < MAX_CONTEXTS)
            __atomic_fetch_and(&active_ctx_ring_mask, ~(1ULL << idx), __ATOMIC_RELEASE);
        if (active_ctx_rings > 0U)
            __atomic_fetch_sub(&active_ctx_rings, 1U, __ATOMIC_RELEASE);
        status = 0;
    }
    pthread_mutex_unlock(&context->cmp_lock);
    pthread_mutex_unlock(&context_lock);
    return status;
}

static int pool_prime_export(struct context *context, const struct request *request, uint64_t *results)
{
    const uint32_t bo_handle = (uint32_t)request->args[0];
    const uint32_t prime_flags = (uint32_t)request->args[1];
    struct context_resource meta;
    int dmabuf_fd = -1;
    int result;

    if (request->args[0] == 0U || request->args[0] > UINT32_MAX ||
        request->args[1] > UINT32_MAX ||
        (prime_flags & ~(uint32_t)(DRM_CLOEXEC | DRM_RDWR)) != 0U)
        return -EINVAL;
    if (!context_find_resource(context, bo_handle, &meta))
        return -ENOENT;
    errno = 0;
    result = libdrm_err(drmPrimeHandleToFD(context->fd, bo_handle, DRM_CLOEXEC | DRM_RDWR, &dmabuf_fd));
    if (result == 0 && dmabuf_fd < 0)
        result = -EIO;
    if (result != 0)
        return result;
    const off_t end = lseek(dmabuf_fd, 0, SEEK_END);
    const uint64_t size_bytes = end > 0 ? (uint64_t)end : meta.bytes;
    uint64_t export_id = 0U;

    if (end > 0)
        (void)lseek(dmabuf_fd, 0, SEEK_SET);
    if (size_bytes == 0ULL) {
        close(dmabuf_fd);
        return -EINVAL;
    }
    result = prime_register(dmabuf_fd, size_bytes, &meta, &export_id);
    if (result != 0) {
        close(dmabuf_fd);
        return result;
    }
    results[0] = export_id;
    results[1] = size_bytes;
    results[2] = meta.width;
    results[3] = meta.height;
    results[4] = meta.stride;
    results[5] = meta.format;
    return 0;
}

static int pool_prime_import(struct context *context, const struct request *request, uint64_t *results)
{
    struct prime_export meta = { 0 };
    int dup_fd = -1;
    uint32_t bo_handle = 0U;
    int result;

    result = prime_dup_fd(request->args[0], request->args[1], &meta, &dup_fd);
    if (result != 0)
        return result;
    errno = 0;
    result = libdrm_err(drmPrimeFDToHandle(context->fd, dup_fd, &bo_handle));
    close(dup_fd);
    if (result == 0 && bo_handle == 0U)
        result = -EIO;
    if (result != 0)
        return result;
    struct context_resource existing;
    const bool already_open = context_find_resource(context, bo_handle, &existing);

    if (!already_open) {
        const uint64_t rounded = (meta.size_bytes + RUSTOS_GPU_POOL_PAGE_BYTES - 1ULL) &
                                 ~(RUSTOS_GPU_POOL_PAGE_BYTES - 1ULL);
        const struct context_resource item = {
            .bo_handle = bo_handle,
            .size = rounded > UINT32_MAX ? UINT32_MAX : (uint32_t)rounded,
            .bytes = rounded,
            .shareable = rounded <= RUSTOS_GPU_POOL_MAX_BO_BYTES,
            .write_combine = meta.write_combine,
        };
        if (context_record_resource(context, &item) != 0) {
            struct drm_gem_close close_request = { .handle = bo_handle };

            (void)checked_ioctl(context->fd, DRM_IOCTL_GEM_CLOSE, &close_request);
            return -ENOMEM;
        }
        context->resources++;
    }
    results[0] = bo_handle;
    results[1] = meta.size_bytes;
    results[2] = meta.width;
    results[3] = meta.height;
    results[4] = meta.stride;
    results[5] = meta.format;
    results[6] = 0U;
    return 0;
}

static int pool_dispatch(struct context *context, bool caller_holds_serial,
                         const struct request *request, uint64_t *results,
                         uint32_t *payload_bytes, int *fence_fd_out)
{
    switch (request->op) {
    case OP_CONTEXT_CREATE:
        if (request->args[0] != CONTEXT_NATIVE)
            return -EOPNOTSUPP; /* virgl capsets need the virtio-gpu backend */
        context->native = true;
        /* Optional piggybacked ring attach (`args[1] = slot + 1`): eliminates
         * a second control-ring RPC on every native render-node open(). */
        if (request->args[1] != 0U) {
            struct request attach_req = *request;

            attach_req.args[0] = request->args[1] - 1U;
            if (op_ctx_ring_attach(context, &attach_req, results) != 0) {
                results[0] = 0U;
                results[1] = 0U;
            }
        }
        return 0;
    case OP_DRM_IOCTL:
        return context->native ? pool_drm_ioctl(context, caller_holds_serial, request, payload_bytes) : -EBADF;
    case OP_BO_SHARE:
        return context->native ? pool_bo_share(context, request, results, payload_bytes) : -EBADF;
    case OP_PRIME_EXPORT:
        return context->native ? pool_prime_export(context, request, results) : -EBADF;
    case OP_PRIME_IMPORT:
        return context->native ? pool_prime_import(context, request, results) : -EBADF;
    case OP_CTX_RING_ATTACH:
        return context->native ? op_ctx_ring_attach(context, request, results) : -EBADF;
    case OP_CTX_RING_DETACH:
        return context->native ? op_ctx_ring_detach(context, request) : -EBADF;
    case OP_SYNCOBJ_EXPORT_SYNC_FILE: {
        if (!context->native)
            return -EBADF;
        if (request->args[0] == 0U || request->args[0] > UINT32_MAX)
            return -EINVAL;
        struct rustos_syncobj_handle req = {
            .handle = (uint32_t)request->args[0],
            .flags = RUSTOS_DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE,
            .fd = -1,
            .pad = 0U,
        };
        const int r = checked_ioctl(context->fd, IOCTL_SYNCOBJ_HANDLE_TO_FD, &req);
        if (r != 0)
            return r;
        if (req.fd < 0)
            return -EIO;
        *fence_fd_out = req.fd;
        results[0] = 1U;
        return 0;
    }
    default:
        return -EOPNOTSUPP;
    }
}

static int validate_resource_create(const struct drm_virtgpu_resource_create *c)
{
    static const uint64_t max_texels = 16384ULL * 16384ULL;
    static const uint32_t max_texture_3d_dim = 2048U;
    /* Keep parity with kernel/compat/src/user/sysops/virtgpu_render/uapi.rs. */
    static const uint32_t virgl_bind_depth_stencil = 1U << 0;
    static const uint32_t virgl_bind_render_target = 1U << 1;
    static const uint32_t virgl_bind_sampler_view = 1U << 3;
    static const uint32_t virgl_bind_vertex_buffer = 1U << 4;
    static const uint32_t virgl_bind_index_buffer = 1U << 5;
    static const uint32_t virgl_bind_constant_buffer = 1U << 6;
    static const uint32_t virgl_bind_command_args = 1U << 8;
    static const uint32_t virgl_bind_stream_output = 1U << 11;
    static const uint32_t virgl_bind_shader_buffer = 1U << 14;
    static const uint32_t virgl_bind_query_buffer = 1U << 15;
    static const uint32_t virgl_bind_cursor = 1U << 16;
    static const uint32_t virgl_bind_custom = 1U << 17;
    static const uint32_t virgl_bind_staging = 1U << 19;
    static const uint32_t virgl_bind_shared = 1U << 20;
    static const uint32_t virgl_bind_linear = 1U << 22;
    static const uint32_t virgl_bind_buffer_only =
        virgl_bind_vertex_buffer | virgl_bind_index_buffer | virgl_bind_constant_buffer |
        virgl_bind_command_args | virgl_bind_stream_output | virgl_bind_shader_buffer |
        virgl_bind_query_buffer | virgl_bind_custom | virgl_bind_staging;
    static const uint32_t virgl_bind_texture_any =
        virgl_bind_sampler_view | virgl_bind_depth_stencil | virgl_bind_render_target |
        virgl_bind_cursor | virgl_bind_shared | virgl_bind_linear;
    const bool buffer_bind_ok =
        c->bind == 0U || c->bind == virgl_bind_custom || c->bind == virgl_bind_staging ||
        c->bind == virgl_bind_index_buffer || c->bind == virgl_bind_stream_output ||
        c->bind == virgl_bind_vertex_buffer || c->bind == virgl_bind_constant_buffer ||
        c->bind == virgl_bind_query_buffer || c->bind == virgl_bind_command_args ||
        c->bind == virgl_bind_shader_buffer || (c->bind & virgl_bind_sampler_view) != 0U;
    const bool bind_ok = c->target == 0U
        ? buffer_bind_ok
        : (c->bind != 0U && (c->bind & virgl_bind_buffer_only) == 0U &&
           (c->bind & virgl_bind_texture_any) != 0U);
    const bool y0_top_ok = (c->flags & 1U) == 0U || c->target == 2U || c->target == 5U;
    const bool packed_rgb_texture = c->target != 0U &&
        (c->format == 66U || c->format == 71U || c->format == 76U ||
         c->format == 84U || c->format == 97U);

    if (c->bo_handle != 0U || c->size == 0U || c->target > 8U || c->format == 0U ||
        c->format > 330U || c->width == 0U || c->height == 0U || c->depth == 0U ||
        c->array_size == 0U || (c->flags & ~1U) != 0U || !y0_top_ok || !bind_ok ||
        packed_rgb_texture)
        return -EINVAL;
    if (c->nr_samples > 1U &&
        (c->nr_samples > 16U || (c->nr_samples & (c->nr_samples - 1U)) != 0U))
        return -EINVAL;
    uint32_t max_dim = c->width > c->height ? c->width : c->height;
    if (c->depth > max_dim)
        max_dim = c->depth;
    uint32_t max_level = 0U;
    for (uint32_t d = max_dim; d > 1U; d >>= 1U)
        ++max_level;
    if (c->last_level > max_level)
        return -EINVAL;
    bool ok = false;
    switch (c->target) {
    case 0U: /* PIPE_BUFFER */
        ok = c->height == 1U && c->depth == 1U && c->array_size == 1U &&
             c->last_level == 0U && c->nr_samples <= 1U;
        break;
    case 1U: /* PIPE_TEXTURE_1D */
        ok = c->height == 1U && c->depth == 1U && c->array_size == 1U && c->nr_samples <= 1U;
        break;
    case 2U: /* PIPE_TEXTURE_2D */
        ok = c->depth == 1U && c->array_size == 1U && (c->nr_samples <= 1U || c->last_level == 0U);
        break;
    case 3U: /* PIPE_TEXTURE_3D */
        ok = c->array_size == 1U && c->nr_samples <= 1U &&
             c->width <= max_texture_3d_dim && c->height <= max_texture_3d_dim &&
             c->depth <= max_texture_3d_dim;
        break;
    case 4U: /* PIPE_TEXTURE_CUBE */
        ok = c->depth == 1U && c->array_size == 6U && c->width == c->height && c->nr_samples <= 1U;
        break;
    case 5U: /* PIPE_TEXTURE_RECT */
        ok = c->depth == 1U && c->array_size == 1U && c->last_level == 0U && c->nr_samples <= 1U;
        break;
    case 6U: /* PIPE_TEXTURE_1D_ARRAY */
        ok = c->height == 1U && c->depth == 1U && c->nr_samples <= 1U;
        break;
    case 7U: /* PIPE_TEXTURE_2D_ARRAY */
        ok = c->depth == 1U && (c->nr_samples <= 1U || c->last_level == 0U);
        break;
    case 8U: /* PIPE_TEXTURE_CUBE_ARRAY */
        ok = c->depth == 1U && c->array_size >= 6U && (c->array_size % 6U) == 0U &&
             c->width == c->height && c->nr_samples <= 1U;
        break;
    default:
        ok = false;
        break;
    }
    if (!ok)
        return -EINVAL;
    const __uint128_t texels = (__uint128_t)c->width * c->height * c->depth * c->array_size;
    if (texels > max_texels)
        return -EINVAL;
    return 0;
}

static void execute(const struct request *request, bool parallel_copy)
{
    uint64_t results[12] = { 0 };
    uint32_t payload_bytes = 0;
    int fence_fd = -1;
    int fence_slot = -1;
    struct context *context;
    int result = 0;

    if (request->from_ctx_ring) {
        uint8_t rsp[RECORD_BYTES];
        uint32_t out_len = 0U;
        const uint32_t cmd = (uint32_t)request->args[0];
        const bool is_wait_cmd = pool_cmd_is_wait(cmd);

        memset(rsp, 0, sizeof(rsp));
        context = context_acquire(request->context, false);
        if (context == NULL) {
            return;
        }
        if (!is_wait_cmd)
            pthread_mutex_lock(&context->serial);
        result = pool_drm_ioctl_buf(context, cmd, !is_wait_cmd, request->inline_req, request->payload_bytes,
                                    rsp + 32U, request->response_capacity, &out_len);
        if (!is_wait_cmd)
            pthread_mutex_unlock(&context->serial);
        const uint16_t cmp_op = OP_DRM_IOCTL;
        const uint16_t cmp_flags = RUSTOS_GPU_RPC_REC_FLAG_INLINE;
        const uint32_t ctx_id = context->id;
        const int32_t cmp_status = result;

        memcpy(rsp + 0, &cmp_op, sizeof(cmp_op));
        memcpy(rsp + 2, &cmp_flags, sizeof(cmp_flags));
        memcpy(rsp + 4, &ctx_id, sizeof(ctx_id));
        memcpy(rsp + 8, &request->ticket, sizeof(request->ticket));
        memcpy(rsp + 16, &cmp_status, sizeof(cmp_status));
        put32(rsp, 20, result == 0 ? out_len : 0U);
        if (ctx_ring_post_completion(context, NULL, rsp))
            ring_completion_doorbell_if_needed();
        context_release(context);
        return;
    }
    if (request->op == OP_CONTEXT_DESTROY) {
        complete(request, context_destroy(request->context), 0, results, 0);
        return;
    }
    if (request->op == OP_PRIME_RELEASE) {
        complete(request, prime_release_id(request->args[0], request->args[1]), 0, results, 0);
        return;
    }
    if (request->op == OP_BO_UNSHARE || request->op == OP_POOL_RELEASE_GENERATION) {
        complete(request, pool_lease_op(request, results), 0, results, 7U);
        return;
    }
    context = context_acquire(request->context, request->op != OP_BO_SHARE);
    if (context == NULL) {
        complete(request, request->op == OP_BO_SHARE ? -ENOENT : -ENOMEM, 0, results, 0);
        return;
    }
    const bool pool_wait = pool_mode && request->op == OP_DRM_IOCTL &&
                           pool_cmd_is_wait((uint32_t)request->args[0]);
    const bool take_serial = request->op != OP_WAIT && !pool_wait && !parallel_copy;
    if (take_serial)
        pthread_mutex_lock(&context->serial);

    if (pool_mode) {
        if (request->op == OP_SYNCOBJ_EXPORT_SYNC_FILE) {
            fence_slot = fence_reserve(request->context, request->ticket);
            if (fence_slot < 0)
                result = fence_slot;
            else
                result = pool_dispatch(context, take_serial, request, results, &payload_bytes, &fence_fd);
        } else {
            result = pool_dispatch(context, take_serial, request, results, &payload_bytes, &fence_fd);
        }
    } else
    switch (request->op) {
    case OP_GETPARAM: {
        uint64_t value = 0;
        struct drm_virtgpu_getparam param = { .param = request->args[0], .value = (uintptr_t)&value };

        result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_GETPARAM, &param);
        results[0] = value;
        break;
    }
    case OP_GET_CAPS: {
        uint8_t *bounce = calloc(1, request->response_capacity);
        struct drm_virtgpu_get_caps caps = {
            .cap_set_id = (uint32_t)request->args[0],
            .cap_set_ver = (uint32_t)request->args[1],
            .addr = (uintptr_t)bounce,
            .size = request->response_capacity,
        };

        if (bounce == NULL) {
            result = -ENOMEM;
            break;
        }
        result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_GET_CAPS, &caps);
        if (result == 0) {
            memcpy(slot_pointer(request->slot), bounce, request->response_capacity);
            payload_bytes = request->response_capacity;
        }
        free(bounce);
        break;
    }
    case OP_CONTEXT_CREATE: {
        if (request->args[0] == CONTEXT_NATIVE) {
            result = -EOPNOTSUPP; /* no native render-node backend configured */
            break;
        }
        struct drm_virtgpu_context_set_param params[1] = {
            { .param = VIRTGPU_CONTEXT_PARAM_CAPSET_ID, .value = request->args[0] },
        };
        struct drm_virtgpu_context_init init = { .num_params = 1, .ctx_set_params = (uintptr_t)params };

        result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_CONTEXT_INIT, &init);
        break;
    }
    case OP_RESOURCE_CREATE: {
        struct drm_virtgpu_resource_create create = {
            .target = (uint32_t)request->args[0],
            .format = (uint32_t)request->args[1],
            .bind = (uint32_t)request->args[2],
            .width = (uint32_t)request->args[3],
            .height = (uint32_t)request->args[4],
            .depth = (uint32_t)request->args[5],
            .array_size = (uint32_t)request->args[6],
            .last_level = (uint32_t)request->args[7],
            .nr_samples = (uint32_t)request->args[8],
            .flags = (uint32_t)request->args[9],
            .size = (uint32_t)request->args[10],
            .stride = (uint32_t)request->args[11],
        };

        for (unsigned i = 0; i < 12U; ++i)
            if (request->args[i] > UINT32_MAX)
                result = -EINVAL;
        if (result == 0)
            result = validate_resource_create(&create);
        if (result == 0) {
            if (pool_virtio) {
                const int mpol = set_thread_pool_mempolicy(true);

                if (mpol != 0) {
                    result = mpol;
                } else {
                    result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &create);
                    (void)set_thread_pool_mempolicy(false);
                    if (result == -ENOMEM && atomic_fetch_add(&pool_enomem_logs, 1U) < 8U)
                        log_pool_state("resource-create-enomem", context->id, result, create.size);
                }
            } else {
                result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_RESOURCE_CREATE, &create);
            }
        }
        if (result == 0) {
            struct context_resource meta = {
                .bo_handle = create.bo_handle,
                .res_handle = create.res_handle,
                .format = create.format,
                .width = create.width,
                .height = create.height,
                .stride = create.stride,
                .size = create.size,
                .bytes = ((uint64_t)create.size + 4095ULL) & ~4095ULL,
                .shareable = pool_virtio,
            };

            context_record_resource(context, &meta);
            results[0] = create.bo_handle;
            results[1] = create.res_handle;
        }
        break;
    }
    case OP_RESOURCE_DESTROY: {
        struct drm_gem_close close_request = { .handle = (uint32_t)request->args[0] };

        result = request->args[0] > UINT32_MAX ? -EINVAL : checked_ioctl(context->fd, DRM_IOCTL_GEM_CLOSE, &close_request);
        if (result == 0)
            context_remove_resource(context, (uint32_t)request->args[0]);
        break;
    }
    case OP_TRANSFER_TO_HOST:
        result = op_transfer(context, request, true, parallel_copy, &payload_bytes);
        break;
    case OP_TRANSFER_FROM_HOST:
        result = op_transfer(context, request, false, parallel_copy, &payload_bytes);
        break;
    case OP_EXECBUFFER:
        if (request->args[2] & VIRTGPU_EXECBUF_FENCE_FD_OUT) {
            fence_slot = fence_reserve(request->context, request->ticket);
            if (fence_slot < 0) {
                result = fence_slot;
                break;
            }
        }
        result = op_execbuffer(context, request, results, &fence_fd);
        break;
    case OP_WAIT:
        result = request->args[0] > UINT32_MAX || request->args[1] > UINT32_MAX
                     ? -EINVAL
                     : wait_object(context, (uint32_t)request->args[0], (uint32_t)request->args[1]);
        break;
    case OP_PRIME_EXPORT: {
        const uint32_t bo_handle = (uint32_t)request->args[0];
        const uint32_t prime_flags = (uint32_t)request->args[1];
        int dmabuf_fd = -1;

        if (request->args[0] == 0U || request->args[0] > UINT32_MAX ||
            request->args[1] > UINT32_MAX ||
            (prime_flags & ~(uint32_t)(DRM_CLOEXEC | DRM_RDWR)) != 0U) {
            result = -EINVAL;
            break;
        }
        struct context_resource meta;
        if (!context_find_resource(context, bo_handle, &meta)) {
            result = -ENOENT;
            break;
        }
        errno = 0;
        result = libdrm_err(drmPrimeHandleToFD(context->fd, bo_handle, DRM_CLOEXEC | DRM_RDWR, &dmabuf_fd));
        if (result == 0 && dmabuf_fd < 0)
            result = -EIO;
        if (result == 0) {
            const off_t end = lseek(dmabuf_fd, 0, SEEK_END);
            const uint64_t size_bytes = end > 0 ? (uint64_t)end : 0U;
            uint64_t export_id = 0;

            if (end > 0)
                (void)lseek(dmabuf_fd, 0, SEEK_SET);
            if (size_bytes == 0ULL) {
                close(dmabuf_fd);
                result = -EINVAL;
            } else {
                result = prime_register(dmabuf_fd, size_bytes, &meta, &export_id);
                if (result != 0) {
                    close(dmabuf_fd);
                } else {
                    results[0] = export_id;
                    results[1] = size_bytes;
                    results[2] = meta.width;
                    results[3] = meta.height;
                    results[4] = meta.stride;
                    results[5] = meta.format;
                }
            }
        }
        break;
    }
    case OP_PRIME_IMPORT: {
        struct prime_export meta = { 0 };
        int dup_fd = -1;
        uint32_t bo_handle = 0U;

        result = prime_dup_fd(request->args[0], request->args[1], &meta, &dup_fd);
        if (result == 0) {
            errno = 0;
            result = libdrm_err(drmPrimeFDToHandle(context->fd, dup_fd, &bo_handle));
            close(dup_fd);
            if (result == 0 && bo_handle == 0U)
                result = -EIO;
            if (result == 0) {
                struct context_resource existing;
                const bool already_open = context_find_resource(context, bo_handle, &existing);
                struct drm_virtgpu_resource_info info = { .bo_handle = bo_handle };

                result = checked_ioctl(context->fd, DRM_IOCTL_VIRTGPU_RESOURCE_INFO, &info);
                if (result == 0 && info.res_handle == 0U)
                    result = -EIO;
                if (result != 0) {
                    /* Linux PRIME may return a handle already owned by this file. */
                    if (!already_open) {
                        struct drm_gem_close close_request = { .handle = bo_handle };
                        (void)checked_ioctl(context->fd, DRM_IOCTL_GEM_CLOSE, &close_request);
                    }
                } else {
                    if (!already_open) {
                        const struct context_resource item = {
                            .bo_handle = bo_handle,
                            .res_handle = info.res_handle,
                            .format = meta.format,
                            .width = meta.width,
                            .height = meta.height,
                            .stride = meta.stride,
                            .size = info.size,
                            .bytes = ((uint64_t)info.size + 4095ULL) & ~4095ULL,
                            .shareable = pool_virtio,
                        };
                        context_record_resource(context, &item);
                    }
                    results[0] = bo_handle;
                    results[1] = meta.size_bytes;
                    results[2] = meta.width;
                    results[3] = meta.height;
                    results[4] = meta.stride;
                    results[5] = meta.format;
                    results[6] = info.res_handle;
                }
            }
        }
        break;
    }
    case OP_DRM_IOCTL:
        /* The native render-node backend is not configured. */
        result = -EOPNOTSUPP;
        break;
    case OP_BO_SHARE:
        result = pool_virtio ? pool_bo_share(context, request, results, &payload_bytes) : -EOPNOTSUPP;
        break;
    default:
        result = -ENOSYS;
        break;
    }
    if (result == 0 && request->op == OP_EXECBUFFER) {
        const uint64_t count = ++context->execbuffers;

        if ((count & (count - 1U)) == 0U)
            fprintf(stderr, TAG ": context %u execbuffers=%llu resources=%llu\n", context->id,
                    (unsigned long long)count, (unsigned long long)context->resources);
    } else if (result == 0 && request->op == OP_RESOURCE_CREATE) {
        context->resources++;
    }
    if (take_serial)
        pthread_mutex_unlock(&context->serial);
    context_release(context);
    complete(request, result, result == 0 ? payload_bytes : 0U, results, 7U);
    if (fence_slot >= 0 &&
        !fence_complete_if_signaled((unsigned)fence_slot, fence_fd, request->context, request->ticket))
        fence_arm_or_cancel((unsigned)fence_slot, fence_fd);
}

/* ---- request ring ------------------------------------------------------- */

static bool known_request_op(uint16_t op)
{
    return (op >= OP_GETPARAM && op <= OP_WAIT) || (op >= OP_PRIME_EXPORT && op <= OP_SYNCOBJ_EXPORT_SYNC_FILE);
}

static bool request_valid(const struct request *request)
{
    const bool uses_slot = request->slot != NO_SLOT;

    if (!known_request_op(request->op) || request->flags != 0U || request->context == 0U ||
        request->ticket == 0U)
        return false;
    if (uses_slot) {
        if (request->slot >= SLOT_COUNT || request->payload_bytes > SLOT_BYTES || request->response_capacity > SLOT_BYTES)
            return false;
    } else if (request->payload_bytes != 0U || request->response_capacity != 0U) {
        return false;
    }
    switch (request->op) {
    case OP_EXECBUFFER:
        return uses_slot && request->args[0] != 0U && request->args[0] <= SLOT_BYTES &&
               request->args[1] <= MAX_EXEC_HANDLES &&
               request->args[0] + request->args[1] * 4U == request->payload_bytes;
    case OP_GET_CAPS:
        return uses_slot && request->response_capacity != 0U && request->response_capacity <= MAX_CAPS_BYTES &&
               request->args[0] < 64U && ((1ULL << request->args[0]) & ADMITTED_CAPSETS) != 0U;
    case OP_CONTEXT_CREATE:
        if (request->args[0] == CONTEXT_NATIVE)
            return request->args[1] <= RUSTOS_GPU_RPC_CTX_RING_COUNT;
        return request->args[0] < 64U && ((1ULL << request->args[0]) & ADMITTED_CAPSETS) != 0U;
    case OP_DRM_IOCTL:
        for (unsigned i = 1; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return request->args[0] != 0U && request->args[0] <= UINT32_MAX &&
               (request->payload_bytes == 0U || uses_slot);
    case OP_BO_SHARE:
        for (unsigned i = 2; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return uses_slot && request->payload_bytes == 0U && request->args[0] != 0U &&
               request->args[0] <= UINT32_MAX && request->args[1] != 0U &&
               request->args[1] % RUSTOS_GPU_POOL_PAGE_BYTES == 0U &&
               request->args[1] <= RUSTOS_GPU_POOL_MAX_BO_BYTES &&
               request->response_capacity >= RUSTOS_GPU_POOL_EXTENT_BYTES &&
               request->response_capacity % RUSTOS_GPU_POOL_EXTENT_BYTES == 0U;
    case OP_BO_UNSHARE:
        for (unsigned i = 2; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return !uses_slot && request->args[0] != 0U && request->args[1] != 0U;
    case OP_POOL_RELEASE_GENERATION:
        for (unsigned i = 1; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return !uses_slot && request->args[0] != 0U;
    case OP_CTX_RING_ATTACH:
    case OP_CTX_RING_DETACH:
        for (unsigned i = 1; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return !uses_slot && request->args[0] < RUSTOS_GPU_RPC_CTX_RING_COUNT;
    case OP_SYNCOBJ_EXPORT_SYNC_FILE:
        for (unsigned i = 1; i < 12U; ++i)
            if (request->args[i] != 0U)
                return false;
        return !uses_slot && request->args[0] != 0U && request->args[0] <= UINT32_MAX;
    case OP_PRIME_EXPORT:
        return !uses_slot && request->args[0] != 0U && request->args[0] <= UINT32_MAX &&
               request->args[1] <= UINT32_MAX;
    case OP_PRIME_RELEASE:
    case OP_PRIME_IMPORT:
        return !uses_slot && request->args[0] != 0U && request->args[1] != 0U;
    case OP_TRANSFER_TO_HOST:
    case OP_TRANSFER_FROM_HOST: {
        const uint64_t flags = request->args[10];
        const uint64_t offset = request->args[8];
        const uint64_t bytes = request->args[9];
        const bool to_host = request->op == OP_TRANSFER_TO_HOST;
        bool copy_ok;

        if ((flags & TRANSFER_COPY) == 0U)
            copy_ok = bytes == 0U && request->payload_bytes == 0U;
        else if (to_host)
            copy_ok = uses_slot && bytes != 0U && bytes == request->payload_bytes;
        else
            copy_ok = uses_slot && bytes != 0U && bytes <= request->response_capacity;
        return flags != 0U && (flags & ~(uint64_t)(TRANSFER_IOCTL | TRANSFER_COPY)) == 0U && offset <= UINT32_MAX &&
               offset <= UINT64_MAX - bytes && copy_ok;
    }
    default:
        return true;
    }
}

static bool decode_request(const uint8_t *record, struct request *request)
{
    memset(request, 0, sizeof(*request));
    request->op = get16(record, 0);
    request->flags = get16(record, 2);
    request->context = get32(record, 4);
    request->ticket = get64(record, 8);
    request->slot = get32(record, 16);
    request->payload_bytes = get32(record, 20);
    request->response_capacity = get32(record, 24);
    for (unsigned i = 0; i < 12U; ++i)
        request->args[i] = get64(record, 32U + i * 8U);
    for (unsigned i = 28; i < 32U; ++i)
        if (record[i] != 0U)
            return false;
    return request_valid(request);
}

static struct job classify_job(const struct request *request)
{
    struct job j;

    const uint32_t cmd = (uint32_t)request->args[0];

    memset(&j, 0, sizeof(j));
    j.req = *request;
    j.is_wait = request->op == OP_WAIT ||
                ((request->from_ctx_ring || (pool_mode && request->op == OP_DRM_IOCTL)) &&
                 pool_cmd_is_wait(cmd));
    j.is_global = request->op == OP_PRIME_RELEASE || request->op == OP_BO_UNSHARE ||
                  request->op == OP_POOL_RELEASE_GENERATION;
    if (!pool_mode &&
        (request->op == OP_TRANSFER_TO_HOST || request->op == OP_TRANSFER_FROM_HOST) &&
        request->args[10] == TRANSFER_COPY &&
        request->args[0] <= UINT32_MAX &&
        request->args[8] <= UINT32_MAX &&
        request->args[9] > 0U &&
        request->args[8] <= UINT64_MAX - request->args[9]) {
        j.is_parallel_copy = true;
        j.bo_handle = (uint32_t)request->args[0];
        j.offset = request->args[8];
        j.end = request->args[8] + request->args[9];
    }
    return j;
}

static bool ranges_overlap(uint64_t a_off, uint64_t a_end, uint64_t b_off, uint64_t b_end)
{
    return a_off < b_end && b_off < a_end;
}

/* Under job_lock. Enforces per-context FIFO barriers while allowing
 * consecutive disjoint copy-only TRANSFER_COPY jobs to execute concurrently. */
static bool job_runnable_locked(unsigned queue_offset)
{
    const struct job *cand = &jobs[(job_head + queue_offset) % JOB_QUEUE];

    if (cand->is_wait || cand->is_global)
        return true;

    const uint32_t ctx = cand->req.context;

    for (unsigned i = 0; i < WORKERS + 1U; ++i) {
        const struct active_job *act = &active_jobs[i];

        if (!act->used || act->is_wait || act->is_global || act->context != ctx)
            continue;
        if (!cand->is_parallel_copy || !act->is_parallel_copy)
            return false;
        if (act->bo_handle == cand->bo_handle &&
            ranges_overlap(act->offset, act->end, cand->offset, cand->end))
            return false;
    }

    for (unsigned prev = 0; prev < queue_offset; ++prev) {
        const struct job *other = &jobs[(job_head + prev) % JOB_QUEUE];

        if (other->is_wait || other->is_global || other->req.context != ctx)
            continue;
        if (!cand->is_parallel_copy || !other->is_parallel_copy)
            return false;
        if (other->bo_handle == cand->bo_handle &&
            ranges_overlap(other->offset, other->end, cand->offset, cand->end))
            return false;
    }
    return true;
}

/* Under job_lock. Removes the job at `queue_offset`, preserving FIFO order of
 * all remaining entries. */
static struct job take_job_locked(unsigned queue_offset)
{
    const struct job picked = jobs[(job_head + queue_offset) % JOB_QUEUE];

    for (unsigned i = queue_offset; i + 1U < job_count; ++i)
        jobs[(job_head + i) % JOB_QUEUE] = jobs[(job_head + i + 1U) % JOB_QUEUE];
    job_count--;
    return picked;
}

static unsigned job_count_hint;
static unsigned workers_active;

static void enqueue(const struct request *request)
{
    const struct job item = classify_job(request);

    pthread_mutex_lock(&job_lock);
    while (job_count == JOB_QUEUE && !stop_requested)
        pthread_cond_wait(&job_space, &job_lock);
    if (job_count < JOB_QUEUE) {
        jobs[(job_head + job_count) % JOB_QUEUE] = item;
        job_count++;
        __atomic_store_n(&job_count_hint, job_count, __ATOMIC_RELEASE);
        if (job_count == 1U)
            pthread_cond_signal(&job_ready);
        else
            pthread_cond_broadcast(&job_ready);
    }
    pthread_mutex_unlock(&job_lock);
}

static void *worker_thread(void *argument)
{
    const unsigned worker_slot = (unsigned)(uintptr_t)argument;
    const long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    const uint64_t hot_spin_ns = 100000ULL;
    uint64_t spin_until_ns = 0ULL;

    if (nproc >= 4)
        pin_thread_cpu(2 + (int)(worker_slot % (unsigned)(nproc - 2)));

    pthread_mutex_lock(&job_lock);
    for (;;) {
        struct job picked;
        bool found = false;

        for (;;) {
            if (job_count == 0U && stop_requested) {
                pthread_mutex_unlock(&job_lock);
                return NULL;
            }
            for (unsigned i = 0; i < job_count; ++i) {
                if (job_runnable_locked(i)) {
                    picked = take_job_locked(i);
                    /* Publish workers_active BEFORE lowering job_count_hint so
                     * main's lock-free inline fast check never misses an active
                     * worker on the same context. */
                    __atomic_store_n(&workers_active, workers_active + 1U, __ATOMIC_RELEASE);
                    __atomic_store_n(&job_count_hint, job_count, __ATOMIC_RELEASE);
                    active_jobs[worker_slot] = (struct active_job){
                        .used = true,
                        .context = picked.req.context,
                        .bo_handle = picked.bo_handle,
                        .offset = picked.offset,
                        .end = picked.end,
                        .is_parallel_copy = picked.is_parallel_copy,
                        .is_wait = picked.is_wait,
                        .is_global = picked.is_global,
                    };
                    found = true;
                    break;
                }
            }
            if (found)
                break;
            if (worker_slot == 0U && job_count == 0U && spin_until_ns != 0ULL &&
                now_ns() < spin_until_ns && !stop_requested) {
                pthread_mutex_unlock(&job_lock);
                unsigned spin_iter = 0U;
                uint64_t t_now = 0ULL;
                while (!__atomic_load_n(&stop_requested, __ATOMIC_ACQUIRE) &&
                       __atomic_load_n(&job_count_hint, __ATOMIC_ACQUIRE) == 0U) {
                    for (unsigned k = 0; k < 4U; ++k)
                        cpu_relax();
                    if ((++spin_iter & 7U) == 0U) {
                        t_now = now_ns();
                        if (t_now >= spin_until_ns)
                            break;
                    }
                }
                pthread_mutex_lock(&job_lock);
                if (job_count == 0U && (t_now >= spin_until_ns || now_ns() >= spin_until_ns))
                    spin_until_ns = 0ULL;
                continue;
            }
            pthread_cond_wait(&job_ready, &job_lock);
        }
        if (job_count > 0U)
            pthread_cond_signal(&job_ready);
        pthread_cond_signal(&job_space);
        pthread_mutex_unlock(&job_lock);

        execute(&picked.req, picked.is_parallel_copy);
        if (worker_slot == 0U)
            spin_until_ns = now_ns() + hot_spin_ns;

        pthread_mutex_lock(&job_lock);
        active_jobs[worker_slot].used = false;
        __atomic_store_n(&workers_active, workers_active - 1U, __ATOMIC_RELEASE);
        /* Only wake peers when multiple jobs remain; a single waiting job is
         * inspected directly at the top of this loop with zero futex wake. */
        if (job_count > 1U)
            pthread_cond_broadcast(&job_ready);
    }
}

static bool pool_cmd_nonblocking(uint32_t cmd)
{
    switch (cmd) {
    case IOCTL_AMDGPU_GEM_CREATE:
    case IOCTL_AMDGPU_GEM_MMAP:
    case IOCTL_GEM_CLOSE:
    case IOCTL_AMDGPU_CTX:
    case IOCTL_AMDGPU_BO_LIST:
    case IOCTL_AMDGPU_GEM_METADATA:
    case IOCTL_AMDGPU_GEM_VA:
    case IOCTL_AMDGPU_CS:
    case IOCTL_AMDGPU_INFO:
    case IOCTL_AMDGPU_GEM_OP:
    case IOCTL_AMDGPU_VM:
    case IOCTL_AMDGPU_FENCE_TO_HANDLE:
    case IOCTL_SYNCOBJ_CREATE:
    case IOCTL_SYNCOBJ_DESTROY:
    case IOCTL_SYNCOBJ_RESET:
    case IOCTL_SYNCOBJ_SIGNAL:
    case IOCTL_SYNCOBJ_TRANSFER:
        return true;
    default:
        return false;
    }
}

static bool inline_can_run_op(const struct request *req)
{
    if (pool_mode) {
        if (req->op == OP_CONTEXT_CREATE || req->op == OP_PRIME_EXPORT || req->op == OP_PRIME_IMPORT ||
            req->op == OP_SYNCOBJ_EXPORT_SYNC_FILE)
            return true;
        if (req->op == OP_DRM_IOCTL)
            return pool_cmd_nonblocking((uint32_t)req->args[0]);
        return false;
    }
    switch (req->op) {
    case OP_EXECBUFFER:
    case OP_GETPARAM:
    case OP_RESOURCE_DESTROY:
    case OP_CONTEXT_CREATE:
    case OP_PRIME_EXPORT:
    case OP_PRIME_IMPORT:
        return true;
    case OP_RESOURCE_CREATE:
        return !pool_virtio;
    default:
        return false;
    }
}

/* Single-owner fast path: run non-blocking single-context ops (notably async
 * OP_EXECBUFFER) directly on the dispatcher thread when no queued or active
 * job touches the same context, eliminating the main->worker0 futex/cache hop
 * while preserving strict per-context FIFO ordering. */
static bool try_execute_inline(const struct request *request)
{
    if (!inline_can_run_op(request))
        return false;

    /* Main thread is the sole caller of enqueue() and try_execute_inline():
     * if no job is queued and no worker is active, no worker can touch any
     * context until this function returns. */
    if (__atomic_load_n(&job_count_hint, __ATOMIC_ACQUIRE) == 0U &&
        __atomic_load_n(&workers_active, __ATOMIC_ACQUIRE) == 0U) {
        execute(request, false);
        return true;
    }

    const uint32_t ctx = request->context;
    bool busy = false;

    pthread_mutex_lock(&job_lock);
    for (unsigned i = 0; i < WORKERS; ++i) {
        const struct active_job *act = &active_jobs[i];

        if (act->used && !act->is_wait && !act->is_global && act->context == ctx) {
            busy = true;
            break;
        }
    }
    if (!busy) {
        for (unsigned i = 0; i < job_count; ++i) {
            const struct job *other = &jobs[(job_head + i) % JOB_QUEUE];

            if (!other->is_wait && !other->is_global && other->req.context == ctx) {
                busy = true;
                break;
            }
        }
    }
    if (!busy) {
        active_jobs[INLINE_SLOT] = (struct active_job){
            .used = true,
            .context = ctx,
        };
    }
    pthread_mutex_unlock(&job_lock);

    if (busy)
        return false;

    execute(request, false);

    pthread_mutex_lock(&job_lock);
    active_jobs[INLINE_SLOT].used = false;
    if (job_count != 0U)
        pthread_cond_broadcast(&job_ready);
    pthread_mutex_unlock(&job_lock);
    return true;
}

/* Returns false on a protocol violation that makes the ring untrustworthy. */
static bool drain_requests(uint64_t *consumer_cache, unsigned *drained_out)
{
    uint64_t consumer = *consumer_cache;
    const uint64_t producer = load64(OFF_REQ_PRODUCER);
    unsigned drained = 0U;

    if (producer < consumer || producer - consumer > RING_DEPTH)
        return false;
    while (consumer != producer) {
        uint8_t record[RECORD_BYTES];
        struct request request;

        memcpy(record, base + REQUEST_RING_OFFSET + (consumer % RING_DEPTH) * RECORD_BYTES, sizeof(record));
        if (decode_request(record, &request)) {
            if (!try_execute_inline(&request))
                enqueue(&request);
            else {
                consumer++;
                drained++;
                store64_wb(OFF_REQ_CONSUMER, consumer);
                continue;
            }
        } else {
            struct request reply = { .op = get16(record, 0), .context = get32(record, 4), .ticket = get64(record, 8) };

            fprintf(stderr, TAG ": rejected malformed request op=%u ticket=%llu\n", reply.op,
                    (unsigned long long)reply.ticket);
            if (known_request_op(reply.op) && reply.context != 0U && reply.ticket != 0U)
                complete(&reply, -EINVAL, 0, NULL, 0);
        }
        consumer++;
        drained++;
        if ((drained & 15U) == 0U)
            store64_wb(OFF_REQ_CONSUMER, consumer);
    }
    if (drained != 0U && (drained & 15U) != 0U)
        store64_wb(OFF_REQ_CONSUMER, consumer);
    *consumer_cache = consumer;
    if (drained_out != NULL)
        *drained_out = drained;
    return true;
}

static bool ctx_has_nonwait_job(uint32_t ctx)
{
    if (__atomic_load_n(&job_count_hint, __ATOMIC_ACQUIRE) == 0U &&
        __atomic_load_n(&workers_active, __ATOMIC_ACQUIRE) == 0U)
        return false;

    bool busy = false;

    pthread_mutex_lock(&job_lock);
    for (unsigned i = 0; i < WORKERS + 1U; ++i) {
        const struct active_job *act = &active_jobs[i];

        if (act->used && !act->is_wait && !act->is_global && act->context == ctx) {
            busy = true;
            break;
        }
    }
    if (!busy) {
        for (unsigned i = 0; i < job_count; ++i) {
            const struct job *other = &jobs[(job_head + i) % JOB_QUEUE];

            if (!other->is_wait && !other->is_global && other->req.context == ctx) {
                busy = true;
                break;
            }
        }
    }
    pthread_mutex_unlock(&job_lock);
    return busy;
}

static bool ctx_cmd_needs_worker(uint32_t cmd)
{
    if (pool_cmd_is_wait(cmd) ||
        cmd == IOCTL_AMDGPU_GEM_CREATE || cmd == IOCTL_GEM_CLOSE)
        return true;
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    if (cmd == IOCTL_SIM_FILL || cmd == IOCTL_SIM_VERIFY || cmd == IOCTL_SIM_INFO)
        return true;
#endif
    return false;
}

/* Drain every attached per-context lock-free SPSC ring in batches.
 * Blocking waits and heavy page-alloc/poison/fill ops run on the worker pool
 * (preserving strict per-context FIFO order for non-wait ops) so one context
 * never head-of-line blocks the dispatcher. */
static unsigned drain_ctx_rings(bool set_suppressed)
{
    unsigned total = 0U;
    uint64_t mask = __atomic_load_n(&active_ctx_ring_mask, __ATOMIC_ACQUIRE);

    while (mask != 0ULL) {
        const unsigned i = (unsigned)__builtin_ctzll(mask);
        struct context *ctx = NULL;
        uint8_t *ring_base = NULL;
        uint32_t ctx_id = 0U;

        mask &= mask - 1ULL;
        pthread_mutex_lock(&context_lock);
        if (contexts[i].used && !contexts[i].dying && contexts[i].ctx_ring_base != NULL) {
            ctx = &contexts[i];
            ctx->refs++;
            ring_base = ctx->ctx_ring_base;
            ctx_id = ctx->id;
        }
        pthread_mutex_unlock(&context_lock);
        if (ctx == NULL)
            continue;

        if (set_suppressed) {
            if (__atomic_load_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED),
                                __ATOMIC_RELAXED) != 1U) {
                __atomic_store_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED),
                                 1U, __ATOMIC_RELEASE);
                __atomic_thread_fence(__ATOMIC_SEQ_CST);
            }
        }

        uint64_t req_consumer = __atomic_load_n(
            (uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_REQ_CONSUMER), __ATOMIC_ACQUIRE);
        const uint64_t req_producer = __atomic_load_n(
            (uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_REQ_PRODUCER), __ATOMIC_ACQUIRE);
        if (req_producer < req_consumer || req_producer - req_consumer > RUSTOS_GPU_RPC_CTX_RING_DEPTH) {
            pthread_mutex_lock(&context_lock);
            pthread_mutex_lock(&ctx->cmp_lock);
            if (ctx->ctx_ring_base == ring_base) {
                __atomic_store_n((uint32_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_STATE),
                                 RUSTOS_GPU_RPC_CTX_RING_STATE_REVOKED, __ATOMIC_RELEASE);
                ctx->ctx_ring_base = NULL;
                ctx->ctx_ring_slot = 0U;
                __atomic_fetch_and(&active_ctx_ring_mask, ~(1ULL << i), __ATOMIC_RELEASE);
                if (active_ctx_rings > 0U)
                    __atomic_fetch_sub(&active_ctx_rings, 1U, __ATOMIC_RELEASE);
            }
            pthread_mutex_unlock(&ctx->cmp_lock);
            pthread_mutex_unlock(&context_lock);
            context_release(ctx);
            continue;
        }
        unsigned drained = 0U;
        unsigned posted = 0U;
        bool offloaded_nonwait = false;

        while (req_consumer != req_producer && drained < 16U) {
            uint8_t rec[RECORD_BYTES];
            uint8_t rsp[RECORD_BYTES];
            const uint64_t req_off = RUSTOS_GPU_RPC_CTX_RING_REQ_OFFSET +
                                     (req_consumer % RUSTOS_GPU_RPC_CTX_RING_DEPTH) * RECORD_BYTES;

            memcpy(rec, ring_base + req_off, sizeof(rec));
            req_consumer++;
            drained++;

            const uint16_t op = get16(rec, 0);
            const uint16_t rflags = get16(rec, 2);
            const uint32_t rctx = get32(rec, 4);
            const uint64_t ticket = get64(rec, 8);
            const uint32_t in_len = get32(rec, 20);
            const uint32_t out_cap = get32(rec, 24);
            const uint32_t cmd = (uint32_t)get64(rec, 32);
            uint32_t out_len = 0U;
            int status = -EINVAL;
            bool valid = op == OP_DRM_IOCTL && rflags == RUSTOS_GPU_RPC_REC_FLAG_INLINE &&
                         rctx == ctx_id && ticket != 0U &&
                         in_len <= RUSTOS_GPU_RPC_INLINE_REQ_MAX_BYTES &&
                         out_cap <= RUSTOS_GPU_RPC_INLINE_CMP_MAX_BYTES && ctx->native;

            if (valid && (offloaded_nonwait || ctx_cmd_needs_worker(cmd) || ctx_has_nonwait_job(ctx_id))) {
                struct request wreq;

                memset(&wreq, 0, sizeof(wreq));
                wreq.op = OP_DRM_IOCTL;
                wreq.flags = rflags;
                wreq.context = ctx_id;
                wreq.ticket = ticket;
                wreq.slot = NO_SLOT;
                wreq.payload_bytes = in_len;
                wreq.response_capacity = out_cap;
                wreq.args[0] = cmd;
                wreq.from_ctx_ring = true;
                memcpy(wreq.inline_req, rec + 40U, in_len);
                enqueue(&wreq);
                if (!pool_cmd_is_wait(cmd))
                    offloaded_nonwait = true;
                continue;
            }

            memset(rsp, 0, sizeof(rsp));
            if (valid) {
                pthread_mutex_lock(&ctx->serial);
                status = pool_drm_ioctl_buf(ctx, cmd, true, rec + 40U, in_len, rsp + 32U, out_cap, &out_len);
                pthread_mutex_unlock(&ctx->serial);
            }
            const uint16_t cmp_op = op;
            const uint16_t cmp_flags = RUSTOS_GPU_RPC_REC_FLAG_INLINE;
            const int32_t cmp_status = status;
            memcpy(rsp + 0, &cmp_op, sizeof(cmp_op));
            memcpy(rsp + 2, &cmp_flags, sizeof(cmp_flags));
            memcpy(rsp + 4, &ctx_id, sizeof(ctx_id));
            memcpy(rsp + 8, &ticket, sizeof(ticket));
            memcpy(rsp + 16, &cmp_status, sizeof(cmp_status));
            put32(rsp, 20, status == 0 ? out_len : 0U);

            if (ctx_ring_post_completion(ctx, ring_base, rsp))
                posted++;
        }
        if (drained != 0U) {
            __atomic_store_n((uint64_t *)(void *)(ring_base + RUSTOS_GPU_RPC_CTX_HDR_REQ_CONSUMER),
                             req_consumer, __ATOMIC_RELEASE);
            if (posted != 0U)
                ring_completion_doorbell_if_needed();
            total += drained;
        }
        context_release(ctx);
    }
    return total;
}

static void set_all_ctx_ring_suppressed(uint32_t value)
{
    uint64_t mask = __atomic_load_n(&active_ctx_ring_mask, __ATOMIC_ACQUIRE);

    if (mask == 0ULL)
        return;
    pthread_mutex_lock(&context_lock);
    mask = active_ctx_ring_mask;
    while (mask != 0ULL) {
        const unsigned i = (unsigned)__builtin_ctzll(mask);
        mask &= mask - 1ULL;
        if (contexts[i].used && !contexts[i].dying && contexts[i].ctx_ring_base != NULL)
            __atomic_store_n(
                (uint32_t *)(void *)(contexts[i].ctx_ring_base + RUSTOS_GPU_RPC_CTX_HDR_DOORBELL_SUPPRESSED),
                value, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&context_lock);
}

/* ---- startup ------------------------------------------------------------ */

static int read_text(const char *path, char *buffer, size_t capacity)
{
    FILE *file = fopen(path, "re");
    size_t length;

    if (file == NULL)
        return -1;
    length = fread(buffer, 1U, capacity - 1U, file);
    fclose(file);
    while (length != 0U && (buffer[length - 1U] == '\n' || buffer[length - 1U] == '\r'))
        length--;
    buffer[length] = '\0';
    return 0;
}

static int open_uio(void)
{
    glob_t matches;
    int fd = -1;

    memset(&matches, 0, sizeof(matches));
    if (glob("/sys/class/uio/uio*", 0, NULL, &matches) != 0)
        return -1;
    for (size_t i = 0; i < matches.gl_pathc && fd < 0; ++i) {
        char path[PATH_MAX];
        char name[64];
        const char *leaf = strrchr(matches.gl_pathv[i], '/') + 1;

        if (snprintf(path, sizeof(path), "%s/name", matches.gl_pathv[i]) >= (int)sizeof(path) ||
            read_text(path, name, sizeof(name)) != 0 || strcmp(name, UIO_NAME) != 0)
            continue;
        if (snprintf(path, sizeof(path), "/dev/%s", leaf) < (int)sizeof(path))
            fd = open(path, O_RDWR | O_CLOEXEC);
    }
    globfree(&matches);
    return fd;
}

static bool header_valid(void)
{
    return memcmp(base, MAGIC, 8U) == 0 && get32(base, 8) == VERSION && get32(base, 12) == HEADER_BYTES &&
           get64(base, 16) == APERTURE_BYTES && get32(base, 24) == RING_DEPTH && get32(base, 28) == RECORD_BYTES &&
           get32(base, 32) == SLOT_BYTES && get32(base, 36) == SLOT_COUNT && get64(base, OFF_GENERATION) != 0U;
}

/* The one registered virtio-gpu render node; retried until the driver probed. */
static int find_render_node(uint64_t *capsets)
{
    const uint64_t deadline = now_ms() + RENDER_WAIT_MS;

    for (;;) {
        drmDevicePtr devices[16] = { 0 };
        const int count = drmGetDevices2(DRM_DEVICE_GET_PCI_REVISION, devices, 16);

        for (int i = 0; i < count; ++i) {
            const drmDevicePtr device = devices[i];
            uint64_t value = 0;
            uint64_t three_d = 0;
            struct drm_virtgpu_getparam param = { .param = VIRTGPU_PARAM_3D_FEATURES, .value = (uintptr_t)&three_d };
            int fd;

            if (device->bustype != DRM_BUS_PCI || !(device->available_nodes & (1 << DRM_NODE_RENDER)) ||
                device->deviceinfo.pci->vendor_id != 0x1af4 || device->deviceinfo.pci->device_id != 0x1050)
                continue;
            fd = open(device->nodes[DRM_NODE_RENDER], O_RDWR | O_CLOEXEC | O_NOFOLLOW);
            if (fd < 0)
                continue;
            if (checked_ioctl(fd, DRM_IOCTL_VIRTGPU_GETPARAM, &param) == 0 && three_d == 1U) {
                param = (struct drm_virtgpu_getparam){ .param = VIRTGPU_PARAM_SUPPORTED_CAPSET_IDs,
                                                       .value = (uintptr_t)&value };
                if (checked_ioctl(fd, DRM_IOCTL_VIRTGPU_GETPARAM, &param) == 0 && (value & ADMITTED_CAPSETS) != 0U) {
                    snprintf(render_path, sizeof(render_path), "%s", device->nodes[DRM_NODE_RENDER]);
                    {
                        const drmPciBusInfoPtr bus = device->businfo.pci;
                        const drmPciDeviceInfoPtr info = device->deviceinfo.pci;
                        const uint16_t words[5] = { info->vendor_id, info->device_id, info->subvendor_id,
                                                    info->subdevice_id, bus->domain };

                        memset(render_identity, 0, sizeof(render_identity));
                        memcpy(render_identity, words, sizeof(words));
                        render_identity[10] = bus->bus;
                        render_identity[11] = bus->dev;
                        render_identity[12] = bus->func;
                        render_identity[13] = info->revision_id;
                    }
                    *capsets = value & ADMITTED_CAPSETS;
                    close(fd);
                    drmFreeDevices(devices, count);
                    return 0;
                }
            }
            close(fd);
        }
        if (count > 0)
            drmFreeDevices(devices, count);
        if (now_ms() >= deadline || stop_requested)
            return -ENODEV;
        usleep(100 * 1000);
    }
}

static void gpu_rpc_log_line(const char *line, size_t len)
{
    /* Write acceptance markers through /dev/kmsg so kernel printk lines cannot
     * interleave mid-line on ttyS0. */
    static int kmsg_fd = -1;
    if (kmsg_fd < 0)
        kmsg_fd = open("/dev/kmsg", O_WRONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    int fd = kmsg_fd >= 0 ? kmsg_fd : STDERR_FILENO;
    (void)write(fd, line, len);
}

int main(void)
{
    struct sigaction action = { .sa_handler = on_signal };
    pthread_t workers[WORKERS];
    pthread_t watcher;
    pthread_t prime_server;
    bool prime_server_started = false;
    uint64_t capsets = 0;
    unsigned started = 0;

    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    signal(SIGPIPE, SIG_IGN);

    uio_fd = open_uio();
    if (uio_fd < 0) {
        fprintf(stderr, TAG ": no RSDVMGR1 UIO device\n");
        return EXIT_FAILURE;
    }
    base = mmap(NULL, APERTURE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, uio_fd, 0);
    if (base == MAP_FAILED || !header_valid()) {
        fprintf(stderr, TAG ": aperture map or header validation failed\n");
        return EXIT_FAILURE;
    }
    {
        const int pool_status = pool_setup(&capsets);

        if (pool_status != 0 && pool_status != -ENOENT) {
            fprintf(stderr, TAG ": GPU pool configuration failed (%d)\n", pool_status);
            return EXIT_FAILURE;
        }
    }
    if (!pool_active() && find_render_node(&capsets) != 0) {
        fprintf(stderr, TAG ": no virtio-gpu render node with a virgl capset\n");
        return EXIT_FAILURE;
    }
    fence_wake = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fence_wake < 0 || pthread_create(&watcher, NULL, fence_thread, NULL) != 0) {
        fprintf(stderr, TAG ": fence watcher unavailable\n");
        return EXIT_FAILURE;
    }
    for (; started < WORKERS; ++started)
        if (pthread_create(&workers[started], NULL, worker_thread, (void *)(uintptr_t)started) != 0)
            break;
    if (started == 0U) {
        fprintf(stderr, TAG ": no worker thread\n");
        return EXIT_FAILURE;
    }

    /* Capabilities and fresh monotonic generation first, readiness last: a RustOS
     * that sees DVM_READY may trust the mask, identity, and generation epoch. */
    const uint64_t generation =
        __atomic_add_fetch((uint64_t *)(void *)(base + OFF_GENERATION), 1ULL, __ATOMIC_SEQ_CST);
    current_generation = generation;
    prime_listen_fd = setup_prime_socket();
    if (prime_listen_fd < 0 || pthread_create(&prime_server, NULL, prime_server_thread, NULL) != 0) {
        fprintf(stderr, TAG ": prime socket server unavailable\n");
        return EXIT_FAILURE;
    }
    prime_server_started = true;
    store64(OFF_CAPSET_MASK, capsets);
    store_fence();
    for (unsigned i = 0; i < IDENTITY_BYTES; i += 8) {
        uint64_t word;

        memcpy(&word, render_identity + i, sizeof(word));
        store64(OFF_IDENTITY + i, word);
    }
    store_fence();
    uint32_t ready_flags = FLAG_DVM_READY | FLAG_CTX_RINGS;

    if (pool_active()) {
        /* DvmGpuPoolDescriptor (32 bytes, gpu_pool.rs): gpa, bytes, dvm_gpa,
         * node + reserved. Published before POOL_READY; the flags are set in
         * one atomic OR so DVM_READY never appears without the descriptor. */
        const uint64_t descriptor[4] = { pool.gpa, pool.bytes, pool.dvm_gpa, (uint64_t)pool.node };

        for (unsigned i = 0; i < 4U; ++i)
            store64(OFF_POOL + i * 8U, descriptor[i]);
        store_fence();
        ready_flags |= FLAG_POOL_READY | (pool_sim ? FLAG_POOL_SIM : 0U);
    }
    (void)__atomic_fetch_or((uint32_t *)(void *)(base + OFF_FLAGS), ready_flags, __ATOMIC_SEQ_CST);
    ring_doorbell();
    {
        char line[256];
        int n = snprintf(
            line, sizeof(line),
            TAG ": ready render=%s capsets=%#llx workers=%u generation=%llu pci=%04x:%04x%s\n",
            render_path, (unsigned long long)capsets, started, (unsigned long long)generation,
            get16(render_identity, 0), get16(render_identity, 2),
            pool_mode ? (pool_sim ? " pool=sim" : " pool=native") : (pool_virtio ? " pool=virtio" : ""));
        if (n > 0) {
            size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1U;
            gpu_rpc_log_line(line, len);
        }
    }
    if (pool_active()) {
        char line[256];
        int n = snprintf(
            line, sizeof(line),
            TAG ": pool rustos_gpa=%#llx dvm_gpa=%#llx bytes=%#llx node=%u\n",
            (unsigned long long)pool.gpa, (unsigned long long)pool.dvm_gpa,
            (unsigned long long)pool.bytes, pool.node);
        if (n > 0) {
            size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1U;
            gpu_rpc_log_line(line, len);
        }
    }

    bool peer_logged = false;
    /* Short bounded poll window after draining a request avoids cold uio IRQ
     * wakes on back-to-back RPC bursts without starving the 2-vCPU DVM or
     * burning CPU while idle. */
    const uint64_t idle_poll_ns = 150000ULL;
    uint64_t poll_until_ns = 0ULL;
    uint64_t req_consumer_cache = load64(OFF_REQ_CONSUMER);
    unsigned idle_spin_iter = 0U;
    bool req_suppressed = false;

    while (!stop_requested) {
        struct pollfd poll_fd = { .fd = uio_fd, .events = POLLIN };
        unsigned drained = 0U;

        if (!peer_logged &&
            (__atomic_load_n((uint32_t *)(void *)(base + OFF_FLAGS), __ATOMIC_ACQUIRE) & FLAG_RUSTOS_READY) != 0U) {
            peer_logged = true;
            static const char msg[] = TAG ": peer ready (RustOS published RUSTOS_READY)\n";
            gpu_rpc_log_line(msg, sizeof(msg) - 1U);
        }

        pool_check_epoch();
#ifdef RUSTOS_DVM_GPU_POOL_SIM
        if (restart_requested)
            break;
#endif
        if (!req_suppressed) {
            set_req_doorbell_suppressed(&req_suppressed, 1U);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
        }
        if (!drain_requests(&req_consumer_cache, &drained)) {
            fprintf(stderr, TAG ": request ring cursors violate the protocol; stopping\n");
            break;
        }
        if (pool_mode && __atomic_load_n(&active_ctx_ring_mask, __ATOMIC_ACQUIRE) != 0ULL)
            drained += drain_ctx_rings(true);
        if (drained > 0U) {
            poll_until_ns = now_ns() + idle_poll_ns;
            idle_spin_iter = 0U;
            continue;
        }
        if (poll_until_ns != 0U) {
            if ((++idle_spin_iter & 7U) != 0U || now_ns() < poll_until_ns) {
                for (unsigned i = 0; i < 4U; ++i)
                    cpu_relax();
                continue;
            }
        }
        poll_until_ns = 0U;
        idle_spin_iter = 0U;
        set_req_doorbell_suppressed(&req_suppressed, 0U);
        if (pool_mode && __atomic_load_n(&active_ctx_ring_mask, __ATOMIC_ACQUIRE) != 0ULL)
            set_all_ctx_ring_suppressed(0U);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (!drain_requests(&req_consumer_cache, &drained)) {
            fprintf(stderr, TAG ": request ring cursors violate the protocol; stopping\n");
            break;
        }
        if (pool_mode && __atomic_load_n(&active_ctx_ring_mask, __ATOMIC_ACQUIRE) != 0ULL)
            drained += drain_ctx_rings(false);
        if (drained > 0U) {
            poll_until_ns = now_ns() + idle_poll_ns;
            continue;
        }
        /* A coalesced or lost doorbell must only add latency, never wedge;
         * normal RPCs wake immediately via UIO IRQ, so keep the idle fallback
         * coarse (250 ms = 4 Hz) to let the host enter deep C-states. */
        if (poll(&poll_fd, 1, 250) > 0 && (poll_fd.revents & POLLIN)) {
            uint32_t events;

            (void)!read(uio_fd, &events, sizeof(events));
        }
    }

    (void)__atomic_fetch_and((uint32_t *)(void *)(base + OFF_FLAGS),
                             ~(FLAG_DVM_READY | FLAG_POOL_READY | FLAG_POOL_SIM | FLAG_CTX_RINGS), __ATOMIC_SEQ_CST);
    ring_doorbell();
    pthread_mutex_lock(&job_lock);
    stop_requested = 1;
    pthread_cond_broadcast(&job_ready);
    pthread_cond_broadcast(&job_space);
    pthread_mutex_unlock(&job_lock);
    for (unsigned i = 0; i < started; ++i)
        pthread_join(workers[i], NULL);
    pthread_join(watcher, NULL);
    if (prime_server_started)
        pthread_join(prime_server, NULL);
    if (prime_listen_fd >= 0) {
        close(prime_listen_fd);
        unlink(PRIME_SOCKET_PATH);
    }
    prime_close_all();
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    if (restart_requested) {
        /* Re-execute: the provider generation increases while the kernel, the
         * share module and every pin stay alive (fds are close-on-exec). */
        contexts_destroy_all();
        execl("/proc/self/exe", TAG, (char *)NULL);
        fprintf(stderr, TAG ": re-exec failed: %s\n", strerror(errno));
        return EXIT_FAILURE;
    }
#endif
    return EXIT_SUCCESS;
}
