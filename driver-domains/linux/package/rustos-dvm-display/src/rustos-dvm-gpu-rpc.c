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
#define FLAG_RUSTOS_READY 1U
#define FLAG_DVM_READY 2U
#define FLAG_POOL_READY 4U
#define FLAG_POOL_SIM 8U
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
    /* Native backend: page-rounded BO size and whether the BO may be shared
     * (GTT-only, CPU-accessible, within the BO limit). */
    uint64_t bytes;
    bool shareable;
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

static pthread_mutex_t job_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t job_ready = PTHREAD_COND_INITIALIZER;
static pthread_cond_t job_space = PTHREAD_COND_INITIALIZER;
static struct job jobs[JOB_QUEUE];
static struct active_job active_jobs[WORKERS];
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
    uint64_t deadline = now_ms() + COMPLETION_WAIT_MS;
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
            store64(OFF_CMP_PRODUCER, producer + 1U);
            break;
        }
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
        ring_doorbell();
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

static void context_close_locked(struct context *context)
{
    fprintf(stderr, TAG ": context %u closed execbuffers=%llu resources=%llu\n", context->id,
            (unsigned long long)context->execbuffers, (unsigned long long)context->resources);
    for (size_t i = 0; i < context->res_count; ++i)
        resource_forget_map(&context->res_table[i]);
    close(context->fd);
    free(context->res_table);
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
            const int status = prime_dup_fd(req[1], req[0], &meta, &dup_fd);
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
    (void)argument;
    pin_thread_cpu(2);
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

        if (poll(polls, count, 250) < 0)
            continue;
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
#define IOCTL_GEM_CLOSE 0x40086409U
#define IOCTL_SIM_FILL 0xc0186470U
#define IOCTL_SIM_VERIFY 0xc0206471U
#define IOCTL_SIM_INFO 0xc0206472U
#define IOCTL_SIM_RESTART_WORKER 0xc0086473U
#define IOCTL_SIM_POISON_FREED 0xc0086474U
#define IOCTL_SIM_FAULT_INJECT 0xc0086475U

_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_CREATE, struct rustos_amdgpu_gem_create) ==
                   IOCTL_AMDGPU_GEM_CREATE,
               "GEM_CREATE request code");
_Static_assert(_IOWR('d', RUSTOS_DRM_COMMAND_BASE + RUSTOS_DRM_AMDGPU_GEM_MMAP, struct rustos_amdgpu_gem_mmap) ==
                   IOCTL_AMDGPU_GEM_MMAP,
               "GEM_MMAP request code");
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
_Static_assert(sizeof(struct rustos_gpu_share_extent) == RUSTOS_GPU_POOL_EXTENT_BYTES, "extent record");

struct pool_config {
    uint64_t gpa;     /* RustOS physical address of the window */
    uint64_t bytes;
    uint64_t dvm_gpa; /* DVM physical address of the same bytes */
    uint32_t node;
};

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
static bool pool_virtio;
static bool pool_sim;
static int share_fd = -1;
static struct pool_config pool;
static uint64_t last_epoch;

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
        return -EINVAL;
    }
    if (pool_virtio_requested()) {
        if (find_render_node(capsets) != 0) {
            fprintf(stderr, TAG ": no virtio-gpu render node with a virgl capset for pool mode\n");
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
    if (capacity > RUSTOS_GPU_POOL_MAX_EXTENTS)
        capacity = RUSTOS_GPU_POOL_MAX_EXTENTS;
    list = calloc((size_t)capacity + 1U, sizeof(*list));
    if (list == NULL)
        return -ENOMEM;
    errno = 0;
    result = libdrm_err(drmPrimeHandleToFD(context->fd, (uint32_t)request->args[0], DRM_CLOEXEC | DRM_RDWR, &dmabuf_fd));
    if (result == 0 && dmabuf_fd < 0)
        result = -EIO;
    if (result != 0) {
        free(list);
        return result;
    }
    memset(&attach, 0, sizeof(attach));
    attach.dmabuf_fd = dmabuf_fd;
    attach.generation = current_generation;
    attach.expected_bytes = meta.bytes;
    attach.extents_ptr = (uint64_t)(uintptr_t)list;
    attach.extents_cap = capacity;
    result = checked_ioctl(share_fd, RUSTOS_GPU_SHARE_IOC_ATTACH, &attach);
    /* The module holds its own dma-buf reference for the lease. */
    close(dmabuf_fd);
    if (result != 0) {
        free(list);
        return result;
    }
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
        free(list);
        return -E2BIG;
    }
    memcpy(slot_pointer(request->slot), list, (size_t)count * RUSTOS_GPU_POOL_EXTENT_BYTES);
    free(list);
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

/* Rewrite an application's GEM_CREATE into what the pool can serve. */
static int pool_rewrite_gem_create(struct rustos_amdgpu_gem_create *create, uint64_t *bytes, bool *shareable)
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
    /* The pool carries write-back pages (the share module reports WB), so a
     * write-combined CPU alias is never requested. */
    flags &= ~RUSTOS_AMDGPU_GEM_CREATE_CPU_GTT_USWC;
    /* A buffer the CPU must reach lives in GTT: VRAM pages are never pool pages. */
    if ((flags & RUSTOS_AMDGPU_GEM_CREATE_CPU_ACCESS_REQUIRED) != 0U)
        domains = RUSTOS_AMDGPU_GEM_DOMAIN_GTT;
    create->domains = domains;
    create->domain_flags = flags;
    *bytes = (create->bo_size + RUSTOS_GPU_POOL_PAGE_BYTES - 1U) & ~(RUSTOS_GPU_POOL_PAGE_BYTES - 1U);
    *shareable = domains == RUSTOS_AMDGPU_GEM_DOMAIN_GTT && (flags & RUSTOS_AMDGPU_GEM_CREATE_NO_CPU_ACCESS) == 0U &&
                 *bytes <= RUSTOS_GPU_POOL_MAX_BO_BYTES;
    return 0;
}

static int pool_drm_ioctl(struct context *context, const struct request *request, uint32_t *payload_bytes)
{
    const uint32_t cmd = (uint32_t)request->args[0];
    uint64_t storage[4];
    uint8_t *const buffer = (uint8_t *)storage;
    size_t size;
    bool reply = true;
    uint32_t handle = 0;
    bool needs_handle = false;
    int result;

    /* Explicit whitelist: everything else, GEM_USERPTR and every command
     * submission or VM ioctl included, is refused before any copy. */
    switch (cmd) {
    case IOCTL_AMDGPU_GEM_CREATE:
        size = sizeof(struct rustos_amdgpu_gem_create);
        break;
    case IOCTL_AMDGPU_GEM_MMAP:
        size = sizeof(struct rustos_amdgpu_gem_mmap);
        needs_handle = true;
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
    case IOCTL_SIM_POISON_FREED:
        size = sizeof(struct rustos_sim_u64);
        break;
    case IOCTL_SIM_RESTART_WORKER:
    case IOCTL_SIM_FAULT_INJECT:
        size = sizeof(struct rustos_sim_u64);
        break;
#endif
    default:
        return -EOPNOTSUPP;
    }
#ifdef RUSTOS_DVM_GPU_POOL_SIM
    if (!pool_sim && (cmd != IOCTL_AMDGPU_GEM_CREATE && cmd != IOCTL_AMDGPU_GEM_MMAP && cmd != IOCTL_GEM_CLOSE))
        return -EOPNOTSUPP;
#endif
    if (request->payload_bytes != size || request->slot == NO_SLOT)
        return -EINVAL;
    if (reply ? request->response_capacity < size : request->response_capacity != 0U)
        return -EINVAL;
    /* Deep copy: the slot is shared memory the peer can rewrite. */
    memcpy(buffer, slot_pointer(request->slot), size);
    if (needs_handle) {
        struct context_resource meta;

        memcpy(&handle, buffer, sizeof(handle));
        if (!context_find_resource(context, handle, &meta))
            return -ENOENT;
    }

    switch (cmd) {
    case IOCTL_AMDGPU_GEM_CREATE: {
        struct rustos_amdgpu_gem_create create;
        struct context_resource item;
        uint64_t bytes = 0;
        bool shareable = false;

        memcpy(&create, buffer, sizeof(create));
        result = pool_rewrite_gem_create(&create, &bytes, &shareable);
        if (result != 0)
            return result;
        if (context->res_count >= MAX_CONTEXT_RESOURCES)
            return -ENOSPC;
        memcpy(buffer, &create, sizeof(create));
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            return result;
        memcpy(&handle, buffer, sizeof(handle));
        memset(&item, 0, sizeof(item));
        item.bo_handle = handle;
        item.size = bytes > UINT32_MAX ? UINT32_MAX : (uint32_t)bytes;
        item.bytes = bytes;
        item.shareable = shareable;
        if (handle == 0U || context_record_resource(context, &item) != 0) {
            /* Never leave a handle the table cannot name. */
            struct drm_gem_close close_request = { .handle = handle };

            (void)checked_ioctl(context->fd, DRM_IOCTL_GEM_CLOSE, &close_request);
            return handle == 0U ? -EIO : -ENOMEM;
        }
        context->resources++;
        break;
    }
    case IOCTL_AMDGPU_GEM_MMAP: {
        struct rustos_amdgpu_gem_mmap mmap_request;

        memcpy(&mmap_request, buffer, sizeof(mmap_request));
        if (mmap_request.pad != 0U)
            return -EINVAL;
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            return result;
        break;
    }
    case IOCTL_GEM_CLOSE: {
        uint32_t pad;

        memcpy(&pad, buffer + 4, sizeof(pad));
        if (pad != 0U)
            return -EINVAL;
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result == 0)
            context_remove_resource(context, handle);
        return result;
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
        if (mode.value > SIM_FAULT_MODES)
            return -EINVAL;
        atomic_store(&armed_fault, mode.value);
        break;
    }
    case IOCTL_SIM_FILL:
    case IOCTL_SIM_VERIFY:
    case IOCTL_SIM_INFO:
    case IOCTL_SIM_POISON_FREED:
        result = checked_ioctl(context->fd, cmd, buffer);
        if (result != 0)
            return result;
        break;
#endif
    default:
        return -EOPNOTSUPP;
    }
    memcpy(slot_pointer(request->slot), buffer, size);
    *payload_bytes = (uint32_t)size;
    return 0;
}

static int pool_dispatch(struct context *context, const struct request *request, uint64_t *results,
                         uint32_t *payload_bytes)
{
    switch (request->op) {
    case OP_CONTEXT_CREATE:
        if (request->args[0] != CONTEXT_NATIVE)
            return -EOPNOTSUPP; /* virgl capsets need the virtio-gpu backend */
        context->native = true;
        return 0;
    case OP_DRM_IOCTL:
        return context->native ? pool_drm_ioctl(context, request, payload_bytes) : -EBADF;
    case OP_BO_SHARE:
        return context->native ? pool_bo_share(context, request, results, payload_bytes) : -EBADF;
    default:
        return -EOPNOTSUPP;
    }
}

static int validate_resource_create(const struct drm_virtgpu_resource_create *c)
{
    static const uint64_t max_texels = 16384ULL * 16384ULL;

    if (c->size == 0U || c->target > 8U || c->format == 0U || c->format > 330U ||
        c->width == 0U || c->height == 0U || c->depth == 0U || c->array_size == 0U ||
        (c->flags & ~1U) != 0U)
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
        ok = c->array_size == 1U && c->nr_samples <= 1U;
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
    const bool take_serial = request->op != OP_WAIT && !parallel_copy;
    if (take_serial)
        pthread_mutex_lock(&context->serial);

    if (pool_mode)
        result = pool_dispatch(context, request, results, &payload_bytes);
    else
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
    return (op >= OP_GETPARAM && op <= OP_WAIT) || (op >= OP_PRIME_EXPORT && op <= OP_POOL_RELEASE_GENERATION);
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
        return request->args[0] == CONTEXT_NATIVE ||
               (request->args[0] < 64U && ((1ULL << request->args[0]) & ADMITTED_CAPSETS) != 0U);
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

    memset(&j, 0, sizeof(j));
    j.req = *request;
    j.is_wait = request->op == OP_WAIT;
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

    for (unsigned i = 0; i < WORKERS; ++i) {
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

static void enqueue(const struct request *request)
{
    const struct job item = classify_job(request);

    pthread_mutex_lock(&job_lock);
    while (job_count == JOB_QUEUE && !stop_requested)
        pthread_cond_wait(&job_space, &job_lock);
    if (job_count < JOB_QUEUE) {
        jobs[(job_head + job_count) % JOB_QUEUE] = item;
        job_count++;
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
            pthread_cond_wait(&job_ready, &job_lock);
        }
        if (job_count > 0U)
            pthread_cond_signal(&job_ready);
        pthread_cond_signal(&job_space);
        pthread_mutex_unlock(&job_lock);

        execute(&picked.req, picked.is_parallel_copy);

        pthread_mutex_lock(&job_lock);
        active_jobs[worker_slot].used = false;
        /* Only wake peers when multiple jobs remain; a single waiting job is
         * inspected directly at the top of this loop with zero futex wake. */
        if (job_count > 1U)
            pthread_cond_broadcast(&job_ready);
    }
}

/* Returns false on a protocol violation that makes the ring untrustworthy. */
static bool drain_requests(unsigned *drained_out)
{
    uint64_t consumer = load64(OFF_REQ_CONSUMER);
    const uint64_t producer = load64(OFF_REQ_PRODUCER);
    unsigned drained = 0U;

    if (producer < consumer || producer - consumer > RING_DEPTH)
        return false;
    while (consumer != producer) {
        uint8_t record[RECORD_BYTES];
        struct request request;

        memcpy(record, base + REQUEST_RING_OFFSET + (consumer % RING_DEPTH) * RECORD_BYTES, sizeof(record));
        if (decode_request(record, &request)) {
            enqueue(&request);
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
            store64(OFF_REQ_CONSUMER, consumer);
    }
    if (drained != 0U && (drained & 15U) != 0U)
        store64(OFF_REQ_CONSUMER, consumer);
    if (drained_out != NULL)
        *drained_out = drained;
    return true;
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
    uint32_t ready_flags = FLAG_DVM_READY;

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
    fprintf(stderr, TAG ": ready render=%s capsets=%#llx workers=%u generation=%llu pci=%04x:%04x%s\n", render_path,
            (unsigned long long)capsets, started, (unsigned long long)generation,
            get16(render_identity, 0), get16(render_identity, 2),
            pool_mode ? (pool_sim ? " pool=sim" : " pool=native") : (pool_virtio ? " pool=virtio" : ""));
    if (pool_active())
        fprintf(stderr, TAG ": pool rustos_gpa=%#llx dvm_gpa=%#llx bytes=%#llx node=%u\n",
                (unsigned long long)pool.gpa, (unsigned long long)pool.dvm_gpa, (unsigned long long)pool.bytes,
                pool.node);

    bool peer_logged = false;
    /* Short bounded poll window after draining a request avoids cold uio IRQ
     * wakes on back-to-back RPC bursts without starving the 2-vCPU DVM or
     * burning CPU while idle. */
    const uint64_t idle_poll_ns = 50000ULL;
    uint64_t poll_until_ns = 0ULL;

    while (!stop_requested) {
        struct pollfd poll_fd = { .fd = uio_fd, .events = POLLIN };
        unsigned drained = 0U;

        if (!peer_logged &&
            (__atomic_load_n((uint32_t *)(void *)(base + OFF_FLAGS), __ATOMIC_ACQUIRE) & FLAG_RUSTOS_READY) != 0U) {
            peer_logged = true;
            fprintf(stderr, TAG ": peer ready (RustOS published RUSTOS_READY)\n");
        }

        pool_check_epoch();
#ifdef RUSTOS_DVM_GPU_POOL_SIM
        if (restart_requested)
            break;
#endif
        if (!drain_requests(&drained)) {
            fprintf(stderr, TAG ": request ring cursors violate the protocol; stopping\n");
            break;
        }
        if (drained > 0U) {
            poll_until_ns = now_ns() + idle_poll_ns;
            continue;
        }
        if (poll_until_ns != 0U && now_ns() < poll_until_ns) {
            for (unsigned i = 0; i < 64U; ++i)
                cpu_relax();
            continue;
        }
        poll_until_ns = 0U;
        /* A coalesced or lost doorbell must only add latency, never wedge. */
        if (poll(&poll_fd, 1, 50) > 0 && (poll_fd.revents & POLLIN)) {
            uint32_t events;

            (void)!read(uio_fd, &events, sizeof(events));
        }
    }

    (void)__atomic_fetch_and((uint32_t *)(void *)(base + OFF_FLAGS),
                             ~(FLAG_DVM_READY | FLAG_POOL_READY | FLAG_POOL_SIM), __ATOMIC_SEQ_CST);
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
