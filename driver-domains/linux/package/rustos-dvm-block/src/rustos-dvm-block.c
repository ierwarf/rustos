// SPDX-License-Identifier: MIT
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/fs.h>
#if defined(__linux__)
#include <linux/io_uring.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#endif

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "RustOS DVM block ABI v2 requires a little-endian relay"
#endif

#define DVM_BLOCK_MAGIC "RSDVMBL2"
#define DVM_BLOCK_VERSION 2U
#define DVM_BLOCK_HEADER_BYTES 4096U
#define DVM_BLOCK_HEADER_RECORD_BYTES 192U
#define DVM_BLOCK_RECORD_BYTES 64U
/* Disk 0 is the header record; disks 1..=7 are signed records in the header
 * page. The relay never verifies the signatures (the L0 kernel does, on every
 * live check); it snapshots the table and treats any later change as a
 * revocation. */
#define DVM_BLOCK_MAX_EXTRA_DISKS 7U
#define DVM_BLOCK_MAX_DISKS (DVM_BLOCK_MAX_EXTRA_DISKS + 1U)
#define DVM_BLOCK_DISK_TABLE_OFFSET 256U
#define DVM_BLOCK_DISK_RECORD_BYTES 128U
#define EXTRA_DISKS_OFFSET 68U
#define DVM_BLOCK_QUEUE_DEPTH 64U
#define DVM_BLOCK_DATA_SLOT_BYTES (64U * 1024U)
#define DVM_BLOCK_LOG_BYTES 1024U
#define DVM_BLOCK_REQUEST_RING_OFFSET ((uint64_t)DVM_BLOCK_HEADER_BYTES)
#define DVM_BLOCK_COMPLETION_RING_OFFSET \
    (DVM_BLOCK_REQUEST_RING_OFFSET + \
     (uint64_t)DVM_BLOCK_QUEUE_DEPTH * DVM_BLOCK_RECORD_BYTES)
#define DVM_BLOCK_DATA_OFFSET \
    (DVM_BLOCK_COMPLETION_RING_OFFSET + \
     (uint64_t)DVM_BLOCK_QUEUE_DEPTH * DVM_BLOCK_RECORD_BYTES)
#define DVM_BLOCK_USED_BYTES \
    (DVM_BLOCK_DATA_OFFSET + \
     (uint64_t)DVM_BLOCK_QUEUE_DEPTH * DVM_BLOCK_DATA_SLOT_BYTES)
#define DVM_BLOCK_APERTURE_BYTES (8ULL * 1024ULL * 1024ULL)

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2,
               "process-shared watchdog gate requires lock-free atomics");
_Static_assert(DVM_BLOCK_USED_BYTES <= DVM_BLOCK_APERTURE_BYTES,
               "block ring and data slots exceed the fixed PCI BAR");
_Static_assert((DVM_BLOCK_APERTURE_BYTES &
                (DVM_BLOCK_APERTURE_BYTES - 1ULL)) == 0ULL,
               "block aperture must be a power-of-two PCI BAR");

#define DVM_BLOCK_FEATURE_FLUSH (UINT64_C(1) << 0)
#define DVM_BLOCK_FEATURE_DISCARD (UINT64_C(1) << 1)
#define DVM_BLOCK_FEATURE_WRITE_ZEROES (UINT64_C(1) << 2)
#define DVM_BLOCK_FEATURE_FUA (UINT64_C(1) << 3)
#define DVM_BLOCK_FEATURE_WRITEBACK (UINT64_C(1) << 4)
#define DVM_BLOCK_KNOWN_FEATURES UINT64_C(0x1f)

#define DVM_BLOCK_FLAG_RUSTOS_READY (UINT32_C(1) << 0)
#define DVM_BLOCK_FLAG_DVM_READY (UINT32_C(1) << 1)
#define DVM_BLOCK_FLAG_READ_ONLY (UINT32_C(1) << 2)
#define DVM_BLOCK_KNOWN_FLAGS UINT32_C(0x7)

#define DVM_BLOCK_REQUEST_FLAG_FUA (UINT32_C(1) << 0)
#define DVM_BLOCK_REQUEST_FLAG_UNMAP (UINT32_C(1) << 1)
#define DVM_BLOCK_REQUEST_KNOWN_FLAGS UINT32_C(0x3)

#define DVM_BLOCK_OP_READ 0U
#define DVM_BLOCK_OP_WRITE 1U
#define DVM_BLOCK_OP_FLUSH 4U
#define DVM_BLOCK_OP_DISCARD 11U
#define DVM_BLOCK_OP_WRITE_ZEROES 13U

#define DVM_BLOCK_STATUS_SUCCESS 0U
#define DVM_BLOCK_STATUS_IO_ERROR 1U
#define DVM_BLOCK_STATUS_UNSUPPORTED 2U

#define HEADER_FLAGS_OFFSET 64U
#define REQUEST_PRODUCER_OFFSET 72U
#define REQUEST_CONSUMER_OFFSET 80U
#define COMPLETION_PRODUCER_OFFSET 88U
#define COMPLETION_CONSUMER_OFFSET 96U
/* Advisory wakeup-suppression hints outside the signed header (0..192) and
 * signed disk table (0x100..0x480). Exact value 1 suppresses; any other rings. */
#define REQ_DOORBELL_SUPPRESSED_OFFSET 0x4c0U
#define CMP_DOORBELL_SUPPRESSED_OFFSET 0x500U
/* BAR2 is mapped WB on both sides (rustos_dvm_block_uio clears PAT cache bits
 * and S11rustos-dvm-aperture releases any overlapping firmware UC MTRR). A
 * 40 us / 64-pause idle window outperformed 150 us / 4-pause on diskbench
 * cold_ns, write_ns, fsync_ns, small-copy, and pread_us by avoiding busy-spin
 * contention with the single RustOS vCPU and host virtio-blk I/O thread. */
#define BLOCK_IDLE_POLL_NS 40000ULL
#define UIO_NAME "rustos-dvm-block"
#ifndef READY_DIR
#define READY_DIR "/run/rustos-dvm"
#endif
#define BLOCK_EVIDENCE_FILE "block-evidence-v1.env"
#define BLOCK_EVIDENCE_NEXT ".block-evidence-v1.next"
#define BLOCK_WATCHDOG_TIMEOUT_MS 10000
/* Kernel readahead window for the whole-disk node. The default (128 KiB) keeps
 * at most two guest I/Os in flight for a sequential stream of 64 KiB slots. A
 * larger window lets the page cache issue several merged requests
 * concurrently. It is advisory: it changes no ordering, durability, or
 * addressing property of any request. It was introduced against the former
 * emulated ATAPI media (one command at a time) where it measured no gain; it
 * has NOT been re-measured on the queued virtio-blk harness disk, so it is
 * kept only as a bounded, advisory hint until a run compares read-stats. */
#define BLOCK_READAHEAD_BYTES (2U * 1024U * 1024U)
/* One bounded diagnostic line per this many completed reads. */
#define BLOCK_READ_STATS_INTERVAL 256U

/* What the signed L0 record says about one disk. */
struct disk_geometry {
    uint64_t capacity_sectors;
    uint32_t logical_block_size;
    uint32_t physical_block_size;
    uint64_t features;
    uint32_t flags;
};

struct block_header {
    uint64_t region_bytes;
    uint32_t queue_depth;
    uint32_t data_slot_bytes;
    uint64_t features;
    uint64_t generation;
    uint64_t capacity_sectors;
    uint32_t logical_block_size;
    uint32_t physical_block_size;
    uint32_t flags;
    uint64_t request_producer;
    uint64_t request_consumer;
    uint64_t completion_producer;
    uint64_t completion_consumer;
    uint8_t epoch_signature[64];
    /* Disks 1..=extra_disks; `disks[0]` is unused (disk 0 is the fields
     * above). `disk_table` is the raw signed bytes, compared on every live
     * check so a rewritten record revokes the relay. */
    uint32_t extra_disks;
    struct disk_geometry disks[DVM_BLOCK_MAX_DISKS];
    uint8_t disk_table[DVM_BLOCK_MAX_EXTRA_DISKS * DVM_BLOCK_DISK_RECORD_BYTES];
};

struct block_request {
    uint64_t generation;
    uint64_t request_id;
    uint64_t operation_id;
    uint32_t operation;
    uint32_t flags;
    uint32_t data_slot;
    uint32_t disk;
    uint64_t sector;
    uint32_t data_len;
};

struct block_completion {
    uint64_t generation;
    uint64_t request_id;
    uint64_t operation_id;
    uint32_t status;
    uint32_t data_slot;
    uint32_t completed_bytes;
    uint64_t durable_through_operation_id;
};

struct block_device {
    int fd;
    bool read_only;
    uint64_t capacity_sectors;
    uint32_t logical_block_size;
    uint32_t physical_block_size;
    char name[NAME_MAX + 1U];
    char controller_driver[16];
    char controller_bdf[16];
    char pci_vendor[5];
    char pci_device[5];
};

struct transport {
    int uio_fd;
    volatile uint8_t *base;
    size_t bytes;
    char uio_name[32];
};

/* Contiguous byte range of queued reads that the device may start early. */
struct prefetch_range {
    uint64_t offset;
    uint64_t bytes;
};

/* Worker-private read accounting; the supervisor never touches it.
 * Note: `pread_ns` sums per-request admission-to-reap residence time. Under
 * concurrent/coalesced `io_uring` or the pthread pool, multiple overlapping
 * requests each contribute their full elapsed time, so `pread_us` exceeds
 * aggregate wall-clock I/O time by the concurrency/coalescing factor.
 * `pread_ns_max` is the longest single-request residence time in the interval. */
struct read_stats {
    uint64_t reads;
    uint64_t bytes;
    uint64_t pread_ns;
    uint64_t pread_ns_max;
    uint64_t prefetch_calls;
    uint64_t prefetch_bytes;
    uint64_t prefetch_ns;
};

struct relay_state {
    struct transport transport;
    struct block_device devices[DVM_BLOCK_MAX_DISKS];
    struct block_header header;
    uint64_t last_request_id;
    uint64_t last_operation_id;
    /* Per disk: a flush or FUA write on one disk says nothing about another. */
    uint64_t durable_through[DVM_BLOCK_MAX_DISKS];
    bool ready_published;
    int watchdog_fd;
    _Atomic bool *quarantined;
    /* Request cursor below which queued reads were already offered to the
     * device. Monotonic, never exceeds the request producer. */
    uint64_t prefetched_through;
    bool prefetch_disabled;
    struct read_stats stats;
};

/* Unacknowledged completions between doorbell rings inside one batch. */
#define COMPLETION_NOTIFY_EVERY 8U
/* Bounded concurrent read workers inside the watchdog-supervised worker
 * process. Each worker owns a private 64 KiB bounce buffer and writes only to
 * its request's disjoint data slot. Writes/flushes drain all in-flight reads
 * first so mutation/durability ordering stays strictly linearizable. */
#define DVM_BLOCK_READ_WORKERS 4U
/* When set on a begin==1 watchdog event, the worker already decoded the read
 * request from the ring and the supervisor advances REQUEST_CONSUMER_OFFSET
 * immediately so pipelined reads can be admitted and completed out of order. */
#define WATCHDOG_FLAG_REQ_CONSUMED 1U
/* When set on a completion event, REQUEST_CONSUMER_OFFSET was already advanced
 * on the matching begin==1 event. */
#define WATCHDOG_FLAG_REQ_PRECONSUMED 2U
/* Maximum watchdog events packed into a single SOCK_SEQPACKET datagram.
 * Keeps every send() below a single 4 KiB page while collapsing per-read
 * begin/completion syscall overhead on burst drains. */
#define WATCHDOG_BATCH_MAX 32U

struct watchdog_event {
    uint64_t request_id;
    uint32_t operation;
    uint32_t begin;
    uint32_t flags;
    uint32_t reserved0;
    uint64_t request_consumer;
    uint64_t completion_producer;
    uint8_t completion[DVM_BLOCK_RECORD_BYTES];
};

_Static_assert(WATCHDOG_BATCH_MAX * sizeof(struct watchdog_event) <= 4096U,
               "watchdog batch datagram must stay within one page");

static volatile sig_atomic_t stop_requested;

static void relay_log(const char *format, ...)
{
    char message[DVM_BLOCK_LOG_BYTES];
    va_list arguments;
    int length;
    int saved_errno = errno;

    va_start(arguments, format);
    length = vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    if (length > 0) {
        size_t bytes = (size_t)length;

        if (bytes >= sizeof(message))
            bytes = sizeof(message) - 1U;
        while (write(STDERR_FILENO, message, bytes) < 0 && errno == EINTR)
            ;
        if (strncmp(message, "rustos-dvm-block: ready ", 24U) == 0) {
            int kmsg_fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
            if (kmsg_fd >= 0) {
                (void)write(kmsg_fd, message, bytes);
                close(kmsg_fd);
            }
        }
    }
    errno = saved_errno;
}

static void handle_signal(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static uint32_t read_le32(const volatile uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static uint64_t read_le64(const volatile uint8_t *bytes)
{
    return (uint64_t)read_le32(bytes) |
           ((uint64_t)read_le32(bytes + 4U) << 32);
}

static void write_le32(uint8_t *bytes, uint32_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

static void write_le64(uint8_t *bytes, uint64_t value)
{
    write_le32(bytes, (uint32_t)value);
    write_le32(bytes + 4U, (uint32_t)(value >> 32));
}

static uint64_t load_cursor(const volatile uint8_t *base, size_t offset,
                            int ordering)
{
    const volatile uint64_t *cursor =
        (const volatile uint64_t *)(const void *)(base + offset);

    return __atomic_load_n(cursor, ordering);
}

static void store_cursor(volatile uint8_t *base, size_t offset, uint64_t value,
                         int ordering)
{
    volatile uint64_t *cursor =
        (volatile uint64_t *)(void *)(base + offset);

    __atomic_store_n(cursor, value, ordering);
}

static uint32_t load_flags(const volatile uint8_t *base)
{
    const volatile uint32_t *flags =
        (const volatile uint32_t *)(const void *)(base + HEADER_FLAGS_OFFSET);

    return __atomic_load_n(flags, __ATOMIC_ACQUIRE);
}

static uint32_t fetch_or_flags(volatile uint8_t *base, uint32_t flags)
{
    volatile uint32_t *field =
        (volatile uint32_t *)(void *)(base + HEADER_FLAGS_OFFSET);

    return __atomic_fetch_or(field, flags, __ATOMIC_ACQ_REL);
}

static uint32_t fetch_and_flags(volatile uint8_t *base, uint32_t flags)
{
    volatile uint32_t *field =
        (volatile uint32_t *)(void *)(base + HEADER_FLAGS_OFFSET);

    return __atomic_fetch_and(field, flags, __ATOMIC_ACQ_REL);
}

static bool bytes_are_zero(const volatile uint8_t *bytes, size_t count)
{
    size_t index;

    for (index = 0U; index < count; index++) {
        if (bytes[index] != 0U)
            return false;
    }
    return true;
}

static bool valid_block_size(uint32_t bytes)
{
    return bytes >= 512U && (bytes & (bytes - 1U)) == 0U &&
           bytes % 512U == 0U;
}

static bool valid_cursor_pair(uint64_t producer, uint64_t consumer)
{
    return producer >= consumer &&
           producer - consumer <= DVM_BLOCK_QUEUE_DEPTH;
}

static bool valid_disk_geometry(const struct disk_geometry *disk)
{
    return (disk->features & ~DVM_BLOCK_KNOWN_FEATURES) == 0U &&
           (disk->features & DVM_BLOCK_FEATURE_FLUSH) != 0U &&
           disk->capacity_sectors != 0U &&
           disk->capacity_sectors <= UINT64_MAX / 512U &&
           valid_block_size(disk->logical_block_size) &&
           valid_block_size(disk->physical_block_size) &&
           disk->physical_block_size >= disk->logical_block_size &&
           disk->physical_block_size % disk->logical_block_size == 0U &&
           (disk->flags & ~DVM_BLOCK_FLAG_READ_ONLY) == 0U;
}

/* Disk `disk` of `header`: disk 0 is the header record itself. Callers have
 * already checked `disk < header->extra_disks + 1`. */
static struct disk_geometry disk_geometry_of(const struct block_header *header,
                                             uint32_t disk)
{
    struct disk_geometry geometry;

    if (disk != 0U)
        return header->disks[disk];
    geometry.capacity_sectors = header->capacity_sectors;
    geometry.logical_block_size = header->logical_block_size;
    geometry.physical_block_size = header->physical_block_size;
    geometry.features = header->features;
    geometry.flags = header->flags;
    return geometry;
}

static int read_disk_table(const volatile uint8_t *base,
                           struct block_header *header)
{
    uint32_t slot;

    if (header->extra_disks > DVM_BLOCK_MAX_EXTRA_DISKS) {
        errno = EPROTO;
        return -1;
    }
    memset(header->disks, 0, sizeof(header->disks));
    for (slot = 0U; slot < DVM_BLOCK_MAX_EXTRA_DISKS; slot++) {
        const volatile uint8_t *record =
            base + DVM_BLOCK_DISK_TABLE_OFFSET +
            (size_t)slot * DVM_BLOCK_DISK_RECORD_BYTES;
        uint8_t *copy =
            header->disk_table + (size_t)slot * DVM_BLOCK_DISK_RECORD_BYTES;
        struct disk_geometry *disk = &header->disks[slot + 1U];
        size_t index;

        for (index = 0U; index < DVM_BLOCK_DISK_RECORD_BYTES; index++)
            copy[index] = record[index];
        if (slot >= header->extra_disks) {
            if (!bytes_are_zero(record, DVM_BLOCK_DISK_RECORD_BYTES)) {
                errno = EPROTO;
                return -1;
            }
            continue;
        }
        if (!bytes_are_zero(record + 28U, 4U) ||
            !bytes_are_zero(record + 96U, DVM_BLOCK_DISK_RECORD_BYTES - 96U) ||
            bytes_are_zero(record + 32U, 64U)) {
            errno = EPROTO;
            return -1;
        }
        disk->capacity_sectors = read_le64(record);
        disk->logical_block_size = read_le32(record + 8U);
        disk->physical_block_size = read_le32(record + 12U);
        disk->features = read_le64(record + 16U);
        disk->flags = read_le32(record + 24U);
        if (!valid_disk_geometry(disk)) {
            errno = EPROTO;
            return -1;
        }
    }
    return 0;
}

static int read_header(const volatile uint8_t *base, size_t mapped_bytes,
                       struct block_header *header)
{
    if (base == NULL || header == NULL ||
        mapped_bytes != DVM_BLOCK_APERTURE_BYTES ||
        memcmp((const void *)base, DVM_BLOCK_MAGIC, 8U) != 0 ||
        read_le32(base + 8U) != DVM_BLOCK_VERSION ||
        read_le32(base + 12U) != DVM_BLOCK_HEADER_BYTES ||
        bytes_are_zero(base + 104U, 64U) ||
        !bytes_are_zero(base + 168U,
                        DVM_BLOCK_HEADER_RECORD_BYTES - 168U)) {
        errno = EPROTO;
        return -1;
    }

    header->region_bytes = read_le64(base + 16U);
    header->queue_depth = read_le32(base + 24U);
    header->data_slot_bytes = read_le32(base + 28U);
    header->features = read_le64(base + 32U);
    header->generation = read_le64(base + 40U);
    header->capacity_sectors = read_le64(base + 48U);
    header->logical_block_size = read_le32(base + 56U);
    header->physical_block_size = read_le32(base + 60U);
    header->extra_disks = read_le32(base + EXTRA_DISKS_OFFSET);
    header->flags = load_flags(base);
    header->request_consumer =
        load_cursor(base, REQUEST_CONSUMER_OFFSET, __ATOMIC_ACQUIRE);
    header->request_producer =
        load_cursor(base, REQUEST_PRODUCER_OFFSET, __ATOMIC_ACQUIRE);
    header->completion_consumer =
        load_cursor(base, COMPLETION_CONSUMER_OFFSET, __ATOMIC_ACQUIRE);
    header->completion_producer =
        load_cursor(base, COMPLETION_PRODUCER_OFFSET, __ATOMIC_ACQUIRE);
    for (size_t index = 0U; index < sizeof(header->epoch_signature); index++)
        header->epoch_signature[index] = base[104U + index];

    if (header->region_bytes != DVM_BLOCK_APERTURE_BYTES ||
        header->queue_depth != DVM_BLOCK_QUEUE_DEPTH ||
        header->data_slot_bytes != DVM_BLOCK_DATA_SLOT_BYTES ||
        (header->features & ~DVM_BLOCK_KNOWN_FEATURES) != 0U ||
        (header->features & DVM_BLOCK_FEATURE_FLUSH) == 0U ||
        header->generation == 0U || header->capacity_sectors == 0U ||
        !valid_block_size(header->logical_block_size) ||
        !valid_block_size(header->physical_block_size) ||
        header->physical_block_size < header->logical_block_size ||
        header->physical_block_size % header->logical_block_size != 0U ||
        (header->flags & ~DVM_BLOCK_KNOWN_FLAGS) != 0U ||
        ((header->flags & DVM_BLOCK_FLAG_DVM_READY) != 0U &&
         (header->flags & DVM_BLOCK_FLAG_RUSTOS_READY) == 0U) ||
        !valid_cursor_pair(header->request_producer,
                           header->request_consumer) ||
        !valid_cursor_pair(header->completion_producer,
                           header->completion_consumer)) {
        errno = EPROTO;
        return -1;
    }
    return read_disk_table(base, header);
}

static bool same_immutable_header(const struct block_header *left,
                                  const struct block_header *right)
{
    return left->region_bytes == right->region_bytes &&
           left->queue_depth == right->queue_depth &&
           left->data_slot_bytes == right->data_slot_bytes &&
           left->features == right->features &&
           left->generation == right->generation &&
           left->capacity_sectors == right->capacity_sectors &&
           left->logical_block_size == right->logical_block_size &&
           left->physical_block_size == right->physical_block_size &&
           memcmp(left->epoch_signature, right->epoch_signature,
                  sizeof(left->epoch_signature)) == 0 &&
           left->extra_disks == right->extra_disks &&
           memcmp(left->disk_table, right->disk_table,
                  sizeof(left->disk_table)) == 0 &&
           (left->flags & DVM_BLOCK_FLAG_READ_ONLY) ==
               (right->flags & DVM_BLOCK_FLAG_READ_ONLY);
}

static int read_text_file(const char *path, char *buffer, size_t capacity)
{
    ssize_t count;
    int fd;

    if (capacity < 2U) {
        errno = EINVAL;
        return -1;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    count = read(fd, buffer, capacity - 1U);
    close(fd);
    if (count <= 0 || (size_t)count >= capacity) {
        errno = EPROTO;
        return -1;
    }
    while (count > 0 &&
           (buffer[count - 1] == '\n' || buffer[count - 1] == '\r' ||
            buffer[count - 1] == ' ' || buffer[count - 1] == '\t'))
        count--;
    buffer[count] = '\0';
    return count == 0 ? -1 : 0;
}

static int read_u64_file(const char *path, uint64_t *value)
{
    char text[64];
    char *end = NULL;
    unsigned long long parsed;

    if (read_text_file(path, text, sizeof(text)) != 0)
        return -1;
    errno = 0;
    parsed = strtoull(text, &end, 0);
    if (errno != 0 || end == text || *end != '\0') {
        errno = EPROTO;
        return -1;
    }
    *value = (uint64_t)parsed;
    return 0;
}

static int find_uio(char *name, size_t name_capacity, size_t *map_bytes)
{
    glob_t matches;
    char selected[32] = "";
    uint64_t selected_map_bytes = 0U;
    size_t index;
    int result = -1;

    memset(&matches, 0, sizeof(matches));
    if (glob("/sys/class/uio/uio*", 0, NULL, &matches) != 0) {
        errno = ENODEV;
        return -1;
    }
    for (index = 0U; index < matches.gl_pathc; index++) {
        char path[PATH_MAX];
        char value[64];
        const char *candidate = strrchr(matches.gl_pathv[index], '/');

        candidate = candidate == NULL ? matches.gl_pathv[index] : candidate + 1;
        if (snprintf(path, sizeof(path), "%s/name",
                     matches.gl_pathv[index]) >= (int)sizeof(path) ||
            read_text_file(path, value, sizeof(value)) != 0 ||
            strcmp(value, UIO_NAME) != 0)
            continue;
        if (selected[0] != '\0') {
            errno = EEXIST;
            goto out;
        }
        if (snprintf(selected, sizeof(selected), "%s", candidate) >=
            (int)sizeof(selected)) {
            errno = ENAMETOOLONG;
            goto out;
        }
    }
    if (selected[0] == '\0') {
        errno = ENODEV;
        goto out;
    }
    {
        char size_path[PATH_MAX];

        if (snprintf(size_path, sizeof(size_path),
                     "/sys/class/uio/%s/maps/map0/size", selected) >=
                (int)sizeof(size_path) ||
            read_u64_file(size_path, &selected_map_bytes) != 0 ||
            selected_map_bytes != DVM_BLOCK_APERTURE_BYTES ||
            selected_map_bytes > SIZE_MAX) {
            errno = EPROTO;
            goto out;
        }
        *map_bytes = (size_t)selected_map_bytes;
    }
    if (snprintf(name, name_capacity, "%s", selected) >=
        (int)name_capacity) {
        errno = ENAMETOOLONG;
        goto out;
    }
    result = 0;
out:
    globfree(&matches);
    return result;
}

static int open_transport(struct transport *transport)
{
    char device[PATH_MAX];
    size_t map_bytes = 0U;

    memset(transport, 0, sizeof(*transport));
    transport->uio_fd = -1;
    if (find_uio(transport->uio_name, sizeof(transport->uio_name),
                 &map_bytes) != 0 ||
        snprintf(device, sizeof(device), "/dev/%s", transport->uio_name) >=
            (int)sizeof(device))
        return -1;
    transport->uio_fd = open(device, O_RDWR | O_CLOEXEC);
    if (transport->uio_fd < 0)
        return -1;
    transport->base =
        mmap(NULL, map_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
             transport->uio_fd, 0);
    if (transport->base == MAP_FAILED) {
        transport->base = NULL;
        close(transport->uio_fd);
        transport->uio_fd = -1;
        return -1;
    }
    transport->bytes = map_bytes;
    return 0;
}

static void close_transport(struct transport *transport)
{
    if (transport->base != NULL)
        (void)munmap((void *)transport->base, transport->bytes);
    if (transport->uio_fd >= 0)
        close(transport->uio_fd);
    memset(transport, 0, sizeof(*transport));
    transport->uio_fd = -1;
}

static int notify_host(const struct transport *transport)
{
    int32_t notify = 1;
    ssize_t count;

    do {
        count = write(transport->uio_fd, &notify, sizeof(notify));
    } while (count < 0 && errno == EINTR && !stop_requested);
    if (count != (ssize_t)sizeof(notify)) {
        if (count >= 0)
            errno = EIO;
        return -1;
    }
    return 0;
}

static const char *path_basename(const char *path)
{
    const char *separator = strrchr(path, '/');

    return separator == NULL ? path : separator + 1;
}

static bool path_is_descendant(const char *path, const char *ancestor)
{
    size_t length = strlen(ancestor);

    return strncmp(path, ancestor, length) == 0 &&
           (path[length] == '\0' || path[length] == '/');
}

/* Storage controller classes the relay admits. The class is decided from the
 * identity the guest kernel itself published (PCI class code, bound driver and,
 * for virtio, the virtio device type), never from the harness that created the
 * device, so physical AHCI/NVMe passthrough and the paravirtual KVM-harness
 * disk go through one admission. Exactly one admitted controller may exist; the
 * block-size, capacity and read-only facts are then read from its namespace. */
#define PCI_CLASS_STORAGE_SCSI 0x0100U
#define PCI_CLASS_STORAGE_OTHER 0x0180U
#define PCI_CLASS_STORAGE_SATA 0x0106U
#define PCI_CLASS_STORAGE_NVM 0x0108U
#define PCI_VENDOR_VIRTIO 0x1af4U
#define VIRTIO_ID_BLOCK 2U

struct controller_identity {
    uint32_t pci_class;        /* 24-bit PCI class code */
    uint32_t pci_vendor;
    char pci_driver[32];       /* driver bound to the PCI function */
    unsigned int virtio_children;
    uint32_t virtio_device;    /* virtio device type of the sole child */
    char virtio_driver[32];    /* driver bound to the sole virtio child */
};

/* Returns the admitted controller driver name, or NULL when the PCI function
 * is not an admitted storage controller class. The returned string is static
 * and is the Linux driver that owns the block namespace. */
static const char *classify_storage_controller(
    const struct controller_identity *identity)
{
    uint32_t class_code = identity->pci_class >> 8;

    if (class_code == PCI_CLASS_STORAGE_SATA &&
        strcmp(identity->pci_driver, "ahci") == 0)
        return "ahci";
    if (class_code == PCI_CLASS_STORAGE_NVM &&
        strcmp(identity->pci_driver, "nvme") == 0)
        return "nvme";
    if ((class_code == PCI_CLASS_STORAGE_SCSI ||
         class_code == PCI_CLASS_STORAGE_OTHER) &&
        identity->pci_vendor == PCI_VENDOR_VIRTIO &&
        strcmp(identity->pci_driver, "virtio-pci") == 0 &&
        identity->virtio_children == 1U &&
        identity->virtio_device == VIRTIO_ID_BLOCK &&
        strcmp(identity->virtio_driver, "virtio_blk") == 0)
        return "virtio_blk";
    return NULL;
}

static int read_bound_driver(const char *device_path, char *driver,
                             size_t capacity)
{
    char link[PATH_MAX];
    char resolved[PATH_MAX];

    if (snprintf(link, sizeof(link), "%s/driver", device_path) >=
        (int)sizeof(link) ||
        realpath(link, resolved) == NULL)
        return -1;
    if (snprintf(driver, capacity, "%s", path_basename(resolved)) >=
        (int)capacity) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

/* Fill the virtio part of the identity from the `virtioN` children of a PCI
 * function. More than one child, or an unreadable one, leaves the identity
 * unclassifiable rather than guessing which child owns the namespace. */
static void read_virtio_children(const char *pci_path,
                                 struct controller_identity *identity)
{
    char pattern[PATH_MAX];
    glob_t matches;
    size_t index;

    identity->virtio_children = 0U;
    if (snprintf(pattern, sizeof(pattern), "%s/virtio*", pci_path) >=
        (int)sizeof(pattern))
        return;
    memset(&matches, 0, sizeof(matches));
    if (glob(pattern, 0, NULL, &matches) != 0)
        return;
    for (index = 0U; index < matches.gl_pathc; index++) {
        char device_path[PATH_MAX];
        uint64_t device_type;

        if (snprintf(device_path, sizeof(device_path), "%s/device",
                     matches.gl_pathv[index]) >= (int)sizeof(device_path) ||
            read_u64_file(device_path, &device_type) != 0 ||
            device_type > UINT32_MAX)
            continue;
        identity->virtio_children++;
        identity->virtio_device = (uint32_t)device_type;
        if (read_bound_driver(matches.gl_pathv[index],
                              identity->virtio_driver,
                              sizeof(identity->virtio_driver)) != 0)
            identity->virtio_driver[0] = '\0';
    }
    globfree(&matches);
}

/* Admitted storage controllers in PCI-path order. Disk N of the signed table
 * is the Nth controller: the harness attaches disks in disk order and the
 * kernel enumerates the bus in that order. The count must equal the signed
 * disk count exactly (a missing or extra controller revokes the relay), and
 * each device's geometry is then checked against its own signed record. */
struct controller_slot {
    char path[PATH_MAX];
    char driver[16];
};

static int find_storage_controllers(struct controller_slot *slots,
                                    unsigned int expected)
{
    glob_t matches;
    size_t index;
    unsigned int found = 0U;
    int result = -1;

    memset(&matches, 0, sizeof(matches));
    if (glob("/sys/bus/pci/devices/*", 0, NULL, &matches) != 0) {
        errno = ENODEV;
        return -1;
    }
    for (index = 0U; index < matches.gl_pathc; index++) {
        char attribute[PATH_MAX];
        char resolved_controller[PATH_MAX];
        struct controller_identity identity;
        uint64_t value;
        const char *admitted;

        memset(&identity, 0, sizeof(identity));
        if (snprintf(attribute, sizeof(attribute), "%s/class",
                     matches.gl_pathv[index]) >= (int)sizeof(attribute) ||
            read_u64_file(attribute, &value) != 0 || value > 0xffffffU)
            continue;
        identity.pci_class = (uint32_t)value;
        if (snprintf(attribute, sizeof(attribute), "%s/vendor",
                     matches.gl_pathv[index]) >= (int)sizeof(attribute) ||
            read_u64_file(attribute, &value) != 0 || value > 0xffffU)
            continue;
        identity.pci_vendor = (uint32_t)value;
        if (read_bound_driver(matches.gl_pathv[index], identity.pci_driver,
                              sizeof(identity.pci_driver)) != 0 ||
            realpath(matches.gl_pathv[index], resolved_controller) == NULL)
            continue;
        if ((identity.pci_class >> 8) == PCI_CLASS_STORAGE_SCSI ||
            (identity.pci_class >> 8) == PCI_CLASS_STORAGE_OTHER)
            read_virtio_children(resolved_controller, &identity);
        admitted = classify_storage_controller(&identity);
        if (admitted == NULL)
            continue;
        if (found >= expected) {
            errno = EEXIST;
            goto out;
        }
        if (snprintf(slots[found].path, sizeof(slots[found].path), "%s",
                     resolved_controller) >= (int)sizeof(slots[found].path) ||
            snprintf(slots[found].driver, sizeof(slots[found].driver), "%s",
                     admitted) >= (int)sizeof(slots[found].driver)) {
            errno = ENAMETOOLONG;
            goto out;
        }
        found++;
    }
    if (found != expected) {
        errno = ENODEV;
        goto out;
    }
    result = 0;
out:
    globfree(&matches);
    return result;
}

static int find_block_name(const char *controller, char *name,
                           size_t name_capacity)
{
    glob_t matches;
    size_t index;
    unsigned int found = 0U;
    int result = -1;

    memset(&matches, 0, sizeof(matches));
    if (glob("/sys/class/block/*", 0, NULL, &matches) != 0) {
        errno = ENODEV;
        return -1;
    }
    for (index = 0U; index < matches.gl_pathc; index++) {
        char device_link[PATH_MAX];
        char partition_path[PATH_MAX];
        char resolved[PATH_MAX];
        char node_path[PATH_MAX];
        struct stat status;
        const char *candidate = path_basename(matches.gl_pathv[index]);

        if (strncmp(candidate, "loop", 4U) == 0 ||
            strncmp(candidate, "ram", 3U) == 0 ||
            strncmp(candidate, "dm-", 3U) == 0)
            continue;
        if (snprintf(partition_path, sizeof(partition_path), "%s/partition",
                     matches.gl_pathv[index]) >=
                (int)sizeof(partition_path) ||
            access(partition_path, F_OK) == 0 ||
            snprintf(device_link, sizeof(device_link), "%s/device",
                     matches.gl_pathv[index]) >= (int)sizeof(device_link) ||
            realpath(device_link, resolved) == NULL ||
            !path_is_descendant(resolved, controller) ||
            snprintf(node_path, sizeof(node_path), "/dev/%s", candidate) >=
                (int)sizeof(node_path) ||
            stat(node_path, &status) != 0 || !S_ISBLK(status.st_mode))
            continue;
        found++;
        if (found != 1U) {
            errno = EEXIST;
            goto out;
        }
        if (snprintf(name, name_capacity, "%s", candidate) >=
            (int)name_capacity) {
            errno = ENAMETOOLONG;
            goto out;
        }
    }
    if (found != 1U) {
        errno = ENODEV;
        goto out;
    }
    result = 0;
out:
    globfree(&matches);
    return result;
}

static int queue_feature_bytes(const char *name, const char *feature,
                               uint64_t *bytes)
{
    char path[PATH_MAX];

    if (snprintf(path, sizeof(path), "/sys/class/block/%s/queue/%s", name,
                 feature) >= (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return read_u64_file(path, bytes);
}

static int controller_pci_id(const char *controller, const char *attribute,
                             char value[5])
{
    char path[PATH_MAX];
    char text[16];
    size_t index;

    if (snprintf(path, sizeof(path), "%s/%s", controller, attribute) >=
        (int)sizeof(path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (read_text_file(path, text, sizeof(text)) != 0 ||
        strlen(text) != 6U || text[0] != '0' || text[1] != 'x') {
        errno = EPROTO;
        return -1;
    }
    for (index = 0U; index < 4U; index++) {
        char byte = text[index + 2U];
        if (!((byte >= '0' && byte <= '9') ||
              (byte >= 'a' && byte <= 'f'))) {
            errno = EPROTO;
            return -1;
        }
        value[index] = byte;
    }
    value[4] = '\0';
    return 0;
}

static int open_block_device(struct block_device *device,
                             const struct disk_geometry *header,
                             const struct controller_slot *slot,
                             uint32_t disk)
{
    const char *controller = slot->path;
    char node[PATH_MAX];
    uint64_t capacity_bytes;
    uint64_t discard_bytes = 0U;
    uint64_t zero_bytes = 0U;
    int logical;
    int physical;
    int read_only;
    const bool header_read_only =
        (header->flags & DVM_BLOCK_FLAG_READ_ONLY) != 0U;

    memset(device, 0, sizeof(*device));
    device->fd = -1;
    if (snprintf(device->controller_driver, sizeof(device->controller_driver),
                 "%s", slot->driver) >= (int)sizeof(device->controller_driver)) {
        errno = ENAMETOOLONG;
        relay_log("rustos-dvm-block: block-device rejected stage=controller disk=%u errno=%d\n",
                  disk, errno);
        return -1;
    }
    if (snprintf(device->controller_bdf, sizeof(device->controller_bdf), "%s",
                 path_basename(controller)) >=
        (int)sizeof(device->controller_bdf)) {
        errno = ENAMETOOLONG;
        relay_log("rustos-dvm-block: block-device rejected stage=controller-bdf errno=%d\n",
                  errno);
        return -1;
    }
    if (controller_pci_id(controller, "vendor", device->pci_vendor) != 0 ||
        controller_pci_id(controller, "device", device->pci_device) != 0) {
        relay_log("rustos-dvm-block: block-device rejected stage=controller-id errno=%d\n",
                  errno);
        return -1;
    }
    if (find_block_name(controller, device->name, sizeof(device->name)) != 0) {
        relay_log("rustos-dvm-block: block-device rejected stage=namespace errno=%d\n",
                  errno);
        return -1;
    }
    if (snprintf(node, sizeof(node), "/dev/%s", device->name) >=
        (int)sizeof(node)) {
        errno = ENAMETOOLONG;
        relay_log("rustos-dvm-block: block-device rejected stage=node-path errno=%d\n",
                  errno);
        return -1;
    }

    /* The signed header decides the access mode before the device is touched:
     * a read-only transport never holds a writable descriptor, so no request
     * handling bug can write to media the L0 declared immutable, and a
     * writable transport requires a writable descriptor. The kernel then has
     * to agree through BLKROGET below (QEMU `readonly=on` surfaces as the
     * virtio-blk/NVMe/SCSI read-only bit, which sets the disk read-only). */
    device->fd = open(node, (header_read_only ? O_RDONLY : O_RDWR) | O_CLOEXEC);
    if (device->fd < 0 ||
        ioctl(device->fd, BLKGETSIZE64, &capacity_bytes) != 0 ||
        ioctl(device->fd, BLKSSZGET, &logical) != 0 ||
        ioctl(device->fd, BLKPBSZGET, &physical) != 0 ||
        ioctl(device->fd, BLKROGET, &read_only) != 0 ||
        capacity_bytes == 0U || capacity_bytes % 512U != 0U ||
        logical <= 0 || physical <= 0) {
        int saved_errno = errno;

        if (device->fd >= 0)
            close(device->fd);
        device->fd = -1;
        relay_log("rustos-dvm-block: block-device rejected stage=namespace-query device=%s errno=%d\n",
                  device->name, saved_errno);
        errno = saved_errno;
        return -1;
    }
    device->read_only = read_only != 0;
    device->capacity_sectors = capacity_bytes / 512U;
    device->logical_block_size = (uint32_t)logical;
    device->physical_block_size = (uint32_t)physical;

    if (device->capacity_sectors != header->capacity_sectors ||
        device->logical_block_size != header->logical_block_size ||
        device->physical_block_size != header->physical_block_size ||
        device->read_only != header_read_only ||
        ((header->features & DVM_BLOCK_FEATURE_DISCARD) != 0U &&
         (queue_feature_bytes(device->name, "discard_max_bytes",
                              &discard_bytes) != 0 ||
          discard_bytes == 0U)) ||
        ((header->features & DVM_BLOCK_FEATURE_WRITE_ZEROES) != 0U &&
         (queue_feature_bytes(device->name, "write_zeroes_max_bytes",
                              &zero_bytes) != 0 ||
          zero_bytes == 0U))) {
        /* The signed L0 header is the contract; the device the guest kernel
         * discovered is the evidence. Name both sides so a harness/QEMU
         * geometry or read-only disagreement is diagnosable from the log. */
        relay_log("rustos-dvm-block: block-device rejected stage=geometry disk=%u device=%s"
                  " sectors=%" PRIu64 "/%" PRIu64
                  " logical=%u/%u physical=%u/%u read_only=%d/%d"
                  " (device/header)\n",
                  disk, device->name, device->capacity_sectors,
                  header->capacity_sectors, device->logical_block_size,
                  header->logical_block_size, device->physical_block_size,
                  header->physical_block_size, device->read_only ? 1 : 0,
                  header_read_only ? 1 : 0);
        close(device->fd);
        device->fd = -1;
        errno = EPROTO;
        return -1;
    }
    if (ioctl(device->fd, BLKRASET,
              (unsigned long)(BLOCK_READAHEAD_BYTES / 512U)) != 0)
        relay_log("rustos-dvm-block: readahead window unchanged errno=%d\n",
                  errno);
    return 0;
}

static void close_block_device(struct block_device *device)
{
    if (device->fd >= 0)
        close(device->fd);
    memset(device, 0, sizeof(*device));
    device->fd = -1;
}

static int open_all_block_devices(struct relay_state *state)
{
    struct controller_slot slots[DVM_BLOCK_MAX_DISKS];
    const unsigned int count = state->header.extra_disks + 1U;
    unsigned int disk;

    memset(slots, 0, sizeof(slots));
    if (find_storage_controllers(slots, count) != 0) {
        relay_log("rustos-dvm-block: block-device rejected stage=controller disks=%u errno=%d\n",
                  count, errno);
        return -1;
    }
    for (disk = 0U; disk < count; disk++) {
        struct disk_geometry geometry =
            disk_geometry_of(&state->header, disk);

        if (open_block_device(&state->devices[disk], &geometry, &slots[disk],
                              disk) != 0)
            return -1;
    }
    return 0;
}

static int decode_request(const volatile uint8_t *record,
                          struct block_request *request)
{
    if (!bytes_are_zero(record + 52U, 12U)) {
        errno = EPROTO;
        return -1;
    }
    request->generation = read_le64(record);
    request->request_id = read_le64(record + 8U);
    request->operation_id = read_le64(record + 16U);
    request->operation = read_le32(record + 24U);
    request->flags = read_le32(record + 28U);
    request->data_slot = read_le32(record + 32U);
    request->disk = read_le32(record + 36U);
    request->sector = read_le64(record + 40U);
    request->data_len = read_le32(record + 48U);
    return 0;
}

static bool valid_data_range(const struct block_header *header,
                             const struct disk_geometry *disk,
                             const struct block_request *request)
{
    uint64_t sectors;

    if (request->data_len == 0U ||
        request->data_len > header->data_slot_bytes ||
        request->data_len % disk->logical_block_size != 0U ||
        request->data_slot >= header->queue_depth ||
        request->sector % (disk->logical_block_size / 512U) != 0U)
        return false;
    sectors = request->data_len / 512U;
    return request->sector <= disk->capacity_sectors &&
           sectors <= disk->capacity_sectors - request->sector;
}

static bool valid_request(const struct relay_state *state,
                          const struct block_request *request,
                          uint64_t sequence)
{
    struct disk_geometry disk;
    bool range_valid;

    if (request->disk > state->header.extra_disks)
        return false;
    disk = disk_geometry_of(&state->header, request->disk);
    range_valid = valid_data_range(&state->header, &disk, request);
    if (request->generation != state->header.generation ||
        request->request_id == 0U ||
        request->request_id != state->last_request_id + 1U ||
        request->flags & ~DVM_BLOCK_REQUEST_KNOWN_FLAGS ||
        request->data_slot !=
            (uint32_t)(sequence % DVM_BLOCK_QUEUE_DEPTH))
        return false;

    switch (request->operation) {
    case DVM_BLOCK_OP_READ:
        return request->operation_id == 0U && request->flags == 0U &&
               range_valid;
    case DVM_BLOCK_OP_WRITE:
        return (disk.flags & DVM_BLOCK_FLAG_READ_ONLY) == 0U && request->operation_id != 0U &&
               request->operation_id == state->last_operation_id + 1U &&
               (request->flags & DVM_BLOCK_REQUEST_FLAG_UNMAP) == 0U &&
               ((request->flags & DVM_BLOCK_REQUEST_FLAG_FUA) == 0U ||
                (disk.features & DVM_BLOCK_FEATURE_FUA) != 0U) &&
               range_valid;
    case DVM_BLOCK_OP_FLUSH:
        return request->operation_id != 0U &&
               request->operation_id == state->last_operation_id + 1U &&
               request->flags == 0U && request->sector == 0U &&
               request->data_len == 0U &&
               (disk.features & DVM_BLOCK_FEATURE_FLUSH) != 0U;
    case DVM_BLOCK_OP_DISCARD:
        return (disk.flags & DVM_BLOCK_FLAG_READ_ONLY) == 0U && request->operation_id != 0U &&
               request->operation_id == state->last_operation_id + 1U &&
               request->flags == 0U &&
               (disk.features & DVM_BLOCK_FEATURE_DISCARD) != 0U &&
               range_valid;
    case DVM_BLOCK_OP_WRITE_ZEROES:
        return (disk.flags & DVM_BLOCK_FLAG_READ_ONLY) == 0U && request->operation_id != 0U &&
               request->operation_id == state->last_operation_id + 1U &&
               (request->flags & DVM_BLOCK_REQUEST_FLAG_FUA) == 0U &&
               (disk.features &
                DVM_BLOCK_FEATURE_WRITE_ZEROES) != 0U &&
               range_valid;
    default:
        return false;
    }
}

static int checked_offset(const struct block_request *request, off_t *offset)
{
    uint64_t bytes;

    if (request->sector > UINT64_MAX / 512U) {
        errno = EOVERFLOW;
        return -1;
    }
    bytes = request->sector * 512U;
    if (bytes > (uint64_t)INT64_MAX ||
        request->data_len > (uint64_t)INT64_MAX - bytes) {
        errno = EOVERFLOW;
        return -1;
    }
    *offset = (off_t)bytes;
    return 0;
}

static int pread_full(int fd, volatile uint8_t *buffer, size_t bytes,
                      off_t offset)
{
    size_t done = 0U;

    while (done < bytes) {
        ssize_t count =
            pread(fd, (void *)(buffer + done), bytes - done,
                  offset + (off_t)done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (count == 0)
                errno = EIO;
            return -1;
        }
        done += (size_t)count;
    }
    return 0;
}

static int pwrite_full(int fd, const volatile uint8_t *buffer, size_t bytes,
                       off_t offset)
{
    size_t done = 0U;

    while (done < bytes) {
        ssize_t count =
            pwrite(fd, (const void *)(buffer + done), bytes - done,
                   offset + (off_t)done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (count == 0)
                errno = EIO;
            return -1;
        }
        done += (size_t)count;
    }
    return 0;
}

/* Historical name retained because source-conformance and concurrency-triangle
 * anchors match `wc_store_fence();`. BAR2 is mapped WB on both sides now, so a
 * C11 release fence orders prior slot/record stores before cursor publication
 * without paying an x86 sfence. */
static inline void wc_store_fence(void)
{
    atomic_thread_fence(memory_order_release);
}

static inline void wc_full_fence(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __asm__ __volatile__("mfence" ::: "memory");
#else
    atomic_thread_fence(memory_order_seq_cst);
#endif
}

static inline void block_cpu_relax(void)
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#endif
}

static inline void store_suppress_word(volatile uint8_t *base, size_t offset,
                                       uint32_t value)
{
    volatile uint32_t *word = (volatile uint32_t *)(void *)(base + offset);

    __atomic_store_n(word, value, __ATOMIC_RELEASE);
}

static int notify_completion_if_needed(const struct transport *transport)
{
    const volatile uint32_t *suppressed =
        (const volatile uint32_t *)(const void *)(transport->base +
                                                  CMP_DOORBELL_SUPPRESSED_OFFSET);

    /* ORDERING: completion record and Release cursor are already published;
     * mfence orders that store ahead of the suppression load against RustOS's
     * store(0, Release) + SeqCst + recheck in arm_cmp_sleep(). */
    wc_full_fence();
    if (__atomic_load_n(suppressed, __ATOMIC_ACQUIRE) == 1U)
        return 0;
    return notify_host(transport);
}

/* BAR2 is mapped WB on both sides and block devices are opened buffered
 * (O_RDONLY/O_RDWR without O_DIRECT), so pread/pwrite transfer directly
 * against the 64-KiB-aligned aperture data slot without bounce copies. */

static int execute_request(struct relay_state *state,
                           const struct block_request *request,
                           struct block_completion *completion)
{
    volatile uint8_t *slot =
        state->transport.base + DVM_BLOCK_DATA_OFFSET +
        (uint64_t)request->data_slot * DVM_BLOCK_DATA_SLOT_BYTES;
    const struct disk_geometry disk =
        disk_geometry_of(&state->header, request->disk);
    const int fd = state->devices[request->disk].fd;
    uint64_t range[2];
    off_t offset = 0;
    int result = 0;

    memset(completion, 0, sizeof(*completion));
    completion->generation = request->generation;
    completion->request_id = request->request_id;
    completion->operation_id = request->operation_id;
    completion->data_slot = request->data_slot;
    completion->status = DVM_BLOCK_STATUS_SUCCESS;

    if (request->operation != DVM_BLOCK_OP_FLUSH &&
        checked_offset(request, &offset) != 0)
        result = -1;
    if (result == 0) {
        switch (request->operation) {
        case DVM_BLOCK_OP_READ:
            if (request->data_len > DVM_BLOCK_DATA_SLOT_BYTES) {
                errno = EINVAL;
                result = -1;
            } else {
                result = pread_full(fd, (uint8_t *)slot,
                                    request->data_len, offset);
                if (result == 0)
                    wc_store_fence();
            }
            break;
        case DVM_BLOCK_OP_WRITE:
            if (request->data_len > DVM_BLOCK_DATA_SLOT_BYTES) {
                errno = EINVAL;
                result = -1;
            } else {
                result = pwrite_full(fd, (const uint8_t *)slot,
                                     request->data_len, offset);
            }
            if (result == 0 &&
                ((request->flags & DVM_BLOCK_REQUEST_FLAG_FUA) != 0U ||
                 (disk.features &
                  DVM_BLOCK_FEATURE_WRITEBACK) == 0U))
                result = fdatasync(fd);
            break;
        case DVM_BLOCK_OP_FLUSH:
            result = fdatasync(fd);
            break;
        case DVM_BLOCK_OP_DISCARD:
            range[0] = (uint64_t)offset;
            range[1] = request->data_len;
            result = ioctl(fd, BLKDISCARD, &range);
            break;
        case DVM_BLOCK_OP_WRITE_ZEROES:
            range[0] = (uint64_t)offset;
            range[1] = request->data_len;
            result = ioctl(fd, BLKZEROOUT, &range);
            break;
        default:
            errno = EOPNOTSUPP;
            result = -1;
            break;
        }
    }

    if (result != 0) {
        completion->status =
            errno == EOPNOTSUPP || errno == ENOTTY
                ? DVM_BLOCK_STATUS_UNSUPPORTED
                : DVM_BLOCK_STATUS_IO_ERROR;
        completion->completed_bytes = 0U;
        completion->durable_through_operation_id = 0U;
        return 0;
    }

    if (request->operation == DVM_BLOCK_OP_READ ||
        request->operation == DVM_BLOCK_OP_WRITE)
        completion->completed_bytes = request->data_len;
    if (request->operation == DVM_BLOCK_OP_FLUSH ||
        (request->operation == DVM_BLOCK_OP_WRITE &&
         ((request->flags & DVM_BLOCK_REQUEST_FLAG_FUA) != 0U ||
          (disk.features & DVM_BLOCK_FEATURE_WRITEBACK) == 0U))) {
        state->durable_through[request->disk] = request->operation_id;
        completion->durable_through_operation_id = request->operation_id;
    } else if (request->operation != DVM_BLOCK_OP_READ) {
        completion->durable_through_operation_id = state->durable_through[request->disk];
    }
    return 0;
}

static void encode_completion(uint8_t *record,
                              const struct block_completion *completion)
{
    memset(record, 0, DVM_BLOCK_RECORD_BYTES);
    write_le64(record, completion->generation);
    write_le64(record + 8U, completion->request_id);
    write_le64(record + 16U, completion->operation_id);
    write_le32(record + 24U, completion->status);
    write_le32(record + 28U, completion->data_slot);
    write_le32(record + 32U, completion->completed_bytes);
    write_le64(record + 40U,
               completion->durable_through_operation_id);
}

static void write_record(volatile uint8_t *destination,
                         const uint8_t *source)
{
    size_t index;

    for (index = 0U; index < DVM_BLOCK_RECORD_BYTES; index++)
        destination[index] = source[index];
}

static int verify_live_header(struct relay_state *state)
{
    struct block_header current;

    if (read_header(state->transport.base, state->transport.bytes,
                    &current) != 0 ||
        !same_immutable_header(&state->header, &current) ||
        (current.flags &
         (DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY)) !=
            (DVM_BLOCK_FLAG_RUSTOS_READY |
             DVM_BLOCK_FLAG_DVM_READY)) {
        errno = EPROTO;
        return -1;
    }
    return 0;
}

static int watchdog_event_batch_send(int fd,
                                     const struct watchdog_event *events,
                                     size_t event_count)
{
    size_t offset = 0U;

    if (event_count == 0U)
        return 0;
    while (offset < event_count) {
        size_t chunk = event_count - offset;
        size_t bytes;
        ssize_t count;

        if (chunk > WATCHDOG_BATCH_MAX)
            chunk = WATCHDOG_BATCH_MAX;
        bytes = chunk * sizeof(*events);
        do {
            count = send(fd, events + offset, bytes, MSG_NOSIGNAL);
        } while (count < 0 && errno == EINTR);
        if (count != (ssize_t)bytes) {
            if (count >= 0)
                errno = EIO;
            return -1;
        }
        offset += chunk;
    }
    return 0;
}

static int watchdog_event_send(int fd, const struct watchdog_event *event)
{
    return watchdog_event_batch_send(fd, event, 1U);
}

/* Only the supervisor publishes cursors.  A stopped worker cannot hold up
 * timeout or publish after the supervisor transitions to quarantine. */
static int publish_watchdog_completion(struct relay_state *state,
                                       const struct watchdog_event *event)
{
    volatile uint8_t *record;
    if (atomic_load_explicit(state->quarantined, memory_order_acquire)) {
        errno = EIO;
        return -1;
    }
    if ((event->flags & WATCHDOG_FLAG_REQ_PRECONSUMED) == 0U &&
        load_cursor(state->transport.base, REQUEST_CONSUMER_OFFSET, __ATOMIC_ACQUIRE) != event->request_consumer) {
        errno = EPROTO;
        return -1;
    }
    if (load_cursor(state->transport.base, COMPLETION_PRODUCER_OFFSET, __ATOMIC_ACQUIRE) != event->completion_producer) {
        errno = EPROTO;
        return -1;
    }
    record = state->transport.base + DVM_BLOCK_COMPLETION_RING_OFFSET +
             (event->completion_producer % DVM_BLOCK_QUEUE_DEPTH) * DVM_BLOCK_RECORD_BYTES;
    write_record(record, event->completion);
    wc_store_fence();
    if ((event->flags & WATCHDOG_FLAG_REQ_PRECONSUMED) == 0U) {
        store_cursor(state->transport.base, REQUEST_CONSUMER_OFFSET, event->request_consumer + 1U, __ATOMIC_RELEASE);
    }
    store_cursor(state->transport.base, COMPLETION_PRODUCER_OFFSET, event->completion_producer + 1U, __ATOMIC_RELEASE);
    return 0;
}

/* Forward declarations for helpers shared by the io_uring and pthread paths. */
static uint64_t monotonic_ns(void);
static void account_read(struct relay_state *state, uint32_t bytes,
                         uint64_t elapsed_ns);

/* -------------------------------------------------------------------------
 * Raw Linux io_uring read backend (no external liburing dependency).
 * Coalesces adjacent contiguous reads into larger fixed-buffer SQEs and
 * batches watchdog begin/completion events. Falls back cleanly to the
 * 4-worker pthread pool if io_uring_setup fails (ENOSYS/EPERM/EINVAL).
 * ------------------------------------------------------------------------- */
#define DVM_BLOCK_URING_DEPTH DVM_BLOCK_QUEUE_DEPTH
#define DVM_BLOCK_URING_MAX_COALESCE_BYTES (512U * 1024U)
#define DVM_BLOCK_URING_ARENA_BYTES \
    ((size_t)DVM_BLOCK_QUEUE_DEPTH * (size_t)DVM_BLOCK_DATA_SLOT_BYTES)

static bool uring_alloc_slots(uint64_t *used_mask, uint32_t count,
                              uint32_t *start_out)
{
    uint64_t run_mask;
    uint32_t start;

    if (count == 0U || count > DVM_BLOCK_QUEUE_DEPTH)
        return false;
    run_mask = (count == 64U) ? UINT64_MAX : ((UINT64_C(1) << count) - 1U);
    for (start = 0U; start + count <= DVM_BLOCK_QUEUE_DEPTH; start++) {
        uint64_t mask = run_mask << start;
        if ((*used_mask & mask) == 0U) {
            *used_mask |= mask;
            *start_out = start;
            return true;
        }
    }
    return false;
}

static void uring_free_slots(uint64_t *used_mask, uint32_t start,
                             uint32_t count)
{
    uint64_t run_mask;

    if (count == 0U || start + count > DVM_BLOCK_QUEUE_DEPTH)
        return;
    run_mask = (count == 64U) ? UINT64_MAX : ((UINT64_C(1) << count) - 1U);
    *used_mask &= ~(run_mask << start);
}

#if defined(__linux__) && defined(SYS_io_uring_setup) && \
    defined(SYS_io_uring_enter) && defined(SYS_io_uring_register)
#define DVM_BLOCK_HAVE_IO_URING 1

struct read_uring_op {
    bool active;
    uint32_t req_count;
    struct block_request reqs[DVM_BLOCK_QUEUE_DEPTH];
    uint64_t started_ns[DVM_BLOCK_QUEUE_DEPTH];
    uint64_t offset;
    uint64_t total_bytes;
    uint64_t bytes_done;
    uint32_t disk;
    int fd;
    uint32_t slot_start;
    uint32_t slot_count;
    uint8_t *buf;
};

struct read_uring {
    int fd;
    bool ready;
    bool failed;
    bool fixed_buffers;
    bool fixed_files;
    int registered_fds[DVM_BLOCK_MAX_DISKS];
    uint32_t registered_fd_count;
    void *sq_ptr;
    size_t sq_bytes;
    void *cq_ptr;
    size_t cq_bytes;
    struct io_uring_sqe *sqes;
    size_t sqe_bytes;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint32_t local_sq_tail;
    uint8_t *arena;
    uint64_t used_mask;
    struct read_uring_op ops[DVM_BLOCK_URING_DEPTH];
    uint32_t in_flight_ops;
    uint32_t in_flight_reqs;
    uint32_t pending_submit;
};

static struct read_uring g_read_uring = {.fd = -1};

static void read_uring_destroy(struct read_uring *ring)
{
    if (ring->sqes != NULL && ring->sqes != MAP_FAILED)
        (void)munmap(ring->sqes, ring->sqe_bytes);
    if (ring->cq_ptr != NULL && ring->cq_ptr != MAP_FAILED &&
        ring->cq_ptr != ring->sq_ptr)
        (void)munmap(ring->cq_ptr, ring->cq_bytes);
    if (ring->sq_ptr != NULL && ring->sq_ptr != MAP_FAILED)
        (void)munmap(ring->sq_ptr, ring->sq_bytes);
    if (ring->fd >= 0)
        close(ring->fd);
    free(ring->arena);
    memset(ring, 0, sizeof(*ring));
    ring->fd = -1;
}

static int read_uring_setup_fd(struct io_uring_params *params)
{
    int fd;

    memset(params, 0, sizeof(*params));
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_COOP_TASKRUN)
    params->flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_COOP_TASKRUN;
    fd = (int)syscall(SYS_io_uring_setup, DVM_BLOCK_URING_DEPTH, params);
    if (fd >= 0 || errno != EINVAL)
        return fd;
    memset(params, 0, sizeof(*params));
#endif
    return (int)syscall(SYS_io_uring_setup, DVM_BLOCK_URING_DEPTH, params);
}

static bool read_uring_ensure(struct read_uring *ring,
                              const struct relay_state *state)
{
    struct io_uring_params params;
    struct iovec iov;
    uint32_t disk_count;
    int setup_errno = 0;

    if (ring->ready)
        return true;
    if (ring->failed)
        return false;
    memset(ring, 0, sizeof(*ring));
    ring->fd = -1;
    ring->fd = read_uring_setup_fd(&params);
    if (ring->fd < 0) {
        setup_errno = errno;
        relay_log("rustos-dvm-block: io_uring unavailable errno=%d fallback=pthread-pool\n",
                  setup_errno);
        ring->failed = true;
        return false;
    }
    if (params.sq_entries < DVM_BLOCK_URING_DEPTH ||
        params.cq_entries < DVM_BLOCK_URING_DEPTH) {
        relay_log("rustos-dvm-block: io_uring queue too small sq=%u cq=%u fallback=pthread-pool\n",
                  params.sq_entries, params.cq_entries);
        read_uring_destroy(ring);
        ring->failed = true;
        return false;
    }
    ring->sq_entries = params.sq_entries;
    ring->cq_entries = params.cq_entries;
    ring->sq_bytes = params.sq_off.array +
                     (size_t)params.sq_entries * sizeof(uint32_t);
    ring->cq_bytes = params.cq_off.cqes +
                     (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        if (ring->cq_bytes > ring->sq_bytes)
            ring->sq_bytes = ring->cq_bytes;
        ring->cq_bytes = ring->sq_bytes;
    }
    ring->sq_ptr = mmap(NULL, ring->sq_bytes, PROT_READ | PROT_WRITE,
                        MAP_SHARED | MAP_POPULATE, ring->fd,
                        IORING_OFF_SQ_RING);
    if (ring->sq_ptr == MAP_FAILED) {
        ring->sq_ptr = NULL;
        setup_errno = errno;
        read_uring_destroy(ring);
        relay_log("rustos-dvm-block: io_uring sq mmap failed errno=%d fallback=pthread-pool\n",
                  setup_errno);
        ring->failed = true;
        return false;
    }
    if (params.features & IORING_FEAT_SINGLE_MMAP) {
        ring->cq_ptr = ring->sq_ptr;
    } else {
        ring->cq_ptr = mmap(NULL, ring->cq_bytes, PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_POPULATE, ring->fd,
                            IORING_OFF_CQ_RING);
        if (ring->cq_ptr == MAP_FAILED) {
            ring->cq_ptr = NULL;
            setup_errno = errno;
            read_uring_destroy(ring);
            relay_log("rustos-dvm-block: io_uring cq mmap failed errno=%d fallback=pthread-pool\n",
                      setup_errno);
            ring->failed = true;
            return false;
        }
    }
    ring->sqe_bytes = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);
    ring->sqes = mmap(NULL, ring->sqe_bytes, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_POPULATE, ring->fd, IORING_OFF_SQES);
    if (ring->sqes == MAP_FAILED) {
        ring->sqes = NULL;
        setup_errno = errno;
        read_uring_destroy(ring);
        relay_log("rustos-dvm-block: io_uring sqe mmap failed errno=%d fallback=pthread-pool\n",
                  setup_errno);
        ring->failed = true;
        return false;
    }
    ring->sq_head = (uint32_t *)((uint8_t *)ring->sq_ptr + params.sq_off.head);
    ring->sq_tail = (uint32_t *)((uint8_t *)ring->sq_ptr + params.sq_off.tail);
    ring->sq_mask = (uint32_t *)((uint8_t *)ring->sq_ptr + params.sq_off.ring_mask);
    ring->sq_array = (uint32_t *)((uint8_t *)ring->sq_ptr + params.sq_off.array);
    ring->cq_head = (uint32_t *)((uint8_t *)ring->cq_ptr + params.cq_off.head);
    ring->cq_tail = (uint32_t *)((uint8_t *)ring->cq_ptr + params.cq_off.tail);
    ring->cq_mask = (uint32_t *)((uint8_t *)ring->cq_ptr + params.cq_off.ring_mask);
    ring->cqes = (struct io_uring_cqe *)((uint8_t *)ring->cq_ptr + params.cq_off.cqes);
    ring->local_sq_tail = __atomic_load_n(ring->sq_tail, __ATOMIC_RELAXED);

    if (posix_memalign((void **)&ring->arena, 4096U,
                       DVM_BLOCK_URING_ARENA_BYTES) != 0) {
        setup_errno = errno;
        ring->arena = NULL;
        read_uring_destroy(ring);
        relay_log("rustos-dvm-block: io_uring arena alloc failed errno=%d fallback=pthread-pool\n",
                  setup_errno);
        ring->failed = true;
        return false;
    }
    iov.iov_base = ring->arena;
    iov.iov_len = DVM_BLOCK_URING_ARENA_BYTES;
    if (syscall(SYS_io_uring_register, ring->fd, IORING_REGISTER_BUFFERS,
                &iov, 1U) == 0) {
        ring->fixed_buffers = true;
    }
    disk_count = state->header.extra_disks + 1U;
    if (disk_count > DVM_BLOCK_MAX_DISKS)
        disk_count = DVM_BLOCK_MAX_DISKS;
    for (uint32_t i = 0U; i < disk_count; i++)
        ring->registered_fds[i] = state->devices[i].fd;
    if (disk_count > 0U &&
        syscall(SYS_io_uring_register, ring->fd, IORING_REGISTER_FILES,
                ring->registered_fds, disk_count) == 0) {
        ring->fixed_files = true;
        ring->registered_fd_count = disk_count;
    }
    ring->ready = true;
    relay_log("rustos-dvm-block: io_uring enabled depth=%u fixed_buffers=%d fixed_files=%d\n",
              ring->sq_entries, ring->fixed_buffers ? 1 : 0,
              ring->fixed_files ? 1 : 0);
    return true;
}

static int read_uring_alloc_op(const struct read_uring *ring)
{
    for (uint32_t i = 0U; i < DVM_BLOCK_URING_DEPTH; i++) {
        if (!ring->ops[i].active)
            return (int)i;
    }
    return -1;
}

static void read_uring_queue_sqe(struct read_uring *ring, uint32_t op_idx)
{
    struct read_uring_op *op = &ring->ops[op_idx];
    uint32_t sq_idx = ring->local_sq_tail & (*ring->sq_mask);
    struct io_uring_sqe *sqe = &ring->sqes[sq_idx];

    memset(sqe, 0, sizeof(*sqe));
    if (ring->fixed_buffers) {
        sqe->opcode = IORING_OP_READ_FIXED;
        sqe->buf_index = 0U;
    } else {
        sqe->opcode = IORING_OP_READ;
    }
    if (ring->fixed_files && op->disk < ring->registered_fd_count &&
        ring->registered_fds[op->disk] == op->fd) {
        sqe->flags = IOSQE_FIXED_FILE;
        sqe->fd = (int32_t)op->disk;
    } else {
        sqe->fd = (int32_t)op->fd;
    }
    sqe->off = (__u64)(op->offset + op->bytes_done);
    sqe->addr = (__u64)(uintptr_t)(op->buf + op->bytes_done);
    sqe->len = (uint32_t)(op->total_bytes - op->bytes_done);
    sqe->user_data = (uint64_t)op_idx;
    ring->sq_array[sq_idx] = sq_idx;
    ring->local_sq_tail++;
    ring->pending_submit++;
}

static int read_uring_enter(struct read_uring *ring, uint32_t min_complete)
{
    if (ring->pending_submit > 0U) {
        __atomic_store_n(ring->sq_tail, ring->local_sq_tail, __ATOMIC_RELEASE);
    }
    while (ring->pending_submit > 0U) {
        uint32_t flags = (min_complete > 0U) ? IORING_ENTER_GETEVENTS : 0U;
        long ret = syscall(SYS_io_uring_enter, ring->fd, ring->pending_submit,
                           min_complete, flags, NULL, (size_t)0);
        if (ret < 0) {
            if (errno == EINTR) {
                uint32_t head = __atomic_load_n(ring->sq_head, __ATOMIC_ACQUIRE);
                ring->pending_submit = ring->local_sq_tail - head;
                continue;
            }
            return -1;
        }
        if ((uint32_t)ret >= ring->pending_submit)
            ring->pending_submit = 0U;
        else
            ring->pending_submit -= (uint32_t)ret;
        if (min_complete > 0U && ring->pending_submit == 0U)
            return 0;
    }
    if (min_complete > 0U) {
        for (;;) {
            uint32_t cq_tail = __atomic_load_n(ring->cq_tail, __ATOMIC_ACQUIRE);
            if (cq_tail != *ring->cq_head)
                return 0;
            long ret = syscall(SYS_io_uring_enter, ring->fd, 0U, min_complete,
                               IORING_ENTER_GETEVENTS, NULL, (size_t)0);
            if (ret < 0 && errno == EINTR)
                continue;
            return ret < 0 ? -1 : 0;
        }
    }
    return 0;
}

static void read_uring_finish_op_error_isolated(struct relay_state *state,
                                                const struct read_uring_op *op,
                                                struct watchdog_event *events,
                                                size_t *event_count,
                                                uint64_t *completion_producer)
{
    uint64_t pos = 0U;

    for (uint32_t i = 0U; i < op->req_count; i++) {
        const struct block_request *req = &op->reqs[i];
        struct block_completion completion;
        struct watchdog_event *ev = &events[*event_count];
        volatile uint8_t *slot =
            state->transport.base + DVM_BLOCK_DATA_OFFSET +
            (uint64_t)req->data_slot * DVM_BLOCK_DATA_SLOT_BYTES;
        int rc = -1;

        memset(&completion, 0, sizeof(completion));
        completion.generation = req->generation;
        completion.request_id = req->request_id;
        completion.operation_id = 0U;
        completion.data_slot = req->data_slot;
        if (op->req_count > 1U) {
            rc = pread_full(op->fd, op->buf + pos, req->data_len,
                            (off_t)(op->offset + pos));
        }
        if (rc == 0) {
            memcpy((void *)slot, op->buf + pos, req->data_len);
            completion.status = DVM_BLOCK_STATUS_SUCCESS;
            completion.completed_bytes = req->data_len;
        } else {
            completion.status = DVM_BLOCK_STATUS_IO_ERROR;
            completion.completed_bytes = 0U;
        }
        account_read(state, req->data_len, monotonic_ns() - op->started_ns[i]);
        memset(ev, 0, sizeof(*ev));
        ev->request_id = req->request_id;
        ev->operation = DVM_BLOCK_OP_READ;
        ev->begin = 2U;
        ev->flags = WATCHDOG_FLAG_REQ_PRECONSUMED;
        ev->completion_producer = (*completion_producer)++;
        encode_completion(ev->completion, &completion);
        (*event_count)++;
        pos += req->data_len;
    }
}

static int read_uring_flush_comp_batch(struct relay_state *state,
                                       struct watchdog_event *events,
                                       size_t event_count,
                                       bool ack_final)
{
    uint8_t ack;

    if (event_count == 0U)
        return 0;
    wc_store_fence();
    if (atomic_load_explicit(state->quarantined, memory_order_acquire)) {
        errno = EIO;
        return -1;
    }
    if (ack_final)
        events[event_count - 1U].begin = 0U;
    if (watchdog_event_batch_send(state->watchdog_fd, events,
                                  event_count) != 0) {
        errno = EIO;
        return -1;
    }
    if (ack_final && (read(state->watchdog_fd, &ack, 1) != 1 || ack != 1U)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int read_uring_reap(struct relay_state *state,
                           struct read_uring *ring,
                           uint64_t *completion_producer,
                           bool ack_if_idle)
{
    struct watchdog_event comp_batch[DVM_BLOCK_QUEUE_DEPTH];
    size_t comp_count = 0U;
    uint32_t cq_head = *ring->cq_head;
    uint32_t cq_tail = __atomic_load_n(ring->cq_tail, __ATOMIC_ACQUIRE);

    while (cq_head != cq_tail) {
        struct io_uring_cqe *cqe = &ring->cqes[cq_head & (*ring->cq_mask)];
        uint32_t op_idx = (uint32_t)cqe->user_data;
        int32_t res = cqe->res;
        struct read_uring_op *op;
        uint64_t remaining;

        cq_head++;
        if (op_idx >= DVM_BLOCK_URING_DEPTH || !ring->ops[op_idx].active) {
            errno = EPROTO;
            __atomic_store_n(ring->cq_head, cq_head, __ATOMIC_RELEASE);
            return -1;
        }
        op = &ring->ops[op_idx];
        remaining = op->total_bytes - op->bytes_done;
        if (res == -EINTR) {
            read_uring_queue_sqe(ring, op_idx);
            continue;
        }
        if (res > 0 && (uint64_t)res < remaining) {
            op->bytes_done += (uint64_t)res;
            read_uring_queue_sqe(ring, op_idx);
            continue;
        }
        if (res > 0 && (uint64_t)res == remaining) {
            uint64_t pos = 0U;
            uint64_t now = monotonic_ns();

            for (uint32_t i = 0U; i < op->req_count; i++) {
                const struct block_request *req = &op->reqs[i];
                struct block_completion completion;
                struct watchdog_event *ev = &comp_batch[comp_count++];
                volatile uint8_t *slot =
                    state->transport.base + DVM_BLOCK_DATA_OFFSET +
                    (uint64_t)req->data_slot * DVM_BLOCK_DATA_SLOT_BYTES;

                memcpy((void *)slot, op->buf + pos, req->data_len);
                memset(&completion, 0, sizeof(completion));
                completion.generation = req->generation;
                completion.request_id = req->request_id;
                completion.operation_id = 0U;
                completion.data_slot = req->data_slot;
                completion.status = DVM_BLOCK_STATUS_SUCCESS;
                completion.completed_bytes = req->data_len;
                account_read(state, req->data_len, now - op->started_ns[i]);
                memset(ev, 0, sizeof(*ev));
                ev->request_id = req->request_id;
                ev->operation = DVM_BLOCK_OP_READ;
                ev->begin = 2U;
                ev->flags = WATCHDOG_FLAG_REQ_PRECONSUMED;
                ev->completion_producer = (*completion_producer)++;
                encode_completion(ev->completion, &completion);
                pos += req->data_len;
            }
        } else {
            read_uring_finish_op_error_isolated(state, op, comp_batch,
                                                &comp_count,
                                                completion_producer);
        }
        uring_free_slots(&ring->used_mask, op->slot_start, op->slot_count);
        ring->in_flight_ops--;
        ring->in_flight_reqs -= op->req_count;
        op->active = false;
    }
    __atomic_store_n(ring->cq_head, cq_head, __ATOMIC_RELEASE);
    if (comp_count > 0U) {
        bool ack_final = ack_if_idle && (ring->in_flight_ops == 0U);
        if (read_uring_flush_comp_batch(state, comp_batch, comp_count,
                                        ack_final) != 0)
            return -1;
    }
    return 0;
}

static int drain_reads_uring(struct relay_state *state,
                             struct read_uring *ring,
                             uint64_t *request_consumer_io,
                             uint64_t *request_producer_io,
                             uint64_t batch_limit,
                             uint64_t *completion_producer)
{
    uint64_t request_consumer = *request_consumer_io;
    uint64_t request_producer = *request_producer_io;

    for (;;) {
        struct watchdog_event begin_batch[DVM_BLOCK_QUEUE_DEPTH];
        size_t begin_count = 0U;
        uint32_t queued_ops[DVM_BLOCK_URING_DEPTH];
        size_t queued_op_count = 0U;
        int cur_op_idx = -1;
        bool stop_admit = false;

        /* Reap any already-completed CQEs without blocking first. */
        if (ring->in_flight_ops > 0U) {
            if (read_uring_reap(state, ring, completion_producer,
                                request_consumer >= request_producer) != 0)
                return -1;
        }
        while (!stop_admit && request_consumer < request_producer) {
            uint64_t ccons = load_cursor(state->transport.base,
                                         COMPLETION_CONSUMER_OFFSET,
                                         __ATOMIC_ACQUIRE);
            volatile uint8_t *rrec;
            struct block_request rreq;
            off_t offset = 0;

            if (!valid_cursor_pair(*completion_producer, ccons) ||
                (*completion_producer - ccons) + ring->in_flight_reqs +
                        begin_count >=
                    DVM_BLOCK_QUEUE_DEPTH) {
                /* Completion ring full: flush and reap before decoding more. */
                stop_admit = true;
                break;
            }
            rrec = state->transport.base + DVM_BLOCK_REQUEST_RING_OFFSET +
                   (request_consumer % DVM_BLOCK_QUEUE_DEPTH) *
                       DVM_BLOCK_RECORD_BYTES;
            if (decode_request(rrec, &rreq) != 0 ||
                rreq.operation != DVM_BLOCK_OP_READ ||
                !valid_request(state, &rreq, request_consumer) ||
                checked_offset(&rreq, &offset) != 0) {
                stop_admit = true;
                break;
            }
            if (cur_op_idx >= 0) {
                struct read_uring_op *op = &ring->ops[cur_op_idx];
                uint64_t new_total = op->total_bytes + rreq.data_len;
                uint32_t new_slots =
                    (uint32_t)((new_total + DVM_BLOCK_DATA_SLOT_BYTES - 1U) /
                               DVM_BLOCK_DATA_SLOT_BYTES);
                bool can_merge =
                    rreq.disk == op->disk &&
                    (uint64_t)offset == op->offset + op->total_bytes &&
                    new_total <= DVM_BLOCK_URING_MAX_COALESCE_BYTES &&
                    op->req_count < DVM_BLOCK_QUEUE_DEPTH;
                if (can_merge && new_slots > op->slot_count) {
                    uint32_t extra = new_slots - op->slot_count;
                    uint32_t end_slot = op->slot_start + op->slot_count;
                    uint64_t extra_mask =
                        (extra == 64U) ? UINT64_MAX
                                       : ((UINT64_C(1) << extra) - 1U);
                    if (end_slot + extra <= DVM_BLOCK_QUEUE_DEPTH &&
                        (ring->used_mask & (extra_mask << end_slot)) == 0U) {
                        ring->used_mask |= (extra_mask << end_slot);
                        op->slot_count = new_slots;
                    } else {
                        can_merge = false;
                    }
                }
                if (can_merge) {
                    uint32_t sub = op->req_count++;
                    struct watchdog_event *ev = &begin_batch[begin_count++];

                    op->reqs[sub] = rreq;
                    op->started_ns[sub] = monotonic_ns();
                    op->total_bytes = new_total;
                    state->last_request_id = rreq.request_id;
                    memset(ev, 0, sizeof(*ev));
                    ev->request_id = rreq.request_id;
                    ev->operation = DVM_BLOCK_OP_READ;
                    ev->begin = 1U;
                    ev->flags = WATCHDOG_FLAG_REQ_CONSUMED;
                    ev->request_consumer = request_consumer;
                    ring->in_flight_reqs++;
                    request_consumer++;
                    continue;
                }
                cur_op_idx = -1;
            }
            {
                int next_idx = read_uring_alloc_op(ring);
                uint32_t need_slots =
                    (uint32_t)((rreq.data_len + DVM_BLOCK_DATA_SLOT_BYTES - 1U) /
                               DVM_BLOCK_DATA_SLOT_BYTES);
                uint32_t slot_start = 0U;
                struct read_uring_op *op;
                struct watchdog_event *ev;

                if (next_idx < 0 ||
                    !uring_alloc_slots(&ring->used_mask, need_slots,
                                       &slot_start)) {
                    stop_admit = true;
                    break;
                }
                op = &ring->ops[next_idx];
                memset(op, 0, sizeof(*op));
                op->active = true;
                op->req_count = 1U;
                op->reqs[0] = rreq;
                op->started_ns[0] = monotonic_ns();
                op->offset = (uint64_t)offset;
                op->total_bytes = rreq.data_len;
                op->bytes_done = 0U;
                op->disk = rreq.disk;
                op->fd = state->devices[rreq.disk].fd;
                op->slot_start = slot_start;
                op->slot_count = need_slots;
                op->buf = ring->arena +
                          (size_t)slot_start * DVM_BLOCK_DATA_SLOT_BYTES;
                ring->in_flight_ops++;
                ring->in_flight_reqs++;
                queued_ops[queued_op_count++] = (uint32_t)next_idx;
                cur_op_idx = next_idx;
                state->last_request_id = rreq.request_id;
                ev = &begin_batch[begin_count++];
                memset(ev, 0, sizeof(*ev));
                ev->request_id = rreq.request_id;
                ev->operation = DVM_BLOCK_OP_READ;
                ev->begin = 1U;
                ev->flags = WATCHDOG_FLAG_REQ_CONSUMED;
                ev->request_consumer = request_consumer;
                request_consumer++;
            }
        }
        if (begin_count > 0U) {
            if (atomic_load_explicit(state->quarantined,
                                     memory_order_acquire) ||
                watchdog_event_batch_send(state->watchdog_fd, begin_batch,
                                          begin_count) != 0)
                return -1;
            for (size_t i = 0U; i < queued_op_count; i++)
                read_uring_queue_sqe(ring, queued_ops[i]);
        }
        if (ring->in_flight_ops == 0U)
            break;
        /* Submit any newly queued SQEs; wait for at least one completion if we
         * cannot admit more reads right now. */
        if (request_consumer == request_producer &&
            request_producer < batch_limit) {
            uint64_t observed = load_cursor(state->transport.base,
                                            REQUEST_PRODUCER_OFFSET,
                                            __ATOMIC_ACQUIRE);
            if (observed > request_producer &&
                valid_cursor_pair(observed, request_consumer)) {
                request_producer =
                    observed < batch_limit ? observed : batch_limit;
            }
        }
        if (read_uring_enter(
                ring, (stop_admit || request_consumer >= request_producer)
                          ? 1U
                          : 0U) != 0)
            return -1;
        /* Decide whether this reap could end the entire batch. */
        if (request_consumer >= request_producer &&
            request_producer < batch_limit) {
            uint64_t observed = load_cursor(state->transport.base,
                                            REQUEST_PRODUCER_OFFSET,
                                            __ATOMIC_ACQUIRE);
            if (observed > request_producer &&
                valid_cursor_pair(observed, request_consumer)) {
                request_producer =
                    observed < batch_limit ? observed : batch_limit;
            }
        }
        if (read_uring_reap(state, ring, completion_producer,
                            request_consumer >= request_producer) != 0)
            return -1;
        if (ring->in_flight_ops == 0U &&
            (stop_admit || request_consumer >= request_producer))
            break;
    }
    *request_consumer_io = request_consumer;
    *request_producer_io = request_producer;
    return 0;
}
#endif /* DVM_BLOCK_HAVE_IO_URING */

/* -------------------------------------------------------------------------
 * Bounded parallel read worker pool (dispatcher-owned, out-of-order done).
 * ------------------------------------------------------------------------- */
struct read_job {
    struct block_request request;
    struct block_completion completion;
    uint64_t started_ns;
    int fd;
    volatile uint8_t *slot;
};

struct read_pool {
    pthread_mutex_t mu;
    pthread_cond_t work_cv;
    pthread_cond_t done_cv;
    pthread_t threads[DVM_BLOCK_READ_WORKERS];
    uint8_t bounce[DVM_BLOCK_READ_WORKERS][DVM_BLOCK_DATA_SLOT_BYTES]
        __attribute__((aligned(4096)));
    struct read_job work[DVM_BLOCK_QUEUE_DEPTH];
    size_t work_head;
    size_t work_tail;
    size_t work_count;
    struct read_job done[DVM_BLOCK_QUEUE_DEPTH];
    size_t done_head;
    size_t done_tail;
    size_t done_count;
    size_t in_flight;
    bool started;
    bool stop;
};

static struct read_pool g_read_pool;

struct read_worker_arg {
    struct read_pool *pool;
    unsigned int index;
};

static struct read_worker_arg g_read_worker_args[DVM_BLOCK_READ_WORKERS];

static void *read_worker_main(void *opaque)
{
    struct read_worker_arg *arg = (struct read_worker_arg *)opaque;
    struct read_pool *pool = arg->pool;
    uint8_t *bounce = pool->bounce[arg->index];

    for (;;) {
        struct read_job job;
        off_t offset = 0;
        int result = 0;

        pthread_mutex_lock(&pool->mu);
        while (pool->work_count == 0U && !pool->stop)
            pthread_cond_wait(&pool->work_cv, &pool->mu);
        if (pool->work_count == 0U && pool->stop) {
            pthread_mutex_unlock(&pool->mu);
            return NULL;
        }
        job = pool->work[pool->work_head];
        pool->work_head = (pool->work_head + 1U) % DVM_BLOCK_QUEUE_DEPTH;
        pool->work_count--;
        pthread_mutex_unlock(&pool->mu);

        memset(&job.completion, 0, sizeof(job.completion));
        job.completion.generation = job.request.generation;
        job.completion.request_id = job.request.request_id;
        job.completion.operation_id = 0U;
        job.completion.data_slot = job.request.data_slot;
        job.completion.status = DVM_BLOCK_STATUS_SUCCESS;

        if (checked_offset(&job.request, &offset) != 0 ||
            job.request.data_len > DVM_BLOCK_DATA_SLOT_BYTES) {
            errno = EINVAL;
            result = -1;
        } else {
            result = pread_full(job.fd, bounce, job.request.data_len, offset);
            if (result == 0) {
                memcpy((void *)job.slot, bounce, job.request.data_len);
                wc_store_fence();
            }
        }
        if (result != 0) {
            job.completion.status = DVM_BLOCK_STATUS_IO_ERROR;
            job.completion.completed_bytes = 0U;
        } else {
            job.completion.completed_bytes = job.request.data_len;
        }
        job.completion.durable_through_operation_id = 0U;

        pthread_mutex_lock(&pool->mu);
        pool->done[pool->done_tail] = job;
        pool->done_tail = (pool->done_tail + 1U) % DVM_BLOCK_QUEUE_DEPTH;
        pool->done_count++;
        pthread_cond_signal(&pool->done_cv);
        pthread_mutex_unlock(&pool->mu);
    }
}

static bool read_pool_ensure(struct read_pool *pool)
{
    unsigned int started = 0U;

    if (pool->started)
        return true;
    memset(pool, 0, sizeof(*pool));
    if (pthread_mutex_init(&pool->mu, NULL) != 0)
        return false;
    if (pthread_cond_init(&pool->work_cv, NULL) != 0) {
        pthread_mutex_destroy(&pool->mu);
        return false;
    }
    if (pthread_cond_init(&pool->done_cv, NULL) != 0) {
        pthread_cond_destroy(&pool->work_cv);
        pthread_mutex_destroy(&pool->mu);
        return false;
    }
    for (unsigned int i = 0U; i < DVM_BLOCK_READ_WORKERS; i++) {
        g_read_worker_args[i].pool = pool;
        g_read_worker_args[i].index = i;
        if (pthread_create(&pool->threads[i], NULL, read_worker_main,
                           &g_read_worker_args[i]) != 0) {
            break;
        }
        started++;
    }
    if (started != DVM_BLOCK_READ_WORKERS) {
        pthread_mutex_lock(&pool->mu);
        pool->stop = true;
        pthread_cond_broadcast(&pool->work_cv);
        pthread_mutex_unlock(&pool->mu);
        for (unsigned int i = 0U; i < started; i++)
            pthread_join(pool->threads[i], NULL);
        pthread_cond_destroy(&pool->done_cv);
        pthread_cond_destroy(&pool->work_cv);
        pthread_mutex_destroy(&pool->mu);
        memset(pool, 0, sizeof(*pool));
        return false;
    }
    pool->started = true;
    return true;
}

static void read_pool_submit(struct read_pool *pool, const struct read_job *job)
{
    pthread_mutex_lock(&pool->mu);
    pool->work[pool->work_tail] = *job;
    pool->work_tail = (pool->work_tail + 1U) % DVM_BLOCK_QUEUE_DEPTH;
    pool->work_count++;
    pool->in_flight++;
    pthread_cond_signal(&pool->work_cv);
    pthread_mutex_unlock(&pool->mu);
}

static bool read_pool_pop_done(struct read_pool *pool, struct read_job *out,
                               bool block)
{
    bool got = false;

    pthread_mutex_lock(&pool->mu);
    while (pool->done_count == 0U && block)
        pthread_cond_wait(&pool->done_cv, &pool->mu);
    if (pool->done_count > 0U) {
        *out = pool->done[pool->done_head];
        pool->done_head = (pool->done_head + 1U) % DVM_BLOCK_QUEUE_DEPTH;
        pool->done_count--;
        pool->in_flight--;
        got = true;
    }
    pthread_mutex_unlock(&pool->mu);
    return got;
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0U;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

/* Collect the contiguous byte ranges of the read requests published in
 * [first, producer). Scanning stops at the first record that is not a
 * well-formed read, so a write, flush or malformed record is never reordered
 * around or interpreted here; request admission still happens, unchanged, when
 * the drain loop reaches that record. Adjacent reads merge into one range.
 * `*scanned_through` is the first cursor that was not examined. */
static size_t plan_prefetch(const struct relay_state *state, uint64_t first,
                            uint64_t producer,
                            struct prefetch_range ranges[DVM_BLOCK_QUEUE_DEPTH],
                            uint64_t *scanned_through, uint32_t *disk_out)
{
    size_t count = 0U;
    uint64_t cursor = first;
    uint32_t batch_disk = 0U;

    if (producer < first || producer - first > DVM_BLOCK_QUEUE_DEPTH) {
        *scanned_through = first;
        return 0U;
    }
    for (; cursor < producer; cursor++) {
        const volatile uint8_t *record =
            state->transport.base + DVM_BLOCK_REQUEST_RING_OFFSET +
            (cursor % DVM_BLOCK_QUEUE_DEPTH) * DVM_BLOCK_RECORD_BYTES;
        struct block_request request;
        struct disk_geometry disk;
        off_t offset;

        if (decode_request(record, &request) != 0 ||
            request.operation != DVM_BLOCK_OP_READ ||
            request.generation != state->header.generation ||
            request.disk > state->header.extra_disks)
            break;
        disk = disk_geometry_of(&state->header, request.disk);
        if (!valid_data_range(&state->header, &disk, &request) ||
            checked_offset(&request, &offset) != 0)
            break;
        /* One batch targets one disk's page cache; the next disk's reads
         * are offered when the drain loop reaches them. */
        if (cursor == first)
            batch_disk = request.disk;
        else if (request.disk != batch_disk)
            break;
        if (count != 0U &&
            ranges[count - 1U].offset + ranges[count - 1U].bytes ==
                (uint64_t)offset) {
            ranges[count - 1U].bytes += request.data_len;
        } else {
            ranges[count].offset = (uint64_t)offset;
            ranges[count].bytes = request.data_len;
            count++;
        }
    }
    *scanned_through = cursor;
    *disk_out = batch_disk;
    return count;
}

/* Offer every queued read to the kernel before executing the first one.
 *
 * The relay executes requests one at a time, and RustOS keeps up to sixteen
 * sequential 64 KiB windows queued. Executing them with synchronous pread
 * alone lets the page cache see only the request at hand, so the emulated
 * controller pays its per-command latency once per window. readahead(2) only
 * starts I/O into the page cache; the pread that follows still produces the
 * bytes, in order, with the same error semantics. Failure is not an error: the
 * pread path is complete without it. Runs after the watchdog "begin" event, so
 * a stuck device is bounded by the same deadline as the request itself. */
static void prefetch_pending_reads(struct relay_state *state,
                                   uint64_t request_consumer)
{
    struct prefetch_range ranges[DVM_BLOCK_QUEUE_DEPTH];
    uint64_t first = request_consumer;
    uint64_t producer;
    uint64_t scanned_through;
    uint64_t started;
    uint32_t disk = 0U;
    size_t count;
    size_t index;

    if (state->prefetch_disabled)
        return;
    /* Reload: RustOS keeps appending while earlier windows execute. Records
     * below an Acquire-loaded producer are fully published. */
    producer = load_cursor(state->transport.base, REQUEST_PRODUCER_OFFSET,
                           __ATOMIC_ACQUIRE);
    if (!valid_cursor_pair(producer, request_consumer))
        return;
    if (first < state->prefetched_through)
        first = state->prefetched_through;
    if (first >= producer)
        return;
    count = plan_prefetch(state, first, producer, ranges, &scanned_through,
                          &disk);
    if (scanned_through == first)
        return;
    started = monotonic_ns();
    for (index = 0U; index < count; index++) {
        if (readahead(state->devices[disk].fd, (off_t)ranges[index].offset,
                      (size_t)ranges[index].bytes) != 0) {
            relay_log("rustos-dvm-block: readahead disabled errno=%d\n", errno);
            state->prefetch_disabled = true;
            break;
        }
        state->stats.prefetch_calls++;
        state->stats.prefetch_bytes += ranges[index].bytes;
    }
    state->stats.prefetch_ns += monotonic_ns() - started;
    state->prefetched_through = scanned_through;
}


/* Accumulates per-request admission-to-reap latency (see `struct read_stats`);
 * on concurrent `io_uring`/pthread-pool paths, `pread_us` is a sum of
 * overlapping request lifetimes rather than wall-clock I/O duration. */
static void account_read(struct relay_state *state, uint32_t bytes,
                         uint64_t elapsed_ns)
{
    struct read_stats *stats = &state->stats;

    stats->reads++;
    stats->bytes += bytes;
    stats->pread_ns += elapsed_ns;
    if (elapsed_ns > stats->pread_ns_max)
        stats->pread_ns_max = elapsed_ns;
    if (stats->reads % BLOCK_READ_STATS_INTERVAL != 0U)
        return;
    relay_log("rustos-dvm-block: read-stats reads=%" PRIu64 " bytes=%" PRIu64
              " pread_us=%" PRIu64 " pread_max_us=%" PRIu64
              " readahead_calls=%" PRIu64 " readahead_bytes=%" PRIu64
              " readahead_us=%" PRIu64 "\n",
              stats->reads, stats->bytes, stats->pread_ns / 1000U,
              stats->pread_ns_max / 1000U, stats->prefetch_calls,
              stats->prefetch_bytes, stats->prefetch_ns / 1000U);
    stats->pread_ns_max = 0U;
}

static uint64_t extended_write_snapshot(uint64_t consumer, uint64_t snapshot,
                                        uint64_t observed, uint64_t limit)
{
    if (snapshot >= limit || observed <= snapshot || !valid_cursor_pair(observed, consumer))
        return snapshot;
    return observed < limit ? observed : limit;
}

static int flush_done_reads_batch(struct relay_state *state,
                                  const struct read_job *jobs,
                                  size_t count,
                                  uint64_t *completion_producer,
                                  bool ack_last)
{
    struct watchdog_event events[DVM_BLOCK_QUEUE_DEPTH];
    uint8_t ack;

    if (count == 0U)
        return 0;
    for (size_t i = 0U; i < count; i++) {
        const struct read_job *done = &jobs[i];
        struct watchdog_event *event = &events[i];
        bool is_last = ack_last && (i + 1U == count);

        account_read(state, done->request.data_len,
                     monotonic_ns() - done->started_ns);
        memset(event, 0, sizeof(*event));
        event->request_id = done->request.request_id;
        event->operation = DVM_BLOCK_OP_READ;
        event->begin = is_last ? 0U : 2U;
        event->flags = WATCHDOG_FLAG_REQ_PRECONSUMED;
        event->completion_producer = (*completion_producer)++;
        encode_completion(event->completion, &done->completion);
    }
    if (atomic_load_explicit(state->quarantined, memory_order_acquire)) {
        errno = EIO;
        return -1;
    }
    if (watchdog_event_batch_send(state->watchdog_fd, events, count) != 0) {
        errno = EIO;
        return -1;
    }
    if (ack_last && (read(state->watchdog_fd, &ack, 1) != 1 || ack != 1U)) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int drain_requests(struct relay_state *state)
{
    uint64_t completion_producer;

    if (verify_live_header(state) != 0)
        return -1;
    for (;;) {
        uint64_t request_consumer =
            load_cursor(state->transport.base, REQUEST_CONSUMER_OFFSET,
                        __ATOMIC_ACQUIRE);
        uint64_t request_producer =
            load_cursor(state->transport.base, REQUEST_PRODUCER_OFFSET,
                        __ATOMIC_ACQUIRE);

        if (!valid_cursor_pair(request_producer, request_consumer)) {
            errno = EPROTO;
            return -1;
        }
        if (request_consumer == request_producer)
            break;
        /* Every earlier batch ended with an acknowledged completion, so the
         * published cursor is exact here. Inside the batch the supervisor
         * publishes completions asynchronously, so the worker counts them
         * itself: it is the only writer of events and the supervisor applies
         * them strictly in order. */
        completion_producer =
            load_cursor(state->transport.base, COMPLETION_PRODUCER_OFFSET,
                        __ATOMIC_ACQUIRE);
        const uint64_t batch_limit = request_consumer +
            ((UINT64_MAX - request_consumer < DVM_BLOCK_QUEUE_DEPTH) ?
             UINT64_MAX - request_consumer : DVM_BLOCK_QUEUE_DEPTH);
        while (request_consumer < request_producer) {
            uint64_t completion_consumer =
                load_cursor(state->transport.base,
                            COMPLETION_CONSUMER_OFFSET,
                            __ATOMIC_ACQUIRE);
            volatile uint8_t *request_record;
            struct block_request request;
            struct block_completion completion;
            struct watchdog_event event = {0};
            uint8_t ack;

            if (!valid_cursor_pair(completion_producer,
                                   completion_consumer) ||
                completion_producer - completion_consumer >=
                    DVM_BLOCK_QUEUE_DEPTH) {
                errno = EPROTO;
                return -1;
            }
            request_record =
                state->transport.base + DVM_BLOCK_REQUEST_RING_OFFSET +
                (request_consumer % DVM_BLOCK_QUEUE_DEPTH) *
                    DVM_BLOCK_RECORD_BYTES;
            if (decode_request(request_record, &request) != 0 ||
                !valid_request(state, &request, request_consumer)) {
                errno = EPROTO;
                return -1;
            }
            /* Pipeline consecutive READ requests through io_uring (with
             * contiguous coalescing and batched watchdog events) when
             * available; otherwise fall back to the bounded 4-worker pthread
             * pool. Any non-READ request drains all in-flight reads first so
             * write and flush durability ordering stays strictly linearizable. */
#ifdef DVM_BLOCK_HAVE_IO_URING
            if (request.operation == DVM_BLOCK_OP_READ &&
                read_uring_ensure(&g_read_uring, state)) {
                if (drain_reads_uring(state, &g_read_uring, &request_consumer,
                                      &request_producer, batch_limit,
                                      &completion_producer) != 0)
                    return -1;
                continue;
            }
#endif
            if (request.operation == DVM_BLOCK_OP_READ &&
                request_consumer + 1U < request_producer &&
                read_pool_ensure(&g_read_pool)) {
                struct read_job done_batch[DVM_BLOCK_QUEUE_DEPTH];
                size_t done_count = 0U;

                prefetch_pending_reads(state, request_consumer);
                while (request_consumer < request_producer) {
                    struct block_request rreq;
                    struct read_job job;
                    volatile uint8_t *rrec;
                    uint64_t ccons = load_cursor(state->transport.base,
                        COMPLETION_CONSUMER_OFFSET, __ATOMIC_ACQUIRE);

                    if (!valid_cursor_pair(completion_producer, ccons) ||
                        (completion_producer - ccons) + g_read_pool.in_flight >=
                            DVM_BLOCK_QUEUE_DEPTH) {
                        /* Completion ring is full: reap one finished read. */
                        if (g_read_pool.in_flight == 0U) {
                            errno = EPROTO;
                            return -1;
                        }
                        if (read_pool_pop_done(&g_read_pool, &job, true)) {
                            done_batch[done_count++] = job;
                            while (done_count < DVM_BLOCK_QUEUE_DEPTH &&
                                   read_pool_pop_done(&g_read_pool, &job,
                                                      false))
                                done_batch[done_count++] = job;
                            if (flush_done_reads_batch(state, done_batch,
                                                       done_count,
                                                       &completion_producer,
                                                       false) != 0)
                                return -1;
                            done_count = 0U;
                        }
                        continue;
                    }
                    rrec = state->transport.base + DVM_BLOCK_REQUEST_RING_OFFSET +
                        (request_consumer % DVM_BLOCK_QUEUE_DEPTH) *
                            DVM_BLOCK_RECORD_BYTES;
                    if (decode_request(rrec, &rreq) != 0 ||
                        rreq.operation != DVM_BLOCK_OP_READ ||
                        !valid_request(state, &rreq, request_consumer))
                        break;
                    /* Drain any already-finished reads before submitting more. */
                    while (done_count < DVM_BLOCK_QUEUE_DEPTH &&
                           read_pool_pop_done(&g_read_pool, &job, false)) {
                        done_batch[done_count++] = job;
                    }
                    if (done_count > 0U) {
                        if (flush_done_reads_batch(state, done_batch,
                                                   done_count,
                                                   &completion_producer,
                                                   false) != 0)
                            return -1;
                        done_count = 0U;
                    }
                    while (g_read_pool.in_flight >= DVM_BLOCK_READ_WORKERS) {
                        if (read_pool_pop_done(&g_read_pool, &job, true)) {
                            done_batch[done_count++] = job;
                            while (done_count < DVM_BLOCK_QUEUE_DEPTH &&
                                   read_pool_pop_done(&g_read_pool, &job,
                                                      false))
                                done_batch[done_count++] = job;
                            if (flush_done_reads_batch(state, done_batch,
                                                       done_count,
                                                       &completion_producer,
                                                       false) != 0)
                                return -1;
                            done_count = 0U;
                        }
                    }
                    state->last_request_id = rreq.request_id;
                    memset(&event, 0, sizeof(event));
                    event.request_id = rreq.request_id;
                    event.operation = DVM_BLOCK_OP_READ;
                    event.begin = 1U;
                    event.flags = WATCHDOG_FLAG_REQ_CONSUMED;
                    event.request_consumer = request_consumer;
                    if (atomic_load_explicit(state->quarantined, memory_order_acquire) ||
                        watchdog_event_send(state->watchdog_fd, &event) != 0)
                        return -1;
                    memset(&job, 0, sizeof(job));
                    job.request = rreq;
                    job.started_ns = monotonic_ns();
                    job.fd = state->devices[rreq.disk].fd;
                    job.slot = state->transport.base + DVM_BLOCK_DATA_OFFSET +
                        (uint64_t)rreq.data_slot * DVM_BLOCK_DATA_SLOT_BYTES;
                    read_pool_submit(&g_read_pool, &job);
                    request_consumer++;
                    if (request_consumer == request_producer && request_producer < batch_limit) {
                        uint64_t observed = load_cursor(state->transport.base,
                            REQUEST_PRODUCER_OFFSET, __ATOMIC_ACQUIRE);
                        if (observed > request_producer && valid_cursor_pair(observed, request_consumer)) {
                            request_producer = observed < batch_limit ? observed : batch_limit;
                            prefetch_pending_reads(state, request_consumer);
                        }
                    }
                }
                while (g_read_pool.in_flight > 0U) {
                    struct read_job job;
                    bool last;

                    if (!read_pool_pop_done(&g_read_pool, &job, true))
                        return -1;
                    done_batch[done_count++] = job;
                    while (done_count < DVM_BLOCK_QUEUE_DEPTH &&
                           read_pool_pop_done(&g_read_pool, &job, false))
                        done_batch[done_count++] = job;
                    last = (g_read_pool.in_flight == 0U &&
                            request_consumer >= request_producer);
                    if (flush_done_reads_batch(state, done_batch, done_count,
                                               &completion_producer,
                                               last) != 0)
                        return -1;
                    done_count = 0U;
                }
                continue;
            }
            state->last_request_id = request.request_id;
            if (request.operation != DVM_BLOCK_OP_READ)
                state->last_operation_id = request.operation_id;
            event.request_id = request.request_id;
            event.operation = request.operation;
            event.begin = 1U;
            if (atomic_load_explicit(state->quarantined, memory_order_acquire) ||
                watchdog_event_send(state->watchdog_fd, &event) != 0)
                return -1;
            if (request.operation == DVM_BLOCK_OP_READ) {
                uint64_t started;

                prefetch_pending_reads(state, request_consumer);
                started = monotonic_ns();
                (void)execute_request(state, &request, &completion);
                account_read(state, request.data_len, monotonic_ns() - started);
            } else {
                (void)execute_request(state, &request, &completion);
            }
            if (atomic_load_explicit(state->quarantined, memory_order_acquire)) {
                errno = EIO;
                return -1;
            }
            if (request.operation == DVM_BLOCK_OP_WRITE &&
                request_consumer + 1U == request_producer && request_producer < batch_limit) {
                // A submitting peer may have filled more slots while this
                // one ran. Avoid an ACK rendezvous for a stale one-entry
                // snapshot, but bound the extension and still ACK before
                // stopping or returning to doorbell wait.
                uint64_t producer = load_cursor(state->transport.base,
                    REQUEST_PRODUCER_OFFSET, __ATOMIC_ACQUIRE);
                request_producer = extended_write_snapshot(request_consumer,
                    request_producer, producer, batch_limit);
            }
            event.begin = (request_consumer + 1U < request_producer) ? 2U : 0U;
            event.request_consumer = request_consumer;
            event.completion_producer = completion_producer;
            encode_completion(event.completion, &completion);
            if (watchdog_event_send(state->watchdog_fd, &event) != 0) {
                errno = EIO;
                return -1;
            }
            /* A completion with more requests queued is not acknowledged: the
             * worker starts the next request while the supervisor publishes
             * this one. Only the last completion of a batch waits, so the
             * worker never goes back to sleep on the doorbell with a
             * completion unpublished. */
            if (event.begin == 0U &&
                (read(state->watchdog_fd, &ack, 1) != 1 || ack != 1U)) {
                errno = EIO;
                return -1;
            }
            request_consumer++;
            completion_producer++;
        }
    }
    return 0;
}

static int acquire_relay_lock(void)
{
    int fd;

    if (mkdir("/run/rustos-dvm", 0700) != 0 && errno != EEXIST)
        return -1;
    fd = open("/run/rustos-dvm/block.lock",
              O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int publish_ready(struct relay_state *state)
{
    uint32_t previous;

    if (state->header.request_producer != 0U ||
        state->header.request_consumer != 0U ||
        state->header.completion_producer != 0U ||
        state->header.completion_consumer != 0U ||
        (state->header.flags & DVM_BLOCK_FLAG_DVM_READY) != 0U) {
        errno = ESTALE;
        return -1;
    }
    previous = fetch_or_flags(state->transport.base,
                              DVM_BLOCK_FLAG_DVM_READY);
    if ((previous & DVM_BLOCK_FLAG_RUSTOS_READY) == 0U ||
        (previous & DVM_BLOCK_FLAG_DVM_READY) != 0U) {
        (void)fetch_and_flags(state->transport.base,
                              ~DVM_BLOCK_FLAG_DVM_READY);
        errno = EPROTO;
        return -1;
    }
    state->ready_published = true;
    state->header.flags |= DVM_BLOCK_FLAG_DVM_READY;
    return notify_host(&state->transport);
}

static int publish_block_evidence(const struct relay_state *state)
{
    int directory_fd = -1;
    int evidence_fd = -1;
    int result = -1;

    if (mkdir(READY_DIR, 0700) != 0 && errno != EEXIST)
        return -1;
    directory_fd = open(READY_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                                      O_NOFOLLOW);
    if (directory_fd < 0)
        return -1;
    (void)unlinkat(directory_fd, BLOCK_EVIDENCE_NEXT, 0);
    evidence_fd = openat(directory_fd, BLOCK_EVIDENCE_NEXT,
                         O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                         0600);
    if (evidence_fd < 0)
        goto out;
    if (dprintf(
            evidence_fd,
            "BLOCK_EVIDENCE_SCHEMA=1\nGENERATION=%" PRIu64
            "\nDRIVER=%s\nPCI_VENDOR=%s\nPCI_DEVICE=%s\nGUEST_PCI_BDF=%s"
            "\nBLOCK_NAME=%s\nCAPACITY_SECTORS=%" PRIu64
            "\nLOGICAL_BLOCK_SIZE=%u\nPHYSICAL_BLOCK_SIZE=%u"
            "\nFEATURES_HEX=%016" PRIx64 "\nREAD_ONLY=%s\n",
            state->header.generation, state->devices[0].controller_driver,
            state->devices[0].pci_vendor, state->devices[0].pci_device,
            state->devices[0].controller_bdf, state->devices[0].name,
            state->devices[0].capacity_sectors, state->devices[0].logical_block_size,
            state->devices[0].physical_block_size, state->header.features,
            state->devices[0].read_only ? "yes" : "no") < 0 ||
        fsync(evidence_fd) != 0)
        goto out;
    if (close(evidence_fd) != 0) {
        evidence_fd = -1;
        goto out;
    }
    evidence_fd = -1;
    if (renameat(directory_fd, BLOCK_EVIDENCE_NEXT, directory_fd,
                 BLOCK_EVIDENCE_FILE) != 0 ||
        fsync(directory_fd) != 0)
        goto out;
    result = 0;
out:
    if (evidence_fd >= 0)
        close(evidence_fd);
    if (result != 0)
        (void)unlinkat(directory_fd, BLOCK_EVIDENCE_NEXT, 0);
    if (directory_fd >= 0)
        close(directory_fd);
    return result;
}

static int wait_for_rustos_ready(struct relay_state *state)
{
    struct pollfd descriptor = {
        .fd = state->transport.uio_fd,
        .events = POLLIN,
    };
    struct timespec started;

    if (clock_gettime(CLOCK_MONOTONIC, &started) != 0)
        return -1;
    for (;;) {
        struct block_header current;
        struct timespec now;
        int64_t elapsed_ms;
        int remaining_ms;
        int result;

        if (read_header(state->transport.base, state->transport.bytes,
                        &current) != 0 ||
            !same_immutable_header(&state->header, &current) ||
            (current.flags & DVM_BLOCK_FLAG_DVM_READY) != 0U) {
            errno = EPROTO;
            return -1;
        }
        if ((current.flags & DVM_BLOCK_FLAG_RUSTOS_READY) != 0U) {
            state->header.flags = current.flags;
            return 0;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
            return -1;
        elapsed_ms =
            (int64_t)(now.tv_sec - started.tv_sec) * INT64_C(1000) +
            (int64_t)(now.tv_nsec - started.tv_nsec) / INT64_C(1000000);
        if (elapsed_ms >= INT64_C(30000)) {
            errno = ETIMEDOUT;
            return -1;
        }
        remaining_ms = 30000 - (int)elapsed_ms;
        descriptor.revents = 0;
        result = poll(&descriptor, 1U, remaining_ms);
        if (result < 0 && errno == EINTR) {
            if (stop_requested)
                return -1;
            continue;
        }
        if (result < 0)
            return -1;
        if (result == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if ((descriptor.revents & POLLIN) == 0) {
            errno = EIO;
            return -1;
        }
        {
            uint32_t event_count;
            ssize_t count;

            do {
                count = read(state->transport.uio_fd, &event_count,
                             sizeof(event_count));
            } while (count < 0 && errno == EINTR && !stop_requested);
            if (count != (ssize_t)sizeof(event_count) ||
                event_count == 0U) {
                if (count >= 0)
                    errno = EIO;
                return -1;
            }
        }
    }
}

static void withdraw_ready(struct relay_state *state)
{
    int directory_fd;

    if (state->ready_published && state->transport.base != NULL) {
        (void)fetch_and_flags(state->transport.base,
                              ~DVM_BLOCK_FLAG_DVM_READY);
        (void)notify_host(&state->transport);
        state->ready_published = false;
    }
    directory_fd = open(READY_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC |
                                      O_NOFOLLOW);
    if (directory_fd >= 0) {
        (void)unlinkat(directory_fd, BLOCK_EVIDENCE_FILE, 0);
        (void)unlinkat(directory_fd, BLOCK_EVIDENCE_NEXT, 0);
        (void)fsync(directory_fd);
        close(directory_fd);
    }
}

/* The supervisor remains alive and retains the lock after a failure. SIGKILL
 * cannot establish that a task in D state has stopped touching the device. */
struct watchdog_active {
    uint64_t request_id;
    uint32_t operation;
    struct timespec deadline;
    bool occupied;
};

static int find_active_slot(const struct watchdog_active active[DVM_BLOCK_QUEUE_DEPTH],
                            uint64_t request_id)
{
    for (unsigned int i = 0U; i < DVM_BLOCK_QUEUE_DEPTH; i++) {
        if (active[i].occupied && active[i].request_id == request_id)
            return (int)i;
    }
    return -1;
}

static int find_free_active_slot(const struct watchdog_active active[DVM_BLOCK_QUEUE_DEPTH])
{
    for (unsigned int i = 0U; i < DVM_BLOCK_QUEUE_DEPTH; i++) {
        if (!active[i].occupied)
            return (int)i;
    }
    return -1;
}

static void supervise_worker(struct relay_state *state, int event_fd, pid_t worker,
                             unsigned int timeout_ms)
{
    struct watchdog_active active[DVM_BLOCK_QUEUE_DEPTH] = {0};
    uint64_t failed_request_id = 0U;
    uint32_t failed_operation = 0U;
    unsigned int unnotified = 0U;
    const char *cause = "worker-lost";
    for (;;) {
        struct pollfd pfd = {.fd = event_fd, .events = POLLIN};
        int timeout = -1;
        int result;
        struct timespec now;
        bool has_active = false;
        bool timed_out = false;
        for (unsigned int i = 0U; i < DVM_BLOCK_QUEUE_DEPTH; i++) {
            int64_t remaining;
            if (!active[i].occupied)
                continue;
            if (!has_active) {
                if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
                    cause = "clock-error";
                    timed_out = true;
                    break;
                }
                has_active = true;
            }
            remaining = (active[i].deadline.tv_sec - now.tv_sec) * INT64_C(1000) +
                        (active[i].deadline.tv_nsec - now.tv_nsec + 999999) / 1000000;
            if (remaining <= 0) {
                failed_request_id = active[i].request_id;
                failed_operation = active[i].operation;
                cause = "io-timeout";
                timed_out = true;
                break;
            }
            if (timeout < 0 || remaining < timeout)
                timeout = remaining > INT_MAX ? INT_MAX : (int)remaining;
        }
        if (timed_out)
            break;
        result = poll(&pfd, 1, timeout);
        if (result < 0 && errno == EINTR && !stop_requested)
            continue;
        if (result == 0) {
            cause = "io-timeout";
            break;
        }
        if (result <= 0 || !(pfd.revents & POLLIN))
            break;
        {
            struct watchdog_event batch[WATCHDOG_BATCH_MAX];
            ssize_t count = read(event_fd, batch, sizeof(batch));
            size_t event_count;
            bool failed = false;

            if (count <= 0 || (size_t)count > sizeof(batch) ||
                ((size_t)count % sizeof(batch[0])) != 0U) {
                cause = "watchdog-protocol";
                break;
            }
            event_count = (size_t)count / sizeof(batch[0]);
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
                cause = "clock-error";
                break;
            }
            for (size_t event_idx = 0U; event_idx < event_count; event_idx++) {
                const struct watchdog_event *event = &batch[event_idx];

                if (event->request_id == 0U || event->begin > 2U ||
                    event->reserved0 != 0U) {
                    cause = "watchdog-protocol";
                    failed = true;
                    break;
                }
                if (event->begin == 0U && event_idx + 1U != event_count) {
                    cause = "watchdog-protocol";
                    failed = true;
                    break;
                }
                if (event->begin == 1U) {
                    int slot = find_free_active_slot(active);
                    if (slot < 0 ||
                        find_active_slot(active, event->request_id) >= 0) {
                        cause = "watchdog-protocol";
                        failed = true;
                        break;
                    }
                    if (event->flags & WATCHDOG_FLAG_REQ_CONSUMED) {
                        if (event->operation != DVM_BLOCK_OP_READ ||
                            load_cursor(state->transport.base,
                                        REQUEST_CONSUMER_OFFSET,
                                        __ATOMIC_ACQUIRE) !=
                                event->request_consumer) {
                            cause = "watchdog-protocol";
                            failed = true;
                            break;
                        }
                        store_cursor(state->transport.base,
                                     REQUEST_CONSUMER_OFFSET,
                                     event->request_consumer + 1U,
                                     __ATOMIC_RELEASE);
                    }
                    active[slot].deadline = now;
                    active[slot].deadline.tv_sec += timeout_ms / 1000U;
                    active[slot].deadline.tv_nsec +=
                        (long)(timeout_ms % 1000U) * 1000000L;
                    if (active[slot].deadline.tv_nsec >= 1000000000L) {
                        active[slot].deadline.tv_sec++;
                        active[slot].deadline.tv_nsec -= 1000000000L;
                    }
                    active[slot].request_id = event->request_id;
                    active[slot].operation = event->operation;
                    active[slot].occupied = true;
                } else {
                    uint8_t ack = 1U;
                    int slot = find_active_slot(active, event->request_id);
                    if (slot < 0 ||
                        active[slot].operation != event->operation) {
                        cause = "watchdog-protocol";
                        failed = true;
                        break;
                    }
                    if (now.tv_sec > active[slot].deadline.tv_sec ||
                        (now.tv_sec == active[slot].deadline.tv_sec &&
                         now.tv_nsec >= active[slot].deadline.tv_nsec)) {
                        failed_request_id = active[slot].request_id;
                        failed_operation = active[slot].operation;
                        cause = "io-timeout";
                        failed = true;
                        break;
                    }
                    if (publish_watchdog_completion(state, event) != 0) {
                        cause = "completion-publication";
                        failed = true;
                        break;
                    }
                    /* The last completion of a batch rings the doorbell and is
                     * acknowledged; earlier ones ring it every NOTIFY_EVERY
                     * completions so RustOS can consume a long batch while it
                     * is still running instead of only at its end. */
                    if (event->begin == 0U) {
                        unnotified = 0U;
                        if (notify_completion_if_needed(&state->transport) != 0 ||
                            send(event_fd, &ack, 1, MSG_NOSIGNAL) != 1) {
                            cause = "completion-publication";
                            failed = true;
                            break;
                        }
                    } else if (++unnotified >= COMPLETION_NOTIFY_EVERY) {
                        unnotified = 0U;
                        if (notify_completion_if_needed(&state->transport) != 0) {
                            cause = "completion-publication";
                            failed = true;
                            break;
                        }
                    }
                    active[slot].occupied = false;
                    active[slot].request_id = 0U;
                }
            }
            if (failed)
                break;
        }
    }
    atomic_store_explicit(state->quarantined, true, memory_order_release);
    withdraw_ready(state);
    relay_log("rustos-dvm-block: quarantine generation=%" PRIu64
              " request_id=%" PRIu64 " operation=%u cause=%s outcome=unknown quiescence=unproven\n",
              state->header.generation, failed_request_id, failed_operation, cause);
    (void)kill(worker, SIGKILL);
    close(event_fd);
    /* Keep lock and mappings pinned. Hostd must not restart/reassign this
     * generation until independent quiescence has been established. */
    for (;;)
        pause();
}

static int serve(void)
{
    struct sigaction action;
    struct relay_state state;
    int lock_fd = -1;
    int result = 1;
    bool watchdog_worker = false;
    int events[2] = {-1, -1};
    pid_t worker;
    const char *failed_stage = "signal";

    memset(&state, 0, sizeof(state));
    state.transport.uio_fd = -1;
    for (unsigned int disk = 0U; disk < DVM_BLOCK_MAX_DISKS; disk++)
        state.devices[disk].fd = -1;
    state.watchdog_fd = -1;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0 ||
        sigaction(SIGINT, &action, NULL) != 0)
        goto out;

    failed_stage = "lock";
    lock_fd = acquire_relay_lock();
    if (lock_fd < 0)
        goto out;
    failed_stage = "transport";
    if (open_transport(&state.transport) != 0)
        goto out;
    failed_stage = "header";
    if (read_header(state.transport.base, state.transport.bytes,
                    &state.header) != 0)
        goto out;
    failed_stage = "block-device";
    if (open_all_block_devices(&state) != 0)
        goto out;
    failed_stage = "rustos-ready";
    if (wait_for_rustos_ready(&state) != 0)
        goto out;
    failed_stage = "publish-ready";
    if (publish_ready(&state) != 0)
        goto out;
    failed_stage = "publish-evidence";
    if (publish_block_evidence(&state) != 0)
        goto out;

    failed_stage = "request-loop";
    relay_log(
        "rustos-dvm-block: ready abi=2 generation=%" PRIu64
        " controller=%s device=%s sectors=%" PRIu64
        " logical=%u physical=%u features=0x%" PRIx64
        " disks=%u event=ivshmem-msix-uio\n",
        state.header.generation, state.devices[0].controller_driver,
        state.devices[0].name, state.devices[0].capacity_sectors,
        state.devices[0].logical_block_size,
        state.devices[0].physical_block_size, state.header.features,
        state.header.extra_disks + 1U);

    failed_stage = "watchdog";
    state.quarantined = mmap(NULL, sizeof(*state.quarantined), PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (state.quarantined == MAP_FAILED) {
        state.quarantined = NULL;
        goto out;
    }
    atomic_init(state.quarantined, false);
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, events) != 0)
        goto out;
    worker = fork();
    if (worker < 0)
        goto out;
    if (worker > 0) {
        close(events[1]);
        supervise_worker(&state, events[0], worker, BLOCK_WATCHDOG_TIMEOUT_MS);
    }
    close(events[0]);
    watchdog_worker = true;
    state.watchdog_fd = events[1];
    {
        bool ready_confirmed = false;
        bool req_suppressed = false;
        uint64_t poll_until_ns = 0ULL;
        uint64_t cached_req_consumer = load_cursor(state.transport.base,
                                                   REQUEST_CONSUMER_OFFSET,
                                                   __ATOMIC_ACQUIRE);
        unsigned idle_spin_iter = 0U;
        for (;;) {
            uint64_t req_producer;
            uint32_t event_count;
            ssize_t count;

            if (stop_requested)
                break;
            if (!req_suppressed) {
                store_suppress_word(state.transport.base,
                                    REQ_DOORBELL_SUPPRESSED_OFFSET, 1U);
                req_suppressed = true;
                wc_full_fence();
            }
            /* Only poll the producer cursor while idle; after
             * drain_requests() finishes every batch is ACKed, so consumer
             * stays fixed until RustOS advances producer. */
            req_producer = load_cursor(state.transport.base,
                                       REQUEST_PRODUCER_OFFSET,
                                       __ATOMIC_ACQUIRE);
            if (!valid_cursor_pair(req_producer, cached_req_consumer)) {
                errno = EPROTO;
                goto out;
            }
            if (cached_req_consumer != req_producer) {
                if (drain_requests(&state) != 0)
                    goto out;
                cached_req_consumer = load_cursor(state.transport.base,
                                                  REQUEST_CONSUMER_OFFSET,
                                                  __ATOMIC_ACQUIRE);
                if (!ready_confirmed && state.last_request_id != 0U) {
                    ready_confirmed = true;
                    relay_log(
                        "rustos-dvm-block: ready abi=2 generation=%" PRIu64
                        " controller=%s device=%s sectors=%" PRIu64
                        " logical=%u physical=%u features=0x%" PRIx64
                        " disks=%u event=ivshmem-msix-uio\n",
                        state.header.generation,
                        state.devices[0].controller_driver,
                        state.devices[0].name,
                        state.devices[0].capacity_sectors,
                        state.devices[0].logical_block_size,
                        state.devices[0].physical_block_size,
                        state.header.features,
                        state.header.extra_disks + 1U);
                }
                poll_until_ns = monotonic_ns() + BLOCK_IDLE_POLL_NS;
                idle_spin_iter = 0U;
                continue;
            }
            if (poll_until_ns != 0ULL &&
                ((++idle_spin_iter & 3U) != 0U ||
                 monotonic_ns() < poll_until_ns)) {
                for (unsigned i = 0U; i < 64U; ++i)
                    block_cpu_relax();
                continue;
            }
            poll_until_ns = 0ULL;
            idle_spin_iter = 0U;
            store_suppress_word(state.transport.base,
                                REQ_DOORBELL_SUPPRESSED_OFFSET, 0U);
            req_suppressed = false;
            wc_full_fence();
            req_producer = load_cursor(state.transport.base,
                                       REQUEST_PRODUCER_OFFSET,
                                       __ATOMIC_ACQUIRE);
            if (!valid_cursor_pair(req_producer, cached_req_consumer)) {
                errno = EPROTO;
                goto out;
            }
            if (cached_req_consumer != req_producer) {
                poll_until_ns = monotonic_ns() + BLOCK_IDLE_POLL_NS;
                continue;
            }
            do {
                count = read(state.transport.uio_fd, &event_count,
                             sizeof(event_count));
            } while (count < 0 && errno == EINTR && !stop_requested);
            if (stop_requested)
                break;
            if (count != (ssize_t)sizeof(event_count) || event_count == 0U) {
                if (count >= 0)
                    errno = EIO;
                goto out;
            }
        }
    }
    result = 0;
out:
    if (result != 0)
        relay_log("rustos-dvm-block: revoked stage=%s errno=%d\n",
                  failed_stage, errno);
    if (lock_fd >= 0 && !watchdog_worker)
        withdraw_ready(&state);
    for (unsigned int disk = 0U; disk < DVM_BLOCK_MAX_DISKS; disk++)
        close_block_device(&state.devices[disk]);
    close_transport(&state.transport);
    if (lock_fd >= 0)
        close(lock_fd);
    return result;
}

static void put_request(struct relay_state *state, uint64_t cursor,
                        uint64_t generation, uint32_t operation,
                        uint64_t sector, uint32_t length)
{
    uint8_t *record = (uint8_t *)state->transport.base +
                      DVM_BLOCK_REQUEST_RING_OFFSET +
                      (cursor % DVM_BLOCK_QUEUE_DEPTH) * DVM_BLOCK_RECORD_BYTES;

    memset(record, 0, DVM_BLOCK_RECORD_BYTES);
    write_le64(record, generation);
    write_le64(record + 8U, cursor + 1U);
    write_le32(record + 24U, operation);
    write_le32(record + 32U, (uint32_t)(cursor % DVM_BLOCK_QUEUE_DEPTH));
    write_le64(record + 40U, sector);
    write_le32(record + 48U, length);
}

/* Read-ahead planning must merge only adjacent reads, stop at anything that is
 * not a well-formed read of the current generation, and never invent a range
 * the request ring did not publish. */
static int selftest_prefetch_plan(struct relay_state *state)
{
    struct prefetch_range ranges[DVM_BLOCK_QUEUE_DEPTH];
    uint64_t through = 0U;
    uint32_t disk = 0U;
    size_t count;

    put_request(state, 0U, 7U, DVM_BLOCK_OP_READ, 0U, 4096U);
    put_request(state, 1U, 7U, DVM_BLOCK_OP_READ, 8U, 4096U);
    put_request(state, 2U, 7U, DVM_BLOCK_OP_READ, 16U, 4096U);
    put_request(state, 3U, 7U, DVM_BLOCK_OP_READ, 40U, 4096U);
    put_request(state, 4U, 7U, DVM_BLOCK_OP_WRITE, 56U, 4096U);
    put_request(state, 5U, 7U, DVM_BLOCK_OP_READ, 64U, 4096U);
    count = plan_prefetch(state, 0U, 6U, ranges, &through, &disk);
    if (count != 2U || through != 4U || ranges[0].offset != 0U ||
        ranges[0].bytes != 3U * 4096U || ranges[1].offset != 40U * 512U ||
        ranges[1].bytes != 4096U)
        return -1;
    /* A scan that starts after the merged head keeps the same tail ranges. */
    count = plan_prefetch(state, 2U, 4U, ranges, &through, &disk);
    if (count != 2U || through != 4U || ranges[0].offset != 16U * 512U ||
        ranges[0].bytes != 4096U)
        return -1;
    /* A wrong-generation, oversized or out-of-capacity record ends the scan. */
    put_request(state, 1U, 9U, DVM_BLOCK_OP_READ, 8U, 4096U);
    count = plan_prefetch(state, 0U, 3U, ranges, &through, &disk);
    if (count != 1U || through != 1U || ranges[0].bytes != 4096U)
        return -1;
    put_request(state, 1U, 7U, DVM_BLOCK_OP_READ, 8U,
                DVM_BLOCK_DATA_SLOT_BYTES + 4096U);
    if (plan_prefetch(state, 1U, 2U, ranges, &through, &disk) != 0U || through != 1U)
        return -1;
    put_request(state, 1U, 7U, DVM_BLOCK_OP_READ, 4096U, 4096U);
    if (plan_prefetch(state, 1U, 2U, ranges, &through, &disk) != 0U || through != 1U)
        return -1;
    /* Reads of another disk are never merged into the scanned disk's ranges:
     * the scan ends at the first disk change and reports the disk it covered. */
    state->header.extra_disks = 1U;
    state->header.disks[1].capacity_sectors = 4096U;
    state->header.disks[1].logical_block_size = 4096U;
    state->header.disks[1].physical_block_size = 4096U;
    state->header.disks[1].features = DVM_BLOCK_FEATURE_FLUSH;
    put_request(state, 0U, 7U, DVM_BLOCK_OP_READ, 0U, 4096U);
    put_request(state, 1U, 7U, DVM_BLOCK_OP_READ, 8U, 4096U);
    put_request(state, 2U, 7U, DVM_BLOCK_OP_READ, 16U, 4096U);
    write_le32((uint8_t *)state->transport.base +
                   DVM_BLOCK_REQUEST_RING_OFFSET + 2U * DVM_BLOCK_RECORD_BYTES + 36U,
               1U);
    count = plan_prefetch(state, 0U, 3U, ranges, &through, &disk);
    if (count != 1U || through != 2U || disk != 0U ||
        ranges[0].bytes != 2U * 4096U)
        return -1;
    count = plan_prefetch(state, 2U, 3U, ranges, &through, &disk);
    if (count != 1U || through != 3U || disk != 1U ||
        ranges[0].offset != 16U * 512U)
        return -1;
    /* A disk past the signed table ends the scan before anything is offered. */
    write_le32((uint8_t *)state->transport.base +
                   DVM_BLOCK_REQUEST_RING_OFFSET + 2U * DVM_BLOCK_RECORD_BYTES + 36U,
               2U);
    if (plan_prefetch(state, 2U, 3U, ranges, &through, &disk) != 0U ||
        through != 2U)
        return -1;
    state->header.extra_disks = 0U;
    /* An implausible cursor span is refused instead of walked. */
    if (plan_prefetch(state, 0U, DVM_BLOCK_QUEUE_DEPTH + 1U, ranges, &through, &disk) != 0U ||
        through != 0U)
        return -1;

    /* Issue against a real descriptor: counters advance once per range and the
     * cursor never revisits an examined record. */
    put_request(state, 0U, 7U, DVM_BLOCK_OP_READ, 0U, 4096U);
    put_request(state, 1U, 7U, DVM_BLOCK_OP_READ, 8U, 4096U);
    put_request(state, 2U, 7U, DVM_BLOCK_OP_READ, 16U, 4096U);
    store_cursor(state->transport.base, REQUEST_CONSUMER_OFFSET, 0U,
                 __ATOMIC_RELEASE);
    store_cursor(state->transport.base, REQUEST_PRODUCER_OFFSET, 3U,
                 __ATOMIC_RELEASE);
    state->prefetched_through = 0U;
    prefetch_pending_reads(state, 0U);
    if (state->stats.prefetch_calls != 1U ||
        state->stats.prefetch_bytes != 3U * 4096U ||
        state->prefetched_through != 3U)
        return -1;
    prefetch_pending_reads(state, 0U);
    if (state->stats.prefetch_calls != 1U)
        return -1;
    store_cursor(state->transport.base, REQUEST_PRODUCER_OFFSET, 0U,
                 __ATOMIC_RELEASE);
    state->prefetched_through = 0U;
    memset(&state->stats, 0, sizeof(state->stats));
    return 0;
}

/* Pause a worker after its final quarantine check, then quarantine before
 * it sends the prepared completion. Only the supervisor owns the cursor. */
static int selftest_quarantine_publication(void)
{
    struct relay_state state = {0};
    struct watchdog_event event = {.request_id = 1U};
    int sockets[2] = {-1, -1};
    int status = 0;
    int result = -1;
    pid_t child = -1;
    char byte;
    state.transport.base = mmap(NULL, DVM_BLOCK_APERTURE_BYTES, PROT_READ | PROT_WRITE,
                                MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    state.quarantined = mmap(NULL, sizeof(*state.quarantined), PROT_READ | PROT_WRITE,
                             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (state.transport.base == MAP_FAILED || state.quarantined == MAP_FAILED)
        goto out;
    atomic_init(state.quarantined, false);
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) != 0)
        goto out;
    child = fork();
    if (child < 0) goto out;
    if (child == 0) {
        close(sockets[0]);
        if (atomic_load_explicit(state.quarantined, memory_order_acquire) ||
            send(sockets[1], "R", 1, MSG_NOSIGNAL) != 1 ||
            read(sockets[1], &byte, 1) != 1 ||
            watchdog_event_send(sockets[1], &event) != 0)
            _exit(1);
        _exit(0);
    }
    close(sockets[1]); sockets[1] = -1;
    if (read(sockets[0], &byte, 1) != 1 || byte != 'R') goto out;
    atomic_store_explicit(state.quarantined, true, memory_order_release);
    if (send(sockets[0], "G", 1, MSG_NOSIGNAL) != 1 ||
        read(sockets[0], &event, sizeof(event)) != (ssize_t)sizeof(event) ||
        publish_watchdog_completion(&state, &event) == 0 ||
        load_cursor(state.transport.base, COMPLETION_PRODUCER_OFFSET, __ATOMIC_ACQUIRE) != 0U ||
        load_cursor(state.transport.base, REQUEST_CONSUMER_OFFSET, __ATOMIC_ACQUIRE) != 0U ||
        waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        goto out;
    child = -1;
    result = 0;
out:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (sockets[0] >= 0) close(sockets[0]);
    if (sockets[1] >= 0) close(sockets[1]);
    if (state.transport.base != NULL && state.transport.base != MAP_FAILED)
        munmap((void *)state.transport.base, DVM_BLOCK_APERTURE_BYTES);
    if (state.quarantined != NULL && state.quarantined != MAP_FAILED)
        munmap(state.quarantined, sizeof(*state.quarantined));
    return result;
}

static void selftest_identity(struct controller_identity *identity,
                              uint32_t pci_class, uint32_t vendor,
                              const char *pci_driver, unsigned int children,
                              uint32_t virtio_device,
                              const char *virtio_driver)
{
    memset(identity, 0, sizeof(*identity));
    identity->pci_class = pci_class;
    identity->pci_vendor = vendor;
    snprintf(identity->pci_driver, sizeof(identity->pci_driver), "%s",
             pci_driver);
    identity->virtio_children = children;
    identity->virtio_device = virtio_device;
    snprintf(identity->virtio_driver, sizeof(identity->virtio_driver), "%s",
             virtio_driver);
}

/* The admitted controller class set is closed: AHCI and NVMe by class code and
 * bound driver, virtio-blk by virtio device type and bound driver. Anything
 * else, including other virtio devices and ambiguous virtio functions, must not
 * classify. */
static int selftest_controller_classes(void)
{
    struct controller_identity identity;
    const char *admitted;

    selftest_identity(&identity, 0x010601U, 0x8086U, "ahci", 0U, 0U, "");
    admitted = classify_storage_controller(&identity);
    if (admitted == NULL || strcmp(admitted, "ahci") != 0)
        return -1;
    selftest_identity(&identity, 0x010802U, 0x144dU, "nvme", 0U, 0U, "");
    admitted = classify_storage_controller(&identity);
    if (admitted == NULL || strcmp(admitted, "nvme") != 0)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1af4U, "virtio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    admitted = classify_storage_controller(&identity);
    if (admitted == NULL || strcmp(admitted, "virtio_blk") != 0 ||
        strlen(admitted) >= sizeof(((struct block_device *)0)->controller_driver))
        return -1;

    /* Cloud Hypervisor presents virtio-blk as other mass storage. */
    selftest_identity(&identity, 0x018000U, 0x1af4U, "virtio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    admitted = classify_storage_controller(&identity);
    if (admitted == NULL || strcmp(admitted, "virtio_blk") != 0)
        return -1;
    selftest_identity(&identity, 0x018000U, 0x1af4U, "virtio-pci", 1U, 8U,
                      "virtio_scsi");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x018000U, 0x1234U, "virtio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x018000U, 0x1af4U, "vfio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x018000U, 0x1af4U, "virtio-pci", 2U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;

    /* AHCI or NVMe class bound to a different driver is not that class. */
    selftest_identity(&identity, 0x010601U, 0x8086U, "pata_acpi", 0U, 0U, "");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010802U, 0x144dU, "vfio-pci", 0U, 0U, "");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    /* Another virtio device type, a non-virtio vendor, a foreign PCI driver,
     * an unbound or foreign virtio driver, and ambiguous children all fail. */
    selftest_identity(&identity, 0x010000U, 0x1af4U, "virtio-pci", 1U, 8U,
                      "virtio_scsi");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1234U, "virtio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1af4U, "vfio-pci", 1U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1af4U, "virtio-pci", 1U,
                      VIRTIO_ID_BLOCK, "");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1af4U, "virtio-pci", 2U,
                      VIRTIO_ID_BLOCK, "virtio_blk");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x010000U, 0x1af4U, "virtio-pci", 0U, 0U, "");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    /* Legacy IDE and unrelated classes are not admitted. */
    selftest_identity(&identity, 0x010185U, 0x8086U, "ata_piix", 0U, 0U, "");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    selftest_identity(&identity, 0x020000U, 0x1af4U, "virtio-pci", 1U, 1U,
                      "virtio_net");
    if (classify_storage_controller(&identity) != NULL)
        return -1;
    return 0;
}

/* Request validation is parameterised by the signed logical block size: every
 * size the protocol admits works, none is special-cased, and read-only media
 * admits only reads and the media barrier. */
/* Requests are admitted against the disk they name: its own capacity, block
 * size, features and read-only bit, and never a disk past the signed table. */
static int selftest_multi_disk_admission(void)
{
    struct relay_state state;
    struct block_request request;

    memset(&state, 0, sizeof(state));
    state.header.queue_depth = DVM_BLOCK_QUEUE_DEPTH;
    state.header.data_slot_bytes = DVM_BLOCK_DATA_SLOT_BYTES;
    state.header.generation = 3U;
    state.header.capacity_sectors = 4096U;
    state.header.logical_block_size = 512U;
    state.header.physical_block_size = 512U;
    state.header.features = DVM_BLOCK_FEATURE_FLUSH;
    state.header.extra_disks = 2U;
    state.header.disks[1].capacity_sectors = 64U;
    state.header.disks[1].logical_block_size = 4096U;
    state.header.disks[1].physical_block_size = 4096U;
    state.header.disks[1].features = DVM_BLOCK_FEATURE_FLUSH;
    state.header.disks[1].flags = DVM_BLOCK_FLAG_READ_ONLY;
    state.header.disks[2].capacity_sectors = 128U;
    state.header.disks[2].logical_block_size = 512U;
    state.header.disks[2].physical_block_size = 512U;
    state.header.disks[2].features = DVM_BLOCK_FEATURE_FLUSH;
    request = (struct block_request){
        .generation = 3U,
        .request_id = 1U,
        .operation = DVM_BLOCK_OP_READ,
        .disk = 1U,
        .sector = 56U,
        .data_len = 4096U,
    };
    /* Last block of the 64-sector disk 1, which disk 0's 4096 sectors would
     * also admit, and a read one block further is past disk 1's end. */
    if (!valid_request(&state, &request, 0U))
        return -1;
    request.sector = 64U;
    if (valid_request(&state, &request, 0U))
        return -1;
    request.disk = 0U;
    if (!valid_request(&state, &request, 0U))
        return -1;
    /* Disk 1 is read-only, disk 2 is writable, disk 3 does not exist. */
    request.operation = DVM_BLOCK_OP_WRITE;
    request.operation_id = 1U;
    request.sector = 8U;
    request.disk = 1U;
    if (valid_request(&state, &request, 0U))
        return -1;
    request.disk = 2U;
    request.data_len = 512U;
    if (!valid_request(&state, &request, 0U))
        return -1;
    request.disk = 3U;
    if (valid_request(&state, &request, 0U))
        return -1;
    /* Flush is per-disk too, and an unsigned disk is never reachable. */
    request.operation = DVM_BLOCK_OP_FLUSH;
    request.sector = 0U;
    request.data_len = 0U;
    request.disk = 2U;
    if (!valid_request(&state, &request, 0U))
        return -1;
    request.disk = 0xffffffffU;
    if (valid_request(&state, &request, 0U))
        return -1;
    return 0;
}

static int selftest_geometry_and_read_only(void)
{
    static const uint32_t block_sizes[] = {512U, 1024U, 2048U, 4096U};
    size_t index;

    for (index = 0U; index < sizeof(block_sizes) / sizeof(block_sizes[0]);
         index++) {
        struct relay_state state;
        struct block_request request;
        uint32_t block = block_sizes[index];
        uint32_t sectors_per_block = block / 512U;

        memset(&state, 0, sizeof(state));
        state.header.queue_depth = DVM_BLOCK_QUEUE_DEPTH;
        state.header.data_slot_bytes = DVM_BLOCK_DATA_SLOT_BYTES;
        state.header.generation = 3U;
        state.header.capacity_sectors = 4096U;
        state.header.logical_block_size = block;
        state.header.physical_block_size = block;
        state.header.features = DVM_BLOCK_FEATURE_FLUSH;
        state.header.flags = DVM_BLOCK_FLAG_READ_ONLY;
        state.devices[0].read_only = true;
        request = (struct block_request){
            .generation = 3U,
            .request_id = 1U,
            .operation = DVM_BLOCK_OP_READ,
            .data_slot = 0U,
            .sector = sectors_per_block,
            .data_len = block,
        };
        if (!valid_request(&state, &request, 0U))
            return -1;
        /* Misaligned length or sector is invalid for this block size. */
        request.data_len = block + (block > 512U ? 512U : 1U);
        if (valid_request(&state, &request, 0U))
            return -1;
        request.data_len = block;
        if (block > 512U) {
            request.sector = 1U;
            if (valid_request(&state, &request, 0U))
                return -1;
            request.sector = sectors_per_block;
        }
        /* Read-only media: the media barrier is admitted... */
        request.operation = DVM_BLOCK_OP_FLUSH;
        request.operation_id = 1U;
        request.sector = 0U;
        request.data_len = 0U;
        if (!valid_request(&state, &request, 0U))
            return -1;
        /* ...but no mutation is, even with a writable-looking feature word. */
        state.header.features |= DVM_BLOCK_FEATURE_FUA |
                                 DVM_BLOCK_FEATURE_DISCARD |
                                 DVM_BLOCK_FEATURE_WRITE_ZEROES;
        request.operation = DVM_BLOCK_OP_WRITE;
        request.flags = 0U;
        request.sector = sectors_per_block;
        request.data_len = block;
        if (valid_request(&state, &request, 0U))
            return -1;
        request.operation = DVM_BLOCK_OP_DISCARD;
        if (valid_request(&state, &request, 0U))
            return -1;
        request.operation = DVM_BLOCK_OP_WRITE_ZEROES;
        if (valid_request(&state, &request, 0U))
            return -1;
        /* The same write is admitted once the device is writable. */
        state.devices[0].read_only = false;
        state.header.flags = 0U;
        request.operation = DVM_BLOCK_OP_WRITE;
        if (!valid_request(&state, &request, 0U))
            return -1;
    }
    return selftest_multi_disk_admission();
}

static int selftest_write_fast_paths(void)
{
    if (extended_write_snapshot(7, 8, 12, 10) != 10 ||
        extended_write_snapshot(7, 8, 9, 10) != 9 ||
        extended_write_snapshot(7, 8, 72, 10) != 8 ||
        extended_write_snapshot(7, 8, 6, 10) != 8 ||
        extended_write_snapshot(7, 8, 9, 8) != 8)
        return -1;
    return 0;
}

static int selftest_uring_slots_and_batch(void)
{
    uint64_t mask = 0U;
    uint32_t s0 = 99U, s1 = 99U, s2 = 99U;

    if (!uring_alloc_slots(&mask, 4U, &s0) || s0 != 0U)
        return -1;
    if (!uring_alloc_slots(&mask, 8U, &s1) || s1 != 4U)
        return -1;
    uring_free_slots(&mask, s0, 4U);
    if (!uring_alloc_slots(&mask, 5U, &s2) || s2 != 12U)
        return -1;
    if (!uring_alloc_slots(&mask, 4U, &s0) || s0 != 0U)
        return -1;
    uring_free_slots(&mask, 0U, 4U);
    uring_free_slots(&mask, 4U, 8U);
    uring_free_slots(&mask, 12U, 5U);
    if (mask != 0U)
        return -1;
    if (!uring_alloc_slots(&mask, 64U, &s0) || s0 != 0U || mask != UINT64_MAX)
        return -1;
    if (uring_alloc_slots(&mask, 1U, &s1))
        return -1;
    uring_free_slots(&mask, 0U, 64U);
    if (mask != 0U)
        return -1;

#ifdef DVM_BLOCK_HAVE_IO_URING
    {
        struct relay_state state;
        struct read_uring ring;
        int sockets[2] = {-1, -1};
        int doorbell[2] = {-1, -1};
        pid_t sup = -1;
        int status = 0;
        FILE *backing = NULL;
        uint8_t disk_bytes[4U * 4096U];
        uint64_t req_cons = 0U;
        uint64_t req_prod = 4U;
        uint64_t comp_prod = 0U;
        int rc = -1;

        memset(&state, 0, sizeof(state));
        memset(&ring, 0, sizeof(ring));
        ring.fd = -1;
        state.transport.base = mmap(NULL, DVM_BLOCK_APERTURE_BYTES,
                                    PROT_READ | PROT_WRITE,
                                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        state.transport.bytes = DVM_BLOCK_APERTURE_BYTES;
        state.quarantined = mmap(NULL, sizeof(*state.quarantined),
                                 PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (state.transport.base == MAP_FAILED ||
            state.quarantined == MAP_FAILED)
            goto uring_out;
        atomic_init(state.quarantined, false);
        backing = tmpfile();
        if (backing == NULL)
            goto uring_out;
        for (size_t i = 0U; i < sizeof(disk_bytes); i++)
            disk_bytes[i] = (uint8_t)((i * 31U + 7U) & 0xffU);
        if (pwrite(fileno(backing), disk_bytes, sizeof(disk_bytes), 0) !=
            (ssize_t)sizeof(disk_bytes))
            goto uring_out;
        state.devices[0].fd = fileno(backing);
        state.header.queue_depth = DVM_BLOCK_QUEUE_DEPTH;
        state.header.data_slot_bytes = DVM_BLOCK_DATA_SLOT_BYTES;
        state.header.generation = 7U;
        state.header.capacity_sectors = 128U;
        state.header.logical_block_size = 4096U;
        state.header.physical_block_size = 4096U;
        state.header.features = DVM_BLOCK_FEATURE_FLUSH;
        state.header.flags =
            DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;

        if (!read_uring_ensure(&ring, &state)) {
            /* Environment disallows io_uring: fallback path is valid. */
            rc = 0;
            goto uring_out;
        }
        /* Queue 3 contiguous reads (coalesced into 1 SQE) + 1 non-contiguous
         * read (2nd SQE, re-reading sector 0), and supervise them with batched
         * watchdog events. */
        put_request(&state, 0U, 7U, DVM_BLOCK_OP_READ, 0U, 4096U);
        put_request(&state, 1U, 7U, DVM_BLOCK_OP_READ, 8U, 4096U);
        put_request(&state, 2U, 7U, DVM_BLOCK_OP_READ, 16U, 4096U);
        put_request(&state, 3U, 7U, DVM_BLOCK_OP_READ, 0U, 4096U);
        store_cursor(state.transport.base, REQUEST_PRODUCER_OFFSET, 4U,
                     __ATOMIC_RELEASE);
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
                       sockets) != 0 ||
            pipe(doorbell) != 0)
            goto uring_out;
        state.transport.uio_fd = doorbell[1];
        sup = fork();
        if (sup < 0)
            goto uring_out;
        if (sup == 0) {
            close(sockets[1]);
            supervise_worker(&state, sockets[0], getppid(), 5000U);
            _exit(2);
        }
        close(sockets[0]);
        sockets[0] = -1;
        state.watchdog_fd = sockets[1];
        if (drain_reads_uring(&state, &ring, &req_cons, &req_prod,
                              DVM_BLOCK_QUEUE_DEPTH, &comp_prod) != 0)
            goto uring_out;
        if (req_cons != 4U || comp_prod != 4U ||
            load_cursor(state.transport.base, REQUEST_CONSUMER_OFFSET,
                        __ATOMIC_ACQUIRE) != 4U ||
            load_cursor(state.transport.base, COMPLETION_PRODUCER_OFFSET,
                        __ATOMIC_ACQUIRE) != 4U)
            goto uring_out;
        for (uint32_t s = 0U; s < 4U; s++) {
            const volatile uint8_t *slot =
                state.transport.base + DVM_BLOCK_DATA_OFFSET +
                (uint64_t)s * DVM_BLOCK_DATA_SLOT_BYTES;
            size_t expect_off = (s == 3U) ? 0U : (size_t)s * 4096U;
            if (memcmp((const void *)slot, disk_bytes + expect_off,
                       4096U) != 0)
                goto uring_out;
        }
        rc = 0;
uring_out:
        if (sup > 0) {
            (void)kill(sup, SIGKILL);
            (void)waitpid(sup, &status, 0);
        }
        if (sockets[0] >= 0)
            close(sockets[0]);
        if (sockets[1] >= 0)
            close(sockets[1]);
        if (doorbell[0] >= 0)
            close(doorbell[0]);
        if (doorbell[1] >= 0)
            close(doorbell[1]);
        read_uring_destroy(&ring);
        if (backing != NULL)
            fclose(backing);
        if (state.transport.base != NULL &&
            state.transport.base != MAP_FAILED)
            munmap((void *)state.transport.base, DVM_BLOCK_APERTURE_BYTES);
        if (state.quarantined != NULL && state.quarantined != MAP_FAILED)
            munmap(state.quarantined, sizeof(*state.quarantined));
        if (rc != 0)
            return -1;
    }
#endif
    return 0;
}

static int selftest(void)
{
    struct relay_state state;
    struct block_request write_request;
    struct block_request read_request;
    struct block_request flush_request;
    struct block_completion completion;
    volatile uint8_t *write_slot;
    volatile uint8_t *read_slot;
    uint8_t expected[4096];
    uint8_t actual[4096];
    FILE *backing = NULL;
    size_t index;
    int result = 1;

    if (selftest_write_fast_paths() != 0)
        return 1;
    memset(&state, 0, sizeof(state));
    state.transport.base = calloc(1U, DVM_BLOCK_APERTURE_BYTES);
    state.transport.bytes = DVM_BLOCK_APERTURE_BYTES;
    state.devices[0].fd = -1;
    if (state.transport.base == NULL)
        return 1;
    backing = tmpfile();
    if (backing == NULL ||
        ftruncate(fileno(backing), 128U * 512U) != 0)
        goto out;
    state.devices[0].fd = fileno(backing);
    state.header.region_bytes = DVM_BLOCK_APERTURE_BYTES;
    state.header.queue_depth = DVM_BLOCK_QUEUE_DEPTH;
    state.header.data_slot_bytes = DVM_BLOCK_DATA_SLOT_BYTES;
    state.header.features =
        DVM_BLOCK_FEATURE_FLUSH | DVM_BLOCK_FEATURE_FUA;
    state.header.generation = 7U;
    state.header.capacity_sectors = 128U;
    state.header.logical_block_size = 4096U;
    state.header.physical_block_size = 4096U;
    state.header.flags =
        DVM_BLOCK_FLAG_RUSTOS_READY | DVM_BLOCK_FLAG_DVM_READY;

    for (index = 0U; index < sizeof(expected); index++)
        expected[index] = (uint8_t)(index ^ 0x5aU);
    write_slot = state.transport.base + DVM_BLOCK_DATA_OFFSET;
    memcpy((void *)write_slot, expected, sizeof(expected));
    write_request = (struct block_request){
        .generation = 7U,
        .request_id = 1U,
        .operation_id = 1U,
        .operation = DVM_BLOCK_OP_WRITE,
        .flags = DVM_BLOCK_REQUEST_FLAG_FUA,
        .data_slot = 0U,
        .sector = 8U,
        .data_len = sizeof(expected),
    };
    if (!valid_request(&state, &write_request, 0U))
        goto out;
    state.last_request_id = write_request.request_id;
    state.last_operation_id = write_request.operation_id;
    if (execute_request(&state, &write_request, &completion) != 0 ||
        completion.status != DVM_BLOCK_STATUS_SUCCESS ||
        completion.completed_bytes != sizeof(expected) ||
        completion.durable_through_operation_id != 1U ||
        pread(state.devices[0].fd, actual, sizeof(actual), 4096) !=
            (ssize_t)sizeof(actual) ||
        memcmp(actual, expected, sizeof(actual)) != 0)
        goto out;

    read_slot =
        state.transport.base + DVM_BLOCK_DATA_OFFSET +
        DVM_BLOCK_DATA_SLOT_BYTES;
    memset((void *)read_slot, 0, sizeof(expected));
    read_request = (struct block_request){
        .generation = 7U,
        .request_id = 2U,
        .operation_id = 0U,
        .operation = DVM_BLOCK_OP_READ,
        .flags = 0U,
        .data_slot = 1U,
        .sector = 8U,
        .data_len = sizeof(expected),
    };
    if (!valid_request(&state, &read_request, 1U))
        goto out;
    state.last_request_id = read_request.request_id;
    if (execute_request(&state, &read_request, &completion) != 0 ||
        completion.status != DVM_BLOCK_STATUS_SUCCESS ||
        completion.durable_through_operation_id != 0U ||
        memcmp((const void *)read_slot, expected, sizeof(expected)) != 0)
        goto out;

    flush_request = (struct block_request){
        .generation = 7U,
        .request_id = 3U,
        .operation_id = 2U,
        .operation = DVM_BLOCK_OP_FLUSH,
        .flags = 0U,
        .data_slot = 2U,
        .sector = 0U,
        .data_len = 0U,
    };
    if (!valid_request(&state, &flush_request, 2U))
        goto out;
    state.last_request_id = flush_request.request_id;
    state.last_operation_id = flush_request.operation_id;
    if (execute_request(&state, &flush_request, &completion) != 0 ||
        completion.status != DVM_BLOCK_STATUS_SUCCESS ||
        completion.completed_bytes != 0U ||
        completion.durable_through_operation_id != 2U)
        goto out;

    if (selftest_controller_classes() != 0)
        goto out;
    if (selftest_geometry_and_read_only() != 0)
        goto out;
    if (selftest_prefetch_plan(&state) != 0)
        goto out;
    if (selftest_quarantine_publication() != 0)
        goto out;
    if (selftest_uring_slots_and_batch() != 0)
        goto out;
    result = 0;
out:
    if (backing != NULL)
        fclose(backing);
    free((void *)state.transport.base);
    if (result == 0)
        relay_log("rustos-dvm-block: selftest passed\n");
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "serve") == 0)
        return serve();
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    {
        fprintf(stderr, "usage: %s {serve|selftest}\n", argv[0]);
        return 2;
    }
}
