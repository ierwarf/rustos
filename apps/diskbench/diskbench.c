/* Identical buffered FAT workloads in RustOS and the direct Linux KVM control. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#ifdef DISKBENCH_LINUX_INIT
#include <sys/mount.h>
#include <sys/reboot.h>
#else
#include "../common/rustos_debug.h"
#endif

#define SIZE (16 * 1024 * 1024)
#define CHUNK (128 * 1024)
#define BLOCK 4096
#define PAGES (SIZE / BLOCK)
#define RANDOM_OPS 512
#define DIRS 16
#define FILES_PER_DIR 64
#define SMALL_FILES (DIRS * FILES_PER_DIR)
#define SEED "/partitions/C/dbench.in"
#define OUTPUT "/partitions/C/dbench.out"
#define MSDOS_MAGIC 0x4d44

static uint64_t input[SIZE / sizeof(uint64_t)];
static uint64_t output[SIZE / sizeof(uint64_t)];

static void report(const char *line) {
#ifdef DISKBENCH_LINUX_INIT
    fputs(line, stdout);
    fflush(stdout);
#else
    (void)rustos_debug_write(line, strlen(line));
#endif
}

static int fail(const char *stage) {
    char line[128];
    snprintf(line, sizeof(line), "diskbench: FAIL stage=%s errno=%d\n", stage, errno);
    report(line);
    return 1;
}

static uint64_t now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        fail("clock");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int transfer(int fd, void *buffer, int writing) {
    unsigned char *data = buffer;
    for (size_t offset = 0; offset < SIZE;) {
        size_t count = CHUNK - offset % CHUNK;
        ssize_t n = writing ? write(fd, data + offset, count) : read(fd, data + offset, count);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n == 0)
                errno = EIO;
            return -1;
        }
        offset += (size_t)n;
    }
    return 0;
}

static uint64_t step(uint64_t *state) {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

/* offset < 0 means a sequential read/write on an open description. */
static int exact_io(int fd, void *buf, size_t len, off_t offset, int writing) {
    unsigned char *bytes = buf;
    for (size_t done = 0; done < len;) {
        ssize_t n;
        if (offset < 0)
            n = writing ? write(fd, bytes + done, len - done) : read(fd, bytes + done, len - done);
        else
            n = writing ? pwrite(fd, bytes + done, len - done, offset + (off_t)done)
                        : pread(fd, bytes + done, len - done, offset + (off_t)done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            if (n == 0)
                errno = EIO;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int write_file(const char *path, uint64_t *io_ns, uint64_t *sync_ns) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
        return fail("write-open");
    uint64_t start = now();
    if (transfer(fd, input, 1) != 0)
        return fail("write");
    uint64_t end = now();
    if (fsync(fd) != 0)
        return fail("fsync");
    *sync_ns = now() - end;
    *io_ns = end - start;
    if (close(fd) != 0)
        return fail("write-close");
    return 0;
}

static int read_file(int fd, uint64_t *io_ns) {
    struct stat st;
    if (fstat(fd, &st) != 0)
        return fail("fstat");
    if (st.st_size != SIZE) {
        errno = EIO;
        return fail("length");
    }
    /* Do not count the first touch of app buffers as storage I/O. */
    /* Volatile page touches survive dead-store elimination before read(). */
    for (size_t i = 0; i < SIZE; i += 4096)
        ((volatile unsigned char *)output)[i] = 0;
    uint64_t start = now();
    if (transfer(fd, output, 0) != 0)
        return fail("read");
    *io_ns = now() - start;
    if (close(fd) != 0)
        return fail("read-close");
    if (memcmp(input, output, sizeof(input)) != 0) {
        errno = EIO;
        return fail("data");
    }
    return 0;
}

static int compare_ns(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

/* Same unique offsets for both operations and OSes, QD1, buffered. Reads
 * follow the sequential passes; writes overwrite the allocated OUTPUT file. */
static int random_io(int writing) {
    unsigned order[PAGES];
    uint64_t lat[RANDOM_OPS];
    uint64_t state = UINT64_C(0xa243bb04fc67d102);
    unsigned char *buf = (unsigned char *)(writing ? input : output);
    const unsigned char *expected = (const unsigned char *)input;
    for (unsigned i = 0; i < PAGES; ++i)
        order[i] = i;
    for (unsigned i = 0; i < RANDOM_OPS; ++i) {
        unsigned j = i + step(&state) % (PAGES - i);
        unsigned tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
        unsigned char *page = buf + order[i] * BLOCK;
        if (writing) {
            for (size_t k = 0; k < BLOCK; ++k)
                page[k] ^= 0xa5;
        } else {
            for (size_t k = 0; k < BLOCK; ++k)
                page[k] = expected[order[i] * BLOCK + k] ^ 0xff;
        }
    }
    int fd = open(writing ? OUTPUT : SEED, writing ? O_WRONLY : O_RDONLY);
    if (fd < 0)
        return fail("random-open");
    uint64_t start = now();
    for (unsigned i = 0; i < RANDOM_OPS; ++i) {
        off_t offset = (off_t)order[i] * BLOCK;
        uint64_t op = now();
        if (exact_io(fd, buf + offset, BLOCK, offset, writing) != 0)
            return fail(writing ? "random-pwrite" : "random-pread");
        lat[i] = now() - op;
    }
    uint64_t end = now(), sync_ns = 0;
    if (writing) {
        if (fsync(fd) != 0)
            return fail("random-fsync");
        sync_ns = now() - end;
    }
    if (close(fd) != 0)
        return fail("random-close");
    if (!writing) {
        for (unsigned i = 0; i < RANDOM_OPS; ++i) {
            size_t offset = (size_t)order[i] * BLOCK;
            if (memcmp(buf + offset, expected + offset, BLOCK) != 0) {
                errno = EIO;
                return fail("random-data");
            }
        }
    }
    qsort(lat, RANDOM_OPS, sizeof(lat[0]), compare_ns);
    char line[224];
    snprintf(line, sizeof(line), "diskbench: random-%s ops=%d block=%d io_ns=%" PRIu64
             " p99_ns=%" PRIu64 " fsync_ns=%" PRIu64 "\n", writing ? "write" : "read",
             RANDOM_OPS, BLOCK, end - start, lat[(RANDOM_OPS * 99 + 99) / 100 - 1], sync_ns);
    report(line);
    return 0;
}

static size_t small_size(unsigned index) {
    return 512U << (index % 4);
}

static void fill_small(unsigned char *buffer, size_t len, unsigned index) {
    uint64_t state = UINT64_C(0xba048d1a9ec29bf8) ^ index;
    for (size_t i = 0; i < len; ++i)
        buffer[i] = (unsigned char)step(&state);
}

static int small_files(int seed) {
    uint64_t bytes = 0;
    unsigned char buf[BLOCK], expected[BLOCK];
    char source[64], dest[64];
    uint64_t start = now();
    for (unsigned dir = 0; dir < DIRS; ++dir) {
        snprintf(dest, sizeof(dest), "/partitions/C/db%c%02u", seed ? 's' : 'd', dir);
        if (mkdir(dest, 0700) != 0)
            return fail("small-mkdir");
        for (unsigned file = 0; file < FILES_PER_DIR; ++file) {
            unsigned index = dir * FILES_PER_DIR + file;
            size_t len = small_size(index);
            if (seed) {
                fill_small(buf, len, index);
            } else {
                snprintf(source, sizeof(source), "/partitions/C/dbs%02u/f%02u.bin", dir, file);
                int src = open(source, O_RDONLY);
                if (src < 0 || exact_io(src, buf, len, -1, 0) != 0 || close(src) != 0)
                    return fail("small-read");
            }
            snprintf(dest, sizeof(dest), "/partitions/C/db%c%02u/f%02u.bin", seed ? 's' : 'd', dir, file);
            int dst = open(dest, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (dst < 0 || exact_io(dst, buf, len, -1, 1) != 0 || close(dst) != 0)
                return fail("small-write");
            bytes += len;
        }
    }
    uint64_t elapsed = now() - start;
    if (seed) {
        /* The FAT backend's fsync reaches a volume-wide barrier on RustOS. */
        int fd = open(SEED, O_RDWR);
        if (fd < 0 || fsync(fd) != 0 || close(fd) != 0)
            return fail("seed-small-fsync");
        return 0;
    }
    for (unsigned dir = 0; dir < DIRS; ++dir) {
        for (unsigned file = 0; file < FILES_PER_DIR; ++file) {
            unsigned index = dir * FILES_PER_DIR + file;
            size_t len = small_size(index);
            struct stat st;
            snprintf(dest, sizeof(dest), "/partitions/C/dbd%02u/f%02u.bin", dir, file);
            int fd = open(dest, O_RDONLY);
            if (fd < 0 || fstat(fd, &st) != 0 || exact_io(fd, buf, len, -1, 0) != 0 || close(fd) != 0)
                return fail("small-verify");
            fill_small(expected, len, index);
            if (st.st_size != (off_t)len || memcmp(buf, expected, len) != 0) {
                errno = EIO;
                return fail("small-data");
            }
        }
    }
    char line[144];
    snprintf(line, sizeof(line), "diskbench: small-copy files=%d bytes=%" PRIu64 " io_ns=%" PRIu64 "\n",
             SMALL_FILES, bytes, elapsed);
    report(line);
    return 0;
}

static int mapping_coherence(void) {
    static const char path[] = "/partitions/C/db-map.bin";
    unsigned char bytes[2 * BLOCK], check[BLOCK];
    fill_small(bytes, sizeof(bytes), 407);
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || exact_io(fd, bytes, sizeof(bytes), -1, 1) != 0 ||
        exact_io(fd, check, sizeof(check), 0, 0) != 0)
        return fail("map-prepare");
    unsigned char *priv = mmap(NULL, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (priv == MAP_FAILED)
        return fail("map-private");
    if (memcmp(priv, check, BLOCK) != 0) {
        errno = EIO;
        return fail("map-private-data");
    }
    priv[0] ^= 0xff;
    if (exact_io(fd, check, sizeof(check), 0, 0) != 0 || memcmp(check, bytes, BLOCK) != 0 ||
        munmap(priv, BLOCK) != 0)
        return fail("map-private-cow");
    unsigned char *shared = mmap(NULL, sizeof(bytes), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED)
        return fail("map-shared");
    if (memcmp(shared, bytes, sizeof(bytes)) != 0) {
        errno = EIO;
        return fail("map-shared-data");
    }
    shared[0] = bytes[0] ^ 0xaa;
    if (exact_io(fd, check, sizeof(check), 0, 0) != 0 || check[0] != shared[0])
        return fail("map-shared-store");
    unsigned char changed = bytes[BLOCK] ^ 0xaa;
    if (exact_io(fd, &changed, 1, BLOCK, 1) != 0 || shared[BLOCK] != changed ||
        msync(shared, sizeof(bytes), MS_SYNC) != 0)
        return fail("map-shared-writeback");
    if (ftruncate(fd, BLOCK + 1) != 0 || shared[BLOCK + 1] != 0 ||
        pread(fd, check, sizeof(check), BLOCK + 1) != 0 ||
        munmap(shared, sizeof(bytes)) != 0 || close(fd) != 0 || unlink(path) != 0)
        return fail("map-truncate");
    report("diskbench: mmap-coherent\n");
    return 0;
}

static int benchmark(void) {
    struct statfs fs;
    if (statfs("/partitions/C", &fs) != 0)
        return fail("statfs");
    if (fs.f_type != MSDOS_MAGIC) {
        errno = ENODEV;
        return fail("not-fat");
    }
    uint64_t state = UINT64_C(0xd14cbb4f91ee77ad);
    for (size_t i = 0; i < SIZE / sizeof(input[0]); ++i)
        input[i] = step(&state);

    uint64_t cold, warm, write_ns, sync_ns, verified;
    int fd = open(SEED, O_RDONLY);
    if (fd < 0 && errno == ENOENT) {
        if (write_file(SEED, &write_ns, &sync_ns) != 0 || small_files(1) != 0)
            return 1;
        report("diskbench: seeded\n");
        return 0;
    }
    if (fd < 0)
        return fail("seed-open");
    if (read_file(fd, &cold) != 0)
        return 1;
    fd = open(SEED, O_RDONLY);
    if (fd < 0)
        return fail("warm-open");
    if (read_file(fd, &warm) != 0 || write_file(OUTPUT, &write_ns, &sync_ns) != 0)
        return 1;
    fd = open(OUTPUT, O_RDONLY);
    if (fd < 0)
        return fail("verify-open");
    if (read_file(fd, &verified) != 0)
        return 1;

    char line[224];
    snprintf(line, sizeof(line), "diskbench: result bytes=%d chunk=%d cold_ns=%" PRIu64
             " warm_ns=%" PRIu64 " write_ns=%" PRIu64 " fsync_ns=%" PRIu64 "\n",
             SIZE, CHUNK, cold, warm, write_ns, sync_ns);
    report(line);
    if (random_io(0) != 0 || random_io(1) != 0)
        return 1;
    fd = open(OUTPUT, O_RDONLY);
    if (fd < 0)
        return fail("random-verify-open");
    if (read_file(fd, &verified) != 0)
        return 1;
    if (unlink(OUTPUT) != 0)
        return fail("unlink-output");
    if (small_files(0) != 0 || mapping_coherence() != 0)
        return 1;
    report("diskbench: verified\n");
    return 0;
}

#ifdef DISKBENCH_LINUX_INIT
static int init_dir(const char *path) {
    return mkdir(path, 0755) == 0 || errno == EEXIST ? 0 : -1;
}
#endif

int main(void) {
#ifdef DISKBENCH_LINUX_INIT
    if (init_dir("/dev") != 0 || init_dir("/partitions") != 0 ||
        init_dir("/partitions/C") != 0 ||
        mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) != 0)
        fail("init-mount");
    else {
        for (int tries = 0; tries < 100 && access("/dev/vda2", F_OK) != 0; ++tries)
            usleep(20000);
        if (mount("/dev/vda2", "/partitions/C", "vfat", 0, NULL) != 0)
            fail("mount-fat");
        else {
            int result = benchmark();
            if (umount("/partitions/C") != 0)
                fail("unmount");
            else if (result == 0)
                report("diskbench: linux exit=0\n");
        }
    }
    reboot(RB_POWER_OFF);
    return 1;
#else
    static const char expected[] = "contract=rustos-kvm-launch-desktop-v1\n"
                                   "desktop_id=diskbench.desktop\n";
    char contract[sizeof(expected)];
    FILE *file = fopen("/system/registry/system/kvm-launch-desktop-v1.env", "rb");
    if (file == NULL)
        return fail("not-armed");
    size_t len = fread(contract, 1, sizeof(contract), file);
    int valid = !ferror(file) && len == sizeof(expected) - 1 &&
                memcmp(contract, expected, len) == 0;
    fclose(file);
    if (!valid) {
        errno = EINVAL;
        return fail("not-armed");
    }
    return benchmark();
#endif
}
