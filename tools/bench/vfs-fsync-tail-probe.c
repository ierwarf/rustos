/*
 * Same ELF on Linux and RustOS: measure an interactive OPENAT while an
 * independent, preallocated file on the same volume is being written/fsynced.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef VFSTAIL_CROSS_NAMESPACE
#include <sys/vfs.h>
#endif
#include <unistd.h>

#define GUEST_ROOT "/partitions/C/apps/perfmore"
#define N 160
#define BLOCKS 8
#define CHUNK (64 * 1024)
#ifdef VFSTAIL_CROSS_NAMESPACE
#define SHM_MAGIC 0x01021994UL
#define FAT_MAGIC 0x4d44UL
#endif

struct sample {
    uint64_t write_ns;
    uint64_t fsync_begin, fsync_end;
    uint64_t open_begin, open_end;
    int media_error, open_error;
};

struct state {
    int dir, writer;
#ifdef VFSTAIL_CROSS_NAMESPACE
    char shm_sentinel[sizeof("/dev/shm/vfs-fsync-tail-XXXXXX/sentinel")];
#endif
    pthread_barrier_t turn;
    _Atomic unsigned sync_entered;
    struct sample idle_media[N], mixed[N];
    uint64_t idle_open[N];
    unsigned char expected[BLOCKS];
    unsigned char block[CHUNK];
};

static struct state s;

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        abort();
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}

static int failure(void) {
    return errno ? errno : EIO;
}

static int compare_ns(const void *left, const void *right) {
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static void metric(FILE *out, const char *name, uint64_t *values, unsigned n) {
    if (!n) return; /* Never turn no observations into good numbers. */
    qsort(values, n, sizeof(*values), compare_ns);
    fprintf(out, "gap: %s n=%u p50=%" PRIu64 " p95=%" PRIu64
                 " p99=%" PRIu64 " max=%" PRIu64 " ns\n",
            name, n, values[(50 * n + 99) / 100 - 1],
            values[(95 * n + 99) / 100 - 1], values[(99 * n + 99) / 100 - 1],
            values[n - 1]);
}

static void read_open(struct state *st, struct sample *v) {
    errno = 0;
    v->open_begin = now_ns();
#ifdef VFSTAIL_CROSS_NAMESPACE
    // Absolute /dev first enters vfsd on RustOS. A /dev/shm dirfd plus
    // relative lookup can instead be served by the kernel-local tmpfs.
    int fd = openat(AT_FDCWD, st->shm_sentinel, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
#else
    int fd = openat(st->dir, "sentinel", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
#endif
    v->open_end = now_ns();
    if (fd < 0) {
        v->open_error = failure();
        return;
    }
    if (close(fd))
        v->open_error = failure();
}

static int measure_idle_open(struct state *st, unsigned first, unsigned end) {
    for (unsigned i = first; i < end; ++i) {
        struct sample trial = {0};
        read_open(st, &trial);
        if (trial.open_error) return trial.open_error;
        st->idle_open[i] = trial.open_end - trial.open_begin;
    }
    return 0;
}

static void write_round(struct state *st, struct sample *v, unsigned round, bool mixed) {
    const unsigned slot = round % BLOCKS;
    unsigned char byte = (unsigned char)(round ^ (mixed ? 0x65 : 0xaa));
    memset(st->block, byte, sizeof(st->block));
    errno = 0;
    uint64_t from = now_ns();
    ssize_t n = pwrite(st->writer, st->block, CHUNK, (off_t)slot * CHUNK);
    v->write_ns = now_ns() - from;
    if (n != CHUNK)
        v->media_error = n < 0 ? failure() : EIO;
    else
        st->expected[slot] = byte;
}

static void wait_turn(struct state *st) {
    int error = pthread_barrier_wait(&st->turn);
    if (error && error != PTHREAD_BARRIER_SERIAL_THREAD) abort();
}

static void flush_round(struct state *st, struct sample *v, unsigned round, bool mixed) {
    // Publish just after bracketing the fsync call in user space: this is
    // not a kernel admission/completion marker.
    v->fsync_begin = now_ns();
    if (mixed)
        atomic_store_explicit(&st->sync_entered, round + 1, memory_order_release);
    if (!v->media_error && fsync(st->writer))
        v->media_error = failure();
    v->fsync_end = now_ns();
}

static void *writer_thread(void *arg) {
    struct state *st = arg;
    for (unsigned i = 0; i < N; ++i) {
        struct sample *v = &st->mixed[i];
        write_round(st, v, i, true);
        wait_turn(st);
        flush_round(st, v, i, true);
        wait_turn(st);
        // Both sides have written their own disjoint fields; the end
        // barrier makes them visible before either side decides to stop.
        if (v->media_error || v->open_error) break;
    }
    return NULL;
}

static int run_mixed(struct state *st) {
    pthread_t writer;
    int error = pthread_barrier_init(&st->turn, NULL, 2);
    if (error) return error;
    error = pthread_create(&writer, NULL, writer_thread, st);
    if (error) {
        pthread_barrier_destroy(&st->turn);
        return error;
    }
    for (unsigned i = 0; i < N; ++i) {
        struct sample *v = &st->mixed[i];
        wait_turn(st);
        // This is outside timing and only spans the dispatch edge, not
        // the device wait. Yield rather than pin a lone test CPU.
        while (atomic_load_explicit(&st->sync_entered, memory_order_acquire) < i + 1)
            sched_yield();
        read_open(st, v);
        wait_turn(st);
        if (v->media_error || v->open_error) {
            error = v->media_error ? v->media_error : v->open_error;
            break;
        }
    }
    int join = pthread_join(writer, NULL);
    if (join) abort(); /* Never destroy a barrier a live writer can still use. */
    int destroyed = pthread_barrier_destroy(&st->turn);
    return error ? error : destroyed;
}

static const char stable[] = "vfs-fsync-tail-sentinel-v1";

static int verify(struct state *st, int sentinel) {
    char value[sizeof(stable)];
    if (pread(sentinel, value, sizeof(value), 0) != (ssize_t)sizeof(value) ||
        memcmp(value, stable, sizeof(value)))
        return EIO;
    for (unsigned slot = 0; slot < BLOCKS; ++slot) {
        if (pread(st->writer, st->block, CHUNK, (off_t)slot * CHUNK) != CHUNK)
            return EIO;
        for (unsigned i = 0; i < CHUNK; ++i)
            if (st->block[i] != st->expected[slot]) return EIO;
    }
    return 0;
}

static int experiment(FILE *out, const char *root) {
    char path[1024];
    int n = snprintf(path, sizeof(path), "%s/vfs-fsync-tail-XXXXXX", root);
    if (n < 0 || n >= (int)sizeof(path)) return ENAMETOOLONG;
    if (!mkdtemp(path)) return failure();
    int error = 0, sentinel = -1;
#ifdef VFSTAIL_CROSS_NAMESPACE
    int shm = -1;
    char shm_dir[] = "/dev/shm/vfs-fsync-tail-XXXXXX";
    bool shm_created = false;
#endif
    s.writer = -1;
    s.dir = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (s.dir < 0) { error = failure(); goto clean; }
    sentinel = openat(s.dir, "sentinel", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (sentinel < 0) { error = failure(); goto clean; }
    if (write(sentinel, stable, sizeof(stable)) != (ssize_t)sizeof(stable) || fsync(sentinel)) {
        error = failure();
        goto clean;
    }
    s.writer = openat(s.dir, "writer", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (s.writer < 0) { error = failure(); goto clean; }
#ifdef VFSTAIL_CROSS_NAMESPACE
    if (!mkdtemp(shm_dir)) { error = failure(); goto clean; }
    shm_created = true;
    n = snprintf(s.shm_sentinel, sizeof(s.shm_sentinel), "%s/sentinel", shm_dir);
    if (n < 0 || n >= (int)sizeof(s.shm_sentinel)) { error = ENAMETOOLONG; goto clean; }
    shm = openat(AT_FDCWD, s.shm_sentinel, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (shm < 0 || write(shm, stable, sizeof(stable)) != (ssize_t)sizeof(stable)) {
        error = failure();
        goto clean;
    }
    struct statfs writer_fs, shm_fs;
    if (fstatfs(s.writer, &writer_fs) || fstatfs(shm, &shm_fs)) {
        error = failure();
        goto clean;
    }
    if ((unsigned long)writer_fs.f_type != FAT_MAGIC || (unsigned long)shm_fs.f_type != SHM_MAGIC) {
        error = EPROTO;
        goto clean;
    }
#endif
    for (unsigned i = 0; i < BLOCKS; ++i) {
        memset(s.block, 0xa5, CHUNK);
        if (pwrite(s.writer, s.block, CHUNK, (off_t)i * CHUNK) != CHUNK) {
            error = failure();
            goto clean;
        }
        s.expected[i] = 0xa5;
    }
    if (fsync(s.writer)) { error = failure(); goto clean; }

    // Warm the foreground path, then split idle Open measurements on both
    // sides of the mixed run to reduce simple time-order bias.
    for (unsigned i = 0; i < 16; ++i) {
        struct sample trial = {0};
        read_open(&s, &trial);
        if (trial.open_error) { error = trial.open_error; goto clean; }
    }
    if ((error = measure_idle_open(&s, 0, N / 2))) goto clean;
    for (unsigned i = 0; i < N; ++i) {
        struct sample *v = &s.idle_media[i];
        write_round(&s, v, i, false);
        flush_round(&s, v, i, false);
        if (v->media_error) { error = v->media_error; goto clean; }
    }
    if ((error = run_mixed(&s)) || (error = measure_idle_open(&s, N / 2, N)) ||
        (error = verify(&s, sentinel))) goto clean;
#ifdef VFSTAIL_CROSS_NAMESPACE
    char shm_value[sizeof(stable)];
    if (pread(shm, shm_value, sizeof(shm_value), 0) != (ssize_t)sizeof(shm_value) ||
        memcmp(shm_value, stable, sizeof(shm_value))) {
        error = EIO;
        goto clean;
    }
    fprintf(out, "gap-info: vfstail route=cross-namespace foreground=absolute-dev-shm "
                 "writer_magic=%lx foreground_magic=%lx\n",
            (unsigned long)writer_fs.f_type, (unsigned long)shm_fs.f_type);
#endif

    uint64_t open_mixed[N], open_overlapped[N], write_idle[N], write_mixed[N];
    uint64_t fsync_idle[N], fsync_mixed[N];
    unsigned overlaps = 0;
    for (unsigned i = 0; i < N; ++i) {
        const struct sample *a = &s.idle_media[i], *b = &s.mixed[i];
        if (a->fsync_end <= a->fsync_begin || b->fsync_end <= b->fsync_begin ||
            b->open_end <= b->open_begin || !s.idle_open[i] ||
            !a->write_ns || !b->write_ns) {
            error = EPROTO;
            goto clean;
        }
        write_idle[i] = a->write_ns;
        write_mixed[i] = b->write_ns;
        fsync_idle[i] = a->fsync_end - a->fsync_begin;
        fsync_mixed[i] = b->fsync_end - b->fsync_begin;
        open_mixed[i] = b->open_end - b->open_begin;
        if (b->fsync_begin <= b->open_begin && b->open_begin < b->fsync_end)
            open_overlapped[overlaps++] = open_mixed[i];
    }
    for (unsigned i = 0; i < N; ++i) {
        const struct sample *b = &s.mixed[i];
        fprintf(out, "gap-info: vfstail-sample i=%u idle_open=%" PRIu64
                     " idle_write=%" PRIu64 " idle_fsync=%" PRIu64
                     " mixed_write=%" PRIu64 " open_begin=%" PRIu64
                     " open_end=%" PRIu64 " fsync_begin=%" PRIu64
                     " fsync_end=%" PRIu64 "\n",
                i, s.idle_open[i], write_idle[i], fsync_idle[i], write_mixed[i],
                b->open_begin, b->open_end, b->fsync_begin, b->fsync_end);
    }
    metric(out, "vfstail_open_idle", s.idle_open, N);
    metric(out, "vfstail_open_mixed", open_mixed, N);
    metric(out, "vfstail_open_started_during_fsync", open_overlapped, overlaps);
    metric(out, "vfstail_pwrite_idle", write_idle, N);
    metric(out, "vfstail_pwrite_mixed", write_mixed, N);
    metric(out, "vfstail_fsync_idle", fsync_idle, N);
    metric(out, "vfstail_fsync_mixed", fsync_mixed, N);
    fprintf(out, "gap-info: vfstail overlap=%u total=%u chunk=%u files_bytes=%u\n",
            overlaps, N, CHUNK, BLOCKS * CHUNK);
clean:
#ifdef VFSTAIL_CROSS_NAMESPACE
    if (shm >= 0) {
        if (close(shm) && !error) error = failure();
        if (unlink(s.shm_sentinel) && !error) error = failure();
    }
    if (shm_created && rmdir(shm_dir) && !error) error = failure();
#endif
    if (s.writer >= 0) {
        if (close(s.writer) && !error) error = failure();
        if (unlinkat(s.dir, "writer", 0) && !error) error = failure();
    }
    if (sentinel >= 0) {
        if (close(sentinel) && !error) error = failure();
        if (unlinkat(s.dir, "sentinel", 0) && !error) error = failure();
    }
    if (s.dir >= 0 && close(s.dir) && !error) error = failure();
    if (rmdir(path) && !error) error = failure();
    return error;
}

int main(int argc, char **argv) {
    const bool guest_linux = argc == 2 && !strcmp(argv[1], "linux");
    const bool host = argc == 3 && !strcmp(argv[1], "--host");
    if (argc != 1 && !guest_linux && !host) return 2;
    FILE *out = guest_linux || host ? stdout : fopen(GUEST_ROOT "/result.txt", "w");
    if (!out) return 3;
    fprintf(out, "gap: begin\n");
    int error = experiment(out, host ? argv[2] : GUEST_ROOT);
    if (error)
        fprintf(out, "gap: vfstail error=%d after=0\n", error);
    else
        fprintf(out, "gap: done\n");
    if (fflush(out)) return 4;
    if (!guest_linux && !host) {
        int flush = fsync(fileno(out)), closed = fclose(out);
        if (flush || closed) return 4;
    }
    return error ? 5 : 0;
}
