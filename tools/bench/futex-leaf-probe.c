/* Independent private futexes; never infer wake-to-run from an empty wake. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { WORKERS = 4, WARM = 64, COUNT = 2048, BLOCK = 256, BLOCKS = COUNT / BLOCK };
#define OUTPUT "/partitions/C/apps/perfmore/result.txt"
struct point { uint64_t start, end; };
struct worker {
    _Alignas(128) _Atomic uint32_t word;
    int cpu;
    unsigned wrong, cpuerr;
    struct point samples[COUNT];
};
struct run {
    unsigned is_wait, workers;
    _Atomic unsigned ready, go, arrive, epoch;
    struct worker lanes[WORKERS];
};
static struct run run;
static uint64_t samples[WORKERS * COUNT];
static int expected_cpus;

static uint64_t clock_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0)
        abort();
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
static void spin(void) { __asm__ volatile("pause" ::: "memory"); }
static int cmp_time(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}
static int pinned_to(int expected) {
    return sched_getcpu() == expected;
}
/* Barriers are outside the timestamps. A descheduled worker can spoil
 * overlap in one block without invalidating all remaining blocks. */
static void rendezvous(unsigned phase) {
    if (run.workers == 1)
        return;
    if (atomic_fetch_add_explicit(&run.arrive, 1, memory_order_acq_rel) + 1 == run.workers) {
        atomic_store_explicit(&run.arrive, 0, memory_order_relaxed);
        atomic_store_explicit(&run.epoch, phase, memory_order_release);
    } else {
        const uint64_t deadline = clock_ns() + UINT64_C(4000000000);
        for (unsigned spins = 0; atomic_load_explicit(&run.epoch, memory_order_acquire) < phase; ++spins) {
            if ((spins & 1023u) == 0 && clock_ns() > deadline)
                abort();
            spin();
        }
    }
}
static void *measure(void *arg) {
    struct worker *w = arg;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(w->cpu, &set);
    w->cpuerr += sched_setaffinity(0, sizeof(set), &set) != 0 || !pinned_to(w->cpu);
    const struct timespec timeout = {0, 20000000};
    atomic_fetch_add_explicit(&run.ready, 1, memory_order_acq_rel);
    while (atomic_load_explicit(&run.go, memory_order_acquire) == 0)
        spin();
    int op = (run.is_wait ? FUTEX_WAIT : FUTEX_WAKE) | FUTEX_PRIVATE_FLAG;
    for (int i = -WARM; i < COUNT; ++i) {
        if (i >= 0 && i % BLOCK == 0) {
            w->cpuerr += !pinned_to(w->cpu);
            rendezvous((unsigned)i / BLOCK + 1);
        }
        errno = 0;
        uint64_t start = clock_ns();
        long result = syscall(SYS_futex, &w->word, op, 1u, run.is_wait ? &timeout : NULL, NULL, 0u);
        int error = errno;
        uint64_t end = clock_ns();
        w->wrong += run.is_wait ? result != -1 || error != EAGAIN : result != 0;
        if (i >= 0)
            w->samples[i] = (struct point){start, end};
    }
    w->cpuerr += !pinned_to(w->cpu);
    return NULL;
}
static int phase(FILE *out, unsigned workers, unsigned is_wait) {
    run.is_wait = is_wait;
    run.workers = workers;
    atomic_store(&run.arrive, 0);
    atomic_store(&run.epoch, 0);
    atomic_store(&run.ready, 0);
    atomic_store(&run.go, 0);
    pthread_t threads[WORKERS];
    for (unsigned i = 0; i < workers; ++i) {
        struct worker *w = &run.lanes[i];
        atomic_store(&w->word, 0u);
        w->cpu = (int)i + (expected_cpus == 1 ? 0 : 1);
        w->wrong = w->cpuerr = 0;
        if (pthread_create(&threads[i], NULL, measure, w) != 0)
            abort();  /* No successful END or partial statistics. */
    }
    uint64_t deadline = clock_ns() + UINT64_C(4000000000);
    while (atomic_load_explicit(&run.ready, memory_order_acquire) != workers) {
        if (clock_ns() > deadline)
            abort();
        /* Do not busy-wait on the measured CPU in a 1-vCPU guest. */
        const struct timespec nap = {0, 50000};
        if (nanosleep(&nap, NULL) != 0 && errno != EINTR)
            abort();
    }
    atomic_store_explicit(&run.go, 1, memory_order_release);
    for (unsigned i = 0; i < workers; ++i)
        if (pthread_join(threads[i], NULL) != 0)
            abort();
    unsigned sample_count = 0, wrong = 0, cpuerr = 0, ge1ms = 0, overlap_count = 0;
    uint64_t common_ns = 0;
    unsigned common_blocks = 0;
    for (unsigned first = 0; first < COUNT; first += BLOCK) {
        const unsigned end = first + BLOCK;
        uint64_t lo = 0, hi = UINT64_MAX;
        for (unsigned i = 0; i < workers; ++i) {
            const struct point *p = run.lanes[i].samples;
            if (p[first].start > lo) lo = p[first].start;
            if (p[end - 1].end < hi) hi = p[end - 1].end;
        }
        if (hi <= lo) continue;
        common_ns += hi - lo;
        unsigned enclosed = 0;
        for (unsigned i = 0; i < workers; ++i)
            for (unsigned j = first; j < end; ++j) {
                struct point p = run.lanes[i].samples[j];
                enclosed += lo <= p.start && p.start <= p.end && p.end <= hi;
            }
        common_blocks += enclosed != 0;
        overlap_count += enclosed;
    }
    for (unsigned i = 0; i < workers; ++i) {
        const struct worker *w = &run.lanes[i];
        wrong += w->wrong;
        cpuerr += w->cpuerr;
        for (unsigned j = 0; j < COUNT; ++j) {
            struct point p = w->samples[j];
            if (p.end < p.start)
                ++wrong;
            uint64_t duration = p.end - p.start;
            samples[sample_count++] = duration;
            ge1ms += duration >= UINT64_C(1000000);
        }
    }
    qsort(samples, sample_count, sizeof(samples[0]), cmp_time);
    fprintf(out, "futexleaf: phase op=%s workers=%u samples=%u shared_interval_ns=%" PRIu64
        " common_blocks=%u overlap=%u wrong=%u cpuerr=%u ge1ms=%u p50_ns=%" PRIu64
        " p95_ns=%" PRIu64 " p99_ns=%" PRIu64 " max_ns=%" PRIu64 "\n",
        is_wait ? "mismatch" : "empty", workers, sample_count, common_ns,
        common_blocks, overlap_count, wrong, cpuerr, ge1ms,
        samples[(sample_count*50+99)/100-1], samples[(sample_count*95+99)/100-1],
        samples[(sample_count*99+99)/100-1], samples[sample_count-1]);
    return wrong || cpuerr || overlap_count < (workers == 1 ? COUNT : COUNT/2) ||
        common_blocks < (workers == 1 ? BLOCKS : BLOCKS/2);
}
/* ABI observations are outside timed phases and do not invalidate the
 * latency cohort simply because the two implementations disagree. */
static int permission_controls(FILE *out) {
    uint32_t *word = mmap(NULL, 4096, PROT_READ|PROT_WRITE,
                          MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (word == MAP_FAILED)
        return -1;
    *word = 0x11223344u;
    const struct timespec timeout = {0, 2000000};
    const int prot[] = {PROT_READ|PROT_WRITE, PROT_READ, PROT_NONE};
    for (unsigned i = 0; i < sizeof(prot)/sizeof(prot[0]); ++i) {
        if (mprotect(word, 4096, prot[i]) != 0) {
            munmap(word, 4096);
            return -1;
        }
        for (int equal = 0; equal < 2; ++equal) {
            errno = 0;
            long result = syscall(SYS_futex, word, FUTEX_WAIT|FUTEX_PRIVATE_FLAG,
                         equal ? 0x11223344u : 0x11223345u, &timeout, NULL, 0u);
            int error = errno;
            fprintf(out, "futexleaf: permission op=wait prot=%d match=%d rc=%ld errno=%d\n",
                    prot[i], equal, result, error);
        }
        if (prot[i] != PROT_NONE) {
            errno = 0;
            long result = syscall(SYS_futex, word, FUTEX_WAKE|FUTEX_PRIVATE_FLAG,
                         1u, NULL, NULL, 0u);
            int error = errno;
            fprintf(out, "futexleaf: permission op=wake prot=%d match=0 rc=%ld errno=%d\n",
                    prot[i], result, error);
        }
    }
    return munmap(word, 4096);
}

int main(int argc, char **argv) {
    int stdout_mode = argc == 2 && (!strcmp(argv[1], "linux") || !strcmp(argv[1], "--stdout"));
    if (argc != 1 && !stdout_mode)
        return 2;
    FILE *out = stdout_mode ? stdout : fopen(OUTPUT, "w");
    if (!out)
        return 2;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) != 0)
        return 2;
    expected_cpus = CPU_COUNT(&set);
    if (expected_cpus != 1 && expected_cpus < 5)
        return 2;
    for (int i = 0; i < (expected_cpus == 1 ? 1 : 5); ++i)
        if (!CPU_ISSET(i, &set))
            return 2;
    fprintf(out, "futexleaf: begin v=2 cpus=%d warm=%d per_worker=%d blocks=%d\n",
        expected_cpus, WARM, COUNT, BLOCKS);
    int failed = phase(out, 1, 0);
    failed |= phase(out, 1, 1);
    if (expected_cpus != 1) {
        failed |= phase(out, WORKERS, 1);
        failed |= phase(out, WORKERS, 0);
    }
    failed |= permission_controls(out) != 0;
    fprintf(out, "futexleaf: end ok=%d\n", !failed);
    // The VMM reads the FAT result after guest exit. File close alone is not a
    // durable-media barrier for the guest cache. This is outside all samples.
    int io_failed = fflush(out) == EOF;
    if (!stdout_mode) {
        io_failed |= fsync(fileno(out)) != 0;
        io_failed |= fclose(out) == EOF;
    }
    if (io_failed)
        return 2;
    return failed ? 1 : 0;
}
