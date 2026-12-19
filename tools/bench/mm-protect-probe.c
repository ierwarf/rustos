/* Anonymous permission changes and decommit, with exact bytes outside timings. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { PAGE = 4096, N = 128, WARM = 4, CASES = 9 };
static uint64_t times[3][N];

static void check(int condition, const char *stage) {
    if (!condition) {
        fprintf(stderr, "mm-protect: FAIL %s errno=%d\n", stage, errno);
        _Exit(2);
    }
}

static uint64_t mono(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &t) == 0, "clock");
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

static unsigned char pattern(size_t p) { return (unsigned char)(1 + p % 251); }
static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void bench(FILE *out, size_t len, size_t stride) {
    static const char *const names[] = { "read-only", "read-write", "dontneed" };
    const size_t pages = len / PAGE;
    unsigned char *arena = mmap(NULL, len + 2 * PAGE, PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(arena != MAP_FAILED, "map owned pages");
    unsigned char *base = arena + PAGE;
    volatile unsigned char *mem = base, *guards = arena;
    guards[0] = 0xa3;
    guards[len + PAGE] = 0x7d;
    for (int i = -WARM; i < N; ++i) {
        if (stride) for (size_t p = 0; p < pages; p += stride) mem[p * PAGE] = pattern(p);
        uint64_t a = mono();
        int rc = (int)syscall(SYS_mprotect, base, len, PROT_READ);
        uint64_t b = mono();
        check(rc == 0 && b >= a, "mprotect read-only");
        /* Observe all previously populated pages on the read-only mapping,
         * but don't fault any deliberately untouched pages into it. */
        if (stride) for (size_t p = 0; p < pages; p += stride)
            check(mem[p * PAGE] == pattern(p), "retained across read-only");
        uint64_t c = mono();
        rc = (int)syscall(SYS_mprotect, base, len, PROT_READ | PROT_WRITE);
        uint64_t d = mono();
        check(rc == 0 && d >= c, "mprotect read-write");
        /* A dirty page after re-enabling write is included only in the
         * resident cohorts. Leave the untouched cohort untouched. */
        if (stride) {
            mem[0] = 0xf5;
            check(mem[0] == 0xf5, "write restored");
        }
        uint64_t e = mono();
        rc = (int)syscall(SYS_madvise, base, len, MADV_DONTNEED);
        uint64_t f = mono();
        check(rc == 0 && f >= e, "madvise DONTNEED");
        if (stride) {
            /* Check every previously dirty page. The next iteration drops
             * any read-instantiated zero leaves before starting its sample. */
            for (size_t p = 0; p < pages; p += stride)
                check(mem[p * PAGE] == 0, "discard cleared data");
            check(syscall(SYS_madvise, base, len, MADV_DONTNEED) == 0, "clear validation leaves");
        }
        check(guards[0] == 0xa3 && guards[len + PAGE] == 0x7d, "neighbors intact");
        if (i >= 0) {
            times[0][i] = b - a;
            times[1][i] = d - c;
            times[2][i] = f - e;
        }
    }
    for (size_t k = 0; k < 3; ++k) {
        qsort(times[k], N, sizeof(times[k][0]), compare);
        fprintf(out, "mm-protect: sample bytes=%zu stride=%zu op=%s n=%d p50=%" PRIu64
                     " p99=%" PRIu64 " max=%" PRIu64 "\n",
                len, stride, names[k], N, times[k][(N * 50 + 99) / 100 - 1],
                times[k][(N * 99 + 99) / 100 - 1], times[k][N - 1]);
    }
    check(munmap(arena, len + 2 * PAGE) == 0, "unmap owned arena");
}

int main(int argc, char **argv) {
    const int linux_mode = argc == 2 && !strcmp(argv[1], "linux");
    check(argc == 1 || linux_mode, "mode");
    check(sysconf(_SC_PAGESIZE) == PAGE, "page size");
    cpu_set_t allowed, fixed;
    CPU_ZERO(&allowed);
    check(sched_getaffinity(0, sizeof(allowed), &allowed) == 0, "get affinity");
    /* Pick the explicit benchmark topology CPU. Host ctrl uses affinity
       supplied by its caller and enters with MM_PROTECT_HOST_CHECK=1. */
    const int host_check = getenv("MM_PROTECT_HOST_CHECK") != NULL;
    int cpu = 1;
    if (host_check) {
        for (cpu = 0; cpu < CPU_SETSIZE && !CPU_ISSET(cpu, &allowed); ++cpu) {}
    }
    check(cpu < CPU_SETSIZE && CPU_ISSET(cpu, &allowed), "target affinity");
    CPU_ZERO(&fixed);
    CPU_SET(cpu, &fixed);
    check(sched_setaffinity(0, sizeof(fixed), &fixed) == 0, "pin benchmark");
    FILE *out = linux_mode ? stdout : fopen("/partitions/C/apps/perfmore/result.txt", "w");
    check(out != NULL, "open output");
    fprintf(out, "mm-protect: begin v=1 n=%d cpu=%d\n", N, cpu);
    const size_t bytes[] = { 65536, 1048576, 16777216 };
    const size_t strides[] = { 0, 16, 1 };
    for (size_t i = 0; i < sizeof(bytes) / sizeof(bytes[0]); ++i)
        for (size_t j = 0; j < sizeof(strides) / sizeof(strides[0]); ++j)
            bench(out, bytes[i], strides[j]);
    fprintf(out, "mm-protect: end cases=%d\n", CASES);
    check(fflush(out) == 0, "flush");
    if (!linux_mode) {
        check(fsync(fileno(out)) == 0, "sync");
        check(fclose(out) == 0, "close");
    }
    return 0;
}
