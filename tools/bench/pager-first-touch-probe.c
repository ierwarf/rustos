#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* Same ELF on matched guests. This measures 4 KiB user stores, not the
 * asynchronous refill worker's own execution time or a kernel-only harness. */
enum { PAGE_BYTES = 4096, PAGES = 4096, ARMS = 2 };
#define OUT "/partitions/C/apps/perfmore/result.txt"
static uint64_t samples[PAGES];
static unsigned char resident[PAGES * 2];
static FILE *out;

static uint64_t ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts) != 0) abort();
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}

static int residency(void *base, size_t pages, size_t step, int touched) {
    if (mincore(base, pages * PAGE_BYTES, resident) != 0) return -1;
    for (size_t i = 0; i < pages; ++i) {
        unsigned expected = touched && i % step == 0;
        if ((resident[i] & 1u) != expected) {
            errno = EIO;
            return -1;
        }
    }
    return 0;
}

static void publish(const char *mode, const char *phase, uint64_t total) {
    unsigned ge50us = 0, ge1ms = 0;
    for (size_t i=0;i<PAGES;++i) {
        ge50us += samples[i] >= 50000;
        ge1ms += samples[i] >= 1000000;
    }
    qsort(samples,PAGES,sizeof(samples[0]),cmp);
    fprintf(out,"gap-info: firsttouch: case=%s-%s n=%d p50_ns=%"PRIu64" p95_ns=%"PRIu64
            " p99_ns=%"PRIu64" max_ns=%"PRIu64" ge_50us=%u ge_1ms=%u sweep_ns=%"PRIu64"\n",
            mode,phase,PAGES,samples[(50*PAGES+99)/100-1],samples[(95*PAGES+99)/100-1],
            samples[(99*PAGES+99)/100-1],samples[PAGES-1],ge50us,ge1ms,total);
}

static int burst(int sparse) {
    const char *mode = sparse ? "sparse4k" : "sequential";
    const size_t step = sparse ? 2 : 1;
    const size_t bytes = PAGES * PAGE_BYTES * step;
    uint64_t setup = ns();
    unsigned char *base = mmap(NULL,bytes,sparse?PROT_NONE:PROT_READ|PROT_WRITE,
                              MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if (base == MAP_FAILED) return -1;
    int rc = -1;
    if (sparse) {
        /* Retain alternating PROT_NONE pages. Every 4 KiB writable island has
         * a distinct VMA, defeating both RustOS fault-around/folio/huge and
         * Linux THP without relying on advice that RustOS may ignore. */
        for (size_t i = 0; i < PAGES; ++i)
            if (mprotect(base+i*2*PAGE_BYTES,PAGE_BYTES,PROT_READ|PROT_WRITE) != 0)
                goto done;
    }
    /* Setup must not pre-fault the region being measured. */
    if (residency(base,PAGES*step,step,0) != 0) goto done;
    fprintf(out,"gap-info: firsttouch: setup case=%s bytes=%zu setup_ns=%"PRIu64"\n",mode,bytes,ns()-setup);
    struct timespec pause = {.tv_nsec=400000000};
    if (nanosleep(&pause,NULL) != 0 || residency(base,PAGES*step,step,0) != 0) goto done;
    for (unsigned arm=0;arm<ARMS;++arm) {
        uint64_t begin=ns();
        for (size_t i=0;i<PAGES;++i) {
            volatile unsigned char *p=base+i*step*PAGE_BYTES;
            unsigned char pattern=(unsigned char)((i^(arm*37))|1u);
            uint64_t at=ns();
            *p=pattern;  /* The first access is a write; don't insert a read-side fault. */
            samples[i]=ns()-at;
        }
        uint64_t elapsed=ns()-begin;
        for (size_t i=0;i<PAGES;++i) {
            const unsigned char *p=base+i*step*PAGE_BYTES;
            if (*p!=(unsigned char)((i^(arm*37))|1u) || p[PAGE_BYTES-1]!=0) {
                errno=EIO;
                goto done;
            }
        }
        if (residency(base,PAGES*step,step,1) != 0) goto done;
        publish(mode,arm==0?"cold":"warm",elapsed);
    }
    rc=0;
done:
    { int saved=errno;
      if (munmap(base,bytes)!=0 && rc==0) return -1;
      errno=saved; }
    return rc;
}

int main(int argc,char **argv) {
    int linux_mode=argc==2&&!strcmp(argv[1],"linux");
    if (argc!=1&&!linux_mode) return 2;
    out=linux_mode?stdout:fopen(OUT,"w");
    if (!out) return 2;
    if (sysconf(_SC_PAGESIZE)!=PAGE_BYTES) return 2;
    /* Ensure instrumentation pages are resident even with dead-store elimination. */
    volatile uint64_t *sample_slots = samples;
    volatile unsigned char *residency_slots = resident;
    for (size_t i=0; i<PAGES; ++i) sample_slots[i]=0;
    for (size_t i=0; i<PAGES*2; ++i) residency_slots[i]=0;
    fprintf(out,"gap: begin\n");
    fprintf(out,"gap-info: firsttouch: begin v=1 pid=%ld online=%ld pages=%d\n",(long)getpid(),
            sysconf(_SC_NPROCESSORS_ONLN),PAGES);
    int rc=burst(1);
    if (!rc) rc=burst(0);
    if (rc) fprintf(out,"gap-info: firsttouch: failed errno=%d\n",errno);
    fprintf(out,"gap-info: firsttouch: end v=1 ok=%d\n",!rc);
    if (!rc) fprintf(out,"gap: done\n");
    if (fflush(out)) rc=-1;
    if (!linux_mode) {
        if (fsync(fileno(out))) rc=-1;
        if (fclose(out)) rc=-1;
    }
    return rc!=0;
}
