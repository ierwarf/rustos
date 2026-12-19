/* Isolate anonymous mremap manipulation from allocation and first touch. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef MREMAP_VMA_FILL
#define MREMAP_VMA_FILL 0
#endif

enum { PG=4096, N=128, WARM=8 };
static uint64_t times[N];
static void check(int good,const char *stage) {
    if (!good) { fprintf(stderr,"mremap-probe: FAIL %s errno=%d\n",stage,errno); _Exit(2); }
}
static uint64_t now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int cmp(const void *a,const void *b) {
    uint64_t p=*(const uint64_t *)a,q=*(const uint64_t *)b;
    return (p>q)-(p<q);
}
static unsigned char expected(size_t i) { return (unsigned char)(1+(i%251)); }
static void measure(FILE *out,size_t size,int moved,int resident) {
    const size_t growth=size/2+PG; /* all tested sizes are even page counts */
    const size_t expanded=size+growth;
    for(int i=-WARM;i<N;++i) {
        unsigned char *old=mmap(NULL,expanded+PG,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        check(old!=MAP_FAILED,"reserve own arena");
        check(mmap(old,size,PROT_READ|PROT_WRITE,MAP_FIXED|MAP_PRIVATE|MAP_ANONYMOUS,-1,0)==old,"populate range authority");
        if(!moved) check(munmap(old+size,growth)==0,"open adjacent gap");
        volatile unsigned char *mem=old;
        if(resident) for(size_t j=0;j<size/PG;++j) mem[j*PG]=expected(j);
        errno=0;
        uint64_t before=now();
        unsigned char *after=(void *)syscall(SYS_mremap,old,size,expanded,moved?MREMAP_MAYMOVE:0ul,0ul);
        const int error=errno;
        uint64_t finish=now();
        check(finish>=before,"monotonic sample");
        if(after==MAP_FAILED) {
            check(munmap(old,moved?expanded+PG:size)==0,"clean failed source");
            if(!moved) check(munmap(old+expanded,PG)==0,"clean failed gap control");
            fprintf(out,"mremap-probe: case old=%zu mode=%s resident=%d error=%d completed=%d\n",
                size,moved?"move":"inplace",resident,error,i<0?0:i);
            return;
        }
        check((after!=old)==moved,"exact relocation mode");
        mem=after;
        for(size_t j=0;j<size/PG;++j)
            check(mem[j*PG]==(resident?expected(j):0),"old pages preserved");
        check(mem[size]==0&&mem[expanded-PG]==0,"zero extension");
        mem[size]=0xa5;
        check(mem[size]==0xa5,"new extent writable");
        check(munmap(after,expanded)==0,"release resized mapping");
        if(moved) check(munmap(old+size,growth+PG)==0,"release move blocker");
        else check(munmap(old+expanded,PG)==0,"release guard");
        if(i>=0)times[i]=finish-before;
    }
    qsort(times,N,sizeof(times[0]),cmp);
    fprintf(out,"mremap-probe: case old=%zu mode=%s resident=%d n=%d p50=%" PRIu64
        " p99=%" PRIu64 " max=%" PRIu64 "\n",size,moved?"move":"inplace",resident,N,
        times[(N*50+99)/100-1],times[(N*99+99)/100-1],times[N-1]);
}
int main(int argc,char **argv) {
    int linux_mode=argc==2&&!strcmp(argv[1],"linux");
    check(argc==1||linux_mode,"mode");
    check(sysconf(_SC_PAGESIZE)==PG,"page size");
    FILE *out=linux_mode?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    check(out!=NULL,"open output");
#if MREMAP_VMA_FILL > 0
    void *reserve[MREMAP_VMA_FILL];
    for (unsigned i=0;i<MREMAP_VMA_FILL;++i) {
        reserve[i]=mmap(NULL,PG,i%2?PROT_READ:PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        check(reserve[i]!=MAP_FAILED,"crowded VMAs");
        for(unsigned j=0;j<i;++j) check(reserve[j]!=reserve[i],"nonoverlap");
    }
#endif
    fputs("mremap-probe: begin v=1\n",out);
    const size_t sizes[]={8192,524288,16777216};
    for(size_t i=0;i<sizeof(sizes)/sizeof(sizes[0]);++i)
        for(int moved=0;moved<2;++moved)
            for(int resident=0;resident<2;++resident) measure(out,sizes[i],moved,resident);
#if MREMAP_VMA_FILL > 0
    for (unsigned i=0;i<MREMAP_VMA_FILL;++i)
        check(munmap(reserve[i],PG)==0,"free crowded VMAs");
#endif
    fputs("mremap-probe: end cases=12\n",out);
    check(fflush(out)==0,"flush result");
    if(!linux_mode) {check(fsync(fileno(out))==0,"sync result");check(fclose(out)==0,"close result");}
    return 0;
}
