#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

enum { WARMUP=32, SAMPLES=256, BLOCKS=16 };
/* Williams square: every placement once per block position, every ordered
 * adjacent pair once within rows. No source clocks outside this guest. */
static const unsigned order[BLOCKS]={0,1,3,2, 1,2,0,3, 2,3,1,0, 3,0,2,1};
#ifdef EPOLL_PHASE_POST_WRITE_YIELD
#define PROFILE_NAME "p2y"
/* The four treatments are CPU 0 or 1 crossed with ordinary writer return
 * or one voluntary yield immediately after that return has been stamped. */
static const unsigned positions[4][2]={{0,0},{0,0},{1,1},{1,1}};
static bool post_write_yield;
#else
#define PROFILE_NAME "p2"
static const unsigned positions[4][2]={{0,0},{0,1},{1,0},{1,1}};
#endif
static const uint64_t cookie=UINT64_C(0xead0beef01234567);
struct phase {
    uint64_t before_wait, before_write, after_write, after_wait;
};
static struct phase rows[BLOCKS][WARMUP+SAMPLES];
static struct phase *samples;
static int control[2], data[2], ep, reader_cpu, writer_cpu;
static _Atomic unsigned writer_done;

static void require(bool yes, const char *label) {
    if (!yes) {
        fprintf(stderr, "invalid %s errno=%d\n",label,errno);
        fflush(stderr);
        _Exit(1);
    }
}
/* A single common guest-wide CLOCK_MONOTONIC, forced via the same
 * syscall ABI on both systems. Never mix TSC, the host or a second VM's
 * timestamps here. Keep the measurement nonlogging and don't adjust values. */
static uint64_t stamp_ns(void) {
    struct timespec ts;
    require(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&ts)==0
        && ts.tv_sec>=0 && ts.tv_nsec>=0 && ts.tv_nsec<1000000000L,
        "common CLOCK_MONOTONIC");
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}
static void actual_cpu(int expected) {
    unsigned seen=UINT32_MAX;
    require(syscall(SYS_getcpu,&seen,NULL,NULL)==0 && seen==(unsigned)expected,"actual guest cpu");
}
static void pin(int cpu) {
    cpu_set_t want, got;
    CPU_ZERO(&want);
    CPU_SET(cpu,&want);
    require(syscall(SYS_sched_setaffinity,0,sizeof(want),&want)==0,"setaffinity");
    CPU_ZERO(&got);
    require(syscall(SYS_sched_getaffinity,0,sizeof(got),&got)>0 && CPU_EQUAL(&want,&got),"getaffinity exact");
    actual_cpu(cpu);
}
static void arm_lead(void) {
    struct timespec req={0,200000};
    while (nanosleep(&req,&req)!=0) require(errno==EINTR,"nanosleep");
}
static void *produce(void *arg) {
    (void)arg;
    pin(writer_cpu);
    for (unsigned seq=0; seq<WARMUP+SAMPLES; ++seq) {
        unsigned arm;
        require(read(control[0],&arm,sizeof(arm))==(ssize_t)sizeof(arm) && arm==seq,"read control seq");
        arm_lead();
        actual_cpu(writer_cpu);
        uint64_t value=seq;
        samples[seq].before_write=stamp_ns();
        ssize_t n=write(data[1],&value,sizeof(value));
        samples[seq].after_write=stamp_ns();
        require(n==(ssize_t)sizeof(value),"write exact payload");
#ifdef EPOLL_PHASE_POST_WRITE_YIELD
        if (post_write_yield)
            require(syscall(SYS_sched_yield)==0,"voluntary writer yield");
#endif
        actual_cpu(writer_cpu);
        atomic_store_explicit(&writer_done,seq+1,memory_order_release);
    }
    return NULL;
}
static void run_block(unsigned slot, unsigned placement) {
    reader_cpu=(int)positions[placement][0];
    writer_cpu=(int)positions[placement][1];
#ifdef EPOLL_PHASE_POST_WRITE_YIELD
    post_write_yield=(placement&1)!=0;
#endif
    samples=rows[slot];
    atomic_store_explicit(&writer_done,0,memory_order_relaxed);
    pin(reader_cpu);
    require(pipe2(control,O_CLOEXEC)==0 && pipe2(data,O_CLOEXEC|O_NONBLOCK)==0,"pipe2");
    ep=epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event event={.events=EPOLLIN,.data.u64=cookie};
    require(ep>=0 && epoll_ctl(ep,EPOLL_CTL_ADD,data[0],&event)==0,"epoll init");
    pthread_t writer;
    require(pthread_create(&writer,NULL,produce,NULL)==0,"thread create");
    for (unsigned seq=0;seq<WARMUP+SAMPLES;++seq) {
        // Both threads publish once to nonoverlapping fields per row.
        require(epoll_wait(ep,&event,1,0)==0,"pre-ready check");
        actual_cpu(reader_cpu);
        require(write(control[1],&seq,sizeof(seq))==(ssize_t)sizeof(seq),"write control");
        samples[seq].before_wait=stamp_ns();
        int ready=epoll_wait(ep,&event,1,1000);
        samples[seq].after_wait=stamp_ns();
        actual_cpu(reader_cpu);
        require(ready==1 && event.events==EPOLLIN && event.data.u64==cookie,"matching ready event");
        uint64_t value;
        require(read(data[0],&value,sizeof(value))==(ssize_t)sizeof(value) && value==seq,"read exact sequence");
    }
    require(pthread_join(writer,NULL)==0 && atomic_load_explicit(&writer_done,memory_order_acquire)==WARMUP+SAMPLES,"thread completion");
    require(close(control[0])==0 && close(control[1])==0
        && close(data[0])==0 && close(data[1])==0 && close(ep)==0, "close corpus");
}
int main(int argc, char **argv) {
    const bool linux_mode=argc==2 && strcmp(argv[1],"linux")==0;
    require(argc==1 || linux_mode,"expected ordinary desktop app or Linux runner");
    FILE *out=linux_mode?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    require(out!=NULL,"open private result");
    for (unsigned block=0; block<BLOCKS; ++block) run_block(block,order[block]);
    /* Export after every timed block, so console/logger activity from this
     * probe cannot perturb a different placement. */
    fputs("BEGIN " PROFILE_NAME " clock=guest_clock_monotonic_syscall blocks=16 warmup_per_block=32 samples_per_block=256\n",out);
    fputs("block,placement,reader_cpu,writer_cpu,seq,before_wait_ns,before_write_ns,after_write_ns,after_wait_ns\n",out);
    for (unsigned block=0; block<BLOCKS; ++block) {
        unsigned p=order[block];
        for (unsigned i=0; i<SAMPLES; ++i) {
            struct phase t=rows[block][WARMUP+i];
            /* The causal brackets must be consistent. Do not require the
             * write syscall to return before the awakened reader. */
            require(t.after_wait>=t.before_write && t.after_write>=t.before_write
                && t.after_wait>=t.before_wait,"own-clock stamp ordering");
            fprintf(out,"%u,%u,%u,%u,%u,%llu,%llu,%llu,%llu\n",
                block,p,positions[p][0],positions[p][1],i,
                (unsigned long long)t.before_wait,(unsigned long long)t.before_write,
                (unsigned long long)t.after_write,(unsigned long long)t.after_wait);
        }
    }
    fputs("END " PROFILE_NAME " samples=4096\n",out);
    if (fflush(out)!=0) return 1;
    if (!linux_mode) {
        const int synced=fsync(fileno(out));
        const int closed=fclose(out);
        if (synced!=0 || closed!=0) return 1;
    }
    return 0;
}
