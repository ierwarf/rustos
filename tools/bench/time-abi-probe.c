#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <pthread.h>
#include <inttypes.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/times.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>

enum { SAMPLES=4096, WARMUP=64, CALIB_MS=25 };
static const char *output="/partitions/C/apps/perfmore/result.txt";
static uint64_t observations[SAMPLES];
struct variant { const char *name; clockid_t id; bool monotonic; };
static const struct variant clocks[]={
    {"mono", CLOCK_MONOTONIC, true},
    {"mono_raw", CLOCK_MONOTONIC_RAW, true},
    {"mono_coarse", CLOCK_MONOTONIC_COARSE, true},
    {"real", CLOCK_REALTIME, false},
    {"real_coarse", CLOCK_REALTIME_COARSE, false},
    {"boot", CLOCK_BOOTTIME, true},
    {"thread_cpu", CLOCK_THREAD_CPUTIME_ID, true},
    {"proc_cpu", CLOCK_PROCESS_CPUTIME_ID, true},
};
static uint64_t stamp(unsigned *aux) {
    _mm_lfence();
    uint64_t t=__rdtscp(aux);
    _mm_lfence();
    return t;
}
static int cmp_u64(const void *a,const void *b) {
    uint64_t l=*(const uint64_t *)a,r=*(const uint64_t *)b;
    return (l>r)-(l<r);
}
static int validate_ts(struct timespec *t) {
    return t->tv_sec>=0 && t->tv_nsec>=0 && t->tv_nsec<=999999999L;
}
static uint64_t mono_ns(void) {
    struct timespec t;
    if (syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)!=0 || !validate_ts(&t))
        abort();
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static uint64_t calibrate(void) {
    const struct timespec wait={0,CALIB_MS*1000000};
    unsigned x,y;
    uint64_t t0=mono_ns(), c0=stamp(&x);
    struct timespec remaining=wait;
    while (nanosleep(&remaining,&remaining)!=0) {
        if (errno!=EINTR) return 0;
    }
    uint64_t c1=stamp(&y),t1=mono_ns();
    if (c1<=c0 || t1<=t0 || x!=y || t1-t0>UINT64_C(2000000000))
        return 0;
    return (uint64_t)(((__uint128_t)(c1-c0)*1000000000u)/(t1-t0));
}
static int cpu_number(void) {
    int cpu=-1;
    return syscall(SYS_getcpu,&cpu,NULL,NULL)==0?cpu:-1;
}
static int report(FILE *f,const char *method,const struct variant *v,int cpu, long known_pid) {
    unsigned errors=0, migrated=0;
    const bool raw=strcmp(method,"raw")==0, pid_call=strcmp(method,"pid")==0;
    struct timespec prev={0,0};
    for (int i=-WARMUP;i<SAMPLES;++i) {
        struct timespec t={-1,-1};
        unsigned x,y;
        if ((i & 255)==0 && cpu_number()!=cpu) ++migrated;
        uint64_t c=stamp(&x);
        long status=0;
        if (v) {
            status=raw?syscall(SYS_clock_gettime,v->id,&t):clock_gettime(v->id,&t);
        } else if (pid_call) {
            status=syscall(SYS_getpid);
        } else {
            __asm__ volatile("":::"memory");
        }
        uint64_t end=stamp(&y);
        migrated+=x!=y;
        errors+=c>end;
        if (v) {
            errors+=status!=0 || !validate_ts(&t);
            if (v->monotonic) errors+=t.tv_sec<prev.tv_sec ||
                (t.tv_sec==prev.tv_sec && t.tv_nsec<prev.tv_nsec);
            prev=t;
        } else if (pid_call) {
            errors+=status!=known_pid;
        }
        if (i>=0) observations[i]=end-c;
    }
    migrated+=cpu_number()!=cpu;
    qsort(observations,SAMPLES,sizeof(observations[0]),cmp_u64);
    fprintf(f,"timeabi: case name=%s method=%s n=%d errors=%u migrated=%u p50=%" PRIu64
            " p95=%" PRIu64 " p99=%" PRIu64 " max=%" PRIu64 "\n",
            v?v->name:"control",method,SAMPLES,errors,migrated,
            observations[(SAMPLES*50+99)/100-1],observations[(SAMPLES*95+99)/100-1],
            observations[(SAMPLES*99+99)/100-1],observations[SAMPLES-1]);
    return errors!=0 || migrated!=0;
}

static uint64_t read_time(clockid_t id) {
    struct timespec t;
    if (syscall(SYS_clock_gettime,id,&t)!=0 || !validate_ts(&t))
        abort();
    return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
static uint64_t usage_ns(void) {
    struct rusage r;
    if (getrusage(RUSAGE_SELF,&r)!=0 || r.ru_utime.tv_sec<0 || r.ru_stime.tv_sec<0 ||
        r.ru_utime.tv_usec<0 || r.ru_utime.tv_usec>=1000000 ||
        r.ru_stime.tv_usec<0 || r.ru_stime.tv_usec>=1000000)
        abort();
    return ((uint64_t)r.ru_utime.tv_sec+(uint64_t)r.ru_stime.tv_sec)*UINT64_C(1000000000) +
        ((uint64_t)r.ru_utime.tv_usec+(uint64_t)r.ru_stime.tv_usec)*1000;
}
static void *burn_cpu(void *out) {
    uint64_t *worker_ns=out;
    uint64_t deadline=mono_ns()+UINT64_C(2000000000);
    uint64_t first=read_time(CLOCK_THREAD_CPUTIME_ID), current;
    do {
        for (unsigned i=0;i<128;++i) _mm_pause();
        current=read_time(CLOCK_THREAD_CPUTIME_ID);
        if (current<first || mono_ns()>=deadline)
            abort();
    } while (current-first<UINT64_C(20000000));
    *worker_ns=current-first;
    return NULL;
}
/* A joined sibling's known CPU work must not disappear from the process
 * totals. Read-only fixture, outside all clock latency measurements. */
static void process_accounting(FILE *f) {
    pthread_t worker;
    uint64_t worker_ns=0;
    struct tms timings0,timings1;
    if (times(&timings0)==(clock_t)-1) abort();
    uint64_t u0=usage_ns(),p0=read_time(CLOCK_PROCESS_CPUTIME_ID),t0=read_time(CLOCK_THREAD_CPUTIME_ID);
    if (pthread_create(&worker,NULL,burn_cpu,&worker_ns)!=0 || pthread_join(worker,NULL)!=0)
        abort();
    uint64_t t1=read_time(CLOCK_THREAD_CPUTIME_ID),p1=read_time(CLOCK_PROCESS_CPUTIME_ID),u1=usage_ns();
    if (times(&timings1)==(clock_t)-1 || t1<t0 || p1<p0 || u1<u0 ||
        timings1.tms_utime+timings1.tms_stime < timings0.tms_utime+timings0.tms_stime)
        abort();
    long hz=sysconf(_SC_CLK_TCK);
    if (hz<=0) abort();
    uint64_t delta=(uint64_t)(timings1.tms_utime+timings1.tms_stime-
                       timings0.tms_utime-timings0.tms_stime);
    fprintf(f,"timeabi: accounting worker_ns=%" PRIu64 " thread_ns=%" PRIu64 " process_ns=%" PRIu64
        " usage_ns=%" PRIu64 " times_ticks=%" PRIu64 " times_hz=%ld\n",
        worker_ns,t1-t0,p1-p0,u1-u0,delta,hz);
}
int main(int argc,char **argv) {
    bool stdout_mode=argc==2 && (!strcmp(argv[1],"linux") || !strcmp(argv[1],"--stdout"));
    if (argc!=1 && !stdout_mode) return 2;
    unsigned a,b,c,d;
    if (__get_cpuid_max(0x80000000U,NULL)<0x80000001U ||
        !__get_cpuid(0x80000001U,&a,&b,&c,&d) || !(d&(1U<<27))) return 2;
    cpu_set_t allowed, one;
    CPU_ZERO(&allowed);
    if (sched_getaffinity(0,sizeof allowed,&allowed)!=0) return 2;
    int cpus=CPU_COUNT(&allowed), cpu=cpus>1?1:0;
    if (!CPU_ISSET(cpu,&allowed)) return 2;
    CPU_ZERO(&one); CPU_SET(cpu,&one);
    if (sched_setaffinity(0,sizeof one,&one)!=0 || cpu_number()!=cpu) return 2;
    FILE *f=stdout_mode?stdout:fopen(output,"w");
    if (!f) return 2;
    uint64_t hz[3];
    for (unsigned i=0;i<3;++i) hz[i]=calibrate();
    qsort(hz,3,sizeof(hz[0]),cmp_u64);
    if (hz[0]<1000000 || hz[2]>hz[0]+hz[0]/20) return 2;
    long pid=syscall(SYS_getpid);
    if (pid<=0) return 2;
    fprintf(f,"timeabi: begin v=1 cpus=%d cpu=%d hz_min=%" PRIu64 " hz=%" PRIu64 " hz_max=%" PRIu64 " vdso=%d\n",
        cpus,cpu,hz[0],hz[1],hz[2],getauxval(AT_SYSINFO_EHDR)!=0);
    int failed=report(f,"stamp",NULL,cpu,pid);
    failed|=report(f,"pid",NULL,cpu,pid);
    for (unsigned i=0;i<sizeof(clocks)/sizeof(clocks[0]);++i) {
        failed|=report(f,i%2?"raw":"libc",&clocks[i],cpu,pid);
        failed|=report(f,i%2?"libc":"raw",&clocks[i],cpu,pid);
    }
    process_accounting(f);
    fprintf(f,"timeabi: end ok=%d\n",!failed);
    int io_failed=fflush(f)==EOF;
    if (!stdout_mode) {
        io_failed|=fsync(fileno(f))!=0;
        io_failed|=fclose(f)==EOF;
    }
    return io_failed?2:failed;
}
