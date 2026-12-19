/* Absolute monotonic deadline overshoot and timerfd arm cost, separate metrics. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <errno.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

enum { CASES=6, ROUNDS=8, N=64, WARM=16 };
static const unsigned delays[] = {50000,250000,1000000};
struct sample { uint64_t arm, late; };
static struct sample rows[CASES][N*ROUNDS];
static unsigned after_arm[CASES];
static uint64_t scratch[N*ROUNDS];
static void check(int ok) {
    if (!ok) { perror("invalid timer bench"); _Exit(2); }
}
static uint64_t now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0);
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}
static struct timespec ns(uint64_t t) {
    return (struct timespec){(time_t)(t/1000000000u),(long)(t%1000000000u)};
}
static void block(int fd,unsigned id,unsigned round) {
    const int timer=id%2;
    check(sched_getcpu()==1);
    for (int i=-WARM;i<N;++i) {
        uint64_t start=now(),target=start+delays[id/2], armed=start;
        if (timer) {
            struct itimerspec v={.it_value=ns(target)};
            check(syscall(SYS_timerfd_settime,fd,TFD_TIMER_ABSTIME,&v,NULL)==0);
            armed=now();
            uint64_t count=0;
            check(syscall(SYS_read,fd,&count,sizeof(count))==(long)sizeof(count) && count==1);
        } else {
            struct timespec t=ns(target);
            check(syscall(SYS_clock_nanosleep,CLOCK_MONOTONIC,TIMER_ABSTIME,&t,NULL)==0);
        }
        uint64_t end=now();
        check(armed>=start && end>=armed && end>=target);
        if (i>=0) {
            rows[id][round*N+(unsigned)i]=(struct sample){armed-start,end-target};
            after_arm[id]+=(unsigned)(armed>=target);
        }
    }
    check(sched_getcpu()==1);
}
static void emit(FILE *out,unsigned id,int late) {
    for (unsigned i=0;i<N*ROUNDS;++i)
        scratch[i]=late?rows[id][i].late:rows[id][i].arm;
    qsort(scratch,N*ROUNDS,sizeof(scratch[0]),cmp);
    fprintf(out,"timer-deadline: case mode=%s delay_ns=%u metric=%s n=%d armed_late=%u"
        " p50=%" PRIu64 " p95=%" PRIu64 " p99=%" PRIu64 " max=%" PRIu64 "\n",
        id%2?"timerfd":"sleep",delays[id/2],late?"overshoot":"arm",N*ROUNDS,after_arm[id],
        scratch[(N*ROUNDS*50+99)/100-1],scratch[(N*ROUNDS*95+99)/100-1],
        scratch[(N*ROUNDS*99+99)/100-1],scratch[N*ROUNDS-1]);
}
int main(int argc,char **argv) {
    int on_linux=argc==2 && strcmp(argv[1],"linux")==0;
    check(argc==1 || on_linux);
    FILE *out=on_linux?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    check(out!=NULL);
    cpu_set_t want,got;
    CPU_ZERO(&want); CPU_SET(1,&want); CPU_ZERO(&got);
    check(sched_setaffinity(0,sizeof(want),&want)==0 && sched_getaffinity(0,sizeof(got),&got)==0
        && CPU_EQUAL(&want,&got));
    long slack=syscall(SYS_prctl,PR_GET_TIMERSLACK,0ul,0ul,0ul,0ul);
    int fd=(int)syscall(SYS_timerfd_create,CLOCK_MONOTONIC,TFD_CLOEXEC);
    check(fd>=0);
    for (unsigned r=0;r<ROUNDS;++r)
        for (unsigned j=0;j<CASES;++j)
            block(fd,(r+(r%2?CASES-j:j))%CASES,r);
    check(close(fd)==0);
    fprintf(out,"timer-deadline: begin v=1 cpu=1 slack_ns=%ld rounds=%d warm=%d\n",slack,ROUNDS,WARM);
    for (unsigned id=0;id<CASES;++id) {
        emit(out,id,1);
        if (id%2) emit(out,id,0);
    }
    fputs("timer-deadline: end samples=3072\n",out);
    check(fflush(out)==0);
    if (!on_linux) { check(fsync(fileno(out))==0); check(fclose(out)==0); }
    return 0;
}
