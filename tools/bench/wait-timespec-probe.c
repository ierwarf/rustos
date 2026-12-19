/* Raw Linux ABI timespec wait precision. Timeout includes user call overhead. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441
#endif
enum { N=128, ROUNDS=8, CHUNK=N/ROUNDS, WARM=2, MODES=3, DELAYS=4 };
static const uint64_t delays[]={0,50000,250000,1000000};
static uint64_t values[MODES][DELAYS][N];
static void check(int valid,const char *step) {
    if(!valid) { perror(step); _Exit(2); }
}
static uint64_t now(void) {
    struct timespec t;
    check(syscall(SYS_clock_gettime,CLOCK_MONOTONIC,&t)==0,"clock");
    return (uint64_t)t.tv_sec*1000000000u+(uint64_t)t.tv_nsec;
}
static int cmp(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}
static long wait_call(unsigned mode,int r,int ep,struct timespec *t,short *rv) {
    const uint64_t mask=0;
    struct pollfd p={.fd=r,.events=POLLIN,.revents=0};
    struct epoll_event out={0};
    long rc;
    if(mode==2) {
        rc=syscall(SYS_epoll_pwait2,ep,&out,1,t,&mask,sizeof(mask));
        *rv=(short)out.events;
        check(rc!=1 || out.data.u64==UINT64_C(0x12345678),"epoll token");
    } else {
        rc=syscall(SYS_ppoll,mode?&p:NULL,mode?1:0,t,&mask,sizeof(mask));
        *rv=p.revents;
    }
    return rc;
}
int main(int argc,char **argv) {
    const int l=argc==2 && !strcmp(argv[1],"linux");
    check(l || argc==1,"usage");
    FILE *f=l?stdout:fopen("/partitions/C/apps/perfmore/result.txt","w");
    check(f!=NULL,"open result");
    cpu_set_t want;
    CPU_ZERO(&want); CPU_SET(1,&want);
    check(sched_setaffinity(0,sizeof(want),&want)==0 && sched_getcpu()==1,"cpu");
    int p[2];
    check(pipe2(p,O_CLOEXEC)==0,"pipe");
    int ep=epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev={.events=EPOLLIN,.data.u64=UINT64_C(0x12345678)};
    check(ep>=0 && epoll_ctl(ep,EPOLL_CTL_ADD,p[0],&ev)==0,"epoll registration");
    for(unsigned m=0;m<MODES;++m) {
        short rv;
        struct timespec invalid={.tv_nsec=1000000000};
        errno=0;
        check(wait_call(m,p[0],ep,&invalid,&rv)==-1 && errno==EINVAL,"reject invalid timespec");
    }
    check(write(p[1],"x",1)==1,"seed readiness");
    for(unsigned m=1;m<MODES;++m) {
        short rv;
        struct timespec t={0};
        check(wait_call(m,p[0],ep,&t,&rv)==1 && (rv&POLLIN),"ready zero");
        check(wait_call(m,p[0],ep,NULL,&rv)==1 && (rv&POLLIN),"ready no timeout");
    }
    char b;
    check(read(p[0],&b,1)==1 && b=='x',"drain fixture");
    for(unsigned round=0;round<ROUNDS;++round)
        for(unsigned j=0;j<MODES*DELAYS;++j) {
            unsigned k=(j+round)%(MODES*DELAYS),m=k/DELAYS,d=k%DELAYS;
            for(int i=-WARM;i<CHUNK;++i) {
                struct timespec t={.tv_nsec=(long)delays[d]};
                short rv;
                uint64_t begin=now();
                long rc=wait_call(m,p[0],ep,&t,&rv);
                uint64_t end=now();
                check(rc==0 && rv==0 && end>=begin && end-begin>=delays[d],"timeout before deadline");
                if(i>=0) values[m][d][round*CHUNK+(unsigned)i]=end-begin;
            }
        }
    check(sched_getcpu()==1,"cpu remains pinned");
    fputs("wait-timespec: begin v=1 cases=12 n=128 cpu=1\n",f);
    for(unsigned m=0;m<MODES;++m) for(unsigned d=0;d<DELAYS;++d) {
        uint64_t *v=values[m][d];
        qsort(v,N,sizeof(*v),cmp);
        fprintf(f,"wait-timespec: mode=%u request=%" PRIu64 " p50=%" PRIu64 " p99=%" PRIu64 " max=%" PRIu64 "\n",
            m,delays[d],v[N/2-1],v[(N*99+99)/100-1],v[N-1]);
    }
    fputs("wait-timespec: end samples=1536\n",f);
    check(fflush(f)==0,"flush");
    if(!l) check(fsync(fileno(f))==0 && fclose(f)==0,"persist");
    return 0;
}
